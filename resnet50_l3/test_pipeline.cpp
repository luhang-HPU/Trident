#include "linear.h"
#include "plain_cnn.h"

#include <algorithm>
#include <cmath>
#include <iostream>
#include <stdexcept>

namespace {
using namespace trident::resnet50_l3;
using namespace poseidon;

void require(bool ok, const char *reason) {
    if (!ok)
        throw std::runtime_error(reason);
}

Kernel kernel(int in, int out, int width, double phase) {
    Kernel spec{in, out, width, std::vector<double>(in * out * width * width),
                std::vector<double>(out)};
    for (std::size_t i = 0; i < spec.weight.size(); ++i)
        spec.weight[i] = .08 * std::cos(.83 * i + phase);
    for (int i = 0; i < out; ++i)
        spec.bias[i] = .001 * std::sin(i + phase);
    return spec;
}

PlainTensor plain_conv(const PlainTensor &input, const Kernel &k, int stride) {
    const std::vector<double> ones(k.output_channels, 1.);
    auto result = plain_convolution(input, k.output_channels, stride, k.width, k.width, k.weight,
                                    ones, ones, 0.);
    for (int ch = 0; ch < result.c; ++ch)
        for (int y = 0; y < result.h; ++y)
            for (int x = 0; x < result.w; ++x)
                result.at(ch, y, x) += k.bias[ch];
    return result;
}

PackedTensor encrypt(Layout layout, const PlainTensor &input, PoseidonRuntime &runtime) {
    const auto id = runtime.context.crt_context()->parms_id_map().at(kApplicationLevel);
    PackedTensor result{layout, std::vector<Ciphertext>(layout.packs())};
    for (int p = 0; p < layout.packs(); ++p) {
        std::vector<double> slots(layout.slots, .31);
        for (int c = 0; c < layout.channel_count(p); ++c)
            for (int y = 0; y < layout.side; ++y)
                for (int x = 0; x < layout.side; ++x)
                    slots[layout.slot(c, y, x)] = input.at(p * layout.capacity() + c, y, x);
        Plaintext plain;
        runtime.encoder.encode(slots, id, kScale, plain);
        runtime.encryptor.encrypt(plain, result.packs[p]);
    }
    return result;
}

double compare(PoseidonRuntime &runtime, const PackedTensor &input, const PlainTensor &reference,
               unsigned level) {
    double error = 0;
    const auto &layout = input.layout;
    for (int p = 0; p < layout.packs(); ++p) {
        require_state(input.packs[p], level, "fixture");
        Plaintext plain;
        runtime.decryptor.decrypt(input.packs[p], plain);
        std::vector<std::complex<double>> slots;
        runtime.encoder.decode(plain, slots);
        for (int c = 0; c < layout.channel_count(p); ++c)
            for (int y = 0; y < layout.side; ++y)
                for (int x = 0; x < layout.side; ++x) {
                    const auto actual = slots[layout.slot(c, y, x)];
                    require(std::isfinite(std::abs(actual)), "nonfinite slot");
                    error = std::max(
                        error, std::abs(actual - reference.at(p * layout.capacity() + c, y, x)));
                }
    }
    return error;
}
} // namespace

int main() try {
    std::cout << std::unitbuf;
    auto runtime = make_runtime(10);
    const auto &params = *runtime.context.parameters_literal();
    require(params.q().size() == 19 && params.p().size() == 1, "incorrect QP budget");
    Layout from_stem(8, 5, 1, runtime.slot_count);
    Conv pool_conv(from_stem, 7, 3, 2);
    Conv pool_projection(from_stem, 7, 3, 2);
    Conv spatial(pool_conv.output_layout(), 9, 3, 1);
    Conv expand(spatial.output_layout(), 7, 1, 1);
    Conv downsample(expand.output_layout(), 18, 3, 2);
    Conv project(expand.output_layout(), 18, 1, 2);
    Head head(downsample.output_layout(), runtime, 2);
    Bootstrap bootstrap(runtime, 2);
    auto rotations = bootstrap.rotations();
    auto add_steps = [&](const auto &plan) {
        for (int step : plan.rotations())
            rotations.insert(step & (runtime.slot_count - 1));
    };
    add_steps(pool_conv);
    add_steps(pool_projection);
    add_steps(spatial);
    add_steps(expand);
    add_steps(downsample);
    add_steps(project);
    add_steps(head);
    for (int i = -4; i < 18; ++i) {
        int step = i & (runtime.slot_count - 1);
        if (step % 64)
            rotations.insert(step % 64);
        if (step / 64)
            rotations.insert(step / 64 * 64);
    }
    KeyGenerator keys(runtime.context, runtime.secret_key);
    keys.create_relin_keys(runtime.relin_keys);
    keys.create_galois_keys(std::vector<int>(rotations.begin(), rotations.end()),
                            runtime.galois_keys);

    auto profile = FunctionalReluProfile::load(
        resnet50_root().parent_path() / "resnet50_868/functional_profiles/selected/profile.txt");
    PlainTensor input(8, 8, 5);
    for (std::size_t i = 0; i < input.values.size(); ++i)
        input.values[i] = .05 * std::cos(.273 * i);
    auto cipher = encrypt(from_stem, input, runtime);
    auto pooled = plain_average_pool2d(input, 3, 2, 1);
    auto k1 = kernel(5, 7, 1, .5);
    auto skip_kernel = kernel(5, 7, 1, .8);
    auto a = pool_conv.evaluate(cipher, k1.compose_stem_average_pool(), runtime);
    auto s = pool_projection.evaluate(cipher, skip_kernel.compose_stem_average_pool(), runtime);
    auto p = plain_add(plain_conv(pooled, k1, 1), plain_conv(pooled, skip_kernel, 1));
    a = add_shortcut(std::move(a), s, runtime);
    double linear_error = compare(runtime, a, p, 2), activation_error = 0.;
    auto activate = [&](const char *site_name) {
        const auto &site = profile->at(site_name);
        a.packs = bootstrap.evaluate(a.packs, site);
        for (auto &v : p.values)
            v = site.fit->evaluate(v, site.bound);
        activation_error = std::max(activation_error, compare(runtime, a, p, 3));
    };
    activate("layer1.block0.relu3");

    auto identity = a;
    auto identity_plain = p;
    auto k2 = kernel(7, 9, 3, 1.1);
    a = spatial.evaluate(a, k2, runtime);
    p = plain_conv(p, k2, 1);
    linear_error = std::max(linear_error, compare(runtime, a, p, 2));
    activate("layer1.block1.relu2");

    auto k3 = kernel(9, 7, 1, 1.3);
    a = add_shortcut(expand.evaluate(a, k3, runtime), identity, runtime);
    p = plain_add(plain_conv(p, k3, 1), identity_plain);
    linear_error = std::max(linear_error, compare(runtime, a, p, 2));
    activate("layer1.block1.relu3");

    auto kd = kernel(7, 18, 3, 1.5);
    auto kp = kernel(7, 18, 1, 1.7);
    a = add_shortcut(downsample.evaluate(a, kd, runtime), project.evaluate(a, kp, runtime),
                     runtime);
    p = plain_add(plain_conv(p, kd, 2), plain_conv(p, kp, 2));
    linear_error = std::max(linear_error, compare(runtime, a, p, 2));
    activate("layer2.block0.relu3");

    ModelWeights classifier;
    classifier.linear_weight = kernel(18, 5, 1, 2.0).weight;
    classifier.linear_bias = {.01, -.02, .03, -.04, .05};
    auto logits = head.evaluate(a, classifier, runtime);
    require_state(logits, 1, "fixture logits");
    auto expected = plain_fully_connected(plain_average_pool(p, kResNet50Boundary),
                                          classifier.linear_weight, classifier.linear_bias, 5, 18);
    Plaintext plain;
    runtime.decryptor.decrypt(logits, plain);
    std::vector<std::complex<double>> decoded;
    runtime.encoder.decode(plain, decoded);
    double head_error = 0.;
    for (std::size_t i = 0; i < expected.size(); ++i) {
        require(std::isfinite(std::abs(decoded[i])), "nonfinite fixture logits");
        head_error = std::max(head_error, std::abs(decoded[i] - expected[i]));
    }
    std::cout << "linear_error=" << linear_error << " activation_error=" << activation_error
              << " logits_error=" << head_error << '\n';
    require(linear_error < 1e-4 && activation_error < 1e-4 && head_error < 1e-3,
            "continuous Q19 fixture exceeded its accuracy limit");
    std::cout << "PASS Q19 conv L3->L2 S2C L2->L0 bootstrap L18->L3 logits L1\n";
} catch (const std::exception &e) {
    std::cerr << "FAIL " << e.what() << '\n';
    return 1;
}
