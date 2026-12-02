#include "linear.h"
#include "plain_cnn.h"

#include <algorithm>
#include <cmath>
#include <iostream>
#include <stdexcept>

namespace {
using namespace trident::resnet18_l3;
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

int main(int argc, char **argv) try {
    std::cout << std::unitbuf;
    if (argc == 2 && std::string_view(argv[1]) == "--parameters") {
        for (unsigned log_n : {15u, 16u}) {
            auto runtime = make_runtime(log_n);
            const auto &params = *runtime.context.parameters_literal();
            const auto p_count = log_n == 15 ? 2u : 5u;
            require(params.q().size() == 19 && params.p().size() == p_count,
                    "incorrect production Q/P counts");
            require(runtime.context.key_switch_variant() == HYBRID, "incorrect key switching");
            unsigned bits = 0;
            for (const auto &q : params.q())
                bits += q.bit_count();
            for (const auto &p : params.p())
                bits += p.bit_count();
            require(bits == (log_n == 15 ? 824u : 971u), "incorrect nominal QP");
            std::cout << "PASS N=" << params.degree() << " Q19 P" << p_count << " QP=" << bits
                      << '\n';
        }
        return 0;
    }
    const int pages = argc == 2 ? std::stoi(argv[1]) : 1;
    const unsigned p_count = pages == 2 ? 5 : 2;
    auto runtime = make_runtime(10, p_count);
    const auto &params = *runtime.context.parameters_literal();
    require(params.q().size() == 19 && params.p().size() == p_count, "incorrect QP budget");
    LinearWorkers workers(runtime.context, 2);
    Layout from_stem(8, 9, 1, runtime.slot_count, pages);
    Conv pool_conv(from_stem, 9, 3, 2, true);
    Conv pool_shortcut(from_stem, 9, 1, 2, true);
    Conv spatial(pool_conv.output_layout(), 11, 3, 1);
    Conv expand(spatial.output_layout(), 9, 1, 1);
    Conv downsample(expand.output_layout(), 35, 3, 2);
    Conv project(expand.output_layout(), 35, 1, 2);
    ModelWeights classifier;
    classifier.linear_weight = kernel(35, 5, 1, 2.0).weight;
    classifier.linear_bias = {.01, -.02, .03, -.04, .05};
    Head head(downsample.output_layout(), classifier, runtime, 2);
    Bootstrap bootstrap(runtime, 2);
    auto rotations = bootstrap.rotations();
    auto add_steps = [&](const auto &plan) {
        for (int step : plan.rotations())
            rotations.insert(step & (runtime.slot_count - 1));
    };
    add_steps(pool_conv);
    add_steps(pool_shortcut);
    add_steps(spatial);
    add_steps(expand);
    add_steps(downsample);
    add_steps(project);
    add_steps(head);
    KeyGenerator keys(runtime.context, runtime.secret_key);
    keys.create_relin_keys(runtime.relin_keys);
    keys.create_galois_keys(std::vector<int>(rotations.begin(), rotations.end()),
                            runtime.galois_keys);

    auto profile = FunctionalReluProfile::load(resnet18_root() /
                                               "functional_profiles/distribution_d31/profile.txt");
    PlainTensor input(8, 8, 9);
    for (std::size_t i = 0; i < input.values.size(); ++i)
        input.values[i] = .05 * std::cos(.273 * i);
    // The last row/column distinguish zero padding on the intermediate
    // pooled feature map from a uniform effective 7x7 kernel.
    for (int c = 0; c < input.c; ++c)
        for (int i = 0; i < 8; ++i) {
            input.at(c, 7, i) += .04;
            input.at(c, i, 7) -= .035;
        }
    auto cipher = encrypt(from_stem, input, runtime);
    auto pooled = plain_average_pool2d(input, 3, 2, 1);
    auto k1 = kernel(9, 9, 3, .5);
    Kernel skip{9, 9, 1, std::vector<double>(81), std::vector<double>(9)};
    for (int c = 0; c < 9; ++c)
        skip.weight[c * 9 + c] = 1.;
    auto a = pool_conv.evaluate(cipher, k1, runtime, workers);
    auto residual = pool_shortcut.evaluate(cipher, skip, runtime, workers);
    auto p = plain_add(plain_conv(pooled, k1, 1), pooled);
    a = add_shortcut(std::move(a), residual, runtime);
    double linear_error = compare(runtime, a, p, 2), activation_error = 0.;
    auto activate = [&](const char *site_name) {
        const auto &site = profile->at(site_name);
        a.packs = bootstrap.evaluate(a.packs, site);
        for (auto &v : p.values)
            v = site.fit->evaluate(v, site.bound);
        activation_error = std::max(activation_error, compare(runtime, a, p, 3));
    };
    activate("layer1.block0.output_relu");

    auto identity = a;
    auto identity_plain = p;
    auto k2 = kernel(9, 11, 3, 1.1);
    a = spatial.evaluate(a, k2, runtime, workers);
    p = plain_conv(p, k2, 1);
    linear_error = std::max(linear_error, compare(runtime, a, p, 2));
    activate("layer1.block1.relu1");

    auto k3 = kernel(11, 9, 1, 1.3);
    a = add_shortcut(expand.evaluate(a, k3, runtime, workers), identity, runtime);
    p = plain_add(plain_conv(p, k3, 1), identity_plain);
    linear_error = std::max(linear_error, compare(runtime, a, p, 2));
    activate("layer1.block1.output_relu");

    auto kd = kernel(9, 35, 3, 1.5);
    auto kp = kernel(9, 35, 1, 1.7);
    a = add_shortcut(downsample.evaluate(a, kd, runtime, workers),
                     project.evaluate(a, kp, runtime, workers), runtime);
    p = plain_add(plain_conv(p, kd, 2), plain_conv(p, kp, 2));
    linear_error = std::max(linear_error, compare(runtime, a, p, 2));
    activate("layer2.block0.output_relu");

    auto logits = head.evaluate(a, runtime);
    require_state(logits, 1, "fixture logits");
    auto expected = plain_fully_connected(plain_average_pool(p, kResNet18Boundary),
                                          classifier.linear_weight, classifier.linear_bias, 5, 35);
    Plaintext plain;
    runtime.decryptor.decrypt(logits, plain);
    std::vector<std::complex<double>> decoded;
    runtime.encoder.decode(plain, decoded);
    double head_error = 0.;
    for (std::size_t i = 0; i < expected.size(); ++i) {
        require(std::isfinite(std::abs(decoded[i])), "nonfinite fixture logits");
        head_error = std::max(head_error, std::abs(decoded[i] - expected[i]));
    }
    std::cout << "pages=" << pages << " linear_error=" << linear_error
              << " activation_error=" << activation_error << " logits_error=" << head_error << '\n';
    require(linear_error < 1e-4 && activation_error < 1e-4 && head_error < 1e-3,
            "continuous Q19 fixture exceeded its accuracy limit");
    std::cout << "PASS Q19 conv L3->L2 S2C L2->L0 bootstrap L18->L3 logits L1\n";
} catch (const std::exception &e) {
    std::cerr << "FAIL " << e.what() << '\n';
    return 1;
}
