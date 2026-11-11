#include "infer_runtime.h"
#include "fast_ops.h"
#include "multiplexed_ops.h"
#include "plain_cnn.h"
#include "functional_relu.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <iostream>
#include <random>
#include <stdexcept>

using namespace poseidon;

namespace {
void require(bool ok, const char *message) {
    if (!ok)
        throw std::runtime_error(message);
}

double check_group(const MultiplexedCipherGroup &cipher, const PlainTensor &plain,
                   PoseidonRuntime &runtime, const char *label) {
    const auto decoded = decrypt_multiplexed_group_complex(cipher, runtime);
    require(decoded.size() == plain.values.size(), "group/reference shape mismatch");
    double error = 0;
    for (std::size_t i = 0; i < decoded.size(); ++i) {
        require(std::isfinite(decoded[i].real()) && std::isfinite(decoded[i].imag()),
                "nonfinite group output");
        error = std::max(error, std::abs(decoded[i] - plain.values[i]));
    }
    std::cout << "group_check=" << label << " max_error=" << error << '\n';
    require(error < 2e-4, "group error exceeded numerical tolerance");
    return error;
}

void bottleneck_test(PoseidonRuntime &runtime, const ReluConfig &fit, bool projection) {
    // Independently compare actual packed operators with the CHW reference,
    // including inactive slots, spatial boundaries and changing pack counts.
    const int size = 6, input_channels = projection ? 8 : 4;
    const int planes = projection ? 4 : 1;
    const int spatial = size * size;
    PlainTensor reference(size, size, input_channels);
    for (std::size_t i = 0; i < reference.values.size(); ++i)
        reference.values[i] = 0.05 * std::sin(0.73 * i);
    MultiplexedCipherGroup input;
    input.h = input.w = size;
    input.c = input_channels;
    input.k = 1;
    input.pages_per_cipher = 2;
    input.page_size = spatial;
    input.slot_count = runtime.slot_count;
    input.packs.resize(input_channels / 2);
    for (std::size_t p = 0; p < input.packs.size(); ++p) {
        std::vector<double> values(runtime.slot_count, 0);
        for (int page = 0; page < 2; ++page)
            for (int i = 0; i < spatial; ++i)
                values[page * spatial + i] = reference.values[(p * 2 + page) * spatial + i];
        Plaintext plain;
        runtime.encoder.encode(values, runtime.scale, plain);
        runtime.encryptor.encrypt(plain, input.packs[p]);
        runtime.evaluator->drop_modulus(input.packs[p], input.packs[p], 5);
    }
    auto convolution = [&](MultiplexedCipherGroup &cipher, PlainTensor &plain, int channels,
                           int stride, int kernel) {
        std::vector<double> weights(channels * plain.c * kernel * kernel);
        for (std::size_t i = 0; i < weights.size(); ++i)
            weights[i] = 0.08 * std::cos(0.47 * (i + 1));
        const std::vector<double> zero(channels, 0), one(channels, 1);
        cipher =
            multiplexed_channel_conv2d_all_channels(cipher, channels, stride, kernel, kernel,
                                                    weights, one, one, kBatchNormEpsilon, runtime);
        cipher = multiplexed_channel_batch_norm(cipher, zero, zero, one, one, kBatchNormEpsilon,
                                                kResNet50Boundary, runtime);
        plain = plain_convolution(plain, channels, stride, kernel, kernel, weights, one, one,
                                  kBatchNormEpsilon);
        plain = plain_batch_norm(plain, zero, zero, one, one, kBatchNormEpsilon, kResNet50Boundary);
        check_group(cipher, plain, runtime, "conv_bn");
    };
    auto activate = [&](MultiplexedCipherGroup &cipher, PlainTensor &plain) {
        plain = plain_polynomial_relu_reference(plain, fit);
        cipher = multiplexed_channel_functional_relu(cipher, runtime, "bottleneck_fixture");
        for (const auto &ct : cipher.packs)
            require(ct.level() == 5, "activation output budget failed");
        check_group(cipher, plain, runtime, "activation");
    };
    auto branch = input;
    auto plain = reference;
    convolution(branch, plain, planes, 1, 1);
    activate(branch, plain);
    convolution(branch, plain, planes, projection ? 2 : 1, 3);
    activate(branch, plain);
    const int channels = projection ? 16 : 4;
    convolution(branch, plain, channels, 1, 1);
    auto shortcut = input;
    auto plain_shortcut = reference;
    if (projection)
        convolution(shortcut, plain_shortcut, channels, 2, 1);
    branch = multiplexed_channel_add(branch, shortcut, runtime);
    plain = plain_add(plain, plain_shortcut);
    check_group(branch, plain, runtime, "residual_add");
    activate(branch, plain);
    if (!projection) {
        branch = multiplexed_average_pool2d_stride2(branch, branch.h / 2, branch.w / 2,
                                                    branch.k * 2, runtime);
        plain = plain_average_pool2d(plain, 3, 2, 1);
        require(branch.packs.front().level() == 4,
                "functional stem pool consumed more than one level");
        check_group(branch, plain, runtime, "stem_pool");
        convolution(branch, plain, 4, 1, 1);
        require(branch.packs.front().level() == 2, "pool plus compact conv budget failed");
        activate(branch, plain);
    }
    if (projection)
        require(branch.packs.size() == 2 && branch.h == 3 && branch.w == 3,
                "projection fixture must cover a multi-pack, non-power-of-two spatial head");
    const auto pooled = multiplexed_global_average_pool_packed(branch, kResNet50Boundary, runtime);
    require(pooled.level() == 3, "optimized classification pool must consume two levels");
    const auto plain_pool = plain_average_pool(plain, kResNet50Boundary);
    std::vector<double> weights(3 * channels), bias{0.1, -0.2, 0.3};
    for (std::size_t i = 0; i < weights.size(); ++i)
        weights[i] = 0.1 * std::sin(i + 1);
    const auto logits =
        multiplexed_fully_connected_packed(pooled, channels, weights, bias, 3, runtime);
    const auto packed_logits = fast_fc(pooled, channels, weights, bias, 3, runtime);
    const auto expected = plain_fully_connected(plain_pool, weights, bias, 3, channels);
    double error = 0;
    for (std::size_t i = 0; i < logits.size(); ++i) {
        require(logits[i].level() == 2, "FC must consume one level after optimized pool");
        Plaintext pt;
        runtime.decryptor.decrypt(logits[i], pt);
        std::vector<std::complex<double>> values;
        runtime.encoder.decode(pt, values);
        require(std::isfinite(values[0].real()) && std::isfinite(values[0].imag()),
                "nonfinite fixture logit");
        error = std::max(error, std::abs(values[0] - expected[i]));
    }
    Plaintext packed_plain;
    runtime.decryptor.decrypt(packed_logits, packed_plain);
    std::vector<std::complex<double>> packed_decoded;
    runtime.encoder.decode(packed_plain, packed_decoded);
    for (size_t i = 0; i < expected.size(); ++i)
        error = std::max(error, std::abs(packed_decoded[i] - expected[i]));
    std::cout << "bottleneck_projection=" << projection << " head_error=" << error << '\n';
    require(std::isfinite(error) && error < 2e-3, "bottleneck/head error exceeded tolerance");
}
} // namespace

int main(int argc, char **argv) try {
    std::cout << std::unitbuf;
    const int log_n = argc > 1 ? std::stoi(argv[1]) : 10;
    const unsigned degree = argc > 2 ? std::stoul(argv[2]) : 31;
    const std::size_t dnum = argc > 3 ? std::stoul(argv[3]) : 4;
    if (log_n < 8 || log_n > 16)
        throw std::invalid_argument("invalid test logN");
    auto plan = functional_poseidon_plan(dnum, degree, 0.75);
    require(plan.logN == 15 && plan.remaining_level == 5 && plan.logq_chain.size() == 21,
            "functional parameter budget mismatch");
    require(default_poseidon_plan(dnum).logq_chain.size() == 35, "legacy Q chain changed");
    plan.logN = log_n;
    plan.log_slots = log_n - 1;
    const auto fit = default_relu_config(plan);
    auto runtime = make_poseidon_runtime(plan, false);
    std::cout << "prepare_functional_dft logN=" << log_n << " degree=" << degree << '\n';
    prepare_functional_runtime(runtime, plan, fit, 2);
    auto steps = runtime.functional_relu->rotations();
    for (int step = 1; step < runtime.slot_count; step <<= 1) {
        steps.push_back(step);
        steps.push_back(-step);
    }
    std::sort(steps.begin(), steps.end());
    steps.erase(std::unique(steps.begin(), steps.end()), steps.end());
    KeyGenerator keys(runtime.context, runtime.secret_key);
    keys.create_relin_keys(runtime.relin_keys);
    std::cout << "prepare_evaluation_keys count=" << steps.size() << '\n';
    keys.create_galois_keys(steps, runtime.galois_keys);
    std::vector<Ciphertext> input(2);
    std::vector<std::vector<double>> reference(2, std::vector<double>(runtime.slot_count));
    for (std::size_t p = 0; p < input.size(); ++p) {
        auto &values = reference[p];
        for (std::size_t i = 0; i < values.size(); ++i)
            values[i] = 0.75 * (-1.0 + 2.0 * i / (values.size() - 1));
        const auto middle = values.size() / 2;
        values[middle] = 0;
        values[middle - 1] = -1e-8;
        values[middle + 1] = 1e-8;
        std::mt19937 random(1339 + p);
        std::shuffle(values.begin(), values.end(), random);
        Plaintext plain;
        runtime.encoder.encode(values, runtime.scale, plain);
        runtime.encryptor.encrypt(plain, input[p]);
        runtime.evaluator->drop_modulus(input[p], input[p], 5);
    }
    auto invalid = input;
    runtime.evaluator->drop_modulus(invalid.back(), invalid.back(), 2);
    invalid.back().scale() *= 1.001;
    bool rejected = false;
    try {
        (void)runtime.functional_relu->evaluate(invalid, runtime.relin_keys, runtime.galois_keys);
    } catch (const std::invalid_argument &) {
        rejected = true;
    }
    require(rejected, "insufficient scale-alignment budget accepted");
    for (unsigned cycle = 0; cycle < 2; ++cycle) {
        const double coefficient = cycle == 0 ? 1 : 0.8;
        for (std::size_t p = 0; p < input.size(); ++p)
            for (int step = 0; step < 3; ++step) {
                runtime.evaluator->multiply_const(
                    input[p], coefficient,
                    double(runtime.context.parameters_literal()->q()[input[p].level()].value()),
                    input[p], runtime.encoder);
                runtime.evaluator->rescale(input[p], input[p]);
                for (auto &x : reference[p])
                    x *= coefficient;
            }
        const auto start = std::chrono::steady_clock::now();
        input = runtime.functional_relu->evaluate(input, runtime.relin_keys, runtime.galois_keys);
        const double seconds =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
        double error = 0;
        for (std::size_t p = 0; p < input.size(); ++p) {
            require(input[p].level() == 5, "wrong output level");
            Plaintext plain;
            runtime.decryptor.decrypt(input[p], plain);
            std::vector<std::complex<double>> decoded;
            runtime.encoder.decode(plain, decoded);
            for (std::size_t i = 0; i < decoded.size(); ++i) {
                reference[p][i] = configured_relu_plain(reference[p][i], fit);
                require(std::isfinite(decoded[i].real()) && std::isfinite(decoded[i].imag()),
                        "nonfinite component output");
                error = std::max(error, std::abs(decoded[i] - reference[p][i]));
            }
        }
        std::cout << "cycle=" << cycle << " logN=" << log_n << " degree=" << degree
                  << " dnum=" << dnum << " Q=" << plan.logq_chain.size()
                  << " packs=2 workers=2 max_error=" << error << " seconds=" << seconds << '\n';
        require(error < std::max(1e-6, 0.075 * fit.functional_fit->sampled_error),
                "component error exceeded tolerance");
    }
    if (log_n <= 11) {
        bottleneck_test(runtime, fit, false);
        bottleneck_test(runtime, fit, true);
    }
    std::cout << "PASS\n";
    return 0;
} catch (const std::exception &error) {
    std::cerr << "FAIL: " << error.what() << '\n';
    return 1;
}
