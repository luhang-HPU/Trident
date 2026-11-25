#include "he/encrypted_decoder.h"
#include "ops/plain_ops.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <iomanip>
#include <iostream>
#include <stdexcept>

namespace
{
using namespace qwen;
using namespace qwen::he;
using Clock = std::chrono::steady_clock;

double milliseconds(Clock::time_point start)
{
    return std::chrono::duration<double, std::milli>(Clock::now() - start).count();
}

template <class Function>
auto measured(const std::string &stage, Function function)
{
    std::cout << "BEGIN stage=" << stage << '\n';
    const auto start = Clock::now();
    auto result = function();
    std::cout << "TIMING stage=" << stage << " ms=" << milliseconds(start) << '\n';
    return result;
}

double check(const Tensor &actual, const Tensor &expected, double tolerance)
{
    if (actual.shape() != expected.shape()) throw std::runtime_error("shape mismatch");
    double error = 0;
    for (std::size_t j = 0; j < actual.numel(); ++j)
    {
        const double difference = std::abs(actual.data()[j] - expected.data()[j]);
        if (!std::isfinite(difference)) throw std::runtime_error("nonfinite output");
        error = std::max(error, difference);
    }
    if (error > tolerance) throw std::runtime_error("benchmark output exceeded tolerance");
    return error;
}
} // namespace

int main(int argc, char **argv) try
{
    std::cout << std::unitbuf << std::setprecision(10);
    if (argc < 2 || argc > 4)
        throw std::invalid_argument("usage: qwen_silu_benchmark PROFILE [FFN_REPEATS=3] [DECODER_REPEATS=2]");
    const int ffn_repeats = argc > 2 ? std::stoi(argv[2]) : 3;
    const int decoder_repeats = argc > 3 ? std::stoi(argv[3]) : 2;
    if (ffn_repeats < 1 || ffn_repeats > 20 || decoder_repeats < 1 || decoder_repeats > 20)
        throw std::invalid_argument("repeat count must be 1..20");
    const auto functional = load_functional_silu(argv[1]);
    const auto config = functional_silu_he_config(*functional);
    std::cout << "CONFIG N=" << (std::size_t(1) << config.log_n)
              << " slots=" << config.slot_count() << " QP_bits=" << functional->total_modulus_bits()
              << " log_scale=" << config.log_scale << " H=" << config.hamming_weight
              << " weights=synthetic_sparse checkpoint=none backend=CPU\n";
    std::cout << "BEGIN stage=context_and_keys\n";
    const auto runtime_start = Clock::now();
    auto runtime = make_he_runtime(config);
    std::cout << "TIMING stage=context_and_keys ms=" << milliseconds(runtime_start) << '\n';
    measured("bootstrap_matrices", [&] {
        return &runtime.prepared_silu_bootstrap(functional->profile, functional->plan);
    });

    Tensor hidden({1, 896}), gate_weight({4864, 896}), up_weight({4864, 896});
    Tensor down_weight({896, 4864});
    for (std::size_t j = 0; j < 896; ++j) hidden.at(0, j) = .25 * std::sin(.13 * j);
    for (std::size_t j = 0; j < 4864; ++j)
    {
        gate_weight.at(j, j % 896) = 3.6 * functional->profile.bound;
        up_weight.at(j, j % 896) = .5 * std::cos(.17 * j);
        down_weight.at(j % 896, j) = .1 / (1 + j / 896);
    }
    const auto reference = linear(multiply(silu(linear(hidden, gate_weight)),
                                           linear(hidden, up_weight)), down_weight);
    const auto input = measured("ffn_input_encrypt", [&] { return encrypt_tensor(hidden, runtime); });
    const auto gate_encoded = measured("gate_weight_encode", [&] {
        return encode_linear_at(gate_weight, input.cipher(0, 0), runtime);
    });
    const auto up_encoded = measured("up_weight_encode", [&] {
        return encode_linear_at(up_weight, input.cipher(0, 0), runtime);
    });
    // Down projection consumes the L2 product; use the same parms_id without
    // executing an untimed FFN or consuming its first native bootstrap call.
    const auto down_level = encrypted_drop_to_level(input, functional->plan.output_level() - 2, runtime);
    const auto down_encoded = measured("down_weight_encode", [&] {
        return encode_linear_at(down_weight, down_level.cipher(0, 0), runtime);
    });
    for (int sample = 0; sample < ffn_repeats; ++sample)
    {
        const auto before = runtime.native_silu_bootstrap_count();
        const auto start = Clock::now();
        const auto prefix = "ffn_" + std::to_string(sample) + "_";
        const auto gate = measured(prefix + "gate", [&] {
            return encrypted_linear(input, gate_encoded, nullptr, runtime);
        });
        const auto up = measured(prefix + "up", [&] {
            return encrypted_linear(input, up_encoded, nullptr, runtime);
        });
        const auto activated = measured(prefix + "silu_bootstrap", [&] {
            return encrypted_functional_silu(gate, *functional, runtime);
        });
        const auto product = measured(prefix + "product", [&] {
            return encrypted_multiply(activated, up, runtime);
        });
        const auto output = measured(prefix + "down", [&] {
            return encrypted_linear(product, down_encoded, nullptr, runtime);
        });
        const double elapsed = milliseconds(start);
        // Verification is explicitly outside the forward timing.
        const auto decoded = measured(prefix + "output_decrypt", [&] { return decrypt_tensor(output, runtime); });
        const double error = check(decoded, reference, 5e-5);
        if (runtime.native_silu_bootstrap_count() != before + 1)
            throw std::runtime_error("FFN native bootstrap count mismatch");
        std::cout << "SAMPLE mode=ffn_cached_weights sample=" << sample << " ms=" << elapsed
                  << " max_abs_error=" << error << " tokens=1 hidden=896 intermediate=4864"
                  << " native_silu_calls=1 refresh=none\n";
    }

    const auto model = demo_config();
    const auto weights = make_demo_layer_weights(model, 17);
    const auto hidden_states = make_demo_hidden_states(2, model);
    EncryptedDecoderApproximationConfig approximation{
        {0.05, 0.25, 32}, {0.05, 0.25, 32},
        {{2.0}, {-2.0, 0.1, 16}, {0.75, 2.25, 16}}, {-2.0, 2.0, 16}};
    set_decoder_bootstrap_schedule(approximation, RefreshMode::debug_bootstrap);
    approximation.functional_silu = functional;
    const auto decoder_reference = approximate_decoder_layer(hidden_states, weights, model, approximation, 0);
    const auto decoder_input = measured("decoder_input_encrypt", [&] { return encrypt_tensor(hidden_states, runtime); });
    std::cout << "DECODER_CONFIG tokens=2 hidden=" << model.hidden_size
              << " intermediate=" << model.intermediate_size
              << " layers=1 other_refresh=decrypt_reencrypt weight_encoding=inside_forward\n";
    for (int sample = 0; sample < decoder_repeats; ++sample)
    {
        const auto before = runtime.native_silu_bootstrap_count();
        auto stage_start = Clock::now();
        const auto start = stage_start;
        const auto output = encrypted_decoder_layer(decoder_input, weights, model, approximation, 0, runtime,
            [&](const std::string &name, const EncryptedTensor &) {
                std::cout << "DECODER_STAGE sample=" << sample << " stage=" << name
                          << " ms=" << milliseconds(stage_start) << '\n';
                stage_start = Clock::now();
            });
        const double elapsed = milliseconds(start);
        const auto decoded = measured("decoder_" + std::to_string(sample) + "_output_decrypt", [&] {
            return decrypt_tensor(output, runtime);
        });
        const double error = check(decoded, decoder_reference, 3e-3);
        if (runtime.native_silu_bootstrap_count() != before + 2)
            throw std::runtime_error("decoder native bootstrap count mismatch");
        std::cout << "SAMPLE mode=existing_demo_decoder sample=" << sample << " ms=" << elapsed
                  << " max_abs_error=" << error << " tokens=2 native_silu_calls=2"
                  << " other_refresh=decrypt_reencrypt weight_encoding=inside_forward\n";
    }
    std::cout << "RESULT status=PASS native_silu_calls=" << runtime.native_silu_bootstrap_count() << '\n';
    return 0;
}
catch (const std::exception &error)
{
    std::cerr << "RESULT status=FAIL error=" << error.what() << '\n';
    return 1;
}
