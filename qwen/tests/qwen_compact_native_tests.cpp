#include "he/compact_native.h"
#include "he/encrypted_ops.h"
#include "ops/plain_ops.h"

#include <algorithm>
#include <cmath>
#include <iostream>
#include <stdexcept>

int main(int argc, char **argv) try
{
    using namespace qwen;
    using namespace qwen::he;
    if (argc != 4) throw std::invalid_argument("usage: test SILU IDENTITY RSQRT");
    CompactLayerProfiles profiles;
    profiles.silu = *load_functional_silu(argv[1]);
    const auto identity = poseidon::SiluBootstrapProfile::load(argv[2]);
    const auto inverse = poseidon::SiluBootstrapProfile::load(argv[3]);
    profiles.input_inverse = profiles.post_inverse = inverse;
    profiles.input_normalized = profiles.post_normalized = profiles.attention = identity;
    profiles.post_attention = profiles.product = profiles.output = identity;
    const auto config = demo_config();
    profiles.silu.active_features.assign(config.intermediate_size, true);
    profiles.silu.active_features[0] = profiles.silu.active_features[1] = false;
    profiles.positive_tail = {0};
    auto weights = make_demo_layer_weights(config, 71);
    for (auto &value : weights.output_weight.data()) value *= 1e-5;
    for (auto &value : weights.down_weight.data()) value *= 1e-5;
    Tensor input({1, config.hidden_size});
    for (std::size_t j = 0; j < input.numel(); ++j)
        input.data()[j] = std::sqrt(inverse.center - config.rms_norm_epsilon) * (j % 2 ? -1 : 1);
    const auto norm = rms_norm(input, weights.input_norm, config.rms_norm_epsilon);
    for (std::size_t col = 0; col < config.hidden_size; ++col)
        weights.gate_weight.at(0, col) = weights.gate_weight.at(1, col) = 0;
    weights.gate_weight.at(0, 0) = 20 / norm.at(0, 0);
    weights.gate_weight.at(1, 0) = -20 / norm.at(0, 0);
    auto runtime = make_he_runtime(functional_silu_he_config(profiles.silu, 10, 32));
    auto encrypted = encrypt_tensor(input, runtime);
    Tensor reference = input;
    PlainDecoderLayer plain(config, weights);
    for (unsigned layer = 0; layer < 3; ++layer)
    {
        const auto normalized = rms_norm(reference, weights.input_norm, config.rms_norm_epsilon);
        const auto value = linear(normalized, weights.value_weight, &weights.value_bias);
        Tensor attention({1, config.hidden_size});
        for (std::size_t head = 0; head < config.num_attention_heads; ++head)
            for (std::size_t j = 0; j < config.head_dim; ++j)
                attention.at(0, head * config.head_dim + j) =
                    value.at(0, (head / config.query_group_size()) * config.head_dim + j);
        const auto residual = add(reference, linear(attention, weights.output_weight));
        const auto mlp_input = rms_norm(residual, weights.post_attention_norm, config.rms_norm_epsilon);
        const auto expected_product = swiglu(linear(mlp_input, weights.gate_weight), linear(mlp_input, weights.up_weight));
        reference = plain.forward(reference);
        double product_error = 0;
        encrypted = compact_native_decoder(encrypted, config, weights, profiles, runtime,
            [&](const std::string &name, const EncryptedTensor &value) {
                if (name != "mlp_swiglu") return;
                const auto actual = decrypt_tensor(value, runtime);
                for (std::size_t j = 0; j < actual.numel(); ++j)
                {
                    const double difference = std::abs(actual.data()[j] - expected_product.data()[j]);
                    if (!std::isfinite(difference)) throw std::runtime_error("nonfinite SwiGLU product");
                    product_error = std::max(product_error, difference);
                }
                if (product_error > 1e-3) throw std::runtime_error("partitioned SwiGLU product error: " + std::to_string(product_error));
            });
        const auto actual = decrypt_tensor(encrypted, runtime);
        double error = 0;
        for (std::size_t j = 0; j < actual.numel(); ++j)
        {
            const double difference = std::abs(actual.data()[j] - reference.data()[j]);
            if (!std::isfinite(difference)) throw std::runtime_error("nonfinite compact output");
            error = std::max(error, difference);
        }
        if (error > 1e-5 || encrypted.ciphertexts().front().level() != 4 ||
            runtime.native_silu_bootstrap_count() != 9 * (layer + 1))
            throw std::runtime_error("compact layer error/count/level mismatch: " + std::to_string(error));
        std::cout << "PASS compact_layer=" << layer << " max_abs_error=" << error
                  << " product_error=" << product_error
                  << " native_functional_bootstraps=" << runtime.native_silu_bootstrap_count()
                  << " mocks=false QP_bits=" << profiles.silu.total_modulus_bits()
                  << " output_level=4 positive_and_negative_tail=true\n";
    }
    runtime.set_mock_rms_norm(true);
    try { compact_native_decoder(encrypted, config, weights, profiles, runtime); }
    catch (const std::invalid_argument &) { return 0; }
    throw std::runtime_error("compact native accepted mock runtime");
}
catch (const std::exception &error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
