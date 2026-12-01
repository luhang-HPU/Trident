#include "he/compact_native.h"
#include "he/encrypted_ops.h"
#include "poseidon/util/json.h"

#include <chrono>
#include <fstream>
#include <iostream>
#include <set>
#include <stdexcept>

namespace qwen::he
{
namespace
{
void require_single(const EncryptedTensor &input, const HeRuntime &runtime)
{
    const auto &layout = input.layout();
    if (layout.tokens != 1 || layout.feature_chunks() != 1 ||
        layout.features >= layout.token_stride ||
        input.ciphertexts().size() != 1 || runtime.config().tokens_per_cipher() != 1 ||
        runtime.mock_silu() || runtime.mock_rms_norm() || runtime.mock_attention())
        throw std::invalid_argument("compact native graph requires one token, one feature chunk, padding and no mocks");
}

poseidon::SiluBootstrapPlan compact_plan(const HeRuntime &runtime)
{
    poseidon::SiluBootstrapPlan plan;
    plan.working_modulus_bits = runtime.config().log_q.front();
    plan.harmonic_degree = runtime.config().functional_harmonic_degree;
    plan.extra_output_levels = runtime.config().functional_extra_output_levels;
    plan.guard_first_slot = true;
    if (plan.modulus_bits() != runtime.config().log_q)
        throw std::invalid_argument("compact refresh plan differs from runtime modulus chain");
    return plan;
}

}

CompactNetworkProfiles load_compact_profiles(const std::filesystem::path &directory,
                                           const QwenConfig &config)
{
    std::ifstream stream(directory / "network.json");
    if (!stream) throw std::invalid_argument("missing compact network.json");
    const auto json = nlohmann::json::parse(stream);
    if (json.at("format") != "QWEN_COMPACT_NATIVE_V1" || json.at("input_ids").size() != 1 ||
        json.at("layers").size() != config.num_hidden_layers)
        throw std::invalid_argument("compact calibration format/model mismatch");
    const auto &model = json.at("model_config");
    if (model.at("hidden_size") != config.hidden_size ||
        model.at("intermediate_size") != config.intermediate_size ||
        model.at("num_attention_heads") != config.num_attention_heads ||
        model.at("num_key_value_heads") != config.num_key_value_heads)
        throw std::invalid_argument("compact calibration architecture mismatch");
    const auto first_silu = load_functional_silu(directory / json.at("layers").at(0).at("silu").get<std::string>());
    auto load = [&](const nlohmann::json &entry, const char *name, const char *target) {
        auto profile = poseidon::SiluBootstrapProfile::load(directory / entry.at(name).get<std::string>());
        if (profile.target != target || profile.cosine.size() != first_silu->plan.harmonic_degree)
            throw std::invalid_argument("compact profile target or degree mismatch");
        return profile;
    };
    CompactNetworkProfiles result;
    result.input_token = json.at("input_ids").at(0).get<std::size_t>();
    result.trace_directory = json.at("trace").get<std::string>();
    for (const auto &entry : json.at("layers"))
    {
        CompactLayerProfiles layer;
        layer.input_inverse = load(entry, "input_inverse", "rsqrt");
        layer.input_normalized = load(entry, "input_normalized", "identity");
        layer.attention = load(entry, "attention", "identity");
        layer.post_attention = load(entry, "post_attention", "identity");
        layer.post_inverse = load(entry, "post_inverse", "rsqrt");
        layer.post_normalized = load(entry, "post_normalized", "identity");
        layer.product = load(entry, "product", "identity");
        layer.output = load(entry, "output", "identity");
        layer.silu = *load_functional_silu(directory / entry.at("silu").get<std::string>());
        if (layer.silu.plan.modulus_bits() != first_silu->plan.modulus_bits() ||
            layer.silu.compact_871 != first_silu->compact_871)
            throw std::invalid_argument("all compact profiles must share one parameter variant");
        layer.positive_tail = entry.at("positive_tail").get<std::vector<std::size_t>>();
        layer.silu.active_features.assign(config.intermediate_size, true);
        std::set<std::size_t> seen;
        for (const char *kind : {"positive_tail", "negative_tail"})
            for (auto feature : entry.at(kind).get<std::vector<std::size_t>>())
            {
                if (feature >= config.intermediate_size || !seen.insert(feature).second)
                    throw std::invalid_argument("invalid compact SiLU feature partition");
                layer.silu.active_features[feature] = false;
            }
        layer.silu.validate();
        result.layers.push_back(std::move(layer));
    }
    result.final_inverse = load(json, "final_inverse", "rsqrt");
    result.final_normalized = load(json, "final_normalized", "identity");
    return result;
}

EncryptedTensor compact_native_refresh(const EncryptedTensor &input,
    const poseidon::SiluBootstrapProfile &profile, HeRuntime &runtime)
{
    require_single(input, runtime);
    auto &prepared = runtime.prepared_silu_bootstrap(profile, compact_plan(runtime), input.ciphertexts().front().scale());
    poseidon::Ciphertext output;
    prepared.evaluate(input.ciphertexts().front(), output, *runtime.evaluator,
                      runtime.relin_keys, runtime.galois_keys);
    runtime.record_native_silu_bootstrap();
    return EncryptedTensor(input.layout(), {std::move(output)});
}

EncryptedTensor compact_native_rmsnorm(const EncryptedTensor &input,
    const Tensor &weight, double epsilon,
    const poseidon::SiluBootstrapProfile &inverse,
    const poseidon::SiluBootstrapProfile &normalized, HeRuntime &runtime,
    const CompactObserver &observer)
{
    require_single(input, runtime);
    if (inverse.target != "rsqrt" || normalized.target != "identity" ||
        weight.rank() != 1 || weight.numel() != input.layout().features || epsilon <= 0)
        throw std::invalid_argument("compact RMSNorm profile/weight mismatch");
    auto source = encrypted_drop_to_level(input, 4, runtime);
    // Form the square without rescaling its small coordinates separately.
    // Carry 16 extra precision bits in the variance, using the SAME two
    // application primes and L2 input boundary as the original graph. The
    // functional bootstrap consumes the actual input scale in its StC gain.
    const auto &original = source.ciphertexts().front();
    poseidon::Ciphertext square;
    runtime.evaluator->multiply_relin_dynamic(original, original, square, runtime.relin_keys);
    Tensor mean_mask({1, source.layout().features}, std::vector<double>(
        source.layout().features, 1.0 / source.layout().features));
    const auto packed_mask = pack_tensor(mean_mask, source.layout()).front();
    const auto data = runtime.context.crt_context()->get_context_data(square.parms_id());
    const auto &moduli = data->coeff_modulus();
    const double variance_scale = runtime.scale() * 65536.;
    const double mask_scale = static_cast<double>(moduli.back().value()) *
        static_cast<double>(moduli[moduli.size() - 2].value()) * variance_scale / square.scale();
    poseidon::Plaintext mask;
    runtime.encoder.encode(packed_mask, square.parms_id(), mask_scale, mask);
    poseidon::Ciphertext masked;
    runtime.evaluator->multiply_plain(square, mask, masked);
    // Padding is bounded refresh noise, not arbitrary unbounded payloads.
    // Both rescalings occur after the complete mean has been accumulated.
    auto sum = reduce_sum_slots(masked, source.layout().token_stride, runtime);
    runtime.evaluator->rescale(sum, sum);
    runtime.evaluator->rescale(sum, sum);
    runtime.evaluator->add_const(sum, epsilon, sum, runtime.encoder);
    if (observer) observer("variance", EncryptedTensor(source.layout(), {sum}));
    auto reciprocal = compact_native_refresh(EncryptedTensor(source.layout(), {std::move(sum)}), inverse, runtime);
    if (observer) observer("inverse", reciprocal);
    auto product = encrypted_multiply(source, reciprocal, runtime);
    auto weighted = encrypted_multiply_plain(product, weight.reshape({1, weight.numel()}), runtime);
    if (observer) observer("weighted", weighted);
    return compact_native_refresh(weighted, normalized, runtime);
}

EncryptedTensor compact_native_decoder(const EncryptedTensor &input,
    const QwenConfig &config, const DecoderLayerWeights &weights,
    const CompactLayerProfiles &profiles, HeRuntime &runtime,
    const CompactObserver &observer)
{
    require_single(input, runtime);
    weights.validate(config);
    auto stage = [&](const char *name, auto operation) {
        std::cout << "operation=" << runtime.operation_context() << '.' << name << " event=start\n";
        const auto start = std::chrono::steady_clock::now();
        auto output = operation();
        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
        std::cout << "operation=" << runtime.operation_context() << '.' << name << " event=end duration_ms=" << ms
                  << " level=" << output.ciphertexts().front().level() << '\n';
        if (observer) observer(name, output);
        return output;
    };
    auto linear = [&](const EncryptedTensor &source, const Tensor &weight, const Tensor *bias = nullptr) {
        auto encoded = encode_linear_at(weight, source.ciphertexts().front(), runtime);
        return encrypted_linear(source, encoded, bias && !bias->empty() ? bias : nullptr, runtime);
    };
    auto source = encrypted_drop_to_level(input, 4, runtime);
    auto normalized = stage("input_rmsnorm", [&] {
        return compact_native_rmsnorm(source, weights.input_norm, config.rms_norm_epsilon,
                                     profiles.input_inverse, profiles.input_normalized, runtime);
    });
    // Compute the original Q/K projections and RoPE even though the sole
    // causal attention probability is exactly one for a one-token prefill.
    auto query = stage("query_projection", [&] { return linear(normalized, weights.query_weight, &weights.query_bias); });
    auto key = stage("key_projection", [&] { return linear(normalized, weights.key_weight, &weights.key_bias); });
    auto value = stage("value_projection", [&] { return linear(normalized, weights.value_weight, &weights.value_bias); });
    query = stage("query_rope", [&] { return encrypted_rope(query, config.num_attention_heads, config.head_dim, 0, config.rope_theta, runtime); });
    key = stage("key_rope", [&] { return encrypted_rope(key, config.num_key_value_heads, config.head_dim, 0, config.rope_theta, runtime); });
    auto attention = stage("attention", [&] {
        Tensor repeat({config.hidden_size, config.num_key_value_heads * config.head_dim});
        for (std::size_t head = 0; head < config.num_attention_heads; ++head)
            for (std::size_t j = 0; j < config.head_dim; ++j)
                repeat.at(head * config.head_dim + j, (head / config.query_group_size()) * config.head_dim + j) = 1;
        return compact_native_refresh(linear(value, repeat), profiles.attention, runtime);
    });
    auto projected = stage("attention_output", [&] { return linear(attention, weights.output_weight); });
    auto residual = stage("post_attention_residual", [&] {
        return compact_native_refresh(encrypted_add(source, projected, runtime), profiles.post_attention, runtime);
    });
    auto mlp_input = stage("post_attention_rmsnorm", [&] {
        return compact_native_rmsnorm(residual, weights.post_attention_norm, config.rms_norm_epsilon,
                                     profiles.post_inverse, profiles.post_normalized, runtime);
    });
    auto gate = stage("mlp_gate", [&] { return linear(mlp_input, weights.gate_weight); });
    auto up = stage("mlp_up", [&] { return linear(mlp_input, weights.up_weight); });
    auto activated = stage("mlp_silu", [&] { return encrypted_functional_silu(gate, profiles.silu, runtime); });
    auto product = stage("mlp_swiglu", [&] {
        auto result = encrypted_multiply(activated, up, runtime);
        if (!profiles.positive_tail.empty())
        {
            // Public saturated coordinates use SiLU(x) ~= x. Masking rows
            // of the original up projection keeps this product at L2.
            Tensor tail_weight(weights.up_weight.shape());
            for (auto row : profiles.positive_tail)
                for (std::size_t col = 0; col < config.hidden_size; ++col)
                    tail_weight.at(row, col) = weights.up_weight.at(row, col);
            result = encrypted_add(result, encrypted_multiply(gate, linear(mlp_input, tail_weight), runtime), runtime);
        }
        return compact_native_refresh(result, profiles.product, runtime);
    });
    auto down = stage("mlp_output", [&] { return linear(product, weights.down_weight); });
    return stage("output", [&] {
        return compact_native_refresh(encrypted_add(residual, down, runtime), profiles.output, runtime);
    });
}

} // namespace qwen::he
