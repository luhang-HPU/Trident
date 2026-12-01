#include "he/functional_silu.h"
#include "he/encrypted_ops.h"
#include "poseidon/util/json.h"

#include <algorithm>
#include <cmath>
#include <iostream>
#include <fstream>
#include <numeric>
#include <stdexcept>

namespace qwen::he
{

FunctionalSiluConfig::FunctionalSiluConfig()
{
    plan.working_modulus_bits = 42;
    plan.guard_first_slot = true;
}

unsigned FunctionalSiluConfig::total_modulus_bits() const
{
    const auto bits = plan.modulus_bits();
    return std::accumulate(bits.begin(), bits.end(), special_modulus_bits * special_modulus_count());
}

void FunctionalSiluConfig::validate() const
{
    profile.validate();
    plan.validate();
    if (profile.target != "silu" || profile.cosine.size() != plan.harmonic_degree || plan.output_level() < 4)
        throw std::invalid_argument("Qwen functional SiLU profile/plan mismatch");
    if (special_modulus_bits < plan.working_modulus_bits || special_modulus_bits > 60 ||
        total_modulus_bits() > modulus_budget_bits)
        throw std::invalid_argument("Qwen functional SiLU Q+P exceeds the 881-bit budget or has invalid P bits");
    if (compact_871 && (plan.harmonic_degree != 15 || plan.extra_output_levels != 0 ||
                       plan.working_modulus_bits != 41 || special_modulus_bits != 48 || total_modulus_bits() != 871))
        throw std::invalid_argument("compact871 requires degree15, work41, L4 and P=[48,48]");
    if (!compact_871 && plan.max_level() < bootstrap_output_level)
        throw std::invalid_argument("Qwen functional SiLU must retain the existing L19 refresh boundary");
}

std::shared_ptr<const FunctionalSiluConfig> load_functional_silu(
    const std::filesystem::path &path, std::size_t layer)
{
    auto config = std::make_shared<FunctionalSiluConfig>();
    const auto file = std::filesystem::is_directory(path)
        ? path / ("layer_" + std::to_string(layer) + ".json") : path;
    config->profile = poseidon::SiluBootstrapProfile::load(file);
    config->plan.harmonic_degree = config->profile.cosine.size();
    // Degree31: L4 -> mask L3 -> product L2 -> down L1, Q+P=880 bits.
    // Degree15: one extra application level preserves the L19 refresh
    // boundary while staying within 878 bits. Both use scale40.
    config->plan.extra_output_levels = config->plan.harmonic_degree == 15 ? 1 : 0;
    std::ifstream stream(file);
    const auto json = nlohmann::json::parse(stream);
    const auto variant = json.value("parameter_variant", std::string("baseline"));
    if (variant == "compact871")
    {
        config->compact_871 = true;
        config->plan.working_modulus_bits = 41;
        config->plan.extra_output_levels = 0;
    }
    else if (variant != "baseline")
        throw std::invalid_argument("unknown functional SiLU parameter variant");
    config->validate();
    return config;
}

HeConfig functional_silu_he_config(const FunctionalSiluConfig &config,
    unsigned log_n, std::size_t token_stride)
{
    config.validate();
    if (log_n < 10 || log_n > 16)
        throw std::invalid_argument("Qwen functional SiLU logN must be 10..16");
    HeConfig he;
    he.log_n = log_n;
    he.log_slots = log_n - 1;
    he.log_scale = 40;
    he.hamming_weight = 32;
    he.q0_level = 0;
    he.log_q = config.plan.modulus_bits();
    he.log_p.assign(config.special_modulus_count(), config.special_modulus_bits);
    he.functional_harmonic_degree = config.plan.harmonic_degree;
    he.functional_extra_output_levels = config.plan.extra_output_levels;
    // Qwen2.5's 4864 FFN coordinates fit one 8192-slot token block.
    // Explicit strides remain available for smaller-ring regression fixtures.
    he.token_stride = token_stride ? token_stride : std::min<std::size_t>(8192, he.slot_count());
    he.max_tokens_per_cipher = 1;
    he.production_security = false;
    he.validate();
    return he;
}

Tensor approximate_functional_silu_plain(const Tensor &input, const FunctionalSiluConfig &config)
{
    config.validate();
    Tensor output = input;
    if (!config.active_features.empty() && config.active_features.size() != input.dim(1))
        throw std::invalid_argument("functional SiLU feature partition width mismatch");
    for (std::size_t j = 0; j < output.numel(); ++j)
        output.data()[j] = config.active_features.empty() || config.active_features[j % input.dim(1)]
            ? config.profile.evaluate(input.data()[j]) : 0;
    return output;
}

EncryptedTensor encrypted_functional_silu(const EncryptedTensor &input,
    const FunctionalSiluConfig &config, HeRuntime &runtime)
{
    config.validate();
    if (runtime.mock_silu())
        throw std::invalid_argument("native functional SiLU cannot run with mock_silu enabled");
    const auto &layout = input.layout();
    layout.validate();
    if (!config.active_features.empty() && config.active_features.size() != layout.features)
        throw std::invalid_argument("functional SiLU feature partition width mismatch");
    if (layout.slot_count != runtime.config().slot_count() ||
        layout.token_stride != runtime.config().token_stride)
        throw std::invalid_argument("functional SiLU tensor/runtime layout mismatch");
    const auto &parameters = *runtime.context.parameters_literal();
    unsigned actual_bits = 0;
    for (const auto &q : parameters.q()) actual_bits += q.bit_count();
    for (const auto &p : parameters.p()) actual_bits += p.bit_count();
    if (parameters.p().size() != config.special_modulus_count() ||
        std::any_of(parameters.p().begin(), parameters.p().end(), [&](const auto &p) {
            return p.bit_count() != config.special_modulus_bits; }) ||
        actual_bits > config.modulus_budget_bits)
        throw std::invalid_argument("functional SiLU runtime Q+P violates the declared modulus budget");
    // Mask invalid tokens/features BEFORE the bootstrap: otherwise even an
    // unused dirty slot can lie outside the declared activation domain.
    const unsigned required = config.plan.transform_depth + 1;
    for (const auto &cipher : input.ciphertexts())
        if (!cipher.is_valid() || cipher.size() != 2 || !cipher.is_ntt_form() ||
            !runtime.context.crt_context()->get_context_data(cipher.parms_id()) ||
            cipher.level() < required || !std::isfinite(cipher.scale()) ||
            std::abs(cipher.scale() / runtime.scale() - 1) > 1e-4)
            throw std::invalid_argument("functional SiLU input requires scale40 and levels for mask+StC");
    std::vector<poseidon::Ciphertext> outputs;
    outputs.reserve(input.ciphertexts().size());
    for (std::size_t group = 0; group < layout.token_groups(); ++group)
        for (std::size_t chunk = 0; chunk < layout.feature_chunks(); ++chunk)
        {
            std::vector<double> mask(layout.slot_count, 0);
            const auto tokens = std::min(layout.token_capacity(), layout.tokens - group * layout.token_capacity());
            const auto features = std::min(layout.token_stride, layout.features - chunk * layout.token_stride);
            for (std::size_t token = 0; token < tokens; ++token)
                for (std::size_t feature = 0; feature < features; ++feature)
                    mask[token * layout.token_stride + feature] =
                        config.active_features.empty() || config.active_features[chunk * layout.token_stride + feature];
            auto mask_cipher = [&](const poseidon::Ciphertext &source) {
                const auto data = runtime.context.crt_context()->get_context_data(source.parms_id());
                const double scale = static_cast<double>(data->coeff_modulus().back().value());
                poseidon::Plaintext plain;
                runtime.encoder.encode(mask, source.parms_id(), scale, plain);
                poseidon::Ciphertext result;
                runtime.evaluator->multiply_plain(source, plain, result);
                runtime.evaluator->rescale_dynamic(result, result, runtime.scale());
                return result;
            };
            auto clean = mask_cipher(input.cipher(group, chunk));
            auto &prepared = runtime.prepared_silu_bootstrap(config.profile, config.plan, clean.scale());
            poseidon::Ciphertext activated;
            prepared.evaluate(clean, activated, *runtime.evaluator, runtime.relin_keys, runtime.galois_keys);
            outputs.push_back(mask_cipher(activated));
            runtime.record_native_silu_bootstrap();
        }
    if (runtime.operation_logging())
        std::cout << "activation_implementation=native_silu_bootstrap bound=" << config.profile.bound
                  << " degree=" << config.plan.harmonic_degree << " calls=" << outputs.size()
                  << " modulus_QP_bits=" << actual_bits
                  << " decrypt_reencrypt=false output_level=" << config.plan.output_level() - 1 << '\n';
    return EncryptedTensor(layout, std::move(outputs));
}

} // namespace qwen::he
