#include "he/compact_native.h"
#include "he/encrypted_ops.h"
#include "ops/plain_ops.h"
#include "poseidon/util/json.h"

#include <algorithm>
#include <cmath>
#include <fstream>
#include <iostream>
#include <stdexcept>

namespace
{
double compare(const qwen::Tensor &actual, const qwen::Tensor &expected, std::size_t *worst = nullptr)
{
    if (actual.shape() != expected.shape()) throw std::runtime_error("precision test shape mismatch");
    double result = 0;
    for (std::size_t i = 0; i < actual.numel(); ++i)
    {
        const auto difference = std::abs(actual.data()[i] - expected.data()[i]);
        if (!std::isfinite(difference)) throw std::runtime_error("nonfinite precision result");
        if (difference > result) { result = difference; if (worst) *worst = i; }
    }
    return result;
}
}

int main(int argc, char **argv) try
{
    using namespace qwen;
    using namespace qwen::he;
    if (argc != 6 && argc != 7) throw std::invalid_argument("usage: qwen_precision_tests SILU IDENTITY_LARGE IDENTITY_SMALL RSQRT logN [rms-only]");
    const bool rms_only = argc == 7 && std::string(argv[6]) == "rms-only";
    std::cout << std::unitbuf;
    auto silu = load_functional_silu(argv[1]);
    const auto identity = poseidon::SiluBootstrapProfile::load(argv[2]);
    const auto small = poseidon::SiluBootstrapProfile::load(argv[3]);
    const auto inverse = poseidon::SiluBootstrapProfile::load(argv[4]);
    const unsigned log_n = std::stoul(argv[5]);
    auto runtime = make_he_runtime(functional_silu_he_config(*silu, log_n));
    const std::size_t width = std::min<std::size_t>(896, runtime.config().token_stride - 1);
    Tensor x({1, width}), y({1, width});
    for (std::size_t i = 0; i < width; ++i)
    {
        x.at(0, i) = .4 * std::sin(.13 * i);
        y.at(0, i) = .7 * std::cos(.17 * i);
    }
    x.at(0, 0) = 1.4141116406682592;
    x.at(0, width - 1) = 42;
    y.at(0, width - 1) = -41;
    auto a = encrypted_drop_to_level(encrypt_tensor(x, runtime), 3, runtime);
    auto b = encrypted_drop_to_level(encrypt_tensor(y, runtime), 3, runtime);
    const auto expected = multiply(x, y);
    auto product = encrypted_multiply(a, b, runtime);
    const auto data = runtime.context.crt_context()->get_context_data(a.ciphertexts().front().parms_id());
    const auto actual_scale = a.ciphertexts().front().scale() * b.ciphertexts().front().scale() /
        static_cast<double>(data->coeff_modulus().back().value());
    if (std::abs(product.ciphertexts().front().scale() / actual_scale - 1) > 1e-14)
        throw std::runtime_error("ciphertext multiplication relabelled its real scale");
    double error = compare(decrypt_tensor(product, runtime), expected);
    if (error > 5e-5) throw std::runtime_error("ciphertext product precision: " + std::to_string(error));
    std::cout << "PASS product_max_abs=" << error << " value_max=1722 real_scale_ratio="
              << product.ciphertexts().front().scale() / runtime.scale() << " level=2\n";

    // Check real-scale normalization and repeated refreshes on one continuous
    // ciphertext, including logical feature zero and a large final feature.
    auto current = product;
    for (unsigned repeat = 0; repeat < (rms_only ? 0u : 5u); ++repeat)
    {
        current = compact_native_refresh(current, identity, runtime);
        std::size_t worst = 0;
        error = compare(decrypt_tensor(current, runtime), expected, &worst);
        if (error > 2e-3) throw std::runtime_error("large identity refresh precision: " + std::to_string(error));
        std::cout << "PASS guarded_identity_repeat=" << repeat << " max_abs=" << error
                  << " worst_feature=" << worst
                  << " logical_feature_zero_included=true level=" << current.ciphertexts().front().level() << '\n';
    }

    // Padding corruption must be excluded by the fused mean mask. There is
    // no extra application level available to mask after forming variance.
    Tensor norm_input({1, width}), weight({width});
    std::fill(weight.data().begin(), weight.data().end(), 1.);
    for (std::size_t i = 0; i < width; ++i)
        norm_input.data()[i] = std::sqrt(inverse.center - 1e-6) * (i % 2 ? -1 : 1);
    norm_input.at(0, 0) *= 2; // Logical feature zero must still enter the variance.
    auto encrypted = encrypted_drop_to_level(encrypt_tensor(norm_input, runtime), 4, runtime);
    std::vector<double> dirty(runtime.config().slot_count(), 0.);
    // The compact graph's reserved slot contains refresh noise. A bound of
    // one already exceeds its observed magnitude by orders of magnitude;
    // CKKS masks are approximate and do not clear arbitrary unbounded data.
    dirty.back() = 1.;
    poseidon::Plaintext padding;
    auto &source = encrypted.ciphertexts().front();
    runtime.encoder.encode(dirty, source.parms_id(), source.scale(), padding);
    runtime.evaluator->add_plain(source, padding, source);
    double variance = 1e-6;
    for (const auto value : norm_input.data()) variance += value * value / width;
    auto diagnostic = [&](const std::string &name, const EncryptedTensor &tensor) {
        Tensor reference({1, width});
        for (std::size_t i = 0; i < width; ++i)
            reference.data()[i] = name == "variance" ? variance : name == "inverse" ?
                1. / std::sqrt(variance) : norm_input.data()[i] / std::sqrt(variance);
        std::size_t worst = 0;
        const auto observed = decrypt_tensor(tensor, runtime);
        std::cout << "diagnostic stage=" << name << " max_abs=" << compare(observed, reference, &worst)
                  << " worst_feature=" << worst << " first=" << observed.data()[0]
                  << " expected_first=" << reference.data()[0] << '\n';
    };
    auto normalized = compact_native_rmsnorm(encrypted, weight, 1e-6, inverse, small, runtime, diagnostic);
    error = compare(decrypt_tensor(normalized, runtime), rms_norm(norm_input, weight, 1e-6));
    if (error > 1e-4) throw std::runtime_error("padding-safe RMSNorm precision: " + std::to_string(error));
    std::cout << "PASS padding_safe_rmsnorm max_abs=" << error << " dirty_padding=1 QP_bits=880 N="
              << (std::size_t(1) << log_n) << '\n';
    return 0;
}
catch (const std::exception &error)
{
    std::cerr << "precision test failed: " << error.what() << '\n';
    return 1;
}
