#include "he/functional_silu.h"
#include "he/encrypted_decoder.h"
#include "ops/plain_ops.h"

#include <algorithm>
#include <cmath>
#include <iostream>
#include <map>
#include <stdexcept>

namespace
{
using namespace qwen;
using namespace qwen::he;
void require(bool ok, const std::string &message)
{
    if (!ok) throw std::runtime_error(message);
}
template <class F> void rejected(F action)
{
    try { action(); }
    catch (const std::invalid_argument &) { return; }
    throw std::runtime_error("invalid functional SiLU input accepted");
}
double compare(const Tensor &actual, const Tensor &expected, double tolerance)
{
    require(actual.shape() == expected.shape(), "tensor shape mismatch");
    double error = 0;
    for (std::size_t j = 0; j < actual.numel(); ++j)
    {
        const double difference = std::abs(actual.data()[j] - expected.data()[j]);
        require(std::isfinite(difference), "nonfinite tensor output");
        error = std::max(error, difference);
    }
    require(error <= tolerance, "tensor error " + std::to_string(error) + " exceeded tolerance");
    return error;
}

void decoder_with_runtime(std::shared_ptr<const FunctionalSiluConfig> functional, HeRuntime &runtime);

void layout_test(const FunctionalSiluConfig &functional, bool wide, bool ring32k = false)
{
    auto config = ring32k ? functional_silu_he_config(functional)
                         : functional_silu_he_config(functional, wide ? 13 : 10, wide ? 1024 : 64);
    if (ring32k)
        require(config.log_n == 15 && config.log_slots == 14 && config.token_stride == 8192,
                "default functional SiLU is not the requested N=32768 packing");
    // Exercise partial token groups as well as the last feature chunk.
    if (!wide) config.max_tokens_per_cipher = 2;
    auto runtime = make_he_runtime(config);
    Tensor gate({wide ? 1u : 3u, wide ? 4864u : 69u});
    Tensor up(gate.shape());
    for (std::size_t j = 0; j < gate.numel(); ++j)
    {
        gate.data()[j] = .9 * functional.profile.bound * std::sin(.13 * j);
        up.data()[j] = .5 * std::cos(.17 * j);
    }
    Tensor down_weight;
    EncryptedTensor encrypted_gate, encrypted_up;
    if (wide)
    {
        // Full real Qwen2.5 matrix SHAPES using synthetic sparse weights.
        // Exercise the EXISTING BSGS linear implementation on both sides of
        // the native activation, without an intermediate decrypt/re-encrypt.
        Tensor hidden({1, 896}), gate_weight({4864, 896}), up_weight({4864, 896});
        down_weight = Tensor({896, 4864});
        for (std::size_t j = 0; j < 896; ++j) hidden.at(0, j) = .25 * std::sin(.13 * j);
        for (std::size_t j = 0; j < 4864; ++j)
        {
            gate_weight.at(j, j % 896) = 3.6 * functional.profile.bound;
            up_weight.at(j, j % 896) = .5 * std::cos(.17 * j);
            down_weight.at(j % 896, j) = .1 / (1 + j / 896);
        }
        gate = linear(hidden, gate_weight);
        up = linear(hidden, up_weight);
        const auto encrypted_hidden = encrypt_tensor(hidden, runtime);
        {
            auto encoded = encode_linear_at(gate_weight, encrypted_hidden.cipher(0, 0), runtime);
            encrypted_gate = encrypted_linear(encrypted_hidden, encoded, nullptr, runtime);
        }
        {
            auto encoded = encode_linear_at(up_weight, encrypted_hidden.cipher(0, 0), runtime);
            encrypted_up = encrypted_linear(encrypted_hidden, encoded, nullptr, runtime);
        }
    }
    else
    {
        encrypted_gate = encrypt_tensor(gate, runtime);
        encrypted_up = encrypt_tensor(up, runtime);
    }
    const auto expected = multiply(silu(gate), up);
    const auto &layout = encrypted_gate.layout();
    if (ring32k) require(layout.cipher_count() == 1, "4864 FFN coordinates did not fit one ciphertext");
    // Deliberately fill every invalid slot with an out-of-domain value.
    // The adapter must remove it before native bootstrap and clear the result.
    auto valid = pack_tensor(Tensor(gate.shape(), std::vector<double>(gate.numel(), 1)), layout);
    for (std::size_t k = 0; k < valid.size(); ++k)
    {
        std::vector<double> dirty(layout.slot_count);
        for (std::size_t j = 0; j < dirty.size(); ++j)
            if (valid[k][j] == 0) dirty[j] = 1000;
        auto &cipher = encrypted_gate.ciphertexts()[k];
        poseidon::Plaintext plain;
        runtime.encoder.encode(dirty, cipher.parms_id(), cipher.scale(), plain);
        runtime.evaluator->add_plain(cipher, plain, cipher);
    }
    // No decrypt-reencrypt refresh is called anywhere on this FFN path.
    const auto activated = encrypted_functional_silu(encrypted_gate, functional, runtime);
    const auto product = encrypted_multiply(activated, encrypted_up, runtime);
    const double error = compare(decrypt_tensor(product, runtime), expected, 5e-5);
    double down_error = 0;
    if (wide)
    {
        const auto encoded = encode_linear_at(down_weight, product.cipher(0, 0), runtime);
        const auto down = encrypted_linear(product, encoded, nullptr, runtime);
        down_error = compare(decrypt_tensor(down, runtime), linear(expected, down_weight), 5e-5);
    }
    double tail_error = 0;
    for (std::size_t k = 0; k < activated.ciphertexts().size(); ++k)
    {
        poseidon::Plaintext plain;
        runtime.decryptor.decrypt(activated.ciphertexts()[k], plain);
        std::vector<std::complex<double>> decoded;
        runtime.encoder.decode(plain, decoded);
        for (std::size_t j = 0; j < decoded.size(); ++j)
        {
            require(std::isfinite(std::abs(decoded[j])), "nonfinite padding");
            if (!valid[k][j]) tail_error = std::max(tail_error, std::abs(decoded[j]));
        }
    }
    require(tail_error < 1e-5, "functional SiLU padding not cleared");
    require(runtime.native_silu_bootstrap_count() == encrypted_gate.ciphertexts().size(),
            "native bootstrap count mismatch");
    auto &first = runtime.prepared_silu_bootstrap(functional.profile, functional.plan);
    auto copy = functional.profile;
    auto &second = runtime.prepared_silu_bootstrap(copy, functional.plan);
    require(&first == &second, "identical fits did not reuse the prepared matrices");
    runtime.set_mock_silu(true);
    rejected([&] { encrypted_functional_silu(encrypted_gate, functional, runtime); });
    runtime.set_mock_silu(false);
    auto insufficient = encrypted_drop_to_level(encrypted_gate, 1, runtime);
    const auto before = runtime.native_silu_bootstrap_count();
    rejected([&] { encrypted_functional_silu(insufficient, functional, runtime); });
    require(before == runtime.native_silu_bootstrap_count(), "invalid input executed native bootstrap");
    std::cout << "PASS mode=" << (ring32k ? "qwen25_width_n32768" : wide ? "qwen25_width" : "packed_dirty_padding")
              << " N=" << (std::size_t(1) << config.log_n) << " slots=" << config.slot_count()
              << " stride=" << config.token_stride << " Q_count=" << config.log_q.size()
              << " QP_bits=" << functional.total_modulus_bits()
              << " features=" << layout.features << " ciphers=" << layout.cipher_count()
              << " native_silu_calls=" << before << " max_error=" << error
              << " padding_error=" << tail_error << " down_error=" << down_error
              << " full_width_ffn=" << wide << " native_silu_decrypt_reencrypt=false\n";
    if (ring32k)
        decoder_with_runtime(std::make_shared<const FunctionalSiluConfig>(functional), runtime);
}

void decoder_with_runtime(std::shared_ptr<const FunctionalSiluConfig> functional, HeRuntime &runtime)
{
    const auto initial_calls = runtime.native_silu_bootstrap_count();
    const auto config = demo_config();
    const auto weights = make_demo_layer_weights(config, 17);
    const auto input = make_demo_hidden_states(2, config);
    EncryptedDecoderApproximationConfig approximation{
        {0.05, 0.25, 32}, {0.05, 0.25, 32},
        {{2.0}, {-2.0, 0.1, 16}, {0.75, 2.25, 16}}, {-2.0, 2.0, 16}};
    set_decoder_bootstrap_schedule(approximation, RefreshMode::debug_bootstrap);
    approximation.functional_silu = functional;
    std::map<std::string, Tensor> reference;
    const auto plain = approximate_decoder_layer(input, weights, config, approximation, 0,
        [&](const std::string &name, const Tensor &value) { reference[name] = value; });
    const auto encrypted = encrypt_tensor(input, runtime);
    double maximum = 0;
    bool silu_seen = false, down_seen = false;
    const auto output = encrypted_decoder_layer(encrypted, weights, config, approximation, 0, runtime,
        [&](const std::string &name, const EncryptedTensor &value) {
            maximum = std::max(maximum, compare(decrypt_tensor(value, runtime), reference.at(name), 3e-3));
            if (name == "mlp_silu")
            {
                silu_seen = true;
                require(runtime.native_silu_bootstrap_count() == initial_calls + 2, "decoder bypassed native SiLU");
                require(value.cipher(0, 0).level() == functional->plan.output_level() - 1,
                        "decoder fused activation level mismatch");
            }
            down_seen |= name == "mlp_output";
        });
    const double error = compare(decrypt_tensor(output, runtime), plain, 3e-3);
    require(silu_seen && down_seen, "decoder trace did not pass through native SiLU and down projection");
    std::cout << "PASS mode=existing_decoder N=" << (std::size_t(1) << runtime.config().log_n)
              << " native_silu_calls=" << runtime.native_silu_bootstrap_count() - initial_calls
              << " output_error=" << error << " max_stage_error=" << maximum
              << " other_refresh=decrypt_reencrypt\n";
}

void decoder_test(std::shared_ptr<const FunctionalSiluConfig> functional)
{
    auto runtime = make_he_runtime(functional_silu_he_config(*functional, 10, 16));
    decoder_with_runtime(functional, runtime);
}

void compatibility_test(const FunctionalSiluConfig &functional)
{
    auto runtime = make_he_runtime(functional_silu_he_config(functional, 10, 64));
    const auto size = runtime.config().slot_count();
    std::vector<double> input(size);
    std::vector<int> first, second;
    for (std::size_t j = 0; j < size; ++j)
    {
        input[j] = .8 * std::sin(.13 * j);
        (j < size / 2 ? first : second).push_back(j);
    }
    poseidon::Polynomial a({{1,0},{.5,0},{.25,0},{.1,0}}, .05, .25, 3, poseidon::Chebyshev);
    poseidon::Polynomial b({{-1,0},{.2,0},{0,0},{-.2,0}}, .05, .25, 3, poseidon::Chebyshev);
    poseidon::PolynomialVector profiles({a,b}, {first,second});
    const auto encrypted = encrypt_slots(input, runtime);
    poseidon::Ciphertext result;
    runtime.evaluator->evaluate_poly_vector(encrypted, result, profiles, runtime.scale(),
                                           runtime.relin_keys, runtime.encoder);
    const auto values = decrypt_slots(result, runtime);
    double maximum = 0;
    for (std::size_t j = 0; j < size; ++j)
    {
        const double x = input[j], t2 = 2*x*x-1, t3 = 4*x*x*x-3*x;
        const double expected = j < size/2 ? 1+.5*x+.25*t2+.1*t3 : -1+.2*x-.2*t3;
        require(std::isfinite(values[j]), "nonfinite indexed polynomial");
        maximum = std::max(maximum, std::abs(values[j]-expected));
    }
    require(maximum < 1e-5, "indexed polynomial compatibility error=" + std::to_string(maximum));
    profiles.index()[0][0] = -1;
    rejected([&] { runtime.evaluator->evaluate_poly_vector(encrypted, result, profiles,
        runtime.scale(), runtime.relin_keys, runtime.encoder); });
    std::cout << "PASS mode=indexed_polynomial_compatibility max_error=" << maximum << '\n';
}
}

int main(int argc, char **argv) try
{
    std::cout << std::unitbuf;
    require(argc == 3, "usage: qwen_functional_silu_tests PROFILE layout|width|width32k|decoder|compat");
    const auto functional = qwen::he::load_functional_silu(argv[1]);
    require(functional->total_modulus_bits() <= 881, "functional SiLU exceeded Q+P budget");
    auto boundary = *functional;
    boundary.special_modulus_bits += 881 - boundary.total_modulus_bits();
    boundary.validate();
    require(boundary.total_modulus_bits() == 881, "881-bit boundary was not accepted");
    ++boundary.special_modulus_bits;
    rejected([&] { boundary.validate(); });
    auto oversized = *functional;
    oversized.plan.extra_output_levels += 4;
    rejected([&] { oversized.validate(); });
    oversized = *functional;
    oversized.special_modulus_bits = 60;
    rejected([&] { oversized.validate(); });
    const auto polynomial = qwen::he::make_inverse_sqrt_polynomial({.05, .25, 32});
    require(polynomial.a() == .05 && polynomial.b() == .25,
            "fractional polynomial domain was truncated");
    const auto rsqrt = qwen::he::evaluate_chebyshev_plain(.1, polynomial);
    require(std::isfinite(rsqrt) && std::abs(rsqrt - 1 / std::sqrt(.1)) < 1e-5,
            "fractional-domain RMSNorm reference is invalid");
    const std::string mode = argv[2];
    if (mode == "decoder") decoder_test(functional);
    else if (mode == "compat") compatibility_test(*functional);
    else if (mode == "width32k") layout_test(*functional, true, true);
    else if (mode == "width" || mode == "layout") layout_test(*functional, mode == "width");
    else throw std::invalid_argument("unknown test mode");
    return 0;
}
catch (const std::exception &error)
{
    std::cerr << "FAIL: " << error.what() << '\n';
    return 1;
}
