#include "sparse_encapsulation.h"
#include "poseidon/key/keyswitch_hybrid.h"
#include "poseidon/basics/randomtostd.h"
#include "poseidon/basics/util/ntt.h"
#include "poseidon/basics/util/rlwe.h"
#include "poseidon/basics/util/polyarithsmallmod.h"
#include <algorithm>
#include <random>
#include <stdexcept>

using namespace poseidon;
using namespace poseidon::util;

namespace {
SecretKey sample_key(const PoseidonContext &context, bool dense) {
    const auto data = context.crt_context()->key_context_data();
    const auto &moduli = data->coeff_modulus();
    const auto n = data->parms().degree();
    SecretKey key;
    key.data().resize(context, data->parms().parms_id(), n * moduli.size());
    if (dense)
        sample_poly_ternary(context.random_generator()->create(), context, data->parms().parms_id(),
                            key.data().data());
    else {
        std::fill_n(key.data().data(), n * moduli.size(), std::uint64_t{0});
        RandomToStandardAdapter engine(context.random_generator()->create());
        std::uniform_int_distribution<std::size_t> position(0, n - 1);
        std::uniform_int_distribution<int> sign(0, 1);
        std::vector<bool> used(n, false);
        for (unsigned count = 0; count < 32;) {
            const auto index = position(engine);
            if (used[index])
                continue;
            used[index] = true;
            ++count;
            const bool negative = sign(engine) != 0;
            for (std::size_t j = 0; j < moduli.size(); ++j)
                key.data().data()[j * n + index] = negative ? moduli[j].value() - 1 : 1;
        }
    }
    RNSIter coefficients(key.data().data(), n);
    ntt_negacyclic_harvey(coefficients, moduli.size(), context.crt_context()->small_ntt_tables());
    key.parms_id() = data->parms().parms_id();
    return key;
}
} // namespace

SecretKey sample_main_ternary_key(const PoseidonContext &context) {
    return sample_key(context, true);
}

SparseEncapsulation::SparseEncapsulation(const PoseidonContext &context, const SecretKey &main)
    : context_(context) {
    auto sparse = sample_key(context, false);
    const auto low = context.crt_context()->last_context_data();
    if (low->parms().q().size() != 1)
        throw std::invalid_argument("encapsulation requires a single q0");
    const auto q = low->parms().q().front();
    const auto n = low->parms().degree();
    const unsigned digits = (q.bit_count() + gadget_bits_ - 1) / gadget_bits_ + 1;
    std::uint64_t power = 1;
    std::vector<std::uint64_t> message(n);
    for (unsigned j = 0; j < digits; ++j) {
        Ciphertext key;
        encrypt_zero_symmetric(sparse, context, low->parms().parms_id(), true, false, key);
        multiply_poly_scalar_coeffmod(main.data().data(), n, power, q, message.data());
        add_poly_coeffmod(key.data(0), message.data(), n, q, key.data(0));
        low_keys_.push_back(std::move(key));
        power = multiply_uint_mod(power, std::uint64_t{1} << gadget_bits_, q);
    }
    KeyGenerator generator(context, main);
    return_key_ = generator.create_switch_key(sparse, main);
    // The sparse secret is not retained by the runtime or exposed in high-Q keys.
}

unsigned SparseEncapsulation::low_key_modulus_bits() const {
    return context_.parameters_literal()->q().front().bit_count();
}

Ciphertext SparseEncapsulation::to_ephemeral(const Ciphertext &input) const {
    if (input.size() != 2 || !input.is_ntt_form() || input.level() != 0 ||
        input.parms_id() != context_.crt_context()->last_parms_id())
        throw std::invalid_argument("encapsulation must run at q0 after StC");
    const auto data = context_.crt_context()->last_context_data();
    const auto q = data->parms().q().front();
    const auto n = data->parms().degree();
    std::vector<std::uint64_t> coefficient(input.data(1), input.data(1) + n);
    inverse_ntt_negacyclic_harvey(coefficient.data(),
                                  context_.crt_context()->small_ntt_tables()[0]);
    std::vector<std::int64_t> carry(n);
    for (std::size_t i = 0; i < n; ++i)
        carry[i] = coefficient[i] > q.value() / 2 ? static_cast<std::int64_t>(coefficient[i]) -
                                                        static_cast<std::int64_t>(q.value())
                                                  : coefficient[i];
    Ciphertext output = input;
    std::fill_n(output.data(1), n, std::uint64_t{0});
    std::vector<std::uint64_t> digit(n), product(n);
    const auto base = std::int64_t{1} << gadget_bits_;
    for (std::size_t j = 0; j < low_keys_.size(); ++j) {
        for (std::size_t i = 0; i < n; ++i) {
            auto remainder = carry[i] % base;
            if (remainder < -base / 2)
                remainder += base;
            if (remainder >= base / 2)
                remainder -= base;
            carry[i] = (carry[i] - remainder) / base;
            digit[i] =
                remainder < 0 ? q.value() - static_cast<std::uint64_t>(-remainder) : remainder;
        }
        ntt_negacyclic_harvey(digit.data(), context_.crt_context()->small_ntt_tables()[0]);
        for (unsigned part = 0; part < 2; ++part) {
            dyadic_product_coeffmod(digit.data(), low_keys_[j].data(part), n, q, product.data());
            add_poly_coeffmod(output.data(part), product.data(), n, q, output.data(part));
        }
    }
    if (std::any_of(carry.begin(), carry.end(), [](auto x) { return x != 0; }))
        throw std::runtime_error("q0 gadget decomposition overflow");
    return output;
}

Ciphertext SparseEncapsulation::to_main(const Ciphertext &input) const {
    if (input.size() != 2 || !input.is_ntt_form() ||
        input.level() != context_.parameters_literal()->q().size() - 1)
        throw std::invalid_argument("decapsulation must run immediately after ModRaise");
    Ciphertext output;
    if (context_.key_switch_variant() == HYBRID)
        KSwitchHybrid(context_).switch_key(input, return_key_, output);
    else
        KSwitchBV(context_).switch_key(input, return_key_, output);
    return output;
}
