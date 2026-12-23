#include "bootstrap.h"

#include "poseidon/factory/poseidon_factory.h"
#include <stdexcept>

namespace trident::resnet18 {
using namespace poseidon;

std::vector<std::uint32_t> q_bits() {
    std::vector<std::uint32_t> bits{39, 35, 35, 35};
    bits.insert(bits.end(), 13, 38);
    bits.insert(bits.end(), 3, 44);
    return bits;
}

std::vector<std::uint32_t> p_bits(unsigned log_n) {
    return std::vector<std::uint32_t>(log_n == 16 ? 5 : 2, 49);
}

PoseidonRuntime make_runtime(unsigned log_n, unsigned fixture_p_count,
                             const std::vector<std::uint32_t> &q_chain) {
    if (log_n < 8 || log_n > 16)
        throw std::invalid_argument("unsupported ResNet18 L3 ring dimension");
    auto special_bits = p_bits(log_n);
    if (fixture_p_count) {
        if (log_n >= 15 || (fixture_p_count != 2 && fixture_p_count != 5))
            throw std::invalid_argument("invalid small-ring fixture P basis");
        special_bits.assign(fixture_p_count, 49);
    }
    auto *factory = PoseidonFactory::get_instance();
    factory->set_device_type(DEVICE_SOFTWARE);
    // The core's standard-bound table ends at N=32768. Use the fixed Q/P
    // lists above for N=65536, as in the original compact profile.
    ParametersLiteral params(CKKS, log_n, log_n - 1, 35, 0, 0, 0, {}, {},
                             log_n == 15 ? sec_level_type::tc128 : sec_level_type::none);
    params.set_log_modulus(q_chain, special_bits);
    auto context = factory->create_poseidon_context(params);
    if (context.key_switch_variant() != HYBRID)
        throw std::logic_error("ResNet18 L3 requires HYBRID");
    auto evaluator = factory->create_ckks_evaluator(context);
    KeyGenerator keys(context, sample_main_ternary_key(context));
    PublicKey public_key;
    keys.create_public_key(public_key);
    return PoseidonRuntime(std::move(context), std::move(evaluator), std::move(public_key),
                           keys.secret_key(), {}, {}, kScale);
}
} // namespace trident::resnet18
