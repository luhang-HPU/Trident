#include "bootstrap.h"

#include "poseidon/factory/poseidon_factory.h"
#include <stdexcept>

namespace trident::resnet50 {
using namespace poseidon;

std::vector<std::uint32_t> q_bits() {
    std::vector<std::uint32_t> bits{43, 34, 34, 34};
    bits.insert(bits.end(), 15, 40);
    bits.push_back(44);
    return bits;
}

PoseidonRuntime make_runtime(unsigned log_n, const std::vector<std::uint32_t> &q_chain, unsigned p_count) {
    if (log_n < 8 || log_n > 16)
        throw std::invalid_argument("unsupported ResNet50 L3 ring dimension");
    if (p_count != 2 && p_count != 5)
        throw std::invalid_argument("unsupported ResNet50 L3 P basis");
    auto *factory = PoseidonFactory::get_instance();
    factory->set_device_type(DEVICE_SOFTWARE);
    ParametersLiteral params(CKKS, log_n, log_n - 1, 40, 0, 0, 0, {}, {},
                             log_n == 15 ? sec_level_type::tc128 : sec_level_type::none);
    // N=32768 Q20 uses 789 bits. Two 46-bit primes fit the 881-bit
    // tc128 limit without changing Q.
    const std::uint32_t p_bits = p_count == 2 ? 46 : 51;
    params.set_log_modulus(q_chain, std::vector<std::uint32_t>(p_count, p_bits));
    auto context = factory->create_poseidon_context(params);
    if (context.key_switch_variant() != HYBRID)
        throw std::logic_error("unexpected ResNet50 key-switching variant");
    auto evaluator = factory->create_ckks_evaluator(context);
    KeyGenerator keys(context, sample_main_ternary_key(context));
    PublicKey public_key;
    keys.create_public_key(public_key);
    return PoseidonRuntime(std::move(context), std::move(evaluator), std::move(public_key),
                           keys.secret_key(), {}, {}, kScale);
}
} // namespace trident::resnet50
