#include "bootstrap.h"
#include "sparse_encapsulation.h"
#include "parameter_plan.h"

#include "poseidon/factory/poseidon_factory.h"
#include "poseidon/parameters_literal.h"

#include <stdexcept>
#include <utility>

using namespace poseidon;

PoseidonRuntime make_poseidon_runtime(const trident::FunctionalBootstrapPlan &plan)
{
    namespace profile = trident::resnet20;
    const auto q_bits = plan.modulus_bits();
    if (q_bits.size() != plan.max_level() + 1 || plan.output_level() != 3)
        throw std::invalid_argument("invalid ResNet20 Q20 bootstrap schedule");
    ParametersLiteral ckks_param_literal{
        CKKS, profile::log_n, profile::log_n - 1, profile::application_scale_bits,
        0, 0, 0, {}, {}, sec_level_type::tc128};
    ckks_param_literal.set_log_modulus(q_bits, profile::p_bits());
    ckks_param_literal.set_adaptive_dnum();

    PoseidonFactory::get_instance()->set_device_type(DEVICE_SOFTWARE);
    auto context = PoseidonFactory::get_instance()->create_poseidon_context(ckks_param_literal);
    auto evaluator = PoseidonFactory::get_instance()->create_ckks_evaluator(context);

    KeyGenerator keygen(context,sample_main_ternary_key(context));
    PublicKey public_key;
    keygen.create_public_key(public_key);

    RelinKeys relin_keys;
    keygen.create_relin_keys(relin_keys);

    return PoseidonRuntime(std::move(context), std::move(evaluator), std::move(public_key),
                           keygen.secret_key(), std::move(relin_keys), {}, ckks_param_literal.scale());
}
