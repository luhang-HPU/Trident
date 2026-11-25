#include "plan.h"
#include "sparse_encapsulation.h"
#include "poseidon/factory/poseidon_factory.h"
#include <stdexcept>

using namespace poseidon;
PoseidonRuntime::PoseidonRuntime(PoseidonContext ctx,std::unique_ptr<EvaluatorCkksBase> eva,
    PublicKey pk,SecretKey sk,RelinKeys rk,GaloisKeys gk,BootstrapConfig bootstrap,double scale_value)
    :context(std::move(ctx)),evaluator(std::move(eva)),encoder(context),public_key(std::move(pk)),
     secret_key(std::move(sk)),relin_keys(std::move(rk)),galois_keys(std::move(gk)),
     encryptor(context,public_key),decryptor(context,secret_key),bootstrap_config(std::move(bootstrap)),
     scale(scale_value),slot_count(static_cast<int>(encoder.slot_count())) {}

namespace trident::neujeans {
void TwoLevelPlan::validate() const {
    if(carrier_degree!=23||carrier_bound!=12||cts_bsgs_log_ratio>4||bound!=1||application_scale!=std::exp2(38))
        throw std::invalid_argument("unsupported two-level bootstrap profile");
}
PoseidonRuntime make_two_level_runtime(unsigned log_n) {
    PoseidonFactory::get_instance()->set_device_type(DEVICE_SOFTWARE);
    ParametersLiteral parameters(CKKS,log_n,log_n-1,38,0,0,0,{}, {},
        log_n==15?sec_level_type::tc128:sec_level_type::none);
    const auto q=TwoLevelPlan::q_bits(),p=TwoLevelPlan::p_bits();
    if((q.size()+p.size()-1)/p.size()!=4)throw std::logic_error("two-level dnum mismatch");
    parameters.set_log_modulus(q,p);
    auto context=PoseidonFactory::get_instance()->create_poseidon_context(parameters);
    auto evaluator=PoseidonFactory::get_instance()->create_ckks_evaluator(context);
    KeyGenerator generator(context,sample_main_ternary_key(context));
    PublicKey public_key;generator.create_public_key(public_key);
    RelinKeys relin;generator.create_relin_keys(relin);
    return PoseidonRuntime(context,std::move(evaluator),std::move(public_key),generator.secret_key(),
        std::move(relin),GaloisKeys{},BootstrapConfig{},std::exp2(38));
}
}
