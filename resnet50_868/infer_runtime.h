#pragma once

#include "infer_config.h"

#include "poseidon/ckks_encoder.h"
#include "poseidon/decryptor.h"
#include "poseidon/encryptor.h"
#include "poseidon/evaluator/evaluator_ckks_base.h"
#include "poseidon/keygenerator.h"
#include "poseidon/poseidon_context.h"

#include <memory>

class ResNet50FunctionalRelu;
struct FastLinearState;
class SparseEncapsulation;

struct PoseidonRuntime {
    poseidon::PoseidonContext context;
    std::unique_ptr<poseidon::EvaluatorCkksBase> evaluator;
    poseidon::CKKSEncoder encoder;
    poseidon::PublicKey public_key;
    poseidon::SecretKey secret_key;
    poseidon::RelinKeys relin_keys;
    poseidon::GaloisKeys galois_keys;
    poseidon::Encryptor encryptor;
    poseidon::Decryptor decryptor;
    poseidon::BootstrapConfig bootstrap_config;
    std::shared_ptr<ResNet50FunctionalRelu> functional_relu;
    std::shared_ptr<FastLinearState> fast_state;
    std::shared_ptr<const SparseEncapsulation> encapsulation;
    bool fast_enabled = true;
    unsigned functional_sites = 0;
    std::size_t functional_pack_calls = 0;

    double scale = 0.0;
    int slot_count = 0;

    PoseidonRuntime(poseidon::PoseidonContext ctx, std::unique_ptr<poseidon::EvaluatorCkksBase> eva,
                    poseidon::PublicKey pk, poseidon::SecretKey sk, poseidon::RelinKeys rk,
                    poseidon::GaloisKeys gk, poseidon::BootstrapConfig config, double scale_value);
};

PoseidonRuntime make_poseidon_runtime(const PoseidonInferPlan &plan,
                                      bool generate_evaluation_keys = true);
std::size_t cipher_chain_index(const PoseidonRuntime &runtime, const poseidon::Ciphertext &cipher);
void prepare_functional_runtime(PoseidonRuntime &runtime, const PoseidonInferPlan &plan,
                                const ReluConfig &fit, std::size_t workers);
