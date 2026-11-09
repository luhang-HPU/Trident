#pragma once

#include "poseidon/advance/homomorphic_dft.h"
#include "poseidon/advance/polynomial_evaluation.h"
#include "poseidon/evaluator/evaluator_ckks_base.h"

#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <vector>

class SparseEncapsulation;

namespace trident {

// Independent, frozen fixed-phase fit. sampled_error is not a certificate.
struct FrozenRelu {
    double phase = 0;
    double sampled_error = 0;
    double constant = 0;
    std::vector<double> cosine, sine;
    static FrozenRelu load(const std::filesystem::path& path);
    double evaluate(double input, double bound = 1) const;
};

struct FunctionalBootstrapPlan {
    unsigned transform_depth = 2;
    unsigned harmonic_degree = 31;
    unsigned carrier_degree = 31;
    unsigned doublings = 3;
    unsigned carrier_bound = 12;
    // Retained for source compatibility; this fixed-budget variant requires zero.
    unsigned extra_output_levels = 0;
    double bound = 1;
    double application_scale = 34359738368.0; // 2^35
    double stc_scale() const { return application_scale; }
    double bootstrap_scale() const { return 274877906944.0; } // 2^38
    unsigned output_level() const { return harmonic_degree == 15 ? 5 : 4; }
    double output_scale() const { return harmonic_degree == 15 ? bootstrap_scale() : application_scale; }
    unsigned nonlinear_depth() const;
    unsigned max_level() const { return output_level() + transform_depth + nonlinear_depth(); }
    std::vector<std::uint32_t> modulus_bits() const;
    void validate() const;
};

// Optional observer receives ciphertext only; production never decrypts here.
using FunctionalObserver = std::function<void(const std::string&, const poseidon::Ciphertext&)>;

class PreparedFunctionalBootstrap {
public:
    PreparedFunctionalBootstrap(const poseidon::PoseidonContext& context,
        poseidon::CKKSEncoder& encoder, const FunctionalBootstrapPlan& plan,
        FrozenRelu approximation, const std::filesystem::path& carrier_file);
    // A different target shares immutable CtS/carrier data with the base plan.
    PreparedFunctionalBootstrap(const PreparedFunctionalBootstrap& base,
        poseidon::CKKSEncoder& encoder, double bound, FrozenRelu approximation);
    void evaluate(const poseidon::Ciphertext& input, poseidon::Ciphertext& output,
        poseidon::EvaluatorCkksBase& evaluator, const poseidon::RelinKeys& relin,
        const poseidon::GaloisKeys& rotations,
        const FunctionalObserver& observer = {},
        const SparseEncapsulation* encapsulation = nullptr) const;
    // The prepared matrices are immutable; parallel callers supply their own
    // evaluator and encoder because polynomial evaluation changes min_scale.
    void evaluate_with_encoder(const poseidon::Ciphertext& input, poseidon::Ciphertext& output,
        poseidon::EvaluatorCkksBase& evaluator, poseidon::CKKSEncoder& encoder,
        const poseidon::RelinKeys& relin, const poseidon::GaloisKeys& rotations,
        const FunctionalObserver& observer = {},
        const SparseEncapsulation* encapsulation = nullptr) const;
    const FunctionalBootstrapPlan& plan() const { return plan_; }
    const FrozenRelu& approximation() const { return approximation_; }
    std::vector<int> rotations() const;
private:
    void prepare_target();
    const poseidon::PoseidonContext& context_;
    poseidon::CKKSEncoder& encoder_;
    FunctionalBootstrapPlan plan_;
    FrozenRelu approximation_;
    poseidon::LinearMatrixGroup stc_;
    std::shared_ptr<const poseidon::LinearMatrixGroup> cts_;
    std::shared_ptr<const poseidon::Polynomial> carrier_;
    poseidon::Polynomial harmonic_;
};

} // namespace trident
