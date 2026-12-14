#pragma once

#include "poseidon/advance/homomorphic_dft.h"
#include "poseidon/advance/polynomial_evaluation.h"
#include "poseidon/evaluator/evaluator_ckks_base.h"

#include "parameter_plan.h"
class SparseEncapsulation;

#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace trident {
class ParallelDft;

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
    unsigned transform_depth = resnet20_dnum4::transform_depth; // StC
    static constexpr unsigned cts_depth = resnet20_dnum4::cts_depth;
    unsigned harmonic_degree = 31;
    unsigned carrier_degree = 23;
    unsigned doublings = 3;
    unsigned carrier_bound = 12;
    unsigned cts_bsgs_log_ratio = 2;
    // This fixed profile leaves three application levels after fusion.
    unsigned extra_output_levels = 0;
    double bound = 1;
    double application_scale = static_cast<double>(std::uint64_t{1} << resnet20_dnum4::application_scale_bits);
    double bootstrap_scale() const { return static_cast<double>(std::uint64_t{1} << resnet20_dnum4::bootstrap_scale_bits); }
    unsigned output_level() const { return resnet20_dnum4::output_level; }
    unsigned nonlinear_depth() const;
    unsigned max_level() const { return output_level() + cts_depth + nonlinear_depth(); }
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
        const FunctionalObserver& observer = {}) const;
    // Fused Conv+StC has already applied q0/scale * phase/bound.
    void evaluate_from_coefficients(const poseidon::Ciphertext& input, poseidon::Ciphertext& output,
        poseidon::EvaluatorCkksBase& evaluator, poseidon::CKKSEncoder& encoder,
        const poseidon::RelinKeys& relin, const poseidon::GaloisKeys& rotations,
        const FunctionalObserver& observer = {}) const;
    // The prepared matrices are immutable; parallel callers supply their own
    // evaluator and encoder because polynomial evaluation changes min_scale.
    void evaluate_with_encoder(const poseidon::Ciphertext& input, poseidon::Ciphertext& output,
        poseidon::EvaluatorCkksBase& evaluator, poseidon::CKKSEncoder& encoder,
        const poseidon::RelinKeys& relin, const poseidon::GaloisKeys& rotations,
        const FunctionalObserver& observer = {}) const;
    void enable_parallel_dft(unsigned workers);
    void set_sparse_encapsulation(std::shared_ptr<const SparseEncapsulation> value);
    const FunctionalBootstrapPlan& plan() const { return plan_; }
    const FrozenRelu& approximation() const { return approximation_; }
    std::vector<int> rotations() const;
    const poseidon::LinearMatrixGroup& coeff_to_slot_matrices() const { return *cts_; }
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
    std::shared_ptr<ParallelDft> parallel_dft_;
    std::shared_ptr<const SparseEncapsulation> encapsulation_;
};

} // namespace trident
