#pragma once
#include "poseidon/advance/polynomial_evaluation.h"
#include "poseidon/evaluator/evaluator_ckks_base.h"
#include <memory>
#include <mutex>
#include <vector>
namespace trident {
// A single-cipher DFT has independent baby rotations and giant-step groups.
// Each worker owns an evaluator; only immutable input, matrices and keys are
// shared.
class ParallelDft {
public:
  ParallelDft(const poseidon::PoseidonContext &context, unsigned workers);
  void evaluate(const poseidon::Ciphertext &input,
                const poseidon::LinearMatrixGroup &matrices,
                poseidon::Ciphertext &output,
                const poseidon::GaloisKeys &keys) const;
  void evaluate_polynomial(const poseidon::Polynomial &polynomial,
                           const poseidon::Ciphertext &input,
                           poseidon::Ciphertext &output, double target_scale,
                           const poseidon::RelinKeys &keys) const;

private:
  mutable std::mutex evaluation_mutex_;
  bool shared_hoist_ = true;
  mutable poseidon::CpuPreparedRotationSource prepared_source_;
  mutable std::vector<poseidon::CpuHoistWorkspace> workspaces_;
  std::vector<std::unique_ptr<poseidon::EvaluatorCkksBase>> evaluators_;
  std::vector<std::unique_ptr<poseidon::CKKSEncoder>> encoders_;
};
} // namespace trident
