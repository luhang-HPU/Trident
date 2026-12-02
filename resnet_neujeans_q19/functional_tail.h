#pragma once

#include "engine.h"
#include "sparse_encapsulation.h"
#include <filesystem>

struct FunctionalReluSite;

namespace trident::neujeans_q19 {
class Bootstrap {
public:
  Bootstrap(const poseidon::PoseidonContext &, poseidon::CKKSEncoder &,
            const poseidon::SecretKey &, double bootstrap_scale,
            const std::filesystem::path &carrier, unsigned workers);
  std::set<int> rotations() const;
  Tensor evaluate(Tensor, const FunctionalReluSite &,
                  const poseidon::RelinKeys &, const poseidon::GaloisKeys &);

private:
  const poseidon::PoseidonContext &context_;
  SparseEncapsulation encapsulation_;
  double scale_, bootstrap_scale_;
  unsigned threads_;
  poseidon::LinearMatrixGroup c2s_;
  poseidon::Polynomial carrier_;
  std::map<unsigned, std::vector<std::unique_ptr<Worker>>> pools_;
};
} // namespace trident::neujeans_q19
