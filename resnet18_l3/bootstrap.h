#pragma once

#include "infer_runtime.h"
#include "parallel_dft.h"
#include "sparse_encapsulation.h"

#include <map>
#include <set>

namespace trident::resnet18_l3 {
inline constexpr unsigned kApplicationLevel = 3;
inline constexpr unsigned kS2CInputLevel = 2;
inline constexpr unsigned kTopLevel = 18;
inline constexpr double kScale = 34359738368.0;           // 2^35
inline constexpr double kBootstrapScale = 274877906944.0; // 2^38

std::vector<std::uint32_t> q_bits();
std::vector<std::uint32_t> p_bits(unsigned log_n);
PoseidonRuntime make_runtime(unsigned log_n = 15, unsigned fixture_p_count = 0,
                             const std::vector<std::uint32_t> &q_chain = q_bits());
void require_state(const poseidon::Ciphertext &cipher, unsigned level, const char *operation,
                   double scale = kScale);

class Bootstrap {
  public:
    Bootstrap(PoseidonRuntime &runtime, unsigned workers);
    ~Bootstrap();
    std::set<int> rotations() const;
    std::vector<poseidon::Ciphertext> evaluate(const std::vector<poseidon::Ciphertext> &input,
                                               const FunctionalReluSite &site);

  private:
    using Diagonals = std::map<int, std::vector<std::complex<double>>>;
    struct Worker;
    PoseidonRuntime &runtime_;
    unsigned workers_;
    SparseEncapsulation encapsulation_;
    poseidon::LinearMatrixGroup s2c_first_, c2s_;
    Diagonals s2c_last_;
    unsigned s2c_last_n1_ = 0;
    std::vector<int> s2c_last_rotations_;
    poseidon::Polynomial carrier_;
    std::map<unsigned, std::vector<std::unique_ptr<Worker>>> worker_groups_;
};
} // namespace trident::resnet18_l3
