#pragma once
#include "conv_s2c.h"
#include "infer_runtime.h"
#include "multiplexed_ops.h"
#include "parameter_loader.h"
#include "plain_cnn.h"
#include <array>
#include <ostream>

namespace trident::neujeans50 {
class PoolHead {
  public:
    PoolHead(const poseidon::PoseidonContext &, poseidon::CKKSEncoder &, Layout, unsigned channels,
             unsigned workers);
    poseidon::Ciphertext evaluate(const std::vector<poseidon::Ciphertext> &,
                                  const poseidon::GaloisKeys &) const;
    std::vector<int> rotations() const;

  private:
    const poseidon::PoseidonContext &context_;
    Layout layout_;
    unsigned channels_;
    std::vector<poseidon::Plaintext> masks_;
    std::vector<poseidon::LinearMatrixGroup> compress_;
    ParallelDft parallel_;
};

class Bottleneck {
  public:
    using Observer =
        std::function<void(const std::string &, const std::vector<poseidon::Ciphertext> &)>;
    Bottleneck(PoseidonRuntime &, std::array<ConvSpec, 3>, std::array<FunctionalReluSite, 3>,
               unsigned legacy_k, unsigned legacy_pages, unsigned workers, bool final_block = true,
               FunctionalBootstrapPlan plan = {});
    // Identity shortcut, stride one, 1x1 -> 3x3 -> 1x1. Returns CinS.
    MultiplexedCipherGroup evaluate(const MultiplexedCipherGroup &, std::ostream &,
                                    const Observer & = {}) const;
    PlainTensor plain_reference(const PlainTensor &) const;
    std::vector<std::complex<double>> decode(const MultiplexedCipherGroup &) const;
    poseidon::Ciphertext pool(const MultiplexedCipherGroup &) const;
    std::vector<int> rotations() const;

  private:
    PoseidonRuntime &runtime_;
    Layout layout_;
    std::array<ConvSpec, 3> specs_;
    std::array<FunctionalReluSite, 3> sites_;
    unsigned legacy_k_, legacy_pages_;
    std::array<std::unique_ptr<ConvS2C>, 3> convs_;
    std::array<std::map<unsigned, std::unique_ptr<BootstrapTail>>, 3> tails_;
    std::unique_ptr<PoolHead> head_;
};

std::unique_ptr<Bottleneck> make_late_block(PoseidonRuntime &, const ModelWeights &,
                                            const FunctionalReluProfile &, unsigned block,
                                            unsigned workers, const FunctionalBootstrapPlan &);
bool enabled();
} // namespace trident::neujeans50
