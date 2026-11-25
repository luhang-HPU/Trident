#pragma once
#include "conv_s2c.h"
#include "infer_runtime.h"
#include "parameter_loader.h"
#include <functional>
#include <ostream>

namespace trident::neujeans18 {
RawDiagonals legacy_bridge(const Layout&, unsigned channels, unsigned k, unsigned pages);
ConvSpec folded_spec(const ModelWeights&, unsigned index, unsigned ci, unsigned co);

// Valid-pixel mask -> six rotation sums -> channel compression/mean.
// L4 -> L3 -> L2; the existing FC consumes L2 -> L1.
class PoolHead {
public:
    PoolHead(const poseidon::PoseidonContext&,poseidon::CKKSEncoder&,Layout,unsigned channels,unsigned workers);
    poseidon::Ciphertext evaluate(const poseidon::Ciphertext&,const poseidon::GaloisKeys&) const;
    std::vector<int> rotations() const;
private:
    const poseidon::PoseidonContext& context_;
    Layout layout_;
    poseidon::Plaintext mask_;
    poseidon::LinearMatrixGroup compress_;
    ParallelDft parallel_;
};

class LastBlock {
public:
    using Observe=std::function<void(const std::string&,const poseidon::Ciphertext&)>;
    LastBlock(PoseidonRuntime&,const ModelWeights&,const FunctionalReluProfile&,unsigned workers);
    // Input: legacy k16, two pages, L4. Output: first512 slots, L2.
    poseidon::Ciphertext evaluate(const poseidon::Ciphertext&,std::ostream&,const Observe& observer={}) const;
    std::vector<int> rotations() const;
    const Layout& layout() const { return layout_; }
private:
    PoseidonRuntime& runtime_;
    Layout layout_;
    std::unique_ptr<ConvS2C> first_,second_;
    std::unique_ptr<BootstrapTail> first_tail_,second_tail_;
    std::unique_ptr<PoolHead> head_;
};
}
