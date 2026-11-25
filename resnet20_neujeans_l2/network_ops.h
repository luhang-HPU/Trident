#pragma once
#include "conv_s2c.h"

namespace trident::neujeans {
std::size_t legacy_slot(unsigned k,unsigned h,unsigned c,unsigned y,unsigned x);
RawDiagonals repacking_matrix(const Layout&,unsigned k,unsigned input_channels,bool downsample=false);
// Split stride-two input into parity slices; horizontal parity is represented
// as an extra input-channel dimension, vertical parity selects one ciphertext.
RawDiagonals downsample_repacking(const Layout&,unsigned legacy_k,unsigned channels,unsigned parity_y);
ConvSpec downsample_kernel(const ConvSpec&,unsigned parity_y);
std::vector<int> downsample_residual_sources(const Layout&,unsigned channels);
// Compose the within-channel DFT with a sparse extraction in the same level.
RawDiagonals compose_extraction(const RawDiagonals& partial_dft,const RawDiagonals& extraction,unsigned slots);

class CinSHead {
public:
    CinSHead(const poseidon::PoseidonContext&,poseidon::CKKSEncoder&,Layout,unsigned channels,
            const std::vector<double>& weights,const std::vector<double>& bias,unsigned threads);
    poseidon::Ciphertext evaluate(const poseidon::Ciphertext&,const poseidon::GaloisKeys&);
    std::vector<int> rotations() const;
private:
    poseidon::PoseidonContext context_;
    std::unique_ptr<poseidon::EvaluatorCkksBase> evaluator_;
    poseidon::Plaintext bias_;
    poseidon::LinearMatrixGroup fc_;
    ParallelDft parallel_;
    unsigned slice_;
    std::vector<unsigned> pool_rotations_;
};
}
