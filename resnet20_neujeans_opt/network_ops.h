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
// Factor a sparse extraction/permutation P=P_local*P_coarse and absorb
// P_local into the following within-channel DFT. The first matrix retains
// already-correct spatial index bits, avoiding a generic global bit shuffle.
std::pair<RawDiagonals,RawDiagonals> factor_repacking(const Layout&,unsigned channels,
    const RawDiagonals& repacking,const RawDiagonals& partial_dft);

// A residual is converted to precisely the same coefficient basis and phase
// as the main branch BEFORE q0 addition and sparse encapsulation.
class SkipS2C {
public:
    SkipS2C(const poseidon::PoseidonContext&,poseidon::CKKSEncoder&,Layout,unsigned channels,
            double phase,unsigned threads,bool legacy_downsample=false);
    poseidon::Ciphertext evaluate(const poseidon::Ciphertext&,const poseidon::GaloisKeys&) const;
    std::vector<int> rotations() const;
private:
    poseidon::LinearMatrixGroup matrices_;
    ParallelDft parallel_;
    const poseidon::PoseidonContext& context_;
    unsigned input_level_;
};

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
