#pragma once
#include "conv_s2c.h"

namespace trident::neujeans {
using RawDiagonals = std::map<int,std::vector<std::complex<double>>>;
std::size_t legacy_slot(unsigned k,unsigned h,unsigned c,unsigned y,unsigned x);
RawDiagonals repacking_matrix(const Layout&,unsigned k,unsigned input_channels,bool downsample=false);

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
    poseidon::Plaintext pool_mask_,bias_;
    poseidon::LinearMatrixGroup fc_;
    ParallelDft parallel_;
    unsigned slice_;
};
}
