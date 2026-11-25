#pragma once
#include "conv_s2c.h"

namespace trident::neujeans {
// Full Slot->Coefficient in exactly one rescale. Combined with a one-level
// legacy convolution this makes the early 13 intervals genuinely L2->L0.
class LegacyS2C {
public:
    LegacyS2C(const poseidon::PoseidonContext&,poseidon::CKKSEncoder&,double phase,unsigned threads);
    poseidon::Ciphertext evaluate(const poseidon::Ciphertext&,const poseidon::GaloisKeys&) const;
    std::vector<int> rotations() const;
private:
    poseidon::LinearMatrixGroup matrices_;
    ParallelDft parallel_;
};
}
