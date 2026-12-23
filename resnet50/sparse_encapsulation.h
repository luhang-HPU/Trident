#pragma once
#include "poseidon/keygenerator.h"
#include "poseidon/key/keyswitch_hybrid.h"

poseidon::SecretKey sample_main_ternary_key(const poseidon::PoseidonContext &context);

// Only the q0 gadget key is encrypted under the ephemeral sparse secret.
// All high-Q evaluation/switching keys are encrypted under the dense main key.
// This is an experimental implementation, not a concrete-security certificate.
class SparseEncapsulation {
  public:
    SparseEncapsulation(const poseidon::PoseidonContext &context,
                        const poseidon::SecretKey &main_key);
    poseidon::Ciphertext to_ephemeral(const poseidon::Ciphertext &input) const;
    poseidon::Ciphertext to_main(const poseidon::Ciphertext &input) const;
    unsigned low_key_modulus_bits() const;
    std::size_t low_key_digit_count() const { return low_keys_.size(); }

  private:
    poseidon::PoseidonContext context_;
    std::vector<poseidon::Ciphertext> low_keys_;
    poseidon::KSwitchKeys return_key_;
    unsigned gadget_bits_ = 2;
};
