#pragma once

#include <cstdint>
#include <vector>

namespace trident::resnet20_dnum4 {
// Arithmetic profile used by the independent dnum4 inference runtime.
// A uniform-ternary main key and q0-only sparse encapsulation are mandatory.
// The 881-bit budget is not a security certificate for the complete circuit.
inline constexpr unsigned log_n = 15;
inline constexpr unsigned dnum = 4;
inline constexpr unsigned modulus_budget_bits = 881;
inline constexpr unsigned application_scale_bits = 38;
inline constexpr unsigned bootstrap_scale_bits = 38;
inline constexpr unsigned output_level = 3;
inline constexpr unsigned transform_depth = 2;
inline constexpr unsigned main_hamming_weight =
    0; // Explicit uniform sampler, not the legacy H=0 sampler.
inline constexpr unsigned ephemeral_hamming_weight = 32;
inline std::vector<std::uint32_t> q_bits() {
  std::vector<std::uint32_t> bits{38, 25, 24, 24};
  bits.insert(bits.end(), 13, 38);
  bits.insert(bits.end(), 2, 38);
  return bits;
}
inline std::vector<std::uint32_t> p_bits() {
  return std::vector<std::uint32_t>(5, 40);
}
} // namespace trident::resnet20_dnum4
