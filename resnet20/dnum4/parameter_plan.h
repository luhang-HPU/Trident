#pragma once

#include <cstdint>
#include <vector>

namespace trident::resnet20_dnum4 {
// Parameter candidate only: not yet connected to the inference runtime.
// A uniform-ternary main key and q0-only sparse encapsulation are mandatory.
// The 859-bit budget is not a security certificate for the complete circuit.
inline constexpr unsigned log_n = 15;
inline constexpr unsigned dnum = 4;
inline constexpr unsigned application_scale_bits = 29;
inline constexpr unsigned bootstrap_scale_bits = 34;
inline constexpr unsigned output_level = 4;
inline constexpr unsigned transform_depth = 2;
inline constexpr unsigned main_hamming_weight =
    0; // Explicit uniform sampler, not the legacy H=0 sampler.
inline constexpr unsigned ephemeral_hamming_weight = 32;
inline std::vector<std::uint32_t> q_bits() {
  std::vector<std::uint32_t> bits{33};
  bits.insert(bits.end(), 4, 29);
  bits.insert(bits.end(), 13, 34);
  bits.insert(bits.end(), 2, 39);
  return bits;
}
inline std::vector<std::uint32_t> p_bits() {
  return std::vector<std::uint32_t>(5, 38);
}
} // namespace trident::resnet20_dnum4
