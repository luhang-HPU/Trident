#pragma once

#include <cstdint>
#include <vector>

namespace trident::resnet20 {
inline constexpr unsigned log_n = 15;
inline constexpr unsigned application_scale_bits = 36;
inline constexpr unsigned cts_depth = 3;
inline constexpr unsigned bootstrap_scale_bits = application_scale_bits;
inline constexpr unsigned linear_prime_bits = 25;
inline constexpr unsigned special_prime_bits = 38;
inline constexpr unsigned output_level = 3;
inline std::vector<std::uint32_t> q_bits() {
  std::vector<std::uint32_t> bits{application_scale_bits, 25, linear_prime_bits, linear_prime_bits};
  bits.insert(bits.end(), 13, bootstrap_scale_bits);
  bits.insert(bits.end(), cts_depth, bootstrap_scale_bits);
  return bits;
}
inline std::vector<std::uint32_t> p_bits() {
  return std::vector<std::uint32_t>(5, special_prime_bits);
}
} // namespace trident::resnet20
