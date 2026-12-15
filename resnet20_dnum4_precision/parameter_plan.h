#pragma once

#include <cstdint>
#include <cstdlib>
#include <stdexcept>
#include <string>
#include "poseidon/parameters_literal.h"
#include <vector>

namespace trident::resnet20_dnum4 {
// Arithmetic profile used by the independent dnum4 inference runtime.
// A uniform-ternary main key and q0-only sparse encapsulation are mandatory.
// The 881-bit budget is not a security certificate for the complete circuit.
inline constexpr unsigned log_n = 15;
inline constexpr unsigned dnum = 4;
// Explicit fixed-dnum/legacy controls remain available for paired comparisons.
inline unsigned configured_fixed_dnum() {
  const char *value = std::getenv("RESNET20_FIXED_DNUM");
  if (!value) return dnum;
  std::size_t used = 0;
  const std::string text(value);
  const auto count = std::stoul(text, &used);
  if (used != text.size() || (count != 0 && count != dnum))
    throw std::invalid_argument("RESNET20_FIXED_DNUM must be 0 or 4 for this profile");
  return static_cast<unsigned>(count);
}
inline void configure_keyswitch(poseidon::ParametersLiteral &params) {
  const char *mode_env = std::getenv("RESNET20_HYBRID_MODE");
  const std::string mode = mode_env ? mode_env :
      (std::getenv("RESNET20_FIXED_DNUM") ? "fixed" : "adaptive");
  if (mode == "adaptive") {
    if (std::getenv("RESNET20_FIXED_DNUM"))
      throw std::invalid_argument("adaptive HYBRID conflicts with RESNET20_FIXED_DNUM; unset it");
    params.set_adaptive_dnum();
  } else if (mode == "fixed") {
    params.set_dnum(configured_fixed_dnum());
  } else if (mode == "legacy") {
    if (std::getenv("RESNET20_FIXED_DNUM") && configured_fixed_dnum() != 0)
      throw std::invalid_argument("legacy HYBRID conflicts with RESNET20_FIXED_DNUM=4");
    params.set_dnum(0);
  } else {
    throw std::invalid_argument("RESNET20_HYBRID_MODE must be adaptive, fixed or legacy");
  }
}
inline const char *keyswitch_mode(const poseidon::ParametersLiteral &params) {
  return params.adaptive_dnum() ? "adaptive_dnum_dynamic_p" :
      (params.dnum() ? "fixed_dnum_dynamic_p" : "legacy_fixed_p");
}

inline constexpr unsigned modulus_budget_bits = 881;
#if defined(RESNET20_Q20_36BIT)
inline constexpr unsigned application_scale_bits = 36;
inline constexpr unsigned cts_depth = 3;
inline constexpr const char *profile = "dnum4_q20_36bit";
#elif defined(RESNET20_Q20_32BIT)
inline constexpr unsigned application_scale_bits = 32;
inline constexpr unsigned cts_depth = 3;
inline constexpr const char *profile = "dnum4_q20_32bit";
#else
inline constexpr unsigned application_scale_bits = 38;
inline constexpr unsigned cts_depth = 2;
inline constexpr const char *profile = "dnum4_881_precision";
#endif
inline constexpr unsigned bootstrap_scale_bits = application_scale_bits;
inline constexpr unsigned linear_prime_bits = application_scale_bits == 36 ? 25 : 24;
inline constexpr unsigned special_prime_bits = application_scale_bits == 36 ? 38 : 40;
inline constexpr unsigned output_level = 3;
inline constexpr unsigned transform_depth = 2;
inline constexpr unsigned main_hamming_weight =
    0; // Explicit uniform sampler, not the legacy H=0 sampler.
inline constexpr unsigned ephemeral_hamming_weight = 32;
inline std::vector<std::uint32_t> q_bits() {
  std::vector<std::uint32_t> bits{application_scale_bits, 25, linear_prime_bits, linear_prime_bits};
  bits.insert(bits.end(), 13, bootstrap_scale_bits);
  bits.insert(bits.end(), cts_depth, bootstrap_scale_bits);
  return bits;
}
inline std::vector<std::uint32_t> p_bits() {
  return std::vector<std::uint32_t>(5, special_prime_bits);
}
} // namespace trident::resnet20_dnum4
