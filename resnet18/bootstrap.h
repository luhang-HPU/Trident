#pragma once

#include "infer_runtime.h"
#include "sparse_encapsulation.h"

namespace trident::resnet18 {
inline constexpr double kScale = 34359738368.0;           // 2^35

std::vector<std::uint32_t> q_bits();
std::vector<std::uint32_t> p_bits(unsigned log_n);
PoseidonRuntime make_runtime(unsigned log_n, unsigned fixture_p_count,
                             const std::vector<std::uint32_t> &q_chain);
} // namespace trident::resnet18
