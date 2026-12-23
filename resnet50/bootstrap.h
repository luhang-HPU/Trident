#pragma once

#include "infer_runtime.h"
#include "sparse_encapsulation.h"

namespace trident::resnet50 {
inline constexpr double kScale = 1099511627776.0; // 2^40

std::vector<std::uint32_t> q_bits();
PoseidonRuntime make_runtime(unsigned log_n,
                             const std::vector<std::uint32_t> &q_chain,
                             unsigned p_count);
} // namespace trident::resnet50
