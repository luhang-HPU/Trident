#pragma once

#include <cstddef>

// Two independent build profiles share the compact circuit. The default keeps
// the original N=32768, QP=859 configuration unchanged.
#ifdef RESNET18_COMPACT_65536
inline constexpr unsigned kResNet18CompactLogN = 16;
inline constexpr std::size_t kResNet18CompactDnum = 4;
inline constexpr int kResNet18CompactMaxPages = 2;
inline constexpr unsigned kResNet18CompactQPBits = 1006;
#else
inline constexpr unsigned kResNet18CompactLogN = 15;
inline constexpr std::size_t kResNet18CompactDnum = 10;
inline constexpr int kResNet18CompactMaxPages = 1;
inline constexpr unsigned kResNet18CompactQPBits = 859;
#endif
