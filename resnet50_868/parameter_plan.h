#pragma once
#include <cstdint>
#include <vector>
namespace trident::resnet50_868 {
inline constexpr unsigned log_n = 15, dnum = 21, application_scale_bits = 40,
                          bootstrap_scale_bits = 40, output_level = 5, transform_depth = 2;
inline std::vector<std::uint32_t> q_bits() {
    std::vector<std::uint32_t> v{43};
    v.insert(v.end(), 5, 34);
    v.insert(v.end(), 13, 40);
    v.insert(v.end(), 2, 42);
    return v;
}
inline std::vector<std::uint32_t> p_bits() { return {51}; }
// Q=817 bit, P=51 bit. Budget checks are not a security certificate.
} // namespace trident::resnet50_868
