#pragma once

#include <filesystem>
#include <vector>

namespace trident {
struct FrozenRelu {
    double phase = 0;
    double sampled_error = 0;
    double constant = 0;
    std::vector<double> cosine, sine;
    static FrozenRelu load(const std::filesystem::path& path);
    double evaluate(double input, double bound = 1) const;
};
} // namespace trident
