#pragma once

#include "core/tensor.h"

#include <algorithm>
#include <cmath>
#include <stdexcept>
#include <string>

namespace qwen::he
{
struct PrecisionComparison
{
    double max_abs = 0;
    double max_reference = 0;
    double rmse = 0;
    double limit = 0;
    bool within_tolerance() const { return max_abs <= limit; }
};

inline PrecisionComparison compare_precision(const Tensor &actual, const Tensor &expected,
                                             double base, double relative)
{
    if (actual.shape() != expected.shape() || !actual.numel())
        throw std::runtime_error("oracle shape mismatch or empty tensor");
    PrecisionComparison result;
    double error_norm = 0;
    for (std::size_t j = 0; j < actual.numel(); ++j)
    {
        const double difference = std::abs(actual.data()[j] - expected.data()[j]);
        if (!std::isfinite(difference))
            throw std::runtime_error("nonfinite encrypted network result");
        result.max_abs = std::max(result.max_abs, difference);
        result.max_reference = std::max(result.max_reference, std::abs(expected.data()[j]));
        error_norm = std::hypot(error_norm, difference);
    }
    result.rmse = error_norm / std::sqrt(static_cast<double>(actual.numel()));
    result.limit = base + relative * result.max_reference;
    return result;
}

inline void enforce_precision(const PrecisionComparison &comparison, bool enforce = true)
{
    if (enforce && !comparison.within_tolerance())
        throw std::runtime_error("network oracle tolerance exceeded: " +
            std::to_string(comparison.max_abs) + " > " + std::to_string(comparison.limit));
}

inline void enforce_token_match(bool match, bool enforce = true)
{
    if (enforce && !match)
        throw std::runtime_error("generated token differs from exact reference");
}
} // namespace qwen::he
