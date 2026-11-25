#include "he/precision_validation.h"

#include <iostream>
#include <limits>

int main() try
{
    using namespace qwen;
    using namespace qwen::he;
    const Tensor expected({1, 2}, {1., -2.});
    const Tensor actual({1, 2}, {1.03, -2.04});
    const auto comparison = compare_precision(actual, expected, .01, .005);
    if (comparison.within_tolerance() || std::abs(comparison.max_abs - .04) > 1e-12 ||
        std::abs(comparison.limit - .02) > 1e-12 ||
        std::abs(comparison.rmse - std::sqrt(.00125)) > 1e-12)
        throw std::runtime_error("incorrect precision measurement");
    // A violated precision bound and mismatched token must both continue in
    // report-only mode, while default strict mode must still reject them.
    enforce_precision(comparison, false);
    enforce_token_match(false, false);
    bool precision_rejected = false, token_rejected = false, nonfinite_rejected = false;
    try { enforce_precision(comparison); }
    catch (const std::runtime_error &) { precision_rejected = true; }
    try { enforce_token_match(false); }
    catch (const std::runtime_error &) { token_rejected = true; }
    try { compare_precision(Tensor({1, 2}, {1., std::numeric_limits<double>::infinity()}), expected, .01, 0); }
    catch (const std::runtime_error &) { nonfinite_rejected = true; }
    if (!precision_rejected || !token_rejected || !nonfinite_rejected)
        throw std::runtime_error("validation policy failed to distinguish error types");
    const auto exact = compare_precision(expected, expected, .01, 0);
    enforce_precision(exact);
    std::cout << "PASS report_only_continues strict_rejects finite_checks_preserved rmse_recorded\n";
    return 0;
}
catch (const std::exception &error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
