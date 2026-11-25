#pragma once
#include "infer_runtime.h"
#include <cmath>
#include <cstdint>
#include <vector>

namespace trident::neujeans {
// Independent experiment: two application primes, with the old third prime's
// 24-bit budget redistributed to the remaining two. Same 881-bit QP budget.
struct TwoLevelPlan {
    unsigned carrier_degree=23,carrier_bound=12,cts_bsgs_log_ratio=2;
    double bound=1,application_scale=std::exp2(38);
    static constexpr unsigned input_level=2;
    unsigned output_level() const {return 2;}
    unsigned max_level() const {return 17;}
    double bootstrap_scale() const {return std::exp2(38);}
    static std::vector<std::uint32_t> q_bits() {
        std::vector<std::uint32_t> result{38,37,36};result.insert(result.end(),15,38);return result;
    }
    static std::vector<std::uint32_t> p_bits() {return std::vector<std::uint32_t>(5,40);}
    void validate() const;
};
PoseidonRuntime make_two_level_runtime(unsigned log_n=15);
}
