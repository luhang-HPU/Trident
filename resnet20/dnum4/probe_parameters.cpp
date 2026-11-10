#include "parameter_plan.h"
#include "poseidon/factory/poseidon_factory.h"
#include <algorithm>
#include <cmath>
#include <iomanip>
#include <iostream>
#include <numeric>
#include <stdexcept>

using namespace poseidon;
namespace plan = trident::resnet20_dnum4;
int main() try {
  PoseidonFactory::get_instance()->set_device_type(DEVICE_SOFTWARE);
  ParametersLiteral params(CKKS, plan::log_n, plan::log_n - 1,
                           plan::application_scale_bits, 0, 0, 0, {}, {},
                           sec_level_type::tc128);
  params.set_log_modulus(plan::q_bits(), plan::p_bits());
  auto context =
      PoseidonFactory::get_instance()->create_poseidon_context(params);
  if (context.key_switch_variant() != HYBRID)
    throw std::runtime_error("expected Hybrid");
  auto sum_logs = [](const auto &primes) {
    long double result = 0;
    for (const auto &p : primes)
      result += std::log2(static_cast<long double>(p.value()));
    return result;
  };
  const auto log_p = sum_logs(params.p()), log_q = sum_logs(params.q());
  const auto actual_dnum =
      (params.q().size() + params.p().size() - 1) / params.p().size();
  if (actual_dnum != plan::dnum || log_q + log_p > 881)
    throw std::runtime_error("budget/dnum mismatch");
  std::cout << std::setprecision(18) << "{\n  \"N\": " << params.degree()
            << ",\n  \"dnum\": " << actual_dnum << ",\n  \"log2_Q\": " << log_q
            << ",\n  \"log2_P\": " << log_p
            << ",\n  \"log2_QP\": " << log_q + log_p
            << ",\n  \"poseidon_tc128_budget_check\": true,\n  "
               "\"full_security_validated\": false,\n  \"q\": [";
  for (size_t i = 0; i < params.q().size(); ++i)
    std::cout << (i ? ", " : "") << params.q()[i].value();
  std::cout << "],\n  \"p\": [";
  for (size_t i = 0; i < params.p().size(); ++i)
    std::cout << (i ? ", " : "") << params.p()[i].value();
  std::cout << "],\n  \"block_log2\": [";
  for (size_t start = 0; start < params.q().size();
       start += params.p().size()) {
    long double bits = 0;
    for (size_t i = start;
         i < std::min(start + params.p().size(), params.q().size()); ++i)
      bits += std::log2(static_cast<long double>(params.q()[i].value()));
    if (log_p - bits < 9.9L)
      throw std::runtime_error("insufficient special-modulus headroom");
    std::cout << (start ? ", " : "") << bits;
  }
  std::cout << "],\n  \"old_dnum4_budget_rejected\": ";
  bool rejected = false;
  try {
    ParametersLiteral old(CKKS, 15, 14, 40, 32, 0, 0, {}, {},
                          sec_level_type::tc128);
    std::vector<std::uint32_t> oldq{45};
    oldq.insert(oldq.end(), 4, 40);
    oldq.insert(oldq.end(), 15, 45);
    old.set_log_modulus(oldq, std::vector<std::uint32_t>(5, 51));
    auto invalid =
        PoseidonFactory::get_instance()->create_poseidon_context(old);
  } catch (const std::exception &) {
    rejected = true;
  }
  if (!rejected)
    throw std::runtime_error("old oversized chain unexpectedly accepted");
  std::cout << "true\n}\n";
  return 0;
} catch (const std::exception &e) {
  std::cerr << e.what() << '\n';
  return 1;
}
