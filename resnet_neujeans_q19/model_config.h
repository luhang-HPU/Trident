#pragma once

#include "bootstrap.h"
#include "infer_runtime.h"
#include "parameter_loader.h"
#include "plain_cnn.h"

namespace trident::neujeans_q19 {
#ifdef NEUJEANS_RESNET18
inline constexpr bool basic_block = true;
inline constexpr double boundary = kResNet18Boundary,
                        bootstrap_scale = 274877906944.;
inline constexpr unsigned final_channels = 512;
#ifdef NEUJEANS_DEFAULT_LOG_N
inline constexpr unsigned default_log_n = NEUJEANS_DEFAULT_LOG_N;
#else
inline constexpr unsigned default_log_n = 16;
#endif
inline constexpr unsigned stages[]{2, 2, 2, 2}, planes[]{64, 128, 256, 512};
inline constexpr unsigned site_count = 17;
#ifdef NEUJEANS_Q20
inline constexpr const char *name = "resnet18_neujeans_q20";
#else
inline constexpr const char *name = "resnet18_neujeans_q19";
#endif
inline constexpr const char *threads_env = "RESNET18_THREADS";
inline constexpr const char *results_env = "RESNET18_RESULT_DIR";
inline auto make_runtime(unsigned log_n, unsigned fixture_p_count = 0) {
  auto chain = trident::resnet18_l3::q_bits();
#ifdef NEUJEANS_Q20
  chain.push_back(44);
#endif
  return trident::resnet18_l3::make_runtime(log_n, fixture_p_count, chain);
}
inline auto load_weights() { return load_resnet18_parameters(); }
inline auto model_root() { return resnet18_root(); }
inline auto profile_file() {
  return model_root() / "functional_profiles/distribution_d31/profile.txt";
}
inline unsigned expected_packs(unsigned log_n) {
  return log_n == 16 ? 92 : 184;
}
#else
inline constexpr bool basic_block = false;
inline constexpr double boundary = kResNet50Boundary,
                        bootstrap_scale = 1099511627776.;
inline constexpr unsigned final_channels = 2048;
#ifdef NEUJEANS_DEFAULT_LOG_N
inline constexpr unsigned default_log_n = NEUJEANS_DEFAULT_LOG_N;
#else
inline constexpr unsigned default_log_n = 15;
#endif
inline constexpr unsigned stages[]{3, 4, 6, 3}, planes[]{64, 128, 256, 512};
inline constexpr unsigned site_count = 49;
#ifdef NEUJEANS_Q20
inline constexpr const char *name = "resnet50_neujeans_q20";
#else
inline constexpr const char *name = "resnet50_neujeans_q19";
#endif
inline constexpr const char *threads_env = "RESNET50_THREADS";
inline constexpr const char *results_env = "RESNET50_RESULT_DIR";
inline auto make_runtime(unsigned log_n, unsigned fixture_p_count = 0) {
  auto chain = trident::resnet50_l3::q_bits();
#ifdef NEUJEANS_Q20
  chain.push_back(44);
  constexpr unsigned small_p = 2;
#else
  constexpr unsigned small_p = 1;
  if (log_n == 16) throw std::invalid_argument("ResNet50 N65536 requires Q20");
#endif
  const unsigned p = log_n < 15 && fixture_p_count ? fixture_p_count
                                                  : (log_n == 16 ? 5 : small_p);
  return trident::resnet50_l3::make_runtime(log_n, chain, p);
}
inline auto load_weights() { return load_resnet50_parameters(); }
inline auto model_root() { return resnet50_root(); }
inline auto profile_file() {
  return model_root().parent_path() /
         "resnet50_868/functional_profiles/selected/profile.txt";
}
inline unsigned expected_packs(unsigned log_n) { return log_n == 16 ? 383 : 766; }
#endif
inline auto carrier_file() {
  return model_root().parent_path() /
         "resnet20/functional_params/carrier_k12_d31.txt";
}
} // namespace trident::neujeans_q19
