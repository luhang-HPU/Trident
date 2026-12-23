#pragma once

#include "bootstrap.h"
#include "infer_runtime.h"
#include "parameter_loader.h"
#include "plain_cnn.h"

namespace trident::neujeans {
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
inline constexpr const char *name = "resnet50_neujeans_q20";
inline constexpr const char *threads_env = "RESNET50_THREADS";
inline constexpr const char *results_env = "RESNET50_RESULT_DIR";
inline auto make_runtime(unsigned log_n, unsigned fixture_p_count = 0) {
  const auto chain = trident::resnet50::q_bits();
  constexpr unsigned small_p = 2;
  const unsigned p = log_n < 15 && fixture_p_count ? fixture_p_count
                                                  : (log_n == 16 ? 5 : small_p);
  return trident::resnet50::make_runtime(log_n, chain, p);
}
inline auto load_weights() { return load_resnet50_parameters(); }
inline auto model_root() { return resnet50_root(); }
inline auto profile_file() {
  return model_root() / "functional_profiles/selected/profile.txt";
}
inline unsigned expected_packs(unsigned log_n) { return log_n == 16 ? 383 : 766; }
} // namespace trident::neujeans
