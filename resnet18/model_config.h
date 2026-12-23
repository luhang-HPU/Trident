#pragma once

#include "bootstrap.h"
#include "infer_runtime.h"
#include "parameter_loader.h"
#include "plain_cnn.h"

namespace trident::neujeans {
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
inline constexpr const char *name = "resnet18_neujeans_q20";
inline constexpr const char *threads_env = "RESNET18_THREADS";
inline constexpr const char *results_env = "RESNET18_RESULT_DIR";
inline auto make_runtime(unsigned log_n, unsigned fixture_p_count = 0) {
  const auto chain = trident::resnet18::q_bits();
  return trident::resnet18::make_runtime(log_n, fixture_p_count, chain);
}
inline auto load_weights() { return load_resnet18_parameters(); }
inline auto model_root() { return resnet18_root(); }
inline auto profile_file() {
  return model_root() / "functional_profiles/distribution_d31/profile.txt";
}
inline unsigned expected_packs(unsigned log_n) {
  return log_n == 16 ? 92 : 184;
}
} // namespace trident::neujeans
