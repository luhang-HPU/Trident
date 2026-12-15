#include "parallel_dft.h"
#ifdef RESNET20_PARALLEL_HYBRID
#include "poseidon/key/cpu_hybrid_workers.h"
#endif
#include "parallel_utils.h"
#include "poseidon/advance/homomorphic_linear_transform.h"
#include "poseidon/factory/poseidon_factory.h"
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <map>
namespace trident {
using namespace poseidon;
ParallelDft::ParallelDft(const PoseidonContext &context, unsigned workers) {
  if (workers < 1 || workers > 64)
    throw std::invalid_argument("DFT workers must be 1..64");
  const char *sharing = std::getenv("RESNET20_SHARED_HOIST");
  shared_hoist_ = !sharing || std::string(sharing) != "0";
  workspaces_.resize(workers);
  auto local_context = context;
  for (unsigned i = 0; i < workers; ++i) {
    evaluators_.push_back(
        PoseidonFactory::get_instance()->create_ckks_evaluator(local_context));
    encoders_.push_back(std::make_unique<CKKSEncoder>(context));
  }
}
void ParallelDft::evaluate(const Ciphertext &input,
                           const LinearMatrixGroup &matrices,
                           Ciphertext &output, const GaloisKeys &keys) const {
  std::lock_guard<std::mutex> guard(evaluation_mutex_);
  Ciphertext current = input;
  const unsigned nw = evaluators_.size();
  for (const auto &matrix : matrices.data()) {
    auto [index, unused, baby_steps] =
        bsgs_index(matrix.plain_vec, 1 << matrix.log_slots, matrix.n1);
    std::vector<int> steps;
    for (int step : baby_steps)
      if (step)
        steps.push_back(step);
    using Clock = std::chrono::steady_clock;
    const auto started = Clock::now();
    const auto before = prepared_source_.decomposition_count();
    if (shared_hoist_ && !steps.empty())
      evaluators_[0]->prepare_hoisted_rotations(current, prepared_source_, nw);
    const auto prepared_at = Clock::now();
    std::vector<Ciphertext> rotated(steps.size());
    resnet20_parallel_workers(nw, [&](unsigned w) {
      std::vector<int> local;
      for (size_t i = w; i < steps.size(); i += nw)
        local.push_back(steps[i]);
      CpuHoistWorkspace workspace;
      std::vector<Ciphertext> values;
      if (!local.empty()) {
        if (shared_hoist_)
          evaluators_[w]->rotate_many_prepared(prepared_source_, local, keys,
                                               workspaces_[w], values);
        else
          evaluators_[w]->rotate_many_hoisted(current, local, keys, workspace,
                                              values);
      }
      for (size_t j = 0, i = w; j < values.size(); ++j, i += nw)
        rotated[i] = std::move(values[j]);
    });
    const auto babies_at = Clock::now();
    std::map<int, size_t> lookup;
    for (size_t i = 0; i < steps.size(); ++i)
      lookup.emplace(steps[i], i);
    std::vector<std::pair<int, std::vector<int>>> groups(index.begin(),
                                                         index.end());
    std::vector<Ciphertext> partial(groups.size());
    const auto group_workers = std::min<unsigned>(nw, groups.size());
#ifdef RESNET20_PARALLEL_HYBRID
    const auto budget = cpu_hybrid::WorkerScope::current();
#endif
    resnet20_parallel_workers(group_workers, [&](unsigned w) {
#ifdef RESNET20_PARALLEL_HYBRID
      cpu_hybrid::WorkerScope group_budget(budget / group_workers);
#endif
      auto &evaluator = *evaluators_[w];
      for (size_t j = w; j < groups.size(); j += group_workers) {
        Ciphertext sum;
        for (int baby : groups[j].second) {
          const auto &value = baby ? rotated.at(lookup.at(baby)) : current;
          evaluator.multiply_plain_accumulate(
              value, matrix.plain_vec.at(baby + groups[j].first), sum);
        }
        if (groups[j].first)
          evaluator.rotate(sum, partial[j], groups[j].first, keys);
        else
          partial[j] = std::move(sum);
      }
    });
    Ciphertext total = std::move(partial.at(0));
    for (size_t i = 1; i < partial.size(); ++i)
      evaluators_[0]->add(total, partial[i], total);
    evaluators_[0]->rescale_dynamic(total, current, current.scale());
    if (std::getenv("RESNET20_DFT_TRACE"))
      std::cerr
          << "dft_matrix level=" << matrix.level << " n1=" << matrix.n1
          << " diagonals=" << matrix.plain_vec.size()
          << " shared=" << shared_hoist_
          << " decomp_count=" << prepared_source_.decomposition_count() - before
          << " prepare_ms="
          << std::chrono::duration<double, std::milli>(prepared_at - started)
                 .count()
          << " babies_ms="
          << std::chrono::duration<double, std::milli>(babies_at - prepared_at)
                 .count()
          << " groups_ms="
          << std::chrono::duration<double, std::milli>(Clock::now() - babies_at)
                 .count()
          << std::endl;
  }
  output = std::move(current);
}
void ParallelDft::evaluate_polynomial(const Polynomial &polynomial,
                                      const Ciphertext &input,
                                      Ciphertext &output, double target_scale,
                                      const RelinKeys &keys) const {
  std::lock_guard<std::mutex> guard(evaluation_mutex_);
  std::vector<EvaluatorCkksBase *> evaluators;
  std::vector<const CKKSEncoder *> encoders;
  for (size_t i = 0; i < evaluators_.size(); ++i) {
    evaluators.push_back(evaluators_[i].get());
    encoders.push_back(encoders_[i].get());
  }
  FrozenPolynomialOptions options;
  auto enabled = [](const char *name) {
    const char *v = std::getenv(name);
    return !v || std::string(v) != "0";
  };
  options.parallel_powers = enabled("RESNET20_PARALLEL_POWERS");
  options.cache_plaintexts = enabled("RESNET20_POLY_PLAIN_CACHE");
  options.cache_plan = enabled("RESNET20_POLY_PLAN_CACHE");
  options.trace = std::getenv("RESNET20_POLY_TRACE") != nullptr;
  evaluators_[0]->evaluate_frozen_polynomial_parallel(
      polynomial, input, output, target_scale, keys, evaluators, encoders,
      options);
}

} // namespace trident
