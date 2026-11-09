#include "functional_relu.h"
#include "infer_config.h"
#include "parallel_utils.h"
#include "poseidon/factory/poseidon_factory.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <mutex>
#include <stdexcept>

using namespace poseidon;

namespace {
trident::FunctionalBootstrapPlan initial_plan(trident::FunctionalBootstrapPlan plan,
    const std::shared_ptr<const FunctionalReluProfile> &profile)
{
    if (profile) plan.bound = profile->sites.at(0).bound;
    return plan;
}
}

struct ResNet18FunctionalRelu::Worker
{
    PoseidonContext context;
    CKKSEncoder encoder;
    std::unique_ptr<EvaluatorCkksBase> evaluator;
    explicit Worker(const PoseidonContext &source)
        : context(source), encoder(context),
          evaluator(PoseidonFactory::get_instance()->create_ckks_evaluator(context)) {}
};

ResNet18FunctionalRelu::ResNet18FunctionalRelu(const PoseidonContext &context,
    const trident::FunctionalBootstrapPlan &plan, trident::FrozenRelu fit,
    const std::filesystem::path &carrier_file, std::size_t workers,
    std::shared_ptr<const FunctionalReluProfile> profile)
    : context_(context), preparation_encoder_(context),
      prepared_(context, preparation_encoder_, initial_plan(plan, profile),
          profile ? *profile->sites.at(0).fit : std::move(fit), carrier_file),
      profile_(std::move(profile))
{
    if (workers == 0 || workers > 256)
        throw std::invalid_argument("functional worker count must be in [1,256]");
    for (std::size_t i = 0; i < workers; ++i)
        workers_.push_back(std::make_unique<Worker>(context));
}

ResNet18FunctionalRelu::~ResNet18FunctionalRelu() = default;

std::vector<Ciphertext> ResNet18FunctionalRelu::evaluate(
    const std::vector<Ciphertext> &input, const RelinKeys &relin,
    const GaloisKeys &rotations, const Progress &progress)
{
    std::lock_guard<std::mutex> lock(evaluation_mutex_);
    if (profile_) throw std::invalid_argument("profile activation requires evaluate_site");
    return evaluate_prepared(prepared_, input, relin, rotations, progress);
}

std::vector<Ciphertext> ResNet18FunctionalRelu::evaluate_site(const std::string &name,
    const std::vector<Ciphertext> &input, const RelinKeys &relin,
    const GaloisKeys &rotations, const Progress &progress)
{
    std::lock_guard<std::mutex> lock(evaluation_mutex_);
    const auto &names = resnet18_relu_sites();
    if (std::find(names.begin(), names.end(), name) == names.end())
        throw std::invalid_argument("unknown functional activation site: " + name);
    if (!profile_) return evaluate_prepared(prepared_, input, relin, rotations, progress);
    const auto &site = profile_->at(name);
    if (site.name == profile_->sites.front().name)
        return evaluate_prepared(prepared_, input, relin, rotations, progress);
    auto found = std::find_if(site_cache_.begin(), site_cache_.end(),
        [&](const auto &entry) { return entry.name == name; });
    if (found != site_cache_.end()) site_cache_.splice(site_cache_.begin(), site_cache_, found);
    else
    {
        // Release the old plan before allocating the replacement, bounding peak memory.
        if (site_cache_.size() == 2) site_cache_.pop_back();
        auto prepared = std::make_unique<trident::PreparedFunctionalBootstrap>(prepared_,
            preparation_encoder_, site.bound, *site.fit);
        site_cache_.push_front(CachedSite{name, std::move(prepared)});
    }
    return evaluate_prepared(*site_cache_.front().prepared, input, relin, rotations, progress);
}

std::vector<Ciphertext> ResNet18FunctionalRelu::evaluate_prepared(
    const trident::PreparedFunctionalBootstrap &prepared,
    const std::vector<Ciphertext> &input, const RelinKeys &relin,
    const GaloisKeys &rotations, const Progress &progress)
{
    const auto &plan = prepared.plan();
    // Reject the complete batch before starting workers or mutating outputs.
    for (const auto &cipher : input)
    {
        if (!cipher.is_valid() || cipher.size() != 2 || !cipher.is_ntt_form() ||
            !context_.crt_context()->get_context_data(cipher.parms_id()) ||
            !std::isfinite(cipher.scale()) || cipher.scale() <= 0 ||
            cipher.level() < plan.transform_depth + (cipher.scale() != plan.application_scale))
            throw std::invalid_argument("invalid functional pack or insufficient scale-alignment budget");
    }
    std::vector<Ciphertext> output(input.size());
    const auto count = std::min(input.size(), workers_.size());
    std::mutex progress_mutex;
    resnet18_parallel_for_with_thread_count(count, count, [&](std::size_t worker_index) {
        auto &worker = *workers_.at(worker_index);
        for (std::size_t i = worker_index; i < input.size(); i += count)
        {
            const auto start = std::chrono::steady_clock::now();
            Ciphertext aligned = input.at(i);
            if (aligned.scale() != plan.application_scale)
            {
                // A real multiply/rescale preserves the value and consumes one
                // reserved level. Metadata is rounded only after arithmetic.
                const double prime = static_cast<double>(context_.parameters_literal()->q().at(aligned.level()).value());
                const double coefficient_scale = plan.application_scale * prime / aligned.scale();
                if (!std::isfinite(coefficient_scale) || coefficient_scale < 1)
                    throw std::invalid_argument("invalid functional input scale correction");
                worker.evaluator->multiply_const(aligned, 1.0, coefficient_scale, aligned, worker.encoder);
                worker.evaluator->rescale(aligned, aligned);
                if (std::abs(aligned.scale() / plan.application_scale - 1) > 1e-12)
                    throw std::runtime_error("functional input scale alignment failed");
                aligned.scale() = plan.application_scale;
            }
            prepared.evaluate_with_encoder(aligned, output.at(i), *worker.evaluator,
                worker.encoder, relin, rotations);
            if (progress)
            {
                const double ms = std::chrono::duration<double, std::milli>(
                    std::chrono::steady_clock::now() - start).count();
                std::lock_guard<std::mutex> lock(progress_mutex);
                progress(i, input.at(i).level(), ms);
            }
        }
    });
    return output;
}
