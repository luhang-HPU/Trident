#include "functional_relu.h"
#include "sparse_encapsulation.h"
#include "infer_config.h"
#include "parallel_utils.h"
#include "encrypted_inference_timer.h"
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
    std::shared_ptr<const FunctionalReluProfile> profile,
    std::shared_ptr<const SparseEncapsulation> encapsulation)
    : context_(context), preparation_encoder_(context),
      prepared_(context, preparation_encoder_, initial_plan(plan, profile),
          profile ? *profile->sites.at(0).fit : std::move(fit), carrier_file),
      profile_(std::move(profile)), encapsulation_(std::move(encapsulation))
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
            cipher.level() < plan.transform_depth ||
            std::abs(cipher.scale()/plan.application_scale-1)>1e-10)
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
            // Only round floating-point noise after operators have actually
            // rescaled to the target. Never spend a hidden multiply/rescale.
            if (std::abs(aligned.scale()/plan.application_scale-1)>1e-10)
                throw std::invalid_argument("859-bit operator failed exact scale planning");
            aligned.scale()=plan.application_scale;
            prepared.evaluate_with_encoder(aligned, output.at(i), *worker.evaluator,
                worker.encoder, relin, rotations, {}, encapsulation_.get());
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

std::vector<Ciphertext> ResNet18FunctionalRelu::refresh_identity(
    const std::vector<Ciphertext> &input,const RelinKeys &relin,const GaloisKeys &rotations,double bound)
{
    resnet18_timing::ScopedEncryptedInferenceOperation inference_timer;
    std::lock_guard<std::mutex> lock(evaluation_mutex_);
    if (!identity_ || identity_->plan().bound != bound)
    {
        auto fit=trident::FrozenRelu::load(std::filesystem::path(__FILE__).parent_path()/"identity_d15.txt");
        identity_=std::make_unique<trident::PreparedFunctionalBootstrap>(prepared_,preparation_encoder_,bound,std::move(fit));
    }
    auto output=evaluate_prepared(*identity_,input,relin,rotations,{});
    auto &worker=*workers_.front();
    for(auto &cipher:output)
    {
        if(cipher.level()!=5) throw std::runtime_error("D15 identity must leave L5 before final normalization");
        const double prime=static_cast<double>(context_.parameters_literal()->q().at(5).value());
        const double plain_scale=prime*prepared_.plan().application_scale/cipher.scale();
        worker.evaluator->multiply_const(cipher,1.0,plain_scale,cipher,worker.encoder);
        worker.evaluator->rescale(cipher,cipher);
        if(cipher.level()!=4 || std::abs(cipher.scale()/prepared_.plan().application_scale-1)>1e-10)
            throw std::runtime_error("D15 identity normalization failed");
    }
    return output;
}
