#include "functional_relu.h"
#include "infer_config.h"
#include "sparse_encapsulation.h"
#include "parallel_utils.h"
#include "poseidon/factory/poseidon_factory.h"
#include <chrono>
#include <cmath>
using namespace poseidon;
struct ResNet50FunctionalRelu::Worker {
    PoseidonContext context;
    CKKSEncoder encoder;
    std::unique_ptr<EvaluatorCkksBase> evaluator;
    trident::PreparedFunctionalBootstrap prepared;
    unsigned inner = 0;
    std::string site_name;
    std::unique_ptr<trident::PreparedFunctionalBootstrap> site_prepared;
    Worker(const PoseidonContext &context, const trident::PreparedFunctionalBootstrap &base,
           const trident::FrozenRelu &fit, std::shared_ptr<const SparseEncapsulation> encapsulation)
        : context(context), encoder(this->context),
          evaluator(PoseidonFactory::get_instance()->create_ckks_evaluator(this->context)),
          prepared(base, encoder, base.plan().bound, fit) {
        prepared.set_sparse_encapsulation(std::move(encapsulation));
    }
};
ResNet50FunctionalRelu::ResNet50FunctionalRelu(
    const PoseidonContext &context, const trident::FunctionalBootstrapPlan &plan,
    trident::FrozenRelu fit, const std::filesystem::path &carrier, std::size_t workers,
    std::shared_ptr<const SparseEncapsulation> encapsulation,
    std::shared_ptr<const FunctionalReluProfile> profile)
    : profile_(std::move(profile)), context_(context), encoder_(context),
      prepared_(context, encoder_, plan, fit, carrier), budget_(16) {
    prepared_.set_sparse_encapsulation(encapsulation);
    if (const auto *text = std::getenv("RESNET50_BOOTSTRAP_THREADS"))
        budget_ = std::stoul(text);
    if (!budget_ || budget_ > 48 || !workers || workers > 48)
        throw std::invalid_argument("invalid functional thread budget");
    if (const auto *value = std::getenv("RESNET50_BOOTSTRAP_PACK_WORKERS"))
        outer_limit_ = std::stoul(value);
    if (!outer_limit_ || outer_limit_ > 16)
        throw std::invalid_argument("invalid pack worker count");
    const unsigned outer = std::min<unsigned>({16, budget_, static_cast<unsigned>(workers)});
    for (unsigned i = 0; i < outer; ++i)
        workers_.push_back(std::make_unique<Worker>(context, prepared_, fit, encapsulation));
}
ResNet50FunctionalRelu::~ResNet50FunctionalRelu() = default;
void ResNet50FunctionalRelu::configure_threads(unsigned total, unsigned packs) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!total || total > 48 || !packs || packs > workers_.size() || packs > total)
        throw std::invalid_argument("invalid functional concurrency");
    budget_ = total;
    outer_limit_ = packs;
}
std::vector<Ciphertext> ResNet50FunctionalRelu::evaluate(const std::vector<Ciphertext> &input,
                                                         const RelinKeys &relin,
                                                         const GaloisKeys &keys,
                                                         const Progress &progress) {
    if (profile_)
        throw std::invalid_argument("profile requires a named activation site");
    return evaluate_impl(input, relin, keys, progress, nullptr);
}
std::vector<Ciphertext> ResNet50FunctionalRelu::evaluate_site(const std::string &name,
                                                              const std::vector<Ciphertext> &input,
                                                              const RelinKeys &relin,
                                                              const GaloisKeys &keys,
                                                              const Progress &progress) {
    return evaluate_impl(input, relin, keys, progress, profile_ ? &profile_->at(name) : nullptr);
}
std::vector<Ciphertext> ResNet50FunctionalRelu::evaluate_impl(const std::vector<Ciphertext> &input,
                                                              const RelinKeys &relin,
                                                              const GaloisKeys &keys,
                                                              const Progress &progress,
                                                              const FunctionalReluSite *site) {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto &p = plan();
    for (const auto &ct : input)
        if (!ct.is_valid() || ct.size() != 2 || !ct.is_ntt_form() ||
            !context_.crt_context()->get_context_data(ct.parms_id()) ||
            !std::isfinite(ct.scale()) || ct.scale() <= 0 ||
            ct.level() < p.transform_depth + (ct.scale() != p.application_scale))
            throw std::invalid_argument("invalid functional pack or scale alignment budget");
    std::vector<Ciphertext> output(input.size());
    const unsigned outer = std::min<size_t>({input.size(), workers_.size(), outer_limit_});
    if (!outer)
        return output;
    const unsigned inner = std::max(1u, budget_ / outer);
    for (unsigned w = 0; w < outer; ++w)
        if (workers_[w]->inner != inner) {
            workers_[w]->prepared.enable_parallel_dft(inner);
            workers_[w]->inner = inner;
            workers_[w]->site_prepared.reset();
            workers_[w]->site_name.clear();
        }
    std::mutex progress_mutex;
    resnet18_parallel_for(outer, [&](std::size_t w) {
        auto &worker = *workers_[w];
        if (site && worker.site_name != site->name) {
            worker.site_prepared = std::make_unique<trident::PreparedFunctionalBootstrap>(
                worker.prepared, worker.encoder, site->bound, *site->fit);
            worker.site_name = site->name;
        }
        auto &selected = site ? *worker.site_prepared : worker.prepared;
        for (std::size_t i = w; i < input.size(); i += outer) {
            const auto start = std::chrono::steady_clock::now();
            Ciphertext aligned = input[i];
            if (aligned.scale() != p.application_scale) {
                const auto prime =
                    double(context_.parameters_literal()->q()[aligned.level()].value());
                const auto scale = p.application_scale * prime / aligned.scale();
                if (!std::isfinite(scale) || scale < 1)
                    throw std::invalid_argument("invalid alignment scale");
                worker.evaluator->multiply_const(aligned, 1.0, scale, aligned, worker.encoder);
                worker.evaluator->rescale(aligned, aligned);
                if (std::abs(aligned.scale() / p.application_scale - 1) > 1e-12)
                    throw std::runtime_error("scale alignment failed");
                aligned.scale() = p.application_scale;
            }
            selected.evaluate_with_encoder(aligned, output[i], *worker.evaluator, worker.encoder,
                                           relin, keys);
            if (progress) {
                std::lock_guard<std::mutex> guard(progress_mutex);
                progress(i, input[i].level(),
                         std::chrono::duration<double, std::milli>(
                             std::chrono::steady_clock::now() - start)
                             .count());
            }
        }
    });
    return output;
}
