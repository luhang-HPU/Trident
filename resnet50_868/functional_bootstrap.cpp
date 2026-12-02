#include "functional_bootstrap.h"
#include "sparse_encapsulation.h"
#include "parallel_dft.h"
#include "poseidon/advance/bootstrapper.h"

#include <algorithm>
#include <cmath>
#include <fstream>
#include <set>
#include <stdexcept>
#include <utility>
#include <mutex>
#include <map>
#include <sstream>

namespace trident {
using namespace poseidon;
namespace {
unsigned polynomial_depth(unsigned degree) {
    unsigned depth = 0;
    for (; degree; degree >>= 1)
        ++depth;
    return depth;
}
void require(bool ok, const char *message) {
    if (!ok)
        throw std::invalid_argument(message);
}
void check_level(const Ciphertext &value, unsigned level, double scale, const char *stage) {
    if (value.level() != level || !std::isfinite(value.scale()) ||
        std::abs(value.scale() / scale - 1) > 1e-4)
        throw std::runtime_error(std::string(stage) + ": unexpected level/scale: level=" +
                                 std::to_string(value.level()) +
                                 " log_scale=" + std::to_string(std::log2(value.scale())));
}
void run_polynomial(const Polynomial &polynomial, const Ciphertext &input, Ciphertext &output,
                    double target_scale, EvaluatorCkksBase &evaluator, const RelinKeys &relin,
                    CKKSEncoder &encoder) {
    evaluator.evaluate_frozen_polynomial(polynomial, input, output, target_scale, relin, encoder);
}
} // namespace

struct PreparedFunctionalBootstrap::StCCache {
    std::mutex mutex_;
    std::map<std::string, std::shared_ptr<const LinearMatrixGroup>> matrices;
};

FrozenRelu FrozenRelu::load(const std::filesystem::path &path) {
    std::ifstream file(path);
    std::string magic;
    unsigned degree = 0;
    FrozenRelu fit;
    require(bool(file >> magic) && magic == "RELU_TRIG_V1", "invalid ReLU coefficient header");
    require(bool(file >> fit.phase >> degree >> fit.sampled_error >> fit.constant),
            "incomplete ReLU coefficient header");
    require((degree == 15 || degree == 31) && fit.phase > 0 && fit.phase < 0.5 &&
                std::isfinite(fit.constant) && std::isfinite(fit.sampled_error) &&
                fit.sampled_error > 0,
            "invalid ReLU fit parameters");
    fit.cosine.resize(degree);
    fit.sine.resize(degree);
    for (unsigned k = 0; k < degree; ++k)
        require(bool(file >> fit.cosine[k] >> fit.sine[k]) && std::isfinite(fit.cosine[k]) &&
                    std::isfinite(fit.sine[k]),
                "invalid ReLU coefficient");
    std::string extra;
    require(!(file >> extra), "unexpected trailing ReLU coefficients");
    return fit;
}

double FrozenRelu::evaluate(double input, double bound) const {
    require(std::isfinite(input) && std::isfinite(bound) && bound > 0, "invalid ReLU input/bound");
    const double angle = 2 * std::acos(-1.0) * phase * input / bound;
    double value = constant;
    for (std::size_t k = 0; k < cosine.size(); ++k)
        value += cosine[k] * std::cos((k + 1) * angle) + sine[k] * std::sin((k + 1) * angle);
    return bound * value;
}

unsigned FunctionalBootstrapPlan::nonlinear_depth() const {
    return polynomial_depth(carrier_degree) + doublings + polynomial_depth(harmonic_degree);
}
void FunctionalBootstrapPlan::validate() const {
    require(transform_depth == 2 && extra_output_levels == 1,
            "ResNet50 requires two transform levels and five output levels");
    require(extra_output_levels <= 16, "unsupported extra application level budget");
    require(cts_bsgs_log_ratio <= 4, "CtS BSGS log ratio must be 0..4");
    require(harmonic_degree == 31, "ResNet50-868 requires D31");
    require(carrier_degree == 31 && doublings == 3 && carrier_bound == 12,
            "carrier requires degree31, K12 and three squarings");
    require(std::isfinite(bound) && bound > 0 && application_scale == std::exp2(40),
            "invalid bound or unsupported application scale");
}
std::vector<std::uint32_t> FunctionalBootstrapPlan::modulus_bits() const {
    validate();
    auto bits = resnet50_868::q_bits();
    if (compact_moduli) {
        // CtS uses the actual Q primes for its plaintext scales. Keep the
        // application and polynomial primes unchanged and narrow only CtS.
        bits[bits.size() - 2] = 40;
        bits.back() = 40;
    }
    return bits;
}

PreparedFunctionalBootstrap::PreparedFunctionalBootstrap(const PoseidonContext &context,
                                                         CKKSEncoder &encoder,
                                                         const FunctionalBootstrapPlan &plan,
                                                         FrozenRelu approximation,
                                                         const std::filesystem::path &carrier_file)
    : context_(context), encoder_(encoder), plan_(plan), approximation_(std::move(approximation)),
      stc_cache_(std::make_shared<StCCache>()) {
    if (const char *ratio = std::getenv("RESNET20_CTS_BSGS_LOG_RATIO")) {
        size_t used = 0;
        const std::string text(ratio);
        const auto n = std::stoul(text, &used);
        require(used == text.size() && n <= 4, "RESNET20_CTS_BSGS_LOG_RATIO must be 0..4");
        plan_.cts_bsgs_log_ratio = static_cast<unsigned>(n);
    }
    prepare_target();
    const auto &params = *context_.parameters_literal();
    // CtS has its 1/2 extraction factor; conjugate-add below recovers the real
    // coefficient half without mixing in the independent imaginary-half offsets.
    HomomorphicDFTMatrixLiteral cts_literal(
        encode, params.log_n(), params.log_slots(), plan_.max_level(),
        std::vector<uint32_t>(plan_.transform_depth, 1), true, 1.0 / plan_.carrier_bound, false,
        plan_.cts_bsgs_log_ratio);
    auto cts = std::make_shared<LinearMatrixGroup>();
    auto matrices = cts_literal.gen_matrices();
    cts->data().resize(matrices.size());
    cts->set_step(1);
    const double q0 = static_cast<double>(params.q().front().value());
    for (unsigned j = 0; j < matrices.size(); ++j) {
        const auto level = plan_.max_level() - j;
        // Read the lifted coefficients at bootstrap_scale and compensate the
        // q0/bootstrap_scale unit change with real matrix multiplications.
        // Split the gain across CtS factors to retain encoding precision and
        // keep each matrix on the ordinary one-rescale scale schedule.
        const double alignment = std::pow(plan_.bootstrap_scale() / q0, 1.0 / matrices.size());
        for (auto &[rotation, diagonal] : matrices[j])
            for (auto &entry : diagonal)
                entry *= alignment;
        double scale = static_cast<double>(params.q()[level].value());
        gen_linear_transform_bsgs(cts->data()[j], cts->rot_index(), encoder_, matrices[j], level,
                                  scale, plan_.cts_bsgs_log_ratio, params.log_slots());
    }
    cts_ = std::move(cts);

    std::ifstream file(carrier_file);
    std::string magic;
    unsigned K = 0, doubles = 0, degree = 0;
    require(bool(file >> magic >> K >> doubles >> degree) && magic == "COMPLEX_CARRIER_V1" &&
                K == plan_.carrier_bound && doubles == plan_.doublings &&
                degree == plan_.carrier_degree,
            "invalid carrier file or plan mismatch");
    auto carrier = std::make_shared<Polynomial>();
    carrier->data().resize(degree + 1);
    for (auto &c : carrier->data()) {
        double re, im;
        require(bool(file >> re >> im) && std::isfinite(re) && std::isfinite(im),
                "invalid carrier coefficient");
        c = {re, im};
    }
    std::string extra;
    require(!(file >> extra), "unexpected trailing carrier coefficients");
    carrier->basis_type() = Chebyshev;
    carrier->max_degree() = degree;
    carrier->lead() = true;
    carrier->is_even() = carrier->is_odd() = true;
    carrier_ = std::move(carrier);
}

PreparedFunctionalBootstrap::PreparedFunctionalBootstrap(const PreparedFunctionalBootstrap &base,
                                                         CKKSEncoder &encoder, double bound,
                                                         FrozenRelu approximation)
    : context_(base.context_), encoder_(encoder), plan_(base.plan_),
      approximation_(std::move(approximation)), stc_cache_(base.stc_cache_), cts_(base.cts_),
      carrier_(base.carrier_), parallel_dft_(base.parallel_dft_),
      encapsulation_(base.encapsulation_) {
    plan_.bound = bound;
    prepare_target();
}

void PreparedFunctionalBootstrap::prepare_target() {
    plan_.validate();
    const auto &params = *context_.parameters_literal();
    require(params.q0_level() == 0 && params.log_slots() == params.log_n() - 1,
            "functional bootstrap requires full slots and a single q0");
    require(params.q().size() == plan_.max_level() + 1 &&
                approximation_.cosine.size() == plan_.harmonic_degree &&
                approximation_.sine.size() == plan_.harmonic_degree,
            "plan/context/fit mismatch");
    require(params.hamming_weight() == 0,
            "ResNet50-868 requires an explicitly sampled uniform main key");
    const auto expected_bits = plan_.modulus_bits();
    for (std::size_t i = 0; i < expected_bits.size(); ++i)
        require(params.q()[i].bit_count() == expected_bits[i], "plan/context Q bit-width mismatch");
    require(std::isfinite(approximation_.phase) && approximation_.phase > 0 &&
                approximation_.phase < 0.5 && std::isfinite(approximation_.constant),
            "invalid frozen fit");
    for (std::size_t k = 0; k < approximation_.cosine.size(); ++k)
        require(std::isfinite(approximation_.cosine[k]) && std::isfinite(approximation_.sine[k]),
                "nonfinite frozen fit coefficient");
    const double q0 = static_cast<double>(params.q().front().value());

    // decode=StC makes the original real slots into the first coefficient half.
    // Only the FINAL existing StC matrix receives the gain. At scale Delta the
    // raw message coefficients then equal q0 * phase * z/b. After lifting,
    // interpreting at q0 gives I + phase*z/b. This is a deliberate change of unit.
    std::ostringstream cache_key;
    cache_key << std::hexfloat << plan_.bound << ':' << approximation_.phase << ':'
              << plan_.application_scale << ':' << plan_.transform_depth;
    {
        std::lock_guard<std::mutex> guard(stc_cache_->mutex_);
        auto found = stc_cache_->matrices.find(cache_key.str());
        if (found != stc_cache_->matrices.end())
            stc_ = found->second;
        else {
            auto stc = std::make_shared<LinearMatrixGroup>();
            HomomorphicDFTMatrixLiteral stc_literal(
                decode, params.log_n(), params.log_slots(), plan_.transform_depth,
                std::vector<uint32_t>(plan_.transform_depth, 1), true, 1.0, false, 1);
            auto matrices = stc_literal.gen_matrices();
            const double gain = q0 / plan_.application_scale * approximation_.phase / plan_.bound;
            for (auto &[rotation, diagonal] : matrices.back())
                for (auto &entry : diagonal)
                    entry *= gain;
            stc->data().resize(matrices.size());
            stc->set_step(1);
            for (unsigned j = 0; j < matrices.size(); ++j) {
                const auto level = plan_.transform_depth - j;
                gen_linear_transform_bsgs(stc->data()[j], stc->rot_index(), encoder_, matrices[j],
                                          level, static_cast<double>(params.q()[level].value()), 1,
                                          params.log_slots());
            }
            if (stc_cache_->matrices.size() >= 64)
                stc_cache_->matrices.erase(stc_cache_->matrices.begin());
            stc_ = stc;
            stc_cache_->matrices.emplace(cache_key.str(), std::move(stc));
        }
    }
    harmonic_.basis_type() = Monomial;
    harmonic_.max_degree() = plan_.harmonic_degree;
    harmonic_.lead() = true;
    harmonic_.is_even() = harmonic_.is_odd() = true;
    harmonic_.data().resize(plan_.harmonic_degree + 1);
    harmonic_[0] = approximation_.constant * plan_.bound / 2;
    for (unsigned k = 1; k <= plan_.harmonic_degree; ++k)
        harmonic_[k] =
            std::complex<double>(approximation_.cosine[k - 1], -approximation_.sine[k - 1]) *
            (plan_.bound / 2);
}

void PreparedFunctionalBootstrap::set_sparse_encapsulation(
    std::shared_ptr<const SparseEncapsulation> value) {
    require(bool(value), "sparse encapsulation is required");
    encapsulation_ = std::move(value);
}
void PreparedFunctionalBootstrap::enable_parallel_dft(unsigned workers) {
    if (workers < 1 || workers > 64)
        throw std::invalid_argument("invalid DFT worker count");
    parallel_dft_ = std::make_shared<ParallelDft>(context_, workers);
}

std::vector<int> PreparedFunctionalBootstrap::rotations() const {
    std::set<int> steps{0}; // conjugation
    steps.insert(stc_->rot_index().begin(), stc_->rot_index().end());
    steps.insert(cts_->rot_index().begin(), cts_->rot_index().end());
    return {steps.begin(), steps.end()};
}

void PreparedFunctionalBootstrap::evaluate(const Ciphertext &input, Ciphertext &output,
                                           EvaluatorCkksBase &evaluator, const RelinKeys &relin,
                                           const GaloisKeys &rotations,
                                           const FunctionalObserver &observer) const {
    evaluate_with_encoder(input, output, evaluator, encoder_, relin, rotations, observer);
}

void PreparedFunctionalBootstrap::evaluate_with_encoder(
    const Ciphertext &input, Ciphertext &output, EvaluatorCkksBase &evaluator, CKKSEncoder &encoder,
    const RelinKeys &relin, const GaloisKeys &rotations, const FunctionalObserver &observer) const {
    require(input.size() == 2 && input.is_ntt_form() && input.level() >= plan_.transform_depth,
            "invalid functional bootstrap input");
    const auto input_context = context_.crt_context()->get_context_data(input.parms_id());
    require(bool(input_context), "input belongs to a different context");
    auto observe = [&](const char *stage, const Ciphertext &ct) {
        if (observer)
            observer(stage, ct);
    };
    require(bool(encapsulation_), "ResNet50-868 requires sparse encapsulation");
    Ciphertext value = input;
    evaluator.drop_modulus(value, value, plan_.transform_depth);
    check_level(value, plan_.transform_depth, plan_.application_scale, "input");
    if (parallel_dft_)
        parallel_dft_->evaluate(value, *stc_, value, rotations);
    else
        evaluator.dft(value, *stc_, value, rotations);
    check_level(value, 0, plan_.application_scale, "StC");
    observe("stc", value);
    value = encapsulation_->to_ephemeral(value);
    observe("encapsulate", value);
    const double q0 = static_cast<double>(context_.parameters_literal()->q().front().value());
    Bootstrapper raiser(context_, evaluator, encoder, context_.parameters_literal()->log_slots(),
                        plan_.carrier_bound, plan_.application_scale, plan_.application_scale);
    Ciphertext raised;
    raiser.mod_raise(value, raised);
    raised.scale() =
        plan_.bootstrap_scale(); // CtS matrices compensate q0/bootstrap_scale arithmetically
    observe("modraise", raised);
    raised = encapsulation_->to_main(raised);
    observe("decapsulate", raised);
    if (parallel_dft_)
        parallel_dft_->evaluate(raised, *cts_, value, rotations);
    else
        evaluator.dft(raised, *cts_, value, rotations);
    Ciphertext conjugated;
    evaluator.conjugate(value, rotations, conjugated);
    evaluator.add(value, conjugated, value);
    const auto cts_level = plan_.max_level() - plan_.transform_depth;
    const double bootstrap_scale = plan_.bootstrap_scale();
    check_level(value, cts_level, bootstrap_scale, "CtS");
    observe("cts", value);
    if (parallel_dft_)
        parallel_dft_->evaluate_polynomial(*carrier_, value, value, bootstrap_scale, relin);
    else
        run_polynomial(*carrier_, value, value, bootstrap_scale, evaluator, relin, encoder);
    check_level(value, cts_level - polynomial_depth(plan_.carrier_degree), bootstrap_scale,
                "carrier");
    observe("carrier", value);
    for (unsigned j = 0; j < plan_.doublings; ++j) {
        evaluator.multiply_relin_dynamic(value, value, value, relin);
        evaluator.rescale_dynamic(value, value, bootstrap_scale);
    }
    observe("periodic", value);
    if (parallel_dft_)
        parallel_dft_->evaluate_polynomial(harmonic_, value, value, plan_.application_scale, relin);
    else
        run_polynomial(harmonic_, value, value, plan_.application_scale, evaluator, relin, encoder);
    evaluator.conjugate(value, rotations, conjugated);
    evaluator.add(value, conjugated, value);
    check_level(value, plan_.output_level(), plan_.application_scale, "output");
    observe("output", value);
    output = std::move(value);
}
} // namespace trident
