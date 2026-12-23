#include "functional_bootstrap.h"
#include "sparse_encapsulation.h"
#include "parallel_dft.h"
#include "poseidon/advance/bootstrapper.h"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <fstream>
#include <set>
#include <stdexcept>
#include <utility>

namespace trident {
using namespace poseidon;
namespace {
unsigned polynomial_depth(unsigned degree) {
    unsigned depth = 0;
    for (; degree; degree >>= 1) ++depth;
    return depth;
}
void require(bool ok, const char* message) {
    if (!ok) throw std::invalid_argument(message);
}
void check_level(const Ciphertext& value, unsigned level, double scale, const char* stage) {
    if (value.level() != level || !std::isfinite(value.scale()) ||
        std::abs(value.scale() / scale - 1) > 1e-4)
        throw std::runtime_error(std::string(stage) + ": unexpected level/scale: level=" +
            std::to_string(value.level()) + " log_scale=" + std::to_string(std::log2(value.scale())));
}
void run_polynomial(const Polynomial& polynomial, const Ciphertext& input, Ciphertext& output,
    double target_scale, EvaluatorCkksBase& evaluator, const RelinKeys& relin,
    CKKSEncoder& encoder) {
    evaluator.evaluate_frozen_polynomial(polynomial, input, output, target_scale, relin, encoder);
}
}

unsigned FunctionalBootstrapPlan::nonlinear_depth() const {
    return polynomial_depth(carrier_degree) + doublings + polynomial_depth(harmonic_degree);
}
void FunctionalBootstrapPlan::validate() const {
    require(cts_bsgs_log_ratio <= 4, "CtS BSGS log ratio must be 0..4");
    require(harmonic_degree==31,"ResNet20 functional profile requires D31");
    require((carrier_degree == 23 || carrier_degree == 31) && doublings == 3 && carrier_bound == 12,
        "carrier requires degree23/31, K12 and three squarings");
    require(std::isfinite(bound) && bound > 0 && application_scale == std::exp2(resnet20::application_scale_bits),
        "invalid bound or unsupported application scale");
}
std::vector<std::uint32_t> FunctionalBootstrapPlan::modulus_bits() const {
    validate();
    return resnet20::q_bits();
}

PreparedFunctionalBootstrap::PreparedFunctionalBootstrap(const PoseidonContext& context,
    CKKSEncoder& encoder, const FunctionalBootstrapPlan& plan, FrozenRelu approximation,
    const std::filesystem::path& carrier_file)
    : context_(context), plan_(plan), approximation_(std::move(approximation)) {
    if(const char* ratio=std::getenv("RESNET20_CTS_BSGS_LOG_RATIO")){
        size_t used=0;const std::string text(ratio);const auto n=std::stoul(text,&used);
        require(used==text.size() && n<=4,"RESNET20_CTS_BSGS_LOG_RATIO must be 0..4");
        plan_.cts_bsgs_log_ratio=static_cast<unsigned>(n);
    }
    prepare_target();
    const auto& params = *context_.parameters_literal();
    // CtS has its 1/2 extraction factor; conjugate-add below recovers the real
    // coefficient half without mixing in the independent imaginary-half offsets.
    HomomorphicDFTMatrixLiteral cts_literal(encode, params.log_n(), params.log_slots(),
        plan_.max_level(), std::vector<uint32_t>(plan_.cts_depth, 1), true,
        1.0 / plan_.carrier_bound, false, plan_.cts_bsgs_log_ratio);
    auto cts = std::make_shared<LinearMatrixGroup>();
    auto matrices=cts_literal.gen_matrices();cts->data().resize(matrices.size());cts->set_step(1);
    const double q0=static_cast<double>(params.q().front().value());
    for(unsigned j=0;j<matrices.size();++j){
        const auto level=plan_.max_level()-j;
        const double alignment=std::pow(plan_.bootstrap_scale()/q0,1.0/matrices.size());
        for(auto& [rotation,diagonal]:matrices[j])for(auto& entry:diagonal)entry*=alignment;
        double scale=static_cast<double>(params.q()[level].value());
        gen_linear_transform_bsgs(cts->data()[j],cts->rot_index(),encoder,matrices[j],level,scale,plan_.cts_bsgs_log_ratio,params.log_slots());
    }
    cts_ = std::move(cts);

    std::ifstream file(carrier_file);
    std::string magic;
    unsigned K = 0, doubles = 0, degree = 0;
    require(bool(file >> magic >> K >> doubles >> degree) && magic == "COMPLEX_CARRIER_V1" &&
        K == plan_.carrier_bound && doubles == plan_.doublings && degree == 31,
        "invalid carrier file or plan mismatch");
    auto carrier = std::make_shared<Polynomial>();
    carrier->data().resize(degree + 1);
    for (auto& c : carrier->data()) {
        double re, im;
        require(bool(file >> re >> im) && std::isfinite(re) && std::isfinite(im), "invalid carrier coefficient");
        c = {re, im};
    }
    std::string extra;
    require(!(file >> extra), "unexpected trailing carrier coefficients");
    // Read/check every frozen C31 coefficient before truncating the carrier.
    // The ReLU harmonic target remains the full frozen D31. Both C23 and C31
    // use five levels; omitting coefficients 24..31 reduces PS work.
    carrier->data().resize(plan_.carrier_degree + 1);
    carrier->basis_type() = Chebyshev;
    carrier->max_degree() = plan_.carrier_degree;
    carrier->lead() = true;
    carrier->is_even() = carrier->is_odd() = true;
    carrier_ = std::move(carrier);
}

void PreparedFunctionalBootstrap::prepare_target() {
    plan_.validate();
    const auto& params = *context_.parameters_literal();
    require(params.q0_level() == 0 && params.log_slots() == params.log_n() - 1,
        "functional bootstrap requires full slots and a single q0");
    require(params.q().size() == plan_.max_level() + 1 &&
        approximation_.cosine.size() == plan_.harmonic_degree &&
        approximation_.sine.size() == plan_.harmonic_degree, "plan/context/fit mismatch");
    require(params.hamming_weight()==0,"ResNet20 functional profile requires an explicitly sampled uniform main key");
    const auto expected_bits = plan_.modulus_bits();
    for (std::size_t i = 0; i < expected_bits.size(); ++i)
        require(params.q()[i].bit_count() == expected_bits[i], "plan/context Q bit-width mismatch");
    require(std::isfinite(approximation_.phase) && approximation_.phase > 0 &&
        approximation_.phase < 0.5 && std::isfinite(approximation_.constant), "invalid frozen fit");
    for (std::size_t k = 0; k < approximation_.cosine.size(); ++k)
        require(std::isfinite(approximation_.cosine[k]) && std::isfinite(approximation_.sine[k]),
            "nonfinite frozen fit coefficient");
    harmonic_.basis_type() = Monomial;
    harmonic_.max_degree() = plan_.harmonic_degree;
    harmonic_.lead() = true;
    harmonic_.is_even() = harmonic_.is_odd() = true;
    harmonic_.data().resize(plan_.harmonic_degree + 1);
    harmonic_[0] = approximation_.constant * plan_.bound / 2;
    for (unsigned k = 1; k <= plan_.harmonic_degree; ++k)
        harmonic_[k] = std::complex<double>(approximation_.cosine[k-1], -approximation_.sine[k-1]) *
            (plan_.bound / 2);
}

void PreparedFunctionalBootstrap::set_sparse_encapsulation(std::shared_ptr<const SparseEncapsulation> value) {
    require(bool(value),"sparse encapsulation is required");encapsulation_=std::move(value);
}
void PreparedFunctionalBootstrap::enable_parallel_dft(unsigned workers) {
    if(workers<1 || workers>64) throw std::invalid_argument("invalid DFT worker count");
    parallel_dft_=std::make_shared<ParallelDft>(context_,workers);
}

std::vector<int> PreparedFunctionalBootstrap::rotations() const {
    std::set<int> steps{0}; // conjugation
    steps.insert(cts_->rot_index().begin(), cts_->rot_index().end());
    return {steps.begin(), steps.end()};
}

void PreparedFunctionalBootstrap::evaluate_from_coefficients(const Ciphertext& input,
    Ciphertext& output, EvaluatorCkksBase& evaluator, CKKSEncoder& encoder,
    const RelinKeys& relin, const GaloisKeys& rotations, const FunctionalObserver& observer) const {
    require(bool(encapsulation_), "sparse encapsulation is required");
    check_level(input, 0, plan_.application_scale, "coefficient input");
    auto observe = [&](const char* stage, const Ciphertext& ct) { if (observer) observer(stage, ct); };
    Ciphertext value = encapsulation_->to_ephemeral(input);
    observe("encapsulate",value);
    Bootstrapper raiser(context_, evaluator, encoder, context_.parameters_literal()->log_slots(),
        plan_.carrier_bound, plan_.application_scale, plan_.application_scale);
    Ciphertext raised;
    raiser.mod_raise(value, raised);
    raised.scale() = plan_.bootstrap_scale(); // raw coefficients/q0 = I + phase*z/b
    observe("modraise", raised);
    raised=encapsulation_->to_main(raised);observe("decapsulate",raised);
    if(parallel_dft_)parallel_dft_->evaluate(raised, *cts_, value, rotations);
    else evaluator.dft(raised, *cts_, value, rotations);
    Ciphertext conjugated;
    evaluator.conjugate(value, rotations, conjugated);
    evaluator.add(value, conjugated, value);
    const auto cts_level = plan_.max_level() - plan_.cts_depth;
    const double bootstrap_scale=plan_.bootstrap_scale();
    check_level(value, cts_level, bootstrap_scale, "CtS");
    observe("cts", value);
    if(parallel_dft_)parallel_dft_->evaluate_polynomial(*carrier_,value,value,bootstrap_scale,relin);
    else run_polynomial(*carrier_, value, value, bootstrap_scale, evaluator, relin, encoder);
    check_level(value, cts_level - polynomial_depth(plan_.carrier_degree), bootstrap_scale, "carrier");
    observe("carrier", value);
    for (unsigned j = 0; j < plan_.doublings; ++j) {
        evaluator.multiply_relin_dynamic(value, value, value, relin);
        evaluator.rescale_dynamic(value, value, bootstrap_scale);
    }
    observe("periodic", value);
    if(parallel_dft_)parallel_dft_->evaluate_polynomial(harmonic_,value,value,plan_.application_scale,relin);
    else run_polynomial(harmonic_, value, value, plan_.application_scale, evaluator, relin, encoder);
    evaluator.conjugate(value, rotations, conjugated);
    evaluator.add(value, conjugated, value);
    check_level(value, plan_.output_level(), plan_.application_scale, "output");
    observe("output", value);
    output = std::move(value);
}
} // namespace trident
