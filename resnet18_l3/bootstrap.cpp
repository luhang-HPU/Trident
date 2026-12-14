#include "bootstrap.h"

#include "parallel_utils.h"
#include "poseidon/advance/bootstrapper.h"
#include "poseidon/factory/poseidon_factory.h"

#include <algorithm>
#include <cmath>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace trident::resnet18_l3 {
using namespace poseidon;

std::vector<std::uint32_t> q_bits() {
    std::vector<std::uint32_t> bits{39, 35, 35, 35};
    bits.insert(bits.end(), 13, 38);
    bits.insert(bits.end(), 2, 44);
    return bits;
}

std::vector<std::uint32_t> p_bits(unsigned log_n) {
    return std::vector<std::uint32_t>(log_n == 16 ? 5 : 2, 49);
}

PoseidonRuntime make_runtime(unsigned log_n, unsigned fixture_p_count,
                             const std::vector<std::uint32_t> &q_chain) {
    if (log_n < 8 || log_n > 16)
        throw std::invalid_argument("unsupported ResNet18 L3 ring dimension");
    auto special_bits = p_bits(log_n);
    if (fixture_p_count) {
        if (log_n >= 15 || (fixture_p_count != 2 && fixture_p_count != 5))
            throw std::invalid_argument("invalid small-ring fixture P basis");
        special_bits.assign(fixture_p_count, 49);
    }
    auto *factory = PoseidonFactory::get_instance();
    factory->set_device_type(DEVICE_SOFTWARE);
    // The core's standard-bound table ends at N=32768. Use the fixed Q/P
    // lists above for N=65536, as in the original compact profile.
    ParametersLiteral params(CKKS, log_n, log_n - 1, 35, 0, 0, 0, {}, {},
                             log_n == 15 ? sec_level_type::tc128 : sec_level_type::none);
    params.set_log_modulus(q_chain, special_bits);
    auto context = factory->create_poseidon_context(params);
    if (context.key_switch_variant() != HYBRID)
        throw std::logic_error("ResNet18 L3 requires HYBRID");
    auto evaluator = factory->create_ckks_evaluator(context);
    KeyGenerator keys(context, sample_main_ternary_key(context));
    PublicKey public_key;
    keys.create_public_key(public_key);
    return PoseidonRuntime(std::move(context), std::move(evaluator), std::move(public_key),
                           keys.secret_key(), {}, {}, {}, kScale);
}

void require_state(const Ciphertext &ct, unsigned level, const char *operation, double scale) {
    if (!ct.is_valid() || ct.size() != 2 || !ct.is_ntt_form() || ct.level() != level ||
        !std::isfinite(ct.scale()) || std::abs(ct.scale() / scale - 1) > 1e-8) {
        std::ostringstream error;
        error.precision(17);
        error << operation << ": expected L" << level << " at scale " << scale << ", got L"
              << ct.level() << " with scale " << ct.scale();
        throw std::runtime_error(error.str());
    }
}

struct Bootstrap::Worker {
    PoseidonContext context;
    CKKSEncoder encoder;
    std::unique_ptr<EvaluatorCkksBase> evaluator;
    ParallelDft dft;

    Worker(const PoseidonContext &ctx, unsigned threads)
        : context(ctx), encoder(context),
          evaluator(PoseidonFactory::get_instance()->create_ckks_evaluator(context)),
          dft(context, threads) {}
};

Bootstrap::~Bootstrap() = default;

Bootstrap::Bootstrap(PoseidonRuntime &runtime, unsigned workers)
    : runtime_(runtime), workers_(workers), encapsulation_(runtime.context, runtime.secret_key) {
    if (!workers || workers > 48)
        throw std::invalid_argument("bootstrap workers must be in 1..48");
    const auto &params = *runtime.context.parameters_literal();
    if (params.q().size() != kTopLevel + 1)
        throw std::invalid_argument("incorrect Q19 bootstrap context");

    HomomorphicDFTMatrixLiteral s2c(decode, params.log_n(), params.log_slots(), 2, {1, 1}, true, 1.,
                                    false, 1);
    auto raw = s2c.gen_matrices();
    s2c_first_.set_step(1);
    s2c_first_.data().resize(1);
    gen_linear_transform_bsgs(s2c_first_.data()[0], s2c_first_.rot_index(), runtime.encoder, raw[0],
                              2, double(params.q()[2].value()), 1, params.log_slots());
    s2c_last_ = std::move(raw[1]);
    s2c_last_n1_ = find_best_bsgs_ratio(s2c_last_, params.slot(), 1);
    add_matrix_rot_to_list(s2c_last_, s2c_last_rotations_, s2c_last_n1_, params.slot(), false);

    HomomorphicDFTMatrixLiteral c2s(encode, params.log_n(), params.log_slots(), kTopLevel, {1, 1},
                                    true, 1. / 12., false, 2);
    raw = c2s.gen_matrices();
    c2s_.set_step(1);
    c2s_.data().resize(2);
    const double q0 = double(params.q()[0].value());
    for (unsigned i = 0; i < 2; ++i) {
        const unsigned level = kTopLevel - i;
        double scale = double(params.q()[level].value());
        // The last C2S multiplication moves from q0 units to 2^38.
        if (i == 1)
            scale *= kBootstrapScale / q0;
        gen_linear_transform_bsgs(c2s_.data()[i], c2s_.rot_index(), runtime.encoder, raw[i], level,
                                  scale, 2, params.log_slots());
    }

    const auto file_name =
        resnet18_root().parent_path() / "resnet20/functional_params/carrier_k12_d31.txt";
    std::ifstream file(file_name);
    std::string magic;
    unsigned bound, doublings, degree;
    if (!(file >> magic >> bound >> doublings >> degree) || magic != "COMPLEX_CARRIER_V1" ||
        bound != 12 || doublings != 3 || degree != 31)
        throw std::runtime_error("invalid D31 carrier header");
    carrier_.data().resize(32);
    for (auto &coefficient : carrier_.data()) {
        double real, imag;
        if (!(file >> real >> imag) || !std::isfinite(real) || !std::isfinite(imag))
            throw std::runtime_error("invalid D31 carrier coefficient");
        coefficient = {real, imag};
    }
    carrier_.basis_type() = Chebyshev;
    carrier_.max_degree() = 31;
    carrier_.lead() = carrier_.is_even() = carrier_.is_odd() = true;
}

std::set<int> Bootstrap::rotations() const {
    std::set<int> steps{0}; // Conjugation.
    steps.insert(s2c_first_.rot_index().begin(), s2c_first_.rot_index().end());
    steps.insert(s2c_last_rotations_.begin(), s2c_last_rotations_.end());
    steps.insert(c2s_.rot_index().begin(), c2s_.rot_index().end());
    return steps;
}

std::vector<Ciphertext> Bootstrap::evaluate(const std::vector<Ciphertext> &input,
                                            const FunctionalReluSite &site) {
    if (input.empty() || !site.fit || site.fit->cosine.size() != 31 ||
        site.fit->sine.size() != 31 || !std::isfinite(site.bound) || site.bound <= 0)
        throw std::invalid_argument("invalid ResNet18 bootstrap site");
    for (const auto &ct : input)
        require_state(ct, kS2CInputLevel, "S2C input");
    const auto &params = *runtime_.context.parameters_literal();
    auto raw = s2c_last_;
    const double gain = double(params.q()[0].value()) / kScale * site.fit->phase / site.bound;
    for (auto &[rotation, diagonal] : raw)
        for (auto &value : diagonal)
            value *= gain;
    LinearMatrixGroup s2c_last;
    s2c_last.set_step(1);
    s2c_last.data().resize(1);
    gen_linear_transform_bsgs(s2c_last.data()[0], s2c_last.rot_index(), runtime_.encoder, raw, 1,
                              double(params.q()[1].value()), 1, params.log_slots(), s2c_last_n1_);
    raw.clear();

    Polynomial harmonic;
    harmonic.data().resize(32);
    harmonic.basis_type() = Monomial;
    harmonic.max_degree() = 31;
    harmonic.lead() = harmonic.is_even() = harmonic.is_odd() = true;
    harmonic[0] = site.fit->constant * site.bound / 2.;
    for (unsigned i = 1; i <= 31; ++i)
        harmonic[i] = std::complex<double>(site.fit->cosine[i - 1], -site.fit->sine[i - 1]) *
                      (site.bound / 2.);

    const unsigned outer = std::min<std::size_t>(workers_, input.size());
    auto &pool = worker_groups_[outer];
    if (pool.empty())
        for (unsigned i = 0; i < outer; ++i)
            pool.push_back(std::make_unique<Worker>(runtime_.context, workers_ / outer));
    const auto &relin = runtime_.relin_keys;
    const auto &keys = runtime_.galois_keys;
    std::vector<Ciphertext> output(input.size());
    resnet18_parallel_for(outer, [&](std::size_t worker) {
        auto &w = *pool[worker];
        auto &eval = *w.evaluator;
        Bootstrapper raiser(w.context, eval, w.encoder, params.log_slots(), 12, kScale, kScale);
        for (std::size_t i = worker; i < input.size(); i += outer) {
            Ciphertext value;
            w.dft.evaluate(input[i], s2c_first_, value, keys);
            require_state(value, 1, "S2C first factor");
            w.dft.evaluate(value, s2c_last, value, keys);
            require_state(value, 0, "S2C second factor");
            auto ephemeral = encapsulation_.to_ephemeral(value);
            Ciphertext raised;
            raiser.mod_raise(ephemeral, raised);
            const double q0 = double(params.q()[0].value());
            raised.scale() = q0;
            require_state(raised, kTopLevel, "ModRaise", q0);
            raised = encapsulation_.to_main(raised);
            w.dft.evaluate(raised, c2s_, value, keys);
            Ciphertext conjugate;
            eval.conjugate(value, keys, conjugate);
            eval.add(value, conjugate, value);
            require_state(value, 16, "C2S", kBootstrapScale);
            w.dft.evaluate_polynomial(carrier_, value, value, kBootstrapScale, relin);
            require_state(value, 11, "carrier", kBootstrapScale);
            for (unsigned j = 0; j < 3; ++j) {
                eval.multiply_relin_dynamic(value, value, value, relin);
                eval.rescale(value, value);
                // Squaring divides by the actual prime. The harmonic
                // evaluator reads that scale and restores the target scale.
                if (value.level() != 10 - j || !std::isfinite(value.scale()) || value.scale() <= 0)
                    throw std::runtime_error("carrier square did not consume exactly one level");
            }
            w.dft.evaluate_polynomial(harmonic, value, value, kScale, relin);
            eval.conjugate(value, keys, conjugate);
            eval.add(value, conjugate, value);
            require_state(value, kApplicationLevel, "bootstrap output");
            output[i] = std::move(value);
        }
    });
    return output;
}
} // namespace trident::resnet18_l3
