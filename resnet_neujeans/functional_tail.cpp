#include "functional_tail.h"

#include "parallel_utils.h"
#include "infer_config.h"
#include "poseidon/advance/bootstrapper.h"
#include "poseidon/advance/homomorphic_dft.h"

#include <algorithm>
#include <cmath>
#include <fstream>
#include <stdexcept>

namespace trident::neujeans {
using namespace poseidon;

Bootstrap::Bootstrap(const PoseidonContext &context, CKKSEncoder &encoder,
                     const SecretKey &key, double bootstrap_scale,
                     const std::filesystem::path &file, unsigned workers)
    : context_(context), encapsulation_(context, key),
      scale_(context.parameters_literal()->scale()),
      bootstrap_scale_(bootstrap_scale), threads_(workers) {
  const auto &params = *context_.parameters_literal();
  const unsigned q_count = params.q().size();
  if (q_count != 20 || params.q0_level() || !workers || workers > 48)
    throw std::invalid_argument("invalid functional bootstrap context");
  const unsigned top = q_count - 1;
  const unsigned depth = top - 16; // The fixed D31 carrier starts at L16.
  HomomorphicDFTMatrixLiteral c2s(encode, params.log_n(), params.log_slots(),
                                  top, std::vector<std::uint32_t>(depth, 1),
                                  true, 1. / 12., false, 2);
  auto raw = c2s.gen_matrices();
  c2s_.set_step(1);
  c2s_.data().resize(depth);
  const double alignment =
      std::pow(bootstrap_scale_ / double(params.q()[0].value()), 1. / depth);
  for (unsigned j = 0; j < depth; ++j) {
    for (auto &[key, diagonal] : raw[j])
      for (auto &v : diagonal)
        v *= alignment;
    gen_linear_transform_bsgs(c2s_.data()[j], c2s_.rot_index(), encoder, raw[j],
                              top - j, double(params.q()[top - j].value()), 2,
                              params.log_slots());
  }

  std::ifstream coefficients(file);
  std::string magic;
  unsigned k, squares, degree;
  if (!(coefficients >> magic >> k >> squares >> degree) ||
      magic != "COMPLEX_CARRIER_V1" || k != 12 || squares != 3 || degree != 31)
    throw std::runtime_error("invalid carrier header");
  carrier_.data().resize(32);
  for (auto &value : carrier_.data()) {
    double re, im;
    if (!(coefficients >> re >> im) || !std::isfinite(re) || !std::isfinite(im))
      throw std::runtime_error("invalid carrier coefficient");
    value = {re, im};
  }
  carrier_.basis_type() = Chebyshev;
  carrier_.max_degree() = 31;
  carrier_.lead() = carrier_.is_even() = carrier_.is_odd() = true;
}

std::set<int> Bootstrap::rotations() const {
  std::set<int> steps{0};
  steps.insert(c2s_.rot_index().begin(), c2s_.rot_index().end());
  return steps;
}

Tensor Bootstrap::evaluate(Tensor tensor, const FunctionalReluSite &site,
                           const RelinKeys &relin, const GaloisKeys &keys) {
  if (tensor.packs.empty() ||
      tensor.packs.size() != tensor.layout.packs(tensor.channels) ||
      !site.fit || site.fit->cosine.size() != 31 ||
      site.fit->sine.size() != 31 || !std::isfinite(site.bound) ||
      site.bound <= 0)
    throw std::invalid_argument("invalid bootstrap input or site");
  for (const auto &ct : tensor.packs)
    require_level(ct, 0, scale_, "functional bootstrap input");
  const auto &params = *context_.parameters_literal();

  Polynomial harmonic;
  harmonic.data().resize(32);
  harmonic.basis_type() = Monomial;
  harmonic.max_degree() = 31;
  harmonic.lead() = harmonic.is_even() = harmonic.is_odd() = true;
  harmonic[0] = site.fit->constant * site.bound / 2.;
  for (unsigned i = 1; i <= 31; ++i)
    harmonic[i] = Complex(site.fit->cosine[i - 1], -site.fit->sine[i - 1]) *
                  (site.bound / 2.);

  const unsigned outer = std::min(threads_, unsigned(tensor.packs.size()));
  auto &pool = pools_[outer];
  if (pool.empty())
    for (unsigned w = 0; w < outer; ++w)
      pool.push_back(std::make_unique<Worker>(context_, threads_ / outer));
  neujeans_parallel_workers(outer, [&](unsigned w) {
    auto &worker = *pool[w];
    auto &eval = *worker.evaluator;
    Bootstrapper raiser(worker.context, eval, worker.encoder,
                        params.log_slots(), 12, scale_, scale_);
    for (unsigned i = w; i < tensor.packs.size(); i += outer) {
      auto &value = tensor.packs[i];
      auto ephemeral = encapsulation_.to_ephemeral(value);
      Ct raised;
      raiser.mod_raise(ephemeral, raised);
      raised.scale() = bootstrap_scale_;
      require_level(raised, params.q().size() - 1, bootstrap_scale_, "mod raise");
      raised = encapsulation_.to_main(raised);
      worker.dft.evaluate(raised, c2s_, value, keys);
      Ct conjugate;
      eval.conjugate(value, keys, conjugate);
      eval.add(value, conjugate, value);
      require_level(value, 16, bootstrap_scale_, "C2S");
      worker.dft.evaluate_polynomial(carrier_, value, value, bootstrap_scale_,
                                     relin);
      require_level(value, 11, bootstrap_scale_, "D31 carrier");
      for (unsigned j = 0; j < 3; ++j) {
        eval.multiply_relin_dynamic(value, value, value, relin);
        eval.rescale(value, value);
        if (value.level() != 10 - j)
          throw std::runtime_error("unexpected carrier square level");
      }
      worker.dft.evaluate_polynomial(harmonic, value, value, scale_, relin);
      eval.conjugate(value, keys, conjugate);
      eval.add(value, conjugate, value);
      require_level(value, 3, scale_, "bootstrap activation");
    }
  });
  return tensor;
}
} // namespace trident::neujeans
