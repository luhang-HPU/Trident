// CIFAR-10 ResNet20 with a compact, three-level convolution + StC.
#include "../resnet_neujeans_q19/engine.h"
#include "functional_bootstrap.h"
#ifdef RESNET20_PARALLEL_HYBRID
#include "poseidon/key/cpu_hybrid_workers.h"
#include "poseidon/key/keyswitch_hybrid.h"
#endif
#include "infer_runtime.h"
#include "parallel_keys.h"
#include "parameter_loader.h"
#include "plain_cnn.h"
#include "sparse_encapsulation.h"
#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <iomanip>
#include <iostream>
#include <string_view>

namespace {
using namespace trident::neujeans_q19;
using namespace poseidon;
using Clock = std::chrono::steady_clock;
constexpr double boundary = 40.;
constexpr unsigned logn = 15;
using trident::PreparedFunctionalBootstrap;

unsigned number(std::string_view arg) {
  unsigned n;
  auto [ptr, ec] = std::from_chars(arg.data(), arg.data() + arg.size(), n);
  if (ec != std::errc{} || ptr != arg.data() + arg.size() || n >= 1000)
    throw std::invalid_argument("expected an image index in 0..999");
  return n;
}
// Fill the same 16384 slots at each stage: 16*32*32, 32*16*32,
// 64*16*16. The two stride changes also change the border layout.
struct SpatialPlan {
  bool spectral = false;
  Layout layout(unsigned h) const {
    auto border = Layout::Border::compact;
    if (spectral && h == 16)
      border = Layout::Border::pad_columns;
    if (spectral && h == 8)
      border = Layout::Border::padded;
    return Layout(logn, h, border);
  }
  Sampling mode(unsigned h, bool down = false) const {
    if (!spectral)
      return down ? Sampling::window_stride2 : Sampling::window;
    if (down)
      return h == 32 ? Sampling::stride2_pad_columns : Sampling::stride2;
    return h == 32 ? Sampling::spectral_rows : Sampling::direct;
  }
};
PoseidonInferPlan plan() {
  auto p = default_poseidon_plan();
  p.logN = logn;
  p.log_slots = logn - 1;
  p.init_p = 1;
  p.log_scale = trident::resnet20_dnum4::application_scale_bits;
  p.functional_relu = p.optimized = true;
  p.convolution_levels = 1;
  p.remaining_level = p.functional_plan.output_level();
  p.boot_level = p.functional_plan.max_level() - p.remaining_level;
  p.logq_chain = p.functional_plan.modulus_bits();
  return p;
}
Kernel folded(const ModelWeights &w, unsigned n, unsigned ci, unsigned co) {
  Kernel k{ci, co, 3, w.conv_weight.at(n), std::vector<double>(co)};
  if (k.weights.size() != co * ci * 9)
    throw std::runtime_error("bad weight count");
  for (unsigned c = 0; c < co; ++c) {
    const double alpha =
        w.bn_weight.at(n).at(c) /
        std::sqrt(w.bn_running_var.at(n).at(c) + kBatchNormEpsilon);
    k.bias[c] =
        (w.bn_bias.at(n).at(c) - alpha * w.bn_running_mean.at(n).at(c)) /
        boundary;
    for (unsigned j = 0; j < ci * 9; ++j)
      k.weights[c * ci * 9 + j] *= alpha;
  }
  return k;
}
Kernel shortcut(unsigned ci, unsigned co) {
  // CIFAR option A: keep the centre sample and zero-pad channels equally.
  Kernel k{ci, co, 1, std::vector<double>(ci * co), std::vector<double>(co)};
  for (unsigned c = 0; c < ci; ++c)
    k.weights[(c + (co - ci) / 2) * ci + c] = 1.;
  return k;
}
PlainTensor reference(const ModelWeights &w, unsigned n, const PlainTensor &x,
                      unsigned co, bool down) {
  auto y = plain_convolution(x, co, down ? 2 : 1, 3, 3, w.conv_weight.at(n),
                             w.bn_running_var.at(n), w.bn_weight.at(n),
                             kBatchNormEpsilon);
  return plain_batch_norm(y, w.bn_bias.at(n), w.bn_running_mean.at(n),
                          w.bn_running_var.at(n), w.bn_weight.at(n),
                          kBatchNormEpsilon, boundary);
}
#ifdef RESNET20_PARALLEL_HYBRID
// The root key is required by GaloisKeys::has_key, even for low-only steps.
// The linear maps rotate at L1..L3, CtS at L19..L17 and conjugation at
// L16 and L3. The other banks are never read by this Q20 circuit.
class FusedRotationGenerator final : public KSwitchGenHybrid {
public:
  FusedRotationGenerator(const PoseidonContext &ctx, bool bootstrap)
      : KSwitchGenHybrid(ctx), bootstrap_(bootstrap) {}
  bool needs(std::size_t q) const {
    return q == 20 || (q >= 2 && q <= 4) || (bootstrap_ && q >= 17);
  }

private:
  void generate_one_level_key(const SecretKey &sk, util::ConstRNSIter source,
                              const CrtContext::ContextData &level,
                              std::vector<PublicKey> &dest) const override {
    if (needs(level.parms().q().size()))
      KSwitchGenHybrid::generate_one_level_key(sk, source, level, dest);
  }
  bool bootstrap_;
};
#endif
void build_keys(PoseidonRuntime &rt, Engine &engine, Head &head,
                const PreparedFunctionalBootstrap &boot) {
  auto canonical = [&](int step) { return step & (rt.slot_count - 1); };
  std::set<int> high{0}, low;
  for (int s : boot.coeff_to_slot_matrices().rot_index())
    high.insert(canonical(s));
  for (const auto &steps : {engine.rotations(), head.rotations()})
    for (int s : steps)
      if (!high.contains(canonical(s)))
        low.insert(canonical(s));
  std::cout << "bootstrap_steps=" << high.size()
            << " linear_only_steps=" << low.size() << std::endl;
#ifdef RESNET20_PARALLEL_HYBRID
  if (rt.context.parameters_literal()->dnum() &&
      rt.context.parameters_literal()->q().size() == 20) {
    auto generate_selected = [&](const std::set<int> &steps, bool bootstrap,
                                 GaloisKeys &out) {
      resnet20_generate_key_batches(
          {steps.begin(), steps.end()}, resnet20_keygen_threads(), out,
          [&](const std::vector<int> &subset, GaloisKeys &keys) {
            FusedRotationGenerator generator(rt.context, bootstrap);
            keys = generator.create_galois_keys(subset, rt.secret_key);
            std::erase_if(keys.level_keys(), [&](const auto &entry) {
              return !generator.needs(entry.first);
            });
          });
    };
    generate_selected(high, true, rt.galois_keys);
    GaloisKeys linear;
    generate_selected(low, false, linear);
    resnet20_merge_key_banks(rt.galois_keys, linear);
    return;
  }
#endif
  auto generate = [&](const std::vector<int> &steps, GaloisKeys &out) {
    resnet20_parallel_galois_keys(rt.context, rt.secret_key, steps,
                                  resnet20_keygen_threads(), out);
  };
  generate({high.begin(), high.end()}, rt.galois_keys);
  // Keep top-level presence metadata and Q2..4 for rotations used only in
  // convolution, the skip and the head. Cap temporary full-chain key storage.
  std::vector<int> steps(low.begin(), low.end());
  for (size_t i = 0; i < steps.size(); i += 16) {
    GaloisKeys batch;
    generate(
        {steps.begin() + i, steps.begin() + std::min(steps.size(), i + 16)},
        batch);
    std::erase_if(batch.level_keys(),
                  [](const auto &kv) { return kv.first > 4 || kv.first < 2; });
    resnet20_merge_key_banks(rt.galois_keys, batch);
  }
}

std::vector<double> decode(PoseidonRuntime &rt, const Ct &ct) {
  Plaintext pt;
  rt.decryptor.decrypt(ct, pt);
  std::vector<std::complex<double>> v;
  rt.encoder.decode(pt, v);
  std::vector<double> out;
  for (auto x : v) {
    if (!std::isfinite(x.real()) || !std::isfinite(x.imag()))
      throw std::runtime_error("nonfinite output");
    out.push_back(x.real());
  }
  return out;
}

Ct infer(unsigned image, PoseidonRuntime &rt, const ModelWeights &w,
           Engine &engine, Head &head, PreparedFunctionalBootstrap &boot,
           SpatialPlan spatial, bool diagnose, Ct &encrypted_input) {
  auto input = read_image_slots(image, logn - 1, 1, boundary);
  auto plain = plain_input_tensor_from_image_slots(input);
  Tensor t{spatial.layout(32), 3, std::vector<Ct>(1)};
  std::vector<double> slots(rt.slot_count);
  for (int c = 0; c < 3; ++c)
    for (int y = 0; y < 32; ++y)
      for (int x = 0; x < 32; ++x)
        slots[t.layout.slot(c, y, x)] = plain.at(c, y, x);
  Plaintext pt;
  rt.encoder.encode(slots, rt.context.crt_context()->parms_id_map().at(3),
                    rt.scale, pt);
  if (!encrypted_input.is_valid())
    rt.encryptor.encrypt(pt, encrypted_input);
  t.packs[0] = encrypted_input;
  const auto &keys = rt.galois_keys;
  const double phase = boot.approximation().phase;
  const double bound = boot.plan().bound;
  unsigned sites = 0;
  double linear = 0, refresh = 0, last_linear = 0;
  unsigned last_lanes = 0, total_lanes = 0;
  auto prefix = [&](const Tensor &in, bool down = false) {
    auto result = engine.prefix(in, spatial.mode(in.layout.h, down), 3, keys);
    last_lanes = result.packs.size();
    total_lanes += last_lanes;
    if (result.output != spatial.layout(down ? in.layout.h / 2 : in.layout.h))
      throw std::logic_error("stage layout mismatch");
    return result;
  };
  auto time_linear = [&](auto fn) {
    auto begin = Clock::now();
    auto result = fn();
    last_linear = std::chrono::duration<double>(Clock::now() - begin).count();
    linear += last_linear;
    return result;
  };
  auto activate = [&](Tensor &value, PlainTensor &ref) {
    if (value.packs.size() != 1 || ref.h != int(value.layout.h) ||
        ref.c != int(value.channels))
      throw std::runtime_error("unexpected compact output geometry");
    auto &ct = value.packs.front();
    require_level(ct, 0, rt.scale, "before fused refresh");
    for (auto &x : ref.values) {
      if (!std::isfinite(x) || std::abs(x) > bound)
        throw std::runtime_error("plain activation out of range");
      x = boot.approximation().evaluate(x, bound);
    }
    std::cout << "site=" << sites << " h=" << ref.h << " c=" << ref.c
              << " conv_s2c=3,2,1,0 packs=1 l1_branches=" << last_lanes
              << " linear_s=" << last_linear;
    auto start = Clock::now();
    auto previous = start;
    boot.evaluate_from_coefficients(
        ct, ct, *rt.evaluator, rt.encoder, rt.relin_keys, keys,
        [&](const std::string &name, const Ct &v) {
          const auto now = Clock::now();
          std::cout << " " << name << "=" << v.level();
          if (diagnose)
            std::cout << " " << name << "_s="
                      << std::chrono::duration<double>(now - previous).count();
          previous = now;
        });
    refresh += std::chrono::duration<double>(Clock::now() - start).count();
    require_level(ct, 3, rt.scale, "activation");
    if (diagnose) {
      auto values = decode(rt, ct);
      double err = 0;
      for (int c = 0; c < ref.c; ++c)
        for (int y = 0; y < ref.h; ++y)
          for (int x = 0; x < ref.w; ++x)
            err = std::max(err, std::abs(values.at(value.layout.slot(c, y, x)) -
                                         ref.at(c, y, x)));
      std::cout << " max_activation_error=" << err;
    }
    std::cout << std::endl;
    ++sites;
  };
  std::cout << "image=" << image << std::endl;
  t = time_linear([&] {
    return engine.convolve(prefix(t), folded(w, 0, 3, 16), phase, bound, keys);
  });
  plain = reference(w, 0, plain, 16, false);
  activate(t, plain);
  for (unsigned stage = 0; stage < 3; ++stage)
    for (unsigned block = 0; block < 3; ++block) {
      const bool down = stage && !block;
      const unsigned ci = t.channels, co = 16u << stage;
      auto [main, skip] = time_linear([&] {
        auto ready = prefix(t, down);
        auto a = engine.convolve(ready, folded(w, sites, ci, co), phase, bound,
                                 keys);
        auto b = engine.convolve(ready, shortcut(ci, co), phase, bound, keys);
        return std::pair{std::move(a), std::move(b)};
      });
      auto side = down ? plain_downsample_shortcut(plain) : plain;
      plain = reference(w, sites, plain, co, down);
      activate(main, plain);
      t = time_linear([&] {
        auto next = engine.convolve(prefix(main), folded(w, sites, co, co),
                                    phase, bound, keys);
        if (skip.layout != next.layout || skip.channels != next.channels ||
            skip.packs.size() != 1 || next.packs.size() != 1)
          throw std::logic_error("shortcut layout mismatch");
        require_level(skip.packs[0], 0, rt.scale, "shortcut");
        rt.evaluator->add(next.packs[0], skip.packs[0], next.packs[0]);
        return next;
      });
      plain = plain_add(reference(w, sites, plain, co, false), side);
      activate(t, plain);
    }
  if (sites != 19)
    throw std::logic_error("expected 19 bootstraps");
  auto logits = time_linear([&] { return head.evaluate(t, keys); });
  auto actual = decode(rt, logits);
  actual.resize(10);
  auto expected = plain_fully_connected(plain_average_pool(plain, boundary),
                                        w.linear_weight, w.linear_bias, 10, 64);
  auto top = [](const auto &v) {
    return std::max_element(v.begin(), v.end()) - v.begin();
  };
  double error = 0;
  for (unsigned i = 0; i < 10; ++i)
    error = std::max(error, std::abs(expected[i] - actual[i]));
  std::cout << "plain_logits:";
  for (double x : expected)
    std::cout << " " << x;
  std::cout << "\ndecrypted_logits:";
  for (double x : actual)
    std::cout << " " << x;
  std::cout << "\nimage=" << image << " bootstraps=" << sites
            << " plain_top1=" << top(expected)
            << " decrypted_top1=" << top(actual)
            << " match=" << (top(expected) == top(actual))
            << " max_logit_error=" << error << " linear_s=" << linear
            << " refresh_s=" << refresh << " l1_branches=" << total_lanes
            << std::endl;
  return logits;
}
} // namespace
int main(int argc, char **argv) try {
  SpatialPlan spatial;
  bool diagnose = false;
#ifdef RESNET20_PARALLEL_HYBRID
  bool compare = false;
#endif
  if (argc < 3)
    throw std::invalid_argument(std::string("usage: ") + argv[0] +
                                " FIRST LAST [--spectral] [--diagnostics]"
#ifdef RESNET20_PARALLEL_HYBRID
                                " [--compare-hybrid]"
#endif
    );
  for (int i = 3; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--spectral")
      spatial.spectral = true;
#ifdef RESNET20_PARALLEL_HYBRID
    else if (arg == "--compare-hybrid")
      compare = true;
#endif
    else if (arg == "--diagnostics")
      diagnose = true;
    else
      throw std::invalid_argument("unknown option: " + std::string(arg));
  }
  std::cout << "spatial=" << (spatial.spectral ? "spectral" : "window")
            << std::endl;
  const unsigned first = number(argv[1]), last = number(argv[2]);
  if (first > last)
    throw std::invalid_argument("invalid range");
  auto cfg = plan();
  auto rt = make_poseidon_runtime(cfg);
  auto weights = load_resnet20_parameters();
  auto folder = resnet20_root() / "functional_params";
  PreparedFunctionalBootstrap boot(
      rt.context, rt.encoder, cfg.functional_plan,
      trident::FrozenRelu::load(folder / "relu_d31.txt"),
      folder / "carrier_k12_d31.txt");
  boot.set_sparse_encapsulation(
      std::make_shared<SparseEncapsulation>(rt.context, rt.secret_key));
  boot.enable_parallel_dft(resnet20_bootstrap_threads());
  const auto &p = *rt.context.parameters_literal();
  std::cout << std::setprecision(17) << "N=" << p.degree()
            << " logscale=" << std::log2(rt.scale) << " dnum=" << p.dnum()
            << " mode=" << trident::resnet20_dnum4::keyswitch_mode(p)
            << " Q_bits=";
  for (auto &q : p.q())
    std::cout << q.bit_count() << ",";
  std::cout << " P_bits=";
  for (auto &q : p.p())
    std::cout << q.bit_count() << ",";
  std::cout << std::endl;
  Engine engine(rt.context, resnet20_threads());
  engine.prepare(spatial.layout(32), 3, spatial.mode(32), 3);
  for (unsigned side : {32u, 16u, 8u}) {
    engine.prepare(spatial.layout(side), 512 / side, spatial.mode(side), 3);
    if (side > 8)
      engine.prepare(spatial.layout(side), 512 / side, spatial.mode(side, true),
                     3);
  }
  Head head(rt.context, rt.encoder, spatial.layout(8), 64,
            weights.linear_weight, weights.linear_bias, boundary,
            engine.workers());
  const auto key_start = Clock::now();
  build_keys(rt, engine, head, boot);
  std::cout << "rotation_keygen_s="
            << std::chrono::duration<double>(Clock::now() - key_start).count()
            << std::endl;
  for (unsigned i = first; i <= last; ++i) {
    Ct encrypted_input;
#ifdef RESNET20_PARALLEL_HYBRID
    auto run = [&](bool parallel) {
      unsigned workers = parallel ? resnet20_bootstrap_threads() : 0;
      std::cout << "hybrid_workers=" << workers << std::endl;
      cpu_hybrid::WorkerScope scope(workers);
      return infer(i, rt, weights, engine, head, boot, spatial, diagnose, encrypted_input);
    };
    // Alternate the order. Reuse exactly the same ciphertext and keys.
    auto first_result = run(!compare || (i - first) % 2);
    if (compare) {
      auto second = run(!((i - first) % 2));
      const auto words = first_result.size() * first_result.coeff_modulus_size() *
                         first_result.poly_modulus_degree();
      if (second.parms_id() != first_result.parms_id() ||
          second.size() != first_result.size() || second.scale() != first_result.scale() ||
          second.is_ntt_form() != first_result.is_ntt_form() ||
          !std::equal(first_result.data(), first_result.data() + words, second.data()))
        throw std::runtime_error("parallel HYBRID changed output ciphertext");
      std::cout << "identical_ciphertext=1 image=" << i << std::endl;
    }
#else
    infer(i, rt, weights, engine, head, boot, spatial, diagnose, encrypted_input);
#endif
  }
  return 0;
} catch (const std::exception &ex) {
  std::cerr << "ERROR " << ex.what() << std::endl;
  return 1;
}
