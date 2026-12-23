// Exercise borders, channel offsets, and the shared shortcut with real CKKS
// operations on a small insecure fixture. The network uses N=32768.
#include "engine.h"
#include "functional_bootstrap.h"
#include "poseidon/key/cpu_hybrid_workers.h"
#include "poseidon/decryptor.h"
#include "poseidon/encryptor.h"
#include "poseidon/factory/poseidon_factory.h"
#include "sparse_encapsulation.h"
#include <cmath>
#include <iostream>

using namespace poseidon;
using namespace trident;
using namespace trident::neujeans;

int main() try {
  cpu_hybrid::WorkerScope budget(2);
  constexpr unsigned n = 10;
  FunctionalBootstrapPlan plan;
  ParametersLiteral params(CKKS, n, n - 1, resnet20::application_scale_bits, 0, 0, 0, {}, {},
                           sec_level_type::none);
  params.set_log_modulus(plan.modulus_bits(), resnet20::p_bits());
  if (plan.max_level() != 19 || plan.cts_depth != 3 || plan.output_level() != 3 ||
      params.q().size() != 20 || params.p().size() != 5)
    throw std::runtime_error("incorrect Q20/P5 schedule");
  for (unsigned i = 0; i < params.q().size(); ++i)
    if (params.q()[i].bit_count() != (i >= 1 && i <= 3 ? 25 : 36))
      throw std::runtime_error("incorrect Q bit width");
  for (const auto &prime : params.p())
    if (prime.bit_count() != 38)
      throw std::runtime_error("incorrect P bit width");
  params.set_adaptive_dnum();
  auto factory = PoseidonFactory::get_instance();
  factory->set_device_type(DEVICE_SOFTWARE);
  auto ctx = factory->create_poseidon_context(params);
  auto eval = factory->create_ckks_evaluator(ctx);
  CKKSEncoder encoder(ctx);
  KeyGenerator gen(ctx, sample_main_ternary_key(ctx));
  PublicKey pk;
  gen.create_public_key(pk);
  RelinKeys relin;
  gen.create_relin_keys(relin);
  auto files = std::filesystem::path(__FILE__).parent_path() / "functional_params";
  auto fit = FrozenRelu::load(files / "relu_d31.txt");
  PreparedFunctionalBootstrap boot(ctx, encoder, plan, fit,
                                   carrier_file());
  boot.set_sparse_encapsulation(
      std::make_shared<SparseEncapsulation>(ctx, gen.secret_key()));
  boot.enable_parallel_dft(2);
  Engine engine(ctx, 2);
  struct Case {
    Layout layout;
    unsigned ci;
    Sampling mode;
    int stride;
    unsigned branches;
  };
  const Layout full(n, 8, Layout::Border::compact);
  const Layout rect(n, 8, Layout::Border::pad_columns);
  const Layout padded(n, 4);
  const std::vector<Case> cases{{full, 8, Sampling::spectral_rows, 1, 3},
                                {full, 8, Sampling::stride2_pad_columns, 2, 4},
                                {rect, 4, Sampling::direct, 1, 1},
                                {rect, 4, Sampling::stride2, 2, 4},
                                {padded, 8, Sampling::direct, 1, 1}};
  for (const auto &c : cases)
    engine.prepare(c.layout, c.ci, c.mode, 3);
  auto steps = engine.rotations();
  for (int s : boot.rotations())
    steps.insert(s);
  GaloisKeys keys;
  gen.create_galois_keys(std::vector<int>(steps.begin(), steps.end()), keys);
  for (const auto &[layout, ci, mode, stride, branches] : cases) {
    const unsigned h = layout.h;
    // Poison unused slots: they must never wrap into the valid image.
    std::vector<double> x(layout.slots, .35);
    for (unsigned c = 0; c < ci; ++c)
      for (unsigned y = 0; y < h; ++y)
        for (unsigned j = 0; j < h; ++j)
          x[layout.slot(c, y, j)] = .13 + .05 * std::sin(c + 11 * y + 3 * j) +
                                    ((y == 0 || j == h - 1) ? .09 : 0.);
    Plaintext pt;
    encoder.encode(x, ctx.crt_context()->parms_id_map().at(3), params.scale(),
                   pt);
    Tensor input{layout, ci, std::vector<Ct>(1)};
    Encryptor(ctx, pk).encrypt(pt, input.packs[0]);
    Decryptor dec(ctx, gen.secret_key());

    unsigned co = ci * stride;
    const auto offset = (co - ci) / 2;
    Kernel k{ci, co, 3, std::vector<double>(co * ci * 9),
             std::vector<double>(co, .14)};
    Kernel skip{ci, co, 1, std::vector<double>(co * ci),
                std::vector<double>(co)};
    for (unsigned i = 0; i < k.weights.size(); ++i)
      k.weights[i] = .035 * std::cos(.713 * i);
    for (unsigned c = 0; c < ci; ++c)
      skip.weights[(offset + c) * ci + c] = 1;

    auto prefix = engine.prefix(input, mode, 3, keys);
    if (prefix.packs.size() != branches)
      throw std::runtime_error("incorrect number of L1 branches");
    auto out = engine.convolve(prefix, k, fit.phase, 1, keys);
    auto residual = engine.convolve(prefix, skip, fit.phase, 1, keys);
    if (out.packs.size() != 1 || residual.packs.size() != 1 ||
        out.layout != residual.layout)
      throw std::runtime_error("incorrect output packing");
    auto &ct = out.packs.at(0);
    require_level(ct, 0, params.scale(), "test fused convolution");
    eval->add(ct, residual.packs.at(0), ct);
    boot.evaluate_from_coefficients(ct, ct, *eval, encoder, relin, keys);
    require_level(ct, 3, params.scale(), "test refreshed output");
    dec.decrypt(ct, pt);
    std::vector<Complex> actual;
    encoder.decode(pt, actual);
    double err = 0.;
    for (unsigned c = 0; c < co; ++c)
      for (unsigned y = 0; y < h / stride; ++y)
        for (unsigned j = 0; j < h / stride; ++j) {
          double expected = k.bias[c];
          if (c >= offset && c < offset + ci)
            expected += x[layout.slot(c - offset, y * stride, j * stride)];
          for (unsigned i = 0; i < ci; ++i)
            for (int a = 0; a < 9; ++a) {
              int yy = int(y) * stride + a / 3 - 1,
                  xx = int(j) * stride + a % 3 - 1;
              if (yy >= 0 && yy < int(h) && xx >= 0 && xx < int(h))
                expected +=
                    k.weights[(c * ci + i) * 9 + a] * x[layout.slot(i, yy, xx)];
            }
          const double e = std::abs(actual.at(out.layout.slot(c, y, j)) -
                                    fit.evaluate(expected));
          if (!std::isfinite(e))
            throw std::runtime_error("nonfinite output");
          err = std::max(err, e);
        }
    std::cout << "h=" << h << " w=" << layout.width << " lanes=" << branches
              << " stride=" << stride << " max_error=" << err << std::endl;
    if (err > 1e-3)
      throw std::runtime_error("compact 3x3 + shortcut mismatch");
  }
  return 0;
} catch (const std::exception &e) {
  std::cerr << e.what() << std::endl;
  return 1;
}
