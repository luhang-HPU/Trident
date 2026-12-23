#include "functional_tail.h"
#include "model_config.h"

#include <algorithm>
#include <cmath>
#include <iostream>
#include <string>

namespace {
using namespace poseidon;
using namespace trident::neujeans;

void check(bool ok, const char *message) {
  if (!ok)
    throw std::runtime_error(message);
}

Kernel fixture(unsigned ci, unsigned co, unsigned width, double phase) {
  Kernel k{ci, co, width,
           std::vector<double>(std::size_t(ci) * co * width * width),
           std::vector<double>(co)};
  for (unsigned i = 0; i < k.weights.size(); ++i)
    k.weights[i] = std::cos(.315 * i + phase) * .045 / std::sqrt(ci);
  for (unsigned i = 0; i < k.bias.size(); ++i)
    k.bias[i] = .001 * std::sin(i + phase);
  return k;
}

PlainTensor reference(PlainTensor input, const Kernel &k, Sampling mode) {
  if (mode == Sampling::average_pool)
    input = plain_average_pool2d(input, 3, 2, 1);
  std::vector<double> ones(k.out, 1.);
  auto result =
      plain_convolution(input, k.out, mode == Sampling::stride2 ? 2 : 1,
                        k.width, k.width, k.weights, ones, ones, 0.);
  for (unsigned c = 0; c < k.out; ++c)
    for (int y = 0; y < result.h; ++y)
      for (int x = 0; x < result.w; ++x)
        result.at(c, y, x) += k.bias[c];
  return result;
}

Tensor encrypt(PoseidonRuntime &rt, Layout layout, const PlainTensor &input) {
  Tensor result{layout, unsigned(input.c),
                std::vector<Ct>(layout.packs(input.c))};
  const auto id = rt.context.crt_context()->parms_id_map().at(3);
  for (unsigned p = 0; p < result.packs.size(); ++p) {
    // Deliberately dirty inactive spatial slots and unused channel slices.
    std::vector<double> slots(layout.slots, .19);
    for (unsigned c = 0; c < layout.count(result.channels, p); ++c)
      for (unsigned y = 0; y < layout.h; ++y)
        for (unsigned x = 0; x < layout.h; ++x)
          slots[layout.slot(c, y, x)] = input.at(p * layout.capacity + c, y, x);
    Plaintext pt;
    rt.encoder.encode(slots, id, rt.scale, pt);
    rt.encryptor.encrypt(pt, result.packs[p]);
  }
  return result;
}

double error(PoseidonRuntime &rt, const Tensor &tensor,
             const PlainTensor &plain) {
  check(tensor.layout.h == unsigned(plain.h) &&
            tensor.channels == unsigned(plain.c),
        "decoded result shape differs");
  const auto &l = tensor.layout;
  double maximum = 0.;
  for (unsigned p = 0; p < tensor.packs.size(); ++p) {
    require_level(tensor.packs[p], 3, rt.scale, "fixture activation");
    Plaintext pt;
    rt.decryptor.decrypt(tensor.packs[p], pt);
    std::vector<Complex> values;
    rt.encoder.decode(pt, values);
    for (unsigned c = 0; c < l.count(tensor.channels, p); ++c)
      for (unsigned y = 0; y < l.h; ++y)
        for (unsigned x = 0; x < l.h; ++x) {
          const auto v = values[l.slot(c, y, x)];
          check(std::isfinite(std::abs(v)), "nonfinite activation");
          maximum = std::max(maximum,
                             std::abs(v - plain.at(p * l.capacity + c, y, x)));
        }
  }
  return maximum;
}
} // namespace

int main(int argc, char **argv) try {
  std::cout << std::unitbuf;
  constexpr unsigned n = 10;
  if (argc == 2 && std::string(argv[1]) == "--data") {
    const auto weights = load_weights();
    check(weights.conv_weight.size() == site_count, "wrong convolution count");
    check(weights.linear_weight.size() == final_channels * kImageNetClassCount,
          "wrong classifier shape");
    check(read_plain_image_values(0, boundary).size() == 3 * 224 * 224,
          "wrong ImageNet input shape");
    check(FunctionalReluProfile::load(profile_file())->sites.size() == site_count,
          "wrong number of D31 sites");
    return 0;
  }
  if (argc == 2 && std::string(argv[1]) == "--parameters") {
    auto validate = [](unsigned log_n, unsigned count, unsigned bits) {
      auto r = make_runtime(log_n);
      const auto &params = *r.context.parameters_literal();
#ifdef NEUJEANS_RESNET18
      std::vector<unsigned> expected_q{39, 35, 35, 35};
      expected_q.insert(expected_q.end(), 13, 38);
      expected_q.insert(expected_q.end(), 3, 44);
#else
      std::vector<unsigned> expected_q{43, 34, 34, 34};
      expected_q.insert(expected_q.end(), 15, 40);
      expected_q.push_back(44);
#endif
      check(params.degree() == (1u << log_n), "wrong ring dimension");
      check(params.q().size() == expected_q.size(), "wrong Q count");
      for (unsigned i = 0; i < expected_q.size(); ++i)
        check(params.q()[i].bit_count() == int(expected_q[i]), "wrong Q bits");
      check(params.p().size() == count, "wrong P count");
      for (const auto &prime : params.p())
        check(prime.bit_count() == int(bits), "wrong P bits");
      if (log_n == 15)
        check(params.sec_level() == sec_level_type::tc128, "missing tc128 check");
      const auto variant = r.context.key_switch_variant();
      check(variant == HYBRID, "wrong key switch");
      std::cout << "PASS N=" << params.degree() << " Q=" << params.q().size()
                << " P=" << count << " p_bits=" << bits
                << " key_switch=" << (variant == HYBRID ? "HYBRID" : "BV")
                << " top_dnum=" << (params.q().size() + count - 1) / count
                << '\n';
    };
#ifdef NEUJEANS_RESNET18
    validate(15, 2, 49);
    validate(16, 5, 49);
#else
    validate(15, 2, 46);
    validate(16, 5, 51);
#endif
    return 0;
  }
  auto runtime = make_runtime(n, argc == 2 ? std::stoul(argv[1]) : 0);
  const auto &keys = runtime.galois_keys;
  const unsigned ci = 3, cm = 9, co = 35;
  const Layout start(n, 12), middle(n, 6), last(n, 3);
  Engine engine(runtime.context, 2);
  Bootstrap bootstrap(runtime.context, runtime.encoder, runtime.secret_key,
                      bootstrap_scale, carrier_file(), 2);
  auto fc = fixture(co, 5, 1, .73);
  Head head(runtime.context, runtime.encoder, last, co, fc.weights, fc.bias,
            boundary, 2);
  engine.prepare(start, ci, Sampling::direct, 1);
  engine.prepare(start, ci, Sampling::average_pool, 3);
  engine.prepare(middle, cm, Sampling::direct, 3);
  engine.prepare(middle, cm, Sampling::stride2, 3);
  auto rotations = engine.rotations();
  auto add_keys = [&](const auto &part) {
    for (int step : part)
      rotations.insert(step & (runtime.slot_count - 1));
  };
  add_keys(bootstrap.rotations());
  add_keys(head.rotations());
  KeyGenerator gen(runtime.context, runtime.secret_key);
  gen.create_relin_keys(runtime.relin_keys);
  gen.create_galois_keys(std::vector<int>(rotations.begin(), rotations.end()),
                         runtime.galois_keys);
  const auto profile = FunctionalReluProfile::load(profile_file());
  double maximum = 0.;

  auto activate = [&](Tensor x, PlainTensor &y, unsigned site) {
    const auto &cfg = profile->sites.at(site);
    x = bootstrap.evaluate(std::move(x), cfg, runtime.relin_keys, keys);
    for (auto &v : y.values)
      v = cfg.fit->evaluate(v, cfg.bound);
    const auto delta = error(runtime, x, y);
    std::cout << cfg.name << " activation_error=" << delta << '\n';
    maximum = std::max(maximum, delta);
    check(delta < 1e-4, "bootstrap or fused linear map exceeded tolerance");
    return x;
  };
  auto run = [&](const Tensor &x, PlainTensor &y, Sampling sampling, Kernel k,
                 Kernel shortcut, unsigned site) {
    const auto &cfg = profile->sites.at(site);
    auto prefix = engine.prefix(x, sampling, k.width, keys);
    auto output = engine.convolve(prefix, k, cfg.fit->phase, cfg.bound, keys);
    auto residual =
        engine.convolve(prefix, shortcut, cfg.fit->phase, cfg.bound, keys);
    check(output.layout == residual.layout &&
              output.packs.size() == residual.packs.size(),
          "fused projection shape mismatch");
    for (unsigned p = 0; p < output.packs.size(); ++p) {
      require_level(output.packs[p], 0, runtime.scale, "fused main");
      require_level(residual.packs[p], 0, runtime.scale, "fused shortcut");
      runtime.evaluator->add(output.packs[p], residual.packs[p],
                             output.packs[p]);
    }
    y = plain_add(reference(y, k, sampling), reference(y, shortcut, sampling));
    return activate(std::move(output), y, site);
  };

  const unsigned side = 2 * start.h;
  PlainTensor image(side, side, ci);
  for (unsigned c = 0; c < ci; ++c)
    for (unsigned y = 0; y < side; ++y)
      for (unsigned x = 0; x < side; ++x)
        image.at(c, y, x) = .03 * std::sin(.241 * (x + 7 * y + 31 * c)) +
                            ((x + 1 == side || y + 1 == side) ? .04 : 0.);
  auto encrypt_grid = [&](unsigned parity) {
    PlainTensor grid(start.h, start.h, ci);
    for (unsigned c = 0; c < ci; ++c)
      for (unsigned y = 0; y < start.h; ++y)
        for (unsigned x = 0; x < start.h; ++x)
          grid.at(c, y, x) =
              image.at(c, 2 * y + parity / 2, 2 * x + parity % 2);
    return encrypt(runtime, start, grid);
  };
  const std::array grids{encrypt_grid(0), encrypt_grid(1), encrypt_grid(2),
                         encrypt_grid(3)};
  auto stem = fixture(ci, ci, 7, .16);
  const auto &site = profile->sites.front();
  auto prefix = engine.prefix_presampled(grids, keys);
  auto plain = reference(std::move(image), stem, Sampling::stride2);
  auto input =
      activate(engine.convolve(prefix, stem, site.fit->phase, site.bound, keys),
               plain, 0);
  auto pooled = run(input, plain, Sampling::average_pool,
                    fixture(ci, cm, 3, .1), fixture(ci, cm, 1, .2), 1);
  Kernel identity{cm, cm, 1, std::vector<double>(cm * cm),
                  std::vector<double>(cm)};
  for (unsigned i = 0; i < cm; ++i)
    identity.weights[i * cm + i] = 1.;
  auto direct = run(pooled, plain, Sampling::direct, fixture(cm, cm, 3, .3),
                    std::move(identity), 2);
  auto down = run(direct, plain, Sampling::stride2, fixture(cm, co, 3, .4),
                  fixture(cm, co, 1, .5), 3);
  auto logits = head.evaluate(down, keys);
  require_level(logits, 1, runtime.scale, "fixture logits");
  auto expected = plain_fully_connected(plain_average_pool(plain, boundary),
                                        fc.weights, fc.bias, 5, co);
  Plaintext pt;
  runtime.decryptor.decrypt(logits, pt);
  std::vector<Complex> decoded;
  runtime.encoder.decode(pt, decoded);
  double logit_error = 0.;
  for (unsigned i = 0; i < expected.size(); ++i) {
    check(std::isfinite(std::abs(decoded[i])), "nonfinite fixture logit");
    logit_error = std::max(logit_error, std::abs(decoded[i] - expected[i]));
  }
  check(logit_error < 1e-3, "classifier mismatch");
  std::cout << "PASS " << name << " spatial prefix and S2K, pool, direct/stride2, q0 "
               "residual, L3 bootstrap"
            << " max_activation_error=" << maximum
            << " logit_error=" << logit_error << '\n';
} catch (const std::exception &e) {
  std::cerr << "FAIL " << e.what() << '\n';
  return 1;
}
