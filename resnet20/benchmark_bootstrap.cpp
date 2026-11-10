#include "functional_bootstrap.h"
#include "parallel_dft.h"
#include "parallel_keys.h"
#include "poseidon/decryptor.h"
#include "poseidon/factory/poseidon_factory.h"
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <numeric>
#include <random>
#include <set>
using namespace poseidon;
using namespace trident;
using Clock = std::chrono::steady_clock;
int main(int argc, char **argv) try {
  std::cout << std::unitbuf;
  const std::string path = argc > 1 ? argv[1] : "bootstrap-benchmark.csv";
  const unsigned repeats = argc > 2 ? std::stoul(argv[2]) : 3;
  const std::string mode = argc > 3 ? argv[3] : "all";
  if (repeats < 2 || repeats > 10 ||
      (mode != "all" && mode != "ablation" && mode != "sweep"))
    throw std::invalid_argument(
        "usage: benchmark OUTPUT.csv REPEATS[2..10] all|ablation|sweep");
  unsetenv("RESNET20_CTS_BSGS_LOG_RATIO");
  FunctionalBootstrapPlan plan;
  plan.transform_depth = 2;
  plan.harmonic_degree = 31;
  ParametersLiteral params(CKKS, 15, 14, 40, 32, 0, 0, {}, {});
  params.set_log_modulus(plan.modulus_bits(), {51});
  PoseidonFactory::get_instance()->set_device_type(DEVICE_SOFTWARE);
  auto context =
      PoseidonFactory::get_instance()->create_poseidon_context(params);
  auto evaluator =
      PoseidonFactory::get_instance()->create_ckks_evaluator(context);
  CKKSEncoder encoder(context);
  KeyGenerator generator(context);
  PublicKey pk;
  generator.create_public_key(pk);
  RelinKeys relin;
  generator.create_relin_keys(relin);
  const auto root =
      std::filesystem::path(__FILE__).parent_path() / "functional_params";
  std::vector<std::unique_ptr<PreparedFunctionalBootstrap>> plans;
  std::set<int> union_steps;
  for (unsigned ratio = 0; ratio <= 3; ++ratio) {
    plan.cts_bsgs_log_ratio = ratio;
    plans.push_back(std::make_unique<PreparedFunctionalBootstrap>(
        context, encoder, plan, FrozenRelu::load(root / "relu_d31.txt"),
        root / "carrier_k12_d31.txt"));
    auto steps = plans.back()->rotations();
    union_steps.insert(steps.begin(), steps.end());
    std::cout << "ratio=" << ratio << " keys=" << steps.size() << " n1=";
    for (const auto &m : plans.back()->coeff_to_slot_matrices().data())
      std::cout << m.n1 << ',';
    std::cout << '\n';
  }
  GaloisKeys keys;
  auto began = Clock::now();
  resnet20_parallel_galois_keys(context, generator.secret_key(),
                                {union_steps.begin(), union_steps.end()}, 8,
                                keys);
  std::cout << "union_keys=" << union_steps.size() << " key_seconds="
            << std::chrono::duration<double>(Clock::now() - began).count()
            << '\n';
  Encryptor encryptor(context, pk);
  Decryptor decryptor(context, generator.secret_key());
  std::vector<double> values(encoder.slot_count());
  for (size_t i = 0; i < values.size(); ++i)
    values[i] = -1. + 2. * i / (values.size() - 1);
  std::mt19937 random(1339);
  std::shuffle(values.begin(), values.end(), random);
  Plaintext plain;
  encoder.encode(values, std::exp2(40), plain);
  Ciphertext input;
  encryptor.encrypt(plain, input);
  evaluator->drop_modulus(input, input, 2);
  auto decode = [&](const Ciphertext &x) {
    Plaintext p;
    decryptor.decrypt(x, p);
    std::vector<std::complex<double>> v;
    encoder.decode(p, v);
    return v;
  };
  auto check_fit = [&](const Ciphertext &x) {
    auto result = decode(x);
    double error = 0;
    for (size_t i = 0; i < values.size(); ++i) {
      if (!std::isfinite(result[i].real()) || !std::isfinite(result[i].imag()))
        throw std::runtime_error("nonfinite output");
      error = std::max(
          error,
          std::abs(result[i] - plans[1]->approximation().evaluate(values[i])));
    }
    if (error > 1e-5 || x.level() != 4)
      throw std::runtime_error("full bootstrap oracle failed");
    return error;
  };
  std::ofstream csv(path);
  csv << std::setprecision(12)
      << "kind,variant,ratio,threads,repeat,total_s,stc_s,modraise_s,cts_s,"
         "carrier_s,periodic_s,output_s,max_error\n";
  Ciphertext raised, baseline_cts;
  auto full = [&](const std::string &variant, unsigned ratio, unsigned workers,
                  unsigned repeat, bool capture) {
    auto &p = *plans[ratio];
    Ciphertext result;
    std::vector<double> stages;
    auto start = Clock::now(), last = start;
    p.evaluate(input, result, *evaluator, relin, keys,
               [&](const std::string &stage, const Ciphertext &value) {
                 auto now = Clock::now();
                 stages.push_back(
                     std::chrono::duration<double>(now - last).count());
                 last = now;
                 if (capture && stage == "modraise")
                   raised = value;
                 if (capture && stage == "cts")
                   baseline_cts = value;
               });
    auto seconds = std::chrono::duration<double>(Clock::now() - start).count();
    auto error = check_fit(result);
    csv << "full," << variant << ',' << ratio << ',' << workers << ',' << repeat
        << ',' << seconds;
    for (auto s : stages)
      csv << ',' << s;
    csv << ',' << error << std::endl;
    std::cout << "full variant=" << variant << " ratio=" << ratio
              << " threads=" << workers << " repeat=" << repeat
              << " seconds=" << seconds << " error=" << error << '\n';
  };
  auto setflags = [](bool hoist, bool powers, bool plain_cache,
                     bool plan_cache) {
    setenv("RESNET20_SHARED_HOIST", hoist ? "1" : "0", 1);
    setenv("RESNET20_PARALLEL_POWERS", powers ? "1" : "0", 1);
    setenv("RESNET20_POLY_PLAIN_CACHE", plain_cache ? "1" : "0", 1);
    setenv("RESNET20_POLY_PLAN_CACHE", plan_cache ? "1" : "0", 1);
  };
  // All variants use the same encrypted source, keys and frozen fit. Warm/cold
  // repeats are retained individually; decrypt/oracle work is outside timing.
  struct Variant {
    const char *name;
    bool hoist, powers, plain_cache, plan_cache;
  };
  std::vector<Variant> variants{{"previous", false, false, false, false},
                                {"shared_hoist", true, false, false, false},
                                {"cache_only", true, false, true, true},
                                {"all", true, true, true, true}};
  for (const auto &v : variants) {
    if (mode == "sweep" && std::string(v.name) != "previous")
      continue;
    setflags(v.hoist, v.powers, v.plain_cache, v.plan_cache);
    plans[1]->enable_parallel_dft(8);
    for (unsigned r = 0; r < repeats; ++r)
      full(v.name, 1, 8, r, std::string(v.name) == "previous" && r == 0);
  }
  if (mode == "ablation")
    return 0;
  const auto expected_cts = decode(baseline_cts);
  struct Candidate {
    unsigned ratio, threads;
    double median;
  };
  std::vector<Candidate> ranking;
  setflags(true, true, true, true);
  for (unsigned threads : {1U, 4U, 8U, 12U, 16U})
    for (unsigned ratio : {0U, 1U, 2U, 3U}) {
      ParallelDft dft(context, threads);
      std::vector<double> samples;
      for (unsigned r = 0; r < repeats; ++r) {
        Ciphertext result;
        auto start = Clock::now();
        dft.evaluate(raised, plans[ratio]->coeff_to_slot_matrices(), result,
                     keys);
        Ciphertext conjugated;
        evaluator->conjugate(result, keys, conjugated);
        evaluator->add(result, conjugated, result);
        auto seconds =
            std::chrono::duration<double>(Clock::now() - start).count();
        const auto actual = decode(result);
        double error = 0;
        for (size_t i = 0; i < actual.size(); ++i) {
          if (!std::isfinite(actual[i].real()) ||
              !std::isfinite(actual[i].imag()))
            throw std::runtime_error("nonfinite CtS");
          error = std::max(error, std::abs(actual[i] - expected_cts[i]));
        }
        if (error > 1e-5)
          throw std::runtime_error("CtS comparison failed");
        csv << "cts,all," << ratio << ',' << threads << ',' << r << ','
            << seconds << ",0,0," << seconds << ",0,0,0," << error << std::endl;
        std::cout << "cts ratio=" << ratio << " threads=" << threads
                  << " repeat=" << r << " seconds=" << seconds
                  << " error=" << error << '\n';
        samples.push_back(seconds);
      }
      std::sort(samples.begin(), samples.end());
      ranking.push_back({ratio, threads, samples[samples.size() / 2]});
    }
  std::sort(ranking.begin(), ranking.end(),
            [](const auto &a, const auto &b) { return a.median < b.median; });
  for (size_t i = 0; i < std::min<size_t>(3, ranking.size()); ++i) {
    auto c = ranking[i];
    plans[c.ratio]->enable_parallel_dft(c.threads);
    for (unsigned r = 0; r < repeats; ++r)
      full("finalist", c.ratio, c.threads, r, false);
  }
  std::cout << "PASS\n";
  return 0;
} catch (const std::exception &e) {
  std::cerr << "FAIL: " << e.what() << '\n';
  return 1;
}
