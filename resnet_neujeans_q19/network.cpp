#include "functional_tail.h"
#include "model_config.h"

#include "../resnet20/parallel_keys.h"
#include "../resnet20/parallel_utils.h"

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <numeric>

namespace {
using namespace trident::neujeans_q19;
using namespace poseidon;
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

std::size_t number(std::string_view value) {
  std::size_t result;
  const auto [end, error] =
      std::from_chars(value.data(), value.data() + value.size(), result);
  if (error != std::errc{} || end != value.data() + value.size())
    throw std::invalid_argument("invalid unsigned number: " +
                                std::string(value));
  return result;
}

unsigned thread_count() {
  const auto *env = std::getenv(threads_env);
  const auto n = env ? number(env) : 8;
  if (n < 1 || n > 48)
    throw std::invalid_argument("thread budget must be in 1..48");
  return n;
}

Kernel fold(unsigned ci, unsigned co, unsigned width,
            const std::vector<double> &weights, const std::vector<double> &bias,
            const std::vector<double> &mean,
            const std::vector<double> &variance,
            const std::vector<double> &gain) {
  const std::size_t width_per_channel = ci * width * width;
  if (weights.size() != co * width_per_channel || bias.size() != co ||
      mean.size() != co || variance.size() != co || gain.size() != co)
    throw std::invalid_argument("invalid weight or BN shape");
  Kernel output{ci, co, width, weights, std::vector<double>(co)};
  for (unsigned c = 0; c < co; ++c) {
    const double factor = gain[c] / std::sqrt(variance[c] + kBatchNormEpsilon);
    output.bias[c] = (bias[c] - mean[c] * factor) / boundary;
    if (!std::isfinite(output.bias[c]))
      throw std::invalid_argument("invalid BN offset");
    for (unsigned i = 0; i < width_per_channel; ++i)
      output.weights[c * width_per_channel + i] *= factor;
  }
  return output;
}

PlainTensor reference_conv(PlainTensor input, const Kernel &kernel,
                           Sampling sampling) {
  if (sampling == Sampling::average_pool)
    input = plain_average_pool2d(input, 3, 2, 1);
  std::vector<double> ones(kernel.out, 1.);
  auto out = plain_convolution(
      input, kernel.out, sampling == Sampling::stride2 ? 2 : 1, kernel.width,
      kernel.width, kernel.weights, ones, ones, 0.);
  for (unsigned c = 0; c < kernel.out; ++c)
    for (int y = 0; y < out.h; ++y)
      for (int x = 0; x < out.w; ++x)
        out.at(c, y, x) += kernel.bias[c];
  return out;
}

std::array<Tensor, 4> encrypt_stem(const std::vector<double> &image,
                                   Layout layout, PoseidonRuntime &runtime,
                                   Engine &engine) {
  constexpr unsigned side = 224, channels = 3;
  if (image.size() != channels * side * side || layout.h != side / 2)
    throw std::invalid_argument("invalid ImageNet stem input");
  const auto id = runtime.context.crt_context()->parms_id_map().at(3);
  const auto pack_count = layout.packs(channels);
  auto empty_grid = [&] {
    return Tensor{layout, channels, std::vector<Ct>(pack_count)};
  };
  std::array grids{empty_grid(), empty_grid(), empty_grid(), empty_grid()};
  const auto workers = std::min(engine.workers(), 4 * pack_count);
  resnet20_parallel_workers(workers, [&](unsigned w) {
    std::vector<double> slots(layout.slots);
    Encryptor encrypt(runtime.context, runtime.public_key);
    auto &encoder = engine.worker(w).encoder;
    for (unsigned j = w; j < 4 * pack_count; j += workers) {
      const unsigned parity = j / pack_count, pack = j % pack_count;
      std::fill(slots.begin(), slots.end(), 0.);
      for (unsigned c = 0; c < layout.count(channels, pack); ++c)
        for (unsigned y = 0; y < layout.h; ++y)
          for (unsigned x = 0; x < layout.h; ++x) {
            const unsigned sy = 2 * y + parity / 2, sx = 2 * x + parity % 2;
            const unsigned channel = pack * layout.capacity + c;
            slots[layout.slot(c, y, x)] =
                image[(channel * side + sy) * side + sx];
          }
      Plaintext plain;
      encoder.encode(slots, id, runtime.scale, plain);
      encrypt.encrypt(plain, grids[parity].packs[pack]);
    }
  });
  return grids;
}

struct Layer {
  std::shared_ptr<const Kernel> kernel;
  Sampling sampling;
};
struct Block {
  std::string name;
  std::vector<Layer> main;
  Layer shortcut;
  bool projection;
};

class Network {
public:
  Network(PoseidonRuntime &runtime, const ModelWeights &weights,
          std::shared_ptr<const FunctionalReluProfile> profile,
          unsigned workers)
      : runtime_(runtime), weights_(weights), profile_(std::move(profile)),
        log_n_(runtime.context.parameters_literal()->log_n()),
        engine_(runtime.context, workers),
        bootstrap_(runtime.context, runtime.encoder, runtime.secret_key,
                   bootstrap_scale, carrier_file(), workers),
        head_(runtime.context, runtime.encoder, Layout(log_n_, 7),
              final_channels, weights.linear_weight, weights.linear_bias,
              boundary, workers),
        stem_(read(weights, 0, 3, 64, 7)) {
    Layout layout(log_n_, 112);
    engine_.prepare(layout, 3, Sampling::direct, 1);
    unsigned ci = 64, index = 1;
    for (unsigned stage = 0; stage < 4; ++stage)
      for (unsigned b = 0; b < stages[stage]; ++b) {
        const bool first = !stage && !b, down = stage && !b;
        const bool projection = !b && (!basic_block || stage);
        const Sampling front = first ? Sampling::average_pool
                                     : (basic_block && down ? Sampling::stride2
                                                            : Sampling::direct);
        const Sampling middle =
            !basic_block && down ? Sampling::stride2 : Sampling::direct;
        const unsigned mid = planes[stage], co = basic_block ? mid : 4 * mid;
        Layer shortcut{
            projection
                ? projected(weights, basic_block ? stage - 1 : stage, ci, co)
                : identity(ci),
            first ? Sampling::average_pool
                  : (down ? Sampling::stride2 : Sampling::direct)};
        engine_.prepare(layout, ci, shortcut.sampling, 1);
        Block block{"layer" + std::to_string(stage + 1) + ".block" +
                        std::to_string(b),
                    {},
                    std::move(shortcut),
                    projection};
        auto append = [&](unsigned in, unsigned out, unsigned kernel,
                          Sampling mode) {
          engine_.prepare(layout, in, mode, kernel);
          block.main.emplace_back(Layer{std::make_shared<const Kernel>(read(
                                            weights, index++, in, out, kernel)),
                                        mode});
          if (mode != Sampling::direct)
            layout = Layout(log_n_, layout.h / 2);
        };
        append(ci, mid, basic_block ? 3 : 1, front);
        append(mid, basic_block ? co : mid, 3, middle);
        if (!basic_block)
          append(mid, co, 1, Sampling::direct);
        boxes_.push_back(std::move(block));
        ci = co;
      }
    if (index != weights.conv_weight.size() || layout.h != 7 ||
        ci != final_channels)
      throw std::logic_error("unexpected model graph");
  }

  void build_keys(std::ostream &log) {
    std::set<int> steps;
    auto include = [&](const std::set<int> &extra) {
      for (int step : extra)
        steps.insert(step & (runtime_.slot_count - 1));
    };
    include(engine_.rotations());
    include(bootstrap_.rotations());
    include(head_.rotations());
    log << "galois_steps=" << steps.size() << std::endl;
    KeyGenerator gen(runtime_.context, runtime_.secret_key);
    gen.create_relin_keys(runtime_.relin_keys);
    resnet20_parallel_galois_keys(runtime_.context, runtime_.secret_key,
                                  {steps.begin(), steps.end()},
                                  engine_.workers(), runtime_.galois_keys);
  }

  void evaluate(std::size_t image, std::ostream &log) {
    log << std::setprecision(17);
    const auto pixels = read_plain_image_values(image, boundary);
    const Layout stem_layout(log_n_, 112);
    const auto &keys = runtime_.galois_keys;
    unsigned sites = 0, packs = 0;
    double encrypted_seconds = 0.;
    auto timed = [&](const std::string &label, auto fn) {
      log << "begin " << label << std::endl;
      const auto start = Clock::now();
      auto value = fn();
      const double seconds =
          std::chrono::duration<double>(Clock::now() - start).count();
      encrypted_seconds += seconds;
      log << "end " << label << " seconds=" << seconds << std::endl;
      return value;
    };
    auto activate = [&](Tensor input, PlainTensor &ref,
                        const std::string &label) {
      const auto &site = profile_->at(label);
      for (auto &x : ref.values) {
        if (!std::isfinite(x) || std::abs(x) > site.bound)
          throw std::runtime_error(label + " exceeds its frozen bound");
        x = site.fit->evaluate(x, site.bound);
      }
      ++sites;
      packs += input.packs.size();
      const auto top = runtime_.context.parameters_literal()->q().size() - 1;
      return timed(label + " bootstrap L0->L" + std::to_string(top) + "->L3", [&] {
        return bootstrap_.evaluate(std::move(input), site, runtime_.relin_keys,
                                   keys);
      });
    };
    auto fused = [&](const auto &input, const Layer &layer,
                     const FunctionalReluSite &site) {
      return engine_.convolve(input, *layer.kernel, site.fit->phase, site.bound,
                              keys);
    };

    log << "image=" << image << " label=" << read_image_label(image)
        << std::endl;
    double input_seconds;
    auto tensor = [&] {
      log << "begin input_encode_encrypt" << std::endl;
      const auto start = Clock::now();
      auto grids = encrypt_stem(pixels, stem_layout, runtime_, engine_);
      input_seconds =
          std::chrono::duration<double>(Clock::now() - start).count();
      log << "end input_encode_encrypt seconds=" << input_seconds << std::endl;
      return timed("stem.conv+S2C L3->L0", [&] {
        const auto &cfg = profile_->at("stem.relu1");
        auto prefix = engine_.prefix_presampled(grids, keys);
        return engine_.convolve(prefix, stem_, cfg.fit->phase, cfg.bound, keys);
      });
    }();
    auto plain = reference_conv(plain_input_tensor_from_image_slots(pixels),
                                stem_, Sampling::stride2);
    tensor = activate(std::move(tensor), plain, "stem.relu1");

    for (const auto &block : boxes_) {
      const auto last_site_name =
          block.name + (basic_block ? ".output_relu" : ".relu3");
      const auto &last_site = profile_->at(last_site_name);
      auto branch =
          reference_conv(plain, *block.main[0].kernel, block.main[0].sampling);
      auto reference_skip =
          block.projection || block.shortcut.sampling != Sampling::direct
              ? reference_conv(plain, *block.shortcut.kernel,
                               block.shortcut.sampling)
              : plain;
      const auto relu1 = block.name + ".relu1";
      auto [main, residual] = [&] {
        const auto &first = block.main[0];
        log << "block=" << block.name << " input_packs=" << tensor.packs.size()
            << std::endl;
        auto ready = timed(block.name + ".shared_prefix L3->L1", [&] {
          return engine_.prefix(tensor, first.sampling, first.kernel->width,
                                keys);
        });
        auto result = timed(block.name + ".conv1_S2K L1->L0", [&] {
          return fused(ready, first, profile_->at(relu1));
        });
        auto skip = timed(block.name + ".shortcut L3->L0", [&] {
          if (block.shortcut.sampling == first.sampling)
            return fused(ready, block.shortcut, last_site);
          return engine_.convolve(tensor, *block.shortcut.kernel,
                                  block.shortcut.sampling, last_site.fit->phase,
                                  last_site.bound, keys);
        });
        if (skip.layout.h == 0)
          throw std::logic_error("empty shortcut");
        return std::make_pair(std::move(result), std::move(skip));
      }();
      auto current = activate(std::move(main), branch, relu1);
      for (unsigned i = 1; i < block.main.size(); ++i) {
        const auto &layer = block.main[i];
        const bool last = i + 1 == block.main.size();
        const auto label = last ? last_site_name
                                : block.name + ".relu" + std::to_string(i + 1);
        const auto &site = profile_->at(label);
        auto next = timed(
            block.name + ".conv" + std::to_string(i + 1) + "+S2C L3->L0", [&] {
              return engine_.convolve(current, *layer.kernel, layer.sampling,
                                      site.fit->phase, site.bound, keys);
            });
        branch =
            reference_conv(std::move(branch), *layer.kernel, layer.sampling);
        if (last) {
          branch = plain_add(branch, reference_skip);
          next = timed(block.name + ".add L0", [&] {
            if (next.layout != residual.layout ||
                next.channels != residual.channels ||
                next.packs.size() != residual.packs.size())
              throw std::logic_error(
                  "residual does not match the main coefficient layout");
            for (unsigned p = 0; p < next.packs.size(); ++p) {
              require_level(residual.packs[p], 0, runtime_.scale, "residual");
              runtime_.evaluator->add(next.packs[p], residual.packs[p],
                                      next.packs[p]);
            }
            return std::move(next);
          });
        }
        current = activate(std::move(next), branch, label);
      }
      tensor = std::move(current);
      plain = std::move(branch);
    }
    auto logits = timed("head average/compact L3->L2 FC L2->L1",
                        [&] { return head_.evaluate(tensor, keys); });
    const auto expected = plain_fully_connected(
        plain_average_pool(plain, boundary), weights_.linear_weight,
        weights_.linear_bias, kImageNetClassCount, final_channels);
    Plaintext message;
    runtime_.decryptor.decrypt(logits, message);
    std::vector<Complex> decoded;
    runtime_.encoder.decode(message, decoded);
    std::vector<double> actual(expected.size());
    double error = 0.;
    for (unsigned i = 0; i < expected.size(); ++i) {
      if (!std::isfinite(std::abs(decoded[i])) || !std::isfinite(expected[i]))
        throw std::runtime_error("nonfinite logits");
      actual[i] = decoded[i].real();
      error = std::max(error, std::abs(actual[i] - expected[i]));
    }
    auto argmax = [](const auto &v) {
      return std::max_element(v.begin(), v.end()) - v.begin();
    };
    log << "final_logits:";
    for (double v : actual)
      log << ' ' << v;
    log << "\nplain_logits:";
    for (double v : expected)
      log << ' ' << v;
    log << "\nimage_done: image=" << image
        << " encrypted_inference_seconds=" << encrypted_seconds
        << " input_encode_encrypt_seconds=" << input_seconds
        << " sites=" << sites << " pack_calls=" << packs
        << " max_logit_error=" << error << " encrypted_pred=" << argmax(actual)
        << " plain_pred=" << argmax(expected)
        << " logits_level=" << logits.level() << std::endl;
    if (sites != site_count || packs != expected_packs(log_n_) || error > .01 ||
        argmax(actual) != argmax(expected))
      throw std::runtime_error("end-to-end accuracy or level check failed");
  }

private:
  static Kernel read(const ModelWeights &w, unsigned i, unsigned ci,
                     unsigned co, unsigned f) {
    return fold(ci, co, f, w.conv_weight.at(i), w.bn_bias.at(i),
                w.bn_running_mean.at(i), w.bn_running_var.at(i),
                w.bn_weight.at(i));
  }
  static std::shared_ptr<const Kernel>
  projected(const ModelWeights &w, unsigned i, unsigned ci, unsigned co) {
    return std::make_shared<const Kernel>(
        fold(ci, co, 1, w.downsample_weight.at(i), w.downsample_bn_bias.at(i),
             w.downsample_bn_running_mean.at(i),
             w.downsample_bn_running_var.at(i), w.downsample_bn_weight.at(i)));
  }
  std::shared_ptr<const Kernel> identity(unsigned channels) {
    auto &plan = identities_[channels];
    if (!plan) {
      Kernel kernel{channels, channels, 1,
                    std::vector<double>(channels * channels),
                    std::vector<double>(channels)};
      for (unsigned c = 0; c < channels; ++c)
        kernel.weights[c * channels + c] = 1.;
      plan = std::make_shared<const Kernel>(std::move(kernel));
    }
    return plan;
  }

  PoseidonRuntime &runtime_;
  const ModelWeights &weights_;
  std::shared_ptr<const FunctionalReluProfile> profile_;
  unsigned log_n_;
  Engine engine_;
  Bootstrap bootstrap_;
  Head head_;
  Kernel stem_;
  std::vector<Block> boxes_;
  std::map<unsigned, std::shared_ptr<const Kernel>> identities_;
};
} // namespace

int main(int argc, char **argv) try {
  if (argc < 3 || argc % 2 == 0)
    throw std::invalid_argument(
        "usage: MODEL FIRST LAST [--log-n 15|16] [--functional-profile PATH]");
  const auto first = number(argv[1]), last = number(argv[2]);
  if (first > last)
    throw std::invalid_argument("invalid image range");
  unsigned log_n = default_log_n;
  auto profile = profile_file();
  for (int i = 3; i < argc; i += 2) {
    const std::string_view option(argv[i]);
    if (option == "--log-n") {
      const auto value = number(argv[i + 1]);
      if (value != 15 && value != 16)
        throw std::invalid_argument("unsupported logN for this model");
      log_n = value;
    } else if (option == "--functional-profile")
      profile = argv[i + 1];
    else
      throw std::invalid_argument("unknown option: " + std::string(option));
  }
  const auto *override_dir = std::getenv(results_env);
  const auto path =
      (override_dir ? fs::path(override_dir)
                    : fs::path(__FILE__).parent_path() / "result") /
      (std::string(name) + "_" +
       std::to_string(Clock::now().time_since_epoch().count()) + ".log");
  fs::create_directories(path.parent_path());
  std::ofstream log(path);
  if (!log)
    throw std::runtime_error("cannot open report");
  std::cout << path << std::endl;
  const auto start = Clock::now();
  const auto workers = thread_count();
  auto runtime = make_runtime(log_n);
  const auto &params = *runtime.context.parameters_literal();
  log << "model=" << name << " N=" << params.degree()
      << " q_count=" << params.q().size() << " p_count=" << params.p().size()
      << " top_dnum="
      << (params.q().size() + params.p().size() - 1) / params.p().size()
      << " threads=" << workers
      << " key_switch=" << (runtime.context.key_switch_variant() == KeySwitchVariant::HYBRID
                                ? "HYBRID" : "BV")
      << "\nQ:";
  for (const auto &q : params.q())
    log << ' ' << q.value();
  log << "\nP:";
  for (const auto &p : params.p())
    log << ' ' << p.value();
  log << "\nloading model and preparing shared prefix matrices" << std::endl;
  auto weights = load_weights();
  Network network(runtime, weights, FunctionalReluProfile::load(profile),
                  workers);
  network.build_keys(log);
  log << "setup_seconds="
      << std::chrono::duration<double>(Clock::now() - start).count()
      << std::endl;
  for (auto i = first;; ++i) {
    network.evaluate(i, log);
    if (i == last)
      break;
  }
  log << "run_done" << std::endl;
} catch (const std::exception &e) {
  std::cerr << name << ": " << e.what() << '\n';
  return 1;
}
