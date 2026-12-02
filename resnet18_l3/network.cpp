#include "../resnet20/parallel_keys.h"
#include "linear.h"
#include "parallel_utils.h"
#include "plain_cnn.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <optional>
#include <stdexcept>

namespace {
using namespace trident::resnet18_l3;
using namespace poseidon;
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;

constexpr int channels[] = {64, 128, 256, 512};

std::size_t image_id(const char *text) {
    std::string_view view(text);
    std::size_t value;
    auto [end, error] = std::from_chars(view.data(), view.data() + view.size(), value);
    if (error != std::errc{} || end != view.data() + view.size())
        throw std::invalid_argument("invalid ImageNet image ID");
    return value;
}

struct Layer {
    std::shared_ptr<const Conv> plan;
    Kernel kernel;
    int stride;

    PackedTensor evaluate(const PackedTensor &input, PoseidonRuntime &runtime,
                          const LinearWorkers &workers) const {
        return plan->evaluate(input, kernel, runtime, workers);
    }

    PlainTensor reference(const PlainTensor &input) const {
        std::vector<double> ones(kernel.output_channels, 1.);
        auto output = plain_convolution(input, kernel.output_channels, stride, kernel.width,
                                        kernel.width, kernel.weight, ones, ones, 0.);
        for (int c = 0; c < output.c; ++c)
            for (int y = 0; y < output.h; ++y)
                for (int x = 0; x < output.w; ++x)
                    output.at(c, y, x) += kernel.bias[c];
        return output;
    }
};

struct Block {
    std::string name;
    std::array<Layer, 2> main;
    std::optional<Layer> projection;
    bool stem_pool;
};

class Network {
  public:
    Network(PoseidonRuntime &runtime, const ModelWeights &weights,
            std::shared_ptr<const FunctionalReluProfile> profile, unsigned workers, int pages)
        : runtime_(runtime), weights_(weights), profile_(std::move(profile)),
          bootstrap_(runtime, workers),
          head_(Layout(7, 512, 16, runtime.slot_count, pages), weights, runtime, workers),
          stem_(read_kernel(weights, 0, 3, 64, 7)), workers_(runtime.context, workers),
          pages_(pages) {
        Layout input(112, 64, 1, runtime.slot_count, pages);
        unsigned index = 1;
        for (unsigned stage = 0; stage < std::size(channels); ++stage)
            for (int block = 0; block < kResNet18BlocksPerStage; ++block) {
                const bool first = stage == 0 && block == 0;
                const bool downsample = stage && block == 0;
                const int stride = downsample ? 2 : 1;
                const int out = channels[stage];
                auto conv1 = layer(input, read_kernel(weights, index++, input.channels, out, 3),
                                   stride, first);
                auto conv2 = layer(conv1.plan->output_layout(),
                                   read_kernel(weights, index++, out, out, 3), 1);
                std::optional<Layer> shortcut;
                if (downsample) {
                    const unsigned i = stage - 1;
                    auto skip = fold_batch_norm(
                        input.channels, out, 1, weights.downsample_weight.at(i),
                        weights.downsample_bn_bias.at(i), weights.downsample_bn_running_mean.at(i),
                        weights.downsample_bn_running_var.at(i),
                        weights.downsample_bn_weight.at(i));
                    shortcut.emplace(layer(input, std::move(skip), 2));
                } else if (first) {
                    Kernel skip{out, out, 1, std::vector<double>(out * out),
                                std::vector<double>(out)};
                    for (int c = 0; c < out; ++c)
                        skip.weight[c * out + c] = 1.;
                    shortcut.emplace(layer(input, std::move(skip), 1, true));
                }
                if (shortcut && shortcut->plan->output_layout() != conv2.plan->output_layout())
                    throw std::logic_error("shortcut and main branch use different packing");
                input = conv2.plan->output_layout();
                blocks_.push_back(
                    {"layer" + std::to_string(stage + 1) + ".block" + std::to_string(block),
                     {std::move(conv1), std::move(conv2)},
                     std::move(shortcut),
                     first});
            }
        if (index != weights.conv_weight.size() ||
            input != Layout(7, 512, 16, runtime.slot_count, pages))
            throw std::logic_error("unexpected ResNet18 model graph");
    }

    void prepare_keys(std::ostream &log) {
        std::set<int> steps;
        auto insert = [&](const std::set<int> &source) {
            for (int step : source)
                steps.insert(step & (runtime_.slot_count - 1));
        };
        insert(bootstrap_.rotations());
        insert(head_.rotations());
        for (const auto &[shape, plan] : plans_)
            insert(plan->rotations());
        log << "galois_steps=" << steps.size() << " convolution_geometries=" << plans_.size()
            << std::endl;
        KeyGenerator generator(runtime_.context, runtime_.secret_key);
        generator.create_relin_keys(runtime_.relin_keys);
        resnet20_parallel_galois_keys(runtime_.context, runtime_.secret_key,
                                      {steps.begin(), steps.end()}, workers_.size(),
                                      runtime_.galois_keys);
    }

    void evaluate(std::size_t image, std::ostream &log) {
        const auto input = read_plain_image_values(image, kResNet18Boundary);
        auto tensor = plain_input_tensor_from_image_slots(input);
        log << std::setprecision(17);
        double compute_seconds = 0;
        double input_encode_encrypt_seconds = 0;
        unsigned sites = 0, packs = 0;
        auto timed = [&](const std::string &operation, auto &&fn) {
            log << "begin " << operation << std::endl;
            const auto start = Clock::now();
            auto output = fn();
            double seconds = std::chrono::duration<double>(Clock::now() - start).count();
            compute_seconds += seconds;
            log << "end " << operation << " seconds=" << seconds << std::endl;
            return output;
        };
        auto activate = [&](PackedTensor x, PlainTensor &reference, const std::string &name) {
            const auto &site = profile_->at(name);
            for (auto &value : reference.values) {
                if (!std::isfinite(value) || std::abs(value) > site.bound)
                    throw std::runtime_error(name + ": reference exceeds frozen activation bound");
                value = site.fit->evaluate(value, site.bound);
            }
            ++sites;
            packs += x.packs.size();
            x.packs = timed(name + " S2C L2->L0 bootstrap L0->L18->L3",
                            [&] { return bootstrap_.evaluate(x.packs, site); });
            return x;
        };

        log << "image=" << image << " label=" << read_image_label(image) << std::endl;
        auto encrypted = [&] {
            log << "begin input_encode_encrypt" << std::endl;
            const auto start = Clock::now();
            auto patches = encrypt_stem_input(input, runtime_, workers_, pages_);
            input_encode_encrypt_seconds =
                std::chrono::duration<double>(Clock::now() - start).count();
            log << "end input_encode_encrypt seconds=" << input_encode_encrypt_seconds << std::endl;
            return timed("stem.conv L3->L2",
                         [&] { return stem_convolution(patches, stem_, runtime_, workers_); });
        }();
        auto plain = stem_reference(tensor);
        encrypted = activate(std::move(encrypted), plain, "stem.relu1");

        for (const auto &block : blocks_) {
            // The reference keeps a separate AvgPool, while the encrypted
            // main convolution and identity shortcut share the L3 input.
            if (block.stem_pool)
                plain = plain_average_pool2d(plain, 3, 2, 1);
            auto next = encrypted;
            auto branch = plain;
            for (unsigned k = 0; k < block.main.size(); ++k) {
                const auto &op = block.main[k];
                const auto suffix = std::to_string(k + 1);
                next = timed(block.name + ".conv" + suffix + " L3->L2",
                             [&] { return op.evaluate(next, runtime_, workers_); });
                branch = op.reference(branch);
                if (k == 1) {
                    if (block.projection) {
                        auto skip = timed(block.name + (block.stem_pool ? ".pooled_shortcut L3->L2"
                                                                        : ".projection L3->L2"),
                                          [&] {
                                              return block.projection->evaluate(encrypted, runtime_,
                                                                                workers_);
                                          });
                        branch = plain_add(branch, block.projection->reference(plain));
                        next = timed(block.name + ".add L2",
                                     [&] { return add_shortcut(std::move(next), skip, runtime_); });
                    } else {
                        branch = plain_add(branch, plain);
                        next = timed(block.name + ".add L2", [&] {
                            return add_shortcut(std::move(next), encrypted, runtime_);
                        });
                    }
                }
                next =
                    activate(std::move(next), branch, block.name + (k ? ".output_relu" : ".relu1"));
            }
            encrypted = std::move(next);
            plain = std::move(branch);
        }

        auto logits = timed("head average/compact L3->L2 FC L2->L1",
                            [&] { return head_.evaluate(encrypted, runtime_); });
        const auto pooled = plain_average_pool(plain, kResNet18Boundary);
        const auto reference =
            plain_fully_connected(pooled, weights_.linear_weight, weights_.linear_bias,
                                  kImageNetClassCount, kResNet18FinalChannels);
        Plaintext message;
        runtime_.decryptor.decrypt(logits, message);
        std::vector<std::complex<double>> decoded;
        runtime_.encoder.decode(message, decoded);
        double error = 0, imaginary = 0;
        std::vector<double> actual(reference.size());
        for (std::size_t i = 0; i < reference.size(); ++i) {
            if (!std::isfinite(std::abs(decoded[i])) || !std::isfinite(reference[i]))
                throw std::runtime_error("nonfinite classification logits");
            actual[i] = decoded[i].real();
            error = std::max(error, std::abs(actual[i] - reference[i]));
            imaginary = std::max(imaginary, std::abs(decoded[i].imag()));
        }
        auto argmax = [](const auto &v) {
            return std::max_element(v.begin(), v.end()) - v.begin();
        };
        log << std::setprecision(17) << "final_logits:";
        for (double v : actual)
            log << ' ' << v;
        log << "\nplain_logits:";
        for (double v : reference)
            log << ' ' << v;
        log << "\nimage_done: image=" << image << " encrypted_inference_seconds=" << compute_seconds
            << " input_encode_encrypt_seconds=" << input_encode_encrypt_seconds
            << " sites=" << sites << " pack_calls=" << packs << " max_logit_error=" << error
            << " max_imaginary=" << imaginary << " encrypted_pred=" << argmax(actual)
            << " plain_pred=" << argmax(reference) << " logits_level=" << logits.level()
            << std::endl;
        if (sites != 17 || packs != unsigned(184 / pages_) || error > .01 ||
            argmax(actual) != argmax(reference))
            throw std::runtime_error("ResNet18 L3 failed its final accuracy or level contract");
    }

  private:
    static Kernel read_kernel(const ModelWeights &w, unsigned index, int in, int out, int width) {
        return fold_batch_norm(in, out, width, w.conv_weight.at(index), w.bn_bias.at(index),
                               w.bn_running_mean.at(index), w.bn_running_var.at(index),
                               w.bn_weight.at(index));
    }

    Layer layer(Layout input, Kernel kernel, int stride, bool compose_pool = false) {
        const int actual_stride = compose_pool ? 2 : stride;
        const std::array<int, 7> key{
            input.side,   input.tile,    input.channels, kernel.output_channels,
            kernel.width, actual_stride, compose_pool};
        auto &plan = plans_[key];
        if (!plan)
            plan = std::make_shared<const Conv>(input, kernel.output_channels, kernel.width,
                                                actual_stride, compose_pool);
        return {plan, std::move(kernel), stride};
    }

    PlainTensor stem_reference(const PlainTensor &input) const {
        std::vector<double> ones(stem_.output_channels, 1.);
        auto output =
            plain_convolution(input, stem_.output_channels, 2, 7, 7, stem_.weight, ones, ones, 0.);
        for (int c = 0; c < output.c; ++c)
            for (int y = 0; y < output.h; ++y)
                for (int x = 0; x < output.w; ++x)
                    output.at(c, y, x) += stem_.bias[c];
        return output;
    }

    PoseidonRuntime &runtime_;
    const ModelWeights &weights_;
    std::shared_ptr<const FunctionalReluProfile> profile_;
    Bootstrap bootstrap_;
    Head head_;
    Kernel stem_;
    LinearWorkers workers_;
    int pages_;
    std::map<std::array<int, 7>, std::shared_ptr<const Conv>> plans_;
    std::vector<Block> blocks_;
};
} // namespace

int main(int argc, char **argv) try {
    if (argc < 3 || argc % 2 == 0)
        throw std::invalid_argument(
            "usage: resnet18_l3 FIRST LAST [--log-n 15|16] [--functional-profile PATH]");
    const auto first = image_id(argv[1]), last = image_id(argv[2]);
    if (first > last)
        throw std::invalid_argument("invalid image range");
    auto profile = resnet18_root() / "functional_profiles/distribution_d31/profile.txt";
    unsigned log_n = 15;
    for (int i = 3; i < argc; i += 2) {
        const std::string_view option(argv[i]);
        if (option == "--log-n") {
            const auto n = image_id(argv[i + 1]);
            if (n != 15 && n != 16)
                throw std::invalid_argument("--log-n must be 15 or 16");
            log_n = n;
        } else if (option == "--functional-profile") {
            profile = argv[i + 1];
        } else {
            throw std::invalid_argument("unknown option: " + std::string(option));
        }
    }
    const char *result_dir = std::getenv("RESNET18_RESULT_DIR");
    const fs::path directory =
        result_dir ? fs::path(result_dir) : fs::path(__FILE__).parent_path() / "result";
    fs::create_directories(directory);
    const auto path =
        directory /
        ("resnet18_l3_" +
         std::to_string(std::chrono::system_clock::now().time_since_epoch().count()) + ".log");
    std::ofstream log(path);
    if (!log)
        throw std::runtime_error("cannot open inference log");
    std::cout << path << std::endl;
    const auto start = Clock::now();
    const auto workers = resnet18_parallel_thread_count(48);
    auto fit = FunctionalReluProfile::load(profile);
    auto runtime = make_runtime(log_n);
    const auto &params = *runtime.context.parameters_literal();
    const int pages = log_n == 16 ? 2 : 1;
    const auto dnum = (params.q().size() + params.p().size() - 1) / params.p().size();
    log << "N=" << params.degree() << " q_count=" << params.q().size()
        << " p_count=" << params.p().size() << " HYBRID_dnum=" << dnum
        << " nominal_QP=" << (log_n == 16 ? 971 : 824) << " application_scale_bits=35"
        << " bootstrap_scale_bits=38 threads=" << workers << " pages=" << pages
        << " profile=" << fit->source << "\nQ:";
    for (const auto &q : params.q())
        log << ' ' << q.value();
    log << "\nP:";
    for (const auto &p : params.p())
        log << ' ' << p.value();
    log << "\nloading model weights" << std::endl;
    auto weights = load_resnet18_parameters();
    log << "preparing convolution geometry and bootstrap matrices" << std::endl;
    Network model(runtime, weights, fit, workers, pages);
    model.prepare_keys(log);
    log << "setup_seconds=" << std::chrono::duration<double>(Clock::now() - start).count()
        << std::endl;
    for (auto id = first;; ++id) {
        model.evaluate(id, log);
        if (id == last)
            break;
    }
    log << "run_done" << std::endl;
} catch (const std::exception &e) {
    std::cerr << "resnet18_l3: " << e.what() << '\n';
    return 1;
}
