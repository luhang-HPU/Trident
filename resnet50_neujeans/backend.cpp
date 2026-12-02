#include "backend.h"
#include "../resnet20_dnum4_precision/parallel_utils.h"
#include "poseidon/factory/poseidon_factory.h"
#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <set>

namespace trident::neujeans50 {
using namespace poseidon;
using Complex = std::complex<double>;
namespace {
void require(bool ok, const char *message) {
    if (!ok)
        throw std::invalid_argument(message);
}
void state(const Ciphertext &ct, unsigned level, double scale) {
    require(ct.is_valid() && ct.size() == 2 && ct.is_ntt_form() && ct.level() == level &&
                std::isfinite(ct.scale()) && std::abs(ct.scale() / scale - 1) < 1e-8,
            "ResNet50 NeuJeans state mismatch");
}
double seconds(std::chrono::steady_clock::time_point start) {
    return std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
}
ConvSpec folded(const ModelWeights &w, unsigned index, unsigned ci, unsigned co, unsigned kernel) {
    ConvSpec spec{ci, co, kernel, w.conv_weight.at(index), std::vector<double>(co)};
    require(spec.weights.size() == std::size_t(ci) * co * kernel * kernel,
            "unexpected ResNet50 model shape");
    for (unsigned o = 0; o < co; ++o) {
        const double gain = w.bn_weight.at(index).at(o) /
                            std::sqrt(w.bn_running_var.at(index).at(o) + kBatchNormEpsilon);
        for (unsigned j = 0; j < ci * kernel * kernel; ++j)
            spec.weights[std::size_t(o) * ci * kernel * kernel + j] *= gain;
        spec.bias[o] = (w.bn_bias.at(index).at(o) - w.bn_running_mean.at(index).at(o) * gain) /
                       kResNet50Boundary;
    }
    return spec;
}
} // namespace
bool enabled() {
    const char *value = std::getenv("RESNET50_NEUJEANS");
    if (!value)
        return true;
    const std::string text(value);
    if (text == "0")
        return false;
    if (text == "1")
        return true;
    throw std::invalid_argument("RESNET50_NEUJEANS must be 0 or 1");
}

PoolHead::PoolHead(const PoseidonContext &context, CKKSEncoder &encoder, Layout layout,
                   unsigned channels, unsigned workers)
    : context_(context), layout_(layout), channels_(channels), parallel_(context, workers) {
    const auto &params = *context.parameters_literal();
    const unsigned c = layout.channels_per_cipher, n = params.slot(),
                   packs = (channels + c - 1) / c;
    require(channels && channels <= n, "pool channel count exceeds packed head capacity");
    masks_.resize(packs);
    compress_.resize(packs);
    for (unsigned p = 0; p < packs; ++p) {
        const unsigned count = std::min(c, channels - p * c);
        encoder.encode(layout.mask(count), context.crt_context()->parms_id_map().at(4),
                       double(params.q()[4].value()), masks_[p]);
        RawDiagonals raw;
        for (unsigned ch = 0; ch < count; ++ch) {
            const unsigned source = ch * layout.slice, target = p * c + ch;
            auto &d = raw[(source + n - target) & (n - 1)];
            if (d.empty())
                d.resize(n);
            d[target] = kResNet50Boundary / double(layout.h * layout.h);
        }
        auto &group = compress_[p];
        group.set_step(1);
        group.data().resize(1);
        gen_linear_transform_bsgs(group.data()[0], group.rot_index(), encoder, raw, 3,
                                  double(params.q()[3].value()), 1, params.log_slots(),
                                  std::min(64u, n));
    }
}
Ciphertext PoolHead::evaluate(const std::vector<Ciphertext> &input, const GaloisKeys &keys) const {
    require(input.size() == masks_.size(), "pool input pack mismatch");
    auto context = context_;
    auto evaluator = PoseidonFactory::get_instance()->create_ckks_evaluator(context);
    Ciphertext output;
    for (unsigned p = 0; p < input.size(); ++p) {
        state(input[p], 4, context.parameters_literal()->scale());
        Ciphertext value;
        evaluator->multiply_plain(input[p], masks_[p], value);
        evaluator->rescale_dynamic(value, value, input[p].scale());
        state(value, 3, input[p].scale());
        for (unsigned step = 1; step < layout_.slice; step *= 2) {
            Ciphertext rotated;
            evaluator->rotate(value, rotated, step, keys);
            evaluator->add(value, rotated, value);
        }
        Ciphertext compressed;
        parallel_.evaluate(value, compress_[p], compressed, keys);
        if (!output.is_valid())
            output = std::move(compressed);
        else
            evaluator->add(output, compressed, output);
    }
    state(output, 2, context.parameters_literal()->scale());
    return output;
}
std::vector<int> PoolHead::rotations() const {
    std::set<int> steps;
    for (const auto &g : compress_)
        steps.insert(g.rot_index().begin(), g.rot_index().end());
    for (unsigned s = 1; s < layout_.slice; s *= 2)
        steps.insert(s);
    return {steps.begin(), steps.end()};
}

Bottleneck::Bottleneck(PoseidonRuntime &runtime, std::array<ConvSpec, 3> specs,
                       std::array<FunctionalReluSite, 3> sites, unsigned legacy_k,
                       unsigned legacy_pages, unsigned workers, bool final_block,
                       FunctionalBootstrapPlan plan)
    : runtime_(runtime), layout_(runtime.context.parameters_literal()->log_n(), 7),
      specs_(std::move(specs)), sites_(std::move(sites)), legacy_k_(legacy_k),
      legacy_pages_(legacy_pages) {
    require(bool(runtime.encapsulation), "NeuJeans requires the q0 sparse encapsulation");
    require(specs_[0].kernel == 1 && specs_[1].kernel == 3 && specs_[2].kernel == 1 &&
                specs_[0].output_channels == specs_[1].input_channels &&
                specs_[1].output_channels == specs_[2].input_channels &&
                specs_[0].input_channels == specs_[2].output_channels,
            "invalid identity bottleneck shape");
    require(!legacy_k || legacy_k * legacy_k * legacy_pages == layout_.channels_per_cipher,
            "legacy/CinS pack capacities differ");
    if (final_block)
        head_ = std::make_unique<PoolHead>(runtime.context, runtime.encoder, layout_,
                                           specs_[2].output_channels, workers);
    unsigned bootstrap_workers = workers;
    if (const auto *value = std::getenv("RESNET50_BOOTSTRAP_THREADS"))
        bootstrap_workers = std::stoul(value);
    require(bootstrap_workers && bootstrap_workers <= 48, "invalid bootstrap thread budget");
    const auto carrier =
        resnet50_root().parent_path() / "resnet20/functional_params/carrier_k12_d31.txt";
    for (unsigned j = 0; j < 3; ++j) {
        require(bool(sites_[j].fit), "missing per-site frozen D31 fit");
        const auto &site = sites_[j];
        convs_[j] = std::make_unique<ConvS2C>(runtime.context, runtime.encoder, layout_, specs_[j],
                                              site.fit->phase, site.bound, workers,
                                              j == 0 ? legacy_k : 0, legacy_pages,
                                              j == 0 ? sites_[2].fit->phase : 0, sites_[2].bound);
        plan.bound = site.bound;
        std::map<unsigned, unsigned> pack_counts;
        for (unsigned p = 0; p < convs_[j]->output_packs(); ++p) {
            const unsigned count =
                std::min(layout_.channels_per_cipher,
                         specs_[j].output_channels - p * layout_.channels_per_cipher);
            ++pack_counts[count];
        }
        for (const auto &[channels, packs] : pack_counts)
            tails_[j][channels] = std::make_unique<BootstrapTail>(
                runtime.context, runtime.encoder, plan, *site.fit, carrier, runtime.encapsulation,
                layout_, channels, packs, bootstrap_workers);
    }
}
MultiplexedCipherGroup Bottleneck::evaluate(const MultiplexedCipherGroup &input, std::ostream &log,
                                            const Observer &observer) const {
    require(input.h == 7 && input.w == 7 && input.c == int(specs_[0].input_channels) &&
                (!legacy_k_ ||
                 (input.k == int(legacy_k_) && input.pages_per_cipher == int(legacy_pages_))) &&
                input.slot_count == std::size_t(runtime_.slot_count),
            "unsupported bottleneck input layout");
    auto current = input.packs;
    for (auto &ct : current) {
        require(ct.level() >= 3, "bottleneck input has insufficient levels");
        runtime_.evaluator->drop_modulus(ct, ct, 3);
        state(ct, 3, runtime_.scale);
    }
    std::vector<Ciphertext> residual;
    auto observe = [&](const std::string &name, const std::vector<Ciphertext> &xs) {
        if (observer)
            observer(name, xs);
    };
    for (unsigned j = 0; j < 3; ++j) {
        auto start = std::chrono::steady_clock::now();
        auto q0 = convs_[j]->evaluate(current, runtime_.galois_keys, j == 0 ? &residual : nullptr);
        if (j == 2) {
            require(q0.size() == residual.size(), "residual pack mismatch");
            for (unsigned p = 0; p < q0.size(); ++p)
                runtime_.evaluator->add(q0[p], residual[p], q0[p]);
        }
        observe("conv" + std::to_string(j + 1) + "_q0", q0);
        if (j == 0)
            observe("residual_q0", residual);
        log << "neujeans50 conv" << j + 1 << "+S2C depth=3 L3->L0 packs=" << current.size() << "->"
            << q0.size() << " seconds=" << seconds(start) << '\n'
            << std::flush;
        start = std::chrono::steady_clock::now();
        current.resize(q0.size());
        const unsigned output_level = j == 2 && head_ ? 4 : 3;
        for (const auto &[channels, tail] : tails_[j]) {
            std::vector<unsigned> indices;
            for (unsigned p = 0; p < q0.size(); ++p) {
                const unsigned count =
                    std::min(layout_.channels_per_cipher,
                             specs_[j].output_channels - p * layout_.channels_per_cipher);
                if (channels == count)
                    indices.push_back(p);
            }
            resnet20_parallel_workers(tail->workers(), [&](unsigned worker) {
                for (unsigned i = worker; i < indices.size(); i += tail->workers()) {
                    const unsigned p = indices[i];
                    current[p] =
                        tail->evaluate(q0[p], runtime_.relin_keys, runtime_.galois_keys, worker);
                }
            });
        }
        for (auto &ct : current) {
            state(ct, 5, runtime_.scale);
            runtime_.evaluator->drop_modulus(ct, ct, output_level);
        }
        observe("relu" + std::to_string(j + 1), current);
        log << "neujeans50 " << sites_[j].name << " tail=L0->L5 output_level=" << output_level
            << " packs=" << current.size() << " seconds=" << seconds(start) << '\n'
            << std::flush;
        ++runtime_.functional_sites;
        runtime_.functional_pack_calls += current.size();
    }
    auto output = input;
    output.packs = std::move(current);
    return output;
}
Ciphertext Bottleneck::pool(const MultiplexedCipherGroup &input) const {
    require(bool(head_), "only the final bottleneck owns the classifier pooling plan");
    return head_->evaluate(input.packs, runtime_.galois_keys);
}
std::vector<Complex> Bottleneck::decode(const MultiplexedCipherGroup &input) const {
    std::vector<Complex> out;
    for (unsigned p = 0; p < input.packs.size(); ++p) {
        Plaintext plain;
        runtime_.decryptor.decrypt(input.packs[p], plain);
        std::vector<Complex> slots;
        runtime_.encoder.decode(plain, slots);
        const unsigned count = std::min(layout_.channels_per_cipher,
                                        unsigned(input.c) - p * layout_.channels_per_cipher);
        for (unsigned ch = 0; ch < count; ++ch)
            for (unsigned y = 0; y < 7; ++y)
                for (unsigned x = 0; x < 7; ++x)
                    out.push_back(slots[layout_.slot(ch, y, x)]);
    }
    return out;
}
PlainTensor Bottleneck::plain_reference(const PlainTensor &input) const {
    require(input.h == 7 && input.w == 7 && input.c == int(specs_[0].input_channels),
            "plain bottleneck shape mismatch");
    PlainTensor current = input;
    for (unsigned j = 0; j < 3; ++j) {
        const auto &s = specs_[j];
        PlainTensor out(7, 7, s.output_channels);
        const int radius = s.kernel / 2;
        for (unsigned o = 0; o < s.output_channels; ++o)
            for (unsigned y = 0; y < 7; ++y)
                for (unsigned x = 0; x < 7; ++x) {
                    auto &v = out.values[(o * 7 + y) * 7 + x];
                    v = s.bias[o];
                    for (unsigned i = 0; i < s.input_channels; ++i)
                        for (unsigned ky = 0; ky < s.kernel; ++ky)
                            for (unsigned kx = 0; kx < s.kernel; ++kx) {
                                const int yy = int(y) + int(ky) - radius,
                                          xx = int(x) + int(kx) - radius;
                                if (yy >= 0 && xx >= 0 && yy < 7 && xx < 7)
                                    v += current.values[(i * 7 + yy) * 7 + xx] *
                                         s.weights[(std::size_t(o) * s.input_channels + i) *
                                                       s.kernel * s.kernel +
                                                   ky * s.kernel + kx];
                            }
                    if (j == 2)
                        v += input.values[(o * 7 + y) * 7 + x];
                    if (!std::isfinite(v) || std::abs(v) > sites_[j].bound)
                        throw std::runtime_error(sites_[j].name +
                                                 ": reference activation exceeds frozen bound");
                    v = sites_[j].fit->evaluate(v, sites_[j].bound);
                }
        current = std::move(out);
    }
    return current;
}
std::vector<int> Bottleneck::rotations() const {
    std::set<int> steps{0};
    auto add = [&](const auto &object) {
        auto list = object.rotations();
        steps.insert(list.begin(), list.end());
    };
    for (const auto &c : convs_)
        add(*c);
    for (const auto &group : tails_)
        for (const auto &[count, t] : group)
            add(*t);
    if (head_)
        add(*head_);
    return {steps.begin(), steps.end()};
}
std::unique_ptr<Bottleneck> make_late_block(PoseidonRuntime &runtime, const ModelWeights &weights,
                                            const FunctionalReluProfile &profile, unsigned block,
                                            unsigned workers, const FunctionalBootstrapPlan &plan) {
    require(runtime.context.parameters_literal()->log_n() == 15,
            "ResNet50 network integration requires N32768");
    require(block == 1 || block == 2, "expected a stride-one layer4 bottleneck");
    const unsigned index = 40 + 3 * block;
    const std::string prefix = "layer4.block" + std::to_string(block);
    std::array<ConvSpec, 3> specs{folded(weights, index, 2048, 512, 1),
                                  folded(weights, index + 1, 512, 512, 3),
                                  folded(weights, index + 2, 512, 2048, 1)};
    std::array<FunctionalReluSite, 3> sites{profile.at(prefix + ".relu1"),
                                            profile.at(prefix + ".relu2"),
                                            profile.at(prefix + ".relu3")};
    return std::make_unique<Bottleneck>(runtime, std::move(specs), std::move(sites),
                                        block == 1 ? 16 : 0, 1, workers, block == 2, plan);
}
} // namespace trident::neujeans50
