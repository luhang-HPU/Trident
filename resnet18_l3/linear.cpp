#include "linear.h"

#include "parallel_utils.h"
#include "poseidon/factory/poseidon_factory.h"

#include <algorithm>
#include <bit>
#include <cmath>
#include <limits>
#include <stdexcept>

namespace trident::resnet18_l3 {
using namespace poseidon;

namespace {
unsigned norm(int step, int slots) { return static_cast<unsigned>(step) & (slots - 1); }

void check_tensor(const PackedTensor &input, const Layout &expected, unsigned level) {
    if (input.layout != expected || input.packs.size() != std::size_t(expected.packs()))
        throw std::invalid_argument("encrypted feature layout mismatch");
    for (const auto &cipher : input.packs)
        require_state(cipher, level, "encrypted feature");
}

void add_term(Ciphertext &sum, Ciphertext term, EvaluatorCkksBase &eval) {
    if (sum.is_valid())
        eval.add(sum, term, sum);
    else
        sum = std::move(term);
}

Plaintext packed_bias(const Layout &layout, int pack, const Kernel &kernel, CKKSEncoder &encoder,
                      const parms_id_type &id) {
    std::vector<double> slots(layout.slots);
    for (int ch = 0; ch < layout.channel_count(pack); ++ch) {
        const double bias = kernel.bias.at(pack * layout.capacity() + ch);
        for (int row = 0; row < layout.side; ++row)
            for (int col = 0; col < layout.side; ++col)
                slots[layout.slot(ch, row, col)] = bias;
    }
    Plaintext result;
    encoder.encode(slots, id, kScale, result);
    return result;
}
} // namespace

Layout::Layout(int h, int c, int k, int n, int p)
    : side(h), channels(c), tile(k), slots(n), pages(p) {
    if (h <= 0 || h > 224 || c <= 0 || k <= 0 || k > 32 || n <= 0 ||
        !std::has_single_bit(unsigned(n)) || (p != 1 && p != 2) ||
        std::int64_t(h) * h * k * k * p > n)
        throw std::invalid_argument("invalid ResNet18 page layout");
}

int Layout::channel_count(int pack) const {
    return std::min(capacity(), channels - pack * capacity());
}

int Layout::slot(int local_channel, int row, int col) const {
    const int width = side * tile;
    const int channels_per_page = tile * tile;
    const int page = local_channel / channels_per_page;
    const int local = local_channel % channels_per_page;
    return page * width * width + (row * tile + local / tile) * width + col * tile + local % tile;
}

Kernel fold_batch_norm(int in, int out, int width, const std::vector<double> &weight,
                       const std::vector<double> &bias, const std::vector<double> &mean,
                       const std::vector<double> &variance, const std::vector<double> &gain) {
    const std::size_t taps = std::size_t(in) * width * width;
    if (weight.size() != taps * out || bias.size() != std::size_t(out) ||
        mean.size() != bias.size() || variance.size() != bias.size() || gain.size() != bias.size())
        throw std::invalid_argument("incorrect ResNet18 model convolution shape");
    Kernel result{in, out, width, weight, std::vector<double>(out)};
    for (int oc = 0; oc < out; ++oc) {
        const double scale = gain[oc] / std::sqrt(variance[oc] + kBatchNormEpsilon);
        result.bias[oc] = (bias[oc] - mean[oc] * scale) / kResNet18Boundary;
        if (!std::isfinite(result.bias[oc]))
            throw std::invalid_argument("nonfinite batch normalization");
        for (std::size_t i = oc * taps; i < (oc + 1) * taps; ++i) {
            result.weight[i] *= scale;
            if (!std::isfinite(result.weight[i]))
                throw std::invalid_argument("nonfinite folded weight");
        }
    }
    return result;
}

LinearWorker::LinearWorker(const PoseidonContext &ctx)
    : context(ctx), encoder(context),
      evaluator(PoseidonFactory::get_instance()->create_ckks_evaluator(context)) {}

LinearWorkers::LinearWorkers(const PoseidonContext &context, unsigned threads) {
    if (!threads || threads > 48)
        throw std::invalid_argument("linear workers must be in 1..48");
    for (unsigned i = 0; i < threads; ++i)
        workers_.push_back(std::make_unique<LinearWorker>(context));
}

Conv::Conv(Layout input, int output_channels, int width, int stride, bool stem_pool)
    : input_(input), output_(input.side / (stride == 2 ? 2 : 1), output_channels,
                             input.tile * stride, input.slots, input.pages),
      width_(width), stem_pool_(stem_pool) {
    if ((stride != 1 && stride != 2) || (width != 1 && width != 3) || input.side % stride ||
        (stem_pool && stride != 2))
        throw std::invalid_argument("unsupported ResNet18 convolution geometry");
    std::map<unsigned, std::vector<Tap>> raw;
    const int pool_width = stem_pool ? 3 : 1;
    for (int y = 0; y < width; ++y)
        for (int x = 0; x < width; ++x)
            for (int py = 0; py < pool_width; ++py)
                for (int px = 0; px < pool_width; ++px) {
                    const int ky = y - width / 2, kx = x - width / 2;
                    const int dy = stem_pool ? 2 * ky + py - 1 : ky;
                    const int dx = stem_pool ? 2 * kx + px - 1 : kx;
                    int y0 = 0, x0 = 0, y1 = output_.side, x1 = output_.side;
                    if (stem_pool) {
                        // Conv padding applies to the pooled tensor before
                        // AvgPool's own padding is applied to the image.
                        y0 = std::max(0, -ky);
                        x0 = std::max(0, -kx);
                        y1 = std::min(y1, output_.side - ky);
                        x1 = std::min(x1, output_.side - kx);
                    }
                    while (stride * y0 + dy < 0)
                        ++y0;
                    while (stride * x0 + dx < 0)
                        ++x0;
                    while (stride * (y1 - 1) + dy >= input_.side)
                        --y1;
                    while (stride * (x1 - 1) + dx >= input_.side)
                        --x1;
                    if (y0 >= y1 || x0 >= x1)
                        continue;
                    for (int oc = 0; oc < std::min(output_.capacity(), output_.channels); ++oc)
                        for (int ic = 0; ic < std::min(input_.capacity(), input_.channels); ++ic) {
                            const int target = output_.slot(oc, y0, x0);
                            const int source = input_.slot(ic, stride * y0 + dy, stride * x0 + dx);
                            raw[norm(source - target, input_.slots)].push_back(
                                {ic, oc, y * width + x, y0, y1, x0, x1, target});
                        }
                }

    // Minimize rotations over all packs and bound shared baby ciphertext storage.
    unsigned best_n1 = 1;
    std::size_t best_cost = std::numeric_limits<std::size_t>::max();
    for (unsigned n1 = 1; n1 <= unsigned(input_.slots); n1 *= 2) {
        std::set<unsigned> baby, giant;
        for (const auto &[step, unused] : raw) {
            if (step % n1)
                baby.insert(step % n1);
            if (step / n1)
                giant.insert(step / n1);
        }
        const auto rotated = baby.size() * input_.packs();
        if (rotated * (input_.slots / 512) > 32768)
            continue;
        const auto cost = rotated + giant.size() * output_.packs();
        if (cost < best_cost) {
            best_n1 = n1;
            best_cost = cost;
        }
    }
    std::map<int, int> baby_index;
    for (auto &[step, taps] : raw) {
        const int giant = (step / best_n1) * best_n1;
        const int baby = step % best_n1;
        int index = -1;
        if (baby) {
            auto [it, inserted] = baby_index.emplace(baby, babies_.size());
            if (inserted)
                babies_.push_back(baby);
            index = it->second;
        }
        if (giants_.empty() || giants_.back().step != giant)
            giants_.push_back({giant, {}});
        giants_.back().diagonals.push_back({index, std::move(taps)});
    }
}

std::set<int> Conv::rotations() const {
    std::set<int> steps(babies_.begin(), babies_.end());
    for (const auto &giant : giants_)
        if (giant.step)
            steps.insert(giant.step);
    return steps;
}

PackedTensor Conv::evaluate(const PackedTensor &input, const Kernel &kernel,
                            PoseidonRuntime &runtime, const LinearWorkers &pool) const {
    check_tensor(input, input_, kApplicationLevel);
    const int taps = kernel.width * kernel.width;
    const double pool_gain = stem_pool_ ? 1. / 9. : 1.;
    if (kernel.width != width_ || kernel.input_channels != input_.channels ||
        kernel.output_channels != output_.channels ||
        kernel.weight.size() != std::size_t(input_.channels) * output_.channels * taps ||
        kernel.bias.size() != std::size_t(output_.channels))
        throw std::invalid_argument("kernel and convolution plan disagree");

    const auto &keys = runtime.galois_keys;
    std::vector<std::vector<Ciphertext>> rotated(input.packs.size());
    const auto budget = pool.size();
    const auto rotate_workers = std::min(budget, input.packs.size());
    resnet18_parallel_for_with_thread_count(
        rotate_workers, rotate_workers, [&](std::size_t worker) {
            auto &eval = *pool.at(worker).evaluator;
            CpuPreparedRotationSource source;
            CpuHoistWorkspace workspace;
            for (std::size_t i = worker; i < input.packs.size(); i += rotate_workers)
                if (!babies_.empty()) {
                    eval.prepare_hoisted_rotations(input.packs[i], source);
                    eval.rotate_many_prepared(source, babies_, keys, workspace, rotated[i]);
                }
        });

    const auto ids = runtime.context.crt_context()->parms_id_map();
    const auto id = ids.at(kApplicationLevel);
    const double scale =
        double(runtime.context.parameters_literal()->q()[kApplicationLevel].value());
    const int row_step = output_.tile * output_.tile * output_.side;
    const int out_packs = output_.packs();
    const int partitions =
        std::min<std::size_t>(giants_.size(), std::max<std::size_t>(1, budget / out_packs));
    std::vector<Ciphertext> partials(out_packs * partitions);
    const auto workers = std::min(budget, partials.size());
    resnet18_parallel_for_with_thread_count(workers, workers, [&](std::size_t worker) {
        auto &w = pool.at(worker);
        auto &eval = *w.evaluator;
        std::vector<double> data(output_.slots);
        Plaintext diagonal;
        for (std::size_t task = worker; task < partials.size(); task += workers) {
            const int op = task / partitions;
            for (std::size_t g = task % partitions; g < giants_.size(); g += partitions) {
                const auto &giant = giants_[g];
                Ciphertext sum;
                for (int ip = 0; ip < input_.packs(); ++ip)
                    for (const auto &term : giant.diagonals) {
                        std::fill(data.begin(), data.end(), 0.);
                        bool nonzero = false;
                        for (const auto &tap : term.taps) {
                            if (tap.in >= input_.channel_count(ip) ||
                                tap.out >= output_.channel_count(op))
                                continue;
                            const int in = ip * input_.capacity() + tap.in;
                            const int out = op * output_.capacity() + tap.out;
                            const double value =
                                pool_gain *
                                kernel.weight[(std::size_t(out) * input_.channels + in) * taps +
                                              tap.index];
                            if (value == 0.)
                                continue;
                            nonzero = true;
                            // BSGS rotates the output of this group by giant.step.
                            // Encode a diagonal rotated back by the same amount.
                            int start = tap.target + giant.step;
                            for (int row = tap.first_row; row < tap.end_row;
                                 ++row, start += row_step)
                                for (int col = tap.first_col, p = start; col < tap.end_col;
                                     ++col, p += output_.tile)
                                    data[norm(p, output_.slots)] += value;
                        }
                        if (nonzero) {
                            w.encoder.encode(data, id, scale, diagonal);
                            const auto &cipher = term.baby_index < 0 ? input.packs[ip]
                                                                     : rotated[ip][term.baby_index];
                            eval.multiply_plain_accumulate(cipher, diagonal, sum);
                        }
                    }
                if (sum.is_valid()) {
                    if (giant.step)
                        eval.rotate(sum, sum, giant.step, keys);
                    add_term(partials[task], std::move(sum), eval);
                }
            }
        }
    });

    PackedTensor result{output_, std::vector<Ciphertext>(out_packs)};
    const auto final_workers = std::min(budget, std::size_t(out_packs));
    resnet18_parallel_for_with_thread_count(final_workers, final_workers, [&](std::size_t worker) {
        auto &w = pool.at(worker);
        auto &eval = *w.evaluator;
        for (int op = worker; op < out_packs; op += final_workers) {
            Ciphertext &out = result.packs[op];
            for (int p = 0; p < partitions; ++p) {
                auto &term = partials[op * partitions + p];
                if (term.is_valid())
                    add_term(out, std::move(term), eval);
            }
            if (out.is_valid())
                eval.rescale(out, out);
            else {
                const Encryptor encrypt(w.context, runtime.public_key);
                encrypt.encrypt_zero(ids.at(kS2CInputLevel), out);
                out.scale() = kScale;
            }
            require_state(out, kS2CInputLevel, "one-rescale convolution");
            eval.add_plain(out, packed_bias(output_, op, kernel, w.encoder, out.parms_id()), out);
        }
    });
    return result;
}

StemInput encrypt_stem_input(const std::vector<double> &image, PoseidonRuntime &runtime,
                             const LinearWorkers &pool, int pages) {
    const int side = kImageNetInputHeight;
    const int output_side = side / 2;
    if (image.size() != std::size_t(3 * side * side))
        throw std::invalid_argument("invalid ImageNet stem input");
    const Layout layout(output_side, 64, 1, runtime.slot_count, pages);
    const auto ids = runtime.context.crt_context()->parms_id_map();
    constexpr unsigned taps = 3 * 49;
    std::vector<Ciphertext> patches(taps * pages);
    const auto budget = pool.size();
    const auto workers = std::min(budget, patches.size());
    resnet18_parallel_for_with_thread_count(workers, workers, [&](std::size_t worker) {
        auto &encoder = pool.at(worker).encoder;
        const Encryptor encrypt(runtime.context, runtime.public_key);
        std::vector<double> slots(layout.slots);
        for (std::size_t i = worker; i < patches.size(); i += workers) {
            const unsigned index = i % taps, page = i / taps;
            const int channel = index / 49, dy = (index % 49) / 7 - 3, dx = index % 7 - 3;
            std::fill(slots.begin(), slots.end(), 0.);
            for (int y = 0; y < output_side; ++y)
                for (int x = 0; x < output_side; ++x) {
                    const int iy = 2 * y + dy, ix = 2 * x + dx;
                    if (iy >= 0 && iy < side && ix >= 0 && ix < side)
                        slots[layout.slot(page, y, x)] = image[(channel * side + iy) * side + ix];
                }
            Plaintext plain;
            encoder.encode(slots, ids.at(kApplicationLevel), kScale, plain);
            encrypt.encrypt(plain, patches[i]);
        }
    });

    return {layout, std::move(patches)};
}

PackedTensor stem_convolution(const StemInput &input, const Kernel &kernel,
                              PoseidonRuntime &runtime, const LinearWorkers &pool) {
    constexpr std::size_t taps = 3 * 49;
    const auto &layout = input.layout;
    const auto &patches = input.patches;
    const int pages = layout.pages;
    if (patches.size() != taps * pages || kernel.input_channels != 3 ||
        kernel.output_channels != 64 || kernel.width != 7 || kernel.weight.size() != 64 * taps ||
        kernel.bias.size() != 64)
        throw std::invalid_argument("invalid ImageNet stem convolution");
    for (const auto &patch : patches)
        require_state(patch, kApplicationLevel, "stem convolution input");

    const double scale =
        double(runtime.context.parameters_literal()->q()[kApplicationLevel].value());
    PackedTensor output{layout, std::vector<Ciphertext>(layout.packs())};
    const auto workers = std::min(pool.size(), output.packs.size());
    resnet18_parallel_for_with_thread_count(workers, workers, [&](std::size_t worker) {
        auto &w = pool.at(worker);
        auto &eval = *w.evaluator;
        for (std::size_t p = worker; p < output.packs.size(); p += workers) {
            auto &out = output.packs[p];
            for (int page = 0; page < layout.channel_count(p); ++page) {
                const unsigned channel = p * pages + page;
                for (unsigned i = 0; i < taps; ++i)
                    eval.multiply_const_accumulate(patches[page * taps + i],
                                                   kernel.weight[channel * taps + i], scale, out);
            }
            eval.rescale(out, out);
            require_state(out, kS2CInputLevel, "stem convolution");
            eval.add_plain(out, packed_bias(layout, p, kernel, w.encoder, out.parms_id()), out);
        }
    });
    return output;
}

PackedTensor add_shortcut(PackedTensor main, const PackedTensor &shortcut,
                          PoseidonRuntime &runtime) {
    check_tensor(main, main.layout, kS2CInputLevel);
    if (shortcut.layout != main.layout || shortcut.packs.size() != main.packs.size())
        throw std::invalid_argument("shortcut shape mismatch");
    for (std::size_t p = 0; p < main.packs.size(); ++p) {
        const auto &skip = shortcut.packs[p];
        if (skip.level() == kApplicationLevel) {
            require_state(skip, kApplicationLevel, "identity shortcut");
            Ciphertext aligned;
            runtime.evaluator->drop_modulus(skip, aligned, kS2CInputLevel);
            runtime.evaluator->add(main.packs[p], aligned, main.packs[p]);
        } else {
            require_state(skip, kS2CInputLevel, "projection shortcut");
            runtime.evaluator->add(main.packs[p], skip, main.packs[p]);
        }
    }
    return main;
}

Head::Head(Layout layout, const ModelWeights &weights, PoseidonRuntime &runtime, unsigned workers)
    : layout_(layout), compress_(layout.packs()), dft_(runtime.context, workers) {
    if (layout.channels > layout.slots)
        throw std::invalid_argument("too many channels for the packed classifier");
    const auto &params = *runtime.context.parameters_literal();
    const double scale = double(params.q()[kApplicationLevel].value());
    for (int p = 0; p < layout.packs(); ++p) {
        std::map<int, std::vector<double>> diagonals;
        for (int local = 0; local < layout.channel_count(p); ++local) {
            const int source = layout.slot(local, 0, 0);
            const int target = p * layout.capacity() + local;
            auto &d = diagonals[norm(source - target, layout.slots)];
            if (d.empty())
                d.resize(layout.slots);
            d[target] = kResNet18Boundary / (layout.side * layout.side);
        }
        compress_[p].set_step(1);
        compress_[p].data().resize(1);
        gen_linear_transform_bsgs(compress_[p].data()[0], compress_[p].rot_index(), runtime.encoder,
                                  diagonals, kApplicationLevel, scale, 1, params.log_slots(), 64);
    }
    const int classes = weights.linear_bias.size();
    if (classes <= 0 || classes > layout.slots ||
        weights.linear_weight.size() != std::size_t(classes) * layout.channels)
        throw std::invalid_argument("invalid packed classifier parameters");
    std::map<int, std::vector<double>> diagonals;
    for (int row = 0; row < classes; ++row)
        for (int col = 0; col < layout.channels; ++col) {
            auto &diag = diagonals[norm(col - row, layout.slots)];
            if (diag.empty())
                diag.resize(layout.slots);
            diag[row] = weights.linear_weight[row * layout.channels + col];
        }
    classifier_.set_step(1);
    classifier_.data().resize(1);
    gen_linear_transform_bsgs(classifier_.data()[0], classifier_.rot_index(), runtime.encoder,
                              diagonals, 2, double(params.q()[2].value()), 1, params.log_slots(),
                              64);
    auto bias = weights.linear_bias;
    bias.resize(layout.slots);
    runtime.encoder.encode(bias, runtime.context.crt_context()->parms_id_map().at(1), kScale,
                           bias_);
}

std::set<int> Head::rotations() const {
    std::set<int> steps(classifier_.rot_index().begin(), classifier_.rot_index().end());
    for (const auto &group : compress_)
        steps.insert(group.rot_index().begin(), group.rot_index().end());
    for (int i = 1; i < layout_.side; ++i) {
        steps.insert(i * layout_.tile);
        steps.insert(i * layout_.tile * layout_.tile * layout_.side);
    }
    return steps;
}

Ciphertext Head::evaluate(const PackedTensor &input, PoseidonRuntime &runtime) {
    check_tensor(input, layout_, kApplicationLevel);
    auto &eval = *runtime.evaluator;
    Ciphertext features;
    const int row_step = layout_.tile * layout_.tile * layout_.side;
    for (int p = 0; p < layout_.packs(); ++p) {
        Ciphertext columns = input.packs[p];
        for (int x = 1; x < layout_.side; ++x) {
            Ciphertext rotated;
            eval.rotate(input.packs[p], rotated, x * layout_.tile, runtime.galois_keys);
            eval.add(columns, rotated, columns);
        }
        Ciphertext rows = columns;
        for (int y = 1; y < layout_.side; ++y) {
            Ciphertext rotated;
            eval.rotate(columns, rotated, y * row_step, runtime.galois_keys);
            eval.add(rows, rotated, rows);
        }
        // Only channel anchors are used. Their rotations read exactly the
        // valid cells, so compaction also serves as the pooling output mask.
        Ciphertext part;
        dft_.evaluate(rows, compress_[p], part, runtime.galois_keys);
        add_term(features, std::move(part), eval);
    }
    require_state(features, 2, "global average and compaction");
    Ciphertext logits;
    dft_.evaluate(features, classifier_, logits, runtime.galois_keys);
    eval.add_plain(logits, bias_, logits);
    require_state(logits, 1, "classification logits");
    return logits;
}
} // namespace trident::resnet18_l3
