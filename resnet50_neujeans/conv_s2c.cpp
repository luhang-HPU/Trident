// Adapted from resnet18_neujeans; ResNet50 uses Q21, scale40 and multiple packs.
#include "conv_s2c.h"
#include "../resnet20_dnum4_precision/parallel_utils.h"
#include "poseidon/advance/bootstrapper.h"
#include "poseidon/factory/poseidon_factory.h"
#include <algorithm>
#include <cmath>
#include <fstream>
#include <iostream>
#include <set>
#include <stdexcept>

namespace trident::neujeans50 {
using namespace poseidon;
using Complex = std::complex<double>;
using Diagonals = std::map<int, std::vector<Complex>>;
namespace {
void require(bool condition, const char *message) {
    if (!condition)
        throw std::invalid_argument(message);
}
unsigned reverse(unsigned x, unsigned bits) {
    unsigned result = 0;
    while (bits--) {
        result = 2 * result + (x & 1);
        x >>= 1;
    }
    return result;
}
// Same pow5 butterfly convention as Poseidon's decode, bit_reversed=false.
// On bit-reversed coefficients this evaluates the algebra Y^slice=i.
void forward(std::vector<Complex> &x) {
    const auto n = x.size();
    for (std::size_t m = 2; m <= n; m *= 2) {
        unsigned power5 = 1;
        for (std::size_t j = 0; j < m / 2; ++j) {
            const auto root = std::polar(1.0, 2 * std::acos(-1.0) * power5 / (4 * m));
            for (std::size_t start = 0; start < n; start += m) {
                const auto a = x[start + j], b = root * x[start + j + m / 2];
                x[start + j] = a + b;
                x[start + j + m / 2] = a - b;
            }
            power5 = (power5 * 5) & (4 * m - 1);
        }
    }
}
void check(const Ciphertext &x, unsigned level, double scale) {
    require(x.is_valid() && x.size() == 2 && x.is_ntt_form() && x.level() == level &&
                std::isfinite(x.scale()) && std::abs(x.scale() / scale - 1) < 1e-8,
            "ResNet50 NeuJeans ciphertext level/scale mismatch");
}
// Factor a legacy 7x7 extraction through a channel-local permutation. Unlike
// the ResNet20 bridge, the old row stride need not be a power of two.
std::pair<Diagonals, Diagonals> factor_bridge(const Layout &layout, const Diagonals &bridge,
                                              const Diagonals &partial) {
    require(layout.h == 7 && layout.slice == 64, "factorization requires the 7x7/8x8 layout");
    const unsigned n = 1U << (layout.log_n - 1), ell = layout.slice;
    std::vector<int> source(n, -1), local(n, -1);
    for (const auto &[r, d] : bridge)
        for (unsigned row = 0; row < n; ++row)
            if (d[row] != Complex{}) {
                require(d[row] == Complex(1, 0) && source[row] < 0,
                        "bridge is not a sparse extraction");
                source[row] = (row + r) & (n - 1);
            }
    // x bits 0,1 retain old strides 16,32; all six local bits are unique.
    constexpr unsigned xb[3] = {4, 5, 0}, yb[3] = {2, 1, 3};
    Diagonals coarse, combined;
    for (unsigned c = 0; c < layout.channels_per_cipher; ++c)
        for (unsigned y = 0; y < 7; ++y)
            for (unsigned x = 0; x < 7; ++x) {
                const unsigned canonical = layout.slot(c, y, x);
                if (source[canonical] < 0)
                    continue;
                unsigned offset = 0;
                for (unsigned bit = 0; bit < 3; ++bit) {
                    offset |= ((x >> bit) & 1) << xb[bit];
                    offset |= ((y >> bit) & 1) << yb[bit];
                }
                const unsigned target = c * ell + offset;
                local[canonical] = target;
                auto &d = coarse[(unsigned(source[canonical]) + n - target) & (n - 1)];
                if (d.empty())
                    d.resize(n);
                d[target] = 1;
            }
    for (const auto &[r, d] : partial)
        for (unsigned row = 0; row < n; ++row)
            if (d[row] != Complex{}) {
                const unsigned canonical = (row + r) & (n - 1);
                if (local[canonical] < 0)
                    continue;
                const unsigned input = unsigned(local[canonical]);
                require(input / ell == row / ell, "local bridge crosses channel slices");
                auto &v = combined[(input + n - row) & (n - 1)];
                if (v.empty())
                    v.resize(n);
                v[row] += d[row];
            }
    require(combined.size() <= 2 * ell - 1, "local bridge became dense");
    if (layout.log_n <= 10) {
        std::vector<Complex> v(n);
        for (unsigned j = 0; j < n; ++j)
            v[j] = .01 * std::sin(j * .17);
        auto apply = [&](const Diagonals &a, const std::vector<Complex> &x) {
            std::vector<Complex> y(n);
            for (const auto &[r, d] : a)
                for (unsigned j = 0; j < n; ++j)
                    y[j] += d[j] * x[(j + r) & (n - 1)];
            return y;
        };
        auto reference = apply(partial, apply(bridge, v));
        auto factored = apply(combined, apply(coarse, v));
        double error = 0;
        for (unsigned j = 0; j < n; ++j)
            error = std::max(error, std::abs(reference[j] - factored[j]));
        std::cout << "bridge_matrix_equivalence_error=" << error << std::endl;
        require(error < 1e-10, "factored bridge matrix mismatch");
    }
    std::cout << "neujeans50_bridge: original_diagonals=" << bridge.size()
              << " coarse_diagonals=" << coarse.size()
              << " merged_partial_diagonals=" << combined.size() << std::endl;
    return {std::move(coarse), std::move(combined)};
}
} // namespace

Layout::Layout(unsigned logn, unsigned height) : log_n(logn), h(height) {
    require(logn >= 8 && logn <= 16 && height >= 2 && height <= 56,
            "unsupported NeuJeans ring/image size");
    padded_width = 1;
    while (padded_width < h + 1)
        padded_width *= 2;
    slice = padded_width * padded_width;
    log_slice = 0;
    while ((1U << log_slice) < slice)
        ++log_slice;
    require(log_slice < log_n - 1, "CinS needs at least two channel slices");
    channels_per_cipher = (1U << (log_n - 1)) / slice;
}
std::size_t Layout::slot(unsigned c, unsigned y, unsigned x) const {
    require(c < channels_per_cipher && y < h && x < h, "CinS index out of range");
    // Place valid cells at the top-left power-of-two subrectangle. Wrapped
    // negative convolution offsets land in the zero bottom/right halo. This
    // also makes exact spatial pooling a sum over a subset of index bits.
    return c * slice + reverse(y * padded_width + x, log_slice);
}
std::vector<Complex> Layout::pack(const std::vector<double> &values, unsigned channels) const {
    require(channels && channels <= channels_per_cipher && values.size() == channels * h * h,
            "CinS tensor does not fit one ciphertext");
    std::vector<Complex> out(1U << (log_n - 1));
    for (unsigned c = 0; c < channels; ++c)
        for (unsigned y = 0; y < h; ++y)
            for (unsigned x = 0; x < h; ++x) {
                const auto value = values[(c * h + y) * h + x];
                require(std::isfinite(value), "nonfinite CinS input");
                out[slot(c, y, x)] = value;
            }
    return out;
}
std::vector<double> Layout::unpack(const std::vector<Complex> &slots, unsigned channels) const {
    require(channels && channels <= channels_per_cipher && slots.size() == (1U << (log_n - 1)),
            "invalid CinS output layout");
    std::vector<double> out(channels * h * h);
    for (unsigned c = 0; c < channels; ++c)
        for (unsigned y = 0; y < h; ++y)
            for (unsigned x = 0; x < h; ++x)
                out[(c * h + y) * h + x] = slots[slot(c, y, x)].real();
    return out;
}
std::vector<double> Layout::mask(unsigned channels) const {
    std::vector<double> result(1U << (log_n - 1));
    require(channels && channels <= channels_per_cipher, "invalid CinS mask channels");
    for (unsigned c = 0; c < channels; ++c)
        for (unsigned y = 0; y < h; ++y)
            for (unsigned x = 0; x < h; ++x)
                result[slot(c, y, x)] = 1;
    return result;
}

RawDiagonals legacy_bridge(const Layout &l, unsigned channels, unsigned k, unsigned pages) {
    const unsigned n = 1U << (l.log_n - 1), page = l.h * l.h * k * k;
    require(k && channels <= l.channels_per_cipher && page * pages <= n &&
                channels <= k * k * pages,
            "legacy bridge capacity mismatch");
    RawDiagonals raw;
    for (unsigned c = 0; c < channels; ++c)
        for (unsigned y = 0; y < l.h; ++y)
            for (unsigned x = 0; x < l.h; ++x) {
                const unsigned local = c % (k * k);
                const unsigned source =
                    (c / (k * k)) * page + (y * k + local / k) * (l.h * k) + x * k + local % k;
                const unsigned target = l.slot(c, y, x);
                auto &d = raw[(source + n - target) & (n - 1)];
                if (d.empty())
                    d.resize(n);
                d[target] = 1;
            }
    return raw;
}

namespace {
// Apply only the remaining channel butterflies. This computes F_channel*K
// column by column, rather than multiplying C pairs of C dense diagonals.
void forward_channels(std::vector<Complex> &x, unsigned slice) {
    for (std::size_t m = 2 * slice; m <= x.size(); m *= 2) {
        unsigned power5 = 1;
        for (std::size_t j = 0; j < m / 2; ++j) {
            const auto root = std::polar(1., 2 * std::acos(-1.) * power5 / (4 * m));
            for (std::size_t start = 0; start < x.size(); start += m) {
                auto a = x[start + j], b = root * x[start + j + m / 2];
                x[start + j] = a + b;
                x[start + j + m / 2] = a - b;
            }
            power5 = (power5 * 5) & (4 * m - 1);
        }
    }
}
std::vector<unsigned> pack_counts(unsigned channels, unsigned capacity) {
    std::vector<unsigned> out;
    for (unsigned start = 0; start < channels; start += capacity)
        out.push_back(std::min(capacity, channels - start));
    return out;
}
} // namespace

ConvS2C::ConvS2C(const PoseidonContext &context, CKKSEncoder &encoder, Layout layout, ConvSpec spec,
                 double phase, double bound, unsigned threads, unsigned legacy_k,
                 unsigned legacy_pages, double residual_phase, double residual_bound)
    : context_(context), layout_(layout), spec_(std::move(spec)),
      scale_(context.parameters_literal()->scale()),
      gain_(double(context.parameters_literal()->q().front().value()) / scale_ * phase / bound),
      input_counts_(pack_counts(spec_.input_channels, layout.channels_per_cipher)),
      output_counts_(pack_counts(spec_.output_channels, layout.channels_per_cipher)),
      parallel_(context, threads) {
    const auto &params = *context.parameters_literal();
    require(params.log_n() == layout.log_n && params.log_slots() == layout.log_n - 1 &&
                params.q().size() == 21 && params.log_scale() == 40,
            "ResNet50 NeuJeans requires Q21/scale40");
    require(spec_.input_channels && spec_.output_channels &&
                (spec_.kernel == 1 || spec_.kernel == 3) &&
                spec_.weights.size() == std::size_t(spec_.kernel) * spec_.kernel *
                                            spec_.input_channels * spec_.output_channels &&
                spec_.bias.size() == spec_.output_channels,
            "invalid multi-pack convolution shape");
    require(std::isfinite(phase) && phase > 0 && phase < .5 && std::isfinite(bound) && bound > 0,
            "invalid convolution phase/bound");
    for (auto w : spec_.weights)
        require(std::isfinite(w), "nonfinite weight");
    for (auto b : spec_.bias)
        require(std::isfinite(b), "nonfinite bias");
    const unsigned n = params.slot(), ell = layout.slice, c = layout.channels_per_cipher;
    unsigned baby = 1;
    while (baby * baby < c)
        baby *= 2;
    RawDiagonals channel;
    std::map<unsigned, std::shared_ptr<const LinearMatrixGroup>> prefix_cache;
    for (auto count : input_counts_) {
        if (!prefix_cache.count(count)) {
            const unsigned first = layout.log_slice / 2, second = layout.log_slice - first;
            const std::vector<unsigned> groups =
                legacy_k
                    ? std::vector<unsigned>{layout.log_slice, params.log_slots() - layout.log_slice}
                    : std::vector<unsigned>{first, second, params.log_slots() - layout.log_slice};
            HomomorphicDFTMatrixLiteral literal(
                decode, params.log_n(), params.log_slots(), legacy_k ? 2 : 3,
                std::vector<unsigned>(groups.size(), 1), true, 1., false, 1, groups);
            auto raw = literal.gen_matrices();
            if (legacy_k) {
                raw.insert(raw.begin(), legacy_bridge(layout, count, legacy_k, legacy_pages));
                auto factored = factor_bridge(layout, raw[0], raw[1]);
                raw[0] = std::move(factored.first);
                raw[1] = std::move(factored.second);
            } else {
                const auto valid = layout.mask(count);
                for (auto &[r, d] : raw[0])
                    for (unsigned row = 0; row < n; ++row)
                        d[row] *= valid[(row + r) & (n - 1)];
            }
            if (channel.empty())
                channel = std::move(raw[2]);
            auto prefix = std::make_shared<LinearMatrixGroup>();
            prefix->set_step(1);
            prefix->data().resize(2);
            for (unsigned j = 0; j < 2; ++j)
                gen_linear_transform_bsgs(prefix->data()[j], prefix->rot_index(), encoder, raw[j],
                                          3 - j, double(params.q()[3 - j].value()), 1,
                                          params.log_slots());
            prefix_cache.emplace(count, std::move(prefix));
        }
        prefixes_.push_back(prefix_cache.at(count));
    }
    if (residual_phase) {
        require(std::isfinite(residual_phase) && residual_phase > 0 && residual_phase < .5 &&
                    std::isfinite(residual_bound) && residual_bound > 0,
                "invalid residual phase/bound");
        auto raw = channel;
        const auto gain =
            double(params.q().front().value()) / scale_ * residual_phase / residual_bound;
        for (auto &[r, d] : raw)
            for (auto &v : d)
                v *= gain;
        residual_tail_.set_step(1);
        residual_tail_.data().resize(1);
        gen_linear_transform_bsgs(residual_tail_.data()[0], residual_tail_.rot_index(), encoder,
                                  raw, 1, double(params.q()[1].value()), 1, params.log_slots(),
                                  ell * baby);
    }
    tails_.resize(input_packs() * output_packs());
    for (unsigned op = 0; op < output_packs(); ++op)
        for (unsigned ip = 0; ip < input_packs(); ++ip) {
            RawDiagonals merged, kernels;
            for (unsigned in = 0; in < input_counts_[ip]; ++in) {
                std::vector<Complex> column(n);
                for (unsigned out = 0; out < output_counts_[op]; ++out) {
                    const auto oi = op * c + out, ii = ip * c + in;
                    std::vector<Complex> kernel(ell);
                    if (spec_.kernel == 1)
                        std::fill(kernel.begin(), kernel.end(),
                                  spec_.weights[std::size_t(oi) * spec_.input_channels + ii]);
                    else {
                        for (int dy = -1; dy <= 1; ++dy)
                            for (int dx = -1; dx <= 1; ++dx) {
                                const int offset = -(dy * int(layout.padded_width) + dx);
                                const auto index = unsigned((offset + int(ell)) % int(ell));
                                kernel[reverse(index, layout.log_slice)] +=
                                    (offset < 0 ? Complex(0, -1) : Complex(1, 0)) *
                                    spec_
                                        .weights[9 * (std::size_t(oi) * spec_.input_channels + ii) +
                                                 3 * (dy + 1) + dx + 1];
                            }
                        forward(kernel);
                    }
                    std::copy(kernel.begin(), kernel.end(), column.begin() + out * ell);
                    if (n <= 1024) {
                        auto &d = kernels[((in + c - out) % c) * ell];
                        if (d.empty())
                            d.resize(n);
                        std::copy(kernel.begin(), kernel.end(), d.begin() + out * ell);
                    }
                }
                forward_channels(column, ell);
                for (unsigned row = 0; row < n; ++row)
                    if (column[row] != Complex{}) {
                        const unsigned r = (in * ell + row % ell + n - row) & (n - 1);
                        auto &d = merged[r];
                        if (d.empty())
                            d.resize(n);
                        d[row] = column[row] * gain_;
                    }
            }
            if (n <= 1024) {
                RawDiagonals oracle;
                for (const auto &[r, a] : channel)
                    for (const auto &[t, b] : kernels) {
                        auto &d = oracle[(r + t) & (n - 1)];
                        if (d.empty())
                            d.resize(n);
                        for (unsigned row = 0; row < n; ++row)
                            d[row] += a[row] * b[(row + r) & (n - 1)] * gain_;
                    }
                double error = 0;
                for (const auto &[r, d] : oracle)
                    for (unsigned row = 0; row < n; ++row)
                        error = std::max(
                            error,
                            std::abs(d[row] - (merged.count(r) ? merged.at(r)[row] : Complex{})));
                require(error < 1e-9,
                        "FFT channel fusion differs from independent matrix composition");
            }
            if (!merged.empty()) {
                auto &tail = tails_[op * input_packs() + ip];
                tail.set_step(1);
                tail.data().resize(1);
                gen_linear_transform_bsgs(tail.data()[0], tail.rot_index(), encoder, merged, 1,
                                          double(params.q()[1].value()), 1, params.log_slots(),
                                          ell * baby);
            }
        }
    biases_.resize(output_packs());
    for (unsigned op = 0; op < output_packs(); ++op) {
        std::vector<double> values(output_counts_[op] * layout.h * layout.h);
        for (unsigned ch = 0; ch < output_counts_[op]; ++ch)
            std::fill_n(values.begin() + ch * layout.h * layout.h, layout.h * layout.h,
                        spec_.bias[op * c + ch]);
        Plaintext high;
        encoder.encode(coefficient_reference(values), context.crt_context()->parms_id_map().at(1),
                       scale_, high);
        biases_[op].resize(context, context.crt_context()->parms_id_map().at(0), params.degree());
        std::copy_n(high.data(), params.degree(), biases_[op].data());
        biases_[op].scale() = scale_;
    }
    // Accumulate products for a giant step across every input pack, then rotate once.
    baby_steps_.resize(input_packs());
    auto plan_groups = [&](unsigned output, unsigned begin, unsigned end, bool shortcut) {
        std::map<int, std::vector<TailTerm>> groups;
        for (unsigned ip = begin; ip < end; ++ip) {
            const auto &matrices = shortcut ? residual_tail_ : tails_[output * input_packs() + ip];
            if (matrices.data().empty())
                continue;
            const auto &matrix = matrices.data().front();
            auto [index, giants, babies] = bsgs_index(matrix.plain_vec, n, matrix.n1);
            for (const auto &[giant, offsets] : index)
                for (int offset : offsets) {
                    auto &steps = baby_steps_[ip];
                    auto found = std::find(steps.begin(), steps.end(), offset);
                    const unsigned baby = found - steps.begin();
                    if (found == steps.end())
                        steps.push_back(offset);
                    groups[giant].push_back({ip, baby, &matrix.plain_vec.at(giant + offset)});
                }
        }
        for (auto &[rotation, terms] : groups)
            tail_groups_.push_back({output, rotation, std::move(terms)});
    };
    for (unsigned op = 0; op < output_packs(); ++op)
        plan_groups(op, 0, input_packs(), false);
    if (residual_phase)
        for (unsigned ip = 0; ip < input_packs(); ++ip)
            plan_groups(output_packs() + ip, ip, ip + 1, true);
    auto local_context = context_;
    workspaces_.resize(threads);
    for (unsigned w = 0; w < threads; ++w)
        evaluators_.push_back(
            PoseidonFactory::get_instance()->create_ckks_evaluator(local_context));
    std::cout << "neujeans50_conv_plan: kernel=" << spec_.kernel
              << " channels=" << spec_.input_channels << "->" << spec_.output_channels
              << " input_packs=" << input_packs() << " output_packs=" << output_packs()
              << " prefix_plans=" << prefix_cache.size() << " depth=3\n";
}

std::vector<Complex> ConvS2C::coefficient_reference(const std::vector<double> &output) const {
    require(output.size() % (layout_.h * layout_.h) == 0, "invalid reference size");
    auto value = layout_.pack(output, output.size() / (layout_.h * layout_.h));
    forward(value);
    for (auto &v : value)
        v *= gain_;
    return value;
}

std::vector<Ciphertext> ConvS2C::evaluate(const std::vector<Ciphertext> &input,
                                          const GaloisKeys &keys, std::vector<Ciphertext> *residual,
                                          const FunctionalObserver &observer) const {
    std::lock_guard lock(evaluation_mutex_);
    require(input.size() == input_packs(), "convolution input pack count mismatch");
    if (residual)
        require(!residual_tail_.data().empty(), "residual sharing was not planned");
    std::vector<Ciphertext> partial(input_packs()), output(output_packs());
    if (residual)
        residual->assign(input_packs(), Ciphertext{});
    for (unsigned ip = 0; ip < input_packs(); ++ip) {
        check(input[ip], 3, scale_);
        require(context_.crt_context()->get_context_data(input[ip].parms_id()) != nullptr,
                "foreign convolution context");
        if (observer) {
            partial[ip] = input[ip];
            for (const auto &matrix : prefixes_[ip]->data()) {
                LinearMatrixGroup one;
                one.set_step(1);
                one.data().push_back(matrix);
                parallel_.evaluate(partial[ip], one, partial[ip], keys);
                observer("input" + std::to_string(ip) + "_prefix_L" +
                             std::to_string(partial[ip].level()),
                         partial[ip]);
            }
        } else
            parallel_.evaluate(input[ip], *prefixes_[ip], partial[ip], keys);
        check(partial[ip], 1, scale_);
    }
    const unsigned workers = evaluators_.size();
    const unsigned prepare_workers = std::min(workers, input_packs());
    std::vector<CpuPreparedRotationSource> prepared(input_packs());
    std::vector<std::vector<Ciphertext>> rotated(input_packs());
    resnet20_parallel_workers(prepare_workers, [&](unsigned worker) {
        for (unsigned ip = worker; ip < input_packs(); ip += prepare_workers) {
            rotated[ip].resize(baby_steps_[ip].size());
            if (std::any_of(baby_steps_[ip].begin(), baby_steps_[ip].end(),
                            [](int s) { return s != 0; }))
                evaluators_[worker]->prepare_hoisted_rotations(partial[ip], prepared[ip]);
        }
    });
    resnet20_parallel_workers(workers, [&](unsigned worker) {
        unsigned offset = 0;
        for (unsigned ip = 0; ip < input_packs(); ++ip) {
            std::vector<int> steps;
            std::vector<unsigned> indices;
            for (unsigned baby = 0; baby < baby_steps_[ip].size(); ++baby) {
                const int step = baby_steps_[ip][baby];
                if (step && offset++ % workers == worker) {
                    steps.push_back(step);
                    indices.push_back(baby);
                }
            }
            if (steps.empty())
                continue;
            std::vector<Ciphertext> values;
            evaluators_[worker]->rotate_many_prepared(prepared[ip], steps, keys,
                                                      workspaces_[worker], values);
            for (unsigned j = 0; j < indices.size(); ++j)
                rotated[ip][indices[j]] = std::move(values[j]);
        }
    });
    std::vector<Ciphertext> sums(tail_groups_.size());
    resnet20_parallel_workers(workers, [&](unsigned worker) {
        auto &evaluator = *evaluators_[worker];
        for (unsigned j = worker; j < tail_groups_.size(); j += workers) {
            const auto &group = tail_groups_[j];
            if (!residual && group.output >= output_packs())
                continue;
            Ciphertext sum;
            for (const auto &term : group.terms) {
                const auto &value = baby_steps_[term.input][term.baby]
                                        ? rotated[term.input][term.baby]
                                        : partial[term.input];
                evaluator.multiply_plain_accumulate(value, *term.weight, sum);
            }
            if (group.rotation)
                evaluator.rotate(sum, sums[j], group.rotation, keys);
            else
                sums[j] = std::move(sum);
        }
    });
    auto &evaluator = *evaluators_.front();
    for (unsigned j = 0; j < sums.size(); ++j) {
        if (!sums[j].is_valid())
            continue;
        const unsigned op = tail_groups_[j].output;
        auto &total = op < output_packs() ? output[op] : (*residual)[op - output_packs()];
        if (total.is_valid())
            evaluator.add(total, sums[j], total);
        else
            total = std::move(sums[j]);
    }
    for (unsigned op = 0; op < output_packs(); ++op) {
        auto &ct = output[op];
        if (ct.is_valid())
            evaluator.rescale(ct, ct);
        else {
            evaluator.sub(partial.front(), partial.front(), ct);
            evaluator.drop_modulus(ct, ct, 0);
        }
        evaluator.add_plain(ct, biases_[op], ct);
        check(ct, 0, scale_);
        if (observer)
            observer("output" + std::to_string(op) + "_L0", ct);
    }
    if (residual) {
        for (auto &ct : *residual) {
            evaluator.rescale(ct, ct);
            check(ct, 0, scale_);
        }
    }
    return output;
}

std::vector<int> ConvS2C::rotations() const {
    std::set<int> steps;
    auto add = [&](const LinearMatrixGroup &g) {
        steps.insert(g.rot_index().begin(), g.rot_index().end());
    };
    for (const auto &p : prefixes_)
        add(*p);
    for (const auto &t : tails_)
        add(t);
    add(residual_tail_);
    return {steps.begin(), steps.end()};
}

struct BootstrapTail::Worker {
    CKKSEncoder encoder;
    ParallelDft parallel;
    Worker(const PoseidonContext &context, unsigned threads)
        : encoder(context), parallel(context, threads) {}
};

BootstrapTail::~BootstrapTail() = default;

BootstrapTail::BootstrapTail(const PoseidonContext &context, CKKSEncoder &encoder,
                             FunctionalBootstrapPlan plan, FrozenRelu fit,
                             const std::filesystem::path &file,
                             std::shared_ptr<const SparseEncapsulation> encapsulation,
                             Layout layout, unsigned channels, unsigned packs, unsigned threads)
    : context_(context), plan_(plan), encapsulation_(std::move(encapsulation)) {
    plan_.validate();
    require(bool(encapsulation_) && fit.cosine.size() == 31 && fit.sine.size() == 31,
            "invalid bootstrap tail");
    const auto &params = *context.parameters_literal();
    require(params.log_n() == layout.log_n, "bootstrap tail layout mismatch");
    require(packs && threads, "invalid bootstrap tail parallelism");
    const unsigned outer = std::min(packs, threads);
    for (unsigned w = 0; w < outer; ++w)
        workers_.push_back(std::make_unique<Worker>(context, threads / outer));
    HomomorphicDFTMatrixLiteral literal(encode, params.log_n(), params.log_slots(),
                                        plan.max_level(), {1, 1}, true, 1.0 / plan.carrier_bound,
                                        false, plan.cts_bsgs_log_ratio);
    auto matrices = literal.gen_matrices();
    const auto valid = layout.mask(channels);
    // Zero-padding artifacts must be removed BEFORE the nonlinear polynomial.
    // Binary row selection preserves the integral ModRaise offsets.
    for (auto &[r, d] : matrices.back())
        for (std::size_t row = 0; row < d.size(); ++row)
            d[row] *= valid[row];
    cts_.data().resize(2);
    cts_.set_step(1);
    const double q0 = double(params.q().front().value());
    for (unsigned j = 0; j < 2; ++j) {
        for (auto &[r, d] : matrices[j])
            for (auto &v : d)
                v *= std::sqrt(plan.bootstrap_scale() / q0);
        const unsigned level = plan.max_level() - j;
        gen_linear_transform_bsgs(cts_.data()[j], cts_.rot_index(), encoder, matrices[j], level,
                                  double(params.q()[level].value()), 1, params.log_slots());
    }
    std::ifstream stream(file);
    std::string magic;
    unsigned k, doubles, degree;
    require(bool(stream >> magic >> k >> doubles >> degree) && magic == "COMPLEX_CARRIER_V1" &&
                k == 12 && doubles == 3 && degree == 31,
            "invalid carrier coefficients");
    carrier_.data().resize(32);
    for (auto &v : carrier_.data()) {
        double re, im;
        require(bool(stream >> re >> im), "truncated carrier");
        v = {re, im};
    }
    carrier_.data().resize(plan.carrier_degree + 1);
    carrier_.basis_type() = Chebyshev;
    carrier_.max_degree() = plan.carrier_degree;
    carrier_.lead() = carrier_.is_even() = carrier_.is_odd() = true;
    harmonic_.basis_type() = Monomial;
    harmonic_.max_degree() = 31;
    harmonic_.lead() = harmonic_.is_even() = harmonic_.is_odd() = true;
    harmonic_.data().resize(32);
    harmonic_[0] = fit.constant * plan.bound / 2;
    for (unsigned j = 1; j <= 31; ++j)
        harmonic_[j] = Complex(fit.cosine[j - 1], -fit.sine[j - 1]) * (plan.bound / 2);
}
Ciphertext BootstrapTail::evaluate(const Ciphertext &input, const RelinKeys &relin,
                                   const GaloisKeys &keys, unsigned worker) const {
    auto &worker_state = *workers_.at(worker);
    auto &parallel = worker_state.parallel;
    check(input, 0, plan_.application_scale);
    Ciphertext value = encapsulation_->to_ephemeral(input), raised;
    auto local_context = context_;
    auto evaluator = PoseidonFactory::get_instance()->create_ckks_evaluator(local_context);
    Bootstrapper bootstrap(context_, *evaluator, worker_state.encoder,
                           context_.parameters_literal()->log_slots(), plan_.carrier_bound,
                           plan_.application_scale, plan_.application_scale);
    bootstrap.mod_raise(value, raised);
    raised.scale() = plan_.bootstrap_scale();
    raised = encapsulation_->to_main(raised);
    parallel.evaluate(raised, cts_, value, keys);
    Ciphertext conjugate;
    evaluator->conjugate(value, keys, conjugate);
    evaluator->add(value, conjugate, value);
    check(value, plan_.max_level() - 2, plan_.bootstrap_scale());
    parallel.evaluate_polynomial(carrier_, value, value, plan_.bootstrap_scale(), relin);
    for (unsigned j = 0; j < 3; ++j) {
        evaluator->multiply_relin_dynamic(value, value, value, relin);
        evaluator->rescale_dynamic(value, value, plan_.bootstrap_scale());
    }
    parallel.evaluate_polynomial(harmonic_, value, value, plan_.application_scale, relin);
    evaluator->conjugate(value, keys, conjugate);
    evaluator->add(value, conjugate, value);
    check(value, plan_.output_level(), plan_.application_scale);
    return value;
}
std::vector<int> BootstrapTail::rotations() const {
    std::set<int> result{0};
    result.insert(cts_.rot_index().begin(), cts_.rot_index().end());
    return {result.begin(), result.end()};
}
} // namespace trident::neujeans50
