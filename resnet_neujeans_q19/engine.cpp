#include "engine.h"

#include "../resnet20/parallel_utils.h"
#include "poseidon/advance/homomorphic_dft.h"
#include "poseidon/factory/poseidon_factory.h"

#include <algorithm>
#include <bit>
#include <cmath>
#include <numbers>
#include <stdexcept>

namespace trident::neujeans_q19 {
using namespace poseidon;

unsigned bit_reverse(unsigned value, unsigned bits) {
  unsigned out = 0;
  for (unsigned i = 0; i < bits; ++i, value >>= 1)
    out = (out << 1) | (value & 1);
  return out;
}

Layout::Layout(unsigned n, unsigned h0, Border border) : log_n(n), h(h0) {
  if (n < 8 || n > 16 || h < 2 || h > 112)
    throw std::invalid_argument("unsupported CinS geometry");
  if (border != Border::padded && !std::has_single_bit(h))
    throw std::invalid_argument("compact CinS requires a power-of-two side");
  width = std::bit_ceil(h + (border != Border::compact));
  log_width = std::countr_zero(width);
  height = border == Border::pad_columns ? h : width;
  log_height = std::countr_zero(height);
  slice = height * width;
  slots = 1u << (n - 1);
  capacity = slots / slice;
  if (!capacity)
    throw std::invalid_argument("one spatial slice exceeds the ring capacity");
}
unsigned Layout::slot(unsigned ch, unsigned y, unsigned x) const {
  return ch * slice + bit_reverse(x, log_width) * height +
         bit_reverse(y, log_height);
}
unsigned Layout::count(unsigned channels, unsigned pack) const {
  return std::min(capacity, channels - pack * capacity);
}

void require_level(const Ct &ct, unsigned level, double scale,
                   const char *operation) {
  if (!ct.is_valid() || ct.size() != 2 || !ct.is_ntt_form() ||
      ct.level() != level || !std::isfinite(ct.scale()) ||
      std::abs(ct.scale() / scale - 1) > 1e-8)
    throw std::runtime_error(std::string(operation) +
                             ": unexpected CKKS level or scale");
}

void add(Ct &sum, Ct term, EvaluatorCkksBase &eval) {
  if (sum.is_valid())
    eval.add(sum, term, sum);
  else
    sum = std::move(term);
}

void group(LinearMatrixGroup &result, CKKSEncoder &encoder, Diagonals raw,
           unsigned level, unsigned bsgs, unsigned ratio) {
  const auto &p = *encoder.context().parameters_literal();
  result.set_step(1);
  result.data().resize(1);
  gen_linear_transform_bsgs(result.data()[0], result.rot_index(), encoder, raw,
                            level, double(p.q()[level].value()), ratio,
                            p.log_slots(), bsgs);
}

Worker::Worker(const PoseidonContext &ctx, unsigned inner)
    : context(ctx), encoder(context),
      evaluator(
          PoseidonFactory::get_instance()->create_ckks_evaluator(context)),
      dft(ctx, inner) {}

namespace {
void entry(Diagonals &m, unsigned n, unsigned row, unsigned col,
           Complex value) {
  if (value == Complex{})
    return;
  auto &d = m[(col + n - row) & (n - 1)];
  if (d.empty())
    d.resize(n);
  d[row] += value;
}

bool windowed(Sampling mode) {
  return mode == Sampling::window || mode == Sampling::window_stride2;
}

// The first branch is the centre, also used by either kind of shortcut.
constexpr int offsets[] = {0, -1, 1};

bool strided(Sampling mode) {
  return mode == Sampling::stride2 || mode == Sampling::stride2_pad_columns;
}

unsigned column_branches(Sampling mode) {
  return windowed(mode) || mode == Sampling::spectral_rows ? 3 : 2;
}

Layout output_layout(Layout input, Sampling sampling) {
  if (sampling == Sampling::stride2_pad_columns) {
    if (input.h % 2)
      throw std::invalid_argument("downsampling requires an even side");
    return Layout(input.log_n, input.h / 2, Layout::Border::pad_columns);
  }
  if (sampling == Sampling::spectral_rows) {
    if (input.width != input.h)
      throw std::invalid_argument("row spectra require compact input");
    return input;
  }
  if (windowed(sampling) != (input.width == input.h))
    throw std::invalid_argument(
        "CinS sampling does not match its border layout");
  if (windowed(sampling)) {
    if (sampling == Sampling::window)
      return input;
    return Layout(input.log_n, input.h / 2, Layout::Border::compact);
  }
  if (sampling == Sampling::direct)
    return input;
  if (input.h % 2)
    throw std::invalid_argument(
        "downsampling requires even spatial dimensions");
  return Layout(input.log_n, input.h / 2);
}

unsigned lanes(Sampling sampling, unsigned width) {
  if (windowed(sampling) && width == 3)
    return 9;
  if (sampling == Sampling::spectral_rows && width == 3)
    return 3;
  return strided(sampling) && width > 1 ? 4u : 1u;
}

template <class F>
void samples(Sampling mode, unsigned y, unsigned parity, unsigned h, F f) {
  int first = y;
  unsigned size = 1;
  double factor = 1.;
  if (windowed(mode) || mode == Sampling::spectral_rows)
    first =
        int(y) * (mode == Sampling::window_stride2 ? 2 : 1) + offsets[parity];
  else if (strided(mode))
    first = 2 * y + parity;
  else if (mode == Sampling::average_pool) {
    first = 2 * int(y) - 1;
    size = 3;
    factor = 1. / 3.;
  }
  for (unsigned i = 0; i < size; ++i) {
    const int source = first + int(i);
    if (source >= 0 && source < int(h))
      f(unsigned(source), factor);
  }
}

// F1 acts on low (row) bits. Keep the source column strides until F2 so
// the sampling and compacting need only two levels in total.
Diagonals vertical(const Layout &a, const Layout &b, unsigned count,
                   Sampling mode, unsigned parity, const Diagonals &factor) {
  Diagonals raw;
  for (const auto &[rotation, d] : factor)
    for (unsigned y = 0; y < b.height; ++y) {
      const auto entry_value = d[y];
      if (entry_value == Complex{})
        continue;
      const auto coeff = (y + rotation) & (b.height - 1);
      const unsigned logical_y = bit_reverse(coeff, b.log_height);
      if (logical_y >= b.h)
        continue;
      samples(mode, logical_y, parity, a.h, [&](unsigned source, double gain) {
        for (unsigned c = 0; c < count; ++c)
          for (unsigned x = 0; x < a.h; ++x) {
            const unsigned intermediate =
                c * a.slice + bit_reverse(x, a.log_width) * a.height + y;
            entry(raw, a.slots, intermediate, a.slot(c, source, x),
                  entry_value * gain);
          }
      });
    }
  return raw;
}

Diagonals horizontal(const Layout &a, const Layout &b, unsigned count,
                     Sampling mode, unsigned parity, const Diagonals &factor) {
  Diagonals raw;
  for (const auto &[rotation, d] : factor)
    for (unsigned row = 0; row < count * b.slice; ++row) {
      if (d[row] == Complex{})
        continue;
      const unsigned src = (row + rotation) & (b.slots - 1);
      if (src / b.slice != row / b.slice || src % b.height != row % b.height)
        throw std::logic_error("horizontal DFT factor is not slice-local");
      const unsigned logical_x =
          bit_reverse((src % b.slice) / b.height, b.log_width);
      if (logical_x >= b.h)
        continue;
      samples(mode, logical_x, parity, a.h, [&](unsigned x, double gain) {
        const unsigned intermediate = (row / b.slice) * a.slice +
                                      bit_reverse(x, a.log_width) * a.height +
                                      row % b.height;
        entry(raw, b.slots, row, intermediate, d[row] * gain);
      });
    }
  return raw;
}

using Roots = std::vector<std::vector<Complex>>;
Roots butterfly_roots(unsigned size) {
  Roots table;
  for (unsigned m = 2; m <= size; m *= 2) {
    auto &roots = table.emplace_back(m / 2);
    unsigned power = 1;
    for (auto &root : roots) {
      root = std::polar(1., 2 * std::numbers::pi * power / (4 * m));
      power = (power * 5) & (4 * m - 1);
    }
  }
  return table;
}

void forward(std::vector<Complex> &v, const Roots &roots, unsigned skip) {
  const unsigned stages = std::countr_zero(v.size());
  for (unsigned stage = skip; stage < stages; ++stage) {
    const unsigned half = 1u << stage;
    for (unsigned base = 0; base < v.size(); base += 2 * half)
      for (unsigned i = 0; i < half; ++i) {
        const Complex a = v[base + i];
        const Complex b = v[base + i + half] * roots[stage][i];
        v[base + i] = a + b;
        v[base + i + half] = a - b;
      }
  }
}

struct SpectralTap {
  unsigned index;
  std::vector<Complex> values;
};

std::vector<SpectralTap> taps(Layout layout, const Roots &roots, unsigned width,
                              Sampling mode, unsigned lane) {
  // On compact slices the prefix already gathered (y+dy,x+dx), with
  // out-of-bounds entries omitted. Only the channel weights remain.
  if (windowed(mode)) {
    const unsigned index =
        width == 1 ? 0 : 3 * (1 + offsets[lane / 3]) + 1 + offsets[lane % 3];
    return {{index, std::vector<Complex>(layout.slice, 1.)}};
  }
  std::vector<SpectralTap> result;
  for (unsigned j = 0; j < width * width; ++j) {
    int dy = int(j / width) - int(width / 2),
        dx = int(j % width) - int(width / 2);
    // In a slice of length M the transform realizes Y^M = i. For
    // real inputs, a row that crosses either end contributes only +/-i
    // times its value. CtS projects to the real half before activation.
    // Columns must still be gathered without wrap, or padded explicitly.
    if (mode == Sampling::spectral_rows) {
      if (dx != offsets[lane])
        continue;
      dx = 0;
    } else if (strided(mode)) {
      const int py = lane / 2, px = lane % 2;
      if (((dy + 2) & 1) != py || ((dx + 2) & 1) != px)
        continue;
      dy = (dy - py) / 2;
      dx = (dx - px) / 2;
    }
    const int shift = -(dy * int(layout.width) + dx);
    auto &tap =
        result.emplace_back(SpectralTap{j, std::vector<Complex>(layout.slice)});
    const unsigned pos =
        bit_reverse((shift + int(layout.slice)) % int(layout.slice),
                    layout.log_height + layout.log_width);
    tap.values[pos] = shift < 0 ? Complex(0., -1.) : Complex(1., 0.);
    forward(tap.values, roots, 0);
  }
  return result;
}

unsigned baby_channels(unsigned capacity) {
  unsigned baby = 1;
  while (baby * baby < capacity)
    baby *= 2;
  return baby;
}

// Construct F_channel K by evaluating the short spatial kernels in frequency
// space, then applying just the channel butterflies to each input column.
Diagonals fused(Layout a, Layout b, unsigned ip, unsigned op,
                const Kernel &kernel, const std::vector<SpectralTap> &taps,
                const Roots &roots, double gain) {
  Diagonals raw;
  const unsigned ni = a.count(kernel.in, ip), no = b.count(kernel.out, op);
  std::vector<Complex> column(b.slots);
  for (unsigned i = 0; i < ni; ++i) {
    std::fill(column.begin(), column.end(), Complex{});
    bool nonzero = false;
    for (unsigned j = 0; j < no; ++j) {
      const unsigned ci = ip * a.capacity + i, co = op * b.capacity + j;
      const auto offset =
          (std::size_t(co) * kernel.in + ci) * kernel.width * kernel.width;
      for (const auto &tap : taps) {
        const double weight = kernel.weights[offset + tap.index];
        if (weight == 0.)
          continue;
        nonzero = true;
        auto dst = column.begin() + j * b.slice;
        for (unsigned k = 0; k < b.slice; ++k)
          dst[k] += weight * tap.values[k];
      }
    }
    if (!nonzero)
      continue;
    forward(column, roots, b.log_height + b.log_width);
    for (unsigned row = 0; row < b.slots; ++row)
      entry(raw, b.slots, row, i * b.slice + row % b.slice, column[row] * gain);
  }
  return raw;
}

Plaintext q0_bias(const Layout &layout, unsigned count, unsigned pack,
                  const Kernel &kernel, double gain, const Roots &roots,
                  CKKSEncoder &encoder) {
  std::vector<Complex> slots(layout.slots);
  for (unsigned c = 0; c < count; ++c)
    for (unsigned y = 0; y < layout.h; ++y)
      for (unsigned x = 0; x < layout.h; ++x)
        slots[layout.slot(c, y, x)] =
            kernel.bias[pack * layout.capacity + c] * gain;
  forward(slots, roots, 0);
  const auto &context = encoder.context();
  const auto &params = *context.parameters_literal();
  const auto ids = context.crt_context()->parms_id_map();
  Plaintext encoded, low;
  encoder.encode(slots, ids.at(1), params.scale(), encoded);
  low.resize(context, ids.at(0), params.degree());
  std::copy_n(encoded.data(), params.degree(), low.data());
  low.scale() = params.scale();
  return low;
}
} // namespace

Engine::Engine(const PoseidonContext &context, unsigned threads)
    : context_(context), scale_(context.parameters_literal()->scale()) {
  const auto q_count = context.parameters_literal()->q().size();
  if (!threads || threads > 48 || (q_count != 19 && q_count != 20))
    throw std::invalid_argument(
        "CinS engine requires Q19 or Q20 and 1..48 workers");
  for (unsigned i = 0; i < threads; ++i)
    workers_.push_back(std::make_unique<Worker>(context));
}

void Engine::prepare(Layout a, unsigned channels, Sampling mode,
                     unsigned kernel_width) {
  const Layout b = output_layout(a, mode);
  if ((mode == Sampling::spectral_rows || a.height != a.width) &&
      !single_axis_dft_ && workers() > 1)
    single_axis_dft_ = std::make_unique<ParallelDft>(context_, workers());
  tail_slices_.insert(b.slice);
  const unsigned axis = column_branches(mode);
  std::set<unsigned> counts;
  for (unsigned p = 0; p < a.packs(channels); ++p)
    counts.insert(a.count(channels, p));
  // The first two factors are the intra-slice butterflies. The remaining
  // channel butterflies are generated with the kernel at evaluation time.
  std::vector<unsigned> splits{b.log_height, b.log_width};
  const unsigned channel_bits = b.log_n - 1 - b.log_height - b.log_width;
  if (channel_bits)
    splits.push_back(channel_bits);
  bool missing = false;
  for (auto count : counts)
    for (unsigned i = 0; i < lanes(mode, kernel_width); ++i)
      missing |= !prefixes_.contains({a.h, a.slice, count, mode, i});
  if (!missing)
    return;
  HomomorphicDFTMatrixLiteral literal(
      decode, b.log_n, b.log_n - 1, splits.size(),
      std::vector<unsigned>(splits.size(), 1), true, 1., false, 1, splits);
  auto raw = literal.gen_matrices();
  for (unsigned count : counts)
    for (unsigned i = 0; i < lanes(mode, kernel_width); ++i) {
      PrefixKey key{a.h, a.slice, count, mode, i};
      if (prefixes_.contains(key))
        continue;
      auto &y = axes_[{a.h, a.slice, count, mode, i / axis, false}];
      auto &x = axes_[{a.h, a.slice, count, mode, i % axis, true}];
      if (!y) {
        auto matrix = std::make_shared<LinearMatrixGroup>();
        group(*matrix, worker(0).encoder,
              vertical(a, b, count, mode, i / axis, raw[0]), 3);
        y = matrix;
      }
      if (!x) {
        auto matrix = std::make_shared<LinearMatrixGroup>();
        group(*matrix, worker(0).encoder,
              horizontal(a, b, count, mode, i % axis, raw[1]), 2);
        x = matrix;
      }
      prefixes_.emplace(key, Prefix{y, x});
    }
}

std::set<int> Engine::rotations() const {
  std::set<int> steps;
  for (const auto &[key, axis] : axes_)
    steps.insert(axis->rot_index().begin(), axis->rot_index().end());
  for (auto slice : tail_slices_) {
    const unsigned capacity =
        (1u << context_.parameters_literal()->log_slots()) / slice;
    const unsigned baby = baby_channels(capacity);
    for (unsigned i = 1; i < baby; ++i)
      steps.insert(i * slice);
    for (unsigned i = baby; i < capacity; i += baby)
      steps.insert(i * slice);
  }
  return steps;
}

PreparedTensor Engine::prefix(const Tensor &input, Sampling mode,
                              unsigned width, const GaloisKeys &keys) {
  const auto &a = input.layout;
  const Layout b = output_layout(a, mode);
  if (!input.channels || input.packs.size() != a.packs(input.channels) ||
      (width != 1 && width != 3))
    throw std::invalid_argument("invalid CinS prefix input");
  for (const auto &c : input.packs)
    require_level(c, 3, scale_, "CinS input");
  const unsigned lp = lanes(mode, width), nip = input.packs.size();
  const unsigned np = nip * lp;
  const unsigned axis = column_branches(mode);
  const unsigned vertical_count = (lp + axis - 1) / axis;
  std::vector<Ct> verticals(nip * vertical_count), partials(np);
  resnet20_parallel_workers(
      std::min(workers(), unsigned(verticals.size())), [&](unsigned w) {
        for (unsigned j = w; j < verticals.size();
             j += std::min(workers(), unsigned(verticals.size()))) {
          const unsigned p = j / vertical_count,
                         lane = axis * (j % vertical_count);
          const auto &prefix = prefixes_.at(
              {a.h, a.slice, a.count(input.channels, p), mode, lane});
          auto &dft = verticals.size() == 1 && single_axis_dft_
                          ? *single_axis_dft_
                          : worker(w).dft;
          dft.evaluate(input.packs[p], *prefix.y, verticals[j], keys);
          require_level(verticals[j], 2, scale_, "vertical transform");
        }
      });
  const unsigned pw = std::min(workers(), np);
  resnet20_parallel_workers(pw, [&](unsigned w) {
    for (unsigned j = w; j < np; j += pw) {
      const unsigned p = j / lp, lane = j % lp;
      const auto &prefix =
          prefixes_.at({a.h, a.slice, a.count(input.channels, p), mode, lane});
      auto &dft =
          np == 1 && single_axis_dft_ ? *single_axis_dft_ : worker(w).dft;
      dft.evaluate(verticals[p * vertical_count + lane / axis], *prefix.x,
                   partials[j], keys);
      require_level(partials[j], 1, scale_, "horizontal transform");
    }
  });
  return {a, b, input.channels, lp, mode, std::move(partials)};
}

Tensor Engine::convolve(const Tensor &input, const Kernel &kernel,
                        Sampling mode, double phase, double bound,
                        const GaloisKeys &keys) {
  return convolve(prefix(input, mode, kernel.width, keys), kernel, phase, bound,
                  keys);
}

PreparedTensor Engine::prefix_presampled(const std::array<Tensor, 4> &input,
                                         const GaloisKeys &keys) {
  const auto layout = input[0].layout;
  const auto channels = input[0].channels;
  PreparedTensor output{layout,
                        layout,
                        channels,
                        4,
                        Sampling::stride2,
                        std::vector<Ct>(4 * layout.packs(channels))};
  for (unsigned lane = 0; lane < input.size(); ++lane) {
    if (input[lane].layout != layout || input[lane].channels != channels)
      throw std::invalid_argument("mismatched presampled CinS input grids");
    auto grid = prefix(input[lane], Sampling::direct, 1, keys);
    for (unsigned p = 0; p < grid.packs.size(); ++p)
      output.packs[4 * p + lane] = std::move(grid.packs[p]);
  }
  return output;
}

Tensor Engine::convolve(const PreparedTensor &input, const Kernel &kernel,
                        double phase, double bound, const GaloisKeys &keys) {
  const auto &a = input.source;
  const auto &b = input.output;
  const auto mode = input.sampling;
  const unsigned lp = lanes(mode, kernel.width);
  const bool stem = kernel.width == 7 && mode == Sampling::stride2 && a == b &&
                    b.width >= b.h + 2;
  if (kernel.in != input.channels || !kernel.out ||
      (kernel.width != 1 && kernel.width != 3 && !stem) ||
      kernel.weights.size() !=
          std::size_t(kernel.in) * kernel.out * kernel.width * kernel.width ||
      kernel.bias.size() != kernel.out || input.lanes < lp ||
      input.packs.size() != a.packs(input.channels) * input.lanes ||
      !std::isfinite(phase) || !std::isfinite(bound) || phase <= 0 ||
      phase >= .5 || bound <= 0)
    throw std::invalid_argument("invalid CinS convolution/kernel");
  const unsigned nip = a.packs(input.channels), nop = b.packs(kernel.out),
                 np = nip * lp;
  const unsigned pw = std::min(workers(), np);
  auto partial = [&](unsigned ip) -> const Ct & {
    return input.packs[(ip / lp) * input.lanes + ip % lp];
  };

  const auto roots = butterfly_roots(b.slots);
  std::vector<std::vector<SpectralTap>> spectrum;
  for (unsigned lane = 0; lane < lp; ++lane)
    spectrum.push_back(taps(b, roots, kernel.width, mode, lane));
  const unsigned baby = baby_channels(b.capacity);
  const double gain = double(context_.parameters_literal()->q()[0].value()) /
                      scale_ * (phase / bound);
  std::vector<LinearMatrixGroup> tails(nop * np);
  const unsigned tw = std::min(workers(), unsigned(tails.size()));
  resnet20_parallel_workers(tw, [&](unsigned w) {
    for (unsigned j = w; j < tails.size(); j += tw) {
      const unsigned op = j / np, ip = j % np;
      auto matrix =
          fused(a, b, ip / lp, op, kernel, spectrum[ip % lp], roots, gain);
      if (!matrix.empty())
        group(tails[j], worker(w).encoder, std::move(matrix), 1,
              b.slice * baby);
    }
  });

  // Hoist each input once, and reuse its baby rotations for every output.
  std::vector<int> baby_steps;
  for (unsigned i = 1; i < baby; ++i)
    baby_steps.push_back(i * b.slice);
  std::vector<std::vector<Ct>> rotated(np);
  resnet20_parallel_workers(pw, [&](unsigned w) {
    auto &state = worker(w);
    CpuPreparedRotationSource source;
    for (unsigned ip = w; ip < np; ip += pw) {
      if (baby_steps.empty())
        continue;
      state.evaluator->prepare_hoisted_rotations(partial(ip), source);
      state.evaluator->rotate_many_prepared(source, baby_steps, keys,
                                            state.hoist, rotated[ip]);
    }
  });
  const unsigned ng = b.capacity / baby;
  std::vector<Ct> giant_outputs(nop * ng);
  const unsigned gw = std::min(workers(), unsigned(giant_outputs.size()));
  resnet20_parallel_workers(gw, [&](unsigned w) {
    auto &eval = *worker(w).evaluator;
    for (unsigned j = w; j < giant_outputs.size(); j += gw) {
      const unsigned op = j / ng, giant = (j % ng) * baby * b.slice;
      Ct sum;
      for (unsigned ip = 0; ip < np; ++ip) {
        const auto &g = tails[op * np + ip];
        if (g.data().empty())
          continue;
        const auto &diagonals = g.data()[0].plain_vec;
        auto d = diagonals.lower_bound(giant);
        while (d != diagonals.end() &&
               unsigned(d->first) < giant + baby * b.slice) {
          const unsigned bi = (d->first - giant) / b.slice;
          eval.multiply_plain_accumulate(bi ? rotated[ip][bi - 1] : partial(ip),
                                         d->second, sum);
          ++d;
        }
      }
      if (sum.is_valid() && giant)
        eval.rotate(sum, sum, giant, keys);
      giant_outputs[j] = std::move(sum);
    }
  });

  Tensor output{b, kernel.out, std::vector<Ct>(nop)};
  const unsigned ow = std::min(workers(), nop);
  resnet20_parallel_workers(ow, [&](unsigned w) {
    auto &state = worker(w);
    auto &eval = *state.evaluator;
    for (unsigned op = w; op < nop; op += ow) {
      auto &result = output.packs[op];
      for (unsigned j = 0; j < ng; ++j) {
        auto &term = giant_outputs[op * ng + j];
        if (term.is_valid())
          add(result, std::move(term), eval);
      }
      if (result.is_valid())
        eval.rescale(result, result);
      else {
        eval.sub(partial(0), partial(0), result);
        eval.drop_modulus(result, result, 0);
      }
      const auto bias = q0_bias(b, b.count(kernel.out, op), op, kernel, gain,
                                roots, state.encoder);
      eval.add_plain(result, bias, result);
      require_level(result, 0, scale_, "fused channel convolution");
    }
  });
  return output;
}

Head::Head(const PoseidonContext &context, CKKSEncoder &encoder, Layout layout,
           unsigned channels, const std::vector<double> &weight,
           const std::vector<double> &bias, double boundary, unsigned workers)
    : layout_(layout), channels_(channels), compact_(layout.packs(channels)),
      worker_(context, workers) {
  if (channels > layout.slots || bias.empty() || bias.size() > layout.slots ||
      weight.size() != channels * bias.size())
    throw std::invalid_argument("invalid packed classifier");
  for (unsigned p = 0; p < compact_.size(); ++p) {
    Diagonals raw;
    for (unsigned c = 0; c < layout.count(channels, p); ++c)
      entry(raw, layout.slots, p * layout.capacity + c, layout.slot(c, 0, 0),
            boundary / double(layout.h * layout.h));
    group(compact_[p], encoder, std::move(raw), 3, std::min(64u, layout.slots));
  }
  Diagonals raw;
  for (unsigned i = 0; i < bias.size(); ++i)
    for (unsigned c = 0; c < channels; ++c)
      entry(raw, layout.slots, i, c, weight[i * channels + c]);
  group(classifier_, encoder, std::move(raw), 2, std::min(64u, layout.slots));
  auto offsets = bias;
  offsets.resize(layout.slots);
  encoder.encode(offsets, context.crt_context()->parms_id_map().at(1),
                 context.parameters_literal()->scale(), bias_);
}

std::set<int> Head::rotations() const {
  std::set<int> steps(classifier_.rot_index().begin(),
                      classifier_.rot_index().end());
  for (const auto &matrix : compact_)
    steps.insert(matrix.rot_index().begin(), matrix.rot_index().end());
  for (unsigned j = 1; j < layout_.h; ++j) {
    steps.insert(layout_.slot(0, 0, j));
    steps.insert(layout_.slot(0, j, 0));
  }
  return steps;
}

Ct Head::evaluate(const Tensor &input, const GaloisKeys &keys) {
  if (input.layout != layout_ || input.channels != channels_ ||
      input.packs.size() != compact_.size())
    throw std::invalid_argument("classifier layout mismatch");
  auto &eval = *worker_.evaluator;
  const auto scale = worker_.context.parameters_literal()->scale();
  Ct features;
  for (unsigned p = 0; p < input.packs.size(); ++p) {
    require_level(input.packs[p], 3, scale, "head input");
    Ct x_sum = input.packs[p];
    for (unsigned x = 1; x < layout_.h; ++x) {
      Ct rotated;
      eval.rotate(input.packs[p], rotated, layout_.slot(0, 0, x), keys);
      eval.add(x_sum, rotated, x_sum);
    }
    Ct y_sum = x_sum;
    for (unsigned y = 1; y < layout_.h; ++y) {
      Ct rotated;
      eval.rotate(x_sum, rotated, layout_.slot(0, y, 0), keys);
      eval.add(y_sum, rotated, y_sum);
    }
    // Only the channel anchors are kept. They see h*h valid pixels,
    // even if the bootstrap left nonzero values in padding slots.
    Ct compact;
    worker_.dft.evaluate(y_sum, compact_[p], compact, keys);
    add(features, std::move(compact), eval);
  }
  require_level(features, 2, scale, "pooled features");
  Ct logits;
  worker_.dft.evaluate(features, classifier_, logits, keys);
  eval.add_plain(logits, bias_, logits);
  require_level(logits, 1, scale, "logits");
  return logits;
}
} // namespace trident::neujeans_q19
