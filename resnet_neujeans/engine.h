#pragma once

#include "parallel_dft.h"

#include <array>
#include <filesystem>
#include <map>
#include <set>
#include <tuple>

namespace trident::neujeans {
inline std::filesystem::path carrier_file() {
  return std::filesystem::path(__FILE__).parent_path() /
         "functional_params/carrier_k12_d31.txt";
}

using Ct = poseidon::Ciphertext;
using Complex = std::complex<double>;
using Diagonals = std::map<int, std::vector<Complex>>;

struct Layout {
  unsigned log_n, h, log_width, width, log_height, height, slice, slots,
      capacity;
  enum class Border { padded, compact, pad_columns };
  Layout(unsigned log_n, unsigned h, Border border = Border::padded);
  unsigned slot(unsigned ch, unsigned y, unsigned x) const;
  unsigned packs(unsigned channels) const {
    return (channels + capacity - 1) / capacity;
  }
  unsigned count(unsigned channels, unsigned pack) const;
  bool operator==(const Layout &) const = default;
};

struct Tensor {
  Layout layout;
  unsigned channels;
  std::vector<Ct> packs;
};

struct Kernel {
  unsigned in, out, width;
  std::vector<double> weights, bias;
};

// Compact layouts fold zero-padded 3x3 spatial gathers into the DFT axes.
enum class Sampling {
  direct,
  stride2,
  average_pool,
  // Real-valued convolutions only. CtS projects out the imaginary wrap.
  spectral_rows,
  stride2_pad_columns
};

struct PreparedTensor {
  Layout source, output;
  unsigned channels, lanes;
  Sampling sampling;
  std::vector<Ct> packs;
};

unsigned bit_reverse(unsigned value, unsigned bits);
void require_level(const Ct &, unsigned, double, const char *);
void add(Ct &sum, Ct term, poseidon::EvaluatorCkksBase &);
void group(poseidon::LinearMatrixGroup &, poseidon::CKKSEncoder &, Diagonals,
           unsigned level, unsigned bsgs = 0, unsigned ratio = 1);

struct Worker {
  poseidon::PoseidonContext context;
  poseidon::CKKSEncoder encoder;
  std::unique_ptr<poseidon::EvaluatorCkksBase> evaluator;
  poseidon::CpuHoistWorkspace hoist;
  ParallelDft dft;
  explicit Worker(const poseidon::PoseidonContext &, unsigned inner = 1);
};

class Engine {
public:
  Engine(const poseidon::PoseidonContext &, unsigned workers);
  unsigned workers() const { return workers_.size(); }
  Worker &worker(unsigned index) const { return *workers_.at(index); }

  // Prepare the geometry once for the whole network. The four stride-two
  // branches share the two vertical factors.
  void prepare(Layout input, unsigned channels, Sampling,
               unsigned kernel_width);
  std::set<int> rotations() const;
  PreparedTensor prefix(const Tensor &, Sampling, unsigned kernel_width,
                        const poseidon::GaloisKeys &);
  // The RGB stem is encrypted in four parity grids to fit a spatial slice.
  PreparedTensor prefix_presampled(const std::array<Tensor, 4> &,
                                   const poseidon::GaloisKeys &);
  Tensor convolve(const PreparedTensor &, const Kernel &, double phase,
                  double bound, const poseidon::GaloisKeys &);
  Tensor convolve(const Tensor &, const Kernel &, Sampling, double phase,
                  double bound, const poseidon::GaloisKeys &);

private:
  struct Prefix {
    std::shared_ptr<const poseidon::LinearMatrixGroup> y, x;
  };
  using PrefixKey =
      std::tuple<unsigned, unsigned, unsigned, Sampling, unsigned>;
  using AxisKey =
      std::tuple<unsigned, unsigned, unsigned, Sampling, unsigned, bool>;
  std::map<PrefixKey, Prefix> prefixes_;
  std::map<AxisKey, std::shared_ptr<const poseidon::LinearMatrixGroup>> axes_;
  std::set<unsigned> tail_slices_;
  std::vector<std::unique_ptr<Worker>> workers_;
  const poseidon::PoseidonContext &context_;
  double scale_;
  // With just one spatial transform there is no outer parallelism.
  std::unique_ptr<ParallelDft> single_axis_dft_;
};

class Head {
public:
  Head(const poseidon::PoseidonContext &, poseidon::CKKSEncoder &, Layout,
       unsigned channels, const std::vector<double> &weight,
       const std::vector<double> &bias, double boundary, unsigned workers);
  std::set<int> rotations() const;
  Ct evaluate(const Tensor &, const poseidon::GaloisKeys &);

private:
  Layout layout_;
  unsigned channels_;
  std::vector<poseidon::LinearMatrixGroup> compact_;
  poseidon::LinearMatrixGroup classifier_;
  poseidon::Plaintext bias_;
  Worker worker_;
};
} // namespace trident::neujeans
