#pragma once
#include "functional_bootstrap.h"
#include "parallel_dft.h"
#include "sparse_encapsulation.h"
#include <memory>

namespace trident::neujeans50 {
using RawDiagonals = std::map<int, std::vector<std::complex<double>>>;
struct Layout {
    unsigned log_n, h, padded_width, slice, channels_per_cipher, log_slice;
    explicit Layout(unsigned log_n, unsigned h);
    std::size_t slot(unsigned channel, unsigned row, unsigned col) const;
    std::vector<std::complex<double>> pack(const std::vector<double> &, unsigned channels) const;
    std::vector<double> unpack(const std::vector<std::complex<double>> &, unsigned channels) const;
    std::vector<double> mask(unsigned channels) const;
};

// OIHW, stride one. BN gains and bias are folded before planning.
struct ConvSpec {
    unsigned input_channels, output_channels, kernel;
    std::vector<double> weights, bias;
};

RawDiagonals legacy_bridge(const Layout &, unsigned channels, unsigned k, unsigned pages);

// Two prefix matrices per input pack, followed by a fused channel transform.
// Accumulate input packs before the giant rotations and the final rescale.
class ConvS2C {
  public:
    ConvS2C(const poseidon::PoseidonContext &, poseidon::CKKSEncoder &, Layout, ConvSpec,
            double phase, double bound, unsigned threads, unsigned legacy_k = 0,
            unsigned legacy_pages = 1, double residual_phase = 0, double residual_bound = 1);
    std::vector<poseidon::Ciphertext>
    evaluate(const std::vector<poseidon::Ciphertext> &, const poseidon::GaloisKeys &,
             std::vector<poseidon::Ciphertext> *residual = nullptr,
             const FunctionalObserver &observer = {}) const;
    std::vector<int> rotations() const;
    std::vector<std::complex<double>> coefficient_reference(const std::vector<double> &) const;
    unsigned input_packs() const { return input_counts_.size(); }
    unsigned output_packs() const { return output_counts_.size(); }
    const ConvSpec &spec() const { return spec_; }
    double gain() const { return gain_; }

  private:
    const poseidon::PoseidonContext &context_;
    Layout layout_;
    ConvSpec spec_;
    double scale_, gain_;
    std::vector<unsigned> input_counts_, output_counts_;
    std::vector<std::shared_ptr<const poseidon::LinearMatrixGroup>> prefixes_;
    std::vector<poseidon::LinearMatrixGroup> tails_;
    poseidon::LinearMatrixGroup residual_tail_;
    std::vector<poseidon::Plaintext> biases_;
    struct TailTerm {
        unsigned input, baby;
        const poseidon::Plaintext *weight;
    };
    struct TailGroup {
        unsigned output;
        int rotation;
        std::vector<TailTerm> terms;
    };
    std::vector<std::vector<int>> baby_steps_;
    std::vector<TailGroup> tail_groups_;
    std::vector<std::unique_ptr<poseidon::EvaluatorCkksBase>> evaluators_;
    mutable std::vector<poseidon::CpuHoistWorkspace> workspaces_;
    mutable std::mutex evaluation_mutex_;
    ParallelDft parallel_;
};

class BootstrapTail {
  public:
    BootstrapTail(const poseidon::PoseidonContext &, poseidon::CKKSEncoder &,
                  FunctionalBootstrapPlan, FrozenRelu, const std::filesystem::path &,
                  std::shared_ptr<const SparseEncapsulation>, Layout, unsigned channels,
                  unsigned packs, unsigned threads);
    ~BootstrapTail();
    poseidon::Ciphertext evaluate(const poseidon::Ciphertext &, const poseidon::RelinKeys &,
                                  const poseidon::GaloisKeys &, unsigned worker) const;
    unsigned workers() const { return workers_.size(); }
    std::vector<int> rotations() const;

  private:
    const poseidon::PoseidonContext &context_;
    FunctionalBootstrapPlan plan_;
    std::shared_ptr<const SparseEncapsulation> encapsulation_;
    poseidon::LinearMatrixGroup cts_;
    poseidon::Polynomial carrier_, harmonic_;
    struct Worker;
    std::vector<std::unique_ptr<Worker>> workers_;
};
} // namespace trident::neujeans50
