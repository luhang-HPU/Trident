#pragma once
#include "functional_bootstrap.h"
#include "parallel_dft.h"
#include "sparse_encapsulation.h"
#include <memory>

namespace trident::neujeans18 {
using RawDiagonals = std::map<int,std::vector<std::complex<double>>>;
// Explicit layout: each complex slice contains bit-reversed coefficients of
// one halo-padded channel. Input/output are NOT legacy TensorCipher layouts.
struct Layout {
    unsigned log_n, h, padded_width, slice, channels_per_cipher, log_slice;
    explicit Layout(unsigned log_n, unsigned h);
    std::size_t slot(unsigned channel, unsigned row, unsigned col) const;
    std::vector<std::complex<double>> pack(const std::vector<double>& values, unsigned channels) const;
    std::vector<double> unpack(const std::vector<std::complex<double>>& slots, unsigned channels) const;
    std::vector<double> mask(unsigned channels) const;
};

struct ConvSpec {
    unsigned input_channels, output_channels;
    // OIHW, 3x3, stride1; gain is already BN-folded into weights.
    std::vector<double> weights, bias;
};

class ConvS2C {
public:
    ConvS2C(const poseidon::PoseidonContext&, poseidon::CKKSEncoder&,
            Layout, ConvSpec, double phase, double bound = 1, unsigned threads = 1,
            unsigned legacy_input_k = 0, bool prepare_residual = false,
            RawDiagonals repack_override = {}, std::vector<int> residual_sources = {}, double residual_gain_ratio = 1.0);
    poseidon::Ciphertext evaluate(const poseidon::Ciphertext&, const poseidon::GaloisKeys&,
                                 poseidon::Ciphertext* residual = nullptr,
                                 const FunctionalObserver& observer = {}) const;
    std::vector<int> rotations() const;
    const Layout& layout() const { return layout_; }
    unsigned output_channels() const { return spec_.output_channels; }
    std::size_t merged_diagonals() const { return merged_diagonals_; }
    // Full S2C of a supplied zero-padded tensor, used to prepare affine bias.
    // Actual convolution may have nonzero inactive slots; compare valid cells.
    std::vector<std::complex<double>> coefficient_reference(const std::vector<double>& output) const;
private:
    const poseidon::PoseidonContext& context_;
    Layout layout_;
    ConvSpec spec_;
    double gain_, scale_;
    poseidon::LinearMatrixGroup matrices_;
    poseidon::LinearMatrixGroup prefix_, convolution_tail_, residual_tail_;
    poseidon::Plaintext bias_;
    std::size_t merged_diagonals_ = 0;
    ParallelDft parallel_;
};

// Independent q0 entry point. The legacy bootstrap API is never modified.
class BootstrapTail {
public:
    BootstrapTail(const poseidon::PoseidonContext&, poseidon::CKKSEncoder&,
                  FunctionalBootstrapPlan, FrozenRelu, const std::filesystem::path& carrier,
                  std::shared_ptr<const SparseEncapsulation>, Layout, unsigned channels, unsigned threads = 1);
    poseidon::Ciphertext evaluate(const poseidon::Ciphertext&, const poseidon::RelinKeys&,
                                 const poseidon::GaloisKeys&) const;
    std::vector<int> rotations() const;
private:
    const poseidon::PoseidonContext& context_;
    poseidon::CKKSEncoder& encoder_;
    FunctionalBootstrapPlan plan_;
    std::shared_ptr<const SparseEncapsulation> encapsulation_;
    poseidon::LinearMatrixGroup cts_;
    poseidon::Polynomial carrier_, harmonic_;
    ParallelDft parallel_;
};
} // namespace trident::neujeans18
