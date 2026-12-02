#pragma once

#include "bootstrap.h"
#include "parameter_loader.h"

namespace trident::resnet18_l3 {
// One or two spatial pages per ciphertext. The physical row width h*k is preserved
// by downsampling: stride two halves h and doubles k.
struct Layout {
    int side, channels, tile, slots, pages;
    Layout(int side, int channels, int tile, int slots, int pages);
    int capacity() const { return tile * tile * pages; }
    int packs() const { return (channels + capacity() - 1) / capacity(); }
    int channel_count(int pack) const;
    int slot(int local_channel, int row, int col) const;
    bool operator==(const Layout &) const = default;
};

struct PackedTensor {
    Layout layout;
    std::vector<poseidon::Ciphertext> packs;
};

struct Kernel {
    int input_channels, output_channels, width;
    std::vector<double> weight, bias; // OIHW, with BN and input normalization folded.
};

Kernel fold_batch_norm(int in, int out, int width, const std::vector<double> &weight,
                       const std::vector<double> &bias, const std::vector<double> &mean,
                       const std::vector<double> &variance, const std::vector<double> &gain);

struct LinearWorker {
    poseidon::PoseidonContext context;
    poseidon::CKKSEncoder encoder;
    std::unique_ptr<poseidon::EvaluatorCkksBase> evaluator;
    explicit LinearWorker(const poseidon::PoseidonContext &);
};

class LinearWorkers {
  public:
    LinearWorkers(const poseidon::PoseidonContext &context, unsigned threads);
    std::size_t size() const { return workers_.size(); }
    LinearWorker &at(unsigned i) const { return *workers_.at(i); }

  private:
    std::vector<std::unique_ptr<LinearWorker>> workers_;
};

// Ciphertext/plaintext products use a single scale q3. Spatial boundaries,
// channel mixing, BN gain and output placement are encoded in the diagonals.
class Conv {
  public:
    Conv(Layout input, int output_channels, int width, int stride, bool stem_pool = false);
    const Layout &output_layout() const { return output_; }
    std::set<int> rotations() const;
    PackedTensor evaluate(const PackedTensor &, const Kernel &, PoseidonRuntime &,
                          const LinearWorkers &) const;

  private:
    struct Tap {
        int in, out, index, first_row, end_row, first_col, end_col;
        int target;
    };
    struct Diagonal {
        int baby_index;
        std::vector<Tap> taps;
    };
    struct Giant {
        int step;
        std::vector<Diagonal> diagonals;
    };
    Layout input_, output_;
    int width_;
    bool stem_pool_;
    std::vector<int> babies_;
    std::vector<Giant> giants_;
};

struct StemInput {
    Layout layout;
    std::vector<poseidon::Ciphertext> patches;
};

StemInput encrypt_stem_input(const std::vector<double> &image, PoseidonRuntime &,
                             const LinearWorkers &, int pages);
PackedTensor stem_convolution(const StemInput &, const Kernel &, PoseidonRuntime &,
                              const LinearWorkers &);
PackedTensor add_shortcut(PackedTensor main, const PackedTensor &shortcut, PoseidonRuntime &);

class Head {
  public:
    Head(Layout, const ModelWeights &, PoseidonRuntime &, unsigned workers);
    std::set<int> rotations() const;
    poseidon::Ciphertext evaluate(const PackedTensor &, PoseidonRuntime &);

  private:
    Layout layout_;
    std::vector<poseidon::LinearMatrixGroup> compress_;
    poseidon::LinearMatrixGroup classifier_;
    poseidon::Plaintext bias_;
    ParallelDft dft_;
};
} // namespace trident::resnet18_l3
