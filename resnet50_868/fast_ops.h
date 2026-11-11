#pragma once
#include "multiplexed_ops.h"
#include <memory>
#include <set>
struct FastLinearState;
struct FastLinearWorker {
    poseidon::PoseidonContext context;
    poseidon::CKKSEncoder encoder;
    std::unique_ptr<poseidon::EvaluatorCkksBase> evaluator;
    explicit FastLinearWorker(const poseidon::PoseidonContext &context);
};
FastLinearState &fast_state(PoseidonRuntime &runtime);
FastLinearWorker &fast_worker(PoseidonRuntime &runtime, std::size_t index);
void fast_rotate(const poseidon::Ciphertext &source, poseidon::Ciphertext &output, long long step,
                 PoseidonRuntime &runtime, FastLinearWorker &worker);
double fast_plain_scale(const poseidon::Ciphertext &, PoseidonRuntime &);
std::set<int> fast_rotation_plan(int slots);
MultiplexedCipherGroup fast_conv(const MultiplexedCipherGroup &input, int co, int stride, int fh,
                                 int fw, const std::vector<double> &weights,
                                 const std::vector<double> &variance,
                                 const std::vector<double> &gain, double epsilon,
                                 PoseidonRuntime &runtime);
MultiplexedCipherGroup fast_stem_pool(const MultiplexedCipherGroup &, int, int, int,
                                      PoseidonRuntime &);
poseidon::Ciphertext fast_global_pool(const MultiplexedCipherGroup &, double, PoseidonRuntime &);
poseidon::Ciphertext fast_fc(const poseidon::Ciphertext &, int, const std::vector<double> &,
                             const std::vector<double> &, int, PoseidonRuntime &);

// Layout helpers from multiplexed_ops.cpp; all indices use the actual pack layout.
std::size_t multiplexed_slot_index(const MultiplexedCipherGroup &, int, int, int);
std::size_t multiplexed_cipher_index_for_channel(const MultiplexedCipherGroup &, int);
MultiplexedCipherGroup make_multiplexed_shape(int, int, int, int, std::size_t);
std::vector<int> multiplexed_channels_for_pack(const MultiplexedCipherGroup &, std::size_t);
long long multiplexed_spatial_kernel_rotation_step(const MultiplexedCipherGroup &, int, int, int,
                                                   int);
long long multiplexed_output_channel_select_rotation_step(const MultiplexedCipherGroup &, int);
