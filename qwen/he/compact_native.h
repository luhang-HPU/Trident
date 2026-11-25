#pragma once

#include "he/functional_silu.h"
#include "model/plain_decoder.h"

#include <functional>
#include <map>

namespace qwen::he
{

// Experimental, offline-calibrated single-token prefill. Ordinary refresh,
// SiLU and inverse square root all use native functional bootstrapping.
// No host refresh or secret-key operation occurs in this implementation.
struct CompactLayerProfiles
{
    poseidon::SiluBootstrapProfile input_inverse, input_normalized;
    poseidon::SiluBootstrapProfile attention, post_attention;
    poseidon::SiluBootstrapProfile post_inverse, post_normalized, product, output;
    FunctionalSiluConfig silu;
    std::vector<std::size_t> positive_tail;
};

struct CompactNetworkProfiles
{
    std::size_t input_token = 0;
    std::filesystem::path trace_directory;
    std::vector<CompactLayerProfiles> layers;
    poseidon::SiluBootstrapProfile final_inverse, final_normalized;
};

CompactNetworkProfiles load_compact_profiles(const std::filesystem::path &directory,
                                           const QwenConfig &config);

EncryptedTensor compact_native_refresh(const EncryptedTensor &input,
    const poseidon::SiluBootstrapProfile &profile, HeRuntime &runtime);
// Diagnostics can inspect results, but cannot supply inputs to the graph.
using CompactObserver = std::function<void(const std::string &, const EncryptedTensor &)>;
EncryptedTensor compact_native_rmsnorm(const EncryptedTensor &input,
    const Tensor &weight, double epsilon,
    const poseidon::SiluBootstrapProfile &inverse,
    const poseidon::SiluBootstrapProfile &normalized, HeRuntime &runtime,
    const CompactObserver &observer = {});

// Optional client diagnostics receive completed tensors, never supply values
// back into the server graph. The benchmark subtracts their elapsed time.
EncryptedTensor compact_native_decoder(const EncryptedTensor &input,
    const QwenConfig &config, const DecoderLayerWeights &weights,
    const CompactLayerProfiles &profiles, HeRuntime &runtime,
    const CompactObserver &observer = {});

} // namespace qwen::he
