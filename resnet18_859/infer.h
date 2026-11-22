#pragma once

#include "compact_config.h"

#include <cstddef>
#include <string>
#include <vector>

struct ResNet18RunOptions
{
    std::size_t dnum = kResNet18CompactDnum;
    bool inference_only = false;
    bool use_chebyshev_relu = false;
    bool use_single22_bootstrap = false;
    bool functional_relu = true;
    unsigned functional_degree = 31;
    double functional_bound = 1.0;
    std::string functional_profile_path;
    std::size_t conv_plaintext_cache_mb = 2048;
};

void ResNet_imagenet_sparse(size_t start_image_id, size_t end_image_id,
                            const ResNet18RunOptions &options = {});

std::vector<std::size_t> validate_resnet18_859_layout();
struct PoseidonRuntime;
void validate_resnet18_859_operators(PoseidonRuntime &runtime, bool stress_high_input = false);
