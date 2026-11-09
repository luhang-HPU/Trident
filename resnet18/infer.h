#pragma once

#include <cstddef>
#include <string>

struct ResNet18RunOptions
{
    std::size_t dnum = 3;
    bool inference_only = false;
    bool use_chebyshev_relu = false;
    bool use_single22_bootstrap = false;
    bool functional_relu = false;
    unsigned functional_degree = 31;
    double functional_bound = 1.0;
    std::string functional_profile_path;
    std::size_t conv_plaintext_cache_mb = 2048;
};

void ResNet_imagenet_sparse(size_t start_image_id, size_t end_image_id,
                            const ResNet18RunOptions &options = {});
