#pragma once

#include <cstddef>

struct ResNet20RunOptions
{
    bool inference_only = false;
    bool compare_top1 = false;
    bool functional_relu = true;
    unsigned warmup_count = 1;
    bool optimized = true;
    unsigned functional_degree = 31;
    unsigned carrier_degree = 23;
    unsigned functional_log_n = 15;
    unsigned functional_dft_depth = 2;
    double functional_bound = 1.0;
};

void ResNet_cifar10_sparse(size_t start_image_id, size_t end_image_id,
                           const ResNet20RunOptions &options = {});
