#pragma once

#include <cstddef>
#include <string>

struct ResNet50RunOptions {
    std::size_t dnum = 3;
    bool functional_relu = false;
    bool inference_only = false;
    unsigned functional_degree = 31;
    double functional_bound = 1.0;
    std::string functional_profile_path;
};

void ResNet50_imagenet_sparse(std::size_t start_image_id, std::size_t end_image_id,
                              const ResNet50RunOptions &options = {});
