#pragma once

#include "frozen_relu.h"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

constexpr std::size_t kResNet50LayerNum = 50;
constexpr int kResNet50StageCount = 4;
constexpr int kResNet50BlocksPerStage[kResNet50StageCount] = {3, 4, 6, 3};
constexpr int kImageNetInputHeight = 224;
constexpr int kImageNetInputWidth = 224;
constexpr int kImageNetInputChannels = 3;
constexpr int kImageNetClassCount = 1000;
constexpr int kResNet50FinalChannels = 2048;
constexpr const char *kResNet50ParameterDir = "resnet50_imagenet";
constexpr double kResNet50Boundary = 120.0;
constexpr double kResNet18Boundary = kResNet50Boundary;
constexpr double kBatchNormEpsilon = 1.0e-5;

struct FunctionalReluSite {
    std::string name;
    double bound;
    std::filesystem::path coefficient_path;
    std::shared_ptr<const trident::FrozenRelu> fit;
};

struct FunctionalReluProfile {
    std::filesystem::path source;
    std::vector<FunctionalReluSite> sites;
    static std::shared_ptr<const FunctionalReluProfile> load(const std::filesystem::path &path);
    const FunctionalReluSite &at(const std::string &name) const;
};

const std::vector<std::string> &resnet50_relu_sites();

std::filesystem::path resnet50_root();
std::filesystem::path weights_root();
std::filesystem::path data_root();
