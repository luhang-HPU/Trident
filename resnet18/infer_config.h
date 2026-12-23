#pragma once

#include "frozen_relu.h"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

constexpr std::size_t kResNet18LayerNum = 18;
constexpr int kResNet18BlocksPerStage = 2;
constexpr int kImageNetInputHeight = 224;
constexpr int kImageNetInputWidth = 224;
constexpr int kImageNetInputChannels = 3;
constexpr int kImageNetClassCount = 1000;
constexpr int kResNet18FinalChannels = 512;
constexpr const char *kResNet18ParameterDir = "resnet18_imagenet";
constexpr double kResNet18Boundary = 20.0;
constexpr double kBatchNormEpsilon = 1.0e-5;

struct FunctionalReluSite
{
    std::string name;
    double bound;
    std::filesystem::path coefficient_path;
    std::shared_ptr<const trident::FrozenRelu> fit;
};

struct FunctionalReluProfile
{
    std::filesystem::path source;
    std::vector<FunctionalReluSite> sites;
    static std::shared_ptr<const FunctionalReluProfile> load(const std::filesystem::path &path);
    const FunctionalReluSite &at(const std::string &name) const;
};

const std::vector<std::string> &resnet18_relu_sites();

std::filesystem::path resnet18_root();
std::filesystem::path weights_root();
std::filesystem::path data_root();
