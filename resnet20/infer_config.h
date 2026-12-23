#pragma once

#include "functional_bootstrap.h"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <vector>

constexpr std::size_t kResNet20LayerNum = 20;
constexpr int kResNet20EndNum = 2;
constexpr const char *kResNet20ParameterDir = "resnet20_new";
constexpr double kBatchNormEpsilon = 1.0e-5;

std::filesystem::path resnet20_root();
std::filesystem::path weights_root();
std::filesystem::path data_root();
