#pragma once

#include "relu_approx.h"
#include "functional_bootstrap.h"
#include "compact_config.h"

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
#ifdef RESNET18_COMPACT_65536
constexpr const char *kResNet18ResultPrefix = "resnet18_65536_compact_imagenet";
#else
constexpr const char *kResNet18ResultPrefix = "resnet18_859_imagenet";
#endif
constexpr double kResNet18Boundary = 20.0;
constexpr double kBatchNormEpsilon = 1.0e-5;
constexpr bool kEnableHomomorphicRelu = true;
constexpr bool kBootstrapBeforeReluExceptFirst = true;
constexpr std::uint32_t kResNet18BootstrapQ0Level = 0;
constexpr std::uint32_t kResNet18BootstrapPrimeBits = 39;
constexpr std::uint32_t kResNet18ComputePrimeBits = 35;
constexpr std::uint32_t kResNet18SpecialPrimeBits = 49;
constexpr std::size_t kResNet18ComputePrimeCount = 20;
constexpr std::size_t kResNet18ChebyshevComputePrimeCount = 16;
constexpr std::size_t kResNet18BootstrapPrimeCount = 14;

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

struct ReluConfig
{
    std::shared_ptr<const trident::FrozenRelu> functional_fit;
    double functional_bound = 1.0;
    std::shared_ptr<const FunctionalReluProfile> functional_profile;
    std::string functional_site;
    bool use_chebyshev = false;
    bool use_single22_bootstrap = false;
    long comp_no = 0;
    std::vector<int> deg;
    long alpha = 0;
    std::vector<Tree> tree;
    double scaled_val = 0.0;
    long scalingfactor = 0;
};

struct PoseidonInferPlan
{
    bool functional_relu = false;
    unsigned secret_hamming_weight = 5;
    trident::FunctionalBootstrapPlan functional_plan;
    bool use_single22_bootstrap = false;
    double boundary = kResNet18Boundary;
    long logN = 16;
    long log_slots = 15;
    long init_p = 8;
    int log_scale = static_cast<int>(kResNet18ComputePrimeBits);
    int boot_level = static_cast<int>(kResNet18BootstrapPrimeCount);
    std::size_t dnum = 3;
    std::size_t compute_prime_count = kResNet18ComputePrimeCount;
    std::vector<std::uint32_t> logq_chain;
};

std::filesystem::path resnet18_root();
std::filesystem::path weights_root();
std::filesystem::path data_root();
std::filesystem::path relu_param_root();
std::filesystem::path result_dir();

std::vector<std::uint32_t> logq_chain(
    std::size_t compute_prime_count = kResNet18ComputePrimeCount);
std::vector<std::uint32_t> logp_chain(std::size_t q_count, std::size_t dnum);
PoseidonInferPlan default_poseidon_plan(std::size_t dnum = 3, bool use_chebyshev = false,
                                      bool use_single22_bootstrap = false);
PoseidonInferPlan functional_poseidon_plan(std::size_t dnum = kResNet18CompactDnum, unsigned degree = 31,
                                         double bound = 1.0);
ReluConfig default_relu_config(const PoseidonInferPlan &plan, bool use_chebyshev = false);
const char *relu_mode_name(const ReluConfig &config);
double configured_relu_plain(double input, const ReluConfig &config);
void load_functional_profile(ReluConfig &config, const std::string &path);
ReluConfig relu_config_for_site(const ReluConfig &config, const std::string &site);
std::string functional_profile_log_suffix(const ReluConfig &config);
