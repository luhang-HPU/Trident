#include "infer_config.h"
#include "chebyshev_relu.h"

#include <stdexcept>
#include <cmath>
#include <algorithm>
#include <fstream>
#include <functional>
#include <iomanip>
#include <sstream>
#include <unordered_map>

namespace fs = std::filesystem;

const std::vector<std::string> &resnet18_relu_sites()
{
    static const auto names = [] {
        std::vector<std::string> result{"stem.relu1"};
        for (int stage = 1; stage <= 4; ++stage)
            for (int block = 0; block < 2; ++block)
            {
                const auto prefix = "layer" + std::to_string(stage) + ".block" + std::to_string(block);
                result.push_back(prefix + ".relu1");
                result.push_back(prefix + ".output_relu");
            }
        return result;
    }();
    return names;
}

std::shared_ptr<const FunctionalReluProfile> FunctionalReluProfile::load(const fs::path &path)
{
    auto profile = std::make_shared<FunctionalReluProfile>();
    profile->source = fs::absolute(path).lexically_normal();
    std::ifstream input(profile->source);
    std::string line;
    if (!std::getline(input, line) || line != "RESNET18_D31_PROFILE_V1")
        throw std::invalid_argument("invalid ResNet18 D31 profile header: " + path.string());
    std::unordered_map<std::string, FunctionalReluSite> sites;
    std::unordered_map<std::string, std::shared_ptr<const trident::FrozenRelu>> fits;
    while (std::getline(input, line))
    {
        const auto first = line.find_first_not_of(" \t\r");
        if (first == std::string::npos || line[first] == '#') continue;
        std::istringstream row(line);
        std::string name, coefficient, extra;
        double bound;
        if (!(row >> name >> bound >> std::quoted(coefficient)) || (row >> extra) ||
            !std::isfinite(bound) || bound <= 0 || coefficient.empty())
            throw std::invalid_argument("invalid functional profile row: " + line);
        const auto &names = resnet18_relu_sites();
        if (std::find(names.begin(), names.end(), name) == names.end() || sites.count(name))
            throw std::invalid_argument("unknown or duplicate functional site: " + name);
        fs::path coefficient_path(coefficient);
        if (coefficient_path.is_relative()) coefficient_path = profile->source.parent_path() / coefficient_path;
        coefficient_path = fs::weakly_canonical(coefficient_path);
        auto &fit = fits[coefficient_path.string()];
        if (!fit)
        {
            auto loaded = trident::FrozenRelu::load(coefficient_path);
            if (loaded.cosine.size() != 31 || loaded.sine.size() != 31)
                throw std::invalid_argument("functional profiles require D31 coefficients: " + name);
            fit = std::make_shared<const trident::FrozenRelu>(std::move(loaded));
        }
        sites.emplace(name, FunctionalReluSite{name, bound, coefficient_path, fit});
    }
    if (!input.eof()) throw std::runtime_error("failed to read functional profile: " + path.string());
    for (const auto &name : resnet18_relu_sites())
    {
        const auto found = sites.find(name);
        if (found == sites.end()) throw std::invalid_argument("missing functional site: " + name);
        profile->sites.push_back(found->second);
    }
    return profile;
}

const FunctionalReluSite &FunctionalReluProfile::at(const std::string &name) const
{
    const auto found = std::find_if(sites.begin(), sites.end(), [&](const auto &site) { return site.name == name; });
    if (found == sites.end()) throw std::invalid_argument("unknown functional site: " + name);
    return *found;
}

void load_functional_profile(ReluConfig &config, const std::string &path)
{

    if (!config.functional_fit || config.use_chebyshev || config.functional_fit->cosine.size() != 31)
        throw std::invalid_argument("a functional profile requires the D31 backend");
    config.functional_profile = FunctionalReluProfile::load(path.empty() ? resnet18_root()/"functional_profiles/distribution_d31/profile.txt" : fs::path(path));
}

ReluConfig relu_config_for_site(const ReluConfig &config, const std::string &name)
{
    const auto &names = resnet18_relu_sites();
    if (std::find(names.begin(), names.end(), name) == names.end())
        throw std::invalid_argument("unknown ResNet18 ReLU site: " + name);
    auto selected = config;
    selected.functional_site = name;
    if (config.functional_profile)
    {
        const auto &site = config.functional_profile->at(name);
        selected.functional_bound = site.bound;
        selected.functional_fit = site.fit;
    }
    return selected;
}

std::string functional_profile_log_suffix(const ReluConfig &config)
{
    return config.functional_profile ? "_profile_" +
        std::to_string(std::hash<std::string>{}(config.functional_profile->source.string())) : "";
}

fs::path resnet18_root()
{
    return fs::path(__FILE__).parent_path().parent_path() / "resnet18";
}

fs::path weights_root()
{
    return resnet18_root() / "pretrained_parameters";
}

fs::path data_root()
{
    return resnet18_root() / "testFile";
}

fs::path relu_param_root()
{
    return resnet18_root() / "relu_param";
}

fs::path result_dir()
{
#ifdef RESNET18_COMPACT_65536
    return fs::path(__FILE__).parent_path().parent_path() / "resnet18_65536_compact/result";
#else
    return fs::path(__FILE__).parent_path() / "result";
#endif
}

std::vector<std::uint32_t> logq_chain(std::size_t compute_prime_count)
{
    if (compute_prime_count != kResNet18ComputePrimeCount &&
        compute_prime_count != kResNet18ChebyshevComputePrimeCount)
        throw std::invalid_argument("ResNet18 compute prime count must be 16 or 20");
    std::vector<std::uint32_t> chain;
    chain.reserve(1 + compute_prime_count + kResNet18BootstrapPrimeCount);
    chain.push_back(kResNet18BootstrapPrimeBits);
    chain.insert(chain.end(), compute_prime_count, kResNet18ComputePrimeBits);
    chain.insert(chain.end(), kResNet18BootstrapPrimeCount, kResNet18BootstrapPrimeBits);
    return chain;
}

std::vector<std::uint32_t> logp_chain(std::size_t q_count, std::size_t dnum)
{
    if (q_count == 0)
    {
        throw std::invalid_argument("ResNet18 Q modulus chain must not be empty");
    }
    if (dnum != kResNet18CompactDnum)
        throw std::invalid_argument("compact profile requires dnum=" + std::to_string(kResNet18CompactDnum));

    // Poseidon's hybrid key switching uses dnum = ceil(|Q| / |P|).
    const std::size_t p_count = (q_count + dnum - 1) / dnum;
    return std::vector<std::uint32_t>(p_count, 49);
}

PoseidonInferPlan default_poseidon_plan(std::size_t dnum, bool use_chebyshev,
                                      bool use_single22_bootstrap)
{
    if (use_single22_bootstrap && !use_chebyshev)
        throw std::invalid_argument("single22 bootstrap requires --relu=chebyshev471");
    PoseidonInferPlan plan;
    plan.use_single22_bootstrap = use_single22_bootstrap;
    plan.logN = 16;
    plan.log_slots = 15;
    plan.init_p = 8;
    plan.dnum = dnum;
    plan.compute_prime_count = use_chebyshev
        ? kResNet18ChebyshevComputePrimeCount : kResNet18ComputePrimeCount;
    plan.logq_chain = logq_chain(plan.compute_prime_count);
    // Validate dnum while building the plan, before the expensive runtime setup.
    (void)logp_chain(plan.logq_chain.size(), plan.dnum);
    return plan;
}

PoseidonInferPlan functional_poseidon_plan(std::size_t dnum, unsigned degree, double bound)
{
    if (degree != 31) throw std::invalid_argument("859-bit variant requires D31");
    PoseidonInferPlan plan;
    plan.functional_relu = true;
    plan.secret_hamming_weight = 0; // Actual main key is sampled uniformly ternary explicitly.
    plan.logN = kResNet18CompactLogN;
    plan.log_slots = plan.logN - 1;
    plan.log_scale = 35;
    plan.dnum = dnum;
    plan.functional_plan.bound = bound;
    plan.functional_plan.validate();
    plan.compute_prime_count = 4;
    plan.boot_level = 15;
    plan.logq_chain = plan.functional_plan.modulus_bits();
    (void)logp_chain(plan.logq_chain.size(), dnum);
    return plan;
}

ReluConfig default_relu_config(const PoseidonInferPlan &plan, bool use_chebyshev)
{
    ReluConfig relu_config;
    relu_config.use_chebyshev = use_chebyshev;
    relu_config.use_single22_bootstrap = plan.use_single22_bootstrap;
    relu_config.scalingfactor = plan.log_scale;
    if (plan.functional_relu)
    {
        if (use_chebyshev || plan.use_single22_bootstrap)
            throw std::invalid_argument("functional ReLU cannot be combined with a legacy activation backend");
        relu_config.functional_fit = std::make_shared<trident::FrozenRelu>(trident::FrozenRelu::load(
            resnet18_root().parent_path() / "resnet20/functional_params" /
            ("relu_d" + std::to_string(plan.functional_plan.harmonic_degree) + ".txt")));
        relu_config.functional_bound = plan.functional_plan.bound;
        return relu_config;
    }
    if (use_chebyshev)
    {
        // Prepare once before ciphertext timing; no external coefficient files.
        (void)chebyshev_relu_coefficients();
        return relu_config;
    }
    relu_config.comp_no = 3;
    relu_config.deg = {15, 15, 27};
    relu_config.alpha = 13;
    relu_config.scaled_val = 1.7;
    relu_config.tree.reserve(relu_config.deg.size());
    for (int degree : relu_config.deg)
    {
        Tree tr(EvalType::OddBaby);
        upgrade_oddbaby(degree, tr);
        relu_config.tree.emplace_back(std::move(tr));
    }
    return relu_config;
}

const char *relu_mode_name(const ReluConfig &config)
{
    if (config.functional_profile) return "functional_profile";
    if (config.functional_fit) return "functional";
    return config.use_chebyshev ? "chebyshev471" : "composite";
}

double configured_relu_plain(double input, const ReluConfig &config)
{
    if (config.functional_profile && config.functional_site.empty())
        throw std::invalid_argument("functional profile requires an explicit activation site");
    if (config.functional_fit)
    {
        if (!std::isfinite(input) || std::abs(input) > config.functional_bound)
            throw std::runtime_error("reference activation exceeds declared functional bound: " +
                std::to_string(input) + " (bound=" + std::to_string(config.functional_bound) + ")");
        return config.functional_fit->evaluate(input, config.functional_bound);
    }
    if (config.use_chebyshev)
        return chebyshev_relu_plain(input);
    return approximate_relu_plain(input, config.deg, config.alpha, config.tree, config.scaled_val);
}
