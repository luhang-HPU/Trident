#include "infer_config.h"
#include <cstdlib>

#include <stdexcept>
#include <cmath>
#include <algorithm>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <unordered_map>

namespace fs = std::filesystem;

const std::vector<std::string> &resnet50_relu_sites() {
    static const auto names = [] {
        std::vector<std::string> result{"stem.relu1"};
        for (int stage = 1; stage <= 4; ++stage)
            for (int block = 0; block < kResNet50BlocksPerStage[stage - 1]; ++block) {
                const auto prefix =
                    "layer" + std::to_string(stage) + ".block" + std::to_string(block);
                result.push_back(prefix + ".relu1");
                result.push_back(prefix + ".relu2");
                result.push_back(prefix + ".relu3");
            }
        return result;
    }();
    return names;
}

std::shared_ptr<const FunctionalReluProfile> FunctionalReluProfile::load(const fs::path &path) {
    auto profile = std::make_shared<FunctionalReluProfile>();
    profile->source = fs::absolute(path).lexically_normal();
    std::ifstream input(profile->source);
    std::string line;
    if (!std::getline(input, line) || line != "RESNET50_D31_PROFILE_V1")
        throw std::invalid_argument("invalid ResNet50 D31 profile header: " + path.string());
    std::unordered_map<std::string, FunctionalReluSite> sites;
    std::unordered_map<std::string, std::shared_ptr<const trident::FrozenRelu>> fits;
    while (std::getline(input, line)) {
        const auto first = line.find_first_not_of(" \t\r");
        if (first == std::string::npos || line[first] == '#')
            continue;
        std::istringstream row(line);
        std::string name, coefficient, extra;
        double bound;
        if (!(row >> name >> bound >> std::quoted(coefficient)) || (row >> extra) ||
            !std::isfinite(bound) || bound <= 0 || coefficient.empty())
            throw std::invalid_argument("invalid functional profile row: " + line);
        const auto &names = resnet50_relu_sites();
        if (std::find(names.begin(), names.end(), name) == names.end() || sites.count(name))
            throw std::invalid_argument("unknown or duplicate functional site: " + name);
        fs::path coefficient_path(coefficient);
        if (coefficient_path.is_relative())
            coefficient_path = profile->source.parent_path() / coefficient_path;
        coefficient_path = fs::weakly_canonical(coefficient_path);
        auto &fit = fits[coefficient_path.string()];
        if (!fit) {
            auto loaded = trident::FrozenRelu::load(coefficient_path);
            if (loaded.cosine.size() != 31 || loaded.sine.size() != 31)
                throw std::invalid_argument("functional profiles require D31 coefficients: " +
                                            name);
            fit = std::make_shared<const trident::FrozenRelu>(std::move(loaded));
        }
        sites.emplace(name, FunctionalReluSite{name, bound, coefficient_path, fit});
    }
    if (!input.eof())
        throw std::runtime_error("failed to read functional profile: " + path.string());
    for (const auto &name : resnet50_relu_sites()) {
        const auto found = sites.find(name);
        if (found == sites.end())
            throw std::invalid_argument("missing functional site: " + name);
        profile->sites.push_back(found->second);
    }
    return profile;
}

const FunctionalReluSite &FunctionalReluProfile::at(const std::string &name) const {
    const auto found = std::find_if(sites.begin(), sites.end(),
                                    [&](const auto &site) { return site.name == name; });
    if (found == sites.end())
        throw std::invalid_argument("unknown functional site: " + name);
    return *found;
}

void load_functional_profile(ReluConfig &config, const std::string &path) {
    if (path.empty())
        return;
    if (!config.functional_fit || config.functional_fit->cosine.size() != 31)
        throw std::invalid_argument("a functional profile requires the D31 backend");
    config.functional_profile = FunctionalReluProfile::load(path);
}

ReluConfig relu_config_for_site(const ReluConfig &config, const std::string &name) {
    const auto &names = resnet50_relu_sites();
    if (std::find(names.begin(), names.end(), name) == names.end())
        throw std::invalid_argument("unknown ResNet50 ReLU site: " + name);
    auto selected = config;
    selected.functional_site = name;
    if (config.functional_profile) {
        const auto &site = config.functional_profile->at(name);
        selected.functional_bound = site.bound;
        selected.functional_fit = site.fit;
    }
    return selected;
}

fs::path resnet50_root() { return fs::path(__FILE__).parent_path().parent_path() / "resnet50"; }

fs::path weights_root() { return resnet50_root() / "pretrained_parameters"; }

fs::path data_root() { return resnet50_root() / "testFile"; }

fs::path relu_param_root() {
    const fs::path local = resnet50_root() / "relu_param";
    if (fs::exists(local)) {
        return local;
    }
    return resnet50_root().parent_path() / "resnet18" / "relu_param";
}

fs::path result_dir() {
    if (const auto *path = std::getenv("RESNET50_RESULT_DIR"))
        return fs::path(path);
#ifdef RESNET50_NEUJEANS_BUILD
    return fs::path(__FILE__).parent_path().parent_path() / "resnet50_neujeans/result";
#else
    return fs::path(__FILE__).parent_path() / "result";
#endif
}

std::vector<std::uint32_t> logq_chain() {
    std::vector<std::uint32_t> chain;
    chain.reserve(1 + kResNet50ComputePrimeCount + kResNet50BootstrapPrimeCount);
    chain.push_back(kResNet50BootstrapPrimeBits);
    chain.insert(chain.end(), kResNet50ComputePrimeCount, kResNet50ComputePrimeBits);
    chain.insert(chain.end(), kResNet50BootstrapPrimeCount, kResNet50BootstrapPrimeBits);
    return chain;
}

std::vector<std::uint32_t> logp_chain(std::size_t q_count, std::size_t dnum) {
    if (q_count == 0) {
        throw std::invalid_argument("ResNet50 Q modulus chain must not be empty");
    }
    if (dnum >= 20)
        return {51}; // BV/P1: actual dnum equals the full Q count.
    if (dnum != 3 && dnum != 4) {
        throw std::invalid_argument("ResNet50 dnum must be 3 or 4");
    }

    // Poseidon's hybrid key switching uses dnum = ceil(|Q| / |P|).
    const std::size_t p_count = (q_count + dnum - 1) / dnum;
    return std::vector<std::uint32_t>(p_count, kResNet50SpecialPrimeBits);
}

PoseidonInferPlan default_poseidon_plan(std::size_t dnum) {
    PoseidonInferPlan plan;
    plan.logN = 16;
    plan.log_slots = 15;
    plan.init_p = 8;
    plan.dnum = dnum;
    plan.logq_chain = logq_chain();
    (void)logp_chain(plan.logq_chain.size(), plan.dnum);
    return plan;
}

PoseidonInferPlan functional_poseidon_plan(std::size_t dnum, unsigned degree, double bound) {
    PoseidonInferPlan plan;
    plan.functional_relu = true;
    plan.logN = 15;
    plan.log_slots = 14;
    plan.log_scale = 40;
    plan.secret_hamming_weight = 0;
    plan.dnum = 21;
    plan.functional_plan.transform_depth = 2;
    plan.functional_plan.extra_output_levels = 1;
    plan.functional_plan.harmonic_degree = degree;
    plan.functional_plan.bound = bound;
    plan.functional_plan.validate();
    plan.remaining_level = plan.functional_plan.output_level();
    plan.boot_level = plan.functional_plan.transform_depth + plan.functional_plan.nonlinear_depth();
    plan.logq_chain = plan.functional_plan.modulus_bits();
    (void)logp_chain(plan.logq_chain.size(), plan.dnum);
    return plan;
}

ReluConfig default_relu_config(const PoseidonInferPlan &plan) {
    ReluConfig relu_config;
    relu_config.scalingfactor = plan.log_scale;
    if (plan.functional_relu) {
        const auto path =
            resnet50_root().parent_path() / "resnet20/functional_params" /
            ("relu_d" + std::to_string(plan.functional_plan.harmonic_degree) + ".txt");
        relu_config.functional_fit =
            std::make_shared<trident::FrozenRelu>(trident::FrozenRelu::load(path));
        relu_config.functional_bound = plan.functional_plan.bound;
        return relu_config;
    }
    relu_config.comp_no = 3;
    relu_config.deg = {15, 15, 27};
    relu_config.alpha = 13;
    relu_config.scaled_val = 1.7;
    relu_config.scalingfactor = plan.log_scale;
    relu_config.tree.reserve(relu_config.deg.size());
    for (int degree : relu_config.deg) {
        Tree tr(EvalType::OddBaby);
        upgrade_oddbaby(degree, tr);
        relu_config.tree.emplace_back(std::move(tr));
    }
    return relu_config;
}

double configured_relu_plain(double input, const ReluConfig &config) {
    if (config.functional_fit) {
        if (!std::isfinite(input) || std::abs(input) > config.functional_bound)
            throw std::runtime_error(
                "reference activation exceeds declared functional bound: " + std::to_string(input) +
                " (bound=" + std::to_string(config.functional_bound) + ")");
        return config.functional_fit->evaluate(input, config.functional_bound);
    }
    return approximate_relu_plain(input, config.deg, config.alpha, config.tree, config.scaled_val);
}
