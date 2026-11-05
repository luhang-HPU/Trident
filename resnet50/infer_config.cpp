#include "infer_config.h"

#include <stdexcept>
#include <cmath>

namespace fs = std::filesystem;

fs::path resnet50_root()
{
    return fs::path(__FILE__).parent_path();
}

fs::path weights_root()
{
    return resnet50_root() / "pretrained_parameters";
}

fs::path data_root()
{
    return resnet50_root() / "testFile";
}

fs::path relu_param_root()
{
    const fs::path local = resnet50_root() / "relu_param";
    if (fs::exists(local))
    {
        return local;
    }
    return resnet50_root().parent_path() / "resnet18" / "relu_param";
}

fs::path result_dir()
{
    return resnet50_root() / "result";
}

std::vector<std::uint32_t> logq_chain()
{
    std::vector<std::uint32_t> chain;
    chain.reserve(1 + kResNet50ComputePrimeCount + kResNet50BootstrapPrimeCount);
    chain.push_back(kResNet50BootstrapPrimeBits);
    chain.insert(chain.end(), kResNet50ComputePrimeCount, kResNet50ComputePrimeBits);
    chain.insert(chain.end(), kResNet50BootstrapPrimeCount, kResNet50BootstrapPrimeBits);
    return chain;
}

std::vector<std::uint32_t> logp_chain(std::size_t q_count, std::size_t dnum)
{
    if (q_count == 0)
    {
        throw std::invalid_argument("ResNet50 Q modulus chain must not be empty");
    }
    if (dnum != 3 && dnum != 4)
    {
        throw std::invalid_argument("ResNet50 dnum must be 3 or 4");
    }

    // Poseidon's hybrid key switching uses dnum = ceil(|Q| / |P|).
    const std::size_t p_count = (q_count + dnum - 1) / dnum;
    return std::vector<std::uint32_t>(p_count, kResNet50SpecialPrimeBits);
}

PoseidonInferPlan default_poseidon_plan(std::size_t dnum)
{
    PoseidonInferPlan plan;
    plan.logN = 16;
    plan.log_slots = 15;
    plan.init_p = 8;
    plan.dnum = dnum;
    plan.logq_chain = logq_chain();
    (void)logp_chain(plan.logq_chain.size(), plan.dnum);
    return plan;
}

PoseidonInferPlan functional_poseidon_plan(std::size_t dnum, unsigned degree, double bound)
{
    PoseidonInferPlan plan;
    plan.functional_relu = true;
    plan.secret_hamming_weight = 32;
    plan.dnum = dnum;
    plan.functional_plan.transform_depth = 2;
    plan.functional_plan.extra_output_levels = 2;
    plan.functional_plan.harmonic_degree = degree;
    plan.functional_plan.bound = bound;
    plan.functional_plan.validate();
    plan.remaining_level = plan.functional_plan.output_level();
    plan.boot_level = plan.functional_plan.transform_depth + plan.functional_plan.nonlinear_depth();
    plan.logq_chain = plan.functional_plan.modulus_bits();
    (void)logp_chain(plan.logq_chain.size(), dnum);
    return plan;
}

ReluConfig default_relu_config(const PoseidonInferPlan &plan)
{
    ReluConfig relu_config;
    relu_config.scalingfactor = plan.log_scale;
    if (plan.functional_relu)
    {
        const auto path = resnet50_root().parent_path() / "resnet20/functional_params" /
            ("relu_d" + std::to_string(plan.functional_plan.harmonic_degree) + ".txt");
        relu_config.functional_fit = std::make_shared<trident::FrozenRelu>(trident::FrozenRelu::load(path));
        relu_config.functional_bound = plan.functional_plan.bound;
        return relu_config;
    }
    relu_config.comp_no = 3;
    relu_config.deg = {15, 15, 27};
    relu_config.alpha = 13;
    relu_config.scaled_val = 1.7;
    relu_config.scalingfactor = plan.log_scale;
    relu_config.tree.reserve(relu_config.deg.size());
    for (int degree : relu_config.deg)
    {
        Tree tr(EvalType::OddBaby);
        upgrade_oddbaby(degree, tr);
        relu_config.tree.emplace_back(std::move(tr));
    }
    return relu_config;
}

double configured_relu_plain(double input, const ReluConfig &config)
{
    if (config.functional_fit)
    {
        if (!std::isfinite(input) || std::abs(input) > config.functional_bound)
            throw std::runtime_error("reference activation exceeds declared functional bound: " +
                std::to_string(input) + " (bound=" + std::to_string(config.functional_bound) + ")");
        return config.functional_fit->evaluate(input, config.functional_bound);
    }
    return approximate_relu_plain(input, config.deg, config.alpha, config.tree, config.scaled_val);
}
