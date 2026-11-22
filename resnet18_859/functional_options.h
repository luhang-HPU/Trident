#pragma once

#include "infer.h"
#include <cmath>
#include <stdexcept>
#include <string>

inline bool consume_functional_option(const std::string &argument, int &index,
    int argc, char **argv, ResNet18RunOptions &options)
{
    if (argument == "--functional-relu")
    {
        options.functional_relu = true;
        return true;
    }
    const std::string profile_option = "--functional-profile";
    if (argument == profile_option || argument.rfind(profile_option + "=", 0) == 0)
    {
        if (argument == profile_option)
        {
            if (++index == argc) throw std::invalid_argument(profile_option + " requires a path");
            options.functional_profile_path = argv[index];
        }
        else options.functional_profile_path = argument.substr(profile_option.size() + 1);
        if (options.functional_profile_path.empty()) throw std::invalid_argument("empty functional profile path");
        options.functional_relu = true;
        return true;
    }
    for (const std::string name : {"--functional-degree", "--functional-bound"})
    {
        if (argument != name && argument.rfind(name + "=", 0) != 0) continue;
        std::string value;
        if (argument == name)
        {
            if (++index == argc) throw std::invalid_argument(name + " requires a value");
            value = argv[index];
        }
        else value = argument.substr(name.size() + 1);
        std::size_t consumed = 0;
        if (name == "--functional-degree")
        {
            const auto degree = std::stoul(value, &consumed);
            if (consumed != value.size() || (degree != 15 && degree != 31))
                throw std::invalid_argument("functional degree must be 15 or 31");
            options.functional_degree = static_cast<unsigned>(degree);
        }
        else
        {
            const double bound = std::stod(value, &consumed);
            if (consumed != value.size() || !std::isfinite(bound) || bound <= 0)
                throw std::invalid_argument("functional bound must be finite and positive");
            options.functional_bound = bound;
        }
        options.functional_relu = true;
        return true;
    }
    return false;
}

inline void validate_functional_options(const ResNet18RunOptions &options)
{
    if (!options.functional_relu || options.functional_degree!=31 || options.dnum!=kResNet18CompactDnum || options.functional_bound!=1.0)
        throw std::invalid_argument("compact profile requires D31, configured dnum and per-site bounds");
    if (!options.functional_profile_path.empty() &&
        (!options.functional_relu || options.functional_degree != 31 || options.functional_bound != 1.0))
        throw std::invalid_argument("functional profile requires D31 and cannot override --functional-bound");
    if (!options.functional_relu) return;
    if (options.use_chebyshev_relu || options.use_single22_bootstrap)
        throw std::invalid_argument("functional ReLU cannot be combined with chebyshev471 or single22");
    if ((options.functional_degree != 15 && options.functional_degree != 31) ||
        !std::isfinite(options.functional_bound) || options.functional_bound <= 0)
        throw std::invalid_argument("invalid functional ReLU degree/bound");
}
