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

fs::path resnet50_root() { return fs::path(__FILE__).parent_path(); }

fs::path weights_root() { return resnet50_root() / "pretrained_parameters"; }

fs::path data_root() { return resnet50_root() / "testFile"; }
