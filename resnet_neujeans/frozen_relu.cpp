#include "frozen_relu.h"

#include <cmath>
#include <fstream>
#include <stdexcept>

namespace trident {
namespace {
void require(bool ok, const char* message) {
    if (!ok) throw std::invalid_argument(message);
}
}

FrozenRelu FrozenRelu::load(const std::filesystem::path& path) {
    std::ifstream file(path);
    std::string magic;
    unsigned degree = 0;
    FrozenRelu fit;
    require(bool(file >> magic) && magic == "RELU_TRIG_V1", "invalid ReLU coefficient header");
    require(bool(file >> fit.phase >> degree >> fit.sampled_error >> fit.constant),
        "incomplete ReLU coefficient header");
    require((degree == 15 || degree == 31) && fit.phase > 0 && fit.phase < 0.5 &&
        std::isfinite(fit.constant) && std::isfinite(fit.sampled_error) && fit.sampled_error > 0,
        "invalid ReLU fit parameters");
    fit.cosine.resize(degree);
    fit.sine.resize(degree);
    for (unsigned k = 0; k < degree; ++k)
        require(bool(file >> fit.cosine[k] >> fit.sine[k]) &&
            std::isfinite(fit.cosine[k]) && std::isfinite(fit.sine[k]), "invalid ReLU coefficient");
    std::string extra;
    require(!(file >> extra), "unexpected trailing ReLU coefficients");
    return fit;
}

double FrozenRelu::evaluate(double input, double bound) const {
    require(std::isfinite(input) && std::isfinite(bound) && bound > 0, "invalid ReLU input/bound");
    const double angle = 2 * std::acos(-1.0) * phase * input / bound;
    double value = constant;
    for (std::size_t k = 0; k < cosine.size(); ++k)
        value += cosine[k] * std::cos((k + 1) * angle) + sine[k] * std::sin((k + 1) * angle);
    return bound * value;
}
} // namespace trident
