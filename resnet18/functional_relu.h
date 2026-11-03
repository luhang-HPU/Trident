#pragma once

#include "functional_bootstrap.h"
#include <functional>
#include <memory>

// One immutable DFT plan, with private polynomial/encoding state per worker.
class ResNet18FunctionalRelu
{
public:
    using Progress = std::function<void(std::size_t, unsigned, double)>;
    ResNet18FunctionalRelu(const poseidon::PoseidonContext &context,
        const trident::FunctionalBootstrapPlan &plan, trident::FrozenRelu fit,
        const std::filesystem::path &carrier_file, std::size_t workers);
    ~ResNet18FunctionalRelu();
    std::vector<poseidon::Ciphertext> evaluate(
        const std::vector<poseidon::Ciphertext> &input,
        const poseidon::RelinKeys &relin, const poseidon::GaloisKeys &rotations,
        const Progress &progress = {});
    std::vector<int> rotations() const { return prepared_.rotations(); }
    const trident::FunctionalBootstrapPlan &plan() const { return prepared_.plan(); }
    const trident::FrozenRelu &approximation() const { return prepared_.approximation(); }
private:
    struct Worker;
    const poseidon::PoseidonContext &context_;
    poseidon::CKKSEncoder preparation_encoder_;
    trident::PreparedFunctionalBootstrap prepared_;
    std::vector<std::unique_ptr<Worker>> workers_;
};
