#pragma once

#include "functional_bootstrap.h"
#include <functional>
#include <memory>
#include <list>
#include <mutex>

struct FunctionalReluProfile;
class SparseEncapsulation;

// Shared immutable CtS/carrier data and bounded target-specific StC plans;
// polynomial evaluation and encoding state remain private to each worker.
class ResNet18FunctionalRelu
{
public:
    using Progress = std::function<void(std::size_t, unsigned, double)>;
    ResNet18FunctionalRelu(const poseidon::PoseidonContext &context,
        const trident::FunctionalBootstrapPlan &plan, trident::FrozenRelu fit,
        const std::filesystem::path &carrier_file, std::size_t workers,
        std::shared_ptr<const FunctionalReluProfile> profile = {},
        std::shared_ptr<const SparseEncapsulation> encapsulation = {});
    ~ResNet18FunctionalRelu();
    std::vector<poseidon::Ciphertext> evaluate(
        const std::vector<poseidon::Ciphertext> &input,
        const poseidon::RelinKeys &relin, const poseidon::GaloisKeys &rotations,
        const Progress &progress = {});
    std::vector<poseidon::Ciphertext> evaluate_site(const std::string &site,
        const std::vector<poseidon::Ciphertext> &input,
        const poseidon::RelinKeys &relin, const poseidon::GaloisKeys &rotations,
        const Progress &progress = {});
    std::vector<poseidon::Ciphertext> refresh_identity(
        const std::vector<poseidon::Ciphertext> &input,
        const poseidon::RelinKeys &relin, const poseidon::GaloisKeys &rotations,
        double bound = 64.0);
    std::vector<int> rotations() const { return prepared_.rotations(); }
    const trident::FunctionalBootstrapPlan &plan() const { return prepared_.plan(); }
    const trident::FrozenRelu &approximation() const { return prepared_.approximation(); }
private:
    struct Worker;
    std::vector<poseidon::Ciphertext> evaluate_prepared(
        const trident::PreparedFunctionalBootstrap &prepared,
        const std::vector<poseidon::Ciphertext> &input,
        const poseidon::RelinKeys &relin, const poseidon::GaloisKeys &rotations,
        const Progress &progress);
    const poseidon::PoseidonContext &context_;
    poseidon::CKKSEncoder preparation_encoder_;
    trident::PreparedFunctionalBootstrap prepared_;
    std::shared_ptr<const FunctionalReluProfile> profile_;
    struct CachedSite
    {
        std::string name;
        std::unique_ptr<trident::PreparedFunctionalBootstrap> prepared;
    };
    // Keep at most two target-specific StC plans in addition to the base.
    // CtS/carrier and the worker pool are shared by every activation position.
    std::list<CachedSite> site_cache_;
    std::mutex evaluation_mutex_;
    std::shared_ptr<const SparseEncapsulation> encapsulation_;
    std::unique_ptr<trident::PreparedFunctionalBootstrap> identity_;
    std::vector<std::unique_ptr<Worker>> workers_;
};
