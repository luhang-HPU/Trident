#pragma once
#include "functional_bootstrap.h"
#include <functional>
#include <memory>
#include <mutex>

// Every concurrent pack owns its evaluator, encoder and inner DFT/polynomial
// pool. Immutable CtS/carrier data are shared. Total inner concurrency is bounded.
class SparseEncapsulation;
struct FunctionalReluProfile;
struct FunctionalReluSite;
class ResNet50FunctionalRelu {
  public:
    using Progress = std::function<void(std::size_t, unsigned, double)>;
    ResNet50FunctionalRelu(const poseidon::PoseidonContext &context,
                           const trident::FunctionalBootstrapPlan &plan, trident::FrozenRelu fit,
                           const std::filesystem::path &carrier_file, std::size_t workers,
                           std::shared_ptr<const SparseEncapsulation> encapsulation,
                           std::shared_ptr<const FunctionalReluProfile> profile = {});
    ~ResNet50FunctionalRelu();
    std::vector<poseidon::Ciphertext> evaluate(const std::vector<poseidon::Ciphertext> &input,
                                               const poseidon::RelinKeys &relin,
                                               const poseidon::GaloisKeys &keys,
                                               const Progress &progress = {});
    std::vector<poseidon::Ciphertext> evaluate_site(const std::string &,
                                                    const std::vector<poseidon::Ciphertext> &,
                                                    const poseidon::RelinKeys &,
                                                    const poseidon::GaloisKeys &,
                                                    const Progress &progress = {});
    void configure_threads(unsigned total, unsigned packs);
    std::vector<int> rotations() const { return prepared_.rotations(); }
    const trident::FunctionalBootstrapPlan &plan() const { return prepared_.plan(); }

  private:
    struct Worker;
    std::vector<poseidon::Ciphertext> evaluate_impl(const std::vector<poseidon::Ciphertext> &,
                                                    const poseidon::RelinKeys &,
                                                    const poseidon::GaloisKeys &, const Progress &,
                                                    const FunctionalReluSite *);
    std::shared_ptr<const FunctionalReluProfile> profile_;
    const poseidon::PoseidonContext &context_;
    poseidon::CKKSEncoder encoder_;
    trident::PreparedFunctionalBootstrap prepared_;
    unsigned budget_;
    unsigned outer_limit_ = 16;
    std::vector<std::unique_ptr<Worker>> workers_;
    std::mutex mutex_;
};
