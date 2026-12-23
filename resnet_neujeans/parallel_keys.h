#pragma once
#include "parallel_utils.h"
#include "poseidon/keygenerator.h"
inline void neujeans_merge_key_banks(poseidon::KSwitchKeys &destination,
                                      poseidon::KSwitchKeys &source)
{
    destination.parms_id() = source.parms_id();
    destination.set_active_base(source.active_q_count(), source.active_p_count());
    if (destination.data().size() < source.data().size())
        destination.data().resize(source.data().size());
    for (std::size_t i = 0; i < source.data().size(); ++i)
        if (!source.data()[i].empty())
            destination.data()[i] = std::move(source.data()[i]);
    for (auto &entry : source.level_keys())
        neujeans_merge_key_banks(destination.level_keys()[entry.first], entry.second);
}

template <class Generate>
inline void neujeans_generate_key_batches(const std::vector<int> &steps, unsigned workers,
                                         poseidon::GaloisKeys &destination, Generate generate)
{
    workers = std::max(1u, std::min<unsigned>(workers, steps.size()));
    std::vector<poseidon::GaloisKeys> partial(workers);
    neujeans_parallel_workers(workers,
                              [&](unsigned w)
                              {
                                  std::vector<int> subset;
                                  for (size_t i = w; i < steps.size(); i += workers)
                                      subset.push_back(steps[i]);
                                  generate(subset, partial[w]);
                              });
    destination = {};
    for (auto &batch : partial)
        neujeans_merge_key_banks(destination, batch);
}

inline void neujeans_parallel_galois_keys(const poseidon::PoseidonContext &context,
                                          const poseidon::SecretKey &secret,
                                          const std::vector<int> &steps, unsigned workers,
                                          poseidon::GaloisKeys &destination)
{
    neujeans_generate_key_batches(steps, workers, destination, [&](const auto &subset, auto &keys) {
        // Each worker owns an independent generator.
        poseidon::KeyGenerator generator(context, secret);
        generator.create_galois_keys(subset, keys);
    });
}
