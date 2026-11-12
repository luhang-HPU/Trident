#pragma once
#include "parallel_utils.h"
#include "poseidon/keygenerator.h"
inline void resnet20_parallel_galois_keys(const poseidon::PoseidonContext &context,
                                          const poseidon::SecretKey &secret,
                                          const std::vector<int> &steps, unsigned workers,
                                          poseidon::GaloisKeys &destination)
{
    workers = std::max(1u, std::min<unsigned>(workers, steps.size()));
    std::vector<poseidon::GaloisKeys> partial(workers);
    resnet20_parallel_workers(workers,
                              [&](unsigned w)
                              {
                                  std::vector<int> subset;
                                  for (size_t i = w; i < steps.size(); i += workers)
                                      subset.push_back(steps[i]);
                                  // Each generator owns its secret-power buffers and independent
                                  // PRNG state.
                                  poseidon::KeyGenerator generator(context, secret);
                                  generator.create_galois_keys(subset, partial[w]);
                              });
    destination.parms_id() = partial.front().parms_id();
    for (auto &batch : partial)
    {
        if (destination.data().size() < batch.data().size())
            destination.data().resize(batch.data().size());
        for (size_t i = 0; i < batch.data().size(); ++i)
            if (!batch.data()[i].empty())
                destination.data()[i] = std::move(batch.data()[i]);
    }
}
