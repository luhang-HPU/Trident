#include "infer_runtime.h"
#include "functional_relu.h"
#include "../resnet20/parallel_keys.h"
#include <chrono>
#include <cmath>
#include <iostream>
using namespace poseidon;
using namespace std;
int main(int argc, char **argv) try {
    cout << unitbuf;
    auto plan = functional_poseidon_plan(21, 31, 1.25);
    auto fit = default_relu_config(plan);
    auto runtime = make_poseidon_runtime(plan, false);
    prepare_functional_runtime(runtime, plan, fit, 16);
    auto steps = runtime.functional_relu->rotations();
    KeyGenerator keys(runtime.context, runtime.secret_key);
    keys.create_relin_keys(runtime.relin_keys);
    resnet20_parallel_galois_keys(runtime.context, runtime.secret_key, steps, 8,
                                  runtime.galois_keys);
    vector<double> input(runtime.slot_count);
    for (size_t i = 0; i < input.size(); ++i)
        input[i] = 1.25 * (-1 + 2. * i / (input.size() - 1));
    Plaintext pt;
    runtime.encoder.encode(input, runtime.context.crt_context()->parms_id_map().at(2),
                           runtime.scale, pt);
    const unsigned batch_size = argc > 1 && string(argv[1]) != "ablation" ? 16 : 8;
    vector<Ciphertext> batch(batch_size);
    for (auto &ct : batch)
        runtime.encryptor.encrypt(pt, ct);
    vector<pair<unsigned, unsigned>> configurations =
        argc > 1 ? vector<pair<unsigned, unsigned>>{{32, 16}, {48, 16}}
                 : vector<pair<unsigned, unsigned>>{{16, 4}, {24, 8}, {24, 4}, {32, 8}};
    if (argc > 1 && string(argv[1]) == "ablation")
        configurations = {{24, 8}};
    for (auto [budget, outer] : configurations) {
        runtime.functional_relu->configure_threads(budget, outer);
        for (unsigned repeat = 0; repeat < (argc > 1 && string(argv[1]) == "ablation" ? 5 : 3);
             ++repeat) {
            const bool eager = argc > 1 && string(argv[1]) == "ablation" && repeat % 2;
            setenv("POSEIDON_HOIST_LAZY_REDUCTION", eager ? "0" : "1", 1);
            auto start = chrono::steady_clock::now();
            auto output =
                runtime.functional_relu->evaluate(batch, runtime.relin_keys, runtime.galois_keys);
            const double seconds =
                chrono::duration<double>(chrono::steady_clock::now() - start).count();
            double error = 0;
            for (auto &ct : output) {
                runtime.decryptor.decrypt(ct, pt);
                vector<complex<double>> decoded;
                runtime.encoder.decode(pt, decoded);
                for (size_t i = 0; i < input.size(); ++i)
                    error = max(error, abs(decoded[i] - configured_relu_plain(input[i], fit)));
            }
            cout << "tuning budget=" << budget << " pack_workers=" << outer
                 << " packs=" << batch_size << " lazy=" << !eager << " repeat=" << repeat
                 << " seconds=" << seconds << " max_error=" << error << '\n';
            if (!isfinite(error) || error > 2e-4)
                throw runtime_error("functional tuning error exceeded tolerance");
        }
    }
    cout << "PASS\n";
    return 0;
} catch (const exception &e) {
    cerr << "FAIL: " << e.what() << '\n';
    return 1;
}
