#include "infer_runtime.h"
#include "functional_relu.h"
#include "../resnet20/parallel_keys.h"
#include <iostream>
#include <cmath>
using namespace poseidon;
using namespace std;
int main(int argc, char **argv) try {
    cout << unitbuf;
    if (argc < 2)
        throw invalid_argument("usage: profile-test PROFILE [logN]");
    auto plan = functional_poseidon_plan(21, 31, 1.25);
    plan.logN = argc > 2 ? stoi(argv[2]) : 10;
    plan.log_slots = plan.logN - 1;
    auto fit = default_relu_config(plan);
    load_functional_profile(fit, argv[1]);
    if (fit.functional_profile->sites.size() != 49)
        throw runtime_error("wrong site count");
    auto runtime = make_poseidon_runtime(plan, false);
    prepare_functional_runtime(runtime, plan, fit, 2);
    auto steps = runtime.functional_relu->rotations();
    KeyGenerator keys(runtime.context, runtime.secret_key);
    keys.create_relin_keys(runtime.relin_keys);
    resnet20_parallel_galois_keys(runtime.context, runtime.secret_key, steps, 2,
                                  runtime.galois_keys);
    bool rejected = false;
    try {
        runtime.functional_relu->evaluate({}, runtime.relin_keys, runtime.galois_keys);
    } catch (const invalid_argument &) {
        rejected = true;
    }
    if (!rejected)
        throw runtime_error("unnamed profile activation accepted");
    for (int index : {0, 24, 0}) {
        const auto &site = fit.functional_profile->sites[index];
        vector<double> values(runtime.slot_count);
        for (size_t i = 0; i < values.size(); ++i)
            values[i] = site.bound * .9 * sin(i * .173);
        Plaintext pt;
        runtime.encoder.encode(values, runtime.context.crt_context()->parms_id_map().at(2),
                               runtime.scale, pt);
        vector<Ciphertext> input(2);
        for (auto &ct : input)
            runtime.encryptor.encrypt(pt, ct);
        auto output = runtime.functional_relu->evaluate_site(site.name, input, runtime.relin_keys,
                                                             runtime.galois_keys);
        double error = 0;
        for (auto &ct : output) {
            if (ct.level() != 5)
                throw runtime_error("wrong profile output level");
            runtime.decryptor.decrypt(ct, pt);
            vector<complex<double>> decoded;
            runtime.encoder.decode(pt, decoded);
            for (size_t i = 0; i < values.size(); ++i)
                error = max(error, abs(decoded[i] - site.fit->evaluate(values[i], site.bound)));
        }
        cout << "profile_site=" << site.name << " bound=" << site.bound << " error=" << error
             << '\n';
        if (!isfinite(error) || error > 2e-4)
            throw runtime_error("profile oracle exceeded tolerance");
    }
    // Continue across distinct sites without decrypting/re-encrypting the
    // ciphertext path. A real multiply/rescale keeps every next input in range.
    vector<Ciphertext> rolling(2);
    vector<double> reference(runtime.slot_count);
    const auto &first = fit.functional_profile->sites[0];
    for (size_t i = 0; i < reference.size(); ++i)
        reference[i] = .9 * first.bound * sin(i * .231);
    Plaintext initial;
    runtime.encoder.encode(reference, runtime.context.crt_context()->parms_id_map().at(2),
                           runtime.scale, initial);
    for (auto &ct : rolling)
        runtime.encryptor.encrypt(initial, ct);
    double previous_bound = first.bound;
    bool beginning = true;
    for (int index : {0, 24, 0}) {
        const auto &site = fit.functional_profile->sites[index];
        if (!beginning) {
            double alpha = .25 * site.bound / previous_bound;
            for (auto &ct : rolling) {
                double scale =
                    double(runtime.context.parameters_literal()->q()[ct.level()].value());
                runtime.evaluator->multiply_const(ct, alpha, scale, ct, runtime.encoder);
                runtime.evaluator->rescale(ct, ct);
            }
            for (auto &x : reference)
                x *= alpha;
        }
        rolling = runtime.functional_relu->evaluate_site(site.name, rolling, runtime.relin_keys,
                                                         runtime.galois_keys);
        for (auto &x : reference)
            x = site.fit->evaluate(x, site.bound);
        double error = 0;
        for (auto &ct : rolling) {
            Plaintext pt;
            runtime.decryptor.decrypt(ct, pt);
            vector<complex<double>> decoded;
            runtime.encoder.decode(pt, decoded);
            for (size_t i = 0; i < reference.size(); ++i)
                error = max(error, abs(decoded[i] - reference[i]));
        }
        cout << "profile_chain_site=" << site.name << " error=" << error << '\n';
        if (!isfinite(error) || error > 2e-4)
            throw runtime_error("continuous profile chain exceeded tolerance");
        previous_bound = site.bound;
        beginning = false;
    }
    cout << "PASS\n";
    return 0;
} catch (const exception &e) {
    cerr << "FAIL: " << e.what() << '\n';
    return 1;
}
