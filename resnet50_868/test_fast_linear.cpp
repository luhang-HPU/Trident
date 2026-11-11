#include "fast_ops.h"
#include "plain_cnn.h"
#include "../resnet20/parallel_keys.h"
#include <chrono>
#include <cmath>
#include <iostream>
#include <random>
using namespace poseidon;
using namespace std;
int main(int argc, char **argv) try {
    cout << unitbuf;
    auto plan = functional_poseidon_plan(argc > 1 ? std::stoul(argv[1]) : 4, 31, 1);
    auto runtime = make_poseidon_runtime(plan, false);
    auto steps = fast_rotation_plan(runtime.slot_count);
    resnet20_parallel_galois_keys(runtime.context, runtime.secret_key,
                                  vector<int>(steps.begin(), steps.end()), 8, runtime.galois_keys);
    for (auto [h, k, ci, co, stride, kernel] :
         vector<array<int, 6>>{{7, 16, 512, 64, 1, 1}, {14, 8, 256, 32, 2, 3}}) {
        auto input = make_multiplexed_shape(h, h, ci, k, runtime.slot_count);
        PlainTensor plain(h, h, ci);
        for (size_t i = 0; i < plain.values.size(); ++i)
            plain.values[i] = .01 * sin(i * .137);
        for (size_t p = 0; p < input.packs.size(); ++p) {
            vector<double> slots(runtime.slot_count);
            for (int c : multiplexed_channels_for_pack(input, p))
                for (int y = 0; y < h; ++y)
                    for (int x = 0; x < h; ++x)
                        slots[multiplexed_slot_index(input, c, y, x)] =
                            plain.values[(c * h + y) * h + x];
            Plaintext pt;
            runtime.encoder.encode(slots, runtime.context.crt_context()->parms_id_map().at(6),
                                   runtime.scale, pt);
            runtime.encryptor.encrypt(pt, input.packs[p]);
        }
        vector<double> weights(co * ci * kernel * kernel), variance(co, 1), gain(co, .9);
        for (size_t i = 0; i < weights.size(); ++i)
            weights[i] = .015 * cos(i * .17 + 1);
        auto expected =
            plain_convolution(plain, co, stride, kernel, kernel, weights, variance, gain, 1e-5);
        for (int mode = 0; mode < 3; ++mode) {
            runtime.fast_enabled = mode != 0;
            auto start = chrono::steady_clock::now();
            auto output = multiplexed_channel_conv2d_all_channels(
                input, co, stride, kernel, kernel, weights, variance, gain, 1e-5, runtime);
            double seconds = chrono::duration<double>(chrono::steady_clock::now() - start).count();
            auto values = decrypt_multiplexed_group_complex(output, runtime);
            double error = 0;
            for (size_t i = 0; i < values.size(); ++i)
                error = max(error, abs(values[i] - expected.values[i]));
            cout << "linear_benchmark h=" << h << " k=" << k << " ci=" << ci << " co=" << co
                 << " stride=" << stride << " kernel=" << kernel << " mode=" << mode
                 << " seconds=" << seconds << " error=" << error << '\n';
            if (!isfinite(error) || error > 2e-4 || output.packs[0].level() != 4)
                throw runtime_error("production convolution oracle failed");
        }
    }
    runtime.fast_enabled = true;
    vector<double> features(runtime.slot_count), weights(1000 * 2048), bias(1000);
    for (int i = 0; i < 2048; ++i)
        features[i] = .05 * sin(i * .23);
    for (size_t i = 0; i < weights.size(); ++i)
        weights[i] = .02 * cos(i * .31);
    for (int i = 0; i < 1000; ++i)
        bias[i] = .001 * (i - 500);
    Plaintext pt;
    runtime.encoder.encode(features, runtime.context.crt_context()->parms_id_map().at(2),
                           runtime.scale, pt);
    Ciphertext ct;
    runtime.encryptor.encrypt(pt, ct);
    for (int repeat = 0; repeat < 2; ++repeat) {
        auto start = chrono::steady_clock::now();
        auto result = fast_fc(ct, 2048, weights, bias, 1000, runtime);
        double seconds = chrono::duration<double>(chrono::steady_clock::now() - start).count();
        runtime.decryptor.decrypt(result, pt);
        vector<complex<double>> decoded;
        runtime.encoder.decode(pt, decoded);
        double error = 0;
        for (int i = 0; i < 1000; ++i) {
            double expected = bias[i];
            for (int j = 0; j < 2048; ++j)
                expected += weights[i * 2048 + j] * features[j];
            error = max(error, abs(decoded[i] - expected));
        }
        cout << "fc_benchmark classes=1000 features=2048 repeat=" << repeat
             << " seconds=" << seconds << " error=" << error << '\n';
        if (!isfinite(error) || error > 2e-4 || result.level() != 1)
            throw runtime_error("production packed FC oracle failed");
    }
    cout << "PASS\n";
    return 0;
} catch (const exception &e) {
    cerr << "FAIL: " << e.what() << '\n';
    return 1;
}
