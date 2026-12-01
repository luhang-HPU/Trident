#include "encrypted_ops.h"
#include "parameter_plan.h"
#include "sparse_encapsulation.h"
#include "execution_mode.h"
#include "parallel_keys.h"
#include "plain_cnn.h"
#include "poseidon/factory/poseidon_factory.h"
#include "rotation_plan.h"
#include <algorithm>
#include <cmath>
#include <complex>
#include <iostream>
#include <sstream>
using namespace poseidon;
using namespace std;
size_t at(int k, int h, int w, int channel, int y, int x)
{
    return size_t(k * k * h * w * (channel / (k * k)) + k * w * (k * y + (channel % (k * k)) / k) +
                  k * x + channel % k);
}
int main(int argc, char **argv)
try
{
    int logn = argc > 1 ? stoi(argv[1]) : 12, h0 = logn >= 15 ? 32 : 8;
    PoseidonFactory::get_instance()->set_device_type(DEVICE_SOFTWARE);
    ParametersLiteral params(CKKS, logn, logn - 1, trident::resnet20_dnum4::application_scale_bits, 0, 0, 0, {}, {},logn==15?sec_level_type::tc128:sec_level_type::none);
    params.set_log_modulus(trident::resnet20_dnum4::q_bits(),trident::resnet20_dnum4::p_bits());
    trident::resnet20_dnum4::configure_keyswitch(params);
    auto context = PoseidonFactory::get_instance()->create_poseidon_context(params);
    auto evaluator = PoseidonFactory::get_instance()->create_ckks_evaluator(context);
    CKKSEncoder encoder(context);
    KeyGenerator generator(context,sample_main_ternary_key(context));
    PublicKey pk;
    generator.create_public_key(pk);
    GaloisKeys keys;
    resnet20_parallel_galois_keys(context, generator.secret_key(),
                                  resnet20_rotation_plan(logn, {}, h0), 4, keys);
    Encryptor encryptor(context, pk);
    Decryptor decryptor(context, generator.secret_key());
    auto decode = [&](const TensorCipher &x)
    {
        Plaintext p;
        decryptor.decrypt(x.cipher(), p);
        vector<complex<double>> v;
        encoder.decode(p, v);
        return v;
    };
    vector<array<int, 5>> cases{{1, h0, 3, 16, 1},      {1, h0, 16, 16, 1},
                                {1, h0, 16, 32, 2},     {2, h0 / 2, 32, 32, 1},
                                {2, h0 / 2, 32, 64, 2}, {4, h0 / 4, 64, 64, 1}};
    for (const auto &shape : cases)
    {
        auto [k, h, ci, co, stride] = shape;
        int t = (ci + k * k - 1) / (k * k), p = 1, n = encoder.slot_count();
        while (2 * p * k * k * h * h * t <= n)
            p *= 2;
        PlainTensor input;
        input.h = h;
        input.w = h;
        input.c = ci;
        input.values.resize(ci * h * h);
        vector<double> packed(n);
        for (int c = 0; c < ci; ++c)
            for (int y = 0; y < h; ++y)
                for (int x = 0; x < h; ++x)
                {
                    double v = .01 * sin(.137 * (c * h * h + y * h + x + 1));
                    input.values[c * h * h + y * h + x] = v;
                    for (int page = 0; page < p; ++page)
                        packed[page * (n / p) + at(k, h, h, c, y, x)] = v;
                }
        Plaintext plain;
        encoder.encode(packed,context.crt_context()->parms_id_map().at(3),exp2(trident::resnet20_dnum4::application_scale_bits),plain);
        Ciphertext encrypted;
        encryptor.encrypt(plain, encrypted);
        evaluator->drop_modulus(encrypted,encrypted,3);
        TensorCipher source(logn, k, h, h, ci, t, p, encrypted), reference, fast;
        vector<double> weights(9 * ci * co), variance(co, 1), gain(co, .9);
        for (size_t i = 0; i < weights.size(); ++i)
            weights[i] = .015 * sin(i * .17 + 1);
        vector<Ciphertext> pool;
        resnet20_execution::set_optimized(false);
        multiplexed_convolution(source, reference, co, stride, 3, 3, weights, variance, gain, 1e-5,
                                encoder, encryptor, *evaluator, keys, pool);
        resnet20_execution::set_optimized(true);
        auto expected = plain_convolution(input, co, stride, 3, 3, weights, variance, gain, 1e-5);
        auto baseline = decode(reference);
        for (int repeat = 0; repeat < 2; ++repeat)
        {
            multiplexed_convolution(source, fast, co, stride, 3, 3, weights, variance, gain, 1e-5,
                                    encoder, encryptor, *evaluator, keys, pool);
            auto result = decode(fast);
            double diff = 0, oracle = 0;
            for (int c = 0; c < co; ++c)
                for (int y = 0; y < fast.h(); ++y)
                    for (int x = 0; x < fast.w(); ++x)
                    {
                        size_t pos = at(fast.k(), fast.h(), fast.w(), c, y, x);
                        if (!isfinite(result[pos].real()) || !isfinite(result[pos].imag()))
                            throw runtime_error("nonfinite fast conv");
                        diff = max(diff, abs(result[pos] - baseline[pos]));
                        oracle =
                            max(oracle,
                                abs(result[pos].real() -
                                    expected.values[c * fast.h() * fast.w() + y * fast.w() + x]));
                    }
            cout << "conv k=" << k << " ci=" << ci << " co=" << co << " stride=" << stride
                 << " repeat=" << repeat << " diff=" << diff << " oracle=" << oracle
                 << " level=" << fast.cipher().level() << endl;
            if (diff > 1e-3 || oracle > 1e-3 || fast.cipher().level() != 2)
                throw runtime_error("fast convolution mismatch");
        }
    }
    // A separate FC oracle checks the BSGS rotation signs and wrapped diagonals.
    vector<double> slots(encoder.slot_count()), weights(640), bias(10);
    for (int i = 0; i < 64; ++i)
        slots[i] = .1 * sin(i + .5);
    for (int i = 0; i < 640; ++i)
        weights[i] = .1 * cos(i * .17);
    for (int i = 0; i < 10; ++i)
        bias[i] = .01 * i;
    Plaintext plain;
    encoder.encode(slots,context.crt_context()->parms_id_map().at(3),exp2(trident::resnet20_dnum4::application_scale_bits),plain);
    Ciphertext encrypted;
    encryptor.encrypt(plain, encrypted);
        evaluator->drop_modulus(encrypted,encrypted,3);
    TensorCipher source(logn, 1, 1, 1, 64, 64, 1, encrypted), fast, reference;
    resnet20_execution::set_optimized(false);
    matrix_multiplication(source, reference, weights, bias, 10, 64, *evaluator, keys, encoder);
    resnet20_execution::set_optimized(true);
    for (int repeat = 0; repeat < 2; ++repeat)
    {
        matrix_multiplication(source, fast, weights, bias, 10, 64, *evaluator, keys, encoder);
        auto r = decode(fast), b = decode(reference);
        double error = 0, diff = 0;
        for (int i = 0; i < 10; ++i)
        {
            double expected = bias[i];
            for (int j = 0; j < 64; ++j)
                expected += weights[i * 64 + j] * slots[j];
            error = max(error, abs(r[i].real() - expected));
            diff = max(diff, abs(r[i] - b[i]));
        }
        cout << "fc repeat=" << repeat << " oracle=" << error << " diff=" << diff << endl;
        if (error > 1e-3 || diff > 1e-3 || fast.cipher().level() != 2)
            throw runtime_error("fast FC mismatch");
    }
    cout << "PASS" << endl;
}
catch (const exception &e)
{
    cerr << e.what() << endl;
    return 1;
}
