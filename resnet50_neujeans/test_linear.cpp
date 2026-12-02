#include "conv_s2c.h"
#include "poseidon/decryptor.h"
#include "poseidon/encryptor.h"
#include "poseidon/factory/poseidon_factory.h"
#include "poseidon/keygenerator.h"
#include <algorithm>
#include <cmath>
#include <iostream>
#include <set>

using namespace poseidon;
using namespace trident::neujeans50;
using Complex = std::complex<double>;
void require(bool ok, const char *message) {
    if (!ok)
        throw std::runtime_error(message);
}
void inverse(std::vector<Complex> &x) {
    for (std::size_t m = x.size(); m >= 2; m /= 2) {
        unsigned p = 1;
        for (std::size_t j = 0; j < m / 2; ++j) {
            auto root = std::polar(1., 2 * std::acos(-1.) * p / (4 * m));
            for (std::size_t a = 0; a < x.size(); a += m) {
                auto u = x[a + j], v = x[a + j + m / 2];
                x[a + j] = (u + v) * .5;
                x[a + j + m / 2] = (u - v) * .5 / root;
            }
            p = (p * 5) & (4 * m - 1);
        }
    }
}
std::vector<double> reference(const std::vector<double> &input, const Layout &l,
                              const ConvSpec &s) {
    std::vector<double> out(s.output_channels * l.h * l.h);
    const int radius = s.kernel / 2;
    for (unsigned o = 0; o < s.output_channels; ++o)
        for (unsigned y = 0; y < l.h; ++y)
            for (unsigned x = 0; x < l.h; ++x) {
                auto &v = out[(o * l.h + y) * l.h + x];
                v = s.bias[o];
                for (unsigned i = 0; i < s.input_channels; ++i)
                    for (unsigned ky = 0; ky < s.kernel; ++ky)
                        for (unsigned kx = 0; kx < s.kernel; ++kx) {
                            int yy = int(y) + ky - radius, xx = int(x) + kx - radius;
                            if (yy < 0 || xx < 0 || yy >= int(l.h) || xx >= int(l.h))
                                continue;
                            v += input[(i * l.h + yy) * l.h + xx] *
                                 s.weights[(std::size_t(o) * s.input_channels + i) * s.kernel *
                                               s.kernel +
                                           ky * s.kernel + kx];
                        }
            }
    return out;
}
int main(int argc, char **argv) try {
    std::cout << std::unitbuf;
    const unsigned logn = argc > 1 ? std::stoul(argv[1]) : 10;
    const bool production = argc > 2;
    ParametersLiteral params(CKKS, logn, logn - 1, 40, 0, 0, 0, {}, {},
                             logn == 15 ? sec_level_type::tc128 : sec_level_type::none);
    params.set_log_modulus(trident::resnet50_868::q_bits(), trident::resnet50_868::p_bits());
    PoseidonFactory::get_instance()->set_device_type(DEVICE_SOFTWARE);
    PoseidonContext context(params, false);
    CKKSEncoder encoder(context);
    KeyGenerator keys(context, sample_main_ternary_key(context));
    PublicKey pk;
    keys.create_public_key(pk);
    Encryptor encryptor(context, pk);
    Decryptor decryptor(context, keys.secret_key());
    Layout layout(logn, 7);
    const unsigned c = layout.channels_per_cipher;
    const unsigned ci = production ? 512 : c + 1, co = production ? 2048 : 2 * c + 1;
    auto evaluator = PoseidonFactory::get_instance()->create_ckks_evaluator(context);
    for (unsigned kernel : {1u, 3u}) {
        ConvSpec spec{ci, co, kernel, std::vector<double>(std::size_t(ci) * co * kernel * kernel),
                      std::vector<double>(co)};
        for (std::size_t j = 0; j < spec.weights.size(); ++j)
            spec.weights[j] = .04 * std::cos(j * .17 + 1) / std::sqrt(ci);
        // A bias-only final pack catches repeated-bias errors and zero tails.
        if (!production)
            std::fill(spec.weights.begin() + std::size_t(2 * c) * ci * kernel * kernel,
                      spec.weights.end(), 0.);
        for (unsigned j = 0; j < co; ++j)
            spec.bias[j] = .0007 * std::cos(j + .3);
        ConvS2C op(context, encoder, layout, spec, .35, 1.2, 2, 0, 1, .28, .9);
        auto rotations = op.rotations();
        GaloisKeys gk;
        keys.create_galois_keys(rotations, gk);
        std::vector<double> input(ci * 49);
        for (unsigned j = 0; j < input.size(); ++j)
            input[j] = .02 * std::sin(j * .31 + 1);
        input.front() = .07;
        input.back() = -.06;
        std::vector<Ciphertext> encrypted(op.input_packs());
        for (unsigned p = 0; p < encrypted.size(); ++p) {
            const unsigned count = std::min(c, ci - p * c);
            auto slots = layout.pack(std::vector<double>(input.begin() + p * c * 49,
                                                         input.begin() + (p * c + count) * 49),
                                     count);
            const auto valid = layout.mask(count);
            for (unsigned j = 0; j < slots.size(); ++j)
                if (!valid[j])
                    slots[j] = .19;
            Plaintext pt;
            encoder.encode(slots, context.crt_context()->parms_id_map().at(3), params.scale(), pt);
            encryptor.encrypt(pt, encrypted[p]);
        }
        unsigned l2 = 0, l1 = 0, l0 = 0;
        std::vector<Ciphertext> residual;
        auto output =
            op.evaluate(encrypted, gk, &residual, [&](const std::string &, const Ciphertext &ct) {
                if (ct.level() == 2)
                    ++l2;
                else if (ct.level() == 1)
                    ++l1;
                else if (ct.level() == 0)
                    ++l0;
                else
                    require(false, "unexpected level");
            });
        require(l2 == op.input_packs() && l1 == op.input_packs() && l0 > 0,
                "three-level observer mismatch");
        auto expected = reference(input, layout, spec);
        double error = 0, residual_error = 0;
        auto decode = [&](const Ciphertext &ct) {
            Plaintext pt;
            decryptor.decrypt(ct, pt);
            std::vector<Complex> v;
            encoder.decode(pt, v);
            inverse(v);
            return v;
        };
        for (unsigned p = 0; p < output.size(); ++p) {
            require(output[p].level() == 0, "convolution did not end at q0");
            auto actual = decode(output[p]);
            const unsigned count = std::min(c, co - p * c);
            for (unsigned ch = 0; ch < count; ++ch)
                for (unsigned y = 0; y < 7; ++y)
                    for (unsigned x = 0; x < 7; ++x)
                        error = std::max(error, std::abs(actual[layout.slot(ch, y, x)] / op.gain() -
                                                         expected[((p * c + ch) * 7 + y) * 7 + x]));
        }
        const double residual_gain = double(params.q().front().value()) / params.scale() * .28 / .9;
        for (unsigned p = 0; p < residual.size(); ++p) {
            auto actual = decode(residual[p]);
            const unsigned count = std::min(c, ci - p * c);
            for (unsigned ch = 0; ch < count; ++ch)
                for (unsigned y = 0; y < 7; ++y)
                    for (unsigned x = 0; x < 7; ++x)
                        residual_error = std::max(
                            residual_error, std::abs(actual[layout.slot(ch, y, x)] / residual_gain -
                                                     input[((p * c + ch) * 7 + y) * 7 + x]));
        }
        require(error < 1e-3 && residual_error < 1e-3,
                "multi-pack convolution/residual oracle failed");
        auto invalid = encrypted;
        evaluator->drop_modulus(invalid[0], invalid[0], 2);
        bool rejected = false;
        try {
            op.evaluate(invalid, gk);
        } catch (const std::invalid_argument &) {
            rejected = true;
        }
        require(rejected, "invalid convolution input level accepted");
        std::cout << "PASS N=" << params.degree() << " kernel=" << kernel << " channels=" << ci
                  << "->" << co << " packs=" << op.input_packs() << "->" << op.output_packs()
                  << " depth=3 error=" << error << " residual_error=" << residual_error << '\n';
    }
} catch (const std::exception &e) {
    std::cerr << "FAIL " << e.what() << '\n';
    return 1;
}
