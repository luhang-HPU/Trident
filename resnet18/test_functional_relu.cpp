#include "functional_relu.h"
#include "infer_runtime.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <iostream>
#include <numeric>
#include <random>
#include <stdexcept>

using namespace poseidon;

namespace {
void require(bool ok, const char *message) {
    if (!ok) throw std::runtime_error(message);
}
}

int main(int argc, char **argv) try {
    std::cout << std::unitbuf;
    const int log_n = argc > 1 ? std::stoi(argv[1]) : 10;
    const unsigned degree = argc > 2 ? std::stoul(argv[2]) : 31;
    const unsigned cycles = argc > 3 ? std::stoul(argv[3]) : 2;
    const std::size_t requested_dnum = argc > 4 ? std::stoul(argv[4]) : 4;
    if (log_n < 8 || log_n > 16 || cycles == 0 || cycles > 17)
        throw std::invalid_argument("invalid component test arguments");
    for (std::size_t dnum : {3, 4}) {
        const auto candidate = functional_poseidon_plan(dnum, degree, 0.75);
        require(candidate.logN == 16 && candidate.compute_prime_count == 6 &&
            candidate.logq_chain.size() == (degree == 15 ? 21 : 22), "functional plan mismatch");
        const auto p = logp_chain(candidate.logq_chain.size(), dnum);
        require((candidate.logq_chain.size() + p.size()-1)/p.size() == dnum, "hybrid key decomposition mismatch");
        require(default_poseidon_plan(dnum).logq_chain.size() == 35 &&
            default_poseidon_plan(dnum, true).logq_chain.size() == 31, "legacy chains changed");
    }
    auto plan = functional_poseidon_plan(requested_dnum, degree, 0.75);
    plan.logN = log_n; // Small-ring CTest checks arithmetic, not security.
    plan.log_slots = log_n - 1;
    const auto fit = default_relu_config(plan);
    auto runtime = make_poseidon_runtime(plan, false);
    const auto root = resnet18_root().parent_path() / "resnet20/functional_params";
    ResNet18FunctionalRelu activation(runtime.context, plan.functional_plan,
        *fit.functional_fit, root / "carrier_k12_d31.txt", 2);
    KeyGenerator keys(runtime.context, runtime.secret_key);
    keys.create_relin_keys(runtime.relin_keys);
    keys.create_galois_keys(activation.rotations(), runtime.galois_keys);
    std::vector<std::vector<double>> reference(2, std::vector<double>(runtime.slot_count));
    std::vector<Ciphertext> input(2);
    for (std::size_t p = 0; p < input.size(); ++p) {
        auto &values = reference[p];
        for (std::size_t i = 0; i < values.size(); ++i)
            values[i] = i % 4 == 0 ? 0 : (0.9 * plan.functional_plan.bound *
                (-1.0 + 2.0*i/(values.size()-1)));
        values[1] = -plan.functional_plan.bound;
        values[2] = plan.functional_plan.bound;
        std::mt19937 random(1339 + p);
        std::shuffle(values.begin(), values.end(), random);
        Plaintext plain;
        runtime.encoder.encode(values, runtime.scale, plain);
        runtime.encryptor.encrypt(plain, input[p]);
        runtime.evaluator->drop_modulus(input[p], input[p], 6);
    }
    // Batch validation must reject insufficient alignment budget, before DFT.
    auto invalid = input;
    runtime.evaluator->drop_modulus(invalid.back(), invalid.back(), 2);
    invalid.back().scale() *= 1.0001;
    bool rejected = false;
    try { (void)activation.evaluate(invalid, runtime.relin_keys, runtime.galois_keys); }
    catch (const std::invalid_argument &) { rejected = true; }
    require(rejected, "insufficient scale-alignment budget accepted");
    require(activation.evaluate({}, runtime.relin_keys, runtime.galois_keys).empty(), "empty batch failed");
    for (unsigned cycle = 0; cycle < cycles; ++cycle) {
        // Exercise the worst early path: pool (1) + compact convolution (2).
        // Real rescaling induces the same scale drift as ResNet18 operators.
        // First preserve the full approximation interval, including endpoints;
        // later contract the composed fit back inside its declared bound.
        const double coefficient = cycle == 0 ? 1.0 : 0.8;
        for (std::size_t p = 0; p < input.size(); ++p) {
            for (unsigned step = 0; step < 3; ++step) {
                runtime.evaluator->multiply_const(input[p], coefficient, runtime.scale, input[p], runtime.encoder);
                runtime.evaluator->rescale(input[p], input[p]);
                for (auto &x : reference[p]) x *= coefficient;
            }
            require(input[p].level() == 3 && input[p].scale() != runtime.scale, "scale drift fixture failed");
        }
        const auto start = std::chrono::steady_clock::now();
        input = activation.evaluate(input, runtime.relin_keys, runtime.galois_keys);
        double error = 0;
        for (std::size_t p = 0; p < input.size(); ++p) {
            require(input[p].level() == 6 && std::abs(input[p].scale()/runtime.scale-1) < 1e-4,
                "functional output contract failed");
            Plaintext plain;
            runtime.decryptor.decrypt(input[p], plain);
            std::vector<std::complex<double>> decoded;
            runtime.encoder.decode(plain, decoded);
            for (std::size_t i = 0; i < decoded.size(); ++i) {
                reference[p][i] = configured_relu_plain(reference[p][i], fit);
                require(std::isfinite(decoded[i].real()) && std::isfinite(decoded[i].imag()), "nonfinite functional output");
                error = std::max(error, std::abs(decoded[i] - reference[p][i]));
            }
        }
        std::cout << "cycle=" << cycle << " logN=" << log_n << " degree=" << degree
            << " Q=" << plan.logq_chain.size() << " P=" << runtime.context.parameters_literal()->p().size()
            << " dnum=" << plan.dnum
            << " packs=2 workers=2 input_level=3 output_level=6 max_error=" << error
            << " seconds=" << std::chrono::duration<double>(std::chrono::steady_clock::now()-start).count() << '\n';
        require(error < std::max(1e-6, plan.functional_plan.bound * fit.functional_fit->sampled_error * 0.1),
            "functional error versus frozen reference exceeded tolerance");
    }
    std::cout << "PASS\n";
    return 0;
} catch (const std::exception &error) {
    std::cerr << "FAIL: " << error.what() << '\n';
    return 1;
}
