#include "functional_relu.h"
#include "functional_options.h"
#include "infer_runtime.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>

using namespace poseidon;
namespace fs = std::filesystem;
namespace {
void require(bool ok, const std::string &message)
{
    if (!ok) throw std::runtime_error(message);
}
template<class F> void rejected(F &&function, const char *message)
{
    bool failed = false;
    try { function(); } catch (const std::exception &) { failed = true; }
    require(failed, message);
}
}

int main(int argc, char **argv) try
{
    std::cout << std::unitbuf;
    if (argc < 2) throw std::invalid_argument("Usage: PROFILE [LOG_N=10] [SITE_COUNT=17|4]");
    const int log_n = argc > 2 ? std::stoi(argv[2]) : 10;
    const int count = argc > 3 ? std::stoi(argv[3]) : 17;
    if (log_n < 8 || log_n > 16 || (count != 17 && count != 4))
        throw std::invalid_argument("invalid component test arguments");
    auto plan = functional_poseidon_plan(4, 31);
    auto config = default_relu_config(plan);
    load_functional_profile(config, argv[1]);
    require(config.functional_profile->sites.size() == 17, "profile is incomplete");
    rejected([&] { configured_relu_plain(0, config); }, "anonymous profile reference accepted");
    rejected([&] { relu_config_for_site(config, "wrong.site"); }, "unknown site accepted");
    for (const auto &site : config.functional_profile->sites)
    {
        const auto selected = relu_config_for_site(config, site.name);
        for (double fraction : {-1.0, -0.1, 0.0, 0.1, 1.0})
            require(std::abs(configured_relu_plain(fraction * site.bound, selected) -
                site.fit->evaluate(fraction * site.bound, site.bound)) < 1e-14,
                "plaintext selected the wrong activation parameters");
        rejected([&] { configured_relu_plain(site.bound * 1.001, selected); }, "out-of-bound input accepted");
    }
    ResNet18RunOptions options;
    std::string flag = "--functional-profile=" + std::string(argv[1]);
    int index = 0;
    require(consume_functional_option(flag, index, 0, nullptr, options) && options.functional_relu,
            "profile CLI did not enable the backend");
    options.functional_degree = 15;
    rejected([&] { validate_functional_options(options); }, "D15/profile combination accepted");
    options.functional_degree = 31;
    options.functional_bound = 0.5;
    rejected([&] { validate_functional_options(options); }, "global bound/profile combination accepted");

    const auto temporary = fs::temp_directory_path() / ("resnet18-profile-" + std::to_string(
        std::chrono::steady_clock::now().time_since_epoch().count()));
    fs::create_directories(temporary);
    struct Cleanup { fs::path path; ~Cleanup() { std::error_code ec; fs::remove_all(path, ec); } } cleanup{temporary};
    for (const auto &kind : {"missing", "duplicate", "unknown", "bad-bound", "wrong-degree"})
    {
        const auto file = temporary / (std::string(kind) + ".txt");
        std::ofstream out(file);
        out << "RESNET18_D31_PROFILE_V1\n";
        for (std::size_t i = 0; i < 17; ++i)
        {
            const auto &site = config.functional_profile->sites[i];
            if (kind == std::string("missing") && i == 16) continue;
            const auto name = kind == std::string("unknown") && i == 0 ? "unknown" : site.name;
            const auto bound = kind == std::string("bad-bound") && i == 0 ? -1 : site.bound;
            const auto coefficients = kind == std::string("wrong-degree") && i == 0
                ? resnet18_root().parent_path() / "resnet20/functional_params/relu_d15.txt" : site.coefficient_path;
            out << name << ' ' << std::setprecision(17) << bound << ' ' << std::quoted(coefficients.string()) << '\n';
            if (kind == std::string("duplicate") && i == 0)
                out << name << ' ' << bound << ' ' << std::quoted(coefficients.string()) << '\n';
        }
        out.close();
        rejected([&] { FunctionalReluProfile::load(file); }, "invalid profile accepted");
    }

    plan.logN = log_n; // Small-ring checks verify arithmetic, not security.
    plan.log_slots = log_n - 1;
    auto runtime = make_poseidon_runtime(plan, false);
    ResNet18FunctionalRelu activation(runtime.context, plan.functional_plan, *config.functional_fit,
        resnet18_root().parent_path() / "resnet20/functional_params/carrier_k12_d31.txt", 2,
        config.functional_profile);
    KeyGenerator keys(runtime.context, runtime.secret_key);
    keys.create_relin_keys(runtime.relin_keys);
    keys.create_galois_keys(activation.rotations(), runtime.galois_keys);
    rejected([&] { activation.evaluate({}, runtime.relin_keys, runtime.galois_keys); }, "anonymous profile execution accepted");
    rejected([&] { activation.evaluate_site("bad", {}, runtime.relin_keys, runtime.galois_keys); }, "unknown encrypted site accepted");
    std::vector<int> positions;
    if (count == 4) positions = {0, 1, 13, 16};
    else for (int i = 0; i < 17; ++i) positions.push_back(i);
    positions.push_back(positions.back()); // Cache hit.
    positions.push_back(1); // Previously evicted target must be reconstructed correctly.
    double maximum_error = 0;
    for (int position : positions)
    {
        const auto &site = config.functional_profile->sites[position];
        std::vector<std::vector<double>> values(2, std::vector<double>(runtime.slot_count));
        std::vector<Ciphertext> input(2);
        for (std::size_t p = 0; p < input.size(); ++p)
        {
            for (std::size_t i = 0; i < values[p].size(); ++i)
                values[p][i] = i % 4 == 0 ? 0 : site.bound * (-0.9 + 1.8 * i / (values[p].size() - 1));
            values[p][1] = -site.bound;
            values[p][2] = site.bound;
            Plaintext plain;
            runtime.encoder.encode(values[p], runtime.scale, plain);
            runtime.encryptor.encrypt(plain, input[p]);
            runtime.evaluator->drop_modulus(input[p], input[p], 6);
            runtime.evaluator->multiply_const(input[p], 1.0, runtime.scale, input[p], runtime.encoder);
            runtime.evaluator->rescale(input[p], input[p]);
            runtime.evaluator->drop_modulus(input[p], input[p], 3);
        }
        const auto output = activation.evaluate_site(site.name, input, runtime.relin_keys, runtime.galois_keys);
        double error = 0;
        for (std::size_t p = 0; p < output.size(); ++p)
        {
            require(output[p].level() == 6 && std::abs(output[p].scale() / runtime.scale - 1) < 1e-4,
                    "profile changed the output level/scale contract");
            Plaintext plain;
            runtime.decryptor.decrypt(output[p], plain);
            std::vector<std::complex<double>> decoded;
            runtime.encoder.decode(plain, decoded);
            for (std::size_t i = 0; i < decoded.size(); ++i)
            {
                require(std::isfinite(decoded[i].real()) && std::isfinite(decoded[i].imag()), "nonfinite profile output");
                error = std::max(error, std::abs(decoded[i] - site.fit->evaluate(values[p][i], site.bound)));
            }
        }
        maximum_error = std::max(maximum_error, error);
        std::cout << "site=" << site.name << " bound=" << site.bound << " output_level=6 max_error=" << error << '\n';
        require(error < 1e-5 * std::max(1.0, site.bound), "profile ciphertext/plaintext mismatch");
    }
    std::cout << "PASS logN=" << log_n << " tested_sites=" << positions.size()
              << " maximum_error=" << maximum_error << '\n';
    return 0;
}
catch (const std::exception &error)
{
    std::cerr << "FAIL: " << error.what() << '\n';
    return 1;
}
