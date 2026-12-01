#include "he/compact_native.h"
#include "he/encrypted_ops.h"
#include "model/qwen_config.h"
#include "poseidon/util/json.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <complex>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <numeric>
#include <random>
#include <sstream>
#include <stdexcept>

namespace
{
using Json = nlohmann::json;
using Clock = std::chrono::steady_clock;
using namespace qwen;
using namespace qwen::he;

// Stable independent FP64 oracle, including large negative values.
double exact_silu(double x)
{
    if (x >= 0) return x / (1 + std::exp(-x));
    const double exponential = std::exp(x);
    return x * exponential / (1 + exponential);
}
double elapsed_ms(Clock::time_point start)
{
    return std::chrono::duration<double, std::milli>(Clock::now() - start).count();
}
std::vector<std::complex<double>> decode(const poseidon::Ciphertext &cipher, HeRuntime &runtime)
{
    poseidon::Plaintext plain;
    runtime.decryptor.decrypt(cipher, plain);
    std::vector<std::complex<double>> values;
    runtime.encoder.decode(plain, values);
    return values;
}
std::vector<std::complex<double>> decode_tensor(const EncryptedTensor &tensor, HeRuntime &runtime)
{
    if (tensor.layout().tokens != 1) throw std::runtime_error("accuracy expects one token");
    std::vector<std::complex<double>> result;
    for (const auto &cipher : tensor.ciphertexts())
    {
        auto values = decode(cipher, runtime);
        const auto count = std::min(tensor.layout().token_stride, tensor.layout().features - result.size());
        result.insert(result.end(), values.begin(), values.begin() + count);
    }
    return result;
}
std::vector<std::complex<double>> as_complex(const std::vector<double> &input)
{
    return {input.begin(), input.end()};
}
Json metrics(const std::vector<double> &x, const std::vector<double> &expected,
             const std::vector<std::complex<double>> &actual)
{
    if (x.empty() || expected.size() != x.size() || actual.size() != x.size())
        throw std::runtime_error("accuracy metric shape mismatch");
    double maximum = -1, square_sum = 0, reference_square_sum = 0, bias = 0;
    double imaginary = 0, complex_error = 0, relative = 0;
    std::size_t worst = 0, relative_count = 0;
    std::vector<double> errors;
    for (std::size_t i = 0; i < x.size(); ++i)
    {
        const double delta = actual[i].real() - expected[i];
        const double error = std::abs(delta);
        if (!std::isfinite(x[i]) || !std::isfinite(expected[i]) ||
            !std::isfinite(actual[i].real()) || !std::isfinite(actual[i].imag()))
            throw std::runtime_error("nonfinite accuracy sample");
        if (error > maximum) { maximum = error; worst = i; }
        square_sum += delta * delta;
        reference_square_sum += expected[i] * expected[i];
        bias += delta;
        imaginary = std::max(imaginary, std::abs(actual[i].imag()));
        complex_error = std::max(complex_error, std::abs(actual[i] - expected[i]));
        if (std::abs(expected[i]) >= .01)
        {
            relative = std::max(relative, error / std::abs(expected[i]));
            ++relative_count;
        }
        errors.push_back(error);
    }
    std::sort(errors.begin(), errors.end());
    auto quantile = [&](double p) { return errors.at(std::max<std::size_t>(1, std::ceil(p * errors.size())) - 1); };
    return {{"count", x.size()}, {"max_abs", maximum}, {"rmse", std::sqrt(square_sum / x.size())},
        {"mean_signed_error", bias / x.size()}, {"p50_abs", quantile(.5)},
        {"p95_abs", quantile(.95)}, {"p99_abs", quantile(.99)},
        {"max_imaginary", imaginary}, {"max_complex_abs", complex_error},
        {"normalized_rmse", reference_square_sum ? Json(std::sqrt(square_sum / reference_square_sum)) : Json(nullptr)},
        {"max_relative_for_abs_reference_ge_0_01", relative}, {"relative_sample_count", relative_count},
        {"worst", {{"index", worst}, {"x", x[worst]}, {"expected", expected[worst]},
                   {"actual_real", actual[worst].real()}, {"actual_imag", actual[worst].imag()}}}};
}
void save(const std::filesystem::path &path, const Json &report)
{
    auto temporary = path;
    temporary += ".tmp";
    std::ofstream stream(temporary);
    stream << report.dump(2) << '\n';
    stream.close();
    if (!stream) throw std::runtime_error("cannot save accuracy report");
    std::filesystem::rename(temporary, path);
}
void write_samples(const std::filesystem::path &path, const std::vector<double> &input,
                   const std::vector<double> &exact, const std::vector<double> &fit,
                   const std::vector<std::complex<double>> &actual)
{
    std::ofstream stream(path);
    stream << "index,x,exact_silu,frozen_model,he_real,he_imag,total_abs_error,he_model_abs_error\n" << std::setprecision(17);
    for (std::size_t i = 0; i < input.size(); ++i)
        stream << i << ',' << input[i] << ',' << exact[i] << ',' << fit[i] << ',' << actual[i].real()
               << ',' << actual[i].imag() << ',' << std::abs(actual[i].real() - exact[i])
               << ',' << std::abs(actual[i].real() - fit[i]) << '\n';
    if (!stream) throw std::runtime_error("cannot save accuracy samples");
}
Tensor read_trace(const std::filesystem::path &directory, const std::string &name, std::size_t width)
{
    const auto file = directory / (name + ".f64");
    if (std::filesystem::file_size(file) != width * sizeof(double))
        throw std::runtime_error("incorrect trace tensor size: " + name);
    Tensor tensor({1, width});
    std::ifstream stream(file, std::ios::binary);
    stream.read(reinterpret_cast<char *>(tensor.data().data()), width * sizeof(double));
    if (!stream) throw std::runtime_error("cannot read exact gate trace");
    return tensor;
}
std::vector<double> grid(double bound, std::size_t slots)
{
    std::vector<double> input(slots);
    const std::size_t broad = slots / 2, negative = slots / 4;
    for (std::size_t i = 0; i < broad; ++i) input[i] = bound * (-1 + 2.0 * i / (broad - 1));
    for (std::size_t i = 0; i < negative; ++i) input[broad + i] = -std::min(bound, 4.) * i / (negative - 1);
    for (std::size_t i = broad + negative; i < slots; ++i)
        input[i] = .1 * (static_cast<double>(i - broad - negative) / (slots - broad - negative - 1) - .5);
    const std::vector<double> special{0, -1e-12, 1e-12, -1e-8, 1e-8, -1e-4, 1e-4,
        -.01, .01, -.1, .1, -1.2784645427610738, -bound, bound,
        std::nextafter(-bound, 0.), std::nextafter(bound, 0.), -.5 * bound, .5 * bound};
    std::copy(special.begin(), special.end(), input.begin());
    std::mt19937 generator(20261125);
    std::shuffle(input.begin(), input.end(), generator);
    return input;
}
std::string public_key_fingerprint(HeRuntime &runtime)
{
    std::ostringstream stream;
    runtime.public_key.save(stream, poseidon::compr_mode_type::none);
    std::uint64_t hash = 14695981039346656037ULL;
    for (unsigned char byte : stream.str()) { hash ^= byte; hash *= 1099511628211ULL; }
    std::ostringstream result;
    result << std::hex << hash;
    return result.str(); // Public-key identifier only, not a security hash.
}
}

int main(int argc, char **argv)
{
    Json report = {{"format", "QWEN_SILU_ACCURACY_V1"}, {"status", "initializing"}, {"cases", Json::array()}};
    std::filesystem::path directory, output;
    try
    {
        std::cout << std::unitbuf << std::setprecision(10);
        unsigned shard = 0, shards = 1, log_n = 15;
        std::size_t case_limit = 0;
        for (int i = 1; i < argc; ++i)
        {
            const std::string option = argv[i];
            if (i + 1 == argc) throw std::invalid_argument("missing option value");
            const std::string value = argv[++i];
            if (option == "--profiles") directory = value;
            else if (option == "--output") output = value;
            else if (option == "--shard") shard = std::stoul(value);
            else if (option == "--shards") shards = std::stoul(value);
            else if (option == "--log-n") log_n = std::stoul(value);
            else if (option == "--case-limit") case_limit = std::stoull(value);
            else throw std::invalid_argument("unknown accuracy option: " + option);
        }
        if (directory.empty() || output.empty() || !shards || shard >= shards)
            throw std::invalid_argument("profiles/output and valid shard indices required");
        std::filesystem::create_directories(output);
        if (std::filesystem::exists(output / "results.json"))
            throw std::invalid_argument("use a new accuracy output directory");
        std::ifstream manifest_stream(directory / "network.json");
        const auto manifest = Json::parse(manifest_stream);
        const auto config = load_qwen_config(std::filesystem::path(manifest.at("model").get<std::string>()) / "config.json");
        const auto profiles = load_compact_profiles(directory, config);
        report["shard"] = shard;
        report["shards"] = shards;
        report["checkpoint_sha256"] = manifest.at("checkpoint_sha256");
        report["input_ids"] = manifest.at("input_ids");
        report["scope"] = "isolated native SiLU kernel and production activation adapter; fresh encrypted exact gate traces; no upstream network error";
        report["tail_scope"] = "official cases use frozen public feature tails; positive tail copied homomorphically, negative tail zeroed; grids have no tails";
        report["timing_scope"] = "diagnostic only; independent key trials may execute concurrently";
        report["reference"] = "stable FP64 x/(1+exp(-x)); sampled empirical errors, not certified bounds";
        report["absolute_accuracy_target"] = 1e-5;
        const auto start = Clock::now();
        auto runtime = make_he_runtime(functional_silu_he_config(profiles.layers.front().silu, log_n));
        report["runtime_init_ms"] = elapsed_ms(start);
        report["public_key_fingerprint_fnv64"] = public_key_fingerprint(runtime);
        report["N"] = std::size_t(1) << log_n;
        report["slots"] = runtime.config().slot_count();
        report["scale_bits"] = runtime.config().log_scale;
        report["guard_first_slot"] = profiles.layers.front().silu.plan.guard_first_slot;
        report["hamming_weight"] = runtime.config().hamming_weight;
        report["Q_chain"] = runtime.config().log_q;
        report["P_chain"] = runtime.config().log_p;
        unsigned q_bits = 0, p_bits = 0;
        for (const auto &q : runtime.context.parameters_literal()->q()) q_bits += q.bit_count();
        for (const auto &p : runtime.context.parameters_literal()->p()) p_bits += p.bit_count();
        const auto &cfg = profiles.layers.front().silu;
        if (q_bits + p_bits != cfg.total_modulus_bits() || runtime.mock_silu())
            throw std::runtime_error("accuracy parameters differ from declared native SiLU plan");
        report["Q_bits"] = q_bits;
        report["P_bits"] = p_bits;
        report["QP_bits"] = q_bits + p_bits;
        report["parameter_variant"] = cfg.compact_871 ? "compact871" : "baseline";
        report["full_level_dnum"] = (runtime.config().log_q.size() + runtime.config().log_p.size() - 1) / runtime.config().log_p.size();
        report["status"] = "running";
        save(output / "results.json", report);
        auto record = [&](Json entry) {
            std::cout << "case=" << entry.at("name") << " total_max_abs=" << entry.at("total_error").at("max_abs")
                      << " he_vs_frozen_max_abs=" << entry.at("he_vs_frozen").at("max_abs") << '\n';
            report["cases"].push_back(std::move(entry));
            report["native_bootstrap_calls"] = runtime.native_silu_bootstrap_count();
            save(output / "results.json", report);
        };
        auto limited = [&] { return case_limit && report["cases"].size() >= case_limit; };

        std::map<double, const FunctionalSiluConfig *> unique;
        for (const auto &layer : profiles.layers) unique.emplace(layer.silu.profile.bound, &layer.silu);
        std::vector<double> bounds;
        for (const auto &[bound, unused] : unique) bounds.push_back(bound);
        // These three profiles are checked with every independent key; other
        // profiles and all 24 real layers are distributed across processes.
        std::stable_sort(bounds.begin(), bounds.end(), [](double a, double b) {
            auto priority = [](double x) { return x == 8 || x == 11 || x == 17 ? 0 : 1; };
            return priority(a) < priority(b);
        });
        for (std::size_t ordinal = 0; ordinal < bounds.size() && !limited(); ++ordinal)
        {
            const double bound = bounds[ordinal];
            if (ordinal % shards != shard && bound != 8 && bound != 11 && bound != 17) continue;
            const auto &functional = *unique.at(bound);
            const auto &profile = functional.profile;
            const auto input = grid(bound, runtime.config().slot_count());
            std::vector<double> exact(input.size()), fit(input.size());
            for (std::size_t i = 0; i < input.size(); ++i)
            {
                exact[i] = exact_silu(input[i]);
                fit[i] = profile.evaluate(input[i]);
            }
            const std::string name = "grid_B" + std::to_string(static_cast<unsigned>(bound));
            std::cout << "case=" << name << " event=start N=" << (std::size_t(1) << log_n) << " QP_bits=880\n";
            auto cipher = encrypt_slots(input, runtime);
            runtime.evaluator->drop_modulus(cipher, cipher, 2);
            const auto encoded_input = decode(cipher, runtime);
            auto &prepared = runtime.prepared_silu_bootstrap(profile, functional.plan);
            Json carrier = Json::object();
            const auto evaluation_start = Clock::now();
            poseidon::Ciphertext result;
            prepared.evaluate(cipher, result, *runtime.evaluator, runtime.relin_keys, runtime.galois_keys,
                [&](const std::string &stage, const poseidon::Ciphertext &value) {
                    if (stage != "cts" && stage != "periodic") return;
                    const auto values = decode(value, runtime);
                    double maximum = 0, input_maximum = 0;
                    for (std::size_t i = 0; i < input.size(); ++i)
                    {
                        const auto slot = functional.plan.guard_first_slot
                            ? (i + input.size() - 1) % input.size() : i;
                        const double phase = profile.phase * input[slot] / profile.bound;
                        const double delta = 12 * values[i].real() - phase;
                        const double error = stage == "cts" ? std::abs(delta - std::round(delta))
                            : std::abs(values[i] - std::exp(std::complex<double>(0, 2 * std::acos(-1.) * phase)));
                        if (!std::isfinite(error)) throw std::runtime_error("nonfinite carrier output");
                        maximum = std::max(maximum, error);
                        input_maximum = std::max(input_maximum, std::abs(values[i]));
                    }
                    carrier[stage] = {{"max_semantic_error", maximum}, {"max_magnitude", input_maximum}};
                });
            const double evaluation_ms = elapsed_ms(evaluation_start);
            runtime.record_native_silu_bootstrap();
            if (result.level() != 4) throw std::runtime_error("native SiLU output must be L4");
            const auto actual = decode(result, runtime);
            Json entry = {{"name", name}, {"kind", "pure_kernel_grid"}, {"bound", bound},
                {"phase", profile.phase}, {"degree", profile.cosine.size()}, {"input_level", 2}, {"output_level", 4},
                {"profile_sampled_fit_error", profile.sampled_error}, {"native_evaluation_ms", evaluation_ms},
                {"carrier", carrier}, {"encoding_error", metrics(input, input, encoded_input)},
                {"approximation_error", metrics(input, exact, as_complex(fit))},
                {"he_vs_frozen", metrics(input, fit, actual)}, {"total_error", metrics(input, exact, actual)}};
            for (const std::string region : {"negative", "near_zero", "endpoints"})
            {
                std::vector<double> x, y;
                std::vector<std::complex<double>> z;
                for (std::size_t i = 0; i < input.size(); ++i)
                    if ((region == "negative" && input[i] < -.05) || (region == "near_zero" && std::abs(input[i]) <= .05) ||
                        (region == "endpoints" && std::abs(input[i]) >= .99 * bound))
                    { x.push_back(input[i]); y.push_back(exact[i]); z.push_back(actual[i]); }
                entry["regions"][region] = metrics(x, y, z);
            }
            write_samples(output / (name + ".csv"), input, exact, fit, actual);
            record(std::move(entry));
        }

        for (std::size_t layer = 0; layer < profiles.layers.size() && !limited(); ++layer)
        {
            if (layer % shards != shard) continue;
            const auto &p = profiles.layers[layer];
            const auto gate = read_trace(profiles.trace_directory, "layer_" + std::to_string(layer) + ".mlp_gate", config.intermediate_size);
            const auto up = read_trace(profiles.trace_directory, "layer_" + std::to_string(layer) + ".mlp_up", config.intermediate_size);
            const auto &input = gate.data();
            std::vector<double> exact(input.size()), fit(input.size()), fit_active(input.size()), positive(input.size(), 0);
            std::size_t negatives = 0;
            for (auto i : p.positive_tail) positive.at(i) = 1;
            for (std::size_t i = 0; i < input.size(); ++i)
            {
                exact[i] = exact_silu(input[i]);
                fit_active[i] = p.silu.active_features[i] ? p.silu.profile.evaluate(input[i]) : 0;
                fit[i] = fit_active[i] + positive[i] * input[i];
                if (!p.silu.active_features[i] && positive[i] == 0) ++negatives;
            }
            const std::string name = "layer_" + std::to_string(layer);
            std::cout << "case=" << name << " event=start bound=" << p.silu.profile.bound << '\n';
            auto cipher = encrypted_drop_to_level(encrypt_tensor(gate, runtime), 3, runtime);
            const auto encoded_gate = decode_tensor(cipher, runtime);
            const auto evaluation_start = Clock::now();
            auto activated = encrypted_functional_silu(cipher, p.silu, runtime);
            const double evaluation_ms = elapsed_ms(evaluation_start);
            const auto main_output = decode_tensor(activated, runtime);
            // Assemble the standalone activation on ciphertexts. This checks
            // the public tail approximation without any plaintext substitution.
            auto full_activation = encrypted_drop_to_level(activated, 2, runtime);
            if (!p.positive_tail.empty())
                full_activation = encrypted_add(full_activation,
                    encrypted_multiply_plain(cipher, Tensor({1, input.size()}, positive), runtime), runtime);
            const auto actual = decode_tensor(full_activation, runtime);
            const auto up_cipher = encrypted_drop_to_level(encrypt_tensor(up, runtime), 3, runtime);
            const auto product = encrypted_multiply(full_activation, up_cipher, runtime);
            const auto actual_product = decode_tensor(product, runtime);
            std::vector<double> exact_product(input.size()), fit_product(input.size());
            for (std::size_t i = 0; i < input.size(); ++i)
            {
                exact_product[i] = exact[i] * up.data()[i];
                fit_product[i] = fit[i] * up.data()[i];
            }
            Json entry = {{"name", name}, {"kind", "official_gate_adapter"}, {"layer", layer},
                {"bound", p.silu.profile.bound}, {"gate_min", *std::min_element(input.begin(), input.end())},
                {"gate_max", *std::max_element(input.begin(), input.end())}, {"features", input.size()},
                {"positive_tail_count", p.positive_tail.size()}, {"negative_tail_count", negatives},
                {"input_level", 3}, {"main_output_level", activated.ciphertexts().front().level()},
                {"assembled_output_level", full_activation.ciphertexts().front().level()},
                {"product_output_level", product.ciphertexts().front().level()},
                {"native_evaluation_ms", evaluation_ms}, {"encoding_error", metrics(input, input, encoded_gate)},
                {"approximation_error", metrics(input, exact, as_complex(fit))},
                {"main_he_vs_frozen", metrics(input, fit_active, main_output)},
                {"he_vs_frozen", metrics(input, fit, actual)}, {"total_error", metrics(input, exact, actual)},
                {"product_total_error", metrics(input, exact_product, actual_product)},
                {"product_he_vs_frozen", metrics(input, fit_product, actual_product)}};
            write_samples(output / (name + ".csv"), input, exact, fit, actual);
            record(std::move(entry));
        }
        report["status"] = "COMPLETE";
        report["native_bootstrap_calls"] = runtime.native_silu_bootstrap_count();
        report["observed_max_abs"] = 0.;
        for (const auto &entry : report["cases"])
            report["observed_max_abs"] = std::max(report["observed_max_abs"].get<double>(), entry.at("total_error").at("max_abs").get<double>());
        report["meets_absolute_accuracy_target"] = report["observed_max_abs"].get<double>() <= 1e-5;
        save(output / "results.json", report);
        std::cout << "status=COMPLETE cases=" << report["cases"].size() << " max_abs=" << report["observed_max_abs"] << '\n';
        return 0; // Completion and accuracy target are deliberately separate.
    }
    catch (const std::exception &error)
    {
        report["status"] = "ERROR";
        report["error"] = error.what();
        if (!output.empty() && std::filesystem::exists(output)) save(output / "results.json", report);
        std::cerr << "accuracy error: " << error.what() << '\n';
        return 1;
    }
}
