#include "he/compact_native.h"
#include "he/encrypted_ops.h"
#include "he/precision_validation.h"
#include "he/validation_log.h"
#include "model/plain_qwen.h"
#include "ops/plain_ops.h"
#include "poseidon/util/json.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <fstream>
#include <iostream>
#include <limits>
#include <numeric>
#include <stdexcept>

namespace
{
using Clock = std::chrono::steady_clock;
double milliseconds(Clock::time_point start)
{
    return std::chrono::duration<double, std::milli>(Clock::now() - start).count();
}
qwen::Tensor read_trace(const std::filesystem::path &directory, const std::string &name,
                        std::size_t width)
{
    const auto path = directory / (name + ".f64");
    if (std::filesystem::file_size(path) != width * sizeof(double))
        throw std::runtime_error("trace size mismatch: " + name);
    qwen::Tensor result({1, width});
    std::ifstream stream(path, std::ios::binary);
    stream.read(reinterpret_cast<char *>(result.data().data()), width * sizeof(double));
    if (!stream) throw std::runtime_error("cannot read trace: " + name);
    return result;
}
double check(const qwen::Tensor &actual, const qwen::Tensor &expected, double base, double relative)
{
    const auto comparison = qwen::he::compare_precision(actual, expected, base, relative);
    qwen::he::enforce_precision(comparison);
    return comparison.max_abs;
}
std::size_t argmax(const qwen::Tensor &x)
{
    return std::max_element(x.data().begin(), x.data().end()) - x.data().begin();
}
void write_tensor(const std::filesystem::path &path, const qwen::Tensor &tensor)
{
    static_assert(sizeof(double) == 8);
    const std::uint16_t endian = 1;
    if (*reinterpret_cast<const unsigned char *>(&endian) != 1)
        throw std::runtime_error("diagnostic f64 output requires little-endian host");
    std::ofstream stream(path, std::ios::binary);
    stream.write(reinterpret_cast<const char *>(tensor.data().data()), tensor.numel() * sizeof(double));
    stream.close();
    if (!stream) throw std::runtime_error("cannot write diagnostic tensor: " + path.string());
}
nlohmann::json top_logits(const qwen::Tensor &logits)
{
    std::vector<std::size_t> order(logits.numel());
    std::iota(order.begin(), order.end(), 0);
    const auto count = std::min<std::size_t>(10, order.size());
    std::partial_sort(order.begin(), order.begin() + count, order.end(), [&](auto a, auto b) {
        return logits.data()[a] == logits.data()[b] ? a < b : logits.data()[a] > logits.data()[b];
    });
    auto result = nlohmann::json::array();
    for (std::size_t i = 0; i < count; ++i)
        result.push_back({{"token_id", order[i]}, {"logit", logits.data()[order[i]]}});
    return result;
}
}

int main(int argc, char **argv)
{
    nlohmann::json report = {{"status", "starting"}, {"completed_layers", 0},
        {"native_refresh", true}, {"mock_boundaries", false}, {"server_decrypt_reencrypt", false},
        {"scope", "one-token prefill with public fixed-prompt calibration; client plaintext LM head"},
        {"computation_completed", false}, {"within_precision_thresholds", true},
        {"threshold_violation_count", 0}};
    bool report_only = false;
    std::filesystem::path model_path, profiles_path, report_path, log_path;
    auto save = [&] {
        if (report_path.empty()) return;
        std::filesystem::create_directories(report_path.parent_path());
        auto temporary = report_path;
        temporary += ".tmp";
        std::ofstream output(temporary);
        output << report.dump(2) << '\n';
        output.close();
        std::filesystem::rename(temporary, report_path);
    };
    try
    {
        std::cout << std::unitbuf;
        std::size_t token = 9707, max_layers = 24;
        for (int i = 1; i < argc; ++i)
        {
            const std::string option = argv[i];
            if (option == "--help")
            {
                std::cout << "Usage: qwen_he_compact --model DIR --profiles DIR --report FILE --log-file FILE"
                             " [--input-id 9707] [--max-layers 24] [--validation-mode strict|report-only]\n";
                return 0;
            }
            if (i + 1 == argc) throw std::invalid_argument("missing option value");
            const std::string value = argv[++i];
            if (option == "--model") model_path = value;
            else if (option == "--profiles") profiles_path = value;
            else if (option == "--report") report_path = value;
            else if (option == "--log-file") log_path = value;
            else if (option == "--input-id") token = std::stoull(value);
            else if (option == "--max-layers") max_layers = std::stoull(value);
            else if (option == "--validation-mode")
            {
                if (value != "strict" && value != "report-only")
                    throw std::invalid_argument("validation-mode must be strict or report-only");
                report_only = value == "report-only";
            }
            else throw std::invalid_argument("unknown option: " + option);
        }
        if (model_path.empty() || profiles_path.empty() || report_path.empty() || log_path.empty())
            throw std::invalid_argument("model, profiles, report and log-file are required");
        report["validation_mode"] = report_only ? "report-only" : "strict";
        report["precision_thresholds_enforced"] = !report_only;
        auto record_precision = [&](const std::string &name, const qwen::he::PrecisionComparison &comparison) {
            report["precision_checks"][name] = {{"max_abs", comparison.max_abs}, {"rmse", comparison.rmse},
                {"reference_max_abs", comparison.max_reference}, {"original_limit", comparison.limit},
                {"within_tolerance", comparison.within_tolerance()}};
            if (!comparison.within_tolerance())
            {
                report["within_precision_thresholds"] = false;
                report["threshold_violation_count"] = report.at("threshold_violation_count").get<std::size_t>() + 1;
                std::cout << "precision_warning stage=" << name << " max_abs=" << comparison.max_abs
                          << " original_limit=" << comparison.limit << " continue=" << report_only << '\n';
            }
            save();
            qwen::he::enforce_precision(comparison, !report_only);
        };
        std::filesystem::create_directories(log_path.parent_path());
        qwen::he::ValidationLog log(log_path.string());
        const auto total_start = Clock::now();
        const auto config = qwen::load_qwen_config(model_path / "config.json");
        if (!max_layers || max_layers > config.num_hidden_layers)
            throw std::invalid_argument("invalid maximum layer count");
        const auto profiles = qwen::he::load_compact_profiles(profiles_path, config);
        if (profiles.input_token != token)
            throw std::invalid_argument("prompt does not match frozen compact calibration");
        std::ifstream manifest_stream(profiles_path / "network.json");
        const auto manifest = nlohmann::json::parse(manifest_stream);
        if (std::filesystem::canonical(model_path) != std::filesystem::canonical(manifest.at("model").get<std::string>()))
            throw std::invalid_argument("model path differs from frozen calibration");
        report["checkpoint_sha256"] = manifest.at("checkpoint_sha256");
        report["model"] = model_path.string();
        report["input_ids"] = {token};
        report["requested_layers"] = max_layers;
        report["guard_first_slot"] = profiles.layers.front().silu.plan.guard_first_slot;
        report["product_scale_handling"] = "retain true rescale output; normalize in bootstrap StC";
        report["rms_variance_padding_mask"] = true;
        report["rms_variance_scale_bits"] = 56;
        if (manifest.contains("precision_revision")) report["precision_revision"] = manifest.at("precision_revision");
        save();
        auto start = Clock::now();
        auto weights = qwen::load_qwen_model_weights(model_path);
        report["model_load_ms"] = milliseconds(start);
        save();
        qwen::Tensor embedding({1, config.hidden_size});
        for (std::size_t j = 0; j < config.hidden_size; ++j)
            embedding.at(0, j) = weights.token_embedding.at(token, j);
        check(embedding, read_trace(profiles.trace_directory, "embedding", config.hidden_size), 0, 0);
        const auto he = qwen::he::functional_silu_he_config(profiles.layers.front().silu);
        start = Clock::now();
        auto runtime = qwen::he::make_he_runtime(he);
        report["runtime_init_ms"] = milliseconds(start);
        report["N"] = std::size_t(1) << he.log_n;
        unsigned q_bits = 0, p_bits = 0;
        for (const auto &q : runtime.context.parameters_literal()->q()) q_bits += q.bit_count();
        for (const auto &p : runtime.context.parameters_literal()->p()) p_bits += p.bit_count();
        if (q_bits != 832 || p_bits != 48 || he.log_n != 15 || he.log_scale != 40)
            throw std::runtime_error("actual compact parameters differ from N32768/QP880/scale40");
        report["Q_bits"] = q_bits;
        report["P_bits"] = p_bits;
        report["QP_bits"] = q_bits + p_bits;
        report["Q_chain"] = he.log_q;
        report["P_chain"] = he.log_p;
        report["hamming_weight"] = he.hamming_weight;
        report["parameter_security"] = "experimental sparse-secret; not a tc128 preset";
        report["status"] = "preparing_bootstraps";
        save();
        // Matrix construction is recorded separately from inference, like key
        // generation. Dense model-weight encoding stays inside inference.
        start = Clock::now();
        auto prepare = [&](const poseidon::SiluBootstrapProfile &profile) {
            runtime.prepared_silu_bootstrap(profile, profiles.layers.front().silu.plan,
                profile.target == "rsqrt" ? runtime.scale() * 65536. : runtime.scale());
        };
        for (std::size_t i = 0; i < max_layers; ++i)
        {
            std::cout << "bootstrap_prepare_layer=" << i << " event=start\n";
            const auto &p = profiles.layers[i];
            for (const auto *v : {&p.input_inverse, &p.input_normalized, &p.attention, &p.post_attention,
                                  &p.post_inverse, &p.post_normalized, &p.product, &p.output, &p.silu.profile})
                prepare(*v);
            report["prepared_layers"] = i + 1;
            report["bootstrap_prepare_ms_so_far"] = milliseconds(start);
            save();
            std::cout << "bootstrap_prepare_layer=" << i << " event=end elapsed_ms=" << milliseconds(start) << '\n';
        }
        if (max_layers == config.num_hidden_layers)
        {
            prepare(profiles.final_inverse);
            prepare(profiles.final_normalized);
        }
        report["bootstrap_prepare_ms"] = milliseconds(start);
        start = Clock::now();
        auto encrypted = qwen::he::encrypt_tensor(embedding, runtime);
        report["client_encrypt_ms"] = milliseconds(start);
        report["status"] = "running";
        save();
        std::cout << "model=" << model_path << " layers=" << max_layers << " hidden=" << config.hidden_size
                  << " intermediate=" << config.intermediate_size << " input_id=" << token
                  << " N=32768 QP_bits=880 scale_bits=40 mocks=false native_all_refresh=true validation_mode="
                  << (report_only ? "report-only" : "strict") << '\n';
        const auto inference_start = Clock::now();
        double verify_ms = 0, maximum_error = 0;
        for (std::size_t i = 0; i < max_layers; ++i)
        {
            runtime.set_operation_context("layer_" + std::to_string(i));
            encrypted = qwen::he::compact_native_decoder(encrypted, config, weights.layers[i], profiles.layers[i], runtime,
                [&](const std::string &name, const qwen::he::EncryptedTensor &value) {
                    const auto verify_start = Clock::now();
                    report["current_stage"] = runtime.operation_context() + '.' + name;
                    // mlp_silu is partitioned; the complete SwiGLU product is
                    // checked after the public tail contributions are added.
                    if (name != "mlp_silu")
                    {
                        const auto actual = qwen::he::decrypt_tensor(value, runtime);
                        const auto expected = read_trace(profiles.trace_directory,
                            runtime.operation_context() + '.' + name, actual.numel());
                        const auto comparison = qwen::he::compare_precision(actual, expected, .02, 2e-5);
                        const double error = comparison.max_abs;
                        maximum_error = std::max(maximum_error, error);
                        std::cout << "trace=" << report["current_stage"] << " max_abs=" << error << '\n';
                        report["stage_errors"][runtime.operation_context() + '.' + name] = error;
                        std::size_t worst = 0;
                        for (std::size_t j = 1; j < actual.numel(); ++j)
                            if (std::abs(actual.data()[j] - expected.data()[j]) >
                                std::abs(actual.data()[worst] - expected.data()[worst])) worst = j;
                        report["stage_worst_features"][runtime.operation_context() + '.' + name] = {
                            {"feature", worst}, {"actual", actual.data()[worst]}, {"expected", expected.data()[worst]}};
                        save(); // Retain diagnostics even if this stage fails.
                        record_precision(runtime.operation_context() + '.' + name, comparison);
                    }
                    report["native_functional_bootstraps"] = runtime.native_silu_bootstrap_count();
                    save();
                    verify_ms += milliseconds(verify_start);
                });
            report["completed_layers"] = i + 1;
            report["server_inference_ms_so_far"] = milliseconds(inference_start) - verify_ms;
            save();
        }
        if (max_layers == config.num_hidden_layers)
        {
            runtime.set_operation_context("final_norm");
            report["current_stage"] = "final_rmsnorm";
            save();
            std::cout << "operation=final_rmsnorm event=start\n";
            encrypted = qwen::he::compact_native_rmsnorm(encrypted, weights.final_norm, config.rms_norm_epsilon,
                profiles.final_inverse, profiles.final_normalized, runtime);
            std::cout << "operation=final_rmsnorm event=end\n";
        }
        report["server_inference_ms"] = milliseconds(inference_start) - verify_ms;
        report["client_stage_verification_ms"] = verify_ms;
        report["native_functional_bootstraps"] = runtime.native_silu_bootstrap_count();
        if (max_layers == config.num_hidden_layers && runtime.native_silu_bootstrap_count() != 9 * max_layers + 2)
            throw std::runtime_error("full native bootstrap call count differs from the declared schedule");
        report["maximum_stage_error"] = maximum_error;
        if (max_layers == config.num_hidden_layers)
        {
            start = Clock::now();
            auto hidden = qwen::he::decrypt_tensor(encrypted, runtime);
            const auto expected_hidden = read_trace(profiles.trace_directory, "final_rmsnorm", config.hidden_size);
            const auto hidden_comparison = qwen::he::compare_precision(hidden, expected_hidden, .01, 5e-4);
            report["final_hidden_error"] = hidden_comparison.max_abs;
            const auto hidden_path = report_path.parent_path() / "final_hidden.f64";
            write_tensor(hidden_path, hidden);
            report["client_output_files"]["final_hidden"] = {{"path", hidden_path.string()},
                {"elements", hidden.numel()}, {"dtype", "<f8"},
                {"reference", (profiles.trace_directory / "final_rmsnorm.f64").string()}};
            record_precision("final_rmsnorm", hidden_comparison);
            const auto logits = qwen::linear(hidden, weights.lm_head.empty() ? weights.token_embedding : weights.lm_head);
            const auto expected = read_trace(profiles.trace_directory, "last_token_logits", config.vocab_size);
            const auto logits_comparison = qwen::he::compare_precision(logits, expected, .1, 0);
            report["logits_error"] = logits_comparison.max_abs;
            report["generated_token"] = argmax(logits);
            report["expected_token"] = argmax(expected);
            report["token_match"] = argmax(logits) == argmax(expected);
            report["top10_logits"] = top_logits(logits);
            report["reference_top10_logits"] = top_logits(expected);
            const auto logits_path = report_path.parent_path() / "logits.f64";
            write_tensor(logits_path, logits);
            report["client_output_files"]["logits"] = {{"path", logits_path.string()},
                {"elements", logits.numel()}, {"dtype", "<f8"},
                {"reference", (profiles.trace_directory / "last_token_logits.f64").string()}};
            record_precision("logits", logits_comparison);
            save();
            qwen::he::enforce_token_match(report.at("token_match").get<bool>(), !report_only);
            report["client_decrypt_lm_head_verify_ms"] = milliseconds(start);
        }
        report["total_wall_ms"] = milliseconds(total_start);
        report["computation_completed"] = max_layers == config.num_hidden_layers;
        report["status"] = report_only
            ? (max_layers == config.num_hidden_layers ? "COMPLETED_DIAGNOSTIC" : "PARTIAL_COMPLETED_DIAGNOSTIC")
            : (max_layers == config.num_hidden_layers ? "PASS" : "PARTIAL_PASS");
        save();
        std::cout << report.dump(2) << '\n';
        return 0;
    }
    catch (const std::exception &error)
    {
        report["status"] = "FAIL";
        report["error"] = error.what();
        save();
        std::cerr << "compact native network failed: " << error.what() << '\n';
        return 1;
    }
}
