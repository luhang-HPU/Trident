#include "infer.h"
#include "sparse_encapsulation.h"
#include "parameter_plan.h"

#include "encrypted_ops.h"
#include "execution_mode.h"
#include "infer_config.h"
#include "infer_runtime.h"
#include "parallel_utils.h"
#include "rotation_plan.h"
#include "parallel_keys.h"
#include "parameter_loader.h"
#include "plain_cnn.h"

#include <algorithm>
#include <chrono>
#include <complex>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <stdexcept>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

using namespace std;
using namespace poseidon;

namespace fs = std::filesystem;

namespace
{

string make_run_timestamp()
{
    const auto now = chrono::system_clock::now();
    const auto time = chrono::system_clock::to_time_t(now);
    std::tm local_tm{};
#if defined(_WIN32)
    localtime_s(&local_tm, &time);
#else
    localtime_r(&time, &local_tm);
#endif

    ostringstream stamp;
    stamp << put_time(&local_tm, "%Y%m%d_%H%M%S");
    return stamp.str();
}

void log_stage_plan(ofstream &output, const PoseidonStagePlan &stage, int block_index, bool functional)
{
    const char *activation = functional ? "functional_boot_relu" : "bootstrap -> relu";
    output << stage.name << " block " << block_index
           << ": conv1 -> bn1 -> " << activation << " -> conv2 -> bn2";
    if (stage.first_block_stride == 2 && block_index == 0)
    {
        output << " -> downsample shortcut";
    }
    output << " -> add -> " << activation << endl;
}

void log_plain_logits(const vector<double> &logits, ofstream &output)
{
    output << "plain logits:";
    for (double value : logits)
    {
        output << ' ' << value;
    }
    output << '\n';
}

vector<double> decode_real_slots(const TensorCipher &tensor, PoseidonRuntime &runtime, size_t count)
{
    Plaintext plain;
    runtime.decryptor.decrypt(tensor.cipher(), plain);

    vector<complex<double>> decoded;
    runtime.encoder.decode(plain, decoded);

    const size_t copy_count = min(count, decoded.size());
    vector<double> values(copy_count, 0.0);
    for (size_t i = 0; i < copy_count; ++i)
    {
        if (!std::isfinite(decoded[i].real()) || !std::isfinite(decoded[i].imag()))
            throw runtime_error("nonfinite decoded logit");
        values[i] = decoded[i].real();
    }
    return values;
}

int argmax_index(const vector<double> &values)
{
    if (values.empty())
    {
        throw std::invalid_argument("argmax input should not be empty");
    }
    return static_cast<int>(max_element(values.begin(), values.end()) - values.begin());
}

struct RunContext
{
    PoseidonRuntime &runtime;
    ReluConfig &relu;
    const ModelWeights &weights;
    const trident::PreparedFunctionalBootstrap *functional = nullptr;
    unsigned functional_calls = 0;
};

struct InferenceState
{
    TensorCipher cipher;
    PlainTensor plain;
    size_t conv_idx = 0;
    size_t bn_idx = 0;
    int logical_layer = 1;
};

void align_for_add(TensorCipher &lhs, TensorCipher &rhs, PoseidonRuntime &runtime)
{
    const size_t lhs_chain = cipher_chain_index(runtime, lhs.cipher());
    const size_t rhs_chain = cipher_chain_index(runtime, rhs.cipher());

    if (lhs_chain > rhs_chain)
    {
        runtime.evaluator->drop_modulus(lhs.cipher(), lhs.cipher(), rhs.cipher().parms_id());
    }
    else if (rhs_chain > lhs_chain)
    {
        runtime.evaluator->drop_modulus(rhs.cipher(), rhs.cipher(), lhs.cipher().parms_id());
    }
}

void maybe_bootstrap(TensorCipher &tensor, PoseidonRuntime &runtime, ofstream &output, size_t stage)
{
    if (!kEnableBootstrap)
    {
        output << "bootstrap stage " << stage << " skipped" << endl;
        return;
    }

    PoseidonBootstrapContext bootstrap_ctx;
    bootstrap_ctx.context = &runtime.context;
    bootstrap_ctx.evaluator = runtime.evaluator.get();
    bootstrap_ctx.encoder = &runtime.encoder;
    bootstrap_ctx.relin_keys = &runtime.relin_keys;
    bootstrap_ctx.galois_keys = &runtime.galois_keys;
    bootstrap_ctx.config = &runtime.bootstrap_config;
    bootstrap_ctx.expected_level_consumption = 14;

    TensorCipher bootstrapped;
    bootstrap_print(tensor, bootstrapped, bootstrap_ctx, output, runtime.decryptor,
                    runtime.encoder, runtime.context, stage);
    tensor = std::move(bootstrapped);
}

void run_relu(TensorCipher &input, TensorCipher &output, PlainTensor &plain_input,
              PlainTensor &plain_output, RunContext &ctx, ofstream &log, size_t stage)
{
    PoseidonRuntime &runtime = ctx.runtime;
    if (ctx.functional)
    {
        const auto start = chrono::steady_clock::now();
        Ciphertext result;
        auto previous=start;
        auto observer=[&](const std::string& name,const Ciphertext& value){
            const auto now=chrono::steady_clock::now();
            log << "functional_stage site=" << ctx.functional_calls << " part=" << name
                << " level=" << value.level() << " time_ms="
                << chrono::duration<double,milli>(now-previous).count() << std::endl;
            previous=now;
        };
        ctx.functional->evaluate(input.cipher(), result, *runtime.evaluator,
                                 runtime.relin_keys, runtime.galois_keys,observer);
        output = TensorCipher(input.logn(), input.k(), input.h(), input.w(), input.c(),
                              input.t(), input.p(), result);
        log << "functional_relu site=" << ctx.functional_calls++ << " stage=" << stage
            << " input_level=" << input.cipher().level() << " output_level=" << result.level()
            << " scale=" << result.scale() << " time_ms="
            << chrono::duration<double, milli>(chrono::steady_clock::now()-start).count() << '\n';
        if (!resnet20_execution::inference_only())
        {
            plain_output = plain_input;
            const double bound = ctx.functional->plan().bound;
            for (auto &value : plain_output.values)
            {
                if (!std::isfinite(value) || std::abs(value) > bound)
                    throw runtime_error("reference activation exceeds declared functional bound");
                value = ctx.functional->approximation().evaluate(value, bound);
            }
        }
        return;
    }
    ReluConfig &relu_config = ctx.relu;
    approx_relu_print(input, output, relu_config.comp_no, relu_config.deg, relu_config.alpha,
                      relu_config.tree, relu_config.scaled_val, runtime.encryptor,
                      *runtime.evaluator, runtime.decryptor, runtime.encoder,
                      runtime.relin_keys, runtime.scale, log, runtime.context, stage);
    if (!resnet20_execution::inference_only())
    {
        plain_output = plain_relu_reference(plain_input);
        if (kLogPlainIntermediate)
        {
            log_plain_tensor("plain relu output", plain_output, log);
        }
    }
}

void run_stem(InferenceState &state, RunContext &ctx, ofstream &output)
{
    PoseidonRuntime &runtime = ctx.runtime;
    const ModelWeights &weights = ctx.weights;
    vector<Ciphertext> cipher_pool;
    TensorCipher conv_out;
    TensorCipher bn_out;
    TensorCipher relu_out;
    PlainTensor plain_conv_out;
    PlainTensor plain_bn_out;
    PlainTensor plain_relu_out;

    output << "\n========== Stem (layer 0) ==========\n";
    multiplexed_convolution_print(
        state.cipher, conv_out, 16, 1, 3, 3, weights.conv_weight.at(state.conv_idx),
        weights.bn_running_var.at(state.bn_idx), weights.bn_weight.at(state.bn_idx),
        kBatchNormEpsilon, runtime.encoder, runtime.encryptor,
        *runtime.evaluator, runtime.galois_keys, cipher_pool, output, runtime.decryptor,
        runtime.context, 0, false);
    if (!resnet20_execution::inference_only())
    {
        plain_conv_out =
            plain_convolution(state.plain, 16, 1, 3, 3,
                              weights.conv_weight.at(state.conv_idx),
                              weights.bn_running_var.at(state.bn_idx),
                              weights.bn_weight.at(state.bn_idx), kBatchNormEpsilon);
        if (kLogPlainIntermediate)
        {
            log_plain_tensor("plain conv output", plain_conv_out, output);
        }
    }
    ++state.conv_idx;

    multiplexed_batch_norm_print(
        conv_out, bn_out, weights.bn_bias.at(state.bn_idx),
        weights.bn_running_mean.at(state.bn_idx), weights.bn_running_var.at(state.bn_idx),
        weights.bn_weight.at(state.bn_idx), kBatchNormEpsilon, runtime.encoder, runtime.encryptor,
        *runtime.evaluator, 40.0, output, runtime.decryptor, runtime.context, 0, false);
    if (!resnet20_execution::inference_only())
    {
        plain_bn_out =
            plain_batch_norm(plain_conv_out, weights.bn_bias.at(state.bn_idx),
                             weights.bn_running_mean.at(state.bn_idx),
                             weights.bn_running_var.at(state.bn_idx),
                             weights.bn_weight.at(state.bn_idx), kBatchNormEpsilon, 40.0);
        if (kLogPlainIntermediate)
        {
            log_plain_tensor("plain batchnorm output", plain_bn_out, output);
        }
    }
    ++state.bn_idx;

    run_relu(bn_out, relu_out, plain_bn_out, plain_relu_out, ctx, output, 0);
    state.cipher = std::move(relu_out);
    if (!resnet20_execution::inference_only())
    {
        state.plain = std::move(plain_relu_out);
    }
}

void run_residual_block(InferenceState &state, const PoseidonStagePlan &stage_plan,
                        int stage_index, int block_index, RunContext &ctx, ofstream &output)
{
    PoseidonRuntime &runtime = ctx.runtime;
    const ModelWeights &weights = ctx.weights;
    vector<Ciphertext> cipher_pool;
    TensorCipher shortcut = state.cipher;
    TensorCipher branch_conv1;
    TensorCipher branch_bn1;
    TensorCipher branch_relu1;
    TensorCipher branch_conv2;
    TensorCipher branch_bn2;
    TensorCipher shortcut_down;
    TensorCipher added;
    TensorCipher block_output;
    PlainTensor plain_shortcut;
    if (!resnet20_execution::inference_only())
    {
        plain_shortcut = state.plain;
    }
    PlainTensor plain_branch_conv1;
    PlainTensor plain_branch_bn1;
    PlainTensor plain_branch_relu1;
    PlainTensor plain_branch_conv2;
    PlainTensor plain_branch_bn2;
    PlainTensor plain_shortcut_down;
    PlainTensor plain_added;
    PlainTensor plain_block_output;

    const int stride = (block_index == 0) ? stage_plan.first_block_stride : 1;
    output << "\n========== Stage " << (stage_index + 1) << " Block " << block_index
           << " / Layer " << state.logical_layer << " ==========\n";
    log_stage_plan(output, stage_plan, block_index, ctx.functional != nullptr);
    output << "layer " << state.logical_layer++ << endl;
    multiplexed_convolution_print(
        state.cipher, branch_conv1, stage_plan.out_channels, stride, 3, 3,
        weights.conv_weight.at(state.conv_idx), weights.bn_running_var.at(state.bn_idx),
        weights.bn_weight.at(state.bn_idx), kBatchNormEpsilon, runtime.encoder,
        runtime.encryptor, *runtime.evaluator, runtime.galois_keys, cipher_pool, output,
        runtime.decryptor, runtime.context, state.logical_layer, false);
    if (!resnet20_execution::inference_only())
    {
        plain_branch_conv1 =
            plain_convolution(state.plain, stage_plan.out_channels, stride, 3, 3,
                              weights.conv_weight.at(state.conv_idx),
                              weights.bn_running_var.at(state.bn_idx),
                              weights.bn_weight.at(state.bn_idx), kBatchNormEpsilon);
        if (kLogPlainIntermediate)
        {
            log_plain_tensor("plain conv1 output", plain_branch_conv1, output);
        }
    }
    ++state.conv_idx;

    multiplexed_batch_norm_print(
        branch_conv1, branch_bn1, weights.bn_bias.at(state.bn_idx),
        weights.bn_running_mean.at(state.bn_idx), weights.bn_running_var.at(state.bn_idx),
        weights.bn_weight.at(state.bn_idx), kBatchNormEpsilon, runtime.encoder,
        runtime.encryptor, *runtime.evaluator, 40.0, output, runtime.decryptor, runtime.context,
        state.logical_layer, false);
    if (!resnet20_execution::inference_only())
    {
        plain_branch_bn1 =
            plain_batch_norm(plain_branch_conv1, weights.bn_bias.at(state.bn_idx),
                             weights.bn_running_mean.at(state.bn_idx),
                             weights.bn_running_var.at(state.bn_idx),
                             weights.bn_weight.at(state.bn_idx), kBatchNormEpsilon, 40.0);
        if (kLogPlainIntermediate)
        {
            log_plain_tensor("plain bn1 output", plain_branch_bn1, output);
        }
    }
    ++state.bn_idx;

    if (!ctx.functional) maybe_bootstrap(branch_bn1, runtime, output, state.logical_layer);
    run_relu(branch_bn1, branch_relu1, plain_branch_bn1, plain_branch_relu1, ctx, output,
             state.logical_layer);

    output << "layer " << state.logical_layer++ << endl;
    multiplexed_convolution_print(
        branch_relu1, branch_conv2, stage_plan.out_channels, 1, 3, 3,
        weights.conv_weight.at(state.conv_idx), weights.bn_running_var.at(state.bn_idx),
        weights.bn_weight.at(state.bn_idx), kBatchNormEpsilon, runtime.encoder,
        runtime.encryptor, *runtime.evaluator, runtime.galois_keys, cipher_pool, output,
        runtime.decryptor, runtime.context, state.logical_layer, false);
    if (!resnet20_execution::inference_only())
    {
        plain_branch_conv2 =
            plain_convolution(plain_branch_relu1, stage_plan.out_channels, 1, 3, 3,
                              weights.conv_weight.at(state.conv_idx),
                              weights.bn_running_var.at(state.bn_idx),
                              weights.bn_weight.at(state.bn_idx), kBatchNormEpsilon);
        if (kLogPlainIntermediate)
        {
            log_plain_tensor("plain conv2 output", plain_branch_conv2, output);
        }
    }
    ++state.conv_idx;

    multiplexed_batch_norm_print(
        branch_conv2, branch_bn2, weights.bn_bias.at(state.bn_idx),
        weights.bn_running_mean.at(state.bn_idx), weights.bn_running_var.at(state.bn_idx),
        weights.bn_weight.at(state.bn_idx), kBatchNormEpsilon, runtime.encoder,
        runtime.encryptor, *runtime.evaluator, 40.0, output, runtime.decryptor, runtime.context,
        state.logical_layer, false);
    if (!resnet20_execution::inference_only())
    {
        plain_branch_bn2 =
            plain_batch_norm(plain_branch_conv2, weights.bn_bias.at(state.bn_idx),
                             weights.bn_running_mean.at(state.bn_idx),
                             weights.bn_running_var.at(state.bn_idx),
                             weights.bn_weight.at(state.bn_idx), kBatchNormEpsilon, 40.0);
        if (kLogPlainIntermediate)
        {
            log_plain_tensor("plain bn2 output", plain_branch_bn2, output);
        }
    }
    ++state.bn_idx;

    if (stage_index > 0 && block_index == 0)
    {
        multiplexed_downsampling_print(shortcut, shortcut_down, *runtime.evaluator,
                                                     runtime.decryptor, runtime.encoder,
                                                     runtime.context, runtime.galois_keys, output);
        if (!resnet20_execution::inference_only())
        {
            plain_shortcut_down = plain_downsample_shortcut(plain_shortcut);
            if (kLogPlainIntermediate)
            {
                log_plain_tensor("plain shortcut output", plain_shortcut_down, output);
            }
        }
        shortcut = std::move(shortcut_down);
        if (!resnet20_execution::inference_only())
        {
            plain_shortcut = std::move(plain_shortcut_down);
        }
    }

    align_for_add(branch_bn2, shortcut, runtime);
    cipher_add_stage_print(branch_bn2, shortcut, added, *runtime.evaluator, output,
                          runtime.decryptor, runtime.encoder, runtime.context);
    if (!resnet20_execution::inference_only())
    {
        plain_added = plain_add(plain_branch_bn2, plain_shortcut);
        if (kLogPlainIntermediate)
        {
            log_plain_tensor("plain add output", plain_added, output);
        }
    }

    if (!ctx.functional) maybe_bootstrap(added, runtime, output, state.logical_layer);
    run_relu(added, block_output, plain_added, plain_block_output, ctx, output,
             state.logical_layer);
    state.cipher = std::move(block_output);
    if (!resnet20_execution::inference_only())
    {
        state.plain = std::move(plain_block_output);
    }
}

vector<double> run_head(InferenceState &state, RunContext &ctx, ofstream &output,
                        vector<double> &plain_logits)
{
    PoseidonRuntime &runtime = ctx.runtime;
    const ModelWeights &weights = ctx.weights;
    TensorCipher pooled;
    TensorCipher logits;
    PlainTensor plain_pooled;

    averagepooling_scale_print(state.cipher, pooled, *runtime.evaluator, runtime.galois_keys, 40.0,
                                    output, runtime.decryptor, runtime.encoder, runtime.context);
    if (!resnet20_execution::inference_only())
    {
        plain_pooled = plain_average_pool(state.plain, 40.0);
        if (kLogPlainIntermediate)
        {
            log_plain_tensor("plain average pool output", plain_pooled, output);
        }
    }
    fully_connected_print(pooled, logits, weights.linear_weight, weights.linear_bias, 10, 64,
                               *runtime.evaluator, runtime.galois_keys, output, runtime.decryptor,
                               runtime.encoder, runtime.context);
    state.cipher = std::move(logits);
    if (resnet20_execution::inference_only())
    {
        return {};
    }
    plain_logits =
        plain_fully_connected(plain_pooled, weights.linear_weight, weights.linear_bias, 10, 64);
    state.plain = std::move(plain_pooled);
    return decode_real_slots(state.cipher, runtime, 10);
}

} // namespace

void ResNet_cifar10_sparse(size_t start_image_id, size_t end_image_id,
                           const ResNet20RunOptions &options)
{
    PoseidonInferPlan plan = default_poseidon_plan();
    if (!options.optimized)
        throw std::invalid_argument("precision profile requires the one-level convolution; use resnet20_dnum4 for legacy kernels");
    if (options.functional_relu)
    {
        plan.functional_relu = true;
        plan.optimized = options.optimized;
        plan.logN = options.functional_log_n;
        plan.log_slots = plan.logN - 1;
        plan.init_p = plan.logN == 15 ? 4 : 8;
        plan.secret_hamming_weight = 0;
        plan.log_scale = trident::resnet20_dnum4::application_scale_bits;
        plan.functional_plan.harmonic_degree = options.functional_degree;
        plan.functional_plan.carrier_degree = options.carrier_degree;
        plan.functional_plan.transform_depth = options.functional_dft_depth;
        plan.functional_plan.bound = options.functional_bound;
        plan.functional_plan.validate();
        plan.convolution_levels = 1;
        plan.remaining_level = plan.functional_plan.output_level();
        plan.relu_levels = 0;
        plan.boot_level = plan.functional_plan.cts_depth + plan.functional_plan.nonlinear_depth();
        plan.logq_chain = plan.functional_plan.modulus_bits();
    }
    resnet20_execution::set_inference_only(options.inference_only);
    resnet20_execution::set_optimized(plan.optimized);
    const string run_timestamp = make_run_timestamp() + (options.functional_relu
        ? string("_") + trident::resnet20_dnum4::profile + "_functional_d" + to_string(options.functional_degree) + "_carrier" + to_string(options.carrier_degree) : "_legacy");
    ReluConfig relu_config = default_relu_config(plan);

    cout << "Setting Poseidon Parameters" << endl;
    PoseidonRuntime runtime = make_poseidon_runtime(plan);
    unique_ptr<trident::PreparedFunctionalBootstrap> functional;
    if (options.functional_relu)
    {
        const auto coefficients = resnet20_root() / "functional_params";
        functional = make_unique<trident::PreparedFunctionalBootstrap>(runtime.context,
            runtime.encoder, plan.functional_plan,
            trident::FrozenRelu::load(coefficients / ("relu_d" + to_string(options.functional_degree) + ".txt")),
            coefficients / "carrier_k12_d31.txt");
        functional->set_sparse_encapsulation(std::make_shared<SparseEncapsulation>(runtime.context,runtime.secret_key));
        if(plan.optimized) {
            functional->enable_parallel_dft(resnet20_bootstrap_threads());
            auto rotations=resnet20_rotation_plan(plan.logN,functional->rotations());
            const auto begin=chrono::steady_clock::now();
            resnet20_parallel_galois_keys(runtime.context,runtime.secret_key,rotations,
                resnet20_keygen_threads(),runtime.galois_keys);
            cout << "direct_rotation_keys=" << rotations.size() << " workers=" << resnet20_keygen_threads()
                 << " key_time_ms=" << chrono::duration<double,milli>(chrono::steady_clock::now()-begin).count() << endl;
        }
        cout << "functional experimental profile: logN=" << plan.logN
             << " H=" << plan.secret_hamming_weight << " degree=" << options.functional_degree
             << " carrier_degree=" << plan.functional_plan.carrier_degree
             << " bound=" << options.functional_bound << " dft_depth=" << options.functional_dft_depth
             << " security_profile=unassessed" << endl;
    }
    cout << "Poseidon slot count: " << runtime.slot_count << endl;
    cout << "Poseidon scale: " << runtime.scale << endl;
    cout << "profile=" << trident::resnet20_dnum4::profile << " main_key=uniform_ternary ephemeral_H=32 P_max_count=5" << endl;
    const auto fixed_dnum = runtime.context.parameters_literal()->dnum();
    std::ostringstream keyswitch_shapes;
    auto previous_p = runtime.context.parameters_literal()->p().size();
    for (auto level = runtime.context.crt_context()->first_context_data(); level;
         level = level->next_context_data()) {
        const auto *rns = level->qp_rns_tool();
        const auto q = rns->base_q()->size(), p = rns->base_p()->size();
        if (fixed_dnum) {
            const auto &relin_bank = runtime.relin_keys.at_level(q);
            const auto &galois_bank = runtime.galois_keys.at_level(q);
            const auto &params = *runtime.context.parameters_literal();
            if (rns->decomp_count() != params.dnum_at(q) ||
                (!params.adaptive_dnum() && p > previous_p) ||
                relin_bank.active_q_count() != q || relin_bank.active_p_count() != p ||
                galois_bank.active_q_count() != q || galois_bank.active_p_count() != p)
                throw std::runtime_error("HYBRID Q/P/dnum/key-bank mismatch");
        }
        previous_p = p;
        keyswitch_shapes << " q" << q << ":p" << p << ":d" << rns->decomp_count();
    }
    const auto keyswitch_level_shapes = keyswitch_shapes.str();
    const auto keyswitch_mode = trident::resnet20_dnum4::keyswitch_mode(*runtime.context.parameters_literal());
    cout << "keyswitch_mode=" << keyswitch_mode
         << " configured_dnum=" << fixed_dnum << " level_shapes=" << keyswitch_level_shapes << endl;
    cout << "Poseidon Q primes: " << plan.logq_chain.size()
         << " (q0=1, application=" << plan.remaining_level
         << ", bootstrap=" << plan.boot_level << ")" << endl;

    fs::create_directories(result_dir());
    const fs::path shared_result_path =
        result_dir() / (string(kResNet20ResultPrefix) + "_label_" + to_string(start_image_id) +
                        "_" + to_string(end_image_id) + "_" + run_timestamp + ".txt");
    const fs::path status_result_path =
        result_dir() / (string(kResNet20ResultPrefix) + "_status_" + to_string(start_image_id) +
                        "_" + to_string(end_image_id) + "_" + run_timestamp + ".txt");
    ofstream out_share(shared_result_path);
    if (!out_share.is_open())
    {
        throw std::runtime_error("failed to open shared result file");
    }
    ofstream out_status(status_result_path);
    if (!out_status.is_open())
    {
        throw std::runtime_error("failed to open status result file");
    }

    out_status << "run_start: start_image_id=" << start_image_id
               << ", end_image_id=" << end_image_id
               << ", inference_only=" << (options.inference_only ? 1 : 0)
               << ", warmup_count=" << options.warmup_count
               << ", run_timestamp=" << run_timestamp << '\n';

    ModelWeights weights = load_resnet20_parameters();
    RunContext ctx{runtime, relu_config, weights, functional.get()};

    const auto all_time_start = chrono::high_resolution_clock::now();
    const auto image_count=end_image_id-start_image_id+1;
    for (size_t iteration=0;iteration<image_count+options.warmup_count;++iteration)
    {
        const bool warmup=iteration<options.warmup_count;
        const auto image_id=warmup?start_image_id:start_image_id+iteration-options.warmup_count;
        const auto image_time_start = chrono::high_resolution_clock::now();
        out_status << (warmup?"warmup_start: ":"image_start: ") << image_id << '\n';
        out_status.flush();

        const fs::path image_result_path =
            result_dir() / (string(kResNet20ResultPrefix) + "_image" + to_string(image_id) + "_" +
                            run_timestamp + (warmup?"_warmup"+to_string(iteration):"") + ".txt");
        ofstream output(image_result_path);
        if (!output.is_open())
        {
            throw std::runtime_error("failed to open per-image result file");
        }

        output << "\n==================== run_start ====================\n";
        output << "image_id: " << image_id << '\n';
        output << "run_timestamp: " << run_timestamp << '\n';
        output << "optimized: " << plan.optimized << " workers=" << (plan.optimized ? resnet20_threads():1) << '\n';
        output << "keyswitch_mode=" << keyswitch_mode
               << " configured_dnum=" << fixed_dnum
               << " level_shapes=" << keyswitch_level_shapes << '\n';
        output << "inference_only: " << (options.inference_only ? 1 : 0) << '\n';
        output << "log_file: " << image_result_path << '\n';

        vector<double> image_slots =
            read_image_slots(image_id, plan.log_slots, plan.init_p, plan.boundary);
        const string label_field = options.compare_top1 ? string{} :
            ", image label: " + to_string(read_image_label(image_id));
        InferenceState state;
        ctx.functional_calls = 0;
        if (!options.inference_only)
        {
            state.plain = plain_input_tensor_from_image_slots(image_slots);
        }

        output << "runtime: poseidon ready\n";
        output << "route=" << (functional ? "functional_relu" : "legacy")
               << " logN=" << plan.logN << " log_slots=" << plan.log_slots
               << " init_p=" << plan.init_p << " H=" << plan.secret_hamming_weight
               << " timing_mode=" << (options.inference_only ? "encrypted_only" : "validation") << '\n';
        if (functional)
            output << "functional_config: degree=" << plan.functional_plan.harmonic_degree
                   << " carrier_degree=" << plan.functional_plan.carrier_degree
                   << " carrier_doublings=" << plan.functional_plan.doublings
                   << " phase=" << functional->approximation().phase
                   << " bound=" << plan.functional_plan.bound
                   << " dft_depth=" << plan.functional_plan.transform_depth
                   << " cts_depth=" << plan.functional_plan.cts_depth
                   << " cts_bsgs_log_ratio=" << functional->plan().cts_bsgs_log_ratio
                   << " bootstrap_threads=" << (plan.optimized ? resnet20_bootstrap_threads() : 1)
                   << " nonlinear_depth=" << plan.functional_plan.nonlinear_depth()
                   << " security_profile=unassessed\n";
        output << "Q_primes:";
        for (const auto &q : runtime.context.parameters_literal()->q()) output << ' ' << q.value();
        output << "\nP_primes:";
        for (const auto &p : runtime.context.parameters_literal()->p()) output << ' ' << p.value();
        output << '\n';
        output << "ckks_config: log_scale=" << plan.log_scale
               << ", q0_bits=" << plan.logq_chain.front()
               << ", compute_q_bits=" << plan.logq_chain.at(plan.q0_level + 1)
               << ", compute_levels=" << plan.remaining_level
               << ", bootstrap_q_bits=" << plan.logq_chain.back()
               << ", bootstrap_levels=" << plan.boot_level
               << ", bootstrap_scaling_log=" << runtime.bootstrap_config.scaling_log
               << ", bootstrap_output_scaling_log="
               << runtime.bootstrap_config.output_scaling_log
               << ", q_count=" << plan.logq_chain.size() << '\n';
        output << "application_q_bits:";
        for (int level = 1; level <= plan.remaining_level; ++level)
            output << ' ' << plan.logq_chain.at(level);
        output << '\n';
        output << "weights: conv=" << weights.conv_weight.size()
               << ", bn=" << weights.bn_weight.size()
               << ", fc=" << weights.linear_weight.size() << '\n';

        state.cipher = TensorCipher(static_cast<int>(plan.logN), 1, 32, 32, 3, 3,
                                    static_cast<int>(plan.init_p), image_slots,
                                    runtime.encryptor, runtime.encoder, plan.log_scale,
                                    plan.optimized ? plan.remaining_level : -1);
        output << "input ciphertext: level=" << cipher_chain_index(runtime, state.cipher.cipher())
               << ", scale=" << state.cipher.cipher().scale() << '\n';
        if (!options.inference_only && kLogPlainIntermediate)
        {
            log_plain_tensor("plain input", state.plain, output);
        }

        // Functional: input R -> stem convolution (2) -> StC (S) -> ModRaise.
        // Legacy: before the first bootstrap the path is stem convolution (2), ReLU
        // (14), then the first block convolution (2). After that bootstrap,
        // every steady-state path is ReLU (14) plus convolution (2).
        const std::size_t initial_level = static_cast<std::size_t>(
            plan.remaining_level + (plan.functional_relu ? 0 : plan.convolution_levels));
        while (cipher_chain_index(runtime, state.cipher.cipher()) > initial_level)
        {
            runtime.evaluator->drop_modulus_to_next(state.cipher.cipher(), state.cipher.cipher());
        }
        output << "post-alignment ciphertext: level="
               << cipher_chain_index(runtime, state.cipher.cipher())
               << ", initial_budget=" << initial_level
               << ", scale=" << state.cipher.cipher().scale() << '\n';

        // Input ciphertext construction and level alignment are complete.
        // In --inference-only mode the following window contains only the
        // encrypted network and lightweight trace formatting. On-demand
        // operator plaintext construction/encoding is included; plaintext
        // reference evaluation, intermediate decrypt/decode, key setup and
        // final logits decryption are excluded.
        const auto encrypted_inference_start = chrono::steady_clock::now();
        run_stem(state, ctx, output);

        for (size_t stage_index = 0; stage_index < plan.stages.size(); ++stage_index)
        {
            const PoseidonStagePlan &stage = plan.stages[stage_index];
            for (int block = 0; block < stage.block_count; ++block)
            {
                run_residual_block(state, stage, static_cast<int>(stage_index), block, ctx, output);
            }
        }

        output << "\n========== Head (layer " << (kResNet20LayerNum - 1)
               << ") ==========\n";
        output << "head: average_pool -> fully_connected -> argmax\n";
        vector<double> plain_logits;
        vector<double> logits = run_head(state, ctx, output, plain_logits);
        if (functional && ctx.functional_calls != 19)
            throw runtime_error("functional route did not execute exactly 19 activations");
        const auto encrypted_inference_end = chrono::steady_clock::now();
        const auto encrypted_inference_time_ms =
            chrono::duration_cast<chrono::milliseconds>(
                encrypted_inference_end - encrypted_inference_start).count();
        if(options.inference_only)logits=decode_real_slots(state.cipher,runtime,10);
        const int predicted_label = argmax_index(logits);
        const int plain_predicted_label =
            options.inference_only ? -1 : argmax_index(plain_logits);
        const auto image_time_end = chrono::high_resolution_clock::now();
        const auto image_time_diff =
            chrono::duration_cast<chrono::milliseconds>(image_time_end - image_time_start);

        if (!options.inference_only)
        {
            double max_logit_error = 0;
            double squared_logit_error = 0;
            if (logits.size() != 10 || plain_logits.size() != logits.size())
                throw runtime_error("invalid logits shape");
            for (size_t i = 0; i < logits.size(); ++i)
            {
                if (!std::isfinite(plain_logits[i])) throw runtime_error("nonfinite reference logit");
                const double error = logits[i] - plain_logits[i];
                max_logit_error = max(max_logit_error, std::abs(error));
                squared_logit_error += error * error;
            }
            auto sorted_logits = plain_logits;
            sort(sorted_logits.begin(), sorted_logits.end(), greater<double>());
            const double margin = sorted_logits[0] - sorted_logits[1];
            output << "reference_activation=" << (functional ? "frozen_trigonometric" : "exact_relu")
                   << " max_logit_error=" << max_logit_error
                   << " rmse=" << sqrt(squared_logit_error / logits.size())
                   << " reference_margin=" << margin << '\n';
            if (functional && (!std::isfinite(max_logit_error) || (!options.compare_top1 && max_logit_error > 1e-2)))
                throw runtime_error("functional network exceeds the 1e-2 logit error target");
            if (functional && margin > 2 * max_logit_error && predicted_label != plain_predicted_label)
                throw runtime_error("prediction mismatch outside logit uncertainty margin");
            output << "logits:";
            for (double logit : logits)
            {
                output << ' ' << logit;
            }
            output << endl;
            output << "predicted label: " << predicted_label << endl;
            if (options.compare_top1)
                output << "top1_match: " << (predicted_label == plain_predicted_label)
                       << '\n' << std::setprecision(17);
            log_plain_logits(plain_logits, output);
            output << "plain predicted label: " << plain_predicted_label << '\n';
        }
        output << "final_logits:" << std::setprecision(17);
        for(double value:logits)output << ' ' << value;
        output << std::setprecision(6) << '\n';
        output << "functional_summary: calls=" << ctx.functional_calls << '\n';
        output << "encrypted inference time : "
               << encrypted_inference_time_ms << " ms\n";
        output << "image time : " << image_time_diff.count() << " ms" << endl;

        if(!warmup) out_share << "image_id: " << image_id << label_field
                  << ", predicted label: " << predicted_label
                  << ", plain predicted label: " << plain_predicted_label
                  << ", encrypted inference time : "
                  << encrypted_inference_time_ms << " ms"
                  << ", image time : " << image_time_diff.count() << " ms" << endl;
        cout << (warmup?"warmup_image_id: ":"image_id: ") << image_id << label_field
             << ", predicted label: " << predicted_label
             << ", plain predicted label: " << plain_predicted_label
             << ", encrypted inference time : "
             << encrypted_inference_time_ms << " ms"
             << ", image time : " << image_time_diff.count() << " ms" << endl;
        out_status << (warmup?"warmup_done: ":"image_done: ") << image_id
                   << label_field
                   << ", predicted label: " << predicted_label
                   << ", plain predicted label: " << plain_predicted_label
                   << ", encrypted_inference_time_ms="
                   << encrypted_inference_time_ms
                   << ", image_time_ms=" << image_time_diff.count() << '\n';
        out_status.flush();
    }

    const auto all_time_end = chrono::high_resolution_clock::now();
    const auto all_time_diff =
        chrono::duration_cast<chrono::milliseconds>(all_time_end - all_time_start);
    cout << "total time : " << all_time_diff.count() << " ms" << endl;
    out_share << endl << "total time : " << all_time_diff.count() << " ms" << endl;
    out_status << "run_done: total_time_ms=" << all_time_diff.count() << '\n';
}
