#include "backend.h"
#include "fast_ops.h"
#include <algorithm>
#include <cmath>
#include <iostream>
#include <set>

using namespace poseidon;
using namespace trident::neujeans50;
void require(bool ok, const char *message) {
    if (!ok)
        throw std::runtime_error(message);
}
int main() try {
    std::cout << std::unitbuf;
    auto plan = functional_poseidon_plan(4, 31);
    plan.logN = 10;
    plan.log_slots = 9;
    plan.functional_plan.compact_moduli = true;
    plan.logq_chain = plan.functional_plan.modulus_bits();
    auto runtime = make_poseidon_runtime(plan, false);
    runtime.encapsulation =
        std::make_shared<SparseEncapsulation>(runtime.context, runtime.secret_key);
    Layout layout(10, 7);
    const unsigned c = layout.channels_per_cipher, ci = 2 * c + 1, mid = c + 1;
    auto profile = FunctionalReluProfile::load(
        resnet50_root().parent_path() / "resnet50_868/functional_profiles/selected/profile.txt");
    std::array<FunctionalReluSite, 3> sites{profile->at("layer4.block2.relu1"),
                                            profile->at("layer4.block2.relu2"),
                                            profile->at("layer4.block2.relu3")};
    std::array<ConvSpec, 3> specs;
    for (unsigned j = 0; j < 3; ++j) {
        const unsigned in = j == 0 ? ci : mid, out = j == 2 ? ci : mid, k = j == 1 ? 3 : 1;
        specs[j] = {in, out, k, std::vector<double>(std::size_t(in) * out * k * k),
                    std::vector<double>(out)};
        for (std::size_t i = 0; i < specs[j].weights.size(); ++i)
            specs[j].weights[i] = .03 * std::cos(i * .3 + j) / std::sqrt(in);
        for (unsigned i = 0; i < out; ++i)
            specs[j].bias[i] = .0003 * std::sin(i + .4 + j);
    }
    Bottleneck first(runtime, specs, sites, 2, 2, 2, false, plan.functional_plan);
    Bottleneck block(runtime, specs, sites, 0, 1, 2, true, plan.functional_plan);
    auto rotations = block.rotations();
    auto extra = fast_rotation_plan(runtime.slot_count);
    const auto first_rotations = first.rotations();
    rotations.insert(rotations.end(), first_rotations.begin(), first_rotations.end());
    rotations.insert(rotations.end(), extra.begin(), extra.end());
    KeyGenerator keys(runtime.context, runtime.secret_key);
    keys.create_relin_keys(runtime.relin_keys);
    keys.create_galois_keys(rotations, runtime.galois_keys);
    PlainTensor input(7, 7, ci);
    for (unsigned i = 0; i < input.values.size(); ++i)
        input.values[i] = .02 * std::sin(i * .31 + 1);
    auto encrypted = make_multiplexed_shape(7, 7, ci, 2, runtime.slot_count);
    for (unsigned p = 0; p < encrypted.packs.size(); ++p) {
        std::vector<double> slots(runtime.slot_count, .19);
        for (int ch : multiplexed_channels_for_pack(encrypted, p))
            for (unsigned y = 0; y < 7; ++y)
                for (unsigned x = 0; x < 7; ++x)
                    slots[multiplexed_slot_index(encrypted, ch, y, x)] =
                        input.values[(ch * 7 + y) * 7 + x];
        Plaintext plain;
        runtime.encoder.encode(slots, runtime.context.crt_context()->parms_id_map().at(4),
                               runtime.scale, plain);
        runtime.encryptor.encrypt(plain, encrypted.packs[p]);
    }
    const auto middle = first.evaluate(encrypted, std::cout);
    for (const auto &ct : middle.packs)
        require(ct.level() == 3, "intermediate CinS bottleneck did not retain L3");
    unsigned observed = 0;
    auto output = block.evaluate(
        middle, std::cout, [&](const std::string &name, const std::vector<Ciphertext> &xs) {
            for (const auto &ct : xs) {
                const auto expected =
                    name.find("q0") != std::string::npos ? 0u : (name == "relu3" ? 4u : 3u);
                require(ct.level() == expected, "bottleneck stage level mismatch");
            }
            ++observed;
        });
    require(observed == 7 && runtime.functional_sites == 6 && runtime.functional_pack_calls == 14,
            "bottleneck changed site/pack call counts");
    auto reference = block.plain_reference(first.plain_reference(input));
    auto actual = block.decode(output);
    double error = 0;
    for (unsigned i = 0; i < actual.size(); ++i)
        error = std::max(error, std::abs(actual[i] - reference.values[i]));
    require(error < 1e-3, "continuous bottleneck activation/residual mismatch");
    auto pooled = block.pool(output);
    Plaintext plain;
    runtime.decryptor.decrypt(pooled, plain);
    std::vector<std::complex<double>> values;
    runtime.encoder.decode(plain, values);
    auto expected_pool = plain_average_pool(reference, kResNet50Boundary);
    double pool_error = 0;
    for (unsigned ch = 0; ch < ci; ++ch)
        pool_error = std::max(pool_error, std::abs(values[ch] - expected_pool.values[ch]));
    require(pool_error < .03 && pooled.level() == 2, "multi-pack pool mismatch");
    std::vector<double> weights(5 * ci), bias(5, .001);
    for (unsigned i = 0; i < weights.size(); ++i)
        weights[i] = .01 * std::cos(i * .23);
    auto logits = fast_fc(pooled, ci, weights, bias, 5, runtime);
    runtime.decryptor.decrypt(logits, plain);
    runtime.encoder.decode(plain, values);
    const auto expected = plain_fully_connected(expected_pool, weights, bias, 5, ci);
    double head_error = 0;
    for (unsigned j = 0; j < 5; ++j)
        head_error = std::max(head_error, std::abs(values[j] - expected[j]));
    require(head_error < .01 && logits.level() == 1, "existing FC integration mismatch");
    // Independently exercise dirty CinS padding in all pool packs.
    auto dirty = encrypted;
    for (unsigned p = 0; p < dirty.packs.size(); ++p) {
        const unsigned count = std::min(c, ci - p * c);
        auto slots = layout.pack(std::vector<double>(input.values.begin() + p * c * 49,
                                                     input.values.begin() + (p * c + count) * 49),
                                 count);
        auto mask = layout.mask(count);
        for (unsigned i = 0; i < slots.size(); ++i)
            if (!mask[i])
                slots[i] = .31;
        runtime.encoder.encode(slots, runtime.context.crt_context()->parms_id_map().at(4),
                               runtime.scale, plain);
        runtime.encryptor.encrypt(plain, dirty.packs[p]);
    }
    auto dirty_pool = block.pool(dirty);
    runtime.decryptor.decrypt(dirty_pool, plain);
    runtime.encoder.decode(plain, values);
    const auto expected_dirty = plain_average_pool(input, kResNet50Boundary);
    double dirty_error = 0;
    for (unsigned j = 0; j < ci; ++j)
        dirty_error = std::max(dirty_error, std::abs(values[j] - expected_dirty.values[j]));
    require(dirty_error < 1e-4, "padding leaked into multi-pack pool");
    std::cout << "PASS two_blocks_1x1_3x3_1x1 depth_each=3 sites=6 pack_calls=14 activation_error="
              << error << " pool_error=" << pool_error << " FC_error=" << head_error
              << " dirty_padding_error=" << dirty_error << '\n';
} catch (const std::exception &e) {
    std::cerr << "FAIL " << e.what() << '\n';
    return 1;
}
