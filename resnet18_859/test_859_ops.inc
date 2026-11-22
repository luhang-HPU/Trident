// Included in infer.cpp only for the component test build, so tests exercise
// the same internal operators and layout as the full network.
void validate_resnet18_859_operators(PoseidonRuntime &runtime, bool stress_high_input)
{
    auto input = make_multiplexed_shape(4, 4, 2, 1, runtime.slot_count);
    set<int> rotations{0};
    insert_normalized_rotation_steps(rotations, runtime.functional_relu->rotations(), runtime.slot_count);
    collect_compact_conv_direct_rotation_steps(rotations, input, 2, 1, 3, 3);
    collect_fused_conv_bsgs_rotation_steps(rotations, input, 2, 1, 3, 3);
    insert_normalized_rotation_steps(rotations, multiplexed_head_average_pool_rotation_steps(input), runtime.slot_count);
    insert_normalized_rotation_steps(rotations, fully_connected_bsgs_rotation_steps(3, 2, runtime.slot_count), runtime.slot_count);
    KeyGenerator keys(runtime.context, runtime.secret_key);
    keys.create_galois_keys(vector<int>(rotations.begin(), rotations.end()), runtime.galois_keys);
    vector<double> expected_pool(2);
    vector<vector<double>> values(input.packs.size(), vector<double>(runtime.slot_count));
    const auto value_at = [&](int ch, int row, int col) {
        return values[multiplexed_cipher_index_for_channel(input,ch)][multiplexed_slot_index(input,ch,row,col)];
    };
    for (int ch = 0; ch < 2; ++ch)
    {
        for (int r = 0; r < 4; ++r) for (int c = 0; c < 4; ++c)
        {
            const double value = (ch + 1) * 0.1 + r * 0.01 - c * 0.02;
            values[multiplexed_cipher_index_for_channel(input,ch)][multiplexed_slot_index(input, ch, r, c)] = value;
            expected_pool[ch] += value * kResNet18Boundary / 16;
        }
    }
    for (size_t pack=0;pack<input.packs.size();++pack) {
        Plaintext plain;
        if(stress_high_input) runtime.encoder.encode(values[pack], runtime.scale, plain);
        else runtime.encoder.encode(values[pack], runtime.context.crt_context()->parms_id_map().at(4), runtime.scale, plain);
        runtime.encryptor.encrypt(plain, input.packs[pack]);
        runtime.evaluator->drop_modulus(input.packs[pack], input.packs[pack], 4);
    }
    vector<double> weights(36), variance(2, 1.0), bn_scale(2, sqrt(1.0 + 1e-5));
    for (size_t i = 0; i < weights.size(); ++i) weights[i] = (static_cast<int>(i % 9) - 4) * 0.02;
    auto compact = multiplexed_channel_conv2d_all_channels(input, 2, 1, 3, 3, weights, variance, bn_scale, 1e-5, runtime);
    auto bsgs = multiplexed_fused_conv2d_bsgs(input, 2, 1, 3, 3, weights, variance, bn_scale, 1e-5, runtime);
    vector<double> image_values;
    for(int ch=0;ch<2;++ch) for(int r=0;r<4;++r) for(int c=0;c<4;++c)
        image_values.push_back(value_at(ch,r,c));
    auto patches=encrypt_conv2d_im2col_patches(image_values,4,4,2,1,3,3,runtime,35);
    for(const auto &patch:patches.patches) if(patch.level()!=4) throw runtime_error("stem encryption must start at L4");
    auto channels=encrypted_conv2d_im2col_all_channels(patches,2,weights,variance,bn_scale,1e-5,runtime);
    auto stem=pack_channel_group_as_multiplexed_k1(channels,runtime);
    for (auto *result : {&compact, &bsgs, &stem})
    {
        double error = 0;
        for (int ch = 0; ch < 2; ++ch)
        {
            const auto &cipher = result->packs.at(multiplexed_cipher_index_for_channel(*result,ch));
            if (cipher.level() != (result == &bsgs ? 3 : 2) || abs(cipher.scale() / runtime.scale - 1) > 1e-10)
                throw runtime_error("convolution level or exact scale mismatch");
            Plaintext plain; runtime.decryptor.decrypt(cipher, plain);
            vector<complex<double>> decoded; runtime.encoder.decode(plain, decoded);
            for (int r = 0; r < 4; ++r) for (int c = 0; c < 4; ++c)
            {
                double expected = 0;
                for (int src = 0; src < 2; ++src) for (int kh = 0; kh < 3; ++kh) for (int kw = 0; kw < 3; ++kw)
                {
                    int ir = r + kh - 1, ic = c + kw - 1;
                    if (ir >= 0 && ir < 4 && ic >= 0 && ic < 4)
                        expected += weights[18 * ch + 9 * src + 3 * kh + kw] * value_at(src,ir,ic);
                }
                error = max(error, abs(decoded[multiplexed_slot_index(*result, ch, r, c)] - expected));
            }
        }
        cout << "operator=" << (result == &compact ? "compact_conv" : (result==&bsgs ? "bsgs_conv" : "low_level_stem")) << " max_error=" << error << '\n';
        // At N=32768 dense-secret rotations and 35-bit rescaling have a larger
        // rounding floor than the small-ring test (observed ~3e-5). Keep a
        // 1e-4 absolute operator budget; the full network separately checks
        // the accumulated error against its 1e-2 logit requirement.
        if (!isfinite(error) || error > 1e-4) throw runtime_error("convolution arithmetic mismatch");
    }
    vector<vector<complex<double>>> before_identity;
    auto observe=[&](const char *stage,const vector<Ciphertext> &packs) {
        vector<vector<complex<double>>> decoded(packs.size());
        for(size_t i=0;i<packs.size();++i) {
            Plaintext pt;runtime.decryptor.decrypt(packs[i],pt);runtime.encoder.decode(pt,decoded[i]);
            cout << "head_probe stage=" << stage << " pack=" << i << " expected=" << expected_pool[i]
                << " actual=" << decoded[i][0] << " selected_error=" << abs(decoded[i][0]-expected_pool[i]);
            if(!before_identity.empty()) cout << " refresh_selected_error=" << abs(decoded[i][0]-before_identity[i][0]);
            cout << '\n';
        }
        if(before_identity.empty())before_identity=std::move(decoded);
    };
    auto pooled = encrypted_multiplexed_head_average_pool(input, runtime.context.parameters_literal()->log_n(), 35, kResNet18Boundary, runtime,observe);
    if (pooled.cipher().level() != 2 || runtime.ordinary_refresh_calls != input.packs.size())
        throw runtime_error("head must refresh all source packs and drop to L2");
    Plaintext plain; runtime.decryptor.decrypt(pooled.cipher(), plain);
    vector<complex<double>> decoded; runtime.encoder.decode(plain, decoded);
    double pool_error = max(abs(decoded[0] - expected_pool[0]), abs(decoded[1] - expected_pool[1]));
    cout << "operator=head_pool source_packs=" << input.packs.size() << " max_error=" << pool_error << '\n';
    if (!isfinite(pool_error) || pool_error > 1e-3) throw runtime_error("head page compaction mismatch");
    vector<double> fc_weights{0.1, -0.2, 0.3, 0.4, -0.5, 0.6}, bias{0.1, 0.2, -0.3};
    const auto ids = runtime.context.crt_context()->parms_id_map();
    auto fc = prepare_fully_connected_bsgs_plain_plan(fc_weights, bias, 3, 2, pooled.logn(), ids.at(2), runtime.scale, ids.at(1), runtime.encoder);
    TensorCipher output;
    matrix_multiplication(pooled, output, fc, *runtime.evaluator, runtime.galois_keys, runtime.encoder);
    if (output.cipher().level() != 1) throw runtime_error("FC must output at L1");
    runtime.decryptor.decrypt(output.cipher(), plain); runtime.encoder.decode(plain, decoded);
    double fc_error = 0;
    for (int row = 0; row < 3; ++row)
        fc_error = max(fc_error, abs(decoded[row] - (bias[row] + fc_weights[2 * row] * expected_pool[0] + fc_weights[2 * row + 1] * expected_pool[1])));
    cout << "operator=fc output_level=1 max_error=" << fc_error << '\n';
    if (!isfinite(fc_error) || fc_error > 1e-3) throw runtime_error("FC arithmetic mismatch");
}
