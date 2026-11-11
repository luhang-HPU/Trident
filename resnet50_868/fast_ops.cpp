#include "fast_ops.h"
#include "parallel_utils.h"
#include "progress_log.h"
#include "poseidon/factory/poseidon_factory.h"
#include "poseidon/advance/homomorphic_linear_transform.h"
#include "../resnet20/parallel_dft.h"
#include <map>
#include <mutex>
#include <sstream>
#include <cstring>
#include <cmath>
#include <algorithm>
using namespace poseidon;
using namespace std;
FastLinearWorker::FastLinearWorker(const PoseidonContext &ctx)
    : context(ctx), encoder(context),
      evaluator(PoseidonFactory::get_instance()->create_ckks_evaluator(context)) {}
struct FastLinearState {
    vector<unique_ptr<FastLinearWorker>> workers;
    mutex mutex_;
    map<string, shared_ptr<const Plaintext>> constants;
    map<string, shared_ptr<MatrixPlain>> matrices;
    size_t bytes = 0, limit = size_t(16) * 1024 * 1024 * 1024, hits = 0, misses = 0;
    unique_ptr<trident::ParallelDft> dft;
    explicit FastLinearState(PoseidonRuntime &r) {
        if (auto *value = getenv("RESNET50_PLAINTEXT_CACHE_MB"))
            limit = stoull(value) * 1024 * 1024;
        if (limit > size_t(128) * 1024 * 1024 * 1024)
            throw invalid_argument("constant cache too large");
        for (size_t i = 0; i < resnet18_parallel_thread_count(48); ++i)
            workers.push_back(make_unique<FastLinearWorker>(r.context));
        dft = make_unique<trident::ParallelDft>(r.context, workers.size());
    }
};
FastLinearState &fast_state(PoseidonRuntime &r) {
    if (!r.fast_state)
        r.fast_state = make_shared<FastLinearState>(r);
    return *r.fast_state;
}
FastLinearWorker &fast_worker(PoseidonRuntime &r, size_t i) { return *fast_state(r).workers.at(i); }
double fast_plain_scale(const Ciphertext &ct, PoseidonRuntime &r) {
    return double(r.context.parameters_literal()->q().at(ct.level()).value());
}
static int norm(long long step, int slots) { return int((step % slots + slots) % slots); }
void fast_rotate(const Ciphertext &source, Ciphertext &out, long long step, PoseidonRuntime &r,
                 FastLinearWorker &w) {
    const int n = norm(step, r.slot_count);
    if (!n) {
        out = source;
        return;
    }
    const int signed_step = n > r.slot_count / 2 ? n - r.slot_count : n;
    w.evaluator->rotate(source, out, signed_step, r.galois_keys);
}
static uint64_t fingerprint(const vector<double> &v) {
    uint64_t h = 1469598103934665603ULL;
    for (double x : v) {
        uint64_t b;
        memcpy(&b, &x, 8);
        h = (h ^ b) * 1099511628211ULL;
    }
    return h;
}
static string key_for(const string &tag, const Ciphertext &ct, double scale) {
    ostringstream s;
    s << tag << ':' << std::hexfloat << scale;
    for (auto x : ct.parms_id())
        s << ':' << x;
    return s.str();
}
static shared_ptr<const Plaintext> constant(PoseidonRuntime &r, FastLinearWorker &w,
                                            const string &tag, const Ciphertext &ct,
                                            const vector<double> &values) {
    auto &state = fast_state(r);
    auto key = key_for(tag, ct, fast_plain_scale(ct, r));
    {
        lock_guard<mutex> guard(state.mutex_);
        auto it = state.constants.find(key);
        if (it != state.constants.end()) {
            ++state.hits;
            return it->second;
        }
    }
    auto plain = make_shared<Plaintext>();
    w.encoder.encode(values, ct.parms_id(), fast_plain_scale(ct, r), *plain);
    {
        lock_guard<mutex> guard(state.mutex_);
        ++state.misses;
        const auto bytes = plain->coeff_count() * sizeof(uint64_t);
        if (state.bytes + bytes <= state.limit) {
            auto [it, added] = state.constants.emplace(key, plain);
            if (added)
                state.bytes += bytes;
            return it->second;
        }
    }
    return plain;
}
// Includes direct spatial, placement, fold, pooling and BSGS head rotations.
// A missing step still uses the backend's signed NAF composition.
set<int> fast_rotation_plan(int slots) {
    set<int> steps{0};
    auto put = [&](long long step) {
        int s = norm(step, slots);
        if (s)
            steps.insert(s > slots / 2 ? s - slots : s);
    };
    for (int s = 1; s < slots; s *= 2) {
        put(s);
        put(-s);
    }
    for (auto [h, k] : vector<pair<int, int>>{{112, 1}, {56, 2}, {28, 4}, {14, 8}, {7, 16}}) {
        for (int y = -1; y <= 1; ++y)
            for (int x = -1; x <= 1; ++x)
                put(y * k * k * h + x * k);
        for (int local = 0; local < min(2048, 2 * k * k); ++local)
            put(-(local / (k * k)) * h * h * k * k - ((local % (k * k)) / k) * h * k - local % k);
    }
    // Head matrices use n1=64; all possible giants over the 2048-channel
    // compaction and the rectangular 1000x2048 FC are cheap to enumerate here.
    for (int s = 1; s < 64; ++s)
        put(s);
    for (int c = 0; c < 2048; ++c) {
        int k = 16, h = 7;
        long long source = (c / (k * k) % 2) * h * h * k * k + (c % (k * k) / k) * h * k + c % k;
        int s = norm(source - c, slots);
        put(s / 64 * 64);
        put(s % 64);
    }
    for (int s = -2047; s <= 2047; ++s) {
        int n = norm(s, slots);
        put(n / 64 * 64);
        put(n % 64);
    }
    return steps;
}
MultiplexedCipherGroup fast_conv(const MultiplexedCipherGroup &input, int co, int stride, int fh,
                                 int fw, const vector<double> &weights,
                                 const vector<double> &variance, const vector<double> &gain,
                                 double epsilon, PoseidonRuntime &r) {
    if ((stride != 1 && stride != 2) || fh % 2 != 1 || fw % 2 != 1 ||
        weights.size() != size_t(co * input.c * fh * fw) || variance.size() != size_t(co) ||
        gain.size() != size_t(co))
        throw invalid_argument("invalid fast convolution");
    auto &state = fast_state(r);
    const unsigned nw = state.workers.size();
    auto output = make_multiplexed_shape(input.h / stride, input.w / stride, co, input.k * stride,
                                         input.slot_count);
    const int kernels = fh * fw;
    vector<vector<Ciphertext>> rotated(input.packs.size(), vector<Ciphertext>(kernels));
    resnet18_parallel_for(nw, [&](size_t wi) {
        auto &w = fast_worker(r, wi);
        for (size_t p = wi; p < input.packs.size(); p += nw) {
            vector<int> steps;
            for (int y = 0; y < fh; ++y)
                for (int x = 0; x < fw; ++x)
                    steps.push_back(
                        norm(multiplexed_spatial_kernel_rotation_step(input, fh, fw, y, x),
                             r.slot_count));
            CpuHoistWorkspace workspace;
            CpuPreparedRotationSource prepared;
            w.evaluator->prepare_hoisted_rotations(input.packs[p], prepared);
            w.evaluator->rotate_many_prepared(prepared, steps, r.galois_keys, workspace,
                                              rotated[p]);
        }
    });
    vector<Ciphertext> channel_high(co);
    const string base = to_string(input.h) + ":" + to_string(input.w) + ":" + to_string(input.c) +
                        ":" + to_string(input.k) + ":" + to_string(stride) + ":" + to_string(fh) +
                        ":" + to_string(fw) + ":" + to_string(fingerprint(weights)) + ":" +
                        to_string(fingerprint(variance)) + ":" + to_string(fingerprint(gain)) +
                        ":" + to_string(fingerprint(vector<double>{epsilon}));
    resnet18_parallel_for(nw, [&](size_t wi) {
        auto &w = fast_worker(r, wi);
        auto &e = *w.evaluator;
        for (int oc = wi; oc < co; oc += nw) {
            Ciphertext high;
            for (size_t p = 0; p < input.packs.size(); ++p) {
                auto channels = multiplexed_channels_for_pack(input, p);
                for (int y = 0; y < fh; ++y)
                    for (int x = 0; x < fw; ++x) {
                        vector<double> v(r.slot_count, 0.0);
                        bool any = false;
                        for (int ic : channels) {
                            double a = weights[(oc * input.c + ic) * kernels + y * fw + x];
                            if (a == 0)
                                continue;
                            for (int oy = 0; oy < output.h; ++oy)
                                for (int ox = 0; ox < output.w; ++ox) {
                                    int iy = oy * stride + y - fh / 2,
                                        ix = ox * stride + x - fw / 2;
                                    if (iy < 0 || iy >= input.h || ix < 0 || ix >= input.w)
                                        continue;
                                    v[multiplexed_slot_index(input, ic, oy * stride, ox * stride)] =
                                        a;
                                    any = true;
                                }
                        }
                        if (!any)
                            continue;
                        auto plain = constant(r, w,
                                              base + ":w:" + to_string(oc) + ":" + to_string(p) +
                                                  ":" + to_string(y * fw + x),
                                              rotated[p][y * fw + x], v);
                        e.multiply_plain_accumulate(rotated[p][y * fw + x], *plain, high);
                    }
            }
            if (!high.is_valid())
                throw runtime_error("zero convolution channel");
            Ciphertext sum;
            e.rescale_dynamic(high, sum, input.packs[0].scale());
            for (int s = 1; s < input.k; s *= 2) {
                Ciphertext next;
                fast_rotate(sum, next, s, r, w);
                e.add(sum, next, sum);
            }
            for (int s = 1; s < input.k; s *= 2) {
                Ciphertext next;
                fast_rotate(sum, next, s * input.k * input.w, r, w);
                e.add(sum, next, sum);
            }
            // The layout currently has exactly two active pages.
            if (input.pages_per_cipher == 2) {
                Ciphertext next;
                fast_rotate(sum, next, input.page_size, r, w);
                e.add(sum, next, sum);
            } else if (input.pages_per_cipher != 1)
                throw invalid_argument("unsupported page count");
            Ciphertext shifted;
            fast_rotate(sum, shifted, multiplexed_output_channel_select_rotation_step(output, oc),
                        r, w);
            vector<double> select(r.slot_count, 0.0);
            const double scale = gain[oc] / sqrt(variance[oc] + epsilon);
            for (int y = 0; y < output.h; ++y)
                for (int x = 0; x < output.w; ++x)
                    select[multiplexed_slot_index(output, oc, y, x)] = scale;
            auto plain = constant(r, w, base + ":select:" + to_string(oc), shifted, select);
            e.multiply_plain(shifted, *plain, channel_high[oc]);
        }
    });
    resnet18_parallel_for(nw, [&](size_t wi) {
        auto &e = *fast_worker(r, wi).evaluator;
        for (size_t p = wi; p < output.packs.size(); p += nw) {
            Ciphertext high;
            for (int c : multiplexed_channels_for_pack(output, p)) {
                if (!high.is_valid())
                    high = std::move(channel_high[c]);
                else
                    e.add(high, channel_high[c], high);
            }
            e.rescale_dynamic(high, output.packs[p], input.packs[0].scale());
        }
    });
    resnet18_progress_log() << "fast_conv co=" << co << " input_packs=" << input.packs.size()
                            << " output_packs=" << output.packs.size()
                            << " cache_bytes=" << state.bytes << " cache_hits=" << state.hits
                            << " cache_misses=" << state.misses << endl;
    return output;
}
MultiplexedCipherGroup fast_stem_pool(const MultiplexedCipherGroup &input, int h, int width, int k,
                                      PoseidonRuntime &r) {
    auto &state = fast_state(r);
    unsigned nw = state.workers.size();
    auto output = make_multiplexed_shape(h, width, input.c, k, input.slot_count);
    resnet18_parallel_for(nw, [&](size_t wi) {
        auto &w = fast_worker(r, wi);
        auto &e = *w.evaluator;
        for (size_t p = wi; p < output.packs.size(); p += nw) {
            // Combine every channel sharing the same source pack/rotation into
            // one diagonal, rather than rotating once per channel and tap.
            map<pair<size_t, int>, vector<double>> diagonals;
            for (int c : multiplexed_channels_for_pack(output, p))
                for (int y = 0; y < 3; ++y)
                    for (int x = 0; x < 3; ++x)
                        for (int oy = 0; oy < h; ++oy)
                            for (int ox = 0; ox < width; ++ox) {
                                int iy = 2 * oy + y - 1, ix = 2 * ox + x - 1;
                                if (iy < 0 || iy >= input.h || ix < 0 || ix >= input.w)
                                    continue;
                                auto target = multiplexed_slot_index(output, c, oy, ox);
                                auto source = multiplexed_slot_index(input, c, iy, ix);
                                auto key =
                                    make_pair(multiplexed_cipher_index_for_channel(input, c),
                                              norm((long long)source - target, r.slot_count));
                                auto &v = diagonals[key];
                                if (v.empty())
                                    v.resize(r.slot_count);
                                v[target] += 1.0 / 9;
                            }
            Ciphertext high;
            for (auto &[key, v] : diagonals) {
                Ciphertext rotated;
                fast_rotate(input.packs[key.first], rotated, key.second, r, w);
                auto plain = constant(r, w,
                                      "stem_pool:" + to_string(input.h) + ":" + to_string(input.w) +
                                          ":" + to_string(input.k) + ":" + to_string(input.c) +
                                          ":" + to_string(p) + ":" + to_string(key.first) + ":" +
                                          to_string(key.second),
                                      rotated, v);
                e.multiply_plain_accumulate(rotated, *plain, high);
            }
            e.rescale_dynamic(high, output.packs[p], input.packs[0].scale());
        }
    });
    return output;
}
static Ciphertext matrix_apply(map<int, vector<double>> &diagonals, const Ciphertext &input,
                               const string &key, PoseidonRuntime &r) {
    auto &state = fast_state(r);
    auto &w = fast_worker(r, 0);
    string full = key_for(key, input, fast_plain_scale(input, r));
    auto &matrix = state.matrices[full];
    if (!matrix) {
        matrix = make_shared<MatrixPlain>();
        vector<int> rotations;
        gen_linear_transform_bsgs(
            *matrix, rotations, w.encoder, diagonals, input.level(), fast_plain_scale(input, r), 1,
            r.context.parameters_literal()->log_slots(), min(64, r.slot_count));
    }
    LinearMatrixGroup group;
    group.data().push_back(*matrix);
    group.set_step(1);
    Ciphertext output;
    state.dft->evaluate(input, group, output, r.galois_keys);
    return output;
}
Ciphertext fast_global_pool(const MultiplexedCipherGroup &input, double boundary,
                            PoseidonRuntime &r) {
    auto &state = fast_state(r);
    const unsigned nw = state.workers.size();
    vector<Ciphertext> spatial(input.packs.size());
    resnet18_parallel_for(nw, [&](size_t wi) {
        auto &w = fast_worker(r, wi);
        auto &e = *w.evaluator;
        for (size_t p = wi; p < input.packs.size(); p += nw) {
            Ciphertext columns;
            for (int x = 0; x < input.w; ++x) {
                Ciphertext term;
                fast_rotate(input.packs[p], term, x * input.k, r, w);
                if (!columns.is_valid())
                    columns = std::move(term);
                else
                    e.add(columns, term, columns);
            }
            Ciphertext rows;
            for (int y = 0; y < input.h; ++y) {
                Ciphertext term;
                fast_rotate(columns, term, y * input.k * input.k * input.w, r, w);
                if (!rows.is_valid())
                    rows = std::move(term);
                else
                    e.add(rows, term, rows);
            }
            vector<double> mask(r.slot_count, 0.0);
            for (int c : multiplexed_channels_for_pack(input, p))
                mask[multiplexed_slot_index(input, c, 0, 0)] = 1;
            auto plain =
                constant(r, w,
                         "global_row:" + to_string(input.h) + ":" + to_string(input.w) + ":" +
                             to_string(input.k) + ":" + to_string(input.c) + ":" + to_string(p),
                         rows, mask);
            e.multiply_plain(rows, *plain, spatial[p]);
            e.rescale_dynamic(spatial[p], spatial[p], input.packs[0].scale());
        }
    });
    Ciphertext compact;
    for (size_t p = 0; p < input.packs.size(); ++p) {
        map<int, vector<double>> diagonals;
        for (int c : multiplexed_channels_for_pack(input, p)) {
            int step = norm((long long)multiplexed_slot_index(input, c, 0, 0) - c, r.slot_count);
            auto &v = diagonals[step];
            if (v.empty())
                v.resize(r.slot_count);
            v[c] = boundary / (input.h * input.w);
        }
        auto part = matrix_apply(diagonals, spatial[p],
                                 "global_compact:" + to_string(input.h) + ":" + to_string(input.w) +
                                     ":" + to_string(input.k) + ":" + to_string(input.c) + ":" +
                                     to_string(p) + ":" + to_string(boundary),
                                 r);
        if (!compact.is_valid())
            compact = std::move(part);
        else
            r.evaluator->add(compact, part, compact);
    }
    return compact;
}
Ciphertext fast_fc(const Ciphertext &features, int count, const vector<double> &weights,
                   const vector<double> &bias, int classes, PoseidonRuntime &r) {
    if (weights.size() != size_t(count * classes) || bias.size() != size_t(classes) ||
        classes > r.slot_count || count > r.slot_count)
        throw invalid_argument("invalid packed FC");
    map<int, vector<double>> diagonals;
    for (int row = 0; row < classes; ++row)
        for (int col = 0; col < count; ++col) {
            int step = norm(col - row, r.slot_count);
            auto &v = diagonals[step];
            if (v.empty())
                v.resize(r.slot_count);
            v[row] = weights[row * count + col];
        }
    auto out = matrix_apply(diagonals, features,
                            "FC:" + to_string(count) + ":" + to_string(classes) + ":" +
                                to_string(fingerprint(weights)),
                            r);
    vector<double> b(r.slot_count);
    copy(bias.begin(), bias.end(), b.begin());
    Plaintext plain;
    auto &w = fast_worker(r, 0);
    w.encoder.encode(b, out.parms_id(), out.scale(), plain);
    w.evaluator->add_plain(out, plain, out);
    return out;
}
