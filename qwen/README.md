# Qwen CPU Plaintext Inference

This directory contains the CPU reference path that will be used to validate the
future CKKS implementation. It currently implements:

Detailed architecture and operator documentation:
[ARCHITECTURE.md](ARCHITECTURE.md).

Current Chinese progress report and presentation summary:
[PROGRESS_REPORT_20260803_ZH.md](PROGRESS_REPORT_20260803_ZH.md).

CKKS design, implementation status, validation results, and commands:
[HE_INFERENCE_PLAN.md](HE_INFERENCE_PLAN.md).

ResNet-style reduced-depth Chebyshev evaluation and level accounting:
[HE_LOW_DEPTH_CHEBYSHEV_ZH.md](HE_LOW_DEPTH_CHEBYSHEV_ZH.md).

- Hugging Face `config.json` parsing
- single-file and sharded `safetensors` loading
- F64, F32, F16, and BF16 weight conversion
- token embedding and the complete decoder layer stack
- RMSNorm
- Q/K/V projections with optional bias
- Qwen split-half RoPE
- causal grouped-query attention
- prefill and decode KV cache
- output projection and residual
- RMSNorm and SwiGLU MLP
- final RMSNorm and LM head
- top-k logits and greedy token-ID generation

With no arguments, the executable uses a deterministic small configuration and
synthetic weights. This keeps core correctness tests independent of model
downloads. A real checkpoint can be supplied with `--model`; input currently
uses token IDs so the C++ inference core does not depend on a tokenizer library.

Build and run:

```bash
cmake -S . -B build
cmake --build build --target qwen_plain qwen_plain_tests -j2
./build/qwen/qwen_plain_tests
./build/qwen/qwen_plain --sequence 8 --threads 4
```

Run a real Qwen2/2.5 checkpoint:

```bash
./build/qwen/qwen_plain \
  --model /path/to/Qwen2.5-0.5B \
  --input-ids 1,9707,11 \
  --top-k 5 \
  --threads 16
```

Greedy generation:

```bash
./build/qwen/qwen_plain \
  --model /path/to/Qwen2.5-0.5B \
  --input-ids 1,9707,11 \
  --max-new-tokens 8 \
  --threads 16
```

The plaintext implementation intentionally uses the same operator boundaries
planned for the encrypted path. It does not link Poseidon and has no GPU
dependency.

## Official Qwen2.5-0.5B validation

Download the official base checkpoint into:

```text
Trident/qwen/pretrained_parameters/Qwen2.5-0.5B
```

Then run the reproducible CPU comparison:

```bash
python3 Trident/qwen/tools/validate_hf_checkpoint.py --threads 16
```

The validator runs the local checkpoint through Hugging Face Transformers with
eager attention and float64 parameters, runs the C++ executable with the same
token IDs, and compares the embedding, every decoder-layer output, final
RMSNorm, last-token logits, and eight greedy KV-cache decode steps. Raw
comparison tensors are written to `Trident/qwen/validation_output`.

## Native fused SiLU bootstrap (CPU, experimental)

`qwen_he_mlp`, `qwen_he_stack`, and `qwen_he_generate` accept
`--silu-bootstrap-profile FILE_OR_LAYER_DIRECTORY`. The decoder then calls
`encrypted_functional_silu` between the existing gate/up projections and
the existing encrypted product/down projection. Without this option the
original polynomial activation remains selected.

The option selects a dedicated full-slot **N=32768 / slots=16384**, scale40,
H=32 context using `SiluBootstrapPlan::modulus_bits()`. The default token
stride is 8192 with one logical token per ciphertext, so all 4864 FFN
coordinates fit in one ciphertext. For degree31, Q is `[42, 40x4, 42x15]`
(20 primes, nominal 832 bits) and P is `[48]`, for **880 bits including Q+P**.
Degree15 uses `[42, 40x5, 42x14]` and P=`[48]` (878 bits). The adapter rejects
plans and actual contexts above the 881-bit Q+P budget. This remains an
experimental H=32 sparse-secret profile with security-level checks disabled;
meeting the bit budget does not establish 128-bit security for this secret
distribution. Smaller-ring regression tests
use explicit ring/stride arguments and do not change the CLI default.
Rebuild both Poseidon and Trident against
the current headers; legacy ciphertexts, keys, and encoded weights from other
parameter profiles cannot be reused. Prepared bootstrap matrices are cached
per runtime and frozen target. Input/output masks cover partial feature chunks
and token groups. For degree31, output is L4 before masking, L3 after masking,
L2 after the gate product, and L1 after the down projection. Decoder callers
must keep the up branch at L3 or higher; the CLI restores the MLP input refresh
boundary for this route. Degree15 leaves one additional application level.
The compact chain keeps scale40 and the same fitted activation, removes four
spare output levels, and lowers bootstrap working moduli from 45 to 42 bits.

Generate a fit in the Poseidon root, then use an existing official checkpoint:

```bash
OPENBLAS_NUM_THREADS=1 python3 experiments/qwen_silu_bootstrap/generate_profile.py \
  --bound 8 --degree 31 --output /tmp/qwen-silu-b8.json

build/qwen/qwen_he_mlp --model /path/to/Qwen2.5-0.5B \
  --token-id 9707 --silu-bootstrap-profile /tmp/qwen-silu-b8.json

build/qwen/qwen_he_stack --model /path/to/Qwen2.5-0.5B \
  --input-ids 9707,11 --max-layers 1 --he-mode bootstrap-mock \
  --silu-bootstrap-profile /tmp/qwen-silu-b8.json
```

Here `build` is the Trident CMake build directory linked to the rebuilt Poseidon
library. A file applies one bound-specific fit to every selected layer. A
directory supplies `layer_0.json`, `layer_1.json`, etc.; all files must use the
same harmonic degree/level plan. SiLU fits are not homogeneous in their input
bound: generate each fit for its declared range. The plaintext diagnostic
reference rejects out-of-range gate values; encrypted range checks are not
performed. The bound 8 above is an example, not a model-wide calibration.

The MLP executable uses native fused activation without refreshes inside the
FFN. Stack/generation currently accept this option only with
`--he-mode bootstrap-mock`: **SiLU uses real native CKKS bootstrap, while the
other refresh boundaries still decrypt/re-encrypt**. Logs label both behaviors.
This integration does not establish fully homomorphic 24-layer inference,
GPU support, pretrained-model accuracy, or an approved security level.

The integration tests run the actual decoder call path, packed dirty-padding
cases, and a synthetic sparse-weight `896 -> 4864 -> 896` FFN through the
existing BSGS linear operators, including the default N=32768 single-cipher
packing (`qwen_functional_silu_width32k`). Run them with:

```bash
ctest --test-dir build -R '^qwen_functional_silu_' --output-on-failure
```

For separate preparation and forward timings, build `qwen_silu_benchmark` and
run from the Poseidon root:

```bash
OMP_NUM_THREADS=2 build/qwen/qwen_silu_benchmark \
  experiments/qwen_silu_bootstrap/profiles/silu_b8_d31.json 3 2
```

This runs three single-token synthetic sparse-weight `896 -> 4864 -> 896`
FFNs with cached encoded weights, then two two-token demo decoder forwards
(`hidden=8`, `intermediate=16`) using the same N=32768 context. Context/key
generation, bootstrap matrices, weight encoding, and input/output conversion
have separate timers. Decoder weight encoding and mock refreshes remain
inside its forward timer, as in the current decoder implementation. Output
verification is outside forward timers. These are component and demo timings,
not the throughput of the full pretrained Qwen2.5-0.5B model.

### Compact native single-token network experiment

`qwen_he_compact` connects the original model weights and existing encrypted
linear/RoPE/SwiGLU operators to a new short-chain schedule. Identity refresh,
inverse square root and SiLU all use native functional bootstrapping. It never
calls the decrypt/re-encrypt refresh path. The server implementation is in
`he/compact_native.cpp`; client verification and the original plaintext LM head
are in `qwen_he_compact.cpp`.

This experiment supports a one-token prefill and one generated token. The
single causal attention probability is exactly one, so attention repeats the
encrypted value heads according to GQA. Q/K projections and RoPE are still
computed and checked. Multi-token prefill, subsequent decode steps and a fully
encrypted LM head are not implemented by this runner.

The parameters are N=32768, scale40, H=32, Q=[42,40,40,40,40,42 x 15]
(832 bits), P=[48], Q+P=880 bits. These remain experimental sparse-secret
parameters. Each native functional bootstrap returns L4. RMSNorm computes
variance at L2, bootstraps its inverse square root to L4, multiplies the input
and norm weights to L2, then refreshes to L4. SwiGLU is refreshed at L2 before
the down projection; residual outputs are refreshed to L4 for the next layer.
Each decoder layer executes nine functional bootstraps, including one SiLU.

The public offline calibration fixes every profile and feature partition for
the recorded prompt. A few large positive gate coordinates use SiLU(x) ~= x;
large negative coordinates use zero. Positive contributions use rows from the
original up weight and are added before the product refresh. The remaining
coordinates use the fitted native SiLU kernel. Calibration records these
indices, their sampled product error and SHA256 hashes of the checkpoint and
exact traces. No encrypted range test is performed. This is a fixed-prompt
experiment, not a general prompt calibration.

From the Poseidon root, prepare exact traces with the existing `qwen_plain`
`--dump-trace-dir` option, then:

```bash
OPENBLAS_NUM_THREADS=1 python3 experiments/qwen_silu_bootstrap/prepare_compact_network.py \
  --model /path/to/Qwen2.5-0.5B --token 9707 \
  --trace /path/to/exact_9707 --output /path/to/compact_9707

OPENBLAS_NUM_THREADS=1 python3 experiments/qwen_silu_bootstrap/prepare_precision_profiles.py \
  --source /path/to/compact_9707 --output /path/to/compact_9707_precision

python3 experiments/qwen_silu_bootstrap/run_compact_network.py \
  --binary /path/to/trident-build/qwen/qwen_he_compact \
  --profiles /path/to/compact_9707_precision --output /path/to/new-run-directory
```

The launcher verifies the checkpoint and exact-trace hashes, then detaches the
process so disconnecting the chat does not stop the benchmark. `launch.json`
records its PID, command and binary hash. `network.log` records stage timings
and errors; `results.json` records progress atomically and distinguishes
`running`, `FAIL`, `PARTIAL_PASS` and full-network `PASS`. `--max-layers 1`
is available for diagnosis and is always labelled partial. Full-network speed
requires all 24 layers, final norm and the generated-token comparison to pass.

Server time includes dense weight encoding, encrypted arithmetic and native
bootstraps. Key generation, bootstrap matrix preparation, client diagnostics
and the plaintext LM head have separate timers. Continuous small-ring native
composition, both SiLU tails and rejection of mock runtimes are covered by
`qwen_compact_native_tests`. These correctness tests do not measure the
official model's speed.

### Isolated SiLU accuracy measurement

`qwen_silu_accuracy` measures the unchanged native kernel at the compact
network's actual N=32768, scale40, Q=832/P=48-bit parameters. The older
`poseidon_silu_bootstrap_tests` executable uses wider default working moduli
and P=51, so its results must not be presented as this 880-bit configuration.

The isolated measurement reports FP64 approximation error, encryption/input
round-trip error, native output versus the frozen approximation, and total
error versus a stable FP64 SiLU oracle. It records maximum absolute error,
RMSE, percentiles, imaginary leakage, the worst input/slot, and individual
samples in CSV. Relative errors exclude reference magnitudes below 0.01.
Full-slot grids cover each of the network's ten fitted bounds, with additional
samples near zero, in the negative region, and at interval endpoints. Bounds
8, 11 and 17 are repeated with every independent key.

Official-model cases freshly encrypt the exact gate traces from all 24 layers
and call the production `encrypted_functional_silu` adapter. The fixed public
tail partition is reported separately: positive tails are copied with an
encrypted plaintext-mask multiplication and added to the native result;
negative tails are cleared. This assembles a standalone activation at L2 and
checks its product with a freshly encrypted exact up trace at L1. It tests
activation accuracy and multiplication amplification; upstream projection or
RMSNorm error and the full decoder's extra masked up projection are outside
this isolated experiment. Grid cases have no tail approximation.
The product error also includes up-input encryption and multiplication/rescale
error. Collection separately computes measured activation error times the
exact up values, and decomposes the worst product point, so the total product
error is not incorrectly attributed to the activation kernel.

From the Poseidon root, after building the `qwen_silu_accuracy` target:

```bash
python3 experiments/qwen_silu_bootstrap/run_silu_accuracy.py \
  --binary /path/to/trident-build/qwen/qwen_silu_accuracy \
  --profiles experiments/qwen_silu_bootstrap/official_network/compact_9707 \
  --output /path/to/new-accuracy-directory --shards 3

# After every key trial has completed:
python3 experiments/qwen_silu_bootstrap/run_silu_accuracy.py \
  --output /path/to/new-accuracy-directory --collect
```

The launcher checks exact-trace hashes and detaches each trial. Different
processes generate independent keys; their public-key identifiers are checked
when collecting. Timing under concurrent trials is diagnostic and must not
be used as a standalone speed benchmark. Completion and the declared 1e-5
absolute accuracy target have separate fields; exceeding the target retains
all measurements instead of terminating the experiment. The optional
`--log-n 10` executable argument is only for small-ring harness checks; the
collector rejects those as substitutes for the real-ring measurements.

### Precision revision for the 880-bit native graph

The precision build retains N=32768, Q=832/P=48 bits and the original network
acceptance thresholds. Ciphertext products keep their actual post-rescale
scale. `PreparedSiluBootstrap` accepts that input scale and folds the correct
normalization into its StC matrices. Encoding a fractional correction at
scale one and then changing ciphertext scale metadata caused a systematic
product error; that path has been removed.
StC uses an explicit change of working unit: for input scale S, it interprets
the working message as (S/2^40)*x, shifts the center by the same factor, and
uses gain q0/S*phase/bound. These paired operations preserve the raw target
q0*phase*(x-center)/bound while keeping its final multiplication within L1.

For the compact single-token layout, a reversible one-slot rotation around
the functional kernel moves the measured slot-zero artefact into the final
physical padding slot. All logical hidden/FFN coordinates are returned to
their original positions. Compact tensors must leave padding in their block;
this is not a claim that every physical slot of a full-slot test became more
accurate. The full-slot accuracy harness still records the padded-slot error.
RMSNorm forms an unrescaled square, applies the logical-feature/mean mask,
and reduces at high precision. Its two rescalings occur after reduction,
retaining scale 2^56 for the variance at the original L2 boundary. The inverse
bootstrap consumes this actual scale. No additional modulus primes are used;
every logical input feature still contributes to the variance.
The mask is tested against bounded padding noise; CKKS masks are
approximate and do not exactly clear arbitrary unbounded payloads.

`prepare_precision_profiles.py` builds midpoint-centered identity intervals
from the same public exact traces, includes zero for every physical padding
slot, and adds an interval-width margin before rounding the radius upwards.
This reduces wasted range on large residual and SwiGLU states. The SiLU
bound-11 fit uses phase 0.4: its coefficient L1 norm falls from about 1964 to
18.18 while its sampled FP64 error remains below 4e-9. Model weights are
unchanged. These are still frozen ranges for token 9707, not a general-prompt
calibration.

Use separate builds when retaining baseline binaries: the prepared-bootstrap
plan and constructor ABI have changed. The current precision builds are
`build-cpu-qwen-precision` for Poseidon and `build-qwen-precision` for Trident.
Prepared transforms are shared when their context, plan, bound, phase and
input scale agree; distinct target fits and centers retain their own profiles.
`qwen_precision_tests` checks truthful multiplication scale, large signed
values, five consecutive native identity refreshes (including logical feature
zero), and the padding-safe RMSNorm path. Its optional final `rms-only`
argument isolates the variance check. A full network result still requires
all 24 layers, final norm, logits tolerance and generated-token agreement;
component tests and a launched background process do not constitute that pass.
The network launcher freezes the executable, shared library and calibration
profiles in each output directory and starts a separate process session, so
disconnects and subsequent development builds do not change the running job.

For an end-to-end diagnostic that continues after accuracy violations, pass
`--validation-mode report-only` to `run_compact_network.py` (or directly to
`qwen_he_compact`). The default remains `strict`. Report-only mode records the
original stage, final-hidden and logits tolerances and their violations but
does not stop on those violations or on a generated-token mismatch. Nonfinite
results and execution/parameter errors remain fatal. A full diagnostic ends
with `COMPLETED_DIAGNOSTIC`, not `PASS`; inspect `within_precision_thresholds`,
`threshold_violation_count` and `token_match` separately.

Final client outputs are saved as `final_hidden.f64` and `logits.f64`
(little-endian float64). The JSON report includes their reference paths,
maximum and RMS errors, and predicted/reference top-10 token logits. These
outputs still use the existing client plaintext LM head and fixed-token
calibration. `qwen_validation_policy_tests` checks that report-only mode
continues after numerical/token mismatches while strict mode rejects them.

Poseidon supplies the functional bootstrap, fractional polynomial intervals
and indexed polynomial compatibility needed by this Qwen build. Trident
supplies the model operators, short-chain schedule, CLI and diagnostics.
Both repositories must be built against matching headers and libraries.
The paired Poseidon implementation is commit `58622fdc` on `gs/feat-hoist`.
Stable profiles and reproducible launch/calibration scripts are versioned in
Poseidon's `experiments/qwen_silu_bootstrap`; raw logs, CSVs, binaries and
run-specific absolute-path manifests stay locally ignored. Small-ring tests
use the checked-in fixtures, without requiring a downloaded checkpoint or a
previous official-network run directory.

The checked-in `validation_summary.json` is an evidence snapshot, not a claim
that the full network passed: the strict precision revision completed 21
layers, then rejected layer 22's output at 0.0248422 maximum absolute error
against its 0.020874 tolerance. The observed output was still L4. The
report-only rerun is separate; inspect its local `results.json` for completion,
logits errors and token agreement. A report-only completion does not imply
that the original numerical tolerances passed.
