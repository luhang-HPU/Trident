# ResNet20 单密文推理与卷积融合

默认构建使用 Q19。Q20 提供 32-bit 和 36-bit 两个互斥选项，分别在独立目录构建。两版均可给融合程序加上 `--spectral`。下表的层数按单条串行路径计算。

| 版本 | 第 0 张图的运行示例 | 卷积与 S2C | 升模后 C2S |
|---|---|---|---|
| Q19 默认版 | `resnet20 0 0 --fast` | 卷积 1 层，S2C 2 层 | 2 层 |
| Q20 明密文预测对照 | `resnet20_q20_32bit 0 0 --fast --compare-top1` | 卷积 1 层，S2C 2 层 | 3 层 |
| Q20 九分支融合 | `resnet20_fused_s2c_32bit 0 0` | 融合 3 层 | 3 层 |
| Q20 频域融合 | `resnet20_fused_s2c_32bit 0 0 --spectral` | 融合 3 层，按卷积类型保留 1、3 或 4 个 L1 分支 | 3 层 |
| Q20 频域融合，877 bit | `resnet20_fused_s2c_36bit 0 0 --spectral` | 同上 | 3 层 |

两个融合模式共用 `../resnet_neujeans_q19/engine.cpp` 和 `engine.h`，均直接对比明文与密文的 Top-1。下文的 30 张图片对照命令仅针对 Q20 普通版。

## Q20 频域融合精度对照

| 选项 | Q 位宽，从 q₀ 起 | P 位宽 | 标称 QP | 应用及自举 scale |
|---|---|---|---:|---:|
| `RESNET20_Q20_32BIT` | `[32,25,24,24] + [32]×16` | `[40]×5` | 817 bit | 2³² |
| `RESNET20_Q20_36BIT` | `[36,25,25,25] + [36]×16` | `[38]×5` | 877 bit | 2³⁶ |

两版使用 N=32768、16384 个槽，自适应 HYBRID 顶层均为 dnum=4。每张图执行 19 次自举。卷积与 S2C 从 L3 到 L0，升模至 L19，C2S 到 L16，再用 C23、三次平方和 D31 返回 L3。QP 位数仅用于预算检查。两版同时改变了 scale、Q 和 P，实测差异反映整套参数的效果。

以下命令从 Poseidon 根目录依次测试相同的三张图片。每版在一个进程内复用密钥。

```bash
src=Trident/resnet20_dnum4_precision
unset RESNET20_FIXED_DNUM RESNET20_HYBRID_MODE
export OMP_NUM_THREADS=1 RESNET20_THREADS=8 RESNET20_BOOTSTRAP_THREADS=8 RESNET20_KEYGEN_THREADS=8
for bits in 32 36; do
  b="Trident/build-resnet20-compare-${bits}"
  cmake -S "$src" -B "$b" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
    "-DRESNET20_Q20_${bits}BIT=ON" -DPOSEIDON_BINARY_DIR="$PWD/build-cpu-hoist"
  cmake --build "$b" -j8
  ctest --test-dir "$b" --output-on-failure
  "$b/resnet20_fused_s2c_${bits}bit" 0 2 --spectral --diagnostics > "$b/spectral.log"
done
```

按图比较 `plain_top1`、`decrypted_top1` 和 10 个分数的最大绝对误差 `max_logit_error`。原有 0.01 门槛与 Top-1 一致性分别判断。普通版的 36-bit 程序名为 `resnet20_q20_36bit`，对其 `--compare-top1` 日志运行 `compare_top1.py` 时需加 `--scale-bits 36`。

## 877-bit 版的 HYBRID 并行执行与分层建钥

可选的 `RESNET20_PARALLEL_HYBRID` 需要同时构建带有 `cpu_hybrid_workers.h` 接口的 Poseidon CPU 库。默认关闭该选项，以便继续链接原有的 CPU 库。在 Poseidon 根目录执行以下命令。

```bash
core=build-cpu-877-fast
b=Trident/build-resnet20-opt-877bit
cmake -S . -B "$core" -DCMAKE_BUILD_TYPE=Release -DPOSEIDON_BUILD_CPU_TESTS=ON \
  -DPOSEIDON_BUILD_GPU=OFF -DPOSEIDON_BUILD_EXAMPLES=OFF -DPOSEIDON_USE_OPENMP=OFF \
  -DPOSEIDON_BUILD_TRIDENT_RESNET20=OFF -DPOSEIDON_USE_ZLIB=OFF -DPOSEIDON_USE_ZSTD=OFF \
  -DPOSEIDON_USE_MSGSL=OFF -DFETCHCONTENT_SOURCE_DIR_SPDLOG="$PWD/third_party/spdlog"
cmake --build "$core" -j8
cmake -S Trident/resnet20_dnum4_precision -B "$b" -DCMAKE_BUILD_TYPE=Release \
  -DRESNET20_Q20_36BIT=ON -DRESNET20_PARALLEL_HYBRID=ON \
  -DPOSEIDON_BINARY_DIR="$PWD/$core" -DBUILD_TESTING=ON
cmake --build "$b" -j8
unset RESNET20_FIXED_DNUM RESNET20_HYBRID_MODE
export OMP_NUM_THREADS=1 RESNET20_THREADS=8 RESNET20_BOOTSTRAP_THREADS=8 RESNET20_KEYGEN_THREADS=8
ctest --test-dir "$core" --output-on-failure
ctest --test-dir "$b" --output-on-failure
"$b/resnet20_fused_s2c_36bit" 0 0 --spectral
"$b/resnet20_fused_s2c_36bit" 0 1 --spectral --diagnostics --compare-hybrid
```

在融合程序中，普通 HYBRID 切换按分解块、RNS 素数和密文分量分阶段并行。多项式和 DFT 已有并行任务时，按外层并发数分配每个任务的线程预算。各素数至多 60 bit 且分解块数不超过 256 时，逐系数乘积可在 128 bit 中累加后统一约减。其余配置回退到原有实现。

对于自适应或固定 dnum 的 Q20，卷积与分类头只生成 Q2、Q3、Q4 所需的低层旋转密钥，C2S 和共轭另外保留 Q17 至 Q20。每个旋转仍保留顶层键，满足库的存在性检查。这里的 Q 数量等于 level 加一。这套裁剪只用于融合程序，若增加旋转位置，需要同步更新 `FusedRotationGenerator::needs`。

`--compare-hybrid` 在相同输入密文及同一套密钥上逐图交替执行原始与优化路径，最终密文的元数据及所有 RNS 字必须一致。两条路径都使用精简的旋转键集合。日志中 `hybrid_workers=0` 代表原有密钥切换内核，外层多项式和 DFT 仍可并行。每条路径按 `linear_s + refresh_s` 统计密文前向。诊断模式还会按阶段记录自举时间。测完整进程的峰值内存与初始化时间时，请分别运行开启和关闭构建选项的单独进程。

## 默认 Q19 精度修复版（881-bit）

当前默认按 Q 层自适应选择 dnum/P，并保留固定 `dnum=4` 对照；carrier 为23次，ReLU激活仍为原冻结D31。N=32768、初始QP预算881 bit保持不变。以下历史耗时不代表新自适应模式的结果。

历史固定P的carrier23方案曾在前10张得到100个logits通过0.01门槛，预测与明文D31 **10/10一致**，最大偏差 **0.00630402**，平均纯推理 **159.5777秒/张**；这不是当前动态P方案的性能结论。见[历史carrier23结果](OPTIMIZATION_RESULTS.zh-CN.md)。

此前carrier31精度修复版的170.2733秒/张及验证保留在[历史结果](RESULTS.zh-CN.md)；更早859-bit版仍在`../resnet20_dnum4/`。无训练或重新拟合。

参数：N=32768，16384 slots；Q 位宽按低到高为 `[38,25,24,24] + [38]×15`，共 19 个 Q、681 bit；P 最大链为 5×40=200 bit；初始 QP 预算 881 bit。自适应模式在现有 P 池中选择每层最小可行 dnum，再选择满足分组宽度和精确整数乘积上界的最短 P 前缀。应用和自举密文 scale 均为 2^38。计算素数位宽和密文 scale 可以不同，卷积按实际被移除素数设置明文 scale。

```text
L3 → 卷积/BN 增益合并，1 层 → L2 → StC，2 层 → L0
   → q0 稀疏封装 → ModRaise L18 → 切回均匀三元主密钥
   → CtS，2 层 → L16 → carrier C23（可切C31），5 层 → L11
   → 3 次平方 → L8 → 谐波 D31，5 层 → L3
分类头：L3 → AvgPool L2 → FC L1。
```

每张 19 次融合。BN 偏置、残差相加不额外消耗 level；下采样 shortcut 消耗 1 层，再与 L2 主分支相加。主密钥、q0 临时 H=32 封装及原有共享 hoisting、并行多项式求值保留。高 QP 评估键仍在均匀三元主密钥下。881-bit 表及 `tc128` 预算检查不是完整方案的具体安全认证；完整安全状态仍为 unassessed。

在 Poseidon 根目录构建、运行：

```bash
cmake -S Trident/resnet20_dnum4_precision -B Trident/build-resnet20-dnum4-precision \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DPOSEIDON_BINARY_DIR="$PWD/build-cpu-hoist"
cmake --build Trident/build-resnet20-dnum4-precision -j8
OMP_NUM_THREADS=1 ctest --test-dir Trident/build-resnet20-dnum4-precision --output-on-failure

OMP_NUM_THREADS=1 RESNET20_THREADS=8 RESNET20_BOOTSTRAP_THREADS=8 RESNET20_KEYGEN_THREADS=8 \
  RESNET20_CTS_BSGS_LOG_RATIO=2 RESNET20_PLAINTEXT_CACHE_MB=16384 \
  Trident/build-resnet20-dnum4-precision/resnet20 0 9 --fast --inference-only --warmup 1 --carrier-degree 23
```

默认启用自适应 CPU HYBRID，也可显式设置 `RESNET20_HYBRID_MODE=adaptive`。
降层时实际使用 `(Q=19,P=5,dnum=4)` → `(16,4,4)` → `(15,5,3)` → `(10,5,2)` → `(5,5,1)` → `(1,1,1)`。
P 在 dnum 降低时可以增长；自举升回高 Q 时选择该层配套的 RNS 表与预生成密钥，计时区间内不建钥。
这是参照 GPU 的最小可行 dnum 规则，不声称得到 CPU 全局最快配置；首版不把退役 Q 素数借作 P，最大 P 池仍是原来的 5 个素数，所有实际 Q/P 都是原始基的子集。

对照旧方案时设置 `RESNET20_FIXED_DNUM=4`（或 `RESNET20_HYBRID_MODE=fixed`）。此时 dnum 恒为4，P仍随Q缩短，Q不足4时保留尾部空分组。
历史固定 P 基线用 `RESNET20_FIXED_DNUM=0`（或 `RESNET20_HYBRID_MODE=legacy`）。选择自适应模式时需取消 `RESNET20_FIXED_DNUM`，冲突配置会报错。程序和每张图的日志均记录实际模式与Q19至Q1的完整计划。
`RESNET20_THREADS` 和 `RESNET20_BOOTSTRAP_THREADS` 控制推理线程，
`RESNET20_KEYGEN_THREADS` 可单独设置建钥线程（默认跟随应用线程）。
`RESNET20_RESULT_DIR` 可将本次日志写入独立目录。并行建钥合并会保留全部层级密钥。

2026-11-30同版CPU核、8/8/8线程、每种模式预热1次后测图0–2的对照：固定P纯推理均值152.147秒，固定dnum动态P均值140.923秒，耗时少7.38%。
当前按层预生成评估密钥，旋转建钥从17.369秒增至174.731秒，进程峰值内存从38.79 GiB增至220.48 GiB；收益主要体现在复用密钥后的持续推理。
两组共60个logits全部通过原0.01误差门槛。逐层规则、测试及完整测量见[本轮结果](../../test-results/hybrid-fixed-dnum-20261130/summary.json)。

2026-12-01自适应版本同版8线程、各预热1次后测图0：固定dnum为138.636秒，自适应为138.662秒，纯推理持平；旋转建钥耗时少20.47%，峰值内存少19.32%。两组20个logits均通过0.01门槛。实现范围、逐层/ASAN验证、限制和完整清单见[自适应版本结果](../../test-results/hybrid-adaptive-dnum-20261201/README.zh-CN.md)。

核心库需与当前 Poseidon 头文件匹配，并支持自适应 dnum、共享 hoisting 与并行冻结多项式接口。应用构建仅在 Trident 内，无需修改 Poseidon 根 CMake。结果在本目录 `result/`。16 GiB 是卷积明文缓存上限，可调低，但会增加重新编码开销；缓存不保存推理密文。

`encrypted inference time` 仅统计密文前向，排除建钥、输入加密、预热、明文对照和最终解密。去掉 `--inference-only` 启用逐层明文诊断，仍保留原来的 0.01 最大 logits 误差门槛；该模式不用于纯密文计时。本版应用预算要求一层卷积，因此拒绝 `--reference-kernels`；线性组件测试仍对照旧内核。

独立验证全部 100 个分数（生成参考需 numpy、torch；校验工具只需 Python 标准库）：

```bash
python3 Trident/resnet20_dnum4_precision/plain_reference.py /tmp/resnet20-d31.json
python3 Trident/resnet20_dnum4_precision/validate_results.py \
  Trident/resnet20_dnum4_precision/result /tmp/resnet20-d31.json \
  --stamp '<日志中的 run_timestamp>' --carrier-degree 23 --output /tmp/resnet20-check.json
```

校验工具默认要求自适应dnum动态P模式，并核对日志中Q19到Q1的全部Q/P/dnum计划及19次激活、卷积层级、预测和数值误差。验证少量图片可加 `--images 3`；固定dnum对照需加 `--keyswitch-mode fixed_dnum_dynamic_p`，历史固定P记录需加 `--keyswitch-mode legacy_fixed_p`。

将运行命令中的`--carrier-degree 23`改为`--carrier-degree 31`即可使用原carrier路线；D31激活、QP、level与其余参数相同。此处23/31指carrier次数，和激活D31是两个参数。原C31系数文件完整校验后再截断，无新增运行时系数文件。

代码整理说明：移除了未被源码或构建依赖引用的`cnn.h`副本。历史validation/optimization manifest保留测量时的清单；原文件及旧方案草稿归档在Poseidon的`test-results/cleanup-resnet20-stage-20261112/`，附SHA256清单。整理后构建和4项回归测试通过，推理实现及已验证的二进制未改变。

## 可选 Q20 32-bit 版本与明密文预测对照

使用单独的构建目录并打开 `RESNET20_Q20_32BIT`。默认构建仍为上面的 Q19。新配置使用 N=32768、16384 个槽、Q 位宽 `[32,25,24,24] + [32]×16`、P 池 `[40]×5`，标称合计 817 bit。应用和自举 scale 均为 2³²。这里的 32 bit 描述 Q 素数位宽，底层 CPU 存储类型不变。自适应 HYBRID 顶层为 Q20、P5、dnum=4。S2C 从 L2 到 L0，升模到 L19 后 C2S 用三层回到 L16，C23、三次平方、D31 共消耗 13 层，返回 L3。原有 `--dft-depth` 在这个版本控制 S2C，保持默认 2。

从 Poseidon 根目录运行以下命令。每次使用一个新结果目录，避免混入往次同一图片的日志。

```bash
src=Trident/resnet20_dnum4_precision
build=Trident/build-resnet20-q20-32bit
mkdir -p "$PWD/test-results"
out=$(mktemp -d "$PWD/test-results/resnet20-top1-XXXXXXXX")
cmake -S "$src" -B "$build" -DCMAKE_BUILD_TYPE=Release -DRESNET20_Q20_32BIT=ON \
  -DPOSEIDON_BINARY_DIR="$PWD/build-cpu-hoist"
cmake --build "$build" --target resnet20 -j8
env -u RESNET20_FIXED_DNUM RESNET20_HYBRID_MODE=adaptive OMP_NUM_THREADS=1 \
  RESNET20_THREADS=8 RESNET20_BOOTSTRAP_THREADS=8 RESNET20_KEYGEN_THREADS=8 \
  RESNET20_RESULT_DIR="$out/logs" "$build/resnet20_q20_32bit" 0 29 \
  --fast --compare-top1 --warmup 0 --carrier-degree 23
python3 "$src/plain_reference.py" --count 30 "$out/torch-fp64.json"
python3 "$src/compare_top1.py" "$out/logs" --output "$out" --count 30 \
  --reference "$out/torch-fp64.json"
```

`--compare-top1` 在同一程序内对同一输入执行明文与密文两条独立前向路径。明文使用冻结的 D31 三角拟合，密文用 C23 和三次平方实现相位变换后求值 D31。两端各从 10 个分数中取最大值下标，并列取第一个。该模式不读标签文件，不因分数误差超过 0.01 提前停止。原有严格验证模式的误差检查保持不变。验证模式的计时含明文和诊断操作，不能当作纯密文推理耗时。

`compare_top1.py` 从逐图日志重新计算两端 argmax，检查 19 次自举的层级、实际模数及逐层密钥切换计划，写出 `predictions.csv` 和 `summary.json`。可选的 `--reference` 额外核验 C++ 明文与独立 Torch FP64 的 10 个分数。判定明密文一致仅使用两侧的预测下标。省略该参数时不需要生成 Torch 参考。

## 三层融合卷积与 S2C 实验

Q20 32-bit 构建还提供独立程序 `resnet20_fused_s2c_32bit`。它沿用 ResNet18 NeuJeans 的分轴变换、通道矩阵融合、分支复用和 L0 残差相加。为让 CIFAR-10 的 32×32×16 特征放进 16384 个槽，改用紧凑的空间切片。所有 19 个卷积都走融合路径，保持每处一条输出密文。三个阶段的有效槽数依次是 16384、8192 和 4096。

| 路径 | L3 → L2，q₃ 为 24 bit | L2 → L1，q₂ 为 24 bit | L1 → L0，q₁ 为 25 bit |
|---|---|---|---|
| 原 Q20 | 卷积与 BN 增益 | S2C 第一段 | S2C 第二段及相位增益 |
| 融合 Q20 | 纵向 S2C 与行采样 | 横向 S2C 与列采样 | 卷积跨通道权重、BN 增益、通道 S2C 及相位增益 |

前两层按输出位置采样 `stride*y+dy`、`stride*x+dx`，坐标越界时跳过该项，避免环绕。纵向三个偏移各保留一个临时结果，再分别沿横向生成三个偏移，共九个 L1 分支。第三层将各卷积核位置的通道权重与通道变换预先相乘，九路密文明文乘的结果累加后统一 rescale。最终在 L0 加入按相同系数布局编码的 BN 偏置。计入主路的任意一条串行路径只消耗三层，实际 rescale 调用数多于三次。

每个残差块第一层卷积及捷径共用前两层结果。捷径使用中心采样分支，步长 2 时保留偶行偶列并在通道两侧补零。其 L0 结果与第二层卷积的 L0 结果相加。随后从系数密文直接进入 q₀ 封装和升模，不再执行原 S2C。升模后仍为三层 C2S、C23、三次平方、D31。平均池化和分类器返回 L1 的 10 个分数。

从 Poseidon 根目录构建和运行第 0 张图：

```bash
src=Trident/resnet20_dnum4_precision
build=Trident/build-resnet20-fused-32bit
cmake -S "$src" -B "$build" -DCMAKE_BUILD_TYPE=Release -DRESNET20_Q20_32BIT=ON \
  -DPOSEIDON_BINARY_DIR="$PWD/build-cpu-hoist" -DBUILD_TESTING=ON
cmake --build "$build" --target resnet20_fused_s2c_32bit resnet20_test_fused_s2c -j4
ctest --test-dir "$build" -R compact_fused_s2c --output-on-failure
env -u RESNET20_FIXED_DNUM RESNET20_HYBRID_MODE=adaptive OMP_NUM_THREADS=1 \
  RESNET20_THREADS=8 RESNET20_BOOTSTRAP_THREADS=8 RESNET20_KEYGEN_THREADS=8 \
  "$build/resnet20_fused_s2c_32bit" 0 0 --diagnostics
```

两个位置参数是起止图片编号，含首尾。始终对比独立明文 D31 和最终解密的 Top-1 类别，不读取真实标签。可选的 `--diagnostics` 额外解密每个激活输出并记录有效槽相对明文的最大偏差，诊断结果不进入下一层。关闭后仅在最终分类器输出处解密。日志的 `linear_s` 含卷积权重融合和矩阵编码、捷径与分类头，`refresh_s` 含封装至自举输出；不含公用矩阵准备、建钥、明文对照及解密。

## 用 `--spectral` 合并卷积分支

在上述三层融合程序上增加 `--spectral` 开关。省略时继续使用九分支对照。两条路径都从 L3 到 L0，应用和自举 scale 为 2³²。主路和捷径在 L0 相加，每个激活位置保留一条密文，整网执行 19 次自举。

| 位置 | 数量 | 每通道输出切片（高×宽） | 单次 L1 临时分支 | 实现 |
|---|---:|---:|---:|---|
| 32×32 普通卷积，含 stem | 7 | 32×32 | 3 | 横向三个偏移分别采样。纵向三个核权重在频域合并。 |
| 32→16 下采样 | 1 | 16×32 | 4 | 按行列奇偶分成四组，同时改变布局。 |
| 16×16 普通卷积 | 5 | 16×32 | 1 | 给列补零，完整 3×3 核在频域计算。 |
| 16→8 下采样 | 1 | 16×16 | 4 | 按行列奇偶分组，输出补零方形切片。 |
| 8×8 普通卷积 | 5 | 16×16 | 1 | 复用 ResNet18 的双向补零和频域卷积。 |

各阶段每张密文的输出切片总容量为 16×32×32、32×16×32、64×16×16，均为 16384 个槽。卷积空间偏移先由采样或频域核处理，再把通道权重、剩余的 S2C 蝶形和相位增益合为 L1 的明文矩阵。所有组先相加、再统一降到 L0。捷径取中心分支或偶行偶列分支，不增加自举。

**实数边界处理。** 设切片长度为 M，切片变换采用多项式关系 Yᴹ = i。纵向平移跨越切片首尾的项会多乘 i 或 −i。对实数特征和实数卷积核，这些项只贡献到虚部。原有 C2S 在非线性计算前通过共轭相加提取实部，所以无需另做纵向补零。横向越界可能直接落在相邻行的实部，仍需显式边界采样或列补零。每层前两段变换只读取有效像素，防止上一层非零的填充槽进入卷积。该方法依赖实值输入和 C2S 的实部投影，不适用于需要保留复数输出的一般卷积。

从 Poseidon 根目录执行：

```bash
b=Trident/build-resnet20-spectral-32bit
cmake -S Trident/resnet20_dnum4_precision -B "$b" -DCMAKE_BUILD_TYPE=Release \
  -DRESNET20_Q20_32BIT=ON -DPOSEIDON_BINARY_DIR="$PWD/build-cpu-hoist" -DBUILD_TESTING=ON
cmake --build "$b" --target resnet20_fused_s2c_32bit resnet20_test_fused_s2c -j4
ctest --test-dir "$b" -R compact_fused_s2c --output-on-failure
export OMP_NUM_THREADS=1 RESNET20_THREADS=8 RESNET20_BOOTSTRAP_THREADS=8 RESNET20_KEYGEN_THREADS=8
unset RESNET20_FIXED_DNUM
export RESNET20_HYBRID_MODE=adaptive
"$b/resnet20_fused_s2c_32bit" 0 0 --diagnostics > baseline.log
"$b/resnet20_fused_s2c_32bit" 0 0 --diagnostics --spectral > spectral.log
```

`l1_branches` 是主卷积最终通道变换读入的临时密文数量。逐层日志中的 `linear_s` 包括该卷积相关的前两层变换、按需核融合与编码、通道变换以及相应的捷径或残差加法。全网 `linear_s` 还包含分类头。以单图为单位汇总时，`linear_s + refresh_s` 排除一次性准备、输入加密、明文对照与诊断解密。
