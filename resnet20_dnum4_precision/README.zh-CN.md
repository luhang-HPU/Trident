# ResNet20 dnum=4 精度修复版（881-bit）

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
