# ResNet20 dnum=4 精度修复版（881-bit）

当前默认carrier为23次，ReLU激活仍为原冻结D31。N=32768、dnum=4、QP预算881 bit保持不变。前10张全部100个logits通过0.01门槛，预测与明文D31 **10/10一致**；最大偏差 **0.00630402**，平均纯推理 **159.5777秒/张**。见[本轮优化结果](OPTIMIZATION_RESULTS.zh-CN.md)。

此前carrier31精度修复版的170.2733秒/张及验证保留在[历史结果](RESULTS.zh-CN.md)；更早859-bit版仍在`../resnet20_dnum4/`。无训练或重新拟合。

参数：N=32768，16384 slots；Q 位宽按低到高为 `[38,25,24,24] + [38]×15`，共 19 个 Q、681 bit；P 为 5×40=200 bit；QP 预算 881 bit，实际 dnum=ceil(19/5)=4。应用和自举密文 scale 均为 2^38。计算素数位宽和密文 scale 可以不同，卷积按实际被移除素数设置明文 scale。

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
  -DPOSEIDON_BINARY_DIR="$PWD/build-resnet20-v2-core"
cmake --build Trident/build-resnet20-dnum4-precision -j8
OMP_NUM_THREADS=1 ctest --test-dir Trident/build-resnet20-dnum4-precision --output-on-failure

OMP_NUM_THREADS=1 RESNET20_THREADS=8 RESNET20_BOOTSTRAP_THREADS=16 \
  RESNET20_CTS_BSGS_LOG_RATIO=2 RESNET20_PLAINTEXT_CACHE_MB=16384 \
  Trident/build-resnet20-dnum4-precision/resnet20 0 9 --fast --inference-only --warmup 1 --carrier-degree 23
```

旧版核心库必须支持已有的共享 hoisting/并行冻结多项式接口。应用构建仅在 Trident 内，无需修改 Poseidon 根 CMake。结果在本目录 `result/`。16 GiB 是卷积明文缓存上限，可调低，但会增加重新编码开销；缓存不保存推理密文。

`encrypted inference time` 仅统计密文前向，排除建钥、输入加密、预热、明文对照和最终解密。去掉 `--inference-only` 启用逐层明文诊断，仍保留原来的 0.01 最大 logits 误差门槛；该模式不用于纯密文计时。本版应用预算要求一层卷积，因此拒绝 `--reference-kernels`；线性组件测试仍对照旧内核。

独立验证全部 100 个分数（生成参考需 numpy、torch；校验工具只需 Python 标准库）：

```bash
python3 Trident/resnet20_dnum4_precision/plain_reference.py /tmp/resnet20-d31.json
python3 Trident/resnet20_dnum4_precision/validate_results.py \
  Trident/resnet20_dnum4_precision/result /tmp/resnet20-d31.json \
  --stamp '<日志中的 run_timestamp>' --carrier-degree 23 --output /tmp/resnet20-check.json
```

校验工具同时检查实际 Q/P、N、分解数、19 次激活的层级、卷积层级、预测及数值误差；任一不满足就返回失败，不以 top-1 一致代替数值验收。

将运行命令中的`--carrier-degree 23`改为`--carrier-degree 31`即可使用原carrier路线；D31激活、QP、level与其余参数相同。此处23/31指carrier次数，和激活D31是两个参数。原C31系数文件完整校验后再截断，无新增运行时系数文件。

代码整理说明：移除了未被源码或构建依赖引用的`cnn.h`副本。历史validation/optimization manifest保留测量时的清单；原文件及旧方案草稿归档在Poseidon的`test-results/cleanup-resnet20-stage-20261112/`，附SHA256清单。整理后构建和4项回归测试通过，推理实现及已验证的二进制未改变。
