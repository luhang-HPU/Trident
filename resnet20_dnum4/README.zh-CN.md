# ResNet20：dnum=4、859-bit 运行版

2026-11-12：本页保留859-bit历史配置。数值精度修复版已独立放在[resnet20_dnum4_precision](../resnet20_dnum4_precision/README.zh-CN.md)，N=32768、dnum=4、QP预算881 bit；前10张全部logits通过0.01门槛。

独立目录，沿用 `../resnet20/` 的模型权重、CIFAR-10 数据、B=40 与冻结D31系数；
原ResNet20与之前的优化版均保留。前10张的计时与明文对照已完成，见
[结果表](RESULTS.zh-CN.md)。

## 参数与流程

- N=32768，16384 slots，dnum=ceil(20/5)=4。
- Q：33 + 4×29 + 13×34 + 2×39，共20个素数、669 bit。
- P：5×38，共190 bit；总预算859 bit，实际log2(QP)约858.986。
- **应用密文scale=2^31**，自举多项式scale=2^34。29-bit是计算区素数宽度，
  不要求应用密文scale必须等于2^29。卷积、mask、pool与FC按实际素数生成明文scale，
  每次重缩放后保持原密文scale。
- 主密钥显式均匀三元采样。StC之后在q0切换到临时H=32密钥，ModRaise后切回主密钥。
  高QP评估密钥在主密钥下。`tc128`只检查预算，本方案完整安全状态仍为unassessed。
- 不训练、不重新拟合、不改D31系数。应用scale=2^29的初版未达到实际N组件的1e-3误差
  门槛；运行版调整scale至2^31，模数链及分解数保持不变。

```text
L4 → 卷积2层 → L2 → StC 2层 → L0
   → q0下稀疏封装 → ModRaise L19 → 切回主密钥
   → CtS 2层 L17 → carrier D31 5层 L12
   → 平方3层 L9 → 谐波D31 5层 L4
```

每张19次融合激活，分类头L4→AvgPool L3→FC L2。保留共享DFT分解、独立工作缓冲、
并行多项式幂次和编码明文缓存。不会跨图片复用密文结果。

## 构建

在Poseidon根目录，复用与当前源码匹配的CPU核心库：

```bash
cmake -S Trident/resnet20_dnum4 -B Trident/build-resnet20-dnum4 \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DPOSEIDON_BINARY_DIR="$PWD/build-resnet20-v2-core" \
  -DPOSEIDON_LIBRARY="$PWD/build-resnet20-v2-core/libposeidon_shared.so"
cmake --build Trident/build-resnet20-dnum4 -j8
OMP_NUM_THREADS=1 ctest --test-dir Trident/build-resnet20-dnum4 --output-on-failure
```

只使用Trident目录内的应用CMake，不需要向Poseidon根工程添加应用构建规则。

## 计时运行

```bash
OMP_NUM_THREADS=1 RESNET20_THREADS=8 RESNET20_BOOTSTRAP_THREADS=16 \
  RESNET20_CTS_BSGS_LOG_RATIO=2 \
  Trident/build-resnet20-dnum4/resnet20 0 9 --fast --inference-only --warmup 1
```

先预热图片0一次，不计入10张统计。然后0–9逐张串行运行；每张图的
`encrypted inference time`从输入密文构建与对齐完成后开始，到分类头完成后停止。
排除参数准备、密钥生成、矩阵准备、数据读取、输入加密、预热、独立明文对照及最终解密。
包含密文前向过程必要的算子、调度、内存操作及尚未缓存的运行时常量编码。
`image time`、进程墙钟以及预热用时不作为单张推理时间。

`--warmup 0`可跳过预热，但首张会包含按需算子缓存准备，不适合与本次表直接比较。
去掉`--inference-only`启用逐层明文诊断，该模式的时间不用于本次统计。
所有日志写入本目录的`result/`。
