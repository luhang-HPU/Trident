# ResNet20 CPU 性能优化（2026-11-10）

本版提供 `--fast`：N=32768、融合 D31、固定 bound=1，保持 CIFAR-10 权重、输入预处理和
19 个激活位置。原来的运行入口和 D15 显式选项保留；融合模式默认阶数改为 D31。
逐图验证和正式串行配对测速见 [结果表](OPTIMIZATION_RESULTS.zh-CN.md)。

## 编译和运行

在 Poseidon 仓库根目录执行。需要本次新增的 Poseidon 通用并行多项式接口；
应用构建入口位于 Trident，不向 Poseidon 根 CMake 添加应用依赖。
旧的 `build-cpu-hoist` 和 ResNet18 的 `build-cpu-859-core` 保留。

```bash
cmake -S . -B build-resnet20-core \
  -DCMAKE_BUILD_TYPE=Release \
  -DPOSEIDON_BUILD_DEPS=ON \
  -DFETCHCONTENT_SOURCE_DIR_SPDLOG="$PWD/third_party/spdlog" \
  -DPOSEIDON_USE_ZLIB=OFF -DPOSEIDON_USE_ZSTD=OFF -DPOSEIDON_USE_MSGSL=OFF \
  -DPOSEIDON_USE_INTEL_HEXL=OFF -DPOSEIDON_USE_HARDWARE=OFF -DPOSEIDON_USE_OPENMP=OFF \
  -DPOSEIDON_BUILD_EXAMPLES=OFF -DPOSEIDON_BUILD_BENCH=OFF \
  -DPOSEIDON_BUILD_CPU_TESTS=ON -DPOSEIDON_BUILD_CKKS_RUNTIME_API=OFF \
  -DPOSEIDON_BUILD_TRIDENT_RESNET18=OFF -DPOSEIDON_BUILD_TRIDENT_RESNET20=OFF
cmake --build build-resnet20-core -j8
ctest --test-dir build-resnet20-core --output-on-failure

cmake -S Trident/resnet20 -B Trident/build-resnet20-fast \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DPOSEIDON_BINARY_DIR="$PWD/build-resnet20-core" \
  -DPOSEIDON_LIBRARY="$PWD/build-resnet20-core/libposeidon_shared.so"
cmake --build Trident/build-resnet20-fast -j8
ctest --test-dir Trident/build-resnet20-fast --output-on-failure

# 确保加载本次核心库
export LD_LIBRARY_PATH="$PWD/build-resnet20-core${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

# 完整明密文对照，先跑一张
OMP_NUM_THREADS=1 RESNET20_THREADS=8 \
  Trident/build-resnet20-fast/resnet20 0 0 --fast

# 前10张；连续图片复用密钥和算子明文缓存
OMP_NUM_THREADS=1 RESNET20_THREADS=8 \
  Trident/build-resnet20-fast/resnet20 0 9 --fast

# 关闭中间解密和明文参考，计时窗口内只运行密文网络
# 最终10维logits在计时结束后解密，仍输出预测
OMP_NUM_THREADS=1 RESNET20_THREADS=8 \
  Trident/build-resnet20-fast/resnet20 0 0 --fast --inference-only

# 同一程序、同一核心库、同一D31函数，关闭新优化作为参考
OMP_NUM_THREADS=1 RESNET20_THREADS=8 \
  Trident/build-resnet20-fast/resnet20 0 0 --functional-relu \
  --functional-degree 31 --reference-kernels
```

日志仍写入 `Trident/resnet20/result/`。`functional_stage` 分别记录 StC、ModRaise、CtS、
carrier、连续平方和最终谐波/投影的时间。`final_logits` 使用17位有效数字；
`functional_summary` 检查每张完成19次融合激活。

## 移植和适配的优化

- **直接旋转密钥**：从真实网络布局和预编码 DFT 矩阵收集旋转步长，避免热区反复用
  多个二次幂旋转合成一步。FC 只准备 BSGS 需要的步长。每个建钥线程拥有独立生成器，
  最后合并互不重叠的密钥项，缩短准备时间。
- **单密文 DFT 并行**：ResNet20 不是 ResNet18 的多 pack 布局，改为并行计算 baby
  rotations 和独立 giant groups。每线程拥有 evaluator，矩阵与输入只读共享。
  baby rotations 分组调用批量旋转接口，giant groups 完成后按固定顺序归约。
  更正：第一轮使用的 P=1/BV 在该接口内回退到普通旋转，未实际共享分解；
  第二轮新增显式预分解接口后，DFT 才真正共享一次分解。
- **多项式 PS 并行**：新增通用 `evaluate_frozen_polynomial_parallel`，保持原分解、
  乘法深度和 scale 调度，并行求值独立 baby pieces 与互不重叠的 giant merges。
  每线程拥有 evaluator/encoder，返回或异常退出时恢复原 min_scale。
- **卷积空间旋转与输出组并行**：批量准备同一个输入的空间旋转；独立输出组并行
  完成 kernel 累加、通道归约、选择和 BN gain，再统一归约。沿用原来的两次 rescale。
  当前 P=1/BV 的卷积批量旋转仍走普通旋转回退；性能收益来自调度、缓存和归约改进。
- **卷积明文缓存**：跨图片复用 kernel/selection 的 NTT 明文。缓存键包含布局和
  parms_id，并核对权重、BN gain、variance、epsilon，防止复用修改前的参数。
  `RESNET20_PLAINTEXT_CACHE_MB` 默认8192，设为0可关闭跨图片保留。缓存与工作对象
  按调用线程隔离；网络内的图片仍串行执行。
- **分类头 BSGS**：73条对角线按8宽分组，最多7次 baby rotation 和9次 giant
  rotation，代替原来的72次非零直接旋转；预编码对角线跨图片复用。
- **复制与初始层级**：卷积输出的重复页通过倍增 rotate-add 构造；初始输入直接在
  计算 L4 加密，避免先在最高层加密再丢模。最终预测解密放在 inference-only 计时之外。

原来的 lazy rescale 和融合 BN 继续保留。ResNet18 的跨 input-pack 累加及多个输出
矩阵共享 baby rotations，不适用于这里的单 TensorCipher 布局；相应收益通过上述
单密文调度实现。逐位置重新拟合属于模型近似校准，本轮保持原D31系数，便于检验
计算实现和性能变化；未使用测试图片重新拟合参数。

## 测试和资源

组件覆盖 D15/D31 串行和并行融合、边界和连续执行、小环与实际 N=32768；线性算子
覆盖6种卷积布局、stride=1/2、缓存冷/热路径以及 FC 独立明文 oracle。
Poseidon 回归另检查复系数 Monomial/Chebyshev、D15/D31 的串并行一致性和独立标量
oracle，并拒绝共享可变 worker。整网验收要求19次融合调用、输出层级正确、
预测与独立FP64 D31参考一致、最终logits最大绝对误差不超过1e-2。

直接旋转密钥和缓存增加内存需求；线程数与峰值 RSS 以结果表及资源日志为准。
`RESNET20_THREADS` 控制应用工作线程，`OMP_NUM_THREADS=1` 避免额外 OpenMP 线程。
参数仍为 Q=45+4×40+15×45、P=51、H=32，沿用实验实现的 **security=unassessed**。
本轮不改变拟合目标，也不据性能测试宣称安全强度或更高标签准确率。
