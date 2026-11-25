# ResNet20 NeuJeans 优化版

独立目录，保留 `resnet20_dnum4_precision` 原版和 `resnet20_neujeans` 首版。
默认在第三阶段的全部6处卷积使用NeuJeans融合路径，其余13处沿用原有融合D31。
输入加密后直到分类头均在密文下计算，没有明文前缀或中间解密重加密。

## 构建与运行

在Poseidon仓库根目录构建。核心库与头文件必须来自同一版本。本工作区的原核心库
为 `build-resnet20-v2-core/libposeidon_shared.so`；当前其他实验改动了公共头文件，
因此下面明确使用与该库匹配的已有头文件快照。

```bash
cmake -S Trident/resnet20_neujeans_opt -B Trident/build-resnet20-neujeans-opt \
  -DCMAKE_BUILD_TYPE=Release \
  -DPOSEIDON_SOURCE_DIR="$PWD/test-results/resnet18-65536-compact-20261118/poseidon-headers" \
  -DPOSEIDON_BINARY_DIR="$PWD/build-resnet20-v2-core"
cmake --build Trident/build-resnet20-neujeans-opt -j 4
ctest --test-dir Trident/build-resnet20-neujeans-opt --output-on-failure
```

单线程运行前两张图片，每进程先预热图片0一次；CPU8是本服务器所用逻辑核：

```bash
OMP_NUM_THREADS=1 OMP_THREAD_LIMIT=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
RESNET20_THREADS=1 RESNET20_BOOTSTRAP_THREADS=1 \
RESNET20_PLAINTEXT_CACHE_MB=16384 \
taskset -c 8 Trident/build-resnet20-neujeans-opt/resnet20_neujeans 0 1 --warmup 1
```

默认是6处NeuJeans路径；加 `--legacy-downsample` 使用优化后的5处路径，便于消融。
`--diagnostics` 会解密中间激活检查误差，输出明确标记为诊断模式，不能用作纯推理计时。
`--baseline` 是本驱动中的原路径控制；正式性能对照使用独立的原版可执行文件。
`RESNET20_PLAN_TRACE=1` 可打印离线矩阵的对角线与旋转数量。

完整自动对照：原版与优化版依次运行，固定同一逻辑核、应用/自举各1线程，
各预热一次后正式测前两张图，并验证每张图的全部10个logits：

```bash
python3 Trident/resnet20_neujeans_opt/benchmark.py \
  --output test-results/resnet20-neujeans-single-comparison \
  --cpu 8 --images 2 --variants optimized6 original
```

`--variants optimized5 optimized6 original` 可以额外测5处路径。
每次使用新的输出目录。结果、命令、线程采样、资源记录、原始轨迹和代码/数据哈希
均保留在输出目录；完成后还会生成本目录的 `SINGLE_THREAD_RESULTS.zh-CN.md`。

## 参数与改动

- N=32768，16384个复数槽，dnum=4；主密钥为均匀三元密钥。
- Q低到高为 `[38,25,24,24]+15×38`，19个Q素数，名义681 bit。
- P为 `5×40`，名义200 bit，QP名义预算881 bit；应用/自举scale均为2^38。
- 保持冻结C23 carrier、三次平方和D31谐波系数；未训练、改权重或降低激活阶数。
- 模数链保持原版；优化后的分类头只消耗1层，输出L2。

主要改动是共享残差的部分DFT、把布局转换的局部置换合入部分DFT、支持stride=2
的奇偶分解，以及让分类结果保留在通道切片起点，从而减少分类头的旋转和rescale。
具体算法与逐层预算见 [DESIGN.zh-CN.md](DESIGN.zh-CN.md)。

## 验证范围

6项CTest覆盖非方通道卷积、边界、脏填充、连续融合、密文布局转换、共享残差、
分类头、stride=2的符号卷积，以及N=32768实际布局矩阵的等价性。
正式整网还要求密文预测等于独立FP64冻结D31参考，且10维logits最大误差不超过0.01。
这些检查不是数据集准确率，也不保证任意输入的误差上界。

此前3张图的探索验证保留在 `test-results/resnet20-neujeans-opt-20261122/`；
该轮使用较早的5处候选实现和8线程，不能代替最终单线程结果。
首轮等待计时在发现进一步布局优化后于准备阶段停止，记录保留为
`test-results/resnet20-neujeans-opt-single-20261122/`，没有正式计时样本。

`baseline-manifest.json`保存原版和首版的63个文件哈希，用于确认它们保持不变。
