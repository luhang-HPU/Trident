# ResNet20：NeuJeans 卷积与 S2C 融合算子

独立实验算子库、单层验证和整网混合计算入口，目录为 `resnet20_neujeans`。现有
`resnet20_dnum4_precision` 的源码、默认入口、二进制和参数不作修改。
整网混合入口已跑通：14个卷积保留原路，最后8×8阶段的5个卷积使用NeuJeans路径。
密文布局转换、残差和分类头均计入整网计算，没有明文前缀或中间层解密重加密。

单层历史测试用时8.540536→7.283975秒，减少14.71%；见[单层报告](RESULTS.zh-CN.md)。
包含转换等开销后，整网图片0正式纯推理为161.902秒，同期原路径为157.826秒，
本次反而慢2.58%。两版均通过0.01数值门槛。见[整网结果](NETWORK_RESULTS.zh-CN.md)。
当前仍使用19个Q素数，不能直接减到17个；具体预算见[整网与模数链说明](NETWORK.zh-CN.md)。

实现 NeuJeans 的 `Slot → S2C₁ → CinS → (卷积+S2C₂) → Coefficient` 路径，
最后的矩阵由公开卷积核与剩余 S2C 离线相乘得到。两个矩阵都是按通道切片的对角块矩阵，
合并后最多保留 C 条通道步长对角线，避免直接合并普通 Slot 卷积产生稠密矩阵。

参数保持当前 ResNet20 881-bit profile：N=32768，dnum=4，Q为
`[38,25,24,24]+15×38`，P为`5×40`，scale为`2^38`。
真实 N 下 QP 预算检查不代替整个封装方案的安全认证。

```text
预先按 CinS 输入布局打包的 Slot 密文，L3
  → 部分S2C第一组，L2
  → 部分S2C第二组，L1
  → 合并卷积、剩余S2C、phase/bound增益，L0
  → 添加预编码BN偏置，无额外level
  → q0临时H32封装、ModRaise到L18、返回均匀三元主密钥
  → CtS，L16 → C23，L11 → 3次平方，L8 → D31，L3
```

`conv_s2c.h/.cpp` 提供：

- `Layout`：带一圈零边界并补到2的幂，每通道系数按位反转排列，明确区别于原有交错 TensorCipher。
- `ConvS2C`：3×3、stride1卷积，支持不同输入/输出通道；BN增益折入权重，偏置在q0添加。
- `BootstrapTail`：独立的q0入口，沿用C23与冻结D31。不会重复做完整S2C。

当前单密文接口要求所有输入和输出通道均能容纳。8×8、64通道使用16×16的切片，
在16384个复数槽中恰好容纳64通道。按该保守填充布局，32×32/16通道与16×16/32通道
不能使用本接口；没有悄悄改成循环卷积或忽略图像边界。

在 Poseidon pow5 根约定下，复数切片使用 `Y^ell=i` 的环绕，而不是实数系数环的
`Y^ell=-1`；核中负位移带 `-i`。本实现通过旧卷积和独立空间卷积双重对照检查这个差异。
当前D31的`f(0)`不为零，因此输入填充掩码折入S2C₁的第一矩阵，输出填充掩码折入CtS最后一矩阵。
这既防止卷积填充垃圾进入非线性求值，也防止连续调用时D31零点偏差污染有效像素，且不增加level。

从 Poseidon 根目录构建：

```bash
cmake -S Trident/resnet20_neujeans -B Trident/build-resnet20-neujeans \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DPOSEIDON_BINARY_DIR="$PWD/build-resnet20-v2-core"
cmake --build Trident/build-resnet20-neujeans -j8
OMP_NUM_THREADS=1 ctest --test-dir Trident/build-resnet20-neujeans --output-on-failure

# 实际N，真实图片0与stage3.block1.conv1权重的密文单层对照
OMP_NUM_THREADS=1 RESNET20_THREADS=8 RESNET20_BOOTSTRAP_THREADS=16 \
  Trident/build-resnet20-neujeans/resnet20_neujeans_probe \
  --log-n 15 --model-image 0 --iterations 3
```

头文件必须与动态库匹配。本次工作区存在其他任务的未提交ABI改动，实际构建额外指定：

```bash
-DPOSEIDON_SOURCE_DIR="$PWD/test-results/resnet18-65536-compact-20261118/poseidon-headers"
```

该目录是已提交Poseidon HEAD头文件快照，与现存核心库匹配；未回滚或覆盖其他任务的修改。

验证入口使用2种编码分别加密同一逻辑输入、相同密钥，交错执行旧路径与新路径，
先排除一次预热，再记录正式样本。计时包含卷积/偏置与后续融合D31，排除模型读取、
计划/明文预编码、建钥、输入加密、输出解密与明文参考。

`--model-image` 的前缀使用明文D31生成真实单层输入，再将该输入加密；
不是前缀到分类头的整网密文运行。单层probe默认计时不包含原交错TensorCipher与新布局的密文转换；
整网入口已实现并计入该转换，命令与口径见[整网说明](NETWORK.zh-CN.md)。
单层测量用于验证算子与选择布局，不能当作整网加速比。

小环CTest覆盖：非方通道矩阵、边界像素、BN偏置、故意置脏的填充区域，以及连续两次融合。
实际环测试和原版文件哈希核对记录在
`test-results/resnet20-neujeans-20261121/actual-state.json`、`actual-model0.log`和`baseline-hashes.json`。
