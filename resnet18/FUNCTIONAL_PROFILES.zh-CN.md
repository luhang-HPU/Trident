# ResNet18 逐层 D31 配置

本版增加`--functional-profile PATH`，为17个激活位置分别指定bound和冻结D31系数。
权重、AvgPool、B=20、卷积、BN、残差和分类头保持原实现，不训练网络。
原`--functional-relu`仍使用统一bound=1及原系数，不会自动切换实验参数。

同一模型、相同预处理和 AvgPool 配置下，所有图片共用这 17 组冻结参数。
运行时只按激活位置名称选择 bound 和系数，不按图片内容重新拟合，也不读取标签来
调整参数。校准是部署前的离线步骤；模型权重、预处理或输入数据分布明显改变时，
应重新检查范围和近似误差，再离线校准并冻结新配置。当前只使用图片 10–19 校准，
尚不能保证覆盖任意图片的激活范围，或对所有图片都保持精确 ReLU 的预测。

## 运行

从Poseidon根目录执行，使用现有构建配置：

```bash
cmake --build build-cpu-hoist --target resnet18_plain resnet18 resnet18_functional_profile_test -j4

# 原D31
build-cpu-hoist/bin/resnet18_plain 0 9 avgpool --functional-relu

# 只调整逐层bound
build-cpu-hoist/bin/resnet18_plain 0 9 avgpool --functional-profile Trident/resnet18/functional_profiles/bounds_only.txt

# 逐层bound＋分布加权拟合
build-cpu-hoist/bin/resnet18_plain 0 9 avgpool --functional-profile Trident/resnet18/functional_profiles/distribution_d31/profile.txt

# 逐层bound＋正负输入组分别约束平均误差
build-cpu-hoist/bin/resnet18_plain 0 9 avgpool --functional-profile Trident/resnet18/functional_profiles/mean_d31/profile.txt

# 仅三个敏感位置使用均值约束，其余沿用原系数（逐层bound）
build-cpu-hoist/bin/resnet18_plain 0 9 avgpool --functional-profile Trident/resnet18/functional_profiles/sensitive_d31/profile.txt
```

该参数自动启用融合D31；支持空格或`=`传参。不能与D15、Chebyshev471、single22或
非默认的全局`--functional-bound`组合。程序打印`plain_summary`日志路径；不同配置的
日志文件名带不同配置标识，避免同时运行时互相覆盖。

密文入口使用同一参数，例如：

```bash
RESNET18_THREADS=8 RESNET18_PREP_THREADS=8 OMP_NUM_THREADS=1 \
build-cpu-hoist/bin/resnet18 0 0 4 \
  --functional-profile Trident/resnet18/functional_profiles/distribution_d31/profile.txt
```

`distribution_d31`已于2026-11-09完成图片0–9的N=65536和N=32768两版整网密文验证，
两版各10/10预测与明文一致，全部数值和调度检查通过；最新逐图结果见
[859-bit验证记录](../resnet18_859/VALIDATION.zh-CN.md#前10张双版本整网对照)。
下文另保留2026-11-08图片5的单图记录。
其他新配置目前仍以明文和组件检查为依据，没有相应整网密文记录，也不提供整网加速比。

## 明文验证结果（2026-11-08）

这里比较的是**与精确ReLU的预测一致数**，不是真实标签准确率。
使用图片10–19校准，固定参数后检查0–9及20–29。正式C++程序验证各新配置的20张
推理均完成、没有越界，并与独立FP64参考逐图核对。
各新配置的校准图片10–19也已用正式C++程序复核。原D31的图片0–9重跑了C++，
表中原D31的图片10–29采用独立FP64参考结果。

| 配置 | 图片0–9 | 校准图片10–19 | 图片20–29 | 前10张仍不同的位置 |
| --- | ---: | ---: | ---: | --- |
| 原D31 | 5/10 | 5/10 | 6/10 | 1、4、5、7、8 |
| bounds_only | 8/10 | 10/10 | 10/10 | 1、5 |
| distribution_d31 | 9/10 | 9/10 | 10/10 | 5 |
| mean_d31 | 9/10 | 9/10 | 10/10 | 1 |
| sensitive_d31 | 8/10 | 10/10 | 10/10 | 1、5 |

均值约束恢复了图片5的预测，但图片1仍与精确ReLU不同；两组重新拟合在校准图片12上
也仍不同。因此**保持精确ReLU预测的问题尚未完全解决**，不应直接替换默认版本。
按“校准集预测一致数优先、再比较分数RMSE”的规则，本轮胜出的是sensitive_d31，
其校准集平均logit RMSE约0.1250，小于bounds_only的0.1321；但验证集预测一致数
没有超过bounds_only，也没有超过另两组重新拟合结果，不能据此宣称泛化更好。

这些图片已经用于多轮开发验证，不能称为全新的最终测试集；需要新增图片检验泛化。
拟合和筛选不使用真实标签。程序原有的标签准确率输出不作为本次验收指标。

## 整网密文验证（2026-11-08）

`distribution_d31`、图片5（第6张）、N=65536、Q22、P6、dnum=4，真实密文推理通过：

| 项目 | 实测 |
| --- | --- |
| 独立明文 / 整网内部明文 / 密文预测 | 53 / 53 / 53 |
| 1000个分类分数最大明密文误差 | 8.65189e-5 |
| D31明文Top-2分差 | 0.00934219 |
| 激活位置 / 单密文融合调用 | 17 / 92，全部完成 |
| 最后激活 / 池化 / FC输出level | 6 / 2 / 1 |
| 密态算子累计计时 | 2817.394秒（约46分57秒） |
| 进程墙钟时间 | 58分57.79秒 |
| 峰值RSS | 145.196 GiB |

mock和inference_only均关闭，中间明文/解密对照开启；程序退出状态为0，运行期间
记录的程序、库、权重、输入及系数哈希保持不变。最终误差小于Top-2分差的一半。

精确ReLU对图片5仍预测52，而D31明文与密文均预测53。因此本次验证确认了密文对
冻结D31网络的数值一致性，没有解决该图片与精确ReLU的预测差异。
本结果只覆盖一张图片，不代表前10张或整个数据集的密文一致性。

完整记录：[`test-results/resnet18-distribution-fullcipher-20261108/`](../../test-results/resnet18-distribution-fullcipher-20261108/RESULTS.zh-CN.md)。
原始推理正常完成，最初汇总脚本只支持`=`分隔，未识别该分支的`:`日志；随后从同一
完整日志重新解析并复核，未重跑推理，原始错误和修复后的记录均保留。

## 配置与计算

配置采用文本格式，系数路径相对于配置文件所在目录解析，支持带引号的路径：

```text
RESNET18_D31_PROFILE_V1
stem.relu1 0.3 "site-00.txt"
layer1.block0.relu1 0.175 "site-01.txt"
...
layer4.block1.output_relu 1.225 "site-16.txt"
```

必须完整声明17个已知位置，重复、缺失、未知名称、非正bound、错误度数或无效系数
都会报错。省略号只是格式示意，不能直接作为配置文件。

第l处激活执行`b_l*p_l(x/b_l)`。明文使用所选冻结函数，并检查输入范围。
密文在初始StC中使用对应的`phase/bound`增益，非线性谐波系数同时包含bound恢复。
两者按同一位置名称选参数，密文执行还检查17个位置的调用顺序。

求值结构保持D31：N=65536、Q22、scale=2^40、输出level=6。更换数值参数本身不增加
乘法层数，但仍需检查数值误差。此处没有实施N=32768或更短模数链的改造。

不同位置共享不可变CtS矩阵和载波多项式，也共用工作线程池；除第一个位置的基础
StC外，最多缓存两个额外StC配置，避免17套矩阵同时驻留。缓存未命中会重新准备StC，
其CPU准备成本尚未做受控整网比较。

## 重新校准

离线脚本需要numpy和CPU PyTorch；C++运行时不依赖这些Python包。

```bash
OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
python3 Trident/resnet18/calibrate_functional_relu.py \
  --calibration 10 19 --validate-range 0 9 --validate-range 20 29 \
  --output test-results/resnet18-d31-new
```

流程如下：

1. 保持模型不变，收集精确ReLU与原D31在校准图片上的逐层范围。取两者最大绝对值，
   乘1.25后向上取整到0.025。
2. 从精确ReLU各入口确定性采样4096点/图。固定phase=0.47295、D31，拟合函数
   `max(0,x)`，目标为实际分布平方误差与全区间均匀误差的加权和。
3. 比较不约束均值、全体平均误差为零、正负两组分别平均误差为零。均匀项相对权重
   为0.001、0.01、0.1。系数L1范数须小于5，200001点采样最大误差须小于0.02。
4. 再比较仅在`layer2.block1.relu1`、`layer3.block1.relu1`、`layer4.block0.relu1`
   使用分组均值约束的候选，其他位置分别采用原系数或无均值约束的分布拟合系数。
5. 只使用校准集的范围有效性、预测一致数和最终分数RMSE选择候选，随后冻结配置并
   验证。`selected/profile.txt`为总体候选，`selected_bias/profile.txt`为均值约束候选。

这是离线近似拟合，不优化网络权重，也不以真实标签为目标。`distribution_d31`保留了
此前分布拟合实验（无均值约束，权重0.01）；`mean_d31`为本轮均值候选中的
`split_mean_w0.001`。`sensitive_d31`为`sensitive_original_w0.001`，仅三个敏感位置
使用新系数。元数据保存在各系数目录的`metadata.json`。

实际分布上的误差降低可能伴随全区间最大误差增大，不能当作均匀精度普遍改善；
这些独立拟合没有连续区间或全相位最优性证书。

## 检查

```bash
ctest --test-dir build-cpu-hoist -R '^resnet18_functional_profile_' --output-on-failure

# 生产环维度的组件检查，覆盖4个位置以及缓存命中/淘汰后的重建
build-cpu-hoist/bin/resnet18_functional_profile_test \
  Trident/resnet18/functional_profiles/mean_d31/profile.txt 16 4
```

小环组件测试覆盖全部17个位置、端点、零输入、双密文/双worker、输入scale校正、
缓存命中和淘汰重建，以及配置错误的拒绝。生产环组件检查仍然只是组件验证。
本轮15项相关CTest全部通过。N=65536、mean_d31的4个代表位置及2次缓存检查
（每批2个密文、共12次单密文调用）通过，最大误差`3.75037e-6`，输出均为level 6；
组件进程墙钟8分41.18秒，峰值RSS约21.62 GiB。这不是整网推理耗时。
实验原始日志位于Poseidon根目录的`test-results/resnet18-d31-profile-20261108/`。
