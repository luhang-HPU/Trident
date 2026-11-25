# ResNet18 NeuJeans：独立实验版本

新增目标 `resnet18_neujeans`，保留原 `resnet18`、`resnet18_859`、`resnet18_65536_compact` 的源码和二进制。当前只支持 N=65536；将 `layer4.block1` 的两次3×3卷积接入三层 Conv+S2C，新分类头直接读取 CinS 布局。

## 参数和路径

保持紧凑版的 Q20：`[39]+4×35+13×38+2×44`，Q=761 bit；P=`5×49`，dnum=4，名义QP=1006 bit。计算scale=2^35，自举多项式scale=2^38。保持原224×224输入、AvgPool、模型和全部冻结 distribution D31 系数；不训练、不改输入分辨率。

- 前15个激活位置及stem的147个输入密文沿用现有算法。
- 最后7×7×512张量放入512个8×8切片，只需一个密文。最后一行/列为零；空间索引位反转。
- 第一处新卷积：旧布局入口变换1层、切片内DFT1层、合并卷积/通道DFT1层，L3→L0。
- 入口变换使用适配7×7旧行跨度的分解：12796条对角线变为3205条粗变换对角线，局部置换合入已有切片内DFT（124条对角线），不增加层数。共享残差只持有一份大矩阵明文。
- 第二处新卷积：两组部分DFT及合并卷积/通道DFT，L3→L0。
- Q20自举输出L4；新卷积前显式丢到L3，不新增rescale。不再在q0之后重复S2C。
- 两次融合自举保持C31、三次平方、逐位置D31，输出L4。
- 共享第一处部分DFT准备残差，按最终输出激活的phase/bound缩放，在q0与第二处卷积相加。两处D31的bound不同，不能直接复用同一缩放。
- 分类头有效像素mask L4→L3，六次旋转求和不耗层，通道压缩和20/49平均系数 L3→L2，原FC L2→L1。这里不调用普通自举。
- 整网17个融合位置、92次密文融合调用保持；普通identity刷新从9次变为8次（均在stem池化后）。

本轮保持Q20，整条链没有减少一层。后期BSGS原本也只有一次卷积rescale；本版整网8线程实测相对同核心control耗时减少13.258%，详见 [RESULTS.zh-CN.md](RESULTS.zh-CN.md)。

## 构建

在Poseidon根目录执行。核心库采用支持共享hoisting的 `build-resnet20-v2-core`，新增版本和内置控制模式使用同一个库。源码和该核心库来自同一版本的干净工作区可直接构建：

```bash
cmake -S Trident/resnet18_neujeans -B Trident/build-resnet18-neujeans \
  -DCMAKE_BUILD_TYPE=Release \
  -DPOSEIDON_SOURCE_DIR="$PWD" \
  -DPOSEIDON_BINARY_DIR="$PWD/build-resnet20-v2-core"
cmake --build Trident/build-resnet18-neujeans -j4
OMP_NUM_THREADS=1 ctest --test-dir Trident/build-resnet18-neujeans --output-on-failure
```

本工作区其他实验修改了公共ABI，复现实测时使用了与冻结核心匹配的本地头文件快照：

```bash
cmake -S Trident/resnet18_neujeans -B Trident/build-resnet18-neujeans \
  -DCMAKE_BUILD_TYPE=Release \
  -DPOSEIDON_SOURCE_DIR="$PWD/test-results/resnet18-65536-compact-20261118/poseidon-headers" \
  -DPOSEIDON_BINARY_DIR="$PWD/build-resnet20-v2-core"
cmake --build Trident/build-resnet18-neujeans -j4
OMP_NUM_THREADS=1 ctest --test-dir Trident/build-resnet18-neujeans --output-on-failure
```

不修改Poseidon根CMake。若在干净环境重新构建核心，`POSEIDON_SOURCE_DIR`应指向该核心对应的源码。

## 运行

```bash
OMP_NUM_THREADS=1 OMP_THREAD_LIMIT=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
RESNET18_THREADS=8 RESNET18_PREP_THREADS=8 \
  Trident/build-resnet18-neujeans/resnet18_neujeans 0 0 4 --inference-only \
  --functional-profile Trident/resnet18/functional_profiles/distribution_d31/profile.txt
```

将两个 `RESNET18_*THREADS` 设为1可运行单线程。不要用 `OMP_NUM_THREADS=8` 代替应用线程设置。

结果在本目录 `result/`，采用独立前缀。`--inference-only`关闭逐层明文诊断；仍解密核对最终1000个logits，并记录全量结果，解密/输出不进入密文算子计时。去掉此选项会额外与全网冻结明文参考比较，沿用最大logits误差0.01的门槛。

内置控制模式：在同一命令前增加 `RESNET18_NEUJEANS=0`。控制模式沿用原卷积和分类头，并与新路径链接同一核心库，便于区分算法与库版本影响。旧紧凑版程序保持原样，不会被替换。

## 验证工具和当前状态

```bash
# 真实N=65536，但小通道数的密文边界、不同bound残差、脏填充和分类头测试
OMP_NUM_THREADS=1 Trident/build-resnet18-neujeans/resnet18_neujeans_test 16

# 前缀明文产生真实图片的最后块输入，只验证最后块+分类头的实际512通道密文计算
OMP_NUM_THREADS=1 RESNET18_THREADS=8 \
  Trident/build-resnet18-neujeans/resnet18_neujeans_block_probe 0
```

`block_probe`明确含明文前缀，仅用于组件验证，不能当作整网密文推理。正式 `resnet18_neujeans` 没有明文前缀，也不在中间解密重加密。

分解版小N密文测试已通过（线性误差约1.4e-8、残差误差约4.2e-7、池化误差约3.9e-7）。实际N=65536小通道组件也通过：线性误差1.35e-6、残差误差2.29e-5、池化误差3.04e-5，脏填充误差3.52e-5。真实模型块和整网验证也已通过，汇总见 [RESULTS.zh-CN.md](RESULTS.zh-CN.md)。

真实图片0的实际512通道最后块+分类头已通过：明文/密文预测65/65，1000维logits最大误差0.00160616，池化最大误差0.000953313。该组件验证使用明文前缀；另行完成的单线程和8线程整网验证均为完整密文网络，没有明文前缀。整网8线程2312.985秒、单线程8338.347秒，全部1000维logits均通过0.01误差门槛。

完整后台验证与对照入口：

```bash
python3 Trident/resnet18_neujeans/validate_and_benchmark.py \
  --output test-results/resnet18-neujeans-another-run --threads 8 --cpu 4-11
```

输出目录必须是新的目录；首次本地记录另保存了原版118个文件的 `preserved-files.json`。该脚本按顺序执行实际N小通道组件、真实模型最后块组件、新模式整网、同核心control整网。两次整网逐项比较1000个logits，而不是只看top1。本轮测试已全部完成，原始记录位于 `test-results/resnet18-neujeans-20261123/`。

补测单线程并复用上述8线程结果：

```bash
python3 Trident/resnet18_neujeans/benchmark_threads.py \
  --source-output test-results/resnet18-neujeans-another-run \
  --output test-results/resnet18-neujeans-another-run-threads --cpu 8
```

脚本等待前一轮退出后再启动单线程，不并发运行两个整网任务。本轮结果在 `test-results/resnet18-neujeans-threads-20261123/`，于2026-11-23 22:17完成。

该工作区脚本读取已有的冻结明文参考 `test-results/resnet18-compare10-20261109-1705/logits/N65536-image0.json`；其他环境需先准备同模型、同输入和同D31系数的参考。普通运行命令不依赖此参考文件。

`network.cpp` 是基于共享紧凑版驱动的独立副本，首行记录原文件SHA256；其余未变算子复用 `resnet18_859`，DFT引擎复用已验证的 `resnet20_dnum4_precision/parallel_dft.cpp`。`conv_s2c.*` 为本目录独立参数化适配，不改ResNet20算子。
