# ResNet20 第二轮优化实测（2026-11-10）

前10张密文与冻结D31明文预测 **10/10一致**，最终logits最大绝对误差 **0.00083116**。

前3张串行配对测试：平均密文计算 **210.270秒 → 172.921秒**，加速 **1.216倍**，减少 **17.76%**。

| 指标 | 第一轮保留版本 | 第二轮版本 |
|:---|---:|---:|
| 平均密文计算/张 | 210.270s | 172.921s |
| 3张进程墙钟（含建钥） | 11:27.10 | 9:35.83 |
| 峰值RSS | 55.51GiB | 56.40GiB |
| 总CPU时间（含建钥） | 2617.28s | 3119.78s |
| 平均CPU占用 | 380% | 541% |
| 应用线程 | 8 | 8 |
| 融合自举工作线程 | 8 | 16 |
| CtS BSGS log ratio | 1 | 2 |

总CPU时间增加约19.2%，是本次降低延迟的资源代价；自举线程8→16，卷积线程仍为8。完整消融和CtS扫描见[组件调参表](OPTIMIZATION_V2_TUNING.zh-CN.md)。

各测试依次运行；同一主机上的其他用户负载未隔离。两组都使用图片0..2、相同N=32768、Q20/P1、H=32、模型权重和冻结D31系数。计时排除建钥、输入加密、明文参考和最终解密，包含首图编码准备，后两图复用缓存。

| 图片 | D31明文预测 | 第二轮密文预测 | logits最大绝对误差 | 密文计算/秒 |
|---:|---:|---:|---:|---:|
| 0 | 3 | 3 | 0.000347973 | 176.164 |
| 1 | 8 | 8 | 0.000296267 | 171.420 |
| 2 | 8 | 8 | 0.00083116 | 171.180 |
| 3 | 8 | 8 | 0.000211311 | 171.682 |
| 4 | 6 | 6 | 0.000309685 | 166.126 |
| 5 | 6 | 6 | 0.000259978 | 164.446 |
| 6 | 1 | 1 | 0.00028467 | 166.751 |
| 7 | 6 | 6 | 0.000411244 | 166.652 |
| 8 | 3 | 3 | 0.000421195 | 166.746 |
| 9 | 1 | 1 | 0.00023248 | 167.840 |

这里的10/10指与D31明文预测一致；相对图片标签仍是9/10。图片3仍预测8，标签和精确ReLU为0，本轮保持原D31行为。

图片0..2和3..9分两次进程运行，分别首图建立缓存；10图准确性检查与3图配对测速分开记录。10图共190次融合激活，均L2→L4；分类头L4→L3→L2。此处检查相对D31明文的执行一致性，未更改近似系数或训练模型。

## 改动

1. DFT对同一输入只做一次分解，线程共享只读分解结果、各自持有累加/置换缓冲。为当前BV/P1路径补上显式预分解接口，并修复单素数ModUp漏填Q后缀；原普通旋转接口保留。
2. 多项式幂次依赖图逐层并行；就绪节点直接读取已完成的幂次，避免额外复制依赖密文。缓存PS分解计划与编码系数明文；键包含多项式内容、基类型、parms_id和输入/输出scale，系数明文上限每工作线程128MiB。不会缓存跨图片的幂次或密文结果。
3. 实测CtS比例0..3和线程1/4/8/12/16，每组3次；将CtS最快的3组放回完整融合自举比较，选用比例2、自举线程16。卷积线程维持8。

详细分阶段数据见本机`test-results/resnet20-opt2-20261110-1455/benchmark.csv`（初版依赖图含依赖密文复制）和`operator-breakdown.csv`（最终直接读取依赖的整网版本）。`benchmark-v1/`保留扫描时二进制/核心库，`candidate/`保留最终版本，`baseline/`保留第一轮版本。

## 构建与运行

在Poseidon根目录执行：

```bash
cmake -S . -B build-resnet20-v2-core -DCMAKE_BUILD_TYPE=Release \
  -DPOSEIDON_BUILD_CPU_TESTS=ON -DPOSEIDON_BUILD_DEPS=ON \
  -DFETCHCONTENT_SOURCE_DIR_SPDLOG="$PWD/third_party/spdlog" \
  -DPOSEIDON_USE_MSGSL=OFF -DPOSEIDON_USE_ZLIB=OFF \
  -DPOSEIDON_USE_ZSTD=OFF -DPOSEIDON_USE_OPENMP=OFF
cmake --build build-resnet20-v2-core -j8
cmake -S Trident/resnet20 -B Trident/build-resnet20-v2 \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DPOSEIDON_BINARY_DIR="$PWD/build-resnet20-v2-core" \
  -DPOSEIDON_LIBRARY="$PWD/build-resnet20-v2-core/libposeidon_shared.so"
cmake --build Trident/build-resnet20-v2 -j8
OMP_NUM_THREADS=1 RESNET20_THREADS=8 RESNET20_BOOTSTRAP_THREADS=16 \
  RESNET20_CTS_BSGS_LOG_RATIO=2 \
  Trident/build-resnet20-v2/resnet20 0 9 --fast --inference-only
```

去掉`--inference-only`可启用逐层明文/解密诊断。旧版本二进制和原构建目录未覆盖。

禁用单项优化的对照开关：`RESNET20_SHARED_HOIST=0`、`RESNET20_PARALLEL_POWERS=0`、`RESNET20_POLY_PLAIN_CACHE=0`、`RESNET20_POLY_PLAN_CACHE=0`。`RESNET20_DFT_TRACE=1`与`RESNET20_POLY_TRACE=1`打印细分耗时与缓存统计。

Poseidon CPU回归、8项应用CTest、实际N=32768线性算子、连续两次融合自举组件和10图整网均通过。原第一轮结果见[第一轮报告](OPTIMIZATION_RESULTS.zh-CN.md)。
