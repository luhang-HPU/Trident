# ResNet20 NeuJeans：整网混合密文入口

整网入口为 `Trident/build-resnet20-neujeans/resnet20_neujeans`。
输入加密之后，19层卷积、19处D31激活、残差和分类头全部在密文下计算。
单独的明文前向仅提供最终正确性参考，不参与密文前向，也不提供中间层输入。
原 `resnet20_dnum4_precision` 源码、二进制和核心库保留。

## 整网覆盖范围

| 部分 | 密文路径 |
|:---|:---|
| Stem、stage1、stage2 | 原有单层BSGS卷积＋融合D31 |
| stage3.block0.conv1，stride2 | 原有路径 |
| stage3.block0.conv2 | 密文交错布局→CinS输入布局，部分S2C，卷积/S2C₂合并，q0残差相加，再融合D31 |
| stage3.block1、block2的两层卷积 | CinS部分S2C，卷积/S2C₂合并，融合D31 |
| stage3残差 | 转为相同q0系数基、phase和scale，再与主分支相加；边界支路同时完成stride2抽取和零通道填充 |
| 分类头 | CinS有效像素掩码与GAP，再FC；L3→L2→L1 |

每图共14次原有融合、5次NeuJeans融合，合计19次，未增加普通自举。
这不是所有19个卷积均改为CinS的实现；前两阶段的空间填充容量问题仍由原路径处理。

进入CinS时，布局转换独立占1层，将部分S2C重组为1层，再用1层完成卷积/S2C₂合并。
后续CinS卷积使用2层部分S2C＋1层合并算子。布局转换没有通过解密重加密完成，
其在线消耗和新的残差、分类头开销均计入整网推理时间。

## 模数链审计

保留N=32768、dnum4、scale2^38、Q=`[38,25,24,24]+15×38`、P=`5×40`。
Q有19个素数，最高L18，名义QP为881 bit。模型、冻结D31系数与C23载波保持不变。

| 路径 | 应用层级 |
|:---|:---|
| 原路径 | L3→卷积L2→S2C两层L0 |
| 首次CinS卷积 | L3→密文重排L2→部分S2C L1→卷积/S2C₂合并L0 |
| 后续CinS卷积 | L3→部分S2C L2→部分S2C L1→合并L0 |
| 进入CinS的下采样残差 | L3→抽取与重排L2→完整S2C两层L0 |
| CinS恒等残差 | L3丢到L2→完整S2C两层L0 |
| ModRaise后的自举尾部 | L18→CtS L16→C23 L11→三次平方L8→D31 L3 |
| 分类头 | L3→GAP L2→FC L1 |

本实现不能直接再减2个Q素数：

| Q素数数量 | 名义QP | ModRaise后最高level | 尾部15层后剩余 | 当前整网是否够用 |
|---:|---:|---:|---:|:---|
| 19 | 881 bit | L18 | L3 | 是 |
| 18 | 857 bit | L17 | L2 | 否，前段卷积＋S2C需要3层 |
| 17 | 833 bit | L16 | L1 | 否 |

这是固定C23/D31及现有前段路径的深度审计，不是对所有可能电路的不可行性证明。
论文减少的独立线性步骤，不能直接解释为本版本还能减少2个level。
若改变前段卷积、DFT分组或多项式电路，需要另做算子与整网精度验证。

## 运行与计时

沿用[README](README.zh-CN.md)构建，再从Poseidon根目录运行：

```bash
OMP_NUM_THREADS=1 RESNET20_THREADS=8 RESNET20_BOOTSTRAP_THREADS=16 \
  RESNET20_PLAINTEXT_CACHE_MB=16384 \
  Trident/build-resnet20-neujeans/resnet20_neujeans 0 0 --warmup 1

# 同一驱动里的原路径对照，全网19处都使用原有融合
OMP_NUM_THREADS=1 RESNET20_THREADS=8 RESNET20_BOOTSTRAP_THREADS=16 \
  RESNET20_PLAINTEXT_CACHE_MB=16384 \
  Trident/build-resnet20-neujeans/resnet20_neujeans 0 0 --warmup 1 --baseline
```

将`0 0`改成`0 9`运行前10张。结果在本目录`result/`，每图一个JSON。
`inference_seconds`仅包含从输入密文就绪到分类头密文完成的前向墙钟时间；
排除计划/公开权重明文预编码、建钥、输入加密、明文前向、最终解密和标记为warmup的整图。
首次按需准备的旧卷积缓存计入其所在的那次前向，所以正式测量使用一次整网预热。

`--diagnostics`额外解密检查每个激活位置，只用于排查；此模式会标记`timing_mode=diagnostic`，
其时间不能作为纯密文推理延迟。

原单层报告和`validation-manifest.json`保留为2026-11-21/22单层测量的历史记录；
整网接入后本实验目录源码已变化，当前整网记录使用独立的network结果和manifest。
