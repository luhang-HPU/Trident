# ResNet20：N=32768、dnum=4 的模数链候选

> 后续运行版已独立接入[resnet20_dnum4](../../resnet20_dnum4/README.zh-CN.md)，实际应用scale采用2^31，模数链仍为本页的859 bit。本页保留参数设计阶段的记录。

日期：2026-11-10。当前状态：**已完成参数生成、库内预算检查和部分经典攻击估算；尚未接入整网运行，未认证整套自举方案达到128-bit安全。** 原172.9秒版本及其构建目录保留。

## 建议参数

| 区域 | 配置 | 总预算 |
|:---|:---|---:|
| q0 | 1×33 bit | 33 bit |
| 计算区（Q1..Q4） | 4×29 bit | 116 bit |
| carrier/平方/谐波（Q5..Q17） | 13×34 bit | 442 bit |
| CtS（Q18..Q19） | 2×39 bit | 78 bit |
| Q合计 | 20个素数 | 669 bit |
| P | 5×38 bit | 190 bit |
| QP合计 | 25个素数 | **859 bit** |

`dnum=ceil(|Q|/|P|)=ceil(20/5)=4`。dnum=4不是P有4个素数。本库按P的素数个数划分Q的分解块。

实际素数乘积：`log2(Q)=668.986587452`、`log2(P)=189.999903345`、`log2(QP)=858.986490797`。实际素数见[parameters.json](parameters.json)。

四个Q分解块的预算约为149、170、170、180 bit；P约190 bit，最紧块保留约10 bit余量。这只是分解参数余量，不代替数值噪声界或安全估算。

当前原配置Q为45+4×40+15×45=880 bit。如果保留原Q，使用dnum=4和5×51-bit P，总预算为1135 bit；库内tc128检查会拒绝。因此不能只增加P数量。

计算scale从2^40改到**2^29**，多项式scale从约2^45改到**2^34**。CtS保留两层39-bit，给ModRaise整数分量和变换编码更多精度。位宽下降较多，是否仍能保持原D31预测必须用真实密文测试，不能由预算通过推导。

本方案保留D31系数、bound、权重和19个激活位置，不通过改成D15或重新拟合降低误差。若数值精度不够，应重新分配预算、改变电路或增加N。

## 必须同步改的密钥结构

881-bit表不是全链H=32稀疏主密钥的直接安全依据。建议复用resnet18_859的结构：

1. 模型加密、卷积、CtS、多项式和所有高QP旋转/重线性化键使用**均匀三元主私钥**。必须显式调用均匀三元采样；仅将旧Hamming参数改成0不会得到正确的均匀三元私钥。
2. StC结束、密文降到q0后，用仅在q0下发布的切换密钥转到临时H=32私钥。
3. ModRaise后立即切回主私钥；返回切换键在主私钥下加密。临时稀疏私钥不用于发布全QP评估键。
4. K=12载波继续使用该临时稀疏结构；不能将原稀疏主私钥直接换成密集主私钥后照搬全部自举。

临时私钥和辅助切换键的完整安全分析仍未完成。本次临时私钥初筛使用固定16正/16负的替代分布，而现有封装采样器是独立随机符号；二者不能当作完全相同的模型。低q0下部分工具返回无穷大，另有稀疏primal-hybrid估算超时，这些都不作为通过记录。

## 层级保持不变

```text
L4，scale=2^29
  → 卷积2次rescale：L2
  → StC 2次rescale：L0
  → q0下封装到临时H=32私钥
  → ModRaise：L19
  → 切回均匀三元主私钥
  → CtS 2层：L17，scale=2^34
  → carrier D31 5层：L12
  → 3次平方：L9
  → D31谐波5层：L4，scale=2^29
  → 下一层卷积
```

q0为33 bit，自举多项式scale为2^34。CtS最后一个既有矩阵的明文scale乘`2^34/q0`，把scale对齐合入现有变换，不新增level。StC最后矩阵增益仍为`q0/2^29 * phase/bound`。每轮计算区需4层，才能容纳卷积2层和StC 2层；不能在不改电路的情况下宣称只需3层。

分类头仍为L4→AvgPool L3→FC L2。输入直接在L4加密。当前实现的40-bit假设需要统一参数化，卷积权重、mask、BN、池化和FC应按实际scale/素数生成明文。

## 安全口径及实测

[HE安全表](https://homomorphicencryption.org/wp-content/uploads/2024/08/Homomorphic-Encryption-Standard-v1.1.pdf)的881-bit上限有分布和成本模型前提。这里先使用Poseidon的经典tc128预算检查，再用[Lattice Estimator](https://github.com/malb/lattice-estimator)复算主私钥的选定攻击。它们不是完整方案的安全证明，也不代表128-bit量子安全。

估算器版本：`7d59f866655362ea8eab803dbc833710c2bc362a`。n=32768，q为实际QP乘积，主私钥均匀三元，噪声为实现中的CBD(21)、标准差sqrt(10.5)，样本数取无穷；primal估算使用GSA。单位是指定模型的log2(rop)。

| 主私钥攻击 | BDGL16 | MATZOV |
|:---|---:|---:|
| usvp | 131.717 | 129.428 |
| bdd | 131.708 | 129.422 |
| dual | 131.760 | 130.449 |
| dual_hybrid | 131.758 | 130.448 |

这两种成本模型下，本次已计算攻击的最小值分别约为131.71和129.42 bit。其余攻击、临时私钥的准确分布以及辅助密钥关系仍需进一步检查。

**不能忽略不同口径的结果：ADPS16/Core-SVP的uSVP估算仅96.36 bit。** 其成本只取2^(0.292β)，与BDGL16/MATZOV的完整成本模型不可直接混用。因此，本候选不满足“ADPS16/Core-SVP也必须≥128”的要求。

同一工具的主私钥uSVP粗扫中，QP=700 bit时ADPS16约129.65 bit；这不是完整参数认证。若128-bit明确要求该Core-SVP口径，需要把总QP压到约700 bit再全面评估，或增大N，当前859-bit配置不应被标成满足这一口径。

先试过879-bit候选，BDGL16 uSVP约128.50 bit，但MATZOV仅126.38 bit，因此没有把它作为最终推荐参数。原始结果保存在本机test-results目录。

## 已完成与待完成

已完成：生成真实NTT素数；检查20Q/5P/4块；检查最小P/块余量；通过sec_level_type::tc128；确认原1135-bit链被拒绝；主私钥选定经典攻击估算。

待完成：将此独立profile接入运行时，加入显式均匀三元主密钥和q0封装，沿用本轮共享hoisting/并行幂次优化；随后验证实际N=32768连续两轮组件及前10张整网精度/时间；补齐临时密钥与辅助密钥的安全评估。

**当前`resnet20 --fast`仍是保留的原参数配置；本目录不是已经可运行的新版整网。**

## 重现参数检查

在Poseidon根目录，使用已经构建的第二轮核心库：

```bash
c++ -O2 -std=c++20 -Ibuild-resnet20-v2-core -Isrc \
  -Ithird_party/spdlog/include Trident/resnet20/dnum4/probe_parameters.cpp \
  -Lbuild-resnet20-v2-core -Wl,-rpath,"$PWD/build-resnet20-v2-core" \
  -lposeidon_shared -lgmpxx -lgmp -pthread -o /tmp/resnet20-dnum4-probe
/tmp/resnet20-dnum4-probe
```

`parameter_plan.h`保存位宽与scale，`parameters.json`保存真实素数及预算检查；`security-screen.json`保存带成本模型的主私钥估算结果。

完整本地记录：`test-results/resnet20-dnum4-security-20261110/`。
