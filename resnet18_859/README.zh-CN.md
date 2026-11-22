# ResNet18：N=32768，859-bit 实验版

独立目录 `resnet18_859/`，沿用 `resnet18/` 的权重、输入和
`functional_profiles/distribution_d31/profile.txt`。原版源码和原来的
`build-cpu-hoist` 二进制保留。使用 AvgPool，B=20，不训练、不重新拟合 ReLU。

本目录同时提供两个紧凑版本共享的实现，参数集中在 `compact_config.h`：

- 本目录的默认构建：N=32768、dnum=10、QP预算859 bit、单页布局。
- [N=65536紧凑版](../resnet18_65536_compact/README.zh-CN.md)：独立构建入口，
  dnum=4、QP预算1006 bit、双页布局；通过目标专属编译定义选择配置。

共享代码包含双页stem打包的层级修复及两种布局的组件回归。两个入口均在Trident
目录中独立构建，不需要修改Poseidon根目录的CMake配置。

## 参数

| 项目 | 配置 |
|---|---|
| N / slots | 32768 / 16384 |
| Q | q0=39 bit，4×35-bit 计算素数，13×38-bit 多项式素数，2×44-bit CtS 素数 |
| Q 素数个数 / 位宽之和 | 20 / 761 bit |
| P | 2×49 bit，共 98 bit |
| 总模数预算 | log2(QP) < 761+98 = **859 bit** |
| dnum | ceil(20/2) = **10** |
| 计算 scale / 自举多项式 scale | 2^35 / 2^38 |
| 主私钥 | 均匀三元分布 {-1,0,1} |
| 临时私钥 | H=32，仅低模数 q0 下发布其加密的切换密钥 |

CtS 需要处理 ModRaise 的整数分量，两层各分配 44 bit；其后的
13 层 carrier/平方/谐波运算使用 38 bit。
一个分解块最多约 88 bit，P 约 98 bit，保留约 10 bit 的切换噪声余量。
低模数密钥切换使用 base-4。q0 保留 39 bit，以支持计算和 StC 的 35-bit scale。
这是本目录使用的固定配置；不支持 dnum=4、D15 或旧版 EvalMod 后端。

## 模数流程

```text
融合自举输出 L4，scale=2^35
  → compact 卷积和通道选择：2 次 rescale，L2
  → StC：2 次 rescale，L0，scale=2^35
  → 在 q0 下切换到临时稀疏私钥
  → ModRaise：L19
  → 切回均匀三元主私钥
  → CtS：2 个 44-bit 素数，L17，scale=2^38
  → carrier D31：5 层，L12
  → 3 次平方：L9
  → D31 谐波：5 层，L4，scale=2^35
```

上半段自举消耗 15 层；StC 另消耗下面计算区的 2 层。
计算区实际有 4 个可 rescale 的素数。BSGS 卷积仅消耗 1 层时，
融合自举入口丢到 L2。所有卷积、mask、FC 的明文 scale 按实际被丢弃的
素数计算，未增加专门的“乘 1 + rescale”对齐步骤。
CtS 最后一次乘法同时完成升 scale，不另花 level。
StC 的既有矩阵增益保证 ModRaise 后 raw/q0 = I + phase×x/b。
输入 im2col patches 直接在 L4 加密；第一层卷积输出 L3，单 page 打包输出 L2，
随后进入融合自举。无需为第一层加密全部 20 个 Q 素数。

每个密文只装一个 12544-slot page。17 个激活位置的密文数为：

```text
64,16,16,16,16,8,8,8,8,4,4,4,4,2,2,2,2
```

共 184 次融合调用。另外有两处普通刷新，目标函数为 identity，不额外执行 ReLU：

- stem AvgPool 后：16 个密文，丢到 L2 后刷新回 L4，identity bound=0.5。
- 分类头空间求和后：2 个密文，在 L2 刷新回 L4，identity bound=32；
  再做通道合并，丢到 L2，FC 输出 L1。

普通刷新复用变换、carrier 和稀疏封装电路，使用独立的
`identity_d15.txt` 近似 identity。其电路为 CtS 2 层、carrier 5 层、
平方 3 层、identity D15 4 层，先得到 L5、scale=2^38；
再用剩余的一层乘明文 1 并 rescale，得到 L4、scale=2^35，总共仍为 15 层。
该步骤明确计入普通刷新的预算。融合 ReLU 继续使用 D31 profile。
identity 的 phase=0.35，65537 点网格上的最大拟合误差约 1.37e-7；
`generate_identity.py` 可复现该系数，不读取模型或图片数据。

## 编译和运行

以下命令在 Poseidon 仓库根目录执行。需要已有 Trident 的模型和测试数据。
Poseidon 需包含本次的通用 secret-switch、add_const(0) 和中心化 ModDown 修复。
CKKS 的 GHS、Hybrid 和 CPU hoisting 使用精确 CRT 中心代表，
避免近似 ModDown 的有偏舍入在均匀三元主私钥下放大。
Trident 的 CMake 仅放在本目录，直接链接独立构建的 Poseidon 核心。

```bash
cmake -S . -B build-cpu-859-core \
  -DCMAKE_BUILD_TYPE=Release \
  -DPOSEIDON_BUILD_DEPS=ON \
  -DPOSEIDON_USE_ZLIB=OFF -DPOSEIDON_USE_ZSTD=OFF \
  -DPOSEIDON_USE_MSGSL=OFF -DPOSEIDON_USE_INTEL_HEXL=OFF \
  -DPOSEIDON_USE_HARDWARE=OFF -DPOSEIDON_USE_OPENMP=OFF \
  -DPOSEIDON_BUILD_EXAMPLES=OFF -DPOSEIDON_BUILD_BENCH=OFF \
  -DPOSEIDON_BUILD_CPU_TESTS=ON \
  -DPOSEIDON_BUILD_CKKS_RUNTIME_API=OFF \
  -DPOSEIDON_BUILD_TRIDENT_RESNET18=OFF \
  -DPOSEIDON_BUILD_TRIDENT_RESNET20=OFF
cmake --build build-cpu-859-core -j8
ctest --test-dir build-cpu-859-core --output-on-failure

cmake -S Trident/resnet18_859 -B Trident/build-resnet18-859 \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON
cmake --build Trident/build-resnet18-859 -j8

# 快速算术组件测试。这里的小 N 只检查算术，不用于安全结论。
ctest --test-dir Trident/build-resnet18-859 --output-on-failure

# 实际 N=32768 的组件测试
RESNET18_THREADS=2 OMP_NUM_THREADS=1 \
  Trident/build-resnet18-859/resnet18_859_test 15

# 同一个冻结 D31 网络的明文参考，图片 0
Trident/build-resnet18-859/resnet18_859_plain 0 0 avgpool

# 密文整网，图片 0；包含逐层和最终 logits 对照
LD_LIBRARY_PATH="$PWD/build-cpu-859-core${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
RESNET18_THREADS=8 RESNET18_PREP_THREADS=8 OMP_NUM_THREADS=1 \
  Trident/build-resnet18-859/resnet18_859 0 0 10
```

结果写到 `Trident/resnet18_859/result/`。
默认组件测试按整网的实际路径在 L4 加密输入；`--head` 可单独检查分类头。
`resnet18_859_test 15 --stress-high-input` 保留最高层加密再丢模的压力测试，
此路径的输入噪声明显更大，不作为本版 L4 输入流程的通过依据。
`RESNET18_THREADS` 控制应用的并行工作线程；当前核心关闭 OpenMP。
`--inference-only` 可省去逐层解密对照，最终预测仍会解密检查。
第一次验证应使用上面的完整对照命令。

## 验证与安全边界

本轮测试记录在 Poseidon 的 `test-results/resnet18-859-20261109/`。
整网图片 0 已通过：D31 明文和密文均预测 65，logits 最大误差 0.00178115。
本次总墙钟时间 33分08秒，密文算子约 27分22秒，峰值 RSS 79.45 GiB。
实际测试结果见该目录日志及 [VALIDATION.zh-CN.md](VALIDATION.zh-CN.md)。
2026-11-09补充完成图片0–9双版本整网对照：本版10/10预测与冻结D31明文一致，
最大logits绝对误差0.00233845；保留的N=65536版也为10/10一致。
所有图片使用同一个profile，未逐图改bound或系数。完整逐图摘要见上述验证文档。
组件测试包括真实密文融合激活、identity 刷新、compact/BSGS 卷积、
双密文分类头合并和 FC。整网检查针对冻结 D31 明文参考；
它不证明 D31 与精确 ReLU 对所有图片的预测相同。
卷积组件绝对误差门限为 1e-4（实际大 N、35-bit 计算的舍入噪声高于小 N）；
融合激活门限为 5e-4；最终 logits 门限为 1e-2，且检查明密文 top-1 一致。
identity 刷新的全 slots 误差门限为 bound×1e-3；分类头被使用的槽位与
FC 小矩阵的绝对误差门限另外设为 1e-3。
两处 identity 刷新均计入密文算子计时。

**这是实验实现，当前安全状态为 unassessed。**
859-bit 是 Q 与 P 一起计算的总预算，不是仅 Q。
[Security Guidelines 表 5.2](https://cic.iacr.org/p/1/4/26/pdf)
在 N=32768、均匀三元主私钥及相应噪声假设下给出的 Category 128 预算为 868 bit；
该表明确不覆盖稀疏私钥。这里按
[稀疏私钥封装论文](https://eprint.iacr.org/2022/024)
的思路，只在小模数下暴露稀疏私钥的加密切换密钥，所有高 QP 评估密钥均在主私钥下。
低模数 gadget 实现、具体稀疏密钥攻击以及自举失败概率仍需独立评估，
不能把本版标成“已认证 128-bit 安全”。
