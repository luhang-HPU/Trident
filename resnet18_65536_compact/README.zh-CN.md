# ResNet18：N=65536 紧凑模数链

保留 N=65536，复用 N=32768 / 859-bit 版的 L4 计算预算、精确 scale 规划和普通刷新调度。
这是独立的构建入口；原 `resnet18` Q22 与 `resnet18_859` 的默认参数保留。

| 参数 | 原 N=65536 / Q22 | 本版 |
|:---|:---|:---|
| N / CKKS 槽数 | 65536 / 32768 | 65536 / 32768 |
| Q | `45 + 6×40 + 15×45`，960 bit，22 素数 | `39 + 4×35 + 13×38 + 2×44`，761 bit，20 素数 |
| P，dnum=4 | `6×51`，306 bit | `5×49`，245 bit |
| 名义 QP | 1266 bit | 1006 bit |
| 应用 / 自举 scale | `2^40 / 2^45` | `2^35 / 2^38` |
| 融合输出 | L6 | L4 |
| 每个密文的页数 | 2 | 2 |
| 主密钥 | 原历史配置为稀疏 H32 | 显式均匀三元，沿用 859-bit 版封装 |

这里的 bit 数是素数位宽之和；实际 log2(QP) 略小。预算表不等于整个封装方案的具体安全认证。
冻结的 distribution D31 系数、模型、图片和 AvgPool 保持一致，没有重新训练或逐图片拟合。

每个常规融合调用的模数使用：

| 阶段 | level | 移除的 Q 素数 |
|:---|:---|:---|
| 卷积，部分 BSGS 路径包含显式丢模 | L4 → L2 | q4、q3，各35 bit |
| StC | L2 → L0 | q2、q1，各35 bit |
| q0 临时稀疏封装、ModRaise、返回主密钥 | L0 → L19 | 恢复全 Q，无 rescale |
| CtS | L19 → L17 | q19、q18，各44 bit |
| C31 carrier | L17 → L12 | q17…q13，各38 bit |
| 三次平方 | L12 → L9 | q12…q10，各38 bit |
| D31 谐波与实部投影 | L9 → L4 | q9…q5，各38 bit；投影本身不额外 rescale |

Stem 的卷积和打包各消耗1层；融合后 L4，AvgPool 到 L3，再丢到 L2，普通 identity 刷新回 L4。
分类头在两次空间掩码后 L4→L2，普通刷新回 L4，合并通道 L4→L3，丢到 L2，FC 到 L1。
普通刷新使用 identity D15，从 L9 到 L5，再真实乘1并 rescale 到 L4；不会再做一次 ReLU。

双页下各位置 pack 数为 `32,8,4,2,1`（Stem、stage1–4）。每张共17处融合激活、92次密文融合调用，
普通刷新共9次（Stem池化后8次、分类头1次）。比原 Q22 增加普通刷新，不能仅凭链缩短宣称整网提速。

从 Poseidon 根目录构建：

```bash
cmake -S Trident/resnet18_65536_compact -B Trident/build-resnet18-65536-compact \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DPOSEIDON_BINARY_DIR="$PWD/build-cpu-859-core"
cmake --build Trident/build-resnet18-65536-compact -j8
OMP_NUM_THREADS=1 ctest --test-dir Trident/build-resnet18-65536-compact --output-on-failure

# 生产 N 的融合、自举刷新、双页卷积、池化和分类头组件测试
OMP_NUM_THREADS=1 RESNET18_THREADS=2 \
  Trident/build-resnet18-65536-compact/resnet18_65536_compact_test 16

# 图片0；默认包含明文D31与最终1000维logits数值对照
OMP_NUM_THREADS=1 RESNET18_THREADS=8 RESNET18_PREP_THREADS=8 \
  Trident/build-resnet18-65536-compact/resnet18_65536_compact 0 0 4 \
  --functional-profile Trident/resnet18/functional_profiles/distribution_d31/profile.txt
```

结果在 `Trident/resnet18_65536_compact/result/`。`--inference-only` 关闭逐层明文诊断；
最终预测仍验证，但该模式不输出全部1000维logits误差，不替代首次完整正确性验证。

源码共享位于 `resnet18_859/`，通过本目标专属的 `RESNET18_COMPACT_65536` 定义选择参数和双页布局。
旧目标不带该定义，继续使用 N=32768、dnum10、单页。
构建须使用与动态库匹配的 Poseidon 头文件；可用 `POSEIDON_SOURCE_DIR` 指定匹配的源码目录。
本次工作区存在未提交的多项式 ABI 修改，验证时使用 `test-results/resnet18-65536-compact-20261118/poseidon-headers/`
中从 Poseidon HEAD 导出的头文件，未覆盖工作区里的其他修改。

2026-11-18 验证记录：本版小环 CTest 与旧 859-bit 版回归 CTest 均通过。
真实 N=65536 组件测试通过，三个融合激活位置最大误差 `6.41263e-5`，双页头部池化误差
`1.57975e-4`，FC误差 `1.36155e-4`；卷积、刷新与分类头的 level/scale 检查通过。
图片0的独立明文1000维分数与历史 distribution D31 参考逐项相同，预测均为65。
整网图片0明密文验证已通过：8线程、首次推理，纯密文算子时间 `2663.363s`（44.389分钟），
明密文均预测65，1000维logits最大误差 `0.00492817`，低于原有 `0.01` 门槛。
实际执行17处激活、92次密文融合、9次identity刷新。进程总wall为 `3198.854s`，
包含密钥准备、明文对照和解密；该总wall不作为纯推理时间。
完整记录在 `test-results/resnet18-65536-compact-20261118/production-state.json` 与该目录的 `RESULTS.zh-CN.md`。
本次是共享服务器上的单图单次结果；没有新旧版相同条件的配对测速，不能据此宣称加速比例。
