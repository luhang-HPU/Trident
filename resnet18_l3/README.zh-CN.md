# ResNet18 CPU L3 版

独立入口 `resnet18_l3` 使用原 ImageNet 权重、`B=20` 归一化、AvgPool 和
17 处冻结 D31 激活配置。所有激活自举输出 L3。

| 参数 | `--log-n 15`（默认） | `--log-n 16` |
|---|---|---|
| N / slots | 32768 / 16384 | 65536 / 32768 |
| Q | 19 个素数，`39 + 3×35 + 13×38 + 2×44 = 726 bit` | 同左 |
| P | 2×49 bit | 5×49 bit |
| 名义 QP | 824 bit | 971 bit |
| HYBRID 顶层 dnum | 10 | 4 |
| 应用 / 自举多项式 scale | 2^35 / 2^38 | 同左 |
| 每个密文的空间页数 | 1 | 2 |

| 路径 | Level |
|---|---|
| Stem im2col 输入、卷积和打包 | L3 → L2 |
| 8 个残差块的卷积和 3 条投影卷积 | L3 → L2 |
| 主支路与残差相加 | L2 |
| S2C | L2 → L1 → L0 |
| q0 封装、ModRaise、切回主密钥 | L0 → L18 |
| C2S、carrier D31、三次平方、D31 谐波 | L18 → L16 → L11 → L8 → L3 |
| 全局平均和通道压缩、FC | L3 → L2 → L1 |

卷积把权重、BN 增益、输出放置和有效空间位置编进同一组明文对角线，
累加后只做一次 rescale。Stem 将 im2col 提前放到卷积输出所在的页，
避免单独打包消耗一层。Stem 的 AvgPool 合进首块第一个 3×3 卷积，
组合变换同时检查池化前和池化后的边界。首块的恒等支路并行在 L3 做池化，
随后在 L2 与主路相加。分类头在压缩通道时一并完成选取和平均。

从 Poseidon 根目录构建：

```bash
cmake -S Trident/resnet18_l3 -B Trident/build-resnet18-l3 \
  -DCMAKE_BUILD_TYPE=Release -DPOSEIDON_BINARY_DIR="$PWD/build-cpu-hoist"
cmake --build Trident/build-resnet18-l3 -j8
ctest --test-dir Trident/build-resnet18-l3 --output-on-failure
OMP_NUM_THREADS=1 RESNET18_THREADS=8 Trident/build-resnet18-l3/resnet18_l3 0 0 --log-n 15
OMP_NUM_THREADS=1 RESNET18_THREADS=8 Trident/build-resnet18-l3/resnet18_l3 0 0 --log-n 16
```

可用 `--functional-profile PATH` 指定冻结 profile，`RESNET18_RESULT_DIR` 指定日志目录。
整网出口校验 17 个激活位置、184 次或 92 次单密文自举、最大 logits 误差 ≤0.01
和 top-1 与明文参考一致。两套预算都省去了原 Stem 和分类头的 identity 刷新。

`encrypted_inference_seconds` 统计从 Stem 密文卷积到分类头的算子用时。读图、
im2col 编码和加密、离线准备、建钥、明文参考与结果解密均在计时窗口之外。
im2col 编码和加密单独记录为 `input_encode_encrypt_seconds`。
