# ResNet50 CPU L3 版

`resnet50_l3` 是独立的整网入口，读取原 ResNet50 的 ImageNet 权重和冻结 D31 profile。
所有位置使用 `N=32768`、scale `2^40`、BV/P1。Q 有 19 个素数，位宽为
`43 + 3×34 + 15×40 = 745 bit`，P 为 51 bit，名义 QP 为 796 bit。

| 路径 | Level |
|---|---|
| Stem im2col 加密输入 | L3 |
| Stem 卷积和 BN | L3 → L2 |
| 所有瓶颈块的 1×1、3×3 卷积及投影卷积 | L3 → L2 |
| 主支路与残差相加 | L2 |
| S2C | L2 → L1 → L0 |
| q0 封装、ModRaise、切回主密钥 | L0 → L18 |
| C2S、D31 carrier、连续三次平方、D31 谐波 | L18 → L16 → L11 → L8 → L3 |
| 全局平均和通道压缩、FC | L3 → L2 → L1 |

卷积保留交错槽布局，将输入通道混合、空间取样、BN 增益和输出通道位置合成
一个线性变换。BSGS 组共享输入旋转，各组累加后只做一次 rescale。stride 2
直接求在目标布局中的输出，主支路和投影可以在 L2 相加。

Stem AvgPool 与首块主支路和投影的 1×1 卷积分别合成 stride 2 的 3×3 卷积。
明文参考仍单独执行 AvgPool。分类头通过旋转求和，在通道压缩时同时选取有效位置
并乘平均系数，最后的 1000 个 logits 保留在 L1。

从 Poseidon 根目录构建和运行：

```bash
cmake -S Trident/resnet50_l3 -B Trident/build-resnet50-l3 \
  -DCMAKE_BUILD_TYPE=Release -DPOSEIDON_BINARY_DIR="$PWD/build-cpu-hoist"
cmake --build Trident/build-resnet50-l3 -j8
ctest --test-dir Trident/build-resnet50-l3 --output-on-failure
OMP_NUM_THREADS=1 RESNET50_THREADS=8 RESNET50_BOOTSTRAP_THREADS=8 \
  Trident/build-resnet50-l3/resnet50_l3 0 0
```

可用 `--functional-profile PATH` 指定冻结 profile，`RESNET50_RESULT_DIR` 指定日志目录。
日志记录实际 Q/P 素数、每个操作的 level、全部 logits 和参考误差。
整网出口要求正好 49 个激活位置、766 次单密文自举、最大 logit 误差不超过 0.01，
且 top-1 与明文参考一致。`encrypted_inference_seconds` 统计从 Stem 密文卷积到
分类头的算子用时。读图、im2col 编码和加密、离线准备、建钥、明文参考与结果解密
均在计时窗口之外。im2col 编码和加密单独记录为 `input_encode_encrypt_seconds`。
