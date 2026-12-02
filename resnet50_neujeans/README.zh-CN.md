# ResNet50 CPU 三层卷积与 S2C

这个入口使用 ResNet50-868 的 ImageNet 权重、AvgPool 和冻结 D31 profile。最后两个
瓶颈块 `layer4.block1` 和 `layer4.block2` 的六个卷积均从 L3 开始，经过三次
rescale 到 L0，再从 q0 进入功能自举。首个融合块把原打包转换合入前两段线性变换，
后一个块直接接收 CinS 密文。两条恒等残差都在 q0 与主分支相加。

卷积对每个输入 pack 只准备一组 baby rotations。同一输出 pack 的同一巨步先累加
所有输入 pack 的乘积，再旋转并 rescale。该算子支持 `1×1 → 3×3 → 1×1`、多
输入和输出 pack，以及尾部未填满的 pack。

默认模数候选保留 21 个 Q 素数，将 CtS 的两个素数从 42 位调整到 40 位，
名义 QP 从 868 位降为 864 位。`RESNET50_KEEP_868=1` 使用原模数位宽。
`RESNET50_NEUJEANS=0` 运行原 868 位卷积和自举路径。前面的层和投影 shortcut
继续使用原算子。

在 Poseidon 根目录使用与头文件匹配的 CPU 核心构建。

```bash
cmake -S Trident/resnet50_neujeans -B Trident/build-resnet50-neujeans \
  -DCMAKE_BUILD_TYPE=Release -DPOSEIDON_BINARY_DIR="$PWD/build-cpu-hoist"
cmake --build Trident/build-resnet50-neujeans -j8
OMP_NUM_THREADS=1 RESNET50_THREADS=8 RESNET50_BOOTSTRAP_THREADS=8 \
  RESNET50_BOOTSTRAP_PACK_WORKERS=8 \
  Trident/build-resnet50-neujeans/resnet50_neujeans 0 0 --fast \
  --functional-profile Trident/resnet50_868/functional_profiles/selected/profile.txt
```

使用单线程时，设置 `RESNET50_THREADS=1 RESNET50_BOOTSTRAP_THREADS=1
RESNET50_BOOTSTRAP_PACK_WORKERS=1`。纯密文推理时间取结果日志里的
`encrypted_inference_time_ms`，建钥与编码权重的准备时间单独记录。
