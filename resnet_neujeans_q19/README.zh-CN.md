# ResNet 全网 NeuJeans Q19 CPU 版

| 可执行文件 | 环维度 N | Q / P 素数个数 | QP 位数¹ | 顶层分解块数 | 自举站点 / 密文调用数 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `resnet18_neujeans_q19_n65536` | 65536 | 19 / 5 | 971 | 4 | 17 / 92 |
| `resnet18_neujeans_q19_n32768` | 32768 | 19 / 2 | 824 | 10 | 17 / 184 |
| `resnet50_neujeans_q19_n32768` | 32768 | 19 / 1 | 796 | 19（BV） | 49 / 766 |

¹ Q/P 素数位宽之和。参数和 D31 拟合文件沿用各自的 Q19 版。

- Stem、残差块和投影都走 `L3 → L2 → L1 → L0`。前两层分别沿纵轴和横轴做空间变换，第三层一次执行跨通道卷积和剩余的 S2C。Stem 加密前按行列奇偶打包 RGB，所有权重计算都在密文侧进行。
- 两段空间变换也处理步长 2 的取样和 Stem 后的 AvgPool。相同几何的主路和残差复用前两段。主路和残差在 `L0` 相加后按 pack 自举。
- 自举路径为 `L0 → L18`（mod raise）、`L18 → L16`（C2S）、`L16 → L11`（D31 carrier）、`L11 → L8`（3 次平方）、`L8 → L3`（D31 谐波）。最后的全局平均池化和分类器输出 `L1` logits。

在 Poseidon 仓库根目录运行，使用已有的 CPU 库和 Trident ImageNet 数据。下面三个命令分别运行第 0 张图片。

```bash
cmake -S Trident/resnet_neujeans_q19 -B Trident/build-resnet-neujeans-q19 -DCMAKE_BUILD_TYPE=Release
cmake --build Trident/build-resnet-neujeans-q19 -j8
ctest --test-dir Trident/build-resnet-neujeans-q19 --output-on-failure

OMP_NUM_THREADS=1 RESNET18_THREADS=8 Trident/build-resnet-neujeans-q19/resnet18_neujeans_q19_n65536 0 0
OMP_NUM_THREADS=1 RESNET18_THREADS=8 Trident/build-resnet-neujeans-q19/resnet18_neujeans_q19_n32768 0 0
OMP_NUM_THREADS=1 RESNET50_THREADS=8 Trident/build-resnet-neujeans-q19/resnet50_neujeans_q19_n32768 0 0
```

单线程使用相应的 `RESNET18_THREADS=1` 或 `RESNET50_THREADS=1`。通过 `RESNET18_RESULT_DIR` 或 `RESNET50_RESULT_DIR` 指定日志目录。`encrypted_inference_seconds` 包含单图密文算子及按需生成和编码的融合矩阵。输入打包和加密单列为 `input_encode_encrypt_seconds`。密钥生成、共用矩阵准备、读图、明文对照和最终解密单独于推理统计。
