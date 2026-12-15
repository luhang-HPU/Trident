# ResNet 全网 NeuJeans CPU 版

| 可执行文件 | 环维度 N | Q / P 素数个数 | QP 位数¹ | 顶层分解块数 | 自举站点 / 密文调用数 |
| --- | ---: | ---: | ---: | ---: | ---: |
| `resnet18_neujeans_q20_n65536` | 65536 | 20 / 5 | 1015 | 4 | 17 / 92 |
| `resnet18_neujeans_q20_n32768` | 32768 | 20 / 2 | 868 | 10 | 17 / 184 |
| `resnet18_neujeans_q19_n65536` | 65536 | 19 / 5 | 971 | 4 | 17 / 92 |
| `resnet18_neujeans_q19_n32768` | 32768 | 19 / 2 | 824 | 10 | 17 / 184 |
| `resnet50_neujeans_q20_n32768` | 32768 | 20 / 2 | 881 | 10（HYBRID） | 49 / 766 |
| `resnet50_neujeans_q20_n65536` | 65536 | 20 / 5 | 1044 | 4（HYBRID） | 49 / 383 |
| `resnet50_neujeans_q19_n32768` | 32768 | 19 / 1 | 796 | 19（BV） | 49 / 766 |

¹ Q/P 素数位宽之和。两种网络的 Q20 都在各自 Q19 链顶增加一个 44-bit 素数，并沿用原有 D31 拟合。ResNet50 Q20 使用 43 + 3×34 + 15×40 + 44 的 Q 链，共 789 位。N = 32768 时 P 为两个 46 位素数，合计 881 位，保留项目的 tc128 检查。ResNet18 Q20 同环维度的 P 为两个 49 位素数。ResNet50 Q20 的 N = 65536 仍用 5×51 位，Q19 的 N = 32768 仍用 1×51 位。

- Stem、残差块和投影都走 `L3 → L2 → L1 → L0`。前两层分别沿纵轴和横轴做空间变换，第三层一次执行跨通道卷积和剩余的 S2C。Stem 加密前按行列奇偶打包 RGB，所有权重计算都在密文侧进行。
- 两段空间变换也处理步长 2 的取样和 Stem 后的 AvgPool。相同几何的主路和残差复用前两段。主路和残差在 `L0` 相加后按 pack 自举。
- Q19 自举先升模至 L18，再用两层 C2S 到 L16。Q20 先升模至 L19，再用三层 C2S 到 L16。之后共同执行 `L16 → L11`（D31 carrier）、`L11 → L8`（3 次平方）、`L8 → L3`（D31 谐波）。最后的全局平均池化和分类器输出 `L1` logits。

在 Poseidon 仓库根目录运行，使用已有的 CPU 库和 Trident ImageNet 数据。各条推理命令均运行第 0 张图片。

```bash
cmake -S Trident/resnet_neujeans_q19 -B Trident/build-resnet-neujeans-q19 -DCMAKE_BUILD_TYPE=Release
cmake --build Trident/build-resnet-neujeans-q19 -j8
ctest --test-dir Trident/build-resnet-neujeans-q19 --output-on-failure

OMP_NUM_THREADS=1 RESNET18_THREADS=8 Trident/build-resnet-neujeans-q19/resnet18_neujeans_q20_n32768 0 0
OMP_NUM_THREADS=1 RESNET18_THREADS=8 Trident/build-resnet-neujeans-q19/resnet18_neujeans_q20_n65536 0 0
OMP_NUM_THREADS=1 RESNET18_THREADS=8 Trident/build-resnet-neujeans-q19/resnet18_neujeans_q19_n65536 0 0
OMP_NUM_THREADS=1 RESNET18_THREADS=8 Trident/build-resnet-neujeans-q19/resnet18_neujeans_q19_n32768 0 0
OMP_NUM_THREADS=1 RESNET50_THREADS=8 Trident/build-resnet-neujeans-q19/resnet50_neujeans_q19_n32768 0 0
OMP_NUM_THREADS=1 RESNET50_THREADS=8 Trident/build-resnet-neujeans-q19/resnet50_neujeans_q20_n32768 0 0
OMP_NUM_THREADS=1 RESNET50_THREADS=8 Trident/build-resnet-neujeans-q19/resnet50_neujeans_q20_n65536 0 0
```

单线程使用相应的 `RESNET18_THREADS=1` 或 `RESNET50_THREADS=1`。通过 `RESNET18_RESULT_DIR` 或 `RESNET50_RESULT_DIR` 指定日志目录。`encrypted_inference_seconds` 包含单图密文算子及按需生成和编码的融合矩阵。输入打包和加密单列为 `input_encode_encrypt_seconds`。密钥生成、共用矩阵准备、读图、明文对照和最终解密单独于推理统计。
