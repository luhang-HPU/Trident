# ImageNet ResNet18 和 ResNet50 NeuJeans Q20

三个模型共用 `engine.cpp`、`parallel_dft.cpp`、并行建钥工具和 `functional_params/carrier_k12_d31.txt`。
`network.cpp` 和 `functional_tail.cpp` 负责 ImageNet 前向及函数自举。
CMake 为每个目标选择 [ResNet18](../resnet18/model_config.h) 或 [ResNet50](../resnet50/model_config.h) 的配置。
两个模型均使用三层 C2S、三层融合卷积与 S2C、HYBRID 密钥切换。

| 程序 | Q 位宽之和 | P 位宽 | QP 位宽之和 | 顶层 dnum | 自举位置 / 密文调用 |
| --- | ---: | --- | ---: | ---: | ---: |
| `resnet18_neujeans_q20_n32768` | 770 | 2 × 49 | 868 | 10 | 17 / 184 |
| `resnet18_neujeans_q20_n65536` | 770 | 5 × 49 | 1015 | 4 | 17 / 92 |
| `resnet50_neujeans_q20_n32768` | 789 | 2 × 46 | 881 | 10 | 49 / 766 |
| `resnet50_neujeans_q20_n65536` | 789 | 5 × 51 | 1044 | 4 | 49 / 383 |

ResNet18 的 Q 为 `[39, 35, 35, 35] + [38] × 13 + [44] × 3`。
ResNet50 的 Q 为 `[43, 34, 34, 34] + [40] × 15 + [44]`。
卷积、投影和残差使用 L3 到 L0，随后按密文自举。升模到 L19 后，三层 C2S 回到 L16，
再经 D31 载波、三次平方和 D31 谐波回到 L3。全局平均池化和分类头输出 L1。

## 单独构建

在 Poseidon 根目录执行。若要同时构建 ResNet20，使用[顶层构建命令](../README.md)。

```bash
b=Trident/build-imagenet
cmake -S Trident/resnet_neujeans -B "$b" -DCMAKE_BUILD_TYPE=Release \
  -DPOSEIDON_BINARY_DIR="$PWD/build-cpu-877-fast" -DBUILD_TESTING=ON
cmake --build "$b" -j8
ctest --test-dir "$b" --output-on-failure
export OMP_NUM_THREADS=1 RESNET18_THREADS=8 RESNET50_THREADS=8
"$b/resnet18_neujeans_q20_n32768" 0 0
"$b/resnet18_neujeans_q20_n65536" 0 0
"$b/resnet50_neujeans_q20_n32768" 0 0
"$b/resnet50_neujeans_q20_n65536" 0 0
```

`RESNET18_RESULT_DIR` 和 `RESNET50_RESULT_DIR` 指定日志目录。单图 `encrypted_inference_seconds` 包含按需生成、编码融合矩阵的时间。
输入编码加密、建钥、公共矩阵准备、读图、明文对照和解密单列。
参数测试使用实际 N。流水线测试使用小环验证融合、残差、自举和分类头，数据测试加载实际权重、系数和第 0 张图。
