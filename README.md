See [Poseidon Trident Benchmark Doc](https://poseidon-hpu.readthedocs.io/en/latest/) for details.

## ResNet CPU 密文推理

| 网络 | N | 程序 | Q / P | 顶层 dnum | 单图自举次数 |
| --- | ---: | --- | --- | ---: | ---: |
| [ResNet20](resnet20/README.md) | 32768 | `resnet20_fused_s2c_36bit` | 20 / 5 | 4 | 19 |
| [ResNet18](resnet18/README.md) | 32768 | `resnet18_neujeans_q20_n32768` | 20 / 2 | 10 | 184 |
| ResNet18 | 65536 | `resnet18_neujeans_q20_n65536` | 20 / 5 | 4 | 92 |
| [ResNet50](resnet50/README.md) | 32768 | `resnet50_neujeans_q20_n32768` | 20 / 2 | 10 | 766 |
| ResNet50 | 65536 | `resnet50_neujeans_q20_n65536` | 20 / 5 | 4 | 383 |

在 Poseidon 根目录运行以下命令。五个程序共用带有 CPU HYBRID 并行接口的 Poseidon 库。
已有其他匹配的构建时，将 `core` 改成该目录。

```bash
core="$PWD/build-cpu-877-fast"
b="$PWD/Trident/build-resnet"
cmake -S Trident -B "$b" -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DPOSEIDON_BINARY_DIR="$core" -DBuild_GoogleTest=OFF -DPIR=OFF -DAPSI=OFF \
  -DLR_TRAIN=OFF -DHEARTSTUDY=OFF -DKNN=OFF -DMNIST=OFF -DQWEN=OFF
cmake --build "$b" -j8
ctest --test-dir "$b" --output-on-failure

export OMP_NUM_THREADS=1 RESNET20_THREADS=8 RESNET18_THREADS=8 RESNET50_THREADS=8
"$b/resnet20/resnet20_fused_s2c_36bit" 0 0
for model in 18 50; do
  for n in 32768 65536; do
    "$b/resnet_neujeans/resnet${model}_neujeans_q20_n${n}" 0 0
  done
done
```

两个位置参数是首尾图片编号，均包含在内。可通过 `RESNET18`、`RESNET20` 和 `RESNET50` 三个 CMake 开关分别选择网络。

## 源码目录

- [resnet18](resnet18/README.md) 和 [resnet50](resnet50/README.md) 各自包含模型配置、运行环境、权重、测试图片、D31 系数和明文对照。两个环维度共用同一份模型代码。
- [resnet20](resnet20/README.md) 包含 CIFAR-10 单密文推理、参数配置、权重和测试图片。
- [resnet_neujeans](resnet_neujeans/README.zh-CN.md) 提供三个模型共用的频域卷积、并行 DFT、建钥工具和载波系数，以及 ResNet18 和 ResNet50 共用的 ImageNet 前向流程。
