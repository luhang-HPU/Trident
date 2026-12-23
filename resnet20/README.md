# ResNet20 单密文频域融合

CIFAR-10 推理使用 N = 32768、16384 个槽、Q20 和自适应 HYBRID。Q 从低到高的位宽为
`[36, 25, 25, 25] + [36] × 16`，P 为 `[38] × 5`。标称 QP 共 877 位，scale 为 2³⁶，顶层 dnum 为 4。

`fused_s2c.cpp` 默认启用频域卷积和分层建钥。卷积与 S2C 共用三层，从 L3 到 L0。
每张图经过 19 次自举，升模到 L19，三层 C2S 到 L16，再经 C23、三次平方和 D31 回到 L3。
每个激活位置输出一条密文。程序比较同一逻辑下的明文和解密 Top-1，同时报告最大分数误差。

卷积和 DFT 算子、并行建钥工具及载波系数位于 [resnet_neujeans](../resnet_neujeans/)。

## 单独构建

在 Poseidon 根目录执行。已构建支持 `cpu_hybrid_workers.h` 的 CPU 库时可跳过前两条 CMake 命令。

```bash
core="$PWD/build-cpu-877-fast"
cmake -S . -B "$core" -DCMAKE_BUILD_TYPE=Release -DPOSEIDON_BUILD_GPU=OFF \
  -DPOSEIDON_BUILD_EXAMPLES=OFF -DPOSEIDON_USE_OPENMP=OFF -DPOSEIDON_BUILD_TRIDENT_RESNET20=OFF \
  -DPOSEIDON_USE_ZLIB=OFF -DPOSEIDON_USE_ZSTD=OFF -DPOSEIDON_USE_MSGSL=OFF \
  -DFETCHCONTENT_SOURCE_DIR_SPDLOG="$PWD/third_party/spdlog"
cmake --build "$core" -j8 --target poseidon_shared
b=Trident/build-resnet20
cmake -S Trident/resnet20 -B "$b" -DCMAKE_BUILD_TYPE=Release -DPOSEIDON_BINARY_DIR="$core"
cmake --build "$b" -j8
ctest --test-dir "$b" --output-on-failure
OMP_NUM_THREADS=1 RESNET20_THREADS=8 "$b/resnet20_fused_s2c_36bit" 0 0
```

`RESNET20_BOOTSTRAP_THREADS` 和 `RESNET20_KEYGEN_THREADS` 默认跟随 `RESNET20_THREADS`。
`--spectral` 仍可用于旧启动命令。`--diagnostics` 输出分阶段诊断。
`--compare-hybrid` 复用输入密文和密钥比较串并行内核，会执行两次前向。
单图密文前向用时为 `linear_s + refresh_s`，不含准备、建钥和最后解密。
