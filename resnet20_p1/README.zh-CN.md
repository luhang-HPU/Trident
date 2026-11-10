# ResNet20 BV/P1 测速版

保留 `../resnet20_dnum4/` 的Q链、应用scale、自举scale、模型和冻结D31系数，
只把P从5个38-bit素数改为单个51-bit素数。主密钥仍显式均匀三元采样，
StC之后在q0封装到H32临时密钥，ModRaise后使用BV切回主密钥。

- N=32768，Q=33+4×29+13×34+2×39，共669 bit。
- P=1×51，共51 bit；QP预算720 bit，低于859 bit。
- 实际dnum=ceil(20/1)=20，后端BV；“一个P素数”不等于“dnum=1”。
- 应用scale=2^31，自举多项式scale=2^34；每张19次融合，L2→L4。
- 原dnum=4版本、Poseidon核心库及根CMake不修改；共享模型、数据与D31文件。
- 满足模数位数预算不等于完成安全认证，完整方案安全仍为unassessed。

在Poseidon根目录构建：

```bash
cmake -S Trident/resnet20_p1 -B Trident/build-resnet20-p1 \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DPOSEIDON_BINARY_DIR="$PWD/build-resnet20-v2-core" \
  -DPOSEIDON_LIBRARY="$PWD/build-resnet20-v2-core/libposeidon_shared.so"
cmake --build Trident/build-resnet20-p1 -j8
OMP_NUM_THREADS=1 ctest --test-dir Trident/build-resnet20-p1 --output-on-failure
```

图片0先预热一次，再正式计时一次：

```bash
OMP_NUM_THREADS=1 RESNET20_THREADS=8 RESNET20_BOOTSTRAP_THREADS=16 \
  RESNET20_CTS_BSGS_LOG_RATIO=2 RESNET20_PLAINTEXT_CACHE_MB=8192 \
  Trident/build-resnet20-p1/resnet20 0 0 --fast --inference-only --warmup 1
```

只统计正式图片记录中的 `encrypted inference time`：开始于输入加密与层级对齐之后，
结束于分类头密文计算完成，最终解密在计时结束之后。不包含密钥、矩阵、数据准备、
预热或明文对照；包含前向调度、内存操作、未缓存常量编码及轻量日志开销。

详细测量保存在 `test-results/resnet20-p1-run1-20261111/`，
完成后的结果见 [RESULTS.zh-CN.md](RESULTS.zh-CN.md)。
