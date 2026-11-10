# ResNet20 BV/P1 单张推理实测

N=32768；保留859-bit版本的Q链、模型、冻结D31、scale及主密钥分布。仅将P改成单个51-bit素数，切换为BV；实际dnum=20，总预算720 bit。原dnum=4版本保持不变。

| 配置 | Q | P | QP预算 | 图片0纯推理/秒 | 最大logits误差 |
|---|---|---|---:|---:|---:|
| 原dnum=4，历史记录 | 669 bit | 5×38 bit | 859 bit | 199.454 | 0.051751098 |
| BV/P1，实际dnum=20 | 669 bit | 1×51 bit | 720 bit | 177.857 | 0.055064567 |

密文预测：3；独立FP64明文D31预测：3；预测一致。

与历史同图相比耗时减少10.83%，速度比1.121×。仅一次正式计时，基线来自之前运行，不能当作多图平均或严格配对结论。

计时从输入加密与层级对齐之后开始，到FC密文完成为止；排除密钥准备、矩阵准备、数据读取、输入加密、一次完整预热、明文参考及最终解密。包含前向调度、内存及轻量日志开销。

应用scale=2^31，自举scale=2^34；Q=33+4×29+13×34+2×39。主密钥均匀三元，StC之后仅在q0切到H32临时密钥，ModRaise后切回主密钥。

OMP_NUM_THREADS=1，卷积线程8，自举线程16，CtS BSGS log ratio=2。19次融合均L2→L4。共享DFT分解、多项式幂次并行和常量缓存保持启用；不复用跨图片密文结果。

旧的整网logits误差门槛0.01：未通过。总位数满足预算不等于完整安全认证，完整方案安全仍为unassessed。

通过串行/并行两次融合及线性算子CTest，以及实际N=32768的两次融合检查。模型/数据、原版本源码与二进制、核心库哈希核对未变。详见manifest.json、ctest.log、component-N15.log、image0.txt、console.log、resources.txt。

运行命令（Poseidon根目录）：

```bash
OMP_NUM_THREADS=1 RESNET20_THREADS=8 RESNET20_BOOTSTRAP_THREADS=16 \
  RESNET20_CTS_BSGS_LOG_RATIO=2 RESNET20_PLAINTEXT_CACHE_MB=8192 \
  Trident/build-resnet20-p1/resnet20 0 0 --fast --inference-only --warmup 1
```

本次进程峰值RSS约56.68 GiB（包含准备和预热阶段）；原dnum=4版约23.96 GiB。P1减少本次单图耗时，但增加了评估密钥等内存占用。
