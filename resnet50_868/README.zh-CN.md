# ResNet50：N=32768、868-bit 优化版

独立目录，保留 `../resnet50/`。沿用其权重、ImageNet 输入、B=120和AvgPool，
不训练网络、不使用MaxPool、不使用mock。最终整网结果写入本目录的
`RESULTS.zh-CN.md`；完整本机记录为 `test-results/resnet50-opt-20261111/`。

## 参数和层级

- N=32768，16384 slots；每个密文放一页空间数据，适配112×112的Stem特征图。
- Q：43 + 5×34 + 13×40 + 2×42 = 817 bit，共21个素数。
- P：单个51-bit素数；QP预算868 bit，低于881 bit。
- 后端BV/P1，**实际dnum=21**。P有一个素数不等于dnum=1。
- 应用scale和自举多项式scale均为2^40。
- 主密钥显式均匀三元采样；StC之后仅在q0切换到临时H32密钥，
  ModRaise后立即切回主密钥。完整安全与自举失败概率尚未认证，tc128仅检查预算。

```text
普通块：L4 → 卷积2层 L2 → StC2层 L0
       → q0临时密钥封装 → ModRaise L20 → 切回主密钥
       → CtS2层 L18 → carrier5层 L13 → 平方3层 L10
       → D31谐波5层 L5 → 丢到L4

Stem融合保留L5 → AvgPool1层 L4 → 首个Bottleneck卷积2层 L2
分类头：L4 → 全局池化2层 L2 → 打包FC1层 L1
```

CtS读取ModRaise的原始系数时，将q0单位改为bootstrap scale，并通过两段CtS矩阵
各自的实际乘法共同补偿该单位变化；每段仍做一次真实rescale。
这避免q0高于bootstrap scale时动态rescale跳过最后一层。

## 迁移的优化

1. 卷积空间旋转只生成一次，准备分解后只读复用；各线程使用独立encoder/evaluator。
2. 卷积核和输入pack先累加再rescale；输出选择/BN折叠项先累加再统一rescale。
3. 为卷积、放置、归约和BSGS生成直接旋转键，支持有符号NAF后备路径；并行建钥。
4. 缓存固定权重/掩码明文；默认16GiB上限，绝不缓存跨图片密文或幂次。
5. Stem AvgPool合并同源同旋转的掩码；全局池化合并空间选择和平均系数，压到2层。
6. 1000×2048 FC使用矩形对角矩阵和BSGS，只返回一个包含全部logits的密文。
7. 融合自举采用共享DFT分解、私有缓冲、并行多项式幂次/PS分块和固定系数缓存。
8. 跨pack并行和单次自举内部并行共享线程预算；按实际pack数调整内部线程数。
9. 同一context、phase、bound的StC矩阵只编码一次并共享；每个worker跨位置复用求值池。
10. Poseidon准备旋转增加有界128-bit延迟归约，保留逐digit归约的对照开关；
    测试比较两种实现的全部密文word完全一致。

## 分布拟合D31

`functional_profiles/selected/profile.txt`包含49个激活位置各自的固定bound和系数文件。
校准使用图片10–29，不使用标签、不改变权重；选定并冻结系数后检查图片0–9。
这套系数用于所有图片，不根据待推理图片更换。

独立参考读取与C++相同的十进制权重文本，避免直接读取`.pth`产生导出舍入差异。
图片0的全局D31参考交叉验证误差约6×10^-14。已冻结的分布拟合D31在0–9上与
精确ReLU的预测10/10一致；这只描述这10张预测，不保证任意输入或所有logits完全相同。
原bound=1的全局D31在图片2越界，不能作为完整10图运行配置。

## 编译

在Poseidon根目录执行；应用CMake全部位于Trident内：

```bash
cmake -S . -B build-resnet50-core -DCMAKE_BUILD_TYPE=Release \
  -DPOSEIDON_BUILD_CPU_TESTS=ON -DPOSEIDON_BUILD_DEPS=ON \
  -DFETCHCONTENT_SOURCE_DIR_SPDLOG="$PWD/third_party/spdlog" \
  -DPOSEIDON_USE_MSGSL=OFF -DPOSEIDON_USE_ZLIB=OFF -DPOSEIDON_USE_ZSTD=OFF \
  -DPOSEIDON_USE_OPENMP=OFF -DPOSEIDON_USE_HARDWARE=OFF -DPOSEIDON_USE_INTEL_HEXL=OFF \
  -DPOSEIDON_BUILD_TRIDENT_RESNET18=OFF -DPOSEIDON_BUILD_TRIDENT_RESNET20=OFF
cmake --build build-resnet50-core -j8

cmake -S Trident/resnet50_868 -B Trident/build-resnet50-868 \
  -DCMAKE_BUILD_TYPE=Release -DPOSEIDON_BINARY_DIR="$PWD/build-resnet50-core" \
  -DPOSEIDON_LIBRARY="$PWD/build-resnet50-core/libposeidon_shared.so"
cmake --build Trident/build-resnet50-868 -j8
OMP_NUM_THREADS=1 ctest --test-dir Trident/build-resnet50-868 --output-on-failure
```

## 运行

```bash
# 同配置的明文分布D31
Trident/build-resnet50-868/resnet50_plain 0 9 avgpool \
  --functional-profile Trident/resnet50_868/functional_profiles/selected/profile.txt

# 完整真实密文：先一张，再将0 0换成0 9
OMP_NUM_THREADS=1 RESNET50_THREADS=16 RESNET50_BOOTSTRAP_THREADS=32 \
  RESNET50_BOOTSTRAP_PACK_WORKERS=16 RESNET50_PLAINTEXT_CACHE_MB=16384 \
  RESNET20_CTS_BSGS_LOG_RATIO=2 POSEIDON_HOIST_LAZY_REDUCTION=1 \
  Trident/build-resnet50-868/resnet50 0 0 --fast \
  --functional-profile Trident/resnet50_868/functional_profiles/selected/profile.txt
```

`encrypted_inference_time_ms`累加不重叠的密文算子墙钟窗口，排除建钥、模型/输入读取、
输入加密、明文参考和解密，包含算子内调度、内存、日志和首次常量/矩阵编码。
每进程首张是冷缓存，没有额外整网预热。批量结果若使用多个进程，会逐行标明并发与
线程配置；单张隔离延迟使用单独运行的图片0。

开发对照`resnet50_fast`（N=65536）与`resnet50_858`（较低精度的858-bit候选）
已移出工作代码树，归档到Poseidon根目录的
`test-results/cleanup-unused-resnet-20261111/Trident/`，不参与本版构建或运行。
两者的历史参数和组件结果保存在三网汇总报告中，不能代替868-bit整网验证。
