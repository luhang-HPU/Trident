# ResNet20：卷积＋S2C两层独立实验

本目录和 `build-resnet20-neujeans-l2/` 是新实验，不替换当前
`resnet20_neujeans_opt/` 三层版，也不修改Poseidon核心库。

整网19个卷积/激活区间均从L2开始，两次rescale到L0，再进行融合自举回到L2。
没有先从L3丢掉一层来充当“两层版”；初始输入也直接加密到L2。
权重、归一化、C23 carrier、三次平方、D31系数保持不变，没有重新训练。

## 构建与运行

在Poseidon根目录执行。本工作区使用与原核心库匹配的已有头文件快照，
避开其他实验尚未合入的公共头文件ABI改动。

```bash
cmake -S Trident/resnet20_neujeans_l2 -B Trident/build-resnet20-neujeans-l2 \
  -DCMAKE_BUILD_TYPE=Release \
  -DPOSEIDON_SOURCE_DIR="$PWD/test-results/resnet18-65536-compact-20261118/poseidon-headers" \
  -DPOSEIDON_BINARY_DIR="$PWD/build-resnet20-v2-core"
cmake --build Trident/build-resnet20-neujeans-l2 -j 4
ctest --test-dir Trident/build-resnet20-neujeans-l2 --output-on-failure
```

单线程运行前两张图，先预热一次，CPU8为本服务器测试所用逻辑核：

```bash
OMP_NUM_THREADS=1 OMP_THREAD_LIMIT=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1 \
RESNET20_THREADS=1 RESNET20_BOOTSTRAP_THREADS=1 \
RESNET20_PLAINTEXT_CACHE_MB=16384 \
taskset -c 8 Trident/build-resnet20-neujeans-l2/resnet20_neujeans_l2 0 1 --warmup 1
```

`--diagnostics` 会解密检查每处激活，诊断模式的时间不能用作纯推理结果。
正常模式仅在计时区间外加密输入、计算明文参考和解密最终结果。

完整自动对照，使用新的输出目录：

```bash
python3 Trident/resnet20_neujeans_l2/benchmark.py \
  --output test-results/resnet20-neujeans-l2-comparison --cpu 8 --images 2
```

依次运行两层实验版和保留的当前三层版；两版各预热一次，正式测前两张图。
脚本只读取当前版本的核验辅助函数，且关闭导入时的字节码写入；
当前版本只产生新的 `result/` 原始结果文件，不更新其代码、配置或报告。

## 参数与模数消耗

| 参数 | 当前三层版 | 两层实验版 |
|:---|:---|:---|
| N / 槽数 | 32768 / 16384 | 相同 |
| dnum / P | 4 / 5×40 bit | 相同 |
| Q位宽，低到高 | `[38,25,24,24]+15×38` | `[38,37,36]+15×38` |
| Q素数个数 / 最高level | 19 / L18 | 18 / L17 |
| Q / P / QP名义位数 | 681 / 200 / 881 | 相同 |
| 计算区间 | L3→L0，3次rescale | L2→L0，2次rescale |
| 自举尾部 | L18→L3，15层 | L17→L2，15层 |
| 分类头 | L3→L2，1层 | L2→L1，1层 |
| 应用 / 自举scale | 2^38 / 2^38 | 相同 |

去掉原计算区间的一枚24-bit素数后，把这24 bit平均补给剩下两枚：
25→37 bit，24→36 bit，以提高稠密线性变换的明文编码精度。
因此这版减少Q素数个数，但总QP位数仍为881，没有改成857-bit方案。
保持原均匀三元主密钥和q0入口的稀疏封装方式。

| 路径 | 第一层：L2→L1，消耗q2=36 bit | 第二层：L1→L0，消耗q1=37 bit |
|:---|:---|:---|
| 前13处原布局 | 卷积；BN增益折入权重 | **完整单矩阵S2C** |
| 第三阶段stride=2 | **部分DFT×奇偶提取矩阵**，合并成一个前缀 | 卷积＋S2C₂ |
| 后续5处CinS卷积 | **完整一组部分S2C₁** | 卷积＋S2C₂ |

stride=2两个临时密文各自消耗两层，在q0求和后只做一次融合自举。
新路径的残差复用L1部分DFT，再经一层S2C₂到q0，在块末与主支路相加。
原布局的恒等shortcut仍按需从L2丢到L1，下采样shortcut从L2 rescale到L1；
它们是并行支路，不增加主支路串行深度。结果JSON的 `alignment_drops=0`
表示主计算路径没有L3→L2的预丢层，不表示残差支路完全不丢模。

自举尾部：

| 运算 | level变化 | 消耗的素数 |
|:---|:---|:---|
| q0封装、ModRaise、返回主密钥 | L0→L17 | 恢复模数 |
| CtS | L17→L15 | q17、q16 |
| C23 carrier | L15→L10 | q15～q11 |
| 三次平方 | L10→L7 | q10、q9、q8 |
| D31谐波 | L7→L2 | q7～q3 |
| 实部投影 | L2→L2 | 无rescale |

全部自举用的q3～q17仍为38 bit。每图19次融合自举，无额外普通自举。

## 为什么两层不一定更快

减少rescale深度需要合并更多DFT蝶形和布局变换，矩阵会变稠密。
N=32768实际准备的完整单层S2C为16384条对角线；
stride=2的两个“提取＋部分DFT”前缀各为3830条对角线。
当前三层版通过多一级计算分解降低矩阵密度，不能仅凭level数判断耗时。

最终比较是两套完整参数方案的对照，既包含DFT分组变化，也包含Q素数个数和
两个计算模数位宽的变化；不是只改变一个变量的消融。

## 验证与结果

三项CTest覆盖：两层卷积、共享残差、旧布局到CinS的一层合并前缀、分类头、
stride=2奇偶分解与符号卷积、完整单层S2C，以及连续两次融合激活。
测试使用独立空间卷积/DFT逆变换检查线性结果，避免ReLU掩盖负值错误。

整网要求所有19处激活输出L2、分类头输出L1，密文预测等于独立FP64冻结D31参考，
全部10个logits最大误差不超过0.01。每次测量记录全部命令、线程亲和性采样和源码/
二进制/模型哈希。仅报告正式图片的纯推理时间，预热和准备单独保留。

最终结果由 [RESULTS.zh-CN.md](RESULTS.zh-CN.md) 和 `results.json` 记录；
当前版本保护清单见 `preserved-manifest.json`。
