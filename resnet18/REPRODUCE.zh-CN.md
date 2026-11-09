# 新版 ResNet18 运行说明

当前版本：**AvgPool + ReLU 融合自举，N=65536，Q22**。以下命令适用于 Linux，需要 GCC 11+、CMake 3.20+ 和 GMP。

## 1. 拉取仓库

- Poseidon：`gs/feat-hoist` 分支。
- Trident：`gs/feat-qwen` 分支。

```bash
mkdir resnet18-demo
cd resnet18-demo

git clone -b gs/feat-hoist --single-branch https://github.com/mingerfan/poseidon.git poseidon
git clone -b gs/feat-qwen --single-branch https://github.com/luhang-HPU/Trident.git Trident

# 固定到已验证版本
git -C poseidon checkout --detach f3fc01d1acc274e36c475956cd0507a39709e81a
git -C Trident checkout --detach aced08286d281218c8d74d49a1eea2f951cb84b7
```

## 2. 编译

以下命令继续在 `resnet18-demo/` 目录执行。权重和测试数据已包含在 Trident 中。

```bash
# Ubuntu/Debian 安装依赖
sudo apt-get install -y build-essential cmake git libgmp-dev

# 创建独立构建入口，无须修改两个仓库的 CMake
mkdir build-driver
cat > build-driver/CMakeLists.txt <<'CMAKE'
cmake_minimum_required(VERSION 3.20)
project(ResNet18Reproduce LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
include(CTest)
find_package(Threads REQUIRED)
add_subdirectory("${CMAKE_CURRENT_LIST_DIR}/../poseidon" "${CMAKE_BINARY_DIR}/poseidon")
target_include_directories(poseidon_shared PUBLIC "${CMAKE_BINARY_DIR}/poseidon")
target_link_libraries(poseidon_shared PUBLIC Threads::Threads)
add_subdirectory("${CMAKE_CURRENT_LIST_DIR}/../Trident/resnet18" "${CMAKE_BINARY_DIR}/resnet18")
CMAKE

cmake -S build-driver -B build \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DPOSEIDON_BUILD_DEPS=ON -DPOSEIDON_USE_SPDLOG=ON \
  -DFETCHCONTENT_SOURCE_DIR_SPDLOG="$PWD/poseidon/third_party/spdlog" \
  -DPOSEIDON_USE_MSGSL=OFF -DPOSEIDON_USE_ZLIB=OFF -DPOSEIDON_USE_ZSTD=OFF \
  -DPOSEIDON_USE_INTEL_HEXL=OFF -DPOSEIDON_USE_OPENMP=OFF \
  -DPOSEIDON_USE_HARDWARE=OFF -DPOSEIDON_BUILD_GPU=OFF \
  -DPOSEIDON_BUILD_EXAMPLES=OFF -DPOSEIDON_BUILD_BENCH=OFF \
  -DPOSEIDON_BUILD_CPU_TESTS=OFF -DPOSEIDON_BUILD_TRIDENT_RESNET20=OFF \
  -DPOSEIDON_BUILD_CKKS_RUNTIME_API=OFF -DPOSEIDON_BUILD_RESNET20_S2C_FIRST=OFF

cmake --build build --target resnet18 resnet18_plain -j4
```

## 3. 运行

仍在 `resnet18-demo/` 目录执行：

```bash
# 先运行明文参考，图片0的预期预测标签为65
build/resnet18/resnet18_plain 0 0 avgpool --functional-relu

# 运行真实密文推理
unset RESNET18_MOCK_RELU RESNET18_MOCK_BOOTSTRAP
RESNET18_THREADS=8 RESNET18_PREP_THREADS=8 OMP_NUM_THREADS=1 \
build/resnet18/resnet18 0 0 4 --functional-relu > resnet18.log 2>&1
```

`0 0` 表示只运行图片0；改为 `11 11` 则运行图片11。`4` 是 dnum 参数，`--functional-relu` 用于启用新版融合模式。

控制台日志保存到 `resnet18.log`，逐层结果保存在 `Trident/resnet18/result/`。可在另一个终端执行 `tail -f resnet18.log` 查看进度。

此前8线程单图完整密文验证耗时约56分钟、峰值内存约144 GiB，建议使用有足够可用内存的服务器。
