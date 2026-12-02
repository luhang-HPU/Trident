cmake_minimum_required(VERSION 3.20)
project(ResNet50L3 LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

get_filename_component(ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(POSEIDON_SOURCE_DIR "${ROOT}" CACHE PATH "Matching Poseidon headers")
set(POSEIDON_BINARY_DIR "${ROOT}/build-cpu-hoist" CACHE PATH "Matching Poseidon CPU build")
find_package(Threads REQUIRED)
find_library(POSEIDON_LIBRARY NAMES poseidon_shared PATHS "${POSEIDON_BINARY_DIR}"
    NO_DEFAULT_PATH REQUIRED)
add_library(poseidon_shared SHARED IMPORTED)
set_target_properties(poseidon_shared PROPERTIES IMPORTED_LOCATION "${POSEIDON_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${POSEIDON_SOURCE_DIR}/src;${POSEIDON_BINARY_DIR};${POSEIDON_SOURCE_DIR}/third_party/spdlog/include"
    INTERFACE_LINK_LIBRARIES "gmp;Threads::Threads")

set(BASE "${CMAKE_CURRENT_SOURCE_DIR}/../resnet50_868")
set(R20 "${CMAKE_CURRENT_SOURCE_DIR}/../resnet20")
set(SUPPORT infer_config.cpp infer_runtime.cpp parameter_loader.cpp progress_log.cpp
    plain_cnn.cpp relu_approx.cpp sparse_encapsulation.cpp fast_ops.cpp multiplexed_ops.cpp
    tensor_cipher.cpp encrypted_group_ops.cpp encrypted_ops.cpp functional_relu.cpp
    functional_bootstrap.cpp)
list(TRANSFORM SUPPORT PREPEND "${BASE}/")
add_library(resnet50_l3_ops STATIC bootstrap.cpp linear.cpp ${SUPPORT} "${R20}/parallel_dft.cpp")
target_link_libraries(resnet50_l3_ops PUBLIC poseidon_shared)
target_include_directories(resnet50_l3_ops PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}" "${BASE}" "${R20}")
add_executable(resnet50_l3 network.cpp)
target_link_libraries(resnet50_l3 PRIVATE resnet50_l3_ops)

include(CTest)
if(BUILD_TESTING)
    add_executable(resnet50_l3_test test_pipeline.cpp)
    target_link_libraries(resnet50_l3_test PRIVATE resnet50_l3_ops)
    add_test(NAME resnet50_l3_pipeline COMMAND resnet50_l3_test)
    set_tests_properties(resnet50_l3_pipeline PROPERTIES
        ENVIRONMENT "OMP_NUM_THREADS=1;RESNET50_THREADS=2")
endif()
