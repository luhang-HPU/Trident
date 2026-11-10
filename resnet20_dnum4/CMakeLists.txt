cmake_minimum_required(VERSION 3.20)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(ResNet20Fast LANGUAGES C CXX)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  include(CTest)
  find_package(Threads REQUIRED)
  get_filename_component(POSEIDON_DEFAULT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
  set(POSEIDON_SOURCE_DIR "${POSEIDON_DEFAULT}" CACHE PATH "Poseidon source")
  set(POSEIDON_BINARY_DIR "${POSEIDON_SOURCE_DIR}/build-resnet20-v2-core" CACHE PATH "Poseidon core build")
  find_library(POSEIDON_LIBRARY NAMES poseidon_shared PATHS "${POSEIDON_BINARY_DIR}" NO_DEFAULT_PATH REQUIRED)
  add_library(poseidon_shared SHARED IMPORTED GLOBAL)
  set_target_properties(poseidon_shared PROPERTIES IMPORTED_LOCATION "${POSEIDON_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${POSEIDON_SOURCE_DIR}/src;${POSEIDON_BINARY_DIR};${POSEIDON_SOURCE_DIR}/third_party/spdlog/include"
    INTERFACE_LINK_LIBRARIES "gmp;Threads::Threads")
endif()

add_executable(
  resnet20
  resnet20.cpp
  infer_config.cpp
  infer_runtime.cpp
  parameter_loader.cpp
  infer.cpp
  tensor_cipher.cpp
  relu_approx.cpp
  encrypted_ops.cpp
  encrypted_ops_trace.cpp
  execution_mode.h
  plain_cnn.cpp
)
add_executable(
  resnet20_test_bootstrap
  tensor_cipher.cpp
  relu_approx.cpp
  encrypted_ops.cpp
  encrypted_ops_trace.cpp
  test_bootstrap_levels.cpp
)
add_executable(
  resnet20_test_relu
  tensor_cipher.cpp
  relu_approx.cpp
  encrypted_ops.cpp
  encrypted_ops_trace.cpp
  test_relu_levels.cpp
)
foreach(target_name resnet20 resnet20_test_bootstrap resnet20_test_relu)
  target_include_directories(
    ${target_name}
    PRIVATE
      ${CMAKE_CURRENT_SOURCE_DIR})
endforeach()

target_link_libraries(resnet20 poseidon_shared)
target_link_libraries(resnet20_test_bootstrap poseidon_shared)
target_link_libraries(resnet20_test_relu poseidon_shared)

add_library(trident_functional_bootstrap STATIC functional_bootstrap.cpp parallel_dft.cpp sparse_encapsulation.cpp)
target_link_libraries(trident_functional_bootstrap PUBLIC poseidon_shared)
target_include_directories(trident_functional_bootstrap PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
add_executable(resnet20_test_functional test_functional_bootstrap.cpp tensor_cipher.cpp)
target_link_libraries(resnet20_test_functional PRIVATE trident_functional_bootstrap)
target_link_libraries(resnet20 trident_functional_bootstrap)

add_executable(resnet20_test_fast_ops test_fast_ops.cpp encrypted_ops.cpp relu_approx.cpp tensor_cipher.cpp plain_cnn.cpp)
target_include_directories(resnet20_test_fast_ops PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(resnet20_test_fast_ops PRIVATE trident_functional_bootstrap)

add_test(NAME dnum4_functional_serial COMMAND resnet20_test_functional 10 31 2 2 1)
add_test(NAME dnum4_functional_parallel COMMAND resnet20_test_functional 10 31 2 2 1 4)
add_test(NAME dnum4_linear_ops COMMAND resnet20_test_fast_ops 12)
