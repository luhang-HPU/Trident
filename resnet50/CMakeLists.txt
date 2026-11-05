cmake_minimum_required(VERSION 3.12)

if(NOT TARGET trident_functional_bootstrap)
  add_library(trident_functional_bootstrap STATIC ../resnet20/functional_bootstrap.cpp)
  target_link_libraries(trident_functional_bootstrap PUBLIC poseidon_shared)
  target_include_directories(trident_functional_bootstrap PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/../resnet20)
endif()
add_library(resnet50_functional_workers STATIC ../resnet18/functional_relu.cpp)
target_link_libraries(resnet50_functional_workers PUBLIC trident_functional_bootstrap)

add_library(
  resnet50_inference STATIC
  infer_config.cpp
  infer_runtime.cpp
  parameter_loader.cpp
  progress_log.cpp
  infer.cpp
  multiplexed_ops.cpp
  tensor_cipher.cpp
  encrypted_group_ops.cpp
  relu_approx.cpp
  encrypted_ops.cpp
  plain_cnn.cpp
)

target_include_directories(
  resnet50_inference
  PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR})

target_link_libraries(resnet50_inference PUBLIC poseidon_shared resnet50_functional_workers)
add_executable(resnet50 resnet50.cpp)
target_link_libraries(resnet50 PRIVATE resnet50_inference)

add_executable(
  resnet50_plain
  resnet50_plain.cpp
  infer_config.cpp
  parameter_loader.cpp
  plain_cnn.cpp
  relu_approx.cpp
)

target_include_directories(
  resnet50_plain
  PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR})

target_link_libraries(resnet50_plain poseidon_shared trident_functional_bootstrap)

if(BUILD_TESTING)
  add_executable(resnet50_test_functional test_functional_relu.cpp)
  target_link_libraries(resnet50_test_functional PRIVATE resnet50_inference)
  add_test(NAME resnet50_functional_d15 COMMAND resnet50_test_functional 10 15 4)
  add_test(NAME resnet50_functional_d31 COMMAND resnet50_test_functional 10 31 4)
  add_test(NAME resnet50_functional_d31_dnum3 COMMAND resnet50_test_functional 10 31 3)
  add_test(NAME resnet50_functional_d31_threads8 COMMAND resnet50_test_functional 10 31 4)
  set_tests_properties(resnet50_functional_d15 resnet50_functional_d31 resnet50_functional_d31_dnum3
    PROPERTIES ENVIRONMENT "RESNET50_THREADS=2;OMP_NUM_THREADS=1")
  set_tests_properties(resnet50_functional_d31_threads8
    PROPERTIES ENVIRONMENT "RESNET50_THREADS=8;OMP_NUM_THREADS=1")
endif()
