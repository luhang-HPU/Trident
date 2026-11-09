cmake_minimum_required(VERSION 3.12)

# Reuse the frozen circuit and assets without building the ResNet20 executable.
if(NOT TARGET trident_functional_bootstrap)
  add_library(trident_functional_bootstrap STATIC ../resnet20/functional_bootstrap.cpp)
  target_link_libraries(trident_functional_bootstrap PUBLIC poseidon_shared)
  target_include_directories(trident_functional_bootstrap PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/../resnet20)
endif()

add_library(
  resnet18_inference STATIC
  infer_config.cpp
  infer_runtime.cpp
  final_logits.cpp
  parameter_loader.cpp
  progress_log.cpp
  infer.cpp
  tensor_cipher.cpp
  encrypted_group_ops.cpp
  relu_approx.cpp
  chebyshev_relu.cpp
  functional_relu.cpp
  encrypted_ops.cpp
  plain_cnn.cpp
)

target_include_directories(
  resnet18_inference
  PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR})

target_link_libraries(resnet18_inference PUBLIC poseidon_shared trident_functional_bootstrap)

add_executable(resnet18 resnet18.cpp)
target_link_libraries(resnet18 PRIVATE resnet18_inference)

add_executable(resnet18_chebyshev resnet18.cpp)
target_compile_definitions(resnet18_chebyshev PRIVATE RESNET18_DEFAULT_CHEBYSHEV=1)
target_link_libraries(resnet18_chebyshev PRIVATE resnet18_inference)

add_executable(resnet18_chebyshev_single22 resnet18.cpp)
target_compile_definitions(resnet18_chebyshev_single22 PRIVATE
  RESNET18_DEFAULT_CHEBYSHEV=1 RESNET18_DEFAULT_SINGLE22=1)
target_link_libraries(resnet18_chebyshev_single22 PRIVATE resnet18_inference)

add_executable(
  resnet18_plain
  resnet18_plain.cpp
  infer_config.cpp
  parameter_loader.cpp
  plain_cnn.cpp
  relu_approx.cpp
  chebyshev_relu.cpp
)

target_include_directories(
  resnet18_plain
  PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR})

target_link_libraries(resnet18_plain poseidon_shared trident_functional_bootstrap)

if(BUILD_TESTING)
  add_executable(resnet18_functional_profile_test test_functional_profile.cpp)
  target_link_libraries(resnet18_functional_profile_test PRIVATE resnet18_inference)
  foreach(profile bounds_only.txt distribution_d31/profile.txt mean_d31/profile.txt sensitive_d31/profile.txt)
    string(REPLACE "/" "_" profile_test_name "${profile}")
    string(REPLACE ".txt" "" profile_test_name "${profile_test_name}")
    add_test(NAME resnet18_functional_profile_${profile_test_name}
      COMMAND resnet18_functional_profile_test "${CMAKE_CURRENT_SOURCE_DIR}/functional_profiles/${profile}" 10)
  endforeach()
  add_executable(resnet18_functional_relu_test test_functional_relu.cpp)
  target_link_libraries(resnet18_functional_relu_test PRIVATE resnet18_inference)
  foreach(degree 15 31)
    add_test(NAME resnet18_functional_d${degree} COMMAND resnet18_functional_relu_test 10 ${degree})
  endforeach()
  add_test(NAME resnet18_functional_d31_dnum3 COMMAND resnet18_functional_relu_test 10 31 2 3)
  add_executable(resnet18_chebyshev_relu_test test_chebyshev_relu.cpp)
  target_include_directories(resnet18_chebyshev_relu_test PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  target_link_libraries(resnet18_chebyshev_relu_test resnet18_inference)
  add_test(NAME resnet18_chebyshev_relu COMMAND resnet18_chebyshev_relu_test)
  add_test(NAME resnet18_single22 COMMAND resnet18_chebyshev_relu_test 13 --single22)
  add_executable(resnet18_bootstrap_trim_test test_bootstrap_trim.cpp)
  target_link_libraries(resnet18_bootstrap_trim_test PRIVATE resnet18_inference)
  add_test(NAME resnet18_bootstrap_trim COMMAND resnet18_bootstrap_trim_test)
  set_tests_properties(resnet18_bootstrap_trim PROPERTIES ENVIRONMENT "RESNET18_THREADS=4")
  add_executable(resnet18_final_logits_test test_final_logits.cpp)
  target_link_libraries(resnet18_final_logits_test PRIVATE resnet18_inference)
  add_test(NAME resnet18_final_logits COMMAND resnet18_final_logits_test)
endif()
