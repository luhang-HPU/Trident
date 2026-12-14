cmake_minimum_required(VERSION 3.20)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(ResNet20Dnum4Precision LANGUAGES C CXX)
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_STANDARD_REQUIRED ON)
  include(CTest)
  find_package(Threads REQUIRED)
  get_filename_component(POSEIDON_DEFAULT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
  set(POSEIDON_SOURCE_DIR "${POSEIDON_DEFAULT}" CACHE PATH "Poseidon source")
  set(POSEIDON_BINARY_DIR "${POSEIDON_SOURCE_DIR}/build-cpu-hoist" CACHE PATH "Poseidon core build")
  find_library(POSEIDON_LIBRARY NAMES poseidon_shared PATHS "${POSEIDON_BINARY_DIR}" NO_DEFAULT_PATH REQUIRED)
  add_library(poseidon_shared SHARED IMPORTED GLOBAL)
  set_target_properties(poseidon_shared PROPERTIES IMPORTED_LOCATION "${POSEIDON_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${POSEIDON_SOURCE_DIR}/src;${POSEIDON_BINARY_DIR};${POSEIDON_SOURCE_DIR}/third_party/spdlog/include"
    INTERFACE_LINK_LIBRARIES "gmp;Threads::Threads")
endif()

option(RESNET20_Q20_32BIT "Use 32-bit q0, 16 bootstrap primes and three CtS levels" OFF)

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
target_include_directories(resnet20 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(resnet20 PRIVATE poseidon_shared)

add_library(trident_resnet20_precision STATIC functional_bootstrap.cpp parallel_dft.cpp sparse_encapsulation.cpp)
target_link_libraries(trident_resnet20_precision PUBLIC poseidon_shared)
if(RESNET20_Q20_32BIT)
  target_compile_definitions(trident_resnet20_precision PUBLIC RESNET20_Q20_32BIT=1)
  set_target_properties(resnet20 PROPERTIES OUTPUT_NAME resnet20_q20_32bit)
endif()
target_include_directories(trident_resnet20_precision PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
add_executable(resnet20_test_functional test_functional_bootstrap.cpp tensor_cipher.cpp)
target_link_libraries(resnet20_test_functional PRIVATE trident_resnet20_precision)
target_link_libraries(resnet20 PRIVATE trident_resnet20_precision)

add_executable(resnet20_test_fast_ops test_fast_ops.cpp encrypted_ops.cpp relu_approx.cpp tensor_cipher.cpp plain_cnn.cpp)
target_include_directories(resnet20_test_fast_ops PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(resnet20_test_fast_ops PRIVATE trident_resnet20_precision)

add_test(NAME dnum4_functional_serial COMMAND resnet20_test_functional 10 31 2 2 1)
add_test(NAME dnum4_functional_parallel COMMAND resnet20_test_functional 10 31 2 2 1 4)
add_test(NAME dnum4_linear_ops COMMAND resnet20_test_fast_ops 12)

add_test(NAME dnum4_legacy_carrier31 COMMAND resnet20_test_functional 10 31 2 2 1 4 31)

add_test(NAME dnum4_fixed_p_compatibility COMMAND resnet20_test_functional 10 31 2 2 1)
set_tests_properties(dnum4_fixed_p_compatibility PROPERTIES ENVIRONMENT "RESNET20_FIXED_DNUM=0")
add_test(NAME dnum4_fixed_dnum_compatibility COMMAND resnet20_test_functional 10 31 2 2 1)
set_tests_properties(dnum4_fixed_dnum_compatibility PROPERTIES ENVIRONMENT "RESNET20_FIXED_DNUM=4")

if(BUILD_TESTING)
  find_package(Python3 QUIET COMPONENTS Interpreter)
  if(Python3_Interpreter_FOUND)
    add_test(NAME dnum4_keyswitch_contract COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/test_keyswitch_contract.py)
  endif()
endif()

if(RESNET20_Q20_32BIT)
  add_library(resnet20_compact_engine STATIC ../resnet_neujeans_q19/engine.cpp)
  target_link_libraries(resnet20_compact_engine PUBLIC trident_resnet20_precision)
  add_executable(resnet20_fused_s2c_32bit
    fused_s2c.cpp
    infer_config.cpp infer_runtime.cpp parameter_loader.cpp plain_cnn.cpp relu_approx.cpp)
  target_link_libraries(resnet20_fused_s2c_32bit PRIVATE resnet20_compact_engine)
  if(BUILD_TESTING)
    add_executable(resnet20_test_fused_s2c test_fused_s2c.cpp)
    target_link_libraries(resnet20_test_fused_s2c PRIVATE resnet20_compact_engine)
    add_test(NAME compact_fused_s2c COMMAND resnet20_test_fused_s2c)
    set_tests_properties(compact_fused_s2c PROPERTIES ENVIRONMENT "OMP_NUM_THREADS=1")
  endif()
endif()
