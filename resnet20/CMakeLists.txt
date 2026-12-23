cmake_minimum_required(VERSION 3.20)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(ResNet20NeuJeans LANGUAGES C CXX)
  include(CTest)
  find_package(Threads REQUIRED)
  get_filename_component(root "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
  set(POSEIDON_SOURCE_DIR "${root}" CACHE PATH "Poseidon source")
  set(POSEIDON_BINARY_DIR "${root}/build-cpu-877-fast" CACHE PATH "Poseidon CPU build with HYBRID workers")
  find_library(POSEIDON_LIBRARY NAMES poseidon_shared PATHS "${POSEIDON_BINARY_DIR}" NO_DEFAULT_PATH REQUIRED)
  add_library(poseidon_shared SHARED IMPORTED)
  set_target_properties(poseidon_shared PROPERTIES IMPORTED_LOCATION "${POSEIDON_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${POSEIDON_SOURCE_DIR}/src;${POSEIDON_BINARY_DIR};${POSEIDON_SOURCE_DIR}/third_party/spdlog/include"
    INTERFACE_LINK_LIBRARIES "gmp;Threads::Threads")
endif()

set(neujeans "${CMAKE_CURRENT_SOURCE_DIR}/../resnet_neujeans")
add_library(resnet20_compact_engine STATIC "${neujeans}/engine.cpp" "${neujeans}/parallel_dft.cpp"
    "${neujeans}/frozen_relu.cpp" "${neujeans}/infer_runtime.cpp"
    functional_bootstrap.cpp sparse_encapsulation.cpp)
target_compile_features(resnet20_compact_engine PUBLIC cxx_std_20)
target_compile_definitions(resnet20_compact_engine PUBLIC RESNET20_PARALLEL_HYBRID=1)
target_include_directories(resnet20_compact_engine PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}" "${neujeans}")
target_link_libraries(resnet20_compact_engine PUBLIC poseidon_shared)
add_executable(resnet20 fused_s2c.cpp infer_config.cpp bootstrap.cpp parameter_loader.cpp plain_cnn.cpp)
set_target_properties(resnet20 PROPERTIES OUTPUT_NAME resnet20_fused_s2c_36bit)
target_link_libraries(resnet20 PRIVATE resnet20_compact_engine)

if(BUILD_TESTING)
  add_executable(resnet20_test_fused_s2c test_fused_s2c.cpp)
  target_link_libraries(resnet20_test_fused_s2c PRIVATE resnet20_compact_engine)
  add_test(NAME compact_fused_s2c COMMAND resnet20_test_fused_s2c)
  set_tests_properties(compact_fused_s2c PROPERTIES ENVIRONMENT "OMP_NUM_THREADS=1")
endif()
