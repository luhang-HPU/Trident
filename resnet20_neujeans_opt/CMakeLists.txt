cmake_minimum_required(VERSION 3.20)
project(ResNet20NeuJeans LANGUAGES C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
include(CTest)
find_package(Threads REQUIRED)
get_filename_component(POSEIDON_DEFAULT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(POSEIDON_SOURCE_DIR "${POSEIDON_DEFAULT}" CACHE PATH "Poseidon headers matching the core library")
set(POSEIDON_BINARY_DIR "${POSEIDON_DEFAULT}/build-resnet20-v2-core" CACHE PATH "Poseidon CPU build")
find_library(POSEIDON_LIBRARY NAMES poseidon_shared PATHS "${POSEIDON_BINARY_DIR}" NO_DEFAULT_PATH REQUIRED)
add_library(poseidon_shared SHARED IMPORTED)
set_target_properties(poseidon_shared PROPERTIES IMPORTED_LOCATION "${POSEIDON_LIBRARY}"
  INTERFACE_INCLUDE_DIRECTORIES "${POSEIDON_SOURCE_DIR}/src;${POSEIDON_BINARY_DIR};${POSEIDON_SOURCE_DIR}/third_party/spdlog/include"
  INTERFACE_LINK_LIBRARIES "gmp;Threads::Threads")
set(BASE "${CMAKE_CURRENT_SOURCE_DIR}/../resnet20_dnum4_precision")
add_library(resnet20_neujeans STATIC conv_s2c.cpp network_ops.cpp "${BASE}/functional_bootstrap.cpp"
  "${BASE}/parallel_dft.cpp" "${BASE}/sparse_encapsulation.cpp")
target_include_directories(resnet20_neujeans PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}" "${BASE}")
target_link_libraries(resnet20_neujeans PUBLIC poseidon_shared)
add_executable(resnet20_neujeans_probe probe.cpp "${BASE}/encrypted_ops.cpp"
  "${BASE}/tensor_cipher.cpp" "${BASE}/relu_approx.cpp" "${BASE}/plain_cnn.cpp"
  "${BASE}/parameter_loader.cpp" "${BASE}/infer_config.cpp")
target_link_libraries(resnet20_neujeans_probe PRIVATE resnet20_neujeans)
add_executable(resnet20_neujeans_network network.cpp "${BASE}/encrypted_ops.cpp"
  "${BASE}/tensor_cipher.cpp" "${BASE}/relu_approx.cpp" "${BASE}/plain_cnn.cpp"
  "${BASE}/parameter_loader.cpp" "${BASE}/infer_config.cpp" "${BASE}/infer_runtime.cpp")
set_target_properties(resnet20_neujeans_network PROPERTIES OUTPUT_NAME resnet20_neujeans)
target_link_libraries(resnet20_neujeans_network PRIVATE resnet20_neujeans)
if(BUILD_TESTING)
  add_executable(resnet20_neujeans_network_ops_test test_network_ops.cpp)
  target_link_libraries(resnet20_neujeans_network_ops_test PRIVATE resnet20_neujeans)
  add_test(NAME neujeans_rectangular_boundary COMMAND resnet20_neujeans_probe --log-n 10 --height 2 --in-channels 3 --out-channels 5 --iterations 2)
  add_test(NAME neujeans_chain_padding COMMAND resnet20_neujeans_probe --log-n 12 --height 4 --in-channels 8 --out-channels 8 --iterations 2 --chain)
  add_test(NAME neujeans_encrypted_layout_bridge COMMAND resnet20_neujeans_probe --log-n 10 --height 2 --in-channels 3 --out-channels 5 --iterations 1 --legacy-input)
  add_test(NAME neujeans_network_residual_head COMMAND resnet20_neujeans_network_ops_test)
  add_executable(resnet20_neujeans_downsample_test test_downsample.cpp)
  target_link_libraries(resnet20_neujeans_downsample_test PRIVATE resnet20_neujeans)
  add_test(NAME neujeans_stride_two_shared_residual COMMAND resnet20_neujeans_downsample_test)
  add_executable(resnet20_neujeans_layout_plan_test test_layout_plan.cpp)
  target_link_libraries(resnet20_neujeans_layout_plan_test PRIVATE resnet20_neujeans)
  add_test(NAME neujeans_actual_N32768_layout_factorization COMMAND resnet20_neujeans_layout_plan_test)
  set_tests_properties(neujeans_rectangular_boundary neujeans_chain_padding neujeans_encrypted_layout_bridge neujeans_network_residual_head neujeans_stride_two_shared_residual PROPERTIES
    ENVIRONMENT "OMP_NUM_THREADS=1;RESNET20_THREADS=2;RESNET20_BOOTSTRAP_THREADS=2")
endif()
