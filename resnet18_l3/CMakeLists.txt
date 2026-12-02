cmake_minimum_required(VERSION 3.20)
project(ResNet18L3 LANGUAGES C CXX)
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

set(BASE "${CMAKE_CURRENT_SOURCE_DIR}/../resnet18_859")
set(R20 "${CMAKE_CURRENT_SOURCE_DIR}/../resnet20")
set(SUPPORT infer_config.cpp infer_runtime.cpp parameter_loader.cpp progress_log.cpp
    plain_cnn.cpp relu_approx.cpp chebyshev_relu.cpp sparse_encapsulation.cpp functional_bootstrap.cpp)
list(TRANSFORM SUPPORT PREPEND "${BASE}/")
add_library(resnet18_l3_ops STATIC bootstrap.cpp linear.cpp ${SUPPORT} "${R20}/parallel_dft.cpp")
target_link_libraries(resnet18_l3_ops PUBLIC poseidon_shared)
target_include_directories(resnet18_l3_ops PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}" "${BASE}" "${R20}")
add_executable(resnet18_l3 network.cpp)
target_link_libraries(resnet18_l3 PRIVATE resnet18_l3_ops)

include(CTest)
if(BUILD_TESTING)
    add_executable(resnet18_l3_test test_pipeline.cpp)
    target_link_libraries(resnet18_l3_test PRIVATE resnet18_l3_ops)
    add_test(NAME resnet18_l3_one_page COMMAND resnet18_l3_test 1)
    add_test(NAME resnet18_l3_two_pages COMMAND resnet18_l3_test 2)
    add_test(NAME resnet18_l3_parameters COMMAND resnet18_l3_test --parameters)
    set_tests_properties(resnet18_l3_one_page resnet18_l3_two_pages resnet18_l3_parameters PROPERTIES
        ENVIRONMENT "OMP_NUM_THREADS=1;RESNET18_THREADS=2")
endif()
