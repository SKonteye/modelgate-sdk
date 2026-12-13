cmake_minimum_required(VERSION 3.16)
project(modelgate_sdk VERSION 0.1.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

find_path(SODIUM_INCLUDE_DIR
    NAMES sodium.h
    PATHS /opt/homebrew/include /usr/local/include /usr/include
)
find_library(SODIUM_LIBRARY
    NAMES sodium libsodium
    PATHS /opt/homebrew/lib /usr/local/lib /usr/lib
)

if(NOT SODIUM_INCLUDE_DIR OR NOT SODIUM_LIBRARY)
    message(FATAL_ERROR "libsodium not found. Install via 'brew install libsodium' or pass SODIUM_INCLUDE_DIR/SODIUM_LIBRARY.")
endif()

add_library(modelgate_static STATIC
    core/src/modelgate.cpp
)
target_include_directories(modelgate_static
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/core/include>
    PRIVATE
        ${SODIUM_INCLUDE_DIR}
)
target_link_libraries(modelgate_static PUBLIC ${SODIUM_LIBRARY})
set_target_properties(modelgate_static PROPERTIES OUTPUT_NAME modelgate)

add_library(modelgate_shared SHARED
    core/src/modelgate.cpp
)
target_include_directories(modelgate_shared
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/core/include>
    PRIVATE
        ${SODIUM_INCLUDE_DIR}
)
target_link_libraries(modelgate_shared PUBLIC ${SODIUM_LIBRARY})
set_target_properties(modelgate_shared PROPERTIES OUTPUT_NAME modelgate)

add_executable(mg-cli tools/mg_cli.cpp)
target_link_libraries(mg-cli PRIVATE modelgate_static)

enable_testing()
add_executable(modelgate_tests core/tests/test_modelgate.cpp)
target_link_libraries(modelgate_tests PRIVATE modelgate_static)
add_test(NAME modelgate_core_tests COMMAND modelgate_tests)
