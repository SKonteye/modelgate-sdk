cmake_minimum_required(VERSION 3.22.1)
project(modelgate_android LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Point SODIUM_INCLUDE_DIR and SODIUM_LIBRARY to your prebuilt Android NDK libsodium.
add_library(modelgate_jni SHARED
    modelgate_jni.cpp
    ../../../../../core/src/modelgate.cpp
)

target_include_directories(modelgate_jni PRIVATE
    ../../../../../core/include
    ${SODIUM_INCLUDE_DIR}
)

find_library(log-lib log)
target_link_libraries(modelgate_jni
    ${SODIUM_LIBRARY}
    ${log-lib}
)
