cmake_minimum_required(VERSION 3.22)
project(qiling_gate_sdk VERSION 0.1.0 LANGUAGES CXX)

# Standalone C++20 header library with zero out-of-repo relative paths.
add_library(qiling_gate_sdk INTERFACE)
target_include_directories(qiling_gate_sdk INTERFACE
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:include>
)
target_compile_features(qiling_gate_sdk INTERFACE cxx_std_20)

if(WIN32)
  target_link_libraries(qiling_gate_sdk INTERFACE winhttp bcrypt ncrypt)
endif()

option(QILING_SDK_BUILD_TESTS "Build standalone protocol unit check" ON)
if(QILING_SDK_BUILD_TESTS)
  enable_testing()
  add_executable(qiling_sdk_selftest tests/selftest.cpp)
  target_link_libraries(qiling_sdk_selftest PRIVATE qiling_gate_sdk)
  if(MSVC)
    target_compile_options(qiling_sdk_selftest PRIVATE /W4 /WX /utf-8)
  else()
    target_compile_options(qiling_sdk_selftest PRIVATE -Wall -Wextra -Wpedantic -Werror)
  endif()
  add_test(NAME qiling_sdk_selftest COMMAND qiling_sdk_selftest)
endif()
