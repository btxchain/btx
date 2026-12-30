# Copyright (c) 2026 The BTX developers. MIT license.
# Pinned ComputeNet GPU profile only. The rest of src/cuda is compiled from src/CMakeLists.txt.
# This directory is added only when BTX_ENABLE_CUDA_EXPERIMENTAL is on.
if(NOT BTX_ENABLE_CUDA_EXPERIMENTAL OR NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  return()
endif()
if(NOT TARGET btx_matmul_backend OR NOT TARGET bitcoin_common OR NOT TARGET btx_computenet_worker OR NOT TARGET core_interface)
  return()
endif()

add_executable(btx-cuda-matmul-isolation gpu_matmul_isolation.cpp)
target_include_directories(btx-cuda-matmul-isolation PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/..)
target_compile_features(btx-cuda-matmul-isolation PRIVATE cxx_std_20)
target_link_libraries(btx-cuda-matmul-isolation core_interface btx_computenet_worker)
if((UNIX AND NOT APPLE) OR MINGW)
  target_link_btx_linux_archive_group(btx-cuda-matmul-isolation ${BTX_BASE_ARCHIVES})
else()
  target_link_libraries(btx-cuda-matmul-isolation bitcoin_common)
endif()
install(TARGETS btx-cuda-matmul-isolation RUNTIME DESTINATION bin)
