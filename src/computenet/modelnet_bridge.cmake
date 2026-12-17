# Copyright (c) 2026 The BTX developers. MIT license.
# Included after ComputeNet native targets. Full BTX uses its authoritative
# ModelNet library; standalone qualification compiles selected actual sources.
set(_computenet_modelnet_target "")
if(TARGET bitcoin_modelnet)
  set(_computenet_modelnet_target bitcoin_modelnet)
elseif(BTX_COMPUTENET_STANDALONE AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
  add_library(computenet_modelnet_native_subset STATIC
    ../modelnet/types.cpp ../modelnet/resource_uri.cpp ../modelnet/cores.cpp
    ../modelnet/crypto.cpp ../modelnet/store.cpp ../modelnet/verified_manifest.cpp
    ../modelnet/safety.cpp ../bech32.cpp ../util/strencodings.cpp
    ../crypto/sha384.cpp ../crypto/hex_base.cpp)
  target_compile_features(computenet_modelnet_native_subset PUBLIC cxx_std_20)
  target_include_directories(computenet_modelnet_native_subset PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/..)
  target_link_libraries(computenet_modelnet_native_subset PUBLIC univalue)
  # Native modules include unrelated service methods. Section GC selects only
  # their actual codec, identity, manifest and Merkle implementations here.
  target_compile_options(computenet_modelnet_native_subset PRIVATE -ffunction-sections -fdata-sections)
  target_link_options(computenet_modelnet_native_subset INTERFACE -Wl,--gc-sections)
  set(_computenet_modelnet_target computenet_modelnet_native_subset)
endif()
if(_computenet_modelnet_target)
  add_library(btx_computenet_modelnet STATIC modelnet_bridge.cpp)
  target_compile_features(btx_computenet_modelnet PUBLIC cxx_std_20)
  target_link_libraries(btx_computenet_modelnet PUBLIC btx_computenet_core ${_computenet_modelnet_target} univalue)
  if(BTX_COMPUTENET_TESTS)
    add_executable(computenet_modelnet_bridge_tests tests/modelnet_bridge_tests.cpp)
    target_link_libraries(computenet_modelnet_bridge_tests PRIVATE btx_computenet_modelnet)
    add_test(NAME computenet_modelnet_bridge COMMAND computenet_modelnet_bridge_tests)
  endif()
endif()
