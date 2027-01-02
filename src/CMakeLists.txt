# Copyright (c) 2023-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.

include(AddWindowsResources)

configure_file(${PROJECT_SOURCE_DIR}/cmake/bitcoin-build-config.h.in bitcoin-build-config.h USE_SOURCE_PERMISSIONS @ONLY)
include_directories(${CMAKE_CURRENT_BINARY_DIR} ${CMAKE_CURRENT_SOURCE_DIR})

if(APPLE)
  option(BTX_ENABLE_METAL "Enable optional Metal acceleration helpers for BTX utilities" ON)
  if(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    set(BTX_ACCELERATE_DEFAULT ON)
  else()
    # Current Apple Accelerate headers require Clang vector-extension
    # semantics and do not compile with GCC. Keep the portable scalar path
    # available so the supported GCC audit build can run on macOS too.
    set(BTX_ACCELERATE_DEFAULT OFF)
  endif()
  option(BTX_ENABLE_ACCELERATE "Enable optional Apple Accelerate MatMul helper" ${BTX_ACCELERATE_DEFAULT})
  function(find_btx_apple_framework out_var framework_name)
    set(framework_hints)
    if(CMAKE_OSX_SYSROOT)
      list(APPEND framework_hints
        "${CMAKE_OSX_SYSROOT}/System/Library/Frameworks"
        "${CMAKE_OSX_SYSROOT}/Library/Frameworks"
      )
    endif()
    if(CMAKE_FRAMEWORK_PATH)
      list(APPEND framework_hints ${CMAKE_FRAMEWORK_PATH})
    endif()
    if(CMAKE_SYSTEM_FRAMEWORK_PATH)
      list(APPEND framework_hints ${CMAKE_SYSTEM_FRAMEWORK_PATH})
    endif()
    list(REMOVE_DUPLICATES framework_hints)

    foreach(framework_dir IN LISTS framework_hints)
      set(framework_bundle "${framework_dir}/${framework_name}.framework")
      if(EXISTS "${framework_bundle}")
        set(${out_var} "${framework_bundle}" CACHE FILEPATH "Path to ${framework_name}.framework" FORCE)
        set(${out_var} "${framework_bundle}" PARENT_SCOPE)
        return()
      endif()
    endforeach()

    if(framework_hints)
      find_library(${out_var} NAMES ${framework_name} HINTS ${framework_hints} NO_DEFAULT_PATH)
    endif()
    if(NOT EXISTS "${${out_var}}")
      find_library(${out_var} NAMES ${framework_name})
    endif()
    if(EXISTS "${${out_var}}")
      set(${out_var} "${${out_var}}" PARENT_SCOPE)
      return()
    endif()

    if(NOT EXISTS "${${out_var}}")
      list(JOIN framework_hints ", " searched_framework_hints)
      if(searched_framework_hints)
        message(FATAL_ERROR "Unable to locate ${framework_name}.framework. Searched SDK/framework hints: ${searched_framework_hints}")
      else()
        message(FATAL_ERROR "Unable to locate ${framework_name}.framework.")
      endif()
    endif()
  endfunction()
else()
  option(BTX_ENABLE_METAL "Enable optional Metal acceleration helpers for BTX utilities" OFF)
endif()
# DEPRECATED build tag only. Consensus/P2P header wire is version-bit self-describing
# (CBlockHeader::BTX_HEADER_POW_COMMIT_VERSION_BIT); this flag must NOT fork peers.
# Kept so transitional cmake lines still configure; SERIALIZE_METHODS ignores it.
option(BTX_ENABLE_HEADER_NONCE_ON_WIRE "DEPRECATED no-op build tag (HeaderPoW wire is version-bit gated)." OFF)
if(BTX_ENABLE_HEADER_NONCE_ON_WIRE)
  add_compile_definitions(BTX_ENABLE_HEADER_NONCE_ON_WIRE=1)
  message(STATUS "BTX_ENABLE_HEADER_NONCE_ON_WIRE=ON (deprecated build tag; wire format unchanged)")
endif()
# CUTLASS MXFP4 tensor TUs (default OFF): BMX4C grouped + optional LT SM120 OCP.
# When ON and CUTLASS headers are found, compile the selected TUs;
# IsGroupedMxfp4TensorKernelLinked / IsLtCutlassMxfp4Linked stay false until
# process-local self-qual passes. Portable / INT8 exact paths remain the fallback.
option(BTX_BMX4C_CUTLASS_MXFP4 "Compile CUTLASS grouped MXFP4 tensor TU (requires CUDA + CUTLASS headers)" OFF)
option(BTX_LT_CUTLASS_MXFP4 "Compile LT SM120 OCP MXFP4 CUTLASS TU (also implied by BTX_BMX4C_CUTLASS_MXFP4)" OFF)
set(BTX_CUTLASS_INCLUDE_DIR "" CACHE PATH "CUTLASS include root (directory containing cutlass/cutlass.h)")
# Shared enable: either explicit LT flag or the BMX4C CUTLASS gate pulls LT in.
set(BTX_BUILD_LT_CUTLASS_MXFP4 OFF)
if(BTX_LT_CUTLASS_MXFP4 OR BTX_BMX4C_CUTLASS_MXFP4)
  set(BTX_BUILD_LT_CUTLASS_MXFP4 ON)
endif()
# Enable the CUDA backend automatically when a CUDA compiler is present, so a GPU
# miner does not have to hand-set an "experimental" flag. check_language(CUDA)
# probes WITHOUT erroring on hosts that lack a CUDA toolkit, so CPU-only / Apple /
# non-CUDA builds resolve to OFF. Override explicitly with
# -DBTX_ENABLE_CUDA_EXPERIMENTAL=OFF (or =ON to force).
include(CheckLanguage)
check_language(CUDA)
if(CMAKE_CUDA_COMPILER)
  set(BTX_ENABLE_CUDA_DEFAULT ON)
else()
  set(BTX_ENABLE_CUDA_DEFAULT OFF)
endif()
option(BTX_ENABLE_CUDA_EXPERIMENTAL "Enable the CUDA MatMul backend (auto-on when a CUDA compiler is detected)" ${BTX_ENABLE_CUDA_DEFAULT})
set(BTX_CUDA_ARCHITECTURES "" CACHE STRING "Semicolon-separated CUDA SM architectures for the experimental MatMul backend (for example 120)")
# Feature-qualified sm_120a native MXFP4 (block_scale mxf8f6f4 / QMMA.SF).
# Default OFF so plain packaging (-DBTX_CUDA_ARCHITECTURES=120 / Guix
# 120-real;120-virtual) builds with the native MMA body compiled OUT.
#
# Two recipes (do NOT put 120a in BTX_CUDA_ARCHITECTURES — CMake 3.28 may
# reject it; use the isolated object TU instead):
#   1) Plain / Guix packaging (native MMA OUT):
#        -DBTX_ENABLE_CUDA_EXPERIMENTAL=ON -DBTX_CUDA_ARCHITECTURES=120
#   2) Rack feature-qualified SM120_MMA (native MMA IN via sm_120a gencode):
#        -DBTX_ENABLE_CUDA_EXPERIMENTAL=ON -DBTX_CUDA_ARCHITECTURES=120
#        -DBTX_CUDA_SM120_MXFP4_NATIVE=ON
#      → compiles cuda/matmul_v4_rc_mx_ozaki_native_sm120a.cu with
#        -gencode=arch=compute_120a,code=sm_120a (see cmake/BTXCudaSm120a.cmake).
option(BTX_CUDA_SM120_MXFP4_NATIVE
  "Native block-scaled MXFP4 MMA sm_120a object TU (default-on in CUDA builds; the configure probe below auto-disables it if the toolkit cannot assemble compute_120a)"
  ${BTX_ENABLE_CUDA_EXPERIMENTAL})
# Optional SM100 / B200 native packaging (Agent E+I). Default OFF so a plain
# CUDA consumer build (CUDA 12.8+ / sm_120) does not link the datacenter
# sm_100a object. Pass -DBTX_CUDA_SM100_NATIVE=ON to request it; the
# configure probe below still auto-disables if this toolkit cannot assemble
# compute_100a. Independent of BTX_CUDA_SM120_MXFP4_NATIVE (SM120 packaging
# preserved).
option(BTX_CUDA_SM100_NATIVE
  "Native SM100/B200 tcgen05 MXFP4 path (default OFF; pass -DBTX_CUDA_SM100_NATIVE=ON to request. The configure probe below auto-disables it if the toolkit cannot assemble compute_100a — fail-closed)"
  OFF)
# Cloud TPU is served through a separately built, version-pinned PJRT/libtpu
# bridge that registers the narrow provider ABI in src/tpu. The core never
# links OpenXLA directly. OFF keeps registration and all launches fail-closed.
option(BTX_ENABLE_TPU_PJRT "Enable the external Google Cloud TPU PJRT provider ABI" OFF)
option(BTX_ENABLE_TRAINIUM_NEURON "Enable the external AWS Neuron/NRT bounded-exact provider ABI" OFF)
# Empty means auto-select after find_package(CUDAToolkit): Static when
# CUDA::cudart_static exists so packaged btxd does not need libcudart.so.* on
# the loader path. Shared remains an explicit override (-DBTX_CUDA_RUNTIME_LIBRARY=Shared).
# If the caller already set CMAKE_CUDA_RUNTIME_LIBRARY, honor that as the default.
set(BTX_CUDA_RUNTIME_LIBRARY_DEFAULT "")
if(DEFINED CMAKE_CUDA_RUNTIME_LIBRARY AND NOT CMAKE_CUDA_RUNTIME_LIBRARY STREQUAL "")
  set(BTX_CUDA_RUNTIME_LIBRARY_DEFAULT "${CMAKE_CUDA_RUNTIME_LIBRARY}")
endif()
set(BTX_CUDA_RUNTIME_LIBRARY_ALLOWED_VALUES Shared Static)
set(BTX_CUDA_RUNTIME_LIBRARY "${BTX_CUDA_RUNTIME_LIBRARY_DEFAULT}" CACHE STRING "CUDA runtime library linkage for the experimental CUDA backend: Shared or Static. Empty auto-selects Static when CUDA::cudart_static is available.")
set_property(CACHE BTX_CUDA_RUNTIME_LIBRARY PROPERTY STRINGS Shared Static)

if(BTX_CUDA_SM120_MXFP4_NATIVE AND NOT BTX_ENABLE_CUDA_EXPERIMENTAL)
  message(FATAL_ERROR "BTX_CUDA_SM120_MXFP4_NATIVE=ON requires BTX_ENABLE_CUDA_EXPERIMENTAL=ON")
endif()
if(BTX_CUDA_SM100_NATIVE AND NOT BTX_ENABLE_CUDA_EXPERIMENTAL)
  message(FATAL_ERROR "BTX_CUDA_SM100_NATIVE=ON requires BTX_ENABLE_CUDA_EXPERIMENTAL=ON")
endif()

if(BTX_ENABLE_CUDA_EXPERIMENTAL)
  if(BTX_CUDA_ARCHITECTURES STREQUAL "" AND DEFINED CMAKE_CUDA_ARCHITECTURES AND NOT CMAKE_CUDA_ARCHITECTURES STREQUAL "")
    set(BTX_CUDA_ARCHITECTURES "${CMAKE_CUDA_ARCHITECTURES}" CACHE STRING "Semicolon-separated CUDA SM architectures for the experimental MatMul backend (for example 120)" FORCE)
  endif()
  if(BTX_CUDA_ARCHITECTURES STREQUAL "")
    message(FATAL_ERROR "BTX_ENABLE_CUDA_EXPERIMENTAL=ON requires BTX_CUDA_ARCHITECTURES to be set explicitly.")
  endif()
  include(${PROJECT_SOURCE_DIR}/cmake/BTXCudaSm120a.cmake)
  include(${PROJECT_SOURCE_DIR}/cmake/BTXCudaSm100.cmake)
  btx_cuda_reject_feature_qualified_archs(BTX_CUDA_ARCHITECTURES)
  set(CMAKE_CUDA_ARCHITECTURES "${BTX_CUDA_ARCHITECTURES}" CACHE STRING "CUDA architectures for compiler detection and BTX CUDA targets" FORCE)
  if(NOT BTX_CUDA_RUNTIME_LIBRARY STREQUAL "" AND NOT BTX_CUDA_RUNTIME_LIBRARY IN_LIST BTX_CUDA_RUNTIME_LIBRARY_ALLOWED_VALUES)
    message(FATAL_ERROR "BTX_CUDA_RUNTIME_LIBRARY must be Shared or Static")
  endif()
  enable_language(CUDA)
  if(CMAKE_CUDA_COMPILER_ID STREQUAL "NVIDIA"
      AND CMAKE_CUDA_COMPILER_VERSION VERSION_GREATER_EQUAL 12.0
      AND (NOT DEFINED CMAKE_CUDA20_STANDARD_COMPILE_OPTION OR CMAKE_CUDA20_STANDARD_COMPILE_OPTION STREQUAL ""))
    set(CMAKE_CUDA20_STANDARD_COMPILE_OPTION "-std=c++20")
    set(CMAKE_CUDA20_EXTENSION_COMPILE_OPTION "-std=c++20")
    set(CMAKE_CUDA20_COMPILE_FEATURES cuda_std_20)
    list(APPEND CMAKE_CUDA_COMPILE_FEATURES cuda_std_20)
  endif()
  find_package(CUDAToolkit REQUIRED)
  if(BTX_CUDA_RUNTIME_LIBRARY STREQUAL "")
    if(TARGET CUDA::cudart_static)
      set(BTX_CUDA_RUNTIME_LIBRARY "Static")
      message(STATUS "BTX_CUDA_RUNTIME_LIBRARY defaulting to Static (CUDA::cudart_static available)")
    else()
      set(BTX_CUDA_RUNTIME_LIBRARY "Shared")
      message(STATUS "BTX_CUDA_RUNTIME_LIBRARY defaulting to Shared (CUDA::cudart_static not available)")
    endif()
  endif()
  if(NOT BTX_CUDA_RUNTIME_LIBRARY IN_LIST BTX_CUDA_RUNTIME_LIBRARY_ALLOWED_VALUES)
    message(FATAL_ERROR "BTX_CUDA_RUNTIME_LIBRARY must be Shared or Static")
  endif()
  if(BTX_CUDA_RUNTIME_LIBRARY STREQUAL "Static" AND NOT TARGET CUDA::cudart_static)
    message(FATAL_ERROR "BTX_CUDA_RUNTIME_LIBRARY=Static requires CUDA::cudart_static from the selected CUDA toolkit.")
  endif()
  if(BTX_CUDA_SM120_MXFP4_NATIVE)
    btx_cuda_probe_sm120a_mxfp4(BTX_CUDA_SM120A_MXFP4_PROBE_OK)
    if(NOT BTX_CUDA_SM120A_MXFP4_PROBE_OK)
      # Default-on in CUDA builds: a toolkit that cannot assemble compute_120a must
      # NOT break the build — disable the native MXFP4 object and fall back to the
      # exact INT8 IMMA path (which still mines). Force-debug with a newer NVCC.
      unset(BTX_CUDA_SM120_MXFP4_NATIVE CACHE)
      set(BTX_CUDA_SM120_MXFP4_NATIVE OFF)
      message(WARNING
        "sm_120a native MXFP4 probe failed; this NVCC cannot assemble "
        "${BTX_CUDA_SM120A_GENCODE_FLAG} / mma.sync kind::mxf8f6f4.block_scale. "
        "Disabling the native MXFP4 object — the CUDA backend still builds and "
        "mines via the exact INT8 IMMA path.\nProbe log:\n${BTX_CUDA_SM120A_PROBE_LOG}")
    else()
      message(STATUS "BTX sm_120a MXFP4 probe OK (${BTX_CUDA_SM120A_GENCODE_FLAG})")
    endif()
  endif()
  # SM100 / B200: real sm_100a tcgen05 configure probe (cmake/BTXCudaSm100.cmake).
  # Independent of SM120 packaging above (separate ISA / separate latch).
  # Default OFF: this block runs only when the caller passes
  # -DBTX_CUDA_SM100_NATIVE=ON. A toolkit that cannot assemble the tcgen05
  # block-scale snippet under compute_100a auto-disables the option (does not
  # break the rest of the CUDA build). A passing probe only compiles the
  # object IN — the runtime backend stays fail-closed until the bit-exact
  # self-qual suite passes on real B200 silicon (SelectedBackend==SM100_MMA).
  if(BTX_CUDA_SM100_NATIVE)
    btx_cuda_probe_sm100_native(BTX_CUDA_SM100_NATIVE_PROBE_OK)
    if(NOT BTX_CUDA_SM100_NATIVE_PROBE_OK)
      # Explicit -DBTX_CUDA_SM100_NATIVE=ON, but this toolkit cannot assemble
      # sm_100a tcgen05: do not break the build — disable the native object
      # and fall back to the SM100_CUBLASLT latch / exact INT8 path (both still mine).
      unset(BTX_CUDA_SM100_NATIVE CACHE)
      set(BTX_CUDA_SM100_NATIVE OFF)
      message(WARNING
        "sm_100a tcgen05 MXFP4 probe failed; this NVCC (need CUDA >= 12.8) cannot "
        "assemble ${BTX_CUDA_SM100A_GENCODE_FLAG} / tcgen05.mma "
        "kind::mxf8f6f4.block_scale. Disabling the native object — SM100 still "
        "builds and runs via SM100_CUBLASLT or the exact INT8 path.\n"
        "Probe log:\n${BTX_CUDA_SM100_PROBE_LOG}")
    else()
      message(STATUS "BTX sm_100a tcgen05 MXFP4 probe OK (${BTX_CUDA_SM100A_GENCODE_FLAG})")
    endif()
  endif()
endif()

# AMD ROCm/HIP backend for the MatMul v4 digest (src/hip/matmul_v4_accel.hip).
# Mirrors the experimental CUDA backend above but targets AMD CDNA (MFMA)
# accelerators via a clang HIP compiler. Requires an explicit AMD GPU arch list
# (e.g. gfx942 for MI300, gfx950 for MI350, gfx90a for MI200, gfx908 for MI100).
#
# Amendment v2 §1.D D1: HIP TUs MUST be compiled by clang (HIPCXX / CMAKE_HIP_COMPILER).
# Never silently fall back to host g++/c++ — Debian/Ubuntu ROCm ships clang++-N
# as the HIP compiler; export HIPCXX=clang++-19 (or similar) before configure.
# HIP auto-detect (mirrors the CUDA auto-detect): default ON only when BOTH a HIP
# clang compiler AND an AMD GPU arch are discoverable, so a ROCm host with an AMD
# GPU gets the HIP backend without an opt-in flag — but auto-on NEVER trips the
# mandatory-arch FATAL below (unlike CUDA, HIP needs an explicit gfx target and
# there is no configure-time arch default). Non-ROCm hosts resolve to OFF.
# Override explicitly with -DBTX_ENABLE_HIP=OFF|ON.
set(_btx_hip_detect_cxx "")
if(DEFINED ENV{HIPCXX} AND NOT "$ENV{HIPCXX}" STREQUAL "")
  set(_btx_hip_detect_cxx "$ENV{HIPCXX}")
elseif(CMAKE_HIP_COMPILER)
  set(_btx_hip_detect_cxx "${CMAKE_HIP_COMPILER}")
else()
  foreach(_btx_hip_cand IN ITEMS clang++-19 clang++-18 clang++-17 clang++)
    find_program(_btx_hip_detect_path NAMES "${_btx_hip_cand}")
    if(_btx_hip_detect_path)
      set(_btx_hip_detect_cxx "${_btx_hip_detect_path}")
      unset(_btx_hip_detect_path CACHE)
      break()
    endif()
    unset(_btx_hip_detect_path CACHE)
  endforeach()
endif()
# Detect the installed AMD GPU arch(s) via amdgpu-arch (ships with ROCm/LLVM); it
# prints one gfx target per present GPU. Empty on machines with no AMD GPU.
set(_btx_hip_detect_arch "")
find_program(_btx_amdgpu_arch_prog NAMES amdgpu-arch)
if(_btx_amdgpu_arch_prog)
  execute_process(COMMAND "${_btx_amdgpu_arch_prog}"
    OUTPUT_VARIABLE _btx_amdgpu_arch_out ERROR_QUIET
    OUTPUT_STRIP_TRAILING_WHITESPACE RESULT_VARIABLE _btx_amdgpu_arch_rc)
  if(_btx_amdgpu_arch_rc EQUAL 0 AND NOT _btx_amdgpu_arch_out STREQUAL "")
    string(REPLACE "\n" ";" _btx_hip_detect_arch "${_btx_amdgpu_arch_out}")
    list(REMOVE_DUPLICATES _btx_hip_detect_arch)
  endif()
endif()
unset(_btx_amdgpu_arch_prog CACHE)
set(BTX_HIP_ARCHITECTURES "" CACHE STRING
  "Semicolon-separated AMD GPU archs for the HIP MatMul backend (for example gfx942;gfx950)")
set(BTX_ENABLE_HIP_DEFAULT OFF)
if(NOT "${_btx_hip_detect_cxx}" STREQUAL "" AND
   (NOT "${_btx_hip_detect_arch}" STREQUAL "" OR
    NOT "${BTX_HIP_ARCHITECTURES}" STREQUAL ""))
  set(BTX_ENABLE_HIP_DEFAULT ON)
endif()
option(BTX_ENABLE_HIP "Enable the AMD ROCm/HIP MatMul v4 backend (auto-on when a HIP clang compiler and an AMD GPU arch are detected)" ${BTX_ENABLE_HIP_DEFAULT})
# Seed the arch from auto-detect when the operator did not set it explicitly, so
# an auto-enabled HIP build has a valid gfx target and skips the FATAL below.
if(BTX_ENABLE_HIP AND BTX_HIP_ARCHITECTURES STREQUAL "" AND NOT _btx_hip_detect_arch STREQUAL "")
  set(BTX_HIP_ARCHITECTURES "${_btx_hip_detect_arch}" CACHE STRING "Semicolon-separated AMD GPU archs for the HIP MatMul backend (for example gfx942;gfx950)" FORCE)
endif()

if(BTX_ENABLE_HIP)
  if(BTX_HIP_ARCHITECTURES STREQUAL "" AND DEFINED CMAKE_HIP_ARCHITECTURES AND NOT CMAKE_HIP_ARCHITECTURES STREQUAL "")
    set(BTX_HIP_ARCHITECTURES "${CMAKE_HIP_ARCHITECTURES}" CACHE STRING "Semicolon-separated AMD GPU archs for the HIP MatMul backend (for example gfx942;gfx950)" FORCE)
  endif()
  if(BTX_HIP_ARCHITECTURES STREQUAL "")
    message(FATAL_ERROR "BTX_ENABLE_HIP=ON requires BTX_HIP_ARCHITECTURES to be set explicitly (for example gfx942;gfx950).")
  endif()
  set(CMAKE_HIP_ARCHITECTURES "${BTX_HIP_ARCHITECTURES}" CACHE STRING "AMD GPU architectures for BTX HIP targets" FORCE)

  # --- D1: resolve CMAKE_HIP_COMPILER to a clang that can compile HIP ----------
  # Order: HIPCXX env → CMAKE_HIP_COMPILER cache → probe clang++-{19,18,17,}.
  set(_btx_hipcxx "")
  if(DEFINED ENV{HIPCXX} AND NOT "$ENV{HIPCXX}" STREQUAL "")
    set(_btx_hipcxx "$ENV{HIPCXX}")
  elseif(CMAKE_HIP_COMPILER)
    set(_btx_hipcxx "${CMAKE_HIP_COMPILER}")
  else()
    foreach(_btx_hip_cand IN ITEMS clang++-19 clang++-18 clang++-17 clang++)
      find_program(_btx_hip_cand_path NAMES "${_btx_hip_cand}")
      if(_btx_hip_cand_path)
        set(_btx_hipcxx "${_btx_hip_cand_path}")
        unset(_btx_hip_cand_path CACHE)
        break()
      endif()
      unset(_btx_hip_cand_path CACHE)
    endforeach()
  endif()
  if(_btx_hipcxx STREQUAL "")
    message(FATAL_ERROR
      "BTX_ENABLE_HIP=ON: no HIP clang compiler found.\n"
      "  Set HIPCXX to a clang that can compile HIP (e.g. export HIPCXX=clang++-19),\n"
      "  or pass -DCMAKE_HIP_COMPILER=/usr/bin/clang++-19.\n"
      "  Host g++/c++ must NEVER be used for HIP translation units.")
  endif()
  # Reject host g++/c++ and non-clang drivers even if the user exported them as HIPCXX.
  get_filename_component(_btx_hipcxx_name "${_btx_hipcxx}" NAME)
  string(TOLOWER "${_btx_hipcxx_name}" _btx_hipcxx_name_l)
  if(_btx_hipcxx_name_l MATCHES "^(g\\+\\+|c\\+\\+|gcc|cc)(-[0-9]+)?$")
    message(FATAL_ERROR
      "BTX_ENABLE_HIP=ON: HIPCXX/CMAKE_HIP_COMPILER resolves to '${_btx_hipcxx}', "
      "which is a host C++ driver — not allowed for HIP TUs.\n"
      "  export HIPCXX=clang++-19  # (or clang++-18 / clang++-17 / clang++)")
  endif()
  execute_process(
    COMMAND "${_btx_hipcxx}" --version
    OUTPUT_VARIABLE _btx_hipcxx_ver
    ERROR_VARIABLE _btx_hipcxx_ver_err
    RESULT_VARIABLE _btx_hipcxx_ver_rc
    OUTPUT_STRIP_TRAILING_WHITESPACE
  )
  if(NOT _btx_hipcxx_ver_rc EQUAL 0)
    message(FATAL_ERROR
      "BTX_ENABLE_HIP=ON: cannot run HIP compiler '${_btx_hipcxx}' (--version failed).")
  endif()
  string(APPEND _btx_hipcxx_ver "\n${_btx_hipcxx_ver_err}")
  string(TOLOWER "${_btx_hipcxx_ver}" _btx_hipcxx_ver_l)
  if(NOT _btx_hipcxx_ver_l MATCHES "clang")
    message(FATAL_ERROR
      "BTX_ENABLE_HIP=ON: '${_btx_hipcxx}' is not a clang driver (HIP requires clang).\n"
      "  --version output:\n${_btx_hipcxx_ver}\n"
      "  export HIPCXX=clang++-19  # Debian/Ubuntu ROCm clang")
  endif()
  # Smoke-check: clang must accept -x hip (ROCm clang / hip-clang). Fail loudly
  # rather than discovering a non-HIP clang only when compiling .hip sources.
  set(_btx_hip_smoke "${CMAKE_BINARY_DIR}/CMakeFiles/btx_hip_compiler_smoke.hip")
  file(WRITE "${_btx_hip_smoke}" "int main(){return 0;}\n")
  execute_process(
    COMMAND "${_btx_hipcxx}" -x hip -c "${_btx_hip_smoke}" -o "${_btx_hip_smoke}.o"
    OUTPUT_VARIABLE _btx_hip_smoke_out
    ERROR_VARIABLE _btx_hip_smoke_err
    RESULT_VARIABLE _btx_hip_smoke_rc
  )
  if(NOT _btx_hip_smoke_rc EQUAL 0)
    message(FATAL_ERROR
      "BTX_ENABLE_HIP=ON: '${_btx_hipcxx}' cannot compile HIP (-x hip smoke test failed).\n"
      "  Install ROCm hip-clang / hipcc clang and set HIPCXX to that clang.\n"
      "  smoke stderr:\n${_btx_hip_smoke_err}")
  endif()
  set(CMAKE_HIP_COMPILER "${_btx_hipcxx}" CACHE FILEPATH
    "HIP compiler — must be a clang that accepts -x hip (set HIPCXX or this cache entry)" FORCE)
  message(STATUS "BTX HIP compiler (D1): ${CMAKE_HIP_COMPILER}")
  enable_language(HIP)
  find_package(hip REQUIRED)
endif()

# Huawei Ascend 950 (昇腾) ExactGemm host backend (src/ascend/). Default OFF;
# CI has no CANN SDK — fail closed via stub. When ON, probe ASCEND_HOME /
# ASCEND_TOOLKIT_HOME / common toolkit paths; define BTX_HAVE_CANN and link
# acl/ascend libs only when found, otherwise still build the inert stub.
option(BTX_ENABLE_ASCEND "Enable experimental Huawei Ascend/CANN ExactGemm backend (requires CANN toolkit)" OFF)
set(BTX_ASCEND_HOME "" CACHE PATH "Ascend/CANN toolkit root (directory containing include/acl/acl.h)")
set(BTX_HAVE_CANN FALSE)
if(BTX_ENABLE_ASCEND)
  set(_btx_cann_root "")
  if(BTX_ASCEND_HOME AND EXISTS "${BTX_ASCEND_HOME}/include/acl/acl.h")
    set(_btx_cann_root "${BTX_ASCEND_HOME}")
  elseif(DEFINED ENV{ASCEND_HOME} AND EXISTS "$ENV{ASCEND_HOME}/include/acl/acl.h")
    set(_btx_cann_root "$ENV{ASCEND_HOME}")
  elseif(DEFINED ENV{ASCEND_TOOLKIT_HOME} AND EXISTS "$ENV{ASCEND_TOOLKIT_HOME}/include/acl/acl.h")
    set(_btx_cann_root "$ENV{ASCEND_TOOLKIT_HOME}")
  elseif(DEFINED ENV{ASCEND_HOME_PATH} AND EXISTS "$ENV{ASCEND_HOME_PATH}/include/acl/acl.h")
    set(_btx_cann_root "$ENV{ASCEND_HOME_PATH}")
  elseif(EXISTS "/usr/local/Ascend/ascend-toolkit/latest/include/acl/acl.h")
    set(_btx_cann_root "/usr/local/Ascend/ascend-toolkit/latest")
  elseif(EXISTS "/usr/local/Ascend/latest/include/acl/acl.h")
    set(_btx_cann_root "/usr/local/Ascend/latest")
  endif()
  if(_btx_cann_root)
    set(BTX_HAVE_CANN TRUE)
    set(BTX_CANN_ROOT "${_btx_cann_root}" CACHE INTERNAL "Detected CANN toolkit root")
    message(STATUS "BTX_ENABLE_ASCEND=ON: CANN found at ${BTX_CANN_ROOT} (BTX_HAVE_CANN=1)")
  else()
    message(WARNING "BTX_ENABLE_ASCEND=ON but CANN toolkit not found (ASCEND_HOME / include/acl/acl.h); building inert Ascend stub (fail-closed)")
  endif()
endif()

# AMD ROCm/HIP backend for the MatMul v4 digest (src/hip/matmul_v4_accel.hip).
# Mirrors the experimental CUDA backend above but targets AMD CDNA (MFMA)
# accelerators via hipcc. Requires an explicit AMD GPU arch list (e.g. gfx942
# for MI300, gfx90a for MI200, gfx908 for MI100).
option(BTX_ENABLE_HIP "Enable experimental AMD ROCm/HIP MatMul v4 backend (requires ROCm/hipcc)" OFF)
set(BTX_HIP_ARCHITECTURES "" CACHE STRING "Semicolon-separated AMD GPU archs for the HIP MatMul backend (for example gfx942)")

if(BTX_ENABLE_HIP)
  if(BTX_HIP_ARCHITECTURES STREQUAL "" AND DEFINED CMAKE_HIP_ARCHITECTURES AND NOT CMAKE_HIP_ARCHITECTURES STREQUAL "")
    set(BTX_HIP_ARCHITECTURES "${CMAKE_HIP_ARCHITECTURES}" CACHE STRING "Semicolon-separated AMD GPU archs for the HIP MatMul backend (for example gfx942)" FORCE)
  endif()
  if(BTX_HIP_ARCHITECTURES STREQUAL "")
    message(FATAL_ERROR "BTX_ENABLE_HIP=ON requires BTX_HIP_ARCHITECTURES to be set explicitly (for example gfx942).")
  endif()
  set(CMAKE_HIP_ARCHITECTURES "${BTX_HIP_ARCHITECTURES}" CACHE STRING "AMD GPU architectures for BTX HIP targets" FORCE)
  enable_language(HIP)
  find_package(hip REQUIRED)
endif()

#=============================
# Subprojects
#=============================
# Subprojects include subdirectories that do or could have tests
# and/or benchmark binaries, such as all subtrees and univalue.
# These need to be included before CMAKE_*_OUTPUT_DIRECTORY variables
# are set, so output locations of subproject tests and libraries are
# not overridden.
if(NOT WITH_SYSTEM_LEVELDB)
include(../cmake/crc32c.cmake)
include(../cmake/leveldb.cmake)
endif()  # WITH_SYSTEM_LEVELDB

add_subdirectory(univalue)

if(NOT WITH_SYSTEM_LIBSECP256K1)
#=============================
# secp256k1 subtree
#=============================
message("")
message("Configuring secp256k1 subtree...")
set(SECP256K1_DISABLE_SHARED ON CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_ECDH OFF CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_RECOVERY ON CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_MUSIG OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_BENCHMARK OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_TESTS ${BUILD_TESTS} CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_EXHAUSTIVE_TESTS ${BUILD_TESTS} CACHE BOOL "" FORCE)
if(NOT BUILD_TESTS)
  # Always skip the ctime tests, if we are building no other tests.
  # Otherwise, they are built if Valgrind is available. See SECP256K1_VALGRIND.
  set(SECP256K1_BUILD_CTIME_TESTS ${BUILD_TESTS} CACHE BOOL "" FORCE)
endif()
set(SECP256K1_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
include(GetTargetInterface)
# -fsanitize and related flags apply to both C++ and C,
# so we can pass them down to libsecp256k1 as CFLAGS and LDFLAGS.
get_target_interface(SECP256K1_APPEND_CFLAGS "" sanitize_interface COMPILE_OPTIONS)
string(STRIP "${SECP256K1_APPEND_CFLAGS} ${APPEND_CPPFLAGS}" SECP256K1_APPEND_CFLAGS)
string(STRIP "${SECP256K1_APPEND_CFLAGS} ${APPEND_CFLAGS}" SECP256K1_APPEND_CFLAGS)
set(SECP256K1_APPEND_CFLAGS ${SECP256K1_APPEND_CFLAGS} CACHE STRING "" FORCE)
get_target_interface(SECP256K1_APPEND_LDFLAGS "" sanitize_interface LINK_OPTIONS)
string(STRIP "${SECP256K1_APPEND_LDFLAGS} ${APPEND_LDFLAGS}" SECP256K1_APPEND_LDFLAGS)
set(SECP256K1_APPEND_LDFLAGS ${SECP256K1_APPEND_LDFLAGS} CACHE STRING "" FORCE)
# We want to build libsecp256k1 with the most tested RelWithDebInfo configuration.
enable_language(C)
foreach(config IN LISTS CMAKE_BUILD_TYPE CMAKE_CONFIGURATION_TYPES)
  if(config STREQUAL "")
    continue()
  endif()
  string(TOUPPER "${config}" config)
  set(CMAKE_C_FLAGS_${config} "${CMAKE_C_FLAGS_RELWITHDEBINFO}")
endforeach()
# If the CFLAGS environment variable is defined during building depends
# and configuring this build system, its content might be duplicated.
if(DEFINED ENV{CFLAGS})
  deduplicate_flags(CMAKE_C_FLAGS)
endif()
set(CMAKE_EXPORT_COMPILE_COMMANDS OFF)
add_subdirectory(secp256k1)
set_target_properties(secp256k1 PROPERTIES
  EXCLUDE_FROM_ALL TRUE
)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
endif()  # WITH_SYSTEM_LIBSECP256K1

if(WITH_SYSTEM_LIBBITCOINPQC)
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(libbitcoinpqc REQUIRED IMPORTED_TARGET libbitcoinpqc)
  add_library(bitcoinpqc ALIAS PkgConfig::libbitcoinpqc)
else()
  #=============================
  # libbitcoinpqc subtree
  #=============================
  message("")
  message("Configuring libbitcoinpqc subtree...")
  set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
  add_subdirectory(libbitcoinpqc)
  set_target_properties(bitcoinpqc PROPERTIES
    EXCLUDE_FROM_ALL TRUE
  )
endif()

# Set top-level target output locations.
if(NOT CMAKE_RUNTIME_OUTPUT_DIRECTORY)
  set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${PROJECT_BINARY_DIR}/bin)
endif()
if(NOT CMAKE_LIBRARY_OUTPUT_DIRECTORY)
  set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${PROJECT_BINARY_DIR}/lib)
endif()
if(NOT CMAKE_ARCHIVE_OUTPUT_DIRECTORY)
  set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${PROJECT_BINARY_DIR}/lib)
endif()

add_custom_target(generate_build_info
  BYPRODUCTS ${PROJECT_BINARY_DIR}/src/bitcoin-build-info.h
  COMMAND ${CMAKE_COMMAND} -DBUILD_INFO_HEADER_PATH=${PROJECT_BINARY_DIR}/src/bitcoin-build-info.h -DSOURCE_DIR=${PROJECT_SOURCE_DIR} -P ${PROJECT_SOURCE_DIR}/cmake/script/GenerateBuildInfo.cmake
  COMMENT "Generating bitcoin-build-info.h"
  VERBATIM
)

# The production-golden seal contains its own implementation fingerprint, so
# the inert data file cannot participate in that fingerprint. Keep the excluded
# surface non-executable: convert every byte to a numeric C++ array literal at
# configure time, then let fingerprinted C++ parse a strict schema. Arbitrary
# data-file contents can therefore never escape into generated C++ syntax.
set(RC_PRODUCTION_GOLDEN_DATA
  ${PROJECT_SOURCE_DIR}/src/matmul/matmul_v4_rc_production_golden_manifest.data
)
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
  ${RC_PRODUCTION_GOLDEN_DATA}
)
file(READ ${RC_PRODUCTION_GOLDEN_DATA} RC_PRODUCTION_GOLDEN_HEX HEX)
string(REGEX REPLACE "([0-9a-fA-F][0-9a-fA-F])" "0x\\1," RC_PRODUCTION_GOLDEN_BYTES "${RC_PRODUCTION_GOLDEN_HEX}")
file(WRITE ${PROJECT_BINARY_DIR}/src/matmul-rc-production-golden-manifest-data.h
  "#pragma once\ninline constexpr unsigned char kRCProductionGoldenManifestData[] = {${RC_PRODUCTION_GOLDEN_BYTES}0x00};\n"
)

add_library(bitcoin_clientversion STATIC EXCLUDE_FROM_ALL
  clientversion.cpp
)
target_link_libraries(bitcoin_clientversion
  PRIVATE
    core_interface
)
add_dependencies(bitcoin_clientversion generate_build_info)

# CryptoCore needs OpenSSL 3.5. A monetary-only tree (WITH_MODELNET=OFF) still
# builds with an older distribution OpenSSL, so it leaves CryptoCore out unless
# asked. ComputeNet needs CryptoCore and follows it.
option(BTX_WITH_CRYPTOCORE "Compile CryptoCore services. The public provider is active in-process and approved deployment stays explicit" ${WITH_MODELNET})
option(WITH_COMPUTENET "Build CryptoCore-backed ComputeNet (runtime discovery and hosting remain opt-in)" ${BTX_WITH_CRYPTOCORE})
if(WITH_COMPUTENET AND NOT BTX_WITH_CRYPTOCORE)
  message(FATAL_ERROR "WITH_COMPUTENET requires BTX_WITH_CRYPTOCORE=ON; set both OFF for a legacy optional-services build")
endif()
if(BTX_WITH_CRYPTOCORE)
  add_subdirectory(cryptocore)
endif()
add_subdirectory(crypto)
add_subdirectory(util)
if(WITH_MULTIPROCESS)
  add_subdirectory(ipc)
endif()

add_library(bitcoin_db STATIC EXCLUDE_FROM_ALL
  dbwrapper.cpp
)
target_link_libraries(bitcoin_db
  PRIVATE
    core_interface
    bitcoin_util
    leveldb
)

add_library(bitcoin_consensus STATIC EXCLUDE_FROM_ALL
  arith_uint256.cpp
  consensus/merkle.cpp
  consensus/tx_check.cpp
  hash.cpp
  primitives/block.cpp
  primitives/transaction.cpp
  pubkey.cpp
  script/interpreter.cpp
  script/pqm.cpp
  script/script.cpp
  script/script_error.cpp
  shielded/bundle.cpp
  uint256.cpp
)
target_link_libraries(bitcoin_consensus
  PRIVATE
    core_interface
    bitcoin_crypto
    bitcoinpqc
    secp256k1
    # shielded/bundle.cpp uses secure_allocator (LockedPoolManager) and
    # bitcoin_crypto uses GetStrongRandBytes — both from bitcoin_util.
    bitcoin_util
)

if(WITH_ZMQ)
  add_subdirectory(zmq)
endif()

# Home for common functionality shared by different executables and libraries.
# Similar to `bitcoin_util` library, but higher-level.
add_library(bitcoin_common STATIC EXCLUDE_FROM_ALL
  addresstype.cpp
  base58.cpp
  bech32.cpp
  chain.cpp
  chainparams.cpp
  chainparamsbase.cpp
  codex32.cpp
  coins.cpp
  common/args.cpp
  common/bloom.cpp
  common/config.cpp
  common/init.cpp
  common/interfaces.cpp
  common/messages.cpp
  common/netif.cpp
  common/pcp.cpp
  common/run_command.cpp
  common/settings.cpp
  common/signmessage.cpp
  common/system.cpp
  common/url.cpp
  compressor.cpp
  core_read.cpp
  core_write.cpp
  deploymentinfo.cpp
  external_signer.cpp
  init/common.cpp
  kernel/chainparams.cpp
  key.cpp
  blockfilter.cpp
  key_io.cpp
  merkleblock.cpp
  matmul/field.cpp
  matmul/freivalds.cpp
  matmul/int8_field.cpp
  matmul/matrix.cpp
  matmul/matmul_v4.cpp
  matmul/matmul_v4_batch.cpp
  matmul/matmul_v4_bmx4.cpp
  matmul/matmul_v4_bmx4_batch.cpp
  matmul/matmul_v4_bmx4_pipeline.cpp
  matmul/matmul_v4_lt.cpp
  matmul/matmul_v4_lt_mx_exact.cpp
  matmul/matmul_v4_rc.cpp
  matmul/compute_profile.cpp
  matmul/compute_passport.cpp
  matmul/compute_qualification.cpp
  matmul/matmul_v4_rc_accel_policy.cpp
  matmul/matmul_v4_rc_accelerator_scheduler.cpp
  matmul/trusted_exact_replay_attestation.cpp
  matmul/trusted_utxo_snapshot_attestation.cpp
  matmul/matmul_v4_rc_coupled.cpp
  matmul/matmul_v4_rc_packed_bank.cpp
  matmul/matmul_v4_rc_coupled_device.cpp
  matmul/matmul_v4_rc_batch.cpp
  matmul/matmul_v4_rc_datacenter.cpp
  matmul/matmul_v4_rc_distributed.cpp
  matmul/matmul_v4_rc_transcript.cpp
  matmul/matmul_v4_rc_mx_layout.cpp
  matmul/matmul_v4_rc_mx_ozaki.cpp
  matmul/matmul_v4_rc_residency_plan.cpp
  matmul/matmul_v4_provider_claims.cpp
  matmul/matmul_v4_rc_scale.cpp
  matmul/matmul_v4_rc_scale_axes.cpp
  matmul/matmul_v4_rc_selfqual.cpp
  matmul/matmul_v4_rc_production_canary.cpp
  matmul/matmul_v4_rc_production_golden_manifest.cpp
  matmul/matmul_v4_rc_verify_bakeoff.cpp
  matmul/matmul_v4_rc_gkr.cpp
  matmul/matmul_v4_rc_cpu_confirmation.cpp
  matmul/matmul_v4_rc_gkr_air.cpp
  matmul/matmul_v4_rc_gkr_eval.cpp
  matmul/matmul_v4_rc_gkr_wiring.cpp
  matmul/matmul_v4_rc_gkr_coupled.cpp
  matmul/matmul_v4_rc_fri.cpp
  matmul/matmul_v4_rc_fri_ext3.cpp
  matmul/matmul_v4_rc_fri_ext3_alg.cpp
  matmul/matmul_v4_rc_freivalds.cpp
  matmul/matmul_v4_rc_freivalds_sampled.cpp
  matmul/matmul_v4_rc_freivalds_i8mm.cpp
  matmul/matmul_v4_rc_alg_hash.cpp
  matmul/matmul_v4_rc_alg_hash_typed.cpp
  matmul/matmul_v4_rc_alg_hash_wide.cpp
  matmul/matmul_v4_rc_air_episode.cpp
  matmul/matmul_v4_rc_air_quotient.cpp
  matmul/matmul_v4_rc_air_recurse.cpp
  matmul/matmul_v4_rc_stage3.cpp
  matmul/matmul_v4_rc_stage3_first_collision_audit.cpp
  matmul/matmul_v4_rc_stage3_hash_domain_sep.cpp
  matmul/matmul_v4_rc_stage3_episode.cpp
  matmul/matmul_v4_rc_stage3_episode_air.cpp
  matmul/matmul_v4_rc_stage3_episode_semantic.cpp
  matmul/matmul_v4_rc_stage3_episode_semantic_alg.cpp
  matmul/matmul_v4_rc_stage3_episode_relation_product.cpp
  matmul/matmul_v4_rc_stage3_episode_builder_params.cpp
  matmul/matmul_v4_rc_stage3_episode_builder_seed_chain.cpp
  matmul/matmul_v4_rc_stage3_episode_builder_operand_xof.cpp
  matmul/matmul_v4_rc_stage3_episode_builder_trace.cpp
  matmul/matmul_v4_rc_stage3_episode_builder_trace_binding.cpp
  matmul/matmul_v4_rc_stage3_episode_digest_all_instance.cpp
  matmul/matmul_v4_rc_stage3_episode_terminal_alg.cpp
  matmul/matmul_v4_rc_stage3_episode_tiletree_digest_terminal.cpp
  matmul/matmul_v4_rc_stage3_seed_chain_binding.cpp
  matmul/matmul_v4_rc_stage3_episode_wiring_binding.cpp
  matmul/matmul_v4_rc_stage3_episode_header_target.cpp
  matmul/matmul_v4_rc_stage3_episode_round_roots.cpp
  matmul/matmul_v4_rc_stage3_episode_extract_product.cpp
  matmul/matmul_v4_rc_stage3_episode_gemm_product.cpp
  matmul/matmul_v4_rc_stage3_episode_semantic_source_alg.cpp
  matmul/matmul_v4_rc_stage3_episode_external_producer_aggregate.cpp
  matmul/matmul_v4_rc_stage3_streaming_episode_closure.cpp
  matmul/matmul_v4_rc_stage3_extract_chacha_sampler_child.cpp
  matmul/matmul_v4_rc_stage3_episode_gemm_openings_proof_owned.cpp
  matmul/matmul_v4_rc_stage3_gkr_wireless_receipt.cpp
  matmul/matmul_v4_rc_stage3_gkr_mle_adapter.cpp
  matmul/matmul_v4_rc_stage3_episode_wiring_product.cpp
  matmul/matmul_v4_rc_stage3_episode_wiring_proof_descriptor.cpp
  matmul/matmul_v4_rc_stage3_episode_wiring_proof_tape_join.cpp
  matmul/matmul_v4_rc_stage3_semantic_endpoint_receipt_intake.cpp
  matmul/matmul_v4_rc_stage3_semantic_endpoint_parent_bytecode.cpp
  matmul/matmul_v4_rc_stage3_episode_tile_stream.cpp
  matmul/matmul_v4_rc_stage3_extract_stream_ctl.cpp
  matmul/matmul_v4_rc_stage3_tile_tree_hash_ctl.cpp
  matmul/matmul_v4_rc_stage3_gemm_extract.cpp
  matmul/matmul_v4_rc_stage3_gemm_sumcheck_binding.cpp
  matmul/matmul_v4_rc_stage3_coupled_bank_root_binding.cpp
  matmul/matmul_v4_rc_stage3_coupled_signed_range_binding.cpp
  matmul/matmul_v4_rc_stage3_coupled_signed_range_stream.cpp
  matmul/matmul_v4_rc_stage3_gated_ctl_alias.cpp
  matmul/matmul_v4_rc_stage3_coupled_gemm_range_ctl_v3.cpp
  matmul/matmul_v4_rc_stage3_coupled_gemm_range_recursive_program.cpp
  matmul/matmul_v4_rc_stage3_consensus.cpp
  matmul/matmul_v4_rc_stage3_producer.cpp
  matmul/matmul_v4_rc_stage3_production_vertical_canary.cpp
  matmul/matmul_v4_rc_stage3_air_quotient_codec.cpp
  matmul/matmul_v4_rc_stage3_composition.cpp
  matmul/matmul_v4_rc_stage3_coupled.cpp
  matmul/matmul_v4_rc_stage3_coupled_air.cpp
  matmul/matmul_v4_rc_stage3_coupled_semantic.cpp
  matmul/matmul_v4_rc_stage3_coupled_missing_relations.cpp
  matmul/matmul_v4_rc_stage3_coupled_gemm_product.cpp
  matmul/matmul_v4_rc_stage3_coupled_initial_state_product.cpp
  matmul/matmul_v4_rc_stage3_coupled_winner_capture.cpp
  matmul/matmul_v4_rc_stage3_coupled_winner_child_binding.cpp
  matmul/matmul_v4_rc_stage3_coupled_winner_parent_air.cpp
  matmul/matmul_v4_rc_stage3_bounded_semantic_composition.cpp
  matmul/matmul_v4_rc_stage3_bounded_semantic_codec.cpp
  matmul/matmul_v4_rc_stage3_bounded_semantic_binding.cpp
  matmul/matmul_v4_rc_stage3_coupled_chain_product.cpp
  matmul/matmul_v4_rc_stage3_coupled_bank_product.cpp
  matmul/matmul_v4_rc_stage3_coupled_bank_hash_bridge.cpp
  matmul/matmul_v4_rc_stage3_family_fold.cpp
  matmul/matmul_v4_rc_stage3_global_soundness_ledger.cpp
  matmul/matmul_v4_rc_stage3_universal_topology.cpp
  matmul/matmul_v4_rc_stage3_universal_two_child_parent.cpp
  matmul/matmul_v4_rc_stage3_canonical_parent_consensus.cpp
  matmul/matmul_v4_rc_stage3_canonical_parent_production_verifier.cpp
  matmul/matmul_v4_rc_stage3_canonical_role_child_attachment.cpp
  matmul/matmul_v4_rc_stage3_production_family_programs.cpp
  matmul/matmul_v4_rc_stage3_production_canonical_registry.cpp
  matmul/matmul_v4_rc_stage3_fixed_program_provenance_bytecode.cpp
  matmul/matmul_v4_rc_stage3_coupled_exchange_permutation_product.cpp
  matmul/matmul_v4_rc_stage3_coupled_extract_product.cpp
  matmul/matmul_v4_rc_stage3_coupled_mix_product.cpp
  matmul/matmul_v4_rc_stage3_extract_barrier_link.cpp
  matmul/matmul_v4_rc_stage3_coupled_bank_stream.cpp
  matmul/matmul_v4_rc_stage3_coupled_bank_narrow.cpp
  matmul/matmul_v4_rc_stage3_ctl.cpp
  matmul/matmul_v4_rc_stage3_recursive.cpp
  matmul/matmul_v4_rc_stage3_role_sections.cpp
  matmul/matmul_v4_rc_stage3_unified_root.cpp
  matmul/matmul_v4_rc_stage3_relation_closure.cpp
  matmul/matmul_v4_rc_stage3_stream_endpoint.cpp
  matmul/matmul_v4_rc_stage3_narrow_recurse.cpp
  matmul/matmul_v4_rc_stage3_soundness_scenarios.cpp
  matmul/matmul_v4_rc_stage3_merkle_multiproof.cpp
  matmul/matmul_v4_rc_stage3_aggregation_schedule.cpp
  matmul/matmul_v4_rc_stage3_recursive_site_inventory.cpp
  matmul/matmul_v4_rc_stage3_recursive_consumption.cpp
  matmul/matmul_v4_rc_stage3_recursive_fixedpoint.cpp
  matmul/matmul_v4_rc_stage3_recursive_receipt.cpp
  matmul/matmul_v4_rc_stage3_recursive_receipt_v2.cpp
  matmul/matmul_v4_rc_stage3_receipt_public_statement.cpp
  matmul/matmul_v4_rc_stage3_recursive_hierarchy.cpp
  matmul/matmul_v4_rc_stage3_direct_parent_spine.cpp
  matmul/matmul_v4_rc_stage3_p2_transcript_air.cpp
  matmul/matmul_v4_rc_stage3_p2_transcript_binding.cpp
  matmul/matmul_v4_rc_stage3_airq_p2_transcript.cpp
  matmul/matmul_v4_rc_stage3_p2_same_parent_join.cpp
  matmul/matmul_v4_rc_stage3_p2_normalized_exports.cpp
  matmul/matmul_v4_rc_stage3_p2_prefix_source_air.cpp
  matmul/matmul_v4_rc_stage3_temporal_induction.cpp
  matmul/matmul_v4_rc_stage3_recursive_provenance_join.cpp
  matmul/matmul_v4_rc_stage3_ali_manifest.cpp
  matmul/matmul_v4_rc_stage3_ali_same_parent_bridge.cpp
  matmul/matmul_v4_rc_stage3_pow_composition.cpp
  matmul/matmul_v4_rc_stage3_constraint_bytecode.cpp
  matmul/matmul_v4_rc_stage3_role_bytecode.cpp
  matmul/matmul_v4_rc_stage3_relation_local_sharding.cpp
  matmul/matmul_v4_rc_stage3_mlink.cpp
  matmul/matmul_v4_rc_stage3_family_vm.cpp
  matmul/matmul_v4_rc_stage3_splitrap_ctl_coordinator.cpp
  matmul/matmul_v4_rc_stage3_recursive_parent_air.cpp
  matmul/matmul_v4_rc_stage3_fs_selection_air.cpp
  matmul/matmul_v4_rc_stage3_recursive_bytecode_air.cpp
  matmul/matmul_v4_rc_stage3_constant_width_bytecode_air.cpp
  matmul/matmul_v4_rc_stage3_registry_membership_air.cpp
  matmul/matmul_v4_rc_stage3_registry_vm_same_parent_join.cpp
  matmul/matmul_v4_rc_stage3_multirow_p2_transcript.cpp
  matmul/matmul_v4_rc_stage3_multirow_p2_consumer_bridge.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_proof_abi.cpp
  matmul/matmul_v4_rc_stage3_multirow_v13_proof_tape_air.cpp
  matmul/matmul_v4_rc_stage3_v13_proof_tape_bytecode.cpp
  matmul/matmul_v4_rc_stage3_v13_occurrence_manifest.cpp
  matmul/matmul_v4_rc_stage3_v13_derived_hash_air.cpp
  matmul/matmul_v4_rc_stage3_v13_selection_query_air.cpp
  matmul/matmul_v4_rc_stage3_v13_proof_tape_source_join.cpp
  matmul/matmul_v4_rc_stage3_v13_v14_abi_logup_join.cpp
  matmul/matmul_v4_rc_stage3_v13_v14_abi_physical_parent_join.cpp
  matmul/matmul_v4_rc_stage3_v14_event_output_export_air.cpp
  matmul/matmul_v4_rc_stage3_v14_selection_fused_join.cpp
  matmul/matmul_v4_rc_stage3_v14_transcript_provenance_join.cpp
  matmul/matmul_v4_rc_stage3_v14_protocol_prefix_join.cpp
  matmul/matmul_v4_rc_stage3_air_parent_composer.cpp
  matmul/matmul_v4_rc_stage3_v13_terminal_fold_parent.cpp
  matmul/matmul_v4_rc_stage3_v13_merkle_fold_parent.cpp
  matmul/matmul_v4_rc_stage3_v13_merkle_fold_descriptor_vm.cpp
  matmul/matmul_v4_rc_stage3_v13_quotient_tape_parent.cpp
  matmul/matmul_v4_rc_stage3_v13_deep_source_logup_parent.cpp
  matmul/matmul_v4_rc_stage3_v13_complete_child_parent.cpp
  matmul/matmul_v4_rc_stage3_v13_two_child_parent.cpp
  matmul/matmul_v4_rc_stage3_ordinary_recursive_leaf.cpp
  matmul/matmul_v4_rc_stage3_v13_fixedpoint_bytecode_coverage.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_acceptance_bytecode.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_backend.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_parent_join.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_q96_child_verifier_bridge.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_unified_verifier_air.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_merkle_fold.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_decoder_join.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_deep_vm.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_recursive_parent.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_fixedpoint.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_nirop_hybrid.cpp
  matmul/matmul_v4_rc_stage3_safe_v12.cpp
  matmul/matmul_v4_rc_stage3_safe_v12_fs_air.cpp
  matmul/matmul_v4_rc_stage3_safe_v12_domain_registry.cpp
  matmul/matmul_v4_rc_stage3_safe_v12_query_sampler.cpp
  matmul/matmul_v4_rc_stage3_safe_v12_nirop_reduction.cpp
  matmul/matmul_v4_rc_stage3_safe_v12_recursive_bridge.cpp
  matmul/matmul_v4_rc_stage3_safe_v15_superprogram.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_normalized_program.cpp
  matmul/matmul_v4_rc_stage3_normalized_authority_receipt.cpp
  matmul/matmul_v4_rc_stage3_normalized_authority_composition.cpp
  matmul/matmul_v4_rc_stage3_normalized_consensus_binding.cpp
  matmul/matmul_v4_rc_stage3_normalized_production_parent_builder.cpp
  matmul/matmul_v4_rc_stage3_normalized_parent_external_producer_equality.cpp
  matmul/matmul_v4_rc_stage3_normalized_relation_receipt_consumer.cpp
  matmul/matmul_v4_rc_stage3_normalized_block_transport.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_receipt_join.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_receipt_join_q96.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_relation_shards.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_relation_quotient_join.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_specialized_chips.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_recursive_verifier.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_semantic_ctl.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_semantic_exports.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_semantic_heavy.cpp
  matmul/matmul_v4_rc_stage3_multirow_v11_semantic_recursive.cpp
  matmul/matmul_v4_rc_stage3_poseidon_air.cpp
  matmul/matmul_v4_rc_stage3_poseidon_bytecode.cpp
  matmul/matmul_v4_rc_stage3_v5_v6_bus.cpp
  matmul/matmul_v4_rc_stage3_v6_fs.cpp
  matmul/matmul_v4_rc_stage3_hash_air.cpp
  matmul/matmul_v4_rc_stage3_hash_semantic.cpp
  matmul/matmul_v4_rc_stage3_fixed_program_semantic_product.cpp
  matmul/matmul_v4_rc_stage3_root_chain.cpp
  matmul/matmul_v4_rc_stage3_provenance_graph.cpp
  matmul/matmul_v4_rc_stage3_semantic_status.cpp
  matmul/matmul_v4_rc_stage3_semantic_root_closure.cpp
  matmul/matmul_v4_rc_stage3_semantic_endpoint_program_bridge.cpp
  matmul/matmul_v4_rc_stage3_verifier_air.cpp
  matmul/matmul_v4_rc_stage3_verify.cpp
  matmul/matmul_sketch_cache.cpp
  matmul/matmul_v4_exact_float.cpp
  matmul/matmul_v4_fast_exact.cpp
  # Optional cloud-accelerator boundaries. Both become callable only after a
  # version-pinned external bridge registers and passes native tensor-engine
  # attestation plus the bounded-exactness self-qualification.
  tpu/matmul_v4_lt_accel.cpp
  tpu/matmul_v4_rc_accel.cpp
  trainium/matmul_v4_lt_accel.cpp
  trainium/matmul_v4_rc_accel.cpp
  matmul/accel_v4.cpp
  matmul/backend_capabilities_v4.cpp
  matmul/noise.cpp
  matmul/pow_v4.cpp
  matmul/solver_runtime.cpp
  matmul/matmul_pow.cpp
  matmul/transcript.cpp
  matmul/accelerated_solver.cpp
  cuda/matmul_v4_bmx4_context.cpp
  # FP8 five-limb honesty surface (device unavailable until a dedicated TU quals).
  cuda/matmul_v4_bmx4_fp8_five_limb.cpp
  net_permissions.cpp
  net_types.cpp
  netaddress.cpp
  netbase.cpp
  outputtype.cpp
  pq/pq_keyderivation.cpp
  pqkey.cpp
  policy/coin_age_priority.cpp
  policy/feerate.cpp
  policy/policy.cpp
  pow.cpp
  node/resource_governor.cpp
  protocol.cpp
  psbt.cpp
  rpc/rawtransaction_util.cpp
  rpc/request.cpp
  rpc/util.cpp
  scheduler.cpp
  shielded/bridge.cpp
  shielded/view_grant.cpp
  shielded/v2_bundle.cpp
  shielded/v2_types.cpp
  script/descriptor.cpp
  script/miniscript.cpp
  script/parsing.cpp
  script/sign.cpp
  script/signingprovider.cpp
  script/solver.cpp
)
if(BTX_ENABLE_TPU_PJRT)
  target_compile_definitions(bitcoin_common PUBLIC BTX_HAVE_TPU_PJRT=1)
  message(STATUS "BTX Cloud TPU PJRT provider ABI enabled; runtime remains fail-closed until a provider registers and self-qualifies")
endif()
if(BTX_ENABLE_TRAINIUM_NEURON)
  target_compile_definitions(bitcoin_common PUBLIC BTX_HAVE_NEURON_NRT=1)
  message(STATUS "BTX AWS Trainium Neuron/NRT provider ABI enabled; runtime remains fail-closed until a provider registers and self-qualifies")
endif()
if(BTX_BMX4C_CUTLASS_MXFP4 AND NOT BTX_ENABLE_CUDA_EXPERIMENTAL)
  message(FATAL_ERROR "BTX_BMX4C_CUTLASS_MXFP4=ON requires BTX_ENABLE_CUDA_EXPERIMENTAL=ON")
endif()
if(BTX_BUILD_LT_CUTLASS_MXFP4 AND NOT BTX_ENABLE_CUDA_EXPERIMENTAL)
  message(FATAL_ERROR "BTX_LT_CUTLASS_MXFP4/BTX_BMX4C_CUTLASS_MXFP4=ON requires BTX_ENABLE_CUDA_EXPERIMENTAL=ON")
endif()

# MXFP4 CUTLASS tensor: default honesty stubs (Linked=false). Replaced by CUDA
# TUs when the matching option is ON and CUDA experimental is enabled.
if(NOT (BTX_BMX4C_CUTLASS_MXFP4 AND BTX_ENABLE_CUDA_EXPERIMENTAL))
  target_sources(bitcoin_common PRIVATE cuda/matmul_v4_bmx4_cutlass_mxfp4_link.cpp)
endif()
if(NOT (BTX_BUILD_LT_CUTLASS_MXFP4 AND BTX_ENABLE_CUDA_EXPERIMENTAL))
  target_sources(bitcoin_common PRIVATE cuda/matmul_v4_lt_cutlass_mxfp4_link.cpp)
endif()
# RC Ozaki CUDA panels: honesty stub when CUDA experimental is OFF. The real
# TU (matmul_v4_rc_mx_ozaki_native.cu) is added to btx_matmul_backend below.
if(NOT BTX_ENABLE_CUDA_EXPERIMENTAL)
  target_sources(bitcoin_common PRIVATE cuda/matmul_v4_rc_mx_ozaki_native_link.cpp)
  target_sources(bitcoin_common PRIVATE cuda/matmul_v4_rc_episode_context_link.cpp)
endif()
target_link_libraries(bitcoin_common
  PUBLIC
    bitcoin_util
    univalue
  PRIVATE
    core_interface
    bitcoin_consensus
    bitcoin_db
    bitcoinpqc
    secp256k1
    Boost::headers
    $<TARGET_NAME_IF_EXISTS:USDT::headers>
    $<$<PLATFORM_ID:Windows>:ws2_32>
)
if(APPLE AND BTX_ENABLE_ACCELERATE)
  find_btx_apple_framework(BTX_ACCELERATE_FRAMEWORK Accelerate)
  target_link_libraries(bitcoin_common PRIVATE ${BTX_ACCELERATE_FRAMEWORK})
  target_compile_definitions(bitcoin_common PRIVATE BTX_HAVE_ACCELERATE=1)
endif()

# OpenMP for the multi-threaded Fp3 recursive prover (composition/quotient
# eval, per-column LDE-NTT, per-leaf Poseidon2 row hashing, per-level Merkle
# compress). PUBLIC so the runtime (-fopenmp / libgomp) propagates to every
# consumer of bitcoin_common (node + test binaries). The pragmas are guarded
# by _OPENMP, so a build without OpenMP falls back to the serial loops.
find_package(OpenMP)
if(APPLE AND CMAKE_CXX_COMPILER_ID STREQUAL "AppleClang")
  # AppleClang first, even if FindOpenMP later grows a dylib hit. Homebrew's
  # libomp.dylib is an /opt/homebrew load command; a downloadable tarball
  # will not launch on a Mac without that keg. AppleClang does not ship a
  # runtime, so detect the keg's static archive explicitly.
  option(BTX_ALLOW_SERIAL_PROVER
    "Allow an Apple build with no static libomp.a; the prover then runs its guarded serial loops (slower, same results). Off for release builds." OFF)
  set(_omp_prefixes ${CMAKE_PREFIX_PATH} ${CMAKE_FIND_ROOT_PATH}
    /opt/homebrew/opt/libomp /usr/local/opt/libomp)
  find_path(BTX_APPLE_LIBOMP_INCLUDE_DIR omp.h
    HINTS ${_omp_prefixes}
    PATH_SUFFIXES include
  )
  set(BTX_APPLE_LIBOMP_LIBRARY "")
  foreach(_omp_prefix IN LISTS _omp_prefixes)
    if(EXISTS "${_omp_prefix}/lib/libomp.a")
      set(BTX_APPLE_LIBOMP_LIBRARY "${_omp_prefix}/lib/libomp.a")
      break()
    endif()
  endforeach()
  if(NOT BTX_APPLE_LIBOMP_INCLUDE_DIR OR NOT BTX_APPLE_LIBOMP_LIBRARY)
    if(BTX_ALLOW_SERIAL_PROVER)
      message(WARNING
        "BTX_ALLOW_SERIAL_PROVER=ON: no static libomp.a found; building the "
        "shielded prover with serial loops. Do not ship this build.")
    else()
      message(FATAL_ERROR
        "macOS release builds require static libomp.a plus omp.h "
        "(Homebrew: brew install libomp, or a libomp prefix on "
        "CMAKE_PREFIX_PATH). Linking libomp.dylib puts an "
        "/opt/homebrew load command in btxd and the tarball will not launch "
        "on a clean Mac. For a local lab build only, configure with "
        "-DBTX_ALLOW_SERIAL_PROVER=ON.")
    endif()
  endif()
  if(BTX_APPLE_LIBOMP_INCLUDE_DIR AND BTX_APPLE_LIBOMP_LIBRARY)
    add_library(btx_apple_openmp INTERFACE)
    target_compile_options(btx_apple_openmp INTERFACE
      $<$<COMPILE_LANGUAGE:CXX>:-Xpreprocessor>
      $<$<COMPILE_LANGUAGE:CXX>:-fopenmp>
    )
    target_include_directories(btx_apple_openmp SYSTEM INTERFACE
      ${BTX_APPLE_LIBOMP_INCLUDE_DIR}
    )
    target_link_libraries(btx_apple_openmp INTERFACE
      ${BTX_APPLE_LIBOMP_LIBRARY}
    )
    target_link_libraries(bitcoin_common PUBLIC btx_apple_openmp)
    message(STATUS
      "Using AppleClang OpenMP runtime (static): ${BTX_APPLE_LIBOMP_LIBRARY}")
  endif()
elseif(OpenMP_CXX_FOUND)
  target_link_libraries(bitcoin_common PUBLIC OpenMP::OpenMP_CXX)
endif()

# Shielded pool and proof implementation shared by node and wallet targets.
add_library(bitcoin_shielded STATIC EXCLUDE_FROM_ALL
  shielded/account_registry.cpp
  shielded/lattice/ntt.cpp
  shielded/lattice/poly.cpp
  shielded/lattice/polyvec.cpp
  shielded/lattice/sampling.cpp
  shielded/merkle_tree.cpp
  shielded/matrict_plus_backend.cpp
  shielded/note.cpp
  shielded/note_encryption.cpp
  shielded/nullifier.cpp
  shielded/spend_auth.cpp
  shielded/ringct/balance_proof.cpp
  shielded/ringct/commitment.cpp
  shielded/ringct/matrict.cpp
  shielded/ringct/range_proof.cpp
  shielded/ringct/ring_selection.cpp
  shielded/ringct/ring_signature.cpp
  shielded/smile2/poly.cpp
  shielded/smile2/ntt.cpp
  shielded/smile2/bdlop.cpp
  shielded/smile2/membership.cpp
  shielded/smile2/ct_proof.cpp
  shielded/smile2/public_account.cpp
  shielded/smile2/serialize.cpp
  shielded/smile2/verify_dispatch.cpp
  shielded/smile2/wallet_bridge.cpp
  shielded/recovery_exit.cpp
  shielded/turnstile.cpp
  shielded/unshield_velocity.cpp
  shielded/validation.cpp
  shielded/v2_egress.cpp
  shielded/v2_ingress.cpp
  shielded/v2_proof.cpp
  shielded/v2_send.cpp
)
target_link_libraries(bitcoin_shielded
  PRIVATE
    core_interface
    bitcoin_db
    bitcoin_common
    bitcoin_consensus
    bitcoin_crypto
    bitcoinpqc
    secp256k1
  PUBLIC
    leveldb
)

# Prevent FMA contraction in MatMul code to ensure cross-platform determinism
# of cblas_dgemm intermediate results.
set_source_files_properties(matmul/matmul_pow.cpp PROPERTIES
  COMPILE_FLAGS "-ffp-contract=off"
)

add_library(btx_matmul_backend STATIC EXCLUDE_FROM_ALL
  matmul/backend_capabilities.cpp
  matmul/accel_v4_stub.cpp
  cuda/cuda_scheduler.cpp
  metal/matmul_accel_env.cpp
  # LT ExactGemm tensor preference stubs (IMMA/MFMA/TensorOps). Strong TUs
  # replace per-vendor namespaces when CUDA/HIP/Metal are enabled.
  cuda/matmul_v4_lt_tensor_gemm_stub.cpp
)
if(APPLE AND BTX_ENABLE_METAL AND BTX_ENABLE_CUDA_EXPERIMENTAL)
  message(FATAL_ERROR
    "Metal and experimental CUDA cannot both provide the Stage-3 "
    "BtxGpuRowLeaf ABI in one Apple build; select exactly one GPU provider")
endif()
if(APPLE AND BTX_ENABLE_METAL)
  enable_language(OBJCXX)
  # Stage-3 row-leaf kernels are also embedded for an installed-binary runtime
  # fallback. Generate the C++ raw string from the authoritative .metal file
  # so the precompiled and runtime-compiled paths cannot drift.
  set(BTX_RC_ROWLEAF_METAL_SOURCE
      ${CMAKE_CURRENT_SOURCE_DIR}/metal/matmul_v4_rc_rowleaf_gpu_kernels.metal)
  set(BTX_RC_FP3_LDE_METAL_SOURCE
      ${CMAKE_CURRENT_SOURCE_DIR}/metal/matmul_v4_rc_fp3_lde_gpu.metal)
  set(BTX_LT_TENSOR_METAL_SOURCE
      ${CMAKE_CURRENT_SOURCE_DIR}/metal/matmul_v4_lt_tensor_gemm.metal)
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    ${BTX_RC_ROWLEAF_METAL_SOURCE}
    ${BTX_RC_FP3_LDE_METAL_SOURCE}
    ${BTX_LT_TENSOR_METAL_SOURCE}
  )
  file(READ ${BTX_RC_ROWLEAF_METAL_SOURCE}
       BTX_RC_ROWLEAF_METAL_SOURCE_TEXT)
  configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/metal/matmul_v4_rc_rowleaf_gpu_source.h.in
    ${CMAKE_CURRENT_BINARY_DIR}/generated/matmul_v4_rc_rowleaf_gpu_source.h
    @ONLY
  )
  file(READ ${BTX_RC_FP3_LDE_METAL_SOURCE}
       BTX_RC_FP3_LDE_METAL_SOURCE_TEXT)
  configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/metal/matmul_v4_rc_fp3_lde_gpu_source.h.in
    ${CMAKE_CURRENT_BINARY_DIR}/generated/matmul_v4_rc_fp3_lde_gpu_source.h
    @ONLY
  )
  file(READ ${BTX_LT_TENSOR_METAL_SOURCE}
       BTX_LT_TENSOR_METAL_SOURCE_TEXT)
  configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/metal/matmul_v4_lt_tensor_gemm_source.h.in
    ${CMAKE_CURRENT_BINARY_DIR}/generated/matmul_v4_lt_tensor_gemm_source.h
    @ONLY
  )
  target_include_directories(btx_matmul_backend PRIVATE
    ${CMAKE_CURRENT_BINARY_DIR}/generated
  )
  target_compile_options(btx_matmul_backend PRIVATE
    $<$<COMPILE_LANGUAGE:OBJCXX>:-fobjc-arc>
  )
  target_sources(btx_matmul_backend PRIVATE
    metal/matmul_accel.mm
    metal/matmul_v4_accel.mm
    # Enabled Metal builds need the BMX4-C implementation alongside v4.
    # Disabled builds select metal/matmul_v4_bmx4_accel_stub.cpp below.
    metal/matmul_v4_bmx4_accel.mm
    # MatMul v4.4 ENC-DR-LT ("MatExpand") Metal backend: exact integer MSL
    # GEMM kernels (int8xint8->int32 and int32xint8->int32) self-tested against
    # matmul::v4::lt::ExactGemm* and injected into WindowSketchMinerLT via
    # ExactGemmBackend (see matmul_v4_lt_accel.h/.mm).
    metal/matmul_v4_lt_accel.mm
    metal/matmul_v4_lt_tensor_gemm.mm
    # ENC_RC Ozaki ExactPanels on Metal (simdgroup / MPP TensorOps + ALU).
    metal/matmul_v4_rc_ozaki_accel.mm
    # Stage-3 recursive prover: exact Poseidon2-Goldilocks row-leaf sponge.
    # Implements the same BtxGpuRowLeaf* ABI as the CUDA provider, retaining
    # the existing structured-proof audit and hard-failure policy.
    metal/matmul_v4_rc_rowleaf_gpu.mm
    # Stage-3 prover Fp3 NTT/LDE; CPU roots remain the protocol authority.
    metal/matmul_v4_rc_fp3_lde_gpu.mm
    metal/nonce_accel.mm
    metal/oracle_accel.mm
  )
  find_btx_apple_framework(BTX_FOUNDATION_FRAMEWORK Foundation)
  find_btx_apple_framework(BTX_IOKIT_FRAMEWORK IOKit)
  find_btx_apple_framework(BTX_METAL_FRAMEWORK Metal)
  option(BTX_MATMUL_METAL_PRECOMPILE_KERNELS "Precompile MatMul Metal kernels with xcrun metallib at build time" ON)
  option(BTX_MATMUL_METAL_EMBED_BUILD_PATHS "Embed build-tree .metallib paths into btx_matmul_backend (set OFF for signed release archives)" ON)
  find_program(BTX_XCRUN_EXECUTABLE xcrun)
  if(BTX_MATMUL_METAL_PRECOMPILE_KERNELS AND BTX_XCRUN_EXECUTABLE)
    # Pin language and deployment target. On a macOS 27 toolchain the default
    # language is Metal 4.1 and the default deployment target is the host OS;
    # macOS 26 refuses both. Portable kernels stay on Metal 3.0 and the same
    # macOS floor as the binary. TensorOps stay on Metal 4.0, whose OS floor
    # is 26.4.
    if(CMAKE_OSX_DEPLOYMENT_TARGET)
      set(BTX_METAL_MACOS_MIN "${CMAKE_OSX_DEPLOYMENT_TARGET}")
    else()
      set(BTX_METAL_MACOS_MIN "13.0")
    endif()
    set(BTX_METAL_PORTABLE_STD "metal3.0")
    set(BTX_METAL4_STD "metal4.0")
    set(BTX_METAL4_MACOS_MIN "26.4")
    # Probe the required compiler and linker before registering build-time
    # kernels. Finding xcrun alone does not provide these tools.
    set(BTX_METAL4_PROBE_SRC "${CMAKE_CURRENT_BINARY_DIR}/btx_metal4_probe.metal")
    file(WRITE "${BTX_METAL4_PROBE_SRC}" "kernel void btx_metal4_probe(device int* d [[buffer(0)]]) { d[0] = 1; }\n")
    set(BTX_METAL_PROBE_AIR "${CMAKE_CURRENT_BINARY_DIR}/btx_metal_basic_probe.air")
    set(BTX_METAL_PROBE_LIB "${CMAKE_CURRENT_BINARY_DIR}/btx_metal_basic_probe.metallib")
    file(REMOVE "${BTX_METAL_PROBE_AIR}" "${BTX_METAL_PROBE_LIB}")
    set(BTX_METAL_PROBE_STAGE "basic Metal compilation")
    set(BTX_METAL_PROBE_OUTPUT "${BTX_METAL_PROBE_AIR}")
    execute_process(
      COMMAND "${BTX_XCRUN_EXECUTABLE}" -sdk macosx metal -std=${BTX_METAL_PORTABLE_STD} -mmacosx-version-min=${BTX_METAL_MACOS_MIN} -c "${BTX_METAL4_PROBE_SRC}" -o "${BTX_METAL_PROBE_AIR}"
      RESULT_VARIABLE BTX_METAL_PROBE_RESULT
      OUTPUT_VARIABLE BTX_METAL_PROBE_STDOUT
      ERROR_VARIABLE BTX_METAL_PROBE_STDERR
      TIMEOUT 30
    )
    if("${BTX_METAL_PROBE_RESULT}" STREQUAL "0" AND EXISTS "${BTX_METAL_PROBE_AIR}")
      set(BTX_METAL_PROBE_STAGE "metallib linking")
      set(BTX_METAL_PROBE_OUTPUT "${BTX_METAL_PROBE_LIB}")
      execute_process(
        COMMAND "${BTX_XCRUN_EXECUTABLE}" -sdk macosx metallib "${BTX_METAL_PROBE_AIR}" -o "${BTX_METAL_PROBE_LIB}"
        RESULT_VARIABLE BTX_METAL_PROBE_RESULT
        OUTPUT_VARIABLE BTX_METAL_PROBE_STDOUT
        ERROR_VARIABLE BTX_METAL_PROBE_STDERR
        TIMEOUT 30
      )
    endif()
    if(NOT "${BTX_METAL_PROBE_RESULT}" STREQUAL "0" OR NOT EXISTS "${BTX_METAL_PROBE_OUTPUT}")
      string(SUBSTRING "${BTX_METAL_PROBE_STDOUT}${BTX_METAL_PROBE_STDERR}" 0 2048 BTX_METAL_PROBE_DIAGNOSTIC)
      message(FATAL_ERROR
        "Metal kernel precompilation is ON, but ${BTX_METAL_PROBE_STAGE} failed "
        "(result: ${BTX_METAL_PROBE_RESULT}; expected output: ${BTX_METAL_PROBE_OUTPUT}).\n"
        "Tool diagnostic (first 2048 characters): ${BTX_METAL_PROBE_DIAGNOSTIC}\n"
        "See doc/build-osx.md for Xcode/Metal toolchain setup, or explicitly select "
        "-DBTX_MATMUL_METAL_PRECOMPILE_KERNELS=OFF to compile kernels at runtime "
        "(requires the runtime Metal compiler service).")
    endif()
    set(BTX_MATMUL_METAL_SOURCE ${CMAKE_CURRENT_SOURCE_DIR}/metal/matmul_accel_kernels.metal)
    set(BTX_MATMUL_METAL_AIR ${CMAKE_CURRENT_BINARY_DIR}/matmul_accel_kernels.air)
    set(BTX_MATMUL_METALLIB ${CMAKE_CURRENT_BINARY_DIR}/matmul_accel_kernels.metallib)
    set(BTX_ORACLE_METAL_SOURCE ${CMAKE_CURRENT_SOURCE_DIR}/metal/oracle_accel_kernels.metal)
    set(BTX_ORACLE_METAL_AIR ${CMAKE_CURRENT_BINARY_DIR}/oracle_accel_kernels.air)
    set(BTX_ORACLE_METALLIB ${CMAKE_CURRENT_BINARY_DIR}/oracle_accel_kernels.metallib)
    set(BTX_MATMUL_V4_METAL_SOURCE ${CMAKE_CURRENT_SOURCE_DIR}/metal/matmul_v4_accel_kernels.metal)
    set(BTX_MATMUL_V4_METAL_AIR ${CMAKE_CURRENT_BINARY_DIR}/matmul_v4_accel_kernels.air)
    set(BTX_MATMUL_V4_METALLIB ${CMAKE_CURRENT_BINARY_DIR}/matmul_v4_accel_kernels.metallib)
    set(BTX_MATMUL_V4_BMX4_METAL_SOURCE ${CMAKE_CURRENT_SOURCE_DIR}/metal/matmul_v4_bmx4_accel_kernels.metal)
    set(BTX_MATMUL_V4_BMX4_METAL_AIR ${CMAKE_CURRENT_BINARY_DIR}/matmul_v4_bmx4_accel_kernels.air)
    set(BTX_MATMUL_V4_BMX4_METALLIB ${CMAKE_CURRENT_BINARY_DIR}/matmul_v4_bmx4_accel_kernels.metallib)
    set(BTX_RC_ROWLEAF_METAL_AIR ${CMAKE_CURRENT_BINARY_DIR}/matmul_v4_rc_rowleaf_gpu_kernels.air)
    set(BTX_RC_ROWLEAF_METALLIB ${CMAKE_CURRENT_BINARY_DIR}/matmul_v4_rc_rowleaf_gpu_kernels.metallib)
    set(BTX_RC_FP3_LDE_METAL_AIR ${CMAKE_CURRENT_BINARY_DIR}/matmul_v4_rc_fp3_lde_gpu.air)
    set(BTX_RC_FP3_LDE_METALLIB ${CMAKE_CURRENT_BINARY_DIR}/matmul_v4_rc_fp3_lde_gpu.metallib)
    add_custom_command(
      OUTPUT ${BTX_MATMUL_METALLIB}
      COMMAND ${BTX_XCRUN_EXECUTABLE} -sdk macosx metal -std=${BTX_METAL_PORTABLE_STD} -mmacosx-version-min=${BTX_METAL_MACOS_MIN} -c ${BTX_MATMUL_METAL_SOURCE} -o ${BTX_MATMUL_METAL_AIR}
      COMMAND ${BTX_XCRUN_EXECUTABLE} -sdk macosx metallib ${BTX_MATMUL_METAL_AIR} -o ${BTX_MATMUL_METALLIB}
      DEPENDS ${BTX_MATMUL_METAL_SOURCE}
      COMMENT "Compiling prebuilt MatMul Metal kernels"
      VERBATIM
    )
    add_custom_command(
      OUTPUT ${BTX_ORACLE_METALLIB}
      COMMAND ${BTX_XCRUN_EXECUTABLE} -sdk macosx metal -std=${BTX_METAL_PORTABLE_STD} -mmacosx-version-min=${BTX_METAL_MACOS_MIN} -c ${BTX_ORACLE_METAL_SOURCE} -o ${BTX_ORACLE_METAL_AIR}
      COMMAND ${BTX_XCRUN_EXECUTABLE} -sdk macosx metallib ${BTX_ORACLE_METAL_AIR} -o ${BTX_ORACLE_METALLIB}
      DEPENDS ${BTX_ORACLE_METAL_SOURCE}
      COMMENT "Compiling prebuilt Metal oracle kernels"
      VERBATIM
    )
    # Portable ALU kernels stay on Metal 3.0 so the shipped metallib does not
    # require a Metal 4 toolchain or a macOS 27 deployment target. TensorOps
    # used to be runtime-compiled with metal4.0 (see matmul_v4_accel.mm); that
    # needs MTLCompilerService, which launchd/daemon btxd often cannot reach
    # (issue 51).
    add_custom_command(
      OUTPUT ${BTX_MATMUL_V4_METALLIB}
      COMMAND ${BTX_XCRUN_EXECUTABLE} -sdk macosx metal -std=${BTX_METAL_PORTABLE_STD} -mmacosx-version-min=${BTX_METAL_MACOS_MIN} -c ${BTX_MATMUL_V4_METAL_SOURCE} -o ${BTX_MATMUL_V4_METAL_AIR}
      COMMAND ${BTX_XCRUN_EXECUTABLE} -sdk macosx metallib ${BTX_MATMUL_V4_METAL_AIR} -o ${BTX_MATMUL_V4_METALLIB}
      DEPENDS ${BTX_MATMUL_V4_METAL_SOURCE}
      COMMENT "Compiling prebuilt MatMul v4 Metal kernels"
      VERBATIM
    )
    # BMX4-C (v4.2) kernels: same Metal 3.0 language and deployment target as
    # the v4 kernels; the Metal 4 tensor pipeline is a separate metallib.
    add_custom_command(
      OUTPUT ${BTX_MATMUL_V4_BMX4_METALLIB}
      COMMAND ${BTX_XCRUN_EXECUTABLE} -sdk macosx metal -std=${BTX_METAL_PORTABLE_STD} -mmacosx-version-min=${BTX_METAL_MACOS_MIN} -c ${BTX_MATMUL_V4_BMX4_METAL_SOURCE} -o ${BTX_MATMUL_V4_BMX4_METAL_AIR}
      COMMAND ${BTX_XCRUN_EXECUTABLE} -sdk macosx metallib ${BTX_MATMUL_V4_BMX4_METAL_AIR} -o ${BTX_MATMUL_V4_BMX4_METALLIB}
      DEPENDS ${BTX_MATMUL_V4_BMX4_METAL_SOURCE}
      COMMENT "Compiling prebuilt MatMul v4 BMX4-C Metal kernels"
      VERBATIM
    )
    add_custom_command(
      OUTPUT ${BTX_RC_ROWLEAF_METALLIB}
      COMMAND ${BTX_XCRUN_EXECUTABLE} -sdk macosx metal -std=${BTX_METAL_PORTABLE_STD} -mmacosx-version-min=${BTX_METAL_MACOS_MIN} -c
              ${BTX_RC_ROWLEAF_METAL_SOURCE} -o ${BTX_RC_ROWLEAF_METAL_AIR}
      COMMAND ${BTX_XCRUN_EXECUTABLE} -sdk macosx metallib
              ${BTX_RC_ROWLEAF_METAL_AIR} -o ${BTX_RC_ROWLEAF_METALLIB}
      DEPENDS ${BTX_RC_ROWLEAF_METAL_SOURCE}
      COMMENT "Compiling prebuilt Stage-3 row-leaf Metal kernels"
      VERBATIM
    )
    add_custom_command(
      OUTPUT ${BTX_RC_FP3_LDE_METALLIB}
      COMMAND ${BTX_XCRUN_EXECUTABLE} -sdk macosx metal -std=${BTX_METAL_PORTABLE_STD} -mmacosx-version-min=${BTX_METAL_MACOS_MIN} -c
              ${BTX_RC_FP3_LDE_METAL_SOURCE} -o ${BTX_RC_FP3_LDE_METAL_AIR}
      COMMAND ${BTX_XCRUN_EXECUTABLE} -sdk macosx metallib
              ${BTX_RC_FP3_LDE_METAL_AIR} -o ${BTX_RC_FP3_LDE_METALLIB}
      DEPENDS ${BTX_RC_FP3_LDE_METAL_SOURCE}
      COMMENT "Compiling prebuilt Stage-3 Fp3 LDE Metal kernels"
      VERBATIM
    )
    add_custom_target(btx_matmul_metallib DEPENDS ${BTX_MATMUL_METALLIB})
    add_custom_target(btx_oracle_metallib DEPENDS ${BTX_ORACLE_METALLIB})
    add_custom_target(btx_matmul_v4_metallib DEPENDS ${BTX_MATMUL_V4_METALLIB})
    add_custom_target(btx_matmul_v4_bmx4_metallib DEPENDS ${BTX_MATMUL_V4_BMX4_METALLIB})
    add_custom_target(btx_rc_rowleaf_metallib DEPENDS ${BTX_RC_ROWLEAF_METALLIB})
    add_custom_target(btx_rc_fp3_lde_metallib DEPENDS ${BTX_RC_FP3_LDE_METALLIB})
    # Issue 51: probe Metal 4 so TensorOps can be precompiled. A daemon cannot
    # always reach MTLCompilerService; newLibraryWithURL does not need it.
    execute_process(
      COMMAND "${BTX_XCRUN_EXECUTABLE}" -sdk macosx metal -std=${BTX_METAL4_STD} -mmacosx-version-min=${BTX_METAL4_MACOS_MIN} -c "${BTX_METAL4_PROBE_SRC}" -o "${CMAKE_CURRENT_BINARY_DIR}/btx_metal4_probe.air"
      RESULT_VARIABLE BTX_METAL4_COMPILER_RESULT
      ERROR_VARIABLE BTX_METAL4_COMPILER_ERROR
      OUTPUT_QUIET
    )
    set(BTX_METAL4_METALLIB_TARGETS)
    set(BTX_METAL4_COMPILE_DEFINITIONS)
    if(BTX_METAL4_COMPILER_RESULT EQUAL 0)
      message(STATUS "Precompiling Metal 4 TensorOps metallibs (issue 51; no runtime MTLCompilerService)")
      set(BTX_MATMUL_V4_METAL4_AIR ${CMAKE_CURRENT_BINARY_DIR}/matmul_v4_accel_kernels_metal4.air)
      set(BTX_MATMUL_V4_METAL4_METALLIB ${CMAKE_CURRENT_BINARY_DIR}/matmul_v4_accel_kernels_metal4.metallib)
      set(BTX_MATMUL_V4_BMX4_METAL4_AIR ${CMAKE_CURRENT_BINARY_DIR}/matmul_v4_bmx4_accel_kernels_metal4.air)
      set(BTX_MATMUL_V4_BMX4_METAL4_METALLIB ${CMAKE_CURRENT_BINARY_DIR}/matmul_v4_bmx4_accel_kernels_metal4.metallib)
      set(BTX_LT_TENSOR_METAL_AIR ${CMAKE_CURRENT_BINARY_DIR}/matmul_v4_lt_tensor_gemm.air)
      set(BTX_LT_TENSOR_METALLIB ${CMAKE_CURRENT_BINARY_DIR}/matmul_v4_lt_tensor_gemm.metallib)
      add_custom_command(
        OUTPUT ${BTX_MATMUL_V4_METAL4_METALLIB}
        COMMAND ${BTX_XCRUN_EXECUTABLE} -sdk macosx metal -std=${BTX_METAL4_STD} -mmacosx-version-min=${BTX_METAL4_MACOS_MIN} -c ${BTX_MATMUL_V4_METAL_SOURCE} -o ${BTX_MATMUL_V4_METAL4_AIR}
        COMMAND ${BTX_XCRUN_EXECUTABLE} -sdk macosx metallib ${BTX_MATMUL_V4_METAL4_AIR} -o ${BTX_MATMUL_V4_METAL4_METALLIB}
        DEPENDS ${BTX_MATMUL_V4_METAL_SOURCE}
        COMMENT "Compiling prebuilt MatMul v4 Metal 4 TensorOps kernels"
        VERBATIM
      )
      add_custom_command(
        OUTPUT ${BTX_MATMUL_V4_BMX4_METAL4_METALLIB}
        COMMAND ${BTX_XCRUN_EXECUTABLE} -sdk macosx metal -std=${BTX_METAL4_STD} -mmacosx-version-min=${BTX_METAL4_MACOS_MIN} -c ${BTX_MATMUL_V4_BMX4_METAL_SOURCE} -o ${BTX_MATMUL_V4_BMX4_METAL4_AIR}
        COMMAND ${BTX_XCRUN_EXECUTABLE} -sdk macosx metallib ${BTX_MATMUL_V4_BMX4_METAL4_AIR} -o ${BTX_MATMUL_V4_BMX4_METAL4_METALLIB}
        DEPENDS ${BTX_MATMUL_V4_BMX4_METAL_SOURCE}
        COMMENT "Compiling prebuilt MatMul v4 BMX4-C Metal 4 TensorOps kernels"
        VERBATIM
      )
      add_custom_command(
        OUTPUT ${BTX_LT_TENSOR_METALLIB}
        COMMAND ${BTX_XCRUN_EXECUTABLE} -sdk macosx metal -std=${BTX_METAL4_STD} -mmacosx-version-min=${BTX_METAL4_MACOS_MIN} -c ${BTX_LT_TENSOR_METAL_SOURCE} -o ${BTX_LT_TENSOR_METAL_AIR}
        COMMAND ${BTX_XCRUN_EXECUTABLE} -sdk macosx metallib ${BTX_LT_TENSOR_METAL_AIR} -o ${BTX_LT_TENSOR_METALLIB}
        DEPENDS ${BTX_LT_TENSOR_METAL_SOURCE}
        COMMENT "Compiling prebuilt LT ExactGemm TensorOps kernels"
        VERBATIM
      )
      add_custom_target(btx_matmul_v4_metal4_metallib DEPENDS ${BTX_MATMUL_V4_METAL4_METALLIB})
      add_custom_target(btx_matmul_v4_bmx4_metal4_metallib DEPENDS ${BTX_MATMUL_V4_BMX4_METAL4_METALLIB})
      add_custom_target(btx_lt_tensor_metallib DEPENDS ${BTX_LT_TENSOR_METALLIB})
      list(APPEND BTX_METAL4_METALLIB_TARGETS
        btx_matmul_v4_metal4_metallib
        btx_matmul_v4_bmx4_metal4_metallib
        btx_lt_tensor_metallib)
      list(APPEND BTX_METAL4_COMPILE_DEFINITIONS
        BTX_MATMUL_V4_METAL4_METALLIB_PATH=\"${BTX_MATMUL_V4_METAL4_METALLIB}\"
        BTX_MATMUL_V4_BMX4_METAL4_METALLIB_PATH=\"${BTX_MATMUL_V4_BMX4_METAL4_METALLIB}\"
        BTX_MATMUL_V4_LT_TENSOR_METALLIB_PATH=\"${BTX_LT_TENSOR_METALLIB}\")
    else()
      message(STATUS "Metal 4 compiler unavailable; TensorOps stays runtime-compiled (${BTX_METAL4_COMPILER_ERROR})")
    endif()
    add_dependencies(btx_matmul_backend btx_matmul_metallib btx_oracle_metallib btx_matmul_v4_metallib btx_matmul_v4_bmx4_metallib btx_rc_rowleaf_metallib btx_rc_fp3_lde_metallib ${BTX_METAL4_METALLIB_TARGETS})
    if(BTX_MATMUL_METAL_EMBED_BUILD_PATHS)
      target_compile_definitions(btx_matmul_backend PRIVATE
        BTX_MATMUL_METALLIB_PATH=\"${BTX_MATMUL_METALLIB}\"
        BTX_ORACLE_METALLIB_PATH=\"${BTX_ORACLE_METALLIB}\"
        BTX_MATMUL_V4_METALLIB_PATH=\"${BTX_MATMUL_V4_METALLIB}\"
        BTX_MATMUL_V4_BMX4_METALLIB_PATH=\"${BTX_MATMUL_V4_BMX4_METALLIB}\"
        BTX_RC_ROWLEAF_METALLIB_PATH=\"${BTX_RC_ROWLEAF_METALLIB}\"
        BTX_RC_FP3_LDE_METALLIB_PATH=\"${BTX_RC_FP3_LDE_METALLIB}\"
        ${BTX_METAL4_COMPILE_DEFINITIONS}
      )
    endif()
  else()
    if(BTX_MATMUL_METAL_PRECOMPILE_KERNELS)
      message(STATUS "xcrun not found; MatMul Metal backend will compile inline kernels at runtime")
    else()
      message(STATUS "BTX_MATMUL_METAL_PRECOMPILE_KERNELS=OFF; MatMul Metal backend will compile inline kernels at runtime")
    endif()
  endif()
  # PUBLIC so the define propagates through bitcoin_common (which PUBLIC-links
  # btx_matmul_backend) to consumers -- in particular the backend-determinism
  # test TU (src/test/matmul_v4_backend_determinism_tests.cpp) compiled into
  # test_btx, which #if-guards its Metal determinism row on BTX_ENABLE_METAL.
  # PRIVATE would silently compile that row out of the test even in a Metal build.
  target_compile_definitions(btx_matmul_backend PUBLIC BTX_ENABLE_METAL=1)
  target_link_libraries(btx_matmul_backend PRIVATE
    ${BTX_FOUNDATION_FRAMEWORK}
    ${BTX_IOKIT_FRAMEWORK}
    ${BTX_METAL_FRAMEWORK}
  )
else()
  target_sources(btx_matmul_backend PRIVATE
    metal/matmul_accel_stub.cpp
    metal/matmul_v4_accel_stub.cpp
    metal/matmul_v4_bmx4_accel_stub.cpp
    metal/matmul_v4_lt_accel_stub.cpp
    metal/matmul_v4_rc_fp3_lde_gpu_stub.cpp
    # Host / non-Darwin: unit-byte-exact RC Ozaki reference + HARD BLOCKER latch.
    metal/matmul_v4_rc_ozaki_accel.cpp
    metal/nonce_accel_stub.cpp
    metal/oracle_accel_stub.cpp
  )
endif()
if(BTX_ENABLE_CUDA_EXPERIMENTAL)
  target_sources(btx_matmul_backend PRIVATE
    cuda/cuda_context.cpp
    cuda/matmul_accel.cu
    cuda/oracle_accel.cu
    cuda/matmul_v4_accel.cu
    # External review (vanities): the BMX4-C (v4.2) device backend source was
    # never listed, so the v4.2 accelerated path never linked. Wire it in so the
    # profile is dispatchable (it falls back to the INT8 path on NVIDIA, where the
    # MXFP4 native GEMM is currently unserved by cuBLASLt -- see the round-2
    # remediation doc). Compile-verified only on real CUDA toolchains.
    cuda/matmul_v4_bmx4_accel.cu
    cuda/matmul_v4_lt_accel.cu
    # Host-side cuBLASLt block-scale orchestration. This TU contains no
    # architecture-specific PTX, so it intentionally follows the target's
    # normal CUDA_ARCHITECTURES list (plain 100/120 is sufficient). Native
    # API availability is gated in-source by CUDART_VERSION >= 12080; actual
    # MX qualification remains a runtime, oracle-checked operation.
    cuda/matmul_v4_lt_mx_native.cu
    cuda/matmul_v4_lt_tensor_gemm.cu
    # ENC_RC Amendment 1.B — Ozaki MXFP4 (SM120_MMA / SM100_CUBLASLT) + ExactPanels.
    # Replaces cuda/matmul_v4_rc_mx_ozaki_native_link.cpp (not added when CUDA ON).
    # Plain BTX_CUDA_ARCHITECTURES=120 / Guix 120-real;120-virtual: this TU must
    # compile with native block_scale MMA compiled OUT (Agent A). Feature-
    # qualified SM120_MMA lives in a SEPARATE object target when
    # BTX_CUDA_SM120_MXFP4_NATIVE=ON (see cmake/BTXCudaSm120a.cmake) —
    # never put 120a into CMAKE_CUDA_ARCHITECTURES.
    cuda/matmul_v4_rc_mx_ozaki_native.cu
    # ENC_RC datacenter episode arena (cudaMallocAsync + Graphs scaffold).
    # Replaces cuda/matmul_v4_rc_episode_context_link.cpp when CUDA ON.
    cuda/matmul_v4_rc_episode_context.cu
    # PR-89 GPU splice #1: Poseidon2 row-leaf sponge for the recursion prover
    # (BTX_GPU_ROWLEAF env gate in matmul_v4_rc_fri_ext3_alg.cpp).
    cuda/matmul_v4_rc_rowleaf_gpu.cu
    # Stage-3 Fp3 NTT/LDE (BTX_GPU_LDE); provider-neutral BtxGpuFp3Lde* ABI.
    cuda/matmul_v4_rc_fp3_lde_gpu.cu
    # ENC_RC ExactReplay CUDA resident accelerator (Phase-1/2 IMMA + device ExtractMX).
    # ExactGemmBackend Launch* ABI mirrors Metal LaunchRcExactReplay*.
    cuda/matmul_v4_rc_exact_replay_cuda.cu
  )
  # PUBLIC so bitcoin_common consumers of BtxGpuFp3Lde* can see the CUDA
  # provider is the linked implementation (Metal mm guards on the same define).
  target_compile_definitions(btx_matmul_backend PUBLIC BTX_CUDA_FP3_LDE_PROVIDER=1)
  if(BTX_BMX4C_CUTLASS_MXFP4 OR BTX_BUILD_LT_CUTLASS_MXFP4)
    set(_btx_cutlass_inc "")
    if(BTX_CUTLASS_INCLUDE_DIR AND EXISTS "${BTX_CUTLASS_INCLUDE_DIR}/cutlass/cutlass.h")
      set(_btx_cutlass_inc "${BTX_CUTLASS_INCLUDE_DIR}")
    elseif(DEFINED CUTLASS_PATH AND EXISTS "${CUTLASS_PATH}/include/cutlass/cutlass.h")
      set(_btx_cutlass_inc "${CUTLASS_PATH}/include")
    elseif(EXISTS "/usr/local/cutlass/include/cutlass/cutlass.h")
      set(_btx_cutlass_inc "/usr/local/cutlass/include")
    endif()
    if(_btx_cutlass_inc)
      target_include_directories(btx_matmul_backend PRIVATE "${_btx_cutlass_inc}")
      target_compile_definitions(btx_matmul_backend PRIVATE BTX_BMX4C_CUTLASS_HEADERS=1)
      message(STATUS "CUTLASS MXFP4 headers at ${_btx_cutlass_inc} (BMX4C=${BTX_BMX4C_CUTLASS_MXFP4} LT=${BTX_BUILD_LT_CUTLASS_MXFP4})")
    else()
      message(WARNING "CUTLASS MXFP4 option(s) ON but headers not found; tensor TUs fail-closed")
    endif()
  endif()
  if(BTX_BMX4C_CUTLASS_MXFP4)
    target_sources(btx_matmul_backend PRIVATE cuda/matmul_v4_bmx4_cutlass_mxfp4.cu)
    target_compile_definitions(btx_matmul_backend PRIVATE BTX_BMX4C_CUTLASS_MXFP4=1)
  endif()
  if(BTX_BUILD_LT_CUTLASS_MXFP4)
    target_sources(btx_matmul_backend PRIVATE cuda/matmul_v4_lt_cutlass_mxfp4.cu)
    target_compile_definitions(btx_matmul_backend PRIVATE BTX_LT_CUTLASS_MXFP4=1)
  endif()
  # PUBLIC so the define propagates to every consumer of btx_matmul_backend.
  # This subsumes the eligibility-classifier fix: CudaEligibility() lives in
  # matmul/backend_capabilities_v4.cpp, compiled into bitcoin_common (not
  # btx_matmul_backend); without the define visible there it takes the
  # #else -> DisabledByBuild() branch and the whole measurement run silently times
  # the CPU stub while reporting `compiled=no reason=disabled_by_build` -- so every
  # GPU number an operator would submit is really a CPU number unless they catch
  # that line. It also reaches the backend-determinism test TU compiled into
  # test_btx, whose CUDA determinism row #if-guards on BTX_ENABLE_CUDA_EXPERIMENTAL.
  # bitcoin_common PUBLIC-links btx_matmul_backend, so the INTERFACE define flows
  # transitively to bitcoin_common and on to test_btx.
  target_compile_definitions(btx_matmul_backend PUBLIC BTX_ENABLE_CUDA_EXPERIMENTAL=1)
  if(BTX_CUDA_RUNTIME_LIBRARY STREQUAL "Static")
    target_link_libraries(btx_matmul_backend PRIVATE CUDA::cudart_static)
  else()
    target_link_libraries(btx_matmul_backend PRIVATE CUDA::cudart)
  endif()
  # cuBLASLt provides the exact INT8->INT32 (CUDA_R_8I -> CUDA_R_32I,
  # CUBLAS_COMPUTE_32I) tensor-core GEMMs used by the MatMul v4 backend.
  target_link_libraries(btx_matmul_backend PRIVATE CUDA::cublasLt)
  # matmul_v4_accel.cu reuses the exact CPU derivation / serialization / digest
  # routines (matmul::v4::*, defined in bitcoin_common) to guarantee bit-exact
  # operands and digest. Both are STATIC libraries and bitcoin_common already
  # links btx_matmul_backend PUBLIC, so this closes a static-library cycle;
  # CMake resolves it with a linker group (cyclic deps among STATIC libs are
  # supported). If a cycle-free layout is preferred, move the ComputeDigestAccel
  # host orchestration into a bitcoin_common .cpp that calls a device-only entry.
  target_link_libraries(btx_matmul_backend PRIVATE bitcoin_common)
  set_target_properties(btx_matmul_backend PROPERTIES
    CUDA_ARCHITECTURES "${BTX_CUDA_ARCHITECTURES}"
    CUDA_RUNTIME_LIBRARY "${BTX_CUDA_RUNTIME_LIBRARY}"
    CUDA_STANDARD 20
    CUDA_STANDARD_REQUIRED ON
  )
  if(BTX_CUDA_SM120_MXFP4_NATIVE)
    # Dedicated OBJECT lib: CUDA_ARCHITECTURES cleared; explicit
    # -gencode=arch=compute_120a,code=sm_120a on Agent A marker TU
    # cuda/matmul_v4_rc_mx_ozaki_native_sm120a.cu (RcOzakiMxfp4Sm120aKernelLinked=true).
    btx_cuda_add_sm120a_mxfp4_native_object(btx_matmul_backend)
    # The block-scaled MMA body lives in matmul_v4_rc_mx_ozaki_native.cu under
    # __CUDA_ARCH_SPECIFIC__==1200. Plain BTX_CUDA_ARCHITECTURES=120 never
    # defines SPECIFIC, so also attach an sm_120a fatbin slice to that TU only
    # (do not put 120a into CMAKE_CUDA_ARCHITECTURES for the whole target).
    set_property(SOURCE cuda/matmul_v4_rc_mx_ozaki_native.cu APPEND PROPERTY
      COMPILE_OPTIONS ${BTX_CUDA_SM120A_GENCODE_COMPILE_OPTION}
    )
  endif()
  if(BTX_CUDA_SM100_NATIVE)
    # Datacenter B200 native tcgen05 MXFP4 (SEPARATE ISA/latch from sm_120a).
    # Dedicated OBJECT lib with explicit -gencode=arch=compute_100a,code=sm_100a
    # on Agent A marker TU cuda/matmul_v4_rc_mx_ozaki_native_sm100.cu
    # (RcOzakiMxfp4Sm100NativeLinked=true). See cmake/BTXCudaSm100.cmake.
    btx_cuda_add_sm100a_mxfp4_native_object(btx_matmul_backend)
    # The tcgen05 MMA body lives in matmul_v4_rc_mx_ozaki_native.cu under
    # __CUDA_ARCH_SPECIFIC__==1000. Plain BTX_CUDA_ARCHITECTURES never defines
    # SPECIFIC, so also attach an sm_100a fatbin slice to that TU only (do not put
    # 100a into CMAKE_CUDA_ARCHITECTURES for the whole target). This composes with
    # the sm_120a slice above — both feature-qualified slices may coexist.
    set_property(SOURCE cuda/matmul_v4_rc_mx_ozaki_native.cu APPEND PROPERTY
      COMPILE_OPTIONS ${BTX_CUDA_SM100A_GENCODE_COMPILE_OPTION}
    )
  endif()
else()
  target_sources(btx_matmul_backend PRIVATE
    cuda/matmul_accel_stub.cpp
    cuda/oracle_accel_stub.cpp
    cuda/matmul_v4_accel_stub.cpp
    cuda/matmul_v4_bmx4_accel_stub.cpp
    cuda/matmul_v4_lt_accel_stub.cpp
  )
  if(NOT (APPLE AND BTX_ENABLE_METAL))
    target_sources(btx_matmul_backend PRIVATE
      cuda/matmul_v4_rc_rowleaf_gpu_stub.cpp
      cuda/matmul_v4_rc_fp3_lde_gpu_stub.cpp
    )
  endif()
  target_sources(btx_matmul_backend PRIVATE
    cuda/matmul_v4_rc_exact_replay_cuda_stub.cpp
  )
endif()
if(BTX_ENABLE_HIP)
  # --- D2: isolate hip::device from g++ TUs ---------------------------------
  # Debian hip-config-amd.cmake adds `-x hip` to hip::device INTERFACE flags.
  # Linking hip::device into btx_matmul_backend would poison every g++ C++ TU
  # on that target (stubs, bitcoin_common consumers, tests). Keep ALL .hip
  # sources on a clang-only static lib; link hip::device ONLY there (PRIVATE).
  # Public ABI headers in src/hip/*.h stay free of HIP includes for non-HIP
  # consumers (stubs unchanged when BTX_ENABLE_HIP=OFF).
  add_library(btx_hip_device STATIC EXCLUDE_FROM_ALL
    hip/matmul_v4_accel.hip
    # External review (P1.5): the BMX4-C (v4.2) HIP device backend source was
    # never listed, so the strong matmul_v4::hip::ComputeDigestsBMX4CAccel never
    # linked and the profile fell back to the (weak) stub on ROCm.
    hip/matmul_v4_bmx4_accel.hip
    # MatMul v4.4 ENC-DR-LT ("MatExpand") HIP backend: self-tested device GEMM
    # kernels (int8xint8->int32 and int32xint8->int32) injected into
    # WindowSketchMinerLT via ExactGemmBackend (see matmul_v4_lt_accel.h/.hip).
    hip/matmul_v4_lt_accel.hip
    hip/matmul_v4_lt_tensor_gemm.hip
    # Native MXFP4/MXFP8 hipBLASLt block-scale attempt + self-qual (fail-closed
    # until oracle-identical on gfx950 with toolkit MX enums).
    hip/matmul_v4_lt_mx_native.hip
    # ENC_RC Ozaki HIP MXFP4 (opA=T opB=N VEC32) — latch pending gfx950.
    hip/matmul_v4_rc_mx_ozaki_native.hip
  )
  set_source_files_properties(
    hip/matmul_v4_accel.hip
    hip/matmul_v4_bmx4_accel.hip
    hip/matmul_v4_lt_accel.hip
    hip/matmul_v4_lt_tensor_gemm.hip
    hip/matmul_v4_lt_mx_native.hip
    hip/matmul_v4_rc_mx_ozaki_native.hip
    PROPERTIES LANGUAGE HIP)
  # Amendment v3 §1.D D4: __HIP_PLATFORM_AMD__ must reach every TU that includes
  # HIP or shared device headers used by HIP. PUBLIC on btx_hip_device covers
  # the device lib; PUBLIC on btx_matmul_backend propagates to bitcoin_common
  # (e.g. backend_capabilities_v4.cpp includes hip_runtime.h under
  # BTX_ENABLE_HIP). Gated on BTX_ENABLE_HIP so non-HIP builds stay unpoisoned.
  target_compile_definitions(btx_hip_device PUBLIC __HIP_PLATFORM_AMD__=1)
  target_link_libraries(btx_hip_device PRIVATE core_interface hip::device)
  # Amendment v3 §1.D D3: hardening_interface (via core_interface) injects
  # -fcf-protection=full. That flag is host CET and breaks amdgcn device
  # compiles. Override for HIP language only; CXX host TUs keep full hardening.
  # (HIP-off builds never create this target, so the override is HIP-gated.)
  target_compile_options(btx_hip_device PRIVATE
    $<$<COMPILE_LANGUAGE:HIP>:-fcf-protection=none>)
  # PUBLIC so the define reaches the backend-determinism test TU (compiled into
  # test_btx), whose HIP determinism row #if-guards on BTX_ENABLE_HIP; PRIVATE
  # would silently drop that row even in a HIP build.
  target_compile_definitions(btx_matmul_backend PUBLIC BTX_ENABLE_HIP=1)
  target_compile_definitions(btx_matmul_backend PUBLIC __HIP_PLATFORM_AMD__=1)
  target_link_libraries(btx_matmul_backend PRIVATE btx_hip_device)
  # Optional hipBLASLt (preferred) and rocBLAS fallback for LT ExactGemm
  # MFMA-class s8×s8→s32. Discover them independently so an installed
  # hipBLASLt that declines a shape can fall through to rocBLAS I8II.
  # HINTS include /usr (+ lib suffixes) so Debian/Ubuntu ROCm packages work
  # without /opt/rocm; keep ENV ROCM_PATH / HIP_PATH /opt/rocm as well.
  find_path(BTX_HIPBLASLT_INCLUDE_DIR hipblaslt/hipblaslt.h
    HINTS ENV ROCM_PATH ENV HIP_PATH /usr /opt/rocm
    PATH_SUFFIXES include)
  find_library(BTX_HIPBLASLT_LIBRARY NAMES hipblaslt
    HINTS ENV ROCM_PATH ENV HIP_PATH /usr /usr/lib /opt/rocm
    PATH_SUFFIXES lib lib64 lib/x86_64-linux-gnu)
  if(BTX_HIPBLASLT_INCLUDE_DIR AND BTX_HIPBLASLT_LIBRARY)
    target_compile_definitions(btx_hip_device PRIVATE BTX_HAVE_HIPBLASLT=1)
    target_include_directories(btx_hip_device PRIVATE "${BTX_HIPBLASLT_INCLUDE_DIR}")
    target_link_libraries(btx_hip_device PRIVATE "${BTX_HIPBLASLT_LIBRARY}")
    message(STATUS "BTX HIP LT ExactGemm: hipBLASLt linked (MFMA path)")
    # MXFP4/MXFP8 enums are int constants, not macros — do not use defined(ENUM).
    # Mirror CUDA's CUDART_VERSION gate: probe whether the installed hipBLASLt
    # headers expose HIP_R_4F_E2M1 + VEC32 UE8M0 scale, then set BTX_HIP_MXFP4_TYPES.
    include(CheckCXXSourceCompiles)
    set(_btx_hip_mx_saved_includes "${CMAKE_REQUIRED_INCLUDES}")
    set(_btx_hip_mx_saved_flags "${CMAKE_REQUIRED_FLAGS}")
    set(CMAKE_REQUIRED_INCLUDES "${BTX_HIPBLASLT_INCLUDE_DIR}")
    # Prefer HIP language flags when available; otherwise plain CXX with includes.
    check_cxx_source_compiles("
      #include <hipblaslt/hipblaslt.h>
      int main() {
        hipDataType a = HIP_R_4F_E2M1;
        hipblasLtMatmulMatrixScale_t s = HIPBLASLT_MATMUL_MATRIX_SCALE_VEC32_UE8M0;
        (void)a; (void)s;
        return 0;
      }
    " BTX_HIPBLASLT_HAS_MXFP4_TYPES)
    set(CMAKE_REQUIRED_INCLUDES "${_btx_hip_mx_saved_includes}")
    set(CMAKE_REQUIRED_FLAGS "${_btx_hip_mx_saved_flags}")
    if(BTX_HIPBLASLT_HAS_MXFP4_TYPES)
      target_compile_definitions(btx_hip_device PRIVATE BTX_HIP_MXFP4_TYPES=1)
      message(STATUS "BTX HIP LT native MX: MXFP4 types present (BTX_HIP_MXFP4_TYPES=1)")
      check_cxx_source_compiles("
        #include <hipblaslt/hipblaslt.h>
        int main() {
          hipDataType a = HIP_R_8F_E4M3;
          hipblasLtMatmulMatrixScale_t s = HIPBLASLT_MATMUL_MATRIX_SCALE_VEC32_UE8M0;
          (void)a; (void)s;
          return 0;
        }
      " BTX_HIPBLASLT_HAS_MXFP8_TYPES)
      if(BTX_HIPBLASLT_HAS_MXFP8_TYPES)
        target_compile_definitions(btx_hip_device PRIVATE BTX_HIP_MXFP8_TYPES=1)
      endif()
      # Optional BLK32 EXT scale — probe separately; absence is fine.
      check_cxx_source_compiles("
        #include <hipblaslt/hipblaslt.h>
        int main() {
          hipblasLtMatmulMatrixScale_t s =
              HIPBLASLT_MATMUL_MATRIX_SCALE_BLK32_UE8M0_32_8_EXT;
          (void)s;
          return 0;
        }
      " BTX_HIPBLASLT_HAS_MXFP8_SCALE_BLK32_EXT)
      if(BTX_HIPBLASLT_HAS_MXFP8_SCALE_BLK32_EXT)
        target_compile_definitions(btx_hip_device PRIVATE BTX_HIP_MXFP8_SCALE_BLK32_EXT=1)
      endif()
    else()
      message(STATUS
        "BTX HIP LT native MX: toolkit lacks MXFP4 enums — fail-closed "
        "(no BTX_HIP_MXFP4_TYPES; #if defined(ENUM) is never used)")
    endif()
  endif()
  find_path(BTX_ROCBLAS_INCLUDE_DIR rocblas/rocblas.h
    HINTS ENV ROCM_PATH ENV HIP_PATH /usr /opt/rocm
    PATH_SUFFIXES include)
  find_library(BTX_ROCBLAS_LIBRARY NAMES rocblas
    HINTS ENV ROCM_PATH ENV HIP_PATH /usr /usr/lib /opt/rocm
    PATH_SUFFIXES lib lib64 lib/x86_64-linux-gnu)
  if(BTX_ROCBLAS_INCLUDE_DIR AND BTX_ROCBLAS_LIBRARY)
    target_compile_definitions(btx_hip_device PRIVATE BTX_HAVE_ROCBLAS=1)
    target_include_directories(btx_hip_device PRIVATE "${BTX_ROCBLAS_INCLUDE_DIR}")
    target_link_libraries(btx_hip_device PRIVATE "${BTX_ROCBLAS_LIBRARY}")
    message(STATUS "BTX HIP LT ExactGemm: rocBLAS linked (MFMA fallback)")
  endif()
  if(NOT (BTX_HIPBLASLT_INCLUDE_DIR AND BTX_HIPBLASLT_LIBRARY) AND
     NOT (BTX_ROCBLAS_INCLUDE_DIR AND BTX_ROCBLAS_LIBRARY))
    message(STATUS "BTX HIP LT ExactGemm: no hipBLASLt/rocBLAS — MFMA flag false; device ALU only")
  endif()
  # The HIP backend reuses the shared matmul::v4 host reference (operand
  # expansion, serialization, digest) from bitcoin_common so its output is
  # bit-identical to the CPU by construction. bitcoin_common PUBLIC-links
  # btx_matmul_backend → btx_hip_device, so this closes a STATIC cycle that
  # CMake resolves by repeating the archives at final link. The cycle only
  # exists when BTX_ENABLE_HIP=ON (the stub path stays self-contained).
  target_link_libraries(btx_hip_device PRIVATE bitcoin_common)
  set_target_properties(btx_hip_device PROPERTIES
    HIP_ARCHITECTURES "${BTX_HIP_ARCHITECTURES}"
    HIP_STANDARD 20
    HIP_STANDARD_REQUIRED ON
  )
else()
  target_sources(btx_matmul_backend PRIVATE
    hip/matmul_v4_accel_stub.cpp
    hip/matmul_v4_bmx4_accel_stub.cpp
    hip/matmul_v4_lt_accel_stub.cpp
    # Host pack unit-exact + HARD BLOCKER "requires gfx950 silicon".
    hip/matmul_v4_rc_mx_ozaki_native_stub.cpp
  )
endif()
if(BTX_ENABLE_ASCEND AND BTX_HAVE_CANN)
  target_sources(btx_matmul_backend PRIVATE
    ascend/matmul_v4_lt_accel.cpp
    ascend/matmul_v4_rc_accel.cpp
  )
  target_include_directories(btx_matmul_backend PRIVATE
    "${BTX_CANN_ROOT}/include"
  )
  set(_btx_cann_lib_dirs
    "${BTX_CANN_ROOT}/lib64"
    "${BTX_CANN_ROOT}/lib"
    "${BTX_CANN_ROOT}/aarch64-linux/lib64"
    "${BTX_CANN_ROOT}/x86_64-linux/lib64"
  )
  foreach(_d IN LISTS _btx_cann_lib_dirs)
    if(EXISTS "${_d}")
      target_link_directories(btx_matmul_backend PRIVATE "${_d}")
    endif()
  endforeach()
  target_compile_definitions(btx_matmul_backend PUBLIC BTX_ENABLE_ASCEND=1 BTX_HAVE_CANN=1)
  target_link_libraries(btx_matmul_backend PRIVATE ascendcl nnopbase)
  # CANN 8.5+ recommends the split libraries: QuantMatmulV5 is ops-nn while
  # Calculate/TransMatmulWeight are ops-math. Huawei explicitly says not to
  # reference generic libopapi and split libopapi_* in the same binary, so use
  # the split pair only when both are present and otherwise fall back wholly to
  # generic opapi. The deprecated ops_infer archive is not a CANN 9.x fallback.
  find_library(_btx_cann_opapi_nn opapi_nn
    PATHS ${_btx_cann_lib_dirs} NO_DEFAULT_PATH)
  find_library(_btx_cann_opapi_math opapi_math
    PATHS ${_btx_cann_lib_dirs} NO_DEFAULT_PATH)
  find_library(_btx_cann_opapi opapi
    PATHS ${_btx_cann_lib_dirs} NO_DEFAULT_PATH)
  if(_btx_cann_opapi_nn AND _btx_cann_opapi_math)
    target_link_libraries(btx_matmul_backend PRIVATE
      ${_btx_cann_opapi_nn} ${_btx_cann_opapi_math})
  elseif(_btx_cann_opapi)
    target_link_libraries(btx_matmul_backend PRIVATE ${_btx_cann_opapi})
  else()
    message(FATAL_ERROR
      "BTX_ENABLE_ASCEND=ON requires both libopapi_nn and libopapi_math, or generic libopapi")
  endif()
  target_link_libraries(btx_matmul_backend PRIVATE bitcoin_common)
else()
  target_sources(btx_matmul_backend PRIVATE
    ascend/matmul_v4_lt_accel_stub.cpp
    # Host reference + fail-closed Cube episode (deficit: requires CANN+Ascend).
    ascend/matmul_v4_rc_accel.cpp
  )
  if(BTX_ENABLE_ASCEND)
    target_compile_definitions(btx_matmul_backend PUBLIC BTX_ENABLE_ASCEND=1)
  endif()
endif()
target_link_libraries(btx_matmul_backend PRIVATE core_interface)
target_link_libraries(bitcoin_common PUBLIC btx_matmul_backend)

include(InstallBinaryComponent)

# bitcoin-* / bitcoind names in CMAKE_INSTALL_PREFIX collide with Bitcoin Core.
# Keep them off unless an operator explicitly opts in. Even then, never delete a
# real bitcoind; only replace a missing path or a symlink to a BTX binary.
option(BTX_INSTALL_BITCOIN_ALIASES
  "Install bitcoin-* / bitcoind name aliases into CMAKE_INSTALL_PREFIX (default OFF). UNIX install still refuses to replace a regular file."
  OFF)
if(BTX_INSTALL_BITCOIN_ALIASES)
  message(STATUS "BTX_INSTALL_BITCOIN_ALIASES=ON: UNIX bitcoin-* install symlinks are enabled (never replacing a real bitcoind)")
endif()

# Build-tree aliases for canonical BTX binaries. Install of bitcoin-* names is
# gated by BTX_INSTALL_BITCOIN_ALIASES (default OFF).
function(add_legacy_binary_alias target_name legacy_binary)
  get_target_property(canonical_binary ${target_name} OUTPUT_NAME)
  if(NOT canonical_binary)
    set(canonical_binary ${target_name})
  endif()

  # UNIX build-tree symlink only (does not touch CMAKE_INSTALL_PREFIX).
  # Windows POST_BUILD copy to bitcoind.exe is skipped: that name belongs to Core.
  if(NOT WIN32)
    add_custom_command(
      TARGET ${target_name} POST_BUILD
      COMMAND ${CMAKE_COMMAND} -E rm -f
        $<TARGET_FILE_DIR:${target_name}>/${legacy_binary}
      COMMAND ${CMAKE_COMMAND} -E create_symlink
        ${canonical_binary}
        $<TARGET_FILE_DIR:${target_name}>/${legacy_binary}
      VERBATIM
    )
  endif()

  if(NOT BTX_INSTALL_BITCOIN_ALIASES)
    return()
  endif()

  if(WIN32)
    message(STATUS
      "BTX_INSTALL_BITCOIN_ALIASES=ON does not install ${legacy_binary}${CMAKE_EXECUTABLE_SUFFIX} on Windows (would replace Bitcoin Core).")
    return()
  endif()

  # UNIX install: never rm a regular file named bitcoind / bitcoin-*.
  # Replace only if the path is missing or is already a symlink to a BTX binary.
  install(CODE "
    set(_alias \"\$ENV{DESTDIR}${CMAKE_INSTALL_PREFIX}/${CMAKE_INSTALL_BINDIR}/${legacy_binary}\")
    set(_canonical \"${canonical_binary}\")
    set(_replace TRUE)
    if(IS_SYMLINK \"\${_alias}\")
      file(READ_SYMLINK \"\${_alias}\" _target)
      cmake_path(GET _target FILENAME _target_name)
      set(_btx_names
        btxd btx-cli btx-tx btx-util btx-wallet btx-node
        btx-gui btx-qt test_btx bench_btx)
      list(FIND _btx_names \"\${_target_name}\" _idx)
      if(_idx EQUAL -1 AND NOT _target_name MATCHES \"^btx\")
        set(_replace FALSE)
        message(WARNING
          \"Not replacing \${_alias}: symlink target '\${_target}' is not a BTX binary\")
      endif()
    elseif(EXISTS \"\${_alias}\")
      set(_replace FALSE)
      message(WARNING
        \"Not replacing \${_alias}: existing path is not a BTX symlink (refusing to delete a real ${legacy_binary})\")
    endif()
    if(_replace)
      execute_process(COMMAND \"${CMAKE_COMMAND}\" -E rm -f \"\${_alias}\")
      execute_process(COMMAND \"${CMAKE_COMMAND}\" -E create_symlink \"\${_canonical}\" \"\${_alias}\")
    endif()
  ")
endfunction()

# Provide backward-compatible legacy CMake build targets.
# Example: `cmake --build build --target bitcoind` builds canonical target `btxd`.
function(add_legacy_target_alias alias_name target_name)
  if(TARGET ${target_name} AND NOT TARGET ${alias_name})
    add_custom_target(${alias_name} DEPENDS ${target_name})
  endif()
endfunction()

function(target_link_btx_linux_archive_group target)
  # MinGW ld is single-pass, same as GNU ld on Linux. The static archives
  # refer to each other, so they have to be scanned as a group.
  if((UNIX AND NOT APPLE) OR MINGW)
    target_link_libraries(${target}
      -Wl,--start-group
      ${ARGN}
      -Wl,--end-group
    )
    # WITH_ZMQ + gcc-13: do NOT "fix" this with -lstdc++ and do not strip
    # the flag below as redundant with the implicit C++ runtime.
    #
    # Ubuntu libzmq.so DT_NEEDED libnorm.so.1, which wants
    # __cxa_call_terminate@CXXABI_1.3.15. That versioned symbol lives in
    # the distro libstdc++.so.6.0.35. g++-13's -lstdc++ resolves to
    # /usr/lib/gcc/x86_64-linux-gnu/13/libstdc++.so (SONAME still
    # libstdc++.so.6) which does not export CXXABI_1.3.15.
    # external_lib_interface adds -Wl,--no-undefined, so ld then fails
    # the btxd link even though runtime ldd already loads the distro
    # libstdc++. A second distro .so.6 on the command line is dropped
    # (duplicate SONAME); --as-needed drops it too. The durable lever is
    # to not require DSO-internal undefs to resolve at our exe link.
    if(WITH_ZMQ AND UNIX AND NOT APPLE)
      target_link_options(${target} PRIVATE
        -Wl,--unresolved-symbols=ignore-in-shared-libs)
    endif()
  else()
    target_link_libraries(${target} ${ARGN})
  endif()
endfunction()

# One archive for commercial/book.cpp. bitcoin_node, bitcoin_modelnet, and
# btx_computenet all call Book. Do not compile that file into a second
# archive: btxd's --start-group would extract both book.o copies.
# Listed in the group so modelnet tools and btxd resolve Book inside it.
add_library(btx_commercial STATIC EXCLUDE_FROM_ALL
  commercial/book.cpp
)
target_link_libraries(btx_commercial
  PRIVATE
    core_interface
)

set(BTX_BASE_ARCHIVES
  bitcoin_common
  bitcoin_shielded
  bitcoin_db
  univalue
  btx_matmul_backend
  bitcoin_consensus
  bitcoin_util
  bitcoin_clientversion
  bitcoinpqc
  secp256k1
  bitcoin_crypto
  leveldb
  crc32c
  btx_commercial
)
# D2: HIP device archive participates in the static cycle group when enabled
# (btx_hip_device ↔ bitcoin_common via btx_matmul_backend).
if(BTX_ENABLE_HIP AND TARGET btx_hip_device)
  list(APPEND BTX_BASE_ARCHIVES btx_hip_device)
endif()

set(BTX_NODE_ARCHIVES
  bitcoin_node
  ${BTX_BASE_ARCHIVES}
)

if(WITH_MODELNET)
  find_package(OpenSSL REQUIRED)
  if(OPENSSL_VERSION VERSION_LESS 3.5)
    message(FATAL_ERROR
      "WITH_MODELNET requires OpenSSL 3.5+ with ML-KEM-768 / ML-DSA-44 "
      "(found ${OPENSSL_VERSION}). Set OPENSSL_ROOT_DIR to an OpenSSL 3.5+ "
      "prefix (Homebrew: brew install openssl@3).")
  endif()
  if(APPLE)
    set(_btx_ssl_loc "")
    get_target_property(_btx_ssl_loc OpenSSL::SSL IMPORTED_LOCATION)
    if(NOT _btx_ssl_loc)
      get_target_property(_btx_ssl_loc OpenSSL::SSL IMPORTED_LOCATION_RELEASE)
    endif()
    if(_btx_ssl_loc AND _btx_ssl_loc MATCHES "\\.(dylib|so)([0-9.]*)$")
      message(FATAL_ERROR
        "WITH_MODELNET on macOS resolved shared OpenSSL (${_btx_ssl_loc}). "
        "A Homebrew libssl.dylib load command fails on a Mac without that keg. "
        "Pass -DOPENSSL_USE_STATIC_LIBS=ON and OPENSSL_ROOT_DIR pointing at "
        "libssl.a (Homebrew: brew install openssl@3).")
    endif()
    message(STATUS "OpenSSL (macOS static): ${_btx_ssl_loc}")
  endif()
  set(OPENSSL_VERSION "${OPENSSL_VERSION}" PARENT_SCOPE)
  if(TARGET OpenSSL::SSL)
    set_property(TARGET OpenSSL::SSL PROPERTY IMPORTED_GLOBAL TRUE)
  endif()
  if(TARGET OpenSSL::Crypto)
    set_property(TARGET OpenSSL::Crypto PROPERTY IMPORTED_GLOBAL TRUE)
  endif()
  add_subdirectory(modelnet)
  # Model tools are created in that subdirectory (not via install_binary_component).
  foreach(_btx_model_tool IN ITEMS btx-modeld btx-hcpd btx-hosted btx-open btx-capability btx-capabilityd btx-modelcheck btx-native-qualify btx-modelnet-crypto btx-security)
    if(TARGET ${_btx_model_tool})
      btx_set_packaged_lib_runpath(${_btx_model_tool})
    endif()
  endforeach()
  list(APPEND BTX_NODE_ARCHIVES bitcoin_modelnet)
endif()

set(BTX_WALLET_ARCHIVES
  bitcoin_wallet
  ${BTX_BASE_ARCHIVES}
)

set(BTX_NODE_WALLET_ARCHIVES
  bitcoin_wallet
  ${BTX_NODE_ARCHIVES}
)

if(ENABLE_WALLET)
  add_subdirectory(wallet)

  if(BUILD_WALLET_TOOL)
    add_executable(btx-wallet
      bitcoin-wallet.cpp
      init/bitcoin-wallet.cpp
      wallet/wallettool.cpp
    )
    set_target_properties(btx-wallet PROPERTIES OUTPUT_NAME btx-wallet)
    add_windows_resources(btx-wallet bitcoin-wallet-res.rc)
    target_link_libraries(btx-wallet
      core_interface
      Boost::headers
    )
    if((UNIX AND NOT APPLE) OR MINGW)
      target_link_btx_linux_archive_group(btx-wallet ${BTX_NODE_WALLET_ARCHIVES})
    elseif(WIN32)
      # The wallet archive's shielded RPC objects reference node symbols.
      target_link_libraries(btx-wallet bitcoin_wallet bitcoin_node)
    else()
      target_link_libraries(btx-wallet bitcoin_wallet)
    endif()
    install_binary_component(btx-wallet HAS_MANPAGE)
    btx_set_packaged_lib_runpath(btx-wallet)
    add_legacy_binary_alias(btx-wallet bitcoin-wallet)
    add_legacy_target_alias(bitcoin-wallet btx-wallet)
  endif()
endif()


# P2P and RPC server functionality used by `btxd` and `btx-qt` executables.
add_library(bitcoin_node STATIC EXCLUDE_FROM_ALL
  addrdb.cpp
  addrman.cpp
  banman.cpp
  bip324.cpp
  blockencodings.cpp
  consensus/tx_verify.cpp
  dandelion.cpp
  deploymentstatus.cpp
  flatfile.cpp
  headerssync.cpp
  httprpc.cpp
  httpserver.cpp
  i2p.cpp
  index/base.cpp
  index/blockfilterindex.cpp
  index/coinstatsindex.cpp
  index/txindex.cpp
  init.cpp
  kernel/chain.cpp
  kernel/checks.cpp
  kernel/coinstats.cpp
  kernel/context.cpp
  kernel/cs_main.cpp
  kernel/disconnected_transactions.cpp
  kernel/mempool_removal_reason.cpp
  mapport.cpp
  net.cpp
  net_processing.cpp
  netgroup.cpp
  node/autoupdate.cpp
  node/abort.cpp
  node/blockmanager_args.cpp
  node/blockstorage.cpp
  node/caches.cpp
  node/chainstate.cpp
  node/chainstatemanager_args.cpp
  node/coin.cpp
  node/coins_view_args.cpp
  node/connection_types.cpp
  node/context.cpp
  node/database_args.cpp
  node/eviction.cpp
  node/interface_ui.cpp
  node/interfaces.cpp
  node/kernel_notifications.cpp
  node/mining_guard.cpp
  node/mempool_args.cpp
  node/matmul_verify_worker.cpp
  node/matmul_trusted_attestations.cpp
  node/matmul_rc_admission.cpp
  node/mempool_persist.cpp
  node/mempool_persist_args.cpp
  node/miner.cpp
  node/mini_miner.cpp
  node/peerman_args.cpp
  node/psbt.cpp
  node/timeoffsets.cpp
  node/transaction.cpp
  node/txdownloadman_impl.cpp
  node/txreconciliation.cpp
  node/attested_utxo_snapshot.cpp
  node/attested_utxo_snapshot_p2p.cpp
  node/utxo_snapshot.cpp
  node/warnings.cpp
  noui.cpp
  policy/ephemeral_policy.cpp
  policy/fees.cpp
  policy/fees_args.cpp
  policy/packages.cpp
  policy/rbf.cpp
  policy/settings.cpp
  policy/truc_policy.cpp
  rest.cpp
  rpc/blockchain.cpp
  rpc/external_signer.cpp
  rpc/fees.cpp
  rpc/mempool.cpp
  rpc/mining.cpp
  rpc/matmul_trusted.cpp
  rpc/compute.cpp
  rpc/net.cpp
  rpc/node.cpp
  rpc/custody.cpp
  rpc/resource_governor.cpp
  rpc/output_script.cpp
  rpc/rawtransaction.cpp
  rpc/server.cpp
  rpc/server_util.cpp
  rpc/signmessage.cpp
  rpc/txoutproof.cpp
  script/sigcache.cpp
  signet.cpp
  stats/init.cpp
  stats/rpc_stats.cpp
  stats/stats.cpp
  torcontrol.cpp
  txdb.cpp
  txmempool.cpp
  txorphanage.cpp
  txrequest.cpp
  validation.cpp
  validationinterface.cpp
  versionbits.cpp
  $<$<TARGET_EXISTS:bitcoin_wallet>:wallet/init.cpp>
  $<$<NOT:$<TARGET_EXISTS:bitcoin_wallet>>:dummywallet.cpp>
)
if(ENABLE_WALLET AND BTX_WITH_CRYPTOCORE)
  target_compile_definitions(bitcoin_node PRIVATE BTX_WALLET_CRYPTOCORE=1)
  target_link_libraries(bitcoin_node PRIVATE btx_cryptocore)
endif()
target_link_libraries(bitcoin_node
  PUBLIC
    bitcoin_common
  PRIVATE
    core_interface
    bitcoin_db
    bitcoin_shielded
    $<TARGET_NAME_IF_EXISTS:bitcoin_zmq>
    leveldb
    Boost::headers
    $<TARGET_NAME_IF_EXISTS:libevent::core>
    $<TARGET_NAME_IF_EXISTS:libevent::extra>
    $<TARGET_NAME_IF_EXISTS:libevent::pthreads>
    $<TARGET_NAME_IF_EXISTS:MiniUPnPc::MiniUPnPc>
    $<TARGET_NAME_IF_EXISTS:USDT::headers>
)

if(WITH_MODELNET)
  target_sources(bitcoin_node PRIVATE rpc/modelnet.cpp)
  target_link_libraries(bitcoin_node PRIVATE bitcoin_modelnet)
  target_compile_definitions(bitcoin_node PRIVATE BTX_WITH_MODELNET=1)
endif()

if(WITH_COMPUTENET)
  add_subdirectory(computenet)
  target_sources(bitcoin_node PRIVATE computenet/node.cpp rpc/computenet.cpp)
  target_link_libraries(bitcoin_node PRIVATE btx_computenet)
  target_compile_definitions(bitcoin_node PUBLIC BTX_WITH_COMPUTENET=1)
endif()
target_link_libraries(bitcoin_node PRIVATE btx_commercial)
target_sources(bitcoin_node PRIVATE rpc/commercial.cpp)


# BTX daemon executable.
if(BUILD_DAEMON)
  add_executable(btxd
    bitcoind.cpp
    init/bitcoind.cpp
  )
  set_target_properties(btxd PROPERTIES OUTPUT_NAME btxd)
  add_windows_resources(btxd bitcoind-res.rc)
  target_link_libraries(btxd
    core_interface
  )
  if((UNIX AND NOT APPLE) OR MINGW)
    if(TARGET bitcoin_wallet)
      target_link_btx_linux_archive_group(btxd ${BTX_NODE_WALLET_ARCHIVES})
    else()
      target_link_btx_linux_archive_group(btxd ${BTX_NODE_ARCHIVES})
    endif()
  else()
    target_link_libraries(btxd
      bitcoin_node
      $<TARGET_NAME_IF_EXISTS:bitcoin_wallet>
    )
  endif()
  install_binary_component(btxd HAS_MANPAGE)
  btx_set_packaged_lib_runpath(btxd)
  add_legacy_binary_alias(btxd bitcoind)
  add_legacy_target_alias(bitcoind btxd)
endif()
if(WITH_MULTIPROCESS AND BUILD_DAEMON)
  add_executable(btx-node
    bitcoind.cpp
    init/bitcoin-node.cpp
  )
  set_target_properties(btx-node PROPERTIES OUTPUT_NAME btx-node)
  target_link_libraries(btx-node
    core_interface
    bitcoin_ipc
  )
  if((UNIX AND NOT APPLE) OR MINGW)
    if(TARGET bitcoin_wallet)
      target_link_btx_linux_archive_group(btx-node ${BTX_NODE_WALLET_ARCHIVES})
    else()
      target_link_btx_linux_archive_group(btx-node ${BTX_NODE_ARCHIVES})
    endif()
  else()
    target_link_libraries(btx-node
      bitcoin_node
      $<TARGET_NAME_IF_EXISTS:bitcoin_wallet>
    )
  endif()
  install_binary_component(btx-node)
  btx_set_packaged_lib_runpath(btx-node)
  add_legacy_binary_alias(btx-node bitcoin-node)
  add_legacy_target_alias(bitcoin-node btx-node)
endif()

if(WITH_MULTIPROCESS AND BUILD_TESTS)
    # bitcoin_ipc_test library target is defined here in src/CMakeLists.txt
    # instead of src/test/CMakeLists.txt so capnp files in src/test/ are able to
    # reference capnp files in src/ipc/capnp/ by relative path. The Cap'n Proto
    # compiler only allows importing by relative path when the importing and
    # imported files are underneath the same compilation source prefix, so the
    # source prefix must be src/, not src/test/
    add_library(bitcoin_ipc_test STATIC EXCLUDE_FROM_ALL
      test/ipc_test.cpp
    )
    target_capnp_sources(bitcoin_ipc_test ${PROJECT_SOURCE_DIR}
      test/ipc_test.capnp
    )
    add_dependencies(bitcoin_ipc_test bitcoin_ipc_headers)
endif()


add_library(bitcoin_cli STATIC EXCLUDE_FROM_ALL
  compat/stdin.cpp
  lightwatch.cpp
  rpc/client.cpp
)
target_link_libraries(bitcoin_cli
  PUBLIC
    core_interface
    univalue
)


# Bitcoin Core RPC client
if(BUILD_CLI)
  add_executable(btx-cli bitcoin-cli.cpp)
  set_target_properties(btx-cli PROPERTIES OUTPUT_NAME btx-cli)
  add_windows_resources(btx-cli bitcoin-cli-res.rc)
  target_link_libraries(btx-cli
    core_interface
    bitcoin_cli
    libevent::core
    libevent::extra
  )
  if((UNIX AND NOT APPLE) OR MINGW)
    target_link_btx_linux_archive_group(btx-cli ${BTX_BASE_ARCHIVES})
  else()
    target_link_libraries(btx-cli bitcoin_common bitcoin_shielded)
  endif()
  install_binary_component(btx-cli HAS_MANPAGE)
  btx_set_packaged_lib_runpath(btx-cli)
  add_legacy_binary_alias(btx-cli bitcoin-cli)
  add_legacy_target_alias(bitcoin-cli btx-cli)
endif()


if(BUILD_TX)
  add_executable(btx-tx bitcoin-tx.cpp)
  set_target_properties(btx-tx PROPERTIES OUTPUT_NAME btx-tx)
  add_windows_resources(btx-tx bitcoin-tx-res.rc)
  target_include_directories(btx-tx PRIVATE
    $<TARGET_PROPERTY:univalue,INTERFACE_INCLUDE_DIRECTORIES>
  )
  target_link_libraries(btx-tx
    core_interface
  )
  if((UNIX AND NOT APPLE) OR MINGW)
    target_link_btx_linux_archive_group(btx-tx ${BTX_BASE_ARCHIVES})
  else()
    target_link_libraries(btx-tx
      bitcoin_shielded
    )
  endif()
  install_binary_component(btx-tx HAS_MANPAGE)
  btx_set_packaged_lib_runpath(btx-tx)
  add_legacy_binary_alias(btx-tx bitcoin-tx)
  add_legacy_target_alias(bitcoin-tx btx-tx)
endif()


if(BUILD_UTIL)
  add_executable(btx-util bitcoin-util.cpp)
  set_target_properties(btx-util PROPERTIES OUTPUT_NAME btx-util)
  add_windows_resources(btx-util bitcoin-util-res.rc)
  target_link_libraries(btx-util
    core_interface
  )
  if((UNIX AND NOT APPLE) OR MINGW)
    target_link_btx_linux_archive_group(btx-util ${BTX_BASE_ARCHIVES})
  else()
    target_link_libraries(btx-util
      bitcoin_shielded
    )
  endif()
  install_binary_component(btx-util HAS_MANPAGE)
  btx_set_packaged_lib_runpath(btx-util)
  add_legacy_binary_alias(btx-util bitcoin-util)
  add_legacy_target_alias(bitcoin-util btx-util)

  add_executable(btx-guardd btx-guardd.cpp modelnet/guard_machine.cpp)
  target_include_directories(btx-guardd PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  target_link_libraries(btx-guardd core_interface)
if(WITH_MODELNET)
  target_compile_definitions(btx-guardd PRIVATE BTX_MODEL_SECURITY_V2=1)
  target_link_libraries(btx-guardd bitcoin_model_security)
endif()
  if(WIN32)
    target_link_libraries(btx-guardd bcrypt)
  endif()
  if((UNIX AND NOT APPLE) OR MINGW)
    target_link_btx_linux_archive_group(btx-guardd ${BTX_BASE_ARCHIVES})
  else()
    target_link_libraries(btx-guardd bitcoin_common)
  endif()
  install_binary_component(btx-guardd)
  btx_set_packaged_lib_runpath(btx-guardd)

  add_executable(btx-matmul-backend-info btx-matmul-backend-info.cpp)
  target_link_libraries(btx-matmul-backend-info
    core_interface
  )
  if((UNIX AND NOT APPLE) OR MINGW)
    target_link_btx_linux_archive_group(btx-matmul-backend-info ${BTX_BASE_ARCHIVES})
  else()
    target_link_libraries(btx-matmul-backend-info bitcoin_common)
  endif()
  install_binary_component(btx-matmul-backend-info)
  btx_set_packaged_lib_runpath(btx-matmul-backend-info)

  if(BTX_ENABLE_CUDA_EXPERIMENTAL)
    add_executable(btx-cuda-kernel-proof cuda/prove_kernel.cpp)
    target_link_libraries(btx-cuda-kernel-proof core_interface)
    if((UNIX AND NOT APPLE) OR MINGW)
      target_link_btx_linux_archive_group(btx-cuda-kernel-proof ${BTX_BASE_ARCHIVES})
    else()
      target_link_libraries(btx-cuda-kernel-proof bitcoin_common)
    endif()
  endif()

  # NOTE: the legacy standalone MatMul benchmarks (btx-matmul-metal-bench,
  # btx-matmul-solve-bench, btx-matmul-cost-bench) were REMOVED — they measured
  # the superseded v3 solve / Metal-transcript workloads, not ENC_RC v4.6, and so
  # reported misleading "MatMul PoW" numbers. The current turnkey benchmark is
  # matmul-v4-rc-harness (below), driven by contrib/matmul-v4/run-full-benchmark.py.

  # ENC_RC (Resident Curriculum) real CPU measurement harness — feeds rc-gate.py.
  # Toy dims by default; never raises nMatMulRCHeight.
  add_executable(matmul-v4-rc-harness matmul-v4-rc-harness.cpp)
  add_dependencies(matmul-v4-rc-harness generate_build_info)
  target_include_directories(matmul-v4-rc-harness PRIVATE
    ${PROJECT_BINARY_DIR}/src
    $<TARGET_PROPERTY:univalue,INTERFACE_INCLUDE_DIRECTORIES>
  )
  target_link_libraries(matmul-v4-rc-harness
    core_interface
  )
  if((UNIX AND NOT APPLE) OR MINGW)
    target_link_btx_linux_archive_group(matmul-v4-rc-harness ${BTX_BASE_ARCHIVES})
  else()
    target_link_libraries(matmul-v4-rc-harness
      bitcoin_shielded
    )
  endif()
  install_binary_component(matmul-v4-rc-harness)

  # Exact-revision MatMul-v3 parent-rate half of the Epoch-A ASERT campaign.
  # This used to be an out-of-tree source snippet, which could silently rot and
  # made binary provenance operator-asserted. Build and install it alongside the
  # RC harness so both halves embed the same immutable revision/fingerprint.
  add_executable(matmul-v3-asert-calibration
    ${PROJECT_SOURCE_DIR}/contrib/matmul-v4/measure-v3-regimes.cpp
  )
  add_dependencies(matmul-v3-asert-calibration generate_build_info)
  target_include_directories(matmul-v3-asert-calibration PRIVATE
    ${PROJECT_BINARY_DIR}/src
    $<TARGET_PROPERTY:univalue,INTERFACE_INCLUDE_DIRECTORIES>
  )
  target_link_libraries(matmul-v3-asert-calibration core_interface)
  if((UNIX AND NOT APPLE) OR MINGW)
    target_link_btx_linux_archive_group(matmul-v3-asert-calibration ${BTX_BASE_ARCHIVES})
  else()
    target_link_libraries(matmul-v3-asert-calibration bitcoin_shielded)
  endif()
  install_binary_component(matmul-v3-asert-calibration)

  # ENC_RC Stage E verification bake-off (toy prototypes only; not consensus).
  add_executable(matmul-v4-rc-verify-bakeoff matmul-v4-rc-verify-bakeoff.cpp)
  target_include_directories(matmul-v4-rc-verify-bakeoff PRIVATE
    $<TARGET_PROPERTY:univalue,INTERFACE_INCLUDE_DIRECTORIES>
  )
  target_link_libraries(matmul-v4-rc-verify-bakeoff
    core_interface
  )
  if((UNIX AND NOT APPLE) OR MINGW)
    target_link_btx_linux_archive_group(matmul-v4-rc-verify-bakeoff ${BTX_BASE_ARCHIVES})
  else()
    target_link_libraries(matmul-v4-rc-verify-bakeoff
      bitcoin_shielded
    )
  endif()
  install_binary_component(matmul-v4-rc-verify-bakeoff)

  # Compatibility diagnostic for the superseded v4.1/v4.2/v4.4 profiles.
  # This is not an ENC_RC activation authority; use matmul-v4-rc-harness and
  # the RC Stage-G campaign for v4.7 qualification.
  add_executable(matmul-v4-report matmul-v4-report.cpp)
  target_include_directories(matmul-v4-report PRIVATE
    $<TARGET_PROPERTY:univalue,INTERFACE_INCLUDE_DIRECTORIES>
  )
  target_link_libraries(matmul-v4-report
    core_interface
  )
  if((UNIX AND NOT APPLE) OR MINGW)
    target_link_btx_linux_archive_group(matmul-v4-report ${BTX_BASE_ARCHIVES})
  else()
    target_link_libraries(matmul-v4-report
      bitcoin_shielded
    )
  endif()
  install_binary_component(matmul-v4-report)

  add_executable(btx-genesis btx-genesis.cpp)
  target_link_libraries(btx-genesis
    core_interface
  )
  if((UNIX AND NOT APPLE) OR MINGW)
    target_link_btx_linux_archive_group(btx-genesis ${BTX_BASE_ARCHIVES})
  else()
    target_link_libraries(btx-genesis
      bitcoin_shielded
    )
  endif()
  install_binary_component(btx-genesis)
endif()


if(BUILD_GUI)
  add_subdirectory(qt)
endif()


if(BUILD_BITCOINCONSENSUS_LIB)
  add_subdirectory(consensus)
endif()

if(BUILD_KERNEL_LIB)
  add_subdirectory(kernel)
endif()

if(BUILD_UTIL_CHAINSTATE)
  add_executable(btx-chainstate
    bitcoin-chainstate.cpp
  )
  # TO-DO: The `SKIP_BUILD_RPATH` property setting can be deleted
  #       in the future after reordering Guix script commands to
  #       perform binary checks after the installation step.
  # Relevant discussions:
  # - https://github.com/hebasto/bitcoin/pull/236#issuecomment-2183120953
  # - https://github.com/bitcoin/bitcoin/pull/30312#issuecomment-2191235833
  set_target_properties(btx-chainstate PROPERTIES
    SKIP_BUILD_RPATH OFF
    OUTPUT_NAME btx-chainstate
  )
  target_link_libraries(btx-chainstate
    PRIVATE
      core_interface
      bitcoinkernel
  )
  add_legacy_target_alias(bitcoin-chainstate btx-chainstate)
endif()


add_subdirectory(test/util)
if(BUILD_BENCH)
  add_subdirectory(bench)
endif()

if(BUILD_TESTS)
  add_subdirectory(test)
endif()

if(BUILD_FUZZ_BINARY)
  add_subdirectory(test/fuzz)
endif()

# SWAPNET-CMAKE
include(${PROJECT_SOURCE_DIR}/cmake/SwapNet.cmake)
