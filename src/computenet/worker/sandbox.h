// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#ifndef BITCOIN_COMPUTENET_WORKER_SANDBOX_H
#define BITCOIN_COMPUTENET_WORKER_SANDBOX_H
#include <cstdint>
namespace computenet::worker::detail {
struct SandboxLimits {
    int cpu_id{-1};
    std::uint64_t memory_bytes{128ULL * 1024 * 1024};
    std::uint64_t maximum_active_ms{1000};
};
/** Called only inside a fresh, pinned worker executable before READY. On any
 * error the caller must exit. There is no unsandboxed execution path. */
bool InstallCpuSandbox(const SandboxLimits& limits) noexcept;
/** linux-exec-sealed-cuda-matmul-v1. No path, source, or command argument.
 *  Confines this process: no exec, no network, and device ioctl only on the
 *  pinned NVIDIA nodes. Returns false when that boundary cannot be enforced. */
bool InstallGpuSandbox() noexcept;
const char* GpuSandboxRefusal() noexcept;
bool SandboxPlatformSupported() noexcept;
std::uint64_t MonotonicNs() noexcept;
std::uint64_t ProcessCpuNs() noexcept;
/** Defined only in the CUDA-on Linux build. CUDA-off does not link it. */
bool GpuIsolationPassed() noexcept;
} // namespace computenet::worker::detail

namespace computenet::worker {
inline constexpr const char* GPU_ISOLATION_PROFILE = "linux-exec-sealed-cuda-matmul-v1";
// The pinned kernel entry. Callers do not supply this string.
inline constexpr const char* GPU_ENGINE = "matmul_v4::cuda::ComputeDigestAccel";
inline constexpr const char* GPU_PROOF_BINARY = "btx-cuda-matmul-isolation";
/** True only after this process has seen the isolated pinned proof exit 0.
 *  CUDA-off builds compile this to false. The result is not stored. */
inline bool GpuQualified() noexcept {
#if defined(BTX_COMPUTENET_CUDA_MATMUL_ISOLATION)
    return detail::GpuIsolationPassed();
#else
    return false;
#endif
}
} // namespace computenet::worker
#endif
