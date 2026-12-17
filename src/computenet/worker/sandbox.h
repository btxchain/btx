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
bool SandboxPlatformSupported() noexcept;
std::uint64_t MonotonicNs() noexcept;
std::uint64_t ProcessCpuNs() noexcept;
} // namespace computenet::worker::detail
#endif
