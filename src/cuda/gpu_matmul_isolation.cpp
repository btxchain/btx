// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

// Isolated proof for linux-exec-sealed-cuda-matmul-v1. The only engine is
// matmul_v4::cuda::ComputeDigestAccel at the same dimension and round count as
// prove_kernel.cpp. There is no binary path, CUDA source, or shell command.
#include <computenet/worker/sandbox.h>
#include <cuda/matmul_v4_accel.h>
#include <matmul/pow_v4.h>
#include <primitives/block.h>
#include <util/translation.h>

#include <cstdlib>
#include <cstring>
#include <iostream>
#include <unistd.h>
#include <vector>

extern char** environ;

const TranslateFn G_TRANSLATION_FUN{nullptr};

namespace {
bool EnvironmentPinned() noexcept {
    bool marker = false;
    int count = 0;
    for (char** item = environ; item != nullptr && *item != nullptr; ++item) {
        ++count;
        if (std::strcmp(*item, "LANG=C") == 0 || std::strcmp(*item, "LC_ALL=C") == 0) continue;
        if (std::strcmp(*item, "BTX_CUDA_MATMUL_ISOLATION=1") == 0) { marker = true; continue; }
        return false;
    }
    return marker && count <= 3;
}
} // namespace

int main(int argc, char** argv) {
    if (argc != 1 || argv == nullptr || argv[0] == nullptr) return 2;
    if (!EnvironmentPinned()) {
        if (std::getenv("BTX_CUDA_MATMUL_ISOLATION") != nullptr) return 2;
        char* args[] = {const_cast<char*>(computenet::worker::GPU_PROOF_BINARY), nullptr};
        char* envp[] = {const_cast<char*>("LANG=C"), const_cast<char*>("LC_ALL=C"),
                        const_cast<char*>("BTX_CUDA_MATMUL_ISOLATION=1"), nullptr};
        execve("/proc/self/exe", args, envp);
        return 2;
    }
    // Fixed kernel. A caller environment cannot select another GEMM or device.
    unsetenv("BTX_MATMUL_V4_CUDA_GEMM");
    unsetenv("CUDA_VISIBLE_DEVICES");
    unsetenv("CUDA_DEVICE_ORDER");
    unsetenv("LD_PRELOAD");
    unsetenv("LD_LIBRARY_PATH");
    setenv("CUDA_CACHE_DISABLE", "1", 1);
    if (!computenet::worker::detail::InstallGpuSandbox()) {
        std::cerr << "GPU isolation profile refused: " << computenet::worker::detail::GpuSandboxRefusal() << '\n';
        return 2;
    }
    constexpr std::uint32_t kDimension = 256; // prove_kernel.cpp
    constexpr std::uint32_t kRounds = 2;
    CBlockHeader header;
    header.nVersion = 0x20000000;
    header.nTime = 1770000000;
    header.nBits = 0x207fffff;
    header.nNonce64 = 1;
    header.nNonce = 1;
    header.matmul_dim = static_cast<std::uint16_t>(kDimension);
    uint256 cuda_digest;
    uint256 cpu_digest;
    std::vector<unsigned char> cuda_payload;
    std::vector<unsigned char> cpu_payload;
    if (!matmul_v4::cuda::ComputeDigestAccel(header, kDimension, kRounds, cuda_digest, cuda_payload)) {
        std::cerr << "CUDA kernel did not complete inside the isolation profile\n";
        return 1;
    }
    if (!matmul_v4::ComputeDigest(header, kDimension, kRounds, cpu_digest, cpu_payload)) {
        std::cerr << "CPU reference did not complete inside the isolation profile\n";
        return 1;
    }
    if (cuda_digest != cpu_digest || cuda_payload != cpu_payload || cuda_payload.empty()) {
        std::cerr << "CUDA digest diverged from the CPU reference\n";
        return 1;
    }
    std::cout << "CUDA_KERNEL_OK profile=" << computenet::worker::GPU_ISOLATION_PROFILE
              << " engine=" << computenet::worker::GPU_ENGINE
              << " digest=" << cuda_digest.GetHex()
              << " payload_bytes=" << cuda_payload.size() << '\n';
    return 0;
}
