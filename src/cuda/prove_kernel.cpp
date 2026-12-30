// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

// Runs one pinned MatMul v4 digest on the CUDA backend and requires it to
// match the CPU reference. A device that only reports "ready" is not enough.
#include <cuda/matmul_v4_accel.h>
#include <matmul/pow_v4.h>
#include <primitives/block.h>
#include <util/translation.h>

#include <iostream>
#include <vector>

const TranslateFn G_TRANSLATION_FUN{nullptr};

int main()
{
    CBlockHeader header;
    header.nVersion = 0x20000000;
    header.nTime = 1770000000;
    header.nBits = 0x207fffff;
    header.nNonce64 = 1;
    header.nNonce = 1;
    header.matmul_dim = 256;

    uint256 cuda_digest;
    uint256 cpu_digest;
    std::vector<unsigned char> cuda_payload;
    std::vector<unsigned char> cpu_payload;
    if (!matmul_v4::cuda::ComputeDigestAccel(header, 256, 2, cuda_digest, cuda_payload)) {
        std::cerr << "CUDA kernel did not complete\n";
        return 1;
    }
    if (!matmul_v4::ComputeDigest(header, 256, 2, cpu_digest, cpu_payload)) {
        std::cerr << "CPU reference did not complete\n";
        return 1;
    }
    if (cuda_digest != cpu_digest || cuda_payload != cpu_payload || cuda_payload.empty()) {
        std::cerr << "CUDA digest diverged from the CPU reference\n";
        return 1;
    }
    std::cout << "CUDA_KERNEL_OK digest=" << cuda_digest.GetHex()
              << " payload_bytes=" << cuda_payload.size() << '\n';
    return 0;
}
