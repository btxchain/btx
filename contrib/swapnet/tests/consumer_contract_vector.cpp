// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see COPYING.
// Calls the production builders/hash functions; no replacement cryptography.
#include <script/pqm.h>
#include <iostream>
#include <iomanip>
#include <sstream>
#include <vector>

template <typename T> std::string Hex(const T& bytes)
{
    std::ostringstream stream;
    for (const auto byte : bytes) stream << std::hex << std::setw(2) << std::setfill('0') << unsigned(byte);
    return stream.str();
}

int main()
{
    std::vector<unsigned char> hash(32, 0xaa), claim_key(1312, 0x11), refund_key(1312, 0x22);
    const auto claim = BuildP2MRHTLCSha256Leaf(hash, PQAlgorithm::ML_DSA_44, claim_key);
    const auto refund = BuildP2MRRefundLeaf(250, PQAlgorithm::ML_DSA_44, refund_key);
    const auto claim_hash = ComputeP2MRLeafHash(P2MR_LEAF_VERSION, claim);
    const auto refund_hash = ComputeP2MRLeafHash(P2MR_LEAF_VERSION, refund);
    const auto root = ComputeP2MRBranchHash(claim_hash, refund_hash);
    std::vector<unsigned char> script{0x52, 0x20};
    script.insert(script.end(), root.begin(), root.end());
    std::vector<unsigned char> claim_control{P2MR_LEAF_VERSION}, refund_control{P2MR_LEAF_VERSION};
    claim_control.insert(claim_control.end(), refund_hash.begin(), refund_hash.end());
    refund_control.insert(refund_control.end(), claim_hash.begin(), claim_hash.end());
    std::cout << "{\"script_pubkey\":\"" << Hex(script) << "\",\"claim_leaf\":\"" << Hex(claim)
              << "\",\"refund_leaf\":\"" << Hex(refund) << "\",\"claim_control\":\"" << Hex(claim_control)
              << "\",\"refund_control\":\"" << Hex(refund_control) << "\"}\n";
}
