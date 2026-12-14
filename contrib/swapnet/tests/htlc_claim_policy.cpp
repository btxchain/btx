// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see COPYING.
// Standalone executable testing the exact header used by both wallet RPCs.
#include <wallet/htlc_claim_policy.h>
#include <cstdint>
#include <iostream>
#include <limits>

int main()
{
    using wallet::CheckHtlcClaimWindow;
    using W = wallet::HtlcClaimWindow;
    struct Case { int64_t refund, tip, margin; bool time; W want; };
    constexpr Case cases[]{
        {100, 90, 0, false, W::SAFE},
        {100, 99, 0, false, W::SAFE},
        {100, 100, 0, false, W::REFUND_FINAL},
        {100, 101, 0, false, W::REFUND_FINAL},
        {100, 89, 10, false, W::SAFE},
        {100, 90, 10, false, W::INSIDE_MARGIN},
        {100, 91, 10, false, W::INSIDE_MARGIN},
        {100, 99, 1, false, W::INSIDE_MARGIN},
        {100, 90, std::numeric_limits<int64_t>::max(), false, W::INSIDE_MARGIN},
        {100, std::numeric_limits<int64_t>::max(), 1, false, W::REFUND_FINAL},
        {1800000000, 1800000000, 0, true, W::SAFE},
        {1800000000, 1800000001, 0, true, W::REFUND_FINAL},
        {1800000000, 1799999399, 600, true, W::SAFE},
        {1800000000, 1799999400, 600, true, W::INSIDE_MARGIN},
        {1800000000, 1799999401, 600, true, W::INSIDE_MARGIN},
        {1800000000, 1800000000, 1, true, W::INSIDE_MARGIN},
        {4294967295LL, 4294967294LL, 0, true, W::SAFE},
        {4294967295LL, 4294967294LL, 1, true, W::INSIDE_MARGIN},
        {0, 0, 0, false, W::INVALID},
        {-1, 0, 0, true, W::INVALID},
        {100, -1, 0, false, W::INVALID},
        {100, 0, -1, false, W::INVALID},
        {4294967296LL, 0, 0, true, W::INVALID},
        {100, 0, 100, false, W::INSIDE_MARGIN},
        {100, 0, 99, false, W::SAFE},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        const auto& c = cases[i];
        if (CheckHtlcClaimWindow(c.refund, c.tip, c.margin, c.time) != c.want) {
            std::cerr << "HTLC claim window case " << i << " failed\n";
            return 1;
        }
    }
    std::cout << "25 HTLC claim window cases passed\n";
}
