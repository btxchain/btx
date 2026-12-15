// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_WALLET_HTLC_CLAIM_POLICY_H
#define BITCOIN_WALLET_HTLC_CLAIM_POLICY_H

#include <cstdint>
#include <limits>

namespace wallet {

/** Local signing policy only. This does not expire the consensus claim branch. */
enum class HtlcClaimWindow { SAFE, REFUND_FINAL, INSIDE_MARGIN, INVALID };

/**
 * Evaluate a CLTV refund against a trusted chain position (height or tip MTP).
 * A positive margin requires strictly MORE than that many blocks/seconds left.
 * Zero preserves the existing height and MTP finality boundaries. Subtraction
 * happens only after ordering nonnegative values, so even INT64_MAX margins
 * cannot overflow or accidentally permit a claim.
 */
constexpr HtlcClaimWindow CheckHtlcClaimWindow(int64_t refund_locktime,
                                            int64_t chain_position,
                                            int64_t minimum_margin,
                                            bool time_lock)
{
    if (refund_locktime < 1 || refund_locktime > std::numeric_limits<uint32_t>::max() ||
        chain_position < 0 || minimum_margin < 0) {
        return HtlcClaimWindow::INVALID;
    }
    if (time_lock ? refund_locktime < chain_position : refund_locktime <= chain_position) {
        return HtlcClaimWindow::REFUND_FINAL;
    }
    if (minimum_margin > 0 && refund_locktime - chain_position <= minimum_margin) {
        return HtlcClaimWindow::INSIDE_MARGIN;
    }
    return HtlcClaimWindow::SAFE;
}

} // namespace wallet

#endif // BITCOIN_WALLET_HTLC_CLAIM_POLICY_H
