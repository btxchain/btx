// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/wallet.h>

#include <bitcoin-build-config.h> // IWYU pragma: keep
#include <addresstype.h>
#include <blockfilter.h>
#include <chain.h>
#include <coins.h>
#include <common/args.h>
#include <common/messages.h>
#include <common/settings.h>
#include <common/signmessage.h>
#include <common/system.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <external_signer.h>
#include <interfaces/chain.h>
#include <interfaces/handler.h>
#include <interfaces/wallet.h>
#include <kernel/chain.h>
#include <kernel/mempool_removal_reason.h>
#include <key.h>
#include <key_io.h>
#include <logging.h>
#include <node/types.h>
#include <outputtype.h>
#include <pqkey.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <pubkey.h>
#include <random.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <script/solver.h>
#include <serialize.h>
#include <shielded/bundle.h>
#include <shielded/ringct/matrict.h>
#include <shielded/smile2/ct_proof.h>
#include <span.h>
#include <streams.h>
#include <support/allocators/secure.h>
#include <support/allocators/zeroafterfree.h>
#include <support/cleanse.h>
#include <sync.h>
#include <tinyformat.h>
#include <uint256.h>
#include <univalue.h>
#include <util/chaintype.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/moneystr.h>
#include <util/overflow.h>
#include <util/result.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/time.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/context.h>
#include <wallet/crypter.h>
#ifdef BTX_WALLET_CRYPTOCORE
#include <wallet/cryptocore_protection.h>
#include <btx/cryptocore/provider.hpp>
#endif
#include <wallet/db.h>
#include <wallet/external_signer_scriptpubkeyman.h>
#include <wallet/scriptpubkeyman.h>
#include <wallet/shielded_privacy.h>
#include <wallet/shielded_wallet.h>
#include <wallet/transaction.h>
#include <wallet/types.h>
#include <wallet/walletdb.h>
#include <wallet/walletutil.h>
#include <wallet/bcp1_deposit.h>
#include <wallet/bcp1_watchonly.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <memory>
#include <cassert>
#include <condition_variable>
#include <exception>
#include <string_view>
#include <limits>
#include <optional>
#include <ranges>
#include <stdexcept>
#include <thread>
#include <tuple>
#include <variant>

struct KeyOriginInfo;

using common::AmountErrMsg;
using common::AmountHighWarn;
using common::PSBTError;
using interfaces::FoundBlock;
using util::ReplaceAll;
using util::ToString;

namespace wallet {

namespace {
constexpr CAmount MAX_SHIELDED_AUTO_SHIELD_OUTPUT_VALUE{static_cast<CAmount>(smile2::Q) - 1};

int SaturatingIntFromInt64(const int64_t value)
{
    if (value > std::numeric_limits<int>::max()) return std::numeric_limits<int>::max();
    if (value < std::numeric_limits<int>::min()) return std::numeric_limits<int>::min();
    return static_cast<int>(value);
}

int64_t DepthFromHeights(const int tip_height, const int tx_height)
{
    return static_cast<int64_t>(tip_height) - static_cast<int64_t>(tx_height) + 1;
}

bool PSBTHasExistingSignatures(const PartiallySignedTransaction& psbtx)
{
    return std::any_of(psbtx.inputs.begin(), psbtx.inputs.end(), [](const PSBTInput& input) {
        return !input.partial_sigs.empty() ||
               !input.final_script_sig.empty() ||
               !input.final_script_witness.IsNull() ||
               !input.m_tap_key_sig.empty() ||
               !input.m_tap_script_sigs.empty() ||
               !input.m_p2mr_pq_sigs.empty() ||
               !input.m_p2mr_csfs_sigs.empty();
    });
}

[[nodiscard]] CAmount RequiredShieldedMempoolFee(const CWallet& wallet, const CTransaction& tx)
{
    CFeeRate floor_rate = wallet.chain().relayMinFee();
    const CFeeRate mempool_floor = wallet.chain().mempoolMinFee();
    if (mempool_floor > floor_rate) floor_rate = mempool_floor;

    CAmount required = floor_rate.GetFee(wallet.GetShieldedRelayVirtualSizeWithSigOps(tx));
    if (tx.HasShieldedBundle()) {
        if (required >= std::numeric_limits<CAmount>::max() - MIN_SHIELDED_RELAY_FEE_PREMIUM) {
            return std::numeric_limits<CAmount>::max();
        }
        required += MIN_SHIELDED_RELAY_FEE_PREMIUM;
    }
    return required;
}

enum class PendingBridgeSpendKind {
    NONE,
    SETTLEMENT,
    REFUND,
};

struct PendingBridgeWalletTxStatus
{
    bool known{false};
    bool in_mempool{false};
    bool confirmed{false};
    int confirmations{0};
};

struct PendingBridgeWalletSpend
{
    bool found{false};
    PendingBridgeSpendKind kind{PendingBridgeSpendKind::NONE};
    uint256 txid;
    bool in_mempool{false};
    bool confirmed{false};
    int confirmations{0};
};

struct PendingBridgeCommitResult
{
    bool committed{false};
    bool mempool_rejected{false};
    bool stale_anchor{false};
    std::string error;
};

[[nodiscard]] bool IsBadShieldedAnchorReject(const std::string& error)
{
    return error.find("bad-shielded-anchor") != std::string::npos;
}

[[nodiscard]] int32_t PendingBridgeBuildHeight(const int32_t current_height)
{
    if (current_height >= std::numeric_limits<int32_t>::max() - 1) {
        return std::numeric_limits<int32_t>::max();
    }
    return current_height + 1;
}

[[nodiscard]] bool PendingBridgeHasValidRefundDestination(const BridgePendingOperation& operation)
{
    if (operation.refund_destination.empty()) return false;
    return IsValidDestination(DecodeDestination(operation.refund_destination));
}

[[nodiscard]] bool PendingBridgeRequiresAcceptedPlanViewGrants(const BridgePendingOperation& operation,
                                                               int32_t build_height)
{
    return operation.plan.kind == shielded::BridgeTemplateKind::SHIELD &&
           !operation.plan.shielded_bundle.view_grants.empty() &&
           UseShieldedPrivacyRedesignAtHeight(build_height);
}

[[nodiscard]] PendingBridgeWalletTxStatus GetPendingBridgeWalletTxStatus(const CWallet& wallet,
                                                                        const uint256& txid) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);

    PendingBridgeWalletTxStatus status;
    const CWalletTx* wtx = wallet.GetWalletTx(txid);
    if (wtx == nullptr) return status;

    status.known = true;
    const int depth = wallet.GetTxDepthInMainChain(*wtx);
    status.confirmations = std::max(depth, 0);
    status.confirmed = status.confirmations > 0;
    status.in_mempool = !status.confirmed && wallet.chain().isInMempool(txid);
    return status;
}

[[nodiscard]] PendingBridgeWalletSpend FindPendingBridgeWalletSpend(const CWallet& wallet,
                                                                    const BridgePendingOperation& operation) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);

    PendingBridgeWalletSpend best;
    std::pair<int, int> best_score{0, 0};
    for (const auto& [txid, wtx] : wallet.mapWallet) {
        const bool spends_outpoint = std::any_of(wtx.tx->vin.begin(), wtx.tx->vin.end(), [&](const CTxIn& txin) {
            return txin.prevout == operation.funding_outpoint;
        });
        if (!spends_outpoint || wtx.isAbandoned() || wtx.isBlockConflicted() || wtx.isMempoolConflicted()) {
            continue;
        }

        const int depth = wallet.GetTxDepthInMainChain(wtx);
        const int confirmations = std::max(depth, 0);
        const bool confirmed = confirmations > 0;
        const bool in_mempool = !confirmed && wallet.chain().isInMempool(txid);
        if (!confirmed && !in_mempool) continue;

        const std::pair<int, int> score{confirmed ? 2 : 1, confirmations};
        if (score < best_score) continue;

        best_score = score;
        best.found = true;
        best.txid = txid;
        best.confirmed = confirmed;
        best.in_mempool = in_mempool;
        best.confirmations = confirmations;
        best.kind = (wtx.tx->nLockTime == operation.plan.refund_lock_height)
            ? PendingBridgeSpendKind::REFUND
            : PendingBridgeSpendKind::SETTLEMENT;
    }

    return best;
}

[[nodiscard]] bool FinalizeBridgePsbtWithWallet(CWallet& wallet,
                                                PartiallySignedTransaction psbt,
                                                CTransactionRef& tx,
                                                std::string& error)
{
    // Pending bridge recovery signs and broadcasts. A BCP/1 exchange watch-only
    // wallet must not sign in-process or through its -signer (see FinishTransaction).
    bilingual_str refuse_err;
    if (RefusePrivateSign(wallet, refuse_err)) {
        // The prefix keeps PendingBridgeNeedsManualAction reporting manual_action_required.
        error = "Failed to sign bridge PSBT: " + refuse_err.original;
        return false;
    }
    bool complete{false};
    if (const auto update_err = wallet.FillPSBT(psbt,
                                                complete,
                                                SIGHASH_DEFAULT,
                                                /*sign=*/false,
                                                /*bip32derivs=*/true)) {
        error = PSBTErrorString(*update_err).original;
        return false;
    }

    if (const auto sign_err = wallet.FillPSBT(psbt,
                                              complete,
                                              SIGHASH_DEFAULT,
                                              /*sign=*/true,
                                              /*bip32derivs=*/false)) {
        error = PSBTErrorString(*sign_err).original;
        return false;
    }

    if (!complete) {
        error = "Failed to sign bridge PSBT with wallet keys";
        return false;
    }

    CMutableTransaction mtx;
    if (!FinalizeAndExtractPSBT(psbt, mtx, wallet.SlhdsaFips205ForNextBlock())) {
        error = "Failed to finalize bridge PSBT";
        return false;
    }

    tx = MakeTransactionRef(std::move(mtx));
    return true;
}

[[nodiscard]] PendingBridgeCommitResult CommitPendingBridgeTransaction(CWallet& wallet,
                                                                       const CTransactionRef& tx,
                                                                       const bool shielded)
{
    PendingBridgeCommitResult result;

    std::string broadcast_error;
    {
        LOCK(wallet.cs_wallet);
        try {
            wallet.CommitTransaction(tx,
                                     /*mapValue=*/{},
                                     /*orderForm=*/{},
                                     /*bypass_maxtxfee=*/false,
                                     &broadcast_error);
        } catch (const std::exception& e) {
            result.error = e.what();
        }

        if (!result.error.empty()) {
            if (wallet.GetWalletTx(tx->GetHash()) != nullptr) {
                wallet.AbandonTransaction(tx->GetHash());
            }
            return result;
        }

        if (!wallet.GetBroadcastTransactions()) {
            result.committed = true;
            return result;
        }

        const CWalletTx* wtx = wallet.GetWalletTx(tx->GetHash());
        if (wtx == nullptr) {
            result.error = shielded
                ? "Committed shielded bridge transaction was not found in wallet state"
                : "Committed bridge transaction was not found in wallet state";
            return result;
        }

        if (!wallet.chain().isInMempool(tx->GetHash()) && wallet.GetTxDepthInMainChain(*wtx) <= 0) {
            wallet.AbandonTransaction(tx->GetHash());
            result.mempool_rejected = true;
            result.error = broadcast_error.empty()
                ? "Bridge transaction created but rejected from mempool (policy or consensus)"
                : broadcast_error;
            result.stale_anchor = shielded && IsBadShieldedAnchorReject(result.error);
            return result;
        }
    }

    result.committed = true;
    return result;
}
} // namespace

int64_t CWallet::GetShieldedRelayVirtualSizeWithSigOps(const CTransaction& tx) const
{
    // max(shielded relay vsize, sigop virtual size of wallet-known transparent inputs).
    int64_t vsize = GetShieldedRelayVirtualSize(tx);
    if (tx.vin.empty()) return vsize;
    int64_t sigop_cost = 0;
    {
        LOCK(cs_wallet);
        for (const CTxIn& txin : tx.vin) {
            const CWalletTx* wtx = GetWalletTx(txin.prevout.hash);
            if (!wtx || txin.prevout.n >= wtx->tx->vout.size()) continue;
            const CScript& spk = wtx->tx->vout[txin.prevout.n].scriptPubKey;
            sigop_cost += static_cast<int64_t>(txin.scriptSig.GetSigOpCount(false)) * WITNESS_SCALE_FACTOR;
            if (spk.IsPayToScriptHash()) {
                sigop_cost += static_cast<int64_t>(spk.GetSigOpCount(txin.scriptSig)) * WITNESS_SCALE_FACTOR;
            }
            sigop_cost += static_cast<int64_t>(CountWitnessSigOps(txin.scriptSig, spk, &txin.scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS));
        }
    }
    const unsigned int bytes_per_sigop = HaveChain() ? chain().bytesPerSigOp() : DEFAULT_BYTES_PER_SIGOP;
    const int64_t sigop_vsize = GetVirtualTransactionSize(GetTransactionWeight(tx), sigop_cost, bytes_per_sigop);
    return std::max(vsize, sigop_vsize);
}

bool BridgePendingOperation::IsValid() const
{
    if (version < BridgePendingOperation::LEGACY_VERSION ||
        version > BridgePendingOperation::CURRENT_VERSION ||
        !plan.IsValid() ||
        funding_outpoint.IsNull()) {
        return false;
    }
    if (!MoneyRange(funding_amount) || funding_amount <= 0) return false;
    if (!MoneyRange(refund_fee) || refund_fee < 0) return false;
    if (!refund_destination.empty() && !PendingBridgeHasValidRefundDestination(*this)) return false;
    return true;
}

bool BridgeArchivedOperation::IsValid() const
{
    if (version != 1 || !operation.IsValid() || completion_txid.IsNull()) return false;
    if (completion_height < 0 || archive_height < 0 || archive_time < 0) return false;

    const auto kind = static_cast<BridgeArchivedCompletionKind>(completion_kind);
    if (kind == BridgeArchivedCompletionKind::SETTLEMENT) {
        return operation.has_settlement_txid && operation.settlement_txid == completion_txid;
    }
    if (kind == BridgeArchivedCompletionKind::REFUND) {
        return operation.has_refund_txid && operation.refund_txid == completion_txid;
    }
    return false;
}

namespace {
static constexpr const char* BRIDGE_SHIELD_POOL_CREDIT_DISABLED_ERROR{
    "Bridge shield settlement disabled because shielded pool credits are disabled"};

[[nodiscard]] bool PendingBridgeFundingUnspent(CWallet& wallet, const COutPoint& outpoint)
{
    std::map<COutPoint, Coin> coins;
    coins.emplace(outpoint, Coin{});
    wallet.chain().findCoins(coins);
    return !coins.at(outpoint).IsSpent();
}

[[nodiscard]] bool PendingBridgeNeedsManualAction(const BridgePendingOperation& operation)
{
    const std::string& error = operation.last_error;
    return error.find("Failed to sign") != std::string::npos ||
           error.find("wallet keys") != std::string::npos ||
           error.find("finalize") != std::string::npos ||
           error.find("refund destination") != std::string::npos ||
           error.find("shielded pool credits are disabled") != std::string::npos;
}

[[nodiscard]] std::string PendingBridgeStatusString(const BridgePendingStatusSnapshot& snapshot)
{
    if (snapshot.refund_confirmed) return "refunded";
    if (snapshot.settlement_confirmed) return "settled";
    if (snapshot.refund_confirmations > 0) return "refund_confirming";
    if (snapshot.settlement_confirmations > 0) return "settlement_confirming";
    if (snapshot.refund_in_mempool) return "refund_in_mempool";
    if (snapshot.settlement_in_mempool) return "settlement_in_mempool";
    if (!snapshot.funding_unspent) return "spent_elsewhere";
    if (snapshot.refund_eligible) {
        return snapshot.has_valid_refund_destination ? "awaiting_refund" : "manual_action_required";
    }
    if (PendingBridgeNeedsManualAction(snapshot.operation)) return "manual_action_required";
    return "pending_settlement";
}

[[nodiscard]] BridgePendingStatusSnapshot BuildPendingBridgeStatusSnapshot(CWallet& wallet,
                                                                          const BridgePendingOperation& operation)
{
    BridgePendingStatusSnapshot snapshot;
    snapshot.operation = operation;

    {
        LOCK(wallet.cs_wallet);
        snapshot.current_height = wallet.GetLastBlockHeight();
        snapshot.required_confirmations = wallet.GetBridgePendingConfirmDepth();

        if (operation.has_settlement_txid) {
            const auto status = GetPendingBridgeWalletTxStatus(wallet, operation.settlement_txid);
            snapshot.settlement_confirmations = status.confirmations;
            snapshot.settlement_confirmed =
                static_cast<int64_t>(status.confirmations) >= snapshot.required_confirmations;
            snapshot.settlement_in_mempool = status.in_mempool;
        }
        if (operation.has_refund_txid) {
            const auto status = GetPendingBridgeWalletTxStatus(wallet, operation.refund_txid);
            snapshot.refund_confirmations = status.confirmations;
            snapshot.refund_confirmed =
                static_cast<int64_t>(status.confirmations) >= snapshot.required_confirmations;
            snapshot.refund_in_mempool = status.in_mempool;
        }
        if ((!snapshot.settlement_confirmed && !snapshot.settlement_in_mempool) ||
            (!snapshot.refund_confirmed && !snapshot.refund_in_mempool)) {
            const auto spend = FindPendingBridgeWalletSpend(wallet, operation);
            if (spend.found) {
                if (spend.kind == PendingBridgeSpendKind::REFUND) {
                    snapshot.refund_confirmations = spend.confirmations;
                    snapshot.refund_confirmed =
                        static_cast<int64_t>(spend.confirmations) >= snapshot.required_confirmations;
                    snapshot.refund_in_mempool = spend.in_mempool;
                } else {
                    snapshot.settlement_confirmations = spend.confirmations;
                    snapshot.settlement_confirmed =
                        static_cast<int64_t>(spend.confirmations) >= snapshot.required_confirmations;
                    snapshot.settlement_in_mempool = spend.in_mempool;
                }
            }
        }
    }

    snapshot.funding_unspent = PendingBridgeFundingUnspent(wallet, operation.funding_outpoint);
    snapshot.refund_eligible = snapshot.current_height >= static_cast<int32_t>(operation.plan.refund_lock_height);
    snapshot.has_valid_refund_destination = PendingBridgeHasValidRefundDestination(operation);
    snapshot.status = PendingBridgeStatusString(snapshot);
    return snapshot;
}

[[nodiscard]] std::optional<BridgeArchivedOperation> BuildArchivedBridgeOperation(const BridgePendingOperation& operation,
                                                                                  const BridgePendingStatusSnapshot& snapshot)
{
    BridgeArchivedOperation archived;
    archived.operation = operation;
    archived.archive_height = snapshot.current_height;
    archived.archive_time = GetTime();

    if (snapshot.refund_confirmed && operation.has_refund_txid) {
        archived.completion_kind = static_cast<uint8_t>(BridgeArchivedCompletionKind::REFUND);
        archived.completion_txid = operation.refund_txid;
        archived.completion_height = snapshot.current_height - snapshot.refund_confirmations + 1;
    } else if (snapshot.settlement_confirmed && operation.has_settlement_txid) {
        archived.completion_kind = static_cast<uint8_t>(BridgeArchivedCompletionKind::SETTLEMENT);
        archived.completion_txid = operation.settlement_txid;
        archived.completion_height = snapshot.current_height - snapshot.settlement_confirmations + 1;
    } else {
        return std::nullopt;
    }

    if (!archived.IsValid()) return std::nullopt;
    return archived;
}
} // namespace

/*
 * Signal when transactions are added to wallet
 */
boost::signals2::signal<void (const CTransactionRef &ptxn, const uint256 &blockHash)> CWallet::TransactionAddedToWallet;

bool AddWalletSetting(interfaces::Chain& chain, const std::string& wallet_name)
{
    const auto update_function = [&wallet_name](common::SettingsValue& setting_value) {
        if (!setting_value.isArray()) setting_value.setArray();
        for (const auto& value : setting_value.getValues()) {
            if (value.isStr() && value.get_str() == wallet_name) return interfaces::SettingsAction::SKIP_WRITE;
        }
        setting_value.push_back(wallet_name);
        return interfaces::SettingsAction::WRITE;
    };
    return chain.updateRwSetting("wallet", update_function);
}

bool RemoveWalletSetting(interfaces::Chain& chain, const std::string& wallet_name)
{
    const auto update_function = [&wallet_name](common::SettingsValue& setting_value) {
        if (!setting_value.isArray()) return interfaces::SettingsAction::SKIP_WRITE;
        common::SettingsValue new_value(common::SettingsValue::VARR);
        for (const auto& value : setting_value.getValues()) {
            if (!value.isStr() || value.get_str() != wallet_name) new_value.push_back(value);
        }
        if (new_value.size() == setting_value.size()) return interfaces::SettingsAction::SKIP_WRITE;
        setting_value = std::move(new_value);
        return interfaces::SettingsAction::WRITE;
    };
    return chain.updateRwSetting("wallet", update_function);
}

static void UpdateWalletSetting(interfaces::Chain& chain,
                                const std::string& wallet_name,
                                std::optional<bool> load_on_startup,
                                std::vector<bilingual_str>& warnings)
{
    if (!load_on_startup) return;
    if (load_on_startup.value() && !AddWalletSetting(chain, wallet_name)) {
        warnings.emplace_back(Untranslated("Wallet load on startup setting could not be updated, so wallet may not be loaded next node startup."));
    } else if (!load_on_startup.value() && !RemoveWalletSetting(chain, wallet_name)) {
        warnings.emplace_back(Untranslated("Wallet load on startup setting could not be updated, so wallet may still be loaded next node startup."));
    }
}

/**
 * Refresh mempool status so the wallet is in an internally consistent state and
 * immediately knows the transaction's status: Whether it can be considered
 * trusted and is eligible to be abandoned ...
 */
static void RefreshMempoolStatus(CWalletTx& tx, interfaces::Chain& chain)
{
    if (chain.isInMempool(tx.GetHash())) {
        tx.m_state = TxStateInMempool();
    } else if (tx.state<TxStateInMempool>()) {
        tx.m_state = TxStateInactive();
    }
}

bool AddWallet(WalletContext& context, const std::shared_ptr<CWallet>& wallet)
{
    LOCK(context.wallets_mutex);
    assert(wallet);
    std::vector<std::shared_ptr<CWallet>>::const_iterator i = std::find(context.wallets.begin(), context.wallets.end(), wallet);
    if (i != context.wallets.end()) return false;
    context.wallets.push_back(wallet);
    wallet->ConnectScriptPubKeyManNotifiers();
    wallet->NotifyCanGetAddressesChanged();
    return true;
}

bool RemoveWallet(WalletContext& context, const std::shared_ptr<CWallet>& wallet, std::optional<bool> load_on_start, std::vector<bilingual_str>& warnings)
{
    assert(wallet);

    interfaces::Chain& chain = wallet->chain();
    std::string name = wallet->GetName();
    WITH_LOCK(wallet->cs_wallet, wallet->WriteBestBlock());

    // Unregister with the validation interface which also drops shared pointers.
    wallet->DisconnectChainNotifications();
    ForgetWalletDepositObservations(*wallet);
    {
        LOCK(context.wallets_mutex);
        std::vector<std::shared_ptr<CWallet>>::iterator i = std::find(context.wallets.begin(), context.wallets.end(), wallet);
        if (i == context.wallets.end()) return false;
        context.wallets.erase(i);
    }
    // Notify unload so that upper layers release the shared pointer.
    wallet->NotifyUnload();

    // Write the wallet setting
    UpdateWalletSetting(chain, name, load_on_start, warnings);

    return true;
}

bool RemoveWallet(WalletContext& context, const std::shared_ptr<CWallet>& wallet, std::optional<bool> load_on_start)
{
    std::vector<bilingual_str> warnings;
    return RemoveWallet(context, wallet, load_on_start, warnings);
}

std::vector<std::shared_ptr<CWallet>> GetWallets(WalletContext& context)
{
    LOCK(context.wallets_mutex);
    return context.wallets;
}

std::shared_ptr<CWallet> GetDefaultWallet(WalletContext& context, size_t& count)
{
    LOCK(context.wallets_mutex);
    count = context.wallets.size();
    return count == 1 ? context.wallets[0] : nullptr;
}

std::shared_ptr<CWallet> GetWallet(WalletContext& context, const std::string& name)
{
    LOCK(context.wallets_mutex);
    for (const std::shared_ptr<CWallet>& wallet : context.wallets) {
        if (wallet->GetName() == name) return wallet;
    }
    return nullptr;
}

std::unique_ptr<interfaces::Handler> HandleLoadWallet(WalletContext& context, LoadWalletFn load_wallet)
{
    LOCK(context.wallets_mutex);
    auto it = context.wallet_load_fns.emplace(context.wallet_load_fns.end(), std::move(load_wallet));
    return interfaces::MakeCleanupHandler([&context, it] { LOCK(context.wallets_mutex); context.wallet_load_fns.erase(it); });
}

void NotifyWalletLoaded(WalletContext& context, const std::shared_ptr<CWallet>& wallet)
{
    LOCK(context.wallets_mutex);
    for (auto& load_wallet : context.wallet_load_fns) {
        load_wallet(interfaces::MakeWallet(context, wallet));
    }
}

static GlobalMutex g_loading_wallet_mutex;
static GlobalMutex g_wallet_release_mutex;
static std::condition_variable g_wallet_release_cv;
static std::set<std::string> g_loading_wallet_set GUARDED_BY(g_loading_wallet_mutex);
static std::set<std::string> g_unloading_wallet_set GUARDED_BY(g_wallet_release_mutex);

// Custom deleter for shared_ptr<CWallet>.
static void FlushAndDeleteWallet(CWallet* wallet)
{
    const std::string name = wallet->GetName();
    wallet->WalletLogPrintf("Releasing wallet %s..\n", name);
    wallet->Flush();
    delete wallet;
    // Wallet is now released, notify WaitForDeleteWallet, if any.
    {
        LOCK(g_wallet_release_mutex);
        if (g_unloading_wallet_set.erase(name) == 0) {
            // WaitForDeleteWallet was not called for this wallet, all done.
            return;
        }
    }
    g_wallet_release_cv.notify_all();
}

void WaitForDeleteWallet(std::shared_ptr<CWallet>&& wallet)
{
    // Mark wallet for unloading.
    const std::string name = wallet->GetName();
    {
        LOCK(g_wallet_release_mutex);
        g_unloading_wallet_set.insert(name);
        // Do not expect to be the only one removing this wallet.
        // Multiple threads could simultaneously be waiting for deletion.
    }

    // Time to ditch our shared_ptr and wait for FlushAndDeleteWallet call.
    wallet.reset();
    {
        WAIT_LOCK(g_wallet_release_mutex, lock);
        while (g_unloading_wallet_set.count(name) == 1) {
            g_wallet_release_cv.wait(lock);
        }
    }
}

namespace {
std::shared_ptr<CWallet> LoadWalletInternal(WalletContext& context, const std::string& name, std::optional<bool> load_on_start, const DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    try {
        std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(name, options, status, error);
        if (!database) {
            error = Untranslated("Wallet file verification failed.") + Untranslated(" ") + error;
            return nullptr;
        }

        context.chain->initMessage(_("Loading wallet…"));
        std::shared_ptr<CWallet> wallet = CWallet::Create(context, name, std::move(database), options.create_flags, error, warnings);
        if (!wallet) {
            error = Untranslated("Wallet loading failed.") + Untranslated(" ") + error;
            status = DatabaseStatus::FAILED_LOAD;
            return nullptr;
        }

        if (context.args) {
            bilingual_str watch_err;
            if (!EnsureExchangeWatchOnly(*wallet, *context.args, watch_err)) {
                error = watch_err;
                status = DatabaseStatus::FAILED_LOAD;
                return nullptr;
            }
        }

        NotifyWalletLoaded(context, wallet);
        AddWallet(context, wallet);
        wallet->postInitProcess();

        // Write the wallet setting
        UpdateWalletSetting(*context.chain, name, load_on_start, warnings);

        return wallet;
    } catch (const std::runtime_error& e) {
        error = Untranslated(e.what());
        status = DatabaseStatus::FAILED_LOAD;
        return nullptr;
    }
}

class FastWalletRescanFilter
{
public:
    FastWalletRescanFilter(const CWallet& wallet) : m_wallet(wallet)
    {
        // fast rescanning via block filters is only supported by descriptor wallets right now
        assert(!m_wallet.IsLegacy());

        // create initial filter with scripts from all ScriptPubKeyMans
        for (auto spkm : m_wallet.GetAllScriptPubKeyMans()) {
            auto desc_spkm{dynamic_cast<DescriptorScriptPubKeyMan*>(spkm)};
            assert(desc_spkm != nullptr);
            AddScriptPubKeys(desc_spkm);
            // save each range descriptor's end for possible future filter updates
            if (desc_spkm->IsHDEnabled()) {
                m_last_range_ends.emplace(desc_spkm->GetID(), desc_spkm->GetEndRange());
            }
        }
    }

    void UpdateIfNeeded()
    {
        // repopulate filter with new scripts if top-up has happened since last iteration
        for (const auto& [desc_spkm_id, last_range_end] : m_last_range_ends) {
            auto desc_spkm{dynamic_cast<DescriptorScriptPubKeyMan*>(m_wallet.GetScriptPubKeyMan(desc_spkm_id))};
            assert(desc_spkm != nullptr);
            int32_t current_range_end{desc_spkm->GetEndRange()};
            if (current_range_end > last_range_end) {
                AddScriptPubKeys(desc_spkm, last_range_end);
                m_last_range_ends.at(desc_spkm->GetID()) = current_range_end;
            }
        }
    }

    std::optional<bool> MatchesBlock(const uint256& block_hash) const
    {
        return m_wallet.chain().blockFilterMatchesAny(BlockFilterType::BASIC, block_hash, m_filter_set);
    }

private:
    const CWallet& m_wallet;
    /** Map for keeping track of each range descriptor's last seen end range.
      * This information is used to detect whether new addresses were derived
      * (that is, if the current end range is larger than the saved end range)
      * after processing a block and hence a filter set update is needed to
      * take possible keypool top-ups into account.
      */
    std::map<uint256, int32_t> m_last_range_ends;
    GCSFilter::ElementSet m_filter_set;

    void AddScriptPubKeys(const DescriptorScriptPubKeyMan* desc_spkm, int32_t last_range_end = 0)
    {
        for (const auto& script_pub_key : desc_spkm->GetScriptPubKeys(last_range_end)) {
            m_filter_set.emplace(script_pub_key.begin(), script_pub_key.end());
        }
    }
};
} // namespace

std::shared_ptr<CWallet> LoadWallet(WalletContext& context, const std::string& name, std::optional<bool> load_on_start, const DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    auto result = WITH_LOCK(g_loading_wallet_mutex, return g_loading_wallet_set.insert(name));
    if (!result.second) {
        error = Untranslated("Wallet already loading.");
        status = DatabaseStatus::FAILED_LOAD;
        return nullptr;
    }
    auto wallet = LoadWalletInternal(context, name, load_on_start, options, status, error, warnings);
    WITH_LOCK(g_loading_wallet_mutex, g_loading_wallet_set.erase(result.first));
    return wallet;
}

std::shared_ptr<CWallet> CreateWallet(WalletContext& context, const std::string& name, std::optional<bool> load_on_start, DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    uint64_t wallet_creation_flags = options.create_flags;
    const SecureString& passphrase = options.create_passphrase;

    ArgsManager& args = *Assert(context.args);

    if (wallet_creation_flags & WALLET_FLAG_DESCRIPTORS) options.require_format = DatabaseFormat::SQLITE;
    else if (args.GetBoolArg("-swapbdbendian", false)) {
        options.require_format = DatabaseFormat::BERKELEY_SWAP;
    }

    // Indicate that the wallet is actually supposed to be blank and not just blank to make it encrypted
    bool create_blank = (wallet_creation_flags & WALLET_FLAG_BLANK_WALLET);

    // Born encrypted wallets need to be created blank first.
    if (!passphrase.empty()) {
        wallet_creation_flags |= WALLET_FLAG_BLANK_WALLET;
    }

    // Private keys must be disabled for an external signer wallet
    if ((wallet_creation_flags & WALLET_FLAG_EXTERNAL_SIGNER) && !(wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        error = Untranslated("Private keys must be disabled when using an external signer");
        status = DatabaseStatus::FAILED_CREATE;
        return nullptr;
    }

    // Descriptor support must be enabled for an external signer wallet
    if ((wallet_creation_flags & WALLET_FLAG_EXTERNAL_SIGNER) && !(wallet_creation_flags & WALLET_FLAG_DESCRIPTORS)) {
        error = Untranslated("Descriptor support must be enabled when using an external signer");
        status = DatabaseStatus::FAILED_CREATE;
        return nullptr;
    }

    // Do not allow a passphrase when private keys are disabled
    if (!passphrase.empty() && (wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        error = Untranslated("Passphrase provided but private keys are disabled. A passphrase is only used to encrypt private keys, so cannot be used for wallets with private keys disabled.");
        status = DatabaseStatus::FAILED_CREATE;
        return nullptr;
    }

    // Wallet::Verify will check if we're trying to create a wallet with a duplicate name.
    std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(name, options, status, error);
    if (!database) {
        error = Untranslated("Wallet file verification failed.") + Untranslated(" ") + error;
        status = DatabaseStatus::FAILED_VERIFY;
        return nullptr;
    }

    // Make the wallet
    context.chain->initMessage(_("Loading wallet…"));
    std::shared_ptr<CWallet> wallet = CWallet::Create(context, name, std::move(database), wallet_creation_flags, error, warnings);
    if (!wallet) {
        error = Untranslated("Wallet creation failed.") + Untranslated(" ") + error;
        status = DatabaseStatus::FAILED_CREATE;
        return nullptr;
    }

    // Encrypt the wallet
    if (!passphrase.empty() && !(wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        if (!wallet->EncryptWallet(passphrase)) {
            error = Untranslated("Error: Wallet created but failed to encrypt.");
            status = DatabaseStatus::FAILED_ENCRYPT;
            return nullptr;
        }
        if (!create_blank) {
            // Unlock the wallet
            if (!wallet->Unlock(passphrase)) {
                error = Untranslated("Error: Wallet was encrypted but could not be unlocked");
                status = DatabaseStatus::FAILED_ENCRYPT;
                return nullptr;
            }

            // Set a seed for the wallet
            {
                LOCK(wallet->cs_wallet);
                if (wallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
                    wallet->SetupDescriptorScriptPubKeyMans();
                } else {
                    for (auto spk_man : wallet->GetActiveScriptPubKeyMans()) {
                        if (!spk_man->SetupGeneration()) {
                            error = Untranslated("Unable to generate initial keys");
                            status = DatabaseStatus::FAILED_CREATE;
                            return nullptr;
                        }
                    }
                }
            }

            // Relock the wallet
            wallet->Lock();
        }
    }

    if (context.args) {
        bilingual_str watch_err;
        if (!EnsureExchangeWatchOnly(*wallet, *context.args, watch_err)) {
            error = watch_err;
            status = DatabaseStatus::FAILED_CREATE;
            return nullptr;
        }
    }

    NotifyWalletLoaded(context, wallet);
    AddWallet(context, wallet);
    wallet->postInitProcess();

    // Write the wallet settings
    UpdateWalletSetting(*context.chain, name, load_on_start, warnings);

    status = DatabaseStatus::SUCCESS;
    return wallet;
}

// Re-creates wallet from the backup file by renaming and moving it into the wallet's directory.
// If 'load_after_restore=true', the wallet object will be fully initialized and appended to the context.
std::shared_ptr<CWallet> RestoreWallet(WalletContext& context, const fs::path& backup_file, const std::string& wallet_name, std::optional<bool> load_on_start, DatabaseStatus& status, bilingual_str& error, std::vector<bilingual_str>& warnings, bool load_after_restore)
{
    DatabaseOptions options;
    ReadDatabaseArgs(*context.args, options);
    options.require_existing = true;

    const fs::path wallet_path = fsbridge::AbsPathJoin(GetWalletDir(), fs::u8path(wallet_name));
    auto wallet_file = wallet_path / "wallet.dat";
    std::shared_ptr<CWallet> wallet;
    bool wallet_file_created = false;
    bool copy_complete = false;
    bool created_parent_dir = false;

    try {
        if (!fs::exists(backup_file)) {
            error = Untranslated("Backup file does not exist");
            status = DatabaseStatus::FAILED_INVALID_BACKUP_FILE;
            return nullptr;
        }

        // Wallet directories are allowed to exist, but must not contain wallet.dat.
        if (fs::exists(wallet_path)) {
            if (!fs::is_directory(wallet_path)) {
                error = Untranslated(strprintf("Failed to restore wallet. Database file exists '%s'.", fs::PathToString(wallet_path)));
                status = DatabaseStatus::FAILED_ALREADY_EXISTS;
                return nullptr;
            }

            if (fs::exists(wallet_file)) {
                error = Untranslated(strprintf("Failed to restore wallet. Database file exists in '%s'.", fs::PathToString(wallet_file)));
                status = DatabaseStatus::FAILED_ALREADY_EXISTS;
                return nullptr;
            }
        } else {
            if (!TryCreateDirectories(wallet_path)) {
                error = Untranslated(strprintf("Failed to restore database path '%s'.", fs::PathToString(wallet_path)));
                status = DatabaseStatus::FAILED_ALREADY_EXISTS;
                return nullptr;
            }
            created_parent_dir = true;
        }

        // Open exclusively so a failed copy can only clean up its own file.
        // Keep copy_file's regular-file requirement and source permissions.
        if (!fs::is_regular_file(backup_file)) throw std::runtime_error("Backup is not a regular file");
        using FilePtr = std::unique_ptr<FILE, decltype(&std::fclose)>;
        FilePtr input{fsbridge::fopen(backup_file, "rb"), std::fclose};
        if (!input) throw std::runtime_error("Unable to open wallet backup");
        {
            FilePtr output{fsbridge::fopen(wallet_file, "wbx"), std::fclose};
            if (!output) throw std::runtime_error("Unable to create restored wallet file exclusively");
            wallet_file_created = true;
            fs::permissions(wallet_file, fs::status(backup_file).permissions());
            std::array<unsigned char, 65536> buffer;
            while (const auto count{std::fread(buffer.data(), 1, buffer.size(), input.get())}) {
                if (std::fwrite(buffer.data(), 1, count, output.get()) != count) {
                    throw std::runtime_error("Unable to write restored wallet file");
                }
            }
            if (std::ferror(input.get())) throw std::runtime_error("Unable to read wallet backup");
            // Buffered writes can fail only when the stream is closed.
            if (std::fclose(output.release()) != 0) throw std::runtime_error("Unable to close restored wallet file");
        }
        copy_complete = true;

        if (load_after_restore) {
            wallet = LoadWallet(context, wallet_name, load_on_start, options, status, error, warnings);
        }
    } catch (const std::exception& e) {
        assert(!wallet);
        status = DatabaseStatus::FAILED_LOAD;
        if (!error.empty()) error += Untranslated("\n");
        error += Untranslated(strprintf("Unexpected exception: %s", e.what()));
    }

    // Failed migration rollback copies also need cleanup when no load was requested.
    if (!copy_complete || (load_after_restore && !wallet)) {
        std::error_code cleanup_error;
        if (wallet_file_created) {
            fs::remove(wallet_file, cleanup_error);
            if (cleanup_error) error += Untranslated(strprintf("\nUnable to remove incomplete wallet file: %s", cleanup_error.message()));
        }
        // Never remove unrelated files or assume the directory is still empty.
        if (created_parent_dir) {
            fs::remove(wallet_path, cleanup_error);
            if (cleanup_error) error += Untranslated(strprintf("\nUnable to remove restored wallet directory: %s", cleanup_error.message()));
        }
    }

    if (wallet) {
        LOCK(wallet->cs_wallet);
        // A locked PQ descriptor wallet cannot extend the backup's cached
        // address range during its initial rescan. Unlocking derives keys,
        // but does not revisit blocks already processed while locked.
        if (!wallet->IsLegacy() && wallet->IsCrypted() && wallet->IsLocked() &&
            !wallet->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
            warnings.emplace_back(_("This encrypted wallet was restored while locked. Payments to addresses used after this backup may be missing. Unlock the wallet, refill its keypool with keypoolrefill, then use rescanblockchain to scan the available history. Unlocking alone does not recover those payments. If addresses remain outside the derived range or required blocks are unavailable, recovery is incomplete."));
        }
    }

    return wallet;
}

/** @defgroup mapWallet
 *
 * @{
 */

const CWalletTx* CWallet::GetWalletTx(const uint256& hash) const
{
    AssertLockHeld(cs_wallet);
    const auto it = mapWallet.find(hash);
    if (it == mapWallet.end())
        return nullptr;
    return &(it->second);
}

void CWallet::UpgradeKeyMetadata()
{
    if (IsLocked() || IsWalletFlagSet(WALLET_FLAG_KEY_ORIGIN_METADATA)) {
        return;
    }

    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return;
    }

    spk_man->UpgradeKeyMetadata();
    SetWalletFlag(WALLET_FLAG_KEY_ORIGIN_METADATA);
}

void CWallet::UpgradeDescriptorCache()
{
    if (!IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS) || IsLocked() || IsWalletFlagSet(WALLET_FLAG_LAST_HARDENED_XPUB_CACHED)) {
        return;
    }

    for (ScriptPubKeyMan* spkm : GetAllScriptPubKeyMans()) {
        DescriptorScriptPubKeyMan* desc_spkm = dynamic_cast<DescriptorScriptPubKeyMan*>(spkm);
        desc_spkm->UpgradeDescriptorCache();
    }
    SetWalletFlag(WALLET_FLAG_LAST_HARDENED_XPUB_CACHED);
}

bool CWallet::Unlock(const SecureString& strWalletPassphrase)
{
    CCrypter crypter;
    CKeyingMaterial _vMasterKey;

    {
        LOCK(cs_wallet);
        for (const MasterKeyMap::value_type& pMasterKey : mapMasterKeys)
        {
            if(!crypter.SetKeyFromPassphrase(strWalletPassphrase, pMasterKey.second.vchSalt, pMasterKey.second.nDeriveIterations, pMasterKey.second.nDerivationMethod))
                return false;
            if (!crypter.Decrypt(pMasterKey.second.vchCryptedKey, _vMasterKey))
                continue; // try another master key
            if (Unlock(_vMasterKey)) {
                // Now that we've unlocked, upgrade the key metadata
                UpgradeKeyMetadata();
                // Now that we've unlocked, upgrade the descriptor cache. The
                // upgrade is best-effort: the wallet is already unlocked here,
                // so an exception must not escape to callers that would then
                // skip their relock (walletpassphrase, EncryptWallet,
                // exportwalletbundle). The upgrade flag stays unset, so the
                // upgrade is retried on the next unlock.
                try {
                    UpgradeDescriptorCache();
                } catch (const std::exception& e) {
                    WalletLogPrintf("Descriptor cache upgrade after unlock failed: %s\n", e.what());
                }
                return true;
            }
        }
    }
    return false;
}

bool CWallet::ChangeWalletPassphrase(const SecureString& old_password, const SecureString& new_password)
{
    LOCK2(m_relock_mutex, cs_wallet);
    const bool was_locked = IsLocked();
    struct RestoreLock {
        CWallet& wallet;
        bool restore;
        ~RestoreLock() { if (restore) wallet.Lock(); }
    } restore_lock{*this, was_locked};
    try {
        // Validate the new profile before making a locked wallet accessible.
        for (const auto& [id, master] : mapMasterKeys) {
            (void)id;
            if (master.nDerivationMethod == 2 && (new_password.size() < 14 || new_password.size() > 1024)) return false;
        }
        Lock();
        for (auto& [id, stored] : mapMasterKeys) {
            CCrypter crypter;
            CKeyingMaterial master_key;
            if (!crypter.SetKeyFromPassphrase(old_password, stored.vchSalt, stored.nDeriveIterations, stored.nDerivationMethod) ||
                !crypter.Decrypt(stored.vchCryptedKey, master_key) || !Unlock(master_key)) return false;
            CMasterKey candidate = stored;
            if (candidate.nDerivationMethod == 2) {
                candidate.nDeriveIterations = 310000;
            } else {
                constexpr MillisecondsDouble target{100};
                auto start = SteadyClock::now();
                if (!crypter.SetKeyFromPassphrase(new_password, candidate.vchSalt, candidate.nDeriveIterations, candidate.nDerivationMethod)) return false;
                candidate.nDeriveIterations = static_cast<unsigned int>(candidate.nDeriveIterations * target / (SteadyClock::now() - start));
                start = SteadyClock::now();
                if (!crypter.SetKeyFromPassphrase(new_password, candidate.vchSalt, candidate.nDeriveIterations, candidate.nDerivationMethod)) return false;
                candidate.nDeriveIterations = (candidate.nDeriveIterations + static_cast<unsigned int>(candidate.nDeriveIterations * target / (SteadyClock::now() - start))) / 2;
                candidate.nDeriveIterations = std::max(candidate.nDeriveIterations, 25000U);
            }
            if (!crypter.SetKeyFromPassphrase(new_password, candidate.vchSalt, candidate.nDeriveIterations, candidate.nDerivationMethod) ||
                !crypter.Encrypt(master_key, candidate.vchCryptedKey)) return false;
            if (!WalletBatch(GetDatabase()).WriteMasterKey(id, candidate)) return false;
            stored = std::move(candidate);
            WalletLogPrintf("Wallet passphrase changed to an nDeriveIterations of %i\n", stored.nDeriveIterations);
            return true;
        }
    } catch (const std::exception&) { return false; }
    return false;
}

void CWallet::chainStateFlushed(ChainstateRole role, const CBlockLocator& loc)
{
    // The chain tip may be ahead of asynchronous wallet notifications. The
    // wallet persists its own scan position after block connect/disconnect.
    (void)role;
    (void)loc;
}

void CWallet::SetLastBlockProcessedInMem(int block_height, uint256 block_hash)
{
    AssertLockHeld(cs_wallet);
    m_last_block_processed_height = block_height;
    m_last_block_processed = block_hash;
}

void CWallet::SetLastBlockProcessed(int block_height, uint256 block_hash)
{
    AssertLockHeld(cs_wallet);
    SetLastBlockProcessedInMem(block_height, block_hash);
    WriteBestBlock();
    GetDatabase().IncrementUpdateCounter();
}

void CWallet::SetMinVersion(enum WalletFeature nVersion, WalletBatch* batch_in)
{
    LOCK(cs_wallet);
    if (nWalletVersion >= nVersion)
        return;
    WalletLogPrintf("Setting minversion to %d\n", nVersion);
    nWalletVersion = nVersion;

    {
        WalletBatch* batch = batch_in ? batch_in : new WalletBatch(GetDatabase());
        if (nWalletVersion > 40000)
            batch->WriteMinVersion(nWalletVersion);
        if (!batch_in)
            delete batch;
    }
}

std::set<uint256> CWallet::GetConflicts(const uint256& txid) const
{
    std::set<uint256> result;
    AssertLockHeld(cs_wallet);

    const auto it = mapWallet.find(txid);
    if (it == mapWallet.end())
        return result;
    const CWalletTx& wtx = it->second;

    std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range;

    for (const CTxIn& txin : wtx.tx->vin)
    {
        if (mapTxSpends.count(txin.prevout) <= 1)
            continue;  // No conflict if zero or one spends
        range = mapTxSpends.equal_range(txin.prevout);
        for (TxSpends::const_iterator _it = range.first; _it != range.second; ++_it)
            result.insert(_it->second);
    }
    return result;
}

bool CWallet::HasWalletSpend(const CTransactionRef& tx) const
{
    AssertLockHeld(cs_wallet);
    const Txid& txid = tx->GetHash();
    for (unsigned int i = 0; i < tx->vout.size(); ++i) {
        if (IsSpent(COutPoint(txid, i))) {
            return true;
        }
    }
    return false;
}

void CWallet::Flush()
{
    GetDatabase().Flush();
}

void CWallet::Close()
{
    GetDatabase().Close();
}

void CWallet::SyncMetaData(std::pair<TxSpends::iterator, TxSpends::iterator> range)
{
    // We want all the wallet transactions in range to have the same metadata as
    // the oldest (smallest nOrderPos).
    // So: find smallest nOrderPos:

    int nMinOrderPos = std::numeric_limits<int>::max();
    const CWalletTx* copyFrom = nullptr;
    for (TxSpends::iterator it = range.first; it != range.second; ++it) {
        const CWalletTx* wtx = &mapWallet.at(it->second);
        if (wtx->nOrderPos < nMinOrderPos) {
            nMinOrderPos = wtx->nOrderPos;
            copyFrom = wtx;
        }
    }

    if (!copyFrom) {
        return;
    }

    // Now copy data from copyFrom to rest:
    for (TxSpends::iterator it = range.first; it != range.second; ++it)
    {
        const uint256& hash = it->second;
        CWalletTx* copyTo = &mapWallet.at(hash);
        if (copyFrom == copyTo) continue;
        assert(copyFrom && "Oldest wallet transaction in range assumed to have been found.");
        if (!copyFrom->IsEquivalentTo(*copyTo)) continue;
        copyTo->mapValue = copyFrom->mapValue;
        copyTo->vOrderForm = copyFrom->vOrderForm;
        // fTimeReceivedIsTxTime not copied on purpose
        // nTimeReceived not copied on purpose
        copyTo->nTimeSmart = copyFrom->nTimeSmart;
        copyTo->fFromMe = copyFrom->fFromMe;
        // nOrderPos not copied on purpose
        // cached members not copied on purpose
    }
}

/**
 * Outpoint is spent if any non-conflicted transaction
 * spends it:
 */
bool CWallet::IsSpent(const COutPoint& outpoint) const
{
    std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range;
    range = mapTxSpends.equal_range(outpoint);

    for (TxSpends::const_iterator it = range.first; it != range.second; ++it) {
        const uint256& wtxid = it->second;
        const auto mit = mapWallet.find(wtxid);
        if (mit != mapWallet.end()) {
            const auto& wtx = mit->second;
            if (!wtx.isAbandoned() && !wtx.isBlockConflicted() && !wtx.isMempoolConflicted())
                return true; // Spent
        }
    }
    return false;
}

//! Txids of the wallet transactions that spend outpoint, in any state. Unlike
//! IsSpent, the caller filters by state (abandoned/conflicted/confirmed).
std::vector<uint256> CWallet::GetSpendingTxids(const COutPoint& outpoint) const
{
    AssertLockHeld(cs_wallet);
    std::vector<uint256> txids;
    const auto range = mapTxSpends.equal_range(outpoint);
    for (auto it = range.first; it != range.second; ++it) txids.push_back(it->second);
    return txids;
}

void CWallet::AddToSpends(const COutPoint& outpoint, const uint256& wtxid, WalletBatch* batch)
{
    mapTxSpends.insert(std::make_pair(outpoint, wtxid));

    if (batch) {
        UnlockCoin(outpoint, batch);
    } else {
        WalletBatch temp_batch(GetDatabase());
        UnlockCoin(outpoint, &temp_batch);
    }

    std::pair<TxSpends::iterator, TxSpends::iterator> range;
    range = mapTxSpends.equal_range(outpoint);
    SyncMetaData(range);
}


void CWallet::AddToSpends(const CWalletTx& wtx, WalletBatch* batch)
{
    if (wtx.IsCoinBase()) // Coinbases don't spend anything!
        return;

    for (const CTxIn& txin : wtx.tx->vin)
        AddToSpends(txin.prevout, wtx.GetHash(), batch);
}

void CWallet::InitialiseAddressBookUsed()
{
    for (const auto& entry : mapWallet) {
        const CWalletTx& wtx = entry.second;
        UpdateAddressBookUsed(wtx);
    }
}

void CWallet::UpdateAddressBookUsed(const CWalletTx& wtx)
{
    for (const auto& output : wtx.tx->vout) {
        CTxDestination dest;
        if (!ExtractDestination(output.scriptPubKey, dest)) continue;
        m_address_book[dest].m_used = true;
    }
}

bool CWallet::FindScriptPubKeyUsed(const std::set<CScript>& keys, const std::variant<std::monostate, std::function<void(const CWalletTx&)>, std::function<void(const CWalletTx&, uint32_t)>>& callback) const
{
    AssertLockHeld(cs_wallet);
    bool found_any = false;
    for (const auto& key : keys) {
        CTxDestination dest;
        if (!ExtractDestination(key, dest)) continue;
        const auto& address_book_it = m_address_book.find(dest);
        if (address_book_it == m_address_book.end()) continue;
        if (address_book_it->second.m_used) {
            found_any = true;
            break;
        }
    }
    if (!found_any) return false;
    if (std::holds_alternative<std::monostate>(callback)) return true;

    found_any = false;
    for (const auto& entry : mapWallet) {
        const CWalletTx& wtx = entry.second;
        for (size_t i = 0; i < wtx.tx->vout.size(); ++i) {
            const auto& output = wtx.tx->vout[i];
            if (keys.count(output.scriptPubKey)) {
                found_any = true;
                const auto callback_type = callback.index();
                if (callback_type == 1) {
                    std::get<std::function<void(const CWalletTx&)>>(callback)(wtx);
                    break;
                }
                std::get<std::function<void(const CWalletTx&, uint32_t)>>(callback)(wtx, i);
            }
        }
    }

    return found_any;
}

bool CWallet::EncryptWallet(const SecureString& strWalletPassphrase)
{
    if (IsCrypted())
        return false;

    CKeyingMaterial _vMasterKey;

    CMasterKey kMasterKey;
    CCrypter crypter;
#ifdef BTX_WALLET_CRYPTOCORE
    if (WalletCryptoCoreManifestSelected()) {
        try {
            auto provider = WalletCryptoCoreProvider();
            if (!provider) return false;
            auto master = provider->random(WALLET_CRYPTO_KEY_SIZE);
            _vMasterKey.assign(master.data(), master.data() + master.size());
            auto salt = provider->random(32);
            kMasterKey.vchSalt.assign(salt.data(), salt.data() + salt.size());
            kMasterKey.nDerivationMethod = 2;
            kMasterKey.nDeriveIterations = 310000;
        } catch (const std::exception&) { return false; }
    } else
#endif
    {
    _vMasterKey.resize(WALLET_CRYPTO_KEY_SIZE);
    GetStrongRandBytes(_vMasterKey);


    kMasterKey.vchSalt.resize(WALLET_CRYPTO_SALT_SIZE);
    GetStrongRandBytes(kMasterKey.vchSalt);

    constexpr MillisecondsDouble target{100};
    auto start{SteadyClock::now()};
    crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, 25000, kMasterKey.nDerivationMethod);
    kMasterKey.nDeriveIterations = static_cast<unsigned int>(25000 * target / (SteadyClock::now() - start));

    start = SteadyClock::now();
    crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod);
    kMasterKey.nDeriveIterations = (kMasterKey.nDeriveIterations + static_cast<unsigned int>(kMasterKey.nDeriveIterations * target / (SteadyClock::now() - start))) / 2;

    if (kMasterKey.nDeriveIterations < 25000)
        kMasterKey.nDeriveIterations = 25000;

    }

    WalletLogPrintf("Encrypting Wallet with an nDeriveIterations of %i\n", kMasterKey.nDeriveIterations);

    if (!crypter.SetKeyFromPassphrase(strWalletPassphrase, kMasterKey.vchSalt, kMasterKey.nDeriveIterations, kMasterKey.nDerivationMethod))
        return false;
    if (!crypter.Encrypt(_vMasterKey, kMasterKey.vchCryptedKey))
        return false;

    {
        LOCK2(m_relock_mutex, cs_wallet);
        mapMasterKeys[++nMasterKeyMaxID] = kMasterKey;
        WalletBatch* encrypted_batch = new WalletBatch(GetDatabase());
        if (!encrypted_batch->TxnBegin()) {
            delete encrypted_batch;
            encrypted_batch = nullptr;
            return false;
        }
        encrypted_batch->WriteMasterKey(nMasterKeyMaxID, kMasterKey);

        for (const auto& spk_man_pair : m_spk_managers) {
            auto spk_man = spk_man_pair.second.get();
            if (!spk_man->Encrypt(_vMasterKey, encrypted_batch)) {
                encrypted_batch->TxnAbort();
                delete encrypted_batch;
                encrypted_batch = nullptr;
                // We now probably have half of our keys encrypted in memory, and half not...
                // die and let the user reload the unencrypted wallet.
                assert(false);
            }
        }

        // A bundle restored before encryption stores the PQ master seed in
        // plaintext. Encrypt that record in this same transaction. A blank
        // wallet never reaches the later descriptor setup that would do it.
        {
            std::vector<unsigned char> plain_seed;
            if (encrypted_batch->ReadPQMasterSeed(plain_seed) && !plain_seed.empty()) {
                uint256 iv = GetRandHash();
                std::vector<unsigned char> encrypted_seed;
                constexpr std::string_view kPQMasterSeedPurpose{"pqmasterseed"};
                const bool encrypted = plain_seed.size() == 32 &&
                    EncryptAuthenticatedSecret(_vMasterKey,
                                                std::span<const unsigned char>{plain_seed.data(), plain_seed.size()},
                                                iv,
                                                encrypted_seed,
                                                kPQMasterSeedPurpose) &&
                    !encrypted_seed.empty() &&
                    encrypted_batch->WriteCryptedPQMasterSeed(iv, encrypted_seed) &&
                    encrypted_batch->ErasePQMasterSeed();
                memory_cleanse(plain_seed.data(), plain_seed.size());
                if (!encrypted) {
                    encrypted_batch->TxnAbort();
                    delete encrypted_batch;
                    encrypted_batch = nullptr;
                    assert(false);
                }
            }
        }

        // Encryption was introduced in version 0.4.0
        SetMinVersion(FEATURE_WALLETCRYPT, encrypted_batch);

        if (!encrypted_batch->TxnCommit()) {
            delete encrypted_batch;
            encrypted_batch = nullptr;
            // We now have keys encrypted in memory, but not on disk...
            // die to avoid confusion and let the user reload the unencrypted wallet.
            assert(false);
        }

        delete encrypted_batch;
        encrypted_batch = nullptr;

        Lock();
        Unlock(strWalletPassphrase);

        // If we are using descriptors, make new descriptors with a new seed
        if (IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS) && !IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET)) {
            SetupDescriptorScriptPubKeyMans();
        } else if (auto spk_man = GetLegacyScriptPubKeyMan()) {
            // if we are using HD, replace the HD seed with a new one
            if (spk_man->IsHDEnabled()) {
                if (!spk_man->SetupGeneration(true)) {
                    return false;
                }
            }
        }
        Lock();

        // Need to completely rewrite the wallet file; if we don't, bdb might keep
        // bits of the unencrypted private key in slack space in the database file.
        GetDatabase().Rewrite();

        // BDB seems to have a bad habit of writing old data into
        // slack space in .dat files; that is bad if the old data is
        // unencrypted private keys. So:
        GetDatabase().ReloadDbEnv();

    }
    NotifyStatusChanged(this);

    return true;
}

DBErrors CWallet::ReorderTransactions()
{
    LOCK(cs_wallet);
    WalletBatch batch(GetDatabase());

    // Old wallets didn't have any defined order for transactions
    // Probably a bad idea to change the output of this

    // First: get all CWalletTx into a sorted-by-time multimap.
    typedef std::multimap<int64_t, CWalletTx*> TxItems;
    TxItems txByTime;

    for (auto& entry : mapWallet)
    {
        CWalletTx* wtx = &entry.second;
        txByTime.insert(std::make_pair(wtx->nTimeReceived, wtx));
    }

    nOrderPosNext = 0;
    std::vector<int64_t> nOrderPosOffsets;
    for (TxItems::iterator it = txByTime.begin(); it != txByTime.end(); ++it)
    {
        CWalletTx *const pwtx = (*it).second;
        int64_t& nOrderPos = pwtx->nOrderPos;

        if (nOrderPos == -1)
        {
            nOrderPos = nOrderPosNext++;
            nOrderPosOffsets.push_back(nOrderPos);

            if (!batch.WriteTx(*pwtx))
                return DBErrors::LOAD_FAIL;
        }
        else
        {
            int64_t nOrderPosOff = 0;
            for (const int64_t& nOffsetStart : nOrderPosOffsets)
            {
                if (nOrderPos >= nOffsetStart)
                    ++nOrderPosOff;
            }
            nOrderPos += nOrderPosOff;
            nOrderPosNext = std::max(nOrderPosNext, nOrderPos + 1);

            if (!nOrderPosOff)
                continue;

            // Since we're changing the order, write it back
            if (!batch.WriteTx(*pwtx))
                return DBErrors::LOAD_FAIL;
        }
    }
    batch.WriteOrderPosNext(nOrderPosNext);

    return DBErrors::LOAD_OK;
}

int64_t CWallet::IncOrderPosNext(WalletBatch* batch)
{
    AssertLockHeld(cs_wallet);
    int64_t nRet = nOrderPosNext++;
    if (batch) {
        batch->WriteOrderPosNext(nOrderPosNext);
    } else {
        WalletBatch(GetDatabase()).WriteOrderPosNext(nOrderPosNext);
    }
    return nRet;
}

void CWallet::MarkDirty()
{
    {
        LOCK(cs_wallet);
        for (std::pair<const uint256, CWalletTx>& item : mapWallet)
            item.second.MarkDirty();
    }
}

bool CWallet::MarkReplaced(const uint256& originalHash, const uint256& newHash)
{
    LOCK(cs_wallet);

    auto mi = mapWallet.find(originalHash);

    // There is a bug if MarkReplaced is not called on an existing wallet transaction.
    assert(mi != mapWallet.end());

    CWalletTx& wtx = (*mi).second;

    // Ensure for now that we're not overwriting data
    assert(wtx.mapValue.count("replaced_by_txid") == 0);

    wtx.mapValue["replaced_by_txid"] = newHash.ToString();

    // Refresh mempool status without waiting for transactionRemovedFromMempool or transactionAddedToMempool
    RefreshMempoolStatus(wtx, chain());

    WalletBatch batch(GetDatabase());

    bool success = true;
    if (!batch.WriteTx(wtx)) {
        WalletLogPrintf("%s: Updating batch tx %s failed\n", __func__, wtx.GetHash().ToString());
        success = false;
    }

    NotifyTransactionChanged(originalHash, CT_UPDATED);

    return success;
}

void CWallet::SetSpentKeyState(WalletBatch& batch, const uint256& hash, unsigned int n, bool used, std::set<CTxDestination>& tx_destinations)
{
    AssertLockHeld(cs_wallet);
    const CWalletTx* srctx = GetWalletTx(hash);
    if (!srctx) return;

    CTxDestination dst;
    if (ExtractDestination(srctx->tx->vout[n].scriptPubKey, dst)) {
        if (IsMine(dst)) {
            if (used != IsAddressPreviouslySpent(dst)) {
                if (used) {
                    tx_destinations.insert(dst);
                }
                SetAddressPreviouslySpent(batch, dst, used);
            }
        }
    }
}

bool CWallet::IsSpentKey(const CScript& scriptPubKey) const
{
    AssertLockHeld(cs_wallet);
    CTxDestination dest;
    if (!ExtractDestination(scriptPubKey, dest)) {
        return false;
    }
    if (IsAddressPreviouslySpent(dest)) {
        return true;
    }

    if (LegacyScriptPubKeyMan* spk_man = GetLegacyScriptPubKeyMan()) {
        for (const auto& keyid : GetAffectedKeys(scriptPubKey, *spk_man)) {
            WitnessV0KeyHash wpkh_dest(keyid);
            if (IsAddressPreviouslySpent(wpkh_dest)) {
                return true;
            }
            ScriptHash sh_wpkh_dest(GetScriptForDestination(wpkh_dest));
            if (IsAddressPreviouslySpent(sh_wpkh_dest)) {
                return true;
            }
            PKHash pkh_dest(keyid);
            if (IsAddressPreviouslySpent(pkh_dest)) {
                return true;
            }
        }
    }
    return false;
}

#if HAVE_SYSTEM
/** Run each -walletdepositnotify command once per event. */
static void RunDepositNotifyCommands(const CWallet& wallet, const uint256& hash, const std::vector<UniValue>& events)
{
    if (events.empty()) return;
    const std::vector<std::string> deposit_cmds = gArgs.GetArgs("-walletdepositnotify");
#ifdef WIN32
    const std::string walletname_escaped = "wallet_name_substitution_is_not_available_on_Windows";
#else
    const std::string walletname_escaped = ShellEscape(wallet.GetName());
#endif
    for (const UniValue& ev : events) {
        const std::string ev_name = ev.exists("event") && ev["event"].isStr() ? ev["event"].get_str() : "";
        const std::string json = ev.write();
        for (std::string command : deposit_cmds) {
            ReplaceAll(command, "%s", hash.GetHex());
            ReplaceAll(command, "%e", ev_name);
            ReplaceAll(command, "%w", walletname_escaped);
#ifndef WIN32
            ReplaceAll(command, "%j", ShellEscape(json));
#else
            ReplaceAll(command, "%j", json);
#endif
            std::thread t(runCommand, command);
            t.detach();
        }
    }
}
#endif

CWalletTx* CWallet::AddToWallet(CTransactionRef tx, const TxState& state, const UpdateWalletTxFn& update_wtx, bool fFlushOnClose, bool rescanning_old_block)
{
    LOCK(cs_wallet);

    WalletBatch batch(GetDatabase(), fFlushOnClose);

    uint256 hash = tx->GetHash();

    if (IsWalletFlagSet(WALLET_FLAG_AVOID_REUSE)) {
        // Mark used destinations
        std::set<CTxDestination> tx_destinations;

        for (const CTxIn& txin : tx->vin) {
            const COutPoint& op = txin.prevout;
            SetSpentKeyState(batch, op.hash, op.n, true, tx_destinations);
        }

        MarkDestinationsDirty(tx_destinations);
    }

    // Inserts only if not already there, returns tx inserted or tx found
    auto ret = mapWallet.emplace(std::piecewise_construct, std::forward_as_tuple(hash), std::forward_as_tuple(tx, state));
    CWalletTx& wtx = (*ret.first).second;
    bool fInsertedNew = ret.second;
    if (std::holds_alternative<TxStateConfirmed>(state)) {
        wtx.m_maybe_confirmed_before = true;
    } else if (fInsertedNew) {
        wtx.m_maybe_confirmed_before = false;
    }
    bool fUpdated = update_wtx && update_wtx(wtx, fInsertedNew);
    if (fInsertedNew) {
        wtx.nTimeReceived = GetTime();
        wtx.nOrderPos = IncOrderPosNext(&batch);
        wtx.m_it_wtxOrdered = wtxOrdered.insert(std::make_pair(wtx.nOrderPos, &wtx));
        wtx.nTimeSmart = ComputeTimeSmart(wtx, rescanning_old_block);
        AddToSpends(wtx, &batch);

        // Update birth time when tx time is older than it.
        MaybeUpdateBirthTime(wtx.GetTxTime());
        UpdateAddressBookUsed(wtx);
    }

    if (!fInsertedNew)
    {
        const bool serialized_state_changed =
            TxStateSerializedIndex(wtx.m_state) != TxStateSerializedIndex(state) ||
            TxStateSerializedBlockHash(wtx.m_state) != TxStateSerializedBlockHash(state);
        if (state.index() != wtx.m_state.index() || serialized_state_changed) {
            wtx.m_state = state;
            fUpdated = true;
        }
        // If we have a witness-stripped version of this transaction, and we
        // see a new version with a witness, then we must be upgrading a pre-segwit
        // wallet.  Store the new version of the transaction with the witness,
        // as the stripped-version must be invalid.
        // NOTE: Store all versions of the transaction, instead of just one.
        if (tx->HasWitness() && !wtx.tx->HasWitness()) {
            wtx.SetTx(tx);
            fUpdated = true;
        }
    }

    // Mark inactive coinbase transactions and their descendants as abandoned
    if (wtx.IsCoinBase() && wtx.isInactive()) {
        std::vector<CWalletTx*> txs{&wtx};

        TxStateInactive inactive_state = TxStateInactive{/*abandoned=*/true};

        while (!txs.empty()) {
            CWalletTx* desc_tx = txs.back();
            txs.pop_back();
            desc_tx->m_state = inactive_state;
            // Break caches since we have changed the state
            desc_tx->MarkDirty();
            batch.WriteTx(*desc_tx);
            MarkInputsDirty(desc_tx->tx);
            for (unsigned int i = 0; i < desc_tx->tx->vout.size(); ++i) {
                COutPoint outpoint(desc_tx->GetHash(), i);
                std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(outpoint);
                for (TxSpends::const_iterator it = range.first; it != range.second; ++it) {
                    const auto wit = mapWallet.find(it->second);
                    if (wit != mapWallet.end()) {
                        txs.push_back(&wit->second);
                    }
                }
            }
        }
    }

    //// debug print
    WalletLogPrintf("AddToWallet %s  %s%s %s\n", hash.ToString(), (fInsertedNew ? "new" : ""), (fUpdated ? "update" : ""), TxStateString(state));

    // Write to disk
    if (fInsertedNew || fUpdated)
        if (!batch.WriteTx(wtx))
            return nullptr;

    // Break debit/credit balance caches:
    wtx.MarkDirty();

    // Notify UI of new or updated transaction
    NotifyTransactionChanged(hash, fInsertedNew ? CT_NEW : CT_UPDATED);

    // Notify listeners on new wallet transaction
    CWallet::TransactionAddedToWallet(wtx.tx, TxStateSerializedBlockHash(wtx.m_state));

#if HAVE_SYSTEM
    // notify an external script when a wallet transaction comes in or is updated
    if (!m_notify_tx_changed_scripts.empty()) {
#ifdef WIN32
        // Substituting the wallet name isn't currently supported on windows
        // because windows shell escaping has not been implemented yet:
        // https://github.com/bitcoin/bitcoin/pull/13339#issuecomment-537384875
        // A few ways it could be implemented in the future are described in:
        // https://github.com/bitcoin/bitcoin/pull/13339#issuecomment-461288094
        const std::string walletname_escaped = "wallet_name_substitution_is_not_available_on_Windows";
#else
        const std::string walletname_escaped = ShellEscape(GetName());
#endif
        const std::string txid_hex = hash.GetHex();
        std::string blockhash_hex, blockheight_str;
        if (auto* conf = wtx.state<TxStateConfirmed>()) {
            blockhash_hex = conf->confirmed_block_hash.GetHex();
            blockheight_str = ToString(conf->confirmed_block_height);
        } else {
            blockhash_hex = "unconfirmed";
            blockheight_str = "-1";
        }

        for (std::string command : m_notify_tx_changed_scripts) {
            ReplaceAll(command, "%s", txid_hex);
            ReplaceAll(command, "%b", blockhash_hex);
            ReplaceAll(command, "%h", blockheight_str);
            ReplaceAll(command, "%w", walletname_escaped);

            std::thread t(runCommand, command);
            t.detach(); // thread runs free
        }
    }
    if (!gArgs.GetArgs("-walletdepositnotify").empty()) {
        RunDepositNotifyCommands(*this, hash, DepositNotifyEventsForTx(*this, hash, fInsertedNew));
        // The deposits this transaction spends do not pass through here; report them now.
        if (fInsertedNew) {
            for (const auto& [spent_txid, event] : DepositSpentEventsForTx(*this, hash)) {
                RunDepositNotifyCommands(*this, spent_txid, {event});
            }
        }
    }
#endif

    return &wtx;
}

bool CWallet::LoadToWallet(const uint256& hash, const UpdateWalletTxFn& fill_wtx)
{
    const auto& ins = mapWallet.emplace(std::piecewise_construct, std::forward_as_tuple(hash), std::forward_as_tuple(nullptr, TxStateInactive{}));
    CWalletTx& wtx = ins.first->second;
    if (!fill_wtx(wtx, ins.second)) {
        return false;
    }
    if (/* insertion took place */ ins.second) {
        wtx.m_it_wtxOrdered = wtxOrdered.insert(std::make_pair(wtx.nOrderPos, &wtx));
    }
    AddToSpends(wtx);
    for (const CTxIn& txin : wtx.tx->vin) {
        auto it = mapWallet.find(txin.prevout.hash);
        if (it != mapWallet.end()) {
            CWalletTx& prevtx = it->second;
            if (auto* prev = prevtx.state<TxStateBlockConflicted>()) {
                MarkConflicted(prev->conflicting_block_hash, prev->conflicting_block_height, wtx.GetHash());
            }
        }
    }

    // Update birth time when tx time is older than it.
    MaybeUpdateBirthTime(wtx.GetTxTime());

    return true;
}

bool CWallet::AddToWalletIfInvolvingMe(const CTransactionRef& ptx, const SyncTxState& state, bool fUpdate, bool rescanning_old_block)
{
    const CTransaction& tx = *ptx;
    {
        AssertLockHeld(cs_wallet);

        if (auto* conf = std::get_if<TxStateConfirmed>(&state)) {
            for (const CTxIn& txin : tx.vin) {
                std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(txin.prevout);
                while (range.first != range.second) {
                    if (range.first->second != tx.GetHash()) {
                        WalletLogPrintf("Transaction %s (in block %s) conflicts with wallet transaction %s (both spend %s:%i)\n", tx.GetHash().ToString(), conf->confirmed_block_hash.ToString(), range.first->second.ToString(), range.first->first.hash.ToString(), range.first->first.n);
                        MarkConflicted(conf->confirmed_block_hash, conf->confirmed_block_height, range.first->second);
                    }
                    range.first++;
                }
            }
        }

        bool fExisted = mapWallet.count(tx.GetHash()) != 0;
        if (fExisted && !fUpdate) return false;
        if (fExisted || IsMine(tx) || IsFromMe(tx))
        {
            /* Check if any keys in the wallet keypool that were supposed to be unused
             * have appeared in a new transaction. If so, remove those keys from the keypool.
             * This can happen when restoring an old wallet backup that does not contain
             * the mostly recently created transactions from newer versions of the wallet.
             */

            // loop though all outputs
            for (const CTxOut& txout: tx.vout) {
                for (const auto& spk_man : GetScriptPubKeyMans(txout.scriptPubKey)) {
                    for (auto &dest : spk_man->MarkUnusedAddresses(txout.scriptPubKey)) {
                        // If internal flag is not defined try to infer it from the ScriptPubKeyMan
                        if (!dest.internal.has_value()) {
                            dest.internal = IsInternalScriptPubKeyMan(spk_man);
                        }

                        // skip if can't determine whether it's a receiving address or not
                        if (!dest.internal.has_value()) continue;

                        // If this is a receiving address and it's not in the address book yet
                        // (e.g. it wasn't generated on this node or we're restoring from backup)
                        // add it to the address book for proper transaction accounting
                        if (!*dest.internal && !FindAddressBookEntry(dest.dest, /* allow_change= */ false)) {
                            SetAddressBook(dest.dest, "", AddressPurpose::RECEIVE);
                        }
                    }
                }
            }

            // Block disconnection override an abandoned tx as unconfirmed
            // which means user may have to call abandontransaction again
            TxState tx_state = std::visit([](auto&& s) -> TxState { return s; }, state);
            CWalletTx* wtx = AddToWallet(MakeTransactionRef(tx), tx_state, /*update_wtx=*/nullptr, /*fFlushOnClose=*/false, rescanning_old_block);
            if (!wtx) {
                // Can only be nullptr if there was a db write error (missing db, read-only db or a db engine internal writing error).
                // As we only store arriving transaction in this process, and we don't want an inconsistent state, let's throw an error.
                throw std::runtime_error("DB error adding transaction to wallet, write failed");
            }
            return true;
        }
    }
    return false;
}

bool CWallet::TransactionCanBeAbandoned(const uint256& hashTx) const
{
    LOCK(cs_wallet);
    const CWalletTx* wtx = GetWalletTx(hashTx);
    return wtx && !wtx->isAbandoned() && GetTxDepthInMainChain(*wtx) == 0 && !wtx->InMempool();
}

bool CWallet::SlhdsaFips205ForNextBlock() const
{
    const int next_height = chain().getHeight().value_or(-1) + 1;
    return Params().GetConsensus().IsShieldedC002Active(next_height);
}

std::optional<PQAlgorithm> CWallet::PQSigningAlgoForNextBlock(std::optional<PQAlgorithm> requested) const
{
    if (requested) return requested;
    // The node's own mempool rule, so the wallet switches at the same block.
    if (HaveChain() && chain().isMLDSADisallowedForNextBlock()) return PQAlgorithm::SLH_DSA_128S;
    return std::nullopt;
}

void CWallet::MarkInputsDirty(const CTransactionRef& tx)
{
    for (const CTxIn& txin : tx->vin) {
        auto it = mapWallet.find(txin.prevout.hash);
        if (it != mapWallet.end()) {
            it->second.MarkDirty();
        }
    }
}

bool CWallet::AbandonTransaction(const uint256& hashTx)
{
    LOCK(cs_wallet);
    auto it = mapWallet.find(hashTx);
    assert(it != mapWallet.end());
    return AbandonTransaction(it->second);
}

bool CWallet::AbandonTransaction(CWalletTx& tx)
{
    // Can't mark abandoned if confirmed or in mempool
    if (tx.isConfirmed() || tx.InMempool() || GetTxDepthInMainChain(tx) != 0) {
        return false;
    }

    auto try_updating_state = [this](CWalletTx& wtx) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
        // Skip descendants that are currently confirmed/in-mempool.
        if (wtx.isConfirmed() || wtx.InMempool()) {
            return TxUpdate::UNCHANGED;
        }
        // If already conflicted or abandoned, no need to set abandoned
        if (!wtx.isBlockConflicted() && !wtx.isAbandoned()) {
            wtx.m_state = TxStateInactive{/*abandoned=*/true};
            if (m_shielded_wallet && wtx.tx && wtx.tx->HasShieldedBundle()) {
                LOCK(m_shielded_wallet->cs_shielded);
                m_shielded_wallet->ReleaseAbandonedTransactionSpends(*wtx.tx);
            }
            return TxUpdate::NOTIFY_CHANGED;
        }
        return TxUpdate::UNCHANGED;
    };

    // Iterate over all its outputs, and mark transactions in the wallet that spend them abandoned too.
    // States are not permanent, so these transactions can become unabandoned if they are re-added to the
    // mempool, or confirmed in a block, or conflicted.
    // Note: If the reorged coinbase is re-added to the main chain, the descendants that have not had their
    // states change will remain abandoned and will require manual broadcast if the user wants them.

    RecursiveUpdateTxState(tx.GetHash(), try_updating_state);

    return true;
}

void CWallet::MarkConflicted(const uint256& hashBlock, int conflicting_height, const uint256& hashTx)
{
    LOCK(cs_wallet);

    // If number of conflict confirms cannot be determined, this means
    // that the block is still unknown or not yet part of the main chain,
    // for example when loading the wallet during a reindex. Do nothing in that
    // case.
    if (m_last_block_processed_height < 0 || conflicting_height < 0) {
        return;
    }
    const int64_t conflict_confirms_64 = -DepthFromHeights(m_last_block_processed_height, conflicting_height);
    const int conflictconfirms = SaturatingIntFromInt64(conflict_confirms_64);
    if (conflictconfirms >= 0)
        return;

    auto try_updating_state = [&](CWalletTx& wtx) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
        if (conflictconfirms < GetTxDepthInMainChain(wtx)) {
            // Block is 'more conflicted' than current confirm; update.
            // Mark transaction as conflicted with this block.
            wtx.m_state = TxStateBlockConflicted{hashBlock, conflicting_height};
            return TxUpdate::CHANGED;
        }
        return TxUpdate::UNCHANGED;
    };

    // Iterate over all its outputs, and mark transactions in the wallet that spend them conflicted too.
    RecursiveUpdateTxState(hashTx, try_updating_state);

}

void CWallet::RecursiveUpdateTxState(const uint256& tx_hash, const TryUpdatingStateFn& try_updating_state) {
    // Do not flush the wallet here for performance reasons
    WalletBatch batch(GetDatabase(), false);
    RecursiveUpdateTxState(&batch, tx_hash, try_updating_state);
}

void CWallet::RecursiveUpdateTxState(WalletBatch* batch, const uint256& tx_hash, const TryUpdatingStateFn& try_updating_state) {
    std::set<uint256> todo;
    std::set<uint256> done;
#if HAVE_SYSTEM
    // A conflict (or its removal, or an abandon) changes a deposit's status without
    // going through AddToWallet, so -walletdepositnotify is run from here as well.
    const bool deposit_notify = !gArgs.GetArgs("-walletdepositnotify").empty();
#endif

    todo.insert(tx_hash);

    while (!todo.empty()) {
        uint256 now = *todo.begin();
        todo.erase(now);
        done.insert(now);
        auto it = mapWallet.find(now);
        assert(it != mapWallet.end());
        CWalletTx& wtx = it->second;
#if HAVE_SYSTEM
        std::vector<DepositStatusResult> deposits_before;
        if (deposit_notify) deposits_before = DepositStatusesForTx(*this, now);
#endif

        TxUpdate update_state = try_updating_state(wtx);
        if (update_state != TxUpdate::UNCHANGED) {
            wtx.MarkDirty();
            if (batch) batch->WriteTx(wtx);
            // Iterate over all its outputs, and update those tx states as well (if applicable)
            for (unsigned int i = 0; i < wtx.tx->vout.size(); ++i) {
                std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(COutPoint(Txid::FromUint256(now), i));
                for (TxSpends::const_iterator iter = range.first; iter != range.second; ++iter) {
                    if (!done.count(iter->second)) {
                        todo.insert(iter->second);
                    }
                }
            }

            if (update_state == TxUpdate::NOTIFY_CHANGED) {
                NotifyTransactionChanged(wtx.GetHash(), CT_UPDATED);
            }

            // If a transaction changes its tx state, that usually changes the balance
            // available of the outputs it spends. So force those to be recomputed
            MarkInputsDirty(wtx.tx);
#if HAVE_SYSTEM
            if (deposit_notify) {
                RunDepositNotifyCommands(*this, now, DepositNotifyEventsForStateChange(*this, now, deposits_before));
            }
#endif
        }
    }
}

void CWallet::SyncTransaction(const CTransactionRef& ptx, const SyncTxState& state, bool update_tx, bool rescanning_old_block)
{
    if (!AddToWalletIfInvolvingMe(ptx, state, update_tx, rescanning_old_block))
        return; // Not one of ours

    // If a transaction changes 'conflicted' state, that changes the balance
    // available of the outputs it spends. So force those to be
    // recomputed, also:
    MarkInputsDirty(ptx);
}

void CWallet::transactionAddedToMempool(const CTransactionRef& tx) {
    LOCK(cs_wallet);
    SyncTransaction(tx, TxStateInMempool{});

    if (m_shielded_wallet && tx->HasShieldedBundle()) {
        // cs_wallet before cs_shielded. Shielded mempool tracking records
        // spend reservations here so later selection does not take cs_wallet
        // while cs_shielded is already held.
        LOCK(m_shielded_wallet->cs_shielded);
        m_shielded_wallet->TransactionAddedToMempool(*tx);
    }

    auto it = mapWallet.find(tx->GetHash());
    if (it != mapWallet.end()) {
        RefreshMempoolStatus(it->second, chain());
    }

    const Txid& txid = tx->GetHash();

    for (const CTxIn& tx_in : tx->vin) {
        // For each wallet transaction spending this prevout..
        for (auto range = mapTxSpends.equal_range(tx_in.prevout); range.first != range.second; range.first++) {
            const uint256& spent_id = range.first->second;
            // Skip the recently added tx
            if (spent_id == txid) continue;
            RecursiveUpdateTxState(/*batch=*/nullptr, spent_id, [&txid](CWalletTx& wtx) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
                return wtx.mempool_conflicts.insert(txid).second ? TxUpdate::CHANGED : TxUpdate::UNCHANGED;
            });
        }
    }
}

void CWallet::transactionRemovedFromMempool(const CTransactionRef& tx, MemPoolRemovalReason reason) {
    LOCK(cs_wallet);
    auto it = mapWallet.find(tx->GetHash());
    if (it != mapWallet.end()) {
        RefreshMempoolStatus(it->second, chain());
    }
    // Clean up shielded wallet mempool tracking for evicted transactions.
    // cs_wallet before cs_shielded.
    if (m_shielded_wallet && tx->HasShieldedBundle()) {
        LOCK(m_shielded_wallet->cs_shielded);
        m_shielded_wallet->TransactionRemovedFromMempool(*tx);
    }
    // Handle transactions that were removed from the mempool because they
    // conflict with transactions in a newly connected block.
    if (reason == MemPoolRemovalReason::CONFLICT) {
        // Trigger external -walletnotify notifications for these transactions.
        // Set Status::UNCONFIRMED instead of Status::CONFLICTED for a few reasons:
        //
        // 1. The transactionRemovedFromMempool callback does not currently
        //    provide the conflicting block's hash and height, and for backwards
        //    compatibility reasons it may not be not safe to store conflicted
        //    wallet transactions with a null block hash. See
        //    https://github.com/bitcoin/bitcoin/pull/18600#discussion_r420195993.
        // 2. For most of these transactions, the wallet's internal conflict
        //    detection in the blockConnected handler will subsequently call
        //    MarkConflicted and update them with CONFLICTED status anyway. This
        //    applies to any wallet transaction that has inputs spent in the
        //    block, or that has ancestors in the wallet with inputs spent by
        //    the block.
        // 3. Longstanding behavior since the sync implementation in
        //    https://github.com/bitcoin/bitcoin/pull/9371 and the prior sync
        //    implementation before that was to mark these transactions
        //    unconfirmed rather than conflicted.
        //
        // Nothing described above should be seen as an unchangeable requirement
        // when improving this code in the future. The wallet's heuristics for
        // distinguishing between conflicted and unconfirmed transactions are
        // imperfect, and could be improved in general, see
        // https://github.com/bitcoin-core/bitcoin-devwiki/wiki/Wallet-Transaction-Conflict-Tracking
        SyncTransaction(tx, TxStateInactive{});
    }

    const Txid& txid = tx->GetHash();

    for (const CTxIn& tx_in : tx->vin) {
        // Iterate over all wallet transactions spending txin.prev
        // and recursively mark them as no longer conflicting with
        // txid
        for (auto range = mapTxSpends.equal_range(tx_in.prevout); range.first != range.second; range.first++) {
            const uint256& spent_id = range.first->second;

            RecursiveUpdateTxState(/*batch=*/nullptr, spent_id, [&txid](CWalletTx& wtx) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
                return wtx.mempool_conflicts.erase(txid) ? TxUpdate::CHANGED : TxUpdate::UNCHANGED;
            });
        }
    }
}

interfaces::ChainTipStaleness CWallet::GetTipStaleness() const
{
    AssertLockHeld(cs_wallet);
    if (!HaveChain()) return {};
    return chain().getTipStaleness();
}

bool CWallet::IsChainStaleBehindBestHeader() const
{
    AssertLockHeld(cs_wallet);
    return GetTipStaleness().is_stale;
}

void CWallet::PersistReorgSettlementHold()
{
    AssertLockHeld(cs_wallet);
    WalletReorgSettlementHold hold;
    hold.hold_until_height = m_reorg_hold_until_height;
    hold.hold_until_time = m_reorg_hold_until_time;
    hold.last_disconnected_height = m_last_reorg_disconnected_height;
    hold.last_disconnected_block = m_last_reorg_disconnected_block;
    WalletBatch batch(GetDatabase());
    if (!batch.WriteReorgSettlementHold(hold)) {
        WalletLogPrintf("ReorgSettlementHold: failed to persist wallet hold state\n");
    }
}

void CWallet::ExtendReorgSettlementHold(const int base_height, const bool force_persist)
{
    AssertLockHeld(cs_wallet);
    bool changed{force_persist};

    if (m_reorg_hold_blocks > 0 && base_height >= 0) {
        const int64_t hold_until_height = std::min<int64_t>(
            std::numeric_limits<int>::max(),
            static_cast<int64_t>(base_height) + static_cast<int64_t>(m_reorg_hold_blocks));
        if (hold_until_height > m_reorg_hold_until_height) {
            m_reorg_hold_until_height = static_cast<int>(hold_until_height);
            changed = true;
        }
    }

    if (changed) PersistReorgSettlementHold();
}

void CWallet::blockConnected(ChainstateRole role, const interfaces::BlockInfo& block)
{
    assert(block.data);
    {
        LOCK(cs_wallet);

        switch (role) {
            case ChainstateRole::BACKGROUND:
                m_background_validation_height = block.height;
                return;
            case ChainstateRole::ASSUMEDVALID:
                if (m_background_validation_height == -1) {
                    m_background_validation_height = 0;
                }
                break;
            case ChainstateRole::NORMAL:
                m_background_validation_height = -1;
                break;
        } // no default case, so the compiler can warn about missing cases

        SetLastBlockProcessedInMem(block.height, block.hash);
        if (m_reorg_hold_pending_tip_update) {
            ExtendReorgSettlementHold(block.height, /*force_persist=*/false);
        }

        // No need to scan block if it was created before the wallet birthday.
        // Uses chain max time and twice the grace period to adjust time for block time variability.
        if (block.chain_time_max >= m_birth_time.load() - (TIMESTAMP_WINDOW * 2)) {
            // Scan block
            for (size_t index = 0; index < block.data->vtx.size(); index++) {
                SyncTransaction(block.data->vtx[index], TxStateConfirmed{block.hash, block.height, static_cast<int>(index)});
                transactionRemovedFromMempool(block.data->vtx[index], MemPoolRemovalReason::BLOCK);
            }
            if (m_shielded_wallet) {
                LOCK(m_shielded_wallet->cs_shielded);
                m_shielded_wallet->ScanBlock(*block.data, block.height);
            }

            // Auto-shield mature coinbase outputs into the shielded pool. Opt-in (default off) for
            // fund preservation: mined rewards stay as PQ transparent (P2MR) outputs, with no
            // shielded-proof soundness exposure, until the operator chooses privacy.
            if (m_shielded_wallet && gArgs.GetBoolArg("-autoshieldcoinbase", false)) {
                MaybeAutoShieldCoinbase();
            }
        }

        NoteBlockConnected(*this, block.hash, block.height, block.data->vtx);

        // Persist the locator only after all transparent and shielded state for
        // this block has been processed.
        WriteBestBlock();
        GetDatabase().IncrementUpdateCounter();
    }

    MaybeReconcileArchivedBridgeOperations();
    MaybeRecoverPendingBridgeOperations();
}

// Send the current mempool transactions to transactionAddedToMempool.
// requestMempoolTransactions takes cs_main and mempool.cs, and the callback
// then takes cs_shielded. Other paths call the chain, and so take cs_main,
// while they hold cs_shielded: the unlock path, and RPCs that do not hold
// cs_wallet (z_sweeptotransparent, the z_sendmany fee estimate). Take
// cs_shielded here first so that it always comes before cs_main.
// cs_shielded is a RecursiveMutex, so the callback takes it again without
// adding a lock order.
static void ReplayMempoolTransactions(CWallet& wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    if (wallet.m_shielded_wallet) {
        LOCK(wallet.m_shielded_wallet->cs_shielded);
        wallet.chain().requestMempoolTransactions(wallet);
        return;
    }
    wallet.chain().requestMempoolTransactions(wallet);
}

bool CWallet::RehydrateShieldedStateAfterUnlock()
{
    AssertLockHeld(cs_wallet);
    // When the wallet was loaded or scanned while locked, LoadPersistedState
    // kept only the tree-only fallback (no keys, no notes). Rehydrating
    // decrypts the full persisted state and catches up with the chain.
    bool rehydrated{false};
    if (m_shielded_wallet) {
        // cs_wallet is already held; take cs_shielded second.
        LOCK(m_shielded_wallet->cs_shielded);
        rehydrated = m_shielded_wallet->MaybeRehydrateSpendingKeys();
    }
    // The mempool pass at load found no note of an unconfirmed transaction
    // while the keys were missing. Now that they are loaded, go over it again.
    if (rehydrated) ReplayMempoolTransactions(*this);
    return rehydrated;
}

void CWallet::AbandonStuckShieldingTransactions()
{
    AssertLockHeld(cs_wallet);

    int abandoned_count{0};
    for (auto& [txid, wtx] : mapWallet) {
        if (!wtx.tx->HasShieldedBundle()) continue;
        if (wtx.isAbandoned() || wtx.isBlockConflicted()) continue;
        if (GetTxDepthInMainChain(wtx) != 0) continue;
        // Use chain().isInMempool() rather than wtx.InMempool() because the
        // wallet tx state may be stale: a tx saved as TxStateInMempool in a
        // prior session retains that state on reload even though it is no
        // longer in the actual mempool.
        if (chain().isInMempool(wtx.GetHash())) continue;

        WalletLogPrintf("AbandonStuckShieldingTransactions: abandoning stuck shielding tx %s\n",
                        txid.GetHex());
        AbandonTransaction(wtx);
        ++abandoned_count;
    }
    if (abandoned_count > 0) {
        WalletLogPrintf("AbandonStuckShieldingTransactions: abandoned %d stuck shielding transaction(s)\n", abandoned_count);
    }
}

void CWallet::MaybeAutoShieldCoinbase()
{
    AssertLockHeld(cs_wallet);
    if (!m_shielded_wallet) return;
    if (IsLocked()) return;
    if (chain().shutdownRequested()) return;
    if (m_last_block_processed_height < m_autoshield_retry_after_height) return;

    const int32_t build_height =
        m_last_block_processed_height >= std::numeric_limits<int32_t>::max() - 1
            ? std::numeric_limits<int32_t>::max()
            : m_last_block_processed_height + 1;
    const auto& consensus = Params().GetConsensus();
    if (consensus.IsShieldedPoolCreditDisabled(build_height)) {
        m_autoshield_retry_after_height = std::numeric_limits<int>::max();
        WalletLogPrintf("AutoShieldCoinbase: disabled at height %d because shielded pool credits are disabled\n",
                        build_height);
        return;
    }

    // Fund-preservation gate: do not auto-sweep mined rewards into the shielded pool until the
    // C-002 shielded-pool hardening has activated. Until then the pool's per-tx value/serial
    // bindings are not yet in force, so we keep coinbase as post-quantum transparent (P2MR)
    // outputs, which carry no shielded-proof soundness exposure. Default floor = the C-002 height
    // (0 on regtest, where C-002 is treated as active early for testing); operator-overridable.
    const int32_t default_autoshield_min_height =
        gArgs.GetChainType() == ChainType::REGTEST ? 0 : consensus.nShieldedC002ActivationHeight;
    const int32_t autoshield_min_height = static_cast<int32_t>(
        gArgs.GetIntArg("-autoshieldcoinbaseminheight", default_autoshield_min_height));
    if (m_last_block_processed_height < autoshield_min_height) return;

    static constexpr int AUTO_SHIELD_RETRY_BLOCKS{25};

    try {
        // Clean up stuck shielding transactions before looking for new outputs
        // to shield. This reclaims coinbase outputs that were locked by
        // previously-failed auto-shield attempts.
        AbandonStuckShieldingTransactions();

        // Collect mature, unspent coinbase outputs owned by this wallet.
        std::vector<COutPoint> mature_coinbase_utxos;
        CAmount total_in{0};
        static constexpr int AUTO_SHIELD_BATCH_LIMIT{50};
        std::map<CScript, bool> script_signable_cache;
        bool saw_unsignable_candidate{false};
        const auto can_sign_script = [&](const uint256& txid, const CWalletTx& wtx, uint32_t n) -> bool {
            const CScript& script_pub_key = wtx.tx->vout[n].scriptPubKey;
            const auto cache_it = script_signable_cache.find(script_pub_key);
            if (cache_it != script_signable_cache.end()) {
                return cache_it->second;
            }

            bool can_sign = false;
            const CAmount input_value = wtx.tx->vout[n].nValue;
            if (MoneyRange(input_value) && input_value > 0) {
                CMutableTransaction probe_tx;
                probe_tx.version = CTransaction::CURRENT_VERSION;
                const COutPoint probe_outpoint{Txid::FromUint256(txid), n};
                probe_tx.vin.emplace_back(probe_outpoint);

                const CAmount probe_fee{1000};
                if (input_value > probe_fee) {
                    probe_tx.vout.emplace_back(input_value - probe_fee, script_pub_key);
                } else {
                    probe_tx.vout.emplace_back(input_value, script_pub_key);
                }

                std::map<COutPoint, Coin> coins;
                const int prev_height = wtx.state<TxStateConfirmed>() ? wtx.state<TxStateConfirmed>()->confirmed_block_height : 0;
                coins.emplace(probe_outpoint, Coin(wtx.tx->vout[n], prev_height, wtx.IsCoinBase()));

                std::map<int, bilingual_str> input_errors;
                can_sign = SignTransaction(probe_tx, coins, SIGHASH_DEFAULT, input_errors);
                if (!can_sign && !input_errors.empty()) {
                    const auto& [input_index, err] = *input_errors.begin();
                    WalletLogPrintf("AutoShieldCoinbase: unsignable script probe input=%d err=%s\n",
                                    input_index,
                                    err.original);
                }
            }

            script_signable_cache.emplace(script_pub_key, can_sign);
            return can_sign;
        };

        for (const auto& [txid, wtx] : mapWallet) {
            if (!wtx.IsCoinBase()) continue;
            if (GetTxBlocksToMaturity(wtx) > 0) continue;
            for (uint32_t n = 0; n < wtx.tx->vout.size(); ++n) {
                if (!(IsMine(wtx.tx->vout[n]) & ISMINE_SPENDABLE)) continue;
                if (!can_sign_script(txid, wtx, n)) {
                    saw_unsignable_candidate = true;
                    continue;
                }
                const COutPoint outpoint{Txid::FromUint256(txid), n};
                if (IsSpent(outpoint)) continue;
                if (IsLockedCoin(outpoint)) continue;
                const auto next = CheckedAdd(total_in, wtx.tx->vout[n].nValue);
                if (!next || !MoneyRange(*next)) break;
                if (*next - 10000 > MAX_SHIELDED_AUTO_SHIELD_OUTPUT_VALUE) break;
                mature_coinbase_utxos.push_back(outpoint);
                total_in = *next;
                if (static_cast<int>(mature_coinbase_utxos.size()) >= AUTO_SHIELD_BATCH_LIMIT) break;
            }
            if (static_cast<int>(mature_coinbase_utxos.size()) >= AUTO_SHIELD_BATCH_LIMIT) break;
        }

        if (mature_coinbase_utxos.empty()) {
            if (saw_unsignable_candidate) {
                m_autoshield_retry_after_height = m_last_block_processed_height + AUTO_SHIELD_RETRY_BLOCKS;
                WalletLogPrintf("AutoShieldCoinbase: no signable mature coinbase outputs, next retry at height %d\n",
                                m_autoshield_retry_after_height);
            }
            return;
        }

        WalletLogPrintf("AutoShieldCoinbase: found %d mature signable coinbase outputs totaling %s, shielding...\n",
                        mature_coinbase_utxos.size(), FormatMoney(total_in));

        CAmount fee = shielded::RoundShieldedFeeToCanonicalBucket(
            /*fee=*/10000,
            consensus,
            build_height);
        std::optional<CMutableTransaction> mtx;
        for (int attempt = 0; attempt < 3; ++attempt) {
            {
                LOCK(m_shielded_wallet->cs_shielded);
                mtx = m_shielded_wallet->ShieldFunds(mature_coinbase_utxos, fee);
            }
            if (!mtx.has_value()) break;

            const CTransaction candidate_tx{*mtx};
            const CAmount required_fee = RequiredShieldedMempoolFee(*this, candidate_tx);
            if (fee >= required_fee) break;

            WalletLogPrintf("AutoShieldCoinbase: fee %s below required relay floor %s, rebuilding\n",
                            FormatMoney(fee),
                            FormatMoney(required_fee));
            fee = shielded::RoundShieldedFeeToCanonicalBucket(
                required_fee,
                consensus,
                build_height);
            mtx.reset();
        }
        if (!mtx.has_value()) {
            m_autoshield_retry_after_height = m_last_block_processed_height + AUTO_SHIELD_RETRY_BLOCKS;
            WalletLogPrintf("AutoShieldCoinbase: failed to build shielding transaction, next retry at height %d\n",
                            m_autoshield_retry_after_height);
            return;
        }

        CTransactionRef tx = MakeTransactionRef(std::move(*mtx));
        CommitTransaction(tx, /*mapValue=*/{}, /*orderForm=*/{}, /*bypass_maxtxfee=*/true);

        if (GetBroadcastTransactions()) {
            if (chain().shutdownRequested()) {
                WalletLogPrintf("AutoShieldCoinbase: shutdown requested before broadcast, abandoning tx %s\n",
                                tx->GetHash().GetHex());
                AbandonTransaction(tx->GetHash());
                m_autoshield_retry_after_height = m_last_block_processed_height + 1;
                return;
            }
            std::string err_string;
            chain().broadcastTransaction(tx, DEFAULT_TRANSACTION_MAXFEE, /*relay=*/true, err_string);
            if (!err_string.empty()) {
                WalletLogPrintf("AutoShieldCoinbase: broadcast failed: %s, abandoning tx %s\n",
                                err_string, tx->GetHash().GetHex());
                AbandonTransaction(tx->GetHash());
                m_autoshield_retry_after_height = m_last_block_processed_height + AUTO_SHIELD_RETRY_BLOCKS;
                return;
            }
        }

        m_autoshield_retry_after_height = m_last_block_processed_height + 1;
        WalletLogPrintf("AutoShieldCoinbase: shielded %d coinbase outputs (%s) in tx %s\n",
                        mature_coinbase_utxos.size(),
                        FormatMoney(total_in),
                        tx->GetHash().GetHex());
    } catch (const std::exception& e) {
        m_autoshield_retry_after_height = m_last_block_processed_height + AUTO_SHIELD_RETRY_BLOCKS;
        WalletLogPrintf("AutoShieldCoinbase: exception while shielding: %s (next retry at height %d)\n",
                        e.what(),
                        m_autoshield_retry_after_height);
    } catch (...) {
        m_autoshield_retry_after_height = m_last_block_processed_height + AUTO_SHIELD_RETRY_BLOCKS;
        WalletLogPrintf("AutoShieldCoinbase: unknown exception while shielding (next retry at height %d)\n",
                        m_autoshield_retry_after_height);
    }
}

void CWallet::blockDisconnected(const interfaces::BlockInfo& block)
{
    assert(block.data);
    {
        LOCK(cs_wallet);

        // At block disconnection, this will change an abandoned transaction to
        // be unconfirmed, whether or not the transaction is added back to the mempool.
        // User may have to call abandontransaction again. It may be addressed in the
        // future with a stickier abandoned state or even removing abandontransaction call.
        SetLastBlockProcessedInMem(block.height - 1, *Assert(block.prev_hash));

        if (m_reorg_hold_blocks > 0 || m_reorg_hold_seconds > 0) {
            const bool new_reorg_sequence = !m_reorg_hold_pending_tip_update;
            m_reorg_hold_pending_tip_update = true;
            bool metadata_changed{false};
            if (new_reorg_sequence || block.height > m_last_reorg_disconnected_height) {
                m_last_reorg_disconnected_height = block.height;
                m_last_reorg_disconnected_block = block.hash;
                metadata_changed = true;
            }

            bool time_changed{false};
            if (m_reorg_hold_seconds > 0) {
                const int64_t now = GetTime();
                const int64_t hold_until_time =
                    now > std::numeric_limits<int64_t>::max() - static_cast<int64_t>(m_reorg_hold_seconds)
                        ? std::numeric_limits<int64_t>::max()
                        : now + static_cast<int64_t>(m_reorg_hold_seconds);
                if (hold_until_time > m_reorg_hold_until_time) {
                    m_reorg_hold_until_time = hold_until_time;
                    time_changed = true;
                }
            }

            int hold_base_height = m_last_block_processed_height;
            if (const std::optional<int> chain_height = chain().getHeight()) {
                hold_base_height = std::max(hold_base_height, *chain_height);
            }
            const int prior_hold_until = m_reorg_hold_until_height;
            ExtendReorgSettlementHold(hold_base_height, metadata_changed || time_changed);
            if (m_reorg_hold_until_height > prior_hold_until || metadata_changed || time_changed) {
                WalletLogPrintf("ReorgSettlementHold: disconnected block %s height=%d, holding settlement-safe wallet RPCs until height %d and time %d (%u block/%u second policy)\n",
                                m_last_reorg_disconnected_block.GetHex(),
                                m_last_reorg_disconnected_height,
                                m_reorg_hold_until_height,
                                m_reorg_hold_until_time,
                                m_reorg_hold_blocks,
                                m_reorg_hold_seconds);
            }
        }

        int disconnect_height = block.height;

        for (size_t index = 0; index < block.data->vtx.size(); index++) {
            const CTransactionRef& ptx = Assert(block.data)->vtx[index];
            // Coinbase transactions are not only inactive but also abandoned,
            // meaning they should never be relayed standalone via the p2p protocol.
            SyncTransaction(ptx, TxStateInactive{/*abandoned=*/index == 0});

            for (const CTxIn& tx_in : ptx->vin) {
                // No other wallet transactions conflicted with this transaction
                if (mapTxSpends.count(tx_in.prevout) < 1) continue;

                std::pair<TxSpends::const_iterator, TxSpends::const_iterator> range = mapTxSpends.equal_range(tx_in.prevout);

                // For all of the spends that conflict with this transaction
                for (TxSpends::const_iterator _it = range.first; _it != range.second; ++_it) {
                    CWalletTx& wtx = mapWallet.find(_it->second)->second;

                    if (!wtx.isBlockConflicted()) continue;

                    auto try_updating_state = [&](CWalletTx& tx) {
                        if (!tx.isBlockConflicted()) return TxUpdate::UNCHANGED;
                        if (tx.state<TxStateBlockConflicted>()->conflicting_block_height >= disconnect_height) {
                            tx.m_state = TxStateInactive{};
                            return TxUpdate::CHANGED;
                        }
                        return TxUpdate::UNCHANGED;
                    };

                    RecursiveUpdateTxState(wtx.tx->GetHash(), try_updating_state);
                }
            }
        }

        NoteBlockDisconnected(*this, block.hash, block.height, block.data->vtx);

        if (m_shielded_wallet) {
            LOCK(m_shielded_wallet->cs_shielded);
            m_shielded_wallet->UndoBlock(*block.data, block.height);
        }

        // Persist only after the disconnected block has been fully undone.
        WriteBestBlock();
        GetDatabase().IncrementUpdateCounter();
    }

    MaybeReconcileArchivedBridgeOperations();
}

void CWallet::updatedBlockTip()
{
    m_best_block_time = GetTime();
    LOCK(cs_wallet);
    if (m_reorg_hold_pending_tip_update) {
        int hold_base_height = m_last_block_processed_height;
        if (const std::optional<int> chain_height = chain().getHeight()) {
            hold_base_height = std::max(hold_base_height, *chain_height);
        }
        ExtendReorgSettlementHold(hold_base_height, /*force_persist=*/false);
        if (m_last_reorg_disconnected_height < 0 || hold_base_height >= m_last_reorg_disconnected_height) {
            m_reorg_hold_pending_tip_update = false;
        }
    }
}

void CWallet::BlockUntilSyncedToCurrentChain() const {
    AssertLockNotHeld(cs_wallet);
    // Skip the queue-draining stuff if we know we're caught up with
    // chain().Tip(), otherwise put a callback in the validation interface queue and wait
    // for the queue to drain enough to execute it (indicating we are caught up
    // at least with the time we entered this function).
    uint256 last_block_hash = WITH_LOCK(cs_wallet, return m_last_block_processed);
    chain().waitForNotificationsIfTipChanged(last_block_hash);
}

// Note that this function doesn't distinguish between a 0-valued input,
// and a not-"is mine" (according to the filter) input.
CAmount CWallet::GetDebit(const CTxIn &txin, const isminefilter& filter) const
{
    {
        LOCK(cs_wallet);
        const auto mi = mapWallet.find(txin.prevout.hash);
        if (mi != mapWallet.end())
        {
            const CWalletTx& prev = (*mi).second;
            if (txin.prevout.n < prev.tx->vout.size())
                if (IsMine(prev.tx->vout[txin.prevout.n]) & filter)
                    return prev.tx->vout[txin.prevout.n].nValue;
        }
    }
    return 0;
}

isminetype CWallet::IsMine(const CTxOut& txout) const
{
    AssertLockHeld(cs_wallet);
    return IsMine(txout.scriptPubKey);
}

isminetype CWallet::IsMine(const CTxDestination& dest) const
{
    AssertLockHeld(cs_wallet);
    return IsMine(GetScriptForDestination(dest));
}

isminetype CWallet::IsMine(const CScript& script) const
{
    AssertLockHeld(cs_wallet);

    // Search the cache so that IsMine is called only on the relevant SPKMs instead of on everything in m_spk_managers
    const auto& it = m_cached_spks.find(script);
    if (it != m_cached_spks.end()) {
        isminetype res = ISMINE_NO;
        for (const auto& spkm : it->second) {
            res = std::max(res, spkm->IsMine(script));
        }
        Assume(res == ISMINE_SPENDABLE);
        return res;
    }

    // Legacy wallet
    if (LegacyScriptPubKeyMan* spkm = GetLegacyScriptPubKeyMan()) {
        return spkm->IsMine(script);
    }

    return ISMINE_NO;
}

bool CWallet::IsMine(const CTransaction& tx) const
{
    AssertLockHeld(cs_wallet);
    for (const CTxOut& txout : tx.vout)
        if (IsMine(txout))
            return true;
    return false;
}

isminetype CWallet::IsMine(const COutPoint& outpoint) const
{
    AssertLockHeld(cs_wallet);
    auto wtx = GetWalletTx(outpoint.hash);
    if (!wtx) {
        return ISMINE_NO;
    }
    if (outpoint.n >= wtx->tx->vout.size()) {
        return ISMINE_NO;
    }
    return IsMine(wtx->tx->vout[outpoint.n]);
}

bool CWallet::IsFromMe(const CTransaction& tx) const
{
    LOCK(cs_wallet);
    for (const CTxIn& txin : tx.vin) {
        if (IsMine(txin.prevout)) return true;
    }
    return false;
}

CAmount CWallet::GetDebit(const CTransaction& tx, const isminefilter& filter) const
{
    CAmount nDebit = 0;
    for (const CTxIn& txin : tx.vin)
    {
        nDebit += GetDebit(txin, filter);
        if (!MoneyRange(nDebit))
            throw std::runtime_error(std::string(__func__) + ": value out of range");
    }
    return nDebit;
}

bool CWallet::IsHDEnabled() const
{
    // All Active ScriptPubKeyMans must be HD for this to be true
    bool result = false;
    for (const auto& spk_man : GetActiveScriptPubKeyMans()) {
        if (!spk_man->IsHDEnabled()) return false;
        result = true;
    }
    return result;
}

bool CWallet::CanGetAddresses(bool internal) const
{
    LOCK(cs_wallet);
    if (m_spk_managers.empty()) return false;
    for (OutputType t : OUTPUT_TYPES) {
        auto spk_man = GetScriptPubKeyMan(t, internal);
        if (spk_man && spk_man->CanGetAddresses(internal)) {
            return true;
        }
    }
    return false;
}

void CWallet::SetWalletFlag(uint64_t flags)
{
    WalletBatch batch(GetDatabase());
    return SetWalletFlagWithDB(batch, flags);
}

void CWallet::SetWalletFlagWithDB(WalletBatch& batch, uint64_t flags)
{
    LOCK(cs_wallet);
    m_wallet_flags |= flags;
    if (!batch.WriteWalletFlags(m_wallet_flags))
        throw std::runtime_error(std::string(__func__) + ": writing wallet flags failed");
}

void CWallet::UnsetWalletFlag(uint64_t flag)
{
    WalletBatch batch(GetDatabase());
    UnsetWalletFlagWithDB(batch, flag);
}

void CWallet::UnsetWalletFlagWithDB(WalletBatch& batch, uint64_t flag)
{
    LOCK(cs_wallet);
    m_wallet_flags &= ~flag;
    if (!batch.WriteWalletFlags(m_wallet_flags))
        throw std::runtime_error(std::string(__func__) + ": writing wallet flags failed");
}

void CWallet::UnsetBlankWalletFlag(WalletBatch& batch)
{
    UnsetWalletFlagWithDB(batch, WALLET_FLAG_BLANK_WALLET);
}

bool CWallet::IsWalletFlagSet(uint64_t flag) const
{
    return (m_wallet_flags & flag);
}

bool CWallet::LoadWalletFlags(uint64_t flags)
{
    LOCK(cs_wallet);
    if (((flags & KNOWN_WALLET_FLAGS) >> 32) ^ (flags >> 32)) {
        // contains unknown non-tolerable wallet flags
        return false;
    }
    m_wallet_flags = flags;

    return true;
}

void CWallet::InitWalletFlags(uint64_t flags)
{
    LOCK(cs_wallet);

    // We should never be writing unknown non-tolerable wallet flags
    assert(((flags & KNOWN_WALLET_FLAGS) >> 32) == (flags >> 32));
    // This should only be used once, when creating a new wallet - so current flags are expected to be blank
    assert(m_wallet_flags == 0);

    if (!WalletBatch(GetDatabase()).WriteWalletFlags(flags)) {
        throw std::runtime_error(std::string(__func__) + ": writing wallet flags failed");
    }

    if (!LoadWalletFlags(flags)) assert(false);
}

bool CWallet::ImportScripts(const std::set<CScript> scripts, int64_t timestamp)
{
    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return false;
    }
    LOCK(spk_man->cs_KeyStore);
    return spk_man->ImportScripts(scripts, timestamp);
}

bool CWallet::ImportPrivKeys(const std::map<CKeyID, CKey>& privkey_map, const int64_t timestamp)
{
    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return false;
    }
    LOCK(spk_man->cs_KeyStore);
    return spk_man->ImportPrivKeys(privkey_map, timestamp);
}

bool CWallet::ImportPubKeys(const std::vector<std::pair<CKeyID, bool>>& ordered_pubkeys, const std::map<CKeyID, CPubKey>& pubkey_map, const std::map<CKeyID, std::pair<CPubKey, KeyOriginInfo>>& key_origins, const bool add_keypool, const int64_t timestamp)
{
    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return false;
    }
    LOCK(spk_man->cs_KeyStore);
    return spk_man->ImportPubKeys(ordered_pubkeys, pubkey_map, key_origins, add_keypool, timestamp);
}

bool CWallet::ImportScriptPubKeys(const std::string& label, const std::set<CScript>& script_pub_keys, const bool have_solving_data, const bool apply_label, const int64_t timestamp)
{
    auto spk_man = GetLegacyScriptPubKeyMan();
    if (!spk_man) {
        return false;
    }
    LOCK(spk_man->cs_KeyStore);
    if (!spk_man->ImportScriptPubKeys(script_pub_keys, have_solving_data, timestamp)) {
        return false;
    }
    if (apply_label) {
        WalletBatch batch(GetDatabase());
        for (const CScript& script : script_pub_keys) {
            CTxDestination dest;
            ExtractDestination(script, dest);
            if (IsValidDestination(dest)) {
                SetAddressBookWithDB(batch, dest, label, AddressPurpose::RECEIVE);
            }
        }
    }
    return true;
}

void CWallet::MaybeUpdateBirthTime(int64_t time)
{
    int64_t birthtime = m_birth_time.load();
    if (time < birthtime) {
        m_birth_time = time;
    }
}

/**
 * Scan active chain for relevant transactions after importing keys. This should
 * be called whenever new keys are added to the wallet, with the oldest key
 * creation time.
 *
 * @return Earliest timestamp that could be successfully scanned from. Timestamp
 * returned will be higher than startTime if relevant blocks could not be read.
 */
int64_t CWallet::RescanFromTime(int64_t startTime, const WalletRescanReserver& reserver, bool update, bool* interrupted)
{
    if (interrupted) *interrupted = false;
    // Find starting block. May be null if nCreateTime is greater than the
    // highest blockchain timestamp, in which case there is nothing that needs
    // to be scanned.
    int start_height = 0;
    uint256 start_block;
    bool start = chain().findFirstBlockWithTimeAndHeight(startTime - TIMESTAMP_WINDOW, 0, FoundBlock().hash(start_block).height(start_height));
    const int rescan_blocks = start ? SaturatingIntFromInt64(static_cast<int64_t>(WITH_LOCK(cs_wallet, return GetLastBlockHeight())) - start_height + 1) : 0;
    WalletLogPrintf("%s: Rescanning last %i blocks\n", __func__, rescan_blocks);

    if (start) {
        ScanResult result = ScanForWalletTransactions(start_block, start_height, /*max_height=*/{}, reserver, /*fUpdate=*/update, /*save_progress=*/false);
        if (interrupted) *interrupted = result.status == ScanResult::USER_ABORT;
        if (result.status == ScanResult::FAILURE) {
            int64_t time_max;
            CHECK_NONFATAL(chain().findBlock(result.last_failed_block, FoundBlock().maxTime(time_max)));
            return time_max + TIMESTAMP_WINDOW + 1;
        }
    }
    return startTime;
}

/**
 * Scan the block chain (starting in start_block) for transactions
 * from or to us. If fUpdate is true, found transactions that already
 * exist in the wallet will be updated. If max_height is not set, the
 * mempool will be scanned as well.
 *
 * @param[in] start_block Scan starting block. If block is not on the active
 *                        chain, the scan will return SUCCESS immediately.
 * @param[in] start_height Height of start_block
 * @param[in] max_height  Optional max scanning height. If unset there is
 *                        no maximum and scanning can continue to the tip
 *
 * @return ScanResult returning scan information and indicating success or
 *         failure. Return status will be set to SUCCESS if scan was
 *         successful. FAILURE if a complete rescan was not possible (due to
 *         pruning or corruption). USER_ABORT if the rescan was aborted before
 *         it could complete.
 *
 * @pre Caller needs to make sure start_block (and the optional stop_block) are on
 * the main chain after to the addition of any new keys you want to detect
 * transactions for.
 */
CWallet::ScanResult CWallet::ScanForWalletTransactions(const uint256& start_block, int start_height, std::optional<int> max_height, const WalletRescanReserver& reserver, bool fUpdate, const bool save_progress, bool scan_shielded)
{
    constexpr auto INTERVAL_TIME{60s};
    auto current_time{reserver.now()};
    auto start_time{reserver.now()};

    assert(reserver.isReserved());

    uint256 block_hash = start_block;
    ScanResult result;

    std::unique_ptr<FastWalletRescanFilter> fast_rescan_filter;
    // BIP158 block filters only cover transparent scriptPubKeys.  When a
    // shielded rescan is requested every block must be fetched so that
    // ScanBlock can trial-decrypt shielded outputs, so skip the fast filter.
    if (!scan_shielded && !IsLegacy() && chain().hasBlockFilterIndex(BlockFilterType::BASIC)) fast_rescan_filter = std::make_unique<FastWalletRescanFilter>(*this);

    WalletLogPrintf("Rescan started from block %s... (%s)\n", start_block.ToString(),
                    fast_rescan_filter ? "fast variant using block filters" : "slow variant inspecting all blocks");

    ShowProgress(strprintf("%s %s", GetDisplayName(), _("Rescanning…")), 0); // show rescan progress in GUI as dialog or on splashscreen, if rescan required on startup (e.g. due to corruption)
    uint256 tip_hash = WITH_LOCK(cs_wallet, return GetLastBlockHash());
    uint256 end_hash = tip_hash;
    if (max_height) chain().findAncestorByHeight(tip_hash, *max_height, FoundBlock().hash(end_hash));
    double progress_begin = chain().guessVerificationProgress(block_hash);
    double progress_end = chain().guessVerificationProgress(end_hash);
    double progress_current = progress_begin;
    int block_height = start_height;
    while (!fAbortRescan && !chain().shutdownRequested()) {
        if (progress_end - progress_begin > 0.0) {
            m_scanning_progress = (progress_current - progress_begin) / (progress_end - progress_begin);
        } else { // avoid divide-by-zero for single block scan range (i.e. start and stop hashes are equal)
            m_scanning_progress = 0;
        }
        if (block_height % 100 == 0 && progress_end - progress_begin > 0.0) {
            ShowProgress(strprintf("%s %s", GetDisplayName(), _("Rescanning…")), std::max(1, std::min(99, (int)(m_scanning_progress * 100))));
        }

        bool next_interval = reserver.now() >= current_time + INTERVAL_TIME;
        if (next_interval) {
            current_time = reserver.now();
            WalletLogPrintf("Still rescanning. At block %d. Progress=%f\n", block_height, progress_current);
        }

        bool fetch_block{true};
        if (fast_rescan_filter) {
            fast_rescan_filter->UpdateIfNeeded();
            auto matches_block{fast_rescan_filter->MatchesBlock(block_hash)};
            if (matches_block.has_value()) {
                if (*matches_block) {
                    LogDebug(BCLog::SCAN, "Fast rescan: inspect block %d [%s] (filter matched)\n", block_height, block_hash.ToString());
                } else {
                    result.last_scanned_block = block_hash;
                    result.last_scanned_height = block_height;
                    fetch_block = false;
                }
            } else {
                LogDebug(BCLog::SCAN, "Fast rescan: inspect block %d [%s] (WARNING: block filter not found!)\n", block_height, block_hash.ToString());
            }
        }

        // Find next block separately from reading data above, because reading
        // is slow and there might be a reorg while it is read.
        bool block_still_active = false;
        bool next_block = false;
        uint256 next_block_hash;
        chain().findBlock(block_hash, FoundBlock().inActiveChain(block_still_active).nextBlock(FoundBlock().inActiveChain(next_block).hash(next_block_hash)));

        if (fetch_block) {
            // Read block data
            CBlock block;
            chain().findBlock(block_hash, FoundBlock().data(block));

            if (!block.IsNull()) {
                LOCK(cs_wallet);
                if (!block_still_active) {
                    // Abort scan if current block is no longer active, to prevent
                    // marking transactions as coming from the wrong block.
                    result.last_failed_block = block_hash;
                    result.status = ScanResult::FAILURE;
                    break;
                }
                for (size_t posInBlock = 0; posInBlock < block.vtx.size(); ++posInBlock) {
                    SyncTransaction(block.vtx[posInBlock], TxStateConfirmed{block_hash, block_height, static_cast<int>(posInBlock)}, fUpdate, /*rescanning_old_block=*/true);
                }
                if (scan_shielded && m_shielded_wallet) {
                    LOCK(m_shielded_wallet->cs_shielded);
                    m_shielded_wallet->ScanBlock(block, block_height);
                }
                // scan succeeded, record block as most recent successfully scanned
                result.last_scanned_block = block_hash;
                result.last_scanned_height = block_height;

                if (save_progress && next_interval) {
                    CBlockLocator loc = m_chain->getActiveChainLocator(block_hash);

                    if (!loc.IsNull()) {
                        WalletLogPrintf("Saving scan progress %d.\n", block_height);
                        WalletBatch batch(GetDatabase());
                        batch.WriteBestBlock(loc);
                    }
                }
            } else {
                // could not scan block, keep scanning but record this block as the most recent failure
                result.last_failed_block = block_hash;
                result.status = ScanResult::FAILURE;
            }
        }
        if (max_height && block_height >= *max_height) {
            break;
        }
        // If rescanning was triggered with cs_wallet permanently locked (AttachChain), additional blocks that were connected during the rescan
        // aren't processed here but will be processed with the pending blockConnected notifications after the lock is released.
        // If rescanning without a permanent cs_wallet lock, additional blocks that were added during the rescan will be re-processed if
        // the notification was processed and the last block height was updated.
        if (block_height >= WITH_LOCK(cs_wallet, return GetLastBlockHeight())) {
            break;
        }

        {
            if (!next_block) {
                // break successfully when rescan has reached the tip, or
                // previous block is no longer on the chain due to a reorg
                break;
            }

            // increment block and verification progress
            block_hash = next_block_hash;
            ++block_height;
            progress_current = chain().guessVerificationProgress(block_hash);

            // handle updated tip hash
            const uint256 prev_tip_hash = tip_hash;
            tip_hash = WITH_LOCK(cs_wallet, return GetLastBlockHash());
            if (!max_height && prev_tip_hash != tip_hash) {
                // in case the tip has changed, update progress max
                progress_end = chain().guessVerificationProgress(tip_hash);
            }
        }
    }
    if (!max_height) {
        WalletLogPrintf("Scanning current mempool transactions.\n");
        WITH_LOCK(cs_wallet, ReplayMempoolTransactions(*this));
    }
    ShowProgress(strprintf("%s %s", GetDisplayName(), _("Rescanning…")), 100); // hide progress dialog in GUI
    if (fAbortRescan) {
        WalletLogPrintf("Rescan aborted at block %d. Progress=%f\n", block_height, progress_current);
        result.status = ScanResult::USER_ABORT;
    } else if (chain().shutdownRequested()) {
        WalletLogPrintf("Rescan interrupted by shutdown request at block %d. Progress=%f\n", block_height, progress_current);
        result.status = ScanResult::USER_ABORT;
    } else {
        WalletLogPrintf("Rescan completed in %15dms\n", Ticks<std::chrono::milliseconds>(reserver.now() - start_time));
    }
    return result;
}

bool CWallet::SubmitTxMemoryPoolAndRelay(CWalletTx& wtx,
                                         std::string& err_string,
                                         bool relay,
                                         bool bypass_maxtxfee) const
{
    AssertLockHeld(cs_wallet);

    // Can't relay if wallet is not broadcasting
    if (!GetBroadcastTransactions()) return false;
    if (chain().shutdownRequested()) {
        err_string = "node shutting down";
        return false;
    }
    // Don't relay abandoned transactions
    if (wtx.isAbandoned()) return false;
    // Don't try to submit coinbase transactions. These would fail anyway but would
    // cause log spam.
    if (wtx.IsCoinBase()) return false;
    // Don't try to submit conflicted or confirmed transactions.
    if (GetTxDepthInMainChain(wtx) != 0) return false;

    // Submit transaction to mempool for relay
    WalletLogPrintf("Submitting wtx %s to mempool for relay\n", wtx.GetHash().ToString());
    // We must set TxStateInMempool here. Even though it will also be set later by the
    // entered-mempool callback, if we did not there would be a race where a
    // user could call sendmoney in a loop and hit spurious out of funds errors
    // because we think that this newly generated transaction's change is
    // unavailable as we're not yet aware that it is in the mempool.
    //
    // If broadcast fails for any reason, trying to set wtx.m_state here would be incorrect.
    // If transaction was previously in the mempool, it should be updated when
    // TransactionRemovedFromMempool fires.
    const CAmount max_tx_fee = bypass_maxtxfee ? 0 : m_default_max_tx_fee;
    bool ret = chain().broadcastTransaction(wtx.tx, max_tx_fee, relay, err_string);
    if (ret) wtx.m_state = TxStateInMempool{};
    return ret;
}

std::set<uint256> CWallet::GetTxConflicts(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);

    const uint256 myHash{wtx.GetHash()};
    std::set<uint256> result{GetConflicts(myHash)};
    result.erase(myHash);
    return result;
}

bool CWallet::ShouldResend() const
{
    // Don't attempt to resubmit if the wallet is configured to not broadcast
    if (!fBroadcastTransactions) return false;

    // During reindex, importing and IBD, old wallet transactions become
    // unconfirmed. Don't resend them as that would spam other nodes.
    // We only allow forcing mempool submission when not relaying to avoid this spam.
    if (!chain().isReadyToBroadcast()) return false;

    // Do this infrequently and randomly to avoid giving away
    // that these are our transactions.
    if (NodeClock::now() < m_next_resend) return false;

    return true;
}

NodeClock::time_point CWallet::GetDefaultNextResend() { return FastRandomContext{}.rand_uniform_delay(NodeClock::now() + 12h, 24h); }

// Resubmit transactions from the wallet to the mempool, optionally asking the
// mempool to relay them. On startup, we will do this for all unconfirmed
// transactions but will not ask the mempool to relay them. We do this on startup
// to ensure that our own mempool is aware of our transactions. There
// is a privacy side effect here as not broadcasting on startup also means that we won't
// inform the world of our wallet's state, particularly if the wallet (or node) is not
// yet synced.
//
// Otherwise this function is called periodically in order to relay our unconfirmed txs.
// We do this on a random timer to slightly obfuscate which transactions
// come from our wallet.
//
// NOTE: Ideally, we'd only resend transactions that we think should have been
// mined in the most recent block. Any transaction that wasn't in the top
// blockweight of transactions in the mempool shouldn't have been mined,
// and so is probably just sitting in the mempool waiting to be confirmed.
// Rebroadcasting does nothing to speed up confirmation and only damages
// privacy.
//
// The `force` option results in all unconfirmed transactions being submitted to
// the mempool. This does not necessarily result in those transactions being relayed,
// that depends on the `relay` option. Periodic rebroadcast uses the pattern
// relay=true force=false, while loading into the mempool
// (on start, or after import) uses relay=false force=true.
void CWallet::ResubmitWalletTransactions(bool relay, bool force)
{
    // Don't attempt to resubmit if the wallet is configured to not broadcast,
    // even if forcing.
    if (!fBroadcastTransactions) return;

    int submitted_tx_count = 0;

    { // cs_wallet scope
        LOCK(cs_wallet);

        // First filter for the transactions we want to rebroadcast.
        // We use a set with WalletTxOrderComparator so that rebroadcasting occurs in insertion order
        std::set<CWalletTx*, WalletTxOrderComparator> to_submit;
        for (auto& [txid, wtx] : mapWallet) {
            // Only rebroadcast unconfirmed txs
            if (!wtx.isUnconfirmed()) continue;

            // Skip shielded-bundle transactions on the forced startup path.
            // The consensus shielded tree may not have caught up to the chain
            // tip yet, so anchor validation would reject them.  For encrypted
            // wallets the wallet is still locked, so they can never succeed at
            // this point.  These transactions will be handled later by
            // MaybeAutoShieldCoinbase once the chain is synced and the wallet
            // is unlocked.
            if (force && wtx.tx->HasShieldedBundle()) continue;

            // Attempt to rebroadcast all txes more than 5 minutes older than
            // the last block, or all txs if forcing.
            if (!force && wtx.nTimeReceived > m_best_block_time - 5 * 60) continue;
            to_submit.insert(&wtx);
        }
        // Now try submitting the transactions to the memory pool and (optionally) relay them.
        for (auto wtx : to_submit) {
            std::string unused_err_string;
            if (SubmitTxMemoryPoolAndRelay(*wtx, unused_err_string, relay)) ++submitted_tx_count;
        }
    } // cs_wallet

    if (submitted_tx_count > 0) {
        WalletLogPrintf("%s: resubmit %u unconfirmed transactions\n", __func__, submitted_tx_count);
    }
}

/** @} */ // end of mapWallet

void MaybeResendWalletTxs(WalletContext& context)
{
    for (const std::shared_ptr<CWallet>& pwallet : GetWallets(context)) {
        if (!pwallet->ShouldResend()) continue;
        pwallet->ResubmitWalletTransactions(/*relay=*/true, /*force=*/false);
        pwallet->SetNextResend();
    }
}


/** @defgroup Actions
 *
 * @{
 */

bool CWallet::SignTransaction(CMutableTransaction& tx, std::optional<PQAlgorithm> preferred_pq_signing_algo) const
{
    AssertLockHeld(cs_wallet);

    // Build coins map
    std::map<COutPoint, Coin> coins;
    for (auto& input : tx.vin) {
        const auto mi = mapWallet.find(input.prevout.hash);
        if(mi == mapWallet.end() || input.prevout.n >= mi->second.tx->vout.size()) {
            return false;
        }
        const CWalletTx& wtx = mi->second;
        int prev_height = wtx.state<TxStateConfirmed>() ? wtx.state<TxStateConfirmed>()->confirmed_block_height : 0;
        coins[input.prevout] = Coin(wtx.tx->vout[input.prevout.n], prev_height, wtx.IsCoinBase());
    }
    std::map<int, bilingual_str> input_errors;
    return SignTransaction(tx, coins, SIGHASH_DEFAULT, input_errors, /*inputs_amount_sum=*/nullptr, preferred_pq_signing_algo);
}

bool CWallet::SignTransaction(CMutableTransaction& tx, const std::map<COutPoint, Coin>& coins, int sighash, std::map<int, bilingual_str>& input_errors, std::optional<CAmount>* inputs_amount_sum, std::optional<PQAlgorithm> preferred_pq_signing_algo, bool adjust_timelocks, P2MRTimelockAdjustment* timelock_adjustment, std::optional<bool> slhdsa_fips205_mode) const
{
    // C-002 / FIPS-205: the transaction we are signing will be validated no
    // earlier than the next block. At/after the C-002 activation height, SLH-DSA
    // signatures must be produced as finalized FIPS-205 (pure mode); before it,
    // as the legacy round-3.x SPHINCS+ reference. Both gate off the same height
    // the verifier (GetBlockScriptFlags) uses, so the whole C-002 upgrade is
    // atomic. (Spends authored within one block of the boundary should be mined
    // promptly; a tx signed in one regime is rejected once the other activates.)
    // A caller whose signature is not checked in a block passes its own mode.
    const bool slhdsa_fips205 = slhdsa_fips205_mode.has_value() ? *slhdsa_fips205_mode : SlhdsaFips205ForNextBlock();
    // Inside the ML-DSA disable window the mempool refuses an ML-DSA leaf
    // spend, so without an explicit choice sign the SLH-DSA backup leaf.
    preferred_pq_signing_algo = PQSigningAlgoForNextBlock(preferred_pq_signing_algo);

    // Try to sign with all ScriptPubKeyMans
    for (ScriptPubKeyMan* spk_man : GetAllScriptPubKeyMans()) {
        // spk_man->SignTransaction will return true if the transaction is complete,
        // so we can exit early and return true if that happens
        if (spk_man->SignTransaction(tx, coins, sighash, input_errors, inputs_amount_sum, preferred_pq_signing_algo, slhdsa_fips205, adjust_timelocks, timelock_adjustment)) {
            return true;
        }
    }

    // Cross-descriptor PQ key merge: for multisig P2MR descriptors, the leaf
    // scripts and p2mr_spends live in the multisig descriptor's spk_man, but
    // PQ private keys may only be derivable from separate solo descriptors.
    // Build a combined provider by merging p2mr_spends from the descriptor
    // that owns each coin's script with PQ keys from ALL descriptors.
    {
        FlatSigningProvider merged;
        bool have_p2mr_spends{false};
        for (const auto& coin_pair : coins) {
            for (ScriptPubKeyMan* spk_man : GetAllScriptPubKeyMans()) {
                auto* desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man);
                if (!desc_spk_man) continue;
                auto coin_keys = desc_spk_man->GetSigningProvider(coin_pair.second.out.scriptPubKey, true);
                if (coin_keys) {
                    if (!coin_keys->p2mr_spends.empty()) have_p2mr_spends = true;
                    merged.Merge(std::move(*coin_keys));
                }
            }
        }
        if (have_p2mr_spends) {
            // Extract PQ pubkeys from the leaf scripts in p2mr_spends, then
            // look each missing one up across all descriptors to find matching private keys.
            std::set<std::vector<unsigned char>> pq_pubkeys_needed;
            for (const auto& [output, spenddata] : merged.p2mr_spends) {
                for (const auto& [leaf_script, controls] : spenddata.scripts) {
                    // Parse PQ pubkeys from the leaf script: look for known PQ key sizes
                    // embedded as push data in the script.
                    const CScript script_obj(leaf_script.begin(), leaf_script.end());
                    CScript::const_iterator pc = script_obj.begin();
                    opcodetype opcode;
                    std::vector<unsigned char> push_data;
                    while (script_obj.GetOp(pc, opcode, push_data)) {
                        if (push_data.size() == MLDSA44_PUBKEY_SIZE || push_data.size() == SLHDSA128S_PUBKEY_SIZE) {
                            pq_pubkeys_needed.insert(push_data);
                        }
                    }
                }
            }
            for (const auto& pq_pub : pq_pubkeys_needed) {
                if (merged.GetPQKey(pq_pub) != nullptr) continue;
                for (ScriptPubKeyMan* spk_man : GetAllScriptPubKeyMans()) {
                    auto* desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man);
                    if (!desc_spk_man) continue;
                    auto pq_keys = desc_spk_man->GetSigningProvider(Span<const unsigned char>{pq_pub});
                    if (pq_keys && !pq_keys->pq_keys.empty()) {
                        merged.Merge(std::move(*pq_keys));
                        break;
                    }
                }
            }
            if (!merged.pq_keys.empty()) {
                input_errors.clear();
                if (::SignTransaction(tx, &merged, coins, sighash, input_errors, inputs_amount_sum, preferred_pq_signing_algo, slhdsa_fips205, adjust_timelocks, timelock_adjustment)) {
                    return true;
                }
            }
        }
    }

    // At this point, one input was not fully signed otherwise we would have exited already
    return false;
}

std::optional<PSBTError> CWallet::FillPSBT(PartiallySignedTransaction& psbtx, bool& complete, int sighash_type, bool sign, bool bip32derivs, size_t * n_signed, bool finalize, bool adjust_timelocks, bilingual_str* error_detail, P2MRTimelockAdjustment* timelock_adjustment, const std::function<bool(PartiallySignedTransaction&, bilingual_str&)>& prepare, bool htlc_presign, std::optional<PQAlgorithm> preferred_pq_signing_algo) const
{
    if (n_signed) {
        *n_signed = 0;
    }
    std::set<ScriptPubKeyMan*> spk_mans;
    {
        LOCK(cs_wallet);

        // Get all of the previous transactions from wallet state.
        for (unsigned int i = 0; i < psbtx.tx->vin.size(); ++i) {
            const CTxIn& txin = psbtx.tx->vin[i];
            PSBTInput& input = psbtx.inputs.at(i);

            if (PSBTInputSigned(input)) {
                continue;
            }

            // If we have no utxo, grab it from the wallet.
            if (!input.non_witness_utxo) {
                const uint256& txhash = txin.prevout.hash;
                const auto it = mapWallet.find(txhash);
                if (it != mapWallet.end()) {
                    const CWalletTx& wtx = it->second;
                    // We only need the non_witness_utxo, which is a superset of the witness_utxo.
                    //   The signing code will switch to the smaller witness_utxo if this is ok.
                    input.non_witness_utxo = wtx.tx;
                }
            }
        }

        // Snapshot script managers while wallet state is locked.
        spk_mans = GetAllScriptPubKeyMans();
    }

    const bool slhdsa_fips205 = SlhdsaFips205ForNextBlock();

    const PrecomputedTransactionData probe_txdata = PrecomputePSBTData(psbtx);

    // DescriptorScriptPubKeyMan reads the wallet lock state (IsLocked(),
    // WithEncryptionKey(), both take cs_wallet) while it holds cs_desc_man.
    // Everywhere else the order is cs_wallet then cs_desc_man (wallet load,
    // unlock, IsMine during sync), so hold cs_wallet around each manager call.
    // Without it, a call that takes the locks in that order while the key
    // lookup runs (getaddressinfo, walletpassphrase) deadlocks the wallet.
    for (ScriptPubKeyMan* spk_man : spk_mans) {
        LOCK(cs_wallet);
        const auto error{spk_man->FillPSBT(psbtx, probe_txdata, sighash_type, /*sign=*/false, bip32derivs, /*n_signed=*/nullptr, /*finalize=*/false, slhdsa_fips205, error_detail)};
        if (error) {
            return error;
        }
    }

    if (prepare) {
        bilingual_str prepare_error;
        if (!prepare(psbtx, prepare_error)) {
            if (error_detail) *error_detail = std::move(prepare_error);
            return PSBTError::P2MR_LEAF_UNSELECTED;
        }
    }

    std::vector<P2MRTimelockedInput> p2mr_timelocked_inputs;
    p2mr_timelocked_inputs.reserve(psbtx.inputs.size());
    for (unsigned int i = 0; i < psbtx.inputs.size(); ++i) {
        const PSBTInput& input = psbtx.inputs.at(i);
        if (!input.m_p2mr_leaf_script.empty()) {
            p2mr_timelocked_inputs.push_back({i, input.m_p2mr_leaf_script});
        }
    }

    bilingual_str timelock_error;
    if (!CheckP2MRTimelockedTransaction(CTransaction{*psbtx.tx}, p2mr_timelocked_inputs, timelock_error)) {
        const bool existing = PSBTHasExistingSignatures(psbtx);
        // Signing refuses a csv/cltv/refund mismatch unless the caller opts in.
        // An update that is not signing leaves the fields alone when opt-in is off.
        // A signature that is already present always refuses.
        if (existing || (sign && !adjust_timelocks)) {
            if (error_detail) *error_detail = timelock_error;
            return PSBTError::P2MR_TIMELOCK_MISMATCH;
        }
        if (adjust_timelocks) {
            const CMutableTransaction before{*psbtx.tx};
            if (!PrepareP2MRTimelockedTransaction(*psbtx.tx, p2mr_timelocked_inputs, timelock_error)) {
                if (error_detail) *error_detail = timelock_error;
                return PSBTError::P2MR_TIMELOCK_MISMATCH;
            }
            if (timelock_adjustment) RecordP2MRTimelockAdjustment(before, *psbtx.tx, *timelock_adjustment);
        }
    }

    const PrecomputedTransactionData txdata = PrecomputePSBTData(psbtx);

    // Fill in information from ScriptPubKeyMans, under cs_wallet for the lock
    // order described above.
    for (ScriptPubKeyMan* spk_man : spk_mans) {
        int n_signed_this_spkm = 0;
        LOCK(cs_wallet);
        const std::optional<PQAlgorithm> leaf_algo{sign ? PQSigningAlgoForNextBlock(preferred_pq_signing_algo) : preferred_pq_signing_algo};
        const auto error{spk_man->FillPSBT(psbtx, txdata, sighash_type, sign, bip32derivs, &n_signed_this_spkm, finalize, slhdsa_fips205, error_detail, htlc_presign, leaf_algo)};
        if (error) {
            return error;
        }

        if (n_signed) {
            (*n_signed) += n_signed_this_spkm;
        }
    }

    if (sign) {
        for (unsigned int i = 0; i < psbtx.inputs.size(); ++i) {
            const PSBTInput& input = psbtx.inputs.at(i);
            if (PSBTInputSigned(input)) continue;
            // A P2MR signature commits to every spent output. While another input's UTXO
            // is missing (a multi-party PSBT the other parties have not updated yet),
            // nothing can be signed, so the missing leaf choice is not the reason.
            if (input.m_p2mr_leaf_script.empty() && !txdata.m_spent_outputs_ready) continue;
            CScript script;
            if (!input.witness_utxo.IsNull()) {
                script = input.witness_utxo.scriptPubKey;
            } else if (input.non_witness_utxo && psbtx.tx->vin.at(i).prevout.n < input.non_witness_utxo->vout.size()) {
                script = input.non_witness_utxo->vout[psbtx.tx->vin.at(i).prevout.n].scriptPubKey;
            }
            size_t leaf_count{0};
            int witver{0};
            std::vector<unsigned char> program;
            if (script.IsWitnessProgram(witver, program) && program.size() == 32) {
                for (ScriptPubKeyMan* spk_man : spk_mans) {
                    auto* desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man);
                    if (!desc_spk_man) continue;
                    const auto keys = desc_spk_man->GetSigningProvider(script, /*include_private=*/false);
                    if (!keys) continue;
                    P2MRSpendData spend;
                    if (!keys->GetP2MRSpendData(WitnessV2P2MR{uint256{program}}, spend)) continue;
                    leaf_count = std::max(leaf_count, spend.ordered_leaf_scripts.empty() ? spend.scripts.size() : spend.ordered_leaf_scripts.size());
                }
            }
            std::map<std::vector<unsigned char>, std::vector<unsigned char>> preimages;
            for (const auto& [hash, preimage] : input.sha256_preimages) {
                preimages.emplace(std::vector<unsigned char>(hash.begin(), hash.end()), preimage);
            }
            bilingual_str why;
            if (!ExplainUnsignedP2MRInput(input.m_p2mr_leaf_script, leaf_count, preimages, !input.m_p2mr_pq_sigs.empty(), why, htlc_presign)) {
                continue;
            }
            if (error_detail) *error_detail = std::move(why);
            return input.m_p2mr_leaf_script.empty() ? PSBTError::P2MR_LEAF_UNSELECTED : PSBTError::P2MR_HTLC_PREIMAGE;
        }
    }

    RemoveUnnecessaryTransactions(psbtx, sighash_type);

    // Complete if every input is now signed
    complete = true;
    for (size_t i = 0; i < psbtx.inputs.size(); ++i) {
        complete &= PSBTInputSignedAndVerified(psbtx, i, &txdata, slhdsa_fips205);
    }

    return {};
}

SigningResult CWallet::SignMessage(const MessageSignatureFormat format, const std::string& message, const CTxDestination& address, std::string& str_sig) const
{
    // DescriptorScriptPubKeyMan::SignMessage may query wallet lock state, and
    // the wallet-wide fallback below reads all script managers and keys.
    LOCK(cs_wallet);

    SignatureData sigdata;
    CScript script_pub_key = GetScriptForDestination(address);
    for (const auto& spk_man_pair : m_spk_managers) {
        if (spk_man_pair.second->CanProvide(script_pub_key, sigdata)) {
            const SigningResult result{spk_man_pair.second->SignMessage(format, message, address, str_sig)};
            if (result == SigningResult::OK ||
                format == MessageSignatureFormat::LEGACY ||
                !std::holds_alternative<WitnessV2P2MR>(address)) {
                return result;
            }
            // A watch-only P2MR descriptor can provide the challenge script
            // but not its key. Fall through to the wallet-wide merge below.
        }
    }

    // A fixed P2MR descriptor may provide the exact message-challenge script
    // while its PQ private key is held by a different descriptor in the same
    // wallet. This is common for protocol-specific, single-key attestations
    // derived from a key that normally lives below a ranged wallet descriptor.
    // Reuse the wallet-wide transaction signer so its cross-descriptor PQ key
    // merge can assemble both halves of the signing provider.
    if (format != MessageSignatureFormat::LEGACY &&
        std::holds_alternative<WitnessV2P2MR>(address)) {
        MessageVerificationResult result;
        const auto txs{BIP322Txs::Create(address, message, result)};
        if (txs) {
            CMutableTransaction to_sign{txs->m_to_sign};
            std::map<COutPoint, Coin> coins;
            coins.emplace(to_sign.vin[0].prevout, Coin(txs->m_to_spend.vout[0], 1, false));

            std::map<int, bilingual_str> errors;
            // A message proof is not checked in a block. MessageVerify checks
            // SLH-DSA without SCRIPT_VERIFY_SLHDSA_FIPS205, and
            // SignMessageBIP322 signs that way, so sign the same way here
            // whatever the next block requires. The BIP-322 verifier has no
            // ML-DSA disable rule: keep the ML-DSA-first leaf order whatever
            // the next block's mempool rule is.
            if (SignTransaction(to_sign, coins, SIGHASH_ALL, errors, /*inputs_amount_sum=*/nullptr,
                                PQAlgorithm::ML_DSA_44, /*adjust_timelocks=*/true,
                                /*timelock_adjustment=*/nullptr, /*slhdsa_fips205_mode=*/false)) {
                // P2MR BIP-322 signatures are witness-only. A scriptSig is the
                // classical P2PKH path and must not be emitted.
                if (!to_sign.vin[0].scriptSig.empty() || to_sign.vin[0].scriptWitness.IsNull()) {
                    return SigningResult::SIGNING_FAILED;
                }

                DataStream stream;
                if (format == MessageSignatureFormat::SIMPLE) {
                    stream << to_sign.vin[0].scriptWitness.stack;
                } else {
                    stream << TX_WITH_WITNESS(to_sign);
                }
                str_sig = EncodeBase64(stream);
                return SigningResult::OK;
            }
        }
        return SigningResult::SIGNING_FAILED;
    }
    return SigningResult::PRIVATE_KEY_NOT_AVAILABLE;
}

OutputType CWallet::TransactionChangeType(const std::optional<OutputType>& change_type, const std::vector<CRecipient>& vecSend) const
{
    // If -changetype is specified, always use that change type.
    if (change_type) {
        return *change_type;
    }

    // if m_default_address_type is legacy, use legacy address as change.
    if (m_default_address_type == OutputType::LEGACY) {
        return OutputType::LEGACY;
    }

    bool any_tr{false};
    bool any_wpkh{false};
    bool any_sh{false};
    bool any_pkh{false};

    for (const auto& recipient : vecSend) {
        if (std::get_if<WitnessV1Taproot>(&recipient.dest)) {
            any_tr = true;
        } else if (std::get_if<WitnessV0KeyHash>(&recipient.dest)) {
            any_wpkh = true;
        } else if (std::get_if<ScriptHash>(&recipient.dest)) {
            any_sh = true;
        } else if (std::get_if<PKHash>(&recipient.dest)) {
            any_pkh = true;
        }
    }

    const bool has_bech32m_spkman(GetScriptPubKeyMan(OutputType::BECH32M, /*internal=*/true));
    if (has_bech32m_spkman && any_tr && m_default_address_type == OutputType::BECH32M) {
        // Currently tr is the only type supported by the BECH32M spkman
        return OutputType::BECH32M;
    }
    const bool has_bech32_spkman(GetScriptPubKeyMan(OutputType::BECH32, /*internal=*/true));
    if (has_bech32_spkman && any_wpkh) {
        // Currently wpkh is the only type supported by the BECH32 spkman
        return OutputType::BECH32;
    }
    const bool has_p2sh_segwit_spkman(GetScriptPubKeyMan(OutputType::P2SH_SEGWIT, /*internal=*/true));
    if (has_p2sh_segwit_spkman && any_sh) {
        // Currently sh_wpkh is the only type supported by the P2SH_SEGWIT spkman
        // As of 2021 about 80% of all SH are wrapping WPKH, so use that
        return OutputType::P2SH_SEGWIT;
    }
    const bool has_legacy_spkman(GetScriptPubKeyMan(OutputType::LEGACY, /*internal=*/true));
    if (has_legacy_spkman && any_pkh) {
        // Currently pkh is the only type supported by the LEGACY spkman
        return OutputType::LEGACY;
    }
    if (!GetScriptPubKeyMan(m_default_address_type, /*internal=*/true)) {
        // Default type not available, so look for anything else to fallback to
        // NOTE: Sane behaviour assumes OUTPUT_TYPES is sorted oldest to newest
        for (const auto& ot : OUTPUT_TYPES) {
            if (GetScriptPubKeyMan(ot, /*internal=*/true)) {
                return ot;
            }
        }
    }
    return m_default_address_type;

    if (has_bech32m_spkman) {
        return OutputType::BECH32M;
    }
    if (has_bech32_spkman) {
        return OutputType::BECH32;
    }
    // else use m_default_address_type for change
    return m_default_address_type;
}

void CWallet::CommitTransaction(CTransactionRef tx,
                                mapValue_t mapValue,
                                std::vector<std::pair<std::string, std::string>> orderForm,
                                bool bypass_maxtxfee,
                                std::string* broadcast_error)
{
    LOCK(cs_wallet);
    WalletLogPrintf("CommitTransaction:\n%s\n", util::RemoveSuffixView(tx->ToString(), "\n"));
    if (broadcast_error != nullptr) {
        broadcast_error->clear();
    }

    // Add tx to wallet, because if it has change it's also ours,
    // otherwise just for transaction history.
    CWalletTx* wtx = AddToWallet(tx, TxStateInactive{}, [&](CWalletTx& wtx, bool new_tx) {
        CHECK_NONFATAL(wtx.mapValue.empty());
        CHECK_NONFATAL(wtx.vOrderForm.empty());
        wtx.mapValue = std::move(mapValue);
        wtx.vOrderForm = std::move(orderForm);
        wtx.fTimeReceivedIsTxTime = true;
        wtx.fFromMe = true;
        return true;
    });

    // wtx can only be null if the db write failed.
    if (!wtx) {
        throw std::runtime_error(std::string(__func__) + ": Wallet db error, transaction commit failed");
    }

    // Notify that old wallet-owned coins are spent. Some valid transactions
    // signed by this wallet, such as bridge settlements on externally funded
    // outpoints, can spend inputs whose parents are not in mapWallet.
    for (const CTxIn& txin : tx->vin) {
        auto it = mapWallet.find(txin.prevout.hash);
        if (it == mapWallet.end()) {
            continue;
        }
        CWalletTx& coin = it->second;
        coin.MarkDirty();
        NotifyTransactionChanged(coin.GetHash(), CT_UPDATED);
    }

    if (!fBroadcastTransactions) {
        // Don't submit tx to the mempool
        return;
    }

    std::string err_string;
    if (!SubmitTxMemoryPoolAndRelay(*wtx, err_string, true, bypass_maxtxfee)) {
        if (broadcast_error != nullptr) {
            *broadcast_error = err_string;
        }
        WalletLogPrintf("CommitTransaction(): Transaction cannot be broadcast immediately, %s\n", err_string);
        // NOTE: if we expect the failure to be long term or permanent, instead delete wtx from the wallet and return failure.
    }
}

DBErrors CWallet::LoadWallet(const do_init_used_flag do_init_used_flag_val)
{
    LOCK(cs_wallet);

    Assert(m_spk_managers.empty());
    Assert(m_wallet_flags == 0);
    DBErrors nLoadWalletRet = WalletBatch(GetDatabase()).LoadWallet(this);
    if (nLoadWalletRet == DBErrors::NEED_REWRITE)
    {
        if (GetDatabase().Rewrite("\x04pool"))
        {
            for (const auto& spk_man_pair : m_spk_managers) {
                spk_man_pair.second->RewriteDB();
            }
        }
    }

    if (m_spk_managers.empty()) {
        assert(m_external_spk_managers.empty());
        assert(m_internal_spk_managers.empty());
    }

    if (nLoadWalletRet != DBErrors::LOAD_OK) {
        return nLoadWalletRet;
    }

    if (do_init_used_flag_val == do_init_used_flag::Init) InitialiseAddressBookUsed();

    return DBErrors::LOAD_OK;
}

util::Result<void> CWallet::RemoveTxs(std::vector<uint256>& txs_to_remove)
{
    AssertLockHeld(cs_wallet);
    bilingual_str str_err;  // future: make RunWithinTxn return a util::Result
    bool was_txn_committed = RunWithinTxn(GetDatabase(), /*process_desc=*/"remove transactions", [&](WalletBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
        util::Result<void> result{RemoveTxs(batch, txs_to_remove)};
        if (!result) str_err = util::ErrorString(result);
        return result.has_value();
    });
    if (!str_err.empty()) return util::Error{str_err};
    if (!was_txn_committed) return util::Error{_("Error starting/committing db txn for wallet transactions removal process")};
    return {}; // all good
}

util::Result<void> CWallet::RemoveTxs(WalletBatch& batch, std::vector<uint256>& txs_to_remove)
{
    AssertLockHeld(cs_wallet);
    if (!batch.HasActiveTxn()) return util::Error{strprintf(_("The transactions removal process can only be executed within a db txn"))};

    // Check for transaction existence and remove entries from disk
    using TxIterator = std::unordered_map<uint256, CWalletTx, SaltedTxidHasher>::const_iterator;
    std::vector<TxIterator> erased_txs;
    bilingual_str str_err;
    for (const uint256& hash : txs_to_remove) {
        auto it_wtx = mapWallet.find(hash);
        if (it_wtx == mapWallet.end()) {
            return util::Error{strprintf(_("Transaction %s does not belong to this wallet"), hash.GetHex())};
        }
        if (!batch.EraseTx(hash)) {
            return util::Error{strprintf(_("Failure removing transaction: %s"), hash.GetHex())};
        }
        erased_txs.emplace_back(it_wtx);
    }

    // Register callback to update the memory state only when the db txn is actually dumped to disk
    batch.RegisterTxnListener({.on_commit=[&, erased_txs]() EXCLUSIVE_LOCKS_REQUIRED(cs_wallet) {
        // Update the in-memory state and notify upper layers about the removals
        for (const auto& it : erased_txs) {
            const uint256 hash{it->first};
            wtxOrdered.erase(it->second.m_it_wtxOrdered);
            for (const auto& txin : it->second.tx->vin) {
                auto range = mapTxSpends.equal_range(txin.prevout);
                for (auto iter = range.first; iter != range.second; ++iter) {
                    if (iter->second == hash) {
                        mapTxSpends.erase(iter);
                        break;
                    }
                }
            }
            mapWallet.erase(it);
            NotifyTransactionChanged(hash, CT_DELETED);
        }

        MarkDirty();
    }, .on_abort={}});

    return {};
}

bool CWallet::SetAddressBookWithDB(WalletBatch& batch, const CTxDestination& address, const std::string& strName, const std::optional<AddressPurpose>& new_purpose)
{
    LOCK(cs_wallet);
    const std::string encoded_dest = EncodeDestination(address);
    if (!batch.TxnBegin()) return false;
    if ((new_purpose && !batch.WritePurpose(encoded_dest, PurposeToString(*new_purpose))) ||
        !batch.WriteName(encoded_dest, strName) || !batch.TxnCommit()) {
        batch.TxnAbort();
        return false;
    }

    // Publish the label and purpose only after both have been committed.
    auto mi = m_address_book.find(address);
    const bool fUpdated = mi != m_address_book.end() && !mi->second.IsChange();
    CAddressBookData& record = m_address_book[address];
    record.SetLabel(strName);
    const bool is_mine = IsMine(address) != ISMINE_NO;
    if (new_purpose) record.purpose = new_purpose;
    const auto purpose = record.purpose;

    // In very old wallets, address purpose may not be recorded so we derive it from IsMine
    NotifyAddressBookChanged(address, strName, is_mine,
                             purpose.value_or(is_mine ? AddressPurpose::RECEIVE : AddressPurpose::SEND),
                             (fUpdated ? CT_UPDATED : CT_NEW));
    return true;
}

bool CWallet::SetAddressBook(const CTxDestination& address, const std::string& strName, const std::optional<AddressPurpose>& purpose)
{
    WalletBatch batch(GetDatabase());
    return SetAddressBookWithDB(batch, address, strName, purpose);
}

bool CWallet::DelAddressBook(const CTxDestination& address)
{
    return RunWithinTxn(GetDatabase(), /*process_desc=*/"address book entry removal", [&](WalletBatch& batch){
        return DelAddressBookWithDB(batch, address);
    });
}

bool CWallet::DelAddressBookWithDB(WalletBatch& batch, const CTxDestination& address)
{
    const std::string& dest = EncodeDestination(address);
    {
        LOCK(cs_wallet);
        // If we want to delete receiving addresses, we should avoid calling EraseAddressData because it will delete the previously_spent value. Could instead just erase the label so it becomes a change address, and keep the data.
        // NOTE: This isn't a problem for sending addresses because they don't have any data that needs to be kept.
        // When adding new address data, it should be considered here whether to retain or delete it.
        if (IsMine(address)) {
            WalletLogPrintf("%s called with IsMine address, NOT SUPPORTED. Please report this bug! %s\n", __func__, CLIENT_BUGREPORT);
            return false;
        }
        // Delete data rows associated with this address
        if (!batch.EraseAddressData(address)) {
            WalletLogPrintf("Error: cannot erase address book entry data\n");
            return false;
        }

        // Delete purpose entry
        if (!batch.ErasePurpose(dest)) {
            WalletLogPrintf("Error: cannot erase address book entry purpose\n");
            return false;
        }

        // Delete name entry
        if (!batch.EraseName(dest)) {
            WalletLogPrintf("Error: cannot erase address book entry name\n");
            return false;
        }

        // finally, remove it from the map
        m_address_book.erase(address);
    }

    // All good, signal changes
    NotifyAddressBookChanged(address, "", /*is_mine=*/false, AddressPurpose::SEND, CT_DELETED);
    return true;
}

bool CWallet::LoadPendingBridgeOperation(const BridgePendingOperation& operation)
{
    AssertLockHeld(cs_wallet);
    if (!operation.IsValid()) return false;
    return m_pending_bridge_operations.emplace(operation.funding_outpoint, operation).second;
}

bool CWallet::LoadArchivedBridgeOperation(const BridgeArchivedOperation& operation)
{
    AssertLockHeld(cs_wallet);
    if (!operation.IsValid()) return false;
    return m_archived_bridge_operations.emplace(operation.operation.funding_outpoint, operation).second;
}

std::optional<BridgePendingOperation> CWallet::GetPendingBridgeOperation(const COutPoint& outpoint) const
{
    LOCK(cs_wallet);
    const auto it = m_pending_bridge_operations.find(outpoint);
    if (it == m_pending_bridge_operations.end()) return std::nullopt;
    return it->second;
}

std::optional<BridgeArchivedOperation> CWallet::GetArchivedBridgeOperation(const COutPoint& outpoint) const
{
    LOCK(cs_wallet);
    const auto it = m_archived_bridge_operations.find(outpoint);
    if (it == m_archived_bridge_operations.end()) return std::nullopt;
    return it->second;
}

std::optional<BridgePendingStatusSnapshot> CWallet::GetPendingBridgeOperationStatus(const COutPoint& outpoint) const
{
    const auto operation = GetPendingBridgeOperation(outpoint);
    if (!operation.has_value()) return std::nullopt;
    return BuildPendingBridgeStatusSnapshot(const_cast<CWallet&>(*this), *operation);
}

std::vector<BridgePendingOperation> CWallet::ListPendingBridgeOperations() const
{
    LOCK(cs_wallet);
    std::vector<BridgePendingOperation> operations;
    operations.reserve(m_pending_bridge_operations.size());
    for (const auto& [outpoint, operation] : m_pending_bridge_operations) {
        operations.push_back(operation);
    }
    return operations;
}

std::vector<BridgeArchivedOperation> CWallet::ListArchivedBridgeOperations() const
{
    LOCK(cs_wallet);
    std::vector<BridgeArchivedOperation> operations;
    operations.reserve(m_archived_bridge_operations.size());
    for (const auto& [outpoint, operation] : m_archived_bridge_operations) {
        operations.push_back(operation);
    }
    return operations;
}

std::vector<BridgePendingStatusSnapshot> CWallet::ListPendingBridgeOperationStatus() const
{
    std::vector<BridgePendingStatusSnapshot> snapshots;
    for (const auto& operation : ListPendingBridgeOperations()) {
        BridgePendingStatusSnapshot snapshot =
            BuildPendingBridgeStatusSnapshot(const_cast<CWallet&>(*this), operation);
        if (snapshot.status == "settled" || snapshot.status == "refunded") continue;
        snapshots.push_back(std::move(snapshot));
    }
    return snapshots;
}

bool CWallet::SavePendingBridgeOperation(const BridgePendingOperation& operation)
{
    if (!operation.IsValid()) return false;

    LOCK(cs_wallet);
    const auto it = m_pending_bridge_operations.find(operation.funding_outpoint);
    const auto original = it == m_pending_bridge_operations.end()
        ? std::optional<BridgePendingOperation>{}
        : std::optional<BridgePendingOperation>{it->second};

    m_pending_bridge_operations[operation.funding_outpoint] = operation;

    WalletBatch batch(GetDatabase());
    if (batch.WritePendingBridgeOperation(operation)) {
        return true;
    }

    if (original.has_value()) {
        m_pending_bridge_operations[operation.funding_outpoint] = *original;
    } else {
        m_pending_bridge_operations.erase(operation.funding_outpoint);
    }
    return false;
}

bool CWallet::ErasePendingBridgeOperation(const COutPoint& outpoint)
{
    LOCK(cs_wallet);
    const auto it = m_pending_bridge_operations.find(outpoint);
    if (it == m_pending_bridge_operations.end()) return true;

    const BridgePendingOperation original = it->second;
    m_pending_bridge_operations.erase(it);

    WalletBatch batch(GetDatabase());
    if (batch.ErasePendingBridgeOperation(outpoint)) {
        return true;
    }

    m_pending_bridge_operations[outpoint] = original;
    return false;
}

bool CWallet::SaveArchivedBridgeOperation(const BridgeArchivedOperation& operation)
{
    if (!operation.IsValid()) return false;

    LOCK(cs_wallet);
    const auto it = m_archived_bridge_operations.find(operation.operation.funding_outpoint);
    const auto original = it == m_archived_bridge_operations.end()
        ? std::optional<BridgeArchivedOperation>{}
        : std::optional<BridgeArchivedOperation>{it->second};

    m_archived_bridge_operations[operation.operation.funding_outpoint] = operation;

    WalletBatch batch(GetDatabase());
    if (batch.WriteArchivedBridgeOperation(operation)) {
        return true;
    }

    if (original.has_value()) {
        m_archived_bridge_operations[operation.operation.funding_outpoint] = *original;
    } else {
        m_archived_bridge_operations.erase(operation.operation.funding_outpoint);
    }
    return false;
}

bool CWallet::EraseArchivedBridgeOperation(const COutPoint& outpoint)
{
    LOCK(cs_wallet);
    const auto it = m_archived_bridge_operations.find(outpoint);
    if (it == m_archived_bridge_operations.end()) return true;

    const BridgeArchivedOperation original = it->second;
    m_archived_bridge_operations.erase(it);

    WalletBatch batch(GetDatabase());
    if (batch.EraseArchivedBridgeOperation(outpoint)) {
        return true;
    }

    m_archived_bridge_operations[outpoint] = original;
    return false;
}

bool CWallet::ArchivePendingBridgeOperation(const BridgeArchivedOperation& operation)
{
    if (!operation.IsValid()) return false;

    LOCK(cs_wallet);
    const auto pending_it = m_pending_bridge_operations.find(operation.operation.funding_outpoint);
    if (pending_it == m_pending_bridge_operations.end()) return false;
    if (!RunWithinTxn(GetDatabase(), "archiving pending bridge operation", [&](WalletBatch& batch) {
            return batch.WriteArchivedBridgeOperation(operation) &&
                   batch.ErasePendingBridgeOperation(operation.operation.funding_outpoint);
        })) {
        return false;
    }

    m_archived_bridge_operations[operation.operation.funding_outpoint] = operation;
    m_pending_bridge_operations.erase(pending_it);
    return true;
}

bool CWallet::ReactivateArchivedBridgeOperation(const COutPoint& outpoint)
{
    LOCK(cs_wallet);
    const auto archived_it = m_archived_bridge_operations.find(outpoint);
    if (archived_it == m_archived_bridge_operations.end()) return false;
    if (m_pending_bridge_operations.count(outpoint) != 0) return false;

    const BridgeArchivedOperation archived_original = archived_it->second;
    if (!RunWithinTxn(GetDatabase(), "reactivating archived bridge operation", [&](WalletBatch& batch) {
            return batch.WritePendingBridgeOperation(archived_original.operation) &&
                   batch.EraseArchivedBridgeOperation(outpoint);
        })) {
        return false;
    }

    m_pending_bridge_operations[outpoint] = archived_original.operation;
    m_archived_bridge_operations.erase(archived_it);
    return true;
}

std::vector<BridgePendingRecoveryResult> CWallet::RecoverPendingBridgeOperations(std::optional<COutPoint> only_outpoint,
                                                                                 bool force)
{
    std::vector<BridgePendingRecoveryResult> results;
    if (chain().shutdownRequested()) return results;

    for (auto operation : ListPendingBridgeOperations()) {
        if (only_outpoint.has_value() && operation.funding_outpoint != *only_outpoint) continue;

        BridgePendingRecoveryResult result;

        bool updated_tracking{false};
        {
            LOCK(cs_wallet);

            if (operation.has_settlement_txid) {
                const auto status = GetPendingBridgeWalletTxStatus(*this, operation.settlement_txid);
                if (!status.confirmed && !status.in_mempool) {
                    operation.has_settlement_txid = false;
                    operation.settlement_txid.SetNull();
                    updated_tracking = true;
                }
            }

            if (operation.has_refund_txid) {
                const auto status = GetPendingBridgeWalletTxStatus(*this, operation.refund_txid);
                if (!status.confirmed && !status.in_mempool) {
                    operation.has_refund_txid = false;
                    operation.refund_txid.SetNull();
                    updated_tracking = true;
                }
            }

            const auto spend = FindPendingBridgeWalletSpend(*this, operation);
            if (spend.found) {
                if (spend.kind == PendingBridgeSpendKind::REFUND) {
                    if (!operation.has_refund_txid || operation.refund_txid != spend.txid) {
                        operation.has_refund_txid = true;
                        operation.refund_txid = spend.txid;
                        updated_tracking = true;
                    }
                    if (operation.has_settlement_txid && operation.settlement_txid != spend.txid) {
                        operation.has_settlement_txid = false;
                        operation.settlement_txid.SetNull();
                        updated_tracking = true;
                    }
                } else if (spend.kind == PendingBridgeSpendKind::SETTLEMENT) {
                    if (!operation.has_settlement_txid || operation.settlement_txid != spend.txid) {
                        operation.has_settlement_txid = true;
                        operation.settlement_txid = spend.txid;
                        updated_tracking = true;
                    }
                    if (operation.has_refund_txid && operation.refund_txid != spend.txid) {
                        operation.has_refund_txid = false;
                        operation.refund_txid.SetNull();
                        updated_tracking = true;
                    }
                }
            }
        }

        if (updated_tracking) {
            SavePendingBridgeOperation(operation);
        }

        BridgePendingStatusSnapshot snapshot = BuildPendingBridgeStatusSnapshot(*this, operation);
        result.operation = operation;
        result.status_before = snapshot.status;

        if (snapshot.settlement_confirmed || snapshot.refund_confirmed) {
            const auto archived = BuildArchivedBridgeOperation(operation, snapshot);
            result.action = snapshot.refund_confirmed ? "archived_refund" : "archived_settlement";
            result.removed = archived.has_value() && ArchivePendingBridgeOperation(*archived);
            result.status_after = result.removed
                ? (snapshot.refund_confirmed ? "archived_refund" : "archived_settlement")
                : snapshot.status;
            results.push_back(std::move(result));
            continue;
        }

        if (snapshot.settlement_confirmations > 0 || snapshot.refund_confirmations > 0) {
            result.action = "waiting_confirmation_depth";
            result.status_after = snapshot.status;
            results.push_back(std::move(result));
            continue;
        }

        if (snapshot.settlement_in_mempool || snapshot.refund_in_mempool) {
            result.action = "waiting_mempool";
            result.status_after = snapshot.status;
            results.push_back(std::move(result));
            continue;
        }

        if (!snapshot.funding_unspent) {
            if (operation.last_error.empty()) {
                operation.last_error = "Funding outpoint is no longer available on the active chain";
                SavePendingBridgeOperation(operation);
            }
            result.operation = operation;
            result.action = "spent_elsewhere";
            result.error = operation.last_error;
            result.status_after = "spent_elsewhere";
            results.push_back(std::move(result));
            continue;
        }

        if (!force && operation.last_attempt_height == snapshot.current_height) {
            result.action = "already_attempted_this_height";
            result.status_after = snapshot.status;
            results.push_back(std::move(result));
            continue;
        }

        if (IsLocked()) {
            result.action = "wallet_locked";
            result.status_after = snapshot.status;
            results.push_back(std::move(result));
            continue;
        }

        const bool refund_path = snapshot.refund_eligible;
        if (refund_path && !snapshot.has_valid_refund_destination) {
            operation.last_error = "Refund path eligible but no valid refund destination is recorded";
            SavePendingBridgeOperation(operation);
            result.operation = operation;
            result.action = "manual_action_required";
            result.error = operation.last_error;
            result.status_after = "manual_action_required";
            results.push_back(std::move(result));
            continue;
        }

        const int32_t build_height = PendingBridgeBuildHeight(snapshot.current_height);
        if (!refund_path &&
            operation.plan.kind == shielded::BridgeTemplateKind::SHIELD &&
            Params().GetConsensus().IsShieldedPoolCreditDisabled(build_height)) {
            if (operation.last_error != BRIDGE_SHIELD_POOL_CREDIT_DISABLED_ERROR) {
                operation.last_error = BRIDGE_SHIELD_POOL_CREDIT_DISABLED_ERROR;
                SavePendingBridgeOperation(operation);
            }
            result.operation = operation;
            result.action = "manual_action_required";
            result.error = operation.last_error;
            result.status_after = "manual_action_required";
            results.push_back(std::move(result));
            continue;
        }

        std::optional<PartiallySignedTransaction> psbt;
        if (refund_path) {
            const CTxDestination destination = DecodeDestination(operation.refund_destination);
            psbt = CreateBridgeRefundTransaction(operation.plan,
                                                operation.funding_outpoint,
                                                operation.funding_amount,
                                                destination,
                                                operation.refund_fee,
                                                &Params().GetConsensus(),
                                                build_height);
            if (!psbt.has_value()) {
                operation.last_error = "Failed to construct bridge refund PSBT";
            }
        } else if (operation.plan.kind == shielded::BridgeTemplateKind::SHIELD) {
            if (PendingBridgeRequiresAcceptedPlanViewGrants(operation, build_height) &&
                !operation.accepted_plan_view_grants) {
                operation.last_error =
                    "Pending bridge shield plan contains view grants after shielded privacy redesign; re-import with accept_plan_view_grants=true";
            } else {
                psbt = CreateBridgeShieldSettlementTransaction(operation.plan,
                                                               operation.funding_outpoint,
                                                               operation.funding_amount,
                                                               &Params().GetConsensus(),
                                                               build_height,
                                                               operation.plan.allow_legacy_audit_view_grants);
                if (!psbt.has_value()) {
                    operation.last_error = "Failed to construct bridge shield settlement PSBT";
                }
            }
        } else {
            psbt = CreateBridgeUnshieldSettlementTransaction(operation.plan,
                                                             operation.funding_outpoint,
                                                             operation.funding_amount,
                                                             &Params().GetConsensus(),
                                                             build_height);
            if (!psbt.has_value()) {
                operation.last_error = "Failed to construct bridge unshield settlement PSBT";
            }
        }

        if (!psbt.has_value()) {
            operation.last_attempt_height = snapshot.current_height;
            ++operation.retry_count;
            SavePendingBridgeOperation(operation);
            result.operation = operation;
            result.action = refund_path ? "refund_build_failed" : "settlement_build_failed";
            result.error = operation.last_error;
            result.status_after = BuildPendingBridgeStatusSnapshot(*this, operation).status;
            results.push_back(std::move(result));
            continue;
        }

        CTransactionRef tx;
        std::string finalize_error;
        if (!FinalizeBridgePsbtWithWallet(*this, *psbt, tx, finalize_error)) {
            operation.last_error = finalize_error;
            operation.last_attempt_height = snapshot.current_height;
            ++operation.retry_count;
            SavePendingBridgeOperation(operation);
            result.operation = operation;
            result.action = refund_path ? "refund_finalize_failed" : "settlement_finalize_failed";
            result.error = operation.last_error;
            result.status_after = BuildPendingBridgeStatusSnapshot(*this, operation).status;
            results.push_back(std::move(result));
            continue;
        }

        const auto commit = CommitPendingBridgeTransaction(*this,
                                                           tx,
                                                           operation.plan.kind == shielded::BridgeTemplateKind::SHIELD);
        operation.last_attempt_height = snapshot.current_height;
        ++operation.retry_count;
        if (commit.committed) {
            operation.last_error.clear();
            if (refund_path) {
                operation.has_refund_txid = true;
                operation.refund_txid = tx->GetHash();
            } else {
                operation.has_settlement_txid = true;
                operation.settlement_txid = tx->GetHash();
            }
            SavePendingBridgeOperation(operation);
            result.operation = operation;
            result.action = refund_path ? "submitted_refund" : "submitted_settlement";
            result.has_txid = true;
            result.txid = tx->GetHash();
            result.status_after = BuildPendingBridgeStatusSnapshot(*this, operation).status;
        } else {
            operation.last_error = commit.error.empty() ? "Bridge transaction commit failed" : commit.error;
            SavePendingBridgeOperation(operation);
            result.operation = operation;
            result.action = commit.stale_anchor
                ? "stale_anchor_retry_pending"
                : (refund_path ? "refund_submit_failed" : "settlement_submit_failed");
            result.error = operation.last_error;
            result.status_after = BuildPendingBridgeStatusSnapshot(*this, operation).status;
        }

        results.push_back(std::move(result));
    }

    return results;
}

void CWallet::MaybeReconcileArchivedBridgeOperations()
{
    bool has_archived{false};
    {
        LOCK(cs_wallet);
        has_archived = !m_archived_bridge_operations.empty();
    }
    if (!has_archived || chain().shutdownRequested()) return;

    for (const auto& archived : ListArchivedBridgeOperations()) {
        if (GetPendingBridgeOperation(archived.operation.funding_outpoint).has_value()) continue;

        bool needs_reactivation{false};
        {
            LOCK(cs_wallet);
            const auto status = GetPendingBridgeWalletTxStatus(*this, archived.completion_txid);
            needs_reactivation = static_cast<int64_t>(status.confirmations) < GetBridgePendingConfirmDepth();
        }

        if (!needs_reactivation) continue;

        if (ReactivateArchivedBridgeOperation(archived.operation.funding_outpoint)) {
            WalletLogPrintf("MaybeReconcileArchivedBridgeOperations: reactivated outpoint=%s:%u completion_txid=%s\n",
                            archived.operation.funding_outpoint.hash.GetHex(),
                            archived.operation.funding_outpoint.n,
                            archived.completion_txid.GetHex());
        }
    }
}

void CWallet::MaybeRecoverPendingBridgeOperations()
{
    bool has_pending{false};
    {
        LOCK(cs_wallet);
        has_pending = !m_pending_bridge_operations.empty();
    }
    if (!has_pending || chain().shutdownRequested()) return;

    for (const auto& result : RecoverPendingBridgeOperations(/*only_outpoint=*/std::nullopt, /*force=*/false)) {
        if (result.action == "submitted_settlement" || result.action == "submitted_refund") {
            WalletLogPrintf("MaybeRecoverPendingBridgeOperations: %s outpoint=%s:%u txid=%s\n",
                            result.action,
                            result.operation.funding_outpoint.hash.GetHex(),
                            result.operation.funding_outpoint.n,
                            result.txid.GetHex());
        } else if (!result.error.empty() &&
                   result.action != "wallet_locked" &&
                   result.action != "already_attempted_this_height" &&
                   result.action != "waiting_mempool" &&
                   result.action != "manual_action_required" &&
                   result.action != "spent_elsewhere") {
            WalletLogPrintf("MaybeRecoverPendingBridgeOperations: action=%s outpoint=%s:%u error=%s\n",
                            result.action,
                            result.operation.funding_outpoint.hash.GetHex(),
                            result.operation.funding_outpoint.n,
                            result.error);
        }
    }
}

size_t CWallet::KeypoolCountExternalKeys() const
{
    AssertLockHeld(cs_wallet);

    auto legacy_spk_man = GetLegacyScriptPubKeyMan();
    if (legacy_spk_man) {
        return legacy_spk_man->KeypoolCountExternalKeys();
    }

    unsigned int count = 0;
    for (auto spk_man : m_external_spk_managers) {
        count += spk_man.second->GetKeyPoolSize();
    }

    return count;
}

unsigned int CWallet::GetKeyPoolSize() const
{
    AssertLockHeld(cs_wallet);

    unsigned int count = 0;
    for (auto spk_man : GetActiveScriptPubKeyMans()) {
        count += spk_man->GetKeyPoolSize();
    }
    return count;
}

bool CWallet::TopUpKeyPool(unsigned int kpSize)
{
    LOCK(cs_wallet);
    bool res = true;
    for (auto spk_man : GetActiveScriptPubKeyMans()) {
        res &= spk_man->TopUp(kpSize);
    }
    return res;
}

util::Result<CTxDestination> CWallet::GetNewDestination(const OutputType type, const std::string label)
{
    LOCK(cs_wallet);
    auto spk_man = GetScriptPubKeyMan(type, /*internal=*/false);
    if (!spk_man) {
        return util::Error{strprintf(_("Error: No %s addresses available."), FormatOutputType(type))};
    }

    auto op_dest = spk_man->GetNewDestination(type);
    if (op_dest) {
        SetAddressBook(*op_dest, label, AddressPurpose::RECEIVE);
    }

    return op_dest;
}

util::Result<CTxDestination> CWallet::GetNewChangeDestination(const OutputType type)
{
    LOCK(cs_wallet);

    ReserveDestination reservedest(this, type);
    auto op_dest = reservedest.GetReservedDestination(true);
    if (op_dest) reservedest.KeepDestination();

    return op_dest;
}

std::optional<int64_t> CWallet::GetOldestKeyPoolTime() const
{
    LOCK(cs_wallet);
    if (m_spk_managers.empty()) {
        return std::nullopt;
    }

    std::optional<int64_t> oldest_key{std::numeric_limits<int64_t>::max()};
    for (const auto& spk_man_pair : m_spk_managers) {
        oldest_key = std::min(oldest_key, spk_man_pair.second->GetOldestKeyPoolTime());
    }
    return oldest_key;
}

void CWallet::MarkDestinationsDirty(const std::set<CTxDestination>& destinations) {
    for (auto& entry : mapWallet) {
        CWalletTx& wtx = entry.second;
        if (wtx.m_is_cache_empty) continue;
        for (unsigned int i = 0; i < wtx.tx->vout.size(); i++) {
            CTxDestination dst;
            if (ExtractDestination(wtx.tx->vout[i].scriptPubKey, dst) && destinations.count(dst)) {
                wtx.MarkDirty();
                break;
            }
        }
    }
}

void CWallet::ForEachAddrBookEntry(const ListAddrBookFunc& func) const
{
    AssertLockHeld(cs_wallet);
    for (const std::pair<const CTxDestination, CAddressBookData>& item : m_address_book) {
        const auto& entry = item.second;
        func(item.first, entry.GetLabel(), entry.IsChange(), entry.purpose);
    }
}

bool CWallet::IsDestinationActive(const CTxDestination& dest) const
{
    const CScript& script{GetScriptForDestination(dest)};
    const std::set<ScriptPubKeyMan*>& spkms{GetActiveScriptPubKeyMans()};
    return std::any_of(spkms.cbegin(), spkms.cend(), [&script](const auto& spkm) { return spkm->IsKeyActive(script); });
}

std::vector<CTxDestination> CWallet::ListAddrBookAddresses(const std::optional<AddrBookFilter>& _filter) const
{
    AssertLockHeld(cs_wallet);
    std::vector<CTxDestination> result;
    AddrBookFilter filter = _filter ? *_filter : AddrBookFilter();
    ForEachAddrBookEntry([&result, &filter](const CTxDestination& dest, const std::string& label, bool is_change, const std::optional<AddressPurpose>& purpose) {
        // Filter by change
        if (filter.ignore_change && is_change) return;
        // Filter by label
        if (filter.m_op_label && *filter.m_op_label != label) return;
        // All good
        result.emplace_back(dest);
    });
    return result;
}

std::set<std::string> CWallet::ListAddrBookLabels(const std::optional<AddressPurpose> purpose) const
{
    AssertLockHeld(cs_wallet);
    std::set<std::string> label_set;
    ForEachAddrBookEntry([&](const CTxDestination& _dest, const std::string& _label,
                             bool _is_change, const std::optional<AddressPurpose>& _purpose) {
        if (_is_change) return;
        if (!purpose || purpose == _purpose) {
            label_set.insert(_label);
        }
    });
    return label_set;
}

util::Result<CTxDestination> ReserveDestination::GetReservedDestination(bool internal)
{
    m_spk_man = pwallet->GetScriptPubKeyMan(type, internal);
    if (!m_spk_man) {
        return util::Error{strprintf(_("Error: No %s addresses available."), FormatOutputType(type))};
    }

    if (nIndex == -1) {
        CKeyPool keypool;
        int64_t index;
        auto op_address = m_spk_man->GetReservedDestination(type, internal, index, keypool);
        if (!op_address) return op_address;
        nIndex = index;
        address = *op_address;
        fInternal = keypool.fInternal;
    }
    return address;
}

void ReserveDestination::KeepDestination()
{
    if (nIndex != -1) {
        m_spk_man->KeepDestination(nIndex, type);
    }
    nIndex = -1;
    address = CNoDestination();
}

void ReserveDestination::ReturnDestination()
{
    if (nIndex != -1) {
        m_spk_man->ReturnDestination(nIndex, fInternal, address);
    }
    nIndex = -1;
    address = CNoDestination();
}

util::Result<void> CWallet::DisplayAddress(const CTxDestination& dest)
{
    CScript scriptPubKey = GetScriptForDestination(dest);
    for (const auto& spk_man : GetScriptPubKeyMans(scriptPubKey)) {
        auto signer_spk_man = dynamic_cast<ExternalSignerScriptPubKeyMan *>(spk_man);
        if (signer_spk_man == nullptr) {
            continue;
        }
        ExternalSigner signer = ExternalSignerScriptPubKeyMan::GetExternalSigner();
        return signer_spk_man->DisplayAddress(dest, signer);
    }
    return util::Error{_("There is no ScriptPubKeyManager for this address")};
}

bool CWallet::LockCoin(const COutPoint& output, WalletBatch* batch)
{
    AssertLockHeld(cs_wallet);
    setLockedCoins.insert(output);
    if (batch) {
        return batch->WriteLockedUTXO(output);
    }
    return true;
}

bool CWallet::UnlockCoin(const COutPoint& output, WalletBatch* batch)
{
    AssertLockHeld(cs_wallet);
    bool was_locked = setLockedCoins.erase(output);
    if (batch && was_locked) {
        return batch->EraseLockedUTXO(output);
    }
    return true;
}

bool CWallet::UnlockAllCoins()
{
    AssertLockHeld(cs_wallet);
    bool success = true;
    WalletBatch batch(GetDatabase());
    for (auto it = setLockedCoins.begin(); it != setLockedCoins.end(); ++it) {
        success &= batch.EraseLockedUTXO(*it);
    }
    setLockedCoins.clear();
    return success;
}

bool CWallet::IsLockedCoin(const COutPoint& output) const
{
    AssertLockHeld(cs_wallet);
    return setLockedCoins.count(output) > 0;
}

void CWallet::ListLockedCoins(std::vector<COutPoint>& vOutpts) const
{
    AssertLockHeld(cs_wallet);
    for (std::set<COutPoint>::iterator it = setLockedCoins.begin();
         it != setLockedCoins.end(); it++) {
        COutPoint outpt = (*it);
        vOutpts.push_back(outpt);
    }
}

/** @} */ // end of Actions

void CWallet::GetKeyBirthTimes(std::map<CKeyID, int64_t>& mapKeyBirth) const {
    AssertLockHeld(cs_wallet);
    mapKeyBirth.clear();

    // map in which we'll infer heights of other keys
    std::map<CKeyID, const TxStateConfirmed*> mapKeyFirstBlock;
    TxStateConfirmed max_confirm{uint256{}, /*height=*/-1, /*index=*/-1};
    max_confirm.confirmed_block_height = GetLastBlockHeight() > 144 ? GetLastBlockHeight() - 144 : 0; // the tip can be reorganized; use a 144-block safety margin
    CHECK_NONFATAL(chain().findAncestorByHeight(GetLastBlockHash(), max_confirm.confirmed_block_height, FoundBlock().hash(max_confirm.confirmed_block_hash)));

    {
        LegacyScriptPubKeyMan* spk_man = GetLegacyScriptPubKeyMan();
        assert(spk_man != nullptr);
        LOCK(spk_man->cs_KeyStore);

        // get birth times for keys with metadata
        for (const auto& entry : spk_man->mapKeyMetadata) {
            if (entry.second.nCreateTime) {
                mapKeyBirth[entry.first] = entry.second.nCreateTime;
            }
        }

        // Prepare to infer birth heights for keys without metadata
        for (const CKeyID &keyid : spk_man->GetKeys()) {
            if (mapKeyBirth.count(keyid) == 0)
                mapKeyFirstBlock[keyid] = &max_confirm;
        }

        // if there are no such keys, we're done
        if (mapKeyFirstBlock.empty())
            return;

        // find first block that affects those keys, if there are any left
        for (const auto& entry : mapWallet) {
            // iterate over all wallet transactions...
            const CWalletTx &wtx = entry.second;
            if (auto* conf = wtx.state<TxStateConfirmed>()) {
                // ... which are already in a block
                for (const CTxOut &txout : wtx.tx->vout) {
                    // iterate over all their outputs
                    for (const auto &keyid : GetAffectedKeys(txout.scriptPubKey, *spk_man)) {
                        // ... and all their affected keys
                        auto rit = mapKeyFirstBlock.find(keyid);
                        if (rit != mapKeyFirstBlock.end() && conf->confirmed_block_height < rit->second->confirmed_block_height) {
                            rit->second = conf;
                        }
                    }
                }
            }
        }
    }

    // Extract block timestamps for those keys
    for (const auto& entry : mapKeyFirstBlock) {
        int64_t block_time;
        CHECK_NONFATAL(chain().findBlock(entry.second->confirmed_block_hash, FoundBlock().time(block_time)));
        mapKeyBirth[entry.first] = block_time - TIMESTAMP_WINDOW; // block times can be 2h off
    }
}

/**
 * Compute smart timestamp for a transaction being added to the wallet.
 *
 * Logic:
 * - If sending a transaction, assign its timestamp to the current time.
 * - If receiving a transaction outside a block, assign its timestamp to the
 *   current time.
 * - If receiving a transaction during a rescanning process, assign all its
 *   (not already known) transactions' timestamps to the block time.
 * - If receiving a block with a future timestamp, assign all its (not already
 *   known) transactions' timestamps to the current time.
 * - If receiving a block with a past timestamp, before the most recent known
 *   transaction (that we care about), assign all its (not already known)
 *   transactions' timestamps to the same timestamp as that most-recent-known
 *   transaction.
 * - If receiving a block with a past timestamp, but after the most recent known
 *   transaction, assign all its (not already known) transactions' timestamps to
 *   the block time.
 *
 * For more information see CWalletTx::nTimeSmart,
 * https://bitcointalk.org/?topic=54527, or
 * https://github.com/bitcoin/bitcoin/pull/1393.
 */
unsigned int CWallet::ComputeTimeSmart(const CWalletTx& wtx, bool rescanning_old_block) const
{
    std::optional<uint256> block_hash;
    if (auto* conf = wtx.state<TxStateConfirmed>()) {
        block_hash = conf->confirmed_block_hash;
    } else if (auto* conf = wtx.state<TxStateBlockConflicted>()) {
        block_hash = conf->conflicting_block_hash;
    }

    unsigned int nTimeSmart = wtx.nTimeReceived;
    if (block_hash) {
        int64_t blocktime;
        int64_t block_max_time;
        if (chain().findBlock(*block_hash, FoundBlock().time(blocktime).maxTime(block_max_time))) {
            if (rescanning_old_block) {
                nTimeSmart = block_max_time;
            } else {
                int64_t latestNow = wtx.nTimeReceived;
                int64_t latestEntry = 0;

                // Tolerate times up to the last timestamp in the wallet not more than 5 minutes into the future
                int64_t latestTolerated = latestNow + 300;
                const TxItems& txOrdered = wtxOrdered;
                for (auto it = txOrdered.rbegin(); it != txOrdered.rend(); ++it) {
                    CWalletTx* const pwtx = it->second;
                    if (pwtx == &wtx) {
                        continue;
                    }
                    int64_t nSmartTime;
                    nSmartTime = pwtx->nTimeSmart;
                    if (!nSmartTime) {
                        nSmartTime = pwtx->nTimeReceived;
                    }
                    if (nSmartTime <= latestTolerated) {
                        latestEntry = nSmartTime;
                        if (nSmartTime > latestNow) {
                            latestNow = nSmartTime;
                        }
                        break;
                    }
                }

                nTimeSmart = std::max(latestEntry, std::min(blocktime, latestNow));
            }
        } else {
            WalletLogPrintf("%s: found %s in block %s not in index\n", __func__, wtx.GetHash().ToString(), block_hash->ToString());
        }
    }
    return nTimeSmart;
}

bool CWallet::SetAddressPreviouslySpent(WalletBatch& batch, const CTxDestination& dest, bool used)
{
    if (std::get_if<CNoDestination>(&dest))
        return false;

    if (!used) {
        if (auto* data{common::FindKey(m_address_book, dest)}) data->previously_spent = false;
        return batch.WriteAddressPreviouslySpent(dest, false);
    }

    LoadAddressPreviouslySpent(dest);
    return batch.WriteAddressPreviouslySpent(dest, true);
}

void CWallet::LoadAddressPreviouslySpent(const CTxDestination& dest)
{
    m_address_book[dest].previously_spent = true;
}

void CWallet::LoadAddressReceiveRequest(const CTxDestination& dest, const std::string& id, const std::string& request)
{
    m_address_book[dest].receive_requests[id] = request;
}

bool CWallet::IsAddressPreviouslySpent(const CTxDestination& dest) const
{
    if (auto* data{common::FindKey(m_address_book, dest)}) return data->previously_spent;
    return false;
}

std::vector<std::string> CWallet::GetAddressReceiveRequests() const
{
    std::vector<std::string> values;
    for (const auto& [dest, entry] : m_address_book) {
        for (const auto& [id, request] : entry.receive_requests) {
            values.emplace_back(request);
        }
    }
    return values;
}

bool CWallet::SetAddressReceiveRequest(WalletBatch& batch, const CTxDestination& dest, const std::string& id, const std::string& value)
{
    if (!batch.WriteAddressReceiveRequest(dest, id, value)) return false;
    m_address_book[dest].receive_requests[id] = value;
    return true;
}

bool CWallet::EraseAddressReceiveRequest(WalletBatch& batch, const CTxDestination& dest, const std::string& id)
{
    if (!batch.EraseAddressReceiveRequest(dest, id)) return false;
    m_address_book[dest].receive_requests.erase(id);
    return true;
}

util::Result<fs::path> GetWalletPath(const std::string& name)
{
    const fs::path name_path{fs::PathFromString(name)};
    if (name_path != name_path.lexically_normal()) {
        return util::Error{Untranslated("Wallet name given as a path must be normalized")};
    }
    if (!name_path.empty() && (*name_path.begin() == fs::PathFromString(".") || *name_path.begin() == fs::PathFromString(".."))) {
        return util::Error{Untranslated("Wallet name given as a relative path cannot begin with ./ or ../; use an absolute path for wallets outside the wallet directory")};
    }
    if (name_path.has_root_path() && name_path.root_path() == name_path) {
        return util::Error{Untranslated("Wallet name cannot be the root path")};
    }

    // Do some checking on wallet path. It should be either a:
    //
    // 1. Path where a directory can be created.
    // 2. Path to an existing directory.
    // 3. Path to a symlink to a directory.
    // 4. For backwards compatibility, the name of a data file in -walletdir.
    const fs::path wallet_path = fsbridge::AbsPathJoin(GetWalletDir(), name_path);
    fs::file_type path_type = fs::symlink_status(wallet_path).type();
    if (!(path_type == fs::file_type::not_found || path_type == fs::file_type::directory ||
          (path_type == fs::file_type::symlink && fs::is_directory(wallet_path)) ||
          // Windows cross builds may report symlinks to files as regular files.
          (path_type == fs::file_type::regular && name_path.filename() == name_path && !IsSymlink(wallet_path)))) {
        return util::Error{Untranslated(strprintf(
              "Invalid -wallet path '%s'. -wallet path should point to a directory where wallet.dat and "
              "database/log.?????????? files can be stored, a location where such a directory could be created, "
              "or (for backwards compatibility) the name of an existing data file in -walletdir (%s)",
              name, fs::quoted(fs::PathToString(GetWalletDir()))))};
    }
    return wallet_path;
}

std::unique_ptr<WalletDatabase> MakeWalletDatabase(const std::string& name, const DatabaseOptions& options, DatabaseStatus& status, bilingual_str& error_string)
{
    const auto& wallet_path = GetWalletPath(name);
    if (!wallet_path) {
        error_string = util::ErrorString(wallet_path);
        status = DatabaseStatus::FAILED_BAD_PATH;
        return nullptr;
    }
    return MakeDatabase(*wallet_path, options, status, error_string);
}

std::shared_ptr<CWallet> CWallet::Create(WalletContext& context, const std::string& name, std::unique_ptr<WalletDatabase> database, uint64_t wallet_creation_flags, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    interfaces::Chain* chain = context.chain;
    ArgsManager& args = *Assert(context.args);
    const std::string& walletFile = database->Filename();

    const auto start{SteadyClock::now()};
    // NOTE: Can't use std::make_shared because we need a custom deleter but
    // should be possible to use std::allocate_shared.
    std::shared_ptr<CWallet> walletInstance(new CWallet(chain, name, std::move(database)), FlushAndDeleteWallet);
    walletInstance->m_keypool_size = std::max(args.GetIntArg("-keypool", DEFAULT_KEYPOOL_SIZE), int64_t{1});
    walletInstance->m_notify_tx_changed_scripts = args.GetArgs("-walletnotify");

    // Load wallet
    bool rescan_required = false;
    DBErrors nLoadWalletRet = walletInstance->LoadWallet();
    if (nLoadWalletRet != DBErrors::LOAD_OK) {
        if (nLoadWalletRet == DBErrors::CORRUPT) {
            error = strprintf(_("Error loading %s: Wallet corrupted"), walletFile);
            return nullptr;
        }
        else if (nLoadWalletRet == DBErrors::NONCRITICAL_ERROR)
        {
            warnings.push_back(strprintf(_("Error reading %s! All keys read correctly, but transaction data"
                                           " or address metadata may be missing or incorrect."),
                walletFile));
        }
        else if (nLoadWalletRet == DBErrors::TOO_NEW) {
            error = strprintf(_("Error loading %s: Wallet requires newer version of %s"), walletFile, CLIENT_NAME);
            return nullptr;
        }
        else if (nLoadWalletRet == DBErrors::EXTERNAL_SIGNER_SUPPORT_REQUIRED) {
            error = strprintf(_("Error loading %s: External signer wallet being loaded without external signer support compiled"), walletFile);
            return nullptr;
        }
        else if (nLoadWalletRet == DBErrors::NEED_REWRITE)
        {
            error = strprintf(_("Wallet needed to be rewritten: restart %s to complete"), CLIENT_NAME);
            return nullptr;
        } else if (nLoadWalletRet == DBErrors::NEED_RESCAN) {
            warnings.push_back(strprintf(_("Error reading %s! Transaction data may be missing or incorrect."
                                           " Rescanning wallet."), walletFile));
            rescan_required = true;
        } else if (nLoadWalletRet == DBErrors::UNKNOWN_DESCRIPTOR) {
            if (walletInstance->m_last_load_error.find("BIP68") != std::string::npos) {
                error = strprintf(_("Error loading %s: csv_multi_pq sequence is not BIP68-valid. Recreate the descriptor with a BIP68 sequence (TYPE_FLAG | MASK only). This is not wallet corruption."), walletFile);
            } else {
                error = strprintf(_("Unrecognized descriptor found. Loading wallet %s\n\n"
                                    "The wallet might had been created on a newer version.\n"
                                    "Please try running the latest software version.\n"), walletFile);
            }
            return nullptr;
        } else if (nLoadWalletRet == DBErrors::UNEXPECTED_LEGACY_ENTRY) {
            error = strprintf(_("Unexpected legacy entry in descriptor wallet found. Loading wallet %s\n\n"
                                "The wallet might have been tampered with or created with malicious intent.\n"), walletFile);
            return nullptr;
        } else {
            error = strprintf(_("Error loading %s"), walletFile);
            return nullptr;
        }
    }

    // This wallet is in its first run if there are no ScriptPubKeyMans and it isn't blank or no privkeys
    const bool fFirstRun = walletInstance->m_spk_managers.empty() &&
                     !walletInstance->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS) &&
                     !walletInstance->IsWalletFlagSet(WALLET_FLAG_BLANK_WALLET);
    if (fFirstRun)
    {
        // ensure this wallet.dat can only be opened by clients supporting HD with chain split and expects no default key
        walletInstance->SetMinVersion(FEATURE_LATEST);

        walletInstance->InitWalletFlags(wallet_creation_flags);

        // Only create LegacyScriptPubKeyMan when not descriptor wallet
        if (!walletInstance->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
            walletInstance->SetupLegacyScriptPubKeyMan();
        }

        if ((wallet_creation_flags & WALLET_FLAG_EXTERNAL_SIGNER) || !(wallet_creation_flags & (WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_BLANK_WALLET))) {
            LOCK(walletInstance->cs_wallet);
            if (walletInstance->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
                walletInstance->SetupDescriptorScriptPubKeyMans();
                // SetupDescriptorScriptPubKeyMans already calls SetupGeneration for us so we don't need to call SetupGeneration separately
            } else {
                // Legacy wallets need SetupGeneration here.
                for (auto spk_man : walletInstance->GetActiveScriptPubKeyMans()) {
                    if (!spk_man->SetupGeneration()) {
                        error = _("Unable to generate initial keys");
                        return nullptr;
                    }
                }
            }
        }

        if (chain) {
            if (const std::optional<int> tip_height = chain->getHeight()) {
                LOCK(walletInstance->cs_wallet);
                walletInstance->SetLastBlockProcessed(*tip_height, chain->getBlockHash(*tip_height));
            }
        }
    } else if (wallet_creation_flags & WALLET_FLAG_DISABLE_PRIVATE_KEYS) {
        // Make it impossible to disable private keys after creation
        error = strprintf(_("Error loading %s: Private keys can only be disabled during creation"), walletFile);
        return nullptr;
    } else if (walletInstance->IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        for (auto spk_man : walletInstance->GetActiveScriptPubKeyMans()) {
            if (spk_man->HavePrivateKeys()) {
                warnings.push_back(strprintf(_("Warning: Private keys detected in wallet {%s} with disabled private keys"), walletFile));
                break;
            }
        }
    }

    if (!args.GetArg("-addresstype", "").empty()) {
        std::optional<OutputType> parsed = ParseOutputType(args.GetArg("-addresstype", ""));
        if (!parsed) {
            error = strprintf(_("Unknown address type '%s'"), args.GetArg("-addresstype", ""));
            return nullptr;
        } else if (parsed.value() != OutputType::P2MR) {
            error = strprintf(_("Unsupported address type '%s' (only p2mr is supported)"), args.GetArg("-addresstype", ""));
            return nullptr;
        }
        walletInstance->m_default_address_type = parsed.value();
    }

    if (!args.GetArg("-changetype", "").empty()) {
        std::optional<OutputType> parsed = ParseOutputType(args.GetArg("-changetype", ""));
        if (!parsed) {
            error = strprintf(_("Unknown change type '%s'"), args.GetArg("-changetype", ""));
            return nullptr;
        } else if (parsed.value() != OutputType::P2MR) {
            error = strprintf(_("Unsupported change type '%s' (only p2mr is supported)"), args.GetArg("-changetype", ""));
            return nullptr;
        }
        walletInstance->m_default_change_type = parsed.value();
    }

    if (args.IsArgSet("-mintxfee")) {
        std::optional<CAmount> min_tx_fee = ParseMoney(args.GetArg("-mintxfee", ""));
        if (!min_tx_fee) {
            error = AmountErrMsg("mintxfee", args.GetArg("-mintxfee", ""));
            return nullptr;
        } else if (min_tx_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-mintxfee") + Untranslated(" ") +
                               _("This is the minimum transaction fee you pay on every transaction."));
        }

        walletInstance->m_min_fee = CFeeRate{min_tx_fee.value()};
    }

    if (args.IsArgSet("-maxapsfee")) {
        const std::string max_aps_fee{args.GetArg("-maxapsfee", "")};
        if (max_aps_fee == "-1") {
            walletInstance->m_max_aps_fee = -1;
        } else if (std::optional<CAmount> max_fee = ParseMoney(max_aps_fee)) {
            if (max_fee.value() > HIGH_APS_FEE) {
                warnings.push_back(AmountHighWarn("-maxapsfee") + Untranslated(" ") +
                                  _("This is the maximum transaction fee you pay (in addition to the normal fee) to prioritize partial spend avoidance over regular coin selection."));
            }
            walletInstance->m_max_aps_fee = max_fee.value();
        } else {
            error = AmountErrMsg("maxapsfee", max_aps_fee);
            return nullptr;
        }
    }

    if (args.IsArgSet("-fallbackfee")) {
        std::optional<CAmount> fallback_fee = ParseMoney(args.GetArg("-fallbackfee", ""));
        if (!fallback_fee) {
            error = strprintf(_("Invalid amount for %s=<amount>: '%s'"), "-fallbackfee", args.GetArg("-fallbackfee", ""));
            return nullptr;
        } else if (fallback_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-fallbackfee") + Untranslated(" ") +
                               _("This is the transaction fee you may pay when fee estimates are not available."));
        }
        walletInstance->m_fallback_fee = CFeeRate{fallback_fee.value()};
    }

    // Disable fallback fee in case value was set to 0, enable if non-null value
    walletInstance->m_allow_fallback_fee = walletInstance->m_fallback_fee.GetFeePerK() != 0;

    if (args.IsArgSet("-discardfee")) {
        std::optional<CAmount> discard_fee = ParseMoney(args.GetArg("-discardfee", ""));
        if (!discard_fee) {
            error = strprintf(_("Invalid amount for %s=<amount>: '%s'"), "-discardfee", args.GetArg("-discardfee", ""));
            return nullptr;
        } else if (discard_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-discardfee") + Untranslated(" ") +
                               _("This is the transaction fee you may discard if change is smaller than dust at this level"));
        }
        walletInstance->m_discard_rate = CFeeRate{discard_fee.value()};
    }

    if (args.IsArgSet("-paytxfee")) {
        std::optional<CAmount> pay_tx_fee = ParseMoney(args.GetArg("-paytxfee", ""));
        if (!pay_tx_fee) {
            error = AmountErrMsg("paytxfee", args.GetArg("-paytxfee", ""));
            return nullptr;
        } else if (pay_tx_fee.value() > HIGH_TX_FEE_PER_KB) {
            warnings.push_back(AmountHighWarn("-paytxfee") + Untranslated(" ") +
                               _("This is the transaction fee you will pay if you send a transaction."));
        }

        walletInstance->m_pay_tx_fee = CFeeRate{pay_tx_fee.value(), 1000};

        if (chain && walletInstance->m_pay_tx_fee < chain->relayMinFee()) {
            error = strprintf(_("Invalid amount for %s=<amount>: '%s' (must be at least %s)"),
                "-paytxfee", args.GetArg("-paytxfee", ""), chain->relayMinFee().ToString());
            return nullptr;
        }
    }

    if (args.IsArgSet("-maxtxfee")) {
        std::optional<CAmount> max_fee = ParseMoney(args.GetArg("-maxtxfee", ""));
        if (!max_fee) {
            error = AmountErrMsg("maxtxfee", args.GetArg("-maxtxfee", ""));
            return nullptr;
        } else if (max_fee.value() > HIGH_MAX_TX_FEE) {
            warnings.push_back(strprintf(_("%s is set very high! Fees this large could be paid on a single transaction."), "-maxtxfee"));
        }

        if (chain && CFeeRate{max_fee.value(), 1000} < chain->relayMinFee()) {
            error = strprintf(_("Invalid amount for %s=<amount>: '%s' (must be at least the minrelay fee of %s to prevent stuck transactions)"),
                "-maxtxfee", args.GetArg("-maxtxfee", ""), chain->relayMinFee().ToString());
            return nullptr;
        }

        walletInstance->m_default_max_tx_fee = max_fee.value();
    }

    if (args.IsArgSet("-consolidatefeerate")) {
        if (std::optional<CAmount> consolidate_feerate = ParseMoney(args.GetArg("-consolidatefeerate", ""))) {
            walletInstance->m_consolidate_feerate = CFeeRate(*consolidate_feerate);
        } else {
            error = AmountErrMsg("consolidatefeerate", args.GetArg("-consolidatefeerate", ""));
            return nullptr;
        }
    }

    if (chain && chain->relayMinFee().GetFeePerK() > HIGH_TX_FEE_PER_KB) {
        warnings.push_back(AmountHighWarn("-minrelaytxfee") + Untranslated(" ") +
                           _("The wallet will avoid paying less than the minimum relay fee."));
    }

    const int64_t bridge_pending_confirm_depth = args.GetIntArg("-bridgependingconfirmdepth", DEFAULT_BRIDGE_PENDING_CONFIRM_DEPTH);
    if (bridge_pending_confirm_depth < 1 || bridge_pending_confirm_depth > std::numeric_limits<int>::max()) {
        error = strprintf(_("Invalid -bridgependingconfirmdepth value %s (must be between 1 and %d)"),
                          args.GetArg("-bridgependingconfirmdepth", ""),
                          std::numeric_limits<int>::max());
        return nullptr;
    }
    const int64_t wallet_reorg_safety_depth = args.GetIntArg("-walletreorgsafetydepth", DEFAULT_WALLET_REORG_SAFETY_DEPTH);
    if (wallet_reorg_safety_depth < 1 || wallet_reorg_safety_depth > std::numeric_limits<int>::max()) {
        error = strprintf(_("Invalid -walletreorgsafetydepth value %s (must be between 1 and %d)"),
                          args.GetArg("-walletreorgsafetydepth", ""),
                          std::numeric_limits<int>::max());
        return nullptr;
    }
    const int64_t wallet_reorg_hold_blocks = args.GetIntArg("-walletreorgholdblocks", DEFAULT_WALLET_REORG_HOLD_BLOCKS);
    if (wallet_reorg_hold_blocks < 0 || wallet_reorg_hold_blocks > std::numeric_limits<int>::max()) {
        error = strprintf(_("Invalid -walletreorgholdblocks value %s (must be between 0 and %d)"),
                          args.GetArg("-walletreorgholdblocks", ""),
                          std::numeric_limits<int>::max());
        return nullptr;
    }
    const int64_t wallet_reorg_hold_seconds = args.GetIntArg("-walletreorgholdseconds", DEFAULT_WALLET_REORG_HOLD_SECONDS);
    if (wallet_reorg_hold_seconds < 0 || wallet_reorg_hold_seconds > std::numeric_limits<int>::max()) {
        error = strprintf(_("Invalid -walletreorgholdseconds value %s (must be between 0 and %d)"),
                          args.GetArg("-walletreorgholdseconds", ""),
                          std::numeric_limits<int>::max());
        return nullptr;
    }

    walletInstance->m_confirm_target = args.GetIntArg("-txconfirmtarget", DEFAULT_TX_CONFIRM_TARGET);
    walletInstance->m_bridge_pending_confirm_depth = static_cast<unsigned int>(bridge_pending_confirm_depth);
    walletInstance->m_reorg_safety_depth = static_cast<unsigned int>(wallet_reorg_safety_depth);
    walletInstance->m_reorg_hold_blocks = static_cast<unsigned int>(wallet_reorg_hold_blocks);
    walletInstance->m_reorg_hold_seconds = static_cast<unsigned int>(wallet_reorg_hold_seconds);
    walletInstance->m_spend_zero_conf_change = args.GetBoolArg("-spendzeroconfchange", DEFAULT_SPEND_ZEROCONF_CHANGE);
    walletInstance->m_signal_rbf = args.GetBoolArg("-walletrbf", DEFAULT_WALLET_RBF);

    walletInstance->WalletLogPrintf("Wallet completed loading in %15dms\n", Ticks<std::chrono::milliseconds>(SteadyClock::now() - start));

    // Try to top up keypool. No-op if the wallet is locked.
    walletInstance->TopUpKeyPool();

    // Cache the first key time
    std::optional<int64_t> time_first_key;
    for (auto spk_man : walletInstance->GetAllScriptPubKeyMans()) {
        int64_t time = spk_man->GetTimeFirstKey();
        if (!time_first_key || time < *time_first_key) time_first_key = time;
    }
    if (time_first_key) walletInstance->MaybeUpdateBirthTime(*time_first_key);

    if (chain && !AttachChain(walletInstance, *chain, rescan_required, error, warnings)) {
        walletInstance->DisconnectChainNotifications();
        return nullptr;
    }

    {
        LOCK(walletInstance->cs_wallet);
        walletInstance->SetBroadcastTransactions(args.GetBoolArg("-walletbroadcast", DEFAULT_WALLETBROADCAST));
        walletInstance->WalletLogPrintf("setKeyPool.size() = %u\n",      walletInstance->GetKeyPoolSize());
        walletInstance->WalletLogPrintf("mapWallet.size() = %u\n",       walletInstance->mapWallet.size());
        walletInstance->WalletLogPrintf("m_address_book.size() = %u\n",  walletInstance->m_address_book.size());
    }

    return walletInstance;
}

bool CWallet::AttachChain(const std::shared_ptr<CWallet>& walletInstance, interfaces::Chain& chain, const bool rescan_required, bilingual_str& error, std::vector<bilingual_str>& warnings)
{
    LOCK(walletInstance->cs_wallet);
    // allow setting the chain if it hasn't been set already but prevent changing it
    assert(!walletInstance->m_chain || walletInstance->m_chain == &chain);
    walletInstance->m_chain = &chain;
    if (!walletInstance->m_shielded_wallet) {
        walletInstance->m_shielded_wallet = std::make_shared<CShieldedWallet>(*walletInstance);
    }

    // Unless allowed, ensure wallet files are not reused across chains:
    if (!gArgs.GetBoolArg("-walletcrosschain", DEFAULT_WALLETCROSSCHAIN)) {
        WalletBatch batch(walletInstance->GetDatabase());
        CBlockLocator locator;
        if (batch.ReadBestBlock(locator) && locator.vHave.size() > 0 && chain.getHeight()) {
            // Wallet is assumed to be from another chain, if genesis block in the active
            // chain differs from the genesis block known to the wallet.
            if (chain.getBlockHash(0) != locator.vHave.back()) {
                error = Untranslated("Wallet files should not be reused across chains. Restart btxd with -walletcrosschain to override.");
                return false;
            }
        }
    }

    // Register wallet with validationinterface. It's done before rescan to avoid
    // missing block connections during the rescan.
    // Because of the wallet lock being held, block connection notifications are going to
    // be pending on the validation-side until lock release. Blocks that are connected while the
    // rescan is ongoing will not be processed in the rescan but with the block connected notifications,
    // so the wallet will only be completeley synced after the notifications delivery.
    // chainStateFlushed notifications are ignored until the rescan is finished
    // so that in case of a shutdown event, the rescan will be repeated at the next start.
    // This is temporary until rescan and notifications delivery are unified under same
    // interface.
    walletInstance->m_attaching_chain = true; //ignores chainStateFlushed notifications
    walletInstance->m_chain_notifications_handler = walletInstance->chain().handleNotifications(walletInstance);

    // If rescan_required = true, rescan_height remains equal to 0
    int rescan_height = 0;
    bool wallet_best_block_reorged{false};
    int wallet_best_block_height{-1};
    uint256 wallet_best_block_hash{};
    if (!rescan_required)
    {
        WalletBatch batch(walletInstance->GetDatabase());
        CBlockLocator locator;
        if (batch.ReadBestBlock(locator)) {
            if (!locator.vHave.empty()) {
                bool in_active_chain{false};
                int block_height{-1};
                if (chain.findBlock(locator.vHave.front(), FoundBlock().inActiveChain(in_active_chain).height(block_height))) {
                    wallet_best_block_reorged = !in_active_chain;
                    wallet_best_block_height = block_height;
                    wallet_best_block_hash = locator.vHave.front();
                }
            }
            if (const std::optional<int> fork_height = chain.findLocatorFork(locator)) {
                rescan_height = *fork_height;
            }
        }
    }

    const std::optional<int> tip_height = chain.getHeight();
    if (tip_height) {
        walletInstance->SetLastBlockProcessedInMem(*tip_height, chain.getBlockHash(*tip_height));
    } else {
        walletInstance->SetLastBlockProcessedInMem(-1, uint256{});
    }

    // Update transaction states only after chain notifications are attached,
    // so blocks connected during wallet loading cannot be missed. Reverse
    // order preserves recursive abandonment of transaction descendants.
    for (auto& [_, wtx] : std::ranges::reverse_view(walletInstance->wtxOrdered)) {
        wtx->updateState(chain);
        if (wtx->IsCoinBase() && wtx->isInactive()) {
            walletInstance->AbandonTransaction(*wtx);
        }
    }

    if (wallet_best_block_reorged && tip_height && (walletInstance->m_reorg_hold_blocks > 0 || walletInstance->m_reorg_hold_seconds > 0)) {
        walletInstance->m_last_reorg_disconnected_height = wallet_best_block_height;
        walletInstance->m_last_reorg_disconnected_block = wallet_best_block_hash;
        walletInstance->m_reorg_hold_pending_tip_update = false;

        if (walletInstance->m_reorg_hold_seconds > 0) {
            const int64_t now = GetTime();
            const int64_t hold_until_time =
                now > std::numeric_limits<int64_t>::max() - static_cast<int64_t>(walletInstance->m_reorg_hold_seconds)
                    ? std::numeric_limits<int64_t>::max()
                    : now + static_cast<int64_t>(walletInstance->m_reorg_hold_seconds);
            if (hold_until_time > walletInstance->m_reorg_hold_until_time) {
                walletInstance->m_reorg_hold_until_time = hold_until_time;
            }
        }

        walletInstance->ExtendReorgSettlementHold(*tip_height, /*force_persist=*/true);
        walletInstance->WalletLogPrintf(
            "ReorgSettlementHold: wallet best block %s height=%d is no longer active; holding settlement-safe wallet RPCs until height %d and time %d (%u block/%u second policy)\n",
            wallet_best_block_hash.GetHex(),
            wallet_best_block_height,
            walletInstance->m_reorg_hold_until_height,
            walletInstance->m_reorg_hold_until_time,
            walletInstance->m_reorg_hold_blocks,
            walletInstance->m_reorg_hold_seconds);
    }

    if (tip_height && *tip_height != rescan_height)
    {
        // No need to read and scan block if block was created before
        // our wallet birthday (as adjusted for block time variability)
        std::optional<int64_t> time_first_key = walletInstance->m_birth_time.load();
        if (time_first_key) {
            FoundBlock found = FoundBlock().height(rescan_height);
            chain.findFirstBlockWithTimeAndHeight(*time_first_key - TIMESTAMP_WINDOW, rescan_height, found);
            if (!found.found) {
                // We were unable to find a block that had a time more recent than our earliest timestamp
                // or a height higher than the wallet was synced to, indicating that the wallet is newer than the
                // current chain tip. Skip rescanning in this case.
                rescan_height = *tip_height;
            }
        }

        // Technically we could execute the code below in any case, but performing the
        // `while` loop below can make startup very slow, so only check blocks on disk
        // if necessary.
        if (chain.havePruned() || chain.hasAssumedValidChain()) {
            int block_height = *tip_height;
            while (block_height > 0 && chain.haveBlockOnDisk(block_height - 1) && rescan_height != block_height) {
                --block_height;
            }

            if (rescan_height != block_height) {
                // We can't rescan beyond blocks we don't have data for, stop and throw an error.
                // This might happen if a user uses an old wallet within a pruned node
                // or if they ran -disablewallet for a longer time, then decided to re-enable
                // Exit early and print an error.
                // It also may happen if an assumed-valid chain is in use and therefore not
                // all block data is available.
                // If a block is pruned after this check, we will load the wallet,
                // but fail the rescan with a generic error.

                error = chain.havePruned() ?
                     _("Prune: last wallet synchronisation goes beyond pruned data. You need to -reindex (download the whole blockchain again in case of pruned node)") :
                     strprintf(_(
                        "Error loading wallet. Wallet requires blocks to be downloaded, "
                        "and software does not currently support loading wallets while "
                        "blocks are being downloaded out of order when using assumeutxo "
                        "snapshots. Wallet should be able to load successfully after "
                        "node sync reaches height %s"), block_height);
                return false;
            }
        }

        chain.initMessage(_("Rescanning…"));
        walletInstance->WalletLogPrintf("Rescanning last %i blocks (from block %i)...\n", *tip_height - rescan_height, rescan_height);

        {
            WalletRescanReserver reserver(*walletInstance);
            if (!reserver.reserve()) {
                error = _("Failed to acquire rescan reserver during wallet initialization");
                return false;
            }
            const ScanResult scan_result = walletInstance->ScanForWalletTransactions(chain.getBlockHash(rescan_height), rescan_height, /*max_height=*/{}, reserver, /*fUpdate=*/true, /*save_progress=*/true);
            if (ScanResult::SUCCESS != scan_result.status) {
                error = _("Failed to rescan the wallet during initialization");
                return false;
            }
            walletInstance->m_attaching_chain = false;
            walletInstance->SetLastBlockProcessed(*Assert(scan_result.last_scanned_height), scan_result.last_scanned_block);
        }
    }
    walletInstance->m_attaching_chain = false;

    return true;
}

const CAddressBookData* CWallet::FindAddressBookEntry(const CTxDestination& dest, bool allow_change) const
{
    const auto& address_book_it = m_address_book.find(dest);
    if (address_book_it == m_address_book.end()) return nullptr;
    if ((!allow_change) && address_book_it->second.IsChange()) {
        return nullptr;
    }
    return &address_book_it->second;
}

bool CWallet::UpgradeWallet(int version, bilingual_str& error)
{
    int prev_version = GetVersion();
    if (version == 0) {
        WalletLogPrintf("Performing wallet upgrade to %i\n", FEATURE_LATEST);
        version = FEATURE_LATEST;
    } else {
        WalletLogPrintf("Allowing wallet upgrade up to %i\n", version);
    }
    if (version < prev_version) {
        error = strprintf(_("Cannot downgrade wallet from version %i to version %i. Wallet version unchanged."), prev_version, version);
        return false;
    }

    LOCK(cs_wallet);

    // Do not upgrade versions to any version between HD_SPLIT and FEATURE_PRE_SPLIT_KEYPOOL unless already supporting HD_SPLIT
    if (!CanSupportFeature(FEATURE_HD_SPLIT) && version >= FEATURE_HD_SPLIT && version < FEATURE_PRE_SPLIT_KEYPOOL) {
        error = strprintf(_("Cannot upgrade a non HD split wallet from version %i to version %i without upgrading to support pre-split keypool. Please use version %i or no version specified."), prev_version, version, FEATURE_PRE_SPLIT_KEYPOOL);
        return false;
    }

    // Permanently upgrade to the version
    SetMinVersion(GetClosestWalletFeature(version));

    for (auto spk_man : GetActiveScriptPubKeyMans()) {
        if (!spk_man->Upgrade(prev_version, version, error)) {
            return false;
        }
    }
    return true;
}

void CWallet::postInitProcess()
{
    // Add wallet transactions that aren't already in a block to mempool
    // Do this here as mempool requires genesis block to be loaded
    ResubmitWalletTransactions(/*relay=*/false, /*force=*/true);

    // Abandon shielding transactions left over from a previous session that
    // are unconfirmed and no longer in the mempool.  ResubmitWalletTransactions
    // above already skips shielded-bundle txs (they would fail anchor
    // validation before the chain catches up), so these are genuinely stuck
    // from a prior run.  Doing this now frees the locked coinbase outputs
    // immediately rather than waiting for the next block to connect.
    WITH_LOCK(cs_wallet, AbandonStuckShieldingTransactions());

    // Update wallet transactions with current mempool transactions.
    WITH_LOCK(cs_wallet, ReplayMempoolTransactions(*this));

    MaybeReconcileArchivedBridgeOperations();
    MaybeRecoverPendingBridgeOperations();
}

bool CWallet::BackupWallet(const std::string& strDest) const
{
    if (m_chain) WITH_LOCK(cs_wallet, WriteBestBlock());

    // Flush shielded wallet state to the database before backup so the
    // backup file contains the latest note index, witnesses, and Merkle
    // tree.  Without this, a raw database backup may contain stale
    // shielded state if PersistState was deferred or only held in memory.
    if (m_shielded_wallet) {
        // PersistState() takes cs_wallet to encrypt; keep cs_wallet first.
        LOCK2(cs_wallet, m_shielded_wallet->cs_shielded);
        if (!m_shielded_wallet->PersistState()) {
            LogPrintf("CWallet::BackupWallet: warning — failed to flush shielded state before backup\n");
        }
    }

    return GetDatabase().Backup(strDest);
}

CKeyPool::CKeyPool()
{
    nTime = GetTime();
    fInternal = false;
    m_pre_split = false;
}

CKeyPool::CKeyPool(const CPubKey& vchPubKeyIn, bool internalIn)
{
    nTime = GetTime();
    vchPubKey = vchPubKeyIn;
    fInternal = internalIn;
    m_pre_split = false;
}

int CWallet::GetTxDepthInMainChain(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);
    // During wallet load (before chain attach), the wallet may classify tx state
    // while last-processed chain height is still unset.
    if (m_last_block_processed_height < 0) {
        return 0;
    }
    const int last_height = m_last_block_processed_height;
    if (auto* conf = wtx.state<TxStateConfirmed>()) {
        assert(conf->confirmed_block_height >= 0);
        return SaturatingIntFromInt64(DepthFromHeights(last_height, conf->confirmed_block_height));
    } else if (auto* conf = wtx.state<TxStateBlockConflicted>()) {
        assert(conf->conflicting_block_height >= 0);
        return SaturatingIntFromInt64(-DepthFromHeights(last_height, conf->conflicting_block_height));
    } else {
        return 0;
    }
}

int CWallet::GetTxBlocksToMaturity(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);

    if (!wtx.IsCoinBase()) {
        return 0;
    }
    int chain_depth = GetTxDepthInMainChain(wtx);
    assert(chain_depth >= 0); // coinbase tx should not be conflicted
    return std::max(0, (COINBASE_MATURITY+1) - chain_depth);
}

bool CWallet::IsTxImmatureCoinBase(const CWalletTx& wtx) const
{
    AssertLockHeld(cs_wallet);

    // note GetBlocksToMaturity is 0 for non-coinbase tx
    return GetTxBlocksToMaturity(wtx) > 0;
}

bool CWallet::IsTxAssumed(const CWalletTx& wtx) const EXCLUSIVE_LOCKS_REQUIRED(cs_wallet)
{
    AssertLockHeld(cs_wallet);
    if (GetBackgroundValidationHeight() == -1) return false;
    if (auto* conf = wtx.state<TxStateConfirmed>()) {
        int height{conf->confirmed_block_height};
        return height > GetBackgroundValidationHeight();
    }
    return false;
}


bool CWallet::IsCrypted() const
{
    return HasEncryptionKeys();
}

bool CWallet::IsLocked() const
{
    if (!IsCrypted()) {
        return false;
    }
    LOCK(cs_wallet);
    return vMasterKey.empty();
}

bool CWallet::Lock()
{
    if (!IsCrypted())
        return false;

    {
        LOCK2(m_relock_mutex, cs_wallet);
        if (m_shielded_wallet) {
            // Wipe the shielded spending keys too (cs_wallet before cs_shielded).
            LOCK(m_shielded_wallet->cs_shielded);
            m_shielded_wallet->LockSpendingKeys();
        }
        if (!vMasterKey.empty()) {
            memory_cleanse(vMasterKey.data(), vMasterKey.size() * sizeof(decltype(vMasterKey)::value_type));
            vMasterKey.clear();
        }
        for (const auto& spk_man_pair : m_spk_managers) {
            auto* desc_spkm = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man_pair.second.get());
            if (desc_spkm != nullptr) desc_spkm->LockPQSeeds();
        }
    }

    NotifyStatusChanged(this);
    return true;
}

bool CWallet::Unlock(const CKeyingMaterial& vMasterKeyIn)
{
    {
        LOCK(cs_wallet);
        for (const auto& spk_man_pair : m_spk_managers) {
            if (!spk_man_pair.second->CheckDecryptionKey(vMasterKeyIn)) {
                return false;
            }
        }
        std::vector<DescriptorScriptPubKeyMan*> unlocked_pq;
        for (const auto& spk_man_pair : m_spk_managers) {
            auto* desc_spkm = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man_pair.second.get());
            if (desc_spkm != nullptr) {
                if (!desc_spkm->UnlockPQSeeds(vMasterKeyIn)) {
                    if (vMasterKey.empty()) {
                        for (auto* prior : unlocked_pq) prior->LockPQSeeds();
                    }
                    return false;
                }
                unlocked_pq.push_back(desc_spkm);
            }
        }
        vMasterKey = vMasterKeyIn;
    }
    NotifyStatusChanged(this);
    return true;
}

std::set<ScriptPubKeyMan*> CWallet::GetActiveScriptPubKeyMans() const
{
    std::set<ScriptPubKeyMan*> spk_mans;
    for (bool internal : {false, true}) {
        for (OutputType t : OUTPUT_TYPES) {
            auto spk_man = GetScriptPubKeyMan(t, internal);
            if (spk_man) {
                spk_mans.insert(spk_man);
            }
        }
    }
    return spk_mans;
}

bool CWallet::IsActiveScriptPubKeyMan(const ScriptPubKeyMan& spkm) const
{
    for (const auto& [_, ext_spkm] : m_external_spk_managers) {
        if (ext_spkm == &spkm) return true;
    }
    for (const auto& [_, int_spkm] : m_internal_spk_managers) {
        if (int_spkm == &spkm) return true;
    }
    return false;
}

std::set<ScriptPubKeyMan*> CWallet::GetAllScriptPubKeyMans() const
{
    std::set<ScriptPubKeyMan*> spk_mans;
    for (const auto& spk_man_pair : m_spk_managers) {
        spk_mans.insert(spk_man_pair.second.get());
    }
    return spk_mans;
}

ScriptPubKeyMan* CWallet::GetScriptPubKeyMan(const OutputType& type, bool internal) const
{
    const std::map<OutputType, ScriptPubKeyMan*>& spk_managers = internal ? m_internal_spk_managers : m_external_spk_managers;
    std::map<OutputType, ScriptPubKeyMan*>::const_iterator it = spk_managers.find(type);
    if (it == spk_managers.end()) {
        return nullptr;
    }
    return it->second;
}

std::set<ScriptPubKeyMan*> CWallet::GetScriptPubKeyMans(const CScript& script) const
{
    std::set<ScriptPubKeyMan*> spk_mans;

    // Search the cache for relevant SPKMs instead of iterating m_spk_managers
    const auto& it = m_cached_spks.find(script);
    if (it != m_cached_spks.end()) {
        spk_mans.insert(it->second.begin(), it->second.end());
    }
    SignatureData sigdata;
    Assume(std::all_of(spk_mans.begin(), spk_mans.end(), [&script, &sigdata](ScriptPubKeyMan* spkm) { return spkm->CanProvide(script, sigdata); }));

    // Legacy wallet
    LegacyScriptPubKeyMan* spkm = GetLegacyScriptPubKeyMan();
    if (spkm && spkm->CanProvide(script, sigdata)) spk_mans.insert(spkm);

    return spk_mans;
}

ScriptPubKeyMan* CWallet::GetScriptPubKeyMan(const uint256& id) const
{
    if (m_spk_managers.count(id) > 0) {
        return m_spk_managers.at(id).get();
    }
    return nullptr;
}

std::unique_ptr<SigningProvider> CWallet::GetSolvingProvider(const CScript& script) const
{
    SignatureData sigdata;
    return GetSolvingProvider(script, sigdata);
}

std::unique_ptr<SigningProvider> CWallet::GetSolvingProvider(const CScript& script, SignatureData& sigdata) const
{
    // Search the cache for relevant SPKMs instead of iterating m_spk_managers
    const auto& it = m_cached_spks.find(script);
    if (it != m_cached_spks.end()) {
        // All spkms for a given script must already be able to make a SigningProvider for the script, so just return the first one.
        Assume(it->second.at(0)->CanProvide(script, sigdata));
        return it->second.at(0)->GetSolvingProvider(script);
    }

    // Legacy wallet
    LegacyScriptPubKeyMan* spkm = GetLegacyScriptPubKeyMan();
    if (spkm && spkm->CanProvide(script, sigdata)) return spkm->GetSolvingProvider(script);

    return nullptr;
}

std::vector<std::shared_ptr<const Descriptor>> CWallet::GetParentDescriptors(const CScript& script) const
{
    std::vector<std::shared_ptr<const Descriptor>> descs;
    for (const auto spk_man: GetScriptPubKeyMans(script)) {
        if (const auto desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man)) {
            LOCK(desc_spk_man->cs_desc_man);
            descs.push_back(desc_spk_man->GetDescriptor());
        }
    }
    return descs;
}

LegacyScriptPubKeyMan* CWallet::GetLegacyScriptPubKeyMan() const
{
    if (IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        return nullptr;
    }
    // Legacy wallets only have one ScriptPubKeyMan which is a LegacyScriptPubKeyMan.
    // Everything in m_internal_spk_managers and m_external_spk_managers point to the same legacyScriptPubKeyMan.
    auto it = m_internal_spk_managers.find(OutputType::LEGACY);
    if (it == m_internal_spk_managers.end()) return nullptr;
    return dynamic_cast<LegacyScriptPubKeyMan*>(it->second);
}

LegacyDataSPKM* CWallet::GetLegacyDataSPKM() const
{
    if (IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        return nullptr;
    }
    auto it = m_internal_spk_managers.find(OutputType::LEGACY);
    if (it == m_internal_spk_managers.end()) return nullptr;
    return dynamic_cast<LegacyDataSPKM*>(it->second);
}

LegacyScriptPubKeyMan* CWallet::GetOrCreateLegacyScriptPubKeyMan()
{
    SetupLegacyScriptPubKeyMan();
    return GetLegacyScriptPubKeyMan();
}

void CWallet::AddScriptPubKeyMan(const uint256& id, std::unique_ptr<ScriptPubKeyMan> spkm_man)
{
    // Add spkm_man to m_spk_managers before calling any method
    // that might access it.
    const auto& spkm = m_spk_managers[id] = std::move(spkm_man);

    // Update birth time if needed
    MaybeUpdateBirthTime(spkm->GetTimeFirstKey());
}

LegacyDataSPKM* CWallet::GetOrCreateLegacyDataSPKM()
{
    SetupLegacyScriptPubKeyMan();
    return GetLegacyDataSPKM();
}

void CWallet::SetupLegacyScriptPubKeyMan()
{
    if (!m_internal_spk_managers.empty() || !m_external_spk_managers.empty() || !m_spk_managers.empty() || IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        return;
    }

    std::unique_ptr<ScriptPubKeyMan> spk_manager = m_database->Format() == "bdb_ro" ?
        std::make_unique<LegacyDataSPKM>(*this) :
        std::make_unique<LegacyScriptPubKeyMan>(*this, m_keypool_size);

    for (const auto& type : LEGACY_OUTPUT_TYPES) {
        m_internal_spk_managers[type] = spk_manager.get();
        m_external_spk_managers[type] = spk_manager.get();
    }
    uint256 id = spk_manager->GetID();
    AddScriptPubKeyMan(id, std::move(spk_manager));
}

bool CWallet::WithEncryptionKey(std::function<bool (const CKeyingMaterial&)> cb) const
{
    LOCK(cs_wallet);
    return cb(vMasterKey);
}

bool CWallet::HasEncryptionKeys() const
{
    return !mapMasterKeys.empty();
}

bool CWallet::HaveCryptedKeys() const
{
    for (const auto& spkm : GetAllScriptPubKeyMans()) {
        if (spkm->HaveCryptedKeys()) return true;
    }
    return false;
}

void CWallet::ConnectScriptPubKeyManNotifiers()
{
    for (const auto& spk_man : GetActiveScriptPubKeyMans()) {
        spk_man->NotifyWatchonlyChanged.connect(NotifyWatchonlyChanged);
        spk_man->NotifyCanGetAddressesChanged.connect(NotifyCanGetAddressesChanged);
        spk_man->NotifyFirstKeyTimeChanged.connect(std::bind(&CWallet::MaybeUpdateBirthTime, this, std::placeholders::_2));
    }
}

DescriptorScriptPubKeyMan& CWallet::LoadDescriptorScriptPubKeyMan(uint256 id, WalletDescriptor& desc)
{
    DescriptorScriptPubKeyMan* spk_manager;
    if (IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER)) {
        spk_manager = new ExternalSignerScriptPubKeyMan(*this, desc, m_keypool_size);
    } else {
        spk_manager = new DescriptorScriptPubKeyMan(*this, desc, m_keypool_size);
    }
    AddScriptPubKeyMan(id, std::unique_ptr<ScriptPubKeyMan>(spk_manager));
    return *spk_manager;
}

DescriptorScriptPubKeyMan& CWallet::SetupDescriptorScriptPubKeyMan(WalletBatch& batch, const CExtKey& master_key, const OutputType& output_type, bool internal)
{
    AssertLockHeld(cs_wallet);
    auto spk_manager = std::unique_ptr<DescriptorScriptPubKeyMan>(new DescriptorScriptPubKeyMan(*this, m_keypool_size));
    if (IsCrypted()) {
        if (IsLocked()) {
            throw std::runtime_error(std::string(__func__) + ": Wallet is locked, cannot setup new descriptors");
        }
        if (!spk_manager->CheckDecryptionKey(vMasterKey) && !spk_manager->Encrypt(vMasterKey, &batch)) {
            throw std::runtime_error(std::string(__func__) + ": Could not encrypt new descriptors");
        }
    }
    spk_manager->SetupDescriptorGeneration(batch, master_key, output_type, internal);
    DescriptorScriptPubKeyMan* out = spk_manager.get();
    uint256 id = spk_manager->GetID();
    AddScriptPubKeyMan(id, std::move(spk_manager));
    AddActiveScriptPubKeyManWithDb(batch, id, output_type, internal);
    return *out;
}

void CWallet::SetupDescriptorScriptPubKeyMans(WalletBatch& batch, const CExtKey& master_key)
{
    AssertLockHeld(cs_wallet);
    for (bool internal : {false, true}) {
        for (OutputType t : OUTPUT_TYPES) {
            SetupDescriptorScriptPubKeyMan(batch, master_key, t, internal);
        }
    }
}

void CWallet::SetupOwnDescriptorScriptPubKeyMans(WalletBatch& batch)
{
    AssertLockHeld(cs_wallet);
    assert(!IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER));
    // Make a seed
    CKey seed_key = GenerateRandomKey();
    CPubKey seed = seed_key.GetPubKey();
    assert(seed_key.VerifyPubKey(seed));

    // Get the extended key
    CExtKey master_key;
    master_key.SetSeed(seed_key);

    SetupDescriptorScriptPubKeyMans(batch, master_key);
}

DescriptorScriptPubKeyMan& CWallet::SetupPQDescriptorScriptPubKeyMan(WalletBatch& batch, Span<const unsigned char> pq_seed, bool internal)
{
    AssertLockHeld(cs_wallet);
    auto spk_manager = std::unique_ptr<DescriptorScriptPubKeyMan>(new DescriptorScriptPubKeyMan(*this, m_keypool_size));
    if (IsCrypted()) {
        if (IsLocked()) {
            throw std::runtime_error(std::string(__func__) + ": Wallet is locked, cannot setup new descriptors");
        }
        if (!spk_manager->CheckDecryptionKey(vMasterKey) && !spk_manager->Encrypt(vMasterKey, &batch)) {
            throw std::runtime_error(std::string(__func__) + ": Could not encrypt new descriptors");
        }
    }
    spk_manager->SetupPQDescriptorGeneration(batch, pq_seed, internal);
    DescriptorScriptPubKeyMan* out = spk_manager.get();
    uint256 id = spk_manager->GetID();
    AddScriptPubKeyMan(id, std::move(spk_manager));
    AddActiveScriptPubKeyManWithDb(batch, id, OutputType::P2MR, internal);
    return *out;
}

void CWallet::SetupImportedPQWalletBundle(WalletBatch& batch, Span<const unsigned char> pq_seed, int64_t creation_time)
{
    AssertLockHeld(cs_wallet);
    assert(IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS));
    if (IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER)) {
        throw std::runtime_error(std::string(__func__) + ": external signer wallets cannot import .btxwallet seeds");
    }
    if (IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        throw std::runtime_error(std::string(__func__) + ": private keys are disabled for this wallet");
    }
    if (pq_seed.size() != 32) {
        throw std::runtime_error(std::string(__func__) + ": BTX wallet bundle master seed must be 32 bytes");
    }
    if (IsCrypted() && IsLocked()) {
        throw std::runtime_error(std::string(__func__) + ": Wallet is locked, cannot import .btxwallet seed");
    }

    constexpr std::string_view kPQMasterSeedPurpose{"pqmasterseed"};
    std::vector<unsigned char> seed_vec(pq_seed.begin(), pq_seed.end());
    if (IsCrypted()) {
        uint256 iv = GetRandHash();
        std::vector<unsigned char> encrypted_seed;
        const bool encrypted = WithEncryptionKey([&](const CKeyingMaterial& encryption_key) {
            return EncryptAuthenticatedSecret(encryption_key,
                                              std::span<const unsigned char>{seed_vec.data(), seed_vec.size()},
                                              iv,
                                              encrypted_seed,
                                              kPQMasterSeedPurpose);
        });
        if (!encrypted || encrypted_seed.empty()) {
            throw std::runtime_error(std::string(__func__) + ": encrypting imported PQ master seed failed");
        }
        if (!batch.WriteCryptedPQMasterSeed(iv, encrypted_seed)) {
            throw std::runtime_error(std::string(__func__) + ": writing encrypted imported PQ master seed failed");
        }
        if (!batch.ErasePQMasterSeed()) {
            throw std::runtime_error(std::string(__func__) + ": failed to erase plaintext PQ master seed after importing encrypted .btxwallet seed");
        }
    } else {
        if (!batch.WritePQMasterSeed(seed_vec)) {
            throw std::runtime_error(std::string(__func__) + ": writing imported PQ master seed failed");
        }
        if (!batch.EraseCryptedPQMasterSeed()) {
            WalletLogPrintf("%s: failed to erase stale encrypted PQ master seed after importing unencrypted .btxwallet seed\n", __func__);
        }
    }

    FlatSigningProvider empty_provider;
    for (const bool internal : {false, true}) {
        WalletDescriptor desc = GeneratePQWalletDescriptor(seed_vec, internal);
        desc.creation_time = creation_time;
        ScriptPubKeyMan* spk_man = AddWalletDescriptor(desc, empty_provider, /*label=*/"", internal);
        if (spk_man == nullptr) {
            throw std::runtime_error(std::string(__func__) + ": importing BTX wallet bundle descriptor failed");
        }
        AddActiveScriptPubKeyManWithDb(batch, spk_man->GetID(), OutputType::P2MR, internal);
    }

    memory_cleanse(seed_vec.data(), seed_vec.size());
}

std::optional<std::array<unsigned char, 32>> CWallet::GetDescriptorPQMasterSeed() const
{
    AssertLockHeld(cs_wallet);
    std::optional<std::array<unsigned char, 32>> seed;
    for (const auto& spkm : GetAllScriptPubKeyMans()) {
        const auto* desc_spkm = dynamic_cast<const DescriptorScriptPubKeyMan*>(spkm);
        if (!desc_spkm) continue;
        std::string desc_str;
        if (!desc_spkm->GetDescriptorString(desc_str, /*priv=*/true)) continue;
        FlatSigningProvider keys;
        std::string error;
        const auto parsed = Parse(desc_str, keys, error, /*require_checksum=*/true);
        for (const auto& desc : parsed) {
            for (const auto& entry : desc->ExtractAllPQSeeds()) {
                if (!seed) {
                    seed = entry.second;
                } else if (*seed != entry.second) {
                    return std::nullopt;
                }
            }
        }
    }
    return seed;
}

void CWallet::SetupOwnPQDescriptorScriptPubKeyMans(WalletBatch& batch)
{
    AssertLockHeld(cs_wallet);
    assert(!IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER));

    std::array<DescriptorScriptPubKeyMan*, 2> existing_p2mr{nullptr, nullptr};
    bool needs_new_p2mr{false};
    for (const bool internal : {false, true}) {
        if (auto* existing_spkm = dynamic_cast<DescriptorScriptPubKeyMan*>(GetScriptPubKeyMan(OutputType::P2MR, internal))) {
            existing_p2mr[internal ? 1 : 0] = existing_spkm;
            AddActiveScriptPubKeyManWithDb(batch, existing_spkm->GetID(), OutputType::P2MR, internal);
        } else {
            needs_new_p2mr = true;
        }
    }
    constexpr std::string_view kPQMasterSeedPurpose{"pqmasterseed"};
    auto persist_encrypted_seed = [&](const std::vector<unsigned char>& seed) {
        if (!IsCrypted()) return;
        if (IsLocked()) {
            throw std::runtime_error(std::string(__func__) + ": Wallet is locked, cannot persist encrypted PQ master seed");
        }
        uint256 iv = GetRandHash();
        std::vector<unsigned char> encrypted_seed;
        const bool encrypted = WithEncryptionKey([&](const CKeyingMaterial& encryption_key) {
            return EncryptAuthenticatedSecret(encryption_key,
                                              std::span<const unsigned char>{seed.data(), seed.size()},
                                              iv,
                                              encrypted_seed,
                                              kPQMasterSeedPurpose);
        });
        if (!encrypted) {
            throw std::runtime_error(std::string(__func__) + ": encrypting PQ master seed failed");
        }
        if (!batch.WriteCryptedPQMasterSeed(iv, encrypted_seed)) {
            throw std::runtime_error(std::string(__func__) + ": writing encrypted PQ master seed failed");
        }
        if (!batch.ErasePQMasterSeed()) {
            WalletLogPrintf("%s: failed to erase plaintext PQ master seed after encrypted migration\n", __func__);
        }
    };

    if (!needs_new_p2mr) {
        std::vector<unsigned char> plain;
        uint256 existing_iv;
        std::vector<unsigned char> existing_encrypted;
        if (batch.ReadPQMasterSeed(plain) && !plain.empty()) {
            if (plain.size() != 32) {
                memory_cleanse(plain.data(), plain.size());
                throw std::runtime_error(std::string(__func__) + ": stored PQ master seed has invalid length");
            }
            if (IsCrypted()) persist_encrypted_seed(plain);
            memory_cleanse(plain.data(), plain.size());
            return;
        }
        if (batch.ReadCryptedPQMasterSeed(existing_iv, existing_encrypted) && !existing_encrypted.empty()) {
            return;
        }
        if (const auto copied{GetDescriptorPQMasterSeed()}) {
            std::vector<unsigned char> copied_seed(copied->begin(), copied->end());
            if (IsCrypted()) {
                persist_encrypted_seed(copied_seed);
            } else if (!batch.WritePQMasterSeed(copied_seed)) {
                memory_cleanse(copied_seed.data(), copied_seed.size());
                throw std::runtime_error(std::string(__func__) + ": writing PQ master seed failed");
            }
            memory_cleanse(copied_seed.data(), copied_seed.size());
        }
        return;
    }

    // Reuse existing PQ master seed when present so shielded key derivation
    // remains stable across wallet encryption and descriptor manager refreshes.
    std::vector<unsigned char> seed_vec;
    uint256 iv;
    std::vector<unsigned char> encrypted_seed;
    if (batch.ReadCryptedPQMasterSeed(iv, encrypted_seed)) {
        if (encrypted_seed.empty()) {
            throw std::runtime_error(std::string(__func__) + ": stored encrypted PQ master seed is empty");
        }
        if (!IsCrypted()) {
            throw std::runtime_error(std::string(__func__) + ": encrypted PQ master seed present in unencrypted wallet");
        }
        if (IsLocked()) {
            throw std::runtime_error(std::string(__func__) + ": Wallet is locked, cannot load encrypted PQ master seed");
        }
        std::vector<unsigned char> decrypted_seed;
        bool was_authenticated{false};
        const bool decrypted = WithEncryptionKey([&](const CKeyingMaterial& encryption_key) {
            return DecryptAuthenticatedSecret(encryption_key,
                                              encrypted_seed,
                                              iv,
                                              decrypted_seed,
                                              kPQMasterSeedPurpose,
                                              &was_authenticated);
        });
        if (!decrypted || decrypted_seed.size() != 32) {
            if (!decrypted_seed.empty()) {
                memory_cleanse(decrypted_seed.data(), decrypted_seed.size());
            }
            throw std::runtime_error(std::string(__func__) + ": encrypted PQ master seed is unreadable or corrupted");
        }
        seed_vec.assign(decrypted_seed.begin(), decrypted_seed.end());
        memory_cleanse(decrypted_seed.data(), decrypted_seed.size());
        if (!was_authenticated) {
            persist_encrypted_seed(seed_vec);
        }
    } else if (batch.ReadPQMasterSeed(seed_vec)) {
        if (seed_vec.size() != 32) {
            throw std::runtime_error(std::string(__func__) + ": stored PQ master seed has invalid length");
        }
        if (IsCrypted()) {
            persist_encrypted_seed(seed_vec);
        }
    } else if (const auto copied{GetDescriptorPQMasterSeed()}) {
        seed_vec.assign(copied->begin(), copied->end());
        if (IsCrypted()) {
            persist_encrypted_seed(seed_vec);
        } else if (!batch.WritePQMasterSeed(seed_vec)) {
            throw std::runtime_error(std::string(__func__) + ": writing PQ master seed failed");
        }
    } else {
        std::array<unsigned char, 32> pq_seed{};
        GetStrongRandBytes(pq_seed);
        seed_vec.assign(pq_seed.begin(), pq_seed.end());
        if (IsCrypted()) {
            persist_encrypted_seed(seed_vec);
        } else if (!batch.WritePQMasterSeed(seed_vec)) {
            throw std::runtime_error(std::string(__func__) + ": writing PQ master seed failed");
        }
    }

    const Span<const unsigned char> pq_seed{seed_vec};
    for (bool internal : {false, true}) {
        if (existing_p2mr[internal ? 1 : 0] != nullptr) {
            continue;
        }
        SetupPQDescriptorScriptPubKeyMan(batch, pq_seed, internal);
    }
}

void CWallet::SetupDescriptorScriptPubKeyMans()
{
    AssertLockHeld(cs_wallet);

    if (!IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER)) {
        if (!RunWithinTxn(GetDatabase(), /*process_desc=*/"setup pq descriptors", [&](WalletBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(cs_wallet){
            SetupOwnPQDescriptorScriptPubKeyMans(batch);
            return true;
        })) throw std::runtime_error("Error: cannot process db transaction for descriptors setup");
    } else {
        ExternalSigner signer = ExternalSignerScriptPubKeyMan::GetExternalSigner();

        // NOTE: add account parameter
        int account = 0;
        UniValue signer_res = signer.GetDescriptors(account);

        if (!signer_res.isObject()) throw std::runtime_error(std::string(__func__) + ": Unexpected result");

        WalletBatch batch(GetDatabase());
        if (!batch.TxnBegin()) throw std::runtime_error("Error: cannot create db transaction for descriptors import");

        for (bool internal : {false, true}) {
            const UniValue& descriptor_vals = signer_res.find_value(internal ? "internal" : "receive");
            if (!descriptor_vals.isArray()) throw std::runtime_error(std::string(__func__) + ": Unexpected result");
            for (const UniValue& desc_val : descriptor_vals.get_array().getValues()) {
                const std::string& desc_str = desc_val.getValStr();
                FlatSigningProvider keys;
                std::string desc_error;
                auto descs = Parse(desc_str, keys, desc_error, false);
                if (descs.empty()) {
                    throw std::runtime_error(std::string(__func__) + ": Invalid descriptor \"" + desc_str + "\" (" + desc_error + ")");
                }
                auto& desc = descs.at(0);
                if (!desc->GetOutputType()) {
                    continue;
                }
                OutputType t =  *desc->GetOutputType();
                auto spk_manager = std::unique_ptr<ExternalSignerScriptPubKeyMan>(new ExternalSignerScriptPubKeyMan(*this, m_keypool_size));
                spk_manager->SetupDescriptor(batch, std::move(desc));
                uint256 id = spk_manager->GetID();
                AddScriptPubKeyMan(id, std::move(spk_manager));
                AddActiveScriptPubKeyManWithDb(batch, id, t, internal);
            }
        }

        // Ensure imported descriptors are committed to disk
        if (!batch.TxnCommit()) throw std::runtime_error("Error: cannot commit db transaction for descriptors import");
    }
}

void CWallet::AddActiveScriptPubKeyMan(uint256 id, OutputType type, bool internal)
{
    WalletBatch batch(GetDatabase());
    return AddActiveScriptPubKeyManWithDb(batch, id, type, internal);
}

void CWallet::AddActiveScriptPubKeyManWithDb(WalletBatch& batch, uint256 id, OutputType type, bool internal)
{
    if (!batch.WriteActiveScriptPubKeyMan(static_cast<uint8_t>(type), id, internal)) {
        throw std::runtime_error(std::string(__func__) + ": writing active ScriptPubKeyMan id failed");
    }
    LoadActiveScriptPubKeyMan(id, type, internal);
}

void CWallet::LoadActiveScriptPubKeyMan(uint256 id, OutputType type, bool internal)
{
    // Activating ScriptPubKeyManager for a given output and change type is incompatible with legacy wallets.
    // Legacy wallets have only one ScriptPubKeyManager and it's active for all output and change types.
    Assert(IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS));

    WalletLogPrintf("Setting spkMan to active: id = %s, type = %s, internal = %s\n", id.ToString(), FormatOutputType(type), internal ? "true" : "false");
    auto& spk_mans = internal ? m_internal_spk_managers : m_external_spk_managers;
    auto& spk_mans_other = internal ? m_external_spk_managers : m_internal_spk_managers;
    auto spk_man = m_spk_managers.at(id).get();
    spk_mans[type] = spk_man;

    const auto it = spk_mans_other.find(type);
    if (it != spk_mans_other.end() && it->second == spk_man) {
        spk_mans_other.erase(type);
    }

    NotifyCanGetAddressesChanged();
}

void CWallet::DeactivateScriptPubKeyMan(uint256 id, OutputType type, bool internal)
{
    auto spk_man = GetScriptPubKeyMan(type, internal);
    if (spk_man != nullptr && spk_man->GetID() == id) {
        WalletLogPrintf("Deactivate spkMan: id = %s, type = %s, internal = %s\n", id.ToString(), FormatOutputType(type), internal ? "true" : "false");
        WalletBatch batch(GetDatabase());
        if (!batch.EraseActiveScriptPubKeyMan(static_cast<uint8_t>(type), internal)) {
            throw std::runtime_error(std::string(__func__) + ": erasing active ScriptPubKeyMan id failed");
        }

        auto& spk_mans = internal ? m_internal_spk_managers : m_external_spk_managers;
        spk_mans.erase(type);
    }

    NotifyCanGetAddressesChanged();
}

bool CWallet::IsLegacy() const
{
    return !IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS);
}

DescriptorScriptPubKeyMan* CWallet::GetDescriptorScriptPubKeyMan(const WalletDescriptor& desc) const
{
    for (auto& spk_man_pair : m_spk_managers) {
        // Try to downcast to DescriptorScriptPubKeyMan then check if the descriptors match
        DescriptorScriptPubKeyMan* spk_manager = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man_pair.second.get());
        if (spk_manager != nullptr && spk_manager->HasWalletDescriptor(desc)) {
            return spk_manager;
        }
    }

    return nullptr;
}

std::optional<bool> CWallet::IsInternalScriptPubKeyMan(ScriptPubKeyMan* spk_man) const
{
    // Legacy script pubkey man can't be either external or internal
    if (IsLegacy()) {
        return std::nullopt;
    }

    // only active ScriptPubKeyMan can be internal
    if (!GetActiveScriptPubKeyMans().count(spk_man)) {
        return std::nullopt;
    }

    const auto desc_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man);
    if (!desc_spk_man) {
        throw std::runtime_error(std::string(__func__) + ": unexpected ScriptPubKeyMan type.");
    }

    LOCK(desc_spk_man->cs_desc_man);
    const auto& type = desc_spk_man->GetWalletDescriptor().descriptor->GetOutputType();
    assert(type.has_value());

    return GetScriptPubKeyMan(*type, /* internal= */ true) == desc_spk_man;
}

ScriptPubKeyMan* CWallet::AddWalletDescriptor(WalletDescriptor& desc, const FlatSigningProvider& signing_provider, const std::string& label, bool internal)
{
    AssertLockHeld(cs_wallet);

    if (!IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        WalletLogPrintf("Cannot add WalletDescriptor to a non-descriptor wallet\n");
        return nullptr;
    }

    auto spk_man = GetDescriptorScriptPubKeyMan(desc);
    if (spk_man) {
        WalletLogPrintf("Update existing descriptor: %s\n", desc.descriptor->ToString());
        spk_man->UpdateWalletDescriptor(desc);
    } else {
        auto new_spk_man = std::unique_ptr<DescriptorScriptPubKeyMan>(new DescriptorScriptPubKeyMan(*this, desc, m_keypool_size));
        spk_man = new_spk_man.get();

        // Save the descriptor to memory
        uint256 id = new_spk_man->GetID();
        AddScriptPubKeyMan(id, std::move(new_spk_man));
    }

    // Add the private keys to the descriptor
    for (const auto& entry : signing_provider.keys) {
        const CKey& key = entry.second;
        spk_man->AddDescriptorKey(key, key.GetPubKey());
    }

    // Top up key pool, the manager will generate new scriptPubKeys internally
    if (!spk_man->TopUp()) {
        WalletLogPrintf("Could not top up scriptPubKeys\n");
        return nullptr;
    }

    // Apply the label if necessary
    // Note: we disable labels for ranged descriptors
    if (!desc.descriptor->IsRange()) {
        auto script_pub_keys = spk_man->GetScriptPubKeys();
        if (script_pub_keys.empty()) {
            WalletLogPrintf("Could not generate scriptPubKeys (cache is empty)\n");
            return nullptr;
        }

        if (!internal) {
            for (const auto& script : script_pub_keys) {
                CTxDestination dest;
                if (ExtractDestination(script, dest)) {
                    SetAddressBook(dest, label, AddressPurpose::RECEIVE);
                }
            }
        }
    }

    // Save the descriptor to DB
    spk_man->WriteDescriptor();

    // Persist PQ seeds from the descriptor's pqhd() providers. Seeds are
    // embedded in the parsed providers but lost during WalletDescriptor
    // serialization (which uses the fingerprint-only public form).
    //
    // For multisig descriptors with multiple pqhd() providers using different
    // seeds, we persist ALL seeds keyed by fingerprint via the seed map.
    // For single-seed descriptors we also write the legacy single-seed entry
    // for backward compatibility.
    //
    // An encrypted wallet stores those records as ciphertext, matching crypted
    // key records. Raw WALLETDESCRIPTORPQSEED / WALLETDESCRIPTORPQSEEDMAP
    // records are not written while the wallet has encryption keys.
    auto all_seeds = desc.descriptor->ExtractAllPQSeeds();
    if (!all_seeds.empty()) {
        WalletBatch batch(GetDatabase());
        if (!spk_man->PersistPQSeeds(batch)) {
            WalletLogPrintf("Failed to persist PQ descriptor seeds for descriptor id %s\n",
                            spk_man->GetID().ToString());
            return nullptr;
        }
    }

    return spk_man;
}

bool CWallet::MigrateToSQLite(bilingual_str& error)
{
    AssertLockHeld(cs_wallet);

    WalletLogPrintf("Migrating wallet storage database from BerkeleyDB to SQLite.\n");

    if (m_database->Format() == "sqlite") {
        error = _("Error: This wallet already uses SQLite");
        return false;
    }

    // Get all of the records for DB type migration
    std::unique_ptr<DatabaseBatch> batch = m_database->MakeBatch();
    std::unique_ptr<DatabaseCursor> cursor = batch->GetNewCursor();
    std::vector<std::pair<SerializeData, SerializeData>> records;
    if (!cursor) {
        error = _("Error: Unable to begin reading all records in the database");
        return false;
    }
    DatabaseCursor::Status status = DatabaseCursor::Status::FAIL;
    while (true) {
        DataStream ss_key{};
        DataStream ss_value{};
        status = cursor->Next(ss_key, ss_value);
        if (status != DatabaseCursor::Status::MORE) {
            break;
        }
        SerializeData key(ss_key.begin(), ss_key.end());
        SerializeData value(ss_value.begin(), ss_value.end());
        records.emplace_back(key, value);
    }
    cursor.reset();
    batch.reset();
    if (status != DatabaseCursor::Status::DONE) {
        error = _("Error: Unable to read all records in the database");
        return false;
    }

    // Close this database and delete the file
    fs::path db_path = fs::PathFromString(m_database->Filename());
    m_database->Close();
    fs::remove(db_path);

    // Generate the path for the location of the migrated wallet
    // Wallets that are plain files rather than wallet directories will be migrated to be wallet directories.
    const fs::path wallet_path = fsbridge::AbsPathJoin(GetWalletDir(), fs::PathFromString(m_name));

    // Make new DB
    DatabaseOptions opts;
    opts.require_create = true;
    opts.require_format = DatabaseFormat::SQLITE;
    DatabaseStatus db_status;
    std::unique_ptr<WalletDatabase> new_db = MakeDatabase(wallet_path, opts, db_status, error);
    assert(new_db); // This is to prevent doing anything further with this wallet. The original file was deleted, but a backup exists.
    m_database.reset();
    m_database = std::move(new_db);

    // Write existing records into the new DB
    batch = m_database->MakeBatch();
    bool began = batch->TxnBegin();
    assert(began); // This is a critical error, the new db could not be written to. The original db exists as a backup, but we should not continue execution.
    for (const auto& [key, value] : records) {
        if (!batch->Write(Span{key}, Span{value})) {
            batch->TxnAbort();
            m_database->Close();
            fs::remove(m_database->Filename());
            assert(false); // This is a critical error, the new db could not be written to. The original db exists as a backup, but we should not continue execution.
        }
    }
    bool committed = batch->TxnCommit();
    assert(committed); // This is a critical error, the new db could not be written to. The original db exists as a backup, but we should not continue execution.
    return true;
}

std::optional<MigrationData> CWallet::GetDescriptorsForLegacy(bilingual_str& error) const
{
    AssertLockHeld(cs_wallet);

    LegacyDataSPKM* legacy_spkm = GetLegacyDataSPKM();
    if (!Assume(legacy_spkm)) {
        // This shouldn't happen
        error = Untranslated(STR_INTERNAL_BUG("Error: Legacy wallet data missing"));
        return std::nullopt;
    }

    std::optional<MigrationData> res = legacy_spkm->MigrateToDescriptor();
    if (res == std::nullopt) {
        error = _("Error: Unable to produce descriptors for this legacy wallet. Make sure to provide the wallet's passphrase if it is encrypted.");
        return std::nullopt;
    }
    return res;
}

util::Result<void> CWallet::ApplyMigrationData(WalletBatch& local_wallet_batch, MigrationData& data)
{
    AssertLockHeld(cs_wallet);

    LegacyDataSPKM* legacy_spkm = GetLegacyDataSPKM();
    if (!Assume(legacy_spkm)) {
        // This shouldn't happen
        return util::Error{Untranslated(STR_INTERNAL_BUG("Error: Legacy wallet data missing"))};
    }

    // A watch-only legacy wallet must not gain a fresh spendable wallet during
    // migration. Only create replacement managers when key material existed.
    const bool has_spendable_material{!data.desc_spkms.empty() || data.master_key.key.IsValid()};

    // Get all invalid or non-watched scripts that will not be migrated
    std::set<CTxDestination> not_migrated_dests;
    for (const auto& script : legacy_spkm->GetNotMineScriptPubKeys()) {
        CTxDestination dest;
        if (ExtractDestination(script, dest)) not_migrated_dests.emplace(dest);
    }

    // When the legacy wallet has no spendable scripts, the main wallet will be empty, leaving its script cache empty as well.
    // The watch-only and/or solvable wallet(s) will contain the scripts in their respective caches.
    if (!data.desc_spkms.empty()) Assume(!m_cached_spks.empty());
    if (!data.watch_descs.empty()) Assume(!data.watchonly_wallet->m_cached_spks.empty());
    if (!data.solvable_descs.empty()) Assume(!data.solvable_wallet->m_cached_spks.empty());

    for (auto& desc_spkm : data.desc_spkms) {
        if (m_spk_managers.count(desc_spkm->GetID()) > 0) {
            return util::Error{_("Error: Duplicate descriptors created during migration. Your wallet may be corrupted.")};
        }
        uint256 id = desc_spkm->GetID();
        AddScriptPubKeyMan(id, std::move(desc_spkm));
    }

    // Remove the LegacyScriptPubKeyMan from disk
    if (!legacy_spkm->DeleteRecordsWithDB(local_wallet_batch)) {
        return util::Error{_("Error: cannot remove legacy wallet records")};
    }

    // Remove the LegacyScriptPubKeyMan from memory
    m_spk_managers.erase(legacy_spkm->GetID());
    m_external_spk_managers.clear();
    m_internal_spk_managers.clear();

    // Setup new descriptors only when the legacy wallet had spendable material.
    SetWalletFlagWithDB(local_wallet_batch, WALLET_FLAG_DESCRIPTORS);
    if (has_spendable_material && !IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS)) {
        // Use the existing master key if we have it
        if (data.master_key.key.IsValid()) {
            SetupDescriptorScriptPubKeyMans(local_wallet_batch, data.master_key);
        } else {
            // Setup with a new PQ-native seed if we don't have an existing master key.
            SetupOwnPQDescriptorScriptPubKeyMans(local_wallet_batch);
        }
    }

    // Get best block locator so that we can copy it to the watchonly and solvables.
    // The record did not exist in ancient wallets, so absence is valid.
    CBlockLocator best_block_locator;
    (void)local_wallet_batch.ReadBestBlock(best_block_locator);

    // Check if the transactions in the wallet are still ours. Either they belong here, or they belong in the watchonly wallet.
    // We need to go through these in the tx insertion order so that lookups to spends works.
    std::vector<uint256> txids_to_delete;
    std::unique_ptr<WalletBatch> watchonly_batch;
    if (data.watchonly_wallet) {
        watchonly_batch = std::make_unique<WalletBatch>(data.watchonly_wallet->GetDatabase());
        if (!watchonly_batch->TxnBegin()) return util::Error{strprintf(_("Error: database transaction cannot be executed for wallet %s"), data.watchonly_wallet->GetName())};
        // Copy the next tx order pos to the watchonly wallet
        LOCK(data.watchonly_wallet->cs_wallet);
        data.watchonly_wallet->nOrderPosNext = nOrderPosNext;
        watchonly_batch->WriteOrderPosNext(data.watchonly_wallet->nOrderPosNext);
        data.watchonly_wallet->m_reorg_hold_blocks = m_reorg_hold_blocks;
        data.watchonly_wallet->m_reorg_hold_seconds = m_reorg_hold_seconds;
        data.watchonly_wallet->m_reorg_hold_until_height = m_reorg_hold_until_height;
        data.watchonly_wallet->m_reorg_hold_until_time = m_reorg_hold_until_time;
        data.watchonly_wallet->m_last_reorg_disconnected_height = m_last_reorg_disconnected_height;
        data.watchonly_wallet->m_last_reorg_disconnected_block = m_last_reorg_disconnected_block;
        WalletReorgSettlementHold reorg_hold;
        reorg_hold.hold_until_height = m_reorg_hold_until_height;
        reorg_hold.hold_until_time = m_reorg_hold_until_time;
        reorg_hold.last_disconnected_height = m_last_reorg_disconnected_height;
        reorg_hold.last_disconnected_block = m_last_reorg_disconnected_block;
        if (!watchonly_batch->WriteReorgSettlementHold(reorg_hold)) {
            return util::Error{_("Error: Unable to write watchonly wallet reorg settlement hold record")};
        }
        // An empty locator is valid and triggers a rescan on load.
        if (!watchonly_batch->WriteBestBlock(best_block_locator)) {
            return util::Error{_("Error: Unable to write watchonly wallet best block locator record")};
        }
    }
    std::unique_ptr<WalletBatch> solvables_batch;
    if (data.solvable_wallet) {
        solvables_batch = std::make_unique<WalletBatch>(data.solvable_wallet->GetDatabase());
        if (!solvables_batch->TxnBegin()) return util::Error{strprintf(_("Error: database transaction cannot be executed for wallet %s"), data.solvable_wallet->GetName())};
        {
            LOCK(data.solvable_wallet->cs_wallet);
            data.solvable_wallet->m_reorg_hold_blocks = m_reorg_hold_blocks;
            data.solvable_wallet->m_reorg_hold_seconds = m_reorg_hold_seconds;
            data.solvable_wallet->m_reorg_hold_until_height = m_reorg_hold_until_height;
            data.solvable_wallet->m_reorg_hold_until_time = m_reorg_hold_until_time;
            data.solvable_wallet->m_last_reorg_disconnected_height = m_last_reorg_disconnected_height;
            data.solvable_wallet->m_last_reorg_disconnected_block = m_last_reorg_disconnected_block;
        }
        WalletReorgSettlementHold reorg_hold;
        reorg_hold.hold_until_height = m_reorg_hold_until_height;
        reorg_hold.hold_until_time = m_reorg_hold_until_time;
        reorg_hold.last_disconnected_height = m_last_reorg_disconnected_height;
        reorg_hold.last_disconnected_block = m_last_reorg_disconnected_block;
        if (!solvables_batch->WriteReorgSettlementHold(reorg_hold)) {
            return util::Error{_("Error: Unable to write solvable wallet reorg settlement hold record")};
        }
        // An empty locator is valid and triggers a rescan on load.
        if (!solvables_batch->WriteBestBlock(best_block_locator)) {
            return util::Error{_("Error: Unable to write solvable wallet best block locator record")};
        }
    }
    for (const auto& [_pos, wtx] : wtxOrdered) {
        // Check it is the watchonly wallet's
        // solvable_wallet doesn't need to be checked because transactions for those scripts weren't being watched for
        bool is_mine = IsMine(*wtx->tx) || IsFromMe(*wtx->tx);
        if (data.watchonly_wallet) {
            LOCK(data.watchonly_wallet->cs_wallet);
            if (data.watchonly_wallet->IsMine(*wtx->tx) || data.watchonly_wallet->IsFromMe(*wtx->tx)) {
                // Add to watchonly wallet
                const uint256& hash = wtx->GetHash();
                const CWalletTx& to_copy_wtx = *wtx;
                if (!data.watchonly_wallet->LoadToWallet(hash, [&](CWalletTx& ins_wtx, bool new_tx) EXCLUSIVE_LOCKS_REQUIRED(data.watchonly_wallet->cs_wallet) {
                    if (!new_tx) return false;
                    ins_wtx.SetTx(to_copy_wtx.tx);
                    ins_wtx.CopyFrom(to_copy_wtx);
                    return true;
                })) {
                    return util::Error{strprintf(_("Error: Could not add watchonly tx %s to watchonly wallet"), wtx->GetHash().GetHex())};
                }
                watchonly_batch->WriteTx(data.watchonly_wallet->mapWallet.at(hash));
                // Mark as to remove from the migrated wallet only if it does not also belong to it
                if (!is_mine) {
                    txids_to_delete.push_back(hash);
                }
                continue;
            }
        }
        if (!is_mine) {
            // Both not ours and not in the watchonly wallet
            return util::Error{strprintf(_("Error: Transaction %s in wallet cannot be identified to belong to migrated wallets"), wtx->GetHash().GetHex())};
        }
    }

    // Do the removes
    if (txids_to_delete.size() > 0) {
        if (auto res = RemoveTxs(local_wallet_batch, txids_to_delete); !res) {
            return util::Error{_("Error: Could not delete watchonly transactions. ") + util::ErrorString(res)};
        }
    }

    // Pair external wallets with their corresponding db handler
    std::vector<std::pair<std::shared_ptr<CWallet>, std::unique_ptr<WalletBatch>>> wallets_vec;
    if (data.watchonly_wallet) wallets_vec.emplace_back(data.watchonly_wallet, std::move(watchonly_batch));
    if (data.solvable_wallet) wallets_vec.emplace_back(data.solvable_wallet, std::move(solvables_batch));

    // Write address book entry to disk
    auto func_store_addr = [](WalletBatch& batch, const CTxDestination& dest, const CAddressBookData& entry) {
        auto address{EncodeDestination(dest)};
        if (entry.purpose) batch.WritePurpose(address, PurposeToString(*entry.purpose));
        if (entry.label) batch.WriteName(address, *entry.label);
        for (const auto& [id, request] : entry.receive_requests) {
            batch.WriteAddressReceiveRequest(dest, id, request);
        }
        if (entry.previously_spent) batch.WriteAddressPreviouslySpent(dest, true);
    };

    // Check the address book data in the same way we did for transactions
    std::vector<CTxDestination> dests_to_delete;
    for (const auto& [dest, record] : m_address_book) {
        // Ensure "receive" entries that are no longer part of the original wallet are transferred to another wallet
        // Entries for everything else ("send") will be cloned to all wallets.
        bool require_transfer = record.purpose == AddressPurpose::RECEIVE && !IsMine(dest);
        bool copied = false;
        for (auto& [wallet, batch] : wallets_vec) {
            LOCK(wallet->cs_wallet);
            if (require_transfer && !wallet->IsMine(dest)) continue;

            // Copy the entire address book entry
            wallet->m_address_book[dest] = record;
            func_store_addr(*batch, dest, record);

            copied = true;
            // Only delete 'receive' records that are no longer part of the original wallet
            if (require_transfer) {
                dests_to_delete.push_back(dest);
                break;
            }
        }

        // Fail immediately if we ever found an entry that was ours and cannot be transferred
        // to any of the created wallets (watch-only, solvable).
        // Means that no inferred descriptor maps to the stored entry. Which mustn't happen.
        if (require_transfer && !copied) {

            // Skip invalid/non-watched scripts that will not be migrated
            if (not_migrated_dests.count(dest) > 0) {
                dests_to_delete.push_back(dest);
                continue;
            }

            return util::Error{_("Error: Address book data in wallet cannot be identified to belong to migrated wallets")};
        }
    }

    // Persist external wallets address book entries
    for (auto& [wallet, batch] : wallets_vec) {
        if (!batch->TxnCommit()) {
            return util::Error{strprintf(_("Error: Unable to write data to disk for wallet %s"), wallet->GetName())};
        }
    }

    // Remove the things to delete in this wallet
    if (dests_to_delete.size() > 0) {
        for (const auto& dest : dests_to_delete) {
            if (!DelAddressBookWithDB(local_wallet_batch, dest)) {
                return util::Error{_("Error: Unable to remove watchonly address book data")};
            }
        }
    }

    if (!has_spendable_material) {
        if (!m_address_book.empty()) return util::Error{_("Error: Not all address book records were migrated")};
        if (!mapWallet.empty()) return util::Error{_("Error: Not all transaction records were migrated")};
    }

    return {}; // all good
}

bool CWallet::CanGrindR() const
{
    return !IsWalletFlagSet(WALLET_FLAG_EXTERNAL_SIGNER);
}

// Returns wallet prefix for migration.
// Used for backup files and derived watch-only/solvables wallet names.
static std::string MigrationPrefixName(CWallet& wallet)
{
    const std::string& name{wallet.GetName()};
    return name.empty() ? "default_wallet" : name;
}

bool DoMigration(CWallet& wallet, WalletContext& context, bilingual_str& error, MigrationResult& res) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);

    // Get all of the descriptors from the legacy wallet
    std::optional<MigrationData> data = wallet.GetDescriptorsForLegacy(error);
    if (data == std::nullopt) return false;

    // Create the watchonly and solvable wallets if necessary
    if (data->watch_descs.size() > 0 || data->solvable_descs.size() > 0) {
        DatabaseOptions options;
        options.require_existing = false;
        options.require_create = true;
        options.require_format = DatabaseFormat::SQLITE;

        WalletContext empty_context;
        empty_context.args = context.args;

        // Make the wallets
        options.create_flags = WALLET_FLAG_DISABLE_PRIVATE_KEYS | WALLET_FLAG_BLANK_WALLET | WALLET_FLAG_DESCRIPTORS;
        if (wallet.IsWalletFlagSet(WALLET_FLAG_AVOID_REUSE)) {
            options.create_flags |= WALLET_FLAG_AVOID_REUSE;
        }
        if (wallet.IsWalletFlagSet(WALLET_FLAG_KEY_ORIGIN_METADATA)) {
            options.create_flags |= WALLET_FLAG_KEY_ORIGIN_METADATA;
        }
        if (data->watch_descs.size() > 0) {
            wallet.WalletLogPrintf("Making a new watchonly wallet containing the watched scripts\n");

            DatabaseStatus status;
            std::vector<bilingual_str> warnings;
            std::string wallet_name = MigrationPrefixName(wallet) + "_watchonly";
            std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(wallet_name, options, status, error);
            if (!database) {
                error = strprintf(_("Wallet file creation failed: %s"), error);
                return false;
            }

            data->watchonly_wallet = CWallet::Create(empty_context, wallet_name, std::move(database), options.create_flags, error, warnings);
            if (!data->watchonly_wallet) {
                error = _("Error: Failed to create new watchonly wallet");
                return false;
            }
            res.watchonly_wallet = data->watchonly_wallet;
            LOCK(data->watchonly_wallet->cs_wallet);

            // Parse the descriptors and add them to the new wallet
            for (const auto& [desc_str, creation_time] : data->watch_descs) {
                // Parse the descriptor
                FlatSigningProvider keys;
                std::string parse_err;
                std::vector<std::unique_ptr<Descriptor>> descs = Parse(desc_str, keys, parse_err, /* require_checksum */ true);
                assert(descs.size() == 1); // It shouldn't be possible to have the LegacyScriptPubKeyMan make an invalid descriptor or a multipath descriptors
                assert(!descs.at(0)->IsRange()); // It shouldn't be possible to have LegacyScriptPubKeyMan make a ranged watchonly descriptor

                // Add to the wallet
                WalletDescriptor w_desc(std::move(descs.at(0)), creation_time, 0, 0, 0);
                data->watchonly_wallet->AddWalletDescriptor(w_desc, keys, "", false);
            }

            // Add the wallet to settings
            UpdateWalletSetting(*context.chain, wallet_name, /*load_on_startup=*/true, warnings);
        }
        if (data->solvable_descs.size() > 0) {
            wallet.WalletLogPrintf("Making a new watchonly wallet containing the unwatched solvable scripts\n");

            DatabaseStatus status;
            std::vector<bilingual_str> warnings;
            std::string wallet_name = MigrationPrefixName(wallet) + "_solvables";
            std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(wallet_name, options, status, error);
            if (!database) {
                error = strprintf(_("Wallet file creation failed: %s"), error);
                return false;
            }

            data->solvable_wallet = CWallet::Create(empty_context, wallet_name, std::move(database), options.create_flags, error, warnings);
            if (!data->solvable_wallet) {
                error = _("Error: Failed to create new watchonly wallet");
                return false;
            }
            res.solvables_wallet = data->solvable_wallet;
            LOCK(data->solvable_wallet->cs_wallet);

            // Parse the descriptors and add them to the new wallet
            for (const auto& [desc_str, creation_time] : data->solvable_descs) {
                // Parse the descriptor
                FlatSigningProvider keys;
                std::string parse_err;
                std::vector<std::unique_ptr<Descriptor>> descs = Parse(desc_str, keys, parse_err, /* require_checksum */ true);
                assert(descs.size() == 1); // It shouldn't be possible to have the LegacyScriptPubKeyMan make an invalid descriptor or a multipath descriptors
                assert(!descs.at(0)->IsRange()); // It shouldn't be possible to have LegacyScriptPubKeyMan make a ranged watchonly descriptor

                // Add to the wallet
                WalletDescriptor w_desc(std::move(descs.at(0)), creation_time, 0, 0, 0);
                data->solvable_wallet->AddWalletDescriptor(w_desc, keys, "", false);
            }

            // Add the wallet to settings
            UpdateWalletSetting(*context.chain, wallet_name, /*load_on_startup=*/true, warnings);
        }
    }

    // Add the descriptors to wallet, remove LegacyScriptPubKeyMan, and cleanup txs and address book data
    return RunWithinTxn(wallet.GetDatabase(), /*process_desc=*/"apply migration process", [&](WalletBatch& batch) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet){
        if (auto res_migration = wallet.ApplyMigrationData(batch, *data); !res_migration) {
            error = util::ErrorString(res_migration);
            return false;
        }
        wallet.WalletLogPrintf("Wallet migration complete.\n");
        return true;
    });
}

util::Result<MigrationResult> MigrateLegacyToDescriptor(const std::string& wallet_name, const SecureString& passphrase, WalletContext& context)
{
    std::vector<bilingual_str> warnings;
    bilingual_str error;

    // If the wallet is still loaded, unload it so that nothing else tries to use it while we're changing it
    bool was_loaded = false;
    if (auto wallet = GetWallet(context, wallet_name)) {
        if (wallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
            return util::Error{_("Error: This wallet is already a descriptor wallet")};
        }

        // Flush chain state before unloading wallet
        CBlockLocator locator;
        WITH_LOCK(wallet->cs_wallet, context.chain->findBlock(wallet->GetLastBlockHash(), FoundBlock().locator(locator)));
        if (!locator.IsNull()) wallet->chainStateFlushed(ChainstateRole::NORMAL, locator);

        if (!RemoveWallet(context, wallet, /*load_on_start=*/std::nullopt, warnings)) {
            return util::Error{_("Unable to unload the wallet before migrating")};
        }
        WaitForDeleteWallet(std::move(wallet));
        was_loaded = true;
    } else {
        // Check if the wallet is BDB
        const auto& wallet_path = GetWalletPath(wallet_name);
        if (!wallet_path) {
            return util::Error{util::ErrorString(wallet_path)};
        }
        if (!fs::exists(*wallet_path)) {
            return util::Error{_("Error: Wallet does not exist")};
        }
        if (!IsBDBFile(BDBDataFile(*wallet_path))) {
            return util::Error{_("Error: This wallet is already a descriptor wallet")};
        }
    }

    // Load the wallet but only in the context of this function.
    // No signals should be connected nor should anything else be aware of this wallet
    WalletContext empty_context;
    empty_context.args = context.args;
    DatabaseOptions options;
    options.require_existing = true;
    options.require_format = DatabaseFormat::BERKELEY_RO;
    DatabaseStatus status;
    std::unique_ptr<WalletDatabase> database = MakeWalletDatabase(wallet_name, options, status, error);
    if (!database) {
        return util::Error{Untranslated("Wallet file verification failed.") + Untranslated(" ") + error};
    }

    // Make the local wallet
    std::shared_ptr<CWallet> local_wallet = CWallet::Create(empty_context, wallet_name, std::move(database), options.create_flags, error, warnings);
    if (!local_wallet) {
        return util::Error{Untranslated("Wallet loading failed.") + Untranslated(" ") + error};
    }

    return MigrateLegacyToDescriptor(std::move(local_wallet), passphrase, context, was_loaded);
}

util::Result<MigrationResult> MigrateLegacyToDescriptor(std::shared_ptr<CWallet> local_wallet, const SecureString& passphrase, WalletContext& context, bool was_loaded)
{
    MigrationResult res;
    bilingual_str error;
    std::vector<bilingual_str> warnings;

    DatabaseOptions options;
    options.require_existing = true;
    DatabaseStatus status;

    const std::string wallet_name = local_wallet->GetName();

    // Helper to reload as normal for some of our exit scenarios
    const auto& reload_wallet = [&](std::shared_ptr<CWallet>& to_reload) {
        assert(to_reload.use_count() == 1);
        std::string name = to_reload->GetName();
        to_reload.reset();
        to_reload = LoadWallet(context, name, /*load_on_start=*/std::nullopt, options, status, error, warnings);
        return to_reload != nullptr;
    };

    // Before anything else, check if there is something to migrate.
    if (local_wallet->IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS)) {
        if (was_loaded) {
            reload_wallet(local_wallet);
        }
        return util::Error{_("Error: This wallet is already a descriptor wallet")};
    }

    // Make a backup of the DB in the wallet directory with a name derived
    // from the actual wallet path, including direct-file and unnamed wallets.
    fs::path this_wallet_dir = fs::absolute(fs::PathFromString(local_wallet->GetDatabase().Filename())).parent_path();
    const std::string backup_prefix = wallet_name.empty() ? MigrationPrefixName(*local_wallet) : [&] {
        const fs::path legacy_wallet_path{fs::weakly_canonical(GetWalletDir() / fs::PathFromString(wallet_name))};
        return fs::PathToString(legacy_wallet_path.filename());
    }();
    fs::path backup_filename = fs::PathFromString(strprintf("%s_%d.legacy.bak", backup_prefix, GetTime()));
    fs::path backup_path = this_wallet_dir / backup_filename;
    if (!local_wallet->BackupWallet(fs::PathToString(backup_path))) {
        if (was_loaded) {
            reload_wallet(local_wallet);
        }
        return util::Error{_("Error: Unable to make a backup of your wallet")};
    }
    res.backup_path = backup_path;

    bool success = false;

    // Unlock the wallet if needed
    if (local_wallet->IsLocked() && !local_wallet->Unlock(passphrase)) {
        if (was_loaded) {
            reload_wallet(local_wallet);
        }
        if (passphrase.find('\0') == std::string::npos) {
            return util::Error{Untranslated("Error: Wallet decryption failed, the wallet passphrase was not provided or was incorrect.")};
        } else {
            return util::Error{Untranslated("Error: Wallet decryption failed, the wallet passphrase entered was incorrect. "
                                            "The passphrase contains a null character (ie - a zero byte). "
                                            "If this passphrase was set with a version of this software prior to 25.0, "
                                            "please try again with only the characters up to — but not including — "
                                            "the first null character.")};
        }
    }

    bool empty_local_wallet{false};
    {
        LOCK(local_wallet->cs_wallet);
        // First change to using SQLite
        if (!local_wallet->MigrateToSQLite(error)) return util::Error{error};

        // Do the migration of keys and scripts only when legacy records exist.
        // Empty non-blank watch-only wallets need the same no-op conversion as
        // blank wallets, otherwise migration dereferences a missing legacy SPKM.
        if (HasLegacyRecords(*local_wallet)) {
            success = DoMigration(*local_wallet, context, error, res);
            empty_local_wallet = local_wallet->GetAllScriptPubKeyMans().empty();
        } else {
            // Make sure that descriptors flag is actually set
            local_wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
            success = true;
        }
    }

    // In case of loading failure, remember only files/directories created during migration.
    // Set is used as it may be populated with the same wallet directory paths multiple times,
    // both before and after loading. This ensures the set is complete even if one of the wallets
    // fails to load.
    std::set<fs::path> wallet_files_to_remove;
    std::set<fs::path> wallet_empty_dirs_to_remove;
    auto track_for_cleanup = [&](const CWallet& wallet) {
        const std::vector<fs::path> files{wallet.GetDatabase().Files()};
        wallet_files_to_remove.insert(files.begin(), files.end());
        if (wallet.GetName() != wallet_name) {
            wallet_empty_dirs_to_remove.insert(fs::PathFromString(wallet.GetDatabase().Filename()).parent_path());
        }
    };

    if (success) {
        Assume(!res.wallet);
        if (empty_local_wallet) {
            const std::vector<fs::path> empty_wallet_files{local_wallet->GetDatabase().Files()};
            const fs::path empty_wallet_dir{fs::PathFromString(local_wallet->GetDatabase().Filename()).parent_path()};
            local_wallet.reset();
            for (const fs::path& file : empty_wallet_files) fs::remove(file);
            if (fs::is_empty(empty_wallet_dir)) fs::remove(empty_wallet_dir);
        }

        // Reload the generated wallets in intentional priority order. For a
        // watch-only-only migration the watch-only wallet becomes the result.
        for (std::shared_ptr<CWallet>* wallet_ptr : {&local_wallet, &res.watchonly_wallet, &res.solvables_wallet}) {
            if (!*wallet_ptr) continue;
            std::shared_ptr<CWallet>& wallet{*wallet_ptr};
            track_for_cleanup(*wallet);
            if (!reload_wallet(wallet)) {
                success = false;
                break;
            }
            if (!res.wallet) {
                res.wallet_name = wallet->GetName();
                res.wallet = std::move(wallet);
            }
        }
    }
    if (!success) {
        // Make list of wallets to cleanup
        std::vector<std::shared_ptr<CWallet>> created_wallets;
        if (local_wallet) created_wallets.push_back(std::move(local_wallet));
        if (res.watchonly_wallet) created_wallets.push_back(std::move(res.watchonly_wallet));
        if (res.solvables_wallet) created_wallets.push_back(std::move(res.solvables_wallet));

        // Get files/directories to remove after unloading
        for (std::shared_ptr<CWallet>& w : created_wallets) {
            track_for_cleanup(*w);
        }

        // Unload the wallets
        for (std::shared_ptr<CWallet>& w : created_wallets) {
            if (w->HaveChain()) {
                // Unloading for wallets that were loaded for normal use
                if (!RemoveWallet(context, w, /*load_on_start=*/false)) {
                    error += _("\nUnable to cleanup failed migration");
                    return util::Error{error};
                }
                WaitForDeleteWallet(std::move(w));
            } else {
                // Unloading for wallets in local context
                assert(w.use_count() == 1);
                w.reset();
            }
        }

        // Delete only files created by migration.
        for (const fs::path& file : wallet_files_to_remove) {
            fs::remove(file);
        }
        // Delete only newly created wallet directories and only if now empty.
        for (const fs::path& dir : wallet_empty_dirs_to_remove) {
            if (fs::is_empty(dir)) {
                fs::remove(dir);
            } else {
                LogWarning("Not removing non-empty wallet directory after failed migration: %s", fs::PathToString(dir));
            }
        }

        // Restore the backup
        bilingual_str restore_error;
        const auto& ptr_wallet = RestoreWallet(context, backup_path, wallet_name, /*load_on_start=*/std::nullopt, status, restore_error, warnings, /*load_after_restore=*/was_loaded);
        if (!restore_error.empty()) {
            error += restore_error + _("\nUnable to restore backup of wallet.");
            return util::Error{error};
        }

        // Verify that there is no dangling wallet: when the wallet wasn't loaded before, expect null.
        // This check is performed after restoration to avoid an early error before saving the backup.
        bool wallet_reloaded = ptr_wallet != nullptr;
        assert(was_loaded == wallet_reloaded);

        return util::Error{error};
    }
    return res;
}

void CWallet::CacheNewScriptPubKeys(const std::set<CScript>& spks, ScriptPubKeyMan* spkm)
{
    for (const auto& script : spks) {
        m_cached_spks[script].push_back(spkm);
    }
}

void CWallet::TopUpCallback(const std::set<CScript>& spks, ScriptPubKeyMan* spkm)
{
    // Update scriptPubKey cache
    CacheNewScriptPubKeys(spks, spkm);
}

std::set<CExtPubKey> CWallet::GetActiveHDPubKeys() const
{
    AssertLockHeld(cs_wallet);

    Assert(IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS));

    std::set<CExtPubKey> active_xpubs;
    for (const auto& spkm : GetActiveScriptPubKeyMans()) {
        const DescriptorScriptPubKeyMan* desc_spkm = dynamic_cast<DescriptorScriptPubKeyMan*>(spkm);
        assert(desc_spkm);
        LOCK(desc_spkm->cs_desc_man);
        WalletDescriptor w_desc = desc_spkm->GetWalletDescriptor();

        std::set<CPubKey> desc_pubkeys;
        std::set<CExtPubKey> desc_xpubs;
        w_desc.descriptor->GetPubKeys(desc_pubkeys, desc_xpubs);
        active_xpubs.merge(std::move(desc_xpubs));
    }
    return active_xpubs;
}

std::optional<CKey> CWallet::GetKey(const CKeyID& keyid) const
{
    Assert(IsWalletFlagSet(WALLET_FLAG_DESCRIPTORS));

    for (const auto& spkm : GetAllScriptPubKeyMans()) {
        const DescriptorScriptPubKeyMan* desc_spkm = dynamic_cast<DescriptorScriptPubKeyMan*>(spkm);
        assert(desc_spkm);
        LOCK(desc_spkm->cs_desc_man);
        if (std::optional<CKey> key = desc_spkm->GetKey(keyid)) {
            return key;
        }
    }
    return std::nullopt;
}

void CWallet::WriteBestBlock() const
{
    AssertLockHeld(cs_wallet);
    if (m_last_block_processed.IsNull()) return;

    CBlockLocator locator;
    chain().findBlock(m_last_block_processed, FoundBlock().locator(locator));
    if (!locator.IsNull()) {
        WalletBatch batch(GetDatabase());
        batch.WriteBestBlock(locator);
    }
}

void CWallet::DisconnectChainNotifications()
{
    if (m_chain_notifications_handler) {
        m_chain_notifications_handler->disconnect();
        chain().waitForNotifications();
        m_chain_notifications_handler.reset();
    }
}
} // namespace wallet
