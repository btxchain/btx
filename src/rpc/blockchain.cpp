// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bitcoin-build-config.h> // IWYU pragma: keep

#include <rpc/blockchain.h>

#include <blockfilter.h>
#include <chain.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <clientversion.h>
#include <coins.h>
#include <common/args.h>
#include <consensus/amount.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <deploymentinfo.h>
#include <deploymentstatus.h>
#include <flatfile.h>
#include <hash.h>
#include <index/blockfilterindex.h>
#include <index/coinstatsindex.h>
#include <interfaces/mining.h>
#include <kernel/coinstats.h>
#include <key_io.h>
#include <logging/timer.h>
#include <util/signalinterrupt.h>
#include <net.h>
#include <net_processing.h>
#include <node/blockstorage.h>
#include <node/attested_utxo_snapshot.h>
#include <node/attested_utxo_snapshot_p2p.h>
#include <node/context.h>
#include <node/matmul_trusted_attestations.h>
#include <node/transaction.h>
#include <node/utxo_snapshot.h>
#include <node/chain_staleness.h>
#include <node/warnings.h>
#include <matmul/trusted_utxo_snapshot_attestation.h>
#include <primitives/transaction.h>
#include <policy/settings.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <script/descriptor.h>
#include <script/sign.h>
#include <serialize.h>
#include <shielded/bridge.h>
#include <shielded/bundle.h>
#include <streams.h>
#include <sync.h>
#include <txdb.h>
#include <txmempool.h>
#include <undo.h>
#include <univalue.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/syserror.h>
#include <validation.h>

#ifdef ENABLE_WALLET
#include <interfaces/wallet.h>
#include <wallet/coincontrol.h>
#include <wallet/fees.h>
#include <wallet/rpc/util.h>
#include <wallet/types.h>
#include <wallet/wallet.h>
#endif

#include <util/translation.h>
#include <validationinterface.h>
#include <versionbits.h>

#include <stdint.h>

#include <condition_variable>
#include <iterator>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <vector>

using kernel::CCoinsStats;
using kernel::CoinStatsHashType;

using interfaces::BlockRef;
using interfaces::Mining;
using node::BlockManager;
using node::NodeContext;
using node::SnapshotMetadata;
using node::ShieldedSnapshotSectionHeader;
using util::MakeUnorderedList;

namespace {

void EnsureNotDiscoveryRelay(const ChainstateManager& chainman)
{
    if (chainman.IsDiscoveryRelay()) {
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "This node is a discovery relay (-matmulvalidation=relay), not a chain oracle.");
    }
}

static constexpr int64_t SNAPSHOT_TARGET_DAYS{7};
static constexpr int64_t SECONDS_PER_DAY{24 * 60 * 60};

[[nodiscard]] UniValue GetShieldedRetentionInfo(const ChainstateManager& chainman)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    AssertLockHeld(::cs_main);

    const int64_t target_spacing_seconds = chainman.GetConsensus().PowTargetSpacing().count();
    const int64_t snapshot_target_blocks = target_spacing_seconds > 0
        ? (SNAPSHOT_TARGET_DAYS * SECONDS_PER_DAY) / target_spacing_seconds
        : 0;

    UniValue info(UniValue::VOBJ);
    info.pushKV("profile", chainman.RetainShieldedCommitmentIndex() ? "full_commitment_index"
                                                                    : "externalized");
    info.pushKV("retain_shielded_commitment_index", chainman.RetainShieldedCommitmentIndex());
    info.pushKV("snapshot_target_bytes",
                static_cast<int64_t>(shielded::BridgeShieldedStateRetentionPolicy::WEEKLY_SNAPSHOT_TARGET_BYTES));
    info.pushKV("snapshot_target_days", SNAPSHOT_TARGET_DAYS);
    info.pushKV("snapshot_target_blocks", snapshot_target_blocks);
    info.pushKV("snapshot_target_spacing_seconds", target_spacing_seconds);
    return info;
}

[[nodiscard]] UniValue GetSnapshotSyncInfo(const ChainstateManager& chainman)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    AssertLockHeld(::cs_main);

    const bool background_validation_in_progress = chainman.BackgroundSyncInProgress();
    const auto snapshot_blockhash = chainman.SnapshotBlockhash();
    const auto snapshot_base_height = chainman.GetSnapshotBaseHeight();

    UniValue info(UniValue::VOBJ);
    info.pushKV("active", snapshot_blockhash.has_value());
    info.pushKV("background_validation_in_progress", background_validation_in_progress);
    if (snapshot_blockhash.has_value()) {
        info.pushKV("base_blockhash", snapshot_blockhash->ToString());
    }
    if (snapshot_base_height.has_value()) {
        info.pushKV("base_height", *snapshot_base_height);
    }
    return info;
}

[[nodiscard]] UniValue GetPQSigningInfo(const Consensus::Params& consensus, int next_block_height)
{
    UniValue info(UniValue::VOBJ);
    if (consensus.nMLDSADisableHeight != std::numeric_limits<int32_t>::max()) {
        info.pushKV("mldsa_disable_height", consensus.nMLDSADisableHeight);
    }
    info.pushKV("mldsa_relay_window_blocks", MLDSA_EMERGENCY_RELAY_WINDOW_BLOCKS);
    if (const auto cutoff_height{GetMLDSAMempoolCutoffHeight(consensus)}) {
        info.pushKV("mldsa_mempool_cutoff_height", *cutoff_height);
    }
    info.pushKV("mldsa_mempool_allowed", !IsMLDSADisallowedForMempool(consensus, next_block_height));
    info.pushKV("slhdsa_fips205_height", consensus.nShieldedC002ActivationHeight);
    info.pushKV("slhdsa_fips205_required", IsSLHDSAFips205RequiredForMempool(consensus, next_block_height));
    return info;
}

} // namespace

std::tuple<std::unique_ptr<CCoinsViewCursor>, CCoinsStats, const CBlockIndex*>
PrepareUTXOSnapshot(
    Chainstate& chainstate,
    const std::function<void()>& interruption_point = {})
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

struct CapturedShieldedSnapshot {
    DataStream bytes;
    uint256 state_pin;
};

UniValue WriteUTXOSnapshot(
    const bool is_human_readable,
    const bool show_header,
    const Span<const std::byte>& separator,
    const std::vector<std::pair<std::string, coinascii_cb_t>>& requested,
    Chainstate& chainstate,
    CCoinsViewCursor* pcursor,
    CCoinsStats* maybe_stats,
    const CBlockIndex* tip,
    AutoFile&& afile,
    const fs::path& path,
    const fs::path& temppath,
    const std::function<void()>& interruption_point = {},
    const CapturedShieldedSnapshot* pre_captured_shielded = nullptr);

/* Calculate the difficulty for a given block index.
 */
double GetDifficulty(const CBlockIndex& blockindex)
{
    int nShift = (blockindex.nBits >> 24) & 0xff;
    double dDiff =
        (double)0x0000ffff / (double)(blockindex.nBits & 0x00ffffff);

    while (nShift < 29)
    {
        dDiff *= 256.0;
        nShift++;
    }
    while (nShift > 29)
    {
        dDiff /= 256.0;
        nShift--;
    }

    return dDiff;
}

static int SaturatingIntFromInt64(const int64_t value)
{
    if (value > std::numeric_limits<int>::max()) return std::numeric_limits<int>::max();
    if (value < std::numeric_limits<int>::min()) return std::numeric_limits<int>::min();
    return static_cast<int>(value);
}

static int ComputeNextBlockAndDepth(const CBlockIndex& tip, const CBlockIndex& blockindex, const CBlockIndex*& next)
{
    if (blockindex.nHeight == std::numeric_limits<int>::max()) {
        next = nullptr;
        return &blockindex == &tip ? 1 : -1;
    }

    next = tip.GetAncestor(blockindex.nHeight + 1);
    if (next && next->pprev == &blockindex) {
        const int64_t confirmations64{
            static_cast<int64_t>(tip.nHeight) - static_cast<int64_t>(blockindex.nHeight) + 1};
        return confirmations64 > std::numeric_limits<int>::max()
            ? std::numeric_limits<int>::max()
            : static_cast<int>(confirmations64);
    }
    next = nullptr;
    return &blockindex == &tip ? 1 : -1;
}

static const CBlockIndex* ParseHashOrHeight(const UniValue& param, ChainstateManager& chainman)
{
    LOCK(::cs_main);
    CChain& active_chain = chainman.ActiveChain();

    if (param.isNum()) {
        const int height{param.getInt<int>()};
        if (height < 0) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Target block height %d is negative", height));
        }
        const int current_tip{active_chain.Height()};
        if (height > current_tip) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Target block height %d after current tip %d", height, current_tip));
        }

        return active_chain[height];
    } else {
        const uint256 hash{ParseHashV(param, "hash_or_height")};
        const CBlockIndex* pindex = chainman.m_blockman.LookupBlockIndex(hash);

        if (!pindex) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
        }

        return pindex;
    }
}

UniValue blockheaderToJSON(const CBlockIndex& tip, const CBlockIndex& blockindex, const uint256 pow_limit)
{
    // Serialize passed information without accessing chain state of the active chain!
    AssertLockNotHeld(cs_main); // For performance reasons

    UniValue result(UniValue::VOBJ);
    result.pushKV("hash", blockindex.GetBlockHash().GetHex());
    const CBlockIndex* pnext;
    int confirmations = ComputeNextBlockAndDepth(tip, blockindex, pnext);
    result.pushKV("confirmations", confirmations);
    result.pushKV("height", blockindex.nHeight);
    result.pushKV("version", blockindex.nVersion);
    result.pushKV("versionHex", strprintf("%08x", blockindex.nVersion));
    result.pushKV("merkleroot", blockindex.hashMerkleRoot.GetHex());
    result.pushKV("time", blockindex.nTime);
    result.pushKV("mediantime", blockindex.GetMedianTimePast());
    result.pushKV("nonce", blockindex.nNonce);
    // Audit (wave-3): the real MatMul PoW nonce is nNonce64. The legacy 32-bit
    // nNonce is NOT on the P2P header wire, so a miner reports low32(nNonce64)
    // while every relaying node reports 0 for the same block -- node-divergent and
    // misleading. Expose the authoritative wire-consistent nNonce64 (matching
    // getblock), which the schema already declares.
    result.pushKV("nonce64", strprintf("%016x", blockindex.nNonce64));
    result.pushKV("bits", strprintf("%08x", blockindex.nBits));
    result.pushKV("target", GetTarget(blockindex, pow_limit).GetHex());
    result.pushKV("difficulty", GetDifficulty(blockindex));
    result.pushKV("chainwork", blockindex.nChainWork.GetHex());
    // nTx is filled only when the block body has been received. Emitting 0 for a
    // headers-only index entry looks like an empty block and misleads operators
    // diagnosing competing branches; omit it until BLOCK_HAVE_DATA is set.
    const bool have_body = WITH_LOCK(::cs_main, return (blockindex.nStatus & BLOCK_HAVE_DATA) != 0);
    if (have_body) {
        result.pushKV("nTx", blockindex.nTx);
    }

    if (blockindex.pprev)
        result.pushKV("previousblockhash", blockindex.pprev->GetBlockHash().GetHex());
    if (pnext)
        result.pushKV("nextblockhash", pnext->GetBlockHash().GetHex());
    return result;
}

UniValue blockToJSON(BlockManager& blockman, const CBlock& block, const CBlockIndex& tip, const CBlockIndex& blockindex, TxVerbosity verbosity, const uint256 pow_limit)
{
    UniValue result = blockheaderToJSON(tip, blockindex, pow_limit);
    // nonce64 is now emitted by blockheaderToJSON (from the index); do not
    // duplicate it here. (blockindex.nNonce64 == block.nNonce64 for a connected
    // block.)
    result.pushKV("mixhash", block.mix_hash.GetHex());
    if (block.matmul_dim != 0 || !block.matmul_digest.IsNull() || !block.seed_a.IsNull() || !block.seed_b.IsNull()) {
        result.pushKV("matmul_digest", block.matmul_digest.GetHex());
        result.pushKV("matmul_dim", static_cast<uint64_t>(block.matmul_dim));
        result.pushKV("seed_a", block.seed_a.GetHex());
        result.pushKV("seed_b", block.seed_b.GetHex());
        if (!block.matrix_c_data.empty()) {
            result.pushKV("matrix_c_words", static_cast<uint64_t>(block.matrix_c_data.size()));
        }
    }

    result.pushKV("strippedsize", (int)::GetSerializeSize(TX_NO_WITNESS_WITH_SHIELDED(block)));
    result.pushKV("size", (int)::GetSerializeSize(TX_WITH_WITNESS(block)));
    result.pushKV("weight", (int)::GetBlockWeight(block));
    UniValue txs(UniValue::VARR);
    txs.reserve(block.vtx.size());

    switch (verbosity) {
        case TxVerbosity::SHOW_TXID:
            for (const CTransactionRef& tx : block.vtx) {
                txs.push_back(tx->GetHash().GetHex());
            }
            break;

        case TxVerbosity::SHOW_DETAILS:
        case TxVerbosity::SHOW_DETAILS_AND_PREVOUT:
            CBlockUndo blockUndo;
            const bool is_not_pruned{WITH_LOCK(::cs_main, return !blockman.IsBlockPruned(blockindex))};
            bool have_undo{is_not_pruned && WITH_LOCK(::cs_main, return blockindex.nStatus & BLOCK_HAVE_UNDO)};
            if (have_undo && !blockman.ReadBlockUndo(blockUndo, blockindex)) {
                throw JSONRPCError(RPC_INTERNAL_ERROR, "Undo data expected but can't be read. This could be due to disk corruption or a conflict with a pruning event.");
            }
            for (size_t i = 0; i < block.vtx.size(); ++i) {
                const CTransactionRef& tx = block.vtx.at(i);
                // coinbase transaction (i.e. i == 0) doesn't have undo data
                const CTxUndo* txundo = (have_undo && i > 0) ? &blockUndo.vtxundo.at(i - 1) : nullptr;
                UniValue objTx(UniValue::VOBJ);
                TxToUniv(*tx, /*block_hash=*/uint256(), /*entry=*/objTx, /*include_hex=*/true, txundo, verbosity);
                txs.push_back(std::move(objTx));
            }
            break;
    }

    result.pushKV("tx", std::move(txs));

    return result;
}

static void PushChainTipStalenessFields(UniValue& obj, const node::ChainTipStaleness& stale)
{
    obj.pushKV("behind_best_header", stale.behind_best_header);
    obj.pushKV("is_stale", stale.is_stale);
    obj.pushKV("competing_heavier_header", stale.competing_heavier_header);
    obj.pushKV("header_extends_tip", stale.header_extends_tip);
    if (!stale.best_header_hash.IsNull() && stale.best_header_hash != stale.bestblockhash) {
        obj.pushKV("best_header_hash", stale.best_header_hash.GetHex());
    }
}

static void AppendChainStaleRpcWarning(UniValue& warnings, const bool is_stale)
{
    if (!is_stale) return;
    const std::string message{std::string{node::CHAIN_STALE_RPC_WARNING}};
    if (warnings.isArray()) {
        warnings.push_back(message);
        return;
    }
    if (warnings.isStr()) {
        std::string combined = warnings.get_str();
        if (!combined.empty()) combined += '\n';
        combined += message;
        warnings.setStr(std::move(combined));
        return;
    }
    warnings.setStr(message);
}

static void AppendRpcWarningMessage(UniValue& warnings, std::string_view message)
{
    const std::string text{message};
    if (warnings.isArray()) {
        warnings.push_back(text);
        return;
    }
    if (warnings.isStr()) {
        std::string combined = warnings.get_str();
        if (!combined.empty()) combined += '\n';
        combined += text;
        warnings.setStr(std::move(combined));
        return;
    }
    warnings.setStr(text);
}

static void PushBetterWorkTwinLocalCommitmentFields(
    UniValue& obj,
    const node::matmul_trusted::BetterWorkTwinLocalCommitment& state)
{
    obj.pushKV("better_work_twin_blocked_by_local_commitment", state.blocked);
    if (!state.blocked) return;
    UniValue detail{UniValue::VOBJ};
    detail.pushKV("fork_height", state.fork_height);
    detail.pushKV("local_committed_hash", state.local_committed_hash.GetHex());
    detail.pushKV("better_work_twin_hash", state.better_work_twin_hash.GetHex());
    detail.pushKV("better_work_height", state.better_work_height);
    obj.pushKV("better_work_twin_local_commitment", std::move(detail));
}

static RPCHelpMan getblockcount()
{
    return RPCHelpMan{"getblockcount",
                "Returns the height of the most-work fully-validated chain.\n"
                "The genesis block has height 0.\n"
                "The default numeric return is the connected-chain height only. It does not mean this node is current. If getblockchaininfo.is_stale is true, or getblockcount verbose=true reports is_stale, do not credit deposits from this view. Verbose mode adds fields without changing the default numeric return.\n",
                {
                    {"verbose", RPCArg::Type::BOOL, RPCArg::Default{false}, "If true, return an object with blocks, headers, behind_best_header, is_stale, and competing_heavier_header instead of the numeric height"},
                },
                {
                    RPCResult{"for verbose = false",
                RPCResult::Type::NUM, "", "The current connected-chain block count. Not a liveness signal; check is_stale before crediting deposits."},
                    RPCResult{"for verbose = true",
                RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::NUM, "blocks", "the height of the most-work fully-validated chain"},
                    {RPCResult::Type::NUM, "headers", "the current number of headers we have validated"},
                    {RPCResult::Type::STR_HEX, "bestblockhash", "the hash of the currently best connected block"},
                    {RPCResult::Type::NUM, "behind_best_header", "max(0, headers - blocks). Zero when the followed header is at or behind the connected tip"},
                    {RPCResult::Type::BOOL, "is_stale", "True when this node has a known-heavier competing header chain, or is more than 6 headers ahead of the connected tip. Do not credit deposits from this node's confirmations until false"},
                    {RPCResult::Type::BOOL, "competing_heavier_header", "True when m_best_header has more chainwork than the active tip and is not an ancestor/descendant of that tip"},
                    {RPCResult::Type::BOOL, "header_extends_tip", "True when the followed header chain descends from the connected tip (linear catch-up, not a competing fork)"},
                    {RPCResult::Type::STR_HEX, "best_header_hash", /*optional=*/true, "Hash of m_best_header when it differs from the connected tip"},
                }},
                },
                RPCExamples{
                    HelpExampleCli("getblockcount", "")
            + HelpExampleCli("getblockcount", "true")
            + HelpExampleRpc("getblockcount", "")
            + HelpExampleRpc("getblockcount", "true")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    EnsureNotDiscoveryRelay(chainman);
    const bool verbose{self.Arg<bool>("verbose")};
    LOCK(cs_main);
    const CBlockIndex* tip = chainman.ActiveChain().Tip();
    const int height = chainman.ActiveChain().Height();
    if (!verbose) {
        return height;
    }
    const auto stale = node::ComputeChainTipStaleness(tip, chainman.m_best_header);
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("blocks", height);
    obj.pushKV("headers", chainman.m_best_header ? chainman.m_best_header->nHeight : -1);
    obj.pushKV("bestblockhash", tip ? tip->GetBlockHash().GetHex() : uint256::ZERO.GetHex());
    PushChainTipStalenessFields(obj, stale);
    return obj;
},
    };
}

static RPCHelpMan getbestblockhash()
{
    return RPCHelpMan{"getbestblockhash",
                "\nReturns the hash of the best (tip) block in the most-work fully-validated chain.\n",
                {},
                RPCResult{
                    RPCResult::Type::STR_HEX, "", "the block hash, hex-encoded"},
                RPCExamples{
                    HelpExampleCli("getbestblockhash", "")
            + HelpExampleRpc("getbestblockhash", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    EnsureNotDiscoveryRelay(chainman);
    LOCK(cs_main);
    return chainman.ActiveChain().Tip()->GetBlockHash().GetHex();
},
    };
}

static RPCHelpMan waitfornewblock()
{
    return RPCHelpMan{"waitfornewblock",
                "\nWaits for any new block and returns useful info about it.\n"
                "\nReturns the current block on timeout or exit.\n"
                "\nMake sure to use no RPC timeout (btx-cli -rpcclienttimeout=0)",
                {
                    {"timeout", RPCArg::Type::NUM, RPCArg::Default{0}, "Time in milliseconds to wait for a response. 0 indicates no timeout."},
                    {"current_tip", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "Method waits for the chain tip to differ from this."},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR_HEX, "hash", "The blockhash"},
                        {RPCResult::Type::NUM, "height", "Block height"},
                    }},
                RPCExamples{
                    HelpExampleCli("waitfornewblock", "1000")
            + HelpExampleRpc("waitfornewblock", "1000")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    int timeout = 0;
    if (!request.params[0].isNull())
        timeout = request.params[0].getInt<int>();
    if (timeout < 0) throw JSONRPCError(RPC_MISC_ERROR, "Negative timeout");

    NodeContext& node = EnsureAnyNodeContext(request.context);
    Mining& miner = EnsureMining(node);

    // If the caller provided a current_tip value, pass it to waitTipChanged().
    //
    // If the caller did not provide a current tip hash, call getTip() to get
    // one and wait for the tip to be different from this value. This mode is
    // less reliable because if the tip changed between waitfornewblock calls,
    // it will need to change a second time before this call returns.
    auto block{CHECK_NONFATAL(miner.getTip()).value()};

    uint256 tip_hash{request.params[1].isNull()
        ? block.hash
        : ParseHashV(request.params[1], "current_tip")};

    // If the user provided an invalid current_tip then this call immediately
    // returns the current tip.
    std::optional<BlockRef> new_block = timeout ? miner.waitTipChanged(tip_hash, std::chrono::milliseconds(timeout)) :
                                              miner.waitTipChanged(tip_hash);

    // Return current block upon shutdown
    if (new_block) block = *new_block;

    UniValue ret(UniValue::VOBJ);
    ret.pushKV("hash", block.hash.GetHex());
    ret.pushKV("height", block.height);
    return ret;
},
    };
}

static RPCHelpMan waitforblock()
{
    return RPCHelpMan{"waitforblock",
                "\nWaits for a specific new block and returns useful info about it.\n"
                "\nReturns the current block on timeout or exit.\n"
                "\nMake sure to use no RPC timeout (btx-cli -rpcclienttimeout=0)",
                {
                    {"blockhash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "Block hash to wait for."},
                    {"timeout", RPCArg::Type::NUM, RPCArg::Default{0}, "Time in milliseconds to wait for a response. 0 indicates no timeout."},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR_HEX, "hash", "The blockhash"},
                        {RPCResult::Type::NUM, "height", "Block height"},
                    }},
                RPCExamples{
                    HelpExampleCli("waitforblock", "\"0000000000079f8ef3d2c688c244eb7a4570b24c9ed7b4a8c619eb02596f8862\" 1000")
            + HelpExampleRpc("waitforblock", "\"0000000000079f8ef3d2c688c244eb7a4570b24c9ed7b4a8c619eb02596f8862\", 1000")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    int timeout = 0;

    uint256 hash(ParseHashV(request.params[0], "blockhash"));

    if (!request.params[1].isNull())
        timeout = request.params[1].getInt<int>();
    if (timeout < 0) throw JSONRPCError(RPC_MISC_ERROR, "Negative timeout");

    NodeContext& node = EnsureAnyNodeContext(request.context);
    Mining& miner = EnsureMining(node);

    auto block{CHECK_NONFATAL(miner.getTip()).value()};
    const auto deadline{std::chrono::steady_clock::now() + 1ms * timeout};
    while (block.hash != hash) {
        std::optional<BlockRef> new_block;
        if (timeout) {
            auto now{std::chrono::steady_clock::now()};
            if (now >= deadline) break;
            const MillisecondsDouble remaining{deadline - now};
            new_block = miner.waitTipChanged(block.hash, remaining);
        } else {
            new_block = miner.waitTipChanged(block.hash);
        }
        // Return current block upon shutdown
        if (!new_block) break;
        block = *new_block;
    }

    UniValue ret(UniValue::VOBJ);
    ret.pushKV("hash", block.hash.GetHex());
    ret.pushKV("height", block.height);
    return ret;
},
    };
}

static RPCHelpMan waitforblockheight()
{
    return RPCHelpMan{"waitforblockheight",
                "\nWaits for (at least) block height and returns the height and hash\n"
                "of the current tip.\n"
                "\nReturns the current block on timeout or exit.\n"
                "\nMake sure to use no RPC timeout (btx-cli -rpcclienttimeout=0)",
                {
                    {"height", RPCArg::Type::NUM, RPCArg::Optional::NO, "Block height to wait for."},
                    {"timeout", RPCArg::Type::NUM, RPCArg::Default{0}, "Time in milliseconds to wait for a response. 0 indicates no timeout."},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR_HEX, "hash", "The blockhash"},
                        {RPCResult::Type::NUM, "height", "Block height"},
                    }},
                RPCExamples{
                    HelpExampleCli("waitforblockheight", "100 1000")
            + HelpExampleRpc("waitforblockheight", "100, 1000")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    int timeout = 0;

    int height = request.params[0].getInt<int>();

    if (!request.params[1].isNull())
        timeout = request.params[1].getInt<int>();
    if (timeout < 0) throw JSONRPCError(RPC_MISC_ERROR, "Negative timeout");

    NodeContext& node = EnsureAnyNodeContext(request.context);
    Mining& miner = EnsureMining(node);

    auto block{CHECK_NONFATAL(miner.getTip()).value()};
    const auto deadline{std::chrono::steady_clock::now() + 1ms * timeout};

    while (block.height < height) {
        std::optional<BlockRef> new_block;
        if (timeout) {
            auto now{std::chrono::steady_clock::now()};
            if (now >= deadline) break;
            const MillisecondsDouble remaining{deadline - now};
            new_block = miner.waitTipChanged(block.hash, remaining);
        } else {
            new_block = miner.waitTipChanged(block.hash);
        }
        // Return current block on shutdown
        if (!new_block) break;
        block = *new_block;
    }

    UniValue ret(UniValue::VOBJ);
    ret.pushKV("hash", block.hash.GetHex());
    ret.pushKV("height", block.height);
    return ret;
},
    };
}

static RPCHelpMan syncwithvalidationinterfacequeue()
{
    return RPCHelpMan{"syncwithvalidationinterfacequeue",
                "\nWaits for the validation interface queue to catch up on everything that was there when we entered this function.\n",
                {},
                RPCResult{RPCResult::Type::NONE, "", ""},
                RPCExamples{
                    HelpExampleCli("syncwithvalidationinterfacequeue","")
            + HelpExampleRpc("syncwithvalidationinterfacequeue","")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    NodeContext& node = EnsureAnyNodeContext(request.context);
    CHECK_NONFATAL(node.validation_signals)->SyncWithValidationInterfaceQueue();
    return UniValue::VNULL;
},
    };
}

static RPCHelpMan getdifficulty()
{
    return RPCHelpMan{"getdifficulty",
                "\nReturns the proof-of-work difficulty as a multiple of the minimum difficulty.\n",
                {},
                RPCResult{
                    RPCResult::Type::NUM, "", "the proof-of-work difficulty as a multiple of the minimum difficulty."},
                RPCExamples{
                    HelpExampleCli("getdifficulty", "")
            + HelpExampleRpc("getdifficulty", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    LOCK(cs_main);
    return GetDifficulty(*CHECK_NONFATAL(chainman.ActiveChain().Tip()));
},
    };
}

static RPCHelpMan getblockfrompeer()
{
    return RPCHelpMan{
        "getblockfrompeer",
        "Attempt to fetch block from a given peer.\n\n"
        "The block will not have any undo data which can limit the usage of the block data in a context where the undo data is needed.\n"
        "Subsequent calls for the same block may cause the response from the previous peer to be ignored.\n"
        "Peers generally ignore requests for a stale block that they never fully verified, or one that is more than a month old.\n"
        "When a peer does not respond with a block, we will disconnect.\n"
        "Note: The block could be re-pruned as soon as it is received.\n\n"
        "Returns an empty JSON object if the request was successfully scheduled.",
        {
            {"blockhash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The block hash to try to fetch"},
            {"peer_id|nodeid", RPCArg::Type::NUM, RPCArg::Optional::NO, "The peer to fetch it from (see getpeerinfo for peer IDs)"},
        },
        RPCResult{RPCResult::Type::OBJ, "", /*optional=*/false, "", {}},
        RPCExamples{
            HelpExampleCli("getblockfrompeer", "\"00000000c937983704a73af28acdec37b049d214adbda81d7e2a3dd146f6ed09\" 0")
            + HelpExampleRpc("getblockfrompeer", "\"00000000c937983704a73af28acdec37b049d214adbda81d7e2a3dd146f6ed09\" 0")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const NodeContext& node = EnsureAnyNodeContext(request.context);
    ChainstateManager& chainman = EnsureChainman(node);
    EnsureNotDiscoveryRelay(chainman);
    PeerManager& peerman = EnsurePeerman(node);

    const uint256& block_hash{ParseHashV(request.params[0], "blockhash")};
    const NodeId peer_id{request.params[1].getInt<int64_t>()};

    const CBlockIndex* const index = WITH_LOCK(cs_main, return chainman.m_blockman.LookupBlockIndex(block_hash););

#if 0
    // Fetching blocks before the node has syncing past their height can prevent block files from
    // being pruned, so we avoid it if the node is in prune mode.
    if (chainman.m_blockman.IsPruneMode() && index->nHeight > WITH_LOCK(chainman.GetMutex(), return chainman.ActiveTip()->nHeight)) {
        throw JSONRPCError(RPC_MISC_ERROR, "In prune mode, only blocks that the node has already synced previously can be fetched from a peer");
    }
#endif

    const bool block_has_data = index && WITH_LOCK(::cs_main, return index->nStatus & BLOCK_HAVE_DATA);
    if (block_has_data) {
        throw JSONRPCError(RPC_MISC_ERROR, "Block already downloaded");
    }

    if (const auto err{peerman.FetchBlock(peer_id, block_hash, index)}) {
        throw JSONRPCError(RPC_MISC_ERROR, err.value());
    }
    return UniValue::VOBJ;
},
    };
}

static RPCHelpMan getblockhash()
{
    return RPCHelpMan{"getblockhash",
                "\nReturns hash of block in best-block-chain at height provided.\n",
                {
                    {"height", RPCArg::Type::NUM, RPCArg::Optional::NO, "The height index"},
                },
                RPCResult{
                    RPCResult::Type::STR_HEX, "", "The block hash"},
                RPCExamples{
                    HelpExampleCli("getblockhash", "1000")
            + HelpExampleRpc("getblockhash", "1000")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    LOCK(cs_main);
    const CChain& active_chain = chainman.ActiveChain();

    int nHeight = request.params[0].getInt<int>();
    if (nHeight < 0 || nHeight > active_chain.Height())
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Block height out of range");

    const CBlockIndex* pblockindex = active_chain[nHeight];
    return pblockindex->GetBlockHash().GetHex();
},
    };
}

#ifdef ENABLE_WALLET
bool FindScriptPubKey(std::atomic<int>& scan_progress, const std::atomic<bool>& should_abort, int64_t& count, CCoinsViewCursor* cursor, const std::set<CScript>& needles, std::map<COutPoint, Coin>& out_results, std::function<void()>& interruption_point);

static constexpr auto SWEEPPRIVKEYS_DISABLED_ERROR =
    "BTX PQ policy: sweepprivkeys is disabled (legacy ECDSA); use wallet P2MR descriptors";

static RPCHelpMan sweepprivkeys()
{
    return RPCHelpMan{"sweepprivkeys",
        "Sends BTX controlled by private key to specified destinations.\n"
        "Disabled on BTX by post-quantum policy. Use wallet P2MR descriptors.\n",
        {
            {"options", RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Optional::NO, "",
                {
                    {"privkeys", RPCArg::Type::ARR, RPCArg::Optional::NO, "An array of WIF private key(s)",
                        {
                            {"privkey", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, ""},
                        },
                        },

                    {"label", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Label for received BTX"},
                },
                RPCArgOptions{.oneline_description="options"}},
        },
        RPCResult{RPCResult::Type::STR_HEX, "", "The transaction id."},
        RPCExamples{""},
        [&](const RPCHelpMan&, const JSONRPCRequest&) -> UniValue
{
    throw JSONRPCError(RPC_INVALID_PARAMETER, SWEEPPRIVKEYS_DISABLED_ERROR);
},
    };
}
#endif // ENABLE_WALLET

static RPCHelpMan getblockheader()
{
    return RPCHelpMan{"getblockheader",
                "\nIf verbose is false, returns a string that is serialized, hex-encoded data for blockheader 'hash'.\n"
                "If verbose is true, returns an Object with information about blockheader <hash>.\n"
                "\nVerbose mode never requires the block body: MatMul/KAWPOW PoW fields are read from\n"
                "the block index (populated from the header). On a headers-only entry, nTx is omitted\n"
                "because the transaction count is unknown until the body arrives; do not treat a\n"
                "missing nTx as zero transactions.\n",
                {
                    {"blockhash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The block hash"},
                    {"verbose", RPCArg::Type::BOOL, RPCArg::Default{true}, "true for a json object, false for the hex-encoded data"},
                },
                {
                    RPCResult{"for verbose = true",
                        RPCResult::Type::OBJ, "", "",
                        {
                            {RPCResult::Type::STR_HEX, "hash", "the block hash (same as provided)"},
                            {RPCResult::Type::NUM, "confirmations", "The number of confirmations, or -1 if the block is not on the main chain"},
                            {RPCResult::Type::NUM, "height", "The block height or index"},
                            {RPCResult::Type::NUM, "version", "The block version"},
                            {RPCResult::Type::STR_HEX, "versionHex", "The block version formatted in hexadecimal"},
                            {RPCResult::Type::STR_HEX, "merkleroot", "The merkle root"},
                            {RPCResult::Type::NUM_TIME, "time", "The block time expressed in " + UNIX_EPOCH_TIME},
                            {RPCResult::Type::NUM_TIME, "mediantime", "The median block time expressed in " + UNIX_EPOCH_TIME},
                            {RPCResult::Type::NUM, "nonce", "The nonce"},
                            {RPCResult::Type::STR_HEX, "nonce64", /*optional=*/true, "The 64-bit BTX nonce"},
                            {RPCResult::Type::STR_HEX, "mixhash", /*optional=*/true, "The KAWPOW mix hash"},
                            {RPCResult::Type::STR_HEX, "matmul_digest", /*optional=*/true, "The MatMul transcript digest"},
                            {RPCResult::Type::NUM, "matmul_dim", /*optional=*/true, "The MatMul matrix dimension (n)"},
                            {RPCResult::Type::STR_HEX, "seed_a", /*optional=*/true, "The MatMul matrix seed A"},
                            {RPCResult::Type::STR_HEX, "seed_b", /*optional=*/true, "The MatMul matrix seed B"},
                            {RPCResult::Type::STR_HEX, "bits", "nBits: compact representation of the block difficulty target"},
                            {RPCResult::Type::STR_HEX, "target", "The difficulty target"},
                            {RPCResult::Type::NUM, "difficulty", "The difficulty"},
                            {RPCResult::Type::STR_HEX, "chainwork", "Expected number of hashes required to produce the current chain"},
                            {RPCResult::Type::NUM, "nTx", /*optional=*/true, "Transaction count when the block body is available; omitted for headers-only entries"},
                            {RPCResult::Type::STR_HEX, "previousblockhash", /*optional=*/true, "The hash of the previous block (if available)"},
                            {RPCResult::Type::STR_HEX, "nextblockhash", /*optional=*/true, "The hash of the next block (if available)"},
                        }},
                    RPCResult{"for verbose=false",
                        RPCResult::Type::STR_HEX, "", "A string that is serialized, hex-encoded data for block 'hash'"},
                },
                RPCExamples{
                    HelpExampleCli("getblockheader", "\"00000000c937983704a73af28acdec37b049d214adbda81d7e2a3dd146f6ed09\"")
            + HelpExampleRpc("getblockheader", "\"00000000c937983704a73af28acdec37b049d214adbda81d7e2a3dd146f6ed09\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    uint256 hash(ParseHashV(request.params[0], "hash"));

    bool fVerbose = true;
    if (!request.params[1].isNull())
        fVerbose = request.params[1].get_bool();

    const CBlockIndex* pblockindex;
    const CBlockIndex* tip;
    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    {
        LOCK(cs_main);
        pblockindex = chainman.m_blockman.LookupBlockIndex(hash);
        tip = chainman.ActiveChain().Tip();
    }

    if (!pblockindex) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
    }

    if (!fVerbose)
    {
        DataStream ssBlock{};
        ssBlock << pblockindex->GetBlockHeader();
        std::string strHex = HexStr(ssBlock);
        return strHex;
    }

    // Header fields live on CBlockIndex / GetBlockHeader(). Do NOT require block
    // body data here — that made headers-only tips undiagnosable via RPC
    // ("Block not available") and forced blind peer-rotation watchdogs.
    // Upstream Bitcoin Core returns the header whenever the index entry exists;
    // only getblock should demand BLOCK_HAVE_DATA.
    UniValue result = blockheaderToJSON(*tip, *pblockindex, chainman.GetConsensus().powLimit);
    if (chainman.GetConsensus().fKAWPOW || chainman.GetConsensus().fMatMulPOW) {
        // nonce64 is already emitted by blockheaderToJSON from the index.
        if (chainman.GetConsensus().fKAWPOW) {
            result.pushKV("mixhash", pblockindex->mix_hash.GetHex());
        }
        if (chainman.GetConsensus().fMatMulPOW) {
            result.pushKV("matmul_digest", pblockindex->matmul_digest.GetHex());
            result.pushKV("matmul_dim", static_cast<uint64_t>(pblockindex->matmul_dim));
            result.pushKV("seed_a", pblockindex->seed_a.GetHex());
            result.pushKV("seed_b", pblockindex->seed_b.GetHex());
        }
    }
    return result;
},
    };
}

void CheckBlockDataAvailability(BlockManager& blockman, const CBlockIndex& blockindex, bool check_for_undo)
{
    AssertLockHeld(cs_main);
    uint32_t flag = check_for_undo ? BLOCK_HAVE_UNDO : BLOCK_HAVE_DATA;
    if (!(blockindex.nStatus & flag)) {
        if (blockman.IsBlockPruned(blockindex)) {
            throw JSONRPCError(RPC_MISC_ERROR, strprintf("%s not available (pruned data)", check_for_undo ? "Undo data" : "Block"));
        }
        if (check_for_undo) {
            throw JSONRPCError(RPC_MISC_ERROR, "Undo data not available");
        }
        throw JSONRPCError(RPC_MISC_ERROR, "Block not available (not fully downloaded)");
    }
}

static CBlock GetBlockChecked(BlockManager& blockman, const CBlockIndex& blockindex)
{
    CBlock block;
    {
        LOCK(cs_main);
        CheckBlockDataAvailability(blockman, blockindex, /*check_for_undo=*/false);
    }

    if (!blockman.ReadBlock(block, blockindex)) {
        // Block not found on disk. This shouldn't normally happen unless the block was
        // pruned right after we released the lock above.
        throw JSONRPCError(RPC_MISC_ERROR, "Block not found on disk");
    }

    return block;
}

static std::vector<uint8_t> GetRawBlockChecked(BlockManager& blockman, const CBlockIndex& blockindex)
{
    std::vector<uint8_t> data{};
    FlatFilePos pos{};
    {
        LOCK(cs_main);
        CheckBlockDataAvailability(blockman, blockindex, /*check_for_undo=*/false);
        pos = blockindex.GetBlockPos();
    }

    if (!blockman.ReadRawBlock(data, pos)) {
        // Block not found on disk. This shouldn't normally happen unless the block was
        // pruned right after we released the lock above.
        throw JSONRPCError(RPC_MISC_ERROR, "Block not found on disk");
    }

    return data;
}

static CBlockUndo GetUndoChecked(BlockManager& blockman, const CBlockIndex& blockindex)
{
    CBlockUndo blockUndo;

    // The Genesis block does not have undo data
    if (blockindex.nHeight == 0) return blockUndo;

    {
        LOCK(cs_main);
        CheckBlockDataAvailability(blockman, blockindex, /*check_for_undo=*/true);
    }

    if (!blockman.ReadBlockUndo(blockUndo, blockindex)) {
        throw JSONRPCError(RPC_MISC_ERROR, "Can't read undo data from disk");
    }

    return blockUndo;
}

const RPCResult& GetBlockVin()
{
    static const RPCResult getblock_vin{
    RPCResult::Type::ARR, "vin", "",
    {
        {RPCResult::Type::OBJ, "", "",
        {
            {RPCResult::Type::ELISION, "", "The same output as verbosity = 2"},
            {RPCResult::Type::OBJ, "prevout", "(Only if undo information is available)",
            {
                {RPCResult::Type::BOOL, "generated", "Coinbase or not"},
                {RPCResult::Type::NUM, "height", "The height of the prevout"},
                {RPCResult::Type::STR_AMOUNT, "value", "The value in " + CURRENCY_UNIT},
                {RPCResult::Type::OBJ, "scriptPubKey", "",
                {
                    {RPCResult::Type::STR, "asm", "Disassembly of the output script"},
                    {RPCResult::Type::STR, "desc", "Inferred descriptor for the output"},
                    {RPCResult::Type::STR_HEX, "hex", "The raw output script bytes, hex-encoded"},
                    {RPCResult::Type::STR, "address", /*optional=*/true, "The BTX address (only if a well-defined address exists)"},
                    {RPCResult::Type::STR, "type", "The type (one of: " + GetAllOutputTypes() + ")"},
                }},
            }},
        }},
    }
    };
    return getblock_vin;
}

static RPCHelpMan getblock()
{
    return RPCHelpMan{"getblock",
                "\nIf verbosity is 0, returns a string that is serialized, hex-encoded data for block 'hash'.\n"
                "If verbosity is 1, returns an Object with information about block <hash>.\n"
                "If verbosity is 2, returns an Object with information about block <hash> and information about each transaction.\n"
                "If verbosity is 3, returns an Object with information about block <hash> and information about each transaction, including prevout information for inputs (only for unpruned blocks in the current best chain).\n",
                {
                    {"blockhash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The block hash"},
                    {"verbosity|verbose", RPCArg::Type::NUM, RPCArg::Default{1}, "0 for hex-encoded data, 1 for a JSON object, 2 for JSON object with transaction data, and 3 for JSON object with transaction data including prevout information for inputs",
                     RPCArgOptions{.skip_type_check = true}},
                },
                {
                    RPCResult{"for verbosity = 0",
                RPCResult::Type::STR_HEX, "", "A string that is serialized, hex-encoded data for block 'hash'"},
                    RPCResult{"for verbosity = 1",
                RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::STR_HEX, "hash", "the block hash (same as provided)"},
                    {RPCResult::Type::NUM, "confirmations", "The number of confirmations, or -1 if the block is not on the main chain"},
                    {RPCResult::Type::NUM, "size", "The block size"},
                    {RPCResult::Type::NUM, "strippedsize", "The block size excluding witness data"},
                    {RPCResult::Type::NUM, "weight", "The block weight as defined in BIP 141"},
                    {RPCResult::Type::NUM, "height", "The block height or index"},
                    {RPCResult::Type::NUM, "version", "The block version"},
                    {RPCResult::Type::STR_HEX, "versionHex", "The block version formatted in hexadecimal"},
                    {RPCResult::Type::STR_HEX, "merkleroot", "The merkle root"},
                    {RPCResult::Type::ARR, "tx", "The transaction ids",
                        {{RPCResult::Type::STR_HEX, "", "The transaction id"}}},
                    {RPCResult::Type::NUM_TIME, "time",       "The block time expressed in " + UNIX_EPOCH_TIME},
                    {RPCResult::Type::NUM_TIME, "mediantime", "The median block time expressed in " + UNIX_EPOCH_TIME},
                    {RPCResult::Type::NUM, "nonce", "The nonce"},
                    {RPCResult::Type::STR_HEX, "nonce64", /*optional=*/true, "The 64-bit BTX nonce"},
                    {RPCResult::Type::STR_HEX, "mixhash", /*optional=*/true, "The KAWPOW mix hash"},
                    {RPCResult::Type::STR_HEX, "matmul_digest", /*optional=*/true, "The MatMul transcript digest"},
                    {RPCResult::Type::NUM, "matmul_dim", /*optional=*/true, "The MatMul matrix dimension (n)"},
                    {RPCResult::Type::STR_HEX, "seed_a", /*optional=*/true, "The MatMul matrix seed A"},
                    {RPCResult::Type::STR_HEX, "seed_b", /*optional=*/true, "The MatMul matrix seed B"},
                    {RPCResult::Type::STR_HEX, "bits", "nBits: compact representation of the block difficulty target"},
                    {RPCResult::Type::STR_HEX, "target", "The difficulty target"},
                    {RPCResult::Type::NUM, "difficulty", "The difficulty"},
                    {RPCResult::Type::STR_HEX, "chainwork", "Expected number of hashes required to produce the chain up to this block (in hex)"},
                    {RPCResult::Type::NUM, "nTx", "The number of transactions in the block"},
                    {RPCResult::Type::STR_HEX, "previousblockhash", /*optional=*/true, "The hash of the previous block (if available)"},
                    {RPCResult::Type::STR_HEX, "nextblockhash", /*optional=*/true, "The hash of the next block (if available)"},
                }},
                    RPCResult{"for verbosity = 2",
                RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::ELISION, "", "Same output as verbosity = 1"},
                    {RPCResult::Type::ARR, "tx", "",
                    {
                        {RPCResult::Type::OBJ, "", "",
                        {
                            {RPCResult::Type::ELISION, "", "The transactions in the format of the getrawtransaction RPC. Different from verbosity = 1 \"tx\" result"},
                            {RPCResult::Type::NUM, "fee", "The transaction fee in " + CURRENCY_UNIT + ", omitted if block undo data is not available"},
                        }},
                    }},
                }},
                    RPCResult{"for verbosity = 3",
                RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::ELISION, "", "Same output as verbosity = 2"},
                    {RPCResult::Type::ARR, "tx", "",
                    {
                        {RPCResult::Type::OBJ, "", "",
                        {
                            GetBlockVin(),
                        }},
                    }},
                }},
        },
                RPCExamples{
                    HelpExampleCli("getblock", "\"00000000c937983704a73af28acdec37b049d214adbda81d7e2a3dd146f6ed09\"")
            + HelpExampleRpc("getblock", "\"00000000c937983704a73af28acdec37b049d214adbda81d7e2a3dd146f6ed09\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    uint256 hash(ParseHashV(request.params[0], "blockhash"));

    int verbosity{ParseVerbosity(request.params[1], /*default_verbosity=*/1, /*allow_bool=*/true)};

    const CBlockIndex* pblockindex;
    const CBlockIndex* tip;
    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    {
        LOCK(cs_main);
        pblockindex = chainman.m_blockman.LookupBlockIndex(hash);
        tip = chainman.ActiveChain().Tip();

        if (!pblockindex) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
        }
    }

    const std::vector<uint8_t> block_data{GetRawBlockChecked(chainman.m_blockman, *pblockindex)};

    if (verbosity <= 0) {
        return HexStr(block_data);
    }

    DataStream block_stream{block_data};
    CBlock block{};
    block_stream >> TX_WITH_WITNESS(block);

    TxVerbosity tx_verbosity;
    if (verbosity == 1) {
        tx_verbosity = TxVerbosity::SHOW_TXID;
    } else if (verbosity == 2) {
        tx_verbosity = TxVerbosity::SHOW_DETAILS;
    } else {
        tx_verbosity = TxVerbosity::SHOW_DETAILS_AND_PREVOUT;
    }

    return blockToJSON(chainman.m_blockman, block, *tip, *pblockindex, tx_verbosity, chainman.GetConsensus().powLimit);
},
    };
}

//! Return height of highest block that has been pruned, or std::nullopt if no blocks have been pruned
std::optional<int> GetPruneHeight(const BlockManager& blockman, const CChain& chain) {
    AssertLockHeld(::cs_main);

    // Search for the last block missing block data or undo data. Don't let the
    // search consider the genesis block, because the genesis block does not
    // have undo data, but should not be considered pruned.
    const CBlockIndex* first_block{chain[1]};
    const CBlockIndex* chain_tip{chain.Tip()};

    // If there are no blocks after the genesis block, or no blocks at all, nothing is pruned.
    if (!first_block || !chain_tip) return std::nullopt;

    // If the chain tip is pruned, everything is pruned.
    if (!((chain_tip->nStatus & BLOCK_HAVE_MASK) == BLOCK_HAVE_MASK)) return chain_tip->nHeight;

    const auto& first_unpruned{*CHECK_NONFATAL(blockman.GetFirstBlock(*chain_tip, /*status_mask=*/BLOCK_HAVE_MASK, first_block))};
    if (&first_unpruned == first_block) {
        // All blocks between first_block and chain_tip have data, so nothing is pruned.
        return std::nullopt;
    }

    // Block before the first unpruned block is the last pruned block.
    return CHECK_NONFATAL(first_unpruned.pprev)->nHeight;
}

static RPCHelpMan listprunelocks()
{
    return RPCHelpMan{"listprunelocks",
        "\nReturns a list of pruning locks.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::ARR, "prune_locks", "",
                {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "id", "A unique identifier for the lock"},
                        {RPCResult::Type::STR, "desc", "A description of the lock's purpose"},
                        {RPCResult::Type::ARR_FIXED, "height", "Range of blocks prevented from being pruned",
                        {
                            {RPCResult::Type::NUM, "height_first", "Height of first block that may not be pruned"},
                            {RPCResult::Type::NUM, "height_last", "Height of last block that may not be pruned (omitted if unbounded)"},
                        }},
                        {RPCResult::Type::BOOL, "temporary", "Indicates the lock will not remain after a restart of the node"},
                    }},
                }},
            }
        },
        RPCExamples{
            HelpExampleCli("listprunelocks", "")
          + HelpExampleRpc("listprunelocks", "")
        },
    [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    NodeContext& node = EnsureAnyNodeContext(request.context);
    ChainstateManager& chainman = EnsureChainman(node);
    Chainstate& active_chainstate = chainman.ActiveChainstate();

    UniValue locks_uv(UniValue::VARR);
    {
        LOCK(::cs_main);
        BlockManager * const blockman = &active_chainstate.m_blockman;
        for (const auto& prune_lock : blockman->m_prune_locks) {
            UniValue prune_lock_uv(UniValue::VOBJ);
            const auto& lock_info = prune_lock.second;
            prune_lock_uv.pushKV("id", prune_lock.first);
            prune_lock_uv.pushKV("desc", lock_info.desc);
            UniValue heights_uv(UniValue::VARR);
            heights_uv.push_back(lock_info.height_first);
            if (lock_info.height_last < std::numeric_limits<uint64_t>::max()) {
                heights_uv.push_back(lock_info.height_last);
            }
            prune_lock_uv.pushKV("height", heights_uv);
            prune_lock_uv.pushKV("temporary", lock_info.temporary);
            locks_uv.push_back(prune_lock_uv);
        }
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("prune_locks", locks_uv);
    return result;
},
    };
}

static RPCHelpMan setprunelock()
{
    return RPCHelpMan{"setprunelock",
        "\nManipulate pruning locks.\n",
        {
            {"id", RPCArg::Type::STR, RPCArg::Optional::NO, "The unique id of the manipulated prune lock (or \"*\" if deleting all)"},
            {"lock_info", RPCArg::Type::OBJ, RPCArg::Optional::NO, "An object describing the desired lock",
                {
                    {"desc", RPCArg::Type::STR, RPCArg::Optional::NO, "Description of the lock"},
                    {"height", RPCArg::Type::RANGE, RPCArg::DefaultHint("deletes the lock"), "The range of block heights to prevent pruning"},
                    {"sync", RPCArg::Type::BOOL, RPCArg::Default(false), "If true, success indicates the lock change was stored to disk (if non-temporary). If false, it is possible for a subsequent node crash to lose the lock."},
                    {"temporary", RPCArg::Type::BOOL, RPCArg::Default(false), "If true, the lock will not persist across node restart."},
                },
            },
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::BOOL, "success", "Whether the change was successful"},
            }},
        RPCExamples{
            HelpExampleCli("setprunelock", "\"test\" \"{\\\"desc\\\": \\\"Just a test\\\", \\\"height\\\": [0,100]}\"")
          + HelpExampleCli("setprunelock", "\"test-2\" \"{\\\"desc\\\": \\\"Second RPC-created prunelock test\\\", \\\"height\\\": [100]}\"")
          + HelpExampleRpc("setprunelock", "\"test\", {\"desc\": \"Just a test\", \"height\": [0,100]}")
        },
    [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    NodeContext& node = EnsureAnyNodeContext(request.context);
    ChainstateManager& chainman = EnsureChainman(node);
    Chainstate& active_chainstate = chainman.ActiveChainstate();

    const auto& lock_info_json = request.params[1];
    RPCTypeCheckObj(lock_info_json,
        {
            {"desc", UniValueType(UniValue::VSTR)},
            {"height", UniValueType()}, // will be checked below
            {"sync", UniValueType(UniValue::VBOOL)},
            {"temporary", UniValueType(UniValue::VBOOL)},
        },
        /*fAllowNull=*/ true, /*fStrict=*/ true);

    const auto& lockid = request.params[0].get_str();

    node::PruneLockInfo lock_info;

    auto height_param = lock_info_json["height"];
    if (!height_param.isArray()) {
        UniValue new_height_param(UniValue::VARR);
        new_height_param.push_back(std::move(height_param));
        height_param = std::move(new_height_param);
    }
    bool success;
    if (height_param[0].isNull() && height_param[1].isNull()) {
        // Delete
        LOCK(::cs_main);
        BlockManager * const blockman = &active_chainstate.m_blockman;
        if (lockid == "*") {
            // Delete all
            success = true;
            std::vector<std::string> all_ids;
            all_ids.reserve(blockman->m_prune_locks.size());
            for (const auto& prune_lock : blockman->m_prune_locks) {
                all_ids.push_back(prune_lock.first);
            }
            for (auto& lockid : all_ids) {
                success |= blockman->DeletePruneLock(lockid);
            }
        } else {
            success = blockman->PruneLockExists(lockid) && blockman->DeletePruneLock(lockid);
        }
    } else {
        if (lockid == "*") throw JSONRPCError(RPC_INVALID_PARAMETER, "id \"*\" only makes sense when deleting");
        if (!height_param[0].isNum()) throw JSONRPCError(RPC_TYPE_ERROR, "Invalid start height");
        lock_info.height_first = height_param[0].getInt<uint64_t>();
        if (!height_param[1].isNull()) {
            if (!height_param[1].isNum()) throw JSONRPCError(RPC_TYPE_ERROR, "Invalid end height");
            lock_info.height_last = height_param[1].getInt<uint64_t>();
        }
        lock_info.desc = lock_info_json["desc"].get_str();
        if (lock_info_json["temporary"].isNull()) {
            lock_info.temporary = false;
        } else {
            lock_info.temporary = lock_info_json["temporary"].get_bool();
        }
        bool sync = false;
        if (!lock_info_json["sync"].isNull()) {
            sync = lock_info_json["sync"].get_bool();
        }
        LOCK(::cs_main);
        BlockManager * const blockman = &active_chainstate.m_blockman;
        success = blockman->UpdatePruneLock(lockid, lock_info, sync);
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("success", success);
    return result;
},
    };
}

static RPCHelpMan pruneblockchain()
{
    return RPCHelpMan{"pruneblockchain",
                "Attempts to delete block and undo data up to a specified height or timestamp, if eligible for pruning.\n"
                "Requires `-prune` to be enabled at startup. While pruned data may be re-fetched in some cases (e.g., via `getblockfrompeer`), local deletion is irreversible.\n",
                {
                    {"height", RPCArg::Type::NUM, RPCArg::Optional::NO, "The block height to prune up to. May be set to a discrete height, or to a " + UNIX_EPOCH_TIME + "\n"
            "                  to prune blocks whose block time is at least 2 hours older than the provided timestamp."},
                },
                RPCResult{
                    RPCResult::Type::NUM, "", "Height of the last block pruned"},
                RPCExamples{
                    HelpExampleCli("pruneblockchain", "1000")
            + HelpExampleRpc("pruneblockchain", "1000")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    if (!chainman.m_blockman.IsPruneMode()) {
        throw JSONRPCError(RPC_MISC_ERROR, "Cannot prune blocks because node is not in prune mode.");
    }

    LOCK(cs_main);
    Chainstate& active_chainstate = chainman.ActiveChainstate();
    CChain& active_chain = active_chainstate.m_chain;

    int heightParam = request.params[0].getInt<int>();
    if (heightParam < 0) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Negative block height.");
    }
    if (heightParam == 0) {
        // Nothing to do here
        return uint64_t(0);
    }

    // Height value more than a billion is too high to be a block height, and
    // too low to be a block time (corresponds to timestamp from Sep 2001).
    if (heightParam > 1000000000) {
        // Add a 2 hour buffer to include blocks which might have had old timestamps
        const CBlockIndex* pindex = active_chain.FindEarliestAtLeast(heightParam - TIMESTAMP_WINDOW, 0);
        if (!pindex) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Could not find block with at least the specified timestamp.");
        }
        heightParam = pindex->nHeight;
    }

    unsigned int height = (unsigned int) heightParam;
    unsigned int chainHeight = (unsigned int) active_chain.Height();
    if (chainHeight < chainman.GetParams().PruneAfterHeight()) {
        throw JSONRPCError(RPC_MISC_ERROR, "Blockchain is too short for pruning.");
    } else if (height > chainHeight) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Blockchain is shorter than the attempted prune height.");
    } else if (height > chainHeight - MIN_BLOCKS_TO_KEEP) {
        LogDebug(BCLog::RPC, "Attempt to prune blocks close to the tip.  Retaining the minimum number of blocks.\n");
        height = chainHeight - MIN_BLOCKS_TO_KEEP;
    }

    PruneBlockFilesManual(active_chainstate, height);
    return GetPruneHeight(chainman.m_blockman, active_chain).value_or(-1);
},
    };
}

CoinStatsHashType ParseHashType(const std::string& hash_type_input)
{
    if (hash_type_input == "hash_serialized_3") {
        return CoinStatsHashType::HASH_SERIALIZED;
    } else if (hash_type_input == "muhash") {
        return CoinStatsHashType::MUHASH;
    } else if (hash_type_input == "none") {
        return CoinStatsHashType::NONE;
    } else {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("'%s' is not a valid hash_type", hash_type_input));
    }
}

/**
 * Calculate statistics about the unspent transaction output set
 *
 * @param[in] index_requested Signals if the coinstatsindex should be used (when available).
 */
static std::optional<kernel::CCoinsStats> GetUTXOStats(CCoinsView* view, node::BlockManager& blockman,
                                                       kernel::CoinStatsHashType hash_type,
                                                       const std::function<void()>& interruption_point = {},
                                                       const CBlockIndex* pindex = nullptr,
                                                       bool index_requested = true)
{
    // Use CoinStatsIndex if it is requested and available and a hash_type of Muhash or None was requested
    if ((hash_type == kernel::CoinStatsHashType::MUHASH || hash_type == kernel::CoinStatsHashType::NONE) && g_coin_stats_index && index_requested) {
        if (pindex) {
            return g_coin_stats_index->LookUpStats(*pindex);
        } else {
            CBlockIndex& block_index = *CHECK_NONFATAL(WITH_LOCK(::cs_main, return blockman.LookupBlockIndex(view->GetBestBlock())));
            return g_coin_stats_index->LookUpStats(block_index);
        }
    }

    // If the coinstats index isn't requested or is otherwise not usable, the
    // pindex should either be null or equal to the view's best block. This is
    // because without the coinstats index we can only get coinstats about the
    // best block.
    CHECK_NONFATAL(!pindex || pindex->GetBlockHash() == view->GetBestBlock());

    return kernel::ComputeUTXOStats(hash_type, view, blockman, interruption_point);
}

static RPCHelpMan gettxoutsetinfo()
{
    return RPCHelpMan{"gettxoutsetinfo",
                "\nReturns statistics about the unspent transaction output set.\n"
                "Note this call may take some time if you are not using coinstatsindex.\n",
                {
                    {"hash_type", RPCArg::Type::STR, RPCArg::Default{"hash_serialized_3"}, "Which UTXO set hash should be calculated. Options: 'hash_serialized_3' (the legacy algorithm), 'muhash', 'none'."},
                    {"hash_or_height", RPCArg::Type::NUM, RPCArg::DefaultHint{"the current best block"}, "The block hash or height of the target height (only available with coinstatsindex).",
                     RPCArgOptions{
                         .skip_type_check = true,
                         .type_str = {"", "string or numeric"},
                     }},
                    {"use_index", RPCArg::Type::BOOL, RPCArg::Default{true}, "Use coinstatsindex, if available."},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::NUM, "height", "The block height (index) of the returned statistics"},
                        {RPCResult::Type::STR_HEX, "bestblock", "The hash of the block at which these statistics are calculated"},
                        {RPCResult::Type::NUM, "txouts", "The number of unspent transaction outputs"},
                        {RPCResult::Type::NUM, "bogosize", "Database-independent, meaningless metric indicating the UTXO set size"},
                        {RPCResult::Type::STR_HEX, "hash_serialized_3", /*optional=*/true, "The serialized hash (only present if 'hash_serialized_3' hash_type is chosen)"},
                        {RPCResult::Type::STR_HEX, "muhash", /*optional=*/true, "The serialized hash (only present if 'muhash' hash_type is chosen)"},
                        {RPCResult::Type::NUM, "transactions", /*optional=*/true, "The number of transactions with unspent outputs (not available when coinstatsindex is used)"},
                        {RPCResult::Type::NUM, "disk_size", /*optional=*/true, "The estimated size of the chainstate on disk (not available when coinstatsindex is used)"},
                        {RPCResult::Type::STR_AMOUNT, "total_amount", "The total amount of coins in the UTXO set"},
                        {RPCResult::Type::STR_AMOUNT, "total_unspendable_amount", /*optional=*/true, "The total amount of coins permanently excluded from the UTXO set (only available if coinstatsindex is used)"},
                        {RPCResult::Type::OBJ, "block_info", /*optional=*/true, "Info on amounts in the block at this block height (only available if coinstatsindex is used)",
                        {
                            {RPCResult::Type::STR_AMOUNT, "prevout_spent", "Total amount of all prevouts spent in this block"},
                            {RPCResult::Type::STR_AMOUNT, "coinbase", "Coinbase subsidy amount of this block"},
                            {RPCResult::Type::STR_AMOUNT, "new_outputs_ex_coinbase", "Total amount of new outputs created by this block"},
                            {RPCResult::Type::STR_AMOUNT, "unspendable", "Total amount of unspendable outputs created in this block"},
                            {RPCResult::Type::OBJ, "unspendables", "Detailed view of the unspendable categories",
                            {
                                {RPCResult::Type::STR_AMOUNT, "genesis_block", "The unspendable amount of the Genesis block subsidy"},
                                {RPCResult::Type::STR_AMOUNT, "bip30", "Transactions overridden by duplicates (no longer possible with BIP30)"},
                                {RPCResult::Type::STR_AMOUNT, "scripts", "Amounts sent to scripts that are unspendable (for example OP_RETURN outputs)"},
                                {RPCResult::Type::STR_AMOUNT, "unclaimed_rewards", "Fee rewards that miners did not claim in their coinbase transaction"},
                            }}
                        }},
                    }},
                RPCExamples{
                    HelpExampleCli("gettxoutsetinfo", "") +
                    HelpExampleCli("gettxoutsetinfo", R"("none")") +
                    HelpExampleCli("gettxoutsetinfo", R"("none" 1000)") +
                    HelpExampleCli("gettxoutsetinfo", R"("none" '"00000000c937983704a73af28acdec37b049d214adbda81d7e2a3dd146f6ed09"')") +
                    HelpExampleCli("-named gettxoutsetinfo", R"(hash_type='muhash' use_index='false')") +
                    HelpExampleRpc("gettxoutsetinfo", "") +
                    HelpExampleRpc("gettxoutsetinfo", R"("none")") +
                    HelpExampleRpc("gettxoutsetinfo", R"("none", 1000)") +
                    HelpExampleRpc("gettxoutsetinfo", R"("none", "00000000c937983704a73af28acdec37b049d214adbda81d7e2a3dd146f6ed09")")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    UniValue ret(UniValue::VOBJ);

    const CoinStatsHashType hash_type{request.params[0].isNull() ? CoinStatsHashType::HASH_SERIALIZED : ParseHashType(request.params[0].get_str())};
    bool index_requested = request.params[2].isNull() || request.params[2].get_bool();

    NodeContext& node = EnsureAnyNodeContext(request.context);
    ChainstateManager& chainman = EnsureChainman(node);
    Chainstate& active_chainstate = chainman.ActiveChainstate();
    active_chainstate.ForceFlushStateToDisk(/*wipe_cache=*/false);

    const bool use_index{
        index_requested && g_coin_stats_index &&
        (hash_type == CoinStatsHashType::MUHASH || hash_type == CoinStatsHashType::NONE)};
    CCoinsView* coins_view;
    BlockManager* blockman;
    const CBlockIndex* pindex{nullptr};
    {
        LOCK(::cs_main);
        coins_view = &active_chainstate.CoinsDB();
        blockman = &active_chainstate.m_blockman;
        // An indexed no-target query needs a stable lookup target. The index
        // can be caught up to this block while the chain and CoinsDB advance
        // concurrently. Non-index cursor scans intentionally leave pindex null
        // and report the tip read by their own database cursor.
        if (use_index && request.params[1].isNull()) {
            pindex = CHECK_NONFATAL(blockman->LookupBlockIndex(coins_view->GetBestBlock()));
        }
    }

    if (!request.params[1].isNull()) {
        if (!g_coin_stats_index) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Querying specific block heights requires coinstatsindex");
        }

        if (hash_type == CoinStatsHashType::HASH_SERIALIZED) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "hash_serialized_3 hash type cannot be queried for a specific block");
        }

        if (!index_requested) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Cannot set use_index to false when querying for a specific block");
        }
        pindex = ParseHashOrHeight(request.params[1], chainman);
    }

    if (use_index) {
        if (!g_coin_stats_index->BlockUntilSyncedToCurrentChain()) {
            const IndexSummary summary{g_coin_stats_index->GetSummary()};

            // If a specific block was requested and the index has already synced past that height, we can return the
            // data already even though the index is not fully synced yet.
            if (pindex && pindex->nHeight > summary.best_block_height) {
                throw JSONRPCError(RPC_INTERNAL_ERROR, strprintf("Unable to get data because coinstatsindex is still syncing. Current height: %d", summary.best_block_height));
            }
        }
    }

    const std::optional<CCoinsStats> maybe_stats = GetUTXOStats(coins_view, *blockman, hash_type, node.rpc_interruption_point, pindex, index_requested);
    if (maybe_stats.has_value()) {
        const CCoinsStats& stats = maybe_stats.value();
        ret.pushKV("height", (int64_t)stats.nHeight);
        ret.pushKV("bestblock", stats.hashBlock.GetHex());
        ret.pushKV("txouts", (int64_t)stats.nTransactionOutputs);
        ret.pushKV("bogosize", (int64_t)stats.nBogoSize);
        if (hash_type == CoinStatsHashType::HASH_SERIALIZED) {
            ret.pushKV("hash_serialized_3", stats.hashSerialized.GetHex());
        }
        if (hash_type == CoinStatsHashType::MUHASH) {
            ret.pushKV("muhash", stats.hashSerialized.GetHex());
        }
        CHECK_NONFATAL(stats.total_amount.has_value());
        ret.pushKV("total_amount", ValueFromAmount(stats.total_amount.value()));
        if (!stats.index_used) {
            ret.pushKV("transactions", static_cast<int64_t>(stats.nTransactions));
            ret.pushKV("disk_size", stats.nDiskSize);
        } else {
            CCoinsStats prev_stats{};
            if (stats.nHeight > 0) {
                const CBlockIndex& block_index{*CHECK_NONFATAL(WITH_LOCK(::cs_main, return blockman->LookupBlockIndex(stats.hashBlock)))};
                const std::optional<CCoinsStats> maybe_prev_stats = GetUTXOStats(coins_view, *blockman, hash_type, node.rpc_interruption_point, block_index.pprev, index_requested);
                if (!maybe_prev_stats) {
                    throw JSONRPCError(RPC_INTERNAL_ERROR, "Unable to read UTXO set");
                }
                prev_stats = maybe_prev_stats.value();
            }

            const CAmount total_unspendable_amount{stats.total_unspendables_genesis_block +
                                                   stats.total_unspendables_bip30 +
                                                   stats.total_unspendables_scripts +
                                                   stats.total_unspendables_unclaimed_rewards};
            const CAmount prev_total_unspendable_amount{prev_stats.total_unspendables_genesis_block +
                                                        prev_stats.total_unspendables_bip30 +
                                                        prev_stats.total_unspendables_scripts +
                                                        prev_stats.total_unspendables_unclaimed_rewards};

            ret.pushKV("total_unspendable_amount", ValueFromAmount(total_unspendable_amount));

            const arith_uint256 prevout_diff{stats.total_prevout_spent_amount - prev_stats.total_prevout_spent_amount};
            const arith_uint256 coinbase_diff{stats.total_coinbase_amount - prev_stats.total_coinbase_amount};
            const arith_uint256 new_outputs_diff{stats.total_new_outputs_ex_coinbase_amount - prev_stats.total_new_outputs_ex_coinbase_amount};
            assert(prevout_diff <= arith_uint256(std::numeric_limits<CAmount>::max()));
            assert(coinbase_diff <= arith_uint256(std::numeric_limits<CAmount>::max()));
            assert(new_outputs_diff <= arith_uint256(std::numeric_limits<CAmount>::max()));

            UniValue block_info(UniValue::VOBJ);
            block_info.pushKV("prevout_spent", ValueFromAmount(static_cast<CAmount>(prevout_diff.GetLow64())));
            block_info.pushKV("coinbase", ValueFromAmount(static_cast<CAmount>(coinbase_diff.GetLow64())));
            block_info.pushKV("new_outputs_ex_coinbase", ValueFromAmount(static_cast<CAmount>(new_outputs_diff.GetLow64())));
            block_info.pushKV("unspendable", ValueFromAmount(total_unspendable_amount - prev_total_unspendable_amount));

            UniValue unspendables(UniValue::VOBJ);
            unspendables.pushKV("genesis_block", ValueFromAmount(stats.total_unspendables_genesis_block - prev_stats.total_unspendables_genesis_block));
            unspendables.pushKV("bip30", ValueFromAmount(stats.total_unspendables_bip30 - prev_stats.total_unspendables_bip30));
            unspendables.pushKV("scripts", ValueFromAmount(stats.total_unspendables_scripts - prev_stats.total_unspendables_scripts));
            unspendables.pushKV("unclaimed_rewards", ValueFromAmount(stats.total_unspendables_unclaimed_rewards - prev_stats.total_unspendables_unclaimed_rewards));
            block_info.pushKV("unspendables", std::move(unspendables));

            ret.pushKV("block_info", std::move(block_info));
        }
    } else {
        throw JSONRPCError(RPC_INTERNAL_ERROR, "Unable to read UTXO set");
    }
    return ret;
},
    };
}

static RPCHelpMan gettxout()
{
    return RPCHelpMan{"gettxout",
        "\nReturns details about an unspent transaction output.\n",
        {
            {"txid", RPCArg::Type::STR, RPCArg::Optional::NO, "The transaction id"},
            {"n", RPCArg::Type::NUM, RPCArg::Optional::NO, "vout number"},
            {"include_mempool", RPCArg::Type::BOOL, RPCArg::Default{true}, "Whether to include the mempool. Note that an unspent output that is spent in the mempool won't appear."},
        },
        {
            RPCResult{"If the UTXO was not found", RPCResult::Type::NONE, "", ""},
            RPCResult{"Otherwise", RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::STR_HEX, "bestblock", "The hash of the block at the tip of the chain"},
                {RPCResult::Type::NUM, "confirmations", "The number of confirmations"},
                {RPCResult::Type::NUM, "confirmations_assumed", /*optional=*/true, "The number of unverified confirmations (eg, in an assumed-valid UTXO set)"},
                {RPCResult::Type::STR_AMOUNT, "value", "The transaction value in " + CURRENCY_UNIT},
                {RPCResult::Type::OBJ, "scriptPubKey", "", {
                    {RPCResult::Type::STR, "asm", "Disassembly of the output script"},
                    {RPCResult::Type::STR, "desc", "Inferred descriptor for the output"},
                    {RPCResult::Type::STR_HEX, "hex", "The raw output script bytes, hex-encoded"},
                    {RPCResult::Type::STR, "type", "The type (one of: " + GetAllOutputTypes() + ")"},
                    {RPCResult::Type::STR, "address", /*optional=*/true, "The BTX address (only if a well-defined address exists)"},
                }},
                {RPCResult::Type::BOOL, "coinbase", "Coinbase or not"},
            }},
        },
        RPCExamples{
            "\nGet unspent transactions\n"
            + HelpExampleCli("listunspent", "") +
            "\nView the details\n"
            + HelpExampleCli("gettxout", "\"txid\" 1") +
            "\nAs a JSON-RPC call\n"
            + HelpExampleRpc("gettxout", "\"txid\", 1")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    NodeContext& node = EnsureAnyNodeContext(request.context);
    ChainstateManager& chainman = EnsureChainman(node);
    LOCK(cs_main);

    UniValue ret(UniValue::VOBJ);

    auto hash{Txid::FromUint256(ParseHashV(request.params[0], "txid"))};
    COutPoint out{hash, request.params[1].getInt<uint32_t>()};
    bool fMempool = true;
    if (!request.params[2].isNull())
        fMempool = request.params[2].get_bool();

    Chainstate& active_chainstate = chainman.ActiveChainstate();
    CCoinsViewCache* coins_view = &active_chainstate.CoinsTip();

    std::optional<Coin> coin;
    if (fMempool) {
        const CTxMemPool& mempool = EnsureMemPool(node);
        LOCK(mempool.cs);
        CCoinsViewMemPool view(coins_view, mempool);
        if (!mempool.isSpent(out)) coin = view.GetCoin(out);
    } else {
        coin = coins_view->GetCoin(out);
    }
    if (!coin) return UniValue::VNULL;

    const CBlockIndex* pindex = active_chainstate.m_blockman.LookupBlockIndex(coins_view->GetBestBlock());
    ret.pushKV("bestblock", pindex->GetBlockHash().GetHex());
    if (coin->nHeight == MEMPOOL_HEIGHT) {
        ret.pushKV("confirmations", 0);
    } else {
        const auto assumed_base_height = chainman.GetSnapshotBaseHeight();
        if (assumed_base_height && coin->nHeight < *assumed_base_height) {
            ret.pushKV("confirmations", 0);
            ret.pushKV("confirmations_assumed",
                static_cast<int64_t>(pindex->nHeight) - static_cast<int64_t>(coin->nHeight) + 1);
        } else {
            ret.pushKV("confirmations",
                static_cast<int64_t>(pindex->nHeight) - static_cast<int64_t>(coin->nHeight) + 1);
        }
    }
    ret.pushKV("value", ValueFromAmount(coin->out.nValue));
    UniValue o(UniValue::VOBJ);
    ScriptToUniv(coin->out.scriptPubKey, /*out=*/o, /*include_hex=*/true, /*include_address=*/true);
    ret.pushKV("scriptPubKey", std::move(o));
    ret.pushKV("coinbase", (bool)coin->fCoinBase);

    return ret;
},
    };
}

static RPCHelpMan verifychain()
{
    return RPCHelpMan{"verifychain",
                "\nVerifies blockchain database.\n",
                {
                    {"checklevel", RPCArg::Type::NUM, RPCArg::DefaultHint{strprintf("%d, range=0-4", DEFAULT_CHECKLEVEL)},
                        strprintf("How thorough the block verification is:\n%s", MakeUnorderedList(CHECKLEVEL_DOC))},
                    {"nblocks", RPCArg::Type::NUM, RPCArg::DefaultHint{strprintf("%d, 0=all", DEFAULT_CHECKBLOCKS)}, "The number of blocks to check."},
                },
                RPCResult{
                    RPCResult::Type::BOOL, "", "Verification finished successfully. If false, check debug log for reason."},
                RPCExamples{
                    HelpExampleCli("verifychain", "")
            + HelpExampleRpc("verifychain", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    const int check_level{request.params[0].isNull() ? DEFAULT_CHECKLEVEL : request.params[0].getInt<int>()};
    const int check_depth{request.params[1].isNull() ? DEFAULT_CHECKBLOCKS : request.params[1].getInt<int>()};

    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    LOCK(cs_main);

    Chainstate& active_chainstate = chainman.ActiveChainstate();
    return CVerifyDB(chainman.GetNotifications()).VerifyDB(
               active_chainstate, chainman.GetParams().GetConsensus(), active_chainstate.CoinsTip(), check_level, check_depth) == VerifyDBResult::SUCCESS;
},
    };
}

static RPCHelpMan scriptthreadsinfo()
{
    return RPCHelpMan{"scriptthreadsinfo",
                "\nShow information about the script verification threads.\n",
                {},
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::BOOL, "enabled", "true if script verification threads are enabled (see setscriptthreadsenabled)."},
                        {RPCResult::Type::NUM, "num_script_check_threads", "The total number of script verification threads, when enabled."},
                    },
                },
                RPCExamples{
                    HelpExampleCli("scriptthreadsinfo", "")
            + HelpExampleRpc("scriptthreadsinfo", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    UniValue ret(UniValue::VOBJ);
    const size_t thread_count{WITH_LOCK(::cs_main, return chainman.m_script_check_queue_enabled) ? chainman.GetCheckQueue().ThreadCount() : 0};
    ret.pushKV("enabled", (bool)thread_count);
    ret.pushKV("num_script_check_threads", (int64_t)thread_count + 1);
    return ret;
},
    };
}

static RPCHelpMan setscriptthreadsenabled()
{
    return RPCHelpMan{"setscriptthreadsenabled",
                "\nDisable/enable script verification threads, thereby reducing CPU usage on multicore systems on demand.\n"
                "Disabling script verification threads may result in a significant slow-down during synchronisation.\n"
                "Has no effect on single core machines or if started with -par=<-<numcores>\n",
                {
                    {"state", RPCArg::Type::BOOL, RPCArg::Optional::NO, "false if script verification threads should be disabled (true for re-enabling)"},
                },
                RPCResult{RPCResult::Type::NONE, "", ""},
                RPCExamples{
                    HelpExampleCli("setscriptthreadsenabled", "false")
            + HelpExampleRpc("setscriptthreadsenabled", "false")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    LOCK(cs_main);

    const bool parallel_script_checks{request.params[0].get_bool()};
    if (parallel_script_checks) {
        if (!chainman.GetCheckQueue().HasThreads()) {
            throw JSONRPCError(RPC_MISC_ERROR, "Script verification threads are disabled (single core machine or -par=<-<numcores>)");
        }

        chainman.m_script_check_queue_enabled = true;
    } else {
        chainman.m_script_check_queue_enabled = false;
    }

    return NullUniValue;
},
    };
}

static void SoftForkDescPushBack(const CBlockIndex* blockindex, UniValue& softforks, const ChainstateManager& chainman, Consensus::BuriedDeployment dep)
{
    // For buried deployments.

    if (!DeploymentEnabled(chainman, dep)) return;

    UniValue rv(UniValue::VOBJ);
    rv.pushKV("type", "buried");
    // getdeploymentinfo reports the softfork as active from when the chain height is
    // one below the activation height
    rv.pushKV("active", DeploymentActiveAfter(blockindex, chainman, dep));
    rv.pushKV("height", chainman.GetConsensus().DeploymentHeight(dep));
    softforks.pushKV(DeploymentName(dep), std::move(rv));
}

static void SoftForkDescPushBack(const CBlockIndex* blockindex, UniValue& softforks, const ChainstateManager& chainman, Consensus::DeploymentPos id)
{
    // For BIP9 deployments.

    if (!DeploymentEnabled(chainman, id)) return;
    if (blockindex == nullptr) return;

    auto get_state_name = [](const ThresholdState state) -> std::string {
        switch (state) {
        case ThresholdState::DEFINED: return "defined";
        case ThresholdState::STARTED: return "started";
        case ThresholdState::LOCKED_IN: return "locked_in";
        case ThresholdState::ACTIVE: return "active";
        case ThresholdState::FAILED: return "failed";
        }
        return "invalid";
    };

    UniValue bip9(UniValue::VOBJ);

    const ThresholdState next_state = chainman.m_versionbitscache.State(blockindex, chainman.GetConsensus(), id);
    const ThresholdState current_state = chainman.m_versionbitscache.State(blockindex->pprev, chainman.GetConsensus(), id);

    const bool has_signal = (ThresholdState::STARTED == current_state || ThresholdState::LOCKED_IN == current_state);

    // BIP9 parameters
    if (has_signal) {
        bip9.pushKV("bit", chainman.GetConsensus().vDeployments[id].bit);
    }
    bip9.pushKV("start_time", chainman.GetConsensus().vDeployments[id].nStartTime);
    bip9.pushKV("timeout", chainman.GetConsensus().vDeployments[id].nTimeout);
    bip9.pushKV("min_activation_height", chainman.GetConsensus().vDeployments[id].min_activation_height);

    // BIP9 status
    bip9.pushKV("status", get_state_name(current_state));
    bip9.pushKV("since", chainman.m_versionbitscache.StateSinceHeight(blockindex->pprev, chainman.GetConsensus(), id));
    bip9.pushKV("status_next", get_state_name(next_state));

    // BIP9 signalling status, if applicable
    if (has_signal) {
        UniValue statsUV(UniValue::VOBJ);
        std::vector<bool> signals;
        BIP9Stats statsStruct = chainman.m_versionbitscache.Statistics(blockindex, chainman.GetConsensus(), id, &signals);
        statsUV.pushKV("period", statsStruct.period);
        statsUV.pushKV(
            "period_start",
            SaturatingIntFromInt64(
                static_cast<int64_t>(NextBlockHeightOrLimit(blockindex->nHeight)) -
                static_cast<int64_t>(statsStruct.elapsed)));
        statsUV.pushKV("elapsed", statsStruct.elapsed);
        statsUV.pushKV("count", statsStruct.count);
        if (ThresholdState::LOCKED_IN != current_state) {
            statsUV.pushKV("threshold", statsStruct.threshold);
            statsUV.pushKV("possible", statsStruct.possible);
        }
        bip9.pushKV("statistics", std::move(statsUV));

        std::string sig;
        sig.reserve(signals.size());
        for (const bool s : signals) {
            sig.push_back(s ? '#' : '-');
        }
        bip9.pushKV("signalling", sig);
    }

    UniValue rv(UniValue::VOBJ);
    rv.pushKV("type", "bip9");
    if (ThresholdState::ACTIVE == next_state) {
        rv.pushKV("height", chainman.m_versionbitscache.StateSinceHeight(blockindex, chainman.GetConsensus(), id));
    }
    rv.pushKV("active", ThresholdState::ACTIVE == next_state);
    rv.pushKV("bip9", std::move(bip9));

    softforks.pushKV(DeploymentName(id), std::move(rv));
}

static std::string MatMulValidationModeToString(kernel::MatMulValidationMode mode)
{
    return kernel::MatMulValidationModeName(mode);
}

// used by rest.cpp:rest_chaininfo, so cannot be static
RPCHelpMan getblockchaininfo()
{
    return RPCHelpMan{"getblockchaininfo",
        "Returns an object containing various state info regarding blockchain processing.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "chain", "current network name (" LIST_CHAIN_NAMES ")"},
                {RPCResult::Type::NUM, "blocks", "the height of the most-work fully-validated chain. The genesis block has height 0"},
                {RPCResult::Type::NUM, "headers", "the current number of headers we have validated"},
                {RPCResult::Type::NUM, "behind_best_header", "max(0, headers - blocks). Zero when the followed header is at or behind the connected tip"},
                {RPCResult::Type::BOOL, "is_stale", "True when this node has a known-heavier competing header chain, or is more than 6 headers ahead of the connected tip. Do not credit deposits from this node's confirmations until false"},
                {RPCResult::Type::BOOL, "competing_heavier_header", "True when m_best_header has more chainwork than the active tip and is not an ancestor/descendant of that tip"},
                {RPCResult::Type::BOOL, "header_extends_tip", "True when the followed header chain descends from the connected tip (linear catch-up, not a competing fork)"},
                {RPCResult::Type::BOOL, "better_work_twin_blocked_by_local_commitment", "True when this process is a local signer, a strictly-heavier competing header fork is known, and this node still holds a local mint slot on the active fork-child. Advisory only; does not change admission. Preferred recovery is invalidateblock of the losing fork-child"},
                {RPCResult::Type::OBJ, "better_work_twin_local_commitment", /*optional=*/true, "Present when better_work_twin_blocked_by_local_commitment is true",
                    {
                        {RPCResult::Type::NUM, "fork_height", "Height of the fork-child"},
                        {RPCResult::Type::STR_HEX, "local_committed_hash", "Hash this node minted at fork_height (the losing child)"},
                        {RPCResult::Type::STR_HEX, "better_work_twin_hash", "Fork-child hash on the heavier competing twin"},
                        {RPCResult::Type::NUM, "better_work_height", "Tip height of the heavier competing header"},
                    }},
                {RPCResult::Type::STR_HEX, "best_header_hash", /*optional=*/true, "Hash of m_best_header when it differs from the connected tip"},
                {RPCResult::Type::STR, "bestblockhash", "the hash of the currently best block"},
                {RPCResult::Type::STR_HEX, "bits", "nBits: compact representation of the block difficulty target"},
                {RPCResult::Type::STR_HEX, "target", "The difficulty target"},
                {RPCResult::Type::NUM, "difficulty", "the current difficulty"},
                {RPCResult::Type::NUM_TIME, "time", "The block time expressed in " + UNIX_EPOCH_TIME},
                {RPCResult::Type::NUM_TIME, "mediantime", "The median block time expressed in " + UNIX_EPOCH_TIME},
                {RPCResult::Type::NUM, "verificationprogress", "estimate of verification progress [0..1]"},
                {RPCResult::Type::BOOL, "initialblockdownload", "(debug information) estimate of whether this node is in Initial Block Download mode"},
                {RPCResult::Type::STR, "matmulvalidationmode", "MatMul validation tier: consensus, trusted, relay (discovery/ADDR only), economic, or spv"},
                {RPCResult::Type::BOOL, "discovery_relay", "True when this node introduces peers and is not a chain-tip oracle"},
                {RPCResult::Type::BOOL, "chain_oracle", "False on a discovery relay. Do not treat bestblockhash as MatMul authority."},
                {RPCResult::Type::OBJ, "matmul_pow", "EncDr stall-recovery and rejected-fork diagnostics. Explorers on a falling-difficulty chain above stall_recovery_height are not this node's live chain.",
                    {
                        {RPCResult::Type::NUM, "stall_recovery_height", "Height at which EncDr stall-recovery nBits inherit (199299 on mainnet). INT_MAX means not configured."},
                        {RPCResult::Type::BOOL, "stall_recovery_active", "Whether stall-recovery nBits apply at the current tip height"},
                        {RPCResult::Type::NUM, "rejected_divergent_pow_headers", "Count of headers this process rejected for bad-diffbits at/after stall_recovery_height. Those headers are not indexed."},
                        {RPCResult::Type::STR_HEX, "last_rejected_divergent_pow_hash", /*optional=*/true, "Most recently rejected bad-diffbits header hash, if any"},
                    }},
                {RPCResult::Type::OBJ, "matmul_signed_frontier", /*optional=*/true,
                 "Present when -matmultrustedpubkey is configured. Highest height this node has a current-key quorum for, including hashes it has not fetched. Distinguishes a stranded fork from a paused signer: getmatmulattestedtip.hash only sees HAVE_DATA on this chain.",
                    {
                        {RPCResult::Type::NUM, "height", "Highest stored quorum height"},
                        {RPCResult::Type::STR_HEX, "hash", /*optional=*/true, "Hash recorded for that height, if known"},
                        {RPCResult::Type::BOOL, "on_active_chain", "Whether that hash is on the same chain as the active tip (ancestor, equal, or descendant / catch-up)"},
                        {RPCResult::Type::NUM, "on_chain_attested_height", "Highest quorum ancestor of the active tip, or -1 if none"},
                        {RPCResult::Type::NUM, "blocks_behind", "max(0, height - on_chain_attested_height). Zero on a healthy linear chain; large with on_active_chain=false is a stranded fork"},
                    }},
                {RPCResult::Type::STR_HEX, "chainwork", "total amount of work in active chain, in hexadecimal"},
                {RPCResult::Type::NUM, "validationepoch", "compiled block-validation epoch; bumped when consensus-relevant validation changes"},
                {RPCResult::Type::NUM, "invalidmarksclearedonupgrade", "BLOCK_FAILED_* index entries cleared on this start because the stored epoch was older"},
                {RPCResult::Type::NUM, "size_on_disk", "the estimated size of the block and undo files on disk"},
                {RPCResult::Type::BOOL, "pruned", "if the blocks are subject to pruning"},
                {RPCResult::Type::NUM, "pruneheight", /*optional=*/true, "height of the last block pruned, plus one (only present if pruning is enabled)"},
                {RPCResult::Type::BOOL, "automatic_pruning", /*optional=*/true, "whether automatic pruning is enabled (only present if pruning is enabled)"},
                {RPCResult::Type::NUM, "prune_target_size", /*optional=*/true, "the target size used by pruning (only present if automatic pruning is enabled)"},
                {RPCResult::Type::OBJ, "shielded_retention", "the active shielded retained-state posture and modeled weekly snapshot cadence", {
                    {RPCResult::Type::STR, "profile", "the shielded retained-state profile active on this node (`externalized` by default, `full_commitment_index` for the secondary dev/audit mode)"},
                    {RPCResult::Type::BOOL, "retain_shielded_commitment_index", "whether the shielded commitment-position index is being retained on disk"},
                    {RPCResult::Type::NUM, "snapshot_target_bytes", "the retained-state snapshot size target used for the production weekly cadence"},
                    {RPCResult::Type::NUM, "snapshot_target_days", "the modeled retained-state snapshot cadence in days"},
                    {RPCResult::Type::NUM, "snapshot_target_blocks", "the modeled retained-state snapshot cadence in blocks at the current consensus target spacing"},
                    {RPCResult::Type::NUM, "snapshot_target_spacing_seconds", "the consensus target spacing used to derive the weekly snapshot cadence"},
                }},
                {RPCResult::Type::OBJ, "snapshot_sync", "snapshot-backed chainstate lifecycle status for assumeutxo recovery", {
                    {RPCResult::Type::BOOL, "active", "whether the active chainstate is currently backed by a UTXO snapshot"},
                    {RPCResult::Type::BOOL, "background_validation_in_progress", "whether the historical chainstate is still validating in the background"},
                    {RPCResult::Type::STR_HEX, "base_blockhash", /*optional=*/true, "the snapshot base block hash while a snapshot-backed chainstate is active"},
                    {RPCResult::Type::NUM, "base_height", /*optional=*/true, "the snapshot base height while a snapshot-backed chainstate is active"},
                }},
                {RPCResult::Type::OBJ, "pq_signing", "which post-quantum signature forms the next block (blocks + 1) and this node's mempool accept, so a wallet can switch before a cutoff", {
                    {RPCResult::Type::NUM, "mldsa_disable_height", /*optional=*/true, "first block height that rejects ML-DSA signatures (only present if a disable height is configured)"},
                    {RPCResult::Type::NUM, "mldsa_relay_window_blocks", "how many blocks before mldsa_disable_height the mempool already refuses ML-DSA spends"},
                    {RPCResult::Type::NUM, "mldsa_mempool_cutoff_height", /*optional=*/true, "first next-block height at which the mempool refuses ML-DSA spends, i.e. from tip height mldsa_mempool_cutoff_height - 1 (only present if a disable height is configured)"},
                    {RPCResult::Type::BOOL, "mldsa_mempool_allowed", "whether the mempool accepts an ML-DSA spend for the next block"},
                    {RPCResult::Type::NUM, "slhdsa_fips205_height", "first block height (C-002) at which SLH-DSA signatures must be FIPS-205"},
                    {RPCResult::Type::BOOL, "slhdsa_fips205_required", "whether SLH-DSA signatures must be FIPS-205 in the next block"},
                }},
                {RPCResult::Type::STR_HEX, "signet_challenge", /*optional=*/true, "the block challenge (aka. block script), in hexadecimal (only present if the current network is a signet)"},
                (IsDeprecatedRPCEnabled("warnings") ?
                    RPCResult{RPCResult::Type::STR, "warnings", "any network and blockchain warnings (DEPRECATED)"} :
                    RPCResult{RPCResult::Type::ARR, "warnings", "any network and blockchain warnings (run with `-deprecatedrpc=warnings` to return the latest warning as a single string)",
                    {
                        {RPCResult::Type::STR, "", "warning"},
                    }
                    }
                ),
            }},
        RPCExamples{
            HelpExampleCli("getblockchaininfo", "")
            + HelpExampleRpc("getblockchaininfo", "")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    LOCK(cs_main);
    Chainstate& active_chainstate = chainman.ActiveChainstate();

    const CBlockIndex& tip{*CHECK_NONFATAL(active_chainstate.m_chain.Tip())};
    const int height{tip.nHeight};
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("chain", chainman.GetParams().GetChainTypeString());
    obj.pushKV("blocks", height);
    obj.pushKV("headers", chainman.m_best_header ? chainman.m_best_header->nHeight : -1);
    const auto stale = node::ComputeChainTipStaleness(&tip, chainman.m_best_header);
    PushChainTipStalenessFields(obj, stale);
    const auto twin_blocked{
        node::matmul_trusted::DetectBetterWorkTwinBlockedByLocalCommitment(
            &tip, chainman.m_best_header, chainman.m_best_claimed_header)};
    PushBetterWorkTwinLocalCommitmentFields(obj, twin_blocked);
    obj.pushKV("bestblockhash", tip.GetBlockHash().GetHex());
    obj.pushKV("bits", strprintf("%08x", tip.nBits));
    obj.pushKV("target", GetTarget(tip, chainman.GetConsensus().powLimit).GetHex());
    obj.pushKV("difficulty", GetDifficulty(tip));
    obj.pushKV("time", tip.GetBlockTime());
    obj.pushKV("mediantime", tip.GetMedianTimePast());
    obj.pushKV("verificationprogress", chainman.GuessVerificationProgress(&tip));
    obj.pushKV("initialblockdownload", chainman.IsInitialBlockDownload());
    obj.pushKV("matmulvalidationmode", MatMulValidationModeToString(chainman.GetMatMulValidationMode()));
    obj.pushKV("discovery_relay", chainman.IsDiscoveryRelay());
    obj.pushKV("chain_oracle", kernel::MatMulModeIsChainAuthority(chainman.GetMatMulValidationMode()));
    {
        const Consensus::Params& consensus{chainman.GetConsensus()};
        UniValue pow{UniValue::VOBJ};
        pow.pushKV("stall_recovery_height", consensus.nMatMulStallRecoveryHeight);
        pow.pushKV("stall_recovery_active",
                   consensus.IsMatMulStallRecoveryActive(height));
        pow.pushKV("rejected_divergent_pow_headers",
                   static_cast<uint64_t>(chainman.GetRejectedDivergentPowHeaderCount()));
        if (const auto last{chainman.GetLastRejectedDivergentPowHeader()}) {
            pow.pushKV("last_rejected_divergent_pow_hash", last->GetHex());
        }
        obj.pushKV("matmul_pow", std::move(pow));
    }
    if (const auto frontier{chainman.GetSignedFrontierStatus()};
        frontier.available) {
        UniValue signed_frontier{UniValue::VOBJ};
        signed_frontier.pushKV("height", frontier.height);
        if (frontier.hash_known) {
            signed_frontier.pushKV("hash", frontier.hash.GetHex());
        }
        signed_frontier.pushKV("on_active_chain", frontier.on_active_chain);
        signed_frontier.pushKV(
            "on_chain_attested_height", frontier.on_chain_attested_height);
        signed_frontier.pushKV("blocks_behind", frontier.blocks_behind);
        obj.pushKV("matmul_signed_frontier", std::move(signed_frontier));
    }
    obj.pushKV("chainwork", tip.nChainWork.GetHex());
    obj.pushKV("validationepoch", static_cast<uint64_t>(chainman.GetBlockValidationEpoch()));
    obj.pushKV("invalidmarksclearedonupgrade",
               static_cast<uint64_t>(chainman.InvalidMarksClearedOnUpgrade()));
    obj.pushKV("size_on_disk", chainman.m_blockman.CalculateCurrentUsage());
    obj.pushKV("pruned", chainman.m_blockman.IsPruneMode());
    if (chainman.m_blockman.IsPruneMode()) {
        const auto prune_height{GetPruneHeight(chainman.m_blockman, active_chainstate.m_chain)};
        obj.pushKV("pruneheight", prune_height ? prune_height.value() + 1 : 0);

        const bool automatic_pruning{chainman.m_blockman.GetPruneTarget() != BlockManager::PRUNE_TARGET_MANUAL};
        obj.pushKV("automatic_pruning",  automatic_pruning);
        if (automatic_pruning) {
            obj.pushKV("prune_target_size", chainman.m_blockman.GetPruneTarget());
        }
    }
    obj.pushKV("shielded_retention", GetShieldedRetentionInfo(chainman));
    obj.pushKV("snapshot_sync", GetSnapshotSyncInfo(chainman));
    obj.pushKV("pq_signing", GetPQSigningInfo(chainman.GetConsensus(), height + 1));
    if (chainman.GetParams().GetChainType() == ChainType::SIGNET) {
        const std::vector<uint8_t>& signet_challenge =
            chainman.GetParams().GetConsensus().signet_challenge;
        obj.pushKV("signet_challenge", HexStr(signet_challenge));
    }

    NodeContext& node = EnsureAnyNodeContext(request.context);
    UniValue warnings{node::GetWarningsForRpc(*CHECK_NONFATAL(node.warnings), IsDeprecatedRPCEnabled("warnings"))};
    AppendChainStaleRpcWarning(warnings, stale.is_stale);
    if (twin_blocked.blocked) {
        AppendRpcWarningMessage(
            warnings, node::matmul_trusted::BETTER_WORK_TWIN_BLOCKED_RPC_WARNING);
    }
    obj.pushKV("warnings", std::move(warnings));
    return obj;
},
    };
}

RPCHelpMan getshieldedstateinfo()
{
    return RPCHelpMan{
        "getshieldedstateinfo",
        "\nReturns diagnostic shielded pool and unshield velocity-cap state for the next block.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::NUM, "height", "The current active-chain tip height"},
                {RPCResult::Type::STR_HEX, "bestblockhash", "The current active-chain tip hash"},
                {RPCResult::Type::BOOL, "shielded_state_initialized", "Whether live shielded state is initialized"},
                {RPCResult::Type::STR_AMOUNT, "pool_balance", "Current global shielded pool balance"},
                {RPCResult::Type::NUM, "pool_balance_sat", "Current global shielded pool balance in satoshis"},
                {RPCResult::Type::NUM, "next_block_height", "The next block height used for velocity-window capacity"},
                {RPCResult::Type::BOOL, "velocity_cap_active", "Whether the unshield velocity cap is active for next_block_height"},
                {RPCResult::Type::BOOL, "velocity_capacity_unlimited", "Whether next_block_height has no velocity quota; remaining capacity is then limited only by the pool balance"},
                {RPCResult::Type::NUM, "velocity_activation_height", "Consensus activation height for the unshield velocity cap"},
                {RPCResult::Type::NUM, "velocity_end_height", "Consensus height at which the unshield velocity cap stops applying"},
                {RPCResult::Type::NUM, "velocity_min_cap_height", "Consensus height at which the minimum velocity cap starts applying"},
                {RPCResult::Type::STR_AMOUNT, "velocity_min_cap", "Effective minimum velocity cap amount at next_block_height"},
                {RPCResult::Type::NUM, "velocity_min_cap_sat", "Effective minimum velocity cap amount in satoshis at next_block_height"},
                {RPCResult::Type::NUM, "velocity_window_blocks", "Trailing velocity window length in blocks"},
                {RPCResult::Type::NUM, "velocity_window_lower_exclusive", "Lower exclusive block height of the next-block velocity window"},
                {RPCResult::Type::NUM, "velocity_window_upper_inclusive", "Upper inclusive block height of the next-block velocity window"},
                {RPCResult::Type::NUM, "velocity_cap_bps", "Velocity cap in basis points of pool_balance"},
                {RPCResult::Type::STR_AMOUNT, "velocity_cap_amount", "Maximum shielded-pool egress allowed in the next-block velocity window"},
                {RPCResult::Type::NUM, "velocity_cap_amount_sat", "Maximum shielded-pool egress allowed in satoshis"},
                {RPCResult::Type::STR_AMOUNT, "velocity_window_egress", "Recorded shielded-pool egress already in the next-block velocity window"},
                {RPCResult::Type::NUM, "velocity_window_egress_sat", "Recorded shielded-pool egress already in the next-block velocity window in satoshis"},
                {RPCResult::Type::STR_AMOUNT, "remaining_window_capacity", "Additional shielded-pool egress currently available for the next block"},
                {RPCResult::Type::NUM, "remaining_window_capacity_sat", "Additional shielded-pool egress currently available in satoshis"},
                {RPCResult::Type::BOOL, "velocity_window_exceeds_cap", "Whether the recorded window egress already exceeds the current cap"},
            }},
        RPCExamples{
            HelpExampleCli("getshieldedstateinfo", "") +
            HelpExampleRpc("getshieldedstateinfo", "")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            ChainstateManager& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
            Chainstate& active_chainstate = chainman.ActiveChainstate();
            const bool shielded_state_initialized{chainman.EnsureShieldedStateInitialized()};
            if (!shielded_state_initialized) {
                throw JSONRPCError(RPC_INTERNAL_ERROR, "Unable to initialize shielded state");
            }

            const CBlockIndex& tip{*CHECK_NONFATAL(active_chainstate.m_chain.Tip())};
            const int32_t current_height{tip.nHeight};
            const int32_t next_block_height{
                current_height == std::numeric_limits<int32_t>::max() ? current_height : current_height + 1};

            const auto& consensus = chainman.GetConsensus();
            const uint32_t window_blocks{consensus.nShieldedUnshieldVelocityWindowBlocks};
            const uint32_t cap_bps{consensus.nShieldedUnshieldVelocityCapBps};
            const CAmount pool_balance{chainman.GetShieldedPoolBalance()};
            const bool velocity_cap_active{
                consensus.IsShieldedUnshieldVelocityCapActive(next_block_height)};
            const CAmount window_egress{velocity_cap_active
                ? chainman.GetShieldedUnshieldVelocityWindowTotal(next_block_height, window_blocks)
                : 0};
            const CAmount min_cap{
                consensus.ShieldedUnshieldVelocityMinCapForHeight(next_block_height)};
            const CAmount cap_amount{velocity_cap_active
                ? ShieldedUnshieldVelocity::WindowCap(pool_balance, cap_bps, min_cap)
                : 0};
            const CAmount remaining_capacity{velocity_cap_active
                ? (cap_amount > window_egress ? cap_amount - window_egress : 0)
                : pool_balance};
            const int64_t window_lower_exclusive{
                static_cast<int64_t>(next_block_height) - static_cast<int64_t>(window_blocks)};

            UniValue obj(UniValue::VOBJ);
            obj.pushKV("height", current_height);
            obj.pushKV("bestblockhash", tip.GetBlockHash().GetHex());
            obj.pushKV("shielded_state_initialized", shielded_state_initialized);
            obj.pushKV("pool_balance", ValueFromAmount(pool_balance));
            obj.pushKV("pool_balance_sat", pool_balance);
            obj.pushKV("next_block_height", next_block_height);
            obj.pushKV("velocity_cap_active", velocity_cap_active);
            obj.pushKV("velocity_capacity_unlimited", !velocity_cap_active);
            obj.pushKV("velocity_activation_height", consensus.nShieldedUnshieldVelocityActivationHeight);
            obj.pushKV("velocity_end_height", consensus.nShieldedUnshieldVelocityEndHeight);
            obj.pushKV("velocity_min_cap_height", consensus.nShieldedUnshieldVelocityMinCapHeight);
            obj.pushKV("velocity_min_cap", ValueFromAmount(min_cap));
            obj.pushKV("velocity_min_cap_sat", min_cap);
            obj.pushKV("velocity_window_blocks", window_blocks);
            obj.pushKV("velocity_window_lower_exclusive", window_lower_exclusive);
            obj.pushKV("velocity_window_upper_inclusive", next_block_height);
            obj.pushKV("velocity_cap_bps", cap_bps);
            obj.pushKV("velocity_cap_amount", ValueFromAmount(cap_amount));
            obj.pushKV("velocity_cap_amount_sat", cap_amount);
            obj.pushKV("velocity_window_egress", ValueFromAmount(window_egress));
            obj.pushKV("velocity_window_egress_sat", window_egress);
            obj.pushKV("remaining_window_capacity", ValueFromAmount(remaining_capacity));
            obj.pushKV("remaining_window_capacity_sat", remaining_capacity);
            obj.pushKV("velocity_window_exceeds_cap", velocity_cap_active && window_egress > cap_amount);
            return obj;
        },
    };
}

namespace {
const std::vector<RPCResult> RPCHelpForDeployment{
    {RPCResult::Type::STR, "type", "one of \"buried\", \"bip9\""},
    {RPCResult::Type::NUM, "height", /*optional=*/true, "height of the first block which the rules are or will be enforced (only for \"buried\" type, or \"bip9\" type with \"active\" status)"},
    {RPCResult::Type::BOOL, "active", "true if the rules are enforced for the mempool and the next block"},
    {RPCResult::Type::OBJ, "bip9", /*optional=*/true, "status of bip9 softforks (only for \"bip9\" type)",
    {
        {RPCResult::Type::NUM, "bit", /*optional=*/true, "the bit (0-28) in the block version field used to signal this softfork (only for \"started\" and \"locked_in\" status)"},
        {RPCResult::Type::NUM_TIME, "start_time", "the minimum median time past of a block at which the bit gains its meaning"},
        {RPCResult::Type::NUM_TIME, "timeout", "the median time past of a block at which the deployment is considered failed if not yet locked in"},
        {RPCResult::Type::NUM, "min_activation_height", "minimum height of blocks for which the rules may be enforced"},
        {RPCResult::Type::STR, "status", "status of deployment at specified block (one of \"defined\", \"started\", \"locked_in\", \"active\", \"failed\")"},
        {RPCResult::Type::NUM, "since", "height of the first block to which the status applies"},
        {RPCResult::Type::STR, "status_next", "status of deployment at the next block"},
        {RPCResult::Type::OBJ, "statistics", /*optional=*/true, "numeric statistics about signalling for a softfork (only for \"started\" and \"locked_in\" status)",
        {
            {RPCResult::Type::NUM, "period", "the length in blocks of the signalling period"},
            {RPCResult::Type::NUM, "period_start", "height of the first block of this signalling period"},
            {RPCResult::Type::NUM, "threshold", /*optional=*/true, "the number of blocks with the version bit set required to activate the feature (only for \"started\" status)"},
            {RPCResult::Type::NUM, "elapsed", "the number of blocks elapsed since the beginning of the current period"},
            {RPCResult::Type::NUM, "count", "the number of blocks with the version bit set in the current period"},
            {RPCResult::Type::BOOL, "possible", /*optional=*/true, "returns false if there are not enough blocks left in this period to pass activation threshold (only for \"started\" status)"},
        }},
        {RPCResult::Type::STR, "signalling", /*optional=*/true, "indicates blocks that signalled with a # and blocks that did not with a -"},
    }},
};

UniValue DeploymentInfo(const CBlockIndex* blockindex, const ChainstateManager& chainman)
{
    UniValue softforks(UniValue::VOBJ);
    SoftForkDescPushBack(blockindex, softforks, chainman, Consensus::DEPLOYMENT_HEIGHTINCB);
    SoftForkDescPushBack(blockindex, softforks, chainman, Consensus::DEPLOYMENT_DERSIG);
    SoftForkDescPushBack(blockindex, softforks, chainman, Consensus::DEPLOYMENT_CLTV);
    SoftForkDescPushBack(blockindex, softforks, chainman, Consensus::DEPLOYMENT_CSV);
    SoftForkDescPushBack(blockindex, softforks, chainman, Consensus::DEPLOYMENT_SEGWIT);
    SoftForkDescPushBack(blockindex, softforks, chainman, Consensus::DEPLOYMENT_TESTDUMMY);
    SoftForkDescPushBack(blockindex, softforks, chainman, Consensus::DEPLOYMENT_TAPROOT);
    return softforks;
}
} // anon namespace

RPCHelpMan getdeploymentinfo()
{
    return RPCHelpMan{"getdeploymentinfo",
        "Returns an object containing various state info regarding deployments of consensus changes.",
        {
            {"blockhash", RPCArg::Type::STR_HEX, RPCArg::Default{"hash of current chain tip"}, "The block hash at which to query deployment state"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::STR, "hash", "requested block hash (or tip)"},
                {RPCResult::Type::NUM, "height", "requested block height (or tip)"},
                {RPCResult::Type::OBJ_DYN, "deployments", "", {
                    {RPCResult::Type::OBJ, "xxxx", "name of the deployment", RPCHelpForDeployment}
                }},
            }
        },
        RPCExamples{ HelpExampleCli("getdeploymentinfo", "") + HelpExampleRpc("getdeploymentinfo", "") },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            const ChainstateManager& chainman = EnsureAnyChainman(request.context);
            LOCK(cs_main);
            const Chainstate& active_chainstate = chainman.ActiveChainstate();

            const CBlockIndex* blockindex;
            if (request.params[0].isNull()) {
                blockindex = CHECK_NONFATAL(active_chainstate.m_chain.Tip());
            } else {
                const uint256 hash(ParseHashV(request.params[0], "blockhash"));
                blockindex = chainman.m_blockman.LookupBlockIndex(hash);
                if (!blockindex) {
                    throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
                }
            }

            UniValue deploymentinfo(UniValue::VOBJ);
            deploymentinfo.pushKV("hash", blockindex->GetBlockHash().ToString());
            deploymentinfo.pushKV("height", blockindex->nHeight);
            deploymentinfo.pushKV("deployments", DeploymentInfo(blockindex, chainman));
            return deploymentinfo;
        },
    };
}

/** Comparison function for sorting the getchaintips heads.  */
struct CompareBlocksByHeight
{
    bool operator()(const CBlockIndex* a, const CBlockIndex* b) const
    {
        /* Make sure that unequal blocks with the same height do not compare
           equal. Use the pointers themselves to make a distinction. */

        if (a->nHeight != b->nHeight)
          return (a->nHeight > b->nHeight);

        return a < b;
    }
};

static RPCHelpMan getchaintips()
{
    return RPCHelpMan{"getchaintips",
                "Return information about all known tips in the block tree,"
                " including the main chain as well as orphaned branches.\n",
                {},
                RPCResult{
                    RPCResult::Type::ARR, "", "",
                    {{RPCResult::Type::OBJ, "", "",
                        {
                            {RPCResult::Type::NUM, "height", "height of the chain tip"},
                            {RPCResult::Type::STR_HEX, "hash", "block hash of the tip"},
                            {RPCResult::Type::NUM, "branchlen", "zero for main chain, otherwise length of branch connecting the tip to the main chain"},
                            {RPCResult::Type::STR, "status", "status of the chain, \"active\" for the main chain\n"
            "Possible values for status:\n"
            "1.  \"invalid\"               This branch contains at least one invalid block\n"
            "2.  \"headers-only\"          Not all blocks for this branch are available, but the headers are valid\n"
            "3.  \"valid-headers\"         All blocks are available for this branch, but they were never fully validated\n"
            "4.  \"valid-fork\"            This branch is not part of the active chain, but is fully validated\n"
            "5.  \"active\"                This is the tip of the active main chain, which is certainly valid"},
                        }}}},
                RPCExamples{
                    HelpExampleCli("getchaintips", "")
            + HelpExampleRpc("getchaintips", "")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    LOCK(cs_main);
    CChain& active_chain = chainman.ActiveChain();

    /*
     * Idea: The set of chain tips is the active chain tip, plus orphan blocks which do not have another orphan building off of them.
     * Algorithm:
     *  - Make one pass through BlockIndex(), picking out the orphan blocks, and also storing a set of the orphan block's pprev pointers.
     *  - Iterate through the orphan blocks. If the block isn't pointed to by another orphan, it is a chain tip.
     *  - Add the active chain tip
     */
    std::set<const CBlockIndex*, CompareBlocksByHeight> setTips;
    std::set<const CBlockIndex*> setOrphans;
    std::set<const CBlockIndex*> setPrevs;

    for (const auto& [_, block_index] : chainman.BlockIndex()) {
        if (!active_chain.Contains(&block_index)) {
            setOrphans.insert(&block_index);
            setPrevs.insert(block_index.pprev);
        }
    }

    for (std::set<const CBlockIndex*>::iterator it = setOrphans.begin(); it != setOrphans.end(); ++it) {
        if (setPrevs.erase(*it) == 0) {
            setTips.insert(*it);
        }
    }

    // Always report the currently active tip.
    setTips.insert(active_chain.Tip());

    /* Construct the output array.  */
    UniValue res(UniValue::VARR);
    for (const CBlockIndex* block : setTips) {
        UniValue obj(UniValue::VOBJ);
        obj.pushKV("height", block->nHeight);
        obj.pushKV("hash", block->phashBlock->GetHex());

        const int branchLen = block->nHeight - active_chain.FindFork(block)->nHeight;
        obj.pushKV("branchlen", branchLen);

        std::string status;
        if (active_chain.Contains(block)) {
            // This block is part of the currently active chain.
            status = "active";
        } else if (block->nStatus & BLOCK_FAILED_MASK) {
            // This block or one of its ancestors is invalid.
            status = "invalid";
        } else if (!block->HaveNumChainTxs()) {
            // This block cannot be connected because full block data for it or one of its parents is missing.
            status = "headers-only";
        } else if (block->IsValid(BLOCK_VALID_SCRIPTS)) {
            // This block is fully validated, but no longer part of the active chain. It was probably the active block once, but was reorganized.
            status = "valid-fork";
        } else if (block->IsValid(BLOCK_VALID_TREE)) {
            // The headers for this block are valid, but it has not been validated. It was probably never part of the most-work chain.
            status = "valid-headers";
        } else {
            // No clue.
            status = "unknown";
        }
        obj.pushKV("status", status);

        res.push_back(std::move(obj));
    }

    return res;
},
    };
}

static RPCHelpMan preciousblock()
{
    return RPCHelpMan{"preciousblock",
                "\nTreats a block as if it were received before others with the same work.\n"
                "\nA later preciousblock call can override the effect of an earlier one.\n"
                "\nThe effects of preciousblock are not retained across restarts.\n",
                {
                    {"blockhash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "the hash of the block to mark as precious"},
                },
                RPCResult{RPCResult::Type::NONE, "", ""},
                RPCExamples{
                    HelpExampleCli("preciousblock", "\"blockhash\"")
            + HelpExampleRpc("preciousblock", "\"blockhash\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    uint256 hash(ParseHashV(request.params[0], "blockhash"));
    CBlockIndex* pblockindex;

    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    {
        LOCK(cs_main);
        pblockindex = chainman.m_blockman.LookupBlockIndex(hash);
        if (!pblockindex) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
        }
    }

    BlockValidationState state;
    chainman.ActiveChainstate().PreciousBlock(state, pblockindex);

    if (!state.IsValid()) {
        throw JSONRPCError(RPC_DATABASE_ERROR, state.ToString());
    }

    return UniValue::VNULL;
},
    };
}

void InvalidateBlock(ChainstateManager& chainman, const uint256 block_hash) {
    BlockValidationState state;
    CBlockIndex* pblockindex;
    {
        LOCK(chainman.GetMutex());
        pblockindex = chainman.m_blockman.LookupBlockIndex(block_hash);
        if (!pblockindex) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
        }
    }
    chainman.ActiveChainstate().InvalidateBlock(state, pblockindex);

    // InvalidateBlock already honors m_interrupt between disconnects and does
    // not SyncWithValidationInterfaceQueue while holding m_chainstate_mutex.
    // Skip ABC on shutdown so invalidateblock cannot start another ExactReplay
    // after the operator interrupted a deep invalidate. ABC itself is also
    // interruptible after its first step.
    if (state.IsValid() && !chainman.m_interrupt) {
        chainman.ActiveChainstate().ActivateBestChain(state);
    }

    if (!state.IsValid()) {
        throw JSONRPCError(RPC_DATABASE_ERROR, state.ToString());
    }
}

static RPCHelpMan invalidateblock()
{
    return RPCHelpMan{"invalidateblock",
                "\nPermanently marks a block as invalid, as if it violated a consensus rule.\n"
                "On an assumeutxo snapshot chainstate this RPC is refused (the node stays "
                "running) if the reorg would disconnect the snapshot base — that block has "
                "no undo data. Remove the chainstate_snapshot directory and restart instead.\n",
                {
                    {"blockhash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "the hash of the block to mark as invalid"},
                },
                RPCResult{RPCResult::Type::NONE, "", ""},
                RPCExamples{
                    HelpExampleCli("invalidateblock", "\"blockhash\"")
            + HelpExampleRpc("invalidateblock", "\"blockhash\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    uint256 hash(ParseHashV(request.params[0], "blockhash"));

    InvalidateBlock(chainman, hash);

    return UniValue::VNULL;
},
    };
}

void ReconsiderBlock(ChainstateManager& chainman, uint256 block_hash) {
    {
        LOCK(chainman.GetMutex());
        CBlockIndex* pblockindex = chainman.m_blockman.LookupBlockIndex(block_hash);
        if (!pblockindex) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
        }

        if (chainman.m_options.reorg_policy == kernel::ChainstateManagerOpts::ReorgPolicyMode::BOUNDED &&
            chainman.IsDeepHeavierRewriteBranch(pblockindex)) {
            throw JSONRPCError(RPC_VERIFY_ERROR,
                               "reconsiderblock cannot activate a deep heavier rewrite under -reorgpolicy=bounded");
        }
        const bool was_parked =
            chainman.FindParkedReorgBranchRoot(pblockindex) != nullptr;
        if (was_parked && !chainman.UnparkReorgBranchContainingBlock(pblockindex)) {
            throw JSONRPCError(RPC_DATABASE_ERROR,
                               "Failed to persist parked reorg branch removal");
        }
        chainman.ActiveChainstate().ResetBlockFailureFlags(pblockindex);
        chainman.RecalculateBestHeader();
    }

    BlockValidationState state;
    chainman.ActiveChainstate().ActivateBestChain(state);

    if (!state.IsValid()) {
        throw JSONRPCError(RPC_DATABASE_ERROR, state.ToString());
    }
}

static RPCHelpMan reconsiderblock()
{
    return RPCHelpMan{"reconsiderblock",
                "\nRemoves invalidity status of a block, its ancestors and its descendants, reconsider them for activation.\n"
                "This can be used to undo the effects of invalidateblock.\n"
                "On an assumeutxo snapshot chainstate a reorg whose fork is below the "
                "snapshot base is refused (the node stays running). Remove the "
                "chainstate_snapshot directory and restart instead.\n",
                {
                    {"blockhash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "the hash of the block to reconsider"},
                },
                RPCResult{RPCResult::Type::NONE, "", ""},
                RPCExamples{
                    HelpExampleCli("reconsiderblock", "\"blockhash\"")
            + HelpExampleRpc("reconsiderblock", "\"blockhash\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    uint256 hash(ParseHashV(request.params[0], "blockhash"));

    ReconsiderBlock(chainman, hash);

    return UniValue::VNULL;
},
    };
}

static RPCHelpMan getchaintxstats()
{
    return RPCHelpMan{"getchaintxstats",
                "\nCompute statistics about the total number and rate of transactions in the chain.\n",
                {
                    {"nblocks", RPCArg::Type::NUM, RPCArg::DefaultHint{"one month"}, "Size of the window in number of blocks"},
                    {"blockhash", RPCArg::Type::STR_HEX, RPCArg::DefaultHint{"chain tip"}, "The hash of the block that ends the window."},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::NUM_TIME, "time", "The timestamp for the final block in the window, expressed in " + UNIX_EPOCH_TIME},
                        {RPCResult::Type::NUM, "txcount", /*optional=*/true,
                         "The total number of transactions in the chain up to that point, if known. "
                         "It may be unknown when using assumeutxo."},
                        {RPCResult::Type::STR_HEX, "window_final_block_hash", "The hash of the final block in the window"},
                        {RPCResult::Type::NUM, "window_final_block_height", "The height of the final block in the window."},
                        {RPCResult::Type::NUM, "window_block_count", "Size of the window in number of blocks"},
                        {RPCResult::Type::NUM, "window_interval", /*optional=*/true, "The elapsed time in the window in seconds. Only returned if \"window_block_count\" is > 0"},
                        {RPCResult::Type::NUM, "window_tx_count", /*optional=*/true,
                         "The number of transactions in the window. "
                         "Only returned if \"window_block_count\" is > 0 and if txcount exists for the start and end of the window."},
                        {RPCResult::Type::NUM, "txrate", /*optional=*/true,
                         "The average rate of transactions per second in the window. "
                         "Only returned if \"window_interval\" is > 0 and if window_tx_count exists."},
                    }},
                RPCExamples{
                    HelpExampleCli("getchaintxstats", "")
            + HelpExampleRpc("getchaintxstats", "2016")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    const CBlockIndex* pindex;
    int blockcount = 30 * 24 * 60 * 60 / chainman.GetParams().GetConsensus().nPowTargetSpacing; // By default: 1 month

    if (request.params[1].isNull()) {
        LOCK(cs_main);
        pindex = chainman.ActiveChain().Tip();
    } else {
        uint256 hash(ParseHashV(request.params[1], "blockhash"));
        LOCK(cs_main);
        pindex = chainman.m_blockman.LookupBlockIndex(hash);
        if (!pindex) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
        }
        if (!chainman.ActiveChain().Contains(pindex)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Block is not in main chain");
        }
    }

    CHECK_NONFATAL(pindex != nullptr);

    if (request.params[0].isNull()) {
        blockcount = std::max(0, std::min(blockcount, pindex->nHeight - 1));
    } else {
        blockcount = request.params[0].getInt<int>();

        if (blockcount < 0 || (blockcount > 0 && blockcount >= pindex->nHeight)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid block count: should be between 0 and the block's height - 1");
        }
    }

    const CBlockIndex& past_block{*CHECK_NONFATAL(pindex->GetAncestor(pindex->nHeight - blockcount))};
    const int64_t nTimeDiff{pindex->GetMedianTimePast() - past_block.GetMedianTimePast()};

    UniValue ret(UniValue::VOBJ);
    ret.pushKV("time", (int64_t)pindex->nTime);
    if (pindex->m_chain_tx_count) {
        ret.pushKV("txcount", pindex->m_chain_tx_count);
    }
    ret.pushKV("window_final_block_hash", pindex->GetBlockHash().GetHex());
    ret.pushKV("window_final_block_height", pindex->nHeight);
    ret.pushKV("window_block_count", blockcount);
    if (blockcount > 0) {
        ret.pushKV("window_interval", nTimeDiff);
        if (pindex->m_chain_tx_count != 0 && past_block.m_chain_tx_count != 0) {
            const auto window_tx_count = pindex->m_chain_tx_count - past_block.m_chain_tx_count;
            ret.pushKV("window_tx_count", window_tx_count);
            if (nTimeDiff > 0) {
                ret.pushKV("txrate", double(window_tx_count) / nTimeDiff);
            }
        }
    }

    return ret;
},
    };
}

template<typename T>
static T CalculateTruncatedMedian(std::vector<T>& scores)
{
    size_t size = scores.size();
    if (size == 0) {
        return 0;
    }

    std::sort(scores.begin(), scores.end());
    if (size % 2 == 0) {
        return (scores[size / 2 - 1] + scores[size / 2]) / 2;
    } else {
        return scores[size / 2];
    }
}

void CalculatePercentilesByWeight(CAmount result[NUM_GETBLOCKSTATS_PERCENTILES], std::vector<std::pair<CAmount, int64_t>>& scores, int64_t total_weight)
{
    if (scores.empty()) {
        return;
    }

    std::sort(scores.begin(), scores.end());

    // 10th, 25th, 50th, 75th, and 90th percentile weight units.
    const double weights[NUM_GETBLOCKSTATS_PERCENTILES] = {
        total_weight / 10.0, total_weight / 4.0, total_weight / 2.0, (total_weight * 3.0) / 4.0, (total_weight * 9.0) / 10.0
    };

    int64_t next_percentile_index = 0;
    int64_t cumulative_weight = 0;
    for (const auto& element : scores) {
        cumulative_weight += element.second;
        while (next_percentile_index < NUM_GETBLOCKSTATS_PERCENTILES && cumulative_weight >= weights[next_percentile_index]) {
            result[next_percentile_index] = element.first;
            ++next_percentile_index;
        }
    }

    // Fill any remaining percentiles with the last value.
    for (int64_t i = next_percentile_index; i < NUM_GETBLOCKSTATS_PERCENTILES; i++) {
        result[i] = scores.back().first;
    }
}

template<typename T>
static inline bool SetHasKeys(const std::set<T>& set) {return false;}
template<typename T, typename Tk, typename... Args>
static inline bool SetHasKeys(const std::set<T>& set, const Tk& key, const Args&... args)
{
    return (set.count(key) != 0) || SetHasKeys(set, args...);
}

// outpoint (needed for the utxo index) + nHeight + fCoinBase
static constexpr size_t PER_UTXO_OVERHEAD = sizeof(COutPoint) + sizeof(uint32_t) + sizeof(bool);

static RPCHelpMan getblockstats()
{
    return RPCHelpMan{"getblockstats",
                "\nCompute per block statistics for a given window. All amounts are in satoshis.\n"
                "It won't work for some heights with pruning.\n",
                {
                    {"hash_or_height", RPCArg::Type::NUM, RPCArg::Optional::NO, "The block hash or height of the target block",
                     RPCArgOptions{
                         .skip_type_check = true,
                         .type_str = {"", "string or numeric"},
                     }},
                    {"stats", RPCArg::Type::ARR, RPCArg::DefaultHint{"all values"}, "Values to plot (see result below)",
                        {
                            {"height", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Selected statistic"},
                            {"time", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Selected statistic"},
                        },
                        RPCArgOptions{.oneline_description="stats"}},
                },
                RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::NUM, "avgfee", /*optional=*/true, "Average fee in the block"},
                {RPCResult::Type::NUM, "avgfeerate", /*optional=*/true, "Average feerate (in satoshis per virtual byte)"},
                {RPCResult::Type::NUM, "avgtxsize", /*optional=*/true, "Average transaction size"},
                {RPCResult::Type::STR_HEX, "blockhash", /*optional=*/true, "The block hash (to check for potential reorgs)"},
                {RPCResult::Type::ARR_FIXED, "feerate_percentiles", /*optional=*/true, "Feerates at the 10th, 25th, 50th, 75th, and 90th percentile weight unit (in satoshis per virtual byte)",
                {
                    {RPCResult::Type::NUM, "10th_percentile_feerate", "The 10th percentile feerate"},
                    {RPCResult::Type::NUM, "25th_percentile_feerate", "The 25th percentile feerate"},
                    {RPCResult::Type::NUM, "50th_percentile_feerate", "The 50th percentile feerate"},
                    {RPCResult::Type::NUM, "75th_percentile_feerate", "The 75th percentile feerate"},
                    {RPCResult::Type::NUM, "90th_percentile_feerate", "The 90th percentile feerate"},
                }},
                {RPCResult::Type::NUM, "height", /*optional=*/true, "The height of the block"},
                {RPCResult::Type::NUM, "ins", /*optional=*/true, "The number of inputs (excluding coinbase)"},
                {RPCResult::Type::NUM, "maxfee", /*optional=*/true, "Maximum fee in the block"},
                {RPCResult::Type::NUM, "maxfeerate", /*optional=*/true, "Maximum feerate (in satoshis per virtual byte)"},
                {RPCResult::Type::NUM, "maxtxsize", /*optional=*/true, "Maximum transaction size"},
                {RPCResult::Type::NUM, "medianfee", /*optional=*/true, "Truncated median fee in the block"},
                {RPCResult::Type::NUM, "mediantime", /*optional=*/true, "The block median time past"},
                {RPCResult::Type::NUM, "mediantxsize", /*optional=*/true, "Truncated median transaction size"},
                {RPCResult::Type::NUM, "minfee", /*optional=*/true, "Minimum fee in the block"},
                {RPCResult::Type::NUM, "minfeerate", /*optional=*/true, "Minimum feerate (in satoshis per virtual byte)"},
                {RPCResult::Type::NUM, "mintxsize", /*optional=*/true, "Minimum transaction size"},
                {RPCResult::Type::NUM, "outs", /*optional=*/true, "The number of outputs"},
                {RPCResult::Type::NUM, "subsidy", /*optional=*/true, "The subsidy this block may claim, after any empty-block penalty"},
                {RPCResult::Type::NUM, "swtotal_size", /*optional=*/true, "Total size of all segwit transactions"},
                {RPCResult::Type::NUM, "swtotal_weight", /*optional=*/true, "Total weight of all segwit transactions"},
                {RPCResult::Type::NUM, "swtxs", /*optional=*/true, "The number of segwit transactions"},
                {RPCResult::Type::NUM, "time", /*optional=*/true, "The block time"},
                {RPCResult::Type::NUM, "total_out", /*optional=*/true, "Total amount in all outputs (excluding coinbase and thus reward [ie subsidy + totalfee])"},
                {RPCResult::Type::NUM, "total_size", /*optional=*/true, "Total size of all non-coinbase transactions"},
                {RPCResult::Type::NUM, "total_weight", /*optional=*/true, "Total weight of all non-coinbase transactions"},
                {RPCResult::Type::NUM, "totalfee", /*optional=*/true, "The fee total"},
                {RPCResult::Type::NUM, "txs", /*optional=*/true, "The number of transactions (including coinbase)"},
                {RPCResult::Type::NUM, "utxo_increase", /*optional=*/true, "The increase/decrease in the number of unspent outputs (not discounting op_return and similar)"},
                {RPCResult::Type::NUM, "utxo_size_inc", /*optional=*/true, "The increase/decrease in size for the utxo index (not discounting op_return and similar)"},
                {RPCResult::Type::NUM, "utxo_increase_actual", /*optional=*/true, "The increase/decrease in the number of unspent outputs, not counting unspendables"},
                {RPCResult::Type::NUM, "utxo_size_inc_actual", /*optional=*/true, "The increase/decrease in size for the utxo index, not counting unspendables"},
            }},
                RPCExamples{
                    HelpExampleCli("getblockstats", R"('"00000000c937983704a73af28acdec37b049d214adbda81d7e2a3dd146f6ed09"' '["minfeerate","avgfeerate"]')") +
                    HelpExampleCli("getblockstats", R"(1000 '["minfeerate","avgfeerate"]')") +
                    HelpExampleRpc("getblockstats", R"("00000000c937983704a73af28acdec37b049d214adbda81d7e2a3dd146f6ed09", ["minfeerate","avgfeerate"])") +
                    HelpExampleRpc("getblockstats", R"(1000, ["minfeerate","avgfeerate"])")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    const CBlockIndex& pindex{*CHECK_NONFATAL(ParseHashOrHeight(request.params[0], chainman))};

    std::set<std::string> stats;
    if (!request.params[1].isNull()) {
        const UniValue stats_univalue = request.params[1].get_array();
        for (unsigned int i = 0; i < stats_univalue.size(); i++) {
            const std::string stat = stats_univalue[i].get_str();
            stats.insert(stat);
        }
    }

    const CBlock& block = GetBlockChecked(chainman.m_blockman, pindex);
    const CBlockUndo& blockUndo = GetUndoChecked(chainman.m_blockman, pindex);

    const bool do_all = stats.size() == 0; // Calculate everything if nothing selected (default)
    const bool do_mediantxsize = do_all || stats.count("mediantxsize") != 0;
    const bool do_medianfee = do_all || stats.count("medianfee") != 0;
    const bool do_feerate_percentiles = do_all || stats.count("feerate_percentiles") != 0;
    const bool loop_inputs = do_all || do_medianfee || do_feerate_percentiles ||
        SetHasKeys(stats, "utxo_increase", "utxo_increase_actual", "utxo_size_inc", "utxo_size_inc_actual", "totalfee", "avgfee", "avgfeerate", "minfee", "maxfee", "minfeerate", "maxfeerate");
    const bool loop_outputs = do_all || loop_inputs || stats.count("total_out");
    const bool do_calculate_size = do_mediantxsize ||
        SetHasKeys(stats, "total_size", "avgtxsize", "mintxsize", "maxtxsize", "swtotal_size");
    const bool do_calculate_weight = do_all || SetHasKeys(stats, "total_weight", "avgfeerate", "swtotal_weight", "avgfeerate", "feerate_percentiles", "minfeerate", "maxfeerate");
    const bool do_calculate_sw = do_all || SetHasKeys(stats, "swtxs", "swtotal_size", "swtotal_weight");

    CAmount maxfee = 0;
    CAmount maxfeerate = 0;
    CAmount minfee = MAX_MONEY;
    CAmount minfeerate = MAX_MONEY;
    CAmount total_out = 0;
    CAmount totalfee = 0;
    int64_t inputs = 0;
    int64_t maxtxsize = 0;
    int64_t mintxsize = MAX_BLOCK_SERIALIZED_SIZE;
    int64_t outputs = 0;
    int64_t swtotal_size = 0;
    int64_t swtotal_weight = 0;
    int64_t swtxs = 0;
    int64_t total_size = 0;
    int64_t total_weight = 0;
    int64_t utxos = 0;
    int64_t utxo_size_inc = 0;
    int64_t utxo_size_inc_actual = 0;
    std::vector<CAmount> fee_array;
    std::vector<std::pair<CAmount, int64_t>> feerate_array;
    std::vector<int64_t> txsize_array;

    for (size_t i = 0; i < block.vtx.size(); ++i) {
        const auto& tx = block.vtx.at(i);
        outputs += tx->vout.size();

        CAmount tx_total_out = 0;
        if (loop_outputs) {
            for (const CTxOut& out : tx->vout) {
                tx_total_out += out.nValue;

                size_t out_size = GetSerializeSize(out) + PER_UTXO_OVERHEAD;
                utxo_size_inc += out_size;

                // The Genesis block and the repeated BIP30 block coinbases don't change the UTXO
                // set counts, so they have to be excluded from the statistics
                if (pindex.nHeight == 0 || (IsBIP30Repeat(pindex) && tx->IsCoinBase())) continue;
                // Skip unspendable outputs since they are not included in the UTXO set
                if (out.scriptPubKey.IsUnspendable()) continue;

                ++utxos;
                utxo_size_inc_actual += out_size;
            }
        }

        if (tx->IsCoinBase()) {
            continue;
        }

        inputs += tx->vin.size(); // Don't count coinbase's fake input
        total_out += tx_total_out; // Don't count coinbase reward

        int64_t tx_size = 0;
        if (do_calculate_size) {

            tx_size = tx->GetTotalSize();
            if (do_mediantxsize) {
                txsize_array.push_back(tx_size);
            }
            maxtxsize = std::max(maxtxsize, tx_size);
            mintxsize = std::min(mintxsize, tx_size);
            total_size += tx_size;
        }

        int64_t weight = 0;
        if (do_calculate_weight) {
            weight = GetTransactionWeight(*tx);
            total_weight += weight;
        }

        if (do_calculate_sw && tx->HasWitness()) {
            ++swtxs;
            swtotal_size += tx_size;
            swtotal_weight += weight;
        }

        if (loop_inputs) {
            CAmount tx_total_in = 0;
            const auto& txundo = blockUndo.vtxundo.at(i - 1);
            for (const Coin& coin: txundo.vprevout) {
                const CTxOut& prevoutput = coin.out;

                tx_total_in += prevoutput.nValue;
                size_t prevout_size = GetSerializeSize(prevoutput) + PER_UTXO_OVERHEAD;
                utxo_size_inc -= prevout_size;
                utxo_size_inc_actual -= prevout_size;
            }

            // As in CheckTxInputs, the shielded value balance counts on the
            // input side: value an unshield takes out of the pool is not
            // missing input, and value a shield puts into it is not fee.
            const CAmount shielded_value_balance{
                tx->HasShieldedBundle() ? GetShieldedTxValueBalance(tx->GetShieldedBundle()) : CAmount{0}};
            CAmount txfee = tx_total_in + shielded_value_balance - tx_total_out;
            CHECK_NONFATAL(MoneyRange(txfee));
            if (do_medianfee) {
                fee_array.push_back(txfee);
            }
            maxfee = std::max(maxfee, txfee);
            minfee = std::min(minfee, txfee);
            totalfee += txfee;

            // New feerate uses satoshis per virtual byte instead of per serialized byte
            CAmount feerate = weight ? (txfee * WITNESS_SCALE_FACTOR) / weight : 0;
            if (do_feerate_percentiles) {
                feerate_array.emplace_back(feerate, weight);
            }
            maxfeerate = std::max(maxfeerate, feerate);
            minfeerate = std::min(minfeerate, feerate);
        }
    }

    CAmount feerate_percentiles[NUM_GETBLOCKSTATS_PERCENTILES] = { 0 };
    CalculatePercentilesByWeight(feerate_percentiles, feerate_array, total_weight);

    UniValue feerates_res(UniValue::VARR);
    for (int64_t i = 0; i < NUM_GETBLOCKSTATS_PERCENTILES; i++) {
        feerates_res.push_back(feerate_percentiles[i]);
    }

    UniValue ret_all(UniValue::VOBJ);
    ret_all.pushKV("avgfee", (block.vtx.size() > 1) ? totalfee / (block.vtx.size() - 1) : 0);
    ret_all.pushKV("avgfeerate", total_weight ? (totalfee * WITNESS_SCALE_FACTOR) / total_weight : 0); // Unit: sat/vbyte
    ret_all.pushKV("avgtxsize", (block.vtx.size() > 1) ? total_size / (block.vtx.size() - 1) : 0);
    ret_all.pushKV("blockhash", pindex.GetBlockHash().GetHex());
    ret_all.pushKV("feerate_percentiles", std::move(feerates_res));
    ret_all.pushKV("height", (int64_t)pindex.nHeight);
    ret_all.pushKV("ins", inputs);
    ret_all.pushKV("maxfee", maxfee);
    ret_all.pushKV("maxfeerate", maxfeerate);
    ret_all.pushKV("maxtxsize", maxtxsize);
    ret_all.pushKV("medianfee", CalculateTruncatedMedian(fee_array));
    ret_all.pushKV("mediantime", pindex.GetMedianTimePast());
    ret_all.pushKV("mediantxsize", CalculateTruncatedMedian(txsize_array));
    ret_all.pushKV("minfee", (minfee == MAX_MONEY) ? 0 : minfee);
    ret_all.pushKV("minfeerate", (minfeerate == MAX_MONEY) ? 0 : minfeerate);
    ret_all.pushKV("mintxsize", mintxsize == MAX_BLOCK_SERIALIZED_SIZE ? 0 : mintxsize);
    ret_all.pushKV("outs", outputs);
    ret_all.pushKV("subsidy", GetBlockSubsidyForBlock(pindex.nHeight, block, pindex.pprev, chainman.GetParams().GetConsensus()));
    ret_all.pushKV("swtotal_size", swtotal_size);
    ret_all.pushKV("swtotal_weight", swtotal_weight);
    ret_all.pushKV("swtxs", swtxs);
    ret_all.pushKV("time", pindex.GetBlockTime());
    ret_all.pushKV("total_out", total_out);
    ret_all.pushKV("total_size", total_size);
    ret_all.pushKV("total_weight", total_weight);
    ret_all.pushKV("totalfee", totalfee);
    ret_all.pushKV("txs", (int64_t)block.vtx.size());
    ret_all.pushKV("utxo_increase", outputs - inputs);
    ret_all.pushKV("utxo_size_inc", utxo_size_inc);
    ret_all.pushKV("utxo_increase_actual", utxos - inputs);
    ret_all.pushKV("utxo_size_inc_actual", utxo_size_inc_actual);

    if (do_all) {
        return ret_all;
    }

    UniValue ret(UniValue::VOBJ);
    for (const std::string& stat : stats) {
        const UniValue& value = ret_all[stat];
        if (value.isNull()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid selected statistic '%s'", stat));
        }
        ret.pushKV(stat, value);
    }
    return ret;
},
    };
}

//! Search for a given set of pubkey scripts
bool FindScriptPubKey(std::atomic<int>& scan_progress, const std::atomic<bool>& should_abort, int64_t& count, CCoinsViewCursor* cursor, const std::set<CScript>& needles, std::map<COutPoint, Coin>& out_results, std::function<void()>& interruption_point)
{
    scan_progress = 0;
    count = 0;
    while (cursor->Valid()) {
        COutPoint key;
        Coin coin;
        if (!cursor->GetKey(key) || !cursor->GetValue(coin)) return false;
        if (++count % 8192 == 0) {
            interruption_point();
            if (should_abort) {
                // allow to abort the scan via the abort reference
                return false;
            }
        }
        if (count % 256 == 0) {
            // update progress reference every 256 item
            uint32_t high = 0x100 * *UCharCast(key.hash.begin()) + *(UCharCast(key.hash.begin()) + 1);
            scan_progress = (int)(high * 100.0 / 65536.0 + 0.5);
        }
        if (needles.count(coin.out.scriptPubKey)) {
            out_results.emplace(key, coin);
        }
        cursor->Next();
    }
    scan_progress = 100;
    return true;
}

/** RAII object to prevent concurrency issue when scanning the txout set */
static std::atomic<int> g_scan_progress;
static std::atomic<bool> g_scan_in_progress;
static std::atomic<bool> g_should_abort_scan;
class CoinsViewScanReserver
{
private:
    bool m_could_reserve{false};
public:
    explicit CoinsViewScanReserver() = default;

    bool reserve() {
        CHECK_NONFATAL(!m_could_reserve);
        if (g_scan_in_progress.exchange(true)) {
            return false;
        }
        CHECK_NONFATAL(g_scan_progress == 0);
        m_could_reserve = true;
        return true;
    }

    ~CoinsViewScanReserver() {
        if (m_could_reserve) {
            g_scan_in_progress = false;
            g_scan_progress = 0;
        }
    }
};

static const auto scan_action_arg_desc = RPCArg{
    "action", RPCArg::Type::STR, RPCArg::Optional::NO, "The action to execute\n"
        "\"start\" for starting a scan\n"
        "\"abort\" for aborting the current scan (returns true when abort was successful)\n"
        "\"status\" for progress report (in %) of the current scan"
};

static const auto output_descriptor_obj = RPCArg{
    "", RPCArg::Type::OBJ, RPCArg::Optional::OMITTED, "An object with output descriptor and metadata",
    {
        {"desc", RPCArg::Type::STR, RPCArg::Optional::NO, "An output descriptor"},
        {"range", RPCArg::Type::RANGE, RPCArg::Default{1000}, "The range of HD chain indexes to explore (either end or [begin,end])"},
    }
};

static const auto scan_objects_arg_desc = RPCArg{
    "scanobjects", RPCArg::Type::ARR, RPCArg::Optional::OMITTED, "Array of scan objects. Required for \"start\" action\n"
        "Every scan object is either a string descriptor or an object:",
    {
        {"descriptor", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "An output descriptor"},
        output_descriptor_obj,
    },
    RPCArgOptions{.oneline_description="[scanobjects,...]"},
};

static const auto scan_result_abort = RPCResult{
    "when action=='abort'", RPCResult::Type::BOOL, "success",
    "True if scan will be aborted (not necessarily before this RPC returns), or false if there is no scan to abort"
};
static const auto scan_result_status_none = RPCResult{
    "when action=='status' and no scan is in progress - possibly already completed", RPCResult::Type::NONE, "", ""
};
static const auto scan_result_status_some = RPCResult{
    "when action=='status' and a scan is currently in progress", RPCResult::Type::OBJ, "", "",
    {{RPCResult::Type::NUM, "progress", "Approximate percent complete"},}
};


static RPCHelpMan scantxoutset()
{
    // raw() descriptor corresponding to mainnet address 12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S
    const std::string EXAMPLE_DESCRIPTOR_RAW = "raw(76a91411b366edfc0a8b66feebae5c2e25a7b6a5d1cf3188ac)#fm24fxxy";

    return RPCHelpMan{"scantxoutset",
        "\nScans the unspent transaction output set for entries that match certain output descriptors.\n"
        "Examples of output descriptors are:\n"
        "    addr(<address>)                      Outputs whose output script corresponds to the specified address (does not include P2PK)\n"
        "    raw(<hex script>)                    Outputs whose output script equals the specified hex-encoded bytes\n"
        "    combo(<pubkey>)                      P2PK, P2PKH, P2WPKH, and P2SH-P2WPKH outputs for the given pubkey\n"
        "    pkh(<pubkey>)                        P2PKH outputs for the given pubkey\n"
        "    sh(multi(<n>,<pubkey>,<pubkey>,...)) P2SH-multisig outputs for the given threshold and pubkeys\n"
        "    tr(<pubkey>)                         P2TR\n"
        "    tr(<pubkey>,{pk(<pubkey>)})          P2TR with single fallback pubkey in tapscript\n"
        "    rawtr(<pubkey>)                      P2TR with the specified key as output key rather than inner\n"
        "    wsh(and_v(v:pk(<pubkey>),after(2)))  P2WSH miniscript with mandatory pubkey and a timelock\n"
        "\nIn the above, <pubkey> either refers to a fixed public key in hexadecimal notation, or to an xpub/xprv optionally followed by one\n"
        "or more path elements separated by \"/\", and optionally ending in \"/*\" (unhardened), or \"/*'\" or \"/*h\" (hardened) to specify all\n"
        "unhardened or hardened child keys.\n"
        "In the latter case, a range needs to be specified by below if different from 1000.\n"
        "For more information on output descriptors, see the documentation in the doc/descriptors.md file.\n",
        {
            scan_action_arg_desc,
            scan_objects_arg_desc,
        },
        {
            RPCResult{"when action=='start'; only returns after scan completes", RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::BOOL, "success", "Whether the scan was completed"},
                {RPCResult::Type::NUM, "txouts", "The number of unspent transaction outputs scanned"},
                {RPCResult::Type::NUM, "height", "The block height at which the scan was done"},
                {RPCResult::Type::STR_HEX, "bestblock", "The hash of the block at the tip of the chain"},
                {RPCResult::Type::ARR, "unspents", "",
                {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR_HEX, "txid", "The transaction id"},
                        {RPCResult::Type::NUM, "vout", "The vout value"},
                        {RPCResult::Type::STR_HEX, "scriptPubKey", "The output script"},
                        {RPCResult::Type::STR, "desc", "A specialized descriptor for the matched output script"},
                        {RPCResult::Type::STR_AMOUNT, "amount", "The total amount in " + CURRENCY_UNIT + " of the unspent output"},
                        {RPCResult::Type::BOOL, "coinbase", "Whether this is a coinbase output"},
                        {RPCResult::Type::NUM, "height", "Height of the unspent transaction output"},
                        {RPCResult::Type::STR_HEX, "blockhash", "Blockhash of the unspent transaction output"},
                        {RPCResult::Type::NUM, "confirmations", "Number of confirmations of the unspent transaction output when the scan was done"},
                    }},
                }},
                {RPCResult::Type::STR_AMOUNT, "total_amount", "The total amount of all found unspent outputs in " + CURRENCY_UNIT},
            }},
            scan_result_abort,
            scan_result_status_some,
            scan_result_status_none,
        },
        RPCExamples{
            HelpExampleCli("scantxoutset", "start \'[\"" + EXAMPLE_DESCRIPTOR_RAW + "\"]\'") +
            HelpExampleCli("scantxoutset", "status") +
            HelpExampleCli("scantxoutset", "abort") +
            HelpExampleRpc("scantxoutset", "\"start\", [\"" + EXAMPLE_DESCRIPTOR_RAW + "\"]") +
            HelpExampleRpc("scantxoutset", "\"status\"") +
            HelpExampleRpc("scantxoutset", "\"abort\"")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    UniValue result(UniValue::VOBJ);
    const auto action{self.Arg<std::string>("action")};
    if (action == "status") {
        CoinsViewScanReserver reserver;
        if (reserver.reserve()) {
            // no scan in progress
            return UniValue::VNULL;
        }
        result.pushKV("progress", g_scan_progress.load());
        return result;
    } else if (action == "abort") {
        CoinsViewScanReserver reserver;
        if (reserver.reserve()) {
            // reserve was possible which means no scan was running
            return false;
        }
        // set the abort flag
        g_should_abort_scan = true;
        return true;
    } else if (action == "start") {
        CoinsViewScanReserver reserver;
        if (!reserver.reserve()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Scan already in progress, use action \"abort\" or \"status\"");
        }

        if (request.params.size() < 2) {
            throw JSONRPCError(RPC_MISC_ERROR, "scanobjects argument is required for the start action");
        }

        std::set<CScript> needles;
        std::map<CScript, std::string> descriptors;
        CAmount total_in = 0;

        // loop through the scan objects
        for (const UniValue& scanobject : request.params[1].get_array().getValues()) {
            FlatSigningProvider provider;
            auto scripts = EvalDescriptorStringOrObject(scanobject, provider);
            for (CScript& script : scripts) {
                std::string inferred = InferDescriptor(script, provider)->ToString();
                needles.emplace(script);
                descriptors.emplace(std::move(script), std::move(inferred));
            }
        }

        // Scan the unspent transaction output set for inputs
        UniValue unspents(UniValue::VARR);
        std::vector<CTxOut> input_txos;
        std::map<COutPoint, Coin> coins;
        g_should_abort_scan = false;
        int64_t count = 0;
        std::unique_ptr<CCoinsViewCursor> pcursor;
        const CBlockIndex* tip;
        NodeContext& node = EnsureAnyNodeContext(request.context);
        {
            ChainstateManager& chainman = EnsureChainman(node);
            LOCK(cs_main);
            Chainstate& active_chainstate = chainman.ActiveChainstate();
            active_chainstate.ForceFlushStateToDisk(/*wipe_cache=*/false);
            pcursor = CHECK_NONFATAL(active_chainstate.CoinsDB().Cursor());
            tip = CHECK_NONFATAL(active_chainstate.m_chain.Tip());
        }
        bool res = FindScriptPubKey(g_scan_progress, g_should_abort_scan, count, pcursor.get(), needles, coins, node.rpc_interruption_point);
        result.pushKV("success", res);
        result.pushKV("txouts", count);
        result.pushKV("height", tip->nHeight);
        result.pushKV("bestblock", tip->GetBlockHash().GetHex());

        for (const auto& it : coins) {
            const COutPoint& outpoint = it.first;
            const Coin& coin = it.second;
            const CTxOut& txo = coin.out;
            const CBlockIndex& coinb_block{*CHECK_NONFATAL(tip->GetAncestor(coin.nHeight))};
            input_txos.push_back(txo);
            total_in += txo.nValue;

            UniValue unspent(UniValue::VOBJ);
            unspent.pushKV("txid", outpoint.hash.GetHex());
            unspent.pushKV("vout", outpoint.n);
            unspent.pushKV("scriptPubKey", HexStr(txo.scriptPubKey));
            unspent.pushKV("desc", descriptors[txo.scriptPubKey]);
            unspent.pushKV("amount", ValueFromAmount(txo.nValue));
            unspent.pushKV("coinbase", coin.IsCoinBase());
            unspent.pushKV("height", coin.nHeight);
            unspent.pushKV("blockhash", coinb_block.GetBlockHash().GetHex());
            unspent.pushKV("confirmations",
                           static_cast<int64_t>(tip->nHeight) - static_cast<int64_t>(coin.nHeight) + 1);

            unspents.push_back(std::move(unspent));
        }
        result.pushKV("unspents", std::move(unspents));
        result.pushKV("total_amount", ValueFromAmount(total_in));
    } else {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid action '%s'", action));
    }
    return result;
},
    };
}

/** RAII object to prevent concurrency issue when scanning blockfilters */
static std::atomic<int> g_scanfilter_progress;
static std::atomic<int> g_scanfilter_progress_height;
static std::atomic<bool> g_scanfilter_in_progress;
static std::atomic<bool> g_scanfilter_should_abort_scan;
class BlockFiltersScanReserver
{
private:
    bool m_could_reserve{false};
public:
    explicit BlockFiltersScanReserver() = default;

    bool reserve() {
        CHECK_NONFATAL(!m_could_reserve);
        if (g_scanfilter_in_progress.exchange(true)) {
            return false;
        }
        m_could_reserve = true;
        return true;
    }

    void release() {
        if (!m_could_reserve) {
            throw std::runtime_error("Attempt to release unreserved BlockFiltersScanReserver");
        }
        g_scanfilter_in_progress = false;
        m_could_reserve = false;
    }

    ~BlockFiltersScanReserver() {
        if (m_could_reserve) {
            release();
        }
    }
};

static bool CheckBlockFilterMatches(BlockManager& blockman, const CBlockIndex& blockindex, const GCSFilter::ElementSet& needles)
{
    const CBlock block{GetBlockChecked(blockman, blockindex)};
    const CBlockUndo block_undo{GetUndoChecked(blockman, blockindex)};

    // Check if any of the outputs match the scriptPubKey
    for (const auto& tx : block.vtx) {
        if (std::any_of(tx->vout.cbegin(), tx->vout.cend(), [&](const auto& txout) {
                return needles.count(std::vector<unsigned char>(txout.scriptPubKey.begin(), txout.scriptPubKey.end())) != 0;
            })) {
            return true;
        }
    }
    // Check if any of the inputs match the scriptPubKey
    for (const auto& txundo : block_undo.vtxundo) {
        if (std::any_of(txundo.vprevout.cbegin(), txundo.vprevout.cend(), [&](const auto& coin) {
                return needles.count(std::vector<unsigned char>(coin.out.scriptPubKey.begin(), coin.out.scriptPubKey.end())) != 0;
            })) {
            return true;
        }
    }

    return false;
}

static RPCHelpMan scanblocks()
{
    return RPCHelpMan{"scanblocks",
        "\nReturn relevant blockhashes for given descriptors (requires blockfilterindex).\n"
        "This call may take several minutes. Make sure to use no RPC timeout (btx-cli -rpcclienttimeout=0)",
        {
            scan_action_arg_desc,
            scan_objects_arg_desc,
            RPCArg{"start_height", RPCArg::Type::NUM, RPCArg::Default{0}, "Height to start to scan from"},
            RPCArg{"stop_height", RPCArg::Type::NUM, RPCArg::DefaultHint{"chain tip"}, "Height to stop to scan"},
            RPCArg{"filtertype", RPCArg::Type::STR, RPCArg::Default{BlockFilterTypeName(BlockFilterType::BASIC)}, "The type name of the filter"},
            RPCArg{"options", RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Optional::OMITTED, "",
                {
                    {"filter_false_positives", RPCArg::Type::BOOL, RPCArg::Default{false}, "Filter false positives (slower and may fail on pruned nodes). Otherwise they may occur at a rate of 1/M"},
                },
                RPCArgOptions{.oneline_description="options"}},
        },
        {
            scan_result_status_none,
            RPCResult{"When action=='start'; only returns after scan completes", RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::NUM, "from_height", "The height we started the scan from"},
                {RPCResult::Type::NUM, "to_height", "The height we ended the scan at"},
                {RPCResult::Type::ARR, "relevant_blocks", "Blocks that may have matched a scanobject.", {
                    {RPCResult::Type::STR_HEX, "blockhash", "A relevant blockhash"},
                }},
                {RPCResult::Type::BOOL, "completed", "true if the scan process was not aborted"}
            }},
            RPCResult{"when action=='status' and a scan is currently in progress", RPCResult::Type::OBJ, "", "", {
                    {RPCResult::Type::NUM, "progress", "Approximate percent complete"},
                    {RPCResult::Type::NUM, "current_height", "Height of the block currently being scanned"},
                    {RPCResult::Type::ARR, "relevant_blocks", "Blocks that may have matched a scanobject.", {
                        {RPCResult::Type::STR_HEX, "blockhash", "A relevant blockhash"},
                    }},
                },
            },
            scan_result_abort,
        },
        RPCExamples{
            HelpExampleCli("scanblocks", "start '[\"addr(btxrt1q4u4nsgk6ug0sqz7r3rj9tykjxrsl0yy48l2gcc)\"]' 300000") +
            HelpExampleCli("scanblocks", "start '[\"addr(btxrt1q4u4nsgk6ug0sqz7r3rj9tykjxrsl0yy48l2gcc)\"]' 100 150 basic") +
            HelpExampleCli("scanblocks", "status") +
            HelpExampleRpc("scanblocks", "\"start\", [\"addr(btxrt1q4u4nsgk6ug0sqz7r3rj9tykjxrsl0yy48l2gcc)\"], 300000") +
            HelpExampleRpc("scanblocks", "\"start\", [\"addr(btxrt1q4u4nsgk6ug0sqz7r3rj9tykjxrsl0yy48l2gcc)\"], 100, 150, \"basic\"") +
            HelpExampleRpc("scanblocks", "\"status\"")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    static GlobalMutex cs_relevant_blocks;
    static UniValue relevant_blocks GUARDED_BY(cs_relevant_blocks);

    UniValue ret(UniValue::VOBJ);
    if (request.params[0].get_str() == "status") {
        BlockFiltersScanReserver reserver;
        LOCK(cs_relevant_blocks);
        if (reserver.reserve()) {
            // no scan in progress
            return NullUniValue;
        }
        ret.pushKV("progress", g_scanfilter_progress.load());
        ret.pushKV("current_height", g_scanfilter_progress_height.load());
        ret.pushKV("relevant_blocks", relevant_blocks);
        return ret;
    } else if (request.params[0].get_str() == "abort") {
        BlockFiltersScanReserver reserver;
        if (reserver.reserve()) {
            // reserve was possible which means no scan was running
            return false;
        }
        // set the abort flag
        g_scanfilter_should_abort_scan = true;
        return true;
    } else if (request.params[0].get_str() == "start") {
        {
            LOCK(cs_relevant_blocks);
            relevant_blocks = UniValue(UniValue::VARR);
        }

        BlockFiltersScanReserver reserver;
        if (!reserver.reserve()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Scan already in progress, use action \"abort\" or \"status\"");
        }
        const std::string filtertype_name{request.params[4].isNull() ? "basic" : request.params[4].get_str()};

        BlockFilterType filtertype;
        if (!BlockFilterTypeByName(filtertype_name, filtertype)) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown filtertype");
        }

        UniValue options{request.params[5].isNull() ? UniValue::VOBJ : request.params[5]};
        bool filter_false_positives{options.exists("filter_false_positives") ? options["filter_false_positives"].get_bool() : false};

        BlockFilterIndex* index = GetBlockFilterIndex(filtertype);
        if (!index) {
            throw JSONRPCError(RPC_MISC_ERROR, "Index is not enabled for filtertype " + filtertype_name);
        }

        NodeContext& node = EnsureAnyNodeContext(request.context);
        ChainstateManager& chainman = EnsureChainman(node);

        // set the start-height
        const CBlockIndex* start_index = nullptr;
        const CBlockIndex* stop_block = nullptr;
        {
            LOCK(cs_main);
            CChain& active_chain = chainman.ActiveChain();
            start_index = active_chain.Genesis();
            stop_block = active_chain.Tip(); // If no stop block is provided, stop at the chain tip.
            if (!request.params[2].isNull()) {
                start_index = active_chain[request.params[2].getInt<int>()];
                if (!start_index) {
                    throw JSONRPCError(RPC_MISC_ERROR, "Invalid start_height");
                }
            }
            if (!request.params[3].isNull()) {
                stop_block = active_chain[request.params[3].getInt<int>()];
                if (!stop_block || stop_block->nHeight < start_index->nHeight) {
                    throw JSONRPCError(RPC_MISC_ERROR, "Invalid stop_height");
                }
            }
        }
        CHECK_NONFATAL(start_index);
        CHECK_NONFATAL(stop_block);

        // loop through the scan objects, add scripts to the needle_set
        GCSFilter::ElementSet needle_set;
        for (const UniValue& scanobject : request.params[1].get_array().getValues()) {
            FlatSigningProvider provider;
            std::vector<CScript> scripts = EvalDescriptorStringOrObject(scanobject, provider);
            for (const CScript& script : scripts) {
                needle_set.emplace(script.begin(), script.end());
            }
        }

        const int amount_per_chunk = 10000;
        std::vector<BlockFilter> filters;
        int start_block_height = start_index->nHeight; // for progress reporting
        const int total_blocks_to_process = stop_block->nHeight - start_block_height;

        g_scanfilter_should_abort_scan = false;
        g_scanfilter_progress = 0;
        g_scanfilter_progress_height = start_block_height;
        bool completed = true;

        const CBlockIndex* end_range = nullptr;
        do {
            node.rpc_interruption_point(); // allow a clean shutdown
            if (g_scanfilter_should_abort_scan) {
                completed = false;
                break;
            }

            // split the lookup range in chunks if we are deeper than 'amount_per_chunk' blocks from the stopping block
            const int start_block = !end_range ? start_index->nHeight : NextBlockHeightOrLimit(start_index->nHeight); // to not include the previous round 'end_range' block
            const int64_t chunk_end_height_64 = static_cast<int64_t>(start_block) + amount_per_chunk;
            const bool use_chunk_end = chunk_end_height_64 < static_cast<int64_t>(stop_block->nHeight);
            const int chunk_end_height = chunk_end_height_64 > std::numeric_limits<int>::max()
                ? std::numeric_limits<int>::max()
                : static_cast<int>(chunk_end_height_64);
            end_range = use_chunk_end
                    ? WITH_LOCK(::cs_main, return chainman.ActiveChain()[chunk_end_height])
                    : stop_block;

            if (index->LookupFilterRange(start_block, end_range, filters)) {
                for (const BlockFilter& filter : filters) {
                    // compare the elements-set with each filter
                    if (filter.GetFilter().MatchAny(needle_set)) {
                        if (filter_false_positives) {
                            // Double check the filter matches by scanning the block
                            const CBlockIndex& blockindex = *CHECK_NONFATAL(WITH_LOCK(cs_main, return chainman.m_blockman.LookupBlockIndex(filter.GetBlockHash())));

                            if (!CheckBlockFilterMatches(chainman.m_blockman, blockindex, needle_set)) {
                                continue;
                            }
                        }

                        LOCK(cs_relevant_blocks);
                        relevant_blocks.push_back(filter.GetBlockHash().GetHex());
                    }
                }
            }
            start_index = end_range;

            // update progress
            int blocks_processed = end_range->nHeight - start_block_height;
            if (total_blocks_to_process > 0) { // avoid division by zero
                g_scanfilter_progress = (int)(100.0 / total_blocks_to_process * blocks_processed);
            } else {
                g_scanfilter_progress = 100;
            }
            g_scanfilter_progress_height = end_range->nHeight;

        // Finish if we reached the stop block
        } while (start_index != stop_block);

        ret.pushKV("from_height", start_block_height);
        ret.pushKV("to_height", start_index->nHeight); // start_index is always the last scanned block here
        LOCK(cs_relevant_blocks);
        ret.pushKV("relevant_blocks", std::move(relevant_blocks));
        ret.pushKV("completed", completed);
        reserver.release(); // ensure this is before cs_relevant_blocks is released, so status doesn't try to use moved relevant_blocks
    }
    else {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid action '%s'", request.params[0].get_str()));
    }
    return ret;
},
    };
}

static RPCHelpMan getdescriptoractivity()
{
    return RPCHelpMan{"getdescriptoractivity",
        "\nGet spend and receive activity associated with a set of descriptors for a set of blocks. "
        "This command pairs well with the `relevant_blocks` output of `scanblocks()`.\n"
        "This call may take several minutes. If you encounter timeouts, try specifying no RPC timeout (btx-cli -rpcclienttimeout=0)",
        {
            RPCArg{"blockhashes", RPCArg::Type::ARR, RPCArg::Optional::NO, "The list of blockhashes to examine for activity. Order doesn't matter. Must be along main chain or an error is thrown.\n", {
                {"blockhash", RPCArg::Type::STR_HEX, RPCArg::Optional::OMITTED, "A valid blockhash"},
            }},
            RPCArg{"scanobjects", RPCArg::Type::ARR, RPCArg::Optional::NO, "The list of descriptors (scan objects) to examine for activity. Every scan object is either a string descriptor or an object:",
                {
                    {"descriptor", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "An output descriptor"},
                    output_descriptor_obj,
                },
                RPCArgOptions{.oneline_description="[scanobjects,...]"},
            },
            {"include_mempool", RPCArg::Type::BOOL, RPCArg::Default{true}, "Whether to include unconfirmed activity"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::ARR, "activity", "events", {
                    {RPCResult::Type::OBJ, "", "", {
                        {RPCResult::Type::STR, "type", "always 'spend'"},
                        {RPCResult::Type::STR_AMOUNT, "amount", "The total amount in " + CURRENCY_UNIT + " of the spent output"},
                        {RPCResult::Type::STR_HEX, "blockhash", /*optional=*/true, "The blockhash this spend appears in (omitted if unconfirmed)"},
                        {RPCResult::Type::NUM, "height", /*optional=*/true, "Height of the spend (omitted if unconfirmed)"},
                        {RPCResult::Type::STR_HEX, "spend_txid", "The txid of the spending transaction"},
                        {RPCResult::Type::NUM, "spend_vin", "The input index of the spend"},
                        {RPCResult::Type::STR_HEX, "prevout_txid", "The txid of the prevout"},
                        {RPCResult::Type::NUM, "prevout_vout", "The vout of the prevout"},
                        {RPCResult::Type::OBJ, "prevout_spk", "", ScriptPubKeyDoc()},
                    }},
                    {RPCResult::Type::OBJ, "", "", {
                        {RPCResult::Type::STR, "type", "always 'receive'"},
                        {RPCResult::Type::STR_AMOUNT, "amount", "The total amount in " + CURRENCY_UNIT + " of the new output"},
                        {RPCResult::Type::STR_HEX, "blockhash", /*optional=*/true, "The block that this receive is in (omitted if unconfirmed)"},
                        {RPCResult::Type::NUM, "height", /*optional=*/true, "The height of the receive (omitted if unconfirmed)"},
                        {RPCResult::Type::STR_HEX, "txid", "The txid of the receiving transaction"},
                        {RPCResult::Type::NUM, "vout", "The vout of the receiving output"},
                        {RPCResult::Type::OBJ, "output_spk", "", ScriptPubKeyDoc()},
                    }},
                    // NOTE is the skip_type_check avoidable with a heterogeneous ARR?
                }, /*skip_type_check=*/true},
            },
        },
        RPCExamples{
            HelpExampleCli("getdescriptoractivity", "'[\"000000000000000000001347062c12fded7c528943c8ce133987e2e2f5a840ee\"]' '[\"addr(" + EXAMPLE_ADDRESS[0] + ")\"]'")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    UniValue ret(UniValue::VOBJ);
    UniValue activity(UniValue::VARR);
    NodeContext& node = EnsureAnyNodeContext(request.context);
    ChainstateManager& chainman = EnsureChainman(node);

    struct CompareByHeightAscending {
        bool operator()(const CBlockIndex* a, const CBlockIndex* b) const {
            return a->nHeight < b->nHeight;
        }
    };

    std::set<const CBlockIndex*, CompareByHeightAscending> blockindexes_sorted;

    {
        // Validate all given blockhashes, and ensure blocks are along a single chain.
        LOCK(::cs_main);
        for (const UniValue& blockhash : request.params[0].get_array().getValues()) {
            uint256 bhash = ParseHashV(blockhash, "blockhash");
            CBlockIndex* pindex = chainman.m_blockman.LookupBlockIndex(bhash);
            if (!pindex) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
            }
            if (!chainman.ActiveChain().Contains(pindex)) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, "Block is not in main chain");
            }
            blockindexes_sorted.insert(pindex);
        }
    }

    std::set<CScript> scripts_to_watch;

    // Determine scripts to watch.
    for (const UniValue& scanobject : request.params[1].get_array().getValues()) {
        FlatSigningProvider provider;
        std::vector<CScript> scripts = EvalDescriptorStringOrObject(scanobject, provider);

        for (const CScript& script : scripts) {
            scripts_to_watch.insert(script);
        }
    }

    const auto AddSpend = [&](
            const CScript& spk,
            const CAmount val,
            const CTransactionRef& tx,
            int vin,
            const CTxIn& txin,
            const CBlockIndex* index
            ) {
        UniValue event(UniValue::VOBJ);
        UniValue spkUv(UniValue::VOBJ);
        ScriptToUniv(spk, /*out=*/spkUv, /*include_hex=*/true, /*include_address=*/true);

        event.pushKV("type", "spend");
        event.pushKV("amount", ValueFromAmount(val));
        if (index) {
            event.pushKV("blockhash", index->GetBlockHash().ToString());
            event.pushKV("height", index->nHeight);
        }
        event.pushKV("spend_txid", tx->GetHash().ToString());
        event.pushKV("spend_vin", vin);
        event.pushKV("prevout_txid", txin.prevout.hash.ToString());
        event.pushKV("prevout_vout", txin.prevout.n);
        event.pushKV("prevout_spk", spkUv);

        return event;
    };

    const auto AddReceive = [&](const CTxOut& txout, const CBlockIndex* index, int vout, const CTransactionRef& tx) {
        UniValue event(UniValue::VOBJ);
        UniValue spkUv(UniValue::VOBJ);
        ScriptToUniv(txout.scriptPubKey, /*out=*/spkUv, /*include_hex=*/true, /*include_address=*/true);

        event.pushKV("type", "receive");
        event.pushKV("amount", ValueFromAmount(txout.nValue));
        if (index) {
            event.pushKV("blockhash", index->GetBlockHash().ToString());
            event.pushKV("height", index->nHeight);
        }
        event.pushKV("txid", tx->GetHash().ToString());
        event.pushKV("vout", vout);
        event.pushKV("output_spk", spkUv);

        return event;
    };

    BlockManager* blockman;
    Chainstate& active_chainstate = chainman.ActiveChainstate();
    {
        LOCK(::cs_main);
        blockman = CHECK_NONFATAL(&active_chainstate.m_blockman);
    }

    for (const CBlockIndex* blockindex : blockindexes_sorted) {
        const CBlock block{GetBlockChecked(chainman.m_blockman, *blockindex)};
        const CBlockUndo block_undo{GetUndoChecked(*blockman, *blockindex)};

        for (size_t i = 0; i < block.vtx.size(); ++i) {
            const auto& tx = block.vtx.at(i);

            if (!tx->IsCoinBase()) {
                // skip coinbase; spends can't happen there.
                const auto& txundo = block_undo.vtxundo.at(i - 1);

                for (size_t vin_idx = 0; vin_idx < tx->vin.size(); ++vin_idx) {
                    const auto& coin = txundo.vprevout.at(vin_idx);
                    const auto& txin = tx->vin.at(vin_idx);
                    if (scripts_to_watch.contains(coin.out.scriptPubKey)) {
                        activity.push_back(AddSpend(
                                    coin.out.scriptPubKey, coin.out.nValue, tx, vin_idx, txin, blockindex));
                    }
                }
            }

            for (size_t vout_idx = 0; vout_idx < tx->vout.size(); ++vout_idx) {
                const auto& vout = tx->vout.at(vout_idx);
                if (scripts_to_watch.contains(vout.scriptPubKey)) {
                    activity.push_back(AddReceive(vout, blockindex, vout_idx, tx));
                }
            }
        }
    }

    bool search_mempool = true;
    if (!request.params[2].isNull()) {
        search_mempool = request.params[2].get_bool();
    }

    if (search_mempool) {
        const CTxMemPool& mempool = EnsureMemPool(node);
        LOCK(::cs_main);
        LOCK(mempool.cs);
        const CCoinsViewCache& coins_view = &active_chainstate.CoinsTip();

        for (const CTxMemPoolEntry& e : mempool.entryAll()) {
            const auto& tx = e.GetSharedTx();

            for (size_t vin_idx = 0; vin_idx < tx->vin.size(); ++vin_idx) {
                CScript scriptPubKey;
                CAmount value;
                const auto& txin = tx->vin.at(vin_idx);
                std::optional<Coin> coin = coins_view.GetCoin(txin.prevout);

                // Check if the previous output is in the chain
                if (!coin) {
                    // If not found in the chain, check the mempool. Likely, this is a
                    // child transaction of another transaction in the mempool.
                    CTransactionRef prev_tx = CHECK_NONFATAL(mempool.get(txin.prevout.hash));

                    if (txin.prevout.n >= prev_tx->vout.size()) {
                        throw std::runtime_error("Invalid output index");
                    }
                    const CTxOut& out = prev_tx->vout[txin.prevout.n];
                    scriptPubKey = out.scriptPubKey;
                    value = out.nValue;
                } else {
                    // Coin found in the chain
                    const CTxOut& out = coin->out;
                    scriptPubKey = out.scriptPubKey;
                    value = out.nValue;
                }

                if (scripts_to_watch.contains(scriptPubKey)) {
                    UniValue event(UniValue::VOBJ);
                    activity.push_back(AddSpend(
                                scriptPubKey, value, tx, vin_idx, txin, nullptr));
                }
            }

            for (size_t vout_idx = 0; vout_idx < tx->vout.size(); ++vout_idx) {
                const auto& vout = tx->vout.at(vout_idx);
                if (scripts_to_watch.contains(vout.scriptPubKey)) {
                    activity.push_back(AddReceive(vout, nullptr, vout_idx, tx));
                }
            }
        }
    }

    ret.pushKV("activity", activity);
    return ret;
},
    };
}

static RPCHelpMan getblockfilter()
{
    return RPCHelpMan{"getblockfilter",
                "\nRetrieve a BIP 157 content filter for a particular block.\n",
                {
                    {"blockhash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The hash of the block"},
                    {"filtertype", RPCArg::Type::STR, RPCArg::Default{BlockFilterTypeName(BlockFilterType::BASIC)}, "The type name of the filter, values: " + ListBlockFilterTypes()},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR_HEX, "filter", "the hex-encoded filter data"},
                        {RPCResult::Type::STR_HEX, "header", "the hex-encoded filter header"},
                    }},
                RPCExamples{
                    HelpExampleCli("getblockfilter", "\"00000000c937983704a73af28acdec37b049d214adbda81d7e2a3dd146f6ed09\" \"basic\"") +
                    HelpExampleRpc("getblockfilter", "\"00000000c937983704a73af28acdec37b049d214adbda81d7e2a3dd146f6ed09\", \"basic\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    uint256 block_hash = ParseHashV(request.params[0], "blockhash");
    std::string filtertype_name = BlockFilterTypeName(BlockFilterType::BASIC);
    if (!request.params[1].isNull()) {
        filtertype_name = request.params[1].get_str();
    }

    BlockFilterType filtertype;
    if (!BlockFilterTypeByName(filtertype_name, filtertype)) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Unknown filtertype");
    }

    BlockFilterIndex* index = GetBlockFilterIndex(filtertype);
    if (!index) {
        throw JSONRPCError(RPC_MISC_ERROR, "Index is not enabled for filtertype " + filtertype_name);
    }

    const CBlockIndex* block_index;
    bool block_was_connected;
    {
        ChainstateManager& chainman = EnsureAnyChainman(request.context);
        LOCK(cs_main);
        block_index = chainman.m_blockman.LookupBlockIndex(block_hash);
        if (!block_index) {
            throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
        }
        block_was_connected = block_index->IsValid(BLOCK_VALID_SCRIPTS);
    }

    bool index_ready = index->BlockUntilSyncedToCurrentChain();

    BlockFilter filter;
    uint256 filter_header;
    if (!index->LookupFilter(block_index, filter) ||
        !index->LookupFilterHeader(block_index, filter_header)) {
        int err_code;
        std::string errmsg = "Filter not found.";

        if (!block_was_connected) {
            err_code = RPC_INVALID_ADDRESS_OR_KEY;
            errmsg += " Block was not connected to active chain.";
        } else if (!index_ready) {
            err_code = RPC_MISC_ERROR;
            errmsg += " Block filters are still in the process of being indexed.";
        } else {
            err_code = RPC_INTERNAL_ERROR;
            errmsg += " This error is unexpected and indicates index corruption.";
        }

        throw JSONRPCError(err_code, errmsg);
    }

    UniValue ret(UniValue::VOBJ);
    ret.pushKV("filter", HexStr(filter.GetEncodedFilter()));
    ret.pushKV("header", filter_header.GetHex());
    return ret;
},
    };
}

/**
 * RAII class that disables the network in its constructor and enables it in its
 * destructor.
 */
class NetworkDisable
{
    CConnman& m_connman;
public:
    NetworkDisable(CConnman& connman) : m_connman(connman) {
        m_connman.SetNetworkActive(false);
        if (m_connman.GetNetworkActive()) {
            throw JSONRPCError(RPC_MISC_ERROR, "Network activity could not be suspended.");
        }
    };
    ~NetworkDisable() {
        m_connman.SetNetworkActive(true);
    };
};

/**
 * RAII class that temporarily rolls back the local chain in it's constructor
 * and rolls it forward again in it's destructor.
 */
class TemporaryRollback
{
    ChainstateManager& m_chainman;
    const CBlockIndex& m_invalidate_index;
public:
    TemporaryRollback(ChainstateManager& chainman, const CBlockIndex& index) : m_chainman(chainman), m_invalidate_index(index) {
        InvalidateBlock(m_chainman, m_invalidate_index.GetBlockHash());
    };
    ~TemporaryRollback() {
        ReconsiderBlock(m_chainman, m_invalidate_index.GetBlockHash());
    };
};

/**
 * Serialize the UTXO set to a file for loading elsewhere.
 *
 * @see SnapshotMetadata
 */
static RPCHelpMan dumptxoutset()
{
    static const std::vector<std::pair<std::string, coinascii_cb_t>> ascii_types{
        {"txid",         [](const COutPoint& k, const Coin& c) { return k.hash.GetHex(); }},
        {"vout",         [](const COutPoint& k, const Coin& c) { return util::ToString(static_cast<int32_t>(k.n)); }},
        {"value",        [](const COutPoint& k, const Coin& c) { return util::ToString(c.out.nValue); }},
        {"coinbase",     [](const COutPoint& k, const Coin& c) { return util::ToString(c.fCoinBase); }},
        {"height",       [](const COutPoint& k, const Coin& c) { return util::ToString(static_cast<uint32_t>(c.nHeight)); }},
        {"scriptPubKey", [](const COutPoint& k, const Coin& c) { return HexStr(c.out.scriptPubKey); }},
        // add any other desired items here
    };

    std::vector<RPCArg> ascii_args;
    std::transform(std::begin(ascii_types), std::end(ascii_types), std::back_inserter(ascii_args),
            [](const std::pair<std::string, coinascii_cb_t>& t) { return RPCArg{t.first, RPCArg::Type::STR, RPCArg::Optional::OMITTED, "Info to write for a given UTXO"}; });

    return RPCHelpMan{
        "dumptxoutset",
        "Write the UTXO set to a file. This can be used in loadtxoutset afterwards if this snapshot height is supported in the chainparams as well.\n\n"
        "Unless the \"latest\" type is requested, the node will roll back to the requested height and network activity will be suspended during this process. "
        "Because of this it is discouraged to interact with the node in any other way during the execution of this call to avoid inconsistent results and race conditions, particularly RPCs that interact with blockstorage.\n\n"
        "This call may take several minutes. Make sure to use no RPC timeout (btx-cli -rpcclienttimeout=0)",
        {
            {"path", RPCArg::Type::STR, RPCArg::Optional::NO, "Path to the output file. If relative, will be prefixed by datadir."},
            {"type|format", {RPCArg::Type::STR, RPCArg::Type::ARR}, RPCArg::Default(""), "The type of snapshot to create. Can be \"latest\" to create a snapshot of the current UTXO set or \"rollback\" to temporarily roll back the state of the node to a historical block before creating the snapshot of a historical UTXO set. This parameter can be omitted if a separate \"rollback\" named parameter is specified indicating the height or hash of a specific historical block. If \"rollback\" is specified and separate \"rollback\" named parameter is not specified, this will roll back to the latest valid snapshot block that can currently be loaded with loadtxoutset."},
            {"options|show_header", {RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Type::BOOL}, RPCArg::Optional::OMITTED, "",
                {
                    {"format", RPCArg::Type::ARR, RPCArg::DefaultHint{"compact serialized format"},
                                                "If no argument is provided, a compact binary serialized format is used; otherwise only requested items "
                                                "available below are written in ASCII format (if an empty array is provided, all items are written in ASCII).",
                                                ascii_args,
                                                RPCArgOptions{.oneline_description="format", .also_positional = true}},
                    {"rollback", RPCArg::Type::NUM, RPCArg::Optional::OMITTED,
                        "Height or hash of the block to roll back to before creating the snapshot. Note: The further this number is from the tip, the longer this process will take. Consider setting a higher -rpcclienttimeout value in this case.",
                    RPCArgOptions{.skip_type_check = true, .type_str = {"", "string or numeric"}}},
                    {"show_header", RPCArg::Type::BOOL, RPCArg::Default{true}, "Whether to include the header line in non-serialized (ASCII) mode", RPCArgOptions{.also_positional = true}},
                    {"separator", RPCArg::Type::STR, RPCArg::Default{","}, "Field separator to use in non-serialized (ASCII) mode", RPCArgOptions{.also_positional = true}},
                },
            },
            {"separator", RPCArg::Type::STR, RPCArg::Optional::OMITTED, "", RPCArgOptions{.hidden=true}},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::NUM, "coins_written", "the number of coins written in the snapshot"},
                    {RPCResult::Type::STR_HEX, "base_hash", "the hash of the base of the snapshot"},
                    {RPCResult::Type::NUM, "base_height", "the height of the base of the snapshot"},
                    {RPCResult::Type::STR, "path", "the absolute path that the snapshot was written to"},
                    {RPCResult::Type::STR_HEX, "txoutset_hash", "the hash of the UTXO set contents"},
                    {RPCResult::Type::NUM, "nchaintx", "the number of transactions in the chain up to and including the base block"},
                    {RPCResult::Type::STR, "shielded_retention_profile", "the shielded retained-state profile active during snapshot creation (`externalized` by default, `full_commitment_index` for the secondary dev/audit mode)"},
                    {RPCResult::Type::BOOL, "retain_shielded_commitment_index", "whether the shielded commitment-position index is being retained on disk"},
                    {RPCResult::Type::STR_HEX, "shielded_state_pin", /*optional=*/true, "the consensus commitment to the serialized shielded state, when the snapshot format includes a shielded section"},
                }
        },
        RPCExamples{
            HelpExampleCli("-rpcclienttimeout=0 dumptxoutset", "utxo.dat latest") +
            HelpExampleCli("-rpcclienttimeout=0 dumptxoutset", "utxo.dat rollback") +
            HelpExampleCli("-rpcclienttimeout=0 -named dumptxoutset", R"(utxo.dat rollback=853456)")
            +
            HelpExampleCli("-rpcclienttimeout=0 -named dumptxoutset", "utxo.dat type=latest format='[]'") +
            HelpExampleCli("-rpcclienttimeout=0 -named dumptxoutset", "utxo.dat type=latest format='[\"txid\", \"vout\"]' show_header=false separator=':'")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    EnsureNotWalletRestricted(request);

    NodeContext& node = EnsureAnyNodeContext(request.context);
    const CBlockIndex* tip{WITH_LOCK(::cs_main, return node.chainman->ActiveChain().Tip())};
    const CBlockIndex* target_index{nullptr};
    std::string snapshot_type;
    UniValue options{request.params[2].isObject() ? request.params[2] : UniValue::VOBJ};

    const UniValue& hr_format = [&]() -> const UniValue& {
        if (options["format"].isNull() && request.params[1].isArray()) {
            // Knots 0.20.0-28.1 compatibility
            snapshot_type = "latest";
            return request.params[1];
        }
        snapshot_type = self.Arg<std::string>("type");
        return options["format"];
    }();
    const bool is_human_readable = !hr_format.isNull();
    const bool show_header = [&] {
        if (!options["show_header"].isNull()) {  // only possible of options is an Object
            return options["show_header"].get_bool();
        }
        if (is_human_readable && request.params[2].isBool()) {
            // Knots 0.20.0-28.1 compatibility
            return request.params[2].get_bool();
        }
        if (!request.params[2].isNull()) request.params[2].get_obj();  // type check skipped earlier
        return true;
    }();
    const auto separator = [&] {
        const bool null_separator_in_options{options["separator"].isNull()};
        if (null_separator_in_options && is_human_readable && request.params[3].isStr()) {
            return MakeByteSpan(request.params[3].get_str());
        }
        if (!request.params[3].isNull()) {
            throw std::runtime_error(self.ToString());
        }
        if (null_separator_in_options) {
            return MakeByteSpan(",").first(1);
        }
        return MakeByteSpan(options["separator"].get_str());
    }();

    if (options.exists("rollback")) {
        if (!snapshot_type.empty() && snapshot_type != "rollback") {
            throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid snapshot type \"%s\" specified with rollback option", snapshot_type));
        }
        target_index = ParseHashOrHeight(options["rollback"], *node.chainman);
    } else if (snapshot_type == "rollback") {
        auto snapshot_heights = node.chainman->GetParams().GetAvailableSnapshotHeights();
        CHECK_NONFATAL(snapshot_heights.size() > 0);
        snapshot_heights.erase(
            std::remove_if(
                snapshot_heights.begin(),
                snapshot_heights.end(),
                [tip](int height) { return tip == nullptr || height > tip->nHeight; }),
            snapshot_heights.end());
        if (snapshot_heights.empty()) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "No configured snapshot height exists at or before the current tip");
        }
        const auto max_height = std::max_element(snapshot_heights.begin(), snapshot_heights.end());
        target_index = ParseHashOrHeight(*max_height, *node.chainman);
    } else if (snapshot_type == "latest") {
        target_index = tip;
    } else {
        throw JSONRPCError(RPC_INVALID_PARAMETER, strprintf("Invalid snapshot type \"%s\" specified. Please specify \"rollback\" or \"latest\"", snapshot_type));
    }

    // handle optional ASCII parameters
    std::vector<std::pair<std::string, coinascii_cb_t>> requested;
    if (is_human_readable) {
        const auto& arr = hr_format.get_array();
        const std::unordered_map<std::string, coinascii_cb_t> ascii_map(std::begin(ascii_types), std::end(ascii_types));
        for (size_t i = 0; i < arr.size(); ++i) {
            const auto it = ascii_map.find(arr[i].get_str());
            if (it == std::end(ascii_map))
                throw JSONRPCError(RPC_INVALID_PARAMETER, "unable to find item '"+arr[i].get_str()+"'");

            requested.emplace_back(*it);
        }

        // if nothing was found, shows everything by default
        if (requested.size() == 0)
            requested = ascii_types;
    }

    const ArgsManager& args{EnsureAnyArgsman(request.context)};
    const fs::path path = fsbridge::AbsPathJoin(args.GetDataDirNet(), fs::u8path(request.params[0].get_str()));
    const auto path_info{fs::status(path)};
    // Write to a temporary path and then move into `path` on completion
    // to avoid confusion due to an interruption.
    const fs::path temppath = fs::is_fifo(path_info) ? path : // If a named pipe is passed, write directly to it
        fsbridge::AbsPathJoin(args.GetDataDirNet(), fs::u8path(request.params[0].get_str() + ".incomplete"));

    if (fs::exists(path_info) && !fs::is_fifo(path_info)) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            path.utf8string() + " already exists. If you are sure this is what you want, "
            "move it out of the way first");
    }

    FILE* file{fsbridge::fopen(temppath, !is_human_readable ? "wb" : "w")};
    AutoFile afile{file};
    if (afile.IsNull()) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            "Couldn't open file " + temppath.utf8string() + " for writing.");
    }

    CConnman& connman = EnsureConnman(node);
    const CBlockIndex* invalidate_index{nullptr};
    std::optional<NetworkDisable> disable_network;
    std::optional<TemporaryRollback> temporary_rollback;

    // If the user wants to dump the txoutset of the current tip, we don't have
    // to roll back at all
    if (target_index != tip) {
        // If the node is running in pruned mode we ensure all necessary block
        // data is available before starting to roll back.
        if (node.chainman->m_blockman.IsPruneMode()) {
            LOCK(node.chainman->GetMutex());
            const CBlockIndex* current_tip{node.chainman->ActiveChain().Tip()};
            const CBlockIndex* first_block{node.chainman->m_blockman.GetFirstBlock(*current_tip, /*status_mask=*/BLOCK_HAVE_MASK)};
            if (first_block->nHeight > target_index->nHeight) {
                throw JSONRPCError(RPC_MISC_ERROR, "Could not roll back to requested height since necessary block data is already pruned.");
            }
        }

        // Suspend network activity for the duration of the process when we are
        // rolling back the chain to get a utxo set from a past height. We do
        // this so we don't punish peers that send us that send us data that
        // seems wrong in this temporary state. For example a normal new block
        // would be classified as a block connecting an invalid block.
        // Skip if the network is already disabled because this
        // automatically re-enables the network activity at the end of the
        // process which may not be what the user wants.
        if (connman.GetNetworkActive()) {
            disable_network.emplace(connman);
        }

        invalidate_index = WITH_LOCK(::cs_main, return node.chainman->ActiveChain().Next(target_index));
        temporary_rollback.emplace(*node.chainman, *invalidate_index);
    }

    Chainstate* chainstate;
    std::unique_ptr<CCoinsViewCursor> cursor;
    CCoinsStats stats;
    CapturedShieldedSnapshot captured_shielded;
    const CapturedShieldedSnapshot* captured_shielded_ptr{nullptr};
    {
        // Lock the chainstate before calling PrepareUtxoSnapshot, to be able
        // to get a UTXO database cursor while the chain is pointing at the
        // target block. After that, release the lock while calling
        // WriteUTXOSnapshot. The cursor will remain valid and be used by
        // WriteUTXOSnapshot to write a consistent snapshot even if the
        // chainstate changes.
        LOCK(node.chainman->GetMutex());
        chainstate = &node.chainman->ActiveChainstate();
        // In case there is any issue with a block being read from disk we need
        // to stop here, otherwise the dump could still be created for the wrong
        // height.
        // The new tip could also not be the target block if we have a stale
        // sister block of invalidate_index. This block (or a descendant) would
        // be activated as the new tip and we would not get to new_tip_index.
        if (target_index != chainstate->m_chain.Tip()) {
            LogWarning("dumptxoutset failed to roll back to requested height, reverting to tip.\n");
            throw JSONRPCError(RPC_MISC_ERROR, "Could not roll back to requested height.");
        } else {
            std::tie(cursor, stats, tip) = PrepareUTXOSnapshot(*chainstate, node.rpc_interruption_point);
            if (!is_human_readable) {
                std::string shielded_err;
                if (!node::CaptureShieldedSection(*chainstate, tip, captured_shielded.bytes,
                                                  captured_shielded.state_pin, shielded_err)) {
                    throw JSONRPCError(RPC_INTERNAL_ERROR, shielded_err);
                }
                captured_shielded_ptr = &captured_shielded;
            }
        }
    }

    UniValue result = WriteUTXOSnapshot(
                                        is_human_readable,
                                        show_header, separator, requested,
                                        *chainstate,
                                        cursor.get(),
                                        &stats,
                                        tip,
                                        std::move(afile),
                                        path,
                                        temppath,
                                        node.rpc_interruption_point,
                                        captured_shielded_ptr);
    if (!fs::is_fifo(path_info)) fs::rename(temppath, path);

    result.pushKV("path", path.utf8string());
    return result;
},
    };
}

std::tuple<std::unique_ptr<CCoinsViewCursor>, CCoinsStats, const CBlockIndex*>
PrepareUTXOSnapshot(
    Chainstate& chainstate,
    const std::function<void()>& interruption_point)
{
    std::unique_ptr<CCoinsViewCursor> pcursor;
    std::optional<CCoinsStats> maybe_stats;
    const CBlockIndex* tip;

    {
        // We need to lock cs_main to ensure that the coinsdb isn't written to
        // between (i) flushing coins cache to disk (coinsdb), (ii) getting stats
        // based upon the coinsdb, and (iii) constructing a cursor to the
        // coinsdb for use in WriteUTXOSnapshot.
        //
        // Cursors returned by leveldb iterate over snapshots, so the contents
        // of the pcursor will not be affected by simultaneous writes during
        // use below this block.
        //
        // See discussion here:
        //   https://github.com/bitcoin/bitcoin/pull/15606#discussion_r274479369
        //
        AssertLockHeld(::cs_main);

        chainstate.ForceFlushStateToDisk(/*wipe_cache=*/false);

        maybe_stats = GetUTXOStats(&chainstate.CoinsDB(), chainstate.m_blockman, CoinStatsHashType::HASH_SERIALIZED, interruption_point);
        if (!maybe_stats) {
            throw JSONRPCError(RPC_INTERNAL_ERROR, "Unable to read UTXO set");
        }

        pcursor = chainstate.CoinsDB().Cursor();
        tip = CHECK_NONFATAL(chainstate.m_blockman.LookupBlockIndex(maybe_stats->hashBlock));
    }

    return {std::move(pcursor), *CHECK_NONFATAL(maybe_stats), tip};
}

UniValue WriteUTXOSnapshot(
    const bool is_human_readable,
    const bool show_header,
    const Span<const std::byte>& separator,
    const std::vector<std::pair<std::string, coinascii_cb_t>>& requested,
    Chainstate& chainstate,
    CCoinsViewCursor* pcursor,
    CCoinsStats* maybe_stats,
    const CBlockIndex* tip,
    AutoFile&& afile,
    const fs::path& path,
    const fs::path& temppath,
    const std::function<void()>& interruption_point,
    const CapturedShieldedSnapshot* pre_captured_shielded)
{
    LOG_TIME_SECONDS(strprintf("writing UTXO snapshot at height %s (%s) to file %s (via %s)",
        tip->nHeight, tip->GetBlockHash().ToString(),
        fs::PathToString(path), fs::PathToString(temppath)));

    // used when human readable format is requested
    const auto line_separator = MakeByteSpan("\n").first(1);

    std::optional<ShieldedSnapshotSectionHeader> shielded_section;
    if (!is_human_readable) {
    if (pre_captured_shielded == nullptr) {
        LOCK(::cs_main);
        if (!chainstate.m_chainman.EnsureShieldedStateInitialized()) {
            throw std::ios_base::failure("Failed to initialize BTX shielded state for snapshot");
        }
        shielded_section = chainstate.m_chainman.GetShieldedSnapshotSectionHeader(chainstate, tip);
    }
    SnapshotMetadata metadata{chainstate.m_chainman.GetParams().MessageStart(), tip->GetBlockHash(), maybe_stats->coins_count};

    afile << metadata;
    } else if (show_header) {
        afile.write(MakeByteSpan("#(blockhash " + tip->GetBlockHash().ToString() + " ) "));
        for (auto it = std::begin(requested); it != std::end(requested); ++it) {
            if (it != std::begin(requested)) {
                afile.write(separator);
            }
            afile.write(MakeByteSpan(it->first));
        }
        afile.write(line_separator);
    }

    COutPoint key;
    Txid last_hash;
    Coin coin;
    unsigned int iter{0};
    size_t written_coins_count{0};
    std::vector<std::pair<uint32_t, Coin>> coins;

    // To reduce space the serialization format of the snapshot avoids
    // duplication of tx hashes. The code takes advantage of the guarantee by
    // leveldb that keys are lexicographically sorted.
    // In the coins vector we collect all coins that belong to a certain tx hash
    // (key.hash) and when we have them all (key.hash != last_hash) we write
    // them to file using the below lambda function.
    // See also https://github.com/bitcoin/bitcoin/issues/25675
    auto write_coins_to_file = [&](AutoFile& afile, const Txid& last_hash, const std::vector<std::pair<uint32_t, Coin>>& coins, size_t& written_coins_count) {
        afile << last_hash;
        WriteCompactSize(afile, coins.size());
        for (const auto& [n, coin] : coins) {
            WriteCompactSize(afile, n);
            afile << coin;
            ++written_coins_count;
        }
    };

    pcursor->GetKey(key);
    last_hash = key.hash;
    while (pcursor->Valid()) {
        if (iter % 5000 == 0) interruption_point();
        ++iter;
        if (pcursor->GetKey(key) && pcursor->GetValue(coin)) {
            if (!is_human_readable) {
            if (key.hash != last_hash) {
                write_coins_to_file(afile, last_hash, coins, written_coins_count);
                last_hash = key.hash;
                coins.clear();
            }
            coins.emplace_back(key.n, coin);
            } else {
                for (auto it = std::begin(requested); it != std::end(requested); ++it) {
                    if (it != std::begin(requested))
                        afile.write(separator);
                    afile.write(MakeByteSpan(it->second(key, coin)));
                }
                afile.write(line_separator);
                ++written_coins_count;
            }
        }
        pcursor->Next();
    }

    if (!coins.empty()) {
        write_coins_to_file(afile, last_hash, coins, written_coins_count);
    }

    CHECK_NONFATAL(written_coins_count == maybe_stats->coins_count);

    std::optional<uint256> shielded_state_pin;
    if (!is_human_readable) {
        if (pre_captured_shielded != nullptr) {
            afile.write(MakeByteSpan(pre_captured_shielded->bytes));
            shielded_state_pin = pre_captured_shielded->state_pin;
        } else {
            CHECK_NONFATAL(shielded_section.has_value());
            afile << *shielded_section;

            LOCK(::cs_main);
            std::string shielded_error;
            if (!chainstate.m_chainman.AppendShieldedSnapshotPayload(
                    afile, *shielded_section, chainstate, tip, shielded_error)) {
                throw std::ios_base::failure(shielded_error);
            }
            // Closed post-disable dumps pin the empty frozen section (same
            // 94343b76… value as 55000 through 199300). Live pre-close dumps
            // still hash the stores that produced the section.
            if (shielded_section->IsClosedFrozenSection()) {
                shielded_state_pin = chainstate.m_chainman.ComputeClosedShieldedSnapshotStatePin();
            } else {
                shielded_state_pin = chainstate.m_chainman.ComputeShieldedSnapshotStatePin();
            }
        }
    }

    if (afile.fclose() != 0) {
        throw std::ios_base::failure(
            strprintf("Error closing %s: %s", fs::PathToString(temppath), SysErrorString(errno)));
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("coins_written", written_coins_count);
    result.pushKV("base_hash", tip->GetBlockHash().ToString());
    result.pushKV("base_height", tip->nHeight);
    result.pushKV("path", path.utf8string());
    result.pushKV("txoutset_hash", maybe_stats->hashSerialized.ToString());
    result.pushKV("nchaintx", tip->m_chain_tx_count);
    result.pushKV("shielded_retention_profile",
                  chainstate.m_chainman.RetainShieldedCommitmentIndex() ? "full_commitment_index"
                                                                        : "externalized");
    result.pushKV("retain_shielded_commitment_index",
                  chainstate.m_chainman.RetainShieldedCommitmentIndex());
    if (shielded_state_pin.has_value()) {
        // DS-3: hardcode this into AssumeutxoData.shielded_state_commitment for this snapshot height to
        // enforce shielded-state validation on loadtxoutset (null/absent == not pinned == legacy skip).
        result.pushKV("shielded_state_pin", shielded_state_pin->GetHex());
        LogPrintf("[snapshot] BTX shielded_state_pin at height %d = %s\n",
                  tip->nHeight, shielded_state_pin->GetHex());
    }
    return result;
}

UniValue CreateUTXOSnapshot(
    node::NodeContext& node,
    Chainstate& chainstate,
    AutoFile&& afile,
    const fs::path& path,
    const fs::path& tmppath)
{
    std::unique_ptr<CCoinsViewCursor> cursor;
    CCoinsStats stats;
    const CBlockIndex* tip{nullptr};
    CapturedShieldedSnapshot captured_shielded;
    {
        LOCK(::cs_main);
        std::tie(cursor, stats, tip) = PrepareUTXOSnapshot(chainstate, node.rpc_interruption_point);
        std::string shielded_err;
        if (!node::CaptureShieldedSection(chainstate, tip, captured_shielded.bytes,
                                          captured_shielded.state_pin, shielded_err)) {
            throw JSONRPCError(RPC_INTERNAL_ERROR, shielded_err);
        }
    }
    return WriteUTXOSnapshot(
                             false, false, Span<std::byte>(), {},
                             chainstate,
                             cursor.get(),
                             &stats,
                             tip,
                             std::move(afile),
                             path,
                             tmppath,
                             node.rpc_interruption_point,
                             &captured_shielded);
}

static RPCHelpMan loadtxoutset()
{
    return RPCHelpMan{
        "loadtxoutset",
        "Load the serialized UTXO set from a file.\n"
        "Once this snapshot is loaded, its contents will be "
        "deserialized into a second chainstate data structure, which is then used to sync to "
        "the network's tip. "
        "Meanwhile, the original chainstate will complete the initial block download process in "
        "the background, eventually validating up to the block that the snapshot is based upon.\n\n"

        "The result is a usable btxd instance that is current with the network tip in a "
        "matter of minutes rather than hours. UTXO snapshot are typically obtained from "
        "third-party sources (HTTP, torrent, etc.) which is reasonable since their "
        "contents are always checked by hash.\n\n"

        "You can find more information on this process in the `assumeutxo` design "
        "document (<https://github.com/bitcoin/bitcoin/blob/master/doc/design/assumeutxo.md>).",
        {
            {"path",
                RPCArg::Type::STR,
                RPCArg::Optional::NO,
                "path to the snapshot file. If relative, will be prefixed by datadir."},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::NUM, "coins_loaded", "the number of coins loaded from the snapshot"},
                    {RPCResult::Type::STR_HEX, "tip_hash", "the hash of the base of the snapshot"},
                    {RPCResult::Type::NUM, "base_height", "the height of the base of the snapshot"},
                    {RPCResult::Type::STR, "path", "the absolute path that the snapshot was loaded from"},
                    {RPCResult::Type::STR, "shielded_retention_profile", "the shielded retained-state profile active during snapshot activation (`externalized` by default, `full_commitment_index` for the secondary dev/audit mode)"},
                    {RPCResult::Type::BOOL, "retain_shielded_commitment_index", "whether the shielded commitment-position index is being retained on disk"},
                }
        },
        RPCExamples{
            HelpExampleCli("-rpcclienttimeout=0 loadtxoutset", "utxo.dat")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    EnsureNotWalletRestricted(request);

    NodeContext& node = EnsureAnyNodeContext(request.context);
    ChainstateManager& chainman = EnsureChainman(node);
    // Discovery relays may load the published snapshot so their datadir
    // starts at that base. They still do not connect later blocks or
    // serve the chain.
    const fs::path path{AbsPathForConfigVal(EnsureArgsman(node), fs::u8path(self.Arg<std::string>("path")))};

    FILE* file{fsbridge::fopen(path, "rb")};
    AutoFile afile{file};
    if (afile.IsNull()) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            "Couldn't open file " + path.utf8string() + " for reading.");
    }

    SnapshotMetadata metadata{chainman.GetParams().MessageStart()};
    try {
        afile >> metadata;
    } catch (const std::ios_base::failure& e) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, strprintf("Unable to parse metadata: %s", e.what()));
    }

    auto activation_result{chainman.ActivateSnapshot(afile, metadata, false)};
    if (!activation_result) {
        throw JSONRPCError(RPC_INTERNAL_ERROR, strprintf("Unable to load UTXO snapshot: %s. (%s)", util::ErrorString(activation_result).original, path.utf8string()));
    }

    // Because we can't provide historical blocks during tip or background sync.
    // Update local services to reflect we are a limited peer until we are fully sync.
    node.connman->RemoveLocalServices(NODE_NETWORK);
    // Setting the limited state is usually redundant because the node can always
    // provide the last 288 blocks, but it doesn't hurt to set it.
    node.connman->AddLocalServices(NODE_NETWORK_LIMITED);

    CBlockIndex& snapshot_index{*CHECK_NONFATAL(*activation_result)};

    UniValue result(UniValue::VOBJ);
    result.pushKV("coins_loaded", metadata.m_coins_count);
    result.pushKV("tip_hash", snapshot_index.GetBlockHash().ToString());
    result.pushKV("base_height", snapshot_index.nHeight);
    result.pushKV("path", fs::PathToString(path));
    result.pushKV("shielded_retention_profile",
                  chainman.RetainShieldedCommitmentIndex() ? "full_commitment_index"
                                                           : "externalized");
    result.pushKV("retain_shielded_commitment_index", chainman.RetainShieldedCommitmentIndex());
    return result;
},
    };
}

namespace {

bool WriteManifestFile(const fs::path& path,
                       const matmul::trusted::UtxoSnapshotManifest& manifest,
                       std::string& error)
{
    const fs::path tmp{path + ".tmp"};
    FILE* file{fsbridge::fopen(tmp, "wb")};
    AutoFile afile{file};
    if (afile.IsNull()) {
        error = "Couldn't open manifest temp file for writing: " + tmp.utf8string();
        return false;
    }
    try {
        afile << manifest;
    } catch (const std::ios_base::failure& e) {
        error = strprintf("Failed to serialize manifest: %s", e.what());
        afile.fclose();
        fs::remove(tmp);
        return false;
    }
    const bool committed{afile.Commit()};
    const int close_result{afile.fclose()};
    if (!committed || close_result != 0) {
        fs::remove(tmp);
        error = "Failed to commit manifest file: " + path.utf8string();
        return false;
    }
    if (!RenameOver(tmp, path)) {
        fs::remove(tmp);
        error = "Failed to publish manifest file: " + path.utf8string();
        return false;
    }
    DirectoryCommit(path.parent_path());
    return true;
}

bool ReadManifestFile(const fs::path& path,
                      matmul::trusted::UtxoSnapshotManifest& manifest,
                      std::string& error)
{
    FILE* file{fsbridge::fopen(path, "rb")};
    AutoFile afile{file};
    if (afile.IsNull()) {
        error = "Couldn't open manifest file for reading: " + path.utf8string();
        return false;
    }
    try {
        afile >> manifest;
    } catch (const std::ios_base::failure& e) {
        error = strprintf("Unable to parse manifest: %s", e.what());
        return false;
    }
    const int64_t end_of_manifest{afile.tell()};
    afile.seek(0, SEEK_END);
    if (afile.tell() != end_of_manifest ||
        end_of_manifest < 0 ||
        static_cast<uint64_t>(end_of_manifest) >
            node::ATTESTED_UTXO_SNAPSHOT_MAX_MANIFEST_BYTES) {
        error = "Manifest has trailing data or exceeds the size limit";
        return false;
    }
    return true;
}

/** Deletes the temporary active-chain snapshot used only to build a statement. */
struct ActiveChainSnapshotTemp {
    fs::path path;
    ~ActiveChainSnapshotTemp()
    {
        std::error_code ec;
        fs::remove(path, ec);
        fs::remove(path + ".coins", ec);
    }
};

std::string SnapshotStatementMismatch(
    const matmul::trusted::UtxoSnapshotStatement& caller,
    const matmul::trusted::UtxoSnapshotStatement& local)
{
    std::string fields;
    auto note = [&](bool differs, const char* name) {
        if (!differs) return;
        if (!fields.empty()) fields += ", ";
        fields += name;
    };
    note(caller.version != local.version, "version");
    note(caller.chain_id != local.chain_id, "chain_id");
    note(caller.block_hash != local.block_hash, "block_hash");
    note(caller.block_height != local.block_height, "block_height");
    note(caller.hash_serialized != local.hash_serialized, "hash_serialized");
    note(caller.coins_count != local.coins_count, "coins_count");
    note(caller.m_chain_tx_count != local.m_chain_tx_count, "chain_tx_count");
    note(caller.shielded_state_commitment != local.shielded_state_commitment,
         "shielded_state_commitment");
    note(caller.replay_authority_context != local.replay_authority_context,
         "replay_authority_context");
    note(caller.snapshot_file_size != local.snapshot_file_size, "snapshot_file_size");
    note(caller.snapshot_file_hash != local.snapshot_file_hash, "snapshot_file_hash");
    note(caller.snapshot_chunk_size != local.snapshot_chunk_size, "snapshot_chunk_size");
    note(caller.snapshot_chunk_count != local.snapshot_chunk_count, "snapshot_chunk_count");
    return fields;
}

/**
 * Same statement dumptxoutsetattested emits: fields come from a snapshot of
 * this node's already-validated active chain, not from the caller manifest.
 */
matmul::trusted::UtxoSnapshotStatement StatementFromActiveChainExport(
    const node::AttestedUTXOSnapshotExportResult& exported,
    const uint256& chain_id,
    const uint256& replay_authority)
{
    matmul::trusted::UtxoSnapshotStatement statement;
    statement.chain_id = chain_id;
    statement.block_hash = exported.base_hash;
    statement.block_height = exported.base_height;
    statement.hash_serialized = exported.txoutset_hash;
    statement.coins_count = exported.coins_written;
    statement.m_chain_tx_count = exported.nchaintx;
    statement.shielded_state_commitment = exported.shielded_state_pin;
    statement.replay_authority_context = replay_authority;
    statement.snapshot_file_size = exported.file_size;
    statement.snapshot_file_hash = exported.file_hash;
    statement.snapshot_chunk_size = node::ATTESTED_UTXO_SNAPSHOT_CHUNK_SIZE;
    statement.snapshot_chunk_count = static_cast<uint32_t>(
        1 + ((exported.file_size - 1) / statement.snapshot_chunk_size));
    return statement;
}

} // namespace

static RPCHelpMan dumptxoutsetattested()
{
    return RPCHelpMan{
        "dumptxoutsetattested",
        "Write the current UTXO set to a snapshot file and emit a locally signed "
        "attested-fast-forward manifest for trusted-mirror importers.\n\n"
        "Requires a configured MatMul attestation local signer. When MatMul "
        "ExactReplay is active at the tip, the tip must carry "
        "BLOCK_EXACT_REPLAY_VERIFIED. Additional signers can append signatures "
        "with signutxosnapshotmanifest until the importer's M-of-N threshold is "
        "met.\n\n"
        "This export does not hold cs_main across the multi-GB coin walk: after a "
        "brief ForceFlush + LevelDB snapshot cursor open (and a shielded-state "
        "capture), coins are serialized and hash_serialized_3 is computed without "
        "cs_main so the node can keep connecting blocks and serving RPC. Offer the "
        "resulting files with offerattestedutxosnapshot for P2P distribution, or "
        "use the file-based loadtxoutsetattested fallback.\n\n"
        "This call may take several minutes. Use no RPC timeout "
        "(btx-cli -rpcclienttimeout=0).",
        {
            {"path", RPCArg::Type::STR, RPCArg::Optional::NO,
             "Path to the output snapshot file. If relative, prefixed by datadir."},
            {"manifest_path", RPCArg::Type::STR, RPCArg::Optional::NO,
             "Path to the output manifest file. If relative, prefixed by datadir."},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::NUM, "coins_written", "the number of coins written in the snapshot"},
                    {RPCResult::Type::STR_HEX, "base_hash", "the hash of the base of the snapshot"},
                    {RPCResult::Type::NUM, "base_height", "the height of the base of the snapshot"},
                    {RPCResult::Type::STR, "path", "the absolute path of the snapshot"},
                    {RPCResult::Type::STR, "manifest_path", "the absolute path of the signed manifest"},
                    {RPCResult::Type::STR_HEX, "txoutset_hash", "the hash of the snapshot contents (hash_serialized_3)"},
                    {RPCResult::Type::NUM, "nchaintx", "the chain tx count at the snapshot base"},
                    {RPCResult::Type::STR_HEX, "shielded_state_pin", "shielded-state commitment bound into the manifest"},
                    {RPCResult::Type::NUM, "signatures", "number of signatures currently in the manifest"},
                    {RPCResult::Type::NUM, "max_cs_main_hold_us", "worst continuous cs_main hold during this export (microseconds)"},
                    {RPCResult::Type::NUM, "flush_cs_main_hold_us", "cs_main hold for ForceFlush + cursor open (microseconds)"},
                    {RPCResult::Type::NUM, "shielded_cs_main_hold_us", "cs_main hold for shielded-state capture (microseconds)"},
                }},
        RPCExamples{
            HelpExampleCli("-rpcclienttimeout=0 dumptxoutsetattested",
                           "utxo.dat utxo.manifest")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    EnsureNotWalletRestricted(request);
    NodeContext& node = EnsureAnyNodeContext(request.context);
    ChainstateManager& chainman = EnsureChainman(node);
    const ArgsManager& args{EnsureArgsman(node)};

    if (!node::matmul_trusted::IsConfigured() ||
        !node::matmul_trusted::HasLocalSigner()) {
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "dumptxoutsetattested requires a configured MatMul attestation local signer");
    }
    const auto local_signer{node::matmul_trusted::LocalSigner()};
    if (!local_signer) {
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "dumptxoutsetattested requires a secp256k1 local signer (PQ-only signers cannot sign UTXO snapshot manifests)");
    }
    if (node::matmul_trusted::IsBlocked(*local_signer)) {
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "Local secp256k1 signer is blocklisted; refusing to attest a UTXO snapshot");
    }
    const auto chain_id{node::matmul_trusted::ChainId()};
    const auto authority{node::matmul_trusted::ReplayAuthorityContext()};
    if (!chain_id || !authority) {
        throw JSONRPCError(RPC_MISC_ERROR, "MatMul trusted configuration incomplete");
    }

    {
        LOCK(chainman.GetMutex());
        const CBlockIndex* tip{chainman.ActiveChain().Tip()};
        if (!tip) {
            throw JSONRPCError(RPC_MISC_ERROR, "No active tip to snapshot");
        }
        if (chainman.GetConsensus().IsMatMulRCFamilyActive(tip->nHeight) &&
            !(tip->nStatus & BLOCK_EXACT_REPLAY_VERIFIED)) {
            throw JSONRPCError(
                RPC_MISC_ERROR,
                "Tip is not ExactReplay-verified; refusing to attest a UTXO snapshot");
        }
    }

    const fs::path path{
        AbsPathForConfigVal(args, fs::u8path(self.Arg<std::string>("path")))};
    const fs::path manifest_path{
        AbsPathForConfigVal(args, fs::u8path(self.Arg<std::string>("manifest_path")))};
    const fs::path body_name{path.lexically_normal()};
    const fs::path manifest_name{manifest_path.lexically_normal()};
    if (body_name == manifest_name ||
        body_name == manifest_name + ".tmp" ||
        manifest_name == body_name + ".tmp" ||
        manifest_name == body_name + ".tmp.coins" ||
        manifest_name + ".tmp" == body_name + ".tmp.coins") {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            "path and manifest_path must not collide with each other or staging temp files");
    }
    const fs::path tmppath{path + ".tmp"};
    if (fs::exists(path)) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            path.utf8string() +
                " already exists. If you are sure this is what you want, "
                "move it out of the way first");
    }
    if (fs::exists(manifest_path)) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            manifest_path.utf8string() +
                " already exists. If you are sure this is what you want, "
                "move it out of the way first");
    }

    FILE* file{fsbridge::fopen(tmppath, "wb")};
    AutoFile afile{file};
    if (afile.IsNull()) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            "Couldn't open file " + tmppath.utf8string() + " for writing.");
    }

    node::AttestedUTXOSnapshotExportResult exported;
    try {
        exported = node::CreateAttestedUTXOSnapshot(
            chainman.ActiveChainstate(), std::move(afile), path, tmppath,
            node.rpc_interruption_point);
    } catch (const std::exception& e) {
        fs::remove(tmppath);
        fs::remove(tmppath + ".coins");
        throw JSONRPCError(RPC_MISC_ERROR, e.what());
    } catch (...) {
        fs::remove(tmppath);
        fs::remove(tmppath + ".coins");
        throw;
    }
    if (!RenameOver(tmppath, path)) {
        fs::remove(tmppath);
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "Failed to move snapshot into place");
    }
    DirectoryCommit(path.parent_path());
    if (!fs::exists(path)) {
        throw JSONRPCError(RPC_MISC_ERROR, "Snapshot file was not produced");
    }

    matmul::trusted::UtxoSnapshotStatement statement;
    statement.chain_id = *chain_id;
    statement.block_hash = exported.base_hash;
    statement.block_height = exported.base_height;
    statement.hash_serialized = exported.txoutset_hash;
    statement.coins_count = exported.coins_written;
    statement.m_chain_tx_count = exported.nchaintx;
    statement.shielded_state_commitment = exported.shielded_state_pin;
    statement.replay_authority_context = *authority;
    statement.snapshot_file_size = exported.file_size;
    statement.snapshot_file_hash = exported.file_hash;
    statement.snapshot_chunk_size = node::ATTESTED_UTXO_SNAPSHOT_CHUNK_SIZE;
    statement.snapshot_chunk_count = static_cast<uint32_t>(
        1 + ((exported.file_size - 1) / statement.snapshot_chunk_size));

    auto signature{node::matmul_trusted::SignUtxoSnapshot(statement)};
    if (!signature) {
        fs::remove(path);
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "Failed to sign attested UTXO snapshot manifest with local signer");
    }

    matmul::trusted::UtxoSnapshotManifest manifest;
    manifest.statement = std::move(statement);
    manifest.signatures.push_back(std::move(*signature));

    std::string error;
    if (!WriteManifestFile(manifest_path, manifest, error)) {
        fs::remove(path);
        throw JSONRPCError(RPC_MISC_ERROR, error);
    }

    UniValue result{UniValue::VOBJ};
    result.pushKV("coins_written", exported.coins_written);
    result.pushKV("base_hash", exported.base_hash.ToString());
    result.pushKV("base_height", exported.base_height);
    result.pushKV("path", path.utf8string());
    result.pushKV("manifest_path", manifest_path.utf8string());
    result.pushKV("txoutset_hash", exported.txoutset_hash.ToString());
    result.pushKV("nchaintx", exported.nchaintx);
    result.pushKV("shielded_state_pin", exported.shielded_state_pin.GetHex());
    result.pushKV("signatures", static_cast<int64_t>(manifest.signatures.size()));
    result.pushKV("max_cs_main_hold_us", exported.max_cs_main_hold.count());
    result.pushKV("flush_cs_main_hold_us", exported.flush_hold.count());
    result.pushKV("shielded_cs_main_hold_us", exported.shielded_hold.count());
    return result;
},
    };
}

static RPCHelpMan signutxosnapshotmanifest()
{
    return RPCHelpMan{
        "signutxosnapshotmanifest",
        "Append a local MatMul attestation signature to an attested UTXO "
        "snapshot manifest file.\n"
        "Used to collect M-of-N signatures after dumptxoutsetattested. This "
        "call builds a statement from this node's already-validated active "
        "chain, the same way dumptxoutsetattested does, and signs only when "
        "every consensus field of the caller manifest equals that local "
        "statement (block hash, height, hash_serialized, coins count, chain "
        "tx count, shielded commitment, and snapshot file hash, plus the "
        "remaining signed statement fields). If the local statement cannot "
        "be built, or any field differs, the call returns an error and does "
        "not sign. The caller snapshot file is not loaded as chain state.",
        {
            {"manifest_path", RPCArg::Type::STR, RPCArg::Optional::NO,
             "Path to the manifest file to update. If relative, prefixed by datadir."},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::STR, "manifest_path", ""},
                    {RPCResult::Type::NUM, "signatures", "number of signatures after appending"},
                    {RPCResult::Type::STR_HEX, "signer", "local signer pubkey that was appended"},
                }},
        RPCExamples{
            HelpExampleCli("signutxosnapshotmanifest", "utxo.manifest")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    EnsureNotWalletRestricted(request);
    NodeContext& node = EnsureAnyNodeContext(request.context);
    ChainstateManager& chainman = EnsureChainman(node);
    const ArgsManager& args{EnsureArgsman(node)};

    if (!node::matmul_trusted::IsConfigured() ||
        !node::matmul_trusted::HasLocalSigner()) {
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "signutxosnapshotmanifest requires a configured MatMul attestation local signer");
    }
    const auto local_signer{node::matmul_trusted::LocalSigner()};
    if (!local_signer) {
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "signutxosnapshotmanifest requires a secp256k1 local signer (PQ-only signers cannot sign UTXO snapshot manifests)");
    }
    if (node::matmul_trusted::IsBlocked(*local_signer)) {
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "Local secp256k1 signer is blocklisted; refusing to sign a UTXO snapshot manifest");
    }
    const auto chain_id{node::matmul_trusted::ChainId()};
    const auto authority{node::matmul_trusted::ReplayAuthorityContext()};
    if (!chain_id || !authority) {
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "Unable to build a local UTXO snapshot statement; refusing to sign");
    }

    {
        LOCK(chainman.GetMutex());
        const CBlockIndex* tip{chainman.ActiveChain().Tip()};
        if (!tip) {
            throw JSONRPCError(
                RPC_MISC_ERROR,
                "No active tip; refusing to sign a UTXO snapshot manifest");
        }
        if (chainman.GetConsensus().IsMatMulRCFamilyActive(tip->nHeight) &&
            !(tip->nStatus & BLOCK_EXACT_REPLAY_VERIFIED)) {
            throw JSONRPCError(
                RPC_MISC_ERROR,
                "Tip is not ExactReplay-verified; refusing to sign a UTXO snapshot manifest");
        }
    }

    const fs::path manifest_path{
        AbsPathForConfigVal(args, fs::u8path(self.Arg<std::string>("manifest_path")))};
    matmul::trusted::UtxoSnapshotManifest manifest;
    std::string error;
    if (!ReadManifestFile(manifest_path, manifest, error)) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, error);
    }

    // Rebuild the statement from the active chain. The caller snapshot is
    // never opened and is never activated. The temporary body lives under
    // the datadir and is removed before this call returns.
    const fs::path tmp_dir{args.GetDataDirNet() / "utxo-snapshot-sign"};
    try {
        fs::create_directories(tmp_dir);
    } catch (const std::filesystem::filesystem_error&) {
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "Unable to build a local UTXO snapshot statement; refusing to sign");
    }
    const fs::path tmp_snapshot{
        tmp_dir / fs::u8path(
                      "active-chain-" +
                      std::to_string(reinterpret_cast<uintptr_t>(&manifest)) + ".tmp")};
    ActiveChainSnapshotTemp cleanup{tmp_snapshot};
    FILE* file{fsbridge::fopen(tmp_snapshot, "wb")};
    AutoFile afile{file};
    if (afile.IsNull()) {
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "Unable to build a local UTXO snapshot statement; refusing to sign");
    }

    node::AttestedUTXOSnapshotExportResult exported;
    try {
        exported = node::CreateAttestedUTXOSnapshot(
            chainman.ActiveChainstate(), std::move(afile), tmp_snapshot, tmp_snapshot,
            node.rpc_interruption_point);
    } catch (const std::exception& e) {
        throw JSONRPCError(
            RPC_MISC_ERROR,
            strprintf("Unable to build a local UTXO snapshot statement; refusing to sign: %s",
                      e.what()));
    }

    const matmul::trusted::UtxoSnapshotStatement local{
        StatementFromActiveChainExport(exported, *chain_id, *authority)};
    const std::string mismatch{SnapshotStatementMismatch(manifest.statement, local)};
    if (!mismatch.empty()) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            "Refusing to sign manifest: consensus fields do not match this node's active-chain statement (" +
                mismatch + ")");
    }

    auto signature{node::matmul_trusted::SignUtxoSnapshot(local)};
    if (!signature) {
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "Failed to sign manifest (check chain id / replay authority / local signer)");
    }
    for (const auto& existing : manifest.signatures) {
        if (existing.signer == signature->signer) {
            throw JSONRPCError(RPC_MISC_ERROR, "Local signer has already signed this manifest");
        }
    }
    const std::string signer_hex{HexStr(signature->signer)};
    manifest.signatures.push_back(std::move(*signature));
    if (!WriteManifestFile(manifest_path, manifest, error)) {
        throw JSONRPCError(RPC_MISC_ERROR, error);
    }

    UniValue result{UniValue::VOBJ};
    result.pushKV("manifest_path", manifest_path.utf8string());
    result.pushKV("signatures", static_cast<int64_t>(manifest.signatures.size()));
    result.pushKV("signer", signer_hex);
    return result;
},
    };
}

static RPCHelpMan loadtxoutsetattested()
{
    return RPCHelpMan{
        "loadtxoutsetattested",
        "Load a UTXO snapshot authenticated by an M-of-N signed manifest from "
        "the configured matmulvalidation=trusted signer set.\n\n"
        "This is a modified assumeutxo path: it does NOT consult "
        "m_assumeutxo_data in chainparams. Strict consensus nodes "
        "(matmulvalidation=consensus) must refuse this RPC.\n\n"
        "The snapshot base header must already be known. A competing "
        "most-work headers-only tree (higher claimed chainwork, no "
        "attestation) does not block the load. Failures leave chainstate "
        "untouched.\n\n"
        "This call may take several minutes. Use no RPC timeout "
        "(btx-cli -rpcclienttimeout=0).",
        {
            {"path", RPCArg::Type::STR, RPCArg::Optional::NO,
             "Path to the snapshot file. If relative, prefixed by datadir."},
            {"manifest_path", RPCArg::Type::STR, RPCArg::Optional::NO,
             "Path to the signed manifest. If relative, prefixed by datadir."},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::NUM, "coins_loaded", "the number of coins loaded from the snapshot"},
                    {RPCResult::Type::STR_HEX, "tip_hash", "the hash of the base of the snapshot"},
                    {RPCResult::Type::NUM, "base_height", "the height of the base of the snapshot"},
                    {RPCResult::Type::STR, "path", "the absolute path that the snapshot was loaded from"},
                    {RPCResult::Type::STR, "manifest_path", "the absolute path of the verified manifest"},
                    {RPCResult::Type::NUM, "signatures", "number of valid unique signer signatures accepted"},
                    {RPCResult::Type::STR, "shielded_retention_profile", "the shielded retained-state profile active during snapshot activation"},
                    {RPCResult::Type::BOOL, "retain_shielded_commitment_index", "whether the shielded commitment-position index is being retained on disk"},
                }},
        RPCExamples{
            HelpExampleCli("-rpcclienttimeout=0 loadtxoutsetattested",
                           "utxo.dat utxo.manifest")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    EnsureNotWalletRestricted(request);
    NodeContext& node = EnsureAnyNodeContext(request.context);
    ChainstateManager& chainman = EnsureChainman(node);
    EnsureNotDiscoveryRelay(chainman);
    const ArgsManager& args{EnsureArgsman(node)};

    if (!node::matmul_trusted::IsTrustedMirror()) {
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "loadtxoutsetattested is only available when matmulvalidation=trusted "
            "(strict consensus nodes must not attested-fast-forward)");
    }

    const fs::path path{
        AbsPathForConfigVal(args, fs::u8path(self.Arg<std::string>("path")))};
    const fs::path manifest_path{
        AbsPathForConfigVal(args, fs::u8path(self.Arg<std::string>("manifest_path")))};

    matmul::trusted::UtxoSnapshotManifest manifest;
    std::string error;
    if (!ReadManifestFile(manifest_path, manifest, error)) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, error);
    }

    const auto verified{node::matmul_trusted::VerifyUtxoSnapshotManifest(manifest)};
    if (verified != matmul::trusted::UtxoSnapshotVerifyResult::Valid) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            strprintf("Attested UTXO snapshot manifest rejected: %s",
                      matmul::trusted::UtxoSnapshotVerifyResultName(verified)));
    }

    FILE* file{fsbridge::fopen(path, "rb")};
    AutoFile afile{file};
    if (afile.IsNull()) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            "Couldn't open file " + path.utf8string() + " for reading.");
    }

    SnapshotMetadata metadata{chainman.GetParams().MessageStart()};
    try {
        afile >> metadata;
    } catch (const std::ios_base::failure& e) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, strprintf("Unable to parse metadata: %s", e.what()));
    }

    if (metadata.m_base_blockhash != manifest.statement.block_hash) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            "Snapshot metadata blockhash does not match the attested manifest");
    }
    if (metadata.m_coins_count != manifest.statement.coins_count) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            "Snapshot metadata coins_count does not match the attested manifest");
    }
    if (!node::VerifyAttestedUTXOSnapshotFile(path, manifest.statement, error)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, error);
    }

    auto activation_result{
        chainman.ActivateSnapshot(afile, metadata, /*in_memory=*/false, manifest)};
    if (!activation_result) {
        throw JSONRPCError(
            RPC_INTERNAL_ERROR,
            strprintf("Unable to load attested UTXO snapshot: %s. (%s)",
                      util::ErrorString(activation_result).original,
                      path.utf8string()));
    }

    // Because we can't provide historical blocks during tip or background sync.
    node.connman->RemoveLocalServices(NODE_NETWORK);
    node.connman->AddLocalServices(NODE_NETWORK_LIMITED);

    CBlockIndex& snapshot_index{*CHECK_NONFATAL(*activation_result)};

    UniValue result{UniValue::VOBJ};
    result.pushKV("coins_loaded", metadata.m_coins_count);
    result.pushKV("tip_hash", snapshot_index.GetBlockHash().ToString());
    result.pushKV("base_height", snapshot_index.nHeight);
    result.pushKV("path", fs::PathToString(path));
    result.pushKV("manifest_path", manifest_path.utf8string());
    result.pushKV("signatures", static_cast<int64_t>(manifest.signatures.size()));
    result.pushKV("shielded_retention_profile",
                  chainman.RetainShieldedCommitmentIndex() ? "full_commitment_index"
                                                           : "externalized");
    result.pushKV("retain_shielded_commitment_index",
                  chainman.RetainShieldedCommitmentIndex());
    return result;
},
    };
}

static RPCHelpMan offerattestedutxosnapshot()
{
    return RPCHelpMan{
        "offerattestedutxosnapshot",
        "Advertise and serve an already-exported attested UTXO snapshot over P2P.\n"
        "Does not require this node to be a signer — any host holding the snapshot "
        "file and a quorum-complete manifest may offer it. Sets the "
        "NODE_ATTESTED_UTXO_SNAPSHOT service bit while an offer is active.\n"
        "The offer is held in memory and is cleared when the node restarts. To "
        "offer from startup, set -offerattestedutxosnapshot and "
        "-offerattestedutxosnapshotmanifest.",
        {
            {"path", RPCArg::Type::STR, RPCArg::Optional::NO, "Snapshot file path"},
            {"manifest_path", RPCArg::Type::STR, RPCArg::Optional::NO, "Manifest file path"},
            {"chunk_size", RPCArg::Type::NUM, RPCArg::Default{static_cast<uint32_t>(node::ATTESTED_UTXO_SNAPSHOT_CHUNK_SIZE)},
             "Chunk size in bytes (max 4 MiB)"},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "block_hash", ""},
            {RPCResult::Type::NUM, "height", ""},
            {RPCResult::Type::NUM, "file_size", ""},
            {RPCResult::Type::NUM, "chunk_size", ""},
            {RPCResult::Type::NUM, "chunk_count", ""},
            {RPCResult::Type::STR_HEX, "file_hash", ""},
            {RPCResult::Type::NUM, "signatures", ""},
        }},
        RPCExamples{
            HelpExampleCli("offerattestedutxosnapshot", "utxo.dat utxo.manifest")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    EnsureNotWalletRestricted(request);
    NodeContext& node = EnsureAnyNodeContext(request.context);
    PeerManager& peerman = EnsurePeerman(node);
    EnsureNotDiscoveryRelay(EnsureChainman(node));
    const ArgsManager& args{EnsureArgsman(node)};
    const fs::path path{
        AbsPathForConfigVal(args, fs::u8path(self.Arg<std::string>("path")))};
    const fs::path manifest_path{
        AbsPathForConfigVal(args, fs::u8path(self.Arg<std::string>("manifest_path")))};
    uint32_t chunk_size{node::ATTESTED_UTXO_SNAPSHOT_CHUNK_SIZE};
    if (request.params.size() > 2 && !request.params[2].isNull()) {
        std::string chunk_err;
        if (!ParseUint32Index(request.params[2].getInt<int64_t>(), chunk_size, "chunk_size", chunk_err)) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, chunk_err);
        }
    }

    node::AttestedUTXOSnapshotOffer offer;
    std::string error;
    if (!node::BuildAttestedUTXOSnapshotOfferFromFiles(
            path, manifest_path, chunk_size, offer, error)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, error);
    }
    // Verify quorum against local trusted config when available; mirrors and
    // signers both may offer. Consensus nodes without a store skip this check
    // but can still re-serve files they hold.
    if (node::matmul_trusted::IsConfigured()) {
        const auto verified{
            node::matmul_trusted::VerifyUtxoSnapshotManifest(offer.manifest)};
        if (verified != matmul::trusted::UtxoSnapshotVerifyResult::Valid) {
            throw JSONRPCError(
                RPC_INVALID_PARAMETER,
                strprintf("Manifest failed local quorum check: %s",
                          matmul::trusted::UtxoSnapshotVerifyResultName(verified)));
        }
    }
    if (!peerman.AttestedUTXOSnapshotCoordinator().OfferSnapshot(offer, error)) {
        throw JSONRPCError(RPC_MISC_ERROR, error);
    }
    node.connman->AddLocalServices(NODE_ATTESTED_UTXO_SNAPSHOT);

    UniValue result{UniValue::VOBJ};
    result.pushKV("block_hash", offer.block_hash.ToString());
    result.pushKV("height", offer.height);
    result.pushKV("file_size", offer.file_size);
    result.pushKV("chunk_size", static_cast<int64_t>(offer.chunk_size));
    result.pushKV("chunk_count", static_cast<int64_t>(offer.chunk_count));
    result.pushKV("file_hash", offer.file_hash.ToString());
    result.pushKV("signatures", static_cast<int64_t>(offer.manifest.signatures.size()));
    return result;
},
    };
}

static RPCHelpMan withdrawattestedutxosnapshot()
{
    return RPCHelpMan{
        "withdrawattestedutxosnapshot",
        "Stop advertising/serving the local attested UTXO snapshot offer.",
        {},
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::BOOL, "withdrawn", ""},
        }},
        RPCExamples{HelpExampleCli("withdrawattestedutxosnapshot", "")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    EnsureNotWalletRestricted(request);
    NodeContext& node = EnsureAnyNodeContext(request.context);
    PeerManager& peerman = EnsurePeerman(node);
    peerman.AttestedUTXOSnapshotCoordinator().ClearOffer();
    node.connman->RemoveLocalServices(NODE_ATTESTED_UTXO_SNAPSHOT);
    UniValue result{UniValue::VOBJ};
    result.pushKV("withdrawn", true);
    return result;
},
    };
}

//! Upper bound for fetchattestedutxosnapshot timeout_ms. It keeps
//! steady_clock::now() + timeout in the coordinator waits from overflowing.
static constexpr int64_t MAX_ATTESTED_SNAPSHOT_FETCH_TIMEOUT_MS{60 * 60 * 1000};

static RPCHelpMan fetchattestedutxosnapshot()
{
    return RPCHelpMan{
        "fetchattestedutxosnapshot",
        "Fetch an attested UTXO snapshot from a P2P peer advertising "
        "NODE_ATTESTED_UTXO_SNAPSHOT.\n\n"
        "Fetches the manifest first and verifies the configured M-of-N quorum "
        "BEFORE downloading any snapshot body chunk. Chunks are written to disk "
        "incrementally with per-chunk integrity checks. Does not activate the "
        "snapshot; call loadtxoutsetattested afterwards.\n\n"
        "Only available when matmulvalidation=trusted.",
        {
            {"path", RPCArg::Type::STR, RPCArg::Optional::NO, "Output snapshot path"},
            {"manifest_path", RPCArg::Type::STR, RPCArg::Optional::NO, "Output manifest path"},
            {"block_hash", RPCArg::Type::STR_HEX, RPCArg::Default{""},
             "Optional base block hash (empty = any offered snapshot)"},
            {"peer_id", RPCArg::Type::NUM, RPCArg::Default{-1},
             "Optional peer id; default picks a random advertising peer, "
             "preferring outbound peers"},
            {"timeout_ms", RPCArg::Type::NUM, RPCArg::Default{120000},
             strprintf("Per-message wait timeout in milliseconds (1 to %d)",
                       MAX_ATTESTED_SNAPSHOT_FETCH_TIMEOUT_MS)},
        },
        RPCResult{RPCResult::Type::OBJ, "", "", {
            {RPCResult::Type::STR_HEX, "block_hash", ""},
            {RPCResult::Type::NUM, "height", ""},
            {RPCResult::Type::NUM, "file_size", ""},
            {RPCResult::Type::NUM, "chunks_received", ""},
            {RPCResult::Type::NUM, "signatures", ""},
            {RPCResult::Type::NUM, "peer_id", ""},
            {RPCResult::Type::STR, "path", ""},
            {RPCResult::Type::STR, "manifest_path", ""},
        }},
        RPCExamples{
            HelpExampleCli("-rpcclienttimeout=0 fetchattestedutxosnapshot",
                           "utxo.dat utxo.manifest")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    EnsureNotWalletRestricted(request);
    NodeContext& node = EnsureAnyNodeContext(request.context);
    if (!node::matmul_trusted::IsTrustedMirror()) {
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "fetchattestedutxosnapshot is only available when matmulvalidation=trusted");
    }
    PeerManager& peerman = EnsurePeerman(node);
    const ArgsManager& args{EnsureArgsman(node)};
    const fs::path path{
        AbsPathForConfigVal(args, fs::u8path(self.Arg<std::string>("path")))};
    const fs::path manifest_path{
        AbsPathForConfigVal(args, fs::u8path(self.Arg<std::string>("manifest_path")))};
    // Both files are staged as "<name>.tmp" and renamed into place, the body
    // first. If path equals manifest_path or its temp file, the manifest write
    // replaces the downloaded body. If manifest_path equals the body's temp
    // file, the unverified body is staged under the manifest's name, whose
    // presence is the commit marker for the pair.
    const fs::path body_name{path.lexically_normal()};
    const fs::path manifest_name{manifest_path.lexically_normal()};
    if (body_name == manifest_name || body_name == manifest_name + ".tmp" ||
        manifest_name == body_name + ".tmp") {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            "path and manifest_path must not be equal or each other's .tmp file");
    }
    if (fs::exists(path) || fs::exists(manifest_path)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Output path already exists");
    }

    uint256 want_hash{};
    const std::string block_hash_arg{self.Arg<std::string>("block_hash")};
    if (!block_hash_arg.empty()) {
        const auto parsed{uint256::FromHex(block_hash_arg)};
        if (!parsed) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid block_hash hex");
        }
        want_hash = *parsed;
    }
    const int peer_arg{
        request.params.size() > 3 && !request.params[3].isNull()
            ? request.params[3].getInt<int>()
            : -1};
    const int64_t timeout_ms{
        request.params.size() > 4 && !request.params[4].isNull()
            ? request.params[4].getInt<int64_t>()
            : 120000};
    if (timeout_ms < 1 || timeout_ms > MAX_ATTESTED_SNAPSHOT_FETCH_TIMEOUT_MS) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            strprintf("timeout_ms must be between 1 and %d",
                      MAX_ATTESTED_SNAPSHOT_FETCH_TIMEOUT_MS));
    }
    const auto timeout{std::chrono::milliseconds{timeout_ms}};

    NodeId peer_id{-1};
    if (peer_arg >= 0) {
        peer_id = static_cast<NodeId>(peer_arg);
    } else {
        const auto peers{peerman.GetAttestedUTXOSnapshotPeers()};
        if (peers.empty()) {
            throw JSONRPCError(RPC_CLIENT_NODE_NOT_CONNECTED,
                               "No connected peer advertises NODE_ATTESTED_UTXO_SNAPSHOT");
        }
        peer_id = peers.front();
    }

    auto& coord{peerman.AttestedUTXOSnapshotCoordinator()};
    const auto session{coord.BeginSession(peer_id, want_hash)};
    if (!session) {
        throw JSONRPCError(RPC_MISC_ERROR,
                           "Too many concurrent attested snapshot fetches");
    }
    struct FetchSessionGuard {
        node::AttestedUTXOSnapshotP2P& coordinator;
        node::AttestedUTXOSnapshotP2P::SessionId id;
        ~FetchSessionGuard() { coordinator.CancelSession(id); }
    } session_guard{coord, *session};
    if (!peerman.RequestAttestedUTXOManifest(peer_id, want_hash)) {
        throw JSONRPCError(RPC_CLIENT_NODE_NOT_CONNECTED, "Peer not available");
    }
    auto manifest_msg{coord.WaitManifest(*session, timeout)};
    if (!manifest_msg) {
        throw JSONRPCError(RPC_CLIENT_NODE_NOT_CONNECTED,
                           "Timed out waiting for utxomanifest (quorum-before-body gate)");
    }

    // Fail closed: verify quorum BEFORE any body download.
    const auto verified{
        node::matmul_trusted::VerifyUtxoSnapshotManifest(manifest_msg->manifest)};
    if (verified != matmul::trusted::UtxoSnapshotVerifyResult::Valid) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            strprintf("Remote manifest rejected before body download: %s",
                      matmul::trusted::UtxoSnapshotVerifyResultName(verified)));
    }
    if (!want_hash.IsNull() && manifest_msg->block_hash != want_hash) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Remote offer block hash mismatch");
    }
    const auto& signed_statement{manifest_msg->manifest.statement};
    if (manifest_msg->block_hash != signed_statement.block_hash ||
        manifest_msg->height != signed_statement.block_height ||
        manifest_msg->file_size != signed_statement.snapshot_file_size ||
        manifest_msg->file_hash != signed_statement.snapshot_file_hash ||
        manifest_msg->chunk_size != signed_statement.snapshot_chunk_size ||
        manifest_msg->chunk_count != signed_statement.snapshot_chunk_count) {
        throw JSONRPCError(
            RPC_INVALID_PARAMETER,
            "Remote transfer geometry does not match the signed manifest");
    }
    if (!CheckDiskSpace(path.parent_path(), manifest_msg->file_size)) {
        throw JSONRPCError(
            RPC_MISC_ERROR,
            "Insufficient disk space for attested snapshot and safety reserve");
    }

    std::string error;
    const fs::path tmppath{path + ".tmp"};
    FILE* out{fsbridge::fopen(tmppath, "wb")};
    if (!out) {
        fs::remove(manifest_path);
        throw JSONRPCError(RPC_MISC_ERROR, "Couldn't open output snapshot for writing");
    }

    HashWriter file_hash{};
    uint64_t written{0};
    try {
        for (uint32_t i = 0; i < manifest_msg->chunk_count; ++i) {
            if (node.rpc_interruption_point) node.rpc_interruption_point();
            if (!coord.BeginChunkWait(*session, i)) {
                throw std::runtime_error("Snapshot fetch session was cancelled");
            }
            if (!peerman.RequestAttestedUTXOChunk(peer_id, manifest_msg->block_hash, i)) {
                throw std::runtime_error("Peer disconnected during chunk fetch");
            }
            auto chunk{coord.WaitChunk(*session, timeout)};
            if (!chunk) {
                throw std::runtime_error(strprintf(
                    "Timed out waiting for chunk %u (slow/malicious server)", i));
            }
            const uint256 actual = node::AttestedUTXOSnapshotBytesHash(
                Span{chunk->data.data(), chunk->data.size()});
            if (actual != chunk->chunk_hash) {
                throw std::runtime_error(strprintf(
                    "Chunk %u integrity failure", i));
            }
            const uint64_t expected_size{
                i + 1 == manifest_msg->chunk_count
                    ? manifest_msg->file_size -
                          static_cast<uint64_t>(i) * manifest_msg->chunk_size
                    : manifest_msg->chunk_size};
            if (chunk->data.size() != expected_size) {
                throw std::runtime_error(strprintf(
                    "Chunk %u length does not match signed geometry", i));
            }
            if (fwrite(chunk->data.data(), 1, chunk->data.size(), out) !=
                chunk->data.size()) {
                throw std::runtime_error("Short write while storing snapshot chunk");
            }
            file_hash.write(AsBytes(Span{chunk->data.data(), chunk->data.size()}));
            written += chunk->data.size();
        }
    } catch (const std::exception& e) {
        fclose(out);
        fs::remove(tmppath);
        throw JSONRPCError(RPC_MISC_ERROR, e.what());
    } catch (...) {
        fclose(out);
        fs::remove(tmppath);
        throw;
    }
    const bool committed{FileCommit(out)};
    const int close_result{fclose(out)};
    if (!committed || close_result != 0) {
        fs::remove(tmppath);
        throw JSONRPCError(RPC_MISC_ERROR,
                           "Failed to commit downloaded snapshot to disk");
    }

    if (written != manifest_msg->file_size) {
        fs::remove(tmppath);
        throw JSONRPCError(RPC_MISC_ERROR, "Downloaded size does not match manifest file_size");
    }
    if (file_hash.GetHash() != manifest_msg->file_hash) {
        fs::remove(tmppath);
        throw JSONRPCError(RPC_MISC_ERROR, "Downloaded file hash mismatch");
    }
    if (!RenameOver(tmppath, path)) {
        fs::remove(tmppath);
        throw JSONRPCError(RPC_MISC_ERROR,
                           "Failed to publish downloaded snapshot");
    }
    DirectoryCommit(path.parent_path());
    // Publish the signed manifest last. Its presence is the commit marker for
    // the body+manifest pair after a crash.
    if (!WriteManifestFile(manifest_path, manifest_msg->manifest, error)) {
        fs::remove(path);
        DirectoryCommit(path.parent_path());
        throw JSONRPCError(RPC_MISC_ERROR, error);
    }

    UniValue result{UniValue::VOBJ};
    result.pushKV("block_hash", manifest_msg->block_hash.ToString());
    result.pushKV("height", manifest_msg->height);
    result.pushKV("file_size", written);
    result.pushKV("chunks_received", static_cast<int64_t>(manifest_msg->chunk_count));
    result.pushKV("signatures",
                  static_cast<int64_t>(manifest_msg->manifest.signatures.size()));
    result.pushKV("peer_id", peer_id);
    result.pushKV("path", path.utf8string());
    result.pushKV("manifest_path", manifest_path.utf8string());
    return result;
},
    };
}

const std::vector<RPCResult> RPCHelpForChainstate{
    {RPCResult::Type::NUM, "blocks", "number of blocks in this chainstate"},
    {RPCResult::Type::STR_HEX, "bestblockhash", "blockhash of the tip"},
    {RPCResult::Type::STR_HEX, "bits", "nBits: compact representation of the block difficulty target"},
    {RPCResult::Type::STR_HEX, "target", "The difficulty target"},
    {RPCResult::Type::NUM, "difficulty", "difficulty of the tip"},
    {RPCResult::Type::NUM, "verificationprogress", "progress towards the network tip"},
    {RPCResult::Type::STR_HEX, "snapshot_blockhash", /*optional=*/true, "the base block of the snapshot this chainstate is based on, if any"},
    {RPCResult::Type::NUM, "coins_db_cache_bytes", "size of the coinsdb cache"},
    {RPCResult::Type::NUM, "coins_tip_cache_bytes", "size of the coinstip cache"},
    {RPCResult::Type::BOOL, "validated", "whether the chainstate is fully validated. True if all blocks in the chainstate were validated, false if the chain is based on a snapshot and the snapshot has not yet been validated."},
    {RPCResult::Type::NUM, "blocks_in_flight", "GETDATA bodies currently in flight for this chainstate"},
    {RPCResult::Type::NUM, "admission_queue_depth", "number of setBlockIndexCandidates entries (admissible HAVE_DATA not yet the tip)"},
    {RPCResult::Type::NUM, "background_activation_yields", "times background ActivateBestChain was skipped for the active tip (zero on the snapshot chainstate)"},
};

static RPCHelpMan getchainstates()
{
return RPCHelpMan{
        "getchainstates",
        "\nReturn information about chainstates.\n",
        {},
        RPCResult{
            RPCResult::Type::OBJ, "", "", {
                {RPCResult::Type::NUM, "headers", "the number of headers seen so far"},
                {RPCResult::Type::NUM, "background_activation_yields", "times background ActivateBestChain was skipped so the active snapshot tip could use cs_main"},
                {RPCResult::Type::ARR, "chainstates", "list of the chainstates ordered by work, with the most-work (active) chainstate last", {{RPCResult::Type::OBJ, "", "", RPCHelpForChainstate},}},
            }
        },
        RPCExamples{
            HelpExampleCli("getchainstates", "")
    + HelpExampleRpc("getchainstates", "")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    LOCK(cs_main);
    UniValue obj(UniValue::VOBJ);

    node::NodeContext& node = EnsureAnyNodeContext(request.context);
    ChainstateManager& chainman = EnsureChainman(node);

    AssumeutxoDownloadStats download_stats;
    if (node.peerman) {
        download_stats = node.peerman->GetAssumeutxoDownloadStats();
    }
    const uint64_t background_yields{
        chainman.m_background_activation_yields.load(std::memory_order_relaxed)};

    auto make_chain_data = [&](const Chainstate& cs, bool validated, bool is_background)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        AssertLockHeld(::cs_main);
        UniValue data(UniValue::VOBJ);
        if (!cs.m_chain.Tip()) {
            return data;
        }
        const CChain& chain = cs.m_chain;
        const CBlockIndex* tip = chain.Tip();

        data.pushKV("blocks",                (int)chain.Height());
        data.pushKV("bestblockhash",         tip->GetBlockHash().GetHex());
        data.pushKV("bits", strprintf("%08x", tip->nBits));
        data.pushKV("target", GetTarget(*tip, chainman.GetConsensus().powLimit).GetHex());
        data.pushKV("difficulty", GetDifficulty(*tip));
        data.pushKV("verificationprogress", chainman.GuessVerificationProgress(tip));
        data.pushKV("coins_db_cache_bytes",  cs.m_coinsdb_cache_size_bytes);
        data.pushKV("coins_tip_cache_bytes", cs.m_coinstip_cache_size_bytes);
        if (cs.m_from_snapshot_blockhash) {
            data.pushKV("snapshot_blockhash", cs.m_from_snapshot_blockhash->ToString());
        }
        data.pushKV("validated", validated);
        data.pushKV("blocks_in_flight",
                    is_background ? download_stats.background_blocks_in_flight
                                  : download_stats.active_blocks_in_flight);
        data.pushKV("admission_queue_depth", static_cast<int>(cs.setBlockIndexCandidates.size()));
        data.pushKV("background_activation_yields",
                    static_cast<int64_t>(is_background ? background_yields : 0));
        return data;
    };

    obj.pushKV("headers", chainman.m_best_header ? chainman.m_best_header->nHeight : -1);
    obj.pushKV("background_activation_yields", static_cast<int64_t>(background_yields));

    const auto& chainstates = chainman.GetAll();
    UniValue obj_chainstates{UniValue::VARR};
    for (Chainstate* cs : chainstates) {
      const bool is_background{
          chainstates.size() > 1 && !cs->m_from_snapshot_blockhash.has_value()};
      obj_chainstates.push_back(make_chain_data(
          *cs, !cs->m_from_snapshot_blockhash || chainstates.size() == 1, is_background));
    }
    obj.pushKV("chainstates", std::move(obj_chainstates));
    return obj;
}
    };
}

static RPCHelpMan getblockfileinfo()
{
    return RPCHelpMan{
            "getblockfileinfo",
            "Retrieves information about a certain block file.",
            {
                {"file_number", RPCArg::Type::NUM, RPCArg::Optional::NO, "block file number"},
            },
            RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::NUM, "blocks_num", "the number of blocks stored in the file"},
                        {RPCResult::Type::NUM, "lowest_block", "the height of the lowest block inside the file"},
                        {RPCResult::Type::NUM, "highest_block", "the height of the highest block inside the file"},
                        {RPCResult::Type::NUM, "data_size", "the number of used bytes in the block file"},
                        {RPCResult::Type::NUM, "undo_size", "the number of used bytes in the undo file"},
                    }
            },
            RPCExamples{ HelpExampleCli("getblockfileinfo", "0") },
            [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
                ChainstateManager& chainman = EnsureAnyChainman(request.context);

                int block_num = request.params[0].getInt<int>();
                if (block_num < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid block number");

                const auto info = chainman.m_blockman.GetBlockFileInfoCopy(block_num);
                if (!info) throw JSONRPCError(RPC_INVALID_PARAMETER, "block file not found");

                UniValue result(UniValue::VOBJ);
                result.pushKV("blocks_num", info->nBlocks);
                result.pushKV("lowest_block", info->nHeightFirst);
                result.pushKV("highest_block", info->nHeightLast);
                result.pushKV("data_size", info->nSize);
                result.pushKV("undo_size", info->nUndoSize);

                return result;
            }
    };
}

static RPCHelpMan getblocklocations()
{
    return RPCHelpMan{"getblocklocations",
                "\nEXPERIMENTAL warning: this call may be removed or changed in future releases.\n"
                "\nReturns a JSON for the file system location of 'blockhash' block and undo data.\n"
                "\nIt is possible to return also the locations of previous blocks, by specifying 'nblocks' > 1.\n",
                {
                    {"blockhash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The block hash"},
                    {"nblocks", RPCArg::Type::NUM, RPCArg::Optional::NO, "Maximum number locations to return (up to genesis block)"},
                },
                {
                    RPCResult{
                        RPCResult::Type::ARR, "", "",
                        {
                            {RPCResult::Type::OBJ, "", "",
                            {
                                {RPCResult::Type::NUM, "file", "blk*.dat/rev*.dat file index"},
                                {RPCResult::Type::NUM, "data", "block data file offset"},
                                {RPCResult::Type::NUM, "undo", /*optional=*/true, "undo data file offset (if exists)"},
                                {RPCResult::Type::STR_HEX, "prev", "previous block hash"},
                            }},
                        }
                    },
                },
                RPCExamples{
                    HelpExampleCli("getblocklocations", "\"00000000c937983704a73af28acdec37b049d214adbda81d7e2a3dd146f6ed09\" 10")
                },
                [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {

    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    if (chainman.m_blockman.IsPruneMode()) {
        throw JSONRPCError(RPC_MISC_ERROR, "Block locations are not available in prune mode");
    }

    uint256 hash(ParseHashV(request.params[0], "blockhash"));
    size_t nblocks = request.params[1].getInt<size_t>();

    const CBlockIndex* pblockindex = WITH_LOCK(cs_main, return chainman.m_blockman.LookupBlockIndex(hash));
    if (!pblockindex) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
    }

    UniValue result(UniValue::VARR);
    do {
        int64_t file_num;
        uint64_t data_pos, undo_pos;
        {
            LOCK(::cs_main);
            file_num = pblockindex->nFile;
            data_pos = pblockindex->nDataPos;
            undo_pos = pblockindex->nUndoPos;
        }
        UniValue location(UniValue::VOBJ);
        location.pushKV("file", file_num);
        location.pushKV("data", data_pos);
        if (undo_pos) {
            location.pushKV("undo", undo_pos);
        }
        if (pblockindex->pprev) {
            location.pushKV("prev", pblockindex->pprev->GetBlockHash().GetHex());
        } else {
            location.pushKV("prev", uint256().GetHex());
        }
        result.push_back(location);
        pblockindex = pblockindex->pprev;
    } while (result.size() < nblocks && pblockindex);
    return result;
},
    };
}

static UniValue BlockIndexStatusJSON(const CBlockIndex& index)
{
    UniValue obj(UniValue::VOBJ);
    obj.pushKV("hash", index.GetBlockHash().GetHex());
    obj.pushKV("height", index.nHeight);
    obj.pushKV("nStatus", static_cast<int64_t>(index.nStatus));
    obj.pushKV("failed_valid", bool(index.nStatus & BLOCK_FAILED_VALID));
    obj.pushKV("failed_child", bool(index.nStatus & BLOCK_FAILED_CHILD));
    obj.pushKV("manually_invalidated", bool(index.nStatus & BLOCK_MANUALLY_INVALIDATED));
    obj.pushKV("have_data", bool(index.nStatus & BLOCK_HAVE_DATA));
    obj.pushKV("have_undo", bool(index.nStatus & BLOCK_HAVE_UNDO));
    return obj;
}

static RPCHelpMan getblockindexstatus()
{
    return RPCHelpMan{"getblockindexstatus",
                "\nReturn persisted-style block-index status flags (-regtest only).\n"
                "Used to prove validation-epoch self-heal against a real datadir.\n",
                {
                    {"blockhash", RPCArg::Type::STR_HEX, RPCArg::Optional::NO, "The block hash"},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR_HEX, "hash", "Block hash"},
                        {RPCResult::Type::NUM, "height", "Block height"},
                        {RPCResult::Type::NUM, "nStatus", "Raw CBlockIndex::nStatus"},
                        {RPCResult::Type::BOOL, "failed_valid", "BLOCK_FAILED_VALID is set"},
                        {RPCResult::Type::BOOL, "failed_child", "BLOCK_FAILED_CHILD is set"},
                        {RPCResult::Type::BOOL, "manually_invalidated", "BLOCK_MANUALLY_INVALIDATED is set"},
                        {RPCResult::Type::BOOL, "have_data", "BLOCK_HAVE_DATA is set"},
                        {RPCResult::Type::BOOL, "have_undo", "BLOCK_HAVE_UNDO is set"},
                    }},
                RPCExamples{HelpExampleCli("getblockindexstatus", "\"hash\"")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    if (!Params().IsMockableChain()) {
        throw std::runtime_error("getblockindexstatus is for regression testing (-regtest mode) only");
    }
    const uint256 hash(ParseHashV(request.params[0], "blockhash"));
    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    LOCK(cs_main);
    const CBlockIndex* index{chainman.m_blockman.LookupBlockIndex(hash)};
    if (index == nullptr) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Block not found");
    }
    return BlockIndexStatusJSON(*index);
},
    };
}

static RPCHelpMan mockvalidationepoch()
{
    return RPCHelpMan{"mockvalidationepoch",
                "\nWrite the stored validation epoch and optionally strip BLOCK_MANUALLY_INVALIDATED "
                "and BLOCK_HAVE_UNDO so the next restart looks like a poisoned 0.34.0–0.34.4 index "
                "(-regtest only).\n"
                "Does not run the heal; the heal fires on the subsequent startup.\n",
                {
                    {"epoch", RPCArg::Type::NUM, RPCArg::Optional::NO, "Persisted validation epoch to write (0 simulates a pre-heal binary)"},
                    {"strip_manual", RPCArg::Type::BOOL, RPCArg::Default{false}, "If true, drop BLOCK_MANUALLY_INVALIDATED from every index entry and persist, leaving BLOCK_FAILED_* (the buggy-build poison shape unless strip_undo is false)"},
                    {"strip_undo", RPCArg::Type::BOOL, RPCArg::DefaultHint{"same as strip_manual"}, "If true, also drop BLOCK_HAVE_UNDO from FAILED entries. Defaults to strip_manual. Pass false with strip_manual=true to simulate a pre-0.34.5 invalidateblock (FAILED_VALID + HAVE_UNDO, no MANUAL bit)."},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::NUM, "epoch", "Value written to the block-tree DB"},
                        {RPCResult::Type::NUM, "stripped_manual", "Index entries whose MANUAL bit was cleared"},
                        {RPCResult::Type::NUM, "stripped_undo", "FAILED index entries whose HAVE_UNDO bit was cleared"},
                    }},
                RPCExamples{HelpExampleCli("mockvalidationepoch", "0 true")},
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    if (!Params().IsMockableChain()) {
        throw std::runtime_error("mockvalidationepoch is for regression testing (-regtest mode) only");
    }
    const int64_t epoch64{request.params[0].getInt<int64_t>()};
    if (epoch64 < 0 || epoch64 > static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "epoch out of range");
    }
    const uint32_t epoch{static_cast<uint32_t>(epoch64)};
    const bool strip_manual{
        request.params[1].isNull() ? false : request.params[1].get_bool()};
    const bool strip_undo{
        request.params[2].isNull() ? strip_manual : request.params[2].get_bool()};

    ChainstateManager& chainman = EnsureAnyChainman(request.context);
    unsigned stripped{0};
    unsigned stripped_undo{0};
    {
        LOCK(cs_main);
        if (strip_manual) {
            for (CBlockIndex* pindex : chainman.m_blockman.GetAllBlockIndices()) {
                if ((pindex->nStatus & BLOCK_MANUALLY_INVALIDATED) == 0) continue;
                pindex->nStatus &= ~BLOCK_MANUALLY_INVALIDATED;
                chainman.m_blockman.MarkBlockIndexDirty(*pindex);
                ++stripped;
            }
        }
        if (strip_undo) {
            for (CBlockIndex* pindex : chainman.m_blockman.GetAllBlockIndices()) {
                if ((pindex->nStatus & BLOCK_FAILED_MASK) == 0) continue;
                if ((pindex->nStatus & BLOCK_HAVE_UNDO) == 0) continue;
                pindex->nStatus &= ~BLOCK_HAVE_UNDO;
                chainman.m_blockman.MarkBlockIndexDirty(*pindex);
                ++stripped_undo;
            }
        }
        if (!chainman.m_blockman.WriteBlockIndexDB()) {
            throw JSONRPCError(RPC_DATABASE_ERROR, "Failed to persist block index");
        }
        if (!chainman.m_blockman.m_block_tree_db->WriteValidationEpoch(epoch)) {
            throw JSONRPCError(RPC_DATABASE_ERROR, "Failed to persist validation epoch");
        }
    }

    UniValue obj(UniValue::VOBJ);
    obj.pushKV("epoch", static_cast<int64_t>(epoch));
    obj.pushKV("stripped_manual", static_cast<int64_t>(stripped));
    obj.pushKV("stripped_undo", static_cast<int64_t>(stripped_undo));
    return obj;
},
    };
}


void RegisterBlockchainRPCCommands(CRPCTable& t)
{
    static const CRPCCommand commands[]{
        {"blockchain", &getblockchaininfo},
        {"blockchain", &getshieldedstateinfo},
        {"blockchain", &getchaintxstats},
        {"blockchain", &getblockstats},
        {"blockchain", &getbestblockhash},
        {"blockchain", &getblockcount},
        {"blockchain", &getblock},
        {"blockchain", &getblockfrompeer},
        {"blockchain", &getblockhash},
        {"blockchain", &getblockheader},
        {"blockchain", &getchaintips},
        {"blockchain", &getdifficulty},
        {"blockchain", &getdeploymentinfo},
        {"blockchain", &gettxout},
        {"blockchain", &gettxoutsetinfo},
        {"blockchain", &listprunelocks},
        {"blockchain", &setprunelock},
        {"blockchain", &pruneblockchain},
        {"blockchain", &verifychain},
        {"blockchain", &scriptthreadsinfo},
        {"blockchain", &setscriptthreadsenabled},
        {"blockchain", &preciousblock},
        {"blockchain", &scantxoutset},
        {"blockchain", &scanblocks},
        {"blockchain", &getdescriptoractivity},
        {"blockchain", &getblockfilter},
        {"blockchain", &dumptxoutset},
        {"blockchain", &loadtxoutset},
        {"blockchain", &dumptxoutsetattested},
        {"blockchain", &signutxosnapshotmanifest},
        {"blockchain", &loadtxoutsetattested},
        {"blockchain", &offerattestedutxosnapshot},
        {"blockchain", &withdrawattestedutxosnapshot},
        {"blockchain", &fetchattestedutxosnapshot},
        {"blockchain", &getchainstates},
        {"hidden", &getblockfileinfo},
        {"hidden", &invalidateblock},
        {"hidden", &reconsiderblock},
        {"hidden", &getblockindexstatus},
        {"hidden", &mockvalidationepoch},
        {"blockchain", &waitfornewblock},
        {"blockchain", &waitforblock},
        {"blockchain", &waitforblockheight},
        {"hidden", &syncwithvalidationinterfacequeue},
        {"hidden", &getblocklocations},

#ifdef ENABLE_WALLET
        {"wallet", &sweepprivkeys},
#endif
    };
    for (const auto& c : commands) {
        t.appendCommand(c.name, &c);
    }
}
