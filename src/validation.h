// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_VALIDATION_H
#define BITCOIN_VALIDATION_H

#include <arith_uint256.h>
#include <attributes.h>
#include <chain.h>
#include <checkqueue.h>
#include <coins.h>
#include <consensus/amount.h>
#include <cuckoocache.h>
#include <deploymentstatus.h>
#include <functional>
#include <kernel/chain.h>
#include <kernel/chainparams.h>
#include <kernel/chainstatemanager_opts.h>
#include <kernel/cs_main.h> // IWYU pragma: export
#include <matmul/trusted_utxo_snapshot_attestation.h>
#include <node/blockstorage.h>
#include <policy/feerate.h>
#include <policy/packages.h>
#include <policy/policy.h>
#include <script/script_error.h>
#include <script/sigcache.h>
#include <shielded/account_registry.h>
#include <shielded/merkle_tree.h>
#include <shielded/nullifier.h>
#include <shielded/smile2/public_account.h>
#include <shielded/turnstile.h>
#include <shielded/unshield_velocity.h>
#include <shielded/validation.h>
#include <sync.h>
#include <txdb.h>
#include <txmempool.h> // For CTxMemPool::cs
#include <uint256.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/hasher.h>
#include <util/result.h>
#include <util/time.h>
#include <util/translation.h>
#include <versionbits.h>

#include <atomic>
#include <chrono>
#include <deque>
#include <limits>
#include <map>
#include <memory>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <stdint.h>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

class Chainstate;
class CBlock;
class CTxMemPool;
class ChainstateManager;
class AutoFile;
struct ChainTxData;
class DisconnectedBlockTransactions;
struct PrecomputedTransactionData;
struct LockPoints;
struct AssumeutxoData;

namespace matmul {
namespace trusted {
struct ExactReplayAttestation;
struct ExactReplayPqAttestation;
}
}

enum class ShieldedAutoRepairKind {
    ANCHOR_HISTORY,
    STATE_REBUILD,
};

/**
 * Durable shielded-transition write boundaries exposed only to deterministic
 * failure tests. Production code has no installed hook.
 */
enum class ShieldedTransitionWriteSeam {
    ACCOUNT_PAYLOAD,
    PREPARED_MARKER,
    NULLIFIERS,
    RECOVERY_EXITS,
    SETTLEMENT_ANCHORS,
    NETTING_MANIFESTS,
    UNSHIELD_VELOCITY,
    POOL_BALANCE,
    PERSISTED_STATE,
    NULLIFIER_ACCUMULATOR,
    STATE_PIN,
    MARKER_CLEAR,
};

/**
 * Chainstate-owned view of divergence and recovery. Header acquisition, body
 * scheduling, verification admission, and activation should consult this
 * common state instead of independently inferring whether the followed branch
 * is actionable.
 */
enum class ChainRecoveryPhase {
    CONVERGED,
    CHASING,
    RECOVERING_REORG,
    PARKED_NEEDS_OPERATOR,
};

struct ChainRecoveryState {
    ChainRecoveryPhase phase{ChainRecoveryPhase::CONVERGED};
    const CBlockIndex* followed_target{nullptr};
    const CBlockIndex* fork{nullptr};
    uint32_t reorg_depth{0};
    const char* reason{"converged"};
};

using ShieldedAutoRepairGeneration = std::tuple<uint256, uint64_t, uint256>;

namespace node {
class SnapshotMetadata;
class ShieldedSnapshotSectionHeader;
} // namespace node
namespace Consensus {
struct Params;
} // namespace Consensus
namespace util {
class SignalInterrupt;
} // namespace util

/** Default for using fee filter */
static const bool DEFAULT_FEEFILTER = true;
/** Block files containing a block-height within MIN_BLOCKS_TO_KEEP of ActiveChain().Tip() will not be pruned. */
static const unsigned int MIN_BLOCKS_TO_KEEP = 288;
static const signed int DEFAULT_CHECKBLOCKS = 6;
static constexpr int DEFAULT_CHECKLEVEL{3};
// Require that user allocate at least 550 MiB for block & undo files (blk???.dat and rev???.dat)
// At 1MB per block, 288 blocks = 288MB.
// Add 15% for Undo data = 331MB
// Add 20% for Orphan block rate = 397MB
// We want the low water mark after pruning to be at least 397 MB and since we prune in
// full block file chunks, we need the high water mark which triggers the prune to be
// one 128MB block file + added 15% undo data = 147MB greater for a total of 545MB
// Setting the target to >= 550 MiB will make it likely we can respect the target.
static const uint64_t MIN_DISK_SPACE_FOR_BLOCK_FILES = 550 * 1024 * 1024;

/** Maximum number of dedicated script-checking threads allowed */
static constexpr int MAX_SCRIPTCHECK_THREADS{15};
/** Maximum number of dedicated block-input prevout fetching threads allowed */
static constexpr int32_t MAX_PREVOUTFETCH_THREADS{16};
/** Maximum number of dedicated shielded-checking threads allowed */
static constexpr int MAX_SHIELDEDCHECK_THREADS{8};

/** Current sync state passed to tip changed callbacks. */
enum class SynchronizationState {
    INIT_REINDEX,
    INIT_DOWNLOAD,
    POST_INIT
};

enum SpkReuseModes {
    SRM_ALLOW,
    SRM_REJECT,
};

extern SpkReuseModes SpkReuseMode;

/** Documentation for argument 'checklevel'. */
extern const std::vector<std::string> CHECKLEVEL_DOC;

struct ReorgProtectionRuntimeStats {
    uint64_t observed_reorgs{0};
    uint32_t deepest_observed_reorg_depth{0};
    uint32_t last_observed_reorg_depth{0};
    int32_t last_observed_tip_height{0};
    int32_t last_observed_fork_height{0};
    int32_t last_observed_candidate_height{0};
    int64_t last_observed_unix{0};
    uint64_t rejected_reorgs{0};
    uint32_t deepest_rejected_reorg_depth{0};
    uint32_t last_rejected_reorg_depth{0};
    uint32_t last_rejected_max_reorg_depth{0};
    int32_t last_rejected_tip_height{0};
    int32_t last_rejected_fork_height{0};
    int32_t last_rejected_candidate_height{0};
    int64_t last_rejected_unix{0};
    uint64_t deferred_reorgs{0};
    uint32_t deepest_deferred_reorg_depth{0};
    uint32_t last_deferred_reorg_depth{0};
    uint32_t last_deferred_required_work_margin{0};
    int32_t last_deferred_tip_height{0};
    int32_t last_deferred_fork_height{0};
    int32_t last_deferred_candidate_height{0};
    int64_t last_deferred_unix{0};
};

ReorgProtectionRuntimeStats ProbeReorgProtectionRuntimeStats();
void ResetReorgProtectionRuntimeStats();
void RecordObservedReorgDepth(
    uint32_t reorg_depth,
    int32_t old_tip_height,
    int32_t fork_height,
    int32_t candidate_height);
void RecordRejectedReorgDepth(
    uint32_t reorg_depth,
    uint32_t max_reorg_depth,
    int32_t old_tip_height,
    int32_t fork_height,
    int32_t candidate_height);
void RecordDeferredReorgDepth(
    uint32_t reorg_depth,
    uint32_t required_work_margin,
    int32_t old_tip_height,
    int32_t fork_height,
    int32_t candidate_height);
/** Refresh last_deferred_unix while the same hysteresis episode stays
 *  deferred. Does not increment deferred_reorgs or emit a warning. */
void RefreshDeferredReorgHeartbeat();

CAmount GetBlockSubsidy(int nHeight, const Consensus::Params& consensusParams);
CAmount GetBlockSubsidyForBlock(int nHeight, const CBlock& block, const CBlockIndex* pindexPrev, const Consensus::Params& consensusParams);

/** Blocks before nMLDSADisableHeight from which the mempool refuses ML-DSA spends. */
inline constexpr int32_t MLDSA_EMERGENCY_RELAY_WINDOW_BLOCKS{960};

/**
 * First next-block height at which the mempool refuses ML-DSA spends:
 * nMLDSADisableHeight - MLDSA_EMERGENCY_RELAY_WINDOW_BLOCKS, at least 0.
 * std::nullopt when no ML-DSA disable height is configured.
 */
std::optional<int32_t> GetMLDSAMempoolCutoffHeight(const Consensus::Params& consensusParams);

/**
 * Policy-only ML-DSA cutoff check for mempool admission.
 * Returns true when mempool script checks should reject ML-DSA spends at the
 * given next-block height.
 */
bool IsMLDSADisallowedForMempool(const Consensus::Params& consensusParams, int next_block_height);

/**
 * True when connecting a block moves the next-block height into the ML-DSA
 * mempool cutoff window. Spends admitted before the window opened must then be
 * re-checked against the next block's script flags.
 */
bool CrossesMLDSAMempoolHeightGate(const Consensus::Params& consensusParams,
                                   int previous_next_block_height,
                                   int current_next_block_height);

/**
 * Policy-only C-002 SLH-DSA/FIPS-205 cutoff check for mempool admission.
 * Returns true when mempool script checks should verify SLH-DSA signatures in
 * FIPS-205 mode for the given next-block height.
 */
bool IsSLHDSAFips205RequiredForMempool(const Consensus::Params& consensusParams, int next_block_height);

bool FatalError(kernel::Notifications& notifications, BlockValidationState& state, const bilingual_str& message);

/** Prune block files up to a given height */
void PruneBlockFilesManual(Chainstate& active_chainstate, int nManualPruneHeight);

/**
* Validation result for a transaction evaluated by MemPoolAccept (single or package).
* Here are the expected fields and properties of a result depending on its ResultType, applicable to
* results returned from package evaluation:
*+---------------------------+----------------+-------------------+------------------+----------------+-------------------+
*| Field or property         |    VALID       |                 INVALID              |  MEMPOOL_ENTRY | DIFFERENT_WITNESS |
*|                           |                |--------------------------------------|                |                   |
*|                           |                | TX_RECONSIDERABLE |     Other        |                |                   |
*+---------------------------+----------------+-------------------+------------------+----------------+-------------------+
*| txid in mempool?          | yes            | no                | no*              | yes            | yes               |
*| wtxid in mempool?         | yes            | no                | no*              | yes            | no                |
*| m_state                   | yes, IsValid() | yes, IsInvalid()  | yes, IsInvalid() | yes, IsValid() | yes, IsValid()    |
*| m_vsize                   | yes            | no                | no               | yes            | no                |
*| m_base_fees               | yes            | no                | no               | yes            | no                |
*| m_effective_feerate       | yes            | yes               | no               | no             | no                |
*| m_wtxids_fee_calculations | yes            | yes               | no               | no             | no                |
*| m_other_wtxid             | no             | no                | no               | no             | yes               |
*+---------------------------+----------------+-------------------+------------------+----------------+-------------------+
* (*) Individual transaction acceptance doesn't return MEMPOOL_ENTRY and DIFFERENT_WITNESS. It returns
* INVALID, with the errors txn-already-in-mempool and txn-same-nonwitness-data-in-mempool
* respectively. In those cases, the txid or wtxid may be in the mempool for a TX_CONFLICT.
*/
struct MempoolAcceptResult {
    /** Used to indicate the results of mempool validation. */
    enum class ResultType {
        VALID, //!> Fully validated, valid.
        INVALID, //!> Invalid.
        MEMPOOL_ENTRY, //!> Valid, transaction was already in the mempool.
        DIFFERENT_WITNESS, //!> Not validated. A same-txid-different-witness tx (see m_other_wtxid) already exists in the mempool and was not replaced.
    };
    /** Result type. Present in all MempoolAcceptResults. */
    const ResultType m_result_type;

    /** Contains information about why the transaction failed. */
    const TxValidationState m_state;

    /** Mempool transactions replaced by the tx. */
    const std::list<CTransactionRef> m_replaced_transactions;
    /** Virtual size as used by the mempool, calculated using serialized size and sigops. */
    const std::optional<int64_t> m_vsize;
    /** Raw base fees in satoshis. */
    const std::optional<CAmount> m_base_fees;
    /** The feerate at which this transaction was considered. This includes any fee delta added
     * using prioritisetransaction (i.e. modified fees). If this transaction was submitted as a
     * package, this is the package feerate, which may also include its descendants and/or
     * ancestors (see m_wtxids_fee_calculations below).
     */
    const std::optional<CFeeRate> m_effective_feerate;
    /** Contains the wtxids of the transactions used for fee-related checks. Includes this
     * transaction's wtxid and may include others if this transaction was validated as part of a
     * package. This is not necessarily equivalent to the list of transactions passed to
     * ProcessNewPackage().
     * Only present when m_result_type = ResultType::VALID. */
    const std::optional<std::vector<Wtxid>> m_wtxids_fee_calculations;

    /** The wtxid of the transaction in the mempool which has the same txid but different witness. */
    const std::optional<Wtxid> m_other_wtxid;

    static MempoolAcceptResult Failure(TxValidationState state) {
        return MempoolAcceptResult(state);
    }

    static MempoolAcceptResult FeeFailure(TxValidationState state,
                                          CFeeRate effective_feerate,
                                          const std::vector<Wtxid>& wtxids_fee_calculations) {
        return MempoolAcceptResult(state, effective_feerate, wtxids_fee_calculations);
    }

    static MempoolAcceptResult Success(std::list<CTransactionRef>&& replaced_txns,
                                       int64_t vsize,
                                       CAmount fees,
                                       CFeeRate effective_feerate,
                                       const std::vector<Wtxid>& wtxids_fee_calculations) {
        return MempoolAcceptResult(std::move(replaced_txns), vsize, fees,
                                   effective_feerate, wtxids_fee_calculations);
    }

    static MempoolAcceptResult MempoolTx(int64_t vsize, CAmount fees) {
        return MempoolAcceptResult(vsize, fees);
    }

    static MempoolAcceptResult MempoolTxDifferentWitness(const Wtxid& other_wtxid) {
        return MempoolAcceptResult(other_wtxid);
    }

// Private constructors. Use static methods MempoolAcceptResult::Success, etc. to construct.
private:
    /** Constructor for failure case */
    explicit MempoolAcceptResult(TxValidationState state)
        : m_result_type(ResultType::INVALID), m_state(state) {
            Assume(!state.IsValid()); // Can be invalid or error
        }

    /** Constructor for success case */
    explicit MempoolAcceptResult(std::list<CTransactionRef>&& replaced_txns,
                                 int64_t vsize,
                                 CAmount fees,
                                 CFeeRate effective_feerate,
                                 const std::vector<Wtxid>& wtxids_fee_calculations)
        : m_result_type(ResultType::VALID),
        m_replaced_transactions(std::move(replaced_txns)),
        m_vsize{vsize},
        m_base_fees(fees),
        m_effective_feerate(effective_feerate),
        m_wtxids_fee_calculations(wtxids_fee_calculations) {}

    /** Constructor for fee-related failure case */
    explicit MempoolAcceptResult(TxValidationState state,
                                 CFeeRate effective_feerate,
                                 const std::vector<Wtxid>& wtxids_fee_calculations)
        : m_result_type(ResultType::INVALID),
        m_state(state),
        m_effective_feerate(effective_feerate),
        m_wtxids_fee_calculations(wtxids_fee_calculations) {}

    /** Constructor for already-in-mempool case. It wouldn't replace any transactions. */
    explicit MempoolAcceptResult(int64_t vsize, CAmount fees)
        : m_result_type(ResultType::MEMPOOL_ENTRY), m_vsize{vsize}, m_base_fees(fees) {}

    /** Constructor for witness-swapped case. */
    explicit MempoolAcceptResult(const Wtxid& other_wtxid)
        : m_result_type(ResultType::DIFFERENT_WITNESS), m_other_wtxid(other_wtxid) {}
};

/**
* Validation result for package mempool acceptance.
*/
struct PackageMempoolAcceptResult
{
    PackageValidationState m_state;
    /**
    * Map from wtxid to finished MempoolAcceptResults. The client is responsible
    * for keeping track of the transaction objects themselves. If a result is not
    * present, it means validation was unfinished for that transaction. If there
    * was a package-wide error (see result in m_state), m_tx_results will be empty.
    */
    std::map<Wtxid, MempoolAcceptResult> m_tx_results;

    explicit PackageMempoolAcceptResult(PackageValidationState state,
                                        std::map<Wtxid, MempoolAcceptResult>&& results)
        : m_state{state}, m_tx_results(std::move(results)) {}

    explicit PackageMempoolAcceptResult(PackageValidationState state, CFeeRate feerate,
                                        std::map<Wtxid, MempoolAcceptResult>&& results)
        : m_state{state}, m_tx_results(std::move(results)) {}

    /** Constructor to create a PackageMempoolAcceptResult from a single MempoolAcceptResult */
    explicit PackageMempoolAcceptResult(const Wtxid& wtxid, const MempoolAcceptResult& result)
        : m_tx_results{ {wtxid, result} } {}
};

static const std::string rejectmsg_lowfee_mempool = "mempool min fee not met";
static const std::string rejectmsg_lowfee_relay = "min relay fee not met";
static const std::string rejectmsg_mempoolfull = "mempool full";
static const std::string rejectmsg_zero_mempool_entry_seq = "zero mempool entry sequence";

/**
 * Try to add a transaction to the mempool. This is an internal function and is exposed only for testing.
 * Client code should use ChainstateManager::ProcessTransaction()
 *
 * @param[in]  active_chainstate  Reference to the active chainstate.
 * @param[in]  tx                 The transaction to submit for mempool acceptance.
 * @param[in]  accept_time        The timestamp for adding the transaction to the mempool.
 *                                It is also used to determine when the entry expires.
 * @param[in]  ignore_rejects     Set of reject reasons to ignore and bypass, if possible.
 * @param[in]  test_accept        When true, run validation checks but don't submit to mempool.
 *
 * @returns a MempoolAcceptResult indicating whether the transaction was accepted/rejected with reason.
 */
MempoolAcceptResult AcceptToMemoryPool(Chainstate& active_chainstate, const CTransactionRef& tx,
                                       int64_t accept_time, const ignore_rejects_type& ignore_rejects, bool test_accept) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

[[nodiscard]] bool HasInvalidShieldedAnchors(const CTransaction& tx,
                                             const ChainstateManager& chainman) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
[[nodiscard]] bool HasInvalidShieldedRecoveryExitMempoolState(const CTransaction& tx,
                                                             const ChainstateManager& chainman) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
[[nodiscard]] bool HasInvalidShieldedPoolBalanceMempoolState(const CTransaction& tx,
                                                            const ChainstateManager& chainman) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
[[nodiscard]] bool CollectShieldedMempoolRetirementsForBlock(const CTransaction& tx,
                                                            std::vector<Nullifier>& out_nullifiers,
                                                            std::vector<uint256>& out_recovery_commitments);
[[nodiscard]] bool CollectShieldedMempoolNullifiersForBlock(const CTransaction& tx,
                                                           std::vector<Nullifier>& out_nullifiers);
void RemoveShieldedMempoolConflictsForBlock(CTxMemPool& pool,
                                            CChain& chain,
                                            ChainstateManager& chainman,
                                            Chainstate* active_chainstate,
                                            const std::vector<CTransactionRef>& block_vtx)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main, pool.cs);
void RemoveStaleShieldedAnchorMempoolTransactions(CTxMemPool& pool,
                                                  CChain& chain,
                                                  ChainstateManager& chainman,
                                                  Chainstate* active_chainstate = nullptr) EXCLUSIVE_LOCKS_REQUIRED(cs_main, pool.cs);
void RemoveStaleShieldedPoolBalanceMempoolTransactions(CTxMemPool& pool,
                                                       CChain& chain,
                                                       ChainstateManager& chainman) EXCLUSIVE_LOCKS_REQUIRED(cs_main, pool.cs);

static inline MempoolAcceptResult AcceptToMemoryPool(Chainstate& active_chainstate, const CTransactionRef& tx, int64_t accept_time, bool bypass_limits, bool test_accept) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
    static const ignore_rejects_type ignore_rejects_legacy{
        rejectmsg_lowfee_mempool,
        rejectmsg_lowfee_relay,
        rejectmsg_mempoolfull,
        rejectmsg_zero_mempool_entry_seq,
        "truc",
    };
    return AcceptToMemoryPool(active_chainstate, tx, accept_time, (bypass_limits ? ignore_rejects_legacy : empty_ignore_rejects), test_accept);
}

/**
* Validate (and maybe submit) a package to the mempool. See doc/policy/packages.md for full details
* on package validation rules.
* @param[in]    test_accept         When true, run validation checks but don't submit to mempool.
* @param[in]    client_maxfeerate    If exceeded by an individual transaction, rest of (sub)package evaluation is aborted.
*                                   Only for sanity checks against local submission of transactions.
* @returns a PackageMempoolAcceptResult which includes a MempoolAcceptResult for each transaction.
* If a transaction fails, validation will exit early and some results may be missing. It is also
* possible for the package to be partially submitted.
*/
PackageMempoolAcceptResult ProcessNewPackage(Chainstate& active_chainstate, CTxMemPool& pool,
                                                   const Package& txns, bool test_accept, const std::optional<CFeeRate>& client_maxfeerate, const ignore_rejects_type& ignore_rejects=empty_ignore_rejects)
                                                   EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/* Mempool validation helper functions */

/**
 * Check if transaction will be final in the next block to be created.
 */
bool CheckFinalTxAtTip(const CBlockIndex& active_chain_tip, const CTransaction& tx) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

/**
 * Calculate LockPoints required to check if transaction will be BIP68 final in the next block
 * to be created on top of tip.
 *
 * @param[in]   tip             Chain tip for which tx sequence locks are calculated. For
 *                              example, the tip of the current active chain.
 * @param[in]   coins_view      Any CCoinsView that provides access to the relevant coins for
 *                              checking sequence locks. For example, it can be a CCoinsViewCache
 *                              that isn't connected to anything but contains all the relevant
 *                              coins, or a CCoinsViewMemPool that is connected to the
 *                              mempool and chainstate UTXO set. In the latter case, the caller
 *                              is responsible for holding the appropriate locks to ensure that
 *                              calls to GetCoin() return correct coins.
 * @param[in]   tx              The transaction being evaluated.
 *
 * @returns The resulting height and time calculated and the hash of the block needed for
 *          calculation, or std::nullopt if there is an error.
 */
std::optional<LockPoints> CalculateLockPointsAtTip(
    CBlockIndex* tip,
    const CCoinsView& coins_view,
    const CTransaction& tx);

/**
 * Check if transaction will be BIP68 final in the next block to be created on top of tip.
 * @param[in]   tip             Chain tip to check tx sequence locks against. For example,
 *                              the tip of the current active chain.
 * @param[in]   lock_points     LockPoints containing the height and time at which this
 *                              transaction is final.
 * Simulates calling SequenceLocks() with data from the tip passed in.
 * The LockPoints should not be considered valid if CheckSequenceLocksAtTip returns false.
 */
bool CheckSequenceLocksAtTip(CBlockIndex* tip,
                             const LockPoints& lock_points);

void LimitMempoolSize(CTxMemPool&, CCoinsViewCache&);

/**
 * Closure representing one script verification
 * Note that this stores references to the spending transaction
 */
class CScriptCheck
{
private:
    CTxOut m_tx_out;
    const CTransaction *ptxTo;
    unsigned int nIn;
    unsigned int nFlags;
    bool cacheStore;
    PrecomputedTransactionData *txdata;
    SignatureCache* m_signature_cache;

public:
    CScriptCheck(const CTxOut& outIn, const CTransaction& txToIn, SignatureCache& signature_cache, unsigned int nInIn, unsigned int nFlagsIn, bool cacheIn, PrecomputedTransactionData* txdataIn) :
        m_tx_out(outIn), ptxTo(&txToIn), nIn(nInIn), nFlags(nFlagsIn), cacheStore(cacheIn), txdata(txdataIn), m_signature_cache(&signature_cache) { }

    CScriptCheck(const CScriptCheck&) = delete;
    CScriptCheck& operator=(const CScriptCheck&) = delete;
    CScriptCheck(CScriptCheck&&) = default;
    CScriptCheck& operator=(CScriptCheck&&) = default;

    std::optional<std::pair<ScriptError, std::string>> operator()();
};

// CScriptCheck is used a lot in std::vector, make sure that's efficient
static_assert(std::is_nothrow_move_assignable_v<CScriptCheck>);
static_assert(std::is_nothrow_move_constructible_v<CScriptCheck>);
static_assert(std::is_nothrow_destructible_v<CScriptCheck>);

/**
 * Convenience class for initializing and passing the script execution cache
 * and signature cache.
 */
class ValidationCache
{
private:
    //! Pre-initialized hasher to avoid having to recreate it for every hash calculation.
    CSHA256 m_script_execution_cache_hasher;

public:
    CuckooCache::cache<uint256, SignatureCacheHasher> m_script_execution_cache;
    SignatureCache m_signature_cache;

    ValidationCache(size_t script_execution_cache_bytes, size_t signature_cache_bytes);

    ValidationCache(const ValidationCache&) = delete;
    ValidationCache& operator=(const ValidationCache&) = delete;

    //! Return a copy of the pre-initialized hasher.
    CSHA256 ScriptExecutionCacheHasher() const { return m_script_execution_cache_hasher; }
};

/** Functions for validating blocks and updating the block tree */

/** Context-independent validity checks */
bool CheckBlock(const CBlock& block, BlockValidationState& state, const Consensus::Params& consensusParams, bool fCheckPOW = true, bool fCheckMerkleRoot = true);

/** Check a block is completely valid from start to finish (only works on top of our current best block) */
bool TestBlockValidity(BlockValidationState& state,
                       const CChainParams& chainparams,
                       Chainstate& chainstate,
                       const CBlock& block,
                       CBlockIndex* pindexPrev,
                       bool fCheckPOW = true,
                       bool fCheckMerkleRoot = true) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/**
 * ExactReplay / Stage-3 CUDA wait lock-hygiene.
 *
 * ContextualCheckBlock drops cs_main for the whole recompute via
 * CsMainScopedRelease. Archive GETDATA serve threads should wait here, then
 * TRY_LOCK(cs_main) and send historical BLOCKs during that window:
 *
 *   if (WaitCsMainReleasedForMatMulRecompute(timeout)) {
 *       TRY_LOCK(::cs_main, lock);
 *       if (lock) { serve historical BLOCK bodies; }
 *   }
 *
 * NotifyCsMainReleasedForMatMulRecompute is invoked by CsMainScopedRelease on
 * construct (after LEAVE_CRITICAL_SECTION). Default is a no-op when nobody
 * is waiting (atomic waiter count short-circuits the condition_variable).
 * Wait returns true if cs_main is currently released for recompute, or
 * becomes so before timeout.
 */
void NotifyCsMainReleasedForMatMulRecompute();
[[nodiscard]] bool WaitCsMainReleasedForMatMulRecompute(std::chrono::milliseconds timeout);
/** True while CsMainScopedRelease holds the ExactReplay unlock window. */
[[nodiscard]] bool IsCsMainReleasedForMatMulRecompute();

/**
 * Test hook invoked inside CsMainScopedRelease after cs_main is dropped, on
 * the ContextualCheckBlock ExactReplay / ENC-DR path. Return a verdict to
 * skip the real CUDA/CPU recompute; return nullopt to run the real
 * predicate. Tests must clear this (pass an empty function).
 */
void SetMatMulExactReplayUnderReleasedCsMainHookForTest(
    std::function<std::optional<bool>()> hook);

/** Check with the proof of work on each blockheader matches the value in nBits */
bool HasValidProofOfWork(const std::vector<CBlockHeader>& headers, const Consensus::Params& consensusParams);

/** Check if a block has been mutated (with respect to its merkle root and witness commitments). */
bool IsBlockMutated(const CBlock& block, bool check_witness_root);

/** Return the sum of the claimed work on a given set of headers. No verification of PoW is done. */
arith_uint256 CalculateClaimedHeadersWork(std::span<const CBlockHeader> headers);
/** Return claimed work validated against schedule-aware difficulty transitions (nullopt on invalid transitions). */
std::optional<arith_uint256> CalculateClaimedHeadersWork(const CBlockIndex& chain_start, std::span<const CBlockHeader> headers, const Consensus::Params& consensusParams);

enum class VerifyDBResult {
    SUCCESS,
    CORRUPTED_BLOCK_DB,
    INTERRUPTED,
    SKIPPED_L3_CHECKS,
    SKIPPED_MISSING_BLOCKS,
};

/** RAII wrapper for VerifyDB: Verify consistency of the block and coin databases */
class CVerifyDB
{
private:
    kernel::Notifications& m_notifications;

public:
    explicit CVerifyDB(kernel::Notifications& notifications);
    ~CVerifyDB();
    [[nodiscard]] VerifyDBResult VerifyDB(
        Chainstate& chainstate,
        const Consensus::Params& consensus_params,
        CCoinsView& coinsview,
        int nCheckLevel,
        int nCheckDepth) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
};

enum DisconnectResult
{
    DISCONNECT_OK,      // All good.
    DISCONNECT_UNCLEAN, // Rolled back, but UTXO set was inconsistent with block.
    DISCONNECT_FAILED   // Something else went wrong.
};

class ConnectTrace;

/** @see Chainstate::FlushStateToDisk */
enum class FlushStateMode {
    NONE,
    IF_NEEDED,
    PERIODIC,
    FORCE_FLUSH,
    FORCE_SYNC,
};

/**
 * A convenience class for constructing the CCoinsView* hierarchy used
 * to facilitate access to the UTXO set.
 *
 * This class consists of an arrangement of layered CCoinsView objects,
 * preferring to store and retrieve coins in memory via `m_cacheview` but
 * ultimately falling back on cache misses to the canonical store of UTXOs on
 * disk, `m_dbview`.
 */
class CoinsViews {

public:
    //! The lowest level of the CoinsViews cache hierarchy sits in a leveldb database on disk.
    //! All unspent coins reside in this store.
    CCoinsViewDB m_dbview GUARDED_BY(cs_main);

    //! This view wraps access to the leveldb instance and handles read errors gracefully.
    CCoinsViewErrorCatcher m_catcherview GUARDED_BY(cs_main);

    //! This is the top layer of the cache hierarchy - it keeps as many coins in memory as
    //! can fit per the dbcache setting.
    std::unique_ptr<CCoinsViewCache> m_cacheview GUARDED_BY(cs_main);

    //! Reused overlay for ConnectBlock. It is reset after every attempt and flushed only on success.
    std::unique_ptr<CoinsViewOverlay> m_connect_block_view GUARDED_BY(cs_main);

    //! This constructor initializes CCoinsViewDB and CCoinsViewErrorCatcher instances, but it
    //! *does not* create a CCoinsViewCache instance by default. This is done separately because the
    //! presence of the cache has implications on whether or not we're allowed to flush the cache's
    //! state to disk, which should not be done until the health of the database is verified.
    //!
    //! All arguments forwarded onto CCoinsViewDB.
    CoinsViews(DBParams db_params, CoinsViewOptions options);

    //! Initialize the CCoinsViewCache member.
    void InitCache(int32_t prevoutfetch_threads) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
};

enum class CoinsCacheSizeState
{
    //! The coins cache is in immediate need of a flush.
    CRITICAL = 2,
    //! The cache is at >= 90% capacity.
    LARGE = 1,
    OK = 0
};

/**
 * Chainstate stores and provides an API to update our local knowledge of the
 * current best chain.
 *
 * Eventually, the API here is targeted at being exposed externally as a
 * consumable library, so any functions added must only call
 * other class member functions, pure functions in other parts of the consensus
 * library, callbacks via the validation interface, or read/write-to-disk
 * functions (eventually this will also be via callbacks).
 *
 * Anything that is contingent on the current tip of the chain is stored here,
 * whereas block information and metadata independent of the current tip is
 * kept in `BlockManager`.
 */
class Chainstate
{
protected:
    /**
     * The ChainState Mutex
     * A lock that must be held when modifying this ChainState - held in ActivateBestChain() and
     * InvalidateBlock()
     */
    Mutex m_chainstate_mutex;

    //! Optional mempool that is kept in sync with the chain.
    //! Only the active chainstate has a mempool.
    CTxMemPool* m_mempool;

    //! Manages the UTXO set, which is a reflection of the contents of `m_chain`.
    std::unique_ptr<CoinsViews> m_coins_views;

    //! This toggle exists for use when doing background validation for UTXO
    //! snapshots.
    //!
    //! In the expected case, it is set once the background validation chain reaches the
    //! same height as the base of the snapshot and its UTXO set is found to hash to
    //! the expected assumeutxo value. It signals that we should no longer connect
    //! blocks to the background chainstate. When set on the background validation
    //! chainstate, it signifies that we have fully validated the snapshot chainstate.
    //!
    //! In the unlikely case that the snapshot chainstate is found to be invalid, this
    //! is set to true on the snapshot chainstate.
    bool m_disabled GUARDED_BY(::cs_main) {false};

    //! Cached result of LookupBlockIndex(*m_from_snapshot_blockhash)
    const CBlockIndex* m_cached_snapshot_base GUARDED_BY(::cs_main) {nullptr};

public:
    //! Reference to a BlockManager instance which itself is shared across all
    //! Chainstate instances.
    node::BlockManager& m_blockman;

    //! The chainstate manager that owns this chainstate. The reference is
    //! necessary so that this instance can check whether it is the active
    //! chainstate within deeply nested method calls.
    ChainstateManager& m_chainman;

    explicit Chainstate(
        CTxMemPool* mempool,
        node::BlockManager& blockman,
        ChainstateManager& chainman,
        std::optional<uint256> from_snapshot_blockhash = std::nullopt);

    //! Return the current role of the chainstate. See `ChainstateManager`
    //! documentation for a description of the different types of chainstates.
    //!
    //! @sa ChainstateRole
    ChainstateRole GetRole() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * Initialize the CoinsViews UTXO set database management data structures. The in-memory
     * cache is initialized separately.
     *
     * All parameters forwarded to CoinsViews.
     */
    void InitCoinsDB(
        size_t cache_size_bytes,
        bool in_memory,
        bool should_wipe,
        fs::path leveldb_name = "chainstate");

    //! Initialize the in-memory coins cache (to be done after the health of the on-disk database
    //! is verified).
    void InitCoinsCache(size_t cache_size_bytes) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! @returns whether or not the CoinsViews object has been fully initialized and we can
    //!          safely flush this object to disk.
    bool CanFlushToDisk() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        return m_coins_views && m_coins_views->m_cacheview;
    }

    //! The current chain of blockheaders we consult and build on.
    //! @see CChain, CBlockIndex.
    CChain m_chain;

    /**
     * The blockhash which is the base of the snapshot this chainstate was created from.
     *
     * std::nullopt if this chainstate was not created from a snapshot.
     */
    const std::optional<uint256> m_from_snapshot_blockhash;

    /**
     * The base of the snapshot this chainstate was created from.
     *
     * nullptr if this chainstate was not created from a snapshot.
     */
    const CBlockIndex* SnapshotBase() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * True when disconnecting from the current tip down to pindex_fork would
     * DisconnectTip the assumeutxo snapshot base. That block's UTXO set starts
     * there and has no ancestor state; it often has no undo (nFile=-1) because
     * it was never ConnectBlock'd on this chainstate. Callers must refuse or
     * park the reorg. Aborting is never the right response.
     */
    [[nodiscard]] bool ReorgWouldDisconnectSnapshotBase(const CBlockIndex* pindex_fork)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * The set of all CBlockIndex entries that have as much work as our current
     * tip or more, and transaction data needed to be validated (with
     * BLOCK_VALID_TRANSACTIONS for each block and its parents back to the
     * genesis block or an assumeutxo snapshot block). Entries may be failed,
     * though, and pruning nodes may be missing the data for the block.
     */
    std::set<CBlockIndex*, node::CBlockIndexWorkComparator> setBlockIndexCandidates;

    //! @returns A reference to the in-memory cache of the UTXO set.
    CCoinsViewCache& CoinsTip() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        Assert(m_coins_views);
        return *Assert(m_coins_views->m_cacheview);
    }

    //! @returns A reference to the on-disk UTXO set database.
    CCoinsViewDB& CoinsDB() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        return Assert(m_coins_views)->m_dbview;
    }

    //! @returns A pointer to the mempool.
    CTxMemPool* GetMempool()
    {
        return m_mempool;
    }

    //! @returns A reference to a wrapped view of the in-memory UTXO set that
    //!     handles disk read errors gracefully.
    CCoinsViewErrorCatcher& CoinsErrorCatcher() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        return Assert(m_coins_views)->m_catcherview;
    }

    //! Destructs all objects related to accessing the UTXO set.
    void ResetCoinsViews() { m_coins_views.reset(); }

    //! Does this chainstate have a UTXO set attached?
    bool HasCoinsViews() const { return (bool)m_coins_views; }

    //! The cache size of the on-disk coins view.
    size_t m_coinsdb_cache_size_bytes{0};

    //! The cache size of the in-memory coins view.
    size_t m_coinstip_cache_size_bytes{0};

    //! Resize the CoinsViews caches dynamically and flush state to disk.
    //! @returns true unless an error occurred during the flush.
    bool ResizeCoinsCaches(size_t coinstip_size, size_t coinsdb_size)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * Update the on-disk chain state.
     * The caches and indexes are flushed depending on the mode we're called with
     * if they're too large, if it's been a while since the last write,
     * or always and in all cases if we're in prune mode and are deleting files.
     *
     * If FlushStateMode::NONE is used, then FlushStateToDisk(...) won't do anything
     * besides checking if we need to prune.
     *
     * @returns true unless a system error occurred
     */
    bool FlushStateToDisk(
        BlockValidationState& state,
        FlushStateMode mode,
        int nManualPruneHeight = 0);

    //! Unconditionally write all changes to disk, optionally wiping the UTXO cache.
    void ForceFlushStateToDisk(bool wipe_cache = true);

    //! Prune blockfiles from the disk if necessary and then flush chainstate changes
    //! if we pruned.
    void PruneAndFlush();

    /**
     * Find the best known block, and make it the tip of the block chain. The
     * result is either failure or an activated best chain. pblock is either
     * nullptr or a pointer to a block that is already loaded (to avoid loading
     * it again from disk).
     *
     * ActivateBestChain is split into steps (see ActivateBestChainStep) so that
     * we avoid holding cs_main for an extended period of time; the length of this
     * call may be quite long during reindexing or a substantial reorg.
     *
     * May not be called with cs_main held. May not be called in a
     * validationinterface callback.
     *
     * Note that if this is called while a snapshot chainstate is active, and if
     * it is called on a background chainstate whose tip has reached the base block
     * of the snapshot, its execution will take *MINUTES* while it hashes the
     * background UTXO set to verify the assumeutxo value the snapshot was activated
     * with. `cs_main` will be held during this time.
     *
     * @returns true unless a system error occurred
     */
    bool ActivateBestChain(
        BlockValidationState& state,
        std::shared_ptr<const CBlock> pblock = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(!m_chainstate_mutex)
        LOCKS_EXCLUDED(::cs_main);

    // Block (dis)connection on a given view:
    DisconnectResult DisconnectBlock(const CBlock& block, const CBlockIndex* pindex, CCoinsViewCache& view,
                                     bool apply_shielded_state = true)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool ConnectBlock(const CBlock& block, BlockValidationState& state, CBlockIndex* pindex,
                      CCoinsViewCache& view, bool fJustCheck = false, bool apply_shielded_state = true)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    // Apply the effects of a block disconnection on the UTXO set.
    bool DisconnectTip(BlockValidationState& state, DisconnectedBlockTransactions* disconnectpool) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_mempool->cs);

    // Manual block validity manipulation:
    /** Mark a block as precious and reorganize.
     *
     * May not be called in a validationinterface callback.
     */
    bool PreciousBlock(BlockValidationState& state, CBlockIndex* pindex)
        EXCLUSIVE_LOCKS_REQUIRED(!m_chainstate_mutex)
        LOCKS_EXCLUDED(::cs_main);

    /** Mark a block as invalid. */
    bool InvalidateBlock(BlockValidationState& state, CBlockIndex* pindex)
        EXCLUSIVE_LOCKS_REQUIRED(!m_chainstate_mutex)
        LOCKS_EXCLUDED(::cs_main);

    /** Record a definitive block failure and retire its indexed branch.
     * Shared by body admission and connection; errors and mutated bodies
     * must not poison the block index. Does not set manual invalidation.
     */
    void InvalidBlockFound(CBlockIndex* pindex, const BlockValidationState& state) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Set invalidity status to all descendants of a block */
    void SetBlockFailureFlags(CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Remove invalidity status from a block and its descendants. */
    void ResetBlockFailureFlags(CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    void EraseParkedBlockIndexCandidates() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Replay blocks that aren't fully applied to the database. */
    bool ReplayBlocks();

    /** Whether the chain state needs to be redownloaded due to lack of witness data */
    [[nodiscard]] bool NeedsRedownload() const EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Ensures we have a genesis block in the block tree, possibly writing one to disk. */
    bool LoadGenesisBlock();

    void TryAddBlockIndexCandidate(CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    void PruneBlockIndexCandidates();

    void ClearBlockIndexCandidates() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Populate candidates after all chain tips have finished loading.
     * CBlockIndex::nSequenceId participates in the candidate-set comparator.
     */
    void PopulateBlockIndexCandidates() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Find the last common block of this chain and a locator. */
    const CBlockIndex* FindForkInGlobalIndex(const CBlockLocator& locator) const EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Update the chain tip based on database information, i.e. CoinsTip()'s best block. */
    bool LoadChainTip() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    //! Dictates whether we need to flush the cache to disk or not.
    //!
    //! @return the state of the size of the coins cache.
    CoinsCacheSizeState GetCoinsCacheSizeState() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    CoinsCacheSizeState GetCoinsCacheSizeState(
        size_t max_coins_cache_size_bytes,
        size_t max_mempool_size_bytes) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    std::string ToString() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Get the last block whose UTXO state was flushed to disk.
    const CBlockIndex* GetLastFlushedBlock() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return m_last_flushed_block;
    }

    //! Indirection necessary to make lock annotations work with an optional mempool.
    RecursiveMutex* MempoolMutex() const LOCK_RETURNED(m_mempool->cs)
    {
        return m_mempool ? &m_mempool->cs : nullptr;
    }

    /** Test-only: expose most-work selection so regressions can assert a sole
     *  linear tip-child is not deferred by a stale attested parent in the
     *  candidate set (qualifier 3ed2619c). */
    CBlockIndex* FindMostWorkChainForTest() EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        return FindMostWorkChain();
    }

private:
    /**
     * Last shallow-hysteresis episode reported to the operator. Repeated
     * ActivateBestChain calls may reconsider the same candidate while async
     * block validation is making progress elsewhere. Keep that polling
     * idempotent for warning and runtime-stat accounting; a different tip,
     * candidate, or work margin starts a new episode.
     */
    const CBlockIndex* m_last_hysteresis_deferred_tip GUARDED_BY(::cs_main){nullptr};
    const CBlockIndex* m_last_hysteresis_deferred_candidate GUARDED_BY(::cs_main){nullptr};
    uint32_t m_last_hysteresis_deferred_work_margin GUARDED_BY(::cs_main){0};

    bool ActivateBestChainStep(BlockValidationState& state, CBlockIndex* pindexMostWork, const std::shared_ptr<const CBlock>& pblock, bool& fInvalidFound, bool& policy_parked, ConnectTrace& connectTrace) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_mempool->cs);
    bool ConnectTip(BlockValidationState& state, CBlockIndex* pindexNew, const std::shared_ptr<const CBlock>& pblock, ConnectTrace& connectTrace, DisconnectedBlockTransactions& disconnectpool) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_mempool->cs);

    CBlockIndex* FindMostWorkChain() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    bool RollforwardBlock(const CBlockIndex* pindex, CCoinsViewCache& inputs) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    void CheckForkWarningConditions() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    void InvalidChainFound(CBlockIndex* pindexNew) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Make mempool consistent after a reorg, by re-adding or recursively erasing
     * disconnected block transactions from the mempool, and also removing any
     * other transactions from the mempool that are no longer valid given the new
     * tip/height.
     *
     * Note: we assume that disconnectpool only contains transactions that are NOT
     * confirmed in the current chain nor already in the mempool (otherwise,
     * in-mempool descendants of such transactions would be removed).
     *
     * Passing fAddToMempool=false will skip trying to add the transactions back,
     * and instead just erase from the mempool as needed.
     */
    void MaybeUpdateMempoolForReorg(
        DisconnectedBlockTransactions& disconnectpool,
        bool fAddToMempool) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_mempool->cs);

    /** Check warning conditions and do some notifications on new chain tip set. */
    void UpdateTip(const CBlockIndex* pindexNew)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    NodeClock::time_point m_next_write{NodeClock::time_point::max()};
    const CBlockIndex* m_last_flushed_block GUARDED_BY(::cs_main){nullptr};

    /**
     * In case of an invalid snapshot, rename the coins leveldb directory so
     * that it can be examined for issue diagnosis.
     */
    [[nodiscard]] util::Result<void> InvalidateCoinsDBOnDisk() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    friend ChainstateManager;
};

enum class SnapshotCompletionResult {
    SUCCESS,
    SKIPPED,

    // Expected assumeutxo configuration data is not found for the height of the
    // base block.
    MISSING_CHAINPARAMS,

    // Failed to generate UTXO statistics (to check UTXO set hash) for the background
    // chainstate.
    STATS_FAILED,

    // The UTXO set hash of the background validation chainstate does not match
    // the one expected by assumeutxo chainparams.
    HASH_MISMATCH,

    // The blockhash of the current tip of the background validation chainstate does
    // not match the one expected by the snapshot chainstate.
    BASE_BLOCKHASH_MISMATCH,
};

/**
 * Return whether an assumeutxo snapshot base is compatible with the current
 * best header. Exact chainparam-pinned snapshots may bridge RC's authenticated
 * header lag when they carry strictly more work, but never a same-or-higher
 * work competing header chain.
 */
bool IsAssumeUtxoSnapshotHeaderCompatible(
    const CBlockIndex* best_header,
    const CBlockIndex* snapshot_start_block,
    bool known_assumeutxo_hash);

/** Attested-snapshot ancestry. Same-chain as m_best_header always passes.
 *  A divergent claimed-heaviest header is allowed only when that header has
 *  no quorum and no extra authenticated work past the fork (headers-only
 *  1883xx flood vs attested 187798). Two attested histories refuse. */
bool IsAttestedSnapshotHeaderCompatible(
    const CBlockIndex* best_header,
    const CBlockIndex* snapshot_start_block);

/**
 * Per-call memo for the HEADER_ONLY-hole walk in
 * ChainstateManager::FindUniqueCompetingAttestedIndex().
 *
 * Walk(start, stop) visits start, start->pprev, ... and stops before `stop`.
 * The result is `aborted` if the path reaches nullptr or a BLOCK_FAILED_MASK
 * index; otherwise it is the lowest-height index on the path without a
 * usable body (no HAVE_DATA, not VALID_TRANSACTIONS, or no chain-tx count),
 * or nullptr if every body is usable.
 *
 * Every start is remembered with its stop. A later walk that reaches a
 * remembered start with the same stop combines the two summaries instead of
 * walking that segment again. Signed-frontier hints arrive in ascending
 * height order, so on a trusted mirror in IBD (H hints a gap of D blocks
 * above the tip) one call costs about D + H steps instead of H * D.
 *
 * The memo is valid only while cs_main is held and no CBlockIndex changes:
 * create one per call and discard it before releasing cs_main.
 */
class ForkHoleWalkMemo
{
public:
    struct Result {
        bool aborted{false};
        const CBlockIndex* lowest_unconnectable{nullptr};
    };

    explicit ForkHoleWalkMemo(bool enabled = true) : m_enabled{enabled} {}

    Result Walk(const CBlockIndex* start, const CBlockIndex* stop)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Path indexes evaluated so far (cost accounting for tests).
    uint64_t Steps() const { return m_steps; }

private:
    struct Entry {
        const CBlockIndex* stop;
        Result result;
    };
    const bool m_enabled;
    uint64_t m_steps{0};
    std::unordered_map<const CBlockIndex*, Entry> m_entries;
    //! Height range of remembered starts; walks skip lookups outside it.
    int m_min_height{std::numeric_limits<int>::max()};
    int m_max_height{std::numeric_limits<int>::min()};
};

/**
 * Provides an interface for creating and interacting with one or two
 * chainstates: an IBD chainstate generated by downloading blocks, and
 * an optional snapshot chainstate loaded from a UTXO snapshot. Managed
 * chainstates can be maintained at different heights simultaneously.
 *
 * This class provides abstractions that allow the retrieval of the current
 * most-work chainstate ("Active") as well as chainstates which may be in
 * background use to validate UTXO snapshots.
 *
 * Definitions:
 *
 * *IBD chainstate*: a chainstate whose current state has been "fully"
 *   validated by the initial block download process.
 *
 * *Snapshot chainstate*: a chainstate populated by loading in an
 *    assumeutxo UTXO snapshot.
 *
 * *Active chainstate*: the chainstate containing the current most-work
 *    chain. Consulted by most parts of the system (net_processing,
 *    wallet) as a reflection of the current chain and UTXO set.
 *    This may either be an IBD chainstate or a snapshot chainstate.
 *
 * *Background IBD chainstate*: an IBD chainstate for which the
 *    IBD process is happening in the background while use of the
 *    active (snapshot) chainstate allows the rest of the system to function.
 */
class ChainstateManager
{
private:
    //! The chainstate used under normal operation (i.e. "regular" IBD) or, if
    //! a snapshot is in use, for background validation.
    //!
    //! Its contents (including on-disk data) will be deleted *upon shutdown*
    //! after background validation of the snapshot has completed. We do not
    //! free the chainstate contents immediately after it finishes validation
    //! to cautiously avoid a case where some other part of the system is still
    //! using this pointer (e.g. net_processing).
    //!
    //! Once this pointer is set to a corresponding chainstate, it will not
    //! be reset until init.cpp:Shutdown().
    //!
    //! It is important for the pointer to not be deleted until shutdown,
    //! because cs_main is not always held when the pointer is accessed, for
    //! example when calling ActivateBestChain, so there's no way you could
    //! prevent code from using the pointer while deleting it.
    std::unique_ptr<Chainstate> m_ibd_chainstate GUARDED_BY(::cs_main);

    //! A chainstate initialized on the basis of a UTXO snapshot. If this is
    //! non-null, it is always our active chainstate.
    //!
    //! Once this pointer is set to a corresponding chainstate, it will not
    //! be reset until init.cpp:Shutdown().
    //!
    //! It is important for the pointer to not be deleted until shutdown,
    //! because cs_main is not always held when the pointer is accessed, for
    //! example when calling ActivateBestChain, so there's no way you could
    //! prevent code from using the pointer while deleting it.
    std::unique_ptr<Chainstate> m_snapshot_chainstate GUARDED_BY(::cs_main);

    //! Operator-quorum AssumeutxoData for an attested-fast-forward snapshot.
    //! Load-time hash checks use the ActivateSnapshot /
    //! PopulateAndValidateSnapshot parameter, not this member. This member is
    //! the completion-time pin (MaybeCompleteSnapshotValidation) and the
    //! restart-restore copy (DetectSnapshotChainstate -> LoadBlockIndex). Its
    //! lifetime is the snapshot chainstate: DeleteSnapshotChainstate and
    //! ResetChainstates clear it so a later compiled-pin load cannot inherit
    //! a stale override.
    std::optional<AssumeutxoData> m_attested_assumeutxo GUARDED_BY(::cs_main);

    //! Points to either the ibd or snapshot chainstate; indicates our
    //! most-work chain.
    Chainstate* m_active_chainstate GUARDED_BY(::cs_main) {nullptr};

    CBlockIndex* m_best_invalid GUARDED_BY(::cs_main){nullptr};
    std::set<uint256> m_parked_reorg_branch_roots GUARDED_BY(::cs_main);
    //! Wall-clock cadence-hold anchor. Height is the live tip when the hold
    //! first armed; time is GetTime() then — not a block timestamp. Attackers
    //! who stamp nTime <= now cannot re-roll the horizon by connecting.
    mutable std::optional<int> m_cadence_hold_anchor_height GUARDED_BY(::cs_main);
    mutable std::optional<int64_t> m_cadence_hold_anchor_time GUARDED_BY(::cs_main);
    //! MockableSteadyClock seconds at arm. Extra uses this so NTP cannot
    //! shorten a hold. Tests with SetMockTime still use unix GetTime().
    mutable std::optional<int64_t> m_cadence_hold_anchor_mono GUARDED_BY(::cs_main);
    //! Wall-clock of the last successful ConnectTip. Stale-disarm must not
    //! use paced-dump first-seen (headers arrived together hours ago).
    mutable std::optional<int64_t> m_last_tip_connect_time GUARDED_BY(::cs_main);
    mutable std::optional<int64_t> m_last_tip_connect_mono GUARDED_BY(::cs_main);
    //! RB-16 fix: MockableSteadyClock seconds of the last ConnectTip that was
    //! progress toward the BEST-KNOWN chain (tip reaches/beats m_best_header,
    //! or m_best_header extends the tip). A tip that only connects blocks on a
    //! strictly-LIGHTER competing fork (a slowly growing minority fork) keeps
    //! m_last_tip_connect_mono fresh, so the acquisition-escape staleness gate
    //! must be defined on the BETTER-CHAIN axis, not on "any ConnectTip".
    mutable std::optional<int64_t> m_last_better_chain_progress_mono
        GUARDED_BY(::cs_main);
    //! RB-16 restart-safety: MockableSteadyClock baseline captured lazily on the
    //! first AcquisitionTipIsStale() evaluation (~startup). A node that BOOTS
    //! onto a frozen tip and connects nothing has neither m_last_tip_connect_mono
    //! nor m_last_better_chain_progress_mono set, so without a baseline the
    //! staleness gate could never trip and a restarted stuck node could never
    //! self-rescue (rtx6000 / a user upgrading a stuck binary). Both unset-clock
    //! cases fall back to this baseline, so the 600s confirmation window still
    //! applies (no instant arm on a transient/forged header tower seen at boot).
    mutable std::optional<int64_t> m_acquisition_stale_baseline_mono
        GUARDED_BY(::cs_main);
    //! RB-16 acquisition escape valve: fork-root hashes of heavier COMPETING
    //! towers currently EXEMPT from the unauthenticated-header-lead (72) cap and
    //! the last-common heavier-fork snap, so a node whose tip is STALE can
    //! ACQUIRE + fully ExactReplay-validate the heavier chain (the anti-flood
    //! caps otherwise gate DATA ACQUISITION, stranding any node >72 behind).
    //! MIGRATION stays gated by park / deepforkautoresolve / quorum / operator.
    //! Value = heaviest candidate tip seen on that tower, for work-based
    //! eviction and root-first replay selection across the registered towers.
    //! Bounded to ACQUISITION_ESCAPE_MAX_TOWERS; cleared only on a
    //! better-chain-progress ConnectTip (a minority-fork-only connect must not
    //! wipe a tower mid-acquisition, or the +72 request cap re-arms and the
    //! tower can never re-register: it needs a past-cap header that no longer
    //! arrives once the chase stops).
    mutable std::map<uint256, const CBlockIndex*> m_acquisition_exempt_towers
        GUARDED_BY(::cs_main);
    //! Local replay service accounting, advanced only by a new exact verdict.
    //! Read-only selection and repeated deliveries must not spend turns.
    uint256 m_acquisition_last_replayed_root GUARDED_BY(::cs_main);
    unsigned m_acquisition_replay_burst GUARDED_BY(::cs_main){0};
    mutable std::optional<int> m_cadence_hold_logged_allowed GUARDED_BY(::cs_main);
    struct DeepForkVerdictLogState {
        uint256 candidate_hash{};
        uint256 tip_hash{};
        int reorg_depth{0};
        uint16_t flags{0};
        friend bool operator==(const DeepForkVerdictLogState&,
                               const DeepForkVerdictLogState&) = default;
    };
    //! Last deepforkautoresolve verdict emitted. Hot fork-choice paths score
    //! the same candidate repeatedly; unchanged state is not a new operator
    //! event and must not produce a periodic heartbeat forever.
    mutable std::optional<DeepForkVerdictLogState>
        m_deep_fork_verdict_log_state GUARDED_BY(::cs_main);
    std::optional<node::ReorgRecoveryRecord> m_reorg_recovery GUARDED_BY(::cs_main);
    std::optional<node::BoundedReorgPolicyRecord> m_bounded_reorg GUARDED_BY(::cs_main);
    //! Monotonic time of the last forward better-chain connect. Zero until the
    //! bounded observation window starts, so a restart cannot arm recovery
    //! from an old timestamp.
    int64_t m_bounded_progress_mono GUARDED_BY(::cs_main){0};
    int m_bounded_last_forward_height GUARDED_BY(::cs_main){-1};
    bool m_bounded_corrupt GUARDED_BY(::cs_main){false};
    bool m_repair_plan_ready GUARDED_BY(::cs_main){false};
    uint256 m_repair_plan_target GUARDED_BY(::cs_main);
    uint256 m_repair_plan_digest GUARDED_BY(::cs_main);
    uint32_t m_repair_plan_max_disconnect GUARDED_BY(::cs_main){0};
    std::string m_repair_plan_blocker GUARDED_BY(::cs_main);
    bool PersistBoundedReorgPolicy() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    void EnsureBoundedAnchor() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    void AdvanceBoundedAnchor(const CBlockIndex* tip) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    /** True when `index` carries the replay authority configured for this
     *  node: local ExactReplay, or (only for a trusted Profile-1 mirror) a
     *  current verified pin quorum / signed-frontier ancestry. This is an
     *  authority predicate, not body validation. */
    [[nodiscard]] bool IndexHasConfiguredReplayAuthority(
        const CBlockIndex* index) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    /** Body-present, transaction-valid, linked, and authorized under
     *  IndexHasConfiguredReplayAuthority. Shared by acquisition ordering and
     *  bounded migration so the two gates cannot disagree. */
    [[nodiscard]] bool IndexHasRecoveryValidatedBody(
        const CBlockIndex* index) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    /** On a trusted mirror, cap a registered header tower at the highest
     *  ancestor covered by the current signed frontier. Consensus nodes keep
     *  the full candidate and validate it by ExactReplay. */
    [[nodiscard]] const CBlockIndex* AcquisitionEscapeAuthorityTip(
        const CBlockIndex* candidate, const CBlockIndex* fork) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    [[nodiscard]] bool BoundedSuffixChecked(const CBlockIndex* candidate,
                                            const CBlockIndex* fork) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    /**
     * Authenticated/quorum branch tips used by exceptional shallow-race
     * recovery. Maintained incrementally so each received body does not scan
     * the complete block index for a best/unique recovery branch.
     */
    std::set<CBlockIndex*, node::CBlockIndexWorkComparator>
        m_reorg_authenticated_candidate_tips GUARDED_BY(::cs_main);

    void NoteAuthenticatedRecoveryCandidate(CBlockIndex* candidate)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** The last header for which a headerTip notification was issued. */
    CBlockIndex* m_last_notified_header GUARDED_BY(GetMutex()){nullptr};

    bool NotifyHeaderTip() LOCKS_EXCLUDED(GetMutex());

    //! Internal helper for ActivateSnapshot().
    //!
    //! De-serialization of a snapshot that is created with
    //! the dumptxoutset RPC.
    //! To reduce space the serialization format of the snapshot avoids
    //! duplication of tx hashes. The code takes advantage of the guarantee by
    //! leveldb that keys are lexicographically sorted.
    [[nodiscard]] util::Result<void> PopulateAndValidateSnapshot(
        Chainstate& snapshot_chainstate,
        AutoFile& coins_file,
        const node::SnapshotMetadata& metadata,
        const AssumeutxoData* attested_au);

    /**
     * If a block header hasn't already been seen, call CheckBlockHeader on it, ensure
     * that it doesn't descend from an invalid block, and then add it to m_block_index.
     * Caller must set min_pow_checked=true in order to add a new header to the
     * block index (permanent memory storage), indicating that the header is
     * known to be part of a sufficiently high-work chain (anti-dos check).
     */
    bool AcceptBlockHeader(
        const CBlockHeader& block,
        BlockValidationState& state,
        CBlockIndex** ppindex,
        bool min_pow_checked,
        bool competing_header_discovery = false) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    friend Chainstate;

    /** Most recent headers presync progress update, for rate-limiting. */
    std::chrono::time_point<std::chrono::steady_clock> m_last_presync_update GUARDED_BY(::cs_main) {};

    std::array<ThresholdConditionCache, VERSIONBITS_NUM_BITS> m_warningcache GUARDED_BY(::cs_main);

    //! Return true if a chainstate is considered usable.
    //!
    //! This is false when a background validation chainstate has completed its
    //! validation of an assumed-valid chainstate, or when a snapshot
    //! chainstate has been found to be invalid.
    bool IsUsable(const Chainstate* const cs) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        return cs && !cs->m_disabled;
    }

    void AutoReconsiderShieldedInvalidBlocks(
        const std::function<bool(const CBlockIndex&)>& include_candidate,
        const char* log_context,
        const char* log_reason) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! A queue for script verifications that have to be performed by worker threads.
    CCheckQueue<CScriptCheck> m_script_check_queue;
    //! Queue for shielded proof verification worker threads.
    CCheckQueue<CShieldedProofCheck, std::string> m_shielded_proof_check_queue;
    //! Queue for shielded spend-auth verification worker threads.
    CCheckQueue<CShieldedSpendAuthCheck, std::string> m_shielded_spendauth_check_queue;

    //! Shielded state (currently maintained for the active chainstate).
    std::unique_ptr<NullifierSet> m_shielded_nullifiers GUARDED_BY(::cs_main);
    shielded::ShieldedMerkleTree m_shielded_merkle_tree GUARDED_BY(::cs_main);
    shielded::registry::ShieldedAccountRegistryState m_shielded_account_registry GUARDED_BY(::cs_main);
    std::map<uint256, smile2::CompactPublicAccount> m_shielded_smile_public_accounts GUARDED_BY(::cs_main);
    std::map<uint256, uint256> m_shielded_account_leaf_commitments GUARDED_BY(::cs_main);
    mutable std::shared_ptr<const std::map<uint256, smile2::CompactPublicAccount>>
        m_shielded_smile_public_accounts_snapshot_cache GUARDED_BY(::cs_main);
    mutable std::shared_ptr<const std::map<uint256, uint256>>
        m_shielded_account_leaf_commitments_snapshot_cache GUARDED_BY(::cs_main);
    // Current root + recent per-block roots (newest first), bounded by SHIELDED_ANCHOR_DEPTH.
    std::deque<uint256> m_shielded_anchor_roots GUARDED_BY(::cs_main);
    std::deque<uint256> m_shielded_account_registry_roots GUARDED_BY(::cs_main);
    ShieldedPoolBalance m_shielded_pool_balance GUARDED_BY(::cs_main);
    //! v0.32.0 defense-in-depth: trailing-window net-unshield log enforcing the egress velocity cap.
    ShieldedUnshieldVelocity m_shielded_unshield_velocity GUARDED_BY(::cs_main);
    bool m_shielded_state_initialized GUARDED_BY(::cs_main){false};
    bool m_logged_shielded_state_skip GUARDED_BY(::cs_main){false};
    mutable uint64_t m_rebuild_shielded_state_calls_for_test GUARDED_BY(::cs_main){0};
    //! Last tip whose shielded snapshot, pin, and marker were actually written
    //! by PersistShieldedState. Shutdown skips a second full-tree fsync when
    //! this still matches ActiveTip(); a crash leaves it unset so the next
    //! start uses on-disk state.
    std::optional<uint256> m_last_persisted_shielded_tip_hash GUARDED_BY(::cs_main);
    std::optional<ShieldedAutoRepairGeneration> m_last_shielded_anchor_auto_repair_generation GUARDED_BY(::cs_main);
    std::optional<ShieldedAutoRepairGeneration> m_last_shielded_state_rebuild_generation GUARDED_BY(::cs_main);
    uint64_t m_shielded_anchor_auto_repair_attempts GUARDED_BY(::cs_main){0};
    uint64_t m_shielded_state_rebuild_attempts GUARDED_BY(::cs_main){0};
    std::function<void(ShieldedAutoRepairKind)> m_shielded_auto_repair_hook_for_test
        GUARDED_BY(::cs_main);
    std::function<bool(ShieldedTransitionWriteSeam)>
        m_shielded_transition_write_fault_hook_for_test GUARDED_BY(::cs_main);

    [[nodiscard]] bool InjectShieldedTransitionWriteFailureForTest(
        ShieldedTransitionWriteSeam seam) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Timers and counters used for benchmarking validation in both background
    //! and active chainstates.
    SteadyClock::duration GUARDED_BY(::cs_main) time_check{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_forks{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_connect{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_verify{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_undo{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_index{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_total{};
    int64_t GUARDED_BY(::cs_main) num_blocks_total{0};
    SteadyClock::duration GUARDED_BY(::cs_main) time_connect_total{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_flush{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_chainstate{};
    SteadyClock::duration GUARDED_BY(::cs_main) time_post_connect{};

public:
    using Options = kernel::ChainstateManagerOpts;

    explicit ChainstateManager(const util::SignalInterrupt& interrupt, Options options, node::BlockManager::Options blockman_options);

    //! Function to restart active indexes; set dynamically to avoid a circular
    //! dependency on `base/index.cpp`.
    std::function<void()> snapshot_download_completed = std::function<void()>();

    const CChainParams& GetParams() const { return m_options.chainparams; }
    const Consensus::Params& GetConsensus() const { return m_options.chainparams.GetConsensus(); }
    bool ShouldCheckBlockIndex() const;
    const arith_uint256& MinimumChainWork() const { return *Assert(m_options.minimum_chain_work); }
    const uint256& AssumedValidBlock() const { return *Assert(m_options.assumed_valid_block); }
    kernel::MatMulValidationMode GetMatMulValidationMode() const { return m_options.matmul_validation_mode; }
    bool IsDiscoveryRelay() const
    {
        return kernel::MatMulModeIsDiscoveryRelay(m_options.matmul_validation_mode);
    }
    kernel::Notifications& GetNotifications() const { return m_options.notifications; };

    /** Count + warning for headers rejected as bad-diffbits at/after EncDr
     *  stall-recovery. Not indexed — explorers on that fork otherwise look
     *  like the live chain. */
    void NoteRejectedDivergentPowHeader(const uint256& hash, int header_height)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    uint64_t GetRejectedDivergentPowHeaderCount() const
    {
        return m_rejected_divergent_pow_headers.load(std::memory_order_relaxed);
    }
    std::optional<uint256> GetLastRejectedDivergentPowHeader() const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        if (m_last_rejected_divergent_pow_hash.IsNull()) return std::nullopt;
        return m_last_rejected_divergent_pow_hash;
    }

    /** WP-7: v4.4 ENC-DR assumevalid buried-recompute trust predicate, factored
     *  verbatim out of ContextualCheckBlock (its (2) ASSUMEVALID BURIED-RECOMPUTE
     *  TRUST clause) so the async-verify dispatcher and the sketch-prefetch
     *  guard share the single implementation. True iff `pindex_self` (the index
     *  of the block being considered, may be nullptr => false) is an
     *  assumed-valid ancestor of the best header, the best header carries at
     *  least MinimumChainWork of AUTHENTICATED work, and the block is buried by
     *  more than the nMatMulProofAssumeValidMinAge equivalent-time guard. When
     *  true the O(W) ENC-DR recompute for this block is skipped. */
    bool IsMatMulRecomputeAssumeValidTrusted(const CBlockIndex* pindex_self, int nHeight) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** WP-7 / C5: ADVISORY classifier for the async ENC-DR verify worker.
     *  Returns height + parent MTP iff accepting `block` now would reach the
     *  O(W) ENC-DR reference recompute inside ContextualCheckBlock
     *  (fMatMulPOW, v4-active DIGEST_RECOMPUTE height, digest-only body, known
     *  prev header, no stored data for this hash, not assumevalid-trusted).
     *  nullopt means the synchronous path is cheap (or would fail cheaply) and
     *  the block must NOT be dispatched off-thread. Phase B seal-as-PoW heights
     *  are eligible when parent MTP can be supplied from prev (always, once
     *  prev is known); without MTP Classify stays fail-closed (nullopt).
     *  Divergence from the seam's own logic is fail-safe: it degrades to a
     *  recompute, never to a wrong verdict (the memoized verdict is a pure
     *  function of the header + parent MTP). */
    struct MatMulEncDrClassifyResult {
        int32_t height{0};
        std::optional<int64_t> parent_median_time_past;
    };
    /** If `verdict_pinned` is non-null, a cached verdict is looked up and
     *  pinned atomically. On return true in `*verdict_pinned`, the caller owns
     *  one pin and MUST call UnpinMatMulEncDrVerdict after validation consumes
     *  it. This prevents the bounded FIFO from turning a classified cheap path
     *  into an unbudgeted recomputation before ProcessNewBlock re-entry.
     *  `assumevalid_trusted` identifies the other moving no-recompute result;
     *  admission must scope that trust decision across its ProcessNewBlock
     *  re-entry rather than letting a best-header race change the work. */
    std::optional<MatMulEncDrClassifyResult> ClassifyMatMulEncDrRecompute(
        const CBlock& block, bool* verdict_pinned = nullptr,
        bool* assumevalid_trusted = nullptr) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Persist a successful header-derived ExactReplay verdict. Does not
     *  raise BLOCK_VALID_* by itself. Recomputes authenticated chain work
     *  for this block's lineage so GETHEADERS and trust-adjusted ranking
     *  see the ExactReplayed prefix (body-first then replay left work stale).
     *  When this process has a local signer and the index is on the active
     *  chain, SignAuthoritative may fill `produced`. The caller must gossip
     *  that attestation after releasing cs_main (validation does not push
     *  P2P). Never publish an attestation this process did not just sign. */
    bool PersistMatMulExactReplayVerdict(
        const uint256& block_hash,
        matmul::trusted::ExactReplayAttestation* produced = nullptr,
        matmul::trusted::ExactReplayPqAttestation* produced_pq = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Record that a trusted mirror observed pin coverage of this hash.
     *  Promotes authenticated chain work for CPU archives only. Consensus
     *  miners never persist this bit (ExactReplay writes
     *  BLOCK_EXACT_REPLAY_VERIFIED instead). Restart still clears the bit
     *  unless durable quorum is still present under the current config. */
    bool PersistMatMulTrustedReplayAttestation(const uint256& block_hash)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Recompute nAuthenticatedChainWork from genesis to `index`, then
     *  propagate to descendants from the first changed ancestor. */
    void RefreshAuthenticatedChainWork(CBlockIndex& index)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    enum class MatMulAuthPrefixHealStatus {
        IDLE,
        HEALED,
        DEFERRED_BACKOFF,
        FAILED_CONSENSUS,
    };

    /** Incrementally repair missing Profile-1 RC authority bits on already
     *  connected active-chain blocks (lowest unauthenticated height first) so
     *  nAuthenticatedChainWork recovers after a replay-context migration or
     *  historical index hole without requiring -reindex from genesis.
     *  Runs ExactReplay off cs_main in CONSENSUS mode and backfills
     *  signed-frontier coverage in TRUSTED mirror mode. Fails closed on
     *  invalid proofs or unqualified devices. */
    MatMulAuthPrefixHealStatus HealMatMulAuthenticatedPrefixStep()
        EXCLUSIVE_LOCKS_REQUIRED(!::cs_main);

    /** Cheap complete-block checks that must pass before P2P admission charges
     *  an expensive MatMul recomputation. This covers context-free body rules,
     *  contextual header rules, and contextual body rules, but deliberately
     *  does not execute the MatMul phase-2/ENC-DR predicate itself. A valid
     *  previously-unseen header is idempotently accepted/indexed here so its
     *  nChainWork is available and the same unrequested gates as AcceptBlock
     *  can be evaluated exactly before admission. Followed-chain historical
     *  holes (active-tip or snapshot-base ancestors) bypass the unrequested
     *  nTx / less-work / height / min-chainwork early exits so a delivered
     *  body is persisted; competing forks keep the Bitcoin Core anti-DoS gates. */
    bool CheckMatMulBlockAdmissionPreconditions(const CBlock& block,
                                                BlockValidationState& state,
                                                bool force_processing,
                                                bool min_pow_checked,
                                                bool& reaches_contextual_check)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Ancestor of the active tip or of GetSnapshotBaseBlock(). These bodies
     *  must persist without ExactReplay GPU even when unrequested: the
     *  less-work anti-DoS gate is true of every ancestor, pruned holes have
     *  nTx != 0 without HAVE_DATA, and HEADER_ONLY dropping them is an
     *  unbounded re-getdata loop. Competing forks are not followed holes. */
    bool IsMatMulFollowedHistoricalHole(const CBlockIndex* index) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * Make various assertions about the state of the block index.
     *
     * By default this only executes fully when using the Regtest chain; see: m_options.check_block_index.
     */
    void CheckBlockIndex();

    /**
     * Alias for ::cs_main.
     * Should be used in new code to make it easier to make ::cs_main a member
     * of this class.
     * Generally, methods of this class should be annotated to require this
     * mutex. This will make calling code more verbose, but also help to:
     * - Clarify that the method will acquire a mutex that heavily affects
     *   overall performance.
     * - Force call sites to think how long they need to acquire the mutex to
     *   get consistent results.
     */
    RecursiveMutex& GetMutex() const LOCK_RETURNED(::cs_main) { return ::cs_main; }

    const util::SignalInterrupt& m_interrupt;
    const Options m_options;
    //! A single BlockManager instance is shared across each constructed
    //! chainstate to avoid duplicating block metadata.
    node::BlockManager m_blockman;

    ValidationCache m_validation_cache;

    /**
     * Whether initial block download has ended and IsInitialBlockDownload
     * should return false from now on.
     *
     * Mutable because we need to be able to mark IsInitialBlockDownload()
     * const, which latches this for caching purposes.
     */
    mutable std::atomic<bool> m_cached_finished_ibd{false};

    /**
     * Every received block is assigned a unique and increasing identifier, so we
     * know which one to give priority in case of a fork.
     */
    /** Blocks loaded from disk are assigned id SEQ_ID_INIT_FROM_DISK{1}
     * (SEQ_ID_BEST_CHAIN_FROM_DISK{0} if they belong to the best chain loaded from disk),
     * so start the counter after that. **/
    int32_t nBlockSequenceId GUARDED_BY(::cs_main) = SEQ_ID_INIT_FROM_DISK + 1;
    /** Decreasing counter (used by subsequent preciousblock calls). */
    int32_t nBlockReverseSequenceId = -1;
    /** chainwork for the last block that preciousblock has been applied to. */
    arith_uint256 nLastPreciousChainwork = 0;

    // Reset the memory-only sequence counters we use to track block arrival
    // (used by tests to reset state)
    void ResetBlockSequenceCounters() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        nBlockSequenceId = SEQ_ID_INIT_FROM_DISK + 1;
        nBlockReverseSequenceId = -1;
    }


    /**
     * In order to efficiently track invalidity of headers, we keep the set of
     * blocks which we tried to connect and found to be invalid here (ie which
     * were set to BLOCK_FAILED_VALID since the last restart). We can then
     * walk this set and check if a new header is a descendant of something in
     * this set, preventing us from having to walk m_block_index when we try
     * to connect a bad block and fail.
     *
     * While this is more complicated than marking everything which descends
     * from an invalid block as invalid at the time we discover it to be
     * invalid, doing so would require walking all of m_block_index to find all
     * descendants. Since this case should be very rare, keeping track of all
     * BLOCK_FAILED_VALID blocks in a set should be just fine and work just as
     * well.
     *
     * Because we already walk m_block_index in height-order at startup, we go
     * ahead and mark descendants of invalid blocks as FAILED_CHILD at that time,
     * instead of putting things in this set.
     */
    std::set<CBlockIndex*> m_failed_blocks;

    /** Best header we've seen so far (used for getheaders queries' starting points). */
    CBlockIndex* m_best_header GUARDED_BY(::cs_main){nullptr};
    /** Strictly tallest valid header (height, then work). Local bookkeeping
     *  for the deep-heavier-rewrite park. Not a consensus tip. */
    CBlockIndex* m_tallest_header GUARDED_BY(::cs_main){nullptr};
    /** Most-work valid header. Compared with m_tallest_header. */
    CBlockIndex* m_heaviest_header GUARDED_BY(::cs_main){nullptr};
    /**
     * Most-work TREE-valid header, including unattested competing forks.
     * Overlay RecalculateBestHeader / PreferTrustAdjustedHeader pin
     * m_best_header to the attested tip; lost-twin GETDATA still needs to
     * know that miners already extended a HEADER_ONLY sibling (live
     * 2026-08-24: headers-only 199309 vs attested 199297). Never use this
     * as the download target or getheaders locator.
     */
    CBlockIndex* m_best_claimed_header GUARDED_BY(::cs_main){nullptr};
    /** Most-work header that still extends the connected tip. m_best_header
     *  follows heaviest work, including a competing HEADER_ONLY tower, so it
     *  cannot locate the honest tip-child once a false fork is heavier.
     *  GETDATA uses this so an unprivileged node keeps asking for the next
     *  authentic body without waiting for someone to addnode or
     *  invalidateblock. */
    CBlockIndex* m_best_header_extending_tip GUARDED_BY(::cs_main){nullptr};
    //! Headers rejected for bad-diffbits at/after stall-recovery. Memory
    //! only; the invalid tower is not stored.
    std::atomic<uint64_t> m_rejected_divergent_pow_headers{0};
    uint256 m_last_rejected_divergent_pow_hash GUARDED_BY(::cs_main){};
    //! Issue #133: times background ActivateBestChain was skipped so the
    //! active snapshot tip could use cs_main. Lock-free for getchainstates.
    std::atomic<uint64_t> m_background_activation_yields{0};
    //! Monotonic (steady) seconds when the current yield streak started, 0 if not yielding.
    //! Bounded by BACKGROUND_ACTIVATION_YIELD_TIMEOUT_SECONDS.
    std::atomic<int64_t> m_background_activation_yield_since{0};
    /**
     * Lock-free publication of the exact height currently owned by
     * m_best_header. Unlike a peer height hint this value is reversible: an
     * invalidate/reconsider/reorg rescan may move it backwards.
     */
    std::atomic<int32_t> m_best_followed_header_height{-1};
    uint32_t m_invalid_marks_cleared_on_upgrade{0};
    uint32_t m_compiled_validation_epoch{BLOCK_VALIDATION_EPOCH};
    //! 0 means the production default (512). Tests set 1 to force a
    //! checkpoint after every re-checked block (SF-14).
    size_t m_epoch_heal_recheck_batch_for_test{0};
    bool m_epoch_heal_abort_after_checkpoint_for_test{false};
    //! When true, IsMatMulRecomputeAssumeValidTrusted is false. Epoch
    //! revalidation must not honor buried-recompute trust for blocks the
    //! previous binary rejected.
    bool m_untrusted_epoch_revalidation{false};

    //! The total number of bytes available for us to use across all in-memory
    //! coins caches. This will be split somehow across chainstates.
    size_t m_total_coinstip_cache{0};
    //
    //! The total number of bytes available for us to use across all leveldb
    //! coins databases. This will be split somehow across chainstates.
    size_t m_total_coinsdb_cache{0};

    //! Instantiate a new chainstate.
    //!
    //! @param[in] mempool              The mempool to pass to the chainstate
    //                                  constructor
    Chainstate& InitializeChainstate(CTxMemPool* mempool) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Get all chainstates currently being used.
    std::vector<Chainstate*> GetAll();

    //! Construct and activate a Chainstate on the basis of UTXO snapshot data.
    //!
    //! Steps:
    //!
    //! - Initialize an unused Chainstate.
    //! - Load its `CoinsViews` contents from `coins_file`.
    //! - Verify that the hash of the resulting coinsdb matches the expected hash
    //!   per assumeutxo chain parameters, or per attested_au when provided.
    //! - Wait for our headers chain to include the base block of the snapshot.
    //! - "Fast forward" the tip of the new chainstate to the base of the snapshot.
    //! - Move the new chainstate to `m_snapshot_chainstate` and make it our
    //!   ChainstateActive().
    //!
    //! When attested_manifest is set, the chainparams pin is replaced by the
    //! AssumeutxoData authenticated by that complete operator-quorum manifest.
    //! Callers must have already authenticated the manifest (trusted-mirror
    //! M-of-N). Consensus nodes must not use this
    //! path. The snapshot base may sit off the claimed-heaviest header chain
    //! when that chain is unauthenticated competing work; see
    //! IsAttestedSnapshotHeaderCompatible. The compiled-in assumeutxo work
    //! escape hatch is not available.
    [[nodiscard]] util::Result<CBlockIndex*> ActivateSnapshot(
        AutoFile& coins_file,
        const node::SnapshotMetadata& metadata,
        bool in_memory,
        const std::optional<matmul::trusted::UtxoSnapshotManifest>& attested_manifest = std::nullopt);

    //! Once the background validation chainstate has reached the height which
    //! is the base of the UTXO snapshot in use, compare its coins to ensure
    //! they match those expected by the snapshot.
    //!
    //! If the coins match (expected), then mark the validation chainstate for
    //! deletion and continue using the snapshot chainstate as active.
    //! Otherwise, revert to using the ibd chainstate and shutdown.
    SnapshotCompletionResult MaybeCompleteSnapshotValidation() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Returns nullptr if no snapshot has been loaded.
    const CBlockIndex* GetSnapshotBaseBlock() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! The most-work chain.
    Chainstate& ActiveChainstate() const;
    CChain& ActiveChain() const EXCLUSIVE_LOCKS_REQUIRED(GetMutex()) { return ActiveChainstate().m_chain; }
    int ActiveHeight() const EXCLUSIVE_LOCKS_REQUIRED(GetMutex()) { return ActiveChain().Height(); }
    CBlockIndex* ActiveTip() const EXCLUSIVE_LOCKS_REQUIRED(GetMutex()) { return ActiveChain().Tip(); }

    //! The state of a background sync (for net processing)
    bool BackgroundSyncInProgress() const EXCLUSIVE_LOCKS_REQUIRED(GetMutex()) {
        return IsUsable(m_snapshot_chainstate.get()) && IsUsable(m_ibd_chainstate.get());
    }

    //! The tip of the background sync chain
    const CBlockIndex* GetBackgroundSyncTip() const EXCLUSIVE_LOCKS_REQUIRED(GetMutex()) {
        return BackgroundSyncInProgress() ? m_ibd_chainstate->m_chain.Tip() : nullptr;
    }

    node::BlockMap& BlockIndex() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        return m_blockman.m_block_index;
    }

    /**
     * Track versionbit status
     */
    mutable VersionBitsCache m_versionbitscache;

    //! @returns true if a snapshot-based chainstate is in use. Also implies
    //!          that a background validation chainstate is also in use.
    bool IsSnapshotActive() const;

    std::optional<uint256> SnapshotBlockhash() const;

    //! Is there a snapshot in use and has it been fully validated?
    bool IsSnapshotValidated() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return m_snapshot_chainstate && m_ibd_chainstate && m_ibd_chainstate->m_disabled;
    }

    /** Check whether we are doing an initial block download (synchronizing from disk or network) */
    bool IsInitialBlockDownload() const;

    /** True only for historical catch-up IBD (loading / no tip / insufficient
     *  nMinimumChainWork). Age-only IBD (tip older than -maxtipage on a
     *  work-sufficient chain) must still announce: a stalled restart would
     *  otherwise hide a unique mined tip until GETDATA. */
    bool IbdSuppressesBlockAnnounce() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Guess verification progress (as a fraction between 0.0=genesis and 1.0=current tip). */
    double GuessVerificationProgress(const CBlockIndex* pindex) const;

    [[nodiscard]] ChainRecoveryState GetChainRecoveryState() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    const CBlockIndex* FindParkedReorgBranchRoot(const CBlockIndex* pindex) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool IsOnParkedReorgBranch(const CBlockIndex* pindex) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool ParkReorgBranch(CBlockIndex* branch_root) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! Under -reorgpolicy=bounded, park the first block of a heavier chain
    //! that would disconnect a strictly taller chain by more than
    //! -reorgrecoverymaxdepth. Both chains must already be in the index.
    //! Does not mark the block failed, does not park the active chain, and
    //! does nothing in legacy or observe mode.
    //! `park` is false while a height-ordered index scan is still noting
    //! headers. Parking in the middle of that scan compares incomplete tips
    //! and can park the chain that later becomes the active tip. The scan
    //! parks once, after every header has been noted.
    void MaybeParkDeepHeavierRewrite(CBlockIndex* index, bool park = true) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! True when `index` lies on a heavier chain that forked from a strictly
    //! taller chain deeper than the recovery ceiling. Requires both chains
    //! in the index. Not a consensus failure.
    [[nodiscard]] bool IsDeepHeavierRewriteBranch(const CBlockIndex* index) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! Authorize an automatic escape from a persisted reorg park. Bounded
    //! mode owns the final decision regardless of which selector nominated
    //! the candidate; legacy/observe modes retain their caller-specific
    //! escape semantics.
    [[nodiscard]] bool AutomaticParkEscapeAllowed(
        const CBlockIndex* candidate, bool non_bounded_escape)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool UnparkReorgBranchContainingBlock(const CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    /**
     * Remove stale persisted park roots that cannot safely apply to the current
     * policy or active chain. On persistence failure, leave the in-memory set
     * unchanged and return false.
     */
    bool NormalizeParkedReorgBranches(const CBlockIndex* active_tip) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    std::vector<uint256> GetParkedReorgBranchRoots() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool PersistParkedReorgBranches() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Highest height ConnectTip/GETDATA may reach at wall-clock `now` under
    //! cadence hold. INT_MAX when the hold is disarmed (disabled, IBD, stale
    //! tip, below nReorgProtectionStartHeight).
    [[nodiscard]] int GetCadenceHoldAllowedHeight(const CBlockIndex* tip, int64_t now) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! True when a live-tip burst (extension or shallow competing dump) should
    //! hold rather than connect. PARK owns reorg_depth > park_depth.
    [[nodiscard]] bool CadenceHoldShouldHold(const CBlockIndex* tip, const CBlockIndex* candidate,
                                             int64_t now, int fork_depth, bool recovery_escape) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! Pin the horizon to this tip's height and wall-clock `now`. No-op if
    //! already armed. Cleared when best-header is on the active chain.
    void ArmCadenceHoldAnchor(const CBlockIndex* tip, int64_t now)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    void NotifyCadenceHold(const bilingual_str& alarm, int allowed_height)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    void NoteTipConnected(int64_t now)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! Test-only: drop hold-anchor and last-ConnectTip so restart / idle /
    //! dump-header origin selection can be driven without mining a new chain.
    void ResetCadenceHoldStateForTest() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! Test-only: drive the acquisition-escape staleness clock directly so the
    //! stale-tip path can be exercised without a 600s wall-clock wait. Also
    //! refreshes the better-chain progress clock, mirroring a HEALTHY
    //! (progress) ConnectTip.
    void SetLastTipConnectMonoForTest(std::optional<int64_t> mono)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        m_last_tip_connect_mono = mono;
        m_last_better_chain_progress_mono = mono;
    }
    //! Test-only: age ONLY the better-chain progress clock while leaving the
    //! tip-connect clock fresh -- a tip that keeps connecting blocks on a
    //! strictly-lighter competing (minority) fork.
    void SetAcquisitionProgressMonoForTest(std::optional<int64_t> mono)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        m_last_better_chain_progress_mono = mono;
    }
    //! Test-only RAII: point ActiveChainstate() at `stub` so production
    //! cadence-hold reads a real m_from_snapshot_blockhash. Restores the
    //! prior pointer. `stub` must outlive this object.
    class [[nodiscard]] UseChainstateAsActiveForTest
    {
        ChainstateManager& m_chainman;
        Chainstate* m_saved;
    public:
        UseChainstateAsActiveForTest(ChainstateManager& chainman, Chainstate& stub)
            EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
        ~UseChainstateAsActiveForTest() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
        UseChainstateAsActiveForTest(const UseChainstateAsActiveForTest&) = delete;
        UseChainstateAsActiveForTest& operator=(const UseChainstateAsActiveForTest&) = delete;
    };

    /**
     * Observe a fully body-validated divergent block and, when it identifies a
     * unique authenticated branch inside the PARK allowance, durably arm
     * automatic recovery before the local losing tip can grow the reorg past
     * that allowance. Also releases a previously parked recovery branch once
     * its stored data is sufficient for safe activation.
     */
    bool MaybeTrackReorgRecovery(const CBlockIndex* candidate) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool LoadReorgRecoveryRecord() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool NormalizeReorgRecovery(const CBlockIndex* active_tip) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    [[nodiscard]] bool IndexIsFollowedTipChild(const CBlockIndex* tip, const CBlockIndex* index) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    [[nodiscard]] bool BestHeaderExtendsTip(const CBlockIndex* tip) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    /** Tip-child that continues a pin-attested chain.
     *
     *  True when this hash already has in-memory quorum. Followed
     *  (`m_best_header`) is IndexIsFollowedTipChild, not this predicate:
     *  unprivileged consensus ExactReplays a followed unattested twin via
     *  that path, and must not treat "followed" as "attested".
     *
     *  Local-signer exception: when `m_best_header` sits on a competing
     *  fork that does not extend the tip, the remaining tip-child is still
     *  progress (live 190376 freeze). Competing-quorum deny stays behind
     *  PinMayDenyAttestedChainTipChild (trusted pin / local signer). */
    [[nodiscard]] bool IndexIsAttestedChainTipChild(const CBlockIndex* tip, const CBlockIndex* index) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    /** True if `index` has in-memory quorum, or sits on the current
     *  signed-frontier chain (ancestor or descendant of the off-chain
     *  frontier hash when dual-attested). Trusted mirrors must fetch and
     *  persist these bodies even when m_best_header / the active tip sit
     *  on an unattested competing tower. */
    [[nodiscard]] bool IndexIsOnSignedFrontierChain(const CBlockIndex* index) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    /** True when `index` is the GPU-signed frontier hash or an ancestor of
     *  it (in-memory quorum at HighestAttestedHeight). Trusted mirrors skip
     *  ExactReplay and ConnectTip-quorum for these: the attestor already
     *  verified the path. Unattested descendants above the frontier are
     *  false. */
    [[nodiscard]] bool IndexIsCoveredBySignedFrontier(const CBlockIndex* index) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    /** Verified in-memory quorum on this hash, *or* ancestry of a hash
     *  that already has verified in-memory quorum at HighestAttestedHeight.
     *  Coverage is not a substitute for signatures: IndexIsCoveredBySignedFrontier
     *  requires HasQuorumInMemory on the frontier (VerifyAttestation against
     *  the configured GPU keys). Fake / missing / off-path hashes stay false
     *  so ConnectTip cannot mint an unattested chain. Does not durable-read
     *  (live ABC ~45s/candidate under cs_main). */
    [[nodiscard]] bool IndexHasTrustedMatMulAuthority(const CBlockIndex* index) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    /** True when index is an ancestor of, is, or descends from any stored
     *  quorum hash at HighestAttestedHeight. Unlike
     *  GetSignedFrontierStatus().on_active_chain (which is also true
     *  while catching up on the same chain), this stays true for ancestry
     *  of any stored frontier hash. */
    [[nodiscard]] bool IndexLeadsToSignedFrontier(const CBlockIndex* index) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool ShouldDeferLosingTipExtension(const CBlockIndex* candidate) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool IsAutomaticReorgRecoveryCandidate(const CBlockIndex* candidate) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    /**
     * Highest-work HAVE_DATA block this node has a current quorum for.
     * Used by getmatmulattestedtip. May be an ancestor of the active tip
     * (linear chain, signer ~1 behind) or a competing branch.
     */
    const CBlockIndex* FindBestKnownAttestedIndex() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    /**
     * Signed-frontier diagnostic. Highest stored quorum height (no HAVE_DATA
     * required) versus the highest quorum ancestor of the active tip.
     * on_active_chain is true when the frontier hash is on the same chain as
     * the connected tip, including catch-up (frontier is a descendant). A
     * stranded competing fork reports on_active_chain=false and a climbing
     * blocks_behind. getmatmulattestedtip.hash only sees HAVE_DATA on this
     * chain, so a stranded fork can look healthy there; this does not.
     */
    struct SignedFrontierStatus {
        bool available{false};
        int32_t height{-1};
        uint256 hash{};
        bool hash_known{false};
        bool on_active_chain{false};
        int32_t on_chain_attested_height{-1};
        int32_t blocks_behind{0};
    };
    SignedFrontierStatus GetSignedFrontierStatus() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    void NotifySignedFrontierStatus() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    /**
     * Unique competing attested HAVE_DATA tip to adopt.
     *
     * When the active tip has no quorum: abandon a lost race (equal-work
     * attested sibling) or follow a more-work attested fork. Only trusted
     * mirrors may return a candidate with less work than the active tip.
     * Empty if the only attested index is on the active chain (a pending
     * attestation extension — do not disconnect it) or if two incomparable
     * attested branches remain eligible.
     *
     * When the active tip already has quorum: still return a unique
     * competing attested HAVE_DATA short-reorg fork-child (every frontier
     * hint at a height, not last-writer). Live 2026-08-15: dual-attested
     * 189489 siblings stranded trusted mirrors on the loser.
     *
     * Also return the unique attested HAVE_DATA suffix child of that tip
     * (LCA depth 0, height > tip). That is catch-up, not a reorg: the
     * signed frontier ran ahead while this node still sat on the attested
     * parent (live 2026-08-15: tip 189675, attested HAVE_DATA 189676).
     *
     * A unique attested HAVE_DATA index on the current signed-frontier
     * chain is eligible at any LCA depth. Short-reorg (1–6) still bounds
     * fossils off that chain. Live 2026-08-16: trusted archives sat 13–180
     * unattested HAVE_DATA blocks off the attested suffix. If that frontier
     * has a HEADER_ONLY hole, trusted mirrors return only its maximal
     * body-complete covered prefix; consensus-mode signers still require the
     * complete path.
     */
    const CBlockIndex* FindUniqueCompetingAttestedIndex() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool IsAttestedAbandonForkCandidate(const CBlockIndex* candidate) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! RB-16 acquisition escape valve. Tip is "stale" after this many seconds
    //! with no successful ConnectTip (~6-7 missed blocks); a steady-state node
    //! connects every spacing so it never trips it.
    static constexpr int64_t ACQUISITION_ESCAPE_STALL_SECONDS{600};
    static constexpr size_t ACQUISITION_ESCAPE_MAX_TOWERS{2};
    //! Give another ready registered fork a turn after this many completed
    //! replays on the preferred (shallower) fork. Not a consensus parameter.
    static constexpr unsigned ACQUISITION_REPLAY_PREFERRED_BURST{8};
    //! Bound the exempt header lead so a bogus heavier-looking tower cannot
    //! grow the index unboundedly: exempt headers only up to tip+this. Because
    //! the exempt set is CLEARED on every ConnectTip, a genuine tower slides
    //! this window forward as its bodies validate and advance the tip, while a
    //! fake tower whose bodies never connect stays capped here (its GPU
    //! ExactReplay is separately rate-limited by the per-peer RC budget, RB-6).
    static constexpr int ACQUISITION_ESCAPE_MAX_LEAD{2048};
    //! True when the tip has not connected a block for ACQUISITION_ESCAPE_
    //! STALL_SECONDS and the node is not in IBD (IBD already exempts + fetches).
    [[nodiscard]] bool AcquisitionTipIsStale() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! MUTATING: may this node exempt `candidate`'s heavier competing tower from
    //! the header-lead / last-common caps to ACQUIRE its bodies? At most two
    //! towers are registered. A tower whose root-first body is present is not
    //! replaced by a higher-work sibling or evicted for a tower that still has
    //! no body. A ready third tower can take a slot held by an unavailable
    //! registration. Header work still ranks two unavailable towers. Only
    //! fetch+validate is enabled; migration is still
    //! park/deepforkautoresolve/quorum-gated. Read-only sites use
    //! AcquisitionEscapeActive.
    [[nodiscard]] bool AcquisitionEscapeMayAcquireHeavierFork(
        const CBlockIndex* candidate) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! Read-only: is `candidate`'s tower currently under acquisition escape?
    [[nodiscard]] bool AcquisitionEscapeActive(const CBlockIndex* candidate) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! Read-only: does an ACTIVE acquisition-escape exempt tower COVER this
    //! block (the block sits on that heavier competing fork we are deliberately
    //! acquiring while stale-stuck)? Unlike AcquisitionEscapeActive this does
    //! NOT require the block itself to out-work the tip -- a low mid-tower body
    //! is below the minority tip in work but is still on the tower (fetch,
    //! parked-bypass, retain). Replay-authority progress / AcceptBlock
    //! reverify must use FindAcquisitionEscapeFrontier, not this predicate:
    //! every LCA+1 sibling is parent-connectable, and covering them all fills
    //! the accelerator. Active-chain blocks and HEADER_ONLY / retained children
    //! that extend the active tip are never covered: Contains() is false until
    //! ConnectTip, and the exempt root is the fork LCA, so a descendant-of-LCA
    //! test would otherwise steal ExactReplay from the tip-child onto
    //! competing-tower GPU work. Bounded by the same <=2 towers + stuck-state
    //! gate. Migration stays park/deepforkautoresolve-gated.
    [[nodiscard]] bool AcquisitionEscapeCoversBlock(const CBlockIndex* index) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! Parent of `index` is already on the active chain or has a fully
    //! validated body under this node's configured replay authority (local
    //! ExactReplay, or current signed-frontier authority on a trusted mirror).
    //! Shared by fetch lookahead and replay admission so doomed-tower FAILED
    //! parents cannot consume validation/download capacity.
    [[nodiscard]] bool AcquisitionEscapeParentConnectable(const CBlockIndex* index) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! Select one root-first frontier from the bounded registered towers.
    //! Prefer available bodies without pending CPU confirmation, then the
    //! shallowest reorg (work breaks ties). Consensus mode advances on local
    //! ExactReplay; trusted-mirror mode advances on body validation covered by
    //! the current signed frontier and never selects beyond that frontier.
    //! Bound consecutive replay service so a deeper ready fork also progresses.
    //! If none is ready, return the heaviest frontier for fetching. Selection
    //! itself spends no turns.
    //! has_body supplements HAVE_DATA with retained or incoming body presence;
    //! it never changes ancestry, validation, or tower eligibility.
    [[nodiscard]] const CBlockIndex* FindAcquisitionEscapeFrontier(
        const std::function<bool(const CBlockIndex*)>& has_body = {}) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    [[nodiscard]] bool IsAcquisitionEscapeFrontier(const CBlockIndex* index) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! Slot-wedge hardening: a registered exempt tower whose BODY fails
    //! validation (BLOCK_FAILED_MASK on any block descending from its root)
    //! is dead -- its chain can never fully ExactReplay-verify, so it must
    //! not keep occupying one of the <=2 exemption slots (the root itself is
    //! the fork LCA on the ACTIVE chain and never carries a FAILED bit, so
    //! the root-only prune in AcquisitionEscapeMayAcquireHeavierFork cannot
    //! evict it). Called wherever a block body is marked FAILED; erases every
    //! tower whose root is an ancestor of `failed` so the honest majority
    //! tower can register. Never touches consensus state: it only releases a
    //! local anti-flood cap exemption.
    void AcquisitionEscapeNoteBlockFailed(const CBlockIndex* failed)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    /**
     * LOCAL POLICY (-deepforkautoresolve): may this node auto-migrate to a
     * DEEP (> park_depth) strictly-heavier competing fork because network
     * observation shows it is honest (seen live block-by-block as our tip
     * climbed, sustained, still fresh), rather than parking + RB-14 warn?
     * Fork-choice preference only -- never a consensus/validity decision; the
     * candidate still goes through the normal ExactReplay-before-ConnectTip
     * path. Fails SAFE (returns false) on any unknown/ambiguous signal, so the
     * default is byte-for-byte today's PARK. `verdict`, when non-null, is
     * filled with the per-signal booleans for RPC/operator visibility.
     */
    struct DeepForkAutoResolveVerdict {
        bool enabled{false};
        bool in_scope{false};
        bool heavier{false};
        bool no_deterministic_tiebreak{false};
        bool candidate_usable{false};
        bool seen_live{false};
        bool sustained{false};
        //! Whole competing suffix (fork+1..candidate) carries BLOCK_HAVE_DATA
        //! + BLOCK_EXACT_REPLAY_VERIFIED (the RB-16 acquisition stack's
        //! product). In MayAct's FINAL gate it substitutes for seen_live &&
        //! sustained (a fully body-ExactReplayed heavier fork embodies real
        //! majority PoW; the observation score exists for header-only /
        //! cheap towers, which still require it). REQUIRED by
        //! DeepForkAutoResolveMayUnpark, so only a fully ExactReplay-acquired
        //! tower may lift its own deep-reorg park.
        bool suffix_exact_replayed{false};
        bool acted{false};
        int reorg_depth{0};
    };
    bool DeepForkAutoResolveMayAct(const CBlockIndex* candidate,
                                   DeepForkAutoResolveVerdict* verdict = nullptr)
        const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    /**
     * RB-16 migration hand-off: may a PARKED deep-reorg branch containing
     * `candidate` be atomically un-parked so the normal ActivateBestChain /
     * ConnectTip path can migrate to it? STRICTER than MayAct alone: every
     * MayAct observation gate must hold AND the entire competing suffix must
     * be BLOCK_HAVE_DATA + BLOCK_EXACT_REPLAY_VERIFIED. A header-only or
     * partially verified heavier tower therefore can never lift its own park
     * (depth-6 dump-and-run protection intact); after the unpark, ConnectTip
     * still refuses any unverified body ("ExactReplay required before
     * ConnectTip") and ConnectBlock still runs full UTXO/script validation.
     */
    [[nodiscard]] bool DeepForkAutoResolveMayUnpark(const CBlockIndex* candidate)
        const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    std::optional<node::ReorgRecoveryRecord> GetReorgRecoveryRecord() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return m_reorg_recovery;
    }

    struct BoundedReorgStatus {
        std::string mode;
        std::string state;
        std::string reason;
        uint32_t normal_depth{6};
        uint32_t recovery_ceiling{72};
        uint32_t epoch{0};
        int protected_height{-1};
        uint256 protected_hash{};
        int high_water{-1};
        int tip_height{-1};
        int progress_age_s{-1};
        bool stall_armed{false};
        int candidate_depth{-1};
        std::string candidate_hash;
        std::string repair_state;
        std::string repair_digest;
    };
    //! Bounded-mode activation decision. May seed and persist the anchor.
    //! ExactReplay and attestations cannot widen the ceiling.
    [[nodiscard]] kernel::BoundedReorgDecision AssessAutomaticTransition(
        const CBlockIndex* candidate) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    [[nodiscard]] BoundedReorgStatus GetBoundedReorgStatus() const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    /** One reviewed repair. Returns a blocker string, or empty on success. */
    [[nodiscard]] std::string PrepareBoundedReorgRepair(const uint256& target,
                                                        uint32_t max_disconnect)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    [[nodiscard]] std::string ExecuteBoundedReorgRepair(const uint256& digest)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * Import blocks from an external file
     *
     * During reindexing, this function is called for each block file (datadir/blocks/blk?????.dat).
     * It reads all blocks contained in the given file and attempts to process them (add them to the
     * block index). The blocks may be out of order within each file and across files. Often this
     * function reads a block but finds that its parent hasn't been read yet, so the block can't be
     * processed yet. The function will add an entry to the blocks_with_unknown_parent map (which is
     * passed as an argument), so that when the block's parent is later read and processed, this
     * function can re-read the child block from disk and process it.
     *
     * Because a block's parent may be in a later file, not just later in the same file, the
     * blocks_with_unknown_parent map must be passed in and out with each call. It's a multimap,
     * rather than just a map, because multiple blocks may have the same parent (when chain splits
     * or stale blocks exist). It maps from parent-hash to child-disk-position.
     *
     * This function can also be used to read blocks from user-specified block files using the
     * -loadblock= option. There's no unknown-parent tracking, so the last two arguments are omitted.
     *
     *
     * @param[in]     file_in                       File containing blocks to read
     * @param[in]     dbp                           (optional) Disk block position (only for reindex)
     * @param[in,out] blocks_with_unknown_parent    (optional) Map of disk positions for blocks with
     *                                              unknown parent, key is parent block hash
     *                                              (only used for reindex)
     * */
    void LoadExternalBlockFile(
        AutoFile& file_in,
        FlatFilePos* dbp = nullptr,
        std::multimap<uint256, FlatFilePos>* blocks_with_unknown_parent = nullptr);

    /**
     * Process an incoming block. This only returns after the best known valid
     * block is made active. Note that it does not, however, guarantee that the
     * specific block passed to it has been checked for validity!
     *
     * If you want to *possibly* get feedback on whether block is valid, you must
     * install a CValidationInterface (see validationinterface.h) - this will have
     * its BlockChecked method called whenever *any* block completes validation.
     *
     * Note that we guarantee that either the proof-of-work is valid on block, or
     * (and possibly also) BlockChecked will have been called.
     *
     * May not be called in a validationinterface callback.
     *
     * @param[in]   block The block we want to process.
     * @param[in]   force_processing Process this block even if unrequested; used for non-network block sources.
     * @param[in]   min_pow_checked  True if proof-of-work anti-DoS checks have
     *                               been done by caller for headers chain
     *                               (note: only affects headers acceptance; if
     *                               block header is already present in block
     *                               index then this parameter has no effect)
     * @param[out]  new_block A boolean which is set to indicate if the block was first received via this call
     * @returns     If the block was processed, independently of block validity
     */
    bool ProcessNewBlock(const std::shared_ptr<const CBlock>& block, bool force_processing, bool min_pow_checked, bool* new_block) LOCKS_EXCLUDED(cs_main);

    /**
     * Process incoming block headers.
     *
     * May not be called in a
     * validationinterface callback.
     *
     * @param[in]  headers The block headers themselves
     * @param[in]  min_pow_checked  True if proof-of-work anti-DoS checks have been done by caller for headers chain
     * @param[out] state This may be set to an Error state if any error occurred processing them
     * @param[out] ppindex If set, the pointer will be set to point to the last new block index object for the given headers
     * @param[in] competing_header_discovery A solicited, anchored competing-fork reply may use the bounded header-only discovery lead; no body or replay authority is granted
     */
    bool ProcessNewBlockHeaders(std::span<const CBlockHeader> headers, bool min_pow_checked, BlockValidationState& state, const CBlockIndex** ppindex = nullptr, bool competing_header_discovery = false) LOCKS_EXCLUDED(cs_main);

    /**
     * Sufficiently validate a block for disk storage (and store on disk).
     *
     * @param[in]   pblock          The block we want to process.
     * @param[in]   fRequested      Whether we requested this block from a
     *                              peer.
     * @param[in]   dbp             The location on disk, if we are importing
     *                              this block from prior storage.
     * @param[in]   min_pow_checked True if proof-of-work anti-DoS checks have
     *                              been done by caller for headers chain
     *
     * @param[out]  state       The state of the block validation.
     * @param[out]  ppindex     Optional return parameter to get the
     *                          CBlockIndex pointer for this block.
     * @param[out]  fNewBlock   Optional return parameter to indicate if the
     *                          block is new to our storage.
     *
     * @returns   False if the block or header is invalid, or if saving to disk fails (likely a fatal error); true otherwise.
     */
    bool AcceptBlock(const std::shared_ptr<const CBlock>& pblock, BlockValidationState& state, CBlockIndex** ppindex, bool fRequested, const FlatFilePos* dbp, bool* fNewBlock, bool min_pow_checked) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    void ReceivedBlockTransactions(const CBlock& block, CBlockIndex* pindexNew, const FlatFilePos& pos) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Try to add a transaction to the memory pool.
     *
     * @param[in]  tx              The transaction to submit for mempool acceptance.
     * @param[in]  test_accept     When true, run validation checks but don't submit to mempool.
     */
    [[nodiscard]] MempoolAcceptResult ProcessTransaction(const CTransactionRef& tx, bool test_accept=false, const ignore_rejects_type& ignore_rejects=empty_ignore_rejects)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    //! Load the block tree and coins database from disk, initializing state if we're running with -reindex
    bool LoadBlockIndex() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    //! Check to see if caches are out of balance and if so, call
    //! ResizeCoinsCaches() as needed.
    void MaybeRebalanceCaches() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Update uncommitted block structures (currently: only the witness reserved value). This is safe for submitted blocks. */
    void UpdateUncommittedBlockStructures(CBlock& block, const CBlockIndex* pindexPrev) const;

    /** Produce the necessary coinbase commitment for a block (modifies the hash, don't call for mined blocks). */
    std::vector<unsigned char> GenerateCoinbaseCommitment(CBlock& block, const CBlockIndex* pindexPrev) const;

    /** This is used by net_processing to report pre-synchronization progress of headers, as
     *  headers are not yet fed to validation during that time, but validation is (for now)
     *  responsible for logging and signalling through NotifyHeaderTip, so it needs this
     *  information. */
    void ReportHeadersPresync(const arith_uint256& work, int64_t height, int64_t timestamp);

    //! When starting up, search the datadir for a chainstate based on a UTXO
    //! snapshot that is in the process of being validated.
    bool DetectSnapshotChainstate() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    void ResetChainstates() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Remove the snapshot-based chainstate and all on-disk artifacts.
    //! Used when reindex{-chainstate} is called during snapshot use.
    [[nodiscard]] bool DeleteSnapshotChainstate() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Test-only access to the attested assumeutxo override. Lifetime is the
    //! snapshot chainstate; production load-time checks use the ActivateSnapshot
    //! parameter instead.
    void SetAttestedAssumeutxoForTest(std::optional<AssumeutxoData> data)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        m_attested_assumeutxo = std::move(data);
    }
    [[nodiscard]] const std::optional<AssumeutxoData>& GetAttestedAssumeutxoForTest() const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        return m_attested_assumeutxo;
    }

    //! Switch the active chainstate to one based on a UTXO snapshot that was loaded
    //! previously.
    Chainstate& ActivateExistingSnapshot(uint256 base_blockhash) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! If we have validated a snapshot chain during this runtime, copy its
    //! chainstate directory over to the main `chainstate` location, completing
    //! validation of the snapshot.
    //!
    //! If the cleanup succeeds, the caller will need to ensure chainstates are
    //! reinitialized, since ResetChainstates() will be called before leveldb
    //! directories are moved or deleted.
    //!
    //! @sa node/chainstate:LoadChainstate()
    bool ValidatedSnapshotCleanup() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! @returns the chainstate that indexes should consult when ensuring that an
    //!   index is synced with a chain where we can expect block index entries to have
    //!   BLOCK_HAVE_DATA beneath the tip.
    //!
    //!   In other words, give us the chainstate for which we can reasonably expect
    //!   that all blocks beneath the tip have been indexed. In practice this means
    //!   when using an assumed-valid chainstate based upon a snapshot, return only the
    //!   fully validated chain.
    Chainstate& GetChainstateForIndexing() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Return the [start, end] (inclusive) of block heights we can prune.
    //!
    //! start > end is possible, meaning no blocks can be pruned.
    std::pair<int, int> GetPruneRange(
        const Chainstate& chainstate, int last_height_can_prune) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Return the height of the base block of the snapshot in use, if one exists, else
    //! nullopt.
    std::optional<int> GetSnapshotBaseHeight() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! If, due to invalidation / reconsideration of blocks, the previous
    //! best header is no longer valid / guaranteed to be the most-work
    //! header in our block-index not known to be invalid, recalculate it.
    void RecalculateBestHeader() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Floor m_best_header at ActiveTip; do not pin it there.
     *  PreferTrustAdjustedHeader can leave best_header on an authenticated
     *  ancestor *below* the connected tip (0.34.3: headers=199024,
     *  blocks=199310), or on an invalidateblock'd suffix that still
     *  descends from the tip (Case B). Those snap up (or off the failed
     *  branch) to the connected tip. A heavier *valid disconnected* fork
     *  above the tip must remain (or become) m_best_header so headers
     *  and GETDATA chase it (jarekpiot: 0.34.4 pin, headers==blocks
     *  while getchaintips showed 0d5ffded@199398). Trusted mirrors do
     *  not take that promotion. */
    void EnsureBestHeaderNotBehindConnectedTip() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Publish a new authoritative followed header and its exact height. */
    void SetBestHeader(CBlockIndex* best_header) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        m_best_header = best_header;
        m_best_followed_header_height.store(
            best_header != nullptr ? best_header->nHeight : -1,
            std::memory_order_release);
    }

    /** Track most-work claimed header (unattested competing forks included). */
    void MaybeUpdateBestClaimedHeader(CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        if (pindex == nullptr || (pindex->nStatus & BLOCK_FAILED_MASK)) return;
        if (m_best_claimed_header == nullptr ||
            pindex->nChainWork > m_best_claimed_header->nChainWork) {
            m_best_claimed_header = pindex;
        }
        MaybeUpdateBestExtendingHeader(pindex);
    }

    /** Phase-1 (digest <= compact nBits) is not most-work at/after
     *  nMatMulPhase1HeaderNotMostWorkHeight. Below that height the
     *  0.34.12/0.34.13 promotion stands. A body that reached
     *  BLOCK_VALID_TRANSACTIONS, or a header that already carries an
     *  ExactReplay / trusted-attestation bit, is not Phase-1-only.
     *  This does not rewrite nChainWork. */
    [[nodiscard]] bool Phase1OnlyMatMulHeaderMustNotLead(const CBlockIndex& index) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Remember the heaviest header that still extends ActiveTip(). */
    void MaybeUpdateBestExtendingHeader(CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        if (pindex == nullptr || (pindex->nStatus & BLOCK_FAILED_MASK)) return;
        if (Phase1OnlyMatMulHeaderMustNotLead(*pindex)) return;
        const CBlockIndex* const tip{ActiveChain().Tip()};
        if (tip == nullptr || pindex->nHeight <= tip->nHeight) return;
        if (pindex->GetAncestor(tip->nHeight) != tip) return;
        if (m_best_header_extending_tip == nullptr ||
            PreferMostWorkHeader(*m_best_header_extending_tip, *pindex)) {
            m_best_header_extending_tip = pindex;
        }
    }

    /** Drop the extending-tip pointer when ConnectTip / DisconnectTip moves
     *  the tip off that branch. */
    void RefreshBestExtendingHeader() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        if (m_best_header_extending_tip == nullptr) return;
        const CBlockIndex* const tip{ActiveChain().Tip()};
        if (tip == nullptr ||
            m_best_header_extending_tip->nHeight <= tip->nHeight ||
            (m_best_header_extending_tip->nStatus & BLOCK_FAILED_MASK) != 0 ||
            m_best_header_extending_tip->GetAncestor(tip->nHeight) != tip) {
            m_best_header_extending_tip = nullptr;
        }
    }

    /** Exact accepted followed-header height for lock-free liveness budgets. */
    [[nodiscard]] int32_t BestFollowedHeaderHeight() const noexcept
    {
        return m_best_followed_header_height.load(std::memory_order_acquire);
    }

    bool m_script_check_queue_enabled{true};

    CCheckQueue<CScriptCheck>& GetCheckQueue() { return m_script_check_queue; }
    CCheckQueue<CShieldedProofCheck, std::string>& GetShieldedProofCheckQueue() { return m_shielded_proof_check_queue; }
    CCheckQueue<CShieldedSpendAuthCheck, std::string>& GetShieldedSpendAuthCheckQueue() { return m_shielded_spendauth_check_queue; }

    /**
     * Initialize shielded state handles and reconstruct in-memory state from
     * the active chain if needed.
     */
    [[nodiscard]] bool EnsureShieldedStateInitialized() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** True when this node should open nullifiers/commitments/account_registry.
     *  False past nShieldedPoolDisableHeight unless -shieldedstate=1. */
    [[nodiscard]] bool ShouldMaintainShieldedState() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Return true if shielded state has been initialized for the active chain. */
    [[nodiscard]] bool HasShieldedState() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return m_shielded_state_initialized && m_shielded_nullifiers != nullptr;
    }

    /** Return true if a nullifier has already been spent in the confirmed chain. */
    [[nodiscard]] bool IsShieldedNullifierSpent(const Nullifier& nullifier) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Return true if a RECOVERY_EXIT commitment has been retired (claimed) on the confirmed chain. */
    [[nodiscard]] bool IsShieldedRecoveryExitCommitmentRetired(const uint256& commitment) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Return true if a settlement-anchor digest has been confirmed on-chain. */
    [[nodiscard]] bool IsShieldedSettlementAnchorValid(const uint256& anchor) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Return persisted metadata for a confirmed settlement anchor, if available. */
    [[nodiscard]] std::optional<ConfirmedSettlementAnchorState> GetShieldedSettlementAnchorState(
        const uint256& anchor) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Return true if an account-registry root is currently or recently anchored on-chain. */
    [[nodiscard]] bool IsShieldedAccountRegistryRootValid(const uint256& root) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Return true if a netting-manifest id has been confirmed on-chain. */
    [[nodiscard]] bool HasShieldedNettingManifest(const uint256& manifest_id) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Return true if a confirmed netting-manifest id is still valid at the active tip. */
    [[nodiscard]] bool IsShieldedNettingManifestValid(const uint256& manifest_id) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Return true if a confirmed netting-manifest id is still valid at the provided height. */
    [[nodiscard]] bool IsShieldedNettingManifestValid(const uint256& manifest_id,
                                                      int32_t validation_height) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Return persisted metadata for a confirmed netting manifest, if available. */
    [[nodiscard]] std::optional<ConfirmedNettingManifestState> GetShieldedNettingManifestState(
        const uint256& manifest_id) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Return current shielded pool balance tracked for consensus checks. */
    [[nodiscard]] CAmount GetShieldedPoolBalance() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return m_shielded_pool_balance.GetBalance();
    }

    /** Return net shielded-pool egress recorded over the velocity window ending at the given height. */
    [[nodiscard]] CAmount GetShieldedUnshieldVelocityWindowTotal(int32_t tip_height,
                                                                 uint32_t window_blocks) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return m_shielded_unshield_velocity.WindowTotal(tip_height, window_blocks);
    }

    /** Load the persisted unshield velocity log for startup/audit checks. */
    [[nodiscard]] bool ReadShieldedUnshieldVelocity(ShieldedUnshieldVelocity& velocity) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return m_shielded_nullifiers && m_shielded_nullifiers->ReadUnshieldVelocity(velocity);
    }

    /** Return true when the secondary full-retention commitment index profile is enabled. */
    [[nodiscard]] bool RetainShieldedCommitmentIndex() const
    {
        return m_options.retain_shielded_commitment_index;
    }

    /** Export a BTX assumeutxo shielded section header for the active tip. */
    [[nodiscard]] node::ShieldedSnapshotSectionHeader GetShieldedSnapshotSectionHeader(
        const Chainstate& chainstate,
        const CBlockIndex* tip) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Snapshot tip is at/past nShieldedPoolDisableHeight and this node is
     *  not requested to keep historical shielded stores (-shieldedstate=1).
     *  Load/dump then use the closed frozen section instead of LevelDB. */
    [[nodiscard]] bool EstablishesClosedShieldedState(const CBlockIndex* tip) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Consensus pin for the closed (empty, post-disable) shielded section.
     *  Mainnet returns the compiled assumeutxo pin at nShieldedPoolDisableHeight
     *  so default-node dumps match loadtxoutset. Unpinned networks hash the
     *  empty frozen section. */
    [[nodiscard]] std::optional<uint256> ComputeClosedShieldedSnapshotStatePin() const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Write shielded snapshot payload matching `header`. Closed frozen
     *  sections write no body. Pre-close sections walk live stores. */
    [[nodiscard]] bool AppendShieldedSnapshotPayload(
        AutoFile& file,
        const node::ShieldedSnapshotSectionHeader& header,
        const Chainstate& chainstate,
        const CBlockIndex* tip,
        std::string& error) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Export the current shielded state commitment scaffold for testing and tooling. */
    [[nodiscard]] std::optional<shielded::registry::ShieldedStateCommitment> GetShieldedStateCommitment() const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * DS-3: compute the consensus shielded-state pin for the live shielded state. Single source of
     * truth used by BOTH snapshot generation (dumptxoutset / WriteUTXOSnapshot) and snapshot activation
     * (ActivateSnapshot), so the emitted and verified pins cannot drift. Returns nullopt iff the
     * shielded state commitment is unavailable.
     */
    [[nodiscard]] std::optional<uint256> ComputeShieldedSnapshotStatePin() const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Compute legacy startup pins accepted only for one-time persisted-state migration. */
    [[nodiscard]] std::optional<uint256> ComputeShieldedSnapshotStatePinV2ForMigration() const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    [[nodiscard]] std::optional<uint256> ComputeShieldedSnapshotStatePinEmptyVelocityV3ForMigration() const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Return persisted nullifier count for diagnostics/auditing. */
    [[nodiscard]] uint64_t GetShieldedNullifierCount() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Read the persisted in-flight shielded mutation marker, if any. */
    [[nodiscard]] std::optional<ShieldedStateMutationMarker> ReadShieldedMutationMarker() const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Persist an in-flight shielded mutation marker for restart recovery. */
    [[nodiscard]] bool WriteShieldedMutationMarker(const ShieldedStateMutationMarker& marker)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Clear any in-flight shielded mutation marker after recovery or persistence. */
    [[nodiscard]] bool ClearShieldedMutationMarker() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Test/diagnostic hook to inject persisted nullifiers into the live shielded store. */
    [[nodiscard]] bool InsertShieldedNullifiersForTest(const std::vector<Nullifier>& nullifiers)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Test/diagnostic hook to inject persisted recovery-exit commitments into the live shielded store. */
    [[nodiscard]] bool InsertShieldedRecoveryExitCommitmentsForTest(const std::vector<uint256>& commitments)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Test hook: append account-registry leaves, rebuild views, and persist a trusted pin. */
    [[nodiscard]] bool AppendShieldedAccountRegistryForTest(
        Span<const shielded::registry::ShieldedAccountLeaf> leaves)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Test/diagnostic hook to inject persisted settlement anchors into the live shielded store. */
    [[nodiscard]] bool InsertShieldedSettlementAnchorsForTest(const std::vector<uint256>& anchors)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Test/diagnostic hook to inject persisted settlement-anchor state into the live shielded store. */
    [[nodiscard]] bool InsertShieldedSettlementAnchorsForTest(
        const std::vector<ConfirmedSettlementAnchorState>& anchors) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Test/diagnostic hook to inject persisted netting manifests into the live shielded store. */
    [[nodiscard]] bool InsertShieldedNettingManifestsForTest(
        const std::vector<ConfirmedNettingManifestState>& manifests) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Test/diagnostic hook to overwrite the persisted shielded pool balance. */
    [[nodiscard]] bool WriteShieldedPoolBalanceForTest(CAmount balance) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Test/diagnostic hook to overwrite the persisted unshield velocity log. */
    [[nodiscard]] bool WriteShieldedUnshieldVelocityForTest(const ShieldedUnshieldVelocity& velocity)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Test hook to overwrite BOTH the in-memory and persisted shielded pool balance. */
    [[nodiscard]] bool SetShieldedPoolBalanceForTest(CAmount balance) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Test/diagnostic hook to mark persisted bridge metadata as snapshot-seeded. */
    [[nodiscard]] bool WriteSnapshotBridgeMetadataHintForTest(bool preserve_snapshot_extras)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Test/diagnostic hook to replace the in-memory recent anchor window. */
    void SetShieldedAnchorRootsForTest(const std::vector<uint256>& roots) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Test hook to force DisconnectBlock's shielded full-rebuild fallback. */
    [[nodiscard]] bool DropShieldedCommitmentIndexForTest() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Iterate over persisted nullifiers in on-disk order. */
    template <typename Fn>
    bool ForEachShieldedNullifier(Fn&& fn) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        if (!m_shielded_nullifiers) return false;
        return m_shielded_nullifiers->ForEachPersistedNullifier(std::forward<Fn>(fn));
    }

    /** Iterate over persisted recovery-exit spent commitments in on-disk order. */
    template <typename Fn>
    bool ForEachShieldedRecoveryExitCommitment(Fn&& fn) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        if (!m_shielded_nullifiers) return false;
        return m_shielded_nullifiers->ForEachPersistedRecoveryExitCommitment(std::forward<Fn>(fn));
    }

    /** Iterate over persisted settlement-anchor digests in on-disk order. */
    template <typename Fn>
    bool ForEachShieldedSettlementAnchor(Fn&& fn) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        if (!m_shielded_nullifiers) return false;
        return m_shielded_nullifiers->ForEachPersistedSettlementAnchor(std::forward<Fn>(fn));
    }

    /** Iterate over persisted netting-manifest ids in on-disk order. */
    template <typename Fn>
    bool ForEachShieldedNettingManifest(Fn&& fn) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        if (!m_shielded_nullifiers) return false;
        return m_shielded_nullifiers->ForEachPersistedNettingManifest(std::forward<Fn>(fn));
    }

    /** Iterate over persisted netting-manifest state in on-disk order. */
    template <typename Fn>
    bool ForEachShieldedNettingManifestState(Fn&& fn) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        if (!m_shielded_nullifiers) return false;
        return m_shielded_nullifiers->ForEachPersistedNettingManifestState(std::forward<Fn>(fn));
    }

    /** Push the current shielded root into the bounded anchor-history window. */
    void RecordShieldedAnchorRoot(const uint256& root) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Rebuild the anchor-history window to match the provided chain tip. */
    [[nodiscard]] bool RebuildShieldedAnchorHistory(const Chainstate& chainstate,
                                                    const CBlockIndex* tip) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Repair the active in-memory anchor-history window from the active chain tip. */
    [[nodiscard]] bool RepairShieldedAnchorHistoryFromActiveChain() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * After startup repairs local shielded state, clear failure flags for
     * shielded root-invalid blocks whose parent remains on the active chain so
     * ActivateBestChain() can retry them once under repaired local state.
     */
    void AutoReconsiderShieldedInvalidBlocksAfterStartupRepair() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * After a shielded consensus activation retune, clear failure flags for
     * failed pre-activation shielded blocks whose parent remains on the active
     * chain so ActivateBestChain() can retry them under the current rules.
     */
    void AutoReconsiderShieldedInvalidBlocksAfterConsensusRetune() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * If the on-disk validation epoch is older than the compiled epoch (or a
     * pending-revalidation marker is set), clear non-manual BLOCK_FAILED_*
     * marks on the heaviest data-backed lineage, re-run CheckBlockHeader /
     * ContextualCheckBlockHeader and (when BLOCK_HAVE_DATA) CheckBlock /
     * ContextualCheckBlock with assumevalid trust disabled, remake genuine
     * invalids, and persist nStatus + epoch + parked roots. Progress is
     * checkpointed by height so a crash does not redo already-rechecked
     * blocks. Parked deep-reorg branches are never unparked here; only
     * UnparkReorgBranchContainingBlock / reorg-recovery may drop a park.
     * ConnectBlock does not re-run ContextualCheck*; a flags-only clear
     * would accept a block the old binary rejected for ExactReplay/ASERT.
     * BLOCK_MANUALLY_INVALIDATED (invalidateblock) is never cleared here,
     * nor is the pre-0.34.5 operator shape (FAILED_VALID + HAVE_UNDO).
     */
    [[nodiscard]] bool MaybeClearStaleInvalidMarksForValidationEpoch() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    [[nodiscard]] uint32_t GetBlockValidationEpoch() const { return m_compiled_validation_epoch; }
    void SetCompiledValidationEpochForTest(uint32_t epoch)
    {
        m_compiled_validation_epoch = epoch;
    }
    void SetEpochHealRecheckBatchForTest(size_t n)
    {
        m_epoch_heal_recheck_batch_for_test = n;
    }
    void SetEpochHealAbortAfterCheckpointForTest(bool abort_after)
    {
        m_epoch_heal_abort_after_checkpoint_for_test = abort_after;
    }
    [[nodiscard]] uint32_t InvalidMarksClearedOnUpgrade() const
    {
        return m_invalid_marks_cleared_on_upgrade;
    }

    /** Return true once per active tip for each automatic shielded repair class. */
    [[nodiscard]] bool MarkShieldedAutoRepairAttempt(ShieldedAutoRepairKind kind)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Push the current account-registry root into the bounded anchor-history window. */
    void RecordShieldedAccountRegistryRoot(const uint256& root) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Rebuild the account-registry anchor-history window to match the provided chain tip. */
    [[nodiscard]] bool RebuildShieldedAccountRegistryHistory(const Chainstate& chainstate,
                                                             const CBlockIndex* tip) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Persist active shielded state for restart recovery. When
     *  fast_startup_trusted is false, revoke the audit credential before
     *  publishing imported/pre-audit state. */
    [[nodiscard]] bool PersistShieldedState(const CBlockIndex* tip,
                                            bool fast_startup_trusted = true) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** True when PersistShieldedState already sealed this tip in this process. */
    [[nodiscard]] bool HasDurableShieldedSnapshotAt(const CBlockIndex* tip) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Read the persisted shielded restart snapshot for testing and diagnostics. */
    [[nodiscard]] bool ReadPersistedShieldedState(
        shielded::ShieldedMerkleTree& tree,
        std::vector<uint256>& anchor_roots,
        uint256& tip_hash,
        int32_t& tip_height,
        CAmount& balance,
        std::optional<uint256>& commitment_index_digest,
        std::optional<shielded::registry::ShieldedAccountRegistryPersistedSnapshot>&
            account_registry_snapshot,
        std::vector<uint256>* account_registry_roots = nullptr) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Overwrite the persisted shielded restart snapshot for testing and diagnostics. */
    [[nodiscard]] bool WritePersistedShieldedState(
        const shielded::ShieldedMerkleTree& tree,
        const std::vector<uint256>& anchor_roots,
        const uint256& tip_hash,
        int32_t tip_height,
        CAmount balance,
        std::optional<uint256> commitment_index_digest,
        std::optional<shielded::registry::ShieldedAccountRegistryPersistedSnapshot>
            account_registry_snapshot,
        std::vector<uint256> account_registry_roots = {})
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    struct ShieldedSnapshotPinPolicy {
        /** Signed/compiled pin that the fully imported state must match. */
        std::optional<uint256> required_pin;
        /** Publish the computed pin as a restart credential before commit. */
        bool persist_accepted_pin;
        /**
         * Optional activation transaction. The loader returns a callback that
         * must receive true only after all snapshot discovery metadata is
         * durable; false restores and reopens the previous shielded state.
         */
        std::function<bool(bool)>* deferred_completion{nullptr};
    };

    /** Load shielded state from a BTX assumeutxo snapshot section. */
    [[nodiscard]] util::Result<void> LoadShieldedSnapshotSection(
        AutoFile& file,
        const node::ShieldedSnapshotSectionHeader& header,
        const CBlockIndex* tip) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    [[nodiscard]] util::Result<void> LoadShieldedSnapshotSection(
        AutoFile& file,
        const node::ShieldedSnapshotSectionHeader& header,
        const CBlockIndex* tip,
        ShieldedSnapshotPinPolicy pin_policy) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Filesystem-only crash-recovery hook for snapshot transaction tests. */
    [[nodiscard]] static bool RecoverInterruptedShieldedSnapshotForTest(
        const fs::path& datadir);

    /** Rebuild the active shielded state from the active chain tip. */
    [[nodiscard]] bool RebuildShieldedStateFromActiveChain() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Test hook: how many times RebuildShieldedState (O(chain) replay) ran. */
    [[nodiscard]] uint64_t GetRebuildShieldedStateCallCountForTest() const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return m_rebuild_shielded_state_calls_for_test;
    }
    void NoteRebuildShieldedStateForTest() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        ++m_rebuild_shielded_state_calls_for_test;
    }
    void ResetRebuildShieldedStateCallCountForTest() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        m_rebuild_shielded_state_calls_for_test = 0;
    }

    /** Test hook to inspect bounded automatic shielded repair attempts. */
    [[nodiscard]] uint64_t GetShieldedAutoRepairAttemptCountForTest(ShieldedAutoRepairKind kind) const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Test hook to pause or observe automatic shielded repair attempts. */
    void SetShieldedAutoRepairHookForTest(std::function<void(ShieldedAutoRepairKind)> hook)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Run the installed automatic shielded repair test hook, if any. */
    void RunShieldedAutoRepairHookForTest(ShieldedAutoRepairKind kind) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Install a deterministic write-boundary failure hook. Tests must clear
     *  this hook before simulating restart recovery. */
    void SetShieldedTransitionWriteFaultHookForTest(
        std::function<bool(ShieldedTransitionWriteSeam)> hook)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        m_shielded_transition_write_fault_hook_for_test = std::move(hook);
    }

    /** Test-only: make ActivateBestChainStep fail ConnectTip with a retryable
     *  MatMul ExactReplay incomplete Error (no GPU). Tests must clear this. */
    void SetRetryableMatMulConnectFailureForTest(bool enable);
    [[nodiscard]] int RetryableMatMulConnectFailureAttemptsForTest() const;
    /** Test-only: false makes FindUniqueCompetingAttestedIndex() walk every
     *  hint's hole path in full (the pre-memo behaviour), so tests can
     *  compare both. Tests must restore true. */
    static void SetFindUniqueCompetingAttestedIndexHoleWalkMemoForTest(bool enable);
    void ResetTrustedMirrorExactReplayInvocationsForTest();
    [[nodiscard]] int TrustedMirrorExactReplayInvocationsForTest() const;

    [[nodiscard]] std::optional<shielded::registry::ShieldedAccountRegistrySnapshot>
    ExportShieldedAccountRegistrySnapshot(
        const Chainstate& chainstate,
        const CBlockIndex* tip) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Return true if a shielded anchor is currently valid for spending. */
    [[nodiscard]] bool IsShieldedAnchorValid(const uint256& anchor) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    [[nodiscard]] const std::deque<uint256>& GetShieldedAnchorRoots() const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return m_shielded_anchor_roots;
    }

    /** Return the active shielded commitment tree snapshot. */
    [[nodiscard]] const shielded::ShieldedMerkleTree& GetShieldedMerkleTree() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return m_shielded_merkle_tree;
    }
    [[nodiscard]] const shielded::registry::ShieldedAccountRegistryState& GetShieldedAccountRegistry() const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return m_shielded_account_registry;
    }
    [[nodiscard]] uint256 GetShieldedAccountRegistryRoot() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return m_shielded_account_registry.Root();
    }
    [[nodiscard]] uint64_t GetShieldedAccountRegistryEntryCount() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return static_cast<uint64_t>(m_shielded_account_registry.Size());
    }
    [[nodiscard]] std::optional<std::pair<uint256, shielded::registry::ShieldedAccountRegistrySpendWitness>>
    GetShieldedAccountRegistryWitness(const uint256& account_leaf_commitment) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    [[nodiscard]] const std::map<uint256, smile2::CompactPublicAccount>& GetShieldedSmilePublicAccounts() const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return m_shielded_smile_public_accounts;
    }
    [[nodiscard]] std::shared_ptr<const std::map<uint256, smile2::CompactPublicAccount>>
    GetShieldedSmilePublicAccountsSnapshot() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        if (!m_shielded_smile_public_accounts_snapshot_cache) {
            m_shielded_smile_public_accounts_snapshot_cache =
                std::make_shared<const std::map<uint256, smile2::CompactPublicAccount>>(
                    m_shielded_smile_public_accounts);
        }
        return m_shielded_smile_public_accounts_snapshot_cache;
    }
    [[nodiscard]] const std::map<uint256, uint256>& GetShieldedAccountLeafCommitments() const
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return m_shielded_account_leaf_commitments;
    }
    [[nodiscard]] std::shared_ptr<const std::map<uint256, uint256>>
    GetShieldedAccountLeafCommitmentsSnapshot() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        if (!m_shielded_account_leaf_commitments_snapshot_cache) {
            m_shielded_account_leaf_commitments_snapshot_cache =
                std::make_shared<const std::map<uint256, uint256>>(
                    m_shielded_account_leaf_commitments);
        }
        return m_shielded_account_leaf_commitments_snapshot_cache;
    }
    void InvalidateShieldedAccountStateSnapshotCaches() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        m_shielded_smile_public_accounts_snapshot_cache.reset();
        m_shielded_account_leaf_commitments_snapshot_cache.reset();
    }
    template <typename Fn>
    bool ForEachShieldedAccountRegistryEntry(Fn&& fn) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return m_shielded_account_registry.ForEachEntry(fn);
    }

    ~ChainstateManager();

private:
    std::set<uint256> m_auth_prefix_heal_failed GUARDED_BY(::cs_main);
    std::chrono::steady_clock::time_point m_auth_prefix_heal_backoff_until GUARDED_BY(::cs_main){};
    size_t m_auth_prefix_healed_since_flush GUARDED_BY(::cs_main){0};
};

/** Deployment* info via ChainstateManager */
template<typename DEP>
bool DeploymentActiveAfter(const CBlockIndex* pindexPrev, const ChainstateManager& chainman, DEP dep)
{
    return DeploymentActiveAfter(pindexPrev, chainman.GetConsensus(), dep, chainman.m_versionbitscache);
}

template<typename DEP>
bool DeploymentActiveAt(const CBlockIndex& index, const ChainstateManager& chainman, DEP dep)
{
    return DeploymentActiveAt(index, chainman.GetConsensus(), dep, chainman.m_versionbitscache);
}

template<typename DEP>
bool DeploymentEnabled(const ChainstateManager& chainman, DEP dep)
{
    return DeploymentEnabled(chainman.GetConsensus(), dep);
}

/** Identifies blocks that overwrote an existing coinbase output in the UTXO set (see BIP30) */
bool IsBIP30Repeat(const CBlockIndex& block_index);

/** Identifies blocks which coinbase output was subsequently overwritten in the UTXO set (see BIP30) */
bool IsBIP30Unspendable(const CBlockIndex& block_index);

#endif // BITCOIN_VALIDATION_H
