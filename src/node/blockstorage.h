// Copyright (c) 2011-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_BLOCKSTORAGE_H
#define BITCOIN_NODE_BLOCKSTORAGE_H

#include <attributes.h>
#include <chain.h>
#include <dbwrapper.h>
#include <flatfile.h>
#include <kernel/blockmanager_opts.h>
#include <kernel/chainparams.h>
#include <kernel/cs_main.h>
#include <kernel/messagestartchars.h>
#include <primitives/block.h>
#include <serialize.h>
#include <streams.h>
#include <sync.h>
#include <uint256.h>
#include <util/fs.h>
#include <util/hasher.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

class BlockValidationState;
class CBlockUndo;
class Chainstate;
class ChainstateManager;
namespace Consensus {
struct Params;
}
namespace node {
struct PruneLockInfo;

/**
 * Durable local-policy record for a reorg that was first observed while it was
 * still inside the configured PARK depth. This is deliberately not block
 * validity or consensus state; it only prevents a losing local tip from
 * growing until an already-authenticated recovery branch can be activated.
 */
struct ReorgRecoveryRecord {
    static constexpr uint8_t CURRENT_VERSION{1};
    enum class Mode : uint8_t {
        CONSENSUS_AUTHENTICATED = 1,
        TRUSTED_AUTHORITY = 2,
    };

    uint8_t version{CURRENT_VERSION};
    uint8_t mode{static_cast<uint8_t>(Mode::CONSENSUS_AUTHENTICATED)};
    uint256 fork_hash;
    uint256 losing_tip_hash;
    uint256 recovery_root_hash;
    uint256 authenticated_tip_hash;
    uint32_t initial_reorg_depth{0};

    SERIALIZE_METHODS(ReorgRecoveryRecord, obj)
    {
        READWRITE(obj.version,
                  obj.mode,
                  obj.fork_hash,
                  obj.losing_tip_hash,
                  obj.recovery_root_hash,
                  obj.authenticated_tip_hash,
                  obj.initial_reorg_depth);
    }
};

/** Durable bounded-reorg anchor. Local policy, not block validity. */
struct BoundedReorgPolicyRecord {
    static constexpr uint8_t CURRENT_VERSION{1};
    uint8_t version{CURRENT_VERSION};
    uint32_t epoch{1};
    uint32_t normal_depth{6};
    uint32_t recovery_max{72};
    int32_t protected_height{-1};
    uint256 protected_hash;
    int32_t high_water{-1};
    uint32_t anchor_sequence{0};
    uint256 repair_target;
    uint32_t repair_max_disconnect{0};
    int64_t repair_expiry{0};

    SERIALIZE_METHODS(BoundedReorgPolicyRecord, obj)
    {
        READWRITE(obj.version, obj.epoch, obj.normal_depth, obj.recovery_max,
                  obj.protected_height, obj.protected_hash, obj.high_water,
                  obj.anchor_sequence, obj.repair_target,
                  obj.repair_max_disconnect, obj.repair_expiry);
    }
};
};
namespace util {
class SignalInterrupt;
} // namespace util

namespace kernel {
/** Access to the block database (blocks/index/) */
class BlockTreeDB : public CDBWrapper
{
public:
    using CDBWrapper::CDBWrapper;
    bool WriteBatchSync(const std::vector<std::pair<int, const CBlockFileInfo*>>& fileInfo, int nLastFile, const std::vector<const CBlockIndex*>& blockinfo, const std::unordered_map<std::string, node::PruneLockInfo>& prune_locks, const std::optional<uint256>& matmul_replay_context = std::nullopt, const std::optional<uint32_t>& validation_epoch = std::nullopt, const std::optional<bool>& validation_epoch_pending = std::nullopt, const std::set<uint256>* parked_reorg_branches = nullptr, const std::optional<uint32_t>* validation_epoch_heal_watermark = nullptr);
    bool ReadBlockFileInfo(int nFile, CBlockFileInfo& info);
    bool ReadLastBlockFile(int& nFile);
    bool WriteReindexing(
        bool fReindexing,
        const std::optional<uint256>& matmul_replay_context = std::nullopt);
    void ReadReindexing(bool& fReindexing);
    bool WritePruneLock(const std::string& name, const node::PruneLockInfo&);
    bool DeletePruneLock(const std::string& name);
    bool WriteParkedReorgBranches(const std::set<uint256>& roots);
    bool ReadParkedReorgBranches(std::set<uint256>& roots);
    bool WriteReorgRecoveryRecord(const std::optional<node::ReorgRecoveryRecord>& record);
    bool ReadReorgRecoveryRecord(std::optional<node::ReorgRecoveryRecord>& record);
    bool WriteBoundedReorgPolicy(const node::BoundedReorgPolicyRecord& record);
    bool ReadBoundedReorgPolicy(std::optional<node::BoundedReorgPolicyRecord>& record);
    bool ReadMatMulReplayContext(uint256& context);
    bool WriteValidationEpoch(uint32_t epoch);
    bool ReadValidationEpoch(uint32_t& epoch);
    bool WriteValidationEpochPending(bool pending);
    bool ReadValidationEpochPending(bool& pending);
    bool WriteValidationEpochHealWatermark(std::optional<uint32_t> height);
    bool ReadValidationEpochHealWatermark(uint32_t& height);
    bool WriteFlag(const std::string& name, bool fValue);
    bool ReadFlag(const std::string& name, bool& fValue);
    bool LoadBlockIndexGuts(const Consensus::Params& consensusParams, std::function<CBlockIndex*(const uint256&)> insertBlockIndex, const util::SignalInterrupt& interrupt)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool LoadPruneLocks(std::unordered_map<std::string, node::PruneLockInfo>& prune_locks, const util::SignalInterrupt& interrupt);
};
} // namespace kernel

namespace node {
using kernel::BlockTreeDB;

/** The pre-allocation chunk size for blk?????.dat files (since 0.8) */
static const unsigned int BLOCKFILE_CHUNK_SIZE = 0x1000000; // 16 MiB
/** The pre-allocation chunk size for rev?????.dat files (since 0.8) */
static const unsigned int UNDOFILE_CHUNK_SIZE = 0x100000; // 1 MiB
/** The maximum size of a blk?????.dat file (since 0.8) */
static const unsigned int MAX_BLOCKFILE_SIZE = 0x8000000; // 128 MiB

/** Size of header written by WriteBlock before a serialized CBlock (8 bytes) */
static constexpr uint32_t BLOCK_SERIALIZATION_HEADER_SIZE{std::tuple_size_v<MessageStartChars> + sizeof(unsigned int)};

/** Total overhead when writing undo data: header (8 bytes) plus checksum (32 bytes) */
static constexpr uint32_t UNDO_DATA_DISK_OVERHEAD{BLOCK_SERIALIZATION_HEADER_SIZE + uint256::size()};

// Because validation code takes pointers to the map's CBlockIndex objects, if
// we ever switch to another associative container, we need to either use a
// container that has stable addressing (true of all std associative
// containers), or make the key a `std::unique_ptr<CBlockIndex>`
using BlockMap = std::unordered_map<uint256, CBlockIndex, BlockHasher>;

/**
 * Selfish-mining mitigation: randomized equal-work tie-breaking (Eyal & Sirer 2014).
 *
 * Stock Bitcoin Core breaks ties between two blocks of EQUAL nChainWork using
 * nSequenceId (the order in which the node processed each block's transactions),
 * i.e. "first-seen-wins". A selfish miner who pre-builds a private block and
 * releases it the instant a competitor appears can win these races with high
 * probability against well-connected victims, giving the attacker a high network
 * advantage gamma (~1) and lowering the profitable-selfish-mining hashrate
 * threshold toward 0. Eyal & Sirer's recommended countermeasure is to have honest
 * nodes choose UNIFORMLY AT RANDOM between equal-work tips, driving gamma toward
 * 0 and the threshold toward 25%.
 *
 * We implement this as a NODE-LOCAL policy keyed by a per-process random seed
 * (g_tiebreak_seed): the preferred equal-work tip is the one with the smallest
 * Hash(seed || blockhash). Properties:
 *   - Deterministic & STABLE for the lifetime of the process (the seed never
 *     changes), so it is a valid strict-weak-ordering for setBlockIndexCandidates
 *     -- std::set invariants are preserved. This is the reason we key on a fixed
 *     seed rather than on the live tip or wall-clock time.
 *   - UNPREDICTABLE to an attacker: because the seed is secret and per-node, the
 *     attacker cannot know which of two equal-work blocks any given victim will
 *     prefer, so it cannot reliably win the race by timing its release.
 *   - This is tie-breaking between EQUAL-work tips only. It NEVER overrides the
 *     strictly-more-work rule, so it is not a consensus rule: nodes may transiently
 *     prefer different equal-work tips, exactly as they already can under first-seen
 *     (which itself depends on local network arrival order), and they reconverge on
 *     the next block that extends one branch with strictly more work. No fork
 *     activation height is required.
 *
 * Default ON through -randomtiebreak=1 during normal startup. Operators and
 * legacy-ordering tests can disable it with -randomtiebreak=0; when disabled,
 * the legacy nSequenceId tie-break is used unchanged. A block that the operator
 * chose with preciousblock is preferred in both cases.
 */
extern bool g_random_tiebreak_enabled;
extern uint256 g_tiebreak_seed;

/**
 * Versioned identity of every consensus/configuration input that selects the
 * MatMul predicate whose ExactReplay result may be cached in CBlockIndex.
 * Increment the internal schema domain whenever code changes that predicate
 * without changing one of the serialized parameters below.
 */
[[nodiscard]] uint256 ComputeMatMulReplayAuthorityContext(
    const CChainParams& params);

/**
 * Fingerprint of the DERIVED MatMul replay episode shape, sampled at a fixed
 * probe ladder of heights (pre-activation, ENC_RC activation, and epoch
 * boundaries spanning the consensus-pinned growth table), plus the resolved
 * ENC_RC_COUPLED shape.
 *
 * Mixed into ComputeMatMulReplayAuthorityContext. Unlike the raw schedule
 * knobs, this also binds derivation inputs that live in code rather than in
 * Consensus::Params (kRCGrowthScheduleEnabled, the epoch-0 dials, the frozen
 * dim ratios, the epoch-invariant fallback rules, the coupled shape
 * constructors), so a change to the derivation itself invalidates cached
 * BLOCK_EXACT_REPLAY_VERIFIED verdicts. Exposed for tests.
 */
[[nodiscard]] uint256 ComputeMatMulReplayEpisodeShapeFingerprint(
    const CChainParams& params);

enum class MatMulReplayContextDisposition : uint8_t {
    MATCHED,
    MIGRATED,
    REINDEX_REQUIRED,
};

struct MatMulReplayContextMigration {
    MatMulReplayContextDisposition disposition{
        MatMulReplayContextDisposition::MATCHED};
    size_t cleared_trusted_status{0};
    size_t cleared_exact_replay_status{0};
};

/**
 * Reconcile persisted replay authority with the current consensus context.
 *
 * A missing/mismatched context is adopted by clearing cached ExactReplay and
 * trusted-attestation bits and recomputing authenticated chainwork. A future
 * height-gated powLimit / tau change is bound into the hasher so mixed
 * binaries fail closed, but it does not change the historical ExactReplay
 * episode shape; forcing -reindex on the GPU signer (live 2026-08-17) was
 * the wrong recovery. Bodies stay on disk; verdicts are recomputed on use.
 *
 * With a matching context, ExactReplay authority is preserved and local-policy
 * trusted-attestation status is preserved only when the current durable archive
 * still proves quorum.
 */
[[nodiscard]] MatMulReplayContextMigration ReconcileMatMulReplayAuthorityContext(
    std::span<CBlockIndex* const> indices,
    const std::optional<uint256>& persisted_context,
    const uint256& current_context,
    std::set<CBlockIndex*>& dirty_indices)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

/** Recompute derived authenticated chainwork parent-first after startup
 * authority reconciliation changes any persisted provenance bit. */
void RecomputeMatMulAuthenticatedChainWork(
    std::span<CBlockIndex* const> indices,
    const Consensus::Params& params)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

//! Enable/disable randomized equal-work tie-breaking and (re)seed it. Call once
//! at startup before the block index is populated. A zero/absent seed argument
//! draws a fresh random seed.
void SetRandomTiebreak(bool enabled, const uint256* seed = nullptr);

struct CBlockIndexWorkComparator {
    bool operator()(const CBlockIndex* pa, const CBlockIndex* pb) const;
};

struct CBlockIndexHeightOnlyComparator {
    /* Only compares the height of two block indices, doesn't try to tie-break */
    bool operator()(const CBlockIndex* pa, const CBlockIndex* pb) const;
};

struct PruneLockInfo {
    std::string desc; //! Arbitrary human-readable description of the lock purpose
    uint64_t height_first{std::numeric_limits<uint64_t>::max()}; //! Height of earliest block that should be kept and not pruned
    uint64_t height_last{std::numeric_limits<uint64_t>::max()}; //! Height of latest block that should be kept and not pruned
    bool temporary{true};

    SERIALIZE_METHODS(PruneLockInfo, obj)
    {
        READWRITE(obj.desc);
        READWRITE(VARINT(obj.height_first));
        READWRITE(VARINT(obj.height_last));
    }
};

enum BlockfileType {
    // Values used as array indexes - do not change carelessly.
    NORMAL = 0,
    ASSUMED = 1,
    NUM_TYPES = 2,
};

std::ostream& operator<<(std::ostream& os, const BlockfileType& type);

struct BlockfileCursor {
    // The latest blockfile number.
    int file_num{0};

    // Track the height of the highest block in file_num whose undo
    // data has been written. Block data is written to block files in download
    // order, but is written to undo files in validation order, which is
    // usually in order by height. To avoid wasting disk space, undo files will
    // be trimmed whenever the corresponding block file is finalized and
    // the height of the highest block written to the block file equals the
    // height of the highest block written to the undo file. This is a
    // heuristic and can sometimes preemptively trim undo files that will write
    // more data later, and sometimes fail to trim undo files that can't have
    // more data written later.
    int undo_height{0};
};

std::ostream& operator<<(std::ostream& os, const BlockfileCursor& cursor);


/**
 * Maintains a tree of blocks (stored in `m_block_index`) which is consulted
 * to determine where the most-work tip is.
 *
 * This data is used mostly in `Chainstate` - information about, e.g.,
 * candidate tips is not maintained here.
 */
class BlockManager
{
    friend Chainstate;
    friend ChainstateManager;

private:
    const CChainParams& GetParams() const { return m_opts.chainparams; }
    const Consensus::Params& GetConsensus() const { return m_opts.chainparams.GetConsensus(); }
    /**
     * Load the blocktree off disk and into memory. Populate certain metadata
     * per index entry (nStatus, nChainWork, nTimeMax, etc.) as well as peripheral
     * collections like m_dirty_blockindex.
     */
    bool LoadBlockIndex(
        const std::optional<uint256>& snapshot_blockhash,
        const std::optional<AssumeutxoData>& attested_assumeutxo)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Flush a block or undo file and always emit the supplied notification on failure. */
    [[nodiscard]] bool FlushFile(const FlatFileSeq& file_seq, const FlatFilePos& pos,
                                 bool finalize, const bilingual_str& flush_error_message);

    /** Return false if block file or undo file flushing fails. */
    [[nodiscard]] bool FlushBlockFile(int blockfile_num, bool fFinalize, bool finalize_undo);

    /** Return false if undo file flushing fails. */
    [[nodiscard]] bool FlushUndoFile(int block_file, bool finalize = false);

    /**
     * Helper function performing various preparations before a block can be saved to disk:
     * Returns the correct position for the block to be saved, which may be in the current or a new
     * block file depending on nAddSize. May flush the previous blockfile to disk if full, updates
     * blockfile info, and checks if there is enough disk space to save the block.
     *
     * The nAddSize argument passed to this function should include not just the size of the serialized CBlock, but also the size of
     * separator fields (BLOCK_SERIALIZATION_HEADER_SIZE).
     */
    [[nodiscard]] FlatFilePos FindNextBlockPos(unsigned int nAddSize, unsigned int nHeight, uint64_t nTime);
    [[nodiscard]] bool FlushChainstateBlockFile(int tip_height, bool snapshot_chainstate);
    bool FindUndoPos(BlockValidationState& state, int nFile, FlatFilePos& pos, unsigned int nAddSize);

    AutoFile OpenUndoFile(const FlatFilePos& pos, bool fReadOnly = false) const;

    bool DoPruneLocksForbidPruning(const CBlockFileInfo& block_file_info) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /* Calculate the block/rev files to delete based on height specified by user with RPC command pruneblockchain */
    void FindFilesToPruneManual(
        std::set<int>& setFilesToPrune,
        int nManualPruneHeight,
        const Chainstate& chain,
        ChainstateManager& chainman);

    /**
     * Prune block and undo files (blk???.dat and rev???.dat) so that the disk space used is less than a user-defined target.
     * The user sets the target (in MB) on the command line or in config file.  This will be run on startup and whenever new
     * space is allocated in a block or undo file, staying below the target. Changing back to unpruned requires a reindex
     * (which in this case means the blockchain must be re-downloaded.)
     *
     * Pruning functions are called from FlushStateToDisk when the m_check_for_pruning flag has been set.
     * Block and undo files are deleted in lock-step (when blk00003.dat is deleted, so is rev00003.dat.)
     * Pruning cannot take place until the longest chain is at least a certain length (CChainParams::nPruneAfterHeight).
     * Pruning will never delete a block within a defined distance (currently 288) from the active chain's tip.
     * The block index is updated by unsetting HAVE_DATA and HAVE_UNDO for any blocks that were stored in the deleted files.
     * A db flag records the fact that at least some block files have been pruned.
     *
     * @param[out]   setFilesToPrune   The set of file indices that can be unlinked will be returned
     * @param        last_prune        The last height we're able to prune, according to the prune locks
     */
    void FindFilesToPrune(
        std::set<int>& setFilesToPrune,
        int last_prune,
        const Chainstate& chain,
        ChainstateManager& chainman);

    RecursiveMutex cs_LastBlockFile;
    std::vector<CBlockFileInfo> m_blockfile_info;

    //! Since assumedvalid chainstates may be syncing a range of the chain that is very
    //! far away from the normal/background validation process, we should segment blockfiles
    //! for assumed chainstates. Otherwise, we might have wildly different height ranges
    //! mixed into the same block files, which would impair our ability to prune
    //! effectively.
    //!
    //! This data structure maintains separate blockfile number cursors for each
    //! BlockfileType. The ASSUMED state is initialized, when necessary, in FindNextBlockPos().
    //!
    //! The first element is the NORMAL cursor, second is ASSUMED.
    std::array<std::optional<BlockfileCursor>, BlockfileType::NUM_TYPES>
        m_blockfile_cursors GUARDED_BY(cs_LastBlockFile) = {
            BlockfileCursor{},
            std::nullopt,
    };
    int MaxBlockfileNum() const EXCLUSIVE_LOCKS_REQUIRED(cs_LastBlockFile)
    {
        static const BlockfileCursor empty_cursor;
        const auto& normal = m_blockfile_cursors[BlockfileType::NORMAL].value_or(empty_cursor);
        const auto& assumed = m_blockfile_cursors[BlockfileType::ASSUMED].value_or(empty_cursor);
        return std::max(normal.file_num, assumed.file_num);
    }

    /** Global flag to indicate we should check to see if there are
     *  block/undo files that should be deleted.  Set on startup
     *  or if we allocate more file space when we're in prune mode
     */
    bool m_check_for_pruning = false;

    const bool m_prune_mode;

    const Obfuscation m_xor_key;

    /** Dirty block index entries. */
    std::set<CBlockIndex*> m_dirty_blockindex;

    /** Dirty block file entries. */
    std::set<int> m_dirty_fileinfo;

public:
    /**
     * Map from external index name to oldest block that must not be pruned.
     *
     * @note Internally, only blocks before height (height_first - PRUNE_LOCK_BUFFER - 1) and
     * after height (height_last + PRUNE_LOCK_BUFFER) will be pruned, but callers should
     * avoid assuming any particular buffer size.
     */
    std::unordered_map<std::string, PruneLockInfo> m_prune_locks GUARDED_BY(::cs_main);

private:
    BlockfileType BlockfileTypeForHeight(int height);

    const kernel::BlockManagerOpts m_opts;

    const FlatFileSeq m_block_file_seq;
    const FlatFileSeq m_undo_file_seq;

public:
    using Options = kernel::BlockManagerOpts;

    explicit BlockManager(const util::SignalInterrupt& interrupt, Options opts);

    const util::SignalInterrupt& m_interrupt;
    std::atomic<bool> m_importing{false};

    /**
     * Whether all blockfiles have been added to the block tree database.
     * Normally true, but set to false when a reindex is requested and the
     * database is wiped. The value is persisted in the database across restarts
     * and will be false until reindexing completes.
     */
    std::atomic_bool m_blockfiles_indexed{true};

    BlockMap m_block_index GUARDED_BY(cs_main);

    /** Direct parent→children adjacency for the live block index.
     *
     * Rebuilt once during block-index load and maintained incrementally for new
     * headers. This prevents authenticated-work propagation from rescanning and
     * reallocating over the complete block index for every received body. */
    std::unordered_map<CBlockIndex*, std::vector<CBlockIndex*>> m_block_children
        GUARDED_BY(cs_main);

    /**
     * The height of the base block of an assumeutxo snapshot, if one is in use.
     *
     * This controls how blockfiles are segmented by chainstate type to avoid
     * comingling different height regions of the chain when an assumedvalid chainstate
     * is in use. If heights are drastically different in the same blockfile, pruning
     * suffers.
     *
     * This is set during ActivateSnapshot() or upon LoadBlockIndex() if a snapshot
     * had been previously loaded. After the snapshot is validated, this is unset to
     * restore normal LoadBlockIndex behavior.
     */
    std::optional<int> m_snapshot_height;

    std::vector<CBlockIndex*> GetAllBlockIndices() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    std::vector<const CBlockIndex*> GetAllBlockIndices() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Visit the direct children of `parent`. The callback must not mutate the
     * block index or this adjacency while it is running. */
    void ForEachBlockChild(
        CBlockIndex& parent,
        const std::function<void(CBlockIndex&)>& visit)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * All pairs A->B, where A (or one of its ancestors) misses transactions, but B has transactions.
     * Pruned nodes may have entries where B is missing data.
     */
    std::multimap<CBlockIndex*, CBlockIndex*> m_blocks_unlinked;
    //! O(1) membership for AddUnlinkedBlock. Live 2026-08-15 (PR 105
    //! comment 5302629744): same-parent sibling fan-out made the linear
    //! equal_range dedupe dominate FindMostWorkChain (~46% of b-msghand).
    std::unordered_set<CBlockIndex*> m_blocks_unlinked_members;
    void AddUnlinkedBlock(CBlockIndex* block) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    std::unique_ptr<BlockTreeDB> m_block_tree_db GUARDED_BY(::cs_main);

    /** Written atomically with any replay-bit migration. */
    std::optional<uint256> m_pending_matmul_replay_context
        GUARDED_BY(::cs_main);

    bool WriteBlockIndexDB(std::optional<uint32_t> validation_epoch = std::nullopt,
                           std::optional<bool> validation_epoch_pending = std::nullopt,
                           const std::set<uint256>* parked_reorg_branches = nullptr,
                           const std::optional<uint32_t>* validation_epoch_heal_watermark = nullptr) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Queue a block-index row for the next WriteBlockIndexDB batch. */
    void MarkBlockIndexDirty(CBlockIndex& index) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        m_dirty_blockindex.insert(&index);
    }
    bool LoadBlockIndexDB(
        const std::optional<uint256>& snapshot_blockhash,
        const std::optional<AssumeutxoData>& attested_assumeutxo = std::nullopt)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * Remove any pruned block & undo files that are still on disk.
     * This could happen on some systems if the file was still being read while unlinked,
     * or if we crash before unlinking.
     */
    void ScanAndUnlinkAlreadyPrunedFiles() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    CBlockIndex* AddToBlockIndex(const CBlockHeader& block, CBlockIndex*& best_header) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Create a new block index entry for a given block hash */
    CBlockIndex* InsertBlockIndex(const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    //! Mark one block file as pruned (modify associated database entries)
    void PruneOneBlockFile(const int fileNumber) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    CBlockIndex* LookupBlockIndex(const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    const CBlockIndex* LookupBlockIndex(const uint256& hash) const EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Get block file info entry for one block file */
    CBlockFileInfo* GetBlockFileInfo(size_t n);
    /** Get a thread-safe value copy of the block file info entry for one block file */
    std::optional<CBlockFileInfo> GetBlockFileInfoCopy(size_t n);

    bool WriteBlockUndo(const CBlockUndo& blockundo, BlockValidationState& state, CBlockIndex& block)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Store block on disk and update block file statistics.
     *
     * @param[in]  block        the block to be stored
     * @param[in]  nHeight      the height of the block
     *
     * @returns in case of success, the position to which the block was written to
     *          in case of an error, an empty FlatFilePos
     */
    FlatFilePos WriteBlock(const CBlock& block, int nHeight);

    /** Update blockfile info while processing a block during reindex. The block must be available on disk.
     *
     * @param[in]  block        the block being processed
     * @param[in]  nHeight      the height of the block
     * @param[in]  pos          the position of the serialized CBlock on disk
     */
    void UpdateBlockInfo(const CBlock& block, unsigned int nHeight, const FlatFilePos& pos);

    /** Whether running in -prune mode. */
    [[nodiscard]] bool IsPruneMode() const { return m_prune_mode; }

    /** Attempt to stay below this number of bytes of block files. */
    [[nodiscard]] uint64_t GetPruneTarget() const { return m_opts.prune_target; }
    [[nodiscard]] uint64_t GetPruneTargetForChainstate(const Chainstate& chain, ChainstateManager& chainman) const EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    static constexpr auto PRUNE_TARGET_MANUAL{std::numeric_limits<uint64_t>::max()};

    [[nodiscard]] bool LoadingBlocks() const { return m_importing || !m_blockfiles_indexed; }

    /** Calculate the amount of disk space the block & undo files currently use */
    uint64_t CalculateCurrentUsage();

    //! Returns last CBlockIndex* that is a checkpoint
    const CBlockIndex* GetLastCheckpoint(const CCheckpointData& data) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    //! Check if all blocks in the [upper_block, lower_block] range have data available.
    //! The caller is responsible for ensuring that lower_block is an ancestor of upper_block
    //! (part of the same chain).
    bool CheckBlockDataAvailability(const CBlockIndex& upper_block LIFETIMEBOUND, const CBlockIndex& lower_block LIFETIMEBOUND) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /**
     * @brief Returns the earliest block with specified `status_mask` flags set after
     * the latest block _not_ having those flags.
     *
     * This function starts from `upper_block`, which must have all
     * `status_mask` flags set, and iterates backwards through its ancestors. It
     * continues as long as each block has all `status_mask` flags set, until
     * reaching the oldest ancestor or `lower_block`.
     *
     * @pre `upper_block` must have all `status_mask` flags set.
     * @pre `lower_block` must be null or an ancestor of `upper_block`
     *
     * @param upper_block The starting block for the search, which must have all
     *                    `status_mask` flags set.
     * @param status_mask Bitmask specifying required status flags.
     * @param lower_block The earliest possible block to return. If null, the
     *                    search can extend to the genesis block.
     *
     * @return A non-null pointer to the earliest block between `upper_block`
     *         and `lower_block`, inclusive, such that every block between the
     *         returned block and `upper_block` has `status_mask` flags set.
     */
    const CBlockIndex* GetFirstBlock(
        const CBlockIndex& upper_block LIFETIMEBOUND,
        uint32_t status_mask,
        const CBlockIndex* lower_block = nullptr
    ) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** True if any block files have ever been pruned. */
    bool m_have_pruned = false;

    //! Check whether the block associated with this index entry is pruned or not.
    bool IsBlockPruned(const CBlockIndex& block) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    bool PruneLockExists(const std::string& name) const SHARED_LOCKS_REQUIRED(::cs_main);
    //! Create or update a prune lock identified by its name
    bool UpdatePruneLock(const std::string& name, const PruneLockInfo& lock_info, bool sync=false) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool DeletePruneLock(const std::string& name) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Open a block file (blk?????.dat) */
    AutoFile OpenBlockFile(const FlatFilePos& pos, bool fReadOnly) const;

    /** Translation to a filesystem path */
    fs::path GetBlockPosFilename(const FlatFilePos& pos) const;

    /**
     *  Actually unlink the specified files
     */
    void UnlinkPrunedFiles(const std::set<int>& setFilesToPrune) const;

    /** Functions for disk access for blocks */
    bool ReadBlock(CBlock& block, const FlatFilePos& pos, const std::optional<uint256>& expected_hash = {}, bool lowprio = false) const;
    bool ReadBlock(CBlock& block, const CBlockIndex& index, bool lowprio = false) const;
    bool ReadRawBlock(std::vector<uint8_t>& block, const FlatFilePos& pos, bool lowprio = false) const;

    bool ReadBlockUndo(CBlockUndo& blockundo, const CBlockIndex& index) const;

    void CleanupBlockRevFiles() const;
};

// Calls ActivateBestChain() even if no blocks are imported.
void ImportBlocks(ChainstateManager& chainman, std::span<const fs::path> import_paths);
} // namespace node

#endif // BITCOIN_NODE_BLOCKSTORAGE_H
