// Copyright (c) 2011-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/blockstorage.h>
#include <node/matmul_trusted_attestations.h>

#include <arith_uint256.h>
#include <chain.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <dbwrapper.h>
#include <flatfile.h>
#include <hash.h>
#include <kernel/blockmanager_opts.h>
#include <kernel/chainparams.h>
#include <kernel/messagestartchars.h>
#include <kernel/notifications_interface.h>
#include <logging.h>
#include <matmul/matmul_v4_rc.h>
#include <matmul/matmul_v4_rc_coupled.h>
#include <matmul/matmul_v4_rc_scale.h>
#include <pow.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <random.h>
#include <serialize.h>
#include <signet.h>
#include <span.h>
#include <streams.h>
#include <sync.h>
#include <tinyformat.h>
#include <uint256.h>
#include <undo.h>
#include <util/batchpriority.h>
#include <util/check.h>
#include <util/fs.h>
#include <util/ioprio.h>
#include <util/obfuscation.h>
#include <util/overflow.h>
#include <util/signalinterrupt.h>
#include <util/strencodings.h>
#include <util/syserror.h>
#include <util/translation.h>
#include <validation.h>

#include <algorithm>
#include <cstddef>
#include <limits>
#include <map>
#include <optional>
#include <ranges>
#include <set>
#include <unordered_map>

namespace kernel {
static constexpr uint8_t DB_BLOCK_FILES{'f'};
static constexpr uint8_t DB_BLOCK_INDEX{'b'};
static constexpr uint8_t DB_FLAG{'F'};
static constexpr uint8_t DB_REINDEX_FLAG{'R'};
static constexpr uint8_t DB_LAST_BLOCK{'l'};
static constexpr uint8_t DB_PRUNE_LOCK{'L'};
static constexpr uint8_t DB_PARKED_REORG_BRANCHES{'g'};
static constexpr uint8_t DB_REORG_RECOVERY_RECORD{'G'};
static constexpr uint8_t DB_BOUNDED_REORG_POLICY{'Q'};
static constexpr uint8_t DB_MATMUL_REPLAY_CONTEXT{'M'};
static constexpr uint8_t DB_VALIDATION_EPOCH{'e'};
static constexpr uint8_t DB_VALIDATION_EPOCH_PENDING{'E'};
static constexpr uint8_t DB_VALIDATION_EPOCH_HEAL_WATERMARK{'W'};
// Keys used in previous version that might still be found in the DB:
// BlockTreeDB::DB_TXINDEX_BLOCK{'T'};
// BlockTreeDB::DB_TXINDEX{'t'}
// BlockTreeDB::ReadFlag("txindex")

bool BlockTreeDB::ReadBlockFileInfo(int nFile, CBlockFileInfo& info)
{
    return Read(std::make_pair(DB_BLOCK_FILES, nFile), info);
}

bool BlockTreeDB::WriteReindexing(
    bool fReindexing,
    const std::optional<uint256>& matmul_replay_context)
{
    if (fReindexing) {
        CDBBatch batch(*this);
        batch.Write(DB_REINDEX_FLAG, uint8_t{'1'});
        if (matmul_replay_context.has_value()) {
            batch.Write(DB_MATMUL_REPLAY_CONTEXT, *matmul_replay_context);
        }
        return WriteBatch(batch, true);
    } else {
        return Erase(DB_REINDEX_FLAG);
    }
}

void BlockTreeDB::ReadReindexing(bool& fReindexing)
{
    fReindexing = Exists(DB_REINDEX_FLAG);
}

bool BlockTreeDB::ReadLastBlockFile(int& nFile)
{
    return Read(DB_LAST_BLOCK, nFile);
}

bool BlockTreeDB::WriteBatchSync(const std::vector<std::pair<int, const CBlockFileInfo*>>& fileInfo, int nLastFile, const std::vector<const CBlockIndex*>& blockinfo, const std::unordered_map<std::string, node::PruneLockInfo>& prune_locks, const std::optional<uint256>& matmul_replay_context, const std::optional<uint32_t>& validation_epoch, const std::optional<bool>& validation_epoch_pending, const std::set<uint256>* parked_reorg_branches, const std::optional<uint32_t>* validation_epoch_heal_watermark)
{
    CDBBatch batch(*this);
    for (const auto& [file, info] : fileInfo) {
        batch.Write(std::make_pair(DB_BLOCK_FILES, file), *info);
    }
    batch.Write(DB_LAST_BLOCK, nLastFile);
    for (const CBlockIndex* bi : blockinfo) {
        batch.Write(std::make_pair(DB_BLOCK_INDEX, bi->GetBlockHash()), CDiskBlockIndex{bi});
    }
    for (const auto& prune_lock : prune_locks) {
        if (prune_lock.second.temporary) continue;
        batch.Write(std::make_pair(DB_PRUNE_LOCK, prune_lock.first), prune_lock.second);
    }
    if (matmul_replay_context.has_value()) {
        batch.Write(DB_MATMUL_REPLAY_CONTEXT, *matmul_replay_context);
    }
    if (validation_epoch.has_value()) {
        batch.Write(DB_VALIDATION_EPOCH, *validation_epoch);
    }
    if (validation_epoch_pending.has_value()) {
        if (*validation_epoch_pending) {
            batch.Write(DB_VALIDATION_EPOCH_PENDING, uint8_t{1});
        } else {
            batch.Erase(DB_VALIDATION_EPOCH_PENDING);
        }
    }
    if (parked_reorg_branches != nullptr) {
        if (parked_reorg_branches->empty()) {
            batch.Erase(DB_PARKED_REORG_BRANCHES);
        } else {
            batch.Write(DB_PARKED_REORG_BRANCHES,
                        std::vector<uint256>{parked_reorg_branches->begin(),
                                             parked_reorg_branches->end()});
        }
    }
    if (validation_epoch_heal_watermark != nullptr) {
        if (validation_epoch_heal_watermark->has_value()) {
            batch.Write(DB_VALIDATION_EPOCH_HEAL_WATERMARK,
                        validation_epoch_heal_watermark->value());
        } else {
            batch.Erase(DB_VALIDATION_EPOCH_HEAL_WATERMARK);
        }
    }
    return WriteBatch(batch, true);
}

bool BlockTreeDB::WritePruneLock(const std::string& name, const node::PruneLockInfo& lock_info) {
    if (lock_info.temporary) return true;
    return Write(std::make_pair(DB_PRUNE_LOCK, name), lock_info);
}

bool BlockTreeDB::DeletePruneLock(const std::string& name) {
    return Erase(std::make_pair(DB_PRUNE_LOCK, name));
}

bool BlockTreeDB::WriteParkedReorgBranches(const std::set<uint256>& roots)
{
    if (roots.empty()) {
        return Erase(DB_PARKED_REORG_BRANCHES);
    }
    return Write(DB_PARKED_REORG_BRANCHES, std::vector<uint256>{roots.begin(), roots.end()});
}

bool BlockTreeDB::ReadParkedReorgBranches(std::set<uint256>& roots)
{
    if (!Exists(DB_PARKED_REORG_BRANCHES)) {
        roots.clear();
        return true;
    }
    std::vector<uint256> persisted_roots;
    if (!Read(DB_PARKED_REORG_BRANCHES, persisted_roots)) return false;
    roots = {persisted_roots.begin(), persisted_roots.end()};
    return true;
}

bool BlockTreeDB::WriteReorgRecoveryRecord(
    const std::optional<node::ReorgRecoveryRecord>& record)
{
    CDBBatch batch(*this);
    if (record.has_value()) {
        batch.Write(DB_REORG_RECOVERY_RECORD, *record);
    } else {
        batch.Erase(DB_REORG_RECOVERY_RECORD);
    }
    return WriteBatch(batch, /*fSync=*/true);
}

bool BlockTreeDB::WriteBoundedReorgPolicy(const node::BoundedReorgPolicyRecord& record)
{
    return Write(DB_BOUNDED_REORG_POLICY, record, /*fSync=*/true);
}

bool BlockTreeDB::ReadBoundedReorgPolicy(std::optional<node::BoundedReorgPolicyRecord>& record)
{
    if (!Exists(DB_BOUNDED_REORG_POLICY)) {
        record.reset();
        return true;
    }
    node::BoundedReorgPolicyRecord decoded;
    if (!Read(DB_BOUNDED_REORG_POLICY, decoded)) return false;
    record = std::move(decoded);
    return true;
}

bool BlockTreeDB::ReadReorgRecoveryRecord(
    std::optional<node::ReorgRecoveryRecord>& record)
{
    if (!Exists(DB_REORG_RECOVERY_RECORD)) {
        record.reset();
        return true;
    }
    node::ReorgRecoveryRecord decoded;
    if (!Read(DB_REORG_RECOVERY_RECORD, decoded)) return false;
    record = std::move(decoded);
    return true;
}

bool BlockTreeDB::ReadMatMulReplayContext(uint256& context)
{
    return Read(DB_MATMUL_REPLAY_CONTEXT, context);
}

bool BlockTreeDB::LoadPruneLocks(std::unordered_map<std::string, node::PruneLockInfo>& prune_locks, const util::SignalInterrupt& interrupt) {
    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    for (pcursor->Seek(DB_PRUNE_LOCK); pcursor->Valid(); pcursor->Next()) {
        if (interrupt) return false;

        std::pair<uint8_t, std::string> key;
        if ((!pcursor->GetKey(key)) || key.first != DB_PRUNE_LOCK) break;

        node::PruneLockInfo& lock_info = prune_locks[key.second];
        if (!pcursor->GetValue(lock_info)) {
            LogError("%s: failed to %s prune lock '%s'\n", __func__, "read", key.second);
            return false;
        }
        lock_info.temporary = false;
    }

    return true;
}

bool BlockTreeDB::WriteValidationEpoch(uint32_t epoch)
{
    return Write(DB_VALIDATION_EPOCH, epoch);
}

bool BlockTreeDB::ReadValidationEpoch(uint32_t& epoch)
{
    return Read(DB_VALIDATION_EPOCH, epoch);
}

bool BlockTreeDB::WriteValidationEpochPending(bool pending)
{
    if (pending) {
        return Write(DB_VALIDATION_EPOCH_PENDING, uint8_t{1});
    }
    return Erase(DB_VALIDATION_EPOCH_PENDING);
}

bool BlockTreeDB::ReadValidationEpochPending(bool& pending)
{
    if (!Exists(DB_VALIDATION_EPOCH_PENDING)) {
        pending = false;
        return true;
    }
    uint8_t value{0};
    if (!Read(DB_VALIDATION_EPOCH_PENDING, value)) return false;
    pending = value != 0;
    return true;
}

bool BlockTreeDB::WriteValidationEpochHealWatermark(std::optional<uint32_t> height)
{
    if (!height.has_value()) {
        return Erase(DB_VALIDATION_EPOCH_HEAL_WATERMARK);
    }
    return Write(DB_VALIDATION_EPOCH_HEAL_WATERMARK, *height);
}

bool BlockTreeDB::ReadValidationEpochHealWatermark(uint32_t& height)
{
    if (!Exists(DB_VALIDATION_EPOCH_HEAL_WATERMARK)) {
        height = 0;
        return true;
    }
    if (!Read(DB_VALIDATION_EPOCH_HEAL_WATERMARK, height)) return false;
    return true;
}

bool BlockTreeDB::WriteFlag(const std::string& name, bool fValue)
{
    return Write(std::make_pair(DB_FLAG, name), fValue ? uint8_t{'1'} : uint8_t{'0'});
}

bool BlockTreeDB::ReadFlag(const std::string& name, bool& fValue)
{
    uint8_t ch;
    if (!Read(std::make_pair(DB_FLAG, name), ch)) {
        return false;
    }
    fValue = ch == uint8_t{'1'};
    return true;
}

bool BlockTreeDB::LoadBlockIndexGuts(const Consensus::Params& consensusParams, std::function<CBlockIndex*(const uint256&)> insertBlockIndex, const util::SignalInterrupt& interrupt)
{
    AssertLockHeld(::cs_main);
    std::unique_ptr<CDBIterator> pcursor(NewIterator());
    pcursor->Seek(std::make_pair(DB_BLOCK_INDEX, uint256()));

    // Load m_block_index
    while (pcursor->Valid()) {
        if (interrupt) return false;
        std::pair<uint8_t, uint256> key;
        if (pcursor->GetKey(key) && key.first == DB_BLOCK_INDEX) {
            CDiskBlockIndex diskindex;
            if (pcursor->GetValue(diskindex)) {
                // Construct block index object
                CBlockIndex* pindexNew = insertBlockIndex(diskindex.ConstructBlockHash());
                pindexNew->pprev          = insertBlockIndex(diskindex.hashPrev);
                pindexNew->nHeight        = diskindex.nHeight;
                pindexNew->nFile          = diskindex.nFile;
                pindexNew->nDataPos       = diskindex.nDataPos;
                pindexNew->nUndoPos       = diskindex.nUndoPos;
                pindexNew->nVersion       = diskindex.nVersion;
                pindexNew->hashMerkleRoot = diskindex.hashMerkleRoot;
                pindexNew->nTime          = diskindex.nTime;
                pindexNew->nBits          = diskindex.nBits;
                pindexNew->nNonce         = diskindex.nNonce;
                pindexNew->nNonce64       = diskindex.nNonce64;
                pindexNew->matmul_digest  = diskindex.matmul_digest;
                pindexNew->matmul_dim     = diskindex.matmul_dim;
                pindexNew->seed_a         = diskindex.seed_a;
                pindexNew->seed_b         = diskindex.seed_b;
                pindexNew->mix_hash       = diskindex.mix_hash;
                pindexNew->nStatus        = diskindex.nStatus;
                pindexNew->nTx            = diskindex.nTx;

                if (consensusParams.fMatMulPOW) {
                    if (!CheckMatMulProofOfWork_Phase1(pindexNew->GetBlockHeader(), consensusParams)) {
                        LogError("%s: CheckMatMulProofOfWork_Phase1 failed: %s\n", __func__, pindexNew->ToString());
                        return false;
                    }
                } else if (!consensusParams.fKAWPOW && !CheckProofOfWork(pindexNew->GetBlockHash(), pindexNew->nBits, consensusParams)) {
                    LogError("%s: CheckProofOfWork failed: %s\n", __func__, pindexNew->ToString());
                    return false;
                }

                pcursor->Next();
            } else {
                LogError("%s: failed to read value\n", __func__);
                return false;
            }
        } else {
            break;
        }
    }

    return true;
}
} // namespace kernel

namespace node {

namespace {

/** Serialize one resolved ENC_RC episode shape into the context hash. */
void HashRCEpisodeShape(HashWriter& hasher, const matmul::v4::rc::RCEpisodeParams& e)
{
    hasher << e.rounds << e.d_head << e.n_q << e.n_ctx << e.L_lyr << e.d_model
           << e.d_ff << e.b_seq << e.T_leaf;
}

/** Serialize the resolved ENC_RC_COUPLED shape + digest-affecting options. */
void HashRCCoupShape(HashWriter& hasher, const matmul::v4::rc::RCCoupParams& c,
                     const matmul::v4::rc::RCCoupOptions& o)
{
    hasher << c.barriers << c.lobes << c.lobe_width << c.bank_pages
           << c.rows_per_lobe << c.pages_per_barrier_lobe
           << o.transcript_version << o.full_bank_schedule << o.material_exchange
           << o.exchange_rows << o.exchange_rounds;
    // Test-only shortcut hooks are NOT part of the consensus predicate and are
    // deliberately excluded (ResolveRCCoupOptions never sets them).
}

/**
 * Fixed probe ladder for the derived-shape fingerprint.
 *
 * Epoch indices relative to nMatMulRCHeight. The ladder straddles the ENC_RC
 * activation edge and both ends of the consensus-pinned growth table
 * (Consensus::Params::kRCGrowthTableLen == 40), so the derived episode shape is
 * sampled where the schedule can actually change it.
 *
 * Cost bound: ConsensusRCEpisodeParamsForHeight iterates e = 0..epoch and each
 * step is memoized, so the ladder is O(max_epoch^2) Q16 multiplies at worst.
 * Height clamping can only LOWER the resulting epoch index below the requested
 * one (clamping means INT32_MAX - nMatMulRCHeight < e * nRCScaleEpochBlocks, so
 * the realized epoch is < e), hence max_epoch <= 41 for every reachable
 * parameterization -- including nMatMulRCHeight == INT32_MAX, where every probe
 * collapses to epoch 0.
 */
constexpr int64_t kRCShapeProbeEpochs[]{0, 1, 2, 3, 5, 10, 20, 39, 40, 41};

} // namespace

uint256 ComputeMatMulReplayEpisodeShapeFingerprint(const CChainParams& params)
{
    const Consensus::Params& consensus{params.GetConsensus()};
    HashWriter hasher;
    hasher << std::string{"BTX_MATMUL_REPLAY_EPISODE_SHAPE"};

    const auto clamp_height = [](int64_t h) -> int32_t {
        if (h < 0) return 0;
        if (h > std::numeric_limits<int32_t>::max()) {
            return std::numeric_limits<int32_t>::max();
        }
        return static_cast<int32_t>(h);
    };
    const int64_t rc_height{consensus.nMatMulRCHeight};
    // A non-positive epoch length disables growth in RCScaleForHeight; use 1
    // here only so the probe ladder stays well-defined (the raw knob is hashed
    // separately, so the misconfiguration is still bound).
    const int64_t epoch_blocks{
        consensus.nRCScaleEpochBlocks > 0 ? int64_t{consensus.nRCScaleEpochBlocks} : 1};

    // Pre-activation probes: bind the "RC not yet live" shape too.
    for (const int64_t h : {int64_t{0}, int64_t{1}, rc_height - 1}) {
        const int32_t probe{clamp_height(h)};
        hasher << probe;
        HashRCEpisodeShape(hasher, matmul::v4::rc::ResolveRCEpisodeParams(consensus, probe));
    }
    for (const int64_t e : kRCShapeProbeEpochs) {
        const int32_t probe{clamp_height(rc_height + e * epoch_blocks)};
        hasher << probe;
        HashRCEpisodeShape(hasher, matmul::v4::rc::ResolveRCEpisodeParams(consensus, probe));
    }

    // ENC_RC_COUPLED shape is height-independent (profile x toydims only), so a
    // single resolution binds it. Included here so a change to the Make*RCCoup*
    // shape constructors is caught, not just a change to the selector knobs.
    HashRCCoupShape(hasher, matmul::v4::rc::ResolveRCCoupParams(consensus),
                    matmul::v4::rc::ResolveRCCoupOptions(consensus));
    return hasher.GetHash();
}

uint256 ComputeMatMulReplayAuthorityContext(const CChainParams& params)
{
    // This schema domain covers consensus-code changes that do not alter an
    // explicit parameter. Bump it whenever the selected replay predicate or
    // statement semantics change.
    //   v2 -> v3: bound the ENC_RC §R.7 scheduled-scaling knobs that feed
    //             ConsensusRCEpisodeParamsForHeight, plus a derived
    //             episode-shape fingerprint (see below).
    //   v3 -> v4: bind EncDr stall-recovery schedule (flag height, rescale,
    //             per-block parent nTime cap, clamped ASERT min interval).
    static constexpr uint32_t SCHEMA_VERSION{4};
    const Consensus::Params& consensus{params.GetConsensus()};
    HashWriter hasher;
    hasher << std::string{"BTX_MATMUL_REPLAY_AUTHORITY_CONTEXT"}
           << SCHEMA_VERSION
           << params.GenesisBlock().GetHash()
           // Header target/range and difficulty-schedule authority. Known
           // headers are not contextually rechecked on duplicate delivery, so
           // these must be bound alongside the expensive replay predicate.
           << consensus.powLimit
           << consensus.fPowAllowMinDifficultyBlocks
           << consensus.enforce_BIP94
           << consensus.fPowNoRetargeting
           << consensus.nPowTargetSpacing
           << consensus.nPowTargetTimespan
           << consensus.nPowTargetSpacingNormal
           << consensus.nPowTargetSpacingFastMs
           << consensus.nFastMineDifficultyScale
           << consensus.nFastMineHeight
           << consensus.nDgwAsymmetricClampHeight
           << consensus.nDgwEasingBoostHeight
           << consensus.nDgwWindowAlignmentHeight
           << consensus.nDgwSlewGuardHeight
           << consensus.nMatMulAsertHeight
           << consensus.nMatMulAsertHalfLife
           << consensus.nMatMulAsertBootstrapFactor
           << consensus.nMatMulAsertRetuneHeight
           << consensus.nMatMulAsertRetuneHardeningFactor
           << consensus.nMatMulAsertRetune2Height
           << consensus.nMatMulAsertRetune2TargetNum
           << consensus.nMatMulAsertRetune2TargetDen
           << consensus.nMatMulAsertHalfLifeUpgradeHeight
           << consensus.nMatMulAsertHalfLifeUpgrade
           << consensus.nMatMulPowLimitUpgradeHeight
           << consensus.powLimitUpgrade
           << consensus.nMatMulMaxFutureMtpDriftHeight
           << consensus.nMatMulMaxFutureMtpDrift
           << consensus.nMatMulTimewarpReconcileHeight
           << consensus.nMatMulStallRecoveryHeight
           << consensus.nMatMulStallRecoveryAsertNum
           << consensus.nMatMulStallRecoveryAsertDen
           << consensus.nMatMulMaxBlockTimeAdvance
           << consensus.nMatMulAsertClampedMinInterval
           << consensus.fMatMulPOW
           << consensus.fSkipMatMulValidation
           << consensus.nMatMulDimension
           << consensus.nMatMulTranscriptBlockSize
           << consensus.nMatMulNoiseRank
           << consensus.nMatMulMinDimension
           << consensus.nMatMulMaxDimension
           << consensus.nMatMulFieldModulus
           << consensus.nMatMulValidationWindow
           << consensus.nMatMulProofAssumeValidMinAge
           << consensus.fMatMulFreivaldsEnabled
           << consensus.nMatMulFreivaldsRounds
           << consensus.fMatMulRequireProductPayload
           << consensus.nMatMulFreivaldsBindingHeight
           << consensus.nMatMulProductDigestHeight
           << consensus.nMatMulNonceSeedHeight
           << consensus.nMatMulParentMtpSeedHeight
           << consensus.nMatMulPreHashEpsilonBits
           << consensus.nMatMulPreHashEpsilonBitsUpgradeHeight
           << consensus.nMatMulPreHashEpsilonBitsUpgrade
           << consensus.nMatMulV4Height
           << consensus.nMatMulV4MinDimension
           << consensus.nMatMulV4MaxDimension
           << consensus.nMatMulV4Dimension
           << consensus.nMatMulV4FreivaldsRounds
           << consensus.nMatMulV4TranscriptBlockSize
           << consensus.nMatMulV4AsertRescaleNum
           << consensus.nMatMulV4AsertRescaleDen
           << consensus.fMatMulV4FlatSketchReplay
           << consensus.nMatMulBMX4CHeight
           << consensus.nMatMulBMX4CAsertRescaleNum
           << consensus.nMatMulBMX4CAsertRescaleDen
           << consensus.nMatMulDRLTHeight
           << consensus.nMatMulConsensusQStar
           << consensus.nMatMulLTTranscriptBlockSize
           << consensus.nMatMulDRLTAsertRescaleNum
           << consensus.nMatMulDRLTAsertRescaleDen
           << consensus.fMatMulLTSealAsPoW
           << consensus.nMatMulRCHeight
           << consensus.nMatMulRCAsertRescaleNum
           << consensus.nMatMulRCAsertRescaleDen
           << consensus.nMatMulRCProfile
           << consensus.nMatMulRCProfile2FullyVerifyTerminalRound
           << consensus.fMatMulRCUseToyDims
           << consensus.nMatMulRCCoupledHeight
           << consensus.nMatMulRCCoupledAsertRescaleNum
           << consensus.nMatMulRCCoupledAsertRescaleDen
           << consensus.nMatMulRCCoupledProfile
           << consensus.fMatMulRCCoupledUseToyDims
           << consensus.nMatMulHeaderPoWDiscountBits
           << consensus.hashMatMulRCStage3ProgramRegistryAlgRoot
           << consensus.hashMatMulRCStage3ProgramRegistryShaAuditRoot
           << consensus.hashMatMulRCStage3ProgramRegistryBinding;

    // --- ENC_RC §R.7 scheduled scaling (raw knobs) ---
    // These select the replay episode SHAPE via
    // ConsensusRCEpisodeParamsForHeight -> RCScaleForHeight, i.e. they are part
    // of the PoW predicate. They are inert today because
    // kRCGrowthScheduleEnabled is compile-time false,
    // but an unhashed predicate input is a latent silent-skip: a node that
    // retuned them after the flag flipped would keep trusting persisted
    // BLOCK_EXACT_REPLAY_VERIFIED verdicts computed under the old shape.
    //
    // nRCBrakeDeltaPct is NOT read by any current derivation -- the chainwork
    // brake is OMITTED (A3 / F6: BrakeAllowsStep ignores params, and
    // ResolveRCEpisodeParams takes the empty-brake overload). It is bound here
    // anyway so that reintroducing the brake cannot silently become a predicate
    // change that this context misses.
    hasher << static_cast<uint64_t>(Consensus::Params::kRCGrowthTableLen)
           << consensus.nRCScaleEpochBlocks
           << consensus.nRCScaleHardCapResBytes
           << consensus.nRCScaleHardCapCapBytes
           << consensus.nRCBrakeDeltaPct;
    // std::array<int64_t, N> has no Serialize overload (only byte arrays), so
    // the tables are hashed element-wise.
    for (size_t i = 0; i < Consensus::Params::kRCGrowthTableLen; ++i) {
        hasher << consensus.nRCGrowthResTableQ16[i]
               << consensus.nRCGrowthCapTableQ16[i];
    }

    // --- Derived episode shape ---
    // The raw knobs above bind the schedule's INPUTS. This binds its OUTPUT at a
    // fixed probe ladder, which additionally covers inputs that are not in
    // Consensus::Params at all: kRCGrowthScheduleEnabled, kRCW0Res / kRCW0Cap,
    // kRCQueryPerHead, the frozen kRC{Rounds,HeadDim,Layers,ModelDim,
    // TileLeafBytes} dims, the epoch-invariant fallback rules, and the coupled
    // Make*RCCoup* shapes. Neither alone is sufficient: the ladder samples
    // heights (a mid-table growth entry can be masked by the hard-cap ratchet),
    // and the knobs cannot see a change to the derivation code.
    hasher << ComputeMatMulReplayEpisodeShapeFingerprint(params);
    return hasher.GetHash();
}

MatMulReplayContextMigration ReconcileMatMulReplayAuthorityContext(
    std::span<CBlockIndex* const> indices,
    const std::optional<uint256>& persisted_context,
    const uint256& current_context,
    std::set<CBlockIndex*>& dirty_indices)
{
    AssertLockHeld(::cs_main);
    const bool context_matches{
        persisted_context.has_value() && *persisted_context == current_context};

    size_t cleared_trusted{0};
    size_t cleared_exact{0};
    for (CBlockIndex* index : indices) {
        if (index == nullptr) {
            continue;
        }
        if (!context_matches &&
            (index->nStatus & BLOCK_EXACT_REPLAY_VERIFIED) != 0) {
            index->nStatus &= ~BLOCK_EXACT_REPLAY_VERIFIED;
            dirty_indices.insert(index);
            ++cleared_exact;
        }
        // Trusted attestations are local-policy authority for CPU archives.
        // Preserve the bit only on a trusted mirror whose durable archive
        // still proves pin quorum under the current chain id, replay
        // context, signer set, and threshold. Consensus miners (including
        // a datadir that flipped mirror→consensus) must not keep
        // pin-minted nAuthenticatedChainWork.
        if ((index->nStatus & BLOCK_TRUSTED_REPLAY_ATTESTED) == 0) {
            continue;
        }
        if (node::matmul_trusted::IsTrustedMirror() &&
            index->phashBlock != nullptr &&
            node::matmul_trusted::HasQuorum(index->GetBlockHash(), index->nHeight)) {
            continue;
        }
        index->nStatus &= ~BLOCK_TRUSTED_REPLAY_ATTESTED;
        dirty_indices.insert(index);
        ++cleared_trusted;
    }
    return {
        context_matches
            ? MatMulReplayContextDisposition::MATCHED
            : MatMulReplayContextDisposition::MIGRATED,
        cleared_trusted,
        cleared_exact};
}

void RecomputeMatMulAuthenticatedChainWork(
    std::span<CBlockIndex* const> indices,
    const Consensus::Params& params)
{
    AssertLockHeld(::cs_main);
    std::vector<CBlockIndex*> ordered{indices.begin(), indices.end()};
    std::sort(ordered.begin(), ordered.end(), CBlockIndexHeightOnlyComparator{});
    for (CBlockIndex* index : ordered) {
        if (index != nullptr) UpdateAuthenticatedChainWork(*index, params);
    }
}

// Randomized equal-work tie-breaking state (see blockstorage.h). Default ON
// through startup argument handling, with explicit opt-out for legacy behavior.
// These are set once at startup via SetRandomTiebreak() and then treated as
// immutable for the life of the process, which is what makes the comparator a
// stable strict-weak-ordering safe for use as a std::set comparator.
bool g_random_tiebreak_enabled{false};
uint256 g_tiebreak_seed{};

void SetRandomTiebreak(bool enabled, const uint256* seed)
{
    g_random_tiebreak_enabled = enabled;
    if (!enabled) return;
    if (seed != nullptr && !seed->IsNull()) {
        g_tiebreak_seed = *seed;
    } else if (g_tiebreak_seed.IsNull()) {
        // Fresh per-node secret; never persisted, never sent on the wire.
        g_tiebreak_seed = GetRandHash();
    }
}

//! Per-node, per-block tie-break key: Hash(seed || blockhash). Smaller key wins.
//! Deterministic for a fixed seed (stable set ordering) but unpredictable to an
//! attacker who does not know this node's seed.
static uint256 TiebreakKey(const CBlockIndex* p)
{
    return Hash(g_tiebreak_seed, p->GetBlockHash());
}

bool CBlockIndexWorkComparator::operator()(const CBlockIndex* pa, const CBlockIndex* pb) const
{
    // First sort by most total work, ...
    if (pa->nChainWork != pb->nChainWork) {
        return pa->nChainWork < pb->nChainWork;
    }

    // ... then, among EQUAL-work tips, by an explicit preciousblock call. Only it
    // gives negative ids; the latest call gives the smallest one. The operator's
    // choice comes before the random key below, which would undo it.
    const int32_t precious_a{std::min(pa->nSequenceId, 0)};
    const int32_t precious_b{std::min(pb->nSequenceId, 0)};
    if (precious_a != precious_b) return precious_a > precious_b;

    // ... then break the tie. Selfish-mining mitigation:
    // when -randomtiebreak is enabled, choose by a per-node random key instead of
    // first-seen (nSequenceId). This is a node-local policy on equal-work tips only
    // and never overrides the strictly-more-work rule above, so it is consensus
    // compatible and needs no fork height. The block with the SMALLER key is
    // preferred, i.e. compares "greater" in this set (rbegin() == best candidate).
    if (g_random_tiebreak_enabled && pa->phashBlock != nullptr && pb->phashBlock != nullptr) {
        const uint256 ka{TiebreakKey(pa)};
        const uint256 kb{TiebreakKey(pb)};
        const int cmp{ka.Compare(kb)};
        if (cmp != 0) {
            // pa is "less" (worse) when its key is larger, so the smaller-key
            // block sorts greatest and is the preferred (rbegin) candidate.
            return cmp > 0;
        }
        // Equal keys (astronomically unlikely): fall through to the deterministic
        // tie-breakers below so the ordering remains strict and total.
    }

    // ... then by earliest activatable time, ...
    if (pa->nSequenceId != pb->nSequenceId) {
        return pa->nSequenceId > pb->nSequenceId;
    }

    // Use pointer address as tie breaker (should only happen with blocks
    // loaded from disk, as those share the same id: 0 for blocks on the
    // best chain, 1 for all others).
    return pa > pb;
}

bool CBlockIndexHeightOnlyComparator::operator()(const CBlockIndex* pa, const CBlockIndex* pb) const
{
    return pa->nHeight < pb->nHeight;
}

/** The number of blocks to keep below the deepest prune lock.
 *  There is nothing special about this number. It is higher than what we
 *  expect to see in regular mainnet reorgs, but not so high that it would
 *  noticeably interfere with the pruning mechanism.
 * */
static constexpr int PRUNE_LOCK_BUFFER{10};

static int NextBlockHeightOrLimit(int current_height)
{
    if (current_height == std::numeric_limits<int>::max()) return std::numeric_limits<int>::max();
    return current_height + 1;
}

std::vector<CBlockIndex*> BlockManager::GetAllBlockIndices()
{
    AssertLockHeld(cs_main);
    std::vector<CBlockIndex*> rv;
    rv.reserve(m_block_index.size());
    for (auto& [_, block_index] : m_block_index) {
        rv.push_back(&block_index);
    }
    return rv;
}

std::vector<const CBlockIndex*> BlockManager::GetAllBlockIndices() const
{
    AssertLockHeld(cs_main);
    std::vector<const CBlockIndex*> rv;
    rv.reserve(m_block_index.size());
    for (const auto& [_, block_index] : m_block_index) {
        rv.push_back(&block_index);
    }
    return rv;
}

void BlockManager::ForEachBlockChild(
    CBlockIndex& parent,
    const std::function<void(CBlockIndex&)>& visit)
{
    AssertLockHeld(cs_main);
    const auto it{m_block_children.find(&parent)};
    if (it == m_block_children.end()) return;
    for (CBlockIndex* child : it->second) {
        visit(*child);
    }
}

CBlockIndex* BlockManager::LookupBlockIndex(const uint256& hash)
{
    AssertLockHeld(cs_main);
    BlockMap::iterator it = m_block_index.find(hash);
    return it == m_block_index.end() ? nullptr : &it->second;
}

const CBlockIndex* BlockManager::LookupBlockIndex(const uint256& hash) const
{
    AssertLockHeld(cs_main);
    BlockMap::const_iterator it = m_block_index.find(hash);
    return it == m_block_index.end() ? nullptr : &it->second;
}

CBlockIndex* BlockManager::AddToBlockIndex(const CBlockHeader& block, CBlockIndex*& best_header)
{
    AssertLockHeld(cs_main);

    auto [mi, inserted] = m_block_index.try_emplace(block.GetHash(), block);
    if (!inserted) {
        return &mi->second;
    }
    CBlockIndex* pindexNew = &(*mi).second;

    // We assign the sequence id to blocks only when the full data is available,
    // to avoid miners withholding blocks but broadcasting headers, to get a
    // competitive advantage.
    pindexNew->nSequenceId = SEQ_ID_INIT_FROM_DISK;
    // First-seen is this node's wall clock, not attacker nTime. Disk-loaded
    // indexes keep nTimeReceived=0 (InsertBlockIndex / LoadBlockIndexGuts).
    pindexNew->nTimeReceived = GetTime();

    pindexNew->phashBlock = &((*mi).first);
    BlockMap::iterator miPrev = m_block_index.find(block.hashPrevBlock);
    if (miPrev != m_block_index.end()) {
        pindexNew->pprev = &(*miPrev).second;
        m_block_children[pindexNew->pprev].push_back(pindexNew);
        pindexNew->nHeight = NextBlockHeightOrLimit(pindexNew->pprev->nHeight);
        pindexNew->BuildSkip();
    }
    pindexNew->nTimeMax = (pindexNew->pprev ? std::max(pindexNew->pprev->nTimeMax, pindexNew->nTime) : pindexNew->nTime);
    pindexNew->nChainWork = (pindexNew->pprev ? pindexNew->pprev->nChainWork : 0) + GetBlockProof(*pindexNew);
    // Audit P0.1/C1: a freshly added header is only BLOCK_VALID_TREE, so at MatMul
    // heights it contributes zero AUTHENTICATED work until its body validates
    // (promoted later in ReceivedBlockTransactions). Pre-MatMul heights contribute
    // full work here, keeping nAuthenticatedChainWork == nChainWork identical.
    UpdateAuthenticatedChainWork(*pindexNew, GetConsensus());
    pindexNew->RaiseValidity(BLOCK_VALID_TREE);
    // A MatMul header that has only passed the compact-target precheck is
    // not most-work. Promotion waits until the body raises validity.
    const Consensus::Params& consensus{GetConsensus()};
    const bool phase1_must_not_lead{
        consensus.fMatMulPOW &&
        pindexNew->nHeight >= consensus.nMatMulPhase1HeaderNotMostWorkHeight &&
        (pindexNew->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_TRANSACTIONS &&
        (pindexNew->nStatus & (BLOCK_EXACT_REPLAY_VERIFIED | BLOCK_TRUSTED_REPLAY_ATTESTED)) == 0 &&
        !MatMulDigestBelowTargetAuthenticatesWork(block, consensus)};
    if (!phase1_must_not_lead &&
        (best_header == nullptr || PreferMostWorkHeader(*best_header, *pindexNew))) {
        best_header = pindexNew;
    }

    m_dirty_blockindex.insert(pindexNew);

    return pindexNew;
}

void BlockManager::PruneOneBlockFile(const int fileNumber)
{
    AssertLockHeld(cs_main);
    LOCK(cs_LastBlockFile);

    for (auto& entry : m_block_index) {
        CBlockIndex* pindex = &entry.second;
        if (pindex->nFile == fileNumber) {
            pindex->nStatus &= ~BLOCK_HAVE_DATA;
            pindex->nStatus &= ~BLOCK_HAVE_UNDO;
            pindex->nFile = 0;
            pindex->nDataPos = 0;
            pindex->nUndoPos = 0;
            m_dirty_blockindex.insert(pindex);

            // Prune from m_blocks_unlinked -- any block we prune would have
            // to be downloaded again in order to consider its chain, at which
            // point it would be considered as a candidate for
            // m_blocks_unlinked or setBlockIndexCandidates.
            auto range = m_blocks_unlinked.equal_range(pindex->pprev);
            while (range.first != range.second) {
                std::multimap<CBlockIndex*, CBlockIndex*>::iterator _it = range.first;
                range.first++;
                if (_it->second == pindex) {
                    m_blocks_unlinked_members.erase(pindex);
                    m_blocks_unlinked.erase(_it);
                }
            }
        }
    }

    m_blockfile_info.at(fileNumber) = CBlockFileInfo{};
    m_dirty_fileinfo.insert(fileNumber);
}

bool BlockManager::DoPruneLocksForbidPruning(const CBlockFileInfo& block_file_info)
{
    AssertLockHeld(cs_main);
    for (const auto& prune_lock : m_prune_locks) {
        if (prune_lock.second.height_first == std::numeric_limits<uint64_t>::max()) continue;
        // Remove the buffer and one additional block here to get actual height that is outside of the buffer
        const uint64_t lock_height{(prune_lock.second.height_first <= PRUNE_LOCK_BUFFER + 1) ? 1 : (prune_lock.second.height_first - PRUNE_LOCK_BUFFER - 1)};
        const uint64_t lock_height_last{SaturatingAdd(prune_lock.second.height_last, (uint64_t)PRUNE_LOCK_BUFFER)};
        if (block_file_info.nHeightFirst > lock_height_last) continue;
        if (block_file_info.nHeightLast <= lock_height) continue;
        // TO-DO: Check each block within the file against the prune_lock range

        LogDebug(BCLog::PRUNE, "%s limited pruning to height %d\n", prune_lock.first, lock_height);
        return true;
    }
    return false;
}

void BlockManager::FindFilesToPruneManual(
    std::set<int>& setFilesToPrune,
    int nManualPruneHeight,
    const Chainstate& chain,
    ChainstateManager& chainman)
{
    assert(IsPruneMode() && nManualPruneHeight > 0);

    LOCK2(cs_main, cs_LastBlockFile);
    if (chain.m_chain.Height() < 0) {
        return;
    }

    const auto [min_block_to_prune, last_block_can_prune] = chainman.GetPruneRange(chain, nManualPruneHeight);

    int count = 0;
    for (int fileNumber = 0; fileNumber < this->MaxBlockfileNum(); fileNumber++) {
        const auto& fileinfo = m_blockfile_info[fileNumber];
        if (fileinfo.nSize == 0 || fileinfo.nHeightLast > (unsigned)last_block_can_prune || fileinfo.nHeightFirst < (unsigned)min_block_to_prune) {
            continue;
        }

        if (DoPruneLocksForbidPruning(m_blockfile_info[fileNumber])) continue;

        PruneOneBlockFile(fileNumber);
        setFilesToPrune.insert(fileNumber);
        count++;
    }
    LogPrintf("[%s] Prune (Manual): prune_height=%d removed %d blk/rev pairs\n",
        chain.GetRole(), last_block_can_prune, count);
}

uint64_t BlockManager::GetPruneTargetForChainstate(const Chainstate& chain, ChainstateManager& chainman) const
{
    const auto number_of_chainstates{chainman.GetAll().size()};
    const uint64_t min_overall_target{MIN_DISK_SPACE_FOR_BLOCK_FILES * number_of_chainstates};
    auto target = std::max(min_overall_target, GetPruneTarget());
    uint64_t target_boost{0};
    if (m_opts.prune_target_during_init > -1 && chainman.IsInitialBlockDownload()) {
        if ((uint64_t)m_opts.prune_target_during_init <= target) {
            target = std::max(min_overall_target, (uint64_t)m_opts.prune_target_during_init);
        } else if (chain.GetRole() != ChainstateRole::ASSUMEDVALID) {
            // Only the background/normal gets the benefit
            // NOTE: This assumes only one such chainstate exists
            target_boost = m_opts.prune_target_during_init - target;
        }
    }
    // Distribute our -prune budget over all chainstates.
    target = (target / number_of_chainstates) + target_boost;
    return target;
}

void BlockManager::FindFilesToPrune(
    std::set<int>& setFilesToPrune,
    int last_prune,
    const Chainstate& chain,
    ChainstateManager& chainman)
{
    LOCK2(cs_main, cs_LastBlockFile);
    const auto target{GetPruneTargetForChainstate(chain, chainman)};

    if (chain.m_chain.Height() < 0 || target == 0 || !chainman.m_best_header) {
        return;
    }
    const uint64_t target_sync_height = chainman.m_best_header->nHeight;
    if (static_cast<uint64_t>(chain.m_chain.Height()) <= chainman.GetParams().PruneAfterHeight()) {
        return;
    }

    const auto [min_block_to_prune, last_block_can_prune] = chainman.GetPruneRange(chain, last_prune);

    uint64_t nCurrentUsage = CalculateCurrentUsage();
    // We don't check to prune until after we've allocated new space for files
    // So we should leave a buffer under our target to account for another allocation
    // before the next pruning.
    uint64_t nBuffer = BLOCKFILE_CHUNK_SIZE + UNDOFILE_CHUNK_SIZE;
    uint64_t nBytesToPrune;
    int count = 0;

    if (nCurrentUsage + nBuffer >= target) {
        // On a prune event, the chainstate DB is flushed.
        // To avoid excessive prune events negating the benefit of high dbcache
        // values, we should not prune too rapidly.
        // So when pruning in IBD, increase the buffer to avoid a re-prune too soon.
        const auto chain_tip_height = chain.m_chain.Height();
        if (chainman.IsInitialBlockDownload() && target_sync_height > (uint64_t)chain_tip_height) {
            // Since this is only relevant during IBD, we assume blocks are at least 1 MB on average
            static constexpr uint64_t average_block_size = 1000000;  /* 1 MB */
            const uint64_t remaining_blocks = target_sync_height - chain_tip_height;
            nBuffer += average_block_size * remaining_blocks;
        }

        for (int fileNumber = 0; fileNumber < this->MaxBlockfileNum(); fileNumber++) {
            const auto& fileinfo = m_blockfile_info[fileNumber];
            nBytesToPrune = fileinfo.nSize + fileinfo.nUndoSize;

            if (fileinfo.nSize == 0) {
                continue;
            }

            if (nCurrentUsage + nBuffer < target) { // are we below our target?
                break;
            }

            // don't prune files that could have a block that's not within the allowable
            // prune range for the chain being pruned.
            if (fileinfo.nHeightLast > (unsigned)last_block_can_prune || fileinfo.nHeightFirst < (unsigned)min_block_to_prune) {
                continue;
            }

            if (DoPruneLocksForbidPruning(m_blockfile_info[fileNumber])) continue;

            PruneOneBlockFile(fileNumber);
            // Queue up the files for removal
            setFilesToPrune.insert(fileNumber);
            nCurrentUsage -= nBytesToPrune;
            count++;
        }
    }

    LogDebug(BCLog::PRUNE, "[%s] target=%dMiB actual=%dMiB diff=%dMiB min_height=%d max_prune_height=%d removed %d blk/rev pairs\n",
             chain.GetRole(), target / 1024 / 1024, nCurrentUsage / 1024 / 1024,
             (int64_t(target) - int64_t(nCurrentUsage)) / 1024 / 1024,
             min_block_to_prune, last_block_can_prune, count);
}

bool BlockManager::PruneLockExists(const std::string& name) const {
    return m_prune_locks.count(name);
}

bool BlockManager::UpdatePruneLock(const std::string& name, const PruneLockInfo& lock_info, const bool sync) {
    AssertLockHeld(::cs_main);
    if (sync) {
        if (!m_block_tree_db->WritePruneLock(name, lock_info)) {
            LogError("%s: failed to %s prune lock '%s'\n", __func__, "write", name);
            return false;
        }
    }
    PruneLockInfo& stored_lock_info = m_prune_locks[name];
    if (lock_info.temporary && !stored_lock_info.temporary) {
        // Erase non-temporary lock from disk
        if (!m_block_tree_db->DeletePruneLock(name)) {
            LogError("%s: failed to %s prune lock '%s'\n", __func__, "erase", name);
            return false;
        }
    }
    stored_lock_info = lock_info;
    return true;
}

bool BlockManager::DeletePruneLock(const std::string& name)
{
    AssertLockHeld(::cs_main);
    m_prune_locks.erase(name);

    // Since there is no reasonable expectation for any follow-up to this prune lock, actually ensure it gets committed to disk immediately
    if (!m_block_tree_db->DeletePruneLock(name)) {
        LogError("%s: failed to %s prune lock '%s'\n", __func__, "erase", name);
        return false;
    }
    return true;
}

CBlockIndex* BlockManager::InsertBlockIndex(const uint256& hash)
{
    AssertLockHeld(cs_main);

    if (hash.IsNull()) {
        return nullptr;
    }

    const auto [mi, inserted]{m_block_index.try_emplace(hash)};
    CBlockIndex* pindex = &(*mi).second;
    if (inserted) {
        pindex->phashBlock = &((*mi).first);
    }
    return pindex;
}

bool BlockManager::LoadBlockIndex(
    const std::optional<uint256>& snapshot_blockhash,
    const std::optional<AssumeutxoData>& attested_assumeutxo)
{
    if (!m_block_tree_db->LoadBlockIndexGuts(
            GetConsensus(), [this](const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(cs_main) { return this->InsertBlockIndex(hash); }, m_interrupt)) {
        return false;
    }

    // LoadBlockIndexGuts fills parent pointers while entries are deserialized.
    // Build adjacency once after that pass; subsequent AddToBlockIndex calls
    // maintain it incrementally.
    m_block_children.clear();
    for (auto& [_, block_index] : m_block_index) {
        if (block_index.pprev != nullptr) {
            m_block_children[block_index.pprev].push_back(&block_index);
        }
    }

    if (!m_block_tree_db->LoadPruneLocks(m_prune_locks, m_interrupt)) return false;

    if (snapshot_blockhash) {
        CBlockIndex* base{LookupBlockIndex(*snapshot_blockhash)};
        std::optional<AssumeutxoData> maybe_au_data;
        if (attested_assumeutxo) {
            if (attested_assumeutxo->blockhash != *snapshot_blockhash) {
                m_opts.notifications.fatalError(
                    _("Attested snapshot metadata does not match the snapshot base blockhash."));
                return false;
            }
            maybe_au_data = attested_assumeutxo;
        } else {
            maybe_au_data = GetParams().AssumeutxoForBlockhash(*snapshot_blockhash);
        }
        if (!maybe_au_data && GetParams().IsMockableChain() && base != nullptr) {
            maybe_au_data = GetParams().AssumeutxoForHeight(base->nHeight);
            if (maybe_au_data) {
                LogPrintf("[snapshot] mockable chain resolving snapshot base hash %s at height %d via height-only assumeutxo match\n",
                    snapshot_blockhash->ToString(),
                    base->nHeight);
            }
        }
        if (!maybe_au_data) {
            m_opts.notifications.fatalError(strprintf(_("Assumeutxo data not found for the given blockhash '%s'."), snapshot_blockhash->ToString()));
            return false;
        }
        const AssumeutxoData& au_data = *Assert(maybe_au_data);
        m_snapshot_height = au_data.height;
        if (base == nullptr) {
            m_opts.notifications.fatalError(strprintf(_("Snapshot base blockhash '%s' not found in block index."), snapshot_blockhash->ToString()));
            return false;
        }

        // Since m_chain_tx_count (responsible for estimated progress) isn't persisted
        // to disk, we must bootstrap the value for assumedvalid chainstates
        // from the hardcoded assumeutxo chainparams.
        base->m_chain_tx_count = au_data.m_chain_tx_count;
        LogPrintf("[snapshot] set m_chain_tx_count=%d for %s\n", au_data.m_chain_tx_count, snapshot_blockhash->ToString());
    } else {
        // If this isn't called with a snapshot blockhash, make sure the cached snapshot height
        // is null. This is relevant during snapshot completion, when the blockman may be loaded
        // with a height that then needs to be cleared after the snapshot is fully validated.
        m_snapshot_height.reset();
    }

    Assert(m_snapshot_height.has_value() == snapshot_blockhash.has_value());

    // Calculate nChainWork
    std::vector<CBlockIndex*> vSortedByHeight{GetAllBlockIndices()};
    std::sort(vSortedByHeight.begin(), vSortedByHeight.end(),
              CBlockIndexHeightOnlyComparator());

    CBlockIndex* previous_index{nullptr};
    for (CBlockIndex* pindex : vSortedByHeight) {
        if (m_interrupt) return false;
        const int expected_height = previous_index ? NextBlockHeightOrLimit(previous_index->nHeight) : 0;
        if (previous_index && pindex->nHeight > expected_height) {
            LogError("%s: block index is non-contiguous, index of height %d missing\n", __func__, expected_height);
            return false;
        }
        previous_index = pindex;
        pindex->nChainWork = (pindex->pprev ? pindex->pprev->nChainWork : 0) + GetBlockProof(*pindex);
        // Audit P0.1/C1: deterministically recompute authenticated chainwork from
        // persisted nStatus. This is the restart path -- height-ordered so pprev is
        // always finalized first. Reproduces exactly what the incremental
        // AddToBlockIndex/ReceivedBlockTransactions maintenance built at runtime.
        UpdateAuthenticatedChainWork(*pindex, GetConsensus());
        pindex->nTimeMax = (pindex->pprev ? std::max(pindex->pprev->nTimeMax, pindex->nTime) : pindex->nTime);

        // We can link the chain of blocks for which we've received transactions at some point, or
        // blocks that are assumed-valid on the basis of snapshot load (see
        // PopulateAndValidateSnapshot()).
        // Pruned nodes may have deleted the block.
        if (pindex->nTx > 0) {
            if (pindex->pprev) {
                if (m_snapshot_height && pindex->nHeight == *m_snapshot_height &&
                        pindex->GetBlockHash() == *snapshot_blockhash) {
                    // Should have been set above; don't disturb it with code below.
                    Assert(pindex->m_chain_tx_count > 0);
                    // The hardcoded chain transaction count does not mean that
                    // the background chainstate has processed this block's
                    // parents. Keep an already-stored snapshot base linked to
                    // its missing parent so normal candidate propagation can
                    // resume after restart.
                    if ((pindex->nStatus & BLOCK_HAVE_DATA) &&
                        !pindex->pprev->HaveNumChainTxs()) {
                        AddUnlinkedBlock(pindex);
                    }
                } else if (pindex->pprev->m_chain_tx_count > 0) {
                    pindex->m_chain_tx_count = pindex->pprev->m_chain_tx_count + pindex->nTx;
                } else {
                    pindex->m_chain_tx_count = 0;
                    if (pindex->nStatus & BLOCK_HAVE_DATA) {
                        AddUnlinkedBlock(pindex);
                    }
                }
            } else {
                pindex->m_chain_tx_count = pindex->nTx;
            }
        }
        if (!(pindex->nStatus & BLOCK_FAILED_MASK) && pindex->pprev && (pindex->pprev->nStatus & BLOCK_FAILED_MASK)) {
            pindex->nStatus |= BLOCK_FAILED_CHILD;
            m_dirty_blockindex.insert(pindex);
        }
        if (pindex->pprev) {
            pindex->BuildSkip();
        }
    }

    return true;
}

void BlockManager::AddUnlinkedBlock(CBlockIndex* block)
{
    AssertLockHeld(cs_main);
    Assume(block != nullptr);
    Assume(block->nStatus & BLOCK_HAVE_DATA);
    if (!m_blocks_unlinked_members.insert(block).second) return;
    m_blocks_unlinked.emplace(block->pprev, block);
}

bool BlockManager::WriteBlockIndexDB(std::optional<uint32_t> validation_epoch,
                                    std::optional<bool> validation_epoch_pending,
                                    const std::set<uint256>* parked_reorg_branches,
                                    const std::optional<uint32_t>* validation_epoch_heal_watermark)
{
    AssertLockHeld(::cs_main);
    std::vector<std::pair<int, const CBlockFileInfo*>> vFiles;
    vFiles.reserve(m_dirty_fileinfo.size());
    for (std::set<int>::iterator it = m_dirty_fileinfo.begin(); it != m_dirty_fileinfo.end();) {
        vFiles.emplace_back(*it, &m_blockfile_info[*it]);
        m_dirty_fileinfo.erase(it++);
    }
    std::vector<const CBlockIndex*> vBlocks;
    vBlocks.reserve(m_dirty_blockindex.size());
    for (std::set<CBlockIndex*>::iterator it = m_dirty_blockindex.begin(); it != m_dirty_blockindex.end();) {
        vBlocks.push_back(*it);
        m_dirty_blockindex.erase(it++);
    }
    int max_blockfile = WITH_LOCK(cs_LastBlockFile, return this->MaxBlockfileNum());
    if (!m_block_tree_db->WriteBatchSync(
            vFiles, max_blockfile, vBlocks, m_prune_locks,
            m_pending_matmul_replay_context, validation_epoch,
            validation_epoch_pending, parked_reorg_branches,
            validation_epoch_heal_watermark)) {
        return false;
    }
    m_pending_matmul_replay_context.reset();
    return true;
}

bool BlockManager::LoadBlockIndexDB(
    const std::optional<uint256>& snapshot_blockhash,
    const std::optional<AssumeutxoData>& attested_assumeutxo)
{
    if (!LoadBlockIndex(snapshot_blockhash, attested_assumeutxo)) {
        return false;
    }
    const uint256 current_replay_context{
        ComputeMatMulReplayAuthorityContext(GetParams())};
    uint256 stored_replay_context;
    const std::optional<uint256> persisted_replay_context{
        m_block_tree_db->ReadMatMulReplayContext(stored_replay_context)
            ? std::optional<uint256>{stored_replay_context}
            : std::nullopt};
    std::vector<CBlockIndex*> all_indices{GetAllBlockIndices()};
    const MatMulReplayContextMigration replay_migration{
        ReconcileMatMulReplayAuthorityContext(
            all_indices, persisted_replay_context,
            current_replay_context, m_dirty_blockindex)};
    if (replay_migration.disposition ==
        MatMulReplayContextDisposition::MIGRATED) {
        m_pending_matmul_replay_context = current_replay_context;
        LogPrintf(
            "MatMul replay authority context initialized/changed; "
            "cleared_exact_replay=%u cleared_trusted=%u (no -reindex)\n",
            static_cast<unsigned>(replay_migration.cleared_exact_replay_status),
            static_cast<unsigned>(replay_migration.cleared_trusted_status));
    }
    if (replay_migration.cleared_trusted_status != 0 ||
        replay_migration.cleared_exact_replay_status != 0) {
        // LoadBlockIndex derived authenticated work before current signer
        // provenance was reconciled. Demote the changed blocks and every
        // descendant parent-first before ChainstateManager selects its best
        // header or populates download/candidate state.
        RecomputeMatMulAuthenticatedChainWork(all_indices, GetConsensus());
    }
    int max_blockfile_num{0};

    // Load block file info
    m_block_tree_db->ReadLastBlockFile(max_blockfile_num);
    m_blockfile_info.resize(max_blockfile_num + 1);
    LogPrintf("%s: last block file = %i\n", __func__, max_blockfile_num);
    for (int nFile = 0; nFile <= max_blockfile_num; nFile++) {
        m_block_tree_db->ReadBlockFileInfo(nFile, m_blockfile_info[nFile]);
    }
    LogPrintf("%s: last block file info: %s\n", __func__, m_blockfile_info[max_blockfile_num].ToString());
    for (int nFile = max_blockfile_num + 1; true; nFile++) {
        CBlockFileInfo info;
        if (m_block_tree_db->ReadBlockFileInfo(nFile, info)) {
            m_blockfile_info.push_back(info);
        } else {
            break;
        }
    }

    // Check presence of blk files
    LogPrintf("Checking all blk files are present...\n");
    std::set<int> setBlkDataFiles;
    for (const auto& [_, block_index] : m_block_index) {
        if (block_index.nStatus & BLOCK_HAVE_DATA) {
            setBlkDataFiles.insert(block_index.nFile);
        }
    }
    for (std::set<int>::iterator it = setBlkDataFiles.begin(); it != setBlkDataFiles.end(); it++) {
        FlatFilePos pos(*it, 0);
        if (OpenBlockFile(pos, true).IsNull()) {
            return false;
        }
    }

    {
        // Initialize the blockfile cursors.
        LOCK(cs_LastBlockFile);
        for (size_t i = 0; i < m_blockfile_info.size(); ++i) {
            const auto last_height_in_file = m_blockfile_info[i].nHeightLast;
            m_blockfile_cursors[BlockfileTypeForHeight(last_height_in_file)] = {static_cast<int>(i), 0};
        }
    }

    // Check whether we have ever pruned block & undo files
    m_block_tree_db->ReadFlag("prunedblockfiles", m_have_pruned);
    if (m_have_pruned) {
        LogPrintf("LoadBlockIndexDB(): Block files have previously been pruned\n");
    }

    // Check whether we need to continue reindexing
    bool fReindexing = false;
    m_block_tree_db->ReadReindexing(fReindexing);
    if (fReindexing) m_blockfiles_indexed = false;

    // Commit the new context and every cleared status bit in one LevelDB batch.
    // A crash before this point leaves the old/missing context, so the next
    // startup repeats the migration instead of trusting partially cleared data.
    if ((m_pending_matmul_replay_context.has_value() ||
         replay_migration.cleared_trusted_status != 0 ||
         replay_migration.cleared_exact_replay_status != 0) &&
        !WriteBlockIndexDB()) {
        return false;
    }

    return true;
}

void BlockManager::ScanAndUnlinkAlreadyPrunedFiles()
{
    AssertLockHeld(::cs_main);
    int max_blockfile = WITH_LOCK(cs_LastBlockFile, return this->MaxBlockfileNum());
    if (!m_have_pruned) {
        return;
    }

    std::set<int> block_files_to_prune;
    for (int file_number = 0; file_number < max_blockfile; file_number++) {
        if (m_blockfile_info[file_number].nSize == 0) {
            block_files_to_prune.insert(file_number);
        }
    }

    UnlinkPrunedFiles(block_files_to_prune);
}

const CBlockIndex* BlockManager::GetLastCheckpoint(const CCheckpointData& data)
{
    const MapCheckpoints& checkpoints = data.mapCheckpoints;

    for (const MapCheckpoints::value_type& i : checkpoints | std::views::reverse) {
        const uint256& hash = i.second;
        const CBlockIndex* pindex = LookupBlockIndex(hash);
        if (pindex) {
            return pindex;
        }
    }
    return nullptr;
}

bool BlockManager::IsBlockPruned(const CBlockIndex& block) const
{
    AssertLockHeld(::cs_main);
    return m_have_pruned && !(block.nStatus & BLOCK_HAVE_DATA) && (block.nTx > 0);
}

const CBlockIndex* BlockManager::GetFirstBlock(const CBlockIndex& upper_block, uint32_t status_mask, const CBlockIndex* lower_block) const
{
    AssertLockHeld(::cs_main);
    const CBlockIndex* last_block = &upper_block;
    assert((last_block->nStatus & status_mask) == status_mask); // 'upper_block' must satisfy the status mask
    while (last_block->pprev && ((last_block->pprev->nStatus & status_mask) == status_mask)) {
        if (lower_block) {
            // Return if we reached the lower_block
            if (last_block == lower_block) return lower_block;
            // if range was surpassed, means that 'lower_block' is not part of the 'upper_block' chain
            // and so far this is not allowed.
            assert(last_block->nHeight >= lower_block->nHeight);
        }
        last_block = last_block->pprev;
    }
    assert(last_block != nullptr);
    return last_block;
}

bool BlockManager::CheckBlockDataAvailability(const CBlockIndex& upper_block, const CBlockIndex& lower_block)
{
    if (!(upper_block.nStatus & BLOCK_HAVE_DATA)) return false;
    return GetFirstBlock(upper_block, BLOCK_HAVE_DATA, &lower_block) == &lower_block;
}

// If we're using -prune with -reindex, then delete block files that will be ignored by the
// reindex.  Since reindexing works by starting at block file 0 and looping until a blockfile
// is missing, do the same here to delete any later block files after a gap.  Also delete all
// rev files since they'll be rewritten by the reindex anyway.  This ensures that m_blockfile_info
// is in sync with what's actually on disk by the time we start downloading, so that pruning
// works correctly.
void BlockManager::CleanupBlockRevFiles() const
{
    std::map<std::string, fs::path> mapBlockFiles;

    // Glob all blk?????.dat and rev?????.dat files from the blocks directory.
    // Remove the rev files immediately and insert the blk file paths into an
    // ordered map keyed by block file index.
    LogPrintf("Removing unusable blk?????.dat and rev?????.dat files for -reindex with -prune\n");
    for (fs::directory_iterator it(m_opts.blocks_dir); it != fs::directory_iterator(); it++) {
        const std::string path = fs::PathToString(it->path().filename());
        if (fs::is_regular_file(*it) &&
            path.length() == 12 &&
            path.substr(8,4) == ".dat")
        {
            if (path.substr(0, 3) == "blk") {
                mapBlockFiles[path.substr(3, 5)] = it->path();
            } else if (path.substr(0, 3) == "rev") {
                remove(it->path());
            }
        }
    }

    // Remove all block files that aren't part of a contiguous set starting at
    // zero by walking the ordered map (keys are block file indices) by
    // keeping a separate counter.  Once we hit a gap (or if 0 doesn't exist)
    // start removing block files.
    int nContigCounter = 0;
    for (const std::pair<const std::string, fs::path>& item : mapBlockFiles) {
        if (LocaleIndependentAtoi<int>(item.first) == nContigCounter) {
            nContigCounter++;
            continue;
        }
        remove(item.second);
    }
}

CBlockFileInfo* BlockManager::GetBlockFileInfo(size_t n)
{
    LOCK(cs_LastBlockFile);

    if (n >= m_blockfile_info.size()) return nullptr;
    return &m_blockfile_info.at(n);
}

std::optional<CBlockFileInfo> BlockManager::GetBlockFileInfoCopy(size_t n)
{
    LOCK(cs_LastBlockFile);

    if (n >= m_blockfile_info.size()) return std::nullopt;
    return m_blockfile_info.at(n);
}

bool BlockManager::ReadBlockUndo(CBlockUndo& blockundo, const CBlockIndex& index) const
{
    const FlatFilePos pos{WITH_LOCK(::cs_main, return index.GetUndoPos())};
    if (pos.IsNull() || pos.nPos < BLOCK_SERIALIZATION_HEADER_SIZE) {
        LogError("%s: invalid undo position %s\n", __func__, pos.ToString());
        return false;
    }

    // Open history file to read
    const FlatFilePos header_pos{pos.nFile, pos.nPos - BLOCK_SERIALIZATION_HEADER_SIZE};
    AutoFile file{OpenUndoFile(header_pos, true)};
    if (file.IsNull()) {
        LogError("OpenUndoFile failed for %s while reading block undo", header_pos.ToString());
        return false;
    }
    BufferedReader filein{std::move(file)};

    try {
        MessageStartChars undo_start;
        unsigned int undo_size;
        filein >> undo_start >> undo_size;

        if (undo_start != GetParams().MessageStart()) {
            LogError("%s: Undo magic mismatch for %s: %s versus expected %s\n",
                     __func__,
                     pos.ToString(),
                     HexStr(undo_start),
                     HexStr(GetParams().MessageStart()));
            return false;
        }

        if (undo_size > MAX_SIZE) {
            LogError("%s: Undo data is larger than maximum deserialization size for %s: %s versus %s\n",
                     __func__,
                     pos.ToString(),
                     undo_size,
                     MAX_SIZE);
            return false;
        }

        std::vector<uint8_t> undo_data(undo_size);
        filein.read(MakeWritableByteSpan(undo_data));

        uint256 hashChecksum;
        filein >> hashChecksum;

        const uint256 prev_block_hash{index.pprev ? index.pprev->GetBlockHash() : uint256{}};
        HashWriter hasher{};
        hasher << prev_block_hash;
        hasher.write(MakeByteSpan(undo_data));
        if (hashChecksum != hasher.GetHash()) {
            LogError("%s: Checksum mismatch at %s\n", __func__, pos.ToString());
            return false;
        }

        DataStream undo_stream{MakeByteSpan(undo_data)};
        undo_stream >> blockundo;
        if (!undo_stream.empty()) {
            LogError("%s: trailing bytes at %s while reading block undo\n", __func__, pos.ToString());
            return false;
        }
    } catch (const std::exception& e) {
        LogError("Deserialize or I/O error - %s at %s while reading block undo", e.what(), pos.ToString());
        return false;
    }

    return true;
}

bool BlockManager::FlushFile(const FlatFileSeq& file_seq, const FlatFilePos& pos,
                             bool finalize, const bilingual_str& flush_error_message)
{
    if (file_seq.Flush(pos, finalize)) return true;
    m_opts.notifications.flushError(flush_error_message);
    return false;
}

bool BlockManager::FlushUndoFile(int block_file, bool finalize)
{
    FlatFilePos undo_pos_old(block_file, m_blockfile_info[block_file].nUndoSize);
    return FlushFile(m_undo_file_seq, undo_pos_old, finalize,
                     _("Flushing undo file to disk failed. This is likely the result of an I/O error."));
}

bool BlockManager::FlushBlockFile(int blockfile_num, bool fFinalize, bool finalize_undo)
{
    bool success = true;
    LOCK(cs_LastBlockFile);

    if (m_blockfile_info.size() < 1) {
        // Return if we haven't loaded any blockfiles yet. This happens during
        // chainstate init, when we call ChainstateManager::MaybeRebalanceCaches() (which
        // then calls FlushStateToDisk()), resulting in a call to this function before we
        // have populated `m_blockfile_info` via LoadBlockIndexDB().
        return true;
    }
    assert(static_cast<int>(m_blockfile_info.size()) > blockfile_num);

    FlatFilePos block_pos_old(blockfile_num, m_blockfile_info[blockfile_num].nSize);
    if (!FlushFile(m_block_file_seq, block_pos_old, fFinalize,
                   _("Flushing block file to disk failed. This is likely the result of an I/O error."))) {
        success = false;
    }
    // we do not always flush the undo file, as the chain tip may be lagging behind the incoming blocks,
    // e.g. during IBD or a sync after a node going offline
    if (!fFinalize || finalize_undo) {
        if (!FlushUndoFile(blockfile_num, finalize_undo)) {
            success = false;
        }
    }
    return success;
}

BlockfileType BlockManager::BlockfileTypeForHeight(int height)
{
    if (!m_snapshot_height) {
        return BlockfileType::NORMAL;
    }
    // The snapshot base is connected by the background chainstate and belongs
    // to the normal range. Only descendants of the base belong to the assumed
    // range.
    return (height > *m_snapshot_height) ? BlockfileType::ASSUMED : BlockfileType::NORMAL;
}

bool BlockManager::FlushChainstateBlockFile(int tip_height, bool snapshot_chainstate)
{
    LOCK(cs_LastBlockFile);
    BlockfileType type{BlockfileTypeForHeight(tip_height)};
    if (snapshot_chainstate && m_snapshot_height && tip_height == *m_snapshot_height) {
        // The base belongs to the background chainstate's normal range. A
        // snapshot chainstate still at the base has no normal-range data of
        // its own to flush.
        type = BlockfileType::ASSUMED;
    }
    auto& cursor = m_blockfile_cursors[type];
    // A missing cursor means there is no blockfile data associated with this
    // chainstate yet, so there is nothing to flush.
    if (cursor) {
        return FlushBlockFile(cursor->file_num, /*fFinalize=*/false, /*finalize_undo=*/false);
    }
    // No need to log warnings in this case.
    return true;
}

uint64_t BlockManager::CalculateCurrentUsage()
{
    LOCK(cs_LastBlockFile);

    uint64_t retval = 0;
    for (const CBlockFileInfo& file : m_blockfile_info) {
        retval += file.nSize + file.nUndoSize;
    }
    return retval;
}

void BlockManager::UnlinkPrunedFiles(const std::set<int>& setFilesToPrune) const
{
    std::error_code ec;
    for (std::set<int>::iterator it = setFilesToPrune.begin(); it != setFilesToPrune.end(); ++it) {
        FlatFilePos pos(*it, 0);
        const bool removed_blockfile{fs::remove(m_block_file_seq.FileName(pos), ec)};
        const bool removed_undofile{fs::remove(m_undo_file_seq.FileName(pos), ec)};
        if (removed_blockfile || removed_undofile) {
            LogDebug(BCLog::BLOCKSTORAGE, "Prune: %s deleted blk/rev (%05u)\n", __func__, *it);
        }
    }
}

AutoFile BlockManager::OpenBlockFile(const FlatFilePos& pos, bool fReadOnly) const
{
    return AutoFile{m_block_file_seq.Open(pos, fReadOnly), m_xor_key};
}

/** Open an undo file (rev?????.dat) */
AutoFile BlockManager::OpenUndoFile(const FlatFilePos& pos, bool fReadOnly) const
{
    return AutoFile{m_undo_file_seq.Open(pos, fReadOnly), m_xor_key};
}

fs::path BlockManager::GetBlockPosFilename(const FlatFilePos& pos) const
{
    return m_block_file_seq.FileName(pos);
}

FlatFilePos BlockManager::FindNextBlockPos(unsigned int nAddSize, unsigned int nHeight, uint64_t nTime)
{
    LOCK(cs_LastBlockFile);

    const BlockfileType chain_type = BlockfileTypeForHeight(nHeight);

    if (!m_blockfile_cursors[chain_type]) {
        // If a snapshot is loaded during runtime, we may not have initialized this cursor yet.
        assert(chain_type == BlockfileType::ASSUMED);
        const auto new_cursor = BlockfileCursor{this->MaxBlockfileNum() + 1};
        m_blockfile_cursors[chain_type] = new_cursor;
        LogDebug(BCLog::BLOCKSTORAGE, "[%s] initializing blockfile cursor to %s\n", chain_type, new_cursor);
    }
    const int last_blockfile = m_blockfile_cursors[chain_type]->file_num;

    int nFile = last_blockfile;
    if (static_cast<int>(m_blockfile_info.size()) <= nFile) {
        m_blockfile_info.resize(nFile + 1);
    }

    bool finalize_undo = false;
    unsigned int max_blockfile_size{MAX_BLOCKFILE_SIZE};
    // Use smaller blockfiles in test-only -fastprune mode - but avoid
    // the possibility of having a block not fit into the block file.
    if (m_opts.fast_prune) {
        max_blockfile_size = 0x10000; // 64kiB
        if (nAddSize >= max_blockfile_size) {
            // dynamically adjust the blockfile size to be larger than the added size
            max_blockfile_size = nAddSize + 1;
        }
    }
    assert(nAddSize < max_blockfile_size);

    while (m_blockfile_info[nFile].nSize + nAddSize >= max_blockfile_size) {
        // when the undo file is keeping up with the block file, we want to flush it explicitly
        // when it is lagging behind (more blocks arrive than are being connected), we let the
        // undo block write case handle it
        finalize_undo = (static_cast<int>(m_blockfile_info[nFile].nHeightLast) ==
                         Assert(m_blockfile_cursors[chain_type])->undo_height);

        // Try the next unclaimed blockfile number
        nFile = this->MaxBlockfileNum() + 1;
        // Set to increment MaxBlockfileNum() for next iteration
        m_blockfile_cursors[chain_type] = BlockfileCursor{nFile};

        if (static_cast<int>(m_blockfile_info.size()) <= nFile) {
            m_blockfile_info.resize(nFile + 1);
        }
    }
    FlatFilePos pos;
    pos.nFile = nFile;
    pos.nPos = m_blockfile_info[nFile].nSize;

    if (nFile != last_blockfile) {
        LogDebug(BCLog::BLOCKSTORAGE, "Leaving block file %i: %s (onto %i) (height %i)\n",
                 last_blockfile, m_blockfile_info[last_blockfile].ToString(), nFile, nHeight);

        // Do not propagate the return code. The flush concerns a previous block
        // and undo file that has already been written to. If a flush fails
        // here, and we crash, there is no expected additional block data
        // inconsistency arising from the flush failure here. However, the undo
        // data may be inconsistent after a crash if the flush is called during
        // a reindex. A flush error might also leave some of the data files
        // untrimmed.
        if (!FlushBlockFile(last_blockfile, /*fFinalize=*/true, finalize_undo)) {
            LogPrintLevel(BCLog::BLOCKSTORAGE, BCLog::Level::Warning,
                          "Failed to flush previous block file %05i (finalize=1, finalize_undo=%i) before opening new block file %05i\n",
                          last_blockfile, finalize_undo, nFile);
        }
        // No undo data yet in the new file, so reset our undo-height tracking.
        m_blockfile_cursors[chain_type] = BlockfileCursor{nFile};
    }

    m_blockfile_info[nFile].AddBlock(nHeight, nTime);
    m_blockfile_info[nFile].nSize += nAddSize;

    bool out_of_space;
    size_t bytes_allocated = m_block_file_seq.Allocate(pos, nAddSize, out_of_space);
    if (out_of_space) {
        m_opts.notifications.fatalError(_("Disk space is too low!"));
        return {};
    }
    if (bytes_allocated != 0 && IsPruneMode()) {
        m_check_for_pruning = true;
    }

    m_dirty_fileinfo.insert(nFile);
    return pos;
}

void BlockManager::UpdateBlockInfo(const CBlock& block, unsigned int nHeight, const FlatFilePos& pos)
{
    LOCK(cs_LastBlockFile);

    // Update the cursor so it points to the last file.
    const BlockfileType chain_type{BlockfileTypeForHeight(nHeight)};
    auto& cursor{m_blockfile_cursors[chain_type]};
    if (!cursor || cursor->file_num < pos.nFile) {
        m_blockfile_cursors[chain_type] = BlockfileCursor{pos.nFile};
    }

    // Update the file information with the current block.
    const unsigned int added_size = ::GetSerializeSize(TX_WITH_WITNESS(block));
    const int nFile = pos.nFile;
    if (static_cast<int>(m_blockfile_info.size()) <= nFile) {
        m_blockfile_info.resize(nFile + 1);
    }
    m_blockfile_info[nFile].AddBlock(nHeight, block.GetBlockTime());
    m_blockfile_info[nFile].nSize = std::max(pos.nPos + added_size, m_blockfile_info[nFile].nSize);
    m_dirty_fileinfo.insert(nFile);
}

bool BlockManager::FindUndoPos(BlockValidationState& state, int nFile, FlatFilePos& pos, unsigned int nAddSize)
{
    pos.nFile = nFile;

    LOCK(cs_LastBlockFile);

    pos.nPos = m_blockfile_info[nFile].nUndoSize;
    m_blockfile_info[nFile].nUndoSize += nAddSize;
    m_dirty_fileinfo.insert(nFile);

    bool out_of_space;
    size_t bytes_allocated = m_undo_file_seq.Allocate(pos, nAddSize, out_of_space);
    if (out_of_space) {
        return FatalError(m_opts.notifications, state, _("Disk space is too low!"));
    }
    if (bytes_allocated != 0 && IsPruneMode()) {
        m_check_for_pruning = true;
    }

    return true;
}

bool BlockManager::WriteBlockUndo(const CBlockUndo& blockundo, BlockValidationState& state, CBlockIndex& block)
{
    AssertLockHeld(::cs_main);
    const BlockfileType type = BlockfileTypeForHeight(block.nHeight);
    auto& cursor = *Assert(WITH_LOCK(cs_LastBlockFile, return m_blockfile_cursors[type]));

    // Write undo information to disk
    if (block.GetUndoPos().IsNull()) {
        FlatFilePos pos;
        const auto blockundo_size{static_cast<uint32_t>(GetSerializeSize(blockundo))};
        if (!FindUndoPos(state, block.nFile, pos, blockundo_size + UNDO_DATA_DISK_OVERHEAD)) {
            LogError("FindUndoPos failed for %s while writing block undo", pos.ToString());
            return false;
        }

        // Open history file to append
            AutoFile file{OpenUndoFile(pos)};
            if (file.IsNull()) {
                LogError("OpenUndoFile failed for %s while writing block undo", pos.ToString());
            return FatalError(m_opts.notifications, state, _("Failed to write undo data."));
        }
        {
            BufferedWriter fileout{file};

        // Write index header
        fileout << GetParams().MessageStart() << blockundo_size;
        pos.nPos += BLOCK_SERIALIZATION_HEADER_SIZE;
            {
                // Calculate checksum. Genesis has no pprev; use a null hash.
                const uint256 prev_block_hash{block.pprev ? block.pprev->GetBlockHash() : uint256{}};
                HashWriter hasher{};
                hasher << prev_block_hash << blockundo;
                // Write undo data & checksum
                fileout << blockundo << hasher.GetHash();
            }
            // BufferedWriter will flush pending data to file when fileout goes out of scope.
        }

        // Make sure that the file is closed before we call `FlushUndoFile`.
        if (file.fclose() != 0) {
            LogError("Failed to close block undo file %s: %s", pos.ToString(), SysErrorString(errno));
            return FatalError(m_opts.notifications, state, _("Failed to close block undo file."));
        }

        // rev files are written in block height order, whereas blk files are written as blocks come in (often out of order)
        // we want to flush the rev (undo) file once we've written the last block, which is indicated by the last height
        // in the block file info as below; note that this does not catch the case where the undo writes are keeping up
        // with the block writes (usually when a synced up node is getting newly mined blocks) -- this case is caught in
        // the FindNextBlockPos function
        if (pos.nFile < cursor.file_num && static_cast<uint32_t>(block.nHeight) == m_blockfile_info[pos.nFile].nHeightLast) {
            // Do not propagate the return code, a failed flush here should not
            // be an indication for a failed write. If it were propagated here,
            // the caller would assume the undo data not to be written, when in
            // fact it is. Note though, that a failed flush might leave the data
            // file untrimmed.
            if (!FlushUndoFile(pos.nFile, true)) {
                LogPrintLevel(BCLog::BLOCKSTORAGE, BCLog::Level::Warning, "Failed to flush undo file %05i\n", pos.nFile);
            }
        } else if (pos.nFile == cursor.file_num && block.nHeight > cursor.undo_height) {
            cursor.undo_height = block.nHeight;
        }
        // update nUndoPos in block index
        block.nUndoPos = pos.nPos;
        block.nStatus |= BLOCK_HAVE_UNDO;
        m_dirty_blockindex.insert(&block);
    }

    return true;
}

bool BlockManager::ReadBlock(CBlock& block, const FlatFilePos& pos, const std::optional<uint256>& expected_hash, const bool lowprio) const
{
    block.SetNull();

    // Open history file to read
    std::vector<uint8_t> block_data;
    if (!ReadRawBlock(block_data, pos, /*lowprio=*/lowprio)) {
        return false;
    }

    // Read block
    try {
        SpanReader{block_data} >> TX_WITH_WITNESS(block);
    } catch (const std::exception& e) {
        LogError("%s: Deserialize or I/O error - %s at %s\n", __func__, e.what(), pos.ToString());
        return false;
    }

    const auto block_hash{block.GetHash()};

    // Check the header. KAWPOW and MatMul validate PoW through their
    // algorithm-specific paths during block validation.
    if (GetConsensus().fMatMulPOW) {
        if (!CheckMatMulProofOfWork_Phase1(block, GetConsensus())) {
            LogError("%s: Errors in block header at %s\n", __func__, pos.ToString());
            return false;
        }
    } else if (!GetConsensus().fKAWPOW && !CheckProofOfWork(block_hash, block.nBits, GetConsensus())) {
        LogError("%s: Errors in block header at %s\n", __func__, pos.ToString());
        return false;
    }

    // Signet only: check block solution
    if (GetConsensus().signet_blocks && !CheckSignetBlockSolution(block, GetConsensus())) {
        LogError("%s: Errors in block solution at %s\n", __func__, pos.ToString());
        return false;
    }

    if (expected_hash && block_hash != *expected_hash) {
        LogError("GetHash() doesn't match index at %s while reading block (%s != %s)",
                 pos.ToString(), block_hash.ToString(), expected_hash->ToString());
        return false;
    }

    return true;
}

bool BlockManager::ReadBlock(CBlock& block, const CBlockIndex& index, const bool lowprio) const
{
    const FlatFilePos block_pos{WITH_LOCK(cs_main, return index.GetBlockPos())};
    return ReadBlock(block, block_pos, index.GetBlockHash(), /*lowprio=*/ lowprio);
}

bool BlockManager::ReadRawBlock(std::vector<uint8_t>& block, const FlatFilePos& pos, const bool lowprio) const
{
    if (pos.nPos < BLOCK_SERIALIZATION_HEADER_SIZE) {
        // If nPos is less than BLOCK_SERIALIZATION_HEADER_SIZE, we can't read the header that precedes the block data
        // This would cause an unsigned integer underflow when trying to position the file cursor
        // This can happen after pruning or default constructed positions
        LogError("%s: OpenBlockFile failed for %s\n", __func__, pos.ToString());
        return false;
    }

    IOPRIO_IDLER(lowprio);

    AutoFile filein{OpenBlockFile({pos.nFile, pos.nPos - BLOCK_SERIALIZATION_HEADER_SIZE}, /*fReadOnly=*/true)};
    if (filein.IsNull()) {
        LogError("%s: OpenBlockFile failed for %s\n", __func__, pos.ToString());
        return false;
    }

    if (lowprio) filein.SetIdlePriority();

    try {
        MessageStartChars blk_start;
        unsigned int blk_size;

        filein >> blk_start >> blk_size;

        if (blk_start != GetParams().MessageStart()) {
            LogError("%s: Block magic mismatch for %s: %s versus expected %s\n", __func__, pos.ToString(),
                         HexStr(blk_start),
                         HexStr(GetParams().MessageStart()));
            return false;
        }

        if (blk_size > MAX_SIZE) {
            LogError("%s: Block data is larger than maximum deserialization size for %s: %s versus %s\n", __func__, pos.ToString(),
                         blk_size, MAX_SIZE);
            return false;
        }

        block.resize(blk_size); // Zeroing of memory is intentional here
        filein.read(MakeWritableByteSpan(block));
    } catch (const std::exception& e) {
        LogError("%s: Read from block file failed: %s for %s\n", __func__, e.what(), pos.ToString());
        return false;
    }

    return true;
}

FlatFilePos BlockManager::WriteBlock(const CBlock& block, int nHeight)
{
    const unsigned int block_size{static_cast<unsigned int>(GetSerializeSize(TX_WITH_WITNESS(block)))};
    FlatFilePos pos{FindNextBlockPos(block_size + BLOCK_SERIALIZATION_HEADER_SIZE, nHeight, block.GetBlockTime())};
    if (pos.IsNull()) {
        LogError("FindNextBlockPos failed for %s while writing block", pos.ToString());
        return FlatFilePos();
    }
    AutoFile file{OpenBlockFile(pos, /*fReadOnly=*/false)};
    if (file.IsNull()) {
        LogError("OpenBlockFile failed for %s while writing block", pos.ToString());
        m_opts.notifications.fatalError(_("Failed to write block."));
        return FlatFilePos();
    }
    {
        BufferedWriter fileout{file};

    // Write index header
    fileout << GetParams().MessageStart() << block_size;
    // Write block
    pos.nPos += BLOCK_SERIALIZATION_HEADER_SIZE;
    fileout << TX_WITH_WITNESS(block);
    }

    if (file.fclose() != 0) {
        LogError("Failed to close block file %s: %s", pos.ToString(), SysErrorString(errno));
        m_opts.notifications.fatalError(_("Failed to close file when writing block."));
        return FlatFilePos();
    }

    return pos;
}

static auto InitBlocksdirXorKey(const BlockManager::Options& opts)
{
    // Bytes are serialized without length indicator, so this is also the exact
    // size of the XOR-key file.
    std::array<std::byte, 8> xor_key{};

    // Consider this to be the first run if the blocksdir contains only hidden
    // files (those which start with a .). Checking for a fully-empty dir would
    // be too aggressive as a .lock file may have already been written.
    bool first_run = true;
    for (const auto& entry : fs::directory_iterator(opts.blocks_dir)) {
        const std::string path = fs::PathToString(entry.path().filename());
        if (!entry.is_regular_file() || !path.starts_with('.')) {
            first_run = false;
            break;
        }
    }

    if (opts.use_xor && first_run) {
        // Only use random fresh key when the boolean option is set and on the
        // very first start of the program.
        FastRandomContext{}.fillrand(xor_key);
    }

    const fs::path xor_key_path{opts.blocks_dir / "xor.dat"};
    if (fs::exists(xor_key_path)) {
        // A pre-existing xor key file has priority.
        AutoFile xor_key_file{fsbridge::fopen(xor_key_path, "rb")};
        xor_key_file >> xor_key;
    } else {
        // Create initial or missing xor key file
        AutoFile xor_key_file{fsbridge::fopen(xor_key_path, "wbx")};
        xor_key_file << xor_key;
        if (xor_key_file.fclose() != 0) {
            throw std::runtime_error{strprintf("Error closing XOR key file %s: %s",
                                               fs::PathToString(xor_key_path),
                                               SysErrorString(errno))};
        }
    }
    // If the user disabled the key, it must be zero.
    if (!opts.use_xor && xor_key != decltype(xor_key){}) {
        throw std::runtime_error{
            strprintf("The blocksdir XOR-key can not be disabled when a random key was already stored! "
                      "Stored key: '%s', stored path: '%s'.",
                      HexStr(xor_key), fs::PathToString(xor_key_path)),
        };
    }
    LogInfo("Using obfuscation key for blocksdir *.dat files (%s)\n", fs::PathToString(opts.blocks_dir));
    return Obfuscation{xor_key};
}

BlockManager::BlockManager(const util::SignalInterrupt& interrupt, Options opts)
    : m_prune_mode{opts.prune_target > 0},
      m_xor_key{InitBlocksdirXorKey(opts)},
      m_opts{std::move(opts)},
      m_block_file_seq{FlatFileSeq{m_opts.blocks_dir, "blk", m_opts.fast_prune ? 0x4000 /* 16kB */ : BLOCKFILE_CHUNK_SIZE}},
      m_undo_file_seq{FlatFileSeq{m_opts.blocks_dir, "rev", UNDOFILE_CHUNK_SIZE}},
      m_interrupt{interrupt}
{
    m_block_tree_db = std::make_unique<BlockTreeDB>(m_opts.block_tree_db_params);

    if (m_opts.block_tree_db_params.wipe_data) {
        // The reindex marker and replay-authority context describe one fresh
        // database generation and must survive or fail together. Persist them
        // in one synchronous batch before any revalidated authority bit can be
        // written, including across an interrupted/resumed reindex.
        const uint256 replay_context{
            ComputeMatMulReplayAuthorityContext(GetParams())};
        if (!m_block_tree_db->WriteReindexing(true, replay_context)) {
            throw std::runtime_error{
                "Failed to initialize block database reindex authority context"};
        }
        m_blockfiles_indexed = false;
        // If we're reindexing in prune mode, wipe away unusable block files and all undo data files
        if (m_prune_mode) {
            CleanupBlockRevFiles();
        }
    }
}

class ImportingNow
{
    std::atomic<bool>& m_importing;

public:
    ImportingNow(std::atomic<bool>& importing) : m_importing{importing}
    {
        assert(m_importing == false);
        m_importing = true;
    }
    ~ImportingNow()
    {
        assert(m_importing == true);
        m_importing = false;
    }
};

void ImportBlocks(ChainstateManager& chainman, std::span<const fs::path> import_paths)
{
    ImportingNow imp{chainman.m_blockman.m_importing};

    // -reindex
    if (!chainman.m_blockman.m_blockfiles_indexed) {
        // Seed the block index with genesis so the scan can attach child
        // blocks immediately.  LoadGenesisBlock bypasses ContextualCheckBlock
        // (and therefore MatMul Phase2), which the hardcoded genesis may not
        // pass when verified from scratch.
        chainman.ActiveChainstate().LoadGenesisBlock();

        int nFile = 0;
        // Map of disk positions for blocks with unknown parent (only used for reindex);
        // parent hash -> child disk position, multiple children can have the same parent.
        std::multimap<uint256, FlatFilePos> blocks_with_unknown_parent;
        while (true) {
            FlatFilePos pos(nFile, 0);
            if (!fs::exists(chainman.m_blockman.GetBlockPosFilename(pos))) {
                break; // No block files left to reindex
            }
            AutoFile file{chainman.m_blockman.OpenBlockFile(pos, true)};
            if (file.IsNull()) {
                break; // This error is logged in OpenBlockFile
            }
            LogPrintf("Reindexing block file blk%05u.dat...\n", (unsigned int)nFile);
            chainman.LoadExternalBlockFile(file, &pos, &blocks_with_unknown_parent);
            if (chainman.m_interrupt) {
                LogPrintf("Interrupt requested. Exit %s\n", __func__);
                return;
            }
            nFile++;
        }
        WITH_LOCK(::cs_main, chainman.m_blockman.m_block_tree_db->WriteReindexing(false));
        chainman.m_blockman.m_blockfiles_indexed = true;
        LogPrintf("Reindexing finished\n");
        // To avoid ending up in a situation without genesis block, re-try initializing (no-op if reindexing worked):
        chainman.ActiveChainstate().LoadGenesisBlock();
    }

    // -loadblock=
    for (const fs::path& path : import_paths) {
        AutoFile file{fsbridge::fopen(path, "rb")};
        if (!file.IsNull()) {
            LogPrintf("Importing blocks file %s...\n", fs::PathToString(path));
            chainman.LoadExternalBlockFile(file);
            if (chainman.m_interrupt) {
                LogPrintf("Interrupt requested. Exit %s\n", __func__);
                return;
            }
        } else {
            LogPrintf("Warning: Could not open blocks file %s\n", fs::PathToString(path));
        }
    }

    // scan for better chains in the block chain database, that are not yet connected in the active best chain

    // We can't hold cs_main during ActivateBestChain even though we're accessing
    // the chainman unique_ptrs since ABC requires us not to be holding cs_main, so retrieve
    // the relevant pointers before the ABC call.
    for (Chainstate* chainstate : WITH_LOCK(::cs_main, return chainman.GetAll())) {
        BlockValidationState state;
        if (!chainstate->ActivateBestChain(state, nullptr)) {
            chainman.GetNotifications().fatalError(strprintf(_("Failed to connect best block (%s)."), state.ToString()));
            return;
        }
    }
    // End scope of ImportingNow
}

std::ostream& operator<<(std::ostream& os, const BlockfileType& type) {
    switch(type) {
        case BlockfileType::NORMAL: os << "normal"; break;
        case BlockfileType::ASSUMED: os << "assumed"; break;
        default: os.setstate(std::ios_base::failbit);
    }
    return os;
}

std::ostream& operator<<(std::ostream& os, const BlockfileCursor& cursor) {
    os << strprintf("BlockfileCursor(file_num=%d, undo_height=%d)", cursor.file_num, cursor.undo_height);
    return os;
}
} // namespace node
