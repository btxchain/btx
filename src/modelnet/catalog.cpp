// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <modelnet/catalog.h>

#include <modelnet/admission_routes.h>
#include <modelnet/crypto.h>
#include <modelnet/piece_ranges.h>
#include <modelnet/resource_uri.h>
#include <modelnet/safety.h>
#include <modelnet/verified_manifest.h>
#include <modelnet/hello_caps.h>
#include <modelnet/model_nat.h>
#include <crypto/sha384.h>
#include <util/strencodings.h>
#include <util/syserror.h>
#include <util/time.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <unistd.h>
#include <limits>
#include <random>
#include <set>
#include <sstream>
#include <stdexcept>
#include <system_error>

namespace modelnet {
namespace {
/** Model peers are dialed as host:port; anything else can never be reached. */
bool DialablePeerEndpoint(const std::string& endpoint)
{
    std::string host;
    uint16_t port{0};
    return SplitListenBind(endpoint, host, port);
}


FileRole RoleFromRelPath(const std::string& rel, bool& skip)
{
    skip = false;
    const auto lower = ToLower(rel);
    if (RelPathLooksUnsafe(rel)) {
        skip = true;
        return FileRole::WEIGHTS;
    }
    if (lower.ends_with(".safetensors") || lower.ends_with(".gguf") || lower.ends_with(".exl3") ||
        lower.ends_with(".btxenc")) {
        return FileRole::WEIGHTS;
    }
    if (lower.find("tokenizer") != std::string::npos || lower == "vocab.json" ||
        lower == "merges.txt" || lower == "special_tokens_map.json") {
        return FileRole::TOKENIZER;
    }
    if (lower.find("license") != std::string::npos || lower == "notice" || lower == "copying") {
        return FileRole::LICENSE;
    }
    if (lower.find("readme") != std::string::npos || lower.find("model_card") != std::string::npos) {
        return FileRole::MODEL_CARD;
    }
    if (lower.ends_with(".json") || lower.ends_with(".jinja") || lower.ends_with(".txt")) {
        return FileRole::CONFIG;
    }
    skip = true;
    return FileRole::WEIGHTS;
}

UniValue CoreFileJson(const CoreFile& f)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("path", f.path);
    o.pushKV("role", FileRoleName(f.role));
    o.pushKV("size", f.size);
    o.pushKV("sha384", f.sha384.Hex());
    o.pushKV("pieces_root", f.pieces_root.Hex());
    return o;
}

bool CoreFileFromJson(const UniValue& o, CoreFile& f, std::string& err)
{
    f.path = o["path"].get_str();
    if (!FileRoleFromName(o["role"].get_str(), f.role)) {
        err = "role";
        return false;
    }
    f.size = o["size"].getInt<uint64_t>();
    return Digest48::FromHex(o["sha384"].get_str(), f.sha384, err) &&
           Digest48::FromHex(o["pieces_root"].get_str(), f.pieces_root, err);
}

Digest48 StagingId(const std::string& nonce)
{
    return DomainHash("BTX/ModelImportTmp/v1",
                      Span<const unsigned char>{reinterpret_cast<const unsigned char*>(nonce.data()), nonce.size()});
}

bool WriteImportJournal(const fs::path& dir, const std::string& token, const std::string& phase,
                        const std::string& artifact, const std::string& staging)
{
    fs::create_directories(dir / "import-journal");
    const fs::path path = dir / "import-journal" / fs::PathFromString(token + ".json");
    std::ofstream out(path, std::ios::trunc);
    if (!out) return false;
    out << "phase=" << phase << "\nartifact=" << artifact << "\nstaging=" << staging << "\nretired=" << token << "\n";
    out.close();
    if (!out) return false;
    const int fd = ::open(fs::PathToString(path).c_str(), O_RDONLY);
    if (fd < 0) return false;
    const int synced = ::fsync(fd);
    ::close(fd);
    return synced == 0;
}

void ClearImportJournal(const fs::path& dir, const std::string& token)
{
    std::error_code ec;
    fs::remove(dir / "import-journal" / fs::PathFromString(token + ".json"), ec);
}

/** Successful pipeline ranks BYTES_VERIFIED..SEEDING. FAILED and similar
 *  numeric values above SEEDING do not imply verified bytes. */
bool AdmissionImpliesBytesVerified(AdmissionLevel a)
{
    const auto v = static_cast<uint8_t>(a);
    return v >= static_cast<uint8_t>(AdmissionLevel::BYTES_VERIFIED) &&
           v <= static_cast<uint8_t>(AdmissionLevel::SEEDING);
}

bool AdmissionImpliesStructureVerified(AdmissionLevel a)
{
    const auto v = static_cast<uint8_t>(a);
    return v >= static_cast<uint8_t>(AdmissionLevel::STRUCTURE_VERIFIED) &&
           v <= static_cast<uint8_t>(AdmissionLevel::SEEDING);
}

bool CatalogRouteAllows(const CatalogEntry& e, bool generate, std::string& admission)
{
    const bool hash_ok = e.bytes_verified || AdmissionImpliesBytesVerified(e.admission);
    const auto allow = [&](const std::string& id) {
        return generate ? RouteMayGenerate(id, hash_ok, admission) : RouteMayServe(id, hash_ok, admission);
    };
    if (!allow(e.model_id.Hex())) return false;
    if (e.artifact_id != e.model_id && !allow(e.artifact_id.Hex())) return false;
    return true;
}

void AssignRouteErr(const std::string& admission, std::string& err)
{
    err = admission.empty() ? std::string("BTX035_ADMISSION_DENIED") : admission;
}

} // namespace

namespace {
std::atomic<bool> g_adv_cloud{false};
std::atomic<bool> g_adv_direct{false};
} // namespace

void SetAdvertisedCloudCaps(bool cloud_attached, bool direct_cloud_seed)
{
    g_adv_cloud.store(cloud_attached);
    g_adv_direct.store(direct_cloud_seed);
}

bool GuessFileRole(const std::string& relpath, FileRole& role)
{
    bool skip = false;
    role = RoleFromRelPath(relpath, skip);
    return !skip;
}

UniValue CapabilitiesObject()
{
    UniValue c(UniValue::VOBJ);
    c.pushKV("schema_version", 2);
    c.pushKV("protocol", 2);
    c.pushKV("uri", true);
    c.pushKV("importmodel", true);
    c.pushKV("hostmodel", true);
    c.pushKV("checkmodelsetup", true);
    c.pushKV("previewmodelimport", true);
    c.pushKV("getmodelsharecard", true);
    c.pushKV("getmodeltransfers", true);
    c.pushKV("setmodelalias", true);
    c.pushKV("scanmodelwatch", true);
    c.pushKV("getmodelwatchstatus", true);
    c.pushKV("showmodel", true);
    c.pushKV("exportmodellink", true);
    c.pushKV("exportmodelpath", true);
    c.pushKV("loadmodel", true);
    c.pushKV("unloadmodel", true);
    c.pushKV("generatemodel", true);
    c.pushKV("getmodelhostprofile", true);
    c.pushKV("unhostmodel", true);
    c.pushKV("removemodel", true);
    c.pushKV("removemodelalias", true);
    c.pushKV("openmodelshare", true);
    c.pushKV("seedmodel", true);
    c.pushKV("listmodels", true);
    c.pushKV("getmodelmanifest", true);
    c.pushKV("qualifymodel", true);
    c.pushKV("getmodel_free_only", true);
    c.pushKV("pq1_http", true);
    c.pushKV("piece_wire", "application/octet-stream");
    c.pushKV("paid_retrieval", true);          // local quote journal + prepaid quote RPC
    c.pushKV("paid_chain_verify", false);      // helper journals submit; does not verify chain inclusion
    c.pushKV("paid_funding_rpc", true);        // prepare/sign/submit freeze exact htlc_sha256 round
    c.pushKV("signed_free_grant", true);
    c.pushKV("release_campaign_rpc", true);   // coordination only; not a spend
    c.pushKV("buildmodelhtlcclaim", true);
    c.pushKV("htlc_reuse", "0.34.6 htlc_sha256 / buildhtlcclaim / buildhtlcrefund");
    c.pushKV("remote_inference", false);
    c.pushKV("cuda_qualification", true);  // isolated posix worker; QualifyFile never cudaSetDevice
    c.pushKV("browser_bridge", false);        // optional separate process, not native PQ
    c.pushKV("node_model_index", true);       // model-plane only; not a monetary NODE_* bit
    c.pushKV("searchmodels", true);
    c.pushKV("decentralized_search", true);
    c.pushKV("automatic_spend_atoms", 0);
    c.pushKV("full_file_stream_v1", true);
    c.pushKV("subpiece_v1", true);
    c.pushKV("package_v1", true);
    c.pushKV("erasure_preservation_v1", true);
    c.pushKV("query_summary_v1", true);
    c.pushKV("index_reconcile_v1", true);
    c.pushKV("metadata_gossip_v1", true);
    c.pushKV("safety_advisory_v1", true);
    c.pushKV("origin_offer_v1", true);
    c.pushKV("lan_discovery_v1", true);
    c.pushKV("selective_files_v1", true);
    c.pushKV("capabilities", HelloCapabilityArray());
    c.pushKV("quic", false);
    c.pushKV("utp", "NONSHIPPING");
    c.pushKV("btx_torrentd_process", false);
    c.pushKV("cloud_attached_storage", g_adv_cloud.load());
    c.pushKV("direct_cloud_seed", g_adv_direct.load());
    c.pushKV("model_event_journal", true);
    c.pushKV("subscription_mandate", true);
    c.pushKV("demand_seed_default", true);
    c.pushKV("preserve_rare", true);
    c.pushKV("follow_configured_peers_default", true);
    c.pushKV("unsolicited_fetch_default", false);
    c.pushKV("native_lan_free_acquisition", true);
    c.pushKV("acquisition_requires", "strict PQ1, matching chain, verified bytes, positive quota, follow_peers and seed=auto");
    c.pushKV("extension_version", 257);
    // Native helper bits: RESOURCE_RESOLVE|FREE_GRANT|SERVICE_RECEIPT|RESEARCH_IDENTITY|
    // COLLECTIONS_ALIAS|POLICY_BUNDLE|PRESERVATION_CIRCLE. Signed announce, typed
    // resolve, receipts, collections/circles and jitter exist; paid_chain_verify remains false.
    c.pushKV("features", 127);
    UniValue http(UniValue::VARR);
    for (const char* p : {
             "POST /hello", "POST /query", "POST /records/get", "POST /records/announce",
             "GET /manifests/{id}", "POST /availability", "POST /quotes",
             "POST /transfers/{id}/payment", "GET /transfers/{id}/pieces/{file}/{piece}",
             "GET /files/{artifact}/{file}",
             "POST /releases/{id}/pledges", "POST /releases/{id}/rounds", "POST /releases/{id}/signatures",
             "POST /ext/caps", "POST /ext/resolve", "POST /ext/objects/get", "POST /ext/objects/announce",
             "POST /ext/free/grant", "POST /ext/receipts",
             "POST /ext/pex", "POST /ext/rendezvous", "POST /ext/relay/connect",
             "POST /ext/autonat/probe", "POST /ext/autonat/report", "POST /ext/relay/reserve",
             "POST /ext/holepunch",              "POST /ext/providers/put", "POST /ext/providers/get",
             "POST /ext/search", "POST /ext/feed"}) {
        http.push_back(p);
    }
    c.pushKV("http", http);
    return c;
}

bool ImportRegularFile(ModelStore& store, const Digest48& staging_artifact, uint32_t file_index,
                       const fs::path& src, const std::string& relpath, CoreFile& out,
                       QualReport* qual, std::string& err)
{
    out = {};
    out.path = relpath;
    if (!IsPortableRelPath(relpath, err)) return false;
    std::error_code sec;
    if (fs::is_symlink(src, sec)) {
        err = "symlink rejected";
        return false;
    }
    bool skip = false;
    out.role = RoleFromRelPath(relpath, skip);
    if (skip) {
        err = "skipped unsafe or unsupported name";
        return false;
    }

    const std::string srcs = fs::PathToString(src);
    {
        std::ifstream peek(src, std::ios::binary);
        unsigned char magic[24]{};
        peek.read(reinterpret_cast<char*>(magic), 24);
        const auto n = static_cast<size_t>(peek.gcount());
        if (LooksLikeExecutable(relpath, Span<const unsigned char>{magic, n})) {
            err = "rejected pickle/executable/script format";
            return false;
        }
    }
    if (out.role == FileRole::WEIGHTS) {
        QualReport report;
        const auto qr = QualifyFile(srcs, report);
        if (qual) *qual = report;
        if (qr == QualResult::REJECTED_UNSAFE_FORMAT || qr == QualResult::INVALID_MODEL) {
            err = report.detail;
            return false;
        }
    }

    std::ifstream in(src, std::ios::binary);
    if (!in) {
        err = "cannot open " + srcs;
        return false;
    }
    in.seekg(0, std::ios::end);
    const std::streamoff sz = in.tellg();
    if (sz < 0) {
        err = "stat failed";
        return false;
    }
    out.size = static_cast<uint64_t>(sz);
    in.seekg(0);

    CSHA384 hasher;
    std::vector<Digest48> real_leaves;
    std::vector<unsigned char> buf(PIECE_SIZE);
    uint32_t piece_index = 0;
    uint64_t remaining = out.size;
    while (remaining > 0) {
        const size_t n = static_cast<size_t>(std::min<uint64_t>(PIECE_SIZE, remaining));
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(n));
        if (static_cast<size_t>(in.gcount()) != n) {
            err = "short read";
            return false;
        }
        hasher.Write(buf.data(), n);
        Span<const unsigned char> piece{buf.data(), n};
        const Digest48 leaf = ChunkLeaf(piece_index, piece);
        if (!store.PutVerifiedPiece(staging_artifact, file_index, piece_index, piece, leaf, err)) {
            return false;
        }
        real_leaves.push_back(leaf);
        remaining -= n;
        ++piece_index;
    }
    hasher.Finalize(out.sha384.data.data());

    PieceIndex idx;
    idx.file_size = out.size;
    if (out.size == 0) {
        idx.leaves = {EmptyFileRoot()};
        idx.pieces_root = EmptyFileRoot();
    } else {
        const size_t n = real_leaves.size();
        size_t width = 1;
        while (width < n) width <<= 1;
        idx.leaves = std::move(real_leaves);
        for (size_t i = n; i < width; ++i) idx.leaves.push_back(ChunkPad(i));
        const auto rows = BuildChunkTreeFromLeaves(idx.leaves);
        if (rows.empty()) {
            err = "chunk tree";
            return false;
        }
        idx.pieces_root = rows.back()[0];
    }
    out.pieces_root = idx.pieces_root;
    return store.SavePieceIndex(staging_artifact, file_index, idx, err);
}

namespace {
fs::path ImportStagingRoot(const ModelStore& store)
{
    return store.Root().parent_path() / "import-staging";
}

fs::path StagingArtifactDir(const ModelStore& store, const Digest48& staging)
{
    return store.Root() / "artifacts" / staging.Hex().c_str();
}

//! Staging ids whose marker this process holds. A POSIX lock does not keep
//! out the process that holds it, and closing any descriptor of the file
//! would release that lock, so the sweep checks this set first.
std::mutex g_held_staging_mu;
std::set<Digest48> g_held_staging;

bool StagingHeldHere(const Digest48& staging)
{
    std::lock_guard<std::mutex> lock(g_held_staging_mu);
    return g_held_staging.count(staging) > 0;
}
} // namespace

ImportStagingMarker::ImportStagingMarker(const ModelStore& store, const Digest48& staging)
    : m_staging(staging),
      m_path(ImportStagingRoot(store) / staging.Hex().c_str()),
      m_staging_dir(StagingArtifactDir(store, staging))
{
    {
        std::lock_guard<std::mutex> lock(g_held_staging_mu);
        if (!g_held_staging.insert(m_staging).second) {
            m_error = "already held in this process";
            return;
        }
    }
    try {
        fs::create_directories(m_path.parent_path());
        if (FILE* file = fsbridge::fopen(m_path, "a")) {
            std::fclose(file);
            auto lock = std::make_unique<fsbridge::FileLock>(m_path);
            if (lock->TryLock()) {
                m_lock = std::move(lock);
                return;
            }
            m_error = lock->GetReason();
        } else {
            m_error = SysErrorString(errno);
        }
    } catch (const fs::filesystem_error& e) {
        m_error = e.code().message();
    }
    std::error_code ec;
    fs::remove(m_path, ec);
    std::lock_guard<std::mutex> lock(g_held_staging_mu);
    g_held_staging.erase(m_staging);
}

ImportStagingMarker::~ImportStagingMarker()
{
    if (!m_lock) return;
    // Release the lock, then remove the marker unless the staging directory
    // is still there. A staging whose removal failed keeps its marker, so the
    // next helper start removes it.
    m_lock.reset();
    std::error_code ec;
    if (fs::symlink_status(m_staging_dir, ec).type() == fs::file_type::not_found) {
        fs::remove(m_path, ec);
    }
    std::lock_guard<std::mutex> lock(g_held_staging_mu);
    g_held_staging.erase(m_staging);
}

ModelCatalog::ModelCatalog(fs::path dir, uint64_t quota_bytes)
    : m_dir(std::move(dir)), m_store(m_dir / "store", quota_bytes)
{
    m_policy.storage_quota_bytes = quota_bytes;
    m_policy.seed_mode = SeedMode::AUTO;
    m_policy.seed_upon_download = true;
    fs::create_directories(m_dir);
    std::string err;
    // A catalog.json that loaded only in part is not saved over either. A field
    // of the wrong type throws; it must not stop the helper at start.
    try {
        if (!LoadLocked(err)) m_unreadable = true;
    } catch (const std::exception&) {
        m_models.clear();
        m_peers.clear();
        m_import_commit.clear();
        m_unreadable = true;
    }
}

size_t ModelCatalog::RemoveLeftoverImportStaging()
{
    // An unreadable catalog is not a reason to delete artifacts, as in
    // RecoverImportJournal. The markers stay for a start that can read it.
    // This does not rewrite catalog.json, so a demand-seed bit is left as the
    // publication rename stored it.
    if (m_unreadable) return 0;
    const fs::path root = ImportStagingRoot(m_store);
    std::error_code ec;
    // A link here could lead the removal out of the catalog directory.
    if (!fs::is_directory(fs::symlink_status(root, ec))) return 0;
    std::vector<std::pair<fs::path, Digest48>> markers;
    for (auto it = fs::directory_iterator(root, ec), end = fs::directory_iterator();
         !ec && it != end; it.increment(ec)) {
        Digest48 staging;
        std::string parse_err;
        std::error_code file_ec;
        if (!Digest48::FromHex(fs::PathToString(it->path().filename()), staging, parse_err) ||
            !fs::is_regular_file(fs::symlink_status(it->path(), file_ec))) continue;
        markers.emplace_back(it->path(), staging);
    }
    std::set<Digest48> live;
    {
        std::lock_guard<std::mutex> lock(m_mu);
        for (const auto& m : m_models) {
            live.insert(m.model_id);
            live.insert(m.artifact_id);
        }
        for (const auto& [id, count] : m_active_artifacts) {
            if (count != 0) live.insert(id);
        }
    }
    size_t removed{0};
    for (const auto& [marker, staging] : markers) {
        if (StagingHeldHere(staging)) continue;
        // A completed artifact, including plaintext a release holds back, is
        // named by the catalog. Staging ids are not. Leave those directories
        // and their markers alone.
        if (live.count(staging) != 0) continue;
        {
            fsbridge::FileLock lock{marker};
            // Another process holds it: that import is still running.
            if (!lock.TryLock()) continue;
            std::error_code dir_ec;
            // The import made its staging as a directory. A link at that name
            // is not followed.
            if (fs::is_directory(fs::symlink_status(StagingArtifactDir(m_store, staging), dir_ec))) {
                std::string err;
                // RemoveArtifact takes the staging's pieces off UsedBytes().
                // If it fails, the marker stays and the next start tries again.
                if (!m_store.RemoveArtifact(staging, err)) continue;
                ++removed;
            }
        }
        std::error_code remove_ec;
        fs::remove(marker, remove_ec);
    }
    return removed;
}

void ModelCatalog::SetImportPublicationObserver(std::function<void(const CatalogEntry&)> observer)
{
    std::lock_guard<std::mutex> lock(m_mu);
    m_publication_observer = std::move(observer);
}

void ModelCatalog::DemandSeedLocked(CatalogEntry& e)
{
    std::string admission;
    if (!CatalogRouteAllows(e, false, admission)) {
        e.seeded = false;
        return;
    }
    EnsureSafetyBound(m_dir);
    if (GlobalSafety().SubjectBlocked(e.model_id.Hex()) || GlobalSafety().SubjectBlocked(e.artifact_id.Hex())) {
        e.seeded = false;
        return;
    }
    if (!ShouldDemandSeed(m_policy, e.admission)) return;
    if (e.incomplete) return;
    if (e.admission == AdmissionLevel::BYTES_VERIFIED ||
        e.admission == AdmissionLevel::STRUCTURE_VERIFIED ||
        e.admission == AdmissionLevel::PROFILE_VERIFIED ||
        e.admission == AdmissionLevel::RUNTIME_OBSERVED ||
        e.admission == AdmissionLevel::PINNED) {
        e.bytes_verified = true;
    }
    e.seeded = true;
    if (!e.seeding_started_at) e.seeding_started_at = GetTime();
    if (e.admission != AdmissionLevel::PINNED && e.admission != AdmissionLevel::ENCRYPTED_UNQUALIFIED) {
        e.admission = AdmissionLevel::SEEDING;
    }
}

void ModelCatalog::SetPolicy(PreservationPolicy p)
{
    std::lock_guard<std::mutex> lock(m_mu);
    const uint64_t hard = m_store.QuotaBytes();
    if (p.storage_quota_bytes == 0 || p.storage_quota_bytes > hard) p.storage_quota_bytes = hard;
    m_policy = p;
}

PreservationPolicy ModelCatalog::Policy() const
{
    std::lock_guard<std::mutex> lock(m_mu);
    return m_policy;
}

bool ModelCatalog::ApplyDemandSeed(const Digest48& model_id, std::string& err)
{
    std::lock_guard<std::mutex> lock(m_mu);
    for (auto& m : m_models) {
        if (m.model_id == model_id || m.artifact_id == model_id) {
            DemandSeedLocked(m);
            return PersistLocked(err);
        }
    }
    err = "unknown model";
    return false;
}

bool ModelCatalog::EnforceQuota(uint64_t need_bytes, std::string& err, bool may_evict)
{
    std::lock_guard<std::mutex> lock(m_mu);
    m_store.EvictUnpinned();
    return EnforceQuotaLocked(need_bytes, err, may_evict);
}

bool ModelCatalog::EnforceDownloadQuota(const VerifiedManifest& manifest, std::string& err,
                                        const std::atomic<bool>* stop, bool may_evict)
{
    const auto cancelled = [&] {
        if (!stop || !stop->load()) return false;
        err = "stopped";
        return true;
    };
    if (cancelled()) return false;
    uint64_t need_bytes = 0;
    for (const auto& file : manifest.core.files) {
        if (need_bytes > std::numeric_limits<uint64_t>::max() - file.size) {
            err = "quota overflow";
            return false;
        }
        need_bytes += file.size;
    }
    bool active;
    {
        std::lock_guard<std::mutex> lock(m_mu);
        active = m_active_artifacts.count(manifest.artifact_id) != 0;
    }
    struct Credit { uint32_t file; uint32_t piece; uint64_t bytes; };
    std::vector<Credit> credits;
    // Reading and hashing a large cached model must not hold the catalog lock.
    // Only an active artifact is protected from ordinary quota eviction.
    if (active) {
        for (uint32_t fi = 0; fi < manifest.core.files.size(); ++fi) {
            const auto& file = manifest.core.files[fi];
            std::vector<uint32_t> pieces;
            m_store.ListCommittedPieces(manifest.artifact_id, fi, pieces);
            for (const auto index : pieces) {
                if (cancelled()) return false;
                std::vector<unsigned char> bytes;
                std::vector<Digest48> proof;
                uint64_t size = 0;
                Digest48 root;
                std::string local_err;
                try {
                    if (!m_store.LoadPieceProof(manifest.artifact_id, fi, index, size, root, proof, local_err)) continue;
                } catch (const std::runtime_error&) {
                    // Wrong-typed local proof fields are not reusable bytes.
                    continue;
                }
                if (size != file.size || root != file.pieces_root ||
                    !m_store.GetPiece(manifest.artifact_id, fi, index, bytes, local_err) ||
                    !VerifyPiece(file.pieces_root, file.size, index, bytes, proof)) continue;
                credits.push_back({fi, index, bytes.size()});
            }
        }
    }
    if (cancelled()) return false;
    std::lock_guard<std::mutex> lock(m_mu);
    m_store.EvictUnpinned();
    if (active && m_active_artifacts.count(manifest.artifact_id)) {
        for (const auto& credit : credits) {
            const fs::path path = m_store.Root() / "artifacts" / manifest.artifact_id.Hex().c_str() /
                                  std::to_string(credit.file).c_str() / (std::to_string(credit.piece) + ".piece").c_str();
            std::error_code ec;
            // Do not credit a piece removed while the lock was released.
            if (fs::file_size(path, ec) == credit.bytes && !ec) need_bytes -= credit.bytes;
        }
    }
    return EnforceQuotaLocked(need_bytes, err, may_evict);
}

bool ModelCatalog::EnforceQuotaLocked(uint64_t need_bytes, std::string& err, bool may_evict)
{
    const uint64_t cap = m_policy.storage_quota_bytes ? std::min(m_policy.storage_quota_bytes, m_store.QuotaBytes()) : m_store.QuotaBytes();
    if (!cap) {
        err = "payload storage is 0 until -modelstorage / -modelcache allocates a quota";
        return false;
    }
    if (m_store.UsedBytes() + need_bytes <= cap) return true;
    if (!may_evict) {
        err = "automatic download does not evict: the model needs more than the free quota";
        return false;
    }
    // As in RemoveModel: an eviction that cannot be saved must not start.
    if (!WritableLocked(err)) return false;
    const int64_t now = GetTime();
    std::vector<EvictItem> items;
    items.reserve(m_models.size());
    uint64_t pinned_bytes = 0;
    for (const auto& m : m_models) {
        EvictItem it;
        it.model_id = m.model_id;
        it.artifact_id = m.artifact_id;
        it.pinned = m.pinned;
        it.seeded = m.seeded;
        it.observed_sources = m.observed_sources;
        it.incomplete = m.incomplete || m.admission == AdmissionLevel::FETCHING;
        it.failed_unqualified = m.admission == AdmissionLevel::FAILED || m.admission == AdmissionLevel::ENCRYPTED_UNQUALIFIED;
        it.expired_ciphertext = m.admission == AdmissionLevel::ENCRYPTED_UNQUALIFIED;
        it.giveback_complete = GiveBackComplete(m_policy, m.useful_bytes_served, m.useful_bytes_received,
                                               m.seeding_started_at ? m.seeding_started_at : m.imported_at, now);
        const int64_t protect_from = m.completed_at ? m.completed_at : m.imported_at;
        it.recently_protected = !m.pinned && protect_from > 0 && (now - protect_from) < m_policy.retain_seconds &&
                               !it.giveback_complete;
        it.last_access_at = m.last_access_at ? m.last_access_at : m.imported_at;
        for (const auto& f : m.core.files) it.bytes += f.size;
        if (m.pinned) pinned_bytes += it.bytes;
        items.push_back(it);
    }
    // Find out first whether eviction can make room at all. The loop below
    // removes artifacts one by one and checks the space only afterwards, so
    // a download larger than the room eviction can free removed every
    // unpinned model and then failed anyway.
    std::set<Digest48> evictable;
    for (const auto& it : items) {
        if (!it.pinned && !m_active_artifacts.count(it.artifact_id)) evictable.insert(it.artifact_id);
    }
    uint64_t freeable = 0;
    for (const auto& artifact : evictable) freeable += m_store.ArtifactBytes(artifact);
    const uint64_t kept = m_store.UsedBytes() > freeable ? m_store.UsedBytes() - freeable : 0;
    if (need_bytes > cap || kept > cap - need_bytes) {
        err = pinned_bytes >= cap ? "PINNED_STORAGE_PRESSURE" : "disk quota";
        return false;
    }
    std::sort(items.begin(), items.end(), [](const EvictItem& a, const EvictItem& b) {
        const int pa = EvictPriority(a);
        const int pb = EvictPriority(b);
        if (pa != pb) return pa < pb;
        if (a.last_access_at != b.last_access_at) return a.last_access_at < b.last_access_at;
        if (a.observed_sources != b.observed_sources) return a.observed_sources > b.observed_sources;
        return a.bytes > b.bytes;
    });
    for (const auto& it : items) {
        if (m_store.UsedBytes() + need_bytes <= cap) break;
        if (it.pinned) continue;
        if (m_active_artifacts.count(it.artifact_id)) continue;
        if (!m_store.RemoveArtifact(it.artifact_id, err)) return false;
        DropPieceTreeCache(it.artifact_id);
        // removemodel deletes the checkout too. Nothing else does, so the
        // checkout of an evicted model stayed on disk, outside the quota, with
        // no catalog entry left to remove it by.
        std::error_code ec;
        fs::remove_all(CheckoutDir(it.artifact_id), ec);
        m_models.erase(std::remove_if(m_models.begin(), m_models.end(), [&](const CatalogEntry& m) {
            return m.model_id == it.model_id;
        }), m_models.end());
    }
    if (m_store.UsedBytes() + need_bytes > cap) {
        if (pinned_bytes >= cap) {
            err = "PINNED_STORAGE_PRESSURE";
        } else {
            err = "disk quota";
        }
        return false;
    }
    return PersistLocked(err);
}

bool ModelCatalog::TransferActive(const Digest48& model_id) const
{
    std::lock_guard<std::mutex> lock(m_mu);
    for (const auto& m : m_models) {
        if (m.model_id == model_id || m.artifact_id == model_id) {
            return m_active_artifacts.count(m.artifact_id) > 0;
        }
    }
    return false;
}

bool ModelCatalog::ForgetEmptyFetch(const Digest48& model_id, std::string& err)
{
    std::lock_guard<std::mutex> lock(m_mu);
    const auto it = std::find_if(m_models.begin(), m_models.end(), [&](const CatalogEntry& m) {
        return m.model_id == model_id;
    });
    if (it == m_models.end() || it->admission != AdmissionLevel::FETCHING || it->pinned ||
        m_active_artifacts.count(it->artifact_id) || m_store.ArtifactBytes(it->artifact_id) != 0) {
        return false;
    }
    const CatalogEntry prior = *it;
    const auto pos = m_models.erase(it);
    if (PersistLocked(err)) return true;
    m_models.insert(pos, prior);
    return false;
}

bool ModelCatalog::RemoveModel(const Digest48& model_id, Digest48& artifact_out, std::string& err)
{
    std::lock_guard<std::mutex> lock(m_mu);
    const auto it = std::find_if(m_models.begin(), m_models.end(), [&](const CatalogEntry& m) {
        return m.model_id == model_id || m.artifact_id == model_id;
    });
    if (it == m_models.end()) {
        err = "unknown model";
        return false;
    }
    const Digest48 artifact = it->artifact_id;
    if (m_active_artifacts.count(artifact)) {
        err = "model is in use; cancel its download, unload it, or wait for the transfer to finish";
        return false;
    }
    // The entry stays in a catalog.json that is not replaced, so do not delete
    // the pieces it names.
    if (!WritableLocked(err)) return false;
    const auto sharing = std::count_if(m_models.begin(), m_models.end(), [&](const CatalogEntry& m) {
        return m.artifact_id == artifact;
    });
    if (sharing == 1) {
        if (!m_store.RemoveArtifact(artifact, err)) return false;
        DropPieceTreeCache(artifact);
    }
    m_store.Unpin(it->model_id);
    m_store.Unpin(artifact);
    m_models.erase(it);
    artifact_out = artifact;
    return PersistLocked(err);
}

bool ModelCatalog::WritableLocked(std::string& err) const
{
    if (!m_unreadable) return true;
    err = "catalog.json cannot be read; it is kept and not replaced";
    return false;
}

bool ModelCatalog::PersistLocked(std::string& err)
{
    if (!WritableLocked(err)) return false;
    UniValue arr(UniValue::VARR);
    for (const auto& m : m_models) {
        UniValue o(UniValue::VOBJ);
        o.pushKV("model_id", m.model_id.Hex());
        o.pushKV("artifact_id", m.artifact_id.Hex());
        o.pushKV("label", m.label);
        o.pushKV("seeded", m.seeded);
        o.pushKV("pinned", m.pinned);
        o.pushKV("observed_sources", m.observed_sources);
        o.pushKV("admission", AdmissionLevelName(m.admission));
        o.pushKV("bytes_verified", m.bytes_verified);
        o.pushKV("source_path", m.source_path);
        o.pushKV("imported_at", m.imported_at);
        o.pushKV("completed_at", m.completed_at);
        o.pushKV("last_access_at", m.last_access_at);
        o.pushKV("last_served_at", m.last_served_at);
        o.pushKV("useful_bytes_served", m.useful_bytes_served);
        o.pushKV("useful_bytes_received", m.useful_bytes_received);
        o.pushKV("seeding_started_at", m.seeding_started_at);
        o.pushKV("incomplete", m.incomplete);
        o.pushKV("format_profile", m.core.format_profile);
        if (!m.weight_format.empty()) o.pushKV("weight_format", m.weight_format);
        o.pushKV("execution_profile", m.core.execution_profile);
        o.pushKV("config_sha384", m.core.config_sha384.Hex());
        o.pushKV("tokenizer_sha384", m.core.tokenizer_sha384.Hex());
        UniValue files(UniValue::VARR);
        for (const auto& f : m.core.files) files.push_back(CoreFileJson(f));
        o.pushKV("files", files);
        arr.push_back(o);
    }
    UniValue root(UniValue::VOBJ);
    root.pushKV("models", arr);
    UniValue peers(UniValue::VARR);
    for (const auto& p : m_peers) peers.push_back(p);
    root.pushKV("peers", peers);
    if (!m_import_commit.empty()) root.pushKV("import_commit", m_import_commit);
    const fs::path tmp = m_dir / "catalog.json.tmp";
    const fs::path final_path = m_dir / "catalog.json";
    std::ofstream out(tmp, std::ios::trunc);
    if (!out) {
        err = "catalog write failed";
        return false;
    }
    out << root.write(2, 0) << "\n";
    out.close();
    std::error_code ec;
    if (!out) {
        // A full disk can fail the write or only the flush at close. Do not
        // rename a cut-short file over catalog.json: LoadLocked cannot read it
        // and the catalog would start empty.
        fs::remove(tmp, ec);
        err = "catalog write failed";
        return false;
    }
    {
        const int fd = ::open(fs::PathToString(tmp).c_str(), O_RDONLY);
        if (fd < 0) {
            fs::remove(tmp, ec);
            err = "catalog write failed";
            return false;
        }
        const int synced = ::fsync(fd);
        ::close(fd);
        if (synced != 0) {
            fs::remove(tmp, ec);
            err = "catalog write failed";
            return false;
        }
    }
    fs::rename(tmp, final_path, ec);
    if (ec) {
        err = "catalog rename failed";
        return false;
    }
    const int dirfd = ::open(fs::PathToString(m_dir).c_str(), O_RDONLY | O_DIRECTORY);
    if (dirfd >= 0) {
        (void)::fsync(dirfd);
        ::close(dirfd);
    }
    return true;
}

bool ModelCatalog::LoadLocked(std::string& err)
{
    m_models.clear();
    m_import_commit.clear();
    const fs::path path = m_dir / "catalog.json";
    m_unreadable = false;
    std::ifstream in(path);
    if (!in) {
        // A file that is there but cannot be opened is not an empty catalog:
        // saving over it would drop every model entry and peer it holds.
        std::error_code ec;
        const bool regular{fs::is_regular_file(path, ec)};
        m_unreadable = regular || (ec && ec != std::errc::no_such_file_or_directory);
        if (m_unreadable) err = "catalog json";
        return !m_unreadable;
    }
    std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    UniValue root;
    if (!root.read(raw) || !root.isObject()) {
        m_unreadable = true;
        err = "catalog json";
        return false;
    }
    if (root.exists("import_commit") && root["import_commit"].isStr()) {
        m_import_commit = root["import_commit"].get_str();
    }
    if (root.exists("peers")) {
        for (const auto& p : root["peers"].getValues()) {
            // Drop contacts saved before AddPeer checked them, so they do not
            // keep taking one of the 64 slots.
            if (DialablePeerEndpoint(p.get_str())) m_peers.push_back(p.get_str());
        }
    }
    if (!root.exists("models")) return true;
    for (const auto& o : root["models"].getValues()) {
        CatalogEntry e;
        if (!Digest48::FromHex(o["model_id"].get_str(), e.model_id, err)) return false;
        if (!Digest48::FromHex(o["artifact_id"].get_str(), e.artifact_id, err)) return false;
        e.label = o["label"].get_str();
        e.seeded = o["seeded"].get_bool();
        e.pinned = o["pinned"].get_bool();
        if (o.exists("observed_sources")) e.observed_sources = o["observed_sources"].getInt<int>();
        e.source_path = o["source_path"].get_str();
        if (o.exists("imported_at")) e.imported_at = o["imported_at"].getInt<int64_t>();
        if (o.exists("completed_at")) e.completed_at = o["completed_at"].getInt<int64_t>();
        if (o.exists("last_access_at")) e.last_access_at = o["last_access_at"].getInt<int64_t>();
        if (o.exists("last_served_at")) e.last_served_at = o["last_served_at"].getInt<int64_t>();
        if (o.exists("useful_bytes_served")) e.useful_bytes_served = o["useful_bytes_served"].getInt<int64_t>();
        if (o.exists("useful_bytes_received")) e.useful_bytes_received = o["useful_bytes_received"].getInt<int64_t>();
        if (o.exists("seeding_started_at")) e.seeding_started_at = o["seeding_started_at"].getInt<int64_t>();
        if (o.exists("incomplete")) e.incomplete = o["incomplete"].get_bool();
        e.core.version = 2;
        e.core.format_profile = static_cast<uint16_t>(o["format_profile"].getInt<int>());
        if (o.exists("weight_format") && o["weight_format"].isStr()) {
            const std::string fmt = o["weight_format"].get_str();
            if (fmt == "exl3" || fmt == "gguf" || fmt == "safetensors") e.weight_format = fmt;
        }
        e.core.execution_profile = static_cast<uint16_t>(o["execution_profile"].getInt<int>());
        if (!Digest48::FromHex(o["config_sha384"].get_str(), e.core.config_sha384, err)) return false;
        if (!Digest48::FromHex(o["tokenizer_sha384"].get_str(), e.core.tokenizer_sha384, err)) return false;
        for (const auto& f : o["files"].getValues()) {
            CoreFile cf;
            if (!CoreFileFromJson(f, cf, err)) return false;
            e.core.files.push_back(cf);
        }
        e.artifact.version = 2;
        e.artifact.codec = 1;
        e.artifact.model_id = e.model_id;
        e.artifact.files = e.core.files;
        e.admission = e.pinned ? AdmissionLevel::PINNED :
                      (e.seeded ? AdmissionLevel::SEEDING : AdmissionLevel::STRUCTURE_VERIFIED);
        if (o.exists("bytes_verified")) e.bytes_verified = o["bytes_verified"].get_bool();
        else e.bytes_verified = e.seeded || e.pinned || AdmissionImpliesBytesVerified(e.admission);
        if (e.incomplete) {
            // A partial copy stays one after a restart: the levels above count
            // as verified bytes for the serve route.
            e.admission = AdmissionLevel::FETCHING;
            e.bytes_verified = false;
            e.seeded = false;
        }
        if (e.pinned) {
            std::string pin_err;
            m_store.Pin(e.model_id, pin_err);
            m_store.Pin(e.artifact_id, pin_err);
        }
        m_models.push_back(std::move(e));
    }
    return true;
}

void ModelCatalog::RecoverImportJournal()
{
    // An unreadable catalog is not a reason to delete or restore artifacts.
    if (m_unreadable) return;
    const fs::path journal = m_dir / "import-journal";
    std::error_code ec;
    if (!fs::exists(journal)) return;
    for (const auto& ent : fs::directory_iterator(journal)) {
        if (!ent.is_regular_file()) continue;
        std::ifstream in(ent.path());
        if (!in) continue;
        std::string phase, artifact, staging, retired, line;
        while (std::getline(in, line)) {
            const auto eq = line.find('=');
            if (eq == std::string::npos) continue;
            const std::string key = line.substr(0, eq);
            const std::string value = line.substr(eq + 1);
            if (key == "phase") phase = value;
            else if (key == "artifact") artifact = value;
            else if (key == "staging") staging = value;
            else if (key == "retired") retired = value;
        }
        if (phase.empty() || artifact.empty() || retired.empty()) continue;
        Digest48 artifact_id;
        std::string perr;
        if (!Digest48::FromHex(artifact, artifact_id, perr)) continue;
        std::string ignored;
        // "installed" still names the previous phase when the process died
        // after the catalog rename. The catalog token is the durable proof
        // that the new generation was committed; without it, put the old
        // generation back.
        if (phase == "committed" || (phase == "installed" && m_import_commit == retired)) {
            (void)m_store.DropRetired(retired, ignored);
            fs::remove(ent.path(), ec);
            continue;
        }
        if (phase == "retired" || phase == "installed") {
            (void)m_store.RestoreRetired(retired, artifact_id, ignored);
            Digest48 staging_id;
            if (Digest48::FromHex(staging, staging_id, perr)) {
                (void)m_store.RemoveArtifact(staging_id, ignored);
            }
            fs::remove(ent.path(), ec);
        }
    }
}

bool ModelCatalog::ImportPath(const std::string& path, bool pin, CatalogEntry& out, std::string& err,
                              const std::function<bool(const CatalogEntry&)>& demand_seed_allowed)
{
    if (m_store.QuotaBytes() == 0) {
        err = "payload storage is 0 until -modelstorage / -modelcache allocates a quota";
        return false;
    }
    EnsureSafetyBound(m_dir);
    const fs::path src = fs::PathFromString(path);
    std::error_code sec;
    if (fs::is_symlink(src, sec)) {
        err = "symlink rejected";
        return false;
    }
    if (!fs::exists(src)) {
        err = "path does not exist";
        return false;
    }
    std::vector<std::pair<fs::path, std::string>> files;
    if (fs::is_regular_file(src)) {
        const std::string name = fs::PathToString(src.filename());
        std::string perr;
        if (!IsPortableRelPath(name, perr)) {
            err = perr;
            return false;
        }
        bool skip = false;
        (void)RoleFromRelPath(name, skip);
        if (skip) {
            err = "skipped unsafe or unsupported name";
            return false;
        }
        files.emplace_back(src, name);
    } else if (fs::is_directory(src)) {
        for (const auto& ent : fs::recursive_directory_iterator(src)) {
            if (ent.is_symlink()) continue;
            if (!ent.is_regular_file()) continue;
            fs::path rel = fs::relative(ent.path(), src);
            std::string rels = rel.generic_string();
            std::string perr;
            if (!IsPortableRelPath(rels, perr)) continue;
            bool skip = false;
            (void)RoleFromRelPath(rels, skip);
            if (skip) continue;
            files.emplace_back(ent.path(), rels);
        }
    } else {
        err = "not a file or directory";
        return false;
    }
    if (files.empty()) {
        err = "no importable files (pickle/.pt/.py/.so/.bin skipped)";
        return false;
    }
    std::sort(files.begin(), files.end(), [](const auto& a, const auto& b) { return a.second < b.second; });
    bool has_weights = false;
    for (const auto& file : files) {
        const auto lower = ToLower(file.second);
        // The same weight files RoleFromRelPath names, so the BtxEnc2
        // ciphertext that createmodelrelease imports counts as weights.
        if (lower.ends_with(".gguf") || lower.ends_with(".safetensors") || lower.ends_with(".exl3") ||
            lower.ends_with(".btxenc")) {
            has_weights = true;
            break;
        }
    }
    if (!has_weights) {
        err = "no weight files";
        return false;
    }
    uint64_t payload_bytes = 0;
    for (const auto& file : files) {
        std::error_code sz_ec;
        const auto sz = fs::file_size(file.first, sz_ec);
        if (sz_ec) {
            err = "path does not exist";
            return false;
        }
        if (payload_bytes > std::numeric_limits<uint64_t>::max() - static_cast<uint64_t>(sz)) {
            err = "disk quota";
            return false;
        }
        payload_bytes += static_cast<uint64_t>(sz);
    }
    if (!m_store.TryReserve(payload_bytes, err)) return false;
    struct ReservationRelease {
        ModelStore& store;
        uint64_t bytes;
        ~ReservationRelease() { store.ReleaseReservation(bytes); }
    } reservation{m_store, payload_bytes};

    std::ostringstream nonce;
    nonce << std::hex << std::random_device{}() << std::random_device{}();
    const Digest48 staging = StagingId(nonce.str());
    // Released after the staging is renamed or removed (declared first). If
    // this process dies first, the helper removes the staging at its next
    // start. The constructor does not.
    const ImportStagingMarker marker{m_store, staging};
    if (!marker.Held()) {
        err = "import staging marker failed: " + marker.Error();
        return false;
    }
    bool commit_staging = false;
    struct StagingCleanup {
        ModelStore& store;
        Digest48 id;
        bool& commit;
        ~StagingCleanup()
        {
            if (commit) return;
            std::string ignored;
            (void)store.RemoveArtifact(id, ignored);
        }
    } cleanup{m_store, staging, commit_staging};

    std::vector<CoreFile> cores;
    bool saw_st = false, saw_gguf = false, saw_exl3 = false;
    QualReport last_qual;
    uint32_t file_index = 0;
    for (const auto& [p, rel] : files) {
        CoreFile cf;
        if (!ImportRegularFile(m_store, staging, file_index, p, rel, cf, &last_qual, err)) {
            return false;
        }
        const auto lower_rel = ToLower(rel);
        if (lower_rel.ends_with(".safetensors") || lower_rel.ends_with(".exl3")) saw_st = true;
        if (lower_rel.ends_with(".gguf")) saw_gguf = true;
        if (last_qual.exl3) saw_exl3 = true;
        const std::string base = ToLower(fs::PathToString(fs::PathFromString(rel).filename()));
        if ((base == "config.json" || base == "quantization_config.json") &&
            FileDeclaresExl3(fs::PathToString(p))) {
            saw_exl3 = true;
        }
        cores.push_back(cf);
        ++file_index;
    }
    std::string weight_format;
    if (saw_exl3 && !saw_gguf) weight_format = "exl3";
    else if (saw_gguf && !saw_st) weight_format = "gguf";
    else if (saw_st) weight_format = "safetensors";

    ModelCore mc;
    mc.version = 2;
    mc.format_profile = saw_gguf && !saw_st ? 2 : 1;
    mc.execution_profile = 0;
    for (const auto& cf : cores) {
        if (cf.role == FileRole::CONFIG && mc.config_sha384.IsNull()) mc.config_sha384 = cf.sha384;
        if (cf.role == FileRole::TOKENIZER && mc.tokenizer_sha384.IsNull()) mc.tokenizer_sha384 = cf.sha384;
    }
    mc.files = cores;
    std::vector<unsigned char> encoded;
    if (!EncodeModelCore(mc, encoded, err)) return false;
    const Digest48 model_id = ModelCoreId(encoded);

    ArtifactCore ac;
    ac.version = 2;
    ac.codec = 1;
    ac.model_id = model_id;
    ac.files = cores;
    std::vector<unsigned char> aenc;
    if (!EncodeArtifactCore(ac, aenc, err)) return false;
    const Digest48 artifact_id = ArtifactCoreId(aenc);
    // Decide demand-seed before the catalog lock and before the rename that
    // publishes the entry. PlaintextServeAllowed reads the catalog, so it
    // cannot run under m_mu. The bool below is what that one rename stores.
    // A crash after the rename cannot resurrect a demand seed that was never
    // written, and a reader cannot observe one that was written and deleted.
    bool allow_demand_seed = true;
    if (demand_seed_allowed) {
        CatalogEntry preview;
        preview.model_id = model_id;
        preview.artifact_id = artifact_id;
        preview.core = mc;
        preview.artifact = ac;
        allow_demand_seed = demand_seed_allowed(preview);
    }
    // Preparation is done. The catalogue lock covers only the commit decision.
    // Retired bytes are reclaimed after that lock is released. This object is
    // declared before the lock, so its destructor runs after the lock and
    // after the publication notice.
    struct RetiredDrop {
        ModelStore& store;
        fs::path dir;
        std::string token;
        ~RetiredDrop()
        {
            if (token.empty()) return;
            std::string ignored;
            (void)store.DropRetired(token, ignored);
            ClearImportJournal(dir, token);
        }
    } retired_drop{m_store, m_dir, {}};
    // Declared before the lock so its destructor runs after the lock is
    // released. A reader invoked here sees the entry the rename stored.
    struct PublicationNotice {
        std::function<void(const CatalogEntry&)> fn;
        CatalogEntry entry;
        bool armed{false};
        ~PublicationNotice()
        {
            if (armed && fn) fn(entry);
        }
    } notice;
    std::lock_guard<std::mutex> lock(m_mu);
    auto note_published = [&](const CatalogEntry& published) {
        if (!m_publication_observer) return;
        notice.entry = published;
        notice.fn = m_publication_observer;
        notice.armed = true;
    };
    auto apply_publication = [&](CatalogEntry& entry) {
        if (!allow_demand_seed) {
            entry.seeded = false;
            return;
        }
        DemandSeedLocked(entry);
    };
    if (m_store.QuotaBytes() == 0) {
        err = "payload storage is 0 until -modelstorage / -modelcache allocates a quota";
        return false;
    }
    // A fetch that did not finish (getmodel stopped, importbtxpackage) leaves an
    // incomplete entry for this model, with or without some of its pieces. This
    // import has every byte verified, so it completes that entry. Before, the
    // catalog got a second entry with the same model id, or kept the partial
    // pieces and answered as if the files had been imported.
    CatalogEntry* partial = nullptr;
    for (auto& m : m_models) {
        if (m.incomplete && (m.model_id == model_id || m.artifact_id == artifact_id)) {
            partial = &m;
            break;
        }
    }
    if (partial) {
        for (const auto& m : m_models) {
            if (!m.incomplete && (m.artifact_id == artifact_id || m.artifact_id == partial->artifact_id)) {
                partial = nullptr;
                break;
            }
        }
    }
    std::string retired_token;
    auto restore_retired = [&](bool installed) {
        if (retired_token.empty()) return;
        std::string ignored;
        if (installed) (void)m_store.RenameArtifact(artifact_id, staging, ignored);
        (void)m_store.RestoreRetired(retired_token, artifact_id, ignored);
        ClearImportJournal(m_dir, retired_token);
        retired_token.clear();
        commit_staging = false;
        m_import_commit.clear();
    };
    // The catalog write that carries m_import_commit is the durable commit.
    // Only then may the previous generation be deleted, and only outside m_mu.
    auto authorize_cleanup = [&]() {
        if (retired_token.empty()) return;
        if (!WriteImportJournal(m_dir, retired_token, "committed", artifact_id.Hex(), staging.Hex())) return;
        retired_drop.token = retired_token;
        retired_token.clear();
        m_import_commit.clear();
    };
    if (partial) {
        if (m_active_artifacts.count(partial->artifact_id) || m_active_artifacts.count(artifact_id)) {
            err = "a transfer of this model is running";
            return false;
        }
    }
    if (!m_store.RenameArtifact(staging, artifact_id, err)) {
        if (err != "destination artifact exists") return false;
        const bool busy = m_active_artifacts.count(artifact_id) ||
                          (partial && m_active_artifacts.count(partial->artifact_id));
        // Prefer the complete entry: a catalog written before ImportPath
        // completed partial entries can hold an incomplete duplicate of it, in
        // front of it. That duplicate is dropped (quota eviction erases every
        // entry of a model id, so it would take the complete one along).
        CatalogEntry* found = nullptr;
        for (auto& m : m_models) {
            if (m.artifact_id != artifact_id) continue;
            if (!found || (found->incomplete && !m.incomplete)) found = &m;
        }
        if (busy) {
            if (!found || found->incomplete) {
                err = "a transfer of this model is running";
                return false;
            }
        } else {
            // A complete entry whose source, pin, and duplicates are unchanged
            // is left in place. Reimporting it must not save the catalog: a
            // caller can re-ask while catalog.json cannot be replaced.
            bool unchanged = false;
            if (found && !found->incomplete) {
                bool duplicate = false;
                for (const auto& m : m_models) {
                    if (m.incomplete && m.model_id == found->model_id && m.artifact_id == artifact_id) {
                        duplicate = true;
                    }
                }
                unchanged = found->source_path == path && !(pin && !found->pinned) && !duplicate;
            }
            if (unchanged) {
                err.clear();
            } else {
                retired_token = staging.Hex();
                if (!WriteImportJournal(m_dir, retired_token, "retired", artifact_id.Hex(), staging.Hex())) {
                    err = "catalog write failed";
                    retired_token.clear();
                    return false;
                }
                if (!m_store.RetireArtifact(artifact_id, retired_token, err) ||
                    !m_store.RenameArtifact(staging, artifact_id, err)) {
                    restore_retired(false);
                    return false;
                }
                if (!WriteImportJournal(m_dir, retired_token, "installed", artifact_id.Hex(), staging.Hex())) {
                    err = "catalog write failed";
                    restore_retired(true);
                    return false;
                }
                commit_staging = true;
                DropPieceTreeCache(artifact_id);
            }
        }
        std::vector<CatalogEntry> dropped;
        if (found && !found->incomplete) {
            const Digest48 keep_model = found->model_id;
            std::vector<CatalogEntry> kept;
            for (auto& m : m_models) {
                if (m.incomplete && m.model_id == keep_model && m.artifact_id == artifact_id) {
                    dropped.push_back(std::move(m));
                } else {
                    kept.push_back(std::move(m));
                }
            }
            m_models = std::move(kept);
            found = nullptr;
            for (auto& m : m_models) {
                if (m.artifact_id == artifact_id && !m.incomplete) {
                    found = &m;
                    break;
                }
            }
        }
        // An incomplete match is completed below. Returning it here would
        // leave the fetch marked incomplete after the verified import.
        if (found && !found->incomplete) {
            CatalogEntry& m = *found;
            const bool promote_pin = pin && !m.pinned;
            const bool replacing = !retired_token.empty();
            const bool withhold_seed = !allow_demand_seed && m.seeded;
            if (replacing) m_import_commit = retired_token;
            if (m.source_path != path || promote_pin || !dropped.empty() || replacing || withhold_seed) {
                const auto previous_source_path = m.source_path;
                const bool previous_pin = m.pinned;
                const auto previous_admission = m.admission;
                const bool previous_verification = m.bytes_verified;
                const bool previous_seeded = m.seeded;
                // This import verified the same artifact at the caller's path.
                // Keep that usable source across subsequent calls and restarts.
                m.source_path = path;
                if (promote_pin) {
                    m.pinned = true;
                    m.admission = AdmissionLevel::PINNED;
                    m.bytes_verified = true;
                }
                if (withhold_seed) m.seeded = false;
                if (!PersistLocked(err)) {
                    m.source_path = previous_source_path;
                    m.pinned = previous_pin;
                    m.admission = previous_admission;
                    m.bytes_verified = previous_verification;
                    m.seeded = previous_seeded;
                    for (auto& d : dropped) m_models.push_back(std::move(d));
                    m_import_commit.clear();
                    restore_retired(true);
                    return false;
                }
                if (promote_pin) {
                    std::string pin_err;
                    m_store.Pin(model_id, pin_err);
                    m_store.Pin(artifact_id, pin_err);
                }
            }
            err.clear();
            out = m;
            authorize_cleanup();
            note_published(out);
            return true;
        }
        err.clear();
    } else {
        commit_staging = true;
    }
    DropPieceTreeCache(staging);

    out = {};
    out.model_id = model_id;
    out.artifact_id = artifact_id;
    out.label = fs::PathToString(src.filename());
    out.seeded = false;
    out.pinned = pin;
    out.admission = pin ? AdmissionLevel::PINNED : AdmissionLevel::STRUCTURE_VERIFIED;
    out.bytes_verified = pin;
    out.core = std::move(mc);
    out.artifact = std::move(ac);
    out.source_path = path;
    out.weight_format = weight_format;
    out.imported_at = GetTime();
    out.completed_at = out.imported_at;
    out.last_access_at = out.imported_at;
    out.incomplete = false;
    if (partial) {
        const CatalogEntry before = *partial;
        out.pinned = pin || before.pinned;
        out.admission = out.pinned ? AdmissionLevel::PINNED : AdmissionLevel::STRUCTURE_VERIFIED;
        out.bytes_verified = out.pinned;
        if (before.imported_at) out.imported_at = before.imported_at;
        if (before.artifact_id == artifact_id) {
            out.useful_bytes_served = before.useful_bytes_served;
            out.useful_bytes_received = before.useful_bytes_received;
            out.last_served_at = before.last_served_at;
        }
        apply_publication(out);
        *partial = out;
        if (!retired_token.empty()) m_import_commit = retired_token;
        if (!PersistLocked(err)) {
            *partial = before;
            m_import_commit.clear();
            restore_retired(true);
            std::string rollback_err;
            if (commit_staging && m_store.RenameArtifact(artifact_id, staging, rollback_err)) commit_staging = false;
            return false;
        }
        if (out.pinned) {
            std::string pin_err;
            m_store.Pin(model_id, pin_err);
            m_store.Pin(artifact_id, pin_err);
        }
        if (before.artifact_id != artifact_id) {
            std::string ignored;
            (void)m_store.RemoveArtifact(before.artifact_id, ignored);
            m_store.Unpin(before.artifact_id);
            DropPieceTreeCache(before.artifact_id);
        }
        authorize_cleanup();
        note_published(out);
        return true;
    }
    apply_publication(out);
    if (m_models.size() >= MAX_CATALOG_MODELS) {
        err = "catalog entry cap";
        restore_retired(true);
        if (commit_staging) {
            std::string rollback_err;
            if (m_store.RenameArtifact(artifact_id, staging, rollback_err)) commit_staging = false;
        }
        return false;
    }
    if (!retired_token.empty()) m_import_commit = retired_token;
    m_models.push_back(out);
    if (!PersistLocked(err)) {
        m_models.pop_back();
        m_import_commit.clear();
        restore_retired(true);
        if (commit_staging) {
            // Only undo a rename performed by this call. If the move back fails,
            // keep the complete artifact for a later verified retry.
            std::string rollback_err;
            if (m_store.RenameArtifact(artifact_id, staging, rollback_err)) {
                commit_staging = false;
            }
        }
        return false;
    }
    authorize_cleanup();
    if (pin) {
        std::string pin_err;
        m_store.Pin(model_id, pin_err);
        m_store.Pin(artifact_id, pin_err);
    }
    note_published(out);
    return true;
}

bool ModelCatalog::Seed(const Digest48& model_id, bool on, std::string& err)
{
    std::lock_guard<std::mutex> lock(m_mu);
    for (auto& m : m_models) {
        // As PinModel and RemoveModel: a model is found by its artifact id too.
        if (m.model_id == model_id || m.artifact_id == model_id) {
            if (on) {
                // An incomplete replica is not seeded, as in DemandSeedLocked.
                if (m.incomplete) {
                    err = "incomplete replica";
                    return false;
                }
                std::string admission;
                if (!CatalogRouteAllows(m, false, admission)) {
                    AssignRouteErr(admission, err);
                    return false;
                }
                EnsureSafetyBound(m_dir);
                if (GlobalSafety().SubjectBlocked(m.model_id.Hex()) || GlobalSafety().SubjectBlocked(m.artifact_id.Hex())) {
                    err = "safety";
                    return false;
                }
                const CatalogEntry prior = m;
                m.seeded = true;
                m.bytes_verified = m.bytes_verified || AdmissionImpliesBytesVerified(m.admission);
                m.admission = AdmissionLevel::SEEDING;
                if (PersistLocked(err)) return true;
                m = prior;
                return false;
            }
            // Seeding stops even when the save fails: a safety report, a
            // refused route and a sealed release stop it this way.
            m.seeded = false;
            return PersistLocked(err);
        }
    }
    err = "unknown model";
    return false;
}

bool ModelCatalog::PinModel(const Digest48& model_id, bool on, std::string& err)
{
    std::lock_guard<std::mutex> lock(m_mu);
    for (auto& m : m_models) {
        if (m.model_id == model_id || m.artifact_id == model_id) {
            const CatalogEntry prior = m;
            m.pinned = on;
            if (m.incomplete) {
                // PINNED counts as verified bytes; a partial copy keeps FETCHING
                // and its pin.
                m.admission = AdmissionLevel::FETCHING;
            } else if (on) {
                m.admission = AdmissionLevel::PINNED;
            } else {
                m.admission = m.seeded ? AdmissionLevel::SEEDING : AdmissionLevel::STRUCTURE_VERIFIED;
            }
            if (!PersistLocked(err)) {
                m = prior;
                return false;
            }
            if (on) {
                std::string pin_err;
                m_store.Pin(m.model_id, pin_err);
                m_store.Pin(m.artifact_id, pin_err);
            } else {
                m_store.Unpin(m.model_id);
                m_store.Unpin(m.artifact_id);
            }
            return true;
        }
    }
    err = "unknown model";
    return false;
}

void ModelCatalog::SetQuotaBytes(uint64_t bytes)
{
    std::lock_guard<std::mutex> lock(m_mu);
    m_store.SetQuotaBytes(bytes);
    m_policy.storage_quota_bytes = bytes;
}

void ModelCatalog::BeginTransfer(const Digest48& artifact)
{
    std::lock_guard<std::mutex> lock(m_mu);
    ++m_active_artifacts[artifact];
}

void ModelCatalog::EndTransfer(const Digest48& artifact)
{
    std::lock_guard<std::mutex> lock(m_mu);
    const auto it = m_active_artifacts.find(artifact);
    if (it == m_active_artifacts.end()) return;
    if (--it->second == 0) m_active_artifacts.erase(it);
}

UniValue ModelCatalog::FileAvailabilityJson(const Digest48& artifact, const ModelCore& core) const
{
    UniValue files(UniValue::VARR);
    uint32_t fi = 0;
    for (const auto& f : core.files) {
        UniValue one(UniValue::VOBJ);
        one.pushKV("file_index", static_cast<int>(fi));
        one.pushKV("file_size", f.size);
        std::vector<uint32_t> have;
        m_store.ListCommittedPieces(artifact, fi, have);
        std::string rerr;
        std::vector<PieceRange> ranges;
        CompactPieceRanges(have, ranges, rerr);
        one.pushKV("ranges", PieceRangesToJson(ranges));
        const uint32_t n = f.size == 0 ? 0u : static_cast<uint32_t>((f.size + PIECE_SIZE - 1) / PIECE_SIZE);
        const bool complete = PieceComplete(f.size, static_cast<uint32_t>(have.size())) && have.size() == n;
        one.pushKV("complete", complete);
        one.pushKV("piece_count", static_cast<int>(have.size()));
        one.pushKV("pieces_total", static_cast<int>(n));
        one.pushKV("piece_size", static_cast<int64_t>(PIECE_SIZE));
        one.pushKV("hash_alg", "sha384");
        files.push_back(one);
        ++fi;
    }
    return files;
}

uint64_t ModelCatalog::PinnedBytes() const
{
    std::lock_guard<std::mutex> lock(m_mu);
    uint64_t n = 0;
    for (const auto& m : m_models) {
        if (!m.pinned) continue;
        for (const auto& f : m.core.files) n += f.size;
    }
    return n;
}

uint64_t ModelCatalog::ReclaimableBytes() const
{
    std::lock_guard<std::mutex> lock(m_mu);
    uint64_t n = 0;
    for (const auto& m : m_models) {
        if (m.pinned) continue;
        for (const auto& f : m.core.files) n += f.size;
    }
    return n;
}

bool ModelCatalog::ImportFits(uint64_t bytes, bool& evicts) const
{
    evicts = false;
    std::lock_guard<std::mutex> lock(m_mu);
    const uint64_t cap = m_policy.storage_quota_bytes ? std::min(m_policy.storage_quota_bytes, m_store.QuotaBytes()) : m_store.QuotaBytes();
    if (!cap) return false;
    const uint64_t used = m_store.UsedBytes();
    const uint64_t reserved = m_store.ReservedBytes();
    if (FitsQuota(cap, used, reserved, bytes)) return true;
    // The same models EnforceQuotaLocked may remove.
    std::set<Digest48> evictable;
    for (const auto& m : m_models) {
        if (!m.pinned && !m_active_artifacts.count(m.artifact_id)) evictable.insert(m.artifact_id);
    }
    uint64_t freeable = 0;
    for (const auto& artifact : evictable) freeable += m_store.ArtifactBytes(artifact);
    evicts = FitsQuota(cap, used > freeable ? used - freeable : 0, reserved, bytes);
    return evicts;
}

void ModelCatalog::MakeRoomForImport(const fs::path& src, uint64_t bytes)
{
    bool evicts = false;
    if (!ImportFits(bytes, evicts) || !evicts) return;
    // A checkout from exportmodelpath goes away together with its model.
    std::error_code ec;
    const auto dir = std::filesystem::weakly_canonical(m_dir, ec);
    if (ec) return;
    const auto from = std::filesystem::weakly_canonical(src, ec);
    if (ec || std::mismatch(dir.begin(), dir.end(), from.begin(), from.end()).first == dir.end()) return;
    std::string ignored; // the import itself reports a missing quota
    (void)EnforceQuota(bytes + m_store.ReservedBytes(), ignored);
}

bool ModelCatalog::List(UniValue& out) const
{
    std::lock_guard<std::mutex> lock(m_mu);
    out = UniValue(UniValue::VOBJ);
    out.pushKV("schema_version", 2);
    out.pushKV("coverage", "incomplete");
    out.pushKV("local_count", static_cast<int>(m_models.size()));
    UniValue arr(UniValue::VARR);
    for (const auto& m : m_models) {
        UniValue o(UniValue::VOBJ);
        std::string uri, e;
        EncodeResource(ResourceKind::MODEL, m.model_id, uri, e);
        o.pushKV("uri", uri);
        o.pushKV("model_id", m.model_id.Hex());
        o.pushKV("artifact_id", m.artifact_id.Hex());
        o.pushKV("label", m.label);
        o.pushKV("seeded", m.seeded);
        o.pushKV("pinned", m.pinned);
        o.pushKV("observed_sources", m.observed_sources);
        o.pushKV("admission", AdmissionLevelName(m.admission));
        o.pushKV("bytes_verified", m.bytes_verified || AdmissionImpliesBytesVerified(m.admission));
        o.pushKV("structure_verified", AdmissionImpliesStructureVerified(m.admission));
        if (m.bytes_verified || AdmissionImpliesBytesVerified(m.admission)) {
            o.pushKV("content_admission", "BYTES_VERIFIED");
        }
        uint64_t bytes = 0;
        for (const auto& f : m.core.files) bytes += f.size;
        o.pushKV("bytes", bytes);
        o.pushKV("incomplete", m.incomplete);
        UniValue files = FileAvailabilityJson(m.artifact_id, m.core);
        bool all_complete = !files.getValues().empty() || m.core.files.empty();
        for (const auto& f : files.getValues()) {
            if (!f["complete"].get_bool()) all_complete = false;
        }
        if (m.core.files.empty()) all_complete = !m.incomplete;
        o.pushKV("complete", all_complete && !m.incomplete);
        o.pushKV("files", files);
        arr.push_back(o);
    }
    out.pushKV("models", arr);
    return true;
}

bool ModelCatalog::GetManifest(const Digest48& id, UniValue& out, std::string& err) const
{
    CatalogEntry e;
    if (!Find(id, e)) {
        err = "unknown model or artifact";
        return false;
    }
    std::string model_uri, artifact_uri, e2;
    EncodeResource(ResourceKind::MODEL, e.model_id, model_uri, e2);
    EncodeResource(ResourceKind::ARTIFACT, e.artifact_id, artifact_uri, e2);
    out = UniValue(UniValue::VOBJ);
    out.pushKV("schema_version", 2);
    out.pushKV("model_uri", model_uri);
    out.pushKV("artifact_uri", artifact_uri);
    out.pushKV("model_id", e.model_id.Hex());
    out.pushKV("artifact_id", e.artifact_id.Hex());
    out.pushKV("format_profile", e.core.format_profile);
    out.pushKV("execution_profile", e.core.execution_profile);
    out.pushKV("execution_note", "0 means unqualified; granite MoE/Mamba is not dense-decoder-v1");
    UniValue files(UniValue::VARR);
    for (const auto& f : e.core.files) files.push_back(CoreFileJson(f));
    out.pushKV("files", files);
    out.pushKV("file_count", static_cast<int>(e.core.files.size()));
    out.pushKV("piece_size", static_cast<int64_t>(PIECE_SIZE));
    out.pushKV("hash_alg", "sha384");
    out.pushKV("seeded", e.seeded);
    out.pushKV("admission", AdmissionLevelName(e.admission));
    out.pushKV("bytes_verified", e.bytes_verified || AdmissionImpliesBytesVerified(e.admission));
    out.pushKV("structure_verified", AdmissionImpliesStructureVerified(e.admission));
    if (e.bytes_verified || AdmissionImpliesBytesVerified(e.admission)) {
        out.pushKV("content_admission", "BYTES_VERIFIED");
    }
    out.pushKV("qualification", "structure only; not usefulness, safety, or alignment");
    UniValue files_av = FileAvailabilityJson(e.artifact_id, e.core);
    bool all_complete = !e.incomplete;
    for (const auto& f : files_av.getValues()) {
        if (!f["complete"].get_bool()) all_complete = false;
    }
    out.pushKV("complete", all_complete && !e.incomplete);
    out.pushKV("incomplete", e.incomplete);
    return true;
}

bool ModelCatalog::Find(const Digest48& model_or_artifact, CatalogEntry& out) const
{
    std::lock_guard<std::mutex> lock(m_mu);
    for (const auto& m : m_models) {
        if (m.model_id == model_or_artifact || m.artifact_id == model_or_artifact) {
            out = m;
            return true;
        }
    }
    return false;
}

bool ModelCatalog::FindExact(ResourceKind kind, const Digest48& digest, CatalogEntry& out) const
{
    std::lock_guard<std::mutex> lock(m_mu);
    for (const auto& m : m_models) {
        if (kind == ResourceKind::MODEL && m.model_id == digest) {
            out = m;
            return true;
        }
        if (kind == ResourceKind::ARTIFACT && m.artifact_id == digest) {
            out = m;
            return true;
        }
    }
    return false;
}

bool ModelCatalog::MarkIncomplete(const Digest48& model_or_artifact, bool incomplete, std::string& err)
{
    std::lock_guard<std::mutex> lock(m_mu);
    for (auto& m : m_models) {
        if (!(m.model_id == model_or_artifact || m.artifact_id == model_or_artifact)) continue;
        // Only verified bytes may turn an incomplete entry back into a replica.
        if (!incomplete) {
            for (uint32_t fi = 0; fi < m.core.files.size(); ++fi) {
                PieceIndex index;
                const CoreFile& file = m.core.files[fi];
                if (!m_store.LoadPieceIndex(m.artifact_id, fi, index, err)) return false;
                if (index.file_size != file.size || index.pieces_root != file.pieces_root) {
                    err = "recovered file metadata mismatch";
                    return false;
                }
                if (!VerifyFileDigest(m.artifact_id, fi, file.sha384, err)) return false;
            }
        }
        const CatalogEntry prior = m;
        m.incomplete = incomplete;
        if (incomplete) {
            m.bytes_verified = false;
            m.admission = AdmissionLevel::FETCHING;
            m.completed_at = 0;
            m.seeded = false;
        } else {
            m.bytes_verified = true;
            m.admission = m.pinned ? AdmissionLevel::PINNED : AdmissionLevel::BYTES_VERIFIED;
            m.completed_at = GetTime();
            DemandSeedLocked(m);
        }
        if (PersistLocked(err)) return true;
        m = prior;
        return false;
    }
    err = "unknown model";
    return false;
}

bool ModelCatalog::NoteUsefulBytes(const Digest48& model_or_artifact, int64_t served_delta, int64_t received_delta, std::string& err)
{
    std::lock_guard<std::mutex> lock(m_mu);
    for (auto& m : m_models) {
        if (!(m.model_id == model_or_artifact || m.artifact_id == model_or_artifact)) continue;
        const int64_t now = GetTime();
        if (served_delta > 0) {
            m.useful_bytes_served += served_delta;
            m.last_served_at = now;
        }
        if (received_delta > 0) {
            m.useful_bytes_received += received_delta;
            m.last_access_at = now;
        }
        return PersistLocked(err);
    }
    err = "unknown model";
    return false;
}

void ModelCatalog::DropPieceTreeCache(const Digest48& artifact) const
{
    std::lock_guard<std::mutex> lock(m_piece_tree_mu);
    auto it = m_piece_trees.lower_bound(PieceTreeKey{artifact, 0});
    while (it != m_piece_trees.end() && it->first.first == artifact) {
        it = m_piece_trees.erase(it);
    }
}

void ModelCatalog::DropPieceTreeCache(const Digest48& artifact, uint32_t file_index) const
{
    std::lock_guard<std::mutex> lock(m_piece_tree_mu);
    m_piece_trees.erase(PieceTreeKey{artifact, file_index});
}

bool ModelCatalog::GetVerifiedPiece(const Digest48& artifact, uint32_t file_index, uint32_t piece_index,
                                      std::vector<unsigned char>& bytes, std::vector<Digest48>& proof,
                                      uint64_t& file_size, std::string& err) const
{
    bool known = false;
    {
        std::lock_guard<std::mutex> lock(m_mu);
        for (const auto& m : m_models) {
            if (!(m.artifact_id == artifact || m.model_id == artifact)) continue;
            known = true;
            std::string admission;
            if (!CatalogRouteAllows(m, false, admission)) {
                AssignRouteErr(admission, err);
                return false;
            }
            break;
        }
    }
    if (!known) {
        std::string admission;
        if (!RouteMayServe(artifact.Hex(), true, admission)) {
            AssignRouteErr(admission, err);
            return false;
        }
    }

    Digest48 pieces_root;
    std::vector<Digest48> cached_proof;
    bool have_tree = false;
    {
        std::lock_guard<std::mutex> lock(m_piece_tree_mu);
        const auto it = m_piece_trees.find(PieceTreeKey{artifact, file_index});
        if (it != m_piece_trees.end() && !it->second.rows.empty() &&
            piece_index < it->second.rows.front().size()) {
            pieces_root = it->second.pieces_root;
            file_size = it->second.file_size;
            cached_proof = PieceProof(it->second.rows, piece_index);
            have_tree = true;
        }
    }
    if (have_tree) {
        if (!m_store.GetPiece(artifact, file_index, piece_index, bytes, err)) return false;
        proof = std::move(cached_proof);
        if (VerifyPiece(pieces_root, file_size, piece_index, bytes, proof)) {
            return true;
        }
        DropPieceTreeCache(artifact, file_index);
        err.clear();
    }

    PieceIndex idx;
    std::string index_err;
    if (m_store.LoadPieceIndex(artifact, file_index, idx, index_err)) {
        file_size = idx.file_size;
        auto rows = BuildChunkTreeFromLeaves(idx.leaves);
        if (rows.empty()) {
            err = "chunk tree";
            return false;
        }
        {
            std::lock_guard<std::mutex> lock(m_piece_tree_mu);
            CachedPieceTree entry;
            entry.pieces_root = idx.pieces_root;
            entry.file_size = idx.file_size;
            entry.leaves = std::move(idx.leaves);
            entry.rows = rows;
            m_piece_trees[PieceTreeKey{artifact, file_index}] = std::move(entry);
        }
        if (!m_store.GetPiece(artifact, file_index, piece_index, bytes, err)) return false;
        proof = PieceProof(rows, piece_index);
        if (!VerifyPiece(idx.pieces_root, file_size, piece_index, bytes, proof)) {
            err = "local piece proof failed";
            DropPieceTreeCache(artifact, file_index);
            return false;
        }
        return true;
    }

    Digest48 proof_root;
    if (!m_store.LoadPieceProof(artifact, file_index, piece_index, file_size, proof_root, proof, err)) {
        if (err.empty()) err = index_err;
        return false;
    }
    if (!m_store.GetPiece(artifact, file_index, piece_index, bytes, err)) return false;
    if (!VerifyPiece(proof_root, file_size, piece_index, bytes, proof)) {
        err = "local piece proof failed";
        return false;
    }
    return true;
}

CatalogFileStream::Buffer::Buffer(const ModelCatalog& catalog, const Digest48& artifact,
                                      uint32_t file_index, const CoreFile& file)
    : m_catalog(catalog), m_artifact(artifact), m_file_index(file_index), m_file(file)
{
    const uint64_t pieces = file.size / PIECE_SIZE + (file.size % PIECE_SIZE != 0);
    if (pieces > std::numeric_limits<uint32_t>::max()) {
        m_error = "too many upload pieces";
    } else if (file.size == 0) {
        Digest48 empty;
        m_hash.Finalize(empty.data.data());
        if (file.pieces_root != EmptyFileRoot() || file.sha384 != empty) {
            m_error = "empty upload file identity mismatch";
        }
    }
}

CatalogFileStream::Buffer::int_type CatalogFileStream::Buffer::underflow()
{
    if (gptr() && gptr() < egptr()) return traits_type::to_int_type(*gptr());
    if (!m_error.empty() || m_read == m_file.size) return traits_type::eof();
    setg(nullptr, nullptr, nullptr);
    std::vector<Digest48> proof;
    uint64_t file_size{0};
    if (!m_catalog.GetVerifiedPiece(m_artifact, m_file_index, m_next_piece,
                                    m_bytes, proof, file_size, m_error)) {
        if (m_error.empty()) m_error = "upload piece unavailable";
        return traits_type::eof();
    }
    m_max_buffer = std::max(m_max_buffer, m_bytes.size());
    const uint64_t expected = std::min<uint64_t>(PIECE_SIZE, m_file.size - m_read);
    if (file_size != m_file.size || m_bytes.size() != expected ||
        !VerifyPiece(m_file.pieces_root, m_file.size, m_next_piece, m_bytes, proof)) {
        m_error = "upload piece does not match imported file";
        return traits_type::eof();
    }
    m_hash.Write(m_bytes.data(), m_bytes.size());
    m_read += m_bytes.size();
    ++m_next_piece;
    if (m_read == m_file.size) {
        Digest48 digest;
        m_hash.Finalize(digest.data.data());
        if (digest != m_file.sha384) {
            m_error = "upload file sha384 mismatch";
            return traits_type::eof();
        }
    }
    auto* data = reinterpret_cast<char*>(m_bytes.data());
    setg(data, data, data + m_bytes.size());
    return traits_type::to_int_type(*gptr());
}

CatalogFileStream::CatalogFileStream(const ModelCatalog& catalog, const Digest48& artifact,
                                     uint32_t file_index, const CoreFile& file)
    : std::istream(nullptr), m_buffer(catalog, artifact, file_index, file)
{
    rdbuf(&m_buffer);
}

bool ModelCatalog::PutFetchedPiece(const Digest48& artifact, uint32_t file_index, uint32_t piece_index,
                                     Span<const unsigned char> bytes, const std::vector<Digest48>& proof,
                                     uint64_t file_size, const Digest48& pieces_root, std::string& err)
{
    if (!VerifyPiece(pieces_root, file_size, piece_index, bytes, proof)) {
        err = "corrupt chunk";
        return false;
    }
    std::string relpath;
    {
        std::lock_guard<std::mutex> lock(m_mu);
        bool found = false;
        for (const auto& m : m_models) {
            if (!(m.artifact_id == artifact)) continue;
            found = true;
            if (file_index >= m.core.files.size()) {
                err = "wrong file index";
                return false;
            }
            if (m.core.files[file_index].pieces_root != pieces_root) {
                err = "wrong file index";
                return false;
            }
            if (m.core.files[file_index].size != file_size) {
                err = "file size mismatch";
                return false;
            }
            EnsureSafetyBound(m_dir);
            if (GlobalSafety().SubjectBlocked(m.model_id.Hex()) || GlobalSafety().SubjectBlocked(m.artifact_id.Hex())) {
                err = "safety";
                return false;
            }
            relpath = m.core.files[file_index].path;
            break;
        }
        if (!found) {
            err = "unknown artifact";
            return false;
        }
        ++m_active_artifacts[artifact];
    }
    struct FetchHold {
        ModelCatalog* catalog;
        Digest48 id;
        ~FetchHold()
        {
            if (catalog) catalog->EndTransfer(id);
        }
    } hold{this, artifact};
    if (piece_index == 0 && (RelPathLooksUnsafe(relpath) || LooksLikeExecutable(relpath, bytes))) {
        EnsureSafetyBound(m_dir);
        std::string serr;
        GlobalSafety().LocalReport(artifact.Hex(), SAFETY_TARGET_ARTIFACT, SAFETY_UNSAFE_EXEC,
                                   "executable prefix", GetTime(), serr);
        err = "rejected pickle/executable/script format";
        return false;
    }
    const Digest48 leaf = ChunkLeaf(piece_index, bytes);
    if (!m_store.PutVerifiedPiece(artifact, file_index, piece_index, bytes, leaf, err)) return false;
    {
        std::string perr;
        (void)m_store.SavePieceProof(artifact, file_index, piece_index, file_size, pieces_root, proof, perr);
    }
    {
        std::lock_guard<std::mutex> lock(m_mu);
        for (auto& m : m_models) {
            if (!(m.artifact_id == artifact)) continue;
            m.incomplete = true;
            m.last_access_at = GetTime();
            m.useful_bytes_received += static_cast<int64_t>(bytes.size());
            break;
        }
        PersistLocked(err);
    }
    {
        std::lock_guard<std::mutex> lock(m_piece_tree_mu);
        const auto it = m_piece_trees.find(PieceTreeKey{artifact, file_index});
        if (it != m_piece_trees.end() && it->second.pieces_root != pieces_root) {
            m_piece_trees.erase(it);
        }
    }
    return true;
}

bool ModelCatalog::AddPeer(const std::string& endpoint, std::string* save_error)
{
    // There is no RPC to remove a contact, so one that cannot be dialed would
    // hold its slot for good.
    if (!DialablePeerEndpoint(endpoint)) return false;
    std::lock_guard<std::mutex> lock(m_mu);
    if (std::find(m_peers.begin(), m_peers.end(), endpoint) != m_peers.end()) return true;
    if (m_peers.size() >= 64) return false;
    m_peers.push_back(endpoint);
    std::string err;
    if (!PersistLocked(err)) {
        m_peers.pop_back();
        if (save_error) *save_error = std::move(err);
        return false;
    }
    return true;
}

std::vector<std::string> ModelCatalog::Peers() const
{
    std::lock_guard<std::mutex> lock(m_mu);
    return m_peers;
}

bool ModelCatalog::VerifyFileDigest(const Digest48& artifact, uint32_t file_index, const Digest48& expected, std::string& err)
{
    PieceIndex idx;
    if (!m_store.LoadPieceIndex(artifact, file_index, idx, err)) return false;
    CSHA384 hasher;
    const uint64_t n = idx.file_size == 0 ? 0 : (idx.file_size + PIECE_SIZE - 1) / PIECE_SIZE;
    for (uint64_t i = 0; i < n; ++i) {
        std::vector<unsigned char> bytes;
        if (!m_store.GetPiece(artifact, file_index, static_cast<uint32_t>(i), bytes, err)) return false;
        if (!bytes.empty()) hasher.Write(bytes.data(), bytes.size());
    }
    Digest48 got;
    hasher.Finalize(got.data.data());
    if (got != expected) {
        err = "file sha384 mismatch";
        return false;
    }
    return true;
}

fs::path ModelCatalog::CheckoutDir(const Digest48& artifact) const
{
    return m_store.Root().parent_path() / "checkout" / fs::PathFromString(artifact.Hex());
}

bool ModelCatalog::MaterializeCheckout(const Digest48& model_or_artifact, const fs::path& dest, std::string& err)
{
    CatalogEntry e;
    if (!Find(model_or_artifact, e)) {
        err = "not found";
        return false;
    }
    std::string admission;
    if (!CatalogRouteAllows(e, true, admission)) {
        AssignRouteErr(admission, err);
        return false;
    }
    if (e.incomplete) {
        err = "incomplete replica";
        return false;
    }
    if (dest.empty()) {
        err = "empty dest";
        return false;
    }
    std::error_code ec;
    if (fs::is_symlink(dest, ec)) {
        err = "checkout dest is a symlink";
        return false;
    }
    fs::create_directories(dest);
    fs::path src_root;
    if (!e.source_path.empty()) src_root = fs::PathFromString(e.source_path);
    for (uint32_t i = 0; i < e.core.files.size(); ++i) {
        const CoreFile& f = e.core.files[i];
        if (!IsPortableRelPath(f.path, err)) return false;
        const fs::path rel{fs::PathFromString(f.path)};
        // A directory of the checkout that is a symlink would put the file,
        // and replace one, outside dest.
        fs::path dir{dest};
        for (const auto& part : rel.parent_path()) {
            dir = dir / fs::path{part};
            if (fs::is_symlink(dir, ec)) {
                err = "checkout directory is a symlink";
                return false;
            }
        }
        const fs::path outp = dest / rel;
        fs::path prefer;
        if (!src_root.empty()) {
            std::error_code sec;
            if (fs::is_regular_file(src_root, sec) && !sec && e.core.files.size() == 1) {
                prefer = src_root;
            } else if (fs::is_directory(src_root, sec) && !sec) {
                prefer = src_root / fs::PathFromString(f.path);
            }
        }
        if (!m_store.MaterializeFile(e.artifact_id, i, f.size, f.sha384, outp, err, prefer)) return false;
    }
    return true;
}

bool ModelCatalog::InstallFromManifest(const UniValue& manifest, std::string& err, bool complete, bool* created)
{
    if (created) *created = false;
    VerifiedManifest vm;
    if (!VerifyManifestAgainstRequest(manifest, vm, err)) return false;
    for (const auto& f : vm.core.files) {
        if (RelPathLooksUnsafe(f.path)) {
            err = "skipped unsafe or unsupported name";
            return false;
        }
    }
    EnsureSafetyBound(m_dir);
    if (GlobalSafety().SubjectBlocked(vm.model_id.Hex()) || GlobalSafety().SubjectBlocked(vm.artifact_id.Hex())) {
        err = "safety";
        return false;
    }
    std::lock_guard<std::mutex> lock(m_mu);
    bool updating = false;
    for (const auto& existing : m_models) {
        if (existing.model_id == vm.model_id) {
            updating = true;
            break;
        }
    }
    if (!updating && m_models.size() >= MAX_CATALOG_MODELS) {
        err = "catalog entry cap";
        return false;
    }
    CatalogEntry e;
    e.model_id = vm.model_id;
    e.artifact_id = vm.artifact_id;
    e.label = "retrieved";
    e.core = std::move(vm.core);
    e.artifact = std::move(vm.artifact);
    if (complete) {
        e.admission = AdmissionLevel::BYTES_VERIFIED;
        e.bytes_verified = true;
        e.incomplete = false;
        e.completed_at = GetTime();
        DemandSeedLocked(e);
    } else {
        e.admission = AdmissionLevel::FETCHING;
        e.bytes_verified = false;
        e.incomplete = true;
        e.seeded = false;
    }
    for (auto& existing : m_models) {
        if (existing.model_id == e.model_id) {
            // A fetch or a package import that only starts on a copy this node
            // already holds whole and verified would turn it back into a
            // partial one: no checkout, no serving, no seeding.
            if (!complete && existing.artifact_id == e.artifact_id && !existing.incomplete &&
                (existing.bytes_verified || AdmissionImpliesBytesVerified(existing.admission))) {
                return true;
            }
            // A download of a model the catalog already lists (a repair, or the
            // end of a partial fetch) replaces its files, not what this node
            // recorded about it: the pin, the operator's label, and for the same
            // artifact its source and its transfer counts (the give-back ratio
            // reads them).
            e.pinned = existing.pinned;
            e.imported_at = existing.imported_at ? existing.imported_at : GetTime();
            e.last_access_at = existing.last_access_at;
            if (!existing.label.empty()) e.label = existing.label;
            if (existing.artifact_id == e.artifact_id) {
                e.source_path = existing.source_path;
                e.observed_sources = existing.observed_sources;
                e.last_served_at = existing.last_served_at;
                e.useful_bytes_served = existing.useful_bytes_served;
                e.useful_bytes_received = existing.useful_bytes_received;
                if (existing.seeding_started_at) e.seeding_started_at = existing.seeding_started_at;
            }
            if (e.pinned) {
                if (complete) e.admission = AdmissionLevel::PINNED;
                std::string pin_err;
                m_store.Pin(e.model_id, pin_err);
                m_store.Pin(e.artifact_id, pin_err);
                if (existing.artifact_id != e.artifact_id) m_store.Unpin(existing.artifact_id);
            }
            existing = e;
            return PersistLocked(err);
        }
    }
    e.imported_at = GetTime();
    m_models.push_back(e);
    if (created) *created = true;
    return PersistLocked(err);
}

} // namespace modelnet
