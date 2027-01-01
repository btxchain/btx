// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_MODELNET_HELPER_H
#define BITCOIN_MODELNET_HELPER_H

#include <modelnet/auto_storage.h>
#include <modelnet/catalog.h>
#include <modelnet/transport_pq.h>
#include <modelnet/upload_admission.h>
#include <univalue.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace modelnet {

// Read methods whose composed views may include a local wallet observation.
inline bool IsWalletObservationRead(std::string_view method)
{
    return method == "getmodelreleaseeconomics" ||
           method == "getfundablemodels" ||
           method == "getmodeleconomyentry" ||
           method == "getmodelfeed" ||
           method == "getreleasefeed" ||
           method == "getrecentreleases" ||
           method == "getrecentlyunlockedmodels" ||
           method == "searchmodels" ||
           method == "getmodeldirectory" ||
           method == "getmodeldirectoryentry" ||
           method == "browsemodels" ||
           method == "gettrendingmodels" ||
           method == "getsimilarmodels" ||
           method == "getnewmodels" ||
           method == "getmodelrelease";
}

// Methods whose request names a path on the server (read, write, list or run),
// as a positional argument or as a field of the request object. btxd refuses
// them for a wallet-restricted RPC user before the helper is called. Keep this
// list disjoint from IsWalletObservationRead.
inline bool IsServerPathMethod(std::string_view method)
{
    return method == "decoderesource" ||
           method == "decoderesourceuri" ||
           method == "openbtxuri" ||
           method == "openmodelshare" ||
           method == "getmodel" ||
           method == "importmodel" ||
           method == "hostmodel" ||
           method == "previewmodelimport" ||
           method == "exportmodellink" ||
           method == "qualifymodel" ||
           method == "scanmodelwatch" ||
           method == "executemodelimport" ||
           method == "resumemodelimport" ||
           method == "createbtxpackage" ||
           method == "exportbtxbundle" ||
           method == "exportbtxpackage" ||
           method == "inspectbtxpackage" ||
           method == "verifybtxpackage" ||
           method == "importbtxpackage" ||
           method == "getbtxpackagedocument" ||
           method == "planbtxacquisition" ||
           method == "planbtxclientinstall" ||
           method == "planbtxruntime" ||
           method == "executebtxacquisition" ||
           method == "setcloudstorage" ||
           method == "addmodelstorage" ||
           method == "preparebountyevaluation" ||
           method == "runbountyevaluation" ||
           method == "ensurebtxcapability";
}

struct NativeRequest {
    std::string method;
    std::string path;
    std::string body;
    std::vector<std::pair<std::string, std::string>> headers;
    /** Accepted-socket identity. Empty in unit tests that call HandleNativeRequest directly. */
    std::string peer_addr;
    std::string peer_netgroup;
    std::string transport_pin;
};

struct NativeResponse {
    int status{200};
    std::string content_type{"application/json"};
    std::string body;
    std::vector<unsigned char> raw;
    bool binary{false};
    std::vector<std::pair<std::string, std::string>> headers;
    bool splice_tcp{false};
    std::string splice_host;
    uint16_t splice_port{0};
    uint64_t splice_byte_ceiling{0};
    std::string splice_reservation_id;
    /**
     * Serve GET /files without buffering the whole object in RAM.
     * FormatHttpResponse emits headers + Content-Length=stream_file_size and
     * omits the body; HandlePq1Fd then writes verified pieces in order.
     * HandleNativeRequest still fills body for files ≤ 64 MiB (unit tests).
     */
    bool stream_verified_file{false};
    Digest48 stream_artifact{};
    uint32_t stream_file_index{0};
    uint32_t stream_n_pieces{0};
    uint64_t stream_file_size{0};
    /** Set when the server will hang up after this response (request cap). */
    bool close_after{false};
    /** Holds the upload slot until the entire response is sent or abandoned.
     *  Copies share one lease; destroying a copy cannot release another send. */
    std::shared_ptr<ModelUploadLease> upload_lease;
    /** Holds one relay connection until the splice ends or the response is
     *  abandoned. A reservation with a counted connection never expires. */
    std::shared_ptr<void> relay_conn;
};

struct HelperConfig {
    fs::path modeldir;
    StorageMode storage_mode{StorageMode::AUTO};
    uint64_t quota_bytes{0};
    uint64_t auto_cap_bytes{0};
    uint64_t free_space_reserve_bytes{0};
    std::string bind; // host:port; empty = unix RPC only
    /** Ask the default gateway to map the PQ1 port (PCP, then NAT-PMP). btxd passes its -natpmp. */
    bool natpmp{true};
    /** This host's public addresses. A wildcard bind is announced to peers under one of them. */
    std::vector<std::string> external_ips;
    fs::path rpc_socket;
    fs::path tls_cert;
    fs::path tls_key;
    /** Explicit enrolled CryptoCore manifest. Empty selects the in-process public provider. */
    std::string crypto_manifest;
    bool relay{false};
    /** Operator wants hosting when proven (explicit 1/true or auto). */
    bool host{false};
    /** -modelhost=auto: wait for reachability; still never advertise merely because the helper started. */
    bool host_auto{false};
    bool public_host_reachable{false};
    std::string seed{"auto"};
    bool preserve_rare{false};
    bool follow_peers{true};
    /** Link-scoped hints; strict PQ1 still authenticates every dial. */
    bool lan_discovery{true};
    bool allow_encrypted{false};
    uint64_t upload_bps{0};
    std::vector<std::string> peers;
    /** qBittorrent-style drop folder; empty = off. */
    fs::path watch_dir;
    /** Pay With Compute chain name (main, test, regtest). Empty fails closed. */
    std::string pwc_chain;
    /** Absolute qualification registry shared with btxd. Empty fails closed when redeemed work is required. */
    std::string qualification_file;
    /** btxd's commercial book. Its ModelNet allowlist decides who may download. */
    std::string commercial_book;
};

bool ParseHttpRequest(const std::string& raw, NativeRequest& req, std::string& err);
/** Write records.json if a record was added to the record cache since it was last written. */
void FlushRecords(const ModelCatalog& cat);
std::string FormatHttpResponse(const NativeResponse& resp);
/** Most bytes a PQ1 client reads of the reply to `req`, status line and
 *  headers included. A JSON reply may have a body of NATIVE_JSON_BODY_MAX. */
size_t NativeReplyReadCap(const NativeRequest& req);
inline constexpr size_t NATIVE_JSON_BODY_MAX{256 * 1024};
/** The ext/search offset the search-record pager asks a peer for next, after
 *  a page of 16 rows from `offset` returned `returned` records. */
int NextGossipSearchOffset(int offset, size_t returned, bool truncated);

bool HandleNativeRequest(ModelCatalog& cat, const NativeRequest& req, NativeResponse& resp);
/** Whether a whole-file stream of `artifact` to `peer` may send its next piece.
 *  Applies the checks that a GET of that piece would apply now, so that a
 *  withdrawn model or a peer taken off the allowlist ends a running stream. */
bool FileStreamMayContinue(ModelCatalog& cat, const Digest48& artifact, const std::string& peer);

/** ISO-01: native HTTP is served only after a verified PQ1 session (HandlePq1Fd). */
bool NativeHttpRequiresVerifiedPq1();
/** Advertised /btx-model/2/ paths from capabilities.http. */
std::vector<std::string> AdvertisedNativeHttpPaths();

bool DispatchHelperRpc(ModelCatalog& cat, const UniValue& request, UniValue& result, std::string& err_code, std::string& err, std::atomic<bool>* stop = nullptr, bool include_wallet_observation = true);

/** False when a local release holds this entry's plaintext back. ImportPath
 *  stores that decision in the same catalog.json rename that publishes the
 *  entry. Callers do not demand-seed and then unseed. */
bool ImportMayDemandSeed(ModelCatalog& cat, const CatalogEntry& entry);

/** The participation tick saves the search records it pulls at most this often. */
inline constexpr int64_t SEARCH_GOSSIP_SAVE_INTERVAL_MS{60 * 1000};
/** Store the records of a peer's ext/search reply as the participation tick
 *  does. Returns whether search-index.json was saved. */
bool StoreGossipSearchReply(ModelCatalog& cat, const UniValue& reply, const std::string& endpoint, int64_t now_ms);
/** What a peer's ext/search reply adds to a network bounty search
 *  (searchbounties or getmodelbounties with a scope other than LOCAL): its
 *  signed BOUNTY records that verify at now_ms, as SearchRecordToJson renders
 *  them. Unsigned result cards and malformed records are dropped. */
UniValue PeerBountySearchCards(const UniValue& reply, int64_t now_ms);
/** Save what the tick stored and has not saved yet, once the interval is over
 *  or at once with `force` (at shutdown). Returns whether it saved. */
bool FlushGossipSearchIndex(ModelCatalog& cat, int64_t now_ms, bool force);

bool IsNetwork02HelperMethod(const std::string& method);
bool DispatchNetwork02Rpc(ModelCatalog& cat, const std::string& method, const UniValue& params, UniValue& result,
                         std::string& err_code, std::string& err);
/** Caller-scoped idempotency_key gate for NETWORK-02 costly writes. `once` is the mutation. */
bool WithNetwork02Idempotency(const std::string& method, const UniValue& params, UniValue& result,
                              std::string& err_code, std::string& err, const std::function<bool()>& once);
/** Catalog names that reuse private methods. alias_of is empty when method is canonical. */
std::string ResolveHelperMethodAlias(const std::string& method, std::string& alias_of);

/** FreeGrant issue budget: 32 grants per peer per rolling minute. */
bool AllowGrantIssue(const std::string& peer, int64_t now_ms, std::string& err);
/** Number of peers the grant issue budget currently tracks. */
size_t GrantIssueTrackedPeers();

bool EnsureMlDsaTlsFiles(const fs::path& cert, const fs::path& key, std::string& err);
bool LoadPq1Identity(Pq1Context& pq, const fs::path& modeldir, std::string& err);

int RunModelDaemon(HelperConfig cfg, std::atomic<bool>* stop = nullptr);

/**
 * Listen/connect path for helper unix RPC.
 *
 * Linux sockaddr_un.sun_path is 108 bytes. A path that does not fit, or that
 * would sit directly in a sticky world-writable directory, is remapped under
 * <runtime dir>/btx-modeld (mode 0700). The runtime dir is XDG_RUNTIME_DIR;
 * without it, /run/user/<uid> (or /run for root) when only that user can
 * write there, and the per-user temporary directory on macOS. There is no
 * /tmp/btx-md-*.sock fallback. Both sides must use this mapping. A
 * pre-created /tmp socket is not a running helper.
 */
fs::path UnixRpcListenPath(const fs::path& requested);

/** False for a missing socket, a /tmp path, or a world-writable socket or directory. */
bool UnixSocketSafeToAdopt(const fs::path& sock, std::string& err);

/** SO_PEERCRED uid matches this process. Platforms without SO_PEERCRED return true. */
bool UnixConnectedPeerIsSelf(int fd, std::string& err);

bool CallUnixRpc(const fs::path& socket_path, const std::string& method, const UniValue& params, UniValue& result, std::string& err, std::atomic<bool>* stop = nullptr, int reply_timeout_ms = 0, bool check_peer = false, int64_t expected_peer_pid = 0);

/** True when `err` is a helper application refusal (`{"code","message"}`).
 *  Transport failures (connect, write, non-JSON reply) return false. */
bool HelperRefusalFromError(const std::string& err, std::string& code, std::string& message);

/** Ordinary unix RPC replies: 120s. Long methods (import/host/get/wait/scan) keep 24h. */
int UnixRpcReplyTimeoutMs(const std::string& method);

/** Public unix methods must not echo private local state (AHP-PRIV-08). */
bool HelperUnixMethodIsPublicSurface(const std::string& method);
bool JsonLeaksPrivateLocalState(const UniValue& v);

/** Filled by RetrieveFreeFromPeer; atomics so getmodeljob can read a running job. */
struct RetrieveProgress {
    std::atomic<uint64_t> bytes_committed{0};
    std::atomic<uint64_t> pieces_committed{0};
    std::atomic<uint32_t> file_index{0};
    std::atomic<uint32_t> piece_index{0};
    std::atomic<int> inflight{0};
    std::atomic<int> peer_retries{0};
    /** Extra-peer pieces that finished the file after the primary contact failed. */
    std::atomic<int> peer_failovers{0};
    /** Unix epoch ms; updated only when bytes_committed changes. */
    std::atomic<uint64_t> last_commit_ms{0};
};

/** Newest-first: higher created_ms wins; equal timestamps sort by job_id descending. */
inline bool RetrieveJobIsNewer(int64_t created_a, const std::string& id_a,
                               int64_t created_b, const std::string& id_b)
{
    if (created_a != created_b) return created_a > created_b;
    return id_a > id_b;
}

bool RetrieveFreeFromPeer(ModelCatalog& cat, Pq1Context& pq, const std::string& host, uint16_t port,
                           const Digest48& model_id, std::string& err, std::atomic<bool>* stop = nullptr,
                           const fs::path& pinfile = {}, RetrieveProgress* progress = nullptr,
                           const std::vector<std::string>& extra_peers = {});

} // namespace modelnet

#endif // BITCOIN_MODELNET_HELPER_H
