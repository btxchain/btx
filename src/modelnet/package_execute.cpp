// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <modelnet/package_execute.h>

#include <modelnet/admission_routes.h>
#include <modelnet/package_install.h>
#include <crypto/hex_base.h>
#include <crypto/sha384.h>
#include <span.h>
#include <util/fs.h>
#include <util/time.h>

#include <cerrno>
#include <fcntl.h>
#include <fstream>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <iterator>
#include <set>

namespace modelnet {
namespace {

bool Fail(std::string& err_code, std::string& err, const char* code, const std::string& msg)
{
    err_code = code;
    err = msg.empty() ? code : msg;
    return false;
}

std::string NowMsString()
{
    const int64_t now_ms = TicksSinceEpoch<std::chrono::milliseconds>(NodeClock::now());
    return std::to_string(now_ms < 0 ? 0 : now_ms);
}

//! Create and check the directories between root and dest_file. Only the
//! components below root are checked: root itself is checked by the caller,
//! and a symlink above it (macOS /tmp or /var, a datadir moved to another
//! disk) is the operator's layout, as for the security store
//! (ResolveSecurityDirectory). HasSymlinkBelow uses the same boundary.
bool EnsureParentsNoFollow(const fs::path& root, const fs::path& dest_file, std::string& err_code, std::string& err)
{
    const fs::path below = dest_file.parent_path().lexically_relative(root);
    if (below.empty()) {
        return Fail(err_code, err, "DOCUMENT_PATH_REJECTED", "materialize path outside the destination");
    }
    fs::path cur = root;
    for (const auto& part : below) {
        if (part == ".") continue;
        if (part == "..") {
            return Fail(err_code, err, "DOCUMENT_PATH_REJECTED", "materialize path outside the destination");
        }
        cur /= part;
        if (std::filesystem::is_symlink(cur)) {
            return Fail(err_code, err, "SYMLINK_REFUSED", "materialize parent is a symlink");
        }
        if (!fs::exists(cur)) {
            try {
                fs::create_directories(cur);
            } catch (const fs::filesystem_error&) {
                return Fail(err_code, err, "IO_ERROR", "mkdir");
            }
        } else if (!std::filesystem::is_directory(cur)) {
            return Fail(err_code, err, "OVERWRITE_REFUSED", "parent not a directory");
        }
    }
    return true;
}

//! Whether any component of rel below root is a symlink or cannot be checked.
//! The cache probe and the stale-cache remove() follow a symlinked directory,
//! so every component is checked, not only the last one.
bool HasSymlinkBelow(const fs::path& root, const std::string& rel)
{
    fs::path cur = root;
    for (const auto& part : fs::PathFromString(rel)) {
        cur /= part;
        std::error_code ec;
        const auto st = std::filesystem::symlink_status(cur, ec);
        // A component that cannot be checked (for example a name longer than NAME_MAX) is refused too.
        if (std::filesystem::is_symlink(st) || (ec && st.type() != std::filesystem::file_type::not_found)) return true;
    }
    return false;
}

std::string StoredDigestFor(const ExecuteAcquisitionRequest& req, const std::string& rel)
{
    for (const auto& d : req.stored_digests) {
        if (d.relative_path == rel && d.sha384_hex.size() == 96) return d.sha384_hex;
    }
    return {};
}

bool ReadAll(const std::string& path, std::string& bytes, std::string& err)
{
    bytes.clear();
    std::ifstream in{path, std::ios::binary};
    if (!in) {
        err = "source open";
        return false;
    }
    // Read at most one chunk past the limit: a model file of many gigabytes
    // at the destination, or a source that never ends, was read whole first.
    char buf[1 << 16];
    while (in) {
        in.read(buf, sizeof(buf));
        bytes.append(buf, static_cast<size_t>(in.gcount()));
        if (bytes.size() > ACQ_EXECUTE_MAX_FILE_BYTES) {
            bytes.clear();
            err = "file too large";
            return false;
        }
    }
    if (in.bad()) {
        bytes.clear();
        err = "source read";
        return false;
    }
    return true;
}

} // namespace

bool MaterializePathAllowed(const std::string& rel_path, std::string& err)
{
    return InstallArchiveEntryAllowed(rel_path, /*is_symlink=*/false, /*is_duplicate_name=*/false, err);
}

bool Sha384Path(const std::string& path, std::string& hex, std::string& err)
{
    hex.clear();
    std::string bytes;
    if (!ReadAll(path, bytes, err)) return false;
    unsigned char d[CSHA384::OUTPUT_SIZE];
    CSHA384 hasher;
    hasher.Write(reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size());
    hasher.Finalize(d);
    hex = HexStr(Span<const unsigned char>{d, CSHA384::OUTPUT_SIZE});
    return true;
}

bool ExclusiveNofollowWrite(const fs::path& root, const std::string& dest_path, const std::string& bytes,
                            std::string& err_code, std::string& err)
{
    if (bytes.size() > ACQ_EXECUTE_MAX_FILE_BYTES) {
        return Fail(err_code, err, "BUDGET_EXCEEDED", "file too large");
    }
    const fs::path dest = fs::PathFromString(dest_path);
    if (std::filesystem::is_symlink(dest)) {
        return Fail(err_code, err, "SYMLINK_REFUSED", "dest is a symlink");
    }
    if (!EnsureParentsNoFollow(root, dest, err_code, err)) return false;
    const int fd = ::open(dest.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
    if (fd < 0) {
        return Fail(err_code, err, (errno == EEXIST) ? "OVERWRITE_REFUSED" : "IO_ERROR",
                    (errno == EEXIST) ? "overwrite refused" : "open failed");
    }
    size_t written = 0;
    while (written < bytes.size()) {
        const ssize_t n = ::write(fd, bytes.data() + written, bytes.size() - written);
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            ::unlink(dest.c_str());
            return Fail(err_code, err, "IO_ERROR", "write failed");
        }
        if (n == 0) {
            ::close(fd);
            ::unlink(dest.c_str());
            return Fail(err_code, err, "IO_ERROR", "write failed");
        }
        written += static_cast<size_t>(n);
    }
    ::close(fd);
    return true;
}


namespace {
// Keep the old destination until a complete, verified sibling can replace it.
bool ReplaceStaleVerified(const fs::path& root, const fs::path& dest, const std::string& relative_path,
                          const std::string& bytes, const std::string& expected,
                          std::string& err_code, std::string& err)
{
    static std::atomic<uint64_t> sequence{0};
    fs::path staged;
    bool created{false};
    for (unsigned attempt = 0; attempt < 16; ++attempt) {
        staged = dest.parent_path() / fs::PathFromString(".btx-acq-" + NowMsString() + "-" + std::to_string(sequence++));
        if (ExclusiveNofollowWrite(root, fs::PathToString(staged), bytes, err_code, err)) {
            created = true;
            break;
        }
        if (err_code != "OVERWRITE_REFUSED") return false;
    }
    if (!created) return Fail(err_code, err, "IO_ERROR", "staging name unavailable");
    const auto discard = [&] { std::error_code ignored; std::filesystem::remove(staged, ignored); };
    std::string digest, read_err;
    if (!Sha384Path(fs::PathToString(staged), digest, read_err) || digest != expected) {
        discard();
        return Fail(err_code, err, "MODEL_BYTES_UNVERIFIED", "staged hash");
    }
    if (HasSymlinkBelow(root, relative_path)) {
        discard();
        return Fail(err_code, err, "SYMLINK_REFUSED", "output path component is a symlink");
    }
    std::error_code ec;
    std::filesystem::rename(staged, dest, ec);
    if (ec) {
        discard();
        return Fail(err_code, err, "IO_ERROR", "staged replacement failed");
    }
    err_code.clear();
    err.clear();
    return true;
}
} // namespace

CreditBroker& GlobalAcquisitionCredits()
{
    static CreditBroker g{64ull << 20};
    return g;
}

bool TryEvictUnleasedPath(const std::string& path, const std::vector<OutputLease>& leases, std::string& err_code,
                           std::string& err)
{
    err_code.clear();
    err.clear();
    for (const auto& l : leases) {
        if (l.active && l.path == path) {
            return Fail(err_code, err, "LEASE_HOLD", "active lease");
        }
    }
    const fs::path p = fs::PathFromString(path);
    if (std::filesystem::is_symlink(p)) {
        return Fail(err_code, err, "SYMLINK_REFUSED", "evict symlink");
    }
    if (!fs::exists(p)) return true;
    std::error_code ec;
    std::filesystem::remove(p, ec);
    if (ec) return Fail(err_code, err, "IO_ERROR", ec.message());
    return true;
}

bool ExecuteBtxAcquisition(const ExecuteAcquisitionRequest& req, AcquisitionReceipt& out, uint64_t& reserved_bytes,
                           std::string& err_code, std::string& err)
{
    out = {};
    reserved_bytes = 0;
    err_code.clear();
    err.clear();
    if (req.plan.retrieval_mode != "FREE_ONLY") {
        return Fail(err_code, err, "PAID_PATH_FORBIDDEN", "FREE_ONLY");
    }
    if (req.plan.destination.empty() || req.plan.destination.find("://") != std::string::npos) {
        return Fail(err_code, err, "DESTINATION_REQUIRED", "local destination");
    }
    if (req.files.empty()) {
        return Fail(err_code, err, "MODEL_BYTES_UNVERIFIED", "no verified local files");
    }
    for (const std::string& id : req.plan.resource_ids) {
        std::string admission_code;
        if (!LivePathAllowed(id, false, admission_code)) {
            return Fail(err_code, err, admission_code.c_str(), "admission denied");
        }
    }
    if (req.files.size() > ACQ_EXECUTE_MAX_FILES) {
        return Fail(err_code, err, "BUDGET_EXCEEDED", "too many files");
    }

    const fs::path dest_root = fs::PathFromString(req.plan.destination);
    if (std::filesystem::is_symlink(dest_root)) {
        return Fail(err_code, err, "SYMLINK_REFUSED", "destination is a symlink");
    }

    std::set<std::string> seen;
    uint64_t need = 0;
    for (const auto& f : req.files) {
        std::string path_err;
        if (!MaterializePathAllowed(f.relative_path, path_err)) {
            return Fail(err_code, err, "DOCUMENT_PATH_REJECTED", path_err);
        }
        if (!seen.insert(f.relative_path).second) {
            return Fail(err_code, err, "OVERWRITE_REFUSED", "duplicate path");
        }
        // Refuse before anything is reserved or written.
        if (HasSymlinkBelow(dest_root, f.relative_path)) {
            return Fail(err_code, err, "SYMLINK_REFUSED", "output path component is a symlink");
        }
        const std::string expect = StoredDigestFor(req, f.relative_path);
        if (expect.size() != 96) {
            out.ready_state.clear();
            out.json = UniValue(UniValue::VOBJ);
            out.json.pushKV("manifest_verified", false);
            out.json.pushKV("file_bytes_verified", false);
            out.json.pushKV("state", "SELECTION_READY");
            return Fail(err_code, err, "MODEL_BYTES_UNVERIFIED", "no stored digest");
        }
        if (!f.source_path.empty()) {
            std::string bytes, rerr;
            if (!ReadAll(f.source_path, bytes, rerr)) {
                return Fail(err_code, err, "MODEL_BYTES_UNVERIFIED", rerr);
            }
            need += bytes.size();
        }
    }
    const uint64_t reserve = req.reserve_bytes ? req.reserve_bytes : std::max<uint64_t>(need, 1);
    if (req.credit) {
        if (!req.credit->TryReserve(reserve)) {
            return Fail(err_code, err, "BUDGET_EXCEEDED", "acquisition credit");
        }
        reserved_bytes = reserve;
    }

    auto release_on_fail = [&]() {
        if (req.credit && reserved_bytes) {
            req.credit->Release(reserved_bytes);
            reserved_bytes = 0;
        }
    };

    try {
        if (!fs::exists(dest_root)) {
            fs::create_directories(dest_root);
        }
        if (std::filesystem::is_symlink(dest_root)) {
            release_on_fail();
            return Fail(err_code, err, "SYMLINK_REFUSED", "destination became a symlink");
        }
    } catch (const fs::filesystem_error&) {
        release_on_fail();
        return Fail(err_code, err, "IO_ERROR", "create destination");
    }

    UniValue paths(UniValue::VARR);
    for (const auto& f : req.files) {
        const fs::path dest = dest_root / fs::PathFromString(f.relative_path);
        const std::string dest_s = fs::PathToString(dest);
        // Checked again here: an earlier file of this request created the
        // directories, and the cache probe and remove() below follow links.
        if (HasSymlinkBelow(dest_root, f.relative_path)) {
            release_on_fail();
            return Fail(err_code, err, "SYMLINK_REFUSED", "output path component is a symlink");
        }
        bool stale{false};
        if (fs::exists(dest) && !std::filesystem::is_directory(dest)) {
            std::string have, herr;
            const std::string expect = StoredDigestFor(req, f.relative_path);
            if (Sha384Path(dest_s, have, herr) && have == expect) {
                paths.push_back(dest_s);
                continue;
            }
            // Replace it only once verified bytes are at hand (below).
            stale = true;
        }
        if (f.source_path.empty()) {
            release_on_fail();
            return Fail(err_code, err, "MODEL_BYTES_UNVERIFIED", "no source after cache miss");
        }
        std::string bytes, rerr;
        if (!ReadAll(f.source_path, bytes, rerr)) {
            release_on_fail();
            return Fail(err_code, err, "MODEL_BYTES_UNVERIFIED", rerr);
        }
        unsigned char d[CSHA384::OUTPUT_SIZE];
        CSHA384 hasher;
        hasher.Write(reinterpret_cast<const unsigned char*>(bytes.data()), bytes.size());
        hasher.Finalize(d);
        const std::string got = HexStr(Span<const unsigned char>{d, CSHA384::OUTPUT_SIZE});
        const std::string expect = StoredDigestFor(req, f.relative_path);
        if (got != expect) {
            release_on_fail();
            return Fail(err_code, err, "MODEL_BYTES_UNVERIFIED", "source hash mismatch");
        }
        if (stale) {
            if (!ReplaceStaleVerified(dest_root, dest, f.relative_path, bytes, expect, err_code, err)) {
                release_on_fail();
                return false;
            }
            paths.push_back(dest_s);
            continue;
        }
        if (!ExclusiveNofollowWrite(dest_root, dest_s, bytes, err_code, err)) {
            release_on_fail();
            return false;
        }
        std::string again;
        if (!Sha384Path(dest_s, again, rerr) || again != StoredDigestFor(req, f.relative_path)) {
            ::unlink(dest.c_str());
            release_on_fail();
            return Fail(err_code, err, "MODEL_BYTES_UNVERIFIED", "post-write hash");
        }
        paths.push_back(dest_s);
    }

    UniValue rec(UniValue::VOBJ);
    rec.pushKV("schema_version", 1);
    rec.pushKV("receipt_id", req.plan.plan_id_hex);
    rec.pushKV("package_core_id", req.plan.package_core_id.Hex());
    rec.pushKV("plan_id", req.plan.plan_id_hex);
    UniValue rids(UniValue::VARR);
    for (const auto& id : req.plan.resource_ids) rids.push_back(id);
    rec.pushKV("resource_ids", rids);
    rec.pushKV("state", "MODEL_READY");
    rec.pushKV("local_paths", paths);
    rec.pushKV("manifest_verified", true);
    rec.pushKV("file_bytes_verified", true);
    if (!req.stored_digests.empty()) rec.pushKV("stored_sha384", req.stored_digests.front().sha384_hex);
    UniValue src(UniValue::VARR);
    src.push_back("LOCAL_DISK");
    rec.pushKV("source_classes_used", src);
    rec.pushKV("lease_id", req.plan.plan_id_hex.size() >= 32 ? req.plan.plan_id_hex.substr(0, 32) : req.plan.plan_id_hex);
    rec.pushKV("runtime_executed", false);
    rec.pushKV("created_at_ms", NowMsString());
    out.receipt_id_hex = req.plan.plan_id_hex;
    out.plan_id_hex = req.plan.plan_id_hex;
    out.ready_state = "MODEL_READY";
    out.json = std::move(rec);
    return true;
}

} // namespace modelnet
