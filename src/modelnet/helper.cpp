// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <modelnet/helper.h>
#include <modelnet/thread_join.h>
#include <modelnet/security_v2/peer.h>
#include <modelnet/security_v2/mesh.h>

#include <modelnet/admission_routes.h>

#include <crypto/common.h>
#include <crypto/sha256.h>
#include <modelnet/community.h>
#include <modelnet/crypto.h>
#ifdef BTX_WITH_CRYPTOCORE
#include <modelnet/pq1_approved.h>
#endif
#include <modelnet/free_grant.h>
#include <modelnet/funding.h>
#include <modelnet/identity.h>
#include <modelnet/model_nat.h>
#include <modelnet/native_discovery.h>
#include <modelnet/native_participation.h>
#include <modelnet/swarm_form/atomic.h>
#include <modelnet/piece_picker.h>
#include <modelnet/transfer_session.h>
#include <modelnet/verified_manifest.h>
#include <modelnet/package_bundle.h>
#include <modelnet/import_plan.h>
#include <modelnet/hello_caps.h>
#include <modelnet/capability.h>
#include <modelnet/hcp.h>
#include <modelnet/subpiece.h>
#include <modelnet/provider_exchange.h>
#include <modelnet/provider_route.h>
#include <modelnet/reachability.h>
#include <modelnet/relay_reserve.h>
#include <modelnet/search.h>
#include <modelnet/bounty.h>
#include <modelnet/compute_economy.h>
#include <modelnet/policy.h>
#include <modelnet/auto_storage.h>
#include <modelnet/piece_ranges.h>
#include <modelnet/pq1_runtime.h>
#include <modelnet/protocol.h>
#include <modelnet/records.h>
#include <modelnet/qualification.h>
#include <modelnet/generate.h>
#include <modelnet/release.h>
#include <modelnet/economy.h>
#include <modelnet/feed.h>
#include <modelnet/file_stream.h>
#include <modelnet/profile.h>
#include <modelnet/model_watch.h>
#include <modelnet/event_journal.h>
#include <modelnet/subscription_mandate.h>
#include <modelnet/s3_store.h>
#include <modelnet/cloud_layout.h>
#include <modelnet/direct_seed.h>
#include <modelnet/resource_uri.h>
#include <modelnet/router.h>
#include <modelnet/safety.h>
#include <modelnet/store.h>
#include <modelnet/swarm.h>
#include <modelnet/transfer.h>
#include <random.h>
#include <span.h>
#include <tinyformat.h>
#include <logging.h>
#include <netaddress.h>
#include <netbase.h>
#include <util/fs.h>
#include <util/fs_helpers.h>
#include <util/readwritefile.h>
#include <util/strencodings.h>
#include <util/time.h>
#ifndef _WIN32
#include <util/subprocess.h>
#endif

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <deque>
#include <cstdlib>
#include <functional>
#include <cstring>
#include <ctime>
#include <cstdlib>
#include <fstream>
#if defined(__linux__)
#include <sys/prctl.h>
#include <unistd.h>
#endif
#include <iostream>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <queue>
#include <set>
#include <sstream>
#include <system_error>
#include <thread>
#include <vector>

namespace modelnet {

namespace {

bool StickyWorldWritableDir(const fs::path& dir)
{
    const std::string s = fs::PathToString(dir);
    return s == "/tmp" || s == "/var/tmp" || s == "/dev/shm";
}

bool LooksLikeTmpFallbackSock(const fs::path& sock)
{
    const std::string s = fs::PathToString(sock);
    return s.find("/tmp/btx-md-") != std::string::npos || s.find("/var/tmp/btx-md-") != std::string::npos;
}

#if !defined(WIN32) && !defined(__APPLE__)
// Only `owner` (and root) can add entries: a real directory, not a symlink,
// owned by `owner`, with no group or other write bit.
bool OwnerOnlyDir(const fs::path& dir, uid_t owner)
{
    struct stat st {};
    return ::lstat(fs::PathToString(dir).c_str(), &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == owner &&
           (st.st_mode & (S_IWGRP | S_IWOTH)) == 0;
}
#endif

fs::path RuntimeSockDir()
{
    const char* xdg = std::getenv("XDG_RUNTIME_DIR");
    if (xdg && xdg[0] == '/') return fs::PathFromString(xdg) / "btx-modeld";
#ifdef __APPLE__
    // macOS sets no XDG_RUNTIME_DIR. The per-user temporary directory
    // (/var/folders/.../T/) belongs to the user, is mode 0700, and is short
    // enough for sun_path. ListenUnix() still makes btx-modeld/ 0700 inside it.
    char tmp[1024];
    const size_t n = ::confstr(_CS_DARWIN_USER_TEMP_DIR, tmp, sizeof(tmp));
    if (n > 1 && n <= sizeof(tmp) && tmp[0] == '/') return fs::PathFromString(tmp) / "btx-modeld";
#elif !defined(WIN32)
    // XDG_RUNTIME_DIR is often missing under cron, su, sudo and in
    // containers. Use the login runtime directory it would have named, or
    // /run for root. Nobody else can add entries to either, so btx-modeld/
    // cannot be pre-created there by another user; ListenUnix() still makes
    // it 0700 and checks its owner.
    const uid_t uid = ::getuid();
    const fs::path user_run = fs::PathFromString(strprintf("/run/user/%u", static_cast<unsigned>(uid)));
    if (OwnerOnlyDir(user_run, uid)) return user_run / "btx-modeld";
    if (uid == 0 && OwnerOnlyDir(fs::PathFromString("/run"), 0)) return fs::PathFromString("/run/btx-modeld");
#endif
    return {};
}

} // namespace

fs::path UnixRpcListenPath(const fs::path& requested)
{
#ifndef WIN32
    const std::string p = fs::PathToString(requested);
    const bool too_long = p.size() >= sizeof(sockaddr_un::sun_path);
    const bool sticky = StickyWorldWritableDir(requested.parent_path()) || LooksLikeTmpFallbackSock(requested);
    if (!too_long && !sticky) return requested;
    const fs::path dir = RuntimeSockDir();
    if (dir.empty()) return requested;
    unsigned char digest[32];
    CSHA256().Write(UCharCast(p.data()), p.size()).Finalize(digest);
    const fs::path sock = dir / fs::PathFromString(HexStr(std::vector<unsigned char>(digest, digest + 8)) + ".sock");
    if (fs::PathToString(sock).size() >= sizeof(sockaddr_un::sun_path)) return requested;
    return sock;
#else
    return requested;
#endif
}

bool UnixSocketSafeToAdopt(const fs::path& sock, std::string& err)
{
#ifdef _WIN32
    (void)sock;
    err = "helper Unix RPC is not supported on this platform";
    return false;
#else
    err.clear();
    if (LooksLikeTmpFallbackSock(sock) || StickyWorldWritableDir(sock.parent_path())) {
        err = "tmp socket is not a helper";
        return false;
    }
    const std::string p = fs::PathToString(sock);
    struct stat st {};
    if (::lstat(p.c_str(), &st) != 0) {
        err = "socket missing";
        return false;
    }
    if (!S_ISSOCK(st.st_mode) || S_ISLNK(st.st_mode)) {
        err = S_ISLNK(st.st_mode) ? "socket symlink" : "not a socket";
        return false;
    }
    if ((st.st_mode & S_IWOTH) != 0) {
        err = "world-writable socket";
        return false;
    }
    const std::string parent = fs::PathToString(sock.parent_path());
    struct stat pst {};
    if (parent.empty() || ::lstat(parent.c_str(), &pst) != 0 || !S_ISDIR(pst.st_mode) ||
        (pst.st_mode & S_IWOTH) != 0) {
        err = "socket directory is world-writable";
        return false;
    }
    return true;
#endif
}

bool UnixConnectedPeerIsSelf(int fd, std::string& err)
{
#ifdef _WIN32
    (void)fd;
    err = "helper peer identity is not supported on this platform";
    return false;
#else
    err.clear();
#if defined(SO_PEERCRED)
    struct ucred cred {};
    socklen_t len = sizeof(cred);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
        err = "peercred";
        return false;
    }
    if (cred.uid != static_cast<uid_t>(::getuid())) {
        err = "peer uid";
        return false;
    }
    return true;
#else
    (void)fd;
    return true;
#endif
#endif
}

namespace {

constexpr size_t MAX_HTTP_HEADERS = PQ1_HTTP_HEADER_CAP;
constexpr size_t MAX_RPC_BODY = NATIVE_JSON_BODY_MAX;
/** A manifest lists every file of a model core: up to 1024 files with paths of
 *  up to 240 characters, about 499 KiB of JSON. */
constexpr size_t MAX_MANIFEST_BODY = 1 << 20;
/** btxd and the supervisor read helper replies on the local socket. listmodels
 *  and getmodeltransfers list every catalog model with its piece ranges. */
constexpr size_t MAX_UNIX_RPC_REPLY = 32 << 20;
/** Ordinary unix RPC replies: 120s. Long methods keep 24h. */
constexpr int UNIX_RPC_REPLY_MS = 120 * 1000;
constexpr int UNIX_RPC_LONG_REPLY_MS = 24 * 60 * 60 * 1000;
constexpr size_t MAX_PIECE_HTTP = MAX_HTTP_HEADERS + PIECE_SIZE + 4096;
constexpr uint64_t PQ1_RECONNECT_BYTES = 8ULL << 30;

NativeLanDiscovery g_native_lan;
std::atomic<bool> g_native_lan_enabled{false};
std::string g_native_lan_error;
std::string g_native_network;
std::atomic<uint64_t> g_native_acquired{0};
std::mutex g_native_peers_mu;
std::map<std::string, NativePeerObservation> g_native_peers;

std::string TrimCopy(std::string s)
{
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r')) s.erase(s.begin());
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.pop_back();
    return s;
}

std::string HeaderGet(const NativeResponse& resp, const std::string& name)
{
    const std::string want = ToLower(name);
    for (const auto& h : resp.headers) {
        if (ToLower(h.first) == want) return h.second;
    }
    return {};
}

std::string RequestHeader(const NativeRequest& req, const std::string& name)
{
    const std::string want = ToLower(name);
    for (const auto& h : req.headers) {
        if (ToLower(h.first) == want) return h.second;
    }
    return {};
}

std::string JsonError(const std::string& code, const std::string& message)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("schema_version", 2);
    o.pushKV("error_code", code);
    o.pushKV("message", message);
    return o.write();
}

int64_t NowEpochMs()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

void NoteRetrieveBytes(RetrieveProgress* progress, uint64_t bytes)
{
    if (!progress) return;
    const uint64_t prev = progress->bytes_committed.exchange(bytes);
    if (bytes != prev) {
        progress->last_commit_ms.store(static_cast<uint64_t>(NowEpochMs()));
    }
}

bool InventorySafeTensorsFile(const fs::path& path, UniValue& tensors, uint64_t& nbytes, std::string& err)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        err = "open safetensors";
        return false;
    }
    unsigned char hdr_len[8];
    in.read(reinterpret_cast<char*>(hdr_len), 8);
    if (in.gcount() != 8) {
        err = "short safetensors header";
        return false;
    }
    const uint64_t jlen = ReadLE64(hdr_len);
    if (jlen == 0 || jlen > 64 * 1024 * 1024) {
        err = "safetensors header too large";
        return false;
    }
    std::string json(static_cast<size_t>(jlen), '\0');
    in.read(json.data(), static_cast<std::streamsize>(jlen));
    if (static_cast<uint64_t>(in.gcount()) != jlen) {
        err = "short safetensors json";
        return false;
    }
    UniValue header;
    if (!header.read(json) || !header.isObject()) {
        err = "safetensors json";
        return false;
    }
    for (const std::string& k : header.getKeys()) {
        if (k == "__metadata__") continue;
        const UniValue& t = header[k];
        if (!t.isObject() || !t.exists("data_offsets") || !t["data_offsets"].isArray() ||
            t["data_offsets"].size() < 2) {
            continue;
        }
        const uint64_t a = t["data_offsets"][0].getInt<uint64_t>();
        const uint64_t b = t["data_offsets"][1].getInt<uint64_t>();
        if (b < a) continue;
        const uint64_t sz = b - a;
        nbytes += sz;
        UniValue one(UniValue::VOBJ);
        one.pushKV("name", k);
        if (t.exists("dtype") && t["dtype"].isStr()) one.pushKV("dtype", t["dtype"].get_str());
        if (t.exists("shape")) one.pushKV("shape", t["shape"]);
        one.pushKV("bytes", sz);
        tensors.push_back(one);
    }
    return true;
}

// Windows process shims reject fork, so no worker child reaches this there.
void CloseWorkerDescriptors()
{
#ifndef _WIN32
    subprocess::detail::subprocess_close_all_fds(/*except_fd=*/-1);
#endif
}

// A worker PID is meaningful only for the POSIX runners below.
#ifdef _WIN32
using WorkerPid = int;
#else
using WorkerPid = pid_t;
#endif

bool RunCudaLoader(const fs::path& loader, const fs::path& dir, UniValue& out, std::string& err, WorkerPid* hold_pid)
{
#ifdef _WIN32
    (void)loader; (void)dir; (void)out;
    if (hold_pid) *hold_pid = 0;
    err = "CUDA loader process is not supported on this platform";
    return false;
#else
    std::error_code ec;
    if (!fs::is_regular_file(loader, ec) || ec) {
        err = "BTX_MODEL_CUDA_LOADER is not a regular file";
        return false;
    }
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        err = "pipe";
        return false;
    }
    const pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        err = "fork";
        return false;
    }
    if (pid == 0) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0) _exit(127);
        close(pipefd[1]);
        CloseWorkerDescriptors();
        const std::string loader_s = fs::PathToString(loader);
        const std::string dir_s = fs::PathToString(dir);
        if (hold_pid) {
            const char* argv[] = {loader_s.c_str(), "--dir", dir_s.c_str(), "--hold", "--smoke", nullptr};
            execv(loader_s.c_str(), const_cast<char* const*>(argv));
        } else {
            const char* argv[] = {loader_s.c_str(), "--dir", dir_s.c_str(), "--smoke", nullptr};
            execv(loader_s.c_str(), const_cast<char* const*>(argv));
        }
        _exit(127);
    }
    close(pipefd[1]);
    std::string stdout_s;
    char buf[4096];
    ssize_t nread = 0;
    while ((nread = ::read(pipefd[0], buf, sizeof(buf))) > 0) {
        stdout_s.append(buf, static_cast<size_t>(nread));
        if (stdout_s.find('\n') != std::string::npos) break;
        if (stdout_s.size() > 1024 * 1024) break;
    }
    close(pipefd[0]);
    const size_t nl = stdout_s.find('\n');
    const std::string line = nl == std::string::npos ? stdout_s : stdout_s.substr(0, nl);
    if (!out.read(line) || !out.isObject()) {
        int st = 0;
        kill(pid, SIGTERM);
        waitpid(pid, &st, 0);
        err = "cuda loader json";
        return false;
    }
    if (out.exists("ok") && !out["ok"].get_bool()) {
        int st = 0;
        kill(pid, SIGTERM);
        waitpid(pid, &st, 0);
        err = out.exists("error") && out["error"].isStr() ? out["error"].get_str() : "cuda loader failed";
        return false;
    }
    if (hold_pid) {
        *hold_pid = pid;
        return true;
    }
    int st = 0;
    waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        err = out.exists("error") && out["error"].isStr() ? out["error"].get_str() : "cuda loader failed";
        return false;
    }
    return true;
#endif
}

struct ResidentCuda {
    WorkerPid pid{0};
    uint64_t bytes_on_device{0};
    std::string device_name;
    UniValue cuda;
};

std::mutex g_resident_mu;
std::map<std::string, ResidentCuda> g_resident;

bool PidAlive(WorkerPid pid)
{
#ifdef _WIN32
    (void)pid;
    return false;
#else
    if (pid <= 0) return false;
    return ::kill(pid, 0) == 0 || errno == EPERM;
#endif
}

// Returns whether there was an entry.
bool StopResidentLocked(const std::string& key)
{
#ifdef _WIN32
    // Windows cannot create a resident worker through these runners.
    return g_resident.erase(key) != 0;
#else
    auto it = g_resident.find(key);
    if (it == g_resident.end()) return false;
    const pid_t pid = it->second.pid;
    g_resident.erase(it);
    if (pid <= 0) return true;
    ::kill(pid, SIGTERM);
    for (int i = 0; i < 50; ++i) {
        int st = 0;
        if (waitpid(pid, &st, WNOHANG) == pid) return true;
        usleep(100000);
    }
    ::kill(pid, SIGKILL);
    int st = 0;
    waitpid(pid, &st, 0);
    return true;
#endif
}

// A loaded model stays in use until its worker is stopped, so that eviction
// and removemodel keep its checkout and unloadmodel still finds it.
void StopResident(ModelCatalog& cat, const Digest48& artifact)
{
    std::lock_guard<std::mutex> lock(g_resident_mu);
    if (StopResidentLocked(artifact.Hex())) cat.EndTransfer(artifact);
}

struct ArtifactInUse {
    ModelCatalog& cat;
    const Digest48 artifact;
    ArtifactInUse(ModelCatalog& c, const Digest48& a) : cat(c), artifact(a) { cat.BeginTransfer(artifact); }
    ~ArtifactInUse() { cat.EndTransfer(artifact); }
    ArtifactInUse(const ArtifactInUse&) = delete;
    ArtifactInUse& operator=(const ArtifactInUse&) = delete;
};

bool MaybeRunInferCmd(const fs::path& checkout, UniValue& result, std::string& err)
{
#ifdef _WIN32
    (void)checkout; (void)result;
    const char* cmd = std::getenv("BTX_MODEL_INFER_CMD");
    if (!cmd || cmd[0] == '\0') return true;
    err = "inference process is not supported on this platform";
    return false;
#else
    const char* cmd = std::getenv("BTX_MODEL_INFER_CMD");
    if (!cmd || cmd[0] == '\0') return true;
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        err = "infer pipe";
        return false;
    }
    const pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        err = "infer fork";
        return false;
    }
    if (pid == 0) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0) _exit(127);
        close(pipefd[1]);
        CloseWorkerDescriptors();
        const std::string exe = cmd;
        const std::string dir_s = fs::PathToString(checkout);
        const char* argv[] = {exe.c_str(), dir_s.c_str(), nullptr};
        execv(exe.c_str(), const_cast<char* const*>(argv));
        _exit(127);
    }
    close(pipefd[1]);
    std::string stdout_s;
    char buf[4096];
    ssize_t nread = 0;
    while ((nread = ::read(pipefd[0], buf, sizeof(buf))) > 0) {
        stdout_s.append(buf, static_cast<size_t>(nread));
        if (stdout_s.size() > 256 * 1024) break;
    }
    close(pipefd[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    const size_t nl = stdout_s.find('\n');
    const std::string line = nl == std::string::npos ? stdout_s : stdout_s.substr(0, nl);
    result.pushKV("infer_cmd", cmd);
    result.pushKV("infer_stdout", line);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        err = "BTX_MODEL_INFER_CMD failed";
        result.pushKV("infer_ok", false);
        return false;
    }
    result.pushKV("infer_ok", true);
    result.pushKV("generated", !line.empty());
    return true;
#endif
}

bool RunGenerateAdapter(const fs::path& exe, const fs::path& dir, const std::string& prompt,
                        int max_new_tokens, bool use_configured_timeout, UniValue& out, std::string& err)
{
#ifdef _WIN32
    (void)exe; (void)dir; (void)prompt; (void)max_new_tokens; (void)use_configured_timeout; (void)out;
    err = "generate adapter process is not supported on this platform";
    return false;
#else
    if (!fs::exists(exe) || !fs::is_regular_file(exe)) {
        err = "BTX_MODEL_GENERATE is not a regular file";
        return false;
    }
    constexpr unsigned int kMaxTimeoutSeconds = 600;
    unsigned int timeout_seconds = kMaxTimeoutSeconds;
    if (const char* setting = std::getenv("BTX_GENERATE_TIMEOUT_S"); use_configured_timeout && setting) {
        const auto seconds = ToIntegral<unsigned int>(setting);
        if (!seconds || *seconds == 0) {
            err = "BTX_GENERATE_TIMEOUT_S must be a positive integer";
            return false;
        }
        timeout_seconds = std::min(*seconds, kMaxTimeoutSeconds);
    }
    const int timeout_ms = static_cast<int>(timeout_seconds * 1000);
    int inpipe[2] = {-1, -1};
    int outpipe[2] = {-1, -1};
    if (pipe(inpipe) != 0) {
        err = "generate pipe";
        return false;
    }
    if (pipe(outpipe) != 0) {
        close(inpipe[0]);
        close(inpipe[1]);
        err = "generate pipe";
        return false;
    }
#if defined(__linux__)
    // The child compares its parent with this pid, not with 1: a helper that
    // is itself pid 1 (a container entrypoint) is a live parent.
    const pid_t parent = getpid();
#endif
    const pid_t pid = fork();
    if (pid < 0) {
        close(inpipe[0]);
        close(inpipe[1]);
        close(outpipe[0]);
        close(outpipe[1]);
        err = "generate fork";
        return false;
    }
    if (pid == 0) {
#if defined(__linux__)
        // Match the helper's parent-death watch so a crashed parent cannot
        // leave the adapter running. A new process group lets the timeout
        // signal the adapter and any process it forks.
        if (prctl(PR_SET_PDEATHSIG, SIGTERM) == 0 && getppid() != parent) _exit(127);
#endif
        // Failure leaves the child in the helper's group; the timeout then
        // signals the pid directly. Do not skip exec.
        setpgid(0, 0);
        close(inpipe[1]);
        close(outpipe[0]);
        if (dup2(inpipe[0], STDIN_FILENO) < 0) _exit(127);
        if (dup2(outpipe[1], STDOUT_FILENO) < 0) _exit(127);
        if (inpipe[0] != STDIN_FILENO) close(inpipe[0]);
        if (outpipe[1] != STDOUT_FILENO) close(outpipe[1]);
        CloseWorkerDescriptors();
        const std::string exe_s = fs::PathToString(exe);
        const std::string dir_s = fs::PathToString(dir);
        const std::string n_s = std::to_string(max_new_tokens);
        const char* argv[] = {exe_s.c_str(), "--dir", dir_s.c_str(), "--max-new-tokens", n_s.c_str(), nullptr};
        execv(exe_s.c_str(), const_cast<char* const*>(argv));
        _exit(127);
    }
    setpgid(pid, pid);
    close(inpipe[0]);
    inpipe[0] = -1;
    close(outpipe[1]);
    outpipe[1] = -1;

    // The 1 MiB stdout cap still stops an adapter that streams without a newline.
    constexpr size_t kStdoutCap = 1024 * 1024;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    auto remaining_ms = [&]() -> int {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) return 0;
        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        if (ms > timeout_ms) ms = timeout_ms;
        return static_cast<int>(ms);
    };
    auto set_nonblock = [](int fd) {
        const int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    };
    set_nonblock(inpipe[1]);
    set_nonblock(outpipe[0]);
    auto close_parent = [&]() {
        if (inpipe[1] >= 0) {
            close(inpipe[1]);
            inpipe[1] = -1;
        }
        if (outpipe[0] >= 0) {
            close(outpipe[0]);
            outpipe[0] = -1;
        }
    };
    auto signal_child = [&](int sig) {
        if (kill(-pid, sig) != 0) kill(pid, sig);
    };
    auto reap = [&](bool kill_now) -> int {
        int st = 0;
        bool got = false;
        auto try_reap = [&]() -> bool {
            for (;;) {
                const pid_t w = waitpid(pid, &st, WNOHANG);
                if (w == pid) {
                    got = true;
                    return true;
                }
                if (w < 0) {
                    if (errno == EINTR) continue;
                    return got;
                }
                return false;
            }
        };
        if (!kill_now) {
            while (!try_reap()) {
                if (remaining_ms() <= 0) break;
                usleep(50 * 1000);
            }
        }
        if (got) return st;
        signal_child(SIGTERM);
        const auto grace = std::chrono::steady_clock::now() + std::chrono::milliseconds(200);
        while (!try_reap() && std::chrono::steady_clock::now() < grace) {
            usleep(20 * 1000);
        }
        if (!got) {
            signal_child(SIGKILL);
            for (;;) {
                const pid_t w = waitpid(pid, &st, 0);
                if (w == pid) {
                    got = true;
                    break;
                }
                if (w < 0 && errno != EINTR) break;
            }
        }
        if (!got) st = 0x7f;
        return st;
    };

    UniValue req(UniValue::VOBJ);
    req.pushKV("prompt", prompt);
    req.pushKV("max_new_tokens", max_new_tokens);
    const std::string body = req.write() + "\n";
    size_t off = 0;
    while (off < body.size()) {
        const int left = remaining_ms();
        if (left <= 0) {
            close_parent();
            reap(true);
            err = "generate adapter timeout";
            return false;
        }
        pollfd pfd{};
        pfd.fd = inpipe[1];
        pfd.events = POLLOUT;
        const int pr = poll(&pfd, 1, left);
        if (pr < 0) {
            if (errno == EINTR) continue;
            close_parent();
            reap(true);
            err = "generate stdin";
            return false;
        }
        if (pr == 0) {
            close_parent();
            reap(true);
            err = "generate adapter timeout";
            return false;
        }
        const size_t chunk = std::min<size_t>(body.size() - off, 4096);
        const ssize_t n = ::write(inpipe[1], body.data() + off, chunk);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            close_parent();
            reap(true);
            err = "generate stdin";
            return false;
        }
        if (n == 0) continue;
        off += static_cast<size_t>(n);
    }
    close(inpipe[1]);
    inpipe[1] = -1;

    std::string stdout_s;
    char buf[4096];
    bool timed_out = false;
    bool hit_cap = false;
    while (stdout_s.find('\n') == std::string::npos) {
        const int left = remaining_ms();
        if (left <= 0) {
            timed_out = true;
            break;
        }
        pollfd pfd{};
        pfd.fd = outpipe[0];
        pfd.events = POLLIN;
        const int pr = poll(&pfd, 1, left);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) {
            timed_out = true;
            break;
        }
        const ssize_t nread = ::read(outpipe[0], buf, sizeof(buf));
        if (nread < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            break;
        }
        if (nread == 0) break;
        stdout_s.append(buf, static_cast<size_t>(nread));
        if (stdout_s.find('\n') != std::string::npos) break;
        if (stdout_s.size() > kStdoutCap) {
            hit_cap = true;
            break;
        }
    }
    close(outpipe[0]);
    outpipe[0] = -1;
    // No complete line: the child is still inside the deadline or already over
    // a limit. Kill and reap now. Waiting out the rest of the window would
    // leave a silent adapter attached to this RPC.
    if (stdout_s.find('\n') == std::string::npos) {
        reap(true);
        if (timed_out) err = "generate adapter timeout";
        else if (hit_cap) err = "generate adapter output limit";
        else err = "generate adapter output";
        return false;
    }
    const int st = reap(false);
    const size_t nl = stdout_s.find('\n');
    const std::string line = nl == std::string::npos ? stdout_s : stdout_s.substr(0, nl);
    if (!out.read(line) || !out.isObject()) {
        err = "generate adapter json";
        return false;
    }
    if (out.exists("ok") && !out["ok"].get_bool()) {
        err = out.exists("error") && out["error"].isStr() ? out["error"].get_str() : "generate adapter failed";
        return false;
    }
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        if (err.empty()) err = "generate adapter exit";
        return false;
    }
    return true;
#endif
}

bool RunLlamaGenerate(const fs::path& exe, const fs::path& gguf, const std::string& prompt,
                      int max_new_tokens, UniValue& out, std::string& err)
{
#ifdef _WIN32
    (void)exe; (void)gguf; (void)prompt; (void)max_new_tokens; (void)out;
    err = "llama process is not supported on this platform";
    return false;
#else
    if (!fs::exists(exe) || !fs::is_regular_file(exe) ||
        ::access(fs::PathToString(exe).c_str(), X_OK) != 0) {
        err = "BTX_LLAMA_CLI is not executable";
        return false;
    }
    int outpipe[2];
    if (pipe(outpipe) != 0) {
        err = "llama pipe";
        return false;
    }
    const pid_t pid = fork();
    if (pid < 0) {
        close(outpipe[0]);
        close(outpipe[1]);
        err = "llama fork";
        return false;
    }
    if (pid == 0) {
        close(outpipe[0]);
        if (dup2(outpipe[1], STDOUT_FILENO) < 0) _exit(127);
        const int nullfd = open("/dev/null", O_WRONLY);
        if (nullfd >= 0) {
            dup2(nullfd, STDERR_FILENO);
            close(nullfd);
        }
        close(outpipe[1]);
        CloseWorkerDescriptors();
        const std::string exe_s = fs::PathToString(exe);
        const std::string m_s = fs::PathToString(gguf);
        const std::string n_s = std::to_string(max_new_tokens);
        const char* argv[] = {
            exe_s.c_str(), "-m", m_s.c_str(), "-p", prompt.c_str(), "-n", n_s.c_str(),
            "--no-display-prompt", nullptr};
        execv(exe_s.c_str(), const_cast<char* const*>(argv));
        _exit(127);
    }
    close(outpipe[1]);
    std::string stdout_s;
    char buf[4096];
    ssize_t nread = 0;
    while ((nread = ::read(outpipe[0], buf, sizeof(buf))) > 0) {
        stdout_s.append(buf, static_cast<size_t>(nread));
        if (stdout_s.size() > 1024 * 1024) break;
    }
    close(outpipe[0]);
    int st = 0;
    waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        err = "llama-cli exit";
        return false;
    }
    while (!stdout_s.empty() && (stdout_s.back() == '\n' || stdout_s.back() == '\r')) stdout_s.pop_back();
    out = UniValue(UniValue::VOBJ);
    out.pushKV("ok", true);
    out.pushKV("generated", true);
    out.pushKV("text", stdout_s);
    out.pushKV("backend", "llama.cpp");
    out.pushKV("format", "gguf");
    out.pushKV("remote_inference", false);
    return true;
#endif
}

int AddrConnectPreference(const sockaddr* sa)
{
    if (!sa) return 3;
    if (sa->sa_family == AF_INET) {
        const uint32_t a = ntohl(reinterpret_cast<const sockaddr_in*>(sa)->sin_addr.s_addr);
        if ((a & 0xff000000u) == 0x7f000000u) return 0; // 127.0.0.0/8
        if ((a & 0xff000000u) == 0x0a000000u) return 1; // 10.0.0.0/8
        if ((a & 0xfff00000u) == 0xac100000u) return 1; // 172.16.0.0/12
        if ((a & 0xffff0000u) == 0xc0a80000u) return 1; // 192.168.0.0/16
        return 2;
    }
    if (sa->sa_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(sa);
        const uint8_t* b = sin6->sin6_addr.s6_addr;
        static const uint8_t loop[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        if (std::memcmp(b, loop, 16) == 0) return 0;
        if ((b[0] & 0xfe) == 0xfc) return 1; // fc00::/7 ULA
        bool mapped = true;
        for (int i = 0; i < 10; ++i) {
            if (b[i] != 0) mapped = false;
        }
        if (mapped && b[10] == 0xff && b[11] == 0xff) {
            sockaddr_in v4{};
            v4.sin_family = AF_INET;
            std::memcpy(&v4.sin_addr, b + 12, 4);
            return AddrConnectPreference(reinterpret_cast<const sockaddr*>(&v4));
        }
        return 2;
    }
    return 3;
}

bool SplitHostPort(const std::string& in, std::string& host, uint16_t& port)
{
    if (SplitListenBind(in, host, port)) {
        if (host.empty()) host = "0.0.0.0";
        return true;
    }
    return false;
}

void SetListenOpts(int fd)
{
    SetPq1SocketOpts(fd, /*nonblock=*/true);
}

constexpr uint32_t EXT_VERSION = 257;
constexpr uint32_t FEAT_RESOURCE_RESOLVE = 1u;
constexpr uint32_t FEAT_FREE_GRANT = 2u;
constexpr uint32_t FEAT_SERVICE_RECEIPT = 4u;
constexpr uint32_t FEAT_RESEARCH_IDENTITY = 8u;
constexpr uint32_t FEAT_COLLECTIONS_ALIAS = 16u;
constexpr uint32_t FEAT_POLICY_BUNDLE = 32u;
constexpr uint32_t FEAT_PRESERVATION_CIRCLE = 64u;
constexpr uint32_t EXT_FEATURES = FEAT_RESOURCE_RESOLVE | FEAT_FREE_GRANT | FEAT_SERVICE_RECEIPT |
                                  FEAT_RESEARCH_IDENTITY | FEAT_COLLECTIONS_ALIAS | FEAT_POLICY_BUNDLE |
                                  FEAT_PRESERVATION_CIRCLE;
std::mutex g_ext_mu;

fs::path HelperDir(const ModelCatalog& cat)
{
    return cat.Store().Root().parent_path();
}

/** A new directory in the helper directory that no other call uses, or an
 *  empty path. Files keep their usual names inside it: an imported file's
 *  name is part of the model's identity. */
fs::path NewHelperTempDir(const ModelCatalog& cat, const std::string& prefix)
{
    unsigned char rnd[16];
    GetStrongRandBytes(Span<unsigned char>{rnd, sizeof(rnd)});
    const fs::path dir = HelperDir(cat) / fs::PathFromString(prefix + HexStr(Span<const unsigned char>{rnd, sizeof(rnd)}));
    std::error_code ec;
    if (!fs::create_directory(dir, ec) || ec) return {};
    return dir;
}

bool ReadJsonFile(const fs::path& path, UniValue& out)
{
    std::ifstream in(path);
    if (!in) {
        out = UniValue(UniValue::VOBJ);
        return true;
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    if (!out.read(ss.str())) {
        out = UniValue(UniValue::VOBJ);
        return false;
    }
    if (!out.isObject() && !out.isArray()) out = UniValue(UniValue::VOBJ);
    return true;
}

//! True when a JSON store is there but cannot be opened or parsed, so a save
//! would replace what it holds; the safety files and bounty-store.json keep
//! such a file too. A missing file, or anything other than a regular file,
//! reads as an empty object.
bool JsonStoreUnreadable(const fs::path& path, UniValue& out)
{
    std::error_code ec;
    const bool regular{fs::is_regular_file(path, ec)};
    if (ec && ec != std::errc::no_such_file_or_directory) {
        out = UniValue(UniValue::VOBJ);
        return true;
    }
    if (!regular) {
        out = UniValue(UniValue::VOBJ);
        return false;
    }
    std::ifstream in{path};
    if (!in) {
        out = UniValue(UniValue::VOBJ);
        return true;
    }
    // ReadJsonFile reads JSON that is not an object or array (null, 42) as an
    // empty object too; such a file is not an empty store either.
    std::ostringstream ss;
    ss << in.rdbuf();
    if (!out.read(ss.str()) || (!out.isObject() && !out.isArray())) {
        out = UniValue(UniValue::VOBJ);
        return true;
    }
    return false;
}

bool WriteJsonFile(const fs::path& path, const UniValue& obj, std::string& err)
{
    // Write a temp file, check it after close and rename it over path. Writing
    // path in place left a cut-short file when a full disk failed the write
    // (often only the flush at close), and the caller was told it was saved.
    // The next read of that file starts from an empty store.
    fs::create_directories(path.parent_path());
    std::error_code ec;
    const fs::path tmp = fs::PathFromString(fs::PathToString(path) + ".tmp");
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (!out) {
            err = "write " + fs::PathToString(path);
            return false;
        }
        out << obj.write() << "\n";
        out.close();
        if (!out) {
            fs::remove(tmp, ec);
            err = "write " + fs::PathToString(path);
            return false;
        }
    }
    fs::rename(tmp, path, ec);
    if (ec) {
        fs::remove(tmp, ec);
        err = "write " + fs::PathToString(path);
        return false;
    }
    return true;
}

//! Helper dirs whose records.json was there but could not be read when it was
//! loaded; PersistRecords keeps such a file instead of saving over it.
std::mutex g_records_unreadable_mu;
std::set<std::string> g_records_unreadable;

RouterCache& RecordsFor(const ModelCatalog& cat)
{
    static std::mutex mu;
    static std::map<std::string, RouterCache> caches;
    static std::map<std::string, bool> loaded;
    const std::string key = fs::PathToString(HelperDir(cat));
    std::lock_guard<std::mutex> lock(mu);
    RouterCache& cache = caches[key];
    if (!loaded[key]) {
        loaded[key] = true;
        UniValue arr;
        if (JsonStoreUnreadable(HelperDir(cat) / "records.json", arr)) {
            std::lock_guard<std::mutex> unreadable_lock(g_records_unreadable_mu);
            g_records_unreadable.insert(key);
        }
        if (arr.isArray()) {
            const int64_t now = static_cast<int64_t>(std::time(nullptr));
            for (const auto& rec : arr.getValues()) {
                if (!rec.isObject() || !rec.exists("record_id")) continue;
                SignedRecordHint h;
                std::string e;
                if (!Digest48::FromHex(rec["record_id"].get_str(), h.record_id, e)) continue;
                h.kind = rec.exists("kind") ? static_cast<uint8_t>(rec["kind"].getInt<int>()) : 0;
                h.expiry = rec.exists("expiry") ? rec["expiry"].getInt<int64_t>() : 0;
                h.provider_id = rec.exists("provider_id") ? rec["provider_id"].get_str() : "";
                if (rec.exists("payload_hex")) {
                    if (auto bytes = TryParseHex<unsigned char>(rec["payload_hex"].get_str())) h.payload = *bytes;
                }
                if (rec.exists("sig_hex")) {
                    if (auto bytes = TryParseHex<unsigned char>(rec["sig_hex"].get_str())) h.signature = *bytes;
                }
                if (rec.exists("pubkey_hex")) {
                    if (auto bytes = TryParseHex<unsigned char>(rec["pubkey_hex"].get_str())) h.pubkey = *bytes;
                }
                h.signed_ok = rec.exists("signed_ok") && rec["signed_ok"].get_bool();
                cache.Insert(h, now, e);
            }
        }
        cache.MarkSaved();
    }
    return cache;
}

bool PersistRecords(const ModelCatalog& cat, RouterCache& cache)
{
    {
        std::lock_guard<std::mutex> unreadable_lock(g_records_unreadable_mu);
        if (g_records_unreadable.count(fs::PathToString(HelperDir(cat)))) return false;
    }
    UniValue arr(UniValue::VARR);
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    for (const auto& h : cache.All(now)) {
        UniValue o(UniValue::VOBJ);
        o.pushKV("record_id", h.record_id.Hex());
        o.pushKV("kind", h.kind);
        o.pushKV("expiry", h.expiry);
        o.pushKV("provider_id", h.provider_id);
        o.pushKV("payload_hex", HexStr(h.payload));
        if (!h.signature.empty()) o.pushKV("sig_hex", HexStr(h.signature));
        if (!h.pubkey.empty()) o.pushKV("pubkey_hex", HexStr(h.pubkey));
        o.pushKV("signed_ok", h.signed_ok);
        arr.push_back(o);
    }
    std::string err;
    if (!WriteJsonFile(HelperDir(cat) / "records.json", arr, err)) return false;
    cache.MarkSaved();
    return true;
}

/** Peer announces leave records.json to RunModelDaemon, which writes it at most
 *  this often and on stop. Each write is the whole cache. */
constexpr int RECORDS_SAVE_INTERVAL_S{60};

UniValue HintJson(const SignedRecordHint& h)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("record_id", h.record_id.Hex());
    o.pushKV("kind", h.kind);
    o.pushKV("expiry", h.expiry);
    o.pushKV("provider_id", h.provider_id);
    o.pushKV("payload_hex", HexStr(h.payload));
    o.pushKV("signed_ok", h.signed_ok);
    return o;
}

//! doc/modelnet/http.md: /records/get answers with at most 128 KiB of records.
constexpr size_t RECORDS_GET_MAX_BYTES = 128 * 1024;

//! Records for /records/get and /ext/objects/get: each requested ID once, at most
//! max_records records, and no record whose JSON would take the total past
//! max_bytes once one record has been picked. truncated is set when a record
//! was left out for either bound.
std::vector<UniValue> PickRecordsForGet(const RouterCache& cache, const UniValue& want, int64_t now,
                                        size_t max_records, size_t max_bytes, bool& truncated)
{
    std::vector<UniValue> out;
    std::set<Digest48> seen;
    size_t bytes{0};
    truncated = false;
    for (const auto& idv : want.getValues()) {
        Digest48 id;
        std::string e;
        if (!idv.isStr() || !Digest48::FromHex(idv.get_str(), id, e)) continue;
        if (!seen.insert(id).second) continue;
        for (const auto& h : cache.LookupExact(id, now)) {
            if (out.size() >= max_records) {
                truncated = true;
                return out;
            }
            UniValue rec = HintJson(h);
            const size_t size = rec.write().size();
            if (!out.empty() && (bytes >= max_bytes || size > max_bytes - bytes)) {
                truncated = true;
                return out;
            }
            bytes += size;
            out.push_back(std::move(rec));
        }
    }
    return out;
}

NegativeResolveCache& NegCache()
{
    static NegativeResolveCache c;
    return c;
}

//! Serializes identity, rule, community and mirror store mutations.
static std::mutex g_helper_store_mu;

bool LoadOrCreateResearchIdentity(const fs::path& dir, std::vector<unsigned char>& pk, std::vector<unsigned char>& sk,
                                  Digest48& id, std::string& err)
{
    const fs::path path = dir / "research_identity.json";
    // Only a missing file gets a new key. A file that is there but cannot be
    // read or parsed still holds the key this node signed its records with;
    // writing a new one over it would lose that key for good.
    std::error_code ec;
    const auto st = std::filesystem::status(path, ec);
    const bool present = ec ? ec != std::errc::no_such_file_or_directory : fs::exists(st);
    if (present) {
        UniValue store;
        std::optional<std::vector<unsigned char>> pkb, skb;
        if (ReadJsonFile(path, store) && store["pk_hex"].isStr() && store["sk_hex"].isStr()) {
            pkb = TryParseHex<unsigned char>(store["pk_hex"].get_str());
            skb = TryParseHex<unsigned char>(store["sk_hex"].get_str());
        }
        if (!pkb || !skb) {
            err = "research identity unreadable";
            return false;
        }
        pk = *pkb;
        sk = *skb;
        id = ResearchIdentityId(pk);
        return true;
    }
    if (!GenerateMlDsa44(pk, sk, err)) return false;
    id = ResearchIdentityId(pk);
    UniValue store(UniValue::VOBJ);
    store.pushKV("pk_hex", HexStr(pk));
    store.pushKV("sk_hex", HexStr(sk));
    store.pushKV("id", id.Hex());
    return WriteJsonFile(path, store, err);
}

fs::path PublisherSecretPath(const fs::path& dir, const std::string& hexid)
{
    return dir / "tls" / fs::PathFromString("identity-" + hexid.substr(0, 16) + ".sk");
}

/** Write an identity's secret key through a temp file and check it, before the
 *  identity is listed: a key that a full disk cut short could not sign. */
bool WritePublisherSecret(const fs::path& skpath, const std::vector<unsigned char>& sk, std::string& err)
{
    fs::create_directories(skpath.parent_path());
    const fs::path tmp = fs::PathFromString(fs::PathToString(skpath) + ".tmp");
    std::error_code ec;
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        if (out) {
            out.write(reinterpret_cast<const char*>(sk.data()), static_cast<std::streamsize>(sk.size()));
            out.close();
        }
        if (!out) {
            fs::remove(tmp, ec);
            err = "identity secret write";
            return false;
        }
    }
    fs::rename(tmp, skpath, ec);
    if (ec) {
        fs::remove(tmp, ec);
        err = "identity secret write";
        return false;
    }
    return true;
}

bool WritePublisherIdentityFiles(const fs::path& dir, const std::vector<unsigned char>& pk,
                                  const std::vector<unsigned char>& sk, const std::string& label,
                                  Digest48& publisher_id, std::string& err)
{
    publisher_id = PublisherId(pk);
    UniValue store;
    if (JsonStoreUnreadable(dir / "identities.json", store)) {
        err = "identities.json cannot be read; it is kept and not replaced";
        return false;
    }
    if (!WritePublisherSecret(PublisherSecretPath(dir, publisher_id.Hex()), sk, err)) return false;
    UniValue arr = store.exists("identities") ? store["identities"] : UniValue(UniValue::VARR);
    // EnsureDefaultPublisherIdentity also gets here to write a missing or
    // unusable key file again; the identity is then listed already.
    for (const auto& listed : arr.getValues()) {
        if (listed.exists("id") && listed["id"].isStr() && listed["id"].get_str() == publisher_id.Hex()) return true;
    }
    UniValue id(UniValue::VOBJ);
    id.pushKV("id", publisher_id.Hex());
    id.pushKV("label", label);
    id.pushKV("pubkey_hex", HexStr(pk));
    id.pushKV("class", "RESEARCH_PUBLISHER");
    id.pushKV("trusted", false);
    arr.push_back(id);
    store.pushKV("identities", arr);
    return WriteJsonFile(dir / "identities.json", store, err);
}

bool LoadPublisherSecret(const fs::path& dir, const std::string& hexid, std::vector<unsigned char>& sk)
{
    std::ifstream skf(fs::PathToString(PublisherSecretPath(dir, hexid)), std::ios::binary);
    if (!skf) return false;
    sk.assign((std::istreambuf_iterator<char>(skf)), std::istreambuf_iterator<char>());
    // A key file that is not a whole ML-DSA-44 secret key cannot sign.
    return sk.size() == MLDSA44_SK;
}

bool EnsureDefaultPublisherIdentity(const fs::path& dir, std::vector<unsigned char>& pk,
                                       std::vector<unsigned char>& sk, Digest48& publisher_id, std::string& err)
{
    std::lock_guard<std::mutex> store_lock(g_helper_store_mu);
    UniValue store;
    if (JsonStoreUnreadable(dir / "identities.json", store)) {
        err = "identities.json cannot be read; it is kept and not replaced";
        return false;
    }
    if (store.exists("identities") && store["identities"].isArray() && !store["identities"].getValues().empty()) {
        const UniValue& idj = store["identities"].getValues().front();
        if (idj.exists("pubkey_hex") && idj.exists("id")) {
            pk = ParseHex(idj["pubkey_hex"].get_str());
            const std::string hexid = idj["id"].get_str();
            if (LoadPublisherSecret(dir, hexid, sk) && pk.size() == MLDSA44_PK) {
                publisher_id = PublisherId(pk);
                return true;
            }
        }
    }
    Digest48 research_id;
    if (!LoadOrCreateResearchIdentity(dir, pk, sk, research_id, err)) return false;
    if (pk.size() != MLDSA44_PK) {
        err = "identity size";
        return false;
    }
    return WritePublisherIdentityFiles(dir, pk, sk, "local publisher", publisher_id, err);
}

// Takes g_search_mu; the caller does not hold it.
uint64_t SearchSequenceFloor(const Digest48& model_id, const Digest48& signer);

bool SignSearchRecordWithDefaultIdentity(const fs::path& dir, ModelSearchRecord& rec, std::string& err)
{
    std::vector<unsigned char> pk, sk;
    Digest48 publisher_id;
    if (!EnsureDefaultPublisherIdentity(dir, pk, sk, publisher_id, err)) return false;
    // A record this key published before and that expired set a floor; one
    // published again starts above it, or the index refuses it as a rollback.
    const uint64_t floor = SearchSequenceFloor(rec.model_id, ResearchIdentityId(pk));
    if (floor > 0 && floor < static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
        rec.metadata_sequence = std::max(rec.metadata_sequence, floor + 1);
    }
    rec.pubkey = pk;
    if (rec.publisher_display_name.empty()) rec.publisher_display_name = "local publisher";
    if (!SignSearchRecord(rec, Span<const unsigned char>{sk.data(), sk.size()}, err)) {
        rec.pubkey.clear();
        return false;
    }
    rec.signed_ok = true;
    return true;
}

std::string InferQuantizationFromLabel(const std::string& label)
{
    const std::string lower = ToLower(label);
    static const std::pair<const char*, const char*> toks[] = {
        {"iq4_xs", "IQ4_XS"}, {"iq4_nl", "IQ4_NL"}, {"iq3_xxs", "IQ3_XXS"}, {"iq2_xxs", "IQ2_XXS"},
        {"q4_k_m", "Q4_K_M"}, {"q5_k_m", "Q5_K_M"}, {"q3_k_m", "Q3_K_M"}, {"q4_k_s", "Q4_K_S"},
        {"q5_k_s", "Q5_K_S"}, {"q6_k", "Q6_K"}, {"q2_k", "Q2_K"}, {"q8_0", "Q8_0"},
        {"q5_0", "Q5_0"}, {"q4_0", "Q4_0"}, {"bf16", "BF16"}, {"fp8", "FP8"},
        {"f16", "F16"}, {"f32", "F32"},
    };
    for (const auto& t : toks) {
        if (lower.find(t.first) != std::string::npos) return t.second;
    }
    return {};
}

std::string InferFamilyFromLabel(const std::string& label)
{
    const std::string lower = ToLower(label);
    static const char* fams[] = {"qwen3", "qwen2", "qwen", "glm", "llama", "mistral", "gemma",
                                  "phi", "deepseek", "granite"};
    for (const char* f : fams) {
        if (lower.find(f) != std::string::npos) return f;
    }
    return {};
}

/** Mark a record this node has signed for its own model or bounty. The search
 *  index keeps local records out of the cap and the publisher quota it applies
 *  to records from peers; the mark is kept when the index is saved. */
void MarkOwnSearchRecord(ModelSearchRecord& rec)
{
    if (!rec.sig.empty()) rec.local_catalog = true;
}

ModelSearchRecord DraftSearchFromCatalog(const CatalogEntry& e)
{
    ModelSearchRecord rec;
    rec.model_id = e.model_id;
    rec.artifact_id = e.artifact_id;
    rec.canonical_name = e.label;
    rec.display_name = e.label;
    rec.record_version = 2;
    rec.release_state = "PUBLIC";
    uint64_t bytes = 0;
    bool saw_gguf = false, saw_st = false, saw_exl3_ext = false;
    for (const auto& f : e.core.files) {
        bytes += f.size;
        const auto lower = ToLower(f.path);
        if (lower.ends_with(".gguf")) saw_gguf = true;
        if (lower.ends_with(".safetensors") || lower.ends_with(".exl3")) saw_st = true;
        if (lower.ends_with(".exl3")) saw_exl3_ext = true;
    }
    rec.size_bytes = bytes;
    rec.file_count = static_cast<int>(e.core.files.size());
    if (e.weight_format == "exl3" || e.weight_format == "gguf" || e.weight_format == "safetensors") {
        rec.format = e.weight_format;
    } else if (saw_exl3_ext && !saw_gguf) {
        rec.format = "exl3";
    } else if (saw_gguf && !saw_st) {
        rec.format = "gguf";
    } else if (saw_st) {
        rec.format = "safetensors";
    }
    rec.quantization = InferQuantizationFromLabel(e.label);
    if (rec.format == "exl3" && rec.quantization.empty()) {
        rec.quantization = "EXL3";
    }
    rec.family = InferFamilyFromLabel(e.label);
    rec.architecture = rec.family;
    if (!rec.format.empty()) rec.tags.push_back(rec.format);
    if (!rec.family.empty()) rec.tags.push_back(rec.family);
    if (!rec.quantization.empty()) rec.tags.push_back(rec.quantization);
    rec.short_description = "Imported locally as " + e.label +
                            (rec.format.empty() ? std::string() : " (" + rec.format + ").");
    return rec;
}

/** Longest a record announced by a peer holds a record cache slot. */
constexpr int64_t PEER_RECORD_MAX_HOLD_S{7 * DAY_SECONDS};

bool AcceptSignedAnnounce(const UniValue& body, int64_t now, SignedRecordHint& h, std::string& err)
{
    if (!body.exists("kind") || !body.exists("payload_hex") || !body.exists("sig_hex") || !body.exists("pubkey_hex")) {
        err = "unsigned announce rejected";
        return false;
    }
    h.kind = static_cast<uint8_t>(body["kind"].getInt<int>());
    const auto payload = TryParseHex<unsigned char>(body["payload_hex"].get_str());
    const auto sig = TryParseHex<unsigned char>(body["sig_hex"].get_str());
    const auto pk = TryParseHex<unsigned char>(body["pubkey_hex"].get_str());
    if (!payload || !sig || !pk) {
        err = "announce hex";
        return false;
    }
    UniValue decoded;
    Digest48 rid;
    if (!VerifyTypedRecord(h.kind, *payload, *sig, *pk, now, decoded, rid, err)) return false;
    if (body.exists("record_id")) {
        Digest48 claimed;
        if (!Digest48::FromHex(body["record_id"].get_str(), claimed, err) || claimed != rid) {
            err = "record_id does not match typed object";
            return false;
        }
    }
    h.record_id = rid;
    h.payload = *payload;
    h.signature = *sig;
    h.pubkey = *pk;
    h.signed_ok = true;
    h.expiry = decoded.exists("expires_at") ? decoded["expires_at"].getInt<int64_t>() : 0;
    if (h.expiry == 0) h.expiry = now + 86400;
    // The signer picks expires_at, so without a ceiling a peer's record could
    // hold its slot for decades. The signed payload is kept unchanged.
    h.expiry = std::min(h.expiry, now + PEER_RECORD_MAX_HOLD_S);
    h.provider_id = decoded.exists("signer_id") ? decoded["signer_id"].get_str() : ProviderId(*pk).Hex();
    return true;
}

uint8_t RecordKindForResourceKind(uint8_t resource_kind)
{
    switch (resource_kind) {
    case static_cast<uint8_t>(ResourceKind::COLLECTION): return RECORD_COLLECTION;
    case static_cast<uint8_t>(ResourceKind::IDENTITY): return RECORD_IDENTITY_CARD;
    case static_cast<uint8_t>(ResourceKind::POLICY_BUNDLE): return RECORD_POLICY_BUNDLE;
    case static_cast<uint8_t>(ResourceKind::CIRCLE): return RECORD_PRESERVATION_CIRCLE;
    case static_cast<uint8_t>(ResourceKind::ALIAS): return RECORD_ALIAS;
    case static_cast<uint8_t>(ResourceKind::PROVIDER): return RECORD_IDENTITY_CARD;
    default: return 0;
    }
}

bool KindFromJson(const UniValue& v, uint8_t& kind, std::string& err)
{
    if (v.isNum()) {
        ResourceKind k;
        if (!ResourceKindFromInt(v.getInt<int>(), k)) {
            err = "unknown kind";
            return false;
        }
        kind = static_cast<uint8_t>(k);
        return true;
    }
    if (v.isStr()) {
        for (int i = 0; i <= 8; ++i) {
            ResourceKind k;
            if (ResourceKindFromInt(i, k) && v.get_str() == ResourceKindName(k)) {
                kind = static_cast<uint8_t>(k);
                return true;
            }
        }
        err = "unknown kind";
        return false;
    }
    err = "kind must be int or name";
    return false;
}

// peer_visible is set for a remote peer: only the models POST /availability
// would list are matched, listed or counted.
UniValue TypedResolveJson(ModelCatalog& cat, uint8_t kind, std::string digest,
                          const std::function<bool(const UniValue&)>& peer_visible = {})
{
    digest = ToLower(digest);
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    UniValue ids(UniValue::VARR);
    UniValue record_ids(UniValue::VARR);
    UniValue listed;
    cat.List(listed);
    if (peer_visible) {
        UniValue visible(UniValue::VARR);
        if (listed.exists("models")) {
            for (const auto& m : listed["models"].getValues()) {
                if (peer_visible(m)) visible.push_back(m);
            }
        }
        UniValue filtered(UniValue::VOBJ);
        filtered.pushKV("models", visible);
        filtered.pushKV("local_count", static_cast<int>(visible.size()));
        listed = std::move(filtered);
    }
    if (!digest.empty() && listed.exists("models")) {
        for (const auto& m : listed["models"].getValues()) {
            if (kind == static_cast<uint8_t>(ResourceKind::ARTIFACT)) {
                if (m.exists("artifact_id") && m["artifact_id"].get_str() == digest) {
                    ids.push_back(m["artifact_id"].get_str());
                }
            } else if (kind == static_cast<uint8_t>(ResourceKind::MODEL)) {
                if (m.exists("model_id") && m["model_id"].get_str() == digest) {
                    ids.push_back(m["model_id"].get_str());
                }
            }
        }
    }
    Digest48 want;
    std::string derr;
    if (!digest.empty() && Digest48::FromHex(digest, want, derr)) {
        std::lock_guard<std::mutex> lock(g_ext_mu);
        const uint8_t rec_kind = RecordKindForResourceKind(kind);
        if (rec_kind != 0) {
            for (const auto& h : RecordsFor(cat).LookupExactKind(want, rec_kind, now)) {
                if (!h.signed_ok) continue;
                record_ids.push_back(h.record_id.Hex());
            }
        }
    }
    ResolveQueryPlan plan;
    PlanRouterQueries(cat.Peers(),
                       cat.Peers().size() >= 2 ? std::vector<std::string>{cat.Peers().back()} : std::vector<std::string>{},
                       plan);
    const bool incomplete_hit = ids.empty() && record_ids.empty();
    if (incomplete_hit && !digest.empty() && Digest48::FromHex(digest, want, derr)) {
        std::lock_guard<std::mutex> lock(g_ext_mu);
        NegCache().RememberIncomplete(kind, want, now);
    }
    UniValue ores(UniValue::VOBJ);
    ores.pushKV("schema_version", 2);
    ores.pushKV("coverage", "incomplete");
    ores.pushKV("does_not_exist", false);
    ores.pushKV("kind", kind);
    ores.pushKV("digest", digest);
    ores.pushKV("observation_time", now);
    ores.pushKV("ids", ids);
    ores.pushKV("record_ids", record_ids);
    ores.pushKV("local_count", listed.exists("local_count") ? listed["local_count"] : 0);
    ores.pushKV("remote_count", 0);
    if (digest.empty() && listed.exists("models")) ores.pushKV("models", listed["models"]);
    ores.pushKV("max_routers", MAX_ROUTER_CONTACTS);
    ores.pushKV("max_concurrent_queries", plan.max_concurrent);
    ores.pushKV("router_contacts", static_cast<int>(plan.contacts.size()));
    ores.pushKV("reserved_independent", plan.reserved_independent);
    if (!digest.empty() && Digest48::FromHex(digest, want, derr)) {
        std::lock_guard<std::mutex> lock(g_ext_mu);
        ores.pushKV("negative_cached", NegCache().HasIncomplete(kind, want, now));
    }
    return ores;
}

Digest48 CommunityLocalId(const std::string& hex)
{
    Digest48 mid;
    std::string e;
    if (Digest48::FromHex(hex, mid, e)) return mid;
    return DomainHash("BTX/LocalCommunity/v1", Span<const unsigned char>{
                         reinterpret_cast<const unsigned char*>(hex.data()), hex.size()});
}

void RememberStoppedPreservation(UniValue& store, const std::string& id)
{
    UniValue stopped = store.exists("stopped_preservation") ? store["stopped_preservation"] : UniValue(UniValue::VARR);
    bool have = false;
    for (const auto& x : stopped.getValues()) {
        if (x.isStr() && x.get_str() == id) have = true;
    }
    if (!have) stopped.push_back(id);
    store.pushKV("stopped_preservation", stopped);
}

bool IssueAndStoreRecord(ModelCatalog& cat, uint8_t kind, const UniValue& extra, int64_t ttl_s, SignedRecordHint& h, std::string& err)
{
    std::vector<unsigned char> pk, sk;
    Digest48 signer;
    if (!LoadOrCreateResearchIdentity(HelperDir(cat), pk, sk, signer, err)) return false;
    UniValue body(UniValue::VOBJ);
    const uint8_t role = (kind == RECORD_FREE_GRANT || kind == RECORD_SERVICE_RECEIPT) ? 0 : 1;
    FillRecordCommon(body, role, signer, static_cast<int64_t>(std::time(nullptr)), ttl_s);
    if (extra.isObject()) {
        for (const auto& k : extra.getKeys()) body.pushKV(k, extra[k]);
    }
    std::vector<unsigned char> payload, sig;
    Digest48 rid;
    if (!SignTypedRecord(kind, body, sk, payload, sig, rid, err)) return false;
    h = {};
    h.kind = kind;
    h.record_id = rid;
    h.payload = std::move(payload);
    h.signature = std::move(sig);
    h.pubkey = pk;
    h.signed_ok = true;
    h.expiry = body["expires_at"].getInt<int64_t>();
    h.provider_id = signer.Hex();
    std::lock_guard<std::mutex> lock(g_ext_mu);
    if (!RecordsFor(cat).Insert(h, static_cast<int64_t>(std::time(nullptr)), err)) return false;
    PersistRecords(cat, RecordsFor(cat));
    return true;
}

bool JsonBody(const NativeRequest& req, size_t cap, UniValue& body, NativeResponse& resp)
{
    if (req.body.size() > cap) {
        resp.status = 400;
        resp.body = JsonError("TOO_LARGE", "request exceeds bound");
        return false;
    }
    if (req.body.empty()) {
        body = UniValue(UniValue::VOBJ);
        return true;
    }
    if (!body.read(req.body) || !body.isObject()) {
        resp.status = 400;
        resp.body = JsonError("BAD_JSON", "object body required");
        return false;
    }
    return true;
}

int ListenTcp(const std::string& bind, std::string& err)
{
    std::string host;
    uint16_t port = 0;
    if (!SplitHostPort(bind, host, port)) {
        err = "invalid -modelbind";
        return -1;
    }
    const bool v6 = host.find(':') != std::string::npos;
    const int fd = ::socket(v6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        err = "socket";
        return -1;
    }
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (v6) {
        int v6only = 1;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_port = htons(port);
        if (host == "::" || host == "::0") {
            addr.sin6_addr = in6addr_any;
        } else if (inet_pton(AF_INET6, host.c_str(), &addr.sin6_addr) != 1) {
            err = "bind host";
            close(fd);
            return -1;
        }
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || listen(fd, 16) != 0) {
            err = "bind/listen failed";
            close(fd);
            return -1;
        }
    } else {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        if (host == "0.0.0.0") {
            addr.sin_addr.s_addr = INADDR_ANY;
        } else if (inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
            err = "bind host";
            close(fd);
            return -1;
        }
        if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || listen(fd, 16) != 0) {
            err = "bind/listen failed";
            close(fd);
            return -1;
        }
    }
    SetListenOpts(fd);
    return fd;
}

int ListenUnix(fs::path& path, std::string& err)
{
#ifdef _WIN32
    (void)path;
    err = "helper Unix RPC is not supported on this platform";
    return -1;
#else
    const fs::path requested = path;
    path = UnixRpcListenPath(requested);
    std::string p = fs::PathToString(path);
    if (path != requested) {
        LogPrintf("btx-modeld: unix RPC path %s is not a private sun_path; listening at %s\n",
                  fs::PathToString(requested), p);
    }
    if (LooksLikeTmpFallbackSock(path) || StickyWorldWritableDir(path.parent_path())) {
        err = "refusing helper socket in a world-writable directory";
        return -1;
    }
    const fs::path parent = path.parent_path();
    const std::string parent_s = fs::PathToString(parent);
    try {
        if (!parent_s.empty()) fs::create_directories(parent);
    } catch (const fs::filesystem_error&) {
        err = "unix dir mode";
        return -1;
    }
    if (parent_s.empty() || ::chmod(parent_s.c_str(), 0700) != 0) {
        err = "unix dir mode";
        return -1;
    }
    struct stat pst {};
    if (::lstat(parent_s.c_str(), &pst) != 0 || !S_ISDIR(pst.st_mode) || (pst.st_mode & 0777) != 0700 ||
        pst.st_uid != static_cast<uid_t>(::getuid())) {
        err = "unix dir not private";
        return -1;
    }
    ::unlink(p.c_str());
    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        err = std::string("unix socket: ") + std::strerror(errno);
        return -1;
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (p.size() >= sizeof(addr.sun_path)) {
        err = "unix path too long";
        close(fd);
        return -1;
    }
    std::strncpy(addr.sun_path, p.c_str(), sizeof(addr.sun_path) - 1);
    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        err = "unix bind/listen failed";
        close(fd);
        return -1;
    }
    // fchmod() on a bound AF_UNIX socket does not reach the path: Linux
    // returns 0 and leaves the mode unchanged, macOS returns EINVAL. Set the
    // mode on the path; the 0700 parent stays the access check.
    if (::chmod(p.c_str(), 0600) != 0 || listen(fd, 16) != 0) {
        err = "unix socket mode";
        close(fd);
        ::unlink(p.c_str());
        return -1;
    }
    return fd;
#endif
}

std::string RecvUntil(int fd, size_t cap, std::atomic<bool>* stop, int timeout_ms = PQ1_IDLE_MS)
{
    std::string out;
    char buf[4096];
    while (out.size() < cap) {
        if (stop && stop->load()) break;
        std::string werr;
        if (!WaitFd(fd, false, timeout_ms, stop, werr)) break;
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) {
            if (n < 0 && errno == EAGAIN) continue;
            break;
        }
        // Look at the new bytes only, so a long reply is read in linear time.
        const size_t had = out.size();
        out.append(buf, static_cast<size_t>(n));
        if (out.find('\n', had) != std::string::npos) break;
        if (out.find("\r\n\r\n", had >= 3 ? had - 3 : 0) != std::string::npos) break;
    }
    return out;
}

bool ParseHttpResponse(const std::string& raw, NativeResponse& resp, std::string& err)
{
    const auto pos = raw.find("\r\n\r\n");
    if (pos == std::string::npos) {
        err = "truncated http";
        return false;
    }
    resp.headers.clear();
    std::istringstream hs(raw.substr(0, pos));
    std::string version;
    hs >> version >> resp.status;
    std::string line;
    std::getline(hs, line);
    while (std::getline(hs, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        const auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        auto key = TrimCopy(line.substr(0, colon));
        auto val = TrimCopy(line.substr(colon + 1));
        if (ToLower(key) == "content-type") resp.content_type = val;
        resp.headers.emplace_back(std::move(key), std::move(val));
    }
    resp.body = raw.substr(pos + 4);
    resp.raw.assign(resp.body.begin(), resp.body.end());
    resp.binary = resp.content_type.find("octet-stream") != std::string::npos;
    auto cl = raw.find("Content-Length:");
    if (cl == std::string::npos) cl = raw.find("content-length:");
    if (cl != std::string::npos && cl < pos) {
        const size_t want = std::strtoul(raw.c_str() + cl + 15, nullptr, 10);
        if (resp.body.size() < want) {
            err = "truncated http";
            return false;
        }
        if (resp.body.size() > want) resp.body.resize(want);
    }
    return true;
}

// Seconds a peer asked us to wait with Retry-After on a 429, clamped to [1, 30].
// The serving side always sends one with its RESOURCE_GOVERNOR and grant-rate
// 429s; without honouring it, an upload limit on the host made every fetch fail.
int RetryAfterSeconds(const NativeResponse& resp)
{
    for (const auto& [k, v] : resp.headers) {
        if (ToLower(k) == "retry-after") {
            const long secs = std::strtol(v.c_str(), nullptr, 10);
            return static_cast<int>(std::clamp<long>(secs, 1, 30));
        }
    }
    return 1;
}

// Sleep for a throttle, waking early (false) if the job is cancelled.
bool SleepThrottled(int seconds, std::atomic<bool>* stop)
{
    for (int i = 0; i < seconds * 10; ++i) {
        if (stop && stop->load()) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    return !(stop && stop->load());
}

struct Pq1Session {
    Pq1Context* pq{nullptr};
    SSL* ssl{nullptr};
    int fd{-1};
    uint64_t transferred{0};
    std::string host;
    uint16_t port{0};
    fs::path pinfile;
    std::atomic<bool>* stop{nullptr};
    int handshake_ms{PQ1_HANDSHAKE_MS};
    int io_ms{PQ1_IDLE_MS};
    bool outbound_held{false};
    /** Operator addmodelnode of 127.0.0.1/::1 (howto loopback seeder). PEX extras stay blocked. */
    bool allow_loopback{false};
    /** A -modelpeer / addmodelnode endpoint. Like -addnode, -onlynet does not limit it. */
    bool operator_named{false};
    std::string transport_pin;
    std::vector<std::pair<std::string, std::string>> piece_headers;
    /** Automatic retrieval keeps this authority across every pooled/reopened transport. */
    std::function<bool(const std::string&, uint16_t, const std::string&, std::string&)> authorize_peer;
    std::string required_network;
    bool network_verified{false};
    bool checking_network{false};

    ~Pq1Session() { Close(); }

    void CloseTransport()
    {
        if (ssl) {
            SSL_shutdown(ssl);
            SSL_free(ssl);
            ssl = nullptr;
        }
        if (fd >= 0) {
            close(fd);
            fd = -1;
        }
        transferred = 0;
        network_verified = false;
    }

    void Close()
    {
        transport_pin.clear();
        CloseTransport();
        if (outbound_held) {
            GlobalConnLimits().ReleaseOutbound();
            outbound_held = false;
        }
    }

    bool Connect(Pq1Context& ctx, const std::string& h, uint16_t p, std::string& err)
    {
        Close();
        pq = &ctx;
        host = h;
        port = p;
        if (authorize_peer && !authorize_peer(host, port, {}, err)) return false;
        if (!ctx.Ready()) {
            err = "PQ1 not ready";
            return false;
        }
        if (!GlobalConnLimits().TryOutbound()) {
            err = "outbound connection ceiling";
            return false;
        }
        outbound_held = true;
        Proxy proxy;
        std::optional<CNetAddr> numeric;
        const ModelDialRoute route{RouteModelDial(host, /*manual=*/operator_named, proxy, numeric, err)};
        if (route == ModelDialRoute::REFUSED) {
            Close();
            return false;
        }
        if (route == ModelDialRoute::PROXY) {
            // Only names and routable addresses get a proxy; local and private ones are dialed below.
            if (IsForbiddenControlPort(port)) {
                err = "non-public dial target";
                Close();
                return false;
            }
            fd = ConnectModelThroughProxy(proxy, host, port, err);
            if (fd < 0) {
                Close();
                return false;
            }
            SetPq1SocketOpts(fd, true);
            std::string try_err;
            const std::string pin_key{numeric ? CService{*numeric, port}.ToStringAddrPort() : host + ":" + std::to_string(port)};
            const HandshakeResult result{Handshake(ctx, pin_key, err, try_err)};
            if (result == HandshakeResult::OK) return true;
            if (result == HandshakeResult::NEXT) err = try_err;
            Close();
            return false;
        }
        addrinfo hints{};
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_family = AF_UNSPEC;
        addrinfo* res = nullptr;
        if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0 || !res) {
            err = "resolve failed";
            Close();
            return false;
        }
        struct Candidate {
            int family{AF_UNSPEC};
            int socktype{0};
            int protocol{0};
            sockaddr_storage ss{};
            socklen_t len{0};
            int pref{3};
        };
        std::vector<Candidate> cands;
        for (addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
            if (!ai->ai_addr) continue;
            if (ai->ai_family != AF_INET && ai->ai_family != AF_INET6) continue;
            if (ai->ai_addrlen == 0 || ai->ai_addrlen > sizeof(sockaddr_storage)) continue;
            Candidate c;
            c.family = ai->ai_family;
            c.socktype = ai->ai_socktype;
            c.protocol = ai->ai_protocol;
            c.len = ai->ai_addrlen;
            std::memcpy(&c.ss, ai->ai_addr, ai->ai_addrlen);
            c.pref = AddrConnectPreference(ai->ai_addr);
            cands.push_back(c);
        }
        freeaddrinfo(res);
        if (cands.empty()) {
            err = "resolve failed";
            Close();
            return false;
        }
        std::stable_sort(cands.begin(), cands.end(), [](const Candidate& a, const Candidate& b) {
            return a.pref < b.pref;
        });

        std::string last_try_err = "connect failed";
        for (const auto& c : cands) {
            if (stop && stop->load()) {
                err = "stopped";
                Close();
                return false;
            }
            CService resolved;
            if (!resolved.SetSockAddr(reinterpret_cast<const sockaddr*>(&c.ss), c.len) ||
                IsForbiddenControlPort(resolved.GetPort())) {
                last_try_err = "non-public dial target";
                continue;
            }
            if (!operator_named && !g_reachable_nets.Contains(ModelOnlynetNetwork(resolved))) {
                last_try_err = "network not reachable (-onlynet)";
                continue;
            }
            if (IsForbiddenOutboundDialAddr(resolved)) {
                if (!(allow_loopback && resolved.IsLocal() && !resolved.IsBindAny())) {
                    last_try_err = "non-public dial target";
                    continue;
                }
            }
            CloseTransport();
            fd = ::socket(c.family, c.socktype, c.protocol);
            if (fd < 0) {
                last_try_err = "socket";
                continue;
            }
            SetPq1SocketOpts(fd, true);
            const int cr = connect(fd, reinterpret_cast<const sockaddr*>(&c.ss), c.len);
            if (cr != 0 && errno != EINPROGRESS) {
                last_try_err = "connect failed";
                continue;
            }
            std::string werr;
            if (!WaitFd(fd, true, handshake_ms, stop, werr)) {
                last_try_err = werr.empty() ? "connect failed" : werr;
                continue;
            }
            int soerr = 0;
            socklen_t slen = sizeof(soerr);
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen);
            if (soerr != 0) {
                last_try_err = "connect failed";
                continue;
            }
            const HandshakeResult result{Handshake(ctx, resolved.ToStringAddrPort(), err, last_try_err)};
            if (result == HandshakeResult::OK) return true;
            if (result == HandshakeResult::FAIL) {
                Close();
                return false;
            }
        }
        err = last_try_err;
        Close();
        return false;
    }

    enum class HandshakeResult { OK, NEXT, FAIL };

    /** Strict PQ1 over the connected fd, then the peer pin (TOFU under pin_key). NEXT: try the next address. */
    HandshakeResult Handshake(Pq1Context& ctx, const std::string& pin_key, std::string& err, std::string& try_err)
    {
        ssl = SSL_new(static_cast<SSL_CTX*>(ctx.SslCtx()));
        if (!ssl) {
            err = "SSL_new";
            return HandshakeResult::FAIL;
        }
        SSL_set_fd(ssl, fd);
        SSL_set_connect_state(ssl);
        std::string herr;
        if (!SslHandshake(ssl, fd, /*accept=*/false, handshake_ms, stop, herr)) {
            try_err = herr.empty() ? "PQ1 handshake failed" : herr;
            return HandshakeResult::NEXT;
        }
        NegotiatedPq1 n;
        InspectNegotiated(ssl, n);
        if (!IsStrictPq1(n)) {
            try_err = "negotiated parameters are not strict PQ1";
            return HandshakeResult::NEXT;
        }
        Digest48 pin;
        std::string pinerr;
        if (!ExtractPeerTransportPin(ssl, pin, pinerr)) {
            try_err = pinerr.empty() ? "no peer certificate" : pinerr;
            return HandshakeResult::NEXT;
        }
        if (!ctx.AuthorizeSession(ssl, pin_key, err)) return HandshakeResult::FAIL;
        if (authorize_peer && !authorize_peer(host, port, pin.Hex(), err)) return HandshakeResult::FAIL;
        if (!ctx.EnrolledRuntime() && !pinfile.empty() && !CheckOrStorePin(pinfile, pin_key, pin, pinerr)) {
            err = pinerr.empty() ? "peer cert pin mismatch (TOFU)" : pinerr;
            return HandshakeResult::FAIL;
        }
        transport_pin = pin.Hex();
        return HandshakeResult::OK;
    }

    bool Ensure(std::string& err)
    {
        if (ssl && transferred >= PQ1_RECONNECT_BYTES) Close();
        if (!ssl) {
            if (!pq) {
                err = "PQ1 session has no context";
                return false;
            }
            if (!Connect(*pq, host, port, err)) return false;
        }
        if (authorize_peer && !authorize_peer(host, port, transport_pin, err)) {
            Close();
            return false;
        }
        if (!required_network.empty() && !network_verified && !checking_network) {
            // Request calls Ensure too. Only this bounded availability request
            // may run before the new transport has proved its chain namespace.
            checking_network = true;
            NativeRequest check;
            NativeResponse response;
            check.method = "POST";
            check.path = std::string(MODEL_HTTP_ROOT) + "availability";
            check.body = "{}";
            const bool received = Request(check, response, err);
            checking_network = false;
            UniValue body;
            if (!received || response.status != 200 || !body.read(response.body) ||
                !NativeAvailabilityMatchesNetwork(body, required_network) || !ssl) {
                if (err.empty()) err = "automatic retrieval requires a same-chain PQ1 session";
                Close();
                return false;
            }
            network_verified = true;
        }
        return true;
    }

    bool Request(const NativeRequest& req, NativeResponse& resp, std::string& err)
    {
        if (!Ensure(err)) return false;
        std::string wire = req.method + " " + req.path + " HTTP/1.1\r\nHost: " + host + "\r\n";
        for (const auto& h : req.headers) {
            if (!h.first.empty()) wire += h.first + ": " + h.second + "\r\n";
        }
        wire += "Content-Length: " + std::to_string(req.body.size()) + "\r\nConnection: keep-alive\r\n\r\n";
        wire += req.body;
        const bool piece_http = req.path.find("/pieces/") != std::string::npos;
        const bool file_stream_get = IsFullFileStreamGet(req.method, req.path);
        const int wto = (piece_http || file_stream_get) ? PQ1_TRANSFER_MS : io_ms;
        if (!SslWriteAll(ssl, fd, wire, wto, stop, err)) {
            if (err.empty()) err = "write failed";
            Close();
            return false;
        }
        const size_t cap = NativeReplyReadCap(req);
        std::string rerr;
        const std::string raw = SslReadHttp(ssl, fd, cap, wto, stop, &rerr);
        if (file_stream_get) {
            uint64_t clen = 0;
            if (!FullFileStreamAcceptContentLength(raw, clen, err)) {
                if (err == "truncated http" && !rerr.empty()) err = rerr;
                Close();
                return false;
            }
        }
        if (!ParseHttpResponse(raw, resp, err)) {
            if (err.empty() || err == "truncated http") {
                if (!rerr.empty()) err = rerr;
            }
            Close();
            return false;
        }
        transferred += raw.size();
        for (const auto& h : resp.headers) {
            if (ToLower(h.first) == "connection" && ToLower(h.second).find("close") != std::string::npos) {
                CloseTransport();
                break;
            }
        }
        return true;
    }

    /**
     * GET a whole file without holding it until PQ1_TRANSFER_MS. `on_body` sees
     * each slice; complete pieces the caller stores stay kept if this returns
     * with fell_back set. A false `on_body` with an empty error is a fallback,
     * not a hard failure. The transport is closed on fallback so piece GETs
     * open a fresh connection.
     */
    bool ReadFileStream(const NativeRequest& req, uint64_t expected_size,
                        const std::function<bool(Span<const unsigned char>, std::string&)>& on_body,
                        int& http_status, bool& fell_back, std::string& err)
    {
        fell_back = false;
        http_status = 0;
        if (!Ensure(err)) return false;
        std::string wire = req.method + " " + req.path + " HTTP/1.1\r\nHost: " + host + "\r\n";
        for (const auto& h : req.headers) {
            if (!h.first.empty()) wire += h.first + ": " + h.second + "\r\n";
        }
        wire += "Content-Length: " + std::to_string(req.body.size()) + "\r\nConnection: keep-alive\r\n\r\n";
        wire += req.body;
        if (!SslWriteAll(ssl, fd, wire, PQ1_IDLE_MS, stop, err)) {
            if (err.empty()) err = "write failed";
            Close();
            return false;
        }
        SSL_clear_mode(ssl, SSL_MODE_AUTO_RETRY);
        std::string acc;
        char buf[8192];
        const auto t0 = std::chrono::steady_clock::now();
        auto elapsed_ms = [&]() {
            return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
        };
        auto fail_close = [&](const std::string& e) {
            err = e;
            Close();
            return false;
        };
        auto give_up = [&]() {
            fell_back = true;
            Close();
            return true;
        };
        size_t header_end = std::string::npos;
        uint64_t content_length = 0;
        uint64_t body_got = 0;
        while (true) {
            if (stop && stop->load()) return fail_close("stopped");
            if (WholeFileStreamShouldFallBack(expected_size, body_got, elapsed_ms(), PQ1_TRANSFER_MS)) {
                return give_up();
            }
            if (!Pq1AuthorizeIo(ssl, err)) return fail_close(err);
            const int n = SSL_read(ssl, buf, sizeof(buf));
            if (n > 0) {
                if (header_end == std::string::npos) {
                    acc.append(buf, static_cast<size_t>(n));
                    header_end = acc.find("\r\n\r\n");
                    if (header_end == std::string::npos) {
                        if (acc.size() > PQ1_HTTP_HEADER_CAP) return fail_close("http headers too large");
                        continue;
                    }
                    {
                        std::istringstream hs(acc.substr(0, header_end));
                        std::string version;
                        hs >> version >> http_status;
                    }
                    auto cl = acc.find("Content-Length:");
                    if (cl == std::string::npos) cl = acc.find("content-length:");
                    if (cl == std::string::npos || cl > header_end) return fail_close("file stream missing Content-Length");
                    content_length = std::strtoull(acc.c_str() + cl + 15, nullptr, 10);
                    if (content_length > FULL_FILE_STREAM_MAX_BYTES || http_status != 200 || content_length != expected_size) {
                        return give_up();
                    }
                    const size_t body_off = header_end + 4;
                    if (acc.size() > body_off) {
                        const size_t nbody = acc.size() - body_off;
                        std::string berr;
                        if (!on_body(Span<const unsigned char>{reinterpret_cast<const unsigned char*>(acc.data() + body_off), nbody}, berr)) {
                            if (!berr.empty()) return fail_close(berr);
                            return give_up();
                        }
                        body_got += nbody;
                    }
                    acc.clear();
                    if (body_got >= content_length) return true;
                    continue;
                }
                const uint64_t remain = content_length - body_got;
                size_t take = static_cast<size_t>(n);
                if (static_cast<uint64_t>(take) > remain) take = static_cast<size_t>(remain);
                std::string berr;
                if (!on_body(Span<const unsigned char>{reinterpret_cast<const unsigned char*>(buf), take}, berr)) {
                    if (!berr.empty()) return fail_close(berr);
                    return give_up();
                }
                body_got += take;
                if (body_got >= content_length) return true;
                continue;
            }
            if (n == 0) return fail_close("tls closed");
            const int w = SSL_get_error(ssl, n);
            if (w == SSL_ERROR_WANT_READ || w == SSL_ERROR_WANT_WRITE) {
                std::string werr;
                if (!WaitFd(fd, w == SSL_ERROR_WANT_WRITE, 1000, stop, werr)) {
                    if (werr.find("timeout") != std::string::npos) continue;
                    return fail_close(werr.empty() ? "tls io" : werr);
                }
                continue;
            }
            return fail_close("tls io");
        }
    }
};

bool QueryExtPeer(Pq1Context& pq, const fs::path& pinfile, const std::string& endpoint, const std::string& ext_path,
                  const UniValue& query_body, UniValue& out, bool& timed_out, std::string& err)
{
    timed_out = false;
    std::string host;
    uint16_t port = 0;
    if (!SplitHostPort(endpoint, host, port)) {
        err = "endpoint";
        return false;
    }
    Pq1Session sess;
    sess.pinfile = pinfile;
    sess.handshake_ms = SEARCH_PEER_TIMEOUT_MS;
    sess.io_ms = SEARCH_PEER_TIMEOUT_MS;
    // The search and feed fan-out refuses loopback targets like any other
    // outbound dial. Functional tests run every helper on 127.0.0.1, so no
    // test ever reached a peer's ext/search or ext/feed reply. Allow loopback
    // on regtest only; other chains, and a helper started without a chain,
    // keep refusing it.
    sess.allow_loopback = g_native_network == "regtest";
    if (!sess.Connect(pq, host, port, err)) {
        timed_out = true;
        return false;
    }
    NativeRequest req;
    NativeResponse resp;
    req.method = "POST";
    req.path = std::string(MODEL_HTTP_ROOT) + ext_path;
    req.body = query_body.write();
    if (!sess.Request(req, resp, err) || resp.status != 200) {
        timed_out = true;
        if (err.empty()) err = "ext peer http";
        return false;
    }
    if (!out.read(resp.body) || !out.isObject()) {
        err = "ext peer json";
        return false;
    }
    return true;
}

bool QuerySearchPeer(Pq1Context& pq, const fs::path& pinfile, const std::string& endpoint,
                     const UniValue& query_body, UniValue& out, bool& timed_out, std::string& err)
{
    return QueryExtPeer(pq, pinfile, endpoint, "ext/search", query_body, out, timed_out, err);
}

std::string FirstBtxToken(const std::string& s)
{
    const auto pos = s.find("btx://");
    if (pos == std::string::npos) return {};
    size_t end = pos + 6;
    while (end < s.size() && !std::isspace(static_cast<unsigned char>(s[end])) &&
           s[end] != ',' && s[end] != '"' && s[end] != '\'' && s[end] != '}' &&
           s[end] != ']' && s[end] != ')' && s[end] != ';') ++end;
    return s.substr(pos, end - pos);
}

Digest48 IdFromUser(const std::string& s, std::string& err)
{
    const std::string token = FirstBtxToken(s);
    const std::string& use = token.empty() ? s : token;
    Resource r;
    std::string decode_err;
    if (DecodeResource(use, r, decode_err)) {
        err.clear();
        return r.digest;
    }
    Digest48 id;
    Digest48::FromHex(use, id, err);
    return id;
}

} // namespace

void FlushRecords(const ModelCatalog& cat)
{
    std::lock_guard<std::mutex> lock(g_ext_mu);
    RouterCache& cache = RecordsFor(cat);
    if (cache.Unsaved()) PersistRecords(cat, cache);
}

bool ParseHttpRequest(const std::string& raw, NativeRequest& req, std::string& err)
{
    req = {};
    const auto pos = raw.find("\r\n\r\n");
    if (pos == std::string::npos) {
        err = "truncated http";
        return false;
    }
    if (pos > MAX_HTTP_HEADERS) {
        err = "headers too large";
        return false;
    }
    std::istringstream hs(raw.substr(0, pos));
    std::string ver;
    hs >> req.method >> req.path >> ver;
    if (req.method.empty() || req.path.empty()) {
        err = "bad request line";
        return false;
    }
    std::string line;
    std::getline(hs, line);
    while (std::getline(hs, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        const auto colon = line.find(':');
        if (colon == std::string::npos) continue;
        req.headers.emplace_back(TrimCopy(line.substr(0, colon)), TrimCopy(line.substr(colon + 1)));
    }
    req.body = raw.substr(pos + 4);
    auto cl = raw.find("Content-Length:");
    if (cl == std::string::npos) cl = raw.find("content-length:");
    if (cl != std::string::npos && cl < pos) {
        const size_t v = std::strtoul(raw.c_str() + cl + 15, nullptr, 10);
        if (v > MAX_RPC_BODY && req.method != "GET") {
            err = "body too large";
            return false;
        }
        if (req.body.size() < v) {
            err = "truncated http";
            return false;
        }
        if (req.body.size() > v) req.body.resize(v);
    }
    return true;
}

int NextGossipSearchOffset(int offset, size_t returned, bool truncated)
{
    // A full page of records this node already stored is still a full page.
    // Advance, or the rest of that peer's index is never requested.
    if (!truncated) return 0;
    // A peer cuts a page that would pass MAX_RPC_BODY: continue after the last
    // record it sent. It also drops rows a peer may not see after paging, so
    // this can ask for some rows twice but skips none. A page with no record
    // was not cut (one record always fits), so all 16 rows were dropped.
    constexpr int page{16};
    const int step = returned == 0 ? page : static_cast<int>(std::min<size_t>(returned, page));
    return offset > 10000 - step ? 0 : offset + step;
}

size_t NativeReplyReadCap(const NativeRequest& req)
{
    if (req.path.find("/pieces/") != std::string::npos) return MAX_PIECE_HTTP;
    if (IsFullFileStreamGet(req.method, req.path)) return FULL_FILE_STREAM_HTTP_READ_CAP;
    if (req.method == "GET" && req.path.rfind(std::string(MODEL_HTTP_ROOT) + "manifests/", 0) == 0) {
        return MAX_HTTP_HEADERS + MAX_MANIFEST_BODY;
    }
    return MAX_RPC_BODY + 8192;
}

std::string FormatHttpResponse(const NativeResponse& resp)
{
    const bool headers_only = resp.stream_verified_file && resp.body.empty() && resp.status == 200;
    const uint64_t clen = headers_only ? resp.stream_file_size : static_cast<uint64_t>(resp.body.size());
    std::ostringstream o;
    o << "HTTP/1.1 " << resp.status << (resp.status == 200 ? " OK" : " ERR") << "\r\n";
    o << "Content-Type: " << resp.content_type << "\r\n";
    o << "Content-Length: " << clen << "\r\n";
    for (const auto& h : resp.headers) {
        o << h.first << ": " << h.second << "\r\n";
    }
    o << (resp.close_after ? "Connection: close\r\n\r\n" : "Connection: keep-alive\r\n\r\n");
    if (!headers_only) o << resp.body;
    return o.str();
}

struct SwarmRuntime {
    ProviderExchange pex;
    std::mutex pex_mu;
    ModelMapResult nat;
    std::string bind;
    bool relay{false};
    bool host{false};
    std::atomic<uint64_t> bytes_served_while_partial{0};
    std::atomic<uint64_t> pex_received{0};
    std::atomic<uint64_t> pex_accepted{0};
    std::atomic<int> partial_seeded_pieces{0};
    std::atomic<int> duplicate_endgame_requests{0};
    std::atomic<int> active_piece_requests{0};
    std::atomic<bool> current_endgame{false};
    int min_rarity{0};
    int rare_1{0};
    int rare_2{0};
    int providers_known{0};
    ReachabilityTracker reach;
    RelayTable relays;
    RoutingTable routes;
    ProviderCache providers;
    NetworkEpoch net_epoch;
    std::mutex conn_mu;
    std::atomic<int> hole_punch_attempts{0};
    std::atomic<int> hole_punch_successes{0};
    std::atomic<uint64_t> relay_bytes{0};
    std::atomic<uint64_t> direct_bytes{0};
    std::atomic<int> last_provider_lookup{0};
    std::atomic<int> provider_records_found{0};
    std::mutex snap_mu;
    UniValue last_swarm_json;
};
static SwarmRuntime g_swarm;

int64_t ConnNowMs()
{
    return static_cast<int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}

static SearchIndex g_search_idx;
static SearchRuntime g_search_rt;
static std::mutex g_search_mu;

namespace {
uint64_t SearchSequenceFloor(const Digest48& model_id, const Digest48& signer)
{
    std::lock_guard<std::mutex> lock(g_search_mu);
    return g_search_idx.SequenceFloor(model_id, signer);
}
} // namespace

static std::map<std::string, std::vector<ProviderObservation>> g_search_obs;
// g_search_mu must be held. A remote observation is a copy of a provider
// record and goes when the record expires, as the record goes from the
// provider cache. False when none is left for the model.
static bool KeepLiveProviderObservations(std::vector<ProviderObservation>& kept, int64_t now_ms)
{
    kept.erase(std::remove_if(kept.begin(), kept.end(),
                              [&](const ProviderObservation& o) { return o.expires_ms <= now_ms; }),
               kept.end());
    return !kept.empty();
}

// g_search_mu must be held. Remote observations are historical; local
// seeding is known directly, so derive it from the current catalog instead
// of caching a second copy that every unseed path would have to invalidate.
std::vector<ProviderObservation> CurrentProviderObservations(ModelCatalog& cat, const Digest48& id)
{
    std::vector<ProviderObservation> observations;
    const auto it = g_search_obs.find(id.Hex());
    if (it != g_search_obs.end()) {
        if (KeepLiveProviderObservations(it->second, ConnNowMs())) {
            observations = it->second;
        } else {
            g_search_obs.erase(it);
        }
    }
    CatalogEntry entry;
    if (cat.Find(id, entry) && entry.seeded) {
        ProviderObservation local;
        local.provider_id = "local";
        local.endpoint = "local";
        local.complete = !entry.incomplete;
        local.last_seen_ms = ConnNowMs();
        observations.push_back(std::move(local));
    }
    return observations;
}

// Piece indexes are the catalog files laid end to end. A seeded complete
// replica covers that whole span. Without a local file list the caller keeps
// pieces_total at 0 and ComputeSwarmHealth uses the observation fallback.
SwarmHealth ObservedHealth(ModelCatalog& cat, const Digest48& id, std::vector<ProviderObservation> obs)
{
    CatalogEntry entry;
    if (cat.Find(id, entry) && !entry.core.files.empty()) {
        uint32_t offset = 0;
        bool overflow = false;
        std::vector<uint32_t> have;
        for (uint32_t fi = 0; fi < entry.core.files.size(); ++fi) {
            const uint64_t sz = entry.core.files[fi].size;
            const uint32_t n = sz == 0 ? 0u : static_cast<uint32_t>((sz + PIECE_SIZE - 1) / PIECE_SIZE);
            if (n > std::numeric_limits<uint32_t>::max() - offset) {
                overflow = true;
                break;
            }
            std::vector<uint32_t> file_have;
            cat.Store().ListCommittedPieces(entry.artifact_id, fi, file_have);
            for (uint32_t piece : file_have) {
                if (piece < n) have.push_back(offset + piece);
            }
            offset += n;
        }
        if (!overflow && offset > 0) {
            std::vector<PieceRange> local_ranges;
            uint32_t local_pieces = 0;
            if (entry.seeded && !entry.incomplete) {
                local_ranges.push_back(PieceRange{0, offset});
                local_pieces = offset;
            } else {
                std::sort(have.begin(), have.end());
                have.erase(std::unique(have.begin(), have.end()), have.end());
                std::string rerr;
                if (CompactPieceRanges(have, local_ranges, rerr)) {
                    local_pieces = static_cast<uint32_t>(have.size());
                } else {
                    local_ranges.clear();
                }
            }
            for (auto& o : obs) {
                if (o.provider_id == "local" && o.ranges.empty()) o.ranges = local_ranges;
            }
            return ComputeSwarmHealth(offset, local_pieces, obs);
        }
    }
    return ComputeSwarmHealth(0, 0, obs);
}

static QueryDedupe g_search_dedupe;
static FeedStore g_feed;
static CampaignIndex g_campaigns;
static std::recursive_mutex g_campaign_mu;
static std::mutex g_receipts_mu;
// All access is synchronized internally. Value snapshots release their lock
// before catalog/campaign/feed work; unrelated search/economy locks do not
// substitute for this contract (getmodelrelease reads outside g_search_mu).
static LocalChainFundingObservations g_chain_obs;
static bool g_feed_loaded{false};
static fs::path g_econ_dir;
/** Release ids this node created with createmodelrelease. Only these gate the
 *  serving of plaintext: campaigns also arrive from unsigned peer search
 *  records, and one of those must not switch off a public model. Guarded by
 *  g_campaign_mu. */
static std::set<std::string> g_local_releases;
/** Set when local_releases.json exists but cannot be read or parsed. The gate
 *  then fails closed: every campaign withholds plaintext, as before the
 *  local-release filter existed. The damaged file is left in place for the
 *  operator and is not overwritten. Guarded by g_campaign_mu. */
static bool g_local_releases_untrusted{false};
//! campaigns.json is there but could not be read, or an entry of a local release
//! in it was skipped. Plaintext is withheld and the file is not overwritten.
static bool g_campaigns_unreadable{false};

fs::path LocalReleasesPath(const fs::path& dir) { return dir / "local_releases.json"; }

/** Write g_local_releases atomically (tmp + rename). Returns false, and logs,
 *  on any failure. Never overwrites a file that failed to parse. */
bool SaveLocalReleases(const fs::path& dir)
{
    const fs::path path = LocalReleasesPath(dir);
    if (g_local_releases_untrusted) {
        LogPrintf("btx-modeld: %s is damaged; not overwriting it (plaintext of every release campaign is withheld until it is repaired)\n",
                  fs::PathToString(path));
        return false;
    }
    UniValue arr(UniValue::VARR);
    for (const auto& id : g_local_releases) arr.push_back(id);
    UniValue o(UniValue::VOBJ);
    o.pushKV("release_ids", arr);
    const fs::path tmp = fs::PathFromString(fs::PathToString(path) + ".tmp");
    {
        std::ofstream out(tmp, std::ios::trunc);
        if (out) {
            out << o.write() << "\n";
            out.flush();
        }
        if (!out) {
            LogPrintf("btx-modeld: cannot write %s\n", fs::PathToString(tmp));
            return false;
        }
    }
    std::error_code ec;
    fs::rename(tmp, path, ec);
    if (ec) {
        LogPrintf("btx-modeld: cannot rename %s to %s: %s\n", fs::PathToString(tmp), fs::PathToString(path), ec.message());
        return false;
    }
    return true;
}

void LoadLocalReleases(const fs::path& dir, const std::vector<ReleaseCampaign>& loaded)
{
    g_local_releases.clear();
    g_local_releases_untrusted = false;
    const fs::path path = LocalReleasesPath(dir);
    // Present unless it is positively absent: a status error counts as present
    // (and then fails to read), so the gate fails closed.
    std::error_code ec;
    const auto st = std::filesystem::status(path, ec);
    const bool present = ec ? ec != std::errc::no_such_file_or_directory : fs::exists(st);
    if (present) {
        std::ifstream in(path);
        std::string raw;
        if (in) raw.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        UniValue o;
        bool ok = in && o.read(raw) && o.isObject() && o.exists("release_ids") && o["release_ids"].isArray();
        if (ok) {
            for (const auto& v : o["release_ids"].getValues()) {
                if (!v.isStr()) {
                    ok = false;
                    break;
                }
                g_local_releases.insert(v.get_str());
            }
        }
        if (!ok) {
            // Fail closed: do not guess which campaigns are local.
            g_local_releases.clear();
            g_local_releases_untrusted = true;
            LogPrintf("btx-modeld: %s exists but cannot be read; withholding plaintext of every release campaign until it is repaired\n",
                      fs::PathToString(path));
        }
        return;
    }
    // Upgrade from v0.34.14: campaigns.json does not say which campaigns are
    // local. A local campaign is signed with this helper's identity when one
    // exists; a campaign ingested from a search record never carries a key.
    for (const auto& c : loaded) {
        if (!c.pubkey.empty() && !c.sig.empty()) g_local_releases.insert(c.release_id.Hex());
    }
    (void)SaveLocalReleases(dir);
}

/** True when campaign `release_id` gates plaintext on this node. */
bool CampaignIsLocal(const std::string& release_id)
{
    return g_local_releases_untrusted || g_local_releases.count(release_id) > 0;
}
static std::unique_ptr<S3PieceStore> g_cloud;
static CloudStoreConfig g_cloud_cfg;
static DirectSeedAdmissionState g_direct_seed_admit;
static fs::path g_cloud_dir;
//! Why the stored cloud origin of g_cloud_dir is not loaded (empty when it is).
static std::string g_cloud_init_error;
static std::mutex g_cloud_mu;

void PublishCatalogToCloud(ModelCatalog& cat, const CatalogEntry& e, UniValue& result);
bool TryHydrateFromCloud(ModelCatalog& cat, CatalogEntry& e, UniValue& result, std::string& err);
void EnsureCloudLoaded(ModelCatalog& cat);
void LiveObserveCampaign(const ReleaseCampaign& c, FeedEventType t);
void LiveObserveFeed(const FeedEvent& fe);

bool AllowModelSeedBytes(const ModelCatalog& cat, size_t n);

void EnsureSearchBound()
{
    // Called by every RPC worker without a lock: bind once.
    static std::once_flag bound;
    std::call_once(bound, [] { g_search_rt.Bind(&g_search_idx); });
}

//! Taken by EnsureEconomy before g_search_mu and g_campaign_mu. The RPC workers
//! call it at the same time; no caller holds either of those locks there.
static std::mutex g_econ_mu;

void EnsureEconomy(ModelCatalog& cat)
{
    EnsureSearchBound();
    const fs::path dir = HelperDir(cat);
    // Another worker may be loading: g_feed_loaded is set before the index, the
    // feed and the campaigns are read, so check and load under one lock.
    std::lock_guard<std::mutex> econ_lock(g_econ_mu);
    if (g_feed_loaded && dir == g_econ_dir) return;
    g_chain_obs.Clear();
    g_feed.Reset();
    g_econ_dir = dir;
    g_feed_loaded = true;
    g_feed.SetPath(dir / "feed.json");
    std::string err;
    {
        std::lock_guard<std::mutex> lock(g_search_mu);
        g_search_idx.Clear();
        (void)g_search_idx.Load(dir / "search-index.json", ConnNowMs(), err);
    }
    (void)g_feed.Load(ConnNowMs(), err);
    std::vector<ReleaseCampaign> local;
    std::vector<std::string> skipped;
    const bool loaded_campaigns = LoadCampaigns(dir, local, err, &skipped);
    {
        std::lock_guard<std::recursive_mutex> lock(g_campaign_mu);
        g_campaigns.Clear();
        if (loaded_campaigns) {
            for (const auto& c : local) g_campaigns.Put(c, err);
        }
        LoadLocalReleases(dir, local);
        // Without the campaign of a local release this node cannot tell which
        // model it gates, so it withholds plaintext until the file is repaired.
        g_campaigns_unreadable = !loaded_campaigns;
        for (const auto& rid : skipped) {
            if (g_local_releases_untrusted || g_local_releases.count(rid)) g_campaigns_unreadable = true;
        }
        if (g_campaigns_unreadable) {
            LogPrintf("btx-modeld: %s cannot be read in full; withholding plaintext and keeping the file until it is repaired\n",
                      fs::PathToString(dir / "campaigns.json"));
        }
    }
}

//! False while campaigns.json could not be read: saving now would replace it
//! with the campaigns that were readable. g_campaign_mu must be held.
static bool CampaignFileWritable(std::string& err)
{
    if (!g_campaigns_unreadable) return true;
    err = "campaigns.json cannot be read; repair it before changing campaigns";
    return false;
}

// A change to the search index while search-index.json cannot be read could
// not be saved and would be gone after the next start; refuse it instead.
static bool SearchIndexWritable(std::string& err_code, std::string& err)
{
    std::lock_guard<std::mutex> lock(g_search_mu);
    if (!g_search_idx.Unreadable()) return true;
    err_code = "INTERNAL";
    err = "search-index.json cannot be read; repair it and restart btx-modeld";
    return false;
}

static void PersistFeedAndCampaigns(ModelCatalog& cat)
{
    std::string err;
    (void)g_feed.Save(err);
    // Save under g_campaign_mu, as the RPCs that change a campaign do. A copy
    // saved after letting go could replace a change saved in between.
    std::lock_guard<std::recursive_mutex> lock(g_campaign_mu);
    if (!CampaignFileWritable(err)) return;
    (void)SaveCampaigns(HelperDir(cat), g_campaigns.List(), err);
}

// g_search_mu must be held: Save() walks the index that Put() rewrites on
// the other unix worker. The campaign lock is taken second, as elsewhere.
static void PersistEconomyLocked(ModelCatalog& cat)
{
    std::string err;
    (void)g_search_idx.Save(HelperDir(cat) / "search-index.json", err);
    PersistFeedAndCampaigns(cat);
}

void PersistEconomy(ModelCatalog& cat)
{
    std::lock_guard<std::mutex> lock(g_search_mu);
    PersistEconomyLocked(cat);
}

// Save campaigns.json as it will be once `changed` replaces the campaign with
// its release id (or is added), before g_campaigns changes. An RPC that changes
// a campaign calls this first and changes memory only when it returns true, so
// it never reports a change that is gone after a restart. The list keeps List()'s
// release id order, so the file is the one the RPC wrote before. g_campaign_mu must be held.
static bool SaveCampaignsWith(ModelCatalog& cat, const ReleaseCampaign& changed, std::string& err)
{
    if (!CampaignFileWritable(err)) return false;
    std::vector<ReleaseCampaign> next = g_campaigns.List();
    const std::string changed_hex = changed.release_id.Hex();
    auto it = std::find_if(next.begin(), next.end(),
                           [&](const ReleaseCampaign& c) { return c.release_id.Hex() >= changed_hex; });
    if (it != next.end() && it->release_id == changed.release_id) {
        *it = changed;
    } else {
        next.insert(it, changed);
    }
    return SaveCampaigns(HelperDir(cat), next, err);
}

bool ReadCatalogBytes(ModelCatalog& cat, const CatalogEntry& e, std::vector<unsigned char>& out, std::string& err)
{
    if (e.core.files.empty()) {
        err = "no files";
        return false;
    }
    const auto& f = e.core.files[0];
    if (!ReleaseWrapAllowed(f.size)) {
        err = "release wrap exceeds 64 MiB; wrap is bounded";
        return false;
    }
    const uint32_t n = f.size == 0 ? 1u : static_cast<uint32_t>((f.size + PIECE_SIZE - 1) / PIECE_SIZE);
    out.clear();
    out.reserve(static_cast<size_t>(f.size));
    for (uint32_t i = 0; i < n; ++i) {
        std::vector<unsigned char> piece;
        std::vector<Digest48> proof;
        uint64_t fs = 0;
        if (!cat.GetVerifiedPiece(e.artifact_id, 0, i, piece, proof, fs, err)) return false;
        if (out.size() + piece.size() > RELEASE_WRAP_MAX_BYTES) {
            err = "release wrap exceeds 64 MiB; wrap is bounded";
            out.clear();
            return false;
        }
        out.insert(out.end(), piece.begin(), piece.end());
    }
    if (out.size() > f.size) out.resize(f.size);
    return true;
}

bool CipherCopyMissingPiece(ModelCatalog& cat, const CatalogEntry& local)
{
    for (uint32_t fi = 0; fi < local.core.files.size(); ++fi) {
        const uint64_t size = local.core.files[fi].size;
        const uint64_t count = size == 0 ? 0 : (size - 1) / PIECE_SIZE + 1;
        for (uint64_t pi = 0; pi < count; ++pi) {
            if (!cat.Store().HasPiece(local.artifact_id, fi, static_cast<uint32_t>(pi))) return true;
        }
    }
    return false;
}

/** include_wallet_observation=false leaves out g_chain_obs: those entries come from
 *  btxd's join against the local wallets (ObserveReleaseFunding reads mapWallet), so
 *  they must not reach a remote peer. */
FundingObservation ObservationFromHit(const SearchHit& h, const ReleaseCampaign* campaign, ModelCatalog* cat,
                                      bool include_wallet_observation = true)
{
    FundingObservation f;
    f.funding_source = "OBSERVED_NETWORK_STATE";
    f.ciphertext_providers_observed = h.health.providers_observed;
    if (campaign) {
        const auto observed = include_wallet_observation ? g_chain_obs.Get(campaign->release_id.Hex()) : std::nullopt;
        if (observed && observed->confirmed_known && observed->funding_source == "CHAIN_OBSERVATION") {
            f = *observed;
            f.ciphertext_providers_observed = std::max(f.ciphertext_providers_observed, h.health.providers_observed);
        } else {
            f.confirmed_known = false;
            f.confirmed_funded_atoms = 0;
            if (campaign->refund_height > 0) f.refund_status = RefundStatus::NOT_MATURE;
        }
        if (cat) {
            CatalogEntry local;
            Digest48 cid = campaign->ciphertext_artifact_id.IsNull() ? campaign->artifact_id : campaign->ciphertext_artifact_id;
            if (!cid.IsNull() && (cat->Find(cid, local) || cat->Find(campaign->model_id, local))) {
                f.ciphertext_providers_observed = std::max(f.ciphertext_providers_observed, 1);
            }
        }
    }
    return f;
}

/** Copy size and file count from the local catalog when the search record left them empty.
 *  Does not invent a publisher. */
//! The local copy of model_id, described in h the way searchmodels does, so
//! the local search filters (locally_available, pinned, seeded) can see it.
void FillLocalCopyState(ModelCatalog& cat, const Digest48& model_id, SearchHit& h)
{
    CatalogEntry e;
    if (model_id.IsNull() || !cat.Find(model_id, e)) return;
    h.local.known = true;
    h.local.seeded = e.seeded;
    h.local.pinned = e.pinned;
    h.local.partial = e.incomplete;
    h.local.downloaded = e.bytes_verified;
}

void FillKnownCatalogFields(ModelCatalog& cat, SearchHit& h)
{
    if (h.rec.size_bytes > 0 && h.rec.file_count > 0) return;
    CatalogEntry e;
    bool found = false;
    if (!h.rec.model_id.IsNull() && cat.Find(h.rec.model_id, e)) found = true;
    else if (!h.rec.artifact_id.IsNull() && cat.Find(h.rec.artifact_id, e)) found = true;
    if (!found) return;
    if (h.rec.size_bytes == 0) {
        uint64_t bytes = 0;
        for (const auto& f : e.core.files) bytes += f.size;
        if (bytes > 0) h.rec.size_bytes = bytes;
    }
    if (h.rec.file_count == 0 && !e.core.files.empty()) {
        h.rec.file_count = static_cast<int>(e.core.files.size());
    }
}

/** Remove what the local wallet funding flow writes into a release campaign: the
 *  HTLC output script (setreleaseoutputscript) and the funding outpoints
 *  (recordmodelfundingoutpoint). The funding transaction is on the chain, but
 *  these fields tie it to a wallet of this node. A view without the local wallet
 *  observation (a peer, a wallet-restricted RPC user) must not show them. In the
 *  read results these keys come only from campaigns. */
// NOLINTNEXTLINE(misc-no-recursion)
static void DropLocalFundingFields(UniValue& v)
{
    if (v.isArray()) {
        UniValue out(UniValue::VARR);
        for (UniValue item : v.getValues()) {
            DropLocalFundingFields(item);
            out.push_back(std::move(item));
        }
        v = std::move(out);
    } else if (v.isObject()) {
        UniValue out(UniValue::VOBJ);
        for (size_t i = 0; i < v.getKeys().size(); ++i) {
            const std::string& key = v.getKeys()[i];
            if (key == "output_script" || key == "funding_outpoints") continue;
            UniValue item = v.getValues()[i];
            DropLocalFundingFields(item);
            out.pushKVEnd(key, std::move(item));
        }
        v = std::move(out);
    }
}

ModelEconomyEntry EconomyForHit(const SearchHit& hit, ModelCatalog* cat = nullptr, bool include_wallet_observation = true)
{
    // Describe the local copy the way searchmodels does, also for callers that pass
    // the catalog but not a filled-in hit (getmodeldirectory, getmodeldirectoryentry).
    SearchHit h = hit;
    CatalogEntry local;
    if (cat && !h.rec.model_id.IsNull() && cat->Find(h.rec.model_id, local)) {
        h.local.known = true;
        h.local.seeded = local.seeded;
        h.local.pinned = local.pinned;
        h.local.partial = local.incomplete;
        h.local.downloaded = local.bytes_verified;
    }
    std::lock_guard<std::recursive_mutex> lock(g_campaign_mu);
    const ReleaseCampaign* c = g_campaigns.GetByModel(h.rec.model_id);
    if (!c && !h.rec.release_id.empty()) c = g_campaigns.GetByReleaseHex(h.rec.release_id);
    return ComposeEconomyEntry(h, c, ObservationFromHit(h, c, cat, include_wallet_observation));
}

UniValue EconomyCard(const SearchHit& h)
{
    return EconomySearchCard(EconomyForHit(h));
}

//! g_search_mu must be held. The feed shows what searchmodels shows: no model the
//! operator hid, no publisher the operator muted and no model whose record was
//! removed (SearchIndex::Search skips all three). rec is the record the feed
//! holds; the index copy may be newer.
bool FeedHidesModel(const Digest48& model_id, const ModelSearchRecord& rec)
{
    const Digest48& id = rec.model_id.IsNull() ? model_id : rec.model_id;
    if (id.IsNull()) return false;
    if (g_search_idx.Hidden(id)) return true;
    if (!rec.publisher_identity.IsNull() && g_search_idx.Muted(rec.publisher_identity.Hex())) return true;
    const ModelSearchRecord* cur = g_search_idx.Get(id);
    if (cur && cur->tombstone) return true;
    return cur && !cur->publisher_identity.IsNull() && g_search_idx.Muted(cur->publisher_identity.Hex());
}

//! new_observation is false when the helper re-reads its own index: the feed then
//! notes only records it does not hold yet.
void AfterIndexPut(const ModelSearchRecord& rec, int64_t now_ms, bool new_observation = true)
{
    // A bounty's search record shares the index with models but is not one.
    // The feed would note it as MODEL_PUBLISHED and list the bounty in
    // getmodelfeed; bounties are found with searchbounties instead.
    if (rec.object_kind != "BOUNTY") {
        if (new_observation) {
            g_feed.NoteSearchRecord(rec, now_ms);
        } else {
            g_feed.RefreshSearchRecord(rec, now_ms);
        }
    }
    {
        std::lock_guard<std::recursive_mutex> lock(g_campaign_mu);
        g_campaigns.IngestFromSearchRecord(rec, [](const ReleaseCampaign& c) { return CampaignIsLocal(c.release_id.Hex()); });
    }
    if (BoundModelEventJournal()) {
        ObserveResult ores;
        std::string jerr;
        (void)JournalObserveSearchRecord(rec, ores, jerr);
    }
}

// Put `rec` in the index only once the file has it, so a call never reports a
// record that is gone after a restart. g_search_mu must be held.
static bool SaveSearchRecordLocked(ModelCatalog& cat, const ModelSearchRecord& rec, bool hosted,
                                   std::string& err_code, std::string& err)
{
    SearchIndex staged = g_search_idx;
    if (!staged.Put(rec, ConnNowMs(), err, {}, hosted)) {
        err_code = "REJECTED";
        if (err.empty()) err = "search put rejected";
        return false;
    }
    if (!staged.Save(HelperDir(cat) / "search-index.json", err)) {
        err_code = "INTERNAL";
        return false;
    }
    g_search_idx = std::move(staged);
    return true;
}

// An alias for a model whose card another key signed is kept on this node, next
// to the hidden models and muted publishers. Nothing is signed or sent.
static bool SaveLocalAliasLocked(ModelCatalog& cat, const Digest48& id, const std::string& alias, bool on,
                                 UniValue& result, std::string& err_code, std::string& err)
{
    const auto before = g_search_idx.LocalAliases(id);
    const bool was_set = std::find(before.begin(), before.end(), alias) != before.end();
    g_search_idx.SetLocalAlias(id, alias, on);
    if (!g_search_idx.Save(HelperDir(cat) / "search-index.json", err)) {
        g_search_idx.SetLocalAlias(id, alias, was_set);
        err_code = "INTERNAL";
        return false;
    }
    result.pushKV("schema_version", 2);
    result.pushKV("model_id", id.Hex());
    result.pushKV(on ? "alias" : "removed", alias);
    result.pushKV("signed_metadata", false);
    result.pushKV("local_only", true);
    result.pushKV("automatic_spend_atoms", 0);
    return true;
}

// Save the proposed index before exposing the alias or its derived events.
static bool SaveAliasRecord(ModelCatalog& cat, const ModelSearchRecord& rec,
                            std::string& err_code, std::string& err)
{
    std::lock_guard<std::mutex> lock(g_search_mu);
    if (!SaveSearchRecordLocked(cat, rec, /*hosted=*/false, err_code, err)) return false;
    AfterIndexPut(rec, ConnNowMs());
    return true;
}

std::vector<ModelEconomyEntry> EconomyHits(std::vector<SearchHit> hits, const SearchQuery& q, ModelCatalog* cat = nullptr, bool include_wallet_observation = true)
{
    std::vector<ModelEconomyEntry> out;
    for (auto& h : hits) {
        auto e = EconomyForHit(h, cat, include_wallet_observation);
        if (!MatchesEconomyFilters(e, q.filters)) continue;
        out.push_back(std::move(e));
    }
    SortEconomyEntries(out, q.sort);
    return out;
}

//! SearchIndex::Search filters, orders and cuts by what a search record holds. Provider counts,
//! the local copy and the release campaign are known to this helper only; a query that filters or
//! orders by those needs every match before it is cut to one page.
bool NeedsHelperState(const SearchQuery& q)
{
    const SearchFilters& f = q.filters;
    if (f.min_provider_count > 0 || f.min_ciphertext_provider_count > 0 || f.locally_available || f.pinned || f.seeded ||
        f.public_only || f.funding_only || f.released_only || f.unreleased_only || !f.lifecycle_state.empty() ||
        f.fundable_only || f.refund_available || f.ciphertext_available || !f.modalities.empty() ||
        f.min_funded_percent >= 0 || f.max_funded_percent >= 0 || f.max_remaining_atoms >= 0 ||
        f.release_created_after >= 0 || f.release_created_before >= 0 || f.unlocked_after >= 0) {
        return true;
    }
    switch (q.sort) {
    case SearchSort::RELEVANCE:
    case SearchSort::NEWEST:
    case SearchSort::OLDEST:
    case SearchSort::SIZE_ASC:
    case SearchSort::SIZE_DESC:
    case SearchSort::PUBLISHER:
    case SearchSort::NAME:
        return false;
    case SearchSort::AVAILABILITY:
    case SearchSort::PROVIDERS:
    case SearchSort::RARITY:
    case SearchSort::NEWEST_RELEASES:
    case SearchSort::RECENTLY_UNLOCKED:
    case SearchSort::NEARLY_FUNDED:
    case SearchSort::MOST_FUNDED:
    case SearchSort::MOST_FUNDING_NEEDED:
    case SearchSort::RAREST_AVAILABLE:
    case SearchSort::TRENDING:
        return true;
    }
    return true;
}

//! g_search_mu must be held. Every match when the query needs helper state, else its page.
std::vector<SearchHit> SearchForPage(const SearchQuery& q)
{
    if (!NeedsHelperState(q)) return g_search_idx.Search(q, ConnNowMs());
    SearchQuery all = q;
    all.offset = 0;
    all.limit = std::numeric_limits<int>::max();
    return g_search_idx.Search(all, ConnNowMs());
}

//! g_search_mu must be held. Cuts the matches of SearchForPage to the page of the query.
void CutToPage(ModelCatalog& cat, std::vector<SearchHit>& hits, const SearchQuery& q, bool include_wallet_observation)
{
    if (!NeedsHelperState(q)) return;
    for (auto& h : hits) {
        h.health = ComputeSwarmHealth(0, 0, CurrentProviderObservations(cat, h.rec.model_id));
    }
    auto entries = EconomyHits(std::move(hits), q, &cat, include_wallet_observation);
    hits.clear();
    const size_t begin = std::min(entries.size(), static_cast<size_t>(std::max(q.offset, 0)));
    const size_t end = std::min(entries.size(), begin + static_cast<size_t>(std::max(q.limit, 0)));
    for (size_t i = begin; i < end; ++i) hits.push_back(std::move(entries[i].hit));
}

void IngestCatalogIntoSearch(ModelCatalog& cat)
{
    UniValue listed;
    cat.List(listed);
    if (!listed.exists("models") || !listed["models"].isArray()) return;
    for (const auto& m : listed["models"].getValues()) {
        ModelSearchRecord r;
        std::string err;
        if (m.exists("model_id")) Digest48::FromHex(m["model_id"].get_str(), r.model_id, err);
        if (m.exists("artifact_id")) Digest48::FromHex(m["artifact_id"].get_str(), r.artifact_id, err);
        if (m.exists("uri")) r.btx_uri = m["uri"].get_str();
        if (m.exists("label")) {
            r.canonical_name = m["label"].get_str();
            r.display_name = r.canonical_name;
        }
        if (m.exists("bytes")) r.size_bytes = m["bytes"].getInt<int64_t>();
        r.signed_ok = false;
        r.local_catalog = true;
        err.clear();
        if (const auto* existing = g_search_idx.Get(r.model_id)) {
            if (existing->signed_ok || SearchRecordHasAuthoredMetadata(*existing)) {
                // Published or authored metadata wins over catalog filenames.
            } else {
                (void)g_search_idx.Put(r, ConnNowMs(), err);
            }
        } else {
            (void)g_search_idx.Put(r, ConnNowMs(), err);
        }

    }
}

std::string OriginRatePeer(const NativeRequest& req)
{
    if (!req.peer_addr.empty()) return req.peer_addr;
    if (!req.transport_pin.empty()) return req.transport_pin;
    const std::string from = RequestHeader(req, "X-BTX-From");
    return from.empty() ? "pq1-peer" : from;
}

// Allowlist admission uses the accepted socket or its transport pin. A peer
// chooses X-BTX-From, so that header is not an identity for this check.
std::string ModelNetAllowlistPeer(const NativeRequest& req)
{
    if (!req.peer_addr.empty()) return req.peer_addr;
    return req.transport_pin;
}

std::string OriginRateNetgroup(const NativeRequest& req)
{
    if (!req.peer_netgroup.empty()) return req.peer_netgroup;
    const std::string ng = RequestHeader(req, "X-BTX-Netgroup");
    if (!ng.empty()) return ng;
    return req.peer_addr.empty() ? "pq1" : req.peer_addr;
}

uint64_t FreeGrantChargeBytes(const CatalogEntry& entry, uint32_t file_index, uint32_t piece_index, bool whole_file)
{
    if (file_index >= entry.core.files.size()) return 1;
    const uint64_t file_size = entry.core.files[file_index].size;
    if (whole_file) return file_size == 0 ? 1 : file_size;
    if (file_size == 0) return 1;
    const uint64_t start = static_cast<uint64_t>(piece_index) * PIECE_SIZE;
    if (start >= file_size) return 1;
    const uint64_t n = std::min<uint64_t>(PIECE_SIZE, file_size - start);
    return n == 0 ? 1 : n;
}

const ReleaseCampaign* CampaignForEntry(const CatalogEntry& entry)
{
    // Only a release this node created withholds its plaintext. A campaign
    // learned from a peer's (unsigned) search record may name any model or
    // artifact id.
    if (const ReleaseCampaign* by_model = g_campaigns.GetByModel(entry.model_id)) {
        if (CampaignIsLocal(by_model->release_id.Hex())) return by_model;
    }
    const auto names_entry = [&](const ReleaseCampaign& camp) {
        return camp.model_id == entry.model_id || camp.artifact_id == entry.artifact_id ||
               (!camp.ciphertext_artifact_id.IsNull() &&
                (camp.ciphertext_artifact_id == entry.artifact_id || camp.ciphertext_artifact_id == entry.model_id));
    };
    // This runs on every piece and file request. Walk the local releases, not
    // a copy of every campaign learned from peers.
    if (!g_local_releases_untrusted) {
        for (const auto& rid : g_local_releases) {
            const ReleaseCampaign* camp = g_campaigns.GetByReleaseHex(rid);
            if (camp && names_entry(*camp)) return camp;
        }
        return nullptr;
    }
    return g_campaigns.Find(names_entry);
}

bool DistinctCiphertextObject(const ReleaseCampaign& c, const CatalogEntry& entry)
{
    if (c.ciphertext_artifact_id.IsNull() || c.ciphertext_artifact_id == c.artifact_id) return false;
    return entry.artifact_id == c.ciphertext_artifact_id || entry.model_id == c.ciphertext_artifact_id;
}

bool ServedPrefixIsCiphertext(ModelCatalog& cat, const CatalogEntry& entry)
{
    if (entry.core.files.empty()) return false;
    std::vector<unsigned char> bytes;
    std::vector<Digest48> proof;
    uint64_t file_size = 0;
    std::string err;
    if (!cat.GetVerifiedPiece(entry.artifact_id, 0, 0, bytes, proof, file_size, err)) return false;
    return LooksLikeReleaseEnvelope(Span<const unsigned char>{bytes.data(), bytes.size()});
}

/** downloadable_now=false withholds the plaintext bytes. A distinct ciphertext object may stay seeded. */
bool PlaintextServeAllowed(ModelCatalog& cat, const CatalogEntry& entry)
{
    EnsureEconomy(cat);
    const ReleaseCampaign* c = nullptr;
    {
        std::lock_guard<std::recursive_mutex> lock(g_campaign_mu);
        if (g_campaigns_unreadable) return false;
        c = CampaignForEntry(entry);
        if (!c) return true;
        if (DistinctCiphertextObject(*c, entry)) return true;
        SearchHit h;
        h.rec.model_id = c->model_id;
        h.rec.artifact_id = c->artifact_id;
        h.rec.release_id = c->release_id.Hex();
        if (c->plaintext_verified) h.rec.release_state = "PUBLIC_RELEASED";
        else if (c->secret_disclosed) h.rec.release_state = "SECRET_DISCLOSED";
        else h.rec.release_state = "FUNDING";
        const ReleaseCampaign camp = *c;
        const auto econ = ComposeEconomyEntry(h, &camp, ObservationFromHit(h, &camp, &cat));
        if (econ.downloadable_now) return true;
    }
    return ServedPrefixIsCiphertext(cat, entry);
}

bool ImportMayDemandSeed(ModelCatalog& cat, const CatalogEntry& entry)
{
    // Same plaintext rule as piece and file serving. A distinct ciphertext
    // object may still demand-seed. The catalog write uses this result; this
    // function does not change the catalog.
    return PlaintextServeAllowed(cat, entry);
}

bool DemandSeedIfDownloadable(ModelCatalog& cat, const Digest48& id, std::string& err)
{
    CatalogEntry e;
    if (!cat.Find(id, e)) {
        err = "unknown model";
        return false;
    }
    std::string admission_code;
    if (!LivePathAllowed(id.Hex(), false, admission_code)) {
        err = admission_code;
        return false;
    }
    if (!PlaintextServeAllowed(cat, e)) {
        if (e.seeded) {
            std::string uerr;
            (void)cat.Seed(e.model_id, false, uerr);
        }
        return true;
    }
    return cat.ApplyDemandSeed(id, err);
}

bool CheckFreeGrantEntitlement(const ModelCatalog& cat, const NativeRequest& req, const CatalogEntry& entry,
                               uint32_t file_index, uint32_t piece_index, bool whole_file, uint32_t n_pieces,
                               UniValue& gbody, NativeResponse& resp, bool record_use = true)
{
    EnsureSafetyBound(HelperDir(cat));
    if (GlobalSafety().SubjectBlocked(entry.model_id.Hex()) || GlobalSafety().SubjectBlocked(entry.artifact_id.Hex())) {
        resp.status = 404;
        resp.body = JsonError("NOT_FOUND", "not seeded");
        return false;
    }
    const std::string gp = RequestHeader(req, "X-BTX-Grant-Payload");
    const std::string gs = RequestHeader(req, "X-BTX-Grant-Sig");
    const std::string gpk = RequestHeader(req, "X-BTX-Grant-Pubkey");
    if (gp.empty() || gs.empty()) {
        resp.status = 403;
        resp.body = JsonError("ENTITLEMENT", "FreeGrant required");
        return false;
    }
    const auto payload = TryParseHex<unsigned char>(gp);
    const auto sig = TryParseHex<unsigned char>(gs);
    std::vector<unsigned char> presented;
    if (!gpk.empty()) {
        const auto pk = TryParseHex<unsigned char>(gpk);
        if (!pk) {
            resp.status = 403;
            resp.body = JsonError("ENTITLEMENT", "invalid FreeGrant");
            return false;
        }
        presented = *pk;
    }
    std::string gerr;
    const int64_t now = static_cast<int64_t>(std::time(nullptr));
    const std::string use_key = whole_file ? ("f" + std::to_string(file_index) + ":all")
                                           : ("f" + std::to_string(file_index) + ":p" + std::to_string(piece_index));
    if (!payload || !sig ||
        !VerifyHostedFreeGrant(HelperDir(cat), *payload, *sig, presented, now, use_key, gbody, gerr, /*record_use=*/false)) {
        resp.status = 403;
        resp.body = JsonError("ENTITLEMENT", gerr.empty() ? "invalid FreeGrant" : gerr);
        return false;
    }
    const std::string grant_art = gbody.exists("artifact_id") ? gbody["artifact_id"].get_str() : "";
    const std::string grant_model = gbody.exists("model_id") ? gbody["model_id"].get_str() : "";
    if (grant_art != entry.artifact_id.Hex() && grant_model != entry.model_id.Hex()) {
        resp.status = 403;
        resp.body = JsonError("ENTITLEMENT", "grant object mismatch");
        return false;
    }
    const uint32_t gfile = gbody.exists("file_index") ? gbody["file_index"].getInt<uint32_t>() : 0;
    const uint32_t first = gbody.exists("first_piece") ? gbody["first_piece"].getInt<uint32_t>() : 0;
    const uint32_t count = gbody.exists("piece_count") ? gbody["piece_count"].getInt<uint32_t>() : 0;
    if (whole_file) {
        if (gfile != file_index || first != 0 || count < n_pieces) {
            resp.status = 403;
            resp.body = JsonError("ENTITLEMENT", "grant does not cover whole file stream");
            return false;
        }
    } else if (gfile != file_index || count == 0 || piece_index < first || piece_index >= first + count) {
        resp.status = 403;
        resp.body = JsonError("ENTITLEMENT", "piece not in grant range");
        return false;
    }
    // Slot admission runs after this verify and before the use is recorded, so
    // a 429 UPLOAD_SCHEDULER never spends the grant. Other failures still
    // record first and rely on FreeGrantUseGuard.
    if (!record_use) return true;
    const uint64_t charge = FreeGrantChargeBytes(entry, file_index, piece_index, whole_file);
    if (!VerifyHostedFreeGrant(HelperDir(cat), *payload, *sig, presented, now, use_key, gbody, gerr,
                               /*record_use=*/true, charge)) {
        resp.status = 403;
        resp.body = JsonError("ENTITLEMENT", gerr.empty() ? "invalid FreeGrant" : gerr);
        return false;
    }
    return true;
}

//! CheckFreeGrantEntitlement records the grant use once the upload slot is
//! held. A request that then fails (a missing piece of a whole file, a bad
//! subpiece) must not spend the grant: unless the response is a 200, take the
//! use back.
class FreeGrantUseGuard
{
    const ModelCatalog& m_cat;
    const NativeResponse& m_resp;
    std::string m_nonce;
    std::string m_use_key;
    uint64_t m_charge{0};

public:
    FreeGrantUseGuard(const ModelCatalog& cat, const UniValue& gbody, const CatalogEntry& entry, uint32_t file_index,
                      uint32_t piece_index, bool whole_file, const NativeResponse& resp)
        : m_cat{cat}, m_resp{resp}
    {
        if (!gbody.isObject() || !gbody.exists("grant_nonce") || !gbody["grant_nonce"].isStr()) return;
        m_nonce = gbody["grant_nonce"].get_str();
        m_use_key = whole_file ? ("f" + std::to_string(file_index) + ":all")
                               : ("f" + std::to_string(file_index) + ":p" + std::to_string(piece_index));
        m_charge = FreeGrantChargeBytes(entry, file_index, piece_index, whole_file);
    }
    ~FreeGrantUseGuard()
    {
        if (m_nonce.empty() || m_resp.status == 200) return;
        std::string err;
        (void)ReleaseHostedFreeGrantUse(HelperDir(m_cat), m_nonce, m_use_key, m_charge, err);
    }
};

void UnseedSafetyTarget(ModelCatalog& cat, const std::string& hex)
{
    Digest48 id;
    std::string e;
    if (!Digest48::FromHex(hex, id, e)) return;
    (void)cat.Seed(id, false, e);
}

namespace {
std::mutex g_grant_issue_mu;
std::map<std::string, std::vector<int64_t>> g_grant_issue_hits;
int64_t g_grant_issue_pruned_ms{0};
} // namespace

bool AllowGrantIssue(const std::string& peer, int64_t now_ms, std::string& err)
{
    std::lock_guard<std::mutex> lock(g_grant_issue_mu);
    const auto expired = [&](int64_t t) { return now_ms - t > 60000; };
    // Every peer that ever asked for a grant would otherwise keep a key here.
    // Once a minute, drop the peers with no grant inside the window.
    if (now_ms < g_grant_issue_pruned_ms || now_ms - g_grant_issue_pruned_ms > 60000) {
        for (auto it = g_grant_issue_hits.begin(); it != g_grant_issue_hits.end();) {
            auto& times = it->second;
            times.erase(std::remove_if(times.begin(), times.end(), expired), times.end());
            if (times.empty()) it = g_grant_issue_hits.erase(it);
            else ++it;
        }
        g_grant_issue_pruned_ms = now_ms;
    }
    auto& v = g_grant_issue_hits[peer.empty() ? "pq1-peer" : peer];
    v.erase(std::remove_if(v.begin(), v.end(), expired), v.end());
    if (v.size() >= 32) {
        err = "grant issue limited";
        return false;
    }
    v.push_back(now_ms);
    return true;
}

size_t GrantIssueTrackedPeers()
{
    std::lock_guard<std::mutex> lock(g_grant_issue_mu);
    return g_grant_issue_hits.size();
}

void ApplyInboundSafetyRecord(ModelCatalog& cat, const SignedRecordHint& h, int64_t now, UniValue& o)
{
    if (h.kind != RECORD_SAFETY_ADVISORY) return;
    EnsureSafetyBound(HelperDir(cat));
    UniValue decoded;
    std::string err;
    if (!DecodeRecord(h.kind, h.payload, decoded, err)) return;
    bool applied = false;
    (void)GlobalSafety().IngestSigned(decoded, h.provider_id, h.record_id.Hex(), now, applied, err);
    o.pushKV("safety_applied", applied);
    o.pushKV("safety_requires_pin", !applied);
    if (applied && decoded.exists("target_id") && decoded["target_id"].isStr()) {
        UnseedSafetyTarget(cat, decoded["target_id"].get_str());
    }
}

namespace {
// A local catalog row a remote peer may see: seeded, complete, verified, not
// blocked, admitted to the live path and not held back by a release.
bool PeerMayListModel(ModelCatalog& cat, const UniValue& m)
{
    if (!m.exists("seeded") || !m["seeded"].get_bool()) return false;
    if (m.exists("incomplete") && m["incomplete"].get_bool()) return false;
    if (m.exists("bytes_verified") && !m["bytes_verified"].get_bool()) return false;
    if (m.exists("complete") && !m["complete"].get_bool()) return false;
    if (m.exists("model_id") && m["model_id"].isStr() && GlobalSafety().SubjectBlocked(m["model_id"].get_str())) return false;
    if (m.exists("artifact_id") && m["artifact_id"].isStr() && GlobalSafety().SubjectBlocked(m["artifact_id"].get_str())) return false;
    if (m.exists("model_id") && m["model_id"].isStr()) {
        std::string admission_code;
        if (!LivePathAllowed(m["model_id"].get_str(), false, admission_code)) return false;
    }
    if (m.exists("artifact_id") && m["artifact_id"].isStr()) {
        Digest48 aid;
        std::string aerr;
        CatalogEntry served;
        if (Digest48::FromHex(m["artifact_id"].get_str(), aid, aerr) && cat.Find(aid, served) &&
            !PlaintextServeAllowed(cat, served)) {
            return false;
        }
    }
    return true;
}

// createmodelrelease signs the campaign's search record and marks it
// local_catalog, while the campaign holds its model back: the model is not
// seeded and its plaintext is not served, so PeerMayListModel refuses it. The
// record announces the campaign and carries no model bytes, so it stays
// visible to peers unless a safety advisory blocks the model or the live path
// does not admit it.
bool PeerMaySeeReleaseRecord(const ModelSearchRecord& rec)
{
    if (rec.release_id.empty() || !rec.signed_ok) return false;
    if (GlobalSafety().SubjectBlocked(rec.model_id.Hex())) return false;
    if (!rec.artifact_id.IsNull() && GlobalSafety().SubjectBlocked(rec.artifact_id.Hex())) return false;
    std::string admission_code;
    return LivePathAllowed(rec.model_id.Hex(), false, admission_code);
}

// publishbounty signs a BOUNTY search record and marks it local_catalog. The
// bounty_id is not a catalog model, so PeerMayListModel never lists it and
// PeerMaySeeReleaseRecord refuses it (no release_id). ext/search then hid the
// record, a peer's NETWORK searchbounties counted the reply and kept no hit,
// and searchmodels would have kept the same verified record had it been sent.
bool PeerMaySeeBountyRecord(const ModelSearchRecord& rec)
{
    if (rec.object_kind != "BOUNTY" || !rec.signed_ok) return false;
    if (GlobalSafety().SubjectBlocked(rec.model_id.Hex())) return false;
    if (!rec.artifact_id.IsNull() && GlobalSafety().SubjectBlocked(rec.artifact_id.Hex())) return false;
    std::string admission_code;
    return LivePathAllowed(rec.model_id.Hex(), false, admission_code);
}
} // namespace

bool FileStreamMayContinue(ModelCatalog& cat, const Digest48& artifact, const std::string& peer)
{
    // HandlePq1Fd catches what HandleNativeRequest throws, but not what the
    // stream loop throws.
    try {
        CatalogEntry entry;
        std::string admission_code;
        return cat.Find(artifact, entry) &&
               LivePathAllowed(entry.model_id.Hex(), false, admission_code) &&
               entry.seeded && !entry.incomplete && entry.bytes_verified &&
               !GlobalSafety().SubjectBlocked(entry.model_id.Hex()) &&
               !GlobalSafety().SubjectBlocked(entry.artifact_id.Hex()) &&
               PlaintextServeAllowed(cat, entry) &&
               ModelNetAllowlistAdmits(peer);
    } catch (const std::exception&) {
        return false;
    }
}

bool HandleNativeRequest(ModelCatalog& cat, const NativeRequest& req, NativeResponse& resp)
{
    resp = {};
    resp.content_type = "application/json";
    EnsureSafetyBound(HelperDir(cat));
    const std::string root{MODEL_HTTP_ROOT};

    if (req.path == root + "security/mesh") {
        // Existing PQ1 transport owns req.transport_pin. Never use a claimed pin
        // from user-provided headers or the signed application body itself.
        resp.status = 403;
        resp.body = "{\"ok\":false,\"error\":\"SEC_MESH_DENIED\"}";
        if (req.method != "POST" || req.body.size() > security::MAX_MESH_PACKET || req.transport_pin.empty()) return true;
        try {
            const auto directory = security::ResolveSecurityDirectory(security::NativePath((HelperDir(cat) / "security").utf8string()));
            if (!security::fs::exists(directory / "root-pins.json")) return true;
            security::Database db(directory);
            const auto message = security::Parse(req.body, security::MAX_MESH_PACKET);
            resp.body = security::Canonical(security::MeshHandle(db, message, req.transport_pin, security::NowMs()));
            resp.status = 200;
        } catch (...) {
            // Indistinguishable absent, unenrolled, wrong-pin and malformed.
        }
        return true;
    }
    if (req.path == root + "security/evidence") {
        // Only signed public evidence crosses the peer boundary. The PQ1 pin
        // is populated by HandlePq1Fd, never accepted from a body/header.
        resp.status = 403;
        resp.body = "{\"ok\":false,\"error\":\"SEC_PEER_DENIED\"}";
        if (req.method != "POST" || req.body.size() > security::MAX_PEER_BYTES || req.transport_pin.empty()) return true;
        try {
            const auto directory = security::ResolveSecurityDirectory(security::NativePath((HelperDir(cat) / "security").utf8string()));
            if (!security::fs::exists(directory / "root-pins.json")) return true;
            security::Database db(directory);
            const auto request = security::Parse(req.body, security::MAX_PEER_BYTES);
            resp.body = security::Canonical(security::HandlePeerRequest(db, request, req.transport_pin, security::NowMs()));
            resp.status = 200;
        } catch (...) {
            // Unknown subject, private record, bad signature and missing local
            // policy are deliberately indistinguishable to remote callers.
        }
        return true;
    }

    if (req.path.find("btxcapability") != std::string::npos || req.path.find("capability") != std::string::npos ||
        req.path.find("btxlock") != std::string::npos || req.path.find("tensormap") != std::string::npos ||
        req.path.find("hcp") != std::string::npos) {
        UniValue o(UniValue::VOBJ);
        o.pushKV("error", "method not allowed");
        o.pushKV("allow", "GET, HEAD");
        o.pushKV("public_runtime_rpc", false);
        o.pushKV("automatic_spend_atoms", 0);
        resp.status = 405;
        resp.body = o.write();
        return true;
    }
    if (req.path == root + "hello") {
        UniValue o(UniValue::VOBJ);
        o.pushKV("schema_version", 2);
        o.pushKV("protocol", 2);
        o.pushKV("suite", "pq1");
        o.pushKV("group", "MLKEM768");
        o.pushKV("cipher", "TLS_AES_256_GCM_SHA384");
        o.pushKV("sigalg", "mldsa44");
        o.pushKV("automatic_spend_atoms", 0);
        o.pushKV("full_file_stream_v1", true);
        o.pushKV("capability", FULL_FILE_STREAM_V1);
        o.pushKV("capabilities", HelloCapabilityArrayMaybeIntersect(UniValue(UniValue::VOBJ)));
        o.pushKV("subpiece_v1", true);
        o.pushKV("quic", false);
        FileStreamCaps caps;
        caps.random_piece_access = true;
        caps.sequential_file_stream = true;
        o.pushKV("delivery", FileStreamCapsJson(caps));
        o.pushKV("note", "A BTX node already has compute. BTX gives it models and money.");
        resp.body = o.write();
        resp.status = 200;
        return true;
    }
    const std::string man = root + "manifests/";
    if (req.method == "GET" && req.path.rfind(man, 0) == 0) {
        Digest48 id;
        std::string err;
        UniValue manij;
        if (!Digest48::FromHex(req.path.substr(man.size()), id, err) || !cat.GetManifest(id, manij, err)) {
            resp.status = 404;
            resp.body = JsonError("NOT_FOUND", err);
            return true;
        }
        CatalogEntry served;
        if (!cat.Find(id, served)) {
            resp.status = 404;
            resp.body = JsonError("NOT_FOUND", "not seeded");
            return true;
        }
        {
            std::string admission_code;
            if (!LivePathAllowed(served.model_id.Hex(), false, admission_code)) {
                resp.status = 403;
                resp.body = JsonError(admission_code, "admission denied");
                return true;
            }
        }
        if (!served.seeded || served.incomplete || !served.bytes_verified ||
            GlobalSafety().SubjectBlocked(served.model_id.Hex()) ||
            GlobalSafety().SubjectBlocked(served.artifact_id.Hex())) {
            resp.status = 404;
            resp.body = JsonError("NOT_FOUND", "not seeded");
            return true;
        }
        if (!manij.exists("complete")) {
            manij.pushKV("complete", served.seeded && !served.incomplete);
        }
        resp.body = manij.write();
        resp.status = 200;
        return true;
    }
    const std::string pieces_pfx = root + "transfers/";
    if (req.method == "GET" && req.path.rfind(pieces_pfx, 0) == 0) {
        std::string rest = req.path.substr(pieces_pfx.size());
        const auto p1 = rest.find("/pieces/");
        if (p1 == std::string::npos) {
            resp.status = 400;
            resp.body = JsonError("BAD_PATH", "expected /pieces/");
            return true;
        }
        const std::string xfer = rest.substr(0, p1);
        const std::string fp = rest.substr(p1 + 8);
        const auto slash = fp.find('/');
        if (slash == std::string::npos) {
            resp.status = 400;
            resp.body = JsonError("BAD_PATH", "file/piece");
            return true;
        }
        const uint32_t file_index = static_cast<uint32_t>(std::strtoul(fp.c_str(), nullptr, 10));
        const uint32_t piece_index = static_cast<uint32_t>(std::strtoul(fp.c_str() + slash + 1, nullptr, 10));
        CatalogEntry entry;
        std::string err;
        Digest48 artifact;
        bool found = Digest48::FromHex(xfer, artifact, err) && cat.Find(artifact, entry);
        if (!found) {
            resp.status = 404;
            resp.body = JsonError("NOT_FOUND", "no artifact");
            return true;
        }
        {
            std::string admission_code;
            if (!LivePathAllowed(entry.model_id.Hex(), false, admission_code)) {
                resp.status = 403;
                resp.body = JsonError(admission_code, "admission denied");
                return true;
            }
        }
        if (!entry.seeded || entry.incomplete || !entry.bytes_verified ||
            GlobalSafety().SubjectBlocked(entry.model_id.Hex()) ||
            GlobalSafety().SubjectBlocked(entry.artifact_id.Hex())) {
            resp.status = 404;
            resp.body = JsonError("NOT_FOUND", "not seeded");
            return true;
        }
        if (!PlaintextServeAllowed(cat, entry)) {
            resp.status = 404;
            resp.body = JsonError("NOT_FOUND", "not seeded");
            return true;
        }
        if (!ModelNetAllowlistAdmits(ModelNetAllowlistPeer(req))) {
            resp.status = 403;
            resp.body = JsonError("ALLOWLIST", "identity is outside the ModelNet allowlist");
            return true;
        }
        UniValue gbody;
        if (!CheckFreeGrantEntitlement(cat, req, entry, file_index, piece_index, /*whole_file=*/false, 0, gbody, resp,
                                       /*record_use=*/false)) {
            return true;
        }
        std::vector<unsigned char> bytes;
        std::vector<Digest48> proof;
        uint64_t file_size = 0;
        if (!cat.GetVerifiedPiece(entry.artifact_id, file_index, piece_index, bytes, proof, file_size, err)) {
            resp.status = 404;
            resp.body = JsonError("MISSING_PIECE", err);
            return true;
        }
        if (!AllowModelSeedBytes(cat, bytes.size())) {
            resp.status = 429;
            resp.body = JsonError("RESOURCE_GOVERNOR", "background upload budget exhausted");
            resp.headers.emplace_back("Retry-After", "1");
            return true;
        }
        // The pacing above can wait for seconds. Take the slot after it: a request
        // waiting for upload budget must not hold one of its peer's few slots, or
        // the peer's other pieces get a 429 instead of a slower reply. The grant
        // use is recorded last, so that no 429 spends it.
        std::string upload_err;
        auto upload_lease = ModelUploadLease::Acquire(ModelNetAllowlistPeer(req), OriginRateNetgroup(req),
                                                     bytes.size(), upload_err);
        if (!upload_lease) {
            resp.status = 429;
            resp.body = JsonError("UPLOAD_SCHEDULER", upload_err.empty() ? "upload slots full" : upload_err);
            resp.headers.emplace_back("Retry-After", "1");
            return true;
        }
        if (!CheckFreeGrantEntitlement(cat, req, entry, file_index, piece_index, /*whole_file=*/false, 0, gbody, resp,
                                       /*record_use=*/true)) {
            return true;
        }
        const FreeGrantUseGuard grant_use{cat, gbody, entry, file_index, piece_index, /*whole_file=*/false, resp};
        std::string proof_csv;
        for (size_t i = 0; i < proof.size(); ++i) {
            if (i) proof_csv += ",";
            proof_csv += proof[i].Hex();
        }
        const std::string pieces_root = file_index < entry.core.files.size() ? entry.core.files[file_index].pieces_root.Hex() : "";
        resp.status = 200;
        resp.binary = true;
        resp.content_type = "application/octet-stream";
        resp.body.assign(bytes.begin(), bytes.end());
        resp.headers.emplace_back("X-BTX-Artifact-Id", entry.artifact_id.Hex());
        resp.headers.emplace_back("X-BTX-File-Index", std::to_string(file_index));
        resp.headers.emplace_back("X-BTX-Piece-Index", std::to_string(piece_index));
        resp.headers.emplace_back("X-BTX-File-Size", std::to_string(file_size));
        resp.headers.emplace_back("X-BTX-Pieces-Root", pieces_root);
        const std::string sp_off = RequestHeader(req, "X-BTX-Subpiece-Offset");
        const std::string sp_len = RequestHeader(req, "X-BTX-Subpiece-Length");
        if (!sp_off.empty() || !sp_len.empty()) {
            SubpieceRequest spreq;
            spreq.artifact_id = entry.artifact_id.Hex();
            spreq.file_index = file_index;
            spreq.piece_index = piece_index;
            spreq.offset = std::strtoull(sp_off.c_str(), nullptr, 10);
            spreq.length = sp_len.empty() ? SUBPIECE_SIZE : std::strtoull(sp_len.c_str(), nullptr, 10);
            std::string sperr;
            if (!ValidateSubpieceRequest(spreq, file_size, sperr)) {
                resp.status = 400;
                resp.body = JsonError("SUBPIECE", sperr);
                resp.binary = false;
                resp.content_type = "application/json";
                return true;
            }
            if (spreq.offset + spreq.length > bytes.size()) {
                resp.status = 400;
                resp.body = JsonError("SUBPIECE", "subpiece out of piece");
                resp.binary = false;
                resp.content_type = "application/json";
                return true;
            }
            resp.body.assign(bytes.begin() + static_cast<std::ptrdiff_t>(spreq.offset),
                             bytes.begin() + static_cast<std::ptrdiff_t>(spreq.offset + spreq.length));
            resp.headers.emplace_back("X-BTX-Capability", SUBPIECE_V1);
            resp.headers.emplace_back("X-BTX-Subpiece-Offset", std::to_string(spreq.offset));
            resp.headers.emplace_back("X-BTX-Subpiece-Length", std::to_string(spreq.length));
            // Subpieces are delivery slices. Proof is advertised only for a full piece.
        } else {
            resp.headers.emplace_back("X-BTX-Proof", proof_csv);
        }
        if (entry.incomplete || !entry.bytes_verified) {
            g_swarm.bytes_served_while_partial.fetch_add(resp.body.size());
            g_swarm.partial_seeded_pieces.fetch_add(1);
        }
        {
            std::string nerr;
            (void)cat.NoteUsefulBytes(entry.artifact_id, static_cast<int64_t>(resp.body.size()), 0, nerr);
        }
        // HandlePq1Fd owns this response through SslWriteAll. An error, stop or
        // exception destroys it and releases the slot, just like a full send.
        resp.upload_lease = std::move(upload_lease);
        return true;
    }
    const std::string files_pfx = root + "files/";
    if (req.method == "GET" && req.path.rfind(files_pfx, 0) == 0) {
        const std::string rest = req.path.substr(files_pfx.size());
        const auto slash = rest.find('/');
        if (slash == std::string::npos) {
            resp.status = 400;
            resp.body = JsonError("BAD_PATH", "expected /files/{artifact}/{file}");
            return true;
        }
        std::string err;
        Digest48 artifact;
        if (!Digest48::FromHex(rest.substr(0, slash), artifact, err)) {
            resp.status = 400;
            resp.body = JsonError("BAD_PATH", err);
            return true;
        }
        const uint32_t file_index = static_cast<uint32_t>(std::strtoul(rest.c_str() + slash + 1, nullptr, 10));
        CatalogEntry entry;
        if (!cat.Find(artifact, entry)) {
            resp.status = 404;
            resp.body = JsonError("NOT_FOUND", "not seeded");
            return true;
        }
        {
            std::string admission_code;
            if (!LivePathAllowed(entry.model_id.Hex(), false, admission_code)) {
                resp.status = 403;
                resp.body = JsonError(admission_code, "admission denied");
                return true;
            }
        }
        if (!entry.seeded || entry.incomplete || !entry.bytes_verified ||
            GlobalSafety().SubjectBlocked(entry.model_id.Hex()) ||
            GlobalSafety().SubjectBlocked(entry.artifact_id.Hex())) {
            resp.status = 404;
            resp.body = JsonError("NOT_FOUND", "not seeded");
            return true;
        }
        if (file_index >= entry.core.files.size()) {
            resp.status = 404;
            resp.body = JsonError("NOT_FOUND", "no file");
            return true;
        }
        if (!PlaintextServeAllowed(cat, entry)) {
            resp.status = 404;
            resp.body = JsonError("NOT_FOUND", "not seeded");
            return true;
        }
        const uint64_t file_size = entry.core.files[file_index].size;
        // The retriever asks for a whole-file stream only up to
        // FULL_FILE_STREAM_MAX_BYTES. A larger file goes by piece GETs, which
        // pass the upload scheduler; a stream would hold this worker for every
        // piece of it.
        if (file_size > FULL_FILE_STREAM_MAX_BYTES) {
            resp.status = 413;
            resp.body = JsonError("FILE_TOO_LARGE", "whole-file stream is limited to 64 MiB; fetch the pieces");
            return true;
        }
        const uint32_t n_pieces = file_size == 0 ? 1u : static_cast<uint32_t>((file_size + PIECE_SIZE - 1) / PIECE_SIZE);
        if (!ModelNetAllowlistAdmits(ModelNetAllowlistPeer(req))) {
            resp.status = 403;
            resp.body = JsonError("ALLOWLIST", "identity is outside the ModelNet allowlist");
            return true;
        }
        UniValue gbody;
        if (!CheckFreeGrantEntitlement(cat, req, entry, file_index, 0, /*whole_file=*/true, n_pieces, gbody, resp,
                                       /*record_use=*/false)) {
            return true;
        }
        std::shared_ptr<ModelUploadLease> upload_lease;
        std::string peer = ModelNetAllowlistPeer(req);
        std::string ng = OriginRateNetgroup(req);
        if (file_size != 0) {
            std::string serr;
            if (!GlobalOriginStampede().Allow(peer, ng, ConnNowMs(), serr)) {
                resp.status = 429;
                resp.body = JsonError("ORIGIN_STAMPEDE", serr);
                return true;
            }
            upload_lease = ModelUploadLease::Acquire(peer, ng, file_size, serr);
            if (!upload_lease) {
                resp.status = 429;
                resp.body = JsonError("UPLOAD_SCHEDULER", serr.empty() ? "upload slots full" : serr);
                resp.headers.emplace_back("Retry-After", "1");
                return true;
            }
        }
        if (!CheckFreeGrantEntitlement(cat, req, entry, file_index, 0, /*whole_file=*/true, n_pieces, gbody, resp,
                                       /*record_use=*/true)) {
            return true;
        }
        const FreeGrantUseGuard grant_use{cat, gbody, entry, file_index, 0, /*whole_file=*/true, resp};
        if (file_size == 0) {
            resp.status = 200;
            resp.binary = true;
            resp.content_type = "application/octet-stream";
            resp.stream_verified_file = true;
            resp.stream_artifact = entry.artifact_id;
            resp.stream_file_index = file_index;
            resp.stream_n_pieces = 0;
            resp.stream_file_size = 0;
            resp.headers.emplace_back("X-BTX-Artifact-Id", entry.artifact_id.Hex());
            resp.headers.emplace_back("X-BTX-File-Index", std::to_string(file_index));
            resp.headers.emplace_back("X-BTX-File-Size", "0");
            resp.headers.emplace_back("X-BTX-Pieces-Root", entry.core.files[file_index].pieces_root.Hex());
            resp.headers.emplace_back("X-BTX-Capability", FULL_FILE_STREAM_V1);
            return true;
        }
        resp.status = 200;
        resp.binary = true;
        resp.content_type = "application/octet-stream";
        resp.stream_verified_file = true;
        resp.stream_artifact = entry.artifact_id;
        resp.stream_file_index = file_index;
        resp.stream_n_pieces = n_pieces;
        resp.stream_file_size = file_size;
        resp.headers.emplace_back("X-BTX-Artifact-Id", entry.artifact_id.Hex());
        resp.headers.emplace_back("X-BTX-File-Index", std::to_string(file_index));
        resp.headers.emplace_back("X-BTX-File-Size", std::to_string(file_size));
        resp.headers.emplace_back("X-BTX-Pieces-Root", entry.core.files[file_index].pieces_root.Hex());
        resp.headers.emplace_back("X-BTX-Capability", FULL_FILE_STREAM_V1);
        // Whole-file streaming shares the same bounded slot budget as pieces.
        resp.upload_lease = std::move(upload_lease);
        GlobalOriginStampede().NoteSuccess(peer);
        return true;
    }
    if (req.path == root + "availability" && req.method == "POST") {
        UniValue o(UniValue::VOBJ);
        o.pushKV("schema_version", 2);
        o.pushKV("network", g_native_network);
        UniValue listed;
        cat.List(listed);
        UniValue pub(UniValue::VOBJ);
        pub.pushKV("schema_version", 2);
        pub.pushKV("coverage", "incomplete");
        UniValue models(UniValue::VARR);
        // A peer reads a body of at most MAX_RPC_BODY. List the models that fit.
        size_t used = o.write().size() + pub.write().size() + 256;
        bool truncated = false;
        if (listed.exists("models")) {
            for (const auto& m : listed["models"].getValues()) {
                if (!PeerMayListModel(cat, m)) continue;
                UniValue one = m;
                if (one.exists("files") && one["files"].isArray()) {
                    UniValue files(UniValue::VARR);
                    for (const auto& f : one["files"].getValues()) {
                        UniValue ff = f;
                        if (f.exists("ranges")) {
                            std::vector<PieceRange> rs;
                            std::string rerr;
                            if (ParsePieceRangesJson(f["ranges"], rs, rerr)) {
                                ff.pushKV("range_pairs", PieceRangesToPairsJson(rs));
                            }
                        }
                        files.push_back(ff);
                    }
                    one.pushKV("files", files);
                }
                if (!one.exists("observed_sources") || one["observed_sources"].getInt<int>() == 0) {
                    one.pushKV("observed_sources", 1);
                }
                const bool complete = one.exists("complete") && one["complete"].get_bool();
                one.pushKV("complete", complete);
                if (!complete) {
                    one.pushKV("partial", true);
                }
                const size_t bytes = one.write().size() + 1;
                if (used + bytes > MAX_RPC_BODY) {
                    truncated = true;
                    break;
                }
                used += bytes;
                models.push_back(one);
            }
        }
        pub.pushKV("models", models);
        pub.pushKV("local_count", static_cast<int>(models.size()));
        if (truncated) pub.pushKV("truncated", true);
        o.pushKV("local", pub);
        resp.body = o.write();
        return true;
    }
    if (req.path == root + "ext/pex" && req.method == "POST") {
        UniValue body;
        if (!body.read(req.body) || !body.isObject()) {
            resp.status = 400;
            resp.body = JsonError("BAD_JSON", "pex body");
            return true;
        }
        std::string err;
        std::vector<ProviderHint> accepted;
        const int64_t now = static_cast<int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
        std::string from = OriginRatePeer(req);
        {
            std::lock_guard<std::mutex> lock(g_swarm.pex_mu);
            if (!g_swarm.pex.Ingest(from, body, now, accepted, err)) {
                resp.status = 400;
                resp.body = JsonError("PEX_REJECT", err);
                return true;
            }
            g_swarm.pex_received.store(g_swarm.pex.Stats().received);
            g_swarm.pex_accepted.store(g_swarm.pex.Stats().accepted);
            g_swarm.providers_known = static_cast<int>(g_swarm.pex.Recent(now).size());
        }
        UniValue o(UniValue::VOBJ);
        o.pushKV("schema_version", 2);
        o.pushKV("accepted", static_cast<int>(accepted.size()));
        o.pushKV("authoritative", false);
        o.pushKV("note", "hints only; PQ1 still required");
        {
            std::lock_guard<std::mutex> lock(g_swarm.pex_mu);
            UniValue adv = g_swarm.pex.Advertise(now, PEX_MAX_RECORDS_PER_MESSAGE);
            if (adv.exists("providers")) o.pushKV("providers", adv["providers"]);
        }
        resp.body = o.write();
        return true;
    }
    if (req.path == root + "ext/rendezvous" && req.method == "POST") {
        UniValue body;
        if (!body.read(req.body) || !body.isObject()) {
            resp.status = 400;
            resp.body = JsonError("BAD_JSON", "rendezvous body");
            return true;
        }
        std::string err;
        const std::string endpoint = body.exists("endpoint") ? body["endpoint"].get_str() : "";
        const std::string expected = body.exists("expected_service_id") ? body["expected_service_id"].get_str() : "";
        const std::string presented = body.exists("service_id") ? body["service_id"].get_str() : "";
        if (!ValidateRendezvous(endpoint, expected, presented, err)) {
            resp.status = 403;
            resp.body = JsonError("RENDEZVOUS_REJECT", err);
            return true;
        }
        UniValue o(UniValue::VOBJ);
        o.pushKV("schema_version", 2);
        o.pushKV("ok", true);
        o.pushKV("pq1_required", true);
        o.pushKV("classical_fallback", false);
        resp.body = o.write();
        return true;
    }
    if (req.path == root + "ext/relay/connect" && req.method == "POST") {
        UniValue body;
        if (!body.read(req.body) || !body.isObject()) {
            resp.status = 400;
            resp.body = JsonError("BAD_JSON", "relay body");
            return true;
        }
        RelayConnectRequest rr;
        rr.endpoint = (body.exists("endpoint") && body["endpoint"].isStr()) ? body["endpoint"].get_str() : "";
        rr.expected_service_id = body.exists("expected_service_id") && body["expected_service_id"].isStr()
                                     ? body["expected_service_id"].get_str() : "";
        rr.presented_service_id = body.exists("service_id") && body["service_id"].isStr()
                                        ? body["service_id"].get_str() : "";
        rr.reservation_id = body.exists("reservation_id") && body["reservation_id"].isStr()
                                ? body["reservation_id"].get_str() : "";
        std::string err;
        if (!ValidateRelayConnect(rr, g_swarm.relay, err)) {
            resp.status = 403;
            resp.body = JsonError("RELAY_REJECT", err);
            return true;
        }
        RelayReservation rsvp;
        std::shared_ptr<void> relay_conn;
        {
            std::lock_guard<std::mutex> lock(g_swarm.conn_mu);
            if (!g_swarm.relays.Get(rr.reservation_id, rsvp)) {
                err = "no reservation";
            } else if (rsvp.relay_endpoint != rr.endpoint) {
                err = "endpoint mismatch";
            } else if (!rr.presented_service_id.empty() && rr.presented_service_id != rsvp.service_id) {
                err = "identity mismatch";
            } else if (!g_swarm.relays.AllowForward(rr.reservation_id, 0, ConnNowMs(), err)) {
                // err already set
            } else {
                err.clear();
                relay_conn = std::shared_ptr<void>(nullptr, [id = rr.reservation_id](void*) {
                    std::lock_guard<std::mutex> lock(g_swarm.conn_mu);
                    g_swarm.relays.CloseConn(id);
                });
            }
        }
        if (!err.empty()) {
            resp.status = 403;
            resp.body = JsonError("RELAY_REJECT", err);
            return true;
        }
        std::string host;
        uint16_t port = 0;
        if (!SplitListenBind(rr.endpoint, host, port)) {
            resp.status = 400;
            resp.body = JsonError("BAD_ENDPOINT", "host:port");
            return true;
        }
        if (S3HostBlockedAsMetadata(host)) {
            resp.status = 403;
            resp.body = JsonError("RELAY_REJECT", "relay dial target blocked");
            return true;
        }
        resp.status = 200;
        UniValue o(UniValue::VOBJ);
        o.pushKV("schema_version", 2);
        o.pushKV("ok", true);
        o.pushKV("inner_pq1", true);
        o.pushKV("relay_impersonation", false);
        resp.body = o.write();
        resp.splice_tcp = true;
        resp.splice_host = host;
        resp.splice_port = port;
        resp.splice_reservation_id = rr.reservation_id;
        resp.relay_conn = std::move(relay_conn);
        return true;
    }
    if (req.path == root + "ext/autonat/probe" && req.method == "POST") {
        UniValue body;
        if (!body.read(req.body) || !body.isObject()) {
            resp.status = 400;
            resp.body = JsonError("BAD_JSON", "probe body");
            return true;
        }
        DialbackRequest dr;
        dr.request_id = body.exists("request_id") ? body["request_id"].get_str() : "";
        dr.candidate = body.exists("candidate") ? body["candidate"].get_str() : "";
        dr.requester = OriginRatePeer(req).substr(0, 64);
        dr.requester_netgroup = OriginRateNetgroup(req).substr(0, 64);
        dr.now_ms = ConnNowMs();
        std::string err;
        std::lock_guard<std::mutex> lock(g_swarm.conn_mu);
        if (!g_swarm.reach.AdmitProbe(dr, err)) {
            resp.status = 400;
            resp.body = JsonError("PROBE_REJECT", err);
            return true;
        }
        g_swarm.reach.FinishProbe();
        UniValue o(UniValue::VOBJ);
        o.pushKV("schema_version", 2);
        o.pushKV("ok", true);
        o.pushKV("would_dial", true);
        o.pushKV("pq1_required", true);
        o.pushKV("scanner", false);
        resp.body = o.write();
        return true;
    }
    if (req.path == root + "ext/autonat/report" && req.method == "POST") {
        resp.status = 403;
        resp.body = JsonError("OWNER_ONLY", "autonat reports are unix-rpc only");
        return true;
    }
    if (req.path == root + "ext/relay/reserve" && req.method == "POST") {
        UniValue body;
        if (!body.read(req.body) || !body.isObject()) {
            resp.status = 400;
            resp.body = JsonError("BAD_JSON", "reserve body");
            return true;
        }
        if (!g_swarm.relay) {
            resp.status = 403;
            resp.body = JsonError("RELAY_DISABLED", "relay reservations require -modelrelay");
            return true;
        }
        if (req.peer_addr.empty()) {
            resp.status = 403;
            resp.body = JsonError("RESERVE_REJECT", "relay reservations require a transport peer");
            return true;
        }
        const std::string endpoint = body.exists("relay_endpoint") ? body["relay_endpoint"].get_str() : "";
        std::string host;
        uint16_t port = 0;
        if (!SplitListenBind(endpoint, host, port) || port != DEFAULT_MODEL_PORT) {
            resp.status = 403;
            resp.body = JsonError("RESERVE_REJECT", "relay_endpoint must be host:29447");
            return true;
        }
        if (!req.peer_addr.empty() && host != req.peer_addr) {
            resp.status = 403;
            resp.body = JsonError("RESERVE_REJECT", "relay_endpoint host must match transport peer");
            return true;
        }
        RelayReservation out;
        std::string err;
        std::lock_guard<std::mutex> lock(g_swarm.conn_mu);
        if (!g_swarm.relays.Reserve(req.transport_pin.empty() ? req.peer_addr : req.transport_pin,
                                    req.peer_netgroup.empty() ? req.peer_addr : req.peer_netgroup,
                                    endpoint,
                                    ConnNowMs(), out, err)) {
            resp.status = 403;
            resp.body = JsonError("RESERVE_REJECT", err);
            return true;
        }
        UniValue o(UniValue::VOBJ);
        o.pushKV("schema_version", 2);
        o.pushKV("reservation_id", out.reservation_id);
        o.pushKV("expiry_ms", out.expiry_ms);
        o.pushKV("byte_ceiling", static_cast<int>(out.byte_ceiling));
        o.pushKV("inner_pq1", true);
        o.pushKV("automatic_spend_atoms", 0);
        resp.body = o.write();
        return true;
    }
    if (req.path == root + "ext/holepunch" && req.method == "POST") {
        UniValue body;
        if (!body.read(req.body) || !body.isObject()) {
            resp.status = 400;
            resp.body = JsonError("BAD_JSON", "holepunch body");
            return true;
        }
        std::vector<std::string> local, remote;
        if (body.exists("local") && body["local"].isArray()) {
            for (const auto& v : body["local"].getValues()) {
                if (v.isStr()) local.push_back(v.get_str());
            }
        }
        if (body.exists("remote") && body["remote"].isArray()) {
            for (const auto& v : body["remote"].getValues()) {
                if (v.isStr()) remote.push_back(v.get_str());
            }
        }
        PunchPlan plan;
        std::string err;
        const int64_t rtt = body.exists("rtt_ms") ? body["rtt_ms"].getInt<int64_t>() : 40;
        if (!PlanHolePunch(local, remote, ConnNowMs(), rtt, plan, err)) {
            resp.status = 400;
            resp.body = JsonError("PUNCH_REJECT", err);
            return true;
        }
        const bool direct = body.exists("direct") && body["direct"].get_bool();
        const bool pq1 = body.exists("pq1") && body["pq1"].get_bool();
        const bool ident = body.exists("identity") && body["identity"].get_bool();
        g_swarm.hole_punch_attempts.fetch_add(1);
        const PunchResult pr = RecordPunchAttempt(plan, direct, pq1, ident, false);
        if (pr == PunchResult::DIRECT_OK) g_swarm.hole_punch_successes.fetch_add(1);
        UniValue o(UniValue::VOBJ);
        o.pushKV("schema_version", 2);
        o.pushKV("result", pr == PunchResult::DIRECT_OK ? "direct" : (pr == PunchResult::RETAIN_RELAY ? "relay" : "retry"));
        o.pushKV("pq1_required", true);
        o.pushKV("classical_fallback", false);
        o.pushKV("relay_skips_identity", false);
        resp.body = o.write();
        return true;
    }
    if (req.path == root + "ext/providers/put" && req.method == "POST") {
        UniValue body;
        if (!body.read(req.body) || !body.isObject()) {
            resp.status = 400;
            resp.body = JsonError("BAD_JSON", "provider body");
            return true;
        }
        ProviderRecord rec;
        std::string err;
        if (!ProviderRecordFromJson(body, rec, err)) {
            resp.status = 400;
            resp.body = JsonError("PROVIDER_TYPE", err);
            return true;
        }
        std::string origin = req.peer_addr;
        if (origin.empty()) origin = req.transport_pin;
        if (origin.empty()) {
            const std::string from = RequestHeader(req, "X-BTX-From");
            origin = from.empty() ? "anonymous" : from;
        }
        std::lock_guard<std::mutex> lock(g_swarm.conn_mu);
        if (!g_swarm.providers.Put(rec, ConnNowMs(), err, origin)) {
            resp.status = 403;
            resp.body = JsonError("PROVIDER_REJECT", err);
            return true;
        }
        UniValue o(UniValue::VOBJ);
        o.pushKV("schema_version", 2);
        o.pushKV("ok", true);
        o.pushKV("inference", false);
        resp.body = o.write();
        return true;
    }
    if (req.path == root + "ext/providers/get" && req.method == "POST") {
        UniValue body;
        if (!body.read(req.body) || !body.isObject()) {
            resp.status = 400;
            resp.body = JsonError("BAD_JSON", "get body");
            return true;
        }
        Digest48 id;
        std::string err;
        if (!body.exists("resource") || !Digest48::FromHex(body["resource"].get_str(), id, err)) {
            resp.status = 400;
            resp.body = JsonError("INVALID_PARAMETER", err);
            return true;
        }
        std::lock_guard<std::mutex> lock(g_swarm.conn_mu);
        const auto found = g_swarm.providers.Get(id, ConnNowMs());
        g_swarm.last_provider_lookup.store(static_cast<int>(ConnNowMs() / 1000));
        g_swarm.provider_records_found.store(static_cast<int>(found.size()));
        UniValue arr(UniValue::VARR);
        for (const auto& r : found) arr.push_back(ProviderRecordToJson(r));
        UniValue o(UniValue::VOBJ);
        o.pushKV("schema_version", 2);
        o.pushKV("records", arr);
        o.pushKV("authoritative", false);
        resp.body = o.write();
        return true;
    }
    if (req.path == root + "ext/search" && req.method == "POST") {
        UniValue body;
        if (!body.read(req.body) || !body.isObject()) {
            resp.status = 400;
            resp.body = JsonError("BAD_JSON", "search body");
            return true;
        }
        if (body.write().size() > SEARCH_QUERY_BYTES_MAX) {
            resp.status = 413;
            resp.body = JsonError("QUERY_TOO_LARGE", "max query bytes");
            return true;
        }
        std::string qid = body.exists("query_id") ? body["query_id"].get_str() : "";
        int ttl = body.exists("ttl") ? body["ttl"].getInt<int>() : SEARCH_TTL_DEFAULT;
        if (ttl > SEARCH_TTL_MAX) ttl = SEARCH_TTL_MAX;
        EnsureSearchBound();
        std::lock_guard<std::mutex> lock(g_search_mu);
        if (!qid.empty() && !g_search_dedupe.Admit(qid)) {
            UniValue o = SearchResponseJson(qid, "local", {}, true);
            o.pushKV("duplicate", true);
            resp.body = o.write();
            return true;
        }
        SearchQuery q;
        std::string err;
        if (!ParseSearchQuery(body, q, err)) {
            resp.status = 400;
            resp.body = JsonError("INVALID_PARAMETER", err);
            return true;
        }
        q.scope = SearchScope::LOCAL;
        auto hits = g_search_idx.Search(q, ConnNowMs());
        // Search() applied offset and limit to every row. Whether more follow is
        // decided before rows are hidden below: the peer's next offset counts the
        // unfiltered rows, and a short page would stop its pager on this page.
        bool truncated = static_cast<int>(hits.size()) >= q.limit;
        // IngestCatalogIntoSearch adds every local catalog row to the index
        // with no peer filter. A peer may only see the rows PeerMayListModel
        // allows, as the availability and ext/resolve routes already enforce.
        // Records signed by other publishers are not local_catalog and are
        // unaffected. This node's own signed records are local_catalog; a
        // release campaign's record passes PeerMaySeeReleaseRecord, and a
        // published bounty passes PeerMaySeeBountyRecord.
        {
            UniValue listed;
            cat.List(listed);
            std::set<std::string> listable;
            if (listed.exists("models")) {
                for (const auto& m : listed["models"].getValues()) {
                    if (PeerMayListModel(cat, m) && m.exists("model_id") &&
                        m["model_id"].isStr()) {
                        listable.insert(m["model_id"].get_str());
                    }
                }
            }
            hits.erase(std::remove_if(hits.begin(), hits.end(),
                           [&](const SearchHit& h) {
                               return h.rec.local_catalog &&
                                      !listable.count(h.rec.model_id.Hex()) &&
                                      !PeerMaySeeReleaseRecord(h.rec) &&
                                      !PeerMaySeeBountyRecord(h.rec);
                           }),
                       hits.end());
        }
        const std::string reply_id = qid.empty() ? NewSearchQueryId() : qid;
        // A peer reads a body of at most MAX_RPC_BODY. Send the hits that fit;
        // the rest is the next page.
        size_t used = SearchResponseJson(reply_id, "local", {}, true).write().size() + 256;
        size_t keep = 0;
        for (const auto& h : hits) {
            const size_t one = SearchResultCard(h).write().size() + SearchRecordToJson(h.rec).write().size() + 2;
            if (used + one > MAX_RPC_BODY) break;
            used += one;
            ++keep;
        }
        if (keep < hits.size()) {
            hits.resize(keep);
            truncated = true;
        }
        UniValue o = SearchResponseJson(reply_id, "local", hits, truncated);
        o.pushKV("ttl_remaining", std::max(0, ttl - 1));
        o.pushKV("forward", ShouldForwardSearch(ttl - 1, 1));
        o.pushKV("authoritative", false);
        o.pushKV("node_model_index", true);
        resp.body = o.write();
        return true;
    }
    if (req.path == root + "ext/feed" && req.method == "POST") {
        EnsureEconomy(cat);
        UniValue body;
        if (!body.read(req.body) || !body.isObject()) {
            resp.status = 400;
            resp.body = JsonError("BAD_JSON", "feed body");
            return true;
        }
        FeedQuery fq;
        if (body.exists("mode")) {
            if (!body["mode"].isStr()) {
                resp.status = 400;
                resp.body = JsonError("BAD_JSON", "mode");
                return true;
            }
            ParseFeedMode(body["mode"].get_str(), fq.mode);
        }
        if (body.exists("limit")) {
            if (!body["limit"].isNum()) {
                resp.status = 400;
                resp.body = JsonError("BAD_JSON", "limit");
                return true;
            }
            try {
                fq.limit = body["limit"].getInt<int>();
            } catch (const std::exception&) {
                resp.status = 400;
                resp.body = JsonError("BAD_JSON", "limit");
                return true;
            }
        }
        if (body.exists("cursor")) {
            if (!body["cursor"].isStr()) {
                resp.status = 400;
                resp.body = JsonError("BAD_JSON", "cursor");
                return true;
            }
            fq.cursor = body["cursor"].get_str();
        }
        fq.scope = SearchScope::LOCAL;
        // The feed records a model event for every local catalog row that
        // IngestCatalogIntoSearch put into the index, with no peer filter. A
        // peer may only see the models PeerMayListModel allows, as ext/search,
        // query, availability and ext/resolve enforce. Published signed
        // records are unaffected.
        std::set<std::string> local_models, listable;
        {
            UniValue listed;
            cat.List(listed);
            if (listed.exists("models")) {
                for (const auto& m : listed["models"].getValues()) {
                    if (!m.exists("model_id") || !m["model_id"].isStr()) continue;
                    local_models.insert(m["model_id"].get_str());
                    if (PeerMayListModel(cat, m)) listable.insert(m["model_id"].get_str());
                }
            }
        }
        std::lock_guard<std::mutex> lock(g_search_mu);
        std::string next;
        // This is a peer route. Funding events come only from local pledges and from
        // btxd's join against the local wallets, and the wallet join also sets
        // confirmed funding, wallet_local_state and the refund state of a card.
        // Serve neither to a peer.
        std::vector<FeedEvent> items;
        for (auto& ev : g_feed.Query(fq, ConnNowMs(), next)) {
            if (ev.event_type == FeedEventType::RELEASE_FUNDING_CHANGED ||
                ev.event_type == FeedEventType::RELEASE_FUNDED) continue;
            if (FeedHidesModel(ev.model_id, ev.rec)) continue;
            // These events carry the model's index row. Release campaign and
            // funding events stay: a release card is announced to peers before
            // its model is published.
            const bool carries_row{ev.event_type == FeedEventType::MODEL_PUBLISHED ||
                                   ev.event_type == FeedEventType::MODEL_METADATA_UPDATED ||
                                   ev.event_type == FeedEventType::MODEL_BECAME_AVAILABLE ||
                                   ev.event_type == FeedEventType::MODEL_BECAME_FRAGILE ||
                                   ev.event_type == FeedEventType::MODEL_UNLOCKED ||
                                   ev.event_type == FeedEventType::RELEASE_SECRET_DISCLOSED};
            const std::string id{(ev.model_id.IsNull() ? ev.rec.model_id : ev.model_id).Hex()};
            // A local catalog row is unsigned; feed.json does not keep the
            // local_catalog flag, so an unsigned row for a model in the local
            // catalog counts as local too. Signed published records stay.
            const bool local_row{ev.rec.local_catalog || (ev.rec.sig.empty() && local_models.count(id))};
            if (carries_row && local_row && !listable.count(id)) continue;
            items.push_back(std::move(ev));
        }
        std::vector<ModelEconomyEntry> entries;
        UniValue recs(UniValue::VARR);
        FeedCoverage cov;
        // A peer reads a body of at most MAX_RPC_BODY. Send the items that fit
        // and continue after the last one sent.
        size_t used = FeedPageJson({}, {}, fq, cov, g_feed.Sequence(), next).write().size() + 512;
        for (const auto& ev : items) {
            SearchHit h;
            h.rec = ev.rec;
            if (h.rec.model_id.IsNull()) h.rec.model_id = ev.model_id;
            ModelEconomyEntry entry = EconomyForHit(h, nullptr, /*include_wallet_observation=*/false);
            UniValue rec = SearchRecordToJson(h.rec);
            const size_t one = FeedStore{}.EventToJson(ev, &entry).write().size() + rec.write().size() + 2;
            if (used + one > MAX_RPC_BODY) break;
            used += one;
            entries.push_back(std::move(entry));
            recs.push_back(std::move(rec));
        }
        if (entries.size() < items.size()) {
            items.resize(entries.size());
            next = items.empty() ? std::string{} : items.back().event_id;
        }
        UniValue o = FeedPageJson(items, entries, fq, cov, g_feed.Sequence(), next);
        DropLocalFundingFields(o);
        o.pushKV("records", recs);
        o.pushKV("authoritative", false);
        resp.body = o.write();
        return true;
    }
    if ((req.path == root + "quotes" || req.path == std::string(MODEL_HTTP_ROOT) + "quotes") && req.method == "POST") {
        resp.status = 403;
        resp.body = JsonError("OWNER_ONLY", "quote writes are unix-rpc only");
        return true;
    }
    if (req.method == "POST" && req.path.find("/payment") != std::string::npos) {
        resp.status = 403;
        resp.body = JsonError("OWNER_ONLY", "payment journal writes are unix-rpc only");
        return true;
    }
    if ((req.path == root + "query") && req.method == "POST") {
        UniValue body;
        if (!JsonBody(req, 512, body, resp)) return true;
        UniValue ids(UniValue::VARR);
        UniValue listed;
        cat.List(listed);
        // A peer may only confirm or list models PeerMayListModel allows, as
        // ext/search, availability and ext/resolve enforce. The seeded flag
        // alone misses blocked, not-admitted and held-back models.
        std::set<std::string> listable;
        if (listed.exists("models")) {
            for (const auto& m : listed["models"].getValues()) {
                if (PeerMayListModel(cat, m) && m.exists("model_id") &&
                    m["model_id"].isStr()) {
                    listable.insert(m["model_id"].get_str());
                }
            }
        }
        std::string qerr;
        if (body.exists("root") && body["root"].isStr()) {
            Digest48 id;
            if (Digest48::FromHex(body["root"].get_str(), id, qerr)) {
                CatalogEntry e;
                if (cat.Find(id, e) && listable.count(e.model_id.Hex())) ids.push_back(e.model_id.Hex());
                std::lock_guard<std::mutex> lock(g_ext_mu);
                for (const auto& h : RecordsFor(cat).LookupExact(id, static_cast<int64_t>(std::time(nullptr)))) {
                    ids.push_back(h.record_id.Hex());
                }
            }
        } else if (body.exists("text") && body["text"].isStr()) {
            const std::string q = ToLower(body["text"].get_str());
            int limit = 32;
            if (body.exists("limit")) limit = std::min(32, body["limit"].getInt<int>());
            if (listed.exists("models")) {
                for (const auto& m : listed["models"].getValues()) {
                    if (static_cast<int>(ids.size()) >= limit) break;
                    if (!m.exists("model_id") || !m["model_id"].isStr() ||
                        !listable.count(m["model_id"].get_str())) continue;
                    const std::string hay = ToLower(m.write());
                    if (hay.find(q) != std::string::npos) ids.push_back(m["model_id"].get_str());
                }
            }
        }
        UniValue qo(UniValue::VOBJ);
        qo.pushKV("schema_version", 2);
        qo.pushKV("coverage", "incomplete");
        qo.pushKV("ids", ids);
        qo.pushKV("local_count", listed.exists("local_count") ? listed["local_count"] : 0);
        resp.body = qo.write();
        return true;
    }
    if (req.path == root + "records/get" && req.method == "POST") {
        UniValue body;
        if (!JsonBody(req, 16 * 1024, body, resp)) return true;
        UniValue recs(UniValue::VARR);
        std::lock_guard<std::mutex> lock(g_ext_mu);
        auto& cache = RecordsFor(cat);
        const int64_t now = static_cast<int64_t>(std::time(nullptr));
        UniValue want = body.exists("ids") ? body["ids"] : UniValue(UniValue::VARR);
        // doc/modelnet/http.md: 16 IDs, 128 KiB aggregate. A repeated ID is served
        // once, and records stop before they pass the aggregate bound (the first
        // one is always served, so a single large record stays fetchable).
        bool truncated{false};
        auto picked = PickRecordsForGet(cache, want, now, /*max_records=*/16, RECORDS_GET_MAX_BYTES, truncated);
        for (auto& rec : picked) recs.push_back(std::move(rec));
        UniValue orec(UniValue::VOBJ);
        orec.pushKV("schema_version", 2);
        orec.pushKV("records", recs);
        if (truncated) orec.pushKV("truncated", true);
        resp.body = orec.write();
        return true;
    }
    if (req.path == root + "records/announce" && req.method == "POST") {
        UniValue body;
        if (!JsonBody(req, 16 * 1024, body, resp)) return true;
        SignedRecordHint h;
        std::string err;
        const int64_t now = static_cast<int64_t>(std::time(nullptr));
        if (!AcceptSignedAnnounce(body, now, h, err)) {
            resp.status = 400;
            resp.body = JsonError("UNSIGNED", err);
            return true;
        }
        std::lock_guard<std::mutex> lock(g_ext_mu);
        // An advisory needs no cache slot. Apply it first, so that a cache other
        // peers have filled cannot stop a pinned publisher's takedown.
        UniValue safety(UniValue::VOBJ);
        ApplyInboundSafetyRecord(cat, h, now, safety);
        if (!RecordsFor(cat).Insert(h, now, err)) {
            resp.status = 400;
            resp.body = JsonError("RECORD", err);
            return true;
        }
        UniValue oann(UniValue::VOBJ);
        oann.pushKV("schema_version", 2);
        oann.pushKV("accepted", true);
        oann.pushKV("signed", true);
        oann.pushKV("record_id", h.record_id.Hex());
        oann.pushKVs(std::move(safety));
        resp.body = oann.write();
        return true;
    }
    if (req.method == "POST" && req.path.rfind(root + "releases/", 0) == 0) {
        const std::string rest = req.path.substr((root + "releases/").size());
        const auto slash = rest.find('/');
        if (slash == std::string::npos) {
            resp.status = 400;
            resp.body = JsonError("BAD_PATH", "releases/{id}/{pledges|rounds|signatures}");
            return true;
        }
        const std::string idhex = rest.substr(0, slash);
        Digest48 id;
        std::string err;
        if (!Digest48::FromHex(idhex, id, err)) {
            resp.status = 400;
            resp.body = JsonError("INVALID_PARAMETER", err);
            return true;
        }
        resp.status = 403;
        resp.body = JsonError("OWNER_ONLY", "release coordination is owner unix RPC");
        return true;
    }
    if ((req.path == root + "ext/caps") && (req.method == "POST" || req.method == "GET")) {
        UniValue oc(UniValue::VOBJ);
        oc.pushKV("extension_version", static_cast<int>(EXT_VERSION));
        oc.pushKV("features", static_cast<int>(EXT_FEATURES));
        oc.pushKV("max_envelope_bytes", 81920);
        oc.pushKV("schema_version", 2);
        resp.body = oc.write();
        return true;
    }
    if (req.path == root + "ext/resolve" && req.method == "POST") {
        UniValue body;
        if (!JsonBody(req, 512, body, resp)) return true;
        uint8_t kind = static_cast<uint8_t>(ResourceKind::MODEL);
        std::string kerr;
        if (body.exists("kind") && !KindFromJson(body["kind"], kind, kerr)) {
            resp.status = 400;
            resp.body = JsonError("INVALID_PARAMETER", kerr);
            return true;
        }
        std::string digest;
        if (body.exists("digest48") && body["digest48"].isStr()) digest = body["digest48"].get_str();
        else if (body.exists("id") && body["id"].isStr()) digest = body["id"].get_str();
        resp.body = TypedResolveJson(cat, kind, digest,
                                     [&cat](const UniValue& m) { return PeerMayListModel(cat, m); }).write();
        return true;
    }
    if (req.path == root + "ext/objects/get" && req.method == "POST") {
        UniValue body;
        if (!JsonBody(req, 1024, body, resp)) return true;
        UniValue objs(UniValue::VARR);
        std::lock_guard<std::mutex> lock(g_ext_mu);
        auto& cache = RecordsFor(cat);
        const int64_t now = static_cast<int64_t>(std::time(nullptr));
        UniValue want = body.exists("ids") ? body["ids"] : UniValue(UniValue::VARR);
        bool truncated{false};
        auto picked = PickRecordsForGet(cache, want, now, /*max_records=*/8, std::numeric_limits<size_t>::max(), truncated);
        for (auto& rec : picked) objs.push_back(std::move(rec));
        UniValue oobj(UniValue::VOBJ);
        oobj.pushKV("schema_version", 2);
        oobj.pushKV("objects", objs);
        oobj.pushKV("coverage", "incomplete");
        resp.body = oobj.write();
        return true;
    }
    if (req.path == root + "ext/objects/announce" && req.method == "POST") {
        if (req.body.size() > 80 * 1024) {
            resp.status = 400;
            resp.body = JsonError("TOO_LARGE", "envelope exceeds 80 KiB");
            return true;
        }
        UniValue body;
        SignedRecordHint h;
        std::string err;
        const int64_t now = static_cast<int64_t>(std::time(nullptr));
        if (req.body.empty() || req.body[0] != '{') {
            resp.status = 400;
            resp.body = JsonError("UNSIGNED", "unsigned envelope rejected");
            return true;
        }
        if (!JsonBody(req, 80 * 1024, body, resp)) return true;
        if (!AcceptSignedAnnounce(body, now, h, err)) {
            resp.status = 400;
            resp.body = JsonError("UNSIGNED", err);
            return true;
        }
        std::lock_guard<std::mutex> lock(g_ext_mu);
        // An advisory needs no cache slot. Apply it first, so that a cache other
        // peers have filled cannot stop a pinned publisher's takedown.
        UniValue safety(UniValue::VOBJ);
        ApplyInboundSafetyRecord(cat, h, now, safety);
        if (!RecordsFor(cat).Insert(h, now, err)) {
            resp.status = 400;
            resp.body = JsonError("RECORD", err);
            return true;
        }
        UniValue oann(UniValue::VOBJ);
        oann.pushKV("schema_version", 2);
        oann.pushKV("accepted", true);
        oann.pushKV("signed", true);
        oann.pushKV("record_id", h.record_id.Hex());
        oann.pushKVs(std::move(safety));
        resp.body = oann.write();
        return true;
    }
    if (req.path == root + "ext/free/grant" && req.method == "POST") {
        UniValue body;
        if (!JsonBody(req, 16 * 1024, body, resp)) return true;
        if (GrantHasPaymentFields(body)) {
            resp.status = 400;
            resp.body = JsonError("PAYMENT_FIELD", "FreeGrant has no payment script, address, amount, fee, or confirmation field");
            return true;
        }
        const int64_t now = static_cast<int64_t>(std::time(nullptr));
        if (body.exists("expires_at")) {
            const int64_t exp = body["expires_at"].getInt<int64_t>();
            if (exp <= now) {
                resp.status = 400;
                resp.body = JsonError("EXPIRED", "grant expired");
                return true;
            }
        }
        Digest48 model_id;
        std::string err;
        if (!body.exists("model_id") || !Digest48::FromHex(body["model_id"].get_str(), model_id, err)) {
            resp.status = 400;
            resp.body = JsonError("INVALID_PARAMETER", "model_id");
            return true;
        }
        CatalogEntry e;
        if (!cat.Find(model_id, e)) {
            resp.status = 404;
            resp.body = JsonError("NOT_FOUND", "no seeded local grant");
            return true;
        }
        {
            std::string admission_code;
            if (!LivePathAllowed(e.model_id.Hex(), false, admission_code)) {
                resp.status = 403;
                resp.body = JsonError(admission_code, "admission denied");
                return true;
            }
        }
        if (!e.seeded || e.incomplete || !e.bytes_verified ||
            GlobalSafety().SubjectBlocked(e.model_id.Hex()) || GlobalSafety().SubjectBlocked(e.artifact_id.Hex())) {
            resp.status = 404;
            resp.body = JsonError("NOT_FOUND", "no seeded local grant");
            return true;
        }
        std::string stampede_err;
        if (!AllowGrantIssue(OriginRatePeer(req), ConnNowMs(), stampede_err)) {
            resp.status = 429;
            resp.body = JsonError("ORIGIN_STAMPEDE", stampede_err.empty() ? "grant issue limited" : stampede_err);
            resp.headers.emplace_back("Retry-After", "1");
            return true;
        }
        const uint32_t file_index = body.exists("file_index") ? body["file_index"].getInt<uint32_t>() : 0;
        if (file_index >= e.core.files.size() && !e.core.files.empty()) {
            resp.status = 400;
            resp.body = JsonError("INVALID_PARAMETER", "file_index");
            return true;
        }
        const uint64_t file_size = e.core.files.empty() ? 1 : e.core.files[file_index].size;
        const uint32_t n_pieces = file_size == 0 ? 1u : static_cast<uint32_t>((file_size + PIECE_SIZE - 1) / PIECE_SIZE);
        const uint32_t first_piece = body.exists("first_piece") ? body["first_piece"].getInt<uint32_t>() : 0;
        uint32_t piece_count = body.exists("piece_count") ? body["piece_count"].getInt<uint32_t>() : 0;
        if (piece_count == 0) piece_count = n_pieces > first_piece ? n_pieces - first_piece : 0;
        if (piece_count == 0 || first_piece >= n_pieces || piece_count > n_pieces - first_piece) {
            resp.status = 400;
            resp.body = JsonError("INVALID_PARAMETER", "piece range");
            return true;
        }
        const uint64_t start = uint64_t{first_piece} * PIECE_SIZE;
        const uint64_t end = std::min(file_size == 0 ? uint64_t{1} : file_size, start + uint64_t{piece_count} * PIECE_SIZE);
        const uint64_t maximum_bytes = end > start ? end - start : 1;

        Digest48 buyer_id{};
        if (body.exists("buyer_id") && !body["buyer_id"].get_str().empty()) {
            if (!Digest48::FromHex(body["buyer_id"].get_str(), buyer_id, err)) {
                resp.status = 400;
                resp.body = JsonError("INVALID_PARAMETER", "buyer_id");
                return true;
            }
        }
        Hash32 grant_nonce{};
        if (body.exists("grant_nonce")) {
            if (!Hash32::FromHex(body["grant_nonce"].get_str(), grant_nonce, err)) {
                resp.status = 400;
                resp.body = JsonError("INVALID_PARAMETER", "grant_nonce");
                return true;
            }
        } else {
            GetStrongRandBytes(Span<unsigned char>{grant_nonce.data.data(), grant_nonce.data.size()});
        }
        if (grant_nonce.Hex() == std::string(64, '0')) {
            GetStrongRandBytes(Span<unsigned char>{grant_nonce.data.data(), grant_nonce.data.size()});
        }
        uint64_t sequence = 1;
        if (!ConsumeGrantNonce(HelperDir(cat), grant_nonce.Hex(), sequence, err)) {
            resp.status = err == "replay" ? 409 : 400;
            resp.body = JsonError(err == "replay" ? "REPLAY" : "GRANT", err);
            return true;
        }
        std::vector<unsigned char> pk, sk;
        Digest48 signer_id;
        if (!LoadOrCreateServiceIdentity(HelperDir(cat), pk, sk, signer_id, err)) {
            resp.status = 500;
            resp.body = JsonError("CRYPTO", err);
            return true;
        }
        FreeGrantParams gp;
        gp.sequence = sequence;
        gp.issued_at = now;
        gp.expires_at = now + FREE_GRANT_LIFETIME_S;
        gp.buyer_id = buyer_id;
        gp.model_id = e.model_id;
        gp.artifact_id = e.artifact_id;
        if (body.exists("artifact_id") && !body["artifact_id"].get_str().empty()) {
            if (!Digest48::FromHex(body["artifact_id"].get_str(), gp.artifact_id, err)) {
                resp.status = 400;
                resp.body = JsonError("INVALID_PARAMETER", "artifact_id");
                return true;
            }
            if (gp.artifact_id != e.artifact_id) {
                resp.status = 400;
                resp.body = JsonError("OBJECT_MISMATCH", "artifact_id");
                return true;
            }
        }
        gp.file_index = file_index;
        gp.first_piece = first_piece;
        gp.piece_count = piece_count;
        gp.maximum_bytes = maximum_bytes;
        gp.grant_nonce = grant_nonce;
        gp.queue_class = body.exists("queue_class") ? static_cast<uint8_t>(body["queue_class"].getInt<uint64_t>()) : 0;
        if (body.exists("transfer_id")) {
            if (!Hash32::FromHex(body["transfer_id"].get_str(), gp.transfer_id, err)) {
                resp.status = 400;
                resp.body = JsonError("INVALID_PARAMETER", "transfer_id");
                return true;
            }
        }
        SignedFreeGrant issued;
        if (!IssueFreeGrant(gp, sk, pk, issued, err)) {
            resp.status = 400;
            resp.body = JsonError("GRANT", err);
            return true;
        }
        if (issued.body["signer_id"].get_str() != signer_id.Hex()) {
            resp.status = 500;
            resp.body = JsonError("CRYPTO", "signer_id");
            return true;
        }
        const bool octet = (body.exists("octet_stream") && body["octet_stream"].get_bool()) ||
                            (body.exists("format") && body["format"].isStr() && body["format"].get_str() == "octet-stream");
        if (octet) {
            std::vector<unsigned char> env;
            if (!EncodeGrantEnvelope(issued, env, err)) {
                resp.status = 500;
                resp.body = JsonError("GRANT", err);
                return true;
            }
            resp.content_type = "application/octet-stream";
            resp.binary = true;
            resp.body.assign(env.begin(), env.end());
            return true;
        }
        resp.body = SignedGrantToJson(issued).write();
        return true;
    }
    if (req.path == root + "ext/receipts" && req.method == "POST") {
        UniValue body;
        if (!JsonBody(req, 16 * 1024, body, resp)) return true;
        std::string err;
        const int64_t now = static_cast<int64_t>(std::time(nullptr));
        if (!body.exists("payload_hex") || !body.exists("sig_hex") || !body.exists("pubkey_hex")) {
            resp.status = 400;
            resp.body = JsonError("UNSIGNED", "ServiceReceipt must be signed");
            return true;
        }
        const auto payload = TryParseHex<unsigned char>(body["payload_hex"].get_str());
        const auto sig = TryParseHex<unsigned char>(body["sig_hex"].get_str());
        const auto pk = TryParseHex<unsigned char>(body["pubkey_hex"].get_str());
        UniValue decoded;
        Digest48 rid;
        if (!payload || !sig || !pk ||
            !VerifyTypedRecord(RECORD_SERVICE_RECEIPT, *payload, *sig, *pk, now, decoded, rid, err)) {
            resp.status = 400;
            resp.body = JsonError("RECEIPT", err.empty() ? "invalid ServiceReceipt" : err);
            return true;
        }
        UniValue store;
        std::lock_guard<std::mutex> rlock(g_receipts_mu);
        if (JsonStoreUnreadable(HelperDir(cat) / "receipts.json", store)) {
            resp.status = 500;
            resp.body = JsonError("IO", "receipts.json cannot be read; it is kept and not replaced");
            return true;
        }
        UniValue arr = store.exists("receipts") ? store["receipts"] : UniValue(UniValue::VARR);
        if (arr.size() >= 256) {
            resp.status = 429;
            resp.body = JsonError("RESOURCE_GOVERNOR", "receipt store full");
            return true;
        }
        UniValue rec(UniValue::VOBJ);
        rec.pushKV("record_id", rid.Hex());
        rec.pushKV("received_at", now);
        rec.pushKV("payload_hex", body["payload_hex"].get_str());
        rec.pushKV("signed", true);
        arr.push_back(rec);
        store.pushKV("schema_version", 2);
        store.pushKV("receipts", arr);
        if (!WriteJsonFile(HelperDir(cat) / "receipts.json", store, err)) {
            resp.status = 500;
            resp.body = JsonError("IO", err);
            return true;
        }
        UniValue orc(UniValue::VOBJ);
        orc.pushKV("schema_version", 2);
        orc.pushKV("recorded", true);
        orc.pushKV("broadcast", false);
        orc.pushKV("record_id", rid.Hex());
        resp.body = orc.write();
        return true;
    }
    resp.status = 404;
    resp.body = JsonError("NOT_FOUND", "unknown /btx-model/2/ path");
    return true;
}

bool NativeHttpRequiresVerifiedPq1()
{
    // HandleNativeRequest is only invoked from HandlePq1Fd after IsStrictPq1.
    // Unix JSON-RPC is a local socket, not a native HTTP endpoint.
    return true;
}

std::vector<std::string> AdvertisedNativeHttpPaths()
{
    std::vector<std::string> out;
    const UniValue caps = CapabilitiesObject();
    if (!caps.exists("http") || !caps["http"].isArray()) return out;
    for (const auto& p : caps["http"].getValues()) {
        if (p.isStr()) out.push_back(p.get_str());
    }
    return out;
}

void AppendPexGossipEndpoints(std::vector<std::string>& dest, const std::string& self);

static bool PreservationPermitted(const ModelCatalog& cat);

static bool AutomaticAcquisitionPermitted(const ModelCatalog& cat)
{
    const auto policy = cat.Policy();
    return AutomaticAcquisitionAllowed(policy, !policy.preserve_rare || PreservationPermitted(cat));
}

static bool RetrieveFreeFromPeerScoped(ModelCatalog& cat, Pq1Context& pq, const std::string& host, uint16_t port,
                                      const Digest48& model_id, std::string& err, std::atomic<bool>* stop,
                                      const fs::path& pinfile, RetrieveProgress* progress,
                                      const std::vector<std::string>& extra_peers, bool automatic,
                                      std::optional<Digest48>* active_artifact,
                                      std::optional<Digest48>* created_entry);

namespace {

constexpr size_t kKeepTerminalRetrieveJobs = 8;
/** Queued or running retrieve jobs at once. Each holds a worker thread, a PQ1
 *  context and sockets, and is saved and started again with the helper. */
constexpr size_t kMaxActiveRetrieveJobs = 16;

struct RetrieveJob {
    std::string id;
    Digest48 model_id;
    fs::path modeldir;
    bool automatic{false};
    int64_t created_ms{0};
    std::string status{"queued"};
    UniValue result;
    std::string err;
    std::string last_peer;
    std::string last_err;
    mutable std::mutex mu;
    RetrieveProgress progress;
    std::atomic<bool> cancel{false};
    std::thread worker;

    RetrieveJob()
        : created_ms(NowEpochMs())
    {
        progress.last_commit_ms.store(static_cast<uint64_t>(created_ms));
    }
    RetrieveJob(const RetrieveJob&) = delete;
    RetrieveJob& operator=(const RetrieveJob&) = delete;
    ~RetrieveJob()
    {
        cancel.store(true);
        // The worker lambda holds a reference to this job too. When pruning
        // dropped the map's reference while the worker was finishing, the last
        // reference falls on the worker itself and this destructor runs there,
        // where join() would join the thread to itself. JoinWorkerUnlessSelf
        // detaches in that case instead of throwing from this noexcept dtor.
        JoinWorkerUnlessSelf(worker);
    }
};

std::mutex g_retrieve_mu;
std::map<std::string, std::shared_ptr<RetrieveJob>> g_retrieve_jobs;
fs::path g_retrieve_jobs_dir; // guarded by g_retrieve_mu

/** Caller holds g_retrieve_mu. */
fs::path RetrieveJobsPath()
{
    return g_retrieve_jobs_dir / "retrieve_jobs.json";
}

/** Queued or running jobs of one helper directory. Caller holds g_retrieve_mu. */
size_t ActiveRetrieveJobsLocked(const fs::path& modeldir)
{
    size_t active{0};
    for (const auto& kv : g_retrieve_jobs) {
        if (kv.second->modeldir != modeldir) continue;
        std::lock_guard<std::mutex> lock(kv.second->mu);
        if (kv.second->status == "queued" || kv.second->status == "running") ++active;
    }
    return active;
}

bool PersistRetrieveJobsLocked(std::string* save_error = nullptr)
{
    if (save_error) save_error->clear();
    auto failed = [&](const std::string& message) {
        if (save_error) *save_error = message;
        std::cerr << "btx-modeld: could not save retrieve jobs; stopped work may resume after restart: "
                  << message << "\n";
        return false;
    };
    // Workers finishing after teardown retain the existing no-op. An explicit
    // cancellation must not report durable success without a persistence path.
    if (g_retrieve_jobs_dir.empty()) {
        return save_error ? failed("retrieve job persistence is unavailable") : true;
    }
    UniValue arr(UniValue::VARR);
    for (auto& kv : g_retrieve_jobs) {
        std::string st, id;
        int64_t created_ms = 0;
        {
            std::lock_guard<std::mutex> lock(kv.second->mu);
            st = kv.second->status;
            id = kv.second->id;
            created_ms = kv.second->created_ms;
        }
        if (st != "queued" && st != "running") continue;
        if (kv.second->model_id.IsNull()) continue;
        UniValue o(UniValue::VOBJ);
        o.pushKV("job_id", id);
        o.pushKV("model_id", kv.second->model_id.Hex());
        o.pushKV("automatic", kv.second->automatic);
        o.pushKV("status", "queued");
        o.pushKV("created_ms", created_ms);
        o.pushKV("bytes_committed", kv.second->progress.bytes_committed.load());
        o.pushKV("pieces_committed", kv.second->progress.pieces_committed.load());
        o.pushKV("file_index", static_cast<int64_t>(kv.second->progress.file_index.load()));
        o.pushKV("piece_index", static_cast<int64_t>(kv.second->progress.piece_index.load()));
        arr.push_back(o);
    }
    UniValue root(UniValue::VOBJ);
    root.pushKV("schema_version", 1);
    root.pushKV("jobs", arr);
    std::string err;
    try {
        if (WriteJsonFile(RetrieveJobsPath(), root, err)) return true;
    } catch (const fs::filesystem_error& e) {
        err = e.what();
    }
    return failed(err);
}

void PersistRetrieveJobs()
{
    std::lock_guard<std::mutex> lock(g_retrieve_mu);
    PersistRetrieveJobsLocked();
}

void LoadRetrieveJobs(ModelCatalog& cat)
{
    // This runs before every helper RPC, on several threads at once.
    std::lock_guard<std::mutex> lock(g_retrieve_mu);
    g_retrieve_jobs_dir = HelperDir(cat);
    UniValue root;
    if (!ReadJsonFile(RetrieveJobsPath(), root) || !root.isObject()) return;
    if (!root.exists("jobs") || !root["jobs"].isArray()) return;
    bool skipped{false};
    for (const auto& j : root["jobs"].getValues()) {
        if (!j.isObject() || !j.exists("job_id") || !j["job_id"].isStr()) continue;
        const std::string id = j["job_id"].get_str();
        if (id.empty() || g_retrieve_jobs.count(id)) continue;
        // A saved list longer than the cap (an older helper had none) starts
        // only up to it; the rest is dropped from the file at the next save.
        if (ActiveRetrieveJobsLocked(HelperDir(cat)) >= kMaxActiveRetrieveJobs) {
            skipped = true;
            continue;
        }
        if (!j.exists("model_id") || !j["model_id"].isStr()) continue;
        Digest48 mid;
        std::string herr;
        if (!Digest48::FromHex(j["model_id"].get_str(), mid, herr) || mid.IsNull()) continue;
        auto job = std::make_shared<RetrieveJob>();
        job->id = id;
        job->model_id = mid;
        job->modeldir = HelperDir(cat);
        job->automatic = j["automatic"].isTrue();
        // A value that is not an integer of the field's type is treated as
        // absent: ToIntegral does not throw, so one bad entry cannot stop the
        // helper at startup or every helper RPC (this loader runs before each).
        if (j.exists("created_ms") && j["created_ms"].isNum()) {
            if (const auto v{ToIntegral<int64_t>(j["created_ms"].getValStr())}) job->created_ms = *v;
        }
        {
            std::lock_guard<std::mutex> jlock(job->mu);
            job->status = "queued";
        }
        if (j.exists("bytes_committed") && j["bytes_committed"].isNum()) {
            if (const auto v{ToIntegral<uint64_t>(j["bytes_committed"].getValStr())}) job->progress.bytes_committed.store(*v);
        }
        if (j.exists("pieces_committed") && j["pieces_committed"].isNum()) {
            if (const auto v{ToIntegral<uint64_t>(j["pieces_committed"].getValStr())}) job->progress.pieces_committed.store(*v);
        }
        // Display-only progress. A value outside uint32 is treated as absent;
        // ToIntegral does not throw, so one bad entry cannot stop every helper RPC.
        if (j.exists("file_index") && j["file_index"].isNum()) {
            if (const auto v{ToIntegral<uint32_t>(j["file_index"].getValStr())}) job->progress.file_index.store(*v);
        }
        if (j.exists("piece_index") && j["piece_index"].isNum()) {
            if (const auto v{ToIntegral<uint32_t>(j["piece_index"].getValStr())}) job->progress.piece_index.store(*v);
        }
        g_retrieve_jobs[id] = job;
    }
    // This runs before every helper RPC; jobs left in the file would load later,
    // when a place frees up, without a worker. Drop them now.
    if (skipped) PersistRetrieveJobsLocked();
}

void LaunchRetrieveWorker(const std::shared_ptr<RetrieveJob>& job, ModelCatalog& cat);

std::string NewRetrieveJobId()
{
    unsigned char b[16];
    GetStrongRandBytes(Span<unsigned char>{b, sizeof(b)});
    return HexStr(Span<const unsigned char>{b, sizeof(b)});
}

/** Drop oldest done/failed jobs, keeping the newest kKeepTerminalRetrieveJobs. Caller holds g_retrieve_mu. */
void PruneRetrieveJobsLocked()
{
    struct Item {
        std::string id;
        int64_t created_ms{0};
        std::shared_ptr<RetrieveJob> job;
    };
    std::vector<Item> terminal;
    for (auto& kv : g_retrieve_jobs) {
        std::string st;
        {
            std::lock_guard<std::mutex> lock(kv.second->mu);
            st = kv.second->status;
        }
        if (st == "done" || st == "failed") {
            terminal.push_back({kv.first, kv.second->created_ms, kv.second});
        }
    }
    if (terminal.size() <= kKeepTerminalRetrieveJobs) return;
    std::sort(terminal.begin(), terminal.end(), [](const Item& a, const Item& b) {
        return RetrieveJobIsNewer(a.created_ms, a.id, b.created_ms, b.id);
    });
    for (size_t i = kKeepTerminalRetrieveJobs; i < terminal.size(); ++i) {
        g_retrieve_jobs.erase(terminal[i].id);
    }
}

UniValue RetrieveJobJson(const RetrieveJob& j)
{
    std::string id, status, err, last_peer, last_err;
    UniValue result;
    int64_t created_ms = 0;
    {
        std::lock_guard<std::mutex> lock(j.mu);
        id = j.id;
        status = j.status;
        err = j.err;
        last_peer = j.last_peer;
        last_err = j.last_err;
        result = j.result;
        created_ms = j.created_ms;
    }
    const uint64_t bytes = j.progress.bytes_committed.load();
    const uint64_t last_commit = j.progress.last_commit_ms.load();
    const int64_t now_ms = NowEpochMs();
    const int64_t elapsed = now_ms > created_ms ? now_ms - created_ms : 0;
    int64_t stalled = 0;
    if (last_commit > 0 && now_ms > static_cast<int64_t>(last_commit)) {
        stalled = now_ms - static_cast<int64_t>(last_commit);
    }

    UniValue o(UniValue::VOBJ);
    o.pushKV("job_id", id);
    o.pushKV("status", status);
    o.pushKV("created_ms", created_ms);
    if (!j.model_id.IsNull()) o.pushKV("model_id", j.model_id.Hex());
    if (result.isObject() && !result.getKeys().empty()) o.pushKV("result", result);
    if (!err.empty()) o.pushKV("error", err);
    o.pushKV("bytes_committed", bytes);
    o.pushKV("pieces_committed", j.progress.pieces_committed.load());
    o.pushKV("file_index", static_cast<int64_t>(j.progress.file_index.load()));
    o.pushKV("piece_index", static_cast<int64_t>(j.progress.piece_index.load()));
    o.pushKV("inflight", j.progress.inflight.load());
    o.pushKV("peer_retries", j.progress.peer_retries.load());
    o.pushKV("stalled_for_ms", stalled);
    if (elapsed > 0) {
        o.pushKV("bytes_per_sec", (bytes * 1000ULL) / static_cast<uint64_t>(elapsed));
    }
    if (!last_peer.empty()) o.pushKV("last_peer", last_peer);
    if (!last_err.empty()) o.pushKV("last_err", last_err);
    return o;
}

std::string EnqueueRetrieve(ModelCatalog& cat, const Digest48& model_id, std::atomic<bool>* stop, bool automatic = false)
{
    (void)stop;
    if (automatic && !AutomaticAcquisitionPermitted(cat)) return {};
    auto job = std::make_shared<RetrieveJob>();
    job->id = NewRetrieveJobId();
    job->model_id = model_id;
    job->modeldir = HelperDir(cat);
    job->automatic = automatic;
    {
        std::lock_guard<std::mutex> lock(job->mu);
        job->status = "running";
    }
    {
        std::lock_guard<std::mutex> lock(g_retrieve_mu);
        for (const auto& [id, active] : g_retrieve_jobs) {
            std::lock_guard<std::mutex> active_lock(active->mu);
            const bool running = active->status == "queued" || active->status == "running";
            if (running && active->model_id == model_id) return id;
            // Bound automatic transfer concurrency and failed-model retry rate.
            if (automatic && active->automatic && (running ||
                (active->model_id == model_id && active->status == "failed" &&
                 NowEpochMs() - active->created_ms < 30000))) return {};
        }
        // Manual jobs had no bound: every getmodel for another model added a
        // thread, and all of them were saved and started again with the helper.
        if (ActiveRetrieveJobsLocked(job->modeldir) >= kMaxActiveRetrieveJobs) return {};
        g_retrieve_jobs[job->id] = job;
        PruneRetrieveJobsLocked();
        PersistRetrieveJobsLocked();
    }
    LaunchRetrieveWorker(job, cat);
    return job->id;
}

void LaunchRetrieveWorker(const std::shared_ptr<RetrieveJob>& job, ModelCatalog& cat)
{
    if (!job || job->worker.joinable()) return;
    {
        // A restored job is queued until a worker starts it. getmodeljob
        // and getmodeltransfers report that worker as running.
        std::lock_guard<std::mutex> lock(job->mu);
        if (job->status == "queued") job->status = "running";
    }
    const Digest48 model_id = job->model_id;
    // DISC-05: re-read catalog peers after a contact dies. Committed pieces
    // stay on disk; RetrieveFreeFromPeer skips them via GetPiece.
    auto work = [job, &cat, model_id]() {
        std::optional<Digest48> active_artifact;
        // The catalog entry this job's manifest added, if it added one.
        std::optional<Digest48> created_entry;
        auto end_transfer = [&] {
            if (active_artifact) cat.EndTransfer(*active_artifact);
        };
        auto failed = [&](const std::string& e) {
            end_transfer();
            // An automatic job installs the manifest before any piece comes.
            // When none came, the FETCHING entry it added would stay and
            // count against the catalog's MAX_CATALOG_MODELS entries. Only an
            // entry this job added goes; one that was there before stays.
            if (job->automatic && created_entry) {
                std::string forget_err;
                (void)cat.ForgetEmptyFetch(*created_entry, forget_err);
            }
            UniValue r(UniValue::VOBJ);
            r.pushKV("schema_version", 2);
            r.pushKV("status", "failed");
            r.pushKV("error", e);
            {
                std::lock_guard<std::mutex> lock(job->mu);
                job->err = e;
                job->status = "failed";
                job->result = std::move(r);
            }
            PersistRetrieveJobs();
        };
        Pq1Context pq;
        std::string tls_err;
        if (!LoadPq1Identity(pq, cat.Store().Root().parent_path(), tls_err)) {
            failed(tls_err);
            return;
        }
        const fs::path pinfile = cat.Store().Root().parent_path() / "tls" / "pins.json";
        CatalogEntry live;
        if (cat.Find(model_id, live)) {
            cat.BeginTransfer(live.artifact_id);
            active_artifact = live.artifact_id;
        }
        std::set<std::string> failed_peers;
        std::set<std::string> transient_failovers;
        std::string next_peer;
        bool reconsidered = false;
        std::string last_err;
        int transient_streak = 0;
        uint64_t last_bytes = 0;
        auto current_peers = [&]() {
            std::vector<std::string> peers;
            if (job->automatic) {
                const int64_t now = ConnNowMs();
                std::lock_guard<std::mutex> lock(g_native_peers_mu);
                for (const auto& [endpoint, observation] : g_native_peers) {
                    if (NativePeerObservationAllows(observation, g_native_network, model_id.Hex(), now)) peers.push_back(endpoint);
                }
            } else {
                peers = cat.Peers();
                AppendPexGossipEndpoints(peers, /*self=*/{});
            }
            return peers;
        };
        auto remaining_unfailed = [&]() -> size_t {
            size_t n = 0;
            for (const auto& p : current_peers()) {
                if (failed_peers.count(p) == 0) ++n;
            }
            return n;
        };
        while (true) {
            if (job->cancel.load()) {
                failed("cancelled");
                return;
            }
            if (job->automatic) {
                if (!AutomaticAcquisitionPermitted(cat)) {
                    failed("automatic acquisition disabled by local policy");
                    return;
                }
            }
            std::string peer;
            auto peers = current_peers();
            if (!next_peer.empty()) {
                const auto it = std::find(peers.begin(), peers.end(), next_peer);
                if (it != peers.end()) std::iter_swap(peers.begin(), it);
                next_peer.clear();
            }
            for (const auto& p : peers) {
                if (failed_peers.count(p) == 0) {
                    peer = p;
                    break;
                }
            }
            if (peer.empty()) {
                failed(last_err.empty() ? "retrieve failed" : last_err);
                return;
            }
            {
                std::lock_guard<std::mutex> lock(job->mu);
                job->last_peer = peer;
            }
            std::string host;
            uint16_t port = 0;
            if (!SplitHostPort(peer, host, port)) {
                failed_peers.insert(peer);
                last_err = "peer host:port";
                continue;
            }
            std::string rerr;
            try {
                std::vector<std::string> extras;
                for (const auto& p : current_peers()) {
                    if (p != peer && failed_peers.count(p) == 0) extras.push_back(p);
                }
                if (!job->automatic) {
                    std::lock_guard<std::mutex> lock(g_swarm.conn_mu);
                    for (const auto& rec : g_swarm.providers.Get(model_id, ConnNowMs())) {
                        for (const auto& ep : rec.endpoints) {
                            if (ep != peer && failed_peers.count(ep) == 0) extras.push_back(ep);
                        }
                    }
                }
                if (RetrieveFreeFromPeerScoped(cat, pq, host, port, model_id, rerr, &job->cancel,
                                               pinfile, &job->progress, extras, job->automatic, &active_artifact,
                                               &created_entry)) {
                    std::string seed_err;
                    DemandSeedIfDownloadable(cat, model_id, seed_err);
                    CatalogEntry got;
                    UniValue r(UniValue::VOBJ);
                    r.pushKV("schema_version", 2);
                    r.pushKV("plan", "FREE");
                    r.pushKV("status", "retrieved");
                    r.pushKV("seeded", cat.Find(model_id, got) && got.seeded);
                    r.pushKV("propagation", "demand");
                    r.pushKV("model_id", model_id.Hex());
                    r.pushKV("failed_contacts", static_cast<int>(failed_peers.size()) + job->progress.peer_failovers.load());
                    r.pushKV("last_peer", peer);
                    r.pushKV("peer_retries", job->progress.peer_retries.load());
                    end_transfer();
                    {
                        std::lock_guard<std::mutex> lock(job->mu);
                        job->last_err.clear();
                        job->result = std::move(r);
                        job->status = "done";
                    }
                    CatalogEntry done;
                    if (job->automatic && cat.Find(model_id, done) && done.bytes_verified && !done.incomplete) {
                        ++g_native_acquired;
                    }
                    PersistRetrieveJobs();
                    return;
                }
            } catch (const std::exception& e) {
                rerr = std::string("retrieve exception: ") + e.what();
            } catch (...) {
                rerr = "retrieve exception";
            }
            last_err = rerr.empty() ? "retrieve failed" : rerr;
            {
                std::lock_guard<std::mutex> lock(job->mu);
                job->last_err = last_err;
            }
            if (job->cancel.load() || last_err == "stopped" || last_err.find("cancelled") != std::string::npos) {
                failed(last_err == "stopped" ? last_err : "cancelled");
                return;
            }
            const uint64_t now_bytes = job->progress.bytes_committed.load();
            const bool progressed = now_bytes > last_bytes;
            last_bytes = now_bytes;
            const bool transient = IsTransientPq1Error(last_err);
            const bool last_remaining = remaining_unfailed() <= 1;
            // Another healthy contact exists: fail over immediately so a dead
            // introducer cannot starve a live seeder (DISC-05). Keep the 1024-try
            // WAN retry budget only for the last remaining contact.
            if (!last_remaining) {
                failed_peers.insert(peer);
                if (!job->automatic && transient && !reconsidered) transient_failovers.insert(peer);
                transient_streak = 0;
                continue;
            }
            if (transient && transient_streak == 0 &&
                !transient_failovers.empty() && !reconsidered) {
                // Give one previously unreachable manual contact a second look
                // before spending the last contact's long retry budget. Keep the
                // current contact eligible if the alternate is still offline.
                for (const auto& alternate : current_peers()) {
                    if (transient_failovers.count(alternate) == 0) continue;
                    failed_peers.erase(alternate);
                    next_peer = alternate;
                    reconsidered = true;
                    break;
                }
                if (reconsidered) continue;
            }
            if (transient && transient_streak < PQ1_PEER_TRANSIENT_TRIES) {
                job->progress.peer_retries.fetch_add(1);
                ++transient_streak;
                if (!progressed) {
                    int backoff = PQ1_PEER_RETRY_MS << std::min(transient_streak, 4);
                    if (backoff > 15000) backoff = 15000;
                    for (int slept = 0; slept < backoff; slept += 250) {
                        if (job->cancel.load()) {
                            failed("cancelled");
                            return;
                        }
                        std::this_thread::sleep_for(std::chrono::milliseconds(250));
                    }
                } else {
                    transient_streak = 0;
                }
                continue;
            }
            failed_peers.insert(peer);
            transient_streak = 0;
        }
    };
    try {
        job->worker = std::thread(std::move(work));
    } catch (const std::system_error& e) {
        // The process could not start another thread. Fail this job instead
        // of letting the exception end the helper, here or at start-up.
        {
            std::lock_guard<std::mutex> lock(job->mu);
            job->status = "failed";
            job->err = std::string("cannot start a retrieve worker: ") + e.what();
        }
        PersistRetrieveJobs();
    }
}

void StartRetrieveWorkers(ModelCatalog& cat)
{
    std::vector<std::shared_ptr<RetrieveJob>> pending;
    {
        std::lock_guard<std::mutex> lock(g_retrieve_mu);
        for (auto& kv : g_retrieve_jobs) {
            std::string st;
            {
                std::lock_guard<std::mutex> jlock(kv.second->mu);
                st = kv.second->status;
            }
            if ((st == "queued" || st == "running") && !kv.second->worker.joinable()) pending.push_back(kv.second);
        }
    }
    for (auto& job : pending) LaunchRetrieveWorker(job, cat);
}

void JoinRetrieveJobs()
{
    std::vector<std::shared_ptr<RetrieveJob>> copy;
    {
        std::lock_guard<std::mutex> lock(g_retrieve_mu);
        PersistRetrieveJobsLocked();
        g_retrieve_jobs_dir.clear();
        for (auto& kv : g_retrieve_jobs) copy.push_back(kv.second);
        g_retrieve_jobs.clear();
    }
    for (auto& j : copy) {
        j->cancel.store(true);
        if (j->worker.joinable()) j->worker.join();
    }
}

} // namespace

struct HelperRuntimeInfo {
    StorageMode storage_mode{StorageMode::AUTO};
    uint64_t target_bytes{0};
    uint64_t effective_quota{0};
    uint64_t fs_capacity{0};
    uint64_t fs_available{0};
    uint64_t reserve_bytes{0};
    bool demand_seed{true};
    bool preserve_rare{false};
    bool follow_peers{true};
    bool public_host_reachable{false};
    bool advertised_host{false};
    uint64_t upload_bps{0};
    int active_transfers{0};
    std::string watch_dir;
    int64_t last_watch_scan_ms{0};
    int last_watch_imported{0};
    int last_watch_skipped{0};
};
static HelperRuntimeInfo g_runtime;
static std::mutex g_profile_update_mu;
static std::optional<ProfilePolicy> g_pending_profile;

static bool CatalogHasVerifiedSeededRange(const ModelCatalog& cat);
static void RefreshAdvertisedHost(const ModelCatalog* cat);

struct UlSample {
    int64_t served{0};
    int64_t ms{0};
};
std::mutex g_ul_mu;
std::map<std::string, UlSample> g_ul_last;

UniValue MakeShareObject(const std::string& uri, const ModelSearchRecord& rec)
{
    UniValue s(UniValue::VOBJ);
    const std::string canonical = [&]() {
        const std::string c = CopyUri(uri);
        return c.empty() ? uri : c;
    }();
    s.pushKV("uri", canonical);
    std::string copy = canonical;
    if (!rec.family.empty()) copy += " family=" + rec.family;
    if (!rec.format.empty()) copy += " format=" + rec.format;
    if (!rec.quantization.empty()) copy += " quant=" + rec.quantization;
    s.pushKV("copy_text", copy);
    s.pushKV("family", rec.family);
    s.pushKV("format", rec.format);
    s.pushKV("quantization", rec.quantization);
    s.pushKV("signed", rec.signed_ok);
    s.pushKV("size_bytes", rec.size_bytes);
    s.pushKV("file_count", rec.file_count);
    return s;
}

/** Alias lookup. The caller already holds g_search_mu. That mutex is not
 *  recursive, so ResolveUserId must not be used under it: a 64-hex id is not
 *  a 48-byte model id and falls through to ResolveAlias. */
static Digest48 ResolveUserIdLocked(const std::string& s, std::string& err)
{
    Digest48 id = IdFromUser(s, err);
    if (!id.IsNull()) {
        err.clear();
        return id;
    }
    err.clear();
    bool ambiguous = false;
    id = g_search_idx.ResolveAlias(s, ConnNowMs(), &ambiguous);
    if (!id.IsNull()) return id;
    err = ambiguous ? "alias names more than one model; use the model id" : "unknown id or alias";
    return {};
}

Digest48 ResolveUserId(const std::string& s, std::string& err)
{
    EnsureSearchBound();
    Digest48 id = IdFromUser(s, err);
    if (!id.IsNull()) {
        err.clear();
        return id;
    }
    std::lock_guard<std::mutex> lock(g_search_mu);
    return ResolveUserIdLocked(s, err);
}

/** Back the subscription mandate store the helper dispatches through with a file in
 *  the helper dir, so spent budget, open reservations and revocations survive a
 *  restart (SubscriptionStore::SetPersistPath). A file it cannot read leaves the
 *  store unbound and is reported, rather than starting from an empty budget. */
static bool EnsureSubscriptionStoreBound(const fs::path& dir, std::string& err)
{
    static std::mutex bind_mu;
    std::lock_guard<std::mutex> lock(bind_mu);
    SubscriptionStore& store = GlobalSubscriptionStore();
    const fs::path path = dir / "subscription-mandates.json";
    if (store.PersistPath() == path) return true;
    return store.SetPersistPath(path, err);
}

bool LoadShareText(const fs::path& p, std::string& text, std::string& err)
{
    std::error_code ec;
    const auto sz = fs::file_size(p, ec);
    if (ec || sz > 65536) {
        err = "share file too large or unreadable";
        return false;
    }
    std::ifstream in(p, std::ios::binary);
    if (!in) {
        err = "cannot read share file";
        return false;
    }
    std::ostringstream ss;
    ss << in.rdbuf();
    text = ss.str();
    if (text.size() > 65536) text.resize(65536);
    UniValue o;
    if (o.read(text) && o.isObject()) {
        if (o.exists("uri") && o["uri"].isStr() && o["uri"].get_str().rfind("btx://", 0) == 0) {
            text = o["uri"].get_str();
            return true;
        }
        if (o.exists("copy_text") && o["copy_text"].isStr() && o["copy_text"].get_str().find("btx://") != std::string::npos) {
            text = o["copy_text"].get_str();
            return true;
        }
        if (o.exists("link") && o["link"].isObject() && o["link"].exists("uri") && o["link"]["uri"].isStr()) {
            text = o["link"]["uri"].get_str();
            return true;
        }
    }
    return text.find("btx://") != std::string::npos;
}

bool LooksLikeSharePath(const fs::path& p)
{
    if (!fs::is_regular_file(p)) return false;
    const auto lower = ToLower(fs::PathToString(p.filename()));
    return lower.ends_with(".btx") || lower.ends_with(".btxlink") || lower.ends_with(".magnet");
}

UniValue NextActionsArray(const std::vector<std::string>& steps)
{
    UniValue a(UniValue::VARR);
    for (const auto& s : steps) a.push_back(s);
    a.push_back("automatic_spend_atoms stays 0");
    return a;
}

void AttachLocalShare(ModelCatalog& cat, const Digest48& id, UniValue& result)
{
    EnsureSearchBound();
    CatalogEntry e;
    const bool local = cat.Find(id, e);
    ModelSearchRecord rec;
    {
        std::lock_guard<std::mutex> lock(g_search_mu);
        if (const auto* r = g_search_idx.Get(id)) rec = *r;
        else if (local) rec = DraftSearchFromCatalog(e);
    }
    std::string uri = rec.btx_uri;
    std::string ierr;
    if (uri.empty() && local) EncodeResource(ResourceKind::MODEL, e.model_id, uri, ierr);
    if (uri.empty()) EncodeResource(ResourceKind::MODEL, id, uri, ierr);
    result.pushKV("uri", uri);
    UniValue share = MakeShareObject(uri, rec);
    if (local) share.pushKV("file_count", static_cast<int>(e.core.files.size()));
    result.pushKV("share", share);
    result.pushKV("automatic_spend_atoms", 0);
}

bool LooksLikeWatchTemp(const std::string& lower_name)
{
    return lower_name.ends_with(".part") || lower_name.ends_with(".tmp") ||
           lower_name.ends_with(".crdownload") || lower_name.ends_with(".aria2") ||
           lower_name.ends_with(".!qb") || lower_name.starts_with(".");
}

/** The names a model has on this node: the aliases set here first, then those
 *  of its card. A share object takes the card alone. Needs g_search_mu. */
std::vector<std::string> AliasesHereLocked(const Digest48& id, const ModelSearchRecord& rec)
{
    std::vector<std::string> names = g_search_idx.LocalAliases(id);
    for (const auto& a : rec.aliases) {
        if (std::find(names.begin(), names.end(), a) == names.end()) names.push_back(a);
    }
    return names;
}

void DecorateCatalogRow(ModelCatalog& cat, UniValue& o)
{
    Digest48 id;
    std::string ierr;
    if (!o.exists("model_id") || !o["model_id"].isStr() || !Digest48::FromHex(o["model_id"].get_str(), id, ierr)) {
        return;
    }
    CatalogEntry e;
    const bool local = cat.Find(id, e);
    if (local) {
        o.pushKV("useful_bytes_served", e.useful_bytes_served);
        o.pushKV("useful_bytes_received", e.useful_bytes_received);
        o.pushKV("served", e.useful_bytes_served);
        o.pushKV("received", e.useful_bytes_received);
        o.pushKV("seeding_started_at", e.seeding_started_at);
        if (e.completed_at) o.pushKV("completed_at", e.completed_at);
        const int64_t last_activity = std::max(e.last_access_at, e.last_served_at);
        if (last_activity) o.pushKV("last_activity", last_activity);
        if (!o.exists("source_path")) o.pushKV("source_path", e.source_path);
        if (e.useful_bytes_received > 0) {
            o.pushKV("ratio", static_cast<double>(e.useful_bytes_served) / static_cast<double>(e.useful_bytes_received));
        } else {
            o.pushKV("ratio", UniValue());
        }
        const int64_t now_ms = ConnNowMs();
        {
            std::lock_guard<std::mutex> ul(g_ul_mu);
            UlSample& samp = g_ul_last[id.Hex()];
            if (samp.ms > 0 && now_ms > samp.ms && e.useful_bytes_served >= samp.served) {
                const int64_t dt = now_ms - samp.ms;
                const int64_t dbytes = e.useful_bytes_served - samp.served;
                if (dbytes > 0) o.pushKV("ul_bytes_per_sec", dbytes * 1000 / dt);
            }
            samp.served = e.useful_bytes_served;
            samp.ms = now_ms;
        }
        std::string state = "local";
        if (e.incomplete) state = "downloading";
        else if (e.seeded) state = "seeding";
        else if (e.pinned) state = "pinned";
        o.pushKV("state", state);
    }
    ModelSearchRecord rec;
    std::vector<std::string> names;
    {
        std::lock_guard<std::mutex> lock(g_search_mu);
        if (const auto* r = g_search_idx.Get(id)) rec = *r;
        else if (local) rec = DraftSearchFromCatalog(e);
        names = AliasesHereLocked(id, rec);
    }
    std::string uri = o.exists("uri") && o["uri"].isStr() ? o["uri"].get_str() : rec.btx_uri;
    if (uri.empty() && local) EncodeResource(ResourceKind::MODEL, e.model_id, uri, ierr);
    if (uri.empty() && !id.IsNull()) EncodeResource(ResourceKind::MODEL, id, uri, ierr);
    if (!o.exists("uri") && !uri.empty()) o.pushKV("uri", uri);
    UniValue share = MakeShareObject(uri, rec);
    if (local) share.pushKV("file_count", static_cast<int>(e.core.files.size()));
    o.pushKV("share", share);
    UniValue aliases(UniValue::VARR);
    for (const auto& a : names) aliases.push_back(a);
    o.pushKV("aliases", aliases);
    const std::string name = !names.empty() ? names.front() :
        (!rec.display_name.empty() ? rec.display_name : (o.exists("label") ? o["label"].get_str() : ""));
    o.pushKV("name", name);
    if (local) o.pushKV("imported_at", e.imported_at);
    if (local) {
        UniValue files = cat.FileAvailabilityJson(e.artifact_id, e.core);
        int64_t have = 0, total = 0;
        for (const auto& f : files.getValues()) {
            if (f.exists("piece_count") && f["piece_count"].isNum()) have += f["piece_count"].getInt<int64_t>();
            if (f.exists("pieces_total") && f["pieces_total"].isNum()) total += f["pieces_total"].getInt<int64_t>();
        }
        if (total > 0) o.pushKV("percent", static_cast<int>(std::min<int64_t>(100, have * 100 / total)));
        else if (o.exists("complete") && o["complete"].isTrue()) o.pushKV("percent", 100);
        else if (e.incomplete) o.pushKV("percent", 0);
        else o.pushKV("percent", 100);
    }
}

void AttachDoctor(ModelCatalog& cat, UniValue& result)
{
    std::vector<unsigned char> pk, sk;
    Digest48 publisher_id;
    std::string perr;
    const bool id_ok = EnsureDefaultPublisherIdentity(HelperDir(cat), pk, sk, publisher_id, perr);
    result.pushKV("identity_ready", id_ok);
    if (id_ok) {
        result.pushKV("identity_id", publisher_id.Hex());
        result.pushKV("identity_label", "local publisher");
        result.pushKV("identity_wallet_key", false);
    } else if (!perr.empty()) {
        result.pushKV("identity_error", perr);
    }
    Pq1Context pq;
    result.pushKV("pq1_ready", pq.Ready());
    result.pushKV("ready_to_host", id_ok && pq.Ready() && cat.QuotaBytes() > 0);
    result.pushKV("watch_dir", g_runtime.watch_dir);
    std::vector<std::string> next;
    if (cat.QuotaBytes() == 0) next.emplace_back("set -modelstorage=auto or a positive size before import");
    if (!id_ok) next.emplace_back("createmodelidentity (helper also creates one on start)");
    if (id_ok && cat.QuotaBytes() > 0) next.emplace_back("hostmodel <path>  # pin, sign search card, demand-seed");
    next.emplace_back("searchmodels {\"scope\":\"LOCAL\"}");
    next.emplace_back("getmodeltransfers");
    result.pushKV("next_actions", NextActionsArray(next));
    result.pushKV("quota", cat.QuotaBytes());
    result.pushKV("pq1", result.exists("pq1_ready") && result["pq1_ready"].isTrue());
    const uint64_t remaining = cat.QuotaBytes() > cat.UsedBytes() ? cat.QuotaBytes() - cat.UsedBytes() : 0;
    result.pushKV("remaining_bytes", remaining);
    OperatorProfile prof = OperatorProfile::CUSTOM;
    ProfilePolicy policy;
    std::string perr2;
    (void)LoadOperatorProfile(OperatorProfilePath(HelperDir(cat)), prof, policy, perr2);
    result.pushKV("profile", OperatorProfileName(prof));
    result.pushKV("profile_host_mode", HostModeName(policy.host_mode));
    result.pushKV("cloud_optional", true);
    result.pushKV("cloud_layout_sentence",
                  "Cloud backing is optional. R2 AUTO stores one SOURCE_FILES object per original file and streams it; 4 MiB pieces remain the swarm unit.");
    result.pushKV("r2_auto_sentence",
                  "R2 AUTO is SOURCE_FILES + STREAM_FILE. PIECE_OBJECTS is an explicit override and is refused on R2 without allow_request_heavy_cloud_layout.");
    result.pushKV("automatic_spend_atoms", 0);
    std::string one = "hostmodel <path>";
    if (cat.QuotaBytes() == 0) one = "set -modelstorage=auto or a positive size before import";
    else if (!id_ok) one = "createmodelidentity (helper also creates one on start)";
    else if (!pq.Ready()) one = "install OpenSSL 3.5+ so PQ1 is ready";
    result.pushKV("one_liner", one);
}

void ApplyProfilePolicyLive(ModelCatalog& cat, const ProfilePolicy& policy)
{
    g_runtime.preserve_rare = policy.preserve_rare;
    g_runtime.follow_peers = policy.follow_peers;
    g_runtime.upload_bps = policy.upload_bps;
    g_runtime.demand_seed = policy.seed != "off";
    g_swarm.relay = policy.relay;
    g_swarm.host = HostModeWantsHosting(policy.host_mode);
    PreservationPolicy p = cat.Policy();
    p.preserve_rare = policy.preserve_rare;
    p.follow_configured_peers = policy.follow_peers;
    p.upload_bps = policy.upload_bps;
    SeedMode sm;
    if (SeedModeFromName(policy.seed, sm)) {
        p.seed_mode = sm;
        p.seed_upon_download = sm == SeedMode::AUTO;
    }
    cat.SetPolicy(p);
    RefreshAdvertisedHost(&cat);
    SetNodeModelHostAdvertised(g_runtime.advertised_host);
}

bool CollectPreviewFiles(const fs::path& src, std::vector<std::pair<fs::path, std::string>>& files, std::string& err)
{
    std::error_code sec;
    if (fs::is_symlink(src, sec)) {
        err = "symlink rejected";
        return false;
    }
    if (!fs::exists(src)) {
        err = "path does not exist";
        return false;
    }
    if (fs::is_regular_file(src)) {
        const std::string name = fs::PathToString(src.filename());
        if (RelPathLooksUnsafe(name)) {
            err = "pickle/.pt/.py/.so/.bin skipped";
            return false;
        }
        files.emplace_back(src, name);
        return true;
    }
    if (!fs::is_directory(src)) {
        err = "not a file or directory";
        return false;
    }
    for (const auto& ent : fs::recursive_directory_iterator(src)) {
        if (ent.is_symlink()) continue;
        if (!ent.is_regular_file()) continue;
        fs::path rel = fs::relative(ent.path(), src);
        const std::string rels = rel.generic_string();
        std::string perr;
        if (!IsPortableRelPath(rels, perr)) continue;
        if (RelPathLooksUnsafe(rels)) continue;
        files.emplace_back(ent.path(), rels);
    }
    if (files.empty()) {
        err = "no importable files (pickle/.pt/.py/.so/.bin skipped)";
        return false;
    }
    return true;
}

bool ImportAndPublish(ModelCatalog& cat, const std::string& path, bool pin, bool publish, UniValue& result, std::string& err_code, std::string& err)
{
    CatalogEntry e;
    // The held-back decision is inside ImportPath's catalog.json rename.
    // Do not seed here and unseed after the call returns.
    if (!cat.ImportPath(path, pin, e, err, [&cat](const CatalogEntry& entry) {
            return ImportMayDemandSeed(cat, entry);
        })) {
        err_code = "IMPORT_FAILED";
        if (cat.QuotaBytes() == 0) {
            err = err.empty() ? "payload storage is 0 until -modelstorage allocates a quota" : err;
        }
        return false;
    }
    std::string uri;
    EncodeResource(ResourceKind::MODEL, e.model_id, uri, err);
    err.clear();
    result.pushKV("schema_version", 2);
    result.pushKV("uri", uri);
    result.pushKV("model_id", e.model_id.Hex());
    result.pushKV("artifact_id", e.artifact_id.Hex());
    result.pushKV("admission", AdmissionLevelName(e.admission));
    result.pushKV("qualification", "structure only; not usefulness, safety, or alignment");
    result.pushKV("seeded", e.seeded);
    result.pushKV("pinned", e.pinned);
    // A pinned import still satisfies ShouldDemandSeed. Held-back plaintext
    // stays local_only, matching the unseeded bit already stored.
    const bool withheld = !ImportMayDemandSeed(cat, e);
    const bool demand = !withheld && (ShouldDemandSeed(cat.Policy(), e.admission) || e.seeded);
    result.pushKV("propagation", demand ? "demand" : "local_only");
    {
        std::string admission_code;
        if (!LivePathAllowed(e.model_id.Hex(), false, admission_code)) {
            std::string uerr;
            (void)cat.Seed(e.model_id, false, uerr);
            err_code = admission_code;
            err = "admission denied";
            return false;
        }
    }
    ModelSearchRecord rec = DraftSearchFromCatalog(e);
    rec.btx_uri = uri;
    if (publish) {
        std::string admission_code;
        if (!LivePathAllowed(e.model_id.Hex(), false, admission_code)) {
            err_code = admission_code;
            err = "admission denied";
            return false;
        }
        EnsureSearchBound();
        EnsureEconomy(cat);
        {
            std::lock_guard<std::mutex> lock(g_search_mu);
            if (const auto* prev = g_search_idx.Get(rec.model_id)) {
                rec.metadata_sequence = prev->metadata_sequence + 1;
                if (rec.canonical_name.empty()) rec.canonical_name = prev->canonical_name;
            }
        }
        std::string serr;
        (void)SignSearchRecordWithDefaultIdentity(HelperDir(cat), rec, serr);
        MarkOwnSearchRecord(rec);
        bool published = false;
        {
            std::lock_guard<std::mutex> lock(g_search_mu);
            published = g_search_idx.Put(rec, ConnNowMs(), err, {}, true);
            if (published) AfterIndexPut(rec, ConnNowMs());
        }
        PersistEconomy(cat);
        result.pushKV("search_published", published);
        result.pushKV("signed_metadata", rec.signed_ok);
        if (!published) {
            result.pushKV("search_error", err.empty() ? "search put rejected" : err);
            err.clear();
        }
        result.pushKV("format", rec.format);
        result.pushKV("family", rec.family);
        result.pushKV("quantization", rec.quantization);
    } else {
        result.pushKV("search_published", false);
        result.pushKV("signed_metadata", false);
        result.pushKV("format", rec.format);
        result.pushKV("family", rec.family);
        result.pushKV("quantization", rec.quantization);
    }
    result.pushKV("share", MakeShareObject(uri, rec));
    result.pushKV("next_actions", NextActionsArray({
        "searchmodels {\"scope\":\"LOCAL\"}",
        "getmodelsharecard " + uri,
        "getmodeltransfers",
    }));
    result.pushKV("automatic_spend_atoms", 0);
    PublishCatalogToCloud(cat, e, result);
    return true;
}

std::mutex g_watch_scan_mu;

/** How long the background scan must see a watched path unchanged before it
 *  takes it: two scans at least this far apart. A file being copied into the watch
 *  folder already has its final name, and a model header alone can pass the
 *  structure check, so the first scan would otherwise import a partial copy. */
constexpr std::chrono::milliseconds WATCH_SETTLE{5000};

/** Total size and newest modification time of a watched path (a file, or the
 *  files of a model folder). Only compared, so the clock epoch does not matter. */
std::pair<int64_t, int64_t> WatchSettleStamp(const fs::path& src)
{
    int64_t size = 0;
    int64_t newest = -1;
    std::error_code ec;
    auto add = [&](const fs::path& f) {
        const auto n = fs::file_size(f, ec);
        if (ec) return;
        const auto t = fs::last_write_time(f, ec);
        if (ec) return;
        size += static_cast<int64_t>(n);
        newest = std::max<int64_t>(newest, static_cast<int64_t>(t.time_since_epoch().count()));
    };
    if (fs::is_regular_file(src, ec)) {
        add(src);
    } else if (fs::is_directory(src, ec)) {
        std::vector<std::pair<fs::path, std::string>> files;
        std::string perr;
        if (CollectPreviewFiles(src, files, perr)) {
            for (const auto& f : files) {
                if (fs::is_regular_file(f.first, ec)) add(f.first);
            }
        }
    }
    return {size, newest};
}

/** What the background scan last saw of a watched path that is not taken yet. */
struct WatchSeen {
    std::pair<int64_t, int64_t> stamp;
    MockableSteadyClock::time_point since;
    MockableSteadyClock::time_point last_seen;
};
std::mutex g_watch_seen_mu;
std::map<std::string, WatchSeen> g_watch_seen;

/** Whether background scans at least WATCH_SETTLE apart have seen the same
 *  `stamp` for `key`. Paths not seen for a while are dropped, so a folder
 *  with many candidates cannot push out the ones still waiting. */
bool WatchPathSettled(const std::string& key, const std::pair<int64_t, int64_t>& stamp)
{
    const auto now = MockableSteadyClock::now();
    std::lock_guard<std::mutex> lock(g_watch_seen_mu);
    if (g_watch_seen.size() > 4096) {
        for (auto it = g_watch_seen.begin(); it != g_watch_seen.end();) {
            it = now - it->second.last_seen > 4 * WATCH_SETTLE ? g_watch_seen.erase(it) : std::next(it);
        }
    }
    auto [it, added] = g_watch_seen.try_emplace(key, WatchSeen{stamp, now, now});
    if (added) return false;
    it->second.last_seen = now;
    if (it->second.stamp != stamp) {
        it->second.stamp = stamp;
        it->second.since = now;
        return false;
    }
    return now - it->second.since >= WATCH_SETTLE;
}

void WatchPathTaken(const std::string& key)
{
    std::lock_guard<std::mutex> lock(g_watch_seen_mu);
    g_watch_seen.erase(key);
}

int ScanWatchDir(ModelCatalog& cat, UniValue& result, std::string& err, const std::string& dir_override = {},
                 std::atomic<bool>* stop = nullptr, bool require_settled = false)
{
    std::lock_guard<std::mutex> scan_lock(g_watch_scan_mu);
    result.setObject();
    result.pushKV("schema_version", 2);
    const std::string watch = dir_override.empty() ? g_runtime.watch_dir : dir_override;
    result.pushKV("watch_dir", watch);
    UniValue imported(UniValue::VARR);
    UniValue skipped(UniValue::VARR);
    UniValue opened(UniValue::VARR);
    UniValue retrieved(UniValue::VARR);
    auto skip_obj = [&](const std::string& path, const std::string& reason) {
        UniValue o(UniValue::VOBJ);
        o.pushKV("path", path);
        o.pushKV("reason", reason);
        skipped.push_back(o);
    };
    if (watch.empty()) {
        result.pushKV("imported", imported);
        result.pushKV("skipped", skipped);
        result.pushKV("opened", opened);
        result.pushKV("retrieved", retrieved);
        result.pushKV("imported_count", 0);
        result.pushKV("opened_count", 0);
        result.pushKV("retrieved_count", 0);
        result.pushKV("note", "set -modelwatch=<dir> or pass a path to scanmodelwatch");
        return 0;
    }
    const fs::path root = fs::PathFromString(watch);
    if (!fs::exists(root) || !fs::is_directory(root)) {
        err = "watch dir missing";
        result.pushKV("error", err);
        return 0;
    }
    UniValue seen;
    ReadJsonFile(HelperDir(cat) / "watch-imported.json", seen);
    struct WatchRow { int64_t size{-1}; int64_t mtime{-1}; };
    std::map<std::string, WatchRow> already;
    if (seen.exists("paths") && seen["paths"].isArray()) {
        for (const auto& p : seen["paths"].getValues()) {
            if (p.isStr()) already[p.get_str()] = {};
            else if (p.isObject() && p.exists("path") && p["path"].isStr()) {
                WatchRow row;
                if (p.exists("size") && p["size"].isNum()) row.size = p["size"].getInt<int64_t>();
                if (p.exists("mtime") && p["mtime"].isNum()) row.mtime = p["mtime"].getInt<int64_t>();
                already[p["path"].get_str()] = row;
            }
        }
    }
    auto consider = [&](const fs::path& src) {
        const std::string key = fs::PathToString(src);
        int64_t seen_size = -1;
        int64_t seen_mtime = -1;
        std::error_code stamp_ec;
        if (fs::is_regular_file(src, stamp_ec)) {
            seen_size = static_cast<int64_t>(fs::file_size(src, stamp_ec));
            const auto mtime = fs::last_write_time(src, stamp_ec);
            if (!stamp_ec) {
                seen_mtime = std::chrono::duration_cast<std::chrono::seconds>(mtime.time_since_epoch()).count();
            }
        }
        const auto prior = already.find(key);
        if (prior != already.end() &&
            (prior->second.size < 0 || (prior->second.size == seen_size &&
                                        (prior->second.mtime < 0 || prior->second.mtime == seen_mtime)))) {
            skip_obj(key, "already imported");
            return;
        }
        // The background scan takes a new or changed path only once it has
        // held still for one scan interval. An explicit scanmodelwatch call
        // still takes it at once: the caller says the file is ready.
        if (require_settled) {
            // aria2 writes the final name at full size and keeps its control
            // file next to it until the download is complete.
            std::error_code aria_ec;
            if (std::filesystem::exists(fs::PathFromString(key + ".aria2"), aria_ec)) {
                skip_obj(key, "still downloading");
                return;
            }
            if (!WatchPathSettled(key, WatchSettleStamp(src))) {
                skip_obj(key, "still changing");
                return;
            }
        }
        uint64_t nbytes = 0;
        std::error_code ec;
        if (fs::is_regular_file(src)) {
            nbytes = static_cast<uint64_t>(fs::file_size(src, ec));
        } else if (fs::is_directory(src)) {
            std::vector<std::pair<fs::path, std::string>> files;
            std::string perr;
            if (CollectPreviewFiles(src, files, perr)) {
                for (const auto& f : files) {
                    if (fs::is_regular_file(f.first)) nbytes += static_cast<uint64_t>(fs::file_size(f.first, ec));
                }
            }
        }
        if (cat.QuotaBytes() > 0 && !FitsQuota(cat.QuotaBytes(), cat.UsedBytes(), cat.ReservedBytes(), nbytes)) {
            skip_obj(key, "would not fit quota");
            return;
        }
        UniValue one(UniValue::VOBJ);
        std::string code, ierr;
        if (!ImportAndPublish(cat, key, true, true, one, code, ierr)) {
            skip_obj(key, ierr.empty() ? code : ierr);
            return;
        }
        imported.push_back(one);
        already[key] = WatchRow{seen_size, seen_mtime};
        if (require_settled) WatchPathTaken(key);
    };
    for (const auto& ent : fs::directory_iterator(root)) {
        if (ent.is_regular_file()) {
            const auto lower = ToLower(fs::PathToString(ent.path().filename()));
            if (LooksLikeSharePath(ent.path())) {
                const std::string key = fs::PathToString(ent.path());
                if (already.count(key)) {
                    skip_obj(key, "already opened");
                    continue;
                }
                UniValue one(UniValue::VOBJ);
                one.pushKV("path", key);
                one.pushKV("imported", false);
                one.pushKV("reason", "share_card");
                std::string share_text, serr;
                if (LoadShareText(ent.path(), share_text, serr)) {
                    const std::string uri = FirstBtxToken(share_text);
                    one.pushKV("uri", uri);
                    one.pushKV("share_text", share_text);
                    if (!uri.empty()) {
                        UniValue greq(UniValue::VOBJ);
                        greq.pushKV("method", "getmodel");
                        UniValue gp(UniValue::VARR);
                        gp.push_back(uri);
                        gp.push_back("FREE_ONLY");
                        greq.pushKV("params", gp);
                        UniValue retrieve;
                        std::string rcode, rerr;
                        // With the stop flag getmodel queues a retrieve job; without
                        // it, it downloads here and the caller waits for the WAN.
                        if (DispatchHelperRpc(cat, greq, retrieve, rcode, rerr, stop)) {
                            one.pushKV("retrieve", retrieve);
                            if (retrieve.exists("status") && retrieve["status"].isStr()) {
                                one.pushKV("status", retrieve["status"].get_str());
                            }
                            retrieved.push_back(one);
                        } else if (!rerr.empty() || !rcode.empty()) {
                            one.pushKV("retrieve_error", rerr.empty() ? rcode : rerr);
                        }
                    }
                } else {
                    one.pushKV("error", serr.empty() ? "not a share card" : serr);
                }
                opened.push_back(one);
                already[key] = {};
                continue;
            }
            if (LooksLikeWatchTemp(lower)) {
                skip_obj(fs::PathToString(ent.path()), "temp suffix");
                continue;
            }
            if (lower.ends_with(".gguf") || lower.ends_with(".safetensors") || lower.ends_with(".exl3")) consider(ent.path());
        } else if (ent.is_directory()) {
            std::vector<std::pair<fs::path, std::string>> files;
            std::string perr;
            if (CollectPreviewFiles(ent.path(), files, perr)) {
                bool has_weights = false;
                for (const auto& f : files) {
                    const auto lower = ToLower(f.second);
                    if (lower.ends_with(".gguf") || lower.ends_with(".safetensors") || lower.ends_with(".exl3")) has_weights = true;
                }
                if (has_weights) consider(ent.path());
                else skip_obj(fs::PathToString(ent.path()), "no weight files");
            }
        }
    }
    UniValue paths(UniValue::VARR);
    for (const auto& [p, row] : already) {
        UniValue o(UniValue::VOBJ);
        o.pushKV("path", p);
        if (row.size >= 0) o.pushKV("size", row.size);
        if (row.mtime >= 0) o.pushKV("mtime", row.mtime);
        paths.push_back(o);
    }
    UniValue store(UniValue::VOBJ);
    store.pushKV("paths", paths);
    std::string werr;
    WriteJsonFile(HelperDir(cat) / "watch-imported.json", store, werr);
    g_runtime.last_watch_scan_ms = ConnNowMs();
    g_runtime.last_watch_imported = static_cast<int>(imported.size());
    g_runtime.last_watch_skipped = static_cast<int>(skipped.size());
    result.pushKV("imported", imported);
    result.pushKV("skipped", skipped);
    result.pushKV("opened", opened);
    result.pushKV("retrieved", retrieved);
    result.pushKV("imported_count", static_cast<int>(imported.size()));
    result.pushKV("opened_count", static_cast<int>(opened.size()));
    result.pushKV("retrieved_count", static_cast<int>(retrieved.size()));
    result.pushKV("last_scan_ms", g_runtime.last_watch_scan_ms);
    result.pushKV("automatic_spend_atoms", 0);
    return static_cast<int>(imported.size());
}
std::mutex g_seed_budget_mu;
int64_t g_seed_tokens{0};
int64_t g_seed_last_ms{0};

// Set by RunModelDaemon so a pacing upload wakes on shutdown.
static std::atomic<bool>* g_seed_pace_stop{nullptr};

// An absent permit preserves standalone helper policy. An existing permit that
// cannot be read must not turn a governor pause into permission for optional work.
static bool ReadGovernorPermit(const ModelCatalog& cat, UniValue& permit)
{
    const fs::path path = HelperDir(cat) / "governor-permit.json";
    errno = 0;
    std::ifstream in(path, std::ios::binary);
    const int open_error = errno;
    if (!in) {
        std::error_code ec;
        const auto status = fs::symlink_status(path, ec);
        // Keep the original open error: a sharing/access error must not become
        // standalone mode merely because the pathname changes before this check.
        if (open_error == ENOENT &&
            (!ec || ec == std::errc::no_such_file_or_directory) &&
            status.type() == fs::file_type::not_found) {
            const bool parent_exists = fs::is_directory(path.parent_path(), ec);
            if (!parent_exists || ec) return false;
            permit = UniValue(UniValue::VOBJ);
            return true;
        }
        return false;
    }
    std::string contents;
    char buffer[4096];
    while (in) {
        in.read(buffer, sizeof(buffer));
        contents.append(buffer, static_cast<size_t>(in.gcount()));
    }
    if (in.bad() || !in.eof() || !permit.read(contents) || !permit.isObject()) return false;
    return true;
}

bool AllowModelSeedBytes(const ModelCatalog& cat, size_t n)
{
    UniValue o;
    if (!ReadGovernorPermit(cat, o)) return false;
    bool seeding_allowed = true;
    if (o.exists("seeding_allowed") && o["seeding_allowed"].isBool()) {
        seeding_allowed = o["seeding_allowed"].get_bool();
    }
    if (!seeding_allowed) return false;
    int64_t gov_cap = 0;
    bool have_gov = false;
    if (o.exists("upload_bps") && o["upload_bps"].isNum()) {
        // A JSON number that is not an int64 (1.5, 1048576.0, 1e6) is an
        // unreadable permit. getInt would throw, and the whole-file stream
        // loop does not catch that, which left the host socket in CLOSE-WAIT.
        const auto parsed = ToIntegral<int64_t>(o["upload_bps"].getValStr());
        if (!parsed) return false;
        gov_cap = *parsed;
        have_gov = true;
    }
    if (have_gov && gov_cap <= 0) return false;
    uint64_t cap = 0;
    if (have_gov) {
        cap = EffectiveHostUploadBps(g_runtime.upload_bps, gov_cap, seeding_allowed);
    } else if (g_runtime.upload_bps == 0) {
        return true;
    } else {
        cap = g_runtime.upload_bps;
    }
    if (cap == 0) return false;
    const int64_t cap_i = cap > static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) ?
                              std::numeric_limits<int64_t>::max() :
                              static_cast<int64_t>(cap);
    const int64_t now = static_cast<int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
    // Pace instead of refusing: reserve the bytes now (the bucket may go into
    // debt) and wait until the refill has paid for them, then send. A limit is
    // then an average upload rate, and peers see a slower piece, not a 429.
    // Refusing could never work: tokens never exceed cap, so a cap below the
    // 4 MiB piece size refused every piece, and above it the 1 s bucket still
    // refused most of a fetcher's parallel pieces, and fetchers then failed.
    int64_t wait_ms = 0;
    {
        std::lock_guard<std::mutex> lock(g_seed_budget_mu);
        if (g_seed_last_ms <= 0) g_seed_last_ms = now;
        const int64_t dt = std::max<int64_t>(0, now - g_seed_last_ms);
        g_seed_last_ms = now;
        // cap_i * dt can exceed int64 for a huge cap after a long idle gap.
        const int64_t refill = (dt > 0 && cap_i > std::numeric_limits<int64_t>::max() / dt) ?
                                   cap_i :
                                   cap_i * dt / 1000;
        g_seed_tokens = std::min(cap_i, g_seed_tokens > cap_i - refill ? cap_i : g_seed_tokens + refill);
        if (n > static_cast<size_t>(std::numeric_limits<int64_t>::max())) return false;
        wait_ms = SeedPaceWaitMs(g_seed_tokens, static_cast<int64_t>(n), cap_i);
        // Too far behind to finish inside a fetcher's request deadline: refuse
        // and leave the books as they were.
        if (wait_ms < 0) return false;
        g_seed_tokens -= static_cast<int64_t>(n);
    }
    for (int64_t slept = 0; slept < wait_ms; slept += 100) {
        if (g_seed_pace_stop && g_seed_pace_stop->load()) break;
        std::this_thread::sleep_for(std::chrono::milliseconds(std::min<int64_t>(100, wait_ms - slept)));
    }
    return true;
}

static bool PreservationPermitted(const ModelCatalog& cat)
{
    UniValue o;
    if (!ReadGovernorPermit(cat, o)) return false;
    if (!o.exists("preservation_allowed")) return true;
    return o["preservation_allowed"].isBool() && o["preservation_allowed"].get_bool();
}

static std::string LocalPexEndpoint()
{
    if (!g_swarm.nat.external.empty()) return g_swarm.nat.external;
    if (g_swarm.bind.empty()) return {};
    if (g_swarm.bind.rfind("0.0.0.0:", 0) == 0 || g_swarm.bind.rfind("[::]:", 0) == 0) return {};
    return g_swarm.bind;
}

static void RefreshLocalPex(ModelCatalog& cat)
{
    const std::string ep = LocalPexEndpoint();
    if (ep.empty()) return;
    UniValue listed;
    cat.List(listed);
    if (!listed.exists("models")) return;
    const int64_t now = static_cast<int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
    int n = 0;
    std::lock_guard<std::mutex> lock(g_swarm.pex_mu);
    for (const auto& m : listed["models"].getValues()) {
        if (!m.exists("seeded") || !m["seeded"].get_bool() || !m.exists("model_id")) continue;
        ProviderHint h;
        h.endpoint = ep;
        h.model_id = m["model_id"].get_str();
        h.availability_summary = "seeded";
        h.expiry_ms = now + PEX_DEFAULT_TTL_MS;
        g_swarm.pex.NoteLocal(h);
        if (++n >= static_cast<int>(PEX_MAX_RECORDS_PER_MESSAGE)) break;
    }
}

/** TTL'd gossip only. Never persist these into catalog.Peers() (operator -modelpeer / addmodelnode). */
void AppendPexGossipEndpoints(std::vector<std::string>& dest, const std::string& self)
{
    const int64_t now = ConnNowMs();
    std::lock_guard<std::mutex> lock(g_swarm.pex_mu);
    for (const auto& h : g_swarm.pex.Recent(now)) {
        if (h.endpoint.empty() || h.endpoint == self) continue;
        if (std::find(dest.begin(), dest.end(), h.endpoint) == dest.end()) dest.push_back(h.endpoint);
    }
    for (const auto& endpoint : g_native_lan.Endpoints()) {
        if (endpoint != self && std::find(dest.begin(), dest.end(), endpoint) == dest.end()) dest.push_back(endpoint);
    }
}

/** Observations made by this helper after PQ1, not caller-provided qualification flags. */
static UniValue NativeParticipationJson(ModelCatalog& cat)
{
    UniValue out(UniValue::VOBJ), peers(UniValue::VARR), families(UniValue::VARR), local;
    std::set<std::string> local_models;
    cat.List(local);
    if (local.exists("models") && local["models"].isArray()) for (const auto& item : local["models"].getValues()) {
        if (item["model_id"].isStr() && item["bytes_verified"].isTrue() && !item["incomplete"].isTrue())
            local_models.insert(item["model_id"].get_str());
    }
    std::map<std::string, std::set<std::string>> family_peers;
    std::set<std::string> authenticated_identities;
    const int64_t now = ConnNowMs();
    {
        std::lock_guard<std::mutex> lock(g_native_peers_mu);
        for (auto it = g_native_peers.begin(); it != g_native_peers.end();) {
            if (!NativePeerObservationFresh(it->second, now))
                it = g_native_peers.erase(it);
            else ++it;
        }
        for (const auto& [endpoint, observation] : g_native_peers) {
            authenticated_identities.insert(observation.transport_pin);
            UniValue peer(UniValue::VOBJ), models(UniValue::VARR);
            peer.pushKV("endpoint", endpoint);
            peer.pushKV("transport_pin", observation.transport_pin);
            peer.pushKV("observed_at_ms", observation.observed_at_ms);
            peer.pushKV("expires_at_ms", observation.observed_at_ms + NATIVE_PEER_TTL_MS);
            for (const auto& model : observation.advertised_models) {
                models.push_back(model);
                if (!local_models.count(model)) continue;
                family_peers[model].insert(observation.transport_pin);
            }
            peer.pushKV("advertised_models", models);
            peer.pushKV("compute_authorized", false);
            peers.push_back(peer);
        }
    }
    for (const auto& [model, members] : family_peers) {
        UniValue family(UniValue::VOBJ), member_pins(UniValue::VARR);
        for (const auto& pin : members) member_pins.push_back(pin);
        family.pushKV("model_id", model);
        family.pushKV("peer_transport_pins", member_pins);
        family.pushKV("role", "observer");
        family.pushKV("assurance", "LOCAL_BYTES_VERIFIED_REMOTE_AVAILABILITY_ADVERTISED");
        families.push_back(family);
    }
    out.pushKV("schema", "BTX/NativeParticipation/1");
    out.pushKV("network", g_native_network);
    out.pushKV("lan_enabled", g_native_lan_enabled.load());
    out.pushKV("lan_error", g_native_lan_error);
    out.pushKV("hint_count", static_cast<uint64_t>(g_native_lan.Endpoints().size()));
    out.pushKV("authenticated_peers", static_cast<uint64_t>(authenticated_identities.size()));
    out.pushKV("peer_observations", peers);
    out.pushKV("shared_model_families", families);
    out.pushKV("acquired_models", g_native_acquired.load());
    out.pushKV("automatic_spend_atoms", "0");
    out.pushKV("release_qualified", false);
    return out;
}

static void PersistNativeParticipation(ModelCatalog& cat)
{
    const fs::path dir = HelperDir(cat) / "swarm";
    std::error_code ec;
    if (fs::is_symlink(fs::symlink_status(dir, ec))) return;
    fs::create_directories(dir);
    std::string err;
    if (!SwarmFormWrite(dir / "native-participation.json", NativeParticipationJson(cat).write() + "\n", err))
        LogPrintf("native participation snapshot: %s\n", err);
}

bool JsonLooksLikeCloudSecret(const UniValue& o)
{
    if (!o.isObject()) return false;
    for (const std::string& k : o.getKeys()) {
        const std::string lk = ToLower(k);
        if (lk == "aws_secret_access_key" || lk == "secret_access_key" || lk == "secret" ||
            lk == "aws_access_key_id" || lk == "access_key_id" || lk == "aws_secret" ||
            lk == "aws_session_token" || lk == "session_token") {
            return true;
        }
        if (o[k].isStr()) {
            const std::string v = o[k].get_str();
            if (v.find("aws_secret_access_key") != std::string::npos) return true;
        }
    }
    return false;
}

bool CloudConfigFromJson(const UniValue& o, CloudStoreConfig& cfg, std::string& err)
{
    cfg = CloudStoreConfig{};
    if (!o.isObject()) {
        err = "cloud config must be an object";
        return false;
    }
    if (JsonLooksLikeCloudSecret(o)) {
        err = "pass credential_ref (0600 file or env name), not raw cloud secrets";
        return false;
    }
    if (o.exists("automatic_spend_atoms")) {
        if (!o["automatic_spend_atoms"].isNum() || o["automatic_spend_atoms"].getInt<int64_t>() != 0) {
            err = "automatic_spend_atoms must remain 0";
            return false;
        }
    }
    if (!o.exists("endpoint") || !o["endpoint"].isStr() || o["endpoint"].get_str().empty()) {
        err = "cloud endpoint is required";
        return false;
    }
    if (!o.exists("bucket") || !o["bucket"].isStr() || o["bucket"].get_str().empty()) {
        err = "cloud bucket is required";
        return false;
    }
    cfg.s3.endpoint = o["endpoint"].get_str();
    cfg.s3.bucket = o["bucket"].get_str();
    if (o.exists("prefix") && o["prefix"].isStr()) cfg.s3.prefix = o["prefix"].get_str();
    if (o.exists("region") && o["region"].isStr() && !o["region"].get_str().empty()) cfg.s3.region = o["region"].get_str();
    std::string layout = "AUTO";
    if (o.exists("layout") && o["layout"].isStr()) layout = o["layout"].get_str();
    else if (o.exists("cloud_object_layout") && o["cloud_object_layout"].isStr()) layout = o["cloud_object_layout"].get_str();
    if (!CloudObjectLayoutFromName(layout, cfg.layout)) {
        err = "layout must be AUTO|SOURCE_FILES|PIECE_OBJECTS";
        return false;
    }
    std::string provider = "AUTO";
    if (o.exists("provider") && o["provider"].isStr()) provider = o["provider"].get_str();
    else if (o.exists("cloud_provider") && o["cloud_provider"].isStr()) provider = o["cloud_provider"].get_str();
    if (!CloudProviderFromName(provider, cfg.provider)) {
        err = "provider must be AUTO|GENERIC_S3|AWS_S3|CLOUDFLARE_R2|MINIO";
        return false;
    }
    std::string strat = "AUTO";
    if (o.exists("read_strategy") && o["read_strategy"].isStr()) strat = o["read_strategy"].get_str();
    else if (o.exists("cloud_read_strategy") && o["cloud_read_strategy"].isStr()) strat = o["cloud_read_strategy"].get_str();
    if (!CloudReadStrategyFromName(strat, cfg.read_strategy)) {
        err = "read_strategy must be AUTO|STREAM_FILE|PIECE_GET";
        return false;
    }
    if (o.exists("credential_ref") && o["credential_ref"].isStr()) cfg.s3.creds.value = o["credential_ref"].get_str();
    std::string kind = "path";
    if (o.exists("credential_ref_kind") && o["credential_ref_kind"].isStr()) kind = o["credential_ref_kind"].get_str();
    cfg.s3.creds.kind = (ToLower(kind) == "env") ? CredentialRefKind::ENV : CredentialRefKind::PATH;
    if (cfg.s3.creds.value.rfind("env:", 0) == 0) {
        cfg.s3.creds.kind = CredentialRefKind::ENV;
        cfg.s3.creds.value = cfg.s3.creds.value.substr(4);
    } else if (cfg.s3.creds.value.rfind("file:", 0) == 0) {
        cfg.s3.creds.kind = CredentialRefKind::PATH;
        cfg.s3.creds.value = cfg.s3.creds.value.substr(5);
    }
    if (cfg.s3.creds.value.empty()) {
        err = "credential_ref is required";
        return false;
    }
    if (cfg.s3.creds.value.find('\n') != std::string::npos || cfg.s3.creds.value.find('=') != std::string::npos ||
        cfg.s3.creds.value.size() > 256 ||
        ToLower(cfg.s3.creds.value).find("akia") != std::string::npos ||
        ToLower(cfg.s3.creds.value).find("aws_secret") != std::string::npos) {
        err = "credential_ref looks like a secret; pass a 0600 path or env name";
        return false;
    }
    if (cfg.s3.creds.kind == CredentialRefKind::ENV) {
        for (unsigned char c : cfg.s3.creds.value) {
            if (!(std::isalnum(c) || c == '_')) {
                err = "credential env name is invalid";
                return false;
            }
        }
    } else {
        std::error_code ec;
        const fs::path p = fs::PathFromString(cfg.s3.creds.value);
        const auto st = fs::status(p, ec);
        if (!ec && st.type() == fs::file_type::regular) {
            const auto leaked = fs::perms::group_read | fs::perms::group_write | fs::perms::group_exec |
                                fs::perms::others_read | fs::perms::others_write | fs::perms::others_exec;
            if ((st.permissions() & leaked) != fs::perms::none) {
                err = "credential file must be mode 0600";
                return false;
            }
        }
    }
    cfg.allow_request_heavy_cloud_layout =
        o.exists("allow_request_heavy_cloud_layout") && o["allow_request_heavy_cloud_layout"].isBool() &&
        o["allow_request_heavy_cloud_layout"].get_bool();
    if (o.exists("projected_piece_objects") && o["projected_piece_objects"].isNum()) {
        cfg.projected_piece_objects = o["projected_piece_objects"].getInt<uint64_t>();
    }
    if (o.exists("budget_gets") && o["budget_gets"].isNum()) cfg.budget_gets = o["budget_gets"].getInt<uint64_t>();
    if (o.exists("budget_origin_bytes") && o["budget_origin_bytes"].isNum()) {
        cfg.budget_origin_bytes = o["budget_origin_bytes"].getInt<uint64_t>();
    }
    auto read_cap = [&](const char* key, uint64_t& dest) {
        if (!o.exists(key)) return;
        if (o[key].isNum()) dest = o[key].getInt<uint64_t>();
        else if (o[key].isStr()) {
            try {
                dest = static_cast<uint64_t>(std::stoull(o[key].get_str()));
            } catch (...) {
            }
        }
    };
    read_cap("budget_gets_per_day", cfg.budget_gets_per_day);
    read_cap("budget_gets_per_month", cfg.budget_gets_per_month);
    read_cap("budget_bytes_per_day", cfg.budget_bytes_per_day);
    read_cap("budget_bytes_per_month", cfg.budget_bytes_per_month);
    cfg.s3.use_fake = !o.exists("use_fake") || (o["use_fake"].isBool() && o["use_fake"].get_bool());
    cfg.s3.allow_http_loopback = o.exists("allow_http_loopback") && o["allow_http_loopback"].isBool() &&
                                o["allow_http_loopback"].get_bool();
    cfg.s3.allow_link_local = false;
    if (o.exists("allow_link_local") && o["allow_link_local"].isBool() && o["allow_link_local"].get_bool()) {
        err = "allow_link_local cannot be enabled; metadata/link-local hosts stay blocked";
        return false;
    }
    if (!S3HttpsTransportAvailable() && !cfg.s3.use_fake) {
        err = "HTTPS transport unavailable; set use_fake=true for in-process FakeS3";
        return false;
    }
    return true;
}

UniValue CloudConfigPersistJson(const CloudStoreConfig& cfg)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("endpoint", cfg.s3.endpoint);
    o.pushKV("bucket", cfg.s3.bucket);
    o.pushKV("prefix", cfg.s3.prefix);
    o.pushKV("region", cfg.s3.region);
    o.pushKV("layout", CloudObjectLayoutName(cfg.layout));
    o.pushKV("cloud_object_layout", CloudObjectLayoutName(cfg.layout));
    o.pushKV("provider", CloudProviderName(cfg.provider));
    o.pushKV("cloud_provider", CloudProviderName(cfg.provider));
    o.pushKV("read_strategy", CloudReadStrategyName(cfg.read_strategy));
    o.pushKV("cloud_read_strategy", CloudReadStrategyName(cfg.read_strategy));
    o.pushKV("credential_ref", cfg.s3.creds.value);
    o.pushKV("credential_ref_kind", cfg.s3.creds.kind == CredentialRefKind::ENV ? "env" : "path");
    o.pushKV("allow_request_heavy_cloud_layout", cfg.allow_request_heavy_cloud_layout);
    o.pushKV("projected_piece_objects", cfg.projected_piece_objects);
    o.pushKV("use_fake", cfg.s3.use_fake);
    o.pushKV("allow_http_loopback", cfg.s3.allow_http_loopback);
    o.pushKV("automatic_spend_atoms", 0);
    auto persist_cap = [&](const char* key, uint64_t v) {
        if (v != std::numeric_limits<uint64_t>::max()) o.pushKV(key, v);
    };
    persist_cap("budget_gets", cfg.budget_gets);
    persist_cap("budget_origin_bytes", cfg.budget_origin_bytes);
    persist_cap("budget_gets_per_day", cfg.budget_gets_per_day);
    persist_cap("budget_gets_per_month", cfg.budget_gets_per_month);
    persist_cap("budget_bytes_per_day", cfg.budget_bytes_per_day);
    persist_cap("budget_bytes_per_month", cfg.budget_bytes_per_month);
    return o;
}

void ApplyCloudCapsLocked()
{
    const bool ready = g_cloud && g_cloud->IsReady();
    SetAdvertisedCloudCaps(ready, ready && g_cloud->Layout() == CloudObjectLayout::SOURCE_FILES);
}

UniValue CloudPublicJson()
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("configured", g_cloud != nullptr);
    o.pushKV("automatic_spend_atoms", 0);
    o.pushKV("https_enabled", S3HttpsTransportAvailable());
    o.pushKV("secrets_in_response", false);
    if (!g_cloud) {
        o.pushKV("reachable", false);
        o.pushKV("auth", false);
        o.pushKV("auth_ok", false);
        o.pushKV("fake", false);
        if (!g_cloud_init_error.empty()) o.pushKV("init_error", g_cloud_init_error);
        return o;
    }
    UniValue cfg = g_cloud->ConfigJson();
    UniValue health = g_cloud->HealthJson();
    for (const std::string& k : cfg.getKeys()) o.pushKV(k, cfg[k]);
    for (const std::string& k : health.getKeys()) {
        if (!o.exists(k)) o.pushKV(k, health[k]);
    }
    o.pushKV("credential_ref", g_cloud_cfg.s3.creds.kind == CredentialRefKind::ENV
                                     ? (std::string("env:") + g_cloud_cfg.s3.creds.value)
                                     : fs::PathToString(fs::PathFromString(g_cloud_cfg.s3.creds.value).filename()));
    o.pushKV("auth_ok", health.exists("auth") ? health["auth"] : UniValue(false));
    o.pushKV("health", health);
    return o;
}

// The caller owns g_cloud_mu, including store initialization and budget reload.
void EnsureCloudLoadedLocked(ModelCatalog& cat)
{
    const fs::path dir = HelperDir(cat);
    if (g_cloud && g_cloud_dir == dir) {
        ApplyCloudCapsLocked();
        return;
    }
    g_cloud.reset();
    g_cloud_cfg = CloudStoreConfig{};
    g_cloud_dir = dir;
    g_cloud_init_error.clear();
    ApplyCloudCapsLocked();
    const fs::path config_path = dir / "cloud.json";
    std::error_code status_error;
    const auto status = fs::symlink_status(config_path, status_error);
    if (status.type() == fs::file_type::not_found &&
        (!status_error || status_error == std::errc::no_such_file_or_directory)) {
        return;
    }

    // Keep this diagnosis independent of the contents and location of the file.
    g_cloud_init_error = "saved cloud configuration (cloud.json) could not be loaded; restore a valid copy";
    UniValue stored;
    if (status_error || !fs::is_regular_file(config_path, status_error) ||
        !ReadJsonFile(config_path, stored) || !stored.isObject()) {
        return;
    }
    std::string err;
    CloudStoreConfig cfg;
    try {
        if (!CloudConfigFromJson(stored, cfg, err)) return;
    } catch (const std::runtime_error&) {
        // For example, a saved budget field can be outside its integer range.
        return;
    }
    cfg.budget_state_path = dir / "cloud-budget.json";
    cfg.s3.fake_store_dir = dir;
    auto store = std::make_unique<S3PieceStore>(cfg);
    if (!store->Init(err)) {
        // Keep the reason for getcloudstorageinfo: a refused origin must not
        // just disappear after a restart.
        g_cloud_init_error = err.empty() ? "cloud origin not ready" : err;
        return;
    }
    g_cloud_init_error.clear();
    g_cloud_cfg = cfg;
    g_cloud = std::move(store);
    ApplyCloudCapsLocked();
}

void EnsureCloudLoaded(ModelCatalog& cat)
{
    std::lock_guard<std::mutex> lock(g_cloud_mu);
    EnsureCloudLoadedLocked(cat);
}

void PublishCatalogToCloud(ModelCatalog& cat, const CatalogEntry& e, UniValue& result)
{
    std::string admission_code;
    if (!LivePathAllowed(e.model_id.Hex(), false, admission_code)) {
        result.pushKV("cloud_uploaded", false);
        result.pushKV("cloud_error", admission_code);
        return;
    }
    struct ActiveUpload {
        ModelCatalog& catalog;
        Digest48 artifact;
        ~ActiveUpload() { catalog.EndTransfer(artifact); }
    };
    cat.BeginTransfer(e.artifact_id);
    const ActiveUpload active{cat, e.artifact_id};
    std::lock_guard<std::mutex> lock(g_cloud_mu);
    EnsureCloudLoadedLocked(cat);
    if (!g_cloud || !g_cloud->IsReady()) {
        result.pushKV("cloud_uploaded", false);
        return;
    }
    UniValue files(UniValue::VARR);
    bool all_ok = true;
    const bool piece_layout = g_cloud->Layout() == CloudObjectLayout::PIECE_OBJECTS;
    for (uint32_t i = 0; i < e.core.files.size(); ++i) {
        CatalogFileStream source(cat, e.artifact_id, i, e.core.files[i]);
        const uint64_t n = e.core.files[i].size == 0 ? 1 : ((e.core.files[i].size + PIECE_SIZE - 1) / PIECE_SIZE);
        std::string cerr;
        UniValue f(UniValue::VOBJ);
        f.pushKV("file_index", static_cast<int>(i));
        f.pushKV("path", e.core.files[i].path);
        f.pushKV("bytes", e.core.files[i].size);
        f.pushKV("logical_pieces", n);
        f.pushKV("object_key", piece_layout ? g_cloud->PieceFileKey(e.artifact_id, i, 0) :
                                               g_cloud->SourceFileKey(e.artifact_id, i));
        const bool put_ok = source.Error().empty() && (piece_layout
                                 ? g_cloud->PutPieceObjects(e.artifact_id, i, source, e.core.files[i].size, cerr)
                                 : g_cloud->PutSourceFile(e.artifact_id, i, source, e.core.files[i].size, n, cerr));
        if (!source.Error().empty()) cerr = source.Error();
        if (!put_ok) {
            f.pushKV("ok", false);
            f.pushKV("error", cerr);
            all_ok = false;
        } else {
            f.pushKV("ok", true);
            if (piece_layout) f.pushKV("piece_objects", n);
        }
        files.push_back(f);
    }
    result.pushKV("cloud_files", files);
    result.pushKV("cloud_uploaded", all_ok);
    result.pushKV("cloud_layout", CloudObjectLayoutName(g_cloud->Layout()));
    if (!all_ok) result.pushKV("cloud_error", "one or more source files failed to upload");
}

bool TryHydrateFromCloud(ModelCatalog& cat, CatalogEntry& e, UniValue& result, std::string& err)
{
    std::string admission_code;
    if (!LivePathAllowed(e.model_id.Hex(), false, admission_code)) {
        err = admission_code;
        return false;
    }
    std::lock_guard<std::mutex> lock(g_cloud_mu);
    EnsureCloudLoadedLocked(cat);
    if (!g_cloud || !g_cloud->IsReady() || e.core.files.empty()) return false;
    const CloudObjectLayout layout = g_cloud->Layout();
    if (layout != CloudObjectLayout::SOURCE_FILES && layout != CloudObjectLayout::PIECE_OBJECTS) return false;
    const fs::path qdir = HelperDir(cat) / "cloud-hydrate-q";
    fs::create_directories(qdir);
    ModelStore quarantine(qdir, cat.QuotaBytes() ? cat.QuotaBytes() : (64ull << 20));
    int origin_gets = 0;
    for (uint32_t fi = 0; fi < e.core.files.size(); ++fi) {
        std::string serr;
        if (!GlobalOriginStampede().Allow("cloud-origin", "cloud", ConnNowMs(), serr)) {
            err = serr;
            return false;
        }
        const CoreFile& cf = e.core.files[fi];
        FileStreamHydration hyd(e.artifact_id, fi, cf.size, cat.Store(), quarantine);
        hyd.SetExpectedSha384(cf.sha384);
        hyd.SetExpectedPiecesRoot(cf.pieces_root);
        hyd.SetJobDir(HelperDir(cat));
        fs::path rejected = FileStreamJobPath(HelperDir(cat), e.artifact_id, fi);
        rejected += ".rejected";
        const auto clear_rejected = [&](std::string& cleanup_err) {
            std::error_code ec;
            std::filesystem::remove_all(qdir / "artifacts" / e.artifact_id.Hex().c_str() /
                                        std::to_string(fi).c_str(), ec);
            if (ec) { cleanup_err = "rejected cloud quarantine cleanup failed"; return false; }
            quarantine.RecountUsed();
            if (!DeleteFileStreamJob(HelperDir(cat), e.artifact_id, fi, cleanup_err)) return false;
            std::filesystem::remove(rejected, ec);
            if (ec) { cleanup_err = "rejected cloud marker cleanup failed"; return false; }
            return true;
        };
        std::error_code marker_error;
        const bool was_rejected = std::filesystem::exists(rejected, marker_error);
        if (marker_error) { err = "rejected cloud marker unreadable"; return false; }
        if (was_rejected && !clear_rejected(err)) return false;
        // Persist invalidation before deleting anything. A restart or cleanup
        // failure must retry cleanup rather than resume a rejected checkpoint.
        const auto discard_rejected = [&] {
            if (!hyd.IntegrityFailed()) return;
            if (!WriteBinaryFileAtomically(rejected, "file integrity rejected\n")) {
                err += "; rejected cloud checkpoint invalidation failed";
                return;
            }
            std::string cleanup_err;
            if (!clear_rejected(cleanup_err)) err += "; " + cleanup_err;
        };
        const auto finish = [&] {
            if (hyd.Finish(err)) return true;
            discard_rejected();
            return false;
        };
        FileStreamJobRecord rec;
        std::string jerr;
        const bool resume = LoadFileStreamJob(HelperDir(cat), e.artifact_id, fi, rec, jerr) &&
                            hyd.ApplyRecord(rec, jerr);
        if (layout == CloudObjectLayout::PIECE_OBJECTS) {
            const uint32_t n = cf.size == 0 ? 1u : static_cast<uint32_t>((cf.size + PIECE_SIZE - 1) / PIECE_SIZE);
            for (uint32_t p = hyd.Progress().next_piece; p < n; ++p) {
                std::vector<unsigned char> piece;
                if (!g_cloud->GetPieceObject(e.artifact_id, fi, p, piece, err)) {
                    GlobalOriginStampede().NoteError("cloud-origin", ConnNowMs());
                    return false;
                }
                if (!hyd.Feed(Span<const unsigned char>{piece.data(), piece.size()}, err)) return false;
                origin_gets += 1;
            }
            if (!finish()) return false;
        } else {
        const std::string key = g_cloud->SourceFileKey(e.artifact_id, fi);
        if (cf.size <= kCloudStreamChunkBytes && !resume) {
            std::vector<unsigned char> body;
            if (!g_cloud->GetSourceFile(e.artifact_id, fi, body, err)) {
                GlobalOriginStampede().NoteError("cloud-origin", ConnNowMs());
                return false;
            }
            if (!hyd.Feed(Span<const unsigned char>{body.data(), body.size()}, err)) return false;
            if (!finish()) return false;
            origin_gets += 1;
        } else {
            uint64_t pos = hyd.ResumeOffset();
            auto read = [&](size_t want, unsigned char* buf, size_t& got, std::string& rerr) -> bool {
                std::vector<unsigned char> chunk;
                if (!g_cloud->GetObject(key, pos, want, chunk, rerr)) return false;
                got = chunk.size();
                if (got) std::memcpy(buf, chunk.data(), got);
                pos += got;
                return true;
            };
            if (!hyd.Ingest(read, resume, err)) {
                discard_rejected();
                GlobalOriginStampede().NoteError("cloud-origin", ConnNowMs());
                return false;
            }
            origin_gets += hyd.Progress().origin_get_ops + hyd.Progress().origin_range_ops;
        }
        }
        if (!hyd.IsAdvertisable()) {
            err = "cloud hydration not advertisable";
            return false;
        }
        GlobalOriginStampede().NoteSuccess("cloud-origin");
    }
    result.pushKV("cloud_hydrated", true);
    result.pushKV("origin_get_ops", origin_gets);
    return true;
}

void LiveObserveFeed(const FeedEvent& fe)
{
    if (!BoundModelEventJournal()) return;
    ObserveResult ores;
    std::string jerr;
    (void)JournalObserveFeed(fe, ores, jerr);
}

void LiveObserveCampaign(const ReleaseCampaign& c, FeedEventType t)
{
    // A funding change goes to the journal as the event the feed noted for it
    // (NoteFundingChanged runs first), with that event's type and id, so each
    // funding step is one journal event and a repeated step is not.
    if (t == FeedEventType::RELEASE_FUNDING_CHANGED) {
        FeedEvent noted;
        if (g_feed.NotedFundingEvent(c, noted)) {
            LiveObserveFeed(noted);
            return;
        }
    }
    FeedEvent fe;
    fe.event_type = t;
    fe.model_id = c.model_id;
    fe.release_id = c.release_id.Hex();
    fe.published_at = c.campaign_created_at;
    fe.campaign = c;
    fe.has_campaign = true;
    LiveObserveFeed(fe);
}

bool IsCloudHelperMethod(const std::string& method)
{
    return method == "setcloudstorage" || method == "testcloudstorage" || method == "getcloudstorageinfo" ||
           method == "removemodelstorage" || method == "setmodelstoragepolicy";
}

// DispatchHelperRpc holds g_cloud_mu for this entire operation.
bool DispatchCloudStorageRpc(ModelCatalog& cat, const std::string& method, const UniValue& params, UniValue& result,
                             std::string& err_code, std::string& err)
{
    auto Arg0 = [&]() -> UniValue {
        if (params.isArray() && params.size() > 0) return params[0];
        if (params.isObject()) return params;
        return UniValue(UniValue::VOBJ);
    };
    if (method == "setcloudstorage") {
        UniValue o = Arg0();
        if (o.isArray() && o.size() > 0 && o[0].isObject()) {
            UniValue first = o[0]; // copy out before o is overwritten
            o = std::move(first);
        }
        CloudStoreConfig cfg;
        if (!CloudConfigFromJson(o, cfg, err)) {
            err_code = "INVALID_PARAMETER";
            return false;
        }
        cfg.budget_state_path = HelperDir(cat) / "cloud-budget.json";
        cfg.s3.fake_store_dir = HelperDir(cat);
        std::string perr;
        const fs::path cloud_path = HelperDir(cat) / "cloud.json";
        if (!WriteJsonFile(cloud_path, CloudConfigPersistJson(cfg), perr)) {
            err_code = "IO_ERROR";
            err = perr;
            return false;
        }
        std::error_code pec;
        fs::permissions(cloud_path, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, pec);
        g_cloud.reset();
        g_cloud_cfg = cfg;
        g_cloud_dir = HelperDir(cat);
        g_cloud_init_error.clear();
        auto store = std::make_unique<S3PieceStore>(cfg);
        std::string ierr;
        const bool ok = store->Init(ierr);
        if (ok) g_cloud = std::move(store);
        ApplyCloudCapsLocked();
        result = CloudPublicJson();
        if (!ok) g_cloud_init_error = ierr.empty() ? "cloud origin not ready" : ierr;
        result.pushKV("applied", ok);
        result.pushKV("note", ok ? "cloud origin configured locally; credentials stay in the ref"
                                  : (ierr.empty() ? "cloud.json persisted; origin not ready" : ierr));
        if (!ok) result.pushKV("init_error", ierr);
        result.pushKV("automatic_spend_atoms", 0);
        return true;
    }
    if (method == "testcloudstorage") {
        result = CloudPublicJson();
        bool probe_ok = false;
        if (g_cloud && g_cloud->IsReady()) {
            std::string dummy = "btx-cloud-probe";
            std::istringstream body(dummy);
            std::string perr;
            if (g_cloud->PutObject("health/probe", body, dummy.size(), perr)) {
                std::vector<unsigned char> got;
                probe_ok = g_cloud->GetObject("health/probe", 0, 0, got, perr) && got.size() == dummy.size();
            }
            result = CloudPublicJson();
            result.pushKV("probe_ok", probe_ok);
            if (!perr.empty()) result.pushKV("probe_error", perr);
        } else {
            result.pushKV("probe_ok", false);
            result.pushKV("note", "configure setcloudstorage first; real HTTPS R2 is NOT_RUN on this host");
        }
        result.pushKV("automatic_spend_atoms", 0);
        return true;
    }
    if (method == "getcloudstorageinfo") {
        result = CloudPublicJson();
        result.pushKV("automatic_spend_atoms", 0);
        return true;
    }
    if (method == "removemodelstorage") {
        UniValue o = Arg0();
        if (o.isArray() && o.size() > 0 && o[0].isObject()) {
            UniValue first = o[0]; // copy out before o is overwritten
            o = std::move(first);
        }
        std::string mode = "DETACH";
        if (o.exists("mode") && o["mode"].isStr()) mode = o["mode"].get_str();
        result.pushKV("mode", mode);
        result.pushKV("remote_objects_deleted", false);
        result.pushKV("automatic_spend_atoms", 0);
        if (mode == "MIGRATE") {
            result.pushKV("detached", false);
            result.pushKV("executed", false);
            result.pushKV("note", "MIGRATE is a plan only; no bulk I/O and no remote deletes");
            return true;
        }
        const fs::path cloud_path = HelperDir(cat) / "cloud.json";
        std::error_code rec;
        fs::remove(cloud_path, rec);
        if (rec) {
            err_code = "IO_ERROR";
            err = "could not remove cloud configuration: " + rec.message();
            return false;
        }
        g_cloud.reset();
        g_cloud_cfg = CloudStoreConfig{};
        g_cloud_init_error.clear();
        ApplyCloudCapsLocked();
        result = CloudPublicJson();
        result.pushKV("detached", true);
        result.pushKV("remote_objects_deleted", false);
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("note", "local handle detached; bucket objects were not deleted");
        return true;
    }
    if (method == "setmodelstoragepolicy") {
        result = CloudPublicJson();
        result.pushKV("policy_applied", g_cloud && g_cloud->IsReady());
        result.pushKV("bulk_io", false);
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("note", "local handle only; entering credentials does not approve unlimited I/O");
        return true;
    }
    err_code = "METHOD_NOT_FOUND";
    err = method;
    return false;
}

bool IsMirrorHelperMethod(const std::string& method)
{
    return method == "getmodelmirror" || method == "setmodelmirror";
}

UniValue MirrorPolicyToJson(const UniValue& stored, const OperatorProfile& prof, const ProfilePolicy& policy)
{
    UniValue o = stored.isObject() ? stored : UniValue(UniValue::VOBJ);
    o.pushKV("schema_version", 1);
    o.pushKV("role", "node");
    o.pushKV("mirror_privilege", false);
    o.pushKV("consensus", false);
    o.pushKV("search_authority", false);
    o.pushKV("profile", OperatorProfileName(prof));
    o.pushKV("preserve_rare", policy.preserve_rare);
    o.pushKV("automatic_spend_atoms", 0);
    int min_origins = 1;
    if (o.exists("min_independent_origins") && o["min_independent_origins"].isNum()) {
        min_origins = o["min_independent_origins"].getInt<int>();
    }
    if (min_origins < 1) min_origins = 1;
    o.pushKV("min_independent_origins", min_origins);
    o.pushKV("fetch_fails_below_min", false);
    o.pushKV("note", "mirror is a local keep/follow policy, not a monetary or consensus privilege");
    if (!o.exists("selectors") || !o["selectors"].isArray()) {
        o.pushKV("selectors", UniValue(UniValue::VARR));
    }
    return o;
}

//! setmodelmirror keeps one KEEP watch per selector. Its id comes from the
//! selector, so setting the same selector again replaces the watch.
static std::string MirrorKeepWatchId(const std::string& publisher, const std::string& collection, const std::string& query)
{
    const std::string selector = publisher + '\n' + collection + '\n' + query;
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(reinterpret_cast<const unsigned char*>(selector.data()), selector.size()).Finalize(digest);
    return "mirror-" + HexStr(Span<const unsigned char>{digest, 8});
}

bool DispatchMirrorRpc(ModelCatalog& cat, const std::string& method, const UniValue& params, UniValue& result,
                        std::string& err_code, std::string& err)
{
    auto Arg0 = [&]() -> UniValue {
        if (params.isArray() && params.size() > 0) return params[0];
        if (params.isObject()) return params;
        return UniValue(UniValue::VOBJ);
    };
    OperatorProfile prof = OperatorProfile::CUSTOM;
    ProfilePolicy policy;
    std::string perr;
    (void)LoadOperatorProfile(OperatorProfilePath(HelperDir(cat)), prof, policy, perr);
    const fs::path path = HelperDir(cat) / "mirror.json";
    std::lock_guard<std::mutex> store_lock(g_helper_store_mu);
    UniValue stored;
    const bool unreadable = JsonStoreUnreadable(path, stored);
    if (!stored.isObject()) stored.setObject();

    if (method == "getmodelmirror") {
        result = MirrorPolicyToJson(stored, prof, policy);
        return true;
    }
    if (method == "setmodelmirror") {
        if (unreadable) {
            err_code = "IO_ERROR";
            err = "mirror.json cannot be read; it is kept and not replaced";
            return false;
        }
        UniValue o = Arg0();
        if (o.isArray() && o.size() > 0 && o[0].isObject()) {
            UniValue first = o[0]; // copy out before o is overwritten
            o = std::move(first);
        }
        if (!o.isObject()) o.setObject();
        if (o.exists("automatic_spend_atoms") && o["automatic_spend_atoms"].getInt<int64_t>() != 0) {
            err_code = "INVALID_PARAMETER";
            err = "automatic_spend_atoms must remain 0";
            return false;
        }
        auto StrField = [&](const char* k) -> std::string {
            if (!o.exists(k) || o[k].isNull()) return {};
            if (o[k].isStr()) return o[k].get_str();
            return {};
        };
        const std::string publisher = StrField("publisher_id");
        const std::string collection = StrField("collection_id");
        const std::string query = StrField("query");
        // Every setmodelmirror call reads mirror.json and writes it again
        // whole: a selector field has a size bound, checked before the save.
        constexpr size_t MIRROR_SELECTOR_FIELD_MAX{4096};
        if (publisher.size() > MIRROR_SELECTOR_FIELD_MAX || collection.size() > MIRROR_SELECTOR_FIELD_MAX ||
            query.size() > MIRROR_SELECTOR_FIELD_MAX) {
            err_code = "INVALID_PARAMETER";
            err = "publisher_id, collection_id or query too long";
            return false;
        }
        int keep_latest = 0;
        if (o.exists("keep_latest") && !o["keep_latest"].isNull()) {
            if (o["keep_latest"].isNum()) keep_latest = o["keep_latest"].getInt<int>();
            else if (o["keep_latest"].isStr()) keep_latest = std::atoi(o["keep_latest"].get_str().c_str());
        }
        if (keep_latest < 0) {
            err_code = "INVALID_PARAMETER";
            err = "keep_latest must be non-negative";
            return false;
        }
        UniValue selectors = stored.exists("selectors") && stored["selectors"].isArray() ? stored["selectors"]
                                                                                           : UniValue(UniValue::VARR);
        UniValue sel(UniValue::VOBJ);
        sel.pushKV("publisher_id", publisher);
        sel.pushKV("collection_id", collection);
        sel.pushKV("query", query);
        sel.pushKV("keep_latest", keep_latest);
        int min_origins = 1;
        if (o.exists("min_independent_origins") && !o["min_independent_origins"].isNull()) {
            if (o["min_independent_origins"].isNum()) min_origins = o["min_independent_origins"].getInt<int>();
            else if (o["min_independent_origins"].isStr()) min_origins = std::atoi(o["min_independent_origins"].get_str().c_str());
        }
        if (min_origins < 1) {
            err_code = "INVALID_PARAMETER";
            err = "min_independent_origins must be >= 1";
            return false;
        }
        sel.pushKV("min_independent_origins", min_origins);
        sel.pushKV("automatic_spend_atoms", 0);
        UniValue next(UniValue::VARR);
        bool replaced = false;
        for (const UniValue& existing : selectors.getValues()) {
            if (!existing.isObject()) continue;
            const std::string ep = existing.exists("publisher_id") && existing["publisher_id"].isStr()
                                       ? existing["publisher_id"].get_str()
                                       : std::string();
            const std::string ec = existing.exists("collection_id") && existing["collection_id"].isStr()
                                       ? existing["collection_id"].get_str()
                                       : std::string();
            const std::string eq = existing.exists("query") && existing["query"].isStr() ? existing["query"].get_str()
                                                                                         : std::string();
            if (ep == publisher && ec == collection && eq == query) {
                next.push_back(sel);
                replaced = true;
            } else {
                next.push_back(existing);
            }
        }
        if (!replaced && (!publisher.empty() || !collection.empty() || !query.empty() || keep_latest > 0)) {
            next.push_back(sel);
        }
        stored.pushKV("selectors", next);
        stored.pushKV("min_independent_origins", min_origins);
        stored.pushKV("automatic_spend_atoms", 0);
        std::string werr;
        if (!WriteJsonFile(path, stored, werr)) {
            err_code = "IO_ERROR";
            err = werr;
            return false;
        }
        std::string keep_watch_id;
        if (BoundModelWatchStore() && (!publisher.empty() || !collection.empty() || !query.empty())) {
            const std::string watch_id = MirrorKeepWatchId(publisher, collection, query);
            if (keep_latest > 0) {
                ModelWatch w;
                w.watch_id = watch_id;
                w.action = ActionPolicy::KEEP;
                w.keep_n = keep_latest;
                if (!publisher.empty()) {
                    w.kind = WatchKind::PUBLISHER;
                    w.publisher_id = publisher;
                } else if (!collection.empty()) {
                    w.kind = WatchKind::COLLECTION;
                    w.collection_id = collection;
                } else {
                    w.kind = WatchKind::QUERY;
                    w.query_text = query;
                }
                std::string werr2;
                if (!BoundModelWatchStore()->PutWatch(w, werr2)) {
                    err_code = "IO_ERROR";
                    err = "mirror policy saved, but its keep_latest watch was not: " + werr2;
                    return false;
                }
                keep_watch_id = watch_id;
            } else {
                std::string remove_err;
                (void)BoundModelWatchStore()->RemoveWatch(watch_id, remove_err);
                if (!remove_err.empty()) {
                    err_code = "IO_ERROR";
                    err = "mirror policy saved, but its keep_latest watch was not removed: " + remove_err;
                    return false;
                }
            }
        }
        result = MirrorPolicyToJson(stored, prof, policy);
        result.pushKV("publisher_id", publisher);
        result.pushKV("collection_id", collection);
        result.pushKV("query", query);
        result.pushKV("keep_latest", keep_latest);
        if (!keep_watch_id.empty()) result.pushKV("watch_id", keep_watch_id);
        result.pushKV("applied", true);
        return true;
    }
    err_code = "METHOD_NOT_FOUND";
    err = method;
    return false;
}

void ExecuteQueuedFreeDownloads(ModelCatalog& cat, UniValue& result, std::atomic<bool>* stop)
{
    static thread_local bool in_drain = false;
    if (in_drain || !result.exists("actions") || !result["actions"].isArray()) return;
    in_drain = true;
    UniValue executed(UniValue::VARR);
    for (const UniValue& a_in : result["actions"].getValues()) {
        UniValue a = a_in;
        if (a.isObject() && a.exists("action") && a["action"].isStr() && a["action"].get_str() == "PREPARE_FUNDING") {
            SubscriptionEvent ev;
            if (a.exists("event_id") && a["event_id"].isStr()) ev.event_id = a["event_id"].get_str();
            if (a.exists("object_id") && a["object_id"].isStr()) ev.object_id = a["object_id"].get_str();
            SignedTerms terms;
            terms.known = false;
            a.pushKV("prepare_funding", PrepareFundingPlan(ev, terms));
            a.pushKV("unsigned", true);
            a.pushKV("wallet_signed", false);
            a.pushKV("wallet", false);
            a.pushKV("automatic_spend_atoms", 0);
            executed.push_back(a);
            continue;
        }
        if (a.isObject() && a.exists("action") && a["action"].isStr() && a["action"].get_str() == "FUND_WITH_MANDATE") {
            SubscriptionEvent ev;
            if (a.exists("event_id") && a["event_id"].isStr()) ev.event_id = a["event_id"].get_str();
            if (a.exists("object_id") && a["object_id"].isStr()) ev.object_id = a["object_id"].get_str();
            if (a.exists("publisher_id") && a["publisher_id"].isStr()) ev.publisher_id = a["publisher_id"].get_str();
            if (a.exists("mandate_id") && a["mandate_id"].isStr()) ev.mandate_id = a["mandate_id"].get_str();
            ev.action = "FUND_WITH_MANDATE";
            SignedTerms terms;
            terms.known = false;
            if (a.exists("signed_terms") && a["signed_terms"].isObject()) {
                std::string terr;
                (void)TermsFromJson(a["signed_terms"], terms, terr);
            }
            a.pushKV("prepare_funding", PrepareFundingPlan(ev, terms));
            a.pushKV("unsigned", true);
            a.pushKV("wallet_signed", false);
            a.pushKV("wallet", false);
            a.pushKV("spends", false);
            a.pushKV("automatic_spend_atoms", 0);
            if (ev.mandate_id.empty()) {
                a.pushKV("evaluate_ok", false);
                a.pushKV("evaluate_error", "FUND_WITH_MANDATE requires mandate_id");
                executed.push_back(a);
                continue;
            }
            UniValue p(UniValue::VOBJ);
            p.pushKV("mandate_id", ev.mandate_id);
            p.pushKV("event_id", ev.event_id);
            p.pushKV("object_id", ev.object_id);
            p.pushKV("publisher_id", ev.publisher_id);
            p.pushKV("action", "FUND_WITH_MANDATE");
            if (terms.known) {
                p.pushKV("signed_terms", a["signed_terms"]);
            }
            UniValue rparams(UniValue::VARR);
            rparams.push_back(p);
            UniValue rsv;
            std::string code, gerr;
            const bool ok = DispatchSubscriptionRpc("reservesubscriptionmandate", rparams, rsv, code, gerr);
            a.pushKV("evaluate_ok", ok);
            if (ok) a.pushKV("reservation", rsv);
            else a.pushKV("evaluate_error", gerr);
            executed.push_back(a);
            continue;
        }
        if (!a.isObject() || !a.exists("action") || a["action"].get_str() != "FREE_DOWNLOAD") {
            executed.push_back(a);
            continue;
        }
        if (!a.exists("object_id") || !a["object_id"].isStr() || a["object_id"].get_str().empty()) {
            executed.push_back(a);
            continue;
        }
        UniValue req(UniValue::VOBJ);
        req.pushKV("method", "getmodel");
        UniValue p(UniValue::VARR);
        p.push_back(a["object_id"].get_str());
        p.push_back("FREE_ONLY");
        req.pushKV("params", p);
        UniValue got;
        std::string code, gerr;
        const bool ok = DispatchHelperRpc(cat, req, got, code, gerr, stop);
        a.pushKV("queued_for_coordinator", false);
        a.pushKV("executed", ok);
        a.pushKV("getmodel_mode", "FREE_ONLY");
        a.pushKV("getmodel", got);
        if (!ok) a.pushKV("getmodel_error", gerr);
        a.pushKV("automatic_spend_atoms", 0);
        executed.push_back(a);
    }
    UniValue rebuilt(UniValue::VOBJ);
    for (const std::string& k : result.getKeys()) {
        if (k == "actions") continue;
        rebuilt.pushKV(k, result[k]);
    }
    rebuilt.pushKV("actions", executed);
    result = std::move(rebuilt);
    in_drain = false;
}

bool DispatchHelperRpc(ModelCatalog& cat, const UniValue& request, UniValue& result, std::string& err_code, std::string& err, std::atomic<bool>* stop, bool include_wallet_observation)
{
    result = UniValue(UniValue::VOBJ);
    try {
    const std::string requested =
        (request.exists("method") && request["method"].isStr()) ? request["method"].get_str() : "";
    std::string alias_of;
    const std::string method = ResolveHelperMethodAlias(requested, alias_of);
    struct CatalogAliasStamp {
        UniValue& result;
        std::string alias_of;
        std::string requested;
        ~CatalogAliasStamp()
        {
            if (alias_of.empty() || !result.isObject()) return;
            if (!result.exists("alias_of")) result.pushKV("alias_of", alias_of);
            if (!result.exists("catalog_method")) result.pushKV("catalog_method", requested);
        }
    } alias_stamp{result, alias_of, requested};
    const UniValue params = request.exists("params") ? request["params"] : UniValue(UniValue::VARR);
    auto Arg = [&](size_t i) -> const UniValue& {
        if (params.isArray() && params.size() > i) return params[i];
        static const UniValue none;
        return none;
    };

    if (!BoundModelEventJournal()) BindModelEventLayer(HelperDir(cat));
    EnsureSafetyBound(HelperDir(cat));
    LoadRetrieveJobs(cat);
    if (IsCloudHelperMethod(method)) {
        // Refuse contention before idempotency can cache a transient busy reply
        // or a configuration write can replace the active upload's settings.
        std::unique_lock<std::mutex> cloud_lock(g_cloud_mu, std::try_to_lock);
        if (!cloud_lock.owns_lock()) {
            err_code = "HELPER_BUSY";
            err = "cloud operation in progress; retry later";
            return false;
        }
        if (method != "setcloudstorage" && method != "removemodelstorage") EnsureCloudLoadedLocked(cat);
        if (method == "setcloudstorage" || method == "setmodelstoragepolicy") {
            return WithNetwork02Idempotency(method, params, result, err_code, err, [&] {
                return DispatchCloudStorageRpc(cat, method, params, result, err_code, err);
            });
        }
        return DispatchCloudStorageRpc(cat, method, params, result, err_code, err);
    }
    if (IsNetwork02HelperMethod(method)) {
        return DispatchNetwork02Rpc(cat, method, params, result, err_code, err);
    }
    if (IsHcpHelperMethod(method)) {
        return DispatchHcpRpc(cat, method, params, result, err_code, err);
    }
    if (IsCapabilityHelperMethod(method)) {
        return DispatchCapabilityRpc(cat, method, params, result, err_code, err);
    }
    if (IsMirrorHelperMethod(method)) {
        if (method == "setmodelmirror") {
            return WithNetwork02Idempotency(method, params, result, err_code, err, [&] {
                return DispatchMirrorRpc(cat, method, params, result, err_code, err);
            });
        }
        return DispatchMirrorRpc(cat, method, params, result, err_code, err);
    }
    if (IsModelWatchHelperMethod(method)) {
        {
            // FUND_WITH_MANDATE watches look their mandate up in the same store.
            std::string bind_err;
            (void)EnsureSubscriptionStoreBound(HelperDir(cat), bind_err);
        }
        const bool ok = DispatchModelWatchRpc(method, params, result, err_code, err, stop);
        if (ok && method == "getmodelwatchactions" && result.exists("actions")) {
            // A peek must remain read-only, including the helper's post-RPC
            // action dispatcher. Only an actual drain may execute actions.
            const bool drained = result["drained"].isTrue();
            if (drained) ExecuteQueuedFreeDownloads(cat, result, stop);
            result.pushKV("executed_free_downloads", drained);
        }
        return ok;
    }
    // A distinct method makes mixed-version pairs fail closed: older helpers
    // cannot silently ignore the requested view and return their shared cache.
    if (method == "getrestrictedmodelview") {
        if (!params.isArray() || params.size() != 2 || !params[0].isStr() ||
            !params[1].isArray() || !IsWalletObservationRead(params[0].get_str())) {
            err_code = "INVALID_PARAMETER";
            err = "expected a supported observation read and its argument array";
            return false;
        }
        UniValue scoped(UniValue::VOBJ);
        scoped.pushKV("method", params[0]);
        scoped.pushKV("params", params[1]);
        if (!DispatchHelperRpc(cat, scoped, result, err_code, err, stop, false)) return false;
        DropLocalFundingFields(result);
        return true;
    }
    if (IsSubscriptionHelperMethod(method)) {
        std::string bind_err;
        if (!EnsureSubscriptionStoreBound(HelperDir(cat), bind_err)) {
            err_code = "IO";
            err = "subscription mandate store: " + bind_err;
            return false;
        }
        return DispatchSubscriptionRpc(method, params, result, err_code, err);
    }
    if (method == "getmodelprofile") {
        OperatorProfile prof = OperatorProfile::CUSTOM;
        ProfilePolicy policy;
        std::string perr;
        (void)LoadOperatorProfile(OperatorProfilePath(HelperDir(cat)), prof, policy, perr);
        result = OperatorProfileToJson(prof, policy);
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("note", "preset only; no monetary, search, consensus, or bounty privilege");
        return true;
    }
    if (method == "setmodelprofile") {
        std::string name;
        UniValue overrides(UniValue::VOBJ);
        if (params.isArray() && params.size() > 0 && params[0].isStr()) name = params[0].get_str();
        else if (params.isArray() && params.size() == 1 && params[0].isObject() && params[0]["profile"].isStr()) {
            name = params[0]["profile"].get_str();
            overrides = params[0];
        }
        if (params.isArray() && params.size() == 2 && params[0].isStr()) overrides = params[1];
        if (!params.isArray() || params.empty() || params.size() > 2) {
            err_code = "INVALID_PARAMETER"; err = "expected profile and optional overrides object"; return false;
        }
        OperatorProfile prof = OperatorProfile::CUSTOM;
        if (!ParseOperatorProfile(name, prof)) {
            err_code = "INVALID_PARAMETER";
            err = "profile must be personal|infrastructure|mirror|custom";
            return false;
        }
        ProfileOverrides ov;
        if (!ParseProfileOverridesJson(overrides, ov, err)) { err_code = "INVALID_PARAMETER"; return false; }
        if (overrides.exists("profile")) {
            OperatorProfile override_profile;
            if (!ParseOperatorProfile(overrides["profile"].get_str(), override_profile) || override_profile != prof) {
                err_code = "INVALID_PARAMETER"; err = "conflicting profile names"; return false;
            }
        }
        const ProfilePolicy policy = ResolveProfile(prof, ov);
        std::lock_guard<std::mutex> profile_lock(g_profile_update_mu);
        std::string serr;
        if (!SaveOperatorProfile(OperatorProfilePath(HelperDir(cat)), prof, policy, serr)) {
            err_code = "IO_ERROR";
            err = serr;
            return false;
        }
        result = OperatorProfileToJson(prof, policy);
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("applied", true);
        result.pushKV("runtime_apply", "QUEUED");
        result.pushKV("note", "saved; helper loop applies storage and role policy on its next iteration; no execution or payment grant");
        g_pending_profile = policy;
        return true;
    }

    if (IsComputeHelperMethod(method)) {
        return DispatchComputeHelperRpc(cat, method, params, result, err_code, err);
    }

    if (IsBountyHelperMethod(method)) {
        const bool ok = DispatchBountyHelperRpc(cat, method, params, result, err_code, err);
        if (ok && (method == "publishbounty" || method == "revisebounty") && result.exists("search_record")) {
            EnsureSearchBound();
            ModelSearchRecord rec;
            std::string ierr;
            const UniValue& sr = result["search_record"];
            rec.object_kind = "BOUNTY";
            rec.expires_at = 0;
            rec.metadata_sequence = 1;
            if (sr.exists("canonical_name") && sr["canonical_name"].isStr()) rec.canonical_name = sr["canonical_name"].get_str();
            if (sr.exists("display_name") && sr["display_name"].isStr()) rec.display_name = sr["display_name"].get_str();
            if (sr.exists("short_description") && sr["short_description"].isStr()) rec.short_description = sr["short_description"].get_str();
            if (sr.exists("description") && sr["description"].isStr()) rec.description = sr["description"].get_str();
            if (result.exists("bounty_id") && result["bounty_id"].isStr()) {
                rec.bounty_id = result["bounty_id"].get_str();
                Digest48::FromHex(rec.bounty_id, rec.model_id, ierr);
                rec.artifact_id = rec.model_id;
            }
            std::vector<unsigned char> pk, sk;
            Digest48 sid;
            if (LoadOrCreateResearchIdentity(HelperDir(cat), pk, sk, sid, ierr)) {
                rec.pubkey = pk;
                SignSearchRecord(rec, Span<const unsigned char>{sk.data(), sk.size()}, ierr);
                MarkOwnSearchRecord(rec);
            }
            std::lock_guard<std::mutex> lock(g_search_mu);
            g_search_idx.Put(rec, ConnNowMs(), ierr);
        }
        if (ok && (method == "searchbounties" || method == "getmodelbounties")) {
            UniValue q(UniValue::VOBJ);
            if (params.isArray() && params.size() > 0 && params[0].isObject()) q = params[0];
            else if (params.isObject()) q = params;
            SearchScope scope = SearchScope::LOCAL;
            if (q.exists("scope")) ParseSearchScope(q["scope"].get_str(), scope);
            result.pushKV("global_complete", false);
            if (scope != SearchScope::LOCAL) {
                EnsureEconomy(cat); // read the saved index peers
                std::vector<std::string> index_peers;
                std::vector<std::string> fanout;
                auto add_ep = [&](const std::string& ep) {
                    if (ep.empty()) return;
                    if (!g_swarm.bind.empty() && (ep == g_swarm.bind || ep == "[" + g_swarm.bind + "]")) return;
                    if (std::find(fanout.begin(), fanout.end(), ep) != fanout.end()) return;
                    if (static_cast<int>(fanout.size()) >= SEARCH_FANOUT_MAX) return;
                    fanout.push_back(ep);
                };
                {
                    std::lock_guard<std::mutex> lock(g_search_mu);
                    index_peers = g_search_idx.IndexPeers();
                    for (const auto& p : index_peers) add_ep(p);
                    for (const auto& p : cat.Peers()) add_ep(p);
                }
                {
                    std::vector<std::string> gossip;
                    AppendPexGossipEndpoints(gossip, g_swarm.bind);
                    for (const auto& ep : gossip) add_ep(ep);
                }
                SearchQuery sq;
                std::string perr;
                ParseSearchQuery(q, sq, perr);
                sq.filters.object_kind = "BOUNTY";
                sq.scope = SearchScope::NETWORK;
                SearchJob job;
                {
                    std::lock_guard<std::mutex> lock(g_search_mu);
                    job = g_search_rt.Start(sq, {}, ConnNowMs());
                }
                Pq1Context pq;
                std::string tls_err;
                const fs::path pinfile = HelperDir(cat) / "tls" / "pins.json";
                const bool pq_ok = LoadPq1Identity(pq, HelperDir(cat), tls_err);
                UniValue qbody(UniValue::VOBJ);
                qbody.pushKV("text", sq.text);
                qbody.pushKV("limit", sq.limit);
                qbody.pushKV("ttl", SEARCH_TTL_DEFAULT);
                qbody.pushKV("query_id", job.query_id);
                qbody.pushKV("scope", "LOCAL");
                UniValue filters(UniValue::VOBJ);
                filters.pushKV("object_kind", "BOUNTY");
                qbody.pushKV("filters", filters);
                int index_queried = 0;
                int responses = 0;
                int timed = 0;
                UniValue extra(UniValue::VARR);
                for (const auto& ep : fanout) {
                    {
                        std::lock_guard<std::mutex> cl(g_search_mu);
                        if (g_search_rt.IsCancelled(job.query_id)) break;
                    }
                    if (!pq_ok) {
                        ++timed;
                        continue;
                    }
                    UniValue reply;
                    bool to = false;
                    std::string perr2;
                    const bool is_index = std::find(index_peers.begin(), index_peers.end(), ep) != index_peers.end();
                    if (QuerySearchPeer(pq, pinfile, ep, qbody, reply, to, perr2)) {
                        ++responses;
                        if (is_index) ++index_queried;
                        const UniValue cards = PeerBountySearchCards(reply, ConnNowMs());
                        for (const auto& card : cards.getValues()) {
                            extra.push_back(card);
                        }
                    } else if (to) {
                        ++timed;
                    }
                }
                {
                    std::lock_guard<std::mutex> lock(g_search_mu);
                    const auto local_hits = g_search_idx.Search(sq, ConnNowMs());
                    UniValue arr = result.exists("results") && result["results"].isArray() ? result["results"]
                                                                                            : UniValue(UniValue::VARR);
                    std::set<std::string> seen;
                    for (const auto& r : arr.getValues()) {
                        if (r.exists("bounty_id") && r["bounty_id"].isStr()) seen.insert(r["bounty_id"].get_str());
                    }
                    for (const auto& h : local_hits) {
                        if (h.rec.object_kind != "BOUNTY") continue;
                        if (!h.rec.bounty_id.empty() && seen.count(h.rec.bounty_id)) continue;
                        arr.push_back(SearchRecordToJson(h.rec));
                        if (!h.rec.bounty_id.empty()) seen.insert(h.rec.bounty_id);
                    }
                    for (const auto& card : extra.getValues()) {
                        const std::string bid =
                            card.exists("bounty_id") && card["bounty_id"].isStr() ? card["bounty_id"].get_str() : "";
                        if (!bid.empty() && seen.count(bid)) continue;
                        arr.push_back(card);
                        if (!bid.empty()) seen.insert(bid);
                    }
                    result.pushKV("results", arr);
                    g_search_rt.Finish(job);
                }
                result.pushKV("complete", false);
                result.pushKV("global_complete", false);
                result.pushKV("index_peers_configured", static_cast<int>(index_peers.size()));
                result.pushKV("index_peers_queried", index_queried);
                result.pushKV("responses_received", responses);
                result.pushKV("timed_out", timed);
                result.pushKV("query_id", job.query_id);
                result.pushKV("fanout_attempted", true);
            } else {
                EnsureSearchBound();
                SearchQuery sq;
                std::string perr;
                ParseSearchQuery(q, sq, perr);
                sq.filters.object_kind = "BOUNTY";
                std::lock_guard<std::mutex> lock(g_search_mu);
                const auto local_hits = g_search_idx.Search(sq, ConnNowMs());
                UniValue arr = result.exists("results") && result["results"].isArray() ? result["results"]
                                                                                    : UniValue(UniValue::VARR);
                std::set<std::string> seen;
                for (const auto& r : arr.getValues()) {
                    if (r.exists("bounty_id") && r["bounty_id"].isStr()) seen.insert(r["bounty_id"].get_str());
                }
                for (const auto& h : local_hits) {
                    if (h.rec.object_kind != "BOUNTY") continue;
                    const std::string bid = h.rec.bounty_id.empty() ? h.rec.model_id.Hex() : h.rec.bounty_id;
                    if (!bid.empty() && seen.count(bid)) continue;
                    UniValue card(UniValue::VOBJ);
                    card.pushKV("bounty_id", bid);
                    card.pushKV("object_kind", "BOUNTY");
                    card.pushKV("title", h.rec.canonical_name);
                    card.pushKV("description", h.rec.short_description.empty() ? h.rec.description : h.rec.short_description);
                    arr.push_back(card);
                    if (!bid.empty()) seen.insert(bid);
                }
                UniValue out(UniValue::VOBJ);
                if (result.isObject()) {
                    for (const std::string& k : result.getKeys()) {
                        if (k == "results") continue;
                        out.pushKV(k, result[k]);
                    }
                }
                out.pushKV("results", arr);
                result = out;
            }
        }
        return ok;
    }

    if (method == "getmodelnetworkinfo" || method == "getmodelcryptoinfo") {
        result.pushKV("schema_version", 2);
        result.pushKV("enabled", true);
        result.pushKV("helper_ready", true);
        Pq1Context pq;
        result.pushKV("pq1_ready", pq.Ready());
        result.pushKV("error", pq.Ready() ? "" : pq.Error());
        result.pushKV("openssl", OpenSSL_version(OPENSSL_VERSION));
        result.pushKV("transport", "pq1");
        result.pushKV("cryptographic_profile", pq.CryptoProfile());
        result.pushKV("organization_enrollment_required", pq.EnrolledRuntime());
        result.pushKV("approved_provider_selected", pq.ApprovedProvider());
        result.pushKV("new_release_encryption",
#ifdef BTX_WITH_CRYPTOCORE
                      SelectedModelStorageProvider() ? "BTXENC3_AES_256_GCM" :
#endif
                      "BTXENC2_XCHACHA20_POLY1305");
        result.pushKV("legacy_release_conversion_required", pq.EnrolledRuntime());
        result.pushKV("quic", false);
        result.pushKV("evaluated_transport", [] {
            UniValue o(UniValue::VOBJ);
            o.pushKV("utp", "NONSHIPPING");
            o.pushKV("quic", false);
            o.pushKV("content_defined_dedup", "NONSHIPPING");
            o.pushKV("erasure_64_80", "NONSHIPPING");
            o.pushKV("catalog_10m", "NOT_RUN");
            o.pushKV("btx_torrentd_process", false);
            return o;
        }());
        result.pushKV("group", "MLKEM768");
        result.pushKV("cipher", "TLS_AES_256_GCM_SHA384");
        result.pushKV("sigalg", "mldsa44");
        result.pushKV("max_send_fragment", 512);
        result.pushKV("resumption", false);
        result.pushKV("early_data", false);
        result.pushKV("retrieval_default", "FREE_ONLY");
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("quota_bytes", cat.QuotaBytes());
        result.pushKV("used_bytes", cat.UsedBytes());
        result.pushKV("storage_mode", StorageModeName(g_runtime.storage_mode));
        result.pushKV("storage_target_bytes", g_runtime.target_bytes);
        result.pushKV("storage_effective_quota_bytes", g_runtime.effective_quota ? g_runtime.effective_quota : cat.QuotaBytes());
        result.pushKV("storage_used_bytes", cat.UsedBytes());
        result.pushKV("storage_pinned_bytes", cat.PinnedBytes());
        result.pushKV("storage_reclaimable_bytes", cat.ReclaimableBytes());
        result.pushKV("filesystem_capacity_bytes", g_runtime.fs_capacity);
        result.pushKV("filesystem_available_bytes", g_runtime.fs_available);
        result.pushKV("filesystem_reserve_bytes", g_runtime.reserve_bytes);
        result.pushKV("seed_mode", cat.Policy().seed_mode == SeedMode::AUTO ? "auto" : SeedModeName(cat.Policy().seed_mode));
        result.pushKV("demand_seed", g_runtime.demand_seed && cat.Policy().seed_mode == SeedMode::AUTO && cat.QuotaBytes() > 0);
        result.pushKV("preserve_rare", g_runtime.preserve_rare);
        result.pushKV("follow_configured_peers", cat.Policy().follow_configured_peers);
        result.pushKV("public_host_reachable", g_runtime.public_host_reachable);
        RefreshAdvertisedHost(&cat);
        result.pushKV("advertised_host", g_runtime.advertised_host);
        {
            FileStreamCaps caps;
            caps.random_piece_access = true;
            caps.sequential_file_stream = true;
            std::vector<std::string> origin_ids;
            bool source_files = true;
            uint64_t n_files = 0;
            uint64_t n_pieces = 0;
            caps.local_piece_complete = CatalogHasVerifiedSeededRange(cat);
            std::unique_lock<std::mutex> cloud_lock(g_cloud_mu, std::try_to_lock);
            result.pushKV("cloud_storage_busy", !cloud_lock.owns_lock());
            if (cloud_lock.owns_lock()) {
                EnsureCloudLoadedLocked(cat);
                const bool ready = g_cloud && g_cloud->IsReady();
                const bool live_origin = ready && !g_cloud_cfg.s3.use_fake;
                caps.direct_file_seed = live_origin && g_cloud->Layout() == CloudObjectLayout::SOURCE_FILES;
                caps.origin_file_complete = ready;
                source_files = !ready || g_cloud->Layout() == CloudObjectLayout::SOURCE_FILES;
                if (ready) {
                    if (live_origin) origin_ids.push_back(std::string("cloud:") + g_cloud_cfg.s3.bucket);
                    result.pushKV("cloud_storage", CloudPublicJson());
                }
            }
            result.pushKV("delivery", FileStreamCapsJson(caps));
            if (cloud_lock.owns_lock()) {
                result.pushKV("origin_diversity", OriginDiversityJson(SummarizeOriginDiversity(
                    0, 0, 0, origin_ids, /*enough_p2p_without_origin=*/false)));
                result.pushKV("cloud_amplification", CloudAmplificationJson(n_files, n_pieces, source_files));
            }
            result.pushKV("origin_stampede", GlobalOriginStampede().Json(ConnNowMs()));
        }
        result.pushKV("nat_limited", !g_runtime.public_host_reachable);
        result.pushKV("nat_status", ModelNatStatusName(g_swarm.nat.status));
        result.pushKV("relay_status", g_swarm.relay ? "optional" : "off");
        result.pushKV("peers_connected", GlobalConnLimits().Inbound() + GlobalConnLimits().Outbound());
        result.pushKV("native_participation", NativeParticipationJson(cat));
        result.pushKV("providers_known", g_swarm.providers_known);
        result.pushKV("min_rarity", g_swarm.min_rarity);
        result.pushKV("rare_pieces_1_source", g_swarm.rare_1);
        result.pushKV("rare_pieces_2_sources", g_swarm.rare_2);
        {
            std::lock_guard<std::mutex> lock(g_swarm.snap_mu);
            if (g_swarm.last_swarm_json.isObject()) result.pushKV("swarm", g_swarm.last_swarm_json);
        }
        result.pushKV("active_piece_requests", g_swarm.active_piece_requests.load());
        result.pushKV("duplicate_endgame_requests", g_swarm.duplicate_endgame_requests.load());
        result.pushKV("current_endgame", g_swarm.current_endgame.load());
        result.pushKV("partial_seeded_pieces", g_swarm.partial_seeded_pieces.load());
        result.pushKV("bytes_served_while_partial", g_swarm.bytes_served_while_partial.load());
        result.pushKV("pex_records_received", g_swarm.pex_received.load());
        result.pushKV("pex_records_accepted", g_swarm.pex_accepted.load());
        {
            std::lock_guard<std::mutex> lock(g_swarm.conn_mu);
            const UniValue rs = g_swarm.reach.StatusJson();
            result.pushKV("reachability_state", rs["reachability_state"]);
            result.pushKV("direct_ipv4", g_swarm.reach.BestCandidate());
            result.pushKV("direct_ipv6", "");
            result.pushKV("mapped_endpoint", rs["mapped_endpoint"]);
            result.pushKV("external_observations", rs["observations"]);
            result.pushKV("relay_reservations", g_swarm.relays.StatusJson());
            result.pushKV("active_relay", rs["relay"]);
            result.pushKV("routing_table_size", static_cast<int>(g_swarm.routes.Size()));
            result.pushKV("provider_cache_size", static_cast<int>(g_swarm.providers.Size()));
            result.pushKV("bootstrap_peers", 0);
            result.pushKV("bootstrap_dependency", !BootstrapIndependent(true, g_swarm.routes.Size()) && g_swarm.routes.Size() == 0);
            result.pushKV("network_epoch", static_cast<int64_t>(g_swarm.net_epoch.epoch));
        }
        result.pushKV("last_provider_lookup", g_swarm.last_provider_lookup.load());
        result.pushKV("provider_records_found", g_swarm.provider_records_found.load());
        result.pushKV("hole_punch_attempts", g_swarm.hole_punch_attempts.load());
        result.pushKV("hole_punch_successes", g_swarm.hole_punch_successes.load());
        result.pushKV("relay_bytes", g_swarm.relay_bytes.load());
        result.pushKV("direct_bytes", g_swarm.direct_bytes.load());
        result.pushKV("classical_fallback", false);
        result.pushKV("upload_limit", g_runtime.upload_bps);
        result.pushKV("active_transfers", g_runtime.active_transfers);
        result.pushKV("helper_managed_by_btxd", false);
        result.pushKV("helper_state", "READY");
        result.pushKV("helper_pid", static_cast<int>(getpid()));
        result.pushKV("helper_restart_count", 0);
        result.pushKV("propagation", PolicyToJson(cat.Policy()));
        result.pushKV("capabilities", CapabilitiesObject());
        result.pushKV("http_workers", PQ1_HTTP_WORKERS);
        result.pushKV("unix_workers", PQ1_UNIX_WORKERS);
        result.pushKV("http_queue", PQ1_HTTP_QUEUE);
        result.pushKV("unix_queue", PQ1_UNIX_QUEUE);
        result.pushKV("inflight_pieces", PQ1_INFLIGHT_PIECES);
        result.pushKV("inbound_per_netgroup", PQ1_MAX_INBOUND_PER_NETGROUP);
        result.pushKV("transfer_timeout_ms", PQ1_TRANSFER_MS);
        result.pushKV("inbound_connections", GlobalConnLimits().Inbound());
        result.pushKV("outbound_connections", GlobalConnLimits().Outbound());
        result.pushKV("peer_pin", "TOFU tls_spki_hash D384(BTX/TransportKey/v2, DER_SPKI)");
        result.pushKV("htlc", "reuses final 0.34.6 htlc_sha256 / buildhtlcclaim / buildhtlcrefund");
        result.pushKV("node_model_index", true);
        result.pushKV("search_ttl_default", SEARCH_TTL_DEFAULT);
        result.pushKV("search_ttl_max", SEARCH_TTL_MAX);
        result.pushKV("search_monetary_coupling", false);
        AttachDoctor(cat, result);
        return true;
    }
    if (method == "checkmodelsetup") {
        result.pushKV("schema_version", 2);
        result.pushKV("helper_ready", true);
        result.pushKV("quota_bytes", cat.QuotaBytes());
        result.pushKV("used_bytes", cat.UsedBytes());
        result.pushKV("seed_mode", cat.Policy().seed_mode == SeedMode::AUTO ? "auto" : SeedModeName(cat.Policy().seed_mode));
        result.pushKV("automatic_spend_atoms", 0);
        AttachDoctor(cat, result);
        return true;
    }
    if (method == "getsetupstatus") {
        // Helper unix public surface (AHP-PRIV-08). Money plane stays on btxd.
        UniValue models(UniValue::VOBJ);
        models.pushKV("schema_version", 2);
        models.pushKV("helper_ready", true);
        models.pushKV("quota_bytes", cat.QuotaBytes());
        models.pushKV("used_bytes", cat.UsedBytes());
        models.pushKV("seed_mode", cat.Policy().seed_mode == SeedMode::AUTO ? "auto" : SeedModeName(cat.Policy().seed_mode));
        models.pushKV("automatic_spend_atoms", 0);
        AttachDoctor(cat, models);
        UniValue money(UniValue::VOBJ);
        money.pushKV("error", "start btxd");
        money.pushKV("note", "money doctor is btxd getsetupstatus; helper unix returns models only");
        UniValue next(UniValue::VARR);
        next.push_back("start btxd");
        if (models.exists("ready_to_host") && models["ready_to_host"].isTrue()) {
            next.push_back("hostmodel <path>");
        }
        result.pushKV("schema_version", 1);
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("money", money);
        result.pushKV("models", models);
        result.pushKV("next_actions", next);
        return true;
    }
    if (method == "hello") {
        result.pushKV("schema_version", 2);
        result.pushKV("protocol", 2);
        result.pushKV("suite", "pq1");
        result.pushKV("group", "MLKEM768");
        result.pushKV("cipher", "TLS_AES_256_GCM_SHA384");
        result.pushKV("sigalg", "mldsa44");
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("full_file_stream_v1", true);
        result.pushKV("capability", FULL_FILE_STREAM_V1);
        result.pushKV("capabilities", HelloCapabilityArrayMaybeIntersect(params.isObject() ? params : Arg(0)));
        result.pushKV("subpiece_v1", true);
        result.pushKV("quic", false);
        FileStreamCaps caps;
        caps.random_piece_access = true;
        caps.sequential_file_stream = true;
        result.pushKV("delivery", FileStreamCapsJson(caps));
        result.pushKV("note", "A BTX node already has compute. BTX gives it models and money.");
        return true;
    }
    if (method == "lookupmodelproviders") {
        Digest48 id;
        if (!Digest48::FromHex(Arg(0).get_str(), id, err)) {
            err_code = "INVALID_PARAMETER";
            return false;
        }
        LookupBudget budget;
        budget.start_ms = ConnNowMs();
        std::vector<ProviderRecord> found;
        std::lock_guard<std::mutex> lock(g_swarm.conn_mu);
        (void)LookupStep(g_swarm.routes, g_swarm.providers, id, budget, ConnNowMs(), found, err);
        g_swarm.last_provider_lookup.store(static_cast<int>(ConnNowMs() / 1000));
        g_swarm.provider_records_found.store(static_cast<int>(found.size()));
        UniValue arr(UniValue::VARR);
        for (const auto& r : found) arr.push_back(ProviderRecordToJson(r));
        result.pushKV("schema_version", 2);
        result.pushKV("records", arr);
        result.pushKV("queries", budget.queries);
        result.pushKV("authoritative", false);
        result.pushKV("inference", false);
        return true;
    }
    if (method == "decoderesource" || method == "decoderesourceuri" || method == "openbtxuri" || method == "openmodelshare") {
        Resource r;
        std::string user = Arg(0).isStr() ? Arg(0).get_str() : "";
        const fs::path maybe = fs::PathFromString(user);
        if (fs::is_regular_file(maybe)) {
            std::error_code ec;
            const auto sz = fs::file_size(maybe, ec);
            if (!ec && sz <= 65536) {
                std::string share_text, serr;
                if (LoadShareText(maybe, share_text, serr)) user = share_text;
            }
        }
        const std::string token = FirstBtxToken(user);
        const std::string use = token.empty() ? user : token;
        if (!DecodeResource(use, r, err)) {
            err_code = "INVALID_PARAMETER";
            return false;
        }
        result.pushKV("schema_version", 2);
        result.pushKV("uri", r.Uri());
        result.pushKV("kind", ResourceKindName(r.kind));
        result.pushKV("digest", r.digest.Hex());
        if (method == "openbtxuri" || method == "openmodelshare") {
            UniValue actions(UniValue::VARR);
            if (r.kind == ResourceKind::MODEL) {
                actions.push_back("getmodelsharecard");
                actions.push_back("getmodelmanifest");
                actions.push_back("getmodel FREE_ONLY");
                actions.push_back("exportmodelpath");
            } else {
                actions.push_back("getbounty");
                actions.push_back("getbountyeconomy");
            }
            result.pushKV("proposed_actions", actions);
            result.pushKV("next_actions", actions);
            UniValue share(UniValue::VOBJ);
            share.pushKV("uri", r.Uri());
            share.pushKV("copy_text", r.Uri());
            result.pushKV("share", share);
            result.pushKV("network", false);
            result.pushKV("inference", false);
            result.pushKV("wallet", false);
            result.pushKV("automatic_spend_atoms", 0);
            result.pushKV("note", "Preview only. Opening a URI never runs inference, mining, or spend.");
        }
        return true;
    }
    if (method == "encoderesource" || method == "encoderesourceuri") {
        ResourceKind kind = ResourceKind::MODEL;
        bool found = false;
        for (int i = 0; i <= 8; ++i) {
            ResourceKind k;
            if (ResourceKindFromInt(i, k) && Arg(0).get_str() == ResourceKindName(k)) {
                kind = k;
                found = true;
                break;
            }
        }
        if (!found) {
            err_code = "INVALID_PARAMETER";
            err = "unknown resource kind";
            return false;
        }
        Digest48 d;
        if (!Digest48::FromHex(Arg(1).get_str(), d, err)) {
            err_code = "INVALID_PARAMETER";
            return false;
        }
        std::string uri;
        if (!EncodeResource(kind, d, uri, err)) {
            err_code = "INVALID_PARAMETER";
            return false;
        }
        result = uri;
        return true;
    }
    if (method == "importmodel" || method == "hostmodel") {
        const std::string path = Arg(0).get_str();
        const fs::path src = fs::PathFromString(path);
        if (LooksLikeSharePath(src)) {
            std::string share_text, share_err;
            (void)LoadShareText(src, share_text, share_err);
            const std::string token = FirstBtxToken(share_text.empty() ? path : share_text);
            ModelSearchRecord rec;
            CatalogEntry e;
            bool local = false;
            if (!token.empty()) {
                std::string dummy;
                const Digest48 sid = ResolveUserId(token, dummy);
                if (!sid.IsNull()) {
                    local = cat.Find(sid, e);
                    std::lock_guard<std::mutex> lock(g_search_mu);
                    if (const auto* r = g_search_idx.Get(sid)) rec = *r;
                    else if (local) rec = DraftSearchFromCatalog(e);
                }
            }
            result.pushKV("schema_version", 2);
            result.pushKV("imported", false);
            result.pushKV("host", false);
            result.pushKV("reason", "share_card");
            result.pushKV("share_text", share_text.empty() ? path : share_text);
            result.pushKV("uri", token);
            result.pushKV("share", MakeShareObject(token, rec));
            result.pushKV("local", local);
            result.pushKV("next_actions", NextActionsArray({
                "getmodel " + (token.empty() ? path : token) + " FREE_ONLY",
                "showmodel",
                "openmodelshare",
            }));
            result.pushKV("automatic_spend_atoms", 0);
            result.pushKV("note", "this path is a share card, not weights; getmodel retrieves, hostmodel hosts a GGUF/SafeTensors/EXL3 directory");
            if (!token.empty()) {
                UniValue greq(UniValue::VOBJ);
                greq.pushKV("method", "getmodel");
                UniValue gp(UniValue::VARR);
                gp.push_back(token);
                gp.push_back("FREE_ONLY");
                greq.pushKV("params", gp);
                UniValue retrieve;
                std::string rcode, rerr;
                if (DispatchHelperRpc(cat, greq, retrieve, rcode, rerr, stop)) {
                    result.pushKV("retrieve", retrieve);
                    if (retrieve.exists("status") && retrieve["status"].isStr()) {
                        result.pushKV("status", retrieve["status"].get_str());
                    }
                } else if (!rerr.empty() || !rcode.empty()) {
                    result.pushKV("retrieve_error", rerr.empty() ? rcode : rerr);
                }
            }
            return true;
        }
        bool pin = true;
        bool publish = true;
        if (params.isArray() && params.size() > 1 && params[1].isObject()) {
            if (params[1].exists("pin")) pin = params[1]["pin"].get_bool();
            if (params[1].exists("publish")) publish = params[1]["publish"].get_bool();
        }
        return ImportAndPublish(cat, path, pin, publish, result, err_code, err);
    }
    if (method == "previewmodelimport") {
        const std::string path = Arg(0).get_str();
        std::vector<std::pair<fs::path, std::string>> files;
        if (!CollectPreviewFiles(fs::PathFromString(path), files, err)) {
            err_code = "INVALID_PARAMETER";
            return false;
        }
        uint64_t bytes = 0;
        bool saw_gguf = false, saw_st = false, saw_exl3 = false;
        UniValue filej(UniValue::VARR);
        for (const auto& f : files) {
            const uint64_t sz = fs::is_regular_file(f.first) ? static_cast<uint64_t>(fs::file_size(f.first)) : 0;
            bytes += sz;
            const auto lower = ToLower(f.second);
            if (lower.ends_with(".gguf")) saw_gguf = true;
            if (lower.ends_with(".safetensors") || lower.ends_with(".exl3")) saw_st = true;
            if ((lower.ends_with(".safetensors") || lower.ends_with(".exl3")) &&
                WeightFileIsExl3(fs::PathToString(f.first))) {
                saw_exl3 = true;
            }
            const std::string base = ToLower(fs::PathToString(fs::PathFromString(f.second).filename()));
            if ((base == "config.json" || base == "quantization_config.json") &&
                FileDeclaresExl3(fs::PathToString(f.first))) {
                saw_exl3 = true;
            }
            UniValue o(UniValue::VOBJ);
            o.pushKV("path", f.second);
            o.pushKV("bytes", sz);
            filej.push_back(o);
        }
        const std::string label = fs::PathToString(fs::PathFromString(path).filename());
        result.pushKV("schema_version", 2);
        result.pushKV("path", path);
        result.pushKV("file_count", static_cast<int>(files.size()));
        result.pushKV("bytes", bytes);
        result.pushKV("quota_bytes", cat.QuotaBytes());
        result.pushKV("used_bytes", cat.UsedBytes());
        result.pushKV("would_fit", cat.QuotaBytes() > 0 && cat.UsedBytes() + bytes <= cat.QuotaBytes());
        result.pushKV("remaining_bytes", cat.QuotaBytes() > cat.UsedBytes() ? cat.QuotaBytes() - cat.UsedBytes() : 0);
        result.pushKV("one_liner", (cat.QuotaBytes() > 0 && cat.UsedBytes() + bytes <= cat.QuotaBytes()) ? ("hostmodel " + path) : "would not fit quota");
        const std::string preview_format = saw_gguf && !saw_st ? "gguf"
                                            : (saw_exl3 && !saw_gguf ? "exl3"
                                               : (saw_st ? "safetensors" : ""));
        result.pushKV("format", preview_format);
        result.pushKV("family", InferFamilyFromLabel(label));
        result.pushKV("quantization", InferQuantizationFromLabel(label));
        result.pushKV("files", filej);
        result.pushKV("hashes", false);
        result.pushKV("next_actions", NextActionsArray({"hostmodel " + path}));
        result.pushKV("automatic_spend_atoms", 0);
        return true;
    }
    if (method == "getmodelsharecard") {
        EnsureSearchBound();
        const Digest48 id = ResolveUserId(Arg(0).get_str(), err);
        if (id.IsNull()) {
            err_code = "INVALID_PARAMETER";
            err = err.empty() ? "id" : err;
            return false;
        }
        CatalogEntry e;
        const bool local = cat.Find(id, e);
        ModelSearchRecord rec;
        {
            std::lock_guard<std::mutex> lock(g_search_mu);
            if (const auto* r = g_search_idx.Get(id)) rec = *r;
            else if (local) rec = DraftSearchFromCatalog(e);
        }
        std::string uri = rec.btx_uri;
        if (uri.empty() && local) EncodeResource(ResourceKind::MODEL, e.model_id, uri, err);
        if (uri.empty() && !id.IsNull()) EncodeResource(ResourceKind::MODEL, id, uri, err);
        result.pushKV("schema_version", 2);
        result.pushKV("share", MakeShareObject(uri, rec));
        result.pushKV("local", local);
        result.pushKV("signed_metadata", rec.signed_ok);
        result.pushKV("next_actions", NextActionsArray({"showmodel", "getmodel FREE_ONLY"}));
        result.pushKV("automatic_spend_atoms", 0);
        return true;
    }
    if (method == "showmodel") {
        EnsureSearchBound();
        const Digest48 id = ResolveUserId(Arg(0).get_str(), err);
        if (id.IsNull()) {
            err_code = "INVALID_PARAMETER";
            err = err.empty() ? "id" : err;
            return false;
        }
        CatalogEntry e;
        const bool local = cat.Find(id, e);
        ModelSearchRecord rec;
        std::vector<std::string> names;
        {
            std::lock_guard<std::mutex> lock(g_search_mu);
            if (const auto* r = g_search_idx.Get(id)) rec = *r;
            else if (local) rec = DraftSearchFromCatalog(e);
            names = AliasesHereLocked(id, rec);
        }
        std::string uri = rec.btx_uri;
        if (uri.empty() && local) EncodeResource(ResourceKind::MODEL, e.model_id, uri, err);
        if (uri.empty()) EncodeResource(ResourceKind::MODEL, id, uri, err);
        result.pushKV("schema_version", 2);
        result.pushKV("model_id", id.Hex());
        result.pushKV("uri", uri);
        result.pushKV("share", MakeShareObject(uri, rec));
        result.pushKV("local", local);
        UniValue aliases(UniValue::VARR);
        for (const auto& a : names) aliases.push_back(a);
        result.pushKV("aliases", aliases);
        result.pushKV("name", !names.empty() ? names.front() : rec.display_name);
        result.pushKV("family", rec.family);
        result.pushKV("format", rec.format);
        result.pushKV("quantization", rec.quantization);
        result.pushKV("architecture", rec.architecture);
        {
            UniValue details(UniValue::VOBJ);
            details.pushKV("format", rec.format);
            details.pushKV("family", rec.family);
            UniValue families(UniValue::VARR);
            if (!rec.family.empty()) families.push_back(rec.family);
            details.pushKV("families", families);
            if (rec.parameter_count > 0) details.pushKV("parameter_size", rec.parameter_count);
            else details.pushKV("parameter_size", UniValue());
            details.pushKV("quantization_level", rec.quantization);
            result.pushKV("details", details);
        }
        if (rec.parameter_count > 0) result.pushKV("parameters", rec.parameter_count);
        else result.pushKV("parameters", UniValue());
        {
            UniValue langs(UniValue::VARR);
            for (const auto& l : rec.languages) langs.push_back(l);
            result.pushKV("languages", langs);
            UniValue tags(UniValue::VARR);
            for (const auto& t : rec.tags) tags.push_back(t);
            result.pushKV("tags", tags);
        }
        result.pushKV("description", !rec.short_description.empty() ? rec.short_description : rec.description);
        result.pushKV("signed_metadata", rec.signed_ok);
        if (local) {
            uint64_t bytes = 0;
            for (const auto& f : e.core.files) bytes += f.size;
            result.pushKV("bytes", bytes);
            result.pushKV("file_count", static_cast<int>(e.core.files.size()));
            result.pushKV("seeded", e.seeded);
            result.pushKV("pinned", e.pinned);
            result.pushKV("imported_at", e.imported_at);
            UniValue files(UniValue::VARR);
            UniValue siblings(UniValue::VARR);
            for (const auto& f : e.core.files) {
                UniValue ff(UniValue::VOBJ);
                ff.pushKV("path", f.path);
                ff.pushKV("size", static_cast<int64_t>(f.size));
                ff.pushKV("role", FileRoleName(f.role));
                files.push_back(ff);
                UniValue sib(UniValue::VOBJ);
                sib.pushKV("rfilename", f.path);
                sib.pushKV("size", static_cast<int64_t>(f.size));
                siblings.push_back(sib);
            }
            result.pushKV("files", files);
            result.pushKV("siblings", siblings);
        }
        result.pushKV("next_actions", NextActionsArray({
            local ? std::string("exportmodelpath") : std::string("getmodel FREE_ONLY"),
            "getmodelsharecard",
        }));
        result.pushKV("automatic_spend_atoms", 0);
        return true;
    }
    if (method == "exportmodellink") {
        EnsureSearchBound();
        const Digest48 id = ResolveUserId(Arg(0).get_str(), err);
        if (id.IsNull()) {
            err_code = "INVALID_PARAMETER";
            return false;
        }
        CatalogEntry e;
        const bool local = cat.Find(id, e);
        ModelSearchRecord rec;
        {
            std::lock_guard<std::mutex> lock(g_search_mu);
            if (const auto* r = g_search_idx.Get(id)) rec = *r;
            else if (local) rec = DraftSearchFromCatalog(e);
        }
        std::string uri = rec.btx_uri;
        if (uri.empty() && local) EncodeResource(ResourceKind::MODEL, e.model_id, uri, err);
        if (uri.empty()) EncodeResource(ResourceKind::MODEL, id, uri, err);
        UniValue share = MakeShareObject(uri, rec);
        UniValue link(UniValue::VOBJ);
        link.pushKV("schema_version", 2);
        link.pushKV("kind", "MODEL");
        link.pushKV("uri", share["uri"]);
        link.pushKV("copy_text", share["copy_text"]);
        link.pushKV("family", rec.family);
        link.pushKV("format", rec.format);
        link.pushKV("quantization", rec.quantization);
        link.pushKV("signed", rec.signed_ok);
        result.pushKV("schema_version", 2);
        result.pushKV("share", share);
        result.pushKV("link", link);
        if (params.isArray() && params.size() > 1 && Arg(1).isStr() && !Arg(1).get_str().empty()) {
            const fs::path outp = fs::PathFromString(Arg(1).get_str());
            // The path is caller text (a UI, an agent, a script). Write a new
            // file or replace a share file; never follow a symlink, never wait
            // on a FIFO or a device, never truncate some other file.
            std::error_code sec;
            const fs::file_status st = fs::symlink_status(outp, sec);
            std::string old_text, old_err;
            if (fs::exists(st) && (!fs::is_regular_file(st) || !LoadShareText(outp, old_text, old_err))) {
                err_code = "INVALID_PARAMETER";
                err = "path exists and is not a share file";
                return false;
            }
            if (!outp.parent_path().empty()) fs::create_directories(outp.parent_path());
            if (!WriteBinaryFileAtomically(outp, link.write(2, 0) + "\n")) {
                err_code = "IO";
                err = "write link file";
                return false;
            }
            result.pushKV("path", Arg(1).get_str());
            result.pushKV("written", true);
        }
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("next_actions", NextActionsArray({"openmodelshare", "getmodel FREE_ONLY"}));
        return true;
    }
    if (method == "unhostmodel") {
        const Digest48 id = ResolveUserId(Arg(0).get_str(), err);
        if (id.IsNull()) {
            err_code = "INVALID_PARAMETER";
            return false;
        }
        // Stop seeding also when the pin could not be removed, and report that.
        std::string perr;
        const bool unpinned = cat.PinModel(id, false, perr);
        const bool unseeded = cat.Seed(id, false, err);
        if (!unpinned || !unseeded) {
            if (unseeded) err = perr;
            // A missing model stays NOT_FOUND. A catalog save that failed is IO.
            err_code = (err == "unknown model" || perr == "unknown model") ? "NOT_FOUND" : "IO";
            return false;
        }
        result.pushKV("schema_version", 2);
        result.pushKV("model_id", id.Hex());
        result.pushKV("pinned", false);
        result.pushKV("seeded", false);
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("next_actions", NextActionsArray({"seedmodel", "pinmodel"}));
        return true;
    }
    if (method == "removemodel") {
        // Delete the pieces and the runnable checkout. unhostmodel keeps the bytes.
        // The catalog in-use check runs before any unpin or unseed, inside
        // RemoveModel, so a refusal leaves the pin in place.
        const Digest48 id = ResolveUserId(Arg(0).get_str(), err);
        if (id.IsNull()) {
            err_code = "INVALID_PARAMETER";
            return false;
        }
        {
            std::lock_guard<std::mutex> lock(g_retrieve_mu);
            for (const auto& [jid, job] : g_retrieve_jobs) {
                if (job->model_id != id) continue;
                std::lock_guard<std::mutex> jlock(job->mu);
                if (job->status == "queued" || job->status == "running") {
                    err_code = "IN_USE";
                    err = "model is downloading; cancel job " + jid + " first";
                    return false;
                }
            }
        }
        if (cat.TransferActive(id)) {
            err_code = "IN_USE";
            err = "model is in use; cancel its download, unload it, or wait for the transfer to finish";
            return false;
        }
        Digest48 artifact;
        if (!cat.RemoveModel(id, artifact, err)) {
            // A transfer or a loaded model is IN_USE. A catalog or a piece that
            // cannot be written is IO.
            err_code = err == "unknown model" ? "NOT_FOUND" : err.starts_with("model is in use") ? "IN_USE" : "IO";
            return false;
        }
        std::error_code ec;
        const fs::path checkout = cat.CheckoutDir(artifact);
        const uintmax_t removed = fs::remove_all(checkout, ec);
        result.pushKV("schema_version", 2);
        result.pushKV("model_id", id.Hex());
        result.pushKV("removed", true);
        result.pushKV("checkout_removed", !ec && removed > 0);
        result.pushKV("automatic_spend_atoms", 0);
        return true;
    }
    if (method == "removemodelalias") {
        EnsureEconomy(cat); // read search-index.json before it is saved
        if (!SearchIndexWritable(err_code, err)) return false;
        const Digest48 id = ResolveUserId(Arg(0).get_str(), err);
        if (id.IsNull() || !Arg(1).isStr()) {
            err_code = "INVALID_PARAMETER";
            err = "id and alias required";
            return false;
        }
        const std::string alias = Arg(1).get_str();
        {
            std::lock_guard<std::mutex> lock(g_search_mu);
            const auto here = g_search_idx.LocalAliases(id);
            if (std::find(here.begin(), here.end(), alias) != here.end()) {
                return SaveLocalAliasLocked(cat, id, alias, /*on=*/false, result, err_code, err);
            }
        }
        ModelSearchRecord rec;
        {
            std::lock_guard<std::mutex> lock(g_search_mu);
            if (const auto* prev = g_search_idx.Get(id)) {
                rec = *prev;
                rec.metadata_sequence = prev->metadata_sequence + 1;
            }
        }
        if (rec.model_id.IsNull()) {
            err_code = "NOT_FOUND";
            err = "unknown model";
            return false;
        }
        rec.aliases.erase(std::remove(rec.aliases.begin(), rec.aliases.end(), alias), rec.aliases.end());
        std::string serr;
        if (!SignSearchRecordWithDefaultIdentity(HelperDir(cat), rec, serr)) {
            err_code = "CRYPTO";
            err = serr;
            return false;
        }
        MarkOwnSearchRecord(rec);
        if (!SaveAliasRecord(cat, rec, err_code, err)) return false;
        result.pushKV("schema_version", 2);
        result.pushKV("model_id", rec.model_id.Hex());
        result.pushKV("removed", alias);
        result.pushKV("signed_metadata", rec.signed_ok);
        result.pushKV("automatic_spend_atoms", 0);
        return true;
    }
    if (method == "getmodeltransfers") {
        UniValue listed;
        cat.List(listed);
        UniValue arr(UniValue::VARR);
        if (listed.exists("models") && listed["models"].isArray()) {
            for (const auto& m : listed["models"].getValues()) {
                UniValue o = m;
                DecorateCatalogRow(cat, o);
                if (Arg(0).isObject()) {
                    if (Arg(0).exists("pinned") && o.exists("pinned") && o["pinned"].isBool() &&
                        o["pinned"].get_bool() != Arg(0)["pinned"].get_bool()) continue;
                    if (Arg(0).exists("seeded") && o.exists("seeded") && o["seeded"].isBool() &&
                        o["seeded"].get_bool() != Arg(0)["seeded"].get_bool()) continue;
                }
                arr.push_back(o);
            }
        }
        {
            std::vector<std::shared_ptr<RetrieveJob>> jobs;
            {
                std::lock_guard<std::mutex> lock(g_retrieve_mu);
                for (auto& kv : g_retrieve_jobs) jobs.push_back(kv.second);
            }
            for (auto& job : jobs) {
                if (!job || job->model_id.IsNull()) continue;
                const std::string mid = job->model_id.Hex();
                UniValue jj = RetrieveJobJson(*job);
                std::string st;
                {
                    std::lock_guard<std::mutex> jl(job->mu);
                    st = job->status;
                }
                UniValue rebuilt(UniValue::VARR);
                bool found = false;
                for (const auto& t : arr.getValues()) {
                    UniValue o = t;
                    if (o.exists("model_id") && o["model_id"].isStr() && o["model_id"].get_str() == mid) {
                        found = true;
                        if (jj.exists("bytes_per_sec")) o.pushKV("bytes_per_sec", jj["bytes_per_sec"]);
                        o.pushKV("job_id", job->id);
                        if (o.exists("bytes") && o["bytes"].isNum() && jj.exists("bytes_committed")) {
                            const int64_t total = o["bytes"].getInt<int64_t>();
                            const int64_t done = jj["bytes_committed"].getInt<int64_t>();
                            o.pushKV("bytes_committed", done);
                            o.pushKV("percent", total > 0 ? static_cast<int>(std::min<int64_t>(100, done * 100 / total)) : 0);
                            if (jj.exists("bytes_per_sec") && jj["bytes_per_sec"].getInt<int64_t>() > 0 && total > done) {
                                o.pushKV("eta_s", (total - done) / jj["bytes_per_sec"].getInt<int64_t>());
                            }
                        }
                        if (jj.exists("pieces_committed")) o.pushKV("pieces_committed", jj["pieces_committed"]);
                        o.pushKV("resumable", st == "running" || (o.exists("percent") && o["percent"].isNum() && o["percent"].getInt<int>() < 100));
                        if (st == "running") o.pushKV("state", "downloading");
                        if (jj.exists("stalled_for_ms")) o.pushKV("stalled_for_ms", jj["stalled_for_ms"]);
                        if (jj.exists("last_err")) o.pushKV("last_err", jj["last_err"]);
                    }
                    rebuilt.push_back(o);
                }
                arr = rebuilt;
                if (!found) {
                    UniValue o(UniValue::VOBJ);
                    o.pushKV("model_id", mid);
                    o.pushKV("state", st == "running" ? "downloading" : st);
                    o.pushKV("job_id", job->id);
                    if (jj.exists("bytes_per_sec")) o.pushKV("bytes_per_sec", jj["bytes_per_sec"]);
                    if (jj.exists("bytes_committed")) o.pushKV("bytes_committed", jj["bytes_committed"]);
                    if (jj.exists("pieces_committed")) o.pushKV("pieces_committed", jj["pieces_committed"]);
                    arr.push_back(o);
                }
            }
        }
        result.pushKV("schema_version", 2);
        result.pushKV("transfers", arr);
        result.pushKV("count", static_cast<int>(arr.size()));
        result.pushKV("active_transfers", g_runtime.active_transfers);
        {
            std::lock_guard<std::mutex> lock(g_swarm.snap_mu);
            if (g_swarm.last_swarm_json.isObject()) result.pushKV("swarm", g_swarm.last_swarm_json);
        }
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("next_actions", NextActionsArray({"getmodeljob"}));
        return true;
    }
    if (method == "setmodelalias") {
        EnsureEconomy(cat); // read search-index.json before it is saved
        if (!SearchIndexWritable(err_code, err)) return false;
        const Digest48 id = ResolveUserId(Arg(0).get_str(), err);
        if (id.IsNull() || !Arg(1).isStr()) {
            err_code = "INVALID_PARAMETER";
            err = "id and alias required";
            return false;
        }
        const std::string alias = Arg(1).get_str();
        if (alias.empty() || alias.size() > SEARCH_ALIAS_MAX) {
            err_code = "INVALID_PARAMETER";
            err = "alias";
            return false;
        }
        ModelSearchRecord rec;
        CatalogEntry local;
        {
            std::lock_guard<std::mutex> lock(g_search_mu);
            const auto* prev = g_search_idx.Get(id);
            if (prev && prev->signed_ok && !prev->local_catalog) {
                // Another key signed this card, so the alias cannot go into it.
                const auto names = AliasesHereLocked(id, *prev);
                if (names.size() >= SEARCH_ALIASES_MAX && std::find(names.begin(), names.end(), alias) == names.end()) {
                    err_code = "INVALID_PARAMETER";
                    err = "alias cap";
                    return false;
                }
                return SaveLocalAliasLocked(cat, id, alias, /*on=*/true, result, err_code, err);
            }
            if (prev) {
                rec = *prev;
                rec.metadata_sequence = prev->metadata_sequence + 1;
            }
        }
        if (rec.model_id.IsNull()) {
            if (!cat.Find(id, local)) {
                err_code = "NOT_FOUND";
                err = "unknown model";
                return false;
            }
            rec = DraftSearchFromCatalog(local);
            rec.model_id = local.model_id;
            EncodeResource(ResourceKind::MODEL, rec.model_id, rec.btx_uri, err);
        }
        if (std::find(rec.aliases.begin(), rec.aliases.end(), alias) == rec.aliases.end()) {
            if (rec.aliases.size() >= SEARCH_ALIASES_MAX) {
                err_code = "INVALID_PARAMETER";
                err = "alias cap";
                return false;
            }
            rec.aliases.push_back(alias);
        }
        std::string serr;
        if (!SignSearchRecordWithDefaultIdentity(HelperDir(cat), rec, serr)) {
            err_code = "CRYPTO";
            err = serr;
            return false;
        }
        MarkOwnSearchRecord(rec);
        if (!SaveAliasRecord(cat, rec, err_code, err)) return false;
        result.pushKV("schema_version", 2);
        result.pushKV("model_id", rec.model_id.Hex());
        result.pushKV("alias", alias);
        result.pushKV("signed_metadata", rec.signed_ok);
        result.pushKV("automatic_spend_atoms", 0);
        return true;
    }
    if (method == "getmodelwatchstatus") {
        result.pushKV("schema_version", 2);
        result.pushKV("watch_dir", g_runtime.watch_dir);
        result.pushKV("configured", !g_runtime.watch_dir.empty());
        result.pushKV("last_scan_ms", g_runtime.last_watch_scan_ms);
        result.pushKV("last_imported_count", g_runtime.last_watch_imported);
        result.pushKV("last_skipped", g_runtime.last_watch_skipped);
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("next_actions", NextActionsArray({"scanmodelwatch", "hostmodel <path>"}));
        result.pushKV("one_liner", g_runtime.watch_dir.empty() ? "set -modelwatch=<dir>" : ("scanmodelwatch " + g_runtime.watch_dir));
        return true;
    }
    if (method == "scanmodelwatch") {
        std::string werr;
        const std::string override_dir = Arg(0).isStr() ? Arg(0).get_str() : "";
        ScanWatchDir(cat, result, werr, override_dir, stop);
        if (!werr.empty() && result.exists("error")) {
            err_code = "INVALID_PARAMETER";
            err = werr;
            return false;
        }
        return true;
    }
    if (method == "listmodels") {
        cat.List(result);
        if (result.exists("models") && result["models"].isArray()) {
            UniValue arr(UniValue::VARR);
            for (const auto& m : result["models"].getValues()) {
                UniValue o = m;
                DecorateCatalogRow(cat, o);
                if (Arg(0).isObject()) {
                    if (Arg(0).exists("pinned") && o.exists("pinned") && o["pinned"].isBool() &&
                        o["pinned"].get_bool() != Arg(0)["pinned"].get_bool()) continue;
                    if (Arg(0).exists("seeded") && o.exists("seeded") && o["seeded"].isBool() &&
                        o["seeded"].get_bool() != Arg(0)["seeded"].get_bool()) continue;
                }
                arr.push_back(o);
            }
            result.pushKV("models", arr);
        }
        result.pushKV("next_actions", NextActionsArray({"getmodeltransfers", "searchmodels {\"scope\":\"LOCAL\"}"}));
        result.pushKV("automatic_spend_atoms", 0);
        return true;
    }
    if (method == "searchmodels") {
        EnsureSearchBound();
        EnsureEconomy(cat);
        std::unique_lock<std::mutex> lock(g_search_mu);
        IngestCatalogIntoSearch(cat);
        SearchQuery q;
        if (params.isArray() && params.size() > 0) {
            if (!ParseSearchQuery(Arg(0), q, err)) {
                err_code = "INVALID_PARAMETER";
                return false;
            }
            if (Arg(0).isObject() && !Arg(0).exists("scope") && !Arg(0).exists("text")) {
                q.scope = SearchScope::LOCAL;
            }
        } else {
            q.scope = SearchScope::LOCAL;
        }
        std::vector<SearchIndex*> extras;
        auto job = g_search_rt.Start(q, extras, ConnNowMs());
        const std::vector<std::string> index_peers = g_search_idx.IndexPeers();
        const int index_configured = static_cast<int>(index_peers.size());
        std::vector<std::string> fanout;
        auto add_ep = [&](const std::string& ep) {
            if (ep.empty()) return;
            if (!g_swarm.bind.empty() && (ep == g_swarm.bind || ep == "[" + g_swarm.bind + "]")) return;
            if (std::find(fanout.begin(), fanout.end(), ep) != fanout.end()) return;
            if (static_cast<int>(fanout.size()) >= SEARCH_FANOUT_MAX) return;
            fanout.push_back(ep);
        };
        if (q.scope != SearchScope::LOCAL) {
            for (const auto& p : index_peers) add_ep(p);
            for (const auto& p : cat.Peers()) add_ep(p);
        }
        lock.unlock();
        int index_queried = 0;
        std::vector<std::pair<std::string, UniValue>> remote_records;
        std::vector<SearchHit> remote_hits;
        if (q.scope != SearchScope::LOCAL) {
            {
                std::vector<std::string> gossip;
                AppendPexGossipEndpoints(gossip, g_swarm.bind);
                for (const auto& ep : gossip) add_ep(ep);
            }
            Pq1Context pq;
            std::string tls_err;
            const fs::path pinfile = HelperDir(cat) / "tls" / "pins.json";
            const bool pq_ok = LoadPq1Identity(pq, HelperDir(cat), tls_err);
            UniValue qbody(UniValue::VOBJ);
            qbody.pushKV("text", q.text);
            qbody.pushKV("limit", q.limit);
            qbody.pushKV("ttl", SEARCH_TTL_DEFAULT);
            qbody.pushKV("query_id", job.query_id);
            qbody.pushKV("scope", "LOCAL");
            for (const auto& ep : fanout) {
                {
                    std::lock_guard<std::mutex> cl(g_search_mu);
                    if (g_search_rt.IsCancelled(job.query_id)) break;
                }
                if (!pq_ok) {
                    NoteSearchPeerTimeout(job.coverage);
                    continue;
                }
                UniValue reply;
                bool timed = false;
                std::string perr;
                const bool is_index = std::find(index_peers.begin(), index_peers.end(), ep) != index_peers.end();
                if (QuerySearchPeer(pq, pinfile, ep, qbody, reply, timed, perr)) {
                    job.coverage.responses_received += 1;
                    if (is_index) ++index_queried;
                    else job.coverage.connected_peers_queried += 1;
                    if (reply.exists("records") && reply["records"].isArray()) {
                        for (const auto& recj : reply["records"].getValues()) {
                            if (recj.isObject()) remote_records.emplace_back(ep, recj);
                        }
                    }
                    if (reply.exists("results") && reply["results"].isArray()) {
                        for (const auto& card : reply["results"].getValues()) {
                            SearchHit hit;
                            std::string herr;
                            if (SearchHitFromCard(card, hit, herr)) {
                                hit.provenance = {ep};
                                remote_hits.push_back(std::move(hit));
                            }
                        }
                    }
                } else if (timed) {
                    NoteSearchPeerTimeout(job.coverage);
                }
            }
        }
        lock.lock();
        for (const auto& item : remote_records) {
            ModelSearchRecord rec;
            std::string ierr;
            if (!SearchRecordFromJson(item.second, rec, ierr)) continue;
            if (!VerifySearchRecord(rec, ConnNowMs(), ierr)) continue;
            if (g_search_idx.Put(rec, ConnNowMs(), ierr, item.first)) AfterIndexPut(rec, ConnNowMs());
        }
        MergeRemoteSearchHits(job, std::move(remote_hits));
        job.hits = SearchForPage(q);
        // Keep the search lock through the cache snapshot and observation merge:
        // a concurrent search must not restore an older provider snapshot.
        int routing_known = 0;
        std::map<std::string, std::vector<ProviderObservation>> extra_obs;
        {
            std::lock_guard<std::mutex> slock(g_swarm.conn_mu);
            routing_known = static_cast<int>(g_swarm.routes.Size());
            for (const auto& h : job.hits) {
                const auto found = g_swarm.providers.Get(h.rec.model_id, ConnNowMs());
                for (const auto& pr : found) {
                    ProviderObservation o;
                    o.provider_id = pr.service_id.Hex();
                    o.endpoint = pr.endpoints.empty() ? "" : pr.endpoints.front();
                    o.complete = pr.complete;
                    o.direct = pr.reachability_kind != "relay";
                    o.relayed = pr.reachability_kind == "relay";
                    o.ranges = pr.ranges;
                    o.last_seen_ms = ConnNowMs();
                    o.expires_ms = pr.expiry_ms;
                    extra_obs[h.rec.model_id.Hex()].push_back(o);
                }
            }
            // A copy goes with its record, also one that the provider replaced
            // with an earlier expiry: keep only copies of records the cache
            // still holds, so there are never more copies than cached records.
            const int64_t obs_now = ConnNowMs();
            for (auto it = g_search_obs.begin(); it != g_search_obs.end();) {
                std::set<std::string> cached;
                Digest48 id;
                std::string id_err;
                if (Digest48::FromHex(it->first, id, id_err)) {
                    for (const auto& pr : g_swarm.providers.Get(id, obs_now)) cached.insert(pr.service_id.Hex());
                }
                auto& kept = it->second;
                kept.erase(std::remove_if(kept.begin(), kept.end(),
                                          [&](const ProviderObservation& o) { return cached.count(o.provider_id) == 0; }),
                           kept.end());
                it = KeepLiveProviderObservations(kept, obs_now) ? std::next(it) : g_search_obs.erase(it);
            }
        }
        for (auto& kv : extra_obs) {
            auto& obs = g_search_obs[kv.first];
            for (const auto& o : kv.second) {
                bool dup = false;
                for (auto& e : obs) {
                    if (e.provider_id == o.provider_id) {
                        e = o;
                        dup = true;
                        break;
                    }
                }
                if (!dup) obs.push_back(o);
            }
        }
        CutToPage(cat, job.hits, q, include_wallet_observation);
        result.pushKV("schema_version", ECONOMY_SCHEMA_VERSION);
        result.pushKV("query_id", job.query_id);
        result.pushKV("text", q.text);
        result.pushKV("scope", SearchScopeName(q.scope));
        UniValue cov(UniValue::VOBJ);
        cov.pushKV("local", true);
        cov.pushKV("connected_peers_queried", q.scope == SearchScope::LOCAL ? 0 : job.coverage.connected_peers_queried);
        cov.pushKV("index_peers_queried", q.scope == SearchScope::LOCAL ? 0 : index_queried);
        cov.pushKV("index_peers_configured", index_configured);
        cov.pushKV("routing_peers_queried", q.scope == SearchScope::LOCAL ? 0 : std::min(routing_known, SEARCH_FANOUT_MAX));
        cov.pushKV("responses_received", job.coverage.responses_received);
        cov.pushKV("timed_out", job.coverage.timed_out);
        cov.pushKV("complete", false);
        cov.pushKV("global_complete", false);
        result.pushKV("coverage", cov);
        UniValue arr(UniValue::VARR);
        std::vector<SearchHit> decorated;
        for (auto& h : job.hits) {
            h.health = ObservedHealth(cat, h.rec.model_id, CurrentProviderObservations(cat, h.rec.model_id));
            CatalogEntry e;
            if (cat.Find(h.rec.model_id, e)) {
                h.local.known = true;
                h.local.seeded = e.seeded;
                h.local.pinned = e.pinned;
                h.local.partial = e.incomplete;
                h.local.downloaded = e.bytes_verified;
            }
            decorated.push_back(h);
        }
        auto entries = EconomyHits(std::move(decorated), q, &cat, include_wallet_observation);
        if (static_cast<int>(entries.size()) > q.limit && q.limit > 0) entries.resize(q.limit);
        for (const auto& e : entries) arr.push_back(EconomySearchCard(e));
        result.pushKV("results", arr);
        result.pushKV("results_returned", static_cast<int>(arr.size()));
        result.pushKV("total_candidates_seen", static_cast<int>(job.hits.size()));
        result.pushKV("applied_filters", AppliedFiltersJson(q.filters));
        result.pushKV("unsupported_filters", UniValue(UniValue::VARR));
        result.pushKV("remote_count", job.coverage.responses_received);
        result.pushKV("note", "current network view; not a complete global directory");
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("next_actions", NextActionsArray({"getmodel FREE_ONLY", "getmodeltransfers"}));
        g_search_rt.Finish(job);
        return true;
    }
    if (method == "getmodelsearchrecord") {
        EnsureSearchBound();
        const Digest48 id = ResolveUserId(Arg(0).get_str(), err);
        if (id.IsNull()) {
            err_code = "INVALID_PARAMETER";
            return false;
        }
        std::lock_guard<std::mutex> lock(g_search_mu);
        const auto* r = g_search_idx.Get(id);
        if (!r) {
            err_code = "NOT_FOUND";
            err = "no search record";
            return false;
        }
        result = SearchRecordToJson(*r);
        result.pushKV("locally_cached", true);
        return true;
    }
    if (method == "publishmodelsearchrecord" || method == "updatemodelsearchrecord") {
        EnsureSearchBound();
        EnsureEconomy(cat);
        const Digest48 id = IdFromUser(Arg(0).isStr() ? Arg(0).get_str() : "", err);
        if (id.IsNull()) {
            err_code = "INVALID_PARAMETER";
            return false;
        }
        UniValue fields{Arg(1)};
        if (method == "updatemodelsearchrecord") {
            // The argument is a patch: start from this node's live record, so
            // that the fields it does not name keep their value.
            std::lock_guard<std::mutex> lock(g_search_mu);
            const auto* prev = g_search_idx.Get(id);
            if (prev && prev->signed_ok && prev->local_catalog && !prev->tombstone) {
                fields = SearchRecordToJson(*prev);
                fields.pushKV("publisher_identity", ""); // set to the signer below
                if (Arg(1).isObject()) {
                    for (const auto& key : Arg(1).getKeys()) fields.pushKV(key, Arg(1)[key]);
                }
            }
        }
        ModelSearchRecord rec;
        if (fields.isObject()) {
            if (!SearchRecordFromJson(fields, rec, err)) {
                err_code = "INVALID_PARAMETER";
                return false;
            }
        }
        rec.model_id = id;
        {
            std::string admission_code;
            if (!LivePathAllowed(rec.model_id.Hex(), false, admission_code)) {
                err_code = admission_code;
                err = "admission denied";
                return false;
            }
        }
        if (rec.canonical_name.empty()) rec.canonical_name = rec.display_name;
        bool hosted_model = false;
        CatalogEntry local;
        if (cat.Find(rec.model_id, local)) {
            hosted_model = true;
            if (rec.artifact_id.IsNull()) rec.artifact_id = local.artifact_id;
            if (rec.size_bytes == 0) {
                for (const auto& f : local.core.files) rec.size_bytes += f.size;
            }
            if (rec.file_count == 0) rec.file_count = static_cast<int>(local.core.files.size());
            if (rec.canonical_name.empty()) rec.canonical_name = local.label;
            if (rec.display_name.empty()) rec.display_name = local.label;
        }
        {
            std::lock_guard<std::mutex> lock(g_search_mu);
            const auto* prev = g_search_idx.Get(rec.model_id);
            if (prev) rec.metadata_sequence = prev->metadata_sequence + 1;
        }
        std::string serr;
        if (!SignSearchRecordWithDefaultIdentity(HelperDir(cat), rec, serr)) {
            err_code = "CRYPTO";
            err = serr.empty() ? "could not sign search record" : serr;
            return false;
        }
        MarkOwnSearchRecord(rec);
        std::lock_guard<std::mutex> lock(g_search_mu);
        if (!SaveSearchRecordLocked(cat, rec, hosted_model, err_code, err)) return false;
        AfterIndexPut(rec, ConnNowMs());
        PersistFeedAndCampaigns(cat);
        const auto* stored = g_search_idx.Get(rec.model_id);
        result.pushKV("schema_version", 2);
        result.pushKV("model_id", rec.model_id.Hex());
        result.pushKV("sequence", stored ? static_cast<int64_t>(stored->metadata_sequence) : 1);
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("wallet_key", false);
        result.pushKV("signed_metadata", rec.signed_ok);
        return true;
    }
    if (method == "removemodelsearchrecord") {
        EnsureEconomy(cat); // read search-index.json before it is saved
        if (!SearchIndexWritable(err_code, err)) return false;
        const Digest48 id = ResolveUserId(Arg(0).get_str(), err);
        if (id.IsNull()) {
            err_code = "INVALID_PARAMETER";
            return false;
        }
        CatalogEntry hosted;
        const bool hosted_model = cat.Find(id, hosted);
        std::lock_guard<std::mutex> lock(g_search_mu);
        const auto* existing = g_search_idx.Get(id);
        if (!existing) {
            err_code = "NOT_FOUND";
            return false;
        }
        if (!existing->signed_ok) {
            const bool was_hidden{g_search_idx.Hidden(id)};
            g_search_idx.Hide(id, true);
            // Saved as hidesearchmodel does, or the record comes back after a restart.
            if (!g_search_idx.Save(HelperDir(cat) / "search-index.json", err)) {
                g_search_idx.Hide(id, was_hidden);
                err_code = "INTERNAL";
                return false;
            }
            result.pushKV("schema_version", 2);
            result.pushKV("tombstone", false);
            result.pushKV("hidden_local", true);
            result.pushKV("guaranteed_global_delete", false);
            return true;
        }
        ModelSearchRecord t = *existing;
        t.tombstone = true;
        t.metadata_sequence = existing->metadata_sequence + 1;
        std::vector<unsigned char> pk, sk;
        Digest48 sid;
        if (!LoadOrCreateResearchIdentity(HelperDir(cat), pk, sk, sid, err)) {
            err_code = "REJECTED";
            return false;
        }
        const bool replace_peer = t.signer_id != sid;
        if (replace_peer && !hosted_model) {
            err_code = "REJECTED";
            err = "wrong signer";
            return false;
        }
        if (!SignSearchRecord(t, Span<const unsigned char>{sk.data(), sk.size()}, err)) {
            err_code = "REJECTED";
            return false;
        }
        MarkOwnSearchRecord(t);
        if (!SaveSearchRecordLocked(cat, t, replace_peer && hosted_model, err_code, err)) return false;
        result.pushKV("schema_version", 2);
        result.pushKV("tombstone", true);
        result.pushKV("guaranteed_global_delete", false);
        return true;
    }
    if (method == "listmodelsearchrecords" || method == "exportmodelindex") {
        EnsureSearchBound();
        std::lock_guard<std::mutex> lock(g_search_mu);
        int limit = 100;
        int64_t after = 0;
        std::string cursor;
        if (Arg(0).isObject()) {
            if (Arg(0).exists("limit")) limit = Arg(0)["limit"].getInt<int>();
            if (Arg(0).exists("updated_after")) after = Arg(0)["updated_after"].getInt<int64_t>();
            if (Arg(0).exists("cursor")) cursor = Arg(0)["cursor"].get_str();
        }
        limit = std::clamp(limit, 1, 100);
        // One record more than the page tells whether another page follows.
        auto page = g_search_idx.List(after, cursor, limit + 1);
        std::string next_cursor;
        if (static_cast<int>(page.size()) > limit) {
            page.pop_back();
            next_cursor = page.back().model_id.Hex();
        }
        UniValue records(UniValue::VARR);
        for (const auto& rec : page) records.push_back(SearchRecordToJson(rec));
        result.pushKV("schema_version", 2);
        result.pushKV("sequence", static_cast<int64_t>(g_search_idx.Sequence()));
        result.pushKV("records", records);
        result.pushKV("updated_after", after);
        result.pushKV("next_cursor", next_cursor);
        return true;
    }
    if (method == "importmodelindex") {
        EnsureEconomy(cat); // read search-index.json before it is saved
        if (!SearchIndexWritable(err_code, err)) return false;
        if (!Arg(0).isObject() || !Arg(0).exists("records")) {
            err_code = "INVALID_PARAMETER";
            err = "records";
            return false;
        }
        int ok = 0, bad = 0;
        std::lock_guard<std::mutex> lock(g_search_mu);
        SearchIndex staged = g_search_idx;
        std::vector<ModelSearchRecord> imported;
        for (const auto& recj : Arg(0)["records"].getValues()) {
            ModelSearchRecord rec;
            std::string ierr;
            if (!SearchRecordFromJson(recj, rec, ierr) || !VerifySearchRecord(rec, ConnNowMs(), ierr) ||
                !staged.Put(rec, ConnNowMs(), err)) {
                ++bad;
            } else {
                imported.push_back(std::move(rec));
                ++ok;
            }
        }
        if (ok > 0) {
            if (!staged.Save(HelperDir(cat) / "search-index.json", err)) {
                err_code = "INTERNAL";
                return false;
            }
            g_search_idx = std::move(staged);
            for (const auto& rec : imported) AfterIndexPut(rec, ConnNowMs());
        }
        result.pushKV("schema_version", 2);
        result.pushKV("imported", ok);
        result.pushKV("rejected", bad);
        result.pushKV("reverified", true);
        return true;
    }
    if (method == "getmodeldirectoryentry" || method == "getmodeldirectory") {
        EnsureSearchBound();
        EnsureEconomy(cat);
        std::lock_guard<std::mutex> lock(g_search_mu);
        IngestCatalogIntoSearch(cat);
        if (method == "getmodeldirectory") {
            SearchQuery q;
            if (Arg(0).isObject() && !ParseSearchQuery(Arg(0), q, err)) {
                err_code = "INVALID_PARAMETER";
                return false;
            }
            q.scope = SearchScope::ALL;
            auto hits = SearchForPage(q);
            CutToPage(cat, hits, q, include_wallet_observation);
            for (auto& h : hits) {
                h.health = ObservedHealth(cat, h.rec.model_id, CurrentProviderObservations(cat, h.rec.model_id));
            }
            UniValue arr(UniValue::VARR);
            auto entries = EconomyHits(hits, q, &cat, include_wallet_observation);
            for (const auto& e : entries) arr.push_back(EconomySearchCard(e));
            result.pushKV("schema_version", ECONOMY_SCHEMA_VERSION);
            result.pushKV("results", arr);
            result.pushKV("global_complete", false);
            return true;
        }
        const Digest48 id = ResolveUserIdLocked(Arg(0).get_str(), err);
        SearchHit h;
        const auto* r = g_search_idx.Get(id);
        if (r) h.rec = *r;
        else h.rec.model_id = id;
        h.health = ObservedHealth(cat, id, CurrentProviderObservations(cat, id));
        CatalogEntry e;
        if (cat.Find(id, e)) {
            h.local.known = true;
            h.local.seeded = e.seeded;
            h.local.pinned = e.pinned;
            h.local.partial = e.incomplete;
        }
        result = EconomySearchCard(EconomyForHit(h, &cat, include_wallet_observation));
        return true;
    }
    if (method == "getmodelproviders" || method == "getmodelavailability" || method == "getmodelpeercount") {
        EnsureSearchBound();
        const Digest48 id = ResolveUserId(Arg(0).get_str(), err);
        std::lock_guard<std::mutex> lock(g_search_mu);
        const auto obs = CurrentProviderObservations(cat, id);
        const SwarmHealth h = ObservedHealth(cat, id, obs);
        if (method == "getmodelproviders") {
            UniValue arr(UniValue::VARR);
            for (const auto& o : obs) {
                UniValue p(UniValue::VOBJ);
                p.pushKV("provider_id", o.provider_id);
                p.pushKV("reachability", o.direct ? "direct" : "relay");
                p.pushKV("complete", o.complete);
                p.pushKV("last_seen", o.last_seen_ms);
                p.pushKV("direct", o.direct);
                p.pushKV("relayed", o.relayed);
                arr.push_back(p);
            }
            result.pushKV("schema_version", 2);
            result.pushKV("providers", arr);
            return true;
        }
        if (method == "getmodelpeercount") {
            result = PeerCountJson(h);
            result.pushKV("schema_version", 2);
            return true;
        }
        result = AvailabilityJson(h);
        result.pushKV("schema_version", 2);
        result.pushKV("model_id", id.Hex());
        return true;
    }
    if (method == "getnetworkmodelstats") {
        EnsureSearchBound();
        std::lock_guard<std::mutex> lock(g_search_mu);
        UniValue listed;
        cat.List(listed);
        result.pushKV("schema_version", 2);
        result.pushKV("models_known", g_search_idx.Size());
        result.pushKV("models_local", listed.exists("local_count") ? listed["local_count"].getInt<int>() : 0);
        result.pushKV("search_records_known", static_cast<int>(g_search_idx.Size()));
        result.pushKV("searches_running", g_search_rt.Running());
        result.pushKV("searches_completed", g_search_rt.Completed());
        result.pushKV("index_records", static_cast<int>(g_search_idx.Size()));
        result.pushKV("coverage_disclaimer", "this node's observations only");
        result.pushKV("global_complete", false);
        result.pushKV("automatic_spend_atoms", 0);
        return true;
    }
    if (method == "getmodelaliases") {
        EnsureSearchBound();
        UniValue arr(UniValue::VARR);
        auto push_aliases = [&](const ModelSearchRecord& r) {
            for (const auto& a : r.aliases) {
                UniValue o(UniValue::VOBJ);
                o.pushKV("alias", a);
                o.pushKV("model_id", r.model_id.Hex());
                o.pushKV("uri", r.btx_uri);
                o.pushKV("provenance", r.signed_ok ? "publisher_metadata" : "unsigned");
                arr.push_back(o);
            }
        };
        std::lock_guard<std::mutex> lock(g_search_mu);
        auto push_local = [&](const Digest48& id) {
            for (const auto& a : g_search_idx.LocalAliases(id)) {
                std::string uri, uri_err;
                EncodeResource(ResourceKind::MODEL, id, uri, uri_err);
                UniValue o(UniValue::VOBJ);
                o.pushKV("alias", a);
                o.pushKV("model_id", id.Hex());
                o.pushKV("uri", uri);
                o.pushKV("provenance", "local");
                arr.push_back(o);
            }
        };
        if (Arg(0).isStr() && !Arg(0).get_str().empty()) {
            const Digest48 id = ResolveUserIdLocked(Arg(0).get_str(), err);
            push_local(id);
            if (const auto* r = g_search_idx.Get(id)) push_aliases(*r);
        } else {
            for (const auto& id : g_search_idx.LocallyNamed()) push_local(id);
            for (const auto& r : g_search_idx.All()) push_aliases(r);
        }
        result.pushKV("schema_version", 2);
        result.pushKV("aliases", arr);
        result.pushKV("automatic_spend_atoms", 0);
        return true;
    }
    if (method == "searchpublishers" || method == "getpublisher" || method == "getmodelpublishers") {
        EnsureSearchBound();
        std::lock_guard<std::mutex> lock(g_search_mu);
        if (method == "getpublisher") {
            // One publisher: count all of its visible records (Search() stops at
            // q.limit, 50 by default) and refuse an id the index does not know,
            // as getcollection does.
            const std::string want = Arg(0).isStr() ? ToLower(Arg(0).get_str()) : std::string{};
            SearchQuery all;
            all.limit = static_cast<int>(std::max<size_t>(g_search_idx.Size(), 1));
            int count{0};
            std::string display_name;
            for (const auto& h : g_search_idx.Search(all, ConnNowMs())) {
                // The all-zero id is "no publisher", as searchpublishers skips it.
                if (want.empty() || want == std::string(96, '0') || h.rec.publisher_identity.Hex() != want) continue;
                if (count++ == 0) display_name = h.rec.publisher_display_name;
            }
            if (count == 0) {
                err_code = "NOT_FOUND";
                err = "unknown publisher";
                return false;
            }
            result.pushKV("schema_version", 2);
            result.pushKV("id", want);
            result.pushKV("display_name", display_name);
            result.pushKV("model_count_observed", count);
            return true;
        }
        UniValue arr(UniValue::VARR);
        SearchQuery q;
        if (method == "searchpublishers" && Arg(0).isObject()) {
            if (!ParseSearchQuery(Arg(0), q, err)) {
                err_code = "INVALID_PARAMETER";
                return false;
            }
        } else if (method == "searchpublishers" && Arg(0).isStr()) q.text = Arg(0).get_str();
        // limit and offset page the publishers; each count covers all of its models.
        SearchQuery every_model = q;
        every_model.offset = 0;
        every_model.limit = std::numeric_limits<int>::max();
        const auto hits = g_search_idx.Search(every_model, ConnNowMs());
        std::map<std::string, int> pubs;
        for (const auto& h : hits) {
            const std::string pid = h.rec.publisher_identity.Hex();
            if (pid.empty() || pid == std::string(96, '0')) continue;
            pubs[pid] += 1;
        }
        int skip = q.offset;
        for (const auto& kv : pubs) {
            if (skip-- > 0) continue;
            if (static_cast<int>(arr.size()) >= q.limit) break;
            UniValue o(UniValue::VOBJ);
            o.pushKV("id", kv.first);
            o.pushKV("model_count_observed", kv.second);
            arr.push_back(o);
        }
        result.pushKV("schema_version", 2);
        result.pushKV("publishers", arr);
        return true;
    }
    if (method == "searchcollections" || method == "getcollection" || method == "getmodelcollections") {
        EnsureSearchBound();
        UniValue arr(UniValue::VARR);
        std::string needle;
        if (Arg(0).isStr()) needle = ToLower(Arg(0).get_str());
        else if (Arg(0).isObject() && Arg(0).exists("text") && Arg(0)["text"].isStr()) {
            needle = ToLower(Arg(0)["text"].get_str());
        }
        const int64_t now = static_cast<int64_t>(std::time(nullptr));
        std::vector<SignedRecordHint> collection_hits;
        {
            std::lock_guard<std::mutex> lock(g_ext_mu);
            collection_hits = RecordsFor(cat).All(now);
        }
        for (const auto& h : collection_hits) {
            if (h.kind != RECORD_COLLECTION) continue;
            UniValue body(UniValue::VOBJ);
            std::string derr;
            if (!h.payload.empty()) DecodeRecord(h.kind, Span<const unsigned char>{h.payload.data(), h.payload.size()}, body, derr);
            UniValue o(UniValue::VOBJ);
            o.pushKV("id", h.record_id.Hex());
            o.pushKV("kind", "COLLECTION");
            o.pushKV("signed_ok", h.signed_ok);
            o.pushKV("provider_id", h.provider_id);
            if (body.exists("title")) o.pushKV("title", body["title"]);
            if (body.exists("description")) o.pushKV("description", body["description"]);
            if (body.exists("entries")) o.pushKV("entries", body["entries"]);
            o.pushKV("on_chain_membership", false);
            o.pushKV("automatic_preservation", false);
            if (method == "getcollection") {
                const bool match = Arg(0).isStr() && (Arg(0).get_str() == h.record_id.Hex() ||
                                                       (!h.provider_id.empty() && Arg(0).get_str() == h.provider_id));
                if (match) {
                    result = o;
                    result.pushKV("schema_version", 2);
                    return true;
                }
                continue;
            }
            if (!needle.empty()) {
                const std::string hay = ToLower(o.write());
                if (hay.find(needle) == std::string::npos) continue;
            }
            arr.push_back(o);
        }
        UniValue store;
        ReadJsonFile(HelperDir(cat) / "community.json", store);
        if (store.exists("subscriptions") && store["subscriptions"].isArray()) {
            for (const auto& x : store["subscriptions"].getValues()) {
                if (!x.isStr()) continue;
                UniValue o(UniValue::VOBJ);
                o.pushKV("id", x.get_str());
                o.pushKV("kind", "COLLECTION");
                o.pushKV("subscribed_locally", true);
                o.pushKV("on_chain_membership", false);
                if (!needle.empty() && ToLower(x.get_str()).find(needle) == std::string::npos) continue;
                bool dup = false;
                for (const auto& y : arr.getValues()) {
                    if (y.isObject() && y.exists("id") && y["id"].isStr() && y["id"].get_str() == x.get_str()) dup = true;
                }
                if (!dup) arr.push_back(o);
            }
        }
        if (method == "getcollection") {
            err_code = "NOT_FOUND";
            err = "collection not cached";
            return false;
        }
        result.pushKV("schema_version", 2);
        result.pushKV("collections", arr);
        result.pushKV("global_complete", false);
        return true;
    }
    if (method == "browsemodels" || method == "gettrendingmodels" || method == "getsimilarmodels" ||
        method == "getnewmodels" || method == "getrecentreleases") {
        EnsureSearchBound();
        EnsureEconomy(cat);
        auto remap_feed = [&](UniValue& feed) {
            UniValue arr(UniValue::VARR);
            if (feed.exists("items") && feed["items"].isArray()) {
                for (const auto& it : feed["items"].getValues()) {
                    if (it.isObject() && it.exists("entry") && it["entry"].isObject()) arr.push_back(it["entry"]);
                    else arr.push_back(it);
                }
            }
            feed.pushKV("results", arr);
        };
        if (method == "getrecentreleases") {
            SearchScope scope = SearchScope::NETWORK;
            if (Arg(0).isObject() && Arg(0).exists("scope")) {
                ParseSearchScope(Arg(0)["scope"].get_str(), scope);
            }
            if (scope != SearchScope::LOCAL) {
                UniValue o(UniValue::VOBJ);
                o.pushKV("scope", "NETWORK");
                o.pushKV("mode", "NEW_RELEASE_CAMPAIGNS");
                if (Arg(0).isObject() && Arg(0).exists("limit")) o.pushKV("limit", Arg(0)["limit"]);
                if (Arg(0).isObject() && Arg(0).exists("cursor")) o.pushKV("cursor", Arg(0)["cursor"]);
                if (Arg(0).isObject() && Arg(0).exists("filters")) o.pushKV("filters", Arg(0)["filters"]);
                UniValue inner(UniValue::VARR);
                inner.push_back(o);
                UniValue req(UniValue::VOBJ);
                req.pushKV("method", "getmodelfeed");
                req.pushKV("params", inner);
                if (!DispatchHelperRpc(cat, req, result, err_code, err, stop, include_wallet_observation)) return false;
                remap_feed(result);
                result.pushKV("scope", "NETWORK");
                return true;
            }
        }
        if (method == "getnewmodels" && Arg(0).isObject() && Arg(0).exists("scope")) {
            SearchScope scope = SearchScope::LOCAL;
            ParseSearchScope(Arg(0)["scope"].get_str(), scope);
            if (scope != SearchScope::LOCAL) {
                UniValue o(UniValue::VOBJ);
                o.pushKV("scope", SearchScopeName(scope));
                o.pushKV("mode", "NEWEST");
                if (Arg(0).exists("limit")) o.pushKV("limit", Arg(0)["limit"]);
                if (Arg(0).exists("cursor")) o.pushKV("cursor", Arg(0)["cursor"]);
                UniValue inner(UniValue::VARR);
                inner.push_back(o);
                UniValue req(UniValue::VOBJ);
                req.pushKV("method", "getmodelfeed");
                req.pushKV("params", inner);
                if (!DispatchHelperRpc(cat, req, result, err_code, err, stop, include_wallet_observation)) return false;
                remap_feed(result);
                result.pushKV("scope", SearchScopeName(scope));
                return true;
            }
        }
        std::lock_guard<std::mutex> lock(g_search_mu);
        IngestCatalogIntoSearch(cat);
        SearchQuery q;
        if (Arg(0).isObject()) {
            if (!ParseSearchQuery(Arg(0), q, err)) {
                err_code = "INVALID_PARAMS";
                return false;
            }
        }
        if (method == "getnewmodels") {
            if (!Arg(0).isObject() || !Arg(0).exists("scope")) q.scope = SearchScope::LOCAL;
            q.sort = SearchSort::NEWEST;
        }
        if (method == "gettrendingmodels") q.sort = SearchSort::TRENDING;
        if (method == "browsemodels" && (!Arg(0).isObject() || !Arg(0).exists("sort"))) {
            q.sort = SearchSort::AVAILABILITY;
        }
        if (method == "getsimilarmodels" && Arg(0).isObject()) {
            if (Arg(0).exists("family")) q.filters.family = Arg(0)["family"].get_str();
        }
        auto hits = SearchForPage(q);
        CutToPage(cat, hits, q, include_wallet_observation);
        for (auto& h : hits) {
            h.health = ObservedHealth(cat, h.rec.model_id, CurrentProviderObservations(cat, h.rec.model_id));
        }
        UniValue arr(UniValue::VARR);
        if (method == "getrecentreleases") {
            const std::vector<ReleaseCampaign> camps = [&] {
                std::lock_guard<std::recursive_mutex> lock(g_campaign_mu);
                return g_campaigns.List();
            }();
            // Like getfundablemodels: the caller's filters, sort and limit apply to
            // local campaigns too (the NETWORK scope passes them to getmodelfeed).
            std::vector<ModelEconomyEntry> entries;
            for (const auto& c : camps) {
                SearchHit h;
                if (const auto* r = g_search_idx.Get(c.model_id)) h.rec = *r;
                else {
                    h.rec.model_id = c.model_id;
                    h.rec.artifact_id = c.artifact_id;
                    h.rec.release_id = c.release_id.Hex();
                    h.rec.release_state = "FUNDING";
                    h.rec.release_target_atoms = c.target_atoms;
                    h.rec.key_hash = c.key_hash;
                    h.rec.refund_height = c.refund_height;
                }
                if (h.rec.release_id.empty()) h.rec.release_id = c.release_id.Hex();
                if (FeedHidesModel(c.model_id, h.rec)) continue;
                FillKnownCatalogFields(cat, h);
                auto e = ComposeEconomyEntry(h, &c, ObservationFromHit(h, &c, &cat, include_wallet_observation));
                if (!MatchesEconomyFilters(e, q.filters)) continue;
                entries.push_back(std::move(e));
            }
            SortEconomyEntries(entries, q.sort);
            if (q.limit > 0 && static_cast<int>(entries.size()) > q.limit) entries.resize(q.limit);
            for (const auto& e : entries) arr.push_back(EconomySearchCard(e));
        } else {
            auto entries = EconomyHits(hits, q, &cat, include_wallet_observation);
            for (const auto& e : entries) arr.push_back(EconomySearchCard(e));
        }
        result.pushKV("schema_version", ECONOMY_SCHEMA_VERSION);
        result.pushKV("results", arr);
        result.pushKV("metric", method == "gettrendingmodels" ? "observed_provider_growth_local" : SearchSortName(q.sort));
        result.pushKV("global_complete", false);
        if (method == "getnewmodels" && (!Arg(0).isObject() || !Arg(0).exists("scope"))) {
            result.pushKV("scope", "LOCAL");
            result.pushKV("note", "bare getnewmodels remains local-index; use getmodelfeed scope=NETWORK");
        }
        return true;
    }
    if (method == "getsearchstatus") {
        EnsureSearchBound();
        SearchJob job;
        std::lock_guard<std::mutex> lock(g_search_mu);
        if (!Arg(0).isStr() || !g_search_rt.Status(Arg(0).get_str(), job)) {
            err_code = "NOT_FOUND";
            return false;
        }
        result.pushKV("schema_version", 2);
        result.pushKV("query_id", Arg(0).isStr() ? Arg(0).get_str() : "");
        result.pushKV("state", job.state == SearchJobState::COMPLETE ? "COMPLETE" :
                               (job.state == SearchJobState::CANCELLED ? "CANCELLED" :
                                (job.state == SearchJobState::TIMED_OUT ? "TIMED_OUT" : "RUNNING")));
        UniValue arr(UniValue::VARR);
        for (const auto& h : job.hits) arr.push_back(SearchResultCard(h));
        result.pushKV("results", arr);
        result.pushKV("results_returned", static_cast<int>(job.hits.size()));
        result.pushKV("complete", false);
        result.pushKV("global_complete", false);
        return true;
    }
    if (method == "cancelmodelsearch") {
        EnsureSearchBound();
        std::lock_guard<std::mutex> lock(g_search_mu);
        result.pushKV("ok", g_search_rt.Cancel(Arg(0).get_str()));
        return true;
    }
    if (method == "getsearchpeers") {
        EnsureEconomy(cat); // read the saved index peers
        std::lock_guard<std::mutex> lock(g_search_mu);
        UniValue arr(UniValue::VARR);
        for (const auto& p : g_search_idx.IndexPeers()) {
            UniValue o(UniValue::VOBJ);
            o.pushKV("endpoint", p);
            o.pushKV("capability", "NODE_MODEL_INDEX");
            o.pushKV("monetary_service_bit", false);
            arr.push_back(o);
        }
        result.pushKV("schema_version", 2);
        result.pushKV("peers", arr);
        return true;
    }
    if (method == "addmodelindex" || method == "removemodelindex") {
        EnsureEconomy(cat); // read search-index.json before it is saved
        if (!SearchIndexWritable(err_code, err)) return false;
        const std::string endpoint = Arg(0).get_str();
        std::lock_guard<std::mutex> lock(g_search_mu);
        const std::vector<std::string> peers = g_search_idx.IndexPeers();
        const bool known{std::find(peers.begin(), peers.end(), endpoint) != peers.end()};
        if (method == "addmodelindex") {
            if (endpoint.size() > INDEX_ENDPOINT_MAX) {
                err_code = "INVALID_PARAMETER";
                err = "index endpoint too long";
                return false;
            }
            if (!known && peers.size() >= INDEX_PEERS_MAX) {
                err_code = "REJECTED";
                err = "too many index peers; remove one with removemodelindex";
                return false;
            }
            g_search_idx.AddIndexPeer(endpoint);
        } else {
            g_search_idx.RemoveIndexPeer(endpoint);
        }
        std::string save_err;
        if (g_search_idx.IndexPeers() != peers && !g_search_idx.Save(HelperDir(cat) / "search-index.json", save_err)) {
            if (known) g_search_idx.AddIndexPeer(endpoint);
            else g_search_idx.RemoveIndexPeer(endpoint);
            err_code = "INTERNAL";
            err = save_err;
            return false;
        }
        result.pushKV("schema_version", 2);
        result.pushKV("index_peers", static_cast<int>(g_search_idx.IndexPeers().size()));
        result.pushKV("addrman", false);
        result.pushKV("automatic_spend_atoms", 0);
        return true;
    }
    if (method == "hidesearchmodel" || method == "unhidesearchmodel") {
        // Load this directory's search-index.json first; saving an index that
        // was never loaded replaced the file and every earlier policy entry.
        EnsureEconomy(cat);
        if (!SearchIndexWritable(err_code, err)) return false;
        const Digest48 id = ResolveUserId(Arg(0).get_str(), err);
        if (id.IsNull()) {
            err_code = "INVALID_PARAMETER";
            if (err.empty()) err = "model_id";
            return false;
        }
        std::lock_guard<std::mutex> lock(g_search_mu);
        const bool was_hidden{g_search_idx.Hidden(id)};
        g_search_idx.Hide(id, method == "hidesearchmodel");
        std::string save_err;
        if (!g_search_idx.Save(HelperDir(cat) / "search-index.json", save_err)) {
            // Keep memory as the file has it, as the campaign RPCs do.
            g_search_idx.Hide(id, was_hidden);
            err_code = "INTERNAL";
            err = save_err;
            return false;
        }
        result.pushKV("hidden", method == "hidesearchmodel");
        return true;
    }
    if (method == "mutesearchpublisher" || method == "unmutesearchpublisher") {
        EnsureEconomy(cat);
        if (!SearchIndexWritable(err_code, err)) return false;
        const std::string publisher = ToLower(Arg(0).get_str());
        if (publisher.size() != 96 || !IsHex(publisher)) {
            err_code = "INVALID_PARAMETER";
            err = "publisher id";
            return false;
        }
        std::lock_guard<std::mutex> lock(g_search_mu);
        const bool was_muted{g_search_idx.Muted(publisher)};
        g_search_idx.MutePublisher(publisher, method == "mutesearchpublisher");
        std::string save_err;
        if (!g_search_idx.Save(HelperDir(cat) / "search-index.json", save_err)) {
            g_search_idx.MutePublisher(publisher, was_muted);
            err_code = "INTERNAL";
            err = save_err;
            return false;
        }
        result.pushKV("muted", method == "mutesearchpublisher");
        return true;
    }
    if (method == "getmodelmanifest") {
        const Digest48 id = ResolveUserId(Arg(0).get_str(), err);
        if (!err.empty() && id.IsNull()) {
            err_code = "INVALID_PARAMETER";
            return false;
        }
        err.clear();
        if (!cat.GetManifest(id, result, err)) {
            err_code = "NOT_FOUND";
            return false;
        }
        return true;
    }
    if (method == "seedmodel" || method == "unseedmodel") {
        std::string derr;
        const Digest48 id = ResolveUserId(Arg(0).get_str(), derr);
        if (id.IsNull()) {
            err_code = "INVALID_PARAMETER";
            err = derr;
            return false;
        }
        if (method == "seedmodel") {
            // Seed finds a model by its artifact id too, while the admission
            // records are kept by model id: check the model id of the entry.
            CatalogEntry seeded_entry;
            const bool known = cat.Find(id, seeded_entry);
            std::string admission_code;
            if (!LivePathAllowed(id.Hex(), false, admission_code) ||
                (known && !LivePathAllowed(seeded_entry.model_id.Hex(), false, admission_code))) {
                err_code = admission_code;
                err = "admission denied";
                return false;
            }
            if (known && seeded_entry.incomplete) {
                err_code = "INCOMPLETE";
                err = "incomplete replica cannot be seeded";
                return false;
            }
            if (known && !PlaintextServeAllowed(cat, seeded_entry)) {
                err_code = "NOT_DOWNLOADABLE";
                err = "release plaintext is not downloadable";
                return false;
            }
        }
        if (!cat.Seed(id, method == "seedmodel", err)) {
            err_code = "NOT_FOUND";
            return false;
        }
        result.pushKV("schema_version", 2);
        result.pushKV("seeded", method == "seedmodel");
        AttachLocalShare(cat, id, result);
        result.pushKV("next_actions", NextActionsArray({"getmodeltransfers", "unhostmodel"}));
        return true;
    }
    if (method == "pinmodel" || method == "unpinmodel") {
        std::string derr;
        const Digest48 id = ResolveUserId(Arg(0).get_str(), derr);
        if (id.IsNull()) {
            err_code = "INVALID_PARAMETER";
            err = derr;
            return false;
        }
        if (!cat.PinModel(id, method == "pinmodel", err)) {
            err_code = "NOT_FOUND";
            return false;
        }
        result.pushKV("schema_version", 2);
        result.pushKV("pinned", method == "pinmodel");
        AttachLocalShare(cat, id, result);
        result.pushKV("next_actions", NextActionsArray({"getmodeltransfers", "unhostmodel"}));
        return true;
    }
    if (method == "stop") {
        if (stop) stop->store(true);
        result.pushKV("stopping", true);
        return true;
    }
    if (method == "qualifymodel") {
        QualReport report;
        const auto qr = QualifyFile(Arg(0).get_str(), report);
        result.pushKV("schema_version", 2);
        result.pushKV("result", QualResultName(qr));
        result.pushKV("admission", AdmissionLevelName(report.level));
        result.pushKV("detail", report.detail);
        result.pushKV("tensor_count", report.tensor_count);
        result.pushKV("note", "not a claim of usefulness, safety, or alignment");
        return true;
    }
    if (method == "getmodel") {
        Resource r;
        std::string hexerr;
        std::string user = Arg(0).get_str();
        const fs::path maybe_share = fs::PathFromString(user);
        if (fs::is_regular_file(maybe_share)) {
            std::string share_text, serr;
            if (LoadShareText(maybe_share, share_text, serr)) user = share_text;
        }
        const std::string token = FirstBtxToken(user);
        if (!DecodeResource(token.empty() ? user : token, r, err)) {
            const Digest48 id = ResolveUserId(user, hexerr);
            if (id.IsNull()) {
                err_code = "INVALID_PARAMETER";
                return false;
            }
            CatalogEntry found;
            if (cat.Find(id, found)) {
                r.kind = ResourceKind::MODEL;
                r.digest = found.model_id;
            } else {
                r.kind = ResourceKind::MODEL;
                r.digest = id;
            }
            err.clear();
        }
        if (r.kind != ResourceKind::MODEL) {
            err_code = "INVALID_PARAMETER";
            err = "resource is not a MODEL";
            return false;
        }
        {
            std::string admission_code;
            if (!LivePathAllowed(r.digest.Hex(), false, admission_code)) {
                err_code = admission_code;
                err = "admission denied";
                return false;
            }
        }
        RetrievalMode mode = RetrievalMode::FREE_ONLY;
        int64_t budget_atoms = 0;
        bool approved = false;
        UniValue requester(UniValue::VOBJ);
        if (params.isArray() && params.size() > 1) {
            if (params[1].isStr()) {
                if (!RetrievalModeFromName(params[1].get_str(), mode)) {
                    err_code = "INVALID_PARAMETER";
                    err = "unknown retrieval mode";
                    return false;
                }
            } else if (params[1].isObject()) {
                requester = params[1];
                std::string pol;
                if (requester.exists("retrieval_policy") && requester["retrieval_policy"].isStr()) {
                    pol = requester["retrieval_policy"].get_str();
                } else if (requester.exists("mode") && requester["mode"].isStr()) {
                    const std::string m = requester["mode"].get_str();
                    if (m != "plan" && m != "approve") pol = m;
                }
                if (!pol.empty() && !RetrievalModeFromName(pol, mode)) {
                    err_code = "INVALID_PARAMETER";
                    err = "unknown retrieval mode";
                    return false;
                }
                if (requester.exists("max_atoms")) budget_atoms = requester["max_atoms"].getInt<int64_t>();
                approved = requester.exists("approved") && requester["approved"].get_bool();
                if (requester.exists("mode") && requester["mode"].isStr() && requester["mode"].get_str() == "approve") {
                    approved = true;
                }
            }
        }
        result.pushKV("schema_version", 2);
        result.pushKV("uri", r.Uri());
        result.pushKV("automatic_spend_atoms", 0);

        CatalogEntry local_probe;
        const bool have_local = cat.Find(r.digest, local_probe);
        std::vector<PieceNeed> missing;
        if (have_local && !local_probe.incomplete && !local_probe.core.files.empty()) {
            const auto& f = local_probe.core.files[0];
            const uint32_t n = f.size == 0 ? 1u : static_cast<uint32_t>((f.size + PIECE_SIZE - 1) / PIECE_SIZE);
            for (uint32_t i = 0; i < n; ++i) {
                PieceNeed p;
                p.file_index = 0;
                p.piece_index = i;
                missing.push_back(p);
            }
        }
        std::vector<SourceOffer> sources;
        if (have_local) {
            SourceOffer s;
            s.peer = "local";
            s.available = true;
            sources.push_back(s);
        }
        if (!cat.Peers().empty()) {
            SourceOffer s;
            s.peer = "peer";
            s.available = true;
            sources.push_back(s);
        }
        std::vector<Quote> quotes;
        std::vector<PaymentJournal> journal;
        const fs::path dir = cat.Store().Root().parent_path();
        std::unique_lock<std::mutex> payment_lock(PaymentStateMutex());
        // A paid plan saves its new quote into quotes.json. Never write over
        // a journal that could not be read; a free-only plan writes nothing.
        if (!LoadPaymentState(dir, quotes, journal, err) && mode != RetrievalMode::FREE_ONLY) {
            err_code = "IO";
            return false;
        }
        for (auto& p : missing) {
            if (DuplicateReservedRange(journal, p.file_index, p.piece_index, 1)) p.reserved_paid = true;
        }
        const int64_t outstanding = OutstandingQuoteAtoms(quotes, journal, r.digest);
        if (mode != RetrievalMode::FREE_ONLY) {
            Quote q;
            int64_t price = 0;
            if (mode == RetrievalMode::EXPLICIT_PAID) {
                if (requester.exists("price_atoms") && requester["price_atoms"].isNum()) {
                    price = requester["price_atoms"].getInt<int64_t>();
                } else if (budget_atoms > 0) {
                    price = budget_atoms;
                } else {
                    price = 1; // explicit paid is never a free quote; automatic spend stays 0
                }
            }
            if (!MakePrepaidQuote(q, r.digest, have_local ? local_probe.artifact_id : Digest48{}, 0, 0, price, err)) {
                err_code = "INVALID_PARAMETER";
                return false;
            }
            quotes.push_back(q);
            if (!SavePaymentState(dir, quotes, journal, err)) {
                err_code = "IO";
                return false;
            }
            result.pushKV("quote", QuoteToJson(q));
            if (mode == RetrievalMode::EXPLICIT_PAID) {
                result.pushKV("funding_rpc", "preparemodelfunding");
                result.pushKV("wallet", false);
                result.pushKV("note", "EXPLICIT_PAID quotes a price; automatic spend remains 0. preparemodelfunding / signmodelfunding / submitmodelfunding freeze htlc_sha256.");
            }
        }
        // Nothing below reads or writes quotes.json; release before network or cloud work.
        payment_lock.unlock();
        bool paid_binding = false;
        for (const auto& q : quotes) {
            if (!(q.model_id == r.digest)) continue;
            if (QuoteMayBeTakenAsFree(q, requester)) continue;
            paid_binding = true;
            SourceOffer s;
            s.peer = "quote";
            s.paid = true;
            s.price_atoms = q.price_atoms;
            s.fee_atoms = q.fee_cap_atoms;
            s.file_index = q.file_index;
            s.first_piece = q.first_piece;
            s.piece_count = q.piece_count;
            s.available = true;
            sources.push_back(s);
        }
        if (paid_binding && requester.exists("price_atoms") && requester["price_atoms"].getInt<int64_t>() == 0) {
            result.pushKV("plan", "APPROVAL_REQUIRED");
            result.pushKV("bypass_rejected", true);
            result.pushKV("note", "price=0 in requester JSON cannot bypass an accepted paid quote");
            return true;
        }
        const HybridPlan hp = PlanRetrieval(missing, sources, mode, budget_atoms, approved, outstanding);
        result.pushKV("paid_atoms", mode == RetrievalMode::FREE_ONLY ? 0 : hp.paid_atoms);
        result.pushKV("free_piece_count", static_cast<int>(hp.free_pieces.size()));
        result.pushKV("paid_piece_count", static_cast<int>(hp.paid_pieces.size()));
        result.pushKV("eta_s", EtaWithFees(/*queue_s=*/0,
                                            hp.paid_atoms > 0 ? 600 : 0,
                                            hp.paid_atoms,
                                            hp.paid_atoms > 0 ? 30 : 0));
        if (hp.unknown_eta) result.pushKV("eta", "unknown");
        if (mode != RetrievalMode::FREE_ONLY && !hp.paid_pieces.empty()) {
            result.pushKV("plan", (approved || mode == RetrievalMode::FREE_FIRST_BUDGET) ? "PAID" : "APPROVAL_REQUIRED");
            result.pushKV("note", "automatic spend remains 0; FREE_ONLY never becomes paid because a timer expired");
            return true;
        }
        CatalogEntry local;
        if (cat.Find(r.digest, local)) {
            // Saved catalog flags do not establish that the local pieces survived.
            bool missing_piece = false;
            for (uint32_t fi = 0; fi < local.core.files.size() && !missing_piece; ++fi) {
                const uint64_t size = local.core.files[fi].size;
                const uint64_t count = size == 0 ? 0 : (size - 1) / PIECE_SIZE + 1;
                for (uint64_t pi = 0; pi < count; ++pi) {
                    if (!cat.Store().HasPiece(local.artifact_id, fi, static_cast<uint32_t>(pi))) {
                        missing_piece = true;
                        break;
                    }
                }
            }
            if (missing_piece && !local.incomplete) {
                if (!cat.MarkIncomplete(local.model_id, true, err)) {
                    err_code = "IO";
                    return false;
                }
                cat.Find(r.digest, local);
            }
            if (local.incomplete) {
                std::string herr;
                if (TryHydrateFromCloud(cat, local, result, herr)) {
                    if (!cat.MarkIncomplete(local.model_id, false, herr)) {
                        err_code = "IO";
                        err = herr;
                        return false;
                    }
                } else if (!herr.empty()) {
                    result.pushKV("cloud_hydrate_error", herr);
                }
                cat.Find(r.digest, local);
            }
            if (!local.incomplete) {
                DemandSeedIfDownloadable(cat, local.model_id, err);
                cat.Find(r.digest, local);
                result.pushKV("plan", "FREE");
                result.pushKV("status", "local");
                result.pushKV("model_id", local.model_id.Hex());
                result.pushKV("artifact_id", local.artifact_id.Hex());
                result.pushKV("seeded", local.seeded);
                return true;
            }
        }
        {
            Digest48 artifact;
            {
                std::lock_guard<std::mutex> slock(g_search_mu);
                if (const auto* rec = g_search_idx.Get(r.digest)) artifact = rec->artifact_id;
            }
            std::lock_guard<std::mutex> lock(g_cloud_mu);
            EnsureCloudLoadedLocked(cat);
            if (g_cloud && g_cloud->IsReady() && !g_cloud_cfg.s3.use_fake) {
                result.pushKV("cloud_origin", true);
                result.pushKV("cloud_layout", CloudObjectLayoutName(g_cloud->Layout()));
                result.pushKV("cloud_amplification", CloudAmplificationJson(1, 0, g_cloud->Layout() == CloudObjectLayout::SOURCE_FILES));
                if (!artifact.IsNull()) {
                    uint64_t sz = 0;
                    std::string herr;
                    if (g_cloud->HeadObject(g_cloud->SourceFileKey(artifact, 0), sz, herr)) {
                        result.pushKV("origin_file_complete", true);
                        result.pushKV("origin_bytes", sz);
                        if (requester.exists("direct_seed") && requester["direct_seed"].isBool() && requester["direct_seed"].get_bool()) {
                            std::string url;
                            DirectSeedPolicy pol;
                            pol.enabled = true;
                            pol.limits = DirectSeedLimits{};
                            ParsedS3Endpoint origin;
                            std::string perr;
                            if (ParseS3Endpoint(g_cloud_cfg.s3.endpoint, origin, perr)) {
                                pol.allowed_https_host = origin.host;
                            }
                            std::string peer_key = "rpc-local";
                            if (requester.exists("peer") && requester["peer"].isStr() && !requester["peer"].get_str().empty()) {
                                peer_key = requester["peer"].get_str();
                            } else if (requester.exists("from") && requester["from"].isStr() && !requester["from"].get_str().empty()) {
                                peer_key = requester["from"].get_str();
                            }
                            const std::string ng = DirectSeedNetgroup(peer_key);
                            std::string admit_err;
                            if (sz > pol.limits.max_object_bytes) {
                                herr = "direct seed object exceeds limit";
                            } else if (!DirectSeedAllowIssue(g_direct_seed_admit, pol.limits, peer_key, ng, ConnNowMs(),
                                                             admit_err)) {
                                herr = admit_err;
                                result.pushKV("direct_seed_limited", true);
                                result.pushKV("direct_seed_error", admit_err);
                            } else if (!g_cloud->PresignSourceFileGet(artifact, 0, 60, url, herr)) {
                                // presign failed
                            } else if (!DirectSeedUrlAllowed(url, pol, herr)) {
                                // refuse to emit an unallowlisted URL
                            } else {
                                DirectSeedOffer offer;
                                offer.object_key = g_cloud->SourceFileKey(artifact, 0);
                                offer.size = sz;
                                offer.full_file = true;
                                offer.presigned_get = url;
                                offer.expires_at_ms = ConnNowMs() + pol.limits.ttl_ms;
                                result.pushKV("direct_seed", DirectSeedOfferPublicJson(offer));
                                if (requester.exists("direct_seed_fetch") && requester["direct_seed_fetch"].isBool() &&
                                    requester["direct_seed_fetch"].get_bool()) {
                                    std::vector<unsigned char> body;
                                    if (g_cloud->FetchPresignedGet(url, body, herr)) {
                                        result.pushKV("direct_seed_fetched", true);
                                        result.pushKV("direct_seed_bytes", static_cast<int64_t>(body.size()));
                                    } else {
                                        result.pushKV("direct_seed_fetched", false);
                                        result.pushKV("direct_seed_fetch_error", herr);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        auto peers = cat.Peers();
        AppendPexGossipEndpoints(peers, /*self=*/{});
        ResolveQueryPlan rplan;
        PlanRouterQueries(peers, peers.size() >= 2 ? std::vector<std::string>{peers.back()} : std::vector<std::string>{}, rplan);
        if (rplan.contacts.empty()) {
            result.pushKV("plan", "WAIT_FREE");
            result.pushKV("status", "not_local");
            result.pushKV("peers", 0);
            result.pushKV("unknown_eta", true);
            return true;
        }
        if (stop) {
            const std::string job_id = EnqueueRetrieve(cat, r.digest, stop);
            if (job_id.empty()) {
                err_code = "HELPER_BUSY";
                err = "too many retrieve jobs; wait for one to end or cancel one";
                return false;
            }
            result.pushKV("plan", "WAIT_FREE");
            result.pushKV("status", "running");
            result.pushKV("async", true);
            result.pushKV("job_id", job_id);
            result.pushKV("peers", static_cast<int>(rplan.contacts.size()));
            result.pushKV("max_routers", MAX_ROUTER_CONTACTS);
            result.pushKV("note", "poll getmodeljob; helper unix RPC does not wait for WAN retrieve");
            return true;
        }
        Pq1Context pq;
        std::string tls_err;
        if (!LoadPq1Identity(pq, cat.Store().Root().parent_path(), tls_err)) {
            result.pushKV("retrieve_error", tls_err);
            result.pushKV("plan", "WAIT_FREE");
            result.pushKV("status", "not_local");
            result.pushKV("peers", static_cast<int>(rplan.contacts.size()));
            return true;
        }
        for (const auto& ep : rplan.contacts) {
            std::string host;
            uint16_t port = 0;
            if (pq.Ready() && SplitHostPort(ep, host, port) &&
                RetrieveFreeFromPeer(cat, pq, host, port, r.digest, err, stop,
                                     cat.Store().Root().parent_path() / "tls" / "pins.json")) {
                DemandSeedIfDownloadable(cat, r.digest, err);
                CatalogEntry got;
                result.pushKV("plan", "FREE");
                result.pushKV("status", "retrieved");
                result.pushKV("seeded", cat.Find(r.digest, got) && got.seeded);
                result.pushKV("propagation", "demand");
                return true;
            }
        }
        result.pushKV("retrieve_error", err.empty() ? tls_err : err);
        result.pushKV("plan", "WAIT_FREE");
        result.pushKV("status", "not_local");
        result.pushKV("peers", static_cast<int>(rplan.contacts.size()));
        return true;
    }
    if (method == "addmodelnode") {
        const std::string peer = Arg(0).get_str();
        result.setObject();
        result.pushKV("schema_version", 2);
        std::string save_error;
        const bool added = cat.AddPeer(peer, &save_error);
        result.pushKV("ok", added);
        if (added) result.pushKV("added", peer);
        else {
            result.pushKV("added", false);
            std::string host;
            uint16_t port{0};
            result.pushKV("reason", !save_error.empty()              ? save_error :
                                    peer.empty()                     ? "empty endpoint" :
                                    !SplitHostPort(peer, host, port) ? "endpoint must be host:port" :
                                                                       "peer list full");
        }
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("note", "model-plane contact; not AddrMan; not monetary addnode");
        return true;
    }
    if (method == "addmodelsafetypublisher") {
        if (!Arg(0).isStr()) {
            err_code = "INVALID_PARAMETER";
            err = "publisher_id";
            return false;
        }
        const std::string label = (params.isArray() && params.size() > 1 && Arg(1).isStr()) ? Arg(1).get_str() : "";
        if (!GlobalSafety().PinPublisher(Arg(0).get_str(), label, err)) {
            err_code = "SAFETY";
            return false;
        }
        result.pushKV("schema_version", 2);
        result.pushKV("ok", true);
        result.pushKV("publisher_id", Arg(0).get_str());
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("consensus", false);
        result.pushKV("note", "local pin of a safety publisher; not BanMan; not chain consensus");
        return true;
    }
    if (method == "removemodelsafetypublisher") {
        if (!Arg(0).isStr()) {
            err_code = "INVALID_PARAMETER";
            err = "publisher_id";
            return false;
        }
        const bool removed = GlobalSafety().UnpinPublisher(Arg(0).get_str(), err);
        if (!err.empty()) {
            err_code = "SAFETY";
            return false;
        }
        result.pushKV("schema_version", 2);
        result.pushKV("removed", removed);
        result.pushKV("automatic_spend_atoms", 0);
        return true;
    }
    if (method == "listmodelsafetypublishers") {
        result = GlobalSafety().PublishersJson();
        return true;
    }
    if (method == "listmodelsafetyadvisories") {
        result = GlobalSafety().AdvisoriesJson(static_cast<int64_t>(std::time(nullptr)));
        return true;
    }
    if (method == "listmodelsafetywarnings") {
        result = GlobalSafety().WarningsJson(static_cast<int64_t>(std::time(nullptr)));
        result.pushKV("note", "unpinned signed gossip; not an automatic deny");
        return true;
    }
    if (method == "reportmodelmalicious") {
        if (!Arg(0).isStr()) {
            err_code = "INVALID_PARAMETER";
            err = "model_id";
            return false;
        }
        uint8_t sev = SAFETY_MALWARE;
        if (params.isArray() && params.size() > 1 && Arg(1).isStr()) {
            const std::string s = ToLower(Arg(1).get_str());
            if (s == "unsafe_exec" || s == "unsafe") sev = SAFETY_UNSAFE_EXEC;
            else if (s == "spam") sev = SAFETY_SPAM;
            else if (s == "garbage") sev = SAFETY_GARBAGE;
            else if (s == "malware") sev = SAFETY_MALWARE;
            else {
                err_code = "INVALID_PARAMETER";
                err = "severity";
                return false;
            }
        }
        const int64_t now = static_cast<int64_t>(std::time(nullptr));
        if (!GlobalSafety().LocalReport(Arg(0).get_str(), SAFETY_TARGET_MODEL, sev, "operator", now, err)) {
            err_code = "SAFETY";
            return false;
        }
        UnseedSafetyTarget(cat, Arg(0).get_str());
        UniValue extra(UniValue::VOBJ);
        extra.pushKV("target_kind", SAFETY_TARGET_MODEL);
        extra.pushKV("target_id", Arg(0).get_str());
        extra.pushKV("severity", sev);
        extra.pushKV("reason_code", 1);
        extra.pushKV("content_sha384", std::string(96, '0'));
        extra.pushKV("note", "operator");
        SignedRecordHint h;
        std::string rec_err;
        const bool signed_ok = IssueAndStoreRecord(cat, RECORD_SAFETY_ADVISORY, extra, 30 * DAY_SECONDS, h, rec_err);
        result.pushKV("schema_version", 2);
        result.pushKV("ok", true);
        result.pushKV("local_applied", true);
        result.pushKV("signed", signed_ok);
        if (signed_ok) result.pushKV("record_id", h.record_id.Hex());
        else result.pushKV("sign_error", rec_err);
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("consensus", false);
        result.pushKV("note", "local deny plus optional signed advisory for pinned peers; not BanMan");
        return true;
    }
    if (method == "getmodelpeers") {
        result.pushKV("schema_version", 2);
        UniValue arr(UniValue::VARR);
        for (const auto& p : cat.Peers()) arr.push_back(p);
        result.pushKV("peers", arr);
        result.pushKV("native_participation", NativeParticipationJson(cat));
        result.pushKV("note", "model-plane contacts; not AddrMan; not monetary addnode");
        return true;
    }
    if (method == "getmodeljob" || method == "cancelmodeljob") {
        result.pushKV("schema_version", 2);
        std::string want;
        if (params.isArray() && params.size() > 0 && Arg(0).isStr()) want = Arg(0).get_str();
        UniValue arr(UniValue::VARR);
        std::vector<std::shared_ptr<RetrieveJob>> listed;
        {
            std::lock_guard<std::mutex> lock(g_retrieve_mu);
            if (method == "cancelmodeljob" && !want.empty()) {
                const auto it = g_retrieve_jobs.find(want);
                if (it != g_retrieve_jobs.end()) {
                    // Only a queued or running job is cancelled; a job that is done,
                    // failed or already cancelled keeps its status and says so.
                    bool cancelled{false};
                    {
                        std::lock_guard<std::mutex> jlock(it->second->mu);
                        if (it->second->status == "running" || it->second->status == "queued") {
                            it->second->status = "cancelled";
                            cancelled = true;
                        }
                    }
                    if (cancelled) it->second->cancel.store(true);
                    result.pushKV("cancelled", cancelled);
                    result.pushKV("job_id", want);
                } else {
                    result.pushKV("cancelled", false);
                    result.pushKV("job_id", want);
                }
                // Retry persistence even for terminal or absent IDs. A worker
                // can finish after cancellation, and terminal history is bounded.
                std::string save_error;
                if (!PersistRetrieveJobsLocked(&save_error)) {
                    err_code = "IO_ERROR";
                    err = "Cancellation state could not be saved; any live stop remains effective. "
                          "After storage recovers, retry cancelmodeljob with this job ID before restarting: " + save_error;
                    return false;
                }
            }
            PruneRetrieveJobsLocked();
            for (auto& kv : g_retrieve_jobs) {
                if (!want.empty() && kv.first != want) continue;
                if (!kv.second->modeldir.empty() && kv.second->modeldir != HelperDir(cat)) continue;
                listed.push_back(kv.second);
            }
        }
        std::sort(listed.begin(), listed.end(), [](const std::shared_ptr<RetrieveJob>& a, const std::shared_ptr<RetrieveJob>& b) {
            return RetrieveJobIsNewer(a->created_ms, a->id, b->created_ms, b->id);
        });
        for (const auto& j : listed) arr.push_back(RetrieveJobJson(*j));
        result.pushKV("jobs", arr);
        result.pushKV("job_count", static_cast<int>(arr.size()));
        result.pushKV("used_bytes", cat.UsedBytes());
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("next_actions", NextActionsArray({"getmodeltransfers", "getmodel FREE_ONLY"}));
        return true;
    }
    if (method == "createmodelrelease") {
        EnsureEconomy(cat);
        std::string uri;
        std::string secret_hex;
        int64_t refund_height = 0;
        UniValue options(UniValue::VOBJ);
        if (Arg(0).isObject()) {
            if (Arg(0).exists("uri")) uri = Arg(0)["uri"].get_str();
            if (Arg(0).exists("secret32_hex")) secret_hex = Arg(0)["secret32_hex"].get_str();
            else if (Arg(0).exists("secret")) secret_hex = Arg(0)["secret"].get_str();
            if (Arg(0).exists("refund_height")) refund_height = Arg(0)["refund_height"].getInt<int64_t>();
            options = Arg(0);
        } else {
            if (!Arg(0).isStr()) {
                err_code = "INVALID_PARAMETER";
                err = "model uri required";
                return false;
            }
            uri = Arg(0).get_str();
            if (params.isArray() && params.size() < 3) {
                err_code = "INVALID_PARAMETER";
                err = "createmodelrelease(uri, secret32_hex, refund_height)";
                return false;
            }
            secret_hex = Arg(1).get_str();
            refund_height = Arg(2).getInt<int64_t>();
            if (params.isArray() && params.size() > 4 && Arg(4).isObject()) options = Arg(4);
            else if (params.isArray() && params.size() > 3 && Arg(3).isObject()) options = Arg(3);
        }
        // refund_height is a CLTV block height and is stored as uint32. A value
        // outside uint32 would wrap to another height, and one from 500000000 on
        // is a Unix time, which the funding path refuses (transfer.cpp). Refuse
        // both here, before anything is imported or stored.
        if (refund_height < 0 || refund_height >= int64_t{500'000'000}) {
            err_code = "INVALID_PARAMETER";
            err = "refund_height must be a block height below 500000000";
            return false;
        }
        // Checked before the ciphertext below is imported, which a refused
        // campaign would leave behind.
        if (!ValidRefundWindow(1, 1, 1, static_cast<uint32_t>(refund_height)) && refund_height < 10) {
            err_code = "INVALID_PARAMETER";
            err = "refund_height too low";
            return false;
        }
        Resource r;
        if (!DecodeResource(uri, r, err) || r.kind != ResourceKind::MODEL) {
            err_code = "INVALID_PARAMETER";
            err = "model uri required";
            return false;
        }
        if (!RejectHash160Campaign(options, err)) {
            err_code = "INVALID_PARAMETER";
            return false;
        }
        const auto secret = TryParseHex<unsigned char>(secret_hex);
        if (!secret || secret->size() != 32) {
            err_code = "INVALID_PARAMETER";
            err = "secret must be 32 bytes hex (stored as SHA-256 only)";
            return false;
        }
        ReleaseCampaign c;
        unsigned char nonce[32];
        GetStrongRandBytes(Span<unsigned char>{nonce, 32});
        c.release_id = DomainHash("BTX/ReleaseCampaign/v1", Span<const unsigned char>{nonce, 32});
        c.model_id = r.digest;
        CatalogEntry local;
        if (cat.Find(r.digest, local)) c.artifact_id = local.artifact_id;
        c.ciphertext_artifact_id = c.artifact_id;
        if (cat.Find(r.digest, local) && !local.core.files.empty()) {
            // The campaign must name a ciphertext. The wrap covers one file,
            // and the wrapped object must still be readable at unlock, which
            // reads at most RELEASE_WRAP_MAX_BYTES. Anything else used to leave
            // the plaintext object named as the ciphertext, with no error.
            if (local.core.files.size() != 1) {
                err_code = "INVALID_PARAMETER";
                err = "a release can encrypt a single-file model only; this model has " +
                      std::to_string(local.core.files.size()) + " files";
                return false;
            }
            if (!ReleasePlaintextAllowed(local.core.files[0].size)) {
                err_code = "INVALID_PARAMETER";
                err = "a release can encrypt at most " + std::to_string(RELEASE_PLAINTEXT_MAX_BYTES) +
                      " bytes; this model has " + std::to_string(local.core.files[0].size);
                return false;
            }
            std::vector<unsigned char> plain;
            std::string rerr;
            if (!ReadCatalogBytes(cat, local, plain, rerr)) {
                err_code = "IO";
                err = "could not read the model to encrypt it" + (rerr.empty() ? std::string{} : ": " + rerr);
                return false;
            }
            if (LooksLikeReleaseEnvelope(Span<const unsigned char>{plain.data(), plain.size()}) &&
                ApprovedReleaseStorageSelected() && !LooksLikeBtxEnc3({plain.data(), plain.size()})) {
                err_code = "CRYPTO_PROFILE";
                err = "legacy encrypted artifacts require explicit authenticated conversion before a new approved release";
                return false;
            }
            if (!LooksLikeReleaseEnvelope(Span<const unsigned char>{plain.data(), plain.size()})) {
                std::vector<unsigned char> wrapped;
                if (WrapReleaseArtifact(Span<const unsigned char>{secret->data(), secret->size()},
                                 Span<const unsigned char>{plain.data(), plain.size()}, wrapped, rerr)) {
                    // A directory of its own per call: the two helper RPC workers
                    // can run createmodelrelease at once, and a shared file let
                    // one campaign import the other's ciphertext.
                    const fs::path tmp_dir = NewHelperTempDir(cat, "tmp-cipher-");
                    const fs::path tmp = tmp_dir / "tmp-cipher.btxenc";
                    bool wrote{false};
                    if (!tmp_dir.empty()) {
                        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
                        out.write(reinterpret_cast<const char*>(wrapped.data()), static_cast<std::streamsize>(wrapped.size()));
                        out.close();
                        wrote = !out.fail();
                    }
                    CatalogEntry enc;
                    const bool imported{wrote && cat.ImportPath(fs::PathToString(tmp), /*pin=*/false, enc, rerr)};
                    std::error_code remove_ec;
                    if (!tmp_dir.empty()) fs::remove_all(tmp_dir, remove_ec);
                    if (!imported) {
                        // The ciphertext was made but not stored: the campaign
                        // would name the plaintext object instead.
                        err_code = "INTERNAL";
                        err = "could not store the release ciphertext" + (rerr.empty() ? std::string{} : ": " + rerr);
                        return false;
                    }
                    c.ciphertext_artifact_id = enc.artifact_id.IsNull() ? enc.model_id : enc.artifact_id;
                } else {
                    err_code = "CRYPTO";
                    err = "could not encrypt the release" + (rerr.empty() ? std::string{} : ": " + rerr);
                    return false;
                }
            } else {
                c.ciphertext_artifact_id = local.artifact_id;
            }
        }
        c.key_hash = ReleaseHash(*secret);
        c.hashlock_algorithm = "SHA256";
        c.assurance = "KEY_RELEASE_ONLY";
        c.refund_height = static_cast<uint32_t>(refund_height);
        if (params.isArray() && params.size() > 3 && Arg(3).isNum()) c.target_atoms = Arg(3).getInt<int64_t>();
        else if (options.exists("target_atoms")) c.target_atoms = options["target_atoms"].getInt<int64_t>();
        c.campaign_created_at = ConnNowMs();
        {
            UniValue store;
            ReadJsonFile(HelperDir(cat) / "identities.json", store);
            if (store.exists("identities") && store["identities"].isArray() && !store["identities"].getValues().empty()) {
                const UniValue& idj = store["identities"].getValues().front();
                if (idj.exists("pubkey_hex") && idj.exists("id")) {
                    c.pubkey = ParseHex(idj["pubkey_hex"].get_str());
                    const std::string hexid = idj["id"].get_str();
                    std::vector<unsigned char> sk;
                    std::string serr;
                    if (LoadPublisherSecret(HelperDir(cat), hexid, sk) &&
                        SignReleaseCampaign(c, Span<const unsigned char>{sk.data(), sk.size()}, serr)) {
                        c.signed_ok = true;
                    }
                }
            }
        }
        {
            // Record the release as local BEFORE it exists anywhere else. If
            // the marker cannot be saved the release is refused: otherwise it
            // would be gated until the next restart and served after it. While
            // local_releases.json is damaged every campaign is gated anyway,
            // so the id is only kept in memory and the damaged file is left.
            std::lock_guard<std::recursive_mutex> lock(g_campaign_mu);
            g_local_releases.insert(c.release_id.Hex());
            if (!g_local_releases_untrusted && !SaveLocalReleases(HelperDir(cat))) {
                g_local_releases.erase(c.release_id.Hex());
                err_code = "INTERNAL";
                err = "cannot save local_releases.json; release not created";
                return false;
            }
        }
        std::string cerr;
        {
            std::lock_guard<std::recursive_mutex> lock(g_campaign_mu);
            if (!SaveCampaignsWith(cat, c, cerr)) {
                err_code = "INTERNAL";
                err = "cannot save campaigns.json; release not created";
                return false;
            }
            g_campaigns.Put(c, cerr);
        }
        {
            CatalogEntry plain;
            if (cat.Find(c.model_id, plain) && !PlaintextServeAllowed(cat, plain)) {
                std::string uerr;
                (void)cat.Seed(plain.model_id, false, uerr);
            }
        }
        g_feed.NoteCampaign(c, ConnNowMs());
        LiveObserveCampaign(c, FeedEventType::RELEASE_CAMPAIGN_CREATED);
        bool published_search = false;
        std::string search_record_id;
        std::string publish_error;
        const bool want_pub = !options.exists("publish_search_record") || options["publish_search_record"].get_bool();
        if (want_pub && (options.exists("searchable_metadata") || options.exists("display_name") || options.exists("short_description"))) {
            // Start from the signed catalog record when one exists, then overlay the
            // caller's name. An unsigned replacement is refused ("unsigned cannot
            // override signed"), which used to leave the file name on the card.
            ModelSearchRecord rec;
            bool had_prev = false;
            uint64_t prev_seq = 0;
            {
                std::lock_guard<std::mutex> lock(g_search_mu);
                if (const auto* prev = g_search_idx.Get(c.model_id)) {
                    rec = *prev;
                    had_prev = true;
                    prev_seq = prev->metadata_sequence;
                }
            }
            if (!had_prev) {
                CatalogEntry drafted;
                if (cat.Find(c.model_id, drafted)) rec = DraftSearchFromCatalog(drafted);
            }
            if (options.exists("searchable_metadata") && options["searchable_metadata"].isObject()) {
                ModelSearchRecord meta;
                std::string merr;
                if (SearchRecordFromJson(options["searchable_metadata"], meta, merr)) {
                    if (!meta.family.empty()) rec.family = meta.family;
                    if (!meta.architecture.empty()) rec.architecture = meta.architecture;
                    if (!meta.format.empty()) rec.format = meta.format;
                    if (!meta.quantization.empty()) rec.quantization = meta.quantization;
                    if (!meta.tags.empty()) rec.tags = meta.tags;
                    if (!meta.languages.empty()) rec.languages = meta.languages;
                    if (!meta.aliases.empty()) rec.aliases = meta.aliases;
                    if (!options.exists("display_name") && !meta.display_name.empty()) rec.display_name = meta.display_name;
                    if (!options.exists("short_description") && !meta.short_description.empty()) rec.short_description = meta.short_description;
                    if (rec.canonical_name.empty() && !meta.canonical_name.empty()) rec.canonical_name = meta.canonical_name;
                }
            }
            rec.model_id = c.model_id;
            if (rec.artifact_id.IsNull()) rec.artifact_id = c.artifact_id;
            rec.release_id = c.release_id.Hex();
            rec.release_state = "FUNDING";
            rec.release_target_atoms = c.target_atoms;
            rec.key_hash = c.key_hash;
            rec.refund_height = c.refund_height;
            rec.campaign_created_at = c.campaign_created_at;
            rec.ciphertext_artifact_id = c.ciphertext_artifact_id;
            rec.assurance = "KEY_RELEASE_ONLY";
            // Explicit display_name wins over the file name already on the record.
            if (options.exists("display_name") && options["display_name"].isStr() &&
                !options["display_name"].get_str().empty()) {
                rec.display_name = options["display_name"].get_str();
            }
            if (options.exists("short_description") && options["short_description"].isStr() &&
                !options["short_description"].get_str().empty()) {
                rec.short_description = options["short_description"].get_str();
            }
            if (rec.canonical_name.empty()) rec.canonical_name = rec.display_name;
            if (rec.published_at == 0) rec.published_at = c.campaign_created_at;
            {
                CatalogEntry sized;
                if (cat.Find(c.model_id, sized)) {
                    if (rec.artifact_id.IsNull()) rec.artifact_id = sized.artifact_id;
                    if (rec.size_bytes == 0) {
                        uint64_t bytes = 0;
                        for (const auto& f : sized.core.files) bytes += f.size;
                        rec.size_bytes = bytes;
                    }
                    if (rec.file_count == 0) rec.file_count = static_cast<int>(sized.core.files.size());
                }
            }
            rec.metadata_sequence = had_prev ? prev_seq + 1 : (rec.metadata_sequence == 0 ? 1 : rec.metadata_sequence);
            rec.sig.clear();
            rec.signed_ok = false;
            rec.tombstone = false;
            std::string serr;
            if (!SignSearchRecordWithDefaultIdentity(HelperDir(cat), rec, serr)) {
                publish_error = serr.empty() ? "could not sign search record" : serr;
            } else {
                MarkOwnSearchRecord(rec);
                std::lock_guard<std::mutex> lock(g_search_mu);
                std::string perr;
                if (!g_search_idx.Put(rec, ConnNowMs(), perr)) {
                    publish_error = perr;
                } else {
                    AfterIndexPut(rec, ConnNowMs());
                    published_search = true;
                    search_record_id = rec.model_id.Hex();
                }
            }
        }
        PersistEconomy(cat);
        result = CampaignToJson(c);
        result.pushKV("secret_retained", false);
        result.pushKV("search_record_id", search_record_id);
        result.pushKV("publish_state", published_search ? "published" : "local_campaign_only");
        if (!publish_error.empty()) result.pushKV("publish_error", publish_error);
        result.pushKV("lifecycle_state", "FUNDING");
        result.pushKV("automatic_spend_atoms", 0);
        return true;
    }
    if (method == "getmodelrelease") {
        EnsureEconomy(cat);
        result.pushKV("schema_version", ECONOMY_SCHEMA_VERSION);
        UniValue arr(UniValue::VARR);
        if (params.isArray() && params.size() > 0 && Arg(0).isStr() && !Arg(0).get_str().empty()) {
            Digest48 id;
            SearchHit h;
            const Digest48 user = ResolveUserId(Arg(0).get_str(), err);
            ReleaseCampaign camp;
            bool found{false};
            {
                std::lock_guard<std::recursive_mutex> lock(g_campaign_mu);
                const ReleaseCampaign* c = g_campaigns.GetByRelease(user);
                if (!c) c = g_campaigns.GetByModel(user);
                if (!c && Digest48::FromHex(Arg(0).get_str(), id, err)) c = g_campaigns.GetByRelease(id);
                if (c) {
                    camp = *c;
                    found = true;
                }
            }
            if (!found) {
                err_code = "NOT_FOUND";
                err = "unknown release";
                return false;
            }
            {
                std::lock_guard<std::mutex> lock(g_search_mu);
                if (const auto* rec = g_search_idx.Get(camp.model_id)) h.rec = *rec;
                else h.rec.model_id = camp.model_id;
            }
            auto e = ComposeEconomyEntry(h, &camp, ObservationFromHit(h, &camp, &cat, include_wallet_observation));
            UniValue one = CampaignToJson(camp);
            one.pushKV("lifecycle_state", ModelLifecycleName(e.lifecycle));
            one.pushKV("remaining_atoms", e.remaining_atoms);
            if (e.funded_percent_known) one.pushKV("funded_percent", MilliToDisplayPercent(e.funded_percent_milli));
            if (e.pledged_percent_known) one.pushKV("pledged_percent", MilliToDisplayPercent(e.pledged_percent_milli));
            one.pushKV("actions", EconomyActionsJson(e.actions));
            one.pushKV("ciphertext_available", e.ciphertext_available);
            arr.push_back(one);
        } else {
            const std::vector<ReleaseCampaign> camps = [&] {
                std::lock_guard<std::recursive_mutex> lock(g_campaign_mu);
                return g_campaigns.List();
            }();
            for (const auto& c : camps) arr.push_back(CampaignToJson(c));
        }
        result.pushKV("campaigns", arr);
        result.pushKV("automatic_spend_atoms", 0);
        return true;
    }
    if (method == "pledgemodelrelease") {
        EnsureEconomy(cat);
        Digest48 id;
        if (!Digest48::FromHex(Arg(0).get_str(), id, err)) {
            err_code = "INVALID_PARAMETER";
            return false;
        }
        const int64_t atoms = Arg(1).getInt<int64_t>();
        if (atoms < 0 || atoms > MAX_MONEY_ATOMS) {
            err_code = "INVALID_PARAMETER";
            err = "amount_atoms";
            return false;
        }
        std::lock_guard<std::recursive_mutex> camp_lock(g_campaign_mu);
        auto* c = const_cast<ReleaseCampaign*>(g_campaigns.GetByRelease(id));
        if (!c) {
            err_code = "NOT_FOUND";
            err = "unknown release";
            return false;
        }
        if (c->pledged_atoms > MAX_MONEY_ATOMS - atoms) {
            err_code = "INVALID_PARAMETER";
            err = "amount_atoms";
            return false;
        }
        ReleaseCampaign next = *c;
        next.pledged_atoms += atoms;
        if (!SaveCampaignsWith(cat, next, err)) {
            err_code = "INTERNAL";
            err = "cannot save campaigns.json; pledge not recorded";
            return false;
        }
        *c = next;
        result = CampaignToJson(*c);
        // btxd sends this write to the helper unscoped for every RPC user, also
        // one restricted to another wallet or to none (getrestrictedmodelview only
        // wraps reads). Leave out what the local wallet funding flow recorded, as
        // the restricted views do; the owner reads it with getmodelrelease.
        DropLocalFundingFields(result);
        g_feed.NoteFundingChanged(*c, ConnNowMs());
        LiveObserveCampaign(*c, FeedEventType::RELEASE_FUNDING_CHANGED);
        result.pushKV("note", "pledge is local accounting; send BTX with 0.34.6 HTLC separately. pledged is not funded.");
        result.pushKV("automatic_spend_atoms", 0);
        return true;
    }
    if (method == "claimmodelrelease" || method == "refundmodelrelease") {
        EnsureEconomy(cat);
        result.pushKV("schema_version", 2);
        result.pushKV("use", method == "claimmodelrelease" ? "buildhtlcclaim" : "buildhtlcrefund");
        result.pushKV("template", "htlc_sha256");
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("note", "Monetary claim/refund is buildmodelhtlcclaim / buildmodelhtlcrefund. This RPC updates model-plane unlock state only.");
        Digest48 id;
        if (params.isArray() && params.size() > 0 && Arg(0).isStr()) {
            id = ResolveUserId(Arg(0).get_str(), err);
            if (id.IsNull() && !Digest48::FromHex(Arg(0).get_str(), id, err)) {
                err_code = "INVALID_PARAMETER";
                return false;
            }
        }
        ReleaseCampaign camp;
        bool have_camp = false;
        {
            std::lock_guard<std::recursive_mutex> camp_lock(g_campaign_mu);
            const ReleaseCampaign* found = g_campaigns.GetByRelease(id);
            if (!found) found = g_campaigns.GetByModel(id);
            if (found) {
                camp = *found;
                have_camp = true;
            }
        }
        if (method == "claimmodelrelease" && params.isArray() && params.size() > 1 && Arg(1).isStr()) {
            const auto secret = TryParseHex<unsigned char>(Arg(1).get_str());
            if (!secret || secret->size() != 32) {
                err_code = "INVALID_PARAMETER";
                err = "secret must be 32 bytes hex";
                return false;
            }
            if (!have_camp) {
                err_code = "NOT_FOUND";
                err = "unknown release";
                return false;
            }
            if (ReleaseHash(Span<const unsigned char>{secret->data(), secret->size()}) != camp.key_hash) {
                err_code = "INVALID_PARAMETER";
                err = "secret does not match SHA-256 key_hash";
                return false;
            }
            {
                std::string admission_code;
                if (!LivePathAllowed(camp.model_id.Hex(), false, admission_code)) {
                    err_code = admission_code;
                    err = "admission denied";
                    return false;
                }
            }
            // Save the change before it is applied, as the other campaign RPCs
            // do (SaveCampaignsWith). A disclosure that only lived in memory was
            // gone after a restart: the campaign was FUNDING again, so funding it
            // was no longer refused and its unlocked plaintext was withheld.
            auto commit_unlock = [&](bool plaintext_verified, std::string& save_err) {
                std::lock_guard<std::recursive_mutex> camp_lock(g_campaign_mu);
                auto* live = const_cast<ReleaseCampaign*>(g_campaigns.GetByRelease(camp.release_id));
                if (!live) live = const_cast<ReleaseCampaign*>(g_campaigns.GetByModel(camp.model_id));
                if (!live) {
                    save_err = "the campaign is no longer held";
                    return false;
                }
                ReleaseCampaign next = *live;
                next.secret_disclosed = true;
                if (plaintext_verified) next.plaintext_verified = true;
                if (!SaveCampaignsWith(cat, next, save_err)) return false;
                *live = next;
                camp = *live;
                return true;
            };
            if (!camp.secret_disclosed) {
                std::string save_err;
                if (!commit_unlock(false, save_err)) {
                    err_code = "INTERNAL";
                    err = "cannot save campaigns.json; the release is not marked disclosed: " + save_err;
                    return false;
                }
            }
            ModelSearchRecord rec;
            {
                std::lock_guard<std::mutex> slock(g_search_mu);
                if (const auto* sr = g_search_idx.Get(camp.model_id)) rec = *sr;
            }
            rec.model_id = camp.model_id;
            rec.release_id = camp.release_id.Hex();
            rec.release_state = "SECRET_DISCLOSED";
            g_feed.NoteUnlock(camp.model_id, camp.release_id.Hex(), rec, ConnNowMs());
            {
                FeedEvent fe;
                fe.event_type = FeedEventType::MODEL_UNLOCKED;
                fe.model_id = camp.model_id;
                fe.release_id = camp.release_id.Hex();
                fe.rec = rec;
                LiveObserveFeed(fe);
            }
            CatalogEntry local;
            Digest48 cid = camp.ciphertext_artifact_id.IsNull() ? camp.artifact_id : camp.ciphertext_artifact_id;
            bool unlocked = false;
            // The secret is disclosed either way; these say why nothing was
            // unlocked here, which used to be silent.
            std::string unlock_error_code;
            std::string unlock_error;
            const auto with_detail = [](std::string msg, const std::string& detail) {
                return detail.empty() ? msg : msg + ": " + detail;
            };
            if (cid.IsNull()) {
                unlock_error_code = "NO_CIPHERTEXT";
                unlock_error = "the campaign names no ciphertext";
            } else if (cat.Find(cid, local) || cat.Find(camp.model_id, local)) {
                std::vector<unsigned char> wrapped;
                std::string uerr;
                const bool read{ReadCatalogBytes(cat, local, wrapped, uerr)};
                if (read && LooksLikeReleaseEnvelope(Span<const unsigned char>{wrapped.data(), wrapped.size()})) {
                    std::vector<unsigned char> plain;
                    if (UnwrapReleaseArtifact(Span<const unsigned char>{secret->data(), secret->size()},
                                       Span<const unsigned char>{wrapped.data(), wrapped.size()}, plain, uerr)) {
                        const fs::path tmp_dir = NewHelperTempDir(cat, "tmp-unlock-");
                        const fs::path tmp = tmp_dir / "tmp-unlock.safetensors";
                        bool wrote{false};
                        if (!tmp_dir.empty()) {
                            std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
                            out.write(reinterpret_cast<const char*>(plain.data()), static_cast<std::streamsize>(plain.size()));
                            out.close();
                            wrote = !out.fail();
                        }
                        CatalogEntry pub;
                        if (wrote && cat.ImportPath(fs::PathToString(tmp), /*pin=*/true, pub, uerr)) {
                            unlocked = true;
                            std::string save_err;
                            if (!commit_unlock(true, save_err)) {
                                unlock_error_code = "SAVE_FAILED";
                                unlock_error = with_detail("the plaintext is stored but campaigns.json was not saved", save_err);
                            }
                            DemandSeedIfDownloadable(cat, pub.model_id, err);
                            result.pushKV("plaintext_model_id", pub.model_id.Hex());
                            result.pushKV("plaintext_artifact_id", pub.artifact_id.Hex());
                        } else {
                            unlock_error_code = "IMPORT_FAILED";
                            unlock_error = with_detail("could not store the decrypted model", uerr);
                        }
                        std::error_code remove_ec;
                        if (!tmp_dir.empty()) fs::remove_all(tmp_dir, remove_ec);
                    } else {
                        unlock_error_code = "DECRYPT_FAILED";
                        unlock_error = with_detail("the secret does not decrypt the release ciphertext", uerr);
                    }
                } else if (read || local.model_id == camp.model_id) {
                    // A plaintext object: the model itself, or a campaign made
                    // before a ciphertext was required.
                    unlocked = true;
                    DemandSeedIfDownloadable(cat, local.model_id, err);
                } else {
                    unlock_error_code = "READ_FAILED";
                    unlock_error = with_detail("could not read the release ciphertext", uerr);
                }
            } else {
                unlock_error_code = "CIPHERTEXT_NOT_LOCAL";
                unlock_error = "the release ciphertext is not held here; fetch it and call claimmodelrelease again";
            }
            PersistEconomy(cat);
            result.pushKV("secret_disclosed", true);
            result.pushKV("secret_retained", false);
            result.pushKV("unlocked_locally", unlocked);
            if (!unlock_error_code.empty()) {
                result.pushKV("unlock_error_code", unlock_error_code);
                result.pushKV("unlock_error", unlock_error);
            }
            result.pushKV("plaintext_verified", camp.plaintext_verified);
            result.pushKV("lifecycle_state", camp.plaintext_verified ? "PUBLIC_RELEASED" : "SECRET_DISCLOSED");
            return true;
        }
        if (have_camp && method == "refundmodelrelease") {
            result.pushKV("release_id", camp.release_id.Hex());
            result.pushKV("refund_height", static_cast<int64_t>(camp.refund_height));
        }
        CatalogEntry e;
        if (!id.IsNull() && cat.Find(id, e)) {
            DemandSeedIfDownloadable(cat, e.model_id, err);
            result.pushKV("seeded", cat.Find(id, e) && e.seeded);
        }
        return true;
    }
    if (method == "resolveresource") {
        uint8_t kind = static_cast<uint8_t>(ResourceKind::MODEL);
        std::string digest;
        const UniValue& q = Arg(0);
        if (q.isObject()) {
            if (q.exists("kind") && !KindFromJson(q["kind"], kind, err)) {
                err_code = "INVALID_PARAMETER";
                return false;
            }
            if (q.exists("digest48") && q["digest48"].isStr()) digest = q["digest48"].get_str();
            else if (q.exists("id") && q["id"].isStr()) digest = q["id"].get_str();
            else if (q.exists("uri") && q["uri"].isStr()) {
                Resource parsed;
                if (DecodeResource(q["uri"].get_str(), parsed, err)) {
                    kind = static_cast<uint8_t>(parsed.kind);
                    digest = parsed.digest.Hex();
                } else {
                    err_code = "INVALID_PARAMETER";
                    return false;
                }
            }
        } else if (q.isStr()) {
            Resource parsed;
            if (DecodeResource(q.get_str(), parsed, err)) {
                kind = static_cast<uint8_t>(parsed.kind);
                digest = parsed.digest.Hex();
            } else {
                digest = q.get_str();
                err.clear();
            }
        }
        result = TypedResolveJson(cat, kind, digest);
        return true;
    }
    if (method == "exportmodelpath") {
        const Digest48 id = ResolveUserId(Arg(0).get_str(), err);
        CatalogEntry e;
        if (id.IsNull() || !cat.Find(id, e)) {
            err_code = "NOT_FOUND";
            return false;
        }
        if (e.incomplete) {
            err_code = "INCOMPLETE";
            err = "incomplete replica cannot be exported as a runtime root";
            return false;
        }
        {
            std::string admission_code;
            if (!LivePathAllowed(e.model_id.Hex(), false, admission_code)) {
                err_code = admission_code;
                err = "admission denied";
                return false;
            }
        }
        const fs::path checkout = cat.CheckoutDir(e.artifact_id);
        if (!cat.MaterializeCheckout(id, checkout, err)) {
            err_code = "IO";
            return false;
        }
        result.pushKV("schema_version", 2);
        result.pushKV("model_id", e.model_id.Hex());
        result.pushKV("artifact_id", e.artifact_id.Hex());
        result.pushKV("store_root", fs::PathToString(cat.Store().Root()));
        result.pushKV("source_path", e.source_path);
        result.pushKV("path", fs::PathToString(checkout));
        result.pushKV("usable_runtime_root", fs::PathToString(checkout));
        result.pushKV("materialized", true);
        result.pushKV("inference", false);
        result.pushKV("runtime_started", false);
        result.pushKV("runtime_exec", false);
        result.pushKV("device_loaded", false);
        UniValue files(UniValue::VARR);
        for (const auto& f : e.core.files) {
            UniValue one(UniValue::VOBJ);
            one.pushKV("path", f.path);
            one.pushKV("size", f.size);
            one.pushKV("sha384", f.sha384.Hex());
            files.push_back(one);
        }
        result.pushKV("files", files);
        result.pushKV("file_count", static_cast<int>(e.core.files.size()));
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("next_actions", NextActionsArray({"loadmodel", "openmodelshare"}));
        result.pushKV("note", "Verified local files rebuilt from pieces. This RPC never starts a runtime. Checkout hardlinks source files when they still match.");
        result.pushKV("execution_profile", static_cast<int>(e.core.execution_profile));
        return true;
    }
    if (method == "loadmodel") {
#ifdef BTX_MODEL_SECURITY_V2
        try {
            const auto security_root = security::ResolveSecurityDirectory(security::NativePath((HelperDir(cat) / "security").utf8string()));
            if (security::fs::exists(security_root / "root-pins.json")) {
                security::Database security_db(security_root);
                if (security_db.Meta("mesh_required", "0") == "1") {
                    err_code = "SEC_UNPROTECTED_RUNTIME_DENIED";
                    err = "Continuous protection requires a qualified mediated model runtime; legacy load/generate is not mediated";
                    return false;
                }
            }
        } catch (...) {
            err_code = "SEC_PROTECTION_STATE_UNAVAILABLE";
            err = "Unable to verify continuous model-runtime protection";
            return false;
        }
#endif
        const Digest48 id = ResolveUserId(Arg(0).get_str(), err);
        CatalogEntry e;
        if (id.IsNull() || !cat.Find(id, e)) {
            err_code = "NOT_FOUND";
            return false;
        }
        std::string admission_code;
        if (!LivePathAllowed(e.model_id.Hex(), false, admission_code)) {
            err_code = admission_code;
            err = "admission denied";
            return false;
        }
        if (e.incomplete) {
            err_code = "INCOMPLETE";
            err = "incomplete replica cannot be loaded";
            return false;
        }
        const ArtifactInUse in_use{cat, e.artifact_id};
        const fs::path checkout = cat.CheckoutDir(e.artifact_id);
        if (!cat.MaterializeCheckout(id, checkout, err)) {
            err_code = "IO";
            return false;
        }
        UniValue tensors(UniValue::VARR);
        uint64_t weight_bytes = 0;
        for (const auto& f : e.core.files) {
            const auto lower = ToLower(f.path);
            if (!lower.ends_with(".safetensors")) continue;
            const fs::path st = checkout / fs::PathFromString(f.path);
            std::string ierr;
            if (!InventorySafeTensorsFile(st, tensors, weight_bytes, ierr)) {
                err_code = "INVALID_MODEL";
                err = ierr;
                return false;
            }
        }
        result.pushKV("schema_version", 2);
        result.pushKV("model_id", e.model_id.Hex());
        result.pushKV("artifact_id", e.artifact_id.Hex());
        result.pushKV("path", fs::PathToString(checkout));
        result.pushKV("usable_runtime_root", fs::PathToString(checkout));
        result.pushKV("materialized", true);
        result.pushKV("tensors", tensors);
        result.pushKV("tensor_count", static_cast<int>(tensors.size()));
        result.pushKV("weight_bytes", weight_bytes);
        result.pushKV("inference", false);
        result.pushKV("remote_inference", false);
        result.pushKV("runtime_started", false);
        result.pushKV("runtime_exec", false);
        result.pushKV("device_loaded", false);
        result.pushKV("weights_resident", false);
        result.pushKV("smoke_passed", false);
        result.pushKV("execution_profile", static_cast<int>(e.core.execution_profile));
        result.pushKV("runtime_profile", "files-only");
        result.pushKV("automatic_spend_atoms", 0);
        const std::string rkey = e.artifact_id.Hex();
        {
            std::lock_guard<std::mutex> lock(g_resident_mu);
            auto it = g_resident.find(rkey);
            if (it != g_resident.end() && PidAlive(it->second.pid)) {
                result.pushKV("device_loaded", true);
                result.pushKV("runtime_started", true);
                result.pushKV("runtime_exec", true);
                result.pushKV("weights_resident", true);
                result.pushKV("loader_pid", static_cast<int64_t>(it->second.pid));
                result.pushKV("cuda", it->second.cuda);
                result.pushKV("bytes_on_device", it->second.bytes_on_device);
                result.pushKV("device_name", it->second.device_name);
                if (it->second.cuda.exists("smoke_passed")) {
                    result.pushKV("smoke_passed", it->second.cuda["smoke_passed"]);
                }
                result.pushKV("runtime_profile", "safetensors-cuda-resident");
                result.pushKV("already_resident", true);
                result.pushKV("next_actions", NextActionsArray({"unloadmodel"}));
                result.pushKV("note", "Weights remain on device until unloadmodel. No network inference server.");
                return true;
            }
        }
        const char* loader_env = std::getenv("BTX_MODEL_CUDA_LOADER");
        if (loader_env && loader_env[0] != '\0') {
            UniValue loaded;
            WorkerPid child = 0;
            if (!RunCudaLoader(fs::PathFromString(loader_env), checkout, loaded, err, &child)) {
                err_code = "HARDWARE_NOT_RUN";
                return false;
            }
            ResidentCuda rec;
            rec.pid = child;
            rec.cuda = loaded;
            if (loaded.exists("bytes_on_device")) rec.bytes_on_device = loaded["bytes_on_device"].getInt<uint64_t>();
            if (loaded.exists("device_name") && loaded["device_name"].isStr()) rec.device_name = loaded["device_name"].get_str();
            {
                std::lock_guard<std::mutex> lock(g_resident_mu);
                if (!StopResidentLocked(rkey)) cat.BeginTransfer(e.artifact_id);
                g_resident[rkey] = rec;
            }
            result.pushKV("device_loaded", true);
            result.pushKV("runtime_started", true);
            result.pushKV("runtime_exec", true);
            result.pushKV("weights_resident", true);
            result.pushKV("loader_pid", static_cast<int64_t>(child));
            result.pushKV("cuda", loaded);
            result.pushKV("bytes_on_device", rec.bytes_on_device);
            result.pushKV("device_name", rec.device_name);
            result.pushKV("runtime_profile", "safetensors-cuda-resident");
            if (loaded.exists("smoke_passed")) result.pushKV("smoke_passed", loaded["smoke_passed"]);
            else result.pushKV("smoke_passed", true);
            std::string infer_err;
            if (!MaybeRunInferCmd(checkout, result, infer_err)) {
                result.pushKV("infer_error", infer_err);
            } else if (result.exists("generated") && result["generated"].get_bool()) {
                result.pushKV("first_useful_result", true);
            }
            result.pushKV("next_actions", NextActionsArray({"unloadmodel"}));
            result.pushKV("note", "Weights stay on device until unloadmodel. CUDA smoke is a kernel on loaded tensors, not a network inference server. Granite hybrid is not GGUF; llama.cpp needs conversion.");
            return true;
        }
        result.pushKV("next_actions", NextActionsArray({"loadmodel", "openmodelshare"}));
        result.pushKV("note", "Weights are local files. Set BTX_MODEL_CUDA_LOADER to keep tensors resident on a GPU. This RPC never starts a network inference server.");
        return true;
    }
    if (method == "unloadmodel") {
        const Digest48 id = ResolveUserId(Arg(0).get_str(), err);
        CatalogEntry e;
        if (id.IsNull() || !cat.Find(id, e)) {
            err_code = "NOT_FOUND";
            return false;
        }
        StopResident(cat, e.artifact_id);
        result.pushKV("schema_version", 2);
        result.pushKV("model_id", e.model_id.Hex());
        result.pushKV("unloaded", true);
        result.pushKV("device_loaded", false);
        result.pushKV("weights_resident", false);
        result.pushKV("runtime_started", false);
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("next_actions", NextActionsArray({"loadmodel"}));
        result.pushKV("note", "Stopped the helper-spawned CUDA loader only.");
        return true;
    }
    if (method == "getmodelhostprofile") {
        const HostGenerateProfile host = ProbeHostGenerateProfile();
        result = HostGenerateProfileJson(host);
        result.pushKV("automatic_spend_atoms", 0);
        result.pushKV("next_actions", NextActionsArray({"generatemodel", "loadmodel"}));
        return true;
    }
    if (method == "generatemodel") {
#ifdef BTX_MODEL_SECURITY_V2
        try {
            const auto security_root = security::ResolveSecurityDirectory(security::NativePath((HelperDir(cat) / "security").utf8string()));
            if (security::fs::exists(security_root / "root-pins.json")) {
                security::Database security_db(security_root);
                if (security_db.Meta("mesh_required", "0") == "1") {
                    err_code = "SEC_UNPROTECTED_RUNTIME_DENIED";
                    err = "Continuous protection requires a qualified mediated model runtime; legacy load/generate is not mediated";
                    return false;
                }
            }
        } catch (...) {
            err_code = "SEC_PROTECTION_STATE_UNAVAILABLE";
            err = "Unable to verify continuous model-runtime protection";
            return false;
        }
#endif
        const Digest48 id = ResolveUserId(Arg(0).get_str(), err);
        CatalogEntry e;
        if (id.IsNull() || !cat.Find(id, e)) {
            err_code = "NOT_FOUND";
            return false;
        }
        std::string admission_code;
        if (!LivePathAllowed(e.model_id.Hex(), true, admission_code)) {
            err_code = admission_code;
            err = "admission denied";
            return false;
        }
        if (e.incomplete) {
            err_code = "INCOMPLETE";
            err = "incomplete replica cannot generate; getmodel FREE_ONLY first";
            return false;
        }
        std::string prompt;
        int max_new = 32;
        if (Arg(1).isStr()) {
            prompt = Arg(1).get_str();
        } else if (Arg(1).isObject()) {
            if (Arg(1).exists("prompt") && Arg(1)["prompt"].isStr()) prompt = Arg(1)["prompt"].get_str();
            if (Arg(1).exists("max_new_tokens")) {
                max_new = Arg(1)["max_new_tokens"].getInt<int>();
            }
        }
        if (prompt.empty()) {
            err_code = "INVALID_PARAMETER";
            err = "prompt required";
            return false;
        }
        if (prompt.size() > 64 * 1024) {
            err_code = "INVALID_PARAMETER";
            err = "prompt too large";
            return false;
        }
        if (max_new < 1) max_new = 1;
        if (max_new > 512) max_new = 512;
        const ArtifactInUse in_use{cat, e.artifact_id};
        const fs::path checkout = cat.CheckoutDir(e.artifact_id);
        if (!cat.MaterializeCheckout(id, checkout, err)) {
            err_code = "IO";
            return false;
        }
        const HostGenerateProfile host = ProbeHostGenerateProfile();
        const ArtifactGenerateView art = InspectCheckoutForGenerate(checkout);
        std::string reason;
        if (!ArtifactCompatibleWithHost(art, host, reason)) {
            err_code = "INCOMPATIBLE_HOST_PROFILE";
            err = reason;
            result.pushKV("compatible", false);
            result.pushKV("reason", reason);
            result.pushKV("architecture", art.architecture);
            result.pushKV("format", art.format == GenerateFormat::Gguf ? "gguf" :
                                    art.format == GenerateFormat::SafeTensors ? "safetensors" :
                                    art.format == GenerateFormat::Exl3 ? "exl3" :
                                    art.format == GenerateFormat::Unsafe ? "unsafe" : "none");
            result.pushKV("host", HostGenerateProfileJson(host));
            result.pushKV("generated", false);
            result.pushKV("remote_inference", false);
            result.pushKV("automatic_spend_atoms", 0);
            result.pushKV("execution_profile", static_cast<int>(e.core.execution_profile));
            result.pushKV("next_actions", NextActionsArray({"getmodelhostprofile"}));
            return false;
        }
        StopResident(cat, e.artifact_id);
        UniValue gen;
        const std::string adapter = PickGenerateAdapter(art, host);
        if (!adapter.empty()) {
            if (!RunGenerateAdapter(fs::PathFromString(adapter), checkout, prompt, max_new,
                                    art.format == GenerateFormat::SafeTensors, gen, err)) {
                err_code = "NOT_RUN";
                return false;
            }
        } else if (art.format == GenerateFormat::Gguf && host.llama_cli) {
            if (!RunLlamaGenerate(fs::PathFromString(host.llama_cli_path),
                                  fs::PathFromString(art.weights_path), prompt, max_new, gen, err)) {
                err_code = "NOT_RUN";
                return false;
            }
        } else {
            err_code = "NOT_RUN";
            err = "no generate adapter";
            return false;
        }
        result.pushKV("schema_version", 2);
        result.pushKV("model_id", e.model_id.Hex());
        result.pushKV("artifact_id", e.artifact_id.Hex());
        result.pushKV("path", fs::PathToString(checkout));
        result.pushKV("compatible", true);
        result.pushKV("generated", true);
        result.pushKV("local_generate", true);
        result.pushKV("inference", false);
        result.pushKV("remote_inference", false);
        result.pushKV("network_server", false);
        result.pushKV("architecture", art.architecture);
        result.pushKV("execution_profile", static_cast<int>(e.core.execution_profile));
        result.pushKV("automatic_spend_atoms", 0);
        if (gen.exists("text") && gen["text"].isStr()) result.pushKV("text", gen["text"].get_str());
        if (gen.exists("backend") && gen["backend"].isStr()) result.pushKV("backend", gen["backend"].get_str());
        result.pushKV("adapter", gen);
        result.pushKV("next_actions", NextActionsArray({"generatemodel", "unloadmodel"}));
        result.pushKV("note", "Local one-shot generate. Not a network inference server. CUDA smoke is not this RPC.");
        return true;
    }
    if (method == "getmodelpolicy" || method == "setmodelpolicy") {
        std::lock_guard<std::mutex> store_lock(g_helper_store_mu);
        PreservationPolicy live = cat.Policy();
        if (method == "setmodelpolicy") {
            UniValue patch = Arg(0);
            if (!patch.isObject()) {
                err_code = "INVALID_PARAMETER";
                err = "policy object required";
                return false;
            }
            if (patch.exists("automatic_spend_atoms") && patch["automatic_spend_atoms"].getInt<int64_t>() != 0) {
                err_code = "INVALID_PARAMETER";
                err = "automatic spend remains 0; use EXPLICIT_PAID getmodel for a quote";
                return false;
            }
            if (patch.exists("auto_pay") && patch["auto_pay"].get_bool()) {
                err_code = "INVALID_PARAMETER";
                err = "auto_pay is refused; automatic spend is 0";
                return false;
            }
            if (!PolicyFromJson(patch, live, err)) {
                err_code = "INVALID_PARAMETER";
                return false;
            }
            const uint64_t hard = cat.QuotaBytes();
            if (live.storage_quota_bytes == 0 || live.storage_quota_bytes > hard) {
                live.storage_quota_bytes = hard;
            }
            const UniValue dumped = PolicyToJson(live);
            if (!WriteJsonFile(HelperDir(cat) / "policy.json", dumped, err)) {
                err_code = "IO";
                return false;
            }
            cat.SetPolicy(live);
            g_runtime.follow_peers = live.follow_configured_peers;
            g_runtime.preserve_rare = live.preserve_rare;
        }
        result = PolicyToJson(cat.Policy());
        result.pushKV("auto_pay", false);
        return true;
    }
    if (method == "listmodelidentities" || method == "createmodelidentity") {
        std::lock_guard<std::mutex> store_lock(g_helper_store_mu);
        UniValue store;
        if (JsonStoreUnreadable(HelperDir(cat) / "identities.json", store) && method == "createmodelidentity") {
            err_code = "IO";
            err = "identities.json cannot be read; it is kept and not replaced";
            return false;
        }
        UniValue arr = store.exists("identities") ? store["identities"] : UniValue(UniValue::VARR);
        if (method == "createmodelidentity") {
            // identities.json is written again whole with each new identity and
            // returned by listmodelidentities: a label has a size bound.
            constexpr size_t MODEL_IDENTITY_LABEL_MAX{256};
            if (Arg(0).isStr() && Arg(0).get_str().size() > MODEL_IDENTITY_LABEL_MAX) {
                err_code = "INVALID_PARAMETER";
                err = "label too long";
                return false;
            }
            std::vector<unsigned char> pk, sk;
            if (!GenerateMlDsa44(pk, sk, err)) {
                err_code = "CRYPTO";
                return false;
            }
            UniValue id(UniValue::VOBJ);
            id.pushKV("id", PublisherId(pk).Hex());
            id.pushKV("label", Arg(0).isStr() ? Arg(0).get_str() : "");
            id.pushKV("pubkey_hex", HexStr(pk));
            id.pushKV("class", "RESEARCH_PUBLISHER");
            id.pushKV("trusted", false);
            arr.push_back(id);
            store.pushKV("identities", arr);
            // Write the secret key first: an identity listed without a whole
            // key file could never sign.
            const fs::path skpath = PublisherSecretPath(HelperDir(cat), PublisherId(pk).Hex());
            if (!WritePublisherSecret(skpath, sk, err)) {
                err_code = "IO";
                return false;
            }
            if (!WriteJsonFile(HelperDir(cat) / "identities.json", store, err)) {
                std::error_code rm_ec;
                fs::remove(skpath, rm_ec);
                err_code = "IO";
                return false;
            }
            result = id;
            result.pushKV("schema_version", 2);
            result.pushKV("secret_path", fs::PathToString(skpath));
            result.pushKV("wallet_backed", false);
            result.pushKV("contains_wallet_material", false);
            result.pushKV("note", "identity-only; never a wallet key");
            return true;
        }
        result.pushKV("schema_version", 2);
        result.pushKV("identities", arr);
        return true;
    }
    if (method == "getmodelreciprocity") {
        ReciprocityLedger led;
        UniValue snap;
        UniValue raw;
        ReadJsonFile(HelperDir(cat) / "reciprocity.json", raw);
        if (raw.isObject()) led.Load(raw, err);
        result = led.Snapshot();
        result.pushKV("schema_version", 2);
        result.pushKV("note", "local observations only; not money and not consensus");
        return true;
    }
    if (method == "exportmodelcontacts" || method == "exportmodelpeers") {
        result.pushKV("schema_version", 2);
        UniValue arr(UniValue::VARR);
        for (const auto& p : cat.Peers()) arr.push_back(p);
        result.pushKV("peers", arr);
        result.pushKV("note", "public endpoints only; no secret keys");
        return true;
    }
    if (method == "importmodelcontacts" || method == "importmodelpeers" || method == "importmodeltrust") {
        if (!Arg(0).isArray() && !Arg(0).isStr()) {
            err_code = "INVALID_PARAMETER";
            err = "peer list required";
            return false;
        }
        if (Arg(0).isStr()) cat.AddPeer(Arg(0).get_str());
        else {
            for (const auto& p : Arg(0).getValues()) {
                if (p.isStr()) cat.AddPeer(p.get_str());
            }
        }
        result.pushKV("schema_version", 2);
        result.pushKV("peers", static_cast<int>(cat.Peers().size()));
        return true;
    }
    if (method == "listmodelrules" || method == "setmodelrule" || method == "removemodelrule") {
        std::lock_guard<std::mutex> store_lock(g_helper_store_mu);
        UniValue rules;
        if (JsonStoreUnreadable(HelperDir(cat) / "acl.json", rules) && method != "listmodelrules") {
            err_code = "IO";
            err = "acl.json cannot be read; it is kept and not replaced";
            return false;
        }
        if (!rules.isObject()) rules = UniValue(UniValue::VOBJ);
        if (method == "setmodelrule") {
            if (!Arg(0).isObject()) {
                err_code = "INVALID_PARAMETER";
                err = "rule object required";
                return false;
            }
            // Every rule call reads acl.json and writes it again whole, and
            // returns all of it: the same rule is kept once, and the rules are
            // bounded in number and size.
            constexpr size_t MODEL_RULES_MAX{256};
            constexpr size_t MODEL_RULE_BYTES_MAX{16384};
            const std::string rule_text = Arg(0).write();
            if (rule_text.size() > MODEL_RULE_BYTES_MAX) {
                err_code = "INVALID_PARAMETER";
                err = "rule too large";
                return false;
            }
            UniValue arr = rules.exists("rules") ? rules["rules"] : UniValue(UniValue::VARR);
            bool have = false;
            for (const auto& r : arr.getValues()) have = have || r.write() == rule_text;
            if (!have && arr.size() >= MODEL_RULES_MAX) {
                err_code = "REJECTED";
                err = "too many rules; remove one with removemodelrule";
                return false;
            }
            if (!have) arr.push_back(Arg(0));
            rules.pushKV("rules", arr);
            if (!WriteJsonFile(HelperDir(cat) / "acl.json", rules, err)) {
                err_code = "IO";
                return false;
            }
        } else if (method == "removemodelrule" && Arg(0).isNum()) {
            UniValue arr(UniValue::VARR);
            const int idx = Arg(0).getInt<int>();
            int i = 0;
            for (const auto& r : rules["rules"].getValues()) {
                if (i++ != idx) arr.push_back(r);
            }
            rules.pushKV("rules", arr);
            if (!WriteJsonFile(HelperDir(cat) / "acl.json", rules, err)) {
                err_code = "IO";
                return false;
            }
        }
        result = rules;
        result.pushKV("schema_version", 2);
        result.pushKV("affects_banman", false);
        result.pushKV("enforced", false);
        result.pushKV("note", "acl.json is not consulted; pin safety publishers or reportmodelmalicious");
        return true;
    }
    if (method == "joinmodelcircle" || method == "leavemodelcircle" || method == "subscribemodelcollection" ||
        method == "subscribemodelpolicy" || method == "unsubscribemodelcollection" || method == "unsubscribemodelpolicy") {
        std::lock_guard<std::mutex> store_lock(g_helper_store_mu);
        UniValue store;
        if (JsonStoreUnreadable(HelperDir(cat) / "community.json", store)) {
            err_code = "IO";
            err = "community.json cannot be read; it is kept and not replaced";
            return false;
        }
        const std::string key = (method.find("circle") != std::string::npos) ? "circles" : "subscriptions";
        UniValue arr = store.exists(key) ? store[key] : UniValue(UniValue::VARR);
        // Each of these calls reads community.json and writes it again whole,
        // and the preservation tick reads it: an id has a size bound, and a
        // list keeps an id once and at most COMMUNITY_IDS_MAX of them. A longer
        // id that an older version kept can still be left.
        constexpr size_t COMMUNITY_ID_MAX{256};
        constexpr size_t COMMUNITY_IDS_MAX{256};
        if (Arg(0).isStr() && Arg(0).get_str().size() > COMMUNITY_ID_MAX) {
            bool kept = false;
            for (const auto& x : arr.getValues()) kept = kept || (x.isStr() && x.get_str() == Arg(0).get_str());
            if (!kept || (method.rfind("leave", 0) != 0 && method.rfind("unsub", 0) != 0)) {
                err_code = "INVALID_PARAMETER";
                err = "id too long";
                return false;
            }
        }
        if (method.rfind("leave", 0) == 0 || method.rfind("unsub", 0) == 0) {
            UniValue keep(UniValue::VARR);
            const std::string id = Arg(0).get_str();
            for (const auto& x : arr.getValues()) {
                if (!x.isStr() || x.get_str() != id) keep.push_back(x);
            }
            arr = keep;
            RememberStoppedPreservation(store, id);
        } else if (Arg(0).isStr()) {
            bool have = false;
            for (const auto& x : arr.getValues()) have = have || (x.isStr() && x.get_str() == Arg(0).get_str());
            if (!have && arr.size() >= COMMUNITY_IDS_MAX) {
                err_code = "REJECTED";
                err = "too many circles or subscriptions; leave or unsubscribe one first";
                return false;
            }
            if (!have) arr.push_back(Arg(0).get_str());
            uint8_t kind = RECORD_PRESERVATION_CIRCLE;
            if (method.find("collection") != std::string::npos) kind = RECORD_COLLECTION;
            else if (method.find("policy") != std::string::npos) kind = RECORD_POLICY_BUNDLE;
            Digest48 mid = CommunityLocalId(Arg(0).get_str());
            std::string hex = mid.Hex();
            UniValue extra(UniValue::VOBJ);
            int64_t ttl = 0;
            if (kind == RECORD_COLLECTION) {
                extra.pushKV("title", "collection");
                extra.pushKV("description", "local");
                UniValue entries(UniValue::VARR);
                UniValue e(UniValue::VOBJ);
                e.pushKV("model_id", hex);
                e.pushKV("priority", 1);
                e.pushKV("retention_days", 7);
                entries.push_back(e);
                extra.pushKV("entries", entries);
            } else if (kind == RECORD_POLICY_BUNDLE) {
                extra.pushKV("title", "policy");
                UniValue recs(UniValue::VARR);
                UniValue rec(UniValue::VOBJ);
                rec.pushKV("target_kind", 0);
                rec.pushKV("target_id", hex);
                rec.pushKV("action", 3);
                rec.pushKV("ttl_seconds", DAY_SECONDS);
                rec.pushKV("reason", "preview");
                recs.push_back(rec);
                extra.pushKV("recommendations", recs);
                ttl = DAY_SECONDS;
            } else {
                extra.pushKV("title", "circle");
                extra.pushKV("description", "local");
                extra.pushKV("collection_id", hex);
                extra.pushKV("target_observed_groups", 2);
                extra.pushKV("suggested_storage_bytes", 0);
                extra.pushKV("suggested_lease_seconds", 300);
            }
            SignedRecordHint h;
            if (!IssueAndStoreRecord(cat, kind, extra, ttl, h, err)) {
                err_code = "RECORD";
                return false;
            }
            result.pushKV("signed_record_id", h.record_id.Hex());
            result.pushKV("kind", kind);
            result.pushKV("recorded", true);
        }
        store.pushKV(key, arr);
        if (!WriteJsonFile(HelperDir(cat) / "community.json", store, err)) {
            err_code = "IO";
            return false;
        }
        result.pushKV("schema_version", 2);
        result.pushKV("on_chain_membership", false);
        result.pushKV("automatic_preservation", method.rfind("unsub", 0) != 0 && method.rfind("leave", 0) != 0);
        if (method.find("collection") != std::string::npos || method.find("policy") != std::string::npos) {
            uint64_t est_disk = 0;
            if (result.exists("kind") && result["kind"].getInt<int>() == RECORD_COLLECTION) {
                UniValue listed;
                cat.List(listed);
                if (listed.exists("models")) {
                    for (const auto& m : listed["models"].getValues()) {
                        if (m.exists("bytes")) est_disk += m["bytes"].getInt<uint64_t>();
                    }
                }
            }
            result.pushKV("impact", CollectionFollowImpactPreview(cat.QuotaBytes(), cat.UsedBytes(), est_disk, /*egress=*/0));
        }
        if (store.exists("circles")) result.pushKV("circles", store["circles"]);
        if (store.exists("subscriptions")) result.pushKV("subscriptions", store["subscriptions"]);
        return true;
    }
    if (method == "delegatemodelservice" || method == "revokemodelservice") {
        UniValue extra(UniValue::VOBJ);
        uint8_t kind = RECORD_SERVICE_DELEGATION;
        int64_t ttl = 7 * DAY_SECONDS;
        if (method == "revokemodelservice") {
            kind = RECORD_REVOCATION;
            ttl = 0;
            extra.pushKV("target_kind", 1);
            Digest48 tid;
            const UniValue& body = Arg(0);
            std::string hex;
            if (body.isStr()) {
                hex = body.get_str();
            } else if (body.isObject()) {
                if (body.exists("target_id") && body["target_id"].isStr()) hex = body["target_id"].get_str();
                else if (body.exists("delegation_id") && body["delegation_id"].isStr()) {
                    hex = body["delegation_id"].get_str();
                } else if (body.exists("record_id") && body["record_id"].isStr()) hex = body["record_id"].get_str();
            }
            if (!hex.empty() && Digest48::FromHex(hex, tid, err)) extra.pushKV("target_id", tid.Hex());
            else extra.pushKV("target_id", std::string(96, '0'));
            extra.pushKV("reason_code", 1);
            if (body.isObject() && body.exists("reason_code") && body["reason_code"].isNum()) {
                extra.pushKV("reason_code", body["reason_code"].getInt<int>());
            }
        } else {
            std::vector<unsigned char> pk, sk;
            Digest48 sid;
            if (!LoadOrCreateResearchIdentity(HelperDir(cat), pk, sk, sid, err)) {
                err_code = "CRYPTO";
                return false;
            }
            const UniValue& body = Arg(0);
            std::string dhex = HexStr(pk);
            uint32_t scopes = DELEGATE_ANNOUNCE | DELEGATE_SERVE;
            bool all_models = true;
            UniValue model_scope(UniValue::VARR);
            if (body.isObject()) {
                if (body.exists("delegate_pubkey") && body["delegate_pubkey"].isStr()) {
                    dhex = body["delegate_pubkey"].get_str();
                } else if (body.exists("service_pubkey") && body["service_pubkey"].isStr()) {
                    dhex = body["service_pubkey"].get_str();
                }
                if (body.exists("scopes") && body["scopes"].isNum()) {
                    const int64_t scopes64 = body["scopes"].getInt<int64_t>();
                    if (scopes64 < 0 || scopes64 > static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
                        err_code = "INVALID_PARAMETER";
                        err = "scopes out of range";
                        return false;
                    }
                    scopes = static_cast<uint32_t>(scopes64);
                }
                if (body.exists("ttl") && body["ttl"].isNum()) {
                    ttl = body["ttl"].getInt<int64_t>();
                } else if (body.exists("expiry") && body["expiry"].isNum()) {
                    const int64_t exp = body["expiry"].getInt<int64_t>();
                    const int64_t now = static_cast<int64_t>(std::time(nullptr));
                    ttl = exp > now ? exp - now : 0;
                }
                if (body.exists("all_models") && body["all_models"].isBool()) {
                    all_models = body["all_models"].get_bool();
                }
                if (body.exists("model_scope") && body["model_scope"].isArray()) {
                    model_scope = body["model_scope"];
                    all_models = false;
                }
            } else if (body.isStr() && body.get_str().size() == MLDSA44_PK * 2) {
                dhex = body.get_str();
            }
            if ((scopes & ~DELEGATE_KNOWN_MASK) != 0) {
                err_code = "INVALID_PARAMETER";
                err = "delegation cannot authorize money, root actions, or unknown scopes";
                return false;
            }
            if (ttl <= 0 || ttl > MAX_DELEGATION_SECONDS) ttl = MAX_DELEGATION_SECONDS;
            extra.pushKV("delegate_pubkey", dhex);
            extra.pushKV("scopes", static_cast<int>(scopes));
            extra.pushKV("all_models", all_models);
            extra.pushKV("model_scope", model_scope);
        }
        SignedRecordHint h;
        if (!IssueAndStoreRecord(cat, kind, extra, ttl, h, err)) {
            err_code = "RECORD";
            return false;
        }
        result.pushKV("schema_version", 2);
        result.pushKV("recorded", true);
        result.pushKV("record_id", h.record_id.Hex());
        if (method == "revokemodelservice" && extra.exists("target_id")) {
            result.pushKV("target_id", extra["target_id"]);
        }
        result.pushKV("note", "typed root-authorized operation; never a money signature");
        return true;
    }
    if (method == "preparemodelfunding" || method == "signmodelfunding" || method == "submitmodelfunding" ||
        method == "exportmodelrecovery" || method == "buildmodelhtlcclaim" || method == "buildmodelhtlcrefund" ||
        method == "preparefundmodelrelease") {
        if (method == "preparefundmodelrelease") {
            EnsureEconomy(cat);
            UniValue opts = Arg(1).isObject() ? Arg(1) : UniValue(UniValue::VOBJ);
            if (params.isArray() && params.size() > 2 && Arg(2).isObject()) opts = Arg(2);
            if (params.isArray() && params.size() > 1 && Arg(1).isNum()) {
                opts.pushKV("amount_atoms", Arg(1).getInt<int64_t>());
            }
            opts.pushKV("automatic_spend_atoms", 0);
            opts.pushKV("auto_pay", false);
            const std::string rid = Arg(0).get_str();
            Digest48 id;
            const Digest48 model_id = IdFromUser(rid, err);
            ReleaseCampaign camp;
            bool have_camp = false;
            {
                std::lock_guard<std::recursive_mutex> camp_lock(g_campaign_mu);
                const ReleaseCampaign* c = nullptr;
                if (Digest48::FromHex(rid, id, err)) c = g_campaigns.GetByRelease(id);
                if (!c) c = g_campaigns.GetByModel(model_id);
                if (c) {
                    camp = *c;
                    have_camp = true;
                }
            }
            if (have_camp) {
                opts.pushKV("release_id", camp.release_id.Hex());
                opts.pushKV("key_hash", camp.key_hash.Hex());
                opts.pushKV("refund_height", static_cast<int64_t>(camp.refund_height));
                opts.pushKV("hashlock_algorithm", "SHA256");
                opts.pushKV("assurance", "KEY_RELEASE_ONLY");
            }
            UniValue wrapped(UniValue::VARR);
            wrapped.push_back(opts);
            const bool ok = DispatchFundingRpc(cat, "preparemodelfunding", wrapped, result, err_code, err);
            if (ok) {
                result.pushKV("automatic_spend_atoms", 0);
                result.pushKV("wallet_authorization_required", true);
                result.pushKV("silently_spend", false);
            }
            return ok;
        }
        return DispatchFundingRpc(cat, method, params, result, err_code, err);
    }
    if (method == "getmodeleconomyentry" || method == "getmodelreleaseeconomics" || method == "getmodelfeed" ||
        method == "getreleasefeed" || method == "getmodelfeedstatus" || method == "getmodelfeedsequence" ||
        method == "getfundablemodels" || method == "getrecentlyunlockedmodels" || method == "cacheencryptedmodel" ||
        method == "ingestchainfundingobservation" || method == "setreleaseoutputscript" ||
        method == "recordmodelfundingoutpoint") {
        EnsureSearchBound();
        EnsureEconomy(cat);
        std::unique_lock<std::mutex> lock(g_search_mu);
        IngestCatalogIntoSearch(cat);
        for (const auto& rec : g_search_idx.All()) AfterIndexPut(rec, ConnNowMs(), /*new_observation=*/false);
        auto decorate = [&](SearchHit h) {
            h.health = ObservedHealth(cat, h.rec.model_id, CurrentProviderObservations(cat, h.rec.model_id));
            CatalogEntry e;
            if (cat.Find(h.rec.model_id, e)) {
                h.local.known = true;
                h.local.seeded = e.seeded;
                h.local.pinned = e.pinned;
                h.local.partial = e.incomplete;
                h.local.downloaded = e.bytes_verified;
            }
            return EconomyForHit(h, &cat, include_wallet_observation);
        };
        if (method == "setreleaseoutputscript") {
            if (!Arg(0).isObject() || !Arg(0).exists("release_id") || !Arg(0)["release_id"].isStr()) {
                err_code = "INVALID_PARAMETER";
                err = "release_id required";
                return false;
            }
            const std::string rid = Arg(0)["release_id"].get_str();
            Digest48 id;
            if (!Digest48::FromHex(rid, id, err)) {
                err_code = "INVALID_PARAMETER";
                return false;
            }
            std::string output_script;
            {
                // g_search_mu is already held. Campaign lock is taken second.
                std::lock_guard<std::recursive_mutex> camp_lock(g_campaign_mu);
                auto* c = const_cast<ReleaseCampaign*>(g_campaigns.GetByRelease(id));
                if (!c) {
                    err_code = "NOT_FOUND";
                    err = "unknown release";
                    return false;
                }
                ReleaseCampaign next = *c;
                if (Arg(0).exists("output_script") && Arg(0)["output_script"].isStr()) {
                    next.output_script_hex = ToLower(Arg(0)["output_script"].get_str());
                }
                if (!SaveCampaignsWith(cat, next, err)) {
                    err_code = "INTERNAL";
                    err = "cannot save campaigns.json; output script not set";
                    return false;
                }
                *c = next;
                output_script = c->output_script_hex;
            }
            result.pushKV("accepted", true);
            result.pushKV("release_id", rid);
            result.pushKV("output_script", output_script);
            return true;
        }
        if (method == "recordmodelfundingoutpoint") {
            if (!Arg(0).isObject()) {
                err_code = "INVALID_PARAMETER";
                err = "funding outpoint object";
                return false;
            }
            const UniValue& o = Arg(0);
            if (!o.exists("txid") || !o["txid"].isStr() || !o.exists("vout") || !o["vout"].isNum()) {
                err_code = "INVALID_PARAMETER";
                err = "txid and vout required";
                return false;
            }
            const std::string txid = ToLower(o["txid"].get_str());
            const int64_t vout64 = o["vout"].getInt<int64_t>();
            if (txid.size() != 64 || vout64 < 0 || vout64 > static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
                err_code = "INVALID_PARAMETER";
                err = "txid or vout";
                return false;
            }
            std::string release_id;
            std::string key_hash;
            if (o.exists("release_id") && o["release_id"].isStr()) release_id = ToLower(o["release_id"].get_str());
            if (o.exists("key_hash") && o["key_hash"].isStr()) key_hash = ToLower(o["key_hash"].get_str());
            std::string script;
            if (o.exists("output_script") && o["output_script"].isStr()) script = ToLower(o["output_script"].get_str());
            int64_t amount = 0;
            if (o.exists("amount_atoms") && o["amount_atoms"].isNum()) amount = o["amount_atoms"].getInt<int64_t>();
            std::lock_guard<std::recursive_mutex> camp_lock(g_campaign_mu);
            ReleaseCampaign* live = nullptr;
            if (!release_id.empty()) {
                Digest48 id;
                std::string derr;
                if (Digest48::FromHex(release_id, id, derr)) {
                    live = const_cast<ReleaseCampaign*>(g_campaigns.GetByRelease(id));
                }
            }
            if (!live && key_hash.size() == 64) {
                for (const auto& camp : g_campaigns.List()) {
                    if (ToLower(camp.key_hash.Hex()) == key_hash) {
                        live = const_cast<ReleaseCampaign*>(g_campaigns.GetByRelease(camp.release_id));
                        break;
                    }
                }
            }
            if (!live) {
                err_code = "NOT_FOUND";
                err = "unknown release";
                return false;
            }
            ReleaseCampaign next = *live;
            bool have = false;
            for (const auto& fp : next.funding_outpoints) {
                if (fp.txid == txid && fp.vout == static_cast<uint32_t>(vout64)) have = true;
            }
            if (!have) {
                ReleaseFundingOutpoint fp;
                fp.txid = txid;
                fp.vout = static_cast<uint32_t>(vout64);
                fp.output_script_hex = script;
                fp.amount_atoms = amount;
                next.funding_outpoints.push_back(fp);
            }
            if (next.output_script_hex.empty() && !script.empty()) next.output_script_hex = script;
            if (!SaveCampaignsWith(cat, next, err)) {
                err_code = "INTERNAL";
                err = "cannot save campaigns.json; funding outpoint not recorded";
                return false;
            }
            *live = next;
            result.pushKV("accepted", true);
            result.pushKV("release_id", live->release_id.Hex());
            result.pushKV("txid", txid);
            result.pushKV("vout", vout64);
            if (!script.empty()) result.pushKV("output_script", script);
            return true;
        }
        if (method == "ingestchainfundingobservation") {
            if (!Arg(0).isObject()) {
                err_code = "INVALID_PARAMETER";
                err = "observation object";
                return false;
            }
            const UniValue& o = Arg(0);
            auto forget_named_observation = [&]() {
                if (!o.exists("release_id") || !o["release_id"].isStr()) return;
                const std::string named = o["release_id"].get_str();
                if (!named.empty()) g_chain_obs.Erase(named);
            };
            if (!(o.exists("confirmed_known") && o["confirmed_known"].isTrue()) ||
                !o.exists("funding_source") || o["funding_source"].get_str() != "CHAIN_OBSERVATION") {
                // A later scan that no longer sees the funding must drop the
                // stored local observation. Leaving it kept a reorged or spent
                // funding visible after it left the active chain.
                forget_named_observation();
                result.pushKV("accepted", false);
                result.pushKV("note", "remote unsigned funding claims are not ingested as confirmed");
                return true;
            }
            const int64_t claimed = o.exists("confirmed_funded_atoms") && o["confirmed_funded_atoms"].isNum()
                                        ? o["confirmed_funded_atoms"].getInt<int64_t>()
                                        : 0;
            if (claimed <= 0) {
                // A scan that matched nothing is not a known zero.
                forget_named_observation();
                result.pushKV("accepted", false);
                result.pushKV("note", "confirmed funding of zero is not ingested");
                return true;
            }
            FundingObservation f;
            f.confirmed_known = true;
            f.funding_source = "CHAIN_OBSERVATION";
            if (o.exists("confirmed_funded_atoms")) f.confirmed_funded_atoms = o["confirmed_funded_atoms"].getInt<int64_t>();
            if (o.exists("pending_funded_atoms")) f.pending_funded_atoms = o["pending_funded_atoms"].getInt<int64_t>();
            if (o.exists("chain_height")) {
                const int64_t height64 = o["chain_height"].getInt<int64_t>();
                if (height64 < 0 || height64 > static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
                    err_code = "INVALID_PARAMETER";
                    err = "chain_height out of range";
                    return false;
                }
                f.chain_height = static_cast<uint32_t>(height64);
                f.chain_height_known = true;
            }
            f.wallet_contributor = o.exists("wallet_contributor") && o["wallet_contributor"].get_bool();
            f.refund_available_locally = o.exists("refund_available_locally") && o["refund_available_locally"].get_bool();
            if (o.exists("claim_txid")) f.claim_txid = o["claim_txid"].get_str();
            std::string rid;
            if (o.exists("release_id")) rid = o["release_id"].get_str();
            if (rid.empty()) {
                err_code = "INVALID_PARAMETER";
                err = "release_id required";
                return false;
            }
            g_chain_obs.Put(rid, f);
            Digest48 id;
            if (Digest48::FromHex(rid, id, err)) {
                // g_search_mu is already held. Campaign lock is taken second.
                std::lock_guard<std::recursive_mutex> camp_lock(g_campaign_mu);
                if (auto* c = const_cast<ReleaseCampaign*>(g_campaigns.GetByRelease(id))) {
                    // The observation comes from btxd's join against the local
                    // wallets (ObserveReleaseFunding reads mapWallet). Keep it in
                    // g_chain_obs for local views; do not write it into the shared
                    // campaign, which is serialized in cards served to peers.
                    g_feed.NoteFundingChanged(*c, ConnNowMs());
                    LiveObserveCampaign(*c, FeedEventType::RELEASE_FUNDING_CHANGED);
                }
            }
            result.pushKV("accepted", true);
            result.pushKV("release_id", rid);
            result.pushKV("confirmed_funded_atoms", f.confirmed_funded_atoms);
            result.pushKV("funding_source", "CHAIN_OBSERVATION");
            return true;
        }
        if (method == "getmodeleconomyentry" || method == "getmodelreleaseeconomics") {
            if (!params.isArray() || params.size() < 1 || !Arg(0).isStr()) {
                err_code = "INVALID_PARAMETER";
                return false;
            }
            const Digest48 id = ResolveUserIdLocked(Arg(0).get_str(), err);
            ReleaseCampaign camp;
            bool have_camp = false;
            {
                // g_search_mu is already held. Campaign lock is taken second.
                std::lock_guard<std::recursive_mutex> camp_lock(g_campaign_mu);
                const ReleaseCampaign* c = g_campaigns.GetByRelease(id);
                if (!c) c = g_campaigns.GetByModel(id);
                if (!c && !Arg(0).get_str().empty()) c = g_campaigns.GetByReleaseHex(Arg(0).get_str());
                if (c) {
                    camp = *c;
                    have_camp = true;
                }
            }
            const ReleaseCampaign* cp = have_camp ? &camp : nullptr;
            SearchHit h;
            Digest48 mid = cp ? cp->model_id : id;
            if (const auto* rec = g_search_idx.Get(mid)) h.rec = *rec;
            else h.rec.model_id = mid;
            auto e = ComposeEconomyEntry(h, cp, ObservationFromHit(h, cp, &cat, include_wallet_observation));
            result = method == "getmodelreleaseeconomics" ? EconomyReleaseJson(e) : EconomyEntryToJson(e);
            result.pushKV("schema_version", ECONOMY_SCHEMA_VERSION);
            result.pushKV("lifecycle_state", ModelLifecycleName(e.lifecycle));
            result.pushKV("automatic_spend_atoms", 0);
            return true;
        }
        if (method == "getmodelfeedstatus" || method == "getmodelfeedsequence") {
            int pub = 0, unrel = 0, unlocked = 0;
            for (const auto& rec : g_search_idx.All()) {
                if (rec.release_id.empty()) ++pub;
                else ++unrel;
            }
            FeedCoverage cov;
            int ncamps = 0;
            {
                std::lock_guard<std::recursive_mutex> camp_lock(g_campaign_mu);
                ncamps = static_cast<int>(g_campaigns.Size());
            }
            result = g_feed.StatusJson(pub, ncamps, unrel, unlocked, cov);
            result.pushKV("feed_sequence", static_cast<int64_t>(g_feed.Sequence()));
            return true;
        }
        if (method == "getfundablemodels") {
            SearchQuery q;
            if (Arg(0).isObject() && !ParseSearchQuery(Arg(0), q, err)) {
                err_code = "INVALID_PARAMETER";
                return false;
            }
            q.filters.fundable_only = true;
            if (!Arg(0).isObject() || !Arg(0).exists("sort")) q.sort = SearchSort::NEARLY_FUNDED;
            std::vector<ModelEconomyEntry> camp;
            const std::vector<ReleaseCampaign> camps = [&] {
                std::lock_guard<std::recursive_mutex> lock(g_campaign_mu);
                return g_campaigns.List();
            }();
            for (const auto& c : camps) {
                SearchHit h;
                FillLocalCopyState(cat, c.model_id, h);
                if (const auto* rec = g_search_idx.Get(c.model_id)) h.rec = *rec;
                else {
                    h.rec.model_id = c.model_id;
                    h.rec.release_id = c.release_id.Hex();
                    h.rec.release_state = "FUNDING";
                    h.rec.release_target_atoms = c.target_atoms;
                    h.rec.key_hash = c.key_hash;
                    h.rec.refund_height = c.refund_height;
                }
                if (FeedHidesModel(c.model_id, h.rec)) continue;
                FillKnownCatalogFields(cat, h);
                auto e = ComposeEconomyEntry(h, &c, ObservationFromHit(h, &c, &cat, include_wallet_observation));
                if (!e.fundable_now) continue;
                if (!MatchesEconomyFilters(e, q.filters)) continue;
                camp.push_back(std::move(e));
            }
            SortEconomyEntries(camp, q.sort);
            if (q.limit > 0 && static_cast<int>(camp.size()) > q.limit) camp.resize(q.limit);
            UniValue arr(UniValue::VARR);
            for (const auto& e : camp) arr.push_back(EconomySearchCard(e));
            result.pushKV("schema_version", ECONOMY_SCHEMA_VERSION);
            result.pushKV("results", arr);
            result.pushKV("sort", SearchSortName(q.sort));
            result.pushKV("automatic_spend_atoms", 0);
            return true;
        }
        if (method == "getrecentlyunlockedmodels") {
            FeedQuery fq;
            fq.mode = FeedMode::JUST_UNLOCKED;
            fq.limit = 50;
            if (Arg(0).isObject()) {
                if (Arg(0).exists("limit")) fq.limit = Arg(0)["limit"].getInt<int>();
                if (Arg(0).exists("since")) fq.since = Arg(0)["since"].getInt<int64_t>();
                if (Arg(0).exists("cursor")) fq.cursor = Arg(0)["cursor"].get_str();
            }
            std::string next;
            const auto items = g_feed.Query(fq, ConnNowMs(), next);
            UniValue arr(UniValue::VARR);
            for (const auto& ev : items) {
                if (FeedHidesModel(ev.model_id, ev.rec)) continue;
                SearchHit h;
                h.rec = ev.rec;
                arr.push_back(EconomySearchCard(decorate(h)));
            }
            result.pushKV("schema_version", ECONOMY_SCHEMA_VERSION);
            result.pushKV("results", arr);
            result.pushKV("next_cursor", next);
            result.pushKV("feed_sequence", static_cast<int64_t>(g_feed.Sequence()));
            return true;
        }
        if (method == "cacheencryptedmodel") {
            result.pushKV("schema_version", ECONOMY_SCHEMA_VERSION);
            result.pushKV("action", "CACHE_ENCRYPTED");
            result.pushKV("plaintext_unavailable", true);
            result.pushKV("automatic_download", false);
            result.pushKV("automatic_spend_atoms", 0);
            if (!params.isArray() || params.size() < 1 || !Arg(0).isStr()) {
                err_code = "INVALID_PARAMETER";
                err = "release_id or model id required";
                return false;
            }
            const Digest48 id = ResolveUserIdLocked(Arg(0).get_str(), err);
            ReleaseCampaign camp;
            bool have_camp = false;
            {
                std::lock_guard<std::recursive_mutex> camp_lock(g_campaign_mu);
                const ReleaseCampaign* c = g_campaigns.GetByRelease(id);
                if (!c) c = g_campaigns.GetByModel(id);
                if (!c) c = g_campaigns.GetByReleaseHex(Arg(0).get_str());
                if (c) {
                    camp = *c;
                    have_camp = true;
                }
            }
            Digest48 cid;
            if (have_camp) {
                cid = camp.ciphertext_artifact_id.IsNull() ? camp.artifact_id : camp.ciphertext_artifact_id;
                result.pushKV("release_id", camp.release_id.Hex());
                result.pushKV("key_hash", camp.key_hash.Hex());
            } else {
                cid = id;
            }
            if (cid.IsNull()) {
                err_code = "NOT_FOUND";
                err = "no ciphertext artifact for this campaign";
                return false;
            }
            {
                std::string admission_code;
                if (!LivePathAllowed(cid.Hex(), false, admission_code) ||
                    (have_camp && !LivePathAllowed(camp.model_id.Hex(), false, admission_code))) {
                    err_code = admission_code;
                    err = "admission denied";
                    return false;
                }
            }
            result.pushKV("ciphertext_artifact_id", cid.Hex());
            CatalogEntry local;
            const bool found_cipher = cat.Find(cid, local);
            if (found_cipher || (have_camp && cat.Find(camp.model_id, local))) {
                std::vector<unsigned char> bytes;
                const bool read = ReadCatalogBytes(cat, local, bytes, err);
                if (read && LooksLikeReleaseEnvelope(Span<const unsigned char>{bytes.data(), bytes.size()})) {
                    result.pushKV("status", "local");
                    result.pushKV("verified_ciphertext", true);
                    result.pushKV("plaintext_unavailable", true);
                    if (cat.Policy().allow_encrypted) {
                        DemandSeedIfDownloadable(cat, local.model_id, err);
                        result.pushKV("seeded_ciphertext", true);
                    }
                    return true;
                }
                // getmodel marks a copy incomplete only after a piece is missing.
                // The wrap read also fails, before any piece lookup, when the
                // first file is over 64 MiB. That includes the plaintext model
                // named in place of a ciphertext that was never stored. Those
                // bytes are still on disk.
                if (found_cipher && !local.incomplete && CipherCopyMissingPiece(cat, local)) {
                    std::string mark_err;
                    (void)cat.MarkIncomplete(local.model_id, true, mark_err);
                }
            }
            lock.unlock();
            const std::string job_id = EnqueueRetrieve(cat, cid, stop);
            if (job_id.empty()) {
                err_code = "HELPER_BUSY";
                err = "too many retrieve jobs; wait for one to end or cancel one";
                return false;
            }
            result.pushKV("status", "running");
            result.pushKV("job_id", job_id);
            result.pushKV("note", "poll getmodeljob; ciphertext retrieve does not reveal plaintext");
            return true;
        }
        // getmodelfeed / getreleasefeed
        FeedQuery fq;
        fq.scope = SearchScope::NETWORK;
        if (Arg(0).isObject()) {
            if (Arg(0).exists("scope") && !ParseSearchScope(Arg(0)["scope"].get_str(), fq.scope)) {
                err_code = "INVALID_PARAMETER";
                err = "bad scope";
                return false;
            }
            if (Arg(0).exists("mode") && !ParseFeedMode(Arg(0)["mode"].get_str(), fq.mode)) {
                err_code = "INVALID_PARAMETER";
                err = "bad feed mode";
                return false;
            }
            if (Arg(0).exists("since")) fq.since = Arg(0)["since"].getInt<int64_t>();
            if (Arg(0).exists("since_sequence")) fq.since_sequence = Arg(0)["since_sequence"].getInt<int64_t>();
            if (Arg(0).exists("limit")) fq.limit = Arg(0)["limit"].getInt<int>();
            if (Arg(0).exists("cursor")) fq.cursor = Arg(0)["cursor"].get_str();
            if (Arg(0).exists("filters") && Arg(0)["filters"].isObject()) {
                UniValue wrap(UniValue::VOBJ);
                wrap.pushKV("filters", Arg(0)["filters"]);
                SearchQuery sq;
                if (!ParseSearchQuery(wrap, sq, err)) {
                    err_code = "INVALID_PARAMETER";
                    return false;
                }
                fq.filters = sq.filters;
            }
        }
        if (method == "getreleasefeed") {
            if (!Arg(0).isObject() || !Arg(0).exists("mode")) fq.mode = FeedMode::NEW_RELEASE_CAMPAIGNS;
        }
        lock.unlock();
        FeedCoverage cov;
        if (fq.scope != SearchScope::LOCAL) {
            std::vector<std::string> fanout;
            auto add_ep = [&](const std::string& ep) {
                if (ep.empty()) return;
                if (std::find(fanout.begin(), fanout.end(), ep) != fanout.end()) return;
                if (static_cast<int>(fanout.size()) >= SEARCH_FANOUT_MAX) return;
                fanout.push_back(ep);
            };
            {
                std::lock_guard<std::mutex> lk(g_search_mu);
                for (const auto& p : g_search_idx.IndexPeers()) add_ep(p);
                for (const auto& p : cat.Peers()) add_ep(p);
            }
            {
                std::vector<std::string> gossip;
                AppendPexGossipEndpoints(gossip, /*self=*/{});
                for (const auto& ep : gossip) add_ep(ep);
            }
            Pq1Context pq;
            std::string tls_err;
            const fs::path pinfile = HelperDir(cat) / "tls" / "pins.json";
            const bool pq_ok = LoadPq1Identity(pq, HelperDir(cat), tls_err);
            UniValue body(UniValue::VOBJ);
            body.pushKV("mode", FeedModeName(fq.mode));
            body.pushKV("limit", fq.limit);
            for (const auto& ep : fanout) {
                if (!pq_ok) {
                    cov.timed_out += 1;
                    continue;
                }
                UniValue reply;
                bool timed = false;
                std::string perr;
                if (QueryExtPeer(pq, pinfile, ep, "ext/feed", body, reply, timed, perr) ||
                    QuerySearchPeer(pq, pinfile, ep, body, reply, timed, perr)) {
                    cov.responses_received += 1;
                    cov.peers_contributing += 1;
                    std::lock_guard<std::mutex> lk(g_search_mu);
                    if (reply.exists("records") && reply["records"].isArray()) {
                        for (const auto& recj : reply["records"].getValues()) {
                            ModelSearchRecord rec;
                            std::string ierr;
                            if (SearchRecordFromJson(recj, rec, ierr) && VerifySearchRecord(rec, ConnNowMs(), ierr) &&
                                g_search_idx.Put(rec, ConnNowMs(), ierr, ep)) {
                                AfterIndexPut(rec, ConnNowMs());
                            }
                        }
                    }
                    if (reply.exists("items") && reply["items"].isArray()) {
                        for (const auto& it : reply["items"].getValues()) {
                            if (it.isObject() && it.exists("entry") && it["entry"].isObject() &&
                                it["entry"].exists("model") && it["entry"]["model"].exists("model_id")) {
                                SearchHit h;
                                std::string herr;
                                SearchHitFromCard(it["entry"], h, herr);
                            }
                        }
                    }
                } else if (timed) {
                    cov.timed_out += 1;
                }
            }
            g_feed.NoteRefresh(ConnNowMs());
        }
        cov.last_network_refresh = g_feed.LastRefresh();
        lock.lock();
        std::string next;
        auto items = g_feed.Query(fq, ConnNowMs(), next);
        items.erase(std::remove_if(items.begin(), items.end(), [](const FeedEvent& ev) {
                        return FeedHidesModel(ev.model_id, ev.rec);
                    }),
                    items.end());
        if (!include_wallet_observation) {
            // Funding events come only from local pledges and from btxd's join
            // against the local wallets, as the ext/feed peer route notes. A
            // caller restricted from that join must not see them either.
            items.erase(std::remove_if(items.begin(), items.end(), [](const FeedEvent& ev) {
                            return ev.event_type == FeedEventType::RELEASE_FUNDING_CHANGED ||
                                   ev.event_type == FeedEventType::RELEASE_FUNDED;
                        }),
                        items.end());
        }
        std::vector<ModelEconomyEntry> entries;
        if (fq.mode == FeedMode::NEARLY_FUNDED || fq.mode == FeedMode::FUNDED_AWAITING_RELEASE) {
            items.clear();
            std::vector<ModelEconomyEntry> camp;
            const std::vector<ReleaseCampaign> camps = [&] {
                std::lock_guard<std::recursive_mutex> lock(g_campaign_mu);
                return g_campaigns.List();
            }();
            for (const auto& c : camps) {
                SearchHit h;
                FillLocalCopyState(cat, c.model_id, h);
                if (const auto* rec = g_search_idx.Get(c.model_id)) h.rec = *rec;
                else {
                    h.rec.model_id = c.model_id;
                    h.rec.release_id = c.release_id.Hex();
                    h.rec.release_state = "FUNDING";
                    h.rec.release_target_atoms = c.target_atoms;
                    h.rec.key_hash = c.key_hash;
                }
                if (FeedHidesModel(c.model_id, h.rec)) continue;
                auto e = ComposeEconomyEntry(h, &c, ObservationFromHit(h, &c, &cat, include_wallet_observation));
                if (fq.mode == FeedMode::NEARLY_FUNDED && !e.fundable_now) continue;
                if (fq.mode == FeedMode::FUNDED_AWAITING_RELEASE &&
                    e.lifecycle != ModelLifecycle::FUNDED_AWAITING_RELEASE) {
                    continue;
                }
                if (!MatchesEconomyFilters(e, fq.filters)) continue;
                camp.push_back(std::move(e));
            }
            SortEconomyEntries(camp, fq.mode == FeedMode::NEARLY_FUNDED ? SearchSort::NEARLY_FUNDED : SearchSort::NEWEST);
            // Page like FeedStore::Query: default and maximum page size, and a cursor
            // that names the last card of the previous page by its release id (a
            // model can have more than one release campaign).
            const size_t limit = static_cast<size_t>(fq.limit <= 0 ? FEED_PAGE_DEFAULT : std::min(fq.limit, FEED_PAGE_MAX));
            size_t start = 0;
            if (!fq.cursor.empty()) {
                start = camp.size();
                for (size_t i = 0; i < camp.size(); ++i) {
                    if (camp[i].campaign.release_id.Hex() == fq.cursor) {
                        start = i + 1;
                        break;
                    }
                }
            }
            const size_t end = std::min(camp.size(), start + limit);
            next.clear();
            if (end < camp.size() && end > start) next = camp[end - 1].campaign.release_id.Hex();
            entries.assign(std::make_move_iterator(camp.begin() + start), std::make_move_iterator(camp.begin() + end));
            for (const auto& e : entries) {
                FeedEvent ev;
                ev.event_type = FeedEventType::RELEASE_CAMPAIGN_CREATED;
                ev.model_id = e.hit.rec.model_id;
                ev.release_id = e.campaign.release_id.Hex();
                ev.rec = e.hit.rec;
                ev.event_id = e.hit.rec.model_id.Hex();
                items.push_back(ev);
            }
        } else {
            // FeedPageJson pairs items and entries by position: drop an item
            // together with the entry the filters drop.
            std::vector<FeedEvent> kept;
            kept.reserve(items.size());
            for (auto& ev : items) {
                SearchHit h;
                h.rec = ev.rec;
                if (h.rec.model_id.IsNull()) h.rec.model_id = ev.model_id;
                auto e = decorate(h);
                if (!MatchesEconomyFilters(e, fq.filters)) continue;
                entries.push_back(std::move(e));
                kept.push_back(std::move(ev));
            }
            items = std::move(kept);
        }
        result = FeedPageJson(items, entries, fq, cov, g_feed.Sequence(), next);
        PersistEconomyLocked(cat);
        return true;
    }
    err_code = "METHOD_NOT_FOUND";
    err = "unknown model RPC";
    return false;
    } catch (const std::exception&) {
        err_code = "INTERNAL";
        err = "malformed rpc fields";
        result = UniValue(UniValue::VOBJ);
        result.pushKV("automatic_spend_atoms", 0);
        return false;
    }
}

namespace {
// Write a PEM object to `path` through a 0600 file created for it, so key
// material is never readable by others, not even between open and chmod.
template <typename Writer>
bool WritePrivatePem(const fs::path& path, Writer&& write)
{
#ifdef _WIN32
    // Do not create or truncate a private key without a native ACL contract.
    (void)path; (void)write;
    return false;
#else
    const int fd = ::open(fs::PathToString(path).c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return false;
    if (::fchmod(fd, 0600) != 0) {
        ::close(fd);
        return false;
    }
    FILE* f = ::fdopen(fd, "w");
    if (!f) {
        ::close(fd);
        return false;
    }
    const bool ok = write(f);
    return std::fclose(f) == 0 && ok;
#endif
}
} // namespace

// Mint the helper's self-signed ML-DSA-44 TLS identity with the OpenSSL this
// binary already links, instead of running an `openssl` command-line tool.
// Fetch-only start must work with no openssl binary on PATH. Same output as
// the CLI call it replaces with OpenSSL's stock config: an unencrypted PKCS#8
// key and an X.509v3 self-signed cert, CN=btx-modeld, 3650 days, mode 0600,
// with the extensions `req -x509` adds (v3_ca): subject and authority key
// identifiers and a critical CA:TRUE.
bool EnsureMlDsaTlsFiles(const fs::path& cert, const fs::path& key, std::string& err)
{
    if (fs::exists(cert) && fs::exists(key)) return true;
    fs::create_directories(cert.parent_path());
    err = "openssl mldsa44 certificate generation failed";

    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pkey(EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-DSA-44"), EVP_PKEY_free);
    std::unique_ptr<X509, decltype(&X509_free)> x(X509_new(), X509_free);
    if (!pkey || !x || !X509_set_version(x.get(), X509_VERSION_3)) return false;

    unsigned char serial[20];
    if (RAND_bytes(serial, sizeof(serial)) != 1) return false;
    serial[0] &= 0x7f; // positive, as `openssl req -x509` makes it
    std::unique_ptr<BIGNUM, decltype(&BN_free)> bn(BN_bin2bn(serial, sizeof(serial), nullptr), BN_free);
    if (!bn || !BN_to_ASN1_INTEGER(bn.get(), X509_get_serialNumber(x.get()))) return false;

    if (!X509_gmtime_adj(X509_getm_notBefore(x.get()), 0) ||
        !X509_time_adj_ex(X509_getm_notAfter(x.get()), 3650, 0, nullptr)) return false;

    X509_NAME* name = X509_get_subject_name(x.get());
    if (!X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                    reinterpret_cast<const unsigned char*>("btx-modeld"), -1, -1, 0) ||
        !X509_set_issuer_name(x.get(), name) || !X509_set_pubkey(x.get(), pkey.get())) return false;

    // Self-signed: the cert is its own issuer, so the authority key identifier
    // is read from the subject key identifier added just before it.
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, x.get(), x.get(), nullptr, nullptr, 0);
    for (const auto& [nid, value] : {std::pair<int, const char*>{NID_subject_key_identifier, "hash"},
                                     {NID_authority_key_identifier, "keyid:always"},
                                     {NID_basic_constraints, "critical,CA:TRUE"}}) {
        std::unique_ptr<X509_EXTENSION, decltype(&X509_EXTENSION_free)> ext(
            X509V3_EXT_conf_nid(nullptr, &ctx, nid, value), X509_EXTENSION_free);
        if (!ext || X509_add_ext(x.get(), ext.get(), -1) != 1) return false;
    }
    // ML-DSA signs the message itself, so the digest must be NULL.
    if (X509_sign(x.get(), pkey.get(), nullptr) <= 0) return false;

    // Write both under temporary names, then rename, so a crash never leaves a
    // key without its cert (which would be regenerated, changing the pinned
    // identity every peer has stored for this host).
    const fs::path key_tmp = fs::PathFromString(fs::PathToString(key) + ".tmp");
    const fs::path cert_tmp = fs::PathFromString(fs::PathToString(cert) + ".tmp");
    if (!WritePrivatePem(key_tmp, [&](FILE* f) { return PEM_write_PrivateKey(f, pkey.get(), nullptr, nullptr, 0, nullptr, nullptr) == 1; }) ||
        !WritePrivatePem(cert_tmp, [&](FILE* f) { return PEM_write_X509(f, x.get()) == 1; })) {
        std::error_code ec;
        fs::remove(key_tmp, ec);
        fs::remove(cert_tmp, ec);
        return false;
    }
    std::error_code ec;
    fs::rename(key_tmp, key, ec);
    if (ec) return false;
    fs::rename(cert_tmp, cert, ec);
    if (ec) return false;
    err.clear();
    return true;
}

bool LoadPq1Identity(Pq1Context& pq, const fs::path& modeldir, std::string& err)
{
    if (!pq.Ready()) { err = pq.Error(); return false; }
    if (pq.EnrolledRuntime()) return true;
    const fs::path cert = modeldir / "tls" / "cert.pem";
    const fs::path key = modeldir / "tls" / "key.pem";
    if (!EnsureMlDsaTlsFiles(cert, key, err)) return false;
    std::ifstream cf(cert), kf(key);
    const std::string cert_pem((std::istreambuf_iterator<char>(cf)), std::istreambuf_iterator<char>());
    const std::string key_pem((std::istreambuf_iterator<char>(kf)), std::istreambuf_iterator<char>());
    return pq.LoadSelfSignedMlDsa(cert_pem, key_pem, err);
}

static bool RetrieveFreeFromPeerScoped(ModelCatalog& cat, Pq1Context& pq, const std::string& host, uint16_t port,
                                      const Digest48& model_id, std::string& err, std::atomic<bool>* stop,
                                      const fs::path& pinfile, RetrieveProgress* progress,
                                      const std::vector<std::string>& extra_peers, bool automatic,
                                      std::optional<Digest48>* active_artifact,
                                      std::optional<Digest48>* created_entry)
{
    {
        std::string admission_code;
        if (!LivePathAllowed(model_id.Hex(), false, admission_code)) {
            err = admission_code;
            return false;
        }
    }
    auto loopback_ok = [&](const std::string& h, uint16_t p) {
        if (h != "127.0.0.1" && h != "::1") return false;
        if (IsForbiddenControlPort(p)) return false;
        if (h == host && p == port) return true;
        const std::string ep = h + ":" + std::to_string(p);
        for (const auto& peer : cat.Peers()) {
            if (peer == ep) return true;
        }
        return false;
    };
    auto configured_peer = [&](const std::string& h, uint16_t p) {
        const std::string ep = (h.find(':') != std::string::npos ? "[" + h + "]" : h) + ":" + std::to_string(p);
        const auto peers = cat.Peers();
        return std::find(peers.begin(), peers.end(), ep) != peers.end();
    };
    auto authorize_peer = [&](const std::string& h, uint16_t p, const std::string& pin, std::string& local_err) {
        if (!AutomaticAcquisitionPermitted(cat)) {
            local_err = "automatic acquisition disabled by local policy";
            return false;
        }
        const std::string endpoint = h + ":" + std::to_string(p);
        std::lock_guard<std::mutex> lock(g_native_peers_mu);
        auto found = g_native_peers.find(endpoint);
        // Explicit IPv6 contacts use bracketed endpoints in the catalog.
        if (found == g_native_peers.end() && h.find(':') != std::string::npos)
            found = g_native_peers.find("[" + h + "]:" + std::to_string(p));
        if (found == g_native_peers.end() ||
            !NativePeerObservationAllows(found->second, g_native_network, model_id.Hex(), ConnNowMs(), pin)) {
            local_err = "automatic retrieval peer/model is not a current same-chain observation";
            return false;
        }
        return true;
    };
    auto configure_session = [&](Pq1Session& sess, const std::string& h, uint16_t p) {
        sess.stop = stop;
        sess.pinfile = pinfile;
        sess.allow_loopback = loopback_ok(h, p);
        sess.operator_named = configured_peer(h, p);
        if (automatic) {
            sess.authorize_peer = authorize_peer;
            sess.required_network = g_native_network;
        }
    };
    Pq1Session sess;
    configure_session(sess, host, port);
    if (!sess.Connect(pq, host, port, err)) return false;
    NativeRequest req;
    NativeResponse resp;
    req.method = "POST";
    req.path = std::string(MODEL_HTTP_ROOT) + "hello";
    if (!sess.Request(req, resp, err) || resp.status != 200) {
        if (err.empty()) err = "hello failed";
        return false;
    }
    const std::string hello_body = resp.body;
    bool peer_file_stream = false;
    {
        UniValue helloj;
        if (helloj.read(hello_body) && helloj.isObject()) {
            if (helloj.exists("full_file_stream_v1") && helloj["full_file_stream_v1"].isTrue()) peer_file_stream = true;
            if (HelloHasCapability(helloj, FULL_FILE_STREAM_V1)) peer_file_stream = true;
        }
    }
    req.method = "GET";
    req.path = std::string(MODEL_HTTP_ROOT) + "manifests/" + model_id.Hex();
    req.body.clear();
    if (!sess.Request(req, resp, err) || resp.status != 200) {
        if (err.empty()) err = "manifest failed";
        return false;
    }
    UniValue man;
    if (!man.read(resp.body) || !man.isObject()) {
        err = "manifest json";
        return false;
    }
    VerifiedManifest vm;
    if (!VerifyManifestAgainstRequest(man, model_id, vm, err)) return false;
    const Digest48 artifact = vm.artifact_id;
    // A fresh worker learns the artifact from its first verified manifest.
    // Protect its pieces for the whole job, including across a peer switch.
    if (active_artifact && *active_artifact != artifact) {
        if (*active_artifact) cat.EndTransfer(**active_artifact);
        cat.BeginTransfer(artifact);
        *active_artifact = artifact;
    }
    // An automatic job was picked because the peer said the model fits the
    // free quota. The manifest gives the real size; a larger model must not
    // remove this node's other models to make room.
    if (!cat.EnforceDownloadQuota(vm, err, stop, /*may_evict=*/!automatic)) return false;
    {
        std::string ierr;
        bool created = false;
        const bool installed = cat.InstallFromManifest(man, ierr, /*complete=*/false, &created);
        if (created && created_entry) *created_entry = vm.model_id;
        if (!installed) {
            err = ierr.empty() ? "manifest admission" : ierr;
            return false;
        }
    }
    {
        NativeRequest pexreq;
        NativeResponse pexresp;
        pexreq.method = "POST";
        pexreq.path = std::string(MODEL_HTTP_ROOT) + "ext/pex";
        const int64_t now = static_cast<int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
        {
            std::lock_guard<std::mutex> lock(g_swarm.pex_mu);
            pexreq.body = g_swarm.pex.Advertise(now, PEX_MAX_RECORDS_PER_MESSAGE).write();
        }
        std::string perr;
        if (sess.Request(pexreq, pexresp, perr) && pexresp.status == 200) {
            UniValue pexj;
            if (pexj.read(pexresp.body) && pexj.isObject()) {
                std::vector<ProviderHint> acc;
                std::string ierr;
                std::lock_guard<std::mutex> lock(g_swarm.pex_mu);
                (void)g_swarm.pex.Ingest(host + ":" + std::to_string(port), pexj, now, acc, ierr);
            }
        }
    }

    std::vector<std::string> extras = extra_peers;
    if (!automatic) {
        const std::string self = host + ":" + std::to_string(port);
        for (const auto& p : cat.Peers()) {
            if (p != self && std::find(extras.begin(), extras.end(), p) == extras.end()) extras.push_back(p);
        }
        AppendPexGossipEndpoints(extras, self);
    }

    std::vector<std::pair<std::string, std::string>> grant_headers;
    std::mutex grant_mu;
    auto issue_grant = [&](Pq1Session& s, uint32_t file_index, std::string& gerr) -> bool {
        NativeRequest grant_req;
        NativeResponse grant_resp;
        grant_req.method = "POST";
        grant_req.path = std::string(MODEL_HTTP_ROOT) + "ext/free/grant";
        UniValue gb(UniValue::VOBJ);
        gb.pushKV("model_id", model_id.Hex());
        gb.pushKV("artifact_id", artifact.Hex());
        gb.pushKV("file_index", static_cast<int>(file_index));
        grant_req.body = gb.write();
        bool granted = false;
        // The host may 429 grant issue for a minute. Sleep on Retry-After
        // without grant_mu so the other piece workers can keep fetching.
        for (int waits = 0;; ++waits) {
            gerr.clear();
            granted = s.Request(grant_req, grant_resp, gerr) && grant_resp.status == 200;
            if (granted || grant_resp.status != 429 || waits >= PQ1_THROTTLE_WAITS) break;
            if (!SleepThrottled(RetryAfterSeconds(grant_resp), stop)) break;
        }
        if (!granted) {
            if (gerr.empty()) gerr = "missing FreeGrant";
            if (grant_resp.status != 0 && grant_resp.status != 200) {
                gerr += " HTTP " + std::to_string(grant_resp.status);
            }
            return false;
        }
        UniValue gj;
        // Peer data: a field of another type fails this grant like a missing one.
        // Swarm sources run this on threads of their own, where a throw ends the helper.
        if (!gj.read(grant_resp.body) || !gj.isObject() || !gj["payload_hex"].isStr() ||
            !gj["sig_hex"].isStr() || !gj["pubkey_hex"].isStr()) {
            gerr = "missing FreeGrant";
            return false;
        }
        std::vector<std::pair<std::string, std::string>> issued;
        issued.emplace_back("X-BTX-Grant-Payload", gj["payload_hex"].get_str());
        issued.emplace_back("X-BTX-Grant-Sig", gj["sig_hex"].get_str());
        issued.emplace_back("X-BTX-Grant-Pubkey", gj["pubkey_hex"].get_str());
        std::lock_guard<std::mutex> lock(grant_mu);
        s.piece_headers = issued;
        // A grant is signed by the host that issued it, and only that host
        // accepts it (VerifyHostedFreeGrant, "grant identity"). The shared
        // headers are what the primary host's pooled sessions send, so only a
        // grant from the primary may replace them; a swarm peer's grant stays
        // on its own session.
        if (s.host == host && s.port == port) grant_headers = std::move(issued);
        return true;
    };
    err.clear();

    auto parse_piece = [&](const NativeResponse& presp, uint64_t size, const Digest48& pieces_root,
                            std::vector<unsigned char>& raw, std::vector<Digest48>& proof, uint64_t& hdr_size,
                            Digest48& hdr_root, std::string& local_err) -> bool {
        if (!(presp.binary || presp.content_type.find("octet-stream") != std::string::npos)) {
            local_err = "piece is not application/octet-stream (hex JSON is not a legal 4 MiB piece body)";
            return false;
        }
        raw.assign(presp.body.begin(), presp.body.end());
        hdr_size = size;
        hdr_root = pieces_root;
        const auto szs = HeaderGet(presp, "X-BTX-File-Size");
        if (!szs.empty()) {
            const uint64_t claimed = std::strtoull(szs.c_str(), nullptr, 10);
            if (claimed != size) {
                local_err = "file size mismatch";
                return false;
            }
        }
        const auto rs = HeaderGet(presp, "X-BTX-Pieces-Root");
        if (!rs.empty()) {
            Digest48 claimed;
            if (!Digest48::FromHex(rs, claimed, local_err)) return false;
            if (claimed != pieces_root) {
                local_err = "pieces root mismatch";
                return false;
            }
        }
        const auto ps = HeaderGet(presp, "X-BTX-Proof");
        proof.clear();
        if (!ps.empty()) {
            size_t start = 0;
            while (start < ps.size()) {
                const auto comma = ps.find(',', start);
                const std::string part = TrimCopy(ps.substr(start, comma == std::string::npos ? std::string::npos : comma - start));
                Digest48 d;
                if (!Digest48::FromHex(part, d, local_err)) return false;
                proof.push_back(d);
                if (comma == std::string::npos) break;
                start = comma + 1;
            }
        }
        return true;
    };

    // Rebase once per peer attempt from this artifact's retained live pieces
    // and any whole-file stream bytes already written to quarantine. UsedBytes()
    // also includes every unrelated model in the catalog.
    auto retained_retrieve_bytes = [&]() -> uint64_t {
        uint64_t n = cat.Store().ArtifactBytes(artifact);
        const fs::path qdir = HelperDir(cat) / "peer-hydrate-q";
        std::error_code qec;
        if (fs::is_directory(qdir, qec)) {
            ModelStore quarantine(qdir, cat.QuotaBytes() ? cat.QuotaBytes() : (64ull << 20));
            n += quarantine.ArtifactBytes(artifact);
        }
        uint64_t total = 0;
        if (man.exists("files") && man["files"].isArray()) {
            for (const auto& f : man["files"].getValues()) {
                if (f.isObject() && f.exists("size") && f["size"].isNum()) {
                    total += f["size"].getInt<uint64_t>();
                }
            }
        }
        if (total > 0 && n > total) n = total;
        return n;
    };
    uint64_t model_bytes = progress ? retained_retrieve_bytes() : 0;
    if (progress) {
        NoteRetrieveBytes(progress, model_bytes);
        progress->pieces_committed.store(0);
    }
    auto install_download = [&]() {
        const bool installed = cat.InstallFromManifest(man, err);
        // Also include pieces supplied by another local writer before install.
        // This final rebase is once per completed attempt, never per piece.
        if (installed && progress) NoteRetrieveBytes(progress, cat.Store().ArtifactBytes(artifact));
        return installed;
    };
    std::mutex store_mu;
    auto fetch_one = [&](Pq1Session& s, uint32_t file_index, uint64_t i, uint64_t size, const Digest48& pieces_root,
                          std::vector<unsigned char>& raw, std::vector<Digest48>& proof, uint64_t& hdr_size,
                          Digest48& hdr_root, std::string& local_err) -> bool {
        std::string skip_err;
        if (cat.Store().GetPiece(artifact, file_index, static_cast<uint32_t>(i), raw, skip_err)) {
            return true;
        }
        NativeRequest preq;
        NativeResponse presp;
        preq.method = "GET";
        preq.path = std::string(MODEL_HTTP_ROOT) + "transfers/" + artifact.Hex() + "/pieces/" +
                    std::to_string(file_index) + "/" + std::to_string(i);
        {
            std::lock_guard<std::mutex> lock(grant_mu);
            if (!s.piece_headers.empty()) preq.headers = s.piece_headers;
            else preq.headers = grant_headers;
        }
        int grant_refreshes = 0;
        int throttle_waits = 0;
        for (int attempt = 0; attempt < PQ1_PIECE_RETRIES; ++attempt) {
            if (stop && stop->load()) {
                local_err = "stopped";
                return false;
            }
            if (ModelWorkMayStarveExactReplay()) {
                local_err = "model work must not starve ExactReplay";
                return false;
            }
            std::this_thread::yield();
            if (s.Request(preq, presp, local_err)) {
                if (presp.status == 200 &&
                    parse_piece(presp, size, pieces_root, raw, proof, hdr_size, hdr_root, local_err)) {
                    std::lock_guard<std::mutex> lock(store_mu);
                    const bool had_piece = cat.Store().HasPiece(artifact, file_index, static_cast<uint32_t>(i));
                    if (cat.PutFetchedPiece(artifact, file_index, static_cast<uint32_t>(i), raw, proof, hdr_size, hdr_root, local_err)) {
                        // Duplicate puts add no storage. Publish while holding the
                        // same lock as the write, so parallel pieces cannot regress it.
                        if (progress && !had_piece) {
                            model_bytes += raw.size();
                            NoteRetrieveBytes(progress, model_bytes);
                        }
                        return true;
                    }
                } else if (presp.status == 403 &&
                           (presp.body.find("expired") != std::string::npos ||
                            presp.body.find("replay") != std::string::npos ||
                            presp.body.find("grant use cap") != std::string::npos ||
                            presp.body.find("grant identity") != std::string::npos)) {
                    // FreeGrant TTL is 600s (spec cap). A 4 GiB file on a slow WAN outlives one grant.
                    // "replay" on a truncated piece GET, and a 256-use cap on a 1175-piece
                    // granite shard, mint a fresh nonce and retry. "grant identity" is a
                    // grant from another host: ask this session's own host for one.
                    if (++grant_refreshes > 64) {
                        local_err = "grant refresh limit";
                        return false;
                    }
                    if (!issue_grant(s, file_index, local_err)) return false;
                    {
                        std::lock_guard<std::mutex> lock(grant_mu);
                        preq.headers = s.piece_headers.empty() ? grant_headers : s.piece_headers;
                    }
                    --attempt;
                    continue;
                } else if (presp.status == 429 && ++throttle_waits <= PQ1_THROTTLE_WAITS) {
                    // The peer is pacing its uploads: wait as asked, on the same
                    // connection, without spending one of the piece's retries.
                    if (!SleepThrottled(RetryAfterSeconds(presp), stop)) {
                        local_err = "stopped";
                        return false;
                    }
                    --attempt;
                    continue;
                } else if (presp.status != 200) {
                    const std::string body = presp.body.size() > 240 ? presp.body.substr(0, 240) : presp.body;
                    local_err = "piece HTTP " + std::to_string(presp.status) + " " + body;
                }
            }
            if (attempt + 1 == PQ1_PIECE_RETRIES) break;
            s.Close();
            s.stop = stop;
            s.pinfile = pinfile;
            if (!s.Connect(pq, s.host.empty() ? host : s.host, s.port ? s.port : port, local_err)) return false;
            {
                std::lock_guard<std::mutex> lock(grant_mu);
                preq.headers = s.piece_headers.empty() ? grant_headers : s.piece_headers;
            }
        }
        if (local_err.empty()) local_err = "piece fetch failed";
        return false;
    };

    // Whole-file stream is a single-origin shortcut. A live multi-peer swarm
    // must use the piece picker (rarity, diversity, inflight). extras is the
    // additional BTX providers already known to this catalog.
    if (peer_file_stream && extras.empty()) {
        bool stream_ok = true;
        const fs::path qdir = HelperDir(cat) / "peer-hydrate-q";
        fs::create_directories(qdir);
        ModelStore quarantine(qdir, cat.QuotaBytes() ? cat.QuotaBytes() : (64ull << 20));
        uint32_t fi = 0;
        for (const auto& f : man["files"].getValues()) {
            if (!f.isObject() || !f.exists("size")) {
                stream_ok = false;
                break;
            }
            const uint64_t size = f["size"].getInt<uint64_t>();
            if (size > (64ull << 20)) {
                stream_ok = false;
                break;
            }
            std::string gerr;
            if (!issue_grant(sess, fi, gerr)) {
                stream_ok = false;
                break;
            }
            NativeRequest freq;
            freq.method = "GET";
            freq.path = std::string(MODEL_HTTP_ROOT) + "files/" + artifact.Hex() + "/" + std::to_string(fi);
            {
                std::lock_guard<std::mutex> lock(grant_mu);
                freq.headers = sess.piece_headers.empty() ? grant_headers : sess.piece_headers;
            }
            // Files of 64 MiB or less used to buffer the whole GET for up to
            // PQ1_TRANSFER_MS and drop it on timeout. Stream instead and fall
            // back to piece GETs as soon as the measured rate cannot finish in
            // time.
            FileStreamHydration hyd(artifact, fi, size, cat.Store(), quarantine);
            hyd.SetJobDir(HelperDir(cat));
            if (f.exists("sha384") && f["sha384"].isStr()) {
                Digest48 sha;
                if (Digest48::FromHex(f["sha384"].get_str(), sha, gerr)) hyd.SetExpectedSha384(sha);
            }
            if (f.exists("pieces_root") && f["pieces_root"].isStr()) {
                Digest48 root;
                if (Digest48::FromHex(f["pieces_root"].get_str(), root, gerr)) hyd.SetExpectedPiecesRoot(root);
            }
            FileStreamJobRecord rec;
            std::string jerr;
            bool resumed = LoadFileStreamJob(HelperDir(cat), artifact, fi, rec, jerr) && hyd.ApplyRecord(rec, jerr);
            if (!resumed) {
                uint32_t next = 0;
                while (quarantine.HasPiece(artifact, fi, next)) ++next;
                if (next > 0) {
                    FileStreamJobRecord scanned;
                    scanned.artifact = artifact;
                    scanned.file_index = fi;
                    scanned.expected_size = size;
                    scanned.next_piece = next;
                    scanned.resume_offset = uint64_t{next} * PIECE_SIZE;
                    resumed = hyd.ApplyRecord(scanned, jerr);
                }
            }
            const uint64_t live_before = cat.Store().ArtifactBytes(artifact);
            uint64_t streamed = std::min(hyd.Progress().bytes_ingested, size);
            uint64_t skip = resumed ? hyd.ResumeOffset() : 0;
            if (skip > size) skip = size;
            if (progress) {
                model_bytes = live_before + streamed;
                NoteRetrieveBytes(progress, model_bytes);
            }
            auto on_body = [&](Span<const unsigned char> chunk, std::string& berr) {
                if (automatic && !authorize_peer(sess.host, sess.port, sess.transport_pin, berr)) return false;
                Span<const unsigned char> body = chunk;
                if (skip > 0) {
                    if (static_cast<uint64_t>(body.size()) <= skip) {
                        skip -= body.size();
                        return true;
                    }
                    body = body.subspan(static_cast<size_t>(skip));
                    skip = 0;
                }
                if (!hyd.Feed(body, berr)) return false;
                streamed += body.size();
                if (streamed > size) streamed = size;
                if (progress) {
                    model_bytes = live_before + streamed;
                    NoteRetrieveBytes(progress, model_bytes);
                }
                return true;
            };
            // After Finish, live pieces are the committed bytes. Streamed
            // quarantine bytes already moved getmodeljob off 0 percent.
            auto note_stream_pieces = [&]() {
                if (!progress) return;
                model_bytes = cat.Store().ArtifactBytes(artifact);
                if (model_bytes < live_before + streamed) {
                    model_bytes = live_before + streamed;
                }
                NoteRetrieveBytes(progress, model_bytes);
            };
            int http_status = 0;
            bool fell_back = false;
            bool stream_read = true;
            if (!(resumed && streamed >= size && size > 0)) {
                stream_read = sess.ReadFileStream(freq, size, on_body, http_status, fell_back, gerr);
            }
            (void)http_status;
            if (!stream_read || fell_back) {
                if (fell_back) LogDebug(BCLog::MODELNET, "ModelNet whole-file fallback: artifact=%s file=%u quarantined_pieces=%u\n", artifact.Hex(), fi, hyd.Progress().next_piece);
                // Pieces split out of the stream are checked only against the
                // whole-file hash and pieces_root in Finish. Leave them in
                // quarantine: the piece retriever fetches each piece with its
                // proof, and an unchecked piece in the live store would be
                // skipped there and fail the file digest on every retry.
                note_stream_pieces();
                stream_ok = false;
                sess.Close();
                break;
            }
            const bool finished = hyd.Finish(gerr);
            // Finish can promote a prefix before a later live copy fails.
            note_stream_pieces();
            if (!finished || !hyd.IsAdvertisable()) {
                stream_ok = false;
                sess.Close();
                break;
            }
            if (progress) {
                progress->file_index.store(fi);
            }
            ++fi;
        }
        if (stream_ok && fi == static_cast<uint32_t>(man["files"].getValues().size())) {
            return install_download();
        }
    }

    uint32_t file_index = 0;
    for (const auto& f : man["files"].getValues()) {
        const uint64_t size = f["size"].getInt<uint64_t>();
        Digest48 pieces_root, sha;
        if (!Digest48::FromHex(f["pieces_root"].get_str(), pieces_root, err)) return false;
        if (!Digest48::FromHex(f["sha384"].get_str(), sha, err)) return false;
        const uint64_t n = size == 0 ? 0 : (size + PIECE_SIZE - 1) / PIECE_SIZE;
        if (progress) progress->file_index.store(file_index);
        if (!issue_grant(sess, file_index, err)) return false;
        sess.Close();
        std::vector<Digest48> leaves(n);
        std::vector<uint64_t> missing;
        missing.reserve(n);
        for (uint64_t i = 0; i < n; ++i) {
            if (stop && stop->load()) {
                err = "stopped";
                return false;
            }
            std::vector<unsigned char> raw;
            std::string skip_err;
            if (cat.Store().HasPiece(artifact, file_index, static_cast<uint32_t>(i)) &&
                cat.Store().GetPiece(artifact, file_index, static_cast<uint32_t>(i), raw, skip_err)) {
                leaves[i] = ChunkLeaf(i, raw);
                if (progress) {
                    progress->piece_index.store(static_cast<uint32_t>(i));
                    progress->pieces_committed.fetch_add(1);
                }
            } else {
                missing.push_back(i);
            }
        }
        TransferSession xfer(GlobalTransferCredits());
        std::mutex committed_mu;
        std::set<uint32_t> committed_pieces;
        auto note_piece_progress = [&](uint32_t idx) {
            bool first = false;
            {
                std::lock_guard<std::mutex> lock(committed_mu);
                first = committed_pieces.insert(idx).second;
            }
            if (!first || !progress) return;
            progress->piece_index.store(idx);
            progress->pieces_committed.fetch_add(1);
        };
        std::atomic<int> extra_ok{0};
        std::mutex rid_mu;
        std::map<uint32_t, std::vector<uint64_t>> piece_rid;
        auto remember_rid = [&](uint32_t idx, uint64_t rid) {
            piece_rid[idx].push_back(rid);
        };
        auto note_ok = [&](uint32_t idx, uint64_t useful, const std::string& winner = {}) {
            std::lock_guard<std::mutex> lock(rid_mu);
            auto it = piece_rid.find(idx);
            if (it != piece_rid.end()) xfer.NotePieceCommitted(it->second, useful);
            const auto cancels = CancelAfterCommit(xfer.Outstanding(), file_index, idx, winner);
            for (const auto& a : cancels) {
                (void)a;
            }
        };
        auto note_fail = [&](uint32_t idx) {
            std::lock_guard<std::mutex> lock(rid_mu);
            auto it = piece_rid.find(idx);
            if (it != piece_rid.end()) {
                for (uint64_t rid : it->second) xfer.NoteFailed(rid);
            }
        };
        auto observe_peer_fetch = [&](const std::string& ep, bool ok, uint64_t nbytes, const std::string& local_err) {
            PeerMetrics m;
            if (ok) {
                m.throughput_bps = std::max(1.0, double(nbytes) * 8.0);
                m.completed_pieces = 1;
            } else if (local_err.find("corrupt") != std::string::npos ||
                       local_err.find("proof") != std::string::npos) {
                m.invalid_piece_count = 1;
            } else {
                m.state = PeerXferState::FAILED;
                m.timeout_count = 1;
            }
            xfer.ObservePeer(ep, m);
        };
        // Declared after everything its threads use, so any return below joins
        // them before that state is destroyed.
        ThreadJoin extra_join;
        std::vector<SourceAvailability> sources;
        if (!missing.empty() && !extras.empty()) {
            auto add_av = [&](const std::string& eh, uint16_t eport) {
                Pq1Session av;
                configure_session(av, eh, eport);
                std::string aerr;
                if (!av.Connect(pq, eh, eport, aerr)) return;
                NativeRequest areq;
                NativeResponse aresp;
                areq.method = "POST";
                areq.path = std::string(MODEL_HTTP_ROOT) + "availability";
                areq.body = "{}";
                if (!av.Request(areq, aresp, aerr) || aresp.status != 200) return;
                UniValue aj;
                if (!aj.read(aresp.body)) return;
                PeerId pid;
                pid.endpoint = eh + ":" + std::to_string(eport);
                pid.netgroup = eh;
                if (aj.exists("service_id") && aj["service_id"].isStr()) {
                    pid.service_id = aj["service_id"].get_str();
                }
                // Peer data: the parser throws on a field of another type. Drop
                // this source's entries; the other sources keep the retrieve going.
                // One source per peer for this file: every entry of the answer
                // was a source of its own, under the netgroup and service_id it
                // named, and the pickers below walk every source for every piece.
                const size_t had = sources.size();
                try {
                    TakePeerAvailability(aj, pid, artifact, file_index, ConnNowMs(), sources);
                } catch (const std::exception&) {
                    sources.resize(had);
                }
            };
            add_av(host, port);
            for (const auto& ep : extras) {
                std::string eh;
                uint16_t eport = 0;
                if (SplitHostPort(ep, eh, eport)) add_av(eh, eport);
            }
            std::vector<uint32_t> miss32;
            for (auto i : missing) miss32.push_back(static_cast<uint32_t>(i));
            PickConfig pcfg;
            pcfg.rng_seed = static_cast<uint32_t>(file_index + 1) * 2654435761u;
            pcfg.max_assignments = static_cast<int>(missing.size() * 2 + 1);
            pcfg.credit = &GlobalTransferCredits();
            pcfg.now_ms = ConnNowMs();
            pcfg.max_per_netgroup = 8;
            {
                const auto existing = xfer.Metrics();
                for (const auto& src : sources) {
                    if (src.peer.endpoint.empty() || existing.count(src.peer.endpoint)) continue;
                    PeerMetrics seed;
                    xfer.ObservePeer(src.peer.endpoint, seed);
                }
            }
            const auto live_metrics = xfer.Metrics();
            const auto live_out = xfer.Outstanding();
            const auto picks = PickRarestFirst(file_index, static_cast<uint32_t>(n), miss32, sources, live_metrics, live_out, {}, pcfg);
            g_swarm.current_endgame.store(EndgameActive(missing.size(), missing.size() * PIECE_SIZE, pcfg));
            {
                std::vector<uint32_t> have;
                for (uint32_t i = 0; i < static_cast<uint32_t>(n); ++i) {
                    std::vector<unsigned char> raw;
                    std::string skip_err;
                    if (cat.Store().HasPiece(artifact, file_index, i) &&
                        cat.Store().GetPiece(artifact, file_index, i, raw, skip_err)) {
                        have.push_back(i);
                    }
                }
                const auto snap = SummarizeSwarm(file_index, static_cast<uint32_t>(n), have, sources, xfer.Metrics(), pcfg);
                g_swarm.min_rarity = snap.min_piece_sources;
                g_swarm.rare_1 = snap.pieces_with_1_source;
                g_swarm.rare_2 = snap.pieces_with_2_sources;
                std::lock_guard<std::mutex> lock(g_swarm.snap_mu);
                g_swarm.last_swarm_json = SwarmSnapshotJson(snap);
            }
            std::map<std::string, std::vector<uint64_t>> by_peer;
            for (const auto& a : picks) {
                uint64_t rid = 0;
                std::string rerr;
                if (!xfer.ReserveAndQueue(a.endpoint, file_index, a.piece_index, PIECE_SIZE, rid, rerr)) continue;
                xfer.NoteSent(rid);
                {
                    std::lock_guard<std::mutex> lock(rid_mu);
                    remember_rid(a.piece_index, rid);
                }
                by_peer[a.endpoint].push_back(a.piece_index);
                if (a.endgame_duplicate) g_swarm.duplicate_endgame_requests.fetch_add(1);
            }
            const std::string self = host + ":" + std::to_string(port);
            if (!by_peer.empty()) {
                std::set<uint64_t> extra_assigned;
                for (const auto& kv : by_peer) {
                    if (kv.first == self) continue;
                    for (uint64_t p : kv.second) extra_assigned.insert(p);
                }
                std::vector<uint64_t> leftover;
                leftover.reserve(missing.size());
                for (uint64_t i : missing) {
                    if (!extra_assigned.count(i)) leftover.push_back(i);
                }
                missing.swap(leftover);
                for (const auto& kv : by_peer) {
                    if (kv.first == self) continue;
                    std::string eh;
                    uint16_t eport = 0;
                    if (!SplitHostPort(kv.first, eh, eport)) continue;
                    extra_join.threads.emplace_back([&, eh, eport, assigned = kv.second, file_index, size, pieces_root]() {
                        Pq1Session xs;
                        configure_session(xs, eh, eport);
                        std::string xerr;
                        if (stop && stop->load()) {
                            xfer.Cancel();
                            return;
                        }
                        if (!xs.Connect(pq, eh, eport, xerr)) {
                            for (uint64_t i : assigned) note_fail(static_cast<uint32_t>(i));
                            PeerMetrics failm;
                            failm.state = PeerXferState::FAILED;
                            failm.timeout_count = 1;
                            xfer.ObservePeer(eh + ":" + std::to_string(eport), failm);
                            return;
                        }
                        if (!issue_grant(xs, file_index, xerr)) {
                            for (uint64_t i : assigned) note_fail(static_cast<uint32_t>(i));
                            PeerMetrics failm;
                            failm.state = PeerXferState::FAILED;
                            failm.timeout_count = 1;
                            xfer.ObservePeer(eh + ":" + std::to_string(eport), failm);
                            return;
                        }
                        for (uint64_t i : assigned) {
                            if (stop && stop->load()) {
                                xfer.Cancel();
                                return;
                            }
                            std::vector<unsigned char> raw;
                            std::vector<Digest48> proof;
                            uint64_t hs = size;
                            Digest48 hr = pieces_root;
                            if (fetch_one(xs, file_index, i, size, pieces_root, raw, proof, hs, hr, xerr)) {
                                extra_ok.fetch_add(1);
                                {
                                    std::lock_guard<std::mutex> lock(committed_mu);
                                    leaves[i] = ChunkLeaf(i, raw);
                                }
                                const std::string winner = eh + ":" + std::to_string(eport);
                                observe_peer_fetch(winner, true, raw.size(), {});
                                note_ok(static_cast<uint32_t>(i), raw.size(), winner);
                                note_piece_progress(static_cast<uint32_t>(i));
                            } else {
                                note_fail(static_cast<uint32_t>(i));
                                observe_peer_fetch(eh + ":" + std::to_string(eport), false, 0, xerr);
                            }
                        }
                    });
                }
            }
        }
        if (!missing.empty()) {
            const std::string self = host + ":" + std::to_string(port);
            for (uint64_t i : missing) {
                std::lock_guard<std::mutex> lock(rid_mu);
                if (piece_rid.count(static_cast<uint32_t>(i))) continue;
                uint64_t rid = 0;
                std::string rerr;
                if (xfer.ReserveAndQueue(self, file_index, static_cast<uint32_t>(i), PIECE_SIZE, rid, rerr)) {
                    xfer.NoteSent(rid);
                    remember_rid(static_cast<uint32_t>(i), rid);
                }
            }
            std::vector<std::unique_ptr<Pq1Session>> pool;
            for (int k = 0; k < PQ1_INFLIGHT_PIECES; ++k) {
                auto s = std::make_unique<Pq1Session>();
                configure_session(*s, host, port);
                std::string cerr;
                if (s->Connect(pq, host, port, cerr)) {
                    pool.push_back(std::move(s));
                } else if (pool.empty()) {
                    if (k + 1 >= 3) {
                        err = cerr.empty() ? "connect failed" : cerr;
                        return false;
                    }
                } else {
                    break;
                }
            }
            if (pool.empty()) {
                err = err.empty() ? "connect failed" : err;
                return false;
            }
            // Adaptive in-flight window. All pieces in flight share the link, so
            // with a fixed 8 x 4 MiB window a piece takes 32 MiB / rate: past the
            // 600 s request deadline below ~0.45 Mbit/s, where pieces that had
            // fully arrived were dropped and fetched again. Start at 2 and size
            // the window so it drains in PQ1_INFLIGHT_BUDGET_S at the measured
            // rate; a fast link reaches the full pool after its first piece.
            const int pool_n = static_cast<int>(pool.size());
            std::atomic<int> allowed{std::min(PQ1_INFLIGHT_START, pool_n)};
            std::atomic<int> active{0};
            std::atomic<uint64_t> done_bytes{0};
            const auto window_t0 = std::chrono::steady_clock::now();
            auto resize_window = [&]() {
                const double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - window_t0).count();
                if (secs <= 0.0) return;
                const double rate = static_cast<double>(done_bytes.load()) / secs;
                allowed.store(InflightWindowForRate(rate, pool_n));
            };
            if (progress) progress->inflight.store(allowed.load());
            std::atomic<size_t> next{0};
            std::atomic<bool> fail{false};
            std::mutex err_mu;
            auto worker = [&](Pq1Session& s) {
                while (!fail.load()) {
                    for (;;) {
                        if (fail.load() || (stop && stop->load())) return;
                        int a = active.load();
                        if (a < allowed.load() && active.compare_exchange_weak(a, a + 1)) break;
                        std::this_thread::sleep_for(std::chrono::milliseconds(50));
                    }
                    struct WindowRelease {
                        std::atomic<int>& n;
                        ~WindowRelease() { n.fetch_sub(1); }
                    } window_release{active};
                    (void)window_release;
                    const size_t slot = next.fetch_add(1);
                    if (slot >= missing.size()) return;
                    const uint64_t i = missing[slot];
                    std::vector<unsigned char> raw;
                    std::vector<Digest48> proof;
                    uint64_t hs = size;
                    Digest48 hr = pieces_root;
                    std::string local_err;
                    try {
                        if (!fetch_one(s, file_index, i, size, pieces_root, raw, proof, hs, hr, local_err)) {
                            note_fail(static_cast<uint32_t>(i));
                            observe_peer_fetch(host + ":" + std::to_string(port), false, 0, local_err);
                            std::lock_guard<std::mutex> lock(err_mu);
                            if (!fail.exchange(true)) err = local_err.empty() ? "piece fetch failed" : local_err;
                            return;
                        }
                    } catch (const std::exception& ex) {
                        note_fail(static_cast<uint32_t>(i));
                        std::lock_guard<std::mutex> lock(err_mu);
                        if (!fail.exchange(true)) err = std::string("retrieve exception: ") + ex.what();
                        return;
                    } catch (...) {
                        note_fail(static_cast<uint32_t>(i));
                        std::lock_guard<std::mutex> lock(err_mu);
                        if (!fail.exchange(true)) err = "piece thread exception";
                        return;
                    }
                    {
                        std::lock_guard<std::mutex> lock(committed_mu);
                        leaves[i] = ChunkLeaf(i, raw);
                    }
                    note_ok(static_cast<uint32_t>(i), raw.size(), host + ":" + std::to_string(port));
                    note_piece_progress(static_cast<uint32_t>(i));
                    done_bytes.fetch_add(raw.size());
                    resize_window();
                    if (progress) progress->inflight.store(allowed.load());
                }
            };
            std::vector<std::thread> threads;
            for (size_t k = 1; k < pool.size(); ++k) {
                Pq1Session* ps = pool[k].get();
                threads.emplace_back([worker, ps] { worker(*ps); });
            }
            worker(*pool[0]);
            for (auto& t : threads) t.join();
            if (progress) progress->inflight.store(0);
            if (fail.load()) {
                extra_join.Join();
                bool extras_have_rest = extra_ok.load() > 0;
                if (extras_have_rest) {
                    for (uint64_t i = 0; i < n; ++i) {
                        std::vector<unsigned char> raw;
                        std::string skip_err;
                        if (cat.Store().HasPiece(artifact, file_index, static_cast<uint32_t>(i)) &&
                            cat.Store().GetPiece(artifact, file_index, static_cast<uint32_t>(i), raw, skip_err)) {
                            leaves[i] = ChunkLeaf(i, raw);
                        } else {
                            extras_have_rest = false;
                            break;
                        }
                    }
                }
                if (extras_have_rest) {
                    if (progress) progress->peer_failovers.fetch_add(1);
                    err.clear();
                } else {
                    return false;
                }
            }
        }
        extra_join.Join();
        if (n > 0) {
            std::vector<uint32_t> leftover;
            for (uint64_t i = 0; i < n; ++i) {
                std::vector<unsigned char> raw;
                std::string skip_err;
                if (cat.Store().HasPiece(artifact, file_index, static_cast<uint32_t>(i)) &&
                    cat.Store().GetPiece(artifact, file_index, static_cast<uint32_t>(i), raw, skip_err)) {
                    leaves[i] = ChunkLeaf(i, raw);
                } else {
                    leftover.push_back(static_cast<uint32_t>(i));
                }
            }
            if (!leftover.empty()) {
                const std::string self = host + ":" + std::to_string(port);
                constexpr int kPickerReschedulePasses = modelnet::kPickerReschedulePasses;
                for (int pass = 0; pass < kPickerReschedulePasses && !leftover.empty(); ++pass) {
                PickConfig pcfg2;
                pcfg2.rng_seed = static_cast<uint32_t>(file_index + 3 + pass) * 2654435761u;
                pcfg2.max_assignments = static_cast<int>(leftover.size() * 2 + 1);
                pcfg2.credit = &GlobalTransferCredits();
                pcfg2.now_ms = ConnNowMs();
                pcfg2.max_per_netgroup = 8;
                const auto picks2 = PickRarestFirst(file_index, static_cast<uint32_t>(n), leftover, sources,
                                                    xfer.Metrics(), xfer.Outstanding(), {}, pcfg2);
                std::map<std::string, std::vector<uint32_t>> extra_left;
                for (const auto& a : picks2) {
                    if (a.endpoint.empty() || a.endpoint == self) continue;
                    extra_left[a.endpoint].push_back(a.piece_index);
                    uint64_t rid = 0;
                    std::string qerr;
                    if (xfer.ReserveAndQueue(a.endpoint, file_index, a.piece_index, PIECE_SIZE, rid, qerr)) {
                        xfer.NoteSent(rid);
                        std::lock_guard<std::mutex> lock(rid_mu);
                        remember_rid(a.piece_index, rid);
                    }
                }
                ThreadJoin left_join;
                const auto classified = xfer.Metrics();
                for (const auto& kv : extra_left) {
                    std::string eh;
                    uint16_t eport = 0;
                    if (!SplitHostPort(kv.first, eh, eport)) continue;
                    auto mit = classified.find(kv.first);
                    if (mit != classified.end()) {
                        const auto st = ClassifyPeer(mit->second);
                        if (st == PeerXferState::FAILED || st == PeerXferState::SNUBBED) continue;
                    }
                    left_join.threads.emplace_back([&, eh, eport, assigned = kv.second, file_index, size, pieces_root]() {
                        Pq1Session xs;
                        configure_session(xs, eh, eport);
                        std::string xerr;
                        if (!xs.Connect(pq, eh, eport, xerr)) {
                            for (uint32_t i : assigned) note_fail(i);
                            PeerMetrics failm;
                            failm.state = PeerXferState::FAILED;
                            failm.timeout_count = 1;
                            xfer.ObservePeer(eh + ":" + std::to_string(eport), failm);
                            return;
                        }
                        if (!issue_grant(xs, file_index, xerr)) {
                            for (uint32_t i : assigned) note_fail(i);
                            return;
                        }
                        for (uint32_t i : assigned) {
                            std::vector<unsigned char> raw;
                            std::vector<Digest48> proof;
                            uint64_t hs = size;
                            Digest48 hr = pieces_root;
                            if (fetch_one(xs, file_index, i, size, pieces_root, raw, proof, hs, hr, xerr)) {
                                extra_ok.fetch_add(1);
                                {
                                    std::lock_guard<std::mutex> lock(committed_mu);
                                    leaves[i] = ChunkLeaf(i, raw);
                                }
                                const std::string winner = eh + ":" + std::to_string(eport);
                                observe_peer_fetch(winner, true, raw.size(), {});
                                note_ok(i, raw.size(), winner);
                                note_piece_progress(i);
                            } else {
                                note_fail(i);
                                observe_peer_fetch(eh + ":" + std::to_string(eport), false, 0, xerr);
                            }
                        }
                    });
                }
                left_join.Join();
                std::vector<uint32_t> still;
                for (uint32_t i : leftover) {
                    std::vector<unsigned char> raw;
                    std::string skip_err;
                    if (cat.Store().HasPiece(artifact, file_index, i) &&
                        cat.Store().GetPiece(artifact, file_index, i, raw, skip_err)) {
                        leaves[i] = ChunkLeaf(i, raw);
                    } else {
                        still.push_back(i);
                    }
                }
                leftover.swap(still);
                }
                if (!leftover.empty()) {
                    Pq1Session s2;
                    configure_session(s2, host, port);
                    std::string rerr;
                    if (s2.Connect(pq, host, port, rerr) && issue_grant(s2, file_index, rerr)) {
                        for (uint32_t i : leftover) {
                            uint64_t rid = 0;
                            std::string qerr;
                            if (xfer.ReserveAndQueue(self, file_index, i, PIECE_SIZE, rid, qerr)) {
                                xfer.NoteSent(rid);
                                std::lock_guard<std::mutex> lock(rid_mu);
                                remember_rid(i, rid);
                            }
                            std::vector<unsigned char> raw;
                            std::vector<Digest48> proof;
                            uint64_t hs = size;
                            Digest48 hr = pieces_root;
                            std::string ferr;
                            if (fetch_one(s2, file_index, i, size, pieces_root, raw, proof, hs, hr, ferr)) {
                                leaves[i] = ChunkLeaf(i, raw);
                                note_ok(i, raw.size(), self);
                                observe_peer_fetch(self, true, raw.size(), {});
                                note_piece_progress(i);
                            } else {
                                note_fail(i);
                                observe_peer_fetch(self, false, 0, ferr);
                            }
                        }
                    }
                }
                {
                    PickConfig pcfg_end;
                    pcfg_end.now_ms = ConnNowMs();
                    std::vector<uint32_t> have;
                    for (uint32_t i = 0; i < static_cast<uint32_t>(n); ++i) {
                        std::vector<unsigned char> raw;
                        std::string skip_err;
                        if (cat.Store().HasPiece(artifact, file_index, i) &&
                            cat.Store().GetPiece(artifact, file_index, i, raw, skip_err)) {
                            have.push_back(i);
                        }
                    }
                    const auto snap = SummarizeSwarm(file_index, static_cast<uint32_t>(n), have, sources,
                                                    xfer.Metrics(), pcfg_end);
                    g_swarm.min_rarity = snap.min_piece_sources;
                    g_swarm.rare_1 = snap.pieces_with_1_source;
                    g_swarm.rare_2 = snap.pieces_with_2_sources;
                    std::lock_guard<std::mutex> lock(g_swarm.snap_mu);
                    g_swarm.last_swarm_json = SwarmSnapshotJson(snap);
                }
            }
        }
        if (size > 0) {
            size_t width = 1;
            while (width < n) width <<= 1;
            for (size_t i = n; i < width; ++i) leaves.push_back(ChunkPad(i));
            PieceIndex idx;
            idx.file_size = size;
            idx.pieces_root = pieces_root;
            idx.leaves = std::move(leaves);
            if (!cat.Store().SavePieceIndex(artifact, file_index, idx, err)) return false;
            if (!cat.VerifyFileDigest(artifact, file_index, sha, err)) return false;
        }
        ++file_index;
    }
    return install_download();
}

bool RetrieveFreeFromPeer(ModelCatalog& cat, Pq1Context& pq, const std::string& host, uint16_t port,
                          const Digest48& model_id, std::string& err, std::atomic<bool>* stop, const fs::path& pinfile,
                          RetrieveProgress* progress, const std::vector<std::string>& extra_peers)
{
    return RetrieveFreeFromPeerScoped(cat, pq, host, port, model_id, err, stop, pinfile,
                                      progress, extra_peers, /*automatic=*/false, /*active_artifact=*/nullptr,
                                      /*created_entry=*/nullptr);
}

int UnixRpcReplyTimeoutMs(const std::string& method)
{
    if (method == "waitformodelevent" || method == "importmodel" || method == "hostmodel" ||
        method == "getmodel" || method == "scanmodelwatch" || method == "executemodelimport" ||
        method == "importbtxpackage" || method == "exportmodelpath" || method == "loadmodel" ||
        method == "unloadmodel" || method == "generatemodel" || method == "removemodel") {
        return UNIX_RPC_LONG_REPLY_MS;
    }
    return UNIX_RPC_REPLY_MS;
}

bool HelperUnixMethodIsPublicSurface(const std::string& method)
{
    return method == "getmodelnetworkinfo" || method == "getmodelcryptoinfo" ||
           method == "getbtxpackagecapabilities" || method == "getsetupstatus" ||
           method == "checkmodelsetup" || method == "getevaluatedtransport" ||
           method == "hello";
}

bool JsonLeaksPrivateLocalState(const UniValue& v)
{
    if (v.isObject()) {
        for (const auto& k : v.getKeys()) {
            if (k == "local_paths" || k == "installation_directory" || k == "independent_trust_ref" ||
                k == "wallet_seed" || k == "hf_token" || k == "HUGGING_FACE_HUB_TOKEN" ||
                k == "aws_secret_access_key" || k == "secret_access_key") {
                return true;
            }
            if (JsonLeaksPrivateLocalState(v[k])) return true;
        }
    } else if (v.isArray()) {
        for (const auto& e : v.getValues()) {
            if (JsonLeaksPrivateLocalState(e)) return true;
        }
    }
    return false;
}

bool HelperRefusalFromError(const std::string& err, std::string& code, std::string& message)
{
    code.clear();
    message.clear();
    UniValue o;
    if (!o.read(err) || !o.isObject()) return false;
    if (!o.exists("code") || !o["code"].isStr() || !o.exists("message") || !o["message"].isStr()) return false;
    code = o["code"].get_str();
    message = o["message"].get_str();
    return !code.empty();
}

static bool UnixConnectedPeerMatchesPid(int fd, int64_t expected_pid, std::string& err)
{
#ifndef _WIN32
#if defined(__linux__) && defined(SO_PEERCRED)
    struct ucred peer {};
    socklen_t len = sizeof(peer);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) == 0 &&
        len == sizeof(peer) && peer.pid == expected_pid &&
        peer.uid == ::getuid()) return true;
#elif defined(__APPLE__) && defined(LOCAL_PEERPID)
    pid_t peer = 0;
    socklen_t len = sizeof(peer);
    if (::getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &peer, &len) == 0 &&
        len == sizeof(peer) && peer == expected_pid) return true;
#endif
#endif
    err = "helper Unix RPC peer is not the owned child";
    return false;
}

bool CallUnixRpc(const fs::path& socket_path, const std::string& method, const UniValue& params, UniValue& result, std::string& err, std::atomic<bool>* stop, int reply_timeout_ms, bool check_peer, int64_t expected_peer_pid)
{
#ifdef _WIN32
    (void)stop; (void)reply_timeout_ms; (void)check_peer; (void)expected_peer_pid;
    (void)socket_path; (void)method; (void)params; (void)result;
    err = "helper Unix RPC is not supported on this platform";
    return false;
#else
    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        err = "unix socket";
        return false;
    }
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    const std::string p = fs::PathToString(UnixRpcListenPath(socket_path));
    if (p.size() >= sizeof(addr.sun_path)) {
        err = "unix path too long";
        close(fd);
        return false;
    }
    std::strncpy(addr.sun_path, p.c_str(), sizeof(addr.sun_path) - 1);
    const bool supervisor_call = stop || reply_timeout_ms > 0;
    if (supervisor_call) {
        const int flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
            err = "unix nonblocking";
            close(fd);
            return false;
        }
    }
    const int connected = connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
    bool ready = connected == 0;
    if (!ready && supervisor_call && errno == EINPROGRESS &&
        WaitFd(fd, true, 1000, stop, err)) {
        int socket_error = 0;
        socklen_t len = sizeof(socket_error);
        ready = getsockopt(fd, SOL_SOCKET, SO_ERROR, &socket_error, &len) == 0 && socket_error == 0;
    }
    if (!ready) {
        err = "helper unix connect failed (btx-modeld not running)";
        close(fd);
        return false;
    }
    if ((expected_peer_pid > 0 && !UnixConnectedPeerMatchesPid(fd, expected_peer_pid, err)) ||
        (check_peer && !UnixConnectedPeerIsSelf(fd, err))) {
        close(fd);
        return false;
    }
    UniValue req(UniValue::VOBJ);
    req.pushKV("jsonrpc", "1.0");
    req.pushKV("id", "model");
    req.pushKV("method", method);
    req.pushKV("params", params);
    const std::string wire = req.write() + "\n";
    if (supervisor_call) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(1);
        size_t sent = 0;
        while (sent < wire.size()) {
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
                deadline - std::chrono::steady_clock::now());
            if (left.count() <= 0 || !WaitFd(fd, true, static_cast<int>(left.count()), stop, err)) {
                close(fd);
                return false;
            }
            const ssize_t n = ::send(fd, wire.data() + sent, wire.size() - sent, 0);
            if (n > 0) {
                sent += static_cast<size_t>(n);
            } else if (n == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
                err = "unix write";
                close(fd);
                return false;
            }
        }
    } else if (::send(fd, wire.data(), wire.size(), 0) < 0) {
        err = "unix write";
        close(fd);
        return false;
    }
    ::shutdown(fd, SHUT_WR);
    const int timeout_ms = reply_timeout_ms > 0 ? reply_timeout_ms : UnixRpcReplyTimeoutMs(method);
    const std::string raw = RecvUntil(fd, MAX_UNIX_RPC_REPLY, stop, timeout_ms);
    close(fd);
    UniValue reply;
    if (!reply.read(raw) || !reply.isObject()) {
        err = "helper reply json";
        return false;
    }
    if (reply.exists("error") && !reply["error"].isNull()) {
        err = reply["error"].write();
        return false;
    }
    result = reply["result"];
    return true;
#endif
}

namespace {

int ConnectTcpTimed(const addrinfo* ai, int timeout_ms)
{
    if (!ai) return -1;
    const int fd = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (fd < 0) return -1;
    const int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        close(fd);
        return -1;
    }
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        close(fd);
        return -1;
    }
    const int rc = ::connect(fd, ai->ai_addr, ai->ai_addrlen);
    if (rc != 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    if (rc != 0) {
        pollfd pfd{};
        pfd.fd = fd;
        pfd.events = POLLOUT;
        const int pr = poll(&pfd, 1, timeout_ms);
        if (pr <= 0) {
            close(fd);
            return -1;
        }
        int soerr = 0;
        socklen_t elen = sizeof(soerr);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &elen) != 0 || soerr != 0) {
            close(fd);
            return -1;
        }
    }
    fcntl(fd, F_SETFL, flags);
    return fd;
}

void HandleUnixFd(int cfd, ModelCatalog& cat, std::atomic<bool>* stop)
{
    const std::string raw = RecvUntil(cfd, MAX_RPC_BODY, stop);
    std::string body = raw;
    NativeRequest http;
    std::string perr;
    if (raw.rfind("POST", 0) == 0 || raw.rfind("GET", 0) == 0) {
        if (ParseHttpRequest(raw, http, perr)) body = http.body;
    }
    UniValue req;
    UniValue reply(UniValue::VOBJ);
    reply.pushKV("jsonrpc", "1.0");
    if (!req.read(body)) {
        UniValue e(UniValue::VOBJ);
        e.pushKV("code", "PARSE");
        e.pushKV("message", "invalid json");
        reply.pushKV("result", UniValue::VNULL);
        reply.pushKV("error", e);
    } else {
        if (req.exists("id")) reply.pushKV("id", req["id"]);
        UniValue result;
        std::string code, emsg;
        const std::string method = req.exists("method") && req["method"].isStr() ? req["method"].get_str() : "";
        // A long call holds its worker until it ends, up to 24 h for
        // waitformodelevent. Keep one of the PQ1_UNIX_WORKERS free for short
        // calls such as btxd's own getmodelnetworkinfo poll.
        static std::atomic<int> g_long_calls{0};
        const bool long_call{UnixRpcReplyTimeoutMs(method) == UNIX_RPC_LONG_REPLY_MS};
        bool busy{false};
        if (long_call && g_long_calls.fetch_add(1) >= PQ1_UNIX_WORKERS - 1) {
            g_long_calls.fetch_sub(1);
            busy = true;
            code = "HELPER_BUSY";
            emsg = std::to_string(PQ1_UNIX_WORKERS - 1) + " long helper call(s) already running; retry later";
        }
        struct Release {
            bool held;
            ~Release() { if (held) g_long_calls.fetch_sub(1); }
        } release{long_call && !busy};
        if (!busy && DispatchHelperRpc(cat, req, result, code, emsg, stop)) {
            if (HelperUnixMethodIsPublicSurface(method) && JsonLeaksPrivateLocalState(result)) {
                UniValue e(UniValue::VOBJ);
                e.pushKV("code", "PRIVATE_STATE_DENIED");
                e.pushKV("message", "public unix surface must not leak private local state");
                reply.pushKV("result", UniValue::VNULL);
                reply.pushKV("error", e);
            } else {
                reply.pushKV("result", result);
                reply.pushKV("error", UniValue::VNULL);
            }
        } else {
            UniValue e(UniValue::VOBJ);
            e.pushKV("code", code);
            e.pushKV("message", emsg);
            e.pushKV("schema_version", 2);
            reply.pushKV("result", UniValue::VNULL);
            reply.pushKV("error", e);
        }
    }
    const std::string out = reply.write() + "\n";
    ::send(cfd, out.data(), out.size(), 0);
    close(cfd);
}

/** Where a served PQ1 connection is, for a hand-over of its worker. */
enum Pq1ConnState : int {
    PQ1_CONN_IDLE,   //!< in the handshake or waiting for a request
    PQ1_CONN_BUSY,   //!< answering a request
    PQ1_CONN_RETIRE, //!< answering a request, then closes
    PQ1_CONN_CUT,    //!< closes now (`stop` is set)
};

/** The inbound PQ1 connection a worker is serving. Its I/O watches `stop`,
 *  which the daemon sets on shutdown or to hand an idle connection's worker
 *  to another address. `state` is a Pq1ConnState; `busy_since` is when the
 *  current request began. */
struct Pq1Served {
    uint32_t netgroup{0};
    std::chrono::steady_clock::time_point since{};
    std::atomic<bool> stop{false};
    std::atomic<int> state{PQ1_CONN_IDLE};
    std::atomic<std::chrono::steady_clock::rep> busy_since{0};
    bool handing_over{false};
};

/** `stop` also ends this connection when the daemon hands its worker to
 *  another address while it is idle. When it is busy, `served->state` makes
 *  it close once the response it is sending is out. */
void HandlePq1Fd(int cfd, ModelCatalog& cat, Pq1Context& pq, std::atomic<bool>* stop, const fs::path& pinfile,
                 uint32_t netgroup, const std::string& peer_addr, Pq1Served* served)
{
    SetPq1SocketOpts(cfd, true);
    SSL* ssl = SSL_new(static_cast<SSL_CTX*>(pq.SslCtx()));
    if (!ssl) {
        close(cfd);
        return;
    }
    SSL_set_fd(ssl, cfd);
    SSL_set_accept_state(ssl);
    std::string err;
    if (!SslHandshake(ssl, cfd, /*accept=*/true, PQ1_HANDSHAKE_MS, stop, err)) {
        // A handshake this side cut short is not the peer's failure.
        if (!(stop && stop->load())) CountUnauthAndBump(netgroup);
        SSL_free(ssl);
        close(cfd);
        return;
    }
    NegotiatedPq1 n;
    InspectNegotiated(ssl, n);
    if (!IsStrictPq1(n)) {
        CountUnauthAndBump(netgroup);
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(cfd);
        return;
    }
    Digest48 pin;
    if (!ExtractPeerTransportPin(ssl, pin, err)) {
        CountUnauthAndBump(netgroup);
        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(cfd);
        return;
    }
    if (!pq.AuthorizeSession(ssl, "", err)) {
        CountUnauthAndBump(netgroup);
        SSL_free(ssl);
        close(cfd);
        return;
    }
    (void)pinfile;
    // Inbound TOFU must not be keyed by IPv4 netgroup: every researcher
    // behind one NAT would collide and the server would close after
    // handshake (client sees truncated HTTP). Outbound clients still pin
    // host:port in Pq1Session::Connect.
    ClearUnauth(netgroup);
    int requests = 0;
    const auto conn_start = std::chrono::steady_clock::now();
    for (;;) {
        if (stop && stop->load()) break;
        if (requests >= PQ1_MAX_REQUESTS_PER_CONN) break;
        if (std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - conn_start)
                .count() >= PQ1_CONN_MAX_MS) {
            break;
        }
        if (served) {
            // Asked to hand the worker over while answering: the response is out, so close.
            int st = PQ1_CONN_BUSY;
            if (!served->state.compare_exchange_strong(st, PQ1_CONN_IDLE) && st != PQ1_CONN_IDLE) break;
        }
        const std::string raw = SslReadHttp(ssl, cfd, MAX_RPC_BODY + 8192, PQ1_IDLE_MS, stop);
        if (raw.empty()) break;
        if (served) {
            served->busy_since.store(std::chrono::steady_clock::now().time_since_epoch().count());
            // Handed over while idle: leave this request unanswered rather than cut its reply.
            int st = PQ1_CONN_IDLE;
            if (!served->state.compare_exchange_strong(st, PQ1_CONN_BUSY)) break;
        }
        ++requests;
        NativeRequest nreq;
        NativeResponse nresp;
        if (!Pq1AuthorizeIo(ssl, err)) break;
        if (!ParseHttpRequest(raw, nreq, err)) {
            nresp.status = 400;
            nresp.body = JsonError("BAD_HTTP", err);
        } else {
            nreq.peer_addr = peer_addr;
            nreq.peer_netgroup = std::to_string(netgroup);
            nreq.transport_pin = pin.Hex();
            try {
                HandleNativeRequest(cat, nreq, nresp);
            } catch (const std::exception&) {
                nresp = {};
                nresp.status = 400;
                nresp.content_type = "application/json";
                nresp.body = JsonError("BAD_JSON", "malformed request fields");
            }
        }
        if (requests >= PQ1_MAX_REQUESTS_PER_CONN) nresp.close_after = true;
        const int wto = (nreq.path.find("/pieces/") != std::string::npos || nresp.stream_verified_file)
                            ? PQ1_TRANSFER_MS : PQ1_IDLE_MS;
        if (!SslWriteAll(ssl, cfd, FormatHttpResponse(nresp), wto, stop, err)) break;
        if (nresp.stream_verified_file && nresp.body.empty() && nresp.status == 200 && nresp.stream_n_pieces > 0) {
            uint64_t sent = 0;
            bool stream_ok = true;
            for (uint32_t i = 0; i < nresp.stream_n_pieces; ++i) {
                if (stop && stop->load()) {
                    stream_ok = false;
                    break;
                }
                std::vector<unsigned char> bytes;
                std::vector<Digest48> proof;
                uint64_t fs = 0;
                std::string serr;
                if (!cat.GetVerifiedPiece(nresp.stream_artifact, nresp.stream_file_index, i, bytes, proof, fs, serr)) {
                    stream_ok = false;
                    break;
                }
                bool allow_seed = false;
                try {
                    allow_seed = AllowModelSeedBytes(cat, bytes.size());
                } catch (const std::exception&) {
                    allow_seed = false;
                }
                if (!allow_seed) {
                    stream_ok = false;
                    break;
                }
                // Check after the pacing above, which can wait for seconds.
                if (!FileStreamMayContinue(cat, nresp.stream_artifact, ModelNetAllowlistPeer(nreq))) {
                    stream_ok = false;
                    break;
                }
                if (!SslWriteAll(ssl, cfd, std::string(bytes.begin(), bytes.end()), PQ1_TRANSFER_MS, stop, err)) {
                    stream_ok = false;
                    break;
                }
                sent += bytes.size();
            }
            if (sent > 0) {
                std::string nerr;
                (void)cat.NoteUsefulBytes(nresp.stream_artifact, static_cast<int64_t>(sent), 0, nerr);
            }
            if (!stream_ok || sent != nresp.stream_file_size) break;
        }
        if (nresp.splice_tcp && pq.EnrolledRuntime()) break;
        if (nresp.splice_tcp && !nresp.splice_host.empty() && nresp.splice_port) {
            int dfd = -1;
            addrinfo hints{};
            hints.ai_socktype = SOCK_STREAM;
            hints.ai_family = AF_UNSPEC;
            addrinfo* res = nullptr;
            if (getaddrinfo(nresp.splice_host.c_str(), std::to_string(nresp.splice_port).c_str(), &hints, &res) == 0 && res) {
                for (addrinfo* ai = res; ai; ai = ai->ai_next) {
                    CService resolved;
                    if (!resolved.SetSockAddr(ai->ai_addr, ai->ai_addrlen) || IsForbiddenRelayAddr(resolved)) {
                        continue;
                    }
                    dfd = ConnectTcpTimed(ai, PQ1_RELAY_CONNECT_MS);
                    if (dfd >= 0) break;
                }
                freeaddrinfo(res);
            }
            if (dfd >= 0) {
                SetPq1SocketOpts(dfd, true);
                const auto splice_start = std::chrono::steady_clock::now();
                while (!stop || !stop->load()) {
                    if (std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - splice_start)
                            .count() >= PQ1_RELAY_SPLICE_MS) {
                        break;
                    }
                    const bool tls_pending = SSL_pending(ssl) > 0;
                    pollfd pf[2]{};
                    pf[0].fd = cfd;
                    pf[0].events = POLLIN;
                    pf[1].fd = dfd;
                    pf[1].events = POLLIN;
                    const int pr = poll(pf, 2, tls_pending ? 0 : 1000);
                    if (pr < 0) {
                        if (errno == EINTR) continue;
                        break;
                    }
                    if (pr == 0 && !tls_pending) continue;
                    if ((pf[0].revents & (POLLERR | POLLNVAL)) || (pf[1].revents & (POLLERR | POLLNVAL))) {
                        break;
                    }
                    unsigned char buf[16384];
                    // Claim before each read: all connections and both directions share the budget.
                    auto forward = [&](bool from_client) {
                        uint64_t granted;
                        bool pending = false;
                        {
                            std::lock_guard<std::mutex> lock(g_swarm.conn_mu);
                            const int64_t now = ConnNowMs();
                            granted = g_swarm.relays.ReserveForwardBytes(
                                nresp.splice_reservation_id, sizeof(buf), now);
                            RelayReservation current;
                            pending = granted == 0 &&
                                g_swarm.relays.Get(nresp.splice_reservation_id, current) &&
                                current.expiry_ms > now && current.bytes_pending > 0 &&
                                current.bytes_used < current.byte_ceiling;
                        }
                        if (granted == 0) {
                            if (!pending) return false;
                            // Another read can return unused allowance. Keep this connection alive
                            // within the existing splice deadline, without spinning on a ready fd.
                            std::this_thread::sleep_for(std::chrono::milliseconds(10));
                            return true;
                        }
                        const int n = from_client ? SSL_read(ssl, buf, static_cast<int>(granted))
                                                  : ::recv(dfd, buf, static_cast<size_t>(granted), 0);
                        if (n <= 0) {
                            bool retryable = false;
                            if (from_client) {
                                const int ssl_err = SSL_get_error(ssl, n);
                                retryable = (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE);
                            } else {
                                retryable = (n < 0 && (errno == EAGAIN || errno == EINTR));
                            }
                            {
                                std::lock_guard<std::mutex> lock(g_swarm.conn_mu);
                                (void)g_swarm.relays.FinishForwardBytes(
                                    nresp.splice_reservation_id, granted, 0, ConnNowMs());
                            }
                            return retryable;
                        }
                        size_t total_sent = 0;
                        bool write_ok = true;
                        if (from_client) {
                            while (total_sent < static_cast<size_t>(n)) {
                                const ssize_t w = ::send(dfd, buf + total_sent, static_cast<size_t>(n) - total_sent, 0);
                                if (w > 0) {
                                    total_sent += static_cast<size_t>(w);
                                    continue;
                                }
                                if (w < 0 && errno == EINTR) continue;
                                if (w < 0 && errno == EAGAIN) {
                                    pollfd wf{};
                                    wf.fd = dfd;
                                    wf.events = POLLOUT;
                                    if (poll(&wf, 1, 2000) > 0 && (wf.revents & POLLOUT)) continue;
                                }
                                write_ok = false;
                                break;
                            }
                        } else {
                            std::string write_err;
                            write_ok = SslWriteAll(ssl, cfd, std::string(reinterpret_cast<const char*>(buf), static_cast<size_t>(n)), 2000, stop, write_err);
                            if (write_ok) total_sent = static_cast<size_t>(n);
                        }
                        {
                            std::lock_guard<std::mutex> lock(g_swarm.conn_mu);
                            (void)g_swarm.relays.FinishForwardBytes(
                                nresp.splice_reservation_id, granted,
                                static_cast<uint64_t>(total_sent), ConnNowMs());
                        }
                        return write_ok && total_sent == static_cast<size_t>(n);
                    };
                    if ((tls_pending || (pf[0].revents & POLLIN)) && !forward(true)) break;
                    if ((pf[1].revents & POLLIN) && !forward(false)) break;
                    if (((pf[0].revents & POLLHUP) || (pf[1].revents & POLLHUP)) && SSL_pending(ssl) == 0) {
                        break;
                    }
                }
                close(dfd);
            }
            nresp.relay_conn.reset();
            {
                std::lock_guard<std::mutex> lock(g_swarm.conn_mu);
                g_swarm.relays.Expire(ConnNowMs());
            }
            break;
        }
    }
    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(cfd);
}

struct WorkerJob {
    int fd{-1};
    bool unix_rpc{false};
    uint32_t netgroup{0};
    std::string peer_addr;
    std::chrono::steady_clock::time_point accepted{};
};

} // namespace

static PreservationPolicy PolicyFromConfig(const HelperConfig& cfg)
{
    PreservationPolicy p;
    p.storage_quota_bytes = cfg.quota_bytes;
    if (!SeedModeFromName(cfg.seed, p.seed_mode)) p.seed_mode = SeedMode::AUTO;
    p.seed_upon_download = p.seed_mode == SeedMode::AUTO;
    p.preserve_rare = cfg.preserve_rare;
    p.follow_configured_peers = cfg.follow_peers;
    p.allow_encrypted = cfg.allow_encrypted;
    p.upload_bps = cfg.upload_bps;
    return p;
}

static bool CatalogHasVerifiedSeededRange(const ModelCatalog& cat)
{
    UniValue lst;
    if (!cat.List(lst) || !lst.exists("models") || !lst["models"].isArray()) return false;
    for (const auto& m : lst["models"].getValues()) {
        const bool seeded = m.exists("seeded") && m["seeded"].isBool() && m["seeded"].get_bool();
        const bool verified = m.exists("bytes_verified") && m["bytes_verified"].isBool() && m["bytes_verified"].get_bool();
        if (seeded && verified) return true;
    }
    return false;
}

static void RefreshAdvertisedHost(const ModelCatalog* cat)
{
    const uint64_t storage = g_runtime.effective_quota ? g_runtime.effective_quota :
                            (cat ? cat->QuotaBytes() : 0);
    const bool loopback = g_swarm.nat.status == ModelNatStatus::LOOPBACK;
    const bool host = g_swarm.host;
    const bool reach = g_swarm.reach.MayAdvertiseHost(host) ||
                        MayAdvertiseModelHost(host, g_runtime.public_host_reachable, loopback);
    const bool seeded = cat && CatalogHasVerifiedSeededRange(*cat);
    g_runtime.advertised_host = AutoHostShouldAdvertise(true, true, storage, seeded, reach);
    SetNodeModelHostAdvertised(g_runtime.advertised_host);
}

static void RefreshAutoStorage(HelperConfig& cfg, ModelCatalog* cat)
{
    g_runtime.storage_mode = cfg.storage_mode;
    g_runtime.demand_seed = cfg.seed == "auto";
    g_runtime.preserve_rare = cfg.preserve_rare;
    g_runtime.follow_peers = cfg.follow_peers;
    g_runtime.upload_bps = cfg.upload_bps;
    // The unix RPC workers copy watch_dir without a lock, and cfg.watch_dir
    // never changes after start. Write it only when it differs, so the 60 s
    // refresh does not free the string while a worker is reading it.
    if (const std::string watch{fs::PathToString(cfg.watch_dir)}; g_runtime.watch_dir != watch) {
        g_runtime.watch_dir = watch;
    }
    g_runtime.public_host_reachable = cfg.public_host_reachable;
    g_swarm.host = cfg.host;
    if (cfg.storage_mode == StorageMode::DISABLED) {
        cfg.quota_bytes = 0;
        g_runtime.effective_quota = 0;
        g_runtime.target_bytes = 0;
        if (cat) cat->SetQuotaBytes(0);
        RefreshAdvertisedHost(cat);
        return;
    }
    if (cfg.storage_mode == StorageMode::FIXED) {
        g_runtime.effective_quota = cfg.quota_bytes;
        g_runtime.target_bytes = cfg.quota_bytes;
        if (cat) cat->SetQuotaBytes(cfg.quota_bytes);
        RefreshAdvertisedHost(cat);
        return;
    }
    AutoStorageParams p;
    if (cfg.auto_cap_bytes) p.max_auto = cfg.auto_cap_bytes;
    if (cfg.free_space_reserve_bytes) p.reserve_override = cfg.free_space_reserve_bytes;
    FsStats fs;
    std::string err;
    if (!StatFilesystem(cfg.modeldir, fs, err)) {
        fs = {};
    }
    const uint64_t owned = cat ? cat->UsedBytes() + cat->ReservedBytes() : 0;
    const AutoQuotaResult q = ComputeAutoQuota(fs, p, owned);
    cfg.quota_bytes = q.effective_bytes;
    g_runtime.fs_capacity = fs.capacity;
    g_runtime.fs_available = fs.available;
    g_runtime.reserve_bytes = q.reserve_bytes;
    g_runtime.target_bytes = q.target_bytes;
    g_runtime.effective_quota = q.effective_bytes;
    if (cat) {
        cat->SetQuotaBytes(q.effective_bytes);
        std::string qerr;
        if (cat->UsedBytes() > q.effective_bytes) {
            (void)cat->EnforceQuota(0, qerr);
        }
    }
    RefreshAdvertisedHost(cat);
}


static void GossipSecurityOnSession(Pq1Session& sess, ModelCatalog& cat)
{
    try {
        const auto directory = security::ResolveSecurityDirectory(security::NativePath((HelperDir(cat) / "security").utf8string()));
        if (!security::fs::exists(directory / "root-pins.json")) return;
        security::Database db(directory);
        const auto policy = security::Policy::Load(db, security::NowMs());
        std::string recipient;
        for (const auto& [id, principal] : policy.principals) {
            if (principal.roles.contains("peer") && !principal.transport_pin.empty() &&
                principal.transport_pin == sess.transport_pin) {
                // An ambiguous enrollment is not resolved by map order.
                if (!recipient.empty()) return;
                recipient = id;
            }
        }
        if (recipient.empty()) return;
        NativeRequest request;
        request.method = "POST";
        request.path = std::string(MODEL_HTTP_ROOT) + "security/evidence";
        request.body = security::Canonical(security::MakePeerRequest(db, recipient, security::NowMs()));
        NativeResponse response;
        std::string error;
        // Public registry evidence is optional. Realm-scoped protective work
        // MUST still synchronize if the public evidence request fails.
        if (sess.Request(request, response, error) && response.status == 200 &&
            response.body.size() <= security::MAX_PEER_BYTES) {
            try { security::AcceptPeerResponse(db, security::Parse(response.body, security::MAX_PEER_BYTES),
                                               sess.transport_pin, security::NowMs()); }
            catch (...) { /* independent mesh attempt still follows */ }
        }
        // Signed, enrolled per-realm work/evidence overlay on the same PQ1 session.
        // No new socket or daemon; no private prompt or wallet data is sent.
        try {
            NativeRequest mesh;
            mesh.method = "POST";
            mesh.path = std::string(MODEL_HTTP_ROOT) + "security/mesh";
            mesh.body = security::Canonical(security::MeshRequest(db, recipient, security::NowMs()));
            NativeResponse reply;
            std::string why;
            if (sess.Request(mesh, reply, why) && reply.status == 200 &&
                reply.body.size() <= security::MAX_MESH_PACKET)
                security::MeshAccept(db, security::Parse(reply.body, security::MAX_MESH_PACKET),
                                     sess.transport_pin, security::NowMs());
        } catch (...) { /* policy and signed errors fail closed without stopping money */ }
    } catch (...) {
        // No trust-on-first-use, no policy download, no spend, no node failure.
    }
}

static void GossipPexOnSession(Pq1Session& sess, ModelCatalog& cat, const std::string& endpoint)
{
    (void)cat;
    NativeRequest pexreq;
    NativeResponse pexresp;
    pexreq.method = "POST";
    pexreq.path = std::string(MODEL_HTTP_ROOT) + "ext/pex";
    const int64_t now = static_cast<int64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
    {
        std::lock_guard<std::mutex> lock(g_swarm.pex_mu);
        pexreq.body = g_swarm.pex.Advertise(now, PEX_MAX_RECORDS_PER_MESSAGE).write();
    }
    std::string perr;
    if (!sess.Request(pexreq, pexresp, perr) || pexresp.status != 200) return;
    UniValue pexj;
    if (!pexj.read(pexresp.body) || !pexj.isObject()) return;
    std::vector<ProviderHint> acc;
    std::string ierr;
    {
        std::lock_guard<std::mutex> lock(g_swarm.pex_mu);
        (void)g_swarm.pex.Ingest(endpoint, pexj, now, acc, ierr);
        g_swarm.pex_received.store(g_swarm.pex.Stats().received);
        g_swarm.pex_accepted.store(g_swarm.pex.Stats().accepted);
        g_swarm.providers_known = static_cast<int>(g_swarm.pex.Recent(now).size());
    }
}

// Search records the participation tick stored but has not saved yet, and when
// it last saved them. Both under g_search_mu.
static bool g_search_gossip_unsaved{false};
static int64_t g_search_gossip_saved_ms{0};

// g_search_mu must be held. Each save writes the whole index, and a peer
// decides how often its reply holds a new record: save what the tick stored at
// most once per interval, or at once with `force`. A clock that went back
// saves at once.
static bool SaveGossipSearchIndexLocked(ModelCatalog& cat, int64_t now_ms, bool force)
{
    if (!g_search_gossip_unsaved) return false;
    if (!force && g_search_gossip_saved_ms != 0 && now_ms >= g_search_gossip_saved_ms &&
        now_ms - g_search_gossip_saved_ms < SEARCH_GOSSIP_SAVE_INTERVAL_MS) {
        return false;
    }
    g_search_gossip_saved_ms = now_ms;
    std::string save_err;
    if (!g_search_idx.Save(HelperDir(cat) / "search-index.json", save_err)) return false;
    g_search_gossip_unsaved = false;
    return true;
}

bool FlushGossipSearchIndex(ModelCatalog& cat, int64_t now_ms, bool force)
{
    std::lock_guard<std::mutex> lock(g_search_mu);
    return SaveGossipSearchIndexLocked(cat, now_ms, force);
}

UniValue PeerBountySearchCards(const UniValue& reply, int64_t now_ms)
{
    // A peer's reply carries each hit twice: as an unsigned result card and as
    // its signed record. Take only records that parse, verify and are BOUNTY
    // records, as searchmodels does with a peer's records. The raw cards used
    // to be passed on as they came, and a card whose object_kind was not a
    // string threw and failed the whole search. The signature does not cover
    // bounty_id; publishbounty signs the record with model_id set from it, so a
    // bounty_id that is not the signed model_id is not the publisher's.
    UniValue cards(UniValue::VARR);
    if (!reply.isObject() || !reply.exists("records") || !reply["records"].isArray()) return cards;
    for (const auto& recj : reply["records"].getValues()) {
        if (!recj.isObject()) continue;
        ModelSearchRecord rec;
        std::string err;
        if (!SearchRecordFromJson(recj, rec, err) || rec.object_kind != "BOUNTY" ||
            rec.bounty_id != rec.model_id.Hex() || !VerifySearchRecord(rec, now_ms, err)) {
            continue;
        }
        rec.signed_ok = true;
        cards.push_back(SearchRecordToJson(rec));
    }
    return cards;
}

bool StoreGossipSearchReply(ModelCatalog& cat, const UniValue& reply, const std::string& endpoint, int64_t now_ms)
{
    EnsureEconomy(cat);
    if (!reply.isObject() || !reply.exists("records") || !reply["records"].isArray()) return false;
    std::lock_guard<std::mutex> lock(g_search_mu);
    int taken = 0;
    for (const auto& recj : reply["records"].getValues()) {
        if (taken >= 16) break;
        if (!recj.isObject()) continue;
        ModelSearchRecord rec;
        std::string ierr;
        if (!SearchRecordFromJson(recj, rec, ierr) || !VerifySearchRecord(rec, now_ms, ierr)) continue;
        const ModelSearchRecord* existing = g_search_idx.Get(rec.model_id);
        if (existing && existing->signed_ok && existing->signer_id == rec.signer_id &&
            existing->metadata_sequence == rec.metadata_sequence) {
            continue;
        }
        if (!g_search_idx.Put(rec, now_ms, ierr, endpoint)) continue;
        AfterIndexPut(rec, now_ms);
        g_search_gossip_unsaved = true;
        ++taken;
    }
    return SaveGossipSearchIndexLocked(cat, now_ms, /*force=*/false);
}

// The participation tick already holds a verified PQ1 session. Pull that
// peer's local search index with the same ext/search the RPCs use. An empty
// query_id skips the peer's duplicate-query cache, and the offset walks a
// long index across ticks. Records still have to verify before they are stored.
static void GossipSearchOnSession(Pq1Session& sess, ModelCatalog& cat, const std::string& endpoint)
{
    static std::mutex offset_mu;
    static std::map<std::string, int> offsets;
    int offset = 0;
    {
        std::lock_guard<std::mutex> lock(offset_mu);
        const auto it = offsets.find(endpoint);
        if (it != offsets.end()) offset = it->second;
    }
    NativeRequest req;
    NativeResponse resp;
    req.method = "POST";
    req.path = std::string(MODEL_HTTP_ROOT) + "ext/search";
    UniValue body(UniValue::VOBJ);
    body.pushKV("text", "");
    body.pushKV("limit", 16);
    body.pushKV("offset", offset);
    body.pushKV("ttl", 1);
    body.pushKV("scope", "LOCAL");
    req.body = body.write();
    std::string err;
    if (!sess.Request(req, resp, err) || resp.status != 200 || resp.body.size() > MAX_RPC_BODY) return;
    UniValue reply;
    if (!reply.read(resp.body) || !reply.isObject() || !reply.exists("records") || !reply["records"].isArray()) return;
    (void)StoreGossipSearchReply(cat, reply, endpoint, ConnNowMs());
    const bool more = reply.exists("truncated") && reply["truncated"].isBool() && reply["truncated"].get_bool();
    std::lock_guard<std::mutex> lock(offset_mu);
    offsets[endpoint] = NextGossipSearchOffset(offset, reply["records"].size(), more);
}

static void TryPreserveRareTick(ModelCatalog& cat, Pq1Context& pq, const fs::path& pinfile, std::atomic<bool>* stop)
{
    const auto pol = cat.Policy();
    const bool follow = pol.follow_configured_peers && pol.seed_mode == SeedMode::AUTO && pol.storage_quota_bytes > 0;
    const bool preservation_permitted = !pol.preserve_rare || PreservationPermitted(cat);
    const bool rare = pol.preserve_rare && preservation_permitted;
    const uint64_t spare = pol.storage_quota_bytes > cat.UsedBytes() ? pol.storage_quota_bytes - cat.UsedBytes() : 0;
    // Peer authentication and family observation also run for storage-disabled
    // observers. Storage policy is checked only before acquiring any bytes.
    RefreshLocalPex(cat);
    std::set<Digest48> local;
    UniValue listed;
    cat.List(listed);
    if (listed.exists("models")) {
        for (const auto& m : listed["models"].getValues()) {
            Digest48 id;
            std::string e;
            if (m["bytes_verified"].isTrue() && m["incomplete"].isBool() && !m["incomplete"].get_bool() &&
                m["model_id"].isStr() && Digest48::FromHex(m["model_id"].get_str(), id, e)) local.insert(id);
        }
    }
    {
        UniValue comm;
        ReadJsonFile(HelperDir(cat) / "community.json", comm);
        if (comm.exists("stopped_preservation")) {
            for (const auto& x : comm["stopped_preservation"].getValues()) {
                if (!x.isStr()) continue;
                local.insert(CommunityLocalId(x.get_str()));
            }
        }
    }
    std::map<std::string, PreserveCandidate> seen;
    std::vector<std::string> peers = cat.Peers();
    AppendPexGossipEndpoints(peers, /*self=*/{});
    if (peers.empty()) { PersistNativeParticipation(cat); return; }
    static std::atomic<size_t> peer_cursor{0};
    const size_t n = peers.size();
    const size_t visit = std::min<size_t>(4, n);
    const size_t start = peer_cursor.fetch_add(visit) % n;
    for (size_t i = 0; i < visit; ++i) {
        const std::string& endpoint = peers[(start + i) % n];
        if (stop && stop->load()) return;
        std::string host;
        uint16_t port = 0;
        if (!SplitHostPort(endpoint, host, port)) continue;
        Pq1Session sess;
        std::string err;
        sess.stop = stop;
        sess.pinfile = pinfile;
        // Loopback is only for explicitly configured local test/owner peers.
        const auto configured = cat.Peers();
        sess.allow_loopback = std::find(configured.begin(), configured.end(), endpoint) != configured.end();
        sess.operator_named = sess.allow_loopback;
        sess.handshake_ms = 3000;
        sess.io_ms = 3000;
        if (!sess.Connect(pq, host, port, err)) continue;
        NativeRequest req;
        NativeResponse resp;
        req.method = "POST";
        req.path = std::string(MODEL_HTTP_ROOT) + "availability";
        req.body = "{}";
        if (!sess.Request(req, resp, err) || resp.status != 200) continue;
        UniValue body;
        if (!body.read(resp.body) || !body.isObject()) continue;
        const bool chain_matches = NativeAvailabilityMatchesNetwork(body, g_native_network);
        // Explicit contacts remain usable by an intentional getmodel call, but
        // no wrong-chain/legacy response can authorize automatic acquisition.
        if (!chain_matches) continue;
        // Keep the chain check if the availability response closed the socket
        // or PEX needs to reconnect before this observation is recorded.
        sess.required_network = g_native_network;
        sess.network_verified = sess.ssl != nullptr;
        GossipPexOnSession(sess, cat, endpoint);
        GossipSecurityOnSession(sess, cat);
        GossipSearchOnSession(sess, cat, endpoint);
        const UniValue models = (body.exists("local") && body["local"].exists("models")) ? body["local"]["models"] : UniValue(UniValue::VARR);
        if (!models.isArray() || models.size() > 4096) continue;
        NativePeerObservation observation;
        observation.endpoint = endpoint;
        observation.network = g_native_network;
        observation.transport_pin = sess.transport_pin;
        observation.observed_at_ms = ConnNowMs();
        std::map<std::string, PreserveCandidate> peer_candidates;
        for (const auto& m : models.getValues()) {
            if (!m.isObject() || !m["model_id"].isStr() || !m["seeded"].isTrue()) continue;
            Digest48 id;
            std::string e;
            if (!Digest48::FromHex(m["model_id"].get_str(), id, e)) continue;
            if (GlobalSafety().SubjectBlocked(id.Hex())) continue;
            const std::string adm = (m.exists("admission") && m["admission"].isStr()) ? m["admission"].get_str() : "";
            if (adm == "FAILED" || adm == "NOT_RUN_RESOURCE_LIMIT") continue;
            const std::string key = id.Hex();
            if (!RecordNativeAdvertisedModel(observation, key) || peer_candidates.count(key)) continue;
            PreserveCandidate c;
            c.model_id = id;
            try { c.bytes = m["bytes"].isNum() ? m["bytes"].getInt<uint64_t>() : 0; }
            catch (const std::exception&) { continue; }
            c.observed_sources = 1;
            c.peer = endpoint;
            c.admission = AdmissionLevel::BYTES_VERIFIED;
            c.encrypted = (adm == "ENCRYPTED_UNQUALIFIED");
            peer_candidates.emplace(key, std::move(c));
        }
        bool recorded = false;
        if (observation.transport_pin.size() == 96) {
            std::lock_guard<std::mutex> lock(g_native_peers_mu);
            for (auto it = g_native_peers.begin(); it != g_native_peers.end();) {
                if (!NativePeerObservationFresh(it->second, observation.observed_at_ms)) it = g_native_peers.erase(it);
                else ++it;
            }
            if (g_native_peers.count(endpoint) || g_native_peers.size() < 128) {
                g_native_peers[endpoint] = std::move(observation);
                recorded = true;
            }
        }
        // Candidate selection must use exactly the bounded, retained peer/model
        // observations that the retrieval worker can authorize later.
        if (recorded) for (auto& [key, candidate] : peer_candidates) {
            const auto [found, inserted] = seen.try_emplace(key, std::move(candidate));
            if (!inserted) ++found->second.observed_sources;
        }
    }
    PersistNativeParticipation(cat);
    if (!AutomaticAcquisitionAllowed(pol, preservation_permitted) || spare == 0) return;
    std::vector<PreserveCandidate> observed;
    observed.reserve(seen.size());
    for (auto& kv : seen) observed.push_back(kv.second);
    PreserveCandidate pick;
    bool got = false;
    if (follow) {
        got = SelectPeerFollow(observed, local, spare, pol, pick);
    }
    if (!got && rare) {
        got = SelectPreserveRare(observed, local, spare, pol, pick, static_cast<int64_t>(std::time(nullptr)));
    }
    if (!got) return;
    std::string err;
    // The pick fits what the peer said; the quota of the store can be smaller
    // than the policy's, and the size is only the peer's word: do not evict.
    if (!cat.EnforceQuota(pick.bytes, err, /*may_evict=*/false)) return;
    {
        std::string admission_code;
        if (!LivePathAllowed(pick.model_id.Hex(), false, admission_code)) return;
    }
    // Reuse the durable, cancellable retrieval worker. Discovery keeps running
    // throughout a large transfer; only one automatic transfer runs at a time.
    (void)EnqueueRetrieve(cat, pick.model_id, stop, /*automatic=*/true);
}

int RunModelDaemon(HelperConfig cfg, std::atomic<bool>* stop)
{
#if defined(__linux__)
    // btxd sets this when it spawns the helper. If btxd crashes, the kernel
    // delivers SIGTERM so the helper does not keep the model port.
    if (std::getenv("BTX_HELPER_PARENT_WATCH") != nullptr) {
        if (prctl(PR_SET_PDEATHSIG, SIGTERM) == 0 && getppid() == 1) {
            std::cerr << "btx-modeld: parent already exited\n";
            return 1;
        }
    }
#endif
    SetPwcChain(cfg.pwc_chain);
    SetPwcQualificationRegistryPath(cfg.qualification_file);
    SetModelUploadBook(cfg.commercial_book);
    std::signal(SIGPIPE, SIG_IGN);
    std::atomic<bool> local_stop{false};
    if (!stop) stop = &local_stop;
#if !defined(__linux__) && !defined(WIN32)
    // No PR_SET_PDEATHSIG here, so poll for the parent instead: once btxd is
    // gone the helper is reparented and stops as on SIGTERM, so a crashed btxd
    // does not leave it holding the model socket and port.
    struct ParentWatch {
        std::atomic<bool> done{false};
        std::thread thread;
        ~ParentWatch()
        {
            done = true;
            if (thread.joinable()) thread.join();
        }
    } parent_watch;
    if (std::getenv("BTX_HELPER_PARENT_WATCH") != nullptr) {
        const pid_t parent{getppid()};
        if (parent == 1) {
            std::cerr << "btx-modeld: parent already exited\n";
            return 1;
        }
        parent_watch.thread = std::thread([&done = parent_watch.done, stop, parent] {
            while (!done.load() && !stop->load()) {
                if (getppid() != parent) {
                    std::cerr << "btx-modeld: parent exited, stopping\n";
                    stop->store(true);
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(200));
            }
        });
    }
#endif
    struct ClearSeedPace {
        ~ClearSeedPace() { g_seed_pace_stop = nullptr; }
    } clear_seed_pace;
    (void)clear_seed_pace;
    g_seed_pace_stop = stop;
    fs::create_directories(cfg.modeldir);
    // Two helpers here would each keep their own copy of the catalog, the
    // search index and the job list, and the last one to save would drop what
    // the other one added. It happens when two btxd share one -modeldir.
    if (util::LockDirectory(cfg.modeldir, "modeld.lock", /*probe_only=*/false) != util::LockResult::Success) {
        std::cerr << "btx-modeld: cannot lock " << fs::PathToString(cfg.modeldir)
                  << "; another btx-modeld is probably using it\n";
        return 2;
    }
    struct UnlockModelDir {
        const fs::path dir;
        ~UnlockModelDir() { UnlockDirectory(dir, "modeld.lock"); }
    } unlock_modeldir{cfg.modeldir};
    if (cfg.rpc_socket.empty()) cfg.rpc_socket = cfg.modeldir / "modeld.sock";
    if (cfg.tls_cert.empty()) cfg.tls_cert = cfg.modeldir / "tls" / "cert.pem";
    if (cfg.tls_key.empty()) cfg.tls_key = cfg.modeldir / "tls" / "key.pem";
    cfg.public_host_reachable = false;
    RefreshAutoStorage(cfg, nullptr);

    std::string crypto_error;
    if (!ConfigurePq1CryptoRuntime(cfg.crypto_manifest, crypto_error)) {
        std::cerr << "model subsystem fail-closed: " << crypto_error << "\n";
        return 2;
    }
    if (!cfg.crypto_manifest.empty()) {
        // Enrolled endpoints never leak private catalogue activity into public
        // discovery or accept a public TCP relay as an authenticated route.
        cfg.relay = false;
        cfg.follow_peers = false;
        cfg.lan_discovery = false;
    }
    Pq1Context pq;
    if (!pq.Ready()) {
        std::cerr << "model subsystem fail-closed: strict PQ1 unavailable: " << pq.Error() << "\n";
        std::cerr << "monetary BTX remains independently operational. exiting 2.\n";
        return 2;
    }
    std::string err;
    if (!pq.EnrolledRuntime()) {
        if (!EnsureMlDsaTlsFiles(cfg.tls_cert, cfg.tls_key, err)) {
            std::cerr << "model subsystem fail-closed: " << err << "\n";
            return 2;
        }
        std::ifstream cf(cfg.tls_cert), kf(cfg.tls_key);
        const std::string cert_pem((std::istreambuf_iterator<char>(cf)), std::istreambuf_iterator<char>());
        const std::string key_pem((std::istreambuf_iterator<char>(kf)), std::istreambuf_iterator<char>());
        if (!pq.LoadSelfSignedMlDsa(cert_pem, key_pem, err)) {
            std::cerr << "model subsystem fail-closed: " << err << "\n";
            return 2;
        }
    }

    ModelCatalog cat(cfg.modeldir, cfg.quota_bytes);
    // This process owns catalogue mutations. capabilityd does not replay the journal.
    cat.RecoverImportJournal();
    // Nor does it sweep staging. The catalog constructor does not either:
    // capabilityd builds a ModelCatalog and must leave staging in place.
    if (const size_t removed{cat.RemoveLeftoverImportStaging()}) {
        LogPrintf("btx-modeld: removed the staging of %u import(s) that did not finish\n", static_cast<unsigned>(removed));
    }
    BindModelEventLayer(cfg.modeldir);
    EnsureCloudLoaded(cat);
    LoadRetrieveJobs(cat);
    RefreshAutoStorage(cfg, &cat);
    for (const auto& p : cfg.peers) cat.AddPeer(p);
    cat.SetPolicy(PolicyFromConfig(cfg));
    {
        std::string perr;
        WriteJsonFile(cfg.modeldir / "policy.json", PolicyToJson(cat.Policy()), perr);
        std::vector<unsigned char> pk, sk;
        Digest48 publisher_id;
        (void)EnsureDefaultPublisherIdentity(cfg.modeldir, pk, sk, publisher_id, perr);
    }
    // Load the search index, aliases, feed and campaigns before anyone can ask.
    // The calls that only read them do not load them, and would answer as if
    // this node had none until some other call did.
    EnsureEconomy(cat);
    const int unix_fd = ListenUnix(cfg.rpc_socket, err);
    if (unix_fd < 0) {
        std::cerr << err << "\n";
        return 2;
    }
    int tcp_fd = -1;
    if (!cfg.bind.empty()) {
        tcp_fd = ListenTcp(cfg.bind, err);
        if (tcp_fd < 0) {
            std::cerr << "btx-modeld: PQ1 bind " << cfg.bind << " failed (" << err
                      << "); unix RPC continues, hosting stays NAT-limited\n";
            cfg.public_host_reachable = false;
            tcp_fd = -1;
            err.clear();
        }
    }
    g_swarm.bind = cfg.bind;
    g_swarm.relay = cfg.relay;
    g_swarm.host = cfg.host;
    g_native_network = cfg.pwc_chain;
    g_native_lan_error.clear();
    g_native_acquired.store(0);
    {
        std::lock_guard<std::mutex> lock(g_native_peers_mu);
        g_native_peers.clear();
    }
    std::string lan_host;
    uint16_t lan_port = 0;
    if (cfg.lan_discovery && tcp_fd >= 0 && SplitListenBind(cfg.bind, lan_host, lan_port)) {
        g_native_lan_enabled.store(g_native_lan.Open(cfg.pwc_chain, lan_host, lan_port, g_native_lan_error));
        if (!g_native_lan_enabled.load()) LogPrintf("model LAN discovery: %s\n", g_native_lan_error);
    } else {
        g_native_lan_enabled.store(false);
    }
    PersistNativeParticipation(cat);
    StartRetrieveWorkers(cat);
    g_swarm.pex.NoteSelf(cfg.bind);
    if (tcp_fd >= 0) {
        g_swarm.nat = AttemptModelPortMap(cfg.bind, cfg.natpmp);
        const bool mapped = g_swarm.nat.status == ModelNatStatus::MAPPED;
        cfg.public_host_reachable = mapped;
        g_runtime.public_host_reachable = mapped;
        g_swarm.reach.SetListen(cfg.bind);
        if (mapped) g_swarm.reach.SetMapped(g_swarm.nat.external);
        RefreshAdvertisedHost(&cat);
    } else {
        g_swarm.nat.status = ModelNatStatus::DISABLED;
        cfg.public_host_reachable = false;
        RefreshAdvertisedHost(&cat);
    }
    const fs::path pinfile = cfg.modeldir / "tls" / "pins.json";
    std::mutex unix_qmu;
    std::mutex pq1_qmu;
    std::condition_variable unix_qcv;
    std::condition_variable pq1_qcv;
    std::queue<WorkerJob> unix_jobs;
    std::deque<WorkerJob> pq1_jobs;
    // Connections that hold a PQ1 worker now. Guarded by pq1_qmu, like pq1_jobs.
    std::vector<Pq1Served*> pq1_served;
    auto pq1_held = [&] {
        std::map<uint32_t, int> held;
        for (const Pq1Served* s : pq1_served) ++held[s->netgroup];
        return held;
    };
    auto pq1_waiting = [&] {
        std::vector<uint32_t> waiting;
        for (const WorkerJob& j : pq1_jobs) waiting.push_back(j.netgroup);
        return waiting;
    };
    // Closes the waiting connections whose peer has gone or has waited past a
    // client's handshake timeout: serving them would only fail the handshake
    // and count it against the address. Returns the netgroups of the others
    // whose peer has started its handshake. Caller holds pq1_qmu.
    auto pq1_waiting_started = [&] {
        std::vector<uint32_t> started;
        const auto now = std::chrono::steady_clock::now();
        for (auto it = pq1_jobs.begin(); it != pq1_jobs.end();) {
            // The accepted socket still blocks, and MSG_DONTWAIT is 0 on Windows:
            // poll first, and peek only at a readable socket.
            pollfd pfd{};
            pfd.fd = it->fd;
            pfd.events = POLLIN;
            const bool readable = ::poll(&pfd, 1, 0) > 0;
            char b;
            // Readable with nothing to peek: the peer has closed, or the socket failed.
            if ((readable && ::recv(it->fd, &b, 1, MSG_PEEK) <= 0) ||
                now - it->accepted >= std::chrono::milliseconds(PQ1_HANDSHAKE_MS)) {
                close(it->fd);
                GlobalConnLimits().ReleaseInbound(it->netgroup);
                it = pq1_jobs.erase(it);
                continue;
            }
            if (readable) started.push_back(it->netgroup);
            ++it;
        }
        return started;
    };
    // R10-03: when every worker is taken and a connection that has started its
    // handshake waits, the netgroup that Pq1WorkerDonor names gives one
    // connection up: an idle one (its longest served) if it has one, else the
    // one whose request began first, which closes once its response is out.
    // Paced uploads finish in the order they began. One hand-over at a time.
    auto pq1_share_workers = [&] {
        std::lock_guard<std::mutex> lock(pq1_qmu);
        if (pq1_jobs.empty() || pq1_served.size() < static_cast<size_t>(PQ1_HTTP_WORKERS)) return;
        for (const Pq1Served* s : pq1_served) {
            if (s->handing_over) return;
        }
        const auto waiting = pq1_waiting_started();
        if (waiting.empty()) return;
        const auto held = pq1_held();
        const auto donor = Pq1WorkerDonor(waiting[Pq1NextWaiting(waiting, held)], held);
        if (!donor) return;
        Pq1Served* pick = nullptr;
        for (Pq1Served* s : pq1_served) {
            if (s->netgroup != *donor) continue;
            if (!pick) {
                pick = s;
                continue;
            }
            const bool s_busy = s->state.load() != PQ1_CONN_IDLE;
            const bool pick_busy = pick->state.load() != PQ1_CONN_IDLE;
            if (s_busy != pick_busy) {
                if (pick_busy) pick = s;
            } else if (s_busy ? s->busy_since.load() < pick->busy_since.load() : s->since < pick->since) {
                pick = s;
            }
        }
        if (!pick) return;
        pick->handing_over = true;
        // The connection moves between idle and busy on its own: mark it in one step.
        int st = PQ1_CONN_IDLE;
        while (!pick->state.compare_exchange_weak(st, st == PQ1_CONN_IDLE ? PQ1_CONN_CUT : PQ1_CONN_RETIRE)) {
        }
        if (st == PQ1_CONN_IDLE) pick->stop.store(true);
    };
    // R10-03: every inbound slot is taken. Unless a waiting peer has gone, the
    // netgroup that Pq1WorkerDonor names by connections held or waiting gives
    // up its newest waiting one, which has not been served yet.
    auto pq1_make_room = [&](uint32_t netgroup) {
        std::lock_guard<std::mutex> lock(pq1_qmu);
        const size_t queued = pq1_jobs.size();
        (void)pq1_waiting_started();
        if (pq1_jobs.size() < queued) return true;
        std::map<uint32_t, int> admitted = pq1_held();
        for (const WorkerJob& j : pq1_jobs) ++admitted[j.netgroup];
        std::map<uint32_t, int> can_give{{netgroup, admitted[netgroup]}};
        for (const WorkerJob& j : pq1_jobs) can_give[j.netgroup] = admitted[j.netgroup];
        const auto donor = Pq1WorkerDonor(netgroup, can_give);
        if (!donor) return false;
        for (auto it = pq1_jobs.rbegin(); it != pq1_jobs.rend(); ++it) {
            if (it->netgroup != *donor) continue;
            close(it->fd);
            GlobalConnLimits().ReleaseInbound(it->netgroup);
            pq1_jobs.erase(std::next(it).base());
            return true;
        }
        return false;
    };
    auto enqueue_unix = [&](WorkerJob job) -> bool {
        std::unique_lock<std::mutex> lock(unix_qmu);
        if (unix_jobs.size() >= static_cast<size_t>(PQ1_UNIX_QUEUE)) return false;
        unix_jobs.push(std::move(job));
        unix_qcv.notify_one();
        return true;
    };
    auto enqueue_pq1 = [&](WorkerJob job) -> bool {
        std::unique_lock<std::mutex> lock(pq1_qmu);
        if (pq1_jobs.size() >= static_cast<size_t>(PQ1_HTTP_QUEUE)) return false;
        pq1_jobs.push_back(std::move(job));
        pq1_qcv.notify_one();
        return true;
    };
    std::vector<std::thread> workers;
    workers.reserve(PQ1_HTTP_WORKERS + PQ1_UNIX_WORKERS);
    for (int i = 0; i < PQ1_UNIX_WORKERS; ++i) {
        workers.emplace_back([&] {
            while (!stop->load()) {
                WorkerJob job;
                {
                    std::unique_lock<std::mutex> lock(unix_qmu);
                    unix_qcv.wait_for(lock, std::chrono::milliseconds(250),
                                      [&] { return !unix_jobs.empty() || stop->load(); });
                    if (unix_jobs.empty()) continue;
                    job = unix_jobs.front();
                    unix_jobs.pop();
                }
                if (job.fd < 0) continue;
                HandleUnixFd(job.fd, cat, stop);
            }
        });
    }
    for (int i = 0; i < PQ1_HTTP_WORKERS; ++i) {
        workers.emplace_back([&] {
            Pq1Served served;
            while (!stop->load()) {
                WorkerJob job;
                {
                    std::unique_lock<std::mutex> lock(pq1_qmu);
                    pq1_qcv.wait_for(lock, std::chrono::milliseconds(250),
                                     [&] { return !pq1_jobs.empty() || stop->load(); });
                    if (pq1_jobs.empty()) continue;
                    (void)pq1_waiting_started();
                    if (pq1_jobs.empty()) continue;
                    const auto next = pq1_jobs.begin() + Pq1NextWaiting(pq1_waiting(), pq1_held());
                    job = *next;
                    pq1_jobs.erase(next);
                    if (job.fd < 0) continue;
                    served.netgroup = job.netgroup;
                    served.since = std::chrono::steady_clock::now();
                    served.stop.store(stop->load());
                    served.state.store(PQ1_CONN_IDLE);
                    served.handing_over = false;
                    pq1_served.push_back(&served);
                }
                try {
                    HandlePq1Fd(job.fd, cat, pq, &served.stop, pinfile, job.netgroup, job.peer_addr, &served);
                } catch (const std::exception&) {
                    // A malformed request must not terminate btx-modeld.
                } catch (...) {
                }
                {
                    std::lock_guard<std::mutex> lock(pq1_qmu);
                    pq1_served.erase(std::find(pq1_served.begin(), pq1_served.end(), &served));
                }
                GlobalConnLimits().ReleaseInbound(job.netgroup);
            }
        });
    }
    std::cout << "btx-modeld: PQ1 ready; unix=" << fs::PathToString(cfg.rpc_socket)
              << " storage=" << StorageModeName(cfg.storage_mode)
              << " quota=" << cfg.quota_bytes
              << " seed=" << cfg.seed
              << " preserve_rare=" << (cfg.preserve_rare ? "1" : "0")
              << " follow_peers=" << (cfg.follow_peers ? "1" : "0")
              << " automatic_spend=0"
              << " workers=" << PQ1_HTTP_WORKERS
              << " unix_workers=" << PQ1_UNIX_WORKERS
              << (cfg.bind.empty() ? "" : " bind=" + cfg.bind)
              << (cfg.relay ? " relay" : "")
              << (cfg.host ? " host" : "")
              << (cfg.watch_dir.empty() ? "" : " watch=" + fs::PathToString(cfg.watch_dir))
              << "\n";
    std::cout.flush();

    std::thread watch_thr([&] {
        while (!stop->load()) {
            for (int i = 0; i < 20 && !stop->load(); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(250));
            }
            if (stop->load() || g_runtime.watch_dir.empty()) continue;
            try {
                UniValue wres;
                std::string werr;
                ScanWatchDir(cat, wres, werr, {}, stop, /*require_settled=*/true);
            } catch (const std::exception& e) {
                LogPrintf("btx-modeld: watch folder scan failed: %s\n", e.what());
            }
        }
    });

    std::thread preserve_thr([&] {
        while (!stop->load()) {
            for (int i = 0; i < 20 && !stop->load(); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(250));
            }
            if (stop->load()) break;
            try {
                TryPreserveRareTick(cat, pq, pinfile, stop);
            } catch (const std::exception& e) {
                LogPrintf("model participation tick: %s\n", e.what());
            }
        }
    });

    auto last_quota = std::chrono::steady_clock::now();
    auto last_records_save = std::chrono::steady_clock::now();
    while (!stop->load()) {
        std::optional<ProfilePolicy> pending;
        {
            std::lock_guard<std::mutex> lock(g_profile_update_mu);
            pending.swap(g_pending_profile);
        }
        if (pending) {
            std::string policy_error;
            if (ParseModelStorage(pending->storage_arg, cfg.storage_mode, cfg.quota_bytes, policy_error)) {
                cfg.auto_cap_bytes = pending->auto_cap_bytes;
                cfg.upload_bps = pending->upload_bps;
                cfg.follow_peers = pending->follow_peers;
                cfg.preserve_rare = pending->preserve_rare;
                cfg.seed = pending->seed;
                cfg.relay = pending->relay;
                cfg.host = HostModeWantsHosting(pending->host_mode);
                cfg.host_auto = pending->host_mode == HostMode::AUTO;
                RefreshAutoStorage(cfg, &cat);
                ApplyProfilePolicyLive(cat, *pending);
                if (!AutomaticAcquisitionPermitted(cat)) {
                    std::lock_guard<std::mutex> lock(g_retrieve_mu);
                    for (const auto& [id, job] : g_retrieve_jobs) if (job->automatic) job->cancel.store(true);
                }
            } else LogPrintf("model profile: saved policy could not be applied: %s\n", policy_error);
        }
        g_native_lan.Tick();
        pollfd fds[2]{};
        nfds_t nf = 1;
        fds[0].fd = unix_fd;
        fds[0].events = POLLIN;
        if (tcp_fd >= 0) {
            fds[1].fd = tcp_fd;
            fds[1].events = POLLIN;
            nf = 2;
        }
        const int pr = poll(fds, nf, 250);
        pq1_share_workers();
        if (cfg.storage_mode == StorageMode::AUTO &&
            std::chrono::steady_clock::now() - last_quota >= std::chrono::seconds(60)) {
            RefreshAutoStorage(cfg, &cat);
            last_quota = std::chrono::steady_clock::now();
        }
        if (std::chrono::steady_clock::now() - last_records_save >= std::chrono::seconds(RECORDS_SAVE_INTERVAL_S)) {
            FlushRecords(cat);
            (void)FlushGossipSearchIndex(cat, ConnNowMs(), /*force=*/false);
            last_records_save = std::chrono::steady_clock::now();
        }
        if (pr <= 0) continue;
        if (fds[0].revents & POLLIN) {
            const int c = accept(unix_fd, nullptr, nullptr);
            if (c >= 0) {
                WorkerJob job;
                job.fd = c;
                job.unix_rpc = true;
                if (!enqueue_unix(job)) close(c);
            }
        }
        if (tcp_fd >= 0 && (fds[1].revents & POLLIN)) {
            sockaddr_storage peer{};
            socklen_t plen = sizeof(peer);
            const int c = accept(tcp_fd, reinterpret_cast<sockaddr*>(&peer), &plen);
            if (c >= 0) {
                const uint32_t ng = Ipv4Netgroup(reinterpret_cast<sockaddr*>(&peer), plen);
                if (UnauthCount(ng) >= PQ1_UNAUTH_HANDSHAKE_LIMIT) {
                    close(c);
                    continue;
                }
                if (!GlobalConnLimits().TryInbound(ng) && !(pq1_make_room(ng) && GlobalConnLimits().TryInbound(ng))) {
                    close(c);
                    continue;
                }
                WorkerJob job;
                job.fd = c;
                job.unix_rpc = false;
                job.netgroup = ng;
                {
                    char ip[INET6_ADDRSTRLEN]{};
                    if (peer.ss_family == AF_INET) {
                        inet_ntop(AF_INET, &reinterpret_cast<sockaddr_in*>(&peer)->sin_addr, ip, sizeof(ip));
                    } else if (peer.ss_family == AF_INET6) {
                        inet_ntop(AF_INET6, &reinterpret_cast<sockaddr_in6*>(&peer)->sin6_addr, ip, sizeof(ip));
                    }
                    job.peer_addr = ip;
                }
                job.accepted = std::chrono::steady_clock::now();
                if (!enqueue_pq1(job)) {
                    GlobalConnLimits().ReleaseInbound(ng);
                    close(c);
                }
            }
        }
    }
    // A SOCKS5 negotiation waits up to its own timeout; wake it for shutdown.
    g_socks5_interrupt();
    {
        std::lock_guard<std::mutex> lock(pq1_qmu);
        for (Pq1Served* s : pq1_served) s->stop.store(true);
    }
    unix_qcv.notify_all();
    pq1_qcv.notify_all();
    if (watch_thr.joinable()) watch_thr.join();
    if (preserve_thr.joinable()) preserve_thr.join();
    for (auto& w : workers) w.join();
    FlushRecords(cat);
    (void)FlushGossipSearchIndex(cat, ConnNowMs(), /*force=*/true);
    g_native_lan.Close();
    g_native_lan_enabled.store(false);
    JoinRetrieveJobs();
    g_socks5_interrupt.reset();
    close(unix_fd);
    if (tcp_fd >= 0) close(tcp_fd);
    ReleaseModelPortMap(g_swarm.nat);
    ::unlink(fs::PathToString(cfg.rpc_socket).c_str());
    return 0;
}

} // namespace modelnet
