// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <modelnet/qualification.h>

#include <modelnet/admission_routes.h>
#include <modelnet/crypto.h>
#include <crypto/common.h>
#include <univalue.h>
#include <util/strencodings.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <set>
#include <vector>

#ifndef WIN32
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
extern char** environ;
#endif

namespace modelnet {

const char* QualResultName(QualResult r)
{
    switch (r) {
    case QualResult::STRUCTURE_VERIFIED: return "STRUCTURE_VERIFIED";
    case QualResult::PROFILE_VERIFIED: return "PROFILE_VERIFIED";
    case QualResult::RUNTIME_OBSERVED: return "RUNTIME_OBSERVED";
    case QualResult::INVALID_MODEL: return "INVALID_MODEL";
    case QualResult::NOT_RUN_RESOURCE_LIMIT: return "NOT_RUN_RESOURCE_LIMIT";
    case QualResult::REJECTED_UNSAFE_FORMAT: return "REJECTED_UNSAFE_FORMAT";
    case QualResult::ENCRYPTED_UNQUALIFIED: return "ENCRYPTED_UNQUALIFIED";
    case QualResult::NOT_RUN_CUDA_ISOLATION: return "NOT_RUN_CUDA_ISOLATION";
    }
    return "UNKNOWN";
}

namespace {

constexpr uint64_t MAX_ST_HEADER = 8ULL << 20;

bool StartsLikeSafeTensors(Span<const unsigned char> bytes)
{
    return bytes.size() >= 9 && ReadLE64(bytes.data()) <= MAX_ST_HEADER && bytes[8] == '{';
}

} // namespace

bool LooksLikePickle(Span<const unsigned char> bytes)
{
    if (bytes.size() < 2) return false;
    // Protocol 2/3/4 pickle opcodes start with 0x80 then a version byte.
    if (bytes[0] != 0x80 || bytes[1] > 5) return false;
    // A SafeTensors file starts with its header length, and lengths such as
    // 128 or 384 are the same two bytes. The other six bytes of a length in
    // bounds and the '{' of the JSON header tell the two apart.
    return !StartsLikeSafeTensors(bytes);
}

bool LooksLikeExecutable(const std::string& filename_hint, Span<const unsigned char> bytes)
{
    const auto lower = ToLower(filename_hint);
    if (lower.ends_with(".pt") || lower.ends_with(".pth") || lower.ends_with(".pkl") ||
        lower.ends_with(".py") || lower.ends_with(".so") || lower.ends_with(".dll") ||
        lower.ends_with(".exe") || lower.ends_with(".ipynb") || lower.ends_with(".sh") ||
        lower.ends_with(".cu") || lower.ends_with(".wasm") || lower.ends_with(".jar") ||
        lower.ends_with(".class") || lower.ends_with(".bat") || lower.ends_with(".cmd") ||
        lower.ends_with(".ps1") || lower.ends_with(".dylib")) {
        return true;
    }
    if (bytes.size() >= 4 && bytes[0] == 0x7f && bytes[1] == 'E' && bytes[2] == 'L' && bytes[3] == 'F') return true;
    if (bytes.size() >= 2 && bytes[0] == 'M' && bytes[1] == 'Z') return true;
    if (bytes.size() >= 2 && bytes[0] == '#' && bytes[1] == '!') return true;
    if (bytes.size() >= 4 && bytes[0] == 0 && bytes[1] == 'a' && bytes[2] == 's' && bytes[3] == 'm') return true;
    if (bytes.size() >= 4) {
        const uint32_t m = (uint32_t(bytes[0]) << 24) | (uint32_t(bytes[1]) << 16) |
                           (uint32_t(bytes[2]) << 8) | uint32_t(bytes[3]);
        if (m == 0xFEEDFACE || m == 0xFEEDFACF || m == 0xCEFAEDFE || m == 0xCFFAEDFE ||
            m == 0xCAFEBABE || m == 0xBEBAFECA) {
            return true;
        }
    }
    return LooksLikePickle(bytes);
}

namespace {

constexpr uint64_t MAX_TENSORS = 200000;
bool KeyEndsWith(const std::string& key, const char* suffix)
{
    const size_t n = std::strlen(suffix);
    return key.size() >= n && key.compare(key.size() - n, n, suffix) == 0;
}

bool HeaderKeysAreExl3(const UniValue& header)
{
    bool su = false;
    bool sv = false;
    bool trellis = false;
    for (const auto& key : header.getKeys()) {
        if (key == "__metadata__") continue;
        if (KeyEndsWith(key, ".trellis")) trellis = true;
        if (KeyEndsWith(key, ".suh") || KeyEndsWith(key, ".su")) su = true;
        if (KeyEndsWith(key, ".svh") || KeyEndsWith(key, ".sv")) sv = true;
    }
    return su && sv && trellis;
}

namespace {
//! A JSON number that is a non-negative integer, without throwing on any other value.
bool JsonUint64(const UniValue& v, uint64_t& out)
{
    if (!v.isNum()) return false;
    const auto parsed{ToIntegral<uint64_t>(v.getValStr())};
    if (!parsed) return false;
    out = *parsed;
    return true;
}
} // namespace

QualResult QualifySafeTensors(Span<const unsigned char> header_and_maybe_body, uint64_t file_size, QualReport& report)
{
    if (header_and_maybe_body.size() < 8) {
        report.detail = "truncated safetensors";
        report.result = QualResult::INVALID_MODEL;
        return report.result;
    }
    const uint64_t hlen = ReadLE64(header_and_maybe_body.data());
    report.header_bytes = hlen;
    if (hlen == 0 || hlen > MAX_ST_HEADER || 8 + hlen > header_and_maybe_body.size()) {
        report.detail = "safetensors header size";
        report.result = QualResult::INVALID_MODEL;
        return report.result;
    }
    if (8 + hlen > file_size) {
        report.detail = "safetensors header size";
        report.result = QualResult::INVALID_MODEL;
        return report.result;
    }
    std::string json(reinterpret_cast<const char*>(header_and_maybe_body.data() + 8), hlen);
    if (json.find('\0') != std::string::npos) {
        report.detail = "NUL in header";
        report.result = QualResult::INVALID_MODEL;
        return report.result;
    }
    UniValue header;
    if (!header.read(json) || !header.isObject()) {
        report.detail = "safetensors header json";
        report.result = QualResult::INVALID_MODEL;
        return report.result;
    }
    uint64_t tensors = 0;
    uint64_t max_end = 8 + hlen;
    static const std::set<std::string> dtypes{"F32", "F16", "BF16", "F64", "I8", "I16", "I32", "I64", "U8", "U16", "U32", "U64", "BOOL", "F8_E4M3", "F8_E5M2"};
    // Walk keys and values by index: header[key] scans the keys, which made
    // this loop quadratic in the tensor count, and it returned the first entry
    // of a repeated name each time.
    const std::vector<std::string>& keys = header.getKeys();
    const std::vector<UniValue>& values = header.getValues();
    for (size_t i = 0; i < keys.size(); ++i) {
        if (keys[i] == "__metadata__") continue;
        ++tensors;
        const UniValue& t = values[i];
        if (!t.isObject() || !t.exists("dtype") || !t.exists("shape") || !t.exists("data_offsets")) {
            report.detail = "tensor missing fields";
            report.result = QualResult::INVALID_MODEL;
            return report.result;
        }
        if (!t["dtype"].isStr() || !dtypes.count(t["dtype"].get_str())) {
            report.detail = "unsupported dtype";
            report.result = QualResult::INVALID_MODEL;
            return report.result;
        }
        if (!t["shape"].isArray() || !t["data_offsets"].isArray() || t["data_offsets"].size() != 2) {
            report.detail = "tensor geometry";
            report.result = QualResult::INVALID_MODEL;
            return report.result;
        }
        uint64_t numel = 1;
        for (const auto& d : t["shape"].getValues()) {
            // The header comes from a file (a download, the watch folder): a
            // dimension that is not a non-negative integer is an invalid model,
            // not an exception that ends the helper.
            uint64_t dim{0};
            if (!JsonUint64(d, dim)) {
                report.detail = "tensor geometry";
                report.result = QualResult::INVALID_MODEL;
                return report.result;
            }
            if (dim > 0 && numel > (UINT64_MAX / dim)) {
                report.detail = "shape overflow";
                report.result = QualResult::INVALID_MODEL;
                return report.result;
            }
            numel *= dim;
        }
        uint64_t begin{0};
        uint64_t end{0};
        if (!JsonUint64(t["data_offsets"][0], begin) || !JsonUint64(t["data_offsets"][1], end)) {
            report.detail = "tensor offset";
            report.result = QualResult::INVALID_MODEL;
            return report.result;
        }
        // 8 + hlen <= file_size was checked above; compare without the sum,
        // which wraps for an end close to 2^64.
        if (end < begin || end > file_size - 8 - hlen) {
            report.detail = "tensor offset";
            report.result = QualResult::INVALID_MODEL;
            return report.result;
        }
        max_end = std::max(max_end, 8 + hlen + end);
    }
    report.tensor_count = tensors;
    if (tensors > MAX_TENSORS) {
        report.detail = "too many tensors";
        report.result = QualResult::INVALID_MODEL;
        return report.result;
    }
    if (max_end != file_size) {
        report.detail = "trailing or missing tensor bytes";
        report.result = QualResult::INVALID_MODEL;
        return report.result;
    }
    report.exl3 = HeaderKeysAreExl3(header);
    report.result = QualResult::STRUCTURE_VERIFIED;
    report.level = AdmissionLevel::STRUCTURE_VERIFIED;
    report.detail = report.exl3
                        ? "exl3 safetensors structure ok; not a claim of safety or usefulness"
                        : "safetensors structure ok; not a claim of safety or usefulness";
    return report.result;
}

QualResult QualifyGGUF(Span<const unsigned char> bytes, QualReport& report)
{
    if (bytes.size() < 24) {
        report.detail = "truncated gguf";
        report.result = QualResult::INVALID_MODEL;
        return report.result;
    }
    if (std::memcmp(bytes.data(), "GGUF", 4) != 0) {
        report.detail = "not gguf";
        report.result = QualResult::INVALID_MODEL;
        return report.result;
    }
    const uint32_t version = ReadLE32(bytes.data() + 4);
    if (version < 1 || version > 3) {
        report.detail = "unsupported gguf version";
        report.result = QualResult::INVALID_MODEL;
        return report.result;
    }
    const uint64_t n_tensors = ReadLE64(bytes.data() + 8);
    const uint64_t n_kv = ReadLE64(bytes.data() + 16);
    report.tensor_count = n_tensors;
    if (n_tensors > MAX_TENSORS || n_kv > 1024) {
        report.detail = "gguf counts";
        report.result = QualResult::INVALID_MODEL;
        return report.result;
    }
    report.result = QualResult::STRUCTURE_VERIFIED;
    report.level = AdmissionLevel::STRUCTURE_VERIFIED;
    report.detail = "gguf magic/version/counts ok; tensor inventory not profile-matched";
    return report.result;
}

} // namespace

bool JsonDeclaresExl3(const std::string& body)
{
    if (body.empty() || body.size() > 64 * 1024) return false;
    if (body.find('\0') != std::string::npos) return false;
    UniValue o;
    if (!o.read(body) || !o.isObject()) return false;
    const auto method_is = [](const UniValue& q) {
        return q.isObject() && q.exists("quant_method") && q["quant_method"].isStr() &&
               q["quant_method"].get_str() == "exl3";
    };
    if (method_is(o)) return true;
    if (o.exists("quantization_config")) return method_is(o["quantization_config"]);
    return false;
}

bool WeightFileIsExl3(const std::string& path)
{
    QualReport report;
    if (QualifyFile(path, report) != QualResult::STRUCTURE_VERIFIED) return false;
    return report.exl3;
}

bool FileDeclaresExl3(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    in.seekg(0, std::ios::end);
    const std::streamoff sz = in.tellg();
    if (sz <= 0 || static_cast<uint64_t>(sz) > 64 * 1024) return false;
    in.seekg(0);
    std::string body(static_cast<size_t>(sz), '\0');
    in.read(body.data(), sz);
    if (static_cast<std::streamoff>(in.gcount()) != sz) return false;
    return JsonDeclaresExl3(body);
}

QualResult QualifyBytes(const std::string& filename_hint, Span<const unsigned char> bytes, QualReport& report)
{
    report = {};
    if (LooksLikeExecutable(filename_hint, bytes)) {
        report.result = QualResult::REJECTED_UNSAFE_FORMAT;
        report.detail = "rejected pickle/executable/script format";
        report.level = AdmissionLevel::FAILED;
        return report.result;
    }
    const auto lower = ToLower(filename_hint);
    const bool exl3_name = lower.ends_with(".exl3");
    if (LooksLikeReleaseEnvelope(bytes)) {
        report.result = QualResult::ENCRYPTED_UNQUALIFIED;
        report.level = AdmissionLevel::ENCRYPTED_UNQUALIFIED;
        report.detail = "ciphertext only; not a plaintext model check";
        return report.result;
    }
    if (exl3_name || lower.ends_with(".safetensors") || (bytes.size() >= 8 && bytes[0] < 8 && bytes[1] == 0)) {
        return QualifySafeTensors(bytes, bytes.size(), report);
    }
    if (lower.ends_with(".gguf") || (bytes.size() >= 4 && std::memcmp(bytes.data(), "GGUF", 4) == 0)) {
        return QualifyGGUF(bytes, report);
    }
    report.result = QualResult::REJECTED_UNSAFE_FORMAT;
    report.detail = "unsupported model container";
    report.level = AdmissionLevel::FAILED;
    return report.result;
}

QualResult QualifyFile(const std::string& path, QualReport& report)
{
    report = {};
    const auto lower = ToLower(path);
    if (LooksLikeExecutable(path, Span<const unsigned char>{})) {
        report.result = QualResult::REJECTED_UNSAFE_FORMAT;
        report.detail = "rejected pickle/executable/script format";
        report.level = AdmissionLevel::FAILED;
        return report.result;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        report.result = QualResult::INVALID_MODEL;
        report.detail = "cannot open";
        report.level = AdmissionLevel::FAILED;
        return report.result;
    }
    in.seekg(0, std::ios::end);
    const std::streamoff sz = in.tellg();
    if (sz < 0) {
        report.result = QualResult::INVALID_MODEL;
        report.detail = "stat failed";
        return report.result;
    }
    const uint64_t file_size = static_cast<uint64_t>(sz);
    in.seekg(0);
    unsigned char magic[24]{};
    const size_t want = std::min<uint64_t>(file_size, 24);
    in.read(reinterpret_cast<char*>(magic), static_cast<std::streamsize>(want));
    const auto prefix = Span<const unsigned char>{magic, static_cast<size_t>(in.gcount())};
    if (LooksLikePickle(prefix) || LooksLikeExecutable(path, prefix)) {
        report.result = QualResult::REJECTED_UNSAFE_FORMAT;
        report.detail = "rejected pickle/executable/script format";
        report.level = AdmissionLevel::FAILED;
        return report.result;
    }
    if (LooksLikeReleaseEnvelope(prefix)) {
        report.result = QualResult::ENCRYPTED_UNQUALIFIED;
        report.level = AdmissionLevel::ENCRYPTED_UNQUALIFIED;
        report.detail = "ciphertext only; not a plaintext model check";
        return report.result;
    }
    const bool exl3_name = lower.ends_with(".exl3");
    if (!exl3_name && (lower.ends_with(".gguf") || (prefix.size() >= 4 && std::memcmp(magic, "GGUF", 4) == 0))) {
        std::vector<unsigned char> head(prefix.begin(), prefix.end());
        return QualifyGGUF(head, report);
    }
    if (exl3_name || lower.ends_with(".safetensors") || (prefix.size() >= 2 && magic[1] == 0)) {
        if (file_size < 8) {
            report.result = QualResult::INVALID_MODEL;
            report.detail = "truncated safetensors";
            return report.result;
        }
        const uint64_t hlen = ReadLE64(magic);
        if (hlen == 0 || hlen > MAX_ST_HEADER || 8 + hlen > file_size) {
            report.result = QualResult::INVALID_MODEL;
            report.detail = "safetensors header size";
            return report.result;
        }
        std::vector<unsigned char> buf(8 + static_cast<size_t>(hlen));
        in.clear();
        in.seekg(0);
        in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
        if (static_cast<uint64_t>(in.gcount()) != buf.size()) {
            report.result = QualResult::INVALID_MODEL;
            report.detail = "truncated safetensors header";
            return report.result;
        }
        return QualifySafeTensors(buf, file_size, report);
    }
    report.result = QualResult::REJECTED_UNSAFE_FORMAT;
    report.detail = "unsupported model container";
    report.level = AdmissionLevel::FAILED;
    return report.result;
}

int ValidatorGpuIndex()
{
    if (const char* env = std::getenv("BTX_VALIDATOR_GPU")) {
        int32_t parsed = 0;
        if (ParseInt32(env, &parsed) && parsed >= 0) {
            return parsed;
        }
    }
    return DEFAULT_MINING_GPU_INDEX;
}

bool IsValidatorOrMiningGpu(int gpu_index)
{
    return gpu_index == DEFAULT_MINING_GPU_INDEX || gpu_index == ValidatorGpuIndex();
}

bool ModelCudaQualifyKernelCompiled()
{
#ifdef BTX_MODEL_CUDA_QUALIFY_COMPILE
    return true;
#else
    return false;
#endif
}

bool ModelWorkTakesConsensusLock()
{
    return false;
}

bool ModelWorkMayStarveExactReplay()
{
    return false;
}

namespace {

QualResult FinishNotRun(QualReport& report, QualResult result, std::string detail)
{
    report.result = result;
    report.level = AdmissionLevel::NOT_RUN_RESOURCE_LIMIT;
    report.detail = std::move(detail);
    return result;
}

#ifndef WIN32
std::string FindCudaQualWorker()
{
    if (const char* env = std::getenv("BTX_CUDA_QUAL_WORKER")) {
        if (env[0] != '\0') {
            if (::access(env, X_OK) == 0) return std::string{env};
            return {};
        }
    }
    const char* path_env = std::getenv("PATH");
    if (!path_env) return {};
    const std::string path{path_env};
    size_t start = 0;
    while (start <= path.size()) {
        const size_t colon = path.find(':', start);
        const std::string dir = path.substr(start, colon == std::string::npos ? std::string::npos : colon - start);
        const std::string cand = (dir.empty() ? std::string{"."} : dir) + "/cuda_qual_worker";
        if (::access(cand.c_str(), X_OK) == 0) return cand;
        if (colon == std::string::npos) break;
        start = colon + 1;
    }
    return {};
}

bool AllowSharedGpuFromEnv()
{
    const char* env = std::getenv("BTX_ALLOW_SHARED_GPU");
    return env && env[0] != '\0' && std::strcmp(env, "0") != 0;
}

QualResult SpawnIsolatedCudaWorker(const std::string& worker, int gpu, QualReport& report)
{
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        return FinishNotRun(report, QualResult::NOT_RUN_RESOURCE_LIMIT, "isolated CUDA worker: pipe failed");
    }

    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return FinishNotRun(report, QualResult::NOT_RUN_RESOURCE_LIMIT, "isolated CUDA worker: spawn actions failed");
    }
    posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&actions, pipefd[0]);
    posix_spawn_file_actions_addclose(&actions, pipefd[1]);

    char gpu_arg[32];
    std::snprintf(gpu_arg, sizeof(gpu_arg), "--gpu=%d", gpu);
    char share_arg[] = "--allow-shared-gpu";
    char* argv[5];
    int argc_w = 0;
    argv[argc_w++] = const_cast<char*>(worker.c_str());
    argv[argc_w++] = gpu_arg;
    if (AllowSharedGpuFromEnv()) {
        argv[argc_w++] = share_arg;
    }
    argv[argc_w] = nullptr;

    pid_t pid = 0;
    const int rc_spawn = posix_spawn(&pid, worker.c_str(), &actions, nullptr, argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(pipefd[1]);
    if (rc_spawn != 0) {
        close(pipefd[0]);
        return FinishNotRun(report, QualResult::NOT_RUN_RESOURCE_LIMIT, "isolated CUDA worker: posix_spawn failed");
    }

    std::string out;
    char buf[512];
    ssize_t nread = 0;
    while ((nread = read(pipefd[0], buf, sizeof(buf))) > 0) {
        out.append(buf, static_cast<size_t>(nread));
    }
    close(pipefd[0]);
    int status = 0;
    waitpid(pid, &status, 0);

    if (out.find("GPU-01 RUNTIME_OBSERVED") != std::string::npos) {
        report.result = QualResult::RUNTIME_OBSERVED;
        report.level = AdmissionLevel::RUNTIME_OBSERVED;
        report.detail = out;
        return QualResult::RUNTIME_OBSERVED;
    }
    return FinishNotRun(report, QualResult::NOT_RUN_RESOURCE_LIMIT,
                        "isolated CUDA worker did not report GPU-01 RUNTIME_OBSERVED: " + out);
}
#endif

#ifdef BTX_MODEL_CUDA_QUALIFY_COMPILE
// Dedicated in-process stub only. Default btxd / test_btx do not define this
// macro. Even when compiled, this does not cudaSetDevice: QualifyRuntime
// posix_spawns BTX_CUDA_QUAL_WORKER / PATH cuda_qual_worker instead.
QualResult RunIsolatedCudaQualKernel(int gpu_index, QualReport& report)
{
    (void)gpu_index;
    return FinishNotRun(report, QualResult::NOT_RUN_CUDA_ISOLATION,
                        "BTX_MODEL_CUDA_QUALIFY_COMPILE worker stub is in-process and still does not cudaSetDevice");
}
#endif

} // namespace

QualResult QualifyRuntime(const std::string& path, const QualRuntimeOpts& opts, QualReport& report)
{
    std::string admission;
    if (!RouteMayGenerate(path, true, admission)) {
        report = {};
        report.result = QualResult::INVALID_MODEL;
        report.level = AdmissionLevel::FAILED;
        report.detail = admission.empty() ? std::string("BTX035_ADMISSION_DENIED") : admission;
        return report.result;
    }
    const QualResult static_q = QualifyFile(path, report);
    if (static_q != QualResult::STRUCTURE_VERIFIED && static_q != QualResult::PROFILE_VERIFIED) {
        return static_q;
    }

    if (!opts.runtime_check) {
        return FinishNotRun(report, QualResult::NOT_RUN_CUDA_ISOLATION,
                            "-modelruntimecheck=0 (default); CUDA runtime qualification not run; "
                            "isolated worker not invoked");
    }

    if (!opts.gpu_index.has_value()) {
        return FinishNotRun(report, QualResult::NOT_RUN_RESOURCE_LIMIT,
                            "operator must set -modelgpu to a non-validator device; "
                            "qualification does not inherit the validator/mining GPU");
    }

    const int gpu = *opts.gpu_index;
    if (gpu < 0) {
        return FinishNotRun(report, QualResult::NOT_RUN_RESOURCE_LIMIT,
                            "operator must set -modelgpu to a non-validator device");
    }

    if (!opts.allow_validator_gpu && IsValidatorOrMiningGpu(gpu)) {
        return FinishNotRun(report, QualResult::NOT_RUN_CUDA_ISOLATION,
                            "refusing validator/mining GPU (device 0 default, or BTX_VALIDATOR_GPU); "
                            "never cudaSetDevice on that index");
    }

#ifndef WIN32
    const std::string worker = FindCudaQualWorker();
    if (!worker.empty()) {
        return SpawnIsolatedCudaWorker(worker, gpu, report);
    }
#endif

#ifdef BTX_MODEL_CUDA_QUALIFY_COMPILE
    return RunIsolatedCudaQualKernel(gpu, report);
#else
    return FinishNotRun(report, QualResult::NOT_RUN_RESOURCE_LIMIT,
                        "CUDA qualification kernel is not compiled "
                        "(BTX_MODEL_CUDA_QUALIFY_COMPILE unset); libcuda not required");
#endif
}

} // namespace modelnet
