// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <modelnet/bounty.h>

#include <crypto/sha384.h>
#include <random.h>
#include <util/fs.h>
#include <util/strencodings.h>

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <exception>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <sys/wait.h>
#include <unistd.h>

namespace modelnet {
#ifndef _WIN32
namespace {

bool FileSha384(const fs::path& p, Digest48& out, uint64_t& size, std::string& err)
{
    std::ifstream in(p, std::ios::binary);
    if (!in) {
        err = "missing file " + fs::PathToString(p);
        return false;
    }
    CSHA384 hasher;
    char buf[4096];
    size = 0;
    while (in) {
        in.read(buf, sizeof(buf));
        const auto n = in.gcount();
        if (n > 0) {
            hasher.Write(reinterpret_cast<const unsigned char*>(buf), static_cast<size_t>(n));
            size += static_cast<uint64_t>(n);
        }
    }
    hasher.Finalize(out.data.data());
    return true;
}

// Reject empty, absolute, and any name containing "..". The opened path is the
// lexical normalization of a relative name that stays under root.
bool EvalArtifactPath(const fs::path& root, const std::string& name, fs::path& out, std::string& err)
{
    if (name.empty() || name.find("..") != std::string::npos) {
        err = "path rejected";
        return false;
    }
    const fs::path rel = fs::PathFromString(name);
    if (rel.empty() || rel.is_absolute()) {
        err = "path rejected";
        return false;
    }
    const fs::path normal = rel.lexically_normal();
    const std::string norm_s = fs::PathToString(normal);
    if (normal.empty() || normal.is_absolute() || norm_s.empty() || norm_s.find("..") != std::string::npos) {
        err = "path rejected";
        return false;
    }
    const fs::path root_norm = root.lexically_normal();
    const fs::path joined = (root_norm / normal).lexically_normal();
    const fs::path rel_to = joined.lexically_relative(root_norm);
    const std::string rel_s = fs::PathToString(rel_to);
    if (rel_to.empty() || rel_s.empty() || rel_s.find("..") != std::string::npos) {
        err = "path rejected";
        return false;
    }
    out = joined;
    return true;
}

} // namespace
#endif

namespace {

// Read a JSON integer that fits in int64_t. getInt() throws on any other
// type, on fractions, and on values out of range.
bool EvalInt64(const UniValue& v, int64_t& out)
{
    if (!v.isNum()) return false;
    try {
        out = v.getInt<int64_t>();
    } catch (const std::exception&) {
        return false;
    }
    return true;
}

} // namespace

bool EvaluationProfileReady(const std::string& profile_id)
{
    return profile_id == "EXACT_CHECKS";
}

bool PrepareEvaluation(const UniValue& spec, const UniValue& submission, const UniValue& resources,
                       UniValue& plan, std::string& err)
{
    if (spec.exists("profile_id") && !spec["profile_id"].isStr()) {
        err = "profile not installed or not executed on this node";
        return false;
    }
    const std::string profile = spec.exists("profile_id") ? spec["profile_id"].get_str() : "EXACT_CHECKS";
    if (!EvaluationProfileReady(profile)) {
        err = "profile not installed or not executed on this node";
        return false;
    }
    if (!submission.exists("artifact_dir") || !submission["artifact_dir"].isStr()) {
        err = "submission artifact_dir required";
        return false;
    }
    const fs::path dir = fs::PathFromString(submission["artifact_dir"].get_str());
    if (!fs::is_directory(dir)) {
        err = "artifact_dir missing";
        return false;
    }
    int64_t timeout_ms = 15000;
    int64_t mem_bytes = 256 * 1024 * 1024;
    if (resources.exists("timeout_ms") && !EvalInt64(resources["timeout_ms"], timeout_ms)) {
        err = "timeout bound";
        return false;
    }
    if (resources.exists("memory_bytes") && !EvalInt64(resources["memory_bytes"], mem_bytes)) {
        err = "memory_bytes";
        return false;
    }
    if (timeout_ms < 1 || timeout_ms > 600000) {
        err = "timeout bound";
        return false;
    }
    if (mem_bytes < 1) {
        err = "memory_bytes";
        return false;
    }
    plan = UniValue(UniValue::VOBJ);
    plan.pushKV("profile_id", spec.exists("profile_id") ? spec["profile_id"].get_str() : "EXACT_CHECKS");
    plan.pushKV("artifact_dir", fs::PathToString(dir));
    plan.pushKV("timeout_ms", timeout_ms);
    plan.pushKV("memory_bytes", mem_bytes);
    plan.pushKV("spec", spec);
    plan.pushKV("wallet", false);
    plan.pushKV("network", false);
    return true;
}

bool RunEvaluationJob(UniValue& job, std::string& err)
{
    if (!job.exists("plan") || !job["plan"].isObject()) {
        err = "plan";
        return false;
    }
    const UniValue plan = job["plan"];
    if (!plan.exists("profile_id") || !plan["profile_id"].isStr()) {
        err = "plan";
        return false;
    }
    const std::string profile = plan["profile_id"].get_str();
    if (profile != "EXACT_CHECKS") {
        err = "unexecuted profile";
        return false;
    }
#ifdef _WIN32
    // This executor requires an isolated POSIX child; native fork is unavailable.
    job.pushKV("state", "FAILED");
    err = "isolated evaluation process is not supported on this platform";
    return false;
#else
    int64_t timeout_ms{0};
    if (!plan["artifact_dir"].isStr() || !EvalInt64(plan["timeout_ms"], timeout_ms)) {
        err = "plan";
        return false;
    }
    if (job.exists("cancel") && !job["cancel"].isBool()) {
        err = "cancel";
        return false;
    }
    job.pushKV("state", "RUNNING");
    const fs::path dir = fs::PathFromString(plan["artifact_dir"].get_str());
    const UniValue spec = plan.exists("spec") ? plan["spec"] : UniValue(UniValue::VOBJ);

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
        UniValue report(UniValue::VOBJ);
        UniValue tasks(UniValue::VARR);
        bool ok = true;
        if (spec.exists("required_files") && spec["required_files"].isArray()) {
            for (const auto& f : spec["required_files"].getValues()) {
                UniValue t(UniValue::VOBJ);
                const std::string name = f.isStr() ? f.get_str()
                                                   : (f.isObject() && f.exists("name") && f["name"].isStr() ? f["name"].get_str() : "");
                t.pushKV("name", name);
                Digest48 h;
                uint64_t sz = 0;
                std::string ferr;
                fs::path safe;
                if (!EvalArtifactPath(dir, name, safe, ferr)) {
                    t.pushKV("ok", false);
                    t.pushKV("error", ferr);
                    ok = false;
                } else if (!FileSha384(safe, h, sz, ferr)) {
                    t.pushKV("ok", false);
                    t.pushKV("error", ferr);
                    ok = false;
                } else {
                    t.pushKV("sha384", h.Hex());
                    t.pushKV("size", static_cast<int64_t>(sz));
                    if (f.isObject() && f.exists("sha384") && (!f["sha384"].isStr() || f["sha384"].get_str() != h.Hex())) {
                        t.pushKV("ok", false);
                        t.pushKV("error", "hash mismatch");
                        ok = false;
                    } else if (f.isObject() && f.exists("max_bytes")) {
                        int64_t max_b = -1;
                        bool valid_max = f["max_bytes"].isNum();
                        if (valid_max) {
                            try { max_b = f["max_bytes"].getInt<int64_t>(); } catch (const std::exception&) { valid_max = false; }
                        }
                        if (!valid_max || max_b < 0 || sz > static_cast<uint64_t>(max_b)) {
                            t.pushKV("ok", false);
                            t.pushKV("error", "size");
                            ok = false;
                        } else {
                            t.pushKV("ok", true);
                        }
                    } else {
                        t.pushKV("ok", true);
                    }
                }
                tasks.push_back(t);
            }
        } else {
            ok = false;
            report.pushKV("error", "missing required_files; missing tasks fail");
        }
        report.pushKV("tasks", tasks);
        report.pushKV("pass", ok);
        report.pushKV("profile_id", profile);
        const std::string js = report.write() + "\n";
        const ssize_t wn = write(pipefd[1], js.data(), js.size());
        (void)wn;
        close(pipefd[1]);
        _exit(ok ? 0 : 2);
    }
    close(pipefd[1]);
    job.pushKV("pid", pid);
    // Read the report while the child runs. The child writes it in one
    // write() before it exits; a report larger than the pipe buffer would
    // block that write until the timeout below kills the child.
    std::string raw;
    char buf[4096];
    const int pipe_flags = fcntl(pipefd[0], F_GETFL, 0);
    const bool drain_while_running = pipe_flags >= 0 && fcntl(pipefd[0], F_SETFL, pipe_flags | O_NONBLOCK) == 0;
    auto drain = [&]() {
        for (;;) {
            const ssize_t got = read(pipefd[0], buf, sizeof(buf));
            if (got > 0) {
                raw.append(buf, static_cast<size_t>(got));
                continue;
            }
            if (got < 0 && errno == EINTR) continue;
            return;
        }
    };
    const int64_t start = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::system_clock::now().time_since_epoch())
                                .count();
    int status = 0;
    bool cancelled = job.exists("cancel") && job["cancel"].get_bool();
    while (true) {
        if (drain_while_running) drain();
        if (job.exists("cancel") && job["cancel"].get_bool()) cancelled = true;
        if (cancelled) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            close(pipefd[0]);
            job.pushKV("state", "CANCELLED");
            err = "cancelled";
            return false;
        }
        const pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) break;
        if (std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch())
                    .count() -
                start >
            timeout_ms) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            close(pipefd[0]);
            job.pushKV("state", "TIMED_OUT");
            err = "timeout";
            return false;
        }
        usleep(20 * 1000);
    }
    // The child has exited: read what is left up to end of file.
    drain();
    close(pipefd[0]);
    UniValue report;
    if (!report.read(raw) || !report.isObject()) {
        err = "eval report";
        job.pushKV("state", "FAILED");
        return false;
    }
    job.pushKV("report", report);
    job.pushKV("state", (report.exists("pass") && report["pass"].get_bool()) ? "COMPLETE" : "FAILED");
    job.pushKV("pass", report.exists("pass") && report["pass"].get_bool());
    job.pushKV("isolated_process", true);
    job.pushKV("wallet", false);
    return true;
#endif
}

bool CancelEvaluationJob(UniValue& job, std::string& err)
{
    // A job that is no longer running keeps its state. The pid it recorded
    // belongs to a child that was already reaped, and the bounty store keeps
    // that pid across restarts, so by now it may name an unrelated process.
    if (!job.exists("state") || !job["state"].isStr() || job["state"].get_str() != "RUNNING") {
        err.clear();
        return true;
    }
    job.pushKV("cancel", true);
#ifndef _WIN32
    if (job.exists("pid") && job["pid"].isNum()) {
        const pid_t pid = static_cast<pid_t>(job["pid"].getInt<int64_t>());
        if (pid > 1) {
            kill(pid, SIGKILL);
            int status = 0;
            waitpid(pid, &status, 0);
        }
    }
#endif
    job.pushKV("state", "CANCELLED");
    err.clear();
    return true;
}

} // namespace modelnet
