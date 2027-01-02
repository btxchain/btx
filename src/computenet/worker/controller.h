// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#ifndef BITCOIN_COMPUTENET_WORKER_CONTROLLER_H
#define BITCOIN_COMPUTENET_WORKER_CONTROLLER_H

#include <cstdint>
#include <cstddef>
#include <functional>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace btx::cryptocore { class Provider; }

namespace computenet::worker {

inline constexpr const char* CPU_ENGINE = "btx-cpu-matmul-v1";
inline constexpr const char* ISOLATION_PROFILE = "linux-exec-sealed-seccomp-cpu-v1";

class WorkerError : public std::runtime_error {
public:
    WorkerError(std::string code, std::string message)
        : std::runtime_error(std::move(message)), m_code(std::move(code)) {}
    const std::string& Code() const noexcept { return m_code; }
private:
    std::string m_code;
};

struct Binding {
    std::string network_genesis;
    std::string job_id;
    std::string lease_id;
    std::string attempt_id;
    std::string quote_id;
    std::string provider_id;
    std::string profile_id;
    std::string policy_digest;
    std::string artifact_digest;
    std::string input_digest;
};

/** An installed native engine, never a caller-supplied program or shell string. */
struct CpuWorkload {
    std::string engine{CPU_ENGINE};
    std::uint64_t seed{1};
    std::uint32_t dimension{32};
    std::uint64_t iterations{100};
};

struct JobRequest {
    Binding binding;
    CpuWorkload workload;
    std::string worker_binary_sha256;
    std::uint64_t max_active_ms{1000};
    std::uint64_t max_wall_ms{5000};
    std::uint64_t memory_bytes{128ULL * 1024 * 1024};
    std::uint32_t gpu_devices{0};
    bool confidential_payload{false};
    // Nonempty ModelNet inputs require a separately qualified runtime adapter.
    std::string modelnet_resource_id;
};

enum class State { PREPARING, READY, RUNNING, DRAINING, COMPLETED, CANCELLED, FAILED, RECOVERY_REQUIRED, NOT_STARTED };
enum class EventKind { PREPARED, READY, STARTED, USAGE, RESULT, FAULT, DRAINING, STOP, NO_START };
const char* StateName(State state) noexcept;
const char* EventName(EventKind kind) noexcept;

struct Event {
    Binding binding;
    EventKind kind{EventKind::PREPARED};
    std::uint64_t sequence{0};
    std::string event_id;
    std::string previous_event_id;
    std::string meter_epoch;
    std::uint64_t active_ms{0};
    std::uint64_t monotonic_start_ns{0};
    std::uint64_t monotonic_end_ns{0};
    std::uint64_t observed_wall_ms{0};
    // Raw kernel wait4 user+system CPU accounting, populated only on STOP.
    // This is evidence and never substitutes for accepted active_ms.
    std::uint64_t process_cpu_us{0};
    std::string output_digest;
    std::string output_hex;
    std::string fault_code;
    bool physical_stop_confirmed{false};
};

struct Snapshot {
    Binding binding;
    State state{State::PREPARING};
    std::string meter_epoch;
    std::uint64_t active_ms{0};
    std::uint64_t latest_sequence{0};
    std::uint64_t completed_iterations{0};
    std::uint64_t process_cpu_us{0};
    std::string output_digest;
    std::string output_hex;
    std::string fault_code;
    std::string failure_reason;
    bool sandbox_ready{false};
    bool physical_stop_confirmed{false};
    int child_pid{-1};
    int cpu_id{-1};
    int child_exit_code{-1};
    bool execution_never_started{false};
};

struct Options {
    std::string executable_path;
    std::string executable_sha256;
    // Must already exist, be owned by this user, and have mode 0700.
    std::string state_directory;
    std::string network_genesis;
    std::string provider_id;
    std::string profile_id;
    std::string policy_digest;
    bool hosting_enabled{false};
    std::uint32_t maximum_jobs{0};
    std::uint64_t maximum_active_ms{3'600'000};
    std::uint64_t maximum_memory_bytes{128ULL * 1024 * 1024};
    std::uint32_t meter_interval_ms{100};
    std::uint32_t ready_timeout_ms{5000};
    std::uint64_t maximum_state_bytes{128ULL * 1024 * 1024};
    std::uint32_t maximum_history_jobs{1024};
    // Empty selects the first maximum_jobs CPUs from the process affinity mask.
    std::vector<int> allowed_cpus;
};

/** Local owner evidence only: no lease, financial authorization, usage, or
 * result is fabricated. The fresh child reaches READY, receives no GO, and is
 * cancelled/reaped before this result can become qualified. */
struct Qualification {
    bool sandbox_qualified{false};
    bool physical_stop_confirmed{false};
    std::string qualification_id;
    std::string worker_binary_sha256;
    std::string isolation_profile;
    std::string policy_digest;
    std::string meter_epoch;
    std::string ready_event_id;
    std::string stop_event_id;
    std::uint64_t observed_wall_ms{0};
    std::uint64_t active_ms{0};
    int cpu_id{-1};
};

/** A completed isolated run. Advertising capacity requires this sample. */
struct PerformanceSample {
    bool delivered{false};
    std::uint64_t active_ms{0};
    std::uint64_t process_cpu_us{0};
    std::string output_digest;
    std::string job_id;
};

/** CPUs in this process affinity mask. Zero means the host cannot be measured. */
std::uint32_t HostCpuCount();

/** The daemon must supply its real local resource-governor decision. The gate
 * is queried before admission and throughout execution. A missing gate refuses.
 * It must be thread safe and must not call back into this controller. */
using AdmissionGate = std::function<bool(const JobRequest&)>;

/** These hashes always use the caller's existing CryptoCore Provider. There is
 * no direct OpenSSL/native hash fallback and no automatic public-test mode. */
std::string ExecutableDigest(const btx::cryptocore::Provider& provider, const std::string& path);
std::string InputDigest(const btx::cryptocore::Provider& provider, const CpuWorkload& input);

class WorkerController final {
public:
    WorkerController(const btx::cryptocore::Provider& provider, Options options, AdmissionGate gate);
    ~WorkerController();
    WorkerController(const WorkerController&) = delete;
    WorkerController& operator=(const WorkerController&) = delete;

    /** Explicit local owner operation before advertising. Performs a fresh
     * authenticated sealed exec and sandbox READY handshake, then actual
     * cancellation/reaping, without issuing GO or starting billable work. */
    Qualification Qualify();
    /** Runs the pinned engine to a real result, then reaps the child.
     *  active_ms and the output digest are the performance evidence. */
    PerformanceSample ProvePerformance();

    /** Local reconciliation after a signed job was admitted upstream but a
     * prelaunch worker check refused it. Atomically proves no worker history or
     * process exists, persists a distinct NO_START tombstone, and permanently
     * reserves the job ID. It emits no physical STOP, usage, meter, or result.
     * Any existing non-tombstone history refuses this operation. */
    Event AbortUnstarted(const JobRequest& request);

    /** Blocks at most ready_timeout_ms, prepares the exact pinned engine, and
     * returns READY. It does not begin work or bill time. An exact duplicate
     * request returns the existing snapshot; a conflicting duplicate refuses. */
    Snapshot Prepare(const JobRequest& request);
    /** Separate admission after the owner/service has accepted READY. */
    Snapshot AuthorizeStart(const std::string& job_id);
    /** Requests physical termination. DRAINING is never proof of cessation. */
    Snapshot Cancel(const std::string& job_id);
    /** Sends a POSIX signal to a live worker process group under the controller
     * lock so signaling is serialized against wait4() reaping and PID reuse. */
    bool Signal(const std::string& job_id, int signo);
    Snapshot Get(const std::string& job_id) const;
    std::vector<Snapshot> List() const;
    std::vector<Event> Events(const std::string& job_id, std::uint64_t after_sequence = 0,
                              std::size_t limit = 256) const;
    void Drain();
    void Shutdown() noexcept;
    bool RecoveryRequired() const;

private:
    class Impl;
    std::unique_ptr<Impl> m_impl;
};

/** Internal entry point. Requires inherited socket fd 3 and sealed token fd 4;
 * invoking this from a shell cannot authorize or launch a job. */
int WorkerChildMain() noexcept;

} // namespace computenet::worker
#endif // BITCOIN_COMPUTENET_WORKER_CONTROLLER_H
