// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#ifndef BITCOIN_COMPUTENET_WORKER_WIRE_H
#define BITCOIN_COMPUTENET_WORKER_WIRE_H

#include <computenet/worker/controller.h>

#include <algorithm>
#include <array>
#include <span>
#include <limits>
#include <vector>

namespace computenet::worker::detail {
using Bytes = std::vector<std::uint8_t>;
inline constexpr std::size_t MAX_PACKET = 4096;
inline constexpr std::size_t TOKEN_BYTES = 32;
inline constexpr int CHANNEL_FD = 3;
inline constexpr int TOKEN_FD = 4;
inline constexpr int EXEC_FD = 5;

inline void BadWire() { throw WorkerError("IPC_PROTOCOL_ERROR", "invalid bounded worker message"); }
inline bool IsDigest(const std::string& value) {
    return value.size() == 64 && std::all_of(value.begin(), value.end(), [](unsigned char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
}
inline std::string Hex(std::span<const std::uint8_t> bytes) {
    static constexpr char chars[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (const auto byte : bytes) { out += chars[byte >> 4]; out += chars[byte & 15]; }
    return out;
}
inline Bytes Unhex(const std::string& value) {
    if (value.size() % 2 != 0 || value.size() > 2 * MAX_PACKET) BadWire();
    Bytes out;
    auto nibble = [](unsigned char c) -> std::uint8_t {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        BadWire(); return 0;
    };
    for (std::size_t i = 0; i < value.size(); i += 2) out.push_back((nibble(value[i]) << 4) | nibble(value[i+1]));
    return out;
}
class Writer {
public:
    Bytes bytes;
    void U8(std::uint8_t v) { bytes.push_back(v); }
    void U32(std::uint32_t v) { for (int i = 24; i >= 0; i -= 8) U8(v >> i); }
    void U64(std::uint64_t v) { for (int i = 56; i >= 0; i -= 8) U8(v >> i); }
    void String(const std::string& value) {
        if (value.size() > 256) BadWire();
        U32(static_cast<std::uint32_t>(value.size())); bytes.insert(bytes.end(), value.begin(), value.end());
    }
    void BindingFields(const Binding& b) {
        String(b.network_genesis); String(b.job_id); String(b.lease_id); String(b.attempt_id);
        String(b.quote_id); String(b.provider_id); String(b.profile_id); String(b.policy_digest); String(b.artifact_digest); String(b.input_digest);
    }
};
class Reader {
    std::span<const std::uint8_t> m_data;
    std::size_t m_pos{0};
public:
    explicit Reader(std::span<const std::uint8_t> data) : m_data(data) { if (data.size() > MAX_PACKET) BadWire(); }
    std::uint8_t U8() { if (m_pos == m_data.size()) BadWire(); return m_data[m_pos++]; }
    std::uint32_t U32() { std::uint32_t v{0}; for (int i=0; i<4; ++i) v=(v<<8)|U8(); return v; }
    std::uint64_t U64() { std::uint64_t v{0}; for (int i=0; i<8; ++i) v=(v<<8)|U8(); return v; }
    std::string String() {
        const auto n = U32();
        if (n > 256 || n > m_data.size() - m_pos) BadWire();
        std::string value(reinterpret_cast<const char*>(m_data.data()+m_pos), n); m_pos += n; return value;
    }
    Binding BindingFields() {
        Binding b;
        b.network_genesis=String(); b.job_id=String(); b.lease_id=String(); b.attempt_id=String(); b.quote_id=String();
        b.provider_id=String(); b.profile_id=String(); b.policy_digest=String(); b.artifact_digest=String(); b.input_digest=String(); return b;
    }
    void End() { if (m_pos != m_data.size()) BadWire(); }
};
inline Bytes EncodeInput(const CpuWorkload& input) {
    Writer w; w.String("BTX/ComputeNet/CPUInput/v1"); w.String(input.engine); w.U64(input.seed);
    w.U32(input.dimension); w.U64(input.iterations); return std::move(w.bytes);
}
inline Bytes EncodeRequest(const JobRequest& request) {
    Writer w; w.String("BTX/ComputeNet/WorkerRequest/v1"); w.BindingFields(request.binding);
    w.String(request.workload.engine); w.U64(request.workload.seed); w.U32(request.workload.dimension);
    w.U64(request.workload.iterations); w.String(request.worker_binary_sha256); w.U64(request.max_active_ms);
    w.U64(request.max_wall_ms); w.U64(request.memory_bytes); w.U32(request.gpu_devices);
    w.U8(request.confidential_payload ? 1 : 0); w.String(request.modelnet_resource_id);
    if (w.bytes.size() > MAX_PACKET - TOKEN_BYTES - 32) BadWire();
    return std::move(w.bytes);
}
inline JobRequest DecodeRequest(std::span<const std::uint8_t> encoded) {
    Reader r(encoded); if (r.String() != "BTX/ComputeNet/WorkerRequest/v1") BadWire();
    JobRequest request; request.binding = r.BindingFields(); request.workload.engine = r.String();
    request.workload.seed=r.U64(); request.workload.dimension=r.U32(); request.workload.iterations=r.U64();
    request.worker_binary_sha256=r.String(); request.max_active_ms=r.U64(); request.max_wall_ms=r.U64();
    request.memory_bytes=r.U64(); request.gpu_devices=r.U32(); const auto confidential=r.U8();
    if (confidential > 1) BadWire();
    request.confidential_payload=confidential == 1;
    request.modelnet_resource_id=r.String(); r.End(); return request;
}
inline Bytes EncodeEventBody(const Event& e) {
    Writer w; w.String("BTX/ComputeNet/WorkerEvent/v1"); w.BindingFields(e.binding);
    w.U8(static_cast<std::uint8_t>(e.kind)); w.U64(e.sequence); w.String(e.previous_event_id); w.String(e.meter_epoch);
    w.U64(e.active_ms); w.U64(e.monotonic_start_ns); w.U64(e.monotonic_end_ns); w.U64(e.observed_wall_ms); w.U64(e.process_cpu_us);
    w.String(e.output_digest); w.String(e.output_hex); w.String(e.fault_code); w.U8(e.physical_stop_confirmed ? 1 : 0);
    return std::move(w.bytes);
}
inline Event DecodeEventBody(std::span<const std::uint8_t> body) {
    Reader r(body); if (r.String() != "BTX/ComputeNet/WorkerEvent/v1") BadWire();
    Event e; e.binding=r.BindingFields(); const auto kind=r.U8();
    if (kind > static_cast<std::uint8_t>(EventKind::NO_START)) BadWire();
    e.kind=static_cast<EventKind>(kind);
    e.sequence=r.U64(); e.previous_event_id=r.String(); e.meter_epoch=r.String(); e.active_ms=r.U64();
    e.monotonic_start_ns=r.U64(); e.monotonic_end_ns=r.U64(); e.observed_wall_ms=r.U64(); e.process_cpu_us=r.U64();
    e.output_digest=r.String(); e.output_hex=r.String(); e.fault_code=r.String(); const auto stop=r.U8();
    if (stop > 1) BadWire();
    e.physical_stop_confirmed=stop == 1; r.End(); return e;
}

enum class ChildKind : std::uint8_t { READY=1, STARTED, USAGE, RESULT, EXIT_NOTICE, FAULT };
enum class ChildFault : std::uint32_t { NONE=0, SANDBOX_UNAVAILABLE, BAD_REQUEST, IPC_AUTH, ACTIVE_LIMIT,
    WALL_LIMIT, CANCELLED, IPC_LOST, CLOCK_FAILURE, INTERNAL_ERROR };

/** Fixed-width stack-only codec usable after the restrictive seccomp filter. */
struct ChildMessage {
    ChildKind kind{ChildKind::FAULT};
    std::uint64_t sequence{0};
    std::uint64_t active_ns{0};
    std::uint64_t start_ns{0};
    std::uint64_t end_ns{0};
    std::uint64_t iterations{0};
    std::uint64_t output[4]{};
    std::uint32_t child_pid{0};
    ChildFault fault{ChildFault::NONE};
};
inline constexpr std::size_t CHILD_MESSAGE_SIZE = 82;
inline std::array<std::uint8_t, CHILD_MESSAGE_SIZE> EncodeChild(const ChildMessage& m) noexcept {
    std::array<std::uint8_t, CHILD_MESSAGE_SIZE> out{}; std::size_t pos=0;
    out[pos++]=1; out[pos++]=static_cast<std::uint8_t>(m.kind);
    auto word=[&](std::uint64_t v, int n){for (int i=(n-1)*8; i>=0; i-=8) out[pos++]=v>>i;};
    word(m.sequence,8);word(m.active_ns,8);word(m.start_ns,8);word(m.end_ns,8);word(m.iterations,8);
    for (const auto v:m.output) word(v,8);
    word(m.child_pid,4); word(static_cast<std::uint32_t>(m.fault),4); return out;
}
inline ChildMessage DecodeChild(std::span<const std::uint8_t> bytes) {
    if (bytes.size()!=CHILD_MESSAGE_SIZE) BadWire();
    Reader r(bytes); if(r.U8()!=1)BadWire(); const auto kind=r.U8(); if(kind<1||kind>6)BadWire();
    ChildMessage m; m.kind=static_cast<ChildKind>(kind);m.sequence=r.U64();m.active_ns=r.U64();
    m.start_ns=r.U64();m.end_ns=r.U64();m.iterations=r.U64();for(auto& v:m.output)v=r.U64();
    m.child_pid=r.U32();const auto fault=r.U32();if(fault>static_cast<std::uint32_t>(ChildFault::INTERNAL_ERROR))BadWire();
    m.fault=static_cast<ChildFault>(fault);r.End();return m;
}
} // namespace computenet::worker::detail
#endif // BITCOIN_COMPUTENET_WORKER_WIRE_H
