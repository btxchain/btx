// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#include <computenet/worker/controller.h>
#include <computenet/worker/sandbox.h>
#include <computenet/worker/wire.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <cstdint>
#include <string_view>
#include <vector>

#ifdef __linux__
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace computenet::worker {
namespace {
using namespace detail;
#ifdef __linux__
bool Send(const ChildMessage& message) noexcept {
    const auto bytes = EncodeChild(message);
    for (int attempt = 0; attempt < 3000; ++attempt) {
        ssize_t sent;
        do { sent = send(CHANNEL_FD, bytes.data(), bytes.size(), MSG_DONTWAIT | MSG_NOSIGNAL); } while (sent < 0 && errno == EINTR);
        if (sent == static_cast<ssize_t>(bytes.size())) return true;
        if (sent >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) return false;
        pollfd pfd{CHANNEL_FD, POLLOUT, 0};
        const int ready = poll(&pfd, 1, 20);
        if (ready < 0 && errno != EINTR) return false;
    }
    return false;
}
void Erase(std::span<std::uint8_t> bytes) noexcept {
    volatile std::uint8_t* out = bytes.data();
    for (std::size_t i=0; i<bytes.size(); ++i) out[i]=0;
}
bool ReceiveFirst(std::array<std::uint8_t, MAX_PACKET>& out, std::size_t& length, int timeout_ms) noexcept {
    pollfd pfd{CHANNEL_FD, POLLIN, 0};
    int ready;
    do { ready = poll(&pfd, 1, timeout_ms); } while (ready < 0 && errno == EINTR);
    if (ready != 1 || !(pfd.revents & POLLIN)) return false;
    const auto bytes = recv(CHANNEL_FD, out.data(), out.size(), MSG_DONTWAIT | MSG_TRUNC);
    if (bytes <= 0 || bytes > static_cast<ssize_t>(out.size())) return false;
    length=static_cast<std::size_t>(bytes); return true;
}
std::uint64_t Next(std::uint64_t& state) noexcept {
    state ^= state >> 12; state ^= state << 25; state ^= state >> 27;
    return state * 0x2545f4914f6cdd1dULL;
}
bool SafeRequest(const JobRequest& request, int cpu_id, std::uint32_t interval) noexcept {
    const auto& q=request;
    return q.workload.engine == CPU_ENGINE && q.workload.dimension >= 16 && q.workload.dimension <= 64 &&
        q.workload.iterations > 0 && q.workload.iterations <= 200'000'000 && q.max_active_ms > 0 && q.max_active_ms <= 3'600'000 &&
        q.max_wall_ms >= q.max_active_ms && q.max_wall_ms <= 4*q.max_active_ms+10'000 &&
        q.memory_bytes >= 64ULL*1024*1024 && q.memory_bytes <= 1024ULL*1024*1024 &&
        !q.confidential_payload && q.modelnet_resource_id.empty() && q.gpu_devices == 0 && cpu_id >= 0 &&
        interval >= 10 && interval <= 1000 && IsDigest(q.worker_binary_sha256) &&
        IsDigest(q.binding.network_genesis) && IsDigest(q.binding.job_id) && IsDigest(q.binding.lease_id) &&
        IsDigest(q.binding.attempt_id) && IsDigest(q.binding.quote_id) && IsDigest(q.binding.provider_id) &&
        q.binding.profile_id == CPU_ENGINE && IsDigest(q.binding.policy_digest) &&
        q.binding.artifact_digest == q.worker_binary_sha256 && IsDigest(q.binding.input_digest);
}

// Returns 0 when no command is pending, 2 for GO, 3 for CANCEL, -1 for any
// malformed command or disconnected channel. There are no method names or paths.
int Command() noexcept {
    std::array<std::uint8_t, 8> bytes{};
    const auto n=recv(CHANNEL_FD, bytes.data(), bytes.size(), MSG_DONTWAIT | MSG_TRUNC);
    if (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR)) return 0;
    if (n!=1 || (bytes[0]!=2 && bytes[0]!=3)) return -1;
    return bytes[0];
}

int Run() {
    const auto parent=getppid();
    if (parent<=1 || prctl(PR_SET_PDEATHSIG, SIGKILL)!=0 || prctl(PR_SET_DUMPABLE,0)!=0 || getppid()!=parent) return 78;
    // A fresh exec is mandatory, and inherited host/environment credentials are
    // refused even if a future launcher accidentally broadens its environment.
    for (char** item=::environ; item && *item; ++item) {
        const std::string_view value(*item);
        if(value!="LANG=C" && value!="LC_ALL=C") return 78;
    }
    ucred peer{}; socklen_t peer_size=sizeof(peer);
    int socket_type=0; socklen_t type_size=sizeof(socket_type);
    if (getsockopt(CHANNEL_FD, SOL_SOCKET, SO_PEERCRED, &peer, &peer_size)!=0 || peer_size!=sizeof(peer) ||
        peer.uid!=getuid() || peer.pid!=parent ||
        getsockopt(CHANNEL_FD, SOL_SOCKET, SO_TYPE, &socket_type, &type_size)!=0 || socket_type!=SOCK_SEQPACKET) return 78;
    struct stat token_stat{};
    constexpr int seals=F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL;
    if (fstat(TOKEN_FD, &token_stat)!=0 || !S_ISREG(token_stat.st_mode) || token_stat.st_size!=40 ||
        (fcntl(TOKEN_FD, F_GET_SEALS)&seals)!=seals) return 78;
    std::array<std::uint8_t,40> secret{};
    if (pread(TOKEN_FD,secret.data(),secret.size(),0)!=static_cast<ssize_t>(secret.size())) return 78;
    close(TOKEN_FD);
    std::uint64_t token_expires=0;
    for(std::size_t i=32;i<40;++i)token_expires=(token_expires<<8)|secret[i];
    const auto now=MonotonicNs();
    if(now==0 || token_expires<now || token_expires-now>10'000'000'000ULL) { Erase(secret); return 78; }
    std::array<std::uint8_t,MAX_PACKET> packet{}; std::size_t packet_size=0;
    if (!ReceiveFirst(packet,packet_size,5000) || packet_size<53 || packet[0]!=1) { Erase(secret); return 78; }
    std::uint8_t difference=0;
    for(std::size_t i=0;i<TOKEN_BYTES;++i)difference|=packet[1+i]^secret[i];
    Erase(secret);
    if(difference!=0 || MonotonicNs()>token_expires) return 78;
    Reader r(std::span<const std::uint8_t>(packet.data()+33,packet_size-33));
    const auto raw_cpu=r.U32(); const auto interval=r.U32(); const auto bytes=r.U32();
    if(raw_cpu>4095 || bytes!=packet_size-45) return 78;
    const int cpu_id=static_cast<int>(raw_cpu);
    JobRequest request=DecodeRequest(std::span<const std::uint8_t>(packet.data()+45,bytes));
    Erase(packet);
    if(!SafeRequest(request,cpu_id,interval)) return 78;

    const auto dimension=request.workload.dimension;
    const auto cells=static_cast<std::size_t>(dimension)*dimension;
    std::vector<std::uint64_t> a(cells),b(cells),c(cells);
    std::uint64_t generator=request.workload.seed ? request.workload.seed : 0x9e3779b97f4a7c15ULL;
    for(std::size_t i=0;i<cells;++i){a[i]=Next(generator)%97;b[i]=Next(generator)%89;}
    const auto pid=static_cast<std::uint32_t>(getpid());
    if(fcntl(CHANNEL_FD,F_SETFL,fcntl(CHANNEL_FD,F_GETFL)|O_NONBLOCK)!=0) return 78;
    SandboxLimits limits{cpu_id,request.memory_bytes,request.max_active_ms};
    ChildMessage message;message.child_pid=pid;message.sequence=1;
    if(!InstallCpuSandbox(limits)) {
        message.kind=ChildKind::FAULT;message.fault=ChildFault::SANDBOX_UNAVAILABLE;Send(message);return 77;
    }
    // No allocation, filesystem, network, thread/process creation, crypto key,
    // environment lookup, or dynamic engine loading occurs after this point.
    message.kind=ChildKind::READY;message.start_ns=MonotonicNs();message.end_ns=message.start_ns;
    if(message.start_ns==0||!Send(message))_exit(79);
    const auto ready_deadline=message.start_ns+5'000'000'000ULL;
    for(;;){
        const int cmd=Command();
        if(cmd==2)break;
        if(cmd==3){message.kind=ChildKind::EXIT_NOTICE;message.fault=ChildFault::CANCELLED;++message.sequence;Send(message);_exit(0);}
        if(cmd<0||MonotonicNs()>ready_deadline)_exit(79);
        pollfd pfd{CHANNEL_FD,POLLIN,0};poll(&pfd,1,10);
    }
    message.kind=ChildKind::STARTED;message.start_ns=MonotonicNs();message.end_ns=message.start_ns;++message.sequence;
    if(message.start_ns==0||!Send(message))_exit(79);
    const auto started=message.start_ns;
    const auto cpu_origin=ProcessCpuNs();
    const std::uint64_t maximum_ns=request.max_active_ms*1'000'000ULL;
    const auto wall_deadline=started+request.max_wall_ms*1'000'000ULL;
    auto next_report=started+static_cast<std::uint64_t>(interval)*1'000'000ULL;
    std::uint64_t total_cpu_ns=0,reported_cpu_ns=0,reported_at=started,checksum=0,xor_sum=0;
    ChildFault ending=ChildFault::NONE;
    if(cpu_origin==0){ending=ChildFault::CLOCK_FAILURE;}
    for(std::uint64_t iteration=0;ending==ChildFault::NONE&&iteration<request.workload.iterations;++iteration){
        const int cmd=Command();
        if(cmd==3){ending=ChildFault::CANCELLED;break;}
        if(cmd<0||cmd==2){ending=ChildFault::IPC_LOST;break;}
        const auto before=MonotonicNs();
        if(before==0){ending=ChildFault::CLOCK_FAILURE;break;}
        if(before>=wall_deadline){ending=ChildFault::WALL_LIMIT;break;}
        if(total_cpu_ns>=maximum_ns){ending=ChildFault::ACTIVE_LIMIT;break;}
        for(std::uint32_t row=0;row<dimension;++row){
            for(std::uint32_t col=0;col<dimension;++col){
                std::uint64_t sum=0;
                for(std::uint32_t k=0;k<dimension;++k)sum+=a[static_cast<std::size_t>(row)*dimension+k]*b[static_cast<std::size_t>(k)*dimension+col];
                c[static_cast<std::size_t>(row)*dimension+col]=sum;
            }
        }
        checksum=0;xor_sum=0;
        for(std::size_t i=0;i<cells;++i){checksum+=c[i];xor_sum^=std::rotl(c[i],static_cast<int>(i%64));}
        generator^=checksum+std::rotl(xor_sum,17)+iteration;
        a[iteration%cells]^=generator;
        b[(iteration*17)%cells]+=checksum;
        const auto cpu_after=ProcessCpuNs(); const auto after=MonotonicNs();
        if(cpu_after<cpu_origin||after<started){ending=ChildFault::CLOCK_FAILURE;break;}
        // A coarse process-CPU tick can be larger than one iteration. Keep the
        // cumulative sample, and never bill more than one pinned core's wall time.
        total_cpu_ns=std::min(cpu_after-cpu_origin, after-started);
        // RLIMIT_CPU makes Linux advance this clock only on the scheduler tick,
        // so the CPU used before a report can arrive after it. The ledger
        // refuses a receipt with more CPU time than its own window.
        message.active_ns=std::min({total_cpu_ns,maximum_ns,reported_cpu_ns+(after-reported_at)});message.end_ns=after;message.iterations=iteration+1;
        if(after>=next_report){
            message.kind=ChildKind::USAGE;++message.sequence;
            if(!Send(message))_exit(79);
            reported_cpu_ns=message.active_ns;reported_at=after;
            next_report=after+static_cast<std::uint64_t>(interval)*1'000'000ULL;
        }
    }
    // A final sample is cumulative. The parent discards samples beyond its
    // cancellation cutoff and never infers a billable interval after IPC loss.
    message.kind=ChildKind::USAGE;++message.sequence;
    if(!Send(message))_exit(79);
    if(ending==ChildFault::NONE && message.iterations==request.workload.iterations){
        message.kind=ChildKind::RESULT;++message.sequence;
        message.output[0]=checksum;message.output[1]=xor_sum;message.output[2]=generator;message.output[3]=message.iterations;
        if(!Send(message))_exit(79);
    }else if(ending!=ChildFault::CANCELLED){
        message.kind=ChildKind::FAULT;message.fault=ending;++message.sequence;
        if(!Send(message))_exit(79);
    }
    message.kind=ChildKind::EXIT_NOTICE;message.fault=ending;++message.sequence;Send(message);
    _exit(ending==ChildFault::NONE||ending==ChildFault::CANCELLED?0:80);
}
#endif
} // namespace

int WorkerChildMain() noexcept {
#ifdef __linux__
    try { return Run(); } catch (...) { return 78; }
#else
    return 77;
#endif
}
} // namespace computenet::worker
