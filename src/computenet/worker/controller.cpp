// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#include <computenet/worker/controller.h>
#include <computenet/worker/sandbox.h>
#include <computenet/worker/wire.h>

#include <btx/cryptocore/provider.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <deque>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <thread>

#ifdef __linux__
#include <cerrno>
#include <climits>
#include <dirent.h>
#include <fcntl.h>
#include <linux/memfd.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace computenet::worker {
using namespace detail;
using btx::cryptocore::Digest;
using btx::cryptocore::Provider;

const char* StateName(State state) noexcept {
    switch(state) {
    case State::PREPARING:return "PREPARING";case State::READY:return "READY";case State::RUNNING:return "RUNNING";
    case State::DRAINING:return "DRAINING";case State::COMPLETED:return "COMPLETED";case State::CANCELLED:return "CANCELLED";
    case State::FAILED:return "FAILED";case State::RECOVERY_REQUIRED:return "RECOVERY_REQUIRED";
    case State::NOT_STARTED:return "NOT_STARTED";
    } return "RECOVERY_REQUIRED";
}
const char* EventName(EventKind kind) noexcept {
    switch(kind) {
    case EventKind::PREPARED:return "PREPARED";case EventKind::READY:return "READY";case EventKind::STARTED:return "STARTED";
    case EventKind::USAGE:return "USAGE";case EventKind::RESULT:return "RESULT";case EventKind::FAULT:return "FAULT";
    case EventKind::DRAINING:return "DRAINING";case EventKind::STOP:return "STOP";
    case EventKind::NO_START:return "NO_START";
    } return "FAULT";
}
std::string InputDigest(const Provider& provider, const CpuWorkload& input) {
    return Hex(provider.hash(Digest::Sha256, EncodeInput(input)));
}

namespace {
std::uint64_t WallMs() {
    const auto n=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    if(n<0)throw WorkerError("CLOCK_ROLLBACK","wall clock predates epoch");
    return static_cast<std::uint64_t>(n);
}
[[noreturn]] void Refuse(const char* code, const char* reason) { throw WorkerError(code,reason); }
const char* FaultName(ChildFault fault) noexcept {
    switch(fault){
    case ChildFault::NONE:return "";case ChildFault::SANDBOX_UNAVAILABLE:return "SANDBOX_UNAVAILABLE";
    case ChildFault::BAD_REQUEST:return "WORKER_BAD_REQUEST";case ChildFault::IPC_AUTH:return "IPC_AUTH_FAILED";
    case ChildFault::ACTIVE_LIMIT:return "ACTIVE_LIMIT_REACHED";case ChildFault::WALL_LIMIT:return "WALL_LIMIT_REACHED";
    case ChildFault::CANCELLED:return "CANCELLED";case ChildFault::IPC_LOST:return "WORKER_IPC_LOST";
    case ChildFault::CLOCK_FAILURE:return "CLOCK_ROLLBACK";case ChildFault::INTERNAL_ERROR:return "WORKER_INTERNAL_ERROR";
    }return "WORKER_INTERNAL_ERROR";
}
#ifdef __linux__
class Fd {
    int m_fd{-1};
public:
    explicit Fd(int fd=-1):m_fd(fd){}
    ~Fd(){if(m_fd>=0)close(m_fd);}
    Fd(const Fd&)=delete;Fd& operator=(const Fd&)=delete;
    Fd(Fd&& other) noexcept:m_fd(other.m_fd){other.m_fd=-1;}
    Fd& operator=(Fd&& other) noexcept{if(this!=&other){if(m_fd>=0)close(m_fd);m_fd=other.m_fd;other.m_fd=-1;}return *this;}
    int get()const{return m_fd;}
    int release(){const int result=m_fd;m_fd=-1;return result;}
};
void WriteAll(int fd,std::span<const std::uint8_t> bytes) {
    std::size_t pos=0;
    while(pos<bytes.size()){
        const auto n=write(fd,bytes.data()+pos,bytes.size()-pos);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)Refuse("WORKER_STATE_IO","durable worker write failed");
        pos+=static_cast<std::size_t>(n);
    }
}
Bytes ReadAt(int fd,std::uint64_t offset,std::size_t size) {
    if(size>MAX_PACKET+4)Refuse("RECOVERY_REQUIRED","worker record exceeds limit");
    Bytes bytes(size);std::size_t pos=0;
    while(pos<size){
        const auto n=pread(fd,bytes.data()+pos,size-pos,static_cast<off_t>(offset+pos));
        if(n<0&&errno==EINTR)continue;
        if(n<=0)Refuse("RECOVERY_REQUIRED","worker record is truncated");
        pos+=static_cast<std::size_t>(n);
    }return bytes;
}
struct stat SafeStat(int fd) {
    struct stat st{};
    if(fd<0||fstat(fd,&st)!=0||!S_ISREG(st.st_mode)||st.st_uid!=getuid()||(st.st_mode&0077)!=0||st.st_nlink!=1)
        Refuse("UNSAFE_PATH","worker state must be a private regular file");
    return st;
}
Fd OpenBinary(const std::string& path) {
    if(path.empty()||path.front()!='/')Refuse("UNSAFE_PATH","worker executable path must be absolute");
    Fd fd(open(path.c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW));struct stat st{};
    if(fd.get()<0||fstat(fd.get(),&st)!=0||!S_ISREG(st.st_mode)||(st.st_uid!=getuid()&&st.st_uid!=0)||
        (st.st_mode&(S_IWGRP|S_IWOTH|S_ISUID|S_ISGID))!=0||st.st_size<=0||st.st_size>256LL*1024*1024)
        Refuse("UNSAFE_PATH","worker binary has unsafe type, ownership, mode, or size");
    return fd;
}
std::string HashFd(const Provider& provider,int fd,std::uint64_t maximum) {
    std::uint64_t position=0;
    return Hex(provider.hash_stream(Digest::Sha256,[&](std::span<std::uint8_t> target)->std::size_t{
        ssize_t n;
        do{n=pread(fd,target.data(),target.size(),static_cast<off_t>(position));}while(n<0&&errno==EINTR);
        if(n<0)Refuse("MANIFEST_MISMATCH","cannot read pinned worker bytes");
        position+=static_cast<std::size_t>(n);return static_cast<std::size_t>(n);
    },maximum));
}
Fd NewMemfd(const char* name,bool executable) {
    unsigned flags=MFD_CLOEXEC|MFD_ALLOW_SEALING;
#ifdef MFD_EXEC
    if(executable)flags|=MFD_EXEC;
#else
    (void)executable;
#endif
    int raw=static_cast<int>(syscall(SYS_memfd_create,name,flags));
#ifdef MFD_EXEC
    // Kernels before 6.3 reject unknown memfd flags with EINVAL. Retry without
    // MFD_EXEC so a binary built against newer headers can still seal.
    if(raw<0&&errno==EINVAL&&executable){
        flags&=~static_cast<unsigned>(MFD_EXEC);
        raw=static_cast<int>(syscall(SYS_memfd_create,name,flags));
    }
#endif
    Fd fd(raw);
    if(fd.get()<0)Refuse("SANDBOX_UNAVAILABLE","sealed memory descriptors unavailable");
    return fd;
}
void Seal(int fd) {
    constexpr int seals=F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL;
    if(fcntl(fd,F_ADD_SEALS,seals)!=0||(fcntl(fd,F_GET_SEALS)&seals)!=seals)
        Refuse("SANDBOX_UNAVAILABLE","cannot seal worker descriptor");
}
Fd PinBinary(const Provider& provider,const Options& options) {
    auto input=OpenBinary(options.executable_path);auto pinned=NewMemfd("btx-computed-pinned",true);
    std::array<std::uint8_t,64*1024> buffer{};std::uint64_t total=0;
    for(;;){
        ssize_t n;do{n=read(input.get(),buffer.data(),buffer.size());}while(n<0&&errno==EINTR);
        if(n<0)Refuse("MANIFEST_MISMATCH","cannot copy worker binary");
        if(n==0)break;
        total+=static_cast<std::size_t>(n);if(total>256ULL*1024*1024)Refuse("MANIFEST_MISMATCH","worker binary exceeds bound");
        WriteAll(pinned.get(),std::span<const std::uint8_t>(buffer.data(),static_cast<std::size_t>(n)));
    }
    if(fchmod(pinned.get(),0500)!=0)Refuse("SANDBOX_UNAVAILABLE","cannot set pinned executable permissions");
    Seal(pinned.get());
    if(HashFd(provider,pinned.get(),256ULL*1024*1024)!=options.executable_sha256)
        Refuse("MANIFEST_MISMATCH","installed worker executable does not match owner pin");
    return pinned;
}
bool SameBinding(const Binding& a,const Binding& b){Writer x,y;x.BindingFields(a);y.BindingFields(b);return x.bytes==y.bytes;}
void Kill(pid_t pid) noexcept {if(pid>0){kill(-pid,SIGKILL);kill(pid,SIGKILL);}}
bool TaskStopped(pid_t pid) noexcept {
    if(pid<=1)return false;
    char path[64];
    const int wrote=std::snprintf(path,sizeof(path),"/proc/%d/stat",static_cast<int>(pid));
    if(wrote<=0||static_cast<std::size_t>(wrote)>=sizeof(path))return false;
    const int fd=open(path,O_RDONLY|O_CLOEXEC);
    if(fd<0)return false;
    char buf[512];
    const ssize_t got=read(fd,buf,sizeof(buf)-1);
    close(fd);
    if(got<=0)return false;
    buf[got]='\0';
    const char* paren=std::strrchr(buf,')');
    if(!paren||paren[1]!=' '||paren[2]=='\0')return false;
    return paren[2]=='T'||paren[2]=='t';
}
#endif
} // namespace

std::string ExecutableDigest(const Provider& provider,const std::string& path) {
#ifdef __linux__
    const auto fd=OpenBinary(path);return HashFd(provider,fd.get(),256ULL*1024*1024);
#else
    (void)provider;(void)path;Refuse("SANDBOX_UNAVAILABLE","native worker is unsupported on this platform");
#endif
}

class WorkerController::Impl {
public:
    const Provider& provider;
    Options options;
    AdmissionGate gate;
    mutable std::mutex mutex;
    std::mutex stop_mutex;
    std::condition_variable changed;
    bool draining{false},fenced{false},shutdown{false},shutdown_done{false};
#ifdef __linux__
    struct Index{std::uint64_t offset;std::uint32_t size;std::string hash;};
    struct Entry {
        JobRequest request;Bytes encoded_request;Snapshot snapshot;std::vector<Index> records;
        std::string previous;Fd journal,channel;pid_t pid{-1};
        std::uint64_t launch_ns{0},ready_ns{0},go_ns{0},started_ns{0},cancel_ns{0},child_sequence{0},child_active_ns{0};
        std::uint64_t stopped_since_ns{0},stopped_credit_ns{0};
        bool go_sent{false},started{false},exit_notice{false},channel_eof{false},journal_failed{false};
        std::string end_fault;
    };
    Fd directory,lock_file,executable;
    std::map<std::string,std::unique_ptr<Entry>> entries;
    std::vector<int> cpus;
    std::uint64_t state_bytes{0},shutdown_deadline{0};
    std::thread monitor;

    Impl(const Provider& p,Options o,AdmissionGate g):provider(p),options(std::move(o)),gate(std::move(g)) {
        provider.require_healthy();
        if(!SandboxPlatformSupported())Refuse("SANDBOX_UNAVAILABLE","CPU worker requires Linux x86_64 or arm64");
        if(!IsDigest(options.network_genesis)||!IsDigest(options.provider_id)||!IsDigest(options.policy_digest)||
            !IsDigest(options.executable_sha256)||options.profile_id!=CPU_ENGINE||options.maximum_jobs>32||
            options.maximum_active_ms==0||options.maximum_active_ms>3'600'000||options.maximum_memory_bytes<64ULL*1024*1024||
            options.maximum_memory_bytes>1024ULL*1024*1024||options.meter_interval_ms<10||options.meter_interval_ms>1000||
            options.ready_timeout_ms<100||options.ready_timeout_ms>5000||options.maximum_state_bytes<1024*1024||
            options.maximum_state_bytes>1024ULL*1024*1024||options.maximum_history_jobs==0||options.maximum_history_jobs>4096)
            Refuse("POLICY_INVALID","invalid local worker policy");
        if(options.state_directory.empty()||options.state_directory.front()!='/')Refuse("UNSAFE_PATH","worker state directory must be absolute");
        directory=Fd(open(options.state_directory.c_str(),O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW));struct stat st{};
        if(directory.get()<0||fstat(directory.get(),&st)!=0||!S_ISDIR(st.st_mode)||st.st_uid!=getuid()||(st.st_mode&0077)!=0)
            Refuse("UNSAFE_PATH","worker state directory must be owner-only mode 0700");
        lock_file=Fd(openat(directory.get(),".worker.lock",O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW,0600));SafeStat(lock_file.get());
        if(flock(lock_file.get(),LOCK_EX|LOCK_NB)!=0)Refuse("WORKER_ALREADY_RUNNING","worker state already has an owner");
        Writer meta;meta.String("BTX/ComputeNet/WorkerStore/v1");meta.String(options.network_genesis);meta.String(options.provider_id);
        Fd m(openat(directory.get(),".worker.meta",O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600));
        if(m.get()<0&&errno==EEXIST){
            m=Fd(openat(directory.get(),".worker.meta",O_RDONLY|O_CLOEXEC|O_NOFOLLOW));const auto info=SafeStat(m.get());
            if(info.st_size!=static_cast<off_t>(meta.bytes.size())||ReadAt(m.get(),0,meta.bytes.size())!=meta.bytes)
                Refuse("NETWORK_MISMATCH","worker store identity or genesis does not match policy");
        }else{
            SafeStat(m.get());WriteAll(m.get(),meta.bytes);
            if(fsync(m.get())!=0||fsync(directory.get())!=0)Refuse("WORKER_STATE_IO","cannot persist worker store identity");
        }
        cpu_set_t available;CPU_ZERO(&available);
        if(sched_getaffinity(0,sizeof(available),&available)!=0)Refuse("SANDBOX_UNAVAILABLE","cannot inspect CPU affinity");
        if(options.allowed_cpus.empty()){
            for(int cpu=0;cpu<CPU_SETSIZE&&cpus.size()<options.maximum_jobs;++cpu)if(CPU_ISSET(cpu,&available))cpus.push_back(cpu);
        }else{
            std::set<int> unique;
            for(const auto cpu:options.allowed_cpus){
                if(cpu<0||cpu>=CPU_SETSIZE||!CPU_ISSET(cpu,&available)||!unique.insert(cpu).second)
                    Refuse("POLICY_INVALID","CPU policy is outside host affinity or repeats a CPU");
                cpus.push_back(cpu);
            }
        }
        if(cpus.size()<options.maximum_jobs)Refuse("RESOURCE_EXHAUSTED","configured slots exceed allowed CPU set");
        executable=PinBinary(provider,options);Load();
        monitor=std::thread([this]{Monitor();});
    }

    ~Impl(){Stop();}
    void Validate(const JobRequest& q)const {
        const auto& b=q.binding;
        if(!IsDigest(b.job_id)||!IsDigest(b.lease_id)||!IsDigest(b.attempt_id)||!IsDigest(b.quote_id)||!IsDigest(b.input_digest))
            Refuse("BINDING_INVALID","worker identifiers must be canonical digests");
        if(b.network_genesis!=options.network_genesis)Refuse("NETWORK_MISMATCH","worker genesis mismatch");
        if(b.provider_id!=options.provider_id||b.policy_digest!=options.policy_digest||b.profile_id!=options.profile_id)
            Refuse("POLICY_MISMATCH","job does not bind the current provider profile and policy");
        if(q.worker_binary_sha256!=options.executable_sha256||b.artifact_digest!=options.executable_sha256||
            b.input_digest!=InputDigest(provider,q.workload))Refuse("MANIFEST_MISMATCH","worker executable or input digest mismatch");
        if(q.gpu_devices!=0||q.workload.engine!=CPU_ENGINE||!q.modelnet_resource_id.empty())
            Refuse("PROFILE_UNAVAILABLE","engine or ModelNet/GPU runtime has not been qualified");
        if(q.confidential_payload)Refuse("CONFIDENTIALITY_UNQUALIFIED","worker profile accepts public synthetic input only");
        if(q.workload.dimension<16||q.workload.dimension>64||q.workload.iterations==0||q.workload.iterations>200'000'000||
            q.max_active_ms==0||q.max_active_ms>options.maximum_active_ms||q.max_wall_ms<q.max_active_ms||
            q.max_wall_ms>4*q.max_active_ms+10'000||q.memory_bytes<64ULL*1024*1024||q.memory_bytes>options.maximum_memory_bytes)
            Refuse("RESOURCE_EXHAUSTED","job exceeds installed CPU profile or owner limits");
    }
    bool Allowed(const JobRequest& q)const noexcept{try{return gate&&gate(q);}catch(...){return false;}}
    void Budget(std::uint64_t amount){if(amount>options.maximum_state_bytes-state_bytes)Refuse("RESOURCE_EXHAUSTED","worker durable state budget exhausted");}
    Entry& Find(const std::string& id)const{const auto it=entries.find(id);if(it==entries.end())Refuse("JOB_NOT_FOUND","unknown worker job");return *it->second;}

    void Apply(Entry& entry,const Event& event){
        auto& s=entry.snapshot;s.binding=event.binding;s.meter_epoch=event.meter_epoch;s.active_ms=event.active_ms;s.latest_sequence=event.sequence;
        s.process_cpu_us=event.process_cpu_us;
        if(!event.output_digest.empty()){
            if(!IsDigest(event.output_digest)||event.output_hex.size()!=64)Refuse("RECOVERY_REQUIRED","invalid fixed worker output");
            s.output_digest=event.output_digest;s.output_hex=event.output_hex;
            const auto output=Unhex(event.output_hex);Reader reader(output);
            reader.U64();reader.U64();reader.U64();s.completed_iterations=reader.U64();reader.End();
        }
        if(!event.fault_code.empty())s.fault_code=event.fault_code;
        switch(event.kind){
        case EventKind::PREPARED:s.state=State::PREPARING;break;
        case EventKind::READY:s.state=State::READY;s.sandbox_ready=true;break;
        case EventKind::STARTED:case EventKind::USAGE:
            if(s.state!=State::DRAINING)s.state=State::RUNNING;
            break;
        case EventKind::RESULT:break;
        case EventKind::FAULT:case EventKind::DRAINING:s.state=State::DRAINING;break;
        case EventKind::STOP:
            s.physical_stop_confirmed=event.physical_stop_confirmed;
            if(!s.physical_stop_confirmed)s.state=State::RECOVERY_REQUIRED;
            else if(event.fault_code.empty()&&!s.output_digest.empty())s.state=State::COMPLETED;
            else if(event.fault_code=="CANCELLED")s.state=State::CANCELLED;
            else s.state=State::FAILED;
            break;
        case EventKind::NO_START:
            s.state=State::NOT_STARTED;s.execution_never_started=true;s.physical_stop_confirmed=false;
            s.meter_epoch.clear();s.cpu_id=-1;break;
        }
        entry.previous=event.event_id;
    }
    Event ReadEvent(const Entry& entry,const Index& index)const{
        Fd reopened;
        if(entry.journal.get()<0){
            reopened=Fd(openat(directory.get(),(entry.request.binding.job_id+".events").c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW));
            SafeStat(reopened.get());
        }
        auto record=ReadAt(entry.journal.get()<0?reopened.get():entry.journal.get(),index.offset+4,index.size);
        if(record.size()<32)Refuse("RECOVERY_REQUIRED","short worker event");
        const auto body=std::span<const std::uint8_t>(record.data(),record.size()-32);
        const auto calculated=Hex(provider.hash(Digest::Sha256,body));
        if(calculated!=index.hash||Hex(std::span<const std::uint8_t>(record.data()+record.size()-32,32))!=calculated)
            Refuse("RECOVERY_REQUIRED","worker event digest changed");
        auto e=DecodeEventBody(body);e.event_id=calculated;
        if(!SameBinding(e.binding,entry.request.binding))Refuse("RECOVERY_REQUIRED","worker event binding changed");
        return e;
    }
    void Record(Entry& entry,EventKind kind,std::uint64_t active,std::uint64_t start,std::uint64_t end,
                const std::string& fault={},const std::string& output={},const std::string& output_hex={},bool stopped=false){
        if(entry.journal_failed)Refuse("RECOVERY_REQUIRED","worker journal is fenced");
        Event event;event.binding=entry.request.binding;event.kind=kind;event.sequence=entry.records.size()+1;
        event.previous_event_id=entry.previous;event.meter_epoch=entry.snapshot.meter_epoch;event.active_ms=active;
        if(kind==EventKind::NO_START){
            if(entry.pid>0||entry.snapshot.child_pid!=-1||entry.go_sent||entry.started||entry.snapshot.sandbox_ready||
                active!=0||start!=0||entry.snapshot.process_cpu_us!=0||!output.empty()||!output_hex.empty()||stopped)
                Refuse("NO_START_CONFLICT","worker process or readiness already existed");
            event.meter_epoch.clear();
        }
        event.monotonic_start_ns=start;event.monotonic_end_ns=end;event.observed_wall_ms=WallMs();
        event.process_cpu_us=entry.snapshot.process_cpu_us;
        event.output_digest=output;event.output_hex=output_hex;event.fault_code=fault;event.physical_stop_confirmed=stopped;
        auto body=EncodeEventBody(event);const auto hash=provider.hash(Digest::Sha256,body);event.event_id=Hex(hash);
        Writer frame;frame.U32(body.size()+hash.size());frame.bytes.insert(frame.bytes.end(),body.begin(),body.end());
        frame.bytes.insert(frame.bytes.end(),hash.begin(),hash.end());Budget(frame.bytes.size());
        const auto offset=lseek(entry.journal.get(),0,SEEK_END);
        if(offset<0)Refuse("WORKER_STATE_IO","cannot seek worker journal");
        try{WriteAll(entry.journal.get(),frame.bytes);if(fsync(entry.journal.get())!=0)Refuse("WORKER_STATE_IO","cannot sync worker event");}
        catch(...){entry.journal_failed=true;throw;}
        state_bytes+=frame.bytes.size();entry.records.push_back({static_cast<std::uint64_t>(offset),static_cast<std::uint32_t>(body.size()+hash.size()),event.event_id});
        Apply(entry,event);CloseFinished(entry);
    }
    // A finished job takes no more events. Keeping its journal open would cost
    // one descriptor per job for as long as btxd runs; ReadEvent reopens it.
    static void CloseFinished(Entry& entry){
        if(entry.snapshot.physical_stop_confirmed||entry.snapshot.execution_never_started)entry.journal=Fd();
    }
    void Load(){
        Fd copied(fcntl(directory.get(),F_DUPFD_CLOEXEC,16));
        if(copied.get()<0)Refuse("RECOVERY_REQUIRED","cannot enumerate worker store");
        DIR* raw=fdopendir(copied.get());if(!raw)Refuse("RECOVERY_REQUIRED","cannot enumerate worker store");
        copied.release();
        const auto close_directory=[](DIR* value){closedir(value);};
        std::unique_ptr<DIR,decltype(close_directory)> listing(raw,close_directory);std::set<std::string> requests,events;
        while(const auto* item=readdir(listing.get())){
            std::string name(item->d_name);if(name=="."||name=="..")continue;
            struct stat st{};
            if(fstatat(directory.get(),name.c_str(),&st,AT_SYMLINK_NOFOLLOW)!=0||!S_ISREG(st.st_mode)||st.st_uid!=getuid()||
                (st.st_mode&0077)!=0||st.st_nlink!=1||st.st_size<0)Refuse("UNSAFE_PATH","unexpected worker store entry");
            if(static_cast<std::uint64_t>(st.st_size)>options.maximum_state_bytes-state_bytes)Refuse("RECOVERY_REQUIRED","worker store exceeds state bound");
            state_bytes+=st.st_size;
            if(name==".worker.lock"||name==".worker.meta")continue;
            if(name.size()==72&&name.ends_with(".request")&&IsDigest(name.substr(0,64)))requests.insert(name.substr(0,64));
            else if(name.size()==71&&name.ends_with(".events")&&IsDigest(name.substr(0,64)))events.insert(name.substr(0,64));
            else Refuse("RECOVERY_REQUIRED","unknown entry in worker store");
        }
        if(requests.size()>options.maximum_history_jobs||requests!=events)Refuse("RECOVERY_REQUIRED","worker request/event inventory is incomplete");
        for(const auto& id:requests){
            auto e=std::make_unique<Entry>();
            Fd request(openat(directory.get(),(id+".request").c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW));const auto rstat=SafeStat(request.get());
            if(rstat.st_size<32||rstat.st_size>static_cast<off_t>(MAX_PACKET))Refuse("RECOVERY_REQUIRED","invalid worker request length");
            auto raw_request=ReadAt(request.get(),0,rstat.st_size);const auto body=std::span<const std::uint8_t>(raw_request.data(),raw_request.size()-32);
            if(!btx::cryptocore::constant_time_equal(provider.hash(Digest::Sha256,body),std::span<const std::uint8_t>(raw_request.data()+raw_request.size()-32,32)))
                Refuse("RECOVERY_REQUIRED","worker request digest mismatch");
            e->request=DecodeRequest(body);e->encoded_request=Bytes(body.begin(),body.end());
            if(e->request.binding.job_id!=id||e->request.binding.network_genesis!=options.network_genesis||e->request.binding.provider_id!=options.provider_id)
                Refuse("RECOVERY_REQUIRED","worker request belongs to a different store identity");
            e->snapshot.binding=e->request.binding;e->journal=Fd(openat(directory.get(),(id+".events").c_str(),O_RDWR|O_APPEND|O_CLOEXEC|O_NOFOLLOW));
            const auto jstat=SafeStat(e->journal.get());std::uint64_t offset=0;
            while(offset<static_cast<std::uint64_t>(jstat.st_size)){
                auto length=ReadAt(e->journal.get(),offset,4);Reader reader(length);const auto n=reader.U32();
                if(n<32||n>MAX_PACKET||offset+4+n>static_cast<std::uint64_t>(jstat.st_size))Refuse("RECOVERY_REQUIRED","worker event tail is torn");
                auto frame=ReadAt(e->journal.get(),offset+4,n);Index index{offset,n,Hex(std::span<const std::uint8_t>(frame.data()+n-32,32))};
                const auto event=ReadEvent(*e,index);
                const bool no_start=event.kind==EventKind::NO_START;
                if(event.sequence!=e->records.size()+1||event.previous_event_id!=e->previous||
                    (no_start?(!event.meter_epoch.empty()||event.active_ms!=0||event.monotonic_start_ns!=0||event.process_cpu_us!=0||
                        event.physical_stop_confirmed||e->snapshot.sandbox_ready||!event.output_digest.empty()||!event.output_hex.empty()):!IsDigest(event.meter_epoch))||
                    (!no_start&&!e->snapshot.meter_epoch.empty()&&event.meter_epoch!=e->snapshot.meter_epoch)||event.active_ms<e->snapshot.active_ms||
                    event.active_ms>e->request.max_active_ms||e->snapshot.physical_stop_confirmed||e->snapshot.execution_never_started)
                    Refuse("RECOVERY_REQUIRED","worker event chain or cumulative meter is invalid");
                e->records.push_back(index);Apply(*e,event);offset+=4+n;
            }
            if(!e->snapshot.physical_stop_confirmed&&!e->snapshot.execution_never_started){e->snapshot.state=State::RECOVERY_REQUIRED;e->snapshot.fault_code="RECOVERY_REQUIRED";fenced=true;}
            CloseFinished(*e);
            entries.emplace(id,std::move(e));
        }
    }
    int FreeCpu()const{
        std::set<int> occupied;std::size_t held=0;
        for(const auto& [id,e]:entries){(void)id;if(!e->snapshot.physical_stop_confirmed&&!e->snapshot.execution_never_started){++held;if(e->snapshot.cpu_id>=0)occupied.insert(e->snapshot.cpu_id);}}
        if(held>=options.maximum_jobs)return -1;
        for(const auto cpu:cpus)if(!occupied.contains(cpu))return cpu;
        return -1;
    }
    void Spawn(Entry& entry){
        int sockets[2];if(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0,sockets)!=0)
            Refuse("SANDBOX_UNAVAILABLE","private Unix socketpair unavailable");
        Fd parent_socket(sockets[0]),child_socket(sockets[1]);auto token=provider.random(TOKEN_BYTES);
        auto token_fd=NewMemfd("btx-computed-token",false);Writer material;material.bytes.assign(token.data(),token.data()+token.size());
        material.U64(MonotonicNs()+static_cast<std::uint64_t>(options.ready_timeout_ms)*1'000'000ULL);
        WriteAll(token_fd.get(),material.bytes);OPENSSL_cleanse(material.bytes.data(),material.bytes.size());Seal(token_fd.get());
        Fd channel_high(fcntl(child_socket.get(),F_DUPFD_CLOEXEC,16));Fd token_high(fcntl(token_fd.get(),F_DUPFD_CLOEXEC,16));
        Fd executable_high(fcntl(executable.get(),F_DUPFD_CLOEXEC,16));Fd null_fd(open("/dev/null",O_RDWR|O_CLOEXEC|O_NOFOLLOW));
        Fd null_high(fcntl(null_fd.get(),F_DUPFD_CLOEXEC,16));
        if(channel_high.get()<0||token_high.get()<0||executable_high.get()<0||null_high.get()<0)
            Refuse("SANDBOX_UNAVAILABLE","cannot isolate inherited worker descriptors");
        const auto parent=getpid();entry.launch_ns=MonotonicNs();
        const pid_t pid=fork();
        if(pid<0)Refuse("RESOURCE_EXHAUSTED","cannot create worker process");
        if(pid==0){
            // Async-signal-safe path only. This fresh exec discards all parent
            // address-space state, including any wallet or provider key memory.
            if(prctl(PR_SET_PDEATHSIG,SIGKILL)!=0||getppid()!=parent||setpgid(0,0)!=0)_exit(78);
            if(dup3(channel_high.get(),CHANNEL_FD,0)<0||dup3(token_high.get(),TOKEN_FD,0)<0||
                dup3(executable_high.get(),EXEC_FD,O_CLOEXEC)<0||dup3(null_high.get(),0,0)<0||
                dup3(null_high.get(),1,0)<0||dup3(null_high.get(),2,0)<0)_exit(78);
            if(syscall(SYS_close_range,6U,UINT_MAX,0U)!=0||chdir("/")!=0)_exit(78);
            sigset_t mask;sigemptyset(&mask);if(sigprocmask(SIG_SETMASK,&mask,nullptr)!=0)_exit(78);
            const char* argv[]={"btx-computed","--worker-child",nullptr};const char* env[]={"LANG=C","LC_ALL=C",nullptr};
            syscall(SYS_execveat,EXEC_FD,"",argv,env,AT_EMPTY_PATH);_exit(78);
        }
        entry.pid=pid;entry.snapshot.child_pid=pid;entry.channel=std::move(parent_socket);
        setpgid(pid,pid); // The child also requires this before exec.
        Writer command;command.U8(1);command.bytes.insert(command.bytes.end(),token.data(),token.data()+token.size());
        command.U32(entry.snapshot.cpu_id);command.U32(options.meter_interval_ms);command.U32(entry.encoded_request.size());
        command.bytes.insert(command.bytes.end(),entry.encoded_request.begin(),entry.encoded_request.end());
        const auto sent=send(entry.channel.get(),command.bytes.data(),command.bytes.size(),MSG_DONTWAIT|MSG_NOSIGNAL);
        OPENSSL_cleanse(command.bytes.data(),command.bytes.size());token.clear();
        if(sent!=static_cast<ssize_t>(command.bytes.size())){Kill(pid);Refuse("WORKER_IPC_LOST","cannot send scoped worker launch");}
    }
    void RequestStop(Entry& entry,const std::string& reason){
        if(entry.snapshot.physical_stop_confirmed||entry.snapshot.execution_never_started||entry.cancel_ns!=0)return;
        entry.cancel_ns=MonotonicNs();entry.end_fault=reason;
        Record(entry,EventKind::DRAINING,entry.snapshot.active_ms,entry.started_ns,entry.cancel_ns,reason);
        const std::uint8_t cancel=3;
        if(entry.channel.get()>=0)send(entry.channel.get(),&cancel,1,MSG_DONTWAIT|MSG_NOSIGNAL);
    }
    void Process(Entry& entry,const ChildMessage& message){
        const auto now=MonotonicNs();
        if(message.child_pid!=static_cast<std::uint32_t>(entry.snapshot.child_pid)||message.sequence!=entry.child_sequence+1||
            message.active_ns<entry.child_active_ns||message.active_ns>entry.request.max_active_ms*1'000'000ULL||
            message.iterations>entry.request.workload.iterations||message.end_ns>now+5'000'000ULL)
            Refuse("IPC_PROTOCOL_ERROR","worker sequence, identity, time, or budget mismatch");
        entry.child_sequence=message.sequence;entry.child_active_ns=message.active_ns;
        entry.snapshot.completed_iterations=message.iterations;
        const auto active=message.active_ns/1'000'000ULL;
        switch(message.kind){
        case ChildKind::READY:
            if(entry.snapshot.sandbox_ready||entry.go_sent||message.active_ns!=0||message.start_ns<entry.launch_ns||message.end_ns!=message.start_ns)
                Refuse("IPC_PROTOCOL_ERROR","invalid worker readiness transition");
            entry.ready_ns=message.start_ns;Record(entry,EventKind::READY,0,message.start_ns,message.end_ns);break;
        case ChildKind::STARTED:
            if(!entry.snapshot.sandbox_ready||!entry.go_sent||entry.started||message.active_ns!=0||message.start_ns<entry.go_ns||message.end_ns!=message.start_ns)
                Refuse("IPC_PROTOCOL_ERROR","worker started without accepted readiness");
            entry.started=true;entry.started_ns=message.start_ns;
            Record(entry,EventKind::STARTED,0,message.start_ns,message.end_ns);break;
        case ChildKind::USAGE:
            if(!entry.started||message.start_ns!=entry.started_ns||message.end_ns<entry.started_ns||message.active_ns>message.end_ns-entry.started_ns)
                Refuse("IPC_PROTOCOL_ERROR","worker usage lies outside admitted interval");
            if(entry.cancel_ns==0||message.end_ns<=entry.cancel_ns)
                Record(entry,EventKind::USAGE,active,message.start_ns,message.end_ns);
            break;
        case ChildKind::RESULT:{
            if(!entry.started||message.start_ns!=entry.started_ns||message.iterations!=entry.request.workload.iterations||message.output[3]!=message.iterations)
                Refuse("IPC_PROTOCOL_ERROR","worker result does not match the exact job");
            if(entry.cancel_ns!=0&&message.end_ns>entry.cancel_ns)break;
            Writer output;for(const auto v:message.output)output.U64(v);
            Record(entry,EventKind::RESULT,entry.snapshot.active_ms,message.start_ns,message.end_ns,{},Hex(provider.hash(Digest::Sha256,output.bytes)),Hex(output.bytes));
            break;}
        case ChildKind::FAULT:
            if(message.fault==ChildFault::NONE)Refuse("IPC_PROTOCOL_ERROR","empty worker fault");
            if(entry.end_fault.empty())entry.end_fault=FaultName(message.fault);
            Record(entry,EventKind::FAULT,entry.snapshot.active_ms,entry.started_ns,now,entry.end_fault);break;
        case ChildKind::EXIT_NOTICE:
            if(entry.exit_notice)Refuse("IPC_PROTOCOL_ERROR","repeated worker exit notice");
            entry.exit_notice=true;if(entry.end_fault.empty())entry.end_fault=FaultName(message.fault);break;
        }
    }
    void Receive(Entry& entry){
        if(entry.channel_eof)return;
        std::array<std::uint8_t,MAX_PACKET> buffer{};
        for(int n=0;n<64;++n){
            const auto got=recv(entry.channel.get(),buffer.data(),buffer.size(),MSG_DONTWAIT|MSG_TRUNC);
            if(got<0&&(errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR))return;
            // SOCK_SEQPACKET may report ECONNRESET after a child exits with an
            // unread concurrent CANCEL. This is transport closure, not a
            // malformed record. Physical stop still requires wait4 below.
            if(got==0||(got<0&&errno==ECONNRESET)){entry.channel_eof=true;return;}
            if(got<0||got>static_cast<ssize_t>(buffer.size()))Refuse("IPC_PROTOCOL_ERROR","invalid worker frame size");
            Process(entry,DecodeChild(std::span<const std::uint8_t>(buffer.data(),static_cast<std::size_t>(got))));
        }
    }
    void Reap(Entry& entry){
        int status=0;struct rusage usage{};const auto result=wait4(entry.pid,&status,WNOHANG,&usage);
        if(result==0||(result<0&&errno==EINTR))return;
        if(result!=entry.pid)Refuse("RECOVERY_REQUIRED","cannot confirm worker process ownership and stop");
        // A reaped PID must never remain eligible for kill(): the OS may reuse it
        // immediately, including if final-frame validation below throws.
        entry.pid=-1;
        // Drain final queued frames before physical stop is recorded.
        Receive(entry);entry.snapshot.child_exit_code=WIFEXITED(status)?WEXITSTATUS(status):128+(WIFSIGNALED(status)?WTERMSIG(status):0);
        const auto actual_us=static_cast<std::uint64_t>(usage.ru_utime.tv_sec+usage.ru_stime.tv_sec)*1'000'000ULL+usage.ru_utime.tv_usec+usage.ru_stime.tv_usec;
        entry.snapshot.process_cpu_us=actual_us;
        if(entry.snapshot.active_ms>actual_us/1000+2)entry.end_fault="METER_PROCESS_MISMATCH";
        if(entry.end_fault.empty()&&(entry.snapshot.child_exit_code!=0||entry.snapshot.output_digest.empty()))entry.end_fault="WORKER_EXIT_FAILURE";
        entry.channel=Fd();
        Record(entry,EventKind::STOP,entry.snapshot.active_ms,entry.started_ns,MonotonicNs(),entry.end_fault,{}, {},true);
        entry.snapshot.cpu_id=-1;
    }
    void Fence(Entry& entry,const std::string& reason,const std::string& detail={})noexcept{
        fenced=true;entry.snapshot.state=State::RECOVERY_REQUIRED;
        try{entry.snapshot.fault_code=reason;entry.snapshot.failure_reason=detail;}catch(...){}
        Kill(entry.pid);
        // Do not invent a STOP when journal durability or wait ownership failed.
    }
    void Monitor()noexcept{
        std::unique_lock lock(mutex);
        for(;;){
            const auto now=MonotonicNs();bool active=false;
            const auto elapsed=[](std::uint64_t current,std::uint64_t since){return current>since?current-since:0ULL;};
            for(auto& [id,e]:entries){(void)id;if(e->pid<=0)continue;active=true;
                try{
                    if(!e->journal_failed)Receive(*e);
                    const auto check_now=MonotonicNs();
                    std::uint64_t stopped_credit=e->stopped_credit_ns;
                    if(TaskStopped(e->pid)){
                        if(e->stopped_since_ns==0)e->stopped_since_ns=check_now;
                        stopped_credit+=elapsed(check_now,e->stopped_since_ns);
                    }else if(e->stopped_since_ns!=0){
                        e->stopped_credit_ns+=elapsed(check_now,e->stopped_since_ns);
                        e->stopped_since_ns=0;
                        stopped_credit=e->stopped_credit_ns;
                    }
                    if(!e->journal_failed&&e->cancel_ns==0&&!e->exit_notice){
                        if(shutdown)RequestStop(*e,"CANCELLED");
                        else if(e->channel_eof)RequestStop(*e,"WORKER_IPC_LOST");
                        else if(!Allowed(e->request))RequestStop(*e,"RESOURCE_GOVERNOR_REVOKED");
                        else if(!e->snapshot.sandbox_ready&&elapsed(check_now,e->launch_ns)>static_cast<std::uint64_t>(options.ready_timeout_ms)*1'000'000ULL)
                            RequestStop(*e,"SANDBOX_UNAVAILABLE");
                        else if(e->snapshot.sandbox_ready&&!e->go_sent&&elapsed(check_now,e->ready_ns)>5'000'000'000ULL)RequestStop(*e,"START_AUTHORIZATION_EXPIRED");
                        else if(e->go_sent){
                            const auto ran=elapsed(check_now,e->go_ns);
                            const auto credited=ran>stopped_credit?ran-stopped_credit:0ULL;
                            if(credited>e->request.max_wall_ms*1'000'000ULL)RequestStop(*e,"WALL_LIMIT_REACHED");
                        }
                    }
                    const auto kill_now=MonotonicNs();
                    if(e->journal_failed||(e->cancel_ns!=0&&elapsed(kill_now,e->cancel_ns)>100'000'000ULL))Kill(e->pid);
                    Reap(*e);
                }catch(const WorkerError& error){Fence(*e,error.Code(),error.what());}
                catch(...){Fence(*e,"RECOVERY_REQUIRED");}
            }
            changed.notify_all();
            if(shutdown&&(!active||now>=shutdown_deadline)){
                for(auto& [id,e]:entries){(void)id;if(e->pid>0){Kill(e->pid);e->snapshot.state=State::RECOVERY_REQUIRED;fenced=true;}}
                shutdown_done=true;changed.notify_all();return;
            }
            changed.wait_for(lock,std::chrono::milliseconds(10));
        }
    }

    Entry& CreateEntry(const JobRequest& request,const Bytes& encoded,int cpu){
        if(entries.size()>=options.maximum_history_jobs)Refuse("RESOURCE_EXHAUSTED","worker history retention bound reached");
        const auto& id=request.binding.job_id;
        // An untracked file may be an interrupted earlier write. Never
        // reinterpret unknown durable history as proof of nonexecution.
        for(const auto* suffix:{".request",".events"}){
            struct stat info{};
            if(fstatat(directory.get(),(id+suffix).c_str(),&info,AT_SYMLINK_NOFOLLOW)==0||errno!=ENOENT){
                fenced=true;Refuse("RECOVERY_REQUIRED","untracked durable worker history blocks a new job identity");
            }
        }
        auto added=std::make_unique<Entry>();added->request=request;added->encoded_request=encoded;added->snapshot.binding=request.binding;
        added->snapshot.cpu_id=cpu;if(cpu>=0)added->snapshot.meter_epoch=Hex(provider.random(32).view());
        auto& entry=*added;const auto hash=provider.hash(Digest::Sha256,encoded);Budget(encoded.size()+hash.size()+MAX_PACKET);
        try{
            Fd request_fd(openat(directory.get(),(id+".request").c_str(),O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600));SafeStat(request_fd.get());
            WriteAll(request_fd.get(),encoded);WriteAll(request_fd.get(),hash);
            if(fsync(request_fd.get())!=0)Refuse("WORKER_STATE_IO","cannot persist exact worker request");
            state_bytes+=encoded.size()+hash.size();
            entry.journal=Fd(openat(directory.get(),(id+".events").c_str(),O_RDWR|O_APPEND|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600));SafeStat(entry.journal.get());
            if(fsync(entry.journal.get())!=0||fsync(directory.get())!=0)Refuse("WORKER_STATE_IO","cannot persist worker event file");
            entries.emplace(id,std::move(added));return entry;
        }catch(...){fenced=true;throw;}
    }
    Event AbortUnstarted(const JobRequest& request){
        std::lock_guard lock(mutex);Validate(request);const auto encoded=EncodeRequest(request);
        if(const auto existing=entries.find(request.binding.job_id);existing!=entries.end()){
            const auto& entry=*existing->second;
            if(entry.encoded_request!=encoded)Refuse("REPLAY_CONFLICT","job identity has different immutable input");
            if(!entry.snapshot.execution_never_started||entry.records.empty())
                Refuse("NO_START_CONFLICT","existing worker history cannot be declared never started");
            return ReadEvent(entry,entry.records.back());
        }
        if(fenced||shutdown)Refuse("RECOVERY_REQUIRED","worker history cannot establish nonexecution while fenced or stopped");
        auto& entry=CreateEntry(request,encoded,-1);
        try{Record(entry,EventKind::NO_START,0,0,MonotonicNs(),"NO_PROCESS_WAS_STARTED");}
        catch(...){Fence(entry,"RECOVERY_REQUIRED");throw;}
        changed.notify_all();return ReadEvent(entry,entry.records.back());
    }
    Snapshot Prepare(const JobRequest& request){
        std::unique_lock lock(mutex);Validate(request);const auto encoded=EncodeRequest(request);
        if(const auto existing=entries.find(request.binding.job_id);existing!=entries.end()){
            if(existing->second->encoded_request!=encoded)Refuse("REPLAY_CONFLICT","job identity has different immutable input");
            return existing->second->snapshot;
        }
        if(!options.hosting_enabled||draining||shutdown)Refuse("HOSTING_DISABLED","worker hosting requires explicit owner policy");
        if(fenced)Refuse("RECOVERY_REQUIRED","unfinished or damaged worker state requires reconciliation");
        if(!Allowed(request))Refuse("RESOURCE_GOVERNOR_DENIED","local resource governor denied the job");
        const int cpu=FreeCpu();if(cpu<0)Refuse("RESOURCE_EXHAUSTED","all configured CPU slots are held");
        auto& entry=CreateEntry(request,encoded,cpu);
        try{
            Record(entry,EventKind::PREPARED,0,0,MonotonicNs());Spawn(entry);
        }catch(const WorkerError& error){
            if(entry.pid>0){entry.end_fault=error.Code();Kill(entry.pid);}
            else{
                try{Record(entry,EventKind::FAULT,0,0,MonotonicNs(),error.Code());Record(entry,EventKind::NO_START,0,0,MonotonicNs(),error.Code());}
                catch(...){Fence(entry,"RECOVERY_REQUIRED");}
            }
            throw;
        }
        changed.notify_all();
        changed.wait_for(lock,std::chrono::milliseconds(options.ready_timeout_ms+500),[&]{return entry.snapshot.state!=State::PREPARING;});
        if(entry.snapshot.state!=State::READY){
            if(!entry.snapshot.physical_stop_confirmed)RequestStop(entry,entry.snapshot.fault_code.empty()?"SANDBOX_UNAVAILABLE":entry.snapshot.fault_code);
            Refuse(entry.snapshot.fault_code.empty()?"SANDBOX_UNAVAILABLE":entry.snapshot.fault_code.c_str(),"worker failed to reach durably recorded sandbox readiness");
        }
        return entry.snapshot;
    }
    Qualification Qualify(){
        Options current;
        {std::lock_guard lock(mutex);current=options;}
        const auto unique=provider.random(32);
        auto identifier=[&](const char* role){
            Writer encoded;encoded.String("BTX/ComputeNet/LocalSandboxQualification/v1");encoded.String(role);
            encoded.bytes.insert(encoded.bytes.end(),unique.data(),unique.data()+unique.size());
            return Hex(provider.hash(Digest::Sha256,encoded.bytes));
        };
        JobRequest q;q.binding.network_genesis=current.network_genesis;q.binding.provider_id=current.provider_id;
        q.binding.profile_id=current.profile_id;q.binding.policy_digest=current.policy_digest;
        q.binding.job_id=identifier("qualification");q.binding.lease_id=identifier("local-capacity-hold");
        q.binding.attempt_id=identifier("fresh-process");q.binding.quote_id=identifier("no-economic-contract");
        q.worker_binary_sha256=current.executable_sha256;q.binding.artifact_digest=current.executable_sha256;
        q.workload.dimension=16;q.workload.iterations=1;q.binding.input_digest=InputDigest(provider,q.workload);
        q.max_active_ms=std::min<std::uint64_t>(1000,current.maximum_active_ms);q.max_wall_ms=q.max_active_ms+1000;
        q.memory_bytes=std::min<std::uint64_t>(128ULL*1024*1024,current.maximum_memory_bytes);
        const auto ready=Prepare(q);
        Cancel(q.binding.job_id);
        {
            std::unique_lock lock(mutex);auto& entry=Find(q.binding.job_id);
            changed.wait_for(lock,std::chrono::seconds(2),[&]{return entry.snapshot.physical_stop_confirmed||entry.snapshot.state==State::RECOVERY_REQUIRED;});
            if(!entry.snapshot.physical_stop_confirmed||entry.snapshot.active_ms!=0||entry.started||entry.go_sent)
                Refuse("SANDBOX_UNAVAILABLE","local sandbox qualification did not stop without active work");
        }
        Qualification qualification;qualification.qualification_id=q.binding.job_id;
        qualification.worker_binary_sha256=current.executable_sha256;qualification.isolation_profile=ISOLATION_PROFILE;
        qualification.policy_digest=current.policy_digest;qualification.meter_epoch=ready.meter_epoch;qualification.cpu_id=ready.cpu_id;
        for(const auto& event:Events(q.binding.job_id,0,256)){
            if(event.kind==EventKind::READY)qualification.ready_event_id=event.event_id;
            if(event.kind==EventKind::STOP&&event.physical_stop_confirmed){qualification.stop_event_id=event.event_id;qualification.observed_wall_ms=event.observed_wall_ms;}
            if(event.active_ms!=0||event.kind==EventKind::STARTED||event.kind==EventKind::USAGE||event.kind==EventKind::RESULT)
                Refuse("SANDBOX_UNAVAILABLE","qualification contained unauthorized work");
        }
        if(qualification.ready_event_id.empty()||qualification.stop_event_id.empty())
            Refuse("SANDBOX_UNAVAILABLE","qualification readiness/stop evidence is incomplete");
        qualification.sandbox_qualified=true;qualification.physical_stop_confirmed=true;return qualification;
    }
    PerformanceSample ProvePerformance(){
        Options current;{std::lock_guard lock(mutex);current=options;}
        const auto unique=provider.random(32);
        auto identifier=[&](const char* role){
            Writer encoded;encoded.String("BTX/ComputeNet/LocalPerformanceSample/v1");encoded.String(role);
            encoded.bytes.insert(encoded.bytes.end(),unique.data(),unique.data()+unique.size());
            return Hex(provider.hash(Digest::Sha256,encoded.bytes));
        };
        JobRequest q;q.binding.network_genesis=current.network_genesis;q.binding.provider_id=current.provider_id;
        q.binding.profile_id=current.profile_id;q.binding.policy_digest=current.policy_digest;
        q.binding.job_id=identifier("performance");q.binding.lease_id=identifier("measured-slot");
        q.binding.attempt_id=identifier("delivered-run");q.binding.quote_id=identifier("no-economic-contract");
        q.worker_binary_sha256=current.executable_sha256;q.binding.artifact_digest=current.executable_sha256;
        q.workload.dimension=32;q.workload.iterations=400;
        q.max_active_ms=std::min<std::uint64_t>(2000,current.maximum_active_ms);q.max_wall_ms=q.max_active_ms+2000;
        q.memory_bytes=std::min<std::uint64_t>(128ULL*1024*1024,current.maximum_memory_bytes);
        q.binding.input_digest=InputDigest(provider,q.workload);
        Prepare(q);Start(q.binding.job_id);
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(q.max_wall_ms+1000);
        Snapshot done;
        while(std::chrono::steady_clock::now()<deadline){
            done=Get(q.binding.job_id);
            if(!done.output_digest.empty()&&done.active_ms>0)break;
            if(done.state==State::FAILED||done.state==State::RECOVERY_REQUIRED)
                Refuse(done.fault_code.empty()?"SANDBOX_UNAVAILABLE":done.fault_code.c_str(),"isolated performance sample failed");
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        Cancel(q.binding.job_id);
        {
            std::unique_lock lock(mutex);auto& entry=Find(q.binding.job_id);
            changed.wait_for(lock,std::chrono::seconds(2),[&]{return entry.snapshot.physical_stop_confirmed||entry.snapshot.state==State::RECOVERY_REQUIRED;});
            if(!entry.snapshot.physical_stop_confirmed)Refuse("SANDBOX_UNAVAILABLE","performance sample was not reaped");
        }
        done=Get(q.binding.job_id);
        if(done.output_digest.empty()||done.active_ms==0)Refuse("SANDBOX_UNAVAILABLE","isolated engine did not deliver measured work");
        PerformanceSample sample;sample.delivered=true;sample.active_ms=done.active_ms;sample.process_cpu_us=done.process_cpu_us;
        sample.output_digest=done.output_digest;sample.job_id=q.binding.job_id;return sample;
    }
    Snapshot Start(const std::string& id){
        std::lock_guard lock(mutex);auto& e=Find(id);
        if(e.go_sent&&e.snapshot.state==State::RUNNING)return e.snapshot;
        if(fenced||e.snapshot.state!=State::READY||!e.snapshot.sandbox_ready||e.cancel_ns!=0)
            Refuse("LEASE_NOT_READY","worker is not awaiting authorized start");
        if(!Allowed(e.request))Refuse("RESOURCE_GOVERNOR_DENIED","local resource governor denied start");
        const std::uint8_t go=2;e.go_ns=MonotonicNs();
        if(send(e.channel.get(),&go,1,MSG_DONTWAIT|MSG_NOSIGNAL)!=1){RequestStop(e,"WORKER_IPC_LOST");Refuse("WORKER_IPC_LOST","cannot start scoped worker");}
        e.go_sent=true;e.snapshot.state=State::RUNNING;changed.notify_all();return e.snapshot;
    }
    Snapshot Cancel(const std::string& id){std::lock_guard lock(mutex);auto& e=Find(id);RequestStop(e,"CANCELLED");changed.notify_all();return e.snapshot;}
    bool Signal(const std::string& id,int signo){
        if(id.empty()||signo<=0)return false;
        std::lock_guard lock(mutex);
        const auto it=entries.find(id);
        if(it==entries.end())return false;
        const auto& e=*it->second;
        if(e.pid<=1||e.snapshot.physical_stop_confirmed)return false;
        const bool pg_ok=::kill(-e.pid,signo)==0;
        const bool pid_ok=::kill(e.pid,signo)==0;
        return pg_ok||pid_ok;
    }
    Snapshot Get(const std::string& id)const{std::lock_guard lock(mutex);return Find(id).snapshot;}
    std::vector<Snapshot> List()const{std::lock_guard lock(mutex);std::vector<Snapshot> result;for(const auto& [id,e]:entries){(void)id;result.push_back(e->snapshot);}return result;}
    std::vector<Event> Events(const std::string& id,std::uint64_t after,std::size_t limit)const{
        if(limit==0||limit>256)Refuse("PAGE_LIMIT_INVALID","worker event page must contain 1 through 256 events");
        std::lock_guard lock(mutex);const auto& e=Find(id);std::vector<Event> result;
        if(after>e.records.size())Refuse("RECEIPT_GAP","worker event cursor is ahead of the journal");
        for(std::uint64_t n=after;n<e.records.size()&&result.size()<limit;++n)result.push_back(ReadEvent(e,e.records[n]));
        return result;
    }
    void Drain(){std::lock_guard lock(mutex);draining=true;}
    bool Recovery()const{std::lock_guard lock(mutex);return fenced;}
    void Stop()noexcept{
        std::lock_guard stopping(stop_mutex);
        {std::lock_guard lock(mutex);if(!shutdown){shutdown=true;shutdown_deadline=MonotonicNs()+2'000'000'000ULL;changed.notify_all();}}
        if(monitor.joinable())monitor.join();
    }
#else
    Impl(const Provider& p,Options o,AdmissionGate g):provider(p),options(std::move(o)),gate(std::move(g)){}
    Qualification Qualify(){Refuse("SANDBOX_UNAVAILABLE","worker execution unsupported on this platform");}
    PerformanceSample ProvePerformance(){Refuse("SANDBOX_UNAVAILABLE","worker execution unsupported on this platform");}
    Event AbortUnstarted(const JobRequest&){Refuse("SANDBOX_UNAVAILABLE","worker execution unsupported on this platform");}
    Snapshot Prepare(const JobRequest&){Refuse("SANDBOX_UNAVAILABLE","worker execution unsupported on this platform");}
    Snapshot Start(const std::string&){Refuse("SANDBOX_UNAVAILABLE","worker execution unsupported on this platform");}
    Snapshot Cancel(const std::string&){Refuse("SANDBOX_UNAVAILABLE","worker execution unsupported on this platform");}
    bool Signal(const std::string&,int){return false;}
    Snapshot Get(const std::string&)const{Refuse("JOB_NOT_FOUND","worker execution unsupported on this platform");}
    std::vector<Snapshot> List()const{return {};}
    std::vector<Event> Events(const std::string&,std::uint64_t,std::size_t)const{return {};}
    void Drain(){}void Stop()noexcept{}bool Recovery()const{return false;}
#endif
};

WorkerController::WorkerController(const Provider& p,Options o,AdmissionGate g):m_impl(std::make_unique<Impl>(p,std::move(o),std::move(g))){}
WorkerController::~WorkerController()=default;
std::uint32_t HostCpuCount(){
#ifdef __linux__
    cpu_set_t available;CPU_ZERO(&available);
    if(sched_getaffinity(0,sizeof(available),&available)!=0)return 0;
    const int count=CPU_COUNT(&available);
    return count>0?static_cast<std::uint32_t>(count):0;
#else
    return 0;
#endif
}
Qualification WorkerController::Qualify(){return m_impl->Qualify();}
PerformanceSample WorkerController::ProvePerformance(){return m_impl->ProvePerformance();}
Event WorkerController::AbortUnstarted(const JobRequest& q){return m_impl->AbortUnstarted(q);}
Snapshot WorkerController::Prepare(const JobRequest& q){return m_impl->Prepare(q);}
Snapshot WorkerController::AuthorizeStart(const std::string& id){return m_impl->Start(id);}
Snapshot WorkerController::Cancel(const std::string& id){return m_impl->Cancel(id);}
bool WorkerController::Signal(const std::string& id,int signo){return m_impl->Signal(id,signo);}
Snapshot WorkerController::Get(const std::string& id)const{return m_impl->Get(id);}
std::vector<Snapshot> WorkerController::List()const{return m_impl->List();}
std::vector<Event> WorkerController::Events(const std::string& id,std::uint64_t after,std::size_t limit)const{return m_impl->Events(id,after,limit);}
void WorkerController::Drain(){m_impl->Drain();}
void WorkerController::Shutdown()noexcept{m_impl->Stop();}
bool WorkerController::RecoveryRequired()const{return m_impl->Recovery();}
} // namespace computenet::worker
