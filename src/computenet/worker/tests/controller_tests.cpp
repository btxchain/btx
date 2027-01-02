// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#include <computenet/worker/controller.h>
#include <computenet/worker/wire.h>

#include <btx/cryptocore/provider.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <latch>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifdef __linux__
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {
using namespace computenet::worker;
using btx::cryptocore::Provider;
using btx::cryptocore::Digest;
using namespace std::chrono_literals;
void Require(bool value,const std::string& reason){if(!value)throw std::runtime_error(reason);}
template<typename F>void Refused(const std::string& code,F&& action){
    try{action();}catch(const WorkerError& e){Require(e.Code()==code,"expected "+code+", received "+e.Code());return;}
    throw std::runtime_error("expected refusal "+code);
}
std::string Id(const Provider& p,const std::string& value){return detail::Hex(p.hash(Digest::Sha256,btx::cryptocore::bytes_of(value)));}
#ifdef __linux__
std::string Temporary(){
    std::array<char,64> name{};std::strcpy(name.data(),"/tmp/btx-worker-tests.XXXXXX");
    Require(mkdtemp(name.data())!=nullptr,"temporary fixture directory");return name.data();
}
Options Policy(const Provider& p,const std::string& executable,const std::string& store){
    Options o;o.executable_path=executable;o.executable_sha256=ExecutableDigest(p,executable);o.state_directory=store;
    o.network_genesis=Id(p,"worker-test-genesis");o.provider_id=Id(p,"worker-test-provider");
    o.policy_digest=Id(p,"worker-test-policy");o.profile_id=CPU_ENGINE;o.hosting_enabled=true;o.maximum_jobs=1;o.meter_interval_ms=20;
    return o;
}
JobRequest Job(const Provider& p,const Options& o,const std::string& id){
    JobRequest q;q.binding.network_genesis=o.network_genesis;q.binding.provider_id=o.provider_id;q.binding.policy_digest=o.policy_digest;
    q.binding.profile_id=o.profile_id;q.binding.job_id=Id(p,"job-"+id);q.binding.lease_id=Id(p,"lease-"+id);
    q.binding.quote_id=Id(p,"quote-"+id);q.binding.attempt_id=Id(p,"attempt-"+id);
    q.worker_binary_sha256=o.executable_sha256;q.binding.artifact_digest=o.executable_sha256;
    q.workload.seed=0x12345678;q.workload.dimension=64;q.workload.iterations=600;
    q.binding.input_digest=InputDigest(p,q.workload);q.max_active_ms=2000;q.max_wall_ms=8000;return q;
}
Snapshot Wait(WorkerController& controller,const std::string& id){
    const auto deadline=std::chrono::steady_clock::now()+10s;Snapshot s;
    while(std::chrono::steady_clock::now()<deadline){
        s=controller.Get(id);if(s.physical_stop_confirmed)return s;
        Require(s.state!=State::RECOVERY_REQUIRED,"worker entered recovery: "+s.fault_code+": "+s.failure_reason);std::this_thread::sleep_for(5ms);
    }
    throw std::runtime_error("physical stop timed out: "+s.fault_code);
}
Snapshot Execute(WorkerController& c,const JobRequest& q){c.Prepare(q);c.AuthorizeStart(q.binding.job_id);return Wait(c,q.binding.job_id);}

int CrashHelper(const std::string& executable,const std::string& store){
    Provider p(btx::cryptocore::Config::public_test());const auto o=Policy(p,executable,store);
    WorkerController c(p,o,[](const JobRequest&){return true;});auto q=Job(p,o,"crash");
    q.workload.iterations=1'000'000;q.binding.input_digest=InputDigest(p,q.workload);
    const auto s=c.Prepare(q);c.AuthorizeStart(q.binding.job_id);
    const int pid=s.child_pid;if(write(6,&pid,sizeof(pid))!=sizeof(pid))_exit(43);
    char command=0;if(read(7,&command,1)!=1)_exit(43);_exit(42);
}
#endif
} // namespace

int main(int argc,char** argv){
#ifndef __linux__
    (void)argc;(void)argv;std::cout<<"BLOCKED: Linux worker qualification unavailable\n";return 77;
#else
    if(argc==4&&std::string(argv[1])=="--crash-helper"){
        try{return CrashHelper(argv[2],argv[3]);}catch(...){return 43;}
    }
    if(argc!=2){std::cerr<<"usage: computenet_worker_tests ABSOLUTE_BTX_COMPUTED\n";return 2;}
    int passed=0,failed=0;
    const std::string executable=std::filesystem::canonical(argv[1]);
    try{
        Provider p(btx::cryptocore::Config::public_test());
        auto Test=[&](const std::string& name,auto&& action){try{action();++passed;std::cout<<"PASS "<<name<<'\n';}
            catch(const std::exception& e){++failed;std::cout<<"FAIL "<<name<<": "<<e.what()<<'\n';}};

        Test("wire_roundtrip_truncation_oversize_and_trailing_bytes",[&]{
            const auto o=Policy(p,executable,Temporary());const auto q=Job(p,o,"wire");const auto encoded=detail::EncodeRequest(q);
            Require(detail::EncodeRequest(detail::DecodeRequest(encoded))==encoded,"exact private request codec");
            for(std::size_t i=0;i<encoded.size();++i)Refused("IPC_PROTOCOL_ERROR",[&]{detail::DecodeRequest(std::span<const std::uint8_t>(encoded.data(),i));});
            auto extra=encoded;extra.push_back(0);Refused("IPC_PROTOCOL_ERROR",[&]{detail::DecodeRequest(extra);});
            extra.resize(detail::MAX_PACKET+1);Refused("IPC_PROTOCOL_ERROR",[&]{detail::DecodeRequest(extra);});
        });
        Test("default_hosting_off_and_absent_resource_authority",[&]{
            auto o=Policy(p,executable,Temporary());o.hosting_enabled=false;
            {WorkerController c(p,o,[](const JobRequest&){return true;});Refused("HOSTING_DISABLED",[&]{c.Prepare(Job(p,o,"disabled"));});}
            o.hosting_enabled=true;WorkerController c(p,o,{});Refused("RESOURCE_GOVERNOR_DENIED",[&]{c.Prepare(Job(p,o,"no-governor"));});
        });
        Test("owner_qualification_reaches_ready_and_stops_without_go",[&]{
            const auto o=Policy(p,executable,Temporary());WorkerController c(p,o,[](const JobRequest&){return true;});
            const auto first=c.Qualify(),second=c.Qualify();
            Require(first.sandbox_qualified&&first.physical_stop_confirmed&&first.active_ms==0&&!first.ready_event_id.empty()&&!first.stop_event_id.empty(),"actual nonbillable qualification evidence");
            Require(second.qualification_id!=first.qualification_id&&second.meter_epoch!=first.meter_epoch,"qualification must execute a fresh handshake");
            for(const auto& event:c.Events(first.qualification_id))Require(event.active_ms==0&&event.kind!=EventKind::STARTED&&event.kind!=EventKind::USAGE&&event.kind!=EventKind::RESULT,"no GO or computation during qualification");
        });
        Test("delivered_work_is_required_before_capacity_is_real",[&]{
            const auto o=Policy(p,executable,Temporary());WorkerController c(p,o,[](const JobRequest&){return true;});
            const auto sample=c.ProvePerformance();
            Require(sample.delivered&&sample.active_ms>0&&!sample.output_digest.empty()&&sample.process_cpu_us>0,"isolated engine delivered measured CPU work");
            const auto host=HostCpuCount();Require(host>0,"host CPU affinity is measurable");
            auto over=o;over.maximum_jobs=host<32?host+1:33;over.state_directory=Temporary();
            Refused(host<32?"RESOURCE_EXHAUSTED":"POLICY_INVALID",[&]{WorkerController refused(p,over,[](const JobRequest&){return true;});});
        });
        Test("denied_admission_has_durable_nonexecution_tombstone",[&]{
            const auto o=Policy(p,executable,Temporary());const auto q=Job(p,o,"never-started");Event tombstone;
            {
                std::atomic<bool> allow{false};WorkerController c(p,o,[&](const JobRequest&){return allow.load();});
                Refused("RESOURCE_GOVERNOR_DENIED",[&]{c.Prepare(q);});tombstone=c.AbortUnstarted(q);
                Require(tombstone.kind==EventKind::NO_START&&tombstone.active_ms==0&&tombstone.meter_epoch.empty()&&
                    !tombstone.physical_stop_confirmed&&tombstone.output_digest.empty(),"nonexecution is distinct from a physical stop");
                const auto s=c.Prepare(q);Require(s.state==State::NOT_STARTED&&s.execution_never_started&&s.child_pid==-1&&s.cpu_id==-1,
                    "durable tombstone permanently prevents this job identity from launching");
                Require(c.AbortUnstarted(q).event_id==tombstone.event_id&&c.Events(q.binding.job_id).size()==1,"exact no-start replay is idempotent");
                Refused("LEASE_NOT_READY",[&]{c.AuthorizeStart(q.binding.job_id);});
                auto changed=q;changed.workload.seed++;changed.binding.input_digest=InputDigest(p,changed.workload);
                Refused("REPLAY_CONFLICT",[&]{c.AbortUnstarted(changed);});
                allow=true;Require(Execute(c,Job(p,o,"after-never-started")).state==State::COMPLETED,"tombstone does not retain a CPU slot");
            }
            WorkerController recovered(p,o,[](const JobRequest&){return true;});
            Require(!recovered.RecoveryRequired()&&recovered.AbortUnstarted(q).event_id==tombstone.event_id&&
                recovered.Prepare(q).execution_never_started,"nonexecution tombstone survives restart without invented STOP or meter");
        });
        Test("finished_jobs_do_not_hold_descriptors",[&]{
            const auto o=Policy(p,executable,Temporary());
            const auto held=[]{std::size_t n=0;for(const auto& entry:std::filesystem::directory_iterator("/proc/self/fd")){(void)entry;++n;}return n;};
            const auto refused=Job(p,o,"descriptors-refused");std::string last;
            {
                WorkerController c(p,o,[](const JobRequest&){return true;});const auto before=held();
                for(int i=0;i<4;++i){
                    const auto q=Job(p,o,"descriptors-"+std::to_string(i));last=q.binding.job_id;
                    Require(Execute(c,q).state==State::COMPLETED,"job completes");
                }
                c.AbortUnstarted(refused);
                Require(held()==before,"a finished job must not keep a descriptor");
                Require(c.Events(last).back().kind==EventKind::STOP&&c.Events(refused.binding.job_id).size()==1,"evidence of a finished job stays readable");
                Require(held()==before,"reading evidence must not keep a descriptor");
            }
            const auto empty=Policy(p,executable,Temporary());std::size_t fresh=0;
            {WorkerController c(p,empty,[](const JobRequest&){return true;});fresh=held();}
            WorkerController recovered(p,o,[](const JobRequest&){return true;});
            Require(!recovered.RecoveryRequired()&&recovered.Events(last).back().kind==EventKind::STOP,"evidence survives a restart");
            Require(held()==fresh,"restored finished jobs must not keep a descriptor");
        });
        Test("existing_process_history_cannot_be_declared_unstarted",[&]{
            const auto o=Policy(p,executable,Temporary());WorkerController c(p,o,[](const JobRequest&){return true;});const auto q=Job(p,o,"already-prepared");
            c.Prepare(q);Refused("NO_START_CONFLICT",[&]{c.AbortUnstarted(q);});c.Cancel(q.binding.job_id);Wait(c,q.binding.job_id);
            Refused("NO_START_CONFLICT",[&]{c.AbortUnstarted(q);});
            for(const auto& event:c.Events(q.binding.job_id))Require(event.kind!=EventKind::NO_START,"actual process evidence cannot be replaced by nonexecution");
        });
        Test("unknown_durable_history_fences_nonexecution_claim",[&]{
            const auto o=Policy(p,executable,Temporary());WorkerController c(p,o,[](const JobRequest&){return true;});const auto q=Job(p,o,"unknown-tail");
            {std::ofstream unknown(o.state_directory+"/"+q.binding.job_id+".request",std::ios::binary);unknown<<"interrupted durable write";}
            Refused("RECOVERY_REQUIRED",[&]{c.AbortUnstarted(q);});Require(c.RecoveryRequired(),"untracked file prevents absence proof");
        });
        Test("real_prefork_descriptor_failure_has_no_fabricated_stop",[&]{
            const auto o=Policy(p,executable,Temporary());WorkerController c(p,o,[](const JobRequest&){return true;});const auto q=Job(p,o,"prefork-failure");
            {
                struct DescriptorPressure{
                    rlimit original{};std::vector<int> held;bool altered{false};
                    ~DescriptorPressure(){for(const int fd:held)close(fd);if(altered)setrlimit(RLIMIT_NOFILE,&original);}
                } pressure;
                Require(getrlimit(RLIMIT_NOFILE,&pressure.original)==0,"read test descriptor limit");
                const rlimit lowered{std::min<rlim_t>(pressure.original.rlim_cur,256),pressure.original.rlim_max};
                Require(lowered.rlim_cur>=32&&setrlimit(RLIMIT_NOFILE,&lowered)==0,"bound descriptor exhaustion fixture");pressure.altered=true;
                pressure.held.reserve(lowered.rlim_cur);
                for(;;){const int fd=open("/dev/null",O_RDONLY|O_CLOEXEC);if(fd<0){Require(errno==EMFILE,"local descriptor exhaustion");break;}pressure.held.push_back(fd);}
                Require(pressure.held.size()>2,"leave exactly two slots for durable request and event files");
                for(int i=0;i<2;++i){close(pressure.held.back());pressure.held.pop_back();}
                Refused("SANDBOX_UNAVAILABLE",[&]{c.Prepare(q);});
            }
            const auto s=c.Get(q.binding.job_id);Require(s.execution_never_started&&s.state==State::NOT_STARTED&&
                !s.physical_stop_confirmed&&s.active_ms==0&&s.child_pid==-1,"failed socketpair did not create a process");
            for(const auto& event:c.Events(q.binding.job_id))Require(event.kind!=EventKind::STOP,"no wait/reap means no physical STOP");
            Require(c.AbortUnstarted(q).kind==EventKind::NO_START,"upstream reconciliation reuses exact existing tombstone");
        });
        Test("exact_binary_and_input_binding",[&]{
            const auto o=Policy(p,executable,Temporary());WorkerController c(p,o,[](const JobRequest&){return true;});
            auto q=Job(p,o,"bad-input");q.workload.seed++;
            Refused("MANIFEST_MISMATCH",[&]{c.Prepare(q);});q=Job(p,o,"bad-binary");q.worker_binary_sha256=std::string(64,'0');
            Refused("MANIFEST_MISMATCH",[&]{c.Prepare(q);});q=Job(p,o,"bad-artifact");q.binding.artifact_digest=std::string(64,'0');
            Refused("MANIFEST_MISMATCH",[&]{c.Prepare(q);});
        });
        Test("network_provider_and_policy_substitution",[&]{
            const auto o=Policy(p,executable,Temporary());WorkerController c(p,o,[](const JobRequest&){return true;});auto q=Job(p,o,"bad-binding");
            q.binding.network_genesis=std::string(64,'0');Refused("NETWORK_MISMATCH",[&]{c.Prepare(q);});
            q=Job(p,o,"bad-binding");q.binding.provider_id=std::string(64,'0');Refused("POLICY_MISMATCH",[&]{c.Prepare(q);});
            q=Job(p,o,"bad-binding");q.binding.policy_digest=std::string(64,'0');Refused("POLICY_MISMATCH",[&]{c.Prepare(q);});
        });
        Test("gpu_modelnet_confidential_and_arbitrary_program_refusal",[&]{
            const auto o=Policy(p,executable,Temporary());WorkerController c(p,o,[](const JobRequest&){return true;});auto q=Job(p,o,"unsupported");
            q.gpu_devices=1;Refused("PROFILE_UNAVAILABLE",[&]{c.Prepare(q);});
            q=Job(p,o,"unsupported");q.modelnet_resource_id="btx://model/test";Refused("PROFILE_UNAVAILABLE",[&]{c.Prepare(q);});
            q=Job(p,o,"unsupported");q.confidential_payload=true;Refused("CONFIDENTIALITY_UNQUALIFIED",[&]{c.Prepare(q);});
            q=Job(p,o,"unsupported");q.workload.engine="/bin/sh";q.binding.input_digest=InputDigest(p,q.workload);
            Refused("PROFILE_UNAVAILABLE",[&]{c.Prepare(q);});
            q=Job(p,o,"command");q.workload.engine="python3 -c pass";q.binding.input_digest=InputDigest(p,q.workload);
            Refused("PROFILE_UNAVAILABLE",[&]{c.Prepare(q);});
            q=Job(p,o,"image");q.workload.engine="docker.io/library/ubuntu:24.04";q.binding.input_digest=InputDigest(p,q.workload);
            Refused("PROFILE_UNAVAILABLE",[&]{c.Prepare(q);});
            q=Job(p,o,"model-path");q.modelnet_resource_id="/var/models/weights.gguf";
            Refused("PROFILE_UNAVAILABLE",[&]{c.Prepare(q);});
            Require(Job(p,o,"pinned").workload.engine==CPU_ENGINE,"the only engine is btx-cpu-matmul-v1");
        });
        Test("cpu_memory_time_and_history_limits",[&]{
            const auto o=Policy(p,executable,Temporary());WorkerController c(p,o,[](const JobRequest&){return true;});auto q=Job(p,o,"limits");
            q.memory_bytes=o.maximum_memory_bytes+1;Refused("RESOURCE_EXHAUSTED",[&]{c.Prepare(q);});
            q=Job(p,o,"limits");q.max_active_ms=o.maximum_active_ms+1;Refused("RESOURCE_EXHAUSTED",[&]{c.Prepare(q);});
            q=Job(p,o,"limits");q.workload.dimension=65;q.binding.input_digest=InputDigest(p,q.workload);Refused("RESOURCE_EXHAUSTED",[&]{c.Prepare(q);});
        });
        Test("zero_usage_before_accepted_ready_and_real_cpu_output",[&]{
            setenv("BTX_TEST_WALLET_SECRET","synthetic-must-not-cross-exec",1);
            const auto o=Policy(p,executable,Temporary());WorkerController c(p,o,[](const JobRequest&){return true;});const auto q=Job(p,o,"real");
            const auto ready=c.Prepare(q);Require(ready.state==State::READY&&ready.sandbox_ready&&ready.active_ms==0,"actual readiness");
            std::this_thread::sleep_for(100ms);Require(c.Get(q.binding.job_id).active_ms==0,"waiting at READY cannot charge");
            const auto duplicate=c.Prepare(q);Require(duplicate.meter_epoch==ready.meter_epoch&&duplicate.child_pid==ready.child_pid,"same job must not launch twice");
            c.AuthorizeStart(q.binding.job_id);const auto s=Wait(c,q.binding.job_id);
            Require(s.state==State::COMPLETED&&s.active_ms>0&&s.active_ms<=q.max_active_ms&&s.completed_iterations==q.workload.iterations,"real bounded CPU execution");
            Require(s.physical_stop_confirmed&&!s.output_digest.empty()&&s.child_exit_code==0,"physical stop and hash-bound result");
            Require(kill(ready.child_pid,0)<0&&errno==ESRCH,"child PID must be absent after wait/reap");
            std::cout<<"EVIDENCE active_ms="<<s.active_ms<<" output_sha256="<<s.output_digest<<" events="<<s.latest_sequence<<'\n';
            const auto events=c.Events(q.binding.job_id);std::string previous;std::uint64_t sequence=0,active=0;
            for(const auto& event:events){Require(event.sequence==++sequence&&event.previous_event_id==previous,"strict durable event chain");
                Require(event.active_ms>=active&&event.active_ms<=q.max_active_ms,"cumulative bounded monotonic usage");
                Require(event.event_id==detail::Hex(p.hash(Digest::Sha256,detail::EncodeEventBody(event))),"CryptoCore event digest");
                previous=event.event_id;active=event.active_ms;}
            Require(events.back().kind==EventKind::STOP&&events.back().physical_stop_confirmed,"STOP only after physical exit");
            Refused("PAGE_LIMIT_INVALID",[&]{c.Events(q.binding.job_id,0,257);});
            Refused("RECEIPT_GAP",[&]{c.Events(q.binding.job_id,s.latest_sequence+1);});
            unsetenv("BTX_TEST_WALLET_SECRET");
        });
        Test("independent_matrix_fixture_matches_native_result",[&]{
            const auto o=Policy(p,executable,Temporary());WorkerController c(p,o,[](const JobRequest&){return true;});auto q=Job(p,o,"oracle");
            q.workload.dimension=16;q.workload.iterations=7;q.binding.input_digest=InputDigest(p,q.workload);const auto s=Execute(c,q);
            Require(s.output_hex=="39bf3f3437708420a357d09f407347f7840a0320114973790000000000000007","independent Python integer matrix fixture");
            Require(s.output_digest=="170d6f7b5fb02d8b2e38ad7cf02591b39b73f054b399198e3e07fa946f8807bf","independent fixture SHA256");
        });
        Test("conflicting_replay_and_atomic_capacity_race",[&]{
            const auto o=Policy(p,executable,Temporary());WorkerController c(p,o,[](const JobRequest&){return true;});
            const auto q1=Job(p,o,"race-1"),q2=Job(p,o,"race-2");std::latch start(3);std::atomic<int> winners{0},refused{0};std::string winner;std::mutex result_mutex;
            auto compete=[&](const JobRequest& q){start.arrive_and_wait();try{c.Prepare(q);++winners;std::lock_guard lock(result_mutex);winner=q.binding.job_id;}
                catch(const WorkerError& e){if(e.Code()=="RESOURCE_EXHAUSTED")++refused;}};
            std::thread a(compete,std::cref(q1)),b(compete,std::cref(q2));start.arrive_and_wait();a.join();b.join();
            Require(winners==1&&refused==1,"exactly one concurrent reservation may hold the sole CPU");
            auto duplicate=winner==q1.binding.job_id?q1:q2;duplicate.workload.seed++;duplicate.binding.input_digest=InputDigest(p,duplicate.workload);
            Refused("REPLAY_CONFLICT",[&]{c.Prepare(duplicate);});c.Cancel(winner);Require(Wait(c,winner).active_ms==0,"cancel READY has no usage");
        });
        Test("cancellation_physically_reaps_and_stops_meter",[&]{
            const auto o=Policy(p,executable,Temporary());WorkerController c(p,o,[](const JobRequest&){return true;});auto q=Job(p,o,"cancel");
            q.workload.iterations=1'000'000;q.binding.input_digest=InputDigest(p,q.workload);const auto ready=c.Prepare(q);
            c.AuthorizeStart(q.binding.job_id);std::this_thread::sleep_for(65ms);const auto draining=c.Cancel(q.binding.job_id);
            Require(!draining.physical_stop_confirmed,"cancel request must not claim physical stop");const auto s=Wait(c,q.binding.job_id);
            Require(s.state==State::CANCELLED&&s.physical_stop_confirmed,"physical cancellation");const auto high=s.active_ms;
            std::this_thread::sleep_for(35ms);Require(c.Get(q.binding.job_id).active_ms==high,"no billing after stop");
            Require(kill(ready.child_pid,0)<0&&errno==ESRCH,"cancelled process must be absent");
        });
        Test("signal_holds_controller_lock_and_rejects_reaped_or_unknown_jobs",[&]{
            const auto o=Policy(p,executable,Temporary());WorkerController c(p,o,[](const JobRequest&){return true;});
            Require(!c.Signal(Id(p,"unknown-job"),SIGSTOP),"unknown job must return false");
            Require(!c.Signal("",SIGSTOP),"empty job id must return false");
            auto q=Job(p,o,"signal");q.workload.iterations=1'000'000;q.binding.input_digest=InputDigest(p,q.workload);
            const auto ready=c.Prepare(q);
            Require(ready.child_pid>1,"live child has valid PID");
            c.AuthorizeStart(q.binding.job_id);
            Require(!c.Signal(q.binding.job_id,0),"zero signal number is rejected");
            Require(c.Signal(q.binding.job_id,SIGSTOP),"SIGSTOP succeeds on live worker");
            const auto stop_deadline=std::chrono::steady_clock::now()+2s;
            bool observed_stopped=false;
            while(std::chrono::steady_clock::now()<stop_deadline){
                std::ifstream stat_file("/proc/"+std::to_string(ready.child_pid)+"/stat");
                std::string line;
                if(std::getline(stat_file,line)){
                    const auto paren=line.rfind(')');
                    if(paren!=std::string::npos&&paren+2<line.size()&&(line[paren+2]=='T'||line[paren+2]=='t')){
                        observed_stopped=true;break;
                    }
                }
                std::this_thread::sleep_for(5ms);
            }
            Require(observed_stopped,"SIGSTOP physically paused worker process");
            Require(c.Signal(q.binding.job_id,SIGCONT),"SIGCONT succeeds on stopped live worker");
            c.Cancel(q.binding.job_id);
            const auto stopped=Wait(c,q.binding.job_id);
            Require(stopped.physical_stop_confirmed&&stopped.child_pid==ready.child_pid,"snapshot retains child_pid evidence after reap");
            Require(kill(ready.child_pid,0)<0&&errno==ESRCH,"reaped child PID is absent");
            Require(!c.Signal(q.binding.job_id,SIGSTOP),"Signal must return false after worker is reaped");
            Require(!c.Signal(q.binding.job_id,SIGCONT),"SIGCONT must return false after worker is reaped");
        });
        Test("resource_governor_revocation_stops_active_work",[&]{
            const auto o=Policy(p,executable,Temporary());std::atomic<bool> allow{true};WorkerController c(p,o,[&](const JobRequest&){return allow.load();});
            auto q=Job(p,o,"governor");q.workload.iterations=1'000'000;q.binding.input_digest=InputDigest(p,q.workload);
            c.Prepare(q);c.AuthorizeStart(q.binding.job_id);std::this_thread::sleep_for(40ms);allow=false;
            const auto s=Wait(c,q.binding.job_id);Require(s.physical_stop_confirmed&&s.fault_code=="RESOURCE_GOVERNOR_REVOKED","governor authority is continuously enforced");
            Require(s.child_exit_code==0,"monitor graceful drain must not underflow into immediate SIGKILL");
        });
        Test("authorization_duration_is_hard_meter_ceiling",[&]{
            const auto o=Policy(p,executable,Temporary());WorkerController c(p,o,[](const JobRequest&){return true;});auto q=Job(p,o,"duration");
            q.workload.iterations=1'000'000;q.binding.input_digest=InputDigest(p,q.workload);q.max_active_ms=30;q.max_wall_ms=1000;
            const auto s=Execute(c,q);Require(s.physical_stop_confirmed&&s.active_ms<=30&&s.fault_code=="ACTIVE_LIMIT_REACHED","authorized active ceiling");
        });
        Test("usage_never_grows_faster_than_its_own_window",[&]{
            // The CPU clock can move in scheduler ticks. A 14 ms interval puts a
            // different number of 10, 4 or 3.3 ms ticks between two reports.
            auto o=Policy(p,executable,Temporary());o.meter_interval_ms=14;WorkerController c(p,o,[](const JobRequest&){return true;});auto q=Job(p,o,"window");
            q.workload.iterations=1'000'000;q.binding.input_digest=InputDigest(p,q.workload);q.max_active_ms=300;q.max_wall_ms=8000;
            const auto s=Execute(c,q);Require(s.physical_stop_confirmed&&s.fault_code=="ACTIVE_LIMIT_REACHED","job runs to its active limit");
            std::uint64_t active=0,end=0,after=0;std::size_t reports=0;
            for(auto page=c.Events(q.binding.job_id);!page.empty();page=c.Events(q.binding.job_id,after)){
                for(const auto& event:page){
                    after=event.sequence;
                    if(event.kind==EventKind::STARTED)end=event.monotonic_end_ns;
                    if(event.kind!=EventKind::USAGE)continue;
                    Require(event.active_ms>=active&&event.monotonic_end_ns>=end,"usage is cumulative");
                    Require(event.active_ms-active<=(event.monotonic_end_ns-end)/1'000'000+1,"usage exceeds the wall time since the last report");
                    active=event.active_ms;end=event.monotonic_end_ns;++reports;
                }
            }
            Require(reports>5&&s.active_ms>=250&&s.active_ms<=300,"job was metered up to its limit");
        });
        Test("terminal_restart_replays_without_new_execution_or_usage",[&]{
            const auto o=Policy(p,executable,Temporary());const auto q=Job(p,o,"restore");Snapshot before;
            {WorkerController c(p,o,[](const JobRequest&){return true;});before=Execute(c,q);}
            WorkerController restored(p,o,[](const JobRequest&){return true;});const auto after=restored.Prepare(q);
            Require(after.state==State::COMPLETED&&after.physical_stop_confirmed&&after.meter_epoch==before.meter_epoch&&
                after.active_ms==before.active_ms&&after.output_digest==before.output_digest&&after.latest_sequence==before.latest_sequence&&
                after.completed_iterations==before.completed_iterations,"durable exact terminal outcome");
            Require(after.child_pid==-1,"replay cannot launch a replacement process");
        });
        Test("symlink_binary_and_state_directory_refusal",[&]{
            const auto store=Temporary();auto o=Policy(p,executable,store);const auto link=store+"-link";
            std::filesystem::create_directory_symlink(store,link);o.state_directory=link;
            Refused("UNSAFE_PATH",[&]{WorkerController c(p,o,[](const JobRequest&){return true;});});
            const auto binary_link=store+"-binary";std::filesystem::create_symlink(executable,binary_link);
            Refused("UNSAFE_PATH",[&]{ExecutableDigest(p,binary_link);});
            std::filesystem::remove(link);std::filesystem::remove(binary_link);
        });
        Test("binary_pin_and_store_ownership_are_independent",[&]{
            auto o=Policy(p,executable,Temporary());o.executable_sha256=std::string(64,'0');
            Refused("MANIFEST_MISMATCH",[&]{WorkerController c(p,o,[](const JobRequest&){return true;});});
            o=Policy(p,executable,Temporary());WorkerController first(p,o,[](const JobRequest&){return true;});
            Refused("WORKER_ALREADY_RUNNING",[&]{WorkerController duplicate(p,o,[](const JobRequest&){return true;});});
        });
        Test("corrupted_and_torn_journals_fail_closed",[&]{
            for(int kind=0;kind<2;++kind){
                const auto o=Policy(p,executable,Temporary());const auto q=Job(p,o,"torn");
                {WorkerController c(p,o,[](const JobRequest&){return true;});Execute(c,q);}
                const auto path=o.state_directory+"/"+q.binding.job_id+".events";
                if(kind==0){std::ofstream f(path,std::ios::binary|std::ios::app);f.write("broken",6);}
                else{std::fstream f(path,std::ios::binary|std::ios::in|std::ios::out);f.seekp(20);const char c='!';f.write(&c,1);}
                Refused("RECOVERY_REQUIRED",[&]{WorkerController c(p,o,[](const JobRequest&){return true;});});
            }
        });
        Test("drain_blocks_new_jobs_without_destroying_history",[&]{
            const auto o=Policy(p,executable,Temporary());WorkerController c(p,o,[](const JobRequest&){return true;});const auto q=Job(p,o,"drain");
            c.Prepare(q);c.Drain();Refused("HOSTING_DISABLED",[&]{c.Prepare(Job(p,o,"drain-new"));});
            c.AuthorizeStart(q.binding.job_id);Require(Wait(c,q.binding.job_id).state==State::COMPLETED,"draining permits previously accepted work");
        });
        Test("supervisor_crash_kills_child_and_fences_recovery",[&]{
            const auto store=Temporary();int status_pipe[2],command_pipe[2];Require(pipe2(status_pipe,O_CLOEXEC)==0&&pipe2(command_pipe,O_CLOEXEC)==0,"crash helper pipes");
            const int status_high=fcntl(status_pipe[1],F_DUPFD_CLOEXEC,16),command_high=fcntl(command_pipe[0],F_DUPFD_CLOEXEC,16);
            Require(status_high>=0&&command_high>=0,"crash helper descriptor copies");
            const auto helper=fork();Require(helper>=0,"crash helper fork");
            if(helper==0){
                if(dup3(status_high,6,0)<0||dup3(command_high,7,0)<0)_exit(44);
                execl(argv[0],argv[0],"--crash-helper",executable.c_str(),store.c_str(),nullptr);_exit(44);
            }
            close(status_pipe[1]);close(command_pipe[0]);close(status_high);close(command_high);
            pollfd ready{status_pipe[0],POLLIN,0};Require(poll(&ready,1,7000)==1,"crash helper reached READY");int child=-1;
            Require(read(status_pipe[0],&child,sizeof(child))==sizeof(child)&&child>0,"crash helper child PID");
            const int pidfd=static_cast<int>(syscall(SYS_pidfd_open,child,0));Require(pidfd>=0,"pidfd for physical death evidence");
            std::this_thread::sleep_for(150ms);Require(write(command_pipe[1],"X",1)==1,"crash trigger");
            int helper_status=0;Require(waitpid(helper,&helper_status,0)==helper&&WIFEXITED(helper_status)&&WEXITSTATUS(helper_status)==42,"real abrupt supervisor exit");
            pollfd dead{pidfd,POLLIN,0};Require(poll(&dead,1,3000)==1,"PDEATHSIG physically terminates worker after supervisor crash");
            close(pidfd);close(status_pipe[0]);close(command_pipe[1]);
            const auto o=Policy(p,executable,store);WorkerController recovered(p,o,[](const JobRequest&){return true;});
            Require(recovered.RecoveryRequired(),"unacknowledged stop must require reconciliation");
            const auto crashed=Job(p,o,"crash");const auto snapshot=recovered.Get(crashed.binding.job_id);
            Require(snapshot.state==State::RECOVERY_REQUIRED&&!snapshot.physical_stop_confirmed&&snapshot.active_ms>0,"preserve durable cumulative highwater without invented STOP");
            Refused("RECOVERY_REQUIRED",[&]{recovered.Prepare(Job(p,o,"after-crash"));});
        });
        std::cout<<"RESULT passed="<<passed<<" failed="<<failed<<" mode=PUBLIC_TEST gpu=NOT_RUN settlement=NOT_RUN multi_host=NOT_RUN\n";
    }catch(const std::exception& e){std::cerr<<"test setup failed: "<<e.what()<<'\n';return 1;}
    return failed==0?0:1;
#endif
}
