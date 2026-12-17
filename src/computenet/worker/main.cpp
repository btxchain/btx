// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#include <computenet/worker/controller.h>
#include <computenet/worker/sandbox.h>

#include <btx/cryptocore/provider.hpp>

#include <array>
#include <chrono>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>

#ifdef __linux__
#include <limits.h>
#include <stdlib.h>
#include <unistd.h>
#endif

namespace {
using namespace computenet::worker;
int Diagnostic() {
#ifdef __linux__
    btx::cryptocore::Provider crypto(btx::cryptocore::Config::public_test());
    std::array<char,PATH_MAX> binary{};const auto length=readlink("/proc/self/exe",binary.data(),binary.size()-1);
    if(length<=0)throw WorkerError("SANDBOX_UNAVAILABLE","cannot locate self-test worker");
    std::array<char,64> temporary{};std::strcpy(temporary.data(),"/tmp/btx-computed-selftest.XXXXXX");
    if(!mkdtemp(temporary.data()))throw WorkerError("WORKER_STATE_IO","cannot create private diagnostic store");
    Options options;options.executable_path=std::string(binary.data(),length);options.executable_sha256=ExecutableDigest(crypto,options.executable_path);
    options.state_directory=temporary.data();options.network_genesis=std::string(64,'1');options.provider_id=std::string(64,'2');
    options.profile_id=CPU_ENGINE;options.policy_digest=std::string(64,'3');options.hosting_enabled=true;options.maximum_jobs=1;
    WorkerController controller(crypto,options,[](const JobRequest&){return true;});
    JobRequest request;request.binding.network_genesis=options.network_genesis;request.binding.provider_id=options.provider_id;
    request.binding.profile_id=options.profile_id;request.binding.policy_digest=options.policy_digest;
    request.binding.job_id=std::string(64,'4');request.binding.lease_id=std::string(64,'5');
    request.binding.attempt_id=std::string(64,'6');request.binding.quote_id=std::string(64,'7');
    request.workload.dimension=64;request.workload.iterations=600;
    request.worker_binary_sha256=options.executable_sha256;request.binding.artifact_digest=options.executable_sha256;
    request.binding.input_digest=InputDigest(crypto,request.workload);request.max_active_ms=2000;request.max_wall_ms=8000;
    const auto ready=controller.Prepare(request);
    std::this_thread::sleep_for(std::chrono::milliseconds(40));
    if(ready.state!=State::READY||controller.Get(request.binding.job_id).active_ms!=0)
        throw WorkerError("SELF_TEST_FAILED","readiness must not create billable usage");
    controller.AuthorizeStart(request.binding.job_id);
    Snapshot result;
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(10);
    do{
        result=controller.Get(request.binding.job_id);
        if(result.physical_stop_confirmed)break;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }while(std::chrono::steady_clock::now()<deadline);
    if(result.state!=State::COMPLETED||!result.physical_stop_confirmed||result.active_ms==0||result.output_digest.empty())
        throw WorkerError(result.fault_code.empty()?"SELF_TEST_FAILED":result.fault_code,"diagnostic workload did not complete and stop");
    std::cout<<"{\"status\":\"PASS\",\"scope\":\"single_host_public_synthetic_cpu_diagnostic\","
        <<"\"cryptocore_mode\":\"PUBLIC_TEST\",\"fips_qualified\":false,\"settlement_exercised\":false,"
        <<"\"hosting_enabled_by_default\":false,\"engine\":\""<<CPU_ENGINE<<"\",\"isolation_profile\":\""<<ISOLATION_PROFILE<<"\","
        <<"\"worker_binary_sha256\":\""<<options.executable_sha256<<"\",\"active_ms\":"<<result.active_ms
        <<",\"process_cpu_us\":"<<result.process_cpu_us<<",\"completed_iterations\":"<<result.completed_iterations<<",\"output_sha256\":\""<<result.output_digest
        <<"\",\"output_hex\":\""<<result.output_hex<<"\",\"physical_stop_confirmed\":true,\"events\":"<<result.latest_sequence
        <<",\"evidence_directory\":\""<<options.state_directory<<"\"}\n";
    return 0;
#else
    return 77;
#endif
}
}

int main(int argc,char** argv) {
    using namespace computenet::worker;
    if(argc==2&&std::string(argv[1])=="--worker-child")return WorkerChildMain();
    if(argc==2&&std::string(argv[1])=="--capabilities"){
        std::cout<<"{\"protocol\":\"BTX/ComputeNet/Worker/v1\",\"hosting_enabled_by_default\":false,"
            <<"\"automatic_spend_atoms\":\"0\",\"platform_supported\":"<<(detail::SandboxPlatformSupported()?"true":"false")
            <<",\"runtime_qualified\":false,\"engines\":[\""<<CPU_ENGINE<<"\"],\"gpu_supported\":false,"
            <<"\"private_payloads_qualified\":false,\"arbitrary_executables_supported\":false,"
            <<"\"requires\":[\"owner_policy\",\"resource_governor\",\"sealed_binary_pin\",\"private_parent_channel\",\"accepted_ready\"]}\n";
        return 0;
    }
    if(argc==3&&std::string(argv[1])=="--self-test"&&std::string(argv[2])=="--cryptocore-public-test"){
        try{return Diagnostic();}
        catch(const WorkerError& e){
            std::cout<<"{\"status\":\"BLOCKED\",\"code\":\""<<e.Code()<<"\",\"scope\":\"public_test_diagnostic\"}\n";
            std::cerr<<"ComputeNet diagnostic refused: "<<e.what()<<'\n';return e.Code()=="SANDBOX_UNAVAILABLE"?77:1;
        }catch(const std::exception& e){std::cerr<<"ComputeNet diagnostic failed: "<<e.what()<<'\n';return 1;}
    }
    std::cerr<<"Usage: btx-computed --capabilities\n"
        <<"       btx-computed --self-test --cryptocore-public-test\n"
        <<"ComputeNet production jobs require the daemon's private scoped parent channel.\n"
        <<"Hosting and automatic spending are disabled by default.\n";
    return argc==2&&std::string(argv[1])=="--help"?0:2;
}
