// Copyright (c) 2026 The BTX developers. MIT license.
// Finite microbenchmark of real Provider operations, not a production load test.
#include <btx/cryptocore/provider.hpp>
#include <chrono>
#include <iomanip>
#include <iostream>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

using namespace btx::cryptocore;
namespace {
using Clock=std::chrono::steady_clock;
struct Measurement {
    std::string algorithm,operation;
    std::size_t rounds,bytes;
    std::chrono::nanoseconds elapsed;
};
std::string quote(const std::string& s) {
    constexpr char hex[]="0123456789abcdef";
    std::string out="\"";
    for(unsigned char c:s) {
        if(c=='"'||c=='\\'){out.push_back('\\');out.push_back(c);}
        else if(c<32){out+="\\u00";out.push_back(hex[c>>4]);out.push_back(hex[c&15]);}
        else out.push_back(c);
    }
    out.push_back('"');return out;
}
template<class F>
void measure(std::vector<Measurement>& results,const char* algorithm,const char* operation,
             std::size_t rounds,std::size_t bytes,F&& f) {
    const auto begin=Clock::now();
    for(std::size_t i=0;i<rounds;++i)f();
    results.push_back({algorithm,operation,rounds,bytes,
        std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now()-begin)});
}
void require(bool ok,const char* why){if(!ok)throw std::runtime_error(why);}
}
int main(int argc,char** argv) {
    try {
        if(argc!=1&&argc!=5)throw std::runtime_error("usage: cryptocore_benchmark [MODULE CONFIG MODULE_SHA256 CONFIG_SHA256]");
        Config config=Config::public_test();
        if(argc==5) {
            config.mode=Mode::Approved;config.module_file=argv[1];config.integrity_config_file=argv[2];
            config.expected_module_sha256=argv[3];config.expected_config_sha256=argv[4];
            config.expected_operating_environment=Provider::operating_environment();
            config.deployment_qualification_id="TEST_ONLY_BENCHMARK";
        }
        const auto start=Clock::now();Provider provider(config);
        const auto initialization=std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-start).count();
        std::vector<Measurement> results;
        const Bytes message(1024,0x42);const auto context=bytes_of("BTX/CryptoCore/Benchmark/v1");
        for(const auto algorithm:{Algorithm::MlDsa44,Algorithm::MlDsa87,Algorithm::SlhDsaShake128s}) {
            Key key;
            measure(results,algorithm_name(algorithm),"key_generation",1,0,[&]{key=provider.generate_key(algorithm);});
            auto pub=provider.import_public_der(algorithm,provider.export_public_der(key));
            auto signature=provider.sign(key,message,context); // Untimed warm-up.
            require(provider.verify(pub,message,signature,context),"signature warm-up verification failed");
            measure(results,algorithm_name(algorithm),"sign",5,message.size(),[&]{signature=provider.sign(key,message,context);});
            require(provider.verify(pub,message,signature,context),"signing correctness failed");
            measure(results,algorithm_name(algorithm),"verify",5,message.size(),[&]{require(provider.verify(pub,message,signature,context),"verification correctness failed");});
        }
        for(const auto algorithm:{Algorithm::MlKem768,Algorithm::MlKem1024}) {
            Key key;
            measure(results,algorithm_name(algorithm),"key_generation",1,0,[&]{key=provider.generate_key(algorithm);});
            auto pub=provider.import_public_der(algorithm,provider.export_public_der(key));
            auto encapsulation=provider.encapsulate(pub); // Untimed warm-up.
            auto shared=provider.decapsulate(key,encapsulation.ciphertext);
            require(constant_time_equal(shared,encapsulation.shared_secret),"KEM warm-up correctness failed");
            measure(results,algorithm_name(algorithm),"encapsulate",10,0,[&]{encapsulation=provider.encapsulate(pub);});
            measure(results,algorithm_name(algorithm),"decapsulate",10,0,[&]{shared=provider.decapsulate(key,encapsulation.ciphertext);});
            require(constant_time_equal(shared,encapsulation.shared_secret),"KEM correctness failed");
        }
        const auto key=provider.random(32);const Bytes plaintext(1024*1024,0x5a);
        const auto aad=bytes_of("BTX/CryptoCore/Benchmark/AESGCM/v1");
        auto box=provider.seal(key,plaintext,aad);auto recovered=provider.open(key,box,aad);
        require(constant_time_equal(plaintext,recovered),"GCM warm-up correctness failed");
        measure(results,"AES-256-GCM","encrypt",10,plaintext.size(),[&]{box=provider.seal(key,plaintext,aad);});
        measure(results,"AES-256-GCM","decrypt",10,plaintext.size(),[&]{recovered=provider.open(key,box,aad);});
        require(constant_time_equal(plaintext,recovered),"GCM correctness failed");
        provider.require_healthy();const auto& ev=provider.evidence();
        std::ostringstream out;out<<std::fixed<<std::setprecision(6);
        out<<"{\n  \"version\": 1,\n  \"benchmark_profile\": \"BTX-CRYPTOCORE-MICROBENCH-V1\",\n"
           <<"  \"scope\": \"single-threaded in-process primitive API timings\",\n"
           <<"  \"mode\": "<<quote(ev.mode==Mode::Approved?"APPROVED":"PUBLIC_TEST")<<",\n"
           <<"  \"deployment_qualified\": false,\n  \"production_load_test\": false,\n  \"tls_measured\": false,\n"
           <<"  \"provider\": "<<quote(ev.provider_name)<<",\n  \"provider_version\": "<<quote(ev.provider_version)<<",\n"
           <<"  \"library_version\": "<<quote(ev.library_version)<<",\n  \"module_sha256\": "<<quote(ev.module_sha256)<<",\n"
           <<"  \"config_sha256\": "<<quote(ev.config_sha256)<<",\n  \"operating_environment\": "<<quote(ev.operating_environment)<<",\n"
           <<"  \"self_tests_passed\": "<<(ev.initialization_self_tests_passed?"true":"false")<<",\n"
           <<"  \"approved_property_selection\": "<<(ev.approved_property_selection?"true":"false")<<",\n"
           <<"  \"host_reported_hardware_threads\": "<<std::thread::hardware_concurrency()<<",\n"
           <<"  \"initialization_us\": "<<initialization<<",\n  \"measurements\": [\n";
        for(std::size_t i=0;i<results.size();++i) {
            const auto& m=results[i];const double ns=static_cast<double>(m.elapsed.count());
            out<<"    {\"algorithm\": "<<quote(m.algorithm)<<", \"operation\": "<<quote(m.operation)
               <<", \"rounds\": "<<m.rounds<<", \"bytes_per_operation\": "<<m.bytes
               <<", \"total_ms\": "<<ns/1e6<<", \"mean_us\": "<<ns/1000.0/m.rounds;
            if(m.bytes&&ns>0)out<<", \"payload_mib_per_second\": "<<(m.bytes*static_cast<double>(m.rounds)/(1024*1024))/(ns/1e9);
            out<<"}"<<(i+1==results.size()?"":",")<<"\n";
        }
        out<<"  ]\n}\n";std::cout<<out.str();return 0;
    }catch(const std::exception& error){std::cerr<<"benchmark failed: "<<error.what()<<'\n';return 1;}
}
