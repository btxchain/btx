// Copyright (c) 2026 The BTX developers. MIT license.
#include <btx/cryptocore/replay_store.hpp>
#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace btx::cryptocore;
namespace {
int checks=0;
void check(bool v,const char* why){if(!v)throw std::runtime_error(why);++checks;}
template<class F>void refused(F&& f,const char* why){bool rejected=false;try{f();}catch(const std::exception&){rejected=true;}check(rejected,why);}
struct Fixture {
    std::string root;
    Fixture(){const char* home=std::getenv("HOME");if(!home||home[0]!='/')throw std::runtime_error("absolute HOME required for secure test directory");
        std::string pattern=std::string(home)+"/btx-replay-test-XXXXXX";if(!mkdtemp(pattern.data()))throw std::runtime_error("mkdtemp failed");root=pattern;}
    ~Fixture(){std::error_code ec;std::filesystem::remove_all(root,ec);}
    std::string dir(const std::string& name){auto path=root+"/"+name;if(mkdir(path.c_str(),0700)!=0)throw std::runtime_error("fixture directory failed");return path;}
};
MessageBinding binding(){return {std::string(64,'a'),"application","sender","recipient","operation",1,10000000000ULL};}
}
int main(){try{
    Fixture fixture;auto provider=std::make_shared<Provider>(Config::public_test());auto item=binding();const auto hash=provider->hash(Digest::Sha384,bytes_of("authenticated envelope"));
    const auto persistent=fixture.dir("persistent");
    {PersistentReplayStore store(provider,persistent);check(store.consume(item,hash),"first operation consumed");check(!store.consume(item,hash),"replay rejected");
        auto conflict=hash;conflict[0]^=1;check(!store.consume(item,conflict),"wire conflict rejected");}
    {PersistentReplayStore store(provider,persistent);check(!store.consume(item,hash),"restart preserves replay decision");
        auto changed=item;changed.sequence=2;check(store.consume(changed,hash),"next sequence independent");
        changed=item;changed.operation_id="next-operation";check(store.consume(changed,hash),"operation identity independent");
        refused([&]{store.consume(item,Bytes(47));},"wrong wire hash width rejected");
        changed=item;changed.network="invalid";refused([&]{store.consume(changed,hash);},"invalid network binding rejected");}
    const auto torn=fixture.dir("torn");
    {PersistentReplayStore store(provider,torn);check(store.consume(item,hash),"torn fixture initially persisted");}
    const auto tombstone=std::filesystem::directory_iterator(torn)->path();
    {std::ofstream truncate(tombstone,std::ios::binary|std::ios::trunc);}
    {PersistentReplayStore store(provider,torn);check(!store.consume(item,hash),"empty crash tombstone remains deny");}
    struct stat st{};check(stat(tombstone.c_str(),&st)==0&&(st.st_mode&0777)==0600,"record has private mode");
    const auto threaded=fixture.dir("threads");PersistentReplayStore threads(provider,threaded);
    std::atomic<int> accepted{0};std::vector<std::future<void>> tasks;
    for(int i=0;i<12;++i)tasks.push_back(std::async(std::launch::async,[&]{if(threads.consume(item,hash))++accepted;}));
    for(auto& t:tasks)t.get();
    check(accepted==1,"concurrent threads admit one record");
    const auto processes=fixture.dir("processes");std::vector<pid_t> children;
    // Each child initializes its own provider after fork, avoiding inherited TLS/RNG state.
    for(int i=0;i<6;++i){const auto pid=fork();if(pid<0)throw std::runtime_error("fork failed");if(pid==0){try{auto p=std::make_shared<Provider>(Config::public_test());PersistentReplayStore store(p,processes);_exit(store.consume(item,hash)?20:21);}catch(...){_exit(22);}}children.push_back(pid);}
    int winners=0;for(auto pid:children){int status=0;if(waitpid(pid,&status,0)!=pid||!WIFEXITED(status))throw std::runtime_error("child failure");if(WEXITSTATUS(status)==20)++winners;else if(WEXITSTATUS(status)!=21)throw std::runtime_error("child persistence failure");}
    check(winners==1,"concurrent processes admit one record");
    const auto weak=fixture.dir("weak");if(chmod(weak.c_str(),0770)!=0)throw std::runtime_error("chmod failed");
    refused([&]{PersistentReplayStore store(provider,weak);},"group writable directory rejected");
    const auto public_leaf=fixture.dir("public-leaf");if(chmod(public_leaf.c_str(),0755)!=0)throw std::runtime_error("chmod failed");
    refused([&]{PersistentReplayStore store(provider,public_leaf);},"nonprivate replay directory rejected");
    const auto link=fixture.root+"/symlink";if(symlink(persistent.c_str(),link.c_str())!=0)throw std::runtime_error("symlink failed");
    refused([&]{PersistentReplayStore store(provider,link);},"directory symlink rejected");
    refused([&]{PersistentReplayStore store(provider,"relative/path");},"relative path rejected");
    refused([&]{PersistentReplayStore store(provider,fixture.root+"/../escape");},"parent traversal rejected");
    const auto symlink_record=fixture.dir("symlink-record");
    {PersistentReplayStore store(provider,symlink_record);check(store.consume(item,hash),"record symlink fixture created");}
    const auto entry=std::filesystem::directory_iterator(symlink_record)->path();const auto target=fixture.root+"/untouched";{std::ofstream out(target);out<<"unchanged";}
    std::filesystem::remove(entry);if(symlink(target.c_str(),entry.c_str())!=0)throw std::runtime_error("record symlink failed");
    {PersistentReplayStore store(provider,symlink_record);check(!store.consume(item,hash),"existing record symlink is denied");}
    {std::ifstream in(target);std::string data;in>>data;check(data=="unchanged","existing symlink target untouched");}
    std::cout<<"PASS replay persistence checks="<<checks<<" cross_process_atomic=true deployment_qualification=false\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL replay persistence: "<<e.what()<<'\n';return 1;}}
