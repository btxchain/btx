// Copyright (c) 2026 The BTX developers. MIT license.
#include <btx/cryptocore/enrollment_state.hpp>
#include "../src/gateway_enrollment.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <future>
#include <sys/stat.h>
#include <unistd.h>

using namespace btx::cryptocore;
namespace {
int count = 0;
void check(bool ok) { ++count; if (!ok) throw std::runtime_error("enrollment state assertion failed"); }
template<class F> void rejected(F&& f) { bool failed=false; try { f(); } catch (const CryptoError&) { failed=true; } check(failed); }
void write(const std::filesystem::path& p, const std::string& value) {
    std::ofstream out(p,std::ios::binary|std::ios::trunc);out<<value;out.close();chmod(p.c_str(),0600);
}
std::string read(const std::filesystem::path& p) { std::ifstream in(p,std::ios::binary);return {std::istreambuf_iterator<char>(in),{}}; }
std::string record(unsigned n,char nibble) { return "BTXCE1\norganization\n"+std::to_string(n)+"\n"+std::string(96,nibble)+"\n"; }
}
int main() { try {
    const char* home=getenv("HOME"); if(!home)throw std::runtime_error("HOME required for a trusted test directory");
    std::string pattern=std::string(home)+"/btx-enrollment-state-XXXXXX";auto* root=mkdtemp(pattern.data());
    if(!root)throw std::runtime_error("test directory creation");
    const std::filesystem::path dir(root), state=dir/"state", authority=dir/"authority";
    std::filesystem::create_directory(state);std::filesystem::create_directory(authority);chmod(state.c_str(),0700);chmod(authority.c_str(),0700);
    const auto file=state/"organization.state", guard=authority/"organization.state";
    Bytes a(48,0x11), b(48,0x22), c(48,0x33);
    auto make=[&]{return EnrollmentCheckpoint(file,guard,geteuid(),false);};
    rejected([&]{EnrollmentCheckpoint invalid(file,guard,geteuid(),true);});
    rejected([&]{make().accept("organization",1,a);}); // No authority guard means no bootstrap.
    write(guard,record(1,'1'));make().accept("organization",1,a);check(read(file)==record(1,'1'));
    make().accept("organization",1,a);check(read(file)==record(1,'1')); // Restart/idempotence.
    rejected([&]{make().accept("organization",1,b);});
    rejected([&]{make().accept("another",1,a);});
    write(guard,record(2,'2'));make().accept("organization",2,b);check(read(file)==record(2,'2'));
    // Restore an older enrollment snapshot and its old authority file, while
    // preserving the independent local high-water state: still rejected.
    write(guard,record(1,'1'));rejected([&]{make().accept("organization",1,a);});
    // Restore only the gateway's local backup; the independent guard prevents resurrection.
    write(guard,record(2,'2'));write(file,record(1,'1'));rejected([&]{make().accept("organization",1,a);});
    make().accept("organization",2,b);check(read(file)==record(2,'2'));
    std::filesystem::remove(file);rejected([&]{make().accept("organization",1,a);});
    make().accept("organization",2,b);check(read(file)==record(2,'2'));
    write(guard,record(2,'3'));rejected([&]{make().accept("organization",2,c);}); // Same-epoch equivocation survives restart.
    write(guard,record(2,'2'));chmod(guard.c_str(),0666);rejected([&]{make().accept("organization",2,b);});chmod(guard.c_str(),0600);
    auto actual=authority/"actual";std::filesystem::rename(guard,actual);std::filesystem::create_symlink(actual,guard);
    rejected([&]{make().accept("organization",2,b);});std::filesystem::remove(guard);std::filesystem::rename(actual,guard);
    chmod(state.c_str(),0755);rejected([&]{make().accept("organization",2,b);});chmod(state.c_str(),0700);
    write(file,"partial");rejected([&]{make().accept("organization",2,b);});write(file,record(2,'2'));
    write(guard,record(3,'3'));
    auto first=std::async(std::launch::async,[&]{make().accept("organization",3,c);});
    auto second=std::async(std::launch::async,[&]{make().accept("organization",3,c);});first.get();second.get();
    check(read(file)==record(3,'3'));
    // Pre-existing stale temp files matching upcoming counter values must not block checkpoint replacement.
    Bytes d(48,0x44);
    for (int i=0; i<16; ++i) {
        write(state/(".checkpoint."+std::to_string(getpid())+"."+std::to_string(i)), "stale");
    }
    write(guard,record(4,'4'));
    make().accept("organization",4,d);
    check(read(file)==record(4,'4'));
    for (int i=0; i<16; ++i) {
        std::filesystem::remove(state/(".checkpoint."+std::to_string(getpid())+"."+std::to_string(i)));
    }
    rejected([&]{make().accept("organization",0,c);});
    rejected([&]{make().accept("organization",4,ByteView(d).first(47));});
    check(read_authority_file(guard,geteuid(),1024).size()==record(4,'4').size());
    Enrollment original{"organization","node","gateway","endpoint","custody",a,1,1,100,500,false};
    auto rotated=original;rotated.spki_sha384=b;rotated.credential_version=2;rotated.revocation_epoch=2;
    TrustStore trust;trust.replace("organization",1,{original});
    check(trust.permits(original,a,200));
    trust.replace("organization",2,{rotated});
    auto selected=SelectCurrentGatewayEnrollment(original,{rotated},2,200);
    check(selected.credential_version==2&&selected.revocation_epoch==2&&selected.spki_sha384==b);
    check(!trust.permits(original,a,200)); // Established old-key/epoch channel loses authority.
    check(trust.permits(selected,b,200)); // New channel reconnects using authenticated rotation.
    auto same_version=rotated;same_version.credential_version=1;
    rejected([&]{SelectCurrentGatewayEnrollment(original,{same_version},2,200);});
    auto rollback=original;rollback.revocation_epoch=3;
    rejected([&]{SelectCurrentGatewayEnrollment(rotated,{rollback},3,200);});
    auto revoked=rotated;revoked.revoked=true;
    rejected([&]{SelectCurrentGatewayEnrollment(original,{revoked},2,200);});
    auto future=rotated;future.not_before=250;
    rejected([&]{SelectCurrentGatewayEnrollment(original,{future},2,200);});
    check(SelectCurrentGatewayEnrollment(original,{future},2,300).spki_sha384==b);
    rejected([&]{SelectCurrentGatewayEnrollment(original,{rotated},2,500);});
    rejected([&]{SelectCurrentGatewayEnrollment(original,{rotated,rotated},2,200);});
    auto wrong_scope=rotated;wrong_scope.endpoint="another";
    rejected([&]{SelectCurrentGatewayEnrollment(original,{wrong_scope},2,200);});
    rejected([&]{SelectCurrentGatewayEnrollment(original,{original},2,200);});
    std::filesystem::remove_all(dir);
    std::cout<<"enrollment state checks: "<<count<<"\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;} }
