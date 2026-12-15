#pragma once
// Copyright (c) 2026 The BTX developers. MIT license.
// Local, bounded, one-request CryptoCore bridge. No listening socket or network RPC.
#include <btx/cryptocore/provider.hpp>
#include <btx/cryptocore/build_identity.hpp>
#include "hsm_bridge.hpp"
#include <univalue.h>
#include <openssl/evp.h>
#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <filesystem>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <set>
#include <sys/stat.h>
#include <unistd.h>

using namespace btx::cryptocore;
namespace {
constexpr std::size_t MAX_JSON=32*1024*1024;
[[noreturn]]void bad(const char* message){throw CryptoError(ErrorCode::InvalidArgument,message);}
void require(bool b,const char* m){if(!b)bad(m);}
void shape(const UniValue& v,std::initializer_list<const char*> fields){
    require(v.isObject(),"object required");std::set<std::string> a,b;
    for(auto* f:fields)a.insert(f);for(const auto& f:v.getKeys())require(b.insert(f).second,"duplicate key");require(a==b,"unexpected/missing field");
}
void safe_json(const UniValue& v,unsigned int depth=0){
    require(depth<32,"JSON nesting limit");
    if(v.isObject()){std::set<std::string> keys;for(const auto& k:v.getKeys()){require(keys.insert(k).second,"duplicate JSON key");safe_json(v[k],depth+1);}}
    else if(v.isArray()){require(v.size()<100000,"JSON array limit");for(const auto& e:v.getValues())safe_json(e,depth+1);}
    else if(v.isNum()){auto s=v.getValStr();require(!s.empty()&&s!="-0"&&s.find_first_not_of("-0123456789")==std::string::npos,"integer JSON required");(void)v.getInt<std::int64_t>();}
}
UniValue parse(const std::string& data){require(data.size()<=MAX_JSON,"JSON limit");UniValue v;require(v.read(data),"invalid JSON");safe_json(v);return v;}
std::string str(const UniValue& v,const char* key){require(v.exists(key)&&v[key].isStr(),"string required");return v[key].get_str();}
std::uint64_t num(const UniValue& v,const char* key){require(v.exists(key)&&v[key].isNum(),"integer required");auto x=v[key].getInt<std::int64_t>();require(x>=0,"nonnegative integer required");return static_cast<std::uint64_t>(x);}
std::string b64(ByteView b){if(b.empty())return {};require(b.size()<=MAX_JSON/2,"base64 limit");std::string s(4*((b.size()+2)/3),'\0');EVP_EncodeBlock(reinterpret_cast<unsigned char*>(s.data()),b.data(),b.size());return s;}
Bytes unb64(const std::string& s,std::size_t cap=16*1024*1024){
    require(s.size()%4==0&&s.size()<=(cap+2)/3*4,"base64 bounds");if(s.empty())return {};
    auto equal=s.find('=');if(equal!=std::string::npos)require(equal>=s.size()-2&&s.find_first_not_of('=',equal)==std::string::npos,"base64 padding");
    for(std::size_t i=0;i<(equal==std::string::npos?s.size():equal);++i)require((s[i]>='A'&&s[i]<='Z')||(s[i]>='a'&&s[i]<='z')||(s[i]>='0'&&s[i]<='9')||s[i]=='+'||s[i]=='/',"base64 alphabet");
    Bytes out(s.size()/4*3);int n=EVP_DecodeBlock(out.data(),reinterpret_cast<const unsigned char*>(s.data()),s.size());require(n>=0,"base64 decode");if(s.back()=='=')--n;if(s.size()>1&&s[s.size()-2]=='=')--n;out.resize(n);require(out.size()<=cap&&b64(out)==s,"noncanonical base64");return out;
}
Bytes field(const UniValue& v,const char* name,std::size_t cap=16*1024*1024){return unb64(str(v,name),cap);}
std::string hex(ByteView b){static constexpr char H[]="0123456789abcdef";std::string s;for(auto v:b){s+=H[v>>4];s+=H[v&15];}return s;}
std::string canonical(const UniValue& v){
    if(v.isObject()){UniValue o(UniValue::VOBJ);auto keys=v.getKeys();std::sort(keys.begin(),keys.end());for(const auto& k:keys)o.pushKV(k,parse(canonical(v[k])));return o.write();}
    if(v.isArray()){UniValue a(UniValue::VARR);for(const auto& e:v.getValues())a.push_back(parse(canonical(e)));return a.write();}return v.write();
}
struct Fd{int n{-1};explicit Fd(int v):n(v){}~Fd(){if(n>=0)close(n);}Fd(const Fd&)=delete;Fd&operator=(const Fd&)=delete;};
int directory(const std::filesystem::path& p,bool root_only){
    require(p.is_absolute()&&p.lexically_normal()==p,"absolute canonical path required");
    int current=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC);require(current>=0,"path root");
    try{for(const auto& piece:p.relative_path()){
        int next=openat(current,piece.c_str(),O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);require(next>=0,"directory path");close(current);current=next;struct stat st{};
        require(fstat(current,&st)==0&&S_ISDIR(st.st_mode)&&!(st.st_mode&0022)&&(st.st_uid==0||(!root_only&&st.st_uid==geteuid())),"untrusted directory owner/permissions");
    }return current;}catch(...){close(current);throw;}
}
Bytes readfile(const std::string& name,std::size_t cap,bool private_file=false,bool root_only=false){
    std::filesystem::path p(name);Fd dir(directory(p.parent_path(),root_only));Fd fd(openat(dir.n,p.filename().c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC));require(fd.n>=0,"trusted file unavailable");struct stat st{};
    require(fstat(fd.n,&st)==0&&S_ISREG(st.st_mode)&&st.st_nlink==1&&st.st_size>=0&&static_cast<std::uint64_t>(st.st_size)<=cap&&!(st.st_mode&0022)&&(!private_file||!(st.st_mode&0077))&&(st.st_uid==0||(!root_only&&st.st_uid==geteuid())),"trusted file mode/size");
    Bytes data(st.st_size);std::size_t pos=0;while(pos<data.size()){ssize_t n=read(fd.n,data.data()+pos,data.size()-pos);if(n<0&&errno==EINTR)continue;require(n>0,"file truncated");pos+=n;}unsigned char extra;require(read(fd.n,&extra,1)==0,"file changed");return data;
}
void createfile(const std::string& dirpath,const std::string& name,ByteView data){
    Fd dir(directory(dirpath,false));Fd fd(openat(dir.n,name.c_str(),O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600));require(fd.n>=0,"key already exists or unsafe key path");
    try{std::size_t pos=0;while(pos<data.size()){ssize_t n=write(fd.n,data.data()+pos,data.size()-pos);if(n<0&&errno==EINTR)continue;require(n>0,"key write");pos+=n;}require(fsync(fd.n)==0&&fsync(dir.n)==0,"key durability");}catch(...){unlinkat(dir.n,name.c_str(),0);fsync(dir.n);throw;}
}
void ref(const std::string& r){require(!r.empty()&&r.size()<=96&&std::all_of(r.begin(),r.end(),[](char c){return(c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-'||c=='_';}),"invalid key reference");}
Secret secret_file(const std::string& p){auto data=readfile(p,32,true);require(data.size()==32,"KEK must contain 32 raw bytes");Secret key(data);OPENSSL_cleanse(data.data(),data.size());return key;}
Config config(const UniValue& m){
    require(num(m,"version")==1,"manifest version");Config c;
    const auto mode=str(m,"mode");if(mode=="PUBLIC_TEST"){c=Config::public_test();return c;}require(mode=="APPROVED","unknown provider mode");
    c.integrity_config_file=str(m,"integrity_config_file");c.module_file=str(m,"module_file");c.expected_module_sha256=str(m,"module_sha256");c.expected_config_sha256=str(m,"config_sha256");
    c.expected_provider_version=str(m,"provider_version");c.expected_operating_environment=str(m,"operating_environment");c.deployment_qualification_id=str(m,"qualification_id");return c;
}
struct Vault {
    Provider& p;const UniValue& manifest;
    void active(const std::string& keyref){
        ref(keyref);Fd dir(directory(str(manifest,"key_directory"),false));struct stat st{};
        require(fstatat(dir.n,(keyref+".retired").c_str(),&st,AT_SYMLINK_NOFOLLOW)!=0&&errno==ENOENT,"retired key reference");
    }
    UniValue load(const std::string& keyref){active(keyref);auto raw=readfile(str(manifest,"key_directory")+"/"+keyref+".key",65536,true);auto doc=parse({raw.begin(),raw.end()});shape(doc,{"metadata","nonce_b64","ciphertext_b64","tag_b64"});return doc;}
    Key get(const std::string& keyref,const std::string& algorithm,ByteView context){
        auto doc=load(keyref);const auto& meta=doc["metadata"];
        require(str(meta,"key_ref")==keyref&&str(meta,"algorithm")==algorithm&&num(meta,"version")==1,"vault key metadata mismatch");
        require(meta["allowed_contexts_b64"].isArray(),"key context policy required");bool allowed=false;for(const auto& c:meta["allowed_contexts_b64"].getValues())if(c.isStr()&&c.get_str()==b64(context))allowed=true;require(allowed,"key context is not authorized");
        auto master=secret_file(str(manifest,"vault_kek_file"));AeadBox box;auto nonce=field(doc,"nonce_b64",12),tag=field(doc,"tag_b64",16);require(nonce.size()==12&&tag.size()==16,"vault AEAD shape");std::copy(nonce.begin(),nonce.end(),box.nonce.begin());std::copy(tag.begin(),tag.end(),box.tag.begin());box.ciphertext=field(doc,"ciphertext_b64",32768);
        auto raw=p.open(master,box,bytes_of(canonical(meta)));
        const bool approved=str(meta,"generation_mode")=="APPROVED"&&str(meta,"generation_provider")=="3.5.9";
        require(p.mode()!=Mode::Approved||approved,"public/unqualified key cannot enter approved signer");
        return p.import_private_der(algorithm_from_name(algorithm),raw,approved?KeyOrigin::ImportedApproved:KeyOrigin::ImportedUnqualified);
    }
    UniValue save(const UniValue& a, Key& key,const std::string& generation_mode,const std::string& origin_ref){
        auto keyref=str(a,"key_ref"),algo=str(a,"algorithm"),purpose=str(a,"purpose");active(keyref);
        static const std::set<std::string> purposes{"TREASURY_BCP1","IDENTITY","RECEIPT","RELEASE","AUTHORIZATION","TRANSPORT","ENCRYPTION"};require(purposes.count(purpose),"unknown key purpose");
        require(a["allowed_contexts_b64"].isArray()&&a["allowed_contexts_b64"].size()>0&&a["allowed_contexts_b64"].size()<=16,"key contexts required");
        std::set<std::string> contexts;
        for(const auto& v:a["allowed_contexts_b64"].getValues())require(v.isStr()&&unb64(v.get_str(),255).size()<=255&&contexts.insert(v.get_str()).second,"key context bounds/duplicate");
        auto der=p.export_private_der(key);UniValue meta(UniValue::VOBJ);
        meta.pushKV("version",1);meta.pushKV("key_ref",keyref);meta.pushKV("algorithm",algo);meta.pushKV("purpose",purpose);meta.pushKV("allowed_contexts_b64",a["allowed_contexts_b64"]);
        meta.pushKV("generation_mode",generation_mode);meta.pushKV("generation_provider",p.evidence().provider_version);meta.pushKV("qualification_id",p.evidence().deployment_qualification_id);meta.pushKV("origin_ref",origin_ref);
        auto master=secret_file(str(manifest,"vault_kek_file"));auto box=p.seal(master,der,bytes_of(canonical(meta)));UniValue doc(UniValue::VOBJ);
        doc.pushKV("metadata",meta);doc.pushKV("nonce_b64",b64(box.nonce));doc.pushKV("ciphertext_b64",b64(box.ciphertext));doc.pushKV("tag_b64",b64(box.tag));auto encoded=canonical(doc);createfile(str(manifest,"key_directory"),keyref+".key",bytes_of(encoded));
        UniValue result(UniValue::VOBJ);result.pushKV("key_ref",keyref);result.pushKV("public_key_b64",b64(p.export_public_der(key)));result.pushKV("public_key_raw_b64",b64(p.export_public_raw(key)));result.pushKV("metadata",meta);return result;
    }
    UniValue generate(const UniValue& a){
        shape(a,{"key_ref","algorithm","purpose","allowed_contexts_b64"});auto key=p.generate_key(algorithm_from_name(str(a,"algorithm")));
        return save(a,key,p.mode()==Mode::Approved?"APPROVED":"PUBLIC_TEST","PROVIDER_GENERATED");
    }
    UniValue import_key(const UniValue& a){
        shape(a,{"key_ref","algorithm","purpose","allowed_contexts_b64","private_key_b64","encoding","origin_ref"});
        auto raw=field(a,"private_key_b64",32768);Secret material(raw);OPENSSL_cleanse(raw.data(),raw.size());auto alg=algorithm_from_name(str(a,"algorithm"));auto encoding=str(a,"encoding");require(encoding=="DER"||encoding=="NATIVE_RAW","key import encoding");
        auto key=encoding=="DER"?p.import_private_der(alg,material,KeyOrigin::ImportedUnqualified):p.import_private_raw(alg,material,KeyOrigin::ImportedUnqualified);
        auto der=p.export_private_der(key);auto fingerprint=hex(p.hash(Digest::Sha384,der));auto origin=str(a,"origin_ref");require(!origin.empty()&&origin.size()<=512,"import origin reference bounds");bool approved=false;
        if(manifest.exists("approved_imports")&&manifest["approved_imports"].isObject()&&manifest["approved_imports"].exists(fingerprint)){
            const auto& record=manifest["approved_imports"][fingerprint];shape(record,{"algorithm","purpose","origin_ref","source_generation_qualified"});
            approved=str(record,"algorithm")==str(a,"algorithm")&&str(record,"purpose")==str(a,"purpose")&&str(record,"origin_ref")==origin&&record["source_generation_qualified"].isBool()&&record["source_generation_qualified"].get_bool();
        }
        // Imported provenance is preserved. The approved signer still refuses an
        // unqualified key even though its encrypted storage can be approved.
        return save(a,key,approved&&p.mode()==Mode::Approved?"APPROVED":"IMPORTED_UNQUALIFIED",origin);
    }
    UniValue destroy(const UniValue& a){
        shape(a,{"key_ref","reason"});auto keyref=str(a,"key_ref");ref(keyref);auto reason=str(a,"reason");require(!reason.empty()&&reason.size()<=256,"retirement reason");
        Fd dir(directory(str(manifest,"key_directory"),false));struct stat st{};
        if(fstatat(dir.n,(keyref+".retired").c_str(),&st,AT_SYMLINK_NOFOLLOW)!=0){
            require(errno==ENOENT,"retirement check");(void)load(keyref);UniValue tombstone(UniValue::VOBJ);tombstone.pushKV("version",1);tombstone.pushKV("key_ref",keyref);tombstone.pushKV("reason",reason);auto encoded=tombstone.write();createfile(str(manifest,"key_directory"),keyref+".retired",bytes_of(encoded));
        }
        require(unlinkat(dir.n,(keyref+".key").c_str(),0)==0||errno==ENOENT,"retired key cleanup");require(fsync(dir.n)==0,"retirement durability");UniValue result(UniValue::VOBJ);result.pushKV("key_ref",keyref);result.pushKV("retired",true);result.pushKV("backup_erasure_claimed",false);return result;
    }
};
BuildIdentity build_binding(const UniValue& value){
    shape(value,{"library_version","files"});BuildIdentity result;result.library_version=str(value,"library_version");
    require(value["files"].isArray()&&value["files"].size()==3,"exact executable/library binding required");
    for(const auto& file:value["files"].getValues()){
        shape(file,{"role","path","sha384"});auto digest=str(file,"sha384");
        require(digest.size()==96&&digest.find_first_not_of("0123456789abcdef")==std::string::npos,"build hash encoding");
        result.files.push_back({str(file,"role"),str(file,"path"),digest});
    }return result;
}
UniValue build_binding_json(const BuildIdentity& identity){
    UniValue out(UniValue::VOBJ),files(UniValue::VARR);out.pushKV("library_version",identity.library_version);
    for(const auto& file:identity.files){UniValue row(UniValue::VOBJ);row.pushKV("role",file.role);row.pushKV("path",file.path);row.pushKV("sha384",file.sha384);files.push_back(row);}out.pushKV("files",files);return out;
}
std::string provider_policy_digest(const Provider& provider,const UniValue& manifest){
    require(manifest.isObject()&&num(manifest,"version")==1&&str(manifest,"mode")=="APPROVED"&&
            manifest["deployment_qualified"].isBool()&&manifest["deployment_qualified"].get_bool(),
            "qualified candidate provider policy required");
    const auto claim_path=str(manifest,"qualification_claim_file"),claim_hash=str(manifest,"qualification_claim_sha384");
    require(!claim_path.empty()&&claim_path[0]=='/'&&claim_hash.size()==96&&
            claim_hash.find_first_not_of("0123456789abcdef")==std::string::npos,"qualification policy fields required");
    UniValue projected(UniValue::VOBJ);
    for(const auto& key:manifest.getKeys())if(key!="qualification_claim_sha384")projected.pushKV(key,manifest[key]);
    static constexpr char domain[]="BTXCC-PROVIDER-POLICY-1";
    std::string encoded(domain,sizeof(domain)); // Include exactly one domain-separating NUL.
    encoded+=canonical(projected);
    return hex(provider.hash(Digest::Sha384,bytes_of(encoded)));
}
UniValue evidence(const Provider& p,const UniValue& m){
    const auto& e=p.evidence();UniValue v(UniValue::VOBJ);const bool approved=p.mode()==Mode::Approved&&p.healthy();
    v.pushKV("approved",approved);v.pushKV("profile_id",approved?"BTX-APPROVED-1":"PUBLIC_TEST");v.pushKV("provider_name",approved?"OpenSSL FIPS Provider":e.provider_name);
    v.pushKV("provider_version",e.provider_version);v.pushKV("library_version",e.library_version);v.pushKV("certificate",approved?"5586":"");v.pushKV("self_test_passed",e.initialization_self_tests_passed);
    // A boolean and an arbitrary identifier cannot qualify a deployment. The
    // root-owned manifest pins a separately provisioned, root-owned record.
    bool qualified=false;
    if(m.exists("deployment_qualified"))require(m["deployment_qualified"].isBool(),"qualification flag type");
    if(approved&&m.exists("deployment_qualified")&&m["deployment_qualified"].get_bool()) {
        auto raw=readfile(str(m,"qualification_claim_file"),65536,false,true);
        require(hex(p.hash(Digest::Sha384,raw))==str(m,"qualification_claim_sha384"),"qualification record integrity");
        auto claim=parse({raw.begin(),raw.end()});
        shape(claim,{"version","qualification_id","product","profile_id","certificate","provider_version","module_sha256","config_sha256","operating_environment","not_before_utc","expires_utc","status","scope","build_binding","release_manifest_sha384","release_counter","release_acceptance_file","release_acceptance_sha384","services"});
        auto now=std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        const auto first=num(claim,"not_before_utc"),last=num(claim,"expires_utc");
        require(num(claim,"version")==2&&str(claim,"qualification_id")==e.deployment_qualification_id&&
                str(claim,"product")=="btx-cryptocore"&&str(claim,"profile_id")=="BTX-APPROVED-1"&&
                str(claim,"certificate")=="5586"&&str(claim,"provider_version")==e.provider_version&&
                str(claim,"module_sha256")==e.module_sha256&&str(claim,"config_sha256")==e.config_sha256&&
                str(claim,"operating_environment")==e.operating_environment&&str(claim,"status")=="QUALIFIED"&&
                str(claim,"scope")=="provider-services"&&now>=0&&first<=static_cast<std::uint64_t>(now)&&
                last>static_cast<std::uint64_t>(now)&&last-first<=366ull*86400,
                "deployment qualification mismatch, expired, or revoked");
        verify_build_identity(p,build_binding(claim["build_binding"]));
        auto acceptance_bytes=readfile(str(claim,"release_acceptance_file"),1024*1024,false,true);
        require(hex(p.hash(Digest::Sha384,acceptance_bytes))==str(claim,"release_acceptance_sha384"),"release acceptance integrity");
        auto acceptance=parse({acceptance_bytes.begin(),acceptance_bytes.end()});
        shape(acceptance,{"format","product","channel","version_counter","manifest_sha384","accepted_at_ms","expires_at_ms","approved_verifier","build_bindings","provider_policy_digest_algorithm","provider_policy_sha384"});
        require(str(acceptance,"format")=="BTXCC-ACCEPTED-RELEASE-2"&&str(acceptance,"product")=="btx-cryptocore"&&
                num(acceptance,"version_counter")==num(claim,"release_counter")&&num(claim,"release_counter")>0&&
                str(acceptance,"manifest_sha384")==str(claim,"release_manifest_sha384")&&
                acceptance["approved_verifier"].isBool()&&acceptance["approved_verifier"].get_bool()&&
                str(acceptance,"provider_policy_digest_algorithm")=="BTXCC-PROVIDER-POLICY-1"&&
                str(acceptance,"provider_policy_sha384")==provider_policy_digest(p,m)&&
                num(acceptance,"accepted_at_ms")<=static_cast<std::uint64_t>(now)*1000&&
                num(acceptance,"expires_at_ms")>static_cast<std::uint64_t>(now)*1000&&acceptance["build_bindings"].isArray(),
                "release is not authenticated, current and accepted");
        bool found=false;for(const auto& binding:acceptance["build_bindings"].getValues())
            if(canonical(binding)==canonical(claim["build_binding"]))found=true;
        require(found,"qualified build is not in the accepted release");
        require(claim["services"].isArray()&&claim["services"].size()>0,"per-service qualification required");
        std::set<std::string> names;
        for(const auto& service:claim["services"].getValues()){
            shape(service,{"operation","approved_service_reference","key_provenance_policy"});
            require(!str(service,"operation").empty()&&names.insert(str(service,"operation")).second&&
                    !str(service,"approved_service_reference").empty()&&
                    str(service,"key_provenance_policy")=="GENERATED_OR_EXPLICITLY_QUALIFIED","service qualification binding");
        }
        v.pushKV("build_binding",claim["build_binding"]);v.pushKV("release_manifest_sha384",str(claim,"release_manifest_sha384"));
        v.pushKV("release_counter",num(claim,"release_counter"));v.pushKV("qualified_services",claim["services"]);
        v.pushKV("provider_policy_sha384",str(acceptance,"provider_policy_sha384"));
        qualified=true;
    }
    v.pushKV("deployment_qualified",qualified);v.pushKV("qualification_id",e.deployment_qualification_id);v.pushKV("module_sha256",e.module_sha256);v.pushKV("config_sha256",e.config_sha256);v.pushKV("operating_environment",e.operating_environment);return v;
}
UniValue execute(Provider& p,const UniValue& m,const std::string& op,const UniValue& a){
    if(op=="provider_policy_digest"){
        shape(a,{"manifest"});UniValue result(UniValue::VOBJ);
        result.pushKV("algorithm","BTXCC-PROVIDER-POLICY-1");
        result.pushKV("sha384",provider_policy_digest(p,a["manifest"]));return result;
    }
    UniValue r(UniValue::VOBJ);Vault vault{p,m};
    if(op=="status"){shape(a,{});r.pushKV("healthy",p.healthy());}
    else if(op=="build_identity"){shape(a,{});r=build_binding_json(capture_build_identity(p,p.mode()==Mode::Approved));}
    else if(op=="file_digest"){
        shape(a,{"path"});std::filesystem::path path(str(a,"path"));Fd parent(directory(path.parent_path(),p.mode()==Mode::Approved));
        Fd file(openat(parent.n,path.filename().c_str(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC));struct stat st{},after{};
        require(file.n>=0&&fstat(file.n,&st)==0&&S_ISREG(st.st_mode)&&st.st_nlink==1&&!(st.st_mode&0022)&&
                (st.st_uid==0||(p.mode()!=Mode::Approved&&st.st_uid==geteuid()))&&st.st_size>=0&&st.st_size<=(1ll<<40),"digest file trust");
        std::uint64_t total=0;auto digest=p.hash_stream(Digest::Sha384,[&](std::span<std::uint8_t> b){
            ssize_t n;do{n=read(file.n,b.data(),b.size());}while(n<0&&errno==EINTR);require(n>=0,"digest file I/O");total+=n;return static_cast<std::size_t>(n);
        },std::max<std::uint64_t>(1,st.st_size));
        require(fstat(file.n,&after)==0&&total==static_cast<std::uint64_t>(st.st_size)&&st.st_ino==after.st_ino&&st.st_size==after.st_size&&
                st.st_mtim.tv_sec==after.st_mtim.tv_sec&&st.st_mtim.tv_nsec==after.st_mtim.tv_nsec&&
                st.st_ctim.tv_sec==after.st_ctim.tv_sec&&st.st_ctim.tv_nsec==after.st_ctim.tv_nsec,"digest file changed");
        r.pushKV("sha384",hex(digest));r.pushKV("length",total);
    }
    else if(op=="random"){shape(a,{"length"});auto n=num(a,"length");require(n>0&&n<=1024*1024,"random limit");auto bytes=p.random(n);r.pushKV("data_b64",b64(bytes));}
    else if(op=="digest"){shape(a,{"algorithm","data_b64"});require(str(a,"algorithm")=="SHA384","digest allowlist");r.pushKV("digest_b64",b64(p.hash(Digest::Sha384,field(a,"data_b64"))));}
    else if(op=="key_create")return vault.generate(a);
    else if(op=="key_import")return vault.import_key(a);
    else if(op=="key_destroy")return vault.destroy(a);
    else if(op=="sign"){
        shape(a,{"key_ref","algorithm","message_b64","context_b64"});auto message=field(a,"message_b64"),context=field(a,"context_b64",255);auto keyref=str(a,"key_ref"),algo=str(a,"algorithm");
        ref(keyref);
        if(btx::cryptocore::bridge::has_external_signer(m,keyref))return btx::cryptocore::bridge::external_sign(p,m,keyref,algo,message,context);
        auto doc=vault.load(keyref);if(str(doc["metadata"],"purpose")=="TREASURY_BCP1")require(message.size()==32&&context.empty()&&(algo=="ML-DSA-44"||algo=="SLH-DSA-SHAKE-128s"),"native custody signature semantics");
        auto key=vault.get(keyref,algo,context);r.pushKV("signature_b64",b64(p.sign(key,message,context)));
    }else if(op=="verify"){
        shape(a,{"algorithm","public_key_b64","message_b64","signature_b64","context_b64"});auto algorithm=algorithm_from_name(str(a,"algorithm"));auto pub=field(a,"public_key_b64",65536);
        // Native BCP/1 keys have fixed raw lengths; all other inputs must decode
        // as complete DER SubjectPublicKeyInfo. Algorithm is never inferred.
        const std::size_t raw_size=algorithm==Algorithm::MlDsa44?1312:algorithm==Algorithm::MlDsa87?2592:algorithm==Algorithm::SlhDsaShake128s?32:0;
        auto key=(raw_size&&pub.size()==raw_size)?p.import_public_raw(algorithm,pub):p.import_public_der(algorithm,pub);
        r.pushKV("valid",p.verify(key,field(a,"message_b64"),field(a,"signature_b64",65536),field(a,"context_b64",255)));
    }else if(op=="seal"){
        shape(a,{"key_b64","plaintext_b64","aad_b64"});auto raw=field(a,"key_b64",32);Secret key(raw);OPENSSL_cleanse(raw.data(),raw.size());auto box=p.seal(key,field(a,"plaintext_b64"),field(a,"aad_b64"));
        r.pushKV("nonce_b64",b64(box.nonce));r.pushKV("ciphertext_b64",b64(box.ciphertext));r.pushKV("tag_b64",b64(box.tag));
    }else if(op=="open"){
        shape(a,{"key_b64","nonce_b64","ciphertext_b64","tag_b64","aad_b64"});auto raw=field(a,"key_b64",32);Secret key(raw);OPENSSL_cleanse(raw.data(),raw.size());auto nonce=field(a,"nonce_b64",12),tag=field(a,"tag_b64",16);require(nonce.size()==12&&tag.size()==16,"AEAD shape");AeadBox box;std::copy(nonce.begin(),nonce.end(),box.nonce.begin());std::copy(tag.begin(),tag.end(),box.tag.begin());box.ciphertext=field(a,"ciphertext_b64");auto plain=p.open(key,box,field(a,"aad_b64"));r.pushKV("plaintext_b64",b64(plain));
    }else if(op=="wrap_key"||op=="unwrap_key"){
        if(op=="wrap_key")shape(a,{"kek_ref","key_b64"});else shape(a,{"kek_ref","wrapped_b64"});auto keyref=str(a,"kek_ref");ref(keyref);require(m["keks"].isObject()&&m["keks"].exists(keyref)&&m["keks"][keyref].isStr(),"unknown KEK reference");auto kek=secret_file(m["keks"][keyref].get_str());
        if(op=="wrap_key"){auto raw=field(a,"key_b64",32);Secret key(raw);OPENSSL_cleanse(raw.data(),raw.size());require(key.size()==32,"data key size");r.pushKV("wrapped_b64",b64(p.wrap_key(kek,key)));}
        else {auto key=p.unwrap_key(kek,field(a,"wrapped_b64",128));require(key.size()==32,"data key size");r.pushKV("key_b64",b64(key));}
    }else if(op=="pbkdf2"){
        shape(a,{"password_b64","salt_b64","iterations"});auto password=field(a,"password_b64",1024);Secret pw(password);OPENSSL_cleanse(password.data(),password.size());auto key=p.pbkdf2(pw,field(a,"salt_b64",64),num(a,"iterations"));r.pushKV("key_b64",b64(key));
    }else bad("operation not allowlisted");
    return r;
}
}
