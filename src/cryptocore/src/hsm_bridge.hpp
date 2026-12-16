// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#pragma once
#include <btx/cryptocore/hsm.hpp>
#include <univalue.h>
#include <openssl/evp.h>
#include <algorithm>
#include <filesystem>
#include <set>
#if !defined(_WIN32)
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace btx::cryptocore::bridge {
namespace hsm_detail {
inline void require(bool b,const char* text){if(!b)throw CryptoError(ErrorCode::Configuration,text);}
inline std::string text(const UniValue&v,const char*k){require(v.exists(k)&&v[k].isStr(),"HSM string field required");return v[k].get_str();}
inline std::uint64_t integer(const UniValue&v,const char*k){require(v.exists(k)&&v[k].isNum(),"HSM integer field required");auto n=v[k].getInt<std::int64_t>();require(n>=0,"HSM nonnegative integer required");return n;}
inline void shape(const UniValue&v,const std::set<std::string>&required,const std::set<std::string>&optional={}){
 require(v.isObject(),"HSM object required");std::set<std::string> keys;
 for(const auto&key:v.getKeys())require(keys.insert(key).second&&(required.contains(key)||optional.contains(key)),"HSM unexpected or duplicate field");
 for(const auto&key:required)require(keys.contains(key),"HSM required field missing");
}
inline std::string base64(ByteView b){std::string out(4*((b.size()+2)/3),'\0');if(!b.empty())EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()),b.data(),b.size());return out;}
inline Bytes binary(const std::string&s,std::size_t cap){
 require(s.size()%4==0&&s.size()<=(cap+2)/3*4,"HSM base64 bound");if(s.empty())return {};
 auto eq=s.find('=');if(eq!=std::string::npos)require(eq>=s.size()-2&&s.find_first_not_of('=',eq)==std::string::npos,"HSM base64 padding");
 for(std::size_t i=0;i<(eq==std::string::npos?s.size():eq);++i){auto c=s[i];require((c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='+'||c=='/',"HSM base64 encoding");}
 Bytes out(s.size()/4*3);int n=EVP_DecodeBlock(out.data(),reinterpret_cast<const unsigned char*>(s.data()),s.size());require(n>=0,"HSM base64 decode");if(s.back()=='=')--n;if(s.size()>1&&s[s.size()-2]=='=')--n;out.resize(n);require(out.size()<=cap&&base64(out)==s,"HSM base64 canonical encoding");return out;
}
inline std::string hex(ByteView b){constexpr char h[]="0123456789abcdef";std::string s;for(auto c:b){s+=h[c>>4];s+=h[c&15];}return s;}
inline Bytes file(const std::string&name,std::size_t limit,bool root_only,bool secret=false){
#if defined(_WIN32)
 (void)name;(void)limit;(void)root_only;(void)secret;
 throw CryptoError(ErrorCode::UnqualifiedEnvironment,"HSM trusted file requires a POSIX owner check");
#else
 std::filesystem::path path(name);require(path.is_absolute()&&path.lexically_normal()==path,"HSM file requires canonical absolute path");
 struct Fd{int n;~Fd(){if(n>=0)::close(n);}} fd{::open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC)};require(fd.n>=0,"HSM file root unavailable");
 auto safe_owner=[root_only](uid_t owner){return owner==0||(!root_only&&owner==geteuid());};
 struct stat st{};require(::fstat(fd.n,&st)==0&&safe_owner(st.st_uid)&&!(st.st_mode&0022),"HSM path root permissions");
 std::vector<std::string> parts;for(const auto&part:path.relative_path())parts.push_back(part.string());require(!parts.empty(),"HSM file path required");
 for(std::size_t i=0;i<parts.size();++i){bool last=i+1==parts.size();int n=::openat(fd.n,parts[i].c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW|(last?0:O_DIRECTORY));require(n>=0,"HSM trusted file unavailable");::close(fd.n);fd.n=n;
  require(::fstat(n,&st)==0&&safe_owner(st.st_uid)&&!(st.st_mode&0022)&&(!last?S_ISDIR(st.st_mode):S_ISREG(st.st_mode)),"HSM path ownership/type/permissions");
 }
 require(st.st_nlink==1&&(!secret||!(st.st_mode&0077))&&st.st_size>=0&&static_cast<std::uint64_t>(st.st_size)<=limit,"HSM trusted file links/mode/size");
 Bytes data(st.st_size);std::size_t done=0;while(done<data.size()){auto n=::read(fd.n,data.data()+done,data.size()-done);if(n<0&&errno==EINTR)continue;require(n>0,"HSM file truncated");done+=n;}unsigned char extra;require(::read(fd.n,&extra,1)==0,"HSM file changed");return data;
#endif
}
inline HsmQualification qualification(const UniValue&v){
 shape(v,{"version","id","certificate_id","approved_service_reference","module_file","module_sha256","provider_name","provider_version","operating_environment","key_uri","public_key_sha384","algorithm","signature_contexts","approved_indicator_parameter","not_before_utc","expires_utc","revocation_epoch","max_message_bytes","qualification_signature"},{"token_module_file","token_module_sha256"});
 require(text(v,"version")=="BTX/HsmQualification/v1","HSM qualification version");HsmQualification q;
 q.id=text(v,"id");q.certificate_id=text(v,"certificate_id");q.approved_service_reference=text(v,"approved_service_reference");q.module_file=text(v,"module_file");q.module_sha256=text(v,"module_sha256");
 q.provider_name=text(v,"provider_name");q.provider_version=text(v,"provider_version");q.operating_environment=text(v,"operating_environment");q.key_uri=text(v,"key_uri");q.public_key_sha384=text(v,"public_key_sha384");q.algorithm=algorithm_from_name(text(v,"algorithm"));
 require(v["signature_contexts"].isArray()&&v["signature_contexts"].size()<=32,"HSM context list");for(const auto&c:v["signature_contexts"].getValues()){require(c.isStr(),"HSM context string");q.signature_contexts.push_back(c.get_str());}
 q.approved_indicator_parameter=text(v,"approved_indicator_parameter");q.not_before_utc=integer(v,"not_before_utc");q.expires_utc=integer(v,"expires_utc");q.revocation_epoch=integer(v,"revocation_epoch");q.max_message_bytes=integer(v,"max_message_bytes");
 if(v.exists("token_module_file"))q.token_module_file=text(v,"token_module_file");
 if(v.exists("token_module_sha256"))q.token_module_sha256=text(v,"token_module_sha256");
 (void)encode_hsm_qualification(q);return q;
}
}
inline bool has_external_signer(const UniValue&manifest,const std::string&reference){return manifest.exists("external_signers")&&manifest["external_signers"].isObject()&&manifest["external_signers"].exists(reference);}
// Dispatch only a configured reference; no caller-provided URI or module path is accepted.
inline UniValue external_sign(Provider&p,const UniValue&manifest,const std::string&reference,const std::string&algorithm,ByteView message,ByteView context){
 using namespace hsm_detail;
 require(p.mode()==Mode::Approved,"external HSM requires approved independent verification");require(has_external_signer(manifest,reference),"external HSM key reference not enrolled");
 const auto&entry=manifest["external_signers"][reference];shape(entry,{"qualification_file","authority_key_file","authority_algorithm","authority_key_sha384","pin_envelope_file","pin_kek_ref","minimum_revocation_epoch","purpose"});
 const std::set<std::string> purposes{"TREASURY_BCP1","IDENTITY","RECEIPT","RELEASE","AUTHORIZATION","TRANSPORT","ENCRYPTION"};
 require(purposes.contains(text(entry,"purpose")),"unknown HSM key purpose");
 if(text(entry,"purpose")=="TREASURY_BCP1")require(message.size()==32&&context.empty()&&(algorithm=="ML-DSA-44"||algorithm=="SLH-DSA-SHAKE-128s"),"HSM native custody signature semantics");
 const auto authority_der=file(text(entry,"authority_key_file"),65536,true);require(hex(p.hash(Digest::Sha384,authority_der))==text(entry,"authority_key_sha384"),"HSM independent authority key pin mismatch");
 auto authority=p.import_public_der(algorithm_from_name(text(entry,"authority_algorithm")),authority_der);
 auto raw=file(text(entry,"qualification_file"),65536,true);UniValue doc;require(doc.read(std::string(raw.begin(),raw.end())),"HSM qualification JSON invalid");
 auto q=qualification(doc);require(algorithm==algorithm_name(q.algorithm),"HSM configured algorithm mismatch");
 auto signature=binary(text(doc,"qualification_signature"),65536);auto pin_envelope=file(text(entry,"pin_envelope_file"),4096,false,true);
 auto kekref=text(entry,"pin_kek_ref");require(manifest["keks"].isObject()&&manifest["keks"].exists(kekref)&&manifest["keks"][kekref].isStr(),"HSM PIN KEK reference missing");
 auto raw_kek=file(manifest["keks"][kekref].get_str(),32,false,true);Secret kek(raw_kek);OPENSSL_cleanse(raw_kek.data(),raw_kek.size());require(kek.size()==32,"HSM PIN KEK length");
 HsmProvider signer(p,authority,SignedHsmQualification{q,std::move(signature)},pin_envelope,kek,integer(entry,"minimum_revocation_epoch"));
 auto signed_bytes=signer.sign(message,context);const auto&e=signer.evidence();UniValue result(UniValue::VOBJ),evidence(UniValue::VOBJ);
 result.pushKV("signature_b64",base64(signed_bytes));evidence.pushKV("kind","HSM");evidence.pushKV("qualification_id",e.qualification_id);evidence.pushKV("qualification_sha384",e.qualification_sha384);evidence.pushKV("certificate",e.certificate_id);
 evidence.pushKV("provider_name",e.provider_name);evidence.pushKV("provider_version",e.provider_version);evidence.pushKV("public_key_sha384",e.public_key_sha384);evidence.pushKV("revocation_epoch",e.revocation_epoch);evidence.pushKV("approved_service_reference",q.approved_service_reference);
 result.pushKV("signer_evidence",evidence);return result;
}
}
