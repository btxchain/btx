// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#include <btx/cryptocore/hsm.hpp>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/store.h>
#include <openssl/ui.h>
#include <openssl/x509.h>
#include <algorithm>
#include <atomic>
#include <cstring>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#else
#include "src/win_trust.hpp"
#endif
namespace btx::cryptocore {
namespace {
[[noreturn]] void fail(ErrorCode code,const char* text){ERR_clear_error();throw CryptoError(code,text);}
void check(bool b,const char* text){if(!b)fail(ErrorCode::Configuration,text);}
void append_u64(Bytes& out,std::uint64_t n){for(int i=7;i>=0;--i)out.push_back(static_cast<std::uint8_t>(n>>(8*i)));}
void append_text(Bytes& out,const std::string& s){check(s.size()<=4096&&std::all_of(s.begin(),s.end(),[](unsigned char c){return c>=32&&c<=126;}),"HSM qualification fields must be bounded printable ASCII");append_u64(out,s.size());out.insert(out.end(),s.begin(),s.end());}
std::string hex(ByteView b){constexpr char h[]="0123456789abcdef";std::string s;s.reserve(2*b.size());for(auto c:b){s+=h[c>>4];s+=h[c&15];}return s;}
void check_hash(const std::string& s,std::size_t n){check(s.size()==n&&std::all_of(s.begin(),s.end(),[](char c){return(c>='0'&&c<='9')||(c>='a'&&c<='f');}),"HSM digest must be canonical lowercase hexadecimal");}
std::uint64_t now(){auto t=std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();if(t<0)fail(ErrorCode::Configuration,"system clock invalid");return static_cast<std::uint64_t>(t);}
bool signature_algorithm(Algorithm a){return a==Algorithm::MlDsa44||a==Algorithm::MlDsa87||a==Algorithm::SlhDsaShake128s;}
void check_name(const std::string&s){check(!s.empty()&&s.size()<=64&&std::all_of(s.begin(),s.end(),[](char c){return(c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_'||c=='-';}),"invalid provider parameter name");}
Bytes read_module(const std::string& file){
#ifdef _WIN32
 return wintrust::read_file(std::filesystem::path(file),256*1024*1024,true);
#else
 std::filesystem::path path(file);check(path.is_absolute()&&path==path.lexically_normal(),"HSM module path must be absolute and normalized");
 int fd=::open("/",O_DIRECTORY|O_RDONLY|O_CLOEXEC);if(fd<0)fail(ErrorCode::UnsafePath,"HSM trusted root unavailable");
 struct Fd{int value;~Fd(){if(value>=0)::close(value);}} holder{fd};
 struct stat st{};
 if(fstat(fd,&st)!=0||st.st_uid!=0||(st.st_mode&022)!=0)fail(ErrorCode::UnsafePath,"HSM trusted root is unsafe");
 std::vector<std::string> parts;for(const auto& c:path.relative_path())parts.push_back(c.string());
 check(!parts.empty(),"HSM module must be a regular file");
 for(std::size_t i=0;i<parts.size();++i){bool last=i+1==parts.size();int next=::openat(holder.value,parts[i].c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW|(last?0:O_DIRECTORY));
  if(next<0)fail(ErrorCode::UnsafePath,"HSM module path unavailable or symlink");
  ::close(holder.value);holder.value=next;
  if(fstat(next,&st)!=0||st.st_uid!=0||(st.st_mode&022)!=0||(!last&&!S_ISDIR(st.st_mode))||(last&&!S_ISREG(st.st_mode)))fail(ErrorCode::UnsafePath,"HSM modules and parents require root ownership and safe permissions");
 }
 if(st.st_size<=0||st.st_size>256*1024*1024)fail(ErrorCode::LimitExceeded,"HSM module size invalid");
 Bytes result(st.st_size);std::size_t done=0;
 while(done<result.size()){ssize_t n=::read(holder.value,result.data()+done,result.size()-done);if(n<0&&errno==EINTR)continue;if(n<=0)fail(ErrorCode::Integrity,"HSM module read changed");done+=static_cast<std::size_t>(n);}
 unsigned char extra=0;ssize_t tail=0;do{tail=::read(holder.value,&extra,1);}while(tail<0&&errno==EINTR);if(tail!=0)fail(ErrorCode::Integrity,"HSM module size changed");return result;
#endif
}
Bytes pin_aad(const HsmQualification&r){Bytes out;append_text(out,"BTX/HsmPin/v1");append_text(out,r.module_sha256);append_text(out,r.key_uri);append_text(out,r.public_key_sha384);return out;}
Secret decrypt_pin(const Provider& p,ByteView key,const HsmQualification&r,ByteView envelope){
 constexpr char magic[]="BTXPIN1";
 check(envelope.size()>=7+12+16&&envelope.size()<=7+12+16+256,"HSM PIN envelope size invalid");
 check(std::memcmp(envelope.data(),magic,7)==0,"HSM PIN envelope format invalid");
 AeadBox box;std::copy_n(envelope.data()+7,12,box.nonce.begin());std::copy_n(envelope.data()+envelope.size()-16,16,box.tag.begin());
 box.ciphertext.assign(envelope.begin()+19,envelope.end()-16);auto pin=p.open(key,box,pin_aad(r));
 check(!pin.empty()&&std::find(pin.data(),pin.data()+pin.size(),0)==pin.data()+pin.size(),"HSM PIN cannot be empty or contain NUL");return pin;
}
int ui_noop(UI*){return 1;}
int ui_writer(UI*,UI_STRING*){return 1;}
int ui_reader(UI* ui,UI_STRING* text){
 auto* pin=static_cast<Secret*>(UI_get0_user_data(ui));auto type=UI_get_string_type(text);
 if(!pin||(type!=UIT_PROMPT&&type!=UIT_VERIFY))return 0;
 if(pin->size()>static_cast<std::size_t>(UI_get_result_maxsize(text))||pin->size()<static_cast<std::size_t>(std::max(0,UI_get_result_minsize(text))))return 0;
 return UI_set_result_ex(ui,text,reinterpret_cast<const char*>(pin->data()),static_cast<int>(pin->size()))>=0?1:0;
}
void expected_provider(const OSSL_PROVIDER* p,const std::string& expected){const char* actual=p?OSSL_PROVIDER_get0_name(p):nullptr;if(!actual||expected!=actual)fail(ErrorCode::UnapprovedOperation,"HSM operation escaped qualified provider");}
}
void validate_pkcs11_private_uri(const std::string& uri){
 check(uri.starts_with("pkcs11:")&&uri.size()<=4096&&uri.find('?')==std::string::npos,"HSM URI must be PKCS11 without query parameters");
 const std::set<std::string> allowed{"token","manufacturer","serial","model","object","id","type"};std::map<std::string,std::string> fields;
 std::string_view body(uri.data()+7,uri.size()-7);std::size_t start=0;
 while(start<body.size()){
  auto end=body.find(';',start);if(end==std::string_view::npos)end=body.size();auto item=body.substr(start,end-start);auto equal=item.find('=');
  check(equal!=std::string_view::npos&&equal!=0&&equal+1<item.size(),"invalid PKCS11 URI attribute");
  std::string key(item.substr(0,equal)),value(item.substr(equal+1));check(allowed.contains(key)&&!fields.contains(key),"unsupported or duplicate PKCS11 URI attribute");
  for(std::size_t i=0;i<value.size();++i){unsigned char c=value[i];if(c=='%') {check(i+2<value.size()&&std::isxdigit(static_cast<unsigned char>(value[i+1]))&&std::isxdigit(static_cast<unsigned char>(value[i+2])),"bad PKCS11 percent encoding");i+=2;}else check(std::isalnum(c)||c=='_'||c=='-'||c=='.',"PKCS11 URI value must be percent encoded");}
  fields.emplace(key,value);start=end+1;
 }
 check(fields.contains("type")&&fields.at("type")=="private"&&(fields.contains("id")||fields.contains("object"))&&fields.contains("token")&&fields.contains("serial"),"HSM URI must pin token, serial, private object identity and type");
}
Bytes encode_hsm_qualification(const HsmQualification&r){
 check(!r.id.empty()&&!r.certificate_id.empty()&&!r.approved_service_reference.empty(),"HSM qualification identity and exact approved service required");
 check_name(r.provider_name);check_name(r.approved_indicator_parameter);check(r.provider_name!="default"&&r.provider_name!="base"&&r.provider_name!="fips", "external HSM provider name required");
 check_hash(r.module_sha256,64);check_hash(r.public_key_sha384,96);validate_pkcs11_private_uri(r.key_uri);
 check(signature_algorithm(r.algorithm),"HSM signing profile algorithm invalid");
 check(r.signature_contexts.size()>=1&&r.signature_contexts.size()<=32,"HSM signature domain allowlist required");
 check(std::is_sorted(r.signature_contexts.begin(),r.signature_contexts.end())&&std::adjacent_find(r.signature_contexts.begin(),r.signature_contexts.end())==r.signature_contexts.end(),"HSM contexts must be sorted and unique");
 for(const auto&s:r.signature_contexts)check(s.size()<=255,"HSM signature context too long");
 check(r.not_before_utc<r.expires_utc&&r.expires_utc-r.not_before_utc<=86400,"HSM qualification grant lifetime must not exceed 24 hours");
 check(r.max_message_bytes>0&&r.max_message_bytes<=16*1024*1024,"HSM message limit invalid");
 check(!r.provider_version.empty()&&!r.operating_environment.empty(),"HSM provider version and environment required");
 check(r.token_module_file.empty()==r.token_module_sha256.empty(),"HSM driver path and digest must both be supplied");if(!r.token_module_file.empty())check_hash(r.token_module_sha256,64);
 Bytes out;append_text(out,"BTX/HsmQualification/v1");
 for(const auto*s:{&r.id,&r.certificate_id,&r.approved_service_reference,&r.module_file,&r.module_sha256,&r.provider_name,&r.provider_version,&r.token_module_file,&r.token_module_sha256,&r.operating_environment,&r.key_uri,&r.public_key_sha384})append_text(out,*s);
 append_text(out,algorithm_name(r.algorithm));append_u64(out,r.signature_contexts.size());for(const auto&s:r.signature_contexts)append_text(out,s);
 append_text(out,r.approved_indicator_parameter);append_u64(out,r.not_before_utc);append_u64(out,r.expires_utc);append_u64(out,r.revocation_epoch);append_u64(out,r.max_message_bytes);return out;
}
Bytes seal_hsm_pin(const Provider&p,ByteView key,const HsmQualification&r,ByteView pin){
 check(!pin.empty()&&pin.size()<=256&&std::find(pin.begin(),pin.end(),0)==pin.end(),"HSM PIN length or encoding invalid");
 (void)encode_hsm_qualification(r);auto box=p.seal(key,pin,pin_aad(r));Bytes out{'B','T','X','P','I','N','1'};
 out.insert(out.end(),box.nonce.begin(),box.nonce.end());out.insert(out.end(),box.ciphertext.begin(),box.ciphertext.end());out.insert(out.end(),box.tag.begin(),box.tag.end());return out;
}
struct HsmProvider::Impl {
 const Provider& software;HsmQualification record;HsmEvidence evidence;
 OSSL_LIB_CTX*ctx{};OSSL_PROVIDER*provider{};OSSL_PROVIDER*base{};EVP_PKEY*key{};UI_METHOD*ui{};
 Secret pin;Key verification_key;Bytes spki;std::atomic<bool> revoked{false};std::mutex mutex;
 std::uint64_t boot_time{};std::chrono::steady_clock::time_point boot_steady;
#ifndef _WIN32
 pid_t pid{};
#endif
 explicit Impl(const Provider&p):software(p){}
 ~Impl(){if(key)EVP_PKEY_free(key);if(ui)UI_destroy_method(ui);if(provider)OSSL_PROVIDER_unload(provider);if(base)OSSL_PROVIDER_unload(base);if(ctx)OSSL_LIB_CTX_free(ctx);}
 void healthy(){
  software.require_healthy();if(revoked.load())fail(ErrorCode::UnapprovedOperation,"HSM signer has been revoked or failed");
  auto current=now();auto elapsed=std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now()-boot_steady).count();
  if(current<record.not_before_utc||current>=record.expires_utc||current+2<boot_time+static_cast<std::uint64_t>(std::max<std::int64_t>(elapsed,0))) {revoked.store(true);fail(ErrorCode::UnapprovedOperation,"HSM qualification expired or clock rolled back");}
#ifndef _WIN32
  if(getpid()!=pid){revoked.store(true);fail(ErrorCode::UnapprovedOperation,"HSM session cannot cross fork boundary");}
#endif
  unsigned status=0;OSSL_PARAM params[]={OSSL_PARAM_construct_uint(OSSL_PROV_PARAM_STATUS,&status),OSSL_PARAM_construct_end()};
  if(!provider||OSSL_PROVIDER_get_params(provider,params)!=1||status!=1){revoked.store(true);fail(ErrorCode::ProviderUnavailable,"HSM provider unavailable");}
 }
};
HsmProvider::HsmProvider(const Provider& p,const Key& authority,const SignedHsmQualification& q,ByteView encrypted_pin,ByteView pin_key,std::uint64_t minimum_epoch):impl_(std::make_unique<Impl>(p)){
 check(p.mode()==Mode::Approved,"HSM qualification requires approved independent verifier");p.require_healthy();
 for(const char* name:{"PKCS11_PROVIDER_MODULE","PKCS11_PROVIDER_PIN","PKCS11_PROVIDER_CONFIG","PKCS11_MODULE_PATH","PKCS11_PIN","P11_KIT_SERVER_ADDRESS","P11_KIT_SERVER_PID","OPENSC_DRIVER","OPENSC_CONF"})
  if(std::getenv(name)!=nullptr)fail(ErrorCode::Configuration,"ambient HSM configuration is forbidden");
 auto encoded=encode_hsm_qualification(q.record);check(q.record.revocation_epoch>=minimum_epoch,"stale HSM revocation epoch");
 if(!p.verify(authority,encoded,q.signature,bytes_of("BTX/HsmQualification/v1")))fail(ErrorCode::AuthenticationFailed,"HSM qualification signature invalid");
 check(q.record.operating_environment==Provider::operating_environment(),"HSM qualification environment mismatch");
 check(q.record.not_before_utc<=now()&&now()<q.record.expires_utc,"HSM qualification not currently valid");
 impl_->record=q.record;
 auto module=read_module(q.record.module_file);check(hex(p.hash(Digest::Sha256,module))==q.record.module_sha256,"HSM provider module digest mismatch");
 // Provider module is a bridge; the actual token/firmware approval is separately
 // attested in the signed service reference and hardware qualification dossier.
 std::filesystem::path modulepath(q.record.module_file);check(modulepath.filename()==q.record.provider_name+".so","HSM provider filename must match pinned provider name");
 if(!q.record.token_module_file.empty()){auto driver=read_module(q.record.token_module_file);check(hex(p.hash(Digest::Sha256,driver))==q.record.token_module_sha256,"HSM PKCS11 driver digest mismatch");}
 impl_->ctx=OSSL_LIB_CTX_new();if(!impl_->ctx)fail(ErrorCode::CryptoFailure,"HSM context allocation");
 if(OSSL_PROVIDER_set_default_search_path(impl_->ctx,modulepath.parent_path().c_str())!=1)fail(ErrorCode::ProviderUnavailable,"HSM provider search binding failed");
 OSSL_PARAM parameters[]={OSSL_PARAM_construct_utf8_string("pkcs11-module-path",const_cast<char*>(q.record.token_module_file.c_str()),0),OSSL_PARAM_construct_end()};
 impl_->provider=OSSL_PROVIDER_load_ex(impl_->ctx,q.record.provider_name.c_str(),q.record.token_module_file.empty()?nullptr:parameters);
 impl_->base=OSSL_PROVIDER_load(impl_->ctx,"base");
 if(!impl_->provider||!impl_->base)fail(ErrorCode::ProviderUnavailable,"qualified HSM provider unavailable");
 expected_provider(impl_->provider,q.record.provider_name);
 char* version=nullptr;OSSL_PARAM params[]={OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_VERSION,&version,0),OSSL_PARAM_construct_end()};
 if(OSSL_PROVIDER_get_params(impl_->provider,params)!=1||!version||q.record.provider_version!=version)fail(ErrorCode::Integrity,"HSM provider version mismatch");
 if(OSSL_PROVIDER_self_test(impl_->provider)!=1)fail(ErrorCode::SelfTestFailure,"HSM provider self test failed");
 impl_->pin=decrypt_pin(p,pin_key,q.record,encrypted_pin);
 impl_->ui=UI_create_method("BTX CryptoCore encrypted PIN callback");
 if(!impl_->ui||UI_method_set_opener(impl_->ui,ui_noop)!=0||UI_method_set_writer(impl_->ui,ui_writer)!=0||UI_method_set_flusher(impl_->ui,ui_noop)!=0||UI_method_set_reader(impl_->ui,ui_reader)!=0||UI_method_set_closer(impl_->ui,ui_noop)!=0)fail(ErrorCode::CryptoFailure,"HSM PIN callback setup failed");
 std::string loader_properties="provider="+q.record.provider_name;
 OSSL_STORE_CTX* raw_store=OSSL_STORE_open_ex(q.record.key_uri.c_str(),impl_->ctx,loader_properties.c_str(),impl_->ui,&impl_->pin,nullptr,nullptr,nullptr);
 std::unique_ptr<OSSL_STORE_CTX,decltype(&OSSL_STORE_close)> store(raw_store,OSSL_STORE_close);
 if(!store)fail(ErrorCode::ProviderUnavailable,"HSM private object could not be opened");
 if(OSSL_STORE_expect(store.get(),OSSL_STORE_INFO_PKEY)!=1)fail(ErrorCode::KeyMismatch,"HSM private object type unavailable");
 for(unsigned objects=0;!OSSL_STORE_eof(store.get());++objects){
  if(objects>=8)fail(ErrorCode::KeyMismatch,"HSM URI returned too many objects");
  std::unique_ptr<OSSL_STORE_INFO,decltype(&OSSL_STORE_INFO_free)> info(OSSL_STORE_load(store.get()),OSSL_STORE_INFO_free);
  if(!info){if(OSSL_STORE_error(store.get()))fail(ErrorCode::ProviderUnavailable,"HSM object load failed");continue;}
  if(OSSL_STORE_INFO_get_type(info.get())!=OSSL_STORE_INFO_PKEY)continue;
  if(impl_->key)fail(ErrorCode::KeyMismatch,"HSM URI is ambiguous");
  impl_->key=OSSL_STORE_INFO_get1_PKEY(info.get());
 }
 if(!impl_->key||EVP_PKEY_is_a(impl_->key,algorithm_name(q.record.algorithm))!=1)fail(ErrorCode::KeyMismatch,"HSM key algorithm mismatch");
 expected_provider(EVP_PKEY_get0_provider(impl_->key),q.record.provider_name);
 int n=i2d_PUBKEY(impl_->key,nullptr);if(n<=0||n>65536)fail(ErrorCode::KeyMismatch,"HSM public key export failed");impl_->spki.resize(n);auto* cursor=impl_->spki.data();
 if(i2d_PUBKEY(impl_->key,&cursor)!=n)fail(ErrorCode::KeyMismatch,"HSM public key export failed");
 auto public_hash=hex(p.hash(Digest::Sha384,impl_->spki));if(public_hash!=q.record.public_key_sha384)fail(ErrorCode::KeyMismatch,"HSM public key pin mismatch");
 impl_->verification_key=p.import_public_der(q.record.algorithm,impl_->spki);
 impl_->evidence={hex(p.hash(Digest::Sha384,encoded)),q.record.id,q.record.certificate_id,q.record.provider_name,version,public_hash,q.record.revocation_epoch};
 impl_->boot_time=now();impl_->boot_steady=std::chrono::steady_clock::now();
#ifndef _WIN32
 impl_->pid=getpid();
#endif
 impl_->healthy();
}
HsmProvider::~HsmProvider()=default;
const HsmEvidence&HsmProvider::evidence()const noexcept{return impl_->evidence;}
Bytes HsmProvider::public_key_der()const{return impl_->spki;}
void HsmProvider::revoke()noexcept{impl_->revoked.store(true);}
Bytes HsmProvider::sign(ByteView message,ByteView context){
 std::lock_guard<std::mutex> lock(impl_->mutex);impl_->healthy();
 if(message.size()>impl_->record.max_message_bytes||context.size()>255)fail(ErrorCode::LimitExceeded,"HSM signing input too large");
 std::string domain;
 if(!context.empty())domain.assign(reinterpret_cast<const char*>(context.data()),context.size());
 if(!std::binary_search(impl_->record.signature_contexts.begin(),impl_->record.signature_contexts.end(),domain))fail(ErrorCode::UnapprovedOperation,"HSM signature context is not authorized");
 std::string properties="provider="+impl_->record.provider_name+",fips=yes";
 std::unique_ptr<EVP_SIGNATURE,decltype(&EVP_SIGNATURE_free)> algorithm(EVP_SIGNATURE_fetch(impl_->ctx,algorithm_name(impl_->record.algorithm),properties.c_str()),EVP_SIGNATURE_free);
 std::unique_ptr<EVP_PKEY_CTX,decltype(&EVP_PKEY_CTX_free)> ctx(EVP_PKEY_CTX_new_from_pkey(impl_->ctx,impl_->key,properties.c_str()),EVP_PKEY_CTX_free);
 if(!algorithm||!ctx)fail(ErrorCode::UnapprovedOperation,"HSM approved PQ service unavailable");
 expected_provider(EVP_SIGNATURE_get0_provider(algorithm.get()),impl_->record.provider_name);
 unsigned char empty=0;OSSL_PARAM params[]={OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,context.empty()?&empty:const_cast<std::uint8_t*>(context.data()),context.size()),OSSL_PARAM_construct_end()};
 if(EVP_PKEY_sign_message_init(ctx.get(),algorithm.get(),params)!=1)fail(ErrorCode::CryptoFailure,"HSM signing init failed");
 std::size_t n=0;if(EVP_PKEY_sign(ctx.get(),nullptr,&n,message.data(),message.size())!=1||n==0||n>65536)fail(ErrorCode::CryptoFailure,"HSM signature size invalid");Bytes signature(n);
 if(EVP_PKEY_sign(ctx.get(),signature.data(),&n,message.data(),message.size())!=1){revoke();fail(ErrorCode::CryptoFailure,"HSM signature operation failed");}signature.resize(n);
 auto* available=EVP_PKEY_CTX_gettable_params(ctx.get());const auto& indicator=impl_->record.approved_indicator_parameter;
 if(!available||!OSSL_PARAM_locate_const(available,indicator.c_str())){revoke();fail(ErrorCode::UnapprovedOperation,"HSM service indicator is unavailable");}
 int approved=-1;OSSL_PARAM approval[]={OSSL_PARAM_construct_int(indicator.c_str(),&approved),OSSL_PARAM_construct_end()};
 if(EVP_PKEY_CTX_get_params(ctx.get(),approval)!=1||approved!=1){revoke();fail(ErrorCode::UnapprovedOperation,"HSM operation was not approved");}
 if(!impl_->software.verify(impl_->verification_key,message,signature,context)){revoke();fail(ErrorCode::AuthenticationFailed,"HSM signature failed independent verification");}
 impl_->healthy();return signature;
}
}
