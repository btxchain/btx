// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#include <btx/cryptocore/provider.hpp>
#include <openssl/bio.h>
#include <openssl/conf.h>
#include <openssl/core_names.h>
#include <openssl/decoder.h>
#include <openssl/encoder.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/indicator.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/self_test.h>
#include <openssl/x509.h>
#include <algorithm>
#include <atomic>
#include <climits>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <sstream>
#include <string_view>
#ifdef _WIN32
#include <windows.h>
#include "src/win_trust.hpp"
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>
#endif

namespace btx::cryptocore {
namespace {
template<typename T, auto F> using Ptr = std::unique_ptr<T, decltype(F)>;
using PKeyCtx = Ptr<EVP_PKEY_CTX, EVP_PKEY_CTX_free>;
using Cipher = Ptr<EVP_CIPHER, EVP_CIPHER_free>;
using CipherCtx = Ptr<EVP_CIPHER_CTX, EVP_CIPHER_CTX_free>;
using Md = Ptr<EVP_MD, EVP_MD_free>;
using MdCtx = Ptr<EVP_MD_CTX, EVP_MD_CTX_free>;
using Mac = Ptr<EVP_MAC, EVP_MAC_free>;
using MacCtx = Ptr<EVP_MAC_CTX, EVP_MAC_CTX_free>;
using Kdf = Ptr<EVP_KDF, EVP_KDF_free>;
using KdfCtx = Ptr<EVP_KDF_CTX, EVP_KDF_CTX_free>;
using Signature = Ptr<EVP_SIGNATURE, EVP_SIGNATURE_free>;
// The module's own synchronous KATs deliberately exercise test-only inputs.
// The exemption is thread-local and exists only inside OSSL_PROVIDER_self_test;
// concurrently executing application operations retain the rejecting callback.
thread_local unsigned selftest_scope = 0;
struct SelfTestScope { SelfTestScope(){++selftest_scope;} ~SelfTestScope(){--selftest_scope;} };
[[noreturn]] void error(ErrorCode code, const char* operation) {
    // Do not expose provider errors containing paths, URI credentials, or input data.
    ERR_clear_error();
    throw CryptoError(code, operation);
}
void ok(int result, const char* operation) { if (result != 1) error(ErrorCode::CryptoFailure, operation); }
void* param_data(ByteView bytes) { static unsigned char empty = 0; return bytes.empty() ? &empty : const_cast<std::uint8_t*>(bytes.data()); }
bool is_signature(Algorithm a) { return a == Algorithm::MlDsa44 || a == Algorithm::MlDsa87 || a == Algorithm::SlhDsaShake128s; }
std::string hex(ByteView bytes) {
    static constexpr char chars[] = "0123456789abcdef";
    std::string result(bytes.size()*2, '0');
    for (std::size_t i=0;i<bytes.size();++i) { result[2*i]=chars[bytes[i]>>4]; result[2*i+1]=chars[bytes[i]&15]; }
    return result;
}
std::string trim(std::string s) {
    auto first=s.find_first_not_of(" \t\r\n"); if(first==std::string::npos)return {};
    return s.substr(first,s.find_last_not_of(" \t\r\n")-first+1);
}
void require_hex64(const std::string& text) {
    if(text.size()!=64 || !std::all_of(text.begin(),text.end(),[](char c){return (c>='0'&&c<='9')||(c>='a'&&c<='f');}))
        error(ErrorCode::Configuration,"expected lowercase SHA256 digest required");
}
// The digest identifies release input. The module's internal HMAC integrity test is authoritative.
std::string bootstrap_sha256(ByteView data) {
    Ptr<OSSL_LIB_CTX, OSSL_LIB_CTX_free> ctx(OSSL_LIB_CTX_new(),OSSL_LIB_CTX_free);
    if(!ctx) error(ErrorCode::CryptoFailure,"bootstrap allocation");
    Ptr<OSSL_PROVIDER, OSSL_PROVIDER_unload> prov(OSSL_PROVIDER_load(ctx.get(),"default"),OSSL_PROVIDER_unload);
    if(!prov) error(ErrorCode::ProviderUnavailable,"bootstrap hash provider");
    Md md(EVP_MD_fetch(ctx.get(),"SHA256","provider=default"),EVP_MD_free);
    MdCtx mctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    if(!md||!mctx)error(ErrorCode::CryptoFailure,"bootstrap digest allocation");
    std::array<std::uint8_t,32> out{}; unsigned length=0;
    ok(EVP_DigestInit_ex2(mctx.get(),md.get(),nullptr),"bootstrap digest init");
    ok(EVP_DigestUpdate(mctx.get(),data.data(),data.size()),"bootstrap digest update");
    ok(EVP_DigestFinal_ex(mctx.get(),out.data(),&length),"bootstrap digest finish");
    if(length!=out.size())error(ErrorCode::CryptoFailure,"bootstrap digest length");
    return hex(out);
}
Bytes read_trusted_file(const std::string& path, std::size_t limit) {
#ifdef _WIN32
    return wintrust::read_file(std::filesystem::path(path), limit, true);
#else
    std::filesystem::path p(path);
    if(!p.is_absolute()||p.lexically_normal()!=p||path.find_first_of("\n\r$\\\"'")!=std::string::npos)
        error(ErrorCode::UnsafePath,"trusted path must be canonical absolute POSIX path");
    int fd=::open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(fd<0)error(ErrorCode::UnsafePath,"trusted root open");
    struct Fd { int value; ~Fd(){if(value>=0)::close(value);} } holder{fd};
    struct stat root_stat{};
    if(::fstat(fd,&root_stat)!=0||root_stat.st_uid!=0||(root_stat.st_mode&(S_IWGRP|S_IWOTH))!=0)
        error(ErrorCode::UnsafePath,"trusted root ownership or permissions invalid");
    std::vector<std::string> parts;
    for(const auto& c:p.relative_path())parts.push_back(c.string());
    if(parts.empty())error(ErrorCode::UnsafePath,"trusted path is not a file");
    for(std::size_t i=0;i<parts.size();++i) {
        const bool last=i+1==parts.size();
        int next=::openat(holder.value,parts[i].c_str(),O_RDONLY|O_CLOEXEC|O_NOFOLLOW|(last?0:O_DIRECTORY));
        if(next<0)error(ErrorCode::UnsafePath,"trusted path component unavailable or symlink");
        ::close(holder.value); holder.value=next;
        struct stat st{};
        if(::fstat(next,&st)!=0||st.st_uid!=0||(st.st_mode&(S_IWGRP|S_IWOTH))!=0||
           (!last&&!S_ISDIR(st.st_mode))||(last&&!S_ISREG(st.st_mode)))
            error(ErrorCode::UnsafePath,"approved files and parent directories must be root owned and not group/world writable");
        if(last) {
            if(st.st_size<0||static_cast<std::uint64_t>(st.st_size)>limit)error(ErrorCode::LimitExceeded,"trusted file size");
            Bytes bytes(static_cast<std::size_t>(st.st_size));
            std::size_t done=0;
            while(done<bytes.size()) { ssize_t n=::read(next,bytes.data()+done,bytes.size()-done);if(n<0&&errno==EINTR)continue;if(n<=0)error(ErrorCode::Integrity,"trusted file truncated");done+=static_cast<std::size_t>(n); }
            unsigned char extra=0;ssize_t tail=0;do{tail=::read(next,&extra,1);}while(tail<0&&errno==EINTR);if(tail!=0)error(ErrorCode::Integrity,"trusted file changed");
            struct stat after{};
            if(::fstat(next,&after)!=0||after.st_dev!=st.st_dev||after.st_ino!=st.st_ino||after.st_size!=st.st_size||
               after.st_mtime!=st.st_mtime||after.st_ctime!=st.st_ctime)error(ErrorCode::Integrity,"trusted file changed while reading");
            return bytes;
        }
    }
    error(ErrorCode::UnsafePath,"trusted file unavailable");
#endif
}
std::string controlled_config(ByteView raw, const std::string& module) {
    std::string source(reinterpret_cast<const char*>(raw.data()),raw.size());
    if(source.find('\0')!=std::string::npos||source.find('$')!=std::string::npos||source.find('\\')!=std::string::npos)
        error(ErrorCode::Configuration,"configuration variables, NULs and continuations are forbidden");
    std::istringstream lines(source); std::string line; bool section=false;
    std::map<std::string,std::string> values;
    const std::set<std::string> fixed_one={"activate","conditional-errors","security-checks","tls1-prf-ems-check",
       "drbg-no-trunc-md","hkdf-digest-check","hkdf-key-check","kbkdf-key-check","tls13-kdf-digest-check",
       "tls13-kdf-key-check","tls1-prf-digest-check","tls1-prf-key-check","hmac-key-check","dsa-sign-disabled",
       "rsa-pkcs15-pad-disabled","tdes-encrypt-disabled","rsa-sign-x931-pad-disabled","no-short-mac","kmac-key-check","signature-digest-check",
       "sshkdf-digest-check","sskdf-digest-check","x963kdf-digest-check","rsa-pss-saltlen-check",
       "sshkdf-key-check","sskdf-key-check","x963kdf-key-check","x942kdf-key-check",
       "pbkdf2-lower-bound-check","ecdh-cofactor-check"};
    const std::set<std::string> hex_keys={"module-mac","install-mac"};
    while(std::getline(lines,line)) {
        line=trim(line);if(line.empty()||line.front()=='#'||line.front()==';')continue;
        if(line=="[fips_sect]"){if(section)error(ErrorCode::Configuration,"duplicate FIPS section");section=true;continue;}
        if(!section||line.front()=='['||line.front()=='.')error(ErrorCode::Configuration,"only flattened fips_sect is allowed");
        auto pos=line.find('=');if(pos==std::string::npos)error(ErrorCode::Configuration,"invalid FIPS config entry");
        std::string key=trim(line.substr(0,pos)), value=trim(line.substr(pos+1));
        if(values.contains(key))error(ErrorCode::Configuration,"duplicate FIPS config entry");
        if(fixed_one.contains(key)){if(value!="1")error(ErrorCode::Configuration,"FIPS checks cannot be disabled");}
        else if(hex_keys.contains(key)) {
            if(value.empty()||value.size()>256||!std::all_of(value.begin(),value.end(),[](char c){return (c>='0'&&c<='9')||(c>='A'&&c<='F')||(c>='a'&&c<='f')||c==':';}))error(ErrorCode::Configuration,"invalid FIPS MAC encoding");
        } else if(key=="install-version") {if(value!="1")error(ErrorCode::Configuration,"invalid install version");}
        else if(key=="install-status") {if(value!="INSTALL_SELF_TEST_KATS_RUN")error(ErrorCode::Configuration,"invalid install status");}
        else error(ErrorCode::Configuration,"unrecognized FIPS configuration option");
        values.emplace(key,value);
    }
    if(!section||!values.contains("module-mac")||!values.contains("security-checks")||!values.contains("conditional-errors"))
        error(ErrorCode::Configuration,"FIPS integrity and enforcement parameters required");
    // Installation status/MAC omitted so startup KATs always execute; module-mac copied exactly.
    std::ostringstream out;
    out<<"openssl_conf = btx_init\nconfig_diagnostics = 1\n[btx_init]\nproviders = btx_providers\nalg_section = btx_algorithms\n"
       <<"[btx_providers]\nfips = btx_fips\nbase = btx_base\n[btx_base]\nactivate = 1\n"
       <<"[btx_algorithms]\ndefault_properties = fips=yes\n[btx_fips]\nmodule = "<<module<<"\nactivate = 1\n";
    for(const auto& k:fixed_one) if(k!="activate") out<<k<<" = 1\n";
    out<<"module-mac = "<<values.at("module-mac")<<'\n';
    return out.str();
}
void require_provider(const OSSL_PROVIDER* provider, Mode mode) {
    const char* name=provider?OSSL_PROVIDER_get0_name(provider):nullptr;
    if(!name||std::string_view(name)!=(mode==Mode::Approved?"fips":"default"))
        error(ErrorCode::UnapprovedOperation,"operation fetched from an unexpected provider");
}
template<class Get>
void indicator(Mode mode,const OSSL_PARAM* gettable,Get&& get) {
    if(mode!=Mode::Approved)return;
    if(!gettable||!OSSL_PARAM_locate_const(gettable,OSSL_ALG_PARAM_FIPS_APPROVED_INDICATOR))
        error(ErrorCode::UnapprovedOperation,"approved service indicator is unavailable");
    int approved=-1;
    OSSL_PARAM p[]={OSSL_PARAM_construct_int(OSSL_ALG_PARAM_FIPS_APPROVED_INDICATOR,&approved),OSSL_PARAM_construct_end()};
    if(get(p)!=1||approved!=1)error(ErrorCode::UnapprovedOperation,"cryptographic operation was not approved");
}
void pkey_indicator(Mode mode,EVP_PKEY_CTX* ctx) { indicator(mode,EVP_PKEY_CTX_gettable_params(ctx),[&](OSSL_PARAM*p){return EVP_PKEY_CTX_get_params(ctx,p);}); }
void cipher_indicator(Mode mode,EVP_CIPHER_CTX* ctx) {indicator(mode,EVP_CIPHER_CTX_gettable_params(ctx),[&](OSSL_PARAM*p){return EVP_CIPHER_CTX_get_params(ctx,p);});}
void validate_algorithm(EVP_PKEY* key,Algorithm algorithm,Mode mode) {
    if(!key||EVP_PKEY_is_a(key,algorithm_name(algorithm))!=1)error(ErrorCode::KeyMismatch,"key algorithm does not match declared algorithm");
    require_provider(EVP_PKEY_get0_provider(key),mode);
}
std::size_t expected_kem_ciphertext(Algorithm a) {return a==Algorithm::MlKem768?1088:1568;}
}
namespace detail {
struct ProviderState {
    Config config;
    ProviderEvidence evidence;
    OSSL_LIB_CTX* ctx{nullptr};
    OSSL_PROVIDER* provider{nullptr};
    OSSL_PROVIDER* base{nullptr};
    std::atomic<bool> failed{false};
    std::mutex selftest_mutex;
    ~ProviderState() {
        if(provider)OSSL_PROVIDER_unload(provider);
        if(base)OSSL_PROVIDER_unload(base);
        if(ctx)OSSL_LIB_CTX_free(ctx);
    }
};
}
namespace {
int selftest_callback(const OSSL_PARAM params[],void* opaque) {
    auto* state=static_cast<detail::ProviderState*>(opaque);
    const OSSL_PARAM* p=OSSL_PARAM_locate_const(params,OSSL_PROV_PARAM_SELF_TEST_PHASE);
    const char* phase=nullptr;
    if(p&&OSSL_PARAM_get_utf8_string_ptr(p,&phase)==1&&phase&&std::string_view(phase)==OSSL_SELF_TEST_PHASE_FAIL)
        state->failed.store(true,std::memory_order_release);
    return 1;
}
}
const char* algorithm_name(Algorithm algorithm) {
    switch(algorithm) {
    case Algorithm::MlDsa44:return "ML-DSA-44";case Algorithm::MlDsa87:return "ML-DSA-87";
    case Algorithm::SlhDsaShake128s:return "SLH-DSA-SHAKE-128s";
    case Algorithm::MlKem768:return "ML-KEM-768";case Algorithm::MlKem1024:return "ML-KEM-1024";
    }
    error(ErrorCode::UnsupportedAlgorithm,"algorithm not in CryptoCore allowlist");
}
Algorithm algorithm_from_name(const std::string& name) {
    for(auto a:{Algorithm::MlDsa44,Algorithm::MlDsa87,Algorithm::SlhDsaShake128s,Algorithm::MlKem768,Algorithm::MlKem1024})
        if(name==algorithm_name(a))return a;
    error(ErrorCode::UnsupportedAlgorithm,"algorithm not in CryptoCore allowlist");
}
const char* digest_name(Digest d) {
    switch(d){case Digest::Sha256:return "SHA256";case Digest::Sha384:return "SHA384";case Digest::Sha512:return "SHA512";}
    error(ErrorCode::UnsupportedAlgorithm,"digest not in CryptoCore allowlist");
}
Config Config::public_test(){Config c;c.mode=Mode::PublicTest;return c;}
Key::Key(std::shared_ptr<detail::ProviderState> state,EVP_PKEY* key,Algorithm a,KeyOrigin origin,bool priv):state_(std::move(state)),key_(key),algorithm_(a),origin_(origin),has_private_(priv){}
Key::~Key(){destroy();}
Key::Key(Key&& k) noexcept:state_(std::move(k.state_)),key_(std::exchange(k.key_,nullptr)),algorithm_(k.algorithm_),origin_(k.origin_),has_private_(std::exchange(k.has_private_,false)){}
Key& Key::operator=(Key&& k) noexcept {if(this!=&k){destroy();state_=std::move(k.state_);key_=std::exchange(k.key_,nullptr);algorithm_=k.algorithm_;origin_=k.origin_;has_private_=std::exchange(k.has_private_,false);}return *this;}
void Key::destroy() noexcept {if(key_)EVP_PKEY_free(key_);key_=nullptr;has_private_=false;state_.reset();}
Provider::Provider(const Config& config):state_(std::make_shared<detail::ProviderState>()) {
    if(config.max_operation_bytes==0||config.max_operation_bytes>static_cast<std::size_t>(INT_MAX)-64)error(ErrorCode::Configuration,"invalid operation byte limit");
    state_->config=config;state_->evidence.mode=config.mode;state_->evidence.library_version=OpenSSL_version(OPENSSL_VERSION);
    state_->evidence.operating_environment=operating_environment();
    state_->ctx=OSSL_LIB_CTX_new();if(!state_->ctx)error(ErrorCode::CryptoFailure,"library context allocation");
    OSSL_SELF_TEST_set_callback(state_->ctx,selftest_callback,state_.get());
    if(config.mode==Mode::Approved) {
        require_hex64(config.expected_module_sha256);require_hex64(config.expected_config_sha256);
        if(config.module_file.empty()||!std::all_of(config.module_file.begin(),config.module_file.end(),[](unsigned char c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='/'||c=='_'||c=='-'||c=='.';}))
            error(ErrorCode::UnsafePath,"module path contains configuration syntax or unsupported characters");
        if(config.expected_provider_version!="3.5.9")error(ErrorCode::Configuration,"this release qualifies only provider version 3.5.9");
        if(config.expected_operating_environment.empty()||config.expected_operating_environment!=state_->evidence.operating_environment||config.deployment_qualification_id.empty())
            error(ErrorCode::UnqualifiedEnvironment,"deployment environment binding required and must match");
        auto module=read_trusted_file(config.module_file,256*1024*1024);
        auto integrity=read_trusted_file(config.integrity_config_file,64*1024);
        state_->evidence.module_sha256=bootstrap_sha256(module);
        state_->evidence.config_sha256=bootstrap_sha256(integrity);
        if(state_->evidence.module_sha256!=config.expected_module_sha256||state_->evidence.config_sha256!=config.expected_config_sha256)
            error(ErrorCode::Integrity,"module or integrity configuration digest mismatch");
        std::string assembled=controlled_config(integrity,config.module_file);
        Ptr<BIO,BIO_free> bio(BIO_new_mem_buf(assembled.data(),static_cast<int>(assembled.size())),BIO_free);
        Ptr<CONF,NCONF_free> conf(NCONF_new_ex(state_->ctx,nullptr),NCONF_free);
        if(!bio||!conf)error(ErrorCode::CryptoFailure,"configuration allocation");
        long line=0;
        ok(NCONF_load_bio(conf.get(),bio.get(),&line),"controlled configuration parse");
        ok(CONF_modules_load(conf.get(),nullptr,0),"controlled provider configuration load");
        state_->provider=OSSL_PROVIDER_load(state_->ctx,"fips");
        state_->base=OSSL_PROVIDER_load(state_->ctx,"base");
        if(!state_->provider||!state_->base)error(ErrorCode::ProviderUnavailable,"required FIPS provider unavailable");
        ok(EVP_set_default_properties(state_->ctx,"fips=yes"),"approved property selection");
        if(EVP_default_properties_is_fips_enabled(state_->ctx)!=1)error(ErrorCode::UnapprovedOperation,"approved properties not active");
        // Also protect libssl and other callers bound to this context: a provider
        // report of any nonapproved internal service becomes an operation error.
        OSSL_INDICATOR_set_callback(state_->ctx,[](const char*,const char*,const OSSL_PARAM*) -> int { return selftest_scope ? 1 : 0; });
        state_->evidence.approved_property_selection=true;
        state_->evidence.deployment_qualification_id=config.deployment_qualification_id;
    } else {
        state_->provider=OSSL_PROVIDER_load(state_->ctx,"default");
        if(!state_->provider)error(ErrorCode::ProviderUnavailable,"public test provider unavailable");
        ok(EVP_set_default_properties(state_->ctx,"provider=default"),"public test property selection");
    }
    require_provider(state_->provider,config.mode);
    state_->evidence.provider_name=OSSL_PROVIDER_get0_name(state_->provider);
    char* version=nullptr;
    OSSL_PARAM params[]={OSSL_PARAM_construct_utf8_ptr(OSSL_PROV_PARAM_VERSION,&version,0),OSSL_PARAM_construct_end()};
    ok(OSSL_PROVIDER_get_params(state_->provider,params),"provider identity read");
    if(!version)error(ErrorCode::ProviderUnavailable,"provider version unavailable");
    state_->evidence.provider_version=version;
    if(config.mode==Mode::Approved&&state_->evidence.provider_version!=config.expected_provider_version)error(ErrorCode::Integrity,"provider version mismatch");
    self_test();
    state_->evidence.initialization_self_tests_passed=config.mode==Mode::Approved;
}
Provider::~Provider()=default;
Provider::Provider(Provider&&) noexcept=default;
Provider& Provider::operator=(Provider&&) noexcept=default;
OSSL_LIB_CTX* Provider::libctx() const noexcept{return state_?state_->ctx:nullptr;}
const char* Provider::properties()const noexcept{return mode()==Mode::Approved?"fips=yes":"provider=default";}
Mode Provider::mode()const noexcept{return state_?state_->config.mode:Mode::PublicTest;}
const ProviderEvidence& Provider::evidence()const noexcept{static const ProviderEvidence empty{};return state_?state_->evidence:empty;}
bool Provider::healthy()const noexcept {
    if(!state_||state_->failed.load(std::memory_order_acquire)||!state_->provider)return false;
    unsigned status=0;OSSL_PARAM p[]={OSSL_PARAM_construct_uint(OSSL_PROV_PARAM_STATUS,&status),OSSL_PARAM_construct_end()};
    if(OSSL_PROVIDER_get_params(state_->provider,p)!=1||status!=1){state_->failed.store(true,std::memory_order_release);return false;}
    return true;
}
void Provider::require_healthy()const{if(!healthy())error(ErrorCode::SelfTestFailure,"cryptographic provider unavailable after failure");}
void Provider::self_test()const {
    if(!state_||state_->failed.load())error(ErrorCode::SelfTestFailure,"provider failure is latched");
    std::lock_guard<std::mutex> lock(state_->selftest_mutex);
    SelfTestScope scope;
    if(OSSL_PROVIDER_self_test(state_->provider)!=1){state_->failed.store(true);error(ErrorCode::SelfTestFailure,"provider self-test failed");}
    require_healthy();
}
void Provider::fail_closed()const noexcept{if(state_)state_->failed.store(true,std::memory_order_release);}
std::string Provider::operating_environment(){
#ifdef _WIN32
    return "Windows|UNQUALIFIED_ACL_LOADER";
#else
    struct utsname u{};if(uname(&u)!=0)error(ErrorCode::UnqualifiedEnvironment,"operating environment unavailable");
    return std::string(u.sysname)+"|"+u.release+"|"+u.machine;
#endif
}
void Provider::check_size(std::size_t size)const{if(!state_||size>state_->config.max_operation_bytes)error(ErrorCode::LimitExceeded,"operation exceeds configured size limit");}
void Provider::check_key(const Key& key,bool private_required)const {
    require_healthy();
    if(!key.key_||key.state_.get()!=state_.get()||(private_required&&!key.has_private_))error(ErrorCode::KeyMismatch,"key is not usable by this context");
    if(private_required&&mode()==Mode::Approved&&key.origin_==KeyOrigin::ImportedUnqualified)error(ErrorCode::UnapprovedOperation,"unqualified imported private key cannot sign or decapsulate in approved mode");
    validate_algorithm(key.key_,key.algorithm_,mode());
}
std::vector<Capability> Provider::capabilities()const {
    require_healthy();std::vector<Capability> out;
    for(auto a:{Algorithm::MlDsa44,Algorithm::MlDsa87,Algorithm::SlhDsaShake128s,Algorithm::MlKem768,Algorithm::MlKem1024}){
        PKeyCtx ctx(EVP_PKEY_CTX_new_from_name(libctx(),algorithm_name(a),properties()),EVP_PKEY_CTX_free);
        out.push_back({algorithm_name(a),static_cast<bool>(ctx),mode()==Mode::Approved&&static_cast<bool>(ctx)});ERR_clear_error();
    }
    for(const char* n:{"AES-256-GCM","AES-256-WRAP-PAD"}){Cipher c(EVP_CIPHER_fetch(libctx(),n,properties()),EVP_CIPHER_free);out.push_back({n,static_cast<bool>(c),mode()==Mode::Approved&&static_cast<bool>(c)});ERR_clear_error();}
    for(const char* n:{"SHA256","SHA384","SHA512"}){Md d(EVP_MD_fetch(libctx(),n,properties()),EVP_MD_free);out.push_back({n,static_cast<bool>(d),mode()==Mode::Approved&&static_cast<bool>(d)});ERR_clear_error();}
    return out;
}
Secret Provider::random(std::size_t size)const {
    require_healthy();check_size(size);Secret output(size);
    if(!size)return output;
    if(RAND_priv_bytes_ex(libctx(),output.data(),size,256)!=1){fail_closed();error(ErrorCode::CryptoFailure,"approved random generation failed");}
    auto* rand=RAND_get0_private(libctx());
    if(!rand)error(ErrorCode::CryptoFailure,"random context unavailable");
    require_provider(EVP_RAND_get0_provider(EVP_RAND_CTX_get0_rand(rand)),mode());
    indicator(mode(),EVP_RAND_CTX_gettable_params(rand),[&](OSSL_PARAM*p){return EVP_RAND_CTX_get_params(rand,p);});
    require_healthy();return output;
}
Key Provider::generate_key(Algorithm a)const {
    require_healthy();PKeyCtx ctx(EVP_PKEY_CTX_new_from_name(libctx(),algorithm_name(a),properties()),EVP_PKEY_CTX_free);
    if(!ctx)error(ErrorCode::ProviderUnavailable,"key generation algorithm unavailable");
    ok(EVP_PKEY_keygen_init(ctx.get()),"key generation init");
    EVP_PKEY* raw=nullptr;ok(EVP_PKEY_generate(ctx.get(),&raw),"key generation");
    Key key(state_,raw,a,KeyOrigin::Generated,true);validate_algorithm(raw,a,mode());
    pkey_indicator(mode(),ctx.get());require_healthy();
    return key;
}
Key Provider::import_public_der(Algorithm a,ByteView der)const {
    require_healthy();check_size(der.size());if(der.empty())error(ErrorCode::InvalidArgument,"empty public key");
    const auto* p=der.data();EVP_PKEY* raw=d2i_PUBKEY_ex(nullptr,&p,static_cast<long>(der.size()),libctx(),properties());
    Key key(state_,raw,a,KeyOrigin::ImportedUnqualified,false);
    if(!raw||p!=der.data()+der.size())error(ErrorCode::InvalidArgument,"invalid or trailing public key DER");
    validate_algorithm(raw,a,mode());
    PKeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(libctx(),raw,properties()),EVP_PKEY_CTX_free);
    if(!ctx||EVP_PKEY_public_check(ctx.get())!=1)error(ErrorCode::InvalidArgument,"public key validation failed");
    return key;
}
Key Provider::import_private_der(Algorithm a,ByteView der,KeyOrigin origin)const {
    require_healthy();check_size(der.size());if(der.empty()||origin==KeyOrigin::Generated)error(ErrorCode::InvalidArgument,"invalid imported key origin");
    EVP_PKEY* raw=nullptr;const auto* p=der.data();std::size_t left=der.size();
    Ptr<OSSL_DECODER_CTX,OSSL_DECODER_CTX_free> decoder(OSSL_DECODER_CTX_new_for_pkey(&raw,"DER",nullptr,algorithm_name(a),EVP_PKEY_KEYPAIR,libctx(),properties()),OSSL_DECODER_CTX_free);
    if(!decoder)error(ErrorCode::ProviderUnavailable,"private key decoder unavailable");
    // Imports accept an already decrypted, authenticated export. Never let a
    // malformed/encrypted RPC payload invoke an interactive OpenSSL UI prompt.
    ok(OSSL_DECODER_CTX_set_passphrase_cb(decoder.get(),
        [](char*,std::size_t,std::size_t*,const OSSL_PARAM*,void*) -> int { return 0; },nullptr),
        "private key decoder noninteractive policy");
    int result=OSSL_DECODER_from_data(decoder.get(),&p,&left);
    Key key(state_,raw,a,origin,true);
    if(result!=1||left!=0)error(ErrorCode::InvalidArgument,"invalid or trailing private key DER");
    validate_algorithm(raw,a,mode());
    PKeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(libctx(),raw,properties()),EVP_PKEY_CTX_free);
    if(!ctx||EVP_PKEY_pairwise_check(ctx.get())!=1)error(ErrorCode::InvalidArgument,"private key pairwise validation failed");
    return key;
}
Key Provider::import_public_raw(Algorithm a,ByteView raw_bytes)const {
    require_healthy();check_size(raw_bytes.size());
    EVP_PKEY* raw=EVP_PKEY_new_raw_public_key_ex(libctx(),algorithm_name(a),properties(),raw_bytes.data(),raw_bytes.size());
    Key key(state_,raw,a,KeyOrigin::ImportedUnqualified,false);validate_algorithm(raw,a,mode());
    PKeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(libctx(),raw,properties()),EVP_PKEY_CTX_free);
    if(!ctx||EVP_PKEY_public_check(ctx.get())!=1)error(ErrorCode::InvalidArgument,"raw public key validation failed");
    return key;
}
Key Provider::import_private_raw(Algorithm a,ByteView bytes,KeyOrigin origin)const {
    require_healthy();check_size(bytes.size());if(origin==KeyOrigin::Generated)error(ErrorCode::InvalidArgument,"import cannot claim generated origin");
    EVP_PKEY* raw=EVP_PKEY_new_raw_private_key_ex(libctx(),algorithm_name(a),properties(),bytes.data(),bytes.size());
    Key key(state_,raw,a,origin,true);validate_algorithm(raw,a,mode());
    PKeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(libctx(),raw,properties()),EVP_PKEY_CTX_free);
    if(!ctx||EVP_PKEY_pairwise_check(ctx.get())!=1)error(ErrorCode::InvalidArgument,"raw private key pairwise validation failed");
    return key;
}
Bytes Provider::export_public_der(const Key& key)const {
    check_key(key,false);int n=i2d_PUBKEY(key.key_,nullptr);if(n<=0)error(ErrorCode::CryptoFailure,"public key DER size");check_size(n);
    Bytes out(n);auto* p=out.data();if(i2d_PUBKEY(key.key_,&p)!=n)error(ErrorCode::CryptoFailure,"public key DER export");return out;
}
Secret Provider::export_private_der(const Key& key)const {
    // Encoding an imported key does not qualify its origin. Allow normalization
    // for authenticated migration/fingerprinting; sign/decapsulate still call
    // check_key(...,true), which rejects unqualified origins in approved mode.
    check_key(key,false);
    if(!key.has_private_)error(ErrorCode::KeyMismatch,"private export requires a private key");
    Ptr<OSSL_ENCODER_CTX,OSSL_ENCODER_CTX_free> encoder(OSSL_ENCODER_CTX_new_for_pkey(key.key_,EVP_PKEY_KEYPAIR,"DER","PrivateKeyInfo",properties()),OSSL_ENCODER_CTX_free);
    if(!encoder)error(ErrorCode::ProviderUnavailable,"private key encoder unavailable");
    unsigned char* output=nullptr;std::size_t size=0;
    if(OSSL_ENCODER_to_data(encoder.get(),&output,&size)!=1)error(ErrorCode::CryptoFailure,"private key encoding failed");
    struct Cleanup{unsigned char* p;std::size_t n;~Cleanup(){OPENSSL_clear_free(p,n);}}cleanup{output,size};
    check_size(size);return Secret(ByteView(output,size));
}
Bytes Provider::export_public_raw(const Key& key)const {
    check_key(key,false);std::size_t n=0;ok(EVP_PKEY_get_raw_public_key(key.key_,nullptr,&n),"raw public key size");check_size(n);Bytes out(n);
    ok(EVP_PKEY_get_raw_public_key(key.key_,out.data(),&n),"raw public key export");out.resize(n);return out;
}
Secret Provider::export_private_raw(const Key& key)const {
    check_key(key,false);
    if(!key.has_private_)error(ErrorCode::KeyMismatch,"private export requires a private key");
    std::size_t n=0;ok(EVP_PKEY_get_raw_private_key(key.key_,nullptr,&n),"raw private key size");check_size(n);Secret out(n);
    ok(EVP_PKEY_get_raw_private_key(key.key_,out.data(),&n),"raw private key export");out.resize(n);return out;
}
Bytes Provider::sign(const Key& key,ByteView message,ByteView context)const {
    check_key(key,true);check_size(message.size());if(!is_signature(key.algorithm_))error(ErrorCode::UnsupportedAlgorithm,"KEM key cannot sign");
    if(context.size()>255)error(ErrorCode::InvalidArgument,"signature context exceeds 255 bytes");
    Signature algorithm(EVP_SIGNATURE_fetch(libctx(),algorithm_name(key.algorithm_),properties()),EVP_SIGNATURE_free);
    PKeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(libctx(),key.key_,properties()),EVP_PKEY_CTX_free);
    if(!algorithm||!ctx)error(ErrorCode::ProviderUnavailable,"signature implementation unavailable");
    require_provider(EVP_SIGNATURE_get0_provider(algorithm.get()),mode());
    OSSL_PARAM params[]={OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,param_data(context),context.size()),OSSL_PARAM_construct_end()};
    ok(EVP_PKEY_sign_message_init(ctx.get(),algorithm.get(),params),"signature init");
    std::size_t n=0;ok(EVP_PKEY_sign(ctx.get(),nullptr,&n,message.data(),message.size()),"signature size");check_size(n);Bytes signature(n);
    ok(EVP_PKEY_sign(ctx.get(),signature.data(),&n,message.data(),message.size()),"signature generation");signature.resize(n);
    pkey_indicator(mode(),ctx.get());require_healthy();return signature;
}
bool Provider::verify(const Key& key,ByteView message,ByteView signature,ByteView context)const {
    check_key(key,false);check_size(message.size());check_size(signature.size());if(!is_signature(key.algorithm_))error(ErrorCode::UnsupportedAlgorithm,"KEM key cannot verify a signature");
    if(context.size()>255)error(ErrorCode::InvalidArgument,"signature context exceeds 255 bytes");
    Signature algorithm(EVP_SIGNATURE_fetch(libctx(),algorithm_name(key.algorithm_),properties()),EVP_SIGNATURE_free);
    PKeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(libctx(),key.key_,properties()),EVP_PKEY_CTX_free);
    if(!algorithm||!ctx)error(ErrorCode::ProviderUnavailable,"verification implementation unavailable");
    require_provider(EVP_SIGNATURE_get0_provider(algorithm.get()),mode());
    OSSL_PARAM params[]={OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,param_data(context),context.size()),OSSL_PARAM_construct_end()};
    ok(EVP_PKEY_verify_message_init(ctx.get(),algorithm.get(),params),"verification init");
    int result=EVP_PKEY_verify(ctx.get(),signature.data(),signature.size(),message.data(),message.size());
    if(result<0)error(ErrorCode::CryptoFailure,"signature verification operation failed");
    pkey_indicator(mode(),ctx.get());require_healthy();ERR_clear_error();return result==1;
}
Encapsulation Provider::encapsulate(const Key& key)const {
    check_key(key,false);if(is_signature(key.algorithm_))error(ErrorCode::UnsupportedAlgorithm,"signature key cannot encapsulate");
    PKeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(libctx(),key.key_,properties()),EVP_PKEY_CTX_free);if(!ctx)error(ErrorCode::ProviderUnavailable,"KEM unavailable");
    ok(EVP_PKEY_encapsulate_init(ctx.get(),nullptr),"encapsulation init");
    std::size_t clen=0,slen=0;ok(EVP_PKEY_encapsulate(ctx.get(),nullptr,&clen,nullptr,&slen),"encapsulation sizes");
    if(clen!=expected_kem_ciphertext(key.algorithm_)||slen!=32)error(ErrorCode::CryptoFailure,"unexpected KEM output sizes");
    Encapsulation out{Bytes(clen),Secret(slen)};
    ok(EVP_PKEY_encapsulate(ctx.get(),out.ciphertext.data(),&clen,out.shared_secret.data(),&slen),"encapsulation");
    if(clen!=out.ciphertext.size()||slen!=out.shared_secret.size())error(ErrorCode::CryptoFailure,"KEM output size changed");
    pkey_indicator(mode(),ctx.get());require_healthy();return out;
}
Secret Provider::decapsulate(const Key& key,ByteView ciphertext)const {
    check_key(key,true);if(is_signature(key.algorithm_))error(ErrorCode::UnsupportedAlgorithm,"signature key cannot decapsulate");
    if(ciphertext.size()!=expected_kem_ciphertext(key.algorithm_))error(ErrorCode::InvalidArgument,"invalid KEM ciphertext size");
    PKeyCtx ctx(EVP_PKEY_CTX_new_from_pkey(libctx(),key.key_,properties()),EVP_PKEY_CTX_free);if(!ctx)error(ErrorCode::ProviderUnavailable,"KEM unavailable");
    ok(EVP_PKEY_decapsulate_init(ctx.get(),nullptr),"decapsulation init");
    std::size_t n=32;Secret out(n);ok(EVP_PKEY_decapsulate(ctx.get(),out.data(),&n,ciphertext.data(),ciphertext.size()),"decapsulation");
    if(n!=32)error(ErrorCode::CryptoFailure,"invalid KEM shared secret size");
    pkey_indicator(mode(),ctx.get());require_healthy();return out;
}
Bytes Provider::hash(Digest digest,ByteView input)const {
    require_healthy();check_size(input.size());Md md(EVP_MD_fetch(libctx(),digest_name(digest),properties()),EVP_MD_free);MdCtx ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    if(!md||!ctx)error(ErrorCode::ProviderUnavailable,"digest unavailable");
    require_provider(EVP_MD_get0_provider(md.get()),mode());
    Bytes out(EVP_MD_get_size(md.get()));unsigned n=0;
    ok(EVP_DigestInit_ex2(ctx.get(),md.get(),nullptr),"digest init");ok(EVP_DigestUpdate(ctx.get(),input.data(),input.size()),"digest update");ok(EVP_DigestFinal_ex(ctx.get(),out.data(),&n),"digest final");
    indicator(mode(),EVP_MD_CTX_gettable_params(ctx.get()),[&](OSSL_PARAM*p){return EVP_MD_CTX_get_params(ctx.get(),p);});
    out.resize(n);require_healthy();return out;
}
Bytes Provider::hash_stream(Digest digest,const std::function<std::size_t(std::span<std::uint8_t>)>& reader,std::uint64_t maximum_bytes)const {
    require_healthy();
    if(!reader||maximum_bytes==0||maximum_bytes>(1ull<<40))error(ErrorCode::InvalidArgument,"stream digest bounds");
    Md md(EVP_MD_fetch(libctx(),digest_name(digest),properties()),EVP_MD_free);
    MdCtx ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    if(!md||!ctx)error(ErrorCode::ProviderUnavailable,"stream digest unavailable");
    require_provider(EVP_MD_get0_provider(md.get()),mode());
    ok(EVP_DigestInit_ex2(ctx.get(),md.get(),nullptr),"stream digest init");
    std::array<std::uint8_t,65536> buffer{};std::uint64_t total=0;
    for(;;){const auto n=reader(buffer);if(n>buffer.size()||n>maximum_bytes-total)error(ErrorCode::LimitExceeded,"stream digest limit");
        if(n==0)break;total+=n;ok(EVP_DigestUpdate(ctx.get(),buffer.data(),n),"stream digest update");}
    Bytes out(EVP_MD_get_size(md.get()));unsigned int n=0;
    ok(EVP_DigestFinal_ex(ctx.get(),out.data(),&n),"stream digest final");
    indicator(mode(),EVP_MD_CTX_gettable_params(ctx.get()),[&](OSSL_PARAM* params){return EVP_MD_CTX_get_params(ctx.get(),params);});
    out.resize(n);require_healthy();return out;
}
Bytes Provider::hmac(Digest digest,ByteView key,ByteView input)const {
    require_healthy();check_size(input.size());check_size(key.size());if(key.size()<14)error(ErrorCode::InvalidArgument,"HMAC key must have at least 112 bits");
    Mac mac(EVP_MAC_fetch(libctx(),"HMAC",properties()),EVP_MAC_free);if(!mac)error(ErrorCode::ProviderUnavailable,"HMAC unavailable");
    require_provider(EVP_MAC_get0_provider(mac.get()),mode());
    MacCtx ctx(EVP_MAC_CTX_new(mac.get()),EVP_MAC_CTX_free);if(!ctx)error(ErrorCode::CryptoFailure,"HMAC allocation");
    OSSL_PARAM p[]={OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,const_cast<char*>(digest_name(digest)),0),OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_PROPERTIES,const_cast<char*>(properties()),0),OSSL_PARAM_construct_end()};
    ok(EVP_MAC_init(ctx.get(),key.data(),key.size(),p),"HMAC init");ok(EVP_MAC_update(ctx.get(),input.data(),input.size()),"HMAC update");
    Bytes out(EVP_MAC_CTX_get_mac_size(ctx.get()));std::size_t n=0;ok(EVP_MAC_final(ctx.get(),out.data(),&n,out.size()),"HMAC final");
    indicator(mode(),EVP_MAC_CTX_gettable_params(ctx.get()),[&](OSSL_PARAM*p2){return EVP_MAC_CTX_get_params(ctx.get(),p2);});out.resize(n);require_healthy();return out;
}
Secret Provider::hkdf(Digest digest,ByteView ikm,ByteView salt,ByteView info,std::size_t length)const {
    require_healthy();check_size(ikm.size());check_size(salt.size());check_size(info.size());
    if(digest==Digest::Sha256)error(ErrorCode::UnsupportedAlgorithm,"HKDF profile requires SHA384 or SHA512");
    const std::size_t digest_size=digest==Digest::Sha384?48:64;
    if(ikm.size()<14||length==0||length>255*digest_size)error(ErrorCode::InvalidArgument,"HKDF length or input key strength invalid");
    Kdf kdf(EVP_KDF_fetch(libctx(),"HKDF",properties()),EVP_KDF_free);if(!kdf)error(ErrorCode::ProviderUnavailable,"HKDF unavailable");
    require_provider(EVP_KDF_get0_provider(kdf.get()),mode());
    KdfCtx ctx(EVP_KDF_CTX_new(kdf.get()),EVP_KDF_CTX_free);if(!ctx)error(ErrorCode::CryptoFailure,"HKDF allocation");
    int hkdf_mode=EVP_KDF_HKDF_MODE_EXTRACT_AND_EXPAND;
    OSSL_PARAM p[]={OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,const_cast<char*>(digest_name(digest)),0),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_PROPERTIES,const_cast<char*>(properties()),0),
        OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE,&hkdf_mode),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,param_data(ikm),ikm.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,param_data(salt),salt.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,param_data(info),info.size()),OSSL_PARAM_construct_end()};
    Secret out(length);ok(EVP_KDF_derive(ctx.get(),out.data(),out.size(),p),"HKDF derive");
    indicator(mode(),EVP_KDF_CTX_gettable_params(ctx.get()),[&](OSSL_PARAM*p2){return EVP_KDF_CTX_get_params(ctx.get(),p2);});require_healthy();return out;
}
Secret Provider::pbkdf2(ByteView password,ByteView salt,std::uint64_t iterations,std::size_t length)const {
    require_healthy();check_size(password.size());if(password.size()<14||salt.size()<16||salt.size()>1024||iterations<210000||iterations>10000000||length<14||length>64)
        error(ErrorCode::InvalidArgument,"PBKDF2 policy parameters invalid");
    Kdf kdf(EVP_KDF_fetch(libctx(),"PBKDF2",properties()),EVP_KDF_free);if(!kdf)error(ErrorCode::ProviderUnavailable,"PBKDF2 unavailable");
    require_provider(EVP_KDF_get0_provider(kdf.get()),mode());
    KdfCtx ctx(EVP_KDF_CTX_new(kdf.get()),EVP_KDF_CTX_free);if(!ctx)error(ErrorCode::CryptoFailure,"PBKDF2 allocation");
    int pkcs5=0;
    OSSL_PARAM p[]={OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,const_cast<char*>("SHA512"),0),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_PROPERTIES,const_cast<char*>(properties()),0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD,param_data(password),password.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,param_data(salt),salt.size()),
        OSSL_PARAM_construct_uint64(OSSL_KDF_PARAM_ITER,&iterations),OSSL_PARAM_construct_int(OSSL_KDF_PARAM_PKCS5,&pkcs5),OSSL_PARAM_construct_end()};
    Secret out(length);ok(EVP_KDF_derive(ctx.get(),out.data(),out.size(),p),"PBKDF2 derive");
    indicator(mode(),EVP_KDF_CTX_gettable_params(ctx.get()),[&](OSSL_PARAM*p2){return EVP_KDF_CTX_get_params(ctx.get(),p2);});require_healthy();return out;
}
AeadBox Provider::seal(ByteView key,ByteView plaintext,ByteView aad)const {
    require_healthy();check_size(plaintext.size());check_size(aad.size());if(key.size()!=32)error(ErrorCode::InvalidArgument,"AES256 requires 32 byte key");
    Cipher cipher(EVP_CIPHER_fetch(libctx(),"AES-256-GCM",properties()),EVP_CIPHER_free);CipherCtx ctx(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free);
    if(!cipher||!ctx)error(ErrorCode::ProviderUnavailable,"AES256GCM unavailable");
    require_provider(EVP_CIPHER_get0_provider(cipher.get()),mode());
    AeadBox out;out.ciphertext.resize(plaintext.size()+16);
    // IV intentionally NULL: cipher provider generates it internally.
    ok(EVP_EncryptInit_ex2(ctx.get(),cipher.get(),key.data(),nullptr,nullptr),"GCM encrypt init");
    int n=0,total=0;
    if(!aad.empty())ok(EVP_EncryptUpdate(ctx.get(),nullptr,&n,aad.data(),static_cast<int>(aad.size())),"GCM AAD");
    // A zero-length update also causes IV generation for an empty plaintext/AAD.
    ok(EVP_EncryptUpdate(ctx.get(),out.ciphertext.data(),&n,plaintext.data(),static_cast<int>(plaintext.size())),"GCM encrypt");total=n;
    ok(EVP_EncryptFinal_ex(ctx.get(),out.ciphertext.data()+total,&n),"GCM encrypt final");total+=n;
    ok(EVP_CIPHER_CTX_get_original_iv(ctx.get(),out.nonce.data(),out.nonce.size()),"GCM generated IV read");
    ok(EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_GET_TAG,out.tag.size(),out.tag.data()),"GCM tag read");
    unsigned generated=0;OSSL_PARAM p[]={OSSL_PARAM_construct_uint(OSSL_CIPHER_PARAM_AEAD_IV_GENERATED,&generated),OSSL_PARAM_construct_end()};
    if(EVP_CIPHER_CTX_get_params(ctx.get(),p)!=1||generated!=1)error(ErrorCode::UnapprovedOperation,"GCM provider did not generate IV internally");
    cipher_indicator(mode(),ctx.get());out.ciphertext.resize(total);require_healthy();return out;
}
Secret Provider::open(ByteView key,const AeadBox& box,ByteView aad)const {
    require_healthy();check_size(box.ciphertext.size());check_size(aad.size());if(key.size()!=32)error(ErrorCode::InvalidArgument,"AES256 requires 32 byte key");
    Cipher cipher(EVP_CIPHER_fetch(libctx(),"AES-256-GCM",properties()),EVP_CIPHER_free);CipherCtx ctx(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free);
    if(!cipher||!ctx)error(ErrorCode::ProviderUnavailable,"AES256GCM unavailable");
    require_provider(EVP_CIPHER_get0_provider(cipher.get()),mode());
    Secret out(box.ciphertext.size()+16);int n=0,total=0;
    ok(EVP_DecryptInit_ex2(ctx.get(),cipher.get(),key.data(),box.nonce.data(),nullptr),"GCM decrypt init");
    if(!aad.empty())ok(EVP_DecryptUpdate(ctx.get(),nullptr,&n,aad.data(),static_cast<int>(aad.size())),"GCM decrypt AAD");
    ok(EVP_DecryptUpdate(ctx.get(),out.data(),&n,box.ciphertext.data(),static_cast<int>(box.ciphertext.size())),"GCM decrypt");total=n;
    ok(EVP_CIPHER_CTX_ctrl(ctx.get(),EVP_CTRL_AEAD_SET_TAG,box.tag.size(),const_cast<std::uint8_t*>(box.tag.data())),"GCM expected tag");
    if(EVP_DecryptFinal_ex(ctx.get(),out.data()+total,&n)!=1)error(ErrorCode::AuthenticationFailed,"ciphertext authentication failed");
    total+=n;
    cipher_indicator(mode(),ctx.get());out.resize(total);require_healthy();return out;
}
Bytes Provider::wrap_key(ByteView kek,ByteView material)const {
    require_healthy();check_size(material.size());if(kek.size()!=32||material.empty()||material.size()>65536)error(ErrorCode::InvalidArgument,"invalid key wrapping input");
    Cipher cipher(EVP_CIPHER_fetch(libctx(),"AES-256-WRAP-PAD",properties()),EVP_CIPHER_free);CipherCtx ctx(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free);
    if(!cipher||!ctx)error(ErrorCode::ProviderUnavailable,"AES keywrap unavailable");
    require_provider(EVP_CIPHER_get0_provider(cipher.get()),mode());
    EVP_CIPHER_CTX_set_flags(ctx.get(),EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    ok(EVP_EncryptInit_ex2(ctx.get(),cipher.get(),kek.data(),nullptr,nullptr),"keywrap init");
    Bytes out(((material.size()+7)/8)*8+16);int n=0,last=0;
    ok(EVP_EncryptUpdate(ctx.get(),out.data(),&n,material.data(),material.size()),"keywrap");ok(EVP_EncryptFinal_ex(ctx.get(),out.data()+n,&last),"keywrap final");
    cipher_indicator(mode(),ctx.get());out.resize(n+last);require_healthy();return out;
}
Secret Provider::unwrap_key(ByteView kek,ByteView wrapped)const {
    require_healthy();check_size(wrapped.size());if(kek.size()!=32||wrapped.size()<16||wrapped.size()>65544||wrapped.size()%8!=0)error(ErrorCode::InvalidArgument,"invalid wrapped key input");
    Cipher cipher(EVP_CIPHER_fetch(libctx(),"AES-256-WRAP-PAD",properties()),EVP_CIPHER_free);CipherCtx ctx(EVP_CIPHER_CTX_new(),EVP_CIPHER_CTX_free);
    if(!cipher||!ctx)error(ErrorCode::ProviderUnavailable,"AES key unwrap unavailable");
    require_provider(EVP_CIPHER_get0_provider(cipher.get()),mode());
    EVP_CIPHER_CTX_set_flags(ctx.get(),EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    ok(EVP_DecryptInit_ex2(ctx.get(),cipher.get(),kek.data(),nullptr,nullptr),"key unwrap init");
    Secret out(wrapped.size());int n=0,last=0;
    if(EVP_DecryptUpdate(ctx.get(),out.data(),&n,wrapped.data(),wrapped.size())!=1||EVP_DecryptFinal_ex(ctx.get(),out.data()+n,&last)!=1)
        error(ErrorCode::AuthenticationFailed,"wrapped key authentication failed");
    cipher_indicator(mode(),ctx.get());out.resize(n+last);require_healthy();return out;
}
}
