// Copyright (c) 2026 The BTX developers. MIT license.
#include <btx/cryptocore/tls.hpp>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <algorithm>
#include <cerrno>
#include <climits>
#include <ctime>
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <fcntl.h>
#include <poll.h>
#endif

namespace btx::cryptocore {
namespace {
[[noreturn]] void reject(const char* what) { throw CryptoError(ErrorCode::AuthenticationFailed, what); }
bool token(const std::string& s) {
    return !s.empty() && s.size() <= 256 && std::all_of(s.begin(),s.end(),[](unsigned char c){return c>=33 && c<=126 && c!='|';});
}
std::string index(const Enrollment& e) { return e.organization+"|"+e.node+"|"+e.service+"|"+e.endpoint+"|"+e.application; }
void validate(const Enrollment& e) {
    if(!token(e.organization)||!token(e.node)||!token(e.service)||!token(e.endpoint)||!token(e.application)||
       e.spki_sha384.size()!=48 || !e.credential_version || !e.revocation_epoch || e.not_before<0 || e.not_after<=e.not_before)
        throw CryptoError(ErrorCode::InvalidArgument,"invalid enrollment");
}
std::string normalized(std::string s) {
    std::string out; for(unsigned char c:s) if(c!='-'&&c!='_') out.push_back(c>='A'&&c<='Z'?c+32:c); return out;
}
Bytes public_der(X509* cert) {
    EVP_PKEY* pk=X509_get0_pubkey(cert); if(!pk) reject("missing peer public key");
    int n=i2d_PUBKEY(pk,nullptr); if(n<=0||n>65536) reject("public key encoding");
    Bytes der(n); auto* p=der.data(); if(i2d_PUBKEY(pk,&p)!=n) reject("public key encoding"); return der;
}
bool only_pem_space(BIO* bio) {
    char* bytes=nullptr;const long n=BIO_get_mem_data(bio,&bytes);
    if(n<0)return false;
    if(n==0)return true;
    return std::all_of(bytes,bytes+n,[](unsigned char c){return c==' '||c=='\t'||c=='\r'||c=='\n';});
}
int no_password_prompt(char*,int,int,void*) { return 0; }
}
const char* profile_id(Profile p) {
    switch(p) {case Profile::Pq1:return "PUBLIC";case Profile::Pq1Approved:return "BTX-PQ1-FIPS-V1";case Profile::HighApproved:return "BTX-PQ1-HIGH-V1";}
    throw CryptoError(ErrorCode::InvalidArgument,"unknown profile");
}
void TrustStore::replace(const std::string& organization,std::uint64_t epoch,const std::vector<Enrollment>& values) {
    if(!token(organization)||!epoch||values.size()>4096) throw CryptoError(ErrorCode::InvalidArgument,"enrollment snapshot bounds");
    std::map<std::string,Enrollment> next;
    for(const auto& e:values) {validate(e);if(e.organization!=organization||e.revocation_epoch!=epoch||!next.emplace(index(e),e).second)
        throw CryptoError(ErrorCode::InvalidArgument,"inconsistent enrollment snapshot");}
    std::unique_lock lock(mutex_);
    auto old=epochs_.find(organization);if(old!=epochs_.end()&&epoch<=old->second) reject("enrollment epoch rollback");
    for(auto it=entries_.begin();it!=entries_.end();) if(it->second.organization==organization) it=entries_.erase(it);else ++it;
    entries_.insert(next.begin(),next.end());epochs_[organization]=epoch;
}
bool TrustStore::permits(const Enrollment& e,ByteView spki,std::int64_t now) const {
    std::shared_lock lock(mutex_);auto it=entries_.find(index(e));if(it==entries_.end()) return false;
    const auto& row=it->second;
    return !row.revoked && now>=row.not_before && now<row.not_after && row.credential_version==e.credential_version &&
           row.revocation_epoch==e.revocation_epoch && constant_time_equal(row.spki_sha384,spki) && constant_time_equal(e.spki_sha384,spki);
}
int TlsContext::select_alpn(SSL*,const unsigned char** out,unsigned char* outlen,const unsigned char* in,unsigned int len,void* arg) {
    auto* self=static_cast<TlsContext*>(arg);unsigned int pos=0;
    while(pos<len) {unsigned int n=in[pos++];if(!n||n>len-pos)return SSL_TLSEXT_ERR_ALERT_FATAL;
        if(n==self->alpn_.size()&&std::equal(in+pos,in+pos+n,self->alpn_.begin())) {*out=in+pos;*outlen=static_cast<unsigned char>(n);return SSL_TLSEXT_ERR_OK;} pos+=n;}
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}
TlsContext::TlsContext(std::shared_ptr<Provider> p,const TlsConfig& cfg):provider_(std::move(p)),profile_(cfg.profile),qualification_id_(cfg.tls_qualification_id),alpn_(profile_==Profile::HighApproved?"btx-pq1-high/1":"btx-pq1-private/1") {
    if(!provider_)throw CryptoError(ErrorCode::InvalidArgument,"provider required");
    (void)profile_id(profile_); // Reject invalid enum values before profile selection.
    constexpr std::size_t MAX_PEM=1024*1024;
    if(cfg.certificate_pem.empty()||cfg.certificate_pem.size()>MAX_PEM||
       cfg.private_key_pem.empty()||cfg.private_key_pem.size()>MAX_PEM||
       cfg.trust_roots_pem.empty()||cfg.trust_roots_pem.size()>MAX_PEM||
       cfg.tls_qualification_id.size()>256)
        throw CryptoError(ErrorCode::LimitExceeded,"TLS PEM or qualification identifier bounds");
    provider_->require_healthy();
    if(profile_!=Profile::Pq1 && (provider_->mode()!=Mode::Approved||qualification_id_.empty()))
        throw CryptoError(ErrorCode::UnqualifiedEnvironment,"approved TLS requires approved provider and deployment construction qualification");
    context_=SSL_CTX_new_ex(provider_->libctx(),provider_->properties(),TLS_method());
    if(!context_)throw CryptoError(ErrorCode::CryptoFailure,"isolated SSL context creation failed");
    try {
        const char* group=profile_==Profile::HighApproved?"MLKEM1024":"MLKEM768";
        const char* sig=profile_==Profile::HighApproved?"mldsa87":"mldsa44";
        if(SSL_CTX_set_min_proto_version(context_,TLS1_3_VERSION)!=1||SSL_CTX_set_max_proto_version(context_,TLS1_3_VERSION)!=1||
           SSL_CTX_set1_groups_list(context_,group)!=1||SSL_CTX_set1_sigalgs_list(context_,sig)!=1||
           SSL_CTX_set_ciphersuites(context_,"TLS_AES_256_GCM_SHA384")!=1) reject("required TLS profile unavailable");
        SSL_CTX_set_options(context_,SSL_OP_NO_TICKET|SSL_OP_NO_COMPRESSION|SSL_OP_NO_RENEGOTIATION);
        SSL_CTX_set_session_cache_mode(context_,SSL_SESS_CACHE_OFF);
        if(SSL_CTX_set_num_tickets(context_,0)!=1||SSL_CTX_set_max_early_data(context_,0)!=1) reject("TLS ticket policy");
        SSL_CTX_set_verify(context_,SSL_VERIFY_PEER|SSL_VERIFY_FAIL_IF_NO_PEER_CERT,nullptr);
        SSL_CTX_set_verify_depth(context_,4);
        SSL_CTX_set_alpn_select_cb(context_,select_alpn,this);
        std::string wire(1,static_cast<char>(alpn_.size()));wire+=alpn_;
        if(SSL_CTX_set_alpn_protos(context_,reinterpret_cast<const unsigned char*>(wire.data()),wire.size())!=0) reject("ALPN setup");
        BIO* cb=BIO_new_mem_buf(cfg.certificate_pem.data(),cfg.certificate_pem.size());
        X509* cert=X509_new_ex(provider_->libctx(),provider_->properties());
        if(!cb||!cert||!PEM_read_bio_X509(cb,&cert,nullptr,nullptr)) {BIO_free(cb);X509_free(cert);reject("certificate PEM");}
        BIO* kb=BIO_new_mem_buf(cfg.private_key_pem.data(),cfg.private_key_pem.size());
        EVP_PKEY* key=kb?PEM_read_bio_PrivateKey_ex(kb,nullptr,no_password_prompt,nullptr,provider_->libctx(),provider_->properties()):nullptr;
        const bool key_tail_ok=kb&&only_pem_space(kb);
        BIO_free(kb);
        const char* algo=profile_==Profile::HighApproved?"ML-DSA-87":"ML-DSA-44";
        bool ok=key&&key_tail_ok&&EVP_PKEY_is_a(key,algo)&&X509_get0_pubkey(cert)&&EVP_PKEY_is_a(X509_get0_pubkey(cert),algo)&&
                SSL_CTX_use_certificate(context_,cert)==1&&SSL_CTX_use_PrivateKey(context_,key)==1&&SSL_CTX_check_private_key(context_)==1;
        EVP_PKEY_free(key);X509_free(cert);if(!ok){BIO_free(cb);reject("certificate/key not permitted for profile");}
        int chain_count=0;
        while(!only_pem_space(cb)) {
            X509* intermediate=X509_new_ex(provider_->libctx(),provider_->properties());
            if(!intermediate||!PEM_read_bio_X509(cb,&intermediate,nullptr,nullptr)) {
                X509_free(intermediate);BIO_free(cb);reject("invalid intermediate certificate PEM");
            }
            const bool valid=X509_get0_pubkey(intermediate)&&EVP_PKEY_is_a(X509_get0_pubkey(intermediate),algo)&&
                             X509_check_ca(intermediate)>0&&++chain_count<=3&&SSL_CTX_add1_chain_cert(context_,intermediate)==1;
            X509_free(intermediate);if(!valid){BIO_free(cb);reject("unqualified intermediate certificate");}
        }
        BIO_free(cb);
        BIO* roots=BIO_new_mem_buf(cfg.trust_roots_pem.data(),cfg.trust_roots_pem.size());
        if(!roots)reject("root certificates required");
        int count=0;
        while(!only_pem_space(roots)) {
            X509* ca=X509_new_ex(provider_->libctx(),provider_->properties());
            if(!ca||!PEM_read_bio_X509(roots,&ca,nullptr,nullptr)){X509_free(ca);BIO_free(roots);reject("invalid root certificate PEM");}
            bool good=X509_get0_pubkey(ca)&&EVP_PKEY_is_a(X509_get0_pubkey(ca),algo)&&X509_check_ca(ca)>0&&X509_STORE_add_cert(SSL_CTX_get_cert_store(context_),ca)==1;
            X509_free(ca);if(!good){BIO_free(roots);reject("unqualified root certificate");}++count;
            if(count>16){BIO_free(roots);reject("too many roots");}
        }
        BIO_free(roots);if(!count)reject("enrolled PQ root required");ERR_clear_error();
    } catch(...) {SSL_CTX_free(context_);context_=nullptr;throw;}
}
TlsContext::~TlsContext(){SSL_CTX_free(context_);}
bool TlsContext::negotiated_profile(SSL* ssl,Profile p) {
    if(!ssl||!SSL_is_init_finished(ssl)||SSL_version(ssl)!=TLS1_3_VERSION||SSL_session_reused(ssl)||SSL_get_early_data_status(ssl)==SSL_EARLY_DATA_ACCEPTED)return false;
    const char* group=SSL_get0_group_name(ssl);const SSL_CIPHER* cipher=SSL_get_current_cipher(ssl);const char* sig=nullptr;SSL_get0_peer_signature_name(ssl,&sig);
    if(!group||!cipher||!sig||normalized(group)!=(p==Profile::HighApproved?"mlkem1024":"mlkem768")||
       std::string(SSL_CIPHER_get_name(cipher))!="TLS_AES_256_GCM_SHA384"||normalized(sig)!=(p==Profile::HighApproved?"mldsa87":"mldsa44"))return false;
    const unsigned char* alpn=nullptr;unsigned int len=0;SSL_get0_alpn_selected(ssl,&alpn,&len);
    const std::string expected=p==Profile::HighApproved?"btx-pq1-high/1":"btx-pq1-private/1";
    return len==expected.size()&&std::equal(alpn,alpn+len,expected.begin());
}
TlsChannel::TlsChannel(std::shared_ptr<TlsContext> c,std::shared_ptr<TrustStore> t,Enrollment e,std::string n,int fd,bool server,std::chrono::milliseconds timeout):context_(std::move(c)),trust_(std::move(t)),expected_(std::move(e)),network_(std::move(n)),fd_(fd),server_(server),timeout_(timeout) {
    validate(expected_);if(!context_||!trust_||fd_<0||network_.size()!=64||!std::all_of(network_.begin(),network_.end(),[](char v){return (v>='0'&&v<='9')||(v>='a'&&v<='f');})||timeout_.count()<1||timeout_>std::chrono::minutes(5))throw CryptoError(ErrorCode::InvalidArgument,"invalid channel configuration");
#if defined(_WIN32)
    u_long nonblock=1;if(ioctlsocket(static_cast<SOCKET>(fd_),FIONBIO,&nonblock)!=0)throw CryptoError(ErrorCode::CryptoFailure,"nonblocking socket required");
#else
    int flags=fcntl(fd_,F_GETFL,0);if(flags<0||fcntl(fd_,F_SETFL,flags|O_NONBLOCK)<0)throw CryptoError(ErrorCode::CryptoFailure,"nonblocking socket required");
#endif
    ssl_=SSL_new(context_->native_handle());if(!ssl_||SSL_set_fd(ssl_,fd_)!=1){SSL_free(ssl_);throw CryptoError(ErrorCode::CryptoFailure,"SSL socket setup");}
    if(server_)SSL_set_accept_state(ssl_);else SSL_set_connect_state(ssl_);
}
TlsChannel::~TlsChannel(){SSL_free(ssl_);}
void TlsChannel::wait_io(int result,std::chrono::steady_clock::time_point deadline) {
    int err=SSL_get_error(ssl_,result);if(err!=SSL_ERROR_WANT_READ&&err!=SSL_ERROR_WANT_WRITE)reject("TLS I/O rejected");
    while(true) {
        auto remaining=std::chrono::duration_cast<std::chrono::milliseconds>(deadline-std::chrono::steady_clock::now()).count();if(remaining<=0)reject("TLS deadline");
#if defined(_WIN32)
        WSAPOLLFD p{static_cast<SOCKET>(fd_),static_cast<short>(err==SSL_ERROR_WANT_READ?POLLIN:POLLOUT),0};
        int rc=WSAPoll(&p,1,static_cast<int>(std::min<std::int64_t>(remaining,INT_MAX)));
        if(rc<0&&WSAGetLastError()==WSAEINTR)continue;
#else
        pollfd p{fd_,static_cast<short>(err==SSL_ERROR_WANT_READ?POLLIN:POLLOUT),0};
        int rc=poll(&p,1,static_cast<int>(std::min<std::int64_t>(remaining,INT_MAX)));
        if(rc<0&&errno==EINTR)continue;
#endif
        if(rc<=0||(p.revents&(POLLERR|POLLNVAL)))reject("TLS socket unavailable");
        return;
    }
}
void TlsChannel::handshake(const std::function<Enrollment()>& current_peer) {
    if(handshake_started_){authorized_=false;reject("handshake already attempted");}
    handshake_started_=true;
    auto deadline=std::chrono::steady_clock::now()+timeout_;
    while(true){context_->provider()->require_healthy();ERR_clear_error();int rc=SSL_do_handshake(ssl_);if(rc==1)break;wait_io(rc,deadline);}
    if(SSL_get_verify_result(ssl_)!=X509_V_OK||!TlsContext::negotiated_profile(ssl_,context_->profile()))reject("TLS authentication/profile mismatch");
    X509* cert=SSL_get1_peer_certificate(ssl_);if(!cert)reject("peer certificate required");
    try {evidence_.spki_sha384=context_->provider()->hash(Digest::Sha384,public_der(cert));}catch(...){X509_free(cert);throw;}X509_free(cert);
    const auto* chain=SSL_get0_verified_chain(ssl_);const char* algorithm=context_->profile()==Profile::HighApproved?"ML-DSA-87":"ML-DSA-44";
    if(!chain)reject("verified certificate chain required");
    for(int i=0;i<sk_X509_num(chain);++i)if(!X509_get0_pubkey(sk_X509_value(chain,i))||!EVP_PKEY_is_a(X509_get0_pubkey(sk_X509_value(chain,i)),algorithm))reject("classical certificate chain rejected");
    if(current_peer){expected_=current_peer();validate(expected_);}
    evidence_.profile=profile_id(context_->profile());evidence_.organization=expected_.organization;evidence_.node=expected_.node;evidence_.service=expected_.service;
    evidence_.endpoint=expected_.endpoint;evidence_.application=expected_.application;evidence_.credential_version=expected_.credential_version;evidence_.revocation_epoch=expected_.revocation_epoch;
    evidence_.provider_approved=context_->provider()->mode()==Mode::Approved;
    auto binding=network_+"|"+expected_.service+"|"+expected_.application+"|"+evidence_.profile;
    auto hash=context_->provider()->hash(Digest::Sha384,bytes_of(binding));evidence_.exporter.resize(48);
    constexpr char label[]="EXPORTER-BTX-CryptoCore-Channel-v1";
    if(SSL_export_keying_material(ssl_,evidence_.exporter.data(),evidence_.exporter.size(),label,sizeof(label)-1,hash.data(),hash.size(),1)!=1)reject("channel binding unavailable");
    authorized_=true;try{authorize();}catch(...){authorized_=false;throw;}
}
void TlsChannel::authorize(){
    try {context_->provider()->require_healthy();if(!authorized_||!trust_->permits(expected_,evidence_.spki_sha384,std::time(nullptr)))reject("peer enrollment expired/revoked/unknown");}
    catch(...){authorized_=false;throw;}
}
void TlsChannel::write_all(ByteView data,std::chrono::steady_clock::time_point deadline){std::size_t pos=0;while(pos<data.size()){authorize();std::size_t n=0;ERR_clear_error();int rc=SSL_write_ex(ssl_,data.data()+pos,data.size()-pos,&n);if(rc==1){if(!n)reject("empty TLS write");pos+=n;}else wait_io(rc,deadline);}}
void TlsChannel::read_all(std::span<std::uint8_t> data,std::chrono::steady_clock::time_point deadline){std::size_t pos=0;while(pos<data.size()){authorize();std::size_t n=0;ERR_clear_error();int rc=SSL_read_ex(ssl_,data.data()+pos,data.size()-pos,&n);if(rc==1){if(!n)reject("empty TLS read");pos+=n;}else wait_io(rc,deadline);}authorize();}
void TlsChannel::send(ByteView frame){
    try {authorize();if(frame.empty()||frame.size()>MAX_FRAME)throw CryptoError(ErrorCode::LimitExceeded,"frame size");std::array<std::uint8_t,4> h{};for(int i=0;i<4;++i)h[i]=static_cast<std::uint8_t>(frame.size()>>(24-i*8));auto deadline=std::chrono::steady_clock::now()+timeout_;write_all(h,deadline);write_all(frame,deadline);}
    catch(...){authorized_=false;throw;}
}
Bytes TlsChannel::receive(){
    try {authorize();auto deadline=std::chrono::steady_clock::now()+timeout_;std::array<std::uint8_t,4> h{};read_all(h,deadline);std::size_t n=0;for(auto b:h)n=(n<<8)|b;if(!n||n>MAX_FRAME)throw CryptoError(ErrorCode::LimitExceeded,"frame size");Bytes data(n);read_all(data,deadline);return data;}
    catch(...){authorized_=false;throw;}
}
const ChannelEvidence& TlsChannel::evidence()const{if(!authorized_)reject("no authorized channel");return evidence_;}
}
