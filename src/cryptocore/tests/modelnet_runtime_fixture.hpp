#pragma once
// Copyright (c) 2026 The BTX developers. MIT license.
// Exercises the same default Pq1Context, HTTP TLS I/O and native storage readers
// used by btx-modeld. PUBLIC_TEST is explicit; no test is a deployment attestation.
#include "../src/bridge_internal.hpp"
#include <modelnet/pq1_approved.h>
#include <modelnet/pq1_runtime.h>
#include <modelnet/transport_pq.h>
#include <modelnet/crypto.h>
#include <util/translation.h>
const TranslateFn G_TRANSLATION_FUN{nullptr};
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <future>
#include <csignal>
#include <sys/socket.h>
#include <sys/wait.h>

using namespace modelnet;
namespace {
int checks=0;
void check(bool value,const char* message){if(!value)throw std::runtime_error(message);++checks;}
template<class F> void refused(F&& f,const char* message){bool rejected=false;try{f();}catch(const std::exception&){rejected=true;}check(rejected,message);}
std::string pem(X509* certificate){std::unique_ptr<BIO,decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()),BIO_free);check(PEM_write_bio_X509(bio.get(),certificate)==1,"certificate encoding");char* data=nullptr;const auto n=BIO_get_mem_data(bio.get(),&data);return {data,static_cast<size_t>(n)};}
std::string keypem(const Key& key){std::unique_ptr<BIO,decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()),BIO_free);check(PEM_write_bio_PrivateKey(bio.get(),key.native_handle(),nullptr,nullptr,0,nullptr,nullptr)==1,"key encoding");char* data=nullptr;const auto n=BIO_get_mem_data(bio.get(),&data);return {data,static_cast<size_t>(n)};}
using Cert=std::unique_ptr<X509,decltype(&X509_free)>;
Cert certificate(Provider& provider,const Key& key,const Key& issuer,X509* root,bool ca,long serial)
{
    Cert cert(X509_new_ex(provider.libctx(),provider.properties()),X509_free);
    check(cert&&X509_set_version(cert.get(),2)==1,"certificate allocation");
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()),serial);
    X509_gmtime_adj(X509_getm_notBefore(cert.get()),-30);X509_gmtime_adj(X509_getm_notAfter(cert.get()),3600);
    X509_set_pubkey(cert.get(),key.native_handle());auto* name=X509_get_subject_name(cert.get());
    auto cn="ModelNet component test "+std::to_string(serial);
    X509_NAME_add_entry_by_txt(name,"CN",MBSTRING_ASC,reinterpret_cast<const unsigned char*>(cn.data()),cn.size(),-1,0);
    X509_set_issuer_name(cert.get(),root?X509_get_subject_name(root):name);
    X509V3_CTX ext;X509V3_set_ctx(&ext,root?root:cert.get(),cert.get(),nullptr,nullptr,0);
    auto add=[&](int nid,const char* value){auto* e=X509V3_EXT_conf_nid(nullptr,&ext,nid,const_cast<char*>(value));check(e&&X509_add_ext(cert.get(),e,-1)==1,"certificate extension");X509_EXTENSION_free(e);};
    add(NID_basic_constraints,ca?"critical,CA:TRUE":"critical,CA:FALSE");
    add(NID_key_usage,ca?"critical,keyCertSign,cRLSign":"critical,digitalSignature");
    if(!ca)add(NID_ext_key_usage,"serverAuth,clientAuth");
    std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> md(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    check(EVP_DigestSignInit_ex(md.get(),nullptr,nullptr,provider.libctx(),provider.properties(),issuer.native_handle(),nullptr)==1&&X509_sign_ctx(cert.get(),md.get())>0,"certificate signature");
    return cert;
}
void write(const std::filesystem::path& path,const std::string& content){std::ofstream file(path,std::ios::binary|std::ios::trunc);file<<content;file.close();check(!file.fail(),"fixture write");std::filesystem::permissions(path,std::filesystem::perms::owner_read|std::filesystem::perms::owner_write);}
UniValue enrollment(Provider& p,const Key& key,const std::string& node,const std::string& endpoint,uint64_t epoch,bool revoked=false)
{
    UniValue e(UniValue::VOBJ);e.pushKV("organization","org-modelnet");e.pushKV("node",node);e.pushKV("service","MODELNET");e.pushKV("endpoint",endpoint);e.pushKV("application","BTX-MODELNET");e.pushKV("spki_sha384_b64",b64(p.hash(Digest::Sha384,p.export_public_der(key))));e.pushKV("credential_version",1);e.pushKV("revocation_epoch",epoch);e.pushKV("not_before",static_cast<int64_t>(std::time(nullptr)-30));e.pushKV("not_after",static_cast<int64_t>(std::time(nullptr)+1800));e.pushKV("revoked",revoked);return e;
}
struct Pair {
    int fd[2]{-1,-1};SSL* server=nullptr;SSL* client=nullptr;
    Pair(Pq1Context& a,Pq1Context& b){check(socketpair(AF_UNIX,SOCK_STREAM,0,fd)==0,"native socketpair");SetPq1SocketOpts(fd[0]);SetPq1SocketOpts(fd[1]);server=SSL_new(static_cast<SSL_CTX*>(a.SslCtx()));client=SSL_new(static_cast<SSL_CTX*>(b.SslCtx()));check(server&&client,"native SSL sessions");SSL_set_fd(server,fd[0]);SSL_set_fd(client,fd[1]);}
    ~Pair(){SSL_free(server);SSL_free(client);if(fd[0]>=0)close(fd[0]);if(fd[1]>=0)close(fd[1]);}
    void handshake(){std::string a,b;auto future=std::async(std::launch::async,[&]{return SslHandshake(server,fd[0],true,3000,nullptr,a);});const bool ok=SslHandshake(client,fd[1],false,3000,nullptr,b);check(future.get()&&ok,"actual native PQ1 handshake");}
    bool bind(Pq1Context& a,Pq1Context& b,const std::string& endpoint="server:29447"){
        std::string ea,eb;auto future=std::async(std::launch::async,[&]{return a.AuthorizeSession(server,"",ea);});const bool ok=b.AuthorizeSession(client,endpoint,eb);return future.get()&&ok;
    }
};
bool run_tool(const std::string& tool, const std::vector<std::string>& arguments, bool quiet=true)
{
    const auto child = fork();
    check(child >= 0, "native utility child");
    if (child == 0) {
        const int sink = quiet ? open("/dev/null",O_WRONLY) : -1;
        if (sink >= 0) { dup2(sink,STDOUT_FILENO); dup2(sink,STDERR_FILENO); close(sink); }
        std::vector<char*> raw; raw.push_back(const_cast<char*>(tool.c_str()));
        for (const auto& argument : arguments) raw.push_back(const_cast<char*>(argument.c_str()));
        raw.push_back(nullptr); execv(tool.c_str(),raw.data()); _exit(127);
    }
    int status = 0; waitpid(child,&status,0);
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}
}
