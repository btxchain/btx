// Copyright (c) 2026 The BTX developers. MIT license.
#include <btx/cryptocore/tls.hpp>
#include <btx/cryptocore/private_message.hpp>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <future>
#include <ctime>
#include <iostream>
#include <set>
#include <sys/socket.h>
#include <unistd.h>
using namespace btx::cryptocore;
namespace {
int checks=0;void check(bool x,const char* m){if(!x)throw std::runtime_error(m);++checks;}
template<class F>void refused(F f,const char* m){bool yes=false;try{f();}catch(const std::exception&){yes=true;}check(yes,m);}
std::string pem(X509* cert){BIO* b=BIO_new(BIO_s_mem());if(PEM_write_bio_X509(b,cert)!=1)throw std::runtime_error("certificate encode");char* data;auto n=BIO_get_mem_data(b,&data);std::string s(data,n);BIO_free(b);return s;}
std::string pemkey(const Key& key){BIO* b=BIO_new(BIO_s_mem());if(PEM_write_bio_PrivateKey(b,key.native_handle(),nullptr,nullptr,0,nullptr,nullptr)!=1)throw std::runtime_error("key encode");char* data;auto n=BIO_get_mem_data(b,&data);std::string s(data,n);BIO_free(b);return s;}
X509* cert(Provider& p,const Key& key,const Key& issuer,X509* root,bool ca,long serial){
    X509* c=X509_new_ex(p.libctx(),p.properties());X509_set_version(c,2);ASN1_INTEGER_set(X509_get_serialNumber(c),serial);X509_gmtime_adj(X509_getm_notBefore(c),-60);X509_gmtime_adj(X509_getm_notAfter(c),3600);X509_set_pubkey(c,key.native_handle());
    auto name=X509_get_subject_name(c);std::string cn="BTX CryptoCore test "+std::to_string(serial);X509_NAME_add_entry_by_txt(name,"CN",MBSTRING_ASC,reinterpret_cast<const unsigned char*>(cn.data()),cn.size(),-1,0);X509_set_issuer_name(c,root?X509_get_subject_name(root):name);
    X509V3_CTX ctx;X509V3_set_ctx(&ctx,root?root:c,c,nullptr,nullptr,0);
    auto extension=[&](int nid,const char* value){auto ex=X509V3_EXT_conf_nid(nullptr,&ctx,nid,const_cast<char*>(value));if(!ex)throw std::runtime_error("x509 extension");X509_add_ext(c,ex,-1);X509_EXTENSION_free(ex);};
    extension(NID_basic_constraints,ca?"critical,CA:TRUE":"critical,CA:FALSE");extension(NID_key_usage,ca?"critical,keyCertSign,cRLSign":"critical,digitalSignature");if(!ca)extension(NID_ext_key_usage,"serverAuth,clientAuth");
    EVP_MD_CTX* md=EVP_MD_CTX_new();if(EVP_DigestSignInit_ex(md,nullptr,nullptr,p.libctx(),p.properties(),issuer.native_handle(),nullptr)!=1||X509_sign_ctx(c,md)<=0)throw std::runtime_error("certificate sign");EVP_MD_CTX_free(md);return c;
}
bool handshake_ok(TlsChannel& c){try{c.handshake();return true;}catch(const CryptoError&){return false;}}
struct Sockets{int f[2];Sockets(){if(socketpair(AF_UNIX,SOCK_STREAM,0,f))throw std::runtime_error("socketpair");}~Sockets(){close(f[0]);close(f[1]);}};
}
int main(int argc,char**argv){try{
    Config cfg=Config::public_test();Profile profile=Profile::Pq1;
    if(argc==6){cfg.mode=Mode::Approved;cfg.module_file=argv[1];cfg.integrity_config_file=argv[2];cfg.expected_module_sha256=argv[3];cfg.expected_config_sha256=argv[4];cfg.expected_operating_environment=Provider::operating_environment();cfg.deployment_qualification_id="TEST_ONLY_TLS";profile=std::string(argv[5])=="high"?Profile::HighApproved:Profile::Pq1Approved;}
    auto p=std::make_shared<Provider>(cfg);auto alg=profile==Profile::HighApproved?Algorithm::MlDsa87:Algorithm::MlDsa44;
    auto rootkey=p->generate_key(alg),alice=p->generate_key(alg),bob=p->generate_key(alg);auto root=cert(*p,rootkey,rootkey,nullptr,true,1),ac=cert(*p,alice,rootkey,root,false,2),bc=cert(*p,bob,rootkey,root,false,3);
    TlsConfig ca{profile,pem(ac),pemkey(alice),pem(root),"TEST_ONLY_TLS"},cb{profile,pem(bc),pemkey(bob),pem(root),"TEST_ONLY_TLS"};
    X509_free(root);X509_free(ac);X509_free(bc);auto actx=std::make_shared<TlsContext>(p,ca),bctx=std::make_shared<TlsContext>(p,cb);
    auto trust=std::make_shared<TrustStore>();auto now=static_cast<std::int64_t>(std::time(nullptr));
    Enrollment a{"org-a","a","custody","node-a:443","BTX",p->hash(Digest::Sha384,p->export_public_der(alice)),1,1,now-10,now+1800,false};
    Enrollment b{"org-b","b","custody","node-b:443","BTX",p->hash(Digest::Sha384,p->export_public_der(bob)),1,1,now-10,now+1800,false};
    trust->replace(a.organization,1,{a});trust->replace(b.organization,1,{b});refused([&]{trust->replace(a.organization,1,{a});},"enrollment rollback rejected");
    {auto invalid=ca;invalid.profile=static_cast<Profile>(99);refused([&]{TlsContext c(p,invalid);},"undefined profile rejected");}
    {auto invalid=ca;invalid.certificate_pem=std::string(1024*1024+1,'x');refused([&]{TlsContext c(p,invalid);},"certificate PEM bounded");}
    {auto invalid=ca;invalid.trust_roots_pem+="garbage";refused([&]{TlsContext c(p,invalid);},"trailing root bytes rejected");}
    {auto invalid=ca;invalid.private_key_pem+="garbage";refused([&]{TlsContext c(p,invalid);},"trailing private key bytes rejected");}
    {
        Sockets pair;TlsChannel strict(actx,trust,b,std::string(64,'a'),pair.f[0],true,std::chrono::seconds(2));
        TlsChannel classical(bctx,trust,a,std::string(64,'a'),pair.f[1],false,std::chrono::seconds(2));
        if(SSL_set1_groups_list(classical.native_handle(),"P-256")!=1)throw std::runtime_error("classical peer test setup");
        auto server_result=std::async(std::launch::async,[&]{return handshake_ok(strict);});
        const bool client_result=handshake_ok(classical);
        check(!client_result&&!server_result.get(),"actual classical-only key exchange rejected");
        refused([&]{strict.send(bytes_of("sensitive"));},"rejected classical peer receives no application data");
    }
    {
        auto unauthorized=b;unauthorized.organization="unapproved-organization";
        Sockets pair;TlsChannel strict(actx,trust,unauthorized,std::string(64,'a'),pair.f[0],true,std::chrono::seconds(2));
        TlsChannel valid_certificate(bctx,trust,a,std::string(64,'a'),pair.f[1],false,std::chrono::seconds(2));
        auto server_result=std::async(std::launch::async,[&]{return handshake_ok(strict);});
        const bool client_result=handshake_ok(valid_certificate);
        check(client_result&&!server_result.get(),"valid PQ certificate with unauthorized organization rejected after TLS");
        refused([&]{strict.send(bytes_of("sensitive"));},"unauthorized organization receives no application data");
        refused([&]{strict.receive();},"unauthorized organization cannot submit application data");
        refused([&]{strict.handshake();},"failed authentication cannot restart the same channel");
    }
    Sockets sockets;TlsChannel server(actx,trust,b,std::string(64,'a'),sockets.f[0],true),client(bctx,trust,a,std::string(64,'a'),sockets.f[1],false);
    auto task=std::async(std::launch::async,[&]{server.handshake();});client.handshake();task.get();
    check(client.evidence().exporter.size()==48&&client.evidence().exporter==server.evidence().exporter,"session exporter channel binding");
    client.send(bytes_of("private payload"));check(server.receive()==Bytes({'p','r','i','v','a','t','e',' ','p','a','y','l','o','a','d'}),"authenticated frame delivery");
    server.send(bytes_of("receipt"));check(client.receive()==Bytes({'r','e','c','e','i','p','t'}),"mutual TLS return frame");
    {
        Bytes maximum(TlsChannel::MAX_FRAME,0x5a);maximum.front()=0x01;maximum.back()=0xfe;
        auto send_maximum=std::async(std::launch::async,[&]{client.send(maximum);});
        auto received=server.receive();send_maximum.get();
        check(received==maximum,"exact eight-MiB custody frame delivered intact");
    }
    {
        Sockets pair;TlsChannel receiver(actx,trust,b,std::string(64,'a'),pair.f[0],true),sender(bctx,trust,a,std::string(64,'a'),pair.f[1],false);
        auto hs=std::async(std::launch::async,[&]{receiver.handshake();});sender.handshake();hs.get();
        refused([&]{sender.send(Bytes(TlsChannel::MAX_FRAME+1,0x01));},"oversized custody frame rejected by sender");
        const auto size=TlsChannel::MAX_FRAME+1;std::array<std::uint8_t,4> header{};
        for(int i=0;i<4;++i)header[i]=static_cast<std::uint8_t>(size>>(24-i*8));
        std::size_t written=0;
        if(SSL_write_ex(sender.native_handle(),header.data(),header.size(),&written)!=1||written!=header.size())throw std::runtime_error("oversized wire frame test setup");
        refused([&]{receiver.receive();},"oversized custody frame rejected before allocation");
    }
    auto unknown=a;unknown.organization="wrong-organization";check(!trust->permits(unknown,a.spki_sha384,now),"valid PQ cert cannot select another organization");
    unknown=a;unknown.endpoint="attacker:443";check(!trust->permits(unknown,a.spki_sha384,now),"endpoint identity bound");
    check(!trust->permits(a,a.spki_sha384,a.not_after),"expired enrollment denied");
    {std::array<std::uint8_t,4> malformed{};std::size_t written=0;
        if(SSL_write_ex(client.native_handle(),malformed.data(),malformed.size(),&written)!=1||written!=malformed.size())throw std::runtime_error("malformed frame test setup");
        refused([&]{server.receive();},"zero-length frame rejected");
        refused([&]{server.evidence();},"framing error permanently invalidates channel");
        refused([&]{server.send(bytes_of("after framing failure"));},"failed framing requires fresh channel");
    }
    auto revoked=a;revoked.revoked=true;revoked.revocation_epoch=2;trust->replace(a.organization,2,{revoked});refused([&]{client.send(bytes_of("after revoke"));},"session rechecks live revocation before write");
    auto sign=p->generate_key(alg),recipient=p->generate_key(profile==Profile::HighApproved?Algorithm::MlKem1024:Algorithm::MlKem768);MessageBinding bind{std::string(64,'b'),"market","sender","recipient","op-1",1,static_cast<std::uint64_t>(now+60)};
    auto wire=seal_message(*p,sign,recipient,bind,bytes_of("operator-blind payload"));
    const std::string hidden="operator-blind payload";check(std::search(wire.begin(),wire.end(),hidden.begin(),hidden.end())==wire.end(),"relay does not see plaintext");
    bool consumed=false;auto once=[&](const MessageBinding&,ByteView){if(consumed)return false;consumed=true;return true;};
    auto opened=open_message(*p,recipient,sign,wire,bind.network,bind.application,bind.sender,bind.recipient,now,once);check(constant_time_equal(opened.plaintext,bytes_of("operator-blind payload")),"PQ envelope roundtrip");
    refused([&]{open_message(*p,recipient,sign,wire,bind.network,bind.application,bind.sender,bind.recipient,now,once);},"replay consume rejected");
    wire.back()^=1;refused([&]{open_message(*p,recipient,sign,wire,bind.network,bind.application,bind.sender,bind.recipient,now,once);},"signature tampering rejected");wire.back()^=1;
    refused([&]{open_message(*p,recipient,sign,wire,bind.network,bind.application,bind.sender,bind.recipient,bind.expires_at,once);},"expired message rejected");
    refused([&]{open_message(*p,recipient,sign,wire,std::string(64,'c'),bind.application,bind.sender,bind.recipient,now,once);},"network mismatch rejected");
    auto changed=wire;changed.push_back(0);refused([&]{open_message(*p,recipient,sign,changed,bind.network,bind.application,bind.sender,bind.recipient,now,once);},"trailing envelope bytes rejected");
    refused([&]{open_message(*p,recipient,sign,wire,bind.network,bind.application,"other-sender",bind.recipient,now,once);},"sender identity mismatch rejected");
    refused([&]{open_message(*p,recipient,sign,wire,bind.network,bind.application,bind.sender,bind.recipient,now,{});},"replay state callback mandatory");
    auto future_binding=bind;future_binding.expires_at=static_cast<std::uint64_t>(now+86401);auto future_wire=seal_message(*p,sign,recipient,future_binding,bytes_of("payload"));
    refused([&]{open_message(*p,recipient,sign,future_wire,bind.network,bind.application,bind.sender,bind.recipient,now,once);},"envelope maximum lifetime enforced");
    std::cout<<"PASS transport/envelope checks="<<checks<<" profile="<<profile_id(profile)<<" deployment_qualification=false\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL transport: "<<e.what()<<'\n';return 1;}}
