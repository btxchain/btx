// Copyright (c) 2026 The BTX developers. MIT license.
#include <btx/cryptocore/tls.hpp>
#include <swapnet/private_router.h>
#include <swapnet/pq_session.h>
#include <univalue.h>
#include <arpa/inet.h>
#include <chrono>
#include <thread>
#include <atomic>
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
template<class F> bool until(F f,std::chrono::milliseconds duration=std::chrono::seconds(8)) {
    auto end=std::chrono::steady_clock::now()+duration;
    while(std::chrono::steady_clock::now()<end){if(f())return true;std::this_thread::sleep_for(std::chrono::milliseconds(20));}
    return false;
}
std::uint16_t port(){
    int fd=socket(AF_INET,SOCK_STREAM,0);
    if(fd<0)throw std::runtime_error("socket");
    sockaddr_in a{};a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);a.sin_port=0;
    if(bind(fd,reinterpret_cast<sockaddr*>(&a),sizeof(a))!=0){close(fd);throw std::runtime_error("bind");}
    socklen_t n=sizeof(a);
    if(getsockname(fd,reinterpret_cast<sockaddr*>(&a),&n)!=0){close(fd);throw std::runtime_error("getsockname");}
    close(fd);return ntohs(a.sin_port);
}
std::string packet(const std::string& network,const std::string& sender,const std::string& recipient,const std::string& kind="funded"){
    UniValue b(UniValue::VOBJ),p(UniValue::VOBJ),w(UniValue::VOBJ);b.pushKV("network",network);b.pushKV("sender",sender);b.pushKV("recipient",recipient);b.pushKV("kind",kind);b.pushKV("swap_id",std::string(64,'b'));b.pushKV("sequence",1);p.pushKV("body",b);p.pushKV("signature","BTXCCSIG1:TEST_FIXTURE_ENGINE_VERIFIES_SEPARATELY");w.pushKV("packet",p);w.pushKV("hops",0);return w.write();
}
}
int main(int argc,char**argv){try{
    Config cfg=Config::public_test();Profile profile=Profile::Pq1;
    if(argc==6){cfg.mode=Mode::Approved;cfg.module_file=argv[1];cfg.integrity_config_file=argv[2];cfg.expected_module_sha256=argv[3];cfg.expected_config_sha256=argv[4];cfg.expected_operating_environment=Provider::operating_environment();cfg.deployment_qualification_id="TEST_ONLY_SWAPNET";profile=std::string(argv[5])=="high"?Profile::HighApproved:Profile::Pq1Approved;}
    auto provider=std::make_shared<Provider>(cfg);const auto algorithm=profile==Profile::HighApproved?Algorithm::MlDsa87:Algorithm::MlDsa44;
    auto rootkey=provider->generate_key(algorithm),alice=provider->generate_key(algorithm),bob=provider->generate_key(algorithm);
    auto root=cert(*provider,rootkey,rootkey,nullptr,true,1),ac=cert(*provider,alice,rootkey,root,false,2),bc=cert(*provider,bob,rootkey,root,false,3);
    auto actx=std::make_shared<TlsContext>(provider,TlsConfig{profile,pem(ac),pemkey(alice),pem(root),"TEST_ONLY_SWAPNET"});
    auto bctx=std::make_shared<TlsContext>(provider,TlsConfig{profile,pem(bc),pemkey(bob),pem(root),"TEST_ONLY_SWAPNET"});
    X509_free(root);X509_free(ac);X509_free(bc);
    auto now=static_cast<std::int64_t>(std::time(nullptr));
    Enrollment a{"org-a","a","swapnet","node-a:443","BTX-SWAPNET-V1",provider->hash(Digest::Sha384,provider->export_public_der(alice)),1,1,now-10,now+1800,false};
    Enrollment b{"org-b","b","swapnet","node-b:443","BTX-SWAPNET-V1",provider->hash(Digest::Sha384,provider->export_public_der(bob)),1,1,now-10,now+1800,false};
    auto ta=std::make_shared<TrustStore>(),tb=std::make_shared<TrustStore>();ta->replace(b.organization,1,{b});tb->replace(a.organization,1,{a});
    const auto network=std::string(64,'a');const auto endpoint_port=port();const auto peer=swapnet::PRIVATE_PEER_BASE+1;
    swapnet::PrivateEndpoint pa{peer,"bob","127.0.0.1",endpoint_port,false,actx,ta,[b]{return b;}};
    swapnet::PrivateEndpoint pb{peer,"alice","127.0.0.1",endpoint_port,true,bctx,tb,[a]{return a;}};
    swapnet::PrivateRouter server(network,"bob",{pb}),client(network,"alice",{pa});
    server.Start();client.Start();check(until([&]{return server.GetStats().connected==1&&client.GetStats().connected==1;}),"native enrolled SwapNet connections admitted");
    auto original=packet(network,"alice","bob");check(client.Send(peer,"swreceipt",original),"financial frame takes native private router");
    std::optional<swapnet::Frame> received;check(until([&]{received=server.TakeInbound();return received.has_value();}),"native private frame enters dispatcher inbound queue");
    check(received->peer==peer&&received->command=="swreceipt"&&received->payload==original,"operation payload is byte-identical");
    check(server.Send(peer,"swreceipt",packet(network,"bob","alice","ack")),"return financial ACK routed to authenticated source");
    check(until([&]{received=client.TakeInbound();return received.has_value();}),"ACK delivered through private response queue");
    check(!client.Send(17,"swreceipt",original),"public peer cannot select private route");
    check(!client.Send(peer,"swterms",packet(network,"alice","unrelated")),"no financial relay to intermediate organization");
    check(!client.Send(peer,"swreceipt",packet(network,"imposter","bob")),"financial signer identity pinned to local enrollment");
    check(!client.Send(peer,"swrfq",packet(network,"alice","*","cancel")),"only explicit RFQ broadcast allowed");
    check(client.Send(peer,"swrfq",packet(network,"alice","*","rfq")),"RFQ fans out only to enrolled direct endpoints");
    check(!swapnet::PrivateRouter::EnvelopeScope(network,"alice","bob","swreceipt",packet(std::string(64,'f'),"alice","bob")),"network mismatch rejected before enqueue");
    for(const auto& malformed:std::vector<std::string>{"[]","null","{\"packet\":[]}",
        "{\"hops\":0,\"hops\":0,\"packet\":{}}",std::string(65537,'x')})
        check(!swapnet::PrivateRouter::EnvelopeScope(network,"alice","bob","swreceipt",malformed),"malformed or duplicate financial envelope rejected before dispatch");
    server.Stop();check(until([&]{return client.GetStats().connected==0;}),"private disconnect becomes observable");
    check(!client.Send(peer,"swreceipt",original),"outage returns refusal so durable outbox retains delivery");
    server.Start();check(until([&]{return server.GetStats().connected==1&&client.GetStats().connected==1;}),"native reconnect authenticates a fresh channel");
    check(client.Send(peer,"swreceipt",original),"unchanged operation can retry after reconnect");
    check(until([&]{received=server.TakeInbound();return received.has_value();}),"recovery delivery resumes on authorized channel");
    check(received->payload==original,"reconnection preserves exact financial operation identity");
    auto revoked=a;revoked.revocation_epoch=2;revoked.revoked=true;tb->replace(a.organization,2,{revoked});
    check(until([&]{return server.GetStats().connected==0;}),"live revocation terminates private admission");
    client.Stop();server.Stop();
    // A valid certificate cannot connect under another financial wallet identity.
    auto fresh=std::make_shared<TrustStore>();fresh->replace(a.organization,1,{a});pb.trust=fresh;
    auto wrong=pa;wrong.identity="unrelated";swapnet::PrivateRouter wrong_client(network,"alice",{wrong});
    swapnet::PrivateRouter identity_server(network,"bob",{pb});identity_server.Start();wrong_client.Start();
    check(until([&]{return wrong_client.GetStats().rejected>0;}),"financial identity greeting mismatch rejected");
    check(wrong_client.GetStats().connected==0,"mismatched identity never admitted");wrong_client.Stop();identity_server.Stop();
    // Silent unauthenticated TCP probes must not starve an enrolled peer's handshake.
    auto dos_trust=std::make_shared<TrustStore>();dos_trust->replace(a.organization,1,{a});
    auto dos_pb=pb;dos_pb.trust=dos_trust;
    swapnet::PrivateRouter dos_server(network,"bob",{dos_pb});
    dos_server.Start();
    std::vector<int> stalls;
    for(int i=0;i<3;++i){
        int fd=socket(AF_INET,SOCK_STREAM,0);
        check(fd>=0,"stalling probe socket");
        sockaddr_in addr{};addr.sin_family=AF_INET;addr.sin_port=htons(endpoint_port);
        addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
        check(connect(fd,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))==0,"stalling probe connect");
        stalls.push_back(fd);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    swapnet::PrivateRouter dos_client(network,"alice",{pa});
    dos_client.Start();
    check(until([&]{return dos_server.GetStats().connected==1&&dos_client.GetStats().connected==1;},std::chrono::seconds(3)),
          "stalling unauthenticated TCP probes cannot starve enrolled SwapNet peer");
    check(dos_client.Send(peer,"swreceipt",original),"enrolled peer sends receipt while stalling probes stay open");
    check(until([&]{received=dos_server.TakeInbound();return received.has_value();},std::chrono::seconds(2)),
          "receipt delivered while stalling probes stay open");
    check(received->payload==original,"receipt payload intact under stalling probe load");
    dos_client.Stop();dos_server.Stop();
    for(int fd:stalls)close(fd);
    std::cout<<"PASS SwapNet private native router checks="<<checks<<" profile="<<profile_id(profile)<<" deployment_qualification=false\n";return 0;
}catch(const std::exception& error){std::cerr<<"FAIL SwapNet private router: "<<error.what()<<'\n';return 1;}}
