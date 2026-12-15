// Copyright (c) 2026 The BTX developers. MIT license.
#include <btx/cryptocore/tls.hpp>
#include <swapnet/private_router.h>
#include <swapnet/pq_session.h>
#include <univalue.h>
#include <arpa/inet.h>
#include <chrono>
#include <thread>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <sys/stat.h>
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
std::string b64(ByteView value) {
    std::string result(4*((value.size()+2)/3),'\0');
    int n=EVP_EncodeBlock(reinterpret_cast<unsigned char*>(result.data()),value.data(),value.size());
    if(n<0)throw std::runtime_error("base64");result.resize(n);return result;
}
std::string hex(ByteView value){static constexpr char h[]="0123456789abcdef";std::string result;for(auto c:value){result+=h[c>>4];result+=h[c&15];}return result;}
UniValue ordered(const UniValue& value){
    if(value.isObject()){UniValue result(UniValue::VOBJ);auto keys=value.getKeys();std::sort(keys.begin(),keys.end());for(const auto& k:keys)result.pushKV(k,ordered(value[k]));return result;}
    if(value.isArray()){UniValue result(UniValue::VARR);for(const auto& row:value.getValues())result.push_back(ordered(row));return result;}return value;
}
UniValue row(const Enrollment& e){
    UniValue result(UniValue::VOBJ);result.pushKV("organization",e.organization);result.pushKV("node",e.node);result.pushKV("service",e.service);result.pushKV("endpoint",e.endpoint);result.pushKV("application",e.application);result.pushKV("spki_sha384_b64",b64(e.spki_sha384));result.pushKV("credential_version",e.credential_version);result.pushKV("revocation_epoch",e.revocation_epoch);result.pushKV("not_before",e.not_before);result.pushKV("not_after",e.not_after);result.pushKV("revoked",e.revoked);return result;
}
std::string snapshot(const Enrollment& e){UniValue result(UniValue::VOBJ),entries(UniValue::VARR);entries.push_back(row(e));result.pushKV("version",1);result.pushKV("organization",e.organization);result.pushKV("epoch",e.revocation_epoch);result.pushKV("expires_at",e.not_after);result.pushKV("entries",entries);return ordered(result).write();}
void write_file(const std::filesystem::path& path,const std::string& value){std::ofstream out(path,std::ios::binary|std::ios::trunc);out<<value;out.close();if(!out||chmod(path.c_str(),0600)!=0)throw std::runtime_error("fixture file write");}
std::string read_file(const std::filesystem::path& path){std::ifstream in(path,std::ios::binary);return {std::istreambuf_iterator<char>(in),{}};}

}
int main(){try{
    auto provider=std::make_shared<Provider>(Config::public_test());
    auto rootkey=provider->generate_key(Algorithm::MlDsa44),alice=provider->generate_key(Algorithm::MlDsa44),bob=provider->generate_key(Algorithm::MlDsa44);
    auto root=cert(*provider,rootkey,rootkey,nullptr,true,1),ac=cert(*provider,alice,rootkey,root,false,2),bc=cert(*provider,bob,rootkey,root,false,3);
    auto bctx=std::make_shared<TlsContext>(provider,TlsConfig{Profile::Pq1,pem(bc),pemkey(bob),pem(root),"TEST_ONLY_SWAPNET"});
    const auto now=static_cast<std::int64_t>(std::time(nullptr));
    Enrollment a{"org-a","a","swapnet","node-a:443","BTX-SWAPNET-V1",provider->hash(Digest::Sha384,provider->export_public_der(alice)),1,1,now-10,now+1800,false};
    Enrollment b{"org-b","b","swapnet","node-b:443","BTX-SWAPNET-V1",provider->hash(Digest::Sha384,provider->export_public_der(bob)),1,1,now-10,now+1800,false};
    auto trust=std::make_shared<TrustStore>();trust->replace(a.organization,1,{a});
    const auto network=std::string(64,'a');const auto endpoint_port=port();const auto peer=swapnet::PRIVATE_PEER_BASE+1;
    swapnet::PrivateEndpoint remote{peer,"alice","127.0.0.1",endpoint_port,true,bctx,trust,[a]{return a;}};
    swapnet::PrivateRouter server(network,"bob",{remote});
    const char* home=getenv("HOME");if(!home)throw std::runtime_error("HOME needed for safe fixture files");
    std::string pattern=std::string(home)+"/btx-swapnet-private-XXXXXX";if(!mkdtemp(pattern.data()))throw std::runtime_error("mkdtemp");
    const std::filesystem::path dir(pattern);struct Cleanup{std::filesystem::path dir;~Cleanup(){std::error_code ec;std::filesystem::remove_all(dir,ec);}} cleanup{dir};
    write_file(dir/"cert.pem",pem(ac));write_file(dir/"key.pem",pemkey(alice));write_file(dir/"roots.pem",pem(root));
    X509_free(root);X509_free(ac);X509_free(bc);
    auto publish=[&](Enrollment enrollment){auto bytes=snapshot(enrollment);write_file(dir/"snapshot.json",bytes);write_file(dir/"authority","BTXCE1\n"+enrollment.organization+"\n"+std::to_string(enrollment.revocation_epoch)+"\n"+hex(provider->hash(Digest::Sha384,bytes_of(bytes)))+"\n");};
    publish(b);const auto old_snapshot=read_file(dir/"snapshot.json"),old_authority=read_file(dir/"authority");
    UniValue c(UniValue::VOBJ);c.pushKV("mode","connect");c.pushKV("ip","127.0.0.1");c.pushKV("port",endpoint_port);c.pushKV("profile","PUBLIC_TEST");
    c.pushKV("certificate_file",(dir/"cert.pem").string());c.pushKV("private_key_file",(dir/"key.pem").string());c.pushKV("trust_roots_file",(dir/"roots.pem").string());
    c.pushKV("tls_qualification_id","TEST_ONLY_SWAPNET");c.pushKV("tls_qualification_file",(dir/"unused.json").string());c.pushKV("tls_qualification_sha384",std::string(96,'0'));c.pushKV("expected_peer",row(b));
    c.pushKV("enrollment_snapshot",(dir/"snapshot.json").string());c.pushKV("enrollment_state_file",(dir/"highwater").string());c.pushKV("enrollment_authority_checkpoint",(dir/"authority").string());c.pushKV("enrollment_authority_uid",static_cast<std::int64_t>(geteuid()));
    UniValue endpoint(UniValue::VOBJ);endpoint.pushKV("version",1);endpoint.pushKV("mode","PUBLIC_TEST");endpoint.pushKV("swapnet",c);write_file(dir/"endpoint.json",endpoint.write());
    UniValue routing(UniValue::VOBJ),peers(UniValue::VARR),p(UniValue::VOBJ);p.pushKV("peer_id",peer);p.pushKV("identity","bob");p.pushKV("manifest_file",(dir/"endpoint.json").string());peers.push_back(p);
    routing.pushKV("version",1);routing.pushKV("network",network);routing.pushKV("local_identity","alice");routing.pushKV("identity_manifest",(dir/"unused-identity.json").string());routing.pushKV("endpoints",peers);write_file(dir/"routing.json",routing.write());
    refused([&]{(void)swapnet::LoadPrivateRouter((dir/"routing.json").string(),network,false);},"production rejects test-provider manifest");
    refused([&]{(void)swapnet::LoadPrivateRouter((dir/"routing.json").string(),std::string(64,'f'),true);},"native genesis mismatch rejects routing manifest");
    auto client=swapnet::LoadPrivateRouter((dir/"routing.json").string(),network,true);
    const auto old_state=read_file(dir/"highwater");
    server.Start();client->Start();check(until([&]{return client->GetStats().connected==1&&server.GetStats().connected==1;}),"production manifest loader establishes actual private TLS");
    auto message=packet(network,"alice","bob");check(client->Send(peer,"swreceipt",message),"manifest-loaded financial request queued");
    std::optional<swapnet::Frame> received;check(until([&]{received=server.TakeInbound();return received.has_value();}),"manifest-loaded native dispatch delivered");
    b.credential_version=2;b.revocation_epoch=2;publish(b);
    check(until([&]{return client->GetStats().reconnects>0&&client->GetStats().connected==1;}),"authenticated credential epoch rotation reconnects automatically");
    check(client->Send(peer,"swreceipt",message),"same operation accepted after credential rotation");
    check(until([&]{received=server.TakeInbound();return received.has_value();}),"rotation preserves financial delivery");
    check(received->payload==message,"rotation does not change durable financial operation bytes");
    b.revocation_epoch=3;b.revoked=true;publish(b);
    check(until([&]{return client->GetStats().connected==0;}),"authenticated revocation closes production-loaded connection");
    client->Stop();server.Stop();client.reset();
    const auto current_authority=read_file(dir/"authority");
    write_file(dir/"snapshot.json",old_snapshot);write_file(dir/"authority",old_authority);
    refused([&]{(void)swapnet::LoadPrivateRouter((dir/"routing.json").string(),network,true);},"restart rejects restored old snapshot and authority with durable high-water");
    write_file(dir/"highwater",old_state);write_file(dir/"authority",current_authority);
    refused([&]{(void)swapnet::LoadPrivateRouter((dir/"routing.json").string(),network,true);},"independent authority rejects old local service backup at restart");
    // Explicit offline recovery must remain possible with missing provider/TLS
    // files, while restoring no private session and no public fallback.
    std::filesystem::remove(dir/"endpoint.json");
    UniValue offline;
    check(offline.read(swapnet::LoadPrivateRecoveryConfig((dir/"routing.json").string(),network,true))&&
          offline["required"].get_bool()&&offline["local_identity"].get_str()=="alice"&&
          offline["peers"][std::to_string(peer)].get_str()=="bob",
          "offline recovery retains authenticated local identity scope without provider startup");
    refused([&]{(void)swapnet::LoadPrivateRouter((dir/"routing.json").string(),network,true);},
            "offline recovery never implicitly restores protected endpoints");
    std::cout<<"PASS SwapNet private manifest/restart checks="<<checks<<" profile=PUBLIC_TEST deployment_qualification=false\n";return 0;
}catch(const std::exception& error){std::cerr<<"FAIL SwapNet private manifest: "<<error.what()<<'\n';return 1;}}
