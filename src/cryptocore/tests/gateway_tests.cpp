// Copyright (c) 2026 The BTX developers. MIT license.
// Drives the production gateway session over real mutual PQ TLS, with a local
// stand-in for the policy service. PUBLIC_TEST only.
#define BTX_CRYPTOCORE_GATEWAY_NO_MAIN
#include "../src/gateway.cpp"
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <cstdlib>
#include <ctime>

namespace {
int checks=0;void check(bool x,const char* m){if(!x)throw std::runtime_error(m);++checks;}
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
void write_file(const std::filesystem::path& path,const std::string& value){std::ofstream out(path,std::ios::binary|std::ios::trunc);out<<value;out.close();if(!out||chmod(path.c_str(),0600)!=0)throw std::runtime_error("fixture file write");}
UniValue row(const Enrollment& e){
    UniValue r(UniValue::VOBJ);r.pushKV("organization",e.organization);r.pushKV("node",e.node);r.pushKV("service",e.service);r.pushKV("endpoint",e.endpoint);r.pushKV("application",e.application);r.pushKV("spki_sha384_b64",b64(e.spki_sha384));
    r.pushKV("credential_version",e.credential_version);r.pushKV("revocation_epoch",e.revocation_epoch);r.pushKV("not_before",e.not_before);r.pushKV("not_after",e.not_after);r.pushKV("revoked",e.revoked);return r;
}
std::string framed(const std::string& body){std::string out;for(int i=3;i>=0;--i)out.push_back(static_cast<char>(body.size()>>(i*8)));return out+body;}
// Answers every request with the credential version the gateway reported for the peer.
struct PolicyService {
    std::string path;Fd listener;std::atomic<bool> done{false};std::atomic<int> requests{0};std::future<void> worker;
    explicit PolicyService(const std::filesystem::path& dir):path((dir/"policy.sock").string()),listener(socket(AF_UNIX,SOCK_STREAM,0)){
        sockaddr_un addr{};addr.sun_family=AF_UNIX;check(listener.n>=0&&path.size()<sizeof(addr.sun_path),"policy socket path");std::copy(path.begin(),path.end(),addr.sun_path);
        // New files can inherit the group of the parent directory; the gateway checks the exact group.
        check(chown(dir.c_str(),static_cast<uid_t>(-1),getegid())==0&&chmod(dir.c_str(),0700)==0,"policy directory");
        check(bind(listener.n,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))==0&&chown(path.c_str(),static_cast<uid_t>(-1),getegid())==0&&chmod(path.c_str(),0600)==0&&listen(listener.n,8)==0,"policy listener");
        worker=std::async(std::launch::async,[this]{serve();});
    }
    ~PolicyService(){done=true;worker.wait();}
    void serve(){
        while(!done){
            pollfd p{listener.n,POLLIN,0};if(poll(&p,1,50)<=0)continue;Fd peer(accept(listener.n,nullptr,nullptr));if(peer.n<0)continue;++requests;
            try{
                auto h=readexact(peer.n,4);std::size_t n=0;for(auto b:h)n=(n<<8)|b;auto raw=readexact(peer.n,n);auto message=parse({raw.begin(),raw.end()});
                UniValue reply(UniValue::VOBJ);reply.pushKV("credential_version",num(message["transport"],"credential_version"));writeall(peer.n,bytes_of(framed(reply.write())));
            }catch(const std::exception&){}
        }
    }
};
struct Sockets{int f[2];Sockets(){if(socketpair(AF_UNIX,SOCK_STREAM,0,f))throw std::runtime_error("socketpair");}};
// Runs one gateway connection, closing the peer side when `peer` returns.
template<class F> void connection(const std::shared_ptr<Gateway>& gateway,F&& peer){
    Sockets pair;std::atomic<int> handshakes{1};
    auto served=std::async(std::launch::async,[&]{serve_connection(gateway,pair.f[0],&handshakes);});
    {Fd fd(pair.f[1]);peer(fd.n);}
    served.get();check(handshakes==0,"handshake slot is released");
}
void test_dispatch_connection(){
    struct TrackedFd{
        int n;
        std::atomic<int>* closes;
        TrackedFd(int fd,std::atomic<int>* c):n(fd),closes(c){}
        ~TrackedFd(){if(n>=0){++(*closes);::close(n);}}
    };
    // Case 1: launch succeeds (transferring FD and handshake slot ownership),
    // then enqueuing the future throws std::bad_alloc. Must neither double-close
    // the accepted FD nor underflow handshakes.
    {
        Sockets pair;Fd peer(pair.f[1]);
        std::atomic<int> handshakes{0},closes{0};
        {
            TrackedFd accepted(pair.f[0],&closes);
            const int native=accepted.n;
            const bool queued=dispatch_connection(
                handshakes,
                [&]{return std::async(std::launch::async,[native,&handshakes,&closes]{
                    TrackedFd owned(native,&closes);
                    --handshakes;
                });},
                [&]{accepted.n=-1;},
                [](std::future<void>&&){throw std::bad_alloc();});
            check(!queued,"enqueue failure reports false");
            check(accepted.n==-1,"caller handle is disarmed after launch ownership transfer");
        }
        check(closes.load()==1,"enqueue failure closes FD exactly once (no double-close)");
        check(handshakes.load()==0,"enqueue failure does not underflow handshakes");
    }
    // Case 2: launch itself throws before ownership transfer. Caller handle must
    // remain armed (closed once on scope exit) and handshakes must roll back.
    {
        Sockets pair;Fd peer(pair.f[1]);
        std::atomic<int> handshakes{0},closes{0};
        {
            TrackedFd accepted(pair.f[0],&closes);
            bool enqueue_called=false;
            const bool queued=dispatch_connection(
                handshakes,
                []()->std::future<void>{throw std::system_error(std::make_error_code(std::errc::resource_unavailable_try_again));},
                [&]{accepted.n=-1;},
                [&](std::future<void>&&){enqueue_called=true;});
            check(!queued,"launch failure reports false");
            check(!enqueue_called,"launch failure skips enqueue");
            check(accepted.n>=0,"caller handle stays armed when launch fails");
            check(handshakes.load()==0,"launch failure rolls back handshakes");
        }
        check(closes.load()==1,"launch failure closes FD exactly once");
        check(handshakes.load()==0,"launch failure leaves handshakes at zero");
    }
    // Case 3: normal success transfers ownership and enqueues the worker future.
    {
        Sockets pair;Fd peer(pair.f[1]);
        std::atomic<int> handshakes{0},closes{0};
        std::vector<std::future<void>> workers;
        workers.reserve(16);
        {
            TrackedFd accepted(pair.f[0],&closes);
            const int native=accepted.n;
            const bool queued=dispatch_connection(
                handshakes,
                [&]{return std::async(std::launch::async,[native,&handshakes,&closes]{
                    TrackedFd owned(native,&closes);
                    --handshakes;
                });},
                [&]{accepted.n=-1;},
                [&](std::future<void>&& worker){workers.push_back(std::move(worker));});
            check(queued,"normal dispatch reports true");
            check(accepted.n==-1,"normal dispatch disarms caller handle");
        }
        check(workers.size()==1,"worker future is queued");
        workers.front().get();
        check(closes.load()==1,"normal dispatch closes FD exactly once");
        check(handshakes.load()==0,"normal dispatch releases handshake slot");
    }
}
}
int main(){try{
    std::signal(SIGPIPE,SIG_IGN);
    test_dispatch_connection();
    auto provider=std::make_shared<Provider>(Config::public_test());
    auto generate=[&]{return provider->generate_key(Algorithm::MlDsa44);};
    auto rootkey=generate(),otherkey=generate(),gatewaykey=generate(),a=generate(),b=generate(),c=generate();
    auto* root=cert(*provider,rootkey,rootkey,nullptr,true,1);auto* other=cert(*provider,otherkey,otherkey,nullptr,true,2);auto* gateway_cert=cert(*provider,gatewaykey,rootkey,root,false,3);
    auto client=[&](const Key& key,const Key& issuer,X509* ca,long serial){
        auto* leaf=cert(*provider,key,issuer,ca,false,serial);TlsConfig tls{Profile::Pq1,pem(leaf),pemkey(key),pem(root),"TEST_ONLY_GATEWAY"};X509_free(leaf);return std::make_shared<TlsContext>(provider,tls);};
    auto key_a=client(a,rootkey,root,4),key_b=client(b,rootkey,root,5),key_c=client(c,rootkey,root,6),stranger=client(b,otherkey,other,7);

    const char* home=getenv("HOME");if(!home)throw std::runtime_error("HOME required for a trusted test directory");
    std::string pattern=std::string(home)+"/btx-gateway-XXXXXX";if(!mkdtemp(pattern.data()))throw std::runtime_error("test directory creation");
    const std::filesystem::path dir(pattern);struct Cleanup{std::filesystem::path dir;~Cleanup(){std::error_code ec;std::filesystem::remove_all(dir,ec);}} cleanup{dir};
    write_file(dir/"cert.pem",pem(gateway_cert));write_file(dir/"key.pem",pemkey(gatewaykey));write_file(dir/"roots.pem",pem(root));X509_free(root);X509_free(other);X509_free(gateway_cert);
    std::filesystem::create_directory(dir/"policy");PolicyService policy(dir/"policy");

    const auto now=static_cast<std::int64_t>(std::time(nullptr));const std::string network(64,'a');
    auto spki=[&](const Key& key){return provider->hash(Digest::Sha384,provider->export_public_der(key));};
    auto peer=[&](const Key& key,std::uint64_t version,std::uint64_t epoch){return Enrollment{"org-peer","peer","custody","peer:9443","BTX",spki(key),version,epoch,now-60,now+3600,false};};
    const Enrollment server{"org-gateway","gateway","custody","gateway:9443","BTX",spki(gatewaykey),1,1,now-60,now+3600,false};
    auto client_trust=std::make_shared<TrustStore>();client_trust->replace(server.organization,1,{server});

    const auto snapshot_file=dir/"snapshot.json",authority_file=dir/"authority";
    auto snapshot=[&](std::uint64_t epoch,const std::vector<Enrollment>& entries){
        UniValue document(UniValue::VOBJ),rows(UniValue::VARR);for(const auto& e:entries)rows.push_back(row(e));
        document.pushKV("version",1);document.pushKV("organization","org-peer");document.pushKV("epoch",epoch);document.pushKV("expires_at",now+3600);document.pushKV("entries",rows);return canonical(document);};
    auto publish=[&](std::uint64_t epoch,const std::vector<Enrollment>& entries){
        const auto text=snapshot(epoch,entries);write_file(snapshot_file,text);
        write_file(authority_file,"BTXCE1\norg-peer\n"+std::to_string(epoch)+"\n"+hex(provider->hash(Digest::Sha384,bytes_of(text)))+"\n");return text;};
    publish(1,{peer(a,1,1)});

    UniValue config(UniValue::VOBJ),manifest(UniValue::VOBJ);
    config.pushKV("profile","PUBLIC_TEST");config.pushKV("network",network);config.pushKV("tls_qualification_id","TEST_ONLY_GATEWAY");config.pushKV("expected_peer",row(peer(a,1,1)));
    config.pushKV("certificate_file",(dir/"cert.pem").string());config.pushKV("private_key_file",(dir/"key.pem").string());config.pushKV("trust_roots_file",(dir/"roots.pem").string());
    config.pushKV("enrollment_snapshot",snapshot_file.string());config.pushKV("enrollment_state_file",(dir/"highwater").string());config.pushKV("enrollment_authority_checkpoint",authority_file.string());config.pushKV("enrollment_authority_uid",static_cast<std::int64_t>(geteuid()));
    config.pushKV("policy_socket",policy.path);config.pushKV("policy_uid",static_cast<std::int64_t>(geteuid()));config.pushKV("policy_gid",static_cast<std::int64_t>(getegid()));
    manifest.pushKV("version",1);manifest.pushKV("mode","PUBLIC_TEST");manifest.pushKV("gateway",config);write_file(dir/"gateway.json",manifest.write());
    auto gateway=std::make_shared<Gateway>((dir/"gateway.json").string());

    // One request per connection, as the shipped client does. Returns the
    // credential version that reached the policy service, or 0 when refused.
    auto ask=[&](const std::shared_ptr<TlsContext>& identity){
        std::uint64_t version=0;
        connection(gateway,[&](int fd){
            try{
                TlsChannel channel(identity,client_trust,server,network,fd,false);channel.handshake();channel.send(bytes_of(R"({"version":1,"request_id":"r1","method":"health","params":{}})"));
                auto raw=channel.receive();version=num(parse({raw.begin(),raw.end()}),"credential_version");
            }catch(const CryptoError&){}
        });
        return version;
    };
    check(ask(key_a)==1,"enrolled key is served");

    const auto current=publish(2,{peer(b,2,2)});
    check(ask(key_b)==2,"first connection with a rotated key is served without a restart");
    check(ask(key_a)==0,"replaced key is refused");

    write_file(snapshot_file,"{");
    check(ask(key_b)==0,"malformed snapshot stops admission");
    write_file(snapshot_file,snapshot(3,{peer(c,3,3)}));
    check(ask(key_c)==0,"snapshot without its authority checkpoint is not accepted");
    check(gateway->epoch==2&&gateway->expected_peer().credential_version==2,"rejected snapshots leave the accepted state in force");
    write_file(snapshot_file,current);
    check(ask(key_b)==2,"accepted state still serves once the snapshot is readable");

    publish(3,{peer(b,2,3)});
    connection(gateway,[&](int fd){writeall(fd,bytes_of("not a TLS client"));});
    check(ask(stranger)==0,"certificate under another root is refused");
    check(gateway->epoch==2,"peer without a trusted certificate cannot trigger a reload");
    check(ask(key_b)==2&&gateway->epoch==3,"first connection after a same-key renewal is served");

    auto future=peer(c,3,4);future.not_before=static_cast<std::int64_t>(std::time(nullptr))+5;publish(4,{future});
    check(ask(key_c)==0,"future-dated key is refused before activation");
    while(std::time(nullptr)<future.not_before)std::this_thread::sleep_for(std::chrono::milliseconds(100));
    check(ask(key_c)==3,"future-dated key is served once active without another publication");

    auto revoked=peer(c,3,5);revoked.revoked=true;publish(5,{revoked});
    check(ask(key_c)==0,"revoked key is refused");
    publish(6,{});
    check(ask(key_c)==0&&gateway->epoch==6,"empty snapshot authorizes no peer");
    check(policy.requests==5,"refused peers never reach the policy service");
    std::cout<<"PASS gateway enrollment checks="<<checks<<" profile=PUBLIC_TEST deployment_qualification=false\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL gateway: "<<e.what()<<'\n';return 1;}}
