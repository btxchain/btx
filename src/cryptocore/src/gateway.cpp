// Copyright (c) 2026 The BTX developers. MIT license.
#include "tls_qualification.hpp"
#include "policy_socket.hpp"
#include "gateway_enrollment.hpp"
#include <btx/cryptocore/enrollment_state.hpp>
#include <btx/cryptocore/tls.hpp>
#include <arpa/inet.h>
#include <csignal>
#include <future>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <thread>

namespace {
volatile std::sig_atomic_t stopped=0;
void stop(int){stopped=1;}
Enrollment enrollment(const UniValue& e){
    shape(e,{"organization","node","service","endpoint","application","spki_sha384_b64","credential_version","revocation_epoch","not_before","not_after","revoked"});
    require(e["revoked"].isBool(),"revocation bool");return {str(e,"organization"),str(e,"node"),str(e,"service"),str(e,"endpoint"),str(e,"application"),field(e,"spki_sha384_b64",48),num(e,"credential_version"),num(e,"revocation_epoch"),static_cast<std::int64_t>(num(e,"not_before")),static_cast<std::int64_t>(num(e,"not_after")),e["revoked"].get_bool()};
}
std::string readtext(const std::string& file,bool secret=false,bool root_only=false){
    auto b=readfile(file,1024*1024,secret,root_only);
    struct Wipe {Bytes& bytes;bool sensitive;~Wipe(){if(sensitive)OPENSSL_cleanse(bytes.data(),bytes.size());}} wipe{b,secret};
    return {b.begin(),b.end()};
}
struct WipeText {std::string& text;~WipeText(){OPENSSL_cleanse(text.data(),text.size());}};
struct Gateway {
    UniValue manifest, config;
    std::shared_ptr<Provider> provider;
    std::shared_ptr<TlsContext> context;
    std::shared_ptr<TrustStore> trust=std::make_shared<TrustStore>();
    Enrollment expected;
    std::mutex mutex;
    std::uint64_t epoch=0;
    Bytes snapshot_hash;
    std::string certificate_pem, roots_pem;
    std::unique_ptr<EnrollmentCheckpoint> checkpoint;
    explicit Gateway(const std::string& path){
        manifest=parse(readtext(path));auto pc=config_from(manifest);if(pc.mode==Mode::Approved)(void)readfile(path,1024*1024,false,true);
        provider=std::make_shared<Provider>(pc);config=manifest["gateway"];require(config.isObject(),"gateway config missing");
        expected=enrollment(config["expected_peer"]);auto id=str(config,"profile");Profile profile;
        if(id=="BTX-PQ1-FIPS-V1")profile=Profile::Pq1Approved;else if(id=="BTX-PQ1-HIGH-V1")profile=Profile::HighApproved;else if(id=="PUBLIC_TEST"&&provider->mode()==Mode::PublicTest)profile=Profile::Pq1;else bad("gateway profile rejected");
        TlsConfig tc{profile,readtext(str(config,"certificate_file")),{},readtext(str(config,"trust_roots_file"),false,provider->mode()==Mode::Approved),str(config,"tls_qualification_id")};
        tc.private_key_pem=readtext(str(config,"private_key_file"),true);WipeText wipe_key{tc.private_key_pem};
        certificate_pem=tc.certificate_pem;roots_pem=tc.trust_roots_pem;
        checkpoint=std::make_unique<EnrollmentCheckpoint>(str(config,"enrollment_state_file"),str(config,"enrollment_authority_checkpoint"),num(config,"enrollment_authority_uid"),provider->mode()==Mode::Approved);
        qualify();
        context=std::make_shared<TlsContext>(provider,tc);reload();
    }
    static Config config_from(const UniValue& m){return ::config(m);}
    void qualify(){ValidateTlsQualification(*provider,manifest,config,certificate_pem,roots_pem);}
    Enrollment expected_peer(){std::lock_guard lock(mutex);return expected;}
    void reload(){
        std::lock_guard lock(mutex);qualify();auto raw=read_authority_file(str(config,"enrollment_snapshot"),num(config,"enrollment_authority_uid"));auto document=parse({raw.begin(),raw.end()});shape(document,{"version","organization","epoch","expires_at","entries"});
        const auto now=std::time(nullptr);
        require(now>=0&&num(document,"version")==1&&str(document,"organization")==expected.organization&&num(document,"expires_at")>static_cast<std::uint64_t>(now)&&document["entries"].isArray()&&document["entries"].size()<=4096,"enrollment snapshot stale/mismatched");
        auto next=num(document,"epoch");require(next>=epoch&&next>=expected.revocation_epoch,"enrollment epoch rollback");
        auto observed_hash=provider->hash(Digest::Sha384,bytes_of(canonical(document)));
        checkpoint->accept(expected.organization,next,observed_hash);
        std::vector<Enrollment> entries;for(const auto& row:document["entries"].getValues())entries.push_back(enrollment(row));
        if(next==epoch)require(constant_time_equal(snapshot_hash,observed_hash),"enrollment snapshot equivocation");
        else {
            // Install revocation even when no current peer remains. Keeping the
            // accepted epoch/hash in sync permits a future-dated enrolled key
            // to become usable later without treating the same file as replay.
            trust->replace(expected.organization,next,entries);epoch=next;snapshot_hash=std::move(observed_hash);
        }
        expected=SelectCurrentGatewayEnrollment(expected,entries,next,now);
    }
};
sockaddr_in address(const UniValue& c){sockaddr_in addr{};addr.sin_family=AF_INET;auto port=num(c,"port");require(port>0&&port<65536,"port range");addr.sin_port=htons(port);require(inet_pton(AF_INET,str(c,"ip").c_str(),&addr.sin_addr)==1,"literal IPv4 required; no DNS fallback");return addr;}
void writeall(int fd,ByteView b){std::size_t p=0;while(p<b.size()){auto n=send(fd,b.data()+p,b.size()-p,MSG_NOSIGNAL);if(n<0&&errno==EINTR)continue;require(n>0,"IPC write");p+=n;}}
Bytes readexact(int fd,std::size_t count){Bytes b(count);std::size_t p=0;while(p<count){auto n=recv(fd,b.data()+p,count-p,0);if(n<0&&errno==EINTR)continue;require(n>0,"IPC read");p+=n;}return b;}
void request_shape(ByteView bytes){auto v=parse({bytes.begin(),bytes.end()});shape(v,{"version","request_id","method","params"});require(num(v,"version")==1&&v["params"].isObject(),"typed request required");
    static const std::set<std::string> allowed{"health","authorize","prepare","approve","sign","status","cancel"};require(allowed.count(str(v,"method")),"remote method not allowed");require(!str(v,"request_id").empty()&&str(v,"request_id").size()<=96,"request id");}
Bytes local_call(const UniValue& c,ByteView original,const ChannelEvidence& channel){
    request_shape(original);auto message=parse({original.begin(),original.end()});
    UniValue transport(UniValue::VOBJ);transport.pushKV("source","NATIVE_PQ_TLS");transport.pushKV("profile_id",channel.profile);transport.pushKV("organization",channel.organization);transport.pushKV("node",channel.node);transport.pushKV("service",channel.service);transport.pushKV("endpoint",channel.endpoint);transport.pushKV("application",channel.application);transport.pushKV("spki_sha384",hex(channel.spki_sha384));transport.pushKV("credential_version",channel.credential_version);transport.pushKV("revocation_epoch",channel.revocation_epoch);transport.pushKV("exporter_b64",b64(channel.exporter));transport.pushKV("provider_approved",channel.provider_approved);transport.pushKV("tls_qualification_id",str(c,"tls_qualification_id"));message.pushKV("transport",transport);auto encoded=message.write();ByteView request=bytes_of(encoded);
    require(request.size()<=TlsChannel::MAX_FRAME+16*1024,"gateway transport evidence overhead limit");
    Fd fd(ConnectPolicySocket(str(c,"policy_socket"),num(c,"policy_uid"),num(c,"policy_gid")));
    Bytes header;for(int i=3;i>=0;--i)header.push_back(request.size()>>(i*8));writeall(fd.n,header);writeall(fd.n,request);auto h=readexact(fd.n,4);std::size_t n=0;for(auto b:h)n=(n<<8)|b;require(n>0&&n<=TlsChannel::MAX_FRAME,"policy reply limit");return readexact(fd.n,n);
}
void serve_connection(std::shared_ptr<Gateway> gateway,int socket){
    Fd fd(socket);try{
        gateway->reload();TlsChannel channel(gateway->context,gateway->trust,gateway->expected_peer(),str(gateway->config,"network"),fd.n,true,std::chrono::seconds(30));channel.handshake();
        for(int i=0;i<32&&!stopped;++i){gateway->reload();channel.check_authorized();auto request=channel.receive();gateway->reload();channel.check_authorized();auto reply=local_call(gateway->config,request,channel.evidence());gateway->reload();channel.check_authorized();channel.send(reply);}
    }catch(const std::exception&){/* Close without revealing provider/policy details to unauthenticated peers. */}
}
}
#ifndef BTX_CRYPTOCORE_GATEWAY_NO_MAIN
int main(int argc,char**argv){try{
    require(argc==4&&(std::string(argv[1])=="server"||std::string(argv[1])=="client")&&std::string(argv[2])=="--manifest","usage: btx-cryptocore-gateway server|client --manifest ABSOLUTE_PATH");
    unsetenv("OPENSSL_CONF");unsetenv("OPENSSL_CONF_INCLUDE");unsetenv("OPENSSL_MODULES");unsetenv("OPENSSL_ENGINES");
    std::signal(SIGPIPE,SIG_IGN);std::signal(SIGTERM,stop);std::signal(SIGINT,stop);auto gateway=std::make_shared<Gateway>(argv[3]);auto addr=address(gateway->config);
    Fd fd(socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0));require(fd.n>=0,"TCP socket");
    if(std::string(argv[1])=="client"){
        int flags=fcntl(fd.n,F_GETFL);require(flags>=0&&fcntl(fd.n,F_SETFL,flags|O_NONBLOCK)==0,"client socket mode");int rc=connect(fd.n,reinterpret_cast<sockaddr*>(&addr),sizeof(addr));if(rc!=0){require(errno==EINPROGRESS,"connect rejected");pollfd pol{fd.n,POLLOUT,0};require(poll(&pol,1,10000)>0,"connect timeout");int err=0;socklen_t n=sizeof(err);require(getsockopt(fd.n,SOL_SOCKET,SO_ERROR,&err,&n)==0&&err==0,"connect failed");}
        gateway->reload();TlsChannel channel(gateway->context,gateway->trust,gateway->expected_peer(),str(gateway->config,"network"),fd.n,false);channel.handshake();
        Bytes request;std::array<char,65536> buf{};while(std::cin){std::cin.read(buf.data(),buf.size());auto n=std::cin.gcount();require(request.size()+n<=TlsChannel::MAX_FRAME,"request limit");request.insert(request.end(),buf.begin(),buf.begin()+n);}request_shape(request);
        // Reading stdin can outlive the enrollment snapshot. Refresh both
        // qualification and authority immediately before releasing plaintext,
        // then recheck the response before exposing it to the caller.
        gateway->reload();channel.check_authorized();channel.send(request);auto reply=channel.receive();gateway->reload();channel.check_authorized();std::cout.write(reinterpret_cast<const char*>(reply.data()),reply.size());std::cout<<'\n';return 0;
    }
    int reuse=1;setsockopt(fd.n,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse));require(bind(fd.n,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))==0&&listen(fd.n,16)==0,"listen failed");
    std::vector<std::future<void>> workers;
    while(!stopped){
        for(auto it=workers.begin();it!=workers.end();)if(it->wait_for(std::chrono::milliseconds(0))==std::future_status::ready){it->get();it=workers.erase(it);}else ++it;
        pollfd pol{fd.n,POLLIN,0};if(poll(&pol,1,200)<=0)continue;int client=accept(fd.n,nullptr,nullptr);if(client<0)continue;if(workers.size()>=8){close(client);continue;}fcntl(client,F_SETFD,FD_CLOEXEC);workers.push_back(std::async(std::launch::async,serve_connection,gateway,client));
    }
    for(auto& worker:workers)worker.get();return 0;
}catch(const std::exception& e){std::cerr<<"CryptoCore gateway rejected: "<<e.what()<<'\n';return 1;}}

#endif
