// Copyright (c) 2026 The BTX developers. MIT license.
#include "tls_qualification.hpp"
#include "policy_socket.hpp"
#include "gateway_enrollment.hpp"
#include <btx/cryptocore/enrollment_state.hpp>
#include <btx/cryptocore/tls.hpp>
#include <algorithm>
#include <array>
#include <atomic>
#include <climits>
#include <csignal>
#include <vector>
#include <future>
#include <thread>
#if !defined(_WIN32)
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/un.h>
#endif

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
        auto raw=readfile(path,1024*1024,false,false);manifest=parse({raw.begin(),raw.end()});auto pc=config_from(manifest);
        if(pc.mode==Mode::Approved){raw=readfile(path,1024*1024,false,true);manifest=parse({raw.begin(),raw.end()});pc=config_from(manifest);}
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
        std::vector<Enrollment> entries;for(const auto& row:document["entries"].getValues())entries.push_back(enrollment(row));
        if(next==epoch){
            require(constant_time_equal(snapshot_hash,observed_hash),"enrollment snapshot equivocation");
            checkpoint->accept(expected.organization,next,observed_hash);
        } else {
            // Validate entries and advance the durable checkpoint before
            // replacing trust state so malformed snapshots never advance epoch.
            checkpoint->accept(expected.organization,next,observed_hash);
            // Install revocation even when no current peer remains. Keeping the
            // accepted epoch/hash in sync permits a future-dated enrolled key
            // to become usable later without treating the same file as replay.
            trust->replace(expected.organization,next,entries);epoch=next;snapshot_hash=std::move(observed_hash);
        }
        expected=SelectCurrentGatewayEnrollment(expected,entries,next,now);
    }
};
#if !defined(_WIN32)
sockaddr_in address(const UniValue& c){sockaddr_in addr{};addr.sin_family=AF_INET;auto port=num(c,"port");require(port>0&&port<65536,"port range");addr.sin_port=htons(port);require(inet_pton(AF_INET,str(c,"ip").c_str(),&addr.sin_addr)==1,"literal IPv4 required; no DNS fallback");return addr;}
int cloexec_socket(int domain){
#if defined(SOCK_CLOEXEC)
    int fd=socket(domain,SOCK_STREAM|SOCK_CLOEXEC,0);
#else
    int fd=socket(domain,SOCK_STREAM,0);
    if(fd>=0){int flags=fcntl(fd,F_GETFD);if(flags<0||fcntl(fd,F_SETFD,flags|FD_CLOEXEC)!=0){close(fd);return -1;}}
#endif
#if defined(SO_NOSIGPIPE)
    if(fd>=0){int one=1;if(setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&one,sizeof(one))!=0){close(fd);return -1;}}
#endif
    return fd;
}
void writeall(int fd,ByteView b){std::size_t p=0;while(p<b.size()){
#if defined(MSG_NOSIGNAL)
    auto n=send(fd,b.data()+p,b.size()-p,MSG_NOSIGNAL);
#else
    auto n=send(fd,b.data()+p,b.size()-p,0);
#endif
    if(n<0&&errno==EINTR)continue;require(n>0,"IPC write");p+=static_cast<std::size_t>(n);}}
Bytes readexact(int fd,std::size_t count){Bytes b(count);std::size_t p=0;while(p<count){auto n=recv(fd,b.data()+p,count-p,0);if(n<0&&errno==EINTR)continue;require(n>0,"IPC read");p+=static_cast<std::size_t>(n);}return b;}
#endif
void request_shape(ByteView bytes){auto v=parse({bytes.begin(),bytes.end()});shape(v,{"version","request_id","method","params"});require(num(v,"version")==1&&v["params"].isObject(),"typed request required");
    static const std::set<std::string> allowed{"health","authorize","prepare","approve","sign","status","cancel"};require(allowed.count(str(v,"method")),"remote method not allowed");require(!str(v,"request_id").empty()&&str(v,"request_id").size()<=96,"request id");}
Bytes local_call(const UniValue& c,ByteView original,const ChannelEvidence& channel){
    request_shape(original);auto message=parse({original.begin(),original.end()});
    UniValue transport(UniValue::VOBJ);transport.pushKV("source","NATIVE_PQ_TLS");transport.pushKV("profile_id",channel.profile);transport.pushKV("organization",channel.organization);transport.pushKV("node",channel.node);transport.pushKV("service",channel.service);transport.pushKV("endpoint",channel.endpoint);transport.pushKV("application",channel.application);transport.pushKV("spki_sha384",hex(channel.spki_sha384));transport.pushKV("credential_version",channel.credential_version);transport.pushKV("revocation_epoch",channel.revocation_epoch);transport.pushKV("exporter_b64",b64(channel.exporter));transport.pushKV("provider_approved",channel.provider_approved);transport.pushKV("tls_qualification_id",str(c,"tls_qualification_id"));message.pushKV("transport",transport);auto encoded=message.write();ByteView request=bytes_of(encoded);
    require(request.size()<=TlsChannel::MAX_FRAME+16*1024,"gateway transport evidence overhead limit");
#if defined(_WIN32)
    const int native=ConnectPolicySocket(str(c,"policy_socket"),num(c,"policy_uid"),num(c,"policy_gid"));
    struct Closer{int n;~Closer(){if(n>=0)closesocket(static_cast<SOCKET>(n));}} fd{native};
    auto sendall=[&](ByteView b){std::size_t p=0;while(p<b.size()){auto n=send(static_cast<SOCKET>(fd.n),reinterpret_cast<const char*>(b.data()+p),static_cast<int>(b.size()-p),0);require(n>0,"IPC write");p+=static_cast<std::size_t>(n);}};
    auto readn=[&](std::size_t count){Bytes b(count);std::size_t p=0;while(p<count){auto n=recv(static_cast<SOCKET>(fd.n),reinterpret_cast<char*>(b.data()+p),static_cast<int>(count-p),0);require(n>0,"IPC read");p+=static_cast<std::size_t>(n);}return b;};
    Bytes header;for(int i=3;i>=0;--i)header.push_back(request.size()>>(i*8));sendall(header);sendall(request);auto h=readn(4);std::size_t n=0;for(auto b:h)n=(n<<8)|b;require(n>0&&n<=TlsChannel::MAX_FRAME,"policy reply limit");return readn(n);
#else
    Fd fd(ConnectPolicySocket(str(c,"policy_socket"),num(c,"policy_uid"),num(c,"policy_gid")));
    Bytes header;for(int i=3;i>=0;--i)header.push_back(request.size()>>(i*8));writeall(fd.n,header);writeall(fd.n,request);auto h=readexact(fd.n,4);std::size_t n=0;for(auto b:h)n=(n<<8)|b;require(n>0&&n<=TlsChannel::MAX_FRAME,"policy reply limit");return readexact(fd.n,n);
#endif
}
void serve_connection(std::shared_ptr<Gateway> gateway,int socket,std::atomic<int>* handshakes){
#if defined(_WIN32)
    struct Closer{SOCKET n;~Closer(){if(n!=INVALID_SOCKET)closesocket(n);}} fd{static_cast<SOCKET>(socket)};const int native=socket;
#else
    Fd fd(socket);const int native=fd.n;
#endif
    bool handshake_slot=handshakes!=nullptr;
    try{
        TlsChannel channel(gateway->context,gateway->trust,gateway->expected_peer(),str(gateway->config,"network"),native,true,std::chrono::seconds(30));
        // Read the current publication before the enrollment check, so a rotated
        // or renewed credential works on its first connection. Reloading is not
        // cheap, so it waits until TLS has verified the peer certificate.
        channel.handshake([&]{gateway->reload();return gateway->expected_peer();});
        if(handshake_slot){--(*handshakes);handshake_slot=false;}
        for(int i=0;i<32&&!stopped;++i){gateway->reload();channel.check_authorized();auto request=channel.receive();gateway->reload();channel.check_authorized();auto reply=local_call(gateway->config,request,channel.evidence());gateway->reload();channel.check_authorized();channel.send(reply);}
    }catch(const std::exception&){/* Close without revealing provider/policy details to unauthenticated peers. */}
    if(handshake_slot)--(*handshakes);
}
template<class Launch,class Disarm,class Enqueue>
bool dispatch_connection(std::atomic<int>& handshakes,Launch&& launch,Disarm&& disarm,Enqueue&& enqueue){
    ++handshakes;
    std::future<void> worker;
    try{
        worker=launch();
    }catch(const std::exception&){
        --handshakes;
        return false;
    }
    // Ownership of both the socket and the handshake slot now belongs to the
    // launched worker. Disarm the caller's handle before enqueuing so a failure
    // while storing the future cannot double-close the FD or underflow handshakes.
    disarm();
    try{
        enqueue(std::move(worker));
    }catch(const std::exception&){
        return false;
    }
    return true;
}
#if defined(_WIN32)
std::string local_listener_path(const UniValue& config){
    const auto policy=utf8_path(str(config,"policy_socket"));
    require(policy.is_absolute()&&policy.lexically_normal()==policy,"canonical absolute policy socket path required");
    const auto wide=policy.wstring();require(!(wide.size()>=2&&wide[0]==L'\\'&&wide[1]==L'\\'),"local policy socket path required");
    auto listen=policy;listen.replace_filename("gateway.sock");
    require(listen.is_absolute()&&listen.lexically_normal()==listen,"local gateway listener path required");
    const auto encoded=listen.u8string();return std::string(reinterpret_cast<const char*>(encoded.data()),encoded.size());
}
int narrow_socket(SOCKET sock){require(sock!=INVALID_SOCKET&&static_cast<std::uint64_t>(sock)<=static_cast<std::uint64_t>(INT_MAX),"socket handle");return static_cast<int>(sock);}
#endif
}
#ifndef BTX_CRYPTOCORE_GATEWAY_NO_MAIN
int main(int argc,char**argv){try{
    require(argc==4&&(std::string(argv[1])=="server"||std::string(argv[1])=="client")&&std::string(argv[2])=="--manifest","usage: btx-cryptocore-gateway server|client --manifest ABSOLUTE_PATH");
    unsetenv("OPENSSL_CONF");unsetenv("OPENSSL_CONF_INCLUDE");unsetenv("OPENSSL_MODULES");unsetenv("OPENSSL_ENGINES");
#if !defined(_WIN32)
    std::signal(SIGPIPE,SIG_IGN);
#endif
#if !defined(_WIN32)
    struct sigaction sa{};sa.sa_handler=stop;sigemptyset(&sa.sa_mask);sa.sa_flags=0;sigaction(SIGTERM,&sa,nullptr);sigaction(SIGINT,&sa,nullptr);
#else
    std::signal(SIGTERM,stop);std::signal(SIGINT,stop);
#endif
    auto gateway=std::make_shared<Gateway>(argv[3]);
#if defined(_WIN32)
    ensure_winsock();
#if !defined(AF_UNIX)
    (void)gateway;bad("Windows gateway requires AF_UNIX; refusing to bind a public address");
#else
    const auto path=local_listener_path(gateway->config);sockaddr_un addr{};addr.sun_family=AF_UNIX;require(path.size()+1<sizeof(addr.sun_path),"gateway socket path too long");std::copy(path.begin(),path.end(),addr.sun_path);
    const SOCKET raw=socket(AF_UNIX,SOCK_STREAM,0);require(raw!=INVALID_SOCKET,"AF_UNIX socket");SetHandleInformation(reinterpret_cast<HANDLE>(raw),HANDLE_FLAG_INHERIT,0);
    struct Listen{SOCKET n;~Listen(){if(n!=INVALID_SOCKET)closesocket(n);}} fd{raw};
    if(std::string(argv[1])=="client"){
        u_long one=1;require(ioctlsocket(fd.n,FIONBIO,&one)==0,"client socket mode");int rc=connect(fd.n,reinterpret_cast<sockaddr*>(&addr),sizeof(addr));
        if(rc!=0){const int err=WSAGetLastError();require(err==WSAEWOULDBLOCK||err==WSAEINPROGRESS||err==WSAEINVAL,"connect rejected");WSAPOLLFD pol{fd.n,POLLOUT,0};require(WSAPoll(&pol,1,10000)>0,"connect timeout");int soerr=0;int n=sizeof(soerr);require(getsockopt(fd.n,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&soerr),&n)==0&&soerr==0,"connect failed");}
        one=0;require(ioctlsocket(fd.n,FIONBIO,&one)==0,"client socket mode");const int native=narrow_socket(fd.n);
        gateway->reload();TlsChannel channel(gateway->context,gateway->trust,gateway->expected_peer(),str(gateway->config,"network"),native,false);channel.handshake();
        Bytes request;std::array<char,65536> buf{};while(std::cin){std::cin.read(buf.data(),buf.size());auto n=std::cin.gcount();require(request.size()+static_cast<std::size_t>(n)<=TlsChannel::MAX_FRAME,"request limit");request.insert(request.end(),buf.begin(),buf.begin()+n);}request_shape(request);
        gateway->reload();channel.check_authorized();channel.send(request);auto reply=channel.receive();gateway->reload();channel.check_authorized();std::cout.write(reinterpret_cast<const char*>(reply.data()),reply.size());std::cout<<'\n';return 0;
    }
    require(bind(fd.n,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))==0&&listen(fd.n,16)==0,"listen failed");
    std::vector<std::future<void>> workers;
    workers.reserve(16);
    std::atomic<int> handshakes{0};
    while(!stopped){
        for(auto it=workers.begin();it!=workers.end();)if(it->wait_for(std::chrono::milliseconds(0))==std::future_status::ready){it->get();it=workers.erase(it);}else ++it;
        WSAPOLLFD pol{fd.n,POLLIN,0};if(WSAPoll(&pol,1,200)<=0)continue;SOCKET client=accept(fd.n,nullptr,nullptr);if(client==INVALID_SOCKET)continue;
        struct ClientCloser{SOCKET n;~ClientCloser(){if(n!=INVALID_SOCKET)closesocket(n);}SOCKET release(){SOCKET out=n;n=INVALID_SOCKET;return out;}} accepted{client};
        if(handshakes.load()>=8||workers.size()>=16)continue;
        SetHandleInformation(reinterpret_cast<HANDLE>(client),HANDLE_FLAG_INHERIT,0);
        try{
            const int native=narrow_socket(accepted.n);
            dispatch_connection(
                handshakes,
                [&]{return std::async(std::launch::async,[gateway,native,&handshakes]{serve_connection(gateway,native,&handshakes);});},
                [&]{accepted.release();},
                [&](std::future<void>&& worker){workers.push_back(std::move(worker));});
        }catch(const std::exception&){}
    }
    for(auto& worker:workers)worker.get();return 0;
#endif
#else
    auto addr=address(gateway->config);
    Fd fd(cloexec_socket(AF_INET));require(fd.n>=0,"TCP socket");
    if(std::string(argv[1])=="client"){
        int flags=fcntl(fd.n,F_GETFL);require(flags>=0&&fcntl(fd.n,F_SETFL,flags|O_NONBLOCK)==0,"client socket mode");int rc=connect(fd.n,reinterpret_cast<sockaddr*>(&addr),sizeof(addr));if(rc!=0){require(errno==EINPROGRESS,"connect rejected");pollfd pol{fd.n,POLLOUT,0};require(poll(&pol,1,10000)>0,"connect timeout");int err=0;socklen_t n=sizeof(err);require(getsockopt(fd.n,SOL_SOCKET,SO_ERROR,&err,&n)==0&&err==0,"connect failed");}
        gateway->reload();TlsChannel channel(gateway->context,gateway->trust,gateway->expected_peer(),str(gateway->config,"network"),fd.n,false);channel.handshake();
        Bytes request;std::array<char,65536> buf{};while(std::cin){std::cin.read(buf.data(),buf.size());auto n=std::cin.gcount();require(request.size()+static_cast<std::size_t>(n)<=TlsChannel::MAX_FRAME,"request limit");request.insert(request.end(),buf.begin(),buf.begin()+n);}request_shape(request);
        // Reading stdin can outlive the enrollment snapshot. Refresh both
        // qualification and authority immediately before releasing plaintext,
        // then recheck the response before exposing it to the caller.
        gateway->reload();channel.check_authorized();channel.send(request);auto reply=channel.receive();gateway->reload();channel.check_authorized();std::cout.write(reinterpret_cast<const char*>(reply.data()),reply.size());std::cout<<'\n';return 0;
    }
    int reuse=1;setsockopt(fd.n,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse));require(bind(fd.n,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))==0&&listen(fd.n,16)==0,"listen failed");
    std::vector<std::future<void>> workers;
    workers.reserve(16);
    std::atomic<int> handshakes{0};
    while(!stopped){
        for(auto it=workers.begin();it!=workers.end();)if(it->wait_for(std::chrono::milliseconds(0))==std::future_status::ready){it->get();it=workers.erase(it);}else ++it;
        pollfd pol{fd.n,POLLIN,0};if(poll(&pol,1,200)<=0)continue;int client=accept(fd.n,nullptr,nullptr);if(client<0)continue;
        Fd accepted(client);
        if(handshakes.load()>=8||workers.size()>=16)continue;
        fcntl(accepted.n,F_SETFD,FD_CLOEXEC);
        const int native=accepted.n;
        dispatch_connection(
            handshakes,
            [&]{return std::async(std::launch::async,[gateway,native,&handshakes]{serve_connection(gateway,native,&handshakes);});},
            [&]{accepted.n=-1;},
            [&](std::future<void>&& worker){workers.push_back(std::move(worker));});
    }
    for(auto& worker:workers)worker.get();return 0;
#endif
}catch(const std::exception& e){std::cerr<<"CryptoCore gateway rejected: "<<e.what()<<'\n';return 1;}}

#endif
