// Copyright (c) 2026 The BTX developers. MIT license.
#include <swapnet/private_router.h>
#include <swapnet/pq_session.h>
#include <univalue.h>
#include <arpa/inet.h>
#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <deque>
#include <ctime>
#include <fcntl.h>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <set>
#include <stdexcept>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
using namespace btx::cryptocore;
namespace swapnet {
namespace {
constexpr std::size_t kMaxPendingHandshakes = 8;
void check(bool ok,const char* message) { if(!ok) throw std::runtime_error(message); }
struct Socket {
    int fd{-1};
    explicit Socket(int value=-1):fd(value){}
    ~Socket(){if(fd>=0)close(fd);}
    Socket(const Socket&)=delete;
    Socket& operator=(const Socket&)=delete;
};
sockaddr_in address(const PrivateEndpoint& p) {
    sockaddr_in result{}; result.sin_family=AF_INET;result.sin_port=htons(p.port);
    check(p.port>0&&inet_pton(AF_INET,p.ip.c_str(),&result.sin_addr)==1,
          "SwapNet private endpoint requires literal IPv4 and a port");
    return result;
}
void nonblocking(int fd) {
    const int flags=fcntl(fd,F_GETFL);
    check(flags>=0&&fcntl(fd,F_SETFL,flags|O_NONBLOCK)==0&&fcntl(fd,F_SETFD,FD_CLOEXEC)==0,
          "SwapNet private socket mode");
}
bool json_tree(const UniValue& value,unsigned depth=0) {
    if(depth>24)return false;
    if(value.isObject()){
        std::set<std::string> seen;
        for(const auto& key:value.getKeys())if(!seen.insert(key).second||!json_tree(value[key],depth+1))return false;
    } else if(value.isArray()) {
        if(value.size()>8192)return false;
        for(const auto& item:value.getValues())if(!json_tree(item,depth+1))return false;
    }
    return true;
}
}
bool PrivateRouter::FinancialCommand(const std::string& c) {
    return c=="swrfq"||c=="swquote"||c=="swterms"||c=="swreceipt"||c=="swcap"||c=="sworeq";
}
bool PrivateRouter::EnvelopeScope(const std::string& network,const std::string& sender,
                                  const std::string& recipient,const std::string& command,
                                  const std::string& payload) {
    if(!PrivateSession::Allowed(command)||payload.empty()||payload.size()>Transport::MAX_FRAME||
       payload.find('\0')!=std::string::npos)return false;
    if(!FinancialCommand(command))return true; // Explicitly public discovery records only.
    UniValue document;
    if(!document.read(payload)||!document.isObject()||!json_tree(document))return false;
    if(command=="swcap")return document["network"].isStr()&&document["network"].get_str()==network;
    if(!document["hops"].isNum()||document["hops"].getValStr()!="0")return false;
    const auto& signed_packet=document["packet"];
    if(!signed_packet["signature"].isStr()||signed_packet["signature"].get_str().rfind("BTXCCSIG1:",0)!=0)return false;
    const auto& body=signed_packet["body"];
    if(!body.isObject()||!body["network"].isStr()||body["network"].get_str()!=network||
       !body["sender"].isStr()||body["sender"].get_str()!=sender||!body["recipient"].isStr())return false;
    // Only RFQ discovery may deliberately address all enrolled private peers.
    // Terms, quotations, settlement/recovery and public-offer requests are direct.
    return body["recipient"].get_str()==recipient||
        (command=="swrfq"&&body["recipient"].get_str()=="*"&&body["kind"].isStr()&&body["kind"].get_str()=="rfq");
}
struct PrivateRouter::Impl {
    struct HandshakeAttempt {
        int fd{-1}; // Protected by Impl::mutex; cleared before close() so shutdown() never hits a reused fd.
        std::atomic<bool> done{false};
        std::thread worker;
    };
    struct ReadySession {
        int fd{-1};
        std::unique_ptr<TlsChannel> channel;
        std::unique_ptr<PrivateSession> wire; // References *channel; declared after channel so destroyed first.
        Enrollment expected;
    };
    struct Peer {
        PrivateEndpoint endpoint;
        std::thread worker;
        int listener{-1};
        int active{-1}; // Protected by mutex; shutdown never closes a reused fd.
        bool admitted{false};
        Enrollment authenticated_peer;
        std::deque<Frame> out;
        std::mutex refresh_mutex; // Never acquired while holding Impl::mutex.
        std::list<std::unique_ptr<HandshakeAttempt>> pending;
        std::optional<ReadySession> ready;
        explicit Peer(PrivateEndpoint e):endpoint(std::move(e)){}
        ~Peer(){if(listener>=0)close(listener);}
    };
    std::string network,local,settlement_policy;
    std::map<PeerId,std::unique_ptr<Peer>> peers;
    mutable std::mutex mutex;
    std::deque<Frame> in;
    std::atomic<bool> stop{true};
    bool started{false};
    std::uint64_t reconnects{0},rejected{0};
    Impl(std::string n,std::string l,std::vector<PrivateEndpoint> eps):network(std::move(n)),local(std::move(l)) {
        check(network.size()==64&&std::all_of(network.begin(),network.end(),[](char c){return(c>='0'&&c<='9')||(c>='a'&&c<='f');}),"SwapNet private network rejected");
        check(!local.empty()&&local.size()<=256&&local.find('\0')==std::string::npos&&!eps.empty()&&eps.size()<=32,
              "SwapNet private identities/endpoints rejected");
        std::set<std::string> identities;std::set<std::pair<std::string,std::uint16_t>> listeners;
        for(auto& e:eps){
            check(e.peer>=PRIVATE_PEER_BASE&&e.peer<PRIVATE_PEER_BASE+65536&&!e.identity.empty()&&
                  e.identity.size()<=256&&e.identity!=local&&e.identity.find('\0')==std::string::npos&&
                  e.context&&e.trust&&e.refresh&&identities.insert(e.identity).second&&!peers.count(e.peer),
                  "SwapNet private endpoint identity collision");
            (void)address(e);
            check(!e.listen||listeners.insert({e.ip,e.port}).second,"SwapNet private listener collision");
            peers.emplace(e.peer,std::make_unique<Peer>(std::move(e)));
        }
    }
    Enrollment refresh_peer(Peer& peer) {
        std::lock_guard lock(peer.refresh_mutex);
        return peer.endpoint.refresh();
    }
    void reap_finished(Peer& peer) {
        std::list<std::unique_ptr<HandshakeAttempt>> finished;
        {
            std::lock_guard lock(mutex);
            for(auto it=peer.pending.begin();it!=peer.pending.end();){
                if((*it)->done.load(std::memory_order_acquire)){
                    auto next=std::next(it);
                    finished.splice(finished.end(),peer.pending,it);
                    it=next;
                }else{
                    ++it;
                }
            }
        }
        for(auto& h:finished){
            if(h->worker.joinable())h->worker.join();
        }
    }
    void abort_and_join_pending(Peer& peer) {
        std::list<std::unique_ptr<HandshakeAttempt>> all;
        {
            std::lock_guard lock(mutex);
            for(auto& h:peer.pending){
                if(h->fd>=0)::shutdown(h->fd,SHUT_RDWR);
            }
            all.splice(all.end(),peer.pending);
        }
        for(auto& h:all){
            if(h->worker.joinable())h->worker.join();
        }
    }
    void discard_ready(Peer& peer) {
        std::optional<ReadySession> stale;
        {
            std::lock_guard lock(mutex);
            if(peer.ready.has_value()){
                stale=std::move(peer.ready);
                peer.ready.reset();
            }
        }
        if(stale.has_value()){
            Socket sock(stale->fd);
            stale->wire.reset();
            stale->channel.reset();
        }
    }
    int connect_peer(const Peer& peer) {
        Socket socket(::socket(AF_INET,SOCK_STREAM,0));check(socket.fd>=0,"SwapNet private TCP socket");
        nonblocking(socket.fd);const auto addr=address(peer.endpoint);
        const int result=::connect(socket.fd,reinterpret_cast<const sockaddr*>(&addr),sizeof(addr));
        if(result!=0){
            check(errno==EINPROGRESS,"SwapNet private connect rejected");
            auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(3);
            bool ready=false;
            while(!stop&&std::chrono::steady_clock::now()<deadline){
                pollfd p{socket.fd,POLLOUT,0};const int rc=poll(&p,1,100);
                if(rc<0&&errno==EINTR)continue;
                if(rc>0){ready=true;break;}
            }
            check(ready&&!stop,"SwapNet private connect timeout");
            int error=0;socklen_t size=sizeof(error);
            check(getsockopt(socket.fd,SOL_SOCKET,SO_ERROR,&error,&size)==0&&error==0,
                  "SwapNet private connect unavailable");
        }
        const int result_fd=socket.fd;socket.fd=-1;return result_fd;
    }
    void serve_authenticated(Peer& peer,TlsChannel& channel,PrivateSession& wire,int fd) {
        while(!stop){
            (void)refresh_peer(peer);channel.check_authorized();
            for(unsigned n=0;n<8;++n){
                std::optional<Frame> frame;
                {std::lock_guard lock(mutex);if(peer.out.empty())break;frame=std::move(peer.out.front());peer.out.pop_front();}
                // Delivery is only proven by the application's signed ACK; its
                // durable outbox retries the same financial operation after loss.
                wire.Send(frame->command,bytes_of(frame->payload));
            }
            pollfd p{fd,POLLIN,0};int rc=SSL_pending(channel.native_handle())>0?1:poll(&p,1,100);
            if(rc<0&&errno==EINTR)continue;
            check(rc>=0,"SwapNet private poll");
            if(rc>0){
                auto [command,payload]=wire.Receive();
                std::string text(payload.begin(),payload.end());
                check(EnvelopeScope(network,peer.endpoint.identity,local,command,text),
                      "SwapNet private peer envelope identity rejected");
                std::lock_guard lock(mutex);
                check(in.size()<Transport::MAX_QUEUE&&std::count_if(in.begin(),in.end(),[&](const Frame& f){return f.peer==peer.endpoint.peer;})<16,
                      "SwapNet private inbound queue full");
                in.push_back({peer.endpoint.peer,std::move(command),std::move(text)});
            }
        }
    }
    void connect_session(Peer& peer,int fd) {
        auto expected=refresh_peer(peer);
        TlsChannel channel(peer.endpoint.context,peer.endpoint.trust,expected,network,fd,
                           false,std::chrono::seconds(3));
        channel.handshake();PrivateSession wire(channel);wire.Authenticate(network,local,peer.endpoint.identity);
        {std::lock_guard lock(mutex);check(!stop,"SwapNet private stopped");peer.authenticated_peer=expected;peer.admitted=true;}
        serve_authenticated(peer,channel,wire,fd);
    }
    std::optional<ReadySession> accept_authenticated(Peer& peer) {
        while(!stop){
            reap_finished(peer);
            {
                std::optional<ReadySession> handoff;
                std::list<std::unique_ptr<HandshakeAttempt>> losers;
                {
                    std::lock_guard lock(mutex);
                    if(peer.ready.has_value()){
                        handoff=std::move(peer.ready);
                        peer.ready.reset();
                        for(auto& h:peer.pending){
                            if(h->fd>=0)::shutdown(h->fd,SHUT_RDWR);
                        }
                        losers.splice(losers.end(),peer.pending);
                    }
                }
                if(handoff.has_value()){
                    for(auto& h:losers){
                        if(h->worker.joinable())h->worker.join();
                    }
                    return handoff;
                }
            }
            pollfd p{peer.listener,POLLIN,0};const int rc=poll(&p,1,50);
            if(rc<0&&errno==EINTR)continue;
            if(rc<0){
                abort_and_join_pending(peer);
                discard_ready(peer);
                throw std::runtime_error("SwapNet private listener failed");
            }
            if(rc>0){
                while(!stop){
                    int fd=::accept(peer.listener,nullptr,nullptr);
                    if(fd<0){
                        if(errno==EAGAIN||errno==EWOULDBLOCK)break;
                        if(errno==EINTR)continue;
                        abort_and_join_pending(peer);
                        discard_ready(peer);
                        throw std::runtime_error("SwapNet private accept");
                    }
                    bool launched=false;
                    {
                        std::lock_guard lock(mutex);
                        if(peer.pending.size()<kMaxPendingHandshakes&&!peer.ready.has_value()&&!stop){
                            auto attempt=std::make_unique<HandshakeAttempt>();
                            attempt->fd=fd;
                            HandshakeAttempt* raw=attempt.get();
                            peer.pending.push_back(std::move(attempt));
                            try{
                                raw->worker=std::thread([this,&peer,raw,fd]{
                                    sigset_t blocked;sigemptyset(&blocked);sigaddset(&blocked,SIGPIPE);
                                    if(pthread_sigmask(SIG_BLOCK,&blocked,nullptr)!=0){
                                        {std::lock_guard lock(mutex);++rejected;raw->fd=-1;}
                                        close(fd);
                                        raw->done.store(true,std::memory_order_release);
                                        return;
                                    }
                                    bool transferred=false;
                                    try{
                                        nonblocking(fd);
                                        auto expected=refresh_peer(peer);
                                        auto channel=std::make_unique<TlsChannel>(peer.endpoint.context,peer.endpoint.trust,
                                                                                  expected,network,fd,true,std::chrono::seconds(3));
                                        channel->handshake();
                                        auto wire=std::make_unique<PrivateSession>(*channel);
                                        wire->Authenticate(network,local,peer.endpoint.identity);
                                        std::lock_guard lock(mutex);
                                        if(!stop&&!peer.admitted&&!peer.ready.has_value()){
                                            raw->fd=-1; // Ownership transfers to peer.ready.fd.
                                            peer.ready=ReadySession{fd,std::move(channel),std::move(wire),std::move(expected)};
                                            for(auto& h:peer.pending){
                                                if(h.get()!=raw&&h->fd>=0)::shutdown(h->fd,SHUT_RDWR);
                                            }
                                            transferred=true;
                                        }else{
                                            ++rejected;
                                            raw->fd=-1;
                                        }
                                    }catch(...){
                                        std::lock_guard lock(mutex);
                                        ++rejected;
                                        raw->fd=-1;
                                    }
                                    if(!transferred)close(fd);
                                    raw->done.store(true,std::memory_order_release);
                                });
                                launched=true;
                            }catch(...){
                                peer.pending.pop_back();
                                ++rejected;
                            }
                        }else{
                            ++rejected;
                        }
                    }
                    if(!launched)close(fd);
                }
            }
        }
        abort_and_join_pending(peer);
        discard_ready(peer);
        return std::nullopt;
    }
    void work(Peer& peer) {
        // OpenSSL's socket BIO uses write(2). Keep a disconnected peer from
        // delivering SIGPIPE to the daemon even outside its normal init path.
        // This worker owns no signal-driven behavior; pending SIGPIPE vanishes
        // with the thread and the process-wide disposition is not changed.
        sigset_t blocked;sigemptyset(&blocked);sigaddset(&blocked,SIGPIPE);
        if(pthread_sigmask(SIG_BLOCK,&blocked,nullptr)!=0){std::lock_guard lock(mutex);++rejected;return;}
        while(!stop){
            if(peer.endpoint.listen){
                try{
                    auto ready=accept_authenticated(peer);
                    if(!ready)break;
                    Socket socket(ready->fd); // Destroyed after wire and channel.
                    auto channel=std::move(ready->channel);
                    auto wire=std::move(ready->wire);
                    bool admitted=false;
                    {
                        std::lock_guard lock(mutex);
                        if(!stop){
                            peer.active=socket.fd;
                            peer.authenticated_peer=std::move(ready->expected);
                            peer.admitted=true;
                            admitted=true;
                        }
                    }
                    if(!admitted)break;
                    try{serve_authenticated(peer,*channel,*wire,socket.fd);}catch(...){std::lock_guard lock(mutex);++rejected;}
                    {std::lock_guard lock(mutex);peer.admitted=false;peer.active=-1;peer.out.clear();
                     in.erase(std::remove_if(in.begin(),in.end(),[&](const Frame& frame){return frame.peer==peer.endpoint.peer;}),in.end());++reconnects;}
                }catch(...){
                    {std::lock_guard lock(mutex);++rejected;peer.admitted=false;peer.active=-1;}
                    for(unsigned n=0;n<10&&!stop;++n){
                        // Brief backoff on listener failures (e.g. EMFILE), not on rejected probes.
                        std::this_thread::sleep_for(std::chrono::milliseconds(100));
                    }
                }
            }else{
                try{
                    Socket socket(connect_peer(peer));if(socket.fd<0)break;
                    nonblocking(socket.fd);
                    {std::lock_guard lock(mutex);peer.active=socket.fd;}
                    try{connect_session(peer,socket.fd);}catch(...){std::lock_guard lock(mutex);++rejected;}
                    {std::lock_guard lock(mutex);peer.admitted=false;peer.active=-1;peer.out.clear();
                     in.erase(std::remove_if(in.begin(),in.end(),[&](const Frame& frame){return frame.peer==peer.endpoint.peer;}),in.end());++reconnects;}
                }catch(...){std::lock_guard lock(mutex);++rejected;peer.admitted=false;peer.active=-1;}
                for(unsigned n=0;n<10&&!stop;++n)std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }
        abort_and_join_pending(peer);
        discard_ready(peer);
    }
};
PrivateRouter::PrivateRouter(std::string network,std::string local,std::vector<PrivateEndpoint> endpoints,std::string policy)
    :m(std::make_unique<Impl>(std::move(network),std::move(local),std::move(endpoints))){
    m->settlement_policy=std::move(policy);
}
PrivateRouter::~PrivateRouter(){Stop();}
void PrivateRouter::Start(){
    {std::lock_guard lock(m->mutex);check(!m->started,"SwapNet private router already started");m->stop=false;m->started=true;}
    try{
        // Bind and validate all endpoints before a worker can deliver anything.
        for(auto& [id,peer]:m->peers){
            (void)id;(void)m->refresh_peer(*peer);peer->endpoint.context->provider()->require_healthy();
            if(peer->endpoint.listen){
                peer->listener=::socket(AF_INET,SOCK_STREAM,0);check(peer->listener>=0,"SwapNet private listener socket");
                nonblocking(peer->listener);int reuse=1;setsockopt(peer->listener,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof(reuse));
                const auto addr=address(peer->endpoint);
                check(bind(peer->listener,reinterpret_cast<const sockaddr*>(&addr),sizeof(addr))==0&&listen(peer->listener,16)==0,
                      "SwapNet private endpoint bind failed");
            }
        }
        for(auto& [id,peer]:m->peers){(void)id;peer->worker=std::thread([this,p=peer.get()]{m->work(*p);});}
    }catch(...){Stop();throw;}
}
void PrivateRouter::Stop(){
    {
        std::lock_guard lock(m->mutex);
        m->stop=true;
        for(auto& [id,peer]:m->peers){
            (void)id;
            if(peer->active>=0)::shutdown(peer->active,SHUT_RDWR);
            if(peer->ready&&peer->ready->fd>=0)::shutdown(peer->ready->fd,SHUT_RDWR);
            for(auto& h:peer->pending){
                if(h->fd>=0)::shutdown(h->fd,SHUT_RDWR);
            }
        }
    }
    for(auto& [id,peer]:m->peers){(void)id;if(peer->worker.joinable())peer->worker.join();}
    std::lock_guard lock(m->mutex);for(auto& [id,peer]:m->peers){(void)id;if(peer->listener>=0){close(peer->listener);peer->listener=-1;}peer->admitted=false;peer->out.clear();}
    m->in.clear();m->started=false;
}
bool PrivateRouter::Send(PeerId peer,const std::string& command,const std::string& payload){
    std::lock_guard lock(m->mutex);auto found=m->peers.find(peer);
    if(m->stop||!m->started||found==m->peers.end()||!found->second->admitted||
       found->second->out.size()>=32||!EnvelopeScope(m->network,m->local,found->second->endpoint.identity,command,payload))return false;
    found->second->out.push_back({peer,command,payload});return true;
}
std::optional<Frame> PrivateRouter::TakeInbound(){
    Frame frame;
    Impl::Peer* peer;
    Enrollment authenticated;
    {
        std::lock_guard lock(m->mutex);if(m->in.empty())return {};
        frame=std::move(m->in.front());m->in.pop_front();
        auto found=m->peers.find(frame.peer);if(found==m->peers.end()||!found->second->admitted)return {};
        peer=found->second.get();authenticated=peer->authenticated_peer;
    }
    // Revalidate at the dispatcher boundary, not only at socket receive time.
    // A frame waiting in a queue cannot outlive revocation or key rotation.
    try{
        (void)m->refresh_peer(*peer);
        if(!peer->endpoint.trust->permits(authenticated,authenticated.spki_sha384,std::time(nullptr)))return {};
    }catch(...){std::lock_guard lock(m->mutex);++m->rejected;return {};}
    std::lock_guard lock(m->mutex);
    if(!peer->admitted||peer->authenticated_peer.credential_version!=authenticated.credential_version||
       peer->authenticated_peer.revocation_epoch!=authenticated.revocation_epoch)return {};
    return frame;
}
std::vector<PeerId> PrivateRouter::AdmittedPeers()const{
    std::lock_guard lock(m->mutex);std::vector<PeerId> result;for(const auto& [id,p]:m->peers)if(p->admitted)result.push_back(id);return result;
}
PrivateStats PrivateRouter::GetStats()const{
    std::lock_guard lock(m->mutex);PrivateStats s;s.configured=m->peers.size();s.inbound=m->in.size();s.reconnects=m->reconnects;s.rejected=m->rejected;s.running=m->started&&!m->stop;
    for(const auto& [id,p]:m->peers){(void)id;s.connected+=p->admitted;s.outbound+=p->out.size();}return s;
}
bool PrivateRouter::RequiresHighIdentity()const{
    for(const auto& [id,p]:m->peers){(void)id;if(p->endpoint.context->profile()==Profile::HighApproved)return true;}return false;
}
std::string PrivateRouter::ApplicationConfig()const{
    UniValue result(UniValue::VOBJ),peers(UniValue::VOBJ);result.pushKV("required",true);result.pushKV("local_identity",m->local);
    for(const auto& [id,p]:m->peers)peers.pushKV(std::to_string(id),p->endpoint.identity);
    result.pushKV("peers",peers);result.pushKV("high_assurance",RequiresHighIdentity());
    if(!m->settlement_policy.empty()){
        UniValue policy;check(policy.read(m->settlement_policy)&&policy.isObject(),"private settlement configuration rejected");
        check(!RequiresHighIdentity()||(policy["mode"].isStr()&&policy["mode"].get_str()=="NATIVE_ONLY"),
              "high private profile prohibits external settlement compatibility");
        result.pushKV("settlement_policy",policy);
    }
    return result.write();
}
}
