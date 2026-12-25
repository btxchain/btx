#include <swapnet/transport.h>
#include <algorithm>
#include <stdexcept>
namespace swapnet {
Transport::Transport(std::string network, bool enabled): m_network(std::move(network)),m_enabled(enabled) {
    if (m_network.size()!=64 || !std::all_of(m_network.begin(),m_network.end(),[](char c){return (c>='0'&&c<='9')||(c>='a'&&c<='f');}))
        throw std::invalid_argument("SwapNet requires an exact genesis hash");
}
Transport::~Transport() { SetEnabled(false); }
bool Transport::KnownCommand(const std::string& c) {
    return c=="swhello"||c=="swget"||c=="swprov"||c=="swrfq"||c=="swquote"||c=="swterms"||c=="swreceipt"||c=="swcap"||c=="swoget"||c=="swopage"||c=="swoffer"||c=="sworeq"||c=="swdget"||c=="swdir"||c=="swrget"||c=="swref";
}
bool Transport::PublicDiscoveryCommand(const std::string& c) {
    return c=="swhello"||c=="swget"||c=="swprov"||c=="swoget"||c=="swopage"||c=="swoffer"||c=="swdget"||c=="swdir"||c=="swrget"||c=="swref";
}
void Transport::SetPrivateRequired(bool required) {
    std::lock_guard<std::mutex> lock(m_mutex);
    m_private_required=required;
    if (required) {
        auto clean=[](auto& q) { q.erase(std::remove_if(q.begin(),q.end(),[](const Frame& f){return !PublicDiscoveryCommand(f.command);}),q.end()); };
        clean(m_in);clean(m_out);
        for (auto& [id,p]:m_peers) p.queued=std::count_if(m_in.begin(),m_in.end(),[id](const Frame& f){return f.peer==id;});
    }
}
void Transport::SetEnabled(bool enabled) {
    std::lock_guard<std::mutex> lock(m_mutex);m_enabled=enabled;
    if (!enabled) {
        for (const auto& [id, session] : m_shared_sessions) {
            (void)id;
            btx::p2p::AuthoritativeCore().Close(btx::p2p::Service::SwapNet, session);
        }
        m_shared_sessions.clear();
        m_peers.clear();m_in.clear();m_out.clear();
    }
}
void Transport::PeerReady(PeerId id,std::int64_t now) {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_enabled||m_peers.count(id)||m_peers.size()>=MAX_PEERS||m_out.size()>=MAX_QUEUE)return;
    if (btx::p2p::AuthoritativeCore().Running()) {
        auto session=btx::p2p::AuthoritativeCore().Admit(btx::p2p::Service::SwapNet,std::to_string(id),std::to_string(id),"BTX_VERSION_HANDSHAKE");
        if (session.empty()) return;
        m_shared_sessions[id]=std::move(session);
    }
    m_peers.emplace(id,Peer{false,16,now,now,0});
    m_out.push_back({id,"swhello","2:"+m_network});
}
void Transport::RetryHellos(std::int64_t now) {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_enabled) return;
    for (auto& [id, peer] : m_peers) {
        const std::uint64_t delta = now > peer.hello_ms
            ? static_cast<std::uint64_t>(now) - static_cast<std::uint64_t>(peer.hello_ms)
            : 0;
        if (peer.admitted || delta < 5000 || m_out.size() >= MAX_QUEUE) continue;
        m_out.push_back({id, "swhello", "2:" + m_network});
        peer.hello_ms = now;
    }
}
void Transport::PeerClosed(PeerId id) {
    std::lock_guard<std::mutex> lock(m_mutex);
    auto shared=m_shared_sessions.find(id);
    if (shared!=m_shared_sessions.end()) {
        btx::p2p::AuthoritativeCore().Close(btx::p2p::Service::SwapNet, shared->second);
        m_shared_sessions.erase(shared);
    }
    m_peers.erase(id);
    auto clean=[id](auto& q){q.erase(std::remove_if(q.begin(),q.end(),[id](const Frame& f){return f.peer==id;}),q.end());};
    clean(m_in);clean(m_out);
}
bool Transport::Receive(PeerId id,const std::string& command,const std::string& payload,std::int64_t now) {
    std::lock_guard<std::mutex> lock(m_mutex);
    auto fail=[this](){++m_rejected;return false;};
    auto it=m_peers.find(id);
    if (!m_enabled||it==m_peers.end()||!KnownCommand(command)||payload.empty()||payload.size()>MAX_FRAME||payload.find('\0')!=std::string::npos)return fail();
    if (m_private_required && !PublicDiscoveryCommand(command)) return fail();
    auto& p=it->second;
    // Clock rollback earns no credit. Charge before parsing or allocating a queue slot.
    const std::uint64_t elapsed=now>p.last_ms
        ? static_cast<std::uint64_t>(now)-static_cast<std::uint64_t>(p.last_ms)
        : 0;
    p.tokens=std::min(16.0,p.tokens+static_cast<double>(elapsed)/1000.0);
    p.last_ms=std::max(now,p.last_ms);
    const double cost=1.0+static_cast<double>(payload.size())/8192.0;
    if (p.tokens<cost) return fail();
    p.tokens-=cost;
    if (command=="swhello") {
        if (p.admitted||payload!="2:"+m_network)return fail();
        // The peer may have missed our initial hello while its runtime started.
        // Queue one reply before admission; duplicate hellos never generate replies.
        if (m_out.size()>=MAX_QUEUE)return fail();
    } else {
        if (!p.admitted||p.queued>=16||m_in.size()>=MAX_QUEUE)return fail();
    }
    // The shared budget serves every peer: spend it only on frames this peer's queue accepts.
    if (btx::p2p::AuthoritativeCore().Running()) {
        auto shared=m_shared_sessions.find(id);
        if (shared==m_shared_sessions.end() || !btx::p2p::AuthoritativeCore().Charge(btx::p2p::Service::SwapNet,shared->second,payload.size(),false)) return fail();
    }
    if (command=="swhello") {
        m_out.push_back({id,"swhello","2:"+m_network});
        p.admitted=true;return true;
    }
    m_in.push_back({id,command,payload});++p.queued;return true;
}
bool Transport::Send(PeerId id,const std::string& command,const std::string& payload) {
    std::lock_guard<std::mutex> lock(m_mutex);auto it=m_peers.find(id);
    if (!m_enabled||it==m_peers.end()||!it->second.admitted||command=="swhello"||!KnownCommand(command)||payload.empty()||payload.size()>MAX_FRAME||payload.find('\0')!=std::string::npos||m_out.size()>=MAX_QUEUE)return false;
    if (m_private_required && !PublicDiscoveryCommand(command)) return false;
    // The application relays only end-to-end authenticated bounded envelopes.
    if(std::count_if(m_out.begin(),m_out.end(),[id](const Frame& f){return f.peer==id;})>=32)return false;
    // The shared budget serves every peer: spend it only on a frame this peer's queue accepts.
    if (btx::p2p::AuthoritativeCore().Running()) {
        auto shared=m_shared_sessions.find(id);
        if (shared==m_shared_sessions.end() || !btx::p2p::AuthoritativeCore().Charge(btx::p2p::Service::SwapNet,shared->second,payload.size(),true)) return false;
    }
    m_out.push_back({id,command,payload});return true;
}
std::optional<Frame> Transport::TakeInbound() {
    std::lock_guard<std::mutex> lock(m_mutex);if(m_in.empty())return {};
    auto f=std::move(m_in.front());m_in.pop_front();auto it=m_peers.find(f.peer);
    if(it!=m_peers.end()&&it->second.queued)--it->second.queued;
    return f;
}
std::optional<Frame> Transport::TakeOutbound() {
    std::lock_guard<std::mutex> lock(m_mutex);if(m_out.empty())return {};
    auto f=std::move(m_out.front());m_out.pop_front();return f;
}
std::optional<Frame> Transport::TakeOutboundForPeer(PeerId peer) {
    std::lock_guard<std::mutex> lock(m_mutex);
    auto it=std::find_if(m_out.begin(),m_out.end(),[peer](const Frame& f){return f.peer==peer;});
    if(it==m_out.end())return {};
    Frame result=std::move(*it);m_out.erase(it);return result;
}
std::vector<PeerId> Transport::AdmittedPeers() const {
    std::lock_guard<std::mutex> lock(m_mutex);std::vector<PeerId> result;
    for(const auto& [id,p]:m_peers)if(p.admitted)result.push_back(id);
    return result;
}
Stats Transport::GetStats() const {
    std::lock_guard<std::mutex> lock(m_mutex);std::size_t admitted=0;
    for(const auto& [id,p]:m_peers){(void)id;if(p.admitted)++admitted;}
    return {m_peers.size(),admitted,m_in.size(),m_out.size(),m_rejected,m_enabled};
}
}
