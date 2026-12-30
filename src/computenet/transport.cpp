// Copyright (c) 2026 The BTX developers. MIT software license.
#include <computenet/transport.h>
#include <commercial/book.h>
#include <algorithm>

namespace computenet {
namespace {
Bytes Text(const std::string& value) { return {value.begin(), value.end()}; }
std::string Text(const Bytes& value) { return {value.begin(), value.end()}; }
std::uint64_t SteadyMs() { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count(); }
}
Transport::Transport(std::shared_ptr<Service> service, btx::p2p::Core& core,
                     std::shared_ptr<PrivateTransport> private_transport)
    : m_service(std::move(service)), m_core(core), m_private(std::move(private_transport)) {
    if (!m_core.EnableComputeNet()) throw Error(ErrorCode::RecoveryRequired, "shared ComputeNet catalogue unavailable");
    std::string cursor;
    for (;;) {
        const auto page = m_core.Page(btx::p2p::Service::ComputeNet, cursor, 64, EpochMs() / 1000);
        if (page.empty()) break;
        for (const auto& item : page) {
            try { m_service->ImportPublic(DecodeEnvelope(Bytes(item.payload.begin(), item.payload.end()))); }
            catch (...) { ++m_rejected; }
        }
        cursor = page.back().key;
    }
    m_thread = std::thread([this] { Pump(); });
}
Transport::~Transport() { Stop(); }
bool Transport::KnownCommand(const std::string& command) { return command == "cnhello" || command == "cnget" || command == "cnoffer" || command == "cnprivate"; }
void Transport::PeerReady(std::int64_t peer, const std::string& netgroup) {
    std::lock_guard lock(m_mutex); if (m_stop || peer < 0 || m_peers.contains(peer) || m_peers.size() >= 128) return;
    if (netgroup.size() > 256 || std::count_if(m_peers.begin(), m_peers.end(), [&](const auto& entry) { return entry.second.netgroup == netgroup; }) >= 32) return;
    // A native BTX greeting creates only a bounded public-discovery slot. The
    // shared ComputeNet session is admitted after cryptographic peer proof.
    Peer state; state.netgroup = netgroup; state.public_refill_ms = SteadyMs();
    const auto random = m_service->Crypto()->Provider()->random(32);
    std::copy_n(random.data(), 32, state.local_challenge.begin());
    WireFrame hello{"cnhello", Text("1:" + Hex(m_service->Genesis()) + ":" + Hex(m_service->Identity()) + ":" + Hex(state.local_challenge))};
    state.outbound_bytes = hello.payload.size(); state.outbound_control.push_back(std::move(hello));
    m_peers.emplace(peer, std::move(state));
}
bool Transport::ChargeLocked(Peer& peer, std::size_t bytes, bool outgoing) {
    if (!peer.session.empty()) return m_core.Charge(btx::p2p::Service::ComputeNet, peer.session, bytes, outgoing);
    const auto now = SteadyMs(), elapsed = now - peer.public_refill_ms;
    if (elapsed >= 250) {
        peer.public_tokens = std::min<std::uint64_t>(65536, peer.public_tokens + std::min<std::uint64_t>(elapsed, 16000) * 4096 / 1000);
        peer.public_refill_ms = now;
    }
    if (bytes > peer.public_tokens) return false;
    peer.public_tokens -= bytes; return true;
}
void Transport::PeerClosed(std::int64_t peer) {
    std::lock_guard lock(m_mutex); auto found = m_peers.find(peer); if (found == m_peers.end()) return;
    m_core.Close(btx::p2p::Service::ComputeNet, found->second.session); m_total_inbound -= found->second.inbound_bytes;
    m_peers.erase(found); for (auto it = m_routes.begin(); it != m_routes.end();) if (it->second == peer) it = m_routes.erase(it); else ++it;
}
bool Transport::Receive(std::int64_t peer, std::string command, Bytes bytes) {
    std::lock_guard lock(m_mutex); auto found = m_peers.find(peer);
    if (m_stop || !KnownCommand(command) || found == m_peers.end() || bytes.empty() || bytes.size() > MAX_WIRE_BYTES ||
        found->second.inbound.size() >= 8 || m_total_inbound + bytes.size() > 2 * 1024 * 1024) { ++m_rejected; return false; }
    // The sender has no acknowledgment and does not repeat a frame. A frame from
    // an authenticated peer therefore waits in its bounded queue until the byte
    // budget covers it, as Drain does. An unauthenticated peer gets no queue credit.
    const bool authenticated = !found->second.session.empty();
    if (authenticated ? found->second.inbound_bytes + bytes.size() > MAX_PEER_INBOUND_BYTES
                      : !ChargeLocked(found->second, bytes.size(), false)) { ++m_rejected; return false; }
    found->second.inbound_bytes += bytes.size(); m_total_inbound += bytes.size();
    // Private cancellation is still opaque here; fairness is per admitted peer.
    // At most one frame per peer is processed per round, never an unbounded batch.
    found->second.inbound.push_back({{std::move(command), std::move(bytes)}, !authenticated});
    m_inbound_blocked = false; m_wake.notify_one(); return true;
}
std::vector<WireFrame> Transport::Drain(std::int64_t peer, std::size_t maximum) {
    std::lock_guard lock(m_mutex); std::vector<WireFrame> output; auto found = m_peers.find(peer);
    if (found == m_peers.end() || m_stop) return output;
    auto& state = found->second;
    while ((!state.outbound_control.empty() || !state.outbound_usage.empty()) &&
           output.size() < std::min<std::size_t>(maximum, 2)) {
        if (state.inbound_waiting && state.outbound_last) break;
        const bool from_control = !state.outbound_control.empty();
        auto& queue = from_control ? state.outbound_control : state.outbound_usage;
        auto& frame = queue.front();
        if (!ChargeLocked(state, frame.payload.size(), true)) { state.outbound_waiting = true; break; }
        state.outbound_waiting = false; state.outbound_last = true;
        state.outbound_bytes -= frame.payload.size();
        if (!from_control) state.outbound_usage_bytes -= frame.payload.size();
        output.push_back(std::move(frame)); queue.pop_front();
    }
    return output;
}
bool Transport::AdmitInboundLocked(Peer& peer) {
    auto& next = peer.inbound.front();
    if (next.charged) return true;
    if (peer.outbound_waiting && !peer.outbound_last) return false;
    if (!ChargeLocked(peer, next.frame.payload.size(), false)) { peer.inbound_waiting = true; return false; }
    peer.inbound_waiting = false; peer.outbound_last = false; return true;
}
void Transport::Outbound(std::int64_t peer, WireFrame frame, bool high_priority) {
    std::lock_guard lock(m_mutex); auto found = m_peers.find(peer); if (found == m_peers.end() || m_stop) return;
    auto& state = found->second;
    const std::size_t total_frames = state.outbound_control.size() + state.outbound_usage.size();
    if (frame.payload.size() > MAX_WIRE_BYTES || total_frames >= 16 ||
        state.outbound_bytes + frame.payload.size() > 256 * 1024 ||
        (!high_priority && (state.outbound_usage.size() >= 12 ||
                            state.outbound_usage_bytes + frame.payload.size() > 192 * 1024))) {
        ++m_rejected; return;
    }
    state.outbound_bytes += frame.payload.size();
    if (high_priority) {
        state.outbound_control.push_back(std::move(frame));
    } else {
        state.outbound_usage_bytes += frame.payload.size();
        state.outbound_usage.push_back(std::move(frame));
    }
}
void Transport::QueueRecord(const Envelope& envelope) {
    std::lock_guard lock(m_mutex); if (m_stop) return;
    const bool high_priority = envelope.kind != Kind::Usage;
    if (m_pending_control.size() + m_pending_usage.size() >= 128 ||
        (!high_priority && m_pending_usage.size() >= 96)) { ++m_rejected; return; }
    (high_priority ? m_pending_control : m_pending_usage).push_back({envelope, std::nullopt});
    m_wake.notify_one();
}
bool Transport::QueueToPeer(std::int64_t peer, const Envelope& envelope) {
    std::lock_guard lock(m_mutex);
    const auto found = m_peers.find(peer);
    const bool high_priority = envelope.kind != Kind::Usage;
    if (m_stop || !m_private || !PrivateTransport::Supported() ||
        m_pending_control.size() + m_pending_usage.size() >= 128 ||
        (!high_priority && m_pending_usage.size() >= 96) ||
        found == m_peers.end() || !found->second.hello || IsZero(envelope.recipient) ||
        envelope.sender != m_service->Identity()) return false;
    // Explicit peer selection bootstraps the route. Only the enrolled recipient
    // can decrypt; this does not authenticate a public relay as that identity.
    (high_priority ? m_pending_control : m_pending_usage).push_back({envelope, peer});
    m_wake.notify_one(); return true;
}
std::optional<std::int64_t> Transport::SendRecord(const Pending& pending) {
    const auto& envelope = pending.envelope;
    if (IsZero(envelope.recipient)) {
        if (envelope.kind != Kind::Offer && envelope.kind != Kind::Capability) return std::nullopt;
        std::vector<std::int64_t> peers;
        { std::lock_guard lock(m_mutex); for (const auto& [id, state] : m_peers) if (state.hello) peers.push_back(id); }
        const auto bytes = EncodeEnvelope(envelope); for (auto peer : peers) Outbound(peer, {"cnoffer", bytes}, true);
        return std::nullopt;
    } else {
        if (!m_private) return std::nullopt; // Exact signed record remains available in durable ledger for later recovery.
        auto peer = pending.peer;
        if (!peer) { std::lock_guard lock(m_mutex); auto found = m_routes.find(envelope.recipient); if (found != m_routes.end()) peer = found->second; }
        if (peer) Outbound(*peer, {"cnprivate", m_private->Seal(envelope, EpochMs())}, envelope.kind != Kind::Usage);
        return peer;
    }
}
void Transport::SyncPeerBudget(std::int64_t peer) noexcept {
    try {
        std::string session; Id identity{};
        {
            std::lock_guard lock(m_mutex);
            auto found = m_peers.find(peer);
            if (found == m_peers.end() || found->second.session.empty()) return;
            session = found->second.session;
            identity = found->second.authenticated_identity;
        }
        m_core.SetComputePeerLeaseCount(session, m_service->ActiveLeaseCount(identity));
    } catch (...) {}
}
void Transport::Process(std::int64_t peer, const WireFrame& frame) {
    if (frame.command == "cnhello") {
        const auto hello = Text(frame.payload);
        if (hello.size() != 196 || hello.substr(0, 2) != "1:" || hello[66] != ':' || hello[131] != ':' ||
            ParseId(hello.substr(2, 64)) != m_service->Genesis()) throw Error(ErrorCode::WrongGenesis, "ComputeNet greeting mismatch");
        const auto claimed = ParseId(hello.substr(67, 64)), challenge = ParseId(hello.substr(132, 64)); Id local_challenge{};
        if (IsZero(claimed) || IsZero(challenge)) throw Error(ErrorCode::InvalidArgument, "empty public identity or challenge");
        { std::lock_guard lock(m_mutex); auto found = m_peers.find(peer); if (found == m_peers.end()) return; if (found->second.hello) return;
          found->second.hello = true; found->second.claimed_identity = claimed; found->second.remote_challenge = challenge; local_challenge = found->second.local_challenge; }
        Outbound(peer, {"cnget", Text("-")});
        if (m_private && m_private->Enrolled(claimed, EpochMs())) QueueToPeer(peer, m_service->MakeChannelHello(claimed, challenge, local_challenge));
        return;
    }
    { std::lock_guard lock(m_mutex); auto found = m_peers.find(peer); if (found == m_peers.end() || !found->second.hello) throw Error(ErrorCode::InvalidState, "ComputeNet greeting required"); }
    if (frame.command == "cnget") {
        auto cursor = Text(frame.payload); if (cursor == "-") cursor.clear(); else (void)ParseId(cursor);
        { std::lock_guard lock(m_mutex); auto found = m_peers.find(peer); if (found == m_peers.end()) return;
          const auto now = EpochMs(); if (now < found->second.last_catalog_request_ms + 1000) throw Error(ErrorCode::ResourceExhausted, "catalogue request quota"); found->second.last_catalog_request_ms = now; }
        // Bounded public records only. The final record ID is the continuation
        // cursor; clients request another page explicitly. Market is incomplete.
        for (const auto& record : m_service->Offers(8, cursor).records) Outbound(peer, {"cnoffer", EncodeEnvelope(record)});
    } else if (frame.command == "cnoffer") {
        const auto envelope = DecodeEnvelope(frame.payload);
        if (envelope.kind != Kind::Offer && envelope.kind != Kind::Capability) throw Error(ErrorCode::WrongRole, "public channel forbids private records");
        m_service->Crypto()->Verify(envelope, m_service->Genesis(), EpochMs());
        if (envelope.expires_ms - envelope.created_ms > 3600000) throw Error(ErrorCode::Expired, "public catalog TTL limit");
        if ((envelope.kind == Kind::Offer || envelope.kind == Kind::Capability) &&
            envelope.sender != m_service->Identity() &&
            !btx::commercial::Book::Instance().Admits(btx::p2p::Service::ComputeNet, envelope.sender))
            throw Error(ErrorCode::SpendNotAuthorized, "counterparty is outside the ComputeNet allowlist");
        const std::string bytes(frame.payload.begin(), frame.payload.end());
        m_service->ImportPublic(envelope);
        const std::string catalog_key = Hex(envelope.sender) + ":" + KindName(envelope.kind);
        if (!m_core.PublishVerified(btx::p2p::Service::ComputeNet,
                {catalog_key, bytes, envelope.sequence, static_cast<std::int64_t>(envelope.expires_ms / 1000)}, EpochMs() / 1000))
            throw Error(ErrorCode::Replay, "public catalog rollback or quota");
        // Public record relays never authenticate reply routes.
    } else if (frame.command == "cnprivate") {
        if (!m_private) throw Error(ErrorCode::CryptoCoreUnavailable, "no enrolled private-message channel");
        // The private module authenticates the exact sender before this callback.
        // Service commits the record before success; reply emission only enqueues.
        m_private->Receive(frame.payload, EpochMs(), [this, peer](const Envelope& envelope, std::uint64_t) {
            bool handshake = envelope.kind == Kind::ChannelHello;
            {
                std::lock_guard lock(m_mutex);
                auto found = m_peers.find(peer);
                if (found == m_peers.end()) throw Error(ErrorCode::InvalidState, "authenticated peer disconnected");
                const auto& state = found->second;
                if (envelope.sender != state.claimed_identity) throw Error(ErrorCode::WrongRole, "private proof differs from connection identity");
                if (handshake) {
                    if (IdField(envelope.fields, "challenge") != state.local_challenge || IdField(envelope.fields, "local_challenge") != state.remote_challenge)
                        throw Error(ErrorCode::Replay, "channel proof does not bind both connection challenges");
                } else if (state.session.empty() || state.authenticated_identity != envelope.sender)
                    throw Error(ErrorCode::WrongRole, "fresh connection proof is required before private commands");
            }
            // Handshake proofs are ephemeral and bind both current connection
            // challenges. Business records still commit durably before success.
            auto result = handshake ? ApplyResult{m_service->Crypto()->RecordId(envelope), {}, false} : m_service->ImportPrivate(envelope);
            if (handshake) {
                std::lock_guard lock(m_mutex); auto found = m_peers.find(peer);
                if (found == m_peers.end()) throw Error(ErrorCode::InvalidState, "authenticated peer disconnected during commit");
                if (found->second.session.empty()) {
                    found->second.session = m_core.Admit(btx::p2p::Service::ComputeNet, Hex(envelope.sender), found->second.netgroup,
                                                        "CRYPTOCORE_PRIVATE/MLDSA87/MLKEM1024");
                    if (found->second.session.empty()) throw Error(ErrorCode::ResourceExhausted, "authenticated service admission refused");
                    found->second.authenticated_identity = envelope.sender;
                }
                m_routes[envelope.sender] = peer;
            }
            return result;
        });
    }
}
void Transport::Pump() noexcept {
    for (;;) {
        std::optional<std::pair<std::int64_t, WireFrame>> received; std::optional<Pending> pending;
        {
            std::unique_lock lock(m_mutex);
            m_wake.wait_for(lock, std::chrono::milliseconds(100), [this] {
                return m_stop || (m_total_inbound && !m_inbound_blocked) ||
                       !m_pending_control.empty() || !m_pending_usage.empty();
            });
            if (m_stop) return;
            if (!m_pending_control.empty()) {
                pending = std::move(m_pending_control.front()); m_pending_control.pop_front();
            } else if (!m_pending_usage.empty()) {
                pending = std::move(m_pending_usage.front()); m_pending_usage.pop_front();
            }
            auto found = m_peers.upper_bound(m_last_peer);
            for (std::size_t n = 0; n < m_peers.size(); ++n) {
                if (found == m_peers.end()) found = m_peers.begin();
                if (!found->second.inbound.empty() && AdmitInboundLocked(found->second)) {
                    auto frame = std::move(found->second.inbound.front().frame); found->second.inbound.pop_front();
                    found->second.inbound_bytes -= frame.payload.size(); m_total_inbound -= frame.payload.size(); m_last_peer = found->first;
                    received = std::make_pair(found->first, std::move(frame)); break;
                }
                ++found;
            }
            // Every queued frame waits for budget: retry after the wait, not at once.
            m_inbound_blocked = m_total_inbound && !received;
        }
        try {
            if (received) {
                Process(received->first, received->second);
                SyncPeerBudget(received->first);
            }
        } catch (...) { std::lock_guard lock(m_mutex); ++m_rejected; }
        try {
            if (pending) {
                if (const auto sent_peer = SendRecord(*pending)) SyncPeerBudget(*sent_peer);
            }
        } catch (...) { std::lock_guard lock(m_mutex); ++m_rejected; }
    }
}
UniValue Transport::Status() const {
    std::lock_guard lock(m_mutex); UniValue out(UniValue::VOBJ); out.pushKV("service_id", 3);
    out.pushKV("observed_peers", static_cast<std::uint64_t>(m_peers.size())); out.pushKV("queued_bytes", static_cast<std::uint64_t>(m_total_inbound));
    out.pushKV("authenticated_peers", static_cast<std::uint64_t>(std::count_if(m_peers.begin(), m_peers.end(), [](const auto& entry) { return !entry.second.session.empty(); })));
    out.pushKV("rejected", m_rejected); out.pushKV("complete", false); out.pushKV("private_transport_configured", static_cast<bool>(m_private)); return out;
}
void Transport::Stop() noexcept {
    { std::lock_guard lock(m_mutex); m_stop = true; m_wake.notify_all(); }
    if (m_thread.joinable()) m_thread.join();
    std::lock_guard lock(m_mutex); for (const auto& [id, peer] : m_peers) m_core.Close(btx::p2p::Service::ComputeNet, peer.session);
    m_peers.clear(); m_pending_control.clear(); m_pending_usage.clear(); m_core.DisableComputeNet();
}
} // namespace computenet
