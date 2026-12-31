// Copyright (c) 2026 The BTX developers. MIT software license.
#ifndef BITCOIN_COMPUTENET_TRANSPORT_H
#define BITCOIN_COMPUTENET_TRANSPORT_H
#include <computenet/service.h>
#include <computenet/private_transport.h>
#include <shared_p2p/core.h>
#include <deque>
#include <optional>

namespace computenet {
struct WireFrame { std::string command; Bytes payload; };
/** Public BTX P2P carries signed public discovery and opaque CryptoCore private
 * frames. It never carries plaintext leases, jobs, inputs or receipts. Parsing,
 * public-key verification and journal I/O run off the monetary message thread. */
class Transport final {
public:
    static constexpr std::size_t MAX_WIRE_BYTES{65536};
    /** Frames an authenticated peer may have waiting for its byte budget. */
    static constexpr std::size_t MAX_PEER_INBOUND_BYTES{2 * MAX_WIRE_BYTES};
    Transport(std::shared_ptr<Service> service, btx::p2p::Core& core,
              std::shared_ptr<PrivateTransport> private_transport = {});
    ~Transport();
    static bool KnownCommand(const std::string& command);
    void PeerReady(std::int64_t peer, const std::string& netgroup);
    void PeerClosed(std::int64_t peer);
    bool Receive(std::int64_t peer, std::string command, Bytes bytes);
    std::vector<WireFrame> Drain(std::int64_t peer, std::size_t maximum = 2);
    void QueueRecord(const Envelope& envelope);
    bool QueueToPeer(std::int64_t peer, const Envelope& envelope);
    void Stop() noexcept;
    UniValue Status() const;
private:
    struct InboundFrame { WireFrame frame; bool charged{false}; };
    struct Peer {
        std::string session;
        std::string netgroup;
        Id local_challenge{}, remote_challenge{}, claimed_identity{}, authenticated_identity{};
        bool hello{false};
        std::deque<InboundFrame> inbound;
        std::deque<WireFrame> outbound_control;
        std::deque<WireFrame> outbound_usage;
        std::size_t inbound_bytes{0}, outbound_bytes{0}, outbound_usage_bytes{0};
        std::uint64_t last_catalog_request_ms{0};
        std::uint64_t public_tokens{65536}, public_refill_ms{0};
        // Both directions share one budget. While both wait for it they take turns.
        bool inbound_waiting{false}, outbound_waiting{false}, outbound_last{false};
    };
    std::shared_ptr<Service> m_service;
    btx::p2p::Core& m_core;
    std::shared_ptr<PrivateTransport> m_private;
    mutable std::mutex m_mutex;
    std::condition_variable m_wake;
    std::map<std::int64_t, Peer> m_peers;
    std::map<Id, std::int64_t> m_routes;
    struct Pending { Envelope envelope; std::optional<std::int64_t> peer; };
    std::deque<Pending> m_pending_control;
    std::deque<Pending> m_pending_usage;
    std::thread m_thread;
    std::int64_t m_last_peer{-1};
    std::size_t m_total_inbound{0};
    std::uint64_t m_rejected{0};
    bool m_inbound_blocked{false};
    bool m_stop{false};
    void Pump() noexcept;
    void Process(std::int64_t peer, const WireFrame& frame);
    void Outbound(std::int64_t peer, WireFrame frame, bool high_priority = true);
    bool ChargeLocked(Peer& peer, std::size_t bytes, bool outgoing);
    bool AdmitInboundLocked(Peer& peer);
    std::optional<std::int64_t> SendRecord(const Pending& pending);
    void SyncPeerBudget(std::int64_t peer) noexcept;
};
} // namespace computenet
#endif
