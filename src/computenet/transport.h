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
    struct Peer {
        std::string session;
        std::string netgroup;
        Id local_challenge{}, remote_challenge{}, claimed_identity{}, authenticated_identity{};
        bool hello{false};
        std::deque<WireFrame> inbound, outbound;
        std::size_t inbound_bytes{0}, outbound_bytes{0};
        std::uint64_t last_catalog_request_ms{0};
        std::uint64_t public_tokens{65536}, public_refill_ms{0};
    };
    std::shared_ptr<Service> m_service;
    btx::p2p::Core& m_core;
    std::shared_ptr<PrivateTransport> m_private;
    mutable std::mutex m_mutex;
    std::condition_variable m_wake;
    std::map<std::int64_t, Peer> m_peers;
    std::map<Id, std::int64_t> m_routes;
    struct Pending { Envelope envelope; std::optional<std::int64_t> peer; };
    std::deque<Pending> m_pending;
    std::thread m_thread;
    std::int64_t m_last_peer{-1};
    std::size_t m_total_inbound{0};
    std::uint64_t m_rejected{0};
    bool m_stop{false};
    void Pump() noexcept;
    void Process(std::int64_t peer, const WireFrame& frame);
    void Outbound(std::int64_t peer, WireFrame frame);
    bool ChargeLocked(Peer& peer, std::size_t bytes, bool outgoing);
    void SendRecord(const Pending& pending);
};
} // namespace computenet
#endif
