// Copyright (c) 2026 The BTX developers. MIT license.
#ifndef BTX_SWAPNET_TRANSPORT_H
#define BTX_SWAPNET_TRANSPORT_H
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>
#include <shared_p2p/core.h>
namespace swapnet {
using PeerId = std::int64_t;
struct Frame { PeerId peer; std::string command; std::string payload; };
struct Stats { std::size_t peers, admitted, inbound, outbound; std::uint64_t rejected; bool enabled; };
// This class performs framing/backpressure only. The in-process coordinator verifies
// identity signatures and semantics. No wallet, consensus, AddrMan or BanMan access.
class Transport {
public:
    explicit Transport(std::string network, bool enabled = true);
    ~Transport();
    void SetEnabled(bool enabled);
    // Public discovery remains usable. Private financial frames must use the
    // authenticated CryptoCore private-session adapter, never this public queue.
    void SetPrivateRequired(bool required);
    static bool PublicDiscoveryCommand(const std::string& command);
    static constexpr const char* PUBLIC_ASSURANCE = "BTX_VERSION_HANDSHAKE";
    void PeerReady(PeerId peer, std::int64_t monotonic_ms);
    // A hello that arrives before the peer's runtime is up is dropped.
    // Resend to peers that have not admitted yet.
    void RetryHellos(std::int64_t monotonic_ms);
    void PeerClosed(PeerId peer);
    bool Receive(PeerId peer, const std::string& command, const std::string& payload, std::int64_t monotonic_ms);
    bool Send(PeerId peer, const std::string& command, const std::string& payload);
    std::optional<Frame> TakeInbound();
    std::optional<Frame> TakeOutbound();
    std::optional<Frame> TakeOutboundForPeer(PeerId peer);
    // The next frame this peer accepts now. A node drops a frame that exceeds the
    // allowance of its sender and does not say so. The sender therefore keeps the
    // same account and leaves the frame queued until the allowance covers it.
    // Frames of a swap go first and have a share of their own, then offer pages, provider records last.
    std::optional<Frame> TakeOutboundForPeer(PeerId peer, std::int64_t monotonic_ms);
    std::vector<PeerId> AdmittedPeers() const;
    Stats GetStats() const;
    static bool KnownCommand(const std::string& command);
    static constexpr std::size_t MAX_FRAME = 65536;
    static constexpr std::size_t MAX_QUEUE = 256;
    // Discovery frames wait for the allowance of their peer, so more of them are queued.
    static constexpr std::size_t MAX_OUTBOUND = 1024;
    static constexpr std::size_t MAX_PEERS = 128;
private:
    struct Peer { bool admitted{false}; double tokens{16}; std::int64_t last_ms{0}; std::int64_t hello_ms{0}; std::size_t queued{0};
                  double send_tokens{0}; std::int64_t send_ms{0}; };
    std::string m_network;
    bool m_enabled;
    bool m_private_required{false};
    mutable std::mutex m_mutex;
    std::map<PeerId,Peer> m_peers;
    std::map<PeerId,std::string> m_shared_sessions;
    std::deque<Frame> m_in,m_out;
    std::uint64_t m_rejected{0};
};
}
#endif
