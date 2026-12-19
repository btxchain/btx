// Copyright (c) 2026 The BTX developers. MIT software license.
#ifndef BITCOIN_COMPUTENET_PRIVATE_TRANSPORT_H
#define BITCOIN_COMPUTENET_PRIVATE_TRANSPORT_H

#include <computenet/ledger.h>
#include <functional>
#include <map>
#include <memory>
#include <mutex>

namespace computenet {

inline constexpr std::size_t MAX_PRIVATE_FRAME_BYTES{64 * 1024};
inline constexpr const char* PRIVATE_APPLICATION{"BTX/ComputeNet/Private/v1"};

/** Authenticated local configuration. Never populate this from a peer message,
 * gossip advertisement, decrypted payload, or a claimed "verified" JSON flag.
 * The service owner persists revisions/revocations in its protected trust file.
 */
struct PeerEnrollment {
    Id identity{};
    Bytes signing_public_der;
    Bytes kem_public_der;
    std::uint64_t not_before_ms{0};
    std::uint64_t expires_ms{0};
    std::uint64_t revision{0};
};

/** Receive cannot expose business plaintext or acknowledge its effect before
 * this callback durably accepts the signed record (Ledger::Apply/Mailbox::Store).
 * Its journal is the accepted inbox and replay store: exact operation retries
 * return duplicate=true and different terms/sequence conflicts fail closed.
 * A freshly signed reservation with an already committed idempotency key may
 * return the original record ID only after the ledger verifies all typed fields
 * and principals are identical. The duplicate flag must come from the ledger.
 * A separate consume-before-apply tombstone would lose work after a crash.
 * ChannelHello is the sole nonbusiness exception: the transport verifies both
 * fresh per-connection challenges and records only ephemeral session state.
 * Its fixed sequence is a separate kind namespace, never ledger/outbox state;
 * persisting unauthenticated outgoing challenges would permit storage DoS.
 */
using DurableAccept = std::function<ApplyResult(const Envelope&, std::uint64_t)>;

class PrivateTransport final {
public:
    PrivateTransport(std::shared_ptr<CryptoContext> crypto, Id genesis,
                     std::shared_ptr<const btx::cryptocore::Key> local_signer,
                     std::shared_ptr<const btx::cryptocore::Key> local_kem,
                     std::size_t maximum_peers = 128,
                     std::function<void()> boundary_guard = {});
    ~PrivateTransport() = default;
    PrivateTransport(const PrivateTransport&) = delete;
    PrivateTransport& operator=(const PrivateTransport&) = delete;

    void Enroll(const PeerEnrollment& enrollment);
    void Revoke(const Id& identity, std::uint64_t revision);
    bool Enrolled(const Id& identity, std::uint64_t now_ms) const;
    Bytes Seal(const Envelope& record, std::uint64_t now_ms);
    ApplyResult Receive(std::span<const std::uint8_t> frame, std::uint64_t now_ms,
                        const DurableAccept& durable_accept);
    const Id& LocalIdentity() const noexcept { return m_identity; }
    static bool Supported() noexcept;

private:
    struct Peer {
        PeerEnrollment enrollment;
        btx::cryptocore::Key signer;
        btx::cryptocore::Key kem;
        bool revoked{false};
    };
    std::shared_ptr<CryptoContext> m_crypto;
    Id m_genesis{}, m_identity{};
    std::shared_ptr<const btx::cryptocore::Key> m_signer, m_kem;
    std::size_t m_maximum_peers;
    // Node integration rechecks current vault retirement, contexts, exact keys
    // and named deployment qualification. Runs before this transport's mutex.
    const std::function<void()> m_boundary_guard;
    std::map<Id, Peer> m_peers;
    mutable std::mutex m_mutex;
    const Peer& EligiblePeer(const Id& identity, std::uint64_t now_ms) const;
};

} // namespace computenet
#endif
