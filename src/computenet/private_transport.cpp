// Copyright (c) 2026 The BTX developers. MIT software license.
#include <computenet/private_transport.h>
#include <algorithm>
#include <array>
#include <utility>
#if defined(COMPUTENET_HAVE_PRIVATE_MESSAGE) && COMPUTENET_HAVE_PRIVATE_MESSAGE
#include <btx/cryptocore/private_message.hpp>
#endif

namespace computenet {
namespace cc = btx::cryptocore;
namespace {
constexpr std::array<std::uint8_t, 8> MAGIC{'B','T','X','C','N','P','M','1'};
constexpr std::size_t PREFIX_BYTES{8 + 32 + 32 + 4};
void Require(bool condition, ErrorCode code, const char* why)
{
    if (!condition) throw Error(code, why);
}
void RequireSupported()
{
    Require(PrivateTransport::Supported(), ErrorCode::CryptoCoreUnavailable,
            "CryptoCore private-message platform services unavailable");
}
void PrivateRecord(const Envelope& record)
{
    Require(!IsZero(record.recipient), ErrorCode::WrongRecipient,
            "private channel requires an exact recipient");
    Require(record.kind != Kind::Offer && record.kind != Kind::Capability,
            ErrorCode::WrongRole, "public discovery records use their public channel");
}
Bytes Prefix(const Id& sender, const Id& recipient, std::span<const std::uint8_t> wire)
{
    Require(wire.size() <= MAX_PRIVATE_FRAME_BYTES - PREFIX_BYTES,
            ErrorCode::FrameTooLarge, "private frame exceeds native bound");
    Bytes out(MAGIC.begin(), MAGIC.end());
    out.insert(out.end(), sender.begin(), sender.end());
    out.insert(out.end(), recipient.begin(), recipient.end());
    const auto length = static_cast<std::uint32_t>(wire.size());
    for (int shift = 24; shift >= 0; shift -= 8) out.push_back(length >> shift);
    out.insert(out.end(), wire.begin(), wire.end());
    return out;
}
} // namespace

bool PrivateTransport::Supported() noexcept
{
#if defined(COMPUTENET_HAVE_PRIVATE_MESSAGE) && COMPUTENET_HAVE_PRIVATE_MESSAGE
    return true;
#else
    return false;
#endif
}

PrivateTransport::PrivateTransport(std::shared_ptr<CryptoContext> crypto, Id genesis,
                                  std::shared_ptr<const cc::Key> signer,
                                  std::shared_ptr<const cc::Key> kem,
                                  std::size_t maximum_peers,
                                  std::function<void()> boundary_guard)
    : m_crypto(std::move(crypto)), m_genesis(genesis), m_signer(std::move(signer)),
      m_kem(std::move(kem)), m_maximum_peers(maximum_peers), m_boundary_guard(std::move(boundary_guard))
{
    RequireSupported();
    Require(m_crypto && m_signer && m_kem && !IsZero(genesis), ErrorCode::InvalidArgument,
            "private channel requires CryptoCore and dedicated local identities");
    Require(maximum_peers > 0 && maximum_peers <= 4096, ErrorCode::InvalidArgument,
            "bounded enrollment capacity required");
    Require(m_signer->valid() && m_signer->has_private() && m_signer->algorithm() == cc::Algorithm::MlDsa87,
            ErrorCode::WrongRole, "private channel requires a dedicated ML-DSA-87 signer");
    Require(m_kem->valid() && m_kem->has_private() && m_kem->algorithm() == cc::Algorithm::MlKem1024,
            ErrorCode::WrongRole, "private channel requires a dedicated ML-KEM-1024 recipient key");
    m_identity = m_crypto->Identity(m_crypto->Provider()->export_public_der(*m_signer));
}

void PrivateTransport::Enroll(const PeerEnrollment& enrollment)
{
    RequireSupported();
    std::lock_guard lock(m_mutex);
    Require(!IsZero(enrollment.identity) && enrollment.identity != m_identity && enrollment.revision > 0,
            ErrorCode::InvalidArgument, "invalid local peer enrollment identity/revision");
    Require(enrollment.expires_ms > enrollment.not_before_ms && enrollment.expires_ms <= INT64_MAX,
            ErrorCode::Expired, "invalid enrollment validity window");
    Require(!enrollment.signing_public_der.empty() && enrollment.signing_public_der.size() <= 4096 &&
            !enrollment.kem_public_der.empty() && enrollment.kem_public_der.size() <= 4096,
            ErrorCode::FrameTooLarge, "enrollment public key bound exceeded");
    auto current = m_peers.find(enrollment.identity);
    Require(current == m_peers.end() || enrollment.revision > current->second.enrollment.revision,
            ErrorCode::Replay, "enrollment revision did not advance");
    Require(current != m_peers.end() || m_peers.size() < m_maximum_peers,
            ErrorCode::ResourceExhausted, "peer enrollment quota reached");
    Require(m_crypto->Identity(enrollment.signing_public_der) == enrollment.identity,
            ErrorCode::SignatureInvalid, "enrollment identity differs from signing public key");
    auto provider = m_crypto->Provider();
    auto signer = provider->import_public_der(cc::Algorithm::MlDsa87, enrollment.signing_public_der);
    auto kem = provider->import_public_der(cc::Algorithm::MlKem1024, enrollment.kem_public_der);
    Require(provider->export_public_der(kem) == enrollment.kem_public_der,
            ErrorCode::SignatureInvalid, "noncanonical enrollment KEM key");
    m_peers.insert_or_assign(enrollment.identity, Peer{enrollment, std::move(signer), std::move(kem), false});
}

void PrivateTransport::Revoke(const Id& identity, std::uint64_t revision)
{
    RequireSupported();
    std::lock_guard lock(m_mutex);
    Require(!IsZero(identity) && identity != m_identity && revision > 0,
            ErrorCode::InvalidArgument, "invalid revocation identity/revision");
    auto current = m_peers.find(identity);
    Require(current == m_peers.end() || revision > current->second.enrollment.revision,
            ErrorCode::Replay, "revocation revision did not advance");
    Require(current != m_peers.end() || m_peers.size() < m_maximum_peers,
            ErrorCode::ResourceExhausted, "revocation tombstone quota reached");
    Peer tombstone;
    tombstone.enrollment.identity = identity;
    tombstone.enrollment.revision = revision;
    tombstone.revoked = true;
    m_peers.insert_or_assign(identity, std::move(tombstone));
}

const PrivateTransport::Peer& PrivateTransport::EligiblePeer(const Id& identity, std::uint64_t now_ms) const
{
    auto peer = m_peers.find(identity);
    Require(peer != m_peers.end(), ErrorCode::WrongRole, "peer is not locally enrolled");
    Require(!peer->second.revoked, ErrorCode::WrongRole, "peer enrollment has been revoked");
    Require(now_ms >= peer->second.enrollment.not_before_ms && now_ms < peer->second.enrollment.expires_ms,
            ErrorCode::Expired, "peer enrollment is not currently valid");
    return peer->second;
}

bool PrivateTransport::Enrolled(const Id& identity, std::uint64_t now_ms) const
{
    std::lock_guard lock(m_mutex);
    const auto peer = m_peers.find(identity);
    return peer != m_peers.end() && !peer->second.revoked &&
           now_ms >= peer->second.enrollment.not_before_ms && now_ms < peer->second.enrollment.expires_ms;
}

Bytes PrivateTransport::Seal(const Envelope& record, std::uint64_t now_ms)
{
    RequireSupported();
    if (m_boundary_guard) m_boundary_guard();
    std::lock_guard lock(m_mutex);
    PrivateRecord(record);
    Require(record.sender == m_identity, ErrorCode::WrongRole, "record signer is not this private endpoint");
    m_crypto->Verify(record, m_genesis, now_ms);
    const auto& peer = EligiblePeer(record.recipient, now_ms);
    const auto expires_seconds = record.expires_ms / 1000;
    Require(expires_seconds > now_ms / 1000 && expires_seconds - now_ms / 1000 <= 86400,
            ErrorCode::Expired, "private transport expiry must be within 24 hours");
#if defined(COMPUTENET_HAVE_PRIVATE_MESSAGE) && COMPUTENET_HAVE_PRIVATE_MESSAGE
    const cc::MessageBinding binding{Hex(m_genesis), PRIVATE_APPLICATION, Hex(record.sender),
        Hex(record.recipient), Hex(m_crypto->RecordId(record)), record.sequence, expires_seconds};
    auto wire = cc::seal_message(*m_crypto->Provider(), *m_signer, peer.kem, binding, EncodeEnvelope(record));
    return Prefix(record.sender, record.recipient, wire);
#else
    (void)peer;
    return {}; // RequireSupported always throws in this build.
#endif
}

ApplyResult PrivateTransport::Receive(std::span<const std::uint8_t> frame, std::uint64_t now_ms,
                                      const DurableAccept& durable_accept)
{
    RequireSupported();
    Require(static_cast<bool>(durable_accept), ErrorCode::PersistenceFailure,
            "durable record acceptance is required before private acknowledgment");
    Require(frame.size() > PREFIX_BYTES && frame.size() <= MAX_PRIVATE_FRAME_BYTES,
            ErrorCode::FrameTooLarge, "private frame size is outside bound");
    Require(std::equal(MAGIC.begin(), MAGIC.end(), frame.begin()), ErrorCode::UnsupportedVersion,
            "unsupported private frame magic/version");
    Id sender{}, recipient{};
    std::copy_n(frame.begin() + 8, 32, sender.begin());
    std::copy_n(frame.begin() + 40, 32, recipient.begin());
    Require(recipient == m_identity, ErrorCode::WrongRecipient, "private frame recipient differs from local identity");
    std::uint32_t length{0};
    for (std::size_t index = 72; index < PREFIX_BYTES; ++index) length = (length << 8) | frame[index];
    Require(length == frame.size() - PREFIX_BYTES, ErrorCode::InvalidArgument,
            "private frame length mismatch or trailing bytes");
    {
        std::lock_guard lock(m_mutex);
        (void)EligiblePeer(sender, now_ms);
    }
    // Vault reload and key decrypt run only after the cheap frame checks.
    if (m_boundary_guard) m_boundary_guard();
    std::lock_guard lock(m_mutex);
    const auto& peer = EligiblePeer(sender, now_ms);
#if defined(COMPUTENET_HAVE_PRIVATE_MESSAGE) && COMPUTENET_HAVE_PRIVATE_MESSAGE
    cc::MessageBinding authenticated;
    auto opened = cc::open_message(*m_crypto->Provider(), *m_kem, peer.signer,
        frame.subspan(PREFIX_BYTES), Hex(m_genesis), PRIVATE_APPLICATION, Hex(sender), Hex(m_identity), now_ms / 1000,
        [&](const cc::MessageBinding& binding, cc::ByteView) {
            // Authentication has finished, but no peer-visible acceptance or replay
            // tombstone is committed here. Replay consumption and inbox persistence
            // are one Ledger::Apply transaction below. A failed callback/record check
            // therefore cannot permanently consume an operation that was never applied.
            Require(binding.operation_id.size() == 64, ErrorCode::InvalidArgument,
                    "private operation ID must be the canonical record ID");
            (void)ParseId(binding.operation_id);
            authenticated = binding;
            return true;
        });
    Require(opened.plaintext.size() <= MAX_FRAME_BYTES, ErrorCode::FrameTooLarge,
            "private plaintext exceeds native record limit");
    auto record = DecodeEnvelope(opened.plaintext.view());
    PrivateRecord(record);
    m_crypto->Verify(record, m_genesis, now_ms);
    const auto record_id = m_crypto->RecordId(record);
    Require(record.sender == sender && record.recipient == m_identity &&
            record.public_key_der == peer.enrollment.signing_public_der,
            ErrorCode::WrongRole, "sealed record differs from enrolled signer/recipient");
    Require(authenticated.operation_id == Hex(record_id) && authenticated.sequence == record.sequence &&
            authenticated.expires_at == record.expires_ms / 1000,
            ErrorCode::Conflict, "sealed operation, sequence, or expiry differs from signed record");
    auto result = durable_accept(record, now_ms);
    Require(result.record_id == record_id || (result.duplicate && !IsZero(result.record_id)),
            ErrorCode::PersistenceFailure, "durable inbox returned a different accepted operation");
    return result;
#else
    (void)peer;
    return {}; // RequireSupported always throws in this build.
#endif
}

} // namespace computenet
