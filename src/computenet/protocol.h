// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_COMPUTENET_PROTOCOL_H
#define BITCOIN_COMPUTENET_PROTOCOL_H

#include <array>
#include <cstdint>
#include <map>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace computenet {
using Bytes = std::vector<std::uint8_t>;
using Id = std::array<std::uint8_t, 32>;
using Fields = std::map<std::string, std::string>;
inline constexpr std::uint16_t PROTOCOL_VERSION{1};
inline constexpr std::uint8_t SERVICE_ID{3};
inline constexpr std::size_t MAX_PAYLOAD_BYTES{16 * 1024};
inline constexpr std::size_t MAX_FRAME_BYTES{32 * 1024};
inline constexpr std::size_t MAX_FIELDS{40};
inline constexpr std::size_t MAX_FIELD_BYTES{512};
inline constexpr std::uint64_t MAX_ACTIVE_MS{7ULL * 24 * 3600 * 1000};
// A provider signs at most one usage receipt per interval, and one final receipt.
inline constexpr std::uint32_t METER_INTERVAL_MS{1000};
inline constexpr std::uint64_t MAX_ATOMS{21000000ULL * 100000000ULL};

enum class ErrorCode {
    InvalidArgument, UnsupportedVersion, FrameTooLarge, SignatureInvalid,
    WrongGenesis, WrongRecipient, WrongRole, Expired, ClockRollback, Replay,
    NotFound, Conflict, HostingDisabled, PolicyChanged, ResourceExhausted,
    SpendNotAuthorized, ReceiptGap, MeterReplay, RecoveryRequired,
    InvalidState, PaymentUnqualified, UnsafePath, PersistenceFailure,
    CryptoCoreUnavailable, ConfidentialityUnqualified, SandboxUnavailable
};
const char* ErrorName(ErrorCode code) noexcept;
class Error final : public std::runtime_error {
public:
    Error(ErrorCode code, const std::string& message) : std::runtime_error(message), m_code(code) {}
    ErrorCode code() const noexcept { return m_code; }
private:
    ErrorCode m_code;
};

enum class Kind : std::uint8_t {
    Offer = 1, Quote = 2, Mandate = 3, Reservation = 4, LeaseAck = 5,
    Job = 6, Ready = 7, Start = 8, Usage = 9, Acceptance = 10,
    Cancel = 11, Fault = 12, Stop = 13, Result = 14, Revoke = 15,
    Capability = 16, QuoteRequest = 17, ChannelHello = 18,
    // Kinds 1..18 stay stable. 19 and 20 are authenticated private receipt-history
    // pagination only. A page does not accept usage, create debt, or authorize a
    // wallet transaction.
    HistoryRequest = 19, // requester asks for one bounded lease-scoped page
    HistoryPage = 20,    // provider returns that page's exact usage-receipt chain
    // Kinds 21 and 22 are requester statements. They do not create an obligation,
    // change a lease, or authorize a wallet transaction.
    CommercialTerms = 21,
    ReputationStatement = 22
};
static_assert(static_cast<unsigned>(Kind::ChannelHello) == 18, "kind ids 1..18 stay stable");
static_assert(static_cast<unsigned>(Kind::HistoryRequest) == 19, "history_request is kind 19");
static_assert(static_cast<unsigned>(Kind::HistoryPage) == 20, "history_page is kind 20");
static_assert(static_cast<unsigned>(Kind::CommercialTerms) == 21, "commercial_terms is kind 21");
static_assert(static_cast<unsigned>(Kind::ReputationStatement) == 22, "reputation_statement is kind 22");
// Eight receipt ids fill the existing 512-byte field maximum (8 * 64 hex chars).
inline constexpr std::uint64_t MAX_HISTORY_PAGE_SIZE{8};
enum class Role : std::uint8_t { Provider = 1, Owner = 2, Requester = 3 };
const char* KindName(Kind kind) noexcept;
Kind ParseKind(std::string_view name);
const char* RoleName(Role role) noexcept;
Role RequiredRole(Kind kind);

struct Envelope {
    std::uint16_t version{PROTOCOL_VERSION};
    std::uint8_t service{SERVICE_ID};
    Kind kind{Kind::Offer};
    Role role{Role::Provider};
    Id genesis{};
    Id sender{};
    Id recipient{}; // zero only for public offers/capabilities
    std::uint64_t sequence{0};
    Id nonce{};
    std::uint64_t created_ms{0};
    std::uint64_t expires_ms{0};
    Fields fields;
    Bytes public_key_der;
    Bytes signature;
};

bool IsZero(const Id& id) noexcept;
std::string Hex(std::span<const std::uint8_t> bytes);
Id ParseId(std::string_view text);
Bytes ParseHex(std::string_view text, std::size_t maximum_bytes);
std::uint64_t ParseUnsigned(std::string_view text, std::uint64_t maximum = UINT64_MAX);
std::uint64_t Number(const Fields& fields, std::string_view name, std::uint64_t maximum = UINT64_MAX);
const std::string& Field(const Fields& fields, std::string_view name);
Id IdField(const Fields& fields, std::string_view name, bool allow_zero = false);
void ValidateFields(Kind kind, const Fields& fields);
std::vector<Id> ReceiptChain(const Fields& fields);
Bytes EncodeFields(const Fields& fields);
Fields DecodeFields(std::span<const std::uint8_t> bytes);
Bytes SigningBytes(const Envelope& envelope);
Bytes EncodeEnvelope(const Envelope& envelope);
Envelope DecodeEnvelope(std::span<const std::uint8_t> bytes);
std::uint64_t CumulativeCharge(std::uint64_t atoms_per_hour, std::uint64_t active_ms);

} // namespace computenet
#endif
