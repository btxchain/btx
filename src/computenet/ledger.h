// Copyright (c) 2026 The BTX developers. MIT software license.
#ifndef BITCOIN_COMPUTENET_LEDGER_H
#define BITCOIN_COMPUTENET_LEDGER_H
#include <computenet/crypto.h>
#include <memory>
#include <mutex>
#include <optional>

namespace computenet {
struct Policy {
    bool hosting_enabled{false};
    bool draining{false};
    std::uint64_t revision{1};
    Id digest{};
    std::uint32_t capacity_slots{0};
    std::uint32_t per_requester_slots{1};
    std::uint64_t max_active_ms{3600000};
    std::uint64_t max_quote_ttl_ms{300000};
    std::uint64_t max_offer_ttl_ms{3600000};
    std::uint64_t price_atoms_per_hour{0};
    std::string profile{"btx-cpu-matmul-v1"};
    std::string runtime{"btx-cpu-matmul-v1"};
    std::string region{"UNSPECIFIED"};
    // Native worker qualification is a separate local admission gate in service.
    bool private_workloads_allowed{false};
};
// Journal room, counted in entries of the size of a usage receipt with its
// ML-DSA-87 key and signature (about 8.3 KiB). A new lease needs room for its
// records without the metering. The metering of a lease ends while every open
// lease still has room for its closing records.
inline constexpr std::uint64_t JOURNAL_ENTRY_BYTES{8704};
inline constexpr std::uint64_t LEASE_START_ENTRIES{12};
inline constexpr std::uint64_t LEASE_CLOSING_ENTRIES{4};
struct LedgerConfig {
    Id genesis{};
    Id provider_identity{};
    Id owner_identity{}; // provisioned local trust anchor, never taken from a peer
    std::string journal_path;
    std::size_t max_records{10000};
    std::uint64_t max_journal_bytes{64ULL * 1024 * 1024};
    std::uint32_t max_page_size{100};
};
enum class LeaseState { Held, Acknowledged, JobAdmitted, Ready, Running, Paused, Draining, Interrupted, StopAttested, Closed, Expired };
const char* StateName(LeaseState state) noexcept;
struct Lease {
    Id id{}, quote_id{}, mandate_id{}, requester{}, provider{}, job_id{}, attempt_id{};
    Id artifact_digest{}, policy_digest{}, meter_epoch{}, last_receipt_id{};
    std::string profile;
    LeaseState state{LeaseState::Held};
    std::uint64_t slots{0}, max_active_ms{0}, max_atoms{0}, price_atoms_per_hour{0};
    std::uint64_t active_ms{0}, charged_atoms{0}, accepted_ms{0}, accepted_atoms{0};
    std::uint64_t receipt_sequence{0}, last_window_end_ns{0}, ready_ms{0};
    std::uint64_t cancel_ms{0}, deadline_ms{0}, mandate_expires_ms{0};
    // Wall time accumulated while Paused. Usage may not bill this interval.
    std::uint64_t paused_wall_ms{0}, pause_started_ms{0};
    Id pause_note_id{};
    bool recovery_required{false};
    bool execution_started{false};
    bool process_stop_observed{false};
    bool no_execution_confirmed{false};
    Id result_id{};
    // First Fault or Cancel of this lease. A Cancel after a result or an accepted
    // charge does not set it. Journal replay restores it.
    std::optional<Kind> ended_by{};
};
// Signed local control notes. These are not protocol envelope kinds and cannot
// become a wallet transaction. Pause/resume fence one existing hold. A payout
// note binds an accepted obligation and stays unpaid.
inline constexpr std::string_view CONTROL_NOTE_DOMAIN{"BTX/ComputeNet/Control/v1"};
enum class NoteKind : std::uint8_t { Pause = 1, Resume = 2, Payout = 3, Epoch = 4 };
struct ControlNote {
    NoteKind kind{NoteKind::Pause};
    Id genesis{}, sender{}, recipient{}, nonce{};
    std::uint64_t sequence{0}, created_ms{0}, expires_ms{0}, amount_atoms{0};
    Id lease_id{}, attempt_id{}, receipt_id{};
    Id link_id{}; // Resume: pause note. Payout: acceptance. Pause: zero.
    Id payer{}, beneficiary{}, idempotency_id{};
    Bytes public_key_der;
    Bytes signature;
};
struct PayoutRequest {
    Id id{}, lease_id{}, receipt_id{}, acceptance_id{}, payer{}, beneficiary{}, idempotency_id{};
    std::uint64_t amount_atoms{0};
    std::string status{"PAYMENT_UNQUALIFIED"};
};
struct CheckpointResult {
    std::size_t dropped_records{0};
    std::uint64_t owner_epoch{0};
    std::uint64_t outstanding_atoms{0};
    std::size_t obligations{0};
    std::size_t revoked{0};
};
Bytes ControlSigningBytes(const ControlNote& note);
Bytes EncodeControlNote(const ControlNote& note);
ControlNote DecodeControlNote(std::span<const std::uint8_t> bytes, bool journal = false);
struct Obligation {
    Id id{}, lease_id{}, quote_id{}, acceptance_id{}, receipt_id{}, payer{}, beneficiary{};
    std::string asset{"BTX"};
    std::uint64_t amount_atoms{0};
    std::string status{"ACCRUED_UNSETTLED"};
};
struct ApplyResult { Id record_id{}; Id lease_id{}; bool duplicate{false}; };
struct RecordPage { std::vector<Envelope> records; std::string next_cursor; bool complete{false}; };
struct LedgerHealth {
    bool recovery_required{false};
    std::uint64_t held_slots{0}, active_slots{0}, draining_slots{0}, outstanding_atoms{0};
    std::size_t records{0}, leases{0};
    bool settlement_qualified{false};
    std::uint64_t automatic_spend_atoms{0};
    std::uint64_t paused_slots{0};
};

// Direct local owner control is intentionally distinct from signed network
// messages. This class has no wallet APIs and cannot produce a transaction.
// Pause and resume are signed notes on one hold. Checkpoint notes drop only
// superseded record bodies. Accepted debt, the owner epoch, and replay bounds
// stay. A payout request records that unpaid obligation and never a txid.
// All writes are durable before returning success; uncertain I/O fences service.
class Ledger final {
public:
    Ledger(std::shared_ptr<CryptoContext> crypto, LedgerConfig config);
    ~Ledger();
    Ledger(const Ledger&) = delete;
    Ledger& operator=(const Ledger&) = delete;
    void SetPolicy(const Policy& policy);
    Policy GetPolicy() const;
    std::uint64_t NextSequence(const Id& sender) const;
    bool HasMeterRoom() const;
    std::uint64_t OwnerEpoch() const;
    // Clock expiry releases only reservations that have never admitted a job.
    std::size_t ExpireReservations(std::uint64_t now_ms);
    std::vector<Lease> GetLeases() const;
    std::optional<Lease> FindJob(const Id& job_id) const;
    ApplyResult Apply(const Envelope& envelope, std::uint64_t now_ms);
    std::optional<Lease> GetLease(const Id& lease_id) const;
    std::optional<Envelope> GetRecord(const Id& record_id) const;
    std::optional<Envelope> FindQuoteForRequest(const Id& request_id) const;
    RecordPage ListOffers(std::uint64_t now_ms, std::size_t limit = 100, const std::string& cursor = {}) const;
    RecordPage ListReceipts(const Id& lease_id, std::size_t limit = 100, const std::string& cursor = {}) const;
    std::vector<Obligation> GetObligations(const std::optional<Id>& lease_id = {}) const;
    std::vector<PayoutRequest> GetPayouts(const std::optional<Id>& lease_id = {}) const;
    // Signed pause, resume, or owner payout request. Duplicate bytes are idempotent.
    // Payout does not settle, spend, or invent a transaction.
    ApplyResult ApplyControl(const ControlNote& note, std::uint64_t now_ms);
    // Drops superseded record bodies only. Liabilities, revocation high-water,
    // and sequence bounds are retained and checked into the checkpoint note.
    CheckpointResult Checkpoint(std::uint64_t now_ms);
    LedgerHealth Health() const;
    // Only call after the trusted local worker supervisor independently reaps
    // the exact attempt and confirms the sandbox is gone. A peer Stop record
    // only moves to StopAttested and never releases local resources by itself.
    void ObservePhysicalStop(const Id& lease_id, const Id& attempt_id,
                             const Id& stop_record_id);
    // Call only after the trusted supervisor durably tombstones this exact job
    // while proving it never created a child. This is distinct from a reap.
    // A revoked/draining lease qualifies only if it never acknowledged Start.
    void ObserveNoExecution(const Id& lease_id, const Id& attempt_id, const Id& job_id);
    const LedgerConfig& Config() const { return m_config; }
private:
    struct State;
    struct Change;
    std::shared_ptr<CryptoContext> m_crypto;
    LedgerConfig m_config;
    std::unique_ptr<State> m_state;
    mutable std::mutex m_mutex;
    int m_fd{-1};
    int m_directory_fd{-1};
    std::uint64_t m_journal_size{0};
    std::uint64_t m_journal_sequence{0};
    Id m_journal_hash{};
    bool m_fenced{false};
    void OpenAndReplay();
    std::uint64_t JournalLimit(bool safety) const;
    bool HasRoom(const State& state, std::uint64_t entries_per_lease, std::uint64_t new_leases) const;
    void Append(std::uint8_t type, std::span<const std::uint8_t> payload, bool safety = false);
    ApplyResult ApplyTo(State& state, const Envelope& envelope, std::uint64_t now_ms, bool replay);
    void Check() const;
    ApplyResult ApplyControlTo(State& state, const ControlNote& note, std::uint64_t now_ms, bool replay);
    void ApplyCheckpointPayload(State& state, std::span<const std::uint8_t> payload, bool replay);
    bool SupersededRecord(const State& state, const Id& id, const Envelope& record) const;
    Id ObligationDigest(const State& state) const;
    Id RevocationDigest(const State& state) const;
    Id SequenceDigest(const State& state) const;
    Id SuppressedDigest(const State& state) const;
};
} // namespace computenet
#endif
