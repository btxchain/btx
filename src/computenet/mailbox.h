// Copyright (c) 2026 The BTX developers. MIT software license.
#ifndef BITCOIN_COMPUTENET_MAILBOX_H
#define BITCOIN_COMPUTENET_MAILBOX_H
#include <computenet/ledger.h>
#include <memory>
#include <mutex>
#include <optional>
#include <vector>

namespace computenet {
// Evidence-only slice of usage receipts. It does not accept usage or create debt.
struct ReceiptHistoryPage {
    std::vector<Envelope> records;
    Id cursor{};
    Id next_cursor{};
    bool complete{false};
};
// The requester mailbox stores authenticated evidence only. It has no capacity,
// mandate, execution, debt, wallet or settlement transition. Incoming records
// must be signed by a provider and addressed to this exact local identity;
// outgoing records must be locally signed owner/requester messages.
// Connection ChannelHello proofs are ephemeral and forbidden in both directions.
//
// history_request (kind 19) and history_page (kind 20) are private receipt-history
// evidence carried on the encrypted peer route. The cursor is the record id of the
// last covered usage receipt, or 32 zero bytes to start at receipt_sequence 1.
// A page starts strictly after that cursor, holds at most eight receipts, and never
// accepts usage, creates an obligation, or authorizes a wallet transaction.
class Mailbox final {
public:
    Mailbox(std::shared_ptr<CryptoContext> crypto, Id genesis, Id local_identity,
            std::string absolute_journal_path);
    ~Mailbox();
    Mailbox(const Mailbox&) = delete;
    Mailbox& operator=(const Mailbox&) = delete;
    ApplyResult Store(const Envelope& envelope, bool outgoing, std::uint64_t now_ms);
    RecordPage List(bool outgoing, std::size_t limit = 64,
                    const std::string& cursor = {}) const;
    // Read a bounded usage chain for this exact lease, attempt and requester.
    // A zero cursor starts at sequence 1. next_cursor is the last included id
    // and is excluded from the following page. Holes and overlaps throw.
    ReceiptHistoryPage ReceiptHistory(const Id& lease_id, const Id& attempt_id,
                                      const Id& requester, const Id& cursor,
                                      std::size_t page_limit) const;
    std::optional<Envelope> Get(const Id& record_id) const;
    // True when an incoming provider record answers a record this mailbox sent
    // to that provider: a Quote its QuoteRequest, a lease record its
    // Reservation. A HistoryPage is checked against its request by Store.
    bool AnswersOutgoing(const Envelope& envelope) const;
    // Distinct locally reserved leases with peer that have not received Stop.
    std::size_t ActiveLeases(const Id& peer, std::uint64_t now_ms = 0) const;
    std::uint64_t NextSequence() const;
    static constexpr std::size_t MAX_RECORDS{8192};
    // The last records are kept for a result, fault, stop, cancel, acceptance
    // and the other records of a lease that is already open. Usage and new
    // quotes stop before them, so a full mailbox can still close its leases.
    static constexpr std::size_t CLOSING_RECORDS{64};
    // From one provider, outside the leases reserved with it. Each local quote
    // request adds room for its answer.
    static constexpr std::size_t MAX_RECORDS_PER_PROVIDER{256};
    // Per reserved lease. Usage may exceed one receipt per quoted interval by
    // this many, which covers the worker's ten extra seconds of wall time and
    // its final sample. The other lease records have the same room of their own,
    // so metering cannot keep out the result, fault or stop.
    static constexpr std::size_t LEASE_RECORD_MARGIN{32};
    static constexpr std::uint64_t MAX_JOURNAL_BYTES{128ULL * 1024 * 1024};
private:
    struct State;
    std::shared_ptr<CryptoContext> m_crypto;
    Id m_genesis{}, m_local_identity{};
    std::string m_path;
    std::unique_ptr<State> m_state;
    mutable std::mutex m_mutex;
    int m_fd{-1}, m_directory_fd{-1};
    std::uint64_t m_size{0}, m_sequence{0};
    Id m_hash{};
    bool m_fenced{false};
    void Check() const;
    void OpenAndReplay();
    void Append(std::span<const std::uint8_t> payload);
    static std::size_t AdmissionLimit(Kind kind) noexcept;
    ApplyResult Validate(const State& state, const Envelope& envelope, bool outgoing,
                         std::uint64_t now_ms, bool replay) const;
    static void Commit(State& state, const Id& id, const Envelope& envelope, bool outgoing,
                       std::uint64_t now_ms);
    void ValidateHistory(const State& state, const Envelope& envelope, bool outgoing) const;
    void CheckProviderQuota(const State& state, const Envelope& envelope) const;
    friend struct HistoryWalk;
};
} // namespace computenet
#endif
