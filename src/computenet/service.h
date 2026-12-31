// Copyright (c) 2026 The BTX developers. MIT software license.
#ifndef BITCOIN_COMPUTENET_SERVICE_H
#define BITCOIN_COMPUTENET_SERVICE_H
#include <computenet/ledger.h>
#include <computenet/mailbox.h>
#include <computenet/worker/controller.h>
#include <univalue.h>
#include <atomic>
#include <condition_variable>
#include <functional>
#include <set>
#include <thread>

namespace computenet {
/** Bound by the authenticated local RPC configuration, never by JSON fields. */
struct Caller { bool owner{false}; Id identity{}; };
struct ServiceConfig {
    LedgerConfig ledger;
    std::string worker_executable;
    std::string worker_sha256;
    std::string worker_directory;
    bool allow_hosting{false};
    worker::AdmissionGate admission_gate;
    // Reload the dedicated CryptoCore vault identity and qualification at every
    // signing boundary. No wallet key or unrestricted callback crosses here.
    std::function<void(Envelope&)> sign;
};
std::uint64_t EpochMs();
UniValue EnvelopeJson(const CryptoContext& crypto, const Envelope& envelope);
UniValue LeaseJson(const Lease& lease);
void StrictObject(const UniValue& object, std::initializer_list<const char*> required,
                  std::initializer_list<const char*> optional = {});
std::string JsonString(const UniValue& object, const char* name, std::size_t maximum = 512);
std::uint64_t JsonUnsigned(const UniValue& object, const char* name, std::uint64_t maximum);

/** One lightweight service instance in btxd. The child owns execution. */
class Service final {
public:
    Service(std::shared_ptr<CryptoContext> crypto, ServiceConfig config);
    ~Service();
    Service(const Service&) = delete;
    Service& operator=(const Service&) = delete;
    UniValue Execute(const std::string& method, const UniValue& request, const Caller& caller);
    // Public transport can call only ImportPublic. Economic records require
    // the authenticated CryptoCore private-message route or local RPC.
    ApplyResult ImportPublic(const Envelope& envelope);
    ApplyResult ImportPrivate(const Envelope& envelope);
    Envelope MakeChannelHello(const Id& recipient, const Id& challenge, const Id& local_challenge);
    RecordPage Offers(std::size_t limit, const std::string& cursor = {}) const;
    // Active leases shared with peer (provider ledger + requester mailbox).
    std::size_t ActiveLeaseCount(const Id& peer) const;
    std::shared_ptr<CryptoContext> Crypto() const { return m_crypto; }
    Id Identity() const { return m_config.ledger.provider_identity; }
    Id Genesis() const { return m_config.ledger.genesis; }
    void SetEmitter(std::function<void(const Envelope&)> emit);
    // This callback queues only. Encryption must happen outside service locks.
    void SetDirectedEmitter(std::function<bool(std::int64_t, const Envelope&)> emit);
    void Stop() noexcept;
private:
    std::shared_ptr<CryptoContext> m_crypto;
    ServiceConfig m_config;
    Ledger m_ledger;
    Mailbox m_mailbox;
    mutable std::mutex m_mutex;
    std::condition_variable m_condition;
    std::unique_ptr<worker::WorkerController> m_worker;
    std::optional<worker::Qualification> m_qualification;
    std::optional<worker::PerformanceSample> m_performance;
    std::map<Id, std::uint64_t> m_harvested;
    // Lease ids already reported to the commercial book. The book itself is process-local.
    std::set<Id> m_commercial_noted;
    std::thread m_monitor;
    bool m_stopping{false};
    std::string m_failure;
    std::function<void(const Envelope&)> m_emit;
    std::function<bool(std::int64_t, const Envelope&)> m_directed_emit;
    struct PauseMeter {
        std::uint64_t baseline_ms{0};
        std::uint64_t carry_ms{0};
        std::uint64_t suppressed_ms{0};
        bool suspended{false};
    };
    std::map<Id, PauseMeter> m_pause_meters;
    std::map<std::pair<Id, Kind>, Envelope> m_public_catalog;
    Envelope Sign(Kind kind, const Id& recipient, Fields fields, std::uint64_t ttl_ms);
    Envelope Publish();
    Envelope Quote(const UniValue& request, const Id& request_id = {});
    ApplyResult ApplyLocked(const Envelope& envelope);
    // Counts a lease once, when the ledger shows how it ended.
    void NoteCommercialOutcomeLocked(const Id& lease_id);
    void ReplayEvidenceLocked(const Id& lease_id);
    void HarvestLocked();
    void Monitor() noexcept;
    void ConfigureWorkerLocked();
    void RequireOwner(const Caller& caller) const;
    Lease ScopedLease(const Id& id, const Caller& caller) const;
    UniValue Status(const Caller& caller) const;
    RecordPage OffersLocked(std::size_t limit, const std::string& cursor) const;
};
} // namespace computenet
#endif
