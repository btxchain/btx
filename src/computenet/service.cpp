// Copyright (c) 2026 The BTX developers. MIT software license.
#include <computenet/service.h>
#include <commercial/book.h>
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <map>
#include <set>
#ifdef __linux__
#include <csignal>
#include <unistd.h>
#endif

namespace computenet {
namespace {
[[noreturn]] void Reject(ErrorCode code, const std::string& message) { throw Error(code, message); }
void Require(bool condition, ErrorCode code, const std::string& message) { if (!condition) Reject(code, message); }
bool Boolean(const UniValue& value, const char* key) {
    Require(value[key].isBool(), ErrorCode::InvalidArgument, "boolean required");
    return value[key].get_bool();
}
std::size_t PageLimit(const UniValue& value) { return value.exists("limit") ? JsonUnsigned(value, "limit", 64) : 32; }
std::string Cursor(const UniValue& value) { return value.exists("cursor") ? JsonString(value, "cursor", 64) : ""; }
Envelope InputEnvelope(const UniValue& request, const char* key = "envelope_hex") {
    return DecodeEnvelope(ParseHex(JsonString(request, key, MAX_FRAME_BYTES * 2), MAX_FRAME_BYTES));
}
UniValue PageJson(const CryptoContext& crypto, const RecordPage& page) {
    UniValue result(UniValue::VOBJ), records(UniValue::VARR);
    for (const auto& record : page.records) records.push_back(EnvelopeJson(crypto, record));
    result.pushKV("records", records); result.pushKV("next_cursor", page.next_cursor);
    result.pushKV("complete", false); return result;
}
UniValue PolicyJson(const Policy& policy) {
    UniValue result(UniValue::VOBJ);
    result.pushKV("hosting_enabled", policy.hosting_enabled); result.pushKV("draining", policy.draining);
    result.pushKV("revision", policy.revision); result.pushKV("policy_digest", Hex(policy.digest));
    result.pushKV("capacity_slots", policy.capacity_slots); result.pushKV("per_requester_slots", policy.per_requester_slots);
    result.pushKV("max_active_ms", policy.max_active_ms); result.pushKV("price_atoms_per_hour", std::to_string(policy.price_atoms_per_hour));
    result.pushKV("profile_id", policy.profile); result.pushKV("runtime_profile", policy.runtime); result.pushKV("region", policy.region);
    result.pushKV("private_workloads_allowed", false); result.pushKV("egress_policy", "DENY");
    return result;
}
Fields LeaseFields(const Lease& lease) {
    return {{"lease_id", Hex(lease.id)}, {"attempt_id", Hex(lease.attempt_id)}, {"job_id", Hex(lease.job_id)}};
}
void RequireAdmittedCounterparty(const Id& sender, const Id& provider, Kind kind) {
    if (sender == provider || (kind != Kind::Reservation && kind != Kind::QuoteRequest &&
                               kind != Kind::Offer && kind != Kind::Capability &&
                               kind != Kind::CommercialTerms && kind != Kind::ReputationStatement)) return;
    Require(btx::commercial::Book::Instance().Admits(btx::p2p::Service::ComputeNet, sender),
            ErrorCode::SpendNotAuthorized, "counterparty is outside the ComputeNet allowlist");
}
void CancelActiveWorkers(const Ledger& ledger, worker::WorkerController* worker) noexcept {
    if (!worker) return;
    for (const auto& lease : ledger.GetLeases()) {
        if (!IsZero(lease.job_id) && lease.state != LeaseState::Closed) {
            try { worker->Cancel(Hex(lease.job_id)); } catch (...) {}
        }
    }
}
// CPU observed while a hold is suspended. Subtracted from later usage so paused
// wall time is not billed and a worker that kept running cannot fence the service.
void SignalWorker(worker::WorkerController* worker, const std::string& job_hex, int signo) noexcept {
#ifdef __linux__
    if (!worker || job_hex.empty() || signo == 0) return;
    try {
        const auto snap = worker->Get(job_hex);
        if (snap.child_pid > 1 && !snap.physical_stop_confirmed) {
            ::kill(-snap.child_pid, signo);
            ::kill(snap.child_pid, signo);
        }
    } catch (...) {}
#else
    (void)worker; (void)job_hex; (void)signo;
#endif
}
void CancelWorkerIfPresent(worker::WorkerController* worker, const std::string& job_hex) {
    if (!worker || job_hex.empty()) return;
    try {
        worker->Cancel(job_hex);
    } catch (const worker::WorkerError& error) {
        if (error.Code() != "JOB_NOT_FOUND") throw;
    }
}
template <typename MeterMap>
std::uint64_t BillableActive(const MeterMap& meters, const Id& job, std::uint64_t worker_active) {
    const auto found = meters.find(job);
    if (found == meters.end()) return worker_active;
    const auto suppressed = found->second.suppressed_ms;
    return worker_active > suppressed ? worker_active - suppressed : 0;
}
std::uint64_t PauseAllowance(const Lease& lease) {
    const auto now = EpochMs();
    if (lease.ready_ms == 0 || now < lease.ready_ms || lease.paused_wall_ms > now - lease.ready_ms) return lease.active_ms;
    const auto span = now - lease.ready_ms - lease.paused_wall_ms + 60000;
    return std::min(lease.max_active_ms, span);
}
template <typename MeterMap>
void NotePausedCpu(MeterMap& meters, const Id& job, const Lease& lease, std::uint64_t worker_active) {
    const auto found = meters.find(job);
    if (found == meters.end()) return;
    auto& meter = found->second;
    if (!meter.suspended && lease.state != LeaseState::Paused) return;
    if (worker_active > meter.baseline_ms) {
        meter.suppressed_ms = std::max(meter.suppressed_ms, meter.carry_ms + (worker_active - meter.baseline_ms));
    }
}
template <typename MeterMap>
bool PauseOverlap(const MeterMap& meters, const Id& job) {
    const auto found = meters.find(job);
    return found != meters.end() && found->second.suppressed_ms > 0;
}
template <typename MeterMap>
bool PauseWallFault(const MeterMap& meters, const Id& job, const Lease& lease, const std::string& fault) {
    if (fault != "WALL_LIMIT_REACHED" && fault != "WALL_LIMIT") return false;
    if (lease.state == LeaseState::Paused) return true;
    const auto found = meters.find(job);
    return found != meters.end() && found->second.suspended;
}
}
std::uint64_t EpochMs() {
    const auto value = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    Require(value > 0, ErrorCode::ClockRollback, "system clock is invalid");
    // Time synchronization can set the system clock back. The journals refuse a
    // time before their last entry, and the monitor answers a refusal by
    // cancelling every job. Keep the latest time seen instead, for as long as
    // the protocol lets a record be ahead of its reader. A larger step is refused.
    static std::atomic<std::uint64_t> latest{0};
    const auto now = static_cast<std::uint64_t>(value);
    auto seen = latest.load();
    while (now > seen) {
        if (latest.compare_exchange_weak(seen, now)) return now;
    }
    return seen - now <= 60000 ? seen : now;
}
void StrictObject(const UniValue& value, std::initializer_list<const char*> required,
                  std::initializer_list<const char*> optional) {
    Require(value.isObject() && value.size() <= 40, ErrorCode::InvalidArgument, "bounded object required");
    std::set<std::string> accepted, seen;
    for (auto key : required) { accepted.insert(key); Require(value.exists(key), ErrorCode::InvalidArgument, std::string("missing field: ") + key); }
    for (auto key : optional) accepted.insert(key);
    for (const auto& key : value.getKeys()) Require(accepted.count(key) && seen.insert(key).second, ErrorCode::InvalidArgument, "unknown or duplicate field");
}
std::string JsonString(const UniValue& value, const char* name, std::size_t maximum) {
    Require(value[name].isStr(), ErrorCode::InvalidArgument, std::string(name) + " requires a string");
    auto text = value[name].get_str(); Require(!text.empty() && text.size() <= maximum, ErrorCode::InvalidArgument, "string size outside bounds"); return text;
}
std::uint64_t JsonUnsigned(const UniValue& value, const char* name, std::uint64_t maximum) {
    const auto& item = value[name]; Require(item.isStr() || item.isNum(), ErrorCode::InvalidArgument, "canonical unsigned integer required");
    return ParseUnsigned(item.isStr() ? item.get_str() : item.getValStr(), maximum);
}
UniValue EnvelopeJson(const CryptoContext& crypto, const Envelope& envelope) {
    UniValue value(UniValue::VOBJ), fields(UniValue::VOBJ);
    for (const auto& [key, text] : envelope.fields) fields.pushKV(key, text);
    value.pushKV("record_id", Hex(crypto.RecordId(envelope))); value.pushKV("envelope_hex", Hex(EncodeEnvelope(envelope)));
    value.pushKV("kind", KindName(envelope.kind)); value.pushKV("signer_role", RoleName(envelope.role));
    value.pushKV("genesis", Hex(envelope.genesis)); value.pushKV("sender", Hex(envelope.sender)); value.pushKV("recipient", Hex(envelope.recipient));
    value.pushKV("sequence", std::to_string(envelope.sequence)); value.pushKV("created_ms", envelope.created_ms); value.pushKV("expires_ms", envelope.expires_ms);
    value.pushKV("fields", fields); return value;
}
UniValue LeaseJson(const Lease& lease) {
    UniValue result(UniValue::VOBJ);
    result.pushKV("lease_id", Hex(lease.id)); result.pushKV("quote_id", Hex(lease.quote_id)); result.pushKV("mandate_id", Hex(lease.mandate_id));
    result.pushKV("job_id", Hex(lease.job_id)); result.pushKV("attempt_id", Hex(lease.attempt_id)); result.pushKV("state", StateName(lease.state));
    result.pushKV("provider_identity", Hex(lease.provider)); result.pushKV("requester_identity", Hex(lease.requester));
    result.pushKV("active_ms", lease.active_ms); result.pushKV("accepted_active_ms", lease.accepted_ms);
    result.pushKV("charged_atoms", std::to_string(lease.charged_atoms)); result.pushKV("accepted_atoms", std::to_string(lease.accepted_atoms));
    result.pushKV("max_atoms", std::to_string(lease.max_atoms)); result.pushKV("max_active_ms", lease.max_active_ms);
    result.pushKV("physical_stop_confirmed", lease.process_stop_observed); result.pushKV("recovery_required", lease.recovery_required);
    result.pushKV("no_execution_confirmed", lease.no_execution_confirmed); result.pushKV("paused_wall_ms", lease.paused_wall_ms);
    result.pushKV("last_receipt_id", Hex(lease.last_receipt_id)); result.pushKV("result_id", Hex(lease.result_id));
    return result;
}
// The first start creates the ledger before the mailbox. A mailbox without a ledger
// means the ledger was lost, so do not start over with an empty one.
static LedgerConfig RefuseLostLedger(const LedgerConfig& config) {
    const auto has_data = [](const std::string& path) {
        std::error_code error;
        const auto bytes = std::filesystem::file_size(path, error);
        return !error && bytes > 0;
    };
    Require(has_data(config.journal_path) || !has_data(config.journal_path + ".mailbox"), ErrorCode::RecoveryRequired,
            "ledger is missing or empty although its mailbox exists; restore the ledger");
    return config;
}
Service::Service(std::shared_ptr<CryptoContext> crypto, ServiceConfig config)
    : m_crypto(std::move(crypto)), m_config(std::move(config)), m_ledger(m_crypto, RefuseLostLedger(m_config.ledger)),
      m_mailbox(m_crypto, m_config.ledger.genesis, m_config.ledger.provider_identity, m_config.ledger.journal_path + ".mailbox") {
    Require(static_cast<bool>(m_config.sign), ErrorCode::CryptoCoreUnavailable, "dedicated CryptoCore signing authority required");
    std::string cursor;
    do {
        const auto page = m_ledger.ListOffers(EpochMs(), 100, cursor);
        for (const auto& offer : page.records) {
            const auto key = std::make_pair(offer.sender, offer.kind);
            auto previous = m_public_catalog.find(key);
            if (previous == m_public_catalog.end() || previous->second.sequence < offer.sequence) m_public_catalog[key] = offer;
        }
        cursor = page.next_cursor;
    } while (!cursor.empty());
    for (const auto& lease : m_ledger.GetLeases()) {
        NoteCommercialOutcomeLocked(lease.id);
    }
    try { ConfigureWorkerLocked(); }
    catch (const std::exception&) { m_failure = "SANDBOX_QUALIFICATION_FAILED"; }
    m_monitor = std::thread([this] { Monitor(); });
}
Service::~Service() { Stop(); }
void Service::SetEmitter(std::function<void(const Envelope&)> emit) { std::lock_guard lock(m_mutex); m_emit = std::move(emit); }
void Service::SetDirectedEmitter(std::function<bool(std::int64_t, const Envelope&)> emit) { std::lock_guard lock(m_mutex); m_directed_emit = std::move(emit); }
void Service::ConfigureWorkerLocked() {
    m_qualification.reset();
    m_performance.reset();
    const auto policy = m_ledger.GetPolicy();
    if (!m_config.allow_hosting || !policy.hosting_enabled || policy.draining) return;
    Require(!m_config.worker_executable.empty() && m_config.worker_sha256.size() == 64 && !m_config.worker_directory.empty(),
            ErrorCode::SandboxUnavailable, "installed pinned worker and private state directory required");
    worker::Options options;
    options.executable_path = m_config.worker_executable; options.executable_sha256 = m_config.worker_sha256;
    options.state_directory = m_config.worker_directory; options.network_genesis = Hex(m_config.ledger.genesis);
    options.provider_id = Hex(m_config.ledger.provider_identity); options.profile_id = policy.profile; options.policy_digest = Hex(policy.digest);
    options.hosting_enabled = true; options.maximum_jobs = policy.capacity_slots; options.maximum_active_ms = policy.max_active_ms;
    options.meter_interval_ms = METER_INTERVAL_MS;
    m_worker = std::make_unique<worker::WorkerController>(*m_crypto->Provider(), options, m_config.admission_gate);
    if (m_worker->RecoveryRequired()) return;
    m_qualification = m_worker->Qualify();
    Require(m_qualification->sandbox_qualified && m_qualification->physical_stop_confirmed && m_qualification->active_ms == 0,
            ErrorCode::SandboxUnavailable, "fresh worker readiness and physical-stop qualification required");
    m_performance = m_worker->ProvePerformance();
    Require(m_performance->delivered && m_performance->active_ms > 0 && !m_performance->output_digest.empty(),
            ErrorCode::SandboxUnavailable, "advertised capacity requires a completed isolated workload");
    m_failure.clear();
}
void Service::RequireOwner(const Caller& caller) const { Require(caller.owner, ErrorCode::SpendNotAuthorized, "owner RPC identity is not authorized by local configuration"); }
Lease Service::ScopedLease(const Id& id, const Caller& caller) const {
    const auto lease = m_ledger.GetLease(id); Require(lease.has_value(), ErrorCode::NotFound, "lease unavailable");
    Require(caller.owner || (!IsZero(caller.identity) && caller.identity == lease->requester), ErrorCode::SpendNotAuthorized, "lease is outside authenticated principal scope");
    return *lease;
}
Envelope Service::Sign(Kind kind, const Id& recipient, Fields fields, std::uint64_t ttl) {
    Envelope envelope; envelope.kind = kind; envelope.genesis = m_config.ledger.genesis; envelope.recipient = recipient;
    envelope.sequence = std::max(m_ledger.NextSequence(m_config.ledger.provider_identity), m_mailbox.NextSequence());
    envelope.created_ms = EpochMs(); envelope.expires_ms = envelope.created_ms + std::min<std::uint64_t>(ttl, 86400000);
    envelope.fields = std::move(fields); m_config.sign(envelope);
    Require(envelope.sender == m_config.ledger.provider_identity, ErrorCode::WrongRole, "provider signing identity changed");
    const auto applied = m_ledger.Apply(envelope, EpochMs());
    if (!applied.duplicate) NoteCommercialOutcomeLocked(applied.lease_id);
    if (envelope.kind == Kind::Offer || envelope.kind == Kind::Capability) m_public_catalog[{envelope.sender, envelope.kind}] = envelope;
    // Emitter only queues immutable envelopes. It must never synchronously call
    // transport Receive/Seal or this service while their admission locks are held.
    if (m_emit) m_emit(envelope);
    return envelope;
}
Envelope Service::Publish() {
    const auto policy = m_ledger.GetPolicy();
    Require(m_config.allow_hosting && m_worker, ErrorCode::HostingDisabled, "hosting requires local startup opt-in and configured worker");
    Require(!m_worker->RecoveryRequired(), ErrorCode::RecoveryRequired, "worker journal requires recovery");
    Require(m_qualification && m_qualification->sandbox_qualified, ErrorCode::SandboxUnavailable, "sandbox has not passed its local readiness check");
    Require(m_performance && m_performance->delivered && m_performance->active_ms > 0 && !m_performance->output_digest.empty(),
            ErrorCode::SandboxUnavailable, "capacity cannot be advertised before the isolated engine delivers work");
    Require(policy.capacity_slots <= worker::HostCpuCount(), ErrorCode::ResourceExhausted, "advertised slots exceed measured host CPUs");
    const auto health = m_ledger.Health();
    const auto occupied = health.held_slots + health.active_slots + health.paused_slots + health.draining_slots;
    const auto price = btx::commercial::Book::Instance().GetPrice();
    if (price.set && price.unit_code != "BTX") {
        const auto list = btx::commercial::Book::Instance().Allowlist(btx::p2p::Service::SwapNet);
        Require(!btx::commercial::Zero(price.swapnet_operator) && std::find(list.begin(), list.end(), price.swapnet_operator) != list.end(),
                ErrorCode::SpendNotAuthorized, "non-BTX unit requires an allowlisted SwapNet operator");
    }
    const auto offer = Sign(Kind::Offer, {}, {{"asset", "BTX"}, {"capacity_slots", std::to_string(policy.capacity_slots > occupied ? policy.capacity_slots - occupied : 0)},
        {"egress_policy", "DENY"}, {"isolation_profile", worker::ISOLATION_PROFILE}, {"max_active_ms", std::to_string(policy.max_active_ms)},
        {"policy_digest", Hex(policy.digest)}, {"price_atoms_per_hour", std::to_string(policy.price_atoms_per_hour)}, {"profile_id", policy.profile},
        {"region", policy.region}, {"runtime_profile", policy.runtime}}, policy.max_offer_ttl_ms);
    if (!price.set) return offer;
    // Kind 21 is a private record and rejects a zero recipient. Address the
    // terms to the provider identity, which is the local sender.
    Sign(Kind::CommercialTerms, m_config.ledger.provider_identity, {{"native_asset", "BTX"},
        {"native_price_atoms_per_hour", std::to_string(price.native_price_atoms_per_hour)},
        {"offer_id", Hex(m_crypto->RecordId(offer))}, {"operator_name", price.operator_name},
        {"price_per_hour", std::to_string(price.price_per_hour)}, {"quote_id", Hex(Id{})},
        {"swapnet_operator_id", Hex(price.swapnet_operator)}, {"unit_account_id", Hex(price.unit_account)},
        {"unit_code", price.unit_code}}, policy.max_offer_ttl_ms);
    return offer;
}
Envelope Service::Quote(const UniValue& request, const Id& request_id) {
    StrictObject(request, {"offer_id", "requester_identity", "max_active_ms", "slots", "max_atoms", "artifact_digest", "input_digest"});
    Require(m_config.allow_hosting && m_worker && !m_worker->RecoveryRequired() && m_qualification && m_qualification->sandbox_qualified,
            ErrorCode::HostingDisabled, "qualified hosting unavailable");
    const auto policy = m_ledger.GetPolicy(); const auto duration = JsonUnsigned(request, "max_active_ms", policy.max_active_ms);
    Require(JsonUnsigned(request, "slots", 1) == 1, ErrorCode::ResourceExhausted, "the qualified CPU profile consumes exactly one slot");
    const auto cost = CumulativeCharge(policy.price_atoms_per_hour, duration);
    Require(ParseUnsigned(JsonString(request, "max_atoms", 20), MAX_ATOMS) >= cost, ErrorCode::SpendNotAuthorized, "quote exceeds requester ceiling");
    Require(JsonString(request, "artifact_digest", 64) == m_config.worker_sha256, ErrorCode::Conflict, "quote must pin the installed worker executable");
    const auto now = EpochMs(); const auto requester = ParseId(JsonString(request, "requester_identity", 64));
    return Sign(Kind::Quote, requester, {{"artifact_digest", JsonString(request, "artifact_digest", 64)}, {"asset", "BTX"}, {"fee_cap_atoms", "0"},
        {"input_digest", JsonString(request, "input_digest", 64)}, {"max_active_ms", std::to_string(duration)}, {"max_atoms", std::to_string(cost)},
        {"offer_id", JsonString(request, "offer_id", 64)}, {"policy_digest", Hex(policy.digest)}, {"price_atoms_per_hour", std::to_string(policy.price_atoms_per_hour)},
        {"profile_id", policy.profile}, {"ready_deadline_ms", std::to_string(now + policy.max_quote_ttl_ms)}, {"request_id", Hex(request_id)}, {"requester_identity", Hex(requester)},
        {"runtime_profile", policy.runtime}, {"slots", "1"}}, policy.max_quote_ttl_ms);
}
ApplyResult Service::ApplyLocked(const Envelope& envelope) {
    RequireAdmittedCounterparty(envelope.sender, m_config.ledger.provider_identity, envelope.kind);
    if (envelope.kind == Kind::CommercialTerms && Field(envelope.fields, "unit_code") != "BTX") {
        const auto op = IdField(envelope.fields, "swapnet_operator_id", true);
        const auto list = btx::commercial::Book::Instance().Allowlist(btx::p2p::Service::SwapNet);
        Require(!btx::commercial::Zero(op) && std::find(list.begin(), list.end(), op) != list.end(),
                ErrorCode::SpendNotAuthorized, "non-BTX unit requires an allowlisted SwapNet operator");
    }
    Require(envelope.role != Role::Provider, ErrorCode::WrongRole, "provider evidence is produced only by the trusted supervisor");
    if (envelope.kind == Kind::Cancel) HarvestLocked();
    // Verify concrete signed inputs before committing an executable job.
    worker::JobRequest job;
    if (envelope.kind == Kind::Job) {
        Require(m_worker && m_config.allow_hosting, ErrorCode::HostingDisabled, "worker hosting is disabled");
        const auto& fields = envelope.fields;
        const auto lease = m_ledger.GetLease(IdField(fields, "lease_id")); Require(lease.has_value(), ErrorCode::NotFound, "lease unavailable");
        job.binding = {Hex(m_config.ledger.genesis), Field(fields, "job_id"), Field(fields, "lease_id"), Field(fields, "attempt_id"),
            Field(fields, "quote_id"), Hex(m_config.ledger.provider_identity), lease->profile, Field(fields, "policy_digest"),
            Field(fields, "artifact_digest"), Field(fields, "input_digest")};
        job.workload.seed = Number(fields, "workload_seed"); job.workload.dimension = Number(fields, "workload_dimension", 64);
        job.workload.iterations = Number(fields, "workload_iterations", 1000000);
        Require(job.workload.dimension >= 16 && job.workload.iterations > 0 && Number(fields, "max_output_bytes") >= 32,
                ErrorCode::InvalidArgument, "fixed CPU dimensions, iterations or output limit outside worker bounds");
        Require(worker::InputDigest(*m_crypto->Provider(), job.workload) == Field(fields, "input_digest"), ErrorCode::Conflict, "signed workload input digest does not match exact CPU arguments");
        Require(Field(fields, "artifact_digest") == m_config.worker_sha256, ErrorCode::Conflict, "signed artifact differs from installed executable");
        job.worker_binary_sha256 = m_config.worker_sha256; job.max_active_ms = lease->max_active_ms;
        job.max_wall_ms = lease->max_active_ms + 10000; job.confidential_payload = Field(fields, "data_class") != "PUBLIC";
    }
    const auto applied = m_ledger.Apply(envelope, EpochMs());
    if (!applied.duplicate) NoteCommercialOutcomeLocked(applied.lease_id);
    if (envelope.kind == Kind::QuoteRequest) {
        if (auto prior = m_ledger.FindQuoteForRequest(applied.record_id)) {
            if (m_emit) m_emit(*prior);
        } else {
            UniValue request(UniValue::VOBJ);
            for (const auto& [key, value] : envelope.fields) request.pushKV(key, value);
            request.pushKV("requester_identity", Hex(envelope.sender));
            Quote(request, applied.record_id);
        }
    } else if (envelope.kind == Kind::Reservation) {
        auto lease = m_ledger.GetLease(applied.lease_id);
        if (lease && lease->state == LeaseState::Held) Sign(Kind::LeaseAck, lease->requester,
            {{"attempt_id", Hex(lease->attempt_id)}, {"lease_id", Hex(lease->id)}, {"max_active_ms", std::to_string(lease->max_active_ms)},
             {"profile_id", lease->profile}, {"quote_id", Hex(lease->quote_id)}}, MAX_ACTIVE_MS);
    } else if (envelope.kind == Kind::Job && !applied.duplicate) {
        try {
            const auto snapshot = m_worker->Prepare(job);
            auto lease = *m_ledger.GetLease(applied.lease_id);
            auto fields = LeaseFields(lease); fields["artifact_digest"] = Hex(lease.artifact_digest); fields["meter_epoch"] = snapshot.meter_epoch;
            fields["policy_digest"] = Hex(lease.policy_digest); fields["profile_id"] = lease.profile; fields["quote_id"] = Hex(lease.quote_id);
            fields["sandbox_profile"] = worker::ISOLATION_PROFILE;
            Sign(Kind::Ready, lease.requester, std::move(fields), MAX_ACTIVE_MS);
        } catch (const std::exception&) {
            // Only an independently durable supervisor tombstone can prove that
            // no child was started. This is distinct from a physical process reap.
            bool no_start{false};
            try { no_start = m_worker->AbortUnstarted(job).kind == worker::EventKind::NO_START; } catch (...) {}
            auto lease = *m_ledger.GetLease(applied.lease_id); auto fields = LeaseFields(lease);
            fields["fault_code"] = no_start ? "NO_PROCESS_WAS_STARTED" : "SANDBOX_UNAVAILABLE"; fields["last_receipt_id"] = Hex(lease.last_receipt_id);
            Sign(Kind::Fault, lease.requester, std::move(fields), MAX_ACTIVE_MS);
            if (no_start) m_ledger.ObserveNoExecution(lease.id, lease.attempt_id, lease.job_id);
            throw;
        }
    } else if (envelope.kind == Kind::Start && !applied.duplicate) {
        Require(static_cast<bool>(m_worker), ErrorCode::SandboxUnavailable, "worker unavailable");
        try { m_worker->AuthorizeStart(Field(envelope.fields, "job_id")); }
        catch (...) {
            const auto lease = *m_ledger.GetLease(applied.lease_id);
            auto fields = LeaseFields(lease); fields["fault_code"] = "WORKER_START_FAILED"; fields["last_receipt_id"] = Hex(lease.last_receipt_id);
            Sign(Kind::Fault, lease.requester, std::move(fields), MAX_ACTIVE_MS);
            try { m_worker->Cancel(Hex(lease.job_id)); } catch (...) { m_failure = "RECOVERY_REQUIRED"; }
            throw;
        }
    } else if (envelope.kind == Kind::Cancel && m_worker) {
        const auto lease = m_ledger.GetLease(applied.lease_id);
        if (lease && !IsZero(lease->job_id) && lease->state != LeaseState::Closed) CancelWorkerIfPresent(m_worker.get(), Hex(lease->job_id));
    } else if (envelope.kind == Kind::Revoke && m_worker) {
        // Revocation fences new commitments in the ledger and physically stops
        // any current work under the revoked owner epoch. The worker stays open:
        // the ledger admits only jobs with a mandate of the new epoch.
        CancelActiveWorkers(m_ledger, m_worker.get());
    }
    if (applied.duplicate && !IsZero(applied.lease_id)) ReplayEvidenceLocked(applied.lease_id);
    return applied;
}
void Service::NoteCommercialOutcomeLocked(const Id& lease_id) {
    if (IsZero(lease_id) || m_commercial_noted.count(lease_id)) return;
    const auto lease = m_ledger.GetLease(lease_id);
    if (!lease || IsZero(lease->requester)) return;
    const bool finished = lease->accepted_atoms > 0 || !IsZero(lease->result_id);
    btx::commercial::Outcome outcome;
    // Use ledger state only, so a rebuild from the journal counts the same.
    if (lease->ended_by == Kind::Fault) outcome = btx::commercial::Outcome::Faulted;
    else if (lease->ended_by == Kind::Cancel || lease->state == LeaseState::Expired) outcome = btx::commercial::Outcome::Cancelled;
    else if (lease->state == LeaseState::Closed && finished) outcome = btx::commercial::Outcome::Completed;
    else return;
    m_commercial_noted.insert(lease_id);
    btx::commercial::Book::Instance().NoteLease(btx::p2p::Service::ComputeNet, lease_id, lease->requester, outcome);
}
void Service::ReplayEvidenceLocked(const Id& lease_id) {
    if (!m_emit) return;
    // Replaying exact prior provider evidence can recover a lost READY or STOP.
    // It never signs a new meter epoch or repeats a child start. Full archives
    // remain available through the scope-checked paginated receipts RPC.
    std::map<Kind, Envelope> latest;
    std::string cursor;
    do {
        const auto page = m_ledger.ListReceipts(lease_id, 64, cursor);
        for (const auto& record : page.records) if (record.role == Role::Provider) {
            const auto previous = latest.find(record.kind);
            if (previous == latest.end() || previous->second.sequence < record.sequence) latest[record.kind] = record;
        }
        cursor = page.next_cursor;
    } while (!cursor.empty());
    for (const auto& [kind, record] : latest) { (void)kind; m_emit(record); }
}
ApplyResult Service::ImportPublic(const Envelope& envelope) {
    std::lock_guard lock(m_mutex);
    Require(!m_stopping, ErrorCode::InvalidState, "service is stopping");
    Require(envelope.kind == Kind::Offer || envelope.kind == Kind::Capability, ErrorCode::WrongRole, "public transport accepts only public records");
    m_crypto->Verify(envelope, m_config.ledger.genesis, EpochMs());
    Require(envelope.expires_ms - envelope.created_ms <= 3600000, ErrorCode::Expired, "public catalog validity exceeds one hour");
    const auto id = m_crypto->RecordId(envelope);
    if (envelope.sender == m_config.ledger.provider_identity) {
        Require(m_ledger.GetRecord(id).has_value(), ErrorCode::WrongRole, "local record must originate in trusted service");
        return {id, {}, true};
    }
    RequireAdmittedCounterparty(envelope.sender, m_config.ledger.provider_identity, envelope.kind);
    const auto catalog_key = std::make_pair(envelope.sender, envelope.kind);
    const auto prior = m_public_catalog.find(catalog_key);
    if (prior != m_public_catalog.end()) {
        Require(envelope.sequence >= prior->second.sequence, ErrorCode::Replay, "public identity sequence rollback");
        if (envelope.sequence == prior->second.sequence) {
            Require(m_crypto->RecordId(prior->second) == id, ErrorCode::Conflict, "public identity equivocation");
            return {id, {}, true};
        }
    } else {
        // As in the shared catalogue: at capacity, the earliest expired entry
        // gives way to a new identity. Live entries are kept.
        if (m_public_catalog.size() >= 2047) {
            const auto now = EpochMs();
            auto oldest = m_public_catalog.end();
            for (auto it = m_public_catalog.begin(); it != m_public_catalog.end(); ++it) {
                if (it->second.expires_ms <= now && (oldest == m_public_catalog.end() || it->second.expires_ms < oldest->second.expires_ms)) oldest = it;
            }
            if (oldest != m_public_catalog.end()) m_public_catalog.erase(oldest);
        }
        Require(m_public_catalog.size() < 2047, ErrorCode::ResourceExhausted, "bounded public catalog full");
    }
    m_public_catalog[catalog_key] = envelope;
    return {id, {}, false};
}
ApplyResult Service::ImportPrivate(const Envelope& envelope) {
    std::lock_guard lock(m_mutex);
    Require(!m_stopping, ErrorCode::InvalidState, "service is stopping");
    Require(envelope.kind != Kind::ChannelHello, ErrorCode::WrongRole, "connection proofs are handled only by the challenged transport");
    if (envelope.role == Role::Provider) {
        // Remote provider records answer this identity's own outbox. Without that
        // anchor one enrolled peer could fill the shared mailbox record quota.
        Require(m_mailbox.AnswersOutgoing(envelope), ErrorCode::WrongRecipient,
                "incoming provider record does not answer a local outgoing record");
        return m_mailbox.Store(envelope, false, EpochMs());
    }
    Require(m_failure.empty(), ErrorCode::RecoveryRequired, "provider service is fenced");
    return ApplyLocked(envelope);
}
Envelope Service::MakeChannelHello(const Id& recipient, const Id& challenge, const Id& local_challenge) {
    std::lock_guard lock(m_mutex);
    Require(!m_stopping, ErrorCode::InvalidState, "service is stopping");
    Envelope record; record.kind = Kind::ChannelHello; record.genesis = m_config.ledger.genesis; record.recipient = recipient;
    record.created_ms = EpochMs(); record.expires_ms = record.created_ms + 60000;
    // Kind 18 has an ephemeral sequence namespace. Both connection nonces and
    // the fresh signing nonce prevent replay; public peer churn cannot append
    // to the durable business outbox or consume its monotonic sequence.
    record.sequence = 1;
    record.fields = {{"challenge", Hex(challenge)}, {"local_challenge", Hex(local_challenge)}};
    m_config.sign(record);
    Require(record.sender == m_config.ledger.provider_identity, ErrorCode::WrongRole, "channel proof identity changed");
    m_crypto->Verify(record, m_config.ledger.genesis, EpochMs()); return record;
}
RecordPage Service::Offers(std::size_t limit, const std::string& cursor) const { std::lock_guard lock(m_mutex); return OffersLocked(limit, cursor); }
std::size_t Service::ActiveLeaseCount(const Id& peer) const {
    std::size_t count = m_mailbox.ActiveLeases(peer, EpochMs());
    for (const auto& lease : m_ledger.GetLeases()) {
        if (lease.requester != peer) continue;
        switch (lease.state) {
        case LeaseState::Held:
        case LeaseState::Acknowledged:
        case LeaseState::JobAdmitted:
        case LeaseState::Ready:
        case LeaseState::Running:
        case LeaseState::Paused:
        case LeaseState::Draining:
            ++count;
            break;
        case LeaseState::Interrupted:
        case LeaseState::StopAttested:
        case LeaseState::Closed:
        case LeaseState::Expired:
            break;
        }
    }
    return count;
}
RecordPage Service::OffersLocked(std::size_t limit, const std::string& cursor) const {
    Require(limit > 0 && limit <= 64, ErrorCode::InvalidArgument, "offer page limit outside 1..64");
    const auto now = EpochMs(); std::map<Id, Envelope> sorted;
    for (const auto& [identity, offer] : m_public_catalog) {
        (void)identity;
        if (offer.kind == Kind::Offer && offer.expires_ms > now) sorted.emplace(m_crypto->RecordId(offer), offer);
    }
    RecordPage result; auto it = cursor.empty() ? sorted.begin() : sorted.upper_bound(ParseId(cursor));
    for (; it != sorted.end(); ++it) {
        if (result.records.size() == limit) { result.next_cursor = Hex(m_crypto->RecordId(result.records.back())); break; }
        result.records.push_back(it->second);
    }
    return result;
}
UniValue Service::Status(const Caller& caller) const {
    const auto health = m_ledger.Health(); const auto policy = m_ledger.GetPolicy(); UniValue value(UniValue::VOBJ);
    value.pushKV("enabled", true); value.pushKV("status", m_failure.empty() ? (health.recovery_required ? "RECOVERY_REQUIRED" : "READY") : "FENCED");
    value.pushKV("network_genesis", Hex(m_config.ledger.genesis)); value.pushKV("provider_identity", Hex(m_config.ledger.provider_identity));
    value.pushKV("owner_identity", Hex(m_config.ledger.owner_identity)); value.pushKV("owner_epoch", m_ledger.OwnerEpoch());
    // A buyer on this node signs with its own identity. Its records are in the
    // ledger, but not under the provider identity and not in the outbox.
    auto next_sequence = std::max(m_ledger.NextSequence(m_config.ledger.provider_identity), m_mailbox.NextSequence());
    if (!IsZero(caller.identity)) next_sequence = std::max(next_sequence, m_ledger.NextSequence(caller.identity));
    value.pushKV("next_local_sequence", std::to_string(next_sequence));
    value.pushKV("hosting_enabled", m_config.allow_hosting && policy.hosting_enabled && !policy.draining && m_qualification && m_qualification->sandbox_qualified && m_failure.empty() && !health.recovery_required);
    value.pushKV("isolation_qualified", m_qualification && m_qualification->sandbox_qualified);
    value.pushKV("measured_cpu_slots", static_cast<std::uint64_t>(worker::HostCpuCount()));
    value.pushKV("performance_qualified", m_performance && m_performance->delivered && m_performance->active_ms > 0);
    value.pushKV("delivered_active_ms", m_performance ? m_performance->active_ms : 0);
    value.pushKV("capacity_authenticated", m_config.allow_hosting && policy.hosting_enabled && m_qualification && m_qualification->sandbox_qualified && m_performance && m_performance->delivered && policy.capacity_slots > 0 && policy.capacity_slots <= worker::HostCpuCount());
    if (m_qualification) value.pushKV("isolation_qualification_id", m_qualification->qualification_id);
    value.pushKV("worker_configured", static_cast<bool>(m_worker)); value.pushKV("runtime_profile", worker::CPU_ENGINE);
    value.pushKV("isolation_profile", worker::ISOLATION_PROFILE); value.pushKV("private_workloads_qualified", false); value.pushKV("gpu_qualified", false);
    value.pushKV("cryptocore_mode", m_crypto->IsPublicTest() ? "PUBLIC_TEST" : "APPROVED");
    value.pushKV("settlement_qualified", false); value.pushKV("automatic_spend_atoms", "0"); value.pushKV("wallet_authority_present", false);
    value.pushKV("held_slots", health.held_slots); value.pushKV("active_slots", health.active_slots); value.pushKV("paused_slots", health.paused_slots); value.pushKV("draining_slots", health.draining_slots);
    value.pushKV("outstanding_atoms", std::to_string(health.outstanding_atoms)); value.pushKV("records", static_cast<std::uint64_t>(health.records));
    value.pushKV("leases", static_cast<std::uint64_t>(health.leases)); value.pushKV("failure", m_failure); return value;
}
UniValue Service::Execute(const std::string& method, const UniValue& request, const Caller& caller) {
    std::lock_guard lock(m_mutex);
    Require(!m_stopping, ErrorCode::InvalidState, "service is stopping");
    Require(request.write().size() <= MAX_FRAME_BYTES * 4 + 4096, ErrorCode::FrameTooLarge, "RPC request exceeds bounded record batch");
    UniValue result(UniValue::VOBJ);
    if (method == "getcomputenetstatus") { StrictObject(request, {}); result = Status(caller); }
    else if (method == "getcomputenetcapabilities") {
        StrictObject(request, {}); result = Status(caller); UniValue profiles(UniValue::VARR); profiles.push_back(worker::CPU_ENGINE);
        result.pushKV("profiles", profiles); result.pushKV("worker_sha256", m_config.worker_sha256); result.pushKV("max_frame_bytes", static_cast<std::uint64_t>(MAX_FRAME_BYTES));
        result.pushKV("signature_algorithm", "ML-DSA-87"); result.pushKV("private_transport_algorithm", "ML-KEM-1024/ML-DSA-87/AES-256-GCM");
    } else if (method == "getcomputenetpolicy") { StrictObject(request, {}); RequireOwner(caller); result = PolicyJson(m_ledger.GetPolicy()); }
    else if (method == "setcomputenetpolicy") {
        RequireOwner(caller);
        StrictObject(request, {"hosting_enabled", "draining", "capacity_slots", "per_requester_slots", "max_active_ms", "price_atoms_per_hour", "region"});
        Require(!Boolean(request, "hosting_enabled") || m_config.allow_hosting, ErrorCode::HostingDisabled, "start with explicit -computenethost before enabling hosting");
        HarvestLocked();
        auto health = m_ledger.Health();
        const bool occupied = health.held_slots + health.active_slots + health.paused_slots + health.draining_slots != 0;
        Policy policy; policy.revision = m_ledger.GetPolicy().revision + 1; policy.hosting_enabled = Boolean(request, "hosting_enabled"); policy.draining = Boolean(request, "draining");
        policy.capacity_slots = JsonUnsigned(request, "capacity_slots", 32); policy.per_requester_slots = JsonUnsigned(request, "per_requester_slots", 32);
        Require(policy.capacity_slots <= worker::HostCpuCount(), ErrorCode::ResourceExhausted, "policy slots exceed measured host CPUs");
        policy.max_active_ms = JsonUnsigned(request, "max_active_ms", 3600000); policy.price_atoms_per_hour = ParseUnsigned(JsonString(request, "price_atoms_per_hour", 20), MAX_ATOMS);
        policy.profile = worker::CPU_ENGINE; policy.runtime = worker::CPU_ENGINE; policy.region = JsonString(request, "region", 64);
        if (occupied) {
            const auto prior = m_ledger.GetPolicy();
            Require(policy.draining && policy.capacity_slots == prior.capacity_slots && policy.per_requester_slots == prior.per_requester_slots &&
                    policy.max_active_ms == prior.max_active_ms && policy.price_atoms_per_hour == prior.price_atoms_per_hour && policy.region == prior.region,
                    ErrorCode::ResourceExhausted, "active leases permit only a drain toggle; stop jobs before replacing immutable resource terms");
            m_ledger.SetPolicy(policy);
            for (const auto& lease : m_ledger.GetLeases()) {
                if (lease.state == LeaseState::Running || lease.state == LeaseState::Paused || lease.state == LeaseState::Ready || lease.state == LeaseState::JobAdmitted) {
                    auto fields = LeaseFields(lease); fields["fault_code"] = "OWNER_DRAIN"; fields["last_receipt_id"] = Hex(lease.last_receipt_id);
                    Sign(Kind::Fault, lease.requester, std::move(fields), MAX_ACTIVE_MS);
                }
            }
            CancelActiveWorkers(m_ledger, m_worker.get());
            if (m_worker) m_worker->Drain();
        } else {
            // SetPolicy validates first. A refused policy keeps the current worker.
            m_ledger.SetPolicy(policy);
            if (m_worker) { m_worker->Shutdown(); m_worker.reset(); }
            ConfigureWorkerLocked();
        }
        result = PolicyJson(m_ledger.GetPolicy());
    } else if (method == "publishcomputenetoffer") { StrictObject(request, {}); RequireOwner(caller); result = EnvelopeJson(*m_crypto, Publish()); }
    else if (method == "listcomputenetoffers") {
        StrictObject(request, {}, {"limit", "cursor"}); result = PageJson(*m_crypto, OffersLocked(PageLimit(request), Cursor(request)));
    } else if (method == "getcomputenetoffer") {
        StrictObject(request, {"offer_id"}); const auto offer_id = ParseId(JsonString(request, "offer_id", 64)); auto offer = m_ledger.GetRecord(offer_id);
        if (!offer) for (const auto& [sender, candidate] : m_public_catalog) { (void)sender; if (m_crypto->RecordId(candidate) == offer_id) { offer = candidate; break; } }
        Require(offer && offer->kind == Kind::Offer, ErrorCode::NotFound, "offer unavailable"); m_crypto->Verify(*offer, m_config.ledger.genesis, EpochMs()); result = EnvelopeJson(*m_crypto, *offer);
    } else if (method == "quotecomputenetlease") {
        Require(caller.owner || (!IsZero(caller.identity) && caller.identity == ParseId(JsonString(request, "requester_identity", 64))),
                ErrorCode::SpendNotAuthorized, "quote requester is outside authenticated principal scope");
        result = EnvelopeJson(*m_crypto, Quote(request));
    }
    else if (method == "reservecomputenetlease") {
        StrictObject(request, {"mandate_hex", "reservation_hex"}); auto mandate = InputEnvelope(request, "mandate_hex"), reservation = InputEnvelope(request, "reservation_hex");
        Require(mandate.kind == Kind::Mandate && reservation.kind == Kind::Reservation, ErrorCode::WrongRole, "exact mandate and reservation required");
        Require(IdField(reservation.fields, "mandate_id") == m_crypto->RecordId(mandate), ErrorCode::Conflict, "reservation does not reference supplied mandate");
        Require(caller.owner || (!IsZero(caller.identity) && caller.identity == reservation.sender), ErrorCode::SpendNotAuthorized, "RPC principal cannot relay another requester reservation");
        ApplyLocked(mandate); auto applied = ApplyLocked(reservation); result = LeaseJson(*m_ledger.GetLease(applied.lease_id)); result.pushKV("duplicate", applied.duplicate);
    } else if (method == "startcomputenetjob" || method == "cancelcomputenetjob" || method == "importcomputenetrecord") {
        StrictObject(request, {"envelope_hex"}); auto envelope = InputEnvelope(request);
        if (method == "startcomputenetjob") Require(envelope.kind == Kind::Job || envelope.kind == Kind::Start, ErrorCode::WrongRole, "job or exact ready acknowledgment required");
        if (method == "cancelcomputenetjob") Require(envelope.kind == Kind::Cancel, ErrorCode::WrongRole, "signed cancellation required");
        Require(m_failure.empty(), ErrorCode::RecoveryRequired, "service is fenced");
        if (envelope.kind != Kind::Offer && envelope.kind != Kind::Capability)
            Require(caller.owner || (!IsZero(caller.identity) && caller.identity == envelope.sender), ErrorCode::SpendNotAuthorized, "RPC principal cannot relay another signed principal");
        Require(envelope.kind != Kind::Offer && envelope.kind != Kind::Capability, ErrorCode::InvalidArgument, "public records enter through bounded discovery");
        auto applied = ApplyLocked(envelope);
        result.pushKV("record_id", Hex(applied.record_id)); result.pushKV("duplicate", applied.duplicate);
        if (!IsZero(applied.lease_id)) result.pushKV("lease", LeaseJson(*m_ledger.GetLease(applied.lease_id)));
    } else if (method == "sendcomputenetrecord") {
        StrictObject(request, {"envelope_hex", "peer_id"});
        Require(caller.owner || caller.identity == m_config.ledger.provider_identity, ErrorCode::SpendNotAuthorized, "outbox requires the local identity's authenticated principal");
        const auto envelope = InputEnvelope(request);
        Require(envelope.kind != Kind::ChannelHello, ErrorCode::WrongRole, "connection proofs are automatic and cannot enter the business outbox");
        Require(envelope.sender == m_config.ledger.provider_identity && envelope.role != Role::Provider,
                ErrorCode::WrongRole, "outbox accepts locally signed owner or requester records only");
        const auto now = EpochMs();
        Require(envelope.expires_ms / 1000 > now / 1000 && envelope.expires_ms / 1000 - now / 1000 <= 86400,
                ErrorCode::Expired, "private transport record expiry must be within 24 hours");
        const auto peer = static_cast<std::int64_t>(JsonUnsigned(request, "peer_id", INT64_MAX));
        Require(static_cast<bool>(m_directed_emit), ErrorCode::CryptoCoreUnavailable, "private transport is not configured");
        const auto applied = m_mailbox.Store(envelope, true, now);
        const bool queued = m_directed_emit(peer, envelope);
        result.pushKV("record_id", Hex(applied.record_id)); result.pushKV("duplicate", applied.duplicate);
        result.pushKV("queued", queued); result.pushKV("delivery_confirmed", false);
    } else if (method == "listcomputenetmessages") {
        StrictObject(request, {"direction"}, {"limit", "cursor"});
        Require(caller.owner || caller.identity == m_config.ledger.provider_identity, ErrorCode::SpendNotAuthorized, "mailbox requires the local identity's authenticated principal");
        const auto direction = JsonString(request, "direction", 6);
        Require(direction == "inbox" || direction == "outbox", ErrorCode::InvalidArgument, "direction must be inbox or outbox");
        result = PageJson(*m_crypto, m_mailbox.List(direction == "outbox", PageLimit(request), Cursor(request)));
        result.pushKV("evidence_only", true); result.pushKV("payment_confirmed", false);
    } else if (method == "getcomputenetlease") { StrictObject(request, {"lease_id"}); result = LeaseJson(ScopedLease(ParseId(JsonString(request, "lease_id", 64)), caller)); }
    else if (method == "getcomputenetjob") {
        StrictObject(request, {"job_id"}); auto lease = m_ledger.FindJob(ParseId(JsonString(request, "job_id", 64))); Require(lease.has_value(), ErrorCode::NotFound, "job unavailable");
        result = LeaseJson(ScopedLease(lease->id, caller));
    } else if (method == "listcomputenetreceipts") {
        StrictObject(request, {"lease_id"}, {"limit", "cursor"}); auto lease = ScopedLease(ParseId(JsonString(request, "lease_id", 64)), caller);
        result = PageJson(*m_crypto, m_ledger.ListReceipts(lease.id, PageLimit(request), Cursor(request)));
    } else if (method == "verifycomputenetreceipt") {
        StrictObject(request, {"envelope_hex"}); auto envelope = InputEnvelope(request); m_crypto->Verify(envelope, m_config.ledger.genesis, EpochMs(), true);
        result = EnvelopeJson(*m_crypto, envelope); result.pushKV("signature_valid", true); result.pushKV("currently_expired", EpochMs() >= envelope.expires_ms);
        if (envelope.kind == Kind::Result) {
            const auto output = ParseHex(Field(envelope.fields, "output_hex"), 32);
            Require(output.size() == 32 && m_crypto->Hash(output) == IdField(envelope.fields, "output_digest"), ErrorCode::Conflict, "result output digest mismatch");
            result.pushKV("output_digest_valid", true);
        }
        result.pushKV("payment_confirmed", false); result.pushKV("terms_accepted", m_ledger.GetRecord(m_crypto->RecordId(envelope)).has_value());
    } else if (method == "getcomputenetsettlementstatus") {
        StrictObject(request, {"lease_id"}); auto lease = ScopedLease(ParseId(JsonString(request, "lease_id", 64)), caller); UniValue obligations(UniValue::VARR);
        for (const auto& obligation : m_ledger.GetObligations(lease.id)) {
            UniValue row(UniValue::VOBJ); row.pushKV("obligation_id", Hex(obligation.id)); row.pushKV("amount_atoms", std::to_string(obligation.amount_atoms));
            row.pushKV("asset", obligation.asset); row.pushKV("payer", Hex(obligation.payer)); row.pushKV("beneficiary", Hex(obligation.beneficiary));
            row.pushKV("status", obligation.status); row.pushKV("acceptance_id", Hex(obligation.acceptance_id));
            row.pushKV("receipt_id", Hex(obligation.receipt_id)); row.pushKV("lease_id", Hex(obligation.lease_id)); obligations.push_back(row);
        }
        UniValue payouts(UniValue::VARR);
        for (const auto& payout : m_ledger.GetPayouts(lease.id)) {
            UniValue row(UniValue::VOBJ); row.pushKV("payout_request_id", Hex(payout.id)); row.pushKV("idempotency_id", Hex(payout.idempotency_id));
            row.pushKV("lease_id", Hex(payout.lease_id)); row.pushKV("receipt_id", Hex(payout.receipt_id)); row.pushKV("acceptance_id", Hex(payout.acceptance_id));
            row.pushKV("payer", Hex(payout.payer)); row.pushKV("beneficiary", Hex(payout.beneficiary)); row.pushKV("amount_atoms", std::to_string(payout.amount_atoms));
            row.pushKV("status", payout.status); payouts.push_back(row);
        }
        result.pushKV("status", "PAYMENT_UNQUALIFIED"); result.pushKV("obligations", obligations); result.pushKV("payout_requests", payouts);
        result.pushKV("payment_confirmed", false); result.pushKV("withdrawable", false); result.pushKV("automatic_spend_atoms", "0");
    } else if (method == "pausecomputenetlease" || method == "resumecomputenetlease") {
        StrictObject(request, {"note_hex"});
        auto note = DecodeControlNote(ParseHex(JsonString(request, "note_hex", MAX_FRAME_BYTES * 2), MAX_FRAME_BYTES));
        Require(note.kind == (method == "pausecomputenetlease" ? NoteKind::Pause : NoteKind::Resume), ErrorCode::WrongRole, "signed pause or resume required");
        Require(caller.owner || (!IsZero(caller.identity) && caller.identity == note.sender), ErrorCode::SpendNotAuthorized, "control note is outside the authenticated principal");
        Require(m_failure.empty(), ErrorCode::RecoveryRequired, "service is fenced");
        const bool pausing = method == "pausecomputenetlease";
        if (pausing) HarvestLocked();
        auto applied = m_ledger.ApplyControl(note, EpochMs());
        if (!applied.duplicate) {
            const auto lease = m_ledger.GetLease(applied.lease_id);
            if (lease && !IsZero(lease->job_id) && m_worker) {
                const auto job_hex = Hex(lease->job_id);
                std::uint64_t observed = lease->active_ms;
                try { observed = std::max(observed, m_worker->Get(job_hex).active_ms); } catch (...) {}
                if (pausing) {
                    auto& meter = m_pause_meters[lease->job_id];
                    meter.carry_ms = meter.suppressed_ms;
                    meter.baseline_ms = observed;
                    meter.suspended = true;
#ifdef __linux__
                    SignalWorker(m_worker.get(), job_hex, SIGSTOP);
#endif
                } else {
                    const auto found = m_pause_meters.find(lease->job_id);
                    if (found != m_pause_meters.end()) {
                        auto& meter = found->second;
                        if (observed > meter.baseline_ms) {
                            meter.suppressed_ms = std::max(meter.suppressed_ms, meter.carry_ms + (observed - meter.baseline_ms));
                        }
                        meter.suspended = false;
                    }
#ifdef __linux__
                    SignalWorker(m_worker.get(), job_hex, SIGCONT);
#endif
                }
            }
        }
        result.pushKV("record_id", Hex(applied.record_id)); result.pushKV("duplicate", applied.duplicate);
        result.pushKV("lease", LeaseJson(*m_ledger.GetLease(applied.lease_id)));
    } else if (method == "checkpointcomputenetledger") {
        RequireOwner(caller); StrictObject(request, {});
        const auto epoch = m_ledger.OwnerEpoch(); const auto before = m_ledger.GetObligations();
        auto checkpoint = m_ledger.Checkpoint(EpochMs()); const auto after = m_ledger.GetObligations();
        Require(checkpoint.owner_epoch == epoch && after.size() == before.size(), ErrorCode::Conflict, "checkpoint changed owner epoch or accepted debt");
        result.pushKV("dropped_records", static_cast<std::uint64_t>(checkpoint.dropped_records)); result.pushKV("owner_epoch", checkpoint.owner_epoch);
        result.pushKV("outstanding_atoms", std::to_string(checkpoint.outstanding_atoms)); result.pushKV("obligations", static_cast<std::uint64_t>(checkpoint.obligations));
        result.pushKV("revoked", static_cast<std::uint64_t>(checkpoint.revoked)); result.pushKV("automatic_spend_atoms", "0"); result.pushKV("settlement_qualified", false);
    } else if (method == "paycomputenetobligation") {
        RequireOwner(caller); StrictObject(request, {"note_hex"});
        auto note = DecodeControlNote(ParseHex(JsonString(request, "note_hex", MAX_FRAME_BYTES * 2), MAX_FRAME_BYTES));
        Require(note.kind == NoteKind::Payout, ErrorCode::WrongRole, "owner payout request required");
        auto applied = m_ledger.ApplyControl(note, EpochMs());
        UniValue obligation(UniValue::VOBJ); bool found = false;
        for (const auto& row : m_ledger.GetObligations(note.lease_id)) {
            if (row.acceptance_id != note.link_id || row.receipt_id != note.receipt_id || row.amount_atoms != note.amount_atoms || row.payer != note.payer || row.beneficiary != note.beneficiary) continue;
            obligation.pushKV("obligation_id", Hex(row.id)); obligation.pushKV("lease_id", Hex(row.lease_id)); obligation.pushKV("receipt_id", Hex(row.receipt_id));
            obligation.pushKV("acceptance_id", Hex(row.acceptance_id)); obligation.pushKV("payer", Hex(row.payer)); obligation.pushKV("beneficiary", Hex(row.beneficiary));
            obligation.pushKV("amount_atoms", std::to_string(row.amount_atoms)); obligation.pushKV("asset", row.asset); obligation.pushKV("status", row.status); found = true;
        }
        Require(found && obligation["status"].get_str() == "ACCRUED_UNSETTLED", ErrorCode::NotFound, "bound unsettled obligation missing after payout request");
        result.pushKV("status", "PAYMENT_UNQUALIFIED"); result.pushKV("payment_confirmed", false); result.pushKV("withdrawable", false);
        result.pushKV("automatic_spend_atoms", "0"); result.pushKV("wallet_transaction_created", false); result.pushKV("duplicate", applied.duplicate);
        result.pushKV("payout_request_id", Hex(applied.record_id)); result.pushKV("idempotency_id", Hex(note.idempotency_id)); result.pushKV("obligation", obligation);
    } else Reject(ErrorCode::InvalidArgument, "unknown ComputeNet method");
    result.pushKV("protocol_version", 1); return result;
}
void Service::HarvestLocked() {
    if (!m_worker) return;
    for (const auto& snapshot : m_worker->List()) {
        const auto job_id = ParseId(snapshot.binding.job_id);
        for (const auto& event : m_worker->Events(snapshot.binding.job_id, m_harvested[job_id], 256)) {
            auto current = m_ledger.FindJob(job_id); if (!current) { m_harvested[job_id] = event.sequence; continue; }
            auto lease = *current;
            const auto quote = m_ledger.GetRecord(lease.quote_id);
            const auto& binding = event.binding;
            Require(quote && quote->kind == Kind::Quote && binding.network_genesis == Hex(m_config.ledger.genesis) &&
                    binding.provider_id == Hex(lease.provider) && binding.job_id == Hex(lease.job_id) &&
                    binding.lease_id == Hex(lease.id) && binding.attempt_id == Hex(lease.attempt_id) &&
                    binding.quote_id == Hex(lease.quote_id) && binding.profile_id == lease.profile &&
                    binding.policy_digest == Hex(lease.policy_digest) && binding.artifact_digest == Hex(lease.artifact_digest) &&
                    binding.input_digest == Field(quote->fields, "input_digest"),
                    ErrorCode::Conflict, "durable worker evidence binding differs from admitted lease");
            Require(IsZero(lease.meter_epoch) || event.meter_epoch == Hex(lease.meter_epoch),
                    ErrorCode::RecoveryRequired, "durable worker evidence meter epoch differs from signed readiness");
            if (event.kind == worker::EventKind::NO_START) {
                m_ledger.ObserveNoExecution(lease.id, lease.attempt_id, lease.job_id);
            } else if (event.kind == worker::EventKind::USAGE && !lease.recovery_required) {
                NotePausedCpu(m_pause_meters, job_id, lease, event.active_ms);
                auto billable = BillableActive(m_pause_meters, job_id, event.active_ms);
                if (m_pause_meters.count(job_id)) billable = std::min(billable, PauseAllowance(lease));
                if (lease.state == LeaseState::Running && billable > lease.active_ms) {
                    auto fields = LeaseFields(lease);
                    if (!m_ledger.HasMeterRoom()) {
                        // A receipt that does not fit would fence the service and leave
                        // the lease open. End this job while its closing records fit.
                        fields["fault_code"] = "RESOURCE_EXHAUSTED"; fields["last_receipt_id"] = Hex(lease.last_receipt_id);
                        Sign(Kind::Fault, lease.requester, std::move(fields), MAX_ACTIVE_MS);
                        m_worker->Cancel(snapshot.binding.job_id);
                        m_harvested[job_id] = event.sequence;
                        continue;
                    }
                    fields["cumulative_active_ms"] = std::to_string(billable); fields["cumulative_charge_atoms"] = std::to_string(CumulativeCharge(lease.price_atoms_per_hour, billable));
                    fields["evidence_digest"] = event.event_id; fields["meter_epoch"] = event.meter_epoch; fields["prev_receipt_id"] = Hex(lease.last_receipt_id);
                    fields["profile_id"] = lease.profile; fields["quote_id"] = Hex(lease.quote_id); fields["receipt_sequence"] = std::to_string(lease.receipt_sequence + 1);
                    fields["window_start_ns"] = std::to_string(std::max(lease.last_window_end_ns, event.monotonic_start_ns)); fields["window_end_ns"] = std::to_string(event.monotonic_end_ns);
                    try {
                        Sign(Kind::Usage, lease.requester, std::move(fields), MAX_ACTIVE_MS);
                    } catch (const Error& error) {
                        // A worker that kept running during pause must not fence the service.
                        if (!PauseOverlap(m_pause_meters, job_id) || (error.code() != ErrorCode::SpendNotAuthorized && error.code() != ErrorCode::MeterReplay && error.code() != ErrorCode::InvalidState)) throw;
                    }
                }
            } else if (event.kind == worker::EventKind::RESULT && lease.state == LeaseState::Running && !lease.recovery_required && IsZero(lease.result_id)) {
                auto fields = LeaseFields(lease); fields["evidence_digest"] = event.event_id; fields["output_digest"] = event.output_digest; fields["output_hex"] = event.output_hex;
                fields["output_size_bytes"] = std::to_string(event.output_hex.size() / 2); fields["result_class"] = "BATCH_CPU";
                Sign(Kind::Result, lease.requester, std::move(fields), MAX_ACTIVE_MS);
            } else if (event.kind == worker::EventKind::RESULT && lease.state == LeaseState::Paused && !lease.recovery_required && IsZero(lease.result_id)) {
                break;
            } else if (event.kind == worker::EventKind::FAULT && lease.state != LeaseState::Closed && lease.state != LeaseState::Interrupted &&
                       lease.state != LeaseState::StopAttested) {
                // A restart reads the events again. After a signed stop only the
                // physical stop observation is still missing.
                const bool active_limit = event.fault_code == "ACTIVE_LIMIT_REACHED";
                if (active_limit || !PauseWallFault(m_pause_meters, job_id, lease, event.fault_code)) {
                    auto fields = LeaseFields(lease); fields["fault_code"] = event.fault_code.empty() ? "WORKER_FAILED" : event.fault_code; fields["last_receipt_id"] = Hex(lease.last_receipt_id);
                    Sign(Kind::Fault, lease.requester, std::move(fields), MAX_ACTIVE_MS);
                }
            } else if (event.kind == worker::EventKind::STOP && event.physical_stop_confirmed && lease.state != LeaseState::Closed) {
                auto fields = LeaseFields(lease); fields["final_active_ms"] = std::to_string(lease.active_ms); fields["last_receipt_id"] = Hex(lease.last_receipt_id);
                fields["process_terminated"] = "true"; fields["sandbox_disposed"] = "true"; fields["reason"] = "SUPERVISOR_REAPED";
                const auto stop = Sign(Kind::Stop, lease.requester, std::move(fields), MAX_ACTIVE_MS);
                m_ledger.ObservePhysicalStop(lease.id, lease.attempt_id, m_crypto->RecordId(stop));
                NoteCommercialOutcomeLocked(lease.id);
                m_pause_meters.erase(job_id);
            }
            m_harvested[job_id] = event.sequence;
        }
    }
}
void Service::Monitor() noexcept {
    std::unique_lock lock(m_mutex);
    while (!m_stopping) {
        try {
            const auto now = EpochMs(); m_ledger.ExpireReservations(now);
            for (const auto& lease : m_ledger.GetLeases()) {
                if (lease.state == LeaseState::Expired) NoteCommercialOutcomeLocked(lease.id);
                const bool started = lease.state == LeaseState::Running || lease.state == LeaseState::Paused;
                const bool executable = started || lease.state == LeaseState::Ready || lease.state == LeaseState::JobAdmitted;
                const bool expired = now >= lease.mandate_expires_ms || (!started && now >= lease.deadline_ms);
                if (executable && expired) {
                    auto fields = LeaseFields(lease); fields["fault_code"] = "AUTHORIZATION_EXPIRED"; fields["last_receipt_id"] = Hex(lease.last_receipt_id);
                    Sign(Kind::Fault, lease.requester, std::move(fields), MAX_ACTIVE_MS);
                    if (m_worker && !IsZero(lease.job_id)) CancelWorkerIfPresent(m_worker.get(), Hex(lease.job_id));
                }
            }
            HarvestLocked();
        }
        catch (const Error& error) { m_failure = ErrorName(error.code()); CancelActiveWorkers(m_ledger, m_worker.get()); try { if (m_worker) m_worker->Drain(); } catch (...) {} }
        catch (...) { m_failure = "WORKER_RECONCILIATION_REQUIRED"; CancelActiveWorkers(m_ledger, m_worker.get()); try { if (m_worker) m_worker->Drain(); } catch (...) {} }
        m_condition.wait_for(lock, std::chrono::milliseconds(50), [this] { return m_stopping; });
    }
}
void Service::Stop() noexcept {
    { std::lock_guard lock(m_mutex); m_stopping = true; m_condition.notify_all(); }
    if (m_monitor.joinable()) m_monitor.join();
    std::lock_guard lock(m_mutex);
    if (m_worker) { m_worker->Shutdown(); try { HarvestLocked(); } catch (...) { m_failure = "RECOVERY_REQUIRED"; } }
    m_emit = {}; m_directed_emit = {};
}
} // namespace computenet
