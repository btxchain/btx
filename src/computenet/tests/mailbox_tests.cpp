// Copyright (c) 2026 The BTX developers. MIT software license.
// Authentic signed evidence with synthetic protocol terms; no execution/payment.
#include <computenet/mailbox.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#ifndef _WIN32
#include <csignal>
#include <cstdlib>
#include <limits>
#include <new>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
// Allocations that still succeed before one fails. Only armed by FailAllocation.
static constexpr std::size_t NO_FAILURE{std::numeric_limits<std::size_t>::max()};
static thread_local std::size_t g_allocations_left{NO_FAILURE};
void* operator new(std::size_t size)
{
    if (g_allocations_left != NO_FAILURE && g_allocations_left-- == 0) { g_allocations_left = NO_FAILURE; throw std::bad_alloc(); }
    if (void* memory = std::malloc(size ? size : 1)) return memory;
    throw std::bad_alloc();
}
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, std::size_t) noexcept { std::free(memory); }
#endif
using namespace computenet;
namespace cc = btx::cryptocore;
namespace {
void Check(bool condition, const char* why) { if (!condition) throw std::runtime_error(why); }
template<typename Function> void Refuses(ErrorCode code, Function function)
{
    try { function(); } catch (const Error& error) {
        if (error.code() != code) throw std::runtime_error(std::string("unexpected refusal: ") + error.what());
        return;
    }
    throw std::runtime_error(std::string("missing refusal: ") + ErrorName(code));
}
struct Fixture {
    std::shared_ptr<cc::Provider> provider = std::make_shared<cc::Provider>(cc::Config::public_test());
    std::shared_ptr<CryptoContext> crypto = std::make_shared<CryptoContext>(provider, true);
    cc::Key local = crypto->GenerateIdentity(), remote = crypto->GenerateIdentity(), stranger = crypto->GenerateIdentity();
    Id local_id = crypto->Identity(provider->export_public_der(local));
    Id remote_id = crypto->Identity(provider->export_public_der(remote));
    Id stranger_id = crypto->Identity(provider->export_public_der(stranger));
    Id genesis = Named("mailbox-test-network");
    std::filesystem::path directory;
    std::string path;
    std::unique_ptr<Mailbox> mailbox;
    std::uint64_t now{1000000};
    Fixture()
    {
#ifndef _WIN32
        std::string pattern = (std::filesystem::canonical(std::filesystem::temp_directory_path()) / "btx-cn-mailbox-XXXXXX").string();
        std::vector<char> temp(pattern.begin(), pattern.end()); temp.push_back(0);
        const auto* made = mkdtemp(temp.data()); Check(made, "private test directory"); directory = made;
#else
        throw std::runtime_error("durable mailbox test requires POSIX");
#endif
        path = (directory / "mailbox.bin").string();
        lease = Named("lease"); attempt = Named("attempt"); job = Named("job");
        quote = Named("quote"); epoch = Named("epoch");
        Open();
    }
    ~Fixture() { mailbox.reset(); std::error_code error; std::filesystem::remove_all(directory, error); }
    void Open() { mailbox = std::make_unique<Mailbox>(crypto, genesis, local_id, path); }
    Id Named(std::string_view text) { return crypto->Hash(cc::bytes_of(text)); }
    Envelope Make(Kind kind, Fields fields, const cc::Key& key, const Id& recipient, std::uint64_t sequence)
    {
        Envelope record; record.kind = kind; record.genesis = genesis; record.recipient = recipient;
        record.sequence = sequence; record.created_ms = now; record.expires_ms = now + 100000;
        record.fields = std::move(fields); crypto->Sign(record, key); return record;
    }
    Envelope Incoming(std::uint64_t sequence)
    {
        return Make(Kind::Quote, {{"artifact_digest", Hex(Named("binary"))}, {"asset", "BTX"}, {"fee_cap_atoms", "0"},
            {"input_digest", Hex(Named("input"))}, {"max_active_ms", "1000"}, {"max_atoms", "1000"},
            {"offer_id", Hex(Named("offer"))}, {"policy_digest", Hex(Named("policy"))}, {"price_atoms_per_hour", "3600000"},
            {"profile_id", "btx-cpu-matmul-v1"}, {"ready_deadline_ms", std::to_string(now + 10000)},
            {"request_id", Hex(Id{})}, {"requester_identity", Hex(local_id)}, {"runtime_profile", "btx-cpu-matmul-v1"}, {"slots", "1"}},
            remote, local_id, sequence);
    }
    Envelope Outgoing(std::uint64_t sequence)
    {
        return Make(Kind::QuoteRequest, {{"artifact_digest", Hex(Named("binary"))}, {"input_digest", Hex(Named("input"))},
            {"max_active_ms", "1000"}, {"max_atoms", "1000"}, {"offer_id", Hex(Named("offer"))}, {"slots", "1"}},
            local, remote_id, sequence);
    }
    Id lease{}, attempt{}, job{}, quote{}, epoch{};
    Id Rid(const Envelope& envelope) const { return crypto->RecordId(envelope); }
    std::size_t Count(Kind kind, bool outgoing)
    {
        std::size_t count{0};
        for (const auto& record : mailbox->List(outgoing, 64).records) if (record.kind == kind) ++count;
        return count;
    }
    Envelope Usage(std::uint64_t sequence, const Id& previous, std::uint64_t begin_ns, std::uint64_t end_ns, std::uint64_t active_ms,
                   std::uint64_t record_sequence = 0)
    {
        return Make(Kind::Usage, {{"attempt_id", Hex(attempt)}, {"cumulative_active_ms", std::to_string(active_ms)},
            {"cumulative_charge_atoms", "0"}, {"evidence_digest", Hex(Named("evidence"))}, {"job_id", Hex(job)},
            {"lease_id", Hex(lease)}, {"meter_epoch", Hex(epoch)}, {"prev_receipt_id", Hex(previous)},
            {"profile_id", "btx-cpu-matmul-v1"}, {"quote_id", Hex(quote)}, {"receipt_sequence", std::to_string(sequence)},
            {"window_end_ns", std::to_string(end_ns)}, {"window_start_ns", std::to_string(begin_ns)}}, remote, local_id,
            record_sequence ? record_sequence : sequence);
    }
    std::uint64_t remote_sequence{0};
    // Quote request, matching quote and reservation for one lease of this length.
    void Reserve(const std::string& name, std::uint64_t active_ms)
    {
        lease = Named(name);
        auto request = Outgoing(mailbox->NextSequence());
        request.fields["max_active_ms"] = std::to_string(active_ms); crypto->Sign(request, local);
        mailbox->Store(request, true, now);
        auto answer = Incoming(++remote_sequence);
        answer.fields["max_active_ms"] = std::to_string(active_ms); answer.fields["request_id"] = Hex(Rid(request));
        crypto->Sign(answer, remote); mailbox->Store(answer, false, now); quote = Rid(answer);
        mailbox->Store(Make(Kind::Reservation, {{"attempt_id", Hex(attempt)}, {"idempotency_key", Hex(lease)}, {"lease_id", Hex(lease)},
            {"mandate_id", Hex(Named("mandate"))}, {"quote_id", Hex(quote)}}, local, remote_id, mailbox->NextSequence()), true, now);
    }
    // Chained receipts, one per metered second. Returns the last receipt id.
    Id Meter(std::uint64_t count, std::uint64_t after = 0, Id previous = Id{})
    {
        constexpr std::uint64_t second_ns{1000000000};
        for (auto sequence = after + 1; sequence <= after + count; ++sequence) {
            const auto usage = Usage(sequence, previous, (sequence - 1) * second_ns, sequence * second_ns, sequence * 1000, ++remote_sequence);
            mailbox->Store(usage, false, now); previous = Rid(usage);
        }
        return previous;
    }
    Envelope Result()
    {
        const auto output = Named("output");
        return Make(Kind::Result, {{"attempt_id", Hex(attempt)}, {"evidence_digest", Hex(Named("evidence"))}, {"job_id", Hex(job)},
            {"lease_id", Hex(lease)}, {"output_digest", Hex(crypto->Hash(output))}, {"output_hex", Hex(output)},
            {"output_size_bytes", "32"}, {"result_class", "BATCH_CPU"}}, remote, local_id, ++remote_sequence);
    }
    Envelope Stop(const Id& last_receipt, std::uint64_t active_ms)
    {
        return Make(Kind::Stop, {{"attempt_id", Hex(attempt)}, {"final_active_ms", std::to_string(active_ms)}, {"job_id", Hex(job)},
            {"last_receipt_id", Hex(last_receipt)}, {"lease_id", Hex(lease)}, {"process_terminated", "true"},
            {"reason", "SUPERVISOR_REAPED"}, {"sandbox_disposed", "true"}}, remote, local_id, ++remote_sequence);
    }
    // Adds one incoming record to a closed journal, as a build without the
    // per-provider quota would have written it.
    void AppendIncoming(const Envelope& record, std::uint64_t journal_sequence)
    {
        std::ifstream input(path, std::ios::binary);
        input.seekg(-32, std::ios::end);
        const Bytes previous((std::istreambuf_iterator<char>(input)), {});
        input.close();
        Bytes entry; const auto wire = EncodeEnvelope(record);
        const auto put = [&entry](std::uint64_t value, unsigned width) { while (width--) entry.push_back(value >> (width * 8)); };
        put(wire.size() + 9, 4); put(journal_sequence, 8);
        entry.insert(entry.end(), previous.begin(), previous.end());
        put(0, 1); put(now, 8); entry.insert(entry.end(), wire.begin(), wire.end());
        const auto digest = crypto->Hash(entry); entry.insert(entry.end(), digest.begin(), digest.end());
        std::ofstream output(path, std::ios::binary | std::ios::app);
        output.write(reinterpret_cast<const char*>(entry.data()), entry.size()); output.close();
        Check(static_cast<bool>(output), "append journal fixture");
    }
    Envelope HistoryRequest(const Id& cursor, std::uint64_t page_limit, std::uint64_t sequence)
    {
        return Make(Kind::HistoryRequest, {{"attempt_id", Hex(attempt)}, {"cursor", Hex(cursor)}, {"lease_id", Hex(lease)},
            {"page_limit", std::to_string(page_limit)}, {"requester_identity", Hex(local_id)}}, local, remote_id, sequence);
    }
    Envelope HistoryPage(const Envelope& request, const std::vector<Id>& receipts, bool complete, std::uint64_t sequence)
    {
        Check(!receipts.empty(), "history page fixture needs a receipt");
        std::string chain;
        for (const auto& id : receipts) chain += Hex(id);
        return Make(Kind::HistoryPage, {{"attempt_id", Field(request.fields, "attempt_id")}, {"complete", complete ? "true" : "false"},
            {"cursor", Field(request.fields, "cursor")}, {"lease_id", Field(request.fields, "lease_id")},
            {"next_cursor", Hex(receipts.back())}, {"page_size", std::to_string(receipts.size())}, {"receipt_chain", chain},
            {"request_id", Hex(Rid(request))}, {"requester_identity", Field(request.fields, "requester_identity")}},
            remote, local_id, sequence);
    }
};
void DirectionAndSignature()
{
    Fixture f; auto incoming = f.Incoming(1), outgoing = f.Outgoing(1);
    f.mailbox->Store(incoming, false, f.now); f.mailbox->Store(outgoing, true, f.now);
    Check(f.mailbox->List(false).records.size() == 1 && f.mailbox->List(true).records.size() == 1, "directions remain separate");
    auto wrong = f.Incoming(2); wrong.recipient = f.stranger_id; f.crypto->Sign(wrong, f.remote);
    Refuses(ErrorCode::WrongRecipient, [&] { f.mailbox->Store(wrong, false, f.now); });
    Refuses(ErrorCode::WrongRole, [&] { f.mailbox->Store(incoming, true, f.now); });
    Refuses(ErrorCode::WrongRecipient, [&] { f.mailbox->Store(outgoing, false, f.now); });
    auto impersonator = f.Outgoing(2); f.crypto->Sign(impersonator, f.stranger);
    Refuses(ErrorCode::WrongRole, [&] { f.mailbox->Store(impersonator, true, f.now); });
    auto tampered = f.Incoming(3); tampered.fields["max_atoms"] = "999";
    Refuses(ErrorCode::SignatureInvalid, [&] { f.mailbox->Store(tampered, false, f.now); });
}
void OutOfOrderAndReplay()
{
    Fixture f; auto high = f.Incoming(20), low = f.Incoming(2);
    f.mailbox->Store(high, false, f.now); f.mailbox->Store(low, false, f.now);
    Check(f.mailbox->List(false).records.size() == 2 && f.mailbox->NextSequence() == 1, "remote out-of-order evidence does not consume local sequence");
    auto sequence_collision = high; sequence_collision.nonce = f.Named("fresh-nonce"); f.crypto->Sign(sequence_collision, f.remote);
    Refuses(ErrorCode::Replay, [&] { f.mailbox->Store(sequence_collision, false, f.now); });
    auto nonce_collision = high; nonce_collision.sequence = 21; f.crypto->Sign(nonce_collision, f.remote);
    Refuses(ErrorCode::Replay, [&] { f.mailbox->Store(nonce_collision, false, f.now); });
    Check(f.mailbox->Store(high, false, high.expires_ms + 1).duplicate, "exact signed evidence retry survives expiry");
    auto expired = f.Incoming(22);
    Refuses(ErrorCode::Expired, [&] { f.mailbox->Store(expired, false, expired.expires_ms); });
    f.mailbox->Store(f.Outgoing(9), true, f.now); f.mailbox->Store(f.Outgoing(4), true, f.now);
    Check(f.mailbox->NextSequence() == 10 && f.mailbox->List(false).records.size() == 2, "local next sequence never regresses");
}
void RestartAndAnchors()
{
    Fixture f; auto outgoing = f.Outgoing(7), incoming = f.Incoming(3);
    const auto id = f.crypto->RecordId(outgoing);
    f.mailbox->Store(outgoing, true, f.now); f.mailbox->Store(incoming, false, f.now); f.mailbox.reset(); f.Open();
    Check(f.mailbox->NextSequence() == 8 && f.mailbox->Get(id).has_value(), "outgoing evidence and highwater are durable");
    Check(f.mailbox->Store(incoming, false, f.now).duplicate && f.mailbox->List(false).records.size() == 1, "incoming replay idempotence survives restart");
    auto conflict = incoming; conflict.sequence = 4; f.crypto->Sign(conflict, f.remote);
    Refuses(ErrorCode::Replay, [&] { f.mailbox->Store(conflict, false, f.now); });
    f.mailbox.reset();
    Refuses(ErrorCode::WrongGenesis, [&] { Mailbox wrong(f.crypto, f.Named("other-network"), f.local_id, f.path); });
    Refuses(ErrorCode::WrongGenesis, [&] { Mailbox wrong(f.crypto, f.genesis, f.stranger_id, f.path); });
}
void BoundedPagesAndClock()
{
    Fixture f; for (unsigned i = 1; i <= 3; ++i) f.mailbox->Store(f.Incoming(i), false, f.now);
    auto first = f.mailbox->List(false, 2), second = f.mailbox->List(false, 2, first.next_cursor);
    Check(first.records.size() == 2 && !first.complete && !first.next_cursor.empty() && second.records.size() == 1 && second.complete,
          "bounded deterministic mailbox continuation is explicit");
    Refuses(ErrorCode::InvalidArgument, [&] { f.mailbox->List(false, 65); });
    Refuses(ErrorCode::InvalidArgument, [&] { f.mailbox->List(false, 1, "../state"); });
    Refuses(ErrorCode::ClockRollback, [&] { f.mailbox->Store(f.Outgoing(1), true, f.now - 1); });
    Check(f.mailbox->List(true).records.empty(), "rollback refusal leaves no acknowledged mutation");
}
void CorruptionAndTornTail()
{
    Fixture f; f.mailbox->Store(f.Incoming(1), false, f.now); f.mailbox.reset();
    std::fstream file(f.path, std::ios::binary | std::ios::in | std::ios::out); file.seekg(-1, std::ios::end);
    char byte; file.read(&byte, 1); byte ^= 1; file.seekp(-1, std::ios::end); file.write(&byte, 1); file.close();
    const auto size = std::filesystem::file_size(f.path);
    Refuses(ErrorCode::RecoveryRequired, [&] { f.Open(); });
    Check(std::filesystem::file_size(f.path) == size, "corrupt evidence never automatically discarded");
    Fixture torn; torn.mailbox->Store(torn.Outgoing(1), true, torn.now); torn.mailbox.reset();
    std::ofstream append(torn.path, std::ios::binary | std::ios::app); append.put(0); append.close();
    Refuses(ErrorCode::RecoveryRequired, [&] { torn.Open(); });
}
#ifndef _WIN32
// Stops the next journal write part way, as a full disk would.
struct CutWrite {
    rlimit before{};
    void (*handler)(int);
    CutWrite(const std::string& journal, std::uint64_t kept) : handler(std::signal(SIGXFSZ, SIG_IGN))
    {
        Check(getrlimit(RLIMIT_FSIZE, &before) == 0, "read the file size limit");
        auto cut = before; cut.rlim_cur = std::filesystem::file_size(journal) + kept;
        Check(setrlimit(RLIMIT_FSIZE, &cut) == 0, "lower the file size limit");
    }
    ~CutWrite() { setrlimit(RLIMIT_FSIZE, &before); std::signal(SIGXFSZ, handler); }
};
struct FailAllocation {
    explicit FailAllocation(std::size_t after) { g_allocations_left = after; }
    ~FailAllocation() { g_allocations_left = NO_FAILURE; }
    bool Failed() const { return g_allocations_left == NO_FAILURE; }
};
void CutWriteAddsNoRecord()
{
    for (const bool outgoing : {true, false}) {
        Fixture f; const auto make = [&](std::uint64_t sequence) { return outgoing ? f.Outgoing(sequence) : f.Incoming(sequence); };
        const auto kept = make(1), refused = make(2); f.mailbox->Store(kept, outgoing, f.now);
        const auto size = std::filesystem::file_size(f.path);
        const auto unchanged = [&] {
            Check(f.mailbox->Get(f.Rid(kept)) && !f.mailbox->Get(f.Rid(refused)) && f.mailbox->List(outgoing).records.size() == 1,
                  "a record that did not reach the journal is not listed");
        };
        { CutWrite cut(f.path, 64); Refuses(ErrorCode::PersistenceFailure, [&] { f.mailbox->Store(refused, outgoing, f.now); }); }
        Check(std::filesystem::file_size(f.path) == size + 64, "the write stopped part way"); unchanged();
        Refuses(ErrorCode::RecoveryRequired, [&] { f.mailbox->Store(refused, outgoing, f.now); }); unchanged();
        f.mailbox.reset(); Refuses(ErrorCode::RecoveryRequired, [&] { f.Open(); });
        std::filesystem::resize_file(f.path, size); f.Open(); unchanged();
        Check(!f.mailbox->Store(refused, outgoing, f.now).duplicate, "the refused record can be stored after recovery");
    }
}
void FailedAllocationKeepsJournalAndMemoryTogether()
{
    Fixture f; std::uint64_t sequence{1}; std::size_t refused{0}, fenced{0};
    auto record = f.Outgoing(sequence);
    for (std::size_t after{0};; ++after) {
        const auto size = std::filesystem::file_size(f.path); bool failed{false};
        {
            FailAllocation failure(after);
            try { f.mailbox->Store(record, true, f.now); } catch (const std::bad_alloc&) { failed = true; }
            Check(failed == failure.Failed(), "a failed allocation is reported");
        }
        if (!failed) break;
        if (std::filesystem::file_size(f.path) == size) {
            ++refused; Check(!f.mailbox->Get(f.Rid(record)), "a record that is not in the journal is not listed"); continue;
        }
        // The record is in the journal, but not completely in memory.
        ++fenced; Refuses(ErrorCode::RecoveryRequired, [&] { f.mailbox->NextSequence(); });
        Refuses(ErrorCode::RecoveryRequired, [&] { f.mailbox->Store(record, true, f.now); });
        f.mailbox.reset(); f.Open();
        Check(f.mailbox->Store(record, true, f.now).duplicate && f.mailbox->NextSequence() == sequence + 1, "a reopen reads the record from the journal");
        record = f.Outgoing(++sequence);
    }
    Check(refused > 0 && fenced > 0, "allocations failed before and after the journal write");
    Check(f.mailbox->List(true).records.size() == fenced + 1, "every record in the journal is listed once");
}
#endif
void LockAndFilesystemSafety()
{
    Fixture f;
    Refuses(ErrorCode::Conflict, [&] { Mailbox second(f.crypto, f.genesis, f.local_id, f.path); });
#ifndef _WIN32
    auto linked = (f.directory / "link.bin").string();
    Check(symlink(f.path.c_str(), linked.c_str()) == 0, "make symlink fixture");
    Refuses(ErrorCode::UnsafePath, [&] { Mailbox second(f.crypto, f.genesis, f.local_id, linked); });
    f.mailbox.reset(); Check(chmod(f.path.c_str(), 0644) == 0, "make unsafe permission fixture");
    Refuses(ErrorCode::UnsafePath, [&] { f.Open(); });
#endif
}
void EphemeralChannelProof()
{
    Fixture f; Envelope proof; proof.kind = Kind::ChannelHello; proof.genesis = f.genesis;
    proof.recipient = f.local_id; proof.sequence = 1; proof.created_ms = f.now; proof.expires_ms = f.now + 60000;
    proof.fields = {{"challenge", Hex(f.Named("recipient-connection-challenge"))}, {"local_challenge", Hex(f.Named("sender-connection-challenge"))}};
    f.crypto->Sign(proof, f.remote); Check(ParseKind("channel_hello") == Kind::ChannelHello, "dedicated channel proof kind");
    f.crypto->Verify(proof, f.genesis, f.now);
    Refuses(ErrorCode::InvalidArgument, [&] { f.mailbox->Store(proof, false, f.now); });
    auto outgoing = proof; outgoing.recipient = f.remote_id; f.crypto->Sign(outgoing, f.local);
    Refuses(ErrorCode::InvalidArgument, [&] { f.mailbox->Store(outgoing, true, f.now); });
    Check(f.mailbox->List(false).records.empty() && f.mailbox->List(true).records.empty() && f.mailbox->NextSequence() == 1,
          "ephemeral proof cannot consume business mailbox capacity or sequence");
    auto changed = proof; changed.fields["challenge"] = Hex(f.Named("replayed-onto-other-connection"));
    Refuses(ErrorCode::SignatureInvalid, [&] { f.crypto->Verify(changed, f.genesis, f.now); });
    auto long_lived = proof; long_lived.expires_ms++;
    Refuses(ErrorCode::Expired, [&] { f.crypto->Sign(long_lived, f.remote); });
    auto zero = proof; zero.fields["local_challenge"] = Hex(Id{});
    Refuses(ErrorCode::InvalidArgument, [&] { f.crypto->Sign(zero, f.remote); });
    auto wrong = proof; wrong.recipient = f.stranger_id;
    Refuses(ErrorCode::SignatureInvalid, [&] { f.crypto->Verify(wrong, f.genesis, f.now); });
    auto new_expired = proof; new_expired.sequence = 2; new_expired.nonce = f.Named("new-expired-proof"); f.crypto->Sign(new_expired, f.remote);
    Refuses(ErrorCode::Expired, [&] { f.crypto->Verify(new_expired, f.genesis, new_expired.expires_ms); });
    f.mailbox.reset(); f.Open();
    Check(f.mailbox->List(false).records.empty() && f.mailbox->List(true).records.empty() && f.mailbox->NextSequence() == 1,
          "connection proof attempts leave no replayed durable effect");
}
void MissingIntermediateUsage()
{
    Fixture f;
    auto first = f.Usage(1, Id{}, 0, 1000, 1000);
    const auto missing = f.Named("missing-intermediate");
    auto later = f.Usage(3, missing, 2000, 3000, 3000);
    f.mailbox->Store(first, false, f.now);
    f.mailbox->Store(later, false, f.now);
    Refuses(ErrorCode::NotFound, [&] { f.mailbox->ReceiptHistory(f.lease, f.attempt, f.local_id, Id{}, 8); });
    auto request = f.HistoryRequest(Id{}, 2, f.mailbox->NextSequence());
    f.mailbox->Store(request, true, f.now);
    auto page = f.HistoryPage(request, {f.Rid(first), missing}, true, 1);
    const auto bytes = std::filesystem::file_size(f.path);
    const auto incoming = f.mailbox->List(false).records.size();
    Refuses(ErrorCode::NotFound, [&] { f.mailbox->Store(page, false, f.now); });
    Check(std::filesystem::file_size(f.path) == bytes && f.mailbox->List(false).records.size() == incoming,
          "missing intermediate is not replaced by the later cumulative receipt");
    Check(f.Count(Kind::Usage, false) == 2 && f.Count(Kind::HistoryPage, false) == 0 && f.Count(Kind::Acceptance, false) == 0,
          "inbox evidence does not invent usage, a page, or acceptance");
}
void HistoryGapRefused()
{
    Fixture f;
    auto first = f.Usage(1, Id{}, 0, 1000, 1000);
    auto skipped = f.Usage(3, f.Named("unlinked-prev"), 1000, 2000, 2000);
    f.mailbox->Store(first, false, f.now);
    f.mailbox->Store(skipped, false, f.now);
    auto request = f.HistoryRequest(Id{}, 2, f.mailbox->NextSequence());
    f.mailbox->Store(request, true, f.now);
    auto page = f.HistoryPage(request, {f.Rid(first), f.Rid(skipped)}, true, 1);
    const auto bytes = std::filesystem::file_size(f.path);
    const auto incoming = f.mailbox->List(false).records.size();
    Refuses(ErrorCode::ReceiptGap, [&] { f.mailbox->Store(page, false, f.now); });
    Check(std::filesystem::file_size(f.path) == bytes && f.mailbox->List(false).records.size() == incoming, "gapped history page is not journaled");
    Check(f.Count(Kind::Acceptance, false) == 0 && f.Count(Kind::Usage, false) == 2, "gap creates no acceptance or extra usage");
}
void HistoryOverlapRefused()
{
    Fixture f;
    auto first = f.Usage(1, Id{}, 0, 1000000000, 1000);
    auto overlap = f.Usage(2, f.Rid(first), 1, 2000000000, 2000);
    f.mailbox->Store(first, false, f.now);
    f.mailbox->Store(overlap, false, f.now);
    Refuses(ErrorCode::MeterReplay, [&] { f.mailbox->ReceiptHistory(f.lease, f.attempt, f.local_id, Id{}, 2); });
    auto request = f.HistoryRequest(Id{}, 2, f.mailbox->NextSequence());
    f.mailbox->Store(request, true, f.now);
    auto page = f.HistoryPage(request, {f.Rid(first), f.Rid(overlap)}, true, 1);
    const auto bytes = std::filesystem::file_size(f.path);
    const auto incoming = f.mailbox->List(false).records.size();
    Refuses(ErrorCode::MeterReplay, [&] { f.mailbox->Store(page, false, f.now); });
    Check(std::filesystem::file_size(f.path) == bytes && f.mailbox->List(false).records.size() == incoming, "overlapping history page is not journaled");
    Check(f.Count(Kind::Acceptance, false) == 0 && f.Count(Kind::Usage, false) == 2, "overlap creates no acceptance or debt");
}
void BoundedPrivateHistoryPage()
{
    Fixture f;
    Check(static_cast<unsigned>(Kind::ChannelHello) == 18 && static_cast<unsigned>(Kind::HistoryRequest) == 19 &&
              static_cast<unsigned>(Kind::HistoryPage) == 20 && ParseKind("history_request") == Kind::HistoryRequest &&
              ParseKind("history_page") == Kind::HistoryPage,
          "history kinds are 19 and 20 and older kind ids stay stable");
    Refuses(ErrorCode::InvalidArgument, [&] { f.HistoryRequest(Id{}, 9, 1); });
    Refuses(ErrorCode::InvalidArgument, [&] { f.HistoryRequest(Id{}, 0, 1); });
    Refuses(ErrorCode::WrongRecipient, [&] { f.mailbox->ReceiptHistory(f.lease, f.attempt, f.stranger_id, Id{}, 2); });
    auto u1 = f.Usage(1, Id{}, 0, 1000, 1000);
    auto u2 = f.Usage(2, f.Rid(u1), 1000, 2000, 2000);
    auto u3 = f.Usage(3, f.Rid(u2), 2000, 3000, 3000);
    f.mailbox->Store(u1, false, f.now);
    f.mailbox->Store(u2, false, f.now);
    f.mailbox->Store(u3, false, f.now);
    auto other = f.mailbox->ReceiptHistory(f.Named("other-lease"), f.attempt, f.local_id, Id{}, 2);
    Check(other.records.empty() && other.complete && IsZero(other.next_cursor), "history scope does not cross leases");
    auto first = f.mailbox->ReceiptHistory(f.lease, f.attempt, f.local_id, Id{}, 2);
    Check(first.records.size() == 2 && !first.complete && IsZero(first.cursor) && first.next_cursor == f.Rid(u2),
          "first page is a bounded exclusive prefix");
    Check(f.Rid(first.records[0]) == f.Rid(u1) && f.Rid(first.records[1]) == f.Rid(u2), "page order follows receipt sequence");
    auto lied_request = f.HistoryRequest(Id{}, 2, f.mailbox->NextSequence());
    f.mailbox->Store(lied_request, true, f.now);
    auto lied = f.HistoryPage(lied_request, {f.Rid(u1), f.Rid(u2)}, true, 1);
    const auto before_lie = std::filesystem::file_size(f.path);
    Refuses(ErrorCode::Conflict, [&] { f.mailbox->Store(lied, false, f.now); });
    Check(std::filesystem::file_size(f.path) == before_lie, "a page that hides a later receipt is refused");
    auto request = f.HistoryRequest(Id{}, 2, f.mailbox->NextSequence());
    f.mailbox->Store(request, true, f.now);
    auto page = f.HistoryPage(request, {f.Rid(u1), f.Rid(u2)}, false, 2);
    auto stored = f.mailbox->Store(page, false, f.now);
    Check(!stored.duplicate && stored.record_id == f.Rid(page), "history page stored once");
    const auto bytes = std::filesystem::file_size(f.path);
    const auto usage = f.Count(Kind::Usage, false);
    Check(f.mailbox->Store(page, false, f.now).duplicate && std::filesystem::file_size(f.path) == bytes && f.Count(Kind::Usage, false) == usage,
          "duplicate history reply invents no records");
    auto second = f.mailbox->ReceiptHistory(f.lease, f.attempt, f.local_id, first.next_cursor, 2);
    Check(second.records.size() == 1 && second.complete && f.Rid(second.records[0]) == f.Rid(u3), "continuation excludes the cursor");
    Check(IdField(second.records[0].fields, "prev_receipt_id") == f.Rid(u2), "continuation links to the cursor receipt");
    auto request2 = f.HistoryRequest(first.next_cursor, 2, f.mailbox->NextSequence());
    f.mailbox->Store(request2, true, f.now);
    auto page2 = f.HistoryPage(request2, {f.Rid(u3)}, true, 3);
    f.mailbox->Store(page2, false, f.now);
    auto repeat = f.HistoryRequest(Id{}, 2, f.mailbox->NextSequence());
    f.mailbox->Store(repeat, true, f.now);
    auto again = f.HistoryPage(repeat, {f.Rid(u1), f.Rid(u2)}, false, 4);
    const auto before_overlap = std::filesystem::file_size(f.path);
    Refuses(ErrorCode::MeterReplay, [&] { f.mailbox->Store(again, false, f.now); });
    Check(std::filesystem::file_size(f.path) == before_overlap, "reconciled interval is not stored twice");
    auto outsider = f.HistoryRequest(Id{}, 2, f.mailbox->NextSequence());
    outsider.fields["lease_id"] = Hex(f.Named("other-lease"));
    f.crypto->Sign(outsider, f.local);
    f.mailbox->Store(outsider, true, f.now);
    auto wrong = f.HistoryPage(outsider, {f.Rid(u1), f.Rid(u2)}, false, 5);
    const auto before_scope = std::filesystem::file_size(f.path);
    Refuses(ErrorCode::Conflict, [&] { f.mailbox->Store(wrong, false, f.now); });
    Check(std::filesystem::file_size(f.path) == before_scope, "page outside the requested lease is not stored");
    const auto page_id = f.Rid(page);
    f.mailbox.reset();
    f.Open();
    Check(f.mailbox->Get(page_id).has_value() && f.mailbox->Store(page, false, f.now).duplicate, "history page replay survives restart");
    Check(f.Count(Kind::Usage, false) == 3 && f.Count(Kind::Acceptance, false) == 0 && f.Count(Kind::Acceptance, true) == 0,
          "history evidence creates no acceptance or debt");
}
void CrossProviderUsageIsolation()
{
    Fixture f;
    auto u1 = f.Usage(1, Id{}, 0, 1000, 1000);
    f.mailbox->Store(u1, false, f.now);
    auto spoof = f.Make(Kind::Usage, {{"attempt_id", Hex(f.attempt)}, {"cumulative_active_ms", "1000"},
        {"cumulative_charge_atoms", "0"}, {"evidence_digest", Hex(f.Named("spoof-ev"))}, {"job_id", Hex(f.job)},
        {"lease_id", Hex(f.lease)}, {"meter_epoch", Hex(f.epoch)}, {"prev_receipt_id", Hex(Id{})},
        {"profile_id", "btx-cpu-matmul-v1"}, {"quote_id", Hex(f.quote)}, {"receipt_sequence", "1"},
        {"window_end_ns", "1000"}, {"window_start_ns", "0"}}, f.stranger, f.local_id, 1);
    const auto bytes_before = std::filesystem::file_size(f.path);
    Refuses(ErrorCode::Conflict, [&] { f.mailbox->Store(spoof, false, f.now); });
    Check(std::filesystem::file_size(f.path) == bytes_before, "cross-provider spoofed usage must not pollute immutable journal");
    auto page = f.mailbox->ReceiptHistory(f.lease, f.attempt, f.local_id, Id{}, 2);
    Check(page.records.size() == 1 && page.complete && f.Rid(page.records[0]) == f.Rid(u1),
          "ReceiptHistory remains intact after cross-provider spoof attempt");
    auto req = f.HistoryRequest(Id{}, 2, f.mailbox->NextSequence());
    f.mailbox->Store(req, true, f.now);
    auto hp = f.HistoryPage(req, {f.Rid(u1)}, true, 2);
    f.mailbox->Store(hp, false, f.now);
    f.mailbox.reset(); f.Open();
    auto after_restart = f.mailbox->ReceiptHistory(f.lease, f.attempt, f.local_id, Id{}, 2);
    Check(after_restart.records.size() == 1 && f.Rid(after_restart.records[0]) == f.Rid(u1),
          "ReceiptHistory stays healthy across restart");
}
void LongLeaseReachesResultAndStop()
{
    Fixture f; f.Reserve("one-hour-lease", 3600000);
    constexpr std::uint64_t receipts{300};
    const auto last = f.Meter(receipts);
    const auto result = f.Result(), stop = f.Stop(last, receipts * 1000);
    f.mailbox->Store(result, false, f.now); f.mailbox->Store(stop, false, f.now);
    Id cursor{}; std::uint64_t retained{0}; std::vector<Id> tail;
    for (;;) {
        const auto page = f.mailbox->ReceiptHistory(f.lease, f.attempt, f.local_id, cursor, MAX_HISTORY_PAGE_SIZE);
        retained += page.records.size(); tail.clear();
        for (const auto& record : page.records) tail.push_back(f.Rid(record));
        if (page.complete) break;
        cursor = page.next_cursor;
    }
    Check(retained == receipts && tail.back() == last, "every receipt of a long lease stays in the history");
    const auto request = f.HistoryRequest(cursor, MAX_HISTORY_PAGE_SIZE, f.mailbox->NextSequence());
    f.mailbox->Store(request, true, f.now);
    const auto page = f.HistoryPage(request, tail, true, ++f.remote_sequence);
    f.mailbox->Store(page, false, f.now);
    f.mailbox.reset(); f.Open();
    for (const auto& id : {last, f.Rid(result), f.Rid(stop), f.Rid(page)})
        Check(f.mailbox->Get(id).has_value(), "final usage, result, stop and history page survive restart");
    Check(f.mailbox->Store(stop, false, f.now).duplicate, "stop retry after restart is a duplicate");
}
void FullMailboxStillClosesItsLease()
{
    // Records kept free for the end of a lease, and records of earlier work
    // that leave room for a short part of the next lease only.
    constexpr std::uint64_t closing{64}, stored{Mailbox::MAX_RECORDS - 2 * closing - 10}, second_ns{1000000000};
    Fixture f; f.Reserve("earlier-work", 10000000);
    f.mailbox.reset(); Id last{};
    for (std::uint64_t receipt = 1; receipt + 3 <= stored; ++receipt) {
        const auto usage = f.Usage(receipt, last, (receipt - 1) * second_ns, receipt * second_ns, receipt * 1000, ++f.remote_sequence);
        f.AppendIncoming(usage, receipt + 3); last = f.Rid(usage);
    }
    f.Open(); f.Reserve("one-hour-lease", 3600000);
    std::uint64_t receipts{0}; last = Id{};
    Refuses(ErrorCode::ResourceExhausted, [&] { for (; receipts < 3600; ++receipts) last = f.Meter(1, receipts, last); });
    Check(receipts >= closing, "a new lease has room for its first receipts");
    const auto result = f.Result(), stop = f.Stop(last, receipts * 1000);
    f.mailbox->Store(result, false, f.now); f.mailbox->Store(stop, false, f.now);
    f.mailbox->Store(f.Make(Kind::Acceptance, {{"accepted_active_ms", std::to_string(receipts * 1000)}, {"accepted_charge_atoms", "0"},
        {"attempt_id", Hex(f.attempt)}, {"lease_id", Hex(f.lease)}, {"receipt_id", Hex(last)}},
        f.local, f.remote_id, f.mailbox->NextSequence()), true, f.now);
    f.mailbox->Store(f.Make(Kind::Cancel, {{"attempt_id", Hex(f.attempt)}, {"lease_id", Hex(f.lease)}, {"reason", "REQUESTED"}},
        f.local, f.remote_id, f.mailbox->NextSequence()), true, f.now);
    Refuses(ErrorCode::ResourceExhausted, [&] { f.mailbox->Store(f.Outgoing(f.mailbox->NextSequence()), true, f.now); });
    f.mailbox.reset(); f.Open();
    Check(f.mailbox->Get(f.Rid(result)) && f.mailbox->Get(f.Rid(stop)), "result and stop survive a restart");
}
void RepeatedLeasesKeepWorking()
{
    Fixture f; constexpr std::uint64_t leases{25}, receipts{8};
    Id stop_id{};
    for (std::uint64_t number = 1; number <= leases; ++number) {
        f.Reserve("lease-" + std::to_string(number), receipts * 1000);
        const auto last = f.Meter(receipts);
        const auto stop = f.Stop(last, receipts * 1000); stop_id = f.Rid(stop);
        f.mailbox->Store(f.Result(), false, f.now); f.mailbox->Store(stop, false, f.now);
    }
    Check(f.mailbox->Get(stop_id).has_value(), "many short leases with one provider all reach their stop");
}
void LeaseQuotaFollowsTheReservation()
{
    Fixture f; f.Reserve("two-second-lease", 2000);
    // Two quoted seconds plus the fixed margin of 32 receipts.
    constexpr std::uint64_t allowed{34};
    const auto last = f.Meter(allowed);
    const auto bytes = std::filesystem::file_size(f.path);
    Refuses(ErrorCode::ResourceExhausted, [&] { f.Meter(1, allowed, last); });
    Check(std::filesystem::file_size(f.path) == bytes, "usage beyond the reserved time is not journaled");
    // A provider that used up its receipts can still close the lease, but it
    // cannot repeat closing records without limit.
    f.mailbox->Store(f.Result(), false, f.now);
    for (unsigned i = 1; i < 32; ++i) f.mailbox->Store(f.Stop(last, allowed * 1000), false, f.now);
    Refuses(ErrorCode::ResourceExhausted, [&] { f.mailbox->Store(f.Stop(last, allowed * 1000), false, f.now); });
    f.Reserve("next-lease", 2000);
    const auto next = f.Meter(1); const auto stop = f.Stop(next, 1000);
    f.mailbox->Store(stop, false, f.now);
    Check(f.mailbox->Get(f.Rid(stop)).has_value(), "a full lease does not use the room of the next lease");
}
void UnsolicitedProviderStaysBounded()
{
    Fixture f; constexpr std::uint64_t limit{256};
    for (std::uint64_t i = 1; i <= limit; ++i) f.mailbox->Store(f.Incoming(i), false, f.now);
    const auto bytes = std::filesystem::file_size(f.path);
    const auto refused = f.Incoming(limit + 1);
    Refuses(ErrorCode::ResourceExhausted, [&] { f.mailbox->Store(refused, false, f.now); });
    Check(std::filesystem::file_size(f.path) == bytes, "refused record is not journaled");
    f.mailbox.reset(); f.AppendIncoming(refused, limit + 1); f.Open();
    Check(f.mailbox->Get(f.Rid(refused)).has_value(), "a journal above the provider quota still opens");
    Refuses(ErrorCode::ResourceExhausted, [&] { f.mailbox->Store(f.Incoming(limit + 2), false, f.now); });
}
} // namespace
int main()
{
    const std::vector<std::pair<const char*, std::function<void()>>> tests{
        {"exact_direction_recipient_and_signature", DirectionAndSignature},
        {"out_of_order_receipts_replay_conflicts", OutOfOrderAndReplay},
        {"durable_mailbox_sequence_network_identity", RestartAndAnchors},
        {"bounded_pages_and_clock_rollback", BoundedPagesAndClock},
        {"corruption_and_torn_tail_preserved", CorruptionAndTornTail},
#ifndef _WIN32
        {"cut_write_adds_no_record", CutWriteAddsNoRecord},
        {"failed_allocation_keeps_journal_and_memory_together", FailedAllocationKeepsJournalAndMemoryTogether},
#endif
        {"exclusive_lock_symlink_permissions", LockAndFilesystemSafety},
        {"ephemeral_challenge_proof_never_stored", EphemeralChannelProof},
        {"missing_intermediate_usage_receipt", MissingIntermediateUsage},
        {"history_page_gap_refused", HistoryGapRefused},
        {"history_page_overlap_refused", HistoryOverlapRefused},
        {"bounded_private_history_page", BoundedPrivateHistoryPage},
        {"cross_provider_usage_isolation", CrossProviderUsageIsolation},
        {"long_lease_reaches_result_and_stop", LongLeaseReachesResultAndStop},
        {"repeated_leases_keep_working", RepeatedLeasesKeepWorking},
        {"full_mailbox_still_closes_its_lease", FullMailboxStillClosesItsLease},
        {"lease_quota_follows_the_reservation", LeaseQuotaFollowsTheReservation},
        {"unsolicited_provider_stays_bounded", UnsolicitedProviderStaysBounded}};
    unsigned failed{0};
    for (const auto& [name, function] : tests) try { function(); std::cout << "PASS " << name << '\n'; }
        catch (const std::exception& error) { ++failed; std::cout << "FAIL " << name << ": " << error.what() << '\n'; }
    std::cout << "{\"suite\":\"computenet_requester_mailbox\",\"tests\":" << tests.size() << ",\"passed\":" << tests.size() - failed
              << ",\"failed\":" << failed << ",\"evidence_only\":true,\"payment_qualified\":false,\"cryptocore_mode\":\"public_test\"}\n";
    return failed ? 1 : 0;
}
