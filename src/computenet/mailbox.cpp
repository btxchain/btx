// Copyright (c) 2026 The BTX developers. MIT software license.
#include <computenet/mailbox.h>
#include <algorithm>
#include <cerrno>
#include <set>
#include <tuple>
#include <utility>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace computenet {
namespace {
void Require(bool condition, ErrorCode code, const char* message)
{
    if (!condition) throw Error(code, message);
}
void Put(Bytes& bytes, std::uint64_t value, unsigned width)
{
    for (unsigned shift = width; shift > 0; --shift) bytes.push_back(value >> ((shift - 1) * 8));
}
void PutId(Bytes& bytes, const Id& id) { bytes.insert(bytes.end(), id.begin(), id.end()); }
std::uint64_t Read(std::span<const std::uint8_t> bytes, std::size_t& position, unsigned width)
{
    Require(position <= bytes.size() && width <= bytes.size() - position,
            ErrorCode::RecoveryRequired, "truncated mailbox journal number");
    std::uint64_t value{0};
    while (width--) value = (value << 8) | bytes[position++];
    return value;
}
Id ReadId(std::span<const std::uint8_t> bytes, std::size_t& position)
{
    Require(position <= bytes.size() && 32 <= bytes.size() - position,
            ErrorCode::RecoveryRequired, "truncated mailbox journal digest");
    Id id{}; std::copy_n(bytes.begin() + position, id.size(), id.begin()); position += id.size(); return id;
}
#ifndef _WIN32
void Sync(int fd)
{
    while (fsync(fd) != 0) if (errno != EINTR) throw Error(ErrorCode::PersistenceFailure, "mailbox fsync failed; service fenced");
}
void WriteAll(int fd, std::span<const std::uint8_t> bytes)
{
    std::size_t position{0};
    while (position < bytes.size()) {
        const auto count = write(fd, bytes.data() + position, bytes.size() - position);
        if (count < 0 && errno == EINTR) continue;
        Require(count > 0, ErrorCode::PersistenceFailure, "mailbox write failed; service fenced");
        position += count;
    }
}
std::pair<int, std::string> OpenParent(const std::string& path)
{
    Require(!path.empty() && path.front() == '/' && path.back() != '/' && path.size() <= 4096 && path.find('\0') == std::string::npos,
            ErrorCode::UnsafePath, "absolute private mailbox journal path required");
    int fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    Require(fd >= 0, ErrorCode::UnsafePath, "cannot open mailbox filesystem root");
    try {
        std::size_t begin{1};
        while (true) {
            auto end = path.find('/', begin); if (end == std::string::npos) end = path.size();
            auto component = path.substr(begin, end - begin);
            Require(!component.empty() && component != "." && component != ".." && component.size() <= 255,
                    ErrorCode::UnsafePath, "unsafe mailbox path component");
            if (end == path.size()) {
                struct stat st{};
                Require(fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == geteuid() && (st.st_mode & 0077) == 0,
                        ErrorCode::UnsafePath, "mailbox directory must be owned and private mode 0700");
                return {fd, component};
            }
            const int next = openat(fd, component.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
            Require(next >= 0, ErrorCode::UnsafePath, "symlink or missing mailbox ancestor");
            close(fd); fd = next;
            struct stat st{};
            Require(fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) && (st.st_uid == 0 || st.st_uid == geteuid()) &&
                        (!(st.st_mode & 0022) || ((st.st_mode & S_ISVTX) && st.st_uid == 0)),
                    ErrorCode::UnsafePath, "unsafe writable mailbox ancestor");
            begin = end + 1;
        }
    } catch (...) { close(fd); throw; }
}
#endif
} // namespace

struct Mailbox::State {
    struct Record { Envelope envelope; bool outgoing{false}; };
    std::map<Id, Record> records;
    std::map<std::tuple<Id, Kind, std::uint64_t>, Id> sequences;
    std::map<std::pair<Id, Id>, Id> nonces;
    std::uint64_t local_sequence{0}, last_now_ms{0};
};

struct HistoryWalk {
    struct UsageView {
        Envelope envelope;
        Id id{}, prev{}, meter{}, job{}, quote{}, sender{};
        std::uint64_t sequence{0}, begin{0}, end{0}, active{0}, charge{0};
        std::string profile;
    };
    struct Index {
        std::map<std::uint64_t, UsageView> by_sequence;
        std::map<Id, std::uint64_t> sequence_of;
        Id provider{};
        bool have_provider{false};
    };
    static Index Collect(const Mailbox::State& state, const Id& lease, const Id& attempt, const Id& requester, std::optional<Id> provider = std::nullopt);
    static void Link(const UsageView* previous, const UsageView& next);
    static void EnsureContiguous(const Index& index);
    static ReceiptHistoryPage Page(const Index& index, const Id& cursor, std::size_t page_limit);
};
HistoryWalk::Index HistoryWalk::Collect(const Mailbox::State& state, const Id& lease, const Id& attempt, const Id& requester, std::optional<Id> provider)
{
    Index index;
    for (const auto& [id, record] : state.records) {
        if (record.outgoing || record.envelope.kind != Kind::Usage) continue;
        const auto& envelope = record.envelope;
        if (envelope.recipient != requester) continue;
        if (IdField(envelope.fields, "lease_id") != lease || IdField(envelope.fields, "attempt_id") != attempt) continue;
        if (provider && envelope.sender != *provider) continue;
        if (!index.have_provider) { index.provider = envelope.sender; index.have_provider = true; }
        else Require(envelope.sender == index.provider, ErrorCode::Conflict, "history scope mixes providers");
        UsageView view;
        view.envelope = envelope; view.id = id; view.sender = envelope.sender;
        view.prev = IdField(envelope.fields, "prev_receipt_id", true);
        view.meter = IdField(envelope.fields, "meter_epoch"); view.job = IdField(envelope.fields, "job_id");
        view.quote = IdField(envelope.fields, "quote_id"); view.sequence = Number(envelope.fields, "receipt_sequence");
        view.begin = Number(envelope.fields, "window_start_ns"); view.end = Number(envelope.fields, "window_end_ns");
        view.active = Number(envelope.fields, "cumulative_active_ms", MAX_ACTIVE_MS);
        view.charge = Number(envelope.fields, "cumulative_charge_atoms", MAX_ATOMS);
        view.profile = Field(envelope.fields, "profile_id");
        Require(view.sequence > 0, ErrorCode::ReceiptGap, "usage receipt sequence must be positive");
        Require(!index.by_sequence.contains(view.sequence), ErrorCode::Conflict, "duplicate usage sequence in history scope");
        index.sequence_of.emplace(id, view.sequence);
        index.by_sequence.emplace(view.sequence, std::move(view));
    }
    return index;
}
void HistoryWalk::Link(const UsageView* previous, const UsageView& next)
{
    const Id expect_prev = previous ? previous->id : Id{};
    const auto expect_seq = previous ? previous->sequence + 1 : 1;
    Require(next.sequence == expect_seq && next.prev == expect_prev, ErrorCode::ReceiptGap, "history page receipt chain has a gap");
    Require(next.end >= next.begin, ErrorCode::MeterReplay, "usage window rolled back");
    if (!previous) return;
    Require(next.begin >= previous->end, ErrorCode::MeterReplay, "history page usage windows overlap");
    Require(next.active >= previous->active && next.charge >= previous->charge, ErrorCode::MeterReplay, "cumulative usage rolled back");
    Require(next.meter == previous->meter && next.job == previous->job && next.quote == previous->quote && next.profile == previous->profile,
            ErrorCode::Conflict, "history page changed pinned meter scope");
}
void HistoryWalk::EnsureContiguous(const Index& index)
{
    const UsageView* previous = nullptr;
    std::uint64_t expect = 1;
    for (auto it = index.by_sequence.begin(); it != index.by_sequence.end(); ++it) {
        if (it->first != expect) throw Error(ErrorCode::NotFound, "missing intermediate usage receipt");
        Link(previous, it->second);
        previous = &it->second;
        ++expect;
    }
}
ReceiptHistoryPage HistoryWalk::Page(const Index& index, const Id& cursor, std::size_t page_limit)
{
    std::uint64_t sequence = 1;
    if (!IsZero(cursor)) {
        const auto found = index.sequence_of.find(cursor);
        Require(found != index.sequence_of.end(), ErrorCode::NotFound, "history cursor is not retained usage for this lease");
        Require(found->second < UINT64_MAX, ErrorCode::ResourceExhausted, "usage sequence exhausted");
        sequence = found->second + 1;
    }
    ReceiptHistoryPage page;
    page.cursor = cursor; page.next_cursor = cursor; page.complete = true;
    while (page.records.size() < page_limit) {
        const auto it = index.by_sequence.find(sequence);
        if (it == index.by_sequence.end()) {
            if (index.by_sequence.lower_bound(sequence) != index.by_sequence.end())
                throw Error(ErrorCode::NotFound, "missing intermediate usage receipt");
            return page;
        }
        page.records.push_back(it->second.envelope);
        page.next_cursor = it->second.id;
        if (sequence == UINT64_MAX) return page;
        ++sequence;
    }
    page.complete = index.by_sequence.find(sequence) == index.by_sequence.end();
    return page;
}

Mailbox::Mailbox(std::shared_ptr<CryptoContext> crypto, Id genesis, Id local_identity,
                 std::string absolute_journal_path)
    : m_crypto(std::move(crypto)), m_genesis(genesis), m_local_identity(local_identity),
      m_path(std::move(absolute_journal_path)), m_state(std::make_unique<State>())
{
    Require(m_crypto && !IsZero(m_genesis) && !IsZero(m_local_identity), ErrorCode::InvalidArgument,
            "mailbox requires exact network and local identity anchors");
    try { OpenAndReplay(); }
    catch (...) {
#ifndef _WIN32
        if (m_fd >= 0) close(m_fd);
        if (m_directory_fd >= 0) close(m_directory_fd);
#endif
        m_fd = -1; m_directory_fd = -1; throw;
    }
}
Mailbox::~Mailbox()
{
#ifndef _WIN32
    if (m_fd >= 0) close(m_fd);
    if (m_directory_fd >= 0) close(m_directory_fd);
#endif
}
void Mailbox::Check() const
{
    Require(!m_fenced, ErrorCode::RecoveryRequired, "mailbox journal fenced; preserve evidence and reconcile");
    m_crypto->Provider()->require_healthy();
}
void Mailbox::OpenAndReplay()
{
#ifdef _WIN32
    throw Error(ErrorCode::SandboxUnavailable, "durable requester mailbox is not qualified on this platform");
#else
    auto parent = OpenParent(m_path); m_directory_fd = parent.first;
    m_fd = openat(m_directory_fd, parent.second.c_str(), O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    Require(m_fd >= 0, ErrorCode::UnsafePath, "cannot open private requester mailbox");
    struct stat st{};
    Require(fstat(m_fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() && (st.st_mode & 0077) == 0 && st.st_nlink == 1,
            ErrorCode::UnsafePath, "unsafe mailbox file ownership, permissions or hardlink");
    Require(flock(m_fd, LOCK_EX | LOCK_NB) == 0, ErrorCode::Conflict, "requester mailbox is already held by another process");
    Bytes header{'B', 'T', 'X', 'C', 'N', 'M', '0', '1'}; PutId(header, m_genesis); PutId(header, m_local_identity);
    m_hash = m_crypto->Hash(header);
    if (st.st_size == 0) { WriteAll(m_fd, header); Sync(m_fd); Sync(m_directory_fd); m_size = header.size(); return; }
    Require(st.st_size >= static_cast<off_t>(header.size()) && static_cast<std::uint64_t>(st.st_size) <= MAX_JOURNAL_BYTES,
            ErrorCode::RecoveryRequired, "invalid mailbox journal length");
    Bytes bytes(st.st_size); std::size_t position{0};
    while (position < bytes.size()) {
        const auto count = pread(m_fd, bytes.data() + position, bytes.size() - position, position);
        if (count < 0 && errno == EINTR) continue;
        Require(count > 0, ErrorCode::PersistenceFailure, "cannot read mailbox journal"); position += count;
    }
    Require(std::equal(header.begin(), header.end(), bytes.begin()), ErrorCode::WrongGenesis,
            "mailbox network or local identity differs from provisioned anchors");
    position = header.size();
    while (position < bytes.size()) {
        const auto start = position;
        const auto length = Read(bytes, position, 4);
        Require(length >= 10 && length <= MAX_FRAME_BYTES + 9, ErrorCode::RecoveryRequired, "invalid mailbox record length");
        const auto sequence = Read(bytes, position, 8); const auto previous = ReadId(bytes, position);
        Require(sequence == m_sequence + 1 && previous == m_hash, ErrorCode::RecoveryRequired, "mailbox hash chain or sequence mismatch");
        Require(position <= bytes.size() && length + 32 <= bytes.size() - position,
                ErrorCode::RecoveryRequired, "torn mailbox tail; automatic truncation is forbidden");
        auto payload = std::span<const std::uint8_t>(bytes).subspan(position, length); position += length;
        const auto digest = m_crypto->Hash(std::span<const std::uint8_t>(bytes).subspan(start, position - start));
        Require(digest == ReadId(bytes, position), ErrorCode::RecoveryRequired, "mailbox record hash mismatch");
        std::size_t offset{0}; const auto direction = Read(payload, offset, 1), now = Read(payload, offset, 8);
        Require(direction <= 1, ErrorCode::RecoveryRequired, "invalid mailbox record direction");
        const auto record = DecodeEnvelope(payload.subspan(offset));
        const auto result = Validate(*m_state, record, direction == 1, now, true);
        Require(!result.duplicate, ErrorCode::RecoveryRequired, "duplicate evidence was appended to immutable mailbox journal");
        Commit(*m_state, result.record_id, record, direction == 1, now);
        m_sequence = sequence; m_hash = digest;
    }
    m_size = bytes.size();
#endif
}
void Mailbox::Append(std::span<const std::uint8_t> payload)
{
    Check(); Require(payload.size() <= MAX_FRAME_BYTES + 9, ErrorCode::FrameTooLarge, "mailbox frame exceeds bound");
    Bytes entry; Put(entry, payload.size(), 4); Put(entry, m_sequence + 1, 8); PutId(entry, m_hash);
    entry.insert(entry.end(), payload.begin(), payload.end()); const auto digest = m_crypto->Hash(entry); PutId(entry, digest);
    Require(m_size <= MAX_JOURNAL_BYTES && entry.size() <= MAX_JOURNAL_BYTES - m_size,
            ErrorCode::ResourceExhausted, "mailbox byte quota reached; retained replay evidence must not be erased");
#ifdef _WIN32
    throw Error(ErrorCode::SandboxUnavailable, "requester mailbox platform unsupported");
#else
    try { WriteAll(m_fd, entry); Sync(m_fd); } catch (...) { m_fenced = true; throw; }
    m_size += entry.size(); ++m_sequence; m_hash = digest;
#endif
}
std::size_t Mailbox::AdmissionLimit(Kind kind) noexcept
{
    switch (kind) {
    case Kind::Usage: case Kind::HistoryRequest: case Kind::HistoryPage:
        return MAX_RECORDS - CLOSING_RECORDS;
    // A new lease also needs room for its first receipts.
    case Kind::QuoteRequest: case Kind::Quote: case Kind::Reservation:
        return MAX_RECORDS - 2 * CLOSING_RECORDS;
    default: return MAX_RECORDS;
    }
}
ApplyResult Mailbox::Validate(const State& state, const Envelope& e, bool outgoing, std::uint64_t now_ms, bool replay) const
{
    Require(e.kind != Kind::ChannelHello, ErrorCode::InvalidArgument,
            "ephemeral channel proofs cannot enter durable business storage");
    const auto id = m_crypto->RecordId(e); const auto found = state.records.find(id);
    m_crypto->Verify(e, m_genesis, now_ms, replay || found != state.records.end());
    if (outgoing) {
        Require(e.sender == m_local_identity && !IsZero(e.recipient) && e.role != Role::Provider,
                ErrorCode::WrongRole, "outgoing mailbox evidence must be locally signed owner/requester traffic");
    } else {
        Require(e.role == Role::Provider && e.recipient == m_local_identity,
                ErrorCode::WrongRecipient, "incoming mailbox requires provider evidence and exact local recipient");
    }
    ApplyResult result{id, {}, found != state.records.end()};
    if (e.fields.contains("lease_id")) result.lease_id = IdField(e.fields, "lease_id");
    if (found != state.records.end()) {
        Require(found->second.outgoing == outgoing, ErrorCode::Conflict, "mailbox evidence direction cannot be changed");
        return result;
    }
    // As for the provider quota, a journal that already holds more must open.
    Require(state.records.size() < (replay ? MAX_RECORDS : AdmissionLimit(e.kind)),
            ErrorCode::ResourceExhausted, "mailbox record quota reached");
    Require(now_ms >= state.last_now_ms, ErrorCode::ClockRollback, "mailbox clock moved behind committed observation");
    const auto sequence = std::make_tuple(e.sender, e.kind, e.sequence);
    const auto nonce = std::make_pair(e.sender, e.nonce);
    Require(!state.sequences.contains(sequence), ErrorCode::Replay, "conflicting evidence reused sender, kind and sequence");
    Require(!state.nonces.contains(nonce), ErrorCode::Replay, "conflicting evidence reused sender nonce");
    ValidateHistory(state, e, outgoing);
    // The quota applies on admission only. A journal that already holds more
    // records from one provider must still open.
    if (!outgoing && !replay) CheckProviderQuota(state, e);
    return result;
}
void Mailbox::Commit(State& state, const Id& id, const Envelope& e, bool outgoing, std::uint64_t now_ms)
{
    // Do not highwater-reject incoming receipt sequences: authenticated usage,
    // READY and STOP can arrive over independent retrying encrypted channels.
    state.records.emplace(id, State::Record{e, outgoing});
    state.sequences.emplace(std::make_tuple(e.sender, e.kind, e.sequence), id);
    state.nonces.emplace(std::make_pair(e.sender, e.nonce), id);
    if (outgoing) state.local_sequence = std::max(state.local_sequence, e.sequence);
    state.last_now_ms = now_ms;
}
ApplyResult Mailbox::Store(const Envelope& envelope, bool outgoing, std::uint64_t now_ms)
{
    std::lock_guard lock(m_mutex); Check();
    Require(envelope.kind != Kind::ChannelHello, ErrorCode::InvalidArgument,
            "ephemeral channel proofs cannot enter durable business storage");
    const auto result = Validate(*m_state, envelope, outgoing, now_ms, false);
    if (result.duplicate) return result;
    Bytes payload; Put(payload, outgoing ? 1 : 0, 1); Put(payload, now_ms, 8);
    const auto wire = EncodeEnvelope(envelope); payload.insert(payload.end(), wire.begin(), wire.end());
    Append(payload);
    // The journal is ahead of memory if this fails. Only a reopen reads it again.
    try { Commit(*m_state, result.record_id, envelope, outgoing, now_ms); } catch (...) { m_fenced = true; throw; }
    return result;
}
RecordPage Mailbox::List(bool outgoing, std::size_t limit, const std::string& cursor) const
{
    std::lock_guard lock(m_mutex);
    Require(limit > 0 && limit <= 64, ErrorCode::InvalidArgument, "mailbox page limit must be in 1..64");
    const Id after = cursor.empty() ? Id{} : ParseId(cursor); RecordPage result;
    auto it = cursor.empty() ? m_state->records.begin() : m_state->records.upper_bound(after);
    for (; it != m_state->records.end(); ++it) {
        if (it->second.outgoing != outgoing) continue;
        if (result.records.size() == limit) { result.next_cursor = Hex(m_crypto->RecordId(result.records.back())); return result; }
        result.records.push_back(it->second.envelope);
    }
    result.complete = true; return result;
}
std::optional<Envelope> Mailbox::Get(const Id& id) const
{
    std::lock_guard lock(m_mutex); const auto it = m_state->records.find(id);
    return it == m_state->records.end() ? std::nullopt : std::optional<Envelope>(it->second.envelope);
}
bool Mailbox::AnswersOutgoing(const Envelope& envelope) const
{
    std::lock_guard lock(m_mutex);
    if (envelope.kind == Kind::HistoryPage) return true;
    if (envelope.kind == Kind::Quote) {
        const auto request = IdField(envelope.fields, "request_id", true);
        if (IsZero(request)) return false;
        const auto found = m_state->records.find(request);
        return found != m_state->records.end() && found->second.outgoing &&
               found->second.envelope.kind == Kind::QuoteRequest && found->second.envelope.recipient == envelope.sender;
    }
    if (envelope.kind != Kind::LeaseAck && envelope.kind != Kind::Ready && envelope.kind != Kind::Usage &&
        envelope.kind != Kind::Fault && envelope.kind != Kind::Stop && envelope.kind != Kind::Result) return false;
    const auto lease = IdField(envelope.fields, "lease_id");
    for (const auto& [ignored, record] : m_state->records) {
        (void)ignored;
        if (record.outgoing && record.envelope.kind == Kind::Reservation && record.envelope.recipient == envelope.sender &&
            IdField(record.envelope.fields, "lease_id") == lease) return true;
    }
    return false;
}
std::size_t Mailbox::ActiveLeases(const Id& peer, std::uint64_t now_ms) const
{
    std::lock_guard lock(m_mutex);
    std::map<Id, std::uint64_t> reserved;
    std::set<Id> acknowledged, ended;
    for (const auto& [ignored, record] : m_state->records) {
        (void)ignored;
        const auto& env = record.envelope;
        if (record.outgoing && env.kind == Kind::Reservation && env.recipient == peer) {
            const auto lease = IdField(env.fields, "lease_id");
            auto& exp = reserved[lease];
            exp = std::max(exp, env.expires_ms);
        } else if (!record.outgoing && env.sender == peer) {
            if (env.kind == Kind::Stop) {
                ended.insert(IdField(env.fields, "lease_id"));
            } else if (env.kind == Kind::LeaseAck || env.kind == Kind::Ready || env.kind == Kind::Usage) {
                acknowledged.insert(IdField(env.fields, "lease_id"));
            }
        }
    }
    std::size_t active{0};
    for (const auto& [lease, expires_ms] : reserved) {
        if (ended.contains(lease)) continue;
        if (acknowledged.contains(lease) || now_ms == 0 || expires_ms > now_ms) ++active;
    }
    return active;
}
std::uint64_t Mailbox::NextSequence() const
{
    std::lock_guard lock(m_mutex); Check();
    Require(m_state->local_sequence < UINT64_MAX, ErrorCode::ResourceExhausted, "local mailbox sequence exhausted");
    return m_state->local_sequence + 1;
}
void Mailbox::CheckProviderQuota(const State& state, const Envelope& envelope) const
{
    // ValidateHistory already limits pages to one per local history request.
    if (envelope.kind == Kind::HistoryPage) return;
    std::uint64_t limit{MAX_RECORDS_PER_PROVIDER};
    // Leases this identity reserved with the sender, with the quoted active time.
    std::map<Id, std::uint64_t> leases;
    for (const auto& [ignored, record] : state.records) {
        (void)ignored;
        const auto& sent = record.envelope;
        if (!record.outgoing || sent.recipient != envelope.sender) continue;
        if (sent.kind == Kind::QuoteRequest) ++limit;
        if (sent.kind != Kind::Reservation) continue;
        const auto quote = state.records.find(IdField(sent.fields, "quote_id"));
        if (quote == state.records.end() || quote->second.envelope.kind != Kind::Quote ||
            quote->second.envelope.sender != envelope.sender) continue;
        auto& active_ms = leases[IdField(sent.fields, "lease_id")];
        active_ms = std::max(active_ms, Number(quote->second.envelope.fields, "max_active_ms", MAX_ACTIVE_MS));
    }
    // Usage and the other records of a reserved lease are counted apart. All
    // remaining records from this provider share one count.
    const auto scope = [&leases](const Envelope& record) {
        const auto lease = record.fields.contains("lease_id") ? IdField(record.fields, "lease_id") : Id{};
        return leases.contains(lease) ? std::make_pair(lease, record.kind == Kind::Usage) : std::make_pair(Id{}, false);
    };
    const auto counted = scope(envelope);
    if (const auto lease = leases.find(counted.first); lease != leases.end()) {
        limit = LEASE_RECORD_MARGIN + (counted.second ? lease->second / METER_INTERVAL_MS : 0);
    }
    std::uint64_t held{0};
    for (const auto& [ignored, record] : state.records) {
        (void)ignored;
        const auto& prior = record.envelope;
        if (!record.outgoing && prior.sender == envelope.sender && prior.kind != Kind::HistoryPage && scope(prior) == counted) ++held;
    }
    Require(held < limit, ErrorCode::ResourceExhausted, "mailbox per-provider quota reached");
}
void Mailbox::ValidateHistory(const State& state, const Envelope& envelope, bool outgoing) const
{
    if (!outgoing && envelope.kind == Kind::Usage) {
        const auto lease = IdField(envelope.fields, "lease_id");
        const auto attempt = IdField(envelope.fields, "attempt_id");
        for (const auto& [ignored, record] : state.records) {
            (void)ignored;
            const auto& prior = record.envelope;
            if (!prior.fields.contains("lease_id") || !prior.fields.contains("attempt_id")) continue;
            if (IdField(prior.fields, "lease_id") != lease || IdField(prior.fields, "attempt_id") != attempt) continue;
            const Id bound_provider = record.outgoing ? prior.recipient : prior.sender;
            if (!IsZero(bound_provider)) {
                Require(envelope.sender == bound_provider, ErrorCode::Conflict, "history scope mixes providers");
            }
        }
        return;
    }
    if (envelope.kind == Kind::HistoryRequest) {
        Require(outgoing, ErrorCode::WrongRole, "history request is requester traffic");
        Require(IdField(envelope.fields, "requester_identity") == envelope.sender && envelope.sender == m_local_identity,
                ErrorCode::WrongRecipient, "history request requester scope is not this mailbox");
        return;
    }
    if (envelope.kind != Kind::HistoryPage) return;
    Require(!outgoing, ErrorCode::WrongRole, "history page is provider evidence");
    const auto& fields = envelope.fields;
    Require(IdField(fields, "requester_identity") == envelope.recipient && envelope.recipient == m_local_identity,
            ErrorCode::WrongRecipient, "history page requester scope is not this mailbox");
    const auto request_id = IdField(fields, "request_id");
    const auto request = state.records.find(request_id);
    Require(request != state.records.end() && request->second.outgoing && request->second.envelope.kind == Kind::HistoryRequest,
            ErrorCode::NotFound, "history request is not in this mailbox");
    const auto& asked = request->second.envelope;
    Require(asked.sender == envelope.recipient && asked.recipient == envelope.sender, ErrorCode::WrongRecipient,
            "history page principals do not match the request");
    for (const char* key : {"lease_id", "attempt_id", "requester_identity", "cursor"})
        Require(Field(fields, key) == Field(asked.fields, key), ErrorCode::Conflict, "history page scope or cursor differs from the request");
    const auto lease = IdField(fields, "lease_id");
    const auto attempt = IdField(fields, "attempt_id");
    const auto cursor = IdField(fields, "cursor", true);
    const auto limit = Number(asked.fields, "page_limit", MAX_HISTORY_PAGE_SIZE);
    const auto ids = ReceiptChain(fields);
    Require(ids.size() <= limit, ErrorCode::InvalidArgument, "history page exceeds the requested bound");
    const bool complete = Field(fields, "complete") == "true";
    Require(complete || ids.size() == static_cast<std::size_t>(limit), ErrorCode::Conflict, "a short history page must end the chain");
    Require(IdField(fields, "next_cursor") == ids.back(), ErrorCode::Conflict, "history next_cursor is not the last included receipt");
    std::set<Id> covered;
    for (const auto& [ignored, record] : state.records) {
        (void)ignored;
        if (record.envelope.kind != Kind::HistoryPage) continue;
        const auto& prior = record.envelope.fields;
        if (IdField(prior, "request_id") == request_id) throw Error(ErrorCode::Conflict, "history request already has an immutable page");
        if (IdField(prior, "lease_id") != lease || IdField(prior, "attempt_id") != attempt) continue;
        for (const auto& rid : ReceiptChain(prior)) covered.insert(rid);
    }
    const auto index = HistoryWalk::Collect(state, lease, attempt, m_local_identity, envelope.sender);
    const HistoryWalk::UsageView* previous = nullptr;
    HistoryWalk::UsageView anchor;
    if (!IsZero(cursor)) {
        const auto found = index.sequence_of.find(cursor);
        Require(found != index.sequence_of.end(), ErrorCode::NotFound, "history cursor is not retained usage for this lease");
        anchor = index.by_sequence.at(found->second);
        previous = &anchor;
    }
    for (const auto& id : ids) {
        const auto found = index.sequence_of.find(id);
        if (found == index.sequence_of.end()) {
            const auto any = state.records.find(id);
            if (any != state.records.end() && !any->second.outgoing && any->second.envelope.kind == Kind::Usage)
                throw Error(ErrorCode::Conflict, "history usage leaves the requested lease scope");
            throw Error(ErrorCode::NotFound, "missing intermediate usage receipt");
        }
        const auto& usage = index.by_sequence.at(found->second);
        Require(usage.sender == envelope.sender, ErrorCode::WrongRole, "history page signer is not the usage provider");
        HistoryWalk::Link(previous, usage);
        previous = &usage;
    }
    HistoryWalk::EnsureContiguous(index);
    if (complete && index.by_sequence.upper_bound(index.sequence_of.at(ids.back())) != index.by_sequence.end())
        throw Error(ErrorCode::Conflict, "history page omitted a retained receipt");
    for (const auto& id : ids) Require(!covered.contains(id), ErrorCode::MeterReplay, "history page overlaps reconciled usage");
}
ReceiptHistoryPage Mailbox::ReceiptHistory(const Id& lease_id, const Id& attempt_id, const Id& requester,
                                           const Id& cursor, std::size_t page_limit) const
{
    std::lock_guard lock(m_mutex);
    Check();
    Require(!IsZero(lease_id) && !IsZero(attempt_id), ErrorCode::InvalidArgument, "history scope requires lease and attempt");
    Require(requester == m_local_identity, ErrorCode::WrongRecipient, "history requester scope is not this mailbox");
    Require(page_limit >= 1 && page_limit <= MAX_HISTORY_PAGE_SIZE, ErrorCode::InvalidArgument, "history page limit must be in 1..8");
    const auto index = HistoryWalk::Collect(*m_state, lease_id, attempt_id, requester);
    HistoryWalk::EnsureContiguous(index);
    return HistoryWalk::Page(index, cursor, page_limit);
}
} // namespace computenet
