// Copyright (c) 2026 The BTX developers. MIT software license.
#include <commercial/book.h>

#include <cstdint>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace {

constexpr std::size_t kMaxAllowlist = 256;

void Bump(std::uint32_t& counter)
{
    if (counter < UINT32_MAX) ++counter;
}

int LowerHex(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    throw std::invalid_argument("identity requires exactly 64 lowercase hex characters");
}

} // namespace

namespace btx::commercial {

struct Book::State {
    struct Subject {
        btx::p2p::Service service{};
        Id id{};
        friend bool operator<(const Subject& a, const Subject& b)
        {
            const auto left = static_cast<unsigned char>(a.service);
            const auto right = static_cast<unsigned char>(b.service);
            if (left != right) return left < right;
            return a.id < b.id;
        }
    };
    struct ServiceLess {
        bool operator()(btx::p2p::Service a, btx::p2p::Service b) const noexcept
        {
            return static_cast<unsigned char>(a) < static_cast<unsigned char>(b);
        }
    };

    std::map<btx::p2p::Service, std::vector<Id>, ServiceLess> allowlists;
    std::map<Subject, Reputation> reputation;
    std::map<Subject, Statement> statements;
    std::map<Subject, bool> noted_leases;
};

Book& Book::Instance()
{
    static Book instance;
    return instance;
}

Book::State& Book::Mutable()
{
    static State storage;
    if (state_ == nullptr) state_ = &storage;
    return *state_;
}

void Book::SetAllowlist(btx::p2p::Service service, std::vector<Id> identities)
{
    if (identities.size() > kMaxAllowlist) {
        throw std::invalid_argument("allowlist exceeds 256 identities");
    }
    for (std::size_t i = 0; i < identities.size(); ++i) {
        for (std::size_t j = 0; j < i; ++j) {
            if (identities[i] == identities[j]) {
                throw std::invalid_argument("duplicate allowlist identity");
            }
        }
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto& lists = Mutable().allowlists;
    if (identities.empty()) {
        lists.erase(service);
        return;
    }
    lists.insert_or_assign(service, std::move(identities));
}

std::vector<Id> Book::Allowlist(btx::p2p::Service service) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ == nullptr) return {};
    const auto found = state_->allowlists.find(service);
    if (found == state_->allowlists.end()) return {};
    return found->second;
}

bool Book::Admits(btx::p2p::Service service, const Id& identity) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ == nullptr) return true;
    const auto found = state_->allowlists.find(service);
    if (found == state_->allowlists.end() || found->second.empty()) return true;
    for (const Id& id : found->second) {
        if (id == identity) return true;
    }
    return false;
}

void Book::Observe(btx::p2p::Service service, const Id& identity, Outcome outcome)
{
    if (outcome != Outcome::Completed && outcome != Outcome::Faulted && outcome != Outcome::Cancelled) {
        throw std::invalid_argument("unknown outcome");
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto& rep = Mutable().reputation[State::Subject{service, identity}];
    if (outcome == Outcome::Completed) Bump(rep.completed);
    else if (outcome == Outcome::Faulted) Bump(rep.faulted);
    else Bump(rep.cancelled);
}

bool Book::NoteLease(btx::p2p::Service service, const Id& lease, const Id& identity, Outcome outcome)
{
    if (outcome != Outcome::Completed && outcome != Outcome::Faulted && outcome != Outcome::Cancelled) {
        throw std::invalid_argument("unknown outcome");
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto& noted = Mutable().noted_leases;
    if (!noted.emplace(State::Subject{service, lease}, true).second) return false;
    auto& rep = Mutable().reputation[State::Subject{service, identity}];
    if (outcome == Outcome::Completed) Bump(rep.completed);
    else if (outcome == Outcome::Faulted) Bump(rep.faulted);
    else Bump(rep.cancelled);
    return true;
}

Reputation Book::Get(btx::p2p::Service service, const Id& identity) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ == nullptr) return {};
    const auto found = state_->reputation.find(State::Subject{service, identity});
    if (found == state_->reputation.end()) return {};
    return found->second;
}

void Book::RememberStatement(const Statement& statement)
{
    std::lock_guard<std::mutex> lock(mutex_);
    Mutable().statements[State::Subject{statement.service, statement.subject}] = statement;
}

std::optional<Statement> Book::LatestStatement(btx::p2p::Service service, const Id& subject) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ == nullptr) return std::nullopt;
    const auto found = state_->statements.find(State::Subject{service, subject});
    if (found == state_->statements.end()) return std::nullopt;
    return found->second;
}

Id ParseId(std::string_view hex)
{
    if (hex.size() != 64) {
        throw std::invalid_argument("identity requires exactly 64 lowercase hex characters");
    }
    Id out{};
    for (std::size_t i = 0; i < out.size(); ++i) {
        const int hi = LowerHex(hex[i * 2]);
        const int lo = LowerHex(hex[i * 2 + 1]);
        out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return out;
}

std::string Hex(const Id& id)
{
    static constexpr char digits[] = "0123456789abcdef";
    std::string out(id.size() * 2, '0');
    for (std::size_t i = 0; i < id.size(); ++i) {
        out[i * 2] = digits[id[i] >> 4];
        out[i * 2 + 1] = digits[id[i] & 0x0f];
    }
    return out;
}

bool Zero(const Id& id) noexcept
{
    return id == Id{};
}

} // namespace btx::commercial
