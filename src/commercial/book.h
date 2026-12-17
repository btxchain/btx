// Copyright (c) 2026 The BTX developers. MIT software license.
#ifndef BITCOIN_COMMERCIAL_BOOK_H
#define BITCOIN_COMMERCIAL_BOOK_H

#include <shared_p2p/core.h>

#include <array>
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace btx::commercial {

using Id = std::array<std::uint8_t, 32>;

enum class Outcome : std::uint8_t { Completed = 1, Faulted = 2, Cancelled = 3 };

struct Reputation {
    std::uint32_t completed{0};
    std::uint32_t faulted{0};
    std::uint32_t cancelled{0};
};

struct Statement {
    Id signer{};
    Id subject{};
    btx::p2p::Service service{btx::p2p::Service::ComputeNet};
    std::uint32_t completed{0};
    std::uint32_t faulted{0};
    std::uint32_t cancelled{0};
    std::uint64_t observed_through_ms{0};
};

// Process-local professional book. An empty allowlist admits every already
// authenticated identity. Counters come only from Observe. A stored statement
// is evidence and never adds to those counters. Restart clears this book.
class Book {
public:
    static Book& Instance();
    void SetAllowlist(btx::p2p::Service service, std::vector<Id> identities);
    std::vector<Id> Allowlist(btx::p2p::Service service) const;
    bool Admits(btx::p2p::Service service, const Id& identity) const;
    void Observe(btx::p2p::Service service, const Id& identity, Outcome outcome);
    // Counts a lease outcome once for this process. A later call with the same
    // lease id, including a journal replay after restart inside one process, does not add again.
    bool NoteLease(btx::p2p::Service service, const Id& lease, const Id& identity, Outcome outcome);
    Reputation Get(btx::p2p::Service service, const Id& identity) const;
    void RememberStatement(const Statement& statement);
    std::optional<Statement> LatestStatement(btx::p2p::Service service, const Id& subject) const;
private:
    Book() = default;
    mutable std::mutex mutex_;
    struct State;
    State* state_{nullptr};
    State& Mutable();
};

Id ParseId(std::string_view hex);
std::string Hex(const Id& id);
bool Zero(const Id& id) noexcept;

} // namespace btx::commercial

#endif
