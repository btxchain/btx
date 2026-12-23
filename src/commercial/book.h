// Copyright (c) 2026 The BTX developers. MIT software license.
#ifndef BITCOIN_COMMERCIAL_BOOK_H
#define BITCOIN_COMMERCIAL_BOOK_H

#include <shared_p2p/core.h>

#include <array>
#include <cstdint>
#include <filesystem>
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

// Professional book. An empty allowlist admits every already authenticated
// identity. Counters come only from Observe and NoteLease. A stored statement
// is evidence and is never added to those counters. Allowlists, operator-name
// bindings, and the commercial price persist when SetStorage is set. Reputation
// counters do not persist; ComputeNet rebuilds them from its journal.
struct Price {
    std::string unit_code{"BTX"};
    Id unit_account{};
    Id swapnet_operator{};
    std::string operator_name{"LOCAL"};
    std::uint64_t price_per_hour{0};
    std::uint64_t native_price_atoms_per_hour{0};
    bool set{false};
};

class Book {
public:
    static Book& Instance();
    // Load allowlists, bindings, and price from this file. Missing file starts
    // empty. Later mutations replace the file. Unsafe paths throw std::runtime_error.
    void SetStorage(const std::filesystem::path& file);
    // For a process that reads the book of another one, such as btx-modeld: load
    // the file when it changed since the last call and never write it. A missing
    // file is an empty book. A file that cannot be used admits nobody.
    void Follow(const std::filesystem::path& file) noexcept;
    // False after a failed SetStorage. The book then admits nobody, and
    // changes and Export throw std::runtime_error until SetStorage succeeds.
    bool StorageAvailable() const;
    void SetAllowlist(btx::p2p::Service service, std::vector<Id> identities);
    std::vector<Id> Allowlist(btx::p2p::Service service) const;
    bool Admits(btx::p2p::Service service, const Id& identity) const;
    // name matches [A-Za-z0-9_.:-]{1,128}. A non-empty allowlist admits that
    // name only when it is bound to a listed identity.
    void BindOperator(const std::string& name, const Id& identity);
    std::optional<Id> BoundOperator(const std::string& name) const;
    bool AdmitsName(btx::p2p::Service service, const std::string& name) const;
    // Non-BTX requires a nonzero swapnet_operator that is already allowlisted
    // for SwapNet, and price_per_hour may differ from the native atom price.
    // BTX requires price_per_hour == native_price_atoms_per_hour.
    void SetPrice(const Price& price);
    Price GetPrice() const;
    // The text is the on-disk book plus evidence lines. Import replaces the
    // allowlists, bindings, and price. Evidence becomes statements and does
    // not change Observe counters.
    std::string Export() const;
    void Import(std::string_view text);
    void Observe(btx::p2p::Service service, const Id& identity, Outcome outcome);
    // Counts a lease outcome once for this process. A later call with the same
    // lease id, including a journal replay after restart inside one process, does not add again.
    bool NoteLease(btx::p2p::Service service, const Id& lease, const Id& identity, Outcome outcome);
    Reputation Get(btx::p2p::Service service, const Id& identity) const;
    // Stores one statement per subject and service. An older statement of the
    // same signer never replaces its newer one; returns false in that case.
    bool RememberStatement(const Statement& statement);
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
