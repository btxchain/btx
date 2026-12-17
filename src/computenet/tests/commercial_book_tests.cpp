// Copyright (c) 2026 The BTX developers. MIT software license.
#include <commercial/book.h>

#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <string>

namespace {
void Check(bool value, const char* text)
{
    if (!value) throw std::runtime_error(text);
}
btx::commercial::Id IdFrom(unsigned char tag)
{
    btx::commercial::Id id{};
    id[31] = tag;
    return id;
}
bool NonBtxListed(const btx::commercial::Id& op)
{
    auto& book = btx::commercial::Book::Instance();
    const auto list = book.Allowlist(btx::p2p::Service::SwapNet);
    const bool listed = std::find(list.begin(), list.end(), op) != list.end();
    return !btx::commercial::Zero(op) && listed && book.Admits(btx::p2p::Service::SwapNet, op);
}
void AllowlistAndReputation()
{
    auto& book = btx::commercial::Book::Instance();
    const auto listed = IdFrom(1);
    const auto stranger = IdFrom(2);
    book.SetAllowlist(btx::p2p::Service::ComputeNet, {});
    book.SetAllowlist(btx::p2p::Service::SwapNet, {});
    book.SetAllowlist(btx::p2p::Service::ModelNet, {});
    Check(book.Admits(btx::p2p::Service::ComputeNet, stranger), "an empty allowlist admits a stranger");
    Check(!NonBtxListed(listed), "a non-BTX unit is refused while the SwapNet allowlist is empty");
    book.SetAllowlist(btx::p2p::Service::ComputeNet, {listed});
    Check(book.Admits(btx::p2p::Service::ComputeNet, listed), "the listed identity is admitted");
    Check(!book.Admits(btx::p2p::Service::ComputeNet, stranger), "a stranger is outside a non-empty allowlist");
    book.SetAllowlist(btx::p2p::Service::SwapNet, {listed});
    Check(NonBtxListed(listed), "a non-BTX unit is admitted for the listed SwapNet operator");
    Check(!NonBtxListed(stranger), "a non-BTX unit stays refused for an unlisted operator");
    const auto lease = IdFrom(9);
    Check(book.NoteLease(btx::p2p::Service::ComputeNet, lease, listed, btx::commercial::Outcome::Completed), "the first lease outcome counts");
    Check(!book.NoteLease(btx::p2p::Service::ComputeNet, lease, listed, btx::commercial::Outcome::Completed), "replaying that lease does not count again");
    btx::commercial::Statement statement;
    statement.signer = stranger;
    statement.subject = listed;
    statement.service = btx::p2p::Service::ComputeNet;
    statement.completed = 9;
    statement.faulted = 4;
    statement.cancelled = 3;
    book.RememberStatement(statement);
    const auto local = book.Get(btx::p2p::Service::ComputeNet, listed);
    const auto stored = book.LatestStatement(btx::p2p::Service::ComputeNet, listed);
    Check(local.completed == 1 && local.faulted == 0 && local.cancelled == 0, "local counters come only from Observe");
    Check(stored && stored->completed == 9 && stored->faulted == 4, "a statement stays separate evidence");
    book.SetAllowlist(btx::p2p::Service::ComputeNet, {});
    book.SetAllowlist(btx::p2p::Service::SwapNet, {});
    Check(book.Admits(btx::p2p::Service::ComputeNet, stranger), "clearing the allowlist opens the service again");
    bool duplicate = false;
    try { book.SetAllowlist(btx::p2p::Service::ModelNet, {listed, listed}); }
    catch (const std::invalid_argument&) { duplicate = true; }
    Check(duplicate, "a duplicate identity is refused");
}
} // namespace
int main()
{
    try {
        AllowlistAndReputation();
        std::cout << "PASS commercial_allowlist_and_reputation\n";
        std::cout << "{\"suite\":\"computenet_commercial_book\",\"passed\":1,\"failed\":0,\"automatic_spend_atoms\":\"0\"}\n";
        return 0;
    } catch (const std::exception& error) {
        std::cout << "FAIL commercial_allowlist_and_reputation: " << error.what() << '\n';
        return 1;
    }
}
