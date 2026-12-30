// Copyright (c) 2026 The BTX developers. MIT software license.
#include <commercial/book.h>

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>
#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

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
    btx::commercial::Statement outsider;
    outsider.signer = listed;
    outsider.subject = stranger;
    outsider.service = btx::p2p::Service::ComputeNet;
    outsider.completed = 40;
    outsider.faulted = 7;
    outsider.cancelled = 2;
    book.RememberStatement(outsider);
    const auto outsider_local = book.Get(btx::p2p::Service::ComputeNet, stranger);
    const auto outsider_stored = book.LatestStatement(btx::p2p::Service::ComputeNet, stranger);
    Check(outsider_local.completed == 0 && outsider_local.faulted == 0 && outsider_local.cancelled == 0, "a reputation statement does not change Observe counters");
    Check(outsider_stored && outsider_stored->completed == 40 && outsider_stored->faulted == 7 && outsider_stored->cancelled == 2, "a reputation statement is stored evidence");
    Check(book.Admits(btx::p2p::Service::ComputeNet, listed) && !book.Admits(btx::p2p::Service::ComputeNet, stranger), "a reputation statement does not change admission");
    book.SetAllowlist(btx::p2p::Service::ComputeNet, {});
    book.SetAllowlist(btx::p2p::Service::SwapNet, {});
    Check(book.Admits(btx::p2p::Service::ComputeNet, stranger), "clearing the allowlist opens the service again");
    bool duplicate = false;
    try { book.SetAllowlist(btx::p2p::Service::ModelNet, {listed, listed}); }
    catch (const std::invalid_argument&) { duplicate = true; }
    Check(duplicate, "a duplicate identity is refused");
}
void StatementOrder()
{
    auto& book = btx::commercial::Book::Instance();
    const auto service = btx::p2p::Service::ComputeNet;
    const auto evidence = [&](unsigned char signer, std::uint32_t completed, std::uint64_t observed) {
        btx::commercial::Statement statement;
        statement.signer = IdFrom(signer);
        statement.subject = IdFrom(40);
        statement.service = service;
        statement.completed = completed;
        statement.observed_through_ms = observed;
        return statement;
    };
    const auto completed = [&] { return book.LatestStatement(service, IdFrom(40))->completed; };
    const auto line = [&](const btx::commercial::Statement& s) {
        return "evidence computenet " + btx::commercial::Hex(s.subject) + " " + std::to_string(s.completed) + " 0 0 " +
               std::to_string(s.observed_through_ms) + " " + btx::commercial::Hex(s.signer) + "\n";
    };
    Check(book.RememberStatement(evidence(41, 100, 2000)), "the first statement is stored");
    Check(!book.RememberStatement(evidence(41, 5, 1000)) && completed() == 100, "an older statement does not replace a newer one of the same signer");
    book.Import("btx-commercial-1\n" + line(evidence(41, 5, 1000)));
    Check(completed() == 100, "an older imported evidence line does not replace a newer statement");
    book.Import("btx-commercial-1\n" + line(evidence(41, 120, 3000)));
    Check(completed() == 120, "a newer imported evidence line replaces the statement");
    Check(book.RememberStatement(evidence(41, 121, 3000)) && completed() == 121, "a statement observed at the same time replaces");
    Check(book.RememberStatement(evidence(42, 7, 1000)) && completed() == 7, "another signer's statement is stored as before");
}
std::string ReadFile(const std::filesystem::path& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("commercial book file is missing");
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}
std::filesystem::path PrivateDirectory()
{
#ifndef _WIN32
    // The book refuses a symlink anywhere in its path, and /tmp is one on macOS.
    const auto base = std::filesystem::canonical(std::filesystem::temp_directory_path());
    const std::string pattern = (base / "btx-commercial-book-XXXXXX").string();
    std::vector<char> buf(pattern.begin(), pattern.end());
    buf.push_back('\0');
    char* made = ::mkdtemp(buf.data());
    if (!made) throw std::runtime_error("mkdtemp failed");
    return made;
#else
    throw std::runtime_error("commercial book persistence test requires POSIX");
#endif
}
struct TempTree {
    std::filesystem::path path;
    explicit TempTree(std::filesystem::path made) : path(std::move(made)) {}
    ~TempTree()
    {
        std::error_code ec;
        std::filesystem::remove_all(path, ec);
    }
};
void Persistence()
{
    TempTree tree(PrivateDirectory());
#ifndef _WIN32
    struct stat dir_st{};
    Check(::lstat(tree.path.c_str(), &dir_st) == 0 && S_ISDIR(dir_st.st_mode) && (dir_st.st_mode & 0777) == 0700,
          "persistence directory is mode 0700");
#endif
    const auto file = tree.path / "commercial.book";
    auto& book = btx::commercial::Book::Instance();
    const auto op = IdFrom(7);
    const auto account = IdFrom(8);
    const auto before = book.Get(btx::p2p::Service::SwapNet, op);
    Check(before.completed == 0 && before.faulted == 0 && before.cancelled == 0, "reputation starts at 0");
    book.SetStorage(file);
    book.SetAllowlist(btx::p2p::Service::SwapNet, {op});
    book.BindOperator("desk.one", op);
    btx::commercial::Price price;
    price.unit_code = "USD";
    price.unit_account = account;
    price.swapnet_operator = op;
    price.operator_name = "desk.one";
    price.price_per_hour = 1500;
    price.native_price_atoms_per_hour = 250000;
    book.SetPrice(price);
#ifndef _WIN32
    struct stat file_st{};
    Check(::lstat(file.c_str(), &file_st) == 0 && S_ISREG(file_st.st_mode) && (file_st.st_mode & 0777) == 0600,
          "commercial book file is mode 0600");
#endif
    const auto stored = ReadFile(file);
    const std::string header = "btx-commercial-1\n";
    Check(stored.compare(0, header.size(), header) == 0, "commercial book starts with btx-commercial-1");
    Check(stored.find("allow swapnet " + btx::commercial::Hex(op)) != std::string::npos, "allow line stored");
    Check(stored.find("bind desk.one " + btx::commercial::Hex(op)) != std::string::npos, "bind line stored");
    Check(stored.find("price USD " + btx::commercial::Hex(account) + " " + btx::commercial::Hex(op) + " desk.one 1500 250000") != std::string::npos,
          "price line stored");
    Check(stored.find("reputation") == std::string::npos && stored.find("statement") == std::string::npos, "reputation is not stored");
    book.SetStorage(file);
    Check(ReadFile(file) == stored, "reloading does not rewrite the book");
    const auto list = book.Allowlist(btx::p2p::Service::SwapNet);
    Check(list.size() == 1 && list[0] == op, "swapnet allowlist reloaded");
    const auto bound = book.BoundOperator("desk.one");
    Check(bound.has_value() && *bound == op, "operator binding reloaded");
    const auto loaded = book.GetPrice();
    Check(loaded.set && loaded.unit_code == "USD" && loaded.unit_account == account && loaded.swapnet_operator == op, "price identity reloaded");
    Check(loaded.operator_name == "desk.one" && loaded.price_per_hour == 1500 && loaded.native_price_atoms_per_hour == 250000, "price amounts reloaded");
    const auto after = book.Get(btx::p2p::Service::SwapNet, op);
    Check(after.completed == 0 && after.faulted == 0 && after.cancelled == 0, "reputation stays 0 across reload");
    const auto prior = book.Get(btx::p2p::Service::ComputeNet, IdFrom(1));
    Check(prior.completed == 1 && prior.faulted == 0 && prior.cancelled == 0, "reload leaves in-memory reputation untouched");
    const auto evidence = book.LatestStatement(btx::p2p::Service::ComputeNet, IdFrom(1));
    Check(evidence && evidence->completed == 9 && evidence->faulted == 4, "reload leaves statement evidence untouched");
    Check(book.Admits(btx::p2p::Service::SwapNet, op), "reloaded swapnet identity is admitted");
    Check(!book.Admits(btx::p2p::Service::SwapNet, IdFrom(2)), "reloaded swapnet allowlist still rejects a stranger");
    Check(book.AdmitsName(btx::p2p::Service::SwapNet, "desk.one"), "bound name is admitted");
    Check(!book.AdmitsName(btx::p2p::Service::SwapNet, "missing"), "unbound name is refused when the allowlist is set");
    Check(book.AdmitsName(btx::p2p::Service::ComputeNet, "missing"), "an empty allowlist admits an unbound name");
    book.Observe(btx::p2p::Service::ComputeNet, IdFrom(4), btx::commercial::Outcome::Completed);
    Check(!book.NoteLease(btx::p2p::Service::ComputeNet, IdFrom(9), IdFrom(1), btx::commercial::Outcome::Completed), "noted lease survives reload");
    btx::commercial::Statement statement;
    statement.signer = IdFrom(2);
    statement.subject = IdFrom(1);
    statement.service = btx::p2p::Service::ComputeNet;
    statement.completed = 9;
    statement.faulted = 4;
    statement.cancelled = 3;
    book.RememberStatement(statement);
    Check(ReadFile(file) == stored, "Observe, NoteLease, and RememberStatement do not rewrite storage");
    const auto subject = IdFrom(7);
    book.SetAllowlist(btx::p2p::Service::ModelNet, {subject});
    book.Observe(btx::p2p::Service::ModelNet, subject, btx::commercial::Outcome::Completed);
    btx::commercial::Statement foreign;
    foreign.signer = IdFrom(8);
    foreign.subject = subject;
    foreign.service = btx::p2p::Service::ModelNet;
    foreign.completed = 9;
    book.RememberStatement(foreign);
    const auto exported = book.Export();
    book.SetAllowlist(btx::p2p::Service::ModelNet, {IdFrom(8)});
    book.Import(exported);
    const auto adopted = book.Allowlist(btx::p2p::Service::ModelNet);
    const auto local = book.Get(btx::p2p::Service::ModelNet, subject);
    const auto stored_statement = book.LatestStatement(btx::p2p::Service::ModelNet, subject);
    Check(adopted.size() == 1 && adopted[0] == subject, "import adopts the other operator allowlist");
    Check(local.completed == 1 && local.faulted == 0 && local.cancelled == 0, "imported evidence does not add to the local counter");
    Check(stored_statement && stored_statement->completed == 9, "imported evidence stays a statement");
    const auto evidence_subject = IdFrom(3);
    auto with_evidence = exported;
    with_evidence += "evidence modelnet " + btx::commercial::Hex(evidence_subject) + " 40 7 2 1000 " + btx::commercial::Hex(IdFrom(8)) + "\n";
    book.Import(with_evidence);
    const auto imported_local = book.Get(btx::p2p::Service::ModelNet, evidence_subject);
    const auto imported_statement = book.LatestStatement(btx::p2p::Service::ModelNet, evidence_subject);
    const auto subject_after = book.Get(btx::p2p::Service::ModelNet, subject);
    Check(imported_local.completed == 0 && imported_local.faulted == 0 && imported_local.cancelled == 0, "importing a reputation statement does not change Observe counters");
    Check(imported_statement && imported_statement->completed == 40 && imported_statement->faulted == 7 && imported_statement->cancelled == 2, "import stores reputation evidence");
    Check(!book.Admits(btx::p2p::Service::ModelNet, evidence_subject) && book.Admits(btx::p2p::Service::ModelNet, subject), "imported reputation evidence does not change admission");
    Check(subject_after.completed == 1 && subject_after.faulted == 0 && subject_after.cancelled == 0, "import leaves the observed counter unchanged");
    const auto still = book.Get(btx::p2p::Service::SwapNet, op);
    Check(still.completed == 0 && still.faulted == 0 && still.cancelled == 0, "reputation stays 0 across reload");

    // Removing the SwapNet operator required by an active non-BTX price must be
    // refused before mutating state or writing an unloadable commercial/book.txt.
    bool cleared_while_priced = false;
    try { book.SetAllowlist(btx::p2p::Service::SwapNet, {}); }
    catch (const std::invalid_argument&) { cleared_while_priced = true; }
    Check(cleared_while_priced, "clearing SwapNet allowlist while non-BTX price is active must be refused");

    bool replaced_without_op = false;
    try { book.SetAllowlist(btx::p2p::Service::SwapNet, {IdFrom(19)}); }
    catch (const std::invalid_argument&) { replaced_without_op = true; }
    Check(replaced_without_op, "removing active non-BTX SwapNet operator from allowlist must be refused");

    const auto kept = book.Allowlist(btx::p2p::Service::SwapNet);
    Check(std::find(kept.begin(), kept.end(), op) != kept.end(), "refused allowlist change preserves active SwapNet operator");
    // Persisted file must remain loadable on restart and keep configured allowlists closed.
    book.SetStorage(file);
    Check(!book.Admits(btx::p2p::Service::ModelNet, IdFrom(99)) && !book.Admits(btx::p2p::Service::SwapNet, IdFrom(99)),
          "reloaded book keeps allowlist enforcement closed");

    btx::commercial::Price zero_account = price;
    zero_account.unit_account = {};
    bool rejected_zero = false;
    try { book.SetPrice(zero_account); }
    catch (const std::invalid_argument&) { rejected_zero = true; }
    Check(rejected_zero, "all-zero unit_account_id is rejected");
    btx::commercial::Price zero_btx;
    zero_btx.unit_code = "BTX";
    zero_btx.unit_account = {};
    zero_btx.operator_name = "LOCAL";
    zero_btx.price_per_hour = 250000;
    zero_btx.native_price_atoms_per_hour = 250000;
    bool rejected_btx_zero = false;
    try { book.SetPrice(zero_btx); }
    catch (const std::invalid_argument&) { rejected_btx_zero = true; }
    Check(rejected_btx_zero, "all-zero unit account is rejected for a native BTX unit");
    const auto unchanged = book.GetPrice();
    Check(unchanged.unit_code == "USD" && unchanged.unit_account == account, "rejected zero account does not replace the stored price");
    btx::commercial::Price btx_price = zero_btx;
    btx_price.unit_account = IdFrom(11);
    book.SetPrice(btx_price);
    const auto native = book.GetPrice();
    Check(native.set && native.unit_code == "BTX" && native.unit_account == IdFrom(11) && native.price_per_hour == 250000,
          "nonzero BTX unit account is accepted");

    constexpr std::uint64_t kMaxAtoms = 21000000ULL * 100000000ULL;
    btx::commercial::Price over_price = btx_price;
    over_price.price_per_hour = kMaxAtoms + 1;
    over_price.native_price_atoms_per_hour = kMaxAtoms + 1;
    bool rejected_over = false;
    try { book.SetPrice(over_price); }
    catch (const std::invalid_argument&) { rejected_over = true; }
    Check(rejected_over, "price exceeding kMaxAtoms is rejected by SetPrice");

    btx::commercial::Price over_native = price;
    over_native.native_price_atoms_per_hour = kMaxAtoms + 1;
    bool rejected_over_native = false;
    try { book.SetPrice(over_native); }
    catch (const std::invalid_argument&) { rejected_over_native = true; }
    Check(rejected_over_native, "native_price_atoms_per_hour exceeding kMaxAtoms is rejected by SetPrice");

    // Tampered on-disk book files with zero unit_account or >kMaxAtoms must fail closed on import/load.
    const std::string zero_disk =
        "btx-commercial-1\nprice BTX " + btx::commercial::Hex(btx::commercial::Id{}) + " " +
        btx::commercial::Hex(btx::commercial::Id{}) + " LOCAL 250000 250000\n";
    bool rejected_zero_import = false;
    try { book.Import(zero_disk); }
    catch (const std::exception&) { rejected_zero_import = true; }
    Check(rejected_zero_import, "all-zero unit_account_id in imported book is rejected");

    const std::string over_disk =
        "btx-commercial-1\nprice BTX " + btx::commercial::Hex(IdFrom(11)) + " " +
        btx::commercial::Hex(btx::commercial::Id{}) + " LOCAL " + std::to_string(kMaxAtoms + 1) +
        " " + std::to_string(kMaxAtoms + 1) + "\n";
    bool rejected_over_import = false;
    try { book.Import(over_disk); }
    catch (const std::exception&) { rejected_over_import = true; }
    Check(rejected_over_import, "price exceeding kMaxAtoms in imported book is rejected");

    {
        std::ofstream out(file, std::ios::binary | std::ios::trunc);
        Check(static_cast<bool>(out), "tampered commercial book is writable");
        out << zero_disk;
        Check(static_cast<bool>(out), "tampered commercial book write succeeded");
    }
    bool rejected_zero_load = false;
    try { book.SetStorage(file); }
    catch (const std::exception&) { rejected_zero_load = true; }
    Check(rejected_zero_load, "all-zero unit_account_id on disk is rejected by SetStorage");
    Check(!book.Admits(btx::p2p::Service::SwapNet, op), "failed storage load refuses a previously listed identity");
    Check(!book.Admits(btx::p2p::Service::ComputeNet, IdFrom(99)), "failed storage load refuses a stranger");
    Check(!book.AdmitsName(btx::p2p::Service::ComputeNet, "missing"), "failed storage load refuses an unbound name");
    Check(!book.StorageAvailable(), "failed storage load is reported");

    // No change may succeed in memory only while the file cannot be used.
    const auto refused = [](const auto& change) {
        try { change(); }
        catch (const std::runtime_error&) { return true; }
        return false;
    };
    const auto list_before = book.Allowlist(btx::p2p::Service::ComputeNet);
    Check(refused([&] { book.SetAllowlist(btx::p2p::Service::ComputeNet, {IdFrom(77)}); }), "allowlist change is refused while storage is unavailable");
    Check(book.Allowlist(btx::p2p::Service::ComputeNet) == list_before, "a refused allowlist change leaves the list alone");
    Check(refused([&] { book.BindOperator("late", IdFrom(77)); }), "binding is refused while storage is unavailable");
    Check(!book.BoundOperator("late"), "a refused binding is not kept");
    btx::commercial::Price late;
    late.unit_account = IdFrom(77);
    Check(refused([&] { book.SetPrice(late); }), "price change is refused while storage is unavailable");
    Check(refused([&] { book.Import("btx-commercial-1\n"); }), "import is refused while storage is unavailable");
    Check(refused([&] { (void)book.Export(); }), "export is refused while storage is unavailable");
    Check(ReadFile(file) == zero_disk, "the unusable file is left for the operator");

    // A repaired file opens the book again.
    {
        std::ofstream out(file, std::ios::binary | std::ios::trunc);
        out << "btx-commercial-1\n";
    }
    book.SetStorage(file);
    Check(book.StorageAvailable() && book.Admits(btx::p2p::Service::ComputeNet, IdFrom(99)), "a repaired book is used again");
}
} // namespace
int main()
{
    try {
        AllowlistAndReputation();
        std::cout << "PASS commercial_allowlist_and_reputation\n";
        StatementOrder();
        std::cout << "PASS commercial_statement_order\n";
        Persistence();
        std::cout << "PASS commercial_book_persistence\n";
        std::cout << "{\"suite\":\"computenet_commercial_book\",\"passed\":3,\"failed\":0,\"automatic_spend_atoms\":\"0\"}\n";
        return 0;
    } catch (const std::exception& error) {
        std::cout << "FAIL commercial_allowlist_and_reputation: " << error.what() << '\n';
        return 1;
    }
}
