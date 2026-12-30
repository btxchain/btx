// Copyright (c) 2026 The BTX developers. MIT software license.
#include <commercial/book.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace {

constexpr std::size_t kMaxAllowlist = 256;
constexpr std::size_t kMaxBookBytes = 8 * 1024 * 1024;
constexpr std::uint64_t kMaxAtoms = 21000000ULL * 100000000ULL;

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
    std::map<std::string, Id> bindings;
    Price price;
    std::filesystem::path storage;
    bool storage_unavailable{false};
    std::string followed; // version of the file that Follow loaded last
    std::map<Subject, Reputation> reputation;
    std::map<Subject, Statement> statements;
    std::map<Subject, bool> noted_leases;

    bool Remember(const Statement& statement)
    {
        const auto [it, inserted] = statements.try_emplace(Subject{statement.service, statement.subject}, statement);
        if (inserted) return true;
        if (it->second.signer == statement.signer && it->second.observed_through_ms > statement.observed_through_ms) return false;
        it->second = statement;
        return true;
    }
};

namespace {

bool IsSymlink(const std::filesystem::path& path)
{
    std::error_code ec;
    if (std::filesystem::is_symlink(path, ec)) return true;
    const auto status = std::filesystem::symlink_status(path, ec);
    if (status.type() == std::filesystem::file_type::symlink) return true;
    if (status.type() == std::filesystem::file_type::not_found) return false;
    if (status.type() == std::filesystem::file_type::none) throw std::runtime_error("commercial book path is unsafe");
    return false;
}

void RefuseUnsafeBookPath(const std::filesystem::path& file)
{
    if (file.empty()) throw std::runtime_error("commercial book path is empty");
    const auto leaf = file.filename();
    if (leaf.empty() || leaf == "." || leaf == "..") throw std::runtime_error("commercial book path is unsafe");
    std::filesystem::path cur = file;
    while (!cur.empty() && cur != cur.root_path()) {
        if (IsSymlink(cur)) throw std::runtime_error("commercial book path is a symlink");
        const auto parent = cur.parent_path();
        if (parent.empty() || parent == parent.root_path() || parent == cur) break;
        cur = parent;
    }
}

void EnsureBookParent(const std::filesystem::path& file)
{
    const auto parent = file.parent_path();
    if (parent.empty() || parent == parent.root_path()) return;
    std::filesystem::path built;
    for (const auto& part : parent) {
        built /= part;
        if (built == built.root_path()) continue;
        if (IsSymlink(built)) throw std::runtime_error("commercial book ancestor is a symlink");
        std::error_code ec;
        if (std::filesystem::is_directory(built, ec) && !ec) continue;
        if (std::filesystem::exists(built, ec) && !ec) throw std::runtime_error("commercial book parent is not a directory");
#ifndef _WIN32
        if (::mkdir(built.c_str(), 0700) != 0) {
            if (errno != EEXIST) throw std::runtime_error("commercial book parent create failed");
            if (IsSymlink(built) || !std::filesystem::is_directory(built)) {
                throw std::runtime_error("commercial book parent is not a directory");
            }
        } else if (::chmod(built.c_str(), 0700) != 0) {
            throw std::runtime_error("commercial book parent permission failure");
        }
#else
        if (!std::filesystem::create_directory(built, ec) && ec) {
            throw std::runtime_error("commercial book parent create failed");
        }
#endif
    }
}

#ifndef _WIN32
struct OwnedFd {
    int fd;
    explicit OwnedFd(int n) : fd(n) {}
    OwnedFd(const OwnedFd&) = delete;
    OwnedFd& operator=(const OwnedFd&) = delete;
    ~OwnedFd()
    {
        if (fd >= 0) ::close(fd);
    }
    int get() const { return fd; }
    void release() { fd = -1; }
};

void WriteAll(int fd, const std::string& bytes)
{
    std::size_t done = 0;
    while (done < bytes.size()) {
        const ssize_t n = ::write(fd, bytes.data() + done, bytes.size() - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            throw std::runtime_error("commercial book write failed");
        }
        if (n == 0) throw std::runtime_error("commercial book write failed");
        done += static_cast<std::size_t>(n);
    }
}
#endif

std::string ReadBook(const std::filesystem::path& path)
{
    if (IsSymlink(path)) throw std::runtime_error("commercial book path is a symlink");
#ifndef _WIN32
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) throw std::runtime_error("commercial book open failed");
    OwnedFd owned(fd);
    struct stat st{};
    if (::fstat(owned.get(), &st) != 0 || !S_ISREG(st.st_mode)) {
        throw std::runtime_error("commercial book path is not a file");
    }
    if (st.st_size < 0 || static_cast<unsigned long long>(st.st_size) > kMaxBookBytes) {
        throw std::runtime_error("commercial book file is invalid");
    }
    std::string bytes(static_cast<std::size_t>(st.st_size), '\0');
    std::size_t got = 0;
    while (got < bytes.size()) {
        const ssize_t n = ::read(owned.get(), bytes.data() + got, bytes.size() - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            throw std::runtime_error("commercial book read failed");
        }
        if (n == 0) break;
        got += static_cast<std::size_t>(n);
    }
    bytes.resize(got);
    return bytes;
#else
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("commercial book open failed");
    in.seekg(0, std::ios::end);
    const auto n = static_cast<std::streamoff>(in.tellg());
    if (n < 0 || static_cast<unsigned long long>(n) > kMaxBookBytes) {
        throw std::runtime_error("commercial book file is invalid");
    }
    std::string bytes(static_cast<std::size_t>(n), '\0');
    in.seekg(0);
    in.read(bytes.data(), static_cast<std::streamsize>(n));
    if (!in) throw std::runtime_error("commercial book read failed");
    return bytes;
#endif
}

// Changes whenever SaveBook replaces the file. Empty when there is no file.
std::string FileVersion(const std::filesystem::path& path)
{
#ifndef _WIN32
    struct stat st{};
    if (::lstat(path.c_str(), &st) != 0) {
        if (errno == ENOENT) return {};
        throw std::runtime_error("commercial book path is unsafe");
    }
#ifdef __APPLE__
    const auto& changed = st.st_ctimespec;
#else
    const auto& changed = st.st_ctim;
#endif
    return std::to_string(st.st_dev) + ":" + std::to_string(st.st_ino) + ":" + std::to_string(st.st_size) + ":" +
           std::to_string(changed.tv_sec) + ":" + std::to_string(changed.tv_nsec);
#else
    std::error_code ec;
    if (std::filesystem::symlink_status(path, ec).type() == std::filesystem::file_type::not_found) return {};
    const auto written = std::filesystem::last_write_time(path);
    return std::to_string(written.time_since_epoch().count()) + ":" + std::to_string(std::filesystem::file_size(path));
#endif
}

bool ValidName(std::string_view name)
{
    if (name.empty() || name.size() > 128) return false;
    for (unsigned char c : name) {
        const bool ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                        c == '_' || c == '.' || c == ':' || c == '-';
        if (!ok) return false;
    }
    return true;
}

bool ValidUnit(std::string_view unit)
{
    if (unit.size() < 2 || unit.size() > 8) return false;
    for (unsigned char c : unit) {
        if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))) return false;
    }
    return true;
}

std::optional<btx::p2p::Service> ParseService(std::string_view name)
{
    if (name == "computenet") return btx::p2p::Service::ComputeNet;
    if (name == "modelnet") return btx::p2p::Service::ModelNet;
    if (name == "swapnet") return btx::p2p::Service::SwapNet;
    return std::nullopt;
}

Id ParseCommercialId(std::string_view hex)
{
    try {
        return ParseId(hex);
    } catch (const std::invalid_argument&) {
        throw std::runtime_error("commercial book file is invalid");
    }
}

std::uint64_t ParseU64(std::string_view text)
{
    if (text.empty() || text.size() > 20) throw std::runtime_error("commercial book file is invalid");
    std::uint64_t value = 0;
    for (const char ch : text) {
        if (ch < '0' || ch > '9') throw std::runtime_error("commercial book file is invalid");
        const auto digit = static_cast<std::uint64_t>(ch - '0');
        if (value > (UINT64_MAX - digit) / 10) throw std::runtime_error("commercial book file is invalid");
        value = value * 10 + digit;
    }
    return value;
}

template <typename AllowMap>
bool Listed(const AllowMap& allowlists, btx::p2p::Service service, const Id& id)
{
    const auto found = allowlists.find(service);
    if (found == allowlists.end()) return false;
    for (const Id& item : found->second) {
        if (item == id) return true;
    }
    return false;
}

const char* PriceShapeProblem(const Price& price)
{
    if (!ValidUnit(price.unit_code)) return "unit_code must match [A-Z0-9]{2,8}";
    if (!ValidName(price.operator_name)) return "operator name must match [A-Za-z0-9_.:-]{1,128}";
    if (Zero(price.unit_account)) return "unit_account_id must be nonzero";
    if (price.price_per_hour > kMaxAtoms || price.native_price_atoms_per_hour > kMaxAtoms) {
        return "price exceeds maximum BTX supply bound";
    }
    if (price.unit_code == "BTX") {
        if (price.price_per_hour != price.native_price_atoms_per_hour) {
            return "BTX price_per_hour must equal native_price_atoms_per_hour";
        }
        return nullptr;
    }
    if (Zero(price.swapnet_operator)) return "non-BTX unit requires a nonzero SwapNet operator";
    return nullptr;
}

std::vector<std::string_view> SplitFields(std::string_view line)
{
    if (line.empty() || line.front() == ' ' || line.back() == ' ') {
        throw std::runtime_error("commercial book file is invalid");
    }
    std::vector<std::string_view> fields;
    std::size_t i = 0;
    while (i < line.size()) {
        const std::size_t j = line.find(' ', i);
        if (j == std::string_view::npos) {
            fields.push_back(line.substr(i));
            break;
        }
        if (j == i) throw std::runtime_error("commercial book file is invalid");
        fields.push_back(line.substr(i, j - i));
        i = j + 1;
    }
    return fields;
}

template <typename AllowMap, typename BindMap>
std::string SerializeBook(const AllowMap& allowlists, const BindMap& bindings, const Price& price)
{
    std::string out = "btx-commercial-1\n";
    for (const auto& entry : allowlists) {
        if (!btx::p2p::KnownService(entry.first)) throw std::runtime_error("commercial book service is invalid");
        const char* service_name = btx::p2p::Name(entry.first);
        for (const Id& id : entry.second) {
            out += "allow ";
            out += service_name;
            out += ' ';
            out += Hex(id);
            out += '\n';
        }
    }
    for (const auto& entry : bindings) {
        out += "bind ";
        out += entry.first;
        out += ' ';
        out += Hex(entry.second);
        out += '\n';
    }
    if (price.set) {
        out += "price ";
        out += price.unit_code;
        out += ' ';
        out += Hex(price.unit_account);
        out += ' ';
        out += Hex(price.swapnet_operator);
        out += ' ';
        out += price.operator_name;
        out += ' ';
        out += std::to_string(price.price_per_hour);
        out += ' ';
        out += std::to_string(price.native_price_atoms_per_hour);
        out += '\n';
    }
    return out;
}

template <typename AllowMap, typename BindMap>
void LoadBook(std::string_view text, AllowMap& allowlists, BindMap& bindings, Price& price)
{
    AllowMap loaded_allow;
    BindMap loaded_bind;
    Price loaded_price;
    bool header = false;
    bool saw_price = false;
    std::size_t pos = 0;
    while (pos < text.size()) {
        const std::size_t end = text.find('\n', pos);
        const std::string_view line = text.substr(pos, end == std::string_view::npos ? std::string_view::npos : end - pos);
        pos = end == std::string_view::npos ? text.size() : end + 1;
        if (!header) {
            if (line != "btx-commercial-1") throw std::runtime_error("commercial book file is invalid");
            header = true;
            continue;
        }
        if (line.empty() || line.find('\r') != std::string_view::npos) {
            throw std::runtime_error("commercial book file is invalid");
        }
        const auto fields = SplitFields(line);
        if (fields.empty()) throw std::runtime_error("commercial book file is invalid");
        if (fields[0] == "allow") {
            if (fields.size() != 3) throw std::runtime_error("commercial book file is invalid");
            const auto service = ParseService(fields[1]);
            if (!service) throw std::runtime_error("commercial book file is invalid");
            const Id id = ParseCommercialId(fields[2]);
            auto& list = loaded_allow[*service];
            if (list.size() >= kMaxAllowlist) throw std::runtime_error("allowlist exceeds 256 identities");
            for (const Id& have : list) {
                if (have == id) throw std::runtime_error("duplicate allowlist identity");
            }
            list.push_back(id);
        } else if (fields[0] == "bind") {
            if (fields.size() != 3) throw std::runtime_error("commercial book file is invalid");
            if (!ValidName(fields[1])) throw std::runtime_error("commercial book file is invalid");
            const Id id = ParseCommercialId(fields[2]);
            if (Zero(id)) throw std::runtime_error("operator identity must be nonzero");
            if (!loaded_bind.emplace(std::string(fields[1]), id).second) {
                throw std::runtime_error("duplicate operator binding");
            }
        } else if (fields[0] == "price") {
            if (fields.size() != 7) throw std::runtime_error("commercial book file is invalid");
            if (saw_price) throw std::runtime_error("duplicate commercial price");
            saw_price = true;
            loaded_price.unit_code = std::string(fields[1]);
            loaded_price.unit_account = ParseCommercialId(fields[2]);
            loaded_price.swapnet_operator = ParseCommercialId(fields[3]);
            loaded_price.operator_name = std::string(fields[4]);
            loaded_price.price_per_hour = ParseU64(fields[5]);
            loaded_price.native_price_atoms_per_hour = ParseU64(fields[6]);
        } else {
            throw std::runtime_error("unknown commercial book record");
        }
    }
    if (!header) throw std::runtime_error("commercial book file is invalid");
    if (saw_price) {
        if (const char* problem = PriceShapeProblem(loaded_price)) {
            throw std::runtime_error(std::string("commercial book file is invalid: ") + problem);
        }
        if (loaded_price.unit_code != "BTX" &&
            !Listed(loaded_allow, btx::p2p::Service::SwapNet, loaded_price.swapnet_operator)) {
            throw std::runtime_error("commercial book file is invalid: non-BTX unit requires an allowlisted SwapNet operator");
        }
        loaded_price.set = true;
    }
    allowlists = std::move(loaded_allow);
    bindings = std::move(loaded_bind);
    price = std::move(loaded_price);
}

template <typename AllowMap, typename BindMap>
void SaveBook(const std::filesystem::path& dest, const AllowMap& allowlists, const BindMap& bindings, const Price& price)
{
    RefuseUnsafeBookPath(dest);
    const std::string bytes = SerializeBook(allowlists, bindings, price);
    const auto parent = dest.parent_path();
    const auto temporary = parent.empty() ? std::filesystem::path(dest.filename().string() + ".tmp")
                                           : parent / (dest.filename().string() + ".tmp");
    if (IsSymlink(temporary)) throw std::runtime_error("commercial book path is a symlink");
#ifndef _WIN32
    const int fd = ::open(temporary.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) throw std::runtime_error("commercial book temporary path unavailable");
    OwnedFd owned(fd);
    try {
        WriteAll(owned.get(), bytes);
        if (::fchmod(owned.get(), 0600) != 0) throw std::runtime_error("commercial book permission failure");
        while (::fsync(owned.get()) != 0) {
            if (errno != EINTR) throw std::runtime_error("commercial book fsync failed");
        }
        if (::close(owned.get()) != 0) {
            owned.release();
            throw std::runtime_error("commercial book close failed");
        }
        owned.release();
        if (IsSymlink(dest)) throw std::runtime_error("commercial book path is a symlink");
        if (::rename(temporary.c_str(), dest.c_str()) != 0) throw std::runtime_error("commercial book rename failed");
    } catch (...) {
        ::unlink(temporary.c_str());
        throw;
    }
#else
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("commercial book temporary path unavailable");
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    out.flush();
    if (!out) {
        out.close();
        std::error_code ignore;
        std::filesystem::remove(temporary, ignore);
        throw std::runtime_error("commercial book write failed");
    }
    out.close();
    std::error_code rec;
    std::filesystem::rename(temporary, dest, rec);
    if (rec) {
        std::error_code ignore;
        std::filesystem::remove(temporary, ignore);
        throw std::runtime_error("commercial book rename failed");
    }
#endif
}

// A change must not succeed in memory only while the book file cannot be used.
constexpr const char* kStorageUnavailable =
    "commercial book storage is unavailable; repair or move commercial/book.txt and restart";

template <typename AllowMap, typename BindMap>
void SaveIfStored(const std::filesystem::path& storage, bool unavailable, const AllowMap& allowlists, const BindMap& bindings, const Price& price)
{
    if (unavailable) throw std::runtime_error(kStorageUnavailable);
    if (!storage.empty()) SaveBook(storage, allowlists, bindings, price);
}

} // namespace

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

void Book::SetStorage(const std::filesystem::path& file)
{
    try {
        RefuseUnsafeBookPath(file);
        EnsureBookParent(file);
        std::lock_guard<std::mutex> lock(mutex_);
        RefuseUnsafeBookPath(file);
        auto& state = Mutable();
        if (IsSymlink(file)) throw std::runtime_error("commercial book path is a symlink");
        std::error_code ec;
        const auto status = std::filesystem::symlink_status(file, ec);
        if (status.type() == std::filesystem::file_type::none) throw std::runtime_error("commercial book path is unsafe");
        if (status.type() == std::filesystem::file_type::not_found) {
            SaveBook(file, state.allowlists, state.bindings, state.price);
        } else if (status.type() != std::filesystem::file_type::regular) {
            throw std::runtime_error("commercial book path is not a file");
        } else {
            LoadBook(ReadBook(file), state.allowlists, state.bindings, state.price);
        }
        state.storage = file;
        state.storage_unavailable = false;
    } catch (...) {
        // Startup may log the load error and continue. An empty allowlist would
        // otherwise admit every authenticated identity, so refuse admission
        // until a later SetStorage succeeds. Allowlists stay local policy.
        std::lock_guard<std::mutex> lock(mutex_);
        Mutable().storage_unavailable = true;
        throw;
    }
}

void Book::Follow(const std::filesystem::path& file) noexcept
{
    std::lock_guard<std::mutex> lock(mutex_);
    auto& state = Mutable();
    try {
        RefuseUnsafeBookPath(file);
        const std::string version = FileVersion(file);
        // btxd writes the book at every start. A missing file is an error, not
        // an empty allowlist, so refuse until a book is back.
        if (version.empty()) throw std::runtime_error("commercial book is missing");
        if (version == state.followed && !state.storage_unavailable) return;
        LoadBook(ReadBook(file), state.allowlists, state.bindings, state.price);
        state.followed = version;
        state.storage_unavailable = false;
    } catch (...) {
        state.storage_unavailable = true;
    }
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
    auto& state = Mutable();
    if (service == btx::p2p::Service::SwapNet && state.price.set && state.price.unit_code != "BTX") {
        if (std::find(identities.begin(), identities.end(), state.price.swapnet_operator) == identities.end()) {
            throw std::invalid_argument("cannot remove allowlisted SwapNet operator used by active non-BTX price");
        }
    }
    const auto previous = state.allowlists;
    if (identities.empty()) state.allowlists.erase(service);
    else state.allowlists.insert_or_assign(service, std::move(identities));
    try {
        SaveIfStored(state.storage, state.storage_unavailable, state.allowlists, state.bindings, state.price);
    } catch (...) {
        state.allowlists = previous;
        throw;
    }
}

bool Book::StorageAvailable() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    return state_ == nullptr || !state_->storage_unavailable;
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
    if (state_->storage_unavailable) return false;
    const auto found = state_->allowlists.find(service);
    if (found == state_->allowlists.end() || found->second.empty()) return true;
    for (const Id& id : found->second) {
        if (id == identity) return true;
    }
    return false;
}

void Book::BindOperator(const std::string& name, const Id& identity)
{
    if (!ValidName(name)) throw std::invalid_argument("operator name must match [A-Za-z0-9_.:-]{1,128}");
    if (Zero(identity)) throw std::invalid_argument("operator identity must be nonzero");
    std::lock_guard<std::mutex> lock(mutex_);
    auto& state = Mutable();
    const auto previous = state.bindings;
    state.bindings.insert_or_assign(name, identity);
    try {
        SaveIfStored(state.storage, state.storage_unavailable, state.allowlists, state.bindings, state.price);
    } catch (...) {
        state.bindings = previous;
        throw;
    }
}

std::optional<Id> Book::BoundOperator(const std::string& name) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ == nullptr) return std::nullopt;
    const auto found = state_->bindings.find(name);
    if (found == state_->bindings.end()) return std::nullopt;
    return found->second;
}

bool Book::AdmitsName(btx::p2p::Service service, const std::string& name) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ == nullptr) return true;
    if (state_->storage_unavailable) return false;
    const auto found = state_->allowlists.find(service);
    if (found == state_->allowlists.end() || found->second.empty()) return true;
    const auto bound = state_->bindings.find(name);
    if (bound == state_->bindings.end()) return false;
    for (const Id& id : found->second) {
        if (id == bound->second) return true;
    }
    return false;
}

void Book::SetPrice(const Price& price)
{
    if (const char* problem = PriceShapeProblem(price)) throw std::invalid_argument(problem);
    std::lock_guard<std::mutex> lock(mutex_);
    auto& state = Mutable();
    if (price.unit_code != "BTX" && !Listed(state.allowlists, btx::p2p::Service::SwapNet, price.swapnet_operator)) {
        throw std::invalid_argument("non-BTX unit requires an allowlisted SwapNet operator");
    }
    const Price previous = state.price;
    state.price = price;
    state.price.set = true;
    try {
        SaveIfStored(state.storage, state.storage_unavailable, state.allowlists, state.bindings, state.price);
    } catch (...) {
        state.price = previous;
        throw;
    }
}

Price Book::GetPrice() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ == nullptr) return {};
    return state_->price;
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

bool Book::RememberStatement(const Statement& statement)
{
    std::lock_guard<std::mutex> lock(mutex_);
    return Mutable().Remember(statement);
}

std::optional<Statement> Book::LatestStatement(btx::p2p::Service service, const Id& subject) const
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ == nullptr) return std::nullopt;
    const auto found = state_->statements.find(State::Subject{service, subject});
    if (found == state_->statements.end()) return std::nullopt;
    return found->second;
}

std::string Book::Export() const
{
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ == nullptr) return "btx-commercial-1\n";
    if (state_->storage_unavailable) throw std::runtime_error(kStorageUnavailable);
    std::string out = SerializeBook(state_->allowlists, state_->bindings, state_->price);
    for (const auto& entry : state_->statements) {
        const Statement& statement = entry.second;
        out += "evidence ";
        out += btx::p2p::Name(statement.service);
        out += ' ';
        out += Hex(statement.subject);
        out += ' ';
        out += std::to_string(statement.completed);
        out += ' ';
        out += std::to_string(statement.faulted);
        out += ' ';
        out += std::to_string(statement.cancelled);
        out += ' ';
        out += std::to_string(statement.observed_through_ms);
        out += ' ';
        out += Hex(statement.signer);
        out += '\n';
    }
    return out;
}

void Book::Import(std::string_view text)
{
    std::string policy = "btx-commercial-1\n";
    std::vector<Statement> evidence;
    bool header = false;
    std::size_t pos = 0;
    while (pos < text.size()) {
        const std::size_t end = text.find('\n', pos);
        const std::string_view line = text.substr(pos, end == std::string_view::npos ? std::string_view::npos : end - pos);
        pos = end == std::string_view::npos ? text.size() : end + 1;
        if (!header) {
            if (line != "btx-commercial-1") throw std::invalid_argument("commercial book file is invalid");
            header = true;
            continue;
        }
        if (line.rfind("evidence ", 0) != 0) {
            policy.append(line);
            policy.push_back('\n');
            continue;
        }
        const auto fields = SplitFields(line);
        if (fields.size() != 8) throw std::invalid_argument("commercial book file is invalid");
        const auto service = ParseService(fields[1]);
        if (!service) throw std::invalid_argument("commercial book file is invalid");
        Statement statement;
        statement.service = *service;
        statement.subject = ParseCommercialId(fields[2]);
        const auto completed = ParseU64(fields[3]);
        const auto faulted = ParseU64(fields[4]);
        const auto cancelled = ParseU64(fields[5]);
        if (completed > UINT32_MAX || faulted > UINT32_MAX || cancelled > UINT32_MAX) {
            throw std::invalid_argument("reputation count exceeds 32 bits");
        }
        statement.completed = static_cast<std::uint32_t>(completed);
        statement.faulted = static_cast<std::uint32_t>(faulted);
        statement.cancelled = static_cast<std::uint32_t>(cancelled);
        statement.observed_through_ms = ParseU64(fields[6]);
        statement.signer = ParseCommercialId(fields[7]);
        evidence.push_back(statement);
    }
    if (!header) throw std::invalid_argument("commercial book file is invalid");
    decltype(State::allowlists) allowlists;
    decltype(State::bindings) bindings;
    Price price;
    try {
        LoadBook(policy, allowlists, bindings, price);
    } catch (const std::runtime_error& error) {
        throw std::invalid_argument(error.what());
    }
    std::lock_guard<std::mutex> lock(mutex_);
    auto& state = Mutable();
    const auto previous_allow = state.allowlists;
    const auto previous_bind = state.bindings;
    const auto previous_price = state.price;
    const auto previous_statements = state.statements;
    state.allowlists = std::move(allowlists);
    state.bindings = std::move(bindings);
    state.price = price;
    for (const Statement& statement : evidence) {
        state.Remember(statement);
    }
    try {
        SaveIfStored(state.storage, state.storage_unavailable, state.allowlists, state.bindings, state.price);
    } catch (...) {
        state.allowlists = previous_allow;
        state.bindings = previous_bind;
        state.price = previous_price;
        state.statements = previous_statements;
        throw;
    }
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
