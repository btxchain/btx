// Copyright (c) 2026 The BTX developers. MIT license.
#include <bitcoin-build-config.h>

#include <swapnet/node.h>
#include <swapnet/embed.h>
#include <swapnet/runtime.h>
#ifdef BTX_SWAPNET_CRYPTOCORE
#include <swapnet/private_router.h>
#include <swapnet/private_identity.h>
#include <btx/cryptocore/provider.hpp>
#include <filesystem>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#else
#include <sddl.h>
#endif
#endif
#include <chainparams.h>
#include <clientversion.h>
#include <node/context.h>
#include <interfaces/wallet.h>
#include <rpc/protocol.h>
#include <rpc/request.h>
#include <rpc/server.h>
#include <common/args.h>
#include <common/signmessage.h>
#include <crypto/hex_base.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <logging.h>
#include <random.h>
#include <banman.h>
#include <hash.h>
#include <net.h>
#include <netbase.h>
#include <netgroup.h>
#include <shared_p2p/runtime.h>
#include <commercial/book.h>
#include <swapnet/directory_candidates.h>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <memory>
#include <mutex>
#include <set>
#include <stdexcept>

#if defined(SWAPNET_WITH_WALLET) && defined(USE_SQLITE)
#include <wallet/sqlite.h>
#endif

namespace swapnet {
namespace {
std::mutex g_mutex;
std::shared_ptr<Runtime> g_runtime;
std::string g_private_startup_error;
#if defined(SWAPNET_WITH_WALLET) && defined(USE_SQLITE)
struct SQLiteRuntime {
    // Runtime stops and closes the Python connection before the guard releases SQLite.
    wallet::SQLiteLibrary sqlite;
    Runtime runtime;

    SQLiteRuntime(const std::string& network, std::string config, Callbacks callbacks)
        : runtime(network, std::move(config), std::move(callbacks)) {}
};
#endif
WalletBridge g_wallet_bridge;
std::set<std::string> g_owners;
std::shared_ptr<Runtime> Current() { std::lock_guard<std::mutex> lock(g_mutex); return g_runtime; }
std::int64_t NowMS() { return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count(); }
std::string EncodePath(const std::string& s) {
    static constexpr char HEX[]="0123456789ABCDEF"; std::string out;
    for (unsigned char c:s) {
        if ((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-'||c=='_'||c=='.'||c=='~') out+=c;
        else { out+='%'; out+=HEX[c>>4]; out+=HEX[c&15]; }
    } return out;
}
std::string RequestWallet(const JSONRPCRequest& r) {
    if (r.URI.rfind("/wallet/",0)!=0) return {};
    std::string out, encoded=r.URI.substr(8);
    if (encoded.size()>3072) throw JSONRPCError(RPC_INVALID_PARAMETER,"Wallet path too long");
    for (std::size_t i=0;i<encoded.size();++i) {
        if (encoded[i]=='%') {
            if (i+2>=encoded.size()||HexDigit(encoded[i+1])<0||HexDigit(encoded[i+2])<0) throw JSONRPCError(RPC_INVALID_PARAMETER,"Invalid wallet path");
            char c=static_cast<char>(HexDigit(encoded[i+1])*16+HexDigit(encoded[i+2]));
            if (!c) throw JSONRPCError(RPC_INVALID_PARAMETER,"Invalid wallet path");
            out+=c; i+=2;
        } else out+=encoded[i];
    } return out;
}
bool NativeObjectAbsent(const UniValue& error) {
    // Only the fixed not-found texts. A txindex that is still syncing uses a
    // different sentence and must stay a failure, or a confirmed transaction
    // would be broadcast again. The message itself is not returned to Python.
    if (!error.isObject() || !error.exists("code") || !error["code"].isNum()) return false;
    if (error["code"].getInt<int>() != RPC_INVALID_ADDRESS_OR_KEY) return false;
    if (!error.exists("message") || !error["message"].isStr()) return false;
    const std::string& message = error["message"].get_str();
    static constexpr const char* kPrefixes[] = {
        "Transaction not in mempool",
        "Invalid or non-wallet transaction id",
        "No such mempool or blockchain transaction",
        "No such mempool transaction. Use -txindex",
        "No such transaction found in the provided block",
    };
    for (const char* prefix : kPrefixes) {
        const std::size_t n = std::char_traits<char>::length(prefix);
        if (message.size() >= n && message.compare(0, n, prefix) == 0) return true;
    }
    return false;
}
// 64 lowercase hex is a commercial id. Any other string is an operator name.
// An empty allowlist admits both.
bool SwapNetAllowlistAdmits(const std::string& identity_hex) {
    auto& book = btx::commercial::Book::Instance();
    const bool hex64 = identity_hex.size() == 64 && std::all_of(identity_hex.begin(), identity_hex.end(), [](unsigned char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    });
    try {
        if (hex64) return book.Admits(btx::p2p::Service::SwapNet, btx::commercial::ParseId(identity_hex));
        return book.AdmitsName(btx::p2p::Service::SwapNet, identity_hex);
    } catch (const std::exception&) {
        return false;
    }
}
const std::set<std::string> NATIVE_METHODS={
 "getblockchaininfo","getblockhash","getblockcount","getbestblockhash","getblockheader","getblock",
 "getrawtransaction","gettxout","scantxoutset","getmempoolentry","gettxspendingprevout","getdescriptorinfo","deriveaddresses","validateaddress","listsinceblock",
 "decodescript","decodepsbt","decoderawtransaction","createpsbt","finalizepsbt","sendrawtransaction","testmempoolaccept",
 "listwallets","getwalletinfo","getnewaddress","getaddressinfo","listunspent","listlockunspent","lockunspent","gettransaction","listtransactions",
 "exportpqkey","walletcreatefundedpsbt","walletprocesspsbt","importdescriptors","signmessage","verifymessage","_swapnet_import_htlc","_swapnet_connect_peer","_swapnet_note_candidate","_swapnet_peer_group","_shared_p2p"};
swapnet::DirectoryCandidates g_directory_candidates;
std::string CoreCall(node::NodeContext& node,const std::string& wallet,const std::string& method,const std::string& params) {
    if (!NATIVE_METHODS.count(method)||params.size()>4*1024*1024) throw std::runtime_error("Native request rejected");
    JSONRPCRequest r; r.context=&node; r.strMethod=method; r.authUser="__swapnet_internal__";
    // "-" blocks every wallet. A named call is limited to that wallet.
    // listwallets is the only unnamed read used to discover a single wallet.
    if (!wallet.empty()) {
        r.URI="/wallet/"+EncodePath(wallet);
        r.m_wallet_restriction=wallet;
    } else if (method=="listwallets") r.m_wallet_restriction.clear();
    if (!r.params.read(params)||!r.params.isArray()) throw std::runtime_error("Invalid native parameters");
    if (method=="_swapnet_connect_peer") {
        if (!wallet.empty() || r.params.size()!=1 || !r.params[0].isStr()) throw std::runtime_error("Invalid peer request");
        const std::string endpoint=r.params[0].get_str();
        if (endpoint.empty() || endpoint.size()>300 || std::any_of(endpoint.begin(),endpoint.end(),
            [](unsigned char c){return c<=32||c=='/'||c=='?'||c=='#'||c=='@'||c=='%'||c=='\\';}))
            throw std::runtime_error("Unsafe endpoint");
        std::string host;
        uint16_t port{0};
        if (!SplitHostPort(endpoint, port, host) || port == 0) throw std::runtime_error("Unsafe endpoint");
        const auto addr = LookupHost(host, /*fAllowLookup=*/false);
        if (!addr) throw std::runtime_error("Unsafe endpoint");
        if (node.banman && (node.banman->IsBanned(*addr) || node.banman->IsDiscouraged(*addr))) {
            throw std::runtime_error("Endpoint is not dialable");
        }
        // Owner invitations only. Directory discovery does not call this.
        r.strMethod="addnode";
        r.params=UniValue(UniValue::VARR);
        r.params.push_back(endpoint);
        r.params.push_back("onetry");
        auto text=tableRPC.execute(r).write();
        if (text.size()>4*1024*1024) throw std::runtime_error("Native result exceeds bound");
        return text;
    }
    if (method=="_swapnet_note_candidate") {
        if (!wallet.empty() || r.params.size()!=1 || !r.params[0].isStr()) throw std::runtime_error("Invalid candidate");
        const std::string endpoint=r.params[0].get_str();
        std::string host;
        uint16_t port{0};
        if (!SplitHostPort(endpoint, port, host) || port == 0 || port != Params().GetDefaultPort())
            throw std::runtime_error("Endpoint is not dialable");
        const auto addr = LookupHost(host, /*fAllowLookup=*/false);
        if (!addr || !addr->IsRoutable()) throw std::runtime_error("Endpoint is not dialable");
        if (node.banman && (node.banman->IsBanned(*addr) || node.banman->IsDiscouraged(*addr)))
            throw std::runtime_error("Endpoint is not dialable");
        std::vector<unsigned char> group = node.connman ? node.connman->GetGroup(*addr) : std::vector<unsigned char>{};
        HashWriter writer{};
        writer << std::string("BTX/SWAPNET/DEST-GROUP/1");
        writer << group;
        const bool queued = g_directory_candidates.Admit(endpoint, writer.GetHash().ToString(), "directory",
            std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        UniValue out(UniValue::VOBJ);
        out.pushKV("queued", queued);
        out.pushKV("dialed", false);
        return out.write();
    }
    if (method=="_swapnet_peer_group") {
        if (!wallet.empty() || r.params.size()!=1 || !r.params[0].isStr()) throw std::runtime_error("Invalid peer");
        std::int64_t id{0};
        if (!ParseInt64(r.params[0].get_str(), &id)) throw std::runtime_error("Invalid peer");
        std::string group = "unattributed";
        if (node.connman) {
            node.connman->ForNode(static_cast<NodeId>(id), [&](CNode* peer) {
                const auto bytes = node.connman->GetGroup(peer->addr);
                HashWriter writer{};
                writer << std::string("BTX/SWAPNET/SOURCE-GROUP/1");
                writer << bytes;
                group = writer.GetHash().ToString();
                return true;
            });
        }
        UniValue out(UniValue::VOBJ);
        out.pushKV("group", group);
        return out.write();
    }
    if (method=="_shared_p2p") {
        if (!wallet.empty() || r.params.size()!=2 || !r.params[0].isStr() || !r.params[1].isObject())
            throw std::runtime_error("Invalid shared control request");
        const auto op=r.params[0].get_str();
        const auto& body=r.params[1];
        auto& core=btx::p2p::AuthoritativeCore();
        UniValue out(UniValue::VOBJ);
        out.pushKV("available",core.Running());
        out.pushKV("network",core.Network());
        out.pushKV("wallet_authority",false);
        if (op=="status") return out.write();
        if (op=="learn") {
            if (!body.exists("identity")||!body.exists("peer")||!body.exists("expires_at")) throw std::runtime_error("Missing route scope");
            if (body["identity"].isStr() && !SwapNetAllowlistAdmits(body["identity"].get_str()))
                throw std::runtime_error("counterparty is outside the SwapNet allowlist");
            const auto now=std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
            out.pushKV("recorded",core.LearnRoute(btx::p2p::Service::SwapNet,body["identity"].get_str(),body["peer"].get_str(),body["expires_at"].getInt<int64_t>(),now));
            return out.write();
        }
        if (op=="record") {
            if (!body.exists("key") || !body.exists("sequence") || !body.exists("expires_at") || !body.exists("record"))
                throw std::runtime_error("Missing local record fields");
            if (!body["key"].isStr() || !body["record"].isStr() || body["record"].get_str().size()>24576)
                throw std::runtime_error("Unbounded public record");
            const auto now=std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
            btx::p2p::Record record{body["key"].get_str(),body["record"].get_str(),
                static_cast<uint64_t>(body["sequence"].getInt<int64_t>()),body["expires_at"].getInt<int64_t>()};
            out.pushKV("recorded",core.PublishVerified(btx::p2p::Service::SwapNet,record,now));
            return out.write();
        }
        if (op=="routes") {
            if (!body.exists("identity")||!body["identity"].isStr()) throw std::runtime_error("Missing identity");
            const auto now=std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
            UniValue routes(UniValue::VARR);
            for (const auto& peer:core.Routes(btx::p2p::Service::SwapNet,body["identity"].get_str(),now)) routes.push_back(peer);
            out.pushKV("routes",routes);
            return out.write();
        }
        throw std::runtime_error("Unsupported shared control request");
    }
    UniValue result;
    try {
        if (method=="_swapnet_import_htlc") {
            WalletBridge bridge; {std::lock_guard<std::mutex> lock(g_mutex); bridge=g_wallet_bridge;}
            if (!bridge||!node.wallet_loader) throw std::runtime_error("Wallet integration is unavailable");
            // Wallet RPCs require WalletContext. The public table swaps it in;
            // this internal bridge does not go through that table.
            node.wallet_loader->assignContextHACK(r.context);
            result=bridge(r);
        } else if (method=="verifymessage") {
            // SwapNet checks stored directory records while btxd starts, when
            // the RPC table still refuses every call (RPC warmup). A signature
            // check needs neither the chain nor a wallet, so do it directly.
            if (r.params.size()!=3 || !r.params[0].isStr() || !r.params[1].isStr() || !r.params[2].isStr())
                throw std::runtime_error("Invalid verifymessage request");
            result=UniValue(MessageVerify(r.params[0].get_str(),r.params[1].get_str(),r.params[2].get_str())==MessageVerificationResult::OK);
        } else result=tableRPC.execute(r);
    } catch (const UniValue& error) {
        if (NativeObjectAbsent(error)) throw NativeAbsent();
        throw;
    }
    auto text=result.write(); if(text.size()>4*1024*1024) throw std::runtime_error("Native result exceeds bound");
    return text;
}
#ifdef BTX_SWAPNET_CRYPTOCORE
class PublicIdentity {
public:
    PublicIdentity(std::shared_ptr<btx::cryptocore::Provider> provider, std::filesystem::path directory)
        : provider_(std::move(provider)), directory_(std::move(directory)) {}
    std::string Call(node::NodeContext& node, const std::string& wallet, const std::string& method, const std::string& params) {
        std::lock_guard<std::mutex> lock(mu_);
        UniValue args;
        if (!args.read(params) || !args.isArray()) throw std::runtime_error("public signature parameters");
        if (method == "_swapnet_public_sign") return sign(node, wallet, args);
        if (method == "_swapnet_public_verify") {
            bool ok = false;
            try { if (args.size()==3 && args[0].isStr() && args[1].isStr() && args[2].isStr()) ok = verify(node, wallet, args[0].get_str(), args[1].get_str(), args[2].get_str()); }
            catch (const std::exception&) { ok = false; }
            return UniValue(ok).write();
        }
        throw std::runtime_error("public signature method");
    }
private:
    static std::string hex_of(btx::cryptocore::ByteView bytes) {
        static constexpr char digits[] = "0123456789abcdef";
        std::string out; out.reserve(bytes.size()*2);
        for (auto b : bytes) { out.push_back(digits[b>>4]); out.push_back(digits[b&15]); }
        return out;
    }
    static btx::cryptocore::Bytes unhex(const std::string& text) {
        auto nibble = [](char c) {
            if (c>='0' && c<='9') return c-'0';
            if (c>='a' && c<='f') return c-'a'+10;
            throw std::runtime_error("public signature encoding");
        };
        if (text.empty() || text.size()%2 || text.size()>16384) throw std::runtime_error("public signature encoding");
        btx::cryptocore::Bytes out; out.reserve(text.size()/2);
        for (std::size_t i = 0; i < text.size(); i += 2) out.push_back(static_cast<std::uint8_t>((nibble(text[i])<<4) | nibble(text[i+1])));
        return out;
    }
    static void write_new(const std::filesystem::path& path, btx::cryptocore::ByteView bytes) {
#if defined(_WIN32)
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;OW)", SDDL_REVISION_1, &sd, nullptr))
            throw std::runtime_error("public identity permissions");
        struct Free { PSECURITY_DESCRIPTOR p; ~Free() { if (p) LocalFree(p); } } hold{sd};
        SECURITY_ATTRIBUTES attr{sizeof(attr), sd, FALSE};
        HANDLE raw = CreateFileW(path.c_str(), GENERIC_WRITE, 0, &attr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (raw == INVALID_HANDLE_VALUE) throw std::runtime_error("public identity store");
        DWORD wrote = 0;
        const BOOL ok = WriteFile(raw, bytes.data(), static_cast<DWORD>(bytes.size()), &wrote, nullptr) && wrote == bytes.size() && FlushFileBuffers(raw);
        CloseHandle(raw);
        if (!ok) throw std::runtime_error("public identity store");
#else
        const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd < 0) throw std::runtime_error("public identity store");
        std::size_t done = 0;
        while (done < bytes.size()) {
            const auto n = ::write(fd, bytes.data()+done, bytes.size()-done);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { ::close(fd); throw std::runtime_error("public identity store"); }
            done += static_cast<std::size_t>(n);
        }
        struct stat st{};
        const bool durable = ::fsync(fd)==0 && ::fstat(fd, &st)==0 && st.st_uid==::geteuid() && (st.st_mode & 077)==0 && st.st_size==static_cast<off_t>(bytes.size());
        ::close(fd);
        if (!durable) throw std::runtime_error("public identity permissions");
#endif
    }
    // Publish a complete file under its final name, or no file at all.
    static void write_published(const std::filesystem::path& path, btx::cryptocore::ByteView bytes) {
        auto staged = path;
        staged += ".new";
        std::error_code ec;
        std::filesystem::remove(staged, ec);
        try {
            write_new(staged, bytes);
            std::filesystem::rename(staged, path);
        } catch (...) {
            std::filesystem::remove(staged, ec);
            throw;
        }
#if !defined(_WIN32)
        const int dir = ::open(path.parent_path().c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        const bool durable = dir >= 0 && ::fsync(dir) == 0;
        if (dir >= 0) ::close(dir);
        if (!durable) throw std::runtime_error("public identity store");
#endif
    }
    static btx::cryptocore::Bytes read_owned(const std::filesystem::path& path, std::size_t exact) {
#if defined(_WIN32)
        HANDLE raw = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (raw == INVALID_HANDLE_VALUE) throw std::runtime_error("public identity store");
        LARGE_INTEGER size{};
        const BOOL sized = GetFileSizeEx(raw, &size);
        btx::cryptocore::Bytes out(exact);
        DWORD got = 0;
        const BOOL ok = sized && size.QuadPart == static_cast<LONGLONG>(exact) && ReadFile(raw, out.data(), static_cast<DWORD>(exact), &got, nullptr) && got == exact;
        CloseHandle(raw);
        if (!ok) throw std::runtime_error("public identity store");
        return out;
#else
        const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) throw std::runtime_error("public identity store");
        struct stat st{};
        btx::cryptocore::Bytes out(exact);
        std::size_t done = 0;
        while (done < exact) {
            const auto n = ::read(fd, out.data()+done, exact-done);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            done += static_cast<std::size_t>(n);
        }
        unsigned char extra = 0;
        const auto tail = ::read(fd, &extra, 1);
        const bool owned = ::fstat(fd, &st)==0 && st.st_uid==::geteuid() && (st.st_mode & 077)==0 && S_ISREG(st.st_mode) && done==exact && tail==0;
        ::close(fd);
        if (!owned) throw std::runtime_error("public identity permissions");
        return out;
#endif
    }
    void load() {
        if (key_.valid()) return;
        std::filesystem::create_directories(directory_);
        if (std::filesystem::is_symlink(directory_)) throw std::runtime_error("public identity store");
        std::filesystem::permissions(directory_, std::filesystem::perms::owner_all);
        const auto kek_path = directory_ / "kek";
        const auto seal_path = directory_ / "key.seal";
        const bool kek_exists = std::filesystem::exists(kek_path);
        const bool seal_exists = std::filesystem::exists(seal_path);
        const auto aad = btx::cryptocore::bytes_of(std::string_view("BTX/SWAPNET/PUBLIC-IDENTITY/1"));
        // key.seal is published last. Without it there is no key to recover, so a
        // kek left by an interrupted first start is replaced.
        if (!seal_exists) {
            auto kek = provider_->random(32);
            auto generated = provider_->generate_key(btx::cryptocore::Algorithm::MlDsa44);
            auto priv = provider_->export_private_der(generated);
            auto box = provider_->seal(kek, priv, aad);
            btx::cryptocore::Bytes packed;
            const char magic[] = "BTXPUBK1";
            packed.insert(packed.end(), reinterpret_cast<const std::uint8_t*>(magic), reinterpret_cast<const std::uint8_t*>(magic)+8);
            packed.insert(packed.end(), box.nonce.begin(), box.nonce.end());
            packed.insert(packed.end(), box.tag.begin(), box.tag.end());
            packed.insert(packed.end(), box.ciphertext.begin(), box.ciphertext.end());
            write_published(kek_path, kek);
            write_published(seal_path, packed);
            key_ = std::move(generated);
            return;
        }
        if (!kek_exists) throw std::runtime_error("public identity store");
        auto kek_bytes = read_owned(kek_path, 32);
        auto packed = read_owned_bounded(seal_path);
        if (packed.size() < 37 || std::string(packed.begin(), packed.begin()+8) != "BTXPUBK1") throw std::runtime_error("public identity store");
        btx::cryptocore::AeadBox box;
        std::copy_n(packed.begin()+8, 12, box.nonce.begin());
        std::copy_n(packed.begin()+20, 16, box.tag.begin());
        box.ciphertext.assign(packed.begin()+36, packed.end());
        auto opened = provider_->open(kek_bytes, box, aad);
        key_ = provider_->import_private_der(btx::cryptocore::Algorithm::MlDsa44, opened, btx::cryptocore::KeyOrigin::ImportedUnqualified);
    }
    static btx::cryptocore::Bytes read_owned_bounded(const std::filesystem::path& path) {
        auto size = std::filesystem::file_size(path);
        if (size < 37 || size > 65536) throw std::runtime_error("public identity store");
        return read_owned(path, static_cast<std::size_t>(size));
    }
    std::string sign(node::NodeContext& node, const std::string& wallet, const UniValue& args) {
        if (wallet.empty() || args.size()!=2 || !args[0].isStr() || !args[1].isStr()) throw std::runtime_error("public signature request");
        const auto address = args[0].get_str();
        const auto message = args[1].get_str();
        if (address.empty() || address.size()>128 || message.empty() || message.size()>65536) throw std::runtime_error("public signature request");
        load();
        const auto pub = provider_->export_public_der(key_);
        const auto sig = provider_->sign(key_, btx::cryptocore::bytes_of(message), btx::cryptocore::bytes_of(std::string_view("BTX/SWAPNET/PUBLIC-SIGNATURE/1")));
        const auto pub_hex = hex_of(pub);
        const auto pin = hex_of(provider_->hash(btx::cryptocore::Digest::Sha384, pub));
        UniValue bind(UniValue::VARR); bind.push_back(address); bind.push_back("BTX/SWAPNET/PUBLIC-KEY/1:"+pin);
        UniValue wallet_sig;
        if (!wallet_sig.read(CoreCall(node, wallet, "signmessage", bind.write())) || !wallet_sig.isStr() || wallet_sig.get_str().empty() || wallet_sig.get_str().find(':') != std::string::npos)
            throw std::runtime_error("public key binding");
        return UniValue("BTXCCPUB1:"+pub_hex+":"+hex_of(sig)+":"+wallet_sig.get_str()).write();
    }
    bool verify(node::NodeContext& node, const std::string& wallet, const std::string& address, const std::string& signature, const std::string& message) const {
        constexpr std::string_view prefix = "BTXCCPUB1:";
        if (address.empty() || address.size()>128 || message.empty() || message.size()>65536 || signature.compare(0, prefix.size(), prefix) != 0) return false;
        const auto body = signature.substr(prefix.size());
        const auto first = body.find(':');
        const auto second = first == std::string::npos ? std::string::npos : body.find(':', first+1);
        if (first == std::string::npos || second == std::string::npos) return false;
        const auto pub = unhex(body.substr(0, first));
        const auto sig = unhex(body.substr(first+1, second-first-1));
        const auto wallet_sig = body.substr(second+1);
        // BTX signmessage returns BIP-322 PQ witness stacks (~5,024 chars ML-DSA-44,
        // ~10,564 chars SLH-DSA-128s), not compact 88-char ECDSA signatures.
        if (wallet_sig.empty() || wallet_sig.size()>16384) return false;
        auto key = provider_->import_public_der(btx::cryptocore::Algorithm::MlDsa44, pub);
        if (!provider_->verify(key, btx::cryptocore::bytes_of(message), sig, btx::cryptocore::bytes_of(std::string_view("BTX/SWAPNET/PUBLIC-SIGNATURE/1")))) return false;
        const auto pin = hex_of(provider_->hash(btx::cryptocore::Digest::Sha384, pub));
        UniValue bind(UniValue::VARR); bind.push_back(address); bind.push_back(wallet_sig); bind.push_back("BTX/SWAPNET/PUBLIC-KEY/1:"+pin);
        UniValue result;
        return result.read(CoreCall(node, wallet, "verifymessage", bind.write())) && result.isBool() && result.get_bool();
    }
    std::mutex mu_;
    std::shared_ptr<btx::cryptocore::Provider> provider_;
    std::filesystem::path directory_;
    btx::cryptocore::Key key_;
};
#endif
}
void SetWalletBridge(WalletBridge bridge) { std::lock_guard<std::mutex> lock(g_mutex);g_wallet_bridge=std::move(bridge); }
void SetupArgs(ArgsManager& args) {
    args.AddArg("-swapnet", "Run native SwapNet so peers dogfood discovery and taker participation (default: 1). Set -swapnet=0 to leave it stopped. Spending requires an explicit mandate.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-swapnetmode=<observe|taker|maker|recovery>", "Participation override (default: taker when unset, and a saved owner choice is kept). taker can request quotes. maker publishes markets. observe is read-only. recovery keeps existing obligations and starts no new trades. Maker and taker still require an owner mandate.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-swapnetwallet=<name>", "Bind SwapNet to this already-loaded native wallet; otherwise require exactly one loaded wallet.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-swapnetowner=<rpcuser>", "Grant this authenticated RPC username owner-level SwapNet policy authority; repeatable. Cookie and local Qt console are owners.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-swapnetprivaterequired", "Require enrolled direct PQ channels for financial messages; requires -swapnetprivateconfig and an approved CryptoCore service build (default: 0). Public discovery remains enabled.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-swapnetprivaterecoveryoffline", "Run existing authorized local recovery with all private financial network delivery disabled. Requires -swapnetmode=recovery, -swapnetprivaterequired=1 and the existing routing manifest. Opens no private provider or endpoint; never enables public financial fallback (default: 0).", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-swapnetprivateconfig=<path>", "Absolute path to the enrolled CryptoCore private routing manifest. Requires -swapnetprivaterequired=1. Missing qualification or enrollment fails closed; no public financial fallback.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-swapnetdirectory", "Exchange a signed SwapNet directory and signed pair references with connected peers (default: 1). Set -swapnetdirectory=0 to keep only peers already connected.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-swapneturl=<https>", "HTTPS contact published in this node's signed SwapNet directory. Empty publishes no URL.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-swapnetendpoint=<host:port>", "Public host:port published in this node's signed SwapNet directory. Peers may dial it. Empty does not publish an endpoint.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
}
bool StartNode(node::NodeContext& node, std::string& error) {
    if (!node.args) {
        error = "node arguments unavailable";
        LogPrintf("SwapNet: startup failed (%s). No funds were authorized by startup.\n", error);
        return false;
    }
    auto& args=*node.args;
    if (!args.GetBoolArg("-swapnet", true)) return true;
    const bool protected_requested=args.GetBoolArg("-swapnetprivaterequired",false)||
        args.GetBoolArg("-swapnetprivaterecoveryoffline",false)||args.IsArgSet("-swapnetprivateconfig");
    // Protected application availability is never a monetary-node startup gate.
    // In degraded mode no SwapNet runtime or financial transport is published.
    // An explicit offline recovery restart can run the original recovery worker.
    auto startup_failure=[&](){
        if(!protected_requested)return false;
        {std::lock_guard<std::mutex> lock(g_mutex);g_runtime.reset();g_private_startup_error=error;}
        LogPrintf("SwapNet: private service unavailable; monetary validation continues. No public financial fallback or new authorization. Use getswapnetworkinfo and the explicit offline recovery mode.\n");
        return true;
    };
    try {
        UniValue config(UniValue::VOBJ); const auto genesis=Params().GenesisBlock().GetHash().GetHex();
        config.pushKV("network",genesis);
        const bool private_required=args.GetBoolArg("-swapnetprivaterequired",false);
        const std::string private_manifest=args.GetArg("-swapnetprivateconfig","");
        const bool private_recovery_offline=args.GetBoolArg("-swapnetprivaterecoveryoffline",false);
        if(private_recovery_offline&&(!private_required||args.GetArg("-swapnetmode","")!="recovery"))
            throw std::runtime_error("Offline private recovery requires an explicit recovery-only startup and private routing scope");
        if(private_required!=!private_manifest.empty())
            throw std::runtime_error("SwapNet private mode requires both -swapnetprivaterequired=1 and -swapnetprivateconfig");
#ifdef BTX_SWAPNET_CRYPTOCORE
        std::shared_ptr<PrivateRouter> private_router;
        std::shared_ptr<PrivateIdentity> private_identity;
        std::shared_ptr<PublicIdentity> public_identity;
        if(private_required){
            const bool regtest=args.GetChainType()==ChainType::REGTEST;
            std::string app_config;
            if(private_recovery_offline)app_config=LoadPrivateRecoveryConfig(private_manifest,genesis,regtest);
            else {
                private_identity=LoadPrivateIdentity(private_manifest,genesis,regtest);
                private_router=LoadPrivateRouter(private_manifest,genesis,regtest);
                if(private_router->RequiresHighIdentity()&&!private_identity->HighAssurance())
                    throw std::runtime_error("High private transport requires ML-DSA-87 financial identities for all counterparties");
                app_config=private_router->ApplicationConfig();
            }
            UniValue private_config;
            if(!private_config.read(app_config))throw std::runtime_error("SwapNet private application configuration");
            config.pushKV("private_transport",private_config);
            config.pushKV("private_recovery_offline",private_recovery_offline);
        }
#else
        if(private_required)throw std::runtime_error("This public build does not include qualified CryptoCore private services");
#endif
        // An unset mode leaves the saved owner choice, or taker on a new journal.
        // Passing a default here would wipe a maker or observe choice on every restart.
        if (args.IsArgSet("-swapnetmode")) {
            const std::string mode = args.GetArg("-swapnetmode", "taker");
            if (mode!="observe" && mode!="taker" && mode!="maker" && mode!="recovery") {
                error = "unknown -swapnetmode";
                LogPrintf("SwapNet: startup failed (%s). No funds were authorized by startup.\n", error);
                return false;
            }
            config.pushKV("market_startup_mode", mode);
        }
        // Chain class comes from local parameters. Startup must not call RPC:
        // the RPC server is still in warmup until this function returns.
        config.pushKV("chain",ChainTypeToString(args.GetChainType()));
        // getswapvalidationinfo reports the build, since the SwapNet source version alone does not change per release.
        config.pushKV("client_version",FormatFullVersion());
        config.pushKV("directory_bootstrap", args.GetBoolArg("-swapnetdirectory", true));
        config.pushKV("directory_url", args.GetArg("-swapneturl", ""));
        config.pushKV("directory_endpoint", args.GetArg("-swapnetendpoint", ""));
        config.pushKV("datadir",fs::PathToString(args.GetDataDirNet()));config.pushKV("wallet",args.GetArg("-swapnetwallet",""));
#ifdef BTX_SWAPNET_CRYPTOCORE
        {
            auto provider=std::make_shared<btx::cryptocore::Provider>(btx::cryptocore::Config::public_test());
            provider->require_healthy();
            if(provider->mode()!=btx::cryptocore::Mode::PublicTest)
                throw std::runtime_error("SwapNet public CryptoCore provider must stay unqualified");
            public_identity=std::make_shared<PublicIdentity>(provider, std::filesystem::path(fs::PathToString(args.GetDataDirNet())) / "swapnet-public-identity");
            const auto digest=provider->hash(btx::cryptocore::Digest::Sha384,btx::cryptocore::bytes_of(genesis));
            std::string digest_hex;digest_hex.reserve(digest.size()*2);
            static constexpr char kHex[]="0123456789abcdef";
            for(auto byte:digest){digest_hex.push_back(kHex[byte>>4]);digest_hex.push_back(kHex[byte&15]);}
            config.pushKV("cryptocore_active",true);
            config.pushKV("cryptocore_mode","PUBLIC_TEST");
            config.pushKV("cryptocore_network_sha384",digest_hex);
        }
#endif
        try {
            btx::p2p::StartRuntime(genesis, args.GetDataDirNet() / "shared-p2p", GetRandHash().GetHex());
        } catch (const std::exception& e) {
            // A path that can be shortened does not throw. One that still does
            // not fit stops startup. Other control-plane errors stay non-fatal.
            if (std::string(e.what()).find("does not fit in sun_path") != std::string::npos) {
                btx::p2p::StopRuntime();
                error = e.what();
                LogPrintf("SwapNet: startup failed (%s). No funds were authorized by startup.\n", error);
                return false;
            }
            LogPrintf("SwapNet: shared control plane did not start (%s). Peer discovery continues. No funds were authorized by startup.\n", e.what());
        }
        Callbacks callbacks;
#ifdef BTX_SWAPNET_CRYPTOCORE
        callbacks.core=[&node,private_identity,public_identity](const auto& wallet,const auto& method,const auto& params){
            if(method=="_swapnet_private_sign"||method=="_swapnet_private_verify"||method=="_swapnet_private_verify_evidence"){
                if(!wallet.empty()||!private_identity)throw std::runtime_error("qualified private financial signer unavailable");
                return private_identity->Call(method,params);
            }
            if(method=="_swapnet_public_sign"||method=="_swapnet_public_verify"){
                if(!public_identity)throw std::runtime_error("public CryptoCore signer unavailable");
                return public_identity->Call(node,wallet,method,params);
            }
            return CoreCall(node,wallet,method,params);
        };
#else
        callbacks.core=[&node](const auto& wallet,const auto& method,const auto& params){return CoreCall(node,wallet,method,params);};
#endif
#if defined(SWAPNET_WITH_WALLET) && defined(USE_SQLITE)
        auto state = std::make_shared<SQLiteRuntime>(genesis, config.write(), std::move(callbacks));
        std::shared_ptr<Runtime> runtime(state, &state->runtime);
#else
        auto runtime=std::make_shared<Runtime>(genesis,config.write(),std::move(callbacks));
#endif
#ifdef BTX_SWAPNET_CRYPTOCORE
        if(private_router)runtime->SetPrivateRouter(std::move(private_router));
        else if(private_recovery_offline)runtime->Wire().SetPrivateRequired(true);
#endif
        runtime->Start();
        {std::lock_guard<std::mutex> lock(g_mutex);g_owners.clear();for(const auto& user:args.GetArgs("-swapnetowner"))g_owners.insert(user);g_runtime=runtime;g_private_startup_error.clear();}
        LogPrintf("SwapNet: embedded runtime started; discovery enabled; no implicit spending authorization\n");return true;
    } catch (const UniValue& e) {
        btx::p2p::StopRuntime();
        error = e.write();
        LogPrintf("SwapNet: startup failed (%s). No funds were authorized by startup.\n", error);
        return startup_failure();
    } catch (const std::exception& e) {
        btx::p2p::StopRuntime();
        error = e.what();
        LogPrintf("SwapNet: startup failed (%s). No funds were authorized by startup.\n", error);
        return startup_failure();
    } catch (...) {
        btx::p2p::StopRuntime();
        error = "inspect local dependency/wallet/state configuration";
        LogPrintf("SwapNet: startup failed; inspect local dependency/wallet/state configuration. No funds were authorized by startup.\n");
        return startup_failure();
    }
}
void StopNode() {
    std::shared_ptr<Runtime> runtime;
    {std::lock_guard<std::mutex> lock(g_mutex);runtime=std::move(g_runtime);g_private_startup_error.clear();}
    if(runtime) runtime->Stop();
    btx::p2p::StopRuntime();
}
void PeerReady(PeerId peer) {if(auto r=Current())r->Wire().PeerReady(peer,NowMS());}
void PeerClosed(PeerId peer) {if(auto r=Current())r->Wire().PeerClosed(peer);}
bool Receive(PeerId peer,const std::string& command,const std::string& payload) {
    // Payload bytes are not an authenticated identity. Do not reject the peer here.
    // SwapNetAllowlistAdmits runs on route learn when body["identity"] is present.
    if(auto r=Current())return r->Wire().Receive(peer,command,payload,NowMS());
    return false;
}
std::vector<Frame> Drain(PeerId peer) {
    std::vector<Frame> frames;if(auto r=Current())for(int i=0;i<8;++i){auto f=r->Wire().TakeOutboundForPeer(peer,NowMS());if(!f)break;frames.push_back(std::move(*f));}return frames;
}
UniValue ExecuteRPC(const JSONRPCRequest& request,const std::string& method,const UniValue& params) {
    auto runtime=Current();
    if(!runtime){
        bool private_failure,migration_required;
        {std::lock_guard<std::mutex> lock(g_mutex);private_failure=!g_private_startup_error.empty();
         migration_required=g_private_startup_error.find("PRIVATE_MIGRATION_REQUIRED")!=std::string::npos;}
        if(private_failure&&(method=="getswapnetworkinfo"||method=="getswapvalidationinfo")){
            UniValue status(UniValue::VOBJ);status.pushKV("status","PRIVATE_SERVICE_UNAVAILABLE");
            status.pushKV("runtime_active",false);status.pushKV("private_required",true);
            status.pushKV("financial_public_fallback",false);status.pushKV("new_financial_authorization",false);
            status.pushKV("monetary_node_independent",true);status.pushKV("automatic_spend_atoms","0");
            status.pushKV("recovery_worker_active",false);
            status.pushKV("legacy_obligations_recovery_required",migration_required);
            status.pushKV("private_migration",migration_required?"MIGRATION_RECOVERY_REQUIRED":"PREFLIGHT_UNAVAILABLE");
            status.pushKV("recovery_action","Restore qualified endpoints or explicitly restart with -swapnetmode=recovery -swapnetprivaterecoveryoffline=1 using the existing routing scope");
            return status;
        }
        throw JSONRPCError(RPC_MISC_ERROR,private_failure?"SwapNet private service unavailable; monetary validation continues. Inspect getswapnetworkinfo and local logs.":"SwapNet is disabled or not initialized");
    }
    if(!params.isObject())throw JSONRPCError(RPC_INVALID_PARAMETER,"SwapNet request must be an object");
    Auth auth;auth.wallet=RequestWallet(request);
    // An -rpcauth wallet restriction is not a SwapNet owner and cannot name another wallet.
    if (!request.m_wallet_restriction.empty()) {
        if (request.m_wallet_restriction=="-"||(!auth.wallet.empty()&&auth.wallet!=request.m_wallet_restriction))
            throw JSONRPCError(RPC_WALLET_NOT_FOUND,"Wallet restriction does not allow this SwapNet wallet");
        auth.wallet=request.m_wallet_restriction;
    }
    const bool cookie=request.authUser=="__cookie__";
    const bool console=request.authUser.empty()&&request.peerAddr.empty();
    auth.owner=cookie||console;
    {std::lock_guard<std::mutex> lock(g_mutex);auth.owner=auth.owner||g_owners.count(request.authUser)>0;}
    if (!request.m_wallet_restriction.empty()) auth.owner=false;
    if (cookie||console) auth.principal="owner:cookie";
    else {
        if (request.authUser.empty()||request.authUser=="local-owner"||request.authUser.rfind("owner:",0)==0)
            throw JSONRPCError(RPC_INVALID_PARAMETER,"Reserved SwapNet principal");
        auth.principal="rpc:"+request.authUser;
    }
    UniValue reply;
    try {if(!reply.read(runtime->Call(auth,method,params.write())))throw std::runtime_error("Malformed reply");}
    catch(...) {throw JSONRPCError(RPC_MISC_ERROR,"SwapNet runtime failed or request timed out; inspect getswaphealth after restart");}
    if(reply.exists("error")) {
        const auto& e=reply["error"];
        throw JSONRPCError(RPC_MISC_ERROR,e["code"].get_str()+": "+e["message"].get_str());
    }
    return reply["result"];
}
}
