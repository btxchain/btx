// Copyright (c) 2026 The BTX developers. MIT software license.
#include <computenet/node.h>
#include <computenet/identity.h>
#include <computenet/transport.h>
#include <common/args.h>
#include <chainparams.h>
#include <logging.h>
#include <node/context.h>
#include <node/resource_governor.h>
#include <rpc/protocol.h>
#include <rpc/request.h>
#include <util/chaintype.h>
#include <util/fs.h>
#include <set>
#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace computenet {
namespace {
std::mutex g_mutex;
std::shared_ptr<Service> g_service;
std::shared_ptr<Transport> g_transport;
std::set<std::string> g_owners;
std::map<std::string, Id> g_principals;
std::string g_error;
bool g_requested{false};
std::shared_ptr<Transport> Wire() { std::lock_guard lock(g_mutex); return g_transport; }
void PrivateDirectory(const std::filesystem::path& path) {
#ifndef _WIN32
    if (std::filesystem::is_symlink(path)) throw Error(ErrorCode::UnsafePath, "ComputeNet state directory is a symlink");
    const bool made = std::filesystem::create_directory(path);
    if (made && chmod(path.c_str(), 0700)) throw Error(ErrorCode::UnsafePath, "cannot protect ComputeNet state directory");
    struct stat st{};
    if (lstat(path.c_str(), &st) || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 0077)) throw Error(ErrorCode::UnsafePath, "ComputeNet state directory must be owner-private");
#else
    (void)path; throw Error(ErrorCode::SandboxUnavailable, "ComputeNet state integration is unqualified on Windows");
#endif
}
}
void SetupArgs(ArgsManager& args) {
    args.AddArg("-computenet", "Enable the optional CryptoCore ComputeNet control service (default: 0); hosting and wallet authority are separate.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-computenetmanifest=<file>", "Absolute protected CryptoCore identity/vault manifest for ComputeNet. PUBLIC_TEST is regtest-only.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-computenethost", "Explicitly permit configured ComputeNet worker hosting (default: 0). A local policy must also enable hosting.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-computenetworker=<file>", "Absolute installed btx-computed executable path; no shell commands or runtime-selected executables.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-computenetworkersha256=<hex>", "Exact independently provisioned SHA-256 of the installed btx-computed executable.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    args.AddArg("-computenetowner=<rpcuser>", "Authenticated RPC username permitted to change local provider policy. Repeatable; never inferred from request JSON or source IP.", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    args.AddArg("-computenetprincipal=<rpcuser>:<identity>", "Bind an authenticated RPC username to one ComputeNet requester identity for scoped reads. Repeatable.", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
}
void StartNode(node::NodeContext& node) noexcept {
    try {
        const auto& args = *node.args;
        std::set<std::string> owners; for (const auto& owner : args.GetArgs("-computenetowner")) {
            if (owner.empty() || owner.size() > 128) throw Error(ErrorCode::InvalidArgument, "invalid ComputeNet RPC owner"); owners.insert(owner);
        }
        { std::lock_guard lock(g_mutex); g_owners = std::move(owners); g_requested = args.GetBoolArg("-computenet", false); if (!g_requested) return; }
        const auto genesis = ParseId(Params().GenesisBlock().GetHash().GetHex());
        auto identity = LoadLocalIdentity(args.GetArg("-computenetmanifest", ""), genesis, args.GetChainType() == ChainType::REGTEST);
        const auto directory = args.GetDataDirNet() / "computenet";
        PrivateDirectory(directory); PrivateDirectory(directory / "v1"); PrivateDirectory(directory / "v1" / "worker");
        ServiceConfig config; config.ledger.genesis = genesis; config.ledger.provider_identity = identity.identity;
        config.ledger.owner_identity = ParseId(JsonString(identity.options, "owner_identity", 64));
        config.ledger.journal_path = fs::PathToString(directory / "v1" / "ledger.dat");
        config.worker_directory = fs::PathToString(directory / "v1" / "worker"); config.sign = std::move(identity.sign);
        config.allow_hosting = args.GetBoolArg("-computenethost", false);
        config.worker_executable = args.GetArg("-computenetworker", ""); config.worker_sha256 = args.GetArg("-computenetworkersha256", "");
        config.admission_gate = [](const worker::JobRequest&) {
            return node::GlobalResourceGovernor().Permit(node::GovernorJob::HOSTED_COMPUTE).allowed;
        };
        auto service = std::make_shared<Service>(identity.crypto, std::move(config));
        auto& core = btx::p2p::AuthoritativeCore();
        if (!core.Running()) core.Start(Hex(genesis), args.GetDataDirNet() / "shared-p2p");
        auto transport = std::make_shared<Transport>(service, core, identity.private_transport);
        std::weak_ptr<Transport> weak_transport = transport;
        service->SetEmitter([weak_transport](const Envelope& envelope) { if (auto wire = weak_transport.lock()) wire->QueueRecord(envelope); });
        service->SetDirectedEmitter([weak_transport](std::int64_t peer, const Envelope& envelope) {
            if (auto wire = weak_transport.lock()) return wire->QueueToPeer(peer, envelope);
            return false;
        });
        std::map<std::string, Id> principals;
        for (const auto& entry : args.GetArgs("-computenetprincipal")) {
            const auto colon = entry.find(':');
            if (colon == std::string::npos || colon == 0 || colon > 128) throw Error(ErrorCode::InvalidArgument, "invalid ComputeNet principal mapping");
            if (!principals.emplace(entry.substr(0, colon), ParseId(entry.substr(colon + 1))).second) throw Error(ErrorCode::Conflict, "duplicate ComputeNet principal mapping");
        }
        { std::lock_guard lock(g_mutex); g_service = std::move(service); g_transport = std::move(transport); g_principals = std::move(principals); g_error.clear(); }
        LogPrintf("ComputeNet: optional control service started; hosting requires local policy; automatic spending remains zero\n");
    } catch (const std::exception& error) {
        std::lock_guard lock(g_mutex); g_error = "COMPUTENET_STARTUP_FAILED";
        LogPrintf("ComputeNet unavailable (%s); monetary validation continues\n", error.what());
    } catch (...) { std::lock_guard lock(g_mutex); g_error = "COMPUTENET_STARTUP_FAILED"; }
}
void StopNode() noexcept {
    std::shared_ptr<Service> service; std::shared_ptr<Transport> transport;
    { std::lock_guard lock(g_mutex); service = std::move(g_service); transport = std::move(g_transport); }
    if (service) service->Stop(); if (transport) transport->Stop();
}
bool LocalOwner(const std::string& user) {
    std::lock_guard lock(g_mutex);
    return g_owners.contains(user);
}
void VerifyEnvelope(const Envelope& envelope) {
    std::shared_ptr<Service> service;
    { std::lock_guard lock(g_mutex); service = g_service; }
    if (service) {
        service->Crypto()->Verify(envelope, service->Genesis(), EpochMs());
        return;
    }
    const auto genesis = ParseId(Params().GenesisBlock().GetHash().GetHex());
    auto provider = std::make_shared<btx::cryptocore::Provider>(btx::cryptocore::Config::public_test());
    CryptoContext verifier(std::move(provider), /*allow_public_test=*/true);
    verifier.Verify(envelope, genesis, EpochMs());
}
UniValue ExecuteRPC(const JSONRPCRequest& request, const std::string& method, const UniValue& parameters) {
    std::shared_ptr<Service> service; std::shared_ptr<Transport> transport; Caller caller; std::string error; bool requested;
    { std::lock_guard lock(g_mutex); service = g_service; transport = g_transport; error = g_error; requested = g_requested;
      caller.owner = g_owners.contains(request.authUser); auto found = g_principals.find(request.authUser); if (found != g_principals.end()) caller.identity = found->second; }
    if (!service) {
        if (method == "getcomputenetstatus" || method == "getcomputenetcapabilities") {
            try {
                StrictObject(parameters, {});
            } catch (const Error& error_value) {
                throw JSONRPCError(RPC_INVALID_PARAMETER, std::string(ErrorName(error_value.code())) + ": " + error_value.what());
            }
            UniValue out(UniValue::VOBJ); out.pushKV("protocol_version", 1); out.pushKV("enabled", false);
            out.pushKV("status", requested ? "UNAVAILABLE" : "DISABLED"); out.pushKV("error", error); out.pushKV("hosting_enabled", false);
            out.pushKV("automatic_spend_atoms", "0"); out.pushKV("settlement_qualified", false); return out;
        }
        throw JSONRPCError(RPC_MISC_ERROR, "COMPUTENET_UNAVAILABLE: inspect getcomputenetstatus");
    }
    try {
        auto result = service->Execute(method, parameters, caller);
        if (transport && (method == "getcomputenetstatus" || method == "getcomputenetcapabilities")) result.pushKV("transport", transport->Status());
        return result;
    } catch (const Error& error_value) { throw JSONRPCError(RPC_INVALID_PARAMETER, std::string(ErrorName(error_value.code())) + ": " + error_value.what()); }
    catch (const worker::WorkerError& worker_error) { throw JSONRPCError(RPC_MISC_ERROR, worker_error.Code() + ": " + worker_error.what()); }
    catch (const std::exception&) { throw JSONRPCError(RPC_MISC_ERROR, "COMPUTENET_OPERATION_FAILED: inspect local service status"); }
}
bool KnownCommand(const std::string& command) { return Transport::KnownCommand(command); }
void PeerReady(std::int64_t peer, const std::string& netgroup) { try { if (auto wire = Wire()) wire->PeerReady(peer, netgroup); } catch (...) {} }
void PeerClosed(std::int64_t peer) { try { if (auto wire = Wire()) wire->PeerClosed(peer); } catch (...) {} }
bool Receive(std::int64_t peer, const std::string& command, std::vector<std::uint8_t> payload) {
    try { if (auto wire = Wire()) return wire->Receive(peer, command, std::move(payload)); } catch (...) {} return false;
}
std::vector<NodeFrame> Drain(std::int64_t peer) {
    std::vector<NodeFrame> frames;
    try { if (auto wire = Wire()) for (auto& frame : wire->Drain(peer)) frames.push_back({std::move(frame.command), std::move(frame.payload)}); } catch (...) {}
    return frames;
}
} // namespace computenet
