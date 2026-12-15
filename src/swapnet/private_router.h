// Copyright (c) 2026 The BTX developers. MIT license.
#ifndef BTX_SWAPNET_PRIVATE_ROUTER_H
#define BTX_SWAPNET_PRIVATE_ROUTER_H
#include <btx/cryptocore/tls.hpp>
#include <swapnet/transport.h>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>
namespace swapnet {
// Synthetic IDs are never monetary peer IDs and never enter AddrMan/BanMan.
inline constexpr PeerId PRIVATE_PEER_BASE = PeerId{1} << 52;
struct PrivateEndpoint {
    PeerId peer{0};
    std::string identity;
    std::string ip;
    std::uint16_t port{0};
    bool listen{false};
    std::shared_ptr<btx::cryptocore::TlsContext> context;
    std::shared_ptr<btx::cryptocore::TrustStore> trust;
    // Revalidates qualification and durable revocation on every session and
    // before each application exchange. Returns current authenticated identity.
    std::function<btx::cryptocore::Enrollment()> refresh;
};
struct PrivateStats {
    std::size_t configured{0}, connected{0}, inbound{0}, outbound{0};
    std::uint64_t reconnects{0}, rejected{0};
    bool running{false};
};
class PrivateRouter final {
public:
    PrivateRouter(std::string network, std::string local_identity,
                  std::vector<PrivateEndpoint> endpoints, std::string settlement_policy_json = "");
    ~PrivateRouter();
    PrivateRouter(const PrivateRouter&) = delete;
    PrivateRouter& operator=(const PrivateRouter&) = delete;
    // Synchronously validates every endpoint and binds every listener before
    // becoming ready. No ordinary transport fallback exists after selection.
    void Start();
    void Stop();
    bool Send(PeerId, const std::string& command, const std::string& payload);
    std::optional<Frame> TakeInbound();
    std::vector<PeerId> AdmittedPeers() const;
    PrivateStats GetStats() const;
    std::string ApplicationConfig() const;
    bool RequiresHighIdentity() const;
    static bool IsPrivatePeer(PeerId peer) { return peer >= PRIVATE_PEER_BASE; }
    static bool FinancialCommand(const std::string& command);
    // Both incoming and outgoing boundaries bind signed envelope identities to
    // the enrolled TLS counterpart, excluding intermediary financial relays.
    static bool EnvelopeScope(const std::string& network, const std::string& sender,
                              const std::string& recipient, const std::string& command,
                              const std::string& payload);
private:
    struct Impl;
    std::unique_ptr<Impl> m;
};
// Explicit offline recovery reads the administrator's identity/routing scope
// without opening a provider or socket. The caller must lock recovery mode and
// refuse financial messages on public transport before running the engine.
std::string LoadPrivateRecoveryConfig(const std::string& manifest_file,
                                      const std::string& network, bool is_regtest);
// Only PUBLIC_TEST on a locally selected regtest chain; approved manifests on
// all other networks. Every file location is explicitly provisioned and checked.
std::shared_ptr<PrivateRouter> LoadPrivateRouter(const std::string& manifest_file,
                                               const std::string& network,
                                               bool is_regtest);
}
#endif
