// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <modelnet/model_nat.h>

#include <common/netif.h>
#include <common/pcp.h>
#include <netaddress.h>
#include <netbase.h>
#include <random.h>
#include <util/sock.h>
#include <util/strencodings.h>
#include <util/threadinterrupt.h>

#include <algorithm>
#include <arpa/inet.h>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <netinet/in.h>
#include <optional>
#include <string_view>
#include <vector>

namespace modelnet {
namespace {

const uint16_t kForbidden[] = {
    8332, 18332, 18443, 18444, 28332, 28333, 8333, 18333, 38332, 38333,
    18766, 18445, 8334, 28334,
    19334, 19335, 19443, 19444,
    29334, 29335, 48332, 48333,
};

bool ParseHostPort(const std::string& in, std::string& host, uint16_t& port)
{
    const auto colon = in.rfind(':');
    if (colon == std::string::npos || colon == 0) return false;
    host = in.substr(0, colon);
    if (!host.empty() && host.front() == '[' && host.back() == ']') {
        host = host.substr(1, host.size() - 2);
    }
    try {
        const int p = std::stoi(in.substr(colon + 1));
        if (p <= 0 || p > 65535) return false;
        port = static_cast<uint16_t>(p);
    } catch (...) {
        return false;
    }
    return !host.empty();
}

} // namespace

bool IsForbiddenControlPort(uint16_t port)
{
    if (port == 0) return true;
    for (uint16_t p : kForbidden) {
        if (p == port) return true;
    }
    return false;
}

bool SplitListenBind(const std::string& bind, std::string& host, uint16_t& port)
{
    return ParseHostPort(bind, host, port);
}

bool IsForbiddenControlEndpoint(const std::string& endpoint, std::string& err)
{
    std::string host;
    uint16_t port = 0;
    if (!ParseHostPort(endpoint, host, port)) {
        err = "bad endpoint";
        return true;
    }
    if (IsForbiddenControlPort(port)) {
        err = "control-plane port";
        return true;
    }
    // Hidden/attestor/wallet cookie paths never belong here.
    if (endpoint.find("cookie") != std::string::npos ||
        endpoint.find("wallet") != std::string::npos ||
        endpoint.find(".cookie") != std::string::npos) {
        err = "wallet path";
        return true;
    }
    return false;
}

bool IsForbiddenRelayAddr(const CNetAddr& addr)
{
    if (!addr.IsValid()) return false;
    if (addr.IsLocal() || addr.IsInternal() || addr.IsBindAny()) return true;
    if (addr.IsRFC1918() || addr.IsRFC2544() || addr.IsRFC3927() || addr.IsRFC4193() ||
        addr.IsRFC6598()) {
        return true;
    }
    return false;
}

bool IsForbiddenOutboundDialAddr(const CNetAddr& addr)
{
    if (!addr.IsValid()) return false;
    if (addr.IsLocal() || addr.IsInternal() || addr.IsBindAny()) return true;
    if (addr.IsRFC2544() || addr.IsRFC3927() || addr.IsRFC4193() || addr.IsRFC4862() ||
        addr.IsRFC6598()) {
        return true;
    }
    return false;
}

bool IsForbiddenRelayEndpoint(const std::string& endpoint, std::string& err)
{
    if (IsForbiddenControlEndpoint(endpoint, err)) return true;
    std::string host;
    uint16_t port = 0;
    if (!ParseHostPort(endpoint, host, port)) {
        err = "bad endpoint";
        return true;
    }
    const CService numeric = LookupNumeric(host, port);
    if (!numeric.IsValid()) {
        err = "endpoint must be numeric host:port";
        return true;
    }
    if (IsForbiddenRelayAddr(numeric)) {
        err = "non-public relay target";
        return true;
    }
    return false;
}

namespace {

/** Hands the descriptor of a connected Sock to code that works on raw fds. */
class DetachableSock : public Sock
{
public:
    explicit DetachableSock(Sock&& sock) : Sock{std::move(sock)} {}
    using Sock::operator=;

    SOCKET Detach()
    {
        const SOCKET s{m_socket};
        m_socket = INVALID_SOCKET;
        return s;
    }
};

bool IsOnionName(const std::string& host)
{
    constexpr std::string_view suffix{".onion"};
    return host.size() > suffix.size() && ToLower(std::string_view{host}.substr(host.size() - suffix.size())) == suffix;
}

} // namespace

bool ApplyModelOutboundArgs(const std::vector<std::string>& proxies, bool randomize_credentials,
                            const std::vector<std::string>& onlynets, std::string& err)
{
    for (const std::string& value : proxies) {
        const auto eq{value.rfind('=')};
        const std::string addr{value.substr(0, eq)};
        const std::string net{eq == std::string::npos ? "" : ToLower(value.substr(eq + 1))};
        Proxy proxy;
        if (IsUnixSocketPath(addr)) {
            proxy = Proxy{addr, randomize_credentials};
        } else if (const auto service{Lookup(addr, 9050, /*fAllowLookup=*/false)}) {
            proxy = Proxy{*service, randomize_credentials};
        }
        if (!proxy.IsValid()) {
            err = "invalid -modelproxy: " + value;
            return false;
        }
        if (net == "name") {
            SetNameProxy(proxy);
            continue;
        }
        const Network network{ParseNetwork(net)};
        if (network != NET_IPV4 && network != NET_IPV6 && network != NET_ONION) {
            err = "invalid -modelproxy network: " + value;
            return false;
        }
        SetProxy(network, proxy);
    }
    std::vector<Network> reachable;
    for (const std::string& name : onlynets) {
        reachable.push_back(ParseNetwork(name));
        if (reachable.back() == NET_UNROUTABLE) {
            err = "invalid -modelonlynet: " + name;
            return false;
        }
    }
    if (!reachable.empty()) {
        g_reachable_nets.RemoveAll();
        for (const Network network : reachable) g_reachable_nets.Add(network);
    }
    return true;
}

Network ModelOnlynetNetwork(const CNetAddr& addr)
{
    if (addr.IsIPv4()) return NET_IPV4;
    if (addr.IsIPv6()) return NET_IPV6;
    return addr.GetNetwork();
}

ModelDialRoute RouteModelDial(const std::string& host, bool manual, Proxy& proxy, std::optional<CNetAddr>& numeric,
                              std::string& err)
{
    numeric.reset();
    if (const auto addr{LookupHost(host, /*fAllowLookup=*/false)}) numeric = *addr;
    if (!numeric && !IsOnionName(host)) {
        if (!manual && !g_reachable_nets.Contains(NET_IPV4) && !g_reachable_nets.Contains(NET_IPV6)) {
            err = "network not reachable (-onlynet)";
            return ModelDialRoute::REFUSED;
        }
        return GetNameProxy(proxy) ? ModelDialRoute::PROXY : ModelDialRoute::DIRECT;
    }
    // An unparseable .onion name is still an onion host: never handed to the resolver.
    const Network net{numeric ? numeric->GetNetwork() : NET_ONION};
    if (!manual && !g_reachable_nets.Contains(numeric ? ModelOnlynetNetwork(*numeric) : NET_ONION)) {
        err = "network not reachable (-onlynet)";
        return ModelDialRoute::REFUSED;
    }
    if (GetProxy(net, proxy)) return ModelDialRoute::PROXY;
    if (net == NET_ONION || net == NET_I2P) {
        err = "no proxy for this network (-proxy, -onion)";
        return ModelDialRoute::REFUSED;
    }
    return ModelDialRoute::DIRECT;
}

int ConnectModelThroughProxy(const Proxy& proxy, const std::string& host, uint16_t port, std::string& err)
{
    bool proxy_failed{false};
    std::unique_ptr<Sock> sock{ConnectThroughProxy(proxy, host, port, proxy_failed)};
    if (!sock) {
        err = proxy_failed ? "proxy connect failed" : "proxy could not reach peer";
        return -1;
    }
    return static_cast<int>(DetachableSock{std::move(*sock)}.Detach());
}

bool MappingWouldExposeControlPlane(uint16_t port)
{
    return IsForbiddenControlPort(port);
}

bool MayAdvertiseModelHost(bool operator_host, bool mapping_ok, bool loopback_only)
{
    if (!operator_host) return false;
    if (loopback_only) return false;
    return mapping_ok;
}

bool MappingRenewalDue(int64_t now_ms, int64_t created_ms, int64_t lifetime_ms)
{
    if (lifetime_ms <= 0) return true;
    const int64_t renew_at = created_ms + lifetime_ms - std::min(MODEL_MAP_RENEW_BEFORE_MS, lifetime_ms / 2);
    return now_ms >= renew_at;
}

const char* ModelNatStatusName(ModelNatStatus s)
{
    switch (s) {
    case ModelNatStatus::LOOPBACK: return "loopback";
    case ModelNatStatus::UNMAPPED: return "unmapped";
    case ModelNatStatus::MAPPED: return "mapped";
    case ModelNatStatus::DISABLED: return "disabled";
    case ModelNatStatus::UNKNOWN:
    default: return "unknown";
    }
}

ModelMapResult AttemptModelPortMap(const std::string& bind, bool enable, const ModelMapResult* renew)
{
    ModelMapResult r;
    if (!enable || bind.empty()) {
        r.status = ModelNatStatus::DISABLED;
        return r;
    }
    std::string host;
    uint16_t port = 0;
    if (!SplitListenBind(bind, host, port)) {
        r.status = ModelNatStatus::UNMAPPED;
        r.error = "bad bind";
        return r;
    }
    if (MappingWouldExposeControlPlane(port)) {
        r.status = ModelNatStatus::UNMAPPED;
        r.error = "refusing to map control-plane port";
        return r;
    }
    const bool lab = std::getenv("BTX_MODEL_PCP_LAB") != nullptr;
    if (!lab && (host == "127.0.0.1" || host == "::1" || host == "localhost")) {
        r.status = ModelNatStatus::LOOPBACK;
        return r;
    }
    CThreadInterrupt interrupt;
    std::optional<CNetAddr> gw4;
    if (const char* lab_gw = std::getenv("BTX_MODEL_PCP_GATEWAY"); lab_gw && lab_gw[0] != '\0') {
        struct in_addr a{};
        if (inet_pton(AF_INET, lab_gw, &a) == 1) {
            gw4 = CNetAddr(a);
        }
    } else {
        gw4 = QueryDefaultGateway(NET_IPV4);
    }
    if (!gw4) {
        r.status = ModelNatStatus::UNMAPPED;
        r.error = "no default gateway";
        return r;
    }
    PCPMappingNonce nonce{};
    if (renew && renew->owned_mapping && renew->pcp) nonce = renew->nonce;
    else GetRandBytes(nonce);
    const auto granted = [&](const MappingResult& mapping, bool pcp) {
        r.status = ModelNatStatus::MAPPED;
        r.external = mapping.external.ToStringAddrPort();
        r.mapped_port = mapping.external.GetPort();
        r.owned_mapping = true;
        r.internal_port = port;
        r.pcp = pcp;
        r.nonce = nonce;
        r.lifetime_ms = int64_t{mapping.lifetime} * 1000;
    };
    struct in_addr inaddr_any;
    inaddr_any.s_addr = htonl(INADDR_ANY);
    auto mapped = PCPRequestPortMap(nonce, *gw4, CNetAddr(inaddr_any), port, /*lifetime=*/3600, interrupt, /*num_tries=*/1,
                                    std::chrono::milliseconds(400));
    if (MappingResult* ok = std::get_if<MappingResult>(&mapped)) {
        granted(*ok, /*pcp=*/true);
        return r;
    }
    auto np = NATPMPRequestPortMap(*gw4, port, 3600, interrupt, 1, std::chrono::milliseconds(400));
    if (MappingResult* ok = std::get_if<MappingResult>(&np)) {
        granted(*ok, /*pcp=*/false);
        return r;
    }
    r.status = ModelNatStatus::UNMAPPED;
    r.error = "pcp/nat-pmp failed";
    return r;
}

void ReleaseModelPortMap(ModelMapResult& mapping)
{
    if (!mapping.owned_mapping || mapping.internal_port == 0) {
        mapping = {};
        return;
    }
    CThreadInterrupt interrupt;
    std::optional<CNetAddr> gw4;
    if (const char* lab_gw = std::getenv("BTX_MODEL_PCP_GATEWAY"); lab_gw && lab_gw[0] != '\0') {
        struct in_addr a{};
        if (inet_pton(AF_INET, lab_gw, &a) == 1) {
            gw4 = CNetAddr(a);
        }
    } else {
        gw4 = QueryDefaultGateway(NET_IPV4);
    }
    // Both protocols name a mapping by its internal port.
    if (gw4 && mapping.pcp) {
        struct in_addr inaddr_any;
        inaddr_any.s_addr = htonl(INADDR_ANY);
        (void)PCPRequestPortMap(mapping.nonce, *gw4, CNetAddr(inaddr_any), mapping.internal_port, /*lifetime=*/0,
                                interrupt, 1, std::chrono::milliseconds(200));
    } else if (gw4) {
        (void)NATPMPRequestPortMap(*gw4, mapping.internal_port, /*lifetime=*/0, interrupt, 1,
                                    std::chrono::milliseconds(200));
    }
    mapping = {};
}

bool ValidateRelayConnect(const RelayConnectRequest& req, bool relay_enabled, std::string& err)
{
    if (!relay_enabled) {
        err = "relay disabled";
        return false;
    }
    if (req.reservation_id.empty()) {
        err = "reservation required";
        return false;
    }
    if (IsForbiddenRelayEndpoint(req.endpoint, err)) return false;
    if (!req.expected_service_id.empty() && !req.presented_service_id.empty() &&
        req.expected_service_id != req.presented_service_id) {
        err = "identity mismatch";
        return false;
    }
    return true;
}

bool ModelDnsNameAllowed(const std::string& seed)
{
    if (seed.empty() || seed.size() > 253) return false;
    std::string name = seed;
    if (name.back() == '.') name.pop_back();
    if (name.empty() || name.front() == '.' || name.back() == '.') return false;
    bool has_alpha = false;
    for (unsigned char c : name) {
        if (c == '.') continue;
        if (c >= '0' && c <= '9') continue;
        if (c == '-') continue;
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
            has_alpha = true;
            continue;
        }
        return false;
    }
    return has_alpha;
}

std::vector<std::string> ModelContactsFromDnsSeeds(const std::vector<std::string>& seeds, uint16_t port,
                                                   const ModelDnsLookup& lookup)
{
    std::vector<std::string> out;
    if (!lookup || seeds.empty()) return out;
    for (const auto& seed : seeds) {
        std::string name = seed;
        if (!name.empty() && name.back() == '.') name.pop_back();
        if (!ModelDnsNameAllowed(name)) continue;
        for (const auto& addr : lookup(name)) {
            if (!addr.IsValid() || addr.IsBindAny() || addr.IsLocal()) continue;
            if (addr.IsIPv6()) {
                out.push_back("[" + addr.ToStringAddr() + "]:" + std::to_string(port));
            } else {
                out.push_back(addr.ToStringAddr() + ":" + std::to_string(port));
            }
        }
    }
    return out;
}

bool ValidateRendezvous(const std::string& endpoint, const std::string& expected_id,
                         const std::string& presented_id, std::string& err)
{
    if (IsForbiddenControlEndpoint(endpoint, err)) return false;
    if (!expected_id.empty() && !presented_id.empty() && expected_id != presented_id) {
        err = "identity mismatch";
        return false;
    }
    return true;
}

} // namespace modelnet
