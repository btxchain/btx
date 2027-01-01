// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#ifndef BITCOIN_MODELNET_MODEL_NAT_H
#define BITCOIN_MODELNET_MODEL_NAT_H

#include <common/pcp.h>
#include <netaddress.h>

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

class Proxy;

namespace modelnet {

constexpr uint16_t DEFAULT_MODEL_PORT = 29447;

enum class ModelNatStatus {
    UNKNOWN = 0,
    LOOPBACK = 1,
    UNMAPPED = 2,
    MAPPED = 3,
    DISABLED = 4,
};

struct ModelMapResult {
    ModelNatStatus status{ModelNatStatus::UNKNOWN};
    std::string external;
    uint16_t mapped_port{0};
    bool owned_mapping{false};
    std::string error;
    //! What renewing and removing an owned mapping have to repeat.
    uint16_t internal_port{0};
    bool pcp{false};
    PCPMappingNonce nonce{};
    int64_t lifetime_ms{0}; //!< as granted, can be shorter than asked for
};

/** Wallet / monetary RPC / attestor control — never mapped, never PEX'd. */
bool IsForbiddenControlPort(uint16_t port);
bool IsForbiddenControlEndpoint(const std::string& endpoint, std::string& err);
bool IsForbiddenRelayAddr(const CNetAddr& addr);
bool IsForbiddenOutboundDialAddr(const CNetAddr& addr);
bool IsForbiddenRelayEndpoint(const std::string& endpoint, std::string& err);
bool SplitListenBind(const std::string& bind, std::string& host, uint16_t& port);

/**
 * Take btxd's outbound network settings: -modelproxy=<proxy>=<ipv4|ipv6|onion|name>
 * (the proxies btxd uses for its own peers) and -modelonlynet=<net> (btxd's
 * -onlynet). Without them every network is reachable and dialed directly.
 */
bool ApplyModelOutboundArgs(const std::vector<std::string>& proxies, bool randomize_credentials,
                            const std::vector<std::string>& onlynets, std::string& err);

enum class ModelDialRoute {
    DIRECT,
    PROXY,
    REFUSED,
};

/**
 * How to reach a model peer host, by the rules btxd applies to its own peers:
 * through the proxy for the host's network (a name through the name proxy, so
 * it is never resolved locally), directly when that network has no proxy
 * (local and private addresses included), never for an onion host without a
 * proxy. -onlynet limits automatic dials; a `manual` dial to a peer the
 * operator named (-modelpeer, addmodelnode) is not limited by it, like
 * -addnode. `numeric` is the parsed address of an IP or onion host.
 */
ModelDialRoute RouteModelDial(const std::string& host, bool manual, Proxy& proxy, std::optional<CNetAddr>& numeric,
                              std::string& err);

/**
 * The -onlynet network of a model peer address. A local or private IPv4/IPv6
 * address (a LAN peer) counts as IPv4/IPv6, so -onlynet=ipv4 keeps LAN peers
 * and -onlynet=onion still refuses them.
 */
Network ModelOnlynetNetwork(const CNetAddr& addr);

/** Connect to host:port through a SOCKS5 proxy. Returns a connected fd the caller owns, or -1. */
int ConnectModelThroughProxy(const Proxy& proxy, const std::string& host, uint16_t port, std::string& err);

/** DNS name only: rejects empty strings, IPv4/IPv6 literals, and anything that is not a hostname. */
bool ModelDnsNameAllowed(const std::string& seed);

/** Turn model-plane DNS seeds into host:port contacts. An empty seed list does not call `lookup`. */
using ModelDnsLookup = std::function<std::vector<CNetAddr>(const std::string& dns_name)>;
std::vector<std::string> ModelContactsFromDnsSeeds(const std::vector<std::string>& seeds, uint16_t port,
                                                   const ModelDnsLookup& lookup);

bool MappingWouldExposeControlPlane(uint16_t port);
bool MayAdvertiseModelHost(bool operator_host, bool mapping_ok, bool loopback_only);
/** Renew before expiry. Failure to map never blocks helper startup. */
bool MappingRenewalDue(int64_t now_ms, int64_t created_ms, int64_t lifetime_ms);
constexpr int64_t MODEL_MAP_LIFETIME_MS = 3600 * 1000;
constexpr int64_t MODEL_MAP_RENEW_BEFORE_MS = 5 * 60 * 1000;
/** Pause after a renewal that the gateway did not grant. */
constexpr int64_t MODEL_MAP_RETRY_MS = 60 * 1000;

const char* ModelNatStatusName(ModelNatStatus s);

/**
 * Attempt PCP/NAT-PMP for the model-plane port only. Never GetListenPort().
 * Failure is fail-soft: helper stays unix+listen, advertised_host stays false.
 * To renew, pass the mapping to keep: PCP refuses another nonce for its port.
 */
ModelMapResult AttemptModelPortMap(const std::string& bind, bool enable, const ModelMapResult* renew = nullptr);
/** Lifetime 0 delete if we created the mapping. */
void ReleaseModelPortMap(ModelMapResult& mapping);

struct RelayConnectRequest {
    std::string endpoint;
    std::string expected_service_id;
    std::string presented_service_id;
    std::string reservation_id;
};

bool ValidateRelayConnect(const RelayConnectRequest& req, bool relay_enabled, std::string& err);
bool ValidateRendezvous(const std::string& endpoint, const std::string& expected_id,
                        const std::string& presented_id, std::string& err);

} // namespace modelnet

#endif // BITCOIN_MODELNET_MODEL_NAT_H
