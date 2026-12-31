// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying file COPYING.
#ifndef BITCOIN_MODELNET_NATIVE_DISCOVERY_H
#define BITCOIN_MODELNET_NATIVE_DISCOVERY_H

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace modelnet {

/** A link-scoped hint only. A beacon cannot authorize work, storage, or a spend. */
struct LanBeacon {
    std::string network;
    uint16_t port{0};
    std::array<unsigned char, 16> instance{};
};

inline constexpr uint16_t MODEL_LAN_DISCOVERY_PORT = 29448;
inline constexpr size_t MODEL_LAN_BEACON_SIZE = 48;
inline constexpr int64_t MODEL_LAN_HINT_TTL_MS = 30000;
inline constexpr size_t MODEL_LAN_MAX_HINTS = 64;
inline constexpr int64_t MODEL_LAN_INTERFACE_CHECK_MS = 10000;

/** An IPv4 interface that discovery may use. Addresses are in network byte order. */
struct LanInterface {
    uint32_t address;
    uint32_t netmask;
    unsigned int index;
};

bool EncodeLanBeacon(const LanBeacon&, std::array<unsigned char, MODEL_LAN_BEACON_SIZE>&);
bool DecodeLanBeacon(const unsigned char*, size_t, const std::string& network, LanBeacon&);
bool LanHintSourceAllowed(const std::string& numeric_ipv4);

/** Bounded, expiring hints. No address is admitted to monetary AddrMan. */
class LanHintBook {
public:
    bool Observe(const std::string& source, const LanBeacon&, int64_t now_ms);
    std::vector<std::string> Endpoints(int64_t now_ms);
    void Clear();
private:
    std::mutex m_mutex;
    std::map<std::string, int64_t> m_seen;
};

/**
 * Native IPv4 multicast discovery. Called by the existing model helper loop.
 * Packets contain a chain name, model transport port, and per-start nonce only.
 * The dial address is always recvfrom's source; no packet-supplied hostname/IP.
 * Every candidate still has to complete strict PQ1 and transport pin checks.
 * Tick() reads the interfaces again every MODEL_LAN_INTERFACE_CHECK_MS, so a
 * host that gets its network later, or another address, is found as well.
 */
class NativeLanDiscovery {
public:
    using InterfaceSource = std::function<std::vector<LanInterface>(const std::string& bind_host)>;
    NativeLanDiscovery() = default;
    explicit NativeLanDiscovery(InterfaceSource source) : m_source{std::move(source)} {}
    ~NativeLanDiscovery();
    NativeLanDiscovery(const NativeLanDiscovery&) = delete;
    NativeLanDiscovery& operator=(const NativeLanDiscovery&) = delete;
    bool Open(const std::string& network, const std::string& bind_host, uint16_t model_port, std::string& err);
    void Tick();
    /** Start again if the interfaces changed, or if discovery could not start. */
    void CheckInterfaces(int64_t now_ms);
    void Close();
    std::vector<std::string> Endpoints();
    bool IsOpen() const { return m_open; }
    /** Why discovery is not running, or empty. */
    std::string Error();
private:
    bool Start(std::string& err);
    void Stop();
    std::vector<LanInterface> CurrentInterfaces() const;

    InterfaceSource m_source;
    intptr_t m_fd{-1};
    std::atomic<bool> m_open{false};
    std::string m_bind_host;
    std::vector<LanInterface> m_found; //!< what the last start was based on
    bool m_configured{false};
    int64_t m_last_check{-1};
    std::mutex m_error_mutex;
    std::string m_error;
    LanBeacon m_self;
    struct Interface {
        uint32_t address;
        unsigned int index;
    };
    std::vector<Interface> m_interfaces;
    LanHintBook m_hints;
    int64_t m_last_announce{-1};
};

} // namespace modelnet
#endif
