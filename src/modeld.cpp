// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <chainparams.h>
#include <clientversion.h>
#include <modelnet/auto_storage.h>
#include <modelnet/helper.h>
#include <modelnet/model_nat.h>
#include <modelnet/policy.h>
#include <modelnet/profile.h>
#include <modelnet/resource_uri.h>
#include <modelnet/transport_pq.h>
#include <util/chaintype.h>
#include <util/translation.h>

#include <openssl/crypto.h>

#ifndef WIN32
#include <sys/stat.h>
#endif

#include <atomic>
#include <csignal>
#include <cstdlib>
#include <iostream>
#include <string>
#include <vector>

const TranslateFn G_TRANSLATION_FUN{nullptr};

static std::atomic<bool> g_stop{false};

static void OnSignal(int)
{
    g_stop.store(true);
}

static void Usage()
{
    std::cerr <<
        "btx-modeld — BTX Native Model Network helper (" << FormatFullVersion() << ")\n"
        "\n"
        "Inference is local after a model is acquired. This process is not a remote\n"
        "inference marketplace and has no monetary consensus authority.\n"
        "If this process exits, monetary BTX continues independently.\n"
        "\n"
        "BTX MUST NOT autonomously retrieve arbitrary advertised models. Once the\n"
        "operator allocates a storage budget and a user retrieves a qualified public\n"
        "model, the default policy retains and re-advertises it (demand propagation).\n"
        "Configured -modelpeer catalogs are followed automatically (quota-limited).\n"
        "Arbitrary advertised models are not fetched. Rare-network fetches still\n"
        "require -modelpreserverare=1.\n"
        "\n"
        "  -decode=<uri>          decode a btx:// resource and exit\n"
        "  -modeldir=<dir>        catalog/store directory (never wallet/chainstate)\n"
        "  -modelstorage=<size>  payload quota: auto (default), 0, 80GiB. Alias: -modelcache\n"
        "  -modelcache=<size>   alias of -modelstorage; packaged default auto\n"
        "  -modelstorageautocap=<size>  AUTO hard cap (default 512GiB)\n"
        "  -modelfreespacereserve=<size>  AUTO free-space reserve override\n"
        "  -modelseed=auto|manual|off  default auto (demand-seed after import/getmodel)\n"
        "  -modelseedupondownload=0|1  B0 alias of -modelseed=off|auto; not a second opt-in\n"
        "  -modelpreserverare     fetch qualified under-replicated models into spare quota\n"
        "  -modelfollowpeers=0|1  follow FREE catalogs of -modelpeer / PEX contacts (default 1)\n"
        "  -modellandiscovery=0|1  discover model transport on private LAN interfaces (default 1)\n"
        "  -modeluploadlimit=<bps>  aggregate serving cap (0 = connection ceilings only)\n"
        "  -modelwatch=<dir>    auto-host GGUF/SafeTensors/EXL3 dropped in this directory\n"
        "  -modelallowencrypted   allow preserve-rare of unqualified ciphertext\n"
        "  -modelbind=<ip:port>  PQ1 TLS listen address (empty = unix RPC only)\n"
        "  -modelnatpmp=0|1     map the PQ1 port with PCP/NAT-PMP (default 1)\n"
        "  -modelexternalip=<ip>  public address peers can reach this host at, announced with the\n"
        "                        -modelbind port when that listens on all interfaces (repeatable;\n"
        "                        btxd passes its -externalip and discovered public addresses)\n"
        "  -modelrpcsocket=<path> unix JSON-RPC socket\n"
        "  -modeltransport=pq1  only accepted value; anything else fail-closes\n"
        "  -modelcryptomanifest=<file>  explicit enrolled approved PQ1 and AES-GCM storage profile\n"
        "  -modeltlscert=<file>  self-signed ML-DSA certificate (public PQ1 only)\n"
        "  -modeltlskey=<file>   matching private key\n"
        "  -modelpeer=<host:port>  model-plane bootstrap contact (repeatable)\n"
        "  -modelseednode=<host:port>  alias of -modelpeer\n"
        "  -modelproxy=<proxy>=<ipv4|ipv6|onion|name>  dial peers of that network through\n"
        "                        this SOCKS5 proxy (repeatable; btxd passes its -proxy/-onion)\n"
        "  -modelproxyrandomize=0|1  random proxy credentials per connection (default 1)\n"
        "  -modelonlynet=<net>   dial only peers on these networks (repeatable; btxd -onlynet)\n"
        "  -modelrelay            CPU-only discovery relay (no GPU, no wallet)\n"
        "  -modelhost=auto|1|0   serve seeded artifacts over PQ1 when proven\n"
        "                        (auto: wait for reachability; 1/true same wait;\n"
        "                        never advertise merely because the helper started)\n"
        "  -pwcchain=<name>      Pay With Compute chain binding (main, test, regtest)\n"
        "  -modelcommercialbook=<file>  commercial book of btxd; its ModelNet allowlist decides who may download\n"
        "  -computequalificationfile=<file>  redeemed qualification registry shared with btxd\n"
        "  -version              print helper and OpenSSL versions and exit\n"
        "  -help                 print this message\n";
}

int main(int argc, char* argv[])
{
    // Model payloads, catalog state, and helper RPC sockets are private to the
    // operator. Restrict file modes at process start (browser umask defaults
    // like 0022 would expose written files to other local users).
#ifndef WIN32
    umask(0077);
#endif
    modelnet::HelperConfig cfg;
    std::string decode;
    std::string transport = "pq1";
    std::vector<std::string> proxies;
    std::vector<std::string> onlynets;
    bool proxy_randomize = true;
    // -modelseedupondownload is a B0 alias of -modelseed: it only applies when
    // -modelseed is not given (doc/modelnet/propagation.md), in either order.
    std::string seed_alias;
    bool seed_given{false};
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        auto take = [&](const char* key) -> std::string {
            const std::string k = std::string(key) + "=";
            if (a.rfind(k, 0) == 0) return a.substr(k.size());
            return {};
        };
        if (a == "-help" || a == "-h" || a == "--help") {
            Usage();
            return 0;
        }
        if (a == "-version" || a == "--version") {
            std::cout << "btx-modeld " << FormatFullVersion() << "\n" << OpenSSL_version(OPENSSL_VERSION) << "\n";
            return 0;
        }
        if (a == "-modelrelay") cfg.relay = true;
        else if (a == "-modelhost") {
            cfg.host = true;
            cfg.host_auto = false;
        } else if (a.rfind("-modelhost=", 0) == 0) {
            const std::string v = a.substr(std::string("-modelhost=").size());
            modelnet::HostMode mode = modelnet::HostMode::ON;
            if (!v.empty() && !modelnet::ParseHostMode(v, mode)) {
                std::cerr << "invalid -modelhost (allowed: auto, 1, 0, true, false)\n";
                return 1;
            }
            if (v.empty()) mode = modelnet::HostMode::ON;
            cfg.host = modelnet::HostModeWantsHosting(mode);
            cfg.host_auto = mode == modelnet::HostMode::AUTO;
        } else if (a == "-modelpreserverare") cfg.preserve_rare = true;
        else if (a == "-modelfollowpeers") cfg.follow_peers = true;
        else if (a == "-modellandiscovery") cfg.lan_discovery = true;
        else if (a == "-modelallowencrypted") cfg.allow_encrypted = true;
        else if (a.rfind("-decode=", 0) == 0) decode = a.substr(8);
        else if (a == "-decode" && i + 1 < argc) decode = argv[++i];
        else if (auto v = take("-modeldir"); !v.empty()) cfg.modeldir = v.c_str();
        else if (auto v = take("-modelstorage"); !v.empty()) {
            std::string err;
            if (!modelnet::ParseModelStorage(v, cfg.storage_mode, cfg.quota_bytes, err)) {
                std::cerr << err << "\n";
                return 1;
            }
        } else if (auto v = take("-modelcache"); !v.empty()) {
            std::string err;
            if (!modelnet::ParseModelStorage(v, cfg.storage_mode, cfg.quota_bytes, err)) {
                std::cerr << err << "\n";
                return 1;
            }
        } else if (auto v = take("-modelstorageautocap"); !v.empty()) {
            std::string err;
            if (!modelnet::ParseModelBytes(v, cfg.auto_cap_bytes, err)) {
                std::cerr << err << "\n";
                return 1;
            }
        } else if (auto v = take("-modelfreespacereserve"); !v.empty()) {
            std::string err;
            if (!modelnet::ParseModelBytes(v, cfg.free_space_reserve_bytes, err)) {
                std::cerr << err << "\n";
                return 1;
            }
        } else if (auto v = take("-modelseedupondownload"); !v.empty()) {
            modelnet::SeedMode mode;
            if (!modelnet::SeedModeFromName(v, mode)) {
                std::cerr << "invalid -modelseedupondownload\n";
                return 1;
            }
            seed_alias = modelnet::SeedModeName(mode);
        } else if (auto v = take("-modelseednode"); !v.empty()) cfg.peers.push_back(v);
        else if (auto v = take("-modelseed"); !v.empty()) {
            cfg.seed = v;
            seed_given = true;
        }
        else if (auto v = take("-modelpreserverare"); !v.empty()) {
            cfg.preserve_rare = !(v == "0" || v == "false" || v == "off");
        } else if (auto v = take("-modelfollowpeers"); !v.empty()) {
            cfg.follow_peers = !(v == "0" || v == "false" || v == "off");
        } else if (auto v = take("-modellandiscovery"); !v.empty()) {
            if (v != "0" && v != "1" && v != "false" && v != "true") {
                std::cerr << "invalid -modellandiscovery\n";
                return 1;
            }
            cfg.lan_discovery = v == "1" || v == "true";
        } else if (auto v = take("-modeluploadlimit"); !v.empty()) {
            std::string err;
            if (!modelnet::ParseModelBytes(v, cfg.upload_bps, err)) {
                std::cerr << err << "\n";
                return 1;
            }
        } else if (auto v = take("-modelbind"); !v.empty()) cfg.bind = v;
        else if (auto v = take("-modelnatpmp"); !v.empty()) cfg.natpmp = !(v == "0" || v == "false" || v == "off");
        else if (auto v = take("-modelexternalip"); !v.empty()) cfg.external_ips.push_back(v);
        else if (auto v = take("-modelrpcsocket"); !v.empty()) cfg.rpc_socket = v.c_str();
        else if (auto v = take("-modeltransport"); !v.empty()) transport = v;
        else if (auto v = take("-modeltlscert"); !v.empty()) cfg.tls_cert = v.c_str();
        else if (auto v = take("-modeltlskey"); !v.empty()) cfg.tls_key = v.c_str();
        else if (auto v = take("-modelcryptomanifest"); !v.empty()) cfg.crypto_manifest = v;
        else if (auto v = take("-modelpeer"); !v.empty()) cfg.peers.push_back(v);
        else if (auto v = take("-modelproxy"); !v.empty()) proxies.push_back(v);
        else if (auto v = take("-modelproxyrandomize"); !v.empty()) proxy_randomize = !(v == "0" || v == "false" || v == "off");
        else if (auto v = take("-modelonlynet"); !v.empty()) onlynets.push_back(v);
        else if (auto v = take("-modelwatch"); !v.empty()) cfg.watch_dir = v.c_str();
        else if (auto v = take("-pwcchain"); !v.empty()) cfg.pwc_chain = v;
        else if (auto v = take("-computequalificationfile"); !v.empty()) cfg.qualification_file = v;
        else if (auto v = take("-modelcommercialbook"); !v.empty()) cfg.commercial_book = v;
        else if (a.rfind("-modelindex", 0) == 0) {
            std::cerr << "A2: -modelindex is not a helper argument; use addmodelindex RPC\n";
            return 1;
        } else {
            std::cerr << "unknown argument: " << a << "\n";
            Usage();
            return 1;
        }
    }
    if (!seed_given && !seed_alias.empty()) cfg.seed = seed_alias;
    if (!decode.empty()) {
        modelnet::Resource r;
        std::string err;
        if (!modelnet::DecodeResource(decode, r, err)) {
            std::cerr << err << "\n";
            return 1;
        }
        std::cout << r.Uri() << " " << modelnet::ResourceKindName(r.kind) << " " << r.digest.Hex() << "\n";
        return 0;
    }
    if (transport != "pq1") {
        std::cerr << "model subsystem fail-closed: -modeltransport must be pq1\n";
        return 2;
    }
    if (std::string err; !modelnet::ApplyModelOutboundArgs(proxies, proxy_randomize, onlynets, err)) {
        std::cerr << err << "\n";
        return 1;
    }
    modelnet::SeedMode seed_mode;
    if (!modelnet::SeedModeFromName(cfg.seed, seed_mode)) {
        std::cerr << "-modelseed must be auto, manual, or off\n";
        return 1;
    }
    if (cfg.modeldir.empty()) cfg.modeldir = "modelnet-data";
    if (cfg.host && cfg.bind.empty()) cfg.bind = "127.0.0.1:29447";

    // Funding and HTLC requests may name an address. It is decoded with the
    // parameters of the chain btxd runs on, which must be selected first.
    SelectParams(ChainTypeFromString(cfg.pwc_chain).value_or(ChainType::MAIN));

    std::signal(SIGINT, OnSignal);
    std::signal(SIGTERM, OnSignal);
#ifndef WIN32
    // Peer RST during retrieve must not kill the helper (DISC-05).
    std::signal(SIGPIPE, SIG_IGN);
#endif
    return modelnet::RunModelDaemon(cfg, &g_stop);
}
