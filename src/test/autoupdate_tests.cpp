// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <node/autoupdate.h>

#include <clientversion.h>
#include <crypto/hex_base.h>
#include <crypto/sha256.h>
#include <init.h>
#include <node/interface_ui.h>
#include <pqkey.h>
#include <test/util/logging.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <uint256.h>
#include <util/strencodings.h>
#include <util/translation.h>

#include <boost/signals2/connection.hpp>
#include <boost/test/unit_test.hpp>

#include <csignal>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <map>
#include <string>
#include <utility>
#include <vector>

#ifndef WIN32
#include <sys/resource.h>
#endif

namespace {

std::vector<unsigned char> Bytes(std::string_view text)
{
    return {text.begin(), text.end()};
}

std::string SHA256Hex(const std::vector<unsigned char>& bytes)
{
    uint256 digest;
    CSHA256().Write(bytes.data(), bytes.size()).Finalize(digest.begin());
    return HexStr(Span<const unsigned char>{digest.begin(), digest.size()});
}

struct FakeFetcher final : node::AutoUpdateFetcher {
    struct Reply {
        bool ok{true};
        int status{200};
        std::string final_url;
        std::vector<unsigned char> body;
        std::string error;
    };

    std::map<std::string, Reply> replies;
    std::vector<std::string> calls;

    node::AutoUpdateFetchResult Fetch(std::string_view url, size_t) override
    {
        calls.emplace_back(url);
        const auto it = replies.find(std::string{url});
        if (it == replies.end()) return {.ok = false, .error = "not found"};
        const auto& reply = it->second;
        return {
            .ok = reply.ok,
            .status = reply.status,
            .final_url = reply.final_url.empty() ? std::string{url} : reply.final_url,
            .body = reply.body,
            .error = reply.error,
        };
    }
};

struct FakeVerifier final : node::AutoUpdateSignatureVerifier {
    bool valid{true};
    int calls{0};
    std::vector<unsigned char> last_message;
    std::vector<unsigned char> last_signature;

    bool Verify(std::string_view, const std::vector<unsigned char>& message, const std::vector<unsigned char>& signature) override
    {
        ++calls;
        last_message = message;
        last_signature = signature;
        return valid;
    }
};

struct RecordingRunner final : node::AutoUpdateCommandRunner {
    int calls{0};
    node::AutoUpdateManifest last_manifest;
    std::vector<unsigned char> last_script;

    bool LaunchInstaller(const node::AutoUpdateConfig&,
                         const node::AutoUpdateManifest& manifest,
                         const std::vector<unsigned char>& script) override
    {
        ++calls;
        last_manifest = manifest;
        last_script = script;
        return true;
    }
};

node::AutoUpdateConfig TestConfig()
{
    node::AutoUpdateConfig config;
    config.enabled = true;
    config.seamless = true;
    config.dev_origin = true;
    config.manifest_url = "http://updates.test/version.txt";
    config.trusted_origin = "http://updates.test";
    config.release_pubkey = "test-pubkey";
    config.telemetry = false;
    return config;
}

std::string Manifest(std::string version,
                     std::string script_url,
                     std::string sig_url,
                     std::string script_sha256 = {})
{
    std::string hash_field;
    if (!script_sha256.empty()) {
        hash_field = strprintf(R"(,"script_sha256":"%s")", script_sha256);
    }
    return strprintf(
        R"({"version":"%s","script_url":"%s","sig_url":"%s"%s})",
        version,
        script_url,
        sig_url,
        hash_field);
}

struct Harness {
    node::AutoUpdateConfig config{TestConfig()};
    FakeFetcher fetcher;
    FakeVerifier verifier;
    RecordingRunner runner;
    std::vector<unsigned char> script{Bytes("#!/bin/sh\nexit 0\n")};
    std::string script_hash{SHA256Hex(script)};

    void AddManifest(std::string version = "99.0.0",
                     std::string script_url = "http://updates.test/install.sh",
                     std::string sig_url = "http://updates.test/version.txt.sig",
                     std::string hash = {})
    {
        if (hash.empty()) hash = script_hash;
        fetcher.replies[config.manifest_url] = {
            .final_url = config.manifest_url,
            .body = Bytes(Manifest(std::move(version), std::move(script_url), std::move(sig_url), std::move(hash))),
        };
    }

    void AddSignature(std::string sig_url = "http://updates.test/version.txt.sig")
    {
        fetcher.replies[std::move(sig_url)] = {.body = {0x01, 0x02, 0x03, 0xff}};
    }

    void AddScript(std::string script_url = "http://updates.test/install.sh")
    {
        fetcher.replies[std::move(script_url)] = {.body = script};
    }

    node::AutoUpdateCheckResult Run()
    {
        return node::CheckForAutoUpdate(config, fetcher, verifier, runner);
    }

    node::AutoUpdateCheckResult RunWith(node::AutoUpdateSignatureVerifier& verifier_in)
    {
        return node::CheckForAutoUpdate(config, fetcher, verifier_in, runner);
    }
};

//! Capture the message text passed to the last InitError() so a startup
//! refusal can be asserted on its reason, not merely on the false return.
class InitErrorCapture
{
public:
    InitErrorCapture()
        : m_connection{uiInterface.ThreadSafeMessageBox_connect(
              [this](const bilingual_str& message, const std::string&,
                     unsigned int style) {
                  if ((style & CClientUIInterface::MSG_ERROR) ==
                      CClientUIInterface::MSG_ERROR) {
                      m_last_error = message.original;
                  }
                  return true; // Handled: keep the message off the test log.
              })}
    {
    }
    const std::string& LastError() const { return m_last_error; }

private:
    std::string m_last_error;
    boost::signals2::scoped_connection m_connection;
};

bool AutoUpdateInitAccepted(const fs::path& datadir,
                            const std::string& pubkey,
                            const std::string& algo,
                            std::string& error)
{
    ArgsManager args;
    args.ForceSetArg("-datadir", fs::PathToString(datadir));
    args.ForceSetArg("-autoupdate", "1");
    args.ForceSetArg("-autoupdatepubkey", pubkey);
    args.ForceSetArg("-autoupdatepubkeyalgo", algo);
    InitErrorCapture capture;
    const bool ok{AppInitParameterInteraction(args)};
    error = capture.LastError();
    return ok;
}

//! Parse a btxd command line, so negation (-noproxy) and repeated options (-onlynet) behave as
//! they do in btxd. The options are registered with their SetupServerArgs flags.
void ParseServerArgs(ArgsManager& args, std::vector<const char*> argv)
{
    for (const char* name : {"-autoupdate", "-autoupdateseamless", "-listenonion", "-onion", "-onlynet"}) {
        args.AddArg(name, "", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    }
    args.AddArg("-datadir", "", ArgsManager::ALLOW_ANY | ArgsManager::DISALLOW_NEGATION, OptionsCategory::OPTIONS);
    args.AddArg("-proxy", "", ArgsManager::ALLOW_ANY | ArgsManager::DISALLOW_ELISION, OptionsCategory::CONNECTION);
    argv.insert(argv.begin(), "btxd");
    std::string error;
    BOOST_REQUIRE_MESSAGE(args.ParseParameters(argv.size(), argv.data(), error), error);
}

bool AutoUpdateOn(std::vector<const char*> argv, ChainType chain)
{
    ArgsManager args;
    ParseServerArgs(args, std::move(argv));
    return node::AutoUpdateEnabled(args, chain);
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(autoupdate_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(url_origin_matching_is_strict)
{
    BOOST_CHECK(node::AutoUpdateUrlMatchesTrustedOrigin("https://btx.dev/version.txt", "https://btx.dev", false));
    BOOST_CHECK(!node::AutoUpdateUrlMatchesTrustedOrigin("http://btx.dev/version.txt", "https://btx.dev", false));
    BOOST_CHECK(!node::AutoUpdateUrlMatchesTrustedOrigin("https://evil.example/version.txt", "https://btx.dev", false));
    BOOST_CHECK(!node::AutoUpdateUrlMatchesTrustedOrigin("https://btx.dev.evil.example/version.txt", "https://btx.dev", false));
    BOOST_CHECK(node::AutoUpdateUrlMatchesTrustedOrigin("http://127.0.0.1:8080/version.txt", "http://127.0.0.1:8080", true));
}

BOOST_AUTO_TEST_CASE(inert_pubkey_skips_classical_algo_at_init)
{
    std::string error;

    // Leftover -autoupdatepubkeyalgo=secp256k1 with documented inert pubkey=0
    // (or empty) must not refuse start. Auto-update stays off.
    BOOST_CHECK(AutoUpdateInitAccepted(m_path_root, "0", "secp256k1", error));
    BOOST_CHECK(error.empty());
    BOOST_CHECK(AutoUpdateInitAccepted(m_path_root, "", "secp256k1", error));
    BOOST_CHECK(error.empty());

    ArgsManager inert_args;
    inert_args.ForceSetArg("-autoupdate", "1");
    inert_args.ForceSetArg("-autoupdatepubkey", "0");
    inert_args.ForceSetArg("-autoupdatepubkeyalgo", "secp256k1");
    BOOST_CHECK(node::MakeAutoUpdateManager(inert_args, ChainType::MAIN) == nullptr);

    // A live release key still InitError's unknown/classical schemes. secp256k1
    // is not re-enabled as a verifier.
    BOOST_CHECK(!AutoUpdateInitAccepted(m_path_root,
                                        std::string{node::DEFAULT_AUTOUPDATE_RELEASE_PUBKEY},
                                        "secp256k1", error));
    BOOST_CHECK(error.find("-autoupdatepubkeyalgo must be ml-dsa-44 or slh-dsa-128s.") !=
                std::string::npos);
    BOOST_CHECK(node::MakeAutoUpdateSignatureVerifier("secp256k1") == nullptr);
}

BOOST_AUTO_TEST_CASE(proxy_or_onlynet_turns_mainnet_default_off)
{
    // Without these settings: on for mainnet, off for test chains.
    BOOST_CHECK(AutoUpdateOn({}, ChainType::MAIN));
    for (const ChainType chain : {ChainType::TESTNET, ChainType::TESTNET4, ChainType::SIGNET,
                                  ChainType::REGTEST, ChainType::SHIELDEDV2DEV}) {
        BOOST_CHECK(!AutoUpdateOn({}, chain));
        BOOST_CHECK(AutoUpdateOn({"-autoupdate=1"}, chain));
        BOOST_CHECK(!AutoUpdateOn({"-proxy=127.0.0.1:9050"}, chain));
    }

    // -proxy: the same test as the -proxy privacy defaults (-listen=0, -discover=0).
    BOOST_CHECK(!AutoUpdateOn({"-proxy=127.0.0.1:9050"}, ChainType::MAIN));
    BOOST_CHECK(!AutoUpdateOn({"-proxy=127.0.0.1:9050=onion"}, ChainType::MAIN));
    BOOST_CHECK(AutoUpdateOn({"-proxy=0"}, ChainType::MAIN));
    BOOST_CHECK(AutoUpdateOn({"-noproxy"}, ChainType::MAIN));
    BOOST_CHECK(AutoUpdateOn({"-proxy=127.0.0.1:9050", "-proxy=0"}, ChainType::MAIN));

    // -onlynet: off only when no listed network is ipv4 or ipv6 (the same test as -dnsseed=0).
    BOOST_CHECK(!AutoUpdateOn({"-onlynet=onion"}, ChainType::MAIN));
    BOOST_CHECK(!AutoUpdateOn({"-onlynet=onion", "-onlynet=i2p"}, ChainType::MAIN));
    BOOST_CHECK(AutoUpdateOn({"-onlynet=ipv4"}, ChainType::MAIN));
    BOOST_CHECK(AutoUpdateOn({"-onlynet=onion", "-onlynet=ipv6"}, ChainType::MAIN));

    // -onion and -listenonion alone still leave IPv4/IPv6 peers on direct connections.
    BOOST_CHECK(AutoUpdateOn({"-onion=127.0.0.1:9050"}, ChainType::MAIN));
    BOOST_CHECK(AutoUpdateOn({"-listenonion=1"}, ChainType::MAIN));

    // An explicit -autoupdate wins.
    BOOST_CHECK(AutoUpdateOn({"-proxy=127.0.0.1:9050", "-autoupdate=1"}, ChainType::MAIN));
    BOOST_CHECK(AutoUpdateOn({"-onlynet=onion", "-autoupdate=1"}, ChainType::MAIN));
    BOOST_CHECK(!AutoUpdateOn({"-autoupdate=0"}, ChainType::MAIN));
    BOOST_CHECK(!AutoUpdateOn({"-noautoupdate"}, ChainType::MAIN));
}

BOOST_AUTO_TEST_CASE(startup_log_states_the_auto_update_path)
{
    const std::string datadir{"-datadir=" + fs::PathToString(m_path_root)};
    {
        ASSERT_DEBUG_LOG("Auto-update is off because -proxy is set: its checks connect directly from this host, not via -proxy. Set -autoupdate=1 to turn it on.");
        ArgsManager args;
        ParseServerArgs(args, {datadir.c_str(), "-proxy=127.0.0.1:9050"});
        BOOST_CHECK(node::MakeAutoUpdateManager(args, ChainType::MAIN) == nullptr);
    }
    {
        ASSERT_DEBUG_LOG(strprintf("Auto-update is on: checks %s every %d seconds and installs a verified newer release (-autoupdateseamless=1). Checks are direct HTTPS from this host, not via -proxy. Set -autoupdate=0 to turn it off.",
                                   node::DEFAULT_AUTOUPDATE_MANIFEST_URL, node::DEFAULT_AUTOUPDATE_INTERVAL_SECONDS));
        ArgsManager args;
        ParseServerArgs(args, {datadir.c_str()});
        BOOST_CHECK(node::MakeAutoUpdateManager(args, ChainType::MAIN) != nullptr);
    }
    {
        ASSERT_DEBUG_LOG("only logs a verified newer release (-autoupdateseamless=0). Checks are direct HTTPS from this host, not via -proxy, although -onlynet excludes ipv4 and ipv6.");
        ArgsManager args;
        ParseServerArgs(args, {datadir.c_str(), "-onlynet=onion", "-autoupdate=1", "-autoupdateseamless=0"});
        BOOST_CHECK(node::MakeAutoUpdateManager(args, ChainType::MAIN) != nullptr);
    }
}

BOOST_AUTO_TEST_CASE(init_checks_auto_update_settings_only_when_it_runs)
{
    const std::string datadir{fs::PathToString(m_path_root)};
    {
        // Off because of -proxy, so a bad -autoupdateinterval does not stop start, as on test chains.
        ArgsManager args;
        args.ForceSetArg("-datadir", datadir);
        args.ForceSetArg("-proxy", "127.0.0.1:9050");
        args.ForceSetArg("-autoupdateinterval", "0");
        InitErrorCapture capture;
        BOOST_CHECK(AppInitParameterInteraction(args));
        BOOST_CHECK(capture.LastError().empty());
    }
    {
        ArgsManager args;
        args.ForceSetArg("-datadir", datadir);
        args.ForceSetArg("-proxy", "127.0.0.1:9050");
        args.ForceSetArg("-autoupdateinterval", "0");
        args.ForceSetArg("-autoupdate", "1");
        InitErrorCapture capture;
        BOOST_CHECK(!AppInitParameterInteraction(args));
        BOOST_CHECK(capture.LastError().find("-autoupdateinterval must be between 1 and 86400 seconds.") != std::string::npos);
    }
}

BOOST_AUTO_TEST_CASE(version_comparison_uses_client_version)
{
    const std::string local = node::LocalClientVersion();
    const std::string local_triple = strprintf("%d.%d.%d", CLIENT_VERSION_MAJOR, CLIENT_VERSION_MINOR, CLIENT_VERSION_BUILD);

    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersion("99.0.0"), 1);
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersion(local), 0);
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersion("v0.32.8"), -1);
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersion("not-a-version"), 0);

    if (local == local_triple) {
        // Final build: a candidate of the same triple, and a prerelease of a higher triple, are
        // both never auto-installed.
        BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersion(local_triple + "-rc1"), -1);
        BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersion("99.0.0-rc1"), -1);
    } else {
        // Release-candidate build: the matching final release is strictly newer.
        BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersion(local_triple), 1);
        BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersion("99.0.0-rc1"), 1);
    }
}

BOOST_AUTO_TEST_CASE(local_client_version_reports_release_candidate)
{
    const std::string local = node::LocalClientVersion();
    const std::string triple = strprintf("%d.%d.%d", CLIENT_VERSION_MAJOR, CLIENT_VERSION_MINOR, CLIENT_VERSION_BUILD);
    const std::string build_string{CLIENT_VERSION_STRING};
    const size_t rc_marker = build_string.rfind("rc");

    if (rc_marker == std::string::npos) {
        // Final build: no rc suffix at all.
        BOOST_CHECK_EQUAL(local, triple);
    } else {
        // Release candidate: the version carries the rcN marker baked into CLIENT_VERSION_STRING.
        BOOST_CHECK_EQUAL(local, triple + build_string.substr(rc_marker));
    }
}

BOOST_AUTO_TEST_CASE(version_comparison_orders_release_candidates)
{
    // A final release outranks any release candidate of the same triple; rcN is accepted with or
    // without the separating dash and case-insensitively.
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersionStrings("0.34.8-rc1", "0.34.8"), 1);
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersionStrings("0.34.8rc1", "0.34.8"), 1);
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersionStrings("0.34.8", "0.34.8-rc1"), -1);
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersionStrings("0.34.8", "0.34.8"), 0);

    // The same candidate is not newer.
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersionStrings("0.34.8-rc1", "0.34.8-rc1"), 0);
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersionStrings("0.34.8rc1", "0.34.8-RC1"), 0);

    // Later candidates outrank earlier ones.
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersionStrings("0.34.8-rc1", "0.34.8-rc2"), 1);
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersionStrings("0.34.8-rc2", "0.34.8-rc1"), -1);

    // A higher triple still wins across candidates.
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersionStrings("0.34.8-rc1", "0.34.9-rc1"), 1);
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersionStrings("0.34.8", "0.34.9"), 1);

    // A final node never adopts a prerelease, even with a higher triple.
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersionStrings("0.34.8", "0.34.9-rc1"), -1);
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersionStrings("0.34.8", "99.0.0-rc1"), -1);
    // Unrecognized prerelease tags rank as prereleases too.
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersionStrings("0.34.8", "0.34.9-beta1"), -1);
    // Build metadata does not turn a release into a prerelease.
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersionStrings("0.34.8", "0.34.8+build5"), 0);
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersionStrings("0.34.8", "0.34.9+build5"), 1);

    // The v prefix is accepted; malformed versions and bare "rc" fail closed as not-newer.
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersionStrings("v0.34.8", "0.34.9"), 1);
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersionStrings("0.34.8", "0.34.8rc"), 0);
    BOOST_CHECK_EQUAL(node::CompareAutoUpdateVersionStrings("0.34.8", "not-a-version"), 0);
}

BOOST_AUTO_TEST_CASE(current_build_version_is_not_newer)
{
    Harness h;
    h.AddManifest(node::LocalClientVersion());
    h.AddSignature();
    const auto result = h.Run();
    BOOST_CHECK(result.status == node::AutoUpdateStatus::NOT_NEWER);
    BOOST_CHECK_EQUAL(h.runner.calls, 0);
}

BOOST_AUTO_TEST_CASE(disabled_skips_network_and_runner)
{
    Harness h;
    h.config.enabled = false;
    const auto result = h.Run();
    BOOST_CHECK(result.status == node::AutoUpdateStatus::DISABLED);
    BOOST_CHECK(h.fetcher.calls.empty());
    BOOST_CHECK_EQUAL(h.runner.calls, 0);
}

BOOST_AUTO_TEST_CASE(missing_signature_is_silent_noop)
{
    Harness h;
    h.AddManifest();
    h.AddScript();
    const auto result = h.Run();
    BOOST_CHECK(result.status == node::AutoUpdateStatus::UNSIGNED_MANIFEST);
    BOOST_CHECK_EQUAL(h.verifier.calls, 0);
    BOOST_CHECK_EQUAL(h.runner.calls, 0);
}

BOOST_AUTO_TEST_CASE(bad_signature_is_silent_noop)
{
    Harness h;
    h.AddManifest();
    h.AddSignature();
    h.AddScript();
    h.verifier.valid = false;
    const auto result = h.Run();
    BOOST_CHECK(result.status == node::AutoUpdateStatus::BAD_SIGNATURE);
    BOOST_CHECK_EQUAL(h.verifier.calls, 1);
    BOOST_CHECK_EQUAL(h.runner.calls, 0);
}

BOOST_AUTO_TEST_CASE(wrong_origin_script_rejected_after_signature)
{
    Harness h;
    h.AddManifest("99.0.0", "https://evil.example/install.sh");
    h.AddSignature();
    const auto result = h.Run();
    BOOST_CHECK(result.status == node::AutoUpdateStatus::SCRIPT_ORIGIN_REJECTED);
    BOOST_CHECK_EQUAL(h.runner.calls, 0);
}

BOOST_AUTO_TEST_CASE(same_version_does_not_launch)
{
    Harness h;
    h.AddManifest("0.32.9");
    h.AddSignature();
    h.AddScript();
    const auto result = h.Run();
    BOOST_CHECK(result.status == node::AutoUpdateStatus::NOT_NEWER);
    BOOST_CHECK_EQUAL(h.runner.calls, 0);
}

BOOST_AUTO_TEST_CASE(script_hash_is_required_before_launch)
{
    Harness h;
    h.AddManifest("99.0.0", "http://updates.test/install.sh", "http://updates.test/version.txt.sig", /*hash=*/"");
    h.fetcher.replies[h.config.manifest_url].body = Bytes(Manifest("99.0.0", "http://updates.test/install.sh", "http://updates.test/version.txt.sig"));
    h.AddSignature();
    h.AddScript();
    const auto result = h.Run();
    BOOST_CHECK(result.status == node::AutoUpdateStatus::SCRIPT_HASH_MISSING);
    BOOST_CHECK_EQUAL(h.runner.calls, 0);
}

BOOST_AUTO_TEST_CASE(script_hash_mismatch_rejects)
{
    Harness h;
    h.AddManifest("99.0.0", "http://updates.test/install.sh", "http://updates.test/version.txt.sig", std::string(64, '0'));
    h.AddSignature();
    h.AddScript();
    const auto result = h.Run();
    BOOST_CHECK(result.status == node::AutoUpdateStatus::SCRIPT_HASH_MISMATCH);
    BOOST_CHECK_EQUAL(h.runner.calls, 0);
}

BOOST_AUTO_TEST_CASE(valid_signed_newer_manifest_launches)
{
    Harness h;
    h.AddManifest();
    h.AddSignature();
    h.AddScript();
    const auto result = h.Run();
    BOOST_CHECK(result.status == node::AutoUpdateStatus::LAUNCHED);
    BOOST_CHECK_EQUAL(h.verifier.calls, 1);
    BOOST_REQUIRE_EQUAL(h.runner.calls, 1);
    BOOST_CHECK_EQUAL(h.runner.last_manifest.version, "99.0.0");
    BOOST_CHECK_EQUAL(h.runner.last_manifest.script_url, "http://updates.test/install.sh");
    BOOST_CHECK(h.runner.last_script == h.script);
}

BOOST_AUTO_TEST_CASE(telemetry_query_is_appended_to_update_fetches)
{
    Harness h;
    h.config.telemetry = true;
    h.config.rollout_cohort = 17;
    h.config.telemetry_client_id_enabled = true;
    h.config.telemetry_client_id = "123e4567-e89b-42d3-a456-426614174000";

    const std::string sig_url = "http://updates.test/version.txt.sig?kind=manifest";
    const std::string script_url = "http://updates.test/install.sh";
    h.fetcher.replies[node::AutoUpdateTrackedUrl(h.config.manifest_url, h.config)] = {
        .body = Bytes(Manifest("99.0.0", script_url, sig_url, h.script_hash)),
    };
    h.fetcher.replies[node::AutoUpdateTrackedUrl(sig_url, h.config)] = {.body = {0x01, 0x02, 0x03, 0xff}};
    h.fetcher.replies[node::AutoUpdateTrackedUrl(script_url, h.config)] = {.body = h.script};

    const auto result = h.Run();
    BOOST_CHECK(result.status == node::AutoUpdateStatus::LAUNCHED);
    BOOST_REQUIRE_EQUAL(h.fetcher.calls.size(), 3);
    for (const auto& call : h.fetcher.calls) {
        BOOST_CHECK(call.find("btx_au=1") != std::string::npos);
        BOOST_CHECK(call.find("btx_version=") != std::string::npos);
        BOOST_CHECK(call.find("btx_platform=") != std::string::npos);
        BOOST_CHECK(call.find("btx_arch=") != std::string::npos);
        BOOST_CHECK(call.find("btx_cohort=17") != std::string::npos);
        BOOST_CHECK(call.find("btx_client_id=123e4567-e89b-42d3-a456-426614174000") != std::string::npos);
    }
    BOOST_CHECK(h.fetcher.calls[1].find("kind=manifest&btx_au=1") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(telemetry_query_omits_persistent_client_id_by_default)
{
    node::AutoUpdateConfig config{TestConfig()};
    config.telemetry = true;
    config.rollout_cohort = 23;
    config.telemetry_client_id = "123e4567-e89b-42d3-a456-426614174000";

    const std::string query = node::AutoUpdateTelemetryQuery(config);
    BOOST_CHECK(query.find("btx_au=1") != std::string::npos);
    BOOST_CHECK(query.find("btx_version=") != std::string::npos);
    BOOST_CHECK(query.find("btx_platform=") != std::string::npos);
    BOOST_CHECK(query.find("btx_arch=") != std::string::npos);
    BOOST_CHECK(query.find("btx_cohort=23") != std::string::npos);
    BOOST_CHECK(query.find("btx_client_id=") == std::string::npos);
}

BOOST_AUTO_TEST_CASE(rollout_gate_defers_when_cohort_outside_percentage)
{
    Harness h;
    h.config.rollout_cohort = 50; // apply iff cohort < rollout_percent
    const std::string body = strprintf(
        R"({"version":"99.0.0","script_url":"http://updates.test/install.sh","sig_url":"http://updates.test/version.txt.sig","script_sha256":"%s","rollout_percent":50})",
        h.script_hash);
    h.fetcher.replies[h.config.manifest_url] = {.final_url = h.config.manifest_url, .body = Bytes(body)};
    h.AddSignature();
    h.AddScript();
    const auto result = h.Run();
    BOOST_CHECK(result.status == node::AutoUpdateStatus::ROLLOUT_DEFERRED);
    BOOST_CHECK_EQUAL(h.runner.calls, 0); // installer never fetched or launched
}

BOOST_AUTO_TEST_CASE(rollout_gate_launches_when_cohort_within_percentage)
{
    Harness h;
    h.config.rollout_cohort = 50;
    const std::string body = strprintf(
        R"({"version":"99.0.0","script_url":"http://updates.test/install.sh","sig_url":"http://updates.test/version.txt.sig","script_sha256":"%s","rollout_percent":51})",
        h.script_hash);
    h.fetcher.replies[h.config.manifest_url] = {.final_url = h.config.manifest_url, .body = Bytes(body)};
    h.AddSignature();
    h.AddScript();
    const auto result = h.Run();
    BOOST_CHECK(result.status == node::AutoUpdateStatus::LAUNCHED);
    BOOST_CHECK_EQUAL(h.runner.calls, 1);
}

BOOST_AUTO_TEST_CASE(rollout_absent_field_means_full_rollout)
{
    Harness h;
    h.config.rollout_cohort = 99; // highest possible cohort
    h.AddManifest();               // no rollout_percent -> defaults to 100 -> 99 < 100 -> launches
    h.AddSignature();
    h.AddScript();
    BOOST_CHECK(h.Run().status == node::AutoUpdateStatus::LAUNCHED);
}

BOOST_AUTO_TEST_CASE(rollout_cohort_is_stable_bounded_and_overridable)
{
    node::AutoUpdateConfig c;
    c.datadir = fs::path("/var/lib/btxd-node-A");
    const int a1 = node::AutoUpdateRolloutCohort(c);
    const int a2 = node::AutoUpdateRolloutCohort(c);
    BOOST_CHECK_EQUAL(a1, a2); // stable across calls (same datadir)
    BOOST_CHECK(a1 >= 0 && a1 < 100);

    c.datadir = fs::path("/var/lib/btxd-node-B");
    const int b = node::AutoUpdateRolloutCohort(c);
    BOOST_CHECK(b >= 0 && b < 100);

    c.rollout_cohort = 250; // explicit override wins and is clamped into range
    BOOST_CHECK_EQUAL(node::AutoUpdateRolloutCohort(c), 99);
}

BOOST_AUTO_TEST_CASE(real_signature_path_accepts_supported_encodings_and_rejects_tamper)
{
    CPQKey signing_key;
    signing_key.MakeNewKey(PQAlgorithm::ML_DSA_44);
    BOOST_REQUIRE(signing_key.IsValid());
    const std::vector<unsigned char> pubkey = signing_key.GetPubKey();

    const auto sign_manifest = [&](const std::vector<unsigned char>& manifest_body) {
        uint256 digest;
        CSHA256().Write(manifest_body.data(), manifest_body.size()).Finalize(digest.begin());
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(signing_key.Sign(digest, sig, /*slhdsa_fips205=*/true));
        return sig;
    };

    auto run_with_signature_body = [&](std::vector<unsigned char> signature_body) {
        Harness h;
        h.config.release_pubkey = HexStr(pubkey);
        h.config.release_pubkey_algo = "ml-dsa-44";
        h.AddManifest();
        h.AddScript();

        const auto& manifest_body = h.fetcher.replies[h.config.manifest_url].body;
        if (signature_body.empty()) signature_body = sign_manifest(manifest_body);
        h.fetcher.replies["http://updates.test/version.txt.sig"] = {.body = std::move(signature_body)};

        auto verifier = node::MakeAutoUpdateSignatureVerifier("ml-dsa-44");
        BOOST_REQUIRE(verifier != nullptr);
        const auto result = h.RunWith(*verifier);
        BOOST_CHECK(result.status == node::AutoUpdateStatus::LAUNCHED);
        BOOST_CHECK_EQUAL(h.runner.calls, 1);
    };

    run_with_signature_body({});

    {
        Harness h;
        h.config.release_pubkey = HexStr(pubkey);
        h.config.release_pubkey_algo = "ml-dsa-44";
        h.AddManifest();
        h.AddScript();
        const auto& manifest_body = h.fetcher.replies[h.config.manifest_url].body;
        h.fetcher.replies["http://updates.test/version.txt.sig"] = {.body = Bytes(HexStr(sign_manifest(manifest_body)))};
        auto verifier = node::MakeAutoUpdateSignatureVerifier("ml-dsa-44");
        BOOST_CHECK(h.RunWith(*verifier).status == node::AutoUpdateStatus::LAUNCHED);
    }

    {
        Harness h;
        h.config.release_pubkey = HexStr(pubkey);
        h.config.release_pubkey_algo = "ml-dsa-44";
        h.AddManifest();
        h.AddScript();
        const auto& manifest_body = h.fetcher.replies[h.config.manifest_url].body;
        h.fetcher.replies["http://updates.test/version.txt.sig"] = {.body = Bytes(EncodeBase64(sign_manifest(manifest_body)))};
        auto verifier = node::MakeAutoUpdateSignatureVerifier("ml-dsa-44");
        BOOST_CHECK(h.RunWith(*verifier).status == node::AutoUpdateStatus::LAUNCHED);
    }

    {
        Harness h;
        h.config.release_pubkey = HexStr(pubkey);
        h.config.release_pubkey_algo = "ml-dsa-44";
        h.AddManifest();
        h.AddScript();
        auto& manifest_body = h.fetcher.replies[h.config.manifest_url].body;
        auto signature = sign_manifest(manifest_body);
        manifest_body.push_back(' ');
        h.fetcher.replies["http://updates.test/version.txt.sig"] = {.body = signature};
        auto verifier = node::MakeAutoUpdateSignatureVerifier("ml-dsa-44");
        BOOST_CHECK(h.RunWith(*verifier).status == node::AutoUpdateStatus::BAD_SIGNATURE);
        BOOST_CHECK_EQUAL(h.runner.calls, 0);
    }
}

#ifndef WIN32
BOOST_AUTO_TEST_CASE(installer_cut_short_at_close_is_not_staged)
{
    // LaunchInstaller runs the staged file as it is on disk. A full disk can
    // fail only the flush at close, so the staging must not report a cut-off
    // script as staged. RLIMIT_FSIZE lets only the first line reach the file.
    const std::string first_line{"#!/bin/sh\necho one\n"};
    const std::string text{first_line + "echo two\n"};
    const std::vector<unsigned char> script{text.begin(), text.end()};
    const fs::path datadir{m_path_root / "stage"};
    const fs::path update_dir{datadir / "autoupdate"};
    const auto read_file = [](const fs::path& path) {
        std::ifstream in{path, std::ios::binary};
        return std::string{std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
    };

    struct rlimit old_limit {};
    BOOST_REQUIRE(::getrlimit(RLIMIT_FSIZE, &old_limit) == 0);
    struct rlimit cut{old_limit};
    cut.rlim_cur = first_line.size();
    const auto old_handler{std::signal(SIGXFSZ, SIG_IGN)};
    BOOST_REQUIRE(::setrlimit(RLIMIT_FSIZE, &cut) == 0);
    const auto staged{node::StageAutoUpdateInstallerScript(datadir, "99.0.0", script)};
    BOOST_REQUIRE(::setrlimit(RLIMIT_FSIZE, &old_limit) == 0);
    std::signal(SIGXFSZ, old_handler);

    if (staged) {
        BOOST_CHECK_EQUAL(read_file(*staged), text);
    }
    BOOST_CHECK(!staged);
    BOOST_CHECK(fs::is_empty(update_dir));

    // With room again the same script is staged in full and executable.
    const auto later{node::StageAutoUpdateInstallerScript(datadir, "99.0.0", script)};
    BOOST_REQUIRE(later);
    BOOST_CHECK_EQUAL(read_file(*later), text);
    BOOST_CHECK((fs::status(*later).permissions() & fs::perms::owner_exec) != fs::perms::none);
}
#endif

BOOST_AUTO_TEST_CASE(pq_ml_dsa_signature_path_launches_and_rejects_tamper)
{
    CPQKey signing_key;
    signing_key.MakeNewKey(PQAlgorithm::ML_DSA_44);
    BOOST_REQUIRE(signing_key.IsValid());
    const std::vector<unsigned char> pubkey = signing_key.GetPubKey();

    const auto sign_manifest = [&](const std::vector<unsigned char>& manifest_body) {
        uint256 digest;
        CSHA256().Write(manifest_body.data(), manifest_body.size()).Finalize(digest.begin());
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(signing_key.Sign(digest, sig, /*slhdsa_fips205=*/true));
        return sig;
    };

    // A genuine ML-DSA-44 release signature over the manifest launches the installer.
    {
        Harness h;
        h.config.release_pubkey = HexStr(pubkey);
        h.config.release_pubkey_algo = "ml-dsa-44";
        h.AddManifest();
        h.AddScript();
        const auto& manifest_body = h.fetcher.replies[h.config.manifest_url].body;
        h.fetcher.replies["http://updates.test/version.txt.sig"] = {.body = sign_manifest(manifest_body)};
        auto verifier = node::MakeAutoUpdateSignatureVerifier("ml-dsa-44");
        BOOST_REQUIRE(verifier != nullptr);
        BOOST_CHECK(h.RunWith(*verifier).status == node::AutoUpdateStatus::LAUNCHED);
        BOOST_CHECK_EQUAL(h.runner.calls, 1);
    }

    // Tampering with the manifest after signing is rejected (no launch).
    {
        Harness h;
        h.config.release_pubkey = HexStr(pubkey);
        h.config.release_pubkey_algo = "ml-dsa-44";
        h.AddManifest();
        h.AddScript();
        auto& manifest_body = h.fetcher.replies[h.config.manifest_url].body;
        auto sig = sign_manifest(manifest_body);
        manifest_body.push_back(' ');
        h.fetcher.replies["http://updates.test/version.txt.sig"] = {.body = std::move(sig)};
        auto verifier = node::MakeAutoUpdateSignatureVerifier("ml-dsa-44");
        BOOST_CHECK(h.RunWith(*verifier).status == node::AutoUpdateStatus::BAD_SIGNATURE);
        BOOST_CHECK_EQUAL(h.runner.calls, 0);
    }

    // Classical secp256k1 is not a release-signature scheme. A PQ verifier must
    // also refuse to treat a compact-ECDSA-shaped blob as valid.
    BOOST_CHECK(node::MakeAutoUpdateSignatureVerifier("secp256k1") == nullptr);
    BOOST_CHECK(node::MakeAutoUpdateSignatureVerifier("ecdsa") == nullptr);
    BOOST_CHECK(node::MakeAutoUpdateSignatureVerifier("not-a-scheme") == nullptr);
}

BOOST_AUTO_TEST_CASE(unreadable_floor_is_refused_and_logged)
{
    fs::create_directories(m_path_root / "autoupdate");
    {
        std::ofstream empty{m_path_root / "autoupdate" / "highest-accepted-version", std::ios::trunc};
    }
    Harness h;
    h.config.datadir = m_path_root;
    h.AddManifest();
    h.AddSignature();
    h.AddScript();
    {
        ASSERT_DEBUG_LOG("Auto-update is paused");
        const auto result = h.Run();
        BOOST_CHECK(result.status == node::AutoUpdateStatus::BAD_MANIFEST);
        BOOST_CHECK(result.detail.find("unreadable") != std::string::npos);
    }
    BOOST_CHECK_EQUAL(h.runner.calls, 0);
}

#ifndef WIN32
BOOST_AUTO_TEST_CASE(dangling_floor_is_refused_and_logged)
{
    const auto dir = m_path_root / "autoupdate";
    fs::create_directories(dir);
    fs::create_symlink(dir / "missing-floor", dir / "highest-accepted-version");
    Harness h;
    h.config.datadir = m_path_root;
    h.AddManifest();
    h.AddSignature();
    h.AddScript();
    ASSERT_DEBUG_LOG("Auto-update is paused");
    BOOST_CHECK(h.Run().status == node::AutoUpdateStatus::BAD_MANIFEST);
    BOOST_CHECK_EQUAL(h.runner.calls, 0);
}

BOOST_AUTO_TEST_CASE(failed_state_write_is_not_reported_as_written)
{
    // RLIMIT_FSIZE 0 fails every write that grows a file (EFBIG), the way a
    // full disk fails the flush at close.
    Harness first;
    first.config.datadir = m_path_root;
    first.AddManifest();
    first.AddSignature();
    first.AddScript();
    struct rlimit old_limit {};
    BOOST_REQUIRE(::getrlimit(RLIMIT_FSIZE, &old_limit) == 0);
    struct rlimit no_growth{old_limit};
    no_growth.rlim_cur = 0;
    const auto old_handler{std::signal(SIGXFSZ, SIG_IGN)};
    BOOST_REQUIRE(::setrlimit(RLIMIT_FSIZE, &no_growth) == 0);
    const auto during{first.Run()};
    BOOST_REQUIRE(::setrlimit(RLIMIT_FSIZE, &old_limit) == 0);
    std::signal(SIGXFSZ, old_handler);

    BOOST_CHECK(during.status == node::AutoUpdateStatus::LAUNCH_FAILED);
    BOOST_CHECK_EQUAL(first.runner.calls, 0);
    BOOST_CHECK(!fs::exists(m_path_root / "autoupdate" / "highest-accepted-version"));

    // Once writes work again the next poll proceeds normally.
    Harness later;
    later.config.datadir = m_path_root;
    later.AddManifest();
    later.AddSignature();
    later.AddScript();
    BOOST_CHECK(later.Run().status == node::AutoUpdateStatus::LAUNCHED);
    std::ifstream mark_in{m_path_root / "autoupdate" / "highest-accepted-version"};
    std::string marked;
    std::getline(mark_in, marked);
    BOOST_CHECK_EQUAL(marked, "99.0.0");
}
#endif

// End-to-end artifact generator: when BTX_AUTOUPDATE_E2E_DIR + BTX_AUTOUPDATE_E2E_BASEURL are
// set, emit a real ML-DSA-44-signed manifest, signature, installer, and public key so a live
// btxd can be driven against an HTTP server in a shell harness. A normal `test_btx` run (no env
// vars) is a trivial no-op. This lets the PQ release-signature path be validated against the real
// PythonAutoUpdateFetcher + DetachedScriptCommandRunner, not just the in-process verifier.
BOOST_AUTO_TEST_CASE(pinned_manifest_bytes_are_kept_and_downgrade_is_refused)
{
    Harness h;
    h.config.datadir = m_path_root;
    h.AddManifest();
    h.AddSignature();
    h.AddScript();
    const auto result = h.Run();
    BOOST_CHECK(result.status == node::AutoUpdateStatus::LAUNCHED);
    BOOST_REQUIRE(!h.runner.last_manifest.pinned_manifest_path.empty());
    BOOST_REQUIRE(!h.runner.last_manifest.pinned_manifest_sig_path.empty());
    BOOST_CHECK_EQUAL(h.runner.last_manifest.pinned_manifest_sha256, SHA256Hex(h.fetcher.replies[h.config.manifest_url].body));

    std::ifstream body_in{h.runner.last_manifest.pinned_manifest_path, std::ios::binary};
    const std::vector<unsigned char> pinned_body{
        std::istreambuf_iterator<char>{body_in},
        std::istreambuf_iterator<char>{}};
    BOOST_CHECK(pinned_body == h.fetcher.replies[h.config.manifest_url].body);

    std::ifstream sig_in{h.runner.last_manifest.pinned_manifest_sig_path, std::ios::binary};
    const std::vector<unsigned char> pinned_sig{
        std::istreambuf_iterator<char>{sig_in},
        std::istreambuf_iterator<char>{}};
    const std::string expected_sig = HexStr(h.verifier.last_signature) + "\n";
    BOOST_CHECK(pinned_sig == std::vector<unsigned char>(expected_sig.begin(), expected_sig.end()));

    std::ifstream mark_in{m_path_root / "autoupdate" / "highest-accepted-version"};
    std::string marked;
    std::getline(mark_in, marked);
    BOOST_CHECK_EQUAL(marked, "99.0.0");

    Harness older;
    older.config.datadir = m_path_root;
    older.AddManifest("98.0.0");
    older.AddSignature();
    older.AddScript();
    const auto downgrade = older.Run();
    BOOST_CHECK(downgrade.status == node::AutoUpdateStatus::NOT_NEWER);
    BOOST_CHECK(downgrade.detail.find("previously accepted") != std::string::npos);
    BOOST_CHECK_EQUAL(older.runner.calls, 0);
}

BOOST_AUTO_TEST_CASE(not_newer_does_not_pin_manifest)
{
    Harness h;
    h.config.datadir = m_path_root / "not-newer-no-pin";
    fs::create_directories(h.config.datadir);
    h.AddManifest("0.0.1");
    h.AddSignature();
    h.AddScript();
    const auto result = h.Run();
    BOOST_CHECK(result.status == node::AutoUpdateStatus::NOT_NEWER);
    BOOST_CHECK(!fs::exists(h.config.datadir / "autoupdate"));
}

BOOST_AUTO_TEST_CASE(pq_e2e_artifact_generator)
{
    const char* out_dir = std::getenv("BTX_AUTOUPDATE_E2E_DIR");
    const char* base_url = std::getenv("BTX_AUTOUPDATE_E2E_BASEURL");
    if (out_dir == nullptr || base_url == nullptr) return;

    CPQKey key;
    key.MakeNewKey(PQAlgorithm::ML_DSA_44);
    BOOST_REQUIRE(key.IsValid());

    // The installer asserts the node forwarded the PQ scheme + key and that btx-util (the PQ
    // verifier the real installer uses) is resolvable next to the running btxd, then drops a marker.
    const std::string install_script = R"SH(#!/bin/sh
[ "$BTX_AUTOUPDATE_PUBKEY_ALGO" = "ml-dsa-44" ] || exit 11
[ -n "$BTX_AUTOUPDATE_PUBKEY" ] || exit 12
BTXUTIL="$(dirname "$(readlink -f "/proc/$BTX_AUTOUPDATE_PID/exe" 2>/dev/null)")/btx-util"
[ -x "$BTXUTIL" ] || exit 13
touch "${BTX_AUTOUPDATE_DATADIR}/INSTALLER_RAN_PQ"
)SH";
    const std::vector<unsigned char> script_bytes(install_script.begin(), install_script.end());
    const std::string script_sha = SHA256Hex(script_bytes);

    const std::string base{base_url};
    const std::string manifest = strprintf(
        R"({"version":"99.0.0","script_url":"%s/install.sh","sig_url":"%s/version.txt.sig","script_sha256":"%s"})",
        base, base, script_sha);
    const std::vector<unsigned char> manifest_bytes(manifest.begin(), manifest.end());

    uint256 digest;
    CSHA256().Write(manifest_bytes.data(), manifest_bytes.size()).Finalize(digest.begin());
    std::vector<unsigned char> signature;
    BOOST_REQUIRE(key.Sign(digest, signature, /*slhdsa_fips205=*/true));

    const std::string dir{out_dir};
    const auto write_bytes = [](const std::string& path, const unsigned char* data, size_t len) {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        BOOST_REQUIRE(out.is_open());
        out.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
    };
    write_bytes(dir + "/version.txt", manifest_bytes.data(), manifest_bytes.size());
    write_bytes(dir + "/version.txt.sig", signature.data(), signature.size());
    write_bytes(dir + "/install.sh", script_bytes.data(), script_bytes.size());
    const std::string pubkey_hex = HexStr(key.GetPubKey());
    write_bytes(dir + "/pubkey.hex", reinterpret_cast<const unsigned char*>(pubkey_hex.data()), pubkey_hex.size());
}

BOOST_AUTO_TEST_SUITE_END()
