// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <bitcoin-build-config.h> // IWYU pragma: keep
#include <modelnet/catalog.h>
#include <modelnet/compute_economy.h>
#include <modelnet/crypto.h>
#include <modelnet/economy.h>
#include <modelnet/helper.h>
#include <modelnet/identity.h>
#include <modelnet/release.h>
#include <modelnet/search.h>
#include <crypto/common.h>
#include <matmul/compute_profile.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <fstream>
#include <functional>
#include <iterator>
#include <string>
#include <thread>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(modelnet_economy_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(chain_funding_observations_are_value_snapshots)
{
    using namespace modelnet;
    LocalChainFundingObservations observations;
    FundingObservation original;
    original.confirmed_known = true;
    original.confirmed_funded_atoms = 7;
    original.funding_source = "CHAIN_OBSERVATION";
    original.claim_txid = "original";
    observations.Put("release-a", original);
    original.confirmed_funded_atoms = 99;
    original.claim_txid = "mutated input";
    auto copy = observations.Get("release-a");
    BOOST_REQUIRE(copy.has_value());
    BOOST_CHECK_EQUAL(copy->confirmed_funded_atoms, 7);
    BOOST_CHECK_EQUAL(copy->claim_txid, "original");
    copy->claim_txid = "mutated snapshot";
    BOOST_CHECK_EQUAL(observations.Get("release-a")->claim_txid, "original");
    observations.Put("release-b", original);
    observations.Erase("release-a");
    BOOST_CHECK(!observations.Get("release-a"));
    BOOST_CHECK(observations.Get("release-b").has_value());
    // A reader's value remains valid after removal and another full reset.
    observations.Clear();
    BOOST_CHECK(!observations.Get("release-b"));
    BOOST_CHECK_EQUAL(copy->confirmed_funded_atoms, 7);
    observations.Put("release-a", original);
    BOOST_CHECK_EQUAL(observations.Get("release-a")->confirmed_funded_atoms, 99);
}

BOOST_AUTO_TEST_CASE(chain_funding_observations_concurrent_update_read_remove_reset)
{
    using namespace modelnet;
    LocalChainFundingObservations observations;
    FundingObservation first, second;
    first.confirmed_known = second.confirmed_known = true;
    first.funding_source = second.funding_source = "CHAIN_OBSERVATION";
    first.confirmed_funded_atoms = 101;
    first.claim_txid = std::string(64, 'a');
    second.confirmed_funded_atoms = 202;
    second.claim_txid = std::string(64, 'b');
    std::atomic<bool> start{false}, coherent{true};
    const auto ready = [&] { while (!start.load()) std::this_thread::yield(); };
    const auto read = [&] {
        ready();
        for (int i = 0; i < 4000; ++i) {
            const auto value = observations.Get("release");
            if (value && (!value->confirmed_known || value->funding_source != "CHAIN_OBSERVATION" ||
                          !((value->confirmed_funded_atoms == 101 && value->claim_txid == first.claim_txid) ||
                            (value->confirmed_funded_atoms == 202 && value->claim_txid == second.claim_txid)))) {
                coherent = false;
            }
        }
    };
    std::thread writer_a([&] {
        ready();
        for (int i = 0; i < 2000; ++i) observations.Put("release", first);
    });
    std::thread writer_b([&] {
        ready();
        for (int i = 0; i < 2000; ++i) observations.Put("release", second);
    });
    std::thread remover([&] {
        ready();
        for (int i = 0; i < 2000; ++i) {
            observations.Erase("release");
            if (i % 3 == 0) observations.Clear();
        }
    });
    std::thread reader(read);
    start = true;
    read();
    writer_a.join();
    writer_b.join();
    remover.join();
    reader.join();
    BOOST_CHECK(coherent.load());
    observations.Clear();
    BOOST_CHECK(!observations.Get("release"));
}

BOOST_AUTO_TEST_CASE(local_chain_funding_forwarding_preserves_scope_and_unknown)
{
    using namespace modelnet;
    UniValue unknown(UniValue::VOBJ);
    unknown.pushKV("funding_source", "CHAIN_OBSERVATION");
    unknown.pushKV("release_id", std::string(96, 'a'));
    unknown.pushKV("confirmed_known", false);
    const std::string before = unknown.write();
    BOOST_CHECK(ShouldForwardLocalChainFundingObservation(unknown, /*wallet_restricted=*/false));
    BOOST_CHECK(!ShouldForwardLocalChainFundingObservation(unknown, /*wallet_restricted=*/true));
    BOOST_CHECK_EQUAL(unknown.write(), before);
    BOOST_CHECK(!unknown.exists("confirmed_funded_atoms")); // no invented confirmed zero

    UniValue positive = unknown;
    positive.pushKV("confirmed_known", true);
    positive.pushKV("confirmed_funded_atoms", 50);
    BOOST_CHECK(ShouldForwardLocalChainFundingObservation(positive, false));
    BOOST_CHECK(!ShouldForwardLocalChainFundingObservation(positive, true));
    positive.pushKV("confirmed_funded_atoms", 0);
    BOOST_CHECK(ShouldForwardLocalChainFundingObservation(positive, false)); // helper invalidates zero
    positive.pushKV("confirmed_funded_atoms", -1);
    BOOST_CHECK(!ShouldForwardLocalChainFundingObservation(positive, false));
    positive.pushKV("confirmed_funded_atoms", "50");
    BOOST_CHECK(!ShouldForwardLocalChainFundingObservation(positive, false));
    UniValue malformed = unknown;
    malformed.pushKV("confirmed_known", "false");
    BOOST_CHECK(!ShouldForwardLocalChainFundingObservation(malformed, false));
    malformed = unknown;
    malformed.pushKV("release_id", "not-a-release-id");
    BOOST_CHECK(!ShouldForwardLocalChainFundingObservation(malformed, false));
    malformed.pushKV("release_id", std::string(96, '0'));
    BOOST_CHECK(!ShouldForwardLocalChainFundingObservation(malformed, false));
    malformed = unknown;
    malformed.pushKV("funding_source", "OBSERVED_NETWORK_STATE");
    BOOST_CHECK(!ShouldForwardLocalChainFundingObservation(malformed, false));
    BOOST_CHECK(!ShouldForwardLocalChainFundingObservation(UniValue(), false));
}

// The helper's two unix workers both call EnsureEconomy, which loads the feed,
// the search index and the campaigns the first time a directory is used. It
// read and set its flags without a lock; under -fsanitize=thread this case
// showed the race before it was locked. btx-modeld binds the event layer at
// start, before the workers run, so the first call here does that on one thread.
BOOST_AUTO_TEST_CASE(economy_loads_from_two_workers)
{
    using namespace modelnet;
    auto call = [](ModelCatalog& cat) {
        UniValue req(UniValue::VOBJ);
        req.pushKV("method", "getmodelrelease");
        req.pushKV("params", UniValue(UniValue::VARR));
        UniValue result;
        std::string code, err;
        return DispatchHelperRpc(cat, req, result, code, err);
    };
    const fs::path first_dir = m_args.GetDataDirBase() / "econ-first";
    const fs::path dir = m_args.GetDataDirBase() / "econ-two-workers";
    fs::create_directories(first_dir);
    fs::create_directories(dir);
    ModelCatalog first{first_dir, 8 << 20};
    BOOST_REQUIRE(call(first));
    // A directory the economy has not loaded yet: both workers reach the load.
    ModelCatalog cat{dir, 8 << 20};
    std::atomic<int> ok{0};
    std::thread worker([&] { for (int i = 0; i < 20; ++i) ok += call(cat) ? 1 : 0; });
    for (int i = 0; i < 20; ++i) ok += call(cat) ? 1 : 0;
    worker.join();
    BOOST_CHECK_EQUAL(ok.load(), 40);
}

BOOST_AUTO_TEST_CASE(econ_fund_01_card_math)
{
    using namespace modelnet;
    int64_t milli = 0;
    const int64_t target = 500 * COIN_ATOMS;
    const int64_t confirmed = 371 * COIN_ATOMS;
    BOOST_REQUIRE(FundedPercentMilli(confirmed, target, milli));
    BOOST_CHECK_EQUAL(milli, 74200);
    BOOST_CHECK_CLOSE(MilliToDisplayPercent(milli), 74.2, 0.0001);
    BOOST_CHECK_EQUAL(RemainingAtoms(target, confirmed), 129 * COIN_ATOMS);
    BOOST_CHECK(!FundedPercentMilli(0, 0, milli));
    BOOST_CHECK_EQUAL(AutomaticSpendAtoms(), 0);
    BOOST_CHECK(!EconomyTouchesMonetaryConsensus());
}

BOOST_AUTO_TEST_CASE(econ_fund_02_pledged_not_funded)
{
    using namespace modelnet;
    SearchHit h;
    h.rec.display_name = "Campaign";
    h.rec.canonical_name = "Campaign";
    ReleaseCampaign c;
    c.release_id.data[0] = 1;
    c.model_id.data[0] = 2;
    c.target_atoms = 500 * COIN_ATOMS;
    c.pledged_atoms = 450 * COIN_ATOMS;
    FundingObservation f;
    f.confirmed_known = true;
    f.confirmed_funded_atoms = 200 * COIN_ATOMS;
    f.funding_source = "CHAIN_OBSERVATION";
    const auto e = ComposeEconomyEntry(h, &c, f);
    BOOST_CHECK(e.value_known);
    BOOST_CHECK_EQUAL(e.remaining_atoms, 300 * COIN_ATOMS);
    BOOST_CHECK_EQUAL(e.campaign.pledged_atoms, 450 * COIN_ATOMS);
    BOOST_CHECK_NE(e.funded_percent_milli, 90000);
    const UniValue j = EconomyReleaseJson(e);
    BOOST_CHECK_EQUAL(j["pledged_atoms"].getInt<int64_t>(), 450 * COIN_ATOMS);
    BOOST_CHECK_EQUAL(j["confirmed_funded_atoms"].getInt<int64_t>(), 200 * COIN_ATOMS);
    BOOST_CHECK(j.exists("pledged_percent"));
    BOOST_CHECK(j.exists("funded_percent"));
    BOOST_CHECK_LT(j["funded_percent"].get_real(), 50.0);
}

BOOST_AUTO_TEST_CASE(econ_fund_03_hashlock_sha256)
{
    using namespace modelnet;
    SearchHit h;
    ReleaseCampaign c;
    c.release_id.data[0] = 9;
    c.model_id.data[0] = 8;
    c.target_atoms = 1;
    c.key_hash.data[0] = 0xab;
    UniValue opts(UniValue::VOBJ);
    opts.pushKV("hashlock_algorithm", "HASH160");
    std::string err;
    BOOST_CHECK(!RejectHash160Campaign(opts, err));
    const auto e = ComposeEconomyEntry(h, &c, {});
    const UniValue j = EconomyReleaseJson(e);
    BOOST_CHECK_EQUAL(j["hashlock_algorithm"].get_str(), "SHA256");
    BOOST_CHECK_EQUAL(j["assurance"].get_str(), "KEY_RELEASE_ONLY");
    BOOST_CHECK_EQUAL(j["key_hash"].get_str(), c.key_hash.Hex());
    BOOST_CHECK(!j.exists("secret"));
}

BOOST_AUTO_TEST_CASE(econ_fund_04_refund_status)
{
    using namespace modelnet;
    SearchHit h;
    ReleaseCampaign c;
    c.release_id.data[0] = 3;
    c.target_atoms = 10;
    c.refund_height = 100;
    FundingObservation f;
    f.refund_status = RefundStatus::NOT_MATURE;
    f.chain_height_known = true;
    f.chain_height = 50;
    auto e = ComposeEconomyEntry(h, &c, f);
    BOOST_CHECK_EQUAL(std::string(RefundStatusName(e.fund.refund_status)), "NOT_MATURE");
    f.refund_status = RefundStatus::AVAILABLE;
    f.refund_available_locally = true;
    f.wallet_contributor = true;
    e = ComposeEconomyEntry(h, &c, f);
    BOOST_CHECK_EQUAL(e.lifecycle, ModelLifecycle::REFUND_AVAILABLE);
    bool has_refund = false;
    for (const auto a : e.actions) {
        if (a == EconomyAction::REFUND) has_refund = true;
    }
    BOOST_CHECK(has_refund);
}

BOOST_AUTO_TEST_CASE(econ_action_01_to_04)
{
    using namespace modelnet;
    SearchHit pub;
    pub.rec.display_name = "Public";
    pub.rec.canonical_name = "Public";
    auto e = ComposeEconomyEntry(pub, nullptr, {});
    BOOST_CHECK_EQUAL(std::string(ModelResultTypeName(e.result_type)), "PUBLIC_MODEL");
    BOOST_CHECK(e.downloadable_now);
    std::string acts;
    for (const auto a : e.actions) acts += std::string(EconomyActionName(a)) + ",";
    BOOST_CHECK(acts.find("DOWNLOAD") != std::string::npos);
    BOOST_CHECK(acts.find("KEEP") != std::string::npos);
    BOOST_CHECK(acts.find("COPY_URI") != std::string::npos);

    ReleaseCampaign c;
    c.release_id.data[0] = 1;
    c.target_atoms = 500;
    SearchHit h = pub;
    FundingObservation f;
    e = ComposeEconomyEntry(h, &c, f);
    BOOST_CHECK_EQUAL(e.lifecycle, ModelLifecycle::FUNDING);
    BOOST_CHECK(e.fundable_now);
    acts.clear();
    for (const auto a : e.actions) acts += std::string(EconomyActionName(a)) + ",";
    BOOST_CHECK(acts.find("VIEW_RELEASE") != std::string::npos);
    BOOST_CHECK(acts.find("FUND_RELEASE") != std::string::npos);

    f.confirmed_known = true;
    f.confirmed_funded_atoms = 500;
    e = ComposeEconomyEntry(h, &c, f);
    BOOST_CHECK_EQUAL(e.lifecycle, ModelLifecycle::FUNDED_AWAITING_RELEASE);
    acts.clear();
    for (const auto a : e.actions) acts += std::string(EconomyActionName(a)) + ",";
    BOOST_CHECK(acts.find("WAIT_FOR_UNLOCK") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(econ_lifecycle_transition_same_model)
{
    using namespace modelnet;
    SearchHit h;
    h.rec.model_id.data[0] = 7;
    h.rec.display_name = "X";
    h.rec.canonical_name = "X";
    ReleaseCampaign c;
    c.release_id.data[0] = 7;
    c.model_id = h.rec.model_id;
    c.target_atoms = 10;
    FundingObservation f;
    auto e1 = ComposeEconomyEntry(h, &c, f);
    BOOST_CHECK_EQUAL(e1.lifecycle, ModelLifecycle::FUNDING);
    f.confirmed_known = true;
    f.confirmed_funded_atoms = 10;
    auto e2 = ComposeEconomyEntry(h, &c, f);
    BOOST_CHECK_EQUAL(e2.lifecycle, ModelLifecycle::FUNDED_AWAITING_RELEASE);
    c.secret_disclosed = true;
    auto e3 = ComposeEconomyEntry(h, &c, f);
    BOOST_CHECK_EQUAL(e3.lifecycle, ModelLifecycle::SECRET_DISCLOSED);
    c.plaintext_verified = true;
    auto e4 = ComposeEconomyEntry(h, &c, f);
    BOOST_CHECK_EQUAL(e4.lifecycle, ModelLifecycle::PUBLIC_RELEASED);
    BOOST_CHECK_EQUAL(e1.hit.rec.model_id.Hex(), e4.hit.rec.model_id.Hex());
}

BOOST_AUTO_TEST_CASE(econ_feed_04_nearly_funded_order)
{
    using namespace modelnet;
    auto mk = [](unsigned char id, int64_t confirmed) {
        SearchHit h;
        h.rec.model_id.data[0] = id;
        h.rec.display_name = std::string("C") + std::to_string(id);
        h.rec.canonical_name = h.rec.display_name;
        ReleaseCampaign c;
        c.release_id.data[0] = id;
        c.model_id = h.rec.model_id;
        c.target_atoms = 100 * COIN_ATOMS;
        FundingObservation f;
        f.confirmed_known = true;
        f.confirmed_funded_atoms = confirmed;
        f.funding_source = "CHAIN_OBSERVATION";
        return ComposeEconomyEntry(h, &c, f);
    };
    std::vector<ModelEconomyEntry> v;
    v.push_back(mk(1, 10 * COIN_ATOMS));
    v.push_back(mk(2, 99 * COIN_ATOMS));
    v.push_back(mk(3, 75 * COIN_ATOMS));
    SortEconomyEntries(v, SearchSort::NEARLY_FUNDED);
    BOOST_CHECK_EQUAL(static_cast<int>(v[0].hit.rec.model_id.data[0]), 2);
    BOOST_CHECK_EQUAL(static_cast<int>(v[1].hit.rec.model_id.data[0]), 3);
    BOOST_CHECK_EQUAL(static_cast<int>(v[2].hit.rec.model_id.data[0]), 1);
}

BOOST_AUTO_TEST_CASE(econ_cipher_wrap_unwrap)
{
    using namespace modelnet;
    std::vector<unsigned char> secret(32, 0x5a);
    std::vector<unsigned char> plain(256, 0x11);
    plain[0] = 'S';
    std::vector<unsigned char> wrapped;
    std::string err;
    BOOST_REQUIRE(WrapBtxEnc2(secret, plain, wrapped, err));
    BOOST_CHECK(LooksLikeBtxEnc2(wrapped));
    BOOST_CHECK(!LooksLikeBtxEnc2(plain));
    std::vector<unsigned char> out;
    BOOST_REQUIRE(UnwrapBtxEnc2(secret, wrapped, out, err));
    BOOST_CHECK(out == plain);
    std::vector<unsigned char> bad(32, 0x00);
    std::vector<unsigned char> fail;
    BOOST_CHECK(!UnwrapBtxEnc2(bad, wrapped, fail, err));
    BOOST_CHECK(fail.empty());
}

BOOST_AUTO_TEST_CASE(econ_chain_join_json)
{
    using namespace modelnet;
    UniValue card(UniValue::VOBJ);
    UniValue rel(UniValue::VOBJ);
    rel.pushKV("target_atoms", 500);
    rel.pushKV("funded_atoms", 0);
    rel.pushKV("release_id", std::string(96, 'a'));
    card.pushKV("release", rel);
    card.pushKV("fundable_now", true);
    UniValue acts(UniValue::VARR);
    acts.push_back("FUND_RELEASE");
    card.pushKV("actions", acts);
    UniValue remote(UniValue::VOBJ);
    remote.pushKV("confirmed_known", true);
    remote.pushKV("funding_source", "OBSERVED_NETWORK_STATE");
    remote.pushKV("confirmed_funded_atoms", 500);
    ApplyChainObservationJson(card, remote);
    BOOST_CHECK(card["fundable_now"].isTrue());
    BOOST_CHECK_EQUAL(card["release"]["funded_atoms"].getInt<int64_t>(), 0);

    UniValue obs(UniValue::VOBJ);
    obs.pushKV("confirmed_known", true);
    obs.pushKV("funding_source", "CHAIN_OBSERVATION");
    obs.pushKV("confirmed_funded_atoms", 500);
    obs.pushKV("pending_funded_atoms", 0);
    ApplyChainObservationJson(card, obs);
    BOOST_CHECK_EQUAL(card["release"]["funding_source"].get_str(), "CHAIN_OBSERVATION");
    BOOST_CHECK_EQUAL(card["release"]["confirmed_funded_atoms"].getInt<int64_t>(), 500);
    BOOST_CHECK(card["fundable_now"].isFalse());
    BOOST_CHECK_EQUAL(card["lifecycle_state"].get_str(), "FUNDED_AWAITING_RELEASE");
}

BOOST_AUTO_TEST_CASE(econ_ingest_rejects_remote_unsigned)
{
    using namespace modelnet;
    const fs::path tmp = m_args.GetDataDirBase() / "ingest-chain";
    ModelCatalog cat{tmp, 1 << 20};
    UniValue obs(UniValue::VOBJ);
    obs.pushKV("confirmed_known", true);
    obs.pushKV("funding_source", "OBSERVED_NETWORK_STATE");
    obs.pushKV("confirmed_funded_atoms", 999);
    obs.pushKV("release_id", std::string(96, 'a'));
    UniValue req(UniValue::VOBJ);
    UniValue params(UniValue::VARR);
    params.push_back(obs);
    req.pushKV("method", "ingestchainfundingobservation");
    req.pushKV("params", params);
    UniValue result;
    std::string code, err;
    BOOST_REQUIRE(DispatchHelperRpc(cat, req, result, code, err));
    BOOST_CHECK(result.exists("accepted"));
    BOOST_CHECK(result["accepted"].isFalse());
}

BOOST_AUTO_TEST_CASE(econ_ingest_chain_height_not_wrapped)
{
    using namespace modelnet;
    const fs::path tmp = m_args.GetDataDirBase() / "ingest-chain-height";
    ModelCatalog cat{tmp, 1 << 20};
    auto ingest = [&](int64_t chain_height, std::string& code) {
        UniValue obs(UniValue::VOBJ);
        obs.pushKV("confirmed_known", true);
        obs.pushKV("funding_source", "CHAIN_OBSERVATION");
        obs.pushKV("confirmed_funded_atoms", 999);
        obs.pushKV("chain_height", chain_height);
        obs.pushKV("release_id", std::string(96, 'c'));
        UniValue params(UniValue::VARR);
        params.push_back(obs);
        UniValue req(UniValue::VOBJ);
        req.pushKV("method", "ingestchainfundingobservation");
        req.pushKV("params", params);
        UniValue result;
        std::string err;
        code.clear();
        return DispatchHelperRpc(cat, req, result, code, err) && result["accepted"].isTrue();
    };
    std::string code;
    // 2^32 + 5 was stored as chain height 5; -1 as 4294967295.
    BOOST_CHECK(!ingest((int64_t{1} << 32) + 5, code));
    BOOST_CHECK_EQUAL(code, "INVALID_PARAMETER");
    BOOST_CHECK(!ingest(-1, code));
    BOOST_CHECK_EQUAL(code, "INVALID_PARAMETER");
    BOOST_CHECK(ingest(5, code));
}

BOOST_AUTO_TEST_CASE(econ_ciphertext_needs_provider)
{
    using namespace modelnet;
    SearchHit h;
    h.rec.display_name = "Enc";
    h.rec.canonical_name = "Enc";
    ReleaseCampaign c;
    c.release_id.data[0] = 9;
    c.model_id.data[0] = 9;
    c.artifact_id.data[0] = 9;
    c.target_atoms = 10;
    FundingObservation f;
    f.ciphertext_providers_observed = 0;
    auto e = ComposeEconomyEntry(h, &c, f);
    BOOST_CHECK(!e.ciphertext_available);
    BOOST_CHECK(!e.ciphertext_cacheable);
    f.ciphertext_providers_observed = 1;
    e = ComposeEconomyEntry(h, &c, f);
    BOOST_CHECK(e.ciphertext_available);
    BOOST_CHECK(e.ciphertext_cacheable);
}

BOOST_AUTO_TEST_CASE(econ_known_zero_is_not_value_known)
{
    using namespace modelnet;
    SearchHit h;
    h.rec.display_name = "z";
    ReleaseCampaign c;
    c.release_id.data[0] = 1;
    c.model_id.data[0] = 1;
    c.target_atoms = 5'000'000;
    FundingObservation f;
    f.confirmed_known = true;
    f.confirmed_funded_atoms = 0;
    f.funding_source = "CHAIN_OBSERVATION";
    auto e = ComposeEconomyEntry(h, &c, f);
    BOOST_CHECK(!e.value_known);
    BOOST_CHECK(e.fundable_now);
    f.confirmed_funded_atoms = 2'000'000;
    e = ComposeEconomyEntry(h, &c, f);
    BOOST_CHECK(e.value_known);
    BOOST_CHECK_EQUAL(e.fund.confirmed_funded_atoms, 2'000'000);
    BOOST_CHECK(e.fundable_now);

    UniValue card(UniValue::VOBJ);
    UniValue rel(UniValue::VOBJ);
    rel.pushKV("target_atoms", 5'000'000);
    rel.pushKV("funded_atoms", 0);
    rel.pushKV("value_known", true);
    card.pushKV("release", rel);
    UniValue miss(UniValue::VOBJ);
    miss.pushKV("confirmed_known", true);
    miss.pushKV("funding_source", "CHAIN_OBSERVATION");
    miss.pushKV("confirmed_funded_atoms", 0);
    ApplyChainObservationJson(card, miss);
    BOOST_CHECK(card["release"]["value_known"].isFalse());
    BOOST_CHECK_EQUAL(card["release"]["funded_atoms"].getInt<int64_t>(), 0);
}

BOOST_AUTO_TEST_CASE(econ_card_omits_null_publisher_and_keeps_size)
{
    using namespace modelnet;
    SearchHit h;
    h.rec.display_name = "named";
    h.rec.size_bytes = 16496;
    UniValue card = SearchResultCard(h);
    BOOST_CHECK(card.exists("publisher"));
    BOOST_CHECK(!card["publisher"].exists("id"));
    BOOST_CHECK_EQUAL(card["size_bytes"].getInt<int64_t>(), 16496);
    h.rec.publisher_identity.data[0] = 0xab;
    card = SearchResultCard(h);
    BOOST_REQUIRE(card["publisher"].exists("id"));
    BOOST_CHECK_NE(card["publisher"]["id"].get_str(), std::string(96, '0'));
    BOOST_CHECK_EQUAL(card["publisher"]["id"].get_str().size(), 96U);

    ReleaseCampaign c;
    c.release_id.data[0] = 2;
    c.model_id.data[0] = 2;
    c.target_atoms = 10;
    auto entry = EconomyEntryToJson(ComposeEconomyEntry(h, &c, {}));
    BOOST_REQUIRE(entry["publisher"].exists("id"));
    BOOST_CHECK_NE(entry["publisher"]["id"].get_str(), std::string(96, '0'));
    BOOST_CHECK_EQUAL(entry["model"]["size_bytes"].getInt<int64_t>(), 16496);
    SearchHit blank;
    blank.rec.display_name = "absent";
    auto absent = EconomyEntryToJson(ComposeEconomyEntry(blank, &c, {}));
    BOOST_CHECK(absent.exists("publisher"));
    BOOST_CHECK(!absent["publisher"].exists("id"));
}

BOOST_AUTO_TEST_CASE(helper_refusal_is_structured_json)
{
    std::string code, message;
    BOOST_CHECK(modelnet::HelperRefusalFromError(
        "{\"code\":\"IMPORT_FAILED\",\"message\":\"path does not exist\",\"schema_version\":2}", code, message));
    BOOST_CHECK_EQUAL(code, "IMPORT_FAILED");
    BOOST_CHECK_EQUAL(message, "path does not exist");
    BOOST_CHECK(modelnet::HelperRefusalFromError(
        "{\"code\":\"COMPUTE_RECORD_INVALID\",\"message\":\"agreement\"}", code, message));
    BOOST_CHECK_EQUAL(code, "COMPUTE_RECORD_INVALID");
    BOOST_CHECK(!modelnet::HelperRefusalFromError("helper unix connect failed (btx-modeld not running)", code, message));
    BOOST_CHECK(!modelnet::HelperRefusalFromError("helper reply json", code, message));
    BOOST_CHECK(!modelnet::HelperRefusalFromError("unix write", code, message));
}

namespace {

std::vector<unsigned char> TinySafeTensors()
{
    std::vector<unsigned char> st(10, 0);
    WriteLE64(st.data(), 2);
    st[8] = '{';
    st[9] = '}';
    return st;
}

UniValue HelperDispatch(modelnet::ModelCatalog& cat, const std::string& method, const UniValue& params)
{
    UniValue req(UniValue::VOBJ);
    req.pushKV("method", method);
    req.pushKV("params", params);
    UniValue result;
    std::string code, err;
    BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, req, result, code, err),
                          method + " " + code + " " + err);
    return result;
}

UniValue ComputeCall(const fs::path& dir, const std::string& method, const UniValue& req)
{
    UniValue params(UniValue::VARR);
    params.push_back(req);
    UniValue result;
    std::string code, err;
    BOOST_REQUIRE_MESSAGE(modelnet::ComputeEconomySelfTestHook(dir, "regtest", method, params, result, code, err),
                          method + " " + code + " " + err);
    return result;
}

bool ComputeFail(const fs::path& dir, const std::string& method, const UniValue& req, const std::string& expect)
{
    UniValue params(UniValue::VARR);
    params.push_back(req);
    UniValue result;
    std::string code, err;
    const bool ok = modelnet::ComputeEconomySelfTestHook(dir, "regtest", method, params, result, code, err);
    BOOST_CHECK(!ok);
    BOOST_CHECK_EQUAL(code, expect);
    return !ok && code == expect;
}

void WriteResearchIdentity(const fs::path& dir, std::vector<unsigned char>& pk)
{
    std::vector<unsigned char> sk;
    std::string err;
    BOOST_REQUIRE(modelnet::GenerateMlDsa44(pk, sk, err));
    UniValue store(UniValue::VOBJ);
    store.pushKV("pk_hex", HexStr(pk));
    store.pushKV("sk_hex", HexStr(sk));
    std::ofstream out(dir / "research_identity.json");
    out << store.write();
}

const UniValue* FindReleaseCard(const UniValue& res, const std::string& release_id)
{
    if (!res.exists("results") || !res["results"].isArray()) return nullptr;
    for (size_t i = 0; i < res["results"].size(); ++i) {
        const UniValue& card = res["results"][i];
        if (card.write().find(release_id) != std::string::npos) return &res["results"][i];
    }
    return nullptr;
}

} // namespace

BOOST_AUTO_TEST_CASE(feed_wrappers_continue_from_their_cursor)
{
    // getrecentreleases, getnewmodels and getrecentlyunlockedmodels return
    // the next_cursor of the feed page they read. Passing it back must give
    // the next page, not the first one again, or a walk never ends.
    using namespace modelnet;
    const fs::path root = m_args.GetDataDirBase() / "feed-wrapper-cursor";
    ModelCatalog cat{root, 8 << 20};
    for (int i = 0; i < 3; ++i) {
        const fs::path model = root / fs::PathFromString("toy" + std::to_string(i) + ".safetensors.dir");
        fs::create_directories(model);
        const std::string header = "{\"__metadata__\":{\"n\":\"" + std::to_string(i) + "\"}}";
        std::vector<unsigned char> st(8 + header.size());
        WriteLE64(st.data(), header.size());
        std::copy(header.begin(), header.end(), st.begin() + 8);
        {
            std::ofstream out(model / "toy.safetensors", std::ios::binary);
            out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
        }
        UniValue host_params(UniValue::VARR);
        host_params.push_back(fs::PathToString(model));
        const UniValue hosted = HelperDispatch(cat, "hostmodel", host_params);
        BOOST_REQUIRE(hosted.exists("uri"));
        UniValue body(UniValue::VOBJ);
        body.pushKV("uri", hosted["uri"].get_str());
        body.pushKV("secret32_hex", std::string(64, static_cast<char>('a' + i)));
        body.pushKV("refund_height", 100000);
        body.pushKV("target_atoms", 5'000'000);
        body.pushKV("display_name", "Wrapper " + std::to_string(i));
        UniValue create_params(UniValue::VARR);
        create_params.push_back(body);
        const UniValue rel = HelperDispatch(cat, "createmodelrelease", create_params);
        UniValue claim(UniValue::VARR);
        claim.push_back(rel["release_id"].get_str());
        claim.push_back(std::string(64, static_cast<char>('a' + i)));
        HelperDispatch(cat, "claimmodelrelease", claim);
    }
    const auto page = [&](const std::string& method, const std::string& scope, const std::string& cursor) {
        UniValue o(UniValue::VOBJ);
        if (!scope.empty()) o.pushKV("scope", scope);
        o.pushKV("limit", 1);
        if (!cursor.empty()) o.pushKV("cursor", cursor);
        UniValue p(UniValue::VARR);
        p.push_back(o);
        return HelperDispatch(cat, method, p);
    };
    for (const auto& [method, scope] : std::vector<std::pair<std::string, std::string>>{
             {"getrecentreleases", "NETWORK"}, {"getnewmodels", "NETWORK"}, {"getrecentlyunlockedmodels", ""}}) {
        const UniValue first = page(method, scope, "");
        BOOST_REQUIRE_MESSAGE(first["results"].size() == 1, method);
        const std::string next = first["next_cursor"].get_str();
        BOOST_REQUIRE_MESSAGE(!next.empty(), method);
        // The second page starts after the first, so it hands out a new cursor
        // (or none at the end) instead of the same one again.
        const UniValue second = page(method, scope, next);
        BOOST_CHECK_MESSAGE(second["next_cursor"].get_str() != next, method);
    }
}

BOOST_AUTO_TEST_CASE(release_card_keeps_display_name_publisher_and_size)
{
    using namespace modelnet;
    const fs::path root = m_args.GetDataDirBase() / "release-cards";
    const fs::path model = root / "toy.safetensors.dir";
    fs::create_directories(model);
    const auto st = TinySafeTensors();
    {
        std::ofstream out(model / "toy.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
    }
    ModelCatalog cat{root, 8 << 20};
    UniValue host_params(UniValue::VARR);
    host_params.push_back(fs::PathToString(model));
    const UniValue hosted = HelperDispatch(cat, "hostmodel", host_params);
    BOOST_REQUIRE(hosted.exists("uri"));

    UniValue body(UniValue::VOBJ);
    body.pushKV("uri", hosted["uri"].get_str());
    body.pushKV("secret32_hex", std::string(64, 'a'));
    body.pushKV("refund_height", 100000);
    body.pushKV("target_atoms", 5'000'000);
    body.pushKV("display_name", "Pretty Beta");
    body.pushKV("short_description", "kept description");
    UniValue meta(UniValue::VOBJ);
    meta.pushKV("family", "toy");
    meta.pushKV("format", "safetensors");
    body.pushKV("searchable_metadata", meta);
    UniValue create_params(UniValue::VARR);
    create_params.push_back(body);
    const UniValue rel = HelperDispatch(cat, "createmodelrelease", create_params);
    BOOST_CHECK_EQUAL(rel["publish_state"].get_str(), "published");
    BOOST_CHECK(!rel["search_record_id"].get_str().empty());
    const std::string rid = rel["release_id"].get_str();
    const std::string model_id = rel["model_id"].get_str();

    UniValue rec_params(UniValue::VARR);
    rec_params.push_back(model_id);
    const UniValue rec = HelperDispatch(cat, "getmodelsearchrecord", rec_params);
    BOOST_CHECK_EQUAL(rec["display_name"].get_str(), "Pretty Beta");
    BOOST_CHECK_EQUAL(rec["short_description"].get_str(), "kept description");
    BOOST_CHECK_NE(rec["display_name"].get_str(), "toy.safetensors");
    BOOST_CHECK(rec["size_bytes"].getInt<int64_t>() > 0);

    UniValue list_q(UniValue::VOBJ);
    list_q.pushKV("scope", "LOCAL");
    list_q.pushKV("limit", 10);
    UniValue list_params(UniValue::VARR);
    list_params.push_back(list_q);
    const UniValue recent = HelperDispatch(cat, "getrecentreleases", list_params);
    const UniValue* card = FindReleaseCard(recent, rid);
    BOOST_REQUIRE(card != nullptr);
    BOOST_CHECK_EQUAL((*card)["name"].get_str(), "Pretty Beta");
    BOOST_CHECK((*card)["size_bytes"].getInt<int64_t>() > 0);
    BOOST_REQUIRE((*card)["publisher"].exists("id"));
    BOOST_CHECK_NE((*card)["publisher"]["id"].get_str(), std::string(96, '0'));
    BOOST_CHECK_EQUAL((*card)["entry"]["model"]["name"].get_str(), "Pretty Beta");
    BOOST_CHECK((*card)["entry"]["model"]["size_bytes"].getInt<int64_t>() > 0);
    BOOST_CHECK_EQUAL((*card)["entry"]["model"]["description"].get_str(), "kept description");

    const UniValue fundable = HelperDispatch(cat, "getfundablemodels", list_params);
    const UniValue* fcard = FindReleaseCard(fundable, rid);
    BOOST_REQUIRE(fcard != nullptr);
    BOOST_CHECK_EQUAL((*fcard)["name"].get_str(), "Pretty Beta");
    BOOST_CHECK((*fcard)["size_bytes"].getInt<int64_t>() > 0);
    BOOST_REQUIRE((*fcard)["publisher"].exists("id"));
    BOOST_CHECK_NE((*fcard)["publisher"]["id"].get_str(), std::string(96, '0'));

    UniValue op(UniValue::VOBJ);
    op.pushKV("release_id", rid);
    op.pushKV("txid", std::string(64, 'b'));
    op.pushKV("vout", 1);
    op.pushKV("output_script", "51");
    op.pushKV("amount_atoms", 2'000'000);
    UniValue op_params(UniValue::VARR);
    op_params.push_back(op);
    const UniValue recorded = HelperDispatch(cat, "recordmodelfundingoutpoint", op_params);
    BOOST_CHECK(recorded["accepted"].isTrue());

    UniValue econ_params(UniValue::VARR);
    econ_params.push_back(rid);
    UniValue econ = HelperDispatch(cat, "getmodelreleaseeconomics", econ_params);
    BOOST_CHECK(econ["value_known"].isFalse());
    BOOST_REQUIRE(econ.exists("funding_outpoints"));
    BOOST_CHECK_EQUAL(econ["funding_outpoints"][0]["txid"].get_str(), std::string(64, 'b'));

    UniValue zero(UniValue::VOBJ);
    zero.pushKV("confirmed_known", true);
    zero.pushKV("funding_source", "CHAIN_OBSERVATION");
    zero.pushKV("confirmed_funded_atoms", 0);
    zero.pushKV("release_id", rid);
    UniValue zero_params(UniValue::VARR);
    zero_params.push_back(zero);
    const UniValue rejected = HelperDispatch(cat, "ingestchainfundingobservation", zero_params);
    BOOST_CHECK(rejected["accepted"].isFalse());
    econ = HelperDispatch(cat, "getmodelreleaseeconomics", econ_params);
    BOOST_CHECK(econ["value_known"].isFalse());

    UniValue hit(UniValue::VOBJ);
    hit.pushKV("confirmed_known", true);
    hit.pushKV("funding_source", "CHAIN_OBSERVATION");
    hit.pushKV("confirmed_funded_atoms", 2'000'000);
    hit.pushKV("release_id", rid);
    UniValue hit_params(UniValue::VARR);
    hit_params.push_back(hit);
    const UniValue ingested = HelperDispatch(cat, "ingestchainfundingobservation", hit_params);
    BOOST_CHECK(ingested["accepted"].isTrue());
    econ = HelperDispatch(cat, "getmodelreleaseeconomics", econ_params);
    BOOST_CHECK(econ["value_known"].isTrue());
    BOOST_CHECK_EQUAL(econ["confirmed_funded_atoms"].getInt<int64_t>(), 2'000'000);
    const UniValue still = HelperDispatch(cat, "getfundablemodels", list_params);
    BOOST_REQUIRE(FindReleaseCard(still, rid) != nullptr);

    // The daemon's unrestricted local negative observation invalidates the
    // helper snapshot. It remains unknown instead of inventing confirmed zero.
    UniValue unknown(UniValue::VOBJ);
    unknown.pushKV("confirmed_known", false);
    unknown.pushKV("funding_source", "CHAIN_OBSERVATION");
    unknown.pushKV("release_id", rid);
    BOOST_REQUIRE(ShouldForwardLocalChainFundingObservation(unknown, false));
    UniValue unknown_params(UniValue::VARR);
    unknown_params.push_back(unknown);
    BOOST_CHECK(HelperDispatch(cat, "ingestchainfundingobservation", unknown_params)["accepted"].isFalse());
    econ = HelperDispatch(cat, "getmodelreleaseeconomics", econ_params);
    BOOST_CHECK(econ["value_known"].isFalse());
    BOOST_CHECK(econ["confirmed_known"].isFalse());
    BOOST_CHECK(!econ.exists("confirmed_funded_atoms"));
    BOOST_CHECK(!econ.exists("funded_percent"));

    // A restricted negative view must not erase the unrestricted snapshot.
    BOOST_REQUIRE(HelperDispatch(cat, "ingestchainfundingobservation", hit_params)["accepted"].isTrue());
    BOOST_CHECK(!ShouldForwardLocalChainFundingObservation(unknown, true));
    econ = HelperDispatch(cat, "getmodelreleaseeconomics", econ_params);
    BOOST_CHECK_EQUAL(econ["confirmed_funded_atoms"].getInt<int64_t>(), 2'000'000);
    BOOST_CHECK(HelperDispatch(cat, "ingestchainfundingobservation", zero_params)["accepted"].isFalse());
    econ = HelperDispatch(cat, "getmodelreleaseeconomics", econ_params);
    BOOST_CHECK(econ["confirmed_known"].isFalse());
    BOOST_CHECK(!econ.exists("confirmed_funded_atoms"));
}

BOOST_AUTO_TEST_CASE(peer_and_restricted_feeds_omit_local_wallet_observation)
{
    // btxd joins release cards against the local wallets and ingests the result
    // (ObserveReleaseFunding reads mapWallet). The peer route ext/feed must not
    // hand that wallet state, or the funding event it causes, to a remote peer,
    // and the restricted view btxd uses for a wallet-restricted RPC user must
    // not show it to that user.
    using namespace modelnet;
    const fs::path root = m_args.GetDataDirBase() / "peer-feed";
    const fs::path model = root / "toy.safetensors.dir";
    fs::create_directories(model);
    const auto st = TinySafeTensors();
    {
        std::ofstream out(model / "toy.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
    }
    ModelCatalog cat{root, 8 << 20};
    UniValue host_params(UniValue::VARR);
    host_params.push_back(fs::PathToString(model));
    const UniValue hosted = HelperDispatch(cat, "hostmodel", host_params);
    BOOST_REQUIRE(hosted.exists("uri"));
    UniValue body(UniValue::VOBJ);
    body.pushKV("uri", hosted["uri"].get_str());
    body.pushKV("secret32_hex", std::string(64, 'c'));
    body.pushKV("refund_height", 100000);
    body.pushKV("target_atoms", 5'000'000);
    body.pushKV("display_name", "Peer Feed");
    UniValue create_params(UniValue::VARR);
    create_params.push_back(body);
    const UniValue rel = HelperDispatch(cat, "createmodelrelease", create_params);
    const std::string rid = rel["release_id"].get_str();

    UniValue obs(UniValue::VOBJ);
    obs.pushKV("confirmed_known", true);
    obs.pushKV("funding_source", "CHAIN_OBSERVATION");
    obs.pushKV("confirmed_funded_atoms", 1'234'567);
    obs.pushKV("wallet_contributor", true);
    obs.pushKV("refund_available_locally", true);
    obs.pushKV("chain_height", 150);
    obs.pushKV("release_id", rid);
    UniValue obs_params(UniValue::VARR);
    obs_params.push_back(obs);
    BOOST_REQUIRE(HelperDispatch(cat, "ingestchainfundingobservation", obs_params)["accepted"].isTrue());

    // The local view still has the wallet observation.
    UniValue econ_params(UniValue::VARR);
    econ_params.push_back(rid);
    const UniValue econ = HelperDispatch(cat, "getmodelreleaseeconomics", econ_params);
    BOOST_CHECK_EQUAL(econ["confirmed_funded_atoms"].getInt<int64_t>(), 1'234'567);

    NativeRequest req;
    req.method = "POST";
    req.path = "/btx-model/2/ext/feed";
    req.body = R"({"limit":50})";
    NativeResponse resp;
    BOOST_REQUIRE(HandleNativeRequest(cat, req, resp));
    BOOST_REQUIRE_EQUAL(resp.status, 200);
    BOOST_CHECK(resp.body.find(rid) != std::string::npos);
    BOOST_CHECK(resp.body.find("1234567") == std::string::npos);
    BOOST_CHECK(resp.body.find("\"wallet_local_state\":true") == std::string::npos);
    BOOST_CHECK(resp.body.find("\"refund_available_locally\":true") == std::string::npos);
    BOOST_CHECK(resp.body.find("RELEASE_FUNDING_CHANGED") == std::string::npos);
    BOOST_CHECK(resp.body.find("\"funded_percent\"") == std::string::npos);

    UniValue feed_query(UniValue::VOBJ);
    feed_query.pushKV("mode", "FUNDING_ACTIVITY");
    feed_query.pushKV("scope", "LOCAL");
    UniValue feed_args(UniValue::VARR);
    feed_args.push_back(feed_query);
    // The unrestricted local feed lists the funding event of the wallet join...
    const std::string local_feed = HelperDispatch(cat, "getmodelfeed", feed_args).write();
    BOOST_CHECK(local_feed.find("RELEASE_FUNDING_CHANGED") != std::string::npos);
    // ...the restricted view does not.
    for (const char* feed_method : {"getmodelfeed", "getreleasefeed"}) {
        UniValue scoped(UniValue::VARR);
        scoped.push_back(feed_method);
        scoped.push_back(feed_args);
        const UniValue restricted = HelperDispatch(cat, "getrestrictedmodelview", scoped);
        const std::string body = restricted.write();
        BOOST_CHECK_MESSAGE(body.find("RELEASE_FUNDING_CHANGED") == std::string::npos, feed_method);
        BOOST_CHECK_MESSAGE(body.find("RELEASE_FUNDED\"") == std::string::npos, feed_method);
        BOOST_CHECK_MESSAGE(body.find("1234567") == std::string::npos, feed_method);
        // The public campaign is still listed.
        BOOST_CHECK_MESSAGE(body.find(rid) != std::string::npos, feed_method);
    }
}

// searchmodels leaves out a model the operator hid and every model of a
// publisher the operator muted. The feed, local and on the ext/feed peer route,
// listed both.
BOOST_AUTO_TEST_CASE(feed_leaves_out_hidden_models_and_muted_publishers)
{
    using namespace modelnet;
    const fs::path root = m_args.GetDataDirBase() / "feed-hide-mute";
    const fs::path model = root / "toy.safetensors.dir";
    fs::create_directories(model);
    const auto st = TinySafeTensors();
    {
        std::ofstream out(model / "toy.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
    }
    ModelCatalog cat{root, 8 << 20};
    UniValue host_params(UniValue::VARR);
    host_params.push_back(fs::PathToString(model));
    const UniValue hosted = HelperDispatch(cat, "hostmodel", host_params);
    const std::string uri = hosted["uri"].get_str();
    const std::string model_id = hosted["model_id"].get_str();
    UniValue rec_params(UniValue::VARR);
    rec_params.push_back(model_id);
    const std::string publisher = HelperDispatch(cat, "getmodelsearchrecord", rec_params)["publisher_identity"].get_str();
    BOOST_REQUIRE(!publisher.empty());

    UniValue feed_query(UniValue::VOBJ);
    feed_query.pushKV("scope", "LOCAL");
    feed_query.pushKV("limit", 50);
    UniValue feed_args(UniValue::VARR);
    feed_args.push_back(feed_query);
    const auto lists_model = [&] {
        const bool local = HelperDispatch(cat, "getmodelfeed", feed_args).write().find(model_id) != std::string::npos;
        NativeRequest req;
        req.method = "POST";
        req.path = "/btx-model/2/ext/feed";
        req.body = R"({"limit":50})";
        NativeResponse resp;
        BOOST_REQUIRE(HandleNativeRequest(cat, req, resp));
        BOOST_REQUIRE_EQUAL(resp.status, 200);
        const bool peer = resp.body.find(model_id) != std::string::npos;
        BOOST_CHECK_EQUAL(local, peer);
        return local && peer;
    };
    BOOST_REQUIRE(lists_model());

    UniValue hide(UniValue::VARR);
    hide.push_back(uri);
    HelperDispatch(cat, "hidesearchmodel", hide);
    BOOST_CHECK_MESSAGE(!lists_model(), "the feed lists a hidden model");
    HelperDispatch(cat, "unhidesearchmodel", hide);
    BOOST_CHECK(lists_model());

    UniValue mute(UniValue::VARR);
    mute.push_back(publisher);
    HelperDispatch(cat, "mutesearchpublisher", mute);
    BOOST_CHECK_MESSAGE(!lists_model(), "the feed lists a muted publisher's model");
    HelperDispatch(cat, "unmutesearchpublisher", mute);
    BOOST_CHECK(lists_model());
}

// removemodelsearchrecord replaces a signed record with a signed tombstone,
// which searchmodels skips. The feed kept the record it had noted: getmodelfeed
// listed the model and ext/feed served the record to peers for the feed's
// whole lifetime.
BOOST_AUTO_TEST_CASE(feed_leaves_out_a_removed_search_record)
{
    using namespace modelnet;
    const fs::path root = m_args.GetDataDirBase() / "feed-removed";
    const fs::path model = root / "toy.safetensors.dir";
    fs::create_directories(model);
    const auto st = TinySafeTensors();
    {
        std::ofstream out(model / "toy.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
    }
    ModelCatalog cat{root, 8 << 20};
    UniValue host_params(UniValue::VARR);
    host_params.push_back(fs::PathToString(model));
    const std::string model_id = HelperDispatch(cat, "hostmodel", host_params)["model_id"].get_str();

    UniValue feed_query(UniValue::VOBJ);
    feed_query.pushKV("scope", "LOCAL");
    feed_query.pushKV("limit", 50);
    UniValue feed_args(UniValue::VARR);
    feed_args.push_back(feed_query);
    const auto lists_model = [&] {
        const bool local = HelperDispatch(cat, "getmodelfeed", feed_args).write().find(model_id) != std::string::npos;
        NativeRequest req;
        req.method = "POST";
        req.path = "/btx-model/2/ext/feed";
        req.body = R"({"limit":50})";
        NativeResponse resp;
        BOOST_REQUIRE(HandleNativeRequest(cat, req, resp));
        BOOST_REQUIRE_EQUAL(resp.status, 200);
        const bool peer = resp.body.find(model_id) != std::string::npos;
        BOOST_CHECK_EQUAL(local, peer);
        return local && peer;
    };
    BOOST_REQUIRE(lists_model());

    UniValue rec_params(UniValue::VARR);
    rec_params.push_back(model_id);
    const UniValue removed = HelperDispatch(cat, "removemodelsearchrecord", rec_params);
    BOOST_REQUIRE(removed["tombstone"].get_bool());
    BOOST_CHECK_MESSAGE(!lists_model(), "the feed lists a model whose search record was removed");
}

BOOST_AUTO_TEST_CASE(recent_releases_local_scope_applies_query)
{
    // The NETWORK scope passes limit and filters to getmodelfeed; the LOCAL
    // scope must apply them to local campaigns too.
    using namespace modelnet;
    const fs::path root = m_args.GetDataDirBase() / "recent-releases-limit";
    ModelCatalog cat{root, 8 << 20};
    for (int i = 0; i < 3; ++i) {
        const fs::path model = root / fs::PathFromString("toy" + std::to_string(i) + ".safetensors.dir");
        fs::create_directories(model);
        const std::string header = "{\"__metadata__\":{\"n\":\"" + std::to_string(i) + "\"}}";
        std::vector<unsigned char> st(8 + header.size());
        WriteLE64(st.data(), header.size());
        std::copy(header.begin(), header.end(), st.begin() + 8);
        {
            std::ofstream out(model / "toy.safetensors", std::ios::binary);
            out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
        }
        UniValue host_params(UniValue::VARR);
        host_params.push_back(fs::PathToString(model));
        const UniValue hosted = HelperDispatch(cat, "hostmodel", host_params);
        BOOST_REQUIRE(hosted.exists("uri"));
        UniValue body(UniValue::VOBJ);
        body.pushKV("uri", hosted["uri"].get_str());
        body.pushKV("secret32_hex", std::string(64, static_cast<char>('a' + i)));
        body.pushKV("refund_height", 100000);
        body.pushKV("target_atoms", 5'000'000);
        UniValue create_params(UniValue::VARR);
        create_params.push_back(body);
        HelperDispatch(cat, "createmodelrelease", create_params);
    }
    for (const int limit : {1, 2}) {
        UniValue q(UniValue::VOBJ);
        q.pushKV("scope", "LOCAL");
        q.pushKV("limit", limit);
        UniValue p(UniValue::VARR);
        p.push_back(q);
        const UniValue page = HelperDispatch(cat, "getrecentreleases", p);
        BOOST_CHECK_EQUAL(page["results"].size(), static_cast<size_t>(limit));
    }
    UniValue all(UniValue::VOBJ);
    all.pushKV("scope", "LOCAL");
    UniValue ap(UniValue::VARR);
    ap.push_back(all);
    BOOST_CHECK_EQUAL(HelperDispatch(cat, "getrecentreleases", ap)["results"].size(), 3U);
    // None of the three campaigns is released yet.
    UniValue filters(UniValue::VOBJ);
    filters.pushKV("released_only", true);
    all.pushKV("filters", filters);
    UniValue fp(UniValue::VARR);
    fp.push_back(all);
    BOOST_CHECK_EQUAL(HelperDispatch(cat, "getrecentreleases", fp)["results"].size(), 0U);
}

BOOST_AUTO_TEST_CASE(peer_and_restricted_views_omit_local_funding_outpoints)
{
    // preparemodelfunding and submitmodelfunding record the HTLC output script
    // and the funding outpoint of a local wallet in the release campaign. The
    // owner sees them. The peer route ext/feed and the restricted view btxd uses
    // for a wallet-restricted RPC user must not show them, while they still
    // list the release.
    using namespace modelnet;
    const fs::path root = m_args.GetDataDirBase() / "funding-outpoints";
    const fs::path model = root / "toy.safetensors.dir";
    fs::create_directories(model);
    const auto st = TinySafeTensors();
    {
        std::ofstream out(model / "toy.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
    }
    ModelCatalog cat{root, 8 << 20};
    UniValue host_params(UniValue::VARR);
    host_params.push_back(fs::PathToString(model));
    const UniValue hosted = HelperDispatch(cat, "hostmodel", host_params);
    BOOST_REQUIRE(hosted.exists("uri"));
    UniValue body(UniValue::VOBJ);
    body.pushKV("uri", hosted["uri"].get_str());
    body.pushKV("secret32_hex", std::string(64, 'c'));
    body.pushKV("refund_height", 100000);
    body.pushKV("target_atoms", 5'000'000);
    body.pushKV("display_name", "Funding Outpoints");
    UniValue create_params(UniValue::VARR);
    create_params.push_back(body);
    const UniValue rel = HelperDispatch(cat, "createmodelrelease", create_params);
    const std::string rid = rel["release_id"].get_str();

    const std::string script{"5120" + std::string(64, 'e')};
    const std::string txid{std::string(60, 'd') + "f00d"};
    UniValue so(UniValue::VOBJ);
    so.pushKV("release_id", rid);
    so.pushKV("output_script", script);
    UniValue so_params(UniValue::VARR);
    so_params.push_back(so);
    BOOST_REQUIRE(HelperDispatch(cat, "setreleaseoutputscript", so_params)["accepted"].isTrue());
    UniValue fo(UniValue::VOBJ);
    fo.pushKV("release_id", rid);
    fo.pushKV("txid", txid);
    fo.pushKV("vout", 1);
    fo.pushKV("output_script", script);
    fo.pushKV("amount_atoms", 2'000'000);
    UniValue fo_params(UniValue::VARR);
    fo_params.push_back(fo);
    BOOST_REQUIRE(HelperDispatch(cat, "recordmodelfundingoutpoint", fo_params)["accepted"].isTrue());

    UniValue rid_params(UniValue::VARR);
    rid_params.push_back(rid);
    const std::string owner = HelperDispatch(cat, "getmodelrelease", rid_params).write();
    BOOST_CHECK(owner.find(txid) != std::string::npos);
    BOOST_CHECK(owner.find(script) != std::string::npos);

    const UniValue none(UniValue::VARR);
    const std::vector<std::pair<std::string, UniValue>> reads{
        {"getmodelrelease", rid_params}, {"getmodelreleaseeconomics", rid_params}, {"getfundablemodels", none},
        {"getmodelfeed", none}, {"getreleasefeed", none}, {"getrecentreleases", none}, {"searchmodels", none},
        {"getmodeldirectory", none}, {"browsemodels", none}, {"getnewmodels", none}};
    for (const auto& [method, params] : reads) {
        UniValue scoped(UniValue::VARR);
        scoped.push_back(method);
        scoped.push_back(params);
        const std::string restricted = HelperDispatch(cat, "getrestrictedmodelview", scoped).write();
        BOOST_CHECK_MESSAGE(restricted.find(rid) != std::string::npos, method);
        BOOST_CHECK_MESSAGE(restricted.find(txid) == std::string::npos, method);
        BOOST_CHECK_MESSAGE(restricted.find(script) == std::string::npos, method);
    }

    NativeRequest req;
    req.method = "POST";
    req.path = "/btx-model/2/ext/feed";
    req.body = R"({"limit":50})";
    NativeResponse resp;
    BOOST_REQUIRE(HandleNativeRequest(cat, req, resp));
    BOOST_REQUIRE_EQUAL(resp.status, 200);
    BOOST_CHECK(resp.body.find(rid) != std::string::npos);
    BOOST_CHECK(resp.body.find(txid) == std::string::npos);
    BOOST_CHECK(resp.body.find(script) == std::string::npos);

    // pledgemodelrelease is a write that btxd sends unscoped for any RPC user.
    // Its campaign answer must leave them out as well.
    UniValue pledge_params(UniValue::VARR);
    pledge_params.push_back(rid);
    pledge_params.push_back(0);
    const UniValue pledged = HelperDispatch(cat, "pledgemodelrelease", pledge_params);
    BOOST_CHECK_EQUAL(pledged["release_id"].get_str(), rid);
    BOOST_CHECK_EQUAL(pledged["pledged_atoms"].getInt<int64_t>(), 0);
    BOOST_CHECK(pledged.write().find(txid) == std::string::npos);
    BOOST_CHECK(pledged.write().find(script) == std::string::npos);
    BOOST_CHECK(HelperDispatch(cat, "getmodelrelease", rid_params).write().find(txid) != std::string::npos);
}

BOOST_AUTO_TEST_CASE(verifycomputereceipt_does_not_persist)
{
    const std::string profile = pwc::ProfileIdHex(pwc::ToyProfile());
    const fs::path issuer = m_args.GetDataDirBase() / "receipt-issuer";
    const fs::path reader = m_args.GetDataDirBase() / "receipt-reader";
    fs::create_directories(issuer);
    fs::create_directories(reader);
    std::vector<unsigned char> pk;
    WriteResearchIdentity(issuer, pk);
    const std::string hex = HexStr(pk);

    UniValue offer(UniValue::VOBJ);
    offer.pushKV("record_type", "compute_offer_v1");
    offer.pushKV("schema_version", 1);
    offer.pushKV("created_at_ms", 1);
    offer.pushKV("expires_at_ms", 10'000'000);
    offer.pushKV("nonce", "aa");
    offer.pushKV("resource_ref", "urn:btx:pwc:demo-model");
    offer.pushKV("issuer_pubkey", hex);
    UniValue access(UniValue::VOBJ);
    access.pushKV("access_kind", "MODEL_ACCESS");
    access.pushKV("period_ms", 1'800'000);
    UniValue rights(UniValue::VARR);
    rights.push_back("USE");
    access.pushKV("rights", rights);
    offer.pushKV("access", access);
    UniValue settlement(UniValue::VOBJ);
    settlement.pushKV("profile_id", profile);
    settlement.pushKV("required_p1e_microunits", 1000);
    settlement.pushKV("schedule", "PREPAID");
    UniValue modes(UniValue::VARR);
    modes.push_back("USEFUL_JOB_RECEIPTS");
    settlement.pushKV("allowed_settlement_modes", modes);
    settlement.pushKV("qualification_required", false);
    UniValue classes(UniValue::VARR);
    classes.push_back("REGTEST_DETERMINISTIC");
    settlement.pushKV("allowed_job_classes", classes);
    UniValue sched(UniValue::VARR);
    sched.push_back(hex);
    settlement.pushKV("authorized_job_scheduler_pubkeys", sched);
    UniValue issuers(UniValue::VARR);
    issuers.push_back(hex);
    settlement.pushKV("authorized_receipt_issuer_pubkeys", issuers);
    offer.pushKV("settlement", settlement);
    UniValue policy(UniValue::VOBJ);
    policy.pushKV("transferable", false);
    policy.pushKV("cash_redeemable", false);
    policy.pushKV("cross_agreement_credit", false);
    policy.pushKV("carryover", false);
    offer.pushKV("policy", policy);

    UniValue create_offer(UniValue::VOBJ);
    create_offer.pushKV("offer", offer);
    create_offer.pushKV("now_ms", 1000);
    UniValue agr(UniValue::VOBJ);
    agr.pushKV("offer_id", ComputeCall(issuer, "createcomputeoffer", create_offer)["offer_id"]);
    agr.pushKV("subject_pubkey", hex);
    agr.pushKV("period_start_ms", 1000);
    agr.pushKV("period_end_ms", 5000);
    agr.pushKV("now_ms", 1000);
    const UniValue agreement = ComputeCall(issuer, "issuecomputeagreement", agr);

    UniValue job(UniValue::VOBJ);
    job.pushKV("agreement_id", agreement["agreement_id"]);
    job.pushKV("subject_pubkey", hex);
    job.pushKV("job_class", "REGTEST_DETERMINISTIC");
    job.pushKV("credit_p1e_microunits", 1000);
    job.pushKV("input_commitment", "in-verify");
    job.pushKV("executor_spec_commitment", "regtest-runner");
    job.pushKV("expires_at_ms", 4000);
    job.pushKV("nonce", "job-verify");
    job.pushKV("now_ms", 1100);
    UniValue res(UniValue::VOBJ);
    res.pushKV("job_id", ComputeCall(issuer, "createcomputejob", job)["job_id"]);
    res.pushKV("output_commitment", "out-verify");
    res.pushKV("now_ms", 1200);
    UniValue acc(UniValue::VOBJ);
    acc.pushKV("result_id", ComputeCall(issuer, "submitcomputejobresult", res)["result_id"]);
    acc.pushKV("expected_output_commitment", "out-verify");
    acc.pushKV("now_ms", 1300);
    const UniValue receipt = ComputeCall(issuer, "acceptcomputejobresult", acc);

    UniValue junk(UniValue::VOBJ);
    UniValue junk_env(UniValue::VOBJ);
    junk_env.pushKV("junk", 1);
    junk.pushKV("envelope", junk_env);
    BOOST_CHECK(ComputeFail(reader, "verifycomputereceipt", junk, "COMPUTE_RECORD_INVALID"));
    const UniValue empty_list = ComputeCall(reader, "listcomputereceipts", UniValue(UniValue::VOBJ));
    BOOST_CHECK_EQUAL(empty_list["records"].size(), 0U);

    UniValue ia(UniValue::VOBJ);
    ia.pushKV("envelope", agreement);
    ComputeCall(reader, "importcomputeagreement", ia);
    UniValue gj(UniValue::VOBJ);
    gj.pushKV("id", receipt["body"]["payload"]["job_id"]);
    const UniValue stored_job = ComputeCall(issuer, "getcomputejob", gj);
    UniValue ij(UniValue::VOBJ);
    ij.pushKV("envelope", stored_job);
    ij.pushKV("now_ms", 1400);
    ComputeCall(reader, "importcomputejob", ij);

    UniValue vr(UniValue::VOBJ);
    vr.pushKV("envelope", receipt);
    const UniValue checked = ComputeCall(reader, "verifycomputereceipt", vr);
    BOOST_CHECK(checked["accepted"].isTrue());
    BOOST_CHECK(checked["persisted"].isFalse());
    BOOST_CHECK_EQUAL(checked["agreement_id"].get_str(), agreement["agreement_id"].get_str());
    BOOST_CHECK_EQUAL(checked["credited_p1e_microunits"].getInt<uint64_t>(), 1000U);
    BOOST_CHECK(!checked["receipt_id"].get_str().empty());
    const UniValue still_empty = ComputeCall(reader, "listcomputereceipts", UniValue(UniValue::VOBJ));
    BOOST_CHECK_EQUAL(still_empty["records"].size(), 0U);
    UniValue get(UniValue::VOBJ);
    get.pushKV("id", checked["receipt_id"].get_str());
    BOOST_CHECK(ComputeFail(reader, "getcomputereceipt", get, "COMPUTE_RECORD_INVALID"));

    ComputeCall(reader, "importcomputereceipt", vr);
    const UniValue listed = ComputeCall(reader, "listcomputereceipts", UniValue(UniValue::VOBJ));
    BOOST_CHECK_EQUAL(listed["records"].size(), 1U);
}

BOOST_AUTO_TEST_CASE(own_models_are_not_held_by_the_publisher_quota)
{
    // The search index charges every new record to the key that signed it,
    // at most 64 per key, so that one peer cannot flood it. This node signs
    // its own hosted models with its own key, so from the 65th one on
    // hostmodel answered search_published false ("publisher spam"), and
    // the count came back with the saved index after a restart.
    using namespace modelnet;
    const fs::path root = m_args.GetDataDirBase() / "own-model-quota";
    ModelCatalog cat{root, 64 << 20};
    constexpr int MODELS = 70;
    for (int i = 0; i < MODELS; ++i) {
        const fs::path model = root / fs::PathFromString("m" + std::to_string(i) + ".dir");
        fs::create_directories(model);
        const std::string header = "{\"__metadata__\":{\"n\":\"" + std::to_string(i) + "\"}}";
        std::vector<unsigned char> st(8 + header.size());
        WriteLE64(st.data(), header.size());
        std::copy(header.begin(), header.end(), st.begin() + 8);
        {
            std::ofstream out(model / "m.safetensors", std::ios::binary);
            out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
        }
        UniValue params(UniValue::VARR);
        params.push_back(fs::PathToString(model));
        const UniValue hosted = HelperDispatch(cat, "hostmodel", params);
        BOOST_CHECK_MESSAGE(hosted["search_published"].isTrue(),
                            "model " << i << ": " << (hosted.exists("search_error") ? hosted["search_error"].write() : "?"));
    }
    // A restarted helper loads the saved index; every own record must come back.
    SearchIndex restarted;
    std::string err;
    BOOST_REQUIRE_MESSAGE(restarted.Load(cat.Store().Root().parent_path() / "search-index.json",
                                         std::chrono::duration_cast<std::chrono::milliseconds>(
                                             std::chrono::system_clock::now().time_since_epoch()).count(),
                                         err), err);
    BOOST_CHECK_EQUAL(restarted.All().size(), static_cast<size_t>(MODELS));
}

// getmodeldirectory, searchpublishers, getfundablemodels and the getmodelfeed
// filters dropped the result of ParseSearchQuery: a malformed query gave an
// unfiltered or default-sorted answer with success, while searchmodels and
// browsemodels refuse the same input.
BOOST_AUTO_TEST_CASE(malformed_search_query_is_refused)
{
    const fs::path dir = m_path_root / "economy-bad-query";
    fs::create_directories(dir);
    modelnet::ModelCatalog cat{dir, 8 << 20};
    auto refused = [&](const std::string& method, const std::string& json, const std::string& want_code = "INVALID_PARAMETER") {
        UniValue arg;
        BOOST_REQUIRE(arg.read(json));
        UniValue params(UniValue::VARR);
        params.push_back(arg);
        UniValue req(UniValue::VOBJ);
        req.pushKV("method", method);
        req.pushKV("params", params);
        UniValue result;
        std::string code, err;
        const bool ok = modelnet::DispatchHelperRpc(cat, req, result, code, err);
        BOOST_CHECK_MESSAGE(!ok, method << " accepted " << json);
        if (!ok) BOOST_CHECK_EQUAL(code, want_code);
    };
    refused("getfundablemodels", R"({"sort":"nearly-funded","limit":1})");
    refused("getfundablemodels", R"({"filters":{"min_funded_percent":"50"}})");
    refused("getmodeldirectory", R"({"filters":{"tags":"x"}})");
    refused("searchpublishers", R"({"sort":"bogus"})");
    refused("getmodelfeed", R"({"filters":{"family":7}})");
    // The same input is refused by browsemodels already (with its own code).
    refused("browsemodels", R"({"sort":"nearly-funded"})", "INVALID_PARAMS");
}

// Release-list wrappers must apply the same local display policy as the feed.
// Direct campaign lookup remains available for an operator inspecting a hidden item.
BOOST_AUTO_TEST_CASE(release_lists_respect_local_hide_without_changing_campaigns)
{
    using namespace modelnet;
    const fs::path root = m_args.GetDataDirBase() / "release-list-visibility";
    ModelCatalog cat{root, 64 << 20};
    std::vector<std::string> ids, uris, releases;
    for (int i = 0; i < 4; ++i) {
        const fs::path file = root / fs::PathFromString("model" + std::to_string(i) + ".safetensors");
        fs::create_directories(root);
        const std::string header = "{\"__metadata__\":{\"case\":\"" + std::to_string(i) + "\"}}";
        std::vector<unsigned char> bytes(8 + header.size());
        WriteLE64(bytes.data(), header.size());
        std::copy(header.begin(), header.end(), bytes.begin() + 8);
        { std::ofstream out(file, std::ios::binary); out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size()); }
        UniValue host(UniValue::VARR);
        host.push_back(fs::PathToString(file));
        const auto model = HelperDispatch(cat, "hostmodel", host);
        ids.push_back(model["model_id"].get_str());
        uris.push_back(model["uri"].get_str());
        const std::string secret(64, static_cast<char>('a' + i));
        UniValue body(UniValue::VOBJ);
        body.pushKV("uri", uris.back());
        body.pushKV("secret32_hex", secret);
        body.pushKV("refund_height", 100000);
        body.pushKV("target_atoms", 5'000'000);
        body.pushKV("display_name", "Visibility " + std::to_string(i));
        UniValue create(UniValue::VARR);
        create.push_back(body);
        releases.push_back(HelperDispatch(cat, "createmodelrelease", create)["release_id"].get_str());
        if (i >= 2) {
            UniValue claim(UniValue::VARR);
            claim.push_back(releases.back());
            claim.push_back(secret);
            BOOST_REQUIRE(HelperDispatch(cat, "claimmodelrelease", claim)["secret_disclosed"].get_bool());
        }
    }
    const auto campaigns = [&] {
        std::ifstream in(root / "campaigns.json", std::ios::binary);
        BOOST_REQUIRE(in.good());
        return std::string(std::istreambuf_iterator<char>(in), {});
    };
    const std::string original = campaigns();
    std::function<bool(const UniValue&, const std::string&)> contains;
    contains = [&](const UniValue& v, const std::string& id) {
        if (v.isStr()) return v.get_str() == id || v.get_str() == "btx://" + id;
        if (v.isArray() || v.isObject()) {
            for (const auto& child : v.getValues()) if (contains(child, id)) return true;
        }
        return false;
    };
    const auto check = [&](bool hidden) {
        for (const std::string method : {"getrecentreleases", "getfundablemodels", "getrecentlyunlockedmodels"}) {
            UniValue q(UniValue::VOBJ);
            q.pushKV("scope", "LOCAL");
            q.pushKV("limit", 100);
            UniValue args(UniValue::VARR);
            args.push_back(q);
            const UniValue page = HelperDispatch(cat, method, args);
            BOOST_REQUIRE(page["results"].isArray());
            for (int i = 0; i < 4; ++i) {
                const bool applies = method == "getrecentreleases" ||
                    (method == "getfundablemodels" ? i < 2 : i >= 2);
                if (applies) {
                    const bool want = !hidden || i % 2 == 1;
                    BOOST_CHECK_MESSAGE(contains(page["results"], ids[i]) == want,
                                        method << ": model " << i << ", hidden=" << (hidden ? 1 : 0));
                }
            }
        }
        for (int i = 0; i < 4; ++i) {
            UniValue id(UniValue::VARR);
            id.push_back(releases[i]);
            BOOST_CHECK(contains(HelperDispatch(cat, "getmodelrelease", id), ids[i]));
        }
        BOOST_CHECK_EQUAL(campaigns(), original);
    };
    check(false);
    for (const int i : {0, 2}) {
        UniValue args(UniValue::VARR);
        args.push_back(uris[i]);
        BOOST_REQUIRE(HelperDispatch(cat, "hidesearchmodel", args)["hidden"].get_bool());
    }
    check(true);
    for (const int i : {0, 2}) {
        UniValue args(UniValue::VARR);
        args.push_back(uris[i]);
        BOOST_CHECK(!HelperDispatch(cat, "unhidesearchmodel", args)["hidden"].get_bool());
    }
    check(false);
}

BOOST_AUTO_TEST_CASE(econ_unknown_funding_is_not_printed_as_zero)
{
    // A campaign card without a chain observation must not show a confirmed
    // total of 0: the helper has no observation, so the total is unknown.
    using namespace modelnet;
    SearchHit h;
    h.rec.display_name = "Unobserved";
    ReleaseCampaign c;
    c.release_id.data[0] = 7;
    c.model_id.data[0] = 8;
    c.target_atoms = 500 * COIN_ATOMS;
    FundingObservation f; // confirmed_known stays false
    UniValue j = EconomyReleaseJson(ComposeEconomyEntry(h, &c, f));
    BOOST_REQUIRE(j.exists("confirmed_known"));
    BOOST_CHECK(!j["confirmed_known"].get_bool());
    BOOST_CHECK(!j.exists("confirmed_funded_atoms"));
    BOOST_CHECK(!j["value_known"].get_bool());

    f.confirmed_known = true;
    f.confirmed_funded_atoms = 0;
    f.funding_source = "CHAIN_OBSERVATION";
    j = EconomyReleaseJson(ComposeEconomyEntry(h, &c, f));
    BOOST_CHECK(j["confirmed_known"].get_bool());
    BOOST_CHECK_EQUAL(j["confirmed_funded_atoms"].getInt<int64_t>(), 0);

    f.confirmed_funded_atoms = 200 * COIN_ATOMS;
    j = EconomyReleaseJson(ComposeEconomyEntry(h, &c, f));
    BOOST_CHECK(j["confirmed_known"].get_bool());
    BOOST_CHECK_EQUAL(j["confirmed_funded_atoms"].getInt<int64_t>(), 200 * COIN_ATOMS);

    // A chain observation joined onto a card from a peer marks it known.
    UniValue card(UniValue::VOBJ);
    UniValue rel(UniValue::VOBJ);
    rel.pushKV("target_atoms", 500 * COIN_ATOMS);
    rel.pushKV("confirmed_known", false);
    card.pushKV("release", rel);
    UniValue obs(UniValue::VOBJ);
    obs.pushKV("funding_source", "CHAIN_OBSERVATION");
    obs.pushKV("confirmed_known", true);
    obs.pushKV("confirmed_funded_atoms", 100 * COIN_ATOMS);
    ApplyChainObservationJson(card, obs);
    BOOST_CHECK(card["release"]["confirmed_known"].get_bool());
    BOOST_CHECK_EQUAL(card["release"]["confirmed_funded_atoms"].getInt<int64_t>(), 100 * COIN_ATOMS);
}

BOOST_AUTO_TEST_SUITE_END()
