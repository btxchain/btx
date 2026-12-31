// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <bitcoin-build-config.h> // IWYU pragma: keep
#include <modelnet/catalog.h>
#include <modelnet/helper.h>
#include <modelnet/identity.h>
#include <modelnet/model_watch.h>
#include <modelnet/resource_uri.h>
#include <modelnet/subscription_mandate.h>
#include <span.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/fs.h>
#include <util/strencodings.h>

#include <boost/test/unit_test.hpp>

#include <fstream>
#include <iterator>
#include <memory>

#include <atomic>
#include <chrono>
#include <set>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(modelnet_watch_tests, BasicTestingSetup)

namespace {

modelnet::ModelEvent MakeSigned(const std::string& publisher, const std::string& oid,
                                 modelnet::ModelEventType t = modelnet::ModelEventType::MODEL_PUBLISHED)
{
    modelnet::ModelEvent e;
    e.event_type = t;
    e.object_id = oid;
    e.model_id = oid;
    e.publisher_id = publisher;
    e.verification_state = "SIGNED_OK";
    e.source = "SEARCH";
    e.record_sequence = 1;
    e.match.family = "qwen";
    e.match.architecture = "transformer";
    e.match.display_name = "Qwen";
    e.match.canonical_name = "Qwen";
    e.match.tags = {"gguf"};
    return e;
}

UniValue RpcParamsObj(const UniValue& o)
{
    UniValue p(UniValue::VARR);
    p.push_back(o);
    return p;
}

UniValue HelperReq(const std::string& method, const UniValue& arg)
{
    UniValue req(UniValue::VOBJ);
    req.pushKV("method", method);
    req.pushKV("params", arg.isArray() ? arg : RpcParamsObj(arg));
    return req;
}

std::string HexBytes(const std::vector<unsigned char>& b)
{
    return HexStr(Span<const unsigned char>{b.data(), b.size()});
}

UniValue ChannelRpcObj(const modelnet::SignedChannel& ch)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("publisher_id", ch.publisher_id);
    o.pushKV("name", ch.name);
    o.pushKV("channel", ch.channel);
    o.pushKV("target_uri", ch.target_uri);
    o.pushKV("sequence", static_cast<int64_t>(ch.sequence));
    o.pushKV("expiry", ch.expiry);
    if (!ch.pubkey.empty()) o.pushKV("pubkey", HexBytes(ch.pubkey));
    o.pushKV("signature", HexBytes(ch.sig));
    return o;
}

void AssertZeroSpendNoWallet(const UniValue& o)
{
    BOOST_REQUIRE(o.isObject());
    if (o.exists("automatic_spend_atoms")) {
        BOOST_CHECK_EQUAL(o["automatic_spend_atoms"].getInt<int>(), 0);
    }
    BOOST_CHECK(!o.exists("wallet"));
    BOOST_CHECK(!o.exists("wallet_key"));
    BOOST_CHECK(!o.exists("wallet_keys"));
    BOOST_CHECK(!o.exists("wallet_signed"));
    if (o.exists("spends")) BOOST_CHECK(!o["spends"].get_bool());
    if (o.exists("channels") && o["channels"].isArray()) {
        for (const auto& ch : o["channels"].getValues()) {
            if (ch.isObject()) AssertZeroSpendNoWallet(ch);
        }
    }
}

bool ListHasChannel(const UniValue& listed, const modelnet::SignedChannel& ch)
{
    if (!listed.exists("channels") || !listed["channels"].isArray()) return false;
    for (const auto& item : listed["channels"].getValues()) {
        if (!item.isObject()) continue;
        if (item["publisher_id"].get_str() == ch.publisher_id && item["name"].get_str() == ch.name &&
            item["channel"].get_str() == ch.channel && item["target_uri"].get_str() == ch.target_uri &&
            item["sequence"].getInt<int64_t>() == static_cast<int64_t>(ch.sequence)) {
            return true;
        }
    }
    return false;
}

UniValue WatchMandateJson(const std::string& mandate_id)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("mandate_version", 1);
    o.pushKV("mandate_id", mandate_id);
    o.pushKV("owner_identity", std::string(96, 'a'));
    o.pushKV("network_id", std::string(64, '0'));
    o.pushKV("publisher_id", std::string(96, 'b'));
    UniValue kinds(UniValue::VARR);
    kinds.push_back("MODEL");
    o.pushKV("allowed_kinds", kinds);
    UniValue acts(UniValue::VARR);
    acts.push_back("FUND_WITH_MANDATE");
    o.pushKV("allowed_actions", acts);
    o.pushKV("per_action_principal_limit_atoms", "50");
    o.pushKV("total_principal_limit_atoms", "100");
    o.pushKV("total_fee_limit_atoms", "20");
    o.pushKV("outstanding_exposure_limit_atoms", "200");
    o.pushKV("max_actions", 16);
    o.pushKV("max_concurrent_reservations", 8);
    o.pushKV("expires_at_ms", "4000000000000");
    o.pushKV("refund_key_policy", "OWNER_CONTROLLED_ONLY");
    o.pushKV("minimum_confirmations", 1);
    o.pushKV("assurance_mode_restrictions", UniValue(UniValue::VARR));
    o.pushKV("revocation_counter", "0");
    return o;
}

UniValue MandateRpcArr(const UniValue& o)
{
    UniValue a(UniValue::VARR);
    a.push_back(o);
    return a;
}

size_t CountFundActions(const std::vector<modelnet::QueuedWatchAction>& acts)
{
    size_t n = 0;
    for (const auto& a : acts) {
        BOOST_CHECK(!a.spends);
        if (a.action == modelnet::ActionPolicy::FUND_WITH_MANDATE) ++n;
    }
    return n;
}

} // namespace

BOOST_AUTO_TEST_CASE(watch_match_publisher_collection_model_query)
{
    using namespace modelnet;
    ModelWatch pub;
    pub.kind = WatchKind::PUBLISHER;
    pub.publisher_id = "pub-a";
    ModelWatch other;
    other.kind = WatchKind::PUBLISHER;
    other.publisher_id = "pub-b";
    ModelWatch model;
    model.kind = WatchKind::MODEL;
    model.model_id = "mid-1";
    ModelWatch coll;
    coll.kind = WatchKind::COLLECTION;
    coll.collection_id = "col-1";
    ModelWatch q;
    q.kind = WatchKind::QUERY;
    q.filters.family = "qwen";
    q.filters.tags = {"gguf"};

    ModelEvent ev = MakeSigned("pub-a", "mid-1");
    BOOST_CHECK(WatchMatchesEvent(pub, ev));
    BOOST_CHECK(!WatchMatchesEvent(other, ev));
    BOOST_CHECK(WatchMatchesEvent(model, ev));
    BOOST_CHECK(!WatchMatchesEvent(coll, ev));
    BOOST_CHECK(WatchMatchesEvent(q, ev));

    ModelEvent unsigned_ev = ev;
    unsigned_ev.verification_state = "UNVERIFIED";
    BOOST_CHECK(!WatchMatchesEvent(pub, unsigned_ev));
    BOOST_CHECK(!WatchMatchesEvent(model, unsigned_ev));

    ModelEvent coll_ev = MakeSigned("pub-a", "col-1", ModelEventType::COLLECTION_UPDATED);
    coll_ev.collection_id = "col-1";
    coll_ev.object_kind = "COLLECTION";
    BOOST_CHECK(WatchMatchesEvent(coll, coll_ev));

    ModelEvent llama = MakeSigned("pub-a", "mid-2");
    llama.match.family = "llama";
    BOOST_CHECK(!WatchMatchesEvent(q, llama));
}

BOOST_AUTO_TEST_CASE(watch_model_requires_verified_enough)
{
    using namespace modelnet;
    const std::string mid = "mid-watch-1";
    ModelWatch model;
    model.kind = WatchKind::MODEL;
    model.model_id = mid;
    model.action = ActionPolicy::FREE_DOWNLOAD;

    ModelEvent signed_ev = MakeSigned("pub-a", mid);
    BOOST_CHECK(WatchMatchesEvent(model, signed_ev));

    ModelEvent chain = signed_ev;
    chain.verification_state = "CHAIN_OBSERVED";
    BOOST_CHECK(WatchMatchesEvent(model, chain));

    // Unsigned / local-observed remote records matching the watched id (or
    // claiming a different object_id) must not fire the watch.
    ModelEvent unverified = signed_ev;
    unverified.verification_state = "UNVERIFIED";
    unverified.object_id = "attacker-nominated";
    BOOST_CHECK(!WatchMatchesEvent(model, unverified));

    ModelEvent local = signed_ev;
    local.verification_state = "LOCAL_OBSERVED";
    local.object_id = "attacker-nominated";
    BOOST_CHECK(!WatchMatchesEvent(model, local));

    ModelSearchRecord rec;
    rec.model_id.data[0] = 0xaa;
    rec.signed_ok = false;
    rec.object_kind = "MODEL";
    rec.btx_uri = "btx://attacker-nominated";
    ModelWatch rec_watch;
    rec_watch.kind = WatchKind::MODEL;
    rec_watch.model_id = rec.model_id.Hex();
    rec_watch.action = ActionPolicy::FREE_DOWNLOAD;
    BOOST_CHECK(!SearchRecordMatchesWatch(rec_watch, rec));
    rec.signed_ok = true;
    BOOST_CHECK(SearchRecordMatchesWatch(rec_watch, rec));

    ModelWatchStore store(m_path_root / "watch-model-verified");
    std::string err;
    BOOST_REQUIRE(store.PutWatch(model, err));
    store.NoteEvent(local);
    BOOST_CHECK(store.PeekActions().empty());
    store.NoteEvent(signed_ev);
    const auto acts = store.DrainActions();
    BOOST_REQUIRE_EQUAL(acts.size(), 1U);
    BOOST_CHECK_EQUAL(ActionPolicyName(acts[0].action), std::string("FREE_DOWNLOAD"));
    BOOST_CHECK(!acts[0].spends);
    BOOST_CHECK_EQUAL(acts[0].object_id, mid);
    const UniValue j = WatchActionToJson(acts[0]);
    BOOST_CHECK_EQUAL(j["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_CHECK_EQUAL(j["getmodel_mode"].get_str(), "FREE_ONLY");
}

BOOST_AUTO_TEST_CASE(watch_free_download_queues_not_spend)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "watch-actions";
    BindModelEventLayer(dir, 32);
    ModelWatch w;
    w.kind = WatchKind::PUBLISHER;
    w.publisher_id = "pub-a";
    w.action = ActionPolicy::FREE_DOWNLOAD;
    std::string err;
    BOOST_REQUIRE(BoundModelWatchStore()->PutWatch(w, err));
    ObserveResult o;
    BOOST_REQUIRE(JournalObserve(MakeSigned("pub-a", "mid-9"), o, err));
    const auto acts = BoundModelWatchStore()->DrainActions();
    BOOST_REQUIRE_EQUAL(acts.size(), 1U);
    BOOST_CHECK_EQUAL(ActionPolicyName(acts[0].action), std::string("FREE_DOWNLOAD"));
    BOOST_CHECK(acts[0].downloads);
    BOOST_CHECK(!acts[0].spends);
    BOOST_CHECK(!acts[0].job_id.empty());
    BOOST_CHECK_EQUAL(acts[0].object_id, "mid-9");
}

BOOST_AUTO_TEST_CASE(watch_actions_queue_is_bounded)
{
    using namespace modelnet;
    // A journal that keeps 4 events: the action queue keeps at most 4 actions too,
    // dropping the oldest, and says how many it dropped.
    const fs::path dir = m_path_root / "watch-actions-bounded";
    BindModelEventLayer(dir, 4);
    ModelCatalog cat{dir, 8 << 20};
    ModelWatch w;
    w.kind = WatchKind::PUBLISHER;
    w.publisher_id = "busy-publisher";
    w.action = ActionPolicy::KEEP;
    std::string err, code;
    BOOST_REQUIRE(BoundModelWatchStore()->PutWatch(w, err));
    for (int i = 0; i < 7; ++i) {
        ObserveResult observed;
        BOOST_REQUIRE(JournalObserve(MakeSigned("busy-publisher", "busy-model-" + std::to_string(i)), observed, err));
    }
    const std::vector<QueuedWatchAction> queued = BoundModelWatchStore()->PeekActions();
    BOOST_REQUIRE_EQUAL(queued.size(), 4U);
    for (size_t i = 0; i < queued.size(); ++i) {
        BOOST_CHECK_EQUAL(queued[i].object_id, "busy-model-" + std::to_string(i + 3));
    }
    UniValue peek(UniValue::VOBJ);
    peek.pushKV("drain", false);
    UniValue result;
    BOOST_REQUIRE_MESSAGE(DispatchHelperRpc(cat, HelperReq("getmodelwatchactions", peek), result, code, err), err);
    BOOST_CHECK_EQUAL(result["actions"].size(), 4U);
    BOOST_REQUIRE(result.exists("dropped_actions"));
    BOOST_CHECK_EQUAL(result["dropped_actions"].getInt<int64_t>(), 3);
}

BOOST_AUTO_TEST_CASE(watch_helper_peek_does_not_execute_or_drain)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "watch-helper-peek";
    BindModelEventLayer(dir, 32);
    ModelCatalog cat{dir, 8 << 20};
    ModelWatch watch;
    watch.kind = WatchKind::PUBLISHER;
    watch.publisher_id = "peek-publisher";
    watch.action = ActionPolicy::FREE_DOWNLOAD;
    std::string err, code;
    BOOST_REQUIRE(BoundModelWatchStore()->PutWatch(watch, err));
    ObserveResult observed;
    BOOST_REQUIRE(JournalObserve(MakeSigned("peek-publisher", "not-a-model-digest"), observed, err));
    UniValue peek(UniValue::VOBJ);
    peek.pushKV("drain", false);
    UniValue result;
    for (int attempt = 0; attempt < 2; ++attempt) {
        BOOST_REQUIRE_MESSAGE(DispatchHelperRpc(cat, HelperReq("getmodelwatchactions", peek), result, code, err), err);
        BOOST_CHECK(!result["drained"].get_bool());
        BOOST_CHECK(!result["executed_free_downloads"].get_bool());
        BOOST_REQUIRE_EQUAL(result["actions"].size(), 1U);
        BOOST_CHECK(!result["actions"][0].exists("executed"));
        BOOST_CHECK(!result["actions"][0].exists("getmodel"));
        BOOST_REQUIRE_EQUAL(BoundModelWatchStore()->PeekActions().size(), 1U);
    }
    UniValue drain(UniValue::VOBJ);
    drain.pushKV("drain", true);
    BOOST_REQUIRE_MESSAGE(DispatchHelperRpc(cat, HelperReq("getmodelwatchactions", drain), result, code, err), err);
    BOOST_CHECK(result["drained"].get_bool());
    BOOST_CHECK(result["executed_free_downloads"].get_bool());
    BOOST_REQUIRE_EQUAL(result["actions"].size(), 1U);
    BOOST_CHECK(result["actions"][0].exists("executed"));
    BOOST_CHECK(result["actions"][0].exists("getmodel_error"));
    BOOST_CHECK(BoundModelWatchStore()->PeekActions().empty());
    AssertZeroSpendNoWallet(result);
}

BOOST_AUTO_TEST_CASE(unwatch_drops_the_actions_the_watch_queued)
{
    // unwatchmodel removed the watch but not the actions it had already queued,
    // so a later drain still ran FREE_DOWNLOAD for a watch the user had dropped.
    using namespace modelnet;
    const fs::path dir = m_path_root / "watch-unwatch-queued";
    BindModelEventLayer(dir, 32);
    ModelCatalog cat{dir, 8 << 20};
    ModelWatch dropped;
    dropped.kind = WatchKind::PUBLISHER;
    dropped.publisher_id = "unwatch-publisher";
    dropped.action = ActionPolicy::FREE_DOWNLOAD;
    ModelWatch kept;
    kept.kind = WatchKind::PUBLISHER;
    kept.publisher_id = "kept-publisher";
    kept.action = ActionPolicy::FREE_DOWNLOAD;
    std::string err, code;
    BOOST_REQUIRE(BoundModelWatchStore()->PutWatch(dropped, err));
    BOOST_REQUIRE(BoundModelWatchStore()->PutWatch(kept, err));
    ObserveResult observed;
    BOOST_REQUIRE(JournalObserve(MakeSigned("unwatch-publisher", "dropped-model"), observed, err));
    BOOST_REQUIRE(JournalObserve(MakeSigned("kept-publisher", "kept-model"), observed, err));
    BOOST_REQUIRE_EQUAL(BoundModelWatchStore()->PeekActions().size(), 2U);

    UniValue un(UniValue::VOBJ);
    un.pushKV("watch_id", dropped.watch_id);
    UniValue result;
    const fs::path blocked_save = dir / "watches.json.tmp";
    BOOST_REQUIRE(fs::create_directory(blocked_save));
    BOOST_CHECK(!DispatchHelperRpc(cat, HelperReq("unwatchmodel", un), result, code, err));
    BOOST_CHECK_EQUAL(code, "IO_ERROR");
    ModelWatch stored;
    BOOST_CHECK(BoundModelWatchStore()->GetWatch(dropped.watch_id, stored));
    BOOST_CHECK_EQUAL(BoundModelWatchStore()->PeekActions().size(), 2U);
    BOOST_CHECK(ModelWatchStore{dir}.GetWatch(dropped.watch_id, stored));
    BOOST_REQUIRE(fs::remove(blocked_save));

    BOOST_REQUIRE_MESSAGE(DispatchHelperRpc(cat, HelperReq("unwatchmodel", un), result, code, err), err);
    BOOST_REQUIRE(result["removed"].get_bool());
    ModelWatchStore reopened(dir);
    BOOST_CHECK(!reopened.GetWatch(dropped.watch_id, stored));
    BOOST_CHECK(reopened.GetWatch(kept.watch_id, stored));

    const auto queued = BoundModelWatchStore()->PeekActions();
    BOOST_REQUIRE_EQUAL(queued.size(), 1U);
    BOOST_CHECK_EQUAL(queued[0].object_id, "kept-model");
    UniValue drain(UniValue::VOBJ);
    drain.pushKV("drain", true);
    BOOST_REQUIRE_MESSAGE(DispatchHelperRpc(cat, HelperReq("getmodelwatchactions", drain), result, code, err), err);
    BOOST_REQUIRE_EQUAL(result["actions"].size(), 1U);
    BOOST_CHECK_EQUAL(result["actions"][0]["object_id"].get_str(), "kept-model");
}

BOOST_AUTO_TEST_CASE(queued_actions_survive_a_restart)
{
    // An event is seen once. The queue was in memory only, so what waited in it
    // when the helper stopped was never fetched.
    using namespace modelnet;
    const fs::path dir = m_path_root / "watch-queue-restart";
    BindModelEventLayer(dir, 3);
    ModelWatchStore& store = *BoundModelWatchStore();
    std::string err;
    std::vector<ModelWatch> watches(2);
    for (size_t i = 0; i < watches.size(); ++i) {
        watches[i].kind = WatchKind::PUBLISHER;
        watches[i].publisher_id = "publisher-" + std::to_string(i);
        watches[i].action = ActionPolicy::FREE_DOWNLOAD;
        BOOST_REQUIRE(store.PutWatch(watches[i], err));
    }
    const auto observe = [&](int publisher, const std::string& model) {
        ObserveResult observed;
        BOOST_REQUIRE(JournalObserve(MakeSigned("publisher-" + std::to_string(publisher), model), observed, err));
    };
    const auto models = [](const std::vector<QueuedWatchAction>& actions) {
        std::vector<std::string> out;
        for (const auto& a : actions) {
            BOOST_CHECK(a.action == ActionPolicy::FREE_DOWNLOAD && a.downloads && !a.spends && !a.requires_mandate);
            out.push_back(a.object_id);
        }
        return out;
    };
    const auto reopened = [&] { return models(ModelWatchStore{dir, 3}.PeekActions()); };
    using Models = std::vector<std::string>;

    observe(0, "a");
    observe(1, "b");
    BOOST_CHECK(reopened() == (Models{"a", "b"}));
    // The queue keeps its bound, and so does the file.
    for (int i = 0; i < 20; ++i) observe(0, "more-" + std::to_string(i));
    observe(1, "c");
    BOOST_CHECK(models(store.PeekActions()) == (Models{"more-18", "more-19", "c"}));
    BOOST_CHECK(reopened() == (Models{"more-18", "more-19", "c"}));
    BOOST_CHECK_LT(fs::file_size(dir / "watch-actions.jsonl"), 6000U);

    // A line that was cut off is skipped, and the next action is not added to it.
    {
        std::ofstream out(dir / "watch-actions.jsonl", std::ios::app);
        out << "{\"watch_id\":\"";
    }
    {
        ModelWatchStore again{dir, 3};
        auto actions = again.PeekActions();
        BOOST_REQUIRE_EQUAL(actions.size(), 3U);
        BOOST_CHECK_EQUAL(again.DrainActions().size(), 3U);
        BOOST_CHECK(reopened().empty());
        again.PutBackAction(actions[1]);
        again.PutBackAction(actions[2]);
        BOOST_CHECK(reopened() == (Models{"more-19", "c"}));
        // An action goes with its watch.
        BOOST_REQUIRE(again.RemoveWatch(watches[1].watch_id, err));
        BOOST_CHECK(reopened() == (Models{"more-19"}));
    }
}

BOOST_AUTO_TEST_CASE(watch_persist_restart)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "watch-persist";
    std::string wid;
    {
        ModelWatchStore s(dir);
        ModelWatch w;
        w.kind = WatchKind::MODEL;
        w.model_id = "abc";
        w.action = ActionPolicy::KEEP;
        std::string err;
        BOOST_REQUIRE(s.PutWatch(w, err));
        wid = w.watch_id;
        BOOST_CHECK(fs::exists(dir / "watches.json"));
    }
    ModelWatchStore s2(dir);
    ModelWatch got;
    BOOST_REQUIRE(s2.GetWatch(wid, got));
    BOOST_CHECK_EQUAL(got.model_id, "abc");
    BOOST_CHECK_EQUAL(ActionPolicyName(got.action), std::string("KEEP"));
}

// watches.json and channels.json that are there but cannot be read are kept:
// the store refuses to save over them instead of writing an empty store.
BOOST_AUTO_TEST_CASE(unreadable_watch_files_are_kept)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "watch-unreadable";
    fs::create_directories(dir);
    const std::string garbage = "{\"watches\":[";
    const auto plant = [&](const char* name) {
        std::ofstream out(dir / name, std::ios::binary | std::ios::trunc);
        out << garbage;
    };
    const auto read_all = [&](const char* name) {
        std::ifstream in(dir / name, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    };
    plant("watches.json");
    plant("channels.json");
    ModelWatchStore store(dir);
    std::string err;
    ModelWatch w;
    w.kind = WatchKind::PUBLISHER;
    w.publisher_id = "pub-u";
    BOOST_CHECK(!store.PutWatch(w, err));
    BOOST_CHECK_EQUAL(read_all("watches.json"), garbage);

    std::vector<unsigned char> pk, sk;
    BOOST_REQUIRE(GenerateMlDsa44(pk, sk, err));
    Digest48 mid{};
    mid.data[0] = 0x33;
    std::string uri;
    BOOST_REQUIRE(EncodeResource(ResourceKind::MODEL, mid, uri, err));
    SignedChannel ch;
    ch.pubkey = pk;
    ch.name = "coder";
    ch.channel = "stable";
    ch.target_uri = uri;
    ch.sequence = 1;
    BOOST_REQUIRE(SignSignedChannel(ch, Span<const unsigned char>{sk.data(), sk.size()}, err));
    BOOST_CHECK(!store.ApplySignedChannel(ch, err));
    BOOST_CHECK_EQUAL(read_all("channels.json"), garbage);
}

// The same for files that are JSON but hold a field of the wrong type. It threw
// out of the constructor, and the helper did not start.
BOOST_AUTO_TEST_CASE(watch_files_with_a_wrong_type_are_kept)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "watch-wrong-type";
    fs::create_directories(dir);
    const std::string watches{R"({"watches":[{"watch_id":"a","kind":"PUBLISHER","publisher_id":"p"},{"watch_id":"b","created_at":"x"}]})"};
    const std::string channels{R"({"channels":[{"name":"n","channel":"stable","sequence":"x"}]})"};
    std::ofstream(dir / "watches.json", std::ios::binary) << watches;
    std::ofstream(dir / "channels.json", std::ios::binary) << channels;
    const auto read_all = [&](const char* name) {
        std::ifstream in(dir / name, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    };
    std::unique_ptr<ModelWatchStore> store;
    BOOST_REQUIRE_NO_THROW(store = std::make_unique<ModelWatchStore>(dir));
    std::string err;
    ModelWatch w;
    w.kind = WatchKind::PUBLISHER;
    w.publisher_id = "pub-w";
    BOOST_CHECK(!store->PutWatch(w, err));
    BOOST_CHECK_EQUAL(err, "watches.json cannot be read; it is kept and not replaced");
    BOOST_CHECK_EQUAL(read_all("watches.json"), watches);

    std::vector<unsigned char> pk, sk;
    BOOST_REQUIRE(GenerateMlDsa44(pk, sk, err));
    Digest48 mid{};
    mid.data[0] = 0x33;
    SignedChannel ch;
    ch.pubkey = pk;
    ch.name = "coder";
    ch.channel = "stable";
    BOOST_REQUIRE(EncodeResource(ResourceKind::MODEL, mid, ch.target_uri, err));
    ch.sequence = 1;
    BOOST_REQUIRE(SignSignedChannel(ch, Span<const unsigned char>{sk.data(), sk.size()}, err));
    BOOST_CHECK(!store->ApplySignedChannel(ch, err));
    BOOST_CHECK_EQUAL(read_all("channels.json"), channels);
}

BOOST_AUTO_TEST_CASE(watch_longpoll_timeout)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "watch-longpoll";
    BindModelEventLayer(dir, 16);
    UniValue p(UniValue::VOBJ);
    p.pushKV("cursor", static_cast<int64_t>(BoundModelEventJournal()->Cursor()));
    p.pushKV("timeout_ms", 120);
    UniValue result;
    std::string code, err;
    const auto t0 = std::chrono::steady_clock::now();
    BOOST_REQUIRE(DispatchModelWatchRpc("waitformodelevent", RpcParamsObj(p), result, code, err, nullptr));
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    BOOST_CHECK(result["events"].isArray());
    BOOST_CHECK_EQUAL(result["events"].size(), 0U);
    BOOST_CHECK(result["timeout"].get_bool());
    BOOST_CHECK(!result["interrupted"].get_bool());
    BOOST_CHECK_GE(ms, 50);
    BOOST_CHECK_LT(ms, 2000);

    std::atomic<bool> stop{true};
    UniValue r2;
    BOOST_REQUIRE(DispatchModelWatchRpc("waitformodelevent", RpcParamsObj(p), r2, code, err, &stop));
    BOOST_CHECK(r2["interrupted"].get_bool());
}

BOOST_AUTO_TEST_CASE(events_cursor_continues_after_the_last_event_returned)
{
    using namespace modelnet;
    // getmodelevents and waitformodelevent return at most a page of events and a
    // cursor to continue from (doc/modelnet/events.md). Paging through must reach
    // every event, also when there are more than a page.
    const fs::path dir = m_path_root / "events-cursor";
    BindModelEventLayer(dir, 1000);
    std::string code, err;
    for (int i = 0; i < 250; ++i) {
        ObserveResult observed;
        BOOST_REQUIRE(JournalObserve(MakeSigned("cursor-publisher", "cursor-model-" + std::to_string(i)), observed, err));
    }
    const auto page = [&](const char* method, const std::string& cursor, int limit) {
        UniValue p(UniValue::VOBJ);
        p.pushKV("cursor", cursor);
        if (limit > 0) p.pushKV("limit", limit);
        p.pushKV("timeout_ms", 0);
        UniValue result;
        BOOST_REQUIRE_MESSAGE(DispatchModelWatchRpc(method, RpcParamsObj(p), result, code, err, nullptr), err);
        return result;
    };

    std::set<std::string> seen;
    std::string cursor = "0";
    for (int pages = 0; pages < 10; ++pages) {
        const UniValue r = page("getmodelevents", cursor, 0);
        if (r["events"].empty()) break;
        for (const UniValue& ev : r["events"].getValues()) seen.insert(ev["object_id"].get_str());
        cursor = r["cursor"].get_str();
    }
    BOOST_CHECK_EQUAL(seen.size(), 250U);
    BOOST_CHECK_EQUAL(cursor, "250");

    UniValue first = page("getmodelevents", "0", 0);
    BOOST_CHECK_EQUAL(first["events"].size(), 100U);
    BOOST_CHECK_EQUAL(first["cursor"].get_str(), "100");
    BOOST_CHECK_EQUAL(page("getmodelevents", "0", 10)["cursor"].get_str(), "10");
    const UniValue waited = page("waitformodelevent", "200", 0);
    BOOST_CHECK_EQUAL(waited["events"].size(), 50U);
    BOOST_CHECK_EQUAL(waited["cursor"].get_str(), "250");
    BOOST_CHECK_EQUAL(page("waitformodelevent", "0", 0)["cursor"].get_str(), "100");

    // An empty page keeps the cursor; one past the journal comes back to it.
    BOOST_CHECK_EQUAL(page("getmodelevents", "250", 0)["cursor"].get_str(), "250");
    BOOST_CHECK_EQUAL(page("getmodelevents", "9999", 0)["cursor"].get_str(), "250");
}

// Compaction dropped the dedupe keys of the events it removed: a record seen
// again (the feed refresh observes every record in the index) became a new
// event, and a watch acted on it again. getmodelevents always said gap false,
// also when events after the caller's cursor were gone, and a tombstone was
// journaled as a metadata update.
BOOST_AUTO_TEST_CASE(compacted_events_stay_deduplicated_and_report_a_gap)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "events-compacted";
    BindModelEventLayer(dir, 2);
    std::string code, err;
    for (int i = 0; i < 3; ++i) {
        ObserveResult o;
        BOOST_REQUIRE(JournalObserve(MakeSigned("gap-publisher", "gap-model-" + std::to_string(i)), o, err));
    }
    ObserveResult again;
    BOOST_REQUIRE(JournalObserve(MakeSigned("gap-publisher", "gap-model-0"), again, err));
    BOOST_CHECK(again.duplicate);
    BOOST_CHECK_EQUAL(BoundModelEventJournal()->Cursor(), 3U);

    const auto gap = [&](const std::string& cursor) {
        UniValue p(UniValue::VOBJ);
        p.pushKV("cursor", cursor);
        UniValue result;
        BOOST_REQUIRE_MESSAGE(DispatchModelWatchRpc("getmodelevents", RpcParamsObj(p), result, code, err, nullptr), err);
        return result["gap"].get_bool();
    };
    BOOST_CHECK(gap("0"));
    BOOST_CHECK(!gap("1"));
    BOOST_CHECK(!gap("3"));
    UniValue wp(UniValue::VOBJ);
    wp.pushKV("cursor", "0");
    wp.pushKV("timeout_ms", 0);
    UniValue waited;
    BOOST_REQUIRE_MESSAGE(DispatchModelWatchRpc("waitformodelevent", RpcParamsObj(wp), waited, code, err, nullptr), err);
    BOOST_CHECK(waited["gap"].get_bool());

    BindModelEventLayer(dir, 2); // restart
    BOOST_REQUIRE(JournalObserve(MakeSigned("gap-publisher", "gap-model-0"), again, err));
    BOOST_CHECK(again.duplicate);
    BOOST_CHECK_EQUAL(BoundModelEventJournal()->Cursor(), 3U);

    ModelSearchRecord rec;
    rec.model_id.data[0] = 0x61;
    rec.metadata_sequence = 2;
    rec.signed_ok = true;
    ModelEvent ev;
    BOOST_CHECK(ModelEventFromSearchRecord(rec, ev));
    rec.tombstone = true;
    BOOST_CHECK(!ModelEventFromSearchRecord(rec, ev));
}

BOOST_AUTO_TEST_CASE(watch_rpc_roundtrip)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "watch-rpc";
    BindModelEventLayer(dir, 16);
    UniValue wp(UniValue::VOBJ);
    wp.pushKV("publisher_id", "pub-rpc");
    wp.pushKV("action", "NOTIFY");
    UniValue result;
    std::string code, err;
    BOOST_REQUIRE(DispatchModelWatchRpc("watchmodelpublisher", RpcParamsObj(wp), result, code, err, nullptr));
    BOOST_CHECK(result.exists("watch_id"));
    BOOST_CHECK_EQUAL(result["filesystem_watch"].get_bool(), false);
    BOOST_CHECK_EQUAL(result["spends"].get_bool(), false);
    UniValue listed;
    BOOST_REQUIRE(DispatchModelWatchRpc("listmodelwatches", UniValue(UniValue::VARR), listed, code, err, nullptr));
    BOOST_REQUIRE_EQUAL(listed["watches"].size(), 1U);

    ObserveResult o;
    BOOST_REQUIRE(JournalObserve(MakeSigned("pub-rpc", "m1"), o, err));
    UniValue ge;
    BOOST_REQUIRE(DispatchModelWatchRpc("getmodelevents", RpcParamsObj(UniValue(UniValue::VOBJ)), ge, code, err, nullptr));
    BOOST_REQUIRE_GE(ge["events"].size(), 1U);

    UniValue seq;
    BOOST_REQUIRE(DispatchModelWatchRpc("getmodeleventsequence", UniValue(UniValue::VARR), seq, code, err, nullptr));
    BOOST_CHECK(seq["sequence"].getInt<int64_t>() >= 1);
}

BOOST_AUTO_TEST_CASE(channel_sequence_rollback_and_update_event)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "watch-channel";
    BindModelEventLayer(dir, 16);
    std::vector<unsigned char> pk, sk;
    std::string err;
    BOOST_REQUIRE(GenerateMlDsa44(pk, sk, err));
    Digest48 mid{};
    mid.data[0] = 0x11;
    Digest48 mid2{};
    mid2.data[0] = 0x22;
    std::string uri1, uri2;
    BOOST_REQUIRE(EncodeResource(ResourceKind::MODEL, mid, uri1, err));
    BOOST_REQUIRE(EncodeResource(ResourceKind::MODEL, mid2, uri2, err));

    SignedChannel ch;
    ch.pubkey = pk;
    ch.name = "coder";
    ch.channel = "stable";
    ch.target_uri = uri1;
    ch.sequence = 1;
    ch.expiry = 0;
    BOOST_REQUIRE(SignSignedChannel(ch, Span<const unsigned char>{sk.data(), sk.size()}, err));
    BOOST_REQUIRE(BoundModelWatchStore()->ApplySignedChannel(ch, err));

    SignedChannel got;
    BOOST_REQUIRE(BoundModelWatchStore()->GetChannel(ch.publisher_id, "coder", "stable", got));
    BOOST_CHECK_EQUAL(got.sequence, uint64_t{1});
    BOOST_CHECK(got.signature_ok);

    SignedChannel down = ch;
    down.target_uri = uri2;
    down.sequence = 1;
    BOOST_REQUIRE(SignSignedChannel(down, Span<const unsigned char>{sk.data(), sk.size()}, err));
    BOOST_CHECK(!BoundModelWatchStore()->ApplySignedChannel(down, err));
    BOOST_CHECK(err.find("rollback") != std::string::npos);

    SignedChannel up = ch;
    up.target_uri = uri2;
    up.sequence = 2;
    BOOST_REQUIRE(SignSignedChannel(up, Span<const unsigned char>{sk.data(), sk.size()}, err));
    BOOST_REQUIRE(BoundModelWatchStore()->ApplySignedChannel(up, err));

    const auto events = BoundModelEventJournal()->ReplayAfter(0, 100);
    int channel_events = 0;
    for (const auto& ev : events) {
        if (ev.event_type == ModelEventType::CHANNEL_UPDATED) ++channel_events;
    }
    BOOST_CHECK_EQUAL(channel_events, 2);

    SignedChannel unsigned_ch = up;
    unsigned_ch.sequence = 3;
    unsigned_ch.sig.clear();
    unsigned_ch.signature_ok = false;
    BOOST_CHECK(!BoundModelWatchStore()->ApplySignedChannel(unsigned_ch, err));
}

BOOST_AUTO_TEST_CASE(channel_rejects_file_uri)
{
    using namespace modelnet;
    SignedChannel ch;
    ch.publisher_id = "x";
    ch.name = "coder";
    ch.channel = "latest";
    ch.target_uri = "file:///etc/passwd";
    ch.sequence = 1;
    std::string err;
    BOOST_CHECK(!VerifySignedChannel(ch, 0, err));
}

BOOST_AUTO_TEST_CASE(observemodelchannel_unsigned_rejected)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "watch-channel-rpc-unsigned";
    BindModelEventLayer(dir, 16);
    ModelCatalog cat{dir, 8 << 20};

    std::vector<unsigned char> pk, sk;
    std::string err;
    BOOST_REQUIRE(GenerateMlDsa44(pk, sk, err));
    (void)sk;
    Digest48 mid{};
    mid.data[0] = 0x31;
    std::string uri;
    BOOST_REQUIRE(EncodeResource(ResourceKind::MODEL, mid, uri, err));

    SignedChannel ch;
    ch.pubkey = pk;
    ch.name = "coder";
    ch.channel = "stable";
    ch.target_uri = uri;
    ch.sequence = 1;
    ch.expiry = 0;
    ch.sig.clear();
    ch.signature_ok = false;
    ch.publisher_id = ResearchIdentityId(Span<const unsigned char>{pk.data(), pk.size()}).Hex();

    UniValue result;
    std::string code;
    BOOST_REQUIRE(!DispatchModelWatchRpc("observemodelchannel", RpcParamsObj(ChannelRpcObj(ch)), result, code, err, nullptr));
    BOOST_CHECK_EQUAL(code, "REJECTED");
    BOOST_CHECK(err.find("unsigned") != std::string::npos);

    code.clear();
    err.clear();
    BOOST_REQUIRE(!DispatchHelperRpc(cat, HelperReq("observemodelchannel", ChannelRpcObj(ch)), result, code, err));
    BOOST_CHECK_EQUAL(code, "REJECTED");
    BOOST_CHECK(err.find("unsigned") != std::string::npos);

    SignedChannel stored;
    BOOST_CHECK(!BoundModelWatchStore()->GetChannel(ch.publisher_id, ch.name, ch.channel, stored));
    UniValue listed;
    BOOST_REQUIRE(DispatchModelWatchRpc("listmodelchannels", UniValue(UniValue::VARR), listed, code, err, nullptr));
    BOOST_CHECK(!ListHasChannel(listed, ch));
    BOOST_REQUIRE(DispatchHelperRpc(cat, HelperReq("listmodelchannels", UniValue(UniValue::VARR)), listed, code, err));
    BOOST_CHECK(!ListHasChannel(listed, ch));
}

BOOST_AUTO_TEST_CASE(observemodelchannel_signed_rpc_roundtrip)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "watch-channel-rpc-signed";
    BindModelEventLayer(dir, 16);
    ModelCatalog cat{dir, 8 << 20};

    std::vector<unsigned char> pk, sk;
    std::string err;
    BOOST_REQUIRE(GenerateMlDsa44(pk, sk, err));
    Digest48 mid{};
    mid.data[0] = 0x41;
    std::string uri;
    BOOST_REQUIRE(EncodeResource(ResourceKind::MODEL, mid, uri, err));

    SignedChannel ch;
    ch.pubkey = pk;
    ch.name = "coder";
    ch.channel = "stable";
    ch.target_uri = uri;
    ch.sequence = 1;
    ch.expiry = 0;
    BOOST_REQUIRE(SignSignedChannel(ch, Span<const unsigned char>{sk.data(), sk.size()}, err));

    UniValue observed;
    std::string code;
    BOOST_REQUIRE(DispatchModelWatchRpc("observemodelchannel", RpcParamsObj(ChannelRpcObj(ch)), observed, code, err, nullptr));
    BOOST_CHECK_EQUAL(observed["sequence"].getInt<int64_t>(), static_cast<int64_t>(ch.sequence));
    BOOST_CHECK_EQUAL(observed["target_uri"].get_str(), uri);
    BOOST_CHECK(observed["signature_ok"].get_bool());
    AssertZeroSpendNoWallet(observed);

    SignedChannel via_helper_ch = ch;
    via_helper_ch.name = "tools";
    BOOST_REQUIRE(SignSignedChannel(via_helper_ch, Span<const unsigned char>{sk.data(), sk.size()}, err));
    UniValue helper_obs;
    BOOST_REQUIRE_MESSAGE(
        DispatchHelperRpc(cat, HelperReq("observemodelchannel", ChannelRpcObj(via_helper_ch)), helper_obs, code, err), err);
    BOOST_CHECK_EQUAL(helper_obs["sequence"].getInt<int64_t>(), static_cast<int64_t>(via_helper_ch.sequence));
    BOOST_CHECK_EQUAL(helper_obs["target_uri"].get_str(), uri);
    AssertZeroSpendNoWallet(helper_obs);

    UniValue getp(UniValue::VOBJ);
    getp.pushKV("publisher_id", ch.publisher_id);
    getp.pushKV("name", ch.name);
    getp.pushKV("channel", ch.channel);
    UniValue got;
    BOOST_REQUIRE(DispatchModelWatchRpc("getmodelchannel", RpcParamsObj(getp), got, code, err, nullptr));
    BOOST_CHECK_EQUAL(got["sequence"].getInt<int64_t>(), static_cast<int64_t>(ch.sequence));
    BOOST_CHECK_EQUAL(got["target_uri"].get_str(), uri);
    AssertZeroSpendNoWallet(got);

    UniValue helper_got;
    BOOST_REQUIRE(DispatchHelperRpc(cat, HelperReq("getmodelchannel", getp), helper_got, code, err));
    BOOST_CHECK_EQUAL(helper_got["sequence"].getInt<int64_t>(), static_cast<int64_t>(ch.sequence));
    BOOST_CHECK_EQUAL(helper_got["target_uri"].get_str(), uri);
    AssertZeroSpendNoWallet(helper_got);

    UniValue get_helper_ch(UniValue::VOBJ);
    get_helper_ch.pushKV("publisher_id", via_helper_ch.publisher_id);
    get_helper_ch.pushKV("name", via_helper_ch.name);
    get_helper_ch.pushKV("channel", via_helper_ch.channel);
    UniValue got_helper_ch;
    BOOST_REQUIRE(DispatchModelWatchRpc("getmodelchannel", RpcParamsObj(get_helper_ch), got_helper_ch, code, err, nullptr));
    BOOST_CHECK_EQUAL(got_helper_ch["sequence"].getInt<int64_t>(), static_cast<int64_t>(via_helper_ch.sequence));
    BOOST_CHECK_EQUAL(got_helper_ch["target_uri"].get_str(), uri);
    AssertZeroSpendNoWallet(got_helper_ch);

    UniValue listed;
    BOOST_REQUIRE(DispatchModelWatchRpc("listmodelchannels", UniValue(UniValue::VARR), listed, code, err, nullptr));
    BOOST_CHECK(ListHasChannel(listed, ch));
    BOOST_CHECK(ListHasChannel(listed, via_helper_ch));
    AssertZeroSpendNoWallet(listed);

    UniValue helper_listed;
    BOOST_REQUIRE(DispatchHelperRpc(cat, HelperReq("listmodelchannels", UniValue(UniValue::VARR)), helper_listed, code, err));
    BOOST_CHECK(ListHasChannel(helper_listed, ch));
    BOOST_CHECK(ListHasChannel(helper_listed, via_helper_ch));
    AssertZeroSpendNoWallet(helper_listed);
}

BOOST_AUTO_TEST_CASE(observemodelchannel_file_uri_rejected)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "watch-channel-rpc-file";
    BindModelEventLayer(dir, 16);
    ModelCatalog cat{dir, 8 << 20};

    UniValue p(UniValue::VOBJ);
    p.pushKV("publisher_id", "x");
    p.pushKV("name", "coder");
    p.pushKV("channel", "latest");
    p.pushKV("target_uri", "file:///etc/passwd");
    p.pushKV("sequence", 1);
    p.pushKV("signature", "");

    UniValue result;
    std::string code, err;
    BOOST_REQUIRE(!DispatchModelWatchRpc("observemodelchannel", RpcParamsObj(p), result, code, err, nullptr));
    BOOST_CHECK_EQUAL(code, "REJECTED");
    BOOST_CHECK(err.find("target_uri") != std::string::npos);

    code.clear();
    err.clear();
    BOOST_REQUIRE(!DispatchHelperRpc(cat, HelperReq("observemodelchannel", p), result, code, err));
    BOOST_CHECK_EQUAL(code, "REJECTED");
    BOOST_CHECK(err.find("target_uri") != std::string::npos);

    SignedChannel stored;
    BOOST_CHECK(!BoundModelWatchStore()->GetChannel("x", "coder", "latest", stored));
}

BOOST_AUTO_TEST_CASE(prepare_funding_action_is_unsigned)
{
    using namespace modelnet;
    QueuedWatchAction a;
    a.watch_id = "w1";
    a.action = ActionPolicy::PREPARE_FUNDING;
    a.object_id = "m1";
    a.event_id = "e1";
    a.job_id = "j1";
    const UniValue o = WatchActionToJson(a);
    BOOST_CHECK_EQUAL(o["action"].get_str(), "PREPARE_FUNDING");
    BOOST_CHECK(o["unsigned"].get_bool());
    BOOST_CHECK(!o["wallet_signed"].get_bool());
    BOOST_CHECK(!o["wallet"].get_bool());
    BOOST_CHECK_EQUAL(o["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_CHECK(!o["spends"].get_bool());
}

BOOST_AUTO_TEST_CASE(fund_with_mandate_action_is_unsigned)
{
    using namespace modelnet;
    QueuedWatchAction a;
    a.watch_id = "w1";
    a.action = ActionPolicy::FUND_WITH_MANDATE;
    a.object_id = "m1";
    a.event_id = "e1";
    a.job_id = "j1";
    a.mandate_id = "mid-1";
    a.requires_mandate = true;
    const UniValue o = WatchActionToJson(a);
    BOOST_CHECK_EQUAL(o["action"].get_str(), "FUND_WITH_MANDATE");
    BOOST_CHECK(o["unsigned"].get_bool());
    BOOST_CHECK(!o["wallet_signed"].get_bool());
    BOOST_CHECK(!o["wallet"].get_bool());
    BOOST_CHECK(o["requires_mandate"].get_bool());
    BOOST_CHECK_EQUAL(o["mandate_id"].get_str(), "mid-1");
    BOOST_CHECK_EQUAL(o["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_CHECK(!o["spends"].get_bool());
}

BOOST_AUTO_TEST_CASE(drain_actions_drops_fund_when_mandate_revoked_or_missing)
{
    using namespace modelnet;
    GlobalSubscriptionStore().Reset();
    ModelWatchStore store(m_path_root / "watch-fund-revoke");

    UniValue created;
    std::string code, err;
    BOOST_REQUIRE_MESSAGE(GlobalSubscriptionStore().Dispatch("createsubscriptionmandate", MandateRpcArr(WatchMandateJson("watch-mid")),
                                                             created, code, err, 1'000'000),
                          err);
    const std::string mid = created["mandate_id"].get_str();
    BOOST_CHECK_EQUAL(mid, "watch-mid");

    ModelWatch fund;
    fund.kind = WatchKind::PUBLISHER;
    fund.publisher_id = "pub-fund";
    fund.action = ActionPolicy::FUND_WITH_MANDATE;
    fund.mandate_id = mid;
    BOOST_REQUIRE(store.PutWatch(fund, err));

    ModelWatch keep;
    keep.kind = WatchKind::PUBLISHER;
    keep.publisher_id = "pub-fund";
    keep.action = ActionPolicy::KEEP;
    BOOST_REQUIRE(store.PutWatch(keep, err));

    store.NoteEvent(MakeSigned("pub-fund", "mid-live"));
    {
        const auto live = store.DrainActions();
        BOOST_REQUIRE_EQUAL(CountFundActions(live), 1U);
        bool saw_keep = false;
        for (const auto& a : live) {
            BOOST_CHECK(!a.spends);
            const UniValue j = WatchActionToJson(a);
            BOOST_CHECK_EQUAL(j["automatic_spend_atoms"].getInt<int>(), 0);
            if (a.action == ActionPolicy::KEEP) saw_keep = true;
        }
        BOOST_CHECK(saw_keep);
    }

    store.NoteEvent(MakeSigned("pub-fund", "mid-queued"));
    BOOST_CHECK_GE(CountFundActions(store.PeekActions()), 1U);

    UniValue revoked;
    BOOST_REQUIRE_MESSAGE(GlobalSubscriptionStore().Dispatch("revokesubscriptionmandate", MandateRpcArr(WatchMandateJson("watch-mid")),
                                                             revoked, code, err, 1'000'000),
                          err);
    BOOST_CHECK(revoked["revoked"].get_bool());

    UniValue status;
    BOOST_REQUIRE_MESSAGE(GlobalSubscriptionStore().Dispatch("getsubscriptionmandate", MandateRpcArr(WatchMandateJson("watch-mid")),
                                                             status, code, err, 1'000'000),
                          err);
    BOOST_CHECK(status["revoked"].get_bool());

    // Enqueue may still hold FUND; Drain is the admission gate.
    const auto after_revoke = store.DrainActions();
    BOOST_CHECK_EQUAL(CountFundActions(after_revoke), 0U);
    bool saw_keep_after = false;
    for (const auto& a : after_revoke) {
        BOOST_CHECK(a.action != ActionPolicy::FUND_WITH_MANDATE);
        BOOST_CHECK(!a.spends);
        BOOST_CHECK_EQUAL(WatchActionToJson(a)["automatic_spend_atoms"].getInt<int>(), 0);
        if (a.action == ActionPolicy::KEEP) saw_keep_after = true;
    }
    BOOST_CHECK(saw_keep_after);

    store.NoteEvent(MakeSigned("pub-fund", "mid-after-revoke"));
    const auto queued_after = store.DrainActions();
    BOOST_CHECK_EQUAL(CountFundActions(queued_after), 0U);

    ModelWatch missing;
    missing.kind = WatchKind::PUBLISHER;
    missing.publisher_id = "pub-missing";
    missing.action = ActionPolicy::FUND_WITH_MANDATE;
    missing.mandate_id = "no-such-mandate";
    BOOST_REQUIRE(store.PutWatch(missing, err));
    store.NoteEvent(MakeSigned("pub-missing", "mid-absent"));
    BOOST_CHECK_GE(CountFundActions(store.PeekActions()), 1U);
    const auto absent = store.DrainActions();
    BOOST_CHECK_EQUAL(CountFundActions(absent), 0U);
    for (const auto& a : absent) {
        BOOST_CHECK(a.action != ActionPolicy::FUND_WITH_MANDATE);
        BOOST_CHECK(!a.spends);
    }

    GlobalSubscriptionStore().Reset();
}

// Every model event is matched against every watch, and watches.json holds
// them all: the same watch again keeps its id, the ids a watch names have a
// length bound, and the number of watches is bounded.
BOOST_AUTO_TEST_CASE(model_watches_are_bounded)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "model-watches-bound";
    fs::create_directories(dir);
    ModelWatchStore store(dir);
    std::string err;
    const auto put = [&](ModelWatchStore& s, const std::string& model_id, ActionPolicy action) {
        ModelWatch w;
        w.kind = WatchKind::MODEL;
        w.model_id = model_id;
        w.action = action;
        err.clear();
        const bool ok = s.PutWatch(w, err);
        return std::make_pair(ok, w.watch_id);
    };
    const auto first = put(store, "watched-0", ActionPolicy::NOTIFY);
    BOOST_REQUIRE_MESSAGE(first.first, err);
    BOOST_CHECK_EQUAL(put(store, "watched-0", ActionPolicy::NOTIFY).second, first.second);
    BOOST_CHECK_EQUAL(store.List().size(), 1U);
    // Another action on the same model is another watch.
    const auto other_action = put(store, "watched-0", ActionPolicy::FREE_DOWNLOAD);
    BOOST_REQUIRE_MESSAGE(other_action.first, err);
    BOOST_CHECK(other_action.second != first.second);

    BOOST_CHECK(!put(store, std::string(MODEL_WATCH_ID_MAX + 1, 'x'), ActionPolicy::NOTIFY).first);
    BOOST_CHECK(err.find("too long") != std::string::npos);
    BOOST_REQUIRE_MESSAGE(put(store, std::string(MODEL_WATCH_ID_MAX, 'y'), ActionPolicy::NOTIFY).first, err);

    for (size_t i = 3; i < MODEL_WATCHES_MAX; ++i) {
        BOOST_REQUIRE_MESSAGE(put(store, "watched-" + std::to_string(i), ActionPolicy::NOTIFY).first, err);
    }
    BOOST_CHECK_EQUAL(store.List().size(), MODEL_WATCHES_MAX);
    BOOST_CHECK(!put(store, "one-too-many", ActionPolicy::NOTIFY).first);
    BOOST_CHECK(err.find("too many") != std::string::npos);
    // A watch already there is still returned at the limit.
    BOOST_CHECK_EQUAL(put(store, "watched-0", ActionPolicy::NOTIFY).second, first.second);
    // A caller that names its own id is held to the limit too, and may still
    // replace the watch it named.
    ModelWatch named;
    named.watch_id = "mirror-0123456789abcdef";
    named.kind = WatchKind::PUBLISHER;
    named.publisher_id = "mirror-publisher";
    BOOST_CHECK(!store.PutWatch(named, err));
    BOOST_CHECK(err.find("too many") != std::string::npos);
    ModelWatch replaced;
    replaced.watch_id = first.second;
    replaced.kind = WatchKind::MODEL;
    replaced.model_id = "watched-0";
    replaced.action = ActionPolicy::FREE_DOWNLOAD;
    BOOST_REQUIRE_MESSAGE(store.PutWatch(replaced, err), err);
    replaced.action = ActionPolicy::NOTIFY;
    BOOST_REQUIRE_MESSAGE(store.PutWatch(replaced, err), err);
    // Removing one makes room for another.
    std::string remove_err;
    BOOST_REQUIRE(store.RemoveWatch(first.second, remove_err));
    BOOST_REQUIRE_MESSAGE(put(store, "one-too-many", ActionPolicy::NOTIFY).first, err);

    // The saved watches load again, and the limit holds there too.
    ModelWatchStore reloaded(dir);
    BOOST_CHECK_EQUAL(reloaded.List().size(), MODEL_WATCHES_MAX);
    BOOST_CHECK(!put(reloaded, "another", ActionPolicy::NOTIFY).first);
}

BOOST_AUTO_TEST_CASE(remaining_watch_collection_query_get_unwatch_helper)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "watch-remain-rpc";
    BindModelEventLayer(dir, 16);
    ModelCatalog cat{dir, 8 << 20};
    UniValue result;
    std::string code, err;

    UniValue coll(UniValue::VOBJ);
    coll.pushKV("collection_id", "col-remain-1");
    coll.pushKV("action", "NOTIFY");
    BOOST_REQUIRE_MESSAGE(DispatchModelWatchRpc("watchmodelcollection", RpcParamsObj(coll), result, code, err, nullptr), err);
    BOOST_REQUIRE(result.exists("watch_id"));
    BOOST_CHECK_EQUAL(result["kind"].get_str(), "COLLECTION");
    BOOST_CHECK_EQUAL(result["collection_id"].get_str(), "col-remain-1");
    AssertZeroSpendNoWallet(result);
    const std::string coll_id = result["watch_id"].get_str();

    UniValue q(UniValue::VOBJ);
    q.pushKV("text", "ops");
    q.pushKV("action", "NOTIFY");
    q.pushKV("filters", UniValue(UniValue::VOBJ));
    BOOST_REQUIRE_MESSAGE(DispatchModelWatchRpc("watchmodelquery", RpcParamsObj(q), result, code, err, nullptr), err);
    BOOST_CHECK_EQUAL(result["kind"].get_str(), "QUERY");
    BOOST_CHECK_EQUAL(result["query_text"].get_str(), "ops");
    AssertZeroSpendNoWallet(result);
    const std::string query_id = result["watch_id"].get_str();

    UniValue mw(UniValue::VOBJ);
    mw.pushKV("model_id", std::string(96, 'e'));
    mw.pushKV("action", "NOTIFY");
    BOOST_REQUIRE_MESSAGE(DispatchHelperRpc(cat, HelperReq("watchmodel", mw), result, code, err), err);
    BOOST_CHECK_EQUAL(result["kind"].get_str(), "MODEL");
    AssertZeroSpendNoWallet(result);
    const std::string model_wid = result["watch_id"].get_str();

    UniValue gotp(UniValue::VOBJ);
    gotp.pushKV("watch_id", coll_id);
    BOOST_REQUIRE_MESSAGE(DispatchHelperRpc(cat, HelperReq("getmodelwatch", gotp), result, code, err), err);
    BOOST_CHECK_EQUAL(result["watch_id"].get_str(), coll_id);
    BOOST_CHECK_EQUAL(result["collection_id"].get_str(), "col-remain-1");
    AssertZeroSpendNoWallet(result);

    UniValue listed;
    BOOST_REQUIRE_MESSAGE(DispatchHelperRpc(cat, HelperReq("listmodelwatches", UniValue(UniValue::VARR)), listed, code, err), err);
    BOOST_REQUIRE(listed["watches"].isArray());
    BOOST_CHECK_GE(listed["watches"].size(), 3U);
    AssertZeroSpendNoWallet(listed);

    UniValue acts;
    BOOST_REQUIRE_MESSAGE(DispatchHelperRpc(cat, HelperReq("getmodelwatchactions", UniValue(UniValue::VOBJ)), acts, code, err), err);
    BOOST_REQUIRE(acts["actions"].isArray());
    AssertZeroSpendNoWallet(acts);

    UniValue un(UniValue::VOBJ);
    un.pushKV("watch_id", query_id);
    BOOST_REQUIRE_MESSAGE(DispatchHelperRpc(cat, HelperReq("unwatchmodel", un), result, code, err), err);
    BOOST_CHECK(result["removed"].get_bool());
    BOOST_CHECK_EQUAL(result["watch_id"].get_str(), query_id);

    UniValue missing;
    BOOST_CHECK(!DispatchModelWatchRpc("getmodelwatch", RpcParamsObj(un), missing, code, err, nullptr));
    BOOST_CHECK_EQUAL(code, "NOT_FOUND");

    UniValue un2(UniValue::VOBJ);
    un2.pushKV("watch_id", model_wid);
    BOOST_REQUIRE_MESSAGE(DispatchModelWatchRpc("unwatchmodel", RpcParamsObj(un2), result, code, err, nullptr), err);
    BOOST_CHECK(result["removed"].get_bool());
}

BOOST_AUTO_TEST_CASE(mirror_keep_latest_keeps_one_watch_per_selector)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "mirror-keep-latest";
    BindModelEventLayer(dir, 32);
    ModelCatalog cat{dir, 8 << 20};
    std::string code, err;
    const auto set_mirror = [&](int keep_latest, const std::string& key) {
        UniValue arg(UniValue::VOBJ);
        arg.pushKV("publisher_id", "mirror-publisher");
        arg.pushKV("keep_latest", keep_latest);
        arg.pushKV("idempotency_key", key);
        UniValue result;
        BOOST_REQUIRE_MESSAGE(DispatchHelperRpc(cat, HelperReq("setmodelmirror", arg), result, code, err), err);
        return result;
    };
    const auto keep_watches = [&]() {
        std::vector<ModelWatch> out;
        for (const ModelWatch& w : BoundModelWatchStore()->List()) {
            if (w.action == ActionPolicy::KEEP && w.publisher_id == "mirror-publisher") out.push_back(w);
        }
        return out;
    };

    // The KEEP watch setmodelmirror adds is named in its result.
    const UniValue first = set_mirror(3, "mirror-keep-a");
    std::vector<ModelWatch> watches = keep_watches();
    BOOST_REQUIRE_EQUAL(watches.size(), 1U);
    BOOST_CHECK_EQUAL(watches[0].keep_n, 3);
    BOOST_REQUIRE(first.exists("watch_id"));
    BOOST_CHECK_EQUAL(first["watch_id"].get_str(), watches[0].watch_id);

    // Setting the same selector again replaces that watch instead of adding one.
    const UniValue second = set_mirror(5, "mirror-keep-b");
    watches = keep_watches();
    BOOST_REQUIRE_EQUAL(watches.size(), 1U);
    BOOST_CHECK_EQUAL(watches[0].keep_n, 5);
    BOOST_REQUIRE(second.exists("watch_id"));
    BOOST_CHECK_EQUAL(second["watch_id"].get_str(), watches[0].watch_id);

    // So one event queues one KEEP action.
    ObserveResult observed;
    BOOST_REQUIRE(JournalObserve(MakeSigned("mirror-publisher", "not-a-model-digest"), observed, err));
    size_t keep_actions{0};
    for (const QueuedWatchAction& action : BoundModelWatchStore()->PeekActions()) {
        if (action.action == ActionPolicy::KEEP) ++keep_actions;
    }
    BOOST_CHECK_EQUAL(keep_actions, 1U);

    // keep_latest 0 ends the mirror's KEEP watch.
    const UniValue cleared = set_mirror(0, "mirror-keep-c");
    BOOST_CHECK(keep_watches().empty());
    BOOST_CHECK(!cleared.exists("watch_id"));
}


static void CheckFailedWatchPut(const fs::path& dir, bool replacing)
{
    using namespace modelnet;
    fs::create_directories(dir);
    ModelWatchStore store(dir);
    std::string err;
    ModelWatch other;
    other.watch_id = "other";
    other.kind = WatchKind::PUBLISHER;
    other.publisher_id = "other-publisher";
    other.action = ActionPolicy::FREE_DOWNLOAD;
    BOOST_REQUIRE(store.PutWatch(other, err));
    ModelWatch target = other;
    target.watch_id = "target";
    target.publisher_id = "old-publisher";
    if (replacing) BOOST_REQUIRE(store.PutWatch(target, err));
    store.NoteEvent(MakeSigned("other-publisher", "queued-other"));
    if (replacing) store.NoteEvent(MakeSigned("old-publisher", "queued-target"));
    const auto actions_json = [](const ModelWatchStore& s) {
        UniValue a(UniValue::VARR);
        for (const auto& item : s.PeekActions()) a.push_back(WatchActionToJson(item));
        return a.write();
    };
    const std::string queued = actions_json(store);
    const auto disk = [&]() {
        std::ifstream in(dir / "watches.json");
        return std::string(std::istreambuf_iterator<char>(in), {});
    };
    const std::string saved = disk();
    target.publisher_id = "new-publisher";
    fs::create_directory(dir / "watches.json.tmp");
    BOOST_CHECK(!store.PutWatch(target, err));
    BOOST_CHECK(!err.empty());
    BOOST_CHECK_EQUAL(disk(), saved);
    ModelWatch got;
    const bool found = store.GetWatch(target.watch_id, got);
    BOOST_CHECK_EQUAL(found, replacing);
    if (replacing && found) BOOST_CHECK_EQUAL(got.publisher_id, "old-publisher");
    BOOST_CHECK_EQUAL(actions_json(store), queued);
    store.DrainActions();
    store.NoteEvent(MakeSigned("new-publisher", "after-failure-new"));
    store.NoteEvent(MakeSigned("old-publisher", "after-failure-old"));
    store.NoteEvent(MakeSigned("other-publisher", "after-failure-other"));
    unsigned old_count = 0, new_count = 0, other_count = 0;
    for (const auto& a : store.DrainActions()) {
        BOOST_CHECK(!a.spends);
        if (a.publisher_id == "new-publisher") ++new_count;
        if (a.publisher_id == "old-publisher") ++old_count;
        if (a.publisher_id == "other-publisher") ++other_count;
    }
    BOOST_CHECK_EQUAL(new_count, 0U);
    BOOST_CHECK_EQUAL(old_count, replacing ? 1U : 0U);
    BOOST_CHECK_EQUAL(other_count, 1U);
    {
        ModelWatchStore reopened(dir);
        BOOST_CHECK_EQUAL(reopened.GetWatch(target.watch_id, got), replacing);
        if (replacing) BOOST_CHECK_EQUAL(got.publisher_id, "old-publisher");
        BOOST_REQUIRE(reopened.GetWatch(other.watch_id, got));
    }
    fs::remove(dir / "watches.json.tmp");
    store.NoteEvent(MakeSigned("other-publisher", "before-retry"));
    const std::string queued_retry = actions_json(store);
    err.clear();
    BOOST_REQUIRE(store.PutWatch(target, err));
    BOOST_CHECK_EQUAL(actions_json(store), queued_retry);
    store.DrainActions();
    store.NoteEvent(MakeSigned("new-publisher", "after-retry-new"));
    store.NoteEvent(MakeSigned("old-publisher", "after-retry-old"));
    const auto retry = store.DrainActions();
    BOOST_REQUIRE_EQUAL(retry.size(), 1U);
    BOOST_CHECK_EQUAL(retry[0].publisher_id, "new-publisher");
    BOOST_CHECK(!retry[0].spends);
    ModelWatchStore reopened(dir);
    BOOST_REQUIRE(reopened.GetWatch(target.watch_id, got));
    BOOST_CHECK_EQUAL(got.publisher_id, "new-publisher");
    BOOST_REQUIRE(reopened.GetWatch(other.watch_id, got));
}

BOOST_AUTO_TEST_CASE(failed_watch_creation_preserves_live_state_actions_and_retry)
{
    CheckFailedWatchPut(m_path_root / "failed-watch-create", false);
}

BOOST_AUTO_TEST_CASE(failed_watch_replacement_preserves_live_state_actions_and_retry)
{
    CheckFailedWatchPut(m_path_root / "failed-watch-replace", true);
}

static void CheckRejectedChannelSave(const fs::path& dir, bool replacing)
{
    using namespace modelnet;
    fs::create_directories(dir);
    ModelEventJournal journal(dir, 64);
    ModelWatchStore store(dir);
    store.BindJournal(&journal);
    std::vector<unsigned char> pk, sk;
    std::string err;
    BOOST_REQUIRE(GenerateMlDsa44(pk, sk, err));
    Digest48 first{}, second{};
    first.data[0] = 1;
    second.data[0] = 2;
    std::string uri1, uri2;
    BOOST_REQUIRE(EncodeResource(ResourceKind::MODEL, first, uri1, err));
    BOOST_REQUIRE(EncodeResource(ResourceKind::MODEL, second, uri2, err));
    SignedChannel other;
    other.pubkey = pk;
    other.name = "unrelated";
    other.channel = "stable";
    other.sequence = 1;
    other.target_uri = uri1;
    BOOST_REQUIRE(SignSignedChannel(other, Span<const unsigned char>{sk.data(), sk.size()}, err));
    BOOST_REQUIRE(store.ApplySignedChannel(other, err));
    SignedChannel prior = other;
    prior.name = "target";
    BOOST_REQUIRE(SignSignedChannel(prior, Span<const unsigned char>{sk.data(), sk.size()}, err));
    if (replacing) BOOST_REQUIRE(store.ApplySignedChannel(prior, err));
    SignedChannel wanted = prior;
    wanted.sequence = 2;
    wanted.target_uri = uri2;
    BOOST_REQUIRE(SignSignedChannel(wanted, Span<const unsigned char>{sk.data(), sk.size()}, err));
    SignedChannel invalid = wanted;
    invalid.sig.clear();
    BOOST_CHECK(!store.ApplySignedChannel(invalid, err));
    ModelWatch watch;
    watch.watch_id = "queued-watch";
    watch.kind = WatchKind::PUBLISHER;
    watch.publisher_id = "watch-publisher";
    watch.action = ActionPolicy::FREE_DOWNLOAD;
    BOOST_REQUIRE(store.PutWatch(watch, err));
    store.NoteEvent(MakeSigned(watch.publisher_id, "queued-object"));
    BOOST_REQUIRE_EQUAL(store.PeekActions().size(), 1U);
    const auto queue = [&]() {
        UniValue a(UniValue::VARR);
        for (const auto& item : store.PeekActions()) a.push_back(WatchActionToJson(item));
        return a.write();
    };
    const std::string queued = queue();
    const auto bytes = [&]() {
        std::ifstream in(dir / "channels.json");
        return std::string(std::istreambuf_iterator<char>(in), {});
    };
    const std::string saved = bytes();
    const auto events_before = journal.ReplayAfter(0, 64).size();
    BOOST_CHECK_EQUAL(events_before, replacing ? 2U : 1U);
    fs::create_directory(dir / "channels.json.tmp");
    err.clear();
    BOOST_CHECK(!store.ApplySignedChannel(wanted, err));
    BOOST_CHECK(!err.empty());
    BOOST_CHECK_EQUAL(bytes(), saved);
    BOOST_CHECK_EQUAL(journal.ReplayAfter(0, 64).size(), events_before);
    SignedChannel got;
    const bool found = store.GetChannel(prior.publisher_id, "target", "stable", got);
    BOOST_CHECK_EQUAL(found, replacing);
    if (replacing && found) {
        BOOST_CHECK_EQUAL(got.sequence, 1U);
        BOOST_CHECK_EQUAL(got.target_uri, uri1);
    }
    BOOST_CHECK_EQUAL(queue(), queued);
    {
        ModelWatchStore reopened(dir);
        BOOST_CHECK_EQUAL(reopened.GetChannel(prior.publisher_id, "target", "stable", got), replacing);
        if (replacing) BOOST_CHECK_EQUAL(got.sequence, 1U);
        BOOST_REQUIRE(reopened.GetChannel(other.publisher_id, "unrelated", "stable", got));
        BOOST_CHECK_EQUAL(got.target_uri, uri1);
    }
    fs::remove(dir / "channels.json.tmp");
    err.clear();
    // The exact rejected signature and sequence must now work, without reopening store.
    BOOST_REQUIRE_MESSAGE(store.ApplySignedChannel(wanted, err), err);
    const auto events = journal.ReplayAfter(0, 64);
    BOOST_REQUIRE_EQUAL(events.size(), events_before + 1);
    BOOST_CHECK(events.back().event_type == ModelEventType::CHANNEL_UPDATED);
    BOOST_CHECK_EQUAL(events.back().record_sequence, wanted.sequence);
    BOOST_CHECK_EQUAL(events.back().new_state, uri2);
    BOOST_CHECK_EQUAL(events.back().publisher_id, wanted.publisher_id);
    BOOST_CHECK_EQUAL(queue(), queued);
    // Once persisted, genuine duplicate and decreasing sequences remain refused.
    BOOST_CHECK(!store.ApplySignedChannel(wanted, err));
    BOOST_CHECK(!store.ApplySignedChannel(prior, err));
    invalid.sequence = 3;
    BOOST_CHECK(!store.ApplySignedChannel(invalid, err));
    BOOST_CHECK_EQUAL(journal.ReplayAfter(0, 64).size(), events.size());
    ModelWatchStore reopened(dir);
    BOOST_REQUIRE(reopened.GetChannel(wanted.publisher_id, "target", "stable", got));
    BOOST_CHECK_EQUAL(got.sequence, wanted.sequence);
    BOOST_CHECK_EQUAL(got.target_uri, uri2);
    BOOST_CHECK(got.signature_ok);
    BOOST_REQUIRE(reopened.GetChannel(other.publisher_id, "unrelated", "stable", got));
    BOOST_CHECK_EQUAL(got.sequence, 1U);
    BOOST_CHECK_EQUAL(got.target_uri, uri1);
    ModelEventJournal reopened_journal(dir, 64);
    const auto durable_events = reopened_journal.ReplayAfter(0, 64);
    BOOST_REQUIRE_EQUAL(durable_events.size(), events.size());
    BOOST_CHECK_EQUAL(durable_events.back().record_sequence, wanted.sequence);
    BOOST_CHECK_EQUAL(durable_events.back().new_state, uri2);
}

BOOST_AUTO_TEST_CASE(rejected_channel_creation_allows_identical_retry)
{
    CheckRejectedChannelSave(m_path_root / "channel-create-save", false);
}

BOOST_AUTO_TEST_CASE(rejected_channel_replacement_allows_identical_retry)
{
    CheckRejectedChannelSave(m_path_root / "channel-replace-save", true);
}

BOOST_AUTO_TEST_CASE(getmodelwatchactions_rejects_malformed_drain)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "watch-rpc-malformed-drain";
    BindModelEventLayer(dir, 16);

    const auto check_bad = [&](const UniValue& bad_val) {
        UniValue p(UniValue::VOBJ);
        p.pushKV("drain", bad_val);
        UniValue result;
        std::string code, err;
        BOOST_CHECK(!DispatchModelWatchRpc("getmodelwatchactions", RpcParamsObj(p), result, code, err, nullptr));
        BOOST_CHECK_EQUAL(code, "INVALID_PARAMETER");
        BOOST_CHECK_EQUAL(err, "drain");
    };

    check_bad(UniValue("false"));
    check_bad(UniValue(1));
    check_bad(UniValue());

    UniValue ok_p(UniValue::VOBJ);
    ok_p.pushKV("drain", false);
    UniValue result;
    std::string code, err;
    BOOST_REQUIRE_MESSAGE(DispatchModelWatchRpc("getmodelwatchactions", RpcParamsObj(ok_p), result, code, err, nullptr), err);
    BOOST_CHECK(!result["drained"].get_bool());
    BOOST_REQUIRE_MESSAGE(DispatchModelWatchRpc("getmodelwatchactions", RpcParamsObj(UniValue(UniValue::VOBJ)), result, code, err, nullptr), err);
    BOOST_CHECK(result["drained"].get_bool());
}

BOOST_AUTO_TEST_CASE(watchmodelcollection_rejects_malformed_keep_n)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "watch-rpc-malformed-keep-n";
    BindModelEventLayer(dir, 16);

    const auto check_bad = [&](const UniValue& bad_val) {
        UniValue p(UniValue::VOBJ);
        p.pushKV("collection_id", "col-type-guard");
        p.pushKV("keep_n", bad_val);
        UniValue result;
        std::string code, err;
        BOOST_CHECK(!DispatchModelWatchRpc("watchmodelcollection", RpcParamsObj(p), result, code, err, nullptr));
        BOOST_CHECK_EQUAL(code, "INVALID_PARAMETER");
        BOOST_CHECK_EQUAL(err, "keep_n");
    };

    check_bad(UniValue("3"));
    check_bad(UniValue(1.5));
    check_bad(UniValue(int64_t{9999999999999LL}));
    check_bad(UniValue(true));

    UniValue ok_p(UniValue::VOBJ);
    ok_p.pushKV("collection_id", "col-type-guard");
    ok_p.pushKV("keep_n", 3);
    UniValue result;
    std::string code, err;
    BOOST_REQUIRE_MESSAGE(DispatchModelWatchRpc("watchmodelcollection", RpcParamsObj(ok_p), result, code, err, nullptr), err);
    BOOST_CHECK_EQUAL(result["keep_n"].getInt<int>(), 3);
}

BOOST_AUTO_TEST_CASE(getmodelevents_rejects_malformed_cursor_and_limit)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "watch-rpc-malformed-events";
    BindModelEventLayer(dir, 16);

    UniValue result;
    std::string code, err;

    UniValue float_cursor(UniValue::VARR);
    float_cursor.push_back(1.5);
    BOOST_CHECK(!DispatchModelWatchRpc("getmodelevents", float_cursor, result, code, err, nullptr));
    BOOST_CHECK_EQUAL(code, "INVALID_PARAMETER");
    BOOST_CHECK_EQUAL(err, "cursor");

    UniValue overflow_cursor;
    BOOST_REQUIRE(overflow_cursor.read("[99999999999999999999999999]"));
    code.clear();
    err.clear();
    BOOST_CHECK(!DispatchModelWatchRpc("getmodelevents", overflow_cursor, result, code, err, nullptr));
    BOOST_CHECK_EQUAL(code, "INVALID_PARAMETER");
    BOOST_CHECK_EQUAL(err, "cursor");

    const auto check_bad_limit = [&](const UniValue& bad_val) {
        UniValue p(UniValue::VOBJ);
        p.pushKV("cursor", "0");
        p.pushKV("limit", bad_val);
        UniValue r;
        std::string c, e;
        BOOST_CHECK(!DispatchModelWatchRpc("getmodelevents", RpcParamsObj(p), r, c, e, nullptr));
        BOOST_CHECK_EQUAL(c, "INVALID_PARAMETER");
        BOOST_CHECK_EQUAL(e, "limit");
    };

    check_bad_limit(UniValue(1.5));
    check_bad_limit(UniValue(int64_t{9999999999999LL}));
    check_bad_limit(UniValue("10"));

    UniValue bad_cursor(UniValue::VOBJ);
    bad_cursor.pushKV("cursor", true);
    BOOST_CHECK(!DispatchModelWatchRpc("getmodelevents", RpcParamsObj(bad_cursor), result, code, err, nullptr));
    BOOST_CHECK_EQUAL(code, "INVALID_PARAMETER");
    BOOST_CHECK_EQUAL(err, "cursor");

    UniValue ok_pos(UniValue::VARR);
    ok_pos.push_back(0);
    BOOST_REQUIRE_MESSAGE(DispatchModelWatchRpc("getmodelevents", ok_pos, result, code, err, nullptr), err);
    BOOST_CHECK(result["events"].isArray());
}

BOOST_AUTO_TEST_CASE(waitformodelevent_rejects_malformed_timeout_and_positional_args)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "watch-rpc-malformed-wait";
    BindModelEventLayer(dir, 16);

    const auto check_bad_timeout = [&](const UniValue& bad_val) {
        UniValue p(UniValue::VOBJ);
        p.pushKV("cursor", 0);
        p.pushKV("timeout_ms", bad_val);
        UniValue r;
        std::string c, e;
        BOOST_CHECK(!DispatchModelWatchRpc("waitformodelevent", RpcParamsObj(p), r, c, e, nullptr));
        BOOST_CHECK_EQUAL(c, "INVALID_PARAMETER");
        BOOST_CHECK_EQUAL(e, "timeout_ms");
    };

    check_bad_timeout(UniValue(1.5));
    check_bad_timeout(UniValue(int64_t{9999999999999LL}));
    check_bad_timeout(UniValue(true));

    // Positional float and overflow arguments flow through IntArg and must not throw.
    UniValue float_pos(UniValue::VARR);
    float_pos.push_back(1.5);
    float_pos.push_back(2.5);
    UniValue result;
    std::string code, err;
    BOOST_REQUIRE_MESSAGE(DispatchModelWatchRpc("waitformodelevent", float_pos, result, code, err, nullptr), err);
    BOOST_CHECK(result["events"].isArray());

    UniValue overflow_pos;
    BOOST_REQUIRE(overflow_pos.read("[99999999999999999999999999, 99999999999999999999999999]"));
    BOOST_REQUIRE_MESSAGE(DispatchModelWatchRpc("waitformodelevent", overflow_pos, result, code, err, nullptr), err);
    BOOST_CHECK(result["events"].isArray());
}

BOOST_AUTO_TEST_CASE(observemodelchannel_rejects_malformed_fields)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "watch-rpc-malformed-channel";
    BindModelEventLayer(dir, 16);

    const auto check_bad_field = [&](const std::string& field, const UniValue& bad_val) {
        UniValue p(UniValue::VOBJ);
        p.pushKV("publisher_id", "pub-x");
        p.pushKV("name", "coder");
        p.pushKV("channel", "stable");
        p.pushKV("target_uri", "btx://model/00");
        p.pushKV("sequence", 1);
        p.pushKV("expiry", 0);
        p.pushKV("pubkey", "");
        p.pushKV("signature", "");
        p.pushKV(field, bad_val);
        UniValue r;
        std::string c, e;
        BOOST_CHECK(!DispatchModelWatchRpc("observemodelchannel", RpcParamsObj(p), r, c, e, nullptr));
        BOOST_CHECK_EQUAL(c, "INVALID_PARAMETER");
        BOOST_CHECK_EQUAL(e, field);
    };

    UniValue huge_int;
    BOOST_REQUIRE(huge_int.read("99999999999999999999999999"));

    check_bad_field("sequence", UniValue("1"));
    check_bad_field("sequence", UniValue(1.5));
    check_bad_field("sequence", huge_int);

    check_bad_field("expiry", UniValue("100"));
    check_bad_field("expiry", UniValue(1.5));
    check_bad_field("expiry", huge_int);

    check_bad_field("pubkey", UniValue(12345));
    check_bad_field("signature", UniValue(true));
}

BOOST_AUTO_TEST_SUITE_END()
