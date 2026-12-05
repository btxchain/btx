// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.
//
// V11-RESOLVE-03/07/08 router bounds, independent contact, 60s negative cache.
// Typed resolve must not relabel artifact digest as model_id.

#include <crypto/common.h>
#include <modelnet/catalog.h>
#include <modelnet/helper.h>
#include <modelnet/safety.h>
#include <modelnet/router.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/fs.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <fstream>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(modelnet_resolve_bounds_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(resolve_eight_router_four_query_and_independent)
{
    std::vector<std::string> preferred;
    for (int i = 0; i < 10; ++i) preferred.push_back("203.0.113." + std::to_string(i) + ":8443");
    const std::vector<std::string> independent{"198.51.100.9:8443"};
    modelnet::ResolveQueryPlan plan;
    BOOST_REQUIRE(modelnet::PlanRouterQueries(preferred, independent, plan));
    BOOST_CHECK_LE(plan.contacts.size(), static_cast<size_t>(modelnet::MAX_ROUTER_CONTACTS));
    BOOST_CHECK_LE(plan.max_concurrent, modelnet::MAX_CONCURRENT_RESOLVE_QUERIES);
    BOOST_CHECK(plan.reserved_independent);
    bool saw_ind = false;
    for (const auto& c : plan.contacts) {
        if (c == "198.51.100.9:8443") saw_ind = true;
    }
    BOOST_CHECK(saw_ind);

    modelnet::ResolveQueryPlan ip_only;
    BOOST_REQUIRE(modelnet::PlanRouterQueries({"192.0.2.10:1"}, {}, ip_only));
    BOOST_CHECK_EQUAL(ip_only.contacts.size(), 1U);
    BOOST_CHECK(!ip_only.reserved_independent);
}

BOOST_AUTO_TEST_CASE(resolve_negative_ttl_never_does_not_exist)
{
    modelnet::NegativeResolveCache neg;
    modelnet::Digest48 id{};
    id.data[0] = 0xab;
    BOOST_CHECK(!neg.HasIncomplete(0, id, 10));
    neg.RememberIncomplete(0, id, 10);
    BOOST_CHECK(neg.HasIncomplete(0, id, 10));
    BOOST_CHECK(neg.HasIncomplete(0, id, 69));
    BOOST_CHECK(!neg.HasIncomplete(0, id, 70));
    BOOST_CHECK_EQUAL(modelnet::NEGATIVE_RESOLVE_TTL_S, 60);
}

BOOST_AUTO_TEST_CASE(resolve_http_no_artifact_relabel)
{
    const fs::path tmp = m_path_root / "resolve-no-relabel";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    fs::create_directories(tmp / "src");
    std::vector<unsigned char> st(10, 0);
    WriteLE64(st.data(), 2);
    st[8] = '{';
    st[9] = '}';
    {
        std::ofstream out(tmp / "src" / "model.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
    }
    modelnet::CatalogEntry imported;
    std::string err;
    BOOST_REQUIRE(cat.ImportPath(fs::PathToString(tmp / "src"), true, imported, err));

    modelnet::NativeRequest nreq;
    nreq.method = "POST";
    nreq.path = "/btx-model/2/ext/resolve";
    nreq.body = "{\"kind\":1,\"digest48\":\"" + imported.artifact_id.Hex() + "\"}";
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    UniValue art;
    BOOST_REQUIRE(art.read(nresp.body));
    BOOST_CHECK_EQUAL(art["coverage"].get_str(), "incomplete");
    BOOST_CHECK_EQUAL(art["does_not_exist"].get_bool(), false);
    BOOST_REQUIRE(art["ids"].size() >= 1);
    BOOST_CHECK_EQUAL(art["ids"][0].get_str(), imported.artifact_id.Hex());
    BOOST_CHECK(art["ids"][0].get_str() != imported.model_id.Hex());

    nreq.body = "{\"kind\":0,\"digest48\":\"" + imported.artifact_id.Hex() + "\"}";
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    UniValue as_model;
    BOOST_REQUIRE(as_model.read(nresp.body));
    BOOST_CHECK_EQUAL(as_model["ids"].size(), 0);

    nreq.body = "{\"kind\":0,\"digest48\":\"" + imported.model_id.Hex() + "\"}";
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    UniValue as_ok;
    BOOST_REQUIRE(as_ok.read(nresp.body));
    BOOST_REQUIRE(as_ok["ids"].size() >= 1);
    BOOST_CHECK_EQUAL(as_ok["ids"][0].get_str(), imported.model_id.Hex());
}

BOOST_AUTO_TEST_CASE(resolve_unix_rpc_matches_http_typed_lookup)
{
    const fs::path tmp = m_path_root / "resolve-unix";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    fs::create_directories(tmp / "src");
    std::vector<unsigned char> st(10, 0);
    WriteLE64(st.data(), 2);
    st[8] = '{';
    st[9] = '}';
    {
        std::ofstream out(tmp / "src" / "model.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
    }
    modelnet::CatalogEntry imported;
    std::string err, code;
    BOOST_REQUIRE(cat.ImportPath(fs::PathToString(tmp / "src"), true, imported, err));

    UniValue req(UniValue::VOBJ);
    UniValue params(UniValue::VARR);
    UniValue query(UniValue::VOBJ);
    query.pushKV("digest48", imported.model_id.Hex());
    query.pushKV("kind", 0);
    params.push_back(query);
    req.pushKV("method", "resolveresource");
    req.pushKV("params", params);
    UniValue result;
    BOOST_REQUIRE(modelnet::DispatchHelperRpc(cat, req, result, code, err));
    BOOST_CHECK_EQUAL(result["coverage"].get_str(), "incomplete");
    BOOST_CHECK_EQUAL(result["does_not_exist"].get_bool(), false);
    BOOST_REQUIRE(result["ids"].size() >= 1);
    BOOST_CHECK_EQUAL(result["ids"][0].get_str(), imported.model_id.Hex());

    UniValue artq(UniValue::VOBJ);
    artq.pushKV("digest48", imported.artifact_id.Hex());
    artq.pushKV("kind", 0);
    UniValue art_params(UniValue::VARR);
    art_params.push_back(artq);
    req.pushKV("params", art_params);
    UniValue as_model;
    BOOST_REQUIRE(modelnet::DispatchHelperRpc(cat, req, as_model, code, err));
    BOOST_CHECK_EQUAL(as_model["ids"].size(), 0);
}

BOOST_AUTO_TEST_CASE(resolve_http_hides_models_a_peer_may_not_list)
{
    const fs::path tmp = m_path_root / "resolve-peer-view";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    std::vector<unsigned char> st(10, 0);
    WriteLE64(st.data(), 2);
    st[8] = '{';
    st[9] = '}';
    auto import_dir = [&](const std::string& dir, const std::string& file, modelnet::CatalogEntry& out) {
        const fs::path src = tmp / fs::PathFromString(dir);
        fs::create_directories(src);
        std::ofstream f(src / fs::PathFromString(file), std::ios::binary);
        f.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
        f.close();
        std::string ierr;
        BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(src), true, out, ierr), ierr);
    };
    modelnet::CatalogEntry shared, held;
    import_dir("shared-src", "shared.safetensors", shared);
    import_dir("held-back-src", "held.safetensors", held);
    BOOST_REQUIRE(shared.model_id != held.model_id);
    std::string err;
    BOOST_REQUIRE(cat.Seed(held.model_id, false, err));

    modelnet::NativeRequest nreq;
    nreq.method = "POST";
    nreq.path = "/btx-model/2/ext/resolve";
    nreq.body = "{}";
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    UniValue all;
    BOOST_REQUIRE(all.read(nresp.body));
    BOOST_REQUIRE(all["models"].isArray());
    BOOST_CHECK_EQUAL(all["models"].size(), 1U);
    BOOST_CHECK_EQUAL(all["models"][0]["model_id"].get_str(), shared.model_id.Hex());
    BOOST_CHECK_EQUAL(all["local_count"].getInt<int>(), 1);
    BOOST_CHECK(nresp.body.find(held.model_id.Hex()) == std::string::npos);
    BOOST_CHECK(nresp.body.find(held.artifact_id.Hex()) == std::string::npos);
    BOOST_CHECK(nresp.body.find("held-back-src") == std::string::npos);

    nreq.body = "{\"kind\":0,\"digest48\":\"" + held.model_id.Hex() + "\"}";
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    UniValue one;
    BOOST_REQUIRE(one.read(nresp.body));
    BOOST_CHECK_EQUAL(one["ids"].size(), 0U);

    // The local resolveresource RPC still sees the model that is not seeded.
    UniValue query(UniValue::VOBJ);
    query.pushKV("digest48", held.model_id.Hex());
    query.pushKV("kind", 0);
    UniValue params(UniValue::VARR);
    params.push_back(query);
    UniValue req(UniValue::VOBJ);
    req.pushKV("method", "resolveresource");
    req.pushKV("params", params);
    UniValue local;
    std::string code;
    BOOST_REQUIRE(modelnet::DispatchHelperRpc(cat, req, local, code, err));
    BOOST_REQUIRE_EQUAL(local["ids"].size(), 1U);
    BOOST_CHECK_EQUAL(local["ids"][0].get_str(), held.model_id.Hex());
}

BOOST_AUTO_TEST_CASE(resolve_unsigned_announce_rejected)
{
    const fs::path tmp = m_path_root / "resolve-unsigned";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    modelnet::NativeRequest nreq;
    nreq.method = "POST";
    nreq.path = "/btx-model/2/ext/objects/announce";
    nreq.body = "{\"record_id\":\"" + std::string(96, 'a') + "\",\"kind\":19}";
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK_EQUAL(nresp.status, 400);
}

// R29-02: the peer ext/search route must hide the same catalog rows that
// PeerMayListModel hides, like ext/resolve does since #933. A local
// searchmodels RPC ingests the whole catalog into the search index with no
// peer filter; the ext/search route then returned held-back rows to any peer.
BOOST_AUTO_TEST_CASE(search_http_hides_models_a_peer_may_not_list)
{
    const fs::path tmp = m_path_root / "search-peer-view";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    std::vector<unsigned char> st(10, 0);
    WriteLE64(st.data(), 2);
    st[8] = '{';
    st[9] = '}';
    auto import_dir = [&](const std::string& dir, const std::string& file,
                          modelnet::CatalogEntry& out) {
        const fs::path src = tmp / fs::PathFromString(dir);
        fs::create_directories(src);
        std::ofstream f(src / fs::PathFromString(file), std::ios::binary);
        f.write(reinterpret_cast<const char*>(st.data()),
                static_cast<std::streamsize>(st.size()));
        f.close();
        std::string ierr;
        BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(src), true, out, ierr), ierr);
    };
    modelnet::CatalogEntry shared, held;
    import_dir("shared-src", "shared.safetensors", shared);
    import_dir("held-back-src", "held.safetensors", held);
    BOOST_REQUIRE(shared.model_id != held.model_id);
    std::string err;
    BOOST_REQUIRE(cat.Seed(shared.model_id, true, err));
    // held is seeded but blocked by a safety advisory, so PeerMayListModel
    // hides it while the seeded flag alone does not: this covers the query
    // route (seeded-gated) as well as ext/search.
    BOOST_REQUIRE(cat.Seed(held.model_id, true, err));
    BOOST_REQUIRE(modelnet::GlobalSafety().LocalReport(
        held.model_id.Hex(), modelnet::SAFETY_TARGET_MODEL,
        modelnet::SAFETY_MALWARE, "operator", 1700000000, err));
    BOOST_REQUIRE(modelnet::GlobalSafety().SubjectBlocked(held.model_id.Hex()));

    {
        UniValue req(UniValue::VOBJ);
        req.pushKV("method", "searchmodels");
        req.pushKV("params", UniValue(UniValue::VARR));
        UniValue res;
        std::string code;
        BOOST_REQUIRE(modelnet::DispatchHelperRpc(cat, req, res, code, err));
    }

    modelnet::NativeRequest nreq;
    nreq.method = "POST";
    nreq.path = "/btx-model/2/ext/search";
    nreq.body = "{}";
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK(nresp.body.find(shared.model_id.Hex()) != std::string::npos);
    BOOST_CHECK(nresp.body.find(held.model_id.Hex()) == std::string::npos);
    BOOST_CHECK(nresp.body.find(held.artifact_id.Hex()) == std::string::npos);

    // A full page with a hidden row is still a full page. truncated counts the
    // rows before the filter, as the peer's next offset does; otherwise the
    // search-record pager starts over at offset 0 and never reads past it.
    nreq.body = "{\"limit\":2}";
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    UniValue page;
    BOOST_REQUIRE(page.read(nresp.body));
    BOOST_CHECK_EQUAL(page["records"].size(), 1U);
    BOOST_CHECK(page["truncated"].isBool() && page["truncated"].get_bool());

    // The query route lists catalog model ids too and must apply the same
    // filter; the seeded gate alone leaked the blocked model.
    nreq.path = "/btx-model/2/query";
    nreq.body = "{\"text\":\"\"}";
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK(nresp.body.find(shared.model_id.Hex()) != std::string::npos);
    BOOST_CHECK(nresp.body.find(held.model_id.Hex()) == std::string::npos);
}

// createmodelrelease signs the campaign's search record and marks it
// local_catalog, while the campaign holds the model back (not seeded, plaintext
// not served). ext/search dropped that record for peers like a catalog row, so
// a campaign never reached another node through search or the search sync.
BOOST_AUTO_TEST_CASE(search_http_lists_a_held_back_release_record)
{
    const fs::path tmp = m_path_root / "search-release-record";
    const fs::path model = tmp / "release-src";
    fs::create_directories(model);
    const std::string hdr = "{\"__metadata__\":{\"case\":\"held-back-release-record\"}}";
    std::vector<unsigned char> st(8 + hdr.size());
    WriteLE64(st.data(), hdr.size());
    std::copy(hdr.begin(), hdr.end(), st.begin() + 8);
    {
        std::ofstream f(model / "release.safetensors", std::ios::binary);
        f.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
    }
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    auto call = [&](const std::string& method, const UniValue& params) {
        UniValue req(UniValue::VOBJ);
        req.pushKV("method", method);
        req.pushKV("params", params);
        UniValue res;
        std::string code, err;
        BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, req, res, code, err), method + ": " + code + " " + err);
        return res;
    };
    UniValue host_params(UniValue::VARR);
    host_params.push_back(fs::PathToString(model));
    const UniValue hosted = call("hostmodel", host_params);
    UniValue body(UniValue::VOBJ);
    body.pushKV("uri", hosted["uri"].get_str());
    body.pushKV("secret32_hex", std::string(64, 'c'));
    body.pushKV("refund_height", 100000);
    body.pushKV("target_atoms", 5'000'000);
    body.pushKV("display_name", "held back release");
    UniValue create_params(UniValue::VARR);
    create_params.push_back(body);
    const UniValue rel = call("createmodelrelease", create_params);
    BOOST_REQUIRE_EQUAL(rel["publish_state"].get_str(), "published");
    const std::string release_id = rel["release_id"].get_str();
    const std::string model_id = rel["model_id"].get_str();

    modelnet::NativeRequest nreq;
    nreq.method = "POST";
    nreq.path = "/btx-model/2/ext/search";
    nreq.body = "{}";
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK(nresp.body.find(release_id) != std::string::npos);
    BOOST_CHECK(nresp.body.find(model_id) != std::string::npos);

    // A safety advisory still hides the campaign's record from peers.
    std::string err;
    BOOST_REQUIRE(modelnet::GlobalSafety().LocalReport(
        model_id, modelnet::SAFETY_TARGET_MODEL, modelnet::SAFETY_MALWARE, "operator", 1700000000, err));
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK(nresp.body.find(release_id) == std::string::npos);
    BOOST_CHECK(nresp.body.find(model_id) == std::string::npos);
    modelnet::GlobalSafety().ResetForTests();
}

// The feed records every local catalog row the feed RPCs ingest, and the
// ext/feed peer route served them with only the hidden/muted filter, so a
// peer saw held-back models that ext/search no longer lists.
BOOST_AUTO_TEST_CASE(feed_http_hides_models_a_peer_may_not_list)
{
    const fs::path tmp = m_path_root / "feed-peer-view";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    std::vector<unsigned char> st(10, 0);
    WriteLE64(st.data(), 2);
    st[8] = '{';
    st[9] = '}';
    auto import_dir = [&](const std::string& dir, const std::string& file,
                          modelnet::CatalogEntry& out) {
        const fs::path src = tmp / fs::PathFromString(dir);
        fs::create_directories(src);
        std::ofstream f(src / fs::PathFromString(file), std::ios::binary);
        f.write(reinterpret_cast<const char*>(st.data()),
                static_cast<std::streamsize>(st.size()));
        f.close();
        std::string ierr;
        BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(src), true, out, ierr), ierr);
    };
    modelnet::CatalogEntry shared, held, unseeded;
    import_dir("feed-shared-src", "feed-shared.safetensors", shared);
    import_dir("feed-held-src", "feed-held.safetensors", held);
    import_dir("feed-unseeded-src", "feed-unseeded.safetensors", unseeded);
    std::string err;
    BOOST_REQUIRE(cat.Seed(shared.model_id, true, err));
    // held is seeded but blocked by a safety advisory; unseeded is unseeded.
    BOOST_REQUIRE(cat.Seed(unseeded.model_id, false, err));
    BOOST_REQUIRE(cat.Seed(held.model_id, true, err));
    BOOST_REQUIRE(modelnet::GlobalSafety().LocalReport(
        held.model_id.Hex(), modelnet::SAFETY_TARGET_MODEL,
        modelnet::SAFETY_MALWARE, "operator", 1700000000, err));
    BOOST_REQUIRE(modelnet::GlobalSafety().SubjectBlocked(held.model_id.Hex()));

    {
        UniValue req(UniValue::VOBJ);
        req.pushKV("method", "getmodelfeed");
        req.pushKV("params", UniValue(UniValue::VARR));
        UniValue res;
        std::string code;
        BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, req, res, code, err), err);
    }

    modelnet::NativeRequest nreq;
    nreq.method = "POST";
    nreq.path = "/btx-model/2/ext/feed";
    nreq.body = "{\"limit\":100}";
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK(nresp.body.find(shared.model_id.Hex()) != std::string::npos);
    BOOST_CHECK(nresp.body.find(held.model_id.Hex()) == std::string::npos);
    BOOST_CHECK(nresp.body.find(held.artifact_id.Hex()) == std::string::npos);
    BOOST_CHECK(nresp.body.find(unseeded.model_id.Hex()) == std::string::npos);
}

BOOST_AUTO_TEST_SUITE_END()
