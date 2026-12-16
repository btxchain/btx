// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.
//
// V11-RESOLVE-03/07/08 router bounds, independent contact, 60s negative cache.
// Typed resolve must not relabel artifact digest as model_id.

#include <crypto/common.h>
#include <modelnet/catalog.h>
#include <modelnet/helper.h>
#include <modelnet/identity.h>
#include <modelnet/safety.h>
#include <modelnet/search.h>
#include <modelnet/router.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/fs.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

#ifndef WIN32
#include <unistd.h>
#endif

namespace {

/** Import `count` one-file models into `cat` and seed them. */
void ImportSeededModels(modelnet::ModelCatalog& cat, const fs::path& dir, int count)
{
    fs::create_directories(dir);
    for (int i = 0; i < count; ++i) {
        std::string hdr = "{\"__metadata__\":{\"model\":\"" + std::to_string(i) + "\"}}";
        while (hdr.size() % 8) hdr += ' ';
        std::vector<unsigned char> st(8 + hdr.size());
        WriteLE64(st.data(), hdr.size());
        std::copy(hdr.begin(), hdr.end(), st.begin() + 8);
        const fs::path file = dir / fs::PathFromString("model-" + std::to_string(i) + ".safetensors");
        {
            std::ofstream f(file, std::ios::binary);
            f.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
        }
        modelnet::CatalogEntry e;
        std::string err;
        BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(file), true, e, err), err);
        BOOST_REQUIRE(cat.Seed(e.model_id, true, err));
    }
}

/** The bytes a PQ1 client reads for this reply must cover all of it. */
void CheckClientReadsReply(const modelnet::NativeRequest& req, const modelnet::NativeResponse& resp)
{
    const size_t wire = modelnet::FormatHttpResponse(resp).size();
    BOOST_TEST_MESSAGE(req.path + " reply: " + std::to_string(wire) + " bytes");
    BOOST_CHECK_LE(wire, modelnet::NativeReplyReadCap(req));
    BOOST_CHECK_LE(resp.body.size(), modelnet::NATIVE_JSON_BODY_MAX);
}

} // namespace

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

// A signed search record carries an ML-DSA-44 key and signature, about 7.5 KB
// of hex, and ext/search sends a card and the record for each hit. With the
// default limit of 50 a page outgrew the 264 KiB a peer reads, so the peer got
// nothing from this node. ext/feed sends an item and the record per event.
BOOST_AUTO_TEST_CASE(search_and_feed_http_replies_fit_the_peer_read_cap)
{
    const fs::path tmp = m_path_root / "search-reply-cap";
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    std::vector<unsigned char> pk, sk;
    std::string err;
    BOOST_REQUIRE(modelnet::GenerateMlDsa44(pk, sk, err));
    UniValue records(UniValue::VARR);
    for (int i = 0; i < 60; ++i) {
        modelnet::ModelSearchRecord r;
        r.model_id.data[0] = 0xc3;
        r.model_id.data[1] = static_cast<unsigned char>(i);
        r.artifact_id.data[0] = 0xc4;
        r.artifact_id.data[1] = static_cast<unsigned char>(i);
        r.canonical_name = "reply cap model " + std::to_string(i);
        r.display_name = r.canonical_name;
        r.short_description = "a model for the reply cap test";
        r.description = "A published model with a signed search record, as peers send them.";
        r.tags = {"text-generation", "chat"};
        r.object_kind = "MODEL";
        r.size_bytes = 4'000'000'000;
        r.file_count = 4;
        r.published_at = 1'700'000'000'000 + i;
        r.pubkey = pk;
        BOOST_REQUIRE_MESSAGE(modelnet::SignSearchRecord(r, Span<const unsigned char>{sk.data(), sk.size()}, err), err);
        records.push_back(modelnet::SearchRecordToJson(r));
    }
    {
        UniValue arg(UniValue::VOBJ);
        arg.pushKV("records", records);
        UniValue params(UniValue::VARR);
        params.push_back(arg);
        UniValue req(UniValue::VOBJ);
        req.pushKV("method", "importmodelindex");
        req.pushKV("params", params);
        UniValue res;
        std::string code;
        BOOST_REQUIRE_MESSAGE(modelnet::DispatchHelperRpc(cat, req, res, code, err), code + " " + err);
        BOOST_REQUIRE_EQUAL(res["imported"].getInt<int>(), 60);
    }

    modelnet::NativeRequest nreq;
    nreq.method = "POST";
    nreq.path = "/btx-model/2/ext/search";
    nreq.body = "{}";
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    CheckClientReadsReply(nreq, nresp);
    UniValue reply;
    BOOST_REQUIRE(reply.read(nresp.body));
    BOOST_CHECK_GT(reply["records"].size(), 0U);
    BOOST_CHECK_EQUAL(reply["records"].size(), reply["results"].size());
    BOOST_CHECK(reply["truncated"].get_bool());

    nreq.path = "/btx-model/2/ext/feed";
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    CheckClientReadsReply(nreq, nresp);
    BOOST_REQUIRE(reply.read(nresp.body));
    BOOST_REQUIRE_GT(reply["items"].size(), 0U);
    BOOST_CHECK_EQUAL(reply["records"].size(), reply["items"].size());
    // The next page starts after the last item sent.
    BOOST_CHECK_EQUAL(reply["next_cursor"].get_str(),
                      reply["items"][reply["items"].size() - 1]["event_id"].get_str());
}

// The availability route listed every seeded model with its piece ranges. A
// host with a few hundred models sent more than the 264 KiB a peer reads, so
// the peer's same-chain check and its source lookups failed on that host.
BOOST_AUTO_TEST_CASE(availability_http_reply_fits_the_peer_read_cap)
{
    const fs::path tmp = m_path_root / "availability-reply-cap";
    modelnet::ModelCatalog cat{tmp, 64 << 20};
    ImportSeededModels(cat, tmp / "src", 400);
    modelnet::NativeRequest nreq;
    nreq.method = "POST";
    nreq.path = "/btx-model/2/availability";
    nreq.body = "{}";
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    CheckClientReadsReply(nreq, nresp);
    UniValue reply;
    BOOST_REQUIRE(reply.read(nresp.body));
    BOOST_CHECK(reply["network"].isStr());
    BOOST_CHECK_GT(reply["local"]["models"].size(), 0U);
    BOOST_CHECK_EQUAL(reply["local"]["local_count"].getInt<int>(), static_cast<int>(reply["local"]["models"].size()));
    BOOST_CHECK(reply["local"]["truncated"].isTrue());
}

// A model core holds up to 1024 files with paths of up to 240 characters, and
// its manifest lists all of them; the client read a manifest with the 264 KiB
// cap of a JSON reply.
BOOST_AUTO_TEST_CASE(manifest_http_reply_of_1024_files_fits_the_read_cap)
{
    const fs::path tmp = m_path_root / "manifest-reply-cap";
    const fs::path src = tmp / "src";
    fs::create_directories(src);
    {
        std::vector<unsigned char> st(10, 0);
        WriteLE64(st.data(), 2);
        st[8] = '{';
        st[9] = '}';
        std::ofstream f(src / "model.safetensors", std::ios::binary);
        f.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
    }
    for (int i = 0; i < 1023; ++i) {
        std::string name = "config-" + std::to_string(i) + "-";
        name += std::string(240 - name.size() - 5, 'x');
        name += ".json";
        BOOST_REQUIRE_EQUAL(name.size(), 240U);
        std::ofstream f(src / fs::PathFromString(name), std::ios::binary);
        f << "{}";
    }
    modelnet::ModelCatalog cat{tmp / "store", 64 << 20};
    modelnet::CatalogEntry e;
    std::string err;
    BOOST_REQUIRE_MESSAGE(cat.ImportPath(fs::PathToString(src), true, e, err), err);
    BOOST_REQUIRE_EQUAL(e.core.files.size(), 1024U);
    BOOST_REQUIRE(cat.Seed(e.model_id, true, err));
    modelnet::NativeRequest nreq;
    nreq.method = "GET";
    nreq.path = "/btx-model/2/manifests/" + e.model_id.Hex();
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_REQUIRE_EQUAL(nresp.status, 200);
    const size_t wire = modelnet::FormatHttpResponse(nresp).size();
    BOOST_TEST_MESSAGE("manifest reply: " + std::to_string(wire) + " bytes");
    BOOST_CHECK_LE(wire, modelnet::NativeReplyReadCap(nreq));
}

// ext/search may now cut a page of 16 rows short to fit MAX_RPC_BODY (16
// records of SEARCH_RECORD_MAX alone fill it). The search-record pager
// advanced by 16 whenever truncated was set, and so skipped the rows after
// the cut.
BOOST_AUTO_TEST_CASE(search_pager_continues_after_the_last_record_sent)
{
    BOOST_CHECK_EQUAL(modelnet::NextGossipSearchOffset(32, 13, true), 45);
    BOOST_CHECK_EQUAL(modelnet::NextGossipSearchOffset(32, 16, true), 48);
    BOOST_CHECK_EQUAL(modelnet::NextGossipSearchOffset(0, 1, true), 1);
    // No record: every row of the page was held back, none was cut.
    BOOST_CHECK_EQUAL(modelnet::NextGossipSearchOffset(32, 0, true), 48);
    // The last page starts over, and so does a long index.
    BOOST_CHECK_EQUAL(modelnet::NextGossipSearchOffset(32, 5, false), 0);
    BOOST_CHECK_EQUAL(modelnet::NextGossipSearchOffset(9990, 13, true), 0);
    BOOST_CHECK_EQUAL(modelnet::NextGossipSearchOffset(9980, 13, true), 9993);
}

#ifndef WIN32
// btxd read at most 256 KiB of a helper reply. listmodels and
// getmodeltransfers list every catalog model with its piece ranges, so with a
// few hundred models the call failed with "helper reply json".
BOOST_AUTO_TEST_CASE(unix_rpc_reads_a_long_listmodels_reply)
{
    const fs::path root = m_path_root / "unix-reply-cap";
    modelnet::HelperConfig cfg;
    cfg.modeldir = root / "helper";
    cfg.storage_mode = modelnet::StorageMode::FIXED;
    cfg.quota_bytes = 64 << 20;
    {
        modelnet::ModelCatalog cat{cfg.modeldir, cfg.quota_bytes};
        ImportSeededModels(cat, root / "src", 400);
    }
    cfg.lan_discovery = false;
    cfg.natpmp = false;
    cfg.pwc_chain = "regtest";
    char sock_dir[] = "/tmp/btx-sock-XXXXXX";
    BOOST_REQUIRE(::mkdtemp(sock_dir) != nullptr);
    cfg.rpc_socket = fs::PathFromString(sock_dir) / "modeld.sock";
    std::atomic<bool> stop{false};
    std::thread daemon([&] { modelnet::RunModelDaemon(cfg, &stop); });
    const auto t0 = std::chrono::steady_clock::now();
    while (!fs::exists(cfg.rpc_socket) && std::chrono::steady_clock::now() - t0 < std::chrono::seconds(8)) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    for (const std::string method : {"listmodels", "getmodeltransfers"}) {
        UniValue res;
        std::string err;
        const bool ok = modelnet::CallUnixRpc(cfg.rpc_socket, method, UniValue(UniValue::VARR), res, err);
        BOOST_CHECK_MESSAGE(ok, method + ": " + err);
        if (!ok) continue;
        BOOST_TEST_MESSAGE(method + " reply: " + std::to_string(res.write().size()) + " bytes");
        BOOST_CHECK_EQUAL(res[method == "listmodels" ? "models" : "transfers"].size(), 400U);
    }
    stop.store(true);
    daemon.join();
    ::unlink(fs::PathToString(cfg.rpc_socket).c_str());
    ::rmdir(sock_dir);
}
#endif

BOOST_AUTO_TEST_SUITE_END()
