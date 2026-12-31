// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <test/util/setup_common.h>
#include <test/modelnet_n02_idem.h>
#include <crypto/common.h>
#include <modelnet/catalog.h>
#include <modelnet/event_journal.h>
#include <modelnet/helper.h>
#include <modelnet/profile.h>
#include <modelnet/file_stream.h>
#include <modelnet/protocol.h>
#include <modelnet/search.h>
#include <modelnet/subscription_mandate.h>
#include <rpc/protocol.h>
#include <rpc/register.h>
#include <rpc/request.h>
#include <rpc/server.h>
#include <univalue.h>
#include <util/fs.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <fstream>
#include <iterator>
#include <limits>
#include <set>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(modelnet_first_run_tests, BasicTestingSetup)

namespace {

std::vector<unsigned char> MinimalSafeTensors()
{
    std::vector<unsigned char> st(10, 0);
    WriteLE64(st.data(), 2);
    st[8] = '{';
    st[9] = '}';
    return st;
}

UniValue Rpc(const std::string& method, const UniValue& params = UniValue(UniValue::VARR))
{
    UniValue req(UniValue::VOBJ);
    req.pushKV("method", method);
    req.pushKV("params", WithN02Idempotency(method, params));
    return req;
}

UniValue Dispatch(modelnet::ModelCatalog& cat, const UniValue& req)
{
    UniValue result;
    std::string code, err;
    const bool ok = modelnet::DispatchHelperRpc(cat, req, result, code, err);
    BOOST_REQUIRE_MESSAGE(ok, req.write() + " :: " + err + " [" + code + "] result=" + result.write());
    return result;
}

} // namespace

BOOST_AUTO_TEST_CASE(import_auto_publishes_signed_search_card)
{
    const fs::path tmp = m_path_root / "first-run-import";
    fs::create_directories(tmp / "Qwen3-8B-IQ4_XS");
    const auto st = MinimalSafeTensors();
    {
        std::ofstream out(tmp / "Qwen3-8B-IQ4_XS" / "model.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
    }
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    UniValue params(UniValue::VARR);
    params.push_back(fs::PathToString(tmp / "Qwen3-8B-IQ4_XS"));
    const UniValue imported = Dispatch(cat, Rpc("importmodel", params));
    BOOST_CHECK(imported["signed_metadata"].get_bool());
    BOOST_CHECK(imported["search_published"].get_bool());
    BOOST_CHECK_EQUAL(imported["format"].get_str(), "safetensors");
    BOOST_CHECK_EQUAL(imported["family"].get_str(), "qwen3");
    BOOST_CHECK_EQUAL(imported["quantization"].get_str(), "IQ4_XS");

    UniValue ids = Dispatch(cat, Rpc("listmodelidentities"));
    BOOST_REQUIRE(ids["identities"].isArray());
    BOOST_REQUIRE_GE(ids["identities"].size(), 1U);

    UniValue q(UniValue::VOBJ);
    q.pushKV("text", "qwen3");
    q.pushKV("scope", "LOCAL");
    UniValue sp(UniValue::VARR);
    sp.push_back(q);
    const UniValue hits = Dispatch(cat, Rpc("searchmodels", sp));
    BOOST_REQUIRE(hits["results"].isArray());
    BOOST_REQUIRE_GE(hits["results"].size(), 1U);
    bool found = false;
    for (const auto& h : hits["results"].getValues()) {
        if (h["model_id"].get_str() != imported["model_id"].get_str()) continue;
        found = true;
        BOOST_CHECK_EQUAL(h["format"].get_str(), "safetensors");
        BOOST_CHECK_EQUAL(h["family"].get_str(), "qwen3");
        BOOST_CHECK_EQUAL(h["quantization"].get_str(), "IQ4_XS");
        BOOST_CHECK(h["search"]["metadata_verified"].get_bool());
        BOOST_CHECK(!h["description"].get_str().empty());
        BOOST_REQUIRE(h.exists("share"));
        BOOST_CHECK(h["share"]["copy_text"].get_str().find("btx://") == 0);
        BOOST_CHECK_EQUAL(h["share"]["format"].get_str(), "safetensors");
    }
    BOOST_REQUIRE(found);
}

BOOST_AUTO_TEST_CASE(catalog_ingest_does_not_wipe_authored_metadata)
{
    using namespace modelnet;
    ModelSearchRecord authored;
    authored.model_id.data[0] = 0x42;
    authored.canonical_name = "Qwen3.8-27B-Uncensored-Cyber-IQ4_XS";
    authored.display_name = "Qwen3.8 27B Uncensored Cyber (IQ4_XS GGUF)";
    authored.family = "qwen3";
    authored.format = "gguf";
    authored.quantization = "IQ4_XS";
    authored.tags = {"qwen3", "gguf"};
    authored.short_description = "Apache-2.0 GGUF imported locally.";
    BOOST_CHECK(SearchRecordHasAuthoredMetadata(authored));

    ModelSearchRecord stub;
    authored.signed_ok = false;
    BOOST_CHECK(SearchRecordHasAuthoredMetadata(authored));
    BOOST_CHECK(!SearchRecordHasAuthoredMetadata(stub));
}

BOOST_AUTO_TEST_CASE(publish_without_prior_identity_signs)
{
    const fs::path tmp = m_path_root / "first-run-publish";
    modelnet::ModelCatalog cat{tmp, 1 << 20};
    UniValue meta(UniValue::VOBJ);
    meta.pushKV("display_name", "Creator Lab Model");
    meta.pushKV("canonical_name", "Creator Lab Model");
    meta.pushKV("family", "qwen3");
    meta.pushKV("format", "gguf");
    meta.pushKV("short_description", "unix RPC publish path used by the GUI Publish tab");
    UniValue params(UniValue::VARR);
    params.push_back(std::string(96, 'a'));
    params.push_back(meta);
    const UniValue result = Dispatch(cat, Rpc("publishmodelsearchrecord", params));
    BOOST_CHECK_EQUAL(result["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_CHECK(!result["wallet_key"].get_bool());
    BOOST_CHECK(result["signed_metadata"].get_bool());

    UniValue q(UniValue::VOBJ);
    q.pushKV("text", "Creator Lab");
    q.pushKV("scope", "LOCAL");
    UniValue sp(UniValue::VARR);
    sp.push_back(q);
    const UniValue hits = Dispatch(cat, Rpc("searchmodels", sp));
    BOOST_REQUIRE(hits["results"].isArray());
    BOOST_REQUIRE_GE(hits["results"].size(), 1U);
    BOOST_CHECK_EQUAL(hits["results"][0]["family"].get_str(), "qwen3");
    BOOST_CHECK_EQUAL(hits["results"][0]["format"].get_str(), "gguf");
}

BOOST_AUTO_TEST_CASE(doctor_host_preview_share_transfers_alias)
{
    const fs::path tmp = m_path_root / "first-run-doctor";
    fs::create_directories(tmp / "glm-fp8");
    const auto st = MinimalSafeTensors();
    {
        std::ofstream out(tmp / "glm-fp8" / "model.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
        std::ofstream card(tmp / "glm-fp8" / "README.md");
        card << "glm-fp8 unique sidecar for search-index isolation\n";
    }
    modelnet::ModelCatalog cat{tmp, 8 << 20};

    const UniValue doctor = Dispatch(cat, Rpc("checkmodelsetup"));
    BOOST_CHECK(doctor["identity_ready"].get_bool());
    BOOST_CHECK(doctor["ready_to_host"].get_bool());
    BOOST_CHECK_EQUAL(doctor["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_REQUIRE(doctor["next_actions"].isArray());
    BOOST_REQUIRE_GE(doctor["next_actions"].size(), 1U);
    BOOST_CHECK(doctor.exists("quota") || doctor.exists("quota_bytes"));
    BOOST_CHECK(doctor.exists("pq1") || doctor.exists("pq1_ready"));
    BOOST_CHECK(doctor.exists("remaining_bytes"));
    BOOST_CHECK(doctor.exists("one_liner"));
    BOOST_CHECK(!doctor["one_liner"].get_str().empty());
    BOOST_CHECK(doctor.exists("profile"));
    BOOST_CHECK(doctor.exists("cloud_layout_sentence"));
    BOOST_CHECK(doctor.exists("r2_auto_sentence"));
    BOOST_CHECK(doctor["cloud_layout_sentence"].get_str().find("SOURCE_FILES") != std::string::npos);
    BOOST_CHECK(doctor["r2_auto_sentence"].get_str().find("R2 AUTO") != std::string::npos);
    const UniValue watchst = Dispatch(cat, Rpc("getmodelwatchstatus"));
    BOOST_CHECK(watchst.exists("watch_dir"));
    BOOST_CHECK_EQUAL(watchst["automatic_spend_atoms"].getInt<int>(), 0);

    UniValue prevp(UniValue::VARR);
    prevp.push_back(fs::PathToString(tmp / "glm-fp8"));
    const UniValue preview = Dispatch(cat, Rpc("previewmodelimport", prevp));
    BOOST_CHECK(preview["would_fit"].get_bool());
    BOOST_CHECK_EQUAL(preview["family"].get_str(), "glm");
    BOOST_CHECK_EQUAL(preview["format"].get_str(), "safetensors");
    BOOST_CHECK(preview.exists("hashes") && !preview["hashes"].get_bool());
    BOOST_CHECK(preview.exists("remaining_bytes"));
    BOOST_CHECK(preview.exists("one_liner"));
    BOOST_CHECK(!preview.exists("uri") || preview["uri"].isStr());

    UniValue hostp(UniValue::VARR);
    hostp.push_back(fs::PathToString(tmp / "glm-fp8"));
    const UniValue hosted = Dispatch(cat, Rpc("hostmodel", hostp));
    BOOST_CHECK(hosted["search_published"].get_bool());
    BOOST_CHECK(hosted["signed_metadata"].get_bool());
    BOOST_REQUIRE(hosted.exists("share"));
    BOOST_CHECK(hosted["share"]["copy_text"].get_str().find(hosted["uri"].get_str()) == 0);

    UniValue sharep(UniValue::VARR);
    sharep.push_back(hosted["uri"].get_str());
    const UniValue card = Dispatch(cat, Rpc("getmodelsharecard", sharep));
    BOOST_CHECK_EQUAL(card["share"]["uri"].get_str(), hosted["uri"].get_str());

    const UniValue xfer = Dispatch(cat, Rpc("getmodeltransfers"));
    BOOST_REQUIRE(xfer["transfers"].isArray());
    BOOST_REQUIRE_GE(xfer["transfers"].size(), 1U);
    BOOST_CHECK(xfer["transfers"][0].exists("state"));
    BOOST_CHECK(xfer["transfers"][0].exists("share"));

    const UniValue listed = Dispatch(cat, Rpc("listmodels"));
    BOOST_REQUIRE(listed["models"].isArray());
    BOOST_REQUIRE_GE(listed["models"].size(), 1U);
    BOOST_CHECK(listed["models"][0].exists("state"));
    BOOST_CHECK(listed["models"][0].exists("share"));
    BOOST_CHECK(listed["models"][0].exists("name"));
    BOOST_CHECK(listed["models"][0].exists("aliases"));
    BOOST_CHECK(listed["models"][0].exists("imported_at"));
    BOOST_CHECK(listed["models"][0].exists("percent"));
    BOOST_CHECK(listed["models"][0].exists("served"));
    BOOST_CHECK(listed["models"][0].exists("received"));
    BOOST_CHECK(listed["models"][0]["ratio"].isNull());
    BOOST_CHECK(listed["models"][0]["share"].exists("file_count"));

    UniValue pinfilt(UniValue::VOBJ);
    pinfilt.pushKV("pinned", true);
    UniValue pinp(UniValue::VARR);
    pinp.push_back(pinfilt);
    const UniValue pins = Dispatch(cat, Rpc("listmodels", pinp));
    BOOST_REQUIRE_GE(pins["models"].size(), 1U);

    UniValue unpinfilt(UniValue::VOBJ);
    unpinfilt.pushKV("pinned", false);
    UniValue unpinp(UniValue::VARR);
    unpinp.push_back(unpinfilt);
    const UniValue unpins = Dispatch(cat, Rpc("listmodels", unpinp));
    BOOST_CHECK_EQUAL(unpins["models"].size(), 0U);

    UniValue aliasp(UniValue::VARR);
    aliasp.push_back(hosted["uri"].get_str());
    aliasp.push_back("glm:fp8");
    const UniValue aliased = Dispatch(cat, Rpc("setmodelalias", aliasp));
    BOOST_CHECK(aliased["signed_metadata"].get_bool());
    const UniValue aliases = Dispatch(cat, Rpc("getmodelaliases"));
    bool saw = false;
    for (const auto& a : aliases["aliases"].getValues()) {
        if (a["alias"].get_str() == "glm:fp8") saw = true;
    }
    BOOST_CHECK(saw);
}

BOOST_AUTO_TEST_CASE(show_export_open_unhost_empty_search)
{
    const fs::path tmp = m_path_root / "first-run-show";
    fs::create_directories(tmp / "qwen-show");
    const auto st = MinimalSafeTensors();
    {
        std::ofstream out(tmp / "qwen-show" / "model.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
        std::ofstream card(tmp / "qwen-show" / "README.md");
        card << "r2-show-export unique sidecar for search-index isolation\n";
    }
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    UniValue hostp(UniValue::VARR);
    hostp.push_back(fs::PathToString(tmp / "qwen-show"));
    const UniValue hosted = Dispatch(cat, Rpc("hostmodel", hostp));
    BOOST_REQUIRE(hosted.exists("uri"));
    UniValue aliasp(UniValue::VARR);
    aliasp.push_back(hosted["uri"].get_str());
    aliasp.push_back("qwen3-local");
    BOOST_CHECK(Dispatch(cat, Rpc("setmodelalias", aliasp))["signed_metadata"].get_bool());

    UniValue showp(UniValue::VARR);
    showp.push_back("qwen3-local");
    const UniValue shown = Dispatch(cat, Rpc("showmodel", showp));
    BOOST_CHECK_EQUAL(shown["uri"].get_str(), hosted["uri"].get_str());
    BOOST_CHECK(shown["local"].get_bool());
    BOOST_REQUIRE(shown.exists("share"));
    BOOST_CHECK_EQUAL(shown["share"]["uri"].get_str(), hosted["uri"].get_str());
    BOOST_CHECK_EQUAL(shown["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_REQUIRE(shown.exists("details"));
    BOOST_CHECK_EQUAL(shown["details"]["format"].get_str(), shown["format"].get_str());
    BOOST_CHECK(shown.exists("files"));
    BOOST_REQUIRE(shown["files"].isArray());
    BOOST_REQUIRE_GE(shown["files"].size(), 1U);

    UniValue copyp(UniValue::VARR);
    copyp.push_back(shown["share"]["copy_text"].get_str());
    const UniValue opened = Dispatch(cat, Rpc("openmodelshare", copyp));
    BOOST_CHECK_EQUAL(opened["kind"].get_str(), "MODEL");
    BOOST_CHECK_EQUAL(opened["automatic_spend_atoms"].getInt<int>(), 0);

    const fs::path link = tmp / "qwen3-local.btx";
    UniValue linkp(UniValue::VARR);
    linkp.push_back("qwen3-local");
    linkp.push_back(fs::PathToString(link));
    const UniValue exported = Dispatch(cat, Rpc("exportmodellink", linkp));
    BOOST_CHECK(exported["written"].get_bool());
    BOOST_CHECK(fs::exists(link));

    UniValue openfile(UniValue::VARR);
    openfile.push_back(fs::PathToString(link));
    const UniValue fromfile = Dispatch(cat, Rpc("openmodelshare", openfile));
    BOOST_CHECK_EQUAL(fromfile["uri"].get_str(), hosted["uri"].get_str());

    UniValue hostcard(UniValue::VARR);
    hostcard.push_back(fs::PathToString(link));
    const UniValue ascard = Dispatch(cat, Rpc("hostmodel", hostcard));
    BOOST_CHECK(!ascard["imported"].get_bool());
    BOOST_CHECK_EQUAL(ascard["reason"].get_str(), "share_card");
    BOOST_REQUIRE(ascard.exists("share"));
    BOOST_CHECK_EQUAL(ascard["automatic_spend_atoms"].getInt<int>(), 0);

    const UniValue empty_search = Dispatch(cat, Rpc("searchmodels"));
    BOOST_REQUIRE(empty_search["results"].isArray());
    BOOST_REQUIRE_GE(empty_search["results"].size(), 1U);
    BOOST_CHECK(empty_search["results"][0].exists("share"));
    BOOST_CHECK(empty_search["results"][0].exists("next_actions"));
    BOOST_CHECK_EQUAL(empty_search["automatic_spend_atoms"].getInt<int>(), 0);

    const fs::path watch = tmp / "inbox";
    fs::create_directories(watch);
    BOOST_REQUIRE(fs::copy_file(link, watch / "qwen3-local.btx", fs::copy_options::none));
    UniValue scanp(UniValue::VARR);
    scanp.push_back(fs::PathToString(watch));
    const UniValue scanned = Dispatch(cat, Rpc("scanmodelwatch", scanp));
    BOOST_CHECK_EQUAL(scanned["imported_count"].getInt<int>(), 0);
    BOOST_REQUIRE_GE(scanned["opened_count"].getInt<int>(), 1);
    BOOST_REQUIRE_GE(scanned["retrieved_count"].getInt<int>(), 1);

    UniValue rmp(UniValue::VARR);
    rmp.push_back("qwen3-local");
    rmp.push_back("qwen3-local");
    const UniValue removed = Dispatch(cat, Rpc("removemodelalias", rmp));
    BOOST_CHECK_EQUAL(removed["automatic_spend_atoms"].getInt<int>(), 0);

    UniValue unhostp(UniValue::VARR);
    unhostp.push_back(hosted["uri"].get_str());
    const UniValue unhosted = Dispatch(cat, Rpc("unhostmodel", unhostp));
    BOOST_CHECK(!unhosted["pinned"].get_bool());
    BOOST_CHECK(!unhosted["seeded"].get_bool());
    BOOST_CHECK_EQUAL(unhosted["automatic_spend_atoms"].getInt<int>(), 0);
}

BOOST_AUTO_TEST_CASE(watch_dir_hosts_new_safetensors_once)
{
    const fs::path tmp = m_path_root / "first-run-watch";
    const fs::path watch = tmp / "inbox";
    fs::create_directories(watch / "qwen-watch");
    const auto st = MinimalSafeTensors();
    {
        std::ofstream out(watch / "qwen-watch" / "model.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
        std::ofstream card(watch / "qwen-watch" / "README.md");
        card << "watch-folder unique sidecar\n";
        std::ofstream tmpf(watch / "downloading.safetensors.part", std::ios::binary);
        tmpf << "not a real model\n";
    }
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    (void)Dispatch(cat, Rpc("checkmodelsetup"));

    UniValue scanp(UniValue::VARR);
    scanp.push_back(fs::PathToString(watch));
    const UniValue first = Dispatch(cat, Rpc("scanmodelwatch", scanp));
    BOOST_REQUIRE_GE(first["imported_count"].getInt<int>(), 1);
    BOOST_CHECK_EQUAL(first["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_REQUIRE(first["imported"].isArray());
    BOOST_CHECK(first["imported"][0]["search_published"].get_bool());
    BOOST_CHECK(first.exists("last_scan_ms"));
    bool skipped_temp = false;
    if (first.exists("skipped") && first["skipped"].isArray()) {
        for (const auto& s : first["skipped"].getValues()) {
            if (s.isObject() && s.exists("reason") && s["reason"].get_str() == "temp suffix") skipped_temp = true;
        }
    }
    BOOST_CHECK(skipped_temp);

    const UniValue second = Dispatch(cat, Rpc("scanmodelwatch", scanp));
    BOOST_CHECK_EQUAL(second["imported_count"].getInt<int>(), 0);
}

BOOST_AUTO_TEST_CASE(title_only_bounty_draft_is_incomplete)
{
    const fs::path tmp = m_path_root / "first-run-bounty";
    modelnet::ModelCatalog cat{tmp, 1 << 20};
    UniValue terms(UniValue::VOBJ);
    terms.pushKV("title", "Japanese coding model");
    UniValue params(UniValue::VARR);
    params.push_back(terms);
    const UniValue draft = Dispatch(cat, Rpc("createbountydraft", params));
    BOOST_CHECK(draft["local_only"].get_bool());
    BOOST_CHECK(!draft["recipe_complete"].get_bool());
    BOOST_CHECK_EQUAL(draft["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_REQUIRE(draft["missing_fields"].isArray());
    BOOST_REQUIRE_GE(draft["missing_fields"].size(), 1U);
    BOOST_CHECK(draft.exists("one_liner"));
    BOOST_CHECK(!draft["one_liner"].get_str().empty());
    BOOST_CHECK_EQUAL(draft["one_liner"].get_str(), "fill missing field: description");
    BOOST_CHECK(draft.exists("copy_text"));
    BOOST_CHECK_EQUAL(draft["copy_text"].get_str(), "draft_id=" + draft["draft_id"].get_str());
    BOOST_REQUIRE(draft.exists("checklist"));
    BOOST_CHECK(!draft["checklist"]["description"]["ok"].get_bool());
    BOOST_CHECK(draft["checklist"]["overview"]["ok"].get_bool());
    BOOST_REQUIRE_GE(draft["user_missing_count"].getInt<int>(), 1);
    BOOST_CHECK(draft.exists("terms_id_preview"));
    const UniValue listed = Dispatch(cat, Rpc("listbountydrafts"));
    BOOST_REQUIRE_GE(listed["count"].getInt<int>(), 1);
    BOOST_CHECK(listed.exists("one_liner"));
    BOOST_CHECK(listed.exists("next_actions"));

    UniValue valp(UniValue::VARR);
    valp.push_back(terms);
    const UniValue validated = Dispatch(cat, Rpc("validatebountyterms", valp));
    BOOST_CHECK(!validated["ok"].get_bool());
    BOOST_CHECK_EQUAL(validated["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_REQUIRE(validated.exists("checklist"));
    BOOST_CHECK(!validated["recipe_complete"].get_bool());

    UniValue patch(UniValue::VOBJ);
    patch.pushKV("summary", "local Gitcoin-style save-in-place");
    UniValue up(UniValue::VARR);
    up.push_back(draft["draft_id"].get_str());
    up.push_back(patch);
    const UniValue updated = Dispatch(cat, Rpc("updatebountydraft", up));
    BOOST_CHECK_EQUAL(updated["draft_id"].get_str(), draft["draft_id"].get_str());
    BOOST_CHECK(!updated["recipe_complete"].get_bool());
    BOOST_CHECK_EQUAL(updated["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_REQUIRE(updated["unknown_fields"].isArray());
    bool saw_summary = false;
    for (const auto& f : updated["unknown_fields"].getValues()) {
        if (f.isStr() && f.get_str() == "summary") saw_summary = true;
    }
    BOOST_CHECK(saw_summary);

    UniValue delp(UniValue::VARR);
    delp.push_back(draft["draft_id"].get_str());
    const UniValue deleted = Dispatch(cat, Rpc("deletebountydraft", delp));
    BOOST_CHECK(deleted["deleted"].get_bool());
    BOOST_CHECK_EQUAL(deleted["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_CHECK(deleted.exists("one_liner"));
    BOOST_CHECK(deleted.exists("next_actions"));
}

BOOST_AUTO_TEST_CASE(mirror_policy_and_native_file_stream_hello)
{
    const fs::path tmp = m_path_root / "first-run-mirror";
    fs::create_directories(tmp);
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const UniValue empty = Dispatch(cat, Rpc("getmodelmirror"));
    BOOST_CHECK_EQUAL(empty["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_CHECK_EQUAL(empty["mirror_privilege"].get_bool(), false);
    BOOST_CHECK(empty["selectors"].isArray());
    BOOST_CHECK_EQUAL(empty["min_independent_origins"].getInt<int>(), 1);
    BOOST_CHECK(!empty["fetch_fails_below_min"].get_bool());

    UniValue payload(UniValue::VOBJ);
    payload.pushKV("publisher_id", "pub-mirror");
    payload.pushKV("keep_latest", 3);
    payload.pushKV("automatic_spend_atoms", 0);
    UniValue p(UniValue::VARR);
    p.push_back(payload);
    const UniValue set = Dispatch(cat, Rpc("setmodelmirror", p));
    BOOST_CHECK(set["applied"].get_bool());
    BOOST_CHECK_EQUAL(set["publisher_id"].get_str(), "pub-mirror");
    BOOST_CHECK_EQUAL(set["keep_latest"].getInt<int>(), 3);
    BOOST_CHECK_EQUAL(set["automatic_spend_atoms"].getInt<int>(), 0);
    const UniValue got = Dispatch(cat, Rpc("getmodelmirror"));
    BOOST_REQUIRE(got["selectors"].isArray());
    BOOST_REQUIRE_GE(got["selectors"].size(), 1U);
    BOOST_CHECK_EQUAL(got["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_CHECK_EQUAL(got["selectors"][0]["keep_latest"].getInt<int>(), 3);
    BOOST_CHECK_EQUAL(got["selectors"][0]["automatic_spend_atoms"].getInt<int>(), 0);

    UniValue spend(UniValue::VOBJ);
    spend.pushKV("automatic_spend_atoms", 1);
    spend.pushKV("idempotency_key", "first-run-mirror-spend-reject");
    UniValue badp(UniValue::VARR);
    badp.push_back(spend);
    UniValue req(UniValue::VOBJ);
    req.pushKV("method", "setmodelmirror");
    req.pushKV("params", badp);
    UniValue result;
    std::string code, err;
    BOOST_CHECK(!modelnet::DispatchHelperRpc(cat, req, result, code, err));
    BOOST_CHECK(err.find("automatic_spend_atoms") != std::string::npos);

    modelnet::NativeRequest nreq;
    nreq.method = "POST";
    nreq.path = std::string(modelnet::MODEL_HTTP_ROOT) + "hello";
    modelnet::NativeResponse nresp;
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK_EQUAL(nresp.status, 200);
    UniValue hello;
    BOOST_REQUIRE(hello.read(nresp.body));
    BOOST_CHECK(hello["full_file_stream_v1"].get_bool());
    BOOST_CHECK_EQUAL(hello["capability"].get_str(), std::string(modelnet::FULL_FILE_STREAM_V1));
    BOOST_CHECK(hello["delivery"]["sequential_file_stream"].get_bool());

    nreq.method = "GET";
    nreq.path = std::string(modelnet::MODEL_HTTP_ROOT) + "files/" + std::string(96, 'a') + "/0";
    BOOST_REQUIRE(modelnet::HandleNativeRequest(cat, nreq, nresp));
    BOOST_CHECK(nresp.status == 400 || nresp.status == 404);
}

BOOST_AUTO_TEST_CASE(prepare_funding_watch_drain_unsigned)
{
    const fs::path tmp = m_path_root / "first-run-prep";
    fs::create_directories(tmp);
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    UniValue wp(UniValue::VOBJ);
    wp.pushKV("publisher_id", "pub-fund");
    wp.pushKV("action", "PREPARE_FUNDING");
    UniValue p(UniValue::VARR);
    p.push_back(wp);
    const UniValue w = Dispatch(cat, Rpc("watchmodelpublisher", p));
    BOOST_CHECK(w.exists("watch_id"));
    BOOST_CHECK_EQUAL(w["action"].get_str(), "PREPARE_FUNDING");

    modelnet::ModelEvent e;
    e.event_type = modelnet::ModelEventType::MODEL_PUBLISHED;
    e.object_id = "m-fund";
    e.model_id = "m-fund";
    e.publisher_id = "pub-fund";
    e.verification_state = "SIGNED_OK";
    e.source = "SEARCH";
    e.record_sequence = 1;
    modelnet::ObserveResult o;
    std::string err;
    BOOST_REQUIRE(modelnet::JournalObserve(e, o, err));

    const UniValue acts = Dispatch(cat, Rpc("getmodelwatchactions"));
    BOOST_REQUIRE(acts["actions"].isArray());
    bool saw = false;
    for (const auto& a : acts["actions"].getValues()) {
        if (!a.exists("action") || a["action"].get_str() != "PREPARE_FUNDING") continue;
        saw = true;
        BOOST_CHECK(a["unsigned"].get_bool());
        BOOST_CHECK(!a["wallet_signed"].get_bool());
        BOOST_CHECK(!a["wallet"].get_bool());
        BOOST_REQUIRE(a.exists("prepare_funding") && a["prepare_funding"].isObject());
        BOOST_CHECK(a["prepare_funding"]["unsigned"].get_bool());
        BOOST_CHECK(!a["prepare_funding"]["wallet_signed"].get_bool());
        BOOST_CHECK_EQUAL(a["automatic_spend_atoms"].getInt<int>(), 0);
        BOOST_CHECK(!a["spends"].get_bool());
    }
    BOOST_CHECK(saw);
}

BOOST_AUTO_TEST_CASE(fund_with_mandate_watch_drain_unsigned)
{
    const fs::path tmp = m_path_root / "first-run-fund";
    fs::create_directories(tmp);
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    modelnet::GlobalSubscriptionStore().Reset();

    UniValue badp(UniValue::VOBJ);
    badp.pushKV("publisher_id", std::string(96, 'b'));
    badp.pushKV("action", "FUND_WITH_MANDATE");
    UniValue result;
    std::string code, err;
    BOOST_CHECK(!modelnet::DispatchHelperRpc(cat, Rpc("watchmodelpublisher", [&] {
        UniValue a(UniValue::VARR);
        a.push_back(badp);
        return a;
    }()), result, code, err));
    BOOST_CHECK(err.find("mandate_id") != std::string::npos);

    UniValue mj(UniValue::VOBJ);
    mj.pushKV("mandate_version", 1);
    mj.pushKV("owner_identity", std::string(96, 'a'));
    mj.pushKV("network_id", std::string(64, '0'));
    mj.pushKV("publisher_id", std::string(96, 'b'));
    UniValue kinds(UniValue::VARR);
    kinds.push_back("MODEL");
    kinds.push_back("RELEASE");
    mj.pushKV("allowed_kinds", kinds);
    UniValue acts(UniValue::VARR);
    acts.push_back("FUND_WITH_MANDATE");
    mj.pushKV("allowed_actions", acts);
    mj.pushKV("per_action_principal_limit_atoms", "50");
    mj.pushKV("total_principal_limit_atoms", "100");
    mj.pushKV("total_fee_limit_atoms", "20");
    mj.pushKV("outstanding_exposure_limit_atoms", "200");
    mj.pushKV("max_actions", 16);
    mj.pushKV("max_concurrent_reservations", 8);
    mj.pushKV("expires_at_ms", "4000000000000");
    mj.pushKV("refund_key_policy", "OWNER_CONTROLLED_ONLY");
    mj.pushKV("minimum_confirmations", 1);
    mj.pushKV("assurance_mode_restrictions", UniValue(UniValue::VARR));
    mj.pushKV("revocation_counter", "0");
    const UniValue created = Dispatch(cat, Rpc("createsubscriptionmandate", [&] {
        UniValue a(UniValue::VARR);
        a.push_back(mj);
        return a;
    }()));
    BOOST_REQUIRE(created.exists("mandate_id"));
    const std::string mid = created["mandate_id"].get_str();

    UniValue wp(UniValue::VOBJ);
    wp.pushKV("publisher_id", std::string(96, 'b'));
    wp.pushKV("action", "FUND_WITH_MANDATE");
    wp.pushKV("mandate_id", mid);
    UniValue p(UniValue::VARR);
    p.push_back(wp);
    const UniValue w = Dispatch(cat, Rpc("watchmodelpublisher", p));
    BOOST_CHECK_EQUAL(w["action"].get_str(), "FUND_WITH_MANDATE");
    BOOST_CHECK_EQUAL(w["mandate_id"].get_str(), mid);

    modelnet::ModelEvent e;
    e.event_type = modelnet::ModelEventType::MODEL_PUBLISHED;
    e.object_id = "m-fund-2";
    e.model_id = "m-fund-2";
    e.publisher_id = std::string(96, 'b');
    e.verification_state = "SIGNED_OK";
    e.source = "SEARCH";
    e.record_sequence = 1;
    modelnet::ObserveResult o;
    BOOST_REQUIRE(modelnet::JournalObserve(e, o, err));

    const UniValue acts_out = Dispatch(cat, Rpc("getmodelwatchactions"));
    BOOST_REQUIRE(acts_out["actions"].isArray());
    bool saw = false;
    for (const auto& a : acts_out["actions"].getValues()) {
        if (!a.exists("action") || a["action"].get_str() != "FUND_WITH_MANDATE") continue;
        saw = true;
        BOOST_CHECK(a["unsigned"].get_bool());
        BOOST_CHECK(!a["wallet_signed"].get_bool());
        BOOST_CHECK(!a["wallet"].get_bool());
        BOOST_CHECK(!a["spends"].get_bool());
        BOOST_REQUIRE(a.exists("prepare_funding") && a["prepare_funding"].isObject());
        BOOST_CHECK(a["prepare_funding"]["unsigned"].get_bool());
        BOOST_CHECK(!a["prepare_funding"]["wallet_signed"].get_bool());
        BOOST_CHECK_EQUAL(a["automatic_spend_atoms"].getInt<int>(), 0);
        BOOST_CHECK(!a["evaluate_ok"].get_bool());
        BOOST_CHECK(a.exists("evaluate_error"));
    }
    BOOST_CHECK(saw);
}

BOOST_AUTO_TEST_CASE(cancelmodeljob_save_failure_preserves_stop_and_retries)
{
    const fs::path tmp = m_path_root / "cancel-save-retry";
    fs::create_directories(tmp);
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const std::string target = "cancel-save-target";
    const std::string other = "cancel-save-other";
    const fs::path path = tmp / "retrieve_jobs.json";
    const fs::path fault = tmp / "retrieve_jobs.json.tmp";
    UniValue jobs(UniValue::VARR);
    for (const auto& id : {target, other}) {
        UniValue row(UniValue::VOBJ);
        row.pushKV("job_id", id);
        row.pushKV("model_id", std::string(96, id == target ? 'a' : 'b'));
        row.pushKV("status", "queued");
        row.pushKV("created_ms", 42);
        jobs.push_back(row);
    }
    UniValue root(UniValue::VOBJ);
    root.pushKV("schema_version", 1);
    root.pushKV("jobs", jobs);
    { std::ofstream out{path}; out << root.write() << "\n"; BOOST_REQUIRE(out.good()); }
    auto bytes = [&] {
        std::ifstream in{path};
        return std::string(std::istreambuf_iterator<char>{in}, {});
    };
    auto params = [](const std::string& id) { UniValue p(UniValue::VARR); p.push_back(id); return p; };
    const std::string before = bytes();
    const auto queued = Dispatch(cat, Rpc("getmodeljob", params(target)));
    BOOST_REQUIRE_EQUAL(queued["jobs"].size(), 1U);
    BOOST_REQUIRE(fs::create_directory(fault));
    // The directory refuses the real temporary-file open on POSIX and Windows.
    auto failed_cancel = [&](const std::string& id) {
        UniValue result;
        std::string code, err;
        const bool ok = modelnet::DispatchHelperRpc(cat, Rpc("cancelmodeljob", params(id)), result, code, err);
        BOOST_CHECK_MESSAGE(!ok, "cancelmodeljob falsely accepted an unsaved snapshot");
        BOOST_CHECK_EQUAL(code, "IO_ERROR");
        BOOST_CHECK_MESSAGE(err.find("retry cancelmodeljob") != std::string::npos, err);
        BOOST_CHECK_EQUAL(bytes(), before);
    };
    failed_cancel(target);
    auto live = Dispatch(cat, Rpc("getmodeljob", params(target)));
    BOOST_REQUIRE_EQUAL(live["jobs"].size(), 1U);
    BOOST_CHECK_EQUAL(live["jobs"][0]["status"].get_str(), "cancelled");
    failed_cancel(target); // Same request remains a persistence retry.
    failed_cancel("not-retained"); // An absent ID must not claim the snapshot was saved.
    const auto listed = Dispatch(cat, Rpc("cancelmodeljob")); // Empty ID remains a read.
    BOOST_CHECK(listed["jobs"].isArray());
    BOOST_CHECK_EQUAL(bytes(), before);
    BOOST_REQUIRE(fs::remove(fault));
    const auto retried = Dispatch(cat, Rpc("cancelmodeljob", params(target)));
    BOOST_CHECK(!retried["cancelled"].get_bool()); // No new live transition (661).
    UniValue saved;
    BOOST_REQUIRE(saved.read(bytes()));
    bool saw_other = false;
    for (const auto& row : saved["jobs"].getValues()) {
        BOOST_CHECK(row["job_id"].get_str() != target);
        saw_other |= row["job_id"].get_str() == other;
    }
    BOOST_CHECK(saw_other);
    const auto absent = Dispatch(cat, Rpc("cancelmodeljob", params("not-retained")));
    BOOST_CHECK(!absent["cancelled"].get_bool());
    const auto other_cancelled = Dispatch(cat, Rpc("cancelmodeljob", params(other)));
    BOOST_CHECK(other_cancelled["cancelled"].get_bool());
}

// cancelmodeljob answered cancelled:true for any known job, also one that had
// already ended; only the status of a queued or running job changes.
BOOST_AUTO_TEST_CASE(cancelmodeljob_reports_only_a_real_cancel)
{
    const fs::path tmp = m_path_root / "first-run-cancel-ended";
    fs::create_directories(tmp);
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    UniValue job(UniValue::VOBJ);
    job.pushKV("job_id", "cancel-ended-aa11");
    job.pushKV("model_id", std::string(96, 'f'));
    job.pushKV("status", "queued");
    job.pushKV("created_ms", 42);
    UniValue jobs(UniValue::VARR);
    jobs.push_back(job);
    UniValue root(UniValue::VOBJ);
    root.pushKV("schema_version", 1);
    root.pushKV("jobs", jobs);
    {
        std::ofstream out(tmp / "retrieve_jobs.json");
        out << root.write() << "\n";
    }
    UniValue p(UniValue::VARR);
    p.push_back("cancel-ended-aa11");
    const UniValue first = Dispatch(cat, Rpc("cancelmodeljob", p));
    BOOST_CHECK(first["cancelled"].get_bool());
    BOOST_REQUIRE_EQUAL(first["jobs"].size(), 1U);
    BOOST_CHECK_EQUAL(first["jobs"][0]["status"].get_str(), "cancelled");
    // The job has ended now; a second cancel changes nothing and must say so.
    const UniValue second = Dispatch(cat, Rpc("cancelmodeljob", p));
    BOOST_CHECK_MESSAGE(!second["cancelled"].get_bool(), "cancelled:true for a job that had already ended");
    BOOST_REQUIRE_EQUAL(second["jobs"].size(), 1U);
    BOOST_CHECK_EQUAL(second["jobs"][0]["status"].get_str(), "cancelled");
}

BOOST_AUTO_TEST_CASE(retrieve_jobs_persist_reload_without_worker)
{
    const fs::path tmp = m_path_root / "first-run-retrieve-persist";
    fs::create_directories(tmp);
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const std::string mid(96, 'c');
    UniValue job(UniValue::VOBJ);
    job.pushKV("job_id", "persist-job-aa11");
    job.pushKV("model_id", mid);
    job.pushKV("status", "queued");
    job.pushKV("created_ms", 42);
    job.pushKV("bytes_committed", 0);
    UniValue jobs(UniValue::VARR);
    jobs.push_back(job);
    UniValue root(UniValue::VOBJ);
    root.pushKV("schema_version", 1);
    root.pushKV("jobs", jobs);
    {
        std::ofstream out(tmp / "retrieve_jobs.json");
        out << root.write() << "\n";
    }
    UniValue p(UniValue::VARR);
    p.push_back("persist-job-aa11");
    const UniValue listed = Dispatch(cat, Rpc("getmodeljob", p));
    BOOST_REQUIRE(listed["jobs"].isArray());
    BOOST_REQUIRE_EQUAL(listed["jobs"].size(), 1);
    BOOST_CHECK_EQUAL(listed["jobs"][0]["job_id"].get_str(), "persist-job-aa11");
    BOOST_CHECK_EQUAL(listed["jobs"][0]["status"].get_str(), "queued");
    BOOST_CHECK_EQUAL(listed["jobs"][0]["model_id"].get_str(), mid);
}

// getpublisher reported model_count_observed 1 for a publisher with three models,
// and answered an unknown id with the whole publisher list and success.
BOOST_AUTO_TEST_CASE(getpublisher_counts_all_models_and_refuses_unknown_ids)
{
    const fs::path root = m_path_root / "first-run-getpublisher";
    modelnet::ModelCatalog cat{root, 8 << 20};
    for (int i = 0; i < 3; ++i) {
        const fs::path dir = root / fs::PathFromString("m" + std::to_string(i));
        fs::create_directories(dir);
        const std::string header = "{\"__metadata__\":{\"n\":\"" + std::to_string(i) + "\"}}";
        std::vector<unsigned char> st(8 + header.size());
        WriteLE64(st.data(), header.size());
        std::copy(header.begin(), header.end(), st.begin() + 8);
        {
            std::ofstream out(dir / "toy.safetensors", std::ios::binary);
            out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
        }
        UniValue hp(UniValue::VARR);
        hp.push_back(fs::PathToString(dir));
        const UniValue hosted = Dispatch(cat, Rpc("hostmodel", hp));
        UniValue ap(UniValue::VARR);
        ap.push_back(hosted["uri"].get_str());
        ap.push_back("publisher-alias-" + std::to_string(i));
        Dispatch(cat, Rpc("setmodelalias", ap));
    }
    const UniValue pubs = Dispatch(cat, Rpc("searchpublishers"));
    BOOST_REQUIRE(pubs["publishers"].isArray());
    BOOST_REQUIRE_EQUAL(pubs["publishers"].size(), 1U);
    const std::string pid = pubs["publishers"][0]["id"].get_str();
    BOOST_REQUIRE_EQUAL(pubs["publishers"][0]["model_count_observed"].getInt<int>(), 3);

    UniValue gp(UniValue::VARR);
    gp.push_back(pid);
    const UniValue one = Dispatch(cat, Rpc("getpublisher", gp));
    BOOST_CHECK_EQUAL(one["id"].get_str(), pid);
    BOOST_CHECK_EQUAL(one["model_count_observed"].getInt<int>(), 3);

    UniValue unknown(UniValue::VARR);
    unknown.push_back(std::string(96, 'a'));
    UniValue result;
    std::string code, err;
    BOOST_CHECK_MESSAGE(!modelnet::DispatchHelperRpc(cat, Rpc("getpublisher", unknown), result, code, err),
                        "getpublisher answered an unknown id: " << result.write());
    BOOST_CHECK_EQUAL(code, "NOT_FOUND");
}

BOOST_AUTO_TEST_CASE(retrieve_jobs_reload_progress_index_not_wrapped)
{
    const fs::path tmp = m_path_root / "first-run-retrieve-progress-range";
    fs::create_directories(tmp);
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const int64_t u32_max{std::numeric_limits<uint32_t>::max()};
    UniValue jobs(UniValue::VARR);
    auto add_job = [&](const std::string& id, const UniValue& file_index, const UniValue& piece_index) {
        UniValue job(UniValue::VOBJ);
        job.pushKV("job_id", id);
        job.pushKV("model_id", std::string(96, 'd'));
        job.pushKV("status", "queued");
        job.pushKV("created_ms", 42);
        job.pushKV("file_index", file_index);
        job.pushKV("piece_index", piece_index);
        jobs.push_back(job);
    };
    // Above INT_MAX, getInt<int>() threw while loading, and the loader runs
    // before every helper RPC. Out of uint32 range now reads as absent (0).
    add_job("progress-range-high", UniValue(u32_max + 4), UniValue(u32_max));
    add_job("progress-range-neg", UniValue(int64_t{-1}), UniValue(int64_t{7}));
    UniValue root(UniValue::VOBJ);
    root.pushKV("schema_version", 1);
    root.pushKV("jobs", jobs);
    {
        std::ofstream out(tmp / "retrieve_jobs.json");
        out << root.write() << "\n";
    }
    auto job_of = [&](const std::string& id) {
        UniValue p(UniValue::VARR);
        p.push_back(id);
        const UniValue listed = Dispatch(cat, Rpc("getmodeljob", p));
        BOOST_REQUIRE(listed["jobs"].isArray());
        BOOST_REQUIRE_EQUAL(listed["jobs"].size(), 1);
        return listed["jobs"][0];
    };
    const UniValue high = job_of("progress-range-high");
    BOOST_CHECK_EQUAL(high["file_index"].getInt<int64_t>(), 0);
    BOOST_CHECK_EQUAL(high["piece_index"].getInt<int64_t>(), u32_max);
    const UniValue neg = job_of("progress-range-neg");
    BOOST_CHECK_EQUAL(neg["file_index"].getInt<int64_t>(), 0);
    BOOST_CHECK_EQUAL(neg["piece_index"].getInt<int64_t>(), 7);
}

BOOST_AUTO_TEST_CASE(retrieve_jobs_reload_counters_do_not_throw)
{
    // created_ms, bytes_committed and pieces_committed were read with getInt,
    // which throws on a negative, fractional or too large number. The loader
    // runs when the helper starts and before every helper RPC.
    const fs::path tmp = m_path_root / "first-run-retrieve-counters-range";
    fs::create_directories(tmp);
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    UniValue too_big;
    too_big.setNumStr("18446744073709551616"); // 2^64
    UniValue jobs(UniValue::VARR);
    auto add_job = [&](const std::string& id, const UniValue& created, const UniValue& bytes, const UniValue& pieces) {
        UniValue job(UniValue::VOBJ);
        job.pushKV("job_id", id);
        job.pushKV("model_id", std::string(96, 'e'));
        job.pushKV("status", "queued");
        job.pushKV("created_ms", created);
        job.pushKV("bytes_committed", bytes);
        job.pushKV("pieces_committed", pieces);
        jobs.push_back(job);
    };
    add_job("counters-neg", UniValue(int64_t{42}), UniValue(int64_t{-1}), UniValue(int64_t{5}));
    UniValue frac;
    frac.setNumStr("2.5");
    add_job("counters-frac", frac, UniValue(int64_t{7}), frac);
    add_job("counters-big", UniValue(int64_t{42}), too_big, UniValue(int64_t{3}));
    UniValue root(UniValue::VOBJ);
    root.pushKV("schema_version", 1);
    root.pushKV("jobs", jobs);
    {
        std::ofstream out(tmp / "retrieve_jobs.json");
        out << root.write() << "\n";
    }
    // A job without a usable created_ms keeps the time it was loaded at.
    const int64_t before_load_ms{std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count()};
    auto job_of = [&](const std::string& id) {
        UniValue p(UniValue::VARR);
        p.push_back(id);
        const UniValue listed = Dispatch(cat, Rpc("getmodeljob", p));
        BOOST_REQUIRE(listed["jobs"].isArray());
        BOOST_REQUIRE_EQUAL(listed["jobs"].size(), 1);
        return listed["jobs"][0];
    };
    const UniValue neg = job_of("counters-neg");
    BOOST_CHECK_EQUAL(neg["bytes_committed"].getInt<int64_t>(), 0);
    BOOST_CHECK_EQUAL(neg["pieces_committed"].getInt<int64_t>(), 5);
    BOOST_CHECK_EQUAL(neg["created_ms"].getInt<int64_t>(), 42);
    const UniValue fr = job_of("counters-frac");
    BOOST_CHECK_GE(fr["created_ms"].getInt<int64_t>(), before_load_ms);
    BOOST_CHECK_EQUAL(fr["bytes_committed"].getInt<int64_t>(), 7);
    BOOST_CHECK_EQUAL(fr["pieces_committed"].getInt<int64_t>(), 0);
    const UniValue big = job_of("counters-big");
    BOOST_CHECK_EQUAL(big["bytes_committed"].getInt<int64_t>(), 0);
    BOOST_CHECK_EQUAL(big["pieces_committed"].getInt<int64_t>(), 3);
}

BOOST_AUTO_TEST_CASE(unix_rpc_timeout_is_short_except_long_methods)
{
    BOOST_CHECK_EQUAL(modelnet::UnixRpcReplyTimeoutMs("getmodelnetworkinfo"), 120 * 1000);
    BOOST_CHECK_EQUAL(modelnet::UnixRpcReplyTimeoutMs("getcloudstorageinfo"), 120 * 1000);
    BOOST_CHECK_EQUAL(modelnet::UnixRpcReplyTimeoutMs("importmodel"), 24 * 60 * 60 * 1000);
    BOOST_CHECK_EQUAL(modelnet::UnixRpcReplyTimeoutMs("hostmodel"), 24 * 60 * 60 * 1000);
    BOOST_CHECK_EQUAL(modelnet::UnixRpcReplyTimeoutMs("getmodel"), 24 * 60 * 60 * 1000);
    BOOST_CHECK_EQUAL(modelnet::UnixRpcReplyTimeoutMs("waitformodelevent"), 24 * 60 * 60 * 1000);
    BOOST_CHECK_EQUAL(modelnet::UnixRpcReplyTimeoutMs("scanmodelwatch"), 24 * 60 * 60 * 1000);
    BOOST_CHECK_EQUAL(modelnet::UnixRpcReplyTimeoutMs("loadmodel"), 24 * 60 * 60 * 1000);
    BOOST_CHECK_EQUAL(modelnet::UnixRpcReplyTimeoutMs("unloadmodel"), 24 * 60 * 60 * 1000);
    BOOST_CHECK_EQUAL(modelnet::UnixRpcReplyTimeoutMs("generatemodel"), 24 * 60 * 60 * 1000);
    // removemodel deletes every piece and the checkout of a model, which can
    // take longer than the short reply window on a large model or slow disk.
    BOOST_CHECK_EQUAL(modelnet::UnixRpcReplyTimeoutMs("removemodel"), 24 * 60 * 60 * 1000);
}

BOOST_AUTO_TEST_CASE(unknown_helper_rpc_fails_immediately_method_not_found)
{
    const fs::path tmp = m_path_root / "first-run-unknown-rpc";
    fs::create_directories(tmp);
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    UniValue result;
    std::string code, err;
    const auto t0 = std::chrono::steady_clock::now();
    const bool ok = modelnet::DispatchHelperRpc(cat, Rpc("not_a_helper_rpc"), result, code, err);
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    BOOST_CHECK(!ok);
    BOOST_CHECK_EQUAL(code, "METHOD_NOT_FOUND");
    BOOST_CHECK(err.find("unknown model RPC") != std::string::npos);
    BOOST_CHECK_LT(elapsed_ms, 2000);
    // Error path: callers must not require automatic_spend_atoms.
    if (result.exists("automatic_spend_atoms")) {
        BOOST_CHECK_EQUAL(result["automatic_spend_atoms"].getInt<int>(), 0);
    }
}

BOOST_AUTO_TEST_CASE(helper_stop_method_exists_without_daemon)
{
    const fs::path tmp = m_path_root / "first-run-stop-rpc";
    fs::create_directories(tmp);
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    std::atomic<bool> stop_flag{false};
    UniValue result;
    std::string code, err;
    const auto t0 = std::chrono::steady_clock::now();
    BOOST_REQUIRE(modelnet::DispatchHelperRpc(cat, Rpc("stop"), result, code, err, &stop_flag));
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    BOOST_CHECK_LT(elapsed_ms, 2000);
    BOOST_CHECK(result["stopping"].get_bool());
    BOOST_CHECK(stop_flag.load());
    // Live helper-death log dump is NOT_RUN: spawning btx-modeld is out of
    // scope for this unit (no process, no stderr dump).
}

BOOST_AUTO_TEST_CASE(native_file_stream_headers_omit_body_for_large_files)
{
    modelnet::NativeResponse r;
    r.status = 200;
    r.content_type = "application/octet-stream";
    r.stream_verified_file = true;
    r.stream_file_size = 400ull * 1024ull * 1024ull * 1024ull;
    r.stream_n_pieces = 102400;
    const std::string wire = modelnet::FormatHttpResponse(r);
    BOOST_CHECK(wire.find("Content-Length: 429496729600") != std::string::npos);
    const auto hdr_end = wire.find("\r\n\r\n");
    BOOST_REQUIRE(hdr_end != std::string::npos);
    BOOST_CHECK_EQUAL(wire.size(), hdr_end + 4);
    // SCALE huge: headers only. Writing a 400GiB body is NOT_RUN (disk).
    // Client shortcut fail-closes: advertised length exceeds FULL_FILE_STREAM_MAX_BYTES.
    uint64_t clen = 0;
    std::string err;
    BOOST_CHECK(!modelnet::FullFileStreamAcceptContentLength(wire, clen, err));
    BOOST_CHECK(err.find("too large") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(pq1_request_cap_response_sends_connection_close)
{
    // Granite-sized retrieve: after PQ1_MAX_REQUESTS_PER_CONN (32) the server
    // must advertise close. Dropping TLS without this header is unexpected eof.
    modelnet::NativeResponse r;
    r.status = 200;
    r.body = "ok";
    r.close_after = true;
    const std::string wire = modelnet::FormatHttpResponse(r);
    BOOST_CHECK(wire.find("Connection: close") != std::string::npos);
    BOOST_CHECK(wire.find("Connection: keep-alive") == std::string::npos);

    modelnet::NativeResponse def;
    BOOST_CHECK(!def.close_after);
    const std::string keep = modelnet::FormatHttpResponse(def);
    BOOST_CHECK(keep.find("Connection: keep-alive") != std::string::npos);
    BOOST_CHECK(keep.find("Connection: close") == std::string::npos);
}

BOOST_AUTO_TEST_CASE(full_file_stream_http_body_cap_is_content_length_not_rpc)
{
    using namespace modelnet;
    BOOST_CHECK(IsFullFileStreamGet("GET", std::string(MODEL_HTTP_ROOT) + "files/" + std::string(96, 'a') + "/0"));
    BOOST_CHECK(!IsFullFileStreamGet("POST", std::string(MODEL_HTTP_ROOT) + "hello"));
    BOOST_CHECK(!IsFullFileStreamGet("GET", std::string(MODEL_HTTP_ROOT) + "hello"));
    BOOST_CHECK(!IsFullFileStreamGet("GET", std::string(MODEL_HTTP_ROOT) + "transfers/x/pieces/0"));
    BOOST_CHECK_EQUAL(FULL_FILE_STREAM_MAX_BYTES, 64ull << 20);
    BOOST_CHECK_EQUAL(FULL_FILE_STREAM_HTTP_READ_CAP,
                      FULL_FILE_STREAM_HTTP_HEADER_SLACK + static_cast<size_t>(FULL_FILE_STREAM_MAX_BYTES));
    BOOST_CHECK_GT(FULL_FILE_STREAM_HTTP_READ_CAP, static_cast<size_t>(256 * 1024 + 8192));

    auto hdr = [](const std::string& cl) {
        return "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: " + cl +
               "\r\nX-BTX-Capability: " + std::string(FULL_FILE_STREAM_V1) + "\r\n\r\n";
    };

    size_t cap = 0;
    std::string err;
    BOOST_REQUIRE(FullFileStreamHttpBodyCap(true, 256ull * 1024ull + 1ull, cap, err));
    BOOST_CHECK_EQUAL(cap, FULL_FILE_STREAM_HTTP_HEADER_SLACK + 256u * 1024u + 1u);
    BOOST_REQUIRE(FullFileStreamHttpBodyCap(true, FULL_FILE_STREAM_MAX_BYTES, cap, err));
    BOOST_CHECK_EQUAL(cap, FULL_FILE_STREAM_HTTP_READ_CAP);
    BOOST_CHECK(!FullFileStreamHttpBodyCap(true, FULL_FILE_STREAM_MAX_BYTES + 1, cap, err));
    BOOST_CHECK(err.find("too large") != std::string::npos);
    BOOST_CHECK(!FullFileStreamHttpBodyCap(false, 0, cap, err));
    BOOST_CHECK(err.find("Content-Length") != std::string::npos);

    uint64_t clen = 0;
    BOOST_REQUIRE(FullFileStreamAcceptContentLength(hdr("262145"), clen, err));
    BOOST_CHECK_EQUAL(clen, 262145ull);
    BOOST_REQUIRE(FullFileStreamAcceptContentLength(hdr("67108864"), clen, err));
    BOOST_CHECK_EQUAL(clen, 64ull << 20);
    BOOST_REQUIRE(FullFileStreamAcceptContentLength(hdr("0"), clen, err));
    BOOST_CHECK_EQUAL(clen, 0ull);
    BOOST_CHECK(!FullFileStreamAcceptContentLength(hdr("67108865"), clen, err));
    BOOST_CHECK(err.find("too large") != std::string::npos);
    BOOST_CHECK(!FullFileStreamAcceptContentLength(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-BTX-Capability: " +
            std::string(FULL_FILE_STREAM_V1) + "\r\n\r\n",
        clen, err));
    BOOST_CHECK(err.find("missing Content-Length") != std::string::npos);
    BOOST_CHECK(!FullFileStreamAcceptContentLength("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n", clen, err));
    BOOST_CHECK_EQUAL(err, "truncated http");
}

BOOST_AUTO_TEST_CASE(setcloudstorage_rejects_link_local_flag_and_secret_shaped_ref)
{
    const fs::path tmp = m_path_root / "first-run-cloud-ref";
    fs::create_directories(tmp);
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    UniValue cfg(UniValue::VOBJ);
    cfg.pushKV("endpoint", "https://acct.r2.cloudflarestorage.com");
    cfg.pushKV("bucket", "btx-models");
    cfg.pushKV("credential_ref", "AKIAFAKESECRETVALUE0000");
    cfg.pushKV("use_fake", true);
    cfg.pushKV("idempotency_key", "first-run-cloud-secret-ref");
    UniValue p(UniValue::VARR);
    p.push_back(cfg);
    UniValue req(UniValue::VOBJ);
    req.pushKV("method", "setcloudstorage");
    req.pushKV("params", p);
    UniValue result;
    std::string code, err;
    BOOST_CHECK(!modelnet::DispatchHelperRpc(cat, req, result, code, err));
    BOOST_CHECK(err.find("credential_ref") != std::string::npos);

    UniValue cfg2(UniValue::VOBJ);
    cfg2.pushKV("endpoint", "https://acct.r2.cloudflarestorage.com");
    cfg2.pushKV("bucket", "btx-models");
    cfg2.pushKV("credential_ref", "env:BTX_CLOUD_CREDENTIAL");
    cfg2.pushKV("use_fake", true);
    cfg2.pushKV("allow_link_local", true);
    cfg2.pushKV("idempotency_key", "first-run-cloud-link-local");
    UniValue p2(UniValue::VARR);
    p2.push_back(cfg2);
    req.pushKV("params", p2);
    BOOST_CHECK(!modelnet::DispatchHelperRpc(cat, req, result, code, err));
    BOOST_CHECK(err.find("allow_link_local") != std::string::npos);

    UniValue badm(UniValue::VOBJ);
    badm.pushKV("method", 1);
    BOOST_CHECK(!modelnet::DispatchHelperRpc(cat, badm, result, code, err));
    BOOST_CHECK(code == "METHOD_NOT_FOUND" || code == "INTERNAL");
}

BOOST_AUTO_TEST_CASE(btxd_unknown_method_fails_immediately_without_helper)
{
    // btxd CRPCTable lookup only. Does not CallUnixRpc / spawn btx-modeld.
    // A registered proxy (getcloudstorageinfo) is present; an unknown name
    // is RPC_METHOD_NOT_FOUND immediately. Live helper-death dump is NOT_RUN.
    CRPCTable table;
    RegisterModelNetRPCCommands(table);
    bool saw_proxy = false;
    for (const auto& name : table.listCommands()) {
        if (name == "getcloudstorageinfo") saw_proxy = true;
        BOOST_CHECK(name != "not_a_helper_rpc");
    }
    BOOST_CHECK(saw_proxy);

    JSONRPCRequest req;
    req.strMethod = "not_a_helper_rpc";
    req.params = UniValue(UniValue::VARR);
    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    const auto t0 = std::chrono::steady_clock::now();
    bool threw = false;
    try {
        (void)table.execute(req);
    } catch (const UniValue& e) {
        threw = true;
        BOOST_CHECK_EQUAL(e["code"].getInt<int>(), RPC_METHOD_NOT_FOUND);
        BOOST_CHECK_EQUAL(e["message"].get_str(), "Method not found");
    }
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    BOOST_CHECK(threw);
    BOOST_CHECK_LT(elapsed_ms, 2000);
}

BOOST_AUTO_TEST_CASE(btxd_registers_removemodel_proxy)
{
    // #232: the helper answers removemodel, so btxd must proxy it as it does
    // unhostmodel; without the table row btx-cli gets "Method not found".
    CRPCTable table;
    RegisterModelNetRPCCommands(table);
    const auto names = table.listCommands();
    BOOST_CHECK(std::find(names.begin(), names.end(), "unhostmodel") != names.end());
    BOOST_CHECK(std::find(names.begin(), names.end(), "removemodel") != names.end());
}

BOOST_AUTO_TEST_CASE(setmodelprofile_live_host_auto_does_not_advertise_empty)
{
    // A3/A5: setmodelprofile saves follow/preserve/upload/host-auto; the helper
    // loop applies them on its next iteration (runtime_apply QUEUED), no
    // helper restart. NODE_MODEL_HOST still follows AutoHostShouldAdvertise:
    // empty/unverified catalogs must not advertise.
    const fs::path tmp = m_path_root / "first-run-profile-live";
    fs::create_directories(tmp);
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    UniValue p(UniValue::VARR);
    p.push_back("personal");
    const UniValue set = Dispatch(cat, Rpc("setmodelprofile", p));
    BOOST_CHECK(set["applied"].get_bool());
    BOOST_CHECK_EQUAL(set["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_CHECK_EQUAL(set["note"].get_str(),
                      "saved; helper loop applies storage and role policy on its next iteration; "
                      "no execution or payment grant");
    const UniValue got = Dispatch(cat, Rpc("getmodelprofile"));
    BOOST_CHECK_EQUAL(got["profile"].get_str(), "personal");
    const UniValue net = Dispatch(cat, Rpc("getmodelnetworkinfo"));
    BOOST_CHECK(!net["advertised_host"].get_bool());
    BOOST_CHECK(!modelnet::NodeModelHostAdvertisedWanted());
}

BOOST_AUTO_TEST_CASE(crypto_pq1_reports_no_secrets)
{
    const fs::path tmp = m_path_root / "first-run-crypto";
    fs::create_directories(tmp);
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    const UniValue crypto = Dispatch(cat, Rpc("getmodelcryptoinfo"));
    BOOST_CHECK_EQUAL(crypto["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_REQUIRE(crypto.exists("pq1_ready"));
    BOOST_CHECK(crypto["pq1_ready"].isBool());
    BOOST_CHECK_EQUAL(crypto["transport"].get_str(), "pq1");
    BOOST_CHECK_EQUAL(crypto["group"].get_str(), "MLKEM768");
    BOOST_CHECK_EQUAL(crypto["sigalg"].get_str(), "mldsa44");
    BOOST_CHECK(!crypto.exists("sk_hex"));
    BOOST_CHECK(!crypto.exists("secret"));
    BOOST_CHECK(!crypto.exists("secret32_hex"));
    BOOST_CHECK(!crypto.exists("private_key"));
    BOOST_CHECK(!crypto.exists("wallet_seed"));
    BOOST_CHECK(!crypto.exists("tls_private_key"));
    BOOST_CHECK(!crypto.exists("aws_secret_access_key"));
    BOOST_CHECK(!crypto.exists("secret_access_key"));
    if (crypto.exists("cloud_storage") && crypto["cloud_storage"].isObject()) {
        BOOST_CHECK(!crypto["cloud_storage"]["secrets_in_response"].get_bool());
        BOOST_CHECK(!crypto["cloud_storage"].exists("sk_hex"));
        BOOST_CHECK(!crypto["cloud_storage"].exists("secret"));
        BOOST_CHECK(!crypto["cloud_storage"].exists("aws_secret_access_key"));
    }
}

BOOST_AUTO_TEST_CASE(seed_pin_unseed_unpin_after_host)
{
    const fs::path tmp = m_path_root / "first-run-seed-pin";
    fs::create_directories(tmp / "qwen-seed-pin");
    const auto st = MinimalSafeTensors();
    {
        std::ofstream out(tmp / "qwen-seed-pin" / "model.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
        std::ofstream card(tmp / "qwen-seed-pin" / "README.md");
        card << "seed-pin unique sidecar for catalog isolation\n";
    }
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    UniValue hostp(UniValue::VARR);
    hostp.push_back(fs::PathToString(tmp / "qwen-seed-pin"));
    const UniValue hosted = Dispatch(cat, Rpc("hostmodel", hostp));
    BOOST_REQUIRE(hosted.exists("uri"));
    const std::string uri = hosted["uri"].get_str();

    UniValue idp(UniValue::VARR);
    idp.push_back(uri);
    const UniValue unpinned = Dispatch(cat, Rpc("unpinmodel", idp));
    BOOST_CHECK(!unpinned["pinned"].get_bool());
    BOOST_CHECK_EQUAL(unpinned["automatic_spend_atoms"].getInt<int>(), 0);
    const UniValue pinned = Dispatch(cat, Rpc("pinmodel", idp));
    BOOST_CHECK(pinned["pinned"].get_bool());
    BOOST_CHECK_EQUAL(pinned["automatic_spend_atoms"].getInt<int>(), 0);

    const UniValue unseeded = Dispatch(cat, Rpc("unseedmodel", idp));
    BOOST_CHECK(!unseeded["seeded"].get_bool());
    BOOST_CHECK_EQUAL(unseeded["automatic_spend_atoms"].getInt<int>(), 0);
    const UniValue seeded = Dispatch(cat, Rpc("seedmodel", idp));
    BOOST_CHECK(seeded["seeded"].get_bool());
    BOOST_CHECK_EQUAL(seeded["automatic_spend_atoms"].getInt<int>(), 0);
}

BOOST_AUTO_TEST_CASE(finite_mandate_rejects_all_recipients_watch_does_not_spend)
{
    const fs::path tmp = m_path_root / "first-run-mandate-watch";
    fs::create_directories(tmp);
    modelnet::ModelCatalog cat{tmp, 8 << 20};

    UniValue bad(UniValue::VOBJ);
    bad.pushKV("total_atoms", "100");
    bad.pushKV("per_action_atoms", "40");
    bad.pushKV("owner_approval_ref", "user-1");
    bad.pushKV("all_recipients", true);
    UniValue badp(UniValue::VARR);
    badp.push_back(bad);
    UniValue result;
    std::string code, err;
    BOOST_CHECK(!modelnet::DispatchHelperRpc(cat, Rpc("createagentmandate", badp), result, code, err));
    BOOST_CHECK(err.find("unbounded") != std::string::npos);

    UniValue wrap(UniValue::VOBJ);
    UniValue inner(UniValue::VOBJ);
    inner.pushKV("total_atoms", "100");
    inner.pushKV("per_action_atoms", "40");
    inner.pushKV("owner_approval_ref", "user-1");
    wrap.pushKV("mandate", inner);
    wrap.pushKV("owner_approval_ref", "user-1");
    wrap.pushKV("all_recipients", true);
    UniValue wrapp(UniValue::VARR);
    wrapp.push_back(wrap);
    BOOST_CHECK(!modelnet::DispatchHelperRpc(cat, Rpc("createagentmandate", wrapp), result, code, err));
    BOOST_CHECK(err.find("unbounded") != std::string::npos);

    UniValue m(UniValue::VOBJ);
    m.pushKV("total_atoms", "100");
    m.pushKV("per_action_atoms", "40");
    m.pushKV("owner_approval_ref", "user-1");
    m.pushKV("all_recipients", false);
    UniValue mp(UniValue::VARR);
    mp.push_back(m);
    const UniValue created = Dispatch(cat, Rpc("createagentmandate", mp));
    BOOST_REQUIRE(created.exists("mandate_id"));
    BOOST_CHECK(!created.exists("all_recipients") || !created["all_recipients"].get_bool());
    BOOST_CHECK(!created.exists("wallet_signed") || !created["wallet_signed"].get_bool());
    BOOST_CHECK(!created.exists("wallet") || !created["wallet"].get_bool());
    if (created.exists("automatic_spend_atoms")) {
        BOOST_CHECK_EQUAL(created["automatic_spend_atoms"].getInt<int>(), 0);
    }

    UniValue wo(UniValue::VOBJ);
    wo.pushKV("bounty_id", "first-run-watch-bounty");
    UniValue wp(UniValue::VARR);
    wp.push_back(wo);
    const UniValue watched = Dispatch(cat, Rpc("watchbounty", wp));
    BOOST_REQUIRE(watched.exists("watch_id"));
    BOOST_CHECK(!watched["downloads"].get_bool());
    BOOST_CHECK(!watched["evaluates"].get_bool());
    BOOST_CHECK(!watched["spends"].get_bool());
    BOOST_CHECK(!watched.exists("wallet_signed") || !watched["wallet_signed"].get_bool());
    if (watched.exists("automatic_spend_atoms")) {
        BOOST_CHECK_EQUAL(watched["automatic_spend_atoms"].getInt<int>(), 0);
    }
}

BOOST_AUTO_TEST_CASE(remaining_alias_job_storage_ops)
{
    // exportmodellink is already fully covered by show_export_open_unhost_empty_search.
    const fs::path tmp = m_path_root / "first-run-remain";
    fs::create_directories(tmp / "qwen-remain");
    const auto st = MinimalSafeTensors();
    {
        std::ofstream out(tmp / "qwen-remain" / "model.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
        std::ofstream card(tmp / "qwen-remain" / "README.md");
        card << "remaining-alias unique sidecar for catalog isolation\n";
    }
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    UniValue hostp(UniValue::VARR);
    hostp.push_back(fs::PathToString(tmp / "qwen-remain"));
    const UniValue hosted = Dispatch(cat, Rpc("hostmodel", hostp));
    BOOST_REQUIRE(hosted.exists("uri"));
    const std::string uri = hosted["uri"].get_str();

    UniValue aliasp(UniValue::VARR);
    aliasp.push_back(uri);
    aliasp.push_back("qwen-remain");
    const UniValue aliased = Dispatch(cat, Rpc("setmodelalias", aliasp));
    BOOST_CHECK_EQUAL(aliased["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_CHECK(!aliased.exists("wallet_signed") || !aliased["wallet_signed"].get_bool());

    UniValue rmp(UniValue::VARR);
    rmp.push_back(uri);
    rmp.push_back("qwen-remain");
    const UniValue removed = Dispatch(cat, Rpc("removemodelalias", rmp));
    BOOST_CHECK_EQUAL(removed["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_CHECK(!removed.exists("wallet_signed") || !removed["wallet_signed"].get_bool());

    const UniValue jobs = Dispatch(cat, Rpc("getmodeljob"));
    BOOST_REQUIRE(jobs["jobs"].isArray());
    BOOST_CHECK_EQUAL(jobs["automatic_spend_atoms"].getInt<int>(), 0);

    UniValue cancelp(UniValue::VARR);
    cancelp.push_back("no-such-remain-job");
    const UniValue cancelled = Dispatch(cat, Rpc("cancelmodeljob", cancelp));
    BOOST_CHECK(!cancelled["cancelled"].get_bool());
    BOOST_CHECK_EQUAL(cancelled["job_id"].get_str(), "no-such-remain-job");
    BOOST_CHECK_EQUAL(cancelled["automatic_spend_atoms"].getInt<int>(), 0);

    const UniValue policy = Dispatch(cat, Rpc("setmodelstoragepolicy"));
    BOOST_CHECK(!policy["bulk_io"].get_bool());
    BOOST_CHECK_EQUAL(policy["automatic_spend_atoms"].getInt<int>(), 0);
    if (policy.exists("note")) {
        BOOST_CHECK(policy["note"].get_str().find("credentials") != std::string::npos);
        BOOST_CHECK(policy["note"].get_str().find("unlimited I/O") != std::string::npos);
    }
}

BOOST_AUTO_TEST_CASE(remaining_init_identity_no_wallet)
{
    const fs::path tmp = m_path_root / "first-run-init";
    fs::create_directories(tmp);
    modelnet::ModelCatalog cat{tmp, 8 << 20};

    UniValue setup = Dispatch(cat, Rpc("checkmodelsetup"));
    BOOST_CHECK_EQUAL(setup["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_CHECK(!setup.exists("secret"));
    BOOST_CHECK(!setup.exists("wallet_seed"));

    UniValue createp(UniValue::VARR);
    createp.push_back("first-run-init");
    const UniValue created = Dispatch(cat, Rpc("createmodelidentity", createp));
    if (!setup.exists("identity_ready") || !setup["identity_ready"].get_bool()) {
        setup = Dispatch(cat, Rpc("checkmodelsetup"));
    }

    BOOST_CHECK(setup["identity_ready"].get_bool());
    BOOST_CHECK(!setup["identity_wallet_key"].get_bool());
    BOOST_CHECK(!setup.exists("wallet_key") || !setup["wallet_key"].get_bool());
    BOOST_CHECK_EQUAL(setup["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_CHECK(!setup.exists("secret"));
    BOOST_CHECK(!setup.exists("wallet_seed"));

    BOOST_CHECK(!created["wallet_backed"].get_bool());
    BOOST_CHECK(!created["contains_wallet_material"].get_bool());
    BOOST_CHECK(!created.exists("wallet_key") || !created["wallet_key"].get_bool());
    if (created.exists("automatic_spend_atoms")) {
        BOOST_CHECK_EQUAL(created["automatic_spend_atoms"].getInt<int>(), 0);
    }
    BOOST_CHECK(!created.exists("secret"));
    BOOST_CHECK(!created.exists("wallet_seed"));
    BOOST_CHECK(created["note"].get_str().find("never a wallet key") != std::string::npos);

    UniValue listed;
    std::string code, err;
    if (modelnet::DispatchHelperRpc(cat, Rpc("listmodelidentities"), listed, code, err)) {
        BOOST_REQUIRE(listed["identities"].isArray());
        if (listed.exists("automatic_spend_atoms")) {
            BOOST_CHECK_EQUAL(listed["automatic_spend_atoms"].getInt<int>(), 0);
        }
        BOOST_CHECK(!listed.exists("secret"));
        BOOST_CHECK(!listed.exists("wallet_seed"));
        for (const auto& id : listed["identities"].getValues()) {
            BOOST_CHECK(!id.exists("secret"));
            BOOST_CHECK(!id.exists("wallet_seed"));
            BOOST_CHECK(!id.exists("wallet_key") || !id["wallet_key"].get_bool());
            if (id.exists("automatic_spend_atoms")) {
                BOOST_CHECK_EQUAL(id["automatic_spend_atoms"].getInt<int>(), 0);
            }
        }
    } else {
        BOOST_CHECK_EQUAL(code, "METHOD_NOT_FOUND");
    }
}

BOOST_AUTO_TEST_CASE(remaining_identity_policy_circle_release_ops)
{
    const fs::path tmp = m_path_root / "first-run-circle-rel";
    fs::create_directories(tmp / "qwen-circle");
    const auto st = MinimalSafeTensors();
    {
        std::ofstream out(tmp / "qwen-circle" / "model.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
        std::ofstream card(tmp / "qwen-circle" / "README.md");
        card << "remaining-circle unique sidecar for catalog isolation\n";
    }
    modelnet::ModelCatalog cat{tmp, 8 << 20};
    UniValue hostp(UniValue::VARR);
    hostp.push_back(fs::PathToString(tmp / "qwen-circle"));
    const UniValue hosted = Dispatch(cat, Rpc("hostmodel", hostp));
    BOOST_REQUIRE(hosted.exists("uri"));
    BOOST_REQUIRE(hosted.exists("model_id"));
    const std::string uri = hosted["uri"].get_str();
    const std::string model_hex = hosted["model_id"].get_str();

    UniValue patch(UniValue::VOBJ);
    patch.pushKV("seed", "off");
    patch.pushKV("preserve_rare", true);
    UniValue setp(UniValue::VARR);
    setp.push_back(patch);
    const UniValue setpol = Dispatch(cat, Rpc("setmodelpolicy", setp));
    BOOST_CHECK_EQUAL(setpol["seed"].get_str(), "off");
    BOOST_CHECK(setpol["preserve_rare"].get_bool());
    BOOST_CHECK_EQUAL(setpol["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_CHECK(!setpol.exists("wallet_signed") || !setpol["wallet_signed"].get_bool());
    const UniValue gotpol = Dispatch(cat, Rpc("getmodelpolicy"));
    BOOST_CHECK_EQUAL(gotpol["seed"].get_str(), "off");
    BOOST_CHECK(gotpol["preserve_rare"].get_bool());
    BOOST_CHECK_EQUAL(gotpol["automatic_spend_atoms"].getInt<int>(), 0);
    BOOST_CHECK(!gotpol.exists("wallet_signed") || !gotpol["wallet_signed"].get_bool());

    const UniValue ids = Dispatch(cat, Rpc("listmodelidentities"));
    BOOST_REQUIRE(ids["identities"].isArray());
    BOOST_CHECK(!ids.exists("secret"));
    BOOST_CHECK(!ids.exists("wallet_seed"));
    if (ids.exists("automatic_spend_atoms")) {
        BOOST_CHECK_EQUAL(ids["automatic_spend_atoms"].getInt<int>(), 0);
    }
    for (const auto& id : ids["identities"].getValues()) {
        BOOST_CHECK(!id.exists("secret"));
        BOOST_CHECK(!id.exists("wallet_seed"));
        BOOST_CHECK(!id.exists("wallet_key") || !id["wallet_key"].get_bool());
        if (id.exists("automatic_spend_atoms")) {
            BOOST_CHECK_EQUAL(id["automatic_spend_atoms"].getInt<int>(), 0);
        }
    }

    UniValue jp(UniValue::VARR);
    jp.push_back(model_hex);
    const UniValue joined = Dispatch(cat, Rpc("joinmodelcircle", jp));
    BOOST_CHECK_EQUAL(joined["on_chain_membership"].get_bool(), false);
    if (joined.exists("automatic_spend_atoms")) {
        BOOST_CHECK_EQUAL(joined["automatic_spend_atoms"].getInt<int>(), 0);
    }
    BOOST_CHECK(!joined.exists("wallet_signed") || !joined["wallet_signed"].get_bool());

    UniValue leave;
    std::string code, err;
    if (modelnet::DispatchHelperRpc(cat, Rpc("leavemodelcircle", jp), leave, code, err)) {
        BOOST_CHECK_EQUAL(leave["on_chain_membership"].get_bool(), false);
        if (leave.exists("automatic_spend_atoms")) {
            BOOST_CHECK_EQUAL(leave["automatic_spend_atoms"].getInt<int>(), 0);
        }
        BOOST_CHECK(!leave.exists("wallet_signed") || !leave["wallet_signed"].get_bool());
    } else {
        BOOST_CHECK(code != "crash");
        if (leave.exists("automatic_spend_atoms")) {
            BOOST_CHECK_EQUAL(leave["automatic_spend_atoms"].getInt<int>(), 0);
        }
    }

    const UniValue recip = Dispatch(cat, Rpc("getmodelreciprocity"));
    if (recip.exists("automatic_spend_atoms")) {
        BOOST_CHECK_EQUAL(recip["automatic_spend_atoms"].getInt<int>(), 0);
    }
    BOOST_CHECK(!recip.exists("wallet_signed") || !recip["wallet_signed"].get_bool());

    UniValue colp(UniValue::VARR);
    colp.push_back(model_hex);
    UniValue sub;
    code.clear();
    err.clear();
    if (modelnet::DispatchHelperRpc(cat, Rpc("subscribemodelcollection", colp), sub, code, err)) {
        if (sub.exists("automatic_spend_atoms")) {
            BOOST_CHECK_EQUAL(sub["automatic_spend_atoms"].getInt<int>(), 0);
        }
        BOOST_CHECK(!sub.exists("wallet_signed") || !sub["wallet_signed"].get_bool());
        UniValue unsub;
        std::string ucode, uerr;
        if (modelnet::DispatchHelperRpc(cat, Rpc("unsubscribemodelcollection", colp), unsub, ucode, uerr)) {
            if (unsub.exists("automatic_spend_atoms")) {
                BOOST_CHECK_EQUAL(unsub["automatic_spend_atoms"].getInt<int>(), 0);
            }
            BOOST_CHECK(!unsub.exists("wallet_signed") || !unsub["wallet_signed"].get_bool());
        } else {
            BOOST_CHECK(ucode != "crash");
            if (unsub.exists("automatic_spend_atoms")) {
                BOOST_CHECK_EQUAL(unsub["automatic_spend_atoms"].getInt<int>(), 0);
            }
        }
    } else {
        BOOST_CHECK(code != "crash");
        if (sub.exists("automatic_spend_atoms")) {
            BOOST_CHECK_EQUAL(sub["automatic_spend_atoms"].getInt<int>(), 0);
        }
    }

    UniValue cp(UniValue::VARR);
    cp.push_back(uri);
    cp.push_back(std::string(64, 'a'));
    cp.push_back(100000);
    UniValue created_rel;
    code.clear();
    err.clear();
    if (modelnet::DispatchHelperRpc(cat, Rpc("createmodelrelease", cp), created_rel, code, err)) {
        BOOST_CHECK(!created_rel.exists("wallet_signed") || !created_rel["wallet_signed"].get_bool());
        BOOST_CHECK(!created_rel.exists("wallet") || !created_rel["wallet"].get_bool());
        if (created_rel.exists("automatic_spend_atoms")) {
            BOOST_CHECK_EQUAL(created_rel["automatic_spend_atoms"].getInt<int>(), 0);
        }
        UniValue gp(UniValue::VARR);
        if (created_rel.exists("release_id") && created_rel["release_id"].isStr()) {
            gp.push_back(created_rel["release_id"].get_str());
        }
        UniValue gotrel;
        std::string gcode, gerr;
        if (modelnet::DispatchHelperRpc(cat, Rpc("getmodelrelease", gp), gotrel, gcode, gerr)) {
            BOOST_CHECK_EQUAL(gotrel["automatic_spend_atoms"].getInt<int>(), 0);
            BOOST_CHECK(!gotrel.exists("wallet_signed") || !gotrel["wallet_signed"].get_bool());
        } else {
            BOOST_CHECK(gcode != "METHOD_NOT_FOUND");
            if (gotrel.exists("automatic_spend_atoms")) {
                BOOST_CHECK_EQUAL(gotrel["automatic_spend_atoms"].getInt<int>(), 0);
            }
        }
    } else {
        BOOST_CHECK(code != "METHOD_NOT_FOUND");
        if (created_rel.exists("automatic_spend_atoms")) {
            BOOST_CHECK_EQUAL(created_rel["automatic_spend_atoms"].getInt<int>(), 0);
        }
        UniValue listed_rel;
        std::string gcode, gerr;
        if (modelnet::DispatchHelperRpc(cat, Rpc("getmodelrelease"), listed_rel, gcode, gerr)) {
            if (listed_rel.exists("automatic_spend_atoms")) {
                BOOST_CHECK_EQUAL(listed_rel["automatic_spend_atoms"].getInt<int>(), 0);
            }
            BOOST_CHECK(!listed_rel.exists("wallet_signed") || !listed_rel["wallet_signed"].get_bool());
        } else {
            BOOST_CHECK(gcode != "METHOD_NOT_FOUND");
            if (listed_rel.exists("automatic_spend_atoms")) {
                BOOST_CHECK_EQUAL(listed_rel["automatic_spend_atoms"].getInt<int>(), 0);
            }
        }
    }
}

// The search cut its matches to one page before it knew who provides a model or
// what the local copy is: from the 51st known model on, the only one with a
// provider was left out of gettrendingmodels, and out of a search for it.
BOOST_AUTO_TEST_CASE(search_page_is_cut_after_providers_and_local_state_are_known)
{
    using namespace modelnet;
    const fs::path root = m_path_root / "rank-before-cut";
    fs::create_directories(root / "m");
    {
        const auto st = MinimalSafeTensors();
        std::ofstream out(root / "m" / "ranked.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
    }
    ModelCatalog cat{root, 8 << 20};
    UniValue hp(UniValue::VARR);
    hp.push_back(fs::PathToString(root / "m"));
    const std::string hosted = Dispatch(cat, Rpc("hostmodel", hp))["model_id"].get_str();

    // 120 models nobody provides, all before the hosted one in model id order.
    std::vector<unsigned char> pk, sk;
    std::string err;
    const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::system_clock::now().time_since_epoch()).count();
    UniValue recs(UniValue::VARR);
    for (int i = 0; i < 120; ++i) {
        // One key may add 64 records.
        if (i % 60 == 0) BOOST_REQUIRE(GenerateMlDsa44(pk, sk, err));
        ModelSearchRecord r;
        r.model_id.data[2] = static_cast<unsigned char>(i + 1);
        r.artifact_id.data[0] = 1;
        r.canonical_name = r.display_name = "unprovided" + std::to_string(i);
        r.expires_at = now_ms + 3'600'000;
        r.pubkey = pk;
        BOOST_REQUIRE_MESSAGE(SignSearchRecord(r, Span<const unsigned char>{sk.data(), sk.size()}, err), err);
        recs.push_back(SearchRecordToJson(r));
    }
    UniValue body(UniValue::VOBJ);
    body.pushKV("records", recs);
    const auto call = [&](const char* method, const UniValue& arg) {
        UniValue params(UniValue::VARR);
        params.push_back(arg);
        return Dispatch(cat, Rpc(method, params));
    };
    BOOST_REQUIRE_EQUAL(call("importmodelindex", body)["imported"].getInt<int>(), 120);

    const auto lists_hosted = [&](const char* method, const std::string& query) {
        UniValue q;
        BOOST_REQUIRE(q.read(query));
        const UniValue reply = call(method, q);
        for (const auto& card : reply["results"].getValues()) {
            if (card["model_id"].get_str() == hosted) return true;
        }
        return false;
    };
    BOOST_CHECK(lists_hosted("gettrendingmodels", "{}"));
    BOOST_CHECK(lists_hosted("browsemodels", "{}"));
    BOOST_CHECK(lists_hosted("getmodeldirectory", R"({"sort":"PROVIDERS"})"));
    BOOST_CHECK(lists_hosted("searchmodels", R"({"scope":"LOCAL","sort":"PROVIDERS"})"));
    BOOST_CHECK(lists_hosted("searchmodels", R"({"scope":"LOCAL","filters":{"seeded":true}})"));
    BOOST_CHECK(lists_hosted("searchmodels", R"({"scope":"LOCAL","filters":{"min_provider_count":1}})"));

    // Publishers are counted over all their models: 60 records for each of the two keys.
    UniValue all(UniValue::VOBJ);
    all.pushKV("limit", 100);
    int publishers{0};
    for (int i = 0; i < 2; ++i) {
        const std::string id = recs[i * 60]["publisher_identity"].get_str();
        const UniValue reply = call("searchpublishers", all);
        for (const auto& p : reply["publishers"].getValues()) {
            if (p["id"].get_str() != id) continue;
            BOOST_CHECK_EQUAL(p["model_count_observed"].getInt<int>(), 60);
            ++publishers;
        }
    }
    BOOST_CHECK_EQUAL(publishers, 2);

    // Pages stay disjoint and keep their size.
    std::set<std::string> seen;
    for (const int offset : {0, 40, 80}) {
        UniValue q(UniValue::VOBJ);
        q.pushKV("scope", "LOCAL");
        q.pushKV("sort", "PROVIDERS");
        q.pushKV("limit", 40);
        q.pushKV("offset", offset);
        const UniValue reply = call("searchmodels", q);
        BOOST_CHECK_EQUAL(reply["results"].size(), 40U);
        for (const auto& card : reply["results"].getValues()) BOOST_CHECK(seen.insert(card["model_id"].get_str()).second);
    }
}

// importmodelindex, like the alias and tombstone RPCs, saves search-index.json.
// When it was the first RPC to touch the index after a helper start, it saved
// the index in memory, which had not read this directory's file, over it.
BOOST_AUTO_TEST_CASE(import_into_a_fresh_helper_keeps_the_saved_policy)
{
    const fs::path root_src = m_path_root / "import-policy-src";
    fs::create_directories(root_src / "m");
    {
        const auto st = MinimalSafeTensors();
        std::ofstream out(root_src / "m" / "toy.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
    }
    modelnet::ModelCatalog cat_src{root_src, 8 << 20};
    UniValue hp(UniValue::VARR);
    hp.push_back(fs::PathToString(root_src / "m"));
    Dispatch(cat_src, Rpc("hostmodel", hp));
    const UniValue exported = Dispatch(cat_src, Rpc("exportmodelindex"));
    BOOST_REQUIRE_GE(exported["records"].size(), 1U);

    const fs::path root_dst = m_path_root / "import-policy-dst";
    modelnet::ModelCatalog cat_dst{root_dst, 8 << 20};
    const fs::path index = cat_dst.Store().Root().parent_path() / "search-index.json";
    fs::create_directories(index.parent_path());
    const std::string muted(96, 'd');
    std::string err;
    {
        modelnet::SearchIndex saved;
        saved.MutePublisher(muted, true);
        BOOST_REQUIRE_MESSAGE(saved.Save(index, err), err);
    }

    UniValue body(UniValue::VOBJ);
    body.pushKV("records", exported["records"]);
    UniValue ip(UniValue::VARR);
    ip.push_back(body);
    const UniValue imported = Dispatch(cat_dst, Rpc("importmodelindex", ip));
    BOOST_REQUIRE_GE(imported["imported"].getInt<int>(), 1);

    modelnet::SearchIndex reread;
    BOOST_REQUIRE(reread.Load(index, 1, err));
    BOOST_CHECK_MESSAGE(reread.Muted(muted), "importmodelindex replaced the saved policy");
    BOOST_CHECK_GE(reread.Size(), 1U);

    // With a file that cannot be read the import is refused, not answered as
    // done while it lives in memory only.
    const fs::path root_cut = m_path_root / "import-policy-cut";
    modelnet::ModelCatalog cat_cut{root_cut, 8 << 20};
    const fs::path cut_index = cat_cut.Store().Root().parent_path() / "search-index.json";
    fs::create_directories(cut_index.parent_path());
    const std::string cut{"{\"records\": ["};
    {
        std::ofstream out(cut_index, std::ios::binary | std::ios::trunc);
        out << cut;
    }
    UniValue result;
    std::string code;
    BOOST_CHECK(!modelnet::DispatchHelperRpc(cat_cut, Rpc("importmodelindex", ip), result, code, err));
    BOOST_CHECK_EQUAL(code, "INTERNAL");
    BOOST_CHECK(err.find("cannot be read") != std::string::npos);
    std::ifstream in(cut_index, std::ios::binary);
    const std::string left((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    BOOST_CHECK(left == cut);
}

// exportmodelindex answered every call with the first 100 records and an empty
// next_cursor: an indexer never got the rest, and could not see that it was missing.
BOOST_AUTO_TEST_CASE(index_export_pages_through_every_record)
{
    using namespace modelnet;
    ModelCatalog cat{m_path_root / "export-pages", 8 << 20};
    const int64_t now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::system_clock::now().time_since_epoch()).count();
    std::string err;
    UniValue recs(UniValue::VARR);
    std::vector<unsigned char> pk, sk;
    for (int i = 0; i < 230; ++i) {
        // One key may add 64 records.
        if (i % 60 == 0) BOOST_REQUIRE(GenerateMlDsa44(pk, sk, err));
        ModelSearchRecord r;
        r.model_id.data[0] = static_cast<unsigned char>(i);
        r.model_id.data[1] = 0xe7;
        r.artifact_id.data[0] = 1;
        r.canonical_name = r.display_name = "page" + std::to_string(i);
        r.updated_at = 1000 + i;
        r.expires_at = now_ms + 3'600'000;
        r.pubkey = pk;
        BOOST_REQUIRE_MESSAGE(SignSearchRecord(r, Span<const unsigned char>{sk.data(), sk.size()}, err), err);
        recs.push_back(SearchRecordToJson(r));
    }
    const auto call = [&](const char* method, const UniValue& arg) {
        UniValue params(UniValue::VARR);
        params.push_back(arg);
        return Dispatch(cat, Rpc(method, params));
    };
    UniValue body(UniValue::VOBJ);
    body.pushKV("records", recs);
    BOOST_REQUIRE_EQUAL(call("importmodelindex", body)["imported"].getInt<int>(), 230);

    // The index is shared by all tests of this binary; count the records of this one.
    const auto walk = [&](const char* method, int64_t updated_after, int limit) {
        std::set<std::string> names;
        std::string cursor;
        size_t pages{0};
        do {
            UniValue q(UniValue::VOBJ);
            q.pushKV("limit", limit);
            q.pushKV("updated_after", updated_after);
            q.pushKV("cursor", cursor);
            const UniValue page = call(method, q);
            BOOST_REQUIRE_LE(page["records"].size(), static_cast<size_t>(limit));
            for (const auto& rec : page["records"].getValues()) {
                const std::string name = rec["canonical_name"].get_str();
                if (name.rfind("page", 0) == 0) BOOST_CHECK_MESSAGE(names.insert(name).second, name << " twice");
            }
            cursor = page["next_cursor"].get_str();
        } while (!cursor.empty() && ++pages < 1000);
        BOOST_CHECK(cursor.empty());
        return names;
    };
    BOOST_CHECK_EQUAL(walk("exportmodelindex", 0, 100).size(), 230U);
    BOOST_CHECK_EQUAL(walk("listmodelsearchrecords", 0, 7).size(), 230U);
    const auto newer = walk("exportmodelindex", 1200, 100);
    BOOST_CHECK_EQUAL(newer.size(), 30U);
    BOOST_CHECK(newer.count("page200") == 1 && newer.count("page199") == 0);
}

// setmodelalias, removemodelalias, removemodelsearchrecord and importmodelindex
// changed the search index in memory only. search-index.json is what the helper
// loads after a restart, so each change must be in that file.
BOOST_AUTO_TEST_CASE(search_index_changes_are_saved)
{
    auto saved_record = [](const fs::path& helper_dir, const std::string& model_id) {
        std::ifstream in(helper_dir / "search-index.json");
        const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
        UniValue snap;
        if (snap.read(text) && snap["records"].isArray()) {
            for (const auto& r : snap["records"].getValues()) {
                if (r["model_id"].isStr() && r["model_id"].get_str() == model_id) return r;
            }
        }
        return UniValue{};
    };
    auto has_alias = [](const UniValue& rec, const std::string& alias) {
        if (!rec.isObject() || !rec["aliases"].isArray()) return false;
        for (const auto& a : rec["aliases"].getValues()) {
            if (a.isStr() && a.get_str() == alias) return true;
        }
        return false;
    };

    const fs::path root_b = m_path_root / "search-save-b";
    fs::create_directories(root_b / "m");
    {
        const auto st = MinimalSafeTensors();
        std::ofstream out(root_b / "m" / "toy.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
    }
    modelnet::ModelCatalog cat_b{root_b, 8 << 20};
    const fs::path dir_b = cat_b.Store().Root().parent_path();
    UniValue hp(UniValue::VARR);
    hp.push_back(fs::PathToString(root_b / "m"));
    const UniValue hosted = Dispatch(cat_b, Rpc("hostmodel", hp));
    const std::string uri = hosted["uri"].get_str();
    const std::string model_id = hosted["model_id"].get_str();

    UniValue ap(UniValue::VARR);
    ap.push_back(uri);
    ap.push_back("r16-saved-alias");
    Dispatch(cat_b, Rpc("setmodelalias", ap));
    BOOST_CHECK_MESSAGE(has_alias(saved_record(dir_b, model_id), "r16-saved-alias"), "setmodelalias not saved");
    const UniValue exported = Dispatch(cat_b, Rpc("exportmodelindex"));

    // hidesearchmodel saves the whole index (#553): from here on the alias is in
    // the file whether setmodelalias saved it or not, so the next check shows
    // whether removemodelalias saves.
    UniValue hide(UniValue::VARR);
    hide.push_back(uri);
    Dispatch(cat_b, Rpc("hidesearchmodel", hide));
    Dispatch(cat_b, Rpc("unhidesearchmodel", hide));
    BOOST_REQUIRE(has_alias(saved_record(dir_b, model_id), "r16-saved-alias"));
    Dispatch(cat_b, Rpc("removemodelalias", ap));
    BOOST_CHECK_MESSAGE(!has_alias(saved_record(dir_b, model_id), "r16-saved-alias"), "removemodelalias not saved");

    UniValue rp(UniValue::VARR);
    rp.push_back(uri);
    const UniValue removed = Dispatch(cat_b, Rpc("removemodelsearchrecord", rp));
    BOOST_REQUIRE(removed["tombstone"].isTrue());
    const UniValue tomb = saved_record(dir_b, model_id);
    BOOST_CHECK_MESSAGE(tomb.isObject() && tomb["tombstone"].isTrue(), "removemodelsearchrecord not saved");

    // A fresh helper directory: getmodelfeedstatus binds the economy (and the
    // index) to it, then the exported record is imported there.
    const fs::path root_a = m_path_root / "search-save-a";
    fs::create_directories(root_a);
    modelnet::ModelCatalog cat_a{root_a, 8 << 20};
    const fs::path dir_a = cat_a.Store().Root().parent_path();
    Dispatch(cat_a, Rpc("getmodelfeedstatus"));
    UniValue body(UniValue::VOBJ);
    body.pushKV("records", exported["records"]);
    UniValue ip(UniValue::VARR);
    ip.push_back(body);
    const UniValue imported = Dispatch(cat_a, Rpc("importmodelindex", ip));
    BOOST_REQUIRE_GE(imported["imported"].getInt<int>(), 1);
    BOOST_CHECK_MESSAGE(has_alias(saved_record(dir_a, model_id), "r16-saved-alias"), "importmodelindex not saved");
}

// When search-index.json cannot be written (a full disk), a call that changes a
// search record must fail and leave the record as the file has it.
BOOST_AUTO_TEST_CASE(search_record_calls_report_a_failed_save)
{
    const fs::path root = m_path_root / "search-save-fails";
    fs::create_directories(root / "m");
    {
        const auto st = MinimalSafeTensors();
        std::ofstream out(root / "m" / "toy.safetensors", std::ios::binary);
        out.write(reinterpret_cast<const char*>(st.data()), static_cast<std::streamsize>(st.size()));
    }
    modelnet::ModelCatalog cat{root, 8 << 20};
    UniValue hp(UniValue::VARR);
    hp.push_back(fs::PathToString(root / "m"));
    const std::string model_id = Dispatch(cat, Rpc("hostmodel", hp))["model_id"].get_str();

    const auto with_name = [&](const std::string& name) {
        UniValue fields(UniValue::VOBJ);
        fields.pushKV("canonical_name", name);
        fields.pushKV("display_name", name);
        UniValue params(UniValue::VARR);
        params.push_back(model_id);
        params.push_back(fields);
        return params;
    };
    UniValue id_only(UniValue::VARR);
    id_only.push_back(model_id);
    Dispatch(cat, Rpc("publishmodelsearchrecord", with_name("before")));
    const std::string record = Dispatch(cat, Rpc("getmodelsearchrecord", id_only)).write();
    UniValue import_params(UniValue::VARR);
    import_params.push_back(Dispatch(cat, Rpc("exportmodelindex")));
    BOOST_REQUIRE_EQUAL(import_params[0]["records"].size(), 1U);

    // Save() writes this file first. A directory that is not empty in its place
    // fails every write and survives the cleanup.
    const fs::path blocker = cat.Store().Root().parent_path() / "search-index.json.tmp";
    fs::create_directories(blocker / "x");
    const auto fails = [&](modelnet::ModelCatalog& in, const std::string& method, const UniValue& params) {
        UniValue result;
        std::string code, err;
        BOOST_CHECK_MESSAGE(!modelnet::DispatchHelperRpc(in, Rpc(method, params), result, code, err),
                            method << " answered " << result.write());
        BOOST_CHECK_MESSAGE(code == "INTERNAL", method << ": " << code << " " << err);
    };
    for (const std::string method : {"publishmodelsearchrecord", "updatemodelsearchrecord", "removemodelsearchrecord"}) {
        fails(cat, method, method == "removemodelsearchrecord" ? id_only : with_name("after"));
        BOOST_CHECK_EQUAL(Dispatch(cat, Rpc("getmodelsearchrecord", id_only)).write(), record);
    }
    fs::remove_all(blocker);
    Dispatch(cat, Rpc("publishmodelsearchrecord", with_name("after")));
    BOOST_CHECK_EQUAL(Dispatch(cat, Rpc("getmodelsearchrecord", id_only))["canonical_name"].get_str(), "after");

    const fs::path other_root = m_path_root / "search-import-fails";
    modelnet::ModelCatalog other{other_root, 8 << 20};
    fs::create_directories(other.Store().Root().parent_path() / "search-index.json.tmp" / "x");
    fails(other, "importmodelindex", import_params);
    BOOST_CHECK_EQUAL(Dispatch(other, Rpc("exportmodelindex"))["records"].size(), 0U);
}


BOOST_AUTO_TEST_CASE(rejected_policy_save_keeps_live_settings_and_allows_retry)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "rejected-policy-save";
    ModelCatalog cat{dir, 8 << 20};
    const auto request = [&](const std::string& method, const UniValue& patch, UniValue& out, std::string& code, std::string& err) {
        UniValue req(UniValue::VOBJ), args(UniValue::VARR);
        req.pushKV("method", method);
        if (!patch.isNull()) args.push_back(patch);
        req.pushKV("params", args);
        return DispatchHelperRpc(cat, req, out, code, err);
    };
    UniValue out, initial(UniValue::VOBJ);
    std::string code, err;
    initial.pushKV("seed", "off");
    initial.pushKV("preserve_rare", false);
    initial.pushKV("follow_configured_peers", false);
    initial.pushKV("upload_bps", 1024);
    BOOST_REQUIRE(request("setmodelpolicy", initial, out, code, err));
    const UniValue before = out;
    const auto bytes = [&]() {
        std::ifstream f(dir / "policy.json");
        return std::string(std::istreambuf_iterator<char>(f), {});
    };
    const std::string saved = bytes();
    fs::create_directory(dir / "policy.json.tmp");
    UniValue patch(UniValue::VOBJ);
    patch.pushKV("preserve_rare", true);
    BOOST_CHECK(!request("setmodelpolicy", patch, out, code, err));
    BOOST_CHECK_EQUAL(code, "IO");
    BOOST_CHECK(!err.empty());
    BOOST_CHECK_EQUAL(bytes(), saved);
    BOOST_REQUIRE(request("getmodelpolicy", UniValue(), out, code, err));
    BOOST_CHECK_EQUAL(out.write(), before.write());
    BOOST_CHECK(!cat.Policy().preserve_rare);
    fs::remove(dir / "policy.json.tmp");
    BOOST_REQUIRE(request("setmodelpolicy", patch, out, code, err));
    BOOST_CHECK(out["preserve_rare"].get_bool());
    BOOST_CHECK_EQUAL(out["seed"].get_str(), "off");
    BOOST_CHECK(!out["follow_configured_peers"].get_bool());
    BOOST_CHECK_EQUAL(out["upload_bps"].getInt<uint64_t>(), 1024U);
    UniValue persisted;
    BOOST_REQUIRE(persisted.read(bytes()));
    BOOST_CHECK(persisted["preserve_rare"].get_bool());
    BOOST_CHECK_EQUAL(persisted["upload_bps"].getInt<uint64_t>(), 1024U);
    const std::string healthy = out.write(), healthy_file = bytes();
    for (const auto& field : {"auto_pay", "automatic_spend_atoms"}) {
        UniValue bad(UniValue::VOBJ);
        if (std::string(field) == "auto_pay") bad.pushKV(field, true);
        else bad.pushKV(field, 1);
        BOOST_CHECK(!request("setmodelpolicy", bad, out, code, err));
        BOOST_CHECK_EQUAL(code, "INVALID_PARAMETER");
        BOOST_REQUIRE(request("getmodelpolicy", UniValue(), out, code, err));
        BOOST_CHECK_EQUAL(out.write(), healthy);
        BOOST_CHECK_EQUAL(bytes(), healthy_file);
    }
}

BOOST_AUTO_TEST_CASE(storage_policy_limit_survives_a_new_store_quota)
{
    using namespace modelnet;
    ModelCatalog cat{m_path_root / "policy-limit-requota", 8 << 20};
    PreservationPolicy p = cat.Policy();
    p.storage_quota_bytes = 1 << 20;
    cat.SetPolicy(p);
    // The minute refresh of the AUTO budget, also through a full disk.
    for (const uint64_t quota : {uint64_t{16} << 20, uint64_t{0}, uint64_t{4} << 20}) {
        cat.SetQuotaBytes(quota);
        BOOST_CHECK_EQUAL(cat.QuotaBytes(), quota);
        BOOST_CHECK_EQUAL(cat.Policy().storage_quota_bytes, std::min<uint64_t>(quota, 1 << 20));
    }
    // 0 removes the limit: the policy follows the store quota again.
    p.storage_quota_bytes = 0;
    cat.SetPolicy(p);
    cat.SetQuotaBytes(32 << 20);
    BOOST_CHECK_EQUAL(cat.Policy().storage_quota_bytes, uint64_t{32} << 20);
}

BOOST_AUTO_TEST_CASE(saved_policy_quota_matches_catalog_normalization)
{
    using namespace modelnet;
    const fs::path dir = m_path_root / "normalized-policy-save";
    constexpr uint64_t hard = 8 << 20;
    ModelCatalog cat{dir, hard};
    for (const uint64_t requested : {uint64_t{0}, hard + 1, hard / 2}) {
        UniValue req(UniValue::VOBJ), args(UniValue::VARR), patch(UniValue::VOBJ), out;
        patch.pushKV("storage_quota_bytes", requested);
        args.push_back(patch);
        req.pushKV("method", "setmodelpolicy");
        req.pushKV("params", args);
        std::string code, err;
        BOOST_REQUIRE(DispatchHelperRpc(cat, req, out, code, err));
        const auto normalized = requested == 0 || requested > hard ? hard : requested;
        BOOST_CHECK_EQUAL(out["storage_quota_bytes"].getInt<uint64_t>(), normalized);
        BOOST_CHECK_EQUAL(cat.Policy().storage_quota_bytes, normalized);
        std::ifstream in(dir / "policy.json");
        UniValue saved;
        BOOST_REQUIRE(saved.read(std::string(std::istreambuf_iterator<char>(in), {})));
        BOOST_CHECK_EQUAL(saved["storage_quota_bytes"].getInt<uint64_t>(), normalized);
        BOOST_CHECK_EQUAL(saved["automatic_spend_atoms"].getInt<int64_t>(), 0);
    }
}

BOOST_AUTO_TEST_SUITE_END()
