// Copyright (c) 2026 The BTX developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <modelnet/bounty.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/fs.h>

#include <boost/test/unit_test.hpp>

#include <fstream>
#include <string>

#ifndef WIN32
#include <csignal>
#include <sys/wait.h>
#include <unistd.h>
#endif

BOOST_FIXTURE_TEST_SUITE(modelnet_bounty_eval_tests, BasicTestingSetup)

namespace {

UniValue Json(const std::string& text)
{
    UniValue v;
    BOOST_REQUIRE(v.read(text));
    return v;
}

} // namespace

// A field of the wrong JSON type, or a number that is not an int64, is a
// rejection of that field and must not escape as a UniValue exception.
BOOST_AUTO_TEST_CASE(prepare_rejects_mistyped_evaluation_fields)
{
    const fs::path art = m_path_root / "bounty-eval-types";
    fs::create_directories(art);
    UniValue sub(UniValue::VOBJ);
    sub.pushKV("artifact_dir", fs::PathToString(art));
    const UniValue none(UniValue::VOBJ);

    const auto rejected = [&](const UniValue& spec, const UniValue& resources, const std::string& want) {
        UniValue plan;
        std::string err;
        bool ok{true};
        BOOST_CHECK_NO_THROW(ok = modelnet::PrepareEvaluation(spec, sub, resources, plan, err));
        BOOST_CHECK(!ok);
        BOOST_CHECK_EQUAL(err, want);
        BOOST_CHECK(plan.isNull());
    };

    for (const char* bad : {"7", "null", "true", "[]", "{}"}) {
        rejected(Json(std::string(R"({"profile_id":)") + bad + "}"), none,
                 "profile not installed or not executed on this node");
    }
    for (const char* bad : {R"("15000")", "null", "true", "[]", "{}", "1.5", "1e3", "9223372036854775808"}) {
        rejected(none, Json(std::string(R"({"timeout_ms":)") + bad + "}"), "timeout bound");
        rejected(none, Json(std::string(R"({"memory_bytes":)") + bad + "}"), "memory_bytes");
    }

    // The helper RPC reports the same rejection.
    const fs::path dir = m_path_root / "bounty-eval-types-store";
    fs::create_directories(dir);
    modelnet::BountyStore store;
    store.Bind(dir, modelnet::NetworkId{});
    UniValue request(UniValue::VOBJ);
    request.pushKV("artifact_dir", fs::PathToString(art));
    request.pushKV("resources", Json(R"({"timeout_ms":"15000"})"));
    UniValue params(UniValue::VARR);
    params.push_back(request);
    UniValue result;
    std::string code;
    std::string err;
    bool ok{true};
    BOOST_CHECK_NO_THROW(ok = store.Dispatch("preparebountyevaluation", params, result, code, err));
    BOOST_CHECK(!ok);
    BOOST_CHECK_EQUAL(code, "REJECTED");
    BOOST_CHECK_EQUAL(err, "timeout bound");

    for (const char* bad : {"7", "null", "true", "[]", "{}"}) {
        UniValue typed(UniValue::VOBJ);
        typed.pushKV("artifact_dir", fs::PathToString(art));
        typed.pushKV("profile_id", Json(std::string("[") + bad + "]")[0]);
        UniValue typed_params(UniValue::VARR);
        typed_params.push_back(typed);
        code.clear();
        err.clear();
        ok = true;
        BOOST_CHECK_NO_THROW(ok = store.Dispatch("preparebountyevaluation", typed_params, result, code, err));
        BOOST_CHECK(!ok);
        BOOST_CHECK_EQUAL(code, "REJECTED");
        BOOST_CHECK_EQUAL(err, "profile not installed or not executed on this node");
    }

    // Well-typed fields still produce the same plan.
    UniValue plan;
    BOOST_REQUIRE(modelnet::PrepareEvaluation(Json(R"({"profile_id":"EXACT_CHECKS"})"), sub,
                                              Json(R"({"timeout_ms":600000,"memory_bytes":1024})"), plan, err));
    BOOST_CHECK_EQUAL(plan["profile_id"].get_str(), "EXACT_CHECKS");
    BOOST_CHECK_EQUAL(plan["timeout_ms"].getInt<int64_t>(), 600000);
    BOOST_CHECK_EQUAL(plan["memory_bytes"].getInt<int64_t>(), 1024);
    BOOST_REQUIRE(modelnet::PrepareEvaluation(none, sub, none, plan, err));
    BOOST_CHECK_EQUAL(plan["profile_id"].get_str(), "EXACT_CHECKS");
    BOOST_CHECK_EQUAL(plan["timeout_ms"].getInt<int64_t>(), 15000);
    BOOST_CHECK_EQUAL(plan["memory_bytes"].getInt<int64_t>(), 256 * 1024 * 1024);
}

// timeout_ms outside 1..600000 is refused. memory_bytes below 1 is refused
// the same way: 0 and -1 are well-typed integers and must not start a job.
BOOST_AUTO_TEST_CASE(prepare_rejects_nonpositive_memory_bytes)
{
    const fs::path art = m_path_root / "bounty-eval-memory";
    fs::create_directories(art);
    UniValue sub(UniValue::VOBJ);
    sub.pushKV("artifact_dir", fs::PathToString(art));
    const UniValue none(UniValue::VOBJ);

    const auto rejected = [&](const UniValue& resources) {
        UniValue plan;
        std::string err;
        bool ok{true};
        BOOST_CHECK_NO_THROW(ok = modelnet::PrepareEvaluation(none, sub, resources, plan, err));
        BOOST_CHECK(!ok);
        BOOST_CHECK_EQUAL(err, "memory_bytes");
        BOOST_CHECK(plan.isNull());
    };
    rejected(Json(R"({"memory_bytes":0})"));
    rejected(Json(R"({"memory_bytes":-1})"));

    UniValue plan;
    std::string err;
    BOOST_REQUIRE(modelnet::PrepareEvaluation(none, sub, Json(R"({"memory_bytes":1})"), plan, err));
    BOOST_CHECK_EQUAL(plan["memory_bytes"].getInt<int64_t>(), 1);

    const fs::path dir = m_path_root / "bounty-eval-memory-store";
    fs::create_directories(dir);
    modelnet::BountyStore store;
    store.Bind(dir, modelnet::NetworkId{});
    UniValue request(UniValue::VOBJ);
    request.pushKV("artifact_dir", fs::PathToString(art));
    request.pushKV("resources", Json(R"({"memory_bytes":0})"));
    UniValue params(UniValue::VARR);
    params.push_back(request);
    UniValue result;
    std::string code;
    bool ok{true};
    BOOST_CHECK_NO_THROW(ok = store.Dispatch("preparebountyevaluation", params, result, code, err));
    BOOST_CHECK(!ok);
    BOOST_CHECK_EQUAL(code, "REJECTED");
    BOOST_CHECK_EQUAL(err, "memory_bytes");
}

#ifndef WIN32
// A finished evaluation job keeps the pid of its exited child, and the bounty
// store saves it. Cancelling that job later must not signal the pid: the
// system may have given it to an unrelated process. A sleeping child of this
// test stands in for that process.
BOOST_AUTO_TEST_CASE(cancel_leaves_a_finished_job_and_its_old_pid_alone)
{
    const pid_t other = fork();
    BOOST_REQUIRE(other >= 0);
    if (other == 0) {
        for (;;) pause();
    }

    const fs::path dir = m_path_root / "bounty-eval-cancel";
    fs::create_directories(dir);
    {
        std::ofstream f{dir / "bounty-store.json"};
        f << R"({"seq":1,"epoch":0,"eval_jobs":{"done":{"job_id":"done","state":"COMPLETE","pass":true,"pid":)"
          << other << "}}}";
    }
    modelnet::BountyStore store;
    store.Bind(dir, modelnet::NetworkId{});

    UniValue params(UniValue::VARR);
    params.push_back("done");
    UniValue result;
    std::string code;
    std::string err;
    BOOST_CHECK(store.Dispatch("cancelbountyevaluation", params, result, code, err));
    BOOST_CHECK_EQUAL(result["state"].get_str(), "COMPLETE");
    BOOST_REQUIRE(store.Dispatch("getbountyevaluationjob", params, result, code, err));
    BOOST_CHECK_EQUAL(result["state"].get_str(), "COMPLETE");

    // Still running (and still our child): waitpid() has nothing to reap yet.
    const pid_t reaped = waitpid(other, nullptr, WNOHANG);
    BOOST_CHECK_EQUAL(reaped, 0);
    if (reaped == 0) {
        kill(other, SIGKILL);
        waitpid(other, nullptr, 0);
    }
}

// A malformed plan or cancel flag is rejected before any child is started.
BOOST_AUTO_TEST_CASE(run_rejects_mistyped_job_fields)
{
    const fs::path art = m_path_root / "bounty-eval-run-types";
    fs::create_directories(art);
    UniValue good(UniValue::VOBJ);
    good.pushKV("profile_id", "EXACT_CHECKS");
    good.pushKV("artifact_dir", fs::PathToString(art));
    good.pushKV("timeout_ms", int64_t{15000});

    const auto rejected = [](UniValue job, const std::string& want) {
        std::string err;
        bool ok{true};
        BOOST_CHECK_NO_THROW(ok = modelnet::RunEvaluationJob(job, err));
        BOOST_CHECK(!ok);
        BOOST_CHECK_EQUAL(err, want);
        BOOST_CHECK(!job.exists("pid"));
        BOOST_CHECK(!job.exists("state"));
    };
    const auto with_plan = [](const UniValue& plan) {
        UniValue job(UniValue::VOBJ);
        job.pushKV("plan", plan);
        return job;
    };

    for (const char* bad : {"7", "null", "true", "[]", "{}"}) {
        UniValue plan = good;
        plan.pushKV("artifact_dir", Json(std::string("[") + bad + "]")[0]);
        rejected(with_plan(plan), "plan");
    }
    for (const char* bad : {R"("15000")", "null", "true", "[]", "{}", "1.5", "9223372036854775808"}) {
        UniValue plan = good;
        plan.pushKV("timeout_ms", Json(std::string("[") + bad + "]")[0]);
        rejected(with_plan(plan), "plan");
    }
    rejected(with_plan(Json(R"({"profile_id":"EXACT_CHECKS","timeout_ms":15000})")), "plan");
    UniValue no_timeout(UniValue::VOBJ);
    no_timeout.pushKV("profile_id", "EXACT_CHECKS");
    no_timeout.pushKV("artifact_dir", fs::PathToString(art));
    rejected(with_plan(no_timeout), "plan");

    for (const char* bad : {R"("true")", "1", "null"}) {
        UniValue job = with_plan(good);
        job.pushKV("cancel", Json(std::string("[") + bad + "]")[0]);
        rejected(job, "cancel");
    }
}
#endif

BOOST_AUTO_TEST_SUITE_END()
