// Copyright (c) 2012-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <base58.h>
#include <chainparams.h>
#include <core_io.h>
#include <hash.h>
#include <interfaces/chain.h>
#include <key.h>
#include <key_io.h>
#include <node/context.h>
#include <node/matmul_trusted_attestations.h>
#include <rpc/blockchain.h>
#include <rpc/client.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <script/descriptor.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <uint256.h>
#include <util/time.h>
#include <validation.h>

#include <any>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

#include <boost/test/unit_test.hpp>

using util::SplitString;

static UniValue JSON(std::string_view json)
{
    UniValue value;
    BOOST_CHECK(value.read(json));
    return value;
}

class HasJSON
{
public:
    explicit HasJSON(std::string json) : m_json(std::move(json)) {}
    bool operator()(const UniValue& value) const
    {
        std::string json{value.write()};
        BOOST_CHECK_EQUAL(json, m_json);
        return json == m_json;
    };

private:
    const std::string m_json;
};

class RPCTestingSetup : public TestingSetup
{
public:
    UniValue TransformParams(const UniValue& params, std::vector<std::pair<std::string, bool>> arg_names) const;
    UniValue CallRPC(std::string args);
};

static std::string ConvertLegacyWif(std::string_view legacy_wif)
{
    std::vector<unsigned char> data;
    if (!DecodeBase58Check(std::string{legacy_wif}, data, 34)) return {};
    if (data.size() != 33 && data.size() != 34) return {};
    const bool compressed = data.size() == 34 && data.back() == 1;
    if (data.size() == 34 && data.back() != 1) return {};

    CKey key;
    key.Set(data.begin() + 1, data.begin() + 33, compressed);
    if (!key.IsValid()) return {};
    return EncodeSecret(key);
}

UniValue RPCTestingSetup::TransformParams(const UniValue& params, std::vector<std::pair<std::string, bool>> arg_names) const
{
    UniValue transformed_params;
    CRPCTable table;
    CRPCCommand command{"category", "method", [&](const JSONRPCRequest& request, UniValue&, bool) -> bool { transformed_params = request.params; return true; }, arg_names, /*unique_id=*/0};
    table.appendCommand("method", &command);
    JSONRPCRequest request;
    request.strMethod = "method";
    request.params = params;
    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    table.execute(request);
    return transformed_params;
}

UniValue RPCTestingSetup::CallRPC(std::string args)
{
    std::vector<std::string> vArgs{SplitString(args, ' ')};
    std::string strMethod = vArgs[0];
    vArgs.erase(vArgs.begin());
    JSONRPCRequest request;
    request.context = &m_node;
    request.strMethod = strMethod;
    request.params = RPCConvertValues(strMethod, vArgs);
    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    try {
        UniValue result = tableRPC.execute(request);
        return result;
    }
    catch (const UniValue& objError) {
        throw std::runtime_error(objError.find_value("message").get_str());
    }
}


BOOST_FIXTURE_TEST_SUITE(rpc_tests, RPCTestingSetup)

BOOST_AUTO_TEST_CASE(rpc_next_block_height_or_limit)
{
    BOOST_CHECK_EQUAL(NextBlockHeightOrLimit(0), 1);
    BOOST_CHECK_EQUAL(NextBlockHeightOrLimit(std::numeric_limits<int>::max() - 1), std::numeric_limits<int>::max());
    BOOST_CHECK_EQUAL(NextBlockHeightOrLimit(std::numeric_limits<int>::max()), std::numeric_limits<int>::max());
}

BOOST_AUTO_TEST_CASE(rpc_namedparams)
{
    const std::vector<std::pair<std::string, bool>> arg_names{{"arg1", false}, {"arg2", false}, {"arg3", false}, {"arg4", false}, {"arg5", false}};

    // Make sure named arguments are transformed into positional arguments in correct places separated by nulls
    BOOST_CHECK_EQUAL(TransformParams(JSON(R"({"arg2": 2, "arg4": 4})"), arg_names).write(), "[null,2,null,4]");

    // Make sure named argument specified multiple times raises an exception
    BOOST_CHECK_EXCEPTION(TransformParams(JSON(R"({"arg2": 2, "arg2": 4})"), arg_names), UniValue,
                          HasJSON(R"({"code":-8,"message":"Parameter arg2 specified multiple times"})"));

    // Make sure named and positional arguments can be combined.
    BOOST_CHECK_EQUAL(TransformParams(JSON(R"({"arg5": 5, "args": [1, 2], "arg4": 4})"), arg_names).write(), "[1,2,null,4,5]");

    // Make sure a unknown named argument raises an exception
    BOOST_CHECK_EXCEPTION(TransformParams(JSON(R"({"arg2": 2, "unknown": 6})"), arg_names), UniValue,
                          HasJSON(R"({"code":-8,"message":"Unknown named parameter unknown"})"));

    // Make sure an overlap between a named argument and positional argument raises an exception
    BOOST_CHECK_EXCEPTION(TransformParams(JSON(R"({"args": [1,2,3], "arg4": 4, "arg2": 2})"), arg_names), UniValue,
                          HasJSON(R"({"code":-8,"message":"Parameter arg2 specified twice both as positional and named argument"})"));

    // Make sure extra positional arguments can be passed through to the method implementation, as long as they don't overlap with named arguments.
    BOOST_CHECK_EQUAL(TransformParams(JSON(R"({"args": [1,2,3,4,5,6,7,8,9,10]})"), arg_names).write(), "[1,2,3,4,5,6,7,8,9,10]");
    BOOST_CHECK_EQUAL(TransformParams(JSON(R"([1,2,3,4,5,6,7,8,9,10])"), arg_names).write(), "[1,2,3,4,5,6,7,8,9,10]");
}

BOOST_AUTO_TEST_CASE(rpc_namedonlyparams)
{
    const std::vector<std::pair<std::string, bool>> arg_names{{"arg1", false}, {"arg2", false}, {"opt1", true}, {"opt2", true}, {"options", false}};

    // Make sure optional parameters are really optional.
    BOOST_CHECK_EQUAL(TransformParams(JSON(R"({"arg1": 1, "arg2": 2})"), arg_names).write(), "[1,2]");

    // Make sure named-only parameters are passed as options.
    BOOST_CHECK_EQUAL(TransformParams(JSON(R"({"arg1": 1, "arg2": 2, "opt1": 10, "opt2": 20})"), arg_names).write(), R"([1,2,{"opt1":10,"opt2":20}])");

    // Make sure options can be passed directly.
    BOOST_CHECK_EQUAL(TransformParams(JSON(R"({"arg1": 1, "arg2": 2, "options":{"opt1": 10, "opt2": 20}})"), arg_names).write(), R"([1,2,{"opt1":10,"opt2":20}])");

    // Make sure options and named parameters conflict.
    BOOST_CHECK_EXCEPTION(TransformParams(JSON(R"({"arg1": 1, "arg2": 2, "opt1": 10, "options":{"opt1": 10}})"), arg_names), UniValue,
                          HasJSON(R"({"code":-8,"message":"Parameter options conflicts with parameter opt1"})"));

    // Make sure options object specified through args array conflicts.
    BOOST_CHECK_EXCEPTION(TransformParams(JSON(R"({"args": [1, 2, {"opt1": 10}], "opt2": 20})"), arg_names), UniValue,
                          HasJSON(R"({"code":-8,"message":"Cannot specify both 'options' and named parameter opt2"})"));

    // Make sure named-only parameters are still passed as options when the
    // positional args array stops before the options position.
    BOOST_CHECK_EQUAL(TransformParams(JSON(R"({"args": [1], "arg2": 2, "opt1": 10})"), arg_names).write(), R"([1,2,{"opt1":10}])");
}

BOOST_AUTO_TEST_CASE(rpc_rawparams)
{
    // Test raw transaction API argument handling
    UniValue r;

    BOOST_CHECK_THROW(CallRPC("getrawtransaction"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("getrawtransaction not_hex"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("getrawtransaction a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed not_int"), std::runtime_error);

    BOOST_CHECK_THROW(CallRPC("createrawtransaction"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("createrawtransaction null null"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("createrawtransaction not_array"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("createrawtransaction {} {}"), std::runtime_error);
    BOOST_CHECK_NO_THROW(CallRPC("createrawtransaction [] {}"));
    BOOST_CHECK_THROW(CallRPC("createrawtransaction [] {} extra"), std::runtime_error);

    BOOST_CHECK_THROW(CallRPC("decoderawtransaction"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("decoderawtransaction null"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("decoderawtransaction DEADBEEF"), std::runtime_error);
    std::string rawtx = "0100000001a15d57094aa7a21a28cb20b59aab8fc7d1149a3bdbcddba9c622e4f5f6a99ece010000006c493046022100f93bb0e7d8db7bd46e40132d1f8242026e045f03a0efe71bbb8e3f475e970d790221009337cd7f1f929f00cc6ff01f03729b069a7c21b59b1736ddfee5db5946c5da8c0121033b9b137ee87d5a812d6f506efdd37f0affa7ffc310711c06c7f3e097c9447c52ffffffff0100e1f505000000001976a9140389035a9225b3839e2bbf32d826a1e222031fd888ac00000000";
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("decoderawtransaction ")+rawtx));
    BOOST_CHECK_EQUAL(r.get_obj().find_value("size").getInt<int>(), 193);
    BOOST_CHECK_EQUAL(r.get_obj().find_value("version").getInt<int>(), 1);
    BOOST_CHECK_EQUAL(r.get_obj().find_value("locktime").getInt<int>(), 0);
    BOOST_CHECK_THROW(CallRPC(std::string("decoderawtransaction ")+rawtx+" extra"), std::runtime_error);
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("decoderawtransaction ")+rawtx+" false"));
    BOOST_CHECK_THROW(r = CallRPC(std::string("decoderawtransaction ")+rawtx+" false extra"), std::runtime_error);

    // Only check failure cases for sendrawtransaction, there's no network to send to...
    BOOST_CHECK_THROW(CallRPC("sendrawtransaction"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("sendrawtransaction null"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("sendrawtransaction DEADBEEF"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC(std::string("sendrawtransaction ")+rawtx+" extra"), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(rpc_togglenetwork)
{
    UniValue r;

    r = CallRPC("getnetworkinfo");
    bool netState = r.get_obj().find_value("networkactive").get_bool();
    BOOST_CHECK_EQUAL(netState, true);

    BOOST_CHECK_NO_THROW(CallRPC("setnetworkactive false"));
    r = CallRPC("getnetworkinfo");
    int numConnection = r.get_obj().find_value("connections").getInt<int>();
    BOOST_CHECK_EQUAL(numConnection, 0);

    netState = r.get_obj().find_value("networkactive").get_bool();
    BOOST_CHECK_EQUAL(netState, false);

    BOOST_CHECK_NO_THROW(CallRPC("setnetworkactive true"));
    r = CallRPC("getnetworkinfo");
    netState = r.get_obj().find_value("networkactive").get_bool();
    BOOST_CHECK_EQUAL(netState, true);
}

BOOST_AUTO_TEST_CASE(rpc_rawsign)
{
    UniValue r;
    // input is a 1-of-2 multisig (so is output):
    std::string prevout =
      "[{\"txid\":\"b4cc287e58f87cdae59417329f710f3ecd75a4ee1d2872b7248f50977c8493f3\","
      "\"vout\":1,\"scriptPubKey\":\"a914b10c9df5f7edf436c697f02f1efdba4cf399615187\","
      "\"redeemScript\":\"512103debedc17b3df2badbcdd86d5feb4562b86fe182e5998abd8bcd4f122c6155b1b21027e940bb73ab8732bfdf7f9216ecefca5b94d6df834e77e108f68e66f126044c052ae\"}]";
    CKey dest_key;
    dest_key.MakeNewKey(true);
    const std::string output_address = EncodeDestination(PKHash(dest_key.GetPubKey()));
    r = CallRPC(std::string("createrawtransaction ")+prevout+" "+
      "{\"" + output_address + "\":11}");
    std::string notsigned = r.get_str();
    const std::string converted_privkey1 = ConvertLegacyWif("KzsXybp9jX64P5ekX1KUxRQ79Jht9uzW7LorgwE65i5rWACL6LQe");
    const std::string converted_privkey2 = ConvertLegacyWif("Kyhdf5LuKTRx4ge69ybABsiUAWjVRK4XGxAKk2FQLp2HjGMy87Z4");
    BOOST_REQUIRE(!converted_privkey1.empty());
    BOOST_REQUIRE(!converted_privkey2.empty());
    std::string privkey1 = "\"" + converted_privkey1 + "\"";
    std::string privkey2 = "\"" + converted_privkey2 + "\"";
    const auto is_pq_disabled = [](const std::runtime_error& e) {
        return std::string(e.what()).find("signrawtransactionwithkey is disabled") != std::string::npos;
    };
    BOOST_CHECK_EXCEPTION(CallRPC(std::string("signrawtransactionwithkey ")+notsigned+" [] "+prevout), std::runtime_error, is_pq_disabled);
    BOOST_CHECK_EXCEPTION(CallRPC(std::string("signrawtransactionwithkey ")+notsigned+" ["+privkey1+","+privkey2+"] "+prevout), std::runtime_error, is_pq_disabled);
}

BOOST_AUTO_TEST_CASE(rpc_createraw_op_return_disabled)
{
    // BTX 0.33.2 financial-only policy removes the raw-transaction data-output
    // builder. Even otherwise valid hex and previously permitted 81-byte data
    // must fail; handcrafted historical transactions remain decodable.
    BOOST_CHECK_THROW(CallRPC("createrawtransaction [{\"txid\":\"a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed\",\"vout\":0}] {\"data\":\"68656c6c6f776f726c64\"}"), std::runtime_error);

    // Key not "data" (bad address)
    BOOST_CHECK_THROW(CallRPC("createrawtransaction [{\"txid\":\"a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed\",\"vout\":0}] {\"somedata\":\"68656c6c6f776f726c64\"}"), std::runtime_error);

    // Bad hex encoding of data output
    BOOST_CHECK_THROW(CallRPC("createrawtransaction [{\"txid\":\"a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed\",\"vout\":0}] {\"data\":\"12345\"}"), std::runtime_error);
    BOOST_CHECK_THROW(CallRPC("createrawtransaction [{\"txid\":\"a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed\",\"vout\":0}] {\"data\":\"12345g\"}"), std::runtime_error);

    // Data 81 bytes long (formerly below the 83-byte carrier ceiling).
    BOOST_CHECK_THROW(CallRPC("createrawtransaction [{\"txid\":\"a3b807410df0b60fcb9736768df5823938b2f838694939ba45f3c0a1bff150ed\",\"vout\":0}] {\"data\":\"010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081\"}"), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(rpc_format_monetary_values)
{
    BOOST_CHECK(ValueFromAmount(0LL).write() == "0.00000000");
    BOOST_CHECK(ValueFromAmount(1LL).write() == "0.00000001");
    BOOST_CHECK(ValueFromAmount(17622195LL).write() == "0.17622195");
    BOOST_CHECK(ValueFromAmount(50000000LL).write() == "0.50000000");
    BOOST_CHECK(ValueFromAmount(89898989LL).write() == "0.89898989");
    BOOST_CHECK(ValueFromAmount(100000000LL).write() == "1.00000000");
    BOOST_CHECK(ValueFromAmount(2099999999999990LL).write() == "20999999.99999990");
    BOOST_CHECK(ValueFromAmount(2099999999999999LL).write() == "20999999.99999999");

    BOOST_CHECK_EQUAL(ValueFromAmount(0).write(), "0.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount((COIN/10000)*123456789).write(), "12345.67890000");
    BOOST_CHECK_EQUAL(ValueFromAmount(-COIN).write(), "-1.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(-COIN/10).write(), "-0.10000000");

    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*100000000).write(), "100000000.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*10000000).write(), "10000000.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*1000000).write(), "1000000.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*100000).write(), "100000.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*10000).write(), "10000.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*1000).write(), "1000.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*100).write(), "100.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN*10).write(), "10.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN).write(), "1.00000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/10).write(), "0.10000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/100).write(), "0.01000000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/1000).write(), "0.00100000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/10000).write(), "0.00010000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/100000).write(), "0.00001000");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/1000000).write(), "0.00000100");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/10000000).write(), "0.00000010");
    BOOST_CHECK_EQUAL(ValueFromAmount(COIN/100000000).write(), "0.00000001");

    BOOST_CHECK_EQUAL(ValueFromAmount(std::numeric_limits<CAmount>::max()).write(), "92233720368.54775807");
    BOOST_CHECK_EQUAL(ValueFromAmount(std::numeric_limits<CAmount>::max() - 1).write(), "92233720368.54775806");
    BOOST_CHECK_EQUAL(ValueFromAmount(std::numeric_limits<CAmount>::max() - 2).write(), "92233720368.54775805");
    BOOST_CHECK_EQUAL(ValueFromAmount(std::numeric_limits<CAmount>::max() - 3).write(), "92233720368.54775804");
    // ...
    BOOST_CHECK_EQUAL(ValueFromAmount(std::numeric_limits<CAmount>::min() + 3).write(), "-92233720368.54775805");
    BOOST_CHECK_EQUAL(ValueFromAmount(std::numeric_limits<CAmount>::min() + 2).write(), "-92233720368.54775806");
    BOOST_CHECK_EQUAL(ValueFromAmount(std::numeric_limits<CAmount>::min() + 1).write(), "-92233720368.54775807");
    BOOST_CHECK_EQUAL(ValueFromAmount(std::numeric_limits<CAmount>::min()).write(), "-92233720368.54775808");
}

static UniValue ValueFromString(const std::string& str) noexcept
{
    UniValue value;
    value.setNumStr(str);
    return value;
}

BOOST_AUTO_TEST_CASE(rpc_parse_monetary_values)
{
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("-0.00000001")), UniValue);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0")), 0LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.00000000")), 0LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.00000001")), 1LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.17622195")), 17622195LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.5")), 50000000LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.50000000")), 50000000LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.89898989")), 89898989LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("1.00000000")), 100000000LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("20999999.9999999")), 2099999999999990LL);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("20999999.99999999")), 2099999999999999LL);

    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("1e-8")), COIN/100000000);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.1e-7")), COIN/100000000);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.01e-6")), COIN/100000000);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.00000000000000000000000000000000000001e+30")), 1);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.0000000000000000000000000000000000000000000000000000000000000000000000000001e+68")), COIN/100000000);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("10000000000000000000000000000000000000000000000000000000000000000e-64")), COIN);
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000e64")), COIN);

    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("1e-9")), UniValue); //should fail
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("0.000000019")), UniValue); //should fail
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.00000001000000")), 1LL); //should pass, cut trailing 0
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("19e-9")), UniValue); //should fail
    BOOST_CHECK_EQUAL(AmountFromValue(ValueFromString("0.19e-6")), 19); //should pass, leading 0 is present
    BOOST_CHECK_EXCEPTION(AmountFromValue(".19e-6"), UniValue, HasJSON(R"({"code":-3,"message":"Invalid amount"})")); //should fail, no leading 0

    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("92233720368.54775808")), UniValue); //overflow error
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("1e+11")), UniValue); //overflow error
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("1e11")), UniValue); //overflow error signless
    BOOST_CHECK_THROW(AmountFromValue(ValueFromString("93e+9")), UniValue); //overflow error
}

BOOST_AUTO_TEST_CASE(rpc_parse_fee_rate_values)
{
    // Test ValueFromFeeRate() and CFeeRate()
    // ...using default CFeeRate constructor
    BOOST_CHECK_EQUAL(ValueFromFeeRate(CFeeRate(AmountFromValue(0.00001234))).get_real(), 1.234);
    BOOST_CHECK_EQUAL(ValueFromFeeRate(CFeeRate(AmountFromValue(0.1234))).get_real(), 12340.000);
    BOOST_CHECK_EQUAL(ValueFromFeeRate(CFeeRate(AmountFromValue(1234))).get_real(), 123400000.000);
    // ...using CFeeRate constructor with bytes 1000
    BOOST_CHECK_EQUAL(ValueFromFeeRate(CFeeRate(AmountFromValue(0.00001234), 1000)).get_real(), 1.234);
}

BOOST_AUTO_TEST_CASE(rpc_ban)
{
    BOOST_CHECK_NO_THROW(CallRPC(std::string("clearbanned")));

    UniValue r;
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban 127.0.0.0 add")));
    BOOST_CHECK_THROW(r = CallRPC(std::string("setban 127.0.0.0:8334")), std::runtime_error); //portnumber for setban not allowed
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    UniValue ar = r.get_array();
    UniValue o1 = ar[0].get_obj();
    UniValue adr = o1.find_value("address");
    BOOST_CHECK_EQUAL(adr.get_str(), "127.0.0.0/32");
    BOOST_CHECK_NO_THROW(CallRPC(std::string("setban 127.0.0.0 remove")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    BOOST_CHECK_EQUAL(ar.size(), 0U);

    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban 127.0.0.0/24 add 9907731200 true")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    o1 = ar[0].get_obj();
    adr = o1.find_value("address");
    int64_t banned_until{o1.find_value("banned_until").getInt<int64_t>()};
    BOOST_CHECK_EQUAL(adr.get_str(), "127.0.0.0/24");
    BOOST_CHECK_EQUAL(banned_until, 9907731200); // absolute time check

    BOOST_CHECK_NO_THROW(CallRPC(std::string("clearbanned")));

    auto now = 10'000s;
    SetMockTime(now);
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban 127.0.0.0/24 add 200")));
    SetMockTime(now += 2s);
    const int64_t time_remaining_expected{198};
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    o1 = ar[0].get_obj();
    adr = o1.find_value("address");
    banned_until = o1.find_value("banned_until").getInt<int64_t>();
    const int64_t ban_created{o1.find_value("ban_created").getInt<int64_t>()};
    const int64_t ban_duration{o1.find_value("ban_duration").getInt<int64_t>()};
    const int64_t time_remaining{o1.find_value("time_remaining").getInt<int64_t>()};
    BOOST_CHECK_EQUAL(adr.get_str(), "127.0.0.0/24");
    BOOST_CHECK_EQUAL(banned_until, time_remaining_expected + now.count());
    BOOST_CHECK_EQUAL(ban_duration, banned_until - ban_created);
    BOOST_CHECK_EQUAL(time_remaining, time_remaining_expected);

    // must throw an exception because 127.0.0.1 is in already banned subnet range
    BOOST_CHECK_THROW(r = CallRPC(std::string("setban 127.0.0.1 add")), std::runtime_error);

    BOOST_CHECK_NO_THROW(CallRPC(std::string("setban 127.0.0.0/24 remove")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    BOOST_CHECK_EQUAL(ar.size(), 0U);

    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban 127.0.0.0/255.255.0.0 add")));
    BOOST_CHECK_THROW(r = CallRPC(std::string("setban 127.0.1.1 add")), std::runtime_error);

    BOOST_CHECK_NO_THROW(CallRPC(std::string("clearbanned")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    BOOST_CHECK_EQUAL(ar.size(), 0U);


    BOOST_CHECK_THROW(r = CallRPC(std::string("setban test add")), std::runtime_error); //invalid IP

    //IPv6 tests
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban FE80:0000:0000:0000:0202:B3FF:FE1E:8329 add")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    o1 = ar[0].get_obj();
    adr = o1.find_value("address");
    BOOST_CHECK_EQUAL(adr.get_str(), "fe80::202:b3ff:fe1e:8329/128");

    BOOST_CHECK_NO_THROW(CallRPC(std::string("clearbanned")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban 2001:db8::/ffff:fffc:0:0:0:0:0:0 add")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    o1 = ar[0].get_obj();
    adr = o1.find_value("address");
    BOOST_CHECK_EQUAL(adr.get_str(), "2001:db8::/30");

    BOOST_CHECK_NO_THROW(CallRPC(std::string("clearbanned")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("setban 2001:4d48:ac57:400:cacf:e9ff:fe1d:9c63/128 add")));
    BOOST_CHECK_NO_THROW(r = CallRPC(std::string("listbanned")));
    ar = r.get_array();
    o1 = ar[0].get_obj();
    adr = o1.find_value("address");
    BOOST_CHECK_EQUAL(adr.get_str(), "2001:4d48:ac57:400:cacf:e9ff:fe1d:9c63/128");
}

BOOST_AUTO_TEST_CASE(rpc_convert_values_generatetoaddress)
{
    UniValue result;

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("generatetoaddress", {"101", "mkESjLZW66TmHhiFX8MCaBjrhZ543PPh9a"}));
    BOOST_CHECK_EQUAL(result[0].getInt<int>(), 101);
    BOOST_CHECK_EQUAL(result[1].get_str(), "mkESjLZW66TmHhiFX8MCaBjrhZ543PPh9a");

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("generatetoaddress", {"101", "mhMbmE2tE9xzJYCV9aNC8jKWN31vtGrguU"}));
    BOOST_CHECK_EQUAL(result[0].getInt<int>(), 101);
    BOOST_CHECK_EQUAL(result[1].get_str(), "mhMbmE2tE9xzJYCV9aNC8jKWN31vtGrguU");

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("generatetoaddress", {"1", "mkESjLZW66TmHhiFX8MCaBjrhZ543PPh9a", "9"}));
    BOOST_CHECK_EQUAL(result[0].getInt<int>(), 1);
    BOOST_CHECK_EQUAL(result[1].get_str(), "mkESjLZW66TmHhiFX8MCaBjrhZ543PPh9a");
    BOOST_CHECK_EQUAL(result[2].getInt<int>(), 9);

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("generatetoaddress", {"1", "mhMbmE2tE9xzJYCV9aNC8jKWN31vtGrguU", "9"}));
    BOOST_CHECK_EQUAL(result[0].getInt<int>(), 1);
    BOOST_CHECK_EQUAL(result[1].get_str(), "mhMbmE2tE9xzJYCV9aNC8jKWN31vtGrguU");
    BOOST_CHECK_EQUAL(result[2].getInt<int>(), 9);
}

BOOST_AUTO_TEST_CASE(rpc_convert_walletprocesspsbt_named_options)
{
    const std::string psbt{"opaque-psbt"};
    for (const std::string field : {"adjust_timelocks", "htlc_presign"}) {
        for (const std::string text : {"false", "true"}) {
            const UniValue named = RPCConvertNamedValues("walletprocesspsbt",
                {"psbt=" + psbt, "sign=false", "finalize=false", field + "=" + text});
            BOOST_CHECK_EQUAL(named["psbt"].get_str(), psbt);
            BOOST_CHECK_EQUAL(named["sign"].get_bool(), false);
            BOOST_CHECK_EQUAL(named["finalize"].get_bool(), false);
            BOOST_CHECK(named[field].isBool());
            if (named[field].isBool()) BOOST_CHECK_EQUAL(named[field].get_bool(), text == "true");
        }
        // JSON strings stay strings; conversion must not coerce a wrong type
        // into a valid Boolean or bypass the wallet's type checks.
        const UniValue wrong_type = RPCConvertNamedValues("walletprocesspsbt", {field + "=\"false\""});
        BOOST_CHECK(wrong_type[field].isStr());
        BOOST_CHECK_EQUAL(wrong_type[field].get_str(), "false");
        BOOST_CHECK_THROW(RPCConvertNamedValues("walletprocesspsbt", {field + "=not-json"}), std::runtime_error);
    }
    const std::string leaf = "{\"" + std::string(64, '1') + ":0\":0}";
    UniValue expected_leaf;
    BOOST_REQUIRE(expected_leaf.read(leaf));
    const UniValue named_leaf = RPCConvertNamedValues("walletprocesspsbt", {"p2mr_leaf=" + leaf});
    BOOST_CHECK(named_leaf["p2mr_leaf"].isObject());
    BOOST_CHECK_EQUAL(named_leaf["p2mr_leaf"].write(), expected_leaf.write());
    BOOST_CHECK(RPCConvertNamedValues("walletprocesspsbt", {"p2mr_leaf={}"})["p2mr_leaf"].isObject());
    BOOST_CHECK(RPCConvertNamedValues("walletprocesspsbt", {"p2mr_leaf=[]"})["p2mr_leaf"].isArray());
    BOOST_CHECK_THROW(RPCConvertNamedValues("walletprocesspsbt", {"p2mr_leaf=not-json"}), std::runtime_error);

    const std::string options = R"({"sign":false,"finalize":false,"adjust_timelocks":false,"htlc_presign":false,"p2mr_leaf":{}})";
    UniValue expected_options;
    BOOST_REQUIRE(expected_options.read(options));
    const UniValue positional = RPCConvertValues("walletprocesspsbt", {psbt, options});
    const UniValue named = RPCConvertNamedValues("walletprocesspsbt", {"psbt=" + psbt, "options=" + options});
    BOOST_CHECK_EQUAL(positional[0].get_str(), psbt);
    BOOST_CHECK_EQUAL(positional[1].write(), expected_options.write());
    BOOST_CHECK_EQUAL(named["psbt"].get_str(), psbt);
    BOOST_CHECK_EQUAL(named["options"].write(), expected_options.write());

    const UniValue legacy = RPCConvertValues("walletprocesspsbt", {psbt, "false", "ALL", "false", "false"});
    BOOST_CHECK_EQUAL(legacy[0].get_str(), psbt);
    BOOST_CHECK_EQUAL(legacy[1].get_bool(), false);
    BOOST_CHECK_EQUAL(legacy[2].get_str(), "ALL");
    BOOST_CHECK_EQUAL(legacy[3].get_bool(), false);
    BOOST_CHECK_EQUAL(legacy[4].get_bool(), false);
}

BOOST_AUTO_TEST_CASE(rpc_convert_string_alternative_of_multi_type_params)
{
    // dumptxoutset type|format, descriptorprocesspsbt options|sighashtype and
    // createmultisig options|address_type take a string or a JSON value at the
    // same position. Text that is not JSON must stay a string, as the
    // dumptxoutset help examples pass it; JSON values keep their types.
    const auto check_text = [](const std::string& method, const std::vector<std::string>& args, size_t idx) {
        BOOST_TEST_CONTEXT(method << " " << args.at(idx)) {
            UniValue positional;
            BOOST_CHECK_NO_THROW(positional = RPCConvertValues(method, args));
            BOOST_CHECK_EQUAL(positional.size(), args.size());
            BOOST_CHECK(positional[idx].isStr());
            if (positional[idx].isStr()) BOOST_CHECK_EQUAL(positional[idx].get_str(), args.at(idx));
        }
    };
    check_text("dumptxoutset", {"utxo.dat", "latest"}, 1);
    check_text("dumptxoutset", {"utxo.dat", "rollback"}, 1);
    check_text("descriptorprocesspsbt", {"psbt", "[]", "ALL"}, 2);
    check_text("descriptorprocesspsbt", {"psbt", "[]", "SINGLE|ANYONECANPAY"}, 2);
    check_text("createmultisig", {"1", "[]", "p2mr"}, 2);

    // JSON keeps its type: a JSON string, the Knots-compatible format array
    // with its show_header Boolean, and the options objects.
    BOOST_CHECK_EQUAL(RPCConvertValues("descriptorprocesspsbt", {"psbt", "[]", R"("ALL")"})[2].get_str(), "ALL");
    const UniValue knots = RPCConvertValues("dumptxoutset", {"utxo.dat", R"(["txid","vout"])", "false"});
    BOOST_CHECK(knots[1].isArray());
    BOOST_CHECK(knots[2].isBool());
    BOOST_CHECK(RPCConvertValues("dumptxoutset", {"utxo.dat", "[]", R"({"rollback":5})"})[2].isObject());
    BOOST_CHECK(RPCConvertValues("descriptorprocesspsbt", {"psbt", "[]", R"({"sighashtype":"ALL","finalize":false})"})[2].isObject());
    BOOST_CHECK(RPCConvertValues("createmultisig", {"1", "[]", R"({"address_type":"p2mr","sort":true})"})[2].isObject());
    BOOST_CHECK_THROW(RPCConvertValues("dumptxoutset", {"utxo.dat", "[]", "not-json"}), std::runtime_error);

    // Named forms: JSON values still parse and string parameters stay strings.
    // type|format is STR|ARR, so the format alias takes plain text as well.
    UniValue named_format;
    BOOST_CHECK_NO_THROW(named_format = RPCConvertNamedValues("dumptxoutset", {"path=utxo.dat", "format=latest"}));
    BOOST_CHECK(named_format["format"].isStr());
    if (named_format["format"].isStr()) BOOST_CHECK_EQUAL(named_format["format"].get_str(), "latest");
    const UniValue named = RPCConvertNamedValues("dumptxoutset", {"path=utxo.dat", "type=latest", "format=[]", "show_header=false"});
    BOOST_CHECK_EQUAL(named["type"].get_str(), "latest");
    BOOST_CHECK(named["format"].isArray());
    BOOST_CHECK(named["show_header"].isBool());
    BOOST_CHECK_EQUAL(RPCConvertNamedValues("descriptorprocesspsbt", {"psbt=x", "descriptors=[]", "sighashtype=ALL"})["sighashtype"].get_str(), "ALL");
    BOOST_CHECK_EQUAL(RPCConvertNamedValues("createmultisig", {"nrequired=1", "keys=[]", "address_type=p2mr"})["address_type"].get_str(), "p2mr");
}

BOOST_AUTO_TEST_CASE(rpc_convert_btx_rows_the_server_types)
{
    // The server takes a number, bool, object or array for each of these, so
    // btx-cli must parse the argument as JSON instead of sending a string.
    // positional=false: a key inside an options object, set with -named.
    struct Row {
        const char* method;
        int index;
        const char* name;
        bool positional;
    };
    const Row rows[]{
        {"bridge_buildegressbatchtx", 1, "descriptors", true},
        {"bridge_buildegressbatchtx", 2, "proof_receipts", true},
        {"bridge_buildegressbatchtx", 3, "recipients", true},
        {"bridge_buildegressbatchtx", 4, "options", true},
        {"bridge_buildegressstatement", 0, "recipients", true},
        {"bridge_buildegressstatement", 1, "options", true},
        {"bridge_buildingressbatchtx", 1, "intents", true},
        {"bridge_buildingressbatchtx", 2, "reserve_outputs", true},
        {"bridge_buildingressbatchtx", 3, "options", true},
        {"bridge_buildingressstatement", 0, "intents", true},
        {"bridge_buildingressstatement", 1, "options", true},
        {"buildhtlcclaim", 5, "min_confirmations", false},
        {"createconsolidationtx", 1, "fee_ceiling", false},
        {"createconsolidationtx", 1, "lock_unspents", false},
        {"createconsolidationtx", 1, "max_inputs", false},
        {"createconsolidationtx", 1, "minconf", false},
        {"createconsolidationtx", 1, "plan", false},
        {"createexchangebatch", 1, "fee_ceiling", false},
        {"createexchangebatch", 1, "fee_rate", false},
        {"createexchangebatch", 1, "lock_unspents", false},
        {"createexchangebatch", 1, "minconf", false},
        {"deriveexchangeaddress", 1, "account", false},
        {"deriveexchangeaddress", 1, "branch", false},
        {"estimateconsolidationfee", 0, "fee_ceiling", false},
        {"estimateconsolidationfee", 0, "max_inputs", false},
        {"estimateconsolidationfee", 0, "minconf", false},
        {"estimateconsolidationfee", 0, "plan", false},
        {"finalizeexternalsign", 2, "sign", false},
        {"importdepositpool", 1, "rescan", false},
        {"listdepositutxos", 0, "include_change", false},
        {"listdepositutxos", 0, "include_spent", false},
        {"listdepositutxos", 0, "maxconf", false},
        {"listdepositutxos", 0, "min_amount", false},
        {"listdepositutxos", 0, "min_confirmations", false},
        {"listdepositutxos", 0, "minconf", false},
        {"planconsolidation", 0, "batch_size", false},
        {"planconsolidation", 0, "fee_ceiling", false},
        {"planconsolidation", 0, "max_inputs", false},
        {"planconsolidation", 0, "min_confirmations", false},
        {"planconsolidation", 0, "minconf", false},
        {"planconsolidation", 0, "minimum_input_value", false},
        {"planconsolidation", 0, "target_utxo_count", false},
        {"prepareexternalsign", 1, "sign", false},
        {"signbountyclaim", 0, "options", true},
        {"submitbountyclaim", 0, "options", true},
        {"submitbountyfunding", 0, "options", true},
        {"verifymatmulserviceproof", 3, "include_local_registry_status", true},
        {"verifymatmulserviceproofs", 1, "include_local_registry_status", true},
        {"walletprocesspsbt", 1, "allow_late_claim", false},
        {"walletprocesspsbt", 1, "allow_unconfirmed_funding", false},
        {"walletprocesspsbt", 1, "min_confirmations", false},
        {"z_exportviewingkey", 1, "allow_sensitive", true},
        {"z_finalizepsbt", 1, "broadcast", true},
        {"z_fundpsbt", 0, "amount", true},
        {"z_fundpsbt", 2, "fee", true},
        {"z_fundpsbt", 3, "options", true},
        {"z_planshieldfunds", 0, "amount", true},
        {"z_planshieldfunds", 2, "fee", true},
        {"z_planshieldfunds", 3, "options", true},
        {"z_recoverstrandednote", 2, "fee", true},
        {"z_recoverstrandednote", 3, "verbose", true},
        {"z_recoverstrandednote", 4, "conf_target", true},
        {"z_revokeaddress", 1, "fee", true},
        {"z_rotateaddress", 1, "fee", true},
        {"z_shieldfunds", 3, "options", true},
        {"z_sweeptotransparent", 1, "max_notes", true},
        {"z_sweeptotransparent", 2, "fee", true},
        {"z_sweeptotransparent", 3, "dry_run", true},
        {"z_sweeptotransparent", 4, "minconf", true},
        {"z_sweeptotransparent", 5, "conf_target", true},
    };
    for (const Row& row : rows) {
        BOOST_TEST_CONTEXT(row.method << " " << row.name) {
            const UniValue named = RPCConvertNamedValues(row.method, {std::string{row.name} + "=1"});
            BOOST_CHECK(named[row.name].isNum());
            if (row.positional) {
                std::vector<std::string> args(row.index, "null");
                args.emplace_back("1");
                const UniValue positional = RPCConvertValues(row.method, args);
                BOOST_CHECK(positional[row.index].isNum());
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(rpc_convert_p2mr_psbt_remaining_rows)
{
    // adjust_timelocks and p2mr_leaf convert in every RPC that takes them,
    // positionally and by name.
    const std::string leaf = "{\"" + std::string(64, '1') + ":0\":0}";
    UniValue expected_leaf;
    BOOST_REQUIRE(expected_leaf.read(leaf));

    for (const std::string text : {"false", "true"}) {
        BOOST_TEST_CONTEXT(text) {
            const UniValue wallet = RPCConvertValues("signrawtransactionwithwallet", {"00", "[]", "ALL", text});
            BOOST_CHECK(wallet[1].isArray());
            BOOST_CHECK_EQUAL(wallet[2].get_str(), "ALL");
            BOOST_CHECK(wallet[3].isBool());
            if (wallet[3].isBool()) BOOST_CHECK_EQUAL(wallet[3].get_bool(), text == "true");
            const UniValue wallet_named = RPCConvertNamedValues("signrawtransactionwithwallet", {"hexstring=00", "adjust_timelocks=" + text});
            BOOST_CHECK(wallet_named["adjust_timelocks"].isBool());

            const UniValue key = RPCConvertValues("signrawtransactionwithkey", {"00", "[]", "[]", "ALL", text});
            BOOST_CHECK(key[1].isArray());
            BOOST_CHECK(key[2].isArray());
            BOOST_CHECK_EQUAL(key[3].get_str(), "ALL");
            BOOST_CHECK(key[4].isBool());
            if (key[4].isBool()) BOOST_CHECK_EQUAL(key[4].get_bool(), text == "true");
            const UniValue key_named = RPCConvertNamedValues("signrawtransactionwithkey", {"hexstring=00", "privkeys=[]", "adjust_timelocks=" + text});
            BOOST_CHECK(key_named["adjust_timelocks"].isBool());
        }
    }
    BOOST_CHECK_THROW(RPCConvertNamedValues("signrawtransactionwithwallet", {"adjust_timelocks=not-json"}), std::runtime_error);
    BOOST_CHECK_THROW(RPCConvertValues("signrawtransactionwithkey", {"00", "[]", "[]", "ALL", "not-json"}), std::runtime_error);

    const UniValue update = RPCConvertValues("utxoupdatepsbt", {"psbt", "[]", "[]", leaf});
    BOOST_CHECK(update[1].isArray());
    BOOST_CHECK(update[2].isArray());
    BOOST_CHECK(update[3].isObject());
    BOOST_CHECK_EQUAL(update[3].write(), expected_leaf.write());
    BOOST_CHECK(RPCConvertNamedValues("utxoupdatepsbt", {"psbt=x", "p2mr_leaf=" + leaf})["p2mr_leaf"].isObject());

    const UniValue descriptor = RPCConvertNamedValues("descriptorprocesspsbt", {"psbt=x", "descriptors=[]", "p2mr_leaf=" + leaf});
    BOOST_CHECK(descriptor["descriptors"].isArray());
    BOOST_CHECK(descriptor["p2mr_leaf"].isObject());
    BOOST_CHECK_EQUAL(descriptor["p2mr_leaf"].write(), expected_leaf.write());
    BOOST_CHECK_THROW(RPCConvertNamedValues("descriptorprocesspsbt", {"p2mr_leaf=not-json"}), std::runtime_error);

    // Unchanged: index 2 of descriptorprocesspsbt is still the options object,
    // and the walletprocesspsbt rows still apply.
    const std::string options = R"({"sighashtype":"ALL","p2mr_leaf":{}})";
    BOOST_CHECK(RPCConvertValues("descriptorprocesspsbt", {"psbt", "[]", options})[2].isObject());
    BOOST_CHECK(RPCConvertNamedValues("walletprocesspsbt", {"p2mr_leaf=" + leaf})["p2mr_leaf"].isObject());
    BOOST_CHECK(RPCConvertNamedValues("walletprocesspsbt", {"adjust_timelocks=true"})["adjust_timelocks"].isBool());
}

BOOST_AUTO_TEST_CASE(rpc_convert_include_sensitive_rows)
{
    // include_sensitive is a Boolean in z_listunspent (index 3, like
    // include_watchonly before it) and in z_viewtransaction (index 1),
    // positionally and by name.
    const std::string txid(64, 'a');
    for (const std::string text : {"false", "true"}) {
        BOOST_TEST_CONTEXT(text) {
            UniValue positional;
            BOOST_CHECK_NO_THROW(positional = RPCConvertValues("z_listunspent", {"1", "9999999", "false", text}));
            BOOST_CHECK_EQUAL(positional.size(), 4U);
            BOOST_CHECK(positional[0].isNum());
            BOOST_CHECK(positional[2].isBool());
            BOOST_CHECK(positional[3].isBool());
            if (positional[3].isBool()) BOOST_CHECK_EQUAL(positional[3].get_bool(), text == "true");
            const UniValue named = RPCConvertNamedValues("z_listunspent", {"include_sensitive=" + text});
            BOOST_CHECK(named["include_sensitive"].isBool());
            if (named["include_sensitive"].isBool()) BOOST_CHECK_EQUAL(named["include_sensitive"].get_bool(), text == "true");
            UniValue view;
            BOOST_CHECK_NO_THROW(view = RPCConvertValues("z_viewtransaction", {txid, text}));
            BOOST_CHECK_EQUAL(view.size(), 2U);
            BOOST_CHECK(view[0].isStr());
            BOOST_CHECK(view[1].isBool());
            if (view[1].isBool()) BOOST_CHECK_EQUAL(view[1].get_bool(), text == "true");
            const UniValue view_named = RPCConvertNamedValues("z_viewtransaction", {"txid=" + txid, "include_sensitive=" + text});
            BOOST_CHECK(view_named["txid"].isStr());
            BOOST_CHECK(view_named["include_sensitive"].isBool());
            if (view_named["include_sensitive"].isBool()) BOOST_CHECK_EQUAL(view_named["include_sensitive"].get_bool(), text == "true");
        }
    }
    BOOST_CHECK_THROW(RPCConvertValues("z_listunspent", {"1", "9999999", "false", "not-json"}), std::runtime_error);
    BOOST_CHECK_THROW(RPCConvertNamedValues("z_listunspent", {"include_sensitive=not-json"}), std::runtime_error);
    BOOST_CHECK_THROW(RPCConvertValues("z_viewtransaction", {txid, "not-json"}), std::runtime_error);
    BOOST_CHECK_THROW(RPCConvertNamedValues("z_viewtransaction", {"include_sensitive=not-json"}), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(rpc_convert_sendall_preferred_pq_algo_stays_text)
{
    // preferred_pq_algo is a string option (ml_dsa_44 or slh_dsa_128s). send,
    // fundrawtransaction and walletcreatefundedpsbt have no row for it, so by
    // name sendall passes it on as text too, as typed.
    for (const std::string algo : {"ml_dsa_44", "slh_dsa_128s", R"("ml_dsa_44")"}) {
        BOOST_TEST_CONTEXT(algo) {
            UniValue named;
            BOOST_CHECK_NO_THROW(named = RPCConvertNamedValues("sendall", {R"(recipients=["addr"])", "preferred_pq_algo=" + algo}));
            BOOST_CHECK(named["recipients"].isArray());
            BOOST_CHECK(named["preferred_pq_algo"].isStr());
            if (named["preferred_pq_algo"].isStr()) BOOST_CHECK_EQUAL(named["preferred_pq_algo"].get_str(), algo);
            const UniValue send = RPCConvertNamedValues("send", {"preferred_pq_algo=" + algo});
            BOOST_CHECK(send["preferred_pq_algo"].isStr());
            if (send["preferred_pq_algo"].isStr()) BOOST_CHECK_EQUAL(send["preferred_pq_algo"].get_str(), algo);
        }
    }

    // Unchanged: the options object at index 4, by position and by name, and
    // the typed options next to preferred_pq_algo.
    const std::string options = R"({"preferred_pq_algo":"ml_dsa_44","add_to_wallet":false})";
    const UniValue positional = RPCConvertValues("sendall", {R"(["addr"])", "null", "unset", "null", options});
    BOOST_CHECK(positional[0].isArray());
    BOOST_CHECK(positional[4].isObject());
    BOOST_CHECK_EQUAL(positional[4]["preferred_pq_algo"].get_str(), "ml_dsa_44");
    BOOST_CHECK(RPCConvertNamedValues("sendall", {"options=" + options})["options"].isObject());
    const UniValue typed = RPCConvertNamedValues("sendall", {"add_to_wallet=false", "send_max=true", "include_watching=false", "fee_rate=1.5"});
    BOOST_CHECK(typed["add_to_wallet"].isBool());
    BOOST_CHECK(typed["send_max"].isBool());
    BOOST_CHECK(typed["include_watching"].isBool());
    BOOST_CHECK(typed["fee_rate"].isNum());
}

BOOST_AUTO_TEST_CASE(rpc_convert_values_pq_wallet_methods)
{
    UniValue result;

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("exportpqkey", {"btx1pqaddress", "slh-dsa-shake-128s"}));
    BOOST_CHECK_EQUAL(result[0].get_str(), "btx1pqaddress");
    BOOST_CHECK_EQUAL(result[1].get_str(), "slh-dsa-shake-128s");

    const std::string pq_keys{"[\"aaaaaaaa\",\"pk_slh(bbbbbbbb)\"]"};
    BOOST_CHECK_NO_THROW(result = RPCConvertValues("addpqmultisigaddress", {"2", pq_keys, "pq-msig", "true"}));
    BOOST_CHECK_EQUAL(result[0].getInt<int>(), 2);
    BOOST_CHECK(result[1].isArray());
    BOOST_CHECK_EQUAL(result[1].size(), 2U);
    BOOST_CHECK_EQUAL(result[1][0].get_str(), "aaaaaaaa");
    BOOST_CHECK_EQUAL(result[1][1].get_str(), "pk_slh(bbbbbbbb)");
    BOOST_CHECK_EQUAL(result[2].get_str(), "pq-msig");
    BOOST_CHECK_EQUAL(result[3].get_bool(), true);

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("backupwalletbundle", {"/tmp/bundle", "wallet-pass", "false"}));
    BOOST_REQUIRE_EQUAL(result.size(), 3U);
    BOOST_CHECK_EQUAL(result[0].get_str(), "/tmp/bundle");
    BOOST_CHECK_EQUAL(result[1].get_str(), "wallet-pass");
    BOOST_CHECK_EQUAL(result[2].get_bool(), false);

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("backupwalletbundlearchive", {"/tmp/w.bundle.btx", "archive-pass", "wallet-pass", "true"}));
    BOOST_REQUIRE_EQUAL(result.size(), 4U);
    BOOST_CHECK_EQUAL(result[0].get_str(), "/tmp/w.bundle.btx");
    BOOST_CHECK_EQUAL(result[1].get_str(), "archive-pass");
    BOOST_CHECK_EQUAL(result[2].get_str(), "wallet-pass");
    BOOST_CHECK_EQUAL(result[3].get_bool(), true);

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("exportwalletbundle", {"/tmp/w.btxwallet.json", "wallet-pass", "1700000000"}));
    BOOST_REQUIRE_EQUAL(result.size(), 3U);
    BOOST_CHECK_EQUAL(result[0].get_str(), "/tmp/w.btxwallet.json");
    BOOST_CHECK_EQUAL(result[1].get_str(), "wallet-pass");
    BOOST_CHECK_EQUAL(result[2].getInt<int64_t>(), 1700000000);

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("importwalletbundle", {"/tmp/w.btxwallet.json", "false"}));
    BOOST_REQUIRE_EQUAL(result.size(), 2U);
    BOOST_CHECK_EQUAL(result[0].get_str(), "/tmp/w.btxwallet.json");
    BOOST_CHECK_EQUAL(result[1].get_bool(), false);

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("restorewalletbundle", {"webwallet", "/tmp/w.btxwallet.json", "true", "false"}));
    BOOST_REQUIRE_EQUAL(result.size(), 4U);
    BOOST_CHECK_EQUAL(result[0].get_str(), "webwallet");
    BOOST_CHECK_EQUAL(result[1].get_str(), "/tmp/w.btxwallet.json");
    BOOST_CHECK_EQUAL(result[2].get_bool(), true);
    BOOST_CHECK_EQUAL(result[3].get_bool(), false);

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("restorewalletbundlearchive", {"testwallet", "/tmp/w.bundle.btx", "archive-pass", "false"}));
    BOOST_REQUIRE_EQUAL(result.size(), 4U);
    BOOST_CHECK_EQUAL(result[0].get_str(), "testwallet");
    BOOST_CHECK_EQUAL(result[1].get_str(), "/tmp/w.bundle.btx");
    BOOST_CHECK_EQUAL(result[2].get_str(), "archive-pass");
    BOOST_CHECK_EQUAL(result[3].get_bool(), false);

    const std::string pq_master_seeds{R"(["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"])"};
    BOOST_CHECK_NO_THROW(result = RPCConvertValues("importdescriptors", {"[]", "[]", pq_master_seeds}));
    BOOST_REQUIRE_EQUAL(result.size(), 3U);
    BOOST_CHECK(result[0].isArray());
    BOOST_CHECK(result[1].isArray());
    BOOST_CHECK(result[2].isArray());
    BOOST_CHECK_EQUAL(result[2].size(), 1U);
}

BOOST_AUTO_TEST_CASE(rpc_convert_values_btx_mining_methods)
{
    UniValue result;

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("getdifficultyhealth", {"960"}));
    BOOST_REQUIRE_EQUAL(result.size(), 1U);
    BOOST_CHECK_EQUAL(result[0].getInt<int>(), 960);

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("getmatmulchallengeprofile", {"1", "0.25", "0.75", "2", "35"}));
    BOOST_REQUIRE_EQUAL(result.size(), 5U);
    BOOST_CHECK_CLOSE(result[0].get_real(), 1.0, 0.0001);
    BOOST_CHECK_CLOSE(result[1].get_real(), 0.25, 0.0001);
    BOOST_CHECK_CLOSE(result[2].get_real(), 0.75, 0.0001);
    BOOST_CHECK_EQUAL(result[3].getInt<int>(), 2);
    BOOST_CHECK_CLOSE(result[4].get_real(), 35.0, 0.0001);

    const std::string challenge{R"({"kind":"matmul_service_challenge_v1"})"};
    BOOST_CHECK_NO_THROW(result = RPCConvertValues("solvematmulservicechallenge", {challenge, "500000", "250", "4"}));
    BOOST_REQUIRE_EQUAL(result.size(), 4U);
    BOOST_CHECK(result[0].isObject());
    BOOST_CHECK_EQUAL(result[0]["kind"].get_str(), "matmul_service_challenge_v1");
    BOOST_CHECK_EQUAL(result[1].getInt<int64_t>(), 500000);
    BOOST_CHECK_EQUAL(result[2].getInt<int64_t>(), 250);
    BOOST_CHECK_EQUAL(result[3].getInt<int>(), 4);

    const std::string proofs{R"([{"challenge":{"kind":"matmul_service_challenge_v1"},"nonce64_hex":"0000000000000000","digest_hex":"0000000000000000000000000000000000000000000000000000000000000000"}])"};
    BOOST_CHECK_NO_THROW(result = RPCConvertValues("verifymatmulserviceproofs", {proofs, "false"}));
    BOOST_REQUIRE_EQUAL(result.size(), 2U);
    BOOST_CHECK(result[0].isArray());
    BOOST_CHECK_EQUAL(result[0][0]["challenge"]["kind"].get_str(), "matmul_service_challenge_v1");
    BOOST_CHECK_EQUAL(result[1].get_bool(), false);

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("clearmintedattestation", {"199295"}));
    BOOST_REQUIRE_EQUAL(result.size(), 1U);
    BOOST_CHECK_EQUAL(result[0].getInt<int>(), 199295);
    BOOST_CHECK(result[0].isNum());

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("clearmintedattestation", {"199290", "199295"}));
    BOOST_REQUIRE_EQUAL(result.size(), 2U);
    BOOST_CHECK_EQUAL(result[0].getInt<int>(), 199290);
    BOOST_CHECK_EQUAL(result[1].getInt<int>(), 199295);

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("offerattestedutxosnapshot", {"utxo.dat", "utxo.manifest", "1048576"}));
    BOOST_REQUIRE_EQUAL(result.size(), 3U);
    BOOST_CHECK_EQUAL(result[0].get_str(), "utxo.dat");
    BOOST_CHECK_EQUAL(result[1].get_str(), "utxo.manifest");
    BOOST_CHECK_EQUAL(result[2].getInt<int>(), 1048576);

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("fetchattestedutxosnapshot", {"utxo.dat", "utxo.manifest", "00", "3", "120000"}));
    BOOST_REQUIRE_EQUAL(result.size(), 5U);
    BOOST_CHECK_EQUAL(result[0].get_str(), "utxo.dat");
    BOOST_CHECK_EQUAL(result[1].get_str(), "utxo.manifest");
    BOOST_CHECK_EQUAL(result[2].get_str(), "00");
    BOOST_CHECK_EQUAL(result[3].getInt<int>(), 3);
    BOOST_CHECK_EQUAL(result[4].getInt<int64_t>(), 120000);
}

BOOST_AUTO_TEST_CASE(rpc_convert_values_model_operator_requests)
{
    for (const std::string method : {"setmodelprofile", "setmodelmirror"}) {
        const std::string request = R"({"profile":"custom","storage_bytes":"4MiB","publisher_id":"publisher","keep_latest":2,"idempotency_key":"retry=key/01","automatic_spend_atoms":0})";
        UniValue expected;
        BOOST_REQUIRE(expected.read(request));
        const UniValue positional = RPCConvertValues(method, {" \t" + request + "\n"});
        const UniValue named = RPCConvertNamedValues(method, {"request=" + request});
        BOOST_REQUIRE_EQUAL(positional.size(), 1U);
        BOOST_CHECK(positional[0].isObject());
        BOOST_CHECK(named["request"].isObject());
        BOOST_CHECK_EQUAL(positional[0].write(), expected.write());
        BOOST_CHECK_EQUAL(named["request"].write(), expected.write());
        if (positional[0].isObject()) {
            BOOST_CHECK_EQUAL(positional[0]["idempotency_key"].get_str(), "retry=key/01");
        }
        BOOST_CHECK(RPCConvertValues(method, {"{}"})[0].isObject());
        BOOST_CHECK(RPCConvertNamedValues(method, {"request={}"})["request"].isObject());
        BOOST_CHECK(RPCConvertValues(method, {}).empty());
        BOOST_CHECK(RPCConvertNamedValues(method, {}).empty());

        // Only objects are converted. Bare profile presets and all other text
        // retain their original type, leaving validation to the helper.
        for (const std::string text : {"personal", "infrastructure", "mirror", "custom",
                                      "", "null", "true", "1", "[]", "[{}]", "\"custom\"", "{invalid"}) {
            const UniValue value = RPCConvertValues(method, {text});
            const UniValue arg = RPCConvertNamedValues(method, {"request=" + text});
            BOOST_CHECK(value[0].isStr());
            BOOST_CHECK(arg["request"].isStr());
            BOOST_CHECK_EQUAL(value[0].get_str(), text);
            BOOST_CHECK_EQUAL(arg["request"].get_str(), text);
        }
    }
}

BOOST_AUTO_TEST_CASE(rpc_convert_values_bridge_methods)
{
    UniValue result;

    const std::string recovery_options{R"({"track_pending":false,"refund_fee":0.00010000})"};
    BOOST_CHECK_NO_THROW(result = RPCConvertValues(
        "bridge_submitunshieldtx",
        {"deadbeef", "0123", "1", "2.50000000", recovery_options}));
    BOOST_REQUIRE_EQUAL(result.size(), 5U);
    BOOST_CHECK_EQUAL(result[2].getInt<int>(), 1);
    BOOST_CHECK_CLOSE(result[3].get_real(), 2.5, 0.0001);
    BOOST_CHECK(result[4].isObject());
    BOOST_CHECK_EQUAL(result[4]["track_pending"].get_bool(), false);
    BOOST_CHECK_CLOSE(result[4]["refund_fee"].get_real(), 0.0001, 0.0001);

    const std::string import_options{R"({"recover_now":false,"refund_fee":0.00010000})"};
    BOOST_CHECK_NO_THROW(result = RPCConvertValues(
        "bridge_importpending",
        {"deadbeef", "0123", "2", "5.00000000", import_options}));
    BOOST_REQUIRE_EQUAL(result.size(), 5U);
    BOOST_CHECK_EQUAL(result[2].getInt<int>(), 2);
    BOOST_CHECK_CLOSE(result[3].get_real(), 5.0, 0.0001);
    BOOST_CHECK(result[4].isObject());
    BOOST_CHECK_EQUAL(result[4]["recover_now"].get_bool(), false);

    BOOST_CHECK_NO_THROW(result = RPCConvertValues("bridge_recoverpending", {"0123", "7", "true"}));
    BOOST_REQUIRE_EQUAL(result.size(), 3U);
    BOOST_CHECK_EQUAL(result[1].getInt<int>(), 7);
    BOOST_CHECK_EQUAL(result[2].get_bool(), true);

    const std::string archive_list_options{R"({"max_archive_height":250,"completion_txid":"0123"})"};
    BOOST_CHECK_NO_THROW(result = RPCConvertValues("bridge_listarchive", {archive_list_options}));
    BOOST_REQUIRE_EQUAL(result.size(), 1U);
    BOOST_CHECK(result[0].isObject());
    BOOST_CHECK_EQUAL(result[0]["max_archive_height"].getInt<int>(), 250);
    BOOST_CHECK_EQUAL(result[0]["completion_txid"].get_str(), "0123");

    const std::string archive_prune_options{
        R"({"funding_txid":"abcd","funding_vout":3,"dry_run":true,"force":false})"};
    BOOST_CHECK_NO_THROW(result = RPCConvertValues("bridge_prunearchive", {archive_prune_options}));
    BOOST_REQUIRE_EQUAL(result.size(), 1U);
    BOOST_CHECK(result[0].isObject());
    BOOST_CHECK_EQUAL(result[0]["funding_txid"].get_str(), "abcd");
    BOOST_CHECK_EQUAL(result[0]["funding_vout"].getInt<int>(), 3);
    BOOST_CHECK_EQUAL(result[0]["dry_run"].get_bool(), true);
    BOOST_CHECK_EQUAL(result[0]["force"].get_bool(), false);

    const std::string reserve_deltas{
        R"([{"l2_id":"01","reserve_delta":7},{"l2_id":"02","reserve_delta":-7}])"};
    const std::string reserve_outputs{
        R"([{"address":"btxs1example","amount":3.5}])"};
    const std::string rebalance_options{R"({"settlement_window":288,"fee":0.00020000})"};
    BOOST_CHECK_NO_THROW(result = RPCConvertValues(
        "bridge_submitrebalancetx",
        {reserve_deltas, reserve_outputs, rebalance_options}));
    BOOST_REQUIRE_EQUAL(result.size(), 3U);
    BOOST_CHECK(result[0].isArray());
    BOOST_CHECK(result[1].isArray());
    BOOST_CHECK(result[2].isObject());
    BOOST_CHECK_EQUAL(result[2]["settlement_window"].getInt<int>(), 288);

    UniValue named_result;
    BOOST_CHECK_NO_THROW(named_result = RPCConvertNamedValues(
        "bridge_listarchive",
        {R"(options={"max_archive_height":251,"completion_txid":"abcd"})"}));
    BOOST_CHECK(named_result.isObject());
    BOOST_CHECK_EQUAL(named_result["options"]["max_archive_height"].getInt<int>(), 251);
    BOOST_CHECK_EQUAL(named_result["options"]["completion_txid"].get_str(), "abcd");

    BOOST_CHECK_NO_THROW(named_result = RPCConvertNamedValues(
        "bridge_prunearchive",
        {R"(options={"all":true,"force":true})"}));
    BOOST_CHECK(named_result.isObject());
    BOOST_CHECK_EQUAL(named_result["options"]["all"].get_bool(), true);
    BOOST_CHECK_EQUAL(named_result["options"]["force"].get_bool(), true);
}

BOOST_AUTO_TEST_CASE(rpc_convert_modelindex_endpoints_are_strings)
{
    // These RPCs declare STR, so preserve endpoint/identity bytes even when
    // they resemble JSON. Ordinary shell quoting does not add JSON quotes.
    const std::vector<std::string> endpoints{
        "127.0.0.1:29447", "[::1]:29447", "index.example.invalid:29447",
        "peer=label", "1234", "true", "null", "{}", "[]", R"("quoted")", "",
    };
    for (const std::string method : {"addmodelindex", "removemodelindex"}) {
        for (const auto& endpoint : endpoints) {
            const auto check_string = [&](const auto& convert) {
                UniValue value;
                BOOST_CHECK_NO_THROW(value = convert());
                BOOST_CHECK(value.isStr());
                if (value.isStr()) BOOST_CHECK_EQUAL(value.get_str(), endpoint);
            };
            check_string([&] { return RPCConvertValues(method, {endpoint})[0]; });
            check_string([&] { return RPCConvertNamedValues(method, {"endpoint=" + endpoint})["endpoint"]; });
        }
    }

    // Adjacent object/union conversions keep their existing behavior.
    const auto search = RPCConvertValues("searchmodels", {R"({"scope":"LOCAL"})"});
    BOOST_REQUIRE(search[0].isObject());
    BOOST_CHECK_EQUAL(search[0]["scope"].get_str(), "LOCAL");
    const auto host = RPCConvertNamedValues("hostmodel", {"path=model.safetensors", R"(options={"publish":false})"});
    BOOST_REQUIRE(host["options"].isObject());
    BOOST_CHECK(!host["options"]["publish"].get_bool());
    const auto get = RPCConvertValues("getmodel", {"btx://fixture", "plan"});
    BOOST_REQUIRE(get[1].isStr());
    BOOST_CHECK_EQUAL(get[1].get_str(), "plan");
}

BOOST_AUTO_TEST_CASE(rpc_convert_values_generatemodel_options)
{
    const std::string options{R"({"prompt":"hello=BTX \"quoted\"","max_new_tokens":8})"};
    UniValue expected;
    BOOST_REQUIRE(expected.read(options));
    for (const std::string id : {"btx://model/example", "123", "{\"literal\":true}"}) {
        const UniValue positional = RPCConvertValues("generatemodel", {id, options});
        BOOST_REQUIRE_EQUAL(positional.size(), 2U);
        BOOST_CHECK_EQUAL(positional[0].get_str(), id);
        BOOST_CHECK(positional[1].isObject());
        BOOST_CHECK_EQUAL(positional[1].write(), expected.write());

        const UniValue named = RPCConvertNamedValues("generatemodel", {"id=" + id, "opts=" + options});
        BOOST_CHECK_EQUAL(named["id"].get_str(), id);
        BOOST_CHECK(named["opts"].isObject());
        BOOST_CHECK_EQUAL(named["opts"].write(), expected.write());

        BOOST_CHECK_EQUAL(RPCConvertValues("generatemodel", {id})[0].get_str(), id);
        BOOST_CHECK_EQUAL(RPCConvertNamedValues("generatemodel", {"id=" + id})["id"].get_str(), id);
    }
}

BOOST_AUTO_TEST_CASE(rpc_convert_values_generatemodel_invalid_options)
{
    for (const std::string invalid : {"{", "plain prompt", "{\"prompt\":}"}) {
        BOOST_CHECK_THROW(RPCConvertValues("generatemodel", {"id", invalid}), std::runtime_error);
        BOOST_CHECK_THROW(RPCConvertNamedValues("generatemodel", {"id=id", "opts=" + invalid}), std::runtime_error);
    }
    // Generic JSON conversion retains the type; the RPC server enforces OBJ.
    for (const std::string other : {"[]", "true", "7", "\"prompt\""}) {
        UniValue expected;
        BOOST_REQUIRE(expected.read(other));
        BOOST_CHECK_EQUAL(RPCConvertValues("generatemodel", {"id", other})[1].write(), expected.write());
        BOOST_CHECK_EQUAL(RPCConvertNamedValues("generatemodel", {"opts=" + other})["opts"].write(), expected.write());
    }
}

BOOST_AUTO_TEST_CASE(rpc_convert_model_identity_labels_are_literal)
{
    // Labels are strings, including text which also happens to be valid JSON.
    const std::vector<std::string> labels{
        "sunny-label", "true", "123", "null", R"({"team":"btx"})", "[1,2]",
        R"("quoted")", "", "sunny river=\xE5\x90\x8D",
    };
    for (const std::string& label : labels) {
        BOOST_TEST_CONTEXT(label) {
            UniValue positional;
            BOOST_CHECK_NO_THROW(positional = RPCConvertValues("createmodelidentity", {label}));
            BOOST_CHECK_EQUAL(positional.size(), 1U);
            if (positional.size() == 1) {
                BOOST_CHECK(positional[0].isStr());
                if (positional[0].isStr()) BOOST_CHECK_EQUAL(positional[0].get_str(), label);
            }
            UniValue named;
            BOOST_CHECK_NO_THROW(named = RPCConvertNamedValues("createmodelidentity", {"label=" + label}));
            BOOST_CHECK(named.exists("label"));
            if (named.exists("label")) {
                BOOST_CHECK(named["label"].isStr());
                if (named["label"].isStr()) BOOST_CHECK_EQUAL(named["label"].get_str(), label);
            }
        }
    }
    BOOST_CHECK(RPCConvertValues("createmodelidentity", {}).empty());
    BOOST_CHECK(RPCConvertNamedValues("createmodelidentity", {}).empty());
    // Do not disable JSON conversion for unrelated typed arguments.
    BOOST_CHECK(RPCConvertValues("removemodelrule", {"3"})[0].isNum());
    BOOST_CHECK(RPCConvertValues("setmodelpolicy", {R"({"preserve_rare":false})"})[0].isObject());
}

BOOST_AUTO_TEST_CASE(rpc_convert_values_modelnet_methods)
{
    BOOST_CHECK_NO_THROW(RPCConvertValues("getmodel", {"btx://x", "{\"mode\":\"plan\",\"retrieval_policy\":\"FREE_ONLY\"}"}));
    BOOST_CHECK(RPCConvertValues("getmodel", {"btx://x", "{\"mode\":\"plan\"}"})[1].isObject());
    BOOST_CHECK(RPCConvertValues("preparemodelfunding", {"{\"amount_atoms\":1}"})[0].isObject());
    BOOST_CHECK(RPCConvertValues("setmodelpolicy", {"{\"preserve_rare\":false}"})[0].isObject());
    BOOST_CHECK(RPCConvertValues("importmodelcontacts", {"[\"127.0.0.1:8443\"]"})[0].isArray());
    BOOST_CHECK(RPCConvertValues("removemodelrule", {"3"})[0].isNum());
    BOOST_CHECK(RPCConvertValues("inspectbountytransaction", {"{}"})[0].isObject());
    BOOST_CHECK(RPCConvertValues("preparebountyclaim", {"{}"})[0].isObject());
    BOOST_CHECK(RPCConvertValues("preparebountyaward", {"{}"})[0].isObject());
    BOOST_CHECK(RPCConvertValues("inspectbountyaward", {"{}"})[0].isObject());
    BOOST_CHECK(RPCConvertValues("preparebountyrefund", {"{}"})[0].isObject());
    BOOST_CHECK(RPCConvertValues("signbountyfunding", {"{}"})[0].isObject());

    // hostmodel options is an object. A JSON object string is parsed for that
    // parameter only. An arbitrary string stays a string, and a string
    // parameter whose text looks like JSON is not treated as an object.
    const UniValue host_pos = RPCConvertValues("hostmodel", {"/tmp/model.safetensors", R"({"publish":false})"});
    BOOST_CHECK(host_pos[0].isStr());
    BOOST_CHECK(host_pos[1].isObject());
    BOOST_CHECK_EQUAL(host_pos[1]["publish"].get_bool(), false);
    const UniValue host_plain = RPCConvertValues("hostmodel", {"/tmp/model.safetensors", "publish-false"});
    BOOST_CHECK(host_plain[1].isStr());
    BOOST_CHECK_EQUAL(host_plain[1].get_str(), "publish-false");
    const UniValue host_array = RPCConvertValues("hostmodel", {"/tmp/model.safetensors", "[]"});
    BOOST_CHECK(host_array[1].isStr());
    const UniValue host_path_json = RPCConvertValues("hostmodel", {R"({"publish":false})"});
    BOOST_CHECK(host_path_json[0].isStr());
    const UniValue host_named = RPCConvertNamedValues("hostmodel", {R"(path=/tmp/model.safetensors)", R"(options={"publish":false})"});
    BOOST_CHECK(host_named["options"].isObject());
    BOOST_CHECK_EQUAL(host_named["options"]["publish"].get_bool(), false);
    const UniValue host_named_plain = RPCConvertNamedValues("hostmodel", {R"(options=not-an-object)"});
    BOOST_CHECK(host_named_plain["options"].isStr());

    const UniValue receipt = RPCConvertValues("verifycomputereceipt", {R"({"type":"ComputeReceipt"})"});
    BOOST_CHECK(receipt[0].isObject());
    BOOST_CHECK_EQUAL(receipt[0]["type"].get_str(), "ComputeReceipt");
}

BOOST_AUTO_TEST_CASE(rpc_convert_values_model_search_text_or_object)
{
    // Search accepts text or a query object. JSON-looking text must stay text.
    const std::vector<std::string> text_queries{
        "", "llama 70m", "70", "true", "null", R"(["llama"])", "{not-json", R"("llama")", "text=llama",
    };
    const std::vector<std::string> object_queries{"{}", R"({"text":"llama","limit":5})"};
    for (const auto* method : {"searchmodels", "searchpublishers", "searchcollections"}) {
        BOOST_TEST_CONTEXT(method) {
            BOOST_CHECK_EQUAL(RPCConvertValues(method, {}).size(), 0U);
            BOOST_CHECK_EQUAL(RPCConvertNamedValues(method, {}).size(), 0U);
            for (const auto& query : text_queries) {
                BOOST_TEST_CONTEXT(query) {
                    UniValue positional;
                    UniValue named;
                    BOOST_CHECK_NO_THROW(positional = RPCConvertValues(method, {query}));
                    BOOST_CHECK_NO_THROW(named = RPCConvertNamedValues(method, {"query=" + query}));
                    BOOST_CHECK_EQUAL(positional.size(), 1U);
                    BOOST_CHECK(named.exists("query"));
                    if (positional.size() == 1) {
                        BOOST_CHECK(positional[0].isStr());
                        if (positional[0].isStr()) BOOST_CHECK_EQUAL(positional[0].get_str(), query);
                    }
                    if (named.exists("query")) {
                        BOOST_CHECK(named["query"].isStr());
                        if (named["query"].isStr()) BOOST_CHECK_EQUAL(named["query"].get_str(), query);
                    }
                }
            }
            for (const auto& query : object_queries) {
                const UniValue positional = RPCConvertValues(method, {query});
                const UniValue named = RPCConvertNamedValues(method, {"query=" + query});
                BOOST_CHECK(positional[0].isObject());
                BOOST_CHECK(named["query"].isObject());
                BOOST_CHECK_EQUAL(positional[0].write(), query);
                BOOST_CHECK_EQUAL(named["query"].write(), query);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(rpc_convert_model_plane_request_objects)
{
    // The server types "request" of these RPCs as an object. btx-cli must send
    // a JSON object as an object (setcloudstorage refuses a string), while a
    // plain id or other text stays a string for the handlers that take one.
    const char* const methods[]{
        "acceptbountyappointment", "approvebountyaward", "cancelbountyevaluation", "commitbountysubmission",
        "createagentmandate", "createbountychallenge", "createbountydraft", "deletebountydraft",
        "freezebountyfundinground", "getagentactivity", "getagentmandate", "getbounty", "getbountyaward",
        "getbountycapabilities", "getbountydraft", "getbountyeconomy", "getbountyevaluationjob",
        "getbountyevents", "getbountyfunding", "getbountysubmission", "getbountyterms", "getcloudstorageinfo",
        "getmodelbounties", "getmodelchannel", "getmodelevents", "getmodeleventsequence", "getmodelmirror",
        "getmodelprofile", "getmodelwatch", "getmodelwatchactions", "listbountychallenges", "listbountydrafts",
        "listbountyevaluations", "listbountyevaluators", "listbountysubmissions", "listmodelchannels",
        "listmodelwatches", "modelsecurity", "nominatebountyevaluator", "observemodelchannel", "pledgebounty",
        "preparebountyevaluation", "proposebountyaward", "publishbounty", "publishbountyevaluation",
        "reservemandate", "resolvebountychallenge", "revealbountysubmission", "revisebounty",
        "revokeagentmandate", "runbountyevaluation", "searchbounties", "setcloudstorage", "testcloudstorage",
        "unwatchbounty", "unwatchmodel", "updatebountydraft", "validatebountyterms", "waitformodelevent",
        "watchbounty", "watchmodel", "watchmodelcollection", "watchmodelpublisher", "watchmodelquery",
        "withdrawbountypledge", "withdrawbountysubmission",
    };
    const std::string object{R"({"endpoint":"http://127.0.0.1:9","bucket":"b"})"};
    for (const char* method : methods) {
        BOOST_TEST_CONTEXT(method) {
            const UniValue positional = RPCConvertValues(method, {object});
            const UniValue named = RPCConvertNamedValues(method, {"request=" + object});
            BOOST_CHECK(positional[0].isObject());
            BOOST_CHECK(named["request"].isObject());
            BOOST_CHECK_EQUAL(positional[0].write(), object);
            for (const std::string text : {"b3f1c0de", "70", R"(["x"])", "{not-json"}) {
                const UniValue p = RPCConvertValues(method, {text});
                const UniValue n = RPCConvertNamedValues(method, {"request=" + text});
                BOOST_CHECK(p[0].isStr() && p[0].get_str() == text);
                BOOST_CHECK(n["request"].isStr() && n["request"].get_str() == text);
            }
        }
    }
    const UniValue lab = RPCConvertValues("lab035", {"lab035.git.digest", R"({"kind":"blob"})"});
    BOOST_CHECK(lab[0].isStr());
    BOOST_CHECK(lab[1].isObject());
    BOOST_CHECK(RPCConvertValues("lab035", {"lab035.git.digest", "{not-json"})[1].isStr());

    // These feed queries are read only as an object; the helper ignores a
    // string query and answers with the defaults. Other text stays text.
    for (const char* method : {"getmodelfeed", "getreleasefeed", "getfundablemodels", "getrecentlyunlockedmodels"}) {
        BOOST_TEST_CONTEXT(method) {
            BOOST_CHECK(RPCConvertValues(method, {R"({"limit":5})"})[0].isObject());
            BOOST_CHECK(RPCConvertNamedValues(method, {R"(query={"limit":5})"})["query"].isObject());
            BOOST_CHECK(RPCConvertValues(method, {"NETWORK"})[0].isStr());
            BOOST_CHECK(RPCConvertNamedValues(method, {"query=NETWORK"})["query"].isStr());
        }
    }
}

BOOST_AUTO_TEST_CASE(rpc_convert_bcp1_package_string_or_object)
{
    const std::string pkg_obj{R"({"format":"BTXPSBT","psbt":"cHNidP8BA"})"};
    for (const char* method : {"prepareexternalsign", "getsigningdigests", "finalizeexternalsign"}) {
        BOOST_TEST_CONTEXT(method) {
            const UniValue positional = RPCConvertValues(method, {pkg_obj});
            const UniValue named = RPCConvertNamedValues(method, {"package=" + pkg_obj});
            BOOST_CHECK(positional[0].isObject());
            BOOST_CHECK(named["package"].isObject());
            for (const std::string text : {"cHNidP8BA", "02000000", "70"}) {
                const UniValue p = RPCConvertValues(method, {text});
                const UniValue n = RPCConvertNamedValues(method, {"package=" + text});
                BOOST_CHECK(p[0].isStr() && p[0].get_str() == text);
                BOOST_CHECK(n["package"].isStr() && n["package"].get_str() == text);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(rpc_getblockstats_calculate_percentiles_by_weight)
{
    int64_t total_weight = 200;
    std::vector<std::pair<CAmount, int64_t>> feerates;
    feerates.reserve(200);
    CAmount result[NUM_GETBLOCKSTATS_PERCENTILES] = { 0 };

    for (int64_t i = 0; i < 100; i++) {
        feerates.emplace_back(1 ,1);
    }

    for (int64_t i = 0; i < 100; i++) {
        feerates.emplace_back(2 ,1);
    }

    CalculatePercentilesByWeight(result, feerates, total_weight);
    BOOST_CHECK_EQUAL(result[0], 1);
    BOOST_CHECK_EQUAL(result[1], 1);
    BOOST_CHECK_EQUAL(result[2], 1);
    BOOST_CHECK_EQUAL(result[3], 2);
    BOOST_CHECK_EQUAL(result[4], 2);

    // Test with more pairs, and two pairs overlapping 2 percentiles.
    total_weight = 100;
    CAmount result2[NUM_GETBLOCKSTATS_PERCENTILES] = { 0 };
    feerates.clear();

    feerates.emplace_back(1, 9);
    feerates.emplace_back(2 , 16); //10th + 25th percentile
    feerates.emplace_back(4 ,50); //50th + 75th percentile
    feerates.emplace_back(5 ,10);
    feerates.emplace_back(9 ,15);  // 90th percentile

    CalculatePercentilesByWeight(result2, feerates, total_weight);

    BOOST_CHECK_EQUAL(result2[0], 2);
    BOOST_CHECK_EQUAL(result2[1], 2);
    BOOST_CHECK_EQUAL(result2[2], 4);
    BOOST_CHECK_EQUAL(result2[3], 4);
    BOOST_CHECK_EQUAL(result2[4], 9);

    // Same test as above, but one of the percentile-overlapping pairs is split in 2.
    total_weight = 100;
    CAmount result3[NUM_GETBLOCKSTATS_PERCENTILES] = { 0 };
    feerates.clear();

    feerates.emplace_back(1, 9);
    feerates.emplace_back(2 , 11); // 10th percentile
    feerates.emplace_back(2 , 5); // 25th percentile
    feerates.emplace_back(4 ,50); //50th + 75th percentile
    feerates.emplace_back(5 ,10);
    feerates.emplace_back(9 ,15); // 90th percentile

    CalculatePercentilesByWeight(result3, feerates, total_weight);

    BOOST_CHECK_EQUAL(result3[0], 2);
    BOOST_CHECK_EQUAL(result3[1], 2);
    BOOST_CHECK_EQUAL(result3[2], 4);
    BOOST_CHECK_EQUAL(result3[3], 4);
    BOOST_CHECK_EQUAL(result3[4], 9);

    // Test with one transaction spanning all percentiles.
    total_weight = 104;
    CAmount result4[NUM_GETBLOCKSTATS_PERCENTILES] = { 0 };
    feerates.clear();

    feerates.emplace_back(1, 100);
    feerates.emplace_back(2, 1);
    feerates.emplace_back(3, 1);
    feerates.emplace_back(3, 1);
    feerates.emplace_back(999999, 1);

    CalculatePercentilesByWeight(result4, feerates, total_weight);

    for (int64_t i = 0; i < NUM_GETBLOCKSTATS_PERCENTILES; i++) {
        BOOST_CHECK_EQUAL(result4[i], 1);
    }
}

// Make sure errors are triggered appropriately if parameters have the same names.
BOOST_AUTO_TEST_CASE(check_dup_param_names)
{
    enum ParamType { POSITIONAL, NAMED, NAMED_ONLY };
    auto make_rpc = [](std::vector<std::tuple<std::string, ParamType>> param_names) {
        std::vector<RPCArg> params;
        std::vector<RPCArg> options;
        auto push_options = [&] { if (!options.empty()) params.emplace_back(strprintf("options%i", params.size()), RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Optional::OMITTED, "", std::move(options)); };
        for (auto& [param_name, param_type] : param_names) {
            if (param_type == POSITIONAL) {
                push_options();
                params.emplace_back(std::move(param_name), RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "description");
            } else {
                options.emplace_back(std::move(param_name), RPCArg::Type::NUM, RPCArg::Optional::OMITTED, "description", RPCArgOptions{.also_positional = param_type == NAMED});
            }
        }
        push_options();
        return RPCHelpMan{"method_name", "description", params, RPCResults{}, RPCExamples{""}};
    };

    // No errors if parameter names are unique.
    make_rpc({{"p1", POSITIONAL}, {"p2", POSITIONAL}});
    make_rpc({{"p1", POSITIONAL}, {"p2", NAMED}});
    make_rpc({{"p1", POSITIONAL}, {"p2", NAMED_ONLY}});
    make_rpc({{"p1", NAMED}, {"p2", POSITIONAL}});
    make_rpc({{"p1", NAMED}, {"p2", NAMED}});
    make_rpc({{"p1", NAMED}, {"p2", NAMED_ONLY}});
    make_rpc({{"p1", NAMED_ONLY}, {"p2", POSITIONAL}});
    make_rpc({{"p1", NAMED_ONLY}, {"p2", NAMED}});
    make_rpc({{"p1", NAMED_ONLY}, {"p2", NAMED_ONLY}});

    // Error if parameters names are duplicates, unless one parameter is
    // positional and the other is named and .also_positional is true.
    BOOST_CHECK_THROW(make_rpc({{"p1", POSITIONAL}, {"p1", POSITIONAL}}), NonFatalCheckError);
    make_rpc({{"p1", POSITIONAL}, {"p1", NAMED}});
    BOOST_CHECK_THROW(make_rpc({{"p1", POSITIONAL}, {"p1", NAMED_ONLY}}), NonFatalCheckError);
    make_rpc({{"p1", NAMED}, {"p1", POSITIONAL}});
    BOOST_CHECK_THROW(make_rpc({{"p1", NAMED}, {"p1", NAMED}}), NonFatalCheckError);
    BOOST_CHECK_THROW(make_rpc({{"p1", NAMED}, {"p1", NAMED_ONLY}}), NonFatalCheckError);
    BOOST_CHECK_THROW(make_rpc({{"p1", NAMED_ONLY}, {"p1", POSITIONAL}}), NonFatalCheckError);
    BOOST_CHECK_THROW(make_rpc({{"p1", NAMED_ONLY}, {"p1", NAMED}}), NonFatalCheckError);
    BOOST_CHECK_THROW(make_rpc({{"p1", NAMED_ONLY}, {"p1", NAMED_ONLY}}), NonFatalCheckError);

    // Make sure duplicate aliases are detected too.
    BOOST_CHECK_THROW(make_rpc({{"p1", POSITIONAL}, {"p2|p1", NAMED_ONLY}}), NonFatalCheckError);
}

BOOST_AUTO_TEST_CASE(help_example)
{
    // test different argument types
    const RPCArgList& args = {{"foo", "bar"}, {"b", true}, {"n", 1}};
    BOOST_CHECK_EQUAL(HelpExampleCliNamed("test", args), "> btx-cli -named test foo=bar b=true n=1\n");
    BOOST_CHECK_EQUAL(HelpExampleRpcNamed("test", args), "> curl --user myusername --data-binary '{\"jsonrpc\": \"2.0\", \"id\": \"curltest\", \"method\": \"test\", \"params\": {\"foo\":\"bar\",\"b\":true,\"n\":1}}' -H 'content-type: application/json' http://127.0.0.1:19334/\n");

    // test shell escape
    BOOST_CHECK_EQUAL(HelpExampleCliNamed("test", {{"foo", "b'ar"}}), "> btx-cli -named test foo='b'''ar'\n");
    BOOST_CHECK_EQUAL(HelpExampleCliNamed("test", {{"foo", "b\"ar"}}), "> btx-cli -named test foo='b\"ar'\n");
    BOOST_CHECK_EQUAL(HelpExampleCliNamed("test", {{"foo", "b ar"}}), "> btx-cli -named test foo='b ar'\n");

    // test object params
    UniValue obj_value(UniValue::VOBJ);
    obj_value.pushKV("foo", "bar");
    obj_value.pushKV("b", false);
    obj_value.pushKV("n", 1);
    BOOST_CHECK_EQUAL(HelpExampleCliNamed("test", {{"name", obj_value}}), "> btx-cli -named test name='{\"foo\":\"bar\",\"b\":false,\"n\":1}'\n");
    BOOST_CHECK_EQUAL(HelpExampleRpcNamed("test", {{"name", obj_value}}), "> curl --user myusername --data-binary '{\"jsonrpc\": \"2.0\", \"id\": \"curltest\", \"method\": \"test\", \"params\": {\"name\":{\"foo\":\"bar\",\"b\":false,\"n\":1}}}' -H 'content-type: application/json' http://127.0.0.1:19334/\n");

    // test array params
    UniValue arr_value(UniValue::VARR);
    arr_value.push_back("bar");
    arr_value.push_back(false);
    arr_value.push_back(1);
    BOOST_CHECK_EQUAL(HelpExampleCliNamed("test", {{"name", arr_value}}), "> btx-cli -named test name='[\"bar\",false,1]'\n");
    BOOST_CHECK_EQUAL(HelpExampleRpcNamed("test", {{"name", arr_value}}), "> curl --user myusername --data-binary '{\"jsonrpc\": \"2.0\", \"id\": \"curltest\", \"method\": \"test\", \"params\": {\"name\":[\"bar\",false,1]}}' -H 'content-type: application/json' http://127.0.0.1:19334/\n");

    // test types don't matter for shell
    BOOST_CHECK_EQUAL(HelpExampleCliNamed("foo", {{"arg", true}}), HelpExampleCliNamed("foo", {{"arg", "true"}}));

    // test types matter for Rpc
    BOOST_CHECK_NE(HelpExampleRpcNamed("foo", {{"arg", true}}), HelpExampleRpcNamed("foo", {{"arg", "true"}}));
}

static void CheckRpc(const std::vector<RPCArg>& params, const UniValue& args, RPCHelpMan::RPCMethodImpl test_impl)
{
    auto null_result{RPCResult{RPCResult::Type::NONE, "", "None"}};
    const RPCHelpMan rpc{"dummy", "dummy description", params, null_result, RPCExamples{""}, test_impl};
    JSONRPCRequest req;
    req.params = args;

    rpc.HandleRequest(req);
}

BOOST_AUTO_TEST_CASE(rpc_arg_helper)
{
    constexpr bool DEFAULT_BOOL = true;
    constexpr auto DEFAULT_STRING = "default";
    constexpr uint64_t DEFAULT_UINT64_T = 3;

    //! Parameters with which the RPCHelpMan is instantiated
    const std::vector<RPCArg> params{
        // Required arg
        {"req_int", RPCArg::Type::NUM, RPCArg::Optional::NO, ""},
        {"req_str", RPCArg::Type::STR, RPCArg::Optional::NO, ""},
        // Default arg
        {"def_uint64_t", RPCArg::Type::NUM, RPCArg::Default{DEFAULT_UINT64_T}, ""},
        {"def_string", RPCArg::Type::STR, RPCArg::Default{DEFAULT_STRING}, ""},
        {"def_bool", RPCArg::Type::BOOL, RPCArg::Default{DEFAULT_BOOL}, ""},
        // Optional arg without default
        {"opt_double", RPCArg::Type::NUM, RPCArg::Optional::OMITTED, ""},
        {"opt_string", RPCArg::Type::STR, RPCArg::Optional::OMITTED, ""}
    };

    //! Check that `self.Arg` returns the same value as the `request.params` accessors
    RPCHelpMan::RPCMethodImpl check_positional = [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue {
            BOOST_CHECK_EQUAL(self.Arg<int>("req_int"), request.params[0].getInt<int>());
            BOOST_CHECK_EQUAL(self.Arg<std::string>("req_str"), request.params[1].get_str());
            BOOST_CHECK_EQUAL(self.Arg<uint64_t>("def_uint64_t"), request.params[2].isNull() ? DEFAULT_UINT64_T : request.params[2].getInt<uint64_t>());
            BOOST_CHECK_EQUAL(self.Arg<std::string>("def_string"), request.params[3].isNull() ? DEFAULT_STRING : request.params[3].get_str());
            BOOST_CHECK_EQUAL(self.Arg<bool>("def_bool"), request.params[4].isNull() ? DEFAULT_BOOL : request.params[4].get_bool());
            if (!request.params[5].isNull()) {
                BOOST_CHECK_EQUAL(self.MaybeArg<double>("opt_double").value(), request.params[5].get_real());
            } else {
                BOOST_CHECK(!self.MaybeArg<double>("opt_double"));
            }
            if (!request.params[6].isNull()) {
                BOOST_CHECK(self.MaybeArg<std::string>("opt_string"));
                BOOST_CHECK_EQUAL(*self.MaybeArg<std::string>("opt_string"), request.params[6].get_str());
            } else {
                BOOST_CHECK(!self.MaybeArg<std::string>("opt_string"));
            }
            return UniValue{};
        };
    CheckRpc(params, UniValue{JSON(R"([5, "hello", null, null, null, null, null])")}, check_positional);
    CheckRpc(params, UniValue{JSON(R"([5, "hello", 4, "test", true, 1.23, "world"])")}, check_positional);
}

BOOST_AUTO_TEST_CASE(rpc_control_method_classifier)
{
    BOOST_CHECK(IsRpcControlMethod("stop"));
    BOOST_CHECK(IsRpcControlMethod("uptime"));
    BOOST_CHECK(IsRpcControlMethod("getrpcinfo"));
    BOOST_CHECK(IsRpcControlMethod("help"));
    BOOST_CHECK(IsRpcControlMethod("getmemoryinfo"));
    BOOST_CHECK(!IsRpcControlMethod("getblockchaininfo"));
    BOOST_CHECK(!IsRpcControlMethod("getblocktemplate"));
    BOOST_CHECK(!IsRpcControlMethod(""));
    BOOST_CHECK_EQUAL(*PeekJsonRpcMethod(
                          R"({"jsonrpc":"1.0","id":"x","method":"stop","params":[]})"),
                      "stop");
    BOOST_CHECK_EQUAL(*PeekJsonRpcMethod(
                          R"({"method":"uptime"})"),
                      "uptime");
    BOOST_CHECK_EQUAL(*PeekJsonRpcMethod(
                          R"({"jsonrpc":"1.0","id":"x","method":"getrpcinfo")"),
                      "getrpcinfo");
    BOOST_CHECK(!PeekJsonRpcMethod(R"([{"method":"stop"}])"));
    BOOST_CHECK(!PeekJsonRpcMethod(""));
    // Nested params must not classify the control lane (truncated body).
    BOOST_CHECK(!PeekJsonRpcMethod(
        R"({"params":{"method":"stop"},"id":1)"));
    BOOST_CHECK_EQUAL(*PeekJsonRpcMethod(
                          R"({"params":{"method":"getblockchaininfo"},"method":"stop")"),
                      "stop");
}

static bool RpcErrorContains(const std::runtime_error& e, std::string_view needle)
{
    return std::string_view{e.what()}.find(needle) != std::string_view::npos;
}

static CKey MakeTestKey()
{
    CKey key;
    key.MakeNewKey(/*fCompressed=*/true);
    BOOST_REQUIRE(key.IsValid());
    return key;
}

BOOST_AUTO_TEST_CASE(clearmintedattestation_rpc_binding)
{
    struct Reset {
        ~Reset() { node::matmul_trusted::ResetForTest(); }
    } reset;

    BOOST_CHECK_EXCEPTION(
        CallRPC("clearmintedattestation"),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return RpcErrorContains(e, "not configured");
        });

    const CKey signer{MakeTestKey()};
    const CKey other{MakeTestKey()};
    const uint256 chain{uint256{uint8_t{1}}};
    const uint256 context{uint256{uint8_t{2}}};

    {
        matmul::trusted::StoreConfig config;
        config.chain_id = chain;
        config.replay_authority_context = context;
        config.trusted_signers = {other.GetPubKey(), signer.GetPubKey()};
        config.threshold = 1;
        std::string error;
        BOOST_REQUIRE(node::matmul_trusted::Configure(
            std::move(config), /*trusted_mirror=*/true,
            /*serve=*/true, std::chrono::milliseconds{10}, error));
        BOOST_CHECK(!node::matmul_trusted::HasLocalSigner());
        BOOST_CHECK_EXCEPTION(
            CallRPC("clearmintedattestation 50"),
            std::runtime_error,
            [](const std::runtime_error& e) {
                return RpcErrorContains(e, "local attestation signer");
            });
        node::matmul_trusted::ResetForTest();
    }

    matmul::trusted::StoreConfig config;
    config.chain_id = chain;
    config.replay_authority_context = context;
    config.trusted_signers = {signer.GetPubKey(), other.GetPubKey()};
    config.threshold = 2;
    config.local_signer = signer;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false,
        /*serve=*/true, std::chrono::milliseconds{10}, error));

    const uint256 hash_a{(HashWriter{} << uint64_t{1}).GetHash()};
    const uint256 hash_b{(HashWriter{} << uint64_t{2}).GetHash()};
    BOOST_REQUIRE(node::matmul_trusted::SignAuthoritative(hash_a, 50) ==
                  matmul::trusted::AddResult::Accepted);
    BOOST_CHECK(node::matmul_trusted::LocalMintedHash(50) == hash_a);

    UniValue cleared;
    BOOST_REQUIRE_NO_THROW(cleared = CallRPC("clearmintedattestation 50"));
    BOOST_CHECK_EQUAL(cleared["cleared"].getInt<int>(), 1);
    BOOST_CHECK_EQUAL(cleared["from_height"].getInt<int>(), 50);
    BOOST_CHECK_EQUAL(cleared["to_height"].getInt<int>(), 50);
    BOOST_CHECK(!node::matmul_trusted::LocalMintedHash(50).has_value());
    BOOST_CHECK(node::matmul_trusted::SignAuthoritative(hash_b, 50) ==
                matmul::trusted::AddResult::Accepted);

    BOOST_REQUIRE(node::matmul_trusted::SignAuthoritative(hash_a, 51) ==
                  matmul::trusted::AddResult::Accepted);
    BOOST_REQUIRE_NO_THROW(cleared = CallRPC("clearmintedattestation 50 51"));
    BOOST_CHECK_EQUAL(cleared["cleared"].getInt<int>(), 2);
    BOOST_CHECK_EQUAL(cleared["from_height"].getInt<int>(), 50);
    BOOST_CHECK_EQUAL(cleared["to_height"].getInt<int>(), 51);

    BOOST_CHECK_EXCEPTION(
        CallRPC("clearmintedattestation 51 50"),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return RpcErrorContains(e, "end_height must be >= height");
        });
    BOOST_CHECK_EXCEPTION(
        CallRPC("clearmintedattestation 0 256"),
        std::runtime_error,
        [](const std::runtime_error& e) {
            return RpcErrorContains(e, "may not exceed 256");
        });
    BOOST_REQUIRE_NO_THROW(cleared = CallRPC("clearmintedattestation 0 255"));
    BOOST_CHECK_EQUAL(cleared["from_height"].getInt<int>(), 0);
    BOOST_CHECK_EQUAL(cleared["to_height"].getInt<int>(), 255);

    const CBlockIndex* tip;
    {
        LOCK(cs_main);
        tip = Assert(m_node.chainman)->ActiveTip();
        BOOST_REQUIRE(tip);
    }
    BOOST_REQUIRE(node::matmul_trusted::SignAuthoritative(
                      tip->GetBlockHash(), tip->nHeight) ==
                  matmul::trusted::AddResult::Accepted);
    BOOST_REQUIRE_NO_THROW(cleared = CallRPC("clearmintedattestation"));
    BOOST_CHECK_EQUAL(cleared["cleared"].getInt<int>(), 1);
    BOOST_CHECK_EQUAL(cleared["from_height"].getInt<int>(), tip->nHeight);
    BOOST_CHECK_EQUAL(cleared["to_height"].getInt<int>(), tip->nHeight);
    BOOST_CHECK(!node::matmul_trusted::LocalMintedHash(tip->nHeight).has_value());
}

static bool WarningsMentionStale(const UniValue& warnings)
{
    const std::string needle{"is_stale"};
    if (warnings.isArray()) {
        for (size_t i = 0; i < warnings.size(); ++i) {
            if (warnings[i].get_str().find(needle) != std::string::npos) return true;
            if (warnings[i].get_str().find("stale") != std::string::npos) return true;
        }
        return false;
    }
    if (warnings.isStr()) {
        return warnings.get_str().find("stale") != std::string::npos;
    }
    return false;
}

BOOST_AUTO_TEST_CASE(getblockcount_stale_header_tower_does_not_change_numeric)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    CBlockIndex* tip;
    CBlockIndex* original_best;
    {
        LOCK(cs_main);
        tip = chainman.ActiveTip();
        BOOST_REQUIRE(tip);
        original_best = chainman.m_best_header;
    }

    CBlockIndex fake;
    uint256 fake_hash{uint256{uint8_t{9}}};
    fake.phashBlock = &fake_hash;
    fake.pprev = tip;
    fake.nHeight = tip->nHeight + 20;
    fake.nChainWork = tip->nChainWork;

    UniValue numeric;
    UniValue verbose;
    UniValue info;
    {
        LOCK(cs_main);
        chainman.SetBestHeader(&fake);
        numeric = CallRPC("getblockcount");
        verbose = CallRPC("getblockcount true");
        info = CallRPC("getblockchaininfo");
        chainman.SetBestHeader(original_best);
    }

    BOOST_CHECK(numeric.isNum());
    BOOST_CHECK_EQUAL(numeric.getInt<int>(), tip->nHeight);
    BOOST_REQUIRE(verbose.isObject());
    BOOST_CHECK_EQUAL(verbose["blocks"].getInt<int>(), tip->nHeight);
    BOOST_CHECK_EQUAL(verbose["behind_best_header"].getInt<int>(), 20);
    BOOST_CHECK(verbose["is_stale"].get_bool());
    BOOST_CHECK(!verbose["competing_heavier_header"].get_bool());
    BOOST_REQUIRE(info.isObject());
    BOOST_CHECK(info["is_stale"].get_bool());
    BOOST_CHECK_EQUAL(info["behind_best_header"].getInt<int>(), 20);
    BOOST_CHECK(WarningsMentionStale(info["warnings"]));
}

BOOST_AUTO_TEST_CASE(getblockchaininfo_not_stale_for_small_linear_header_gap)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    CBlockIndex* tip;
    CBlockIndex* original_best;
    {
        LOCK(cs_main);
        tip = chainman.ActiveTip();
        BOOST_REQUIRE(tip);
        original_best = chainman.m_best_header;
    }

    CBlockIndex fake;
    uint256 fake_hash{uint256{uint8_t{3}}};
    fake.phashBlock = &fake_hash;
    fake.pprev = tip;
    fake.nHeight = tip->nHeight + 3;
    fake.nChainWork = tip->nChainWork;

    UniValue info;
    {
        LOCK(cs_main);
        chainman.SetBestHeader(&fake);
        info = CallRPC("getblockchaininfo");
        chainman.SetBestHeader(original_best);
    }
    BOOST_CHECK_EQUAL(info["behind_best_header"].getInt<int>(), 3);
    BOOST_CHECK(!info["is_stale"].get_bool());
}

BOOST_AUTO_TEST_CASE(getblockchaininfo_stale_on_competing_heavier_header)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    CBlockIndex* tip;
    CBlockIndex* original_best;
    {
        LOCK(cs_main);
        tip = chainman.ActiveTip();
        BOOST_REQUIRE(tip);
        original_best = chainman.m_best_header;
    }

    CBlockIndex fake;
    uint256 fake_hash{uint256{uint8_t{11}}};
    fake.phashBlock = &fake_hash;
    fake.pprev = tip->pprev;
    fake.nHeight = tip->nHeight;
    fake.nChainWork = tip->nChainWork + arith_uint256{1000};
    // adv5-followup a / V6: is_stale on a heavier COMPETING header requires it
    // to be REAL (a body we hold, or authenticated work) -- a header-only spam
    // twin must not flip the settlement-safety signal. Give the fake a body.
    fake.nStatus = BLOCK_HAVE_DATA;

    UniValue verbose;
    UniValue info;
    {
        LOCK(cs_main);
        chainman.SetBestHeader(&fake);
        verbose = CallRPC("getblockcount true");
        info = CallRPC("getblockchaininfo");
        chainman.SetBestHeader(original_best);
    }
    BOOST_CHECK(verbose["is_stale"].get_bool());
    BOOST_CHECK(verbose["competing_heavier_header"].get_bool());
    BOOST_CHECK(info["is_stale"].get_bool());
    BOOST_CHECK(info["competing_heavier_header"].get_bool());
    BOOST_CHECK(WarningsMentionStale(info["warnings"]));
}

static bool WarningsMentionNeedle(const UniValue& warnings, std::string_view needle)
{
    if (warnings.isArray()) {
        for (size_t i = 0; i < warnings.size(); ++i) {
            if (warnings[i].get_str().find(std::string{needle}) != std::string::npos) {
                return true;
            }
        }
        return false;
    }
    if (warnings.isStr()) {
        return warnings.get_str().find(std::string{needle}) != std::string::npos;
    }
    return false;
}

BOOST_AUTO_TEST_CASE(getblockchaininfo_better_work_twin_blocked_by_local_commitment)
{
    struct Reset {
        ~Reset() { node::matmul_trusted::ResetForTest(); }
    } reset;

    ChainstateManager& chainman = *Assert(m_node.chainman);
    CBlockIndex* tip;
    CBlockIndex* original_claimed;
    {
        LOCK(cs_main);
        tip = chainman.ActiveTip();
        BOOST_REQUIRE(tip);
        original_claimed = chainman.m_best_claimed_header;
    }

    UniValue idle{CallRPC("getblockchaininfo")};
    BOOST_CHECK(!idle["better_work_twin_blocked_by_local_commitment"].get_bool());

    const CKey signer{MakeTestKey()};
    const CKey other{MakeTestKey()};
    matmul::trusted::StoreConfig config;
    config.chain_id = uint256{uint8_t{1}};
    config.replay_authority_context = uint256{uint8_t{2}};
    config.trusted_signers = {signer.GetPubKey(), other.GetPubKey()};
    config.threshold = 2;
    config.local_signer = signer;
    std::string error;
    BOOST_REQUIRE(node::matmul_trusted::Configure(
        std::move(config), /*trusted_mirror=*/false,
        /*serve=*/true, std::chrono::milliseconds{10}, error));
    BOOST_REQUIRE(node::matmul_trusted::SignAuthoritative(
                      tip->GetBlockHash(), tip->nHeight) ==
                  matmul::trusted::AddResult::Accepted);

    CBlockIndex fake;
    uint256 fake_hash{uint256{uint8_t{12}}};
    fake.phashBlock = &fake_hash;
    fake.pprev = tip->pprev;
    fake.nHeight = tip->nHeight;
    fake.nChainWork = tip->nChainWork + arith_uint256{1000};

    {
        LOCK(cs_main);
        chainman.m_best_claimed_header = &fake;
    }
    const UniValue info{CallRPC("getblockchaininfo")};
    const UniValue mining{CallRPC("getmininginfo")};
    {
        LOCK(cs_main);
        chainman.m_best_claimed_header = original_claimed;
    }

    BOOST_CHECK(info["better_work_twin_blocked_by_local_commitment"].get_bool());
    BOOST_REQUIRE(info.exists("better_work_twin_local_commitment"));
    BOOST_CHECK_EQUAL(
        info["better_work_twin_local_commitment"]["fork_height"].getInt<int>(),
        tip->nHeight);
    BOOST_CHECK_EQUAL(
        info["better_work_twin_local_commitment"]["local_committed_hash"].get_str(),
        tip->GetBlockHash().GetHex());
    BOOST_CHECK_EQUAL(
        info["better_work_twin_local_commitment"]["better_work_twin_hash"].get_str(),
        fake_hash.GetHex());
    BOOST_CHECK(WarningsMentionNeedle(
        info["warnings"], "better_work_twin_blocked_by_local_commitment"));
    BOOST_CHECK(mining["better_work_twin_blocked_by_local_commitment"].get_bool());
    BOOST_CHECK(WarningsMentionNeedle(
        mining["warnings"], "better_work_twin_blocked_by_local_commitment"));
    bool saw_observation{false};
    const UniValue& observations{mining["fork_health"]["observations"]};
    BOOST_REQUIRE(observations.isArray());
    for (size_t i = 0; i < observations.size(); ++i) {
        if (observations[i].get_str() ==
            "better_work_twin_blocked_by_local_commitment") {
            saw_observation = true;
        }
    }
    BOOST_CHECK(saw_observation);
}

BOOST_AUTO_TEST_CASE(p2mr_only_descriptor_rpcs_on_enforcing_chain)
{
    BOOST_REQUIRE(Params().GetConsensus().fEnforceP2MROnlyOutputs);

    const auto is_p2mr_policy = [](const std::runtime_error& e) {
        const std::string message{e.what()};
        return message.find("BTX PQ policy") != std::string::npos &&
               message.find("P2MR") != std::string::npos;
    };

    BOOST_CHECK_EXCEPTION(
        CallRPC("getdescriptorinfo wpkh(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)"),
        std::runtime_error,
        is_p2mr_policy);
    BOOST_CHECK_EXCEPTION(
        CallRPC("getdescriptorinfo pkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)"),
        std::runtime_error,
        is_p2mr_policy);
    BOOST_CHECK_EXCEPTION(
        CallRPC("deriveaddresses " + AddChecksum("wpkh(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)")),
        std::runtime_error,
        is_p2mr_policy);

    BOOST_CHECK_NO_THROW(CallRPC(
        "getdescriptorinfo mr(pqhd(d34db33f/0h/0h/0/*),pk_slh(pqhd(d34db33f/0h/0h/0/*)))"));
    BOOST_CHECK_NO_THROW(CallRPC(
        "deriveaddresses addr(" + EXAMPLE_ADDRESS[0] + ") null {\"require_checksum\":false}"));

    const UniValue decoded = CallRPC("decodescript 76a914011111111111111111111111111111111111111188ac");
    BOOST_CHECK(decoded.exists("asm"));
    BOOST_CHECK(decoded.exists("type"));
    BOOST_CHECK(!decoded.exists("p2sh"));
    BOOST_CHECK(!decoded.exists("segwit"));
}

BOOST_AUTO_TEST_CASE(rpc_parse_uint32_index)
{
    const int64_t u32_max{std::numeric_limits<uint32_t>::max()};
    uint32_t out{7};
    std::string err;
    BOOST_CHECK(ParseUint32Index(0, out, "vout", err));
    BOOST_CHECK_EQUAL(out, 0U);
    BOOST_CHECK(ParseUint32Index(u32_max, out, "vout", err));
    BOOST_CHECK_EQUAL(out, std::numeric_limits<uint32_t>::max());

    const auto refused = [](int64_t v, const std::string& want) {
        uint32_t untouched{42};
        std::string e;
        BOOST_CHECK(!ParseUint32Index(v, untouched, "vout", e));
        BOOST_CHECK_EQUAL(untouched, 42U);
        BOOST_CHECK_EQUAL(e, want);
    };
    refused(-1, "vout cannot be negative");
    refused(std::numeric_limits<int64_t>::min(), "vout cannot be negative");
    refused(u32_max + 1, "vout exceeds uint32 range");
    refused(std::numeric_limits<int64_t>::max(), "vout exceeds uint32 range");
}

BOOST_AUTO_TEST_CASE(offerattestedutxosnapshot_chunk_size_not_wrapped)
{
    // The files do not exist, so a chunk size that passes the range check
    // fails at the manifest open. 2^32 + 65536 used to wrap to 65536 and get
    // there; -1 used to wrap to 4294967295 and fail as "Invalid chunk size".
    // CallRPC sends the default request, which is wallet-restricted ("-"), and
    // this RPC refuses wallet-restricted users. Send it as an unrestricted user.
    const auto error_for = [&](int64_t chunk_size) -> std::string {
        JSONRPCRequest request;
        request.context = &m_node;
        request.strMethod = "offerattestedutxosnapshot";
        request.m_wallet_restriction.clear();
        request.params = UniValue{UniValue::VARR};
        request.params.push_back("missing-snapshot.dat");
        request.params.push_back("missing-snapshot.manifest");
        request.params.push_back(chunk_size);
        if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
        try {
            tableRPC.execute(request);
        } catch (const UniValue& e) {
            return e.find_value("message").get_str();
        }
        return "no error";
    };
    BOOST_CHECK_EQUAL(error_for(65536), "Couldn't open manifest file");
    BOOST_CHECK_EQUAL(error_for(4194305), "Invalid chunk size");
    BOOST_CHECK_EQUAL(error_for(4295032832), "chunk_size exceeds uint32 range");
    BOOST_CHECK_EQUAL(error_for(-1), "chunk_size cannot be negative");
}

BOOST_AUTO_TEST_SUITE_END()
