// Copyright (c) 2026 The BTX developers. MIT license.
// Local inspection only. This RPC never signs, broadcasts or enters consensus.
#include <chainparams.h>
#include <common/args.h>
#include <httprpc.h>
#include <node/context.h>
#include <random.h>
#include <rpc/server.h>
#include <rpc/server_util.h>
#include <rpc/util.h>
#include <univalue.h>
#include <util/any.h>
#include <algorithm>

static RPCHelpMan getcustodyidentity()
{
    return RPCHelpMan{
        "getcustodyidentity",
        "Return the explicitly provisioned custody node identity and a random process-instance identifier.\n"
        "A coordinator pins node_id and rejects two verifier endpoints with the same node or process identity.\n"
        "This inspection does not assert FIPS qualification or replace wallet private-key checks.\n",
        {},
        RPCResult{RPCResult::Type::OBJ, "", "Custody node identity", {
            {RPCResult::Type::NUM, "version", "Identity protocol version"},
            {RPCResult::Type::STR_HEX, "node_id", "Operator-provisioned stable 32-byte identity"},
            {RPCResult::Type::STR_HEX, "process_instance_id", "32-byte identifier unique to this process lifetime"},
            {RPCResult::Type::STR, "network", "Active network"},
            {RPCResult::Type::STR, "wallet_restriction", "Authenticated RPC account wallet restriction"},
            {RPCResult::Type::ARR, "rpc_methods", "Effective RPC allowlist for the authenticated caller", {
                {RPCResult::Type::STR, "method", "Allowed method"},
            }},
        }},
        RPCExamples{HelpExampleCli("getcustodyidentity", "")},
        [&](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const auto& node = EnsureAnyNodeContext(request.context);
            const auto id = node.args->GetArg("-custodynodeid", "");
            if (id.size() != 64 || !std::all_of(id.begin(), id.end(), [](char c) {
                    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
                }) || id == std::string(64, '0')) {
                throw JSONRPCError(RPC_MISC_ERROR, "Provision a nonzero lowercase 32-byte -custodynodeid before custody use");
            }
            static const uint256 instance = GetRandHash();
            UniValue result(UniValue::VOBJ);
            result.pushKV("version", 1);
            result.pushKV("node_id", id);
            result.pushKV("process_instance_id", instance.GetHex());
            result.pushKV("network", ChainTypeToString(Params().GetChainType()));
            result.pushKV("wallet_restriction", request.m_wallet_restriction);
            UniValue methods(UniValue::VARR);
            for (const auto& method : GetWhitelistedRpcs(request.authUser)) methods.push_back(method);
            result.pushKV("rpc_methods", methods);
            return result;
        }};
}

void RegisterCustodyRPCCommands(CRPCTable& table)
{
    static const CRPCCommand commands[]{{"control", &getcustodyidentity}};
    for (const auto& command : commands) table.appendCommand(command.name, &command);
}
