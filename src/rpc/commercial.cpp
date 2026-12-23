// Copyright (c) 2026 The BTX developers. MIT software license.
#include <optional>
#include <string_view>

#include <commercial/book.h>
#ifdef BTX_WITH_COMPUTENET
#include <computenet/node.h>
#endif
#include <rpc/server.h>
#include <rpc/util.h>
#ifdef BTX_WITH_COMPUTENET
#include <computenet/protocol.h>
#endif

#include <algorithm>
#include <cstdint>
#include <initializer_list>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
constexpr std::size_t kMaxIdentities = 256;
constexpr std::uint64_t kMaxUint64 = std::uint64_t{0} - 1;

void RejectUnknown(const UniValue& request, std::initializer_list<const char*> allowed)
{
    std::set<std::string> names;
    for (const char* name : allowed) names.emplace(name);
    for (const std::string& key : request.getKeys()) {
        if (!names.count(key)) throw JSONRPCError(RPC_INVALID_PARAMETER, "unknown field");
    }
}

const UniValue& Required(const UniValue& request, const char* key, const char* message)
{
    if (!request.exists(key) || request[key].isNull()) throw JSONRPCError(RPC_INVALID_PARAMETER, message);
    return request[key];
}

std::optional<btx::p2p::Service> NamedService(const std::string& name)
{
    if (name == "computenet") return btx::p2p::Service::ComputeNet;
    if (name == "modelnet") return btx::p2p::Service::ModelNet;
    if (name == "swapnet") return btx::p2p::Service::SwapNet;
    return std::nullopt;
}

UniValue SetAllowlist(btx::p2p::Service service, const UniValue& request)
{
    RejectUnknown(request, {"identities"});
    const UniValue& identities = Required(request, "identities", "missing identities array");
    if (!identities.isArray()) throw JSONRPCError(RPC_INVALID_PARAMETER, "identities must be an array");
    if (identities.size() > kMaxIdentities) throw JSONRPCError(RPC_INVALID_PARAMETER, "identities exceeds 256");
    std::vector<btx::commercial::Id> ids;
    std::set<btx::commercial::Id> seen;
    ids.reserve(identities.size());
    try {
        for (const UniValue& item : identities.getValues()) {
            if (!item.isStr()) throw JSONRPCError(RPC_INVALID_PARAMETER, "identities must be 64-hex strings");
            auto id = btx::commercial::ParseId(item.get_str());
            if (!seen.insert(id).second) throw JSONRPCError(RPC_INVALID_PARAMETER, "duplicate identity");
            ids.push_back(id);
        }
        const auto count = ids.size();
        btx::commercial::Book::Instance().SetAllowlist(service, std::move(ids));
        UniValue result(UniValue::VOBJ);
        result.pushKV("service", btx::p2p::Name(service));
        result.pushKV("count", count);
        result.pushKV("open", count == 0);
        return result;
    } catch (const std::invalid_argument& error) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, error.what());
    }
}

UniValue GetAllowlist(btx::p2p::Service service, const UniValue& request)
{
    RejectUnknown(request, {});
    const bool available = btx::commercial::Book::Instance().StorageAvailable();
    const auto stored = btx::commercial::Book::Instance().Allowlist(service);
    UniValue identities(UniValue::VARR);
    for (const auto& id : stored) identities.push_back(btx::commercial::Hex(id));
    UniValue result(UniValue::VOBJ);
    result.pushKV("service", btx::p2p::Name(service));
    result.pushKV("identities", identities);
    // While the book file is unusable nobody is admitted, so the list is not open.
    result.pushKV("open", available && stored.empty());
    result.pushKV("storage_available", available);
    return result;
}

UniValue GetReputation(const UniValue& request)
{
    RejectUnknown(request, {"service", "identity"});
    const UniValue& service_value = Required(request, "service", "missing service");
    const UniValue& identity_value = Required(request, "identity", "missing identity");
    if (!service_value.isStr() || !identity_value.isStr()) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "service and identity must be strings");
    }
    const auto service = NamedService(service_value.get_str());
    if (!service) throw JSONRPCError(RPC_INVALID_PARAMETER, "service must be computenet, modelnet, or swapnet");
    btx::commercial::Id id;
    try {
        id = btx::commercial::ParseId(identity_value.get_str());
    } catch (const std::invalid_argument& error) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, error.what());
    }
    const auto local = btx::commercial::Book::Instance().Get(*service, id);
    UniValue result(UniValue::VOBJ);
    result.pushKV("service", btx::p2p::Name(*service));
    result.pushKV("identity", btx::commercial::Hex(id));
    result.pushKV("completed", local.completed);
    result.pushKV("faulted", local.faulted);
    result.pushKV("cancelled", local.cancelled);
    if (const auto statement = btx::commercial::Book::Instance().LatestStatement(*service, id)) {
        result.pushKV("statement_completed", statement->completed);
        result.pushKV("statement_faulted", statement->faulted);
        result.pushKV("statement_cancelled", statement->cancelled);
        result.pushKV("statement_signer", btx::commercial::Hex(statement->signer));
        result.pushKV("statement_observed_through_ms", std::to_string(statement->observed_through_ms));
    }
    return result;
}

#ifdef BTX_WITH_COMPUTENET
computenet::Envelope DecodeRequest(const UniValue& request)
{
    const UniValue& hex = Required(request, "envelope_hex", "missing envelope_hex");
    if (!hex.isStr()) throw JSONRPCError(RPC_INVALID_PARAMETER, "envelope_hex must be a string");
    return computenet::DecodeEnvelope(computenet::ParseHex(hex.get_str(), computenet::MAX_FRAME_BYTES));
}

UniValue ParsedFields(const computenet::Envelope& envelope)
{
    UniValue result(UniValue::VOBJ);
    for (const auto& field : envelope.fields) result.pushKV(field.first, field.second);
    result.pushKV("payment_confirmed", false);
    result.pushKV("automatic_spend_atoms", "0");
    return result;
}

std::uint32_t Count32(const computenet::Fields& fields, const char* key)
{
    const auto value = computenet::Number(fields, key);
    if (value > std::uint32_t{0xffffffffu}) throw JSONRPCError(RPC_INVALID_PARAMETER, "reputation count exceeds 32 bits");
    return static_cast<std::uint32_t>(value);
}

btx::p2p::Service ServiceFromField(const std::string& text)
{
    if (text == "1") return btx::p2p::Service::SwapNet;
    if (text == "2") return btx::p2p::Service::ModelNet;
    if (text == "3") return btx::p2p::Service::ComputeNet;
    throw JSONRPCError(RPC_INVALID_PARAMETER, "service_id must be 1, 2, or 3");
}

void RequireNonBtxOperator(const computenet::Envelope& envelope)
{
    if (computenet::Field(envelope.fields, "unit_code") == "BTX") return;
    const auto op = computenet::IdField(envelope.fields, "swapnet_operator_id", true);
    auto& book = btx::commercial::Book::Instance();
    const auto list = book.Allowlist(btx::p2p::Service::SwapNet);
    const bool listed = std::find(list.begin(), list.end(), op) != list.end();
    // An empty SwapNet allowlist admits every identity. A non-BTX unit is
    // admitted only when this operator is explicitly listed.
    if (btx::commercial::Zero(op) || !listed || !book.Admits(btx::p2p::Service::SwapNet, op)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "non-BTX unit requires an allowlisted SwapNet operator");
    }
}

UniValue ImportEnvelope(const UniValue& request, computenet::Kind kind, const char* required_kind)
{
    RejectUnknown(request, {"envelope_hex"});
    try {
        const auto envelope = DecodeRequest(request);
        if (envelope.kind != kind) throw JSONRPCError(RPC_INVALID_PARAMETER, std::string(required_kind) + " envelope required");
        computenet::VerifyEnvelope(envelope);
        if (kind == computenet::Kind::CommercialTerms) RequireNonBtxOperator(envelope);
        if (kind == computenet::Kind::ReputationStatement) {
            btx::commercial::Statement statement;
            statement.signer = envelope.sender;
            statement.subject = computenet::IdField(envelope.fields, "subject_identity");
            statement.service = ServiceFromField(computenet::Field(envelope.fields, "service_id"));
            statement.completed = Count32(envelope.fields, "completed");
            statement.faulted = Count32(envelope.fields, "faulted");
            statement.cancelled = Count32(envelope.fields, "cancelled");
            statement.observed_through_ms = computenet::Number(envelope.fields, "observed_through_ms");
            const bool stored = btx::commercial::Book::Instance().RememberStatement(statement);
            UniValue result = ParsedFields(envelope);
            result.pushKV("stored", stored);
            return result;
        }
        return ParsedFields(envelope);
    } catch (const computenet::Error& error) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, std::string(computenet::ErrorName(error.code())) + ": " + error.what());
    } catch (const std::invalid_argument& error) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, error.what());
    } catch (const std::runtime_error& error) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, error.what());
    }
}
#endif

UniValue ImportCommercialTerms(const UniValue& request)
{
#ifdef BTX_WITH_COMPUTENET
    return ImportEnvelope(request, computenet::Kind::CommercialTerms, "commercial_terms");
#else
    (void)request;
    throw JSONRPCError(RPC_MISC_ERROR, "COMPUTENET_UNAVAILABLE: importcommercialterms requires ComputeNet");
#endif
}

UniValue ImportReputationStatement(const UniValue& request)
{
#ifdef BTX_WITH_COMPUTENET
    return ImportEnvelope(request, computenet::Kind::ReputationStatement, "reputation_statement");
#else
    (void)request;
    throw JSONRPCError(RPC_MISC_ERROR, "COMPUTENET_UNAVAILABLE: importreputationstatement requires ComputeNet");
#endif
}

std::string RequiredString(const UniValue& request, const char* key)
{
    const std::string missing = std::string("missing ") + key;
    const UniValue& value = Required(request, key, missing.c_str());
    if (!value.isStr()) throw JSONRPCError(RPC_INVALID_PARAMETER, std::string(key) + " must be a string");
    return value.get_str();
}

btx::commercial::Id RequiredId(const UniValue& request, const char* key)
{
    try {
        return btx::commercial::ParseId(RequiredString(request, key));
    } catch (const std::invalid_argument& error) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, error.what());
    }
}

std::uint64_t CanonicalUint64(const std::string& text, const char* key)
{
    const std::string message = std::string(key) + " must be a canonical decimal string that fits in uint64";
    if (text.empty() || text.size() > 20 || (text.size() > 1 && text[0] == '0')) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, message);
    }
    std::uint64_t out = 0;
    for (const char c : text) {
        if (c < '0' || c > '9') throw JSONRPCError(RPC_INVALID_PARAMETER, message);
        const auto digit = static_cast<unsigned>(c - '0');
        if (out > (kMaxUint64 - digit) / 10) throw JSONRPCError(RPC_INVALID_PARAMETER, message);
        out = out * 10 + digit;
    }
    return out;
}

UniValue PriceResult(const btx::commercial::Price& price, bool include_set)
{
    UniValue result(UniValue::VOBJ);
    result.pushKV("unit_code", price.unit_code);
    result.pushKV("unit_account_id", btx::commercial::Hex(price.unit_account));
    result.pushKV("swapnet_operator_id", btx::commercial::Hex(price.swapnet_operator));
    result.pushKV("operator_name", price.operator_name);
    result.pushKV("price_per_hour", std::to_string(price.price_per_hour));
    result.pushKV("native_price_atoms_per_hour", std::to_string(price.native_price_atoms_per_hour));
    result.pushKV("payment_confirmed", false);
    result.pushKV("automatic_spend_atoms", "0");
    if (include_set) result.pushKV("set", price.set);
    return result;
}

UniValue SetCommercialPrice(const UniValue& request)
{
    RejectUnknown(request, {"unit_code", "unit_account_id", "swapnet_operator_id", "operator_name", "price_per_hour", "native_price_atoms_per_hour"});
    btx::commercial::Price price;
    price.unit_code = RequiredString(request, "unit_code");
    price.unit_account = RequiredId(request, "unit_account_id");
    price.swapnet_operator = RequiredId(request, "swapnet_operator_id");
    price.operator_name = RequiredString(request, "operator_name");
    price.price_per_hour = CanonicalUint64(RequiredString(request, "price_per_hour"), "price_per_hour");
    price.native_price_atoms_per_hour = CanonicalUint64(RequiredString(request, "native_price_atoms_per_hour"), "native_price_atoms_per_hour");
    try {
        auto& book = btx::commercial::Book::Instance();
        book.SetPrice(price);
        return PriceResult(book.GetPrice(), false);
    } catch (const std::invalid_argument& error) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, error.what());
    }
}

UniValue GetCommercialPrice(const UniValue& request)
{
    RejectUnknown(request, {});
    return PriceResult(btx::commercial::Book::Instance().GetPrice(), true);
}

UniValue BindSwapnetOperator(const UniValue& request)
{
    RejectUnknown(request, {"operator_name", "identity"});
    const std::string name = RequiredString(request, "operator_name");
    const auto identity = RequiredId(request, "identity");
    try {
        btx::commercial::Book::Instance().BindOperator(name, identity);
    } catch (const std::invalid_argument& error) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, error.what());
    }
    UniValue result(UniValue::VOBJ);
    result.pushKV("operator_name", name);
    result.pushKV("identity", btx::commercial::Hex(identity));
    return result;
}

void RequireCommercialOwner(const std::string& method, const std::string& auth_user)
{
#ifdef BTX_WITH_COMPUTENET
    (void)method;
    if (!computenet::LocalOwner(auth_user)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "SPEND_NOT_AUTHORIZED: owner RPC identity is not authorized by local configuration");
    }
#else
    (void)auth_user;
    throw JSONRPCError(RPC_MISC_ERROR, "COMPUTENET_UNAVAILABLE: " + method + " requires ComputeNet");
#endif
}

UniValue Execute(const std::string& name, const UniValue& request, const std::string& auth_user)
{
    if (!request.isObject()) throw JSONRPCError(RPC_INVALID_PARAMETER, "request must be an object");
    if (name == "setcomputenetallowlist") {
        RequireCommercialOwner(name, auth_user);
        return SetAllowlist(btx::p2p::Service::ComputeNet, request);
    }
    if (name == "setmodelnetallowlist") {
        RequireCommercialOwner(name, auth_user);
        return SetAllowlist(btx::p2p::Service::ModelNet, request);
    }
    if (name == "setswapnetallowlist") {
        RequireCommercialOwner(name, auth_user);
        return SetAllowlist(btx::p2p::Service::SwapNet, request);
    }
    if (name == "setcommercialprice") {
        RequireCommercialOwner(name, auth_user);
        return SetCommercialPrice(request);
    }
    if (name == "bindswapnetoperator") {
        RequireCommercialOwner(name, auth_user);
        return BindSwapnetOperator(request);
    }
    if (name == "getcomputenetallowlist") return GetAllowlist(btx::p2p::Service::ComputeNet, request);
    if (name == "getmodelnetallowlist") return GetAllowlist(btx::p2p::Service::ModelNet, request);
    if (name == "getswapnetallowlist") return GetAllowlist(btx::p2p::Service::SwapNet, request);
    if (name == "getcommercialprice") return GetCommercialPrice(request);
    if (name == "getnetworkreputation") return GetReputation(request);
    if (name == "exportcommercialbook") {
        RequireCommercialOwner(name, auth_user);
        RejectUnknown(request, {});
        UniValue result(UniValue::VOBJ);
        result.pushKV("book", btx::commercial::Book::Instance().Export());
        result.pushKV("payment_confirmed", false);
        result.pushKV("automatic_spend_atoms", "0");
        return result;
    }
    if (name == "importcommercialbook") {
        RequireCommercialOwner(name, auth_user);
        RejectUnknown(request, {"book"});
        const UniValue& body = Required(request, "book", "missing book");
        if (!body.isStr() || body.get_str().size() > 1024 * 1024) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, "book must be a bounded string");
        }
        try {
            btx::commercial::Book::Instance().Import(body.get_str());
        } catch (const std::invalid_argument& error) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, error.what());
        } catch (const std::runtime_error& error) {
            throw JSONRPCError(RPC_INVALID_PARAMETER, error.what());
        }
        UniValue result(UniValue::VOBJ);
        result.pushKV("imported", true);
        result.pushKV("payment_confirmed", false);
        result.pushKV("automatic_spend_atoms", "0");
        return result;
    }
    if (name == "importcommercialterms") return ImportCommercialTerms(request);
    if (name == "importreputationstatement") {
        RequireCommercialOwner(name, auth_user);
        return ImportReputationStatement(request);
    }
    throw JSONRPCError(RPC_METHOD_NOT_FOUND, "Method not found");
}

RPCHelpMan CommercialRPC(const std::string& name, const std::string& description, bool required)
{
    return RPCHelpMan{name, description + "\nNo method spends or creates a transaction. automatic_spend_atoms stays \"0\".\n",
        {{"request", RPCArg::Type::OBJ, required ? RPCArg::Optional::NO : RPCArg::Optional::OMITTED,
          "Strict method-specific object", std::vector<RPCArg>{}, RPCArgOptions{.skip_type_check = true}}},
        RPCResult{RPCResult::Type::OBJ, "", "Commercial trust response", {{RPCResult::Type::ELISION, "", ""}}},
        RPCExamples{HelpExampleCli(name, "'{}'")},
        [name](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const UniValue parameters = request.params.empty() || request.params[0].isNull() ? UniValue(UniValue::VOBJ) : request.params[0];
            return Execute(name, parameters, request.authUser);
        }};
}
#define COMMERCIAL_RPC(name, description, required) RPCHelpMan name() { return CommercialRPC(#name, description, required); }
COMMERCIAL_RPC(setcomputenetallowlist, "Local configured owner: replace the ComputeNet allowlist. An empty list is open.", true)
COMMERCIAL_RPC(setmodelnetallowlist, "Local configured owner: replace the local ModelNet allowlist. An empty list is open.", true)
COMMERCIAL_RPC(setswapnetallowlist, "Local configured owner: replace the local SwapNet allowlist. An empty list is open.", true)
COMMERCIAL_RPC(getcomputenetallowlist, "Return the local ComputeNet allowlist.", false)
COMMERCIAL_RPC(getmodelnetallowlist, "Return the local ModelNet allowlist.", false)
COMMERCIAL_RPC(getswapnetallowlist, "Return the local SwapNet allowlist.", false)
COMMERCIAL_RPC(getnetworkreputation, "Return local Observe counters. A stored statement is separate evidence and is not added to those counters.", true)
COMMERCIAL_RPC(importcommercialterms, "Decode a commercial_terms envelope. A non-BTX unit requires an allowlisted SwapNet operator.", true)
COMMERCIAL_RPC(importreputationstatement, "Decode a reputation_statement envelope and store it as evidence.", true)
COMMERCIAL_RPC(setcommercialprice, "Local configured owner: store the commercial price. Prices are canonical decimal strings.", true)
COMMERCIAL_RPC(getcommercialprice, "Return the stored commercial price.", false)
COMMERCIAL_RPC(bindswapnetoperator, "Local configured owner: bind a SwapNet operator name to an identity.", true)
COMMERCIAL_RPC(exportcommercialbook, "Local configured owner: export allowlists, bindings, price, and reputation evidence.", false)
COMMERCIAL_RPC(importcommercialbook, "Local configured owner: adopt another operator book. Evidence does not change local counters and nothing spends.", true)
#undef COMMERCIAL_RPC
} // namespace

void RegisterCommercialRPCCommands(CRPCTable& table)
{
    static const CRPCCommand commands[]{
        {"commercial", &setcomputenetallowlist},
        {"commercial", &setmodelnetallowlist},
        {"commercial", &setswapnetallowlist},
        {"commercial", &getcomputenetallowlist},
        {"commercial", &getmodelnetallowlist},
        {"commercial", &getswapnetallowlist},
        {"commercial", &getnetworkreputation},
        {"commercial", &importcommercialterms},
        {"commercial", &importreputationstatement},
        {"commercial", &setcommercialprice},
        {"commercial", &getcommercialprice},
        {"commercial", &bindswapnetoperator},
        {"commercial", &exportcommercialbook},
        {"commercial", &importcommercialbook},
    };
    for (const auto& command : commands) table.appendCommand(command.name, &command);
}
