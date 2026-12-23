// Copyright (c) 2026 The BTX developers. MIT software license.
#include <computenet/node.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <array>

namespace {
// Each registration is a closed native method. The request contains typed
// fields or a canonical signed record; it cannot select another RPC action.
RPCHelpMan ComputeNetRPC(const std::string& name, const std::string& description, bool required) {
    return RPCHelpMan{name, description + "\nMonetary values are canonical decimal atom strings. No method grants wallet authority.\n",
        {{"request", RPCArg::Type::OBJ, required ? RPCArg::Optional::NO : RPCArg::Optional::OMITTED,
          "Strict method-specific object; see doc/computenet/RPC.md", std::vector<RPCArg>{}, RPCArgOptions{.skip_type_check = true}}},
        RPCResult{RPCResult::Type::OBJ, "", "Typed ComputeNet response", {{RPCResult::Type::ELISION, "", ""}}},
        RPCExamples{HelpExampleCli(name, "'{}'")},
        [name](const RPCHelpMan&, const JSONRPCRequest& request) -> UniValue {
            const UniValue parameters = request.params.empty() || request.params[0].isNull() ? UniValue(UniValue::VOBJ) : request.params[0];
            return computenet::ExecuteRPC(request, name, parameters);
        }};
}
#define COMPUTENET_RPC(name, description, required) RPCHelpMan name() { return ComputeNetRPC(#name, description, required); }
COMPUTENET_RPC(getcomputenetstatus, "Separate discovery, hosting, crypto, recovery and settlement health.", false)
COMPUTENET_RPC(getcomputenetcapabilities, "Return exact implemented runtime and protocol capabilities.", false)
COMPUTENET_RPC(listcomputenetoffers, "Page observed signed provider offers. The observed market is incomplete.", false)
COMPUTENET_RPC(getcomputenetoffer, "Read and independently verify one exact provider offer.", true)
COMPUTENET_RPC(quotecomputenetlease, "Sign immutable provider terms for one bounded installed CPU profile.", true)
COMPUTENET_RPC(setcomputenetpolicy, "Local configured owner: replace provider resource policy.", true)
COMPUTENET_RPC(getcomputenetpolicy, "Local configured owner: inspect current provider policy.", false)
COMPUTENET_RPC(reservecomputenetlease, "Apply a signed owner mandate and exact requester reservation, then acknowledge capacity.", true)
COMPUTENET_RPC(getcomputenetlease, "Read a lease in the authenticated caller's scope.", true)
COMPUTENET_RPC(startcomputenetjob, "Prepare an authenticated job or admit its separately signed readiness acknowledgment.", true)
COMPUTENET_RPC(cancelcomputenetjob, "Apply a requester-signed cancellation and request physical termination.", true)
COMPUTENET_RPC(getcomputenetjob, "Read a job in the authenticated caller's scope.", true)
COMPUTENET_RPC(listcomputenetreceipts, "Page canonical evidence for an authorized lease.", true)
COMPUTENET_RPC(verifycomputenetreceipt, "Verify exact canonical bytes and signature; validity does not prove settlement.", true)
COMPUTENET_RPC(getcomputenetsettlementstatus, "Show accrued liabilities separately from unqualified native payment.", true)
COMPUTENET_RPC(importcomputenetrecord, "Import a bounded signed ComputeNet record without wallet or arbitrary RPC delegation.", true)
COMPUTENET_RPC(publishcomputenetoffer, "Local configured owner: publish capacity under the installed resource policy.", false)
COMPUTENET_RPC(sendcomputenetrecord, "Persist a local signed owner/requester record, then queue it encrypted to one BTX peer. Queueing does not confirm delivery.", true)
COMPUTENET_RPC(listcomputenetmessages, "Page the local principal's durable inbox or outbox. Provider records are evidence and grant no payment authority.", true)
COMPUTENET_RPC(pausecomputenetlease, "Apply a signed pause note. Wall time while paused is not a charge.", true)
COMPUTENET_RPC(resumecomputenetlease, "Apply a signed resume note on the same hold. The pause gap is not billed.", true)
COMPUTENET_RPC(checkpointcomputenetledger, "Drop superseded record bodies. Accepted liabilities, the owner epoch, and replay bounds stay.", false)
COMPUTENET_RPC(paycomputenetobligation, "Record an owner payout request for one accepted obligation. This does not create or broadcast a transaction.", true)
#undef COMPUTENET_RPC
}
void RegisterComputeNetRPCCommands(CRPCTable& table) {
    static const CRPCCommand commands[]{
        {"computenet", &getcomputenetstatus}, {"computenet", &getcomputenetcapabilities},
        {"computenet", &listcomputenetoffers}, {"computenet", &getcomputenetoffer}, {"computenet", &quotecomputenetlease},
        {"computenet", &setcomputenetpolicy}, {"computenet", &getcomputenetpolicy}, {"computenet", &reservecomputenetlease},
        {"computenet", &getcomputenetlease}, {"computenet", &startcomputenetjob}, {"computenet", &cancelcomputenetjob},
        {"computenet", &getcomputenetjob}, {"computenet", &listcomputenetreceipts}, {"computenet", &verifycomputenetreceipt},
        {"computenet", &getcomputenetsettlementstatus}, {"computenet", &importcomputenetrecord}, {"computenet", &publishcomputenetoffer},
        {"computenet", &sendcomputenetrecord}, {"computenet", &listcomputenetmessages},
        {"computenet", &pausecomputenetlease}, {"computenet", &resumecomputenetlease},
        {"computenet", &checkpointcomputenetledger}, {"computenet", &paycomputenetobligation},
    };
    for (const auto& command : commands) table.appendCommand(command.name, &command);
}
