// Copyright (c) 2026 The BTX developers. MIT license.
#ifndef BTX_SWAPNET_NODE_H
#define BTX_SWAPNET_NODE_H
#include <swapnet/transport.h>
#include <functional>
#include <string>
#include <vector>
#include <univalue.h>
class ArgsManager;
class CNodeStats;
class JSONRPCRequest;
namespace node { struct NodeContext; }
namespace swapnet {
void SetupArgs(ArgsManager& args);
/** Start SwapNet unless -swapnet=0. On failure, return false with a short reason in error; the reason is also logged. */
bool StartNode(node::NodeContext& node, std::string& error);
void StopNode();
void PeerReady(PeerId peer);
void PeerClosed(PeerId peer);
bool Receive(PeerId peer, const std::string& command, const std::string& payload);
std::vector<Frame> Drain(PeerId peer);
UniValue ExecuteRPC(const JSONRPCRequest& request, const std::string& method, const UniValue& params);
using WalletBridge = std::function<UniValue(const JSONRPCRequest&)>;
void SetWalletBridge(WalletBridge bridge);
/** Whether SwapNet may dial one more endpoint named in a directory record. Such a
 *  dial is an addnode onetry: a manual connection that is never discouraged and
 *  takes no outbound slot, and any peer can name the endpoint. It is refused once
 *  the node holds as many manual connections as -addnode may (MAX_ADDNODE_CONNECTIONS). */
bool DirectoryDialAllowed(const std::vector<CNodeStats>& peers);
}
#endif
