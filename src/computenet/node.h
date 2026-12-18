// Copyright (c) 2026 The BTX developers. MIT software license.
#ifndef BITCOIN_COMPUTENET_NODE_H
#define BITCOIN_COMPUTENET_NODE_H
#include <cstdint>
#include <string>
#include <vector>
#include <univalue.h>
class ArgsManager;
class JSONRPCRequest;
namespace node { struct NodeContext; }
namespace computenet {
struct Envelope;
struct NodeFrame { std::string command; std::vector<std::uint8_t> payload; };
void SetupArgs(ArgsManager& args);
void StartNode(node::NodeContext& node) noexcept;
void StopNode() noexcept;
UniValue ExecuteRPC(const JSONRPCRequest& request, const std::string& method, const UniValue& parameters);
bool LocalOwner(const std::string& user);
void VerifyEnvelope(const Envelope& envelope);
void PeerReady(std::int64_t peer, const std::string& netgroup);
void PeerClosed(std::int64_t peer);
bool Receive(std::int64_t peer, const std::string& command, std::vector<std::uint8_t> payload);
std::vector<NodeFrame> Drain(std::int64_t peer);
bool KnownCommand(const std::string& command);
} // namespace computenet
#endif
