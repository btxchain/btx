// Copyright (c) 2026 The BTX developers. MIT software license.
#ifndef BITCOIN_COMPUTENET_IDENTITY_H
#define BITCOIN_COMPUTENET_IDENTITY_H
#include <computenet/crypto.h>
#include <computenet/private_transport.h>
#include <functional>
#include <univalue.h>
namespace computenet {
struct LocalIdentity {
    std::shared_ptr<CryptoContext> crypto;
    Id identity{};
    std::function<void(Envelope&)> sign;
    UniValue options;
    std::shared_ptr<PrivateTransport> private_transport;
};
// The manifest is an existing CryptoCore vault manifest with a computenet
// section. APPROVED uses the existing root-owned qualification and encrypted
// vault; PUBLIC_TEST is accepted only when regtest was independently selected.
LocalIdentity LoadLocalIdentity(const std::string& manifest_path, const Id& genesis, bool regtest);
} // namespace computenet
#endif
