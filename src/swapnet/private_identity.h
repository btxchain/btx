// Copyright (c) 2026 The BTX developers. MIT license.
#ifndef BTX_SWAPNET_PRIVATE_IDENTITY_H
#define BTX_SWAPNET_PRIVATE_IDENTITY_H
#include <memory>
#include <string>
namespace swapnet {
// Application identity only. This class cannot sign a transaction digest or
// select treasury keys. Public native message/consensus formats are unchanged.
class PrivateIdentity final {
public:
    PrivateIdentity(const std::string& provider_manifest,const std::string& network,
                    const std::string& local_identity,bool is_regtest);
    ~PrivateIdentity();
    PrivateIdentity(const PrivateIdentity&)=delete;
    PrivateIdentity& operator=(const PrivateIdentity&)=delete;
    bool HighAssurance() const;
    std::string Call(const std::string& method,const std::string& params);
private:
    struct Impl;
    std::unique_ptr<Impl> m;
};
std::shared_ptr<PrivateIdentity> LoadPrivateIdentity(const std::string& routing_manifest,
                                                   const std::string& network,bool is_regtest);
}
#endif
