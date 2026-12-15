// Copyright (c) 2026 The BTX developers. MIT license.
#pragma once
#include <btx/cryptocore/tls.hpp>
#include <swapnet/transport.h>
#include <string>
#include <utility>

namespace swapnet {
// Every instance belongs to one mutually authenticated, enrolled PQ TLS channel.
// The greeting binds the exact application, network, counterpart identities and
// exporter before any engine frame is released. No public-peer admission can
// manufacture a private session.
class PrivateSession final {
public:
    explicit PrivateSession(btx::cryptocore::TlsChannel& channel) : channel_(channel) {}
    static bool Allowed(const std::string& command) {
        return command != "swhello" && Transport::KnownCommand(command);
    }
    void Authenticate(const std::string& network, const std::string& local,
                      const std::string& remote) {
        using namespace btx::cryptocore;
        if (authenticated_ || network.size() != 64 || local.empty() || remote.empty() ||
            local.size() > 256 || remote.size() > 256 || local == remote)
            throw CryptoError(ErrorCode::InvalidArgument, "private identity scope rejected");
        auto hello = [&](const std::string& sender, const std::string& recipient) {
            Bytes result;
            auto add = [&](ByteView value) {
                result.push_back(static_cast<std::uint8_t>(value.size() >> 8));
                result.push_back(static_cast<std::uint8_t>(value.size()));
                result.insert(result.end(), value.begin(), value.end());
            };
            add(bytes_of("BTX/SWAPNET/PRIVATE/1")); add(bytes_of(network));
            add(bytes_of(sender)); add(bytes_of(recipient));
            add(bytes_of("BTX-SWAPNET-SIG1")); add(channel_.evidence().exporter);
            return result;
        };
        channel_.send(hello(local, remote));
        auto received = channel_.receive();
        if (!constant_time_equal(received, hello(remote, local)))
            throw CryptoError(ErrorCode::AuthenticationFailed, "private application binding rejected");
        authenticated_ = true;
    }
    void Send(const std::string& command, btx::cryptocore::ByteView payload) {
        if(!authenticated_ || !Allowed(command)||payload.empty()||payload.size()>Transport::MAX_FRAME)
            throw btx::cryptocore::CryptoError(btx::cryptocore::ErrorCode::InvalidArgument,"private frame rejected");
        btx::cryptocore::Bytes frame{static_cast<std::uint8_t>(command.size())};
        frame.insert(frame.end(),command.begin(),command.end());frame.insert(frame.end(),payload.begin(),payload.end());channel_.send(frame);
    }
    std::pair<std::string,btx::cryptocore::Bytes> Receive() {
        if (!authenticated_) throw btx::cryptocore::CryptoError(btx::cryptocore::ErrorCode::AuthenticationFailed,"private application is not authenticated");
        auto frame=channel_.receive();if(frame.empty()||frame.front()==0||static_cast<std::size_t>(frame.front())+1>=frame.size())throw btx::cryptocore::CryptoError(btx::cryptocore::ErrorCode::AuthenticationFailed,"private frame malformed");
        std::string cmd(frame.begin()+1,frame.begin()+1+frame.front());
        if(!Allowed(cmd)||frame.size()-1-frame.front()>Transport::MAX_FRAME)throw btx::cryptocore::CryptoError(btx::cryptocore::ErrorCode::AuthenticationFailed,"private command rejected");
        return {cmd,{frame.begin()+1+frame.front(),frame.end()}};
    }
private:
    btx::cryptocore::TlsChannel& channel_;
    bool authenticated_{false};
};
}
