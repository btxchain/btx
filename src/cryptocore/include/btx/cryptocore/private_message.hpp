// Copyright (c) 2026 The BTX developers. MIT license.
#pragma once
#include <btx/cryptocore/provider.hpp>
#include <functional>

namespace btx::cryptocore {
struct MessageBinding {
    std::string network, application, sender, recipient, operation_id;
    std::uint64_t sequence{0}, expires_at{0};
};
// Binary envelope format BTXPM1. Recipient and sender keys come from authenticated
// enrollment, never from fields in this envelope. Relay never sees payload keys.
Bytes seal_message(Provider&, const Key& sender_signer, const Key& recipient_kem,
                   const MessageBinding&, ByteView plaintext);
struct OpenedMessage { MessageBinding binding; Secret plaintext; };
// consume_once must atomically persist (sender,operation_id,sequence,wire_hash).
// It returns false for replay/conflict and is invoked only after authentication.
// Downstream financial idempotency is additionally keyed by operation_id, so
// reconnection/rekeying cannot create a second economic effect.
OpenedMessage open_message(Provider&, const Key& recipient_kem, const Key& sender_verifier,
                           ByteView wire, const std::string& network, const std::string& application,
                           const std::string& sender, const std::string& recipient, std::uint64_t now,
                           const std::function<bool(const MessageBinding&,ByteView)>& consume_once);
}
