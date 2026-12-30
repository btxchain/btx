// Copyright (c) 2026 The BTX developers. MIT software license.
#include <computenet/identity.h>
#include <computenet/service.h>
#include <fstream>
#include <iostream>

int main(int argc, char** argv) {
    using namespace computenet;
    try {
        if (argc != 4 || std::string(argv[1]) != "sign" || std::string(argv[2]) != "--manifest") {
            std::cerr << "usage: btx-computenet-tool sign --manifest ABSOLUTE_PATH < exact-request.json\n"
                         "stdin: genesis, kind, recipient, sequence, created_ms, expires_ms, fields, regtest\n";
            return 2;
        }
        std::string text; char buffer[4096];
        while (std::cin) {
            std::cin.read(buffer, sizeof(buffer)); text.append(buffer, std::cin.gcount());
            if (text.size() > MAX_FRAME_BYTES) throw Error(ErrorCode::FrameTooLarge, "signing request too large");
        }
        UniValue request;
        if (!request.read(text)) throw Error(ErrorCode::InvalidArgument, "invalid signing JSON");
        StrictObject(request, {"genesis", "kind", "recipient", "sequence", "created_ms", "expires_ms", "fields", "regtest"});
        if (!request["regtest"].isBool()) throw Error(ErrorCode::InvalidArgument, "explicit regtest boolean required");
        Envelope envelope; envelope.genesis = ParseId(JsonString(request, "genesis", 64)); envelope.kind = ParseKind(JsonString(request, "kind", 32));
        if (RequiredRole(envelope.kind) == Role::Provider) throw Error(ErrorCode::WrongRole, "provider evidence is generated only by the trusted native service");
        if (envelope.kind == Kind::ChannelHello) throw Error(ErrorCode::WrongRole, "connection proofs are generated only by the challenged native transport");
        envelope.recipient = ParseId(JsonString(request, "recipient", 64)); envelope.sequence = JsonUnsigned(request, "sequence", UINT64_MAX);
        envelope.created_ms = JsonUnsigned(request, "created_ms", INT64_MAX); envelope.expires_ms = JsonUnsigned(request, "expires_ms", INT64_MAX);
        const auto& fields = request["fields"];
        if (!fields.isObject() || fields.size() > MAX_FIELDS) throw Error(ErrorCode::InvalidArgument, "bounded fields map required");
        for (const auto& key : fields.getKeys()) {
            if (!envelope.fields.emplace(key, JsonString(fields, key.c_str(), MAX_FIELD_BYTES)).second)
                throw Error(ErrorCode::InvalidArgument, "duplicate signed field");
        }
        ValidateFields(envelope.kind, envelope.fields);
        const auto identity = LoadLocalIdentity(argv[3], envelope.genesis, request["regtest"].get_bool());
        identity.sign(envelope); identity.crypto->Verify(envelope, envelope.genesis, EpochMs());
        std::cout << EnvelopeJson(*identity.crypto, envelope).write() << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "ComputeNet signing refused: " << error.what() << '\n'; return 1;
    }
}
