// Copyright (c) 2026 The BTX developers. MIT software license.
// Build with -fsanitize=fuzzer,address,undefined for coverage-guided fuzzing.
// The standalone deterministic corpus runner is a smoke test, not a long fuzz campaign.
#include <computenet/protocol.h>
#include <algorithm>
#include <cstdlib>
#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data,std::size_t size)
{
    try {
        const auto decoded=computenet::DecodeEnvelope({data,size});
        const auto encoded=computenet::EncodeEnvelope(decoded);
        if(encoded.size()!=size||!std::equal(encoded.begin(),encoded.end(),data))std::abort();
    } catch(const computenet::Error&) {}
    if(size<=20){try{std::string text(reinterpret_cast<const char*>(data),size);const auto n=computenet::ParseUnsigned(text);if(std::to_string(n)!=text)std::abort();}catch(const computenet::Error&) {}}
    return 0;
}
#ifdef COMPUTENET_FUZZ_STANDALONE
#include <computenet/crypto.h>
#include <iostream>
int main()
{
    namespace cc=btx::cryptocore;
    auto provider=std::make_shared<cc::Provider>(cc::Config::public_test());computenet::CryptoContext crypto(provider,true);auto key=crypto.GenerateIdentity();computenet::Envelope envelope;envelope.kind=computenet::Kind::Capability;envelope.genesis=crypto.Hash(cc::bytes_of("fuzz-regtest-network"));envelope.sequence=1;envelope.created_ms=1000;envelope.expires_ms=2000;envelope.fields={{"isolation_profile","linux-seccomp-fixed-v1"},{"max_control_frame_bytes","32768"},{"private_workloads","false"},{"profile_id","btx-cpu-matmul-v1"},{"runtime_profile","btx-cpu-matmul-v1"}};crypto.Sign(envelope,key);const auto original=computenet::EncodeEnvelope(envelope);std::uint64_t random=0x766563746f727331ULL;auto next=[&](){random^=random<<13;random^=random>>7;random^=random<<17;return random;};std::uint64_t cases=0;
    for(std::size_t size=0;size<=original.size();++size){LLVMFuzzerTestOneInput(original.data(),size);++cases;}
    for(unsigned i=0;i<20000;++i){auto bytes=original;const auto operations=1+next()%12;for(unsigned j=0;j<operations;++j)bytes[next()%bytes.size()]^=static_cast<std::uint8_t>(1+next()%255);if(i%3==0)bytes.resize(next()%(bytes.size()+1));if(i%31==0)bytes.push_back(next());LLVMFuzzerTestOneInput(bytes.data(),bytes.size());++cases;}
    computenet::Bytes huge(computenet::MAX_FRAME_BYTES+1,255);LLVMFuzzerTestOneInput(huge.data(),huge.size());++cases;
    std::cout<<"{\"suite\":\"computenet_codec_fuzz_smoke\",\"cases\":"<<cases<<",\"failures\":0,\"deterministic_smoke_only\":true}\n";
}
#endif
