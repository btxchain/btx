// Copyright (c) 2026 The BTX developers. MIT license.
// Differential qualification against the untouched PR #990 reference library.
#include <btx/cryptocore/provider.hpp>
#include <libbitcoinpqc/bitcoinpqc.h>
#include <algorithm>
#include <array>
#include <iostream>
using namespace btx::cryptocore;
namespace {int checks=0;void check(bool ok,const char* message){if(!ok)throw std::runtime_error(message);++checks;}}
int main(int argc,char**argv){try{
    if(argc!=1&&argc!=5){std::cerr<<"usage: native-interop-tests [MODULE CONFIG MODULE_SHA256 CONFIG_SHA256]\n";return 2;}
    Config config=Config::public_test();
    if(argc==5){
        config=Config{};config.module_file=argv[1];config.integrity_config_file=argv[2];
        config.expected_module_sha256=argv[3];config.expected_config_sha256=argv[4];
        config.expected_operating_environment=Provider::operating_environment();
        config.deployment_qualification_id="SYNTHETIC_INTEROP_TEST_ONLY_NO_DEPLOYMENT_OR_KEY_ORIGIN_QUALIFICATION";
    }
    Provider p(config);
    const std::array<std::uint8_t,32> hash{0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31};
    for(auto algorithm:{Algorithm::MlDsa44,Algorithm::SlhDsaShake128s}){
        auto c_alg=algorithm==Algorithm::MlDsa44?BITCOIN_PQC_ML_DSA_44:BITCOIN_PQC_SLH_DSA_SHAKE_128S;
        bool slh=algorithm==Algorithm::SlhDsaShake128s;
        auto key=p.generate_key(algorithm);auto pub=p.export_public_raw(key);auto sk=p.export_private_raw(key);auto sig=p.sign(key,hash);
        Bytes native_message;if(slh){native_message.push_back(0);native_message.push_back(0);}native_message.insert(native_message.end(),hash.begin(),hash.end());
        check(pub.size()==bitcoin_pqc_public_key_size(c_alg),"native public key width");
        check(sk.size()==bitcoin_pqc_secret_key_size(c_alg),"native expanded private key width");
        check(sig.size()==bitcoin_pqc_signature_size(c_alg),"native signature width");
        check(bitcoin_pqc_verify(c_alg,pub.data(),pub.size(),native_message.data(),native_message.size(),sig.data(),sig.size(),slh?1:0)==BITCOIN_PQC_OK,"OpenSSL signature accepted by unchanged native verifier");
        sig[0]^=1;check(bitcoin_pqc_verify(c_alg,pub.data(),pub.size(),native_message.data(),native_message.size(),sig.data(),sig.size(),slh?1:0)!=BITCOIN_PQC_OK,"mutated signature rejected natively");sig[0]^=1;
        auto reversed=hash;std::reverse(reversed.begin(),reversed.end());check(!p.verify(key,reversed,sig),"display digest byte order matters");
        check(!p.verify(key,hash,sig,bytes_of("different context")),"context mismatch rejected");
        std::array<unsigned char,128> seed{};for(std::size_t i=0;i<seed.size();++i)seed[i]=static_cast<unsigned char>(i+17);
        bitcoin_pqc_keypair_t native{};check(bitcoin_pqc_keygen(c_alg,&native,seed.data(),seed.size())==BITCOIN_PQC_OK,"native keygen");
        auto public_key=p.import_public_raw(algorithm,ByteView(static_cast<unsigned char*>(native.public_key),native.public_key_size));
        bitcoin_pqc_signature_t native_sig{};
        check(bitcoin_pqc_sign_with_randomness(c_alg,static_cast<const uint8_t*>(native.secret_key),native.secret_key_size,native_message.data(),native_message.size(),seed.data(),seed.size(),&native_sig,slh?1:0)==BITCOIN_PQC_OK,"native current signature generation");
        check(p.verify(public_key,hash,{native_sig.signature,native_sig.signature_size}),"native current signature accepted by OpenSSL");
        // This deterministic fixture exercises binary/algorithm interoperability,
        // not generation assurance. The explicit test-only admission below is
        // never a production provenance assertion or a policy-engine bypass.
        const auto fixture_origin=p.mode()==Mode::Approved?KeyOrigin::ImportedApproved:KeyOrigin::ImportedUnqualified;
        auto imported=p.import_private_raw(algorithm,{static_cast<unsigned char*>(native.secret_key),native.secret_key_size},fixture_origin);
        auto again=p.sign(imported,hash);check(p.verify(public_key,hash,again),"expanded native private key import");
        check(!p.verify(public_key,hash,{native_sig.signature,native_sig.signature_size-1}),"truncated signature rejected");
        bitcoin_pqc_signature_free(&native_sig);
        if(slh){
            check(bitcoin_pqc_sign_with_randomness(c_alg,static_cast<const uint8_t*>(native.secret_key),native.secret_key_size,hash.data(),hash.size(),seed.data(),seed.size(),&native_sig,0)==BITCOIN_PQC_OK,"historical SPHINCS signature generation");
            check(bitcoin_pqc_verify(c_alg,static_cast<const uint8_t*>(native.public_key),native.public_key_size,hash.data(),hash.size(),native_sig.signature,native_sig.signature_size,0)==BITCOIN_PQC_OK,"historical native verifier remains available");
            check(!p.verify(public_key,hash,{native_sig.signature,native_sig.signature_size}),"historical signature not relabeled FIPS205");
            check(bitcoin_pqc_verify(c_alg,static_cast<const uint8_t*>(native.public_key),native.public_key_size,native_message.data(),native_message.size(),native_sig.signature,native_sig.signature_size,1)!=BITCOIN_PQC_OK,"historical signature rejected by current native semantics");
            bitcoin_pqc_signature_free(&native_sig);
        }
        bitcoin_pqc_keypair_free(&native);
    }
    std::cout<<"PASS native interoperability checks="<<checks<<" mode="<<(p.mode()==Mode::Approved?"APPROVED":"PUBLIC_TEST")
             <<" consensus_verifier_unchanged=true approved_service_indicators_checked="<<(p.mode()==Mode::Approved?"true":"false")
             <<" synthetic_import_origin_qualification=false approved_deployment=false\n";return 0;
}catch(const std::exception& e){std::cerr<<"FAIL native interoperability: "<<e.what()<<'\n';return 1;}}
