// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#include <btx/cryptocore/hsm.hpp>
#include <algorithm>
#include <iostream>
#include <functional>
using namespace btx::cryptocore;
static int count=0;
static void require(bool b,const char*s){if(!b)throw std::runtime_error(s);++count;}
static void rejects(const std::function<void()>&f){try{f();}catch(const CryptoError&){++count;return;}throw std::runtime_error("expected HSM validation refusal");}
int main(){try{
 HsmQualification q;q.id="qualification-1";q.certificate_id="EXAMPLE-NOT-A-CERTIFICATE";q.approved_service_reference="signed-laboratory-record-required";
 q.module_file="/opt/btx/modules/pkcs11.so";q.module_sha256=std::string(64,'a');q.provider_name="pkcs11";q.provider_version="qualified-version-required";
 q.operating_environment=Provider::operating_environment();q.key_uri="pkcs11:token=Treasury;serial=1234;object=signer;type=private";q.public_key_sha384=std::string(96,'b');
 q.signature_contexts={"","BTX/Receipt/v1"};q.not_before_utc=1000;q.expires_utc=2000;
 auto encoded=encode_hsm_qualification(q);require(encoded==encode_hsm_qualification(q),"qualification stable encoding");
 auto other=q;other.revocation_epoch=1;require(encoded!=encode_hsm_qualification(other),"epoch bound into qualification");
 other=q;other.signature_contexts={"B","A"};rejects([&]{encode_hsm_qualification(other);});
 other=q;other.signature_contexts={"A","A"};rejects([&]{encode_hsm_qualification(other);});
 other=q;other.provider_name="default";rejects([&]{encode_hsm_qualification(other);});
 other=q;other.module_sha256[0]='A';rejects([&]{encode_hsm_qualification(other);});
 other=q;other.expires_utc=other.not_before_utc+86401;rejects([&]{encode_hsm_qualification(other);});
 other=q;other.algorithm=Algorithm::MlKem768;rejects([&]{encode_hsm_qualification(other);});
 other=q;other.id=std::string("x\0y",3);rejects([&]{encode_hsm_qualification(other);});
 other=q;other.token_module_file="/driver.so";rejects([&]{encode_hsm_qualification(other);});
 for(const auto& uri:{"file:/tmp/key.pem","pkcs11:object=key;type=private","pkcs11:token=a;serial=1;object=x;type=private?pin-value=secret","pkcs11:token=a;serial=1;object=x;type=private;pin-source=cmd","pkcs11:token=a;serial=1;object=x;type=private;type=private","pkcs11:token=a;serial=1;object=%X0;type=private"})rejects([&]{validate_pkcs11_private_uri(uri);});
 validate_pkcs11_private_uri("pkcs11:token=Bank%20A;serial=001;id=%01%02;type=private");++count;
 Provider p(Config::public_test());auto kek=p.random(32);auto pin=bytes_of("0123456789ABCDEF");auto sealed=seal_hsm_pin(p,kek,q,pin);
 require(std::search(sealed.begin(),sealed.end(),pin.begin(),pin.end())==sealed.end(),"PIN not stored in cleartext");
 AeadBox box;std::copy_n(sealed.data()+7,12,box.nonce.begin());std::copy_n(sealed.end()-16,16,box.tag.begin());box.ciphertext.assign(sealed.begin()+19,sealed.end()-16);
 rejects([&]{p.open(kek,box,bytes_of("wrong-associated-data"));});
 rejects([&]{seal_hsm_pin(p,kek,q,Bytes(257,1));});
 auto root=p.generate_key(Algorithm::MlDsa87);SignedHsmQualification signedq{q,p.sign(root,encoded,bytes_of("BTX/HsmQualification/v1"))};
 rejects([&]{HsmProvider hsm(p,root,signedq,sealed,kek,0);});
 std::cout<<"PASS HSM qualification/URI/PIN checks="<<count<<" hardware_execution_tested=false\n";return 0;
}catch(const std::exception&e){std::cerr<<"FAIL HSM: "<<e.what()<<"\n";return 1;}}
