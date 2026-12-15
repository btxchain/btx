// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
// Integration execution is not a deployment CMVP qualification assertion.
#include <btx/cryptocore/provider.hpp>
#include <iostream>
#include <fstream>
#include <openssl/self_test.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#include <cstring>
#include <openssl/evp.h>
using namespace btx::cryptocore;
static int checks=0;
static void require(bool b,const char*s){if(!b)throw std::runtime_error(s);++checks;}
int main(int argc,char**argv){try{
 if(argc!=5&&argc!=6){std::cerr<<"usage: provider-approved-tests MODULE CONFIG MODULE_SHA256 CONFIG_SHA256\n";return 2;}
 Config c;c.module_file=argv[1];c.integrity_config_file=argv[2];c.expected_module_sha256=argv[3];c.expected_config_sha256=argv[4];
 c.expected_operating_environment=Provider::operating_environment();c.deployment_qualification_id="INTEGRATION_TEST_ONLY_NO_DEPLOYMENT_QUALIFICATION";
 Provider p(c);
 if(argc==6&&std::string(argv[5])=="--corrupt-selftest") {
  OSSL_SELF_TEST_set_callback(p.libctx(),[](const OSSL_PARAM params[],void*)->int{
   const OSSL_PARAM* p=OSSL_PARAM_locate_const(params,OSSL_PROV_PARAM_SELF_TEST_PHASE);const char* phase=nullptr;
   return !(p&&OSSL_PARAM_get_utf8_string_ptr(p,&phase)==1&&phase&&std::strcmp(phase,OSSL_SELF_TEST_PHASE_CORRUPT)==0);
  },nullptr);
  bool failed=false;try{p.self_test();}catch(const CryptoError&e){failed=e.code()==ErrorCode::SelfTestFailure;}
  require(failed&&!p.healthy(),"actual selftest failure latched");
  bool refused=false;try{p.random(32);}catch(const CryptoError&e){refused=e.code()==ErrorCode::SelfTestFailure;}
  require(refused,"no random after actual selftest failure");
  std::cout<<"PASS actual failed-selftest remains fail-closed checks="<<checks<<"\n";return 0;
 }
 require(p.mode()==Mode::Approved,"approved context");require(p.evidence().approved_property_selection,"approved properties");
 require(p.evidence().initialization_self_tests_passed,"self tests passed");
 auto key=p.random(32);require(key.size()==32,"DRBG approved output");
 auto digest=p.hash(Digest::Sha384,bytes_of("BTX CryptoCore"));require(digest.size()==48,"SHA384 indicator");
 auto mac=p.hmac(Digest::Sha512,key,bytes_of("record"));require(mac.size()==64,"HMAC indicator");
 for(auto a:{Algorithm::MlDsa44,Algorithm::MlDsa87,Algorithm::SlhDsaShake128s}){
  auto signing=p.generate_key(a);auto pub=p.import_public_der(a,p.export_public_der(signing));
  auto sig=p.sign(signing,bytes_of("message"),bytes_of("BTX/ApprovedTest/v1"));require(p.verify(pub,bytes_of("message"),sig,bytes_of("BTX/ApprovedTest/v1")),"PQ signature approved");
  sig[0]^=1;require(!p.verify(pub,bytes_of("message"),sig,bytes_of("BTX/ApprovedTest/v1")),"invalid PQ signature rejected");
  auto der=p.export_private_der(signing);auto imported=p.import_private_der(a,der,KeyOrigin::ImportedUnqualified);
  require(constant_time_equal(der,p.export_private_der(imported)),"unqualified import encoding preserves bytes");
  auto raw=p.export_private_raw(imported);require(!raw.empty()&&imported.origin()==KeyOrigin::ImportedUnqualified,"encoding does not qualify imported origin");
  bool refused=false;try{p.sign(imported,bytes_of("message"));}catch(const CryptoError&e){refused=e.code()==ErrorCode::UnapprovedOperation;}
  require(refused,"unqualified key origin refused");
 }
 for(auto a:{Algorithm::MlKem768,Algorithm::MlKem1024}){auto kem=p.generate_key(a);auto enc=p.encapsulate(kem);auto dec=p.decapsulate(kem,enc.ciphertext);require(constant_time_equal(enc.shared_secret,dec),"MLKEM approved");}
 auto box=p.seal(key,bytes_of("plaintext"),bytes_of("domain"));require(constant_time_equal(p.open(key,box,bytes_of("domain")),bytes_of("plaintext")),"GCM approved internal IV");
 auto secret=p.random(32);auto wrapped=p.wrap_key(key,secret);require(constant_time_equal(p.unwrap_key(key,wrapped),secret),"AES wrap approved");
 require(p.hkdf(Digest::Sha384,key,secret,bytes_of("domain"),32).size()==32,"HKDF approved");
 require(p.pbkdf2(bytes_of("correct horse battery staple"),secret,210000).size()==32,"PBKDF2 approved");
 // Provider-reported approval overrides cannot be used by direct libctx callers.
 {
  EVP_MAC* mac=EVP_MAC_fetch(p.libctx(),"HMAC",p.properties());EVP_MAC_CTX* ctx=EVP_MAC_CTX_new(mac);
  int keycheck=0;OSSL_PARAM params[]={OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,const_cast<char*>("SHA384"),0),OSSL_PARAM_construct_int(OSSL_MAC_PARAM_FIPS_KEY_CHECK,&keycheck),OSSL_PARAM_construct_end()};
  unsigned char weakkey=1;int accepted=EVP_MAC_init(ctx,&weakkey,1,params);EVP_MAC_CTX_free(ctx);EVP_MAC_free(mac);
  require(accepted!=1,"provider-reported unapproved operation callback rejected");
 }
 p.self_test();require(p.healthy(),"on demand self test");
 p.fail_closed();require(!p.healthy(),"failure remains latched");
 std::cout<<"PASS approved provider checks="<<checks<<" approved_service_indicators_checked=true deployment_qualification=false\n";
 return 0;
}catch(const std::exception&e){std::cerr<<"FAIL approved provider: "<<e.what()<<"\n";return 1;}}
