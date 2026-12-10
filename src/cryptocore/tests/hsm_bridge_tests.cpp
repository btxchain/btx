// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#include "../src/hsm_bridge.hpp"
#include <iostream>
#include <functional>
using namespace btx::cryptocore;
using namespace btx::cryptocore::bridge;
static int checks=0;
static void check(bool b){if(!b)throw std::runtime_error("HSM bridge check");++checks;}
static void reject(const std::function<void()>&f){try{f();}catch(const CryptoError&){++checks;return;}throw std::runtime_error("HSM bridge expected refusal");}
int main(){try{
 for(const auto&s:{"====","A===","!AAA","AA=A","/x==","AAA"})reject([&]{hsm_detail::binary(s,32);});
 check(hsm_detail::binary("AQID",3)==Bytes({1,2,3}));
 UniValue m(UniValue::VOBJ),signers(UniValue::VOBJ),entry(UniValue::VOBJ);signers.pushKV("treasury",entry);m.pushKV("external_signers",signers);
 check(has_external_signer(m,"treasury"));check(!has_external_signer(m,"unknown"));
 UniValue duplicate;check(duplicate.read("{\"x\":1,\"x\":2}"));reject([&]{hsm_detail::shape(duplicate,{"x"});});
 UniValue extra;check(extra.read("{\"x\":1,\"uri\":\"pkcs11:attacker\"}"));reject([&]{hsm_detail::shape(extra,{"x"});});
 UniValue q;check(q.read("{\"version\":\"BTX/HsmQualification/v1\"}"));reject([&]{hsm_detail::qualification(q);});
 Provider p(Config::public_test());reject([&]{external_sign(p,m,"treasury","ML-DSA-44",Bytes(32),{});});
 std::cout<<"PASS HSM bridge parse/reference checks="<<checks<<" hardware_execution_tested=false\n";return 0;
}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
