// Copyright (c) 2026 The BTX developers. Distributed under the MIT license.
#include <btx/cryptocore/build_identity.hpp>
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <functional>
#include <sys/stat.h>
using namespace btx::cryptocore;
int main(){try{
    Provider provider(Config::public_test());unsigned checks=0;
    auto require=[&](bool value){if(!value)throw std::runtime_error("build identity assertion");++checks;};
    auto reject=[&](std::function<void()> fn){bool failed=false;try{fn();}catch(const CryptoError&){failed=true;}require(failed);};
    auto identity=capture_build_identity(provider,false);require(identity.files.size()==3);
    require(identity.files[0].role=="application");require(identity.files[1].role=="libcrypto");require(identity.files[2].role=="libssl");
    for(std::size_t i=0;i<3;++i)for(std::size_t j=i+1;j<3;++j){
        struct stat a{},b{};require(stat(identity.files[i].path.c_str(),&a)==0 && stat(identity.files[j].path.c_str(),&b)==0);
        require(identity.files[i].path!=identity.files[j].path && (a.st_dev!=b.st_dev || a.st_ino!=b.st_ino));
    }
    verify_build_identity(provider,identity,false);++checks;
    for(std::size_t i=0;i<3;++i){auto changed=identity;changed.files[i].sha384[0]=changed.files[i].sha384[0]=='0'?'1':'0';reject([&]{verify_build_identity(provider,changed,false);});}
    auto changed=identity;changed.library_version+="-replacement";reject([&]{verify_build_identity(provider,changed,false);});
    changed=identity;std::swap(changed.files[0],changed.files[1]);reject([&]{verify_build_identity(provider,changed,false);});
    changed=identity;changed.files[1].path=identity.files[0].path;changed.files[1].sha384=identity.files[0].sha384;
    reject([&]{verify_build_identity(provider,changed,false);});
    setenv("LD_PRELOAD","unauthorized-loader-object",1);reject([&]{capture_build_identity(provider,false);});unsetenv("LD_PRELOAD");
    Bytes input(20000000,42);std::size_t at=0;
    auto digest=provider.hash_stream(Digest::Sha384,[&](std::span<std::uint8_t>b){auto n=std::min(b.size(),input.size()-at);std::copy_n(input.data()+at,n,b.data());at+=n;return n;},input.size());
    Config c=Config::public_test();c.max_operation_bytes=input.size();Provider large(c);require(digest==large.hash(Digest::Sha384,input));
    at=0;reject([&]{provider.hash_stream(Digest::Sha384,[&](std::span<std::uint8_t>b){auto n=std::min(b.size(),input.size()-at);at+=n;return n;},100);});
    std::cout<<"{\"checks\":"<<checks<<",\"pass\":true,\"deployment_qualified\":false}\n";
    return 0;
}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
