// Copyright (c) 2026 The BTX developers. MIT license.
#include "bridge_internal.hpp"
int main(int argc,char** argv){
    try{
        require(argc==4&&std::string(argv[1])=="rpc"&&std::string(argv[2])=="--manifest","usage: btx-cryptocore-tool rpc --manifest ABSOLUTE_PATH");
        // Process environment cannot select a provider or configuration.
        unsetenv("OPENSSL_CONF");unsetenv("OPENSSL_CONF_INCLUDE");unsetenv("OPENSSL_MODULES");unsetenv("OPENSSL_ENGINES");
        auto bytes=readfile(argv[3],1024*1024);auto manifest=parse({bytes.begin(),bytes.end()});auto cfg=config(manifest);
        if(cfg.mode==Mode::Approved){bytes=readfile(argv[3],1024*1024,false,true);manifest=parse({bytes.begin(),bytes.end()});cfg=config(manifest);}
        Provider p(cfg);std::string input;std::array<char,65536> buf{};
        struct WipeInput{std::string& s;~WipeInput(){if(!s.empty())OPENSSL_cleanse(s.data(),s.size());}} wipe_input{input};
        while(std::cin){std::cin.read(buf.data(),buf.size());auto n=std::cin.gcount();require(input.size()+n<=MAX_JSON,"request limit");input.append(buf.data(),n);}auto request=parse(input);shape(request,{"version","op","args"});require(num(request,"version")==1,"request version");
        // Validate qualification before any operation can mutate state or use a key.
        auto before=evidence(p,manifest);auto operation=str(request,"op");
        if(cfg.mode==Mode::Approved&&operation!="status"&&operation!="build_identity"){
            require(before["deployment_qualified"].isBool()&&before["deployment_qualified"].get_bool(),"approved deployment is not qualified");
            bool qualified=false;for(const auto& service:before["qualified_services"].getValues())
                if(str(service,"operation")==operation)qualified=true;
            require(qualified,"operation is not in deployment qualification scope");
        }
        auto result=execute(p,manifest,operation,request["args"]);p.require_healthy();UniValue response(UniValue::VOBJ);
        response.pushKV("version",1);response.pushKV("ok",true);response.pushKV("result",result);response.pushKV("evidence",evidence(p,manifest));std::cout<<response.write()<<'\n';return 0;
    }catch(const std::exception& e){std::cerr<<"CryptoCore request rejected: "<<e.what()<<'\n';return 1;}
}
