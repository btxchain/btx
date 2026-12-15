// Copyright (c) 2026 The BTX developers. MIT license.
#include <swapnet/transport.h>
#include <iostream>
#include <stdexcept>
static int checks=0;
static void check(bool v){if(!v)throw std::runtime_error("public/private transport boundary");++checks;}
int main(){try{
    const std::string genesis(64,'a');swapnet::Transport transport(genesis);transport.PeerReady(7,1);
    check(transport.Receive(7,"swhello","2:"+genesis,2));
    while(transport.TakeOutbound()){}
    check(transport.Send(7,"swterms","public-default-compatible"));
    check(transport.Receive(7,"swreceipt","public-default-compatible",1000));
    check(transport.GetStats().inbound==1&&transport.GetStats().outbound==1);
    transport.SetPrivateRequired(true);
    check(transport.GetStats().inbound==0&&transport.GetStats().outbound==0);
    for(const auto* command:{"swrfq","swquote","swterms","swreceipt","swcap","sworeq"}){
        check(!transport.Send(7,command,"private"));check(!transport.Receive(7,command,"private",10000));
    }
    check(transport.Send(7,"swget","discovery"));check(transport.Receive(7,"swget","discovery",20000));
    auto inbound=transport.TakeInbound();check(inbound&&inbound->command=="swget");
    auto outbound=transport.TakeOutbound();check(outbound&&outbound->command=="swget");
    check(std::string(swapnet::Transport::PUBLIC_ASSURANCE)=="BTX_VERSION_HANDSHAKE");
    transport.SetPrivateRequired(false);check(transport.Send(7,"swterms","public-default-compatible"));
    transport.SetEnabled(false);check(!transport.Send(7,"swterms","disabled")&&transport.AdmittedPeers().empty());
    std::cout<<"PASS public transport boundary checks="<<checks<<"\n";return 0;
}catch(const std::exception&e){std::cerr<<e.what()<<'\n';return 1;}}
