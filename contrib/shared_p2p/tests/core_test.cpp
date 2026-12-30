#include <shared_p2p/core.h>
#include <cassert>
#include <iostream>
int main(){using namespace btx::p2p;Core c;c.Start(std::string(64,'a'));
 assert(c.Admit(Service::ModelNet,"key","group","CLASSICAL").empty());
 auto s=c.Admit(Service::SwapNet,"peer","group","BTX_VERSION_HANDSHAKE");assert(!s.empty());
 assert(!c.Charge(Service::ModelNet,s,1,true));assert(c.Charge(Service::SwapNet,s,100,true));
 auto m=c.Admit(Service::ModelNet,"pin","group","PQ1/TLS1.3/MLKEM768/MLDSA44");assert(!m.empty());
 assert(c.Charge(Service::ModelNet,m,4096,false));assert(c.Status(Service::ModelNet).ingress_bytes==4096);
 assert(c.PublishVerified(Service::SwapNet,{"offer","signed-payload",1,200},100));
 assert(!c.PublishVerified(Service::SwapNet,{"offer","conflict",1,200},100));
 assert(c.PublishVerified(Service::SwapNet,{"offer","revision",2,200},100));
 assert(c.Page(Service::ModelNet,"",10,100).empty());assert(c.Page(Service::SwapNet,"",10,100).size()==1);
 assert(c.Page(Service::SwapNet,"",10,201).empty());c.Close(Service::SwapNet,s);assert(!c.Charge(Service::SwapNet,s,1,true));
 // Expired routes must be evicted when the 8192-identity cap is reached.
 for(int i=0;i<8192;++i)assert(c.LearnRoute(Service::ModelNet,"id-"+std::to_string(i),"hop",200,100));
 assert(c.Routes(Service::ModelNet,"id-0",5000).empty());
 assert(c.LearnRoute(Service::ModelNet,"fresh-id","hop-new",5200,5000));
 assert(c.Routes(Service::ModelNet,"fresh-id",5000)==std::vector<std::string>{"hop-new"});
 // Expired ComputeNet catalog entries keep high-water protection below cap,
 // but must not permanently brick publishing once 2048 keys have expired.
 assert(c.EnableComputeNet());
 for(int i=0;i<2048;++i)assert(c.PublishVerified(Service::ComputeNet,{"cn-"+std::to_string(i),"payload",1,200+i},100));
 assert(c.Page(Service::ComputeNet,"",10,5000).empty());
 assert(!c.PublishVerified(Service::ComputeNet,{"cn-2047","replayed",1,5200},5000));
 assert(c.PublishVerified(Service::ComputeNet,{"fresh-cn","fresh-payload",1,5200},5000));
 assert(c.Page(Service::ComputeNet,"",10,5000).size()==1);
 // A ComputeNet global-bucket rejection must not drain the peer's own bucket,
 // and a per-peer rejection must not drain the global bucket.
 {
  Core q;q.Start(std::string(64,'b'));assert(q.EnableComputeNet());
  const std::int64_t t0=NowMs()+1000;
  for(int i=0;i<8;++i){
   auto d=q.Admit(Service::ComputeNet,"drainer-"+std::to_string(i),"g"+std::to_string(i),"CRYPTOCORE_PRIVATE/MLDSA87/MLKEM1024",t0);
   assert(!d.empty()&&q.Charge(Service::ComputeNet,d,65536,false,t0));
  }
  auto victim=q.Admit(Service::ComputeNet,"victim","gv","CRYPTOCORE_PRIVATE/MLDSA87/MLKEM1024",t0);
  auto bystander=q.Admit(Service::ComputeNet,"bystander","gb","CRYPTOCORE_PRIVATE/MLDSA87/MLKEM1024",t0);
  assert(!victim.empty()&&!bystander.empty());
  assert(!q.Charge(Service::ComputeNet,victim,65536,false,t0));
  assert(q.Charge(Service::ComputeNet,victim,65536,false,t0+500));
  assert(!q.Charge(Service::ComputeNet,victim,65536,false,t0+1000));
  assert(q.Charge(Service::ComputeNet,bystander,65536,false,t0+1000));
 }
 std::cout<<"shared-core service isolation, replay, budgets and expiry passed\n";
}
