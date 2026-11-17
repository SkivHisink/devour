#include "RuntimeOwnerLeaseTestFixture.h"
#include <barrier>
#include <thread>
#include <vector>

using namespace runtime_test;
namespace {
void aliases() {
    // Same principal, distinct accounts/state aliases/logon sessions all address
    // exactly the same injected kernel slot. None is an acquisition argument.
    const auto name=runtimeOwnerNamespace("S-1-5-21-100-200-300-1001");
    expect(name=="Global\\Devour.ClientRuntime.Owner.v1.S-1-5-21-100-200-300-1001","principal namespace changed");
    expect(name!=runtimeOwnerNamespace("S-1-5-21-100-200-300-1002"),"foreign principals collide");
    for(const auto* bad:{"","S-1-","S-1-5-01","S-1-5-1/../2","S-1-5-1\\other","s-1-5-1","S-1-5-4294967296","S-1-5-1-"}) {
        bool refused=false; try { (void)runtimeOwnerNamespace(bad); } catch(const std::invalid_argument&) { refused=true; }
        expect(refused,"noncanonical SID alias accepted");
    }
    auto slot=std::make_shared<Slot>(); Effects e; Provider p(slot);
    auto a=RuntimeFactoryHost::create(p,factory(e));
    for(const auto* account:{"a","b","portable/../system"}) for(const auto session:{0,1,99}) {
        const std::string state=std::string("fixture/")+account+std::to_string(session);
        (void)state;
        Provider alias(slot); auto other=RuntimeFactoryHost::create(alias,factory(e));
        expect(!other.host && other.status==RuntimeOwnerStatus::OwnerConflict,"account/path/session alias created second owner");
    }
    e.unchangedAtOne();
    auto foreignSlot=std::make_shared<Slot>(); Provider foreign(foreignSlot); Effects foreignEffects;
    expect(RuntimeFactoryHost::create(foreign,factory(foreignEffects)).host!=nullptr,"independent principal refused");
}
void raceAndDeath() {
    constexpr int count=16;
    auto slot=std::make_shared<Slot>(); Effects e;
    std::barrier ready(count),done(count); std::atomic<int> won{},conflicts{};
    std::vector<std::jthread> threads;
    for(int i=0;i<count;++i) threads.emplace_back([&] {
        Provider p(slot); ready.arrive_and_wait(); auto a=RuntimeFactoryHost::create(p,factory(e));
        if(a.host) ++won; else if(a.status==RuntimeOwnerStatus::OwnerConflict) ++conflicts;
        done.arrive_and_wait(); // winner remains alive through all acquisitions
    });
    threads.clear();
    expect(won==1 && conflicts==count-1 && e.compositions==1 && e.writers==0,"race admitted duplicate principal writers");
    Provider p(slot); auto old=RuntimeFactoryHost::create(p,factory(e)); auto late=old.host->ticket();
    // Injected owner death/lease loss, not a real Windows process test.
    { const std::lock_guard lock(slot->mutex); slot->owner=0; }
    expect(!late.run([&]{++e.lateWrites;}) && e.lateWrites==0,"lease loss admitted late writer");
    auto replacement=RuntimeFactoryHost::create(p,factory(e));
    expect(replacement.host!=nullptr,"proven owner death did not permit fresh admission");
    old.host.reset(); // old lease destructor must not release replacement lease
    auto conflict=RuntimeFactoryHost::create(p,factory(e));
    expect(!conflict.host && conflict.status==RuntimeOwnerStatus::OwnerConflict,"old destructor released successor lease");
}
}
int main(int argc,char** argv) {
    try {
        expect(argc==2,"exact test mode required"); const std::string mode=argv[1];
        if(mode=="aliases") aliases(); else if(mode=="race") raceAndDeath(); else throw std::runtime_error("unknown mode");
        std::cout<<"PASS "<<mode<<" (inert principal model; native cross-session NOT_EXECUTED)\n"; return 0;
    } catch(const std::exception& e) { std::cerr<<"FAIL "<<e.what()<<'\n'; return 1; }
}
