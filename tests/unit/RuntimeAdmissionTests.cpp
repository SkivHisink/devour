#include "RuntimeOwnerLeaseTestFixture.h"
#include <condition_variable>
#include <thread>
using namespace runtime_test;

namespace {
void revocation() {
    lateAfterRevoke();
    auto slot=std::make_shared<Slot>(); Provider p(slot); Effects e;
    auto result=RuntimeFactoryHost::create(p,factory(e)); auto ticket=result.host->ticket();
    { const std::lock_guard lock(slot->mutex); slot->owner=0; }
    expect(!ticket.run([&]{++e.lateWrites;}) && !result.host->ticket().run([&]{++e.lateWrites;}),"lost lease renewed callback authority");
    expect(e.lateWrites==0,"lost lease wrote store");

    // A callback already queued on another thread runs only after Stop has
    // invalidated its captured epoch. Synchronization is deterministic; no sleep.
    auto slot2=std::make_shared<Slot>(); Provider p2(slot2); Effects e2;
    auto host=RuntimeFactoryHost::create(p2,factory(e2)); auto queued=host.host->ticket();
    std::mutex mutex; std::condition_variable condition; bool ready=false,stopped=false;
    bool callbackAdmitted=true;
    std::jthread worker([&] {
        { std::unique_lock lock(mutex); ready=true; condition.notify_all(); condition.wait(lock,[&]{return stopped;}); }
        callbackAdmitted=queued.run([&]{++e2.lateWrites;});
    });
    { std::unique_lock lock(mutex); condition.wait(lock,[&]{return ready;}); }
    host.host->revoke();
    { const std::lock_guard lock(mutex); stopped=true; } condition.notify_all(); worker.join();
    expect(!callbackAdmitted && e2.lateWrites==0,"Stop lost race to queued callback");
}
void teardownAndFailure() {
    auto slot=std::make_shared<Slot>(); Provider p(slot); Effects e;
    bool threw=false;
    try { (void)RuntimeFactoryHost::create(p,[](const auto&)->std::unique_ptr<RuntimeComposition> { throw std::runtime_error("fixture factory failure"); }); }
    catch(const std::runtime_error&) { threw=true; }
    expect(threw,"factory exception hidden");
    auto null=RuntimeFactoryHost::create(p,[](const auto&)->std::unique_ptr<RuntimeComposition> { return {}; });
    expect(!null.host,"null composition admitted");
    struct Teardown final : RuntimeComposition {
        Provider& p; Effects& e; RuntimeMutationTicket ticket;
        Teardown(Provider& provider,Effects& effects,const RuntimeMutationTicket& t):p(provider),e(effects),ticket(t) {}
        ~Teardown() override {
            expect(!ticket.run([&]{++e.lateWrites;}),"destructor callback kept authority");
            expect(!RuntimeFactoryHost::create(p,factory(e)).host,"lease released before dependency teardown");
        }
    };
    auto a=RuntimeFactoryHost::create(p,[&](const auto& t) { return std::make_unique<Teardown>(p,e,t); });
    expect(a.host!=nullptr,"failure left stale owner"); a.host.reset();
    expect(RuntimeFactoryHost::create(p,factory(e)).host!=nullptr,"teardown leaked lease");

    auto nested=RuntimeFactoryHost::create(p,[&](const auto& t) {
        expect(t.run([&]{++e.lateWrites;}),"nested factory ticket deadlocked or refused");
        return std::make_unique<Composition>(e);
    });
    auto t=nested.host->ticket();
    expect(!t.run([&]{nested.host->revoke();}),"callback-self-revoke kept old epoch");
    auto destroy=nested.host->ticket();
    expect(!destroy.run([&] {
        nested.host.reset();
        expect(!RuntimeFactoryHost::create(p,factory(e)).host,"self-destruction released lease inside active callback");
    }),"destroyed host callback retained authority");
    expect(RuntimeFactoryHost::create(p,factory(e)).host!=nullptr,"outermost callback leaked lease");

    auto lost=RuntimeFactoryHost::create(p,[&](const auto& admitted) {
        { const std::lock_guard lock(slot->mutex); slot->owner=0; }
        expect(!admitted.run([&]{++e.lateWrites;}),"loss during factory admitted writer");
        return std::make_unique<RuntimeComposition>();
    });
    expect(!lost.host && lost.status==RuntimeOwnerStatus::Unavailable,"lost factory returned acquired host");
}
}
int main(int argc,char** argv) {
    try {
#ifdef DEVOUR_A3_MUTATION_CONTROL
        (void)argc; (void)argv;
        int caught=0;
        for(const auto& entry: {std::pair{beforeComposition,"losing admission constructed dependencies/writers"},
                                std::pair{lateAfterRevoke,"revoked epoch allowed late store write"}}) {
            try { entry.first(); }
            catch(const std::runtime_error& e) {
                expect(std::string(e.what())==entry.second,"mutation failed a different assertion");
                ++caught; std::cout<<"EXPECTED RED: "<<e.what()<<'\n';
            }
        }
        expect(caught==2,"removed owner/epoch fences escaped observable assertion");
        std::cout<<"PASS two production-source mutations detected\n";
#else
        expect(argc==2,"exact mode required"); const std::string mode=argv[1];
        if(mode=="before") { beforeComposition(); teardownAndFailure(); }
        else if(mode=="revoke") revocation(); else throw std::runtime_error("unknown mode");
        std::cout<<"PASS "<<mode<<'\n';
#endif
        return 0;
    } catch(const std::exception& e) { std::cerr<<"FAIL "<<e.what()<<'\n'; return 1; }
}
