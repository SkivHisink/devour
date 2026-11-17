#include "client/RulesetCache.h"
#include "RulesetFixtureSupport.h"
#include <iostream>

using namespace devour::client;
using namespace devour::tests::ruleset;
namespace {
// No files/native APIs. Tracks volatile writes and durable names independently;
// a NEW instance discards unflushed state, like a power-loss restart.
struct FakeBackend final:IRulesetCacheBackend {
    std::map<RulesetCacheSlot,std::string> durable,visible,temporary;
    std::string crashAt;
    bool dead{false},persistRename{false},locked{false};
    unsigned writes{0};
    static std::string name(RulesetCacheSlot s) { return s==RulesetCacheSlot::Bundle?"bundle":s==RulesetCacheSlot::Ledger?"ledger":"receipt"; }
    void point(RulesetCacheSlot s,const char* op) {
        if (dead) throw std::runtime_error("simulated_process_death");
        if (crashAt==name(s)+"."+op) { dead=true;throw std::runtime_error("simulated_process_death"); }
    }
    bool lock() override { if(dead||locked)return false;locked=true;return true; }
    void unlock() noexcept override { locked=false; }
    RulesetCacheRead read(RulesetCacheSlot s) override {
        point(s,"read");auto it=visible.find(s);return it==visible.end()?RulesetCacheRead{RulesetCacheReadStatus::Missing,{}}:RulesetCacheRead{RulesetCacheReadStatus::Present,it->second};
    }
    std::optional<std::string> seal(RulesetCacheSlot s,std::string_view raw) override {
        point(s,"seal");return name(s)+":"+rulesetSha256(std::string(name(s))+std::string(raw))+":"+std::string(raw);
    }
    std::optional<std::string> unseal(RulesetCacheSlot s,std::string_view value) override {
        point(s,"unseal");const auto prefix=name(s)+":";
        if (!value.starts_with(prefix) || value.size()<prefix.size()+65)return std::nullopt;
        const auto raw=value.substr(prefix.size()+65);
        if (value.substr(prefix.size(),64)!=rulesetSha256(name(s)+std::string(raw)))return std::nullopt;
        return std::string(raw);
    }
    bool writeTemporary(RulesetCacheSlot s,std::string_view raw) override {
        ++writes;temporary[s]=std::string(raw.substr(0,raw.size()/2));point(s,"partial-write");
        temporary[s]=raw;point(s,"write");return true;
    }
    bool flushTemporary(RulesetCacheSlot s) override { point(s,"flush");return true; }
    bool replace(RulesetCacheSlot s) override {
        point(s,"rename-failure");visible[s]=temporary.at(s);
        if (persistRename)durable[s]=visible[s];point(s,"rename");return true;
    }
    bool flushDirectory(RulesetCacheSlot s) override { point(s,"directory-failure");durable[s]=visible.at(s);point(s,"directory");return true; }
    FakeBackend reboot() const { FakeBackend b;b.durable=durable;b.visible=durable;return b; }
    RulesetJson opened(RulesetCacheSlot s) { return parseRulesetJson(*unseal(s,visible.at(s)),40U*1024U*1024U); }
    void replaceFixture(RulesetCacheSlot s,const RulesetJson& j) { const auto raw=*seal(s,j.dump());visible[s]=raw;durable[s]=raw; }
};
struct Context {
    RulesetJson f=fixture();std::int64_t now=f["now"].get<std::int64_t>();
    RulesetTrustService trust{authorities(f),true};RulesetDailyInput in=fullDay(f);
    RulesetCacheGates gates{true,true,true,true,true,now+2592000};
    RulesetCacheClock clock{now,"boot-fixture-1",100000,true};
    FakeBackend backend;RulesetCacheStore store{backend,trust,"fixture-trust-epoch"};
    Context() { expect(store.initializeFromTrustedProvisioning(clock),"initialize"); }
    RulesetCacheDecision accept() { return store.acceptFreshBundle(in,control(f,false,1,now),clock,gates); }
    void advance(std::int64_t seconds) {clock.wallUnixSeconds=now+seconds;clock.bootElapsedMilliseconds=100000+static_cast<std::uint64_t>(seconds)*1000;}
};
void full(const RulesetCacheDecision& d) { expect(d.state==RulesetCacheState::FullTunnel&&!d.bundle,"full tunnel required"); }
void rebindPair(Context& c,std::uint64_t masterVersion,std::uint64_t learnedVersion) {
    auto m=parseRulesetJson(c.in.master);m["version"]=masterVersion;m["source_revision"]=masterVersion;m["source_publication_version"]=masterVersion;m["issued_at"]=timestamp(c.now);
    c.in.master=sign(m,1);
    auto l=parseRulesetJson(c.in.learned);l["master"]={{"sha256",rulesetSha256(c.in.master)},{"version",masterVersion},{"content_sha256",m["content_sha256"]}};
    l["version"]=learnedVersion;l["source_revision"]=learnedVersion;l["source_publication_version"]=learnedVersion;c.in.learned=sign(l,2);
    auto meta=parseRulesetJson(c.in.metadata);meta["version"]=12U;meta["master"]=descriptor(c.in.master);meta["learned"]=descriptor(c.in.learned);meta["master_version"]=masterVersion;meta["learned_version"]=learnedVersion;c.in.metadata=sign(meta,3);
}
void lifetime() {
    Context c;expect(c.accept().state==RulesetCacheState::Fresh,"fresh");
    c.advance(300);expect(c.store.cached(c.clock,c.gates).state==RulesetCacheState::LastKnownGood,"metadata TTL should permit LKG");
    c.advance(86399);expect(c.store.cached(c.clock,c.gates).state==RulesetCacheState::LastKnownGood,"23:59:59");
    c.advance(86400);full(c.store.cached(c.clock,c.gates));
    Context replay;expect(replay.accept().bundle.has_value(),"accept replay baseline");replay.advance(299);
    const auto before=replay.backend.opened(RulesetCacheSlot::Receipt);
    expect(replay.store.acceptFreshBundle(replay.in,control(replay.f,false,2,replay.clock.wallUnixSeconds),replay.clock,replay.gates).bundle.has_value(),"valid replay");
    expect(replay.backend.opened(RulesetCacheSlot::Receipt)==before,"replay renewed deadline");
    replay.advance(86400);full(replay.store.cached(replay.clock,replay.gates));
    Context lease;expect(lease.accept().bundle.has_value(),"lease baseline");lease.advance(100);
    auto meta=parseRulesetJson(lease.in.metadata);meta["version"]=12U;meta["issued_at"]=timestamp(lease.clock.wallUnixSeconds);meta["expires_at"]=timestamp(lease.clock.wallUnixSeconds+300);lease.in.metadata=sign(meta,3);
    auto next=lease.store.acceptFreshBundle(lease.in,control(lease.f,false,2,lease.clock.wallUnixSeconds),lease.clock,lease.gates);
    expect(next.bundle.has_value()&&next.usableUntilUnixSeconds==lease.now+86400,"new lease extended learned expiry");
}
void clocks() {
    Context c;expect(c.accept().bundle.has_value(),"clock baseline");c.advance(600);expect(c.store.cached(c.clock,c.gates).bundle.has_value(),"clock advance");
    auto restarted=c.backend.reboot();RulesetCacheStore s(restarted,c.trust,"fixture-trust-epoch");
    auto boot=c.clock;boot.bootId="boot-fixture-2";boot.bootElapsedMilliseconds=100;
    expect(s.cached(boot,c.gates).bundle.has_value(),"trusted reboot should preserve original budget");
    boot.wallUnixSeconds=c.now+86400;full(s.cached(boot,c.gates));
    Context rollback;expect(rollback.accept().bundle.has_value(),"rollback baseline");rollback.advance(600);expect(rollback.store.cached(rollback.clock,rollback.gates).bundle.has_value(),"persist time floor");
    auto b=rollback.backend.reboot();RulesetCacheStore r(b,rollback.trust,"fixture-trust-epoch");auto t=rollback.clock;t.wallUnixSeconds-=1;full(r.cached(t,rollback.gates));
    auto b2=rollback.backend.reboot();RulesetCacheStore r2(b2,rollback.trust,"fixture-trust-epoch");t=rollback.clock;t.bootElapsedMilliseconds-=1;full(r2.cached(t,rollback.gates));
    Context sleep;expect(sleep.accept().bundle.has_value(),"sleep baseline");sleep.clock.bootElapsedMilliseconds+=86400000;full(sleep.store.cached(sleep.clock,sleep.gates));
    Context unknown;expect(unknown.accept().bundle.has_value(),"unknown baseline");unknown.clock.bootId="new-boot";unknown.clock.trusted=false;full(unknown.store.cached(unknown.clock,unknown.gates));
}
void faults() {
    unsigned boundaries=0;
    for(const bool persist:{false,true})for(const auto slot:{"bundle","ledger","receipt"})
      for(const auto op:{"seal","partial-write","write","flush","rename-failure","rename","directory-failure","directory"}) {
        Context c;c.backend.crashAt=std::string(slot)+"."+op;c.backend.persistRename=persist;
        full(c.accept());auto restarted=c.backend.reboot();RulesetCacheStore s(restarted,c.trust,"fixture-trust-epoch");
        auto decision=s.cached(c.clock,c.gates);
        if (std::string(slot)=="receipt"&&std::string(op)=="directory")expect(decision.bundle.has_value(),"fully durable tuple lost");
        else if (std::string(slot)=="receipt"&&persist&&(std::string(op)=="rename"||std::string(op)=="directory-failure"))expect(decision.bundle.has_value(),"fully replaced tuple lost");
        else full(decision);
        expect(!s.initializeFromTrustedProvisioning(c.clock),"fault reset retained floors");++boundaries;
      }
    std::cout<<"[PASS] "<<boundaries<<" durable crash boundaries, NEW invocation/reboot\n";
    Context update;expect(update.accept().bundle.has_value(),"update baseline");
    auto meta=parseRulesetJson(update.in.metadata);meta["version"]=12U;update.in.metadata=sign(meta,3);
    update.backend.crashAt="receipt.write";full(update.store.acceptFreshBundle(update.in,control(update.f,false,2,update.now),update.clock,update.gates));
    auto restarted=update.backend.reboot();RulesetCacheStore s(restarted,update.trust,"fixture-trust-epoch");full(s.cached(update.clock,update.gates));
    auto ledger=restarted.opened(RulesetCacheSlot::Ledger);expect(ledger["floors"]["devour-ruleset-daily"]["version"].get<std::uint64_t>()==12,"floor reservation lost");
    full(s.acceptFreshBundle(input(update.f),control(update.f,false,3,update.now),update.clock,update.gates));
    auto recovery=parseRulesetJson(update.in.metadata);recovery["version"]=13U;update.in.metadata=sign(recovery,3);
    expect(s.acceptFreshBundle(update.in,control(update.f,false,4,update.now),update.clock,update.gates).bundle.has_value(),"higher fetch failed to recover reserved floors");
    expect(restarted.opened(RulesetCacheSlot::Ledger)["floors"]["devour-ruleset-daily"]["version"].get<std::uint64_t>()==13,"recovery reset floor");
}
void countersAndIntegrity() {
    for(const auto mode:{0,1,2}) {
        Context c;expect(c.accept().bundle.has_value(),"counter baseline");const auto before=c.backend.opened(RulesetCacheSlot::Ledger)["floors"];
        auto meta=parseRulesetJson(c.in.metadata);meta["version"]=mode==0?10U:11U;
        if(mode==1)meta["issued_at"]=timestamp(c.now-1);
        c.in.metadata=sign(meta,3);
        if(mode==2) {const auto at=c.in.metadata.find("\"version\":11");expect(at!=std::string::npos,"float mutation anchor");c.in.metadata.replace(at,12,"\"version\":11.0");}
        full(c.store.acceptFreshBundle(c.in,control(c.f,false,2,c.now),c.clock,c.gates));
        expect(c.backend.opened(RulesetCacheSlot::Ledger)["floors"]==before,"rejected counter changed floors");
    }
    for(const auto [master,learned]:{std::pair{6U,10U},std::pair{7U,10U},std::pair{8U,8U},std::pair{8U,9U}}) {
        Context c;expect(c.accept().bundle.has_value(),"source floor baseline");const auto before=c.backend.opened(RulesetCacheSlot::Ledger)["floors"];
        rebindPair(c,master,learned);const auto d=c.store.acceptFreshBundle(c.in,control(c.f,false,2,c.now),c.clock,c.gates);full(d);
        expect(d.reason=="ruleset_floor_or_equivocation","master/learned floor-specific rejection");
        expect(c.backend.opened(RulesetCacheSlot::Ledger)["floors"]==before,"source floor changed on rejection");
    }
    for(const bool publication:{false,true}) {
        Context c;expect(c.accept().bundle.has_value(),"metadata source baseline");auto meta=parseRulesetJson(c.in.metadata);meta["version"]=12U;meta[publication?"source_publication_version":"source_revision"]=8U;c.in.metadata=sign(meta,3);
        const auto d=c.store.acceptFreshBundle(c.in,control(c.f,false,2,c.now),c.clock,c.gates);full(d);expect(d.reason=="cache_source_floor_or_equivocation","metadata source rollback not fenced");
    }
    Context equalSource;expect(equalSource.accept().bundle.has_value(),"equal source baseline");rebindPair(equalSource,8,10);
    const auto eq=equalSource.store.acceptFreshBundle(equalSource.in,control(equalSource.f,false,2,equalSource.now),equalSource.clock,equalSource.gates);full(eq);expect(eq.reason=="cache_source_floor_or_equivocation","same source changed pair accepted");
    Context corrupt;expect(corrupt.accept().bundle.has_value(),"integrity baseline");corrupt.backend.visible[RulesetCacheSlot::Receipt][8]^=1;full(corrupt.store.cached(corrupt.clock,corrupt.gates));
    Context missing;expect(missing.accept().bundle.has_value(),"missing baseline");missing.backend.visible.erase(RulesetCacheSlot::Bundle);full(missing.store.cached(missing.clock,missing.gates));
    Context noFloor;expect(noFloor.accept().bundle.has_value(),"floor missing baseline");noFloor.backend.visible.erase(RulesetCacheSlot::Ledger);full(noFloor.store.cached(noFloor.clock,noFloor.gates));expect(!noFloor.store.initializeFromTrustedProvisioning(noFloor.clock),"missing floor reset existing cache");
    Context epoch;expect(epoch.accept().bundle.has_value(),"epoch baseline");RulesetCacheStore different(epoch.backend,epoch.trust,"another-trust-epoch");full(different.cached(epoch.clock,epoch.gates));
    Context malformed;expect(malformed.accept().bundle.has_value(),"schema baseline");auto rec=malformed.backend.opened(RulesetCacheSlot::Receipt);rec["refresh"]=1.0;malformed.backend.replaceFixture(RulesetCacheSlot::Receipt,rec);full(malformed.store.cached(malformed.clock,malformed.gates));
    Context disabled;full(disabled.store.acceptFreshBundle(disabled.in,control(disabled.f,false,1,disabled.now),disabled.clock,{}));
    for(unsigned field=0;field<5;++field) {Context c;expect(c.accept().bundle.has_value(),"gate baseline");auto g=c.gates;
        if(field==0)g.dailyLearned=false;if(field==1)g.learnedIp=false;if(field==2)g.ports=false;if(field==3)g.healthyVpn=false;if(field==4)g.authorizationExpiresAt=c.now;
        full(c.store.cached(c.clock,g));}
}
void signedStop() {
    Context initial;auto zero=parseRulesetJson(control(initial.f,false,1,initial.now));zero["source_revision"]=0U;zero["source_publication_version"]=0U;
    const auto init=initial.store.acceptFreshBundle(initial.in,sign(zero,3),initial.clock,initial.gates);full(init);expect(init.reason=="cache_explicit_resume_required","source-zero RUNNING cleared initial stopped fence");
    Context c;expect(c.accept().bundle.has_value(),"stop baseline");
    full(c.store.observeControl(control(c.f,true,2,c.now),c.clock,c.gates));
    auto restarted=c.backend.reboot();RulesetCacheStore s(restarted,c.trust,"fixture-trust-epoch");full(s.cached(c.clock,c.gates));
    full(s.acceptFreshBundle(c.in,control(c.f,false,1,c.now),c.clock,c.gates));
    expect(s.observeControl(control(c.f,false,3,c.now),c.clock,c.gates).bundle.has_value(),"healthy explicit resume");
    auto bad=parseRulesetJson(control(c.f,false,4,c.now));bad["signature"]["value"]="invalid";
    full(s.observeControl(canonicalRulesetJson(bad),c.clock,c.gates));
    auto r=restarted.reboot();RulesetCacheStore after(r,c.trust,"fixture-trust-epoch");full(after.cached(c.clock,c.gates));
    full(after.observeControl(control(c.f,false,3,c.now),c.clock,c.gates));
    expect(after.observeControl(control(c.f,false,4,c.now),c.clock,c.gates).bundle.has_value(),"new resume clears refusal only with healthy complete pair");
    full(after.cached(c.clock,c.gates,RulesetCacheTransport::ServerRefusal));
    auto last=r.reboot();RulesetCacheStore blocked(last,c.trust,"fixture-trust-epoch");full(blocked.cached(c.clock,c.gates));
    Context partial;full(partial.store.observeControl(control(partial.f,false,1,partial.now),partial.clock,partial.gates));
    Context unhealthy;expect(unhealthy.accept().bundle.has_value(),"healthy baseline");full(unhealthy.store.observeControl(control(unhealthy.f,true,2,unhealthy.now),unhealthy.clock,unhealthy.gates));unhealthy.gates.healthyVpn=false;
    full(unhealthy.store.observeControl(control(unhealthy.f,false,3,unhealthy.now),unhealthy.clock,unhealthy.gates));
    Context revision;expect(revision.accept().bundle.has_value(),"control source baseline");full(revision.store.observeControl(control(revision.f,true,2,revision.now),revision.clock,revision.gates));
    // P2h permits STOP redelivery with a higher wrapper and SAME source.
    auto redelivery=parseRulesetJson(control(revision.f,true,2,revision.now));redelivery["version"]=10U;
    full(revision.store.observeControl(sign(redelivery,3),revision.clock,revision.gates));
    expect(revision.backend.opened(RulesetCacheSlot::Ledger)["stop_version"].get<std::uint64_t>()==10,"STOP redelivery refused");
    auto stale=parseRulesetJson(control(revision.f,false,2,revision.now));stale["version"]=11U;
    const auto denied=revision.store.observeControl(sign(stale,3),revision.clock,revision.gates);full(denied);expect(denied.reason=="cache_explicit_resume_required","same source cleared STOP");
    auto lower=parseRulesetJson(control(revision.f,true,1,revision.now));lower["version"]=12U;
    const auto rollback=revision.store.observeControl(sign(lower,3),revision.clock,revision.gates);full(rollback);expect(rollback.reason=="cache_control_source_floor","lower control source accepted");
    auto healthy=parseRulesetJson(control(revision.f,false,3,revision.now));healthy["version"]=13U;
    expect(revision.store.observeControl(sign(healthy,3),revision.clock,revision.gates).bundle.has_value(),"new control source healthy resume rejected");
}
}
int main() { try {lifetime();std::cout<<"[PASS] 24h/replay/lease hard deadlines\n";clocks();std::cout<<"[PASS] rollback/reboot/biased sleep\n";faults();countersAndIntegrity();std::cout<<"[PASS] independent floors/integrity/gates\n";signedStop();std::cout<<"[PASS] signed STOP/refusal/healthy explicit RESUME\n";return 0;}catch(const std::exception& e){std::cerr<<"[FAIL] "<<e.what()<<'\n';return 1;} }
