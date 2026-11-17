#include "client/RulesetCache.h"

#include <algorithm>
#include <set>

namespace devour::client {
namespace {
using J = RulesetJson;
constexpr std::int64_t MaximumTime = 253402300799LL;
constexpr std::size_t BundleBudget = 40U * 1024U * 1024U;
[[noreturn]] void fail(const char* code) { throw RulesetRefusal(code); }
RulesetCacheDecision closed(const char* reason) { return {.reason=reason}; }
void exact(const J& j, const std::set<std::string>& names) {
    if (!j.is_object() || j.size()!=names.size()) fail("cache_fields");
    for (const auto& name:names) if (!j.contains(name)) fail("cache_fields");
}
std::uint64_t integer(const J& j, std::uint64_t maximum) {
    if (!j.is_number_unsigned() || j.get<std::uint64_t>()>maximum) fail("cache_integer");
    return j.get<std::uint64_t>();
}
bool digest(const std::string& s) {
    return s.size()==64 && std::all_of(s.begin(),s.end(),[](char c){return (c>='0'&&c<='9')||(c>='a'&&c<='f');});
}
bool opaque(const std::string& s) {
    return !s.empty() && s.size()<=128 && std::all_of(s.begin(),s.end(),[](char c){
        return (c>='0'&&c<='9')||(c>='a'&&c<='z')||(c>='A'&&c<='Z')||c=='-'||c=='_';});
}
J encodeFloors(const RulesetFloors& floors) {
    J out=J::object();
    for (const auto& [name,f]:floors) out[name]={{"version",f.version},{"digest",f.digest}};
    return out;
}
RulesetFloors decodeFloors(const J& j) {
    if (!j.is_object() || j.size()>4) fail("cache_floors");
    const std::set<std::string> names{"master","learned","devour-ruleset-daily","devour-ruleset-daily-blocked-only"};
    RulesetFloors out;
    for (auto it=j.begin();it!=j.end();++it) {
        if (!names.contains(it.key())) fail("cache_floor_namespace");
        exact(it.value(),{"version","digest"});
        RulesetFloor f{integer(it.value()["version"],RulesetMaximumVersion),it.value()["digest"].get<std::string>()};
        if (f.version==0 || !digest(f.digest)) fail("cache_floor_value");
        out.emplace(it.key(),std::move(f));
    }
    return out;
}
struct Lock {
    IRulesetCacheBackend& backend;
    explicit Lock(IRulesetCacheBackend& b):backend(b) { if (!b.lock()) fail("cache_lock"); }
    ~Lock() { backend.unlock(); }
};
void save(IRulesetCacheBackend& backend, RulesetCacheSlot slot, const J& j) {
    const auto raw=canonicalRulesetJson(j);
    const auto sealed=backend.seal(slot,raw);
    if (!sealed || !backend.writeTemporary(slot,*sealed) ||
        !backend.flushTemporary(slot) || !backend.replace(slot) ||
        !backend.flushDirectory(slot)) fail("cache_durable_boundary");
}
std::optional<J> load(IRulesetCacheBackend& backend, RulesetCacheSlot slot,
                      const std::string& epoch, std::size_t budget=65536) {
    const auto read=backend.read(slot);
    if (read.status==RulesetCacheReadStatus::Missing) return std::nullopt;
    if (read.status!=RulesetCacheReadStatus::Present || read.bytes.size()>budget+65536) fail("cache_read");
    auto opened=backend.unseal(slot,read.bytes);
    if (!opened || opened->size()>budget) fail("cache_authentication");
    auto j=parseRulesetJson(*opened,budget);
    if (canonicalRulesetJson(j)!=*opened || !j.is_object() ||
        !j.contains("schema") || integer(j["schema"],1)!=1 ||
        !j.contains("epoch") || j["epoch"].get<std::string>()!=epoch) fail("cache_epoch_or_schema");
    return j;
}
struct Ledger {
    RulesetFloors floors;
    RulesetFloor stop;
    J sources=J::object();
    std::uint64_t stopSource{0};
    std::string control, token, boot;
    bool stopped{true}, refused{true};
    std::int64_t wall{0};
    std::uint64_t elapsed{0};
};
J encodeLedger(const Ledger& l,const std::string& epoch) {
    return J{{"schema",1U},{"epoch",epoch},{"floors",encodeFloors(l.floors)},
        {"sources",l.sources},{"control",l.control},{"stop_version",l.stop.version},{"stop_digest",l.stop.digest},{"stop_source",l.stopSource},
        {"stopped",l.stopped},{"refused",l.refused},{"bundle_token",l.token},
        {"wall",static_cast<std::uint64_t>(l.wall)},{"boot",l.boot},{"elapsed",l.elapsed}};
}
Ledger ledger(IRulesetCacheBackend& b,const RulesetTrustService& trust,const std::string& epoch) {
    auto raw=load(b,RulesetCacheSlot::Ledger,epoch);
    if (!raw) fail("cache_missing_ledger");
    const auto& j=*raw;
    exact(j,{"schema","epoch","floors","sources","control","stop_version","stop_digest","stop_source","stopped","refused","bundle_token","wall","boot","elapsed"});
    Ledger l;
    l.floors=decodeFloors(j["floors"]);
    l.sources=j["sources"];
    if (!l.sources.is_object() || l.sources.size()>2) fail("cache_source_fences");
    for (auto it=l.sources.begin();it!=l.sources.end();++it) {
        if ((it.key()!="devour-ruleset-daily" && it.key()!="devour-ruleset-daily-blocked-only") || !l.floors.contains(it.key())) fail("cache_source_namespace");
        exact(it.value(),{"revision","publication","identity"});
        if (integer(it.value()["revision"],RulesetMaximumVersion)==0 || integer(it.value()["publication"],RulesetMaximumVersion)==0 ||
            !digest(it.value()["identity"].get<std::string>())) fail("cache_source_value");
    }
    for (const auto& [name,floor]:l.floors)
        if (name!="master" && name!="learned" && !l.sources.contains(name)) fail("cache_source_missing");
    l.stop={integer(j["stop_version"],RulesetMaximumVersion),j["stop_digest"].get<std::string>()};
    l.stopSource=integer(j["stop_source"],RulesetMaximumVersion);
    l.control=j["control"].get<std::string>();l.token=j["bundle_token"].get<std::string>();
    if (!j["stopped"].is_boolean() || !j["refused"].is_boolean()) fail("cache_boolean");
    l.stopped=j["stopped"].get<bool>();l.refused=j["refused"].get<bool>();
    l.wall=static_cast<std::int64_t>(integer(j["wall"],MaximumTime));
    l.boot=j["boot"].get<std::string>();l.elapsed=integer(j["elapsed"],UINT64_MAX);
    if (!opaque(l.boot) || (!l.token.empty()&&!digest(l.token))) fail("cache_anchor");
    if (l.stop.version==0) {
        if (!l.stop.digest.empty() || !l.control.empty() || l.stopSource!=0 || !l.stopped || !l.refused) fail("cache_control_missing");
    } else {
        if (!digest(l.stop.digest)) fail("cache_stop_floor");
        const auto doc=parseRulesetJson(l.control);
        const auto issued=rulesetTimestamp(doc.at("issued_at"));
        const auto c=trust.verifyControl(l.control,issued,l.stop);
        if (c.floor!=l.stop || c.stopped!=l.stopped || issued>l.wall || integer(doc["source_revision"],RulesetMaximumVersion)!=l.stopSource) fail("cache_control_binding");
    }
    return l;
}
void clock(const RulesetCacheClock& c,const Ledger& l) {
    if (!c.trusted || !opaque(c.bootId) || c.wallUnixSeconds<=0 || c.wallUnixSeconds>MaximumTime ||
        c.wallUnixSeconds<l.wall || (c.bootId==l.boot && c.bootElapsedMilliseconds<l.elapsed)) fail("cache_clock_untrusted");
}
void anchor(Ledger& l,const RulesetCacheClock& c) {
    l.wall=c.wallUnixSeconds;l.boot=c.bootId;l.elapsed=c.bootElapsedMilliseconds;
}
void gates(const RulesetCacheGates& g,const RulesetCacheClock& c) {
    if (!g.featureEnabled) fail("cache_disabled");
    if (!g.dailyLearned || !g.learnedIp || !g.ports || !g.healthyVpn) fail("cache_capability_or_vpn");
    if (g.authorizationExpiresAt<=c.wallUnixSeconds || g.authorizationExpiresAt>MaximumTime) fail("cache_authorization_expired");
}
J inputJson(const RulesetDailyInput& in) {
    return J{{"metadata",in.metadata},{"master",in.master},{"learned",in.learned},
        {"master_blobs",in.masterBlobs},{"learned_blobs",in.learnedBlobs}};
}
RulesetDailyInput decodeInput(const J& j) {
    exact(j,{"metadata","master","learned","master_blobs","learned_blobs"});
    RulesetDailyInput in{j["metadata"].get<std::string>(),j["master"].get<std::string>(),j["learned"].get<std::string>(),
        j["master_blobs"].get<RulesetBlobs>(),j["learned_blobs"].get<RulesetBlobs>()};
    if (in.metadata.size()>65536 || in.master.size()>65536 || in.learned.size()>65536 ||
        in.masterBlobs.size()!=1 || in.learnedBlobs.size()!=1 ||
        in.masterBlobs.begin()->second.size()>16777216 || in.learnedBlobs.begin()->second.size()>2097152) fail("cache_bundle_budget");
    return in;
}
std::string metadataKind(const VerifiedRulesetBundle& b) {
    return b.preset()=="ru-direct"?"devour-ruleset-daily":"devour-ruleset-daily-blocked-only";
}
RulesetFloors activeFloors(const VerifiedRulesetBundle& b) {
    RulesetFloors out;
    for (const auto& name:{std::string("master"),std::string("learned"),metadataKind(b)}) out.emplace(name,b.floors().at(name));
    return out;
}
J sourceFence(const RulesetDailyInput& in,const VerifiedRulesetBundle& b) {
    const auto meta=parseRulesetJson(in.metadata);
    const auto revision=integer(meta.at("source_revision"),RulesetMaximumVersion);
    const auto publication=integer(meta.at("source_publication_version"),RulesetMaximumVersion);
    if (revision==0 || publication==0) fail("cache_source_value");
    const auto identity=rulesetSha256(canonicalRulesetJson(J{{"preset",b.preset()},{"content",b.digest()},
        {"master",b.floors().at("master").digest},{"learned",b.floors().at("learned").digest}}));
    return {{"revision",revision},{"publication",publication},{"identity",identity}};
}
void advanceSource(Ledger& l,const RulesetDailyInput& in,const VerifiedRulesetBundle& b) {
    const auto kind=metadataKind(b);const auto next=sourceFence(in,b);
    if (l.sources.contains(kind)) {
        const auto& before=l.sources[kind];
        const auto rev=next["revision"].get<std::uint64_t>(),pub=next["publication"].get<std::uint64_t>();
        const auto oldRev=before["revision"].get<std::uint64_t>(),oldPub=before["publication"].get<std::uint64_t>();
        if (rev<oldRev || pub<oldPub || (rev==oldRev && pub==oldPub && next["identity"]!=before["identity"])) fail("cache_source_floor_or_equivocation");
    }
    l.sources[kind]=next;
}
J receipt(const VerifiedRulesetBundle& b,const std::string& token,const RulesetCacheClock& c,const std::string& epoch) {
    return J{{"schema",1U},{"epoch",epoch},{"token",token},{"digest",b.digest()},
        {"floors",encodeFloors(activeFloors(b))},{"refresh",static_cast<std::uint64_t>(c.wallUnixSeconds)},
        {"boot",c.bootId},{"elapsed",c.bootElapsedMilliseconds}};
}
RulesetCacheDecision complete(IRulesetCacheBackend& backend,const RulesetTrustService& trust,
    const std::string& epoch,const Ledger& l,const RulesetCacheClock& c,const RulesetCacheGates& g,
    bool ignoreControl=false) {
    gates(g,c);clock(c,l);
    if (!ignoreControl && (l.stopped || l.refused)) fail(l.stopped?"cache_signed_stop":"cache_control_refusal");
    const auto r=load(backend,RulesetCacheSlot::Receipt,epoch);
    const auto raw=load(backend,RulesetCacheSlot::Bundle,epoch,BundleBudget);
    if (!r || !raw || l.token.empty()) fail("cache_partial_bundle");
    exact(*r,{"schema","epoch","token","digest","floors","refresh","boot","elapsed"});
    exact(*raw,{"schema","epoch","input"});
    const auto token=rulesetSha256(canonicalRulesetJson((*raw)["input"]));
    if ((*r)["token"].get<std::string>()!=token || token!=l.token) fail("cache_pending_bundle");
    const auto in=decodeInput((*raw)["input"]);
    auto verified=trust.verifyDaily(in,c.wallUnixSeconds,l.floors,true);
    const auto kind=metadataKind(verified);
    if (!l.sources.contains(kind) || l.sources[kind]!=sourceFence(in,verified)) fail("cache_source_receipt_binding");
    const auto rf=decodeFloors((*r)["floors"]);
    if (rf!=activeFloors(verified) || (*r)["digest"].get<std::string>()!=verified.digest()) fail("cache_receipt_binding");
    const auto refresh=static_cast<std::int64_t>(integer((*r)["refresh"],MaximumTime));
    const auto meta=parseRulesetJson(in.metadata);
    const auto expires=rulesetTimestamp(meta["expires_at"]);
    if (refresh<verified.issuedAt() || refresh>=expires || c.wallUnixSeconds<refresh) fail("cache_refresh_binding");
    const auto deadline=std::min({refresh+RulesetLkgSeconds,verified.hardExpiry(),g.authorizationExpiresAt});
    if (c.wallUnixSeconds>=deadline) fail("cache_lkg_expired");
    const auto boot=(*r)["boot"].get<std::string>();
    const auto elapsed=integer((*r)["elapsed"],UINT64_MAX);
    if (!opaque(boot)) fail("cache_boot_anchor");
    if (boot==c.bootId && (c.bootElapsedMilliseconds<elapsed ||
        c.bootElapsedMilliseconds-elapsed>=static_cast<std::uint64_t>(deadline-refresh)*1000U)) fail("cache_elapsed_expired");
    return {.state=c.wallUnixSeconds<expires?RulesetCacheState::Fresh:RulesetCacheState::LastKnownGood,
        .reason=c.wallUnixSeconds<expires?"fresh":"lkg",.usableUntilUnixSeconds=deadline,.bundle=std::move(verified)};
}
void refuse(IRulesetCacheBackend& b,Ledger& l,const std::string& epoch) {
    l.refused=true;save(b,RulesetCacheSlot::Ledger,encodeLedger(l,epoch));
}
void control(Ledger& l,const VerifiedRulesetControl& c,std::string_view raw) {
    const auto source=integer(parseRulesetJson(raw).at("source_revision"),RulesetMaximumVersion);
    if (source<l.stopSource || (l.stop.version!=0 && source==l.stopSource && c.stopped!=l.stopped)) fail("cache_control_source_floor");
    l.stop=c.floor;l.stopSource=source;l.control=raw;l.stopped=c.stopped;l.refused=c.stopped;
}
void explicitResume(const Ledger& l,const VerifiedRulesetControl& c,std::string_view raw,bool poisoned) {
    const auto source=integer(parseRulesetJson(raw).at("source_revision"),RulesetMaximumVersion);
    if ((l.stopped || l.refused || poisoned) &&
        (c.floor.version<=l.stop.version || source<=l.stopSource)) fail("cache_explicit_resume_required");
}
}

RulesetCacheStore::RulesetCacheStore(IRulesetCacheBackend& b,const RulesetTrustService& t,std::string epoch)
    :backend_(b),trust_(t),epoch_(std::move(epoch)) { if (!opaque(epoch_)) fail("cache_invalid_epoch"); }
bool RulesetCacheStore::initializeFromTrustedProvisioning(const RulesetCacheClock& c) noexcept {
    try {
        Lock lock(backend_);Ledger l;clock(c,l);
        for (const auto slot:{RulesetCacheSlot::Ledger,RulesetCacheSlot::Bundle,RulesetCacheSlot::Receipt})
            if (backend_.read(slot).status!=RulesetCacheReadStatus::Missing) fail("cache_already_exists");
        anchor(l,c);save(backend_,RulesetCacheSlot::Ledger,encodeLedger(l,epoch_));
        poisoned_=false;return true;
    } catch (...) { poisoned_=true;return false; }
}
RulesetCacheDecision RulesetCacheStore::acceptFreshBundle(const RulesetDailyInput& in,
    std::string_view rawControl,const RulesetCacheClock& c,const RulesetCacheGates& g) noexcept {
    try {
        Lock lock(backend_);auto l=ledger(backend_,trust_,epoch_);clock(c,l);
        try {
            const auto cc=trust_.verifyControl(rawControl,c.wallUnixSeconds,l.stop);
            if (cc.stopped) {
                control(l,cc,rawControl);anchor(l,c);save(backend_,RulesetCacheSlot::Ledger,encodeLedger(l,epoch_));
                poisoned_=false;return closed("cache_signed_stop");
            }
            gates(g,c);
            auto b=trust_.verifyDaily(in,c.wallUnixSeconds,l.floors);
            explicitResume(l,cc,rawControl,poisoned_);
            auto next=l;advanceSource(next,in,b);
            const auto kind=metadataKind(b);
            const auto before=l.floors.find(kind);
            if (before!=l.floors.end() && before->second==b.floors().at(kind)) {
                // A repeated revision/304 never repairs a missing receipt or starts a new lease.
                auto replay=complete(backend_,trust_,epoch_,l,c,g,true);
                if (rulesetSha256(canonicalRulesetJson(inputJson(in)))!=l.token) fail("cache_replay_binding");
                control(l,cc,rawControl);anchor(l,c);save(backend_,RulesetCacheSlot::Ledger,encodeLedger(l,epoch_));
                poisoned_=false;return replay;
            }
            const auto serialized=inputJson(in);
            if (canonicalRulesetJson(serialized).size()>BundleBudget) fail("cache_bundle_budget");
            const auto token=rulesetSha256(canonicalRulesetJson(serialized));
            // No activation ACK precedes these three complete durable commits.
            save(backend_,RulesetCacheSlot::Bundle,J{{"schema",1U},{"epoch",epoch_},{"input",serialized}});
            l.floors=b.floors();l.sources=std::move(next.sources);l.token=token;control(l,cc,rawControl);anchor(l,c);
            save(backend_,RulesetCacheSlot::Ledger,encodeLedger(l,epoch_));
            save(backend_,RulesetCacheSlot::Receipt,receipt(b,token,c,epoch_));
            auto accepted=complete(backend_,trust_,epoch_,l,c,g);
            poisoned_=false;return accepted;
        } catch (...) { refuse(backend_,l,epoch_);throw; }
    } catch (const std::exception& e) { poisoned_=true;return {.reason=e.what()}; }
      catch (...) { poisoned_=true;return closed("cache_storage_exception"); }
}
RulesetCacheDecision RulesetCacheStore::observeControl(std::string_view raw,
    const RulesetCacheClock& c,const RulesetCacheGates& g) noexcept {
    try {
        Lock lock(backend_);auto l=ledger(backend_,trust_,epoch_);clock(c,l);
        try {
            const auto cc=trust_.verifyControl(raw,c.wallUnixSeconds,l.stop);
            if (!cc.stopped) {
                explicitResume(l,cc,raw,poisoned_);
                (void)complete(backend_,trust_,epoch_,l,c,g,true);
            }
            control(l,cc,raw);anchor(l,c);save(backend_,RulesetCacheSlot::Ledger,encodeLedger(l,epoch_));
            poisoned_=false;
            return cc.stopped?closed("cache_signed_stop"):complete(backend_,trust_,epoch_,l,c,g);
        } catch (...) { refuse(backend_,l,epoch_);throw; }
    } catch (const std::exception& e) { poisoned_=true;return {.reason=e.what()}; }
      catch (...) { poisoned_=true;return closed("cache_storage_exception"); }
}
RulesetCacheDecision RulesetCacheStore::cached(const RulesetCacheClock& c,
    const RulesetCacheGates& g,RulesetCacheTransport transport) noexcept {
    try {
        Lock lock(backend_);auto l=ledger(backend_,trust_,epoch_);clock(c,l);
        if (transport!=RulesetCacheTransport::TransportOutage) {
            refuse(backend_,l,epoch_);return closed("cache_control_refusal");
        }
        if (poisoned_) return closed("cache_recovery_required");
        auto accepted=complete(backend_,trust_,epoch_,l,c,g);
        anchor(l,c);save(backend_,RulesetCacheSlot::Ledger,encodeLedger(l,epoch_));
        return accepted;
    } catch (const std::exception& e) { poisoned_=true;return {.reason=e.what()}; }
      catch (...) { poisoned_=true;return closed("cache_storage_exception"); }
}
} // namespace devour::client
