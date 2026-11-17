#include "client/ClientNoticesStatus.h"
#include "profile/OpenSslCrypto.h"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using Json=nlohmann::json;
using namespace devour::client;
using namespace devour::profile;
using namespace std::chrono_literals;
constexpr std::string_view Device="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view KeyId="rfc8032-w1-c3-test";
// Public RFC8032 section7.1 TEST1 synthetic vector, not production material.
constexpr std::array<std::uint8_t,32> Seed{
    0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,
    0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,0x70,0x3b,0xac,0x03,0x1c,0xae,0x7f,0x60};
constexpr Ed25519PublicKey PublicKey{
    0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,
    0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a};
void expect(const bool value,const std::string& message)
{if (!value) throw std::runtime_error(message);}
std::string base64(const std::string_view bytes)
{
    std::string value(((bytes.size()+2U)/3U)*4U,'\0');
    const auto count=EVP_EncodeBlock(reinterpret_cast<unsigned char*>(value.data()),
        reinterpret_cast<const unsigned char*>(bytes.data()),static_cast<int>(bytes.size()));
    expect(count>=0 && static_cast<std::size_t>(count)==value.size(),"test encoding failed");return value;
}
Json sign(Json value)
{
    value.erase("signature");const auto payload=value.dump();
    using Key=std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>;
    using Md=std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)>;
    Key key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,nullptr,Seed.data(),Seed.size()),EVP_PKEY_free);
    Md context(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    expect(key && context && EVP_DigestSignInit(context.get(),nullptr,nullptr,nullptr,key.get())==1,"test signing init failed");
    std::array<std::uint8_t,64> signature{};std::size_t size=signature.size();
    expect(EVP_DigestSign(context.get(),signature.data(),&size,reinterpret_cast<const unsigned char*>(payload.data()),payload.size())==1 && size==signature.size(),"test signing failed");
    value["signature"]={{"alg","ed25519"},{"canonicalization","devour-json-v1"},{"key_id",KeyId},
        {"value",base64(std::string_view(reinterpret_cast<const char*>(signature.data()),signature.size()))}};
    return value;
}
Json fixture(const std::string_view name)
{
#ifdef DEVOUR_W1_FIXTURE_DIR
    const auto path=std::filesystem::path(DEVOUR_W1_FIXTURE_DIR)/name;
#else
    const auto path=std::filesystem::path(__FILE__).parent_path().parent_path()/"fixtures"/"w1"/name;
#endif
    std::ifstream input(path,std::ios::binary);expect(input.good(),"missing public fixture: "+path.string());return Json::parse(input);
}
Json notices(){return fixture("notices-golden.json");}
Json status(){return fixture("status-golden.json");}
std::string digest(const std::string_view value)
{
    const auto bytes=sha256(value);expect(bytes.has_value(),"test digest failed");
    constexpr std::string_view digits="0123456789abcdef";std::string out;
    for (const auto byte:*bytes){out+=digits[byte>>4U];out+=digits[byte&15U];}return out;
}
class Clock final:public IWallClock {
public:
    std::chrono::system_clock::time_point time=std::chrono::sys_days(std::chrono::year{2026}/10/8)+12h+1min;
    std::chrono::system_clock::time_point now() const override{return time;}
};
struct Record {std::uint64_t version;std::array<std::uint8_t,32> digest;};
class Store final:public IManifestVersionStore {
public:
    VersionDecision checkAndAdvance(const std::string_view id,const std::uint64_t version,
        const std::span<const std::uint8_t,32> hash) override
    {
        ++calls;lastId=id;if (fails) return VersionDecision::Failure;
        const auto found=records.find(lastId);
        if (found!=records.end()) {
            if (version<found->second.version) return VersionDecision::Rollback;
            if (version==found->second.version) return std::ranges::equal(hash,found->second.digest)?VersionDecision::Idempotent:VersionDecision::Conflict;
        }
        Record record{version,{}};std::ranges::copy(hash,record.digest.begin());records.insert_or_assign(lastId,record);return VersionDecision::Advanced;
    }
    std::size_t calls{0};bool fails{false};std::string lastId;std::map<std::string,Record> records;
};
struct Context {
    SignedPolicyTrustPolicy trustPolicy{.maxDocumentBytes=768U*1024U,.currentClientVersion={0,3,47},.deviceId=std::string(Device)};
    ClientNoticesStatusPolicy policy{.expectedDeviceId=std::string(Device),.locale="ru",.localActionOrigins={"https://support.example.com"}};
    TrustedSigningKeys keys{{std::string(KeyId),PublicKey}};Store store;Clock clock;
    NoticeAcceptance acceptNotices(const Json& value,const bool cached=false)
    {
        SignedPolicyTrustService trust(trustPolicy,keys,store,clock);ClientNoticesStatusTrustService service(trust,policy);
        return cached?service.acceptCachedNotices(value.dump()):service.acceptNotices(value.dump());
    }
    StatusAcceptance acceptStatus(const Json& value,const bool cached=false)
    {
        SignedPolicyTrustService trust(trustPolicy,keys,store,clock);ClientNoticesStatusTrustService service(trust,policy);
        return cached?service.acceptCachedStatus(value.dump()):service.acceptStatus(value.dump());
    }
};
NoticeContext matchingContext()
{return {.keys={NoticeKeyTuple{std::string("entry_fixture"),std::string("exit_fixture"),std::string("wireguard")}},.currentAppVersion=SemanticVersion{0,3,47}};}
void rejectNotice(const Json& value,const SignedPolicyError error,const bool resign=true)
{
    Context context;const auto result=context.acceptNotices(resign?sign(value):value);
    expect(!result.accepted() && !result.authenticated() && !result.snapshot,"bad notice acquired typed authority");
    expect(result.error==error,"wrong notice error: "+std::string(signedPolicyErrorCode(result.error)));
    expect(context.store.calls==0U,"malformed notice advanced floor");
}
void rejectStatus(const Json& value,const SignedPolicyError error,const bool resign=true)
{
    Context context;const auto result=context.acceptStatus(resign?sign(value):value);
    expect(!result.accepted() && !result.authenticated() && !result.snapshot,"bad status acquired typed authority");
    expect(result.error==error,"wrong status error: "+std::string(signedPolicyErrorCode(result.error)));
    expect(context.store.calls==0U,"malformed status advanced floor");
}
void independentPythonGoldenCompatibility()
{
    for (const std::string name:std::array<std::string,2>{"notices","status"}) {
        const auto doc=fixture(name+"-golden.json"),meta=fixture(name+"-golden-meta.json");
        auto unsignedDoc=doc;unsignedDoc.erase("signature");
        expect(unsignedDoc.dump()==meta.at("canonical_unsigned_json").get<std::string>(),"Python canonical JSON diverged");
        expect(digest(unsignedDoc.dump())==meta.at("canonical_unsigned_sha256").get<std::string>(),"Python unsigned digest diverged");
        expect(digest(doc.dump())==meta.at("canonical_signed_sha256").get<std::string>(),"Python signed ETag digest diverged");
        expect(sign(doc)==doc,"C++ and Python signature diverged");
    }
    Context context;const auto accepted=context.acceptNotices(notices());expect(accepted.accepted(),"Python notices rejected");
    const auto meta=fixture("notices-golden-meta.json");
    expect(accepted.snapshot->sourceRevision==7U && accepted.snapshot->sourcePublicationVersion==9U,"independent positive source counters conflated");
    for (const auto& notice:accepted.snapshot->notices)
        expect(notice.textUtf8==meta["expected_decoded_texts"].at(notice.id).get<std::string>(),"decoded Unicode notice text diverged");
    const auto aggregate=context.acceptStatus(status());expect(aggregate.accepted(),"Python status rejected");
    expect(aggregate.snapshot->sourceRevision==0U && aggregate.snapshot->sourcePublicationVersion==0U,"status rejected zero source counters");
    expect(aggregate.snapshot->services[0].state==ServiceState::Up && aggregate.snapshot->services[1].state==ServiceState::Degraded &&
        aggregate.snapshot->services[2].state==ServiceState::Down && aggregate.snapshot->services[3].state==ServiceState::Unknown,"Python status states diverged");
    expect(context.store.records.size()==2U,"notice/status namespaces shared a floor");
}
void strictShapesCountersAndIdentity()
{
    auto value=notices();value["notices"][0]["extra"]="x";rejectNotice(value,SignedPolicyError::InvalidShape);
    value=notices();value["notices"][0].erase("target");rejectNotice(value,SignedPolicyError::InvalidShape);
    value=notices();value["notices"].push_back(value["notices"][0]);rejectNotice(value,SignedPolicyError::InvalidShape);
    value=notices();value["notices"]=Json::array();
    const auto row=notices()["notices"][1];
    for (std::size_t i=0;i<65U;++i){auto copy=row;copy["id"]="notice-"+std::to_string(i);value["notices"].push_back(copy);}
    rejectNotice(value,SignedPolicyError::InvalidShape);
    for (const auto field:{"source_revision","source_publication_version"}) {
        value=notices();value[field]=0;rejectNotice(value,SignedPolicyError::InvalidShape);
        value=notices();value[field]=true;rejectNotice(value,SignedPolicyError::InvalidShape);
    }
    for (const auto invalid:{"","-bad","bad space", "id/unsafe"}) {
        value=notices();value["notices"][0]["id"]=invalid;rejectNotice(value,SignedPolicyError::InvalidShape);
    }
    for (const Json invalid:std::array<Json,4>{Json(0),Json(-1),Json(true),Json(9223372036854775808ULL)}) {
        value=notices();value["notices"][0]["revision"]=invalid;rejectNotice(value,SignedPolicyError::InvalidShape);
    }
    value=notices();value["notices"][0]["severity"]="alert";rejectNotice(value,SignedPolicyError::InvalidShape);
    Context context;value=notices();value["notices"]=Json::array();const auto empty=context.acceptNotices(sign(value));
    expect(empty.accepted() && empty.snapshot->notices.empty(),"signed empty notice channel rejected");
}
void canonicalBase64StrictUtf8AndPlainTextBounds()
{
    const std::array<std::string,15> badTexts{
        std::string{},std::string("\xc0\xaf",2),std::string("\xe0\x80\xaf",3),std::string("\xed\xa0\x80",3),
        std::string("\xf4\x90\x80\x80",4),std::string("\x80",1),std::string("\xc2",1),std::string("\xc2" "A",2),
        std::string("a\0b",3),std::string("\x7f",1),std::string("\xc2\x85",2),std::string("<b>text</b>"),
        std::string("<!doctype html>"),std::string(2001U,'a'),std::string(8001U,'a')};
    for (const auto& text:badTexts){auto value=notices();value["notices"][0]["text_b64"]=base64(text);rejectNotice(value,SignedPolicyError::InvalidEncoding);}
    for (const auto invalid:{"Zg=","Zg===","Zh==","!!!!","Zg==\n"}) {
        auto value=notices();value["notices"][0]["text_b64"]=invalid;rejectNotice(value,SignedPolicyError::InvalidEncoding);
    }
    auto value=notices();value["notices"][0]["text_b64"]=base64("plain\ntext\r\t2 < 3 and > 1");
    Context context;expect(context.acceptNotices(sign(value)).accepted(),"valid plain text/control exceptions rejected");
    value=notices();value["notices"][0]["text_b64"]=base64(std::string(2000U,'a'));
    context=Context{};expect(context.acceptNotices(sign(value)).accepted(),"2000 codepoint boundary rejected");
}
void selectorsAndReleaseSemverAreStrict()
{
    auto value=notices();value["notices"][0]["target"]["extra"]=true;rejectNotice(value,SignedPolicyError::InvalidShape);
    value=notices();value["notices"][0]["target"]["entries"]=Json::array({"entry_fixture","entry_fixture"});rejectNotice(value,SignedPolicyError::InvalidShape);
    for (const auto invalid:{"A_code","x","code.space","code space"}) {
        value=notices();value["notices"][0]["target"]["entries"]=Json::array({invalid});rejectNotice(value,SignedPolicyError::InvalidShape);
    }
    value=notices();value["notices"][0]["target"]["entries"]=Json::array();
    for (std::size_t i=0;i<65U;++i)value["notices"][0]["target"]["entries"].push_back("code_"+std::to_string(i));
    rejectNotice(value,SignedPolicyError::InvalidShape);
    for (const auto invalid:{"00.4.0","0.4.0-beta","0.4.0+build","0.4","1000000.0.0"}) {
        value=notices();value["notices"][0]["target"]["app_lt"]=invalid;rejectNotice(value,SignedPolicyError::InvalidShape);
    }
    value=notices();value["notices"][0]["target"]["protocols"]=Json::array({"future_protocol"});
    Context context;const auto parsed=context.acceptNotices(sign(value));expect(parsed.accepted(),"syntactically valid future protocol selector rejected");
    expect(!noticeMatchesContext(parsed.snapshot->notices[0],matchingContext()),"unknown protocol selector broadened to match");
}
void sameTupleUnknownDimensionsAndWildcards()
{
    Context context;const auto parsed=context.acceptNotices(notices());expect(parsed.accepted(),"fixture rejected");
    const auto& targeted=parsed.snapshot->notices[0];const auto& global=parsed.snapshot->notices[1];
    expect(noticeMatchesContext(targeted,matchingContext()),"exact same tuple did not match");
    NoticeContext mixed{.keys={{std::string("entry_fixture"),std::string("other_exit"),std::string("wireguard")},
        {std::string("other_entry"),std::string("exit_fixture"),std::string("wireguard")}},.currentAppVersion=SemanticVersion{0,3,47}};
    expect(!noticeMatchesContext(targeted,mixed),"selectors matched across separate keys");
    auto unknown=matchingContext();unknown.keys[0].exit.reset();
    expect(!noticeMatchesContext(targeted,unknown),"unknown exit matched nonempty target");
    auto nullEntry=matchingContext();nullEntry.keys[0].entry.reset();expect(!noticeMatchesContext(targeted,nullEntry),"unknown entry matched target");
    auto nullProtocol=matchingContext();nullProtocol.keys[0].protocol.reset();expect(!noticeMatchesContext(targeted,nullProtocol),"unknown protocol matched target");
    ClientNotice wildcard=targeted;wildcard.target.exits.clear();expect(noticeMatchesContext(wildcard,unknown),"wildcard rejected unknown exit");
    NoticeContext empty;expect(noticeMatchesContext(global,empty) && !noticeMatchesContext(targeted,empty),"global/targeted empty-context semantics diverged");
    auto wrongFamily=matchingContext();wrongFamily.keys[0].protocol="vless";expect(!noticeMatchesContext(targeted,wrongFamily),"status protocol family broadened notice selector");
}
void appVersionThresholdAndUnknownAreConservative()
{
    Context context;const auto parsed=context.acceptNotices(notices());const auto& notice=parsed.snapshot->notices[0];
    auto equal=matchingContext();equal.currentAppVersion=SemanticVersion{0,4,0};expect(!noticeMatchesContext(notice,equal),"app_lt boundary became inclusive");
    equal.currentAppVersion=SemanticVersion{0,4,1};expect(!noticeMatchesContext(notice,equal),"newer app matched targeted old-version notice");
    equal.currentAppVersion.reset();expect(!noticeMatchesContext(notice,equal),"unknown app version matched app_lt");
    equal.currentAppVersion=parsePolicySemanticVersion("0.3.47-beta");expect(!noticeMatchesContext(notice,equal),"prerelease/invalid app version matched");
    ClientNotice any=notice;any.target.appLt.reset();expect(noticeMatchesContext(any,equal),"null app_lt required known version");
}
void exactRevisionDismissalAndRenewal()
{
    Context context;auto value=notices();value["notices"][0]["revision"]=9007199254740992ULL;
    auto first=context.acceptNotices(sign(value));expect(first.accepted(),"exact 2^53 notice revision rejected");
    const auto& notice=first.snapshot->notices[0];expect(notice.revision==9007199254740992ULL,"notice revision rounded");
    const std::array<NoticeDismissalKey,1> dismissed{{{std::string(Device),notice.id,notice.revision}}};
    expect(!noticeVisible(*first.snapshot,notice,matchingContext(),context.clock.now(),dismissed),"dismissed revision visible");
    value["version"]=44;auto renewed=context.acceptNotices(sign(value));expect(renewed.accepted(),"renewed envelope rejected");
    expect(!noticeVisible(*renewed.snapshot,renewed.snapshot->notices[0],matchingContext(),context.clock.now(),dismissed),"document renewal resurrected dismissal");
    auto otherLocale=*renewed.snapshot;otherLocale.locale="en";
    expect(!noticeVisible(otherLocale,otherLocale.notices[0],matchingContext(),context.clock.now(),dismissed),"locale switch resurrected dismissal");
    value["version"]=45;value["notices"][0]["revision"]=9007199254740993ULL;
    const auto advanced=context.acceptNotices(sign(value));expect(advanced.accepted(),"exact 2^53+1 revision rejected");
    expect(advanced.snapshot->notices[0].revision==9007199254740993ULL && noticeVisible(*advanced.snapshot,advanced.snapshot->notices[0],matchingContext(),context.clock.now(),dismissed),"new exact notice revision stayed dismissed or rounded");
    auto otherAudience=*first.snapshot;otherAudience.audience="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    expect(noticeVisible(otherAudience,notice,matchingContext(),context.clock.now(),dismissed),"dismissal crossed audience boundary");
    value["version"]=46;value["notices"][0]["revision"]=9223372036854775807ULL;
    expect(context.acceptNotices(sign(value)).accepted(),"server 2^63-1 notice revision rejected");
}
void noticeWindowsCacheAndRepresentableCalendar()
{
    Context context;auto value=notices();value["notices"][0]["starts_at"]="2026-10-08T12:01:00Z";value["notices"][0]["ends_at"]="2026-10-08T12:02:00Z";
    const auto parsed=context.acceptNotices(sign(value));expect(parsed.accepted(),"window fixture rejected");
    const auto& notice=parsed.snapshot->notices[0];
    expect(noticeVisible(*parsed.snapshot,notice,matchingContext(),notice.startsAt),"inclusive starts_at hidden");
    expect(!noticeVisible(*parsed.snapshot,notice,matchingContext(),notice.startsAt-1s),"notice shown before starts_at");
    expect(!noticeVisible(*parsed.snapshot,notice,matchingContext(),notice.endsAt),"exclusive ends_at visible");
    expect(!noticeVisible(*parsed.snapshot,notice,matchingContext(),parsed.snapshot->expiresAt),"expired envelope visible");
    Context expired;expired.clock.time+=5min;
    expect(expired.acceptNotices(notices()).error==SignedPolicyError::Expired,"fresh accept allowed expired notices");
    const auto cached=expired.acceptNotices(notices(),true);
    expect(cached.authenticated() && !cached.accepted() && cached.error==SignedPolicyError::Expired,"authenticated expired cache lost classification");
    expect(!noticeVisible(*cached.snapshot,cached.snapshot->notices[0],matchingContext(),expired.clock.now()),"authenticated stale cache shown");
    value=notices();value["notices"][0]["starts_at"]="2026-02-30T11:00:00Z";rejectNotice(value,SignedPolicyError::InvalidTimestamp);
    value=notices();value["notices"][0]["ends_at"]=value["notices"][0]["starts_at"];rejectNotice(value,SignedPolicyError::InvalidValidityWindow);
    // Nested far dates are valid on Windows 100ns clocks but must fail closed
    // on Linux ns clocks before multiplication into native ticks.
    value=notices();value["notices"][0]["starts_at"]="0001-01-01T00:00:00Z";value["notices"][0]["ends_at"]="9999-12-31T23:59:59Z";
    using Native=std::chrono::system_clock::duration;
    constexpr auto range=std::chrono::floor<std::chrono::seconds>(Native::max()).count();
    Context calendar;const auto wide=calendar.acceptNotices(sign(value));
    if constexpr(range>=253402300799LL) expect(wide.accepted(),"representable Windows calendar bounds rejected");
    else expect(wide.error==SignedPolicyError::InvalidTimestamp && calendar.store.calls==0U,"out-of-native-range nested calendar wrapped or advanced floor");
}
void farCalendarArithmeticPromotesBeforeAddingMinutes()
{
    using Native=std::chrono::system_clock::duration;
    // MSVC hours/minutes/days use int reps. The expected value deliberately
    // promotes days to sys_seconds before any addition, just as the parser
    // must do; converting an already-overflowed expression would mask a bug.
    const auto farMidnight=std::chrono::sys_seconds(std::chrono::sys_days(std::chrono::year{9999}/1/1));
    const auto farStart=farMidnight+12h;
    const auto farEnd=farStart+5min;
    const auto nativeMinimum=std::chrono::ceil<std::chrono::seconds>(Native::min());
    const auto nativeMaximum=std::chrono::floor<std::chrono::seconds>(Native::max());
    const bool fits=farMidnight.time_since_epoch()>=nativeMinimum && farEnd.time_since_epoch()<=nativeMaximum;

    Context active;
    auto value=notices();
    value["notices"][0]["starts_at"]="2026-10-08T11:00:00Z";
    value["notices"][0]["ends_at"]="9999-01-01T00:00:00Z";
    const auto ongoing=active.acceptNotices(sign(value));
    if (fits) {
        expect(ongoing.accepted(),"representable far notice end wrapped into invalid earlier window");
        const auto expectedEnd=std::chrono::system_clock::time_point(std::chrono::duration_cast<Native>(farMidnight.time_since_epoch()));
        expect(ongoing.snapshot->notices[0].endsAt==expectedEnd,"far notice end is not exact year9999");
        expect(noticeVisible(*ongoing.snapshot,ongoing.snapshot->notices[0],matchingContext(),active.clock.now()),
            "active notice with far valid end became hidden through calendar overflow");
    } else expect(ongoing.error==SignedPolicyError::InvalidTimestamp && !ongoing.snapshot && active.store.calls==0U,
        "unrepresentable far notice end wrapped or advanced protected floor");

    Context future;
    value=notices();
    value["notices"][0]["starts_at"]="9999-01-01T12:00:00Z";
    value["notices"][0]["ends_at"]="9999-01-01T12:05:00Z";
    const auto scheduled=future.acceptNotices(sign(value));
    if (fits) {
        expect(scheduled.accepted(),"representable future notice window rejected");
        const auto expectedStart=std::chrono::system_clock::time_point(std::chrono::duration_cast<Native>(farStart.time_since_epoch()));
        const auto expectedEnd=std::chrono::system_clock::time_point(std::chrono::duration_cast<Native>(farEnd.time_since_epoch()));
        expect(scheduled.snapshot->notices[0].startsAt==expectedStart && scheduled.snapshot->notices[0].endsAt==expectedEnd,
            "future notice hours/minutes arithmetic wrapped into an earlier century");
        expect(!noticeVisible(*scheduled.snapshot,scheduled.snapshot->notices[0],matchingContext(),future.clock.now()),
            "far future notice became visible before its exact start");
    } else expect(scheduled.error==SignedPolicyError::InvalidTimestamp && !scheduled.snapshot && future.store.calls==0U,
        "unrepresentable future notice window wrapped or advanced protected floor");

    Context aggregate;
    value=status();value["as_of"]="9999-01-01T12:00:00Z";
    const auto result=aggregate.acceptStatus(sign(value));
    expect(result.error==(fits?SignedPolicyError::InvalidValidityWindow:SignedPolicyError::InvalidTimestamp) &&
        !result.authenticated() && !result.snapshot && aggregate.store.calls==0U,
        "far future status as_of wrapped into an accepted historical snapshot or advanced floor");
}
void safeActionSyntaxAndDynamicOriginAuthority()
{
    for(const auto invalid:{"http://support.example.com/x","https://127.0.0.1/x","https://[::1]/x","https://localhost/x","https://support.example.com:443/x",
        "https://user@support.example.com/x","https://Support.example.com/x","https://support.example.com/x#fragment","https://support.example.com/x%0a","https://support.example.com/x%5c","https://support.example.com\\@evil.example/x"}) {
        auto value=notices();value["notices"][0]["action"]["url"]=invalid;rejectNotice(value,SignedPolicyError::UnsafeUrl);
    }
    auto value=notices();value["notices"][0]["action"]["kind"]="exec";rejectNotice(value,SignedPolicyError::UnsafeUrl);
    value=notices();value["notices"][0]["action"]["extra"]=true;rejectNotice(value,SignedPolicyError::UnsafeUrl);
    Context context;const auto parsed=context.acceptNotices(notices());const auto& notice=parsed.snapshot->notices[0];
    expect(notice.action && notice.action->origin=="https://support.example.com","validated action metadata lost");
    expect(noticeActionOrigin("https://support.example.com/help?x=1")==std::optional<std::string>("https://support.example.com") &&
        !noticeActionOrigin("https://support.example.com:443/help") && !noticeActionOrigin("https://127.0.0.1/help"),"support-origin helper diverged from notice action syntax");
    std::unordered_set<std::string> origins;
    expect(!noticeActionAllowed(notice,origins),"empty allowlist authorized external action");
    origins.insert("https://support.example.com.evil.example");expect(!noticeActionAllowed(notice,origins),"suffix origin authorized action");
    origins.insert("https://support.example.com");expect(noticeActionAllowed(notice,origins),"fresh support authority could not authorize retained action");
    origins.erase("https://support.example.com");expect(!noticeActionAllowed(notice,origins),"removed support authority kept button enabled");
    value=notices();value["notices"][0]["action"]["url"]="https://other.example.com/help";
    context=Context{};const auto other=context.acceptNotices(sign(value));
    expect(other.accepted() && other.snapshot->notices[0].action && !noticeActionAllowed(other.snapshot->notices[0],context.policy.localActionOrigins),"safe nonallowed URL destroyed notice or acquired action authority");
}
void exactOrderedStatusAndPrivacyFields()
{
    auto value=status();std::swap(value["services"][0],value["services"][1]);rejectStatus(value,SignedPolicyError::InvalidShape);
    value=status();value["services"].erase(0U);rejectStatus(value,SignedPolicyError::InvalidShape);
    value=status();value["services"].push_back(value["services"][0]);rejectStatus(value,SignedPolicyError::InvalidShape);
    value=status();value["services"][1]=value["services"][0];rejectStatus(value,SignedPolicyError::InvalidShape);
    for(const auto extra:{"ip","host","count","reason","entry_id"}) {
        value=status();value["services"][0][extra]="private";rejectStatus(value,SignedPolicyError::InvalidShape);
    }
    for(const auto invalid:{"up","OK","HEALTHY","unknown"}) {value=status();value["services"][0]["state"]=invalid;rejectStatus(value,SignedPolicyError::InvalidShape);}
    value=status();value["services"][0]["protocol"]="xray";rejectStatus(value,SignedPolicyError::InvalidShape);
    value=status();value["services"][0]["role"]="relay";rejectStatus(value,SignedPolicyError::InvalidShape);
    Context context;SignedPolicyTrustService trust(context.trustPolicy,context.keys,context.store,context.clock);ClientNoticesStatusTrustService service(trust,context.policy);
    std::string padded=status().dump();padded.append(64U*1024U,' ');
    expect(service.acceptStatus(padded).error==SignedPolicyError::DocumentTooLarge && service.acceptCachedStatus(padded).error==SignedPolicyError::DocumentTooLarge && context.store.calls==0U,"status borrowed larger notices bound");
}
void statusFreshnessAndUnknownRemainDiagnostic()
{
    Context context;auto value=status();value["expires_at"]="2026-10-08T12:10:00Z";
    const auto parsed=context.acceptStatus(sign(value));expect(parsed.accepted(),"extended diagnostic status rejected");
    const auto& snapshot=*parsed.snapshot;
    expect(snapshot.stateAt("entry","wireguard",context.clock.now())==ServiceState::Up,"fresh status not UP");
    expect(snapshot.freshAt(snapshot.asOf+300s),"inclusive measurement age300 rejected");
    expect(!snapshot.freshAt(snapshot.asOf+300s+std::chrono::system_clock::duration{1}),"subsecond stale measurement stays fresh");
    expect(snapshot.stateAt("entry","wireguard",snapshot.asOf+301s)==ServiceState::Unknown,"stale status remains UP");
    expect(snapshot.stateAt("exit","wireguard",context.clock.now())==ServiceState::Unknown,"unknown exit promoted to healthy");
    expect(snapshot.stateAt("entry","future",context.clock.now())==ServiceState::Unknown,"unknown protocol promoted to healthy");
    expect(!snapshot.freshAt(snapshot.expiresAt),"expired status remains fresh");
    expect(!snapshot.freshAt(context.clock.now(),301s),"caller extended maximum measurement freshness");
    Context shorter;shorter.policy.maxStatusAge=30s;
    const auto shortStatus=shorter.acceptStatus(status());expect(shortStatus.accepted() && !shortStatus.snapshot->freshAt(shorter.clock.now()),"parser's stricter local age budget ignored");
    value=status();value["as_of"]="2026-10-08T12:00:01Z";rejectStatus(value,SignedPolicyError::InvalidValidityWindow);
    value=status();value["as_of"]="2026-02-30T12:00:00Z";rejectStatus(value,SignedPolicyError::InvalidTimestamp);
    auto future=snapshot;future.asOf=context.clock.now()+1s;expect(!future.freshAt(context.clock.now()),"future as_of is fresh");
    Context expired;expired.clock.time+=5min;const auto cached=expired.acceptStatus(status(),true);
    expect(cached.authenticated() && !cached.accepted() && cached.snapshot->stateAt("entry","wireguard",expired.clock.now())==ServiceState::Unknown,"expired authenticated status authorized healthy display");
}
void signaturesNamespacesReplayAndLargeProviderFixture()
{
    auto value=notices();value["notices"][0]["revision"]=3;rejectNotice(value,SignedPolicyError::BadSignature,false);
    value=notices();value["audience"]="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";rejectNotice(value,SignedPolicyError::WrongAudience);
    value=notices();value["locale"]="en";rejectNotice(value,SignedPolicyError::WrongLocale);
    value=notices();value["kind"]="devour-status";rejectNotice(value,SignedPolicyError::WrongKind);
    value=status();value["services"][0]["state"]="DOWN";rejectStatus(value,SignedPolicyError::BadSignature,false);
    value=status();value["audience"]=Device;rejectStatus(value,SignedPolicyError::WrongAudience);
    Context context;expect(context.acceptNotices(notices()).accepted() && context.acceptNotices(notices()).idempotent,"notice exact replay is not idempotent");
    value=notices();value["version"]=42;expect(context.acceptNotices(sign(value)).error==SignedPolicyError::Rollback,"notice rollback accepted");
    value=notices();value["notices"][0]["revision"]=3;expect(context.acceptNotices(sign(value)).error==SignedPolicyError::VersionConflict,"notice same-version conflict accepted");
    expect(context.acceptStatus(status()).accepted() && context.acceptStatus(status()).idempotent,"status borrowed notice floor or lost replay idempotence");
    value=status();value["version"]=43;expect(context.acceptStatus(sign(value)).error==SignedPolicyError::Rollback,"status rollback accepted");
    value=status();value["services"][0]["state"]="DOWN";expect(context.acceptStatus(sign(value)).error==SignedPolicyError::VersionConflict,"status conflict accepted");
    Context failed;failed.store.fails=true;expect(failed.acceptNotices(notices()).error==SignedPolicyError::VersionStoreFailure && failed.acceptStatus(status()).error==SignedPolicyError::VersionStoreFailure,"store failure accepted metadata");
    Context large;const auto doc=fixture("notices-large-golden.json"),meta=fixture("notices-large-golden-meta.json");
    expect(doc.dump().size()>64U*1024U && digest(doc.dump())==meta.at("canonical_signed_sha256").get<std::string>(),"genuine provider large fixture lost size/hash");
    const auto accepted=large.acceptNotices(doc);expect(accepted.accepted() && accepted.snapshot->notices.size()==7U,"genuine >64KiB provider output rejected");
    for(const auto& notice:accepted.snapshot->notices) expect(notice.textUtf8.size()==8000U,"large 2000emoji/8000byte boundary corrupted");
    large=Context{};large.trustPolicy.maxDocumentBytes=64U*1024U;expect(large.acceptNotices(doc).error==SignedPolicyError::DocumentTooLarge,"C1-sized core ignored document bound");
    Context bounded;SignedPolicyTrustService trust(bounded.trustPolicy,bounded.keys,bounded.store,bounded.clock);ClientNoticesStatusTrustService service(trust,bounded.policy);
    const std::string oversized(768U*1024U+1U,' ');expect(service.acceptNotices(oversized).error==SignedPolicyError::DocumentTooLarge,"notices resource cap ignored");
    auto duplicate=notices().dump();duplicate.insert(1U,"\"version\":43,");
    expect(service.acceptNotices(duplicate).error==SignedPolicyError::DuplicateKey,"duplicate signed notice key accepted");
}
} // namespace

int main()
{
    const std::vector<std::pair<std::string,std::function<void()>>> tests{
        {"independent Python notice/status fixtures",independentPythonGoldenCompatibility},
        {"strict notice shapes counters identities",strictShapesCountersAndIdentity},
        {"canonical base64 strict UTF8 plain bounds",canonicalBase64StrictUtf8AndPlainTextBounds},
        {"strict selectors and release semver",selectorsAndReleaseSemverAreStrict},
        {"same tuple unknown dimensions wildcards",sameTupleUnknownDimensionsAndWildcards},
        {"app version threshold unknown conservative",appVersionThresholdAndUnknownAreConservative},
        {"exact revision dismissal and renewal",exactRevisionDismissalAndRenewal},
        {"notice windows cache calendar range",noticeWindowsCacheAndRepresentableCalendar},
        {"far calendar promotes before minute arithmetic",farCalendarArithmeticPromotesBeforeAddingMinutes},
        {"safe actions dynamic origin authority",safeActionSyntaxAndDynamicOriginAuthority},
        {"exact ordered status privacy fields",exactOrderedStatusAndPrivacyFields},
        {"status freshness unknown diagnostic",statusFreshnessAndUnknownRemainDiagnostic},
        {"signature namespace replay large fixture",signaturesNamespacesReplayAndLargeProviderFixture},
    };
    std::size_t passed=0;
    for(const auto& [name,test]:tests) {
        try {test();++passed;std::cout<<"[PASS] "<<name<<'\n';}
        catch(const std::exception& error){std::cerr<<"[FAIL] "<<name<<": "<<error.what()<<'\n';}
    }
    std::cout<<passed<<'/'<<tests.size()<<" tests passed\n";return passed==tests.size()?0:1;
}
