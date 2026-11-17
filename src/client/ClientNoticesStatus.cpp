#include "client/ClientNoticesStatus.h"

#include "profile/Encoding.h"

#include <algorithm>
#include <charconv>
#include <limits>
#include <ranges>
#include <ratio>
#include <set>
#include <stdexcept>
#include <utility>

namespace devour::client {
namespace {
using Json = nlohmann::json;
using Error = SignedPolicyError;
constexpr std::size_t NoticesLimit = 768U * 1024U;
constexpr std::size_t StatusLimit = 64U * 1024U;
constexpr std::uint64_t MaxNoticeRevision = 9223372036854775807ULL;

bool letter(const char c) noexcept { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool lowerLetter(const char c) noexcept { return c >= 'a' && c <= 'z'; }
bool digit(const char c) noexcept { return c >= '0' && c <= '9'; }
int hex(const char c) noexcept
{
    if (digit(c)) return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
bool canonicalDevice(const std::string_view value) noexcept
{
    if (value.size() != 36U || value[14] < '1' || value[14] > '8' ||
        (value[19] != '8' && value[19] != '9' && value[19] != 'a' && value[19] != 'b')) return false;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (i == 8U || i == 13U || i == 18U || i == 23U) { if (value[i] != '-') return false; }
        else if (!digit(value[i]) && !(value[i] >= 'a' && value[i] <= 'f')) return false;
    }
    return true;
}
bool exact(const Json& value, const std::initializer_list<std::string_view> keys)
{
    return value.is_object() && value.size() == keys.size() &&
        std::ranges::all_of(keys, [&value](const auto key) { return value.contains(std::string(key)); });
}
std::optional<std::chrono::system_clock::time_point> timestamp(const Json& value)
{
    if (!value.is_string()) return std::nullopt;
    const auto& text = value.get_ref<const std::string&>();
    if (text.size() != 20U || text[4] != '-' || text[7] != '-' || text[10] != 'T' ||
        text[13] != ':' || text[16] != ':' || text[19] != 'Z') return std::nullopt;
    const auto part = [&text](const std::size_t offset, const std::size_t length) -> std::optional<unsigned> {
        const auto chars = std::string_view(text).substr(offset,length);
        if (!std::ranges::all_of(chars,digit)) return std::nullopt;
        unsigned out = 0;
        const auto read = std::from_chars(chars.data(),chars.data()+chars.size(),out);
        return read.ec == std::errc{} && read.ptr == chars.data()+chars.size() ? std::optional(out) : std::nullopt;
    };
    const auto year=part(0,4), month=part(5,2), day=part(8,2), hour=part(11,2), minute=part(14,2), second=part(17,2);
    if (!year || !month || !day || !hour || !minute || !second || *year==0U || *hour>23U || *minute>59U || *second>59U) return std::nullopt;
    const std::chrono::year_month_day date{std::chrono::year(static_cast<int>(*year)),std::chrono::month(*month),std::chrono::day(*day)};
    if (!date.ok()) return std::nullopt;
    // Promote before arithmetic: MSVC minutes/hours have a 32-bit rep.
    const auto parsed=std::chrono::sys_seconds(std::chrono::sys_days(date))+std::chrono::hours(*hour)+std::chrono::minutes(*minute)+std::chrono::seconds(*second);
    using Native = std::chrono::system_clock::duration;
    // Native Windows 100ns and Linux ns ticks have different representable
    // date ranges. Check whole-second bounds before multiplying into ticks.
    static_assert(std::ratio_less_equal_v<Native::period,std::chrono::seconds::period>);
    const auto minimum=std::chrono::ceil<std::chrono::seconds>(Native::min());
    const auto maximum=std::chrono::floor<std::chrono::seconds>(Native::max());
    const auto seconds=parsed.time_since_epoch();
    if (seconds<minimum || seconds>maximum) return std::nullopt;
    return std::chrono::system_clock::time_point(std::chrono::duration_cast<Native>(seconds));
}
bool positive(const Json& value, const std::uint64_t maximum, std::uint64_t& out)
{
    if (!value.is_number_unsigned()) return false;
    out=value.get<std::uint64_t>();return out>=1U && out<=maximum;
}
bool noticeId(const std::string_view value)
{
    return !value.empty() && value.size()<=64U && (letter(value.front()) || digit(value.front())) &&
        std::ranges::all_of(value,[](const char c){return letter(c)||digit(c)||c=='.'||c=='_'||c==':'||c=='-';});
}
bool code(const std::string_view value)
{
    return value.size()>=2U && value.size()<=32U && lowerLetter(value.front()) &&
        std::ranges::all_of(value,[](const char c){return lowerLetter(c)||digit(c)||c=='_'||c=='-';});
}
bool codeList(const Json& value, std::vector<std::string>& out)
{
    if (!value.is_array() || value.size()>64U) return false;
    std::set<std::string> seen;
    for (const auto& item:value) {
        if (!item.is_string()) return false;
        auto parsed=item.get<std::string>();
        if (!code(parsed) || !seen.insert(parsed).second) return false;
        out.push_back(std::move(parsed));
    }
    return true;
}
bool containsMarkup(const std::string_view text)
{
    // Exact bounded equivalent of the server's </?[A-Za-z!][^>]*> rule.
    for (std::size_t i=0;i<text.size();++i) {
        if (text[i]!='<') continue;
        auto next=i+1U;
        if (next<text.size() && text[next]=='/') ++next;
        if (next<text.size() && (letter(text[next]) || text[next]=='!') && text.find('>',next+1U)!=std::string_view::npos) return true;
    }
    return false;
}
std::optional<std::string> decodeText(const Json& encoded)
{
    if (!encoded.is_string()) return std::nullopt;
    const auto& text=encoded.get_ref<const std::string&>();
    if (text.size()>10668U) return std::nullopt;
    const auto bytes=profile::decodeBase64Strict(text);
    if (!bytes || bytes->empty() || bytes->size()>8000U) return std::nullopt;
    std::size_t points=0;
    for (std::size_t i=0;i<bytes->size();) {
        const auto first=(*bytes)[i++];std::uint32_t point=first;std::size_t trailing=0;std::uint32_t minimum=0;
        if (first<0x80U) {}
        else if (first>=0xc2U && first<=0xdfU) {point=first&0x1fU;trailing=1U;minimum=0x80U;}
        else if (first>=0xe0U && first<=0xefU) {point=first&0x0fU;trailing=2U;minimum=0x800U;}
        else if (first>=0xf0U && first<=0xf4U) {point=first&0x07U;trailing=3U;minimum=0x10000U;}
        else return std::nullopt;
        if (trailing>bytes->size()-i) return std::nullopt;
        for (std::size_t j=0;j<trailing;++j) {
            const auto byte=(*bytes)[i++];if ((byte&0xc0U)!=0x80U) return std::nullopt;
            point=(point<<6U)|(byte&0x3fU);
        }
        if (point<minimum || point>0x10ffffU || (point>=0xd800U && point<=0xdfffU)) return std::nullopt;
        if ((point<0x20U && point!=9U && point!=10U && point!=13U) || (point>=0x7fU && point<=0x9fU)) return std::nullopt;
        if (++points>2000U) return std::nullopt;
    }
    std::string decoded(bytes->begin(),bytes->end());
    if (containsMarkup(decoded)) return std::nullopt;
    return decoded;
}
std::optional<NoticeAction> action(const Json& value)
{
    if (!exact(value,{"kind","url"}) || value["kind"]!="open_url" || !value["url"].is_string()) return std::nullopt;
    const auto url=value["url"].get<std::string>();
    if (url.empty() || url.size()>2048U || !url.starts_with("https://") ||
        !std::ranges::all_of(url,[](const unsigned char c){return c>32U && c<127U && c!='\\';}) || url.find('#')!=std::string::npos) return std::nullopt;
    const auto authorityEnd=url.find_first_of("/?",8U);
    const auto host=std::string_view(url).substr(8U,authorityEnd==std::string::npos?url.size()-8U:authorityEnd-8U);
    if (host.size()>253U || host.find('.')==std::string_view::npos || host.ends_with(".localhost") || host.ends_with(".local") ||
        host.ends_with(".internal") || host.ends_with(".lan")) return std::nullopt;
    std::size_t start=0;
    while (start<host.size()) {
        const auto found=host.find('.',start);const auto end=found==std::string_view::npos?host.size():found;
        const auto label=host.substr(start,end-start);
        if (label.empty() || label.size()>63U || label.front()=='-' || label.back()=='-' ||
            !std::ranges::all_of(label,[](const char c){return lowerLetter(c)||digit(c)||c=='-';})) return std::nullopt;
        if (end==host.size() && (label.size()<2U || !std::ranges::all_of(label,lowerLetter))) return std::nullopt;
        start=end+1U;
    }
    if (host.empty() || host.back()=='.') return std::nullopt;
    // Reject percent-encoded controls/backslashes before handing to any URL
    // consumer; syntax approval never replaces the exact local origin gate.
    for (std::size_t i=authorityEnd==std::string::npos?url.size():authorityEnd;i<url.size();++i) {
        if (url[i]!='%') continue;
        if (i+2U>=url.size() || hex(url[i+1U])<0 || hex(url[i+2U])<0) return std::nullopt;
        const auto byte=hex(url[i+1U])*16+hex(url[i+2U]);
        if (byte<=32 || byte==127 || byte=='\\') return std::nullopt;
        i+=2U;
    }
    return NoticeAction{url,"https://"+std::string(host)};
}
Error noticesShape(const Json& value, NoticeSnapshot& out)
{
    std::uint64_t revision=0,publication=0;
    if (!positive(value["source_revision"],9007199254740991ULL,revision) ||
        !positive(value["source_publication_version"],9007199254740991ULL,publication) ||
        !value["notices"].is_array() || value["notices"].size()>64U) return Error::InvalidShape;
    std::set<std::string> ids;
    for (const auto& item:value["notices"]) {
        ClientNotice notice;
        if (!exact(item,{"id","revision","starts_at","ends_at","severity","text_b64","target","action"}) ||
            !item["id"].is_string() || !positive(item["revision"],MaxNoticeRevision,notice.revision)) return Error::InvalidShape;
        notice.id=item["id"].get<std::string>();
        if (!noticeId(notice.id) || !ids.insert(notice.id).second) return Error::InvalidShape;
        const auto starts=timestamp(item["starts_at"]),ends=timestamp(item["ends_at"]);
        if (!starts || !ends) return Error::InvalidTimestamp;
        if (*starts>=*ends) return Error::InvalidValidityWindow;
        notice.startsAt=*starts;notice.endsAt=*ends;
        if (item["severity"]=="info") notice.severity=NoticeSeverity::Info;
        else if (item["severity"]=="warning") notice.severity=NoticeSeverity::Warning;
        else if (item["severity"]=="critical") notice.severity=NoticeSeverity::Critical;
        else return Error::InvalidShape;
        const auto decoded=decodeText(item["text_b64"]);
        if (!decoded) return Error::InvalidEncoding;
        notice.textUtf8=*decoded;
        const auto& target=item["target"];
        if (!exact(target,{"entries","exits","protocols","app_lt"}) || !codeList(target["entries"],notice.target.entries) ||
            !codeList(target["exits"],notice.target.exits) || !codeList(target["protocols"],notice.target.protocols)) return Error::InvalidShape;
        if (!target["app_lt"].is_null()) {
            if (!target["app_lt"].is_string()) return Error::InvalidShape;
            notice.target.appLt=parsePolicySemanticVersion(target["app_lt"].get<std::string>());
            if (!notice.target.appLt) return Error::InvalidShape;
        }
        if (!item["action"].is_null()) {
            notice.action=action(item["action"]);
            if (!notice.action) return Error::UnsafeUrl;
        }
        out.notices.push_back(std::move(notice));
    }
    std::sort(out.notices.begin(),out.notices.end(),[](const auto& a,const auto& b){
        if (a.severity!=b.severity) return a.severity>b.severity;
        if (a.revision!=b.revision) return a.revision>b.revision;
        return a.id<b.id;
    });
    return Error::None;
}
Error statusShape(const Json& value, StatusSnapshot& out)
{
    const auto asOf=timestamp(value["as_of"]),issued=timestamp(value["issued_at"]);
    if (!asOf || !issued) return Error::InvalidTimestamp;
    if (*asOf>*issued) return Error::InvalidValidityWindow;
    if (!value["services"].is_array() || value["services"].size()!=10U) return Error::InvalidShape;
    constexpr std::array<std::string_view,5> protocols{"wireguard","amneziawg","vless","hysteria2","openvpn"};
    for (std::size_t i=0;i<10U;++i) {
        const auto& row=value["services"][i];const auto role=i<5U?"entry":"exit";
        const auto protocol=protocols[i%5U];
        if (!exact(row,{"role","protocol","state"}) || row["role"]!=role || !row["protocol"].is_string() ||
            row["protocol"].get<std::string>()!=protocol) return Error::InvalidShape;
        ServiceState state=ServiceState::Unknown;
        if (row["state"]=="UP") state=ServiceState::Up;
        else if (row["state"]=="DEGRADED") state=ServiceState::Degraded;
        else if (row["state"]=="DOWN") state=ServiceState::Down;
        else if (row["state"]!="UNKNOWN") return Error::InvalidShape;
        out.services[i]={role,std::string(protocol),state};
    }
    out.asOf=*asOf;return Error::None;
}
bool dimension(const std::vector<std::string>& allowed,const std::optional<std::string>& actual) noexcept
{ return allowed.empty() || (actual && std::ranges::find(allowed,*actual)!=allowed.end()); }
} // namespace

bool NoticeSnapshot::freshAt(const std::chrono::system_clock::time_point now) const noexcept
{ return version>0U && now>=issuedAt && now<expiresAt; }
bool StatusSnapshot::freshAt(const std::chrono::system_clock::time_point now,const std::chrono::seconds maxAge) const noexcept
{
    if (version==0U || now<issuedAt || now>=expiresAt || now<asOf || maxAge<std::chrono::seconds::zero() || maxAge>std::chrono::seconds{300} ||
        maximumAge<std::chrono::seconds::zero() || maximumAge>std::chrono::seconds{300}) return false;
    const auto effectiveMaxAge=std::min(maxAge,maximumAge);
    // Whole-second arithmetic cannot overflow for any native clock date, even
    // when two native tick counts would overflow during direct subtraction.
    const auto nowSeconds=std::chrono::floor<std::chrono::seconds>(now);
    const auto asSeconds=std::chrono::floor<std::chrono::seconds>(asOf);
    const auto elapsed=nowSeconds.time_since_epoch().count()-asSeconds.time_since_epoch().count();
    if (elapsed<effectiveMaxAge.count()) return true;
    if (elapsed>effectiveMaxAge.count()) return false;
    return now-nowSeconds<=asOf-asSeconds;
}
ServiceState StatusSnapshot::stateAt(const std::string_view role,const std::string_view protocol,
    const std::chrono::system_clock::time_point now,const std::chrono::seconds maxAge) const noexcept
{
    if (!freshAt(now,maxAge)) return ServiceState::Unknown;
    const auto found=std::ranges::find_if(services,[role,protocol](const auto& row){return row.role==role && row.protocol==protocol;});
    return found==services.end()?ServiceState::Unknown:found->state;
}
bool NoticeAcceptance::accepted() const noexcept {return snapshot && error==Error::None;}
bool NoticeAcceptance::authenticated() const noexcept {return snapshot && (error==Error::None || error==Error::Expired);}
bool StatusAcceptance::accepted() const noexcept {return snapshot && error==Error::None;}
bool StatusAcceptance::authenticated() const noexcept {return snapshot && (error==Error::None || error==Error::Expired);}
ClientNoticesStatusTrustService::ClientNoticesStatusTrustService(SignedPolicyTrustService& trust,ClientNoticesStatusPolicy policy)
    :trust_(trust),policy_(std::move(policy))
{
    if (!canonicalDevice(policy_.expectedDeviceId) || (policy_.locale!="ru" && policy_.locale!="en" && policy_.locale!="zh" && policy_.locale!="fr" && policy_.locale!="de") ||
        policy_.maxStatusAge<std::chrono::seconds::zero() || policy_.maxStatusAge>std::chrono::seconds{300}) throw std::invalid_argument("invalid notices/status trust policy");
    for (const auto& origin:policy_.localActionOrigins) {
        const auto parsed=action(Json{{"kind","open_url"},{"url",origin}});
        if (!parsed || parsed->origin!=origin) throw std::invalid_argument("invalid locally trusted action origin");
    }
}
NoticeAcceptance ClientNoticesStatusTrustService::acceptNoticesImpl(const std::string_view document,const SignedEnvelopeMode mode)
{
    if (document.size()>NoticesLimit) return {.error=Error::DocumentTooLarge};
    NoticeSnapshot out;
    const SignedEnvelopeContract contract{.kind="devour-notices",.schema=1U,.audience=policy_.expectedDeviceId,.locale=policy_.locale,
        .payloadFields={"notices"},.validatePayload=[&out](const Json& value){return noticesShape(value,out);}};
    auto result=trust_.acceptEnvelope(document,contract,mode);
    if (!result.authenticated()) return {.error=result.error};
    const auto& envelope=*result.envelope;
    out.version=envelope.version;out.sourceRevision=envelope.sourceRevision;out.sourcePublicationVersion=envelope.sourcePublicationVersion;
    out.audience=policy_.expectedDeviceId;out.locale=policy_.locale;out.issuedAt=envelope.issuedAt;out.expiresAt=envelope.expiresAt;
    return {.snapshot=std::move(out),.error=result.error,.idempotent=result.idempotent};
}
StatusAcceptance ClientNoticesStatusTrustService::acceptStatusImpl(const std::string_view document,const SignedEnvelopeMode mode)
{
    if (document.size()>StatusLimit) return {.error=Error::DocumentTooLarge};
    StatusSnapshot out;
    const SignedEnvelopeContract contract{.kind="devour-status",.schema=1U,.audience="devour",.locale=std::nullopt,
        .payloadFields={"as_of","services"},.validatePayload=[&out](const Json& value){return statusShape(value,out);}};
    auto result=trust_.acceptEnvelope(document,contract,mode);
    if (!result.authenticated()) return {.error=result.error};
    const auto& envelope=*result.envelope;
    out.version=envelope.version;out.sourceRevision=envelope.sourceRevision;out.sourcePublicationVersion=envelope.sourcePublicationVersion;
    out.issuedAt=envelope.issuedAt;out.expiresAt=envelope.expiresAt;
    out.maximumAge=policy_.maxStatusAge;
    return {.snapshot=std::move(out),.error=result.error,.idempotent=result.idempotent};
}
NoticeAcceptance ClientNoticesStatusTrustService::acceptNotices(const std::string_view document)
{return acceptNoticesImpl(document,SignedEnvelopeMode::FreshOnly);}
NoticeAcceptance ClientNoticesStatusTrustService::acceptCachedNotices(const std::string_view document)
{return acceptNoticesImpl(document,SignedEnvelopeMode::AuthenticatedCache);}
StatusAcceptance ClientNoticesStatusTrustService::acceptStatus(const std::string_view document)
{return acceptStatusImpl(document,SignedEnvelopeMode::FreshOnly);}
StatusAcceptance ClientNoticesStatusTrustService::acceptCachedStatus(const std::string_view document)
{return acceptStatusImpl(document,SignedEnvelopeMode::AuthenticatedCache);}
bool ClientNoticesStatusTrustService::actionAllowed(const ClientNotice& notice) const noexcept
{return noticeActionAllowed(notice,policy_.localActionOrigins);}
bool noticeMatchesContext(const ClientNotice& notice,const NoticeContext& context) noexcept
{
    if (notice.target.appLt && (!context.currentAppVersion || *context.currentAppVersion>=*notice.target.appLt)) return false;
    if (notice.target.entries.empty() && notice.target.exits.empty() && notice.target.protocols.empty()) return true;
    return std::ranges::any_of(context.keys,[&notice](const auto& key){
        return dimension(notice.target.entries,key.entry) && dimension(notice.target.exits,key.exit) && dimension(notice.target.protocols,key.protocol);
    });
}
bool noticeVisible(const NoticeSnapshot& snapshot,const ClientNotice& notice,const NoticeContext& context,
    const std::chrono::system_clock::time_point now,const std::span<const NoticeDismissalKey> dismissals) noexcept
{
    if (!snapshot.freshAt(now) || now<notice.startsAt || now>=notice.endsAt || !noticeMatchesContext(notice,context)) return false;
    return !std::ranges::any_of(dismissals,[&snapshot,&notice](const auto& key){
        return key.audience==snapshot.audience && key.id==notice.id && key.revision==notice.revision;
    });
}
bool noticeActionAllowed(const ClientNotice& notice,const std::unordered_set<std::string>& origins) noexcept
{return notice.action && origins.contains(notice.action->origin);}
std::optional<std::string> noticeActionOrigin(const std::string_view url)
{
    const auto parsed=action(Json{{"kind","open_url"},{"url",url}});
    return parsed?std::optional(parsed->origin):std::nullopt;
}
std::string_view noticeSeverityCode(const NoticeSeverity severity) noexcept
{
    switch (severity) {case NoticeSeverity::Info:return "info";case NoticeSeverity::Warning:return "warning";case NoticeSeverity::Critical:return "critical";}
    return "info";
}
std::string_view serviceStateCode(const ServiceState state) noexcept
{
    switch (state) {case ServiceState::Up:return "UP";case ServiceState::Degraded:return "DEGRADED";case ServiceState::Down:return "DOWN";case ServiceState::Unknown:return "UNKNOWN";}
    return "UNKNOWN";
}
} // namespace devour::client
