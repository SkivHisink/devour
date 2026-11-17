#include "agent/windows/WindowsClientUsersPolicy.h"
#include "agent/windows/WindowsPrivateReceipt.h"
#include "agent/windows/WindowsUpdateLaunch.h"
#ifdef _WIN32
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsProtectionStateStore.h"
#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"
#include "agent/windows/WindowsAgentManagedAwgRuntime.h"
#include "agent/windows/WindowsWireGuardNetworkJournal.h"
#include "agent/windows/WindowsClientUserScopeRouter.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <lm.h>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <span>

namespace devour::agent {
namespace {
constexpr wchar_t Registry[] = L"SOFTWARE\\Devour\\VpnAgent";
constexpr DWORD MaximumPolicyBytes = 65536U;
struct Handle {
    HANDLE value{INVALID_HANDLE_VALUE};
    ~Handle(){if(value && value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
};
struct Key { HKEY value{}; ~Key(){if(value)RegCloseKey(value);} };
struct Service { SC_HANDLE value{}; ~Service(){if(value)CloseServiceHandle(value);} };
// Poll, rather than create a registry watcher thread, on every proof lookup and
// before each policy read. An unavailable watcher disables reuse entirely.
class IndividualUserObservationChanges {
public:
    std::optional<std::uint64_t> poll()
    {
        std::lock_guard lock(mutex_);
        if(!policy_.key.value || !profiles_.key.value){
            close(policy_);close(profiles_);
            if(!open(policy_,Registry) || !open(profiles_,L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList")){
                close(policy_);close(profiles_);return {};
            }
            ++generation_;
        }
        for(auto* watch:{&policy_,&profiles_}){
            // A deleted/recreated key must not leave us watching its obsolete
            // handle, even if its change event has not been delivered yet.
            if(RegQueryInfoKeyW(watch->key.value,nullptr,nullptr,nullptr,nullptr,nullptr,
                nullptr,nullptr,nullptr,nullptr,nullptr,nullptr)!=ERROR_SUCCESS){
                close(policy_);close(profiles_);++generation_;return {};
            }
            const auto waited=WaitForSingleObject(watch->event.value,0);
            if(waited==WAIT_TIMEOUT)continue;
            if(waited!=WAIT_OBJECT_0 || !ResetEvent(watch->event.value) || !arm(*watch)){
                close(policy_);close(profiles_);++generation_;return {};
            }
            ++generation_;
        }
        return generation_;
    }
private:
    struct Watch { Key key; Handle event; };
    static void close(Watch& watch)
    {
        if(watch.key.value){RegCloseKey(watch.key.value);watch.key.value=nullptr;}
        if(watch.event.value && watch.event.value!=INVALID_HANDLE_VALUE)CloseHandle(watch.event.value);
        watch.event.value=INVALID_HANDLE_VALUE;
    }
    static bool arm(const Watch& watch)
    {
        constexpr DWORD changes=REG_NOTIFY_CHANGE_NAME|REG_NOTIFY_CHANGE_LAST_SET|
            REG_NOTIFY_CHANGE_ATTRIBUTES|REG_NOTIFY_CHANGE_SECURITY|REG_NOTIFY_THREAD_AGNOSTIC;
        return RegNotifyChangeKeyValue(watch.key.value,TRUE,changes,watch.event.value,TRUE)==ERROR_SUCCESS;
    }
    static bool open(Watch& watch,const wchar_t* path)
    {
        if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,path,0,KEY_NOTIFY|KEY_QUERY_VALUE|KEY_WOW64_64KEY,&watch.key.value)!=ERROR_SUCCESS)return false;
        watch.event.value=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        return watch.event.value && arm(watch);
    }
    std::mutex mutex_;
    Watch policy_,profiles_;
    std::uint64_t generation_{};
};
std::optional<std::uint64_t> individualUserObservationGeneration()
{
    static IndividualUserObservationChanges changes;
    return changes.poll();
}
using Local = std::unique_ptr<void, decltype(&LocalFree)>;
struct Value { DWORD type{}; std::vector<std::uint8_t> bytes; bool absent{}; };
std::wstring wide(std::string_view value){return {value.begin(),value.end()};}
std::optional<Value> registryValue(HKEY key,const wchar_t* name)
{
    DWORD type{}, size{};
    const auto first=RegQueryValueExW(key,name,nullptr,&type,nullptr,&size);
    if(first==ERROR_FILE_NOT_FOUND)return Value{.absent=true};
    if(first!=ERROR_SUCCESS || !size || size>MaximumPolicyBytes)return std::nullopt;
    Value result{.type=type,.bytes=std::vector<std::uint8_t>(size)};
    DWORD secondType{}, secondSize=size;
    if(RegQueryValueExW(key,name,nullptr,&secondType,result.bytes.data(),&secondSize)!=ERROR_SUCCESS ||
        secondSize!=size || secondType!=type)return std::nullopt;
    return result;
}
std::optional<std::wstring> registryString(const Value& value)
{
    if(value.absent || value.type!=REG_SZ || value.bytes.size()<4U || value.bytes.size()%2U)return std::nullopt;
    std::wstring result(value.bytes.size()/2U,L'\0');
    std::memcpy(result.data(),value.bytes.data(),value.bytes.size());
    if(result.back()!=L'\0')return std::nullopt;
    result.pop_back();
    if(result.empty() || result.find(L'\0')!=std::wstring::npos)return std::nullopt;
    return result;
}
std::optional<std::string> ascii(const std::wstring& text)
{
    if(text.empty() || !std::ranges::all_of(text,[](wchar_t c){return c>0 && c<128;}))return std::nullopt;
    return std::string(text.begin(),text.end());
}
bool protectedKey(HKEY key)
{
    PSECURITY_DESCRIPTOR raw=nullptr;
    if(GetSecurityInfo(key,SE_REGISTRY_KEY,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,
        nullptr,nullptr,nullptr,nullptr,&raw)!=ERROR_SUCCESS || !raw)return false;
    Local descriptor(raw,LocalFree); PSID owner{}; PACL acl{}; BOOL present{},defaulted{};
    if(!GetSecurityDescriptorOwner(raw,&owner,&defaulted) || !owner ||
        (!IsWellKnownSid(owner,WinLocalSystemSid) && !IsWellKnownSid(owner,WinBuiltinAdministratorsSid)) ||
        !GetSecurityDescriptorDacl(raw,&present,&acl,&defaulted) || !present || !acl || !IsValidAcl(acl))return false;
    constexpr DWORD write=KEY_SET_VALUE|KEY_CREATE_SUB_KEY|DELETE|WRITE_DAC|WRITE_OWNER|GENERIC_WRITE|GENERIC_ALL;
    for(DWORD i=0;i<acl->AceCount;++i){void* ace{};if(!GetAce(acl,i,&ace) || !ace)return false;
        const auto* header=static_cast<const ACE_HEADER*>(ace);
        if(header->AceType==ACCESS_DENIED_ACE_TYPE)continue;
        if(header->AceType!=ACCESS_ALLOWED_ACE_TYPE || header->AceSize<sizeof(ACCESS_ALLOWED_ACE))return false;
        const auto* allowed=static_cast<const ACCESS_ALLOWED_ACE*>(ace);
        const auto sid=const_cast<DWORD*>(&allowed->SidStart);
        if(!IsValidSid(sid) || GetLengthSid(sid)>header->AceSize - offsetof(ACCESS_ALLOWED_ACE,SidStart))return false;
        if((allowed->Mask&write) && !IsWellKnownSid(sid,WinLocalSystemSid) && !IsWellKnownSid(sid,WinBuiltinAdministratorsSid))return false;
    }
    return true;
}
std::optional<WindowsClientUserPolicy> readPolicy(HKEY key,bool adminRepair)
{
    const auto multi=registryValue(key,L"AllowedClientSids");
    const auto document=registryValue(key,L"ClientUsersPolicyV1");
    if(!multi || !document)return std::nullopt;
    if(multi->absent){
        // A new document without its authoritative multi-value is an
        // interrupted transaction, never a legacy fallback.
        if(!document->absent)return std::nullopt;
        const auto legacy=registryValue(key,L"AllowedClientSid");
        if(!legacy)return std::nullopt;
        const auto text=registryString(*legacy);if(!text)return std::nullopt;
        const auto sid=ascii(*text);if(!sid || !isCanonicalWindowsUserSid(*sid))return std::nullopt;
        return WindowsClientUserPolicy{.allowedSids={*sid},.knownSids={*sid},.legacySid=*sid,.epoch=1U};
    }
    const auto text=registryString(*document);if(!text)return std::nullopt;
    const auto encoded=ascii(*text);if(!encoded)return std::nullopt;
    const auto policy=decodeWindowsClientUserPolicy(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(encoded->data()),encoded->size()));
    if(!policy)return std::nullopt;
    if(adminRepair)return policy; // elevated, locked explicit fixed command only
    if(multi->type!=REG_MULTI_SZ || multi->bytes.size()%2U)return std::nullopt;
    std::vector<char16_t> words(multi->bytes.size()/2U);
    std::memcpy(words.data(),multi->bytes.data(),multi->bytes.size());
    const auto sids=decodeWindowsUserSidMultiSz(words);
    if(!sids || *sids!=policy->allowedSids)return std::nullopt;
    return policy;
}
std::optional<std::filesystem::path> identityDirectory(HKEY key)
{
    const auto value=registryValue(key,L"IdentityDirectory");if(!value)return std::nullopt;
    const auto text=registryString(*value);if(!text)return std::nullopt;
    std::filesystem::path result(*text);
    if(!result.is_absolute() || result.has_root_name()==false || result.native().starts_with(L"\\\\") ||
        result.lexically_normal()!=result || result.native().size()>1024U)return std::nullopt;
    return result;
}
bool elevated()
{
    const auto sid=currentProcessUserSid();if(sid && *sid==L"S-1-5-18")return true;
    Handle token; if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token.value))return false;
    TOKEN_ELEVATION value{};DWORD size{};
    return GetTokenInformation(token.value,TokenElevation,&value,sizeof(value),&size) && value.TokenIsElevated &&
        windowsCurrentAccountIsAdministrator();
}
class SnapshotIo final:public IWindowsProtectionStateFileIo {
public:
    explicit SnapshotIo(std::filesystem::path root):io_(std::move(root)){}
    WindowsProtectionStateFileIoError lock()override{return WindowsProtectionStateFileIoError::None;}
    WindowsProtectionStateFileRead readProtected(WindowsProtectionStateFile f,std::size_t n)override{return io_.readOnlySnapshotProtected(f,n);}
    WindowsProtectionStateFileIoError writeAtomicProtected(WindowsProtectionStateFile,std::span<const std::uint8_t>)override{return WindowsProtectionStateFileIoError::LockFailure;}
private:WindowsProtectionStateFileIo io_;
};
class NativeAdmin final:public IWindowsClientUsersAdminBackend {
public:
    bool elevatedAdministrator()override{return elevated();}
    bool lock()override{
        if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,Registry,0,KEY_READ|KEY_WRITE|KEY_WOW64_64KEY,&key_.value)!=ERROR_SUCCESS ||
            !protectedKey(key_.value))return false;
        root_=identityDirectory(key_.value);if(!root_ || !windowsSystemPrivatePath(*root_,true))return false;
        PSECURITY_DESCRIPTOR raw{};
        if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)",SDDL_REVISION_1,&raw,nullptr))return false;
        Local security(raw,LocalFree);SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES),raw,FALSE};
        lock_.value=CreateFileW((*root_/L".client-users-admin.lock").c_str(),GENERIC_READ|GENERIC_WRITE|READ_CONTROL,0,
            &attributes,OPEN_ALWAYS,FILE_ATTRIBUTE_HIDDEN|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if(lock_.value==INVALID_HANDLE_VALUE)return false;
        BY_HANDLE_FILE_INFORMATION info{};
        if(!GetFileInformationByHandle(lock_.value,&info) || (info.dwFileAttributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY)))return false;
        PSECURITY_DESCRIPTOR held{};
        if(GetSecurityInfo(lock_.value,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,nullptr,nullptr,nullptr,nullptr,&held)!=ERROR_SUCCESS || !held)return false;
        Local descriptor(held,LocalFree);return validWindowsProtectionStateSecurityDescriptor(held);
    }
    std::optional<WindowsClientUserPolicy> policyForAdmin()override{return readPolicy(key_.value,true);}
    bool localUser(std::string_view sid)override{return retainWindowsIndividualUserProof(sid);}
    bool removalSafe(std::string_view sid)override{
        if(!root_)return false;
        SnapshotIo io(*root_);WindowsProtectionStateStore store(io);const auto state=store.load();
        if(!state.loaded())return false;
        if(state.record->owner.principalDigest!=windowsUserPrincipalDigest(sid))return true;
        auto native=std::make_shared<WindowsSystemWfpNativeApi>();WindowsWireGuardWfpLeakGuard guard(native);
        const auto observation=guard.observeProtectionPolicy();
        const bool clean=observation==WindowsWfpProtectionObservation::Absent || observation==WindowsWfpProtectionObservation::OwnedOpen;
        if(!windowsManagedAwgDebtClean(*root_))return false;
        for(const auto& directory:{*root_,*root_/L"xray-network",*root_/L"openvpn-network",*root_/L"openvpn-lan-network"}){
            WindowsWireGuardNetworkJournal journal(directory);
            if(!confirmEmptyWindowsWireGuardNetworkJournal(journal))return false;
        }
        return canWindowsUserIdleHandoff(*state.record,clean,true);
    }
    bool imageReadAccess(const std::vector<std::string>& sids)override{
        const auto image=currentProcessImagePath();if(!image)return false;
        Service manager{OpenSCManagerW(nullptr,nullptr,SC_MANAGER_CONNECT)};if(!manager.value)return false;
        Service service{OpenServiceW(manager.value,L"DevourVpnAgent",SERVICE_QUERY_CONFIG)};if(!service.value)return false;
        DWORD size{};QueryServiceConfigW(service.value,nullptr,0,&size);if(size<sizeof(QUERY_SERVICE_CONFIGW) || size>16384U)return false;
        std::vector<std::uint8_t> bytes(size);auto* config=reinterpret_cast<QUERY_SERVICE_CONFIGW*>(bytes.data());
        if(!QueryServiceConfigW(service.value,config,size,&size) || !config->lpBinaryPathName ||
            std::wstring(config->lpBinaryPathName)!=L"\""+image->native()+L"\"")return false;
        const auto attributes=GetFileAttributesW(image->c_str());
        if(attributes==INVALID_FILE_ATTRIBUTES || (attributes&(FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_DIRECTORY)))return false;
        std::wstring sddl=L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
        for(const auto& sid:sids){if(!isCanonicalWindowsUserSid(sid))return false;sddl+=L"(A;;FRFX;;;"+wide(sid)+L")";}
        PSECURITY_DESCRIPTOR raw{};if(!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(),SDDL_REVISION_1,&raw,nullptr))return false;
        Local descriptor(raw,LocalFree);PACL dacl{};BOOL present{},defaulted{};
        if(!GetSecurityDescriptorDacl(raw,&present,&dacl,&defaulted) || !present || !dacl)return false;
        auto path=image->native();return SetNamedSecurityInfoW(path.data(),SE_FILE_OBJECT,DACL_SECURITY_INFORMATION|PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr,nullptr,dacl,nullptr)==ERROR_SUCCESS;
    }
    bool writeAllowedSids(const std::vector<std::string>& sids)override{
        const auto data=encodeWindowsUserSidMultiSz(sids);if(data.empty())return false;
        return RegSetValueExW(key_.value,L"AllowedClientSids",0,REG_MULTI_SZ,reinterpret_cast<const BYTE*>(data.data()),
            static_cast<DWORD>(data.size()*sizeof(char16_t)))==ERROR_SUCCESS && RegFlushKey(key_.value)==ERROR_SUCCESS;
    }
    bool commitPolicy(const WindowsClientUserPolicy& policy)override{
        const auto bytes=encodeWindowsClientUserPolicy(policy);if(bytes.empty())return false;
        const auto text=wide(std::string_view(reinterpret_cast<const char*>(bytes.data()),bytes.size()));
        return RegSetValueExW(key_.value,L"ClientUsersPolicyV1",0,REG_SZ,reinterpret_cast<const BYTE*>(text.c_str()),
            static_cast<DWORD>((text.size()+1U)*sizeof(wchar_t)))==ERROR_SUCCESS && RegFlushKey(key_.value)==ERROR_SUCCESS;
    }
    bool policyMatches(const WindowsClientUserPolicy& expected)override{
        const auto actual=readPolicy(key_.value,false);
        return actual && encodeWindowsClientUserPolicy(*actual)==encodeWindowsClientUserPolicy(expected);
    }
    bool commitLegacySid(std::string_view sid)override{
        const auto text=wide(sid);
        if(RegSetValueExW(key_.value,L"AllowedClientSid",0,REG_SZ,reinterpret_cast<const BYTE*>(text.c_str()),
            static_cast<DWORD>((text.size()+1U)*sizeof(wchar_t)))!=ERROR_SUCCESS || RegFlushKey(key_.value)!=ERROR_SUCCESS)return false;
        const auto value=registryValue(key_.value,L"AllowedClientSid");
        const auto actual=value?registryString(*value):std::nullopt;return actual && *actual==text;
    }
private:Key key_;Handle lock_;std::optional<std::filesystem::path> root_;
};
} // namespace

WindowsIndividualUserObservationCache::WindowsIndividualUserObservationCache(
    GenerationReader generationReader,Observer observer,Now now)
    :generationReader_(std::move(generationReader)),observer_(std::move(observer)),now_(std::move(now)){}

bool WindowsIndividualUserObservationCache::evaluate(std::uint64_t policyEpoch,std::string_view sid)noexcept
{
    try{
        if(!policyEpoch || !isCanonicalWindowsUserSid(sid))return false;
        std::lock_guard lock(mutex_);
        if(!generationReader_ || !observer_ || !now_)return false;
        const auto started=now_();
        const auto generation=generationReader_();
        if(!generation){entries_.clear();generation_.reset();return observer_(sid);}
        if(generation_!=generation){entries_.clear();generation_=generation;}
        const auto key=std::make_pair(policyEpoch,std::string(sid));
        const auto found=entries_.find(key);
        if(found!=entries_.end()){
            if(started>=found->second.observed && started-found->second.observed<std::chrono::seconds(30))
                return found->second.admitted;
            entries_.erase(found);
        }
        const bool admitted=observer_(sid);
        // A notification during a slow observation invalidates that result too.
        // The next request can obtain a fresh proof after the watch is rearmed.
        const auto after=generationReader_();
        if(after!=generation || now_()<started){entries_.clear();generation_=after;return false;}
        if(entries_.size()>=256U)entries_.clear();
        entries_.emplace(key,Entry{started,admitted});
        return admitted;
    }catch(...){return false;}
}

bool windowsSidIsIndividualUserForPolicy(std::uint64_t policyEpoch,std::string_view sid)noexcept
{
    try{
        static WindowsIndividualUserObservationCache cache(individualUserObservationGeneration,windowsSidIsIndividualUser);
        return cache.evaluate(policyEpoch,sid);
    }catch(...){return false;}
}

std::optional<std::uint64_t> windowsIndividualUserObservationGeneration()noexcept
{
    try{return individualUserObservationGeneration();}catch(...){return std::nullopt;}
}

WindowsUserAdminError selectWindowsLegacyUser(IWindowsClientUsersAdminBackend& backend,std::string_view sid,
    const std::function<bool()>& exportSelectedScope)noexcept
{
    try{
        if(!backend.elevatedAdministrator())return WindowsUserAdminError::Unauthorized;
        if(!isCanonicalWindowsUserSid(sid))return WindowsUserAdminError::InvalidSid;
        if(!backend.lock())return WindowsUserAdminError::NativeFailure;
        const auto previous=backend.policyForAdmin();
        if(!previous || !validWindowsClientUserPolicy(*previous))return WindowsUserAdminError::InvalidPolicy;
        if(std::ranges::find(previous->allowedSids,sid)==previous->allowedSids.end() || !backend.localUser(sid))return WindowsUserAdminError::NotLocalUser;
        for(const auto& known:previous->knownSids)
            if(!backend.removalSafe(known))return WindowsUserAdminError::MachineBusy;
        if(previous->epoch==std::numeric_limits<std::uint64_t>::max())return WindowsUserAdminError::Limit;
        auto next=*previous;next.allowedSids={std::string(sid)};next.legacySid=std::string(sid);++next.epoch;
        // Private old-format replicas are exported only after all machine
        // debts are clean. All other scoped recipients/floors are retained.
        if(!exportSelectedScope || !exportSelectedScope())return WindowsUserAdminError::NativeFailure;
        if(!backend.imageReadAccess(next.allowedSids) || !backend.writeAllowedSids(next.allowedSids) ||
            !backend.commitPolicy(next) || !backend.commitLegacySid(sid))return WindowsUserAdminError::NativeFailure;
        return backend.policyMatches(next)?WindowsUserAdminError::None:WindowsUserAdminError::CommitMismatch;
    }catch(...){return WindowsUserAdminError::NativeFailure;}
}

WindowsUserAdminError applyWindowsAllowedUserChange(IWindowsClientUsersAdminBackend& backend,std::string_view sid,bool allow)noexcept
{
    try{
        if(!backend.elevatedAdministrator())return WindowsUserAdminError::Unauthorized;
        if(!isCanonicalWindowsUserSid(sid))return WindowsUserAdminError::InvalidSid;
        if(!backend.lock())return WindowsUserAdminError::NativeFailure;
        const auto previous=backend.policyForAdmin();if(!previous || !validWindowsClientUserPolicy(*previous))return WindowsUserAdminError::InvalidPolicy;
        auto next=*previous;const auto found=std::ranges::find(next.allowedSids,sid);
        if(allow && !backend.localUser(sid))return WindowsUserAdminError::NotLocalUser;
        if(!allow && found!=next.allowedSids.end() && !backend.removalSafe(sid))return WindowsUserAdminError::MachineBusy;
        if((allow && found!=next.allowedSids.end()) || (!allow && found==next.allowedSids.end())){
            if(backend.policyMatches(next))return WindowsUserAdminError::None;
        }
        if(allow && found==next.allowedSids.end())next.allowedSids.emplace_back(sid);
        if(!allow && found!=next.allowedSids.end())next.allowedSids.erase(found);
        if(std::ranges::find(next.knownSids,sid)==next.knownSids.end())next.knownSids.emplace_back(sid);
        std::ranges::sort(next.allowedSids);std::ranges::sort(next.knownSids);
        if(next.epoch==std::numeric_limits<std::uint64_t>::max())return WindowsUserAdminError::Limit;
        ++next.epoch;if(!validWindowsClientUserPolicy(next))return WindowsUserAdminError::Limit;
        // No authority is granted until both values match. On interruption,
        // ordinary readers fail closed; only explicit elevated retry repairs.
        if(!backend.imageReadAccess(next.allowedSids) || !backend.writeAllowedSids(next.allowedSids) || !backend.commitPolicy(next))return WindowsUserAdminError::NativeFailure;
        return backend.policyMatches(next)?WindowsUserAdminError::None:WindowsUserAdminError::CommitMismatch;
    }catch(...){return WindowsUserAdminError::NativeFailure;}
}

bool windowsSidIsLocalUser(std::string_view sid)noexcept
{
    // Historical internal symbol retained; the contract now includes domain/Entra.
    return windowsSidIsIndividualUser(sid);
}
std::optional<WindowsClientUserPolicy> readWindowsClientUsersPolicy(WindowsActiveUserProjection* evaluatedProjection)noexcept
{
    try{
        if(evaluatedProjection)*evaluatedProjection={};
        (void)individualUserObservationGeneration();
        Key key;if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,Registry,0,KEY_READ|KEY_WOW64_64KEY,&key.value)!=ERROR_SUCCESS || !protectedKey(key.value))return std::nullopt;
        const auto policy=readPolicy(key.value,false);if(!policy || !validWindowsClientUserPolicy(*policy))return std::nullopt;
        auto projection=projectWindowsActiveUsers(*policy,[&](std::string_view sid){return windowsSidIsIndividualUserForPolicy(policy->epoch,sid);});
        // A machine-local audit uses scope digests, never user names or tokens.
        // Deduplicate within the process; recovery does not rely on this log.
        static std::mutex auditMutex;static std::string lastAudit;
        std::lock_guard auditLock(auditMutex);
        std::string audit=std::to_string(policy->epoch);
        for(const auto& digest:projection.excludedScopeDigests)audit+=':'+digest;
        if(audit!=lastAudit){
            if(!projection.excludedScopeDigests.empty()){
                const HANDLE log=RegisterEventSourceW(nullptr,L"DevourVpnAgent");
                if(log){for(const auto& digest:projection.excludedScopeDigests){
                    const std::string text="Allowed account excluded: scope="+digest+" epoch="+std::to_string(policy->epoch);
                    const std::wstring wide(text.begin(),text.end());const wchar_t* lines[]{wide.c_str()};
                    ReportEventW(log,EVENTLOG_WARNING_TYPE,0,1,nullptr,1,0,lines,nullptr);
                }DeregisterEventSource(log);}
            }
            lastAudit=std::move(audit);
        }
        if(evaluatedProjection)*evaluatedProjection=std::move(projection);
        return policy;
    }catch(...){return std::nullopt;}
}
std::optional<WindowsClientUserPolicy> readWindowsClientUsersPolicyReadOnly()noexcept
{
    try{Key key;if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,Registry,0,KEY_READ|KEY_WOW64_64KEY,&key.value)!=ERROR_SUCCESS||!protectedKey(key.value))return {};
        const auto policy=readPolicy(key.value,false);return policy&&validWindowsClientUserPolicy(*policy)?policy:std::nullopt;
    }catch(...){return {};}
}
bool windowsClientUserActorCurrent(const AuthenticatedDiagnosticActor& actor)noexcept
{
    WindowsActiveUserProjection projection;
    const auto policy=readWindowsClientUsersPolicy(&projection);if(!policy)return false;
    for(const auto& sid:projection.activeSids)if(windowsUserActorAdmitted(*policy,sid,actor,true))return true;
    return false;
}
bool windowsCurrentAccountIsAdministrator()noexcept
{
    Handle token;if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY|TOKEN_DUPLICATE,&token.value))return false;
    TOKEN_ELEVATION_TYPE elevation{};DWORD size{};Handle linked;
    if(GetTokenInformation(token.value,TokenElevationType,&elevation,sizeof(elevation),&size) && elevation==TokenElevationTypeLimited){
        TOKEN_LINKED_TOKEN value{};if(!GetTokenInformation(token.value,TokenLinkedToken,&value,sizeof(value),&size))return false;linked.value=value.LinkedToken;
    }
    Handle impersonation;if(!DuplicateToken(linked.value!=INVALID_HANDLE_VALUE?linked.value:token.value,SecurityIdentification,&impersonation.value))return false;
    std::array<std::uint8_t,SECURITY_MAX_SID_SIZE> bytes{};DWORD length=static_cast<DWORD>(bytes.size());BOOL member{};
    return CreateWellKnownSid(WinBuiltinAdministratorsSid,nullptr,bytes.data(),&length) && CheckTokenMembership(impersonation.value,bytes.data(),&member) && member;
}
std::optional<std::vector<WindowsLocalUserAccount>> windowsLocalUserAccounts()noexcept
{
    try{
        if(!windowsCurrentAccountIsAdministrator())return std::nullopt;
        const auto policy=readWindowsClientUsersPolicy();if(!policy)return std::nullopt;
        std::vector<WindowsLocalUserAccount> result;DWORD resume{},read{},total{};
        do{
            LPBYTE raw{};const auto status=NetUserEnum(nullptr,0U,FILTER_NORMAL_ACCOUNT,&raw,32768U,&read,&total,&resume);
            if(status!=NERR_Success && status!=ERROR_MORE_DATA){if(raw)NetApiBufferFree(raw);return std::nullopt;}
            if(read>1024U || total>1024U){if(raw)NetApiBufferFree(raw);return std::nullopt;}
            const auto* users=reinterpret_cast<const USER_INFO_0*>(raw);
            for(DWORD i=0;i<read;++i){if(!users[i].usri0_name)continue;LPBYTE info{};
                if(NetUserGetInfo(nullptr,users[i].usri0_name,23U,&info)!=NERR_Success || !info)continue;
                const auto* user=reinterpret_cast<const USER_INFO_23*>(info);LPWSTR sid{};
                if(!(user->usri23_flags&UF_ACCOUNTDISABLE) && user->usri23_user_sid && ConvertSidToStringSidW(user->usri23_user_sid,&sid)){
                    Local text(sid,LocalFree);const auto canonical=ascii(sid);
                    if(canonical && isCanonicalWindowsUserSid(*canonical))result.push_back({sid,users[i].usri0_name,std::ranges::find(policy->allowedSids,*canonical)!=policy->allowedSids.end()});
                }
                NetApiBufferFree(info);
            }
            if(raw)NetApiBufferFree(raw);if(status==NERR_Success)break;
            if(result.size()>1024U)return std::nullopt;
        }while(true);
        // Include retained/current proved domain and Entra profiles without a
        // directory lookup. Display SID when a local friendly name is unavailable.
        Key profiles;if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList",0,KEY_READ|KEY_WOW64_64KEY,&profiles.value)==ERROR_SUCCESS){
            for(DWORD i=0;i<1024U;++i){std::array<wchar_t,192> name{};DWORD n=static_cast<DWORD>(name.size());const auto status=RegEnumKeyExW(profiles.value,i,name.data(),&n,nullptr,nullptr,nullptr,nullptr);if(status==ERROR_NO_MORE_ITEMS)break;if(status!=ERROR_SUCCESS)continue;const auto sid=ascii(name.data());if(!sid||!windowsSidIsIndividualUser(*sid))continue;
                if(std::ranges::find(result,*sid,[](const WindowsLocalUserAccount& row){return ascii(row.sid.c_str()).value_or("");})==result.end())result.push_back({name.data(),name.data(),std::ranges::find(policy->allowedSids,*sid)!=policy->allowedSids.end()});
            }
        }
        return result;
    }catch(...){return std::nullopt;}
}
int changeWindowsAllowedUser(std::string_view sid,bool allow)noexcept
{ NativeAdmin backend;return static_cast<int>(applyWindowsAllowedUserChange(backend,sid,allow)); }
bool normalizeWindowsLegacyUser(std::string_view sid)noexcept
{
    NativeAdmin backend;
    Key key;if(RegOpenKeyExW(HKEY_LOCAL_MACHINE,Registry,0,KEY_READ|KEY_WOW64_64KEY,&key.value)!=ERROR_SUCCESS || !protectedKey(key.value))return false;
    const auto root=identityDirectory(key.value);if(!root)return false;
    return selectWindowsLegacyUser(backend,sid,[&]{return WindowsClientUserScopeRouter::exportLegacyScope(*root,sid);})==WindowsUserAdminError::None;
}

bool windowsSystemPrivatePath(const std::filesystem::path& path,bool directory)noexcept
{
    try{
        const auto ancestors=holdWindowsProtectedPath(path,directory);if(!ancestors)return false;
        Handle handle;handle.value=CreateFileW(path.c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,
            nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|(directory?FILE_FLAG_BACKUP_SEMANTICS:0U),nullptr);
        if(handle.value==INVALID_HANDLE_VALUE)return false;BY_HANDLE_FILE_INFORMATION info{};
        if(!GetFileInformationByHandle(handle.value,&info) || (info.dwFileAttributes&FILE_ATTRIBUTE_REPARSE_POINT) ||
            (((info.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=0U)!=directory))return false;
        PSECURITY_DESCRIPTOR raw{};if(GetSecurityInfo(handle.value,SE_FILE_OBJECT,OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,nullptr,nullptr,nullptr,nullptr,&raw)!=ERROR_SUCCESS || !raw)return false;
        Local descriptor(raw,LocalFree);return validWindowsProtectionStateSecurityDescriptor(raw);
    }catch(...){return false;}
}
bool ensureWindowsSystemPrivateDirectory(const std::filesystem::path& path)noexcept
{ return ensureWindowsPrivateStateDirectory(path); }
bool refreshWindowsClientIdentityQueryAccess(const std::vector<std::string>& previous,const std::vector<std::string>& next)noexcept
{
    try{
        if(currentProcessUserSid()!=std::optional<std::wstring>{L"S-1-5-18"})return false;
        for(const auto& sid:previous)if(std::ranges::find(next,sid)==next.end() && !revokeProcessIdentityQuery(wide(sid)))return false;
        for(const auto& sid:next)if(!grantProcessIdentityQuery(wide(sid)))return false;
        return true;
    }catch(...){return false;}
}
} // namespace devour::agent
#endif
