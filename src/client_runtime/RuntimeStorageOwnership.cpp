#include "client_runtime/RuntimeStorageOwnership.h"
#include "profile/StorageSupport.h"
#include <algorithm>
#include <utility>
#ifdef _WIN32
#include "agent/windows/WindowsPrivateReceipt.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#include <array>
#include <optional>
#endif

namespace devour::client_runtime {
namespace {
RuntimeStorageError profileError(RuntimeProfileState state)
{
    switch(state) {
    case RuntimeProfileState::LoadedUnlocked:return RuntimeStorageError::None;
    case RuntimeProfileState::Locked:return RuntimeStorageError::ProfileLocked;
    case RuntimeProfileState::Unloaded:return RuntimeStorageError::ProfileUnloaded;
    case RuntimeProfileState::Unavailable:return RuntimeStorageError::ProfileUnavailable;
    }
    return RuntimeStorageError::ProfileUnavailable;
}
bool validRoot(const std::filesystem::path& root)
{
    if(root.empty() || !root.is_absolute() || root.lexically_normal()!=root) return false;
    auto drive=root.root_name().wstring();
    return drive!=L"W:" && drive!=L"w:" && root!=root.root_path();
}
#ifdef _WIN32
RuntimeProfileState currentProfile(const std::string& sid)
{
    // DPAPI must not run under a frontend-supplied impersonation identity.
    HANDLE impersonation{};
    if(OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,TRUE,&impersonation)) {
        CloseHandle(impersonation);return RuntimeProfileState::Unavailable;
    }
    if(GetLastError()!=ERROR_NO_TOKEN)return RuntimeProfileState::Unavailable;
    HKEY hive{};
    const auto status=RegOpenKeyExA(HKEY_USERS,sid.c_str(),0,KEY_QUERY_VALUE,&hive);
    if(status==ERROR_SUCCESS) { RegCloseKey(hive);return RuntimeProfileState::LoadedUnlocked; }
    if(status==ERROR_FILE_NOT_FOUND || status==ERROR_PATH_NOT_FOUND)return RuntimeProfileState::Unloaded;
    if(status==ERROR_ACCESS_DENIED || status==ERROR_SHARING_VIOLATION)return RuntimeProfileState::Locked;
    return RuntimeProfileState::Unavailable;
}
std::optional<RuntimeStorageIdentity> currentIdentity(const std::filesystem::path& root)
{
    HANDLE token{};
    if(!OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&token))return {};
    struct Close { HANDLE value;~Close(){CloseHandle(value);} } close{token};
    alignas(TOKEN_USER) std::array<std::byte,sizeof(TOKEN_USER)+SECURITY_MAX_SID_SIZE> bytes{};
    DWORD returned{},userBytes{};TOKEN_STATISTICS statistics{};DWORD session{};TOKEN_ELEVATION elevation{};
    if(!GetTokenInformation(token,TokenUser,bytes.data(),static_cast<DWORD>(bytes.size()),&userBytes) ||
        userBytes<sizeof(TOKEN_USER) || userBytes>bytes.size() ||
        !GetTokenInformation(token,TokenStatistics,&statistics,sizeof(statistics),&returned) ||
        !GetTokenInformation(token,TokenSessionId,&session,sizeof(session),&returned) ||
        !GetTokenInformation(token,TokenElevation,&elevation,sizeof(elevation),&returned) ||
        statistics.TokenType!=TokenPrimary || !session || elevation.TokenIsElevated)return {};
    const auto* user=reinterpret_cast<const TOKEN_USER*>(bytes.data());
    const auto begin=reinterpret_cast<std::uintptr_t>(bytes.data());
    const auto address=reinterpret_cast<std::uintptr_t>(user->User.Sid);
    if(address<begin || address>begin+userBytes || begin+userBytes-address<8U)return {};
    const auto* sid=static_cast<const SID*>(user->User.Sid);
    if(sid->SubAuthorityCount>SID_MAX_SUB_AUTHORITIES ||
        begin+userBytes-address<GetSidLengthRequired(sid->SubAuthorityCount) || !IsValidSid(user->User.Sid))return {};
    LPSTR text{};
    if(!ConvertSidToStringSidA(user->User.Sid,&text))return {};
    const std::string canonical=text;LocalFree(text);
    if(canonical=="S-1-5-18" || canonical=="S-1-5-19" || canonical=="S-1-5-20")return {};
    const auto admitted=agent::admitWindowsStateStoragePath(root);
    if(admitted.route!=agent::WindowsStateStorageRoute::CurrentUser || !admitted.held)return {};
    const auto logon=(static_cast<std::uint64_t>(static_cast<std::uint32_t>(statistics.AuthenticationId.HighPart))<<32U)|
        statistics.AuthenticationId.LowPart;
    return RuntimeStorageIdentity{canonical,canonical,logon,session,true,currentProfile(canonical),
        RuntimeStorageEvidence::ContractOnly,root,admitted.held};
}
#endif
}
RuntimeStorageOwnership::RuntimeStorageOwnership(RuntimeMutationTicket ticket,
    RuntimeStorageIdentity identity, ProfileProbe probe)
    : ticket_(std::move(ticket)), identity_(std::move(identity)), profileProbe_(std::move(probe)) {}
RuntimeStorageOwnershipResult RuntimeStorageOwnership::create(
    RuntimeMutationTicket ticket, RuntimeStorageIdentity identity, ProfileProbe probe)
{
    if(!identity.runtimeOwner)return {RuntimeStorageError::OwnerRequired,{}};
    if(runtimeOwnerNamespace(identity.sid).empty() || identity.sid!=identity.processSid ||
        !identity.logonId || !identity.sessionId)return {RuntimeStorageError::IdentityMismatch,{}};
    if(!validRoot(identity.rootDirectory) || !identity.held)return {RuntimeStorageError::InvalidRoot,{}};
    const auto error=profileError(identity.profile);
    if(error!=RuntimeStorageError::None)return {error,{}};
    // Supplied fixtures can never promote themselves to native evidence.
    identity.evidence=RuntimeStorageEvidence::ContractOnly;
    RuntimeStorageOwnershipResult result;
    if(!ticket.run([&] {
        const auto current=probe?profileError(probe()):RuntimeStorageError::None;
        if(current!=RuntimeStorageError::None) {result.error=current;return;}
        result.ownership=std::shared_ptr<RuntimeStorageOwnership>(new RuntimeStorageOwnership(ticket,std::move(identity),std::move(probe)));
        result.ownership->lastError_=RuntimeStorageError::None;
        result.error=RuntimeStorageError::None;
    }))return {RuntimeStorageError::OwnerLost,{}};
    return result;
}
#ifdef _WIN32
RuntimeStorageOwnershipResult RuntimeStorageOwnership::createForCurrentWindowsUser(
    RuntimeMutationTicket ticket,const std::filesystem::path& root)
{
    RuntimeStorageOwnershipResult result;
    // Native root/token/profile discovery also belongs behind A3 admission.
    if(!ticket.run([&] {
        const auto identity=currentIdentity(root);
        if(!identity) {result.error=RuntimeStorageError::ProfileUnavailable;return;}
        result=create(ticket,*identity,[expected=*identity] {
            const auto current=currentIdentity(expected.rootDirectory);
            if(!current || current->sid!=expected.sid || current->logonId!=expected.logonId ||
                current->sessionId!=expected.sessionId)return RuntimeProfileState::Unavailable;
            return current->profile;
        });
        if(result.ownership)result.ownership->identity_.evidence=RuntimeStorageEvidence::NativeCurrentUser;
    }))return {RuntimeStorageError::OwnerLost,{}};
    return result;
}
#endif
bool RuntimeStorageOwnership::runMutation(RuntimeStorageFamily family,const std::function<void()>& mutation)
{
    if(!mutation)return false;
    bool executed=false;
    const bool admitted=ticket_.run([&] {
        const std::lock_guard lock(mutex_);
        lastError_=profileError(profileProbe_?profileProbe_():identity_.profile);
        if(lastError_!=RuntimeStorageError::None)return;
        if(frozen_ && family!=RuntimeStorageFamily::RuntimeState) {
            lastError_=RuntimeStorageError::MaintenanceFrozen;return;
        }
        const profile::storage::NonblockingStorageLockScope nonblockingLocks;
        mutation();executed=true;
    });
    if(!admitted) { const std::lock_guard lock(mutex_);lastError_=RuntimeStorageError::OwnerLost; }
    return admitted && executed;
}
RuntimeStorageAdmission RuntimeStorageOwnership::admission(RuntimeStorageFamily family)
{ return [self=shared_from_this(),family](const auto& mutation) { return self->runMutation(family,mutation); }; }
void RuntimeStorageOwnership::freezeForMaintenance() { const std::lock_guard lock(mutex_); frozen_=true; }
bool RuntimeStorageOwnership::frozen() const { const std::lock_guard lock(mutex_); return frozen_; }
RuntimeStorageError RuntimeStorageOwnership::lastError() const { const std::lock_guard lock(mutex_); return lastError_; }
void RuntimeStorageOwnership::protectionUnavailable() { const std::lock_guard lock(mutex_); lastError_=RuntimeStorageError::ProfileUnavailable; }
const char* runtimeStorageErrorCode(RuntimeStorageError error) noexcept
{
    switch(error) {
    case RuntimeStorageError::None:return "none";
    case RuntimeStorageError::OwnerRequired:return "storage_owner_required";
    case RuntimeStorageError::OwnerLost:return "storage_owner_lost";
    case RuntimeStorageError::InvalidRoot:return "storage_root_refused";
    case RuntimeStorageError::IdentityMismatch:return "dpapi_identity_mismatch";
    case RuntimeStorageError::ProfileLocked:return "dpapi_profile_locked";
    case RuntimeStorageError::ProfileUnloaded:return "dpapi_profile_unloaded";
    case RuntimeStorageError::ProfileUnavailable:return "dpapi_profile_unavailable";
    case RuntimeStorageError::MaintenanceFrozen:return "storage_maintenance_frozen";
    case RuntimeStorageError::AccountUnavailable:return "account_index_unavailable";
    }
    return "storage_owner_required";
}
}
