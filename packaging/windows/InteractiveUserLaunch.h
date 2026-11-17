#pragma once

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <tlhelp32.h>
#include <userenv.h>
#include <wtsapi32.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>
#include "WindowsInstallerAcl.h"

namespace devour::setup {

struct InteractiveUserLaunchResult {
    bool launched{false};
    DWORD win32{ERROR_GEN_FAILURE};
    DWORD sessionId{0U};
    DWORD processId{0U};
    std::wstring diagnostic;
};

struct InteractiveLaunchTokenFacts {
    std::wstring sid;
    DWORD sessionId{0U};
    DWORD integrityRid{MAXDWORD};
    bool restricted{true};
    bool appContainer{true};
    bool primary{false};
    bool elevated{true};
};

[[nodiscard]] inline bool interactiveLaunchTokenAllowed(
    const InteractiveLaunchTokenFacts& facts, const std::wstring& wantedSid,
    const DWORD wantedSession) noexcept
{
    return !wantedSid.empty() && facts.sid == wantedSid && wantedSession != 0U &&
        facts.sessionId == wantedSession &&
        facts.integrityRid == SECURITY_MANDATORY_MEDIUM_RID &&
        !facts.restricted && !facts.appContainer && facts.primary && !facts.elevated;
}

namespace interactive_launch_detail {

struct Failure { DWORD error; std::wstring diagnostic; };
inline void require(bool value, DWORD error) { if (!value) throw Failure{error}; }
inline void require(bool value, DWORD error, const wchar_t* diagnostic) {
    if (!value) throw Failure{error, diagnostic};
}
inline void native(bool value) { if (!value) throw Failure{GetLastError()}; }
struct Handle {
    HANDLE value{nullptr};
    Handle() = default;
    explicit Handle(HANDLE handle) noexcept : value(handle) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
struct Local {
    void* value{nullptr};
    ~Local() { if (value) LocalFree(value); }
};
struct Paths {
    std::vector<HANDLE> held;
    ~Paths() { for (const auto handle : held) CloseHandle(handle); }
};
inline bool trustedSid(PSID sid)
{
    for (const auto* text : {L"S-1-5-18", L"S-1-5-32-544",
            L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}) {
        Local expected;
        native(ConvertStringSidToSidW(text, &expected.value) != FALSE);
        if (EqualSid(sid, expected.value)) return true;
    }
    return false;
}
inline void protectedObject(HANDLE object, SE_OBJECT_TYPE type, bool volumeRoot = false, bool ancestor = false,
    const std::wstring& path = {})
{
    Local descriptor;
    PSID owner = nullptr;
    PACL dacl = nullptr;
    const auto error = GetSecurityInfo(object, type,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, nullptr, &dacl, nullptr,
        reinterpret_cast<PSECURITY_DESCRIPTOR*>(&descriptor.value));
    require(error == ERROR_SUCCESS, error);
    namespace acl = devour::installer::acl;
    const auto result = acl::inspectDescriptor(owner, dacl,
        volumeRoot ? acl::Scope::VolumeRoot : ancestor ? acl::Scope::Ancestor : acl::Scope::Own,
        type == SE_REGISTRY_KEY);
    if (!result.allowed) throw Failure{ERROR_ACCESS_DENIED, acl::diagnostic(path, result)};
}
inline void retainPath(Paths& held, const std::filesystem::path& path, bool root = false, bool ancestor = false)
{
    const HANDLE file = CreateFileW(path.c_str(), GENERIC_READ | READ_CONTROL,
        FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    native(file != INVALID_HANDLE_VALUE);
    held.held.push_back(file);
    FILE_ATTRIBUTE_TAG_INFO info{};
    native(GetFileInformationByHandleEx(file, FileAttributeTagInfo, &info, sizeof(info)) != FALSE);
    require(!(info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT), ERROR_REPARSE_TAG_INVALID);
    protectedObject(file, SE_FILE_OBJECT, root, ancestor, path.wstring());
}
inline std::wstring tokenSid(HANDLE token)
{
    DWORD size = 0U;
    GetTokenInformation(token, TokenUser, nullptr, 0U, &size);
    require(size != 0U && size <= 65536U, ERROR_INVALID_DATA);
    std::vector<unsigned char> data(size);
    native(GetTokenInformation(token, TokenUser, data.data(), size, &size) != FALSE);
    Local text;
    native(ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(data.data())->User.Sid,
        reinterpret_cast<LPWSTR*>(&text.value)) != FALSE);
    return static_cast<wchar_t*>(text.value);
}
inline DWORD tokenSession(HANDLE token)
{
    DWORD session = 0U, bytes = 0U;
    native(GetTokenInformation(token, TokenSessionId, &session, sizeof(session), &bytes) != FALSE);
    return session;
}
inline InteractiveLaunchTokenFacts tokenFacts(HANDLE token)
{
    InteractiveLaunchTokenFacts facts;
    facts.sid = tokenSid(token);
    facts.sessionId = tokenSession(token);
    DWORD bytes = 0U;
    std::array<unsigned char, SECURITY_MAX_SID_SIZE + sizeof(TOKEN_MANDATORY_LABEL)> integrity{};
    native(GetTokenInformation(token, TokenIntegrityLevel, integrity.data(),
        static_cast<DWORD>(integrity.size()), &bytes) != FALSE);
    const auto* label = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(integrity.data());
    require(IsValidSid(label->Label.Sid) && *GetSidSubAuthorityCount(label->Label.Sid), ERROR_INVALID_SID);
    facts.integrityRid = *GetSidSubAuthority(label->Label.Sid, *GetSidSubAuthorityCount(label->Label.Sid) - 1U);
    facts.restricted = IsTokenRestricted(token) != FALSE;
    DWORD appContainer = 0U;
    native(GetTokenInformation(token, TokenIsAppContainer, &appContainer, sizeof(appContainer), &bytes) != FALSE);
    facts.appContainer = appContainer != 0U;
    TOKEN_TYPE type{};
    native(GetTokenInformation(token, TokenType, &type, sizeof(type), &bytes) != FALSE);
    facts.primary = type == TokenPrimary;
    TOKEN_ELEVATION elevation{};
    native(GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &bytes) != FALSE);
    facts.elevated = elevation.TokenIsElevated != 0U;
    return facts;
}
inline bool desktopParentForSession(const std::wstring& sid, DWORD wantedSession,
    Handle& parent, Handle& token)
{
    require(wantedSession != 0U, ERROR_INVALID_PARAMETER);
    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0U));
    native(snapshot.value != INVALID_HANDLE_VALUE);
    PROCESSENTRY32W entry{sizeof(entry)};
    native(Process32FirstW(snapshot.value, &entry) != FALSE);
    wchar_t windowsDirectory[MAX_PATH]{};
    native(GetWindowsDirectoryW(windowsDirectory, MAX_PATH) != 0U);
    const auto expectedExplorer = std::filesystem::path(windowsDirectory) / L"explorer.exe";
    DWORD seen = 0U;
    do {
        require(++seen <= 65536U, ERROR_INVALID_DATA);
        if (_wcsicmp(entry.szExeFile, L"explorer.exe") != 0) continue;
        DWORD processSession = 0U;
        if (!ProcessIdToSessionId(entry.th32ProcessID, &processSession) || processSession != wantedSession) continue;
        Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_CREATE_PROCESS | SYNCHRONIZE,
            FALSE, entry.th32ProcessID));
        if (!process.value) continue;
        std::array<wchar_t, 32768U> image{};
        DWORD imageBytes = static_cast<DWORD>(image.size());
        if (!QueryFullProcessImageNameW(process.value, 0U, image.data(), &imageBytes) ||
            _wcsicmp(image.data(), expectedExplorer.c_str()) != 0) continue;
        Handle candidate;
        if (!OpenProcessToken(process.value, TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_IMPERSONATE | READ_CONTROL, &candidate.value)) continue;
        const auto facts = tokenFacts(candidate.value);
        if (!interactiveLaunchTokenAllowed(facts, sid, wantedSession)) continue;
        require(WaitForSingleObject(process.value, 0U) == WAIT_TIMEOUT, ERROR_PROCESS_ABORTED);
        // Pin the actual medium, non-elevated primary desktop token. If only
        // elevated Explorer exists, optional launch fails; never lower an
        // elevated token's label or substitute the installer/SYSTEM token.
        parent.value = process.value;
        process.value = nullptr;
        token.value = candidate.value;
        candidate.value = nullptr;
        return true;
    } while (Process32NextW(snapshot.value, &entry));
    return false;
}
inline void desktopParent(const std::wstring& sid, DWORD callerSession,
    Handle& parent, Handle& token, DWORD& session)
{
    if (callerSession != 0U) {
        require(desktopParentForSession(sid, callerSession, parent, token), ERROR_NO_TOKEN,
            L"MediumInteractiveDesktopTokenUnavailable");
        session = callerSession;
        return;
    }
    PWTS_SESSION_INFOW rows = nullptr;
    DWORD count = 0U;
    native(WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0U, 1U, &rows, &count) != FALSE);
    struct Free { PWTS_SESSION_INFOW rows; ~Free() { WTSFreeMemory(rows); } } free{rows};
    require(count <= 256U, ERROR_INVALID_DATA);
    for (DWORD i = 0U; i < count; ++i) {
        if (rows[i].State != WTSActive || !rows[i].SessionId) continue;
        Handle candidateParent, candidateToken;
        if (!desktopParentForSession(sid, rows[i].SessionId, candidateParent, candidateToken)) continue;
        require(parent.value == nullptr, ERROR_DUP_NAME);
        parent.value = candidateParent.value;
        candidateParent.value = nullptr;
        token.value = candidateToken.value;
        candidateToken.value = nullptr;
        session = rows[i].SessionId;
    }
    require(parent.value != nullptr, ERROR_NO_TOKEN, L"MediumInteractiveDesktopTokenUnavailable");
}
struct ParentAttribute {
    std::vector<unsigned char> bytes;
    LPPROC_THREAD_ATTRIBUTE_LIST value{nullptr};
    explicit ParentAttribute(HANDLE& parent) {
        SIZE_T size = 0U;
        InitializeProcThreadAttributeList(nullptr, 1U, 0U, &size);
        require(size != 0U && size <= 65536U, ERROR_INVALID_DATA);
        bytes.resize(size);
        const auto list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(bytes.data());
        native(InitializeProcThreadAttributeList(list, 1U, 0U, &size) != FALSE);
        value = list;
        if (!UpdateProcThreadAttribute(value, 0U, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,
                &parent, sizeof(parent), nullptr, nullptr)) {
            const auto error = GetLastError();
            DeleteProcThreadAttributeList(value);
            value = nullptr;
            throw Failure{error};
        }
    }
    ~ParentAttribute() { if (value) DeleteProcThreadAttributeList(value); }
};
inline TOKEN_STATISTICS tokenStatistics(HANDLE token)
{
    TOKEN_STATISTICS result{};
    DWORD bytes = 0U;
    native(GetTokenInformation(token, TokenStatistics, &result, sizeof(result), &bytes) != FALSE);
    return result;
}
struct DesktopProcessParameters {
    std::wstring securitySid;
    const wchar_t* desktop{L"winsta0\\default"};
    BOOL inheritHandles{FALSE};
    DWORD creationFlags{CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT |
        CREATE_SUSPENDED | CREATE_NO_WINDOW};
};
struct LoadedInteractiveProfile {
    HKEY key{nullptr};
    std::wstring userProfile;
    std::wstring localAppData;
    std::wstring roamingAppData;
    LoadedInteractiveProfile(HANDLE token, const std::wstring& sid) {
        // Winlogon owns this interactive profile's lifetime. Require its hive
        // to be loaded and retain a read handle; do not load/unload profiles or
        // consult the MSI caller's HKCU, USERPROFILE or LOCALAPPDATA.
        const auto opened = RegOpenKeyExW(HKEY_USERS, sid.c_str(), 0U, KEY_READ, &key);
        require(opened == ERROR_SUCCESS, static_cast<DWORD>(opened), L"InteractiveUserProfileNotLoaded");
        try {
            std::array<wchar_t, 32768U> profile{};
            DWORD size = static_cast<DWORD>(profile.size());
            native(GetUserProfileDirectoryW(token, profile.data(), &size) != FALSE);
            userProfile = profile.data();
            const auto known = [&](REFKNOWNFOLDERID id) {
                PWSTR path = nullptr;
                const auto status = SHGetKnownFolderPath(id, KF_FLAG_DONT_VERIFY, token, &path);
                struct Free { PWSTR value; ~Free() { CoTaskMemFree(value); } } free{path};
                require(SUCCEEDED(status) && path && *path, ERROR_PATH_NOT_FOUND,
                    L"InteractiveUserProfileFolderUnavailable");
                return std::wstring(path);
            };
            localAppData = known(FOLDERID_LocalAppData);
            roamingAppData = known(FOLDERID_RoamingAppData);
        } catch (...) { RegCloseKey(key); key = nullptr; throw; }
    }
    LoadedInteractiveProfile(const LoadedInteractiveProfile&) = delete;
    LoadedInteractiveProfile& operator=(const LoadedInteractiveProfile&) = delete;
    ~LoadedInteractiveProfile() { if (key) RegCloseKey(key); }
};
struct UserEnvironment {
    LPVOID value{nullptr};
    UserEnvironment(HANDLE token, BOOL inherit) {
        require(token && inherit == FALSE, ERROR_INVALID_PARAMETER);
        native(CreateEnvironmentBlock(&value, token, inherit) != FALSE);
    }
    UserEnvironment(const UserEnvironment&) = delete;
    UserEnvironment& operator=(const UserEnvironment&) = delete;
    ~UserEnvironment() { if (value) DestroyEnvironmentBlock(value); }
};
inline std::wstring environmentValue(LPVOID environment, std::wstring_view name)
{
    if (!environment) return {};
    const auto* cursor = static_cast<const wchar_t*>(environment);
    std::wstring result;
    bool found = false;
    // The API returns a double-NUL terminated block; bound registry-controlled
    // values and refuse duplicate identity variables instead of taking a winner.
    constexpr std::size_t limit = 1024U * 1024U;
    for (std::size_t offset = 0U; offset < limit;) {
        const auto size = wcsnlen_s(cursor + offset, limit - offset);
        require(size < limit - offset, ERROR_INVALID_DATA);
        if (!size) return result;
        const std::wstring_view entry(cursor + offset, size);
        if (entry.size() > name.size() && entry[name.size()] == L'=' &&
            _wcsnicmp(entry.data(), name.data(), name.size()) == 0) {
            require(!found, ERROR_INVALID_DATA);
            found = true;
            result.assign(entry.substr(name.size() + 1U));
        }
        offset += size + 1U;
    }
    throw Failure{ERROR_INVALID_DATA};
}
template<class Profile>
inline bool environmentMatchesProfile(LPVOID environment, const Profile& profile)
{
    const auto matches = [&](std::wstring_view name, const std::wstring& expected) {
        const auto actual = environmentValue(environment, name);
        return !expected.empty() && !actual.empty() && _wcsicmp(actual.c_str(), expected.c_str()) == 0;
    };
    return matches(L"USERPROFILE", profile.userProfile) &&
        matches(L"LOCALAPPDATA", profile.localAppData) && matches(L"APPDATA", profile.roamingAppData);
}
// Parent-process inheritance selects the user token, but CreateProcess's NULL
// process/thread security attributes still derive object security from the
// creator. The token's own kernel-object descriptor is a separate ACL again.
// Both must be usable by the chosen user before any GUI thread runs.
struct InteractiveObjectSecurity {
    Local descriptor;
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
    explicit InteractiveObjectSecurity(const std::wstring& sid) {
        require(!sid.empty(), ERROR_INVALID_SID);
        const auto text = L"D:P(A;;GA;;;" + sid + L")(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NW;;;ME)";
        native(ConvertStringSecurityDescriptorToSecurityDescriptorW(text.c_str(), SDDL_REVISION_1,
            reinterpret_cast<PSECURITY_DESCRIPTOR*>(&descriptor.value), nullptr) != FALSE);
        attributes.lpSecurityDescriptor = descriptor.value;
    }
};
struct ThreadIdentityRestoreNative {
    const PROCESS_INFORMATION* suspendedChild{nullptr};
    bool set(HANDLE token) const noexcept { return SetThreadToken(nullptr, token) != FALSE; }
    bool clear() const noexcept { return RevertToSelf() != FALSE; }
    void fatal() const noexcept {
        // The creator cannot safely continue under a lost thread identity.
        // Dispose its sole suspended launch before fail-stop skips outer catch.
        if (suspendedChild) {
            TerminateProcess(suspendedChild->hProcess, ERROR_PROCESS_ABORTED);
            WaitForSingleObject(suspendedChild->hProcess, 5000U);
            CloseHandle(suspendedChild->hThread);
            CloseHandle(suspendedChild->hProcess);
        }
        RaiseFailFastException(nullptr, nullptr, 0U);
        TerminateProcess(GetCurrentProcess(), ERROR_CANNOT_IMPERSONATE);
    }
};
template<class Native>
inline bool restoreInteractiveThreadIdentity(Native& api, HANDLE previous) {
    if (api.set(previous)) return true;
    // Never leave the creator thread carrying the child's identity. Clearing
    // first makes a retry use the creator's own security context.
    if (!api.clear()) { api.fatal(); return false; }
    if (previous && !api.set(previous)) { api.fatal(); return false; }
    // Even a successful fallback refuses Resume: restoration initially failed.
    return false;
}
struct ScopedInteractiveImpersonation {
    Handle previous, selected;
    PROCESS_INFORMATION suspendedChild{};
    bool active{false};
    ScopedInteractiveImpersonation(HANDLE source, const PROCESS_INFORMATION& child) : suspendedChild(child) {
        if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY | TOKEN_IMPERSONATE, TRUE, &previous.value)) {
            const auto error = GetLastError();
            require(error == ERROR_NO_TOKEN, error, L"InteractivePreviousThreadTokenUnavailable");
        }
        native(DuplicateTokenEx(source, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr,
            SecurityImpersonation, TokenImpersonation, &selected.value) != FALSE);
        native(SetThreadToken(nullptr, selected.value) != FALSE);
        active = true;
    }
    bool restoreNoexcept() noexcept {
        if (!active) return true;
        ThreadIdentityRestoreNative api{&suspendedChild};
        const bool restored = restoreInteractiveThreadIdentity(api, previous.value);
        active = false;
        return restored;
    }
    void restore() {
        require(restoreNoexcept(), ERROR_CANNOT_IMPERSONATE, L"InteractiveCreatorThreadTokenRestoreFailed");
    }
    ~ScopedInteractiveImpersonation() { static_cast<void>(restoreNoexcept()); }
};
struct TokenObjectSecurityNative {
    auto read(HANDLE token, SECURITY_INFORMATION information) const {
        DWORD bytes = 0U;
        GetKernelObjectSecurity(token, information, nullptr, 0U, &bytes);
        require(bytes && bytes <= 65536U, ERROR_INVALID_DATA, L"InteractiveSourceTokenSecurityUnavailable");
        std::vector<unsigned char> descriptor(bytes);
        if (!GetKernelObjectSecurity(token, information, descriptor.data(), bytes, &bytes))
            throw Failure{GetLastError(), L"InteractiveSourceTokenSecurityUnavailable"};
        return descriptor;
    }
    void apply(HANDLE token, SECURITY_INFORMATION information, PSECURITY_DESCRIPTOR descriptor) const {
        if (!SetKernelObjectSecurity(token, information, descriptor))
            throw Failure{GetLastError(), L"InteractiveChildTokenSecurityUnavailable"};
    }
};
template<class Native>
inline void prepareChildTokenObjectSecurity(Native& api, HANDLE source, HANDLE childToken) {
    constexpr auto information = DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;
    const auto descriptor = api.read(source, information);
    require(!descriptor.empty() && descriptor.size() <= 65536U, ERROR_INVALID_DATA,
        L"InteractiveSourceTokenSecurityUnavailable");
    BOOL present = FALSE, defaulted = FALSE;
    PACL dacl = nullptr;
    require(GetSecurityDescriptorDacl(const_cast<unsigned char*>(descriptor.data()), &present, &dacl, &defaulted) != FALSE &&
        present && dacl && IsValidAcl(dacl), ERROR_INVALID_ACL, L"InteractiveSourceTokenDaclUnavailable");
    // The caller has checked distinct TokenId values. Copy only object DACL and
    // label: never owner, identity, privileges, groups or TokenDefaultDacl.
    api.apply(childToken, information, const_cast<unsigned char*>(descriptor.data()));
}
struct DesktopProcessNative {
    auto facts(HANDLE token) const { return tokenFacts(token); }
    auto statistics(HANDLE token) const { return tokenStatistics(token); }
    bool parentAlive(HANDLE parent) const { return WaitForSingleObject(parent, 0U) == WAIT_TIMEOUT; }
    Handle childToken(const PROCESS_INFORMATION& child) const {
        HANDLE token = nullptr;
        native(OpenProcessToken(child.hProcess, TOKEN_QUERY | TOKEN_DUPLICATE | READ_CONTROL | WRITE_DAC | WRITE_OWNER, &token) != FALSE);
        return Handle(token);
    }
    void prepareChildSecurity(const PROCESS_INFORMATION&, HANDLE source, HANDLE childToken) const {
        TokenObjectSecurityNative api;
        prepareChildTokenObjectSecurity(api, source, childToken);
    }
    void verifyUserAccess(const PROCESS_INFORMATION& child, HANDLE verifiedChildToken) const {
        ScopedInteractiveImpersonation impersonation(verifiedChildToken, child);
        Handle process(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | READ_CONTROL | SYNCHRONIZE,
            FALSE, child.dwProcessId));
        require(process.value != nullptr, GetLastError(), L"InteractiveEffectiveProcessAccessDenied");
        Handle thread(OpenThread(THREAD_QUERY_LIMITED_INFORMATION | READ_CONTROL | SYNCHRONIZE,
            FALSE, child.dwThreadId));
        require(thread.value != nullptr, GetLastError(), L"InteractiveEffectiveThreadAccessDenied");
        HANDLE rawToken = nullptr;
        if (!OpenProcessToken(process.value, TOKEN_QUERY, &rawToken))
            throw Failure{GetLastError(), L"InteractiveEffectiveTokenQueryDenied"};
        Handle token(rawToken);
        impersonation.restore();
    }
    void resume(const PROCESS_INFORMATION& child) const {
        native(ResumeThread(child.hThread) != static_cast<DWORD>(-1));
    }
    void abort(const PROCESS_INFORMATION& child) const {
        TerminateProcess(child.hProcess, ERROR_PROCESS_ABORTED);
        WaitForSingleObject(child.hProcess, 5000U);
        CloseHandle(child.hThread);
        CloseHandle(child.hProcess);
    }
    PROCESS_INFORMATION create(HANDLE parent, const std::filesystem::path& executable,
        const std::wstring& commandText, LPVOID environment, const DesktopProcessParameters& parameters) const {
    ParentAttribute attributes(parent);
    InteractiveObjectSecurity security(parameters.securitySid);
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    std::wstring desktop(parameters.desktop);
    startup.StartupInfo.lpDesktop = desktop.data();
    startup.StartupInfo.dwFlags = STARTF_USESHOWWINDOW;
    startup.StartupInfo.wShowWindow = SW_SHOWNORMAL;
    startup.lpAttributeList = attributes.value;
    std::vector<wchar_t> command(commandText.begin(), commandText.end());
    command.push_back(L'\0');
    PROCESS_INFORMATION child{};
    // The documented desktop-parent attribute supplies the real desktop token,
    // device map and job, including when this creator is in a non-breakaway
    // installer job. A fresh environment and explicit cwd/handles avoid carrying
    // installer-local process state. There is deliberately no MSI-parent retry.
    native(CreateProcessW(executable.c_str(), command.data(), &security.attributes, &security.attributes, parameters.inheritHandles,
        parameters.creationFlags,
        environment, executable.parent_path().c_str(), &startup.StartupInfo, &child) != FALSE);
    return child;
    }
};
template<class Native>
inline PROCESS_INFORMATION startDesktopProcessChecked(Native& api, HANDLE parent, HANDLE token,
    const std::wstring& sid, DWORD session, const std::filesystem::path& executable,
    const std::wstring& commandText, LPVOID environment, DesktopProcessParameters parameters)
{
    require(parent && parent != INVALID_HANDLE_VALUE && token && environment, ERROR_INVALID_PARAMETER);
    const auto expected = api.facts(token);
    require(interactiveLaunchTokenAllowed(expected, sid, session), ERROR_BAD_TOKEN_TYPE);
    require(api.parentAlive(parent), ERROR_PROCESS_ABORTED);
    parameters.securitySid = expected.sid;
    const auto child = api.create(parent, executable, commandText, environment, parameters);
    try {
        const auto actualToken = api.childToken(child);
        const auto actual = api.facts(actualToken.value);
        const auto sourceStatistics = api.statistics(token);
        const auto childStatistics = api.statistics(actualToken.value);
        require(interactiveLaunchTokenAllowed(actual, sid, session) &&
            actual.integrityRid == expected.integrityRid &&
            sourceStatistics.AuthenticationId.LowPart == childStatistics.AuthenticationId.LowPart &&
            sourceStatistics.AuthenticationId.HighPart == childStatistics.AuthenticationId.HighPart,
            ERROR_BAD_TOKEN_TYPE);
        require(sourceStatistics.TokenId.LowPart != childStatistics.TokenId.LowPart ||
            sourceStatistics.TokenId.HighPart != childStatistics.TokenId.HighPart,
            ERROR_BAD_TOKEN_TYPE, L"InteractiveChildTokenMustBeDistinct");
        api.prepareChildSecurity(child, token, actualToken.value);
        api.verifyUserAccess(child, actualToken.value);
        api.resume(child);
        return child;
    } catch (...) {
        api.abort(child);
        throw;
    }
}
inline PROCESS_INFORMATION startDesktopProcess(HANDLE parent, HANDLE token,
    const std::wstring& sid, DWORD session, const std::filesystem::path& executable,
    const std::wstring& commandText, LPVOID environment,
    const DesktopProcessParameters& parameters = {})
{
    DesktopProcessNative api;
    return startDesktopProcessChecked(api, parent, token, sid, session, executable,
        commandText, environment, parameters);
}
struct DesktopLaunchNative {
    auto facts(HANDLE token) const { return tokenFacts(token); }
    auto profile(HANDLE token, const std::wstring& sid) const { return LoadedInteractiveProfile(token, sid); }
    auto environment(HANDLE token, BOOL inherit) const { return UserEnvironment(token, inherit); }
    auto start(HANDLE parent, HANDLE token, const std::wstring& sid, DWORD session,
        const std::filesystem::path& executable, const std::wstring& command, LPVOID environment,
        const DesktopProcessParameters& parameters) const {
        return startDesktopProcess(parent, token, sid, session, executable, command, environment, parameters);
    }
};
// All launch preparation uses this path. An inert native adapter can observe
// the exact selected token, profile/environment ordering and create parameters.
template<class Native>
inline PROCESS_INFORMATION prepareAndStartDesktopProcess(Native& api, HANDLE parent, HANDLE token,
    const std::wstring& sid, DWORD session, const std::filesystem::path& executable,
    const std::wstring& command)
{
    require(parent && parent != INVALID_HANDLE_VALUE && token, ERROR_INVALID_PARAMETER);
    require(interactiveLaunchTokenAllowed(api.facts(token), sid, session), ERROR_BAD_TOKEN_TYPE,
        L"MediumInteractiveDesktopTokenRequired");
    const auto profile = api.profile(token, sid);
    const auto environment = api.environment(token, FALSE);
    require(environmentMatchesProfile(environment.value, profile), ERROR_BAD_ENVIRONMENT,
        L"InteractiveUserEnvironmentMismatch");
    return api.start(parent, token, sid, session, executable, command, environment.value,
        DesktopProcessParameters{});
}
inline std::wstring installedPin()
{
    HKEY raw = nullptr;
    const auto opened = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Devour\\VpnAgent", 0U,
        KEY_READ | READ_CONTROL | KEY_WOW64_64KEY, &raw);
    require(opened == ERROR_SUCCESS, static_cast<DWORD>(opened));
    struct Key { HKEY value; ~Key() { RegCloseKey(value); } } key{raw};
    protectedObject(raw, SE_REGISTRY_KEY, false, false, L"HKLM\\SOFTWARE\\Devour\\VpnAgent");
    std::array<wchar_t, 66U> pin{};
    DWORD bytes = static_cast<DWORD>(pin.size() * sizeof(wchar_t)), type = 0U;
    const auto queried = RegQueryValueExW(raw, L"AllowedClientSha256", nullptr, &type,
        reinterpret_cast<BYTE*>(pin.data()), &bytes);
    require(queried == ERROR_SUCCESS, static_cast<DWORD>(queried));
    require(type == REG_SZ && bytes == 65U * sizeof(wchar_t) && pin[64] == L'\0', ERROR_INVALID_DATA);
    std::wstring result(pin.data(), 64U);
    for (auto& c : result) {
        require((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f') || (c >= L'A' && c <= L'F'), ERROR_INVALID_DATA);
        if (c >= L'A' && c <= L'F') c += L'a' - L'A';
    }
    return result;
}
inline std::wstring fileHash(HANDLE file)
{
    LARGE_INTEGER length{};
    native(GetFileSizeEx(file, &length) != FALSE);
    require(length.QuadPart > 0 && length.QuadPart <= 256LL * 1024LL * 1024LL, ERROR_FILE_TOO_LARGE);
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    require(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0U) >= 0, ERROR_NOT_SUPPORTED);
    struct Free { BCRYPT_ALG_HANDLE& algorithm; BCRYPT_HASH_HANDLE& hash;
        ~Free() { if (hash) BCryptDestroyHash(hash); if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0U); }
    } free{algorithm, hash};
    require(BCryptCreateHash(algorithm, &hash, nullptr, 0U, nullptr, 0U, 0U) >= 0, ERROR_GEN_FAILURE);
    std::array<unsigned char, 65536U> buffer{};
    LONGLONG remaining = length.QuadPart;
    while (remaining > 0) {
        DWORD read = 0U;
        const auto wanted = static_cast<DWORD>((std::min<LONGLONG>)(remaining, buffer.size()));
        native(ReadFile(file, buffer.data(), wanted, &read, nullptr) != FALSE);
        require(read == wanted, ERROR_HANDLE_EOF);
        require(BCryptHashData(hash, buffer.data(), read, 0U) >= 0, ERROR_GEN_FAILURE);
        remaining -= read;
    }
    std::array<unsigned char, 32U> digest{};
    require(BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0U) >= 0, ERROR_GEN_FAILURE);
    constexpr wchar_t digits[] = L"0123456789abcdef";
    std::wstring result;
    for (const auto byte : digest) { result += digits[byte >> 4U]; result += digits[byte & 15U]; }
    return result;
}
} // namespace interactive_launch_detail

[[nodiscard]] inline InteractiveUserLaunchResult launchInstalledClientForInteractiveUser(
    const std::wstring& targetSid, const DWORD setupSessionId) noexcept
{
    using namespace interactive_launch_detail;
    InteractiveUserLaunchResult result;
    try {
        Local parsed;
        native(ConvertStringSidToSidW(targetSid.c_str(), &parsed.value) != FALSE);
        Local canonical;
        native(ConvertSidToStringSidW(parsed.value, reinterpret_cast<LPWSTR*>(&canonical.value)) != FALSE);
        require(targetSid == static_cast<wchar_t*>(canonical.value) &&
            !IsWellKnownSid(parsed.value, WinLocalSystemSid), ERROR_INVALID_SID);
        DWORD actualCallerSession = 0U;
        native(ProcessIdToSessionId(GetCurrentProcessId(), &actualCallerSession) != FALSE);
        require(actualCallerSession == setupSessionId, ERROR_INVALID_PARAMETER);
        Handle parent, token;
        desktopParent(targetSid, setupSessionId, parent, token, result.sessionId);
        PWSTR folder = nullptr;
        const auto folderResult = SHGetKnownFolderPath(FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, nullptr, &folder);
        require(SUCCEEDED(folderResult) && folder, ERROR_PATH_NOT_FOUND);
        const std::filesystem::path programFiles(folder);
        CoTaskMemFree(folder);
        const auto executable = programFiles / L"Devour" / L"bin" / L"Devour.exe";
        require(GetDriveTypeW(programFiles.root_path().c_str()) == DRIVE_FIXED, ERROR_BAD_PATHNAME);
        Paths paths;
        retainPath(paths, programFiles.root_path(), true);
        retainPath(paths, programFiles, false, true);
        retainPath(paths, programFiles / L"Devour");
        retainPath(paths, executable.parent_path());
        retainPath(paths, executable);
        BY_HANDLE_FILE_INFORMATION info{};
        native(GetFileInformationByHandle(paths.held.back(), &info) != FALSE);
        require(!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && info.nNumberOfLinks == 1U,
            ERROR_INVALID_DATA);
        require(fileHash(paths.held.back()) == installedPin(), ERROR_INVALID_IMAGE_HASH);
        const auto commandText = L"\"" + executable.wstring() + L"\" --after-install";
        DesktopLaunchNative api;
        const auto child = prepareAndStartDesktopProcess(api, parent.value, token.value, targetSid,
            result.sessionId, executable, commandText);
        Handle process(child.hProcess), thread(child.hThread);
        result.launched = true;
        result.processId = child.dwProcessId;
        result.win32 = ERROR_SUCCESS;
        result.diagnostic = L"token_source=explorer;integrity=medium;primary=1;elevated=0;profile=loaded;environment=token;inherit_environment=0;object_security=interactive_user;child_token=distinct;self_process=verified;self_thread=verified;self_token_query=verified";
        return result;
    } catch (const Failure& error) { result.win32 = error.error ? error.error : ERROR_GEN_FAILURE; result.diagnostic = error.diagnostic; }
    catch (...) { result.win32 = ERROR_GEN_FAILURE; }
    return result;
}

} // namespace devour::setup
