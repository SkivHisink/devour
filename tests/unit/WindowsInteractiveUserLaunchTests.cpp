#include "../../packaging/windows/InteractiveUserLaunch.h"
#include "../helpers/WindowsInteractiveLaunchFixture.h"

#include <iostream>
#include <stdexcept>
#include <utility>

namespace detail = devour::setup::interactive_launch_detail;
using detail::Handle;

namespace {
void expect(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(std::string(message) + "; win32=" + std::to_string(GetLastError()));
}
struct Process {
    HANDLE value{};
    Process() = default;
    explicit Process(HANDLE handle) : value(handle) {}
    Process(const Process&) = delete;
    Process& operator=(const Process&) = delete;
    ~Process() {
        if (value) {
            if (WaitForSingleObject(value, 0U) == WAIT_TIMEOUT) {
                TerminateProcess(value, ERROR_PROCESS_ABORTED);
                WaitForSingleObject(value, 5000U);
            }
            CloseHandle(value);
        }
    }
};
struct Shared {
    Handle mapping;
    InteractiveLaunchFixture* value{};
    Shared(const std::wstring& name, bool create) {
        mapping.value = create ? CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0U,
            sizeof(InteractiveLaunchFixture), name.c_str()) : OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, name.c_str());
        expect(mapping.value != nullptr, "private fixture mapping opens");
        value = static_cast<InteractiveLaunchFixture*>(MapViewOfFile(mapping.value, FILE_MAP_ALL_ACCESS, 0U, 0U, sizeof(*value)));
        expect(value != nullptr, "private fixture mapping maps");
    }
    ~Shared() { if (value) UnmapViewOfFile(value); }
};
std::wstring quote(const std::wstring& value) { return L"\"" + value + L"\""; }
std::wstring imagePath() {
    std::array<wchar_t, 32768U> image{};
    const auto size = GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size()));
    expect(size && size < image.size(), "test image resolves");
    return std::wstring(image.data(), size);
}
PROCESS_INFORMATION create(const std::wstring& image, const std::wstring& args, DWORD flags = 0U) {
    const auto text = quote(image) + L" " + args;
    std::vector<wchar_t> command(text.begin(), text.end());
    command.push_back(L'\0');
    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION result{};
    expect(CreateProcessW(image.c_str(), command.data(), nullptr, nullptr, FALSE,
        flags | CREATE_NO_WINDOW, nullptr, nullptr, &startup, &result) != FALSE, "valid fixture process starts");
    return result;
}
Handle event(const std::wstring& name) {
    // The return is a prvalue because Handle is intentionally non-copyable.
    return Handle(CreateEventW(nullptr, TRUE, FALSE, name.c_str()));
}
void signaled(HANDLE handle, const char* message) { expect(WaitForSingleObject(handle, 10000U) == WAIT_OBJECT_0, message); }
DWORD parentOf(DWORD pid) {
    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0U));
    PROCESSENTRY32W entry{sizeof(entry)};
    expect(snapshot.value != INVALID_HANDLE_VALUE && Process32FirstW(snapshot.value, &entry), "fixture census opens");
    do { if (entry.th32ProcessID == pid) return entry.th32ParentProcessID; } while (Process32NextW(snapshot.value, &entry));
    throw std::runtime_error("fixture process absent from census");
}
struct PrivateJobFixtureNative : detail::DesktopProcessNative {
    // This pre-existing fixture measures private stub job mechanics. The new
    // security mutation and impersonation branches are exercised by the inert
    // adapter below; do not alter even a private native stub's token here.
    void prepareChildSecurity(const PROCESS_INFORMATION&, HANDLE, HANDLE) const {}
    void verifyUserAccess(const PROCESS_INFORMATION&, HANDLE) const {}
    devour::setup::InteractiveLaunchTokenFacts expected;
    explicit PrivateJobFixtureNative(devour::setup::InteractiveLaunchTokenFacts facts) : expected(std::move(facts)) {}
    auto facts(HANDLE token) const {
        const auto actual = detail::tokenFacts(token);
        expect(actual.sid == expected.sid && actual.sessionId == expected.sessionId &&
            actual.integrityRid == expected.integrityRid && actual.primary == expected.primary &&
            actual.elevated == expected.elevated && actual.restricted == expected.restricted &&
            actual.appContainer == expected.appContainer,
            "PRIVATE fixture preserves actual native user/session/IL/elevation/token identity");
        // Admission is tested independently with unmodified facts in the inert
        // contract, including HIGH rejection. This PRIVATE process/job fixture
        // must also run on hosts with no medium Explorer. Project only the two
        // admission facts; never modify a Windows token or product native API.
        auto admitted = actual;
        admitted.integrityRid = SECURITY_MANDATORY_MEDIUM_RID;
        admitted.elevated = false;
        return admitted;
    }
};
int worker(const std::wstring& stub, DWORD parentPid, const std::wstring& name) {
    Shared shared(name, false);
    Handle ready(OpenEventW(EVENT_MODIFY_STATE, FALSE, (name + L".worker-ready").c_str()));
    const auto failed = [&](DWORD error, const char* diagnostic) {
        shared.value->workerError = error ? error : ERROR_GEN_FAILURE;
        strncpy_s(shared.value->workerDiagnostic, diagnostic, _TRUNCATE);
        if (ready.value) SetEvent(ready.value);
        return static_cast<int>(shared.value->workerError);
    };
    try {
    shared.value->workerStage = 1U;
    Handle parent(OpenProcess(PROCESS_CREATE_PROCESS | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, parentPid));
    expect(parent.value != nullptr, "outside fixture parent pins");
    shared.value->workerStage = 2U;
    Handle token;
    expect(OpenProcessToken(parent.value, TOKEN_QUERY | TOKEN_DUPLICATE, &token.value), "fixture parent token opens");
    const auto facts = detail::tokenFacts(token.value);
    std::array<wchar_t, 32768U> parentImage{};
    DWORD parentImageSize = static_cast<DWORD>(parentImage.size());
    shared.value->workerStage = 3U;
    expect(QueryFullProcessImageNameW(parent.value, 0U, parentImage.data(), &parentImageSize),
        "PRIVATE stub parent image resolves");
    const auto actualImage = std::filesystem::path(parentImage.data()).lexically_normal().make_preferred().wstring();
    const auto expectedImage = std::filesystem::path(stub).lexically_normal().make_preferred().wstring();
    expect(_wcsicmp(actualImage.c_str(), expectedImage.c_str()) == 0,
        "job-mechanics adapter is limited to exact PRIVATE stub parent image");
    PrivateJobFixtureNative api(facts);
    shared.value->workerStage = 4U;
    expect(SetEnvironmentVariableW(interactiveLaunchPoison, L"installer-only"), "installer environment poison sets");
    LPVOID environment = nullptr;
    expect(CreateEnvironmentBlock(&environment, token.value, FALSE), "fresh user environment creates");
    struct Environment { LPVOID value; ~Environment() { DestroyEnvironmentBlock(value); } } env{environment};
    shared.value->workerStage = 5U;
    const auto command = quote(stub) + L" --tree " + quote(name) + L" " + quote(name + L".stop");
    auto refused = [&](HANDLE chosenParent, const std::wstring& sid, DWORD session, DWORD wantedError) {
        bool rejected = false;
        try {
            const auto unexpected = detail::startDesktopProcessChecked(api, chosenParent, token.value, sid, session,
                stub, command, environment, detail::DesktopProcessParameters{});
            Process process(unexpected.hProcess);
            Handle thread(unexpected.hThread);
        } catch (const detail::Failure& failure) { rejected = failure.error == wantedError; }
        expect(rejected, "invalid desktop parent/user/session is refused before launching");
    };
    refused(nullptr, facts.sid, facts.sessionId, ERROR_INVALID_PARAMETER);
    refused(parent.value, facts.sid + L"0", facts.sessionId, ERROR_BAD_TOKEN_TYPE);
    refused(parent.value, facts.sid, 0U, ERROR_BAD_TOKEN_TYPE);
    shared.value->workerStage = 6U;
    const auto child = detail::startDesktopProcessChecked(api, parent.value, token.value, facts.sid, facts.sessionId,
        stub, command, environment, detail::DesktopProcessParameters{});
    Handle process(child.hProcess), thread(child.hThread);
    shared.value->workerStage = 7U;
    const auto control = create(stub, L"--leaf " + quote(name + L".control-ready") + L" " + quote(name + L".stop"));
    Handle controlProcess(control.hProcess), controlThread(control.hThread);
    shared.value->controlProcess = control.dwProcessId;
    shared.value->workerStage = 8U;
    expect(ready.value && SetEvent(ready.value), "worker fixture publishes");
    Handle stop(OpenEventW(SYNCHRONIZE, FALSE, (name + L".stop").c_str()));
    return WaitForSingleObject(stop.value, 15000U) == WAIT_OBJECT_0 ? 0 : ERROR_TIMEOUT;
    } catch (const detail::Failure& failure) { return failed(failure.error, "native PRIVATE worker launch failure"); }
    catch (const std::exception& error) { return failed(ERROR_GEN_FAILURE, error.what()); }
    catch (...) { return failed(ERROR_GEN_FAILURE, "unknown PRIVATE worker failure"); }
}
void policy() {
    devour::setup::InteractiveLaunchTokenFacts facts{L"S-1-5-21-1-2-3-1001", 7U,
        SECURITY_MANDATORY_MEDIUM_RID, false, false, true, false};
    const auto allowed = [&] { return devour::setup::interactiveLaunchTokenAllowed(facts, L"S-1-5-21-1-2-3-1001", 7U); };
    expect(allowed(), "real medium desktop identity is allowed");
    facts.integrityRid = SECURITY_MANDATORY_HIGH_RID;
    expect(!allowed(), "high desktop token is refused even when Explorer is elevated");
    facts.integrityRid = SECURITY_MANDATORY_SYSTEM_RID;
    expect(!allowed(), "SYSTEM desktop token is refused");
    facts.integrityRid = SECURITY_MANDATORY_LOW_RID;
    expect(!allowed(), "low integrity desktop token is refused");
    facts.integrityRid = SECURITY_MANDATORY_MEDIUM_RID;
    facts.restricted = true;
    expect(!allowed(), "restricted desktop token is refused");
    facts.restricted = false; facts.appContainer = true;
    expect(!allowed(), "AppContainer desktop token is refused");
    facts.appContainer = false; facts.sessionId = 0U;
    expect(!allowed(), "session zero desktop token is refused");
    facts.sessionId = 8U;
    expect(!allowed(), "different desktop session is refused");
    facts.sessionId = 7U; facts.sid += L"0";
    expect(!allowed(), "different desktop user is refused");
}
struct InertLaunchApi {
    struct Profile {
        std::wstring userProfile{L"C:\\Users\\Fixture"};
        std::wstring localAppData{L"C:\\Users\\Fixture\\AppData\\Local"};
        std::wstring roamingAppData{L"C:\\Users\\Fixture\\AppData\\Roaming"};
    } expectedProfile;
    struct Environment { LPVOID value; };
    struct Token { HANDLE value; };
    const HANDLE parent{reinterpret_cast<HANDLE>(0x11U)};
    const HANDLE source{reinterpret_cast<HANDLE>(0x22U)};
    const HANDLE childIdentity{reinterpret_cast<HANDLE>(0x33U)};
    devour::setup::InteractiveLaunchTokenFacts sourceFacts{L"S-1-5-21-1-2-3-1001", 7U,
        SECURITY_MANDATORY_MEDIUM_RID, false, false, true, false};
    devour::setup::InteractiveLaunchTokenFacts actualFacts{sourceFacts};
    std::vector<std::string> calls;
    std::vector<wchar_t> block;
    bool profileLoaded{true}, environmentAvailable{true}, alive{true}, sameAuthentication{true};
    bool createSucceeds{true}, resumeSucceeds{true};
    bool repairSucceeds{true}, effectiveProcessAccess{true}, effectiveThreadAccess{true}, effectiveTokenAccess{true};
    bool childSecurityPrepared{false}, sameTokenObject{false};
    int created{}, resumed{}, aborted{};
    InertLaunchApi() { environmentBlock(); }
    void environmentBlock(std::wstring user = L"C:\\Users\\Fixture",
        std::wstring local = L"C:\\Users\\Fixture\\AppData\\Local",
        std::wstring roaming = L"C:\\Users\\Fixture\\AppData\\Roaming", bool duplicate = false) {
        block.clear();
        const auto add = [&](const std::wstring& text) {
            block.insert(block.end(), text.begin(), text.end()); block.push_back(L'\0');
        };
        add(L"USERPROFILE=" + user); add(L"LOCALAPPDATA=" + local); add(L"APPDATA=" + roaming);
        if (duplicate) add(L"userprofile=" + user);
        block.push_back(L'\0');
    }
    auto facts(HANDLE token) {
        expect(token == source || token == childIdentity, "only selected source/child token is queried");
        calls.push_back(token == source ? "source-facts" : "child-facts");
        return token == source ? sourceFacts : actualFacts;
    }
    auto profile(HANDLE token, const std::wstring& sid) {
        expect(token == source && sid == sourceFacts.sid, "loaded profile belongs to selected user token");
        calls.push_back("profile");
        detail::require(profileLoaded, ERROR_FILE_NOT_FOUND);
        return expectedProfile;
    }
    auto environment(HANDLE token, BOOL inherit) {
        expect(token == source && inherit == FALSE, "environment uses selected Explorer token without MSI inheritance");
        expect(!calls.empty() && calls.back() == "profile", "profile is admitted before environment creation");
        calls.push_back("environment");
        detail::require(environmentAvailable, ERROR_BAD_ENVIRONMENT);
        return Environment{block.data()};
    }
    bool parentAlive(HANDLE chosen) {
        expect(chosen == parent, "exact selected Explorer parent is held");
        calls.push_back("parent-alive"); return alive;
    }
    PROCESS_INFORMATION create(HANDLE chosen, const std::filesystem::path& executable,
        const std::wstring& command, LPVOID environment, const detail::DesktopProcessParameters& parameters) {
        expect(chosen == parent && environment == block.data(), "create gets exact parent and token-built environment");
        expect(executable == std::filesystem::path(L"C:\\Program Files\\Devour\\bin\\Devour.exe") &&
            command == L"\"C:\\Program Files\\Devour\\bin\\Devour.exe\" --after-install",
            "create gets pinned installed image and no-autoconnect argument");
        expect(parameters.securitySid == sourceFacts.sid,
            "native create receives the exact validated user SID for explicit process/thread object security");
        expect(std::wstring(parameters.desktop) == L"winsta0\\default" && parameters.inheritHandles == FALSE,
            "create gets interactive desktop and no inherited installer handles");
        expect(parameters.creationFlags == (CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT |
            CREATE_SUSPENDED | CREATE_NO_WINDOW), "create is suspended with explicit Unicode environment and parent attribute");
        calls.push_back("create");
        detail::require(createSucceeds, ERROR_ACCESS_DENIED);
        ++created;
        return {reinterpret_cast<HANDLE>(0x44U), reinterpret_cast<HANDLE>(0x55U), 77U, 88U};
    }
    Token childToken(const PROCESS_INFORMATION&) { calls.push_back("child-token"); return {childIdentity}; }
    TOKEN_STATISTICS statistics(HANDLE token) {
        calls.push_back(token == source ? "source-auth" : "child-auth");
        TOKEN_STATISTICS result{};
        result.AuthenticationId = {token == childIdentity && !sameAuthentication ? 72U : 71U, 9};
        result.TokenId = {token == childIdentity && !sameTokenObject ? 82U : 81U, 9};
        return result;
    }
    void prepareChildSecurity(const PROCESS_INFORMATION&, HANDLE selectedToken, HANDLE childToken) {
        expect(selectedToken == source && childToken == childIdentity,
            "only exact selected user's newly created suspended child token is repaired");
        calls.push_back("child-security");
        detail::require(repairSucceeds, ERROR_ACCESS_DENIED);
        childSecurityPrepared = true;
    }
    void verifyUserAccess(const PROCESS_INFORMATION&, HANDLE verifiedChildToken) {
        expect(verifiedChildToken == childIdentity && childSecurityPrepared,
            "effective self access uses actual verified child token groups/logon SID after security is prepared");
        calls.push_back("effective-access");
        detail::require(effectiveProcessAccess && effectiveThreadAccess && effectiveTokenAccess, ERROR_ACCESS_DENIED);
    }
    void resume(const PROCESS_INFORMATION&) {
        expect(childSecurityPrepared && calls.back() == "effective-access",
            "correct medium SID/session is insufficient: SYSTEM creator object security must be repaired and target user self token/process/thread access proven before resume");
        expect(calls.size() >= 4 && calls[calls.size() - 6] == "child-token" &&
            calls[calls.size() - 5] == "child-facts" && calls[calls.size() - 4] == "source-auth" &&
            calls[calls.size() - 3] == "child-auth", "actual suspended child identity and authentication are checked before resume");
        calls.push_back("resume");
        detail::require(resumeSucceeds, ERROR_ACCESS_DENIED);
        ++resumed;
    }
    void abort(const PROCESS_INFORMATION&) { calls.push_back("abort"); ++aborted; }
    PROCESS_INFORMATION start(HANDLE chosen, HANDLE token, const std::wstring& sid, DWORD session,
        const std::filesystem::path& image, const std::wstring& command, LPVOID environment,
        const detail::DesktopProcessParameters& parameters) {
        return detail::startDesktopProcessChecked(*this, chosen, token, sid, session, image, command, environment, parameters);
    }
    PROCESS_INFORMATION run() {
        return detail::prepareAndStartDesktopProcess(*this, parent, source, L"S-1-5-21-1-2-3-1001", 7U,
            L"C:\\Program Files\\Devour\\bin\\Devour.exe",
            L"\"C:\\Program Files\\Devour\\bin\\Devour.exe\" --after-install");
    }
};
struct InertTokenObjectSecurity {
    const HANDLE source{reinterpret_cast<HANDLE>(0x91U)}, child{reinterpret_cast<HANDLE>(0x92U)};
    std::vector<unsigned char> sourceDescriptor, childDescriptor;
    int reads{}, writes{};
    bool readSucceeds{true}, writeSucceeds{true};
    static std::vector<unsigned char> descriptor(const wchar_t* text) {
        detail::Local value;
        expect(ConvertStringSecurityDescriptorToSecurityDescriptorW(text, SDDL_REVISION_1,
            reinterpret_cast<PSECURITY_DESCRIPTOR*>(&value.value), nullptr), "inert token-object descriptor parses");
        const auto size = GetSecurityDescriptorLength(value.value);
        const auto* data = static_cast<const unsigned char*>(value.value);
        return {data, data + size};
    }
    InertTokenObjectSecurity() :
        sourceDescriptor(descriptor(L"D:P(A;;GA;;;S-1-5-21-1-2-3-1001)(A;;GA;;;SY)S:(ML;;NW;;;ME)")),
        childDescriptor(descriptor(L"D:P(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NW;;;SI)")) {}
    auto read(HANDLE token, SECURITY_INFORMATION information) {
        expect(token == source && information == (DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION),
            "actual security copier reads only source token object DACL and mandatory label");
        ++reads; detail::require(readSucceeds, ERROR_ACCESS_DENIED); return sourceDescriptor;
    }
    void apply(HANDLE token, SECURITY_INFORMATION information, PSECURITY_DESCRIPTOR value) {
        expect(token == child && information == (DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION),
            "actual security copier writes only new child's token object DACL and mandatory label");
        ++writes; detail::require(writeSucceeds, ERROR_ACCESS_DENIED);
        const auto* data = static_cast<const unsigned char*>(value);
        childDescriptor.assign(data, data + GetSecurityDescriptorLength(value));
    }
    bool userCanQuery() {
        BOOL present = FALSE, defaulted = FALSE; PACL dacl = nullptr;
        if (!GetSecurityDescriptorDacl(childDescriptor.data(), &present, &dacl, &defaulted) || !present || !dacl) return false;
        detail::Local user; expect(ConvertStringSidToSidW(L"S-1-5-21-1-2-3-1001", &user.value), "inert user SID parses");
        bool allowed = false;
        for (DWORD n = 0U; n < dacl->AceCount; ++n) {
            void* raw = nullptr; expect(GetAce(dacl, n, &raw), "inert token DACL parses");
            const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw);
            if (ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE &&
                EqualSid(const_cast<DWORD*>(&ace->SidStart), user.value) &&
                (ace->Mask & (GENERIC_ALL | TOKEN_QUERY))) allowed = true;
        }
        PACL sacl = nullptr;
        if (!GetSecurityDescriptorSacl(childDescriptor.data(), &present, &sacl, &defaulted) || !present || !sacl) return false;
        for (DWORD n = 0U; n < sacl->AceCount; ++n) {
            void* raw = nullptr; expect(GetAce(sacl, n, &raw), "inert token label parses");
            const auto* ace = static_cast<const SYSTEM_MANDATORY_LABEL_ACE*>(raw);
            if (ace->Header.AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE) {
                const auto sid = const_cast<DWORD*>(&ace->SidStart);
                if ((ace->Mask & SYSTEM_MANDATORY_LABEL_NO_READ_UP) &&
                    *GetSidSubAuthority(sid, *GetSidSubAuthorityCount(sid) - 1U) > SECURITY_MANDATORY_MEDIUM_RID)
                    return false;
            }
        }
        return allowed;
    }
};
void tokenObjectSecurityContract() {
    InertTokenObjectSecurity api;
    const auto original = api.sourceDescriptor;
    expect(!api.userCanQuery(), "realistic SYSTEM creator token-object ACL refuses nominal medium child's user before repair");
    detail::prepareChildTokenObjectSecurity(api, api.source, api.child);
    expect(api.userCanQuery() && api.sourceDescriptor == original && api.reads == 1 && api.writes == 1,
        "production token-object copier restores medium user TOKEN_QUERY while preserving source descriptor");
    for (const int failure : {0, 1, 2}) {
        InertTokenObjectSecurity broken;
        if (failure == 0) broken.readSucceeds = false;
        if (failure == 1) broken.writeSucceeds = false;
        if (failure == 2) broken.sourceDescriptor = InertTokenObjectSecurity::descriptor(L"D:NO_ACCESS_CONTROL");
        bool refused = false;
        try { detail::prepareChildTokenObjectSecurity(broken, broken.source, broken.child); }
        catch (const detail::Failure&) { refused = true; }
        expect(refused && !broken.userCanQuery() && broken.sourceDescriptor ==
            (failure == 2 ? InertTokenObjectSecurity::descriptor(L"D:NO_ACCESS_CONTROL") : original),
            "read/write/null-DACL failures never repair source token or authorize child");
    }
}
void objectSecurityDescriptorContract() {
    const std::wstring user = L"S-1-5-21-1-2-3-1001";
    detail::InteractiveObjectSecurity security(user);
    expect(security.attributes.bInheritHandle == FALSE && security.attributes.lpSecurityDescriptor,
        "explicit process/thread security never inherits installer handles");
    BOOL present = FALSE, defaulted = FALSE;
    PACL acl = nullptr;
    expect(GetSecurityDescriptorDacl(security.attributes.lpSecurityDescriptor, &present, &acl, &defaulted) &&
        present && acl && acl->AceCount == 3U, "process/thread DACL is explicit and bounded to intended user, SYSTEM and administrators");
    const std::array<std::wstring, 3U> trustees{user, L"S-1-5-18", L"S-1-5-32-544"};
    for (DWORD index = 0U; index < acl->AceCount; ++index) {
        void* raw = nullptr;
        expect(GetAce(acl, index, &raw), "explicit object DACL ACE parses");
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw);
        detail::Local sid;
        expect(ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && ace->Mask == GENERIC_ALL &&
            ConvertStringSidToSidW(trustees[index].c_str(), &sid.value) &&
            EqualSid(const_cast<DWORD*>(&ace->SidStart), sid.value),
            "each explicit object DACL trustee grants expected normal full object control");
    }
    SECURITY_DESCRIPTOR_CONTROL control{};
    DWORD revision = 0U;
    expect(GetSecurityDescriptorControl(security.attributes.lpSecurityDescriptor, &control, &revision) &&
        (control & SE_DACL_PROTECTED), "object ACL cannot acquire creator inherited ACEs");
    PACL label = nullptr;
    expect(GetSecurityDescriptorSacl(security.attributes.lpSecurityDescriptor, &present, &label, &defaulted) &&
        present && label && label->AceCount == 1U, "process/thread object gets explicit mandatory label");
    void* raw = nullptr;
    expect(GetAce(label, 0U, &raw), "mandatory object label parses");
    const auto* ace = static_cast<const SYSTEM_MANDATORY_LABEL_ACE*>(raw);
    detail::Local medium;
    expect(ace->Header.AceType == SYSTEM_MANDATORY_LABEL_ACE_TYPE && ace->Mask == SYSTEM_MANDATORY_LABEL_NO_WRITE_UP &&
        ConvertStringSidToSidW(L"S-1-16-8192", &medium.value) &&
        EqualSid(const_cast<DWORD*>(&ace->SidStart), medium.value),
        "medium object mandatory label prevents inherited SYSTEM/HIGH write-up barrier without removing integrity protection");
}
void threadIdentityRestoreContract() {
    struct Api {
        const HANDLE child{reinterpret_cast<HANDLE>(0xa1U)}, previous{reinterpret_cast<HANDLE>(0xa2U)};
        HANDLE effective{child};
        bool firstSetSucceeds{true}, clearSucceeds{true}, retrySucceeds{true};
        int sets{}, clears{}, fatals{};
        bool set(HANDLE token) {
            ++sets;
            if ((sets == 1 && !firstSetSucceeds) || (sets > 1 && !retrySucceeds)) return false;
            effective = token; return true;
        }
        bool clear() { ++clears; if (!clearSucceeds) return false; effective = nullptr; return true; }
        void fatal() { ++fatals; throw detail::Failure{ERROR_CANNOT_IMPERSONATE}; }
    };
    for (const bool previous : {false, true}) {
        Api normal;
        const HANDLE wanted = previous ? normal.previous : nullptr;
        expect(detail::restoreInteractiveThreadIdentity(normal, wanted) && normal.effective == wanted &&
            normal.sets == 1 && normal.clears == 0, "normal cleanup restores exact previous token or no-token state");
        Api fallback; fallback.firstSetSucceeds = false;
        expect(!detail::restoreInteractiveThreadIdentity(fallback, wanted) && fallback.effective == wanted &&
            fallback.clears == 1, "failed restore clears child impersonation and retries previous identity while refusing Resume");
    }
    Api refused; refused.firstSetSucceeds = false; refused.retrySucceeds = false;
    bool previousFatal = false;
    try { static_cast<void>(detail::restoreInteractiveThreadIdentity(refused, refused.previous)); }
    catch (const detail::Failure&) { previousFatal = true; }
    expect(previousFatal && refused.fatals == 1 && refused.effective == nullptr,
        "unrestorable saved previous token takes fail-stop path, never continues under process identity");
    Api unrecoverable; unrecoverable.firstSetSucceeds = false; unrecoverable.clearSucceeds = false;
    bool fatal = false;
    try { static_cast<void>(detail::restoreInteractiveThreadIdentity(unrecoverable, nullptr)); }
    catch (const detail::Failure&) { fatal = true; }
    expect(fatal && unrecoverable.fatals == 1, "OS inability to clear impersonation takes fail-stop path; inert adapter never terminates a real process");
}
void inertContract() {
    policy();
    objectSecurityDescriptorContract();
    tokenObjectSecurityContract();
    threadIdentityRestoreContract();
    InertLaunchApi valid;
    expect(valid.run().dwProcessId == 77U && valid.created == 1 && valid.resumed == 1 && !valid.aborted,
        "valid medium user launch is prepared and verified through production dispatcher");
    int refused = 0;
    const auto reject = [&](auto change, bool child = false) {
        InertLaunchApi api; change(api);
        bool rejected = false;
        try { static_cast<void>(api.run()); } catch (const detail::Failure&) { rejected = true; }
        expect(rejected && !api.resumed && api.created == (child ? 1 : 0) && api.aborted == (child ? 1 : 0),
            "invalid launch refuses before create, or terminates suspended child before resume, without fallback");
        ++refused;
    };
    for (const auto rid : {SECURITY_MANDATORY_LOW_RID, SECURITY_MANDATORY_HIGH_RID, SECURITY_MANDATORY_SYSTEM_RID}) {
        reject([&](auto& api) { api.sourceFacts.integrityRid = rid; });
        reject([&](auto& api) { api.actualFacts.integrityRid = rid; }, true);
    }
    reject([](auto& api) { api.sourceFacts.sid = L"S-1-5-18"; });
    reject([](auto& api) { api.actualFacts.sid = L"S-1-5-18"; }, true);
    for (const auto session : {0U, 8U}) {
        reject([&](auto& api) { api.sourceFacts.sessionId = session; });
        reject([&](auto& api) { api.actualFacts.sessionId = session; }, true);
    }
    for (const bool child : {false, true}) {
        reject([&](auto& api) { (child ? api.actualFacts : api.sourceFacts).primary = false; }, child);
        reject([&](auto& api) { (child ? api.actualFacts : api.sourceFacts).elevated = true; }, child);
        reject([&](auto& api) { (child ? api.actualFacts : api.sourceFacts).restricted = true; }, child);
        reject([&](auto& api) { (child ? api.actualFacts : api.sourceFacts).appContainer = true; }, child);
    }
    reject([](auto& api) { api.profileLoaded = false; });
    reject([](auto& api) { api.environmentAvailable = false; });
    reject([](auto& api) { api.environmentBlock(L"C:\\Windows\\System32\\config\\systemprofile"); });
    reject([](auto& api) { api.environmentBlock(L"C:\\Users\\Fixture", L"C:\\Windows\\System32\\config\\systemprofile\\AppData\\Local"); });
    reject([](auto& api) { api.environmentBlock(L"C:\\Users\\Fixture", L"C:\\Users\\Fixture\\AppData\\Local", L""); });
    reject([](auto& api) { api.environmentBlock(L"C:\\Users\\Fixture", L"C:\\Users\\Fixture\\AppData\\Local", L"C:\\Users\\Fixture\\AppData\\Roaming", true); });
    reject([](auto& api) { api.alive = false; });
    reject([](auto& api) { api.sameAuthentication = false; }, true);
    reject([](auto& api) { api.createSucceeds = false; });
    reject([](auto& api) { api.sameTokenObject = true; }, true);
    reject([](auto& api) { api.repairSucceeds = false; }, true);
    reject([](auto& api) { api.effectiveProcessAccess = false; }, true);
    reject([](auto& api) { api.effectiveThreadAccess = false; }, true);
    reject([](auto& api) { api.effectiveTokenAccess = false; }, true);
    reject([](auto& api) { api.resumeSucceeds = false; }, true);
    std::cout << "PASS inert launch contract: exact medium primary non-elevated Explorer identity, loaded user profile, token environment, desktop/create parameters, suspended child verification and effective user process/thread/token access; "
        << refused << " negative cases; no native launch/profile/registry calls\n";
}
void jobSurvival(const std::wstring& stub) {
    const auto name = L"Local\\DevourInteractiveLaunch107." + std::to_wstring(GetCurrentProcessId()) + L"." + std::to_wstring(GetTickCount64());
    Shared shared(name, true);
    auto stop = event(name + L".stop");
    auto parentReady = event(name + L".parent-ready");
    auto workerReady = event(name + L".worker-ready");
    auto treeReady = event(name + L".tree-ready");
    auto helperReady = event(name + L".helper-ready");
    auto controlReady = event(name + L".control-ready");
    expect(stop.value && parentReady.value && workerReady.value && treeReady.value && helperReady.value && controlReady.value, "private fixture events create");
    const auto parent = create(stub, L"--leaf " + quote(name + L".parent-ready") + L" " + quote(name + L".stop"));
    Process parentProcess(parent.hProcess);
    Handle parentThread(parent.hThread);
    signaled(parentReady.value, "outside parent is a running valid image");
    Handle job(CreateJobObjectW(nullptr, nullptr));
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    expect(job.value && SetInformationJobObject(job.value, JobObjectExtendedLimitInformation, &limits, sizeof(limits)), "non-breakaway installer job configures");
    const auto creator = create(imagePath(), L"--job-worker " + quote(stub) + L" " + std::to_wstring(parent.dwProcessId) + L" " + quote(name), CREATE_SUSPENDED);
    Process creatorProcess(creator.hProcess);
    Handle creatorThread(creator.hThread);
    expect(AssignProcessToJobObject(job.value, creator.hProcess), "installer worker enters restrictive job before running");
    expect(ResumeThread(creator.hThread) != static_cast<DWORD>(-1), "installer worker resumes");
    const auto workerWait = WaitForSingleObject(workerReady.value, 10000U);
    if (workerWait != WAIT_OBJECT_0 || shared.value->workerError != ERROR_SUCCESS) {
        DWORD creatorExit = STILL_ACTIVE;
        GetExitCodeProcess(creator.hProcess, &creatorExit);
        throw std::runtime_error("installer worker launches desktop and control fixtures; wait=" +
            std::to_string(workerWait) + "; worker_stage=" + std::to_string(shared.value->workerStage) +
            "; worker_error=" + std::to_string(shared.value->workerError) +
            "; creator_exit=" + std::to_string(creatorExit) + "; diagnostic=" + shared.value->workerDiagnostic);
    }
    signaled(treeReady.value, "desktop fixture reports");
    expect(shared.value->error == ERROR_SUCCESS, "desktop fixture starts its valid helper");
    signaled(helperReady.value, "valid helper runs inside its own single-process job");
    signaled(controlReady.value, "control fixture runs inside installer job");
    Process desktop(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | PROCESS_TERMINATE, FALSE, shared.value->desktopProcess));
    Process helper(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | PROCESS_TERMINATE, FALSE, shared.value->helperProcess));
    Process control(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE | PROCESS_TERMINATE, FALSE, shared.value->controlProcess));
    expect(desktop.value && helper.value && control.value, "exact fixture process handles pin");
    expect(parentOf(shared.value->desktopProcess) == parent.dwProcessId, "desktop fixture has actual chosen desktop parent");
    expect(parentOf(shared.value->helperProcess) == shared.value->desktopProcess, "helper is a real desktop descendant");
    expect(shared.value->cleanEnvironment && shared.value->helperJobAssigned, "fresh environment and helper ACTIVE_PROCESS=1 job are preserved");
    BOOL inJob = FALSE;
    expect(IsProcessInJob(control.value, job.value, &inJob) && inJob, "ordinary launch control inherits installer job");
    expect(IsProcessInJob(desktop.value, job.value, &inJob) && !inJob, "desktop launch does not inherit installer job");
    expect(IsProcessInJob(helper.value, job.value, &inJob) && !inJob, "desktop helper does not inherit installer job");
    CloseHandle(job.value);
    job.value = nullptr;
    signaled(creatorProcess.value, "closing installer job kills installer creator");
    signaled(control.value, "closing installer job kills ordinary child control");
    expect(WaitForSingleObject(desktop.value, 300U) == WAIT_TIMEOUT, "desktop survives installer job closure");
    expect(WaitForSingleObject(helper.value, 300U) == WAIT_TIMEOUT, "real helper survives installer job closure");
    expect(SetEvent(stop.value), "fixture stop signals");
    signaled(desktop.value, "desktop exits cleanly");
    signaled(helper.value, "helper exits cleanly");
    signaled(parentProcess.value, "outside parent exits cleanly");
    DWORD exit{};
    expect(GetExitCodeProcess(desktop.value, &exit) && exit == 0U, "desktop image has a clean exit");
    expect(GetExitCodeProcess(helper.value, &exit) && exit == 0U, "valid helper image has a clean exit");
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    try {
        if (argc == 2 && std::wstring(argv[1]) == L"--inert-contract") { inertContract(); return 0; }
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
        if (argc == 5 && std::wstring(argv[1]) == L"--job-worker") return worker(argv[2], std::stoul(argv[3]), argv[4]);
        expect(argc == 2, "valid native stub path is required");
        policy();
        jobSurvival(argv[1]);
        std::cout << "PASS strict desktop identity policy; PRIVATE native job fixture uses synthetic medium admission facts only, actual parent/child user/session/IL/elevation and authentication preserved; child and ACTIVE_PROCESS=1 helper survive non-breakaway installer job closure; fresh user environment\n";
        return 0;
    } catch (const detail::Failure& failure) {
        std::cerr << "FAIL native launch win32=" << failure.error << '\n';
    } catch (const std::exception& error) { std::cerr << "FAIL " << error.what() << '\n'; }
    return 1;
}
