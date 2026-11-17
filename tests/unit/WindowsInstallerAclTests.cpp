// Native ACL admission against fresh owned filesystem fixtures only. This test
// never observes installed Devour, changes domain policy, or opens SCM/WFP.
#define DEVOUR_INSTALLER_ACL_TEST 1
#include "../../packaging/windows/WindowsInstallerAcl.h"
#include <array>
#include <filesystem>
#include <iostream>
#include <stdexcept>

namespace acl = devour::installer::acl;
namespace {
void expect(bool value, const char* message) {
    if (!value) throw std::runtime_error(std::string(message) + "; win32=" + std::to_string(GetLastError()));
}
struct Local {
    void* value{};
    ~Local() { if (value) LocalFree(value); }
};
struct Handle {
    HANDLE value{INVALID_HANDLE_VALUE};
    ~Handle() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
struct Fixture {
    std::filesystem::path path;
    Handle handle;
    Fixture() {
        std::array<wchar_t, 32768U> temporary{};
        const auto count = GetTempPathW(static_cast<DWORD>(temporary.size()), temporary.data());
        expect(count && count < temporary.size(), "scratch parent resolves");
        // The name is local to this process and exclusive creation refuses a
        // preexisting object. No recursive cleanup or arbitrary path is used.
        path = std::filesystem::path(temporary.data()) /
            (L"DevourAclFixture-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
        expect(path.is_absolute() && _wcsicmp(path.root_name().c_str(), L"W:") != 0 &&
            !path.native().starts_with(L"\\\\"), "scratch must be a writable local path outside read-only W drive");
        Local descriptor;
        expect(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1,
            reinterpret_cast<PSECURITY_DESCRIPTOR*>(&descriptor.value), nullptr) != FALSE, "private scratch descriptor parses");
        SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor.value, FALSE};
        expect(CreateDirectoryW(path.c_str(), &attributes) != FALSE, "fresh private scratch directory creates");
        handle.value = CreateFileW(path.c_str(), READ_CONTROL | WRITE_DAC | DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        expect(handle.value != INVALID_HANDLE_VALUE, "fresh scratch directory is retained");
    }
    ~Fixture() {
        // The held non-delete-shared directory cannot be replaced beneath the
        // test. Delete this exact empty object by handle; no tree is traversed.
        if (handle.value != INVALID_HANDLE_VALUE) {
            FILE_DISPOSITION_INFO remove{TRUE};
            SetFileInformationByHandle(handle.value, FileDispositionInfo, &remove, sizeof(remove));
        }
    }
    void apply(std::wstring_view rights, std::wstring_view sid, std::wstring_view flags = L"OICI") {
        const auto sddl = L"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;" +
            std::wstring(flags) + L";" + std::wstring(rights) + L";;;" + std::wstring(sid) + L")";
        Local descriptor;
        expect(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1,
            reinterpret_cast<PSECURITY_DESCRIPTOR*>(&descriptor.value), nullptr) != FALSE, "scratch DACL parses");
        PACL dacl{}; BOOL present{}, defaulted{};
        expect(GetSecurityDescriptorDacl(descriptor.value, &present, &dacl, &defaulted) != FALSE && present && dacl,
            "scratch DACL extracts");
        expect(SetSecurityInfo(handle.value, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS, "only scratch DACL changes");
    }
    acl::Result inspect(acl::Scope scope, const acl::Trust& trust) const {
        Local descriptor;
        expect(GetSecurityInfo(handle.value, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            nullptr, nullptr, nullptr, nullptr, reinterpret_cast<PSECURITY_DESCRIPTOR*>(&descriptor.value)) == ERROR_SUCCESS,
            "actual scratch descriptor reads");
        return acl::inspectSecurityDescriptor(descriptor.value, scope, false, trust);
    }
    void describe(const wchar_t* label) const {
        Local descriptor, text;
        expect(GetSecurityInfo(handle.value, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            nullptr, nullptr, nullptr, nullptr, reinterpret_cast<PSECURITY_DESCRIPTOR*>(&descriptor.value)) == ERROR_SUCCESS,
            "actual scratch shape descriptor reads");
        expect(ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor.value, SDDL_REVISION_1,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, reinterpret_cast<LPWSTR*>(&text.value), nullptr) != FALSE,
            "actual scratch shape serializes");
        const std::wstring sddl(static_cast<const wchar_t*>(text.value));
        expect(sddl.size() <= 4096U, "scratch shape output remains bounded");
        std::wcout << L"[ACL_SHAPE] " << label << L"; stored=" << sddl << L'\n';
    }
};
acl::Result inspect(std::wstring_view sddl, acl::Scope scope, const acl::Trust& trust, bool registry = false) {
    Local descriptor;
    expect(ConvertStringSecurityDescriptorToSecurityDescriptorW(std::wstring(sddl).c_str(), SDDL_REVISION_1,
        reinterpret_cast<PSECURITY_DESCRIPTOR*>(&descriptor.value), nullptr) != FALSE, "descriptor parses");
    return acl::inspectSecurityDescriptor(descriptor.value, scope, registry, trust);
}
}
int main() {
    try {
        Local domain;
        expect(ConvertStringSidToSidW(L"S-1-5-21-111-222-333", &domain.value) != FALSE, "synthetic joined-domain SID parses");
        const auto joined = acl::VerifiedSyntheticDomainSidProvider{domain.value}.observe();
        const acl::Trust unproved;
        Fixture fixture;
        fixture.apply(L"FA", L"S-1-5-21-111-222-333-512");
        expect(fixture.inspect(acl::Scope::Ancestor, joined).allowed,
            "real OICI FA domain512 ancestor admits OS-equivalent verified domain proof");
        expect(!fixture.inspect(acl::Scope::Ancestor, unproved).allowed,
            "RID512 without joined-domain proof refuses");
        expect(!fixture.inspect(acl::Scope::Own, joined).allowed,
            "verified domain512 never relaxes own Devour object");
        std::cout << "[PASS] real temporary OICI-FA domain512 DACL and strict own object\n";

        for (const auto* sid : {L"S-1-5-21-444-555-666-512", L"S-1-5-21-111-222-333-1001",
                L"S-1-5-21-111-222-333-519", L"S-1-5-32-545", L"S-1-5-11", L"S-1-1-0",
                L"S-1-5-4", L"S-1-15-2-111-222-333-444-555-666-777"}) {
            for (const auto* mask : {L"0x40000", L"0x80000", L"0x40", L"GA", L"FA"}) {
                fixture.apply(mask, sid);
                const auto refusal = fixture.inspect(acl::Scope::Ancestor, joined);
                expect(!refusal.allowed && refusal.sid == sid && refusal.mask != 0U,
                    "any untrusted SID with dangerous ancestor rights refuses with exact SID/mask");
                expect(!fixture.inspect(acl::Scope::VolumeRoot, joined).allowed,
                    "immutable-root scope cannot forgive dangerous DAC/owner/delete-child/generic rights");
            }
            // A filesystem may persist generic-write ACEs after applying its
            // generic mapping. Check the original generic bits with a genuine
            // Win32 parsed descriptor so the test does not assume persistence
            // of generic-mask syntax in a file's stored DACL.
            for (const auto* generic : {L"GW", L"GA"}) {
                const auto sddl=std::wstring(L"O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;")+
                    generic+L";;;"+sid+L")";
                expect(!inspect(sddl,acl::Scope::Ancestor,joined).allowed,
                    "raw generic-write/all ACE never receives ancestor exception");
            }
        }
        std::cout << "[PASS] arbitrary user/group/AppContainer SID dangerous rights matrix\n";

        const auto ownerOnly = inspect(L"O:S-1-5-21-444-555-666-1001G:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)",
            acl::Scope::Ancestor, joined);
        expect(!ownerOnly.allowed && ownerOnly.sid == L"S-1-5-21-444-555-666-1001" && ownerOnly.mask == WRITE_OWNER,
            "untrusted owner refuses even without a writable ACE");
        expect(inspect(L"O:S-1-5-21-111-222-333-512G:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)",
            acl::Scope::Ancestor, joined).allowed, "verified domain512 system owner admits");
        expect(!inspect(L"O:S-1-5-21-111-222-333-512G:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)",
            acl::Scope::Own, joined).allowed, "own object owner remains strict");
        fixture.apply(L"FA", L"S-1-3-0", L"OICIIO");
        fixture.describe(L"CREATOR_OWNER requested OICIIO-FA");
        expect(fixture.inspect(acl::Scope::Ancestor, joined).allowed,
            "CREATOR OWNER inherit-only cannot authorize the current ancestor");
        const auto rawCreatorOwner = inspect(L"O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;OICI;FA;;;CO)",
            acl::Scope::Ancestor, joined);
        expect(!rawCreatorOwner.allowed && rawCreatorOwner.sid == L"S-1-3-0" && rawCreatorOwner.mask == FILE_ALL_ACCESS,
            "raw effective CREATOR OWNER full control remains unsafe");
        fixture.apply(L"FA", L"S-1-3-0");
        fixture.describe(L"CREATOR_OWNER requested OICI-FA; Windows normalized readback");
        // SetSecurityInfo applies Windows inheritance/generic-SID mapping.
        // The BA-owned directory's actual descriptor can materialize the
        // trusted owner and retain an inherit-only placeholder. Input SDDL
        // does not prove that a raw effective CREATOR_OWNER ACE persisted.
        expect(fixture.inspect(acl::Scope::Ancestor, joined).allowed,
            "actual Windows-normalized CREATOR OWNER grant to the trusted owner admits");
        fixture.apply(L"0x116", L"S-1-5-32-545");
        expect(fixture.inspect(acl::Scope::Ancestor, joined).allowed,
            "standard ProgramData child creation baseline remains admissible");
        expect(!fixture.inspect(acl::Scope::Own, joined).allowed,
            "same standard shared directory is not a private own object");
        fixture.apply(L"0x10000", L"S-1-5-21-444-555-666-1001");
        expect(!fixture.inspect(acl::Scope::Ancestor, joined).allowed && fixture.inspect(acl::Scope::VolumeRoot, joined).allowed,
            "DELETE exception is confined to separately proved immutable volume-root scope");
        expect(inspect(L"O:BAG:SYD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KA;;;S-1-5-21-111-222-333-512)",
            acl::Scope::Ancestor, joined, true).allowed, "system ProfileList key accepts verified domain admin");
        expect(!inspect(L"O:BAG:SYD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KA;;;S-1-5-21-111-222-333-512)",
            acl::Scope::Own, joined, true).allowed, "Devour policy key stays strict");
        std::cout << "[PASS] owner policy, CREATOR OWNER inherit-only, ProgramData and root boundaries\n";

        const auto detail = acl::diagnostic(L"C:\\scratch\n" + std::wstring(5000U, L'x'), ownerOnly);
        expect(detail.size() <= 1536U && detail.find(L'\n') == std::wstring::npos &&
            detail.find(ownerOnly.sid) != std::wstring::npos && detail.find(L"mask=0x00080000") != std::wstring::npos,
            "bounded refusal detail retains path/SID/mask without record injection");
        expect(!acl::VerifiedSyntheticDomainSidProvider{}.observe().joinedDomainAdministratorsSid().size(),
            "missing test provider proof cannot invent domain trust");
        std::cout << "[PASS] bounded protected-log diagnostic and absent proof\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "[FAIL] " << error.what() << '\n';
        return 1;
    }
}
