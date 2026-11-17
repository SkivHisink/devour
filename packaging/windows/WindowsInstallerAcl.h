#pragma once
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <ntsecapi.h>
#include <cstddef>
#include <cstring>
#include <cwchar>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::installer::acl {
enum class Scope { Own, Ancestor, VolumeRoot };
class Trust;
Trust observeTrust() noexcept;
#ifdef DEVOUR_INSTALLER_ACL_TEST
struct VerifiedSyntheticDomainSidProvider;
#endif
// A caller cannot turn an arbitrary RID-512 SID into machine trust. The only
// production constructor with domain evidence is the local LSA observation.
class Trust {
    std::wstring joinedDomainAdministratorsSid_;
    explicit Trust(std::wstring sid) : joinedDomainAdministratorsSid_(std::move(sid)) {}
    friend Trust observeTrust() noexcept;
#ifdef DEVOUR_INSTALLER_ACL_TEST
    friend struct VerifiedSyntheticDomainSidProvider;
#endif
public:
    Trust() = default;
    [[nodiscard]] const std::wstring& joinedDomainAdministratorsSid() const noexcept {
        return joinedDomainAdministratorsSid_;
    }
};
struct Result {
    bool allowed{false};
    std::wstring sid;
    DWORD mask{};
    const wchar_t* reason{L"InvalidSecurityDescriptor"};
};
inline std::wstring sidText(PSID sid) {
    LPWSTR raw{};
    if (!sid || !IsValidSid(sid) || !ConvertSidToStringSidW(sid, &raw)) return L"<invalid>";
    std::wstring result(raw); LocalFree(raw); return result;
}
inline bool sameSid(PSID sid, const std::wstring& text) noexcept {
    PSID expected{};
    if (!sid || !IsValidSid(sid) || !ConvertStringSidToSidW(text.c_str(), &expected)) return false;
    const bool same = EqualSid(sid, expected) != FALSE; LocalFree(expected); return same;
}
inline bool builtInTrusted(PSID sid) noexcept {
    return sid && IsValidSid(sid) && (IsWellKnownSid(sid, WinLocalSystemSid) ||
        IsWellKnownSid(sid, WinBuiltinAdministratorsSid) ||
        sameSid(sid, L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"));
}
inline bool trusted(PSID sid, Scope scope, const Trust& evidence) noexcept {
    if (builtInTrusted(sid)) return true;
    if (scope == Scope::Own) return false;
    return !evidence.joinedDomainAdministratorsSid().empty() &&
        sameSid(sid, evidence.joinedDomainAdministratorsSid());
}
inline bool accountDomainSid(PSID sid) noexcept {
    if (!sid || !IsValidSid(sid) || *GetSidSubAuthorityCount(sid) != 4U) return false;
    const SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
    return std::memcmp(GetSidIdentifierAuthority(sid), &nt, sizeof(nt)) == 0 && *GetSidSubAuthority(sid, 0U) == SECURITY_NT_NON_UNIQUE;
}
inline Trust observeTrust() noexcept {
    try {
        // A RID of 512 alone is not proof. Only the OS-proved joined domain SID
        // can establish Domain Admins; no account/group-name substring is used.
        LSA_OBJECT_ATTRIBUTES attributes{}; LSA_HANDLE policy{};
        attributes.Length = sizeof(attributes);
        if (LsaOpenPolicy(nullptr, &attributes, POLICY_VIEW_LOCAL_INFORMATION, &policy) != 0) return {};
        struct Policy { LSA_HANDLE value; ~Policy() { LsaClose(value); } } heldPolicy{policy};
        PPOLICY_DNS_DOMAIN_INFO domain{};
        if (LsaQueryInformationPolicy(policy, PolicyDnsDomainInformation,
                reinterpret_cast<void**>(&domain)) != 0 || !domain) return {};
        struct Domain { PPOLICY_DNS_DOMAIN_INFO value; ~Domain() { LsaFreeMemory(value); } } heldDomain{domain};
        // For a workgroup machine every field other than Name is null/zero.
        // This is local OS policy evidence, with no DC or account-name lookup.
        if (accountDomainSid(domain->Sid)) return Trust(sidText(domain->Sid) + L"-512");
    } catch (...) { /* Unproved identities remain untrusted. */ }
    return {};
}
#ifdef DEVOUR_INSTALLER_ACL_TEST
// Test-only replacement for the OS domain observation. It never joins a domain,
// changes local policy, or weakens production construction of Trust.
struct VerifiedSyntheticDomainSidProvider {
    PSID joinedDomainSid{};
    [[nodiscard]] Trust observe() const {
        return accountDomainSid(joinedDomainSid) ? Trust(sidText(joinedDomainSid) + L"-512") : Trust{};
    }
};
#endif
inline const Trust& systemTrust() { static const Trust value = observeTrust(); return value; }
inline Result inspectDescriptor(PSID owner, PACL dacl, Scope scope, bool registry = false,
    const Trust& evidence = systemTrust()) {
    if (!owner || !IsValidSid(owner)) return {false, L"<invalid>", WRITE_OWNER, L"InvalidOwner"};
    if (!trusted(owner, scope, evidence)) return {false, sidText(owner), WRITE_OWNER, L"UntrustedOwner"};
    if (!dacl || !IsValidAcl(dacl) || !dacl->AceCount) return {false, sidText(owner), GENERIC_ALL, L"MissingDacl"};
    for (DWORD i = 0U; i < dacl->AceCount; ++i) {
        void* raw{};
        if (!GetAce(dacl, i, &raw) || !raw) return {false, L"<invalid>", 0U, L"UnreadableAce"};
        const auto* head = static_cast<ACE_HEADER*>(raw);
        if (head->AceFlags & INHERIT_ONLY_ACE) continue;
        if (head->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (head->AceType != ACCESS_ALLOWED_ACE_TYPE || head->AceSize < sizeof(ACCESS_ALLOWED_ACE))
            return {false, L"<unsupported>", 0U, L"UnsupportedAce"};
        const auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
        auto* sid = const_cast<DWORD*>(&ace->SidStart);
        if (!IsValidSid(sid) || GetLengthSid(sid) > head->AceSize - offsetof(ACCESS_ALLOWED_ACE, SidStart))
            return {false, L"<invalid>", ace->Mask, L"InvalidAceSid"};
        if (trusted(sid, scope, evidence)) continue;
        DWORD mask = ace->Mask;
        GENERIC_MAPPING mapping = registry ? GENERIC_MAPPING{KEY_READ, KEY_WRITE, KEY_EXECUTE, KEY_ALL_ACCESS}
            : GENERIC_MAPPING{FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
        MapGenericMask(&mask, &mapping);
        // Keep the established Windows shared-directory exception: directory
        // child-creation and attribute bits cannot replace a retained existing
        // private child. Generic write/full access is never an exception. Own
        // Devour objects forbid all mutation bits; only a separately proved
        // immutable NTFS volume root may ignore DELETE on the root itself.
        const DWORD dangerous = registry ? KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_CREATE_LINK | DELETE | WRITE_DAC | WRITE_OWNER
            : WRITE_DAC | WRITE_OWNER | FILE_DELETE_CHILD |
                (scope == Scope::VolumeRoot ? 0U : DELETE) |
                (scope == Scope::Own ? FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES : 0U);
        if ((ace->Mask & (GENERIC_WRITE | GENERIC_ALL)) || (mask & dangerous))
            return {false, sidText(sid), ace->Mask, L"UntrustedWriteRights"};
    }
    return {true, {}, 0U, L"Allowed"};
}
inline Result inspectSecurityDescriptor(const void* raw, Scope scope, bool registry = false,
    const Trust& evidence = systemTrust()) {
    const auto descriptor = const_cast<void*>(raw);
    PSID owner{}; PACL dacl{}; BOOL present{}, defaulted{};
    if (!descriptor || !IsValidSecurityDescriptor(descriptor) ||
        !GetSecurityDescriptorOwner(descriptor, &owner, &defaulted) ||
        !GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) || !present)
        return {false, L"<invalid>", 0U, L"InvalidSecurityDescriptor"};
    return inspectDescriptor(owner, dacl, scope, registry, evidence);
}
inline std::wstring diagnosticText(std::wstring_view value, std::size_t cap) {
    std::wstring result(value.substr(0U, cap));
    for (auto& c : result) if (c < 32 || c == 127) c = L'_';
    if (value.size() > cap && result.size() >= 3U) result.replace(result.size() - 3U, 3U, L"...");
    return result;
}
inline std::wstring diagnostic(const std::wstring& path, const Result& result) {
    wchar_t mask[16]{}; swprintf_s(mask, L"0x%08lX", result.mask);
    return L"path=" + diagnosticText(path, 1024U) + L"; sid=" + diagnosticText(result.sid, 184U) +
        L"; mask=" + mask + L"; reason=" + diagnosticText(result.reason ? result.reason : L"Unknown", 64U);
}
} // namespace devour::installer::acl
