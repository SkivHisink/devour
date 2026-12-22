#include "agent/windows/WindowsOfflineOwnerStop.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <memory>
#include <string>

namespace devour::agent {
namespace {

constexpr wchar_t AgentKey[] = L"SOFTWARE\\Devour\\VpnAgent";
constexpr wchar_t Mailboxes[] = L"OfflineOwnerStopV1";
constexpr wchar_t Request[] = L"Request";
constexpr wchar_t Value[] = L"Generation";
constexpr wchar_t SystemDescriptor[] = L"O:SYG:SYD:P(A;;KA;;;SY)(A;;KA;;;BA)";
constexpr auto RegistryView = KEY_WOW64_64KEY;
using Ticket = std::array<BYTE, protection::SessionId{}.size() + sizeof(std::uint64_t)>;
using Local = std::unique_ptr<void, decltype(&LocalFree)>;

struct Key final {
    HKEY value{};
    ~Key() { if (value) RegCloseKey(value); }
    Key() = default;
    Key(const Key&) = delete;
    Key& operator=(const Key&) = delete;
};

[[nodiscard]] bool ordinaryKey(HKEY key) noexcept
{
    // Opening the exact leaf without resolving links makes the source
    // visible. A writable request leaf cannot be changed into a link.
    return RegQueryValueExW(key, L"SymbolicLinkValue", nullptr, nullptr, nullptr, nullptr) == ERROR_FILE_NOT_FOUND;
}

[[nodiscard]] bool verifyKey(HKEY key, PSECURITY_DESCRIPTOR expected = nullptr) noexcept
{
    PSECURITY_DESCRIPTOR raw{};
    if (GetSecurityInfo(key, SE_REGISTRY_KEY, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            nullptr, nullptr, nullptr, nullptr, &raw) != ERROR_SUCCESS || !raw) return false;
    const Local descriptor(raw, LocalFree);
    PSID owner{};
    PACL acl{};
    BOOL present{}, defaulted{};
    if (!GetSecurityDescriptorOwner(raw, &owner, &defaulted) || !owner ||
        (!IsWellKnownSid(owner, WinLocalSystemSid) && !IsWellKnownSid(owner, WinBuiltinAdministratorsSid)) ||
        !GetSecurityDescriptorDacl(raw, &present, &acl, &defaulted) || !present || !acl || !IsValidAcl(acl)) return false;

    PACL expectedAcl{};
    if (expected) {
        SECURITY_DESCRIPTOR_CONTROL control{};
        DWORD revision{};
        if (!GetSecurityDescriptorControl(raw, &control, &revision) || !(control & SE_DACL_PROTECTED) ||
            !GetSecurityDescriptorDacl(expected, &present, &expectedAcl, &defaulted) || !present || !expectedAcl ||
            expectedAcl->AceCount != acl->AceCount) return false;
    }
    constexpr DWORD write = KEY_SET_VALUE | KEY_CREATE_SUB_KEY | KEY_CREATE_LINK | DELETE |
        WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;
    for (DWORD i = 0; i < acl->AceCount; ++i) {
        void* entry{};
        if (!GetAce(acl, i, &entry) || !entry) return false;
        const auto* header = static_cast<const ACE_HEADER*>(entry);
        if (expectedAcl) {
            void* required{};
            if (!GetAce(expectedAcl, i, &required) || !required ||
                header->AceSize != static_cast<const ACE_HEADER*>(required)->AceSize ||
                !std::equal(static_cast<const BYTE*>(entry), static_cast<const BYTE*>(entry) + header->AceSize,
                    static_cast<const BYTE*>(required))) return false;
            continue;
        }
        if (header->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE || header->AceSize < sizeof(ACCESS_ALLOWED_ACE)) return false;
        const auto* allowed = static_cast<const ACCESS_ALLOWED_ACE*>(entry);
        const auto sid = const_cast<DWORD*>(&allowed->SidStart);
        if (!IsValidSid(sid) || GetLengthSid(sid) > header->AceSize - offsetof(ACCESS_ALLOWED_ACE, SidStart)) return false;
        if ((allowed->Mask & write) && !IsWellKnownSid(sid, WinLocalSystemSid) &&
            !IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) return false;
    }
    return ordinaryKey(key);
}

[[nodiscard]] bool openKey(HKEY parent, const wchar_t* name, const std::wstring& sddl,
    const bool create, Key& key)
{
    PSECURITY_DESCRIPTOR raw{};
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &raw, nullptr)) return false;
    const Local descriptor(raw, LocalFree);
    constexpr auto access = KEY_READ | KEY_WRITE | RegistryView;
    const auto opened = RegOpenKeyExW(parent, name, REG_OPTION_OPEN_LINK, access, &key.value);
    if (opened == ERROR_FILE_NOT_FOUND && create) {
        SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), raw, FALSE};
        if (RegCreateKeyExW(parent, name, 0, nullptr, REG_OPTION_NON_VOLATILE, access, &attributes,
                &key.value, nullptr) != ERROR_SUCCESS) return false;
    } else if (opened != ERROR_SUCCESS) return false;
    return verifyKey(key.value, raw);
}

[[nodiscard]] bool scopedKeys(const std::string_view canonicalSid, const bool create, Key& scope, Key& request)
{
    const std::wstring sid(canonicalSid.begin(), canonicalSid.end());
    Key root, mailboxes;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, AgentKey, REG_OPTION_OPEN_LINK, KEY_READ | RegistryView, &root.value) != ERROR_SUCCESS ||
        !verifyKey(root.value) || !openKey(root.value, Mailboxes, SystemDescriptor, create, mailboxes)) return false;
    if (!openKey(mailboxes.value, sid.c_str(), std::wstring(SystemDescriptor) + L"(A;;0x1;;;" + sid + L")", create, scope))
        return false;
    // Query on the inbox lets the owner flush it synchronously. Neither
    // query nor set rights grant ACL changes, child creation or key deletion.
    return openKey(scope.value, Request, std::wstring(SystemDescriptor) + L"(A;;0x3;;;" + sid + L")", create, request);
}

[[nodiscard]] Ticket encode(const protection::Generation& generation) noexcept
{
    Ticket result{};
    const auto end = std::copy(generation.machineSessionId.begin(), generation.machineSessionId.end(), result.begin());
    for (std::size_t i = 0; i < sizeof(generation.value); ++i)
        end[i] = static_cast<BYTE>(generation.value >> (i * 8U));
    return result;
}

[[nodiscard]] std::optional<Ticket> readTicket(HKEY key) noexcept
{
    Ticket ticket{};
    DWORD type{}, size = static_cast<DWORD>(ticket.size());
    if (RegQueryValueExW(key, Value, nullptr, &type, ticket.data(), &size) != ERROR_SUCCESS ||
        type != REG_BINARY || size != ticket.size()) return std::nullopt;
    return ticket;
}

[[nodiscard]] bool writeTicket(HKEY key, const Ticket& ticket) noexcept
{
    return RegSetValueExW(key, Value, 0, REG_BINARY, ticket.data(), static_cast<DWORD>(ticket.size())) == ERROR_SUCCESS;
}

[[nodiscard]] std::optional<std::string_view> ownerSid(const WindowsClientUserPolicy& policy,
    const protection::JournalRecord& record)
{
    if (record.owner.authorizationEpoch != policy.epoch || policy.epoch == 0U || record.generation.value == 0U ||
        protection::isZeroSessionId(record.generation.machineSessionId)) return std::nullopt;
    for (const auto& sid : policy.allowedSids)
        if (isCanonicalWindowsUserSid(sid) && windowsUserPrincipalDigest(sid) == record.owner.principalDigest) return sid;
    return std::nullopt;
}

} // namespace

bool queueWindowsOfflineOwnerStop(const std::string_view canonicalSid) noexcept
{
    try {
        if (!isCanonicalWindowsUserSid(canonicalSid)) return false;
        const std::wstring sid(canonicalSid.begin(), canonicalSid.end());
        const auto scopePath = std::wstring(AgentKey) + L"\\" + Mailboxes + L"\\" + sid;
        const auto inbox = scopePath + L"\\" + Request;
        Key scope, request;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, scopePath.c_str(), REG_OPTION_OPEN_LINK,
                KEY_QUERY_VALUE | RegistryView, &scope.value) != ERROR_SUCCESS ||
            RegOpenKeyExW(HKEY_LOCAL_MACHINE, inbox.c_str(), REG_OPTION_OPEN_LINK,
                KEY_QUERY_VALUE | KEY_SET_VALUE | RegistryView, &request.value) != ERROR_SUCCESS) return false;
        const auto ticket = readTicket(scope.value);
        return ticket && writeTicket(request.value, *ticket) && RegFlushKey(request.value) == ERROR_SUCCESS;
    } catch (...) { return false; }
}

void publishWindowsOfflineOwnerStopScope(const WindowsClientUserPolicy& policy,
    const protection::JournalRecord& record) noexcept
{
    try {
        const auto sid = ownerSid(policy, record);
        if (!sid || record.phase == protection::ProtectionPhase::ReleasePreparing) return;
        Key scope, request;
        if (!scopedKeys(*sid, true, scope, request)) return;
        const auto ticket = encode(record.generation);
        if (readTicket(scope.value) != ticket) (void)writeTicket(scope.value, ticket);
    } catch (...) { }
}

std::optional<protection::Generation> readWindowsOfflineOwnerStop(const WindowsClientUserPolicy& policy,
    const protection::JournalRecord& record) noexcept
{
    try {
        const auto sid = ownerSid(policy, record);
        if (!sid) return std::nullopt;
        Key scope, request;
        if (!scopedKeys(*sid, false, scope, request)) return std::nullopt;
        const auto ticket = encode(record.generation);
        if (readTicket(scope.value) == ticket && readTicket(request.value) == ticket) return record.generation;
    } catch (...) { }
    return std::nullopt;
}

} // namespace devour::agent
