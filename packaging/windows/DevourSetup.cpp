// Sequential, offline bootstrap for the two independently packaged MSIs.
// The unsigned owner canary is identified by its published Setup.exe SHA-256.
// Appended hashes detect corrupt payloads; they do not authenticate an unsigned EXE.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <sddl.h>
#include <aclapi.h>
#include <shlobj.h>
#include <shellapi.h>
#include <msi.h>
#include <msiquery.h>
#include <array>
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <cwctype>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#include <utility>
#include <optional>
#include "OpenVpnLegacyAdmission.h"
#include "InteractiveUserLaunch.h"
#include "InstallerFailureAdvice.h"
#include "InstallerCleanupPolicy.h"
#include "WindowsMinimumBuild.h"
#include "WindowsInstallerAcl.h"
#include "SetupOpenVpnOwnership.h"

namespace {
constexpr char magic[16] = "DEVOUR.SETUP.v1";
constexpr std::uint64_t pinnedOpenVpnBytes = 5865472;
constexpr char pinnedOpenVpnSha[] = "20a9b2831cc3be26c250caf60891c230f3bf3e1e7bd6e17b4e182f166026377a";
constexpr wchar_t openVpnSigner[] = L"32BF9F103192726DAA416FEF348066E5F2D831CF";
constexpr wchar_t microsoftSigner[] = L"C774204049D25D30AF9AC2F116B3C1FB88EE00A4";
constexpr wchar_t version[] = L"0.4.5";
constexpr std::uint64_t maxStubBytes = 16ULL * 1024 * 1024;
constexpr std::uint64_t maxDevourBytes = 256ULL * 1024 * 1024;
constexpr DWORD msiWaitMilliseconds = 3U * 60U * 1000U;
constexpr DWORD msiLongWaitMilliseconds = 15U * 60U * 1000U;
constexpr unsigned msiCoreFileRetryLimit = 3U;
constexpr DWORD msiCoreFileRetryPauseMilliseconds = 2000U;
constexpr DWORD elevationWaitMilliseconds = 25U * 60U * 1000U;
#pragma pack(push, 1)
struct Footer {
    char magic[16]; std::uint32_t schema; std::uint32_t footerBytes;
    std::uint64_t stubBytes; std::uint64_t openVpnBytes; std::uint64_t devourBytes;
    unsigned char openVpnSha[32]; unsigned char devourSha[32]; unsigned char stubSha[32];
    char appVersion[32]; unsigned char reserved[16];
};
#pragma pack(pop)
static_assert(sizeof(Footer) == 192);
struct Handle {
    HANDLE value{INVALID_HANDLE_VALUE};
    explicit Handle(HANDLE h = INVALID_HANDLE_VALUE) : value(h) {}
    ~Handle() { if (value != INVALID_HANDLE_VALUE && value != nullptr) CloseHandle(value); }
    Handle(const Handle&) = delete; Handle& operator=(const Handle&) = delete;
};
[[noreturn]] void fail(const char* message) { throw std::runtime_error(message); }
struct SetupNativeFailure final : std::runtime_error {
    DWORD win32;
    SetupNativeFailure(std::string text, DWORD error) : std::runtime_error(std::move(text)), win32(error) {}
};
void check(bool value, const char* message) { if (!value) fail(message); }
std::string diagnosticPath(const std::filesystem::path& path) {
    const auto encoded = path.u8string();
    return std::string(reinterpret_cast<const char*>(encoded.data()), encoded.size());
}
// Diagnostic lookup only; this string is never used to admit or reopen a path.
std::filesystem::path handleDiagnosticPath(HANDLE handle) {
    std::vector<wchar_t> buffer(32768);
    const DWORD count = GetFinalPathNameByHandleW(handle, buffer.data(), static_cast<DWORD>(buffer.size()), FILE_NAME_NORMALIZED);
    return count && count < buffer.size() ? std::filesystem::path(std::wstring(buffer.data(), count)) : std::filesystem::path(L"<unresolved handle>");
}
std::string ioFailureText(const char* operation, DWORD error, const std::filesystem::path& path) {
    return std::string(operation) + "; win32=" + std::to_string(error) + "; path=" + diagnosticPath(path);
}
[[noreturn]] void failIo(const char* operation, DWORD error, const std::filesystem::path& path) {
    throw SetupNativeFailure(ioFailureText(operation, error, path), error ? error : ERROR_INVALID_DATA);
}
void checkIo(bool value, const char* operation, const std::filesystem::path& path) {
    if (!value) { const DWORD error = GetLastError(); failIo(operation, error, path); }
}
void checkIo(bool value, const char* operation, HANDLE handle) {
    if (!value) { const DWORD error = GetLastError(); failIo(operation, error, handleDiagnosticPath(handle)); }
}
void checkPath(bool value, const char* message, const std::filesystem::path& path) {
    if (!value) failIo(message, ERROR_SUCCESS, path); // Policy refusal, not a stale native error.
}
// Cloud Files tags describe stream hydration, not a different named file.
// Keep this exception at the unprivileged SOURCE boundary; staged code/MSIs
// still reject every reparse point and use protected owner/pin admission.
enum class SetupSourceKind { Refused, Regular, Cloud };
constexpr SetupSourceKind setupSourceKind(DWORD attributes, DWORD tag) noexcept {
    if (attributes & FILE_ATTRIBUTE_DIRECTORY) return SetupSourceKind::Refused;
    if (!(attributes & FILE_ATTRIBUTE_REPARSE_POINT)) return SetupSourceKind::Regular;
    constexpr DWORD cloudVariantMask = 0x0000F000U;
    return !IsReparseTagNameSurrogate(tag) &&
        (tag & ~cloudVariantMask) == IO_REPARSE_TAG_CLOUD
        ? SetupSourceKind::Cloud : SetupSourceKind::Refused;
}
bool sameSetupSourceObject(const FILE_ID_INFO& first, const FILE_ID_INFO& second) noexcept {
    return std::any_of(std::begin(first.FileId.Identifier), std::end(first.FileId.Identifier),
        [](unsigned char byte) { return byte != 0; }) &&
        first.VolumeSerialNumber == second.VolumeSerialNumber &&
        std::memcmp(first.FileId.Identifier, second.FileId.Identifier, sizeof(first.FileId.Identifier)) == 0;
}
HANDLE openSetupSource(const std::filesystem::path& path) {
    Handle metadata(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    checkIo(metadata.value != INVALID_HANDLE_VALUE, "CreateFileW(Setup source metadata)", path);
    FILE_ATTRIBUTE_TAG_INFO attributes{};
    checkIo(GetFileInformationByHandleEx(metadata.value, FileAttributeTagInfo, &attributes, sizeof(attributes)) != FALSE,
        "GetFileInformationByHandleEx(Setup source tag)", path);
    const auto kind = setupSourceKind(attributes.FileAttributes, attributes.ReparseTag);
    checkPath(kind != SetupSourceKind::Refused, "Setup source is a directory or an unsupported redirecting reparse point", path);
    if (kind == SetupSourceKind::Regular) return std::exchange(metadata.value, INVALID_HANDLE_VALUE);
    FILE_ID_INFO before{};
    checkIo(GetFileInformationByHandleEx(metadata.value, FileIdInfo, &before, sizeof(before)) != FALSE,
        "GetFileInformationByHandleEx(Cloud source identity)", path);
    // Opening the content normally lets Cloud Files supply/hydrate the bytes.
    // Both handles exclude writers and deletion; never verify a path then
    // release it before reopening or copy from a newly substituted object.
    Handle content(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    checkIo(content.value != INVALID_HANDLE_VALUE, "CreateFileW(Cloud source content)", path);
    FILE_ATTRIBUTE_TAG_INFO contentAttributes{}; FILE_ID_INFO after{};
    checkIo(GetFileInformationByHandleEx(content.value, FileAttributeTagInfo, &contentAttributes, sizeof(contentAttributes)) != FALSE,
        "GetFileInformationByHandleEx(Cloud content tag)", path);
    checkIo(GetFileInformationByHandleEx(content.value, FileIdInfo, &after, sizeof(after)) != FALSE,
        "GetFileInformationByHandleEx(Cloud content identity)", path);
    checkPath(setupSourceKind(contentAttributes.FileAttributes, contentAttributes.ReparseTag) != SetupSourceKind::Refused &&
        sameSetupSourceObject(before, after), "Cloud source content identity changed while opening", path);
    return std::exchange(content.value, INVALID_HANDLE_VALUE);
}
// Ownership is explicit: domain Object Creator policy may otherwise assign
// an elevated administrator's individual SID even under a protected parent.
constexpr wchar_t protectedFileSddl[] = L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
struct ProtectedFileSecurity {
    PSECURITY_DESCRIPTOR descriptor{};
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), nullptr, FALSE};
    explicit ProtectedFileSecurity(const std::filesystem::path& path) {
        checkIo(ConvertStringSecurityDescriptorToSecurityDescriptorW(protectedFileSddl,
            SDDL_REVISION_1, &descriptor, nullptr) != FALSE,
            "ConvertStringSecurityDescriptor(protected stage file)", path);
        attributes.lpSecurityDescriptor = descriptor;
    }
    ~ProtectedFileSecurity() { if (descriptor) LocalFree(descriptor); }
    ProtectedFileSecurity(const ProtectedFileSecurity&) = delete;
    ProtectedFileSecurity& operator=(const ProtectedFileSecurity&) = delete;
};
std::string hex(const unsigned char* bytes, std::size_t size) {
    constexpr char digits[] = "0123456789abcdef";
    std::string result; result.reserve(size * 2);
    for (std::size_t i = 0; i < size; ++i) { result += digits[bytes[i] >> 4]; result += digits[bytes[i] & 15]; }
    return result;
}
std::array<unsigned char, 32> hashRegion(HANDLE source, std::uint64_t offset, std::uint64_t count, HANDLE output = INVALID_HANDLE_VALUE) {
    BCRYPT_ALG_HANDLE algorithm{}; BCRYPT_HASH_HANDLE hash{};
    check(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0, "SHA-256 provider unavailable.");
    struct Cleanup { BCRYPT_ALG_HANDLE& a; BCRYPT_HASH_HANDLE& h; ~Cleanup() { if (h) BCryptDestroyHash(h); if (a) BCryptCloseAlgorithmProvider(a, 0); } } cleanup{algorithm, hash};
    check(BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0) >= 0, "SHA-256 initialization failed.");
    LARGE_INTEGER position{}; position.QuadPart = static_cast<LONGLONG>(offset);
    checkIo(SetFilePointerEx(source, position, nullptr, FILE_BEGIN) != FALSE, "SetFilePointerEx(package)", source);
    std::array<unsigned char, 64 * 1024> buffer{};
    while (count) {
        DWORD read{}; const auto wanted = static_cast<DWORD>(std::min<std::uint64_t>(count, buffer.size()));
        checkIo(ReadFile(source, buffer.data(), wanted, &read, nullptr) != FALSE, "ReadFile(package)", source);
        if (read != wanted) failIo("Truncated package", ERROR_SUCCESS, handleDiagnosticPath(source));
        check(BCryptHashData(hash, buffer.data(), read, 0) >= 0, "SHA-256 update failed.");
        if (output != INVALID_HANDLE_VALUE) {
            DWORD written{}; checkIo(WriteFile(output, buffer.data(), read, &written, nullptr) != FALSE, "WriteFile(extracted package)", output);
            if (written != read) failIo("Short package write", ERROR_SUCCESS, handleDiagnosticPath(output));
        }
        count -= read;
    }
    std::array<unsigned char, 32> result{};
    check(BCryptFinishHash(hash, result.data(), static_cast<ULONG>(result.size()), 0) >= 0, "SHA-256 finalization failed.");
    return result;
}
void validateFooter(const Footer& f, std::uint64_t fileBytes) {
    check(std::memcmp(f.magic, magic, sizeof(magic)) == 0 && f.schema == 1 && f.footerBytes == sizeof(Footer), "Unsupported or missing Setup payload.");
    check(f.stubBytes >= 1024 && f.stubBytes <= maxStubBytes && f.openVpnBytes == pinnedOpenVpnBytes && f.devourBytes >= 1024 && f.devourBytes <= maxDevourBytes, "Setup payload lengths are outside the accepted bounds.");
    check(fileBytes == f.stubBytes + f.openVpnBytes + f.devourBytes + sizeof(Footer), "Setup payload length mismatch.");
    check(hex(f.openVpnSha, 32) == pinnedOpenVpnSha, "Setup contains a different OpenVPN installer.");
    constexpr char wantedVersion[32] = "0.4.5";
    check(std::memcmp(f.appVersion, wantedVersion, sizeof(wantedVersion)) == 0 &&
          std::all_of(std::begin(f.reserved), std::end(f.reserved), [](unsigned char c) { return c == 0; }), "Unsupported Setup version or metadata.");
}
Footer readFooter(HANDLE source) {
    LARGE_INTEGER size{}; checkIo(GetFileSizeEx(source, &size) != FALSE, "GetFileSizeEx(Setup)", source);
    if (size.QuadPart < static_cast<LONGLONG>(sizeof(Footer))) failIo("Setup file is truncated", ERROR_SUCCESS, handleDiagnosticPath(source));
    LARGE_INTEGER where{}; where.QuadPart = -static_cast<LONGLONG>(sizeof(Footer));
    checkIo(SetFilePointerEx(source, where, nullptr, FILE_END) != FALSE, "SetFilePointerEx(Setup footer)", source);
    Footer footer{}; DWORD read{};
    checkIo(ReadFile(source, &footer, sizeof(footer), &read, nullptr) != FALSE, "ReadFile(Setup footer)", source);
    if (read != sizeof(footer)) failIo("Truncated Setup metadata", ERROR_SUCCESS, handleDiagnosticPath(source));
    validateFooter(footer, static_cast<std::uint64_t>(size.QuadPart));
    return footer;
}
bool trustedSid(PSID sid) {
    for (const auto* text : {L"S-1-5-18", L"S-1-5-32-544", L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}) {
        PSID expected{}; check(ConvertStringSidToSidW(text, &expected) != FALSE, "Cannot check file ownership.");
        const bool same = EqualSid(sid, expected) != FALSE; LocalFree(expected); if (same) return true;
    }
    return false;
}
void assertSafeDescriptor(PSID owner, PACL dacl, bool parentOnly = false, bool volumeRoot = false, const std::filesystem::path& path = {}) {
    namespace acl = devour::installer::acl;
    const auto result = acl::inspectDescriptor(owner, dacl,
        volumeRoot ? acl::Scope::VolumeRoot : parentOnly ? acl::Scope::Ancestor : acl::Scope::Own);
    if (!result.allowed) failIo(diagnosticPath(acl::diagnostic(path.wstring(), result)).c_str(), ERROR_ACCESS_DENIED, path);
}
void assertSafeHandle(HANDLE handle, bool parentOnly = false, bool volumeRoot = false) {
    const auto path = handleDiagnosticPath(handle);
    FILE_ATTRIBUTE_TAG_INFO attributes{};
    checkIo(GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &attributes, sizeof(attributes)) != FALSE, "GetFileInformationByHandleEx(privileged path)", path);
    checkPath(!(attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT), "A privileged path is a reparse point.", path);
    PSECURITY_DESCRIPTOR security{}; PSID owner{}; PACL dacl{};
    const DWORD securityError = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, nullptr, &dacl, nullptr, &security);
    if (securityError != ERROR_SUCCESS) failIo("GetSecurityInfo(privileged path)", securityError, path);
    struct Free { PSECURITY_DESCRIPTOR p; ~Free() { LocalFree(p); } } free{security};
    assertSafeDescriptor(owner, dacl, parentOnly, volumeRoot, path);
}
HANDLE openProtectedStageFile(const std::filesystem::path& path, DWORD access,
                              DWORD sharing, DWORD creation) {
    check(creation == CREATE_NEW || creation == OPEN_ALWAYS, "Unsafe stage file creation policy.");
    ProtectedFileSecurity security(path);
    Handle file(CreateFileW(path.c_str(), access, sharing, &security.attributes,
        creation, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    checkIo(file.value != INVALID_HANDLE_VALUE, "CreateFileW(protected stage file)", path);
    assertSafeHandle(file.value);
    const auto result = file.value; file.value = INVALID_HANDLE_VALUE;
    return result;
}
// Keep directory handles open without FILE_SHARE_DELETE until the operation ends.
struct SafeChain {
    std::vector<HANDLE> held;
    ~SafeChain() { for (const auto h : held) CloseHandle(h); }
    void retain(const std::filesystem::path& leaf, bool parentMayCreate = false) {
        std::vector<std::filesystem::path> chain;
        for (auto p = leaf; ; p = p.parent_path()) { chain.push_back(p); if (p == p.root_path()) break; }
        std::reverse(chain.begin(), chain.end());
        for (std::size_t i = 0; i < chain.size(); ++i) {
            const HANDLE handle = CreateFileW(chain[i].c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
            checkIo(handle != INVALID_HANDLE_VALUE, "CreateFileW(privileged directory)", chain[i]); held.push_back(handle);
            const bool root = i == 0;
            if (root) checkPath(chain[i].wstring().size() == 3 && GetDriveTypeW(chain[i].c_str()) == DRIVE_FIXED, "Setup requires a local fixed volume.", chain[i]);
            // Every Windows-owned directory before the product namespace is a
            // shared ancestor. Product directories retain the strict policy.
            bool product = false;
            for (std::size_t j = 0; j <= i; ++j) {
                const auto part = chain[j].filename().wstring();
                if (_wcsicmp(part.c_str(), L"Devour") == 0 || _wcsicmp(part.c_str(), L"DevourAgent") == 0 ||
                    part.starts_with(L"DevourSetup-")) product = true;
            }
            assertSafeHandle(handle, !product || (parentMayCreate && i + 1 == chain.size()), root);
        }
    }
};
std::filesystem::path knownFolder(REFKNOWNFOLDERID id);
void removeStagedPayload(const std::filesystem::path& payload) noexcept {
    try {
        Handle file(CreateFileW(payload.c_str(), DELETE | READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (file.value == INVALID_HANDLE_VALUE) return;
        assertSafeHandle(file.value); FILE_ATTRIBUTE_TAG_INFO tag{};
        if (!GetFileInformationByHandleEx(file.value, FileAttributeTagInfo, &tag, sizeof(tag)) ||
            (tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY)) return;
        FILE_DISPOSITION_INFO remove{TRUE};
        SetFileInformationByHandle(file.value, FileDispositionInfo, &remove, sizeof(remove));
    } catch (...) { /* A locked/quarantined own payload is retried by a later Setup. */ }
}
// Only the destination has to be a trusted path. The running Setup input can be
// in Downloads or another user-writable directory: its bytes are held against
// writes/deletion, bounded and verified before copying. Extracted MSI children
// are executed only from the protected destination after elevation.
struct ProtectedStage {
    SafeChain parents;
    Handle directory;
    std::filesystem::path path;
    std::vector<std::filesystem::path> payloads;
    ~ProtectedStage() {
        // Only files created by this attempt, after the synchronous MSI call
        // has returned (including rollback). Never sweep another installer's
        // stage, vendor installation, logs or an unrecognised child.
        for (const auto& payload : payloads) removeStagedPayload(payload);
    }
    void create() {
        const auto programData = knownFolder(FOLDERID_ProgramData);
        // ProgramData legitimately permits creating unrelated child directories.
        // Retain this checked parent once; do not later treat it as a strict leaf
        // while walking the newly protected child (the 0.3.54 regression).
        parents.retain(programData, true);
        GUID identifier{}; check(SUCCEEDED(CoCreateGuid(&identifier)), "Cannot create a private staging identifier.");
        wchar_t guid[40]{}; check(StringFromGUID2(identifier, guid, 40) != 0, "Cannot encode a private staging identifier.");
        path = programData / (L"DevourSetup-" + std::wstring(guid));
        PSECURITY_DESCRIPTOR descriptor{};
        checkIo(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1, &descriptor, nullptr) != FALSE, "ConvertStringSecurityDescriptor(protected stage)", path);
        SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
        const BOOL created = CreateDirectoryW(path.c_str(), &attributes);
        const DWORD createError = created ? ERROR_SUCCESS : GetLastError(); LocalFree(descriptor);
        if (!created) failIo("CreateDirectoryW(protected stage)", createError, path);
        // CREATE_NEW semantics above refuse an existing attacker-created name.
        // Parent and child handles deny deletion/replacement for the whole run.
        directory.value = CreateFileW(path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        checkIo(directory.value != INVALID_HANDLE_VALUE, "CreateFileW(protected stage)", path);
        assertSafeHandle(directory.value);
    }
};
void verifySigner(const std::wstring& path, const wchar_t* expected) {
    WINTRUST_FILE_INFO file{sizeof(file)}; file.pcwszFilePath = path.c_str();
    WINTRUST_DATA data{sizeof(data)}; data.dwUIChoice = WTD_UI_NONE; data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE; data.pFile = &file; data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const LONG status = WinVerifyTrust(nullptr, &policy, &data);
    std::wstring thumbprint;
    DWORD certificateError = ERROR_SUCCESS;
    if (status == ERROR_SUCCESS) {
        const auto* provider = WTHelperProvDataFromStateData(data.hWVTStateData);
        auto* signer = provider ? WTHelperGetProvSignerFromChain(const_cast<CRYPT_PROVIDER_DATA*>(provider), 0, FALSE, 0) : nullptr;
        const auto* certificate = signer && signer->csCertChain ? signer->pasCertChain[0].pCert : nullptr;
        unsigned char thumb[20]{}; DWORD count = sizeof(thumb);
        const BOOL propertyRead = certificate ? CertGetCertificateContextProperty(certificate, CERT_SHA1_HASH_PROP_ID, thumb, &count) : FALSE;
        if (certificate && !propertyRead) certificateError = GetLastError();
        if (propertyRead && count == sizeof(thumb)) {
            const auto encoded = hex(thumb, sizeof(thumb)); thumbprint.assign(encoded.begin(), encoded.end());
            std::transform(thumbprint.begin(), thumbprint.end(), thumbprint.begin(), [](wchar_t c) { return static_cast<wchar_t>(towupper(c)); });
        }
    }
    data.dwStateAction = WTD_STATEACTION_CLOSE; WinVerifyTrust(nullptr, &policy, &data);
    if (certificateError != ERROR_SUCCESS) failIo("CertGetCertificateContextProperty(OpenVPN signer)", certificateError, path);
    checkPath(status == ERROR_SUCCESS && thumbprint == expected,
        ("Authenticode signature or pinned signer is invalid; offline status=" + std::to_string(status)).c_str(), path);
}
struct RuntimePin { const wchar_t* name; std::uint64_t bytes; const char* sha; const wchar_t* signer; };
constexpr RuntimePin runtimePins[] = {
    {L"openvpn.exe", 1069488, "49ff9582d272bc72f39dab8d34e092508d6900557c6d5309c118b26b7033394f", openVpnSigner},
    {L"libcrypto-3-x64.dll", 5344688, "b79db220a4c4f02600935f993a68e34c5622eea9bc9137a15c4c23be9d3f1dd0", openVpnSigner},
    {L"libssl-3-x64.dll", 882608, "fd2926e5624f2ebf8da8d3cb4ac00ec8b3c833ac802412f5a37fd9a93f0436d4", openVpnSigner},
    {L"libpkcs11-helper-1.dll", 112048, "34026667c0f68611b5dd1207d6802ac3c7b1d22e5246e8d856a940df9ac4f841", openVpnSigner},
    {L"vcruntime140.dll", 97152, "c51c64dfb7c445ecf0001f69c27e13299ddcfba0780efa72b866a7487b7491c7", microsoftSigner},
    {L"tapctl.exe", 46512, "adee02ce2a8f19d0f0efc55048b2e0670b4def8b49ca2b930ee30da314961713", openVpnSigner},
};
std::filesystem::path knownFolder(REFKNOWNFOLDERID id) {
    PWSTR path{}; check(SUCCEEDED(SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, nullptr, &path)), "Cannot resolve Windows installation folders.");
    const std::filesystem::path result(path); CoTaskMemFree(path); return result;
}
bool runtimeReady(SafeChain& held, bool required) {
    const auto programFiles = knownFolder(FOLDERID_ProgramFiles);
    held.retain(programFiles);
    const auto root = programFiles / L"OpenVPN";
    const DWORD rootAttributes = GetFileAttributesW(root.c_str());
    if (rootAttributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD error = GetLastError();
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND) failIo("GetFileAttributesW(OpenVPN)", error, root);
        if (required) failIo("OpenVPN installation did not publish the expected runtime", error, root);
        return false;
    }
    held.retain(root / L"bin");
    for (const auto& pin : runtimePins) {
        const auto path = root / L"bin" / pin.name;
        Handle file(CreateFileW(path.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        const auto openError = file.value == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
        if (file.value == INVALID_HANDLE_VALUE) failIo("CreateFileW(OpenVPN runtime); existing shared product retained", openError, path);
        assertSafeHandle(file.value);
        LARGE_INTEGER size{}; checkIo(GetFileSizeEx(file.value, &size) != FALSE, "GetFileSizeEx(OpenVPN runtime)", path);
        if (static_cast<std::uint64_t>(size.QuadPart) != pin.bytes || hex(hashRegion(file.value, 0, pin.bytes).data(), 32) != pin.sha)
            failIo("OpenVPN runtime differs from pinned bytes/SHA-256; ownership proof required before upgrade", ERROR_REVISION_MISMATCH, path);
        verifySigner(path.wstring(), pin.signer);
    }
    return true;
}
bool canonicalMsiGuid(const std::wstring& value) {
    GUID parsed{}; wchar_t text[40]{};
    return value.size() == 38U && SUCCEEDED(CLSIDFromString(value.c_str(), &parsed)) &&
        StringFromGUID2(parsed, text, 40) == 39 && _wcsicmp(value.c_str(), text) == 0;
}
std::wstring msiIdentityValue(const std::filesystem::path& path, const std::wstring& query) {
    MSIHANDLE database{}, view{}, record{};
    struct Close { MSIHANDLE& value; ~Close() { if (value) MsiCloseHandle(value); } } db{database}, rows{view}, row{record};
    check(MsiOpenDatabaseW(path.c_str(), MSIDBOPEN_READONLY, &database) == ERROR_SUCCESS &&
        MsiDatabaseOpenViewW(database, query.c_str(), &view) == ERROR_SUCCESS && MsiViewExecute(view, 0) == ERROR_SUCCESS &&
        MsiViewFetch(view, &record) == ERROR_SUCCESS, "Cannot read verified vendor MSI identity.");
    wchar_t text[128]{}; DWORD size = 128U;
    check(MsiRecordGetStringW(record, 1U, text, &size) == ERROR_SUCCESS && size > 0U && size < 128U,
        "Invalid verified vendor MSI identity.");
    return std::wstring(text, size);
}
std::wstring msiProperty(const std::filesystem::path& path, const wchar_t* property) {
    return msiIdentityValue(path, L"SELECT `Value` FROM `Property` WHERE `Property`='" + std::wstring(property) + L"'");
}
void assertSingleOpenVpnUpgradeFamily(const std::filesystem::path& path, const std::wstring& expected) {
    MSIHANDLE database{}, view{}, record{};
    struct Close { MSIHANDLE& value; ~Close() { if (value) MsiCloseHandle(value); } } db{database}, rows{view}, row{record};
    check(MsiOpenDatabaseW(path.c_str(), MSIDBOPEN_READONLY, &database) == ERROR_SUCCESS &&
        MsiDatabaseOpenViewW(database, L"SELECT `UpgradeCode` FROM `Upgrade`", &view) == ERROR_SUCCESS &&
        MsiViewExecute(view, 0U) == ERROR_SUCCESS, "Cannot prove vendor MSI upgrade scope.");
    for (unsigned index = 0U; index < 256U; ++index) {
        const auto status = MsiViewFetch(view, &record);
        if (status == ERROR_NO_MORE_ITEMS) { check(index > 0U, "Vendor MSI has no audited upgrade family."); return; }
        check(status == ERROR_SUCCESS, "Cannot enumerate vendor MSI upgrade scope.");
        wchar_t family[39]{}; DWORD size = 39U;
        check(MsiRecordGetStringW(record, 1U, family, &size) == ERROR_SUCCESS && size == 38U &&
            _wcsicmp(family, expected.c_str()) == 0, "Vendor MSI can affect another unaudited product family; existing products retained.");
        MsiCloseHandle(record); record = 0U;
    }
    fail("Vendor MSI upgrade scope exceeds the bounded inventory.");
}
devour::setup::OpenVpnMsiIdentity openVpnMsiIdentity(const std::filesystem::path& path) {
    devour::setup::OpenVpnMsiIdentity result{msiProperty(path, L"ProductCode"), msiProperty(path, L"UpgradeCode"), msiProperty(path, L"ProductVersion"),
        msiIdentityValue(path, L"SELECT `Component`.`ComponentId` FROM `Component`, `File` WHERE `File`.`File`='bin.openvpn.exe' AND `File`.`Component_`=`Component`.`Component`")};
    check(canonicalMsiGuid(result.product) && canonicalMsiGuid(result.upgrade) && canonicalMsiGuid(result.mainExecutableComponent),
        "Verified vendor MSI has invalid ProductCode/UpgradeCode/main executable component.");
    std::transform(result.product.begin(), result.product.end(), result.product.begin(), towupper);
    std::transform(result.upgrade.begin(), result.upgrade.end(), result.upgrade.begin(), towupper);
    assertSingleOpenVpnUpgradeFamily(path, result.upgrade);
    return result;
}
struct OpenVpnReceipt {
    devour::setup::OpenVpnMsiIdentity identity;
    std::wstring installRoot;
};
constexpr wchar_t openVpnReceiptKey[] = L"SOFTWARE\\Devour\\SetupOpenVpnOwnershipV1";
struct RegistryKey { HKEY value{}; ~RegistryKey() { if (value) RegCloseKey(value); } };
void assertProtectedRegistryKey(HKEY key, const std::wstring& path,
    devour::installer::acl::Scope scope = devour::installer::acl::Scope::Own) {
    PSECURITY_DESCRIPTOR descriptor{}; PSID owner{}; PACL dacl{};
    const auto error = GetSecurityInfo(key, SE_REGISTRY_KEY, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, nullptr, &dacl, nullptr, &descriptor);
    if (error != ERROR_SUCCESS) failIo("GetSecurityInfo(OpenVPN ownership registry)", error, path);
    struct Free { PSECURITY_DESCRIPTOR value; ~Free() { LocalFree(value); } } free{descriptor};
    const auto result = devour::installer::acl::inspectDescriptor(owner, dacl, scope, true);
    if (!result.allowed) failIo(diagnosticPath(devour::installer::acl::diagnostic(path, result)).c_str(), ERROR_ACCESS_DENIED, path);
}
std::wstring receiptValue(HKEY key, const wchar_t* name) {
    wchar_t value[1024]{}; DWORD bytes = sizeof(value), type{};
    const auto status = RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<BYTE*>(value), &bytes);
    check(status == ERROR_SUCCESS && type == REG_SZ && bytes >= sizeof(wchar_t) && bytes <= sizeof(value) &&
        bytes % sizeof(wchar_t) == 0U && value[bytes / sizeof(wchar_t) - 1U] == L'\0', "Invalid protected OpenVPN ownership receipt.");
    const std::wstring result(value, bytes / sizeof(wchar_t) - 1U);
    check(result.find(L'\0') == result.npos, "Embedded null in OpenVPN ownership receipt.");
    return result;
}
std::optional<OpenVpnReceipt> readOpenVpnReceipt() {
    RegistryKey parent;
    const auto parentStatus = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Devour", 0U, KEY_READ | READ_CONTROL | KEY_WOW64_64KEY, &parent.value);
    if (parentStatus == ERROR_FILE_NOT_FOUND || parentStatus == ERROR_PATH_NOT_FOUND) return std::nullopt;
    if (parentStatus != ERROR_SUCCESS) failIo("RegOpenKeyExW(OpenVPN receipt parent)", parentStatus, L"HKLM\\SOFTWARE\\Devour");
    assertProtectedRegistryKey(parent.value, L"HKLM\\SOFTWARE\\Devour");
    RegistryKey key;
    const auto status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, openVpnReceiptKey, 0U, KEY_READ | READ_CONTROL | KEY_WOW64_64KEY, &key.value);
    if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) return std::nullopt;
    if (status != ERROR_SUCCESS) failIo("RegOpenKeyExW(OpenVPN ownership receipt)", status, openVpnReceiptKey);
    assertProtectedRegistryKey(key.value, openVpnReceiptKey);
    check(receiptValue(key.value, L"Magic") == L"RBSETUPOVPN1", "Unknown OpenVPN ownership receipt.");
    OpenVpnReceipt result{{receiptValue(key.value, L"ProductCode"), receiptValue(key.value, L"UpgradeCode"),
        receiptValue(key.value, L"ProductVersion"), receiptValue(key.value, L"MainExecutableComponent")}, receiptValue(key.value, L"InstallRoot")};
    check(canonicalMsiGuid(result.identity.product) && canonicalMsiGuid(result.identity.upgrade) &&
        canonicalMsiGuid(result.identity.mainExecutableComponent), "Invalid OpenVPN ownership receipt GUID.");
    return result;
}
std::wstring machineProductInfo(const std::wstring& product, const wchar_t* property) {
    wchar_t value[1024]{}; DWORD size = 1024U;
    if (MsiGetProductInfoExW(product.c_str(), nullptr, MSIINSTALLCONTEXT_MACHINE, property, value, &size) != ERROR_SUCCESS || size >= 1024U) return {};
    return std::wstring(value, size);
}
bool openVpnReceiptAuthorizesUpgrade(const OpenVpnReceipt& receipt, const devour::setup::OpenVpnMsiIdentity& incoming) {
    bool complete = false; std::vector<std::wstring> products;
    for (DWORD index = 0U; index < 256U; ++index) {
        wchar_t product[39]{};
        const auto status = MsiEnumRelatedProductsW(incoming.upgrade.c_str(), 0U, index, product);
        if (status == ERROR_NO_MORE_ITEMS) { complete = true; break; }
        if (status != ERROR_SUCCESS) return false;
        products.emplace_back(product);
    }
    const auto root = (knownFolder(FOLDERID_ProgramFiles) / L"OpenVPN").lexically_normal();
    // The pinned vendor MSI does not publish ARPINSTALLLOCATION. Prove the
    // registered executable through its actual per-machine component instead.
    wchar_t componentPath[32768]{}; DWORD pathSize = 32768U;
    const auto componentState = MsiGetComponentPathExW(receipt.identity.product.c_str(), receipt.identity.mainExecutableComponent.c_str(),
        nullptr, MSIINSTALLCONTEXT_MACHINE, componentPath, &pathSize);
    const auto expectedExecutable = root / L"bin" / L"openvpn.exe";
    const auto state = machineProductInfo(receipt.identity.product, INSTALLPROPERTY_PRODUCTSTATE);
    const auto installedVersion = machineProductInfo(receipt.identity.product, INSTALLPROPERTY_VERSIONSTRING);
    return devour::setup::mayUpgradeOwnedOpenVpn({true, state == L"5" && installedVersion == receipt.identity.version,
        complete && devour::setup::onlyOwnedRelatedOpenVpnProducts(products, receipt.identity.product),
        _wcsicmp(root.c_str(), receipt.installRoot.c_str()) == 0 && componentState == INSTALLSTATE_LOCAL &&
            pathSize < 32768U && _wcsicmp(expectedExecutable.c_str(), componentPath) == 0,
        receipt.identity.product, receipt.identity.upgrade}, incoming);
}
bool relatedOpenVpnProductExists(const devour::setup::OpenVpnMsiIdentity& incoming) {
    wchar_t product[39]{};
    const auto status = MsiEnumRelatedProductsW(incoming.upgrade.c_str(), 0U, 0U, product);
    check(status == ERROR_SUCCESS || status == ERROR_NO_MORE_ITEMS, "Cannot prove absence of an existing vendor MSI product.");
    return status == ERROR_SUCCESS;
}
void writeOpenVpnReceipt(const devour::setup::OpenVpnMsiIdentity& identity) {
    // Only this Setup's successful vendor MSI execution can create ownership.
    // Merely adopting an already present pinned runtime never claims it.
    check(machineProductInfo(identity.product, INSTALLPROPERTY_PRODUCTSTATE) == L"5", "Vendor MSI did not publish its per-machine ProductCode.");
    PSECURITY_DESCRIPTOR descriptor{};
    check(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"O:BAG:BAD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)",
        SDDL_REVISION_1, &descriptor, nullptr) != FALSE, "Cannot create protected OpenVPN ownership security.");
    struct Free { PSECURITY_DESCRIPTOR value; ~Free() { LocalFree(value); } } free{descriptor};
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE}; RegistryKey key; DWORD disposition{};
    RegistryKey software, parent;
    const auto softwareStatus = RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE", 0U, KEY_READ | READ_CONTROL | KEY_WOW64_64KEY, &software.value);
    if (softwareStatus != ERROR_SUCCESS) failIo("RegOpenKeyExW(Software receipt ancestor)", softwareStatus, L"HKLM\\SOFTWARE");
    assertProtectedRegistryKey(software.value, L"HKLM\\SOFTWARE", devour::installer::acl::Scope::Ancestor);
    const auto parentStatus = RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Devour", 0U, nullptr, REG_OPTION_NON_VOLATILE,
        KEY_READ | KEY_CREATE_SUB_KEY | READ_CONTROL | KEY_WOW64_64KEY, &attributes, &parent.value, &disposition);
    if (parentStatus != ERROR_SUCCESS) failIo("RegCreateKeyExW(OpenVPN receipt parent)", parentStatus, L"HKLM\\SOFTWARE\\Devour");
    assertProtectedRegistryKey(parent.value, L"HKLM\\SOFTWARE\\Devour");
    const auto status = RegCreateKeyExW(HKEY_LOCAL_MACHINE, openVpnReceiptKey, 0U, nullptr, REG_OPTION_NON_VOLATILE,
        KEY_READ | KEY_SET_VALUE | READ_CONTROL | KEY_WOW64_64KEY, &attributes, &key.value, &disposition);
    if (status != ERROR_SUCCESS) failIo("RegCreateKeyExW(OpenVPN ownership receipt)", status, openVpnReceiptKey);
    assertProtectedRegistryKey(key.value, openVpnReceiptKey);
    const auto invalidated = RegDeleteValueW(key.value, L"Magic");
    check(invalidated == ERROR_SUCCESS || invalidated == ERROR_FILE_NOT_FOUND, "Cannot invalidate the prior OpenVPN ownership receipt.");
    const auto set = [&](const wchar_t* name, const std::wstring& value) {
        const auto error = RegSetValueExW(key.value, name, 0U, REG_SZ, reinterpret_cast<const BYTE*>(value.c_str()),
            static_cast<DWORD>((value.size() + 1U) * sizeof(wchar_t)));
        if (error != ERROR_SUCCESS) failIo("RegSetValueExW(OpenVPN ownership receipt)", error, openVpnReceiptKey);
    };
    set(L"ProductCode", identity.product); set(L"UpgradeCode", identity.upgrade); set(L"ProductVersion", identity.version);
    set(L"MainExecutableComponent", identity.mainExecutableComponent);
    set(L"InstallRoot", (knownFolder(FOLDERID_ProgramFiles) / L"OpenVPN").wstring());
    set(L"Magic", L"RBSETUPOVPN1"); // Publish validity last; incomplete records refuse upgrades.
    check(RegFlushKey(key.value) == ERROR_SUCCESS, "Cannot flush protected OpenVPN ownership receipt.");
}
void assertNoLegacyNsisOpenVpn() {
    // The vendor MSI can remove an NSIS installation even when it lives on
    // another drive. Never infer absence from ProgramFiles\OpenVPN alone.
    const auto legacy = devour::setup::inspectLegacyOpenVpnMarker();
    if (legacy.error != ERROR_SUCCESS) failIo("RegOpenKeyExW(OpenVPN NSIS marker; existing product retained)",
        static_cast<DWORD>(legacy.error), legacy.registry64 ? L"HKLM64\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\OpenVPN"
                                                          : L"HKLM32\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\OpenVPN");
    if (legacy.present) {
        fail(legacy.registry64
            ? "Existing foreign NSIS OpenVPN retained (HKLM64 Uninstall\\OpenVPN); Devour OpenVPN component skipped; no vendor MSI was started."
            : "Existing foreign NSIS OpenVPN retained (HKLM32 Uninstall\\OpenVPN); Devour OpenVPN component skipped; no vendor MSI was started.");
    }
}
bool individualSid(const std::wstring& value) {
    if (value.size() < 16 || value.size() > 184 || !std::all_of(value.begin(), value.end(), [](wchar_t c) { return c == L'S' || c == L'-' || (c >= L'0' && c <= L'9'); })) return false;
    PSID raw{}; if (!ConvertStringSidToSidW(value.c_str(), &raw)) return false;
    LPWSTR canonical{}; bool ok = ConvertSidToStringSidW(raw, &canonical) && value == canonical && *GetSidSubAuthorityCount(raw) == 5;
    const auto* authority = GetSidIdentifierAuthority(raw);
    for (std::size_t i = 0; i < 5; ++i) ok = ok && authority->Value[i] == 0;
    ok = ok && ((authority->Value[5] == 5 && *GetSidSubAuthority(raw, 0) == 21) || (authority->Value[5] == 12 && *GetSidSubAuthority(raw, 0) == 1));
    if (canonical) LocalFree(canonical); LocalFree(raw); return ok;
}
std::wstring currentUserSid() {
    Handle token; check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value) != FALSE, "Cannot identify the initiating desktop user.");
    DWORD size{}; GetTokenInformation(token.value, TokenUser, nullptr, 0, &size);
    std::vector<unsigned char> buffer(size); check(GetTokenInformation(token.value, TokenUser, buffer.data(), size, &size) != FALSE, "Cannot read the initiating user token.");
    LPWSTR text{}; check(ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid, &text) != FALSE, "Cannot encode the initiating user SID.");
    const std::wstring result(text); LocalFree(text); check(individualSid(result), "Run Setup as the intended individual desktop user."); return result;
}
bool elevated() {
    Handle token; check(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token.value) != FALSE, "Cannot inspect elevation.");
    TOKEN_ELEVATION state{}; DWORD size{};
    check(GetTokenInformation(token.value, TokenElevation, &state, sizeof(state), &size) != FALSE, "Cannot inspect elevation."); return state.TokenIsElevated != 0;
}
bool interactiveRecipientTokenAllowed(const devour::setup::InteractiveLaunchTokenFacts& facts, DWORD session) {
    // Identifying the installation recipient grants no GUI launch authority.
    // Setup may still install on an elevated desktop; the optional GUI broker
    // independently requires a real medium, non-elevated Explorer token.
    return individualSid(facts.sid) && session != 0U && facts.sessionId == session && facts.primary &&
        !facts.restricted && !facts.appContainer &&
        (facts.integrityRid == SECURITY_MANDATORY_MEDIUM_RID || facts.integrityRid == SECURITY_MANDATORY_HIGH_RID);
}
std::wstring interactiveRecipientSid() {
    DWORD session{}; checkIo(ProcessIdToSessionId(GetCurrentProcessId(), &session) != FALSE,
        "ProcessIdToSessionId(Setup recipient)", std::filesystem::path{});
    checkPath(session != 0U, "No interactive desktop recipient; run Setup by double-clicking as the intended user", {});
    const HWND shell = GetShellWindow(); DWORD pid{};
    checkPath(shell && GetWindowThreadProcessId(shell, &pid) && pid,
        "Cannot identify the interactive desktop recipient; run Setup by double-clicking as the intended user", {});
    Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid));
    checkIo(process.value != nullptr, "OpenProcess(Setup recipient desktop)", std::filesystem::path{});
    std::array<wchar_t, 32768U> image{}; DWORD size = static_cast<DWORD>(image.size());
    checkIo(QueryFullProcessImageNameW(process.value, 0U, image.data(), &size) != FALSE,
        "QueryFullProcessImageNameW(Setup recipient desktop)", std::filesystem::path{});
    wchar_t windows[MAX_PATH]{}; checkIo(GetWindowsDirectoryW(windows, MAX_PATH) != 0U, "GetWindowsDirectoryW", std::filesystem::path{});
    checkPath(_wcsicmp(image.data(), (std::filesystem::path(windows) / L"explorer.exe").c_str()) == 0,
        "The interactive desktop is not the expected Windows Explorer", image.data());
    Handle token; checkIo(OpenProcessToken(process.value, TOKEN_QUERY, &token.value) != FALSE,
        "OpenProcessToken(Setup recipient desktop)", image.data());
    try {
        const auto facts = devour::setup::interactive_launch_detail::tokenFacts(token.value);
        checkPath(interactiveRecipientTokenAllowed(facts, session),
            "Cannot prove the intended interactive desktop recipient", image.data());
        return facts.sid;
    } catch (const devour::setup::interactive_launch_detail::Failure& error) {
        failIo("GetTokenInformation(Setup desktop recipient)", error.error, image.data());
    }
}
std::wstring selectSetupRecipient(const std::wstring& explicitSid, bool alreadyElevated,
    const std::wstring& processSid, const std::wstring& desktopSid) {
    const auto sid = !explicitSid.empty() ? explicitSid : alreadyElevated ? desktopSid : processSid;
    checkPath(individualSid(sid), "The installation recipient is unavailable; run Setup by double-clicking as the intended user", {});
    return sid;
}
bool setupNeedsElevation(bool handedOff, bool isElevated) {
    if (handedOff && !isElevated) failIo("Elevated Setup did not receive an administrator token; elevation will not be repeated",
        ERROR_ELEVATION_REQUIRED, {});
    return !isElevated;
}
struct InstallerStillRunning final : std::runtime_error {
    DWORD win32;
    DWORD processId;
    InstallerStillRunning(const char* operation, DWORD error, DWORD pid, const std::filesystem::path& path)
        : std::runtime_error(ioFailureText(operation, error, path) +
            "; child_pid=" + std::to_string(pid) +
            "; installer_may_still_be_running; no_next_msi_started; retry_after_it_finishes"),
          win32(error), processId(pid) {}
};
DWORD waitProcess(HANDLE process, DWORD timeout, const char* operation,
                  const std::filesystem::path& evidence = {}) {
    check(timeout != 0U && timeout <= elevationWaitMilliseconds, "Invalid installer wait budget.");
    const DWORD waited = WaitForSingleObject(process, timeout);
    if (waited != WAIT_OBJECT_0) {
        const DWORD waitError = waited == WAIT_TIMEOUT ? ERROR_TIMEOUT : GetLastError();
        DWORD code = STILL_ACTIVE;
        if (GetExitCodeProcess(process, &code) && code != STILL_ACTIVE) return code;
        // Closing our handle is safe; killing this client or the SYSTEM MSI
        // server is not. An uncertain optional MSI must stop the whole chain.
        throw InstallerStillRunning(operation, waitError ? waitError : ERROR_GEN_FAILURE,
            GetProcessId(process), evidence);
    }
    DWORD code{};
    checkIo(GetExitCodeProcess(process, &code) != FALSE, "GetExitCodeProcess(installer)", evidence);
    return code;
}
struct MsiRunContext {
    ULONGLONG started{};
    bool slowMarked{}, longWaitMarked{};
    std::wstring failureReason;
    std::wstring optionalRoot;
    bool optionalFileIgnored{};
    unsigned coreFileRetries{};
    bool coreFileRetryExhausted{};
    bool rollbackProtectionReleased{};
    HANDLE timingLog{INVALID_HANDLE_VALUE};
};
void msiTimingMark(MsiRunContext& context, const char* text) noexcept {
    if (context.timingLog == INVALID_HANDLE_VALUE) return;
    DWORD written{}; WriteFile(context.timingLog, text, static_cast<DWORD>(std::strlen(text)), &written, nullptr);
}
bool installFileMessage(std::wstring_view text, std::wstring_view root, std::wstring_view relative) {
    if (root.empty()) return false;
    std::wstring folded(text), prefix(root);
    for (auto* value : {&folded, &prefix}) {
        std::transform(value->begin(), value->end(), value->begin(), [](wchar_t c) { return c == L'/' ? L'\\' : static_cast<wchar_t>(towlower(c)); });
    }
    const auto path = prefix + L"\\" + std::wstring(relative);
    const auto at = folded.find(path);
    if (at == folded.npos) return false;
    const auto end = at + path.size();
    return (at == 0 || folded[at - 1] == L' ' || folded[at - 1] == L'\"' || folded[at - 1] == L'\'') &&
        (end == folded.size() || folded[end] == L' ' || folded[end] == L'\"' || folded[end] == L'\'' || folded[end] == L'\r' || folded[end] == L'\n' ||
            (folded[end] == L'.' && (end + 1 == folded.size() || folded[end + 1] == L' ')));
}
bool coreInstallFileMessage(std::wstring_view text, std::wstring_view root) {
    for (const auto* relative : {L"bin\\devour.exe", L"bin\\devour-vpn-agent.exe",
        L"bin\\engines\\wireguard\\wireguard.dll", L"install-devour.ps1", L"provision-agent.ps1"})
        if (installFileMessage(text, root, relative)) return true;
    return false;
}
bool optionalInstallFileMessage(std::wstring_view text, std::wstring_view root) {
    // An ambiguous message mentioning a mandatory file never earns Ignore.
    if (coreInstallFileMessage(text, root)) return false;
    for (const auto* relative : {L"bin\\wintun.dll", L"bin\\engines\\hysteria2\\hysteria.exe",
        L"bin\\engines\\xray\\xray.exe", L"bin\\engines\\xray\\wintun.dll",
        L"bin\\engines\\amneziawg\\tunnel.dll", L"bin\\engines\\amneziawg\\wintun.dll"})
        if (installFileMessage(text, root, relative)) return true;
    return false;
}
int msiMessage(MsiRunContext& context, UINT type, std::wstring_view text, ULONGLONG now) {
    const auto kind = static_cast<INSTALLMESSAGE>(type & 0xff000000U);
    if(kind==INSTALLMESSAGE_INFO&&text==L"RB_ROLLBACK_PROTECTION_RELEASED")context.rollbackProtectionReleased=true;
    constexpr std::wstring_view reasonPrefix=L"RB_INSTALL_FAILURE_CODE: ";
    if (kind == INSTALLMESSAGE_ERROR || kind == INSTALLMESSAGE_FATALEXIT ||
        (kind == INSTALLMESSAGE_INFO && text.starts_with(reasonPrefix))) {
        const auto at = text.starts_with(reasonPrefix)?reasonPrefix.size():text.find(L"RB_");
        if (at != text.npos) {
            auto end = at;
            while (end < text.size() && end - at < 96U &&
                ((text[end] >= L'A' && text[end] <= L'Z') || (text[end] >= L'0' && text[end] <= L'9') || text[end] == L'_' || text[end] == L'/')) ++end;
            if (end > at + 3U) context.failureReason.assign(text.substr(at, end - at));
        }
    }
    // The clock is diagnostic, never a cancellation of resumed provisioning,
    // driver work or compensation. The optional/core MSIs each own a fresh
    // budget, and a terminal successful MSI stays successful however slow.
    if (!context.slowMarked && now - context.started >= msiWaitMilliseconds) {
        context.slowMarked = true;
        msiTimingMark(context, "{\"mark\":\"slow\",\"threshold_ms\":180000,\"action\":\"await_terminal_no_cancel\"}\n");
        OutputDebugStringW(L"Devour Setup: MSI slow mark (180 seconds); waiting for its terminal result.\n");
    }
    if (!context.longWaitMarked && now - context.started >= msiLongWaitMilliseconds) {
        context.longWaitMarked = true;
        msiTimingMark(context, "{\"mark\":\"long_wait\",\"threshold_ms\":900000,\"action\":\"await_terminal_no_cancel\"}\n");
        OutputDebugStringW(L"Devour Setup: MSI long-wait mark (15 minutes); provisioning is not cancelled.\n");
    }
    const UINT buttons = type & MB_TYPEMASK;
    if (kind == INSTALLMESSAGE_ERROR && (buttons == MB_ABORTRETRYIGNORE || buttons == MB_RETRYCANCEL) &&
        coreInstallFileMessage(text, context.optionalRoot)) {
        // One bounded budget per MSI, even if several required files are busy.
        // Only installerUi performs the pause, keeping this decision testable.
        if (context.coreFileRetries < msiCoreFileRetryLimit) {
            ++context.coreFileRetries;
            const auto mark = "{\"mark\":\"core_file_retry\",\"attempt\":" + std::to_string(context.coreFileRetries) +
                ",\"pause_ms\":2000,\"action\":\"retry_required_file\"}\n";
            msiTimingMark(context, mark.c_str());
            return IDRETRY;
        }
        if (!context.coreFileRetryExhausted) {
            context.coreFileRetryExhausted = true;
            msiTimingMark(context, "{\"mark\":\"core_file_retry_exhausted\",\"action\":\"installer_owns_terminal_result\"}\n");
        }
        // 0 is valid for both styles: let MSI own its terminal response. Never
        // invent IDOK/Ignore or request Abort/Cancel during provisioning/rollback.
        return 0;
    }
    if (kind == INSTALLMESSAGE_ERROR && (type & 0xfU) == MB_ABORTRETRYIGNORE &&
        optionalInstallFileMessage(text, context.optionalRoot)) {
        context.optionalFileIgnored = true;
        msiTimingMark(context, "{\"mark\":\"optional_file_unavailable\",\"action\":\"ignore_optional_file_only\"}\n");
        return IDIGNORE;
    }
    // IDOK is not a valid response to Abort/Retry/Ignore or Retry/Cancel.
    // Unhandled button prompts remain Windows Installer's responsibility.
    return buttons == MB_OK ? IDOK : 0;
}
int CALLBACK installerUi(void* raw, UINT type, LPCWSTR text) noexcept {
    try {
        const int response = msiMessage(*static_cast<MsiRunContext*>(raw), type, text ? text : L"", GetTickCount64());
        if (response == IDRETRY) Sleep(msiCoreFileRetryPauseMilliseconds);
        return response;
    }
    catch (...) { return 0; } // MSI owns compensation even if diagnostics fail.
}
std::wstring terminalMsiFailureReason(const MsiRunContext& context) {
    if (!context.failureReason.empty()) return context.failureReason;
    return context.coreFileRetryExhausted ? L"RB_CORE_FILE_UNAVAILABLE" : L"";
}
bool sameProductRepair(INSTALLSTATE state) noexcept { return state == INSTALLSTATE_DEFAULT; }
std::wstring repairProperties(const std::filesystem::path& msi) {
    MSIHANDLE database{}, view{}, record{};
    struct CloseMsi { MSIHANDLE& value; ~CloseMsi() { if (value) MsiCloseHandle(value); } } closeDb{database}, closeView{view}, closeRecord{record};
    check(MsiOpenDatabaseW(msi.c_str(), MSIDBOPEN_READONLY, &database) == ERROR_SUCCESS &&
        MsiDatabaseOpenViewW(database, L"SELECT `Value` FROM `Property` WHERE `Property`='ProductCode'", &view) == ERROR_SUCCESS &&
        MsiViewExecute(view, 0) == ERROR_SUCCESS && MsiViewFetch(view, &record) == ERROR_SUCCESS,
        "Cannot read the verified Devour MSI product identity.");
    wchar_t product[39]{}; DWORD length = 39U;
    check(MsiRecordGetStringW(record, 1, product, &length) == ERROR_SUCCESS && length == 38U,
        "Invalid Devour MSI product identity.");
    // Related products (including equal versions with another ProductCode) are
    // major upgrades. REINSTALL=ALL on those would skip their fresh components.
    return sameProductRepair(MsiQueryProductStateW(product)) ? L" REINSTALL=ALL REINSTALLMODE=amus" : L"";
}
DWORD launchMsi(const std::filesystem::path& msi, const std::filesystem::path& log, const std::wstring& properties,
                std::wstring* failureReason = nullptr, bool* rollbackProtectionReleased = nullptr) {
    MsiRunContext context{GetTickCount64()};
    context.optionalRoot = (knownFolder(FOLDERID_ProgramFiles) / L"Devour").wstring();
    const std::filesystem::path timingPath(log.wstring() + L".timing.jsonl");
    Handle timingLog(openProtectedStageFile(timingPath, GENERIC_WRITE | READ_CONTROL, FILE_SHARE_READ, CREATE_NEW));
    context.timingLog = timingLog.value;
    // MsiEnableLogW must open an already protected file. Retain metadata-only
    // access against rename/delete, while permitting the MSI's writer handle.
    Handle protectedMsiLog(openProtectedStageFile(log, READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE, CREATE_NEW));
    const auto previousUi = MsiSetInternalUI(INSTALLUILEVEL_NONE, nullptr);
    constexpr DWORD messages = INSTALLLOGMODE_PROGRESS | INSTALLLOGMODE_ACTIONSTART | INSTALLLOGMODE_ERROR |
        INSTALLLOGMODE_FATALEXIT | INSTALLLOGMODE_WARNING | INSTALLLOGMODE_USER | INSTALLLOGMODE_INFO;
    const auto previousHandler = MsiSetExternalUIW(installerUi, messages, &context);
    struct RestoreUi { INSTALLUILEVEL level; INSTALLUI_HANDLERW handler; ~RestoreUi() {
        MsiSetExternalUIW(handler, 0, nullptr); MsiSetInternalUI(level, nullptr); MsiEnableLogW(0, nullptr, 0);
    } } restore{previousUi, previousHandler};
    check(MsiEnableLogW(INSTALLLOGMODE_VERBOSE | INSTALLLOGMODE_ERROR | INSTALLLOGMODE_WARNING | INSTALLLOGMODE_INFO |
        INSTALLLOGMODE_ACTIONSTART | INSTALLLOGMODE_ACTIONDATA | INSTALLLOGMODE_PROPERTYDUMP,
        log.c_str(), INSTALLLOGATTRIBUTES_FLUSHEACHLINE) == ERROR_SUCCESS, "Cannot create the Windows Installer log.");
    // Synchronous ownership is deliberate: never cancel resumed provisioning,
    // kill msiexec/SYSTEM or start the next MSI before a terminal result.
    const DWORD code = MsiInstallProductW(msi.c_str(), properties.c_str());
    if (failureReason) *failureReason = terminalMsiFailureReason(context);
    if (rollbackProtectionReleased) *rollbackProtectionReleased = context.rollbackProtectionReleased;
    return code;
}

std::string jsonString(std::string text) {
    if (text.size() > 2400U) {
        std::size_t end = 2400U;
        while (end && (static_cast<unsigned char>(text[end]) & 0xc0U) == 0x80U) --end;
        text.resize(end);
    }
    std::string result = "\"";
    constexpr char digits[] = "0123456789abcdef";
    for (const unsigned char c : text) {
        if (c == '"' || c == '\\') { result += '\\'; result += static_cast<char>(c); }
        else if (c < 32U) { result += "\\u00"; result += digits[c >> 4U]; result += digits[c & 15U]; }
        else result += static_cast<char>(c);
    }
    return result + '"';
}
struct SetupTiming {
    struct Step { std::string name; ULONGLONG duration; };
    ULONGLONG started{GetTickCount64()}, changed{started};
    const char* current{"arguments"};
    std::vector<Step> completed;
    void enter(const char* step) { const auto now = GetTickCount64(); completed.push_back({current, now - changed}); current = step; changed = now; }
    std::string json() const {
        const auto now = GetTickCount64();
        std::string result = ",\"elapsed_ms\":" + std::to_string(now - started) + ",\"slow_mark_ms\":" + std::to_string(msiWaitMilliseconds) +
            ",\"long_wait_mark_ms\":" + std::to_string(msiLongWaitMilliseconds) + ",\"deadline_cancellation\":false,\"steps\":[";
        for (const auto& entry : completed) result += "{\"step\":" + jsonString(entry.name) + ",\"duration_ms\":" + std::to_string(entry.duration) + "},";
        return result + "{\"step\":" + jsonString(current) + ",\"duration_ms\":" + std::to_string(now - changed) + "}]";
    }
};
// The stage is already new, protected and retained against replacement. This
// bounded UTF-8 record is advisory and cannot turn an optional GUI error into
// a failed core installation.
void writeSetupRecordFile(const std::filesystem::path& path, const char* state, const char* step,
                      DWORD win32, const std::string& message, DWORD childPid = 0U,
                      bool stillRunning = false, DWORD appLaunchError = ERROR_SUCCESS,
                      const SetupTiming* timing = nullptr) noexcept {
    try {
        Handle file(openProtectedStageFile(path, GENERIC_WRITE | READ_CONTROL, FILE_SHARE_READ, OPEN_ALWAYS));
        // OPEN_ALWAYS preserves existing bytes until owner/ACL/reparse checks
        // succeed. Never truncate or repair an untrusted pre-existing object.
        assertSafeHandle(file.value);
        checkIo(SetEndOfFile(file.value) != FALSE, "SetEndOfFile(Setup attempt)", path);
        const std::string body = "{\"schema\":\"devour.setup-attempt.v1\",\"version\":\"0.4.5\",\"state\":" +
            jsonString(state) + ",\"step\":" + jsonString(step) + ",\"win32\":" + std::to_string(win32) +
            ",\"child_pid\":" + std::to_string(childPid) + ",\"child_still_running\":" +
            (stillRunning ? "true" : "false") + ",\"app_launch_win32\":" + std::to_string(appLaunchError) +
            ",\"message\":" + jsonString(message) + (timing ? timing->json() : "") + "}\n";
        DWORD written = 0U;
        checkIo(WriteFile(file.value, body.data(), static_cast<DWORD>(body.size()), &written, nullptr) != FALSE,
            "WriteFile(Setup attempt)", path);
        check(written == body.size(), "Short Setup attempt write.");
        checkIo(FlushFileBuffers(file.value) != FALSE, "FlushFileBuffers(Setup attempt)", path);
    } catch (...) { /* MSI's protected attempt log remains authoritative. */ }
}
std::filesystem::path setupRecordPath(const std::filesystem::path& stage,
    const std::filesystem::path& programData) {
    return stage.empty() ? programData / L"DevourSetup-last-error.json" : stage / L"setup-attempt.json";
}
std::wstring setupRecordDiagnosticPath(const std::filesystem::path& stage) noexcept {
    try { return setupRecordPath(stage, stage.empty() ? knownFolder(FOLDERID_ProgramData) : std::filesystem::path{}).wstring(); }
    catch (...) { return L"<ProgramData>\\DevourSetup-last-error.json"; }
}
std::wstring setupFailureDetails(std::string_view text) {
    text = text.substr(0U, 1800U);
    const auto size = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (size <= 0) return L"<UTF-8 diagnostic unavailable>";
    std::wstring result(static_cast<std::size_t>(size), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), result.data(), size);
    return result;
}
void writeSetupRecord(const std::filesystem::path& stage, const char* state, const char* step,
                      DWORD win32, const std::string& message, DWORD childPid = 0U,
                      bool stillRunning = false, DWORD appLaunchError = ERROR_SUCCESS,
                      const SetupTiming* timing = nullptr) noexcept {
    try {
        SafeChain parents;
        const auto programData = knownFolder(FOLDERID_ProgramData);
        if (stage.empty()) parents.retain(programData, true);
        writeSetupRecordFile(setupRecordPath(stage, programData), state, step, win32, message,
            childPid, stillRunning, appLaunchError, timing);
    } catch (...) { /* A refused ProgramData ancestor never earns a weaker fallback. */ }
}
std::uint64_t fileTimeTicks(const FILETIME& value) noexcept { return (static_cast<std::uint64_t>(value.dwHighDateTime) << 32U) | value.dwLowDateTime; }
bool expiredFile(HANDLE file, unsigned days) noexcept {
    FILETIME modified{}, now{}; GetSystemTimeAsFileTime(&now);
    return GetFileTime(file, nullptr, nullptr, &modified) && devour::installer::olderThanDays(fileTimeTicks(now), fileTimeTicks(modified), days);
}
void removeExpiredCompletedStage(const std::filesystem::path& stage, HANDLE directory, const std::wstring& release) {
    std::vector<HANDLE> files;
    struct CloseFiles {std::vector<HANDLE>& files;~CloseFiles(){for(const auto file:files)CloseHandle(file);}} close{files};
    WIN32_FIND_DATAW data{};const auto search=FindFirstFileW((stage / L"*").c_str(),&data);
    if(search==INVALID_HANDLE_VALUE)return;
    struct Search {HANDLE value;~Search(){if(value!=INVALID_HANDLE_VALUE)FindClose(value);}} searchClose{search};
    const std::vector<std::wstring> allowed{L"setup-attempt.json",L"openvpn-install.log",L"devour-install.log",
        L"openvpn-install.log.timing.jsonl",L"devour-install.log.timing.jsonl",
        L"OpenVPN-2.7.5-I001-amd64.msi",L"Devour-"+release+L"-Windows-AMD64.msi"};
    do {
        const std::wstring leaf=data.cFileName;if(leaf==L"."||leaf==L"..")continue;
        if(files.size()>=allowed.size() || (data.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)) ||
            std::find(allowed.begin(),allowed.end(),leaf)==allowed.end())return;
        const auto file=CreateFileW((stage / leaf).c_str(),DELETE|READ_CONTROL|FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        if(file==INVALID_HANDLE_VALUE)return;files.push_back(file);assertSafeHandle(file);
        if(!expiredFile(file,7U))return;
    } while(FindNextFileW(search,&data));
    if(GetLastError()!=ERROR_NO_MORE_FILES)return;
    FindClose(searchClose.value);searchClose.value=INVALID_HANDLE_VALUE;
    // All leaves were proven own, aged, immutable and inactive before the first
    // delete. Held handles make path substitution/reparse races irrelevant.
    for(const auto file:files){FILE_DISPOSITION_INFO remove{TRUE};if(!SetFileInformationByHandle(file,FileDispositionInfo,&remove,sizeof(remove)))return;}
    for(const auto file:files)CloseHandle(file);files.clear();
    FILE_DISPOSITION_INFO remove{TRUE};SetFileInformationByHandle(directory,FileDispositionInfo,&remove,sizeof(remove));
}
void cleanupCompletedStagePayloads(const std::filesystem::path& current) noexcept {
    try {
        WIN32_FIND_DATAW data{};
        const auto search = FindFirstFileW((current.parent_path() / L"DevourSetup-*").c_str(), &data);
        if (search == INVALID_HANDLE_VALUE) return;
        struct Search { HANDLE value; ~Search() { FindClose(value); } } close{search};
        std::size_t count = 0U;
        do {
            if (++count > 64U) break;
            const std::wstring name(data.cFileName);
            GUID id{};
            if (name.size() != 50U || name.substr(0, 12) != L"DevourSetup-" ||
                CLSIDFromString(name.substr(12).c_str(), &id) != S_OK ||
                !(data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) continue;
            const auto stage = current.parent_path() / name;
            if (stage == current) continue;
            try {
                Handle directory(CreateFileW(stage.c_str(), DELETE | READ_CONTROL | FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr));
                if (directory.value == INVALID_HANDLE_VALUE) continue;
                assertSafeHandle(directory.value);
                Handle record(CreateFileW((stage / L"setup-attempt.json").c_str(), GENERIC_READ | READ_CONTROL,
                    FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
                if (record.value == INVALID_HANDLE_VALUE) continue;
                assertSafeHandle(record.value); LARGE_INTEGER size{};
                if (!GetFileSizeEx(record.value, &size) || size.QuadPart <= 0 || size.QuadPart > 16384) continue;
                std::string body(static_cast<std::size_t>(size.QuadPart), '\0'); DWORD read{};
                if (!ReadFile(record.value, body.data(), static_cast<DWORD>(body.size()), &read, nullptr) || read != body.size() ||
                    body.find("\"schema\":\"devour.setup-attempt.v1\"") == body.npos ||
                    body.find("\"child_still_running\":false") == body.npos ||
                    (body.find("\"state\":\"SUCCESS\"") == body.npos && body.find("\"state\":\"FAILED\"") == body.npos)) continue;
                constexpr std::string_view key = "\"version\":\"";
                const auto at = body.find(key); if (at == body.npos) continue;
                const auto end = body.find('"', at + key.size());
                if (end == body.npos || end - at - key.size() > 24U) continue;
                const auto release = body.substr(at + key.size(), end - at - key.size());
                if (release.empty() || std::count(release.begin(), release.end(), '.') != 2 ||
                    !std::all_of(release.begin(), release.end(), [](char c) { return (c >= '0' && c <= '9') || c == '.'; })) continue;
                const bool expired = expiredFile(record.value, 7U);
                CloseHandle(record.value); record.value=INVALID_HANDLE_VALUE;
                removeStagedPayload(stage / L"OpenVPN-2.7.5-I001-amd64.msi");
                removeStagedPayload(stage / (L"Devour-" + std::wstring(release.begin(), release.end()) + L"-Windows-AMD64.msi"));
                if(expired)removeExpiredCompletedStage(stage,directory.value,std::wstring(release.begin(),release.end()));
            } catch (...) { /* An unverified/incomplete stage is never a cleanup target. */ }
        } while (FindNextFileW(search, &data));
    } catch (...) {}
}

std::wstring plainSetupStep(const char* step) {
    const std::string_view current(step);
    if (current == "windows-version") return devour::installer::minimumWindowsMessage;
    if (current == "installation-recipient") return L"Не удалось определить пользователя рабочего стола. Запустите Setup двойным щелчком из учётной записи, которой нужен Devour.";
    if (current == "elevation") return L"Не удалось запустить установку с правами администратора.";
    if (current == "source-payload-verification" || current == "staged-payload-verification")
        return L"Не удалось прочитать или проверить файл установки. Загрузите Setup заново.";
    if (current == "protected-staging") return L"Не удалось подготовить защищённую папку для установки.";
    if (current == "devour-install") return L"Windows Installer не смог установить Devour.";
    return L"Не удалось завершить установку Devour.";
}
std::wstring plainMsiFailure(std::wstring_view code, DWORD win32) {
    if (code == L"RB_CORE_FILE_UNAVAILABLE") return devour::installer::plainInstallFailure(code);
    if (win32 == ERROR_INSTALL_ALREADY_RUNNING) return L"Windows уже устанавливает другую программу. Дождитесь её завершения и нажмите «Повторить».";
    if (win32 == ERROR_INSTALL_USEREXIT) return L"Установка отменена; Windows Installer завершил откат. Нажмите «Повторить», чтобы установить Devour.";
    return devour::installer::plainInstallFailure(code);
}
enum class Outcome { Complete, ContinueAfterReboot, RebootStarted, Failed };
Outcome outcome(DWORD code) { if (code == 0) return Outcome::Complete; if (code == 3010) return Outcome::ContinueAfterReboot; if (code == 1641) return Outcome::RebootStarted; return Outcome::Failed; }
// Display metadata only: bounded printable ASCII is also valid UTF-8. Passing
// hex, rather than exception text, keeps the MSI/SYSTEM command boundary data.
std::string optionalOpenVpnFailureHex(const char* stage, DWORD msiExit, const char* message) {
    std::string text = std::string("OpenVPN Setup stage=") + stage + "; msi_exit=" +
        (msiExit == MAXDWORD ? "not_started" : std::to_string(msiExit)) + "; " + message;
    if (text.size() > 600) text.resize(600);
    for (auto& c : text) if (static_cast<unsigned char>(c) < 32 || static_cast<unsigned char>(c) > 126) c = ' ';
    return hex(reinterpret_cast<const unsigned char*>(text.data()), text.size());
}
void verifyPayload(HANDLE source, const Footer& f) {
    check(std::memcmp(hashRegion(source, 0, f.stubBytes).data(), f.stubSha, 32) == 0 &&
          std::memcmp(hashRegion(source, f.stubBytes, f.openVpnBytes).data(), f.openVpnSha, 32) == 0 &&
          std::memcmp(hashRegion(source, f.stubBytes + f.openVpnBytes, f.devourBytes).data(), f.devourSha, 32) == 0, "Setup payload SHA-256 mismatch. Download the complete published Setup again.");
}
void extract(HANDLE source, std::uint64_t start, std::uint64_t count, const unsigned char* expected, const std::filesystem::path& destination) {
    Handle file(openProtectedStageFile(destination, GENERIC_WRITE | READ_CONTROL, FILE_SHARE_READ, CREATE_NEW));
    checkPath(std::memcmp(hashRegion(source, start, count, file.value).data(), expected, 32) == 0, "Extracted MSI digest mismatch", destination);
    checkIo(FlushFileBuffers(file.value) != FALSE, "FlushFileBuffers(staged MSI)", destination);
}
void verifyStagedMsi(HANDLE file, std::uint64_t expectedBytes, const unsigned char* expectedSha) {
    assertSafeHandle(file);
    LARGE_INTEGER size{};
    checkIo(GetFileSizeEx(file, &size) != FALSE, "GetFileSizeEx(staged MSI)", file);
    checkPath(static_cast<std::uint64_t>(size.QuadPart) == expectedBytes &&
        std::memcmp(hashRegion(file, 0, expectedBytes).data(), expectedSha, 32) == 0,
        "Protected staged MSI length or SHA-256 differs from the verified Setup payload.", handleDiagnosticPath(file));
}
int protectedFilesSelfTest() {
    check(elevated(), "Protected-file self-test requires an elevated administrator.");
    wchar_t temp[MAX_PATH]{};
    const DWORD tempLength = GetTempPathW(MAX_PATH, temp);
    check(tempLength && tempLength < MAX_PATH, "Cannot resolve protected-file test scratch.");
    GUID id{}; check(SUCCEEDED(CoCreateGuid(&id)), "Cannot create protected-file test identifier.");
    wchar_t guid[40]{}; check(StringFromGUID2(id, guid, 40) != 0, "Cannot encode test identifier.");
    const auto root = std::filesystem::path(temp) / (L"DevourSetupFileTest-" + std::wstring(guid));
    ProtectedFileSecurity directorySecurity(root);
    checkIo(CreateDirectoryW(root.c_str(), &directorySecurity.attributes) != FALSE, "CreateDirectoryW(protected file test)", root);
    struct Scratch {
        std::filesystem::path root;
        ~Scratch() {
            // Exact self-created names only. Never sweep caller files.
            for (const auto* leaf : {L"setup-attempt.json", L"timing.jsonl", L"msi.log", L"foreign.json"})
                DeleteFileW((root / leaf).c_str());
            RemoveDirectoryW(root.c_str());
        }
    } scratch{root};
    Handle directory(CreateFileW(root.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    checkIo(directory.value != INVALID_HANDLE_VALUE, "Open protected-file test directory", root);
    assertSafeHandle(directory.value);
    const auto requireBaOwner = [](HANDLE file) {
        PSID owner{}; PSECURITY_DESCRIPTOR descriptor{};
        const auto status = GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr, nullptr, &descriptor);
        if (status != ERROR_SUCCESS) failIo("GetSecurityInfo(test owner)", status, handleDiagnosticPath(file));
        struct Free { PSECURITY_DESCRIPTOR value; ~Free() { LocalFree(value); } } free{descriptor};
        PSID expected{}; check(ConvertStringSidToSidW(L"S-1-5-32-544", &expected) != FALSE, "Cannot create BA test SID.");
        const bool exact = EqualSid(owner, expected) != FALSE; LocalFree(expected);
        check(exact, "Protected file inherited the elevated user's default owner.");
    };
    writeSetupRecord(root, "RUNNING", "fixture", ERROR_SUCCESS, "owner regression");
    writeSetupRecord(root, "COMPLETE", "fixture", ERROR_SUCCESS, "short");
    {
        Handle record(CreateFileW((root / L"setup-attempt.json").c_str(), GENERIC_READ | READ_CONTROL,
            FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        checkIo(record.value != INVALID_HANDLE_VALUE, "Open actual Setup record test", root);
        assertSafeHandle(record.value); requireBaOwner(record.value);
        char body[4096]{}; DWORD count{}; check(ReadFile(record.value, body, sizeof(body), &count, nullptr) != FALSE, "Cannot read Setup record test.");
        const std::string text(body, count);
        check(text.find("\"state\":\"COMPLETE\"") != text.npos && text.find("owner regression") == text.npos,
            "Actual Setup record was empty or not safely truncated after validation.");
    }
    {
        Handle timing(openProtectedStageFile(root / L"timing.jsonl", GENERIC_WRITE | READ_CONTROL, FILE_SHARE_READ, CREATE_NEW));
        requireBaOwner(timing.value);
        Handle msiLog(openProtectedStageFile(root / L"msi.log", READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE, CREATE_NEW));
        requireBaOwner(msiLog.value);
        Handle msiWriter(CreateFileW((root / L"msi.log").c_str(), GENERIC_WRITE, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, 0, nullptr));
        checkIo(msiWriter.value != INVALID_HANDLE_VALUE, "Open retained MSI log for writer", root / L"msi.log");
    }
    const auto foreign = root / L"foreign.json";
    const auto foreignSddl = L"O:" + currentUserSid() + L"G:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
    PSECURITY_DESCRIPTOR foreignDescriptor{};
    check(ConvertStringSecurityDescriptorToSecurityDescriptorW(foreignSddl.c_str(), SDDL_REVISION_1, &foreignDescriptor, nullptr) != FALSE,
        "Cannot create foreign-owner test fixture.");
    SECURITY_ATTRIBUTES foreignSecurity{sizeof(foreignSecurity), foreignDescriptor, FALSE};
    const auto foreignRaw = CreateFileW(foreign.c_str(), GENERIC_WRITE | READ_CONTROL, FILE_SHARE_READ, &foreignSecurity,
        CREATE_NEW, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    const auto createError = foreignRaw == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
    LocalFree(foreignDescriptor);
    {
        Handle fixture(foreignRaw);
        if (fixture.value == INVALID_HANDLE_VALUE) failIo("Create foreign-owner test fixture", createError, foreign);
        const char sentinel[] = "preserve foreign bytes"; DWORD written{};
        check(WriteFile(fixture.value, sentinel, sizeof(sentinel), &written, nullptr) && written == sizeof(sentinel), "Cannot write foreign-owner fixture.");
    }
    bool refused = false;
    try { Handle invalid(openProtectedStageFile(foreign, GENERIC_WRITE | READ_CONTROL, FILE_SHARE_READ, OPEN_ALWAYS)); }
    catch (const SetupNativeFailure& error) { refused = error.win32 == ERROR_ACCESS_DENIED && std::string(error.what()).find("UntrustedOwner") != std::string::npos; }
    check(refused, "Existing foreign-owner stage file was admitted or refused for the wrong reason.");
    Handle heldForeign(CreateFileW(foreign.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    char unchanged[64]{}; DWORD count{};
    check(heldForeign.value != INVALID_HANDLE_VALUE && ReadFile(heldForeign.value, unchanged, sizeof(unchanged), &count, nullptr) &&
        std::string(unchanged, count) == std::string("preserve foreign bytes", sizeof("preserve foreign bytes")),
        "Foreign-owner file was truncated before admission.");
    return 0;
}
int selfTest() {
    MsiRunContext cancellation{100U};
    check(msiMessage(cancellation, INSTALLMESSAGE_PROGRESS, L"", 100U + msiWaitMilliseconds - 1U) == IDOK && !cancellation.slowMarked,
        "MSI slow mark was premature.");
    check(msiMessage(cancellation, INSTALLMESSAGE_ACTIONSTART, L"DevourProvisionService", 100U + msiWaitMilliseconds) == IDOK && cancellation.slowMarked &&
        msiMessage(cancellation, INSTALLMESSAGE_PROGRESS, L"rollback", 100U + msiLongWaitMilliseconds) == IDOK && cancellation.longWaitMarked,
        "MSI diagnostic deadline cancelled a live provisioner or rollback.");
    check(msiMessage(cancellation, INSTALLMESSAGE_INFO, L"RB_INSTALL_FAILURE_CODE: RB_PRIVILEGED_SCRIPT_REFUSED\r\nforged", 100U + msiLongWaitMilliseconds) == IDOK &&
        cancellation.failureReason == L"RB_PRIVILEGED_SCRIPT_REFUSED", "MSI public reason was lost or admitted command text.");
    check(msiMessage(cancellation,INSTALLMESSAGE_INFO,L"RB_ROLLBACK_PROTECTION_RELEASED",100U)==IDOK&&cancellation.rollbackProtectionReleased,
        "A rollback silently removed explicit strict protection.");
    cancellation.optionalRoot = L"C:\\Program Files\\Devour";
    const auto fileError = static_cast<UINT>(INSTALLMESSAGE_ERROR) | MB_ABORTRETRYIGNORE;
    check(msiMessage(cancellation, fileError, L"Error writing to file: C:\\Program Files\\Devour\\bin\\engines\\xray\\xray.exe.", 100U) == IDIGNORE &&
        msiMessage(cancellation, fileError, L"Error writing to file: C:\\Program Files\\Devour\\bin\\wintun.dll.", 100U) == IDIGNORE &&
        msiMessage(cancellation, fileError, L"Error writing to file: C:\\foreign\\xray.exe.", 100U) == 0 &&
        msiMessage(cancellation, static_cast<UINT>(INSTALLMESSAGE_ERROR) | MB_RETRYCANCEL,
            L"Error writing to file: C:\\Program Files\\Devour\\bin\\wintun.dll.", 100U) == 0 &&
        !optionalInstallFileMessage(L"C:\\Program Files\\Devour\\bin\\wintun.dll.evil", cancellation.optionalRoot) &&
        !optionalInstallFileMessage(L"C:\\Program Files\\Devour\\bin\\Devour.exe C:\\Program Files\\Devour\\bin\\wintun.dll", cancellation.optionalRoot),
        "Only exact optional engine files may receive Ignore from MSI.");
    for (const UINT buttons : {MB_ABORTRETRYIGNORE, MB_RETRYCANCEL}) {
        MsiRunContext busy{100U}; busy.optionalRoot = cancellation.optionalRoot;
        const UINT prompt = static_cast<UINT>(INSTALLMESSAGE_ERROR) | buttons;
        check(msiMessage(busy, prompt, L"C:\\foreign\\Devour.exe", 100U) == 0 && busy.coreFileRetries == 0U &&
            msiMessage(busy, prompt, L"C:\\Program Files\\Devour\\bin\\Devour.exe.evil", 100U) == 0 &&
            msiMessage(busy, prompt, L"C:\\Program Files\\Devour-other\\bin\\Devour.exe", 100U) == 0,
            "Unrelated or suffixed paths consumed the required-file retry budget.");
        for (unsigned attempt = 0; attempt < msiCoreFileRetryLimit; ++attempt)
            check(msiMessage(busy, prompt, L"Error writing to file: C:\\Program Files\\Devour\\bin\\Devour.exe.", 100U) == IDRETRY &&
                busy.coreFileRetries == attempt + 1U && !busy.coreFileRetryExhausted,
                "A busy mandatory file did not receive its bounded retry.");
        // The MSI owns terminal handling both before and after privileged work;
        // exhausted Retry/Cancel must never turn into Abort, Ignore or IDOK.
        check(msiMessage(busy, INSTALLMESSAGE_ACTIONSTART, L"DevourProvisionService", 100U) == IDOK &&
            msiMessage(busy, prompt, L"C:/Program Files/Devour/bin/devour-vpn-agent.exe", 100U) == 0 &&
            msiMessage(busy, prompt, L"C:\\Program Files\\Devour\\provision-agent.ps1", 100U) == 0 &&
            busy.coreFileRetries == msiCoreFileRetryLimit && busy.coreFileRetryExhausted && !busy.optionalFileIgnored &&
            terminalMsiFailureReason(busy) == L"RB_CORE_FILE_UNAVAILABLE" &&
            msiMessage(busy, INSTALLMESSAGE_PROGRESS, L"rollback", 100U) == IDOK,
            "Required-file exhaustion restarted its budget or requested cancellation during provisioning/rollback.");
        busy.failureReason = L"RB_PRIVILEGED_SCRIPT_REFUSED";
        check(terminalMsiFailureReason(busy) == busy.failureReason,
            "Required-file advice replaced a more precise native failure.");
    }
    check(!devour::installer::installRetryIsUseful(L"RB_OWNER_SCOPE", 1603) && !devour::installer::installRetryIsUseful(L"RB_CUTOVER_STOP", 1603) &&
        !devour::installer::installRetryIsUseful(L"RB_INSTALL_SCRIPT_FAILED", 1603) &&
        !devour::installer::installRetryIsUseful(L"RB_CORE_FILE_UNAVAILABLE", ERROR_INSTALL_USEREXIT) &&
        devour::installer::installRetryIsUseful(L"", ERROR_INSTALL_ALREADY_RUNNING),
        "An immediate retry was offered for a terminal scope/image/script refusal.");
    constexpr auto day=24ULL*60ULL*60ULL*10000000ULL;
    check(devour::installer::olderThanDays(9*day,day,7)&&!devour::installer::olderThanDays(7*day,day,7)&&
        !devour::installer::olderThanDays(day,2*day,7)&&!devour::installer::olderThanDays(9*day,0,7),
        "Cleanup accepted young/future/unproven timestamps.");
    check(sameProductRepair(INSTALLSTATE_DEFAULT) && !sameProductRepair(INSTALLSTATE_UNKNOWN) &&
        !sameProductRepair(INSTALLSTATE_ADVERTISED) && !sameProductRepair(INSTALLSTATE_ABSENT),
        "A related/new product was treated as an installed same-product repair.");
    check(plainMsiFailure(L"RB_CLIENT_REBOOT_REQUIRED", 1603).find(L"Перезагрузите") != std::wstring::npos &&
        plainMsiFailure(L"RB_PRIVILEGED_SCRIPT_REFUSED", 1603) != plainMsiFailure(L"", 1603) &&
        plainMsiFailure(L"RB_CORE_FILE_UNAVAILABLE", ERROR_INSTALL_USEREXIT).find(L"трёх повторных попыток") != std::wstring::npos &&
        plainMsiFailure(L"RB_CORE_FILE_UNAVAILABLE", ERROR_INSTALL_USEREXIT).find(L"антивируса") != std::wstring::npos,
        "Setup lost actionable reboot/required-file failure advice.");
    SetupTiming timing; timing.enter("fixture");
    check(timing.json().find("\"duration_ms\":") != std::string::npos && timing.json().find("\"slow_mark_ms\":180000") != std::string::npos &&
        timing.json().find("\"long_wait_mark_ms\":900000") != std::string::npos && timing.json().find("\"deadline_cancellation\":false") != std::string::npos,
        "Setup attempt lost step timing or its three-minute diagnostic mark.");
    bool deadlineRefused = false;
    try { static_cast<void>(waitProcess(GetCurrentProcess(), 5U, "self-test deadline")); }
    catch (const InstallerStillRunning& error) {
        deadlineRefused = error.win32 == ERROR_TIMEOUT && error.processId == GetCurrentProcessId();
    }
    check(deadlineRefused, "A live installer escaped its finite wait budget.");
    devour::setup::InteractiveLaunchTokenFacts facts{L"S-1-5-21-1-2-3-1001", 7U,
        SECURITY_MANDATORY_MEDIUM_RID, false, false, true, false};
    check(devour::setup::interactiveLaunchTokenAllowed(facts, facts.sid, 7U) &&
        !devour::setup::interactiveLaunchTokenAllowed(facts, L"S-1-5-21-1-2-3-1002", 7U) &&
        !devour::setup::interactiveLaunchTokenAllowed(facts, facts.sid, 0U) &&
        !devour::setup::interactiveLaunchTokenAllowed(facts, facts.sid, 8U),
        "Interactive launch accepted the wrong user/session or session0.");
    facts.restricted = true;
    check(!devour::setup::interactiveLaunchTokenAllowed(facts, facts.sid, 7U),
        "Interactive launch accepted a restricted desktop token.");
    facts.restricted = false; facts.appContainer = true;
    check(!devour::setup::interactiveLaunchTokenAllowed(facts, facts.sid, 7U),
        "Interactive launch accepted an AppContainer desktop token.");
    facts.appContainer = false; facts.integrityRid = SECURITY_MANDATORY_HIGH_RID;
    check(!devour::setup::interactiveLaunchTokenAllowed(facts, facts.sid, 7U) &&
        interactiveRecipientTokenAllowed(facts, 7U) && !interactiveRecipientTokenAllowed(facts, 0U),
        "GUI launch accepted elevated Explorer or Setup lost installation recipient identity.");
    facts.integrityRid = SECURITY_MANDATORY_SYSTEM_RID;
    check(!devour::setup::interactiveLaunchTokenAllowed(facts, facts.sid, 7U),
        "Interactive launch accepted SYSTEM integrity.");
    check(jsonString("a\n\"b") == "\"a\\u000a\\\"b\"", "Setup diagnostic JSON escaping failed.");
    check(ioFailureText("MoveFileExW", ERROR_ALREADY_EXISTS, L"C:\\Devour\\retry.json") ==
        "MoveFileExW; win32=183; path=C:\\Devour\\retry.json" &&
        ioFailureText("Policy refusal", ERROR_SUCCESS, L"C:\\Devour") == "Policy refusal; win32=0; path=C:\\Devour",
        "Native IO failure lost its explicit error or diagnostic path.");
    const auto optionalFailure = optionalOpenVpnFailureHex("openvpn-install", 1603, "MSI failed\r\ncomponent only");
    check(!optionalFailure.empty() && optionalFailure.size() <= 1200 && optionalFailure.size() % 2 == 0 &&
        std::all_of(optionalFailure.begin(), optionalFailure.end(), [](char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }), "Optional OpenVPN failure metadata escaped the hex command boundary.");
    check(optionalOpenVpnFailureHex("openvpn-runtime-preflight", MAXDWORD, std::string(2000, 'x').c_str()).size() == 1200,
        "Optional OpenVPN failure metadata exceeded its UTF-8 bound.");
    check(outcome(0) == Outcome::Complete && outcome(3010) == Outcome::ContinueAfterReboot && outcome(1641) == Outcome::RebootStarted && outcome(1603) == Outcome::Failed && outcome(1618) == Outcome::Failed, "Exit-code policy regression.");
    check(individualSid(L"S-1-5-21-100-200-300-1001") && !individualSid(L"S-1-5-18") && !individualSid(L"S-1-5-32-544") && !individualSid(L"S-1-5-21-100-200-300-1001 /qn"), "Target-user validation regression.");
    Footer f{}; std::memcpy(f.magic, magic, sizeof(magic)); f.schema = 1; f.footerBytes = sizeof(f); f.stubBytes = 4096; f.openVpnBytes = pinnedOpenVpnBytes; f.devourBytes = 2048; std::memcpy(f.appVersion, "0.4.5", sizeof("0.4.5") - 1U);
    for (std::size_t i = 0; i < 32; ++i) { const auto digit = [](char c) { return c <= '9' ? c - '0' : c - 'a' + 10; }; f.openVpnSha[i] = static_cast<unsigned char>(digit(pinnedOpenVpnSha[2 * i]) * 16 + digit(pinnedOpenVpnSha[2 * i + 1])); }
    const auto bytes = f.stubBytes + f.openVpnBytes + f.devourBytes + sizeof(f); validateFooter(f, bytes);
    const auto rejected = [](Footer bad, std::uint64_t size) { try { validateFooter(bad, size); } catch (...) { return true; } return false; };
    check(rejected(f, bytes + 1), "Trailing package data accepted."); f.reserved[0] = 1; check(rejected(f, bytes), "Reserved metadata accepted.");
    // Actual hydrated/placeholder Cloud Files tag shapes, plus redirecting
    // tags. These are metadata fixtures only: no provider or live file access.
    check(setupSourceKind(FILE_ATTRIBUTE_NORMAL, 0U) == SetupSourceKind::Regular,
        "Ordinary Setup source rejected.");
    for (DWORD variant = 0U; variant < 16U; ++variant) {
        const auto tag = IO_REPARSE_TAG_CLOUD | (variant << 12U);
        check(setupSourceKind(FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_ARCHIVE, tag) == SetupSourceKind::Cloud &&
            setupSourceKind(FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE, tag) == SetupSourceKind::Cloud,
            "Hydrated/recall Cloud Files source was confused with a redirecting reparse point.");
    }
    check(setupSourceKind(FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_CLOUD) == SetupSourceKind::Refused &&
        setupSourceKind(FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_SYMLINK) == SetupSourceKind::Refused &&
        setupSourceKind(FILE_ATTRIBUTE_REPARSE_POINT, IO_REPARSE_TAG_MOUNT_POINT) == SetupSourceKind::Refused &&
        setupSourceKind(FILE_ATTRIBUTE_REPARSE_POINT, 0x80000017U) == SetupSourceKind::Refused,
        "Cloud source exception admitted directory, symlink, mount or unknown tag.");
    FILE_ID_INFO first{}, second{};
    check(!sameSetupSourceObject(first, second), "Missing Cloud source file identity accepted.");
    first.VolumeSerialNumber = second.VolumeSerialNumber = 7U;
    first.FileId.Identifier[0] = second.FileId.Identifier[0] = 42U;
    check(sameSetupSourceObject(first, second), "Same Cloud object identity rejected.");
    second.FileId.Identifier[15] = 1U;
    check(!sameSetupSourceObject(first, second), "Cloud source substitution accepted.");
    second = first; second.VolumeSerialNumber++;
    check(!sameSetupSourceObject(first, second), "Cloud source volume substitution accepted.");
    // Pure in-memory ACL fixtures. No filesystem, ACL mutation or inventory.
    const auto accepts = [](const wchar_t* sddl, bool parentOnly) {
        PSECURITY_DESCRIPTOR security{};
        check(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &security, nullptr) != FALSE, "Invalid ACL test fixture.");
        struct Free { PSECURITY_DESCRIPTOR p; ~Free() { LocalFree(p); } } free{security};
        PSID owner{}; PACL dacl{}; BOOL defaulted{}, present{};
        check(GetSecurityDescriptorOwner(security, &owner, &defaulted) && GetSecurityDescriptorDacl(security, &present, &dacl, &defaulted) && present, "Cannot inspect ACL test fixture.");
        try { assertSafeDescriptor(owner, dacl, parentOnly); return true; } catch (...) { return false; }
    };
    // The exact descriptor used by every stage writer must set BA owner,
    // not inherit the elevated caller's domain Object Creator policy.
    check(accepts(protectedFileSddl, false) &&
        !accepts(L"O:S-1-5-21-1-2-3-1133G:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)", false),
        "Protected stage file owner depends on the elevated caller's default owner.");
    constexpr auto protectedChild = L"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    constexpr auto sharedParent = L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x00000116;;;AU)";
    check(accepts(protectedChild, false) && accepts(sharedParent, true) && !accepts(sharedParent, false), "ProgramData parent-create versus protected-leaf ACL regression.");
    check(!accepts(L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x00000040;;;AU)", true) &&
          !accepts(L"O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;WD;;;AU)", true) &&
          !accepts(L"O:AUG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)", false), "Untrusted parent takeover or protected-leaf owner accepted.");
    return 0;
}
} // namespace

#ifndef DEVOUR_SETUP_NO_ENTRYPOINT
int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) {
  for (;;) {
    bool nonInteractive = false;
    const char* step = "arguments";
    SetupTiming timing;
    std::filesystem::path retainedStage;
    std::wstring msiFailureReason;
    bool rollbackProtectionReleased=false;
    DWORD failureCode = ERROR_INSTALL_FAILURE;
    try {
        int argc{}; LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
        check(argv != nullptr, "Cannot parse Setup arguments.");
        struct FreeArgs { LPWSTR* p; ~FreeArgs() { LocalFree(p); } } args{argv};
        if (argc == 2 && std::wstring(argv[1]) == L"--self-test") { nonInteractive = true; return selfTest(); }
        if (argc == 2 && std::wstring(argv[1]) == L"--self-test-protected-files") { nonInteractive = true; return protectedFilesSelfTest(); }
        const bool verifyOnly = argc == 2 && std::wstring(argv[1]) == L"--verify-payload";
        nonInteractive = verifyOnly || argc == 3; // The outer process owns result UI after a UAC handoff.
        check(argc == 1 || verifyOnly || (argc == 3 && std::wstring(argv[1]) == L"--install-user" && individualSid(argv[2])), "Unknown Setup arguments.");
        timing.enter(step = "source-payload-verification");
        wchar_t image[32768]{}; check(GetModuleFileNameW(nullptr, image, 32768) != 0, "Cannot locate Setup.");
        Handle source(openSetupSource(std::filesystem::path(image)));
        const Footer footer = readFooter(source.value); verifyPayload(source.value, footer);
        if (verifyOnly) return 0; // Pure verification: no elevation, registry, services, adapters or files written.
        timing.enter(step = "windows-version");
        const auto os = devour::installer::currentWindowsBuild();
        if (!devour::installer::windowsBuildSupported(os)) failIo("Windows build is below the supported minimum 19041",
            os.error ? os.error : ERROR_OLD_WIN_VERSION, image);
        timing.enter(step = "installation-recipient");
        const bool isElevated = elevated();
        const std::wstring explicitSid = argc == 3 ? argv[2] : L"";
        const std::wstring sid = selectSetupRecipient(explicitSid, isElevated,
            !isElevated ? currentUserSid() : L"", isElevated && explicitSid.empty() ? interactiveRecipientSid() : L"");
        if (setupNeedsElevation(argc == 3, isElevated)) {
            timing.enter(step = "elevation");
            const auto parameters = L"--install-user " + sid;
            SHELLEXECUTEINFOW execute{sizeof(execute)}; execute.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
            execute.lpVerb = L"runas"; execute.lpFile = image; execute.lpParameters = parameters.c_str(); execute.nShow = SW_SHOWNORMAL;
            if (!ShellExecuteExW(&execute)) {
                const auto error = GetLastError();
                failIo(error == ERROR_CANCELLED ? "User cancelled UAC elevation" : "ShellExecuteExW(Setup elevation)", error, image);
            }
            if (!execute.hProcess) failIo("ShellExecuteExW did not return the elevated Setup process", ERROR_INVALID_HANDLE, image);
            Handle child(execute.hProcess);
            const auto childCode = waitProcess(child.value, elevationWaitMilliseconds,
                "WaitForSingleObject(elevated Setup)", image);
            const bool complete = childCode == ERROR_SUCCESS || childCode == ERROR_SUCCESS_REBOOT_REQUIRED || childCode == ERROR_SUCCESS_REBOOT_INITIATED;
            const auto message = complete ? std::wstring(L"Установка Devour завершена.") +
                (childCode == ERROR_SUCCESS_REBOOT_REQUIRED ? L" Перезагрузите Windows перед подключением." :
                    childCode == ERROR_SUCCESS_REBOOT_INITIATED ? L" Windows начала перезагрузку." : L"") :
                L"Повышенный Setup завершился с ошибкой. Код Windows: " + std::to_wstring(childCode) +
                    L". Причина сохранена в защищённом журнале установки, если Windows разрешила безопасную запись.";
            MessageBoxW(nullptr, message.c_str(), L"Devour Setup 0.4.5", MB_OK | (complete ? MB_ICONINFORMATION : MB_ICONERROR));
            return static_cast<int>(childCode);
        }
        timing.enter(step = "protected-staging");
        ProtectedStage staging; staging.create();
        const auto& stage = staging.path; retainedStage = stage;
        cleanupCompletedStagePayloads(stage);
        writeSetupRecord(stage, "RUNNING", step, ERROR_SUCCESS, "Protected staging created.", 0U, false, 0U, &timing);
        const auto openVpn = stage / L"OpenVPN-2.7.5-I001-amd64.msi"; const auto devour = stage / L"Devour-0.4.5-Windows-AMD64.msi";
        staging.payloads = {openVpn, devour};
        timing.enter(step = "payload-extraction");
        extract(source.value, footer.stubBytes, footer.openVpnBytes, footer.openVpnSha, openVpn);
        extract(source.value, footer.stubBytes + footer.openVpnBytes, footer.devourBytes, footer.devourSha, devour);
        timing.enter(step = "staged-payload-verification");
        Handle openVpnHeld(CreateFileW(openVpn.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        checkIo(openVpnHeld.value != INVALID_HANDLE_VALUE, "CreateFileW(retained OpenVPN MSI)", openVpn);
        Handle devourHeld(CreateFileW(devour.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        checkIo(devourHeld.value != INVALID_HANDLE_VALUE, "CreateFileW(retained Devour MSI)", devour);
        verifyStagedMsi(openVpnHeld.value, footer.openVpnBytes, footer.openVpnSha);
        verifyStagedMsi(devourHeld.value, footer.devourBytes, footer.devourSha);
        bool rebootRequired = false;
        std::string openVpnFailureHex;
        DWORD openVpnMsiExit = MAXDWORD;
        // Corrupt envelopes, unprotected staging and Devour payload failures
        // above remain core failures. Only the optional component is isolated.
        try {
            timing.enter(step = "openvpn-installer-signature");
            verifySigner(openVpn.wstring(), openVpnSigner);
            const auto vendorIdentity = openVpnMsiIdentity(openVpn);
            timing.enter(step = "openvpn-legacy-preflight");
            assertNoLegacyNsisOpenVpn();
            timing.enter(step = "openvpn-runtime-preflight");
            bool alreadyInstalled = false, mismatchedRuntime = false;
            {
                SafeChain existing;
                try { alreadyInstalled = runtimeReady(existing, false); }
                catch (const SetupNativeFailure& error) {
                    if (error.win32 != ERROR_REVISION_MISMATCH) throw;
                    mismatchedRuntime = true;
                }
            }
            if (!alreadyInstalled) {
                const auto receipt = readOpenVpnReceipt();
                const bool existingProduct = relatedOpenVpnProductExists(vendorIdentity);
                const bool owned = receipt && openVpnReceiptAuthorizesUpgrade(*receipt, vendorIdentity);
                check(!(mismatchedRuntime || existingProduct) || owned,
                    "Existing OpenVPN retained: no protected Devour ownership receipt proves its ProductCode/UpgradeCode; no vendor MSI was started.");
                timing.enter(step = "openvpn-install");
                writeSetupRecord(stage, "RUNNING", step, 0U, "Installing optional OpenVPN.", 0U, false, 0U, &timing);
                openVpnMsiExit = launchMsi(openVpn, stage / L"openvpn-install.log", L"ADDLOCAL=OpenVPN,Drivers.OvpnDco,Drivers.TAPWindows6 REBOOT=ReallySuppress" +
                    (owned && receipt->identity.product == vendorIdentity.product ? std::wstring(L" REINSTALL=ALL REINSTALLMODE=amus") : std::wstring{}));
                if (outcome(openVpnMsiExit) == Outcome::RebootStarted) return 1641; // Never start a second MSI after a reboot has begun.
                if (outcome(openVpnMsiExit) == Outcome::Failed) fail("OpenVPN MSI failed; the optional component remains disabled.");
                rebootRequired = outcome(openVpnMsiExit) == Outcome::ContinueAfterReboot;
                timing.enter(step = "openvpn-runtime-postflight");
                SafeChain installed; check(runtimeReady(installed, true), "OpenVPN runtime verification failed.");
                writeOpenVpnReceipt(vendorIdentity);
            }
        } catch (const InstallerStillRunning&) {
            throw; // Never launch Devour MSI while optional Windows Installer may still run.
        } catch (const std::exception& componentFailure) {
            openVpnFailureHex = optionalOpenVpnFailureHex(step, openVpnMsiExit, componentFailure.what());
        }
        timing.enter(step = "devour-repair-selection");
        const auto repair = repairProperties(devour);
        timing.enter(step = "devour-install");
        const std::wstring optionalProperties = openVpnFailureHex.empty() ? L"DEVOUR_ENABLE_OPENVPN=1" :
            L"DEVOUR_ENABLE_OPENVPN=0 DEVOUR_OPENVPN_FAILURE_HEX=" + std::wstring(openVpnFailureHex.begin(), openVpnFailureHex.end());
        writeSetupRecord(stage, "RUNNING", step, 0U, repair.empty() ? "Installing/upgrading Devour." : "Repairing the same installed ProductCode.", 0U, false, 0U, &timing);
        const DWORD code = launchMsi(devour, stage / L"devour-install.log", optionalProperties + repair + L" DEVOUR_TARGET_USER_SID=" + sid + L" DEVOUR_SETUP_LAUNCHES_APP=1 REBOOT=ReallySuppress WIXUI_EXITDIALOGOPTIONALCHECKBOX=0", &msiFailureReason, &rollbackProtectionReleased);
        if (outcome(code) == Outcome::Failed) {
            failureCode = code;
            fail(("Devour MSI failed; reason=" + std::string(msiFailureReason.begin(), msiFailureReason.end()) + ". See the protected ProgramData\\DevourSetup-* log.").c_str());
        }
        if (outcome(code) == Outcome::RebootStarted) return 1641;
        rebootRequired = rebootRequired || outcome(code) == Outcome::ContinueAfterReboot;
        timing.enter(step = "desktop-app-launch");
        DWORD setupSession = 0U;
        devour::setup::InteractiveUserLaunchResult appLaunch;
        if (code == ERROR_SUCCESS) {
            if (ProcessIdToSessionId(GetCurrentProcessId(), &setupSession)) {
                appLaunch = devour::setup::launchInstalledClientForInteractiveUser(sid, setupSession);
            } else appLaunch.win32 = GetLastError();
        } else appLaunch.win32 = ERROR_SUCCESS_REBOOT_REQUIRED;
        writeSetupRecord(stage, "SUCCESS", step, code,
            appLaunch.launched ? "Installed; app opened as the intended Explorer desktop user (--after-install). " + diagnosticPath(appLaunch.diagnostic) :
                "Installed; automatic app opening was unavailable. Open Devour from the desktop shortcut. " + diagnosticPath(appLaunch.diagnostic),
            appLaunch.processId, false, appLaunch.win32, &timing);
        const auto message = std::wstring(openVpnFailureHex.empty() ?
            L"Devour 0.4.5 установлен." :
            L"Devour 0.4.5 установлен. OpenVPN недоступен; причина показана в приложении. Остальные протоколы доступны.") +
            (appLaunch.launched ? L"\nПриложение открыто. VPN сам не подключается." :
                L"\nОткройте Devour ярлыком на рабочем столе. Причина отказа автоматического открытия сохранена в setup-attempt.json.") +
            (rebootRequired ? L"\nWindows просит перезагрузку. Перезагрузите компьютер перед подключением." : L"") +
            L"\nЖурналы установки:\n" + stage.wstring();
        if (!nonInteractive) MessageBoxW(nullptr, message.c_str(), L"Devour Setup 0.4.5", MB_OK | MB_ICONINFORMATION);
        return rebootRequired ? 3010 : 0;
    } catch (const std::exception& error) {
        const auto* pending = dynamic_cast<const InstallerStillRunning*>(&error);
        if (const auto* native = dynamic_cast<const SetupNativeFailure*>(&error)) failureCode = native->win32;
        writeSetupRecord(retainedStage, pending ? "PENDING_INSTALLER" : "FAILED", step,
            pending ? pending->win32 : failureCode, error.what(),
            pending ? pending->processId : 0U, pending != nullptr, 0U, &timing);
        if (!nonInteractive) {
            const auto message = (pending
                ? std::wstring(L"Windows ещё выполняет установку. Следующая установка не запускалась. Дождитесь завершения и запустите Setup снова.")
                : (std::string_view(step) == "devour-install" || failureCode == ERROR_TIMEOUT ? plainMsiFailure(msiFailureReason, failureCode) : plainSetupStep(step))) +
                (rollbackProtectionReleased?L"\nПри откате блокировка интернета Devour снята, в том числе в строгом режиме. После устранения ошибки подключите VPN заново.":L"")+
                L"\nКод ошибки: " + std::to_wstring(pending ? pending->win32 : failureCode) +
                (failureCode == ERROR_CANCELLED ? L"\nЗапрос прав администратора отменён пользователем." : L"") +
                (failureCode == ERROR_ELEVATION_REQUIRED ? L"\nWindows не выдала права администратора. Повторное повышение не запускалось." : L"") +
                L"\nТочная причина: " + setupFailureDetails(error.what()) +
                L"\nФайл диагностики (если Windows разрешила безопасную запись):\n" +
                    setupRecordDiagnosticPath(retainedStage);
            // Retry is offered only after the synchronous MSI call returned;
            // a still-running elevated owner can never start a second chain.
            const bool retry = !pending && std::string_view(step) != "elevation" &&
                devour::installer::installRetryIsUseful(msiFailureReason, failureCode);
            if (MessageBoxW(nullptr, message.c_str(), L"Devour Setup 0.4.5",
                    (retry ? MB_RETRYCANCEL : MB_OK) | MB_ICONERROR) == IDRETRY && retry) continue;
        }
        return static_cast<int>(pending ? pending->win32 : failureCode);
    }
  }
}
#endif
