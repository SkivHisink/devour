#include "agent/windows/WindowsForeignVpnTransport.h"
#include "agent/windows/WindowsInterfaceTable.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"
#ifdef _WIN32
#include "../../../packaging/windows/WindowsInstallerAcl.h"
#include <shlobj.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <wintrust.h>
#include <softpub.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cwctype>
#include <cstring>
#include <map>
#include <set>
#include <utility>

namespace devour::agent {
namespace {
constexpr std::size_t MaximumPeers = 256U, MaximumOutputBytes = 65536U;
thread_local const WindowsForeignVpnProofObserver* proofObserver{};
void observe(WindowsForeignVpnProofObservation value) noexcept {
    try { if (proofObserver && *proofObserver) (*proofObserver)(value); } catch (...) {}
}
struct ObserveScope {
    const WindowsForeignVpnProofObserver* previous{proofObserver};
    explicit ObserveScope(const WindowsForeignVpnProofObserver& observer) { proofObserver = &observer; }
    ~ObserveScope() { proofObserver = previous; }
};
bool transportFailure(const std::uint32_t step, const std::uint32_t status = 0) noexcept {
    observe({.step = step, .status = status});
    return windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(step), status);
}
std::nullopt_t transportUnavailable(const std::uint32_t step, const std::uint32_t status = 0) noexcept {
    transportFailure(step, status); return std::nullopt;
}
struct Handle {
    HANDLE value{INVALID_HANDLE_VALUE};
    Handle() = default;
    explicit Handle(HANDLE v) : value(v) {}
    ~Handle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
};
struct HeldFiles {
    std::vector<HANDLE> values;
    ~HeldFiles() { for (const auto file : values) CloseHandle(file); }
};
bool samePath(const std::filesystem::path& a, const std::filesystem::path& b) {
    return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_EQUAL;
}
std::filesystem::path programFiles(REFKNOWNFOLDERID id, HRESULT* failure = nullptr) {
    PWSTR raw{};
    const auto status = SHGetKnownFolderPath(id, 0, nullptr, &raw);
    if (failure) *failure = status;
    if (status != S_OK || !raw) return {};
    std::filesystem::path result(raw); CoTaskMemFree(raw); return result;
}
bool remoteAddress(const WireGuardIpAddress& value) {
    const auto& b = value.bytes;
    if (value.family == WireGuardAddressFamily::Ipv4)
        return b[0] != 0U && b[0] != 127U && b[0] < 224U && !(b[0] == 169U && b[1] == 254U);
    if (value.family != WireGuardAddressFamily::Ipv6 || b[0] == 0xffU ||
        (b[0] == 0xfeU && (b[1] & 0xc0U) == 0x80U)) return false;
    bool mapped = b[10] == 0xffU && b[11] == 0xffU;
    for (std::size_t i = 0; i < 10; ++i) mapped = mapped && b[i] == 0U;
    if (mapped) { WireGuardIpAddress ipv4; std::copy_n(b.begin() + 12, 4, ipv4.bytes.begin()); return remoteAddress(ipv4); }
    bool prefixZero = true;
    for (std::size_t i = 0; i < 15; ++i) prefixZero = prefixZero && b[i] == 0U;
    return !prefixZero || b[15] > 1U;
}
std::optional<WireGuardEndpoint> endpoint(std::string_view input) {
    if (input.empty() || input.size() > 96U) return std::nullopt;
    std::string_view address, port;
    bool ipv6 = input.front() == '[';
    if (ipv6) {
        const auto end = input.find(']');
        if (end == input.npos || end + 2 >= input.size() || input[end + 1] != ':') return std::nullopt;
        address = input.substr(1, end - 1); port = input.substr(end + 2);
    } else {
        const auto split = input.find(':');
        if (split == input.npos) return std::nullopt;
        address = input.substr(0, split); port = input.substr(split + 1);
    }
    unsigned number{};
    const auto parsed = std::from_chars(port.data(), port.data() + port.size(), number);
    if (parsed.ec != std::errc{} || parsed.ptr != port.data() + port.size() || number == 0 || number > 65535U) return std::nullopt;
    WireGuardEndpoint result; result.port = static_cast<std::uint16_t>(number);
    result.address.family = ipv6 ? WireGuardAddressFamily::Ipv6 : WireGuardAddressFamily::Ipv4;
    const std::string native(address);
    if (InetPtonA(ipv6 ? AF_INET6 : AF_INET, native.c_str(), result.address.bytes.data()) != 1 || !remoteAddress(result.address)) return std::nullopt;
    return result;
}
bool peerKey(std::string_view value) {
    return value.size() == 44U && value.back() == '=' &&
        std::all_of(value.begin(), value.end() - 1, [](char c) {
            return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                (c >= '0' && c <= '9') || c == '+' || c == '/';
        });
}
std::optional<std::map<std::string, std::string>> telemetryLines(std::string_view text) {
    if (text.empty() || text.size() > MaximumOutputBytes || text.back() != '\n') return std::nullopt;
    std::map<std::string, std::string> result;
    while (!text.empty()) {
        const auto end = text.find('\n');
        auto line = text.substr(0, end); text.remove_prefix(end + 1);
        if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
        const auto tab = line.find('\t');
        if (tab == line.npos || line.find('\t', tab + 1) != line.npos || !peerKey(line.substr(0, tab)) ||
            line.size() > 160U || !result.emplace(line.substr(0, tab), line.substr(tab + 1)).second || result.size() > MaximumPeers) return std::nullopt;
    }
    return result;
}
bool protectedChain(const std::filesystem::path& path, HeldFiles& held, HANDLE* leaf = nullptr,
    const bool requireProgramFiles = true) {
    if (!path.is_absolute() || path != path.lexically_normal()) return transportFailure(6205U, ERROR_INVALID_PARAMETER);
    std::filesystem::path protectedBase;
    HRESULT folderFailure = S_OK;
    for (const auto* folder : {&FOLDERID_ProgramFiles, &FOLDERID_ProgramFilesX86}) {
        HRESULT status = S_OK;
        const auto base = programFiles(*folder, &status);
        if (status != S_OK && folderFailure == S_OK) folderFailure = status;
        if (!base.empty() && path.wstring().size() > base.wstring().size() &&
            CompareStringOrdinal(path.c_str(), static_cast<int>(base.wstring().size()), base.c_str(), -1, TRUE) == CSTR_EQUAL &&
            path.wstring()[base.wstring().size()] == L'\\') { protectedBase = base; break; }
    }
    if (protectedBase.empty() && requireProgramFiles) {
        if (folderFailure != S_OK) return transportFailure(6203, static_cast<std::uint32_t>(folderFailure));
        return transportFailure(6206U);
    }
    std::vector<std::filesystem::path> chain;
    for (auto part = path;; part = part.parent_path()) { chain.push_back(part); if (part == part.root_path()) break; }
    std::reverse(chain.begin(), chain.end());
    bool allSafe = true;
    for (std::size_t i = 0; i < chain.size(); ++i) {
        const bool file = i + 1 == chain.size();
        const auto handle = CreateFileW(chain[i].c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES | (file ? GENERIC_READ : 0U),
            file ? FILE_SHARE_READ : FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            const auto error = GetLastError();
            observe({.step = 6200U, .status = error, .path = chain[i], .description = L"protectedChain component open"});
            transportFailure(6200, error); allSafe = false; continue;
        }
        held.values.push_back(handle);
        FILE_ATTRIBUTE_TAG_INFO attributes{};
        if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &attributes, sizeof(attributes)))
            return transportFailure(6201, GetLastError());
        if ((attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
            (((attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) != file)) return transportFailure(6207U, ERROR_INVALID_DATA);
        PSECURITY_DESCRIPTOR sd{};
        const auto securityStatus = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                nullptr, nullptr, nullptr, nullptr, &sd);
        if (securityStatus != ERROR_SUCCESS) {
            observe({.step = 6202U, .status = securityStatus, .path = chain[i], .description = L"protectedChain component descriptor"});
            transportFailure(6202, securityStatus); allSafe = false; continue;
        }
        // Foreign executable/DLL search directories must be private too: an
        // untrusted create-child grant could inject a previously absent DLL.
        auto scope = file || chain[i].wstring().size() > protectedBase.wstring().size()
            ? installer::acl::Scope::Own : installer::acl::Scope::Ancestor;
        // The NTFS volume root's DELETE exception requires its real MFT ID 5.
        // A failed optional root proof matters only when the ordinary ACL
        // scope also rejects this component; successful ancestors discard it.
        WindowsManagedAwgDiagnosticCheckpoint rootProofCheckpoint;
        if (i == 0 && GetDriveTypeW(chain[i].c_str()) == DRIVE_FIXED) {
            FILE_ID_INFO id{}; wchar_t fs[32]{}; DWORD serial{}, maximum{}, flags{}; ULONGLONG low{}, high{};
            if (!GetVolumeInformationByHandleW(handle, nullptr, 0, &serial, &maximum, &flags, fs, 32)) {
                transportFailure(6297, GetLastError());
            } else if (std::wstring_view(fs) == L"NTFS") {
                if (!GetFileInformationByHandleEx(handle, FileIdInfo, &id, sizeof(id))) {
                    transportFailure(6298, GetLastError());
                } else {
                    std::memcpy(&low, id.FileId.Identifier, 8); std::memcpy(&high, id.FileId.Identifier + 8, 8);
                    if ((low & 0x0000FFFFFFFFFFFFULL) == 5 && high == 0) scope = installer::acl::Scope::VolumeRoot;
                }
            }
        }
        const bool safe = installer::acl::inspectSecurityDescriptor(sd, scope).allowed; LocalFree(sd);
        observe({.step = 6204U, .accepted = safe, .path = chain[i], .description = L"protectedChain component ACL"});
        if (!safe) { rootProofCheckpoint.retain(); transportFailure(6204U); allSafe = false; }
        if (file && leaf) *leaf = handle;
    }
    return allSafe;
}
std::optional<std::string> hashFile(HANDLE file) {
    BCRYPT_ALG_HANDLE algorithm{}; BCRYPT_HASH_HANDLE hash{};
    struct Cleanup { BCRYPT_ALG_HANDLE& a; BCRYPT_HASH_HANDLE& h; ~Cleanup(){ if(h)BCryptDestroyHash(h);if(a)BCryptCloseAlgorithmProvider(a,0); } } cleanup{algorithm, hash};
    const auto openStatus = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    if (openStatus < 0) return transportUnavailable(6210, static_cast<std::uint32_t>(openStatus));
    DWORD objectBytes{}, copied{};
    const auto propertyStatus = BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objectBytes), sizeof(objectBytes), &copied, 0);
    if (propertyStatus < 0) return transportUnavailable(6211, static_cast<std::uint32_t>(propertyStatus));
    if (objectBytes > 1024U * 1024U) return transportUnavailable(6218U, ERROR_BUFFER_OVERFLOW);
    std::vector<UCHAR> object(objectBytes); std::array<UCHAR, 32> digest{}; std::array<UCHAR, 65536> buffer{};
    LARGE_INTEGER size{}, zero{};
    if (!GetFileSizeEx(file, &size)) return transportUnavailable(6212, GetLastError());
    if (size.QuadPart <= 0 || size.QuadPart > 32LL * 1024 * 1024) return transportUnavailable(6219U, ERROR_INVALID_DATA);
    if (!SetFilePointerEx(file, zero, nullptr, FILE_BEGIN)) return transportUnavailable(6213, GetLastError());
    const auto createStatus = BCryptCreateHash(algorithm, &hash, object.data(), objectBytes, nullptr, 0, 0);
    if (createStatus < 0) return transportUnavailable(6214, static_cast<std::uint32_t>(createStatus));
    for (;;) {
        DWORD count{};
        if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &count, nullptr)) return transportUnavailable(6215, GetLastError());
        if (!count) break;
        const auto hashStatus = BCryptHashData(hash, buffer.data(), count, 0);
        if (hashStatus < 0) return transportUnavailable(6216, static_cast<std::uint32_t>(hashStatus));
    }
    const auto finishStatus = BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0);
    if (finishStatus < 0) return transportUnavailable(6217, static_cast<std::uint32_t>(finishStatus));
    constexpr char hex[] = "0123456789abcdef"; std::string result;
    for (const auto byte : digest) { result += hex[byte >> 4]; result += hex[byte & 15]; } return result;
}
std::optional<std::wstring> verifiedPublisher(const std::filesystem::path& path, const bool commonName, const HANDLE heldFile = nullptr) {
    WINTRUST_FILE_INFO file{}; file.cbStruct = sizeof(file); file.pcwszFilePath = path.c_str(); file.hFile = heldFile;
    WINTRUST_DATA data{}; data.cbStruct = sizeof(data); data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE; data.dwUnionChoice = WTD_CHOICE_FILE; data.pFile = &file;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    // Never perform a live network/revocation fetch on a protection boundary.
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    GUID policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    const auto status = WinVerifyTrust(nullptr, &policy, &data);
    if (status != ERROR_SUCCESS) transportFailure(6220, static_cast<std::uint32_t>(status));
    std::optional<std::wstring> publisher;
    if (status == ERROR_SUCCESS) {
        const auto provider = WTHelperProvDataFromStateData(data.hWVTStateData);
        const auto signer = provider ? WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0) : nullptr;
        if (!provider) transportFailure(6222U);
        else if (!signer) transportFailure(6223U);
        else if (!signer->csCertChain || !signer->pasCertChain || !signer->pasCertChain[0].pCert) transportFailure(6224U);
        if (signer && signer->csCertChain && signer->pasCertChain && signer->pasCertChain[0].pCert) {
            wchar_t subject[128]{};
            const auto count = CertGetNameStringW(signer->pasCertChain[0].pCert,
                commonName ? CERT_NAME_ATTR_TYPE : CERT_NAME_SIMPLE_DISPLAY_TYPE, 0,
                commonName ? const_cast<char*>(szOID_COMMON_NAME) : nullptr, subject, 128);
            if (count > 1 && count <= 128) publisher = subject;
            else transportFailure(6225U, count > 128U ? ERROR_BUFFER_OVERFLOW : ERROR_INVALID_DATA);
        }
    }
    observe({.step = 6220U, .status = static_cast<std::uint32_t>(status), .accepted = status == ERROR_SUCCESS,
        .path = path, .signer = publisher.value_or(L""), .description = L"WinVerifyTrust and signer CN"});
    data.dwStateAction = WTD_STATEACTION_CLOSE; (void)WinVerifyTrust(nullptr, &policy, &data); return publisher;
}
bool signedWireGuard(const std::filesystem::path& path) {
    const auto signer = verifiedPublisher(path, false);
    return signer && *signer == L"WireGuard LLC" ? true : transportFailure(6226U);
}
std::wstring quote(std::wstring_view text) {
    std::wstring result = L"\""; std::size_t slashes{};
    for (const auto c : text) { if (c == L'\\') { ++slashes; continue; }
        result.append(slashes * (c == L'"' ? 2U : 1U) + (c == L'"' ? 1U : 0U), L'\\'); result += c; slashes = 0; }
    result.append(slashes * 2, L'\\'); return result + L'"';
}
bool adapterName(std::wstring_view name) {
    return !name.empty() && name.size() <= 128U && std::all_of(name.begin(), name.end(), [](wchar_t c) { return c >= 32 && c != 127; });
}
std::optional<std::string> query(const std::filesystem::path& executable, std::wstring_view adapter,
    const wchar_t* field, ULONGLONG deadline) {
    Handle job(CreateJobObjectW(nullptr, nullptr));
    if (!job.value) return transportUnavailable(6230, GetLastError());
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    if (!SetInformationJobObject(job.value, JobObjectExtendedLimitInformation, &limits, sizeof(limits)))
        return transportUnavailable(6231, GetLastError());
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), nullptr, TRUE}; HANDLE read{}, write{};
    if (!CreatePipe(&read, &write, &attributes, 0)) return transportUnavailable(6232, GetLastError());
    Handle output(read), childOutput(write);
    if (!SetHandleInformation(output.value, HANDLE_FLAG_INHERIT, 0)) return transportUnavailable(6233, GetLastError());
    Handle nul(CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
        &attributes, OPEN_EXISTING, 0, nullptr));
    if (nul.value == INVALID_HANDLE_VALUE) return transportUnavailable(6234, GetLastError());
    SIZE_T bytes{};
    const auto attributeProbe = InitializeProcThreadAttributeList(nullptr, 2, 0, &bytes);
    const auto attributeProbeError = attributeProbe ? ERROR_SUCCESS : GetLastError();
    if (!bytes || bytes > 65536U) return transportUnavailable(6248, attributeProbeError);
    std::vector<std::byte> storage(bytes);
    auto* list = reinterpret_cast<PPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    if (!InitializeProcThreadAttributeList(list, 2, 0, &bytes)) return transportUnavailable(6235, GetLastError());
    struct Attributes { PPROC_THREAD_ATTRIBUTE_LIST p; ~Attributes(){DeleteProcThreadAttributeList(p);} } held{list};
    HANDLE inherited[]{childOutput.value, nul.value};
    if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, sizeof(inherited), nullptr, nullptr)) return transportUnavailable(6236, GetLastError());
    // Associate the child atomically at creation, before any of its code can
    // run. This also closes the parent-death gap between CreateProcess and a
    // later AssignProcessToJobObject call. The job handle is not inherited.
    if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST,
            &job.value, sizeof(job.value), nullptr, nullptr)) return transportUnavailable(6237, GetLastError());
    STARTUPINFOEXW startup{}; startup.StartupInfo.cb = sizeof(startup); startup.lpAttributeList = list;
    startup.StartupInfo.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES; startup.StartupInfo.wShowWindow = SW_HIDE;
    startup.StartupInfo.hStdInput = nul.value; startup.StartupInfo.hStdError = nul.value; startup.StartupInfo.hStdOutput = childOutput.value;
    std::wstring command = quote(executable.wstring()) + L" show " + quote(adapter) + L" " + field;
    PROCESS_INFORMATION process{};
    if (GetTickCount64() >= deadline) return transportUnavailable(6238U, ERROR_TIMEOUT);
    if (!CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, TRUE,
        CREATE_NO_WINDOW | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT,
        nullptr, executable.parent_path().c_str(), &startup.StartupInfo, &process)) return transportUnavailable(6239, GetLastError());
    Handle child(process.hProcess), thread(process.hThread);
    struct OwnedChildCleanup {
        Handle& job;
        Handle& child;
        ~OwnedChildCleanup() {
            // This job contains only the query child we created, never the
            // pre-existing foreign service/tunnel process being observed.
            if (job.value && job.value != INVALID_HANDLE_VALUE)
                CloseHandle(std::exchange(job.value, INVALID_HANDLE_VALUE));
            if (WaitForSingleObject(child.value, 0U) != WAIT_OBJECT_0) {
                // Exact created handle only; no PID/path lookup or sweep.
                (void)TerminateProcess(child.value, ERROR_PROCESS_ABORTED);
                (void)WaitForSingleObject(child.value, 100U);
            }
        }
    } cleanup{job, child};
    CloseHandle(std::exchange(childOutput.value, INVALID_HANDLE_VALUE));
    BOOL assigned = FALSE;
    if (!IsProcessInJob(child.value, job.value, &assigned)) return transportUnavailable(6240, GetLastError());
    if (!assigned) return transportUnavailable(6241U);
    if (GetTickCount64() >= deadline) return transportUnavailable(6238U, ERROR_TIMEOUT);
    if (ResumeThread(thread.value) == static_cast<DWORD>(-1)) return transportUnavailable(6242, GetLastError());
    std::string result;
    for (;;) {
        if (GetTickCount64() >= deadline) return transportUnavailable(6238U, ERROR_TIMEOUT);
        DWORD available{};
        if (!PeekNamedPipe(output.value, nullptr, 0, nullptr, &available, nullptr)) {
            const auto error = GetLastError();
            if (error != ERROR_BROKEN_PIPE) return transportUnavailable(6243, error);
            available = 0;
        }
        if (available) {
            if (available > MaximumOutputBytes - result.size()) return transportUnavailable(6249U, ERROR_BUFFER_OVERFLOW);
            std::array<char, 4096> buffer{}; DWORD count{};
            if (!ReadFile(output.value, buffer.data(), (std::min)(available, static_cast<DWORD>(buffer.size())), &count, nullptr)) return transportUnavailable(6244, GetLastError());
            result.append(buffer.data(), count); continue;
        }
        const auto wait = WaitForSingleObject(child.value, 0);
        if (wait == WAIT_OBJECT_0) {
            DWORD exit{};
            if (!GetExitCodeProcess(child.value, &exit)) return transportUnavailable(6245, GetLastError());
            if (exit != 0) return transportUnavailable(6246U, exit);
            return result;
        }
        if (wait == WAIT_FAILED) return transportUnavailable(6247, GetLastError());
        if (wait != WAIT_TIMEOUT) return transportUnavailable(6247U, wait);
        if (GetTickCount64() >= deadline) return transportUnavailable(6238U, ERROR_TIMEOUT);
        const auto now = GetTickCount64(); if (now >= deadline) return transportUnavailable(6238U, ERROR_TIMEOUT);
        Sleep(static_cast<DWORD>((std::min)(ULONGLONG{5}, deadline - now)));
    }
}
SOCKADDR_INET socketAddress(const WireGuardIpAddress& address) {
    SOCKADDR_INET result{};
    if (address.family == WireGuardAddressFamily::Ipv4) { result.si_family = AF_INET; std::memcpy(&result.Ipv4.sin_addr, address.bytes.data(), 4); }
    else { result.si_family = AF_INET6; std::memcpy(&result.Ipv6.sin6_addr, address.bytes.data(), 16); } return result;
}
std::optional<std::uint64_t> underlay(const WireGuardEndpoint& peer, const std::optional<WireGuardIpAddress>& local,
    std::span<const std::uint64_t> allowed) {
    return resolveWindowsForeignVpnSocketUnderlay(peer, local, allowed,
        [](const auto luid, const auto& address) {
            MIB_UNICASTIPADDRESS_ROW own{}; InitializeUnicastIpAddressEntry(&own);
            own.InterfaceLuid.Value = luid; own.Address = socketAddress(address);
            const auto status = GetUnicastIpAddressEntry(&own);
            const bool valid = status == NO_ERROR && own.ValidLifetime && own.DadState == IpDadStatePreferred;
            observe({.step = 6251U, .status = status, .interfaceLuid = luid, .accepted = valid,
                .description = L"socket local address assigned to physical underlay", .localAddress = address});
            return valid;
        },
        [](const auto luid, const auto& endpoint, const auto& localAddress) {
            NET_LUID constrained{}; constrained.Value = luid;
            auto destination = socketAddress(endpoint.address); MIB_IPFORWARD_ROW2 route{}; SOCKADDR_INET source{};
            auto requestedSource = localAddress ? socketAddress(*localAddress) : SOCKADDR_INET{};
            const auto status = GetBestRoute2(&constrained, 0U, localAddress ? &requestedSource : nullptr,
                &destination, 0U, &route, &source);
            const bool valid = status == NO_ERROR && route.InterfaceLuid.Value == luid && route.ValidLifetime &&
                source.si_family == destination.si_family;
            observe({.step = 6250U, .status = status, .interfaceLuid = luid, .accepted = valid,
                .description = L"GetBestRoute2 constrained to socket physical underlay", .localAddress = localAddress, .remote = endpoint});
            if (status != NO_ERROR) transportFailure(6250U, status);
            return valid;
        },
        [&]() -> std::optional<std::uint64_t> {
            auto destination = socketAddress(peer.address); MIB_IPFORWARD_ROW2 route{}; SOCKADDR_INET source{};
            const auto status = GetBestRoute2(nullptr, 0U, nullptr, &destination, 0U, &route, &source);
            observe({.step = 6250U, .status = status, .interfaceLuid = route.InterfaceLuid.Value, .accepted = status == NO_ERROR,
                .description = L"GetBestRoute2 global (no observed socket source)", .remote = peer});
            if (status != NO_ERROR) return transportUnavailable(6250U, status);
            return route.InterfaceLuid.Value;
        });
}
std::optional<WindowsForeignVpnSocketBinding> socketBinding(const WireGuardIpAddress& local,
    const std::span<const std::uint64_t> physical, const std::span<const std::uint64_t> owned) {
    PMIB_UNICASTIPADDRESS_TABLE raw{};
    const auto status = GetUnicastIpAddressTable(local.family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6, &raw);
    const std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE, decltype(&FreeMibTable)> addresses(raw, &FreeMibTable);
    if (status != NO_ERROR || !addresses || addresses->NumEntries > 65536U)
        return transportUnavailable(6383U, status);
    return projectWindowsForeignVpnSocketBinding(local, {addresses->Table, addresses->NumEntries}, physical, owned);
}
template<class Row, class Table> std::optional<std::vector<Row>> tcpTable(ULONG family) {
    constexpr DWORD bound = 4U * 1024U * 1024U;
    DWORD bytes{}; const auto first = GetExtendedTcpTable(nullptr, &bytes, FALSE, family, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
    if (first != ERROR_INSUFFICIENT_BUFFER) return transportUnavailable(6260, first);
    if (bytes < offsetof(Table, table) || bytes > bound) return transportUnavailable(6282U, ERROR_INVALID_DATA);
    for (unsigned retry = 0; retry < 3; ++retry) {
        std::vector<std::uint8_t> storage(bytes); const auto code = GetExtendedTcpTable(storage.data(), &bytes, FALSE, family, TCP_TABLE_OWNER_PID_CONNECTIONS, 0);
        if (code == ERROR_INSUFFICIENT_BUFFER && bytes <= bound) {
            if (retry == 2U) return transportUnavailable(6261, code);
            continue;
        }
        if (code != NO_ERROR) return transportUnavailable(6261, code);
        if (bytes > storage.size() || bytes < offsetof(Table, table)) return transportUnavailable(6282U, ERROR_INVALID_DATA);
        const auto* table = reinterpret_cast<const Table*>(storage.data());
        if (table->dwNumEntries > (bytes - offsetof(Table, table)) / sizeof(Row) || table->dwNumEntries > 65536U) return transportUnavailable(6282U, ERROR_INVALID_DATA);
        return std::vector<Row>(table->table, table->table + table->dwNumEntries);
    }
    return transportUnavailable(6282U, ERROR_INVALID_DATA);
}
template<class Row, class Table> std::optional<std::vector<Row>> udpTable(ULONG family) {
    constexpr DWORD bound = 4U * 1024U * 1024U;
    DWORD bytes{};
    const auto first = GetExtendedUdpTable(nullptr, &bytes, FALSE, family, UDP_TABLE_OWNER_PID, 0);
    if (first != ERROR_INSUFFICIENT_BUFFER) return transportUnavailable(6262, first);
    for (unsigned retry = 0; retry < 3U; ++retry) {
        if (bytes < offsetof(Table, table) || bytes > bound) return transportUnavailable(6283U, ERROR_INVALID_DATA);
        std::vector<std::uint8_t> storage(bytes);
        const auto code = GetExtendedUdpTable(storage.data(), &bytes, FALSE, family, UDP_TABLE_OWNER_PID, 0);
        if (code == ERROR_INSUFFICIENT_BUFFER && retry < 2U) continue;
        if (code != NO_ERROR) return transportUnavailable(6263, code);
        if (bytes > storage.size() || bytes < offsetof(Table, table)) return transportUnavailable(6283U, ERROR_INVALID_DATA);
        const auto* table = reinterpret_cast<const Table*>(storage.data());
        if (table->dwNumEntries > (bytes - offsetof(Table, table)) / sizeof(Row) || table->dwNumEntries > 65536U)
            return transportUnavailable(6283U, ERROR_INVALID_DATA);
        return std::vector<Row>(table->table, table->table + table->dwNumEntries);
    }
    return transportUnavailable(6283U, ERROR_INVALID_DATA);
}
bool wireGuardService(const MIB_IF_ROW2& vpn, const std::filesystem::path& expectedImage, HeldFiles& held) {
    const std::wstring alias(vpn.Alias); if (!adapterName(alias)) return transportFailure(6352U, ERROR_INVALID_PARAMETER);
    const auto name = L"WireGuardTunnel$" + alias;
    const auto manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT); if (!manager) return transportFailure(6270, GetLastError());
    struct Service { SC_HANDLE value; ~Service(){if(value)CloseServiceHandle(value);} } scm{manager}, service{OpenServiceW(manager, name.c_str(), SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | READ_CONTROL)};
    if (!service.value) return transportFailure(6271, GetLastError());
    PSECURITY_DESCRIPTOR raw{}; PSID owner{}; PACL dacl{};
    const auto securityStatus = GetSecurityInfo(service.value, SE_SERVICE, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        &owner, nullptr, &dacl, nullptr, &raw);
    if (securityStatus != ERROR_SUCCESS) return transportFailure(6272, securityStatus);
    const std::unique_ptr<void, decltype(&LocalFree)> descriptor(raw, &LocalFree);
    if (!installer::acl::builtInTrusted(owner) || !dacl || !IsValidAcl(dacl) || !dacl->AceCount) return transportFailure(6340U);
    for (DWORD i = 0; i < dacl->AceCount; ++i) {
        void* rawAce{}; if (!GetAce(dacl, i, &rawAce)) return transportFailure(6273, GetLastError());
        const auto* head = static_cast<ACE_HEADER*>(rawAce);
        if (head->AceFlags & INHERIT_ONLY_ACE || head->AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (head->AceType != ACCESS_ALLOWED_ACE_TYPE || head->AceSize < sizeof(ACCESS_ALLOWED_ACE)) return transportFailure(6341U, ERROR_INVALID_DATA);
        const auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(rawAce);
        auto* sid = const_cast<DWORD*>(&ace->SidStart);
        if (!IsValidSid(sid) || GetLengthSid(sid) > head->AceSize - offsetof(ACCESS_ALLOWED_ACE, SidStart)) return transportFailure(6342U, ERROR_INVALID_DATA);
        if (!installer::acl::builtInTrusted(sid) && (ace->Mask & (GENERIC_ALL | GENERIC_WRITE | WRITE_DAC | WRITE_OWNER | DELETE | SERVICE_CHANGE_CONFIG))) return transportFailure(6343U);
    }
    DWORD needed{};
    const auto configProbe = QueryServiceConfigW(service.value, nullptr, 0, &needed);
    const auto configProbeError = configProbe ? ERROR_SUCCESS : GetLastError();
    if (!configProbe && configProbeError != ERROR_INSUFFICIENT_BUFFER) return transportFailure(6281, configProbeError);
    if (needed < sizeof(QUERY_SERVICE_CONFIGW) || needed > 32768U) return transportFailure(6344U, ERROR_INVALID_DATA);
    std::vector<std::uint8_t> storage(needed); auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(storage.data());
    if (!QueryServiceConfigW(service.value, config, needed, &needed)) return transportFailure(6274, GetLastError());
    if (config->dwServiceType != SERVICE_WIN32_OWN_PROCESS ||
        !config->lpBinaryPathName || !config->lpServiceStartName || std::wstring_view(config->lpServiceStartName) != L"LocalSystem") return transportFailure(6345U);
    int argc{}; auto** argv = CommandLineToArgvW(config->lpBinaryPathName, &argc); if (!argv) return transportFailure(6275, GetLastError());
    struct Arguments { LPWSTR* value; ~Arguments(){LocalFree(value);} } arguments{argv};
    if (argc != 3 || !samePath(argv[0], expectedImage) || std::wstring_view(argv[1]) != L"/tunnelservice") return transportFailure(6346U);
    // Compare only the registered filename. Never open the foreign config.
    const auto filename = std::filesystem::path(argv[2]).filename().wstring();
    if (filename != alias + L".conf.dpapi" && filename != alias + L".conf") return transportFailure(6347U);
    if (!protectedChain(expectedImage, held) || !signedWireGuard(expectedImage)) return false;
    SERVICE_STATUS_PROCESS status{}; DWORD returned{};
    if (!QueryServiceStatusEx(service.value, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&status), sizeof(status), &returned))
        return transportFailure(6276, GetLastError());
    if (status.dwCurrentState != SERVICE_RUNNING || !status.dwProcessId) return transportFailure(6348U);
    Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, status.dwProcessId));
    wchar_t image[32768]{}; DWORD size = 32768;
    if (!process.value) return transportFailure(6277, GetLastError());
    if (!QueryFullProcessImageNameW(process.value, 0, image, &size)) return transportFailure(6278, GetLastError());
    if (!samePath(std::wstring(image, size), expectedImage)) return transportFailure(6349U);
    const auto wait = WaitForSingleObject(process.value, 0);
    if (wait == WAIT_FAILED) return transportFailure(6279, GetLastError());
    if (wait != WAIT_TIMEOUT) return transportFailure(6350U, wait);
    MIB_IF_ROW2 current{}; current.InterfaceLuid = vpn.InterfaceLuid;
    const auto interfaceStatus = readWindowsInterfaceRow(&current);
    if (interfaceStatus != NO_ERROR) return transportFailure(6280, interfaceStatus);
    return IsEqualGUID(current.InterfaceGuid, vpn.InterfaceGuid) && std::wstring_view(current.Alias) == alias
        ? true : transportFailure(6351U);
}
bool contains(std::wstring_view text, std::wstring_view marker) {
    return std::search(text.begin(), text.end(), marker.begin(), marker.end(), [](wchar_t a, wchar_t b) { return std::towlower(a) == std::towlower(b); }) != text.end();
}
void appendUnique(std::vector<WindowsForeignVpnOuterTransport>& values, WindowsForeignVpnOuterTransport value) {
    if (std::ranges::find(values, value) == values.end()) values.push_back(std::move(value));
}
} // namespace

std::optional<WindowsForeignVpnSocketBinding> projectWindowsForeignVpnSocketBinding(
    const WireGuardIpAddress& local, const std::span<const MIB_UNICASTIPADDRESS_ROW> addresses,
    const std::span<const std::uint64_t> physical, const std::span<const std::uint64_t> owned) noexcept {
    try {
        if (addresses.size() > 65536U || physical.size() > 1024U || owned.size() > 1024U ||
            (local.family != WireGuardAddressFamily::Ipv4 && local.family != WireGuardAddressFamily::Ipv6))
            return transportUnavailable(6383U, ERROR_INVALID_DATA);
        std::optional<std::uint64_t> owner;
        for (const auto& row : addresses) {
            if (!row.ValidLifetime || row.DadState != IpDadStatePreferred ||
                row.Address.si_family != (local.family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6)) continue;
            const auto* bytes = local.family == WireGuardAddressFamily::Ipv4
                ? reinterpret_cast<const std::uint8_t*>(&row.Address.Ipv4.sin_addr)
                : reinterpret_cast<const std::uint8_t*>(&row.Address.Ipv6.sin6_addr);
            if (std::memcmp(local.bytes.data(), bytes, local.family == WireGuardAddressFamily::Ipv4 ? 4U : 16U)) continue;
            if (!row.InterfaceLuid.Value || (owner && *owner != row.InterfaceLuid.Value))
                return WindowsForeignVpnSocketBinding{WindowsForeignVpnSocketBindingKind::Foreign};
            owner = row.InterfaceLuid.Value;
        }
        if (!owner) return WindowsForeignVpnSocketBinding{WindowsForeignVpnSocketBindingKind::Transient};
        if (std::ranges::find(owned, *owner) != owned.end())
            return WindowsForeignVpnSocketBinding{WindowsForeignVpnSocketBindingKind::OwnedTunnel, *owner};
        if (std::ranges::find(physical, *owner) != physical.end())
            return WindowsForeignVpnSocketBinding{WindowsForeignVpnSocketBindingKind::Physical, *owner};
        return WindowsForeignVpnSocketBinding{WindowsForeignVpnSocketBindingKind::Foreign, *owner};
    } catch (...) { return transportUnavailable(6383U); }
}

std::optional<std::uint64_t> resolveWindowsForeignVpnSocketUnderlay(
    const WireGuardEndpoint& peer, const std::optional<WireGuardIpAddress>& local,
    const std::span<const std::uint64_t> allowed,
    const std::function<bool(std::uint64_t, const WireGuardIpAddress&)>& ownsAddress,
    const std::function<bool(std::uint64_t, const WireGuardEndpoint&, const std::optional<WireGuardIpAddress>&)>& hasRoute,
    const std::function<std::optional<std::uint64_t>()>& globalRoute) noexcept
{
    try {
        if (allowed.empty() || allowed.size() > 1024U || !hasRoute || !remoteAddress(peer.address) || !peer.port)
            return transportUnavailable(6252U);
        if (local) {
            if (!ownsAddress || local->family != peer.address.family) return transportUnavailable(6252U);
            std::optional<std::uint64_t> selected;
            for (const auto luid : allowed) {
                if (!luid || !ownsAddress(luid, *local)) continue;
                if (selected && *selected != luid) return transportUnavailable(6253U); // ambiguous assigned source
                selected = luid;
            }
            if (!selected) return transportUnavailable(6251U);
            if (!hasRoute(*selected, peer, local)) return transportUnavailable(6250U);
            return selected;
        }
        const auto global = globalRoute ? globalRoute() : std::nullopt;
        if (!global || !*global || std::ranges::find(allowed, *global) == allowed.end())
            return transportUnavailable(6254U);
        return hasRoute(*global, peer, local) ? global : transportUnavailable(6250U);
    } catch (...) { return transportUnavailable(6255U); }
}
void observeOpenVpnParent(const PROCESSENTRY32W& candidate) {
    // Ancillary attribution only. Endpoint/image authority never depends on
    // another vendor's service or on the presence of an inactive TAP adapter.
    Handle parent(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, candidate.th32ParentProcessID));
    wchar_t image[32768]{}; DWORD chars = 32768U;
    const bool found = parent.value && QueryFullProcessImageNameW(parent.value, 0U, image, &chars);
    const auto status = found ? ERROR_SUCCESS : GetLastError();
    observe({.step = 6310U, .status = status, .processId = candidate.th32ProcessID,
        .parentProcessId = candidate.th32ParentProcessID, .accepted = found,
        .path = found ? std::filesystem::path(std::wstring(image, chars)) : std::filesystem::path{},
        .description = L"parent image (corroboration; not an authorization gate)"});
    struct Service { SC_HANDLE value{}; ~Service() { if (value) CloseServiceHandle(value); } };
    Service scm{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    if (!scm.value) { observe({.step = 6311U, .status = GetLastError(), .description = L"parent service SCM query"}); return; }
    // OpenVPN's two standard service names only. Never enumerate/read foreign
    // profiles or mistake AmneziaVPN-service for an owned Devour service.
    bool matched = false;
    for (const auto* name : {L"OpenVPNServiceInteractive", L"OpenVPNService", L"OpenVPNServiceLegacy"}) {
        Service service{OpenServiceW(scm.value, name, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG)};
        if (!service.value) { observe({.step = 6311U, .status = GetLastError(), .description = name}); continue; }
        SERVICE_STATUS_PROCESS state{}; DWORD bytes{};
        if (!QueryServiceStatusEx(service.value, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&state), sizeof(state), &bytes)) {
            observe({.step = 6312U, .status = GetLastError(), .description = name}); continue;
        }
        const bool parentMatches = state.dwCurrentState == SERVICE_RUNNING && state.dwProcessId == candidate.th32ParentProcessID;
        DWORD needed{}; (void)QueryServiceConfigW(service.value, nullptr, 0U, &needed);
        std::wstring account; DWORD queryStatus = ERROR_SUCCESS;
        if (needed >= sizeof(QUERY_SERVICE_CONFIGW) && needed <= 32768U) {
            std::vector<BYTE> storage(needed); auto* config = reinterpret_cast<QUERY_SERVICE_CONFIGW*>(storage.data());
            if (QueryServiceConfigW(service.value, config, needed, &needed)) {
                if (config->lpServiceStartName) account = config->lpServiceStartName;
            } else queryStatus = GetLastError();
        } else queryStatus = ERROR_INVALID_DATA;
        const bool trustedServiceParent = parentMatches && account == L"LocalSystem" && found &&
            _wcsicmp(std::filesystem::path(std::wstring(image, chars)).filename().c_str(), L"openvpnserv.exe") == 0;
        matched = matched || trustedServiceParent;
        observe({.step = 6313U, .status = queryStatus, .processId = state.dwProcessId,
            .parentProcessId = candidate.th32ParentProcessID, .accepted = trustedServiceParent,
            .description = std::wstring(name) + L" account=" + account + L" parentPidMatch=" + (parentMatches ? L"true" : L"false")});
    }
    observe({.step = 6314U, .processId = candidate.th32ProcessID, .parentProcessId = candidate.th32ParentProcessID,
        .accepted = matched, .description = L"OpenVPN parent/service corroboration complete (non-gating)"});
}

WindowsOpenVpnImageProof selectWindowsOpenVpnImageProof(const bool validAuthenticode,
    const std::wstring_view signer, const bool protectedImageChain) noexcept
{
    if (!validAuthenticode || signer != L"OpenVPN Inc.") return WindowsOpenVpnImageProof::Untrusted;
    return protectedImageChain ? WindowsOpenVpnImageProof::Protected : WindowsOpenVpnImageProof::SignedEndpointPinned;
}

WindowsOpenVpnImageProof proveWindowsOpenVpnImage(const std::filesystem::path& path,
    const WindowsOpenVpnImageProofSource& source, std::vector<std::shared_ptr<void>>& heldFiles) noexcept
{
    try {
        if (!path.is_absolute() || path != path.lexically_normal() ||
            CompareStringOrdinal(path.filename().c_str(), -1, L"openvpn.exe", -1, TRUE) != CSTR_EQUAL ||
            !source.pinPath || !source.verifiedSigner || !source.protectedImageChain)
            { transportFailure(6301U); return WindowsOpenVpnImageProof::Untrusted; }
        std::vector<std::shared_ptr<void>> pinned;
        if (!source.pinPath(path, pinned) || pinned.empty()) { transportFailure(6302U); return WindowsOpenVpnImageProof::Untrusted; }
        const auto signer = source.verifiedSigner(path);
        if (!signer || *signer != L"OpenVPN Inc.") { transportFailure(6221U); return WindowsOpenVpnImageProof::Untrusted; }
        bool protectedImage = false;
        {
            WindowsManagedAwgDiagnosticCheckpoint optionalAclProbe;
            protectedImage = source.protectedImageChain(path);
        }
        const auto proof = selectWindowsOpenVpnImageProof(true, *signer, protectedImage);
        observe({.step = 6303U, .accepted = true, .path = path, .signer = *signer,
            .description = protectedImage ? L"protected signed OpenVPN" : L"signed writable OpenVPN: exact remote endpoint only"});
        heldFiles.insert(heldFiles.end(), pinned.begin(), pinned.end());
        return proof;
    } catch (...) { transportFailure(6305U); return WindowsOpenVpnImageProof::Untrusted; }
}

WindowsOpenVpnImageProof pinWindowsOpenVpnImage(const std::filesystem::path& path,
    std::vector<std::shared_ptr<void>>& heldFiles) noexcept
{
    try {
        HANDLE leaf = nullptr;
        WindowsOpenVpnImageProofSource source;
        source.pinPath = [&](const auto& executable, auto& pinned) {
            std::vector<std::filesystem::path> chain;
            for (auto part = executable;; part = part.parent_path()) { chain.push_back(part); if (part == part.root_path()) break; }
            std::reverse(chain.begin(), chain.end());
            for (std::size_t i = 0; i < chain.size(); ++i) {
                const bool file = i + 1U == chain.size();
                const auto handle = CreateFileW(chain[i].c_str(), FILE_READ_ATTRIBUTES | (file ? GENERIC_READ : 0U),
                    file ? FILE_SHARE_READ : FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                    FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
                if (handle == INVALID_HANDLE_VALUE) return transportFailure(6299U, GetLastError());
                pinned.emplace_back(handle, [](void* value) { if (value) CloseHandle(value); });
                FILE_ATTRIBUTE_TAG_INFO attributes{};
                if (!GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &attributes, sizeof(attributes)))
                    return transportFailure(6300U, GetLastError());
                if ((attributes.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
                    (((attributes.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0U) != file)) return transportFailure(6304U);
                observe({.step = 6300U, .accepted = true, .path = chain[i], .description = L"non-reparse component held against replacement"});
                if (file) leaf = handle;
            }
            return true;
        };
        source.verifiedSigner = [&](const auto& executable) { return verifiedPublisher(executable, true, leaf); };
        source.protectedImageChain = [](const auto& executable) {
            HeldFiles protectedFiles; return protectedChain(executable, protectedFiles, nullptr, false);
        };
        return proveWindowsOpenVpnImage(path, source, heldFiles);
    } catch (...) { transportFailure(6306U); return WindowsOpenVpnImageProof::Untrusted; }
}

bool rememberWindowsOpenVpnEndpoint(std::vector<WindowsForeignVpnRememberedEndpoint>& cache,
    const MIB_IF_ROW2& vpn, const WindowsForeignVpnOuterTransport& peer) noexcept {
    try {
        if (!vpn.InterfaceLuid.Value || (peer.proof != WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint &&
                peer.proof != WindowsForeignVpnTransportProof::OpenVpnEstablishedTcp) ||
            !peer.underlayLuid || peer.localPort || !peer.endpoint.port || !remoteAddress(peer.endpoint.address) ||
            !peer.executablePath.is_absolute() || (peer.ipProtocol != IPPROTO_TCP && peer.ipProtocol != IPPROTO_UDP))
            return transportFailure(6385U, ERROR_INVALID_DATA);
        WindowsForeignVpnRememberedEndpoint learned{.interfaceLuid = vpn.InterfaceLuid.Value, .transport = peer};
        learned.transport.proof = WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint;
        std::memcpy(learned.interfaceGuid.data(), &vpn.InterfaceGuid, learned.interfaceGuid.size());
        std::erase_if(cache, [&](const auto& old) {
            return old == learned ||
                (old.interfaceLuid == learned.interfaceLuid && old.interfaceGuid != learned.interfaceGuid) ||
                (old.interfaceGuid == learned.interfaceGuid && old.interfaceLuid != learned.interfaceLuid);
        });
        const auto sameAdapter = [&](const auto& old) {
            return old.interfaceLuid == learned.interfaceLuid && old.interfaceGuid == learned.interfaceGuid;
        };
        while (static_cast<std::size_t>(std::ranges::count_if(cache, sameAdapter)) >= MaximumWindowsRememberedOpenVpnEndpointsPerAdapter) {
            const auto oldest = std::ranges::find_if(cache, sameAdapter); cache.erase(oldest);
        }
        // Bound total observation memory independently of the number of old
        // adapters. Retiring one oldest tuple never grants wider authority.
        while (cache.size() >= MaximumPeers) cache.erase(cache.begin());
        cache.push_back(std::move(learned));
        observe({.step = 6389U, .interfaceLuid = peer.underlayLuid, .accepted = true, .path = peer.executablePath,
            .description = L"remembered exact observed physical OpenVPN endpoint", .remote = peer.endpoint, .ipProtocol = peer.ipProtocol});
        return true;
    } catch (...) { return transportFailure(6385U); }
}

std::vector<WindowsForeignVpnOuterTransport> projectWindowsRememberedOpenVpnEndpoints(
    const std::span<const WindowsForeignVpnRememberedEndpoint> remembered, const MIB_IF_ROW2& vpn,
    const std::span<const std::uint64_t> underlays,
    const std::function<bool(const WindowsForeignVpnOuterTransport&)>& revalidate) noexcept
{
    try {
        std::vector<WindowsForeignVpnOuterTransport> result;
        if (!revalidate || remembered.size() > MaximumPeers || underlays.size() > 1024U) {
            transportFailure(6378U, ERROR_INVALID_PARAMETER); return result;
        }
        std::array<std::uint8_t, 16U> guid{}; std::memcpy(guid.data(), &vpn.InterfaceGuid, guid.size());
        for (const auto& entry : remembered) {
            const auto& peer = entry.transport;
            if (entry.interfaceLuid != vpn.InterfaceLuid.Value || entry.interfaceGuid != guid ||
                peer.proof != WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint ||
                (peer.ipProtocol != IPPROTO_TCP && peer.ipProtocol != IPPROTO_UDP) || peer.localPort ||
                !peer.endpoint.port || !remoteAddress(peer.endpoint.address) || !peer.executablePath.is_absolute() ||
                !peer.underlayLuid || std::ranges::find(underlays, peer.underlayLuid) == underlays.end()) {
                observe({.step = 6371U, .interfaceLuid = peer.underlayLuid, .path = peer.executablePath,
                    .description = L"remembered endpoint outside exact adapter/physical/tuple authority; ignored", .remote = peer.endpoint});
                continue;
            }
            if (!revalidate(peer)) {
                observe({.step = 6372U, .interfaceLuid = peer.underlayLuid, .path = peer.executablePath,
                    .description = L"remembered endpoint image/physical route revalidation refused", .remote = peer.endpoint});
                continue;
            }
            appendUnique(result, peer);
        }
        return result;
    } catch (...) { transportFailure(6377U); return {}; }
}

std::optional<std::vector<WireGuardEndpoint>> parseWindowsWireGuardEndpointTelemetry(
    std::string_view endpoints, std::string_view handshakes, std::uint64_t now, std::uint32_t maximumAge) noexcept {
    try {
        if (!now || !maximumAge || maximumAge > 3600U) return transportUnavailable(6286U, ERROR_INVALID_PARAMETER);
        const auto peers = telemetryLines(endpoints), times = telemetryLines(handshakes);
        if (!peers || !times || peers->size() != times->size()) return transportUnavailable(6285U, ERROR_INVALID_DATA);
        std::vector<WireGuardEndpoint> result;
        for (const auto& [key, value] : *peers) {
            const auto time = times->find(key); if (time == times->end()) return transportUnavailable(6285U, ERROR_INVALID_DATA);
            std::uint64_t stamp{}; const auto& raw = time->second;
            const auto parsed = std::from_chars(raw.data(), raw.data() + raw.size(), stamp);
            if (parsed.ec != std::errc{} || parsed.ptr != raw.data() + raw.size() || stamp > now) return transportUnavailable(6285U, ERROR_INVALID_DATA);
            if (value == "(none)" || !stamp || now - stamp > maximumAge) continue;
            const auto peer = endpoint(value); if (!peer) return transportUnavailable(6285U, ERROR_INVALID_DATA);
            if (std::ranges::find(result, *peer) == result.end()) result.push_back(*peer);
        }
        if (result.empty()) return transportUnavailable(6374U, ERROR_NO_DATA);
        return result;
    } catch (...) { return transportUnavailable(6360U); }
}

std::optional<std::vector<WireGuardEndpoint>> queryWindowsWireGuardEndpointTelemetry(
    const std::filesystem::path& executable, std::wstring_view adapter, std::uint32_t budget,
    std::uint64_t now, std::uint32_t maximumAge) noexcept {
    try {
        if (!executable.is_absolute() || !adapterName(adapter) || !budget || budget > 5000U) return transportUnavailable(6286U, ERROR_INVALID_PARAMETER);
        const auto deadline = GetTickCount64() + budget;
        const auto endpoints = query(executable, adapter, L"endpoints", deadline);
        if (!endpoints) return transportUnavailable(6287U);
        const auto times = query(executable, adapter, L"latest-handshakes", deadline);
        return times ? parseWindowsWireGuardEndpointTelemetry(*endpoints, *times, now, maximumAge) : transportUnavailable(6287U);
    } catch (...) { return transportUnavailable(6360U); }
}

std::optional<std::vector<WindowsForeignVpnOuterTransport>> projectWindowsOpenVpnEstablishedTcp(
    std::span<const MIB_TCPROW_OWNER_PID> ipv4, std::span<const MIB_TCP6ROW_OWNER_PID> ipv6,
    std::uint32_t pid, const std::filesystem::path& executable, std::span<const std::uint64_t> allowed,
    const WindowsForeignVpnUnderlayResolver& resolve, const WindowsOpenVpnImageProof imageProof) noexcept {
    WindowsManagedAwgDiagnosticCheckpoint checkpoint;
    try {
        if (imageProof == WindowsOpenVpnImageProof::Untrusted || !pid || !executable.is_absolute() || !resolve || allowed.empty() || allowed.size() > 1024U || ipv4.size() + ipv6.size() > 65536U)
            { transportFailure(6361U, ERROR_INVALID_PARAMETER); checkpoint.retain(); return std::nullopt; }
        std::vector<WindowsForeignVpnOuterTransport> result;
        const auto add = [&](const WireGuardEndpoint& remote, const WireGuardIpAddress& local) {
            if (!remote.port || !remoteAddress(remote.address)) return;
            const auto luid = resolve(remote, local);
            if (!luid || !*luid || std::ranges::find(allowed, *luid) == allowed.end()) return;
            appendUnique(result, {*luid, remote, IPPROTO_TCP, imageProof == WindowsOpenVpnImageProof::Protected
                ? WindowsForeignVpnTransportProof::OpenVpnEstablishedTcp : WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint, executable});
        };
        for (const auto& row : ipv4) {
            if (row.dwOwningPid != pid) continue;
            WireGuardEndpoint remote; WireGuardIpAddress local;
            remote.port = ntohs(static_cast<u_short>(row.dwRemotePort));
            std::memcpy(remote.address.bytes.data(), &row.dwRemoteAddr, 4); std::memcpy(local.bytes.data(), &row.dwLocalAddr, 4);
            observe({.step = 6320U, .status = row.dwState, .processId = pid, .accepted = row.dwState == MIB_TCP_STATE_ESTAB && remoteAddress(remote.address),
                .path = executable, .description = L"owner TCP IPv4 row (status = TCP state)", .localAddress = local, .remote = remote,
                .localPort = ntohs(static_cast<u_short>(row.dwLocalPort)), .ipProtocol = IPPROTO_TCP});
            if (row.dwState != MIB_TCP_STATE_ESTAB || row.dwRemotePort > 65535U) continue;
            add(remote, local);
        }
        for (const auto& row : ipv6) {
            if (row.dwOwningPid != pid) continue;
            WireGuardEndpoint remote; WireGuardIpAddress local; remote.address.family = local.family = WireGuardAddressFamily::Ipv6;
            remote.port = ntohs(static_cast<u_short>(row.dwRemotePort)); std::memcpy(remote.address.bytes.data(), row.ucRemoteAddr, 16);
            std::memcpy(local.bytes.data(), row.ucLocalAddr, 16);
            observe({.step = 6321U, .status = row.dwState, .processId = pid, .accepted = row.dwState == MIB_TCP_STATE_ESTAB && !row.dwRemoteScopeId && remoteAddress(remote.address),
                .path = executable, .description = L"owner TCP IPv6 row (status = TCP state)", .localAddress = local, .remote = remote,
                .localPort = ntohs(static_cast<u_short>(row.dwLocalPort)), .ipProtocol = IPPROTO_TCP});
            if (row.dwState != MIB_TCP_STATE_ESTAB || row.dwRemotePort > 65535U || row.dwRemoteScopeId) continue;
            add(remote, local);
        }
        if (result.empty()) { transportFailure(6324U); checkpoint.retain(); return std::nullopt; }
        if (result.size() > MaximumPeers) { transportFailure(6362U, ERROR_BUFFER_OVERFLOW); checkpoint.retain(); return std::nullopt; }
        return result;
    } catch (...) { transportFailure(6363U); checkpoint.retain(); return std::nullopt; }
}

std::optional<std::vector<WindowsForeignVpnOuterTransport>> projectWindowsLanOnlyOpenVpnTcp(
    const std::optional<std::vector<MIB_TCPROW_OWNER_PID>>& ipv4,
    const std::optional<std::vector<MIB_TCP6ROW_OWNER_PID>>& ipv6,
    const std::uint32_t pid, const std::filesystem::path& executable,
    const std::span<const std::uint64_t> physical, const std::span<const std::uint64_t> owned,
    const WindowsForeignVpnUnderlayResolver& resolve, const WindowsForeignVpnSocketBindingSource& binding,
    const WindowsOpenVpnImageProof imageProof, bool* const serverSocketObserved) noexcept {
    WindowsManagedAwgDiagnosticCheckpoint checkpoint;
    const auto fail = [&](const std::uint32_t step) -> std::optional<std::vector<WindowsForeignVpnOuterTransport>> {
        transportFailure(step); checkpoint.retain(); return std::nullopt;
    };
    try {
        if (serverSocketObserved) *serverSocketObserved = false;
        observe({.step = 6265U, .processId = pid, .accepted = ipv4.has_value(),
            .description = L"TCP IPv4 table available=" + std::to_wstring(ipv4.has_value()) + L" rows=" + std::to_wstring(ipv4 ? ipv4->size() : 0U)});
        observe({.step = 6266U, .processId = pid, .accepted = ipv6.has_value(),
            .description = L"TCP IPv6 table available=" + std::to_wstring(ipv6.has_value()) + L" rows=" + std::to_wstring(ipv6 ? ipv6->size() : 0U)});
        if (imageProof == WindowsOpenVpnImageProof::Untrusted || !pid || !executable.is_absolute() || !resolve || !binding ||
            physical.size() > 1024U || owned.size() > 1024U ||
            (ipv4 ? ipv4->size() : 0U) + (ipv6 ? ipv6->size() : 0U) > 65536U) return fail(6361U);
        if (!ipv4 && !ipv6) return fail(6264U);
        std::vector<WindowsForeignVpnOuterTransport> result;
        const auto add = [&](const auto& remote, const auto& local) {
            if (!remote.port || !remoteAddress(remote.address)) return true;
            if (serverSocketObserved) *serverSocketObserved = true;
            const auto source = binding(local);
            if (!source) { transportFailure(6383U); return false; }
            observe({.step = source->kind == WindowsForeignVpnSocketBindingKind::OwnedTunnel ? 6380U :
                    source->kind == WindowsForeignVpnSocketBindingKind::Transient ? 6382U :
                    source->kind == WindowsForeignVpnSocketBindingKind::Physical ? 6384U : 6381U,
                .interfaceLuid = source->interfaceLuid, .accepted = source->kind != WindowsForeignVpnSocketBindingKind::Foreign,
                .path = executable, .description = L"OpenVPN established socket source ownership", .localAddress = local, .remote = remote,
                .ipProtocol = IPPROTO_TCP});
            if (source->kind == WindowsForeignVpnSocketBindingKind::Foreign) { transportFailure(6381U); return false; }
            if (source->kind == WindowsForeignVpnSocketBindingKind::Transient) return true;
            if (source->kind == WindowsForeignVpnSocketBindingKind::OwnedTunnel) {
                if (!source->interfaceLuid || std::ranges::find(owned, source->interfaceLuid) == owned.end()) {
                    transportFailure(6381U); return false;
                }
                appendUnique(result, {source->interfaceLuid, remote, IPPROTO_TCP,
                    WindowsForeignVpnTransportProof::OwnedTunnelOpenVpnEndpoint, executable});
                return true;
            }
            const auto luid = resolve(remote, local);
            // A temporarily vanished route grants no new exception. Previously
            // learned exact endpoints are independently projected afterwards.
            if (!luid) return true;
            if (!*luid || *luid != source->interfaceLuid || std::ranges::find(physical, *luid) == physical.end()) {
                transportFailure(6381U); return false;
            }
            appendUnique(result, {*luid, remote, IPPROTO_TCP, imageProof == WindowsOpenVpnImageProof::Protected
                ? WindowsForeignVpnTransportProof::OpenVpnEstablishedTcp : WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint, executable});
            return true;
        };
        if (ipv4) for (const auto& row : *ipv4) {
            if (row.dwOwningPid != pid) continue;
            WireGuardEndpoint remote; WireGuardIpAddress local;
            remote.port = ntohs(static_cast<u_short>(row.dwRemotePort));
            std::memcpy(remote.address.bytes.data(), &row.dwRemoteAddr, 4U); std::memcpy(local.bytes.data(), &row.dwLocalAddr, 4U);
            observe({.step = 6320U, .status = row.dwState, .processId = pid, .accepted = row.dwState == MIB_TCP_STATE_ESTAB && remoteAddress(remote.address),
                .path = executable, .description = L"owner TCP IPv4 row (status = TCP state)", .localAddress = local, .remote = remote,
                .localPort = ntohs(static_cast<u_short>(row.dwLocalPort)), .ipProtocol = IPPROTO_TCP});
            if (row.dwState == MIB_TCP_STATE_ESTAB && row.dwRemotePort <= 65535U && !add(remote, local)) return fail(6381U);
        }
        if (ipv6) for (const auto& row : *ipv6) {
            if (row.dwOwningPid != pid) continue;
            WireGuardEndpoint remote; WireGuardIpAddress local; remote.address.family = local.family = WireGuardAddressFamily::Ipv6;
            remote.port = ntohs(static_cast<u_short>(row.dwRemotePort));
            std::memcpy(remote.address.bytes.data(), row.ucRemoteAddr, 16U); std::memcpy(local.bytes.data(), row.ucLocalAddr, 16U);
            observe({.step = 6321U, .status = row.dwState, .processId = pid, .accepted = row.dwState == MIB_TCP_STATE_ESTAB && !row.dwRemoteScopeId && remoteAddress(remote.address),
                .path = executable, .description = L"owner TCP IPv6 row (status = TCP state)", .localAddress = local, .remote = remote,
                .localPort = ntohs(static_cast<u_short>(row.dwLocalPort)), .ipProtocol = IPPROTO_TCP});
            if (row.dwState == MIB_TCP_STATE_ESTAB && row.dwRemotePort <= 65535U && !row.dwRemoteScopeId && !add(remote, local)) return fail(6381U);
        }
        if (result.size() > MaximumPeers) return fail(6362U);
        if (result.empty()) checkpoint.retain();
        return result;
    } catch (...) { return fail(6363U); }
}

std::optional<std::vector<WindowsForeignVpnOuterTransport>> projectWindowsLanOnlyOpenVpnUdp(
    const std::span<const MIB_UDPROW_OWNER_PID> ipv4, const std::span<const MIB_UDP6ROW_OWNER_PID> ipv6,
    const std::uint32_t processId, const std::filesystem::path& executable,
    const std::span<const std::uint64_t> underlays,
    const std::function<bool(std::uint64_t, const WireGuardIpAddress&)>& localAddressOnUnderlay) noexcept
{
    try {
        if (!processId || !executable.is_absolute() || underlays.empty() || underlays.size() > 64U ||
            ipv4.size() > 65536U || ipv6.size() > 65536U) return transportUnavailable(6364U, ERROR_INVALID_PARAMETER);
        std::vector<WindowsForeignVpnOuterTransport> result;
        const auto append = [&](const auto& row, const WireGuardIpAddress& local) {
            if (row.dwOwningPid != processId) return true;
            observe({.step = 6322U, .processId = processId, .accepted = true, .path = executable,
                .description = L"owner UDP row (remote endpoint unavailable from Windows owner table)", .localAddress = local,
                .localPort = ntohs(static_cast<u_short>(row.dwLocalPort)), .ipProtocol = IPPROTO_UDP});
            if ((row.dwLocalPort & 0xffff0000U) != 0U) return transportFailure(6365U, ERROR_INVALID_DATA);
            const auto port = ntohs(static_cast<u_short>(row.dwLocalPort));
            if (!port) return transportFailure(6366U, ERROR_INVALID_DATA);
            const bool bound = std::ranges::any_of(local.bytes, [](const auto byte) { return byte != 0U; });
            bool matched = false;
            for (const auto luid : underlays) {
                if (!luid) return transportFailure(6367U, ERROR_INVALID_PARAMETER);
                if (bound && (!localAddressOnUnderlay || !localAddressOnUnderlay(luid, local))) continue;
                matched = true;
                appendUnique(result, {.underlayLuid = luid, .endpoint = {{.family = local.family}, 0U},
                    .ipProtocol = IPPROTO_UDP, .proof = WindowsForeignVpnTransportProof::LanOnlyOpenVpnUdp,
                    .executablePath = executable, .localPort = port});
            }
            if (!matched) return transportFailure(6368U);
            return result.size() <= MaximumPeers ? true : transportFailure(6369U, ERROR_BUFFER_OVERFLOW);
        };
        for (const auto& row : ipv4) {
            WireGuardIpAddress local{.family = WireGuardAddressFamily::Ipv4};
            std::memcpy(local.bytes.data(), &row.dwLocalAddr, 4U);
            if (!append(row, local)) return std::nullopt;
        }
        for (const auto& row : ipv6) {
            WireGuardIpAddress local{.family = WireGuardAddressFamily::Ipv6};
            std::memcpy(local.bytes.data(), row.ucLocalAddr, 16U);
            if (!append(row, local)) return std::nullopt;
        }
        return result;
    } catch (...) { return transportUnavailable(6370U); }
}

std::optional<std::vector<WindowsForeignVpnOuterTransport>> projectWindowsOpenVpnAvailableTcpTables(
    const std::optional<std::vector<MIB_TCPROW_OWNER_PID>>& ipv4,
    const std::optional<std::vector<MIB_TCP6ROW_OWNER_PID>>& ipv6,
    const std::uint32_t pid, const std::filesystem::path& executable,
    const std::span<const std::uint64_t> underlays, const WindowsForeignVpnUnderlayResolver& resolve,
    const WindowsOpenVpnImageProof proof) noexcept
{
    try {
        observe({.step = 6265U, .processId = pid, .accepted = ipv4.has_value(),
            .description = L"TCP IPv4 table available=" + std::to_wstring(ipv4.has_value()) + L" rows=" + std::to_wstring(ipv4 ? ipv4->size() : 0U)});
        observe({.step = 6266U, .processId = pid, .accepted = ipv6.has_value(),
            .description = L"TCP IPv6 table available=" + std::to_wstring(ipv6.has_value()) + L" rows=" + std::to_wstring(ipv6 ? ipv6->size() : 0U)});
        if (!ipv4 && !ipv6) return transportUnavailable(6264U);
        return projectWindowsOpenVpnEstablishedTcp(ipv4 ? std::span<const MIB_TCPROW_OWNER_PID>(*ipv4) : std::span<const MIB_TCPROW_OWNER_PID>{},
            ipv6 ? std::span<const MIB_TCP6ROW_OWNER_PID>(*ipv6) : std::span<const MIB_TCP6ROW_OWNER_PID>{}, pid, executable, underlays, resolve, proof);
    } catch (...) { return transportUnavailable(6264U); }
}

std::optional<std::vector<WindowsForeignVpnOuterTransport>> projectWindowsLanOnlyOpenVpnAvailableUdpTables(
    const std::optional<std::vector<MIB_UDPROW_OWNER_PID>>& ipv4,
    const std::optional<std::vector<MIB_UDP6ROW_OWNER_PID>>& ipv6,
    const std::uint32_t pid, const std::filesystem::path& executable,
    const std::span<const std::uint64_t> underlays,
    const std::function<bool(std::uint64_t, const WireGuardIpAddress&)>& ownsAddress) noexcept
{
    try {
        observe({.step = 6268U, .processId = pid, .accepted = ipv4.has_value(),
            .description = L"UDP IPv4 table available=" + std::to_wstring(ipv4.has_value()) + L" rows=" + std::to_wstring(ipv4 ? ipv4->size() : 0U)});
        observe({.step = 6269U, .processId = pid, .accepted = ipv6.has_value(),
            .description = L"UDP IPv6 table available=" + std::to_wstring(ipv6.has_value()) + L" rows=" + std::to_wstring(ipv6 ? ipv6->size() : 0U)});
        if (!ipv4 && !ipv6) return transportUnavailable(6267U);
        return projectWindowsLanOnlyOpenVpnUdp(ipv4 ? std::span<const MIB_UDPROW_OWNER_PID>(*ipv4) : std::span<const MIB_UDPROW_OWNER_PID>{},
            ipv6 ? std::span<const MIB_UDP6ROW_OWNER_PID>(*ipv6) : std::span<const MIB_UDP6ROW_OWNER_PID>{}, pid, executable, underlays, ownsAddress);
    } catch (...) { return transportUnavailable(6267U); }
}


std::optional<WindowsForeignVpnOuterTransport> makeWindowsOpenVpnReconnectEvidence(
    const std::filesystem::path& executable, const WindowsOpenVpnImageProof imageProof,
    const bool liveProcess, const bool completeTcpTables, const bool completeUdpTables,
    const bool serverSocketObserved, const bool ownerUdpSocket) noexcept
{
    try {
        if (!executable.is_absolute() || imageProof == WindowsOpenVpnImageProof::Untrusted || !liveProcess ||
            !completeTcpTables || !completeUdpTables || serverSocketObserved || ownerUdpSocket) return std::nullopt;
        return WindowsForeignVpnOuterTransport{.proof = WindowsForeignVpnTransportProof::ReconnectingOpenVpn,
            .executablePath = executable};
    } catch (...) { return std::nullopt; }
}

std::optional<std::vector<WindowsForeignVpnOuterTransport>> readWindowsForeignVpnTransports(
    const MIB_IF_ROW2& vpn, std::span<const std::uint64_t> allowed,
    const WindowsForeignVpnTransportConfiguration& configuration) noexcept {
    ObserveScope observing(configuration.observer);
    WindowsManagedAwgDiagnosticCheckpoint checkpoint;
    const auto failed = [&](const std::uint32_t step = 6317U) { transportFailure(step); checkpoint.retain(); return std::nullopt; };
    try {
        if (!vpn.InterfaceLuid.Value || vpn.OperStatus != IfOperStatusUp || allowed.empty() || allowed.size() > 1024U ||
            std::ranges::find(allowed, vpn.InterfaceLuid.Value) != allowed.end()) return failed(6330U);
        const auto aliasEnd = std::find(std::begin(vpn.Alias), std::end(vpn.Alias), L'\0');
        const auto descriptionEnd = std::find(std::begin(vpn.Description), std::end(vpn.Description), L'\0');
        if (aliasEnd == std::end(vpn.Alias) || descriptionEnd == std::end(vpn.Description)) return failed(6331U);
        const std::wstring_view alias(vpn.Alias, aliasEnd - std::begin(vpn.Alias)), description(vpn.Description, descriptionEnd - std::begin(vpn.Description));
        const bool wg = contains(description, L"WireGuard") || contains(alias, L"WireGuard");
        const bool dco = contains(description, L"ovpn-dco") || contains(description, L"Data Channel Offload");
        const bool openVpn = !dco && (contains(description, L"TAP-Windows") || contains(description, L"OpenVPN"));
        observe({.step = 6332U, .interfaceLuid = vpn.InterfaceLuid.Value, .accepted = wg || openVpn,
            .description = std::wstring(alias) + L" / " + std::wstring(description)});
        std::vector<WindowsForeignVpnOuterTransport> result;
        if (wg) {
            HRESULT folderStatus = S_OK;
            const auto base = programFiles(FOLDERID_ProgramFiles, &folderStatus);
            if (base.empty()) { transportFailure(6203, static_cast<std::uint32_t>(folderStatus)); return failed(); }
            const auto root = base / L"WireGuard", tool = root / L"wg.exe"; HeldFiles held; HANDLE leaf{};
            if (!wireGuardService(vpn, root / L"wireguard.exe", held) || !protectedChain(tool, held, &leaf)) return failed();
            if (!configuration.wireGuardToolExpectedSha256.empty()) {
                const auto digest = hashFile(leaf); if (!digest) return failed(6219U);
                if (*digest != configuration.wireGuardToolExpectedSha256) return failed(6289U);
            } else if (!signedWireGuard(tool)) return failed();
            const auto now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
            if (now <= 0) return failed(6353U);
            const auto peers = queryWindowsWireGuardEndpointTelemetry(tool, alias, configuration.queryBudgetMs, static_cast<std::uint64_t>(now), configuration.maximumHandshakeAgeSeconds);
            if (!peers) return failed();
            for (const auto& peer : *peers) { const auto luid = underlay(peer, std::nullopt, allowed); if (!luid) return failed();
                appendUnique(result, {*luid, peer, IPPROTO_UDP, WindowsForeignVpnTransportProof::WireGuardPeer, {}}); }
        } else if (openVpn) {
            Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
            if (snapshot.value == INVALID_HANDLE_VALUE) { transportFailure(6290, GetLastError()); return failed(); }
            PROCESSENTRY32W entry{}; entry.dwSize = sizeof(entry);
            if (!Process32FirstW(snapshot.value, &entry)) {
                const auto error = GetLastError();
                if (error != ERROR_NO_MORE_FILES) transportFailure(6291, error);
                return failed(6336U);
            }
            std::size_t count{}; bool candidateFailure = false;
            do {
                if (++count > 32768U) return failed(6333U);
                if (CompareStringOrdinal(entry.szExeFile, -1, L"openvpn.exe", -1, TRUE) != CSTR_EQUAL) continue;
                observe({.step = 6334U, .processId = entry.th32ProcessID, .parentProcessId = entry.th32ParentProcessID,
                    .accepted = true, .path = entry.szExeFile, .description = L"OpenVPN process candidate"});
                WindowsManagedAwgDiagnosticCheckpoint processCheckpoint;
                const auto candidateFailed = [&](const std::uint32_t step = 6317U) {
                    transportFailure(step); processCheckpoint.retain(); return false;
                };
                const auto assessCandidate = [&]() -> bool {
                    Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, entry.th32ProcessID));
                    wchar_t image[32768]{}; DWORD chars = 32768;
                    if (!process.value) {
                        const auto error = GetLastError();
                        if (error == ERROR_INVALID_PARAMETER) {
                            observe({.step = 6292U, .status = error, .processId = entry.th32ProcessID,
                                .description = L"candidate exited before process open; ignored"}); return true;
                        }
                        transportFailure(6292, error); processCheckpoint.retain(); return candidateFailed();
                    }
                    const auto initialWait = WaitForSingleObject(process.value, 0);
                    if (initialWait == WAIT_OBJECT_0) {
                        observe({.step = 6296U, .processId = entry.th32ProcessID, .description = L"candidate already exited; ignored"}); return true;
                    }
                    if (initialWait != WAIT_TIMEOUT) {
                        transportFailure(6296U, initialWait == WAIT_FAILED ? GetLastError() : initialWait);
                        processCheckpoint.retain(); return candidateFailed(6296U);
                    }
                    if (!QueryFullProcessImageNameW(process.value, 0, image, &chars)) {
                        transportFailure(6293, GetLastError()); processCheckpoint.retain(); return candidateFailed();
                    }
                    const std::filesystem::path executable(std::wstring(image, chars));
                    observe({.step = 6293U, .processId = entry.th32ProcessID, .parentProcessId = entry.th32ParentProcessID,
                        .accepted = true, .path = executable, .description = L"live candidate image path"});
                    observeOpenVpnParent(entry);
                    std::vector<std::shared_ptr<void>> held;
                    const auto imageProof = pinWindowsOpenVpnImage(executable, held);
                    if (imageProof == WindowsOpenVpnImageProof::Untrusted) { processCheckpoint.retain(); return candidateFailed(); }
                    if (imageProof == WindowsOpenVpnImageProof::SignedEndpointPinned && !configuration.allowLanOnlyOpenVpnSockets)
                        { processCheckpoint.retain(); return candidateFailed(6335U); }
                    // Observe sockets only after pinning the live process. A stale
                    // pre-enumeration PID row must not be attributed to a reused PID.
                    std::optional<std::vector<WindowsForeignVpnOuterTransport>> peers;
                    bool serverSocketObserved = false, completeTcpTables = false;
                    {
                        WindowsManagedAwgDiagnosticCheckpoint optionalTcpFamily;
                        std::optional<std::vector<MIB_TCPROW_OWNER_PID>> ipv4;
                        std::optional<std::vector<MIB_TCP6ROW_OWNER_PID>> ipv6;
                        WindowsManagedAwgDiagnosticDetail tableFailure;
                        {
                            WindowsManagedAwgDiagnosticScope tableDiagnostics;
                            ipv4 = tcpTable<MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID>(AF_INET);
                            ipv6 = tcpTable<MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID>(AF_INET6);
                            tableFailure = windowsManagedAwgDiagnosticDetail();
                        }
                        // An optional family read must not mask a definitive
                        // foreign-source refusal from a positively read family.
                        if (!ipv4 && !ipv6 && tableFailure.step != WindowsManagedAwgDiagnosticStep::None)
                            windowsManagedAwgDiagnosticFailure(tableFailure.step, tableFailure.status);
                        const auto resolver = [&](const auto& peer, const auto& local) { return underlay(peer, local, allowed); };
                        completeTcpTables = ipv4.has_value() && ipv6.has_value();
                        if (configuration.allowLanOnlyOpenVpnSockets)
                            peers = projectWindowsLanOnlyOpenVpnTcp(ipv4, ipv6, entry.th32ProcessID, executable, allowed,
                                configuration.ownedTunnelLuids, resolver,
                                [&](const auto& local) { return socketBinding(local, allowed, configuration.ownedTunnelLuids); }, imageProof,
                                &serverSocketObserved);
                        else
                            peers = projectWindowsOpenVpnAvailableTcpTables(ipv4, ipv6, entry.th32ProcessID, executable, allowed,
                                resolver, imageProof);
                        if (!peers) optionalTcpFamily.retain();
                    }
                    // A source assigned to an unowned/ambiguous interface is a
                    // hard refusal even when an older physical peer is cached.
                    // An empty successful projection instead permits bounded
                    // learned authority during an actual reconnect transient.
                    if (configuration.allowLanOnlyOpenVpnSockets && !peers) {
                        processCheckpoint.retain(); return candidateFailed();
                    }
                    const auto socketWait = WaitForSingleObject(process.value, 0U);
                    if (socketWait == WAIT_OBJECT_0) {
                        observe({.step = 6294U, .processId = entry.th32ProcessID, .description = L"candidate exited during socket observation; ignored"}); return true;
                    }
                    if (socketWait != WAIT_TIMEOUT) {
                        transportFailure(6294U, socketWait == WAIT_FAILED ? GetLastError() : socketWait);
                        return candidateFailed(6294U);
                    }
                    if (!peers && !configuration.allowLanOnlyOpenVpnSockets) { processCheckpoint.retain(); return candidateFailed(6324U); }
                    std::vector<WindowsForeignVpnOuterTransport> udpPeers;
                    bool completeUdpTables = false, ownerUdpSocket = false;
                    if (configuration.allowLanOnlyOpenVpnSockets) {
                        WindowsManagedAwgDiagnosticCheckpoint optionalUdp;
                        const auto udp4 = udpTable<MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID>(AF_INET);
                        const auto udp6 = udpTable<MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID>(AF_INET6);
                        completeUdpTables = udp4.has_value() && udp6.has_value();
                        ownerUdpSocket = (udp4 && std::ranges::any_of(*udp4, [&](const auto& row) { return row.dwOwningPid == entry.th32ProcessID; })) ||
                            (udp6 && std::ranges::any_of(*udp6, [&](const auto& row) { return row.dwOwningPid == entry.th32ProcessID; }));
                        if (imageProof == WindowsOpenVpnImageProof::SignedEndpointPinned) {
                            observe({.step = 6268U, .processId = entry.th32ProcessID, .accepted = udp4.has_value(),
                                .description = L"UDP IPv4 table available=" + std::to_wstring(udp4.has_value()) + L" rows=" + std::to_wstring(udp4 ? udp4->size() : 0U)});
                            observe({.step = 6269U, .processId = entry.th32ProcessID, .accepted = udp6.has_value(),
                                .description = L"UDP IPv6 table available=" + std::to_wstring(udp6.has_value()) + L" rows=" + std::to_wstring(udp6 ? udp6->size() : 0U)});
                            if (!udp4 && !udp6 && !peers) { optionalUdp.retain(); processCheckpoint.retain(); return candidateFailed(6267U); }
                            const auto reportUdp = [&](const auto& row, const WireGuardIpAddress& local) {
                                if (row.dwOwningPid == entry.th32ProcessID)
                                    observe({.step = 6322U, .processId = entry.th32ProcessID, .path = executable,
                                        .description = L"owner UDP row: signed writable image cannot receive a local-port-only permit",
                                        .localAddress = local, .localPort = ntohs(static_cast<u_short>(row.dwLocalPort)), .ipProtocol = IPPROTO_UDP});
                            };
                            if (udp4) for (const auto& row : *udp4) {
                                WireGuardIpAddress local; std::memcpy(local.bytes.data(), &row.dwLocalAddr, 4U); reportUdp(row, local);
                            }
                            if (udp6) for (const auto& row : *udp6) {
                                WireGuardIpAddress local{.family = WireGuardAddressFamily::Ipv6};
                                std::memcpy(local.bytes.data(), row.ucLocalAddr, 16U); reportUdp(row, local);
                            }
                        } else {
                            const auto projected = projectWindowsLanOnlyOpenVpnAvailableUdpTables(udp4, udp6, entry.th32ProcessID, executable, allowed,
                                [](const auto luid, const auto& local) {
                                MIB_UNICASTIPADDRESS_ROW assigned{}; InitializeUnicastIpAddressEntry(&assigned);
                                assigned.InterfaceLuid.Value = luid; assigned.Address = socketAddress(local);
                                const auto status = GetUnicastIpAddressEntry(&assigned);
                                const bool valid = status == NO_ERROR && assigned.ValidLifetime &&
                                    assigned.DadState == IpDadStatePreferred;
                                observe({.step = 6251U, .status = status, .interfaceLuid = luid, .accepted = valid,
                                    .description = L"UDP bound local address physical ownership", .localAddress = local});
                                return valid;
                                });
                            if (!projected && !peers) { optionalUdp.retain(); processCheckpoint.retain(); return candidateFailed(); }
                            if (projected) udpPeers = *projected;
                        }
                    }
                    const auto finalWait = WaitForSingleObject(process.value, 0);
                    if (finalWait != WAIT_TIMEOUT) {
                        transportFailure(6294U, finalWait == WAIT_FAILED ? GetLastError() : finalWait);
                        processCheckpoint.retain(); return candidateFailed(6294U);
                    }
                    if (peers) for (const auto& peer : *peers) {
                        appendUnique(result, peer);
                        if (configuration.rememberedOpenVpnEndpoints && (peer.proof == WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint ||
                            peer.proof == WindowsForeignVpnTransportProof::OpenVpnEstablishedTcp)) {
                            if (!rememberWindowsOpenVpnEndpoint(*configuration.rememberedOpenVpnEndpoints, vpn, peer))
                                return candidateFailed(6385U);
                        }
                    }
                    for (const auto& peer : udpPeers) appendUnique(result, peer);
                    if (configuration.allowLanOnlyOpenVpnSockets && peers && peers->empty() && udpPeers.empty()) {
                        const auto reconnect = makeWindowsOpenVpnReconnectEvidence(executable, imageProof, true,
                            completeTcpTables, completeUdpTables, serverSocketObserved, ownerUdpSocket);
                        if (reconnect) {
                            appendUnique(result, *reconnect);
                            observe({.step = 6386U, .processId = entry.th32ProcessID, .accepted = true, .path = executable,
                                .description = L"live pinned OpenVPN has no server socket; reconnect transient, no endpoint permit"});
                        }
                    }
                    if (result.size() > MaximumPeers) { transportFailure(6376U, ERROR_BUFFER_OVERFLOW); return candidateFailed(6376U); }
                    // Preserve the real rejected socket/underlay step if no
                    // candidate or remembered peer can ultimately authorize
                    // a permit. The outer checkpoint discards it on success.
                    if (!peers && udpPeers.empty()) processCheckpoint.retain();
                    return true;
                };
                if (!assessCandidate()) {
                    candidateFailure = true;
                    if (!configuration.diagnosticContinueCandidates) return failed();
                }
            } while (Process32NextW(snapshot.value, &entry));
            const auto enumerationError = GetLastError();
            if (enumerationError != ERROR_NO_MORE_FILES) { transportFailure(6295, enumerationError); return failed(); }
            if (candidateFailure) return failed();
            if (configuration.allowLanOnlyOpenVpnSockets && configuration.rememberedOpenVpnEndpoints) {
                const auto remembered = projectWindowsRememberedOpenVpnEndpoints(*configuration.rememberedOpenVpnEndpoints, vpn, allowed,
                    [&](const auto& peer) {
                        std::vector<std::shared_ptr<void>> held;
                        if (pinWindowsOpenVpnImage(peer.executablePath, held) == WindowsOpenVpnImageProof::Untrusted) return false;
                        // Global best route can now be Devour. Recheck the learned
                        // physical interface directly, never fall back to a tunnel.
                        NET_LUID luid{}; luid.Value = peer.underlayLuid;
                        auto destination = socketAddress(peer.endpoint.address); MIB_IPFORWARD_ROW2 route{}; SOCKADDR_INET source{};
                        const auto status = GetBestRoute2(&luid, 0U, nullptr, &destination, 0U, &route, &source);
                        const bool valid = status == NO_ERROR && route.InterfaceLuid.Value == peer.underlayLuid &&
                            route.ValidLifetime != 0U && source.si_family == destination.si_family;
                        observe({.step = 6373U, .status = status, .interfaceLuid = peer.underlayLuid, .accepted = valid,
                            .path = peer.executablePath, .description = L"remembered exact endpoint physical route revalidation", .remote = peer.endpoint});
                        if (!valid) transportFailure(6373U, status);
                        return valid;
                    });
                for (const auto& peer : remembered) appendUnique(result, peer);
            }
            // A revalidated exact tuple for this image already covers its gap;
            // do not delay a healthy Connect just because its socket is absent.
            std::vector<std::filesystem::path> exactImages;
            for (const auto& peer : result) if (peer.proof != WindowsForeignVpnTransportProof::ReconnectingOpenVpn)
                exactImages.push_back(peer.executablePath);
            std::erase_if(result, [&](const auto& peer) {
                return peer.proof == WindowsForeignVpnTransportProof::ReconnectingOpenVpn &&
                    std::ranges::any_of(exactImages, [&](const auto& image) {
                        return _wcsicmp(image.c_str(), peer.executablePath.c_str()) == 0;
                    });
            });
        }
        // RAS projection gives inner addresses and a remote outer IP, but not
        // independently observed UDP500/4500/ESP selection. No guessed permit.
        if (result.empty()) return failed(openVpn ? 6336U : 6337U);
        for (const auto& peer : result) observe({.step = 6338U, .interfaceLuid = peer.underlayLuid, .accepted = true,
            .path = peer.executablePath, .description = peer.proof == WindowsForeignVpnTransportProof::ReconnectingOpenVpn
                ? L"reconnecting OpenVPN image evidence; no physical transport permit"
                : peer.proof == WindowsForeignVpnTransportProof::OwnedTunnelOpenVpnEndpoint
                ? L"Devour-owned nested transport evidence; no physical transport permit"
                : L"resulting physical outer transport permit (remote port zero means protected UDP local-port proof)",
            .remote = peer.endpoint, .localPort = peer.localPort, .ipProtocol = peer.ipProtocol});
        return result;
    } catch (...) { return failed(6339U); }
}
} // namespace devour::agent
#endif
