#include "agent/windows/WindowsAmneziaWireGuardTunnelLibrary.h"

#ifdef _WIN32

#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsUpdateLaunch.h"
#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticSpan.h"

#define NOMINMAX
#include <windows.h>
#include <winioctl.h>

#include <cwctype>
#include <chrono>
#include <array>
#include <cstring>
#include <memory>
#include <mutex>
#include <optional>
#include <ranges>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

[[nodiscard]] bool equalInsensitive(
    const std::wstring_view left,
    const std::wstring_view right) noexcept
{
    return left.size() == right.size() &&
        std::ranges::equal(
            left, right,
            [](const wchar_t first, const wchar_t second) {
                return std::towlower(first) == std::towlower(second);
            });
}

[[nodiscard]] bool noReparsePoint(
    const std::filesystem::path& path) noexcept
{
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0U;
}

[[nodiscard]] bool validLibraryPath(
    const std::filesystem::path& path) noexcept
{
    try {
        return path.is_absolute() && path == path.lexically_normal() &&
            equalInsensitive(path.filename().wstring(), L"tunnel.dll") &&
            path.native().size() < 32768U && noReparsePoint(path) &&
            noReparsePoint(path.parent_path());
    } catch (...) {
        return false;
    }
}

[[nodiscard]] bool validWintunPath(
    const std::filesystem::path& path) noexcept
{
    try {
        return path.is_absolute() && path == path.lexically_normal() &&
            equalInsensitive(path.filename().wstring(), L"wintun.dll") &&
            path.native().size() < 32768U && noReparsePoint(path) &&
            noReparsePoint(path.parent_path());
    } catch (...) {
        return false;
    }
}

struct LibraryFileIdentity {
    std::uint64_t volume{0U};
    std::array<unsigned char, 16U> fileId{};
    std::int64_t size{0};
    std::int64_t created{0};
    std::int64_t modified{0};
    std::int64_t changed{0};
    std::optional<std::int64_t> usn;
    std::optional<std::uint64_t> journalId;
    [[nodiscard]] bool operator==(const LibraryFileIdentity&) const noexcept = default;
};

[[nodiscard]] std::optional<std::int64_t> libraryFileUsn(const HANDLE file) noexcept
{
    READ_FILE_USN_DATA versions{2U, 3U};
    alignas(std::uint64_t) std::array<unsigned char, 1024U> buffer{};
    DWORD returned = 0U;
    if (!DeviceIoControl(file, FSCTL_READ_FILE_USN_DATA, &versions, sizeof(versions),
            buffer.data(), static_cast<DWORD>(buffer.size()), &returned, nullptr) ||
        returned < sizeof(USN_RECORD_COMMON_HEADER)) return std::nullopt;
    USN_RECORD_COMMON_HEADER header{};
    std::memcpy(&header, buffer.data(), sizeof(header));
    if (header.RecordLength > returned || header.MinorVersion != 0U) return std::nullopt;
    if (header.MajorVersion == 2U && header.RecordLength >= offsetof(USN_RECORD_V2, FileName)) {
        USN_RECORD_V2 record{};
        std::memcpy(&record, buffer.data(), offsetof(USN_RECORD_V2, FileName));
        if (record.Usn > 0) return record.Usn;
    } else if (header.MajorVersion == 3U && header.RecordLength >= offsetof(USN_RECORD_V3, FileName)) {
        USN_RECORD_V3 record{};
        std::memcpy(&record, buffer.data(), offsetof(USN_RECORD_V3, FileName));
        if (record.Usn > 0) return record.Usn;
    }
    return std::nullopt;
}

[[nodiscard]] std::optional<std::uint64_t> libraryJournalId(const std::filesystem::path& path)
{
    std::wstring mount(32768U, L'\0');
    std::array<wchar_t, 64U> volume{};
    if (!GetVolumePathNameW(path.c_str(), mount.data(), static_cast<DWORD>(mount.size())) ||
        !GetVolumeNameForVolumeMountPointW(mount.c_str(), volume.data(), static_cast<DWORD>(volume.size())))
        return std::nullopt;
    const auto length = std::char_traits<wchar_t>::length(volume.data());
    if (length == 0U || volume[length - 1U] != L'\\') return std::nullopt;
    volume[length - 1U] = L'\0';
    // Zero desired access requests metadata only. If the volume does not allow
    // this observation, discovery still uses its positive per-file USN.
    const HANDLE handle = CreateFileW(volume.data(), 0U,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0U, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return std::nullopt;
    USN_JOURNAL_DATA_V0 journal{};
    DWORD returned = 0U;
    const bool observed = DeviceIoControl(handle, FSCTL_QUERY_USN_JOURNAL, nullptr, 0U,
        &journal, sizeof(journal), &returned, nullptr) && returned >= sizeof(journal);
    CloseHandle(handle);
    return observed && journal.UsnJournalID != 0U ?
        std::optional<std::uint64_t>{journal.UsnJournalID} : std::nullopt;
}

[[nodiscard]] std::optional<LibraryFileIdentity> libraryFileIdentity(
    const HANDLE file, const std::filesystem::path& path)
{
    FILE_ID_INFO id{};
    FILE_STANDARD_INFO standard{};
    FILE_BASIC_INFO basic{};
    const bool observed = GetFileInformationByHandleEx(file, FileIdInfo, &id, sizeof(id)) &&
        GetFileInformationByHandleEx(file, FileStandardInfo, &standard, sizeof(standard)) &&
        GetFileInformationByHandleEx(file, FileBasicInfo, &basic, sizeof(basic));
    if (!observed || standard.Directory || standard.DeletePending ||
        (basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) return std::nullopt;
    LibraryFileIdentity result{.volume = id.VolumeSerialNumber,
        .size = standard.EndOfFile.QuadPart, .created = basic.CreationTime.QuadPart,
        .modified = basic.LastWriteTime.QuadPart, .changed = basic.ChangeTime.QuadPart,
        .usn = libraryFileUsn(file), .journalId = libraryJournalId(path)};
    std::memcpy(result.fileId.data(), id.FileId.Identifier, result.fileId.size());
    return result;
}

class LibraryFileObservation final {
public:
    explicit LibraryFileObservation(const std::filesystem::path& path) noexcept
        : file_(CreateFileW(path.c_str(), GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT, nullptr)) {}
    ~LibraryFileObservation() { if (file_ != INVALID_HANDLE_VALUE) CloseHandle(file_); }
    LibraryFileObservation(const LibraryFileObservation&) = delete;
    LibraryFileObservation& operator=(const LibraryFileObservation&) = delete;
    [[nodiscard]] std::optional<LibraryFileIdentity> identity(const std::filesystem::path& path) const
    {
        return file_ == INVALID_HANDLE_VALUE ? std::nullopt : libraryFileIdentity(file_, path);
    }
private:
    HANDLE file_{INVALID_HANDLE_VALUE};
};

[[nodiscard]] bool sameConfiguration(
    const WindowsAmneziaWireGuardTunnelLibraryConfiguration& left,
    const WindowsAmneziaWireGuardTunnelLibraryConfiguration& right) noexcept
{
    return left.dllPath == right.dllPath && left.expectedSha256 == right.expectedSha256 &&
        left.wintunPath == right.wintunPath && left.expectedWintunSha256 == right.expectedWintunSha256 &&
        left.requireAgentManagedFirewall == right.requireAgentManagedFirewall;
}

class SecureWideBuffer final {
public:
    explicit SecureWideBuffer(const std::size_t size)
        : value_(size)
    {
    }

    ~SecureWideBuffer()
    {
        if (!value_.empty()) {
            SecureZeroMemory(value_.data(),
                             value_.size() * sizeof(wchar_t));
        }
    }

    SecureWideBuffer(const SecureWideBuffer&) = delete;
    SecureWideBuffer& operator=(const SecureWideBuffer&) = delete;

    [[nodiscard]] wchar_t* data() noexcept
    {
        return value_.data();
    }

private:
    std::vector<wchar_t> value_;
};

} // namespace

struct WindowsAmneziaWireGuardTunnelLibrary::Functions {
    using RunService = BOOL(__cdecl*)(const wchar_t*, const wchar_t*);
    using QueryCapability = std::uint64_t(__cdecl*)();
    using RunManagedService = BOOL(__cdecl*)(const wchar_t*, const wchar_t*,
        const WindowsAgentManagedAwgStartV2*);
    RunService runService{nullptr};
    RunManagedService runManagedService{nullptr};
    bool managedCapability{false};
};

bool isValidWindowsAmneziaWireGuardTunnelLibraryConfiguration(
    const WindowsAmneziaWireGuardTunnelLibraryConfiguration&
        configuration) noexcept
{
    if (!validLibraryPath(configuration.dllPath) ||
        !isCanonicalSha256(configuration.expectedSha256) ||
        !validWintunPath(configuration.wintunPath) ||
        !isCanonicalSha256(configuration.expectedWintunSha256)) {
        return false;
    }
    const auto digest = fileSha256(configuration.dllPath);
    const auto wintunDigest = fileSha256(configuration.wintunPath);
    return digest.has_value() && wintunDigest.has_value() &&
        sha256Equals(*digest, configuration.expectedSha256) &&
        sha256Equals(
            *wintunDigest, configuration.expectedWintunSha256);
}

struct WindowsAmneziaWireGuardAvailabilityCache::State {
    explicit State(Verifier value) : verifier(std::move(value)) {}
    Verifier verifier;
    std::mutex mutex;
    WindowsAmneziaWireGuardTunnelLibraryConfiguration configuration;
    std::optional<LibraryFileIdentity> tunnel;
    std::optional<LibraryFileIdentity> wintun;
    bool result{false};
};

WindowsAmneziaWireGuardAvailabilityCache::WindowsAmneziaWireGuardAvailabilityCache(Verifier verifier)
    : state_(std::make_unique<State>(std::move(verifier))) {}
WindowsAmneziaWireGuardAvailabilityCache::~WindowsAmneziaWireGuardAvailabilityCache() = default;

bool WindowsAmneziaWireGuardAvailabilityCache::available(
    const WindowsAmneziaWireGuardTunnelLibraryConfiguration& configuration) const noexcept
{
    try {
        const std::scoped_lock lock(state_->mutex);
        if (!validLibraryPath(configuration.dllPath) || !validWintunPath(configuration.wintunPath) ||
            !isCanonicalSha256(configuration.expectedSha256) ||
            !isCanonicalSha256(configuration.expectedWintunSha256)) {
            state_->tunnel.reset(); state_->wintun.reset();
            return false;
        }
        // Hold both observations without write sharing until the decision is
        // complete. A currently open writer prevents a cached positive result.
        const LibraryFileObservation tunnelFile(configuration.dllPath);
        const LibraryFileObservation wintunFile(configuration.wintunPath);
        const auto tunnel = tunnelFile.identity(configuration.dllPath);
        const auto wintun = wintunFile.identity(configuration.wintunPath);
        if (!tunnel || !wintun) {
            state_->tunnel.reset(); state_->wintun.reset();
            return false;
        }
        // Timestamps alone cannot distinguish rapid same-size writes followed
        // by restored mtime. Without a positive native change token, hash again.
        if (tunnel->usn && wintun->usn && state_->tunnel == tunnel && state_->wintun == wintun &&
            sameConfiguration(state_->configuration, configuration)) return state_->result;
        // Never retain a positive result across verification failure or an
        // identity race. The activation boundary independently rehashes pins.
        state_->tunnel.reset(); state_->wintun.reset();
        const auto started = std::chrono::steady_clock::now();
        bool verified = false;
        try {
            verified = state_->verifier ? state_->verifier(configuration) :
                isValidWindowsAmneziaWireGuardTunnelLibraryConfiguration(configuration);
        } catch (...) { }

        diagnostics::record(diagnostics::Event::CapabilityVerification, {
            {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
            {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
            {diagnostics::Field::Command, diagnostics::currentRequestTrace.command},
            {diagnostics::Field::Operation, 0U},
            {diagnostics::Field::Count, 1U},
            {diagnostics::Field::DurationMilliseconds, static_cast<std::uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now() - started).count())},
        });
        const LibraryFileObservation tunnelAfter(configuration.dllPath);
        const LibraryFileObservation wintunAfter(configuration.wintunPath);
        if (tunnelAfter.identity(configuration.dllPath) != tunnel ||
            wintunAfter.identity(configuration.wintunPath) != wintun) return false;
        state_->configuration = configuration;
        state_->tunnel = tunnel; state_->wintun = wintun; state_->result = verified;
        return verified;
    } catch (...) { return false; }
}

bool isCanonicalWindowsAmneziaWireGuardServiceName(
    const std::wstring_view value) noexcept
{
    return !value.empty() && value.size() <= 80U &&
        std::ranges::all_of(value, [](const wchar_t character) {
            return (character >= L'a' && character <= L'z') ||
                (character >= L'A' && character <= L'Z') ||
                (character >= L'0' && character <= L'9') ||
                character == L'-' || character == L'_';
        });
}

WindowsAmneziaWireGuardTunnelLibrary::
    WindowsAmneziaWireGuardTunnelLibrary(
        WindowsAmneziaWireGuardTunnelLibraryConfiguration configuration)
{
    if (!isValidWindowsAmneziaWireGuardTunnelLibraryConfiguration(
            configuration)) {
        throw std::invalid_argument(
            "invalid AmneziaWireGuard tunnel library configuration");
    }
    const auto trustedTunnelPath = holdWindowsProtectedPath(configuration.dllPath, false);
    const auto trustedWintunPath = holdWindowsProtectedPath(configuration.wintunPath, false);
    const auto tunnelImage = trustedTunnelPath ? holdWindowsVerifiedImage(configuration.dllPath,
        configuration.expectedSha256) : nullptr;
    const auto wintunImage = trustedWintunPath ? holdWindowsVerifiedImage(configuration.wintunPath,
        configuration.expectedWintunSha256) : nullptr;
    if (!tunnelImage || !wintunImage) throw std::invalid_argument("untrusted AmneziaWireGuard library image");
    // amneziawg-go resolves wintun.dll lazily by basename. Preload the exact
    // hash-verified module before tunnel.dll so Windows returns this already
    // loaded image instead of searching any mutable current directory.
    const HMODULE wintunModule = LoadLibraryExW(
        configuration.wintunPath.c_str(),
        nullptr,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
            LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (wintunModule == nullptr) {
        const DWORD error = GetLastError();
        throw std::system_error(static_cast<int>(error), std::system_category(),
            "unable to load pinned Wintun runtime library");
    }
    const HMODULE module = LoadLibraryExW(
        configuration.dllPath.c_str(), nullptr,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
            LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (module == nullptr) {
        const DWORD error = GetLastError();
        FreeLibrary(wintunModule);
        throw std::system_error(static_cast<int>(error), std::system_category(),
            "unable to load AmneziaWireGuard tunnel library");
    }
    auto functions = std::make_unique<Functions>();
    functions->runService = reinterpret_cast<Functions::RunService>(
        GetProcAddress(module, "WireGuardTunnelService"));
    auto query = reinterpret_cast<Functions::QueryCapability>(
        GetProcAddress(module, "DevourAgentManagedAwgCapabilityV2"));
    functions->runManagedService = reinterpret_cast<Functions::RunManagedService>(
        GetProcAddress(module, "DevourAgentManagedAwgTunnelServiceV2"));
    functions->managedCapability = query && functions->runManagedService &&
        query() == WindowsAgentManagedAwgCapabilityV2;
    if (functions->runService == nullptr ||
        (configuration.requireAgentManagedFirewall && !functions->managedCapability)) {
        FreeLibrary(module);
        FreeLibrary(wintunModule);
        throw std::runtime_error(
            "incomplete AmneziaWireGuard tunnel library API");
    }
    module_ = module;
    wintunModule_ = wintunModule;
    functions_ = std::move(functions);
}

WindowsAmneziaWireGuardTunnelLibrary::
    ~WindowsAmneziaWireGuardTunnelLibrary()
{
    functions_.reset();
    if (module_ != nullptr) {
        FreeLibrary(static_cast<HMODULE>(module_));
    }
    if (wintunModule_ != nullptr) {
        FreeLibrary(static_cast<HMODULE>(wintunModule_));
    }
}

bool WindowsAmneziaWireGuardTunnelLibrary::available() const noexcept
{
    return module_ != nullptr && wintunModule_ != nullptr && functions_ &&
        functions_->runService;
}

bool WindowsAmneziaWireGuardTunnelLibrary::agentManagedAvailable() const noexcept
{
    return available() && functions_->managedCapability;
}

bool WindowsAmneziaWireGuardTunnelLibrary::runService(
    const profile::SecretBytes&,
    const std::wstring_view) noexcept
{
    // The text-selected legacy service could configure routes/firewall outside
    // the agent's journal and shared driver isolation policy.
    return false;
}

bool WindowsAmneziaWireGuardTunnelLibrary::runManagedService(
    const profile::SecretBytes& quickConfiguration,
    const std::wstring_view serviceName, const std::wstring_view operationId,
    const std::uint64_t underlayLuid, const std::uint32_t underlayIfIndex,
    const std::uint32_t underlayFamily) noexcept
{
    if (!agentManagedAvailable() || operationId.size() != 36U || !underlayLuid || !underlayIfIndex ||
        (underlayFamily != 4U && underlayFamily != 6U)) return false;
    for (std::size_t i = 0; i < operationId.size(); ++i) {
        const auto c = operationId[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != L'-') return false;
        } else if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'))) return false;
    }
    return runServiceImpl(quickConfiguration, serviceName, operationId, underlayLuid, underlayIfIndex, underlayFamily);
}

bool WindowsAmneziaWireGuardTunnelLibrary::runServiceImpl(
    const profile::SecretBytes& quickConfiguration,
    const std::wstring_view serviceName, const std::wstring_view operationId,
    const std::uint64_t underlayLuid, const std::uint32_t underlayIfIndex,
    const std::uint32_t underlayFamily) noexcept
{
    static_assert(sizeof(WindowsAgentManagedAwgStartV2) == 40U);
    if (!available() ||
        !isCanonicalWindowsAmneziaWireGuardServiceName(serviceName) ||
        quickConfiguration.size() == 0U ||
        quickConfiguration.size() > 64U * 1024U) {
        return false;
    }
    try {
        const auto source = quickConfiguration.bytes();
        const int sourceSize = static_cast<int>(source.size());
        const int required = MultiByteToWideChar(
            CP_UTF8, MB_ERR_INVALID_CHARS,
            reinterpret_cast<const char*>(source.data()),
            sourceSize, nullptr, 0);
        if (required <= 0) {
            return false;
        }
        SecureWideBuffer wide(static_cast<std::size_t>(required) + 1U);
        if (MultiByteToWideChar(
                CP_UTF8, MB_ERR_INVALID_CHARS,
                reinterpret_cast<const char*>(source.data()),
                sourceSize, wide.data(), required) != required) {
            return false;
        }
        wide.data()[required] = L'\0';
        const std::wstring terminatedName(serviceName);
        if (!operationId.empty()) {
            const std::wstring operation(operationId);
            const WindowsAgentManagedAwgStartV2 request{.sealedOperationId = operation.c_str(),
                .selectedUnderlayLuid = underlayLuid, .selectedUnderlayIfIndex = underlayIfIndex,
                .selectedUnderlayFamily = underlayFamily};
            return functions_->runManagedService(wide.data(), terminatedName.c_str(), &request) != FALSE;
        }
        return false;
    } catch (...) {
        return false;
    }
}

} // namespace devour::agent

#endif
