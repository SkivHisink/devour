#include "agent/windows/WindowsWireGuardNetworkJournal.h"

#ifdef _WIN32

#include "agent/windows/WindowsProcessIdentity.h"
#include "profile/OpenSslCrypto.h"
#include "profile/StorageSupport.h"
#include "agent/windows/WindowsPrivateReceipt.h"
#include "agent/windows/WindowsUpdateLaunch.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"
#include "diagnostics/DiagnosticSpan.h"

#define NOMINMAX
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <chrono>
#include <filesystem>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

bool networkJournalFailure(const std::uint32_t step, const std::uint32_t status = ERROR_SUCCESS) noexcept
{ return windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(step), status); }
std::uint32_t nativeNetworkJournalStatus(const std::error_code& error) noexcept
{ return error.category() == std::system_category() ? static_cast<std::uint32_t>(error.value()) : 0U; }

constexpr std::array<std::uint8_t, 8> RecordMagic{
    'R', 'B', 'W', 'N', '0', '0', '0', '5',
};
constexpr std::array<std::uint8_t, 8> VersionSixRecordMagic{
    'R', 'B', 'W', 'N', '0', '0', '0', '6',
};
constexpr std::array<std::uint8_t, 8> VersionSevenRecordMagic{
    'R', 'B', 'W', 'N', '0', '0', '0', '7',
};
constexpr std::array<std::uint8_t, 8> VersionEightRecordMagic{
    'R', 'B', 'W', 'N', '0', '0', '0', '8',
};
constexpr std::array<std::uint8_t, 8> VersionNineRecordMagic{
    'R', 'B', 'W', 'N', '0', '0', '0', '9',
};
constexpr std::array<std::uint8_t, 8> VersionFourRecordMagic{
    'R', 'B', 'W', 'N', '0', '0', '0', '4',
};
constexpr std::array<std::uint8_t, 8> VersionThreeRecordMagic{
    'R', 'B', 'W', 'N', '0', '0', '0', '3',
};
constexpr std::array<std::uint8_t, 8> VersionTwoRecordMagic{
    'R', 'B', 'W', 'N', '0', '0', '0', '2',
};
constexpr std::array<std::uint8_t, 8> LegacyRecordMagic{
    'R', 'B', 'W', 'N', '0', '0', '0', '1',
};
constexpr std::size_t MaximumRootPathCharacters = 240U;
constexpr std::uintmax_t MaximumJournalBytes = 65536U;
constexpr std::size_t ChecksumBytes = 32U;
constexpr std::size_t MaximumSnapshotDnsServers = 32U;
constexpr auto MaximumJournalRoutes = (std::max)(MaximumWindowsInverseRoutes, MaximumWindowsRoutingRulePayloadRoutes);
constexpr auto MaximumLegacyRouteCount = (std::numeric_limits<std::uint8_t>::max)();
// Conservative envelope includes both address/route ownership ledgers and
// every optional context field. At most 24 independently bounded leg files
// are admitted by the namespace scanner.
static_assert(MaximumJournalBytes >= 64U +
    2U * MaximumWireGuardInterfaceAddresses * 18U +
    MaximumWireGuardDnsServers * 17U +
    2U * MaximumJournalRoutes * 18U + MaximumJournalRoutes +
    2U * MaximumSnapshotDnsServers * 17U + 2U * 64U + 17U + 8U + 33U + ChecksumBytes);
static_assert(MaximumJournalRoutes <= (std::numeric_limits<std::uint16_t>::max)());

class UniqueHandle final {
public:
    explicit UniqueHandle(
        const HANDLE handle = INVALID_HANDLE_VALUE) noexcept
        : handle_(handle)
    {
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    ~UniqueHandle()
    {
        if (handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
        }
    }

    [[nodiscard]] HANDLE get() const noexcept
    {
        return handle_;
    }

    [[nodiscard]] bool valid() const noexcept
    {
        return handle_ != INVALID_HANDLE_VALUE;
    }

private:
    HANDLE handle_;
};

struct LocalFreeDeleter {
    void operator()(void* value) const noexcept
    {
        if (value != nullptr) {
            LocalFree(value);
        }
    }
};

using LocalPointer =
    std::unique_ptr<void, LocalFreeDeleter>;

[[nodiscard]] std::optional<LocalPointer>
securityDescriptorForCurrentIdentity(const bool directory)
{
    const auto sid = currentProcessUserSid();
    if (!sid.has_value()) {
        return std::nullopt;
    }
    const std::wstring inheritance =
        directory ? L"OICI" : L"";
    const std::wstring sddl =
        L"D:P(A;" + inheritance +
        L";FA;;;BA)(A;" + inheritance +
        L";FA;;;" + *sid + L")";
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(),
            SDDL_REVISION_1,
            &descriptor,
            nullptr)) {
        const DWORD status = GetLastError(); (void)networkJournalFailure(5500U, status);
        return std::nullopt;
    }
    return LocalPointer(descriptor);
}

[[nodiscard]] bool applyProtectedDacl(
    const std::filesystem::path& path,
    const bool directory)
{
    if (!windowsMachinePrivateStateRequired(path)) {
        UniqueHandle userObject(CreateFileW(path.c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT|(directory?FILE_FLAG_BACKUP_SEMANTICS:0U),nullptr));
        if(!userObject.valid()||!windowsCurrentUserStateHandleOwned(userObject.get(),directory))return false;

    auto descriptor =
        securityDescriptorForCurrentIdentity(directory);
    if (!descriptor.has_value()) {
        return false;
    }
    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    PACL dacl = nullptr;
    if (!GetSecurityDescriptorDacl(
            descriptor->get(),
            &present,
            &dacl,
            &defaulted) ||
        !present || dacl == nullptr) {
        return false;
    }
    std::wstring mutablePath = path.wstring();
    const DWORD status = SetNamedSecurityInfoW(
               mutablePath.data(),
               SE_FILE_OBJECT,
               DACL_SECURITY_INFORMATION |
                   PROTECTED_DACL_SECURITY_INFORMATION,
               nullptr,
               nullptr,
               dacl,
               nullptr);
    return status == ERROR_SUCCESS || networkJournalFailure(5501U, status);

    }

    const auto parent = holdWindowsProtectedPath(path.parent_path(), true);
    if (!parent) return false;
    UniqueHandle held(CreateFileW(path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0U), nullptr));
    return held.valid() && validWindowsPrivateHandle(held.get(), directory);
}

[[nodiscard]] bool hasSafeAttributes(
    const DWORD attributes,
    const bool directory) noexcept
{
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
        return false;
    }
    return ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) ==
        directory;
}

[[nodiscard]] bool ensureProtectedDirectory(
    const std::filesystem::path& directory)
{
    if (!windowsMachinePrivateStateRequired(directory)) {

    auto descriptor =
        securityDescriptorForCurrentIdentity(true);
    if (!descriptor.has_value()) {
        return false;
    }
    SECURITY_ATTRIBUTES security{
        .nLength = sizeof(SECURITY_ATTRIBUTES),
        .lpSecurityDescriptor = descriptor->get(),
        .bInheritHandle = FALSE,
    };
    if (!CreateDirectoryW(directory.c_str(), &security)) {
        const DWORD status = GetLastError();
        if (status != ERROR_ALREADY_EXISTS) return networkJournalFailure(5502U, status);
    }
    const DWORD attributes = GetFileAttributesW(directory.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES) { const DWORD status = GetLastError(); return networkJournalFailure(5503U, status); }
    return hasSafeAttributes(attributes, true) &&
        applyProtectedDacl(directory, true);

    }

    return ensureWindowsPrivateStateDirectory(directory);
}

[[nodiscard]] bool handleIsRegularFile(
    const HANDLE handle) noexcept
{
    FILE_ATTRIBUTE_TAG_INFO info{};
    const BOOL observed = GetFileInformationByHandleEx(
               handle,
               FileAttributeTagInfo,
               &info,
               sizeof(info));
    if (!observed) { const DWORD status = GetLastError(); return networkJournalFailure(5504U, status); }
    return
        hasSafeAttributes(info.FileAttributes, false);
}

class JournalLock final {
public:
    explicit JournalLock(
        const std::filesystem::path& rootDirectory)
    {
        if (!windowsMachinePrivateStateRequired(rootDirectory)) {

        const auto path =
            rootDirectory /
            ".wireguard-network-journal.lock";
        auto userDescriptor=securityDescriptorForCurrentIdentity(false);
        if(!userDescriptor)return;
        SECURITY_ATTRIBUTES userSecurity{sizeof(SECURITY_ATTRIBUTES),userDescriptor->get(),FALSE};
        const HANDLE opened = CreateFileW(
            path.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &userSecurity,
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_HIDDEN |
                FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        const DWORD openStatus = opened == INVALID_HANDLE_VALUE ? GetLastError() : ERROR_SUCCESS;
        handle_ = std::make_unique<UniqueHandle>(opened);
        if (!handle_->valid()) { (void)networkJournalFailure(5505U, openStatus); return; }
        if (!handleIsRegularFile(handle_->get()) ||
            !applyProtectedDacl(path, false)) {
            return;
        }
        locked_ = retryWindowsStateFileOperation([&]() -> std::uint32_t {
            return LockFileEx(handle_->get(), LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0U, 1U, 0U, &overlapped_) ? ERROR_SUCCESS : GetLastError();
        });
        if (!locked_) { const DWORD status = GetLastError(); (void)networkJournalFailure(5506U, status); }

            return;
        }

        const auto path =
            rootDirectory /
            ".wireguard-network-journal.lock";
        handle_ = std::make_unique<UniqueHandle>(openWindowsPrivateLock(path, parent_));
        if (!handle_->valid() ||
            !validWindowsPrivateHandle(handle_->get(), false)) {
            return;
        }
        locked_ = retryWindowsStateFileOperation([&]() -> std::uint32_t {
            return LockFileEx(handle_->get(), LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0U, 1U, 0U, &overlapped_) ? ERROR_SUCCESS : GetLastError();
        });
        if (!locked_) { const DWORD status = GetLastError(); (void)networkJournalFailure(5506U, status); }
    }

    JournalLock(const JournalLock&) = delete;
    JournalLock& operator=(const JournalLock&) = delete;

    ~JournalLock()
    {
        if (locked_) {
            UnlockFileEx(
                handle_->get(),
                0U,
                1U,
                0U,
                &overlapped_);
        }
    }

    [[nodiscard]] bool locked() const noexcept
    {
        return locked_;
    }

private:
    std::shared_ptr<void> parent_;
    std::unique_ptr<UniqueHandle> handle_;
    OVERLAPPED overlapped_{};
    bool locked_{false};
};

void appendU16(
    std::vector<std::uint8_t>& destination,
    const std::uint16_t value)
{
    destination.push_back(
        static_cast<std::uint8_t>(value >> 8U));
    destination.push_back(
        static_cast<std::uint8_t>(value & 0xffU));
}

void appendU32(
    std::vector<std::uint8_t>& destination,
    const std::uint32_t value)
{
    for (int shift = 24; shift >= 0; shift -= 8) {
        destination.push_back(static_cast<std::uint8_t>(
            value >> static_cast<unsigned int>(shift)));
    }
}

void appendU64(
    std::vector<std::uint8_t>& destination,
    const std::uint64_t value)
{
    for (int shift = 56; shift >= 0; shift -= 8) {
        destination.push_back(static_cast<std::uint8_t>(
            value >> static_cast<unsigned int>(shift)));
    }
}

void appendAddress(
    std::vector<std::uint8_t>& destination,
    const WireGuardIpAddress& address)
{
    destination.push_back(
        static_cast<std::uint8_t>(address.family));
    destination.insert(
        destination.end(),
        address.bytes.begin(),
        address.bytes.end());
}

void appendPrefix(
    std::vector<std::uint8_t>& destination,
    const WireGuardIpPrefix& prefix)
{
    appendAddress(destination, prefix.address);
    destination.push_back(prefix.prefixLength);
}

[[nodiscard]] bool readU8(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset,
    std::uint8_t& value) noexcept
{
    if (offset >= bytes.size()) {
        return false;
    }
    value = bytes[offset++];
    return true;
}

[[nodiscard]] bool readU16(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset,
    std::uint16_t& value) noexcept
{
    if (offset > bytes.size() ||
        bytes.size() - offset < 2U) {
        return false;
    }
    value = static_cast<std::uint16_t>(
        static_cast<std::uint16_t>(bytes[offset]) << 8U |
        bytes[offset + 1U]);
    offset += 2U;
    return true;
}

[[nodiscard]] bool readU32(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset,
    std::uint32_t& value) noexcept
{
    if (offset > bytes.size() ||
        bytes.size() - offset < 4U) {
        return false;
    }
    value = 0U;
    for (std::size_t index = 0U; index < 4U; ++index) {
        value = static_cast<std::uint32_t>(
            value << 8U | bytes[offset + index]);
    }
    offset += 4U;
    return true;
}

[[nodiscard]] bool readU64(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset,
    std::uint64_t& value) noexcept
{
    if (offset > bytes.size() ||
        bytes.size() - offset < 8U) {
        return false;
    }
    value = 0U;
    for (std::size_t index = 0U; index < 8U; ++index) {
        value = value << 8U | bytes[offset + index];
    }
    offset += 8U;
    return true;
}

[[nodiscard]] bool readAddress(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset,
    WireGuardIpAddress& address) noexcept
{
    std::uint8_t family = 0U;
    if (!readU8(bytes, offset, family) ||
        offset > bytes.size() ||
        bytes.size() - offset < address.bytes.size()) {
        return false;
    }
    if (family != static_cast<std::uint8_t>(
                      WireGuardAddressFamily::Ipv4) &&
        family != static_cast<std::uint8_t>(
                      WireGuardAddressFamily::Ipv6)) {
        return false;
    }
    address.family =
        static_cast<WireGuardAddressFamily>(family);
    std::copy_n(
        bytes.begin() +
            static_cast<std::ptrdiff_t>(offset),
        address.bytes.size(),
        address.bytes.begin());
    offset += address.bytes.size();
    return true;
}

[[nodiscard]] bool readPrefix(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset,
    WireGuardIpPrefix& prefix) noexcept
{
    return readAddress(bytes, offset, prefix.address) &&
        readU8(bytes, offset, prefix.prefixLength);
}

template <typename T, typename Read>
[[nodiscard]] bool readVector(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset,
    const std::size_t count,
    std::vector<T>& destination,
    Read&& read)
{
    destination.clear();
    destination.reserve(count);
    for (std::size_t index = 0U; index < count; ++index) {
        T value;
        if (!read(bytes, offset, value)) {
            return false;
        }
        destination.push_back(std::move(value));
    }
    return true;
}

[[nodiscard]] std::uint8_t flags(
    const WindowsWireGuardNetworkJournalRecord&
        record) noexcept
{
    return static_cast<std::uint8_t>(
        (record.guardInstalled ? 1U : 0U) |
        (record.ipv4MtuChanged ? 2U : 0U) |
        (record.ipv6MtuChanged ? 4U : 0U) |
        (record.dnsChanged ? 8U : 0U) |
        (record.committed ? 16U : 0U) |
        (record.underlayRouteAdded ? 32U : 0U) |
        (record.physicalHostRouteAdded ? 64U : 0U));
}

[[nodiscard]] std::uint8_t planFlags(
    const WindowsWireGuardNetworkPlan& plan) noexcept
{
    return static_cast<std::uint8_t>(
        (plan.lanOnly ? 1U : 0U) |
        (plan.endpointTcp ? 2U : 0U) |
        (plan.endpointOnly ? 4U : 0U) |
        (plan.underlayRoute.has_value() ? 8U : 0U) |
        (plan.lanGateway.has_value() ? 16U : 0U) |
        (plan.viaPrimary ? 32U : 0U) |
        (plan.physicalHostRoute.has_value() ? 64U : 0U) |
        (plan.userspaceEndpointLease.has_value() ? 128U : 0U));
}

[[nodiscard]] bool requiresVersionFour(
    const WindowsWireGuardNetworkJournalRecord& record) noexcept
{
    return record.plan.role != WindowsWireGuardNetworkPlanRole::Active ||
        record.plan.physicalHostRoute.has_value() ||
        record.physicalHostRouteAdded;
}

[[nodiscard]] std::optional<std::vector<std::uint8_t>>
serializeRecord(
    const WindowsWireGuardNetworkJournalRecord& record)
{
    if (!isValidWindowsWireGuardNetworkJournalRecord(record)) {
        return std::nullopt;
    }

    std::vector<std::uint8_t> serialized;
    serialized.reserve(2048U);
    const bool versionSix = record.routeCreationReceipts.has_value();
    const bool versionSeven = record.plan.inverseMode;
    const bool routingPlan = record.plan.routingBaseRouteCount != 0U;
    // Keep the earlier routing record layout for route ledgers that fit in
    // its one-byte counts. Large routing ledgers use the v7 count width.
    const bool versionNine = routingPlan && record.plan.routes.size() > MaximumLegacyRouteCount;
    const bool versionFive = record.plan.userspaceEndpointLease.has_value() ||
        record.plan.role == WindowsWireGuardNetworkPlanRole::UserspaceEndpoint;
    const bool versionFour = requiresVersionFour(record);
    const auto& magic =
        versionNine ? VersionNineRecordMagic : routingPlan ? VersionEightRecordMagic : versionSeven ? VersionSevenRecordMagic :
        versionSix ? VersionSixRecordMagic : versionFive ? RecordMagic : versionFour ? VersionFourRecordMagic : VersionThreeRecordMagic;
    serialized.insert(
        serialized.end(),
        magic.begin(),
        magic.end());
    appendU64(serialized, record.interfaceLuid);
    serialized.push_back(static_cast<std::uint8_t>(flags(record) | ((versionSeven || routingPlan) && versionSix ? 128U : 0U)));
    serialized.push_back(planFlags(record.plan));
    serialized.push_back(
        (versionFour || versionSix || versionSeven || routingPlan)
            ? static_cast<std::uint8_t>(static_cast<std::uint8_t>(record.plan.role) | (versionSeven ? 128U : 0U))
            : std::uint8_t{0U});
    serialized.push_back(versionSix ? static_cast<std::uint8_t>(record.physicalRouteCreationReceipt) : 0U);
    if (routingPlan) serialized.push_back(record.plan.routingBaseRouteCount);
    appendU16(serialized, record.plan.mtu);
    appendU16(serialized, record.plan.endpoint.port);
    appendAddress(serialized, record.plan.endpoint.address);

    serialized.push_back(
        record.snapshot.ipv4Mtu.has_value() ? 1U : 0U);
    appendU32(
        serialized,
        record.snapshot.ipv4Mtu.value_or(0U));
    serialized.push_back(
        record.snapshot.ipv6Mtu.has_value() ? 1U : 0U);
    appendU32(
        serialized,
        record.snapshot.ipv6Mtu.value_or(0U));

    const std::array<std::size_t, 8U> counts{
        record.plan.interfaceAddresses.size(), record.plan.dnsServers.size(), record.plan.routes.size(),
        record.addressesAdded.size(), record.routesAdded.size(), record.snapshot.dnsServers.size(),
        record.snapshot.profileDnsServers.size(), versionSix ? record.routeCreationReceipts->size() : 0U};
    for (const auto count : counts) {
        if (versionSeven || versionNine) appendU16(serialized, static_cast<std::uint16_t>(count));
        else serialized.push_back(static_cast<std::uint8_t>(count));
    }

    for (const auto& value :
         record.plan.interfaceAddresses) {
        appendPrefix(serialized, value);
    }
    for (const auto& value : record.plan.dnsServers) {
        appendAddress(serialized, value);
    }
    for (const auto& value : record.plan.routes) {
        appendPrefix(serialized, value);
    }
    for (const auto& value : record.addressesAdded) {
        appendPrefix(serialized, value);
    }
    for (const auto& value : record.routesAdded) {
        appendPrefix(serialized, value);
    }
    if (versionSix) for (const auto receipt : *record.routeCreationReceipts)
        serialized.push_back(static_cast<std::uint8_t>(receipt));
    for (const auto& value : record.snapshot.dnsServers) {
        appendAddress(serialized, value);
    }
    for (const auto& value :
         record.snapshot.profileDnsServers) {
        appendAddress(serialized, value);
    }

    if (record.plan.underlayRoute.has_value()) {
        const auto& underlay = *record.plan.underlayRoute;
        appendU64(serialized, underlay.interfaceLuid);
        appendAddress(serialized, underlay.destination);
        appendAddress(serialized, underlay.source);
        appendAddress(serialized, underlay.nextHop);
        appendU32(serialized, underlay.metric);
    }
    if (record.plan.physicalHostRoute.has_value()) {
        const auto& route = *record.plan.physicalHostRoute;
        appendU64(serialized, route.interfaceLuid);
        appendAddress(serialized, route.destination);
        appendAddress(serialized, route.source);
        appendAddress(serialized, route.nextHop);
        appendU32(serialized, route.metric);
    }
    if (record.plan.lanGateway.has_value()) {
        appendAddress(serialized, *record.plan.lanGateway);
    }
    if (record.plan.userspaceEndpointLease) {
        appendU64(serialized, *record.plan.userspaceEndpointLease);
    }
    if (versionSix) {
        serialized.push_back(static_cast<std::uint8_t>((record.routeInterfaceGuid ? 1U : 0U) |
            (record.physicalRouteInterfaceGuid ? 2U : 0U)));
        if (record.routeInterfaceGuid) serialized.insert(serialized.end(), record.routeInterfaceGuid->begin(), record.routeInterfaceGuid->end());
        if (record.physicalRouteInterfaceGuid) serialized.insert(serialized.end(), record.physicalRouteInterfaceGuid->begin(), record.physicalRouteInterfaceGuid->end());
    }

    const std::string_view authenticated(
        reinterpret_cast<const char*>(serialized.data()),
        serialized.size());
    const auto checksum = profile::sha256(authenticated);
    if (!checksum.has_value()) {
        return std::nullopt;
    }
    serialized.insert(
        serialized.end(),
        checksum->begin(),
        checksum->end());
    return serialized;
}

// One parsed leg, or the reason the file could not become one. Kept separate
// from the multi-leg load result: an unreadable file is a property of that
// file, and the set that contains it has to fail closed as a whole.
struct SingleRecordLoad {
    std::optional<WindowsWireGuardNetworkJournalRecord> record;
    WindowsWireGuardNetworkJournalError error{
        WindowsWireGuardNetworkJournalError::None};
    WindowsWireGuardNetworkJournalLoadFailureStage failureStage{
        WindowsWireGuardNetworkJournalLoadFailureStage::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return record.has_value() &&
            error == WindowsWireGuardNetworkJournalError::None;
    }
};

[[nodiscard]] SingleRecordLoad invalidRecord(
    const WindowsWireGuardNetworkJournalLoadFailureStage stage =
        WindowsWireGuardNetworkJournalLoadFailureStage::ParseInvalid) noexcept
{
    return {
        .error =
            WindowsWireGuardNetworkJournalError::
                InvalidRecord,
        .failureStage = stage,
    };
}

[[nodiscard]] SingleRecordLoad
parseRecord(const std::span<const std::uint8_t> serialized)
{
    constexpr std::size_t MinimumBytes =
        RecordMagic.size() + 8U + 4U + 2U + 2U +
        17U + 10U + 8U + ChecksumBytes;
    if (serialized.size() < MinimumBytes ||
        serialized.size() > MaximumJournalBytes) {
        return invalidRecord(WindowsWireGuardNetworkJournalLoadFailureStage::InvalidLength);
    }
    const bool legacy = std::ranges::equal(
        LegacyRecordMagic, serialized.first(LegacyRecordMagic.size()));
    const bool versionTwo = std::ranges::equal(
        VersionTwoRecordMagic, serialized.first(VersionTwoRecordMagic.size()));
    const bool versionThree = std::ranges::equal(
        VersionThreeRecordMagic, serialized.first(VersionThreeRecordMagic.size()));
    const bool versionFour = std::ranges::equal(
        VersionFourRecordMagic, serialized.first(VersionFourRecordMagic.size()));
    const bool versionFive = std::ranges::equal(
        RecordMagic, serialized.first(RecordMagic.size()));
    bool versionSix = std::ranges::equal(
        VersionSixRecordMagic, serialized.first(VersionSixRecordMagic.size()));
    const bool versionSeven = std::ranges::equal(
        VersionSevenRecordMagic, serialized.first(VersionSevenRecordMagic.size()));
    const bool versionEight = std::ranges::equal(
        VersionEightRecordMagic, serialized.first(VersionEightRecordMagic.size()));
    const bool versionNine = std::ranges::equal(
        VersionNineRecordMagic, serialized.first(VersionNineRecordMagic.size()));
    const bool routingPlan = versionEight || versionNine;
    const bool extendedRoutePlan = versionSeven || routingPlan;
    const bool extended = versionFour || versionFive || versionSix || extendedRoutePlan;
    if (!legacy && !versionTwo && !versionThree && !extended) {
        return invalidRecord();
    }

    const auto content =
        serialized.first(serialized.size() - ChecksumBytes);
    const auto expectedChecksum =
        serialized.last(ChecksumBytes);
    const std::string_view authenticated(
        reinterpret_cast<const char*>(content.data()),
        content.size());
    const auto actualChecksum = profile::sha256(authenticated);
    if (!actualChecksum.has_value() ||
        CRYPTO_memcmp(
            actualChecksum->data(),
            expectedChecksum.data(),
            ChecksumBytes) != 0) {
        return invalidRecord();
    }

    WindowsWireGuardNetworkJournalRecord record;
    std::size_t offset = RecordMagic.size();
    std::uint8_t storedFlags = 0U;
    std::uint8_t storedPlanFlags = 0U;
    std::uint8_t reserved = 0U;
    if (!readU64(content, offset, record.interfaceLuid) ||
        !readU8(content, offset, storedFlags) ||
        (storedFlags & (extendedRoutePlan ? 0U : legacy ? 0xe0U : extended ? 0x80U : 0xc0U)) != 0U ||
        !readU8(content, offset, storedPlanFlags) ||
        (legacy ? storedPlanFlags != 0U
                : (storedPlanFlags & (versionTwo ? 0xf0U : (versionFive || versionSix || extendedRoutePlan) ? 0U : versionFour ? 0x80U : 0xc0U)) != 0U)) {
        return invalidRecord();
    }
    if (extendedRoutePlan) versionSix = (storedFlags & 128U) != 0U;
    record.plan.lanOnly = (storedPlanFlags & 1U) != 0U;
    record.plan.endpointTcp = (storedPlanFlags & 2U) != 0U;
    record.plan.endpointOnly = (storedPlanFlags & 4U) != 0U;
    record.plan.viaPrimary = (storedPlanFlags & 32U) != 0U;
    const bool physicalHostRoutePresent = (storedPlanFlags & 64U) != 0U;
    const bool underlayPresent = (storedPlanFlags & 8U) != 0U;
    const bool gatewayPresent = (storedPlanFlags & 16U) != 0U;
    const bool userspaceLeasePresent = (storedPlanFlags & 128U) != 0U;
    std::uint8_t storedRole = 0U;
    if (!readU8(content, offset, storedRole) ||
        (!extended && storedRole != 0U) ||
        (extended && (storedRole & (versionSeven ? 127U : 255U)) > static_cast<std::uint8_t>((versionSix || versionSeven)
            ? WindowsWireGuardNetworkPlanRole::ProbeStandby : versionFive ? WindowsWireGuardNetworkPlanRole::UserspaceEndpoint
            : WindowsWireGuardNetworkPlanRole::SuspendedActive)) ||
        !readU8(content, offset, reserved) || (versionSix
            ? reserved > static_cast<std::uint8_t>(WindowsOwnedRouteReceipt::LegacyUnowned) : reserved != 0U)) {
        return invalidRecord();
    }
    if (versionSix) record.physicalRouteCreationReceipt = static_cast<WindowsOwnedRouteReceipt>(reserved);
    record.plan.inverseMode = versionSeven && (storedRole & 128U) != 0U;
    if (versionSeven && !record.plan.inverseMode) return invalidRecord();
    record.plan.role = static_cast<WindowsWireGuardNetworkPlanRole>(storedRole & 127U);
    if (routingPlan && (!readU8(content, offset, record.plan.routingBaseRouteCount) ||
        record.plan.routingBaseRouteCount == 0U || record.plan.routingBaseRouteCount > MaximumWireGuardAllowedNetworks))
        return invalidRecord();
    if (!readU16(content, offset, record.plan.mtu) ||
        !readU16(
            content,
            offset,
            record.plan.endpoint.port) ||
        !readAddress(
            content,
            offset,
            record.plan.endpoint.address)) {
        return invalidRecord();
    }

    std::uint8_t ipv4MtuPresent = 0U;
    std::uint8_t ipv6MtuPresent = 0U;
    std::uint32_t ipv4Mtu = 0U;
    std::uint32_t ipv6Mtu = 0U;
    if (!readU8(content, offset, ipv4MtuPresent) ||
        ipv4MtuPresent > 1U ||
        !readU32(content, offset, ipv4Mtu) ||
        !readU8(content, offset, ipv6MtuPresent) ||
        ipv6MtuPresent > 1U ||
        !readU32(content, offset, ipv6Mtu) ||
        (ipv4MtuPresent == 0U && ipv4Mtu != 0U) ||
        (ipv6MtuPresent == 0U && ipv6Mtu != 0U)) {
        return invalidRecord();
    }
    if (ipv4MtuPresent != 0U) {
        record.snapshot.ipv4Mtu = ipv4Mtu;
    }
    if (ipv6MtuPresent != 0U) {
        record.snapshot.ipv6Mtu = ipv6Mtu;
    }

    std::array<std::uint16_t, 8> counts{};
    for (auto& count : counts) {
        if (versionSeven || versionNine) {
            if (!readU16(content, offset, count)) return invalidRecord();
        } else {
            std::uint8_t legacyCount = 0U;
            if (!readU8(content, offset, legacyCount)) return invalidRecord();
            count = legacyCount;
        }
    }
    const bool endpointLease = record.plan.role == WindowsWireGuardNetworkPlanRole::UserspaceEndpoint;
    if ((versionSix ? counts[7] != counts[4] : counts[7] != 0U) ||
        ((record.plan.lanOnly && record.plan.endpointOnly) || endpointLease
                ? counts[0] != 0U
                : counts[0] == 0U) ||
        counts[0] > MaximumWireGuardInterfaceAddresses ||
        ((record.plan.lanOnly || endpointLease) ? counts[1] != 0U : counts[1] == 0U) ||
        counts[1] > MaximumWireGuardDnsServers ||
        (endpointLease ? counts[2] != 0U : !record.plan.inverseMode && counts[2] == 0U) ||
        counts[2] > windowsWireGuardPayloadRouteLimit(record.plan.inverseMode, userspaceLeasePresent,
            record.plan.routingBaseRouteCount) ||
        counts[3] > counts[0] ||
        counts[4] > counts[2] ||
        counts[5] > MaximumSnapshotDnsServers ||
        counts[6] > MaximumSnapshotDnsServers) {
        return invalidRecord();
    }

    if (!readVector(
            content,
            offset,
            counts[0],
            record.plan.interfaceAddresses,
            readPrefix) ||
        !readVector(
            content,
            offset,
            counts[1],
            record.plan.dnsServers,
            readAddress) ||
        !readVector(
            content,
            offset,
            counts[2],
            record.plan.routes,
            readPrefix) ||
        !readVector(
            content,
            offset,
            counts[3],
            record.addressesAdded,
            readPrefix) ||
        !readVector(
            content,
            offset,
            counts[4],
            record.routesAdded,
            readPrefix)) {
        return invalidRecord();
    }
    if (versionSix) {
        record.routeCreationReceipts.emplace();
        for (std::size_t i = 0U; i < counts[7]; ++i) {
            std::uint8_t receipt = 0U;
            if (!readU8(content, offset, receipt) || receipt > static_cast<std::uint8_t>(WindowsOwnedRouteReceipt::Unowned))
                return invalidRecord();
            record.routeCreationReceipts->push_back(static_cast<WindowsOwnedRouteReceipt>(receipt));
        }
    }
    if (!readVector(
            content,
            offset,
            counts[5],
            record.snapshot.dnsServers,
            readAddress) ||
        !readVector(
            content,
            offset,
            counts[6],
            record.snapshot.profileDnsServers,
            readAddress)) {
        return invalidRecord();
    }

    if (underlayPresent) {
        WindowsLanUnderlayRoute underlay;
        if (!readU64(content, offset, underlay.interfaceLuid) ||
            !readAddress(content, offset, underlay.destination) ||
            !readAddress(content, offset, underlay.source) ||
            !readAddress(content, offset, underlay.nextHop) ||
            !readU32(content, offset, underlay.metric)) {
            return invalidRecord();
        }
        record.plan.underlayRoute = underlay;
    }
    if (physicalHostRoutePresent) {
        WindowsLanUnderlayRoute route;
        if (!readU64(content, offset, route.interfaceLuid) ||
            !readAddress(content, offset, route.destination) ||
            !readAddress(content, offset, route.source) ||
            !readAddress(content, offset, route.nextHop) ||
            !readU32(content, offset, route.metric)) {
            return invalidRecord();
        }
        record.plan.physicalHostRoute = route;
    }
    if (gatewayPresent) {
        WireGuardIpAddress gateway;
        if (!readAddress(content, offset, gateway)) {
            return invalidRecord();
        }
        record.plan.lanGateway = gateway;
    }
    if (userspaceLeasePresent) {
        std::uint64_t leaseLuid = 0U;
        if (!readU64(content, offset, leaseLuid)) return invalidRecord();
        record.plan.userspaceEndpointLease = leaseLuid;
    }
    if (versionSix) {
        std::uint8_t identities = 0U;
        if (!readU8(content, offset, identities) || identities > 3U) return invalidRecord();
        for (unsigned bit = 0U; bit < 2U; ++bit) {
            if ((identities & (1U << bit)) == 0U) continue;
            WindowsRouteInterfaceGuid guid{};
            for (auto& byte : guid) if (!readU8(content, offset, byte)) return invalidRecord();
            (bit == 0U ? record.routeInterfaceGuid : record.physicalRouteInterfaceGuid) = guid;
        }
    }
    if (offset != content.size()) {
        return invalidRecord();
    }

    record.guardInstalled = (storedFlags & 1U) != 0U;
    record.ipv4MtuChanged = (storedFlags & 2U) != 0U;
    record.ipv6MtuChanged = (storedFlags & 4U) != 0U;
    record.dnsChanged = (storedFlags & 8U) != 0U;
    record.committed = (storedFlags & 16U) != 0U;
    record.underlayRouteAdded = (storedFlags & 32U) != 0U;
    record.physicalHostRouteAdded = (storedFlags & 64U) != 0U;
    if (!isValidWindowsWireGuardNetworkJournalRecord(record)) {
        return invalidRecord();
    }
    return {
        .record = std::move(record),
        .error =
            WindowsWireGuardNetworkJournalError::None,
    };
}

[[nodiscard]] SingleRecordLoad
loadFromPath(const std::filesystem::path& path, const bool readOnly = false,
    std::uint32_t* nativeError = nullptr)
{
    const bool machine=windowsMachinePrivateStateRequired(path);
    const auto parent = machine ? holdWindowsProtectedPath(path.parent_path(), true) : std::shared_ptr<void>{};
    // Store lock serializes writers. Allow harmless scanners and atomic rename
    // readers without allowing an in-place data writer through this handle.
    UniqueHandle handle(openWindowsStateFileForRead(path, !readOnly));
    if (!handle.valid()) {
        const DWORD error = GetLastError();
        if (nativeError) *nativeError = error;
        if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND)
            (void)networkJournalFailure(5510U, error);
        return {
            .error =
                error == ERROR_FILE_NOT_FOUND ||
                    error == ERROR_PATH_NOT_FOUND
                ? WindowsWireGuardNetworkJournalError::
                      NotFound
                : WindowsWireGuardNetworkJournalError::
                      StorageFailure,
        };
    }
    if (machine ? (!parent || !validWindowsPrivateHandle(handle.get(), false, true)) : !windowsCurrentUserStateHandleOwned(handle.get(), false)) {
        (void)networkJournalFailure(5511U);
        return {
            .error =
                WindowsWireGuardNetworkJournalError::
                    StorageFailure,
        };
    }
    LARGE_INTEGER size{};
    const bool sizeRead = GetFileSizeEx(handle.get(), &size) != FALSE;
    if (!sizeRead) { const DWORD status = GetLastError(); if (nativeError) *nativeError = status; (void)networkJournalFailure(5512U, status); }
    if (!sizeRead ||
        size.QuadPart <= 0 ||
        static_cast<std::uint64_t>(size.QuadPart) >
            MaximumJournalBytes ||
        static_cast<std::uint64_t>(size.QuadPart) >
            static_cast<std::uint64_t>(
                (std::numeric_limits<DWORD>::max)())) {
        return invalidRecord(WindowsWireGuardNetworkJournalLoadFailureStage::InvalidLength);
    }
    std::vector<std::uint8_t> bytes(
        static_cast<std::size_t>(size.QuadPart), 0U);
    DWORD read = 0U;
    const bool bytesRead = ReadFile(
            handle.get(),
            bytes.data(),
            static_cast<DWORD>(bytes.size()),
            &read,
            nullptr) != FALSE;
    if (!bytesRead) { const DWORD status = GetLastError(); if (nativeError) *nativeError = status; (void)networkJournalFailure(5513U, status); }
    if (!bytesRead ||
        read != bytes.size()) {
        return {
            .error =
                WindowsWireGuardNetworkJournalError::
                    StorageFailure,
        };
    }
    auto parsed = parseRecord(bytes);
    if (!readOnly && parsed.loaded() && (machine ? !recoverWindowsInheritedPrivateHandle(handle.get(), false, true) : !applyProtectedDacl(path,false)))
        return {.error = WindowsWireGuardNetworkJournalError::StorageFailure};
    return parsed;
}

[[nodiscard]] WindowsWireGuardNetworkJournalError
saveToPath(
    const std::filesystem::path& path,
    const WindowsWireGuardNetworkJournalRecord& record)
{
    const auto bytes = serializeRecord(record);
    if (!bytes.has_value()) {
        return WindowsWireGuardNetworkJournalError::
            InvalidRecord;
    }
    if ((windowsMachinePrivateStateRequired(path) ? !writeWindowsSystemPrivateBlobAtomic(path, *bytes) : (profile::storage::atomicWriteFile(path,*bytes)!=profile::storage::AtomicWriteError::None || !applyProtectedDacl(path,false)))) {
        (void)networkJournalFailure(5514U);
        return WindowsWireGuardNetworkJournalError::
            StorageFailure;
    }
    return WindowsWireGuardNetworkJournalError::None;
}

constexpr std::wstring_view LegFilePrefix{
    L"wireguard-network-leg.v1."};
// This is the per-leg layout version, not the record version. Keep its names
// stable so upgrades discover and reconcile RBWN0001/2/3 files alike.
constexpr std::size_t LegFileLuidCharacters = 16U;
// The single-leg layout this journal replaced. Its records are the same
// format, but nothing here knows which of them is still owed cleanup once legs
// are per-file, so its presence is reported rather than skipped: a silently
// ignored intent is a route, a DNS setting or a filter nobody will undo.
constexpr std::wstring_view LegacyJournalFileName{
    L"wireguard-network-journal.v1"};

[[nodiscard]] std::wstring legFileName(
    const std::uint64_t interfaceLuid)
{
    constexpr std::wstring_view Digits{L"0123456789abcdef"};
    std::wstring name(LegFilePrefix);
    for (int shift = 60; shift >= 0; shift -= 4) {
        name.push_back(Digits[static_cast<std::size_t>(
            (interfaceLuid >>
             static_cast<unsigned int>(shift)) &
            0xfULL)]);
    }
    return name;
}

// The interface a file claims to describe, taken from its name. The record
// inside still has to agree: a renamed file must not be able to pass itself
// off as another interface's policy.
[[nodiscard]] std::optional<std::uint64_t> legFileLuid(
    const std::wstring& fileName) noexcept
{
    if (fileName.size() !=
            LegFilePrefix.size() + LegFileLuidCharacters ||
        !fileName.starts_with(LegFilePrefix)) {
        return std::nullopt;
    }
    std::uint64_t value = 0U;
    for (std::size_t index = LegFilePrefix.size();
         index < fileName.size();
         ++index) {
        const wchar_t character = fileName[index];
        std::uint64_t digit = 0U;
        if (character >= L'0' && character <= L'9') {
            digit = static_cast<std::uint64_t>(
                character - L'0');
        } else if (character >= L'a' && character <= L'f') {
            digit = static_cast<std::uint64_t>(
                        character - L'a') +
                10U;
        } else {
            return std::nullopt;
        }
        value = value << 4U | digit;
    }
    return value == 0U ? std::nullopt
                       : std::optional<std::uint64_t>{value};
}

// Exactly what this project's atomic writer leaves behind when it dies between
// creating a temporary and renaming it: `<leg file>.tmp.<pid>.<sequence>`, both
// decimal. Recognised precisely, because anything looser would let a file
// nobody could have written pass itself off as a harmless orphan.
[[nodiscard]] bool isUnpublishedTemporary(
    const std::wstring& fileName) noexcept
{
    if(fileName.size()>43U){
        const auto leaf=std::wstring_view(fileName).substr(0U,fileName.size()-43U);
        if(legFileLuid(std::wstring(leaf)).has_value()&&isWindowsPrivateWriterTemporary(fileName,leaf))return true;
    }
    constexpr std::wstring_view Marker{L".tmp."};
    const auto marker = fileName.find(Marker);
    if (marker == std::wstring::npos ||
        !legFileLuid(fileName.substr(0U, marker)).has_value()) {
        return false;
    }
    const auto rest =
        std::wstring_view(fileName).substr(marker + Marker.size());
    const auto separator = rest.find(L'.');
    if (separator == std::wstring_view::npos) {
        return false;
    }
    const auto decimal = [](const std::wstring_view value) {
        return !value.empty() &&
            std::ranges::all_of(value, [](const wchar_t character) {
                   return character >= L'0' && character <= L'9';
               });
    };
    return decimal(rest.substr(0U, separator)) &&
        decimal(rest.substr(separator + 1U));
}

// Interfaces that currently have a journal file, in a deterministic order.
// Throws only through the caller's guard; a directory that cannot be walked is
// reported as storage failure, never as "no legs".
enum class LegEnumerationStatus {
    Enumerated,
    // Something in the directory looks like this journal but cannot be read as
    // a leg: the single-file layout this replaced, or a name that only differs
    // from a leg file by case. The Windows namespace is usually
    // case-insensitive while NTFS preserves what was written, so a restored or
    // renamed file can arrive in a form the strict parser refuses. Either way
    // the honest answer is "unreadable", not "no legs".
    Unreadable,
    Failure,
};

[[nodiscard]] bool equalIgnoringCase(
    const std::wstring_view left,
    const std::wstring_view right) noexcept
{
    return std::ranges::equal(
        left, right, [](const wchar_t first, const wchar_t second) {
            const auto fold = [](const wchar_t value) {
                return value >= L'A' && value <= L'Z'
                    ? static_cast<wchar_t>(value - L'A' + L'a')
                    : value;
            };
            return fold(first) == fold(second);
        });
}

struct LegEnumeration {
    std::vector<std::uint64_t> luids;
    LegEnumerationStatus status{LegEnumerationStatus::Failure};
};

[[nodiscard]] LegEnumeration enumerateLegs(
    const std::filesystem::path& rootDirectory, std::uint32_t* nativeError = nullptr,
    bool removeTemporaries = false)
{
    LegEnumeration result;
    std::error_code code;
    std::filesystem::directory_iterator iterator(
        rootDirectory,
        std::filesystem::directory_options::none,
        code);
    if (code) {
        if (nativeError) *nativeError = static_cast<std::uint32_t>(code.value());
        (void)networkJournalFailure(5520U, nativeNetworkJournalStatus(code));
        return result;
    }
    for (const auto& entry : iterator) {
        const auto name = entry.path().filename().wstring();
        if (equalIgnoringCase(name, LegacyJournalFileName)) {
            result.status = LegEnumerationStatus::Unreadable;
            return result;
        }
        const auto luid = legFileLuid(name);
        if (luid.has_value()) {
            result.luids.push_back(*luid);
            continue;
        }
        // Only names that claim to be ours are reported. The directory is
        // shared with other journals and stores, and their files are none of
        // this enumerator's business.
        //
        // Our own atomic writer's crash orphans are also not: a temporary that
        // never got renamed is a checkpoint that was never published, so it
        // describes nothing owed. Reporting it would block the agent for good
        // over a file the writer itself was entitled to leave behind.
        if(isUnpublishedTemporary(name)){
            const auto marker=name.find(L".tmp.");
            const auto leaf=marker==std::wstring::npos?
                std::wstring_view(name).substr(0U,name.size()-43U):std::wstring_view(name).substr(0U,marker);
            if(!windowsPrivateWriterTemporaryIsSafe(entry.path(),leaf)){
                result.status=LegEnumerationStatus::Unreadable;return result;
            }
            if(removeTemporaries&&!removeWindowsPrivateWriterTemporary(entry.path(),leaf)){
                const DWORD status=GetLastError();if(nativeError)*nativeError=status;(void)networkJournalFailure(5521U,status);return result;
            }
            continue;
        }
        if (name.size() >= LegFilePrefix.size() &&
            equalIgnoringCase(
                std::wstring_view(name).substr(0U, LegFilePrefix.size()),
                LegFilePrefix) &&
            !isUnpublishedTemporary(name)) {
            result.status = LegEnumerationStatus::Unreadable;
            return result;
        }
    }
    std::ranges::sort(result.luids);
    result.status = LegEnumerationStatus::Enumerated;
    return result;
}

[[nodiscard]] bool sameEndpointContext(
    const WindowsWireGuardNetworkPlan& first,
    const WindowsWireGuardNetworkPlan& second)
    noexcept
{
    return first.interfaceAddresses == second.interfaceAddresses &&
        first.dnsServers == second.dnsServers &&
        first.mtu == second.mtu &&
        first.endpoint == second.endpoint &&
        first.inverseMode == second.inverseMode &&
        first.lanOnly == second.lanOnly &&
        first.endpointTcp == second.endpointTcp &&
        first.underlayRoute == second.underlayRoute &&
        first.lanGateway == second.lanGateway &&
        first.viaPrimary == second.viaPrimary &&
        first.physicalHostRoute == second.physicalHostRoute &&
        first.userspaceEndpointLease == second.userspaceEndpointLease;
}

[[nodiscard]] bool sameGeneration(
    const WindowsWireGuardNetworkJournalRecord& first,
    const WindowsWireGuardNetworkJournalRecord& second)
    noexcept
{
    try {
    bool endpointContextMatches = sameEndpointContext(first.plan, second.plan) &&
        (first.plan.inverseMode || std::ranges::equal(first.plan.baseRoutes(), second.plan.baseRoutes()));
    if (!endpointContextMatches && first.plan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby &&
        second.plan.role == WindowsWireGuardNetworkPlanRole::Active &&
        first.addressesAdded.empty() && first.routesAdded.empty() &&
        !first.ipv4MtuChanged && !first.ipv6MtuChanged && !first.dnsChanged &&
        !first.physicalHostRouteAdded && !first.committed) {
        // Promotion replaces diagnostic host prefixes and losing defaults
        // only after all old mutation receipts have been discharged. No other
        // endpoint, source address, DNS, underlay or profile may replace them.
        WireGuardConfiguration configuration;
        configuration.interfaceConfiguration.addresses = second.plan.interfaceAddresses;
        configuration.interfaceConfiguration.dnsServers = second.plan.dnsServers;
        configuration.interfaceConfiguration.mtu = second.plan.mtu;
        configuration.peer.endpoint = second.plan.endpoint;
        const auto baseRoutes = second.plan.baseRoutes();
        configuration.peer.allowedNetworks.assign(baseRoutes.begin(), baseRoutes.end());
        auto diagnostic = makeWindowsWireGuardProbeStandbyPlan(configuration);
        if (second.plan.inverseMode) {
            diagnostic = second.plan;
            for (auto& address : diagnostic.interfaceAddresses)
                address.prefixLength = address.address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U;
        }
        diagnostic.physicalHostRoute = second.plan.physicalHostRoute;
        diagnostic.endpointTcp = second.plan.endpointTcp;
        restrictWindowsWireGuardProbeFamilies(diagnostic, first.plan.interfaceAddresses);
        endpointContextMatches = sameEndpointContext(first.plan, diagnostic) &&
            (first.plan.inverseMode || first.plan.routes == diagnostic.routes);
    }
    return first.interfaceLuid == second.interfaceLuid &&
        endpointContextMatches &&
        first.snapshot == second.snapshot &&
        (!first.routeCreationReceipts || second.routeCreationReceipts.has_value()) &&
        (!first.routeInterfaceGuid || first.routeInterfaceGuid == second.routeInterfaceGuid) &&
        (!first.physicalRouteInterfaceGuid || first.physicalRouteInterfaceGuid == second.physicalRouteInterfaceGuid);
    } catch (...) { return false; }
}

[[nodiscard]] WindowsWireGuardNetworkJournalError
clearPath(const std::filesystem::path& path) noexcept
{
    if(!windowsMachinePrivateStateRequired(path)) {

    HANDLE opened=INVALID_HANDLE_VALUE;
    (void)retryWindowsStateFileOperation([&]() -> std::uint32_t {
        opened=CreateFileW(path.c_str(),GENERIC_READ|DELETE,
            FILE_SHARE_READ|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        return opened==INVALID_HANDLE_VALUE?GetLastError():ERROR_SUCCESS;
    });
    UniqueHandle handle(opened);
    if (!handle.valid()) {
        const DWORD error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND ||
                error == ERROR_PATH_NOT_FOUND
            ? WindowsWireGuardNetworkJournalError::None
            : WindowsWireGuardNetworkJournalError::
                  StorageFailure;
    }
    if (!handleIsRegularFile(handle.get())) {
        return WindowsWireGuardNetworkJournalError::
            StorageFailure;
    }
    FILE_DISPOSITION_INFO disposition{
        .DeleteFile = TRUE,
    };
    return retryWindowsStateFileOperation([&]() -> std::uint32_t {
               return SetFileInformationByHandle(handle.get(),FileDispositionInfo,&disposition,sizeof(disposition))?
                   ERROR_SUCCESS:GetLastError();
           })
        ? WindowsWireGuardNetworkJournalError::None
        : WindowsWireGuardNetworkJournalError::
              StorageFailure;

    }

    const auto parent=holdWindowsProtectedPath(path.parent_path(),true);
    if(!parent)return WindowsWireGuardNetworkJournalError::StorageFailure;
    HANDLE opened=INVALID_HANDLE_VALUE;
    (void)retryWindowsStateFileOperation([&]() -> std::uint32_t {
        opened=CreateFileW(path.c_str(),GENERIC_READ|DELETE|READ_CONTROL,
            FILE_SHARE_READ|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
        return opened==INVALID_HANDLE_VALUE?GetLastError():ERROR_SUCCESS;
    });
    UniqueHandle handle(opened);
    if (!handle.valid()) {
        const DWORD error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND ||
                error == ERROR_PATH_NOT_FOUND
            ? WindowsWireGuardNetworkJournalError::None
            : WindowsWireGuardNetworkJournalError::
                  StorageFailure;
    }
    if (!validWindowsPrivateHandle(handle.get(),false)) {
        return WindowsWireGuardNetworkJournalError::
            StorageFailure;
    }
    FILE_DISPOSITION_INFO disposition{
        .DeleteFile = TRUE,
    };
    return retryWindowsStateFileOperation([&]() -> std::uint32_t {
               return SetFileInformationByHandle(handle.get(),FileDispositionInfo,&disposition,sizeof(disposition))?
                   ERROR_SUCCESS:GetLastError();
           })
        ? WindowsWireGuardNetworkJournalError::None
        : WindowsWireGuardNetworkJournalError::
              StorageFailure;
}

} // namespace

namespace {
constexpr std::array<std::uint8_t, 8U> LegacyBypassMagic{'R','B','B','Y','0','0','0','1'};
constexpr std::array<std::uint8_t, 8U> BypassMagic{'R','B','B','Y','0','0','0','2'};
// LUID, prefix, gateway, metric and interface GUID all have fixed wire sizes.
constexpr std::size_t BypassReceiptBytes = 8U + 18U + 17U + 4U + 16U;
constexpr std::size_t MaximumBypassJournalBytes = BypassMagic.size() + 4U +
    MaximumWindowsBypassRoutes * BypassReceiptBytes + ChecksumBytes;
// Keep the protected leaf stable so a new agent always finds earlier rows.
constexpr std::wstring_view BypassLeaf = L"bypass-created.v1";

[[nodiscard]] bool validBypassReceipt(const WindowsBypassRouteReceipt& receipt) noexcept
{
    const auto& route = receipt.route;
    if (!route.interfaceLuid || route.interfaceLuid >= WindowsOpenVpnLanBootstrapLuid ||
        route.metric != WindowsBypassRouteMetric ||
        route.prefix.address.family != WireGuardAddressFamily::Ipv4 ||
        route.nextHop.family != WireGuardAddressFamily::Ipv4 ||
        route.prefix.prefixLength < 1U || route.prefix.prefixLength > 32U ||
        (!isValidWireGuardEndpointAddress(route.nextHop) &&
            !std::ranges::all_of(route.nextHop.bytes, [](auto b) { return b == 0U; })) ||
        !std::ranges::all_of(route.prefix.address.bytes.begin() + 4, route.prefix.address.bytes.end(), [](auto b) { return b == 0U; }) ||
        !std::ranges::all_of(route.nextHop.bytes.begin() + 4, route.nextHop.bytes.end(), [](auto b) { return b == 0U; }) ||
        std::ranges::all_of(receipt.interfaceGuid, [](auto b) { return b == 0U; })) return false;
    std::uint32_t address = 0U;
    for (std::size_t i = 0U; i < 4U; ++i) address = (address << 8U) | route.prefix.address.bytes[i];
    const auto mask = 0xffffffffU << (32U - route.prefix.prefixLength);
    return (address & mask) == address;
}

[[nodiscard]] bool validBypassReceipts(const std::vector<WindowsBypassRouteReceipt>& receipts)
{
    const auto routeLess = [](const WindowsBypassRoute* left, const WindowsBypassRoute* right) {
        return windowsBypassRouteIdentity(*left) < windowsBypassRouteIdentity(*right);
    };
    std::vector<const WindowsBypassRoute*> sorted;
    sorted.reserve(receipts.size());
    for (const auto& receipt : receipts) {
        if (!validBypassReceipt(receipt)) return false;
        sorted.push_back(&receipt.route);
    }
    std::ranges::sort(sorted, routeLess);
    return std::ranges::adjacent_find(sorted, [](const auto* left, const auto* right) {
        return windowsBypassRouteIdentity(*left) == windowsBypassRouteIdentity(*right);
    }) == sorted.end();
}

[[nodiscard]] std::optional<std::vector<std::uint8_t>> serializeBypass(
    const std::vector<WindowsBypassRouteReceipt>& receipts)
{
    if (receipts.size() > MaximumWindowsBypassRoutes || !validBypassReceipts(receipts)) return std::nullopt;
    const bool legacy = receipts.size() <= MaximumWindowsLegacyBypassRoutes;
    const auto& magic = legacy ? LegacyBypassMagic : BypassMagic;
    std::vector<std::uint8_t> bytes(magic.begin(), magic.end());
    bytes.reserve(magic.size() + (legacy ? 1U : 4U) + receipts.size() * BypassReceiptBytes + ChecksumBytes);
    if (legacy) bytes.push_back(static_cast<std::uint8_t>(receipts.size()));
    else appendU32(bytes, static_cast<std::uint32_t>(receipts.size()));
    for (const auto& receipt : receipts) {
        appendU64(bytes, receipt.route.interfaceLuid);
        appendPrefix(bytes, receipt.route.prefix);
        appendAddress(bytes, receipt.route.nextHop);
        appendU32(bytes, receipt.route.metric);
        bytes.insert(bytes.end(), receipt.interfaceGuid.begin(), receipt.interfaceGuid.end());
    }
    const auto checksum = profile::sha256(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
    if (!checksum) return std::nullopt;
    bytes.insert(bytes.end(), checksum->begin(), checksum->end());
    return bytes.size() <= MaximumBypassJournalBytes ? std::optional{bytes} : std::nullopt;
}

[[nodiscard]] std::optional<std::vector<WindowsBypassRouteReceipt>> parseBypass(const std::span<const std::uint8_t> bytes)
{
    if (bytes.size() < BypassMagic.size() + 1U + ChecksumBytes || bytes.size() > MaximumBypassJournalBytes) return std::nullopt;
    const bool legacy = std::equal(LegacyBypassMagic.begin(), LegacyBypassMagic.end(), bytes.begin());
    if (!legacy && !std::equal(BypassMagic.begin(), BypassMagic.end(), bytes.begin())) return std::nullopt;
    const auto content = bytes.first(bytes.size() - ChecksumBytes);
    const auto checksum = profile::sha256(std::string_view(reinterpret_cast<const char*>(content.data()), content.size()));
    if (!checksum || CRYPTO_memcmp(checksum->data(), bytes.data() + content.size(), ChecksumBytes) != 0) return std::nullopt;
    std::size_t offset = BypassMagic.size();
    std::uint32_t count = 0U;
    if (legacy) count = content[offset++];
    else if (!readU32(content, offset, count)) return std::nullopt;
    if (count > (legacy ? MaximumWindowsLegacyBypassRoutes : MaximumWindowsBypassRoutes) ||
        content.size() - offset != static_cast<std::size_t>(count) * BypassReceiptBytes) return std::nullopt;
    std::vector<WindowsBypassRouteReceipt> result;
    result.reserve(count);
    for (std::size_t i = 0U; i < count; ++i) {
        WindowsBypassRouteReceipt receipt;
        if (!readU64(content, offset, receipt.route.interfaceLuid) ||
            !readPrefix(content, offset, receipt.route.prefix) || !readAddress(content, offset, receipt.route.nextHop) ||
            !readU32(content, offset, receipt.route.metric) || content.size() - offset < receipt.interfaceGuid.size()) return std::nullopt;
        std::copy_n(content.begin() + offset, receipt.interfaceGuid.size(), receipt.interfaceGuid.begin());
        offset += receipt.interfaceGuid.size();
        result.push_back(receipt);
    }
    if (offset != content.size() || !validBypassReceipts(result)) return std::nullopt;
    return result;
}
} // namespace

WindowsBypassRouteJournal::WindowsBypassRouteJournal(std::filesystem::path rootDirectory)
    : rootDirectory_(std::move(rootDirectory))
{
    if (rootDirectory_.empty() || !rootDirectory_.is_absolute() || rootDirectory_.filename().empty() ||
        rootDirectory_.wstring().size() > MaximumRootPathCharacters) throw std::invalid_argument("invalid bypass-journal configuration");
}

std::optional<std::vector<WindowsBypassRouteReceipt>> WindowsBypassRouteJournal::loadLocked()
{
    const auto path = rootDirectory_ / BypassLeaf;
    const bool machine = windowsMachinePrivateStateRequired(path);
    const auto parent = machine ? holdWindowsProtectedPath(path.parent_path(), true) : std::shared_ptr<void>{};
    UniqueHandle handle(openWindowsStateFileForRead(path, true));
    if (!handle.valid()) {
        const DWORD error = GetLastError();
        if ((error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) &&
            (!machine || parent)) return std::vector<WindowsBypassRouteReceipt>{};
        return std::nullopt;
    }
    if (machine ? (!parent || !validWindowsPrivateHandle(handle.get(), false, true)) :
            !windowsCurrentUserStateHandleOwned(handle.get(), false)) return std::nullopt;
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(handle.get(), &size) || size.QuadPart < 0 ||
        static_cast<std::uint64_t>(size.QuadPart) > MaximumBypassJournalBytes) return std::nullopt;
    std::vector<std::uint8_t> bytes(static_cast<std::size_t>(size.QuadPart));
    DWORD read = 0U;
    if (!ReadFile(handle.get(), bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr) || read != bytes.size()) return std::nullopt;
    auto receipts = parseBypass(bytes);
    if (!receipts || (machine ? !recoverWindowsInheritedPrivateHandle(handle.get(), false, true) : !applyProtectedDacl(path, false))) return std::nullopt;
    return receipts;
}

std::optional<std::vector<WindowsBypassRouteReceipt>> WindowsBypassRouteJournal::load()
{
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) return std::nullopt;
        JournalLock lock(rootDirectory_);
        return lock.locked() ? loadLocked() : std::nullopt;
    } catch (...) { return std::nullopt; }
}

bool WindowsBypassRouteJournal::replace(const std::vector<WindowsBypassRouteReceipt>& expected,
    const std::vector<WindowsBypassRouteReceipt>& desired)
{
    try {
        const auto bytes = serializeBypass(desired);
        if (!bytes || !ensureProtectedDirectory(rootDirectory_)) return false;
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) return false;
        const auto before = loadLocked();
        if (!before || *before != expected) return false;
        const auto path = rootDirectory_ / BypassLeaf;
        if (windowsMachinePrivateStateRequired(path) ? !writeWindowsSystemPrivateBlobAtomic(path, *bytes) :
                (profile::storage::atomicWriteFile(path, *bytes) != profile::storage::AtomicWriteError::None || !applyProtectedDacl(path, false))) return false;
        const auto after = loadLocked();
        return after && *after == desired;
    } catch (...) { return false; }
}

WindowsWireGuardNetworkJournal::
    WindowsWireGuardNetworkJournal(
        std::filesystem::path rootDirectory)
    : rootDirectory_(std::move(rootDirectory))
{
    if (rootDirectory_.empty() ||
        !rootDirectory_.is_absolute() ||
        rootDirectory_.filename().empty() ||
        rootDirectory_.wstring().size() >
            MaximumRootPathCharacters) {
        throw std::invalid_argument(
            "invalid WireGuard network-journal configuration");
    }
}

WindowsWireGuardNetworkJournalLoad
WindowsWireGuardNetworkJournal::load()
{
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) {
            (void)networkJournalFailure(5550U);
            return {
                .error =
                    WindowsWireGuardNetworkJournalError::
                        StorageFailure,
                .failureStage = WindowsWireGuardNetworkJournalLoadFailureStage::ProtectedDirectory,
            };
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            (void)networkJournalFailure(5551U);
            return {
                .error =
                    WindowsWireGuardNetworkJournalError::
                        StorageFailure,
                .failureStage = WindowsWireGuardNetworkJournalLoadFailureStage::JournalLock,
            };
        }
        return loadLocked();
    } catch (const std::system_error& error) {
        (void)networkJournalFailure(5552U, nativeNetworkJournalStatus(error.code()));
        return {.error = WindowsWireGuardNetworkJournalError::StorageFailure,
            .failureStage = WindowsWireGuardNetworkJournalLoadFailureStage::Exception};
    } catch (...) {
        (void)networkJournalFailure(5552U);
        return {
            .error = WindowsWireGuardNetworkJournalError::StorageFailure,
            .failureStage = WindowsWireGuardNetworkJournalLoadFailureStage::Exception,
        };
    }
}

WindowsWireGuardNetworkJournalReadOnlySnapshot
WindowsWireGuardNetworkJournal::readOnlySnapshot() noexcept
{
    WindowsWireGuardNetworkJournalReadOnlySnapshot result;
    try {
        const DWORD attributes = GetFileAttributesW(rootDirectory_.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            result.win32Error = GetLastError();
            if ((result.win32Error == ERROR_FILE_NOT_FOUND || result.win32Error == ERROR_PATH_NOT_FOUND) &&
                windowsPrivateMissingPathIsSafe(rootDirectory_)) return result;
            result.state.error = WindowsWireGuardNetworkJournalError::StorageFailure;
            result.state.failureStage = WindowsWireGuardNetworkJournalLoadFailureStage::ProtectedDirectory;
            return result;
        }
        const bool machine = windowsMachinePrivateStateRequired(rootDirectory_);
        UniqueHandle directory(CreateFileW(rootDirectory_.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!directory.valid()) {
            result.win32Error = GetLastError();
            result.state.error = WindowsWireGuardNetworkJournalError::StorageFailure;
            result.state.failureStage = WindowsWireGuardNetworkJournalLoadFailureStage::ProtectedDirectory;
            return result;
        }
        const auto parent = machine ? holdWindowsProtectedPath(rootDirectory_, true) : std::shared_ptr<void>{};
        if (machine ? (!parent || !validWindowsPrivateHandle(directory.get(), true, true))
                    : !windowsCurrentUserStateHandleOwned(directory.get(), true)) {
            result.state.error = WindowsWireGuardNetworkJournalError::StorageFailure;
            result.state.failureStage = WindowsWireGuardNetworkJournalLoadFailureStage::ProtectedDirectory;
            return result;
        }
        UniqueHandle lock(CreateFileW((rootDirectory_ / L".wireguard-network-journal.lock").c_str(),
            GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!lock.valid()) {
            const DWORD error = GetLastError();
            if (error != ERROR_FILE_NOT_FOUND && error != ERROR_PATH_NOT_FOUND) {
                result.win32Error = error;
                result.state.error = WindowsWireGuardNetworkJournalError::StorageFailure;
                result.state.failureStage = WindowsWireGuardNetworkJournalLoadFailureStage::JournalLock;
                return result;
            }
        } else {
            LARGE_INTEGER length{};
            const BOOL sized = GetFileSizeEx(lock.get(), &length);
            const DWORD error = sized ? ERROR_SUCCESS : GetLastError();
            if (!sized || length.QuadPart != 0 || (machine ? !validWindowsPrivateHandle(lock.get(), false, true)
                : !windowsCurrentUserStateHandleOwned(lock.get(), false))) {
                result.win32Error = error;
                result.state.error = WindowsWireGuardNetworkJournalError::StorageFailure;
                result.state.failureStage = WindowsWireGuardNetworkJournalLoadFailureStage::JournalLock;
                return result;
            }
        }
        result.state = loadLocked(true, &result.win32Error);
        return result;
    } catch (const std::system_error& error) {
        result.state.error = WindowsWireGuardNetworkJournalError::StorageFailure;
        result.state.failureStage = WindowsWireGuardNetworkJournalLoadFailureStage::Exception;
        result.win32Error = static_cast<std::uint32_t>(error.code().value());
        return result;
    } catch (...) {
        result.state.error = WindowsWireGuardNetworkJournalError::StorageFailure;
        result.state.failureStage = WindowsWireGuardNetworkJournalLoadFailureStage::Exception;
        return result;
    }
}

WindowsWireGuardNetworkJournalLoad
WindowsWireGuardNetworkJournal::loadLocked(const bool readOnly, std::uint32_t* nativeError)
{
    try {
        const auto legs = enumerateLegs(rootDirectory_, nativeError, !readOnly);
        if (legs.status == LegEnumerationStatus::Failure) {
            (void)networkJournalFailure(5530U);
            return {
                .error =
                    WindowsWireGuardNetworkJournalError::
                        StorageFailure,
                .failureStage = WindowsWireGuardNetworkJournalLoadFailureStage::Enumeration,
            };
        }
        // A journal file this layout cannot read still describes obligations
        // somebody owes. Reporting it stops the agent instead of letting it
        // start on top of state nobody reconciled.
        if (legs.status == LegEnumerationStatus::Unreadable) {
            (void)networkJournalFailure(5531U);
            return {
                .error =
                    WindowsWireGuardNetworkJournalError::
                        InvalidRecord,
                .failureStage = WindowsWireGuardNetworkJournalLoadFailureStage::UnreadableFileName,
            };
        }
        if (legs.luids.size() > MaximumWindowsWireGuardNetworkLegs) {
            (void)networkJournalFailure(5532U);
            return {
                .error = WindowsWireGuardNetworkJournalError::InvalidRecord,
                .failureStage = WindowsWireGuardNetworkJournalLoadFailureStage::TooManyLegs,
            };
        }
        WindowsWireGuardNetworkJournalLoad result;
        result.records.reserve(legs.luids.size());
        for (const std::uint64_t luid : legs.luids) {
            const auto single =
                loadFromPath(journalPath(luid), readOnly, nativeError);
            if (single.error ==
                WindowsWireGuardNetworkJournalError::
                    NotFound) {
                continue;
            }
            // The name says which interface; the record must say the same.
            // Adopting a file that disagrees would attach one interface's
            // cleanup obligations to another's.
            if (!single.loaded() ||
                single.record->interfaceLuid != luid) {
                (void)networkJournalFailure(single.loaded() ? 5533U : 5534U);
                return {
                    .error = single.loaded()
                        ? WindowsWireGuardNetworkJournalError::
                              InvalidRecord
                        : single.error,
                    .failureStage = single.loaded()
                        ? WindowsWireGuardNetworkJournalLoadFailureStage::LuidMismatch
                        : single.failureStage != WindowsWireGuardNetworkJournalLoadFailureStage::None
                            ? single.failureStage
                            : WindowsWireGuardNetworkJournalLoadFailureStage::RecordRead,
                };
            }
            result.records.push_back(*single.record);
        }
        return result;
    } catch (const std::system_error& error) {
        if (nativeError) *nativeError = static_cast<std::uint32_t>(error.code().value());
        (void)networkJournalFailure(5535U, nativeNetworkJournalStatus(error.code()));
        return {
            .error = WindowsWireGuardNetworkJournalError::StorageFailure,
            .failureStage = WindowsWireGuardNetworkJournalLoadFailureStage::Exception,
        };
    } catch (...) {
        (void)networkJournalFailure(5536U);
        return {
            .error =
                WindowsWireGuardNetworkJournalError::
                    StorageFailure,
            .failureStage = WindowsWireGuardNetworkJournalLoadFailureStage::Exception,
        };
    }
}

WindowsWireGuardNetworkJournalError
WindowsWireGuardNetworkJournal::save(
    const WindowsWireGuardNetworkJournalRecord& record)
{
    try {
        if (!isValidWindowsWireGuardNetworkJournalRecord(
                record)) {
            (void)networkJournalFailure(5540U);
            return WindowsWireGuardNetworkJournalError::
                InvalidRecord;
        }
        if (!ensureProtectedDirectory(rootDirectory_)) {
            (void)networkJournalFailure(5541U);
            return WindowsWireGuardNetworkJournalError::
                StorageFailure;
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            (void)networkJournalFailure(5542U);
            return WindowsWireGuardNetworkJournalError::
                StorageFailure;
        }
        // A mutation needs a fresh complete validated namespace under the
        // writer lock, including sibling records. Transient metadata views may
        // settle within a fixed budget; no write occurs while they are invalid.
        const auto before = loadWindowsWireGuardNetworkJournalForMutation([this] { return loadLocked(); });
        if (!before.loaded()) { (void)networkJournalFailure(5543U); return before.error; }
        const auto path = journalPath(record.interfaceLuid);
        const auto existing = std::ranges::find_if(before.records, [&record](const auto& value) {
            return value.interfaceLuid == record.interfaceLuid;
        });
        if (existing != before.records.end()) {
            if (!sameGeneration(*existing, record)) {
                (void)networkJournalFailure(5545U);
                return WindowsWireGuardNetworkJournalError::
                    Conflict;
            }
        } else if (
            before.records.size() >=
            MaximumWindowsWireGuardNetworkLegs) {
            // A leg the guard could not protect must not become durable: the
            // cap is a property of the policy the records describe, not of the
            // caller that happens to be adding one.
            (void)networkJournalFailure(5546U);
            return WindowsWireGuardNetworkJournalError::Conflict;
        }
        return saveToPath(path, record);
    } catch (const std::system_error& error) {
        (void)networkJournalFailure(5544U, nativeNetworkJournalStatus(error.code()));
        return WindowsWireGuardNetworkJournalError::StorageFailure;
    } catch (...) {
        (void)networkJournalFailure(5544U);
        return WindowsWireGuardNetworkJournalError::
            StorageFailure;
    }
}

WindowsWireGuardNetworkJournalError
WindowsWireGuardNetworkJournal::clear(
    const WindowsWireGuardNetworkJournalRecord& expectedRecord)
{
    WindowsWireGuardNetworkJournalClearDiagnostics diagnostics;
    return clearWithDiagnostics(expectedRecord, diagnostics);
}

WindowsWireGuardNetworkJournalError
WindowsWireGuardNetworkJournal::clearWithDiagnostics(
    const WindowsWireGuardNetworkJournalRecord& expectedRecord,
    WindowsWireGuardNetworkJournalClearDiagnostics& diagnostics)
{
    diagnostics = {};
    try {
        if (!isValidWindowsWireGuardNetworkJournalRecord(expectedRecord)) {
            return WindowsWireGuardNetworkJournalError::
                InvalidRecord;
        }
        const auto interfaceLuid = expectedRecord.interfaceLuid;
        if (!ensureProtectedDirectory(rootDirectory_)) {
            return WindowsWireGuardNetworkJournalError::
                StorageFailure;
        }
        const auto path = journalPath(interfaceLuid);
        {
            JournalLock lock(rootDirectory_);
            if (!lock.locked()) {
                return WindowsWireGuardNetworkJournalError::StorageFailure;
            }
            // Destruction must not precede discovery of a corrupt sibling. Parse
            // the entire namespace under the writer lock before deleting anything.
            const auto before = loadWindowsWireGuardNetworkJournalForMutation([this] { return loadLocked(); });
            if (!before.loaded()) {
                diagnostics = {WindowsWireGuardNetworkJournalClearSite::PreDeleteValidation, before.failureStage};
                return before.error;
            }
            const auto existing = std::ranges::find_if(before.records, [interfaceLuid](const auto& record) {
                return record.interfaceLuid == interfaceLuid;
            });
            if (existing == before.records.end()) return WindowsWireGuardNetworkJournalError::None;
            if (*existing != expectedRecord) return WindowsWireGuardNetworkJournalError::Conflict;
            const auto cleared = clearPath(path);
            if (cleared != WindowsWireGuardNetworkJournalError::None) {
                diagnostics.site = WindowsWireGuardNetworkJournalClearSite::Disposition;
                return cleared;
            }
        }

        // A successful disposition can leave a transient namespace view.
        // Drop the writer lock before the bounded proof: readers' metadata
        // handles may need that lock before closing. No file or debt is ignored,
        // and global protection release still requires its separate all-debt gate.
        return confirmClearedWindowsWireGuardNetworkJournal(*this, interfaceLuid, diagnostics);
    } catch (...) {
        return WindowsWireGuardNetworkJournalError::
            StorageFailure;
    }
}

std::filesystem::path
WindowsWireGuardNetworkJournal::journalPath(
    const std::uint64_t interfaceLuid) const
{
    return rootDirectory_ / legFileName(interfaceLuid);
}

WindowsWireGuardNetworkJournalLoad loadWindowsWireGuardNetworkJournalForMutation(
    const std::function<WindowsWireGuardNetworkJournalLoad()>& readLocked) noexcept
{
    try {
        const auto callerDetail = windowsManagedAwgDiagnosticDetail();
        constexpr std::size_t MaximumReads = 20U;
        for (std::size_t attempt = 0U; attempt < MaximumReads; ++attempt) {
            // A tolerated scanner/rename race is not the decisive failing
            // operation. Keep prior caller debt, then retain only the final
            // attempt if this bounded operation fails.
            managedAwgDiagnostic::detail = callerDetail;
            auto durable = readLocked();
            if (durable.loaded()) managedAwgDiagnostic::detail = callerDetail;
            if (durable.loaded() ||
                (durable.failureStage != WindowsWireGuardNetworkJournalLoadFailureStage::UnreadableFileName &&
                 durable.failureStage != WindowsWireGuardNetworkJournalLoadFailureStage::RecordRead) ||
                attempt + 1U == MaximumReads) return durable;
            const devour::diagnostics::DiagnosticSpan waitSpan(devour::diagnostics::SpanPhase::NetworkJournalRetryWait);
            std::this_thread::sleep_for(std::chrono::milliseconds{10});
        }
    } catch (...) {}
    return {.error = WindowsWireGuardNetworkJournalError::StorageFailure,
        .failureStage = WindowsWireGuardNetworkJournalLoadFailureStage::Exception};
}

WindowsWireGuardNetworkJournalError confirmClearedWindowsWireGuardNetworkJournal(
    IWindowsWireGuardNetworkJournal& journal, const std::uint64_t interfaceLuid,
    WindowsWireGuardNetworkJournalClearDiagnostics& diagnostics) noexcept
{
    diagnostics = {WindowsWireGuardNetworkJournalClearSite::PostDeleteValidation,
        WindowsWireGuardNetworkJournalLoadFailureStage::None};
    if (interfaceLuid == 0U) return WindowsWireGuardNetworkJournalError::InvalidRecord;
    try {
        bool observedAbsent = false;
        auto lastFailure = WindowsWireGuardNetworkJournalError::StorageFailure;
        constexpr std::size_t MaximumConfirmations = 20U;
        for (std::size_t attempt = 0U; attempt < MaximumConfirmations; ++attempt) {
            const auto durable = journal.load();
            if (durable.loaded()) {
                diagnostics.loadStage = WindowsWireGuardNetworkJournalLoadFailureStage::None;
                if (std::ranges::any_of(durable.records, [interfaceLuid](const auto& record) {
                        return record.interfaceLuid == interfaceLuid;
                    })) return WindowsWireGuardNetworkJournalError::Conflict;
                if (observedAbsent) {
                    diagnostics = {};
                    return WindowsWireGuardNetworkJournalError::None;
                }
                observedAbsent = true;
                lastFailure = WindowsWireGuardNetworkJournalError::StorageFailure;
            } else {
                observedAbsent = false;
                lastFailure = durable.error;
                diagnostics.loadStage = durable.failureStage;
                if (durable.failureStage != WindowsWireGuardNetworkJournalLoadFailureStage::UnreadableFileName &&
                    durable.failureStage != WindowsWireGuardNetworkJournalLoadFailureStage::RecordRead) {
                    return durable.error;
                }
            }
            if (attempt + 1U < MaximumConfirmations) {
                const devour::diagnostics::DiagnosticSpan waitSpan(devour::diagnostics::SpanPhase::NetworkJournalRetryWait);
                std::this_thread::sleep_for(std::chrono::milliseconds{10});
            }
        }
        return lastFailure;
    } catch (...) {
        diagnostics.loadStage = WindowsWireGuardNetworkJournalLoadFailureStage::Exception;
        return WindowsWireGuardNetworkJournalError::StorageFailure;
    }
}

bool confirmEmptyWindowsWireGuardNetworkJournal(
    IWindowsWireGuardNetworkJournal& journal,
    const std::function<void()>& waitForRetry) noexcept
{
    try {
        bool observedEmpty = false;
        constexpr std::size_t MaximumConfirmations = 20U;
        for (std::size_t attempt = 0U; attempt < MaximumConfirmations; ++attempt) {
            const auto durable = journal.load();
            if (durable.loaded()) {
                if (!durable.records.empty()) return false;
                if (observedEmpty) return true;
                observedEmpty = true;
                // A second fresh validated namespace snapshot establishes
                // absence. A timer adds no authority to either observation.
                continue;
            } else {
                observedEmpty = false;
                if (durable.failureStage !=
                        WindowsWireGuardNetworkJournalLoadFailureStage::UnreadableFileName &&
                    durable.failureStage !=
                        WindowsWireGuardNetworkJournalLoadFailureStage::RecordRead) {
                    return false;
                }
            }
            if (attempt + 1U < MaximumConfirmations) {
                const devour::diagnostics::DiagnosticSpan waitSpan(devour::diagnostics::SpanPhase::NetworkJournalRetryWait);
                if (waitForRetry) waitForRetry();
                else std::this_thread::sleep_for(std::chrono::milliseconds{10});
            }
        }
    } catch (...) {}
    return false;
}

} // namespace devour::agent

#endif
