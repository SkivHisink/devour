#include "agent/windows/WindowsWireGuardNetworkJournal.h"

#ifdef _WIN32

#include "profile/OpenSslCrypto.h"
#include "agent/windows/WindowsPrivateReceipt.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"

#define NOMINMAX
#include <windows.h>
#include <aclapi.h>

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

using devour::agent::WindowsWireGuardNetworkJournal;
using devour::agent::WindowsWireGuardNetworkJournalError;
using devour::agent::WindowsWireGuardNetworkJournalRecord;
using devour::agent::WindowsWireGuardNetworkJournalLoadFailureStage;
using devour::agent::WindowsWireGuardNetworkPlanRole;
using devour::agent::WindowsLanUnderlayRoute;
using devour::agent::WireGuardAddressFamily;
using devour::agent::WireGuardIpAddress;
using devour::agent::WireGuardIpPrefix;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::string journalStateDetails(const std::filesystem::path& root,
    const devour::agent::WindowsWireGuardNetworkJournalLoad& state)
{
    std::string result = " load_error=" + std::to_string(static_cast<int>(state.error)) +
        " load_stage=" + std::to_string(static_cast<int>(state.failureStage)) +
        " records=" + std::to_string(state.records.size()) + " directory_metadata=";
    WIN32_FIND_DATAW data{};
    const auto pattern = root / L"*";
    const HANDLE find = FindFirstFileW(pattern.c_str(), &data);
    if (find == INVALID_HANDLE_VALUE) return result + "find_error=" + std::to_string(GetLastError());
    do {
        const std::wstring_view name(data.cFileName);
        if (name == L"." || name == L"..") continue;
        const auto path = root / data.cFileName;
        const DWORD attributes = GetFileAttributesW(path.c_str());
        const DWORD attributeError = attributes == INVALID_FILE_ATTRIBUTES ? GetLastError() : ERROR_SUCCESS;
        result += "[name=" + path.filename().string() + " find_attrs=" +
            std::to_string(data.dwFileAttributes) + " actual_attrs=" + std::to_string(attributes) +
            " attr_error=" + std::to_string(attributeError) + " bytes=" +
            std::to_string((static_cast<std::uint64_t>(data.nFileSizeHigh) << 32U) | data.nFileSizeLow) + ']';
    } while (FindNextFileW(find, &data));
    const DWORD enumerationEnd = GetLastError();
    FindClose(find);
    return result + " find_end=" + std::to_string(enumerationEnd);
}

class TemporaryDirectory final {
public:
    TemporaryDirectory()
    {
        std::vector<wchar_t> buffer(32768U, L'\0');
        const DWORD length = GetTempPathW(
            static_cast<DWORD>(buffer.size()),
            buffer.data());
        if (length == 0U || length >= buffer.size()) {
            throw std::runtime_error(
                "unable to locate temp directory");
        }
        static std::atomic<std::uint64_t> sequence{0U};
        root_ = std::filesystem::path(
                    std::wstring(buffer.data(), length)) /
            ("DevourNetworkJournalTests-" +
             std::to_string(GetCurrentProcessId()) + "-" +
             std::to_string(sequence.fetch_add(1U)));
        std::error_code error;
        if (!std::filesystem::create_directories(root_, error) ||
            error) {
            throw std::runtime_error(
                "unable to create temp directory");
        }
    }

    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(
        const TemporaryDirectory&) = delete;

    ~TemporaryDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(root_, ignored);
    }

    [[nodiscard]] const std::filesystem::path& path() const
    {
        return root_;
    }

private:
    std::filesystem::path root_;
};

bool expectClearSucceeded(WindowsWireGuardNetworkJournal& journal,
    const WindowsWireGuardNetworkJournalRecord& expected, const std::string& message)
{
    devour::agent::WindowsWireGuardNetworkJournalClearDiagnostics diagnostics;
    const auto result = journal.clearWithDiagnostics(expected, diagnostics);
    if (result != WindowsWireGuardNetworkJournalError::None) {
        throw std::runtime_error(message + ": error=" +
            std::to_string(static_cast<int>(result)) + " clear_site=" +
            std::to_string(static_cast<int>(diagnostics.site)) + " clear_stage=" +
            std::to_string(static_cast<int>(diagnostics.loadStage)) +
            journalStateDetails(journal.journalPath(expected.interfaceLuid).parent_path(), journal.load()));
    }
    return true;
}

class ScriptedClearProofJournal final : public devour::agent::IWindowsWireGuardNetworkJournal {
public:
    explicit ScriptedClearProofJournal(std::vector<devour::agent::WindowsWireGuardNetworkJournalLoad> snapshots)
        : snapshots_(std::move(snapshots)) {}
    devour::agent::WindowsWireGuardNetworkJournalLoad load() override
    {
        ++loadCalls;
        if (snapshots_.empty()) throw std::runtime_error("synthetic journal read failure");
        return snapshots_[std::min(loadCalls - 1U, snapshots_.size() - 1U)];
    }
    WindowsWireGuardNetworkJournalError save(const WindowsWireGuardNetworkJournalRecord&) override
    { ++mutationCalls; return WindowsWireGuardNetworkJournalError::StorageFailure; }
    WindowsWireGuardNetworkJournalError clear(const WindowsWireGuardNetworkJournalRecord&) override
    { ++mutationCalls; return WindowsWireGuardNetworkJournalError::StorageFailure; }
    std::size_t loadCalls{0U};
    std::size_t mutationCalls{0U};
private:
    std::vector<devour::agent::WindowsWireGuardNetworkJournalLoad> snapshots_;
};

[[nodiscard]] WireGuardIpAddress ipv4(
    const std::uint8_t a,
    const std::uint8_t b,
    const std::uint8_t c,
    const std::uint8_t d)
{
    WireGuardIpAddress address;
    address.family = WireGuardAddressFamily::Ipv4;
    address.bytes[0] = a;
    address.bytes[1] = b;
    address.bytes[2] = c;
    address.bytes[3] = d;
    return address;
}

[[nodiscard]] WireGuardIpAddress ipv6Zero()
{
    WireGuardIpAddress address;
    address.family = WireGuardAddressFamily::Ipv6;
    return address;
}

[[nodiscard]] WireGuardIpAddress ipv6(
    const std::array<std::uint8_t, 16>& bytes)
{
    WireGuardIpAddress address;
    address.family = WireGuardAddressFamily::Ipv6;
    address.bytes = bytes;
    return address;
}

[[nodiscard]] WireGuardIpPrefix prefix(
    const WireGuardIpAddress& address,
    const std::uint8_t length)
{
    return {
        .address = address,
        .prefixLength = length,
    };
}

[[nodiscard]] WindowsWireGuardNetworkJournalRecord record(
    const std::uint64_t luid = 7U,
    const std::uint8_t endpointLast = 9U)
{
    WindowsWireGuardNetworkJournalRecord value{
        .interfaceLuid = luid,
        .plan =
            {
                .interfaceAddresses =
                    {prefix(ipv4(10U, 66U, 0U, 2U), 32U)},
                .dnsServers =
                    {ipv4(1U, 1U, 1U, 1U)},
                .mtu = 1280U,
                .endpoint =
                    {
                        .address =
                            ipv4(
                                198U,
                                51U,
                                100U,
                                endpointLast),
                        .port = 51820U,
                    },
                .routes =
                    {
                        prefix(ipv4(0U, 0U, 0U, 0U), 0U),
                        prefix(ipv6Zero(), 0U),
                    },
            },
        .snapshot =
            {
                .ipv4Mtu = 1500U,
                .ipv6Mtu = 1500U,
                .dnsServers =
                    {ipv4(9U, 9U, 9U, 9U)},
                .profileDnsServers =
                    {ipv4(149U, 112U, 112U, 112U)},
            },
        .guardInstalled = true,
        .ipv4MtuChanged = true,
        .ipv6MtuChanged = true,
        .dnsChanged = true,
        .committed = true,
    };
    value.addressesAdded = value.plan.interfaceAddresses;
    value.routesAdded = value.plan.routes;
    return value;
}

[[nodiscard]] WindowsWireGuardNetworkJournalRecord lanRecord(
    const bool endpointTcp)
{
    auto value = record(8U);
    value.plan.lanOnly = true;
    value.plan.endpointTcp = endpointTcp;
    value.plan.dnsServers.clear();
    value.plan.routes = {
        prefix(ipv4(192U, 168U, 40U, 0U), 24U),
        prefix(ipv4(172U, 20U, 0U, 0U), 16U),
        prefix(ipv4(10U, 70U, 0U, 0U), 16U),
    };
    value.routesAdded = value.plan.routes;
    value.dnsChanged = false;
    return value;
}

[[nodiscard]] WindowsWireGuardNetworkJournalRecord bootstrapRecord(
    const bool endpointTcp)
{
    auto value = lanRecord(endpointTcp);
    value.interfaceLuid = (std::numeric_limits<std::uint64_t>::max)() - 4U;
    value.plan.endpointOnly = true;
    value.plan.interfaceAddresses.clear();
    value.plan.mtu = 0U;
    value.plan.underlayRoute = WindowsLanUnderlayRoute{
        .interfaceLuid = 43U,
        .destination = value.plan.endpoint.address,
        .source = ipv4(192U, 168U, 1U, 23U),
        .nextHop = ipv4(192U, 168U, 1U, 1U),
        .metric = 17U,
    };
    value.snapshot = {};
    value.guardInstalled = false;
    value.addressesAdded.clear();
    value.ipv4MtuChanged = false;
    value.ipv6MtuChanged = false;
    value.routesAdded.clear();
    value.committed = false;
    return value;
}

[[nodiscard]] WindowsWireGuardNetworkJournalRecord lanGatewayRecord(
    const bool endpointTcp)
{
    auto value = lanRecord(endpointTcp);
    value.plan.interfaceAddresses = {prefix(ipv4(10U, 66U, 0U, 2U), 30U)};
    value.addressesAdded = value.plan.interfaceAddresses;
    value.plan.lanGateway = ipv4(10U, 66U, 0U, 1U);
    return value;
}

[[nodiscard]] WindowsWireGuardNetworkJournalRecord blockOnlyBootstrapRecord(
    const bool endpointTcp)
{
    auto value = bootstrapRecord(endpointTcp);
    value.plan.underlayRoute.reset();
    value.plan.viaPrimary = true;
    return value;
}

[[nodiscard]] WindowsLanUnderlayRoute physicalHostRoute()
{
    return {
        .interfaceLuid = 43U,
        .destination = ipv4(198U, 51U, 100U, 9U),
        .source = ipv4(192U, 168U, 1U, 23U),
        .nextHop = ipv4(192U, 168U, 1U, 1U),
        .metric = 0x5242U,
    };
}

[[nodiscard]] WindowsWireGuardNetworkJournalRecord standbyRecord()
{
    auto value = record();
    value.plan.endpointOnly = true;
    value.plan.role = WindowsWireGuardNetworkPlanRole::Standby;
    value.plan.physicalHostRoute = physicalHostRoute();
    value.guardInstalled = true;
    value.addressesAdded.clear();
    value.ipv4MtuChanged = false;
    value.ipv6MtuChanged = false;
    value.routesAdded.clear();
    value.dnsChanged = false;
    value.committed = false;
    value.physicalHostRouteAdded = true;
    return value;
}

[[nodiscard]] WindowsWireGuardNetworkJournalRecord suspendedActiveRecord()
{
    auto value = standbyRecord();
    value.plan.role = WindowsWireGuardNetworkPlanRole::SuspendedActive;
    value.plan.physicalHostRoute.reset();
    value.physicalHostRouteAdded = false;
    return value;
}

[[nodiscard]] WindowsWireGuardNetworkJournalRecord promotedActiveRecord()
{
    auto value = record();
    value.plan.physicalHostRoute = physicalHostRoute();
    value.physicalHostRouteAdded = true;
    return value;
}

[[nodiscard]] std::vector<std::uint8_t> readAll(
    const std::filesystem::path& path)
{
    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        throw std::runtime_error(
            "unable to read network journal");
    }
    return std::vector<std::uint8_t>(
        std::istreambuf_iterator<char>(stream),
        std::istreambuf_iterator<char>());
}

void writeAll(
    const std::filesystem::path& path,
    const std::vector<std::uint8_t>& bytes)
{
    std::ofstream stream(
        path,
        std::ios::binary | std::ios::trunc);
    if (!stream) {
        throw std::runtime_error(
            "unable to write network journal");
    }
    stream.write(
        reinterpret_cast<const char*>(bytes.data()),
        static_cast<std::streamsize>(bytes.size()));
    if (!stream) {
        throw std::runtime_error(
            "unable to corrupt network journal");
    }
}

void updateChecksum(std::vector<std::uint8_t>& bytes)
{
    constexpr std::size_t ChecksumBytes = 32U;
    expect(bytes.size() >= ChecksumBytes, "fixture has no checksum slot");
    const auto contentBytes = bytes.size() - ChecksumBytes;
    const auto checksum = devour::profile::sha256(std::string_view(
        reinterpret_cast<const char*>(bytes.data()), contentBytes));
    expect(checksum.has_value(), "unable to calculate fixture checksum");
    std::copy(checksum->begin(), checksum->end(),
        bytes.begin() + static_cast<std::ptrdiff_t>(contentBytes));
}

[[nodiscard]] std::vector<std::uint8_t> recordBytesFromHex(
    const std::string_view contentHex)
{
    const auto digit = [](const char value) {
        return static_cast<std::uint8_t>(
            value <= '9' ? value - '0' : value - 'a' + 10);
    };
    std::vector<std::uint8_t> bytes;
    expect(contentHex.size() % 2U == 0U, "fixture contains incomplete hex byte");
    for (std::size_t offset = 0U; offset < contentHex.size(); offset += 2U) {
        bytes.push_back(static_cast<std::uint8_t>(
            digit(contentHex[offset]) << 4U | digit(contentHex[offset + 1U])));
    }
    bytes.insert(bytes.end(), 32U, 0U);
    updateChecksum(bytes);
    return bytes;
}

// Frozen RBWN0001 content, independent of the current writer. It describes
// record(7, 9), including both MTUs, DNS snapshots and cleanup obligations.
[[nodiscard]] std::vector<std::uint8_t> legacyRecordBytes()
{
    return recordBytesFromHex(
        "5242574e3030303100000000000000071f0000000500ca6c04c6336409000000"
        "00000000000000000001000005dc01000005dc0101020102010100040a420002"
        "0000000000000000000000002004010101010000000000000000000000000400"
        "0000000000000000000000000000000006000000000000000000000000000000"
        "0000040a42000200000000000000000000000020040000000000000000000000"
        "0000000000000600000000000000000000000000000000000409090909000000"
        "0000000000000000000495707070000000000000000000000000");
}

// Frozen RBWN0002 LAN and bootstrap payloads. Neither is derived by relabeling
// the current writer, so adding gateway bytes cannot silently change fixtures.
[[nodiscard]] std::vector<std::uint8_t> versionTwoLanBytes()
{
    return recordBytesFromHex(
        "5242574e303030320000000000000008170300000500ca6c04c6336409000000"
        "00000000000000000001000005dc01000005dc0100030103010100040a420002"
        "0000000000000000000000002004c0a828000000000000000000000000001804"
        "ac14000000000000000000000000000010040a46000000000000000000000000"
        "000010040a4200020000000000000000000000002004c0a82800000000000000"
        "0000000000001804ac14000000000000000000000000000010040a4600000000"
        "0000000000000000000010040909090900000000000000000000000004957070"
        "70000000000000000000000000");
}

[[nodiscard]] std::vector<std::uint8_t> versionTwoBootstrapBytes()
{
    return recordBytesFromHex(
        "5242574e30303032fffffffffffffffb000f00000000ca6c04c6336409000000"
        "00000000000000000000000000000000000000000003000000000004c0a82800"
        "0000000000000000000000001804ac1400000000000000000000000000001004"
        "0a46000000000000000000000000000010000000000000002b04c63364090000"
        "0000000000000000000004c0a8011700000000000000000000000004c0a80101"
        "00000000000000000000000000000011");
}

// Frozen RBWN0003 gateway payload, independent of the current writer. It
// describes lanGatewayRecord(true), whose first reserved byte becomes the role
// byte in RBWN0004 and therefore must remain zero for old records.
[[nodiscard]] std::vector<std::uint8_t> versionThreeLanGatewayBytes()
{
    return recordBytesFromHex(
        "5242574e303030330000000000000008171300000500ca6c04c6336409000000"
        "00000000000000000001000005dc01000005dc0100030103010100040a420002"
        "0000000000000000000000001e04c0a828000000000000000000000000001804"
        "ac14000000000000000000000000000010040a46000000000000000000000000"
        "000010040a4200020000000000000000000000001e04c0a82800000000000000"
        "0000000000001804ac14000000000000000000000000000010040a4600000000"
        "0000000000000000000010040909090900000000000000000000000004957070"
        "70000000000000000000000000040a420001000000000000000000000000");
}

[[nodiscard]] bool daclIsProtected(
    const std::filesystem::path& path)
{
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    std::wstring mutablePath = path.wstring();
    const DWORD result = GetNamedSecurityInfoW(
        mutablePath.data(),
        SE_FILE_OBJECT,
        DACL_SECURITY_INFORMATION,
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        &descriptor);
    if (result != ERROR_SUCCESS || descriptor == nullptr) {
        if (descriptor != nullptr) {
            LocalFree(descriptor);
        }
        return false;
    }
    SECURITY_DESCRIPTOR_CONTROL control = 0U;
    DWORD revision = 0U;
    const bool protectedDacl =
        GetSecurityDescriptorControl(
            descriptor,
            &control,
            &revision) &&
        (control & SE_DACL_PROTECTED) != 0U;
    LocalFree(descriptor);
    return protectedDacl;
}

void recordRoundTripsAcrossInstances()
{
    TemporaryDirectory temporary;
    const auto expected = record();
    WindowsWireGuardNetworkJournal first(temporary.path());
    expect(
        first.load().loaded() && first.load().records.empty(),
        "empty network journal was not reported empty");
    expect(
        first.save(expected) ==
            WindowsWireGuardNetworkJournalError::None,
        "network journal save failed");

    WindowsWireGuardNetworkJournal second(temporary.path());
    const auto loaded = second.load();
    expect(
        loaded.loaded() && loaded.records.size() == 1U &&
            loaded.records.front() == expected,
        "network journal roundtrip changed state");
    expect(
        daclIsProtected(temporary.path()) &&
            daclIsProtected(first.journalPath(7U)),
        "network journal root/file DACL is not protected");
}

void managedAwgCreatedReceiptsRoundTripAndMalformedResultsFailClosed()
{
    using Receipt = devour::agent::WindowsOwnedRouteReceipt;
    TemporaryDirectory temporary;
    auto expected = record();
    expected.committed = false;
    expected.routeCreationReceipts = std::vector<Receipt>{Receipt::Created, Receipt::Pending};
    expected.routeInterfaceGuid = devour::agent::WindowsRouteInterfaceGuid{0x11U};
    WindowsWireGuardNetworkJournal journal(temporary.path());
    expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::None, "v6 receipt save failed");
    const auto encoded = readAll(journal.journalPath(7U));
    expect(encoded[7U] == '6' && journal.load().records == std::vector{expected}, "v6 route results did not roundtrip");
    auto next = expected;
    next.routeCreationReceipts->back() = Receipt::Unowned;
    expect(journal.save(next) == WindowsWireGuardNetworkJournalError::None && journal.load().records == std::vector{next},
        "AlreadyExists Unowned receipt did not checkpoint");
    auto downgrade = next;
    downgrade.routeCreationReceipts.reset();
    downgrade.routeInterfaceGuid.reset();
    downgrade.physicalRouteInterfaceGuid.reset();
    expect(journal.save(downgrade) == WindowsWireGuardNetworkJournalError::Conflict && journal.load().records == std::vector{next},
        "version six evidence was downgraded to legacy implicit ownership");
    auto rebound = next;
    (*rebound.routeInterfaceGuid)[0] ^= 1U;
    expect(journal.save(rebound) == WindowsWireGuardNetworkJournalError::Conflict,
        "route Created evidence rebound to a replacement interface GUID");
    auto invalid = next;
    invalid.routeCreationReceipts->pop_back();
    expect(journal.save(invalid) == WindowsWireGuardNetworkJournalError::InvalidRecord, "mismatched route intent/result counts accepted");
    invalid = next;
    invalid.routeCreationReceipts->back() = Receipt::Pending;
    invalid.committed = true;
    expect(journal.save(invalid) == WindowsWireGuardNetworkJournalError::InvalidRecord, "Pending create was committed as ready");
    auto corrupted = encoded;
    // Counts follow the stable 51-byte header; the eighth count now binds
    // the result vector to the route intent count in version six only.
    corrupted[58U] = 0U;
    updateChecksum(corrupted);
    writeAll(journal.journalPath(7U), corrupted);
    expect(!journal.load().loaded(), "v6 decoder accepted missing route creation results");
}

void managedAwgPhysicalReceiptRoundTrips()
{
    TemporaryDirectory temporary;
    auto expected = promotedActiveRecord();
    expected.routeCreationReceipts.emplace(expected.routesAdded.size(), devour::agent::WindowsOwnedRouteReceipt::Created);
    expected.physicalRouteCreationReceipt = devour::agent::WindowsOwnedRouteReceipt::Created;
    expected.routeInterfaceGuid = devour::agent::WindowsRouteInterfaceGuid{0x11U};
    expected.physicalRouteInterfaceGuid = devour::agent::WindowsRouteInterfaceGuid{0x22U};
    WindowsWireGuardNetworkJournal journal(temporary.path());
    expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::None &&
        journal.load().records == std::vector{expected}, "v6 physical host route receipt did not roundtrip");
    auto pending = expected;
    pending.committed = false;
    pending.physicalRouteCreationReceipt = devour::agent::WindowsOwnedRouteReceipt::Pending;
    expect(journal.save(pending) == WindowsWireGuardNetworkJournalError::None && journal.load().records == std::vector{pending},
        "physical Pending receipt lost crash evidence");
    pending.physicalRouteCreationReceipt = devour::agent::WindowsOwnedRouteReceipt::LegacyUnowned;
    expect(journal.save(pending) == WindowsWireGuardNetworkJournalError::None && journal.load().records == std::vector{pending},
        "preserved unowned legacy physical tuple lost its explicit receipt state");
    auto rebound = pending;
    (*rebound.physicalRouteInterfaceGuid)[0] ^= 1U;
    expect(journal.save(rebound) == WindowsWireGuardNetworkJournalError::Conflict,
        "physical host route evidence rebound to a replacement underlay GUID");
}

void routingRulesTunnelHostReceiptsRoundTripAtBound()
{
    using namespace devour::agent;
    TemporaryDirectory temporary;
    auto base = record();
    for (std::size_t index = base.plan.routes.size(); index < MaximumWireGuardAllowedNetworks; ++index)
        base.plan.routes.push_back(prefix(ipv4(192U, 0U, 2U, static_cast<std::uint8_t>(index)), 32U));
    base.routesAdded = base.plan.routes;
    base.routeCreationReceipts.emplace(base.routesAdded.size(), WindowsOwnedRouteReceipt::Created);
    base.routeInterfaceGuid = WindowsRouteInterfaceGuid{0x11U};
    WindowsWireGuardNetworkJournal journal(temporary.path());
    expect(journal.save(base) == WindowsWireGuardNetworkJournalError::None, "ordinary base record save failed");

    auto expected = base;
    expected.plan.routingBaseRouteCount = static_cast<std::uint8_t>(base.plan.routes.size());
    const auto appendHost = [&](const std::size_t index) {
        expected.plan.routes.push_back(prefix(ipv4(8U, 9U, static_cast<std::uint8_t>(index / 256U),
            static_cast<std::uint8_t>(index % 256U)), 32U));
    };
    constexpr auto legacyHostCount = 128U;
    for (std::size_t index = 0U; index < legacyHostCount; ++index) appendHost(index);
    expected.routesAdded = expected.plan.routes;
    expected.routeCreationReceipts->resize(expected.routesAdded.size(), WindowsOwnedRouteReceipt::Created);
    expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::None &&
        readAll(journal.journalPath(expected.interfaceLuid))[7U] == '8' &&
        journal.load().records == std::vector{expected}, "small routing ledger lost version 8 compatibility");

    for (std::size_t index = legacyHostCount; index < MaximumWindowsRoutingRuleStagedHosts; ++index) appendHost(index);
    expected.routesAdded = expected.plan.routes;
    expected.routeCreationReceipts->resize(expected.routesAdded.size(), WindowsOwnedRouteReceipt::Created);
    auto ordinary = expected;
    ordinary.plan.routingBaseRouteCount = 0U;
    expect(journal.save(ordinary) == WindowsWireGuardNetworkJournalError::InvalidRecord,
        "ordinary record accepted the learned host allowance");
    expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::None &&
        readAll(journal.journalPath(expected.interfaceLuid))[7U] == '9' &&
        journal.load().records == std::vector{expected}, "wide routing ledger lost staged host routes or ownership receipts");
    auto changedBase = expected;
    changedBase.plan.routes[2U] = prefix(ipv4(192U, 0U, 2U, 254U), 32U);
    changedBase.routesAdded = changedBase.plan.routes;
    expect(journal.save(changedBase) == WindowsWireGuardNetworkJournalError::Conflict,
        "learned host allowance authorized rewriting the base routes");
    appendHost(MaximumWindowsRoutingRuleStagedHosts);
    expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::InvalidRecord,
        "native tunnel route ledger accepted one row above its bound");
    expect(journal.save(base) == WindowsWireGuardNetworkJournalError::None &&
        journal.load().records == std::vector{base}, "native tunnel route ledger could not retire learned routes");
}

void userspaceLeaseAndReferenceRoundTripAsVersionFiveAndCannotRebind()
{
    constexpr auto key = (std::numeric_limits<std::uint64_t>::max)() - 1U;
    auto payload = record();
    payload.plan.endpointTcp = true;
    payload.plan.userspaceEndpointLease = key;
    payload.plan.routes.clear();
    for (std::uint8_t index = 1U; index <= 96U; ++index) {
        payload.plan.routes.push_back(prefix(ipv4(100U, 64U, index, 0U), 24U));
    }
    payload.routesAdded = payload.plan.routes;
    WindowsWireGuardNetworkJournalRecord lease{
        .interfaceLuid = key,
        .plan = {.endpoint = payload.plan.endpoint, .endpointTcp = true, .endpointOnly = true,
            .role = WindowsWireGuardNetworkPlanRole::UserspaceEndpoint,
            .physicalHostRoute = WindowsLanUnderlayRoute{.interfaceLuid = 43U,
                .destination = payload.plan.endpoint.address, .source = ipv4(192U, 168U, 1U, 23U),
                .nextHop = ipv4(192U, 168U, 1U, 1U), .metric = 17U}},
        .guardInstalled = true, .physicalHostRouteAdded = true};
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    expect(journal.save(lease) == WindowsWireGuardNetworkJournalError::None &&
            journal.save(payload) == WindowsWireGuardNetworkJournalError::None,
        "version-five userspace fixture save failed");
    const auto leaseBytes = readAll(journal.journalPath(key));
    const auto payloadBytes = readAll(journal.journalPath(payload.interfaceLuid));
    expect(leaseBytes[7U] == '5' && payloadBytes[7U] == '5' &&
            (payloadBytes[17U] & 128U) != 0U && payloadBytes.size() < 16384U,
        "userspace lease/reference was not versioned or 96 routes exceeded the WAL bound");
    const auto loaded = WindowsWireGuardNetworkJournal(temporary.path()).load();
    expect(loaded.loaded() && loaded.records == std::vector{payload, lease},
        "userspace lease/reference roundtrip lost immutable transport or payload routes");
    auto rebound = payload;
    rebound.plan.userspaceEndpointLease = key - 5U;
    expect(journal.save(rebound) == WindowsWireGuardNetworkJournalError::Conflict &&
            journal.clear(rebound) == WindowsWireGuardNetworkJournalError::Conflict &&
            readAll(journal.journalPath(payload.interfaceLuid)) == payloadBytes,
        "another lease reference replaced or cleared the original payload generation");
    auto invalid = payload;
    invalid.plan.userspaceEndpointLease = key - 1U; // Existing OpenVPN bootstrap is not a userspace slot.
    expect(journal.save(invalid) == WindowsWireGuardNetworkJournalError::InvalidRecord,
        "unknown/cross-protocol userspace lease key was accepted");
    invalid = payload;
    invalid.interfaceLuid = key;
    expect(journal.save(invalid) == WindowsWireGuardNetworkJournalError::InvalidRecord,
        "synthetic lease key was accepted as a native payload LUID");
    auto downgraded = payloadBytes;
    downgraded[7U] = '4';
    updateChecksum(downgraded);
    writeAll(journal.journalPath(payload.interfaceLuid), downgraded);
    expect(!journal.load().loaded(), "version-four decoder accepted a userspace reference extension");
}

void standbySuspendedAndPromotedRecordsRoundTrip()
{
    for (const auto& expected :
         {standbyRecord(), suspendedActiveRecord(), promotedActiveRecord()}) {
        TemporaryDirectory temporary;
        WindowsWireGuardNetworkJournal journal(temporary.path());
        expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::None,
            "standby/suspended/promoted fixture save failed");
        const auto bytes = readAll(journal.journalPath(expected.interfaceLuid));
        expect(bytes.size() > 59U && bytes[7U] == '4' &&
                bytes[18U] == static_cast<std::uint8_t>(expected.plan.role),
            "standby/suspended/promoted role was not encoded in RBWN0004");
        if (expected.plan.physicalHostRoute.has_value()) {
            expect((bytes[16U] & 64U) != 0U && (bytes[17U] & 64U) != 0U,
                "physical host route intent or cleanup flag was not encoded");
        }
        const auto loaded = WindowsWireGuardNetworkJournal(temporary.path()).load();
        expect(loaded.loaded() && loaded.records.size() == 1U &&
                loaded.records.front() == expected,
            "standby/suspended/promoted roundtrip changed durable state");
    }
}

void sameLuidRoleTransitionsAreSameGeneration()
{
    {
        TemporaryDirectory temporary;
        WindowsWireGuardNetworkJournal journal(temporary.path());
        const auto standby = standbyRecord();
        const auto promoted = promotedActiveRecord();
        expect(journal.save(standby) == WindowsWireGuardNetworkJournalError::None &&
                journal.save(promoted) == WindowsWireGuardNetworkJournalError::None,
            "standby promotion checkpoint conflicted with the same live leg");
        const auto loaded = WindowsWireGuardNetworkJournal(temporary.path()).load();
        expect(loaded.loaded() && loaded.records.size() == 1U &&
                loaded.records.front() == promoted,
            "standby promotion did not replace the durable role state");
    }
    {
        TemporaryDirectory temporary;
        WindowsWireGuardNetworkJournal journal(temporary.path());
        const auto active = record();
        const auto suspended = suspendedActiveRecord();
        expect(journal.save(active) == WindowsWireGuardNetworkJournalError::None &&
                journal.save(suspended) == WindowsWireGuardNetworkJournalError::None &&
                journal.save(active) == WindowsWireGuardNetworkJournalError::None,
            "active suspend/resume checkpoint conflicted with the same live leg");
        const auto loaded = WindowsWireGuardNetworkJournal(temporary.path()).load();
        expect(loaded.loaded() && loaded.records.size() == 1U &&
                loaded.records.front() == active,
            "active suspend/resume did not keep the latest durable role state");
    }
    {
        TemporaryDirectory temporary;
        WindowsWireGuardNetworkJournal journal(temporary.path());
        auto changedEndpoint = promotedActiveRecord();
        changedEndpoint.plan.endpoint.address = ipv4(198U, 51U, 100U, 44U);
        changedEndpoint.plan.physicalHostRoute->destination =
            changedEndpoint.plan.endpoint.address;
        expect(journal.save(standbyRecord()) == WindowsWireGuardNetworkJournalError::None &&
                journal.save(changedEndpoint) == WindowsWireGuardNetworkJournalError::Conflict,
            "role transition accepted a changed endpoint context");
    }
}

void promotedSuspendResumePreservesPhysicalRouteGeneration()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    const auto promoted = promotedActiveRecord();
    auto suspended = standbyRecord();
    suspended.plan.role = WindowsWireGuardNetworkPlanRole::SuspendedActive;
    suspended.physicalHostRouteAdded = false;
    expect(journal.save(promoted) == WindowsWireGuardNetworkJournalError::None &&
            journal.save(suspended) == WindowsWireGuardNetworkJournalError::None,
        "promoted suspend conflicted despite unchanged physical-route identity");
    const auto fresh = WindowsWireGuardNetworkJournal(temporary.path()).load();
    expect(fresh.loaded() && fresh.records.size() == 1U &&
            fresh.records.front() == suspended &&
            fresh.records.front().plan.physicalHostRoute == promoted.plan.physicalHostRoute,
        "suspended checkpoint did not preserve absent native host-route metadata");
    auto discarded = suspended;
    discarded.plan.physicalHostRoute.reset();
    expect(journal.save(discarded) == WindowsWireGuardNetworkJournalError::Conflict,
        "suspend was permitted to discard immutable host-route ownership context");
    auto changed = suspended;
    ++changed.plan.physicalHostRoute->metric;
    expect(journal.save(changed) == WindowsWireGuardNetworkJournalError::Conflict,
        "suspend was permitted to alter the exact physical endpoint route");
    expect(journal.save(promoted) == WindowsWireGuardNetworkJournalError::None,
        "promoted resume conflicted with its preserved generation");
    const auto resumed = WindowsWireGuardNetworkJournal(temporary.path()).load();
    expect(resumed.loaded() && resumed.records.size() == 1U &&
            resumed.records.front() == promoted &&
            expectClearSucceeded(journal, promoted, "promoted final cleanup failed") &&
            journal.load().records.empty(),
        "promoted resume or final exact-generation cleanup failed");
}

void ipv6PhysicalHostRouteRoundTrips()
{
    auto expected = promotedActiveRecord();
    expected.plan.endpoint.address = ipv6({0x20U, 0x01U, 0x0dU, 0xb8U, 0U, 0U, 0U, 0U,
                                           0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x09U});
    expected.plan.physicalHostRoute = WindowsLanUnderlayRoute{
        .interfaceLuid = 43U,
        .destination = expected.plan.endpoint.address,
        .source = ipv6({0x20U, 0x01U, 0x0dU, 0xb8U, 0x12U, 0x34U, 0U, 0U,
                        0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x02U}),
        .nextHop = ipv6({0xfeU, 0x80U, 0U, 0U, 0U, 0U, 0U, 0U,
                         0x02U, 0U, 0U, 0xffU, 0xfeU, 0U, 0U, 0x01U}),
        .metric = 0x5242U,
    };

    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::None,
        "IPv6 physical host route save failed");
    const auto loaded = WindowsWireGuardNetworkJournal(temporary.path()).load();
    expect(loaded.loaded() && loaded.records.size() == 1U &&
            loaded.records.front() == expected,
        "IPv6 physical host route did not roundtrip through RBWN0004");
}

void standbyInvalidStatesFailClosed()
{
    const std::vector<std::pair<std::string,
        std::function<void(WindowsWireGuardNetworkJournalRecord&)>>> mutations{
        {"standby without physical route", [](auto& value) {
             value.plan.physicalHostRoute.reset();
             value.physicalHostRouteAdded = false;
         }},
        {"standby route added without guard", [](auto& value) {
             value.guardInstalled = false;
         }},
        {"standby addresses added", [](auto& value) {
             value.addressesAdded = value.plan.interfaceAddresses;
         }},
        {"standby IPv4 MTU changed", [](auto& value) {
             value.ipv4MtuChanged = true;
         }},
        {"standby IPv6 MTU changed", [](auto& value) {
             value.ipv6MtuChanged = true;
         }},
        {"standby payload routes added", [](auto& value) {
             value.routesAdded = value.plan.routes;
         }},
        {"standby DNS changed", [](auto& value) {
             value.dnsChanged = true;
         }},
        {"standby committed", [](auto& value) {
             value.committed = true;
         }},
    };
    for (const auto& [name, mutate] : mutations) {
        TemporaryDirectory temporary;
        WindowsWireGuardNetworkJournal journal(temporary.path());
        auto invalid = standbyRecord();
        mutate(invalid);
        expect(journal.save(invalid) ==
                WindowsWireGuardNetworkJournalError::InvalidRecord,
            name + " was accepted");
    }
}

void lanRecordsRoundTripWithoutDnsObligations()
{
    for (const bool endpointTcp : {false, true}) {
        TemporaryDirectory temporary;
        WindowsWireGuardNetworkJournal journal(temporary.path());
        const auto fullTunnel = record();
        const auto lan = lanRecord(endpointTcp);
        expect(journal.save(fullTunnel) == WindowsWireGuardNetworkJournalError::None &&
                journal.save(lan) == WindowsWireGuardNetworkJournalError::None,
            "full and LAN legs could not be journaled together");
        const auto bytes = readAll(journal.journalPath(lan.interfaceLuid));
        expect(bytes.size() > 8U &&
                std::string(bytes.begin(), bytes.begin() + 8) == "RBWN0003",
            "legacy-compatible LAN journal was not written with the stable record version");
        const auto loaded = WindowsWireGuardNetworkJournal(temporary.path()).load();
        expect(loaded.loaded() && loaded.records.size() == 2U &&
                loaded.records[0] == fullTunnel && loaded.records[1] == lan,
            "LAN roundtrip lost policy, transport or cleanup state");
        expectClearSucceeded(journal, lan,
            "LAN leg could not be cleared (endpoint_tcp=" + std::to_string(endpointTcp) + ')');
        const auto remaining = journal.load();
        if (!remaining.loaded() || remaining.records.size() != 1U ||
            remaining.records.front() != fullTunnel) {
            throw std::runtime_error("clearing LAN evidence altered the full-tunnel leg:" +
                journalStateDetails(temporary.path(), remaining));
        }
    }
}

void bootstrapCheckpointsRoundTrip()
{
    for (const bool endpointTcp : {false, true}) {
        TemporaryDirectory temporary;
        WindowsWireGuardNetworkJournal journal(temporary.path());
        auto expected = bootstrapRecord(endpointTcp);
        // Initial intent, guard intent, route intent, then reverse-order
        // cleanup must each preserve the exact physical-underlay identity.
        for (const auto& [guard, underlay] :
             {std::pair{false, false}, std::pair{true, false},
              std::pair{true, true}, std::pair{true, false},
              std::pair{false, false}}) {
            expected.guardInstalled = guard;
            expected.underlayRouteAdded = underlay;
            expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::None,
                "bootstrap checkpoint could not be journaled");
            const auto loaded = WindowsWireGuardNetworkJournal(temporary.path()).load();
            expect(loaded.loaded() && loaded.records.size() == 1U &&
                    loaded.records.front() == expected,
                "bootstrap roundtrip changed a route or cleanup obligation");
        }
        expect(expectClearSucceeded(journal, expected, "bootstrap evidence could not be cleared after cleanup") &&
                journal.load().records.empty(),
            "bootstrap evidence could not be cleared after cleanup");
    }
}

void legacyRecordRemainsReadableAndUpgradesOnCheckpoint()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    const auto expected = record();
    const auto legacy = legacyRecordBytes();
    writeAll(journal.journalPath(expected.interfaceLuid), legacy);
    const auto loaded = journal.load();
    expect(loaded.loaded() && loaded.records.size() == 1U &&
            loaded.records.front() == expected,
        "RBWN0001 full-tunnel record changed during recovery");
    expect(readAll(journal.journalPath(expected.interfaceLuid)) == legacy,
        "reading a legacy record silently rewrote its evidence");
    expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::None,
        "legacy generation could not be checkpointed with the current writer");
    const auto upgraded = readAll(journal.journalPath(expected.interfaceLuid));
    expect(std::string(upgraded.begin(), upgraded.begin() + 8) == "RBWN0003",
        "legacy checkpoint did not upgrade to the stable record version");
    const auto reopened = journal.load();
    expect(reopened.loaded() && reopened.records.size() == 1U &&
            reopened.records.front() == expected,
        "legacy checkpoint lost cleanup obligations");
}

void versionTwoLanAndBootstrapRecordsRemainReadable()
{
    const std::vector<std::pair<WindowsWireGuardNetworkJournalRecord,
        std::vector<std::uint8_t>>> fixtures{
        {lanRecord(true), versionTwoLanBytes()},
        {bootstrapRecord(true), versionTwoBootstrapBytes()},
    };
    for (const auto& [expected, bytes] : fixtures) {
        TemporaryDirectory temporary;
        WindowsWireGuardNetworkJournal journal(temporary.path());
        const auto path = journal.journalPath(expected.interfaceLuid);
        writeAll(path, bytes);
        const auto loaded = journal.load();
        expect(loaded.loaded() && loaded.records.size() == 1U &&
                loaded.records.front() == expected,
            "RBWN0002 LAN/bootstrap state changed during recovery");
        expect(readAll(path) == bytes,
            "reading RBWN0002 silently rewrote durable evidence");
        expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::None,
            "RBWN0002 generation could not be checkpointed");
        const auto upgraded = readAll(path);
        expect(upgraded.size() >= 8U &&
                std::string(upgraded.begin(), upgraded.begin() + 8) == "RBWN0003",
            "RBWN0002 checkpoint did not upgrade to the stable record version");
        const auto reopened = journal.load();
        expect(reopened.loaded() && reopened.records.size() == 1U &&
                reopened.records.front() == expected,
            "RBWN0002 checkpoint lost a route or transport field");
    }
}

void versionThreeLanGatewayRecordRemainsReadable()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    const auto expected = lanGatewayRecord(true);
    const auto bytes = versionThreeLanGatewayBytes();
    const auto path = journal.journalPath(expected.interfaceLuid);
    writeAll(path, bytes);
    const auto loaded = journal.load();
    expect(loaded.loaded() && loaded.records.size() == 1U &&
            loaded.records.front() == expected,
        "RBWN0003 LAN gateway state changed during recovery");
    expect(readAll(path) == bytes,
        "reading RBWN0003 silently rewrote durable evidence");
    expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::None,
        "RBWN0003 generation could not be checkpointed");
    const auto upgraded = readAll(path);
    expect(upgraded == bytes,
        "RBWN0003 checkpoint rewrote legacy-compatible durable evidence");
    const auto reopened = journal.load();
    expect(reopened.loaded() && reopened.records.size() == 1U &&
            reopened.records.front() == expected,
        "RBWN0003 checkpoint lost gateway state");
}

void lanGatewayRoundTripsAndRemainsGenerationBound()
{
    for (const bool endpointTcp : {false, true}) {
        TemporaryDirectory temporary;
        WindowsWireGuardNetworkJournal journal(temporary.path());
        const auto expected = lanGatewayRecord(endpointTcp);
        expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::None,
            "net30 LAN gateway fixture save failed");
        const auto path = journal.journalPath(expected.interfaceLuid);
        const auto before = readAll(path);
        expect(before.size() > 49U && before[7U] == '3' && (before[17U] & 16U) != 0U,
            "LAN gateway was not encoded in the stable record version");
        const auto loaded = WindowsWireGuardNetworkJournal(temporary.path()).load();
        expect(loaded.loaded() && loaded.records.size() == 1U &&
                loaded.records.front() == expected && !loaded.records.front().plan.underlayRoute,
            "LAN gateway was lost or confused with the endpoint underlay route");
        auto changed = expected;
        changed.plan.lanGateway.reset();
        expect(journal.save(changed) == WindowsWireGuardNetworkJournalError::Conflict &&
                readAll(path) == before,
            "a different gateway policy replaced durable route-cleanup evidence");
        expectClearSucceeded(journal, expected, "gateway-bound record could not be cleared");
    }
}

void malformedGatewayRecordsFailClosed()
{
    TemporaryDirectory source;
    WindowsWireGuardNetworkJournal writer(source.path());
    const auto expected = lanGatewayRecord(true);
    expect(writer.save(expected) == WindowsWireGuardNetworkJournalError::None,
        "gateway corruption fixture save failed");
    const auto valid = readAll(writer.journalPath(expected.interfaceLuid));
    const std::vector<std::pair<std::string,
        std::function<void(std::vector<std::uint8_t>&)>>> mutations{
        {"gateway in version one", [](auto& bytes) { bytes[7U] = '1'; }},
        {"gateway in version two", [](auto& bytes) { bytes[7U] = '2'; }},
        {"untagged gateway", [](auto& bytes) { bytes[17U] &= 0xefU; }},
        {"missing gateway payload", [](auto& bytes) { bytes.erase(bytes.end() - 49, bytes.end() - 32); }},
        {"truncated gateway payload", [](auto& bytes) { bytes.erase(bytes.end() - 33); }},
        {"unknown gateway family", [](auto& bytes) { bytes[bytes.size() - 49U] = 0xffU; }},
        {"noncanonical gateway bytes", [](auto& bytes) { bytes[bytes.size() - 44U] = 1U; }},
        {"zero gateway", [](auto& bytes) { std::fill(bytes.end() - 48, bytes.end() - 44, std::uint8_t{0U}); }},
        {"gateway trailing content", [](auto& bytes) { bytes.insert(bytes.end() - 32, 0U); }},
        {"unknown gateway-era flag", [](auto& bytes) { bytes[17U] |= 0x80U; }},
    };
    for (const auto& [name, mutate] : mutations) {
        TemporaryDirectory temporary;
        WindowsWireGuardNetworkJournal journal(temporary.path());
        auto corrupted = valid;
        mutate(corrupted);
        updateChecksum(corrupted);
        const auto path = journal.journalPath(expected.interfaceLuid);
        writeAll(path, corrupted);
        expect(journal.load().error == WindowsWireGuardNetworkJournalError::InvalidRecord &&
                journal.save(expected) == WindowsWireGuardNetworkJournalError::InvalidRecord &&
                journal.clear(expected) == WindowsWireGuardNetworkJournalError::InvalidRecord,
            name + " was accepted, replaced or cleared");
        expect(readAll(path) == corrupted, name + " evidence was changed after rejection");
    }
}

void gatewayIsForbiddenForFullTunnelAndBootstrapRecords()
{
    for (const auto& expected : {record(), bootstrapRecord(true)}) {
        TemporaryDirectory temporary;
        WindowsWireGuardNetworkJournal journal(temporary.path());
        expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::None,
            "gateway role fixture save failed");
        const auto path = journal.journalPath(expected.interfaceLuid);
        const auto before = readAll(path);
        auto invalid = expected;
        invalid.plan.lanGateway = ipv4(10U, 66U, 0U, 1U);
        expect(journal.save(invalid) == WindowsWireGuardNetworkJournalError::InvalidRecord &&
                readAll(path) == before,
            "gateway was accepted outside the regular LAN role");
        auto corrupted = before;
        corrupted[17U] |= 16U;
        const std::vector<std::uint8_t> gatewayBytes{
            4U, 10U, 66U, 0U, 1U, 0U, 0U, 0U, 0U,
            0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U};
        corrupted.insert(corrupted.end() - 32, gatewayBytes.begin(), gatewayBytes.end());
        updateChecksum(corrupted);
        writeAll(path, corrupted);
        expect(journal.load().error == WindowsWireGuardNetworkJournalError::InvalidRecord &&
                journal.clear(expected) == WindowsWireGuardNetworkJournalError::InvalidRecord &&
                readAll(path) == corrupted,
            "gateway-tagged full-tunnel/bootstrap bytes passed semantic validation");
    }
}

void versionTwoRejectsGatewayTagWithoutPayload()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    auto bytes = versionTwoLanBytes();
    bytes[17U] |= 16U;
    updateChecksum(bytes);
    writeAll(journal.journalPath(8U), bytes);
    expect(journal.load().error == WindowsWireGuardNetworkJournalError::InvalidRecord &&
            journal.save(lanRecord(true)) == WindowsWireGuardNetworkJournalError::InvalidRecord &&
            journal.clear(record(8U)) == WindowsWireGuardNetworkJournalError::InvalidRecord &&
            readAll(journal.journalPath(8U)) == bytes,
        "RBWN0002 silently accepted or discarded a gateway tag");
}

void gatewayCheckpointStorageFailurePreservesPriorObligations()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    const auto expected = lanGatewayRecord(true);
    expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::None,
        "gateway storage fixture save failed");
    const auto path = journal.journalPath(expected.interfaceLuid);
    const auto before = readAll(path);
    auto next = expected;
    next.committed = false;
    next.routesAdded.pop_back();
    const HANDLE locked = CreateFileW(path.c_str(), GENERIC_READ, 0U,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(locked != INVALID_HANDLE_VALUE, "unable to lock gateway fixture");
    const auto loaded = journal.load();
    const auto saved = journal.save(next);
    const auto cleared = journal.clear(expected);
    CloseHandle(locked);
    expect(loaded.error == WindowsWireGuardNetworkJournalError::StorageFailure &&
            saved == WindowsWireGuardNetworkJournalError::StorageFailure &&
            cleared == WindowsWireGuardNetworkJournalError::StorageFailure && readAll(path) == before,
        "failed gateway checkpoint discarded its previous route-cleanup obligations");
    const auto reopened = journal.load();
    expect(reopened.loaded() && reopened.records.size() == 1U &&
            reopened.records.front() == expected,
        "gateway obligations were not recoverable after storage failure");
}

void priorVersionsRejectViaPrimaryFlag()
{
    const std::vector<std::pair<WindowsWireGuardNetworkJournalRecord,
        std::vector<std::uint8_t>>> fixtures{
        {record(), legacyRecordBytes()},
        {lanRecord(true), versionTwoLanBytes()},
        {bootstrapRecord(true), versionTwoBootstrapBytes()},
    };
    for (const auto& [expected, bytes] : fixtures) {
        TemporaryDirectory temporary;
        WindowsWireGuardNetworkJournal journal(temporary.path());
        auto corrupted = bytes;
        corrupted[17U] |= 32U;
        updateChecksum(corrupted);
        const auto path = journal.journalPath(expected.interfaceLuid);
        writeAll(path, corrupted);
        expect(journal.load().error == WindowsWireGuardNetworkJournalError::InvalidRecord &&
                journal.save(expected) == WindowsWireGuardNetworkJournalError::InvalidRecord &&
                journal.clear(expected) == WindowsWireGuardNetworkJournalError::InvalidRecord &&
                readAll(path) == corrupted,
            "an old record version accepted, replaced or cleared a via-primary flag");
    }
}

void viaPrimaryLanRoundTripsAndRemainsGenerationBound()
{
    for (const bool endpointTcp : {false, true}) {
        TemporaryDirectory temporary;
        WindowsWireGuardNetworkJournal journal(temporary.path());
        auto expected = lanGatewayRecord(endpointTcp);
        expected.plan.viaPrimary = true;
        expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::None,
            "via-primary LAN fixture save failed");
        const auto path = journal.journalPath(expected.interfaceLuid);
        const auto before = readAll(path);
        const auto loaded = WindowsWireGuardNetworkJournal(temporary.path()).load();
        expect(before.size() > 49U && before[7U] == '3' && (before[17U] & 32U) != 0U &&
                loaded.loaded() && loaded.records.size() == 1U && loaded.records.front() == expected,
            "via-primary marker or net30 gateway changed during recovery");
        auto direct = expected;
        direct.plan.viaPrimary = false;
        expect(journal.save(direct) == WindowsWireGuardNetworkJournalError::Conflict &&
                readAll(path) == before,
            "via-primary LAN evidence was replaced by a direct-underlay policy");
    }
}

void blockOnlyBootstrapCheckpointsRoundTripWithoutUnderlay()
{
    for (const bool endpointTcp : {false, true}) {
        TemporaryDirectory temporary;
        WindowsWireGuardNetworkJournal journal(temporary.path());
        auto expected = blockOnlyBootstrapRecord(endpointTcp);
        for (const auto& [guard, committed] :
             {std::pair{false, false}, std::pair{true, false},
              std::pair{true, true}, std::pair{true, false}, std::pair{false, false}}) {
            expected.guardInstalled = guard;
            expected.committed = committed;
            expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::None,
                "block-only bootstrap checkpoint save failed");
            const auto loaded = WindowsWireGuardNetworkJournal(temporary.path()).load();
            expect(loaded.loaded() && loaded.records.size() == 1U &&
                    loaded.records.front() == expected &&
                    !loaded.records.front().underlayRouteAdded &&
                    !loaded.records.front().plan.underlayRoute,
                "block-only checkpoint fabricated an underlay obligation or lost guard state");
        }
        expectClearSucceeded(journal, expected, "block-only bootstrap could not be cleared after cleanup");
    }
}

void viaPrimaryFullTunnelAndInvalidBootstrapStatesFailClosed()
{
    TemporaryDirectory fullTemporary;
    WindowsWireGuardNetworkJournal fullJournal(fullTemporary.path());
    const auto full = record();
    expect(fullJournal.save(full) == WindowsWireGuardNetworkJournalError::None,
        "full-tunnel marker fixture save failed");
    const auto fullPath = fullJournal.journalPath(full.interfaceLuid);
    const auto original = readAll(fullPath);
    auto invalidFull = full;
    invalidFull.plan.viaPrimary = true;
    expect(fullJournal.save(invalidFull) == WindowsWireGuardNetworkJournalError::InvalidRecord &&
            readAll(fullPath) == original,
        "via-primary marker was accepted for a full-tunnel plan");
    auto fullBytes = original;
    fullBytes[17U] |= 32U;
    updateChecksum(fullBytes);
    writeAll(fullPath, fullBytes);
    expect(fullJournal.load().error == WindowsWireGuardNetworkJournalError::InvalidRecord &&
            fullJournal.clear(full) == WindowsWireGuardNetworkJournalError::InvalidRecord &&
            readAll(fullPath) == fullBytes,
        "full-tunnel bytes with a via-primary marker were accepted or discarded");

    TemporaryDirectory source;
    WindowsWireGuardNetworkJournal writer(source.path());
    auto expected = blockOnlyBootstrapRecord(true);
    expected.guardInstalled = true;
    expected.committed = true;
    expect(writer.save(expected) == WindowsWireGuardNetworkJournalError::None,
        "block-only invalid-state fixture save failed");
    const auto valid = readAll(writer.journalPath(expected.interfaceLuid));
    const std::vector<std::pair<std::string,
        std::function<void(std::vector<std::uint8_t>&)>>> mutations{
        {"committed without guard", [](auto& bytes) { bytes[16U] &= 0xfeU; }},
        {"block-only underlay obligation", [](auto& bytes) { bytes[16U] |= 32U; }},
        {"direct bootstrap without underlay", [](auto& bytes) { bytes[17U] &= 0xdfU; }},
        {"tagged absent underlay", [](auto& bytes) { bytes[17U] |= 8U; }},
    };
    for (const auto& [name, mutate] : mutations) {
        TemporaryDirectory temporary;
        WindowsWireGuardNetworkJournal journal(temporary.path());
        auto corrupted = valid;
        mutate(corrupted);
        updateChecksum(corrupted);
        const auto path = journal.journalPath(expected.interfaceLuid);
        writeAll(path, corrupted);
        expect(journal.load().error == WindowsWireGuardNetworkJournalError::InvalidRecord &&
                journal.save(expected) == WindowsWireGuardNetworkJournalError::InvalidRecord &&
                journal.clear(expected) == WindowsWireGuardNetworkJournalError::InvalidRecord &&
                readAll(path) == corrupted,
            name + " was accepted, overwritten or cleared");
    }
    TemporaryDirectory mixedTemporary;
    WindowsWireGuardNetworkJournal mixedJournal(mixedTemporary.path());
    auto mixed = bootstrapRecord(true);
    mixed.plan.viaPrimary = true;
    expect(mixedJournal.save(mixed) == WindowsWireGuardNetworkJournalError::InvalidRecord,
        "block-only bootstrap accepted a direct-underlay route");
}

void malformedVersionedRecordsFailClosed()
{
    TemporaryDirectory source;
    WindowsWireGuardNetworkJournal writer(source.path());
    auto expected = bootstrapRecord(true);
    expected.guardInstalled = true;
    expected.underlayRouteAdded = true;
    expect(writer.save(expected) == WindowsWireGuardNetworkJournalError::None,
        "versioned corruption fixture save failed");
    const auto valid = readAll(writer.journalPath(expected.interfaceLuid));
    const std::vector<std::pair<std::string,
        std::function<void(std::vector<std::uint8_t>&)>>> mutations{
        {"unknown version", [](auto& bytes) { bytes[7U] = '7'; }},
        {"legacy version with LAN tags", [](auto& bytes) { bytes[7U] = '1'; }},
        {"unknown cleanup flag", [](auto& bytes) { bytes[16U] |= 0x80U; }},
        {"unknown plan flag", [](auto& bytes) { bytes[17U] |= 0x80U; }},
        {"invalid role byte", [](auto& bytes) { bytes[18U] = 3U; }},
        {"second reserved byte", [](auto& bytes) { bytes[19U] = 1U; }},
        {"reserved count", [](auto& bytes) { bytes[58U] = 1U; }},
        {"TCP bootstrap without LAN", [](auto& bytes) { bytes[17U] &= 0xfeU; }},
        {"underlay without endpoint-only role", [](auto& bytes) { bytes[17U] &= 0xfbU; }},
        {"untagged underlay payload", [](auto& bytes) { bytes[17U] &= 0xf7U; }},
        {"truncated underlay", [](auto& bytes) { bytes.erase(bytes.end() - 33); }},
        {"trailing content", [](auto& bytes) { bytes.insert(bytes.end() - 32, 0U); }},
        {"DNS mutation on bootstrap", [](auto& bytes) { bytes[16U] |= 8U; }},
    };
    for (const auto& [name, mutate] : mutations) {
        TemporaryDirectory temporary;
        WindowsWireGuardNetworkJournal journal(temporary.path());
        auto corrupted = valid;
        mutate(corrupted);
        updateChecksum(corrupted);
        writeAll(journal.journalPath(expected.interfaceLuid), corrupted);
        expect(journal.load().error == WindowsWireGuardNetworkJournalError::InvalidRecord,
            name + " was accepted despite invalid format or policy");
        expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::InvalidRecord &&
                journal.clear(expected) == WindowsWireGuardNetworkJournalError::InvalidRecord,
            name + " was silently replaced or cleared");
        expect(readAll(journal.journalPath(expected.interfaceLuid)) == corrupted,
            name + " evidence was changed after failed recovery");
    }
}

void legacyTagsAndTrailingContentRemainStrict()
{
    for (const std::size_t offset : {16U, 17U, 18U, 19U, 58U}) {
        TemporaryDirectory temporary;
        WindowsWireGuardNetworkJournal journal(temporary.path());
        auto bytes = legacyRecordBytes();
        bytes[offset] |= offset == 16U ? 32U : 1U;
        updateChecksum(bytes);
        writeAll(journal.journalPath(7U), bytes);
        expect(journal.load().error == WindowsWireGuardNetworkJournalError::InvalidRecord,
            "RBWN0001 accepted a new flag or reserved field");
    }
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    auto bytes = legacyRecordBytes();
    bytes.insert(bytes.end() - 32, 0U);
    updateChecksum(bytes);
    writeAll(journal.journalPath(7U), bytes);
    expect(journal.load().error == WindowsWireGuardNetworkJournalError::InvalidRecord,
        "RBWN0001 accepted trailing content");
}

void lanGenerationChangesCannotReplaceDurableEvidence()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    const auto expected = bootstrapRecord(false);
    expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::None,
        "bootstrap generation fixture save failed");
    auto otherTransport = expected;
    otherTransport.plan.endpointTcp = true;
    auto otherRoute = expected;
    ++otherRoute.plan.underlayRoute->metric;
    expect(journal.save(otherTransport) == WindowsWireGuardNetworkJournalError::Conflict &&
            journal.save(otherRoute) == WindowsWireGuardNetworkJournalError::Conflict,
        "a different LAN transport or underlay replaced durable evidence");
    auto invalid = expected;
    invalid.underlayRouteAdded = true;
    expect(journal.save(invalid) == WindowsWireGuardNetworkJournalError::InvalidRecord,
        "underlay mutation without its guard was journaled");
    const auto loaded = journal.load();
    expect(loaded.loaded() && loaded.records.size() == 1U &&
            loaded.records.front() == expected,
        "rejected LAN generation changed durable evidence");
}

void lockedBootstrapFileFailsClosedWithoutLosingEvidence()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    const auto expected = bootstrapRecord(true);
    expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::None,
        "locked bootstrap fixture save failed");
    const auto path = journal.journalPath(expected.interfaceLuid);
    const auto before = readAll(path);
    const HANDLE locked = CreateFileW(path.c_str(), GENERIC_READ, 0U,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(locked != INVALID_HANDLE_VALUE, "unable to lock bootstrap fixture");
    const auto loaded = journal.load();
    const auto saved = journal.save(expected);
    const auto cleared = journal.clear(expected);
    CloseHandle(locked);
    expect(loaded.error == WindowsWireGuardNetworkJournalError::StorageFailure &&
            saved == WindowsWireGuardNetworkJournalError::StorageFailure &&
            cleared == WindowsWireGuardNetworkJournalError::StorageFailure,
        "unreadable bootstrap evidence was treated as absent or replaceable");
    expect(readAll(path) == before,
        "a storage failure changed bootstrap recovery evidence");
    const auto recovered = journal.load();
    expect(recovered.loaded() && recovered.records.size() == 1U &&
            recovered.records.front() == expected,
        "bootstrap record did not recover after the file lock was released");
}

// Two legs are the steady state of a handover. Neither may erase the other,
// and dropping one must leave the other's evidence exactly as it was.
void legsAreIndependentAndBounded()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    const auto first = record(7U, 9U);
    const auto second = record(8U, 10U);
    expect(
        journal.save(first) ==
                WindowsWireGuardNetworkJournalError::None &&
            journal.save(second) ==
                WindowsWireGuardNetworkJournalError::None,
        "second leg could not be journaled");

    const auto both = journal.load();
    expect(
        both.loaded() && both.records.size() == 2U &&
            both.records[0] == first &&
            both.records[1] == second,
        "two legs did not survive together");

    devour::agent::WindowsWireGuardNetworkJournalClearDiagnostics diagnostics;
    const auto cleared = journal.clearWithDiagnostics(record(), diagnostics);
    if (cleared != WindowsWireGuardNetworkJournalError::None) {
        throw std::runtime_error("clearing the first leg failed: result=" +
            std::to_string(static_cast<int>(cleared)) + " clear_site=" +
            std::to_string(static_cast<int>(diagnostics.site)) + " clear_stage=" +
            std::to_string(static_cast<int>(diagnostics.loadStage)) +
            journalStateDetails(temporary.path(), journal.load()));
    }
    const auto remaining = journal.load();
    expect(
        remaining.loaded() && remaining.records.size() == 1U &&
            remaining.records.front() == second,
        "clearing one leg disturbed the other");
    expect(
        expectClearSucceeded(journal, record(), "per-leg clear was not idempotent"),
        "per-leg clear was not idempotent");

    // One leg (8) survives. Fill the configured cap, then prove the next leg
    // is refused rather than baking yesterday's bound into the fixture.
    for (std::size_t offset = 0U;
         offset < devour::agent::MaximumWindowsWireGuardNetworkLegs;
        ++offset) {
        const std::uint64_t luid = 9U + offset;
        const auto expected = offset + 1U <
                devour::agent::MaximumWindowsWireGuardNetworkLegs
            ? WindowsWireGuardNetworkJournalError::None
            : WindowsWireGuardNetworkJournalError::Conflict;
        const auto actual = journal.save(record(luid, 11U));
        expect(
            actual == expected,
            "leg-cap save failed: offset=" + std::to_string(offset) +
                ", luid=" + std::to_string(luid) +
                ", expected=" + std::to_string(static_cast<int>(expected)) +
                ", actual=" + std::to_string(static_cast<int>(actual)) +
                ", cap=" + std::to_string(
                    devour::agent::MaximumWindowsWireGuardNetworkLegs));
    }
}

void corruptionFailsClosedAndIsPreserved()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    expect(
        journal.save(record()) ==
            WindowsWireGuardNetworkJournalError::None,
        "corruption fixture save failed");
    auto corrupted = readAll(journal.journalPath(7U));
    expect(
        corrupted.size() > 64U,
        "network journal fixture unexpectedly short");
    corrupted[20U] ^= 0x80U;
    writeAll(journal.journalPath(7U), corrupted);

    WindowsWireGuardNetworkJournal reopened(temporary.path());
    const auto rejected = reopened.load();
    expect(
        rejected.error ==
            WindowsWireGuardNetworkJournalError::
                InvalidRecord &&
            rejected.failureStage == WindowsWireGuardNetworkJournalLoadFailureStage::ParseInvalid,
        "corrupted network journal was accepted");
    expect(
        reopened.save(record()) ==
            WindowsWireGuardNetworkJournalError::
                InvalidRecord,
        "corrupted network journal was silently replaced");
    expect(
        reopened.clear(record()) ==
            WindowsWireGuardNetworkJournalError::
                InvalidRecord,
        "corrupted network journal was silently cleared");
    expect(
        readAll(journal.journalPath(7U)) == corrupted,
        "failed recovery changed corrupted evidence");

    TemporaryDirectory truncated;
    WindowsWireGuardNetworkJournal emptyJournal(truncated.path());
    writeAll(emptyJournal.journalPath(7U), {});
    const auto invalidLength = emptyJournal.load();
    expect(invalidLength.error == WindowsWireGuardNetworkJournalError::InvalidRecord &&
            invalidLength.failureStage == WindowsWireGuardNetworkJournalLoadFailureStage::InvalidLength,
        "invalid length diagnostics changed rejection or lost the exact stage");
}

// A file whose name claims one interface and whose record claims another is
// not evidence about either. Adopting it would attach one leg's cleanup
// obligations to a different interface.
void renamedLegIsRejected()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    expect(
        journal.save(record(7U, 9U)) ==
            WindowsWireGuardNetworkJournalError::None,
        "rename fixture save failed");
    const auto bytes = readAll(journal.journalPath(7U));
    writeAll(journal.journalPath(8U), bytes);
    std::error_code ignored;
    std::filesystem::remove(journal.journalPath(7U), ignored);

    const auto rejected = journal.load();
    expect(
        rejected.error ==
            WindowsWireGuardNetworkJournalError::
                InvalidRecord &&
            rejected.failureStage == WindowsWireGuardNetworkJournalLoadFailureStage::LuidMismatch,
        "renamed leg file was adopted");
}

// The layout this journal replaced held one record in one differently named
// file. Its cleanup obligations cannot be expressed here, and skipping it
// silently would let the agent start on top of routes, DNS and filters nobody
// is going to undo.
void legacySingleLegLayoutFailsClosed()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    expect(
        journal.save(record(7U, 9U)) ==
            WindowsWireGuardNetworkJournalError::None,
        "legacy fixture save failed");
    const auto bytes = readAll(journal.journalPath(7U));
    std::error_code ignored;
    std::filesystem::remove(journal.journalPath(7U), ignored);
    writeAll(
        temporary.path() / "wireguard-network-journal.v1", bytes);

    expect(
        journal.load().error ==
            WindowsWireGuardNetworkJournalError::InvalidRecord,
        "a single-leg journal from an earlier build was ignored");
    expect(
        journal.save(record(8U, 10U)) ==
            WindowsWireGuardNetworkJournalError::InvalidRecord,
        "a new leg was journaled on top of unreconciled legacy state");

    // The same must hold when this leg's own file already exists: checking the
    // directory only for a first write would let a journal file that appeared
    // after startup be written straight past.
    writeAll(journal.journalPath(7U), bytes);
    expect(
        journal.save(record(7U, 9U)) ==
            WindowsWireGuardNetworkJournalError::InvalidRecord,
        "an existing leg file let the legacy check be skipped");
}

// NTFS preserves the case a file was written with while the namespace is
// usually case-insensitive, so a restored or renamed journal file can arrive
// in a form the strict parser refuses. "Cannot read it" is the honest answer;
// "there are no legs" is a claim about cleanup nobody verified.
void caseVariantJournalNamesAreNotTreatedAsAbsent()
{
    for (const std::string& name :
         {std::string("wireguard-network-leg.v1.00000000000000AF"),
          std::string("WireGuard-Network-Journal.V1")}) {
        TemporaryDirectory temporary;
        WindowsWireGuardNetworkJournal journal(temporary.path());
        expect(
            journal.save(record(7U, 9U)) ==
                WindowsWireGuardNetworkJournalError::None,
            "case fixture save failed");
        const auto bytes = readAll(journal.journalPath(7U));
        std::error_code ignored;
        std::filesystem::remove(journal.journalPath(7U), ignored);
        writeAll(temporary.path() / name, bytes);

        const auto rejected = journal.load();
        expect(
            rejected.error == WindowsWireGuardNetworkJournalError::InvalidRecord &&
                rejected.failureStage == WindowsWireGuardNetworkJournalLoadFailureStage::UnreadableFileName,
            "a case-variant journal file was reported as no legs at all");
    }

    // A file that is none of our business stays none of our business: the
    // directory is shared with other journals and stores.
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    writeAll(temporary.path() / "some-other-journal.v1", {0x01U});
    const auto loaded = journal.load();
    expect(
        loaded.loaded() && loaded.records.empty(),
        "an unrelated file in the shared directory blocked the journal");
}

// Deleting is the one operation that destroys evidence, so it must not be the
// one that skips the checks. A record found under another leg's name is not
// that leg's evidence, whatever the file is called.
void clearRefusesEvidenceThatIsNotItsOwn()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    expect(
        journal.save(record(7U, 9U)) ==
            WindowsWireGuardNetworkJournalError::None,
        "clear fixture save failed");
    const auto bytes = readAll(journal.journalPath(7U));
    writeAll(journal.journalPath(8U), bytes);

    expect(
        journal.clear(record(8U)) ==
            WindowsWireGuardNetworkJournalError::InvalidRecord,
        "clear removed a record naming a different interface");
    expect(
        readAll(journal.journalPath(8U)) == bytes,
        "the refused clear destroyed the evidence anyway");

    // Nor may it destroy evidence out of a directory holding more legs than
    // the guard can protect: load and save already refuse such a directory,
    // and deleting from it is the operation that cannot be undone.
    TemporaryDirectory crowded;
    WindowsWireGuardNetworkJournal overfull(crowded.path());
    for (std::uint64_t luid = 1U;
         luid <= devour::agent::MaximumWindowsWireGuardNetworkLegs;
         ++luid) {
        expect(
            overfull.save(record(luid, 9U)) ==
                WindowsWireGuardNetworkJournalError::None,
            "over-limit fixture save failed");
    }
    writeAll(
        overfull.journalPath(
            devour::agent::MaximumWindowsWireGuardNetworkLegs + 1U),
        readAll(overfull.journalPath(1U)));
    const auto rejected = overfull.load();
    expect(
        rejected.error == WindowsWireGuardNetworkJournalError::InvalidRecord &&
            rejected.failureStage == WindowsWireGuardNetworkJournalLoadFailureStage::TooManyLegs,
        "an over-limit directory was accepted");
    expect(
        overfull.clear(record(2U)) ==
            WindowsWireGuardNetworkJournalError::InvalidRecord,
        "clear destroyed evidence out of an over-limit directory");
}

// The atomic writer's own crash orphan describes nothing owed: a temporary
// that never got renamed is a checkpoint that was never published. Blocking
// the agent for good over it would be a fail-closed nobody can act on.
void anUnpublishedTemporaryDoesNotBlockTheJournal()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    const auto expected = record(7U, 9U);
    expect(
        journal.save(expected) ==
            WindowsWireGuardNetworkJournalError::None,
        "temporary fixture save failed");
    writeAll(
        temporary.path() /
            "wireguard-network-leg.v1.0000000000000008.tmp.1234.5",
        readAll(journal.journalPath(7U)));
    const auto nativeOrphan=temporary.path()/
        "wireguard-network-leg.v1.0000000000000008.{A6E05E42-1D39-4AE2-84C1-21CF48C853A0}.tmp";
    writeAll(nativeOrphan,{0x01U}); // an unpublished torn write has no record authority
    const auto observation=journal.readOnlySnapshot();
    expect(observation.state.loaded()&&observation.state.records.size()==1U&&std::filesystem::exists(nativeOrphan),
        "readonly inspection rejected or mutated the actual GUID writer orphan");

    const auto loaded = journal.load();
    expect(
        loaded.loaded() && loaded.records.size() == 1U &&
            loaded.records.front() == expected,
        "an unpublished atomic-write temporary blocked the journal");
    expect(!std::filesystem::exists(nativeOrphan),"locked native journal load left its exact stale writer temporary");
    expect(
        journal.save(expected) ==
            WindowsWireGuardNetworkJournalError::None,
        "an unpublished temporary blocked a later checkpoint");

    // Only the writer's exact grammar is forgiven. Anything else claiming the
    // journal's namespace is evidence nobody can read, and reading it as
    // "no legs" would be a claim about cleanup that was never checked.
    for (const std::string& name :
         {std::string("wireguard-network-leg.v1.not-a-luid.tmp.backup"),
          std::string(
              "wireguard-network-leg.v1.0000000000000009.tmp.restored"),
          std::string(
              "wireguard-network-leg.v1.0000000000000009.tmp.123.bad")}) {
        TemporaryDirectory other;
        WindowsWireGuardNetworkJournal probe(other.path());
        writeAll(other.path() / name, {0x01U});
        expect(
            probe.load().error ==
                WindowsWireGuardNetworkJournalError::InvalidRecord,
            "a name no atomic writer could produce was forgiven");
    }
}

void harmlessReadersAndTransientScannerDoNotBreakJournalLoad()
{
    TemporaryDirectory temporary;WindowsWireGuardNetworkJournal journal(temporary.path());
    const auto expected=record(7U,9U);
    expect(journal.save(expected)==WindowsWireGuardNetworkJournalError::None,"scanner fixture save failed");
    HANDLE observer=CreateFileW(journal.journalPath(7U).c_str(),GENERIC_READ,
        FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    expect(observer!=INVALID_HANDLE_VALUE,"readonly scanner fixture open failed");
    const auto observed=journal.load();CloseHandle(observer);
    expect(observed.loaded()&&observed.records.front()==expected,"harmless shared reader blocked journal load");
    HANDLE scanner=CreateFileW(journal.journalPath(7U).c_str(),GENERIC_READ,0U,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    expect(scanner!=INVALID_HANDLE_VALUE,"exclusive scanner fixture open failed");
    std::thread finish([scanner]{Sleep(30U);CloseHandle(scanner);});
    const auto afterTransient=journal.load();finish.join();
    expect(afterTransient.loaded()&&afterTransient.records.front()==expected,"transient antivirus sharing contention became a journal failure");
    scanner=CreateFileW(journal.journalPath(7U).c_str(),GENERIC_READ,
        FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr);
    expect(scanner!=INVALID_HANDLE_VALUE,"delete-sharing scanner fixture open failed");
    std::jthread finishClear([scanner]{Sleep(30U);CloseHandle(scanner);});
    const auto cleared=journal.clear(expected);finishClear.join();
    expect(cleared==WindowsWireGuardNetworkJournalError::None&&journal.load().records.empty(),
        "bounded FILE_SHARE_READ scanner release prevented exact network-journal retirement");
}

void invalidStateCannotReplaceDurableEvidence()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    const auto expected = record();
    expect(
        journal.save(expected) ==
            WindowsWireGuardNetworkJournalError::None,
        "valid fixture save failed");
    auto invalid = expected;
    invalid.guardInstalled = false;
    expect(
        journal.save(invalid) ==
            WindowsWireGuardNetworkJournalError::
                InvalidRecord,
        "invalid cleanup state was persisted");
    const auto loaded = journal.load();
    expect(
        loaded.loaded() && loaded.records.size() == 1U &&
            loaded.records.front() == expected,
        "invalid save replaced prior durable evidence");
}

void clearIsDurableAndIdempotent()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    const auto checked = [&](const char* step, WindowsWireGuardNetworkJournalError result) {
        if (result == WindowsWireGuardNetworkJournalError::None) return;
        const auto state = journal.load();
        std::string names;
        std::error_code enumerationError;
        for (const auto& entry : std::filesystem::directory_iterator(temporary.path(), enumerationError)) {
            if (!names.empty()) names += ',';
            names += entry.path().filename().string();
        }
        throw std::runtime_error(std::string("network journal clear was not idempotent: step=") + step +
            " result=" + std::to_string(static_cast<int>(result)) +
            " load_error=" + std::to_string(static_cast<int>(state.error)) +
            " load_stage=" + std::to_string(static_cast<int>(state.failureStage)) +
            " records=" + std::to_string(state.records.size()) +
            " enumeration_error=" + std::to_string(enumerationError.value()) +
            " filenames=[" + names + ']');
    };
    checked("save", journal.save(record()));
    expectClearSucceeded(journal, record(), "first clear failed");
    expectClearSucceeded(journal, record(), "second clear failed");
    const auto loaded = journal.load();
    expect(
        loaded.loaded() && loaded.records.empty(),
        "cleared network journal remained visible");
}

void postDeleteProofRequiresTwoStrictSnapshotsAndKeepsAllDebt()
{
    using Load = devour::agent::WindowsWireGuardNetworkJournalLoad;
    using Stage = WindowsWireGuardNetworkJournalLoadFailureStage;
    using Error = WindowsWireGuardNetworkJournalError;
    const Load sibling{.records = {record(8U, 10U)}};
    const Load unreadableName{.error = Error::InvalidRecord, .failureStage = Stage::UnreadableFileName};
    const Load unreadableRecord{.error = Error::StorageFailure, .failureStage = Stage::RecordRead};
    devour::agent::WindowsWireGuardNetworkJournalClearDiagnostics diagnostics;
    for (const auto& transient : {unreadableName, unreadableRecord}) {
        ScriptedClearProofJournal journal({sibling, transient, sibling, sibling});
        expect(devour::agent::confirmClearedWindowsWireGuardNetworkJournal(journal, 7U, diagnostics) == Error::None &&
                journal.loadCalls == 4U && journal.mutationCalls == 0U,
            "transient observation was ignored without two consecutive strict sibling snapshots");
        ScriptedClearProofJournal persistent({transient});
        expect(devour::agent::confirmClearedWindowsWireGuardNetworkJournal(persistent, 7U, diagnostics) == transient.error &&
                persistent.loadCalls == 20U && persistent.mutationCalls == 0U && diagnostics.loadStage == transient.failureStage,
            "persistent unreadable debt was forgiven or retried without a bound");
    }
    ScriptedClearProofJournal empty({Load{}, Load{}});
    expect(devour::agent::confirmClearedWindowsWireGuardNetworkJournal(empty, 7U, diagnostics) == Error::None &&
            empty.loadCalls == 2U, "a single successful empty snapshot proved post-delete absence");
    const Load corrupt{.error = Error::InvalidRecord, .failureStage = Stage::ParseInvalid};
    ScriptedClearProofJournal corruption({corrupt, sibling, sibling});
    expect(devour::agent::confirmClearedWindowsWireGuardNetworkJournal(corruption, 7U, diagnostics) == Error::InvalidRecord &&
            corruption.loadCalls == 1U && corruption.mutationCalls == 0U,
        "corrupt sibling was retried, deleted or accepted");
    ScriptedClearProofJournal replacement({sibling, Load{.records = {record(7U, 42U), record(8U, 10U)}}});
    expect(devour::agent::confirmClearedWindowsWireGuardNetworkJournal(replacement, 7U, diagnostics) == Error::Conflict &&
            replacement.loadCalls == 2U && replacement.mutationCalls == 0U,
        "reappearing target generation was forgiven or mutated");
    std::vector<Load> alternating;
    for (std::size_t index = 0U; index < 10U; ++index) {
        alternating.push_back(sibling);
        alternating.push_back(unreadableName);
    }
    ScriptedClearProofJournal reset(std::move(alternating));
    expect(devour::agent::confirmClearedWindowsWireGuardNetworkJournal(reset, 7U, diagnostics) == Error::InvalidRecord &&
            reset.loadCalls == 20U, "nonconsecutive valid snapshots accumulated an absence proof");
    ScriptedClearProofJournal protectedFailure({Load{.error = Error::StorageFailure, .failureStage = Stage::ProtectedDirectory}});
    expect(devour::agent::confirmClearedWindowsWireGuardNetworkJournal(protectedFailure, 7U, diagnostics) == Error::StorageFailure &&
            protectedFailure.loadCalls == 1U, "protected directory failure was retried or accepted");
    ScriptedClearProofJournal exception({});
    expect(devour::agent::confirmClearedWindowsWireGuardNetworkJournal(exception, 7U, diagnostics) == Error::StorageFailure &&
            diagnostics.loadStage == Stage::Exception, "read exception became successful absence");
    ScriptedClearProofJournal invalidTarget({sibling});
    expect(devour::agent::confirmClearedWindowsWireGuardNetworkJournal(invalidTarget, 0U, diagnostics) == Error::InvalidRecord &&
            invalidTarget.loadCalls == 0U, "invalid target ran a post-delete proof");
}

void emptyProofBacksOffOnlyForTransientFailureAndRetainsTwoSnapshots()
{
    using namespace devour::agent;
    using Load = WindowsWireGuardNetworkJournalLoad;
    using Stage = WindowsWireGuardNetworkJournalLoadFailureStage;
    using Error = WindowsWireGuardNetworkJournalError;
    unsigned waits = 0U;
    const auto wait = [&] { ++waits; };
    ScriptedClearProofJournal empty({Load{}, Load{}});
    expect(confirmEmptyWindowsWireGuardNetworkJournal(empty, wait) &&
            empty.loadCalls == 2U && waits == 0U && empty.mutationCalls == 0U,
        "successful empty proof waited or accepted fewer than two fresh snapshots");
    ScriptedClearProofJournal reappeared({Load{}, Load{.records = {record()}}});
    expect(!confirmEmptyWindowsWireGuardNetworkJournal(reappeared, wait) &&
            reappeared.loadCalls == 2U && waits == 0U && reappeared.mutationCalls == 0U,
        "second-snapshot cleanup debt was ignored or mutated");
    for (const auto stage : {Stage::UnreadableFileName, Stage::RecordRead}) {
        const Load transient{.error = Error::StorageFailure, .failureStage = stage};
        waits = 0U;
        ScriptedClearProofJournal recovered({Load{}, transient, Load{}, Load{}});
        expect(confirmEmptyWindowsWireGuardNetworkJournal(recovered, wait) &&
                recovered.loadCalls == 4U && waits == 1U && recovered.mutationCalls == 0U,
            "transient failure did not reset the consecutive proof and back off exactly once");
        waits = 0U;
        ScriptedClearProofJournal persistent({transient});
        expect(!confirmEmptyWindowsWireGuardNetworkJournal(persistent, wait) &&
                persistent.loadCalls == 20U && waits == 19U && persistent.mutationCalls == 0U,
            "persistent unreadable debt lost its bounded retries");
        waits = 0U;
        std::vector<Load> alternating;
        for (unsigned i = 0U; i < 10U; ++i) {
            alternating.push_back(Load{});
            alternating.push_back(transient);
        }
        ScriptedClearProofJournal interrupted(std::move(alternating));
        expect(!confirmEmptyWindowsWireGuardNetworkJournal(interrupted, wait) &&
                interrupted.loadCalls == 20U && waits == 9U,
            "nonconsecutive empty observations accumulated cleanup authority");
    }
    for (const auto stage : {Stage::ParseInvalid, Stage::ProtectedDirectory}) {
        waits = 0U;
        ScriptedClearProofJournal corrupt({Load{.error = Error::StorageFailure, .failureStage = stage}, Load{}, Load{}});
        expect(!confirmEmptyWindowsWireGuardNetworkJournal(corrupt, wait) &&
                corrupt.loadCalls == 1U && waits == 0U && corrupt.mutationCalls == 0U,
            "corruption or unknown namespace was retried or accepted as empty");
    }
    ScriptedClearProofJournal exception({});
    expect(!confirmEmptyWindowsWireGuardNetworkJournal(exception, wait),
        "throwing journal supplied successful absence");
}

void mutationDiagnosticsRetainOnlyTheDecisiveAttempt()
{
    using namespace devour::agent;
    WindowsManagedAwgDiagnosticScope scope;
    unsigned reads{};
    auto loaded = loadWindowsWireGuardNetworkJournalForMutation([&] {
        if (++reads == 1U) {
            (void)windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(5513U), ERROR_SHARING_VIOLATION);
            return WindowsWireGuardNetworkJournalLoad{.error=WindowsWireGuardNetworkJournalError::StorageFailure,
                .failureStage=WindowsWireGuardNetworkJournalLoadFailureStage::RecordRead};
        }
        return WindowsWireGuardNetworkJournalLoad{};
    });
    expect(loaded.loaded() && reads==2U && windowsManagedAwgDiagnosticDetail().step==WindowsManagedAwgDiagnosticStep::None,
        "recovered namespace read contaminated later native diagnostics");
    reads=0U;
    loaded = loadWindowsWireGuardNetworkJournalForMutation([&] {
        ++reads;
        (void)windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(5513U),
            reads==1U ? ERROR_SHARING_VIOLATION : ERROR_CRC);
        return WindowsWireGuardNetworkJournalLoad{.error=WindowsWireGuardNetworkJournalError::StorageFailure,
            .failureStage=WindowsWireGuardNetworkJournalLoadFailureStage::RecordRead};
    });
    expect(!loaded.loaded() && reads==20U && windowsManagedAwgDiagnosticDetail().status==ERROR_CRC,
        "bounded namespace read retained a recovered earlier native error");
    const auto before=windowsManagedAwgDiagnosticDetail();
    loaded = loadWindowsWireGuardNetworkJournalForMutation([] { return WindowsWireGuardNetworkJournalLoad{}; });
    expect(loaded.loaded() && windowsManagedAwgDiagnosticDetail().step==before.step &&
        windowsManagedAwgDiagnosticDetail().status==before.status,
        "successful cleanup namespace read erased its caller's primary error");
}

void mutationReadIsBoundedAndReturnsOnlyFreshValidatedState()
{
    using Load = devour::agent::WindowsWireGuardNetworkJournalLoad;
    using Stage = WindowsWireGuardNetworkJournalLoadFailureStage;
    using Error = WindowsWireGuardNetworkJournalError;
    const Load fresh{.records = {record(7U, 42U), record(8U, 10U)}};
    for (const auto stage : {Stage::UnreadableFileName, Stage::RecordRead}) {
        const Load transient{.error = stage == Stage::RecordRead ? Error::StorageFailure : Error::InvalidRecord,
            .failureStage = stage};
        ScriptedClearProofJournal journal({transient, fresh});
        const auto loaded = devour::agent::loadWindowsWireGuardNetworkJournalForMutation([&journal] { return journal.load(); });
        expect(loaded.loaded() && loaded.records == fresh.records && journal.loadCalls == 2U && journal.mutationCalls == 0U,
            "mutation read used a stale/pre-error snapshot or mutated before a fresh complete proof");
        ScriptedClearProofJournal persistent({transient});
        const auto refused = devour::agent::loadWindowsWireGuardNetworkJournalForMutation([&persistent] { return persistent.load(); });
        expect(refused.error == transient.error && refused.failureStage == stage && persistent.loadCalls == 20U &&
                persistent.mutationCalls == 0U,
            "persistent unknown/read debt was ignored, mutated or retried without a bound");
    }
    for (const auto stage : {Stage::ParseInvalid, Stage::LuidMismatch, Stage::TooManyLegs, Stage::ProtectedDirectory,
             Stage::JournalLock, Stage::Enumeration}) {
        ScriptedClearProofJournal journal({Load{.error = Error::InvalidRecord, .failureStage = stage}, fresh});
        const auto refused = devour::agent::loadWindowsWireGuardNetworkJournalForMutation([&journal] { return journal.load(); });
        expect(refused.error == Error::InvalidRecord && refused.failureStage == stage && journal.loadCalls == 1U &&
                journal.mutationCalls == 0U,
            "non-transient namespace/corruption/cap/ACL failure was retried or mutated");
    }
    const auto exception = devour::agent::loadWindowsWireGuardNetworkJournalForMutation({});
    expect(exception.error == Error::StorageFailure && exception.failureStage == Stage::Exception,
        "missing read callback became successful mutation authority");
}

void clearPreservesTargetWhenSiblingIsCorrupt()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    const auto target = record(7U, 9U);
    const auto sibling = record(8U, 10U);
    expect(journal.save(target) == WindowsWireGuardNetworkJournalError::None &&
        journal.save(sibling) == WindowsWireGuardNetworkJournalError::None,
        "corrupt-sibling clear fixture save failed");
    const auto targetBytes = readAll(journal.journalPath(target.interfaceLuid));
    writeAll(journal.journalPath(sibling.interfaceLuid), {0x01U});
    expect(journal.save(target) == WindowsWireGuardNetworkJournalError::InvalidRecord &&
        readAll(journal.journalPath(target.interfaceLuid)) == targetBytes &&
        readAll(journal.journalPath(sibling.interfaceLuid)) == std::vector<std::uint8_t>{0x01U},
        "save advanced a checkpoint before validating a corrupt sibling");
    expect(journal.clear(target) == WindowsWireGuardNetworkJournalError::InvalidRecord &&
        readAll(journal.journalPath(target.interfaceLuid)) == targetBytes &&
        readAll(journal.journalPath(sibling.interfaceLuid)) == std::vector<std::uint8_t>{0x01U},
        "clear destroyed evidence before validating a corrupt sibling");
}

void clearAbsentTargetStillValidatesSiblings()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    const auto target = record(7U, 9U);
    const auto sibling = record(8U, 10U);
    expect(journal.save(sibling) == WindowsWireGuardNetworkJournalError::None &&
        expectClearSucceeded(journal, target, "absent target first clear failed") &&
        expectClearSucceeded(journal, target, "absent target second clear failed"),
        "absent target was not idempotent in a valid journal");
    const auto siblingBytes = readAll(journal.journalPath(sibling.interfaceLuid));
    expect(siblingBytes.size() > 1U, "sibling fixture was empty");
    writeAll(journal.journalPath(sibling.interfaceLuid), {0x01U});
    expect(journal.clear(target) == WindowsWireGuardNetworkJournalError::InvalidRecord &&
        readAll(journal.journalPath(sibling.interfaceLuid)) == std::vector<std::uint8_t>{0x01U},
        "absent target bypassed corrupt-sibling validation");
}

void clearRequiresTheExactExpectedDurableRecord()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    const auto expected = record();
    expect(journal.save(expected) == WindowsWireGuardNetworkJournalError::None,
        "conditional-clear fixture save failed");
    const auto path = journal.journalPath(expected.interfaceLuid);
    const auto before = readAll(path);
    auto differentEndpoint = expected;
    differentEndpoint.plan.endpoint.address = ipv4(198U, 51U, 100U, 42U);
    auto staleCheckpoint = expected;
    staleCheckpoint.dnsChanged = false;
    staleCheckpoint.committed = false;
    for (const auto& stale : {differentEndpoint, staleCheckpoint}) {
        expect(journal.clear(stale) == WindowsWireGuardNetworkJournalError::Conflict &&
                readAll(path) == before,
            "conditional clear deleted a different context or durable obligation");
    }
    auto invalid = expected;
    invalid.interfaceLuid = 0U;
    expect(journal.clear(invalid) == WindowsWireGuardNetworkJournalError::InvalidRecord &&
            readAll(path) == before,
        "invalid expected record altered durable evidence");
    expectClearSucceeded(journal, expected, "latest exact checkpoint could not be cleared");

    const auto standby = standbyRecord();
    const auto promoted = promotedActiveRecord();
    expect(journal.save(standby) == WindowsWireGuardNetworkJournalError::None &&
            journal.save(promoted) == WindowsWireGuardNetworkJournalError::None,
        "role-transition conditional-clear fixture failed");
    const auto promotedBytes = readAll(path);
    expect(journal.clear(standby) == WindowsWireGuardNetworkJournalError::Conflict &&
            readAll(path) == promotedBytes &&
            expectClearSucceeded(journal, promoted, "promoted exact checkpoint clear failed"),
        "stale role deleted a newer role checkpoint or exact role could not clear");
}

void clearChecksReplacementAfterAcquiringTheJournalLock()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    const auto oldRecord = record(7U, 9U);
    const auto replacement = record(7U, 42U);
    expect(journal.save(oldRecord) == WindowsWireGuardNetworkJournalError::None,
        "lock-held conditional-clear fixture save failed");
    WindowsWireGuardNetworkJournal staged(temporary.path() / "replacement");
    expect(staged.save(replacement) == WindowsWireGuardNetworkJournalError::None,
        "lock-held replacement staging failed");
    const auto bytes = readAll(staged.journalPath(7U));

    // Declare the worker first so fixture lock cleanup precedes its join if a
    // file assertion throws while clear is waiting for the real journal lock.
    std::atomic<bool> started{false};
    auto cleared = WindowsWireGuardNetworkJournalError::StorageFailure;
    std::jthread clearer;
    struct FixtureLock {
        HANDLE handle{INVALID_HANDLE_VALUE};
        OVERLAPPED overlapped{};
        bool locked{false};
        void release() noexcept
        {
            if (locked) {
                UnlockFileEx(handle, 0U, 1U, 0U, &overlapped);
                locked = false;
            }
            if (handle != INVALID_HANDLE_VALUE) {
                CloseHandle(handle);
                handle = INVALID_HANDLE_VALUE;
            }
        }
        ~FixtureLock() { release(); }
    } fixture;
    fixture.handle = CreateFileW(
        (temporary.path() / ".wireguard-network-journal.lock").c_str(),
        GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(fixture.handle != INVALID_HANDLE_VALUE,
        "could not open the real conditional-clear lock");
    fixture.locked = LockFileEx(fixture.handle, LOCKFILE_EXCLUSIVE_LOCK,
        0U, 1U, 0U, &fixture.overlapped) != FALSE;
    expect(fixture.locked, "could not acquire the real conditional-clear lock");
    clearer = std::jthread([&] {
        started.store(true, std::memory_order_release);
        cleared = journal.clear(oldRecord);
    });
    while (!started.load(std::memory_order_acquire)) std::this_thread::yield();
    writeAll(journal.journalPath(7U), bytes);
    fixture.release();
    clearer.join();
    const auto loaded = journal.load();
    expect(cleared == WindowsWireGuardNetworkJournalError::Conflict &&
            readAll(journal.journalPath(7U)) == bytes && loaded.loaded() &&
            loaded.records == std::vector<WindowsWireGuardNetworkJournalRecord>{replacement},
        "clear used pre-lock identity or erased a lock-serialized replacement");
}

void concurrentSavesCannotCreateTornRecord()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal first(temporary.path());
    WindowsWireGuardNetworkJournal second(temporary.path());
    // Same leg, different generation: that is the case the lock has to
    // serialise. Two different legs write two different files and are
    // deliberately not in conflict at all.
    const auto firstRecord = record(7U, 9U);
    const auto secondRecord = record(7U, 10U);
    std::atomic<bool> start{false};
    WindowsWireGuardNetworkJournalError firstResult{
        WindowsWireGuardNetworkJournalError::StorageFailure};
    WindowsWireGuardNetworkJournalError secondResult{
        WindowsWireGuardNetworkJournalError::StorageFailure};
    std::thread firstThread([&] {
        while (!start.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        firstResult = first.save(firstRecord);
    });
    std::thread secondThread([&] {
        while (!start.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
        secondResult = second.save(secondRecord);
    });
    start.store(true, std::memory_order_release);
    firstThread.join();
    secondThread.join();

    const auto loaded =
        WindowsWireGuardNetworkJournal(temporary.path())
            .load();
    const std::size_t successes =
        (firstResult ==
                 WindowsWireGuardNetworkJournalError::None
             ? 1U
             : 0U) +
        (secondResult ==
                 WindowsWireGuardNetworkJournalError::None
             ? 1U
             : 0U);
    const std::size_t conflicts =
        (firstResult ==
                 WindowsWireGuardNetworkJournalError::Conflict
             ? 1U
             : 0U) +
        (secondResult ==
                 WindowsWireGuardNetworkJournalError::Conflict
             ? 1U
             : 0U);
    expect(
        successes == 1U && conflicts == 1U &&
            loaded.loaded() && loaded.records.size() == 1U &&
            (loaded.records.front() == firstRecord ||
             loaded.records.front() == secondRecord),
        "concurrent generations did not serialize to one winner");
}

void configurationIsBounded()
{
    bool relativeRejected = false;
    try {
        WindowsWireGuardNetworkJournal relative(
            std::filesystem::path("relative"));
        static_cast<void>(relative);
    } catch (const std::invalid_argument&) {
        relativeRejected = true;
    }
    expect(
        relativeRejected,
        "relative network-journal root was accepted");

    TemporaryDirectory temporary;
    const auto rootFile =
        temporary.path() / "not-a-directory";
    writeAll(rootFile, {0x01U});
    WindowsWireGuardNetworkJournal invalidRoot(rootFile);
    expect(
        invalidRoot.load().error ==
            WindowsWireGuardNetworkJournalError::
                StorageFailure,
        "regular file was accepted as network-journal root");
}

void bypassReceiptsRoundTripCompareAndSwapAndRejectCorruption()
{
    TemporaryDirectory directory;
    const auto root = directory.path() / "bypass";
    devour::agent::WindowsBypassRouteJournal first(root);
    expect(first.load() == std::optional{std::vector<devour::agent::WindowsBypassRouteReceipt>{}},
        "missing private bypass journal was not empty");
    devour::agent::WindowsBypassRouteReceipt receipt{.route = {.interfaceLuid = 7U,
        .prefix = prefix(ipv4(8U, 8U, 8U, 0U), 24U), .nextHop = ipv4(192U, 0U, 2U, 1U)}};
    receipt.interfaceGuid.fill(0x27U);
    const std::vector desired{receipt};
    expect(first.replace({}, desired), "Created receipt failed protected publication");
    devour::agent::WindowsBypassRouteJournal reopened(root);
    expect(reopened.load() == std::optional{desired}, "exact bypass identity did not survive a store restart");
    expect(!reopened.replace({}, {}) && reopened.load() == std::optional{desired},
        "stale writer erased another Created receipt");
    auto bad = receipt; bad.interfaceGuid.fill(0U);
    expect(!reopened.replace(desired, {bad}) && reopened.load() == std::optional{desired},
        "missing GUID authorized a durable bypass receipt");
    expect(!reopened.replace(desired, {receipt, receipt}), "duplicate receipt entered cleanup authority");
    auto onLink = receipt; onLink.route.nextHop = ipv4(0U,0U,0U,0U);
    expect(reopened.replace(desired, {onLink}) && reopened.load() == std::optional{std::vector{onLink}} &&
        reopened.replace({onLink}, desired), "a PPP on-link next hop lost its durable exact route receipt");
    auto batch = desired;
    for (unsigned index = 1U; index < 275U; ++index) {
        auto item = receipt;
        item.route.prefix = prefix(ipv4(8U, 9U, static_cast<std::uint8_t>(index / 256U),
            static_cast<std::uint8_t>(index % 256U)), 32U);
        batch.push_back(item);
    }
    expect(first.replace(desired, batch) && reopened.load() == std::optional{batch},
        "routing rule batch did not survive a store restart beyond the v1 count field");
    batch.push_back(receipt);
    expect(!reopened.replace({}, batch), "duplicate routing rule receipt entered cleanup authority");
    batch.pop_back();
    expect(reopened.replace(batch, desired) && first.load() == std::optional{desired},
        "routing rule cleanup did not return to the compatible small receipt format");
    const auto path = root / "bypass-created.v1";
    {
        std::fstream stream(path, std::ios::in | std::ios::out | std::ios::binary);
        stream.seekp(12); stream.put('\x7f');
    }
    expect(!reopened.load() && !reopened.replace(desired, {}),
        "corrupt bypass authority was silently accepted or overwritten");
    expect(std::filesystem::exists(path), "corrupt receipt was deleted without authority");
}

} // namespace

int main()
{
    const std::vector<std::pair<
        std::string,
        std::function<void()>>> tests{
        {"roundtrip", recordRoundTripsAcrossInstances},
        {"managed AWG v6 route results", managedAwgCreatedReceiptsRoundTripAndMalformedResultsFailClosed},
        {"managed AWG v6 physical route receipt", managedAwgPhysicalReceiptRoundTrips},
        {"routing rule native host route receipt bound", routingRulesTunnelHostReceiptsRoundTripAtBound},
        {"userspace v5 lease/reference exact generation", userspaceLeaseAndReferenceRoundTripAsVersionFiveAndCannotRebind},
        {"standby/suspended/promoted roundtrip", standbySuspendedAndPromotedRecordsRoundTrip},
        {"same-leg role transitions", sameLuidRoleTransitionsAreSameGeneration},
        {"promoted suspend/resume host-route generation", promotedSuspendResumePreservesPhysicalRouteGeneration},
        {"IPv6 physical host route", ipv6PhysicalHostRouteRoundTrips},
        {"standby invalid states", standbyInvalidStatesFailClosed},
        {"LAN roundtrip", lanRecordsRoundTripWithoutDnsObligations},
        {"bootstrap checkpoints", bootstrapCheckpointsRoundTrip},
        {"legacy record upgrade", legacyRecordRemainsReadableAndUpgradesOnCheckpoint},
        {"version two records", versionTwoLanAndBootstrapRecordsRemainReadable},
        {"version three LAN gateway", versionThreeLanGatewayRecordRemainsReadable},
        {"LAN gateway roundtrip", lanGatewayRoundTripsAndRemainsGenerationBound},
        {"gateway corruption", malformedGatewayRecordsFailClosed},
        {"gateway role boundaries", gatewayIsForbiddenForFullTunnelAndBootstrapRecords},
        {"version two gateway rejection", versionTwoRejectsGatewayTagWithoutPayload},
        {"gateway checkpoint storage failure", gatewayCheckpointStorageFailurePreservesPriorObligations},
        {"old versions reject via primary", priorVersionsRejectViaPrimaryFlag},
        {"via-primary LAN roundtrip", viaPrimaryLanRoundTripsAndRemainsGenerationBound},
        {"block-only bootstrap checkpoints", blockOnlyBootstrapCheckpointsRoundTripWithoutUnderlay},
        {"via-primary role and state boundaries", viaPrimaryFullTunnelAndInvalidBootstrapStatesFailClosed},
        {"versioned corruption", malformedVersionedRecordsFailClosed},
        {"legacy strictness", legacyTagsAndTrailingContentRemainStrict},
        {"LAN generation", lanGenerationChangesCannotReplaceDurableEvidence},
        {"bootstrap storage failure", lockedBootstrapFileFailsClosedWithoutLosingEvidence},
        {"legs", legsAreIndependentAndBounded},
        {"renamed leg", renamedLegIsRejected},
        {"legacy layout", legacySingleLegLayoutFailsClosed},
        {"case variants", caseVariantJournalNamesAreNotTreatedAsAbsent},
        {"foreign clear", clearRefusesEvidenceThatIsNotItsOwn},
        {"unpublished temporary", anUnpublishedTemporaryDoesNotBlockTheJournal},
        {"read sharing and bounded scanner retry", harmlessReadersAndTransientScannerDoNotBreakJournalLoad},
        {"corruption", corruptionFailsClosedAndIsPreserved},
        {"invalid state", invalidStateCannotReplaceDurableEvidence},
        {"clear", clearIsDurableAndIdempotent},
        {"post-delete bounded strict proof", postDeleteProofRequiresTwoStrictSnapshotsAndKeepsAllDebt},
        {"empty proof waits only on transient failure", emptyProofBacksOffOnlyForTransientFailureAndRetainsTwoSnapshots},
        {"mutation bounded strict read", mutationReadIsBoundedAndReturnsOnlyFreshValidatedState},
        {"mutation decisive native diagnostics", mutationDiagnosticsRetainOnlyTheDecisiveAttempt},
        {"clear preserves target with corrupt sibling", clearPreservesTargetWhenSiblingIsCorrupt},
        {"clear absent target validates siblings", clearAbsentTargetStillValidatesSiblings},
        {"clear exact expected checkpoint", clearRequiresTheExactExpectedDurableRecord},
        {"clear replacement under journal lock", clearChecksReplacementAfterAcquiringTheJournalLock},
        {"concurrency", concurrentSavesCannotCreateTornRecord},
        {"configuration", configurationIsBounded},
        {"bypass Created receipt durability", bypassReceiptsRoundTripCompareAndSwapAndRejectCorruption},
    };

    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size()
              << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}

#endif
