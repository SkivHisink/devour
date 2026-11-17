#include "agent/windows/WindowsWireGuardNetworkJournal.h"
#include "agent/windows/WindowsWireGuardSessionJournal.h"
#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"
#include "agent/windows/WindowsStandbyRollbackCleanup.h"
#include "FrozenWindowsSessionJournalV1Reader.h"

#ifdef _WIN32

#include "profile/OpenSslCrypto.h"

#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using devour::agent::LocalAgentConnectionState;
using devour::agent::WindowsLanUnderlayRoute;
using devour::agent::WindowsWfpGuardFilterRole;
using devour::agent::WindowsWfpGuardTunnel;
using devour::agent::WindowsWireGuardAdapterError;
using devour::agent::WindowsWireGuardConnectionState;
using devour::agent::WindowsWireGuardNetworkJournal;
using devour::agent::WindowsWireGuardNetworkJournalError;
using devour::agent::WindowsWireGuardNetworkJournalRecord;
using devour::agent::WindowsWireGuardNetworkPlanRole;
using devour::agent::WindowsWireGuardSessionError;
using devour::agent::WindowsWireGuardSessionJournal;
using devour::agent::WindowsWireGuardSessionJournalError;
using devour::agent::WindowsWireGuardSessionJournalPhase;
using devour::agent::WindowsWireGuardSessionJournalRecord;
using devour::agent::WindowsWireGuardSessionOperation;
using devour::agent::WindowsWireGuardSessionSelection;
using devour::agent::WireGuardAddressFamily;
using devour::agent::WireGuardEndpoint;
using devour::agent::WireGuardIpAddress;
using devour::agent::WireGuardIpPrefix;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class TemporaryDirectory final {
public:
    TemporaryDirectory()
    {
        std::vector<wchar_t> buffer(32768U, L'\0');
        const DWORD length = GetTempPathW(
            static_cast<DWORD>(buffer.size()), buffer.data());
        if (length == 0U || length >= buffer.size()) {
            throw std::runtime_error("unable to locate temp directory");
        }
        static std::atomic<std::uint64_t> sequence{0U};
        root_ = std::filesystem::path(std::wstring(buffer.data(), length)) /
            ("DevourLegacyStateCompatibilityTests-" +
             std::to_string(GetCurrentProcessId()) + "-" +
             std::to_string(sequence.fetch_add(1U)));
        std::error_code error;
        if (!std::filesystem::create_directories(root_, error) || error) {
            throw std::runtime_error("unable to create temp directory");
        }
    }

    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;

    ~TemporaryDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(root_, ignored);
    }

    [[nodiscard]] const std::filesystem::path& path() const noexcept
    {
        return root_;
    }

private:
    std::filesystem::path root_;
};

[[nodiscard]] std::vector<std::uint8_t> bytesFromHex(
    const std::string_view hex)
{
    std::vector<std::uint8_t> bytes;
    std::uint8_t high = 0U;
    bool haveHigh = false;
    for (const char value : hex) {
        if (value == ' ' || value == '\n' || value == '\r' ||
            value == '\t') {
            continue;
        }
        std::uint8_t nibble = 0U;
        if (value >= '0' && value <= '9') {
            nibble = static_cast<std::uint8_t>(value - '0');
        } else if (value >= 'a' && value <= 'f') {
            nibble = static_cast<std::uint8_t>(value - 'a' + 10);
        } else if (value >= 'A' && value <= 'F') {
            nibble = static_cast<std::uint8_t>(value - 'A' + 10);
        } else {
            throw std::runtime_error("invalid hex fixture");
        }
        if (!haveHigh) {
            high = nibble;
            haveHigh = true;
        } else {
            bytes.push_back(static_cast<std::uint8_t>(
                (high << 4U) | nibble));
            haveHigh = false;
        }
    }
    expect(!haveHigh, "odd-length hex fixture");
    return bytes;
}

template <std::size_t Size>
[[nodiscard]] std::array<std::uint8_t, Size> fixedBytes(
    const std::string_view hex)
{
    const auto bytes = bytesFromHex(hex);
    expect(bytes.size() == Size, "fixture has unexpected size");
    std::array<std::uint8_t, Size> fixed{};
    std::copy(bytes.begin(), bytes.end(), fixed.begin());
    return fixed;
}

[[nodiscard]] std::vector<std::uint8_t> readAll(
    const std::filesystem::path& path)
{
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::runtime_error("unable to open file for reading");
    }
    return {
        std::istreambuf_iterator<char>(input),
        std::istreambuf_iterator<char>()};
}

void writeAll(
    const std::filesystem::path& path,
    const std::span<const std::uint8_t> bytes)
{
    std::error_code error;
    std::filesystem::create_directories(path.parent_path(), error);
    if (error) {
        throw std::runtime_error("unable to create parent directory");
    }
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) {
        throw std::runtime_error("unable to open file for writing");
    }
    output.write(
        reinterpret_cast<const char*>(bytes.data()),
        static_cast<std::streamsize>(bytes.size()));
    if (!output) {
        throw std::runtime_error("unable to write file");
    }
}

[[nodiscard]] std::uint8_t readU8(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset)
{
    expect(offset < bytes.size(), "legacy reader ran past end");
    return bytes[offset++];
}

[[nodiscard]] std::uint16_t readU16(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset)
{
    expect(offset + 2U <= bytes.size(), "legacy reader ran past end");
    const std::uint16_t value = static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(bytes[offset]) << 8U) |
        static_cast<std::uint16_t>(bytes[offset + 1U]));
    offset += 2U;
    return value;
}

[[nodiscard]] std::uint32_t readU32(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset)
{
    expect(offset + 4U <= bytes.size(), "legacy reader ran past end");
    std::uint32_t value = 0U;
    for (std::size_t index = 0U; index < 4U; ++index) {
        value = static_cast<std::uint32_t>(
            (value << 8U) | bytes[offset + index]);
    }
    offset += 4U;
    return value;
}

[[nodiscard]] std::uint64_t readU64(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset)
{
    expect(offset + 8U <= bytes.size(), "legacy reader ran past end");
    std::uint64_t value = 0U;
    for (std::size_t index = 0U; index < 8U; ++index) {
        value = (value << 8U) | bytes[offset + index];
    }
    offset += 8U;
    return value;
}

void requireChecksum(const std::span<const std::uint8_t> bytes)
{
    expect(bytes.size() >= 32U, "fixture too short for checksum");
    const auto content = bytes.first(bytes.size() - 32U);
    const auto expected = bytes.last(32U);
    const std::string_view authenticated(
        reinterpret_cast<const char*>(content.data()), content.size());
    const auto checksum = devour::profile::sha256(authenticated);
    expect(checksum.has_value(), "unable to compute checksum");
    expect(std::equal(expected.begin(), expected.end(), checksum->begin()),
        "fixture checksum mismatch");
}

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

[[nodiscard]] WireGuardIpPrefix prefix(
    const WireGuardIpAddress& address,
    const std::uint8_t length)
{
    return {.address = address, .prefixLength = length};
}

[[nodiscard]] WindowsWireGuardSessionSelection selection()
{
    return {
        .profileId = "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333",
        .manifestVersion = 42U,
        .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    };
}

[[nodiscard]] WindowsWireGuardNetworkJournalRecord fullTunnelRecord(
    const std::uint64_t luid = 7U,
    const std::uint8_t endpointLast = 9U)
{
    WindowsWireGuardNetworkJournalRecord value{
        .interfaceLuid = luid,
        .plan =
            {
                .interfaceAddresses =
                    {prefix(ipv4(10U, 66U, 0U, 2U), 32U)},
                .dnsServers = {ipv4(1U, 1U, 1U, 1U)},
                .mtu = 1280U,
                .endpoint =
                    {
                        .address = ipv4(198U, 51U, 100U, endpointLast),
                        .port = 51820U,
                    },
                .routes =
                    {prefix(ipv4(0U, 0U, 0U, 0U), 0U),
                     prefix(ipv6Zero(), 0U)},
            },
        .snapshot =
            {
                .ipv4Mtu = 1500U,
                .ipv6Mtu = 1500U,
                .dnsServers = {ipv4(9U, 9U, 9U, 9U)},
                .profileDnsServers = {ipv4(149U, 112U, 112U, 112U)},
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

[[nodiscard]] WindowsWireGuardNetworkJournalRecord lanGatewayRecord()
{
    auto value = fullTunnelRecord(8U);
    value.plan.lanOnly = true;
    value.plan.endpointTcp = true;
    value.plan.dnsServers.clear();
    value.plan.routes = {
        prefix(ipv4(192U, 168U, 40U, 0U), 24U),
        prefix(ipv4(172U, 20U, 0U, 0U), 16U),
        prefix(ipv4(10U, 70U, 0U, 0U), 16U),
    };
    value.plan.interfaceAddresses = {
        prefix(ipv4(10U, 66U, 0U, 2U), 30U)};
    value.plan.lanGateway = ipv4(10U, 66U, 0U, 1U);
    value.addressesAdded = value.plan.interfaceAddresses;
    value.routesAdded = value.plan.routes;
    value.dnsChanged = false;
    return value;
}

[[nodiscard]] WindowsLanUnderlayRoute hostRoute(
    const WireGuardEndpoint& endpoint)
{
    return {
        .interfaceLuid = 43U,
        .destination = endpoint.address,
        .source = ipv4(192U, 168U, 1U, 23U),
        .nextHop = ipv4(192U, 168U, 1U, 1U),
        .metric = 17U,
    };
}

[[nodiscard]] WindowsWireGuardNetworkJournalRecord standbyRecord()
{
    auto value = fullTunnelRecord(9U, 10U);
    value.plan.role = WindowsWireGuardNetworkPlanRole::Standby;
    value.plan.endpointOnly = true;
    value.plan.physicalHostRoute = hostRoute(value.plan.endpoint);
    value.addressesAdded.clear();
    value.routesAdded.clear();
    value.ipv4MtuChanged = false;
    value.ipv6MtuChanged = false;
    value.dnsChanged = false;
    value.committed = false;
    value.physicalHostRouteAdded = true;
    return value;
}

[[nodiscard]] WireGuardEndpoint ipv4Endpoint(
    const std::uint8_t last = 9U)
{
    return {.address = ipv4(198U, 51U, 100U, last), .port = 51820U};
}

[[nodiscard]] const std::vector<std::uint8_t>& frozenSessionV1Bytes()
{
    static const auto bytes = bytesFromHex(
        "52425353303030310102020000000000000000000000002a0034002400240024"
        "636f6e6e6563742d73657373696f6e3a31313131313131312d313131312d3431"
        "31312d383131312d31313131313131313131313132323232323232322d323232"
        "322d343232322d383232322d3232323232323232323232323333333333333333"
        "2d333333332d343333332d383333332d33333333333333333333333361616161"
        "616161612d616161612d346161612d386161612d616161616161616161616161"
        "d29ba4170409b0b11b8aca78095f8db21633bef99148dd43907f91aafe82981a");
    return bytes;
}

[[nodiscard]] const std::vector<std::uint8_t>& frozenNetworkV1Bytes()
{
    static const auto bytes = bytesFromHex(
        "5242574e3030303100000000000000071f0000000500ca6c04c6336409000000"
        "00000000000000000001000005dc01000005dc0101020102010100040a420002"
        "0000000000000000000000002004010101010000000000000000000000000400"
        "0000000000000000000000000000000006000000000000000000000000000000"
        "0000040a42000200000000000000000000000020040000000000000000000000"
        "0000000000000600000000000000000000000000000000000409090909000000"
        "0000000000000000000495707070000000000000000000000000b1dec78d4a86"
        "32645531273ab09744e5f4dbeaf89f42af661798e7c0ca0b009c");
    return bytes;
}

[[nodiscard]] const std::vector<std::uint8_t>& frozenNetworkV3GatewayBytes()
{
    static const auto bytes = bytesFromHex(
        "5242574e303030330000000000000008171300000500ca6c04c6336409000000"
        "00000000000000000001000005dc01000005dc0100030103010100040a420002"
        "0000000000000000000000001e04c0a828000000000000000000000000001804"
        "ac14000000000000000000000000000010040a46000000000000000000000000"
        "000010040a4200020000000000000000000000001e04c0a82800000000000000"
        "0000000000001804ac14000000000000000000000000000010040a4600000000"
        "0000000000000000000010040909090900000000000000000000000004957070"
        "70000000000000000000000000040a420001000000000000000000000000697e"
        "6df7da189de247f0d0acfa376c2952dbdb1ad48935c2e07fbeb90cc7018e");
    return bytes;
}

using LegacySessionV1Record = devour::test::FrozenSessionJournalV1Record;

[[nodiscard]] LegacySessionV1Record legacyReadSessionV1(
    const std::span<const std::uint8_t> bytes)
{
    const auto record = devour::test::frozenReadSessionJournalV1(bytes);
    expect(record.has_value(), "frozen 0.3.45 session reader rejected record");
    return *record;
}

[[nodiscard]] WireGuardIpAddress legacyReadAddress(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset)
{
    WireGuardIpAddress address;
    address.family =
        static_cast<WireGuardAddressFamily>(readU8(bytes, offset));
    expect(offset + address.bytes.size() <= bytes.size(),
        "legacy address ran past end");
    std::copy_n(
        bytes.begin() + offset, address.bytes.size(), address.bytes.begin());
    offset += address.bytes.size();
    return address;
}

[[nodiscard]] WireGuardIpPrefix legacyReadPrefix(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset)
{
    auto address = legacyReadAddress(bytes, offset);
    return {.address = address, .prefixLength = readU8(bytes, offset)};
}

void legacySkipRoute(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset)
{
    static_cast<void>(readU64(bytes, offset));
    static_cast<void>(legacyReadAddress(bytes, offset));
    static_cast<void>(legacyReadAddress(bytes, offset));
    static_cast<void>(legacyReadAddress(bytes, offset));
    static_cast<void>(readU32(bytes, offset));
}

struct LegacyNetworkRecord {
    std::string magic;
    std::uint64_t interfaceLuid{0U};
    std::uint8_t flags{0U};
    std::uint8_t planFlags{0U};
    std::uint8_t role{0U};
    std::uint16_t mtu{0U};
    std::uint16_t endpointPort{0U};
    std::array<std::uint8_t, 8U> counts{};
    bool lanGatewayPresent{false};
};

[[nodiscard]] std::optional<LegacyNetworkRecord>
legacyReadNetworkV3OrOlder(const std::span<const std::uint8_t> bytes)
{
    if (bytes.size() < 40U) {
        return std::nullopt;
    }
    requireChecksum(bytes);
    const auto content = bytes.first(bytes.size() - 32U);
    const std::string magic(
        reinterpret_cast<const char*>(content.data()), 8U);
    if (magic != "RBWN0001" && magic != "RBWN0002" &&
        magic != "RBWN0003") {
        return std::nullopt;
    }

    std::size_t offset = 8U;
    LegacyNetworkRecord record;
    record.magic = magic;
    record.interfaceLuid = readU64(content, offset);
    record.flags = readU8(content, offset);
    record.planFlags = readU8(content, offset);
    record.role = readU8(content, offset);
    const auto reserved = readU8(content, offset);
    if (record.role != 0U || reserved != 0U) {
        return std::nullopt;
    }
    record.mtu = readU16(content, offset);
    record.endpointPort = readU16(content, offset);
    static_cast<void>(legacyReadAddress(content, offset));
    const auto ipv4MtuPresent = readU8(content, offset);
    if (ipv4MtuPresent != 0U) {
        static_cast<void>(readU32(content, offset));
    }
    const auto ipv6MtuPresent = readU8(content, offset);
    if (ipv6MtuPresent != 0U) {
        static_cast<void>(readU32(content, offset));
    }
    for (auto& count : record.counts) {
        count = readU8(content, offset);
    }
    for (std::uint8_t index = 0U; index < record.counts[0]; ++index) {
        static_cast<void>(legacyReadPrefix(content, offset));
    }
    for (std::uint8_t index = 0U; index < record.counts[1]; ++index) {
        static_cast<void>(legacyReadAddress(content, offset));
    }
    for (std::uint8_t index = 0U; index < record.counts[2]; ++index) {
        static_cast<void>(legacyReadPrefix(content, offset));
    }
    for (std::uint8_t index = 0U; index < record.counts[3]; ++index) {
        static_cast<void>(legacyReadPrefix(content, offset));
    }
    for (std::uint8_t index = 0U; index < record.counts[4]; ++index) {
        static_cast<void>(legacyReadPrefix(content, offset));
    }
    for (std::uint8_t index = 0U; index < record.counts[5]; ++index) {
        static_cast<void>(legacyReadAddress(content, offset));
    }
    for (std::uint8_t index = 0U; index < record.counts[6]; ++index) {
        static_cast<void>(legacyReadAddress(content, offset));
    }
    if ((record.planFlags & 8U) != 0U) {
        legacySkipRoute(content, offset);
    }
    if ((record.planFlags & 16U) != 0U) {
        static_cast<void>(legacyReadAddress(content, offset));
        record.lanGatewayPresent = true;
    }
    if (magic == "RBWN0001" && record.planFlags != 0U) {
        return std::nullopt;
    }
    expect(offset == content.size(), "legacy network trailing bytes");
    return record;
}

[[nodiscard]] bool legacyOwnsGuardTagV2(
    const std::span<const std::uint8_t> tag) noexcept
{
    return tag.size() == 36U && tag[0] == 'R' && tag[1] == 'B' &&
        tag[2] == 'W' && tag[3] == 'G' && tag[4] == 2U &&
        tag[5] < 10U;
}

[[nodiscard]] const std::array<std::uint8_t, 36U>&
frozenTunnelPermitTagV2()
{
    static const auto bytes = fixedBytes<36U>(
        "524257470200040107000000000000006ccac633640900000000000000000000"
        "00000000");
    return bytes;
}

void currentReadersAcceptFrozenDurableFixtures()
{
    requireChecksum(frozenSessionV1Bytes());
    requireChecksum(frozenNetworkV1Bytes());
    requireChecksum(frozenNetworkV3GatewayBytes());

    TemporaryDirectory sessionRoot;
    WindowsWireGuardSessionJournal sessionJournal(sessionRoot.path());
    writeAll(sessionJournal.journalPath(), frozenSessionV1Bytes());
    const auto sessionLoad = sessionJournal.load();
    expect(sessionLoad.loaded(),
        "current session reader rejected frozen RBSS0001");
    expect(
        sessionLoad.record->operation == WindowsWireGuardSessionOperation::Connect,
        "current session operation changed");
    expect(
        sessionLoad.record->phase == WindowsWireGuardSessionJournalPhase::Applied,
        "current session phase changed");
    expect(
        sessionLoad.record->state == WindowsWireGuardConnectionState::Connected,
        "current session state changed");
    expect(sessionLoad.record->selection == selection(),
        "current session selection changed");

    TemporaryDirectory networkRoot;
    WindowsWireGuardNetworkJournal networkJournal(networkRoot.path());
    writeAll(networkJournal.journalPath(7U), frozenNetworkV1Bytes());
    writeAll(networkJournal.journalPath(8U), frozenNetworkV3GatewayBytes());
    const auto networkLoad = networkJournal.load();
    expect(networkLoad.loaded(),
        "current network reader rejected frozen records");
    expect(networkLoad.records.size() == 2U,
        "current network reader returned wrong record count");
    expect(networkLoad.records[0] == fullTunnelRecord(),
        "current network reader changed RBWN0001 meaning");
    expect(networkLoad.records[1] == lanGatewayRecord(),
        "current network reader changed RBWN0003 meaning");
}

void independentLegacyReadersAcceptFrozenDurableFixtures()
{
    const auto session = legacyReadSessionV1(frozenSessionV1Bytes());
    expect(
        session.operation == 1U && session.phase == 2U &&
            session.state == 2U,
        "legacy session frozen state changed");
    expect(session.result == 0U && session.adapterError == 0U,
        "legacy session frozen success fields changed");
    expect(session.manifestVersion == 42U,
        "legacy session manifest version changed");
    expect(
        session.idempotencyKey ==
            "connect-session:11111111-1111-4111-8111-111111111111",
        "legacy session idempotency key changed");
    expect(
        session.profileId == selection().profileId &&
            session.deviceId == selection().deviceId &&
            session.candidateId == selection().candidateId,
        "legacy session selection changed");

    const auto networkV1 =
        legacyReadNetworkV3OrOlder(frozenNetworkV1Bytes());
    expect(networkV1.has_value(),
        "legacy reader rejected frozen RBWN0001");
    expect(
        networkV1->magic == "RBWN0001" && networkV1->interfaceLuid == 7U,
        "legacy RBWN0001 identity changed");
    expect(networkV1->flags == 31U && networkV1->planFlags == 0U,
        "legacy RBWN0001 flags changed");
    expect(
        networkV1->counts[0] == 1U && networkV1->counts[2] == 2U &&
            networkV1->counts[5] == 1U && networkV1->counts[6] == 1U,
        "legacy RBWN0001 counts changed");

    const auto networkV3 =
        legacyReadNetworkV3OrOlder(frozenNetworkV3GatewayBytes());
    expect(networkV3.has_value(),
        "legacy reader rejected frozen RBWN0003");
    expect(
        networkV3->magic == "RBWN0003" && networkV3->interfaceLuid == 8U,
        "legacy RBWN0003 identity changed");
    expect(networkV3->flags == 23U && networkV3->planFlags == 19U,
        "legacy RBWN0003 flags changed");
    expect(
        networkV3->counts[0] == 1U && networkV3->counts[2] == 3U &&
            networkV3->counts[5] == 1U && networkV3->counts[6] == 1U,
        "legacy RBWN0003 counts changed");
    expect(networkV3->lanGatewayPresent,
        "legacy RBWN0003 gateway payload missing");
}

void stableCurrentWritersStayReadableByLegacyReaders()
{
    TemporaryDirectory sessionRoot;
    WindowsWireGuardSessionJournal sessionJournal(sessionRoot.path());
    const std::string key =
        "connect-session:44444444-4444-4444-8444-444444444444";
    expect(
        sessionJournal.prepare(
            WindowsWireGuardSessionOperation::Connect, key, selection()) ==
            WindowsWireGuardSessionJournalError::None,
        "current session writer failed to prepare");
    expect(
        sessionJournal.markApplied(
            key,
            WindowsWireGuardSessionError::None,
            WindowsWireGuardAdapterError::None,
            LocalAgentConnectionState::Connected) ==
            WindowsWireGuardSessionJournalError::None,
        "current session writer failed to mark applied");
    const auto writtenSession =
        legacyReadSessionV1(readAll(sessionJournal.journalPath()));
    expect(
        writtenSession.idempotencyKey == key &&
            writtenSession.profileId == selection().profileId,
        "legacy session reader rejected current stable writer shape");

    TemporaryDirectory networkRoot;
    WindowsWireGuardNetworkJournal networkJournal(networkRoot.path());
    expect(
        networkJournal.save(lanGatewayRecord()) ==
            WindowsWireGuardNetworkJournalError::None,
        "current network writer failed to save RBWN0003-compatible record");
    const auto writtenNetwork = readAll(networkJournal.journalPath(8U));
    const auto legacyNetwork = legacyReadNetworkV3OrOlder(writtenNetwork);
    expect(legacyNetwork.has_value(),
        "legacy reader rejected current RBWN0003 writer shape");
    expect(
        legacyNetwork->magic == "RBWN0003" && legacyNetwork->role == 0U &&
            legacyNetwork->lanGatewayPresent,
        "current stable network writer shape changed");
}

struct FileRollbackFixture {
    TemporaryDirectory root;
    WindowsWireGuardSessionJournal session{root.path()};
    WindowsWireGuardNetworkJournal network{root.path()};
    devour::agent::WindowsWireGuardStandbyJournal standby{root.path()};
    const std::string key{
        "promote-standby:44444444-4444-4444-8444-444444444444"};
    bool nativeCleaned{false};
    bool allowNativeCleanup{true};
    bool allowWfpCleanup{true};
    bool normalizeObserved{false};
    bool wfpRemoved{false};
    WindowsWireGuardNetworkJournalRecord promotedNetworkRecord;

    FileRollbackFixture()
    {
        using devour::agent::WindowsWireGuardStandbyJournalError;
        auto promoted = selection();
        promoted.candidateId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        const devour::agent::LocalAgentTunnelIdentity active{
            .selection = selection(), .generation = 1U, .interfaceId = 7U};
        const devour::agent::LocalAgentTunnelIdentity reserve{
            .selection = promoted, .generation = 2U, .interfaceId = 9U};
        const std::string prepareKey{
            "prepare-standby:44444444-4444-4444-8444-444444444444"};
        auto preparing = reserve;
        preparing.interfaceId = 0U;
        expect(standby.prepareReserve(prepareKey, preparing) ==
                WindowsWireGuardStandbyJournalError::None &&
                standby.markReserveReady(prepareKey, reserve) ==
                    WindowsWireGuardStandbyJournalError::None &&
                standby.preparePromotion(key, active, reserve) ==
                    WindowsWireGuardStandbyJournalError::None &&
                standby.markFreshnessVerified(key) ==
                    WindowsWireGuardStandbyJournalError::None &&
                standby.markOldSuspended(key) ==
                    WindowsWireGuardStandbyJournalError::None &&
                standby.markReserveCommitted(key) ==
                    WindowsWireGuardStandbyJournalError::None &&
                standby.markActivePublished(key) ==
                    WindowsWireGuardStandbyJournalError::None &&
                standby.markOldDestroyed(key) ==
                    WindowsWireGuardStandbyJournalError::None &&
                standby.markAcknowledged(key) ==
                    WindowsWireGuardStandbyJournalError::None,
            "unable to write the actual promoted standby WAL");
        auto promotedNetwork = fullTunnelRecord(9U, 10U);
        promotedNetwork.plan.physicalHostRoute =
            hostRoute(promotedNetwork.plan.endpoint);
        promotedNetwork.physicalHostRouteAdded = true;
        promotedNetworkRecord = promotedNetwork;
        expect(network.save(promotedNetwork) ==
                WindowsWireGuardNetworkJournalError::None,
            "unable to write the actual extended network journal");
        expect(session.mirrorPromotedActive(key, promoted) ==
                WindowsWireGuardSessionJournalError::None,
            "unable to write the actual promotion session mirror");
    }

    [[nodiscard]] devour::agent::WindowsStandbyRollbackCleanupDependencies
    dependencies()
    {
        return {
            .requireWireGuardRecovery = true,
            .environmentReady = [] { return true; },
            .wireGuardAvailable = [] { return true; },
            .recoverWireGuard = [this] {
                if (!allowNativeCleanup ||
                    network.clear(promotedNetworkRecord) !=
                        WindowsWireGuardNetworkJournalError::None) {
                    return devour::agent::WindowsWireGuardAdapterResult{
                        .error = WindowsWireGuardAdapterError::CleanupFailure};
                }
                nativeCleaned = true;
                return devour::agent::WindowsWireGuardAdapterResult{};
            },
            .loadStandbyJournal = [this] { return standby.load(); },
            .finalizeStandbyJournal = [this] {
                return standby.markRecoveredAfterCleanup();
            },
            .loadNetworkJournal = [this] { return network.load(); },
            .loadSessionJournal = [this] { return session.load(); },
            .markSessionRecovered = [this](const std::string& value) {
                return session.markRecovered(value);
            },
            .markSessionAcknowledged = [this](const std::string& value) {
                return session.markAcknowledged(value);
            },
            .normalizeSessionForRollback = [this](const std::string& value) {
                const auto networkState = network.load();
                expect(nativeCleaned && networkState.loaded() &&
                        networkState.records.empty(),
                    "normalization ran before native/network cleanup proof");
                const auto receipt = session.load();
                expect(receipt.loaded() && receipt.record->phase ==
                        WindowsWireGuardSessionJournalPhase::Acknowledged &&
                        receipt.record->state ==
                            WindowsWireGuardConnectionState::Disconnected,
                    "normalization ran before recovered/acknowledged receipt");
                normalizeObserved = true;
                return session.normalizeRecoveredForRollback(value);
            },
            .recoverChildBackends = {[]{return true;},[]{return true;},[]{return true;}},
            .confirmAllNetworkJournalsEmpty = [this] {
                return devour::agent::confirmEmptyWindowsRollbackNetworkJournals(
                    root.path());
            },
            .removeOwnedWfpPolicy = [this] {
                expect(normalizeObserved &&
                        devour::test::frozenSessionJournalV1Readable(
                            readAll(session.journalPath())),
                    "WFP removal ran before a frozen-reader-compatible receipt");
                wfpRemoved = allowWfpCleanup;
                return allowWfpCleanup;
            },
        };
    }
};

void promotedFileReceiptCleanupIsReadableByFrozenLegacyReader()
{
    FileRollbackFixture fixture;
    expect(!devour::test::frozenSessionJournalV1Readable(
            readAll(fixture.session.journalPath())),
        "frozen reader accepted the old-incompatible promotion key");

    const auto result = devour::agent::prepareWindowsStandbyRollbackState(
        fixture.dependencies());

    expect(result.succeeded() && result.adapterRecovered &&
            result.legacySessionAcknowledged && result.legacySessionNormalized &&
            result.wfpOwnedPolicyRemoved && result.standbyJournalFinalized,
        "real promotion receipt cleanup did not complete every stage");
    const auto legacy = legacyReadSessionV1(
        readAll(fixture.session.journalPath()));
    expect(legacy.operation == 1U && legacy.phase == 4U && legacy.state == 1U &&
            legacy.adapterError == 0U &&
            legacy.idempotencyKey.starts_with("connect-session:") &&
            legacy.candidateId == "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "normalization lost the completed promoted selection receipt");
    expect(fixture.network.load().records.empty() &&
            fixture.standby.load().error ==
                devour::agent::WindowsWireGuardStandbyJournalError::NotFound,
        "successful rollback retained extended network or standby obligations");
    const auto completedBytes = readAll(fixture.session.journalPath());
    expect(devour::agent::prepareWindowsStandbyRollbackState(
                fixture.dependencies()).succeeded() &&
            readAll(fixture.session.journalPath()) == completedBytes,
        "retry changed a completed legacy-compatible recovery receipt");
}

void failedNativeCleanupKeepsPromotionReceiptAndProtection()
{
    FileRollbackFixture fixture;
    fixture.allowNativeCleanup = false;
    const auto before = readAll(fixture.session.journalPath());

    const auto result = devour::agent::prepareWindowsStandbyRollbackState(
        fixture.dependencies());

    expect(result.error ==
            devour::agent::WindowsStandbyRollbackCleanupError::AdapterRecoveryFailure &&
            !fixture.normalizeObserved && !fixture.wfpRemoved &&
            readAll(fixture.session.journalPath()) == before &&
            fixture.standby.load().loaded(),
        "failed cleanup normalized the live receipt or removed protection/WAL");
}

void failedWfpCleanupRetainsWalAndRetriesNormalizedFileReceipt()
{
    FileRollbackFixture fixture;
    fixture.allowWfpCleanup = false;

    const auto failed = devour::agent::prepareWindowsStandbyRollbackState(
        fixture.dependencies());

    expect(failed.error ==
            devour::agent::WindowsStandbyRollbackCleanupError::WfpCleanupFailure &&
            failed.legacySessionNormalized && !failed.standbyJournalFinalized &&
            fixture.standby.load().loaded() &&
            devour::test::frozenSessionJournalV1Readable(
                readAll(fixture.session.journalPath())),
        "WFP failure lost the remaining cleanup obligation or recovery receipt");
    fixture.allowWfpCleanup = true;
    expect(devour::agent::prepareWindowsStandbyRollbackState(
                fixture.dependencies()).succeeded(),
        "retry failed after the promotion receipt was already normalized");
}

void normalizationRequiresCompletedRecoveryAndRetainsFileOnFailure()
{
    FileRollbackFixture fixture;
    auto unchanged = readAll(fixture.session.journalPath());
    expect(fixture.session.normalizeRecoveredForRollback(fixture.key) ==
                WindowsWireGuardSessionJournalError::InvalidTransition &&
            readAll(fixture.session.journalPath()) == unchanged,
        "live promotion receipt was normalized before recovery");
    expect(fixture.session.markRecovered(fixture.key) ==
            WindowsWireGuardSessionJournalError::None,
        "unable to recover promotion receipt");
    unchanged = readAll(fixture.session.journalPath());
    expect(!devour::test::frozenSessionJournalV1Readable(unchanged) &&
            fixture.session.normalizeRecoveredForRollback(fixture.key) ==
                WindowsWireGuardSessionJournalError::InvalidTransition &&
            readAll(fixture.session.journalPath()) == unchanged,
        "unacknowledged promotion receipt was normalized or accepted by old reader");
    expect(fixture.session.markAcknowledged(fixture.key) ==
            WindowsWireGuardSessionJournalError::None,
        "unable to acknowledge recovery receipt");
    unchanged = readAll(fixture.session.journalPath());
    expect(!devour::test::frozenSessionJournalV1Readable(unchanged),
        "old reader accepted an acknowledged promotion key");
    expect(fixture.session.normalizeRecoveredForRollback("promote-standby:wrong") ==
                WindowsWireGuardSessionJournalError::Conflict &&
            readAll(fixture.session.journalPath()) == unchanged,
        "normalization ignored an operation identity conflict");
    const HANDLE lock = CreateFileW(fixture.session.journalPath().c_str(),
        GENERIC_READ, 0U, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(lock != INVALID_HANDLE_VALUE, "unable to lock the recovery receipt");
    const auto blocked = fixture.session.normalizeRecoveredForRollback(fixture.key);
    CloseHandle(lock);
    expect(blocked == WindowsWireGuardSessionJournalError::StorageFailure &&
            readAll(fixture.session.journalPath()) == unchanged,
        "normalization storage failure changed the recovery receipt");
    expect(fixture.session.normalizeRecoveredForRollback(fixture.key) ==
                WindowsWireGuardSessionJournalError::None &&
            devour::test::frozenSessionJournalV1Readable(
                readAll(fixture.session.journalPath())),
        "normalization retry did not produce a legacy-readable receipt");
}

void frozenLegacyReaderRejectsInvalidKeysAndOutcomesInEveryPhase()
{
    const auto reseal = [](std::vector<std::uint8_t>& bytes) {
        const auto checksum = devour::profile::sha256(std::string_view(
            reinterpret_cast<const char*>(bytes.data()), bytes.size() - 32U));
        expect(checksum.has_value(), "unable to reseal the test record");
        std::copy(checksum->begin(), checksum->end(), bytes.end() - 32U);
    };
    for (std::uint8_t phase = 1U; phase <= 4U; ++phase) {
        auto bytes = frozenSessionV1Bytes();
        bytes[9U] = phase;
        bytes[10U] = phase == 2U ? 2U : 1U;
        bytes[11U] = phase == 1U ? 1U : phase == 3U ? 2U : 0U;
        reseal(bytes);
        expect(devour::test::frozenSessionJournalV1Readable(bytes),
            "frozen reader rejected a valid baseline phase");
        bytes[32U] = 'p';
        reseal(bytes);
        expect(!devour::test::frozenSessionJournalV1Readable(bytes),
            "frozen reader skipped idempotency-key validation for a phase");
    }
    for (const auto [offset, value] :
        std::array<std::pair<std::size_t, std::uint8_t>, 6U>{
            {{8U, 4U}, {9U, 5U}, {10U, 4U}, {11U, 17U}, {12U, 13U}, {13U, 1U}}}) {
        auto bytes = frozenSessionV1Bytes();
        bytes[offset] = value;
        reseal(bytes);
        expect(!devour::test::frozenSessionJournalV1Readable(bytes),
            "frozen reader accepted an unknown enum or reserved field");
    }
    auto bytes = frozenSessionV1Bytes();
    bytes[12U] = 11U;
    reseal(bytes);
    expect(!devour::test::frozenSessionJournalV1Readable(bytes),
        "frozen reader accepted successful connect with an adapter failure");
}

void acknowledgedFailedDisconnectCompletesAfterCleanupProof()
{
    TemporaryDirectory root;
    WindowsWireGuardSessionJournal journal(root.path());
    const std::string connectKey{
        "connect-session:11111111-1111-4111-8111-111111111111"};
    const std::string stopKey{
        "disconnect-session:11111111-1111-4111-8111-111111111111"};
    expect(journal.prepare(WindowsWireGuardSessionOperation::Connect,
                connectKey, selection()) == WindowsWireGuardSessionJournalError::None &&
            journal.markApplied(connectKey, WindowsWireGuardSessionError::None,
                WindowsWireGuardAdapterError::None,
                WindowsWireGuardConnectionState::Connected) ==
                    WindowsWireGuardSessionJournalError::None &&
            journal.markAcknowledged(connectKey) ==
                WindowsWireGuardSessionJournalError::None &&
            journal.prepare(WindowsWireGuardSessionOperation::Disconnect,
                stopKey, selection()) == WindowsWireGuardSessionJournalError::None &&
            journal.markApplied(stopKey, WindowsWireGuardSessionError::CleanupFailure,
                WindowsWireGuardAdapterError::CleanupFailure,
                WindowsWireGuardConnectionState::CleanupRequired) ==
                    WindowsWireGuardSessionJournalError::None &&
            journal.markAcknowledged(stopKey) ==
                WindowsWireGuardSessionJournalError::None,
        "unable to persist an acknowledged failed Stop receipt");
    expect(journal.markRecovered(stopKey) ==
                WindowsWireGuardSessionJournalError::None &&
            journal.markAcknowledged(stopKey) ==
                WindowsWireGuardSessionJournalError::None,
        "cleanup proof did not complete the acknowledged Stop");
    const auto legacy = legacyReadSessionV1(readAll(journal.journalPath()));
    expect(legacy.operation == 2U && legacy.phase == 4U && legacy.state == 1U &&
            legacy.result == 0U && legacy.adapterError == 0U &&
            legacy.idempotencyKey == stopKey,
        "recovered Stop retained its cached cleanup-failed outcome");
    const auto completed = readAll(journal.journalPath());
    expect(journal.markRecovered(stopKey) ==
                WindowsWireGuardSessionJournalError::None &&
            readAll(journal.journalPath()) == completed,
        "completed Stop receipt changed on an idempotent recovery retry");
}

void extendedNetworkV4IsRejectedByLegacyReader()
{
    TemporaryDirectory temporary;
    WindowsWireGuardNetworkJournal journal(temporary.path());
    expect(
        journal.save(standbyRecord()) == WindowsWireGuardNetworkJournalError::None,
        "current writer failed to save RBWN0004 standby record");
    const auto written = readAll(journal.journalPath(9U));
    expect(!legacyReadNetworkV3OrOlder(written).has_value(),
        "legacy reader unexpectedly accepted RBWN0004 standby record");

    const auto currentLoad = journal.load();
    expect(
        currentLoad.loaded() && currentLoad.records.size() == 1U,
        "current reader rejected RBWN0004 standby record");
    expect(currentLoad.records[0] == standbyRecord(),
        "current RBWN0004 standby record changed meaning");
}

void wfpLegacyOwnershipTagsAndFilterKeysAreFrozen()
{
    const auto tunnelIdentity =
        fixedBytes<16U>("0700000000000000a4b652bc1ed125d0");
    const auto endpointIdentity =
        fixedBytes<16U>("0700000000000000a1abc5b6a9885446");
    const auto blockIdentity =
        fixedBytes<16U>("11f3a3894079624599d35106776ae51e");
    const auto lanBlockIdentity =
        fixedBytes<16U>("00000000000000004c4e0d100a280000");
    const auto bypassPermitIdentity =
        fixedBytes<16U>("070000000000000042500e1808080400");
    const auto tunnelTag = bytesFromHex(
        "524257470200040107000000000000006ccac633640900000000000000000000"
        "00000000");
    const auto endpointTag = bytesFromHex(
        "524257470202040107000000000000006ccac633640900000000000000000000"
        "00000000");
    const auto blockTag = bytesFromHex(
        "5242574702080400000000000000000000000000000000000000000000000000"
        "00000000");
    const auto lanBlockTag = bytesFromHex(
        "52425747030d0402000000000000000000000000000000000000000000000000"
        "000010000a280000");

    const WindowsWfpGuardTunnel tunnel{
        .interfaceLuid = 7U,
        .endpoint = ipv4Endpoint(),
        .bypassRoutes = {prefix(ipv4(8U, 8U, 4U, 0U), 24U)},
    };
    const WindowsWfpGuardTunnel lan{
        .interfaceLuid = 8U,
        .endpoint = ipv4Endpoint(10U),
        .lanRoutes = {prefix(ipv4(10U, 40U, 0U, 0U), 16U)},
        .endpointTcp = true,
    };
    const auto desired = devour::agent::makeWindowsWfpGuardDesiredState(
        std::array<WindowsWfpGuardTunnel, 2U>{tunnel, lan});
    expect(desired.has_value(), "current WFP fixture was rejected");

    bool sawTunnel = false;
    bool sawEndpoint = false;
    bool sawBlock = false;
    bool sawLanBlock = false;
    bool sawBypassPermit = false;
    for (const auto& filter : desired->filters) {
        const auto identity =
            devour::agent::windowsWfpGuardFilterIdentity(filter);
        const auto endpointForTag =
            filter.scopeLuid == tunnel.interfaceLuid
                ? tunnel.endpoint
                : filter.scopeLuid == lan.interfaceLuid
                    ? lan.endpoint
                    : WireGuardEndpoint{};
        const auto tag =
            devour::agent::windowsWfpGuardOwnershipTagBytes(
                filter,
                endpointForTag);
        if (filter.role == WindowsWfpGuardFilterRole::TunnelIpv4 &&
            filter.scopeLuid == 7U) {
            expect(identity == tunnelIdentity, "tunnel permit key changed");
            expect(tag == tunnelTag, "tunnel permit tag changed");
            expect(devour::agent::windowsWfpGuardOwnsTag(tag),
                "current codec rejected tunnel permit tag");
            expect(legacyOwnsGuardTagV2(tag),
                "legacy reader rejected tunnel permit tag");
            sawTunnel = true;
        } else if (
            filter.role == WindowsWfpGuardFilterRole::EndpointIpv4 &&
            filter.scopeLuid == 7U) {
            expect(identity == endpointIdentity, "endpoint permit key changed");
            expect(tag == endpointTag, "endpoint permit tag changed");
            expect(devour::agent::windowsWfpGuardOwnsTag(tag),
                "current codec rejected endpoint permit tag");
            expect(legacyOwnsGuardTagV2(tag),
                "legacy reader rejected endpoint permit tag");
            sawEndpoint = true;
        } else if (filter.role == WindowsWfpGuardFilterRole::BlockIpv4) {
            expect(identity == blockIdentity, "global block key changed");
            expect(tag == blockTag, "global block tag changed");
            expect(devour::agent::windowsWfpGuardOwnsTag(tag),
                "current codec rejected global block tag");
            expect(legacyOwnsGuardTagV2(tag),
                "legacy reader rejected global block tag");
            sawBlock = true;
        } else if (
            filter.role == WindowsWfpGuardFilterRole::LanBlockIpv4) {
            expect(identity == lanBlockIdentity,
                "LAN block prefix key changed");
            expect(tag == lanBlockTag, "LAN block tag changed");
            expect(devour::agent::windowsWfpGuardOwnsTag(tag),
                "current codec rejected LAN block tag");
            expect(!legacyOwnsGuardTagV2(tag),
                "legacy V2 reader accepted a schema-3 tag");
            sawLanBlock = true;
        } else if (
            filter.role == WindowsWfpGuardFilterRole::BypassPermitIpv4 &&
            filter.scopeLuid == 7U) {
            expect(identity == bypassPermitIdentity,
                "bypass permit prefix key changed");
            sawBypassPermit = true;
        }
    }
    expect(
        sawTunnel && sawEndpoint && sawBlock && sawLanBlock &&
            sawBypassPermit,
        "current WFP desired state missed a frozen role");

    expect(legacyOwnsGuardTagV2(frozenTunnelPermitTagV2()),
        "legacy V2 ownership tag was not recognised");
    auto wrongSchema = frozenTunnelPermitTagV2();
    wrongSchema[4] = 3U;
    expect(!legacyOwnsGuardTagV2(wrongSchema),
        "legacy V2 parser accepted a schema-3 tag");
    auto unknownRole = frozenTunnelPermitTagV2();
    unknownRole[5] = 10U;
    expect(!legacyOwnsGuardTagV2(unknownRole),
        "legacy V2 parser accepted an unknown role");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"current readers accept frozen durable fixtures",
         currentReadersAcceptFrozenDurableFixtures},
        {"independent legacy readers accept frozen durable fixtures",
         independentLegacyReadersAcceptFrozenDurableFixtures},
        {"stable current writers stay readable by legacy readers",
         stableCurrentWritersStayReadableByLegacyReaders},
        {"promoted file receipt cleanup is readable by frozen legacy reader",
         promotedFileReceiptCleanupIsReadableByFrozenLegacyReader},
        {"failed native cleanup keeps promotion receipt and protection",
         failedNativeCleanupKeepsPromotionReceiptAndProtection},
        {"failed WFP cleanup retains WAL and retries normalized file receipt",
         failedWfpCleanupRetainsWalAndRetriesNormalizedFileReceipt},
        {"normalization requires completed recovery and retains file on failure",
         normalizationRequiresCompletedRecoveryAndRetainsFileOnFailure},
        {"frozen legacy reader rejects invalid keys and outcomes in every phase",
         frozenLegacyReaderRejectsInvalidKeysAndOutcomesInEveryPhase},
        {"acknowledged failed disconnect completes after cleanup proof",
         acknowledgedFailedDisconnectCompletesAfterCleanupProof},
        {"extended network V4 is rejected by legacy reader",
         extendedNetworkV4IsRejectedByLegacyReader},
        {"WFP legacy ownership tags and filter keys are frozen",
         wfpLegacyOwnershipTagsAndFilterKeysAreFrozen},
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
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}

#else

#include <iostream>

int main()
{
    std::cout << "[SKIP] Windows legacy state compatibility tests require Windows\n";
    return 0;
}

#endif

