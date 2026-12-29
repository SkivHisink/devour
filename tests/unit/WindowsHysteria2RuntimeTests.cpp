#include "agent/windows/WindowsHysteria2Runtime.h"

#ifdef _WIN32

#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsChildHandleList.h"
#include "agent/windows/WindowsHysteria2RuntimePool.h"
#include "agent/windows/WindowsWireGuardNetworkPolicy.h"
#include "agent/windows/WindowsUserspaceConfigPipeIo.h"
#include "agent/windows/WindowsUserspaceAdapterCleanup.h"
#include "agent/windows/WindowsUserspaceEngineExit.h"
#include "agent/ProtectionState.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <iostream>
#include <memory>
#include <map>
#include <functional>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <thread>
#include <utility>
#include <vector>

namespace {

using devour::agent::IWindowsHysteria2ProcessApi;
using devour::agent::IWindowsWireGuardLeakGuard;
using devour::agent::VpnAdapterError;
using devour::agent::WindowsHysteria2BootstrapLuid;
using devour::agent::WindowsHysteria2ProcessHealth;
using devour::agent::WindowsHysteria2ProcessStart;
using devour::agent::WindowsHysteria2Runtime;
using devour::agent::WindowsHysteria2RuntimeConfiguration;
using devour::agent::WireGuardAddressFamily;
using devour::agent::WireGuardEndpoint;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string_view message)
{
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

void nativeStartPreservesSixGatesWithoutListenerAdmission()
{
    // QUIC is authenticated and the exact TUN already exists. The optional
    // listener observation may be absent or disagree with the engine's family
    // choice; it cannot prevent the six previously established gates.
    // Run the same ordered native admission path as ProcessApi::start; all
    // native observations are inert here, so this fixture cannot touch a host
    // adapter, WFP session, service or socket.
    std::uint64_t unmet = 0U;
    std::vector<std::uint64_t> observed;
    const bool premature = devour::agent::detail::windowsHysteria2StartupReady(
        [&](const std::uint64_t stage) { observed.push_back(stage); return stage != 7U; }, unmet);
    expect(premature && unmet == 6U && observed.size() == 6U,
        "unproven TCP listener predicate blocked the six established startup gates");
    expect(devour::agent::detail::windowsHysteria2StartupReady(
        [](const std::uint64_t) { return true; }, unmet),
        "native startup did not admit the six ready gates");
    for (std::uint64_t blocked = 1U; blocked <= 6U; ++blocked) {
        observed.clear();
        expect(!devour::agent::detail::windowsHysteria2StartupReady(
            [&](const std::uint64_t stage) { observed.push_back(stage); return stage != blocked; }, unmet) &&
            unmet == blocked && observed.size() == blocked,
            "native startup evaluated a later gate after its first unmet condition");
    }
}

void nativeStartRejectsForeignWildcardAndPartialTunForwarders()
{
    using namespace devour::agent;
    constexpr std::uint32_t ChildPid = 4217U;
    for (const auto slotId : {WindowsUserspaceSlot::Primary, WindowsUserspaceSlot::Reserve}) {
        const auto& slot = windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, slotId);
        MIB_TCPROW_OWNER_PID ipv4{};
        ipv4.dwOwningPid = ChildPid;
        ipv4.dwState = MIB_TCP_STATE_LISTEN;
        ipv4.dwLocalPort = htons(38419U);
        std::copy_n(slot.ipv4Address.address.bytes.begin(), 4U,
            reinterpret_cast<std::uint8_t*>(&ipv4.dwLocalAddr));
        MIB_TCP6ROW_OWNER_PID ipv6{};
        ipv6.dwOwningPid = ChildPid;
        ipv6.dwState = MIB_TCP_STATE_LISTEN;
        ipv6.dwLocalPort = htons(38420U);
        std::copy(slot.ipv6Address.address.bytes.begin(), slot.ipv6Address.address.bytes.end(), ipv6.ucLocalAddr);
        const auto ready = [&](const MIB_TCPROW_OWNER_PID& v4, const MIB_TCP6ROW_OWNER_PID& v6,
                               const bool needs6 = true) {
            return detail::windowsHysteria2OwnsTunTcpForwarders(ChildPid, slot,
                std::span{&v4, 1U}, std::span{&v6, 1U}, needs6);
        };
        expect(ready(ipv4, ipv6), "exact held-child TUN forwarders were rejected");
        expect(detail::windowsHysteria2OwnsTunTcpForwarders(ChildPid, slot,
            std::span{&ipv4, 1U}, {}, false), "IPv4-only host required a nonexistent IPv6 stack");
        expect(!detail::windowsHysteria2OwnsTunTcpForwarders(ChildPid, slot,
            std::span{&ipv4, 1U}, {}, true), "dual-stack TUN became ready before its IPv6 forwarder");
        expect(!detail::windowsHysteria2OwnsTunTcpForwarders(0U, slot,
            std::span{&ipv4, 1U}, std::span{&ipv6, 1U}, true), "zero process identity admitted a TCP forwarder");
        for (unsigned mutation = 0U; mutation < 6U; ++mutation) {
            auto changed4 = ipv4;
            auto changed6 = ipv6;
            switch (mutation) {
            case 0U: ++changed4.dwOwningPid; ++changed6.dwOwningPid; break;
            case 1U: changed4.dwState = MIB_TCP_STATE_ESTAB; changed6.dwState = MIB_TCP_STATE_ESTAB; break;
            case 2U: changed4.dwLocalPort = 0U; changed6.dwLocalPort = 0U; break;
            case 3U: changed4.dwLocalAddr = 0U; std::fill_n(changed6.ucLocalAddr, 16U, 0U); break;
            case 4U: changed4.dwLocalAddr = htonl(INADDR_LOOPBACK); changed6.ucLocalAddr[0U] ^= 1U; break;
            case 5U: changed4.dwLocalAddr ^= 1U; changed6.ucLocalAddr[15U] ^= 1U; break;
            }
            expect(!ready(changed4, ipv6) && !ready(ipv4, changed6),
                "foreign PID/state/port/address or a wildcard listener authenticated the TUN forwarder");
            std::uint64_t unmet = 0U;
            expect(detail::windowsHysteria2StartupReady([&](const std::uint64_t stage) {
                return stage != 7U || ready(changed4, changed6);
            }, unmet) && unmet == 6U, "optional listener mismatch vetoed the established admission path");
        }
        const auto& other = windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2,
            slotId == WindowsUserspaceSlot::Primary ? WindowsUserspaceSlot::Reserve : WindowsUserspaceSlot::Primary);
        expect(!detail::windowsHysteria2OwnsTunTcpForwarders(ChildPid, other,
            std::span{&ipv4, 1U}, std::span{&ipv6, 1U}, true), "the peer slot's TCP forwarder authenticated this slot");
    }
}

void listenerObservationSeparatesIdentityFamilyInventoryAndByteOrder()
{
    using namespace devour::agent;
    using namespace devour::agent::detail;
    constexpr std::uint32_t ChildPid = 4217U;
    const auto& slot = windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, WindowsUserspaceSlot::Primary);
    WindowsHysteria2ListenerWitness witness{.childProcessId = ChildPid,
        .heldProcessIdBefore = ChildPid, .heldProcessIdAfter = ChildPid,
        .childAliveBefore = true, .childAliveAfter = true,
        .ipv4TableAvailable = true, .ipv6TableAvailable = true, .ipv6Required = true};
    MIB_TCPROW_OWNER_PID v4{};
    v4.dwOwningPid = ChildPid;
    v4.dwState = MIB_TCP_STATE_LISTEN;
    v4.dwLocalPort = htons(38419U);
    const std::array<std::uint8_t, 4U> actualAddress{100U, 100U, 100U, 101U};
    std::memcpy(&v4.dwLocalAddr, actualAddress.data(), actualAddress.size());
    MIB_TCP6ROW_OWNER_PID v6{};
    v6.dwOwningPid = ChildPid;
    v6.dwState = MIB_TCP_STATE_LISTEN;
    v6.dwLocalPort = htons(38420U);
    v6.dwLocalScopeId = htonl(42U);
    std::copy(slot.ipv6Address.address.bytes.begin(), slot.ipv6Address.address.bytes.end(), v6.ucLocalAddr);
    const auto observe = [&](const auto& observedWitness, const std::span<const MIB_TCPROW_OWNER_PID> rows4,
                             const std::span<const MIB_TCP6ROW_OWNER_PID> rows6) {
        return windowsHysteria2ObserveTunTcpForwarders(observedWitness, slot, rows4, rows6);
    };
    const auto complete = observe(witness, std::span{&v4, 1U}, std::span{&v6, 1U});
    expect(complete.previousPredicateMatched() && complete.conditions == 4095U &&
        complete.ipv4OwnedListenRows == 1U && complete.ipv6OwnedListenRows == 1U && complete.endpointCount == 2U,
        "complete listener diagnostic lost a distinct old-predicate subcondition");
    expect(std::equal(actualAddress.begin(), actualAddress.end(), complete.endpoints[0U].address.begin()) &&
        complete.endpoints[0U].port == 38419U && complete.endpoints[1U].port == 38420U &&
        complete.endpoints[1U].scopeId == 42U && complete.endpoints[1U].address == slot.ipv6Address.address.bytes,
        "listener diagnostic corrupted native address/port/scope byte order");
    const auto no6 = observe(witness, std::span{&v4, 1U}, {});
    expect(!no6.previousPredicateMatched() && (no6.conditions & ListenerIpv6Required) &&
        (no6.conditions & ListenerIpv4AddressMatch) && !(no6.conditions & ListenerIpv6PidListen) &&
        no6.ipv4OwnedListenRows == 1U && no6.ipv6OwnedListenRows == 0U,
        "engine-without-v6 observation hid the precise adapter-family disagreement");
    auto oneFamily = witness;
    oneFamily.ipv6Required = false;
    expect(observe(oneFamily, std::span{&v4, 1U}, {}).previousPredicateMatched(),
        "v4-only observation still required an inferred v6 listener");
    for (unsigned mutation = 0U; mutation < 6U; ++mutation) {
        auto changed = witness;
        std::uint64_t missing{};
        switch (mutation) {
        case 0U: changed.childAliveBefore = false; missing = ListenerChildAliveBefore; break;
        case 1U: ++changed.heldProcessIdBefore; missing = ListenerHeldPidBefore; break;
        case 2U: changed.childAliveAfter = false; missing = ListenerChildAliveAfter; break;
        case 3U: ++changed.heldProcessIdAfter; missing = ListenerHeldPidAfter; break;
        case 4U: changed.ipv4TableAvailable = false; missing = ListenerIpv4TableAvailable; break;
        case 5U: changed.ipv6TableAvailable = false; missing = ListenerIpv6TableAvailable; break;
        }
        const auto failed = observe(changed, std::span{&v4, 1U}, std::span{&v6, 1U});
        expect(!failed.previousPredicateMatched() && !(failed.conditions & missing),
            "listener observation merged child lifetime, held PID or unavailable native table failures");
    }
    auto wrongAddress = v4;
    wrongAddress.dwLocalAddr = htonl(0x7f000001U);
    const auto mismatch = observe(witness, std::span{&wrongAddress, 1U}, std::span{&v6, 1U});
    expect((mismatch.conditions & ListenerIpv4PidListen) && !(mismatch.conditions & ListenerIpv4AddressMatch) &&
        mismatch.endpoints[0U].address[0U] == 127U && mismatch.endpoints[0U].address[3U] == 1U,
        "PID-owned address mismatch was dropped instead of preserving its actual local address");
    auto zeroPort = v4;
    zeroPort.dwLocalPort = 0U;
    const auto zero = observe(witness, std::span{&zeroPort, 1U}, {});
    expect(zero.ipv4OwnedListenRows == 1U && zero.endpointCount == 1U && zero.endpoints[0U].port == 0U &&
        (zero.conditions & ListenerIpv4PidListen) && !(zero.conditions & ListenerIpv4AddressMatch),
        "PID row presence and a usable exact endpoint were conflated");
    std::vector<MIB_TCPROW_OWNER_PID> bounded(WindowsHysteria2ListenerObservation::MaximumEndpoints + 7U, v4);
    auto foreign = v4; ++foreign.dwOwningPid; bounded.push_back(foreign);
    auto established = v4; established.dwState = MIB_TCP_STATE_ESTAB; bounded.push_back(established);
    const auto truncated = observe(witness, bounded, {});
    expect(truncated.ipv4OwnedListenRows == 39U && truncated.endpointCount == 32U &&
        truncated.ipv4OwnedPidRows == 40U && truncated.droppedEndpoints == 8U &&
        truncated.ipv6OwnedListenRows == 0U && truncated.ipv6OwnedPidRows == 0U,
        "bounded listener observation lost raw/LISTEN totals, included foreign rows, or hid truncation");
}

void listenerInventoryRetainsUnexpectedNativeStatesWithoutAdmittingThem()
{
    using namespace devour::agent;
    using namespace devour::agent::detail;
    constexpr std::uint32_t child = 4217U;
    const auto& slot = windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, WindowsUserspaceSlot::Primary);
    const WindowsHysteria2ListenerWitness witness{.childProcessId = child,
        .heldProcessIdBefore = child, .heldProcessIdAfter = child,
        .childAliveBefore = true, .childAliveAfter = true,
        .ipv4TableAvailable = true, .ipv6TableAvailable = true, .ipv6Required = false};
    MIB_TCPROW_OWNER_PID row{};
    row.dwOwningPid = child;
    row.dwLocalPort = htons(38419U);
    std::memcpy(&row.dwLocalAddr, slot.ipv4Address.address.bytes.data(), 4U);
    // A listener-only native table can contain an unexpected raw state. It
    // is diagnostic input, never permission to reinterpret that state as
    // LISTEN or to introduce a seventh admission gate. The old projection
    // discards this row and misleadingly reports no PID-owned endpoints.
    for (const DWORD state : {DWORD{0U}, DWORD{MIB_TCP_STATE_FIN_WAIT1}, DWORD{100U}}) {
        row.dwState = state;
        const auto observed = windowsHysteria2ObserveTunTcpForwarders(witness, slot, std::span{&row, 1U}, {});
        expect(observed.endpointCount == 1U && observed.ipv4OwnedPidRows == 1U &&
            observed.endpoints[0U].nativeState == state && observed.ipv4OwnedListenRows == 0U &&
            !observed.previousPredicateMatched() && !(observed.conditions & ListenerIpv4PidListen),
            "listener inventory discarded a PID-owned raw row instead of reporting its unexpected native state");
    }
    MIB_TCP6ROW_OWNER_PID row6{};
    row6.dwOwningPid = child;
    row6.dwState = 0U;
    row6.dwLocalPort = htons(38420U);
    const auto v6 = windowsHysteria2ObserveTunTcpForwarders(witness, slot, {}, std::span{&row6, 1U});
    expect(v6.ipv6OwnedPidRows == 1U && v6.ipv6OwnedListenRows == 0U && v6.endpointCount == 1U &&
        v6.endpoints[0U].nativeState == 0U && !(v6.conditions & ListenerIpv6PidListen),
        "IPv6 native-state0 row was dropped or reinterpreted as LISTEN");
    ++row.dwOwningPid; ++row6.dwOwningPid;
    const auto foreign = windowsHysteria2ObserveTunTcpForwarders(witness, slot, std::span{&row, 1U}, std::span{&row6, 1U});
    expect(foreign.endpointCount == 0U && foreign.ipv4OwnedPidRows == 0U && foreign.ipv6OwnedPidRows == 0U,
        "raw diagnostics retained a foreign process endpoint");
}

void privateDataPathLogsReduceOnlyFixedEventsAndErrorCategories()
{
    using namespace devour::agent;
    using Event = WindowsHysteria2DataPathEvent;
    using Error = WindowsHysteria2DataPathError;
    expect(WindowsHysteria2PrivateLogLevel == "debug", "pinned engine TCP accept/request counters were disabled");
    struct Row { const char* level; const char* message; Event expected; };
    for (const Row row : {
        Row{"info", "TUN listening", Event::TunStarting},
        Row{"info", "HTTP proxy server listening", Event::ProxyListening},
        Row{"info", "connected to server", Event::QuicConnected},
        Row{"info", "Devour QUIC connection closed", Event::QuicClosed},
        Row{"debug", "TUN TCP request", Event::TunTcpAccepted},
        Row{"debug", "TUN TCP closed", Event::TunTcpClosed},
        Row{"debug", "TUN UDP request", Event::TunUdpRequest},
        Row{"debug", "HTTP CONNECT request", Event::ProxyTcpRequest},
        Row{"debug", "HTTP CONNECT closed", Event::ProxyTcpClosed}}) {
        const std::string line = std::string("{\"level\":\"") + row.level + "\",\"msg\":\"" + row.message +
            "\",\"addr\":\"private-source\",\"reqAddr\":\"private-target\",\"password\":\"never-output\"}";
        const auto observed = classifyWindowsHysteria2DataPathLogLine(line);
        expect(observed.event == row.expected && observed.error == Error::None,
            "fixed private engine flow event was lost or derived from a sensitive field");
    }
    for (const auto message : {"TUN TCP error", "TUN UDP error", "HTTP CONNECT error"}) {
        for (const auto& [text, category] : std::initializer_list<std::pair<std::string_view, Error>>{
            {"i/o timeout private-target:443", Error::Timeout}, {"context deadline exceeded", Error::Timeout},
            {"connection refused private-target", Error::Refused}, {"network is unreachable", Error::Unreachable},
            {"STREAM_STATE_ERROR private-server", Error::QuicTransport}, {"EOF", Error::Closed},
            {"dial error: timeout.example lookup failed", Error::Unknown},
            {"dial error: i/o timeout", Error::Unknown},
            {"server-supplied-private-error", Error::Unknown}}) {
            const auto observed = classifyWindowsHysteria2DataPathLogLine(std::string("{\"level\":\"warn\",\"msg\":\"") +
                message + "\",\"error\":\"" + std::string(text) + "\"}");
            expect(observed.event != Event::None && observed.error == category,
                "private flow error text escaped its fixed category");
        }
    }
    for (const std::string_view line : {"not-json", "[]", "{}", "{\"level\":\"debug\",\"msg\":5}",
        "{\"level\":\"info\",\"msg\":\"TUN TCP request\"}",
        "{\"level\":\"warn\",\"msg\":\"server-supplied message\",\"error\":\"TUN TCP error\"}",
        "{\"level\":\"debug\",\"msg\":\"private-target\",\"nested\":{\"msg\":\"TUN TCP request\"}}"})
        expect(classifyWindowsHysteria2DataPathLogLine(line).event == Event::None,
            "malformed/nested/server-supplied event changed fixed flow diagnostics");
    expect(classifyWindowsHysteria2DataPathLogLine(std::string(WindowsHysteria2LogLines::MaximumLineBytes + 1U, 'x')).event == Event::None,
        "oversized private engine line bypassed the bounded classifier");
}

void listenerDiagnosticWriterSurvivesTheActualSinkFieldBound()
{
    using namespace devour::agent;
    using namespace devour::agent::detail;
    const auto parent = std::filesystem::temp_directory_path() /
        ("devour-hy2-listener-diagnostic-" + std::to_string(GetCurrentProcessId()) + "-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    expect(std::filesystem::create_directory(parent), "listener diagnostic fixture parent creation failed");
    const auto directory = parent / "diagnostics";
    expect(devour::diagnostics::start({.directory = directory, .role = devour::diagnostics::Role::Agent}),
        "listener diagnostic fixture sink did not start");
    constexpr std::uint32_t child = 4217U;
    const auto& slot = windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, WindowsUserspaceSlot::Primary);
    const WindowsHysteria2ListenerWitness witness{.childProcessId = child,
        .heldProcessIdBefore = child, .heldProcessIdAfter = child,
        .childAliveBefore = true, .childAliveAfter = true,
        .ipv4TableAvailable = true, .ipv6TableAvailable = true, .ipv6Required = false};
    MIB_TCPROW_OWNER_PID row{};
    row.dwOwningPid = child; row.dwState = 0U; row.dwLocalPort = htons(38419U);
    std::memcpy(&row.dwLocalAddr, slot.ipv4Address.address.bytes.data(), 4U);
    const auto observation = windowsHysteria2ObserveTunTcpForwarders(witness, slot, std::span{&row, 1U}, {});
    windowsHysteria2RecordListenerObservation(witness, slot, 77U, 2U, observation);
    expect(devour::diagnostics::status().dropped == 0U, "listener writer exceeded the actual diagnostic sink field bound");
    devour::diagnostics::stop();
    std::ifstream stream(directory / "diagnostic-current.jsonl", std::ios::binary);
    const std::string contents((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
    expect(contents.find("\"probe_stage\":35") != std::string::npos &&
        contents.find("\"probe_stage\":36") != std::string::npos &&
        contents.find("\"probe_stage\":41") != std::string::npos &&
        contents.find("\"listener_native_state\":0") != std::string::npos &&
        contents.find("\"listener_ipv4_pid_rows\":1") != std::string::npos,
        "actual sink lost listener summary, raw native state or correlated PID totals");
    stream.close();
    std::error_code ignored; std::filesystem::remove_all(parent, ignored);
}

void listenerInventorySubmissionIsAsynchronousCappedAndFailureSafe()
{
    using namespace devour::agent::detail;
    std::atomic<bool> inFlight{false};
    unsigned submissions = 0U, inventories = 0U;
    std::vector<std::function<void()>> queued;
    const auto submit = [&] {
        ++submissions;
        queued.push_back([&] { ++inventories; inFlight.store(false); });
        return true;
    };
    expect(windowsHysteria2SubmitListenerObservation(inFlight, submit) == WindowsHysteria2ListenerSubmission::Queued &&
        submissions == 1U && inventories == 0U && queued.size() == 1U,
        "listener submission executed inventory on the admission/health thread");
    for (unsigned slotOrConnection = 0U; slotOrConnection < 32U; ++slotOrConnection)
        expect(windowsHysteria2SubmitListenerObservation(inFlight, submit) == WindowsHysteria2ListenerSubmission::Busy &&
            submissions == 1U && inventories == 0U,
            "pending native inventory escaped the global one-worker cap");
    queued.front()(); queued.clear();
    expect(inventories == 1U && !inFlight.load() &&
        windowsHysteria2SubmitListenerObservation(inFlight, submit) == WindowsHysteria2ListenerSubmission::Queued,
        "completed observation did not return bounded diagnostic capacity");
    queued.front()(); queued.clear();
    expect(windowsHysteria2SubmitListenerObservation(inFlight, [] { return false; }) ==
            WindowsHysteria2ListenerSubmission::Failed && !inFlight.load(),
        "native submission failure permanently consumed observation capacity");
    expect(windowsHysteria2SubmitListenerObservation(inFlight, []() -> bool { throw 1; }) ==
            WindowsHysteria2ListenerSubmission::Failed && !inFlight.load() && inventories == 2U,
        "throwing observer submission escaped or blocked later connection diagnostics");
}

class TestNativeHandle final {
public:
    explicit TestNativeHandle(const HANDLE value = nullptr) noexcept : value_(value) {}
    TestNativeHandle(const TestNativeHandle&) = delete;
    TestNativeHandle& operator=(const TestNativeHandle&) = delete;
    ~TestNativeHandle() { reset(); }
    [[nodiscard]] HANDLE get() const noexcept { return value_; }
    [[nodiscard]] HANDLE release() noexcept { return std::exchange(value_, nullptr); }
    void reset() noexcept
    {
        if (value_ != nullptr && value_ != INVALID_HANDLE_VALUE) CloseHandle(value_);
        value_ = nullptr;
    }
private:
    HANDLE value_;
};

#ifdef _MSC_VER
__declspec(noinline)
#else
__attribute__((noinline))
#endif
bool initializeFromShortLivedHandles(devour::agent::WindowsChildHandleList& attributes,
    const HANDLE input, const HANDLE output)
{
    const std::array<HANDLE, 2U> localHandles{input, output};
    return attributes.initialize(localHandles);
}

#ifdef _MSC_VER
__declspec(noinline)
#else
__attribute__((noinline))
#endif
void overwriteOldHandleListStack()
{
    // A retained pointer to initializeFromShortLivedHandles' stack must no
    // longer be usable. Volatile writes keep this real in optimized builds.
    volatile ULONG_PTR overwritten[4096U]{};
    for (std::size_t index = 0U; index < 4096U; ++index) {
        overwritten[index] = static_cast<ULONG_PTR>(0xdead0000U + index);
    }
}

constexpr std::string_view ChildStdioExpected = "Devour child stdout\nDevour child stderr\n";

int runChildStdioCheck()
{
    const auto input = GetStdHandle(STD_INPUT_HANDLE);
    const auto output = GetStdHandle(STD_OUTPUT_HANDLE);
    const auto error = GetStdHandle(STD_ERROR_HANDLE);
    if (input == nullptr || input == INVALID_HANDLE_VALUE ||
        GetFileType(input) != FILE_TYPE_CHAR ||
        output == nullptr || output == INVALID_HANDLE_VALUE ||
        error == nullptr || error == INVALID_HANDLE_VALUE ||
        GetFileType(output) != FILE_TYPE_PIPE || GetFileType(error) != FILE_TYPE_PIPE) return 81;
    char ignored = '\0';
    DWORD read = 1U;
    if (!ReadFile(input, &ignored, 1U, &read, nullptr) || read != 0U) return 82;
    constexpr std::string_view outputText = "Devour child stdout\n";
    constexpr std::string_view errorText = "Devour child stderr\n";
    DWORD written = 0U;
    if (!WriteFile(output, outputText.data(), static_cast<DWORD>(outputText.size()), &written, nullptr) ||
        written != outputText.size()) return 83;
    if (!WriteFile(error, errorText.data(), static_cast<DWORD>(errorText.size()), &written, nullptr) ||
        written != errorText.size()) return 84;
    return EXIT_SUCCESS;
}

void childHandleListOwnsItsStorageAndSuppliesServiceSafeStdio()
{
    using devour::agent::WindowsChildHandleList;
    static_assert(!std::is_copy_constructible_v<WindowsChildHandleList> &&
        !std::is_move_constructible_v<WindowsChildHandleList>);
    SECURITY_ATTRIBUTES inherited{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
    const TestNativeHandle input(CreateFileW(L"NUL", GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE, &inherited, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr));
    expect(input.get() != INVALID_HANDLE_VALUE, "child test NUL stdin could not be opened");
    HANDLE rawRead = nullptr, rawWrite = nullptr;
    expect(CreatePipe(&rawRead, &rawWrite, &inherited, 4096U) != FALSE,
        "child test stdout pipe could not be created");
    const TestNativeHandle outputRead(rawRead);
    TestNativeHandle outputWrite(rawWrite);
    expect(SetHandleInformation(outputRead.get(), HANDLE_FLAG_INHERIT, 0U) != FALSE,
        "child test parent read handle remained inheritable");

    WindowsChildHandleList attributes;
    expect(initializeFromShortLivedHandles(attributes, input.get(), outputWrite.get()),
        "child handle list initialization failed");
    overwriteOldHandleListStack();

    const auto image = devour::agent::currentProcessImagePath();
    expect(image.has_value(), "child test executable path unavailable");
    const std::wstring command = L"\"" + image->native() + L"\" --child-stdio";
    std::vector<wchar_t> mutableCommand(command.begin(), command.end());
    mutableCommand.push_back(L'\0');
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = input.get();
    startup.StartupInfo.hStdOutput = outputWrite.get();
    startup.StartupInfo.hStdError = outputWrite.get();
    startup.lpAttributeList = attributes.get();
    PROCESS_INFORMATION created{};
    const bool started = CreateProcessW(image->c_str(), mutableCommand.data(), nullptr, nullptr,
        TRUE, CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr,
        image->parent_path().c_str(), &startup.StartupInfo, &created) != FALSE;
    const auto startError = started ? ERROR_SUCCESS : GetLastError();
    expect(started, "owned handle list failed real CreateProcess after source stack expired; Win32=" +
        std::to_string(startError));
    const TestNativeHandle process(created.hProcess);
    const TestNativeHandle thread(created.hThread);
    outputWrite.reset();
    const auto waited = WaitForSingleObject(process.get(), 5000U);
    if (waited != WAIT_OBJECT_0) {
        static_cast<void>(TerminateProcess(process.get(), WAIT_TIMEOUT));
        static_cast<void>(WaitForSingleObject(process.get(), 1000U));
    }
    expect(waited == WAIT_OBJECT_0, "stdio child did not finish within five seconds");
    DWORD exitCode = STILL_ACTIVE;
    expect(GetExitCodeProcess(process.get(), &exitCode) != FALSE && exitCode == EXIT_SUCCESS,
        "stdio child did not receive NUL stdin and both inherited output handles");
    DWORD available = 0U;
    expect(PeekNamedPipe(outputRead.get(), nullptr, 0U, nullptr, &available, nullptr) != FALSE &&
        available == ChildStdioExpected.size(), "stdio child did not write the expected bounded output");
    std::array<char, 128U> buffer{};
    DWORD read = 0U;
    expect(ReadFile(outputRead.get(), buffer.data(), available, &read, nullptr) != FALSE &&
        read == available && std::string_view(buffer.data(), read) == ChildStdioExpected,
        "stdio child's output handles were not the retained private pipe");
}

constexpr std::string_view ManagedStopCleanupMarker = "Devour managed adapter closed\n";

int runManagedStopChild(const bool cooperative)
{
    const HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    if (GetFileType(input) != FILE_TYPE_PIPE) return 92;
    char signal = '\0';
    DWORD read = 0U;
    if (!ReadFile(input, &signal, 1U, &read, nullptr) || read != 1U || signal != '\1') return 93;
    // The parent must close its only writer before waiting; a duplicate write
    // handle inherited by this child would prevent EOF and fail the deadline.
    const bool ended = ReadFile(input, &signal, 1U, &read, nullptr) != FALSE;
    if ((ended && read != 0U) || (!ended && GetLastError() != ERROR_BROKEN_PIPE)) return 94;
    if (!cooperative) Sleep(1800U); // Stand-in for a slow synchronous adapter close.
    DWORD written = 0U;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), ManagedStopCleanupMarker.data(),
            static_cast<DWORD>(ManagedStopCleanupMarker.size()), &written, nullptr) ||
        written != ManagedStopCleanupMarker.size()) return 95;
    return EXIT_SUCCESS;
}

void managedChildStopIsBoundedAndPendingChildFinishesNaturally()
{
    const auto image = devour::agent::currentProcessImagePath();
    expect(image.has_value(), "managed stop child image unavailable");
    for (const bool cooperative : {true, false}) {
        SECURITY_ATTRIBUTES inherited{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
        HANDLE rawInputRead = nullptr, rawInputWrite = nullptr;
        HANDLE rawOutputRead = nullptr, rawOutputWrite = nullptr;
        expect(CreatePipe(&rawInputRead, &rawInputWrite, &inherited, 4096U) != FALSE &&
            CreatePipe(&rawOutputRead, &rawOutputWrite, &inherited, 4096U) != FALSE,
            "managed stop child pipes could not be created");
        TestNativeHandle inputRead(rawInputRead), inputWrite(rawInputWrite);
        TestNativeHandle outputRead(rawOutputRead), outputWrite(rawOutputWrite);
        expect(SetHandleInformation(inputWrite.get(), HANDLE_FLAG_INHERIT, 0U) != FALSE &&
            SetHandleInformation(outputRead.get(), HANDLE_FLAG_INHERIT, 0U) != FALSE,
            "managed stop parent handles remained inheritable");
        devour::agent::WindowsChildHandleList attributes;
        expect(attributes.initialize({inputRead.get(), outputWrite.get()}),
            "managed stop child handle whitelist failed");
        const std::wstring command = L"\"" + image->native() +
            (cooperative ? L"\" --child-managed-stop" : L"\" --child-managed-stop-slow");
        std::vector<wchar_t> mutableCommand(command.begin(), command.end());
        mutableCommand.push_back(L'\0');
        STARTUPINFOEXW startup{};
        startup.StartupInfo.cb = sizeof(startup);
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = inputRead.get();
        startup.StartupInfo.hStdOutput = outputWrite.get();
        startup.StartupInfo.hStdError = outputWrite.get();
        startup.lpAttributeList = attributes.get();
        TestNativeHandle job(CreateJobObjectW(nullptr, nullptr));
        expect(job.get() != nullptr, "managed stop child job unavailable");
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        limits.BasicLimitInformation.ActiveProcessLimit = 1U;
        expect(SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits)) != FALSE,
            "managed stop test job could not be initialized");
        PROCESS_INFORMATION created{};
        expect(CreateProcessW(image->c_str(), mutableCommand.data(), nullptr, nullptr, TRUE,
            CREATE_NO_WINDOW | CREATE_SUSPENDED | EXTENDED_STARTUPINFO_PRESENT, nullptr,
            image->parent_path().c_str(), &startup.StartupInfo, &created) != FALSE,
            "managed stop child could not start");
        const TestNativeHandle process(created.hProcess), thread(created.hThread);
        expect(AssignProcessToJobObject(job.get(), process.get()) != FALSE &&
            devour::agent::detail::allowWindowsHysteria2ManagedChildToFinish(job.get()) &&
            QueryInformationJobObject(job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits), nullptr) != FALSE &&
            (limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) == 0U &&
            (limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS) != 0U &&
            limits.BasicLimitInformation.ActiveProcessLimit == 1U,
            "managed child job retained kill-on-close or lost its one-child limit");
        expect(ResumeThread(thread.get()) != static_cast<DWORD>(-1), "managed stop child could not resume");
        inputRead.reset();
        outputWrite.reset();
        const auto began = std::chrono::steady_clock::now();
        const bool graceful = devour::agent::detail::stopWindowsHysteria2ProcessGracefully(
            process.get(), inputWrite.release(), cooperative
                ? std::chrono::milliseconds(1500) : std::chrono::milliseconds(80));
        const auto elapsed = std::chrono::steady_clock::now() - began;
        expect(graceful == cooperative && elapsed < std::chrono::seconds(3),
            "managed stop did not finish promptly or return bounded Pending");
        if (!graceful) {
            expect(WaitForSingleObject(process.get(), 0U) == WAIT_TIMEOUT,
                "a pending managed child was killed during its simulated native close");
            job.reset(); // Parent/job closure must let this exact child finish.
            const auto completed = WaitForSingleObject(process.get(), 4000U);
            if (completed != WAIT_OBJECT_0) {
                // Test-only failed fake-child cleanup; no engine/adapter exists.
                static_cast<void>(TerminateProcess(process.get(), WAIT_TIMEOUT));
                static_cast<void>(WaitForSingleObject(process.get(), 1000U));
            }
            expect(completed == WAIT_OBJECT_0, "pending managed child did not finish naturally after job closure");
        }
        {
            DWORD exitCode = STILL_ACTIVE;
            expect(GetExitCodeProcess(process.get(), &exitCode) != FALSE && exitCode == EXIT_SUCCESS,
                "managed child did not receive the byte and EOF");
            std::array<char, 128U> output{};
            DWORD read = 0U;
            expect(ReadFile(outputRead.get(), output.data(), static_cast<DWORD>(output.size()),
                &read, nullptr) != FALSE &&
                std::string_view(output.data(), read) == ManagedStopCleanupMarker,
                "managed child cleanup did not run before its process signaled");
        }
    }
}

void configurationPipeFailureCodesSurviveNativeCleanup()
{
    using namespace devour::agent::detail;
    auto invalidSlot = devour::agent::windowsUserspaceSlotIdentity(
        devour::agent::ProtocolEngineKind::Hysteria2, devour::agent::WindowsUserspaceSlot::Primary);
    invalidSlot.tunName = "foreign-slot";
    SetLastError(ERROR_INVALID_NAME);
    expect(!devour::agent::windowsNetworkAdapterCreationReady(invalidSlot,
        std::chrono::steady_clock::now() + std::chrono::seconds(1)) && GetLastError() == ERROR_INVALID_PARAMETER,
        "invalid slot readiness inherited a stale error before any native inventory");
    const auto expired = std::chrono::steady_clock::now() - std::chrono::milliseconds(1);
    const auto future = std::chrono::steady_clock::now() + std::chrono::seconds(1);
    SetLastError(ERROR_INVALID_NAME);
    expect(!userspaceConfigPipeIo(INVALID_HANDLE_VALUE, {}, true, expired) && GetLastError() == ERROR_TIMEOUT,
        "expired config deadline retained a stale native error");
    std::atomic<bool> cancelled{true};
    SetLastError(ERROR_INVALID_NAME);
    expect(!userspaceConfigPipeIo(INVALID_HANDLE_VALUE, {}, true, future, &cancelled) && GetLastError() == ERROR_CANCELLED,
        "cancelled config connection retained a stale native error");
    SetLastError(ERROR_INVALID_NAME);
    expect(!userspaceConfigPipeIo(INVALID_HANDLE_VALUE, {}, true, future) && GetLastError() == ERROR_INVALID_HANDLE,
        "DuplicateHandle failure was overwritten by config operation cleanup");
    HANDLE input = INVALID_HANDLE_VALUE, output = INVALID_HANDLE_VALUE;
    expect(CreatePipe(&input, &output, nullptr, 0U) != FALSE, "isolated flush failure fixture failed");
    const bool direct = FlushFileBuffers(input) != FALSE;
    const DWORD expected = GetLastError();
    expect(!direct && expected != ERROR_SUCCESS, "read-only pipe did not provide a native flush refusal");
    SetLastError(ERROR_INVALID_NAME);
    const bool flushed = flushWindowsUserspaceConfigPipe(input,
        std::chrono::steady_clock::now() + std::chrono::seconds(1));
    const DWORD actual = GetLastError();
    CloseHandle(input); CloseHandle(output);
    expect(!flushed && actual == expected,
        "FlushFileBuffers worker error was replaced by the caller's stale LastError");
}

void stalledConfigurationReaderCannotEscapeStartupDeadline()
{
    using namespace devour::agent::detail;
    const auto check = [](const bool blockedWrite) {
        const std::wstring name = L"\\\\.\\pipe\\DevourConfigDeadline-" +
            std::to_wstring(GetCurrentProcessId()) + (blockedWrite ? L"-write" : L"-flush");
        const HANDLE output = CreateNamedPipeW(name.c_str(),
            PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1U, 4096U, 0U, 0U, nullptr);
        expect(output != INVALID_HANDLE_VALUE, "isolated config output pipe creation failed");
        const HANDLE input = CreateFileW(name.c_str(), GENERIC_READ, 0U, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        expect(input != INVALID_HANDLE_VALUE, "isolated config input pipe creation failed");
        const auto began = std::chrono::steady_clock::now();
        const auto deadline = began + std::chrono::milliseconds(150);
        expect(userspaceConfigPipeIo(output, {}, true, deadline),
            "already connected config pipe was not accepted");
        const std::vector<std::uint8_t> payload(blockedWrite ? 128U * 1024U : 32U, 'x');
        SetLastError(ERROR_INVALID_NAME);
        const bool written = userspaceConfigPipeIo(output, payload, false, deadline);
        const bool completed = written && flushWindowsUserspaceConfigPipe(output, deadline);
        const DWORD failure = GetLastError();
        const auto elapsed = std::chrono::steady_clock::now() - began;
        CloseHandle(input);
        CloseHandle(output);
        expect(!completed && failure == ERROR_TIMEOUT && (blockedWrite || written) &&
            elapsed < std::chrono::seconds(1),
            "a stalled engine escaped the common config write/flush startup deadline");
    };
    check(true);
    check(false);
}

void stalledConfigurationIoObservesConnectCancellation()
{
    using namespace devour::agent::detail;
    const std::wstring name = L"\\\\.\\pipe\\DevourConfigCancellation-" + std::to_wstring(GetCurrentProcessId());
    TestNativeHandle output(CreateNamedPipeW(name.c_str(),
        PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1U, 4096U, 0U, 0U, nullptr));
    TestNativeHandle input(CreateFileW(name.c_str(), GENERIC_READ, 0U, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    expect(output.get() != INVALID_HANDLE_VALUE && input.get() != INVALID_HANDLE_VALUE,
        "isolated cancellation pipes were unavailable");
    std::atomic<bool> cancelled{false};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
    expect(userspaceConfigPipeIo(output.get(), {}, true, deadline, &cancelled),
        "cancellation fixture could not connect its private pipe");
    std::jthread cancellation([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
        cancelled.store(true);
    });
    const auto began = std::chrono::steady_clock::now();
    const std::vector<std::uint8_t> payload(128U * 1024U, 'x');
    SetLastError(ERROR_INVALID_NAME);
    const bool completed = userspaceConfigPipeIo(output.get(), payload, false, deadline, &cancelled);
    const DWORD failure = GetLastError();
    expect(!completed && failure == ERROR_CANCELLED &&
        std::chrono::steady_clock::now() - began < std::chrono::seconds(1),
        "connect cancellation remained stuck behind the five-second native I/O deadline");
}

WindowsHysteria2RuntimeConfiguration configuration()
{
    const auto path = devour::agent::currentProcessImagePath();
    const auto hash = devour::agent::currentProcessImageSha256();
    expect(path.has_value() && hash.has_value(),
           "test process identity unavailable");
    return {
        .executablePath = *path,
        .expectedSha256 = *hash,
    };
}

WireGuardEndpoint endpoint()
{
    WireGuardEndpoint value;
    value.address.family = WireGuardAddressFamily::Ipv4;
    value.address.bytes[0] = 203U;
    value.address.bytes[1] = 0U;
    value.address.bytes[2] = 113U;
    value.address.bytes[3] = 8U;
    value.port = 36712U;
    return value;
}

SecretBytes yaml()
{
    constexpr std::string_view value = "server: 203.0.113.8:36712\n";
    return SecretBytes(std::vector<std::uint8_t>(
        value.begin(), value.end()));
}

class FakeLeakGuard final : public IWindowsWireGuardLeakGuard {
public:
    bool blockingProtectionRequested() const noexcept override { return blocking; }
    bool setDirectLanChoice(const std::optional<WireGuardEndpoint>& endpoint, bool = false) override
    { directLanEndpoint = endpoint; return true; }
    bool blocking{true};
    std::optional<WireGuardEndpoint> directLanEndpoint;
    bool install(std::uint64_t luid,
                 const WireGuardEndpoint& value) override
    {
        installLuids.push_back(luid);
        endpoints.push_back(value);
        if ((luid == WindowsHysteria2BootstrapLuid && failBootstrap) ||
            (luid != WindowsHysteria2BootstrapLuid && failReal)) {
            return false;
        }
        active.push_back(luid);
        return true;
    }
    bool remove(std::uint64_t luid) noexcept override
    {
        removeLuids.push_back(luid);
        if (failRemove) {
            return false;
        }
        std::erase(active, luid);
        return true;
    }
    bool observe(std::uint64_t luid,
                 const WireGuardEndpoint&) override
    {
        return observeHealthy &&
            std::ranges::find(active, luid) != active.end();
    }
    std::size_t tunnelCount() const noexcept override
    {
        return active.size();
    }
    bool disableGlobalGuard() noexcept override
    {
        ++disableCalls;
        return !failDisable;
    }

    bool failBootstrap{false};
    bool failReal{false};
    bool failRemove{false};
    bool failDisable{false};
    bool observeHealthy{true};
    std::vector<std::uint64_t> installLuids;
    std::vector<std::uint64_t> removeLuids;
    std::vector<std::uint64_t> active;
    std::vector<WireGuardEndpoint> endpoints;
    std::size_t disableCalls{0U};
};

class FakeProcessWitness final : public devour::agent::IWindowsUserspaceProcessWitness {
public:
    devour::agent::WindowsUserspaceProcessIdentity identity() const noexcept override
    { return {token, static_cast<std::uint32_t>(token + 1000U), token + 9000U}; }
    bool aliveInOwnedJob() const noexcept override { return alive; }
    devour::agent::WindowsUserspaceListenerState listenerState(std::uint16_t) const noexcept override
    { return alive ? devour::agent::WindowsUserspaceListenerState::Owned
                   : devour::agent::WindowsUserspaceListenerState::Missing; }
    std::uint64_t token{77U};
    bool alive{true};
};

class FakeProcessApi final : public IWindowsHysteria2ProcessApi {
public:
    bool asynchronousRetirement() const noexcept override { return retireAsynchronously; }
    bool stopCleanupPending() const noexcept override { return static_cast<bool>(deferredCleanup); }
    VpnAdapterError stopCleanupError() const noexcept override
    { return cleanupTerminal ? VpnAdapterError::RetirementDebt : VpnAdapterError::CleanupFailure; }
    bool stopAndCleanup(std::uint64_t token, std::function<bool()> cleanup) noexcept override
    {
        if (!retireAsynchronously) return IWindowsHysteria2ProcessApi::stopAndCleanup(token, std::move(cleanup));
        if (!deferredCleanup) deferredCleanup = std::move(cleanup);
        return true;
    }
    bool waitForStopCleanup(std::chrono::steady_clock::time_point deadline) noexcept override
    {
        if (cleanupTerminal) return false;
        if (!deferredCleanup) return true;
        observedWaitBudget = deadline - std::chrono::steady_clock::now();
        ++waitCalls;
        if (failStop || !stopAll() || !deferredCleanup()) return false;
        deferredCleanup = {};
        return true;
    }
    std::function<bool()> deferredCleanup;
    std::chrono::steady_clock::duration observedWaitBudget{};
    unsigned waitCalls{0U};
    void resetConnectCancellation() noexcept override { connectCancelled = false; }
    void requestConnectCancellation() noexcept override { connectCancelled = true; }
    VpnAdapterError preflightAdapterCreation() noexcept override { return preflightError; }
    VpnAdapterError lastStartError() const noexcept override { return startError; }
    std::optional<std::uint32_t> lastUnexpectedExitCode() const noexcept override
    { return startupExitCode; }
    std::optional<WindowsHysteria2ProcessStart> start(
        const WindowsHysteria2RuntimeConfiguration& config,
        SecretBytes received) override
    {
        ++startCalls;
        if (beforeStart) beforeStart();
        receivedAlias = config.interfaceAlias;
        receivedBytes.assign(received.bytes().begin(), received.bytes().end());
        if (failStart) {
            return std::nullopt;
        }
        active = true;
        witness->alive = true;
        witness->token = tokenValue;
        return WindowsHysteria2ProcessStart{tokenValue, luidValue, witness};
    }
    bool stop(std::uint64_t token) noexcept override
    {
        ++stopCalls;
        if (token != tokenValue || failStop || (stopAdmission && !stopAdmission())) {
            return false;
        }
        active = false;
        witness->alive = false;
        return true;
    }
    bool stopAll() noexcept override
    {
        ++stopAllCalls;
        if (failStop || (stopAdmission && !stopAdmission())) {
            return false;
        }
        active = false;
        witness->alive = false;
        return true;
    }
    WindowsHysteria2ProcessHealth health(
        std::uint64_t token,
        std::uint64_t luid) noexcept override
    {
        if (healthExitCode) return {.unexpectedExitCode=healthExitCode};
        return token == tokenValue && luid == luidValue && active
            ? WindowsHysteria2ProcessHealth{
                  .alive = true,
                  .authenticated = connectionUp,
                  .rxBytes = rxBytes,
                  .txBytes = 17U,
              }
            : WindowsHysteria2ProcessHealth{};
    }

    bool connectionUp{true};
    bool connectCancelled{false};
    VpnAdapterError preflightError{VpnAdapterError::None};
    VpnAdapterError startError{VpnAdapterError::EngineStartFailure};
    std::optional<std::uint32_t> startupExitCode;
    std::optional<std::uint32_t> healthExitCode;
    std::uint64_t tokenValue{77U};
    std::uint64_t luidValue{91U};
    std::shared_ptr<FakeProcessWitness> witness{std::make_shared<FakeProcessWitness>()};
    std::function<void()> beforeStart;
    std::function<bool()> stopAdmission;
    std::wstring receivedAlias;
    std::uint64_t rxBytes{42U};

    bool failStart{false};
    std::atomic<bool> failStop{false};
    bool retireAsynchronously{false};
    bool cleanupTerminal{false};
    bool active{false};
    std::size_t startCalls{0U};
    std::size_t stopCalls{0U};
    std::size_t stopAllCalls{0U};
    std::vector<std::uint8_t> receivedBytes;
};

class FakeUserspaceNetworkPolicy final : public devour::agent::IWindowsWireGuardNetworkPolicy {
public:
    std::optional<std::uint64_t> userspaceEndpointLeaseUnderlayLuid(std::uint64_t key) const noexcept override
    { return std::ranges::find(leases, key) != leases.end() ? std::optional<std::uint64_t>{1U} : std::nullopt; }
    bool prepare(std::uint64_t, const devour::agent::WireGuardConfiguration&) override { return false; }
    bool commit(std::uint64_t, const devour::agent::WireGuardConfiguration&) override { return false; }
    bool observe(std::uint64_t luid, const devour::agent::WireGuardConfiguration&) override
    { return observeCurrent(luid); }
    bool prepareUserspaceEndpointLease(std::uint64_t key, const WireGuardEndpoint&, bool tcp,
        const std::vector<std::array<std::uint8_t, 16U>>&) override
    {
        expect(!tcp, "Hy2 endpoint lease was not UDP");
        leases.push_back(key);
        return true;
    }
    bool prepareUserspaceStandby(std::uint64_t luid, const devour::agent::WireGuardConfiguration& config,
        std::uint64_t key) override
    {
        if (std::ranges::find(leases, key) == leases.end()) return false;
        refs[luid] = key;
        payloadActive[luid] = false;
        addresses[luid] = config.interfaceConfiguration.addresses;
        dnsServers[luid] = config.interfaceConfiguration.dnsServers;
        routes[luid] = config.peer.allowedNetworks;
        return true;
    }
    bool promoteStandbyAdoptingAddresses(std::uint64_t luid,
        const devour::agent::WireGuardConfiguration&) override
    {
        if (!refs.contains(luid) || luid == failPromotionLuid) return false;
        payloadActive[luid] = true;
        if (afterPromote) afterPromote();
        return true;
    }
    bool suspendActive(std::uint64_t luid) noexcept override
    { ++suspendCalls; if (!refs.contains(luid) || !payloadActive[luid]) return false;
      payloadActive[luid] = false; addresses.erase(luid);
      if (failSuspendOnce) { failSuspendOnce = false; return false; } return true; }
    bool resumeActive(std::uint64_t luid, const devour::agent::WireGuardConfiguration&) override
    { if (!refs.contains(luid)) return false; payloadActive[luid] = true; return true; }
    bool observeCurrent(std::uint64_t luid) override
    { return refs.contains(luid) || std::ranges::find(leases, luid) != leases.end(); }
    bool rollback(std::uint64_t luid) noexcept override
    { if (payloadActive.contains(luid)) payloadActive[luid] = false; return true; }
    bool prepareUserspaceAdapterRetirement(std::uint64_t luid) noexcept override
    {
        ++retirementCalls;
        if (failRetirement) return false;
        if (!rollback(luid)) return false;
        addresses.erase(luid);
        return true;
    }
    bool release(std::uint64_t luid) noexcept override
    {
        for (const auto& [real, key] : refs) {
            (void)real;
            if (key == luid) return false;
        }
        refs.erase(luid);
        payloadActive.erase(luid);
        std::erase(leases, luid);
        return true;
    }
    bool releaseMissingInterface(std::uint64_t luid) noexcept override { return release(luid); }
    bool journalHealthy() const noexcept override { return true; }
    bool recoveryRequired() const noexcept override { return false; }
    std::vector<std::uint64_t> pendingInterfaceLuids() const noexcept override
    {
        auto result = leases;
        for (const auto& [luid, key] : refs) { (void)key; result.push_back(luid); }
        return result;
    }
    std::vector<std::uint64_t> userspaceEndpointLeaseInterfaceLuids(std::uint64_t key) const noexcept override
    {
        std::vector<std::uint64_t> result;
        for (const auto& [luid, lease] : refs) if (key == lease) result.push_back(luid);
        return result;
    }
    std::vector<std::uint64_t> leases;
    std::map<std::uint64_t, std::uint64_t> refs;
    std::map<std::uint64_t, bool> payloadActive;
    std::map<std::uint64_t, std::vector<devour::agent::WireGuardIpPrefix>> addresses, routes;
    std::map<std::uint64_t, std::vector<devour::agent::WireGuardIpAddress>> dnsServers;
    std::uint64_t failPromotionLuid{0U};
    bool failSuspendOnce{false};
    bool failRetirement{false};
    std::function<void()> afterPromote;
    std::size_t retirementCalls{0U};
    std::size_t suspendCalls{0U};
};

class FakeReserveProbe final : public devour::agent::IWindowsUserspaceReserveProbe {
public:
    void refresh() noexcept override { ++refreshCalls; }
    bool arm(const devour::agent::WindowsUserspaceReserveProbeRequest& request) override
    {
        expect(request.engine == devour::agent::ProtocolEngineKind::Hysteria2 &&
            (request.slot == devour::agent::WindowsUserspaceSlot::Primary ||
                request.slot == devour::agent::WindowsUserspaceSlot::Reserve),
            "Hy2 probe lost its fixed engine/slot attribution");
        if (failArm) return false;
        armed = request;
        return true;
    }
    devour::agent::WindowsUserspaceReserveProbeSnapshot sample(
        const devour::agent::WindowsUserspaceReserveProbeRequest& request) noexcept override
    {
        const bool matches = armed && request.slotEpoch == armed->slotEpoch &&
            request.context.selection == armed->context.selection;
        const bool proven = realHttpReply ? realHttpReply->healthy : good;
        return {.ready = matches, .egressHealthy = matches && proven,
            .domainPathHealthy = matches && proven, .hardFailure = hardFailure || (realHttpReply && realHttpReply->hardFailure),
            .observedAt = observedAt.value_or(std::chrono::steady_clock::now()),
            .processIdentity = request.process->identity(), .slotEpoch = request.slotEpoch,
            .sequence = sequence, .consecutiveFailures = consecutiveFailures, .actualExitRegion = actualExitRegion,
            .sustainedFailure = consecutiveFailures >= 2U};
    }
    void stop() noexcept override { armed.reset(); }
    std::optional<std::chrono::steady_clock::time_point> observedAt;
    std::string actualExitRegion;
    bool good{false};
    bool hardFailure{false};
    bool failArm{false};
    std::size_t refreshCalls{0U};
    std::uint64_t sequence{1U};
    std::size_t consecutiveFailures{0U};
    std::optional<devour::agent::WindowsTunnelProbeHttpsVerdict> realHttpReply;
    std::optional<devour::agent::WindowsUserspaceReserveProbeRequest> armed;
};

devour::agent::Hysteria2Configuration managedProfile(const bool excludeLan = false)
{
    return {.endpoint = {.address = endpoint()}, .user = "fixture-user",
        .password = SecretBytes(std::vector<std::uint8_t>(32U, 'c')),
        .serverName = "example.com", .mtu = 1500U, .excludeLan = excludeLan};
}

WindowsHysteria2RuntimeConfiguration managedConfiguration(
    const std::shared_ptr<FakeUserspaceNetworkPolicy>& policy,
    devour::agent::WindowsUserspaceSlot slot)
{
    auto result = configuration();
    result.slot = slot;
    const auto& identity = devour::agent::windowsUserspaceSlotIdentity(
        devour::agent::ProtocolEngineKind::Hysteria2, slot);
    result.interfaceAlias.assign(identity.tunName.begin(), identity.tunName.end());
    result.networkPolicy = policy;
    result.legacyFirewallCleanup = [] { return true; };
    result.excludedAdapterGuids = {identity.adapterGuid};
    result.directLanPolicyReader = [](std::uint64_t luid) -> std::optional<devour::agent::WindowsDirectLanPolicy> {
        return devour::agent::WindowsDirectLanPolicy{.underlayLuid = luid, .prefixes = {
            {.address = {.family = WireGuardAddressFamily::Ipv4, .bytes = {192U,168U,77U}}, .prefixLength = 24U},
            {.address = {.family = WireGuardAddressFamily::Ipv6, .bytes = {0xfdU,0x12U,0x34U}}, .prefixLength = 64U},
            {.address = {.family = WireGuardAddressFamily::Ipv6, .bytes = {0xfeU,0x80U}}, .prefixLength = 64U}}};
    };
    result.directLanEndpointPolicyReader = [reader = result.directLanPolicyReader](const WireGuardEndpoint&) {
        return reader(1U);
    };
    return result;
}

void managedFullTunnelOutranksPhysicalDefaultsInEveryProtectionMode()
{
    using devour::agent::protection::ProtectionMode;
    using devour::agent::WindowsUserspaceSlot;
    // The runtime consumes only the blocking/not-blocking aspect of the mode;
    // Normal and Strict must still receive the same complete payload routes.
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        for (const auto slot : {WindowsUserspaceSlot::Primary, WindowsUserspaceSlot::Reserve}) {
            const auto policy = std::make_shared<FakeUserspaceNetworkPolicy>();
            const auto guard = std::make_shared<FakeLeakGuard>();
            guard->blocking = mode != ProtectionMode::NoBlocking;
            const auto process = std::make_shared<FakeProcessApi>();
            WindowsHysteria2Runtime runtime(managedConfiguration(policy, slot), guard, process,
                std::make_shared<FakeReserveProbe>());
            const auto started = runtime.startConfigured("hy2-full-tunnel", managedProfile());
            expect(started.created() && policy->payloadActive[process->luidValue],
                "full-tunnel Hy2 did not commit its payload routes");
            const auto& routes = policy->routes.at(process->luidValue);
            expect(routes.size() == 4U && std::ranges::all_of(routes,
                [](const auto& route) { return route.prefixLength == 1U; }),
                "full-tunnel Hy2 kept a default route vulnerable to a competing default");
            for (const auto family : {WireGuardAddressFamily::Ipv4, WireGuardAddressFamily::Ipv6}) {
                // Cover both half boundaries; every remaining address bit is
                // irrelevant to matching /0 and /1. Give the tunnel the worst
                // effective metric and the physical/foreign default the best.
                for (const auto first : {0U, 127U, 128U, 255U}) {
                    int winningPrefix = 0; // physical /0, effective metric 0
                    std::uint64_t winningMetric = 0U;
                    bool tunnelWins = false;
                    for (const auto& route : routes) {
                        if (route.address.family != family ||
                            (route.address.bytes[0] & 0x80U) != (first & 0x80U)) continue;
                        constexpr std::uint64_t tunnelMetric = 2U * 65535U;
                        if (route.prefixLength > winningPrefix ||
                            (route.prefixLength == winningPrefix && tunnelMetric < winningMetric)) {
                            winningPrefix = route.prefixLength;
                            winningMetric = tunnelMetric;
                            tunnelWins = true;
                        }
                    }
                    expect(tunnelWins,
                        "physical/foreign default beat full-tunnel Hy2 due to interface metrics");
                }
            }
            expect(!guard->directLanEndpoint.has_value() && runtime.stop(started.handle).succeeded(),
                "full-tunnel Hy2 enabled a direct LAN choice or failed exact cleanup");
        }
    }
}

void directLanSnapshotChangesInvalidateHy2AndOptionalLanCannotGateNoBlocking()
{
    const auto policy = std::make_shared<FakeUserspaceNetworkPolicy>();
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto process = std::make_shared<FakeProcessApi>();
    auto config = managedConfiguration(policy,devour::agent::WindowsUserspaceSlot::Primary);
    auto current = std::make_shared<std::optional<devour::agent::WindowsDirectLanPolicy>>(
        config.directLanPolicyReader(1U));
    config.directLanPolicyReader = [current](std::uint64_t) { return *current; };
    config.directLanEndpointPolicyReader = [current](const WireGuardEndpoint&) { return *current; };
    WindowsHysteria2Runtime runtime(config,guard,process,std::make_shared<FakeReserveProbe>());
    const auto started = runtime.startConfigured("hy2-direct-lan",managedProfile(true));
    expect(started.created(),"ordinary IPv4 /24 plus ULA and link-local /64 LAN exceeded the managed route budget");
    expect(devour::agent::wireGuardAllowedNetworksExcludeLan(policy->routes[process->luidValue]),
        "Hysteria LAN profile did not preserve the fixed private IPv4/IPv6 carve-out");
    expect(guard->directLanEndpoint == std::optional<WireGuardEndpoint>{endpoint()},
        "selected Hy2 LAN choice was not bound to its exact endpoint");
    current->value().prefixes.front().address.bytes[2] = 88U;
    expect(runtime.health(started.handle).hardFailure,
        "Hy2 retained a stale LAN route snapshot after a network prefix change");
    expect(runtime.stop(started.handle).succeeded(),"changed-LAN fixture cleanup failed");

    const auto strictPolicy = std::make_shared<FakeUserspaceNetworkPolicy>();
    const auto strictProcess = std::make_shared<FakeProcessApi>();
    auto unavailable = managedConfiguration(strictPolicy,devour::agent::WindowsUserspaceSlot::Primary);
    unavailable.directLanEndpointPolicyReader = [](const WireGuardEndpoint&)
        -> std::optional<devour::agent::WindowsDirectLanPolicy> { return std::nullopt; };
    unavailable.directLanPolicyReader = [](std::uint64_t)
        -> std::optional<devour::agent::WindowsDirectLanPolicy> { return std::nullopt; };
    WindowsHysteria2Runtime strict(unavailable,std::make_shared<FakeLeakGuard>(),strictProcess,
        std::make_shared<FakeReserveProbe>());
    expect(!strict.startConfigured("hy2-lan-unavailable",managedProfile(true)).created() &&
        strictProcess->startCalls == 0U && strictPolicy->leases.empty(),
        "unproved Strict LAN choice reached a child or new blocking endpoint lease");
    const auto openGuard = std::make_shared<FakeLeakGuard>(); openGuard->blocking = false;
    const auto openProcess = std::make_shared<FakeProcessApi>();
    WindowsHysteria2Runtime open(unavailable,openGuard,openProcess,std::make_shared<FakeReserveProbe>());
    const auto openStarted = open.startConfigured("hy2-open-lan-optional",managedProfile(true));
    expect(openStarted.created() && openProcess->startCalls == 1U,
        "optional LAN snapshot failure disabled basic NoBlocking Hy2");
    expect(open.stop(openStarted.handle).succeeded(),"NoBlocking LAN fixture cleanup failed");
}

void managedCleanupRetiresInterfaceDebtBeforeNativeChildRemoval()
{
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto policy = std::make_shared<FakeUserspaceNetworkPolicy>();
    const auto process = std::make_shared<FakeProcessApi>();
    WindowsHysteria2Runtime runtime(managedConfiguration(
        policy, devour::agent::WindowsUserspaceSlot::Primary), guard, process,
        std::make_shared<FakeReserveProbe>());
    const auto started = runtime.startConfigured("hy2-retirement-order", managedProfile());
    expect(started.created() && policy->addresses.contains(process->luidValue),
        "Hy2 retirement-order fixture did not adopt its interface addresses");
    bool nativeRetirementAccepted = false;
    process->stopAdmission = [policy, process, &nativeRetirementAccepted] {
        // The real helper refuses removal while this LUID has addresses/MTU
        // in its durable journal. Its payload receipt and lifetime lease must
        // still exist at this exact point; neither guard was released early.
        nativeRetirementAccepted = !policy->addresses.contains(process->luidValue) &&
            !policy->payloadActive[process->luidValue] &&
            policy->refs.contains(process->luidValue) &&
            std::ranges::find(policy->leases, WindowsHysteria2BootstrapLuid) != policy->leases.end();
        return nativeRetirementAccepted;
    };
    expect(runtime.stop(started.handle).succeeded() && nativeRetirementAccepted &&
        policy->retirementCalls == 1U && policy->refs.empty() && policy->leases.empty() &&
        !process->active && guard->disableCalls == 0U,
        "Hy2 stopped/retired the child before clearing interface debt or released its lifetime guard early");
    process->stopAdmission = {};
}

void deadChildSuspendsCommittedPayloadBeforeRetirementAndRetriesOnlyNativeStop()
{
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto policy = std::make_shared<FakeUserspaceNetworkPolicy>();
    const auto process = std::make_shared<FakeProcessApi>();
    WindowsHysteria2Runtime runtime(managedConfiguration(
        policy, devour::agent::WindowsUserspaceSlot::Primary), guard, process,
        std::make_shared<FakeReserveProbe>());
    const auto started = runtime.startConfigured("hy2-dead-child", managedProfile());
    expect(started.created(), "dead-child handover fixture did not start");
    process->active = false;
    process->witness->alive = false;
    bool nativeRetirementAccepted = false;
    process->stopAdmission = [policy, process, &nativeRetirementAccepted] {
        nativeRetirementAccepted = policy->suspendCalls == 1U && policy->retirementCalls == 0U &&
            !policy->payloadActive[process->luidValue] &&
            !policy->addresses.contains(process->luidValue) && policy->refs.contains(process->luidValue) &&
            std::ranges::find(policy->leases, WindowsHysteria2BootstrapLuid) != policy->leases.end();
        return nativeRetirementAccepted;
    };
    process->failStop = true;
    expect(runtime.suspendActive(started.handle).error == VpnAdapterError::CleanupFailure &&
        policy->suspendCalls == 1U && policy->retirementCalls == 0U,
        "dead-child cleanup rolled back commitment before concrete suspension or lost native stop debt");
    process->failStop = false;
    expect(runtime.suspendActive(started.handle).succeeded() && nativeRetirementAccepted &&
        policy->suspendCalls == 1U && !runtime.resumeActive(started.handle).succeeded(),
        "dead-child retry suspended the no-longer-committed leg twice or claimed the dead path could resume");
    process->stopAdmission = {};
    expect(runtime.stop(started.handle).succeeded() && policy->refs.empty() && policy->leases.empty(),
        "dead-child suspended payload did not finish exact cleanup");
}

void managedPoolKeepsTwoChildrenAndSeparatesRealReserveProof()
{
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto policy = std::make_shared<FakeUserspaceNetworkPolicy>();
    const auto primaryProcess = std::make_shared<FakeProcessApi>();
    const auto reserveProcess = std::make_shared<FakeProcessApi>();
    reserveProcess->tokenValue = 78U;
    reserveProcess->luidValue = 92U;
    reserveProcess->rxBytes = 0U;
    const auto primaryProbe = std::make_shared<FakeReserveProbe>();
    const auto reserveProbe = std::make_shared<FakeReserveProbe>();
    const auto primary = std::make_shared<WindowsHysteria2Runtime>(managedConfiguration(
        policy, devour::agent::WindowsUserspaceSlot::Primary), guard, primaryProcess, primaryProbe);
    const auto reserve = std::make_shared<WindowsHysteria2Runtime>(managedConfiguration(
        policy, devour::agent::WindowsUserspaceSlot::Reserve), guard, reserveProcess, reserveProbe);
    devour::agent::WindowsHysteria2RuntimePool pool(primary, reserve);
    primaryProcess->beforeStart = [policy] {
        expect(std::ranges::find(policy->leases, WindowsHysteria2BootstrapLuid) != policy->leases.end(),
               "Hy2 QUIC started before its physical endpoint lease");
    };
    reserveProcess->beforeStart = [policy] {
        expect(std::ranges::find(policy->leases, WindowsHysteria2BootstrapLuid - 5U) != policy->leases.end(),
               "reserve Hy2 QUIC started before its independent endpoint lease");
    };
    const auto active = pool.startConfigured("hy2-active", managedProfile(true));
    reserveProcess->failStart = true;
    expect(!pool.startConfiguredStandby("hy2-reserve", managedProfile()).created() &&
               primaryProcess->active && policy->payloadActive[91U],
           "failed reserve child start disturbed active Hy2 payload");
    reserveProcess->failStart = false;
    const auto standby = pool.startConfiguredStandby("hy2-reserve", managedProfile());
    expect(pool.capacity() == 2U && pool.supportsStandby() && active.created() && standby.created() &&
               active.handle != standby.handle && primaryProcess->active && reserveProcess->active &&
               primaryProcess->receivedAlias == L"DevourHy2" && reserveProcess->receivedAlias == L"DevourHy2S1" &&
               pool.interfaceLuid(active.handle) == 91U && pool.interfaceLuid(standby.handle) == 92U &&
               policy->payloadActive[91U] && !policy->payloadActive[92U] &&
               policy->addresses[91U] != policy->addresses[92U] && guard->installLuids.empty(),
           "Hy2 pool did not create disjoint processes/TUNs with sole agent payload ownership");
    const auto& lanRoutes = policy->routes[91U];
    expect(policy->dnsServers[91U].size() == 1U &&
        policy->dnsServers[91U].front().family == WireGuardAddressFamily::Ipv4,
        "Hy2 without declared IPv6 egress installed an IPv6 DNS resolver");
    const auto directLan = primary->configuration().directLanPolicyReader(1U);
    expect(directLan.has_value(),"managed route test lost its exact observed LAN policy");
    const auto routed = [&lanRoutes,&directLan](const WireGuardAddressFamily family,
                                   const std::array<std::uint8_t, 16U> host) {
        const auto matches = [family,&host](const auto& route) {
            if (route.address.family != family) return false;
            const auto whole = route.prefixLength / 8U;
            if (!std::equal(host.begin(), host.begin() + whole, route.address.bytes.begin())) return false;
            const auto rest = route.prefixLength % 8U;
            if (rest == 0U) return true;
            const auto mask = static_cast<std::uint8_t>(0xffU << (8U - rest));
            return (host[whole] & mask) == (route.address.bytes[whole] & mask);
        };
        // Windows chooses the longest matching prefix before comparing
        // metrics; the signed LAN complement carries Internet addresses only.
        int payloadPrefix = -1, localPrefix = -1;
        for (const auto& route : lanRoutes) if (matches(route))
            payloadPrefix = (std::max)(payloadPrefix,static_cast<int>(route.prefixLength));
        for (const auto& route : directLan->prefixes) if (matches(route))
            localPrefix = (std::max)(localPrefix,static_cast<int>(route.prefixLength));
        return payloadPrefix >= 0 && payloadPrefix > localPrefix;
    };
    expect(devour::agent::wireGuardAllowedNetworksExcludeLan(lanRoutes) &&
               lanRoutes.size() <= devour::agent::MaximumWindowsUserspacePayloadRoutes &&
               !routed(WireGuardAddressFamily::Ipv4, {10U, 1U, 2U, 3U}) &&
               !routed(WireGuardAddressFamily::Ipv4, {172U, 16U, 1U, 2U}) &&
               !routed(WireGuardAddressFamily::Ipv4, {192U, 168U, 1U, 2U}) &&
               routed(WireGuardAddressFamily::Ipv4, {169U, 254U, 1U, 2U}) &&
               !routed(WireGuardAddressFamily::Ipv6, {0xfcU}) &&
               !routed(WireGuardAddressFamily::Ipv4, {192U, 168U, 77U, 4U}) &&
               !routed(WireGuardAddressFamily::Ipv6, {0xfdU,0x12U,0x34U}) &&
               !routed(WireGuardAddressFamily::Ipv6, {0xfeU, 0x80U}) &&
               routed(WireGuardAddressFamily::Ipv4, {8U, 8U, 8U, 8U}) &&
               routed(WireGuardAddressFamily::Ipv6, {0x20U, 0x01U, 0x48U, 0x60U}),
           "managed Hy2 lost the signed private IPv4/IPv6 carve-out or tunneled Internet coverage");
    const auto nativeReserve = pool.health(standby.handle);
    expect(devour::agent::vpnAdapterReady(nativeReserve) && !nativeReserve.probeFresh &&
               !nativeReserve.egressProbeHealthy && nativeReserve.entryLiveness == devour::agent::EntryLiveness::Alive,
           "native reserve readiness manufactured independent public proof");
    devour::agent::VpnStandbyProbeContext context;
    context.selection.candidateId = "hy2-reserve";
    expect(pool.armStandbyReadiness(standby.handle, context).succeeded() &&
               devour::agent::vpnAdapterReady(pool.health(standby.handle)) &&
               !pool.health(standby.handle).egressProbeHealthy,
           "arming altered native reserve readiness or manufactured proof");
    reserveProbe->good = true;
    expect(devour::agent::vpnAdapterReady(pool.health(standby.handle)),
           "fresh engine-bound HTTPS proof did not ready the reserve");
    // The service raises the version of a reserve that a profile refresh kept.
    auto refreshed = context;
    refreshed.refreshStandbyProof = true;
    ++refreshed.selection.manifestVersion;
    expect(pool.armStandbyReadiness(standby.handle, refreshed).succeeded() && reserveProbe->refreshCalls == 1U,
           "a kept Hy2 reserve refused to renew its proof");
    refreshed.selection.candidateId = "hy2-other";
    expect(!pool.armStandbyReadiness(standby.handle, refreshed).succeeded() && reserveProbe->refreshCalls == 1U,
           "another candidate renewed the Hy2 reserve proof");
    reserveProbe->actualExitRegion = "dk";
    const auto independent = pool.health(standby.handle);
    expect(independent.probeFresh && independent.dnsHealthy && independent.egressProbeHealthy &&
        independent.actualExitRegion == "dk", "Hy2 dropped native independent reserve evidence");
    for (const auto offset : {std::chrono::seconds(-46), std::chrono::seconds(1)}) {
        reserveProbe->observedAt = std::chrono::steady_clock::now() + offset;
        const auto invalidTime = pool.health(standby.handle);
        expect(!invalidTime.probeFresh && !invalidTime.egressProbeHealthy &&
            invalidTime.actualExitRegion.empty() && invalidTime.nativeAuthenticated &&
            devour::agent::vpnAdapterReady(invalidTime),
            "Hy2 reused stale/future reserve evidence");
    }
    reserveProbe->observedAt.reset();
    reserveProbe->good = false;
    expect(devour::agent::vpnAdapterReady(pool.health(standby.handle)) &&
               !pool.health(standby.handle).egressProbeHealthy,
           "unhealthy reserve diagnostics changed native readiness or stayed proven");
    reserveProbe->good = true;
    policy->failSuspendOnce = true;
    expect(!pool.suspendActive(active.handle).succeeded() &&
               pool.resumeActive(active.handle).succeeded() && policy->payloadActive[91U] && primaryProcess->active,
           "partial Hy2 suspension could not restore the exact old plan");
    policy->failPromotionLuid = 92U;
    expect(pool.suspendActive(active.handle).succeeded() && !pool.promoteStandby(standby.handle).succeeded() &&
               pool.resumeActive(active.handle).succeeded() && policy->payloadActive[91U] &&
               primaryProcess->active && reserveProcess->active,
           "failed Hy2 promotion lost the old process or exact rollback plan");
    policy->failPromotionLuid = 0U;
    expect(pool.suspendActive(active.handle).succeeded() && pool.promoteStandby(standby.handle).succeeded() &&
               pool.stop(active.handle).succeeded() && !primaryProcess->active && reserveProcess->active &&
               policy->payloadActive[92U] && pool.instances().size() == 1U,
           "promotion restarted a child or cleaned the new active slot");
    const auto replacement = pool.startConfiguredStandby("hy2-next", managedProfile());
    expect(replacement.created() && primaryProcess->active && reserveProcess->active &&
               !policy->payloadActive[91U] && devour::agent::vpnAdapterReady(pool.health(replacement.handle)) &&
               !pool.health(replacement.handle).probeFresh,
           "vacated Hy2 slot could not become a fresh, unproven reserve");
    context.selection.candidateId = "hy2-next";
    primaryProbe->good = false;
    expect(pool.armStandbyReadiness(replacement.handle, context).succeeded(), "replacement probe did not arm");
    reserveProcess->active = false;
    reserveProcess->witness->alive = false;
    expect(pool.suspendActive(standby.handle).succeeded() &&
               pool.promoteStandby(replacement.handle).succeeded() && primaryProcess->active,
           "positively stopped failed active child blocked the native-ready unproven reserve");
    primaryProcess->failStop = true;
    expect(!pool.stop(replacement.handle).succeeded() &&
               !pool.releaseProtection().succeeded() && pool.instances().size() == 2U &&
               std::ranges::find(policy->leases, WindowsHysteria2BootstrapLuid) != policy->leases.end(),
           "failed child stop discarded Hy2 instance/lease debt");
    primaryProcess->failStop = false;
    expect(pool.stopAll().succeeded() && pool.releaseProtection().succeeded() &&
               policy->pendingInterfaceLuids().empty() && guard->disableCalls == 0U,
           "Hy2 pool failed exact cleanup or independently disabled the shared guard");
}

void recoveryOnlyPoolCleansOnlyItsOwnLeaseReferences()
{
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto policy = std::make_shared<FakeUserspaceNetworkPolicy>();
    const auto primaryProcess = std::make_shared<FakeProcessApi>();
    const auto reserveProcess = std::make_shared<FakeProcessApi>();
    auto primaryConfig = managedConfiguration(policy, devour::agent::WindowsUserspaceSlot::Primary);
    auto reserveConfig = managedConfiguration(policy, devour::agent::WindowsUserspaceSlot::Reserve);
    for (auto* config : {&primaryConfig, &reserveConfig}) {
        config->recoveryOnly = true; config->executablePath.clear(); config->expectedSha256.clear();
    }
    const auto primary = std::make_shared<WindowsHysteria2Runtime>(primaryConfig, guard, primaryProcess);
    const auto reserve = std::make_shared<WindowsHysteria2Runtime>(reserveConfig, guard, reserveProcess);
    devour::agent::WindowsHysteria2RuntimePool pool(primary, reserve);
    policy->leases = {WindowsHysteria2BootstrapLuid, WindowsHysteria2BootstrapLuid - 5U, 800U};
    policy->refs = {{91U, WindowsHysteria2BootstrapLuid}, {92U, WindowsHysteria2BootstrapLuid - 5U}, {93U, 800U}};
    expect(pool.capacity() == 0U && !pool.supportsStandby() &&
               !pool.startConfiguredStandby("disabled", managedProfile()).created() &&
               pool.recover().succeeded() && pool.releaseProtection().succeeded() &&
               policy->leases == std::vector<std::uint64_t>{800U} && policy->refs.size() == 1U &&
               policy->refs.contains(93U) && primaryProcess->startCalls == 0U && reserveProcess->startCalls == 0U &&
               guard->disableCalls == 0U,
           "disabled Hy2 recovery needed an executable or swept another protocol's shared debt");
}

void cleanHy2SlotsRepeatNativeCleanupAndFreshScansRetireNewDebt()
{
    using namespace devour::agent;
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto policy = std::make_shared<FakeUserspaceNetworkPolicy>();
    const auto primaryProcess = std::make_shared<FakeProcessApi>();
    const auto reserveProcess = std::make_shared<FakeProcessApi>();
    auto primaryConfig = managedConfiguration(policy, WindowsUserspaceSlot::Primary);
    bool legacyClean = true;
    unsigned legacyScans = 0U;
    primaryConfig.legacyFirewallCleanup = [&] { ++legacyScans; return legacyClean; };
    const auto primary = std::make_shared<WindowsHysteria2Runtime>(primaryConfig, guard, primaryProcess,
        std::make_shared<FakeReserveProbe>());
    const auto reserve = std::make_shared<WindowsHysteria2Runtime>(managedConfiguration(
        policy, WindowsUserspaceSlot::Reserve), guard, reserveProcess, std::make_shared<FakeReserveProbe>());
    WindowsHysteria2RuntimePool pool(primary, reserve);
    expect(pool.recover().succeeded() && primaryProcess->stopAllCalls == 1U &&
        reserveProcess->stopAllCalls == 1U, "initial Hy2 recovery skipped exact slot cleanup");
    // Correctness-first restoration: each of three registry sweeps freshly
    // enters both native slots (six process/firewall cleanup callbacks).
    for (unsigned sweep = 0U; sweep < 3U; ++sweep)
        expect(pool.stopAll().succeeded(), "clean Hy2 slot rejected repeated Stop");
    expect(primaryProcess->stopAllCalls == 4U && reserveProcess->stopAllCalls == 4U && legacyScans == 4U,
        "no-debt Hy2 sweep skipped fresh native process/firewall cleanup");
    policy->leases.push_back(WindowsHysteria2BootstrapLuid);
    policy->refs[91U] = WindowsHysteria2BootstrapLuid;
    expect(primary->cleanupDebt() && pool.stopAll().succeeded() && !primary->cleanupDebt() &&
        primaryProcess->stopAllCalls == 5U && reserveProcess->stopAllCalls == 5U,
        "fresh Hy2 cleanup failed to retire new exact-slot journal debt");
    expect(pool.recover().succeeded() && primaryProcess->stopAllCalls == 6U &&
        reserveProcess->stopAllCalls == 6U,
        "explicit Hy2 recovery skipped either exact slot cleanup");
    const auto started = pool.startConfigured("hy2-fresh-after-proof", managedProfile());
    expect(started.created() && pool.stop(started.handle).succeeded() &&
        primaryProcess->stopCalls == 1U && !primaryProcess->active,
        "fresh Hy2 process did not complete owned teardown");
    const auto stops = primaryProcess->stopAllCalls;
    expect(pool.stopAll().succeeded() && primaryProcess->stopAllCalls == stops + 1U,
        "completed Hy2 teardown skipped the next fresh native cleanup");
    legacyClean = false;
    const auto scans = legacyScans;
    expect(pool.recover().succeeded() && legacyScans == scans + 1U &&
        pool.stopAll().succeeded() && legacyScans == scans + 2U,
        "failed optional legacy cleanup was treated as proven absent instead of retried");
    legacyClean = true;
    expect(pool.stopAll().succeeded() && legacyScans == scans + 3U &&
        pool.stopAll().succeeded() && legacyScans == scans + 4U,
        "positive legacy cleanup suppressed the following fresh scan");
}

void startupIsLeakGuardedBeforeProcess()
{
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto process = std::make_shared<FakeProcessApi>();
    WindowsHysteria2Runtime runtime(configuration(), guard, process);
    const auto result = runtime.start("candidate-hy2", endpoint(), 1500U, yaml());
    expect(result.created() && process->startCalls == 1U &&
               guard->installLuids.size() == 2U &&
               guard->installLuids[0] == WindowsHysteria2BootstrapLuid &&
               guard->installLuids[1] == 91U &&
               guard->removeLuids.front() ==
                   WindowsHysteria2BootstrapLuid &&
               guard->active == std::vector<std::uint64_t>{91U},
           "Hysteria process did not transition bootstrap guard to TUN guard");
    const auto health = runtime.health(result.handle);
    expect(health.engineHealthy && health.nativeAuthenticated &&
               health.rxObserved && !health.hardFailure &&
               health.rxBytes == 42U && health.txBytes == 17U,
           "Hysteria native/WFP health was not combined");
    expect(runtime.stop(result.handle).succeeded() && !process->active &&
               guard->active.empty() && guard->disableCalls == 0U,
           "Hysteria stop did not clean process and TUN permit");
}

void adapterGuidMatchesPinnedSingTunDerivation()
{
    const auto guid = devour::agent::windowsHysteria2AdapterGuid("DevourHy2");
    constexpr std::array<std::uint8_t, 16> expected{
        0x8dU, 0xfeU, 0x71U, 0xd5U, 0x99U, 0xeaU, 0x07U, 0x48U,
        0xd7U, 0x9bU, 0xe7U, 0x04U, 0x3fU, 0xa6U, 0xc7U, 0xb9U,
    };
    expect(guid == expected &&
               devour::agent::windowsHysteria2AdapterGuid("DevourHy2S1") ==
                   devour::agent::windowsUserspaceSlotIdentity(devour::agent::ProtocolEngineKind::Hysteria2,
                       devour::agent::WindowsUserspaceSlot::Reserve).adapterGuid &&
               devour::agent::windowsHysteria2AdapterGuid("DevourHy2S1") != guid &&
               !devour::agent::windowsHysteria2AdapterGuid("hysteria").has_value(),
           "Hysteria adapter GUID drifted from sing-tun's Wintun derivation");
}

void processFailureRemovesBootstrapPermit()
{
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto process = std::make_shared<FakeProcessApi>();
    process->failStart = true;
    WindowsHysteria2Runtime runtime(configuration(), guard, process);
    const auto result = runtime.start("candidate-hy2", endpoint(), 1500U, yaml());
    expect(result.error == VpnAdapterError::EngineStartFailure &&
               guard->active.empty() && process->stopAllCalls == 1U &&
               guard->disableCalls == 0U,
           "failed Hysteria start left a bootstrap exception");
}

void connectCancellationCrossesAdapterRuntimeAndNativeBoundaries()
{
    const auto process = std::make_shared<FakeProcessApi>();
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto runtime = std::make_shared<WindowsHysteria2Runtime>(configuration(), guard, process);
    devour::agent::Hysteria2Adapter adapter(runtime);
    adapter.requestConnectCancellation();
    expect(process->connectCancelled, "Hysteria cancellation stopped before the native boundary");
    adapter.resetConnectCancellation();
    expect(!process->connectCancelled, "Hysteria new-connect reset did not reach the native boundary");
    devour::agent::WindowsSystemHysteria2ProcessApi native;
    native.requestConnectCancellation();
    expect(!native.start({}, {}).has_value(),
        "already-cancelled native Hysteria start reached validation or process creation");
}

void foreignOlderWintunRefusalPrecedesEveryNetworkMutation()
{
    const auto process = std::make_shared<FakeProcessApi>();
    const auto guard = std::make_shared<FakeLeakGuard>();
    WindowsHysteria2Runtime runtime(configuration(), guard, process);
    process->preflightError = VpnAdapterError::SharedDriverUpgradeRequired;
    expect(runtime.start("hy2-driver-refusal", endpoint(), 1500U, yaml()).error ==
        VpnAdapterError::SharedDriverUpgradeRequired && process->startCalls == 0U &&
        guard->installLuids.empty(),
        "foreign old/unknown Wintun refusal happened after process or network mutation");
    process->preflightError = VpnAdapterError::None;
    process->failStart = true;
    process->startError = VpnAdapterError::SharedDriverUpgradeRequired;
    expect(runtime.start("hy2-driver-race", endpoint(), 1500U, yaml()).error ==
        VpnAdapterError::SharedDriverUpgradeRequired && guard->active.empty(),
        "native launch-time driver refusal lost its precise reason or bootstrap cleanup");
}

void childExitReasonSurvivesStartupAndHealthFailure()
{
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto process = std::make_shared<FakeProcessApi>();
    WindowsHysteria2Runtime runtime(configuration(), guard, process);
    process->failStart = true;
    process->startupExitCode = 17U;
    expect(runtime.start("candidate-hy2", endpoint(), 1500U, yaml()).error == VpnAdapterError::EngineExited &&
        guard->active.empty(), "Hy2 child exit was hidden behind generic adapter creation failure");
    process->failStart = false;
    process->startupExitCode.reset();
    const auto started = runtime.start("candidate-hy2", endpoint(), 1500U, yaml());
    expect(started.created(), "failed Hy2 attempt poisoned retry");
    process->healthExitCode = 29U;
    const auto health = runtime.health(started.handle);
    expect(health.hardFailure && health.error == VpnAdapterError::EngineExited,
        "an unexpected active Hy2 exit did not carry its fixed failure category");
}

void fatalEngineMessagesAreRedactedToFixedCategories()
{
    using Category = devour::agent::WindowsHysteria2FatalCategory;
    const auto classify = devour::agent::classifyWindowsHysteria2FatalLogLine;
    expect(classify(R"j({"level":"fatal","msg":"failed to initialize client","error":"secret endpoint and credential"})j") ==
               Category::ClientInitialization &&
        classify(R"j({"level":"fatal","msg":"failed to run TUN","error":"private Windows path"})j") ==
               Category::TunInitialization &&
        classify(R"j({"level":"fatal","msg":"failed to run SOCKS5 server"})j") == Category::LocalProxy,
        "pinned Hy2 fatal messages were discarded instead of fixed numeric categories");
    expect(classify(R"j({"level":"warn","msg":"failed to initialize client"})j") == Category::None &&
        classify(R"j({"level":"fatal","msg":"unknown private text","error":"failed to run TUN"})j") == Category::None &&
        classify(R"j({"level":"fatal","msg":"failed to run TUN","nested":{"msg":"failed to initialize client"}})j") ==
            Category::TunInitialization &&
        classify(std::string(4097U, 'x')) == Category::None,
        "Hy2 fatal classifier trusted arbitrary, nested or oversized output");
    expect(devour::agent::detail::windowsUserspaceDiagnosticProtocol(
        devour::agent::ProtocolEngineKind::Hysteria2) == 4U,
        "Hy2 child-exit diagnostics used a different protocol ordinal than the session");
    using Failure = devour::agent::WindowsHysteria2InitializationFailure;
    const auto subtype = [](const std::string& error) {
        return devour::agent::classifyWindowsHysteria2InitializationFailure(
            std::string(R"j({"level":"fatal","msg":"failed to initialize client","error":")j") +
                error + R"j("})j");
    };
    expect(subtype("connect error: tls: failed to verify certificate: x509: certificate signed by unknown authority") == Failure::CertificateTrust &&
        subtype("connect error: x509: certificate is valid for private.example, not another.example") == Failure::CertificateName &&
        subtype("connect error: no certificate matches the pinned hash") == Failure::CertificatePin &&
        subtype("authentication error, HTTP status code: 401") == Failure::Authentication401 &&
        subtype("authentication error, HTTP status code: 403") == Failure::Authentication403 &&
        subtype("connect error: timeout: no recent network activity") == Failure::Timeout &&
        subtype("connect error: context deadline exceeded") == Failure::Timeout &&
        subtype("connect error: dial udp: connection refused") == Failure::SocketRefused &&
        subtype("connect error: network is unreachable") == Failure::SocketUnreachable &&
        subtype("invalid config: private-field: private-value") == Failure::Configuration &&
        subtype("connect error: PROTOCOL_VIOLATION") == Failure::QuicTransport &&
        subtype("private endpoint and credential") == Failure::Unknown,
        "Hy2 initialization failure lost its bounded, redacted subtype");
    expect(devour::agent::classifyWindowsHysteria2InitializationFailure(
        R"j({"level":"fatal","msg":"failed to run TUN","error":"connection refused"})j") == Failure::None &&
        devour::agent::classifyWindowsHysteria2InitializationFailure(
        R"j({"level":"fatal","msg":"failed to initialize client","nested":{"error":"connection refused"}})j") == Failure::Unknown &&
        devour::agent::classifyWindowsHysteria2InitializationFailure(std::string(4097U, 'x')) == Failure::None,
        "Hy2 initialization subtype accepted another event, nested field or oversized log");
}

void failedCleanupDoesNotEraseThePrimaryEngineReason()
{
    const auto parent = std::filesystem::temp_directory_path() /
        ("devour-hy2-primary-error-" + std::to_string(GetCurrentProcessId()) + "-" +
         std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    expect(std::filesystem::create_directory(parent), "diagnostic parent creation failed");
    const auto directory = parent / "diagnostics";
    expect(devour::diagnostics::start({.directory = directory, .role = devour::diagnostics::Role::Agent}),
        "Hy2 diagnostic test sink did not start");
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto process = std::make_shared<FakeProcessApi>();
    {
        WindowsHysteria2Runtime runtime(configuration(), guard, process);
        process->failStart = true;
        process->failStop = true;
        process->startupExitCode = 17U;
        expect(runtime.start("candidate-with-secret-name", endpoint(), 1500U, yaml()).error ==
            VpnAdapterError::CleanupFailure, "Hy2 cleanup debt was hidden behind its primary engine error");
        process->failStop = false;
        expect(runtime.stopAll().succeeded(), "Hy2 cleanup retry failed");
    }
    devour::diagnostics::stop();
    std::ifstream stream(directory / "diagnostic-current.jsonl", std::ios::binary);
    const std::string contents((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
    expect(contents.find("\"operation\":111") != std::string::npos &&
        contents.find("\"adapter_error\":13") != std::string::npos &&
        contents.find("\"protocol\":4") != std::string::npos &&
        contents.find("candidate-with-secret-name") == std::string::npos &&
        contents.find("203.0.113.8") == std::string::npos,
        "Hy2 cleanup failure erased the primary numeric reason or leaked private input");
    stream.close();
    std::error_code ignored;
    std::filesystem::remove_all(parent, ignored);
}

void realGuardFailureStopsProcess()
{
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto process = std::make_shared<FakeProcessApi>();
    guard->failReal = true;
    WindowsHysteria2Runtime runtime(configuration(), guard, process);
    const auto result = runtime.start("candidate-hy2", endpoint(), 1500U, yaml());
    expect(result.error == VpnAdapterError::NetworkGuardFailure &&
               process->stopCalls == 1U && !process->active &&
               guard->active.empty() && guard->disableCalls == 0U,
           "Hysteria accepted an unguarded TUN or leaked its process");
}

void invalidEngineDigestFailsClosed()
{
    auto invalid = configuration();
    invalid.expectedSha256.front() =
        invalid.expectedSha256.front() == '0' ? '1' : '0';
    expect(!devour::agent::isValidWindowsHysteria2RuntimeConfiguration(
               invalid),
           "wrong Hysteria engine digest was accepted");
}

void failedCleanupRetainsProtectionAndReportsFailure()
{
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto process = std::make_shared<FakeProcessApi>();
    WindowsHysteria2Runtime runtime(configuration(), guard, process);
    const auto result = runtime.start("candidate-hy2", endpoint(), 1500U, yaml());
    expect(result.created(), "start failed");
    process->failStop = true;
    expect(runtime.stop(result.handle).error == VpnAdapterError::CleanupFailure &&
               guard->disableCalls == 0U && !runtime.instances().empty(),
           "failed process cleanup was hidden or released protection");
    process->failStop = false;
    expect(runtime.stop(result.handle).succeeded() && runtime.instances().empty() &&
               guard->disableCalls == 0U,
           "cleanup retry released protection");
    expect(runtime.recover().succeeded() && guard->disableCalls == 0U,
           "recovery released retained protection");
}

void connectionStateFollowsTheEngineLog()
{
    using devour::agent::WindowsHysteria2LogEvent;
    using devour::agent::classifyWindowsHysteria2LogLine;
    const auto classify = [](const std::string_view line) {
        return classifyWindowsHysteria2LogLine(line);
    };
    constexpr auto Connected = WindowsHysteria2LogEvent::Connected;
    constexpr auto Lost = WindowsHysteria2LogEvent::ConnectionLost;
    constexpr auto None = WindowsHysteria2LogEvent::None;
    expect(classify(R"j({"level":"info","ts":1,"msg":"connected to server","count":2})j") == Connected,
           "a connect was not recognised");
    expect(classify(R"j({"level":"info","msg":"Devour QUIC connection closed"})j") == Lost,
           "a fixed native QUIC closure was not recognised");
    // Flow log text is not authoritative: native closure has its own event.
    expect(classify(R"j({"level":"warn","msg":"TUN TCP error","error":"connection closed: timeout: no recent network activity"})j") == None &&
               classify(R"j({"level":"warn","msg":"TUN UDP error","error":"connection closed"})j") == None &&
               classify(R"j({"level":"warn","msg":"TUN UDP error","error":"connect error: timeout: handshake did not complete in time"})j") == None &&
               classify(R"j({"level":"warn","msg":"TUN TCP error","error":"authentication error, HTTP status code: 404"})j") == None &&
               classify(R"j({"level":"warn","msg":"TUN TCP error","error":"timeout: no recent network activity"})j") == None &&
               classify(R"j({"level":"warn","msg":"TUN TCP error","error":"Application error 0x0 (remote)"})j") == None &&
               classify(R"j({"level":"warn","msg":"TUN UDP error","error":"Application error 0x100 (remote): server shutting down"})j") == None &&
               classify(R"j({"level":"warn","msg":"TUN TCP error","error":"received a stateless reset"})j") == None,
           "flow or diagnostic request text became native connection loss");
    // The server could not reach a target - whatever the nested text - and
    // plain stream ends say nothing about the connection.
    expect(classify(R"j({"level":"warn","msg":"TUN TCP error","error":"dial error: connection refused"})j") == None &&
               classify(R"j({"level":"warn","msg":"TUN TCP error","error":"dial error: connection closed"})j") == None &&
               classify(R"j({"level":"warn","msg":"TUN TCP error","error":"dial error: timeout: no recent network activity"})j") == None &&
               classify(R"j({"level":"warn","msg":"TUN TCP error","error":"dial error: connect error: Application error 0x0"})j") == None &&
               classify(R"j({"level":"warn","msg":"TUN UDP error","error":"EOF"})j") == None &&
               classify(R"j({"level":"warn","msg":"TUN TCP error","error":"stream 4 canceled by remote with error code 0"})j") == None,
           "a target or stream error was taken for a connection loss");
    // Only the top-level fields decide.
    expect(classify(R"j({"level":"warn","msg":"TUN TCP error","reqAddr":"connected to server","error":"EOF"})j") == None &&
               classify(R"j({"level":"info","msg":"TUN listening","note":"connection closed"})j") == None &&
               classify("connection closed") == None &&
               classify(R"j({"msg":"connected to server")j") == None,
           "text outside the top-level fields was classified");

    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto process = std::make_shared<FakeProcessApi>();
    WindowsHysteria2Runtime runtime(configuration(), guard, process);
    const auto result = runtime.start("candidate-hy2", endpoint(), 1500U, yaml());
    expect(result.created(), "connection-state fixture start failed");
    process->connectionUp = false;
    const auto lost = runtime.health(result.handle);
    expect(lost.engineHealthy && !lost.nativeAuthenticated && !lost.hardFailure &&
               lost.rxObserved && lost.entryLiveness == devour::agent::EntryLiveness::Dead,
           "a lost Hysteria connection stayed authenticated");
    process->connectionUp = true;
    expect(runtime.health(result.handle).nativeAuthenticated,
           "a reconnect did not restore the connection");
}

void authenticatedHysteriaIsReadyWithoutTunReceive()
{
    // Readiness is the authenticated connection: a guarded, connected engine
    // whose TUN counters show nothing received yet is ready, while the wire
    // keeps rxObserved == (rxBytes != 0).
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto process = std::make_shared<FakeProcessApi>();
    WindowsHysteria2Runtime runtime(configuration(), guard, process);
    const auto result = runtime.start("candidate-hy2", endpoint(), 1500U, yaml());
    expect(result.created(), "zero-receive fixture start failed");
    process->rxBytes = 0U;
    const auto quiet = runtime.health(result.handle);
    expect(!quiet.rxObserved && quiet.rxBytes == 0U && !quiet.receiveRequired &&
               devour::agent::vpnAdapterReady(quiet),
           "an authenticated Hysteria2 engine with no TUN receive was not ready");
    process->connectionUp = false;
    expect(!devour::agent::vpnAdapterReady(runtime.health(result.handle)),
           "a lost Hysteria2 connection stayed ready");
    process->connectionUp = true;
    guard->observeHealthy = false;
    expect(!devour::agent::vpnAdapterReady(runtime.health(result.handle)),
           "an unguarded Hysteria2 engine was ready");
}

void logLinesAreBoundedWhole()
{
    using devour::agent::WindowsHysteria2LogLines;
    const auto collect = [](WindowsHysteria2LogLines& lines,
                            const std::string_view chunk,
                            std::vector<std::string>& out) {
        lines.feed(chunk, [&out](const std::string_view line) {
            out.emplace_back(line);
        });
    };
    const std::string connected = R"j({"msg":"connected to server"})j";
    const std::string next = R"j({"msg":"TUN listening"})j";

    // A complete line over the cap, connect message and all, is dropped;
    // the next line is not.
    {
        WindowsHysteria2LogLines lines;
        std::vector<std::string> out;
        const std::string oversized = R"j({"msg":"connected to server","pad":")j" +
            std::string(WindowsHysteria2LogLines::MaximumLineBytes, 'x') + "\"}";
        collect(lines, oversized + "\n" + next + "\n", out);
        expect(out == std::vector<std::string>{next},
               "an oversized complete line was not dropped whole");
    }
    // An oversized line arriving in pieces is dropped up to its own newline:
    // a valid JSON tail of it never becomes a line of its own.
    {
        WindowsHysteria2LogLines lines;
        std::vector<std::string> out;
        collect(lines, std::string(3000U, 'x'), out);
        collect(lines, std::string(2000U, 'x'), out);
        collect(lines, connected, out);
        collect(lines, "\n" + next + "\n", out);
        expect(out == std::vector<std::string>{next},
               "the tail of an oversized fragmented line was taken for a line");
    }
    // Ordinary lines split across chunks are joined, in order.
    {
        WindowsHysteria2LogLines lines;
        std::vector<std::string> out;
        collect(lines, connected.substr(0U, 10U), out);
        collect(lines, connected.substr(10U) + "\n" + next.substr(0U, 5U), out);
        collect(lines, next.substr(5U) + "\n", out);
        expect(out == std::vector<std::string>{connected, next},
               "lines split across chunks were not joined in order");
    }
}

void initializationReasonSurvivesTypedFailureAndExitCode()
{
    using namespace devour::agent;
    for (const auto& [failure, expected] : std::vector<std::pair<WindowsHysteria2InitializationFailure, VpnAdapterError>>{
        {WindowsHysteria2InitializationFailure::Timeout, VpnAdapterError::ConnectDeadlineExceeded},
        {WindowsHysteria2InitializationFailure::QuicTransport, VpnAdapterError::ConnectDeadlineExceeded},
        {WindowsHysteria2InitializationFailure::Authentication401, VpnAdapterError::Unauthorized},
        {WindowsHysteria2InitializationFailure::Authentication403, VpnAdapterError::Unauthorized},
        {WindowsHysteria2InitializationFailure::CertificatePin, VpnAdapterError::CertificatePinFailure},
        {WindowsHysteria2InitializationFailure::CertificateName, VpnAdapterError::CertificatePinFailure},
        {WindowsHysteria2InitializationFailure::CertificateTrust, VpnAdapterError::CertificatePinFailure}}) {
        expect(windowsHysteria2InitializationAdapterError(failure) == expected,
            "Hy2 QUIC/auth/certificate reason became a generic start error");
        const auto guard = std::make_shared<FakeLeakGuard>();
        const auto process = std::make_shared<FakeProcessApi>();
        process->failStart = true;
        process->startupExitCode = 1U;
        process->startError = expected;
        WindowsHysteria2Runtime runtime(configuration(), guard, process);
        expect(runtime.start("hy2-typed", endpoint(), 1500U, yaml()).error == expected,
            "child exit hid the more precise Hy2 initialization reason");
    }
}

void activeHy2NativeQuicSurvivesMissingFailedAndBrokenDiagnostics()
{
    using namespace devour::agent;
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto policy = std::make_shared<FakeUserspaceNetworkPolicy>();
    const auto process = std::make_shared<FakeProcessApi>();
    const auto probe = std::make_shared<FakeReserveProbe>();
    std::chrono::steady_clock::time_point now{};
    auto config = managedConfiguration(policy, WindowsUserspaceSlot::Primary);
    config.monotonicNow = [&] { return now; };
    WindowsHysteria2Runtime runtime(config, guard, process, probe);
    const auto started = runtime.startConfigured("hy2-active-proof", managedProfile());
    expect(started.created() && vpnAdapterReady(runtime.health(started.handle)) &&
        !runtime.health(started.handle).egressProbeHealthy,
        "native QUIC authentication did not establish Hy2 independently of public proof");
    VpnStandbyProbeContext context;
    context.selection.candidateId = "hy2-active-proof";
    expect(runtime.armStandbyReadiness(started.handle, context).succeeded(), "active Hy2 proof did not arm");
    now += std::chrono::seconds(60);
    const auto expired = runtime.health(started.handle);
    expect(vpnAdapterReady(expired) && !expired.hardFailure && !expired.egressProbeHealthy &&
        !expired.confirmedEgressFailure && expired.error == VpnAdapterError::None,
        "missing diagnostic proof became native QUIC failure");
    probe->hardFailure = true;
    expect(vpnAdapterReady(runtime.health(started.handle)) &&
        !runtime.health(started.handle).confirmedEgressFailure,
        "probe-local machinery failure became entry failure or a completed egress failure");
    probe->hardFailure = false;
    probe->realHttpReply = classifyWindowsTunnelProbeHttpResponse(204U, WindowsTunnelProbeBinding::Bound,
        classifyWindowsTunnelProbeExitRegion("de", std::nullopt));
    expect(vpnAdapterReady(runtime.health(started.handle)),
        "public HTTPS success altered native QUIC readiness");
    probe->realHttpReply = classifyWindowsTunnelProbeHttpResponse(204U, WindowsTunnelProbeBinding::Bound,
        classifyWindowsTunnelProbeExitRegion("de", std::string_view("pl")));
    probe->sequence = 3U;
    probe->consecutiveFailures = 2U;
    expect(vpnAdapterReady(runtime.health(started.handle)), "healthy temporary exit was mistaken for dead Hy2");
    probe->failArm = true;
    expect(!runtime.armStandbyReadiness(started.handle, context).succeeded() &&
        vpnAdapterReady(runtime.health(started.handle)),
        "diagnostic worker arm failure invalidated native QUIC authentication");
    process->connectionUp = false;
    const auto closed = runtime.health(started.handle);
    expect(!vpnAdapterReady(closed) && closed.entryLiveness == EntryLiveness::Unknown &&
        closed.engineHealthy && !closed.nativeAuthenticated,
        "cached public proof asserted new authentication after a native QUIC closure");
    process->connectionUp = true;
    expect(vpnAdapterReady(runtime.health(started.handle)), "native QUIC reconnect did not restore readiness");
    process->active = false;
    expect(runtime.health(started.handle).hardFailure,
        "actual native process death survived successful public proof");
}

void activeHy2QuicClosureAllowsOneBoundedReconnectWindow()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto policy = std::make_shared<FakeUserspaceNetworkPolicy>();
    const auto process = std::make_shared<FakeProcessApi>();
    auto now = std::chrono::steady_clock::time_point{} + 1h;
    auto config = managedConfiguration(policy, WindowsUserspaceSlot::Primary);
    config.monotonicNow = [&] { return now; };
    WindowsHysteria2Runtime runtime(config, guard, process, std::make_shared<FakeReserveProbe>());
    const auto started = runtime.startConfigured("hy2-quic-reconnect", managedProfile());
    expect(started.created() && vpnAdapterReady(runtime.health(started.handle)),
        "Hysteria2 reconnect fixture could not establish native QUIC");
    process->connectionUp = false;
    const auto lost = runtime.health(started.handle);
    expect(lost.engineHealthy && !lost.hardFailure && !lost.nativeAuthenticated &&
        lost.entryLiveness == EntryLiveness::Unknown && !lost.peerStatisticsAvailable,
        "first QUIC closure bypassed bounded reconnect grace");
    now += 3s;
    process->connectionUp = true;
    expect(vpnAdapterReady(runtime.health(started.handle)), "quick QUIC reconnect did not restore readiness");
    process->connectionUp = false;
    now += 1s;
    expect(runtime.health(started.handle).entryLiveness == EntryLiveness::Unknown,
        "new QUIC closure inherited a previous reconnect deadline");
    now += 9s;
    expect(runtime.health(started.handle).entryLiveness == EntryLiveness::Unknown,
        "persistent QUIC loss expired before its ten-second deadline");
    now += 1s;
    expect(runtime.health(started.handle).entryLiveness == EntryLiveness::Dead,
        "persistent QUIC loss outlived its bounded reconnect window");
}

void idleHy2QuicClosureWakesItsPrivateProbe()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto policy = std::make_shared<FakeUserspaceNetworkPolicy>();
    const auto process = std::make_shared<FakeProcessApi>();
    const auto probe = std::make_shared<FakeReserveProbe>();
    auto now = std::chrono::steady_clock::time_point{} + 1h;
    auto config = managedConfiguration(policy, WindowsUserspaceSlot::Primary);
    config.monotonicNow = [&] { return now; };
    WindowsHysteria2Runtime runtime(config, guard, process, probe);
    const auto started = runtime.startConfigured("hy2-idle-reconnect", managedProfile());
    VpnStandbyProbeContext context;
    context.selection.candidateId = "hy2-idle-reconnect";
    probe->good = true;
    expect(started.created() && runtime.armStandbyReadiness(started.handle, context).succeeded() &&
        vpnAdapterReady(runtime.health(started.handle)) && probe->refreshCalls == 0U,
        "idle Hysteria2 reconnect fixture could not establish native QUIC and private proof");
    process->connectionUp = false;
    expect(runtime.health(started.handle).entryLiveness == EntryLiveness::Unknown &&
        probe->refreshCalls == 1U, "idle QUIC closure failed to wake the private probe before the deadline");
    now += 9s;
    expect(runtime.health(started.handle).entryLiveness == EntryLiveness::Unknown &&
        probe->refreshCalls == 1U, "an in-progress reconnect lost or restarted its grace");
    process->connectionUp = true;
    now += 2s;
    expect(vpnAdapterReady(runtime.health(started.handle)),
        "the first private request could not restore QUIC after an idle closure");
}

void activeHy2FailedCyclesStayDiagnosticAndFreshSuccessClearsFailure()
{
    using namespace devour::agent;
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto policy = std::make_shared<FakeUserspaceNetworkPolicy>();
    const auto process = std::make_shared<FakeProcessApi>();
    const auto probe = std::make_shared<FakeReserveProbe>();
    std::chrono::steady_clock::time_point now{};
    auto config = managedConfiguration(policy, WindowsUserspaceSlot::Primary);
    config.monotonicNow = [&] { return now; };
    WindowsHysteria2Runtime runtime(config, guard, process, probe);
    const auto active = runtime.startConfigured("hy2-cycle-proof", managedProfile());
    VpnStandbyProbeContext context;
    context.selection.candidateId = "hy2-cycle-proof";
    expect(active.created() && runtime.armStandbyReadiness(active.handle, context).succeeded() &&
        vpnAdapterReady(runtime.health(active.handle)), "Hy2 native readiness waited for first public TCP proof");
    probe->good = true;
    expect(vpnAdapterReady(runtime.health(active.handle)), "first public TCP proof invalidated native Hy2 readiness");
    probe->good = false;
    probe->sequence = 2U;
    probe->consecutiveFailures = 1U;
    for (int read = 0; read < 4; ++read)
        expect(vpnAdapterReady(runtime.health(active.handle)), "one cached failed cycle dropped active Hy2");
    // A success at cycle 3 occurred between observations; cycle 4 is only the
    // first consecutive failure, even though the client saw failures 2 and 4.
    probe->sequence = 4U;
    expect(vpnAdapterReady(runtime.health(active.handle)), "an unobserved success failed to reset Hy2 cycles");
    probe->sequence = 5U;
    probe->consecutiveFailures = 2U;
    const auto failedEgress = runtime.health(active.handle);
    expect(vpnAdapterReady(failedEgress) && failedEgress.confirmedEgressFailure &&
        failedEgress.engineHealthy && failedEgress.nativeAuthenticated && !failedEgress.hardFailure &&
        !failedEgress.egressProbeHealthy && !failedEgress.dnsHealthy,
        "two completed Hy2 failures invalidated native authentication or lost their diagnostic category");
    probe->good = true;
    probe->sequence = 6U;
    probe->consecutiveFailures = 0U;
    expect(vpnAdapterReady(runtime.health(active.handle)) && !runtime.health(active.handle).confirmedEgressFailure,
        "fresh TCP success failed to restore Hy2 or clear its egress-only category");
    now += std::chrono::milliseconds(14999);
    expect(vpnAdapterReady(runtime.health(active.handle)), "cached public proof invalidated native Hy2 readiness");
    now += std::chrono::milliseconds(1);
    expect(vpnAdapterReady(runtime.health(active.handle)), "stalled diagnostic producer invalidated native QUIC");
    ++probe->sequence;
    expect(vpnAdapterReady(runtime.health(active.handle)), "a completed fresh cycle did not restore Hy2 after producer stall");
    probe->good = false;
    probe->sequence = 1U;
    expect(vpnAdapterReady(runtime.health(active.handle)), "diagnostic producer restart invalidated native QUIC");
    process->witness->alive = false;
    expect(runtime.health(active.handle).hardFailure, "cached Hy2 proof survived loss of owned process");
}

void hy2PromotionRequiresNativeOwnershipAndKeepsCommittedPathWithoutPublicProof()
{
    using namespace devour::agent;
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto policy = std::make_shared<FakeUserspaceNetworkPolicy>();
    const auto process = std::make_shared<FakeProcessApi>();
    const auto probe = std::make_shared<FakeReserveProbe>();
    WindowsHysteria2Runtime runtime(managedConfiguration(policy, WindowsUserspaceSlot::Reserve), guard, process, probe);
    const auto standby = runtime.startConfiguredStandby("hy2-native-promotion", managedProfile());
    expect(standby.created(), "Hy2 native-promotion fixture did not start");
    process->connectionUp = false;
    expect(!runtime.promoteStandby(standby.handle).succeeded() && !policy->payloadActive[process->luidValue],
        "dead native QUIC reserve was committed");
    process->connectionUp = true;
    ++process->witness->token;
    expect(!runtime.promoteStandby(standby.handle).succeeded() && runtime.health(standby.handle).hardFailure,
        "foreign process witness authenticated or committed a reserve");
    process->witness->token = process->tokenValue;
    VpnStandbyProbeContext context;
    context.selection.candidateId = "hy2-native-promotion";
    expect(runtime.armStandbyReadiness(standby.handle, context).succeeded(), "Hy2 native-promotion probe did not arm");
    probe->good = true;
    expect(runtime.health(standby.handle).probeFresh, "Hy2 native-promotion fixture had no independent proof");
    policy->afterPromote = [probe] { probe->good = false; probe->hardFailure = true; };
    expect(runtime.promoteStandby(standby.handle).succeeded() && policy->payloadActive[process->luidValue] &&
        vpnAdapterReady(runtime.health(standby.handle)) && !runtime.health(standby.handle).egressProbeHealthy,
        "post-commit public proof loss rolled back or suspended natively alive Hy2");
    process->connectionUp = false;
    expect(!vpnAdapterReady(runtime.health(standby.handle)), "committed Hy2 ignored genuine native QUIC closure");
    expect(runtime.stop(standby.handle).succeeded(), "committed Hy2 fixture cleanup failed");
    process->connectionUp = true;
    policy->afterPromote = {};
    const auto dyingReserve = runtime.startConfiguredStandby("hy2-native-dies-at-commit", managedProfile());
    expect(dyingReserve.created(), "Hy2 native-failure promotion fixture did not start");
    policy->afterPromote = [process] { process->connectionUp = false; };
    expect(!runtime.promoteStandby(dyingReserve.handle).succeeded() &&
        !vpnAdapterReady(runtime.health(dyingReserve.handle)),
        "promotion retained success after native QUIC died at route commitment");
}

void disconnectCompletesHy2RetirementBeforeTheNextStart()
{
    using namespace devour::agent;
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto policy = std::make_shared<FakeUserspaceNetworkPolicy>();
    const auto process = std::make_shared<FakeProcessApi>();
    const auto probe = std::make_shared<FakeReserveProbe>();
    process->retireAsynchronously = true;
    WindowsHysteria2Runtime runtime(managedConfiguration(policy, WindowsUserspaceSlot::Primary), guard, process, probe);
    const auto active = runtime.startConfigured("hy2-retire-background", managedProfile());
    expect(active.created(), "Hy2 background retirement fixture did not start");
    process->failStop = true;
    expect(runtime.stop(active.handle).succeeded() && runtime.instances().empty() &&
        !policy->leases.empty() && process->deferredCleanup && process->active,
        "first Hy2 Stop failed or dropped the owned worker's endpoint escape");
    expect(runtime.startConfigured("hy2-still-releasing", managedProfile()).error == VpnAdapterError::CleanupFailure &&
        process->waitCalls == 1U && process->startCalls == 1U,
        "same-slot Hy2 start bypassed its release wait");
    expect(runtime.ownedRetirementPending(), "Hy2 lost its positive owned-retirement handoff");
    process->cleanupTerminal = true;
    expect(runtime.startConfigured("hy2-terminal-debt", managedProfile()).error == VpnAdapterError::RetirementDebt &&
        !runtime.ownedRetirementPending() && process->startCalls == 1U && process->deferredCleanup && process->active,
        "terminal Hy2 retirement was hidden by CleanupFailure or permitted unproven slot reuse");
    process->cleanupTerminal = false;
    process->failStop = false;
    expect(runtime.startConfigured("hy2-after-retirement", managedProfile()).created(),
        "Hy2 could not reuse its positively retired fixed slot");
    expect(process->waitCalls == 2U && !process->deferredCleanup && process->observedWaitBudget > std::chrono::seconds(9) &&
        process->observedWaitBudget <= std::chrono::seconds(10), "Hy2 release wait escaped the separate ten-second budget");
}

void terminalHy2SlotDoesNotBlockItsPeerAndCanRecoverLater()
{
    using namespace devour::agent;
    const auto guard = std::make_shared<FakeLeakGuard>();
    const auto policy = std::make_shared<FakeUserspaceNetworkPolicy>();
    const auto process = std::make_shared<FakeProcessApi>();
    const auto peerProcess = std::make_shared<FakeProcessApi>();
    peerProcess->tokenValue = 78U;
    peerProcess->luidValue = 92U;
    process->retireAsynchronously = true;
    const auto primary = std::make_shared<WindowsHysteria2Runtime>(managedConfiguration(
        policy, WindowsUserspaceSlot::Primary), guard, process, std::make_shared<FakeReserveProbe>());
    const auto reserve = std::make_shared<WindowsHysteria2Runtime>(managedConfiguration(
        policy, WindowsUserspaceSlot::Reserve), guard, peerProcess, std::make_shared<FakeReserveProbe>());
    WindowsHysteria2RuntimePool pool(primary, reserve);
    const auto started = pool.startConfigured("hy2-terminal-primary", managedProfile());
    expect(started.created() && pool.stop(started.handle).succeeded(), "Hy2 quarantine fixture failed");
    process->cleanupTerminal = true;
    expect(primary->retirementQuarantined() && pool.retirementPayloadsDetached() &&
        pool.ownedRetirementLeaseKeys() == std::vector<std::uint64_t>{WindowsHysteria2BootstrapLuid},
        "Hy2 terminal state lost exact owned-slot quarantine or detached-payload proof");
    const auto heldLeases = policy->leases;
    const auto heldRefs = policy->refs;
    expect(pool.recover().succeeded() && policy->leases == heldLeases && policy->refs == heldRefs &&
        process->active && process->deferredCleanup && primary->cleanupDebt(),
        "quarantined Hy2 recovery vetoed peers or released an endpoint before native retirement");
    const auto peer = pool.startConfigured("hy2-independent-peer", managedProfile());
    expect(peer.created() && peerProcess->active && process->active && process->deferredCleanup &&
        !pool.retirementPayloadsDetached(), "quarantined Hy2 slot blocked or was reused instead of the peer");
    expect(pool.stop(peer.handle).succeeded(), "Hy2 peer cleanup failed");
    process->cleanupTerminal = false;
    process->failStop = false;
    const auto recovered = pool.startConfigured("hy2-recovered-primary", managedProfile());
    expect(recovered.created() && !process->deferredCleanup && !primary->retirementQuarantined() &&
        !primary->ownedRetirementLeaseKey(), "later exact Hy2 retirement proof failed to free the same slot");
}

} // namespace

int main(const int argc, char* argv[])
{
    if (argc == 2 && std::string_view(argv[1]) == "--child-stdio") return runChildStdioCheck();
    if (argc == 2 && std::string_view(argv[1]) == "--child-managed-stop") return runManagedStopChild(true);
    if (argc == 2 && std::string_view(argv[1]) == "--child-managed-stop-slow") return runManagedStopChild(false);
    try {
    nativeStartPreservesSixGatesWithoutListenerAdmission();
    nativeStartRejectsForeignWildcardAndPartialTunForwarders();
    listenerObservationSeparatesIdentityFamilyInventoryAndByteOrder();
    listenerInventoryRetainsUnexpectedNativeStatesWithoutAdmittingThem();
    privateDataPathLogsReduceOnlyFixedEventsAndErrorCategories();
    listenerDiagnosticWriterSurvivesTheActualSinkFieldBound();
    listenerInventorySubmissionIsAsynchronousCappedAndFailureSafe();
    childHandleListOwnsItsStorageAndSuppliesServiceSafeStdio();
    managedChildStopIsBoundedAndPendingChildFinishesNaturally();
    managedCleanupRetiresInterfaceDebtBeforeNativeChildRemoval();
    managedFullTunnelOutranksPhysicalDefaultsInEveryProtectionMode();
    directLanSnapshotChangesInvalidateHy2AndOptionalLanCannotGateNoBlocking();
    deadChildSuspendsCommittedPayloadBeforeRetirementAndRetriesOnlyNativeStop();
    fatalEngineMessagesAreRedactedToFixedCategories();
    failedCleanupDoesNotEraseThePrimaryEngineReason();
    childExitReasonSurvivesStartupAndHealthFailure();
    configurationPipeFailureCodesSurviveNativeCleanup();
    stalledConfigurationReaderCannotEscapeStartupDeadline();
    stalledConfigurationIoObservesConnectCancellation();
    connectCancellationCrossesAdapterRuntimeAndNativeBoundaries();
    foreignOlderWintunRefusalPrecedesEveryNetworkMutation();
    managedPoolKeepsTwoChildrenAndSeparatesRealReserveProof();
    recoveryOnlyPoolCleansOnlyItsOwnLeaseReferences();
    cleanHy2SlotsRepeatNativeCleanupAndFreshScansRetireNewDebt();
    startupIsLeakGuardedBeforeProcess();
    connectionStateFollowsTheEngineLog();
    authenticatedHysteriaIsReadyWithoutTunReceive();
    logLinesAreBoundedWhole();
    initializationReasonSurvivesTypedFailureAndExitCode();
    activeHy2NativeQuicSurvivesMissingFailedAndBrokenDiagnostics();
    activeHy2QuicClosureAllowsOneBoundedReconnectWindow();
    idleHy2QuicClosureWakesItsPrivateProbe();
    activeHy2FailedCyclesStayDiagnosticAndFreshSuccessClearsFailure();
    hy2PromotionRequiresNativeOwnershipAndKeepsCommittedPathWithoutPublicProof();
    disconnectCompletesHy2RetirementBeforeTheNextStart();
    terminalHy2SlotDoesNotBlockItsPeerAndCanRecoverLater();
    adapterGuidMatchesPinnedSingTunDerivation();
    processFailureRemovesBootstrapPermit();
    realGuardFailureStopsProcess();
    invalidEngineDigestFailsClosed();
    failedCleanupRetainsProtectionAndReportsFailure();
    } catch (const std::exception& error) {
        std::cerr << "[FAIL] Windows Hysteria2 runtime: " << error.what() << std::endl;
        return EXIT_FAILURE;
    }
    std::cout << "PASS: Windows Hysteria2 runtime\n";
    return EXIT_SUCCESS;
}

#endif
