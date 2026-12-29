#include "agent/windows/WindowsHysteria2Runtime.h"

#ifdef _WIN32

#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsUpdateLaunch.h"
#include "agent/windows/WindowsChildHandleList.h"
#include "agent/Hysteria2ClientConfig.h"
#include "agent/windows/WindowsWireGuardNetworkPolicy.h"
#include "agent/windows/WindowsTrafficJournalObserver.h"
#include "agent/windows/WindowsUserspaceAdapterCleanup.h"
#include "agent/windows/WindowsUserspaceConfigPipeIo.h"
#include "agent/windows/WindowsUserspaceEngineExit.h"
#include "agent/windows/WindowsWintunCoexistence.h"
#include "agent/windows/WindowsUserspaceFirewallCleanup.h"
#include "agent/windows/WindowsHysteria2InboundPermit.h"
#include "diagnostics/DiagnosticSpan.h"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#define NOMINMAX
#include <windows.h>
#include <sddl.h>
#include <netioapi.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <limits>
#include <new>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::size_t MaximumHysteriaConfigurationBytes = 128U * 1024U;
constexpr DWORD HysteriaPipeBufferBytes =
    static_cast<DWORD>(MaximumHysteriaConfigurationBytes);

// Fixed numeric stages only: neither the rendered config nor native paths may
// cross this boundary. Capture native errors before cleanup can overwrite them.
void recordHysteriaStartFailure(const std::uint64_t stage,
    const DWORD nativeError = ERROR_SUCCESS, const std::uint64_t detail = 0U) noexcept
{
    diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::Hysteria2) + 1U},
        {diagnostics::Field::Operation, 113U},
        {diagnostics::Field::ProbeStage, stage},
        {diagnostics::Field::SystemError, nativeError},
        {diagnostics::Field::Error, detail},
    });
}

bool cleanupHysteriaLegacyFirewall(const std::filesystem::path& executable) noexcept
{
    diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::LegacyFirewallCleanup);
    const auto result = cleanupWindowsUserspaceLegacyFirewallRule(executable);
    diagnostics::record(diagnostics::Event::CleanupResult, {
        {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::Hysteria2) + 1U},
        {diagnostics::Field::Operation, 121U},
        {diagnostics::Field::Error, static_cast<std::uint64_t>(result.state)},
        {diagnostics::Field::ProbeStage, result.stage},
        {diagnostics::Field::SystemError, result.nativeError},
        {diagnostics::Field::Count, result.matchedRules},
        {diagnostics::Field::Success, result.cleaned() ? 1U : 0U},
        {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
        {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
    });
    return result.cleaned();
}

class UniqueHandle final {
public:
    UniqueHandle() noexcept = default;
    explicit UniqueHandle(HANDLE handle) noexcept : handle_(handle) {}
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)) {}
    UniqueHandle& operator=(UniqueHandle&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }
    ~UniqueHandle() { reset(); }
    [[nodiscard]] HANDLE get() const noexcept { return handle_; }
    [[nodiscard]] bool valid() const noexcept
    {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }
    [[nodiscard]] HANDLE release() noexcept
    {
        return std::exchange(handle_, nullptr);
    }
    void reset(HANDLE handle = nullptr) noexcept
    {
        if (valid()) {
            CloseHandle(handle_);
        }
        handle_ = handle;
    }

private:
    HANDLE handle_{nullptr};
};

class LocalMemory final {
public:
    explicit LocalMemory(void* value = nullptr) noexcept : value_(value) {}
    LocalMemory(const LocalMemory&) = delete;
    LocalMemory& operator=(const LocalMemory&) = delete;
    ~LocalMemory()
    {
        if (value_ != nullptr) {
            LocalFree(value_);
        }
    }
    [[nodiscard]] void* get() const noexcept { return value_; }

private:
    void* value_{nullptr};
};

[[nodiscard]] std::optional<std::wstring> configurationPipeName()
{
    GUID guid{};
    const auto created = CoCreateGuid(&guid);
    if (created != S_OK) {
        recordHysteriaStartFailure(6U, ERROR_SUCCESS, static_cast<std::uint32_t>(created));
        return std::nullopt;
    }
    std::array<wchar_t, 64U> encoded{};
    if (StringFromGUID2(guid, encoded.data(),
                        static_cast<int>(encoded.size())) <= 0) {
        recordHysteriaStartFailure(7U, ERROR_INVALID_DATA);
        return std::nullopt;
    }
    return std::wstring(L"\\\\.\\pipe\\DevourHysteriaConfig.") +
        encoded.data() + L".yaml";
}

[[nodiscard]] std::optional<UniqueHandle> createConfigurationPipe(
    const std::wstring& name)
{
    PSECURITY_DESCRIPTOR rawDescriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)", SDDL_REVISION_1,
            &rawDescriptor, nullptr)) {
        recordHysteriaStartFailure(8U, GetLastError());
        return std::nullopt;
    }
    const LocalMemory descriptor(rawDescriptor);
    SECURITY_ATTRIBUTES security{
        .nLength = sizeof(SECURITY_ATTRIBUTES),
        .lpSecurityDescriptor = descriptor.get(),
        .bInheritHandle = FALSE,
    };
    UniqueHandle pipe(CreateNamedPipeW(
        name.c_str(),
        PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED |
            FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
            PIPE_REJECT_REMOTE_CLIENTS,
        1U,
        HysteriaPipeBufferBytes,
        HysteriaPipeBufferBytes,
        0U,
        &security));
    if (!pipe.valid()) {
        recordHysteriaStartFailure(9U, GetLastError());
        return std::nullopt;
    }
    return pipe;
}

[[nodiscard]] bool connectAndWriteConfiguration(
    const HANDLE pipe,
    const DWORD expectedClientProcessId,
    const std::span<const std::uint8_t> yaml,
    const std::chrono::steady_clock::time_point deadline,
    const std::atomic<bool>* const cancellation = nullptr) noexcept
{
    if (!detail::userspaceConfigPipeIo(pipe, {}, true, deadline, cancellation)) {
        recordHysteriaStartFailure(18U, GetLastError(), 1U);
        return false;
    }

    ULONG clientProcessId = 0U;
    if (!GetNamedPipeClientProcessId(pipe, &clientProcessId)) {
        recordHysteriaStartFailure(18U, GetLastError(), 2U);
        return false;
    }
    if (clientProcessId != expectedClientProcessId) {
        recordHysteriaStartFailure(18U, ERROR_ACCESS_DENIED, 3U);
        return false;
    }
    if (yaml.empty() || yaml.size() > MaximumHysteriaConfigurationBytes) {
        recordHysteriaStartFailure(18U, ERROR_INVALID_DATA, 4U);
        return false;
    }
    // Both delivery and flush are bounded. The reader must consume buffered
    // bytes before we close the server end to provide the config file's EOF.
    if (!detail::userspaceConfigPipeIo(pipe, yaml, false, deadline, cancellation)) {
        recordHysteriaStartFailure(18U, GetLastError(), 5U);
        return false;
    }
    const bool flushed = detail::flushWindowsUserspaceConfigPipe(pipe, deadline, cancellation);
    if (!flushed) recordHysteriaStartFailure(18U, GetLastError(), 6U);
    return flushed;
}

[[nodiscard]] bool processAlive(const HANDLE process) noexcept
{
    DWORD exitCode = 0U;
    return GetExitCodeProcess(process, &exitCode) != FALSE &&
        exitCode == STILL_ACTIVE;
}

[[nodiscard]] std::optional<std::uint64_t> interfaceLuid(
    const std::wstring& alias) noexcept
{
    NET_LUID luid{};
    return ConvertInterfaceAliasToLuid(alias.c_str(), &luid) == NO_ERROR &&
            luid.Value != 0U
        ? std::optional<std::uint64_t>{luid.Value}
        : std::nullopt;
}

[[nodiscard]] bool fixedInterfaceIdentity(
    const std::uint64_t value, const WindowsHysteria2RuntimeConfiguration& configuration) noexcept
{
    try {
        NET_LUID luid{};
        luid.Value = value;
        GUID actual{};
        if (ConvertInterfaceLuidToGuid(&luid, &actual) != NO_ERROR) return false;
        const auto& expected = windowsUserspaceSlotIdentity(
            ProtocolEngineKind::Hysteria2, configuration.slot).adapterGuid;
        return std::equal(expected.begin(), expected.end(),
            reinterpret_cast<const std::uint8_t*>(&actual));
    } catch (...) { return false; }
}

[[nodiscard]] bool fixedInterfaceAddressesReady(
    const std::uint64_t luid, const WindowsHysteria2RuntimeConfiguration& configuration) noexcept
{
    try {
        const auto& slot = windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, configuration.slot);
        for (const auto& prefix : {slot.ipv4Address, slot.ipv6Address}) {
            if (prefix.address.family == WireGuardAddressFamily::Ipv6 &&
                windowsIpv6FamilyAbsent(luid, slot.adapterGuid)) continue;
            MIB_UNICASTIPADDRESS_ROW row{};
            InitializeUnicastIpAddressEntry(&row);
            row.InterfaceLuid.Value = luid;
            if (prefix.address.family == WireGuardAddressFamily::Ipv4) {
                row.Address.Ipv4.sin_family = AF_INET;
                std::memcpy(&row.Address.Ipv4.sin_addr, prefix.address.bytes.data(), 4U);
            } else {
                row.Address.Ipv6.sin6_family = AF_INET6;
                std::memcpy(&row.Address.Ipv6.sin6_addr, prefix.address.bytes.data(), 16U);
            }
            if (GetUnicastIpAddressEntry(&row) != NO_ERROR ||
                row.OnLinkPrefixLength != prefix.prefixLength || row.SkipAsSource ||
                row.DadState != IpDadStatePreferred) return false;
        }
        return true;
    } catch (...) { return false; }
}

[[nodiscard]] std::optional<std::pair<std::uint64_t, std::uint64_t>>
interfaceCounters(const std::uint64_t value) noexcept
{
    MIB_IF_ROW2 row{};
    row.InterfaceLuid.Value = value;
    if (GetIfEntry2(&row) != NO_ERROR) {
        return std::nullopt;
    }
    return std::pair<std::uint64_t, std::uint64_t>{
        row.InOctets, row.OutOctets};
}

template<class Row, class Table>
[[nodiscard]] std::optional<std::vector<Row>> tcpListenerRows(const ULONG family) noexcept
{
    try {
        // Inventory growth may race the size/read calls. Retry only inside
        // this bounded observation; the caller retains the startup deadline.
        constexpr ULONG MaximumTableBytes = 4U * 1024U * 1024U;
        ULONG size = 0U;
        if (GetExtendedTcpTable(nullptr, &size, FALSE, family,
                TCP_TABLE_OWNER_PID_LISTENER, 0U) != ERROR_INSUFFICIENT_BUFFER)
            return std::nullopt;
        for (unsigned attempt = 0U; attempt < 2U; ++attempt) {
            if (size < offsetof(Table, table) || size > MaximumTableBytes) return std::nullopt;
            std::vector<std::uint8_t> bytes(size);
            const auto status = GetExtendedTcpTable(bytes.data(), &size, FALSE, family,
                TCP_TABLE_OWNER_PID_LISTENER, 0U);
            if (status == ERROR_INSUFFICIENT_BUFFER) continue;
            if (status != NO_ERROR || size > bytes.size() || size < offsetof(Table, table))
                return std::nullopt;
            const auto* table = reinterpret_cast<const Table*>(bytes.data());
            const auto available = (size - offsetof(Table, table)) / sizeof(Row);
            if (table->dwNumEntries > available) return std::nullopt;
            return std::vector<Row>(table->table, table->table + table->dwNumEntries);
        }
    } catch (...) { }
    return std::nullopt;
}

void observeOwnedTunTcpForwarders(const HANDLE child,
    const DWORD childProcessId, const WindowsUserspaceSlotIdentity& slot,
    const std::uint64_t luid, const std::uint64_t token,
    const std::uint64_t observationOrdinal) noexcept
{
    // One bounded inventory, with no wait/retry loop for a matching listener.
    // It never changes admission, connection health, routing or protection.
    // Read both families even when the adapter-family inference says v4 only:
    // the engine's retained-family decision is independent of that inference.
    detail::WindowsHysteria2ListenerWitness witness{
        .childProcessId = childProcessId,
        .heldProcessIdBefore = GetProcessId(child),
        .childAliveBefore = processAlive(child),
        .ipv6Required = !windowsIpv6FamilyAbsent(luid, slot.adapterGuid),
    };
    const auto ipv4 = tcpListenerRows<MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID>(AF_INET);
    const auto ipv6 = tcpListenerRows<MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID>(AF_INET6);
    witness.ipv4TableAvailable = ipv4.has_value();
    witness.ipv6TableAvailable = ipv6.has_value();
    witness.childAliveAfter = processAlive(child);
    witness.heldProcessIdAfter = GetProcessId(child);
    const auto observation = detail::windowsHysteria2ObserveTunTcpForwarders(witness, slot,
        ipv4 ? std::span<const MIB_TCPROW_OWNER_PID>(*ipv4) : std::span<const MIB_TCPROW_OWNER_PID>{},
        ipv6 ? std::span<const MIB_TCP6ROW_OWNER_PID>(*ipv6) : std::span<const MIB_TCP6ROW_OWNER_PID>{});
    detail::windowsHysteria2RecordListenerObservation(witness, slot, token, observationOrdinal, observation);
}

// At most one native inventory may run across every slot/connection. A slow
// native call consumes this diagnostic capacity; it cannot delay startup,
// health, Stop, or create another worker on the next poll.
std::atomic<bool> listenerObservationInFlight{false};
struct ListenerObservationWork {
    UniqueHandle child;
    DWORD childProcessId{};
    const WindowsUserspaceSlotIdentity* slot{};
    std::uint64_t luid{};
    std::uint64_t token{};
    std::uint64_t ordinal{};
};

void CALLBACK runListenerObservation(PTP_CALLBACK_INSTANCE, void* const context) noexcept
{
    const std::unique_ptr<ListenerObservationWork> work(static_cast<ListenerObservationWork*>(context));
    observeOwnedTunTcpForwarders(work->child.get(), work->childProcessId,
        *work->slot, work->luid, work->token, work->ordinal);
    listenerObservationInFlight.store(false, std::memory_order_release);
}

void queueOwnedTunTcpForwarderObservation(const HANDLE child, const DWORD childProcessId,
    const WindowsUserspaceSlotIdentity& slot, const std::uint64_t luid,
    const std::uint64_t token, const std::uint64_t ordinal) noexcept
{
    DWORD nativeError = ERROR_SUCCESS;
    std::uint64_t failureStep = 1U; // busy diagnostic worker
    auto submitted = detail::WindowsHysteria2ListenerSubmission::Failed;
    try { submitted = detail::windowsHysteria2SubmitListenerObservation(listenerObservationInFlight, [&] {
        HANDLE duplicate = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), child, GetCurrentProcess(), &duplicate,
                0U, FALSE, DUPLICATE_SAME_ACCESS)) {
            failureStep = 2U; nativeError = GetLastError(); return false;
        }
        UniqueHandle held(duplicate);
        auto* const work = new (std::nothrow) ListenerObservationWork{
            .child = std::move(held), .childProcessId = childProcessId, .slot = &slot,
            .luid = luid, .token = token, .ordinal = ordinal};
        if (!work) { failureStep = 3U; nativeError = ERROR_NOT_ENOUGH_MEMORY; return false; }
        // Ownership transfers before the callback can start. On failure no
        // callback was queued, so this thread alone disposes of the capture.
        if (!TrySubmitThreadpoolCallback(runListenerObservation, work, nullptr)) {
            failureStep = 4U; nativeError = GetLastError(); delete work; return false;
        }
        return true;
    }); } catch (...) { failureStep = 3U; nativeError = ERROR_NOT_ENOUGH_MEMORY; }
    if (submitted == detail::WindowsHysteria2ListenerSubmission::Queued) return;
    diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::Hysteria2) + 1U},
        {diagnostics::Field::Operation, 113U},
        {diagnostics::Field::ProbeStage, 37U},
        {diagnostics::Field::RuntimeSlot, slot.slot == WindowsUserspaceSlot::Primary ? 1U : 2U},
        {diagnostics::Field::Epoch, token},
        {diagnostics::Field::RetryAttempt, ordinal},
        {diagnostics::Field::ListenerProcessId, childProcessId},
        {diagnostics::Field::NativeSubstep, failureStep},
        {diagnostics::Field::SystemError, nativeError},
        {diagnostics::Field::Success, 0U},
    });
}

[[nodiscard]] WireGuardIpAddress hy2Ipv4(
    const std::array<std::uint8_t, 4U> bytes)
{
    WireGuardIpAddress result;
    std::copy(bytes.begin(), bytes.end(), result.bytes.begin());
    return result;
}

[[nodiscard]] WireGuardConfiguration hysteriaNetworkConfiguration(
    const Hysteria2Configuration& profile,
    const WindowsUserspaceSlotIdentity& slot,
    const std::span<const WireGuardIpPrefix> directLanPrefixes)
{
    WireGuardConfiguration result;
    result.interfaceConfiguration.addresses = {slot.ipv4Address, slot.ipv6Address};
    // Every managed slot carries IPv4. The profile does not attest that its
    // server has IPv6 egress, so use a resolver reachable through that proven
    // family. IPv4 DNS also answers AAAA questions for dual-stack exits.
    result.interfaceConfiguration.dnsServers = {hy2Ipv4({1U, 1U, 1U, 1U})};
    result.interfaceConfiguration.mtu = profile.mtu == 0U ? 1500U : profile.mtu;
    result.peer.endpoint = profile.endpoint.address;
    // More-specific halves win over every physical/foreign default before
    // Windows compares route + interface metrics. A competing /0 could
    // otherwise bypass this TUN even though our own /0 exists in readback.
    // The separately owned endpoint host route remains more specific still.
    result.peer.allowedNetworks = {
        {.address = hy2Ipv4({}), .prefixLength = 1U},
        {.address = hy2Ipv4({128U}), .prefixLength = 1U},
        {.address = {.family = WireGuardAddressFamily::Ipv6}, .prefixLength = 1U},
        {.address = {.family = WireGuardAddressFamily::Ipv6, .bytes = {0x80U}}, .prefixLength = 1U},
    };
    if (directLanPrefixes.size() > MaximumWindowsDirectLanPrefixes)
        throw std::invalid_argument("Hysteria LAN snapshot exceeds its bound");
    if (profile.excludeLan) {
        const auto routes = wireGuardLanAllowedNetworks();
        result.peer.allowedNetworks.assign(routes.begin(), routes.end());
    }
    // AutoRoute=false keeps this agent's bounded LAN complement authoritative.
    // Only current on-link local prefixes receive a separate WFP exception.
    return result;
}

} // namespace

bool detail::windowsHysteria2StartupReady(
    const std::function<bool(std::uint64_t)>& observe,
    std::uint64_t& firstUnmetStage) noexcept
{
    try {
        for (std::uint64_t stage = 1U; stage <= 6U; ++stage) {
            firstUnmetStage = stage;
            if (!observe(stage)) return false;
        }
        return true;
    } catch (...) { return false; }
}

detail::WindowsHysteria2ListenerSubmission detail::windowsHysteria2SubmitListenerObservation(
    std::atomic<bool>& inFlight, const std::function<bool()>& submit) noexcept
{
    bool expected = false;
    if (!inFlight.compare_exchange_strong(expected, true, std::memory_order_acq_rel))
        return WindowsHysteria2ListenerSubmission::Busy;
    try { if (submit()) return WindowsHysteria2ListenerSubmission::Queued; }
    catch (...) { }
    inFlight.store(false, std::memory_order_release);
    return WindowsHysteria2ListenerSubmission::Failed;
}

void detail::windowsHysteria2RecordListenerObservation(const WindowsHysteria2ListenerWitness& witness,
    const WindowsUserspaceSlotIdentity& slot, const std::uint64_t token,
    const std::uint64_t observationOrdinal, const WindowsHysteria2ListenerObservation& observation) noexcept
{
    diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::Hysteria2) + 1U},
        {diagnostics::Field::Operation, 113U},
        {diagnostics::Field::ProbeStage, 35U},
        {diagnostics::Field::RuntimeSlot, slot.slot == WindowsUserspaceSlot::Primary ? 1U : 2U},
        {diagnostics::Field::Epoch, token},
        {diagnostics::Field::RetryAttempt, observationOrdinal},
        {diagnostics::Field::ListenerProcessId, witness.childProcessId},
        {diagnostics::Field::ListenerHeldProcessId, witness.heldProcessIdBefore},
        {diagnostics::Field::ListenerHeldProcessIdAfter, witness.heldProcessIdAfter},
        {diagnostics::Field::ListenerConditions, observation.conditions},
        {diagnostics::Field::ListenerIpv4Rows, observation.ipv4OwnedListenRows},
        {diagnostics::Field::ListenerIpv6Rows, observation.ipv6OwnedListenRows},
        {diagnostics::Field::ListenerRowCount, observation.endpointCount},
        {diagnostics::Field::ListenerRowsDropped, observation.droppedEndpoints},
        {diagnostics::Field::Success, observation.previousPredicateMatched() ? 1U : 0U},
    });
    // Keep the established stage35 within the sink's sixteen-field bound.
    // Raw PID totals have their own correlated bounded record.
    diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::Hysteria2) + 1U},
        {diagnostics::Field::Operation, 113U}, {diagnostics::Field::ProbeStage, 41U},
        {diagnostics::Field::RuntimeSlot, slot.slot == WindowsUserspaceSlot::Primary ? 1U : 2U},
        {diagnostics::Field::Epoch, token}, {diagnostics::Field::RetryAttempt, observationOrdinal},
        {diagnostics::Field::ListenerProcessId, witness.childProcessId},
        {diagnostics::Field::ListenerIpv4PidRows, observation.ipv4OwnedPidRows},
        {diagnostics::Field::ListenerIpv6PidRows, observation.ipv6OwnedPidRows},
    });
    for (std::size_t index = 0U; index < (std::min)(observation.endpointCount, observation.endpoints.size()); ++index) {
        const auto& endpoint = observation.endpoints[index];
        const auto word = [&](const std::size_t first, const std::size_t count) {
            std::uint64_t value = 0U;
            for (std::size_t byte = first; byte < first + count; ++byte)
                value = (value << 8U) | endpoint.address[byte];
            return value;
        };
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::Hysteria2) + 1U},
            {diagnostics::Field::Operation, 113U},
            {diagnostics::Field::ProbeStage, 36U},
            {diagnostics::Field::RuntimeSlot, slot.slot == WindowsUserspaceSlot::Primary ? 1U : 2U},
            {diagnostics::Field::Epoch, token},
            {diagnostics::Field::RetryAttempt, observationOrdinal},
            {diagnostics::Field::ListenerProcessId, witness.childProcessId},
            {diagnostics::Field::AddressFamily, endpoint.family},
            {diagnostics::Field::ListenerNativeState, endpoint.nativeState},
            {diagnostics::Field::ListenerLocalPort, endpoint.port},
            {diagnostics::Field::ListenerLocalAddress0, word(0U, endpoint.family == AF_INET ? 4U : 8U)},
            {diagnostics::Field::ListenerLocalAddress1, endpoint.family == AF_INET ? 0U : word(8U, 8U)},
            {diagnostics::Field::ListenerScopeId, endpoint.scopeId},
        });
    }
}

bool detail::WindowsHysteria2ListenerObservation::previousPredicateMatched() const noexcept
{
    constexpr auto required = ListenerValidSlot | ListenerChildAliveBefore | ListenerHeldPidBefore |
        ListenerIpv4TableAvailable | ListenerIpv4AddressMatch | ListenerChildAliveAfter | ListenerHeldPidAfter;
    return (conditions & required) == required && (!(conditions & ListenerIpv6Required) ||
        (conditions & (ListenerIpv6TableAvailable | ListenerIpv6AddressMatch)) ==
            (ListenerIpv6TableAvailable | ListenerIpv6AddressMatch));
}

detail::WindowsHysteria2ListenerObservation detail::windowsHysteria2ObserveTunTcpForwarders(
    const WindowsHysteria2ListenerWitness& witness, const WindowsUserspaceSlotIdentity& slot,
    const std::span<const MIB_TCPROW_OWNER_PID> ipv4,
    const std::span<const MIB_TCP6ROW_OWNER_PID> ipv6) noexcept
{
    WindowsHysteria2ListenerObservation result;
    const auto condition = [&](const bool matched, const WindowsHysteria2ListenerCondition bit) {
        if (matched) result.conditions |= bit;
    };
    const bool validSlot = slot.engine == ProtocolEngineKind::Hysteria2 && isValidWindowsUserspaceSlotIdentity(slot);
    condition(validSlot, ListenerValidSlot);
    condition(witness.childAliveBefore, ListenerChildAliveBefore);
    condition(witness.childProcessId != 0U && witness.heldProcessIdBefore == witness.childProcessId, ListenerHeldPidBefore);
    condition(witness.childAliveAfter, ListenerChildAliveAfter);
    condition(witness.childProcessId != 0U && witness.heldProcessIdAfter == witness.childProcessId, ListenerHeldPidAfter);
    condition(witness.ipv4TableAvailable, ListenerIpv4TableAvailable);
    condition(witness.ipv6TableAvailable, ListenerIpv6TableAvailable);
    condition(witness.ipv6Required, ListenerIpv6Required);
    const auto append = [&](const WindowsHysteria2ListenerEndpoint& endpoint) {
        if (result.endpointCount < result.endpoints.size()) result.endpoints[result.endpointCount++] = endpoint;
        else ++result.droppedEndpoints;
    };
    if (witness.childProcessId == 0U) return result;
    if (witness.ipv4TableAvailable) for (const auto& row : ipv4) {
        if (row.dwOwningPid != witness.childProcessId) continue;
        ++result.ipv4OwnedPidRows;
        WindowsHysteria2ListenerEndpoint endpoint{.family = AF_INET, .nativeState = row.dwState,
            .port = ntohs(static_cast<std::uint16_t>(row.dwLocalPort))};
        // dwLocalAddr has in_addr layout: its in-memory bytes are already
        // network order. Applying ntohl before byte comparison is incorrect.
        std::memcpy(endpoint.address.data(), &row.dwLocalAddr, 4U);
        if (row.dwState == MIB_TCP_STATE_LISTEN) {
            ++result.ipv4OwnedListenRows;
            condition(true, ListenerIpv4PidListen);
            condition(validSlot && endpoint.port != 0U && std::equal(endpoint.address.begin(),
                endpoint.address.begin() + 4U, slot.ipv4Address.address.bytes.begin()), ListenerIpv4AddressMatch);
        }
        append(endpoint);
    }
    if (witness.ipv6TableAvailable) for (const auto& row : ipv6) {
        if (row.dwOwningPid != witness.childProcessId) continue;
        ++result.ipv6OwnedPidRows;
        WindowsHysteria2ListenerEndpoint endpoint{.family = AF_INET6, .nativeState = row.dwState,
            .port = ntohs(static_cast<std::uint16_t>(row.dwLocalPort)), .scopeId = ntohl(row.dwLocalScopeId)};
        std::copy_n(row.ucLocalAddr, endpoint.address.size(), endpoint.address.begin());
        if (row.dwState == MIB_TCP_STATE_LISTEN) {
            ++result.ipv6OwnedListenRows;
            condition(true, ListenerIpv6PidListen);
            condition(validSlot && endpoint.port != 0U && endpoint.address == slot.ipv6Address.address.bytes,
                ListenerIpv6AddressMatch);
        }
        append(endpoint);
    }
    return result;
}

bool detail::windowsHysteria2OwnsTunTcpForwarders(const std::uint32_t childProcessId,
    const WindowsUserspaceSlotIdentity& slot, const std::span<const MIB_TCPROW_OWNER_PID> ipv4,
    const std::span<const MIB_TCP6ROW_OWNER_PID> ipv6, const bool ipv6Required) noexcept
{
    return windowsHysteria2ObserveTunTcpForwarders({.childProcessId = childProcessId,
        .heldProcessIdBefore = childProcessId, .heldProcessIdAfter = childProcessId,
        .childAliveBefore = true, .childAliveAfter = true,
        .ipv4TableAvailable = true, .ipv6TableAvailable = true, .ipv6Required = ipv6Required},
        slot, ipv4, ipv6).previousPredicateMatched();
}

bool detail::allowWindowsHysteria2ManagedChildToFinish(void* const job) noexcept
{
    return job && configureWindowsEngineJob(job, false);
}

bool detail::stopWindowsHysteria2ProcessGracefully(
    void* const process, void* const stopInput,
    const std::chrono::milliseconds timeout) noexcept
{
    UniqueHandle input(static_cast<HANDLE>(stopInput));
    if (!input.valid()) return false;
    // This is the sole write end of an empty private pipe. Only one byte is
    // ever sent; closing it also delivers EOF if the child reads afterwards.
    constexpr char signal = '\1';
    DWORD written = 0U;
    static_cast<void>(WriteFile(input.get(), &signal, 1U, &written, nullptr));
    input.reset();
    const auto bounded = (std::clamp)(timeout, std::chrono::milliseconds::zero(),
        std::chrono::milliseconds(1500));
    return process && WaitForSingleObject(static_cast<HANDLE>(process),
        static_cast<DWORD>(bounded.count())) == WAIT_OBJECT_0;
}

WindowsHysteria2LogEvent classifyWindowsHysteria2LogLine(
    const std::string_view line) noexcept
{
    try {
        if (line.size() > WindowsHysteria2LogLines::MaximumLineBytes) {
            return WindowsHysteria2LogEvent::None;
        }
        const auto value = nlohmann::json::parse(line, nullptr, false);
        if (!value.is_object()) {
            return WindowsHysteria2LogEvent::None;
        }
        // app/cmd/client.go connectLog.
        const auto message = value.find("msg");
        if (message != value.end() && message->is_string() &&
            message->get_ref<const std::string&>() == "connected to server") {
            return WindowsHysteria2LogEvent::Connected;
        }
        if (message != value.end() && message->is_string() &&
            message->get_ref<const std::string&>() == "Devour QUIC connection closed") {
            return WindowsHysteria2LogEvent::ConnectionLost;
        }
        return WindowsHysteria2LogEvent::None;
    } catch (...) {
        return WindowsHysteria2LogEvent::None;
    }
}

WindowsHysteria2FatalCategory classifyWindowsHysteria2FatalLogLine(
    const std::string_view line) noexcept
{
    try {
        if (line.size() > WindowsHysteria2LogLines::MaximumLineBytes) {
            return WindowsHysteria2FatalCategory::None;
        }
        const auto value = nlohmann::json::parse(line, nullptr, false);
        if (!value.is_object()) return WindowsHysteria2FatalCategory::None;
        const auto level = value.find("level");
        const auto message = value.find("msg");
        if (level == value.end() || !level->is_string() ||
            level->get_ref<const std::string&>() != "fatal" ||
            message == value.end() || !message->is_string()) {
            return WindowsHysteria2FatalCategory::None;
        }
        const std::string_view text = message->get_ref<const std::string&>();
        using Category = WindowsHysteria2FatalCategory;
        // Exact messages from the pinned app/cmd/client.go, not its untrusted
        // top-level error value or any nested field supplied by a server.
        if (text == "failed to read client config") return Category::ConfigurationRead;
        if (text == "failed to parse client config") return Category::ConfigurationParse;
        if (text == "failed to load client config") return Category::ConfigurationLoad;
        if (text == "failed to initialize client") return Category::ClientInitialization;
        if (text == "failed to run TUN") return Category::TunInitialization;
        if (text == "failed to run SOCKS5 server" || text == "failed to run HTTP proxy server") {
            return Category::LocalProxy;
        }
        if (text == "no mode specified") return Category::MissingMode;
        return Category::None;
    } catch (...) { return WindowsHysteria2FatalCategory::None; }
}

WindowsHysteria2DataPathObservation classifyWindowsHysteria2DataPathLogLine(
    const std::string_view line) noexcept
{
    using Event = WindowsHysteria2DataPathEvent;
    using Error = WindowsHysteria2DataPathError;
    try {
        if (line.size() > WindowsHysteria2LogLines::MaximumLineBytes) return {};
        const auto value = nlohmann::json::parse(line, nullptr, false);
        if (!value.is_object()) return {};
        const auto message = value.find("msg");
        const auto level = value.find("level");
        if (message == value.end() || !message->is_string() ||
            level == value.end() || !level->is_string()) return {};
        const std::string_view text = message->get_ref<const std::string&>();
        const std::string_view severity = level->get_ref<const std::string&>();
        Event event{};
        if (severity == "info") {
            if (text == "TUN listening") event = Event::TunStarting;
            else if (text == "HTTP proxy server listening") event = Event::ProxyListening;
            else if (text == "connected to server") event = Event::QuicConnected;
            else if (text == "Devour QUIC connection closed") event = Event::QuicClosed;
        } else if (severity == "debug") {
            if (text == "TUN TCP request") event = Event::TunTcpAccepted;
            else if (text == "TUN TCP closed") event = Event::TunTcpClosed;
            else if (text == "TUN UDP request") event = Event::TunUdpRequest;
            else if (text == "HTTP CONNECT request") event = Event::ProxyTcpRequest;
            else if (text == "HTTP CONNECT closed") event = Event::ProxyTcpClosed;
        } else if (severity == "warn") {
            if (text == "TUN TCP error") event = Event::TunTcpError;
            else if (text == "TUN UDP error") event = Event::TunUdpError;
            else if (text == "HTTP CONNECT error") event = Event::ProxyTcpError;
        }
        if (event == Event::None) return {};
        if (event != Event::TunTcpError && event != Event::TunUdpError && event != Event::ProxyTcpError)
            return {.event = event};
        const auto raw = value.find("error");
        if (raw == value.end() || !raw->is_string()) return {.event = event, .error = Error::Unknown};
        const std::string_view error = raw->get_ref<const std::string&>();
        const auto has = [error](const std::string_view fixed) { return error.find(fixed) != std::string_view::npos; };
        Error category = Error::Unknown;
        // DialError contains the server's untrusted response message; it
        // cannot establish a local transport failure category. Other fixed
        // signatures are diagnostic hints only, never liveness/admission.
        // No host, target, address, path or raw error text is retained.
        if (error.starts_with("dial error: ")) return {.event = event, .error = Error::Unknown};
        if (has("i/o timeout") || has("timeout: no recent network activity") ||
            has("timeout: handshake did not complete") || has("context deadline exceeded")) category = Error::Timeout;
        else if (has("connection refused") || has("actively refused")) category = Error::Refused;
        else if (has("unreachable") || has("no route to host")) category = Error::Unreachable;
        else if (has("CRYPTO_ERROR") || has("TRANSPORT_PARAMETER_ERROR") || has("PROTOCOL_VIOLATION") ||
            has("stateless reset") || has("STREAM_STATE_ERROR")) category = Error::QuicTransport;
        else if (error == "EOF" || has("use of closed") || has("context canceled")) category = Error::Closed;
        return {.event = event, .error = category};
    } catch (...) { return {}; }
}

WindowsHysteria2InitializationFailure classifyWindowsHysteria2InitializationFailure(
    const std::string_view line) noexcept
{
    using Failure = WindowsHysteria2InitializationFailure;
    try {
        if (classifyWindowsHysteria2FatalLogLine(line) !=
            WindowsHysteria2FatalCategory::ClientInitialization) return Failure::None;
        const auto value = nlohmann::json::parse(line, nullptr, false);
        const auto error = value.find("error");
        if (error == value.end() || !error->is_string()) return Failure::Unknown;
        const std::string_view text = error->get_ref<const std::string&>();
        const auto has = [text](const std::string_view fixed) {
            return text.find(fixed) != std::string_view::npos;
        };
        // Only fixed local-library signatures are classified. No substring,
        // URL, certificate, config field or server-supplied text is emitted.
        if (has("no certificate matches the pinned hash")) return Failure::CertificatePin;
        if (has("certificate is valid for") || has("cannot validate certificate for") ||
            has("certificate is not valid for")) return Failure::CertificateName;
        if (has("certificate signed by unknown authority") ||
            has("certificate has expired or is not yet valid") ||
            has("failed to verify certificate")) return Failure::CertificateTrust;
        if (text == "authentication error, HTTP status code: 401") return Failure::Authentication401;
        if (text == "authentication error, HTTP status code: 403") return Failure::Authentication403;
        if (has("timeout: no recent network activity") ||
            has("timeout: handshake did not complete in time") ||
            has("context deadline exceeded") || has("i/o timeout")) return Failure::Timeout;
        if (has("connection refused") || has("actively refused")) return Failure::SocketRefused;
        if (has("network is unreachable") || has("host is unreachable") ||
            has("no route to host") || has("unreachable host")) return Failure::SocketUnreachable;
        if (text.starts_with("invalid config:") || text.starts_with("invalid configuration:") ||
            text.starts_with("config error:")) return Failure::Configuration;
        if (has("CRYPTO_ERROR") || has("TRANSPORT_PARAMETER_ERROR") ||
            has("PROTOCOL_VIOLATION") || has("received a stateless reset")) return Failure::QuicTransport;
        return Failure::Unknown;
    } catch (...) { return Failure::None; }
}

VpnAdapterError windowsHysteria2InitializationAdapterError(
    const WindowsHysteria2InitializationFailure failure) noexcept
{
    using Failure = WindowsHysteria2InitializationFailure;
    switch (failure) {
    case Failure::CertificateTrust: case Failure::CertificateName: case Failure::CertificatePin:
        return VpnAdapterError::CertificatePinFailure;
    case Failure::Authentication401: case Failure::Authentication403:
        return VpnAdapterError::Unauthorized;
    case Failure::Timeout: case Failure::QuicTransport:
    case Failure::SocketRefused: case Failure::SocketUnreachable:
        return VpnAdapterError::ConnectDeadlineExceeded;
    default: return VpnAdapterError::EngineStartFailure;
    }
}

struct WindowsSystemHysteria2ProcessApi::State {
    struct ProcessRecord {
        std::uint64_t token{0U};
        DWORD processId{0U};
        std::chrono::steady_clock::time_point admittedAt{};
        std::chrono::steady_clock::time_point resumedAt{};
        std::atomic<std::chrono::steady_clock::duration::rep> dataPathDeadlineTicks{};
        static constexpr std::size_t DataPathEventCount =
            static_cast<std::size_t>(WindowsHysteria2DataPathEvent::QuicClosed) + 1U;
        std::array<std::atomic<std::uint64_t>, DataPathEventCount> dataPathCounts{};
        std::size_t listenerObservationOrdinal{1U};
        std::atomic<std::uint64_t> interfaceLuid{0U};
        const WindowsUserspaceSlotIdentity* slotIdentity{nullptr};
        bool exitReported{false};
        UniqueHandle process;
        WindowsTrafficJournalOwnedProcess journalProcess;
        UniqueHandle job;
        UniqueHandle logRead;
        UniqueHandle stopInput;
        std::filesystem::path managedExecutable;
        bool resumed{false};
        std::unique_ptr<WindowsHysteria2InboundPermit> inboundPermit;
        // Connection state from the log: up from "connected to server" until
        // a loss, and up again only on the next "connected to server".
        std::atomic<bool> connectedSinceLastLoss{false};
        std::atomic<bool> fatalReported{false};
        std::atomic<WindowsHysteria2InitializationFailure> initializationFailure{
            WindowsHysteria2InitializationFailure::None};
        std::jthread logReader;

        ~ProcessRecord()
        {
            // Every resumed child already has KILL_ON_JOB_CLOSE cleared.
            // EOF still requests stop if the parent is disappearing, while
            // native adapter/PnP close is allowed to finish independently.
            stopInput.reset();
            if (logReader.joinable()) {
                logReader.request_stop();
                static_cast<void>(CancelSynchronousIo(logReader.native_handle()));
                logReader.join();
            }
        }
    };

    static void observeLogLine(ProcessRecord& record,
                               const std::string_view line) noexcept
    {
        // Only the initial 30s since admission (or the bounded start before
        // it) retain flow diagnostics. The raw private-pipe line is discarded.
        const auto now = std::chrono::steady_clock::now();
        const auto sinceResume = now - record.resumedAt;
        if (now.time_since_epoch().count() <= record.dataPathDeadlineTicks.load(std::memory_order_relaxed)) {
            const auto observation = classifyWindowsHysteria2DataPathLogLine(line);
            const auto index = static_cast<std::size_t>(observation.event);
            if (index != 0U && index < record.dataPathCounts.size()) {
                const auto count = record.dataPathCounts[index].fetch_add(1U, std::memory_order_relaxed) + 1U;
                // At most four immediate records per category. Aggregate
                // snapshots below retain totals without per-flow log volume.
                if (count <= 4U) diagnostics::record(diagnostics::Event::RuntimeFailure, {
                    {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::Hysteria2) + 1U},
                    {diagnostics::Field::Operation, 113U}, {diagnostics::Field::ProbeStage, 39U},
                    {diagnostics::Field::RuntimeSlot, record.slotIdentity && record.slotIdentity->slot == WindowsUserspaceSlot::Reserve ? 2U : 1U},
                    {diagnostics::Field::Epoch, record.token}, {diagnostics::Field::ListenerProcessId, record.processId},
                    {diagnostics::Field::NativeSubstep, index}, {diagnostics::Field::Count, count},
                    {diagnostics::Field::Error, static_cast<std::uint64_t>(observation.error)},
                    {diagnostics::Field::DurationMicroseconds, diagnostics::spanMicroseconds(sinceResume)},
                });
            }
        }
        const auto fatal = classifyWindowsHysteria2FatalLogLine(line);
        const auto initializationFailure = classifyWindowsHysteria2InitializationFailure(line);
        if (initializationFailure != WindowsHysteria2InitializationFailure::None)
            record.initializationFailure.store(initializationFailure);
        if (fatal != WindowsHysteria2FatalCategory::None && !record.fatalReported.exchange(true)) {
            diagnostics::record(diagnostics::Event::RuntimeFailure, {
                {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::Hysteria2) + 1U},
                {diagnostics::Field::Operation, 110U},
                {diagnostics::Field::Error, static_cast<std::uint64_t>(fatal)},
                {diagnostics::Field::ProbeStage, static_cast<std::uint64_t>(
                    classifyWindowsHysteria2InitializationFailure(line))},
            });
        }
        switch (classifyWindowsHysteria2LogLine(line)) {
        case WindowsHysteria2LogEvent::Connected:
            record.connectedSinceLastLoss.store(true);
            break;
        case WindowsHysteria2LogEvent::ConnectionLost:
            record.connectedSinceLastLoss.store(false);
            break;
        case WindowsHysteria2LogEvent::None:
            break;
        }
    }

    static void observeDataPathSnapshot(const ProcessRecord& record, const std::size_t ordinal,
        const std::optional<std::pair<std::uint64_t, std::uint64_t>>& counters) noexcept
    {
        const auto elapsed = diagnostics::spanMicroseconds(std::chrono::steady_clock::now() - record.resumedAt);
        for (std::size_t event = 1U; event < record.dataPathCounts.size(); ++event)
            diagnostics::record(diagnostics::Event::RuntimeFailure, {
                {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::Hysteria2) + 1U},
                {diagnostics::Field::Operation, 113U}, {diagnostics::Field::ProbeStage, 38U},
                {diagnostics::Field::RuntimeSlot, record.slotIdentity && record.slotIdentity->slot == WindowsUserspaceSlot::Reserve ? 2U : 1U},
                {diagnostics::Field::Epoch, record.token}, {diagnostics::Field::ListenerProcessId, record.processId},
                {diagnostics::Field::RetryAttempt, ordinal}, {diagnostics::Field::NativeSubstep, event},
                {diagnostics::Field::Count, record.dataPathCounts[event].load(std::memory_order_relaxed)},
                {diagnostics::Field::DurationMicroseconds, elapsed},
            });
        for (std::size_t direction = 0U; direction < 2U; ++direction)
            diagnostics::record(diagnostics::Event::RuntimeFailure, {
                {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::Hysteria2) + 1U},
                {diagnostics::Field::Operation, 113U}, {diagnostics::Field::ProbeStage, 40U},
                {diagnostics::Field::RuntimeSlot, record.slotIdentity && record.slotIdentity->slot == WindowsUserspaceSlot::Reserve ? 2U : 1U},
                {diagnostics::Field::Epoch, record.token}, {diagnostics::Field::ListenerProcessId, record.processId},
                {diagnostics::Field::RetryAttempt, ordinal}, {diagnostics::Field::NativeSubstep, direction + 1U},
                {diagnostics::Field::Count, counters ? (direction == 0U ? counters->first : counters->second) : 0U},
                {diagnostics::Field::Success, counters ? 1U : 0U}, {diagnostics::Field::DurationMicroseconds, elapsed},
            });
    }

    static void readLogs(ProcessRecord* const record,
                         const std::stop_token token) noexcept
    {
        try {
            // Lines in order: a loss and the reconnect after it must be seen
            // in the order they were logged.
            WindowsHysteria2LogLines lines;
            WindowsUserspaceLogBackoff backoff;
            std::array<char, 1024U> buffer{};
            while (!token.stop_requested()) {
                // A pending natural shutdown must not make ProcessRecord's
                // destructor wait for a live child to close its log pipe.
                DWORD available = 0U;
                if (!PeekNamedPipe(record->logRead.get(), nullptr, 0U, nullptr, &available, nullptr)) break;
                if (available == 0U) {
                    std::this_thread::sleep_for(backoff.idle());
                    continue;
                }
                DWORD read = 0U;
                if (!ReadFile(record->logRead.get(), buffer.data(),
                              (std::min)(available, static_cast<DWORD>(buffer.size())), &read,
                              nullptr) || read == 0U) {
                    break;
                }
                backoff.received();
                lines.feed(std::string_view(buffer.data(), read),
                    [record](const std::string_view line) {
                        observeLogLine(*record, line);
                    });
            }
        } catch (...) {
        }
    }

    static bool terminate(ProcessRecord& record) noexcept
    {
        if (record.resumed) {
            if (record.stopInput.valid()) {
                static_cast<void>(detail::stopWindowsHysteria2ProcessGracefully(
                    record.process.get(), record.stopInput.release()));
            }
            // WintunCloseAdapter can be inside synchronous PnP work. A bounded
            // wait is Pending, never authority to kill a resumed managed child.
            if (record.process.valid() &&
                WaitForSingleObject(record.process.get(), 0U) != WAIT_OBJECT_0) return false;
        } else if (record.process.valid()) {
            // Only a child that never resumed can be killed safely here.
            if (record.job.valid()) static_cast<void>(TerminateJobObject(record.job.get(), 1U));
            DWORD wait = WaitForSingleObject(record.process.get(), 0U);
            if (wait != WAIT_OBJECT_0) {
                if (!TerminateProcess(record.process.get(), 1U)) return false;
                wait = WaitForSingleObject(record.process.get(), 5000U);
            }
            if (wait != WAIT_OBJECT_0) return false;
        }
        // Failed termination retains the exact process/job authority and the
        // log thread for a later cleanup attempt; no PID-based rediscovery.
        record.journalProcess.reset();
        record.job.reset();
        record.process.reset();
        record.stopInput.reset();
        record.inboundPermit.reset();
        // The sole writer is in the now-dead one-child job; our duplicate was
        // closed before starting this reader. Drain its bounded pipe to EOF so
        // the final Fatal line survives even when exit and reading race.
        if (record.logReader.joinable()) {
            record.logReader.join();
        }
        record.logRead.reset();
        if (!record.managedExecutable.empty()) {
            cleanupHysteriaLegacyFirewall(record.managedExecutable);
        }
        return record.slotIdentity &&
            (waitForWindowsUserspaceSlotRetirement(*record.slotIdentity, std::chrono::milliseconds(250)) ||
             retireWindowsUserspaceAdapterBounded(*record.slotIdentity));
    }

    std::mutex mutex;
    std::unique_ptr<ProcessRecord> active;
    std::uint64_t nextToken{1U};
    std::optional<std::uint32_t> lastExitCode;
    VpnAdapterError startError{VpnAdapterError::EngineStartFailure};
    std::atomic<bool> connectCancelled{false};
    bool retiring{false};
    bool retirementDebt{false};
    std::condition_variable retirementChanged;
    std::function<bool()> stopCleanup;
    // The record and synchronization outlive this worker. Native PnP is never
    // canceled; stopping the worker only prevents another bounded attempt.
    std::jthread retirementWorker;

    void beginRetirementLocked()
    {
        if (retiring || !active) return;
        retiring = true;
        try {
            retirementWorker = std::jthread([this](const std::stop_token stop) {
                bool finished = false;
                const auto result = detail::runWindowsUserspaceRetirement([&] {
                    // This exact record is retained while retiring=true. A
                    // failed proof never clears the record or permits reuse.
                    if (!finished) finished = terminate(*active);
                    if (!finished) return active->process.valid()
                        ? detail::WindowsUserspaceRetirementProgress::NativePending
                        : detail::WindowsUserspaceRetirementProgress::AdapterPending;
                    return detail::finishWindowsUserspaceRetirementCleanup(mutex, stopCleanup, [this] {
                        active.reset();
                        retiring = false;
                        retirementDebt = false;
                        retirementChanged.notify_all();
                    }) ? detail::WindowsUserspaceRetirementProgress::Complete
                       : detail::WindowsUserspaceRetirementProgress::EndpointPending;
                }, [] { return std::chrono::steady_clock::now(); },
                [](const auto delay) { std::this_thread::sleep_for(delay); },
                [&] { return stop.stop_requested(); }, [this](const auto progress) {
                    if (progress == detail::WindowsUserspaceRetirementProgress::TerminalDebt) {
                        std::scoped_lock lock(mutex);
                        retirementDebt = true;
                        retirementChanged.notify_all();
                    }
                    diagnostics::record(diagnostics::Event::CleanupResult, {
                        {diagnostics::Field::Operation, 124U},
                        {diagnostics::Field::ProbeStage, static_cast<std::uint64_t>(progress)},
                        {diagnostics::Field::AdapterError, static_cast<std::uint64_t>(
                            progress == detail::WindowsUserspaceRetirementProgress::TerminalDebt
                                ? VpnAdapterError::RetirementDebt
                                : progress == detail::WindowsUserspaceRetirementProgress::Complete
                                    ? VpnAdapterError::None : VpnAdapterError::CleanupFailure)},
                    });
                });
                if (result != detail::WindowsUserspaceRetirementResult::Complete) {
                    std::scoped_lock lock(mutex);
                    // Keep retiring=true and all ownership/lease captures.
                    // A terminal debt is recovered only after a later proven
                    // recovery, never by pretending this slot became free.
                    retirementChanged.notify_all();
                }
            });
        } catch (...) {
            retiring = false;
            throw;
        }
    }
};

bool isValidWindowsHysteria2RuntimeConfiguration(
    const WindowsHysteria2RuntimeConfiguration& configuration) noexcept
{
    try {
        const auto& slot = windowsUserspaceSlotIdentity(
            ProtocolEngineKind::Hysteria2, configuration.slot);
        const std::wstring alias(slot.tunName.begin(), slot.tunName.end());
        if (configuration.recoveryOnly) {
            return configuration.networkPolicy && configuration.executablePath.empty() &&
                configuration.expectedSha256.empty() && configuration.interfaceAlias == alias;
        }
        if (configuration.executablePath.empty() ||
            configuration.interfaceAlias != alias ||
            (!configuration.networkPolicy && configuration.slot != WindowsUserspaceSlot::Primary) ||
            configuration.startupTimeout < std::chrono::seconds(5) ||
            configuration.startupTimeout > std::chrono::seconds(60) ||
            !isCanonicalSha256(configuration.expectedSha256)) {
            return false;
        }
        const auto hash = fileSha256(configuration.executablePath);
        return hash.has_value() &&
            sha256Equals(*hash, configuration.expectedSha256);
    } catch (...) {
        return false;
    }
}

std::optional<std::array<std::uint8_t, 16>>
windowsHysteria2AdapterGuid(const std::string_view interfaceName) noexcept
{
    if (interfaceName != Hysteria2TunnelInterfaceName &&
        interfaceName != Hysteria2ReserveTunnelInterfaceName) {
        return std::nullopt;
    }

    constexpr std::string_view prefix = "wintun";
    EVP_MD_CTX* const rawContext = EVP_MD_CTX_new();
    if (rawContext == nullptr) {
        return std::nullopt;
    }
    const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(
        rawContext, &EVP_MD_CTX_free);
    std::array<std::uint8_t, 16> digest{};
    unsigned int digestBytes = 0U;
    if (EVP_DigestInit_ex(context.get(), EVP_md5(), nullptr) != 1 ||
        EVP_DigestUpdate(
            context.get(), prefix.data(), prefix.size()) != 1 ||
        EVP_DigestUpdate(
            context.get(), interfaceName.data(), interfaceName.size()) != 1 ||
        EVP_DigestFinal_ex(
            context.get(), digest.data(), &digestBytes) != 1 ||
        digestBytes != digest.size()) {
        return std::nullopt;
    }
    return digest;
}

WindowsSystemHysteria2ProcessApi::WindowsSystemHysteria2ProcessApi()
    : state_(std::make_unique<State>())
{
}

WindowsSystemHysteria2ProcessApi::~WindowsSystemHysteria2ProcessApi()
{
    static_cast<void>(stopAll());
}

void WindowsSystemHysteria2ProcessApi::resetConnectCancellation() noexcept
{ state_->connectCancelled.store(false); }

void WindowsSystemHysteria2ProcessApi::requestConnectCancellation() noexcept
{ state_->connectCancelled.store(true); }

VpnAdapterError WindowsSystemHysteria2ProcessApi::preflightAdapterCreation() noexcept
{ return windowsWintunDriverCompatible() ? VpnAdapterError::None : VpnAdapterError::SharedDriverUpgradeRequired; }

VpnAdapterError WindowsSystemHysteria2ProcessApi::lastStartError() const noexcept
{
    try { std::scoped_lock lock(state_->mutex); return state_->startError; }
    catch (...) { return VpnAdapterError::EngineStartFailure; }
}

std::optional<WindowsHysteria2ProcessStart>
WindowsSystemHysteria2ProcessApi::start(
    const WindowsHysteria2RuntimeConfiguration& configuration,
    profile::SecretBytes yamlConfiguration)
{
    std::scoped_lock lock(state_->mutex);
    if (state_->retirementDebt) {
        state_->startError = VpnAdapterError::RetirementDebt;
        return std::nullopt;
    }
    state_->startError = VpnAdapterError::EngineStartFailure;
    if (state_->connectCancelled.load()) {
        recordHysteriaStartFailure(32U, ERROR_CANCELLED);
        return std::nullopt;
    }
    if (state_->active) {
        recordHysteriaStartFailure(1U, ERROR_BUSY);
        return std::nullopt;
    }
    if (configuration.recoveryOnly) {
        recordHysteriaStartFailure(2U, ERROR_INVALID_STATE);
        return std::nullopt;
    }
    if (!isValidWindowsHysteria2RuntimeConfiguration(configuration)) {
        recordHysteriaStartFailure(3U, ERROR_INVALID_DATA);
        return std::nullopt;
    }
    if (yamlConfiguration.size() == 0U ||
        yamlConfiguration.size() > MaximumHysteriaConfigurationBytes) {
        recordHysteriaStartFailure(4U, ERROR_INVALID_DATA);
        return std::nullopt;
    }
    state_->lastExitCode.reset();
    const auto& expectedSlot = windowsUserspaceSlotIdentity(
        ProtocolEngineKind::Hysteria2, configuration.slot);
    if (!windowsNetworkAdapterCreationReady(expectedSlot, configuration.adapterReadyDeadline.value_or(
            std::chrono::steady_clock::now() + std::chrono::seconds(10)))) {
        recordHysteriaStartFailure(5U, GetLastError());
        return std::nullopt;
    }
    // Disconnect/recovery owns mutation. A new start only observes whether
    // the old slot has already retired; it never starts seven seconds of PnP.
    const bool slotReady = waitForWindowsUserspaceSlotRetirement(expectedSlot, std::chrono::milliseconds(0));
    if (!slotReady) {
        const bool cancelled = state_->connectCancelled.load();
        recordHysteriaStartFailure(cancelled ? 32U : 5U,
            cancelled ? ERROR_CANCELLED : ERROR_BUSY);
        return std::nullopt;
    }
    const auto deadline = std::chrono::steady_clock::now() +
        (std::min)(configuration.startupTimeout, std::chrono::milliseconds(8000));

    auto pipeName = configurationPipeName();
    auto configurationPipe = pipeName.has_value()
        ? createConfigurationPipe(*pipeName)
        : std::nullopt;
    if (!pipeName.has_value() || !configurationPipe.has_value()) {
        return std::nullopt;
    }

    SECURITY_ATTRIBUTES inherited{
        .nLength = sizeof(SECURITY_ATTRIBUTES),
        .lpSecurityDescriptor = nullptr,
        .bInheritHandle = TRUE,
    };
    HANDLE rawRead = nullptr;
    HANDLE rawWrite = nullptr;
    if (!CreatePipe(&rawRead, &rawWrite, &inherited, 64U * 1024U)) {
        recordHysteriaStartFailure(10U, GetLastError());
        return std::nullopt;
    }
    UniqueHandle logRead(rawRead);
    UniqueHandle logWrite(rawWrite);
    if (!SetHandleInformation(
            logRead.get(), HANDLE_FLAG_INHERIT, 0U)) {
        recordHysteriaStartFailure(11U, GetLastError());
        return std::nullopt;
    }

    UniqueHandle job(static_cast<HANDLE>(makeWindowsUserspaceSlotProcessJob(expectedSlot)));
    if (!job.valid()) {
        recordHysteriaStartFailure(12U, GetLastError());
        return std::nullopt;
    }
    if (!configureWindowsEngineJob(job.get())) {
        recordHysteriaStartFailure(13U, GetLastError());
        return std::nullopt;
    }
    // Only the child read end is inheritable. Parent death closes the sole
    // writer and requests release of the managed engine's exact TUN.
    HANDLE rawStopRead = nullptr, rawStopWrite = nullptr;
    if (!CreatePipe(&rawStopRead, &rawStopWrite, &inherited, 4096U)) {
        recordHysteriaStartFailure(24U, GetLastError());
        return std::nullopt;
    }
    UniqueHandle stopRead(rawStopRead), stopWrite(rawStopWrite);
    if (!SetHandleInformation(stopWrite.get(), HANDLE_FLAG_INHERIT, 0U)) {
        recordHysteriaStartFailure(24U, GetLastError(), 1U);
        return std::nullopt;
    }
    WindowsChildHandleList attributes;
    if (!attributes.initialize({stopRead.get(), logWrite.get()})) {
        recordHysteriaStartFailure(14U, attributes.nativeError(), attributes.failureStep());
        return std::nullopt;
    }

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = stopRead.get();
    startup.StartupInfo.hStdOutput = logWrite.get();
    startup.StartupInfo.hStdError = logWrite.get();
    startup.lpAttributeList = attributes.get();

    std::wstring commandLine = L"\"" +
        configuration.executablePath.native() +
        L"\" client --config \"" + *pipeName +
        L"\" --log-level " + std::wstring(WindowsHysteria2PrivateLogLevel.begin(), WindowsHysteria2PrivateLogLevel.end()) +
        L" --log-format json --disable-update-check --managed-stop-stdin";
    std::vector<wchar_t> mutableCommand(
        commandLine.begin(), commandLine.end());
    mutableCommand.push_back(L'\0');
    if (state_->connectCancelled.load() || std::chrono::steady_clock::now() >= deadline) {
        recordHysteriaStartFailure(state_->connectCancelled.load() ? 32U : 20U,
            state_->connectCancelled.load() ? ERROR_CANCELLED : WAIT_TIMEOUT);
        return std::nullopt;
    }
    state_->startError = preflightAdapterCreation();
    if (state_->startError != VpnAdapterError::None) {
        recordHysteriaStartFailure(33U, ERROR_REVISION_MISMATCH);
        return std::nullopt;
    }
    state_->startError = VpnAdapterError::EngineStartFailure;
    if (state_->connectCancelled.load() || std::chrono::steady_clock::now() >= deadline) {
        recordHysteriaStartFailure(state_->connectCancelled.load() ? 32U : 20U,
            state_->connectCancelled.load() ? ERROR_CANCELLED : WAIT_TIMEOUT);
        return std::nullopt;
    }
    PROCESS_INFORMATION processInformation{};
    const DWORD creationFlags =
        CREATE_NO_WINDOW | CREATE_SUSPENDED |
        CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
    const auto trustedPath = holdWindowsProtectedPath(configuration.executablePath, false);
    const auto image = trustedPath ? holdWindowsVerifiedImage(configuration.executablePath,
        configuration.expectedSha256) : nullptr;
    if (!image) {
        recordHysteriaStartFailure(3U, ERROR_INVALID_DATA);
        return std::nullopt;
    }
    if (state_->connectCancelled.load() || std::chrono::steady_clock::now() >= deadline) {
        recordHysteriaStartFailure(state_->connectCancelled.load() ? 32U : 20U,
            state_->connectCancelled.load() ? ERROR_CANCELLED : WAIT_TIMEOUT);
        return std::nullopt;
    }
    const auto launchError = createRestrictedWindowsEngineProcess(WindowsEnginePrivileges::WintunDeviceInstallation,
        configuration.executablePath, mutableCommand.data(), creationFlags, &startup.StartupInfo, &processInformation);
    if (launchError != ERROR_SUCCESS) {
        recordHysteriaStartFailure(15U, launchError);
        return std::nullopt;
    }
    UniqueHandle process(processInformation.hProcess);
    UniqueHandle primaryThread(processInformation.hThread);
    auto record = std::make_unique<State::ProcessRecord>();
    record->slotIdentity = &expectedSlot;
    record->processId = processInformation.dwProcessId;
    record->token = state_->nextToken++;
    if (record->token == 0U) {
        record->token = state_->nextToken++;
    }
    record->process = std::move(process);
    record->job = std::move(job);
    record->logRead = std::move(logRead);
    record->stopInput = std::move(stopWrite);
    if (configuration.networkPolicy) record->managedExecutable = configuration.executablePath;
    if (!AssignProcessToJobObject(record->job.get(), record->process.get())) {
        recordHysteriaStartFailure(16U, GetLastError());
        if (!State::terminate(*record)) state_->active = std::move(record);
        return std::nullopt;
    }
    // A running engine may enter synchronous Wintun create/close at any time.
    // Preserve the one-child job, but parent death must not kill it in PnP.
    // The sole stdin writer is the lifetime request instead.
    if (!detail::allowWindowsHysteria2ManagedChildToFinish(record->job.get())) {
        recordHysteriaStartFailure(16U, GetLastError(), 1U);
        if (!State::terminate(*record)) state_->active = std::move(record);
        return std::nullopt;
    }
    record->resumedAt = std::chrono::steady_clock::now();
    record->dataPathDeadlineTicks.store((record->resumedAt + std::chrono::seconds(38)).time_since_epoch().count());
    record->journalProcess.attach(record->processId);
    if (ResumeThread(primaryThread.get()) == static_cast<DWORD>(-1)) {
        recordHysteriaStartFailure(17U, GetLastError());
        if (!State::terminate(*record)) state_->active = std::move(record);
        return std::nullopt;
    }
    record->resumed = true;
    primaryThread.reset();
    stopRead.reset();
    logWrite.reset();
    record->logReader = std::jthread(
        [pointer = record.get()](const std::stop_token token) {
            State::readLogs(pointer, token);
        });

    if (!connectAndWriteConfiguration(
            configurationPipe->get(),
            processInformation.dwProcessId,
            yamlConfiguration.bytes(),
            deadline, &state_->connectCancelled)) {
        state_->lastExitCode = detail::unexpectedWindowsUserspaceEngineExit(
            record->process.get(), ProtocolEngineKind::Hysteria2, record->exitReported, 1U);
        if (!State::terminate(*record)) state_->active = std::move(record);
        return std::nullopt;
    }
    configurationPipe->reset();

    const auto readinessStarted = std::chrono::steady_clock::now();
    std::uint64_t readinessStep = 1U;
    std::uint64_t pendingReadinessStages = 0U;
    while (!state_->connectCancelled.load() && std::chrono::steady_clock::now() < deadline) {
        if (!processAlive(record->process.get())) {
            recordHysteriaStartFailure(19U);
            state_->lastExitCode = detail::unexpectedWindowsUserspaceEngineExit(
                record->process.get(), ProtocolEngineKind::Hysteria2, record->exitReported, 1U);
            const bool terminated = State::terminate(*record);
            state_->startError = windowsHysteria2InitializationAdapterError(record->initializationFailure.load());
            if (!terminated) state_->active = std::move(record);
            return std::nullopt;
        }
        const auto luid = interfaceLuid(configuration.interfaceAlias);
        std::optional<std::pair<std::uint64_t, std::uint64_t>> readinessCounters;
        // Preserve the normal short-circuit order; report only the final
        // unmet readiness condition if the bounded startup deadline expires.
        const bool ready = detail::windowsHysteria2StartupReady([&](const std::uint64_t stage) {
            switch (stage) {
            case 1U: return luid.has_value();
            case 2U: return fixedInterfaceIdentity(*luid, configuration);
            case 3U: return fixedInterfaceAddressesReady(*luid, configuration);
            case 4U: return record->connectedSinceLastLoss.load();
            case 5U: readinessCounters = interfaceCounters(*luid); return readinessCounters.has_value();
            case 6U: return windowsUserspaceAdapterLiveReady(expectedSlot, *luid);
            default: return false;
            }
        }, readinessStep);
        if (ready) {
            if (configuration.networkPolicy) {
                WindowsHysteria2InboundPermitFailure failure;
                record->inboundPermit = WindowsHysteria2InboundPermit::create(
                    configuration.executablePath, configuration.expectedSha256,
                    configuration.slot, *luid, failure);
                if (!record->inboundPermit) {
                    recordHysteriaStartFailure(31U, failure.nativeError, failure.stage);
                    if (!State::terminate(*record)) state_->active = std::move(record);
                    return std::nullopt;
                }
            }
            record->interfaceLuid.store(*luid);
            record->admittedAt = std::chrono::steady_clock::now();
            record->dataPathDeadlineTicks.store((record->admittedAt + std::chrono::seconds(30)).time_since_epoch().count(),
                std::memory_order_relaxed);
            diagnostics::record(diagnostics::Event::RuntimeFailure, {
                {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::Hysteria2) + 1U},
                {diagnostics::Field::Operation, 113U},
                {diagnostics::Field::ProbeStage, 34U},
                {diagnostics::Field::NativeSubstep, readinessStep},
                // Bit n-1 means gate n was pending during this start.
                {diagnostics::Field::Count, pendingReadinessStages},
                {diagnostics::Field::DurationMicroseconds, diagnostics::spanMicroseconds(
                    std::chrono::steady_clock::now() - readinessStarted)},
                {diagnostics::Field::Success, 1U},
            });
            // Diagnostic snapshot only. A missing/different listener cannot
            // undo six-gate admission or extend the common startup deadline.
            queueOwnedTunTcpForwarderObservation(record->process.get(), record->processId,
                expectedSlot, *luid, record->token, 0U);
            State::observeDataPathSnapshot(*record, 0U, readinessCounters);
            const WindowsHysteria2ProcessStart result{
                .token = record->token,
                .interfaceLuid = *luid,
                .processWitness = makeWindowsUserspaceProcessWitness(
                    record->process.get(), record->job.get(), record->token),
            };
            state_->active = std::move(record);
            return result;
        }
        pendingReadinessStages |= std::uint64_t{1U} << (readinessStep - 1U);
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    recordHysteriaStartFailure(state_->connectCancelled.load() ? 32U : 20U,
        state_->connectCancelled.load() ? ERROR_CANCELLED : WAIT_TIMEOUT, readinessStep);
    const bool terminated = State::terminate(*record);
    const auto initializationError = windowsHysteria2InitializationAdapterError(record->initializationFailure.load());
    state_->startError = initializationError == VpnAdapterError::EngineStartFailure
        ? VpnAdapterError::ConnectDeadlineExceeded : initializationError;
    if (!terminated) state_->active = std::move(record);
    return std::nullopt;
}

bool WindowsSystemHysteria2ProcessApi::stop(
    const std::uint64_t token) noexcept
{
    try {
        std::scoped_lock lock(state_->mutex);
        if (!state_->active || state_->active->token != token) {
            return true;
        }
        state_->beginRetirementLocked();
        return false;
    } catch (...) {
        return false;
    }
}

bool WindowsSystemHysteria2ProcessApi::stopAll() noexcept
{
    try {
        std::scoped_lock lock(state_->mutex);
        if (!state_->active) {
            return true;
        }
        state_->beginRetirementLocked();
        return false;
    } catch (...) {
        return false;
    }
}

bool WindowsSystemHysteria2ProcessApi::stopAndCleanup(
    const std::uint64_t token, std::function<bool()> cleanup) noexcept
{
    try {
        std::unique_lock lock(state_->mutex);
        if (!state_->active) {
            lock.unlock();
            return cleanup();
        }
        if (token != 0U && state_->active->token != token) return false;
        if (!state_->stopCleanup) state_->stopCleanup = std::move(cleanup);
        state_->beginRetirementLocked();
        return true;
    } catch (...) { return false; }
}

bool WindowsSystemHysteria2ProcessApi::waitForStopCleanup(
    const std::chrono::steady_clock::time_point deadline) noexcept
{
    try {
        std::unique_lock lock(state_->mutex);
        const bool woke = state_->retirementChanged.wait_until(lock, deadline, [this] {
            return !state_->retiring || state_->retirementDebt;
        });
        return woke && !state_->retiring && !state_->active;
    } catch (...) { return false; }
}

bool WindowsSystemHysteria2ProcessApi::stopCleanupPending() const noexcept
{
    try { std::scoped_lock lock(state_->mutex); return state_->retiring; }
    catch (...) { return false; }
}

VpnAdapterError WindowsSystemHysteria2ProcessApi::stopCleanupError() const noexcept
{
    try { std::scoped_lock lock(state_->mutex); return state_->retirementDebt
        ? VpnAdapterError::RetirementDebt : VpnAdapterError::CleanupFailure; }
    catch (...) { return VpnAdapterError::CleanupFailure; }
}

std::optional<std::uint32_t> WindowsSystemHysteria2ProcessApi::lastUnexpectedExitCode() const noexcept
{
    try { std::scoped_lock lock(state_->mutex); return state_->lastExitCode; }
    catch (...) { return std::nullopt; }
}

WindowsHysteria2ProcessHealth
WindowsSystemHysteria2ProcessApi::health(
    const std::uint64_t token,
    const std::uint64_t interfaceLuidValue) noexcept
{
    try {
        std::scoped_lock lock(state_->mutex);
        if (state_->retiring || !state_->active || state_->active->token != token ||
            state_->active->interfaceLuid != interfaceLuidValue) {
            return {};
        }
        if (!processAlive(state_->active->process.get())) {
            state_->lastExitCode = detail::unexpectedWindowsUserspaceEngineExit(
                state_->active->process.get(), ProtocolEngineKind::Hysteria2,
                state_->active->exitReported, 2U);
            return {.unexpectedExitCode = state_->lastExitCode};
        }
        const auto counters = interfaceCounters(interfaceLuidValue);
        // TUN counters are display telemetry, never evidence of QUIC loss.
        auto& record = *state_->active;
        // Three further local snapshots distinguish a late forwarder from
        // the earlier Online-without-traffic report. No probe, socket, route
        // or connection decision is introduced by these observations.
        constexpr std::array<std::chrono::seconds, 3U> listenerObservationDelays{
            std::chrono::seconds(2), std::chrono::seconds(8), std::chrono::seconds(30)};
        if (record.slotIdentity && record.listenerObservationOrdinal <= listenerObservationDelays.size() &&
            std::chrono::steady_clock::now() - record.admittedAt >=
                listenerObservationDelays[record.listenerObservationOrdinal - 1U]) {
            queueOwnedTunTcpForwarderObservation(record.process.get(), record.processId,
                *record.slotIdentity, interfaceLuidValue, record.token, record.listenerObservationOrdinal);
            State::observeDataPathSnapshot(record, record.listenerObservationOrdinal, counters);
            ++record.listenerObservationOrdinal;
        }
        return {
            .alive = true,
            .authenticated = record.connectedSinceLastLoss.load(),
            .rxBytes = counters ? counters->first : 0U,
            .txBytes = counters ? counters->second : 0U,
        };
    } catch (...) {
        return {};
    }
}

WindowsHysteria2Runtime::WindowsHysteria2Runtime(
    WindowsHysteria2RuntimeConfiguration configuration,
    std::shared_ptr<IWindowsWireGuardLeakGuard> leakGuard,
    std::shared_ptr<IWindowsHysteria2ProcessApi> processApi,
    std::shared_ptr<IWindowsUserspaceReserveProbe> reserveProbe)
    : configuration_(std::move(configuration)),
      leakGuard_(std::move(leakGuard)),
      processApi_(processApi
              ? std::move(processApi)
              : std::make_shared<WindowsSystemHysteria2ProcessApi>()),
      reserveProbe_(std::move(reserveProbe))
{
    if (!isValidWindowsHysteria2RuntimeConfiguration(configuration_) ||
        !leakGuard_ || !processApi_) {
        throw std::invalid_argument("invalid Windows Hysteria2 runtime");
    }
}

WindowsHysteria2Runtime::~WindowsHysteria2Runtime()
{
    retirementWorker_.request_stop();
    if (retirementWorker_.joinable()) retirementWorker_.join();
    std::scoped_lock lock(mutex_);
    static_cast<void>(stopLocked());
}

std::size_t WindowsHysteria2Runtime::capacity() const noexcept
{
    return configuration_.recoveryOnly ? 0U : 1U;
}

bool WindowsHysteria2Runtime::independentSlotFrom(const WindowsHysteria2Runtime& other) const noexcept
{
    return this != &other && configuration_.networkPolicy &&
        configuration_.networkPolicy == other.configuration_.networkPolicy &&
        leakGuard_ == other.leakGuard_ && processApi_ != other.processApi_ &&
        (configuration_.recoveryOnly ||
         (reserveProbe_ && other.reserveProbe_ && reserveProbe_ != other.reserveProbe_)) &&
        configuration_.recoveryOnly == other.configuration_.recoveryOnly &&
        configuration_.slot != other.configuration_.slot &&
        configuration_.interfaceAlias != other.configuration_.interfaceAlias &&
        configuration_.executablePath == other.configuration_.executablePath &&
        configuration_.expectedSha256 == other.configuration_.expectedSha256;
}

bool WindowsHysteria2Runtime::agentManagedProtectionAvailable() const noexcept
{
    return !configuration_.recoveryOnly && configuration_.networkPolicy && reserveProbe_ &&
        configuration_.networkPolicy->journalHealthy() &&
        !configuration_.networkPolicy->recoveryRequired() &&
        !configuration_.networkPolicy->hasReplacementDebt();
}

bool WindowsHysteria2Runtime::supportsStandby() const noexcept
{ return agentManagedProtectionAvailable(); }

VpnInstanceResult WindowsHysteria2Runtime::startConfigured(
    const std::string_view candidateIdValue, Hysteria2Configuration configuration)
{
    if (!configuration_.networkPolicy) {
        return IHysteria2Runtime::startConfigured(candidateIdValue, std::move(configuration));
    }
    return startManaged(candidateIdValue, std::move(configuration), false);
}

VpnInstanceResult WindowsHysteria2Runtime::startConfiguredStandby(
    const std::string_view candidateIdValue, Hysteria2Configuration configuration)
{
    return startManaged(candidateIdValue, std::move(configuration), true);
}

VpnInstanceResult WindowsHysteria2Runtime::startManaged(
    const std::string_view candidateIdValue, Hysteria2Configuration profile,
    const bool standby)
{
    std::scoped_lock lock(mutex_);
    configuration_.adapterReadyDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    if (retirementDebt_) return {.error = VpnAdapterError::RetirementDebt};
    if (retirementPending_) return {.error = VpnAdapterError::CleanupFailure};
    if (!processApi_->waitForStopCleanup(*configuration_.adapterReadyDeadline))
        return {.error = processApi_->stopCleanupError()};
    if (active_.has_value() || endpointLeaseHeld_) {
        return {.error = VpnAdapterError::AlreadyActive};
    }
    if (!agentManagedProtectionAvailable()) {
        return {.error = VpnAdapterError::BackendUnavailable};
    }
    if (const auto preflight = processApi_->preflightAdapterCreation(); preflight != VpnAdapterError::None)
        return {.error = preflight};
    if (candidateIdValue.empty() || profile.endpoint.hostname.has_value() ||
        !isValidWireGuardEndpointAddress(profile.endpoint.address.address) ||
        profile.endpoint.address.port == 0U ||
        (profile.mtu != 0U && (profile.mtu < 1280U || profile.mtu > 9000U))) {
        return {.error = VpnAdapterError::InvalidConfiguration};
    }
    const auto& slot = windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, configuration_.slot);
    const auto fail = [this](const VpnAdapterError error) {
        // Preserve the original reason before cleanup can report a second
        // failure. Cleanup debt must still be returned and retained.
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::Hysteria2) + 1U},
            {diagnostics::Field::Operation, 111U},
            {diagnostics::Field::AdapterError, static_cast<std::uint64_t>(error)},
        });
        const auto cleaned = stopManagedLocked();
        return VpnInstanceResult{
            .handle = cleaned.succeeded() || !active_ ? InvalidVpnInstanceHandle : active_->handle,
            .error = cleaned.succeeded() ? error : VpnAdapterError::CleanupFailure,
        };
    };
    try {
        if (profile.excludeLan && leakGuard_->blockingProtectionRequested()) {
            const auto preflight = configuration_.directLanEndpointPolicyReader
                ? configuration_.directLanEndpointPolicyReader(profile.endpoint.address)
                : readWindowsDirectLanPolicyForEndpoint(profile.endpoint.address, configuration_.excludedAdapterGuids);
            if (!preflight) {
                recordHysteriaStartFailure(32U);
                return fail(VpnAdapterError::NetworkGuardFailure);
            }
        }
        if (configuration_.legacyFirewallCleanup) (void)configuration_.legacyFirewallCleanup();
        else (void)cleanupHysteriaLegacyFirewall(configuration_.executablePath);
        endpoint_ = profile.endpoint.address;
        directLanRequested_ = profile.excludeLan;
        directLanPolicy_.reset();
        proxy_ = makeWindowsUserspaceProxyAccess();
        if (!proxy_) {
            recordHysteriaStartFailure(30U);
            return fail(VpnAdapterError::AdapterCreationFailure);
        }

        // The physical endpoint route must exist before QUIC is started.
        // Keep it for the complete child lifetime, including promotion.
        endpointLeaseHeld_ = true;
        if (!configuration_.networkPolicy->prepareUserspaceEndpointLease(
                slot.endpointLeaseKey, endpoint_, false, configuration_.excludedAdapterGuids)) {
            // Stage 24/detail 0 is the existing NUL-handle native failure.
            recordHysteriaStartFailure(24U, ERROR_SUCCESS, 1U);
            return fail(VpnAdapterError::NetworkGuardFailure);
        }
        if (profile.excludeLan) {
            const auto underlay = configuration_.networkPolicy->userspaceEndpointLeaseUnderlayLuid(slot.endpointLeaseKey);
            directLanPolicy_ = underlay ? (configuration_.directLanPolicyReader
                ? configuration_.directLanPolicyReader(*underlay)
                : readWindowsDirectLanPolicy(*underlay, configuration_.excludedAdapterGuids)) : std::nullopt;
            if ((!directLanPolicy_ || !underlay || directLanPolicy_->underlayLuid != *underlay) &&
                leakGuard_->blockingProtectionRequested()) {
                recordHysteriaStartFailure(32U);
                return fail(VpnAdapterError::NetworkGuardFailure);
            }
        }
        payload_ = hysteriaNetworkConfiguration(profile, slot,
            directLanPolicy_ ? std::span<const WireGuardIpPrefix>(directLanPolicy_->prefixes) :
                std::span<const WireGuardIpPrefix>{});
        auto yaml = renderWindowsManagedHysteria2ClientYaml(profile, slot, proxy_->renderView());
        const auto started = processApi_->start(configuration_, std::move(yaml));
        if (!started || !started->started()) {
            const auto error = processApi_->lastStartError();
            return fail(error != VpnAdapterError::EngineStartFailure ? error :
                processApi_->lastUnexpectedExitCode() ? VpnAdapterError::EngineExited : error);
        }
        auto handle = nextHandle_++;
        if (handle == InvalidVpnInstanceHandle) handle = nextHandle_++;
        active_ = VpnInstanceDescriptor{handle, std::string(candidateIdValue), started->interfaceLuid};
        quicAuthenticated_ = false;
        quicReconnectDeadline_.reset();
        processToken_ = started->token;
        processStopped_ = false;
        suspensionPending_ = false;
        processWitness_ = started->processWitness;
        role_ = Role::Standby;
        if (++slotEpoch_ == 0U) ++slotEpoch_;
        if (!processWitness_ || !processWitness_->aliveInOwnedJob() ||
            processWitness_->identity().processToken != processToken_) {
            recordHysteriaStartFailure(21U);
            return fail(VpnAdapterError::NetworkGuardFailure);
        }
        if (!configuration_.networkPolicy->prepareUserspaceStandby(
                active_->interfaceLuid, *payload_, slot.endpointLeaseKey)) {
            recordHysteriaStartFailure(25U);
            return fail(VpnAdapterError::NetworkGuardFailure);
        }
        if (!standby) {
            if (!leakGuard_->setDirectLanChoice(profile.excludeLan
                    ? std::optional<WireGuardEndpoint>{endpoint_} : std::nullopt))
                return fail(VpnAdapterError::NetworkGuardFailure);
            if (!configuration_.networkPolicy->promoteStandbyAdoptingAddresses(
                    active_->interfaceLuid, *payload_)) {
                return fail(VpnAdapterError::NetworkCommitFailure);
            }
            role_ = Role::Active;
            if (reserveProbe_) reserveProbe_->setActive();
        }
        if (!managedNetworkHealthy()) return fail(VpnAdapterError::ObservationFailure);
        return {.handle = handle};
    } catch (...) {
        recordHysteriaStartFailure(31U);
        return fail(VpnAdapterError::AdapterCreationFailure);
    }
}

bool WindowsHysteria2Runtime::managedNetworkHealthy() const noexcept
{
    try {
        const auto& slot = windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, configuration_.slot);
        if (directLanPolicy_ && leakGuard_->blockingProtectionRequested()) {
            const auto current = configuration_.directLanPolicyReader
                ? configuration_.directLanPolicyReader(directLanPolicy_->underlayLuid)
                : readWindowsDirectLanPolicy(directLanPolicy_->underlayLuid, configuration_.excludedAdapterGuids);
            if (!current || *current != *directLanPolicy_) return false;
        }
        return active_ && endpointLeaseHeld_ && configuration_.networkPolicy &&
            configuration_.networkPolicy->observeCurrent(slot.endpointLeaseKey) &&
            configuration_.networkPolicy->observeCurrent(active_->interfaceLuid);
    } catch (...) { return false; }
}

bool WindowsHysteria2Runtime::nativeEntryHealthy() noexcept
{
    if (!active_ || processStopped_) return false;
    const auto native = processApi_->health(processToken_, active_->interfaceLuid);
    return native.alive && native.authenticated && processWitness_ &&
        processWitness_->aliveInOwnedJob() &&
        processWitness_->identity().processToken == processToken_;
}

VpnAdapterResult WindowsHysteria2Runtime::armStandbyReadiness(
    const VpnInstanceHandle handle, const VpnStandbyProbeContext& context) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!active_ || active_->handle != handle ||
            (role_ != Role::Standby && role_ != Role::Active) ||
            !reserveProbe_ || !processWitness_ || !proxy_ ||
            !managedNetworkHealthy() ||
            context.selection.candidateId != active_->candidateId) {
            return {.error = VpnAdapterError::InvalidConfiguration};
        }
        if (context.refreshStandbyProof) {
            auto expected = context;
            expected.refreshStandbyProof = false;
            // A profile refresh can raise the version of a reserve it keeps.
            if (probeRequest_)
                expected.selection.manifestVersion = probeRequest_->context.selection.manifestVersion;
            if (role_ != Role::Standby || !probeRequest_ || probeRequest_->context != expected)
                return {.error = VpnAdapterError::InvalidConfiguration};
            reserveProbe_->refresh();
            return {};
        }
        WindowsUserspaceReserveProbeRequest request{context, slotEpoch_, processWitness_, proxy_,
            ProtocolEngineKind::Hysteria2, configuration_.slot, role_ == Role::Standby};
        if (!reserveProbe_->arm(request)) {
            probeRequest_.reset();
            return {.error = VpnAdapterError::ObservationFailure};
        }
        probeRequest_ = std::move(request);
        lastProbeSequence_ = 0U;
        consecutiveProbeFailures_ = 0U;
        return {};
    } catch (...) { return {.error = VpnAdapterError::ObservationFailure}; }
}

VpnAdapterResult WindowsHysteria2Runtime::promoteStandby(const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!active_ || active_->handle != handle || role_ != Role::Standby ||
            !payload_ || !managedNetworkHealthy() || !nativeEntryHealthy()) {
            return {.error = VpnAdapterError::ObservationFailure};
        }
        if (!leakGuard_->setDirectLanChoice(directLanRequested_
                ? std::optional<WireGuardEndpoint>{endpoint_} : std::nullopt))
            return {.error = VpnAdapterError::NetworkGuardFailure};
        if (!configuration_.networkPolicy->promoteStandbyAdoptingAddresses(active_->interfaceLuid, *payload_)) {
            return {.error = VpnAdapterError::NetworkCommitFailure};
        }
        role_ = Role::Active;
        if (reserveProbe_) reserveProbe_->setActive();
        if (!managedNetworkHealthy() || !nativeEntryHealthy()) {
            return {.error = VpnAdapterError::ObservationFailure};
        }
        return {};
    } catch (...) { return {.error = VpnAdapterError::NetworkCommitFailure}; }
}

VpnAdapterResult WindowsHysteria2Runtime::suspendActive(const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!active_ || active_->handle != handle || !payload_ ||
            (role_ != Role::Active && role_ != Role::SuspendedActive)) {
            return {.error = VpnAdapterError::InvalidConfiguration};
        }
        if (role_ == Role::SuspendedActive) {
            // A failed native retirement is retried without asking the policy
            // to suspend its already-suspended, no-longer-committed leg again.
            if (suspensionPending_) {
                if (!processApi_->stop(processToken_)) return {.error = VpnAdapterError::CleanupFailure};
                processStopped_ = true;
                suspensionPending_ = false;
            }
            return managedNetworkHealthy() ? VpnAdapterResult{}
                : VpnAdapterResult{VpnAdapterError::ObservationFailure};
        }
        const auto native = processApi_->health(processToken_, active_->interfaceLuid);
        const bool deadChild = !native.alive || !processWitness_ || !processWitness_->aliveInOwnedJob();
        suspensionPending_ = true;
        // Concrete suspend requires the still-committed Active leg. It clears
        // all payload interface debt and durably changes its role while the
        // guards and endpoint lifetime lease remain held for native retirement.
        if (!configuration_.networkPolicy->suspendActive(active_->interfaceLuid)) {
            return {.error = VpnAdapterError::NetworkCommitFailure};
        }
        role_ = Role::SuspendedActive;
        if (deadChild) {
            // A positively stopped failed child must not block promotion of
            // the already-proven reserve. It cannot promise a rollback to
            // that dead process if the new path fails as well.
            if (!processApi_->stop(processToken_)) {
                return {.error = VpnAdapterError::CleanupFailure};
            }
            processStopped_ = true;
        }
        suspensionPending_ = false;
        return managedNetworkHealthy() ? VpnAdapterResult{}
            : VpnAdapterResult{VpnAdapterError::ObservationFailure};
    } catch (...) { return {.error = VpnAdapterError::NetworkCommitFailure}; }
}

VpnAdapterResult WindowsHysteria2Runtime::resumeActive(const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!active_ || active_->handle != handle || !payload_ ||
            (role_ != Role::SuspendedActive && role_ != Role::Active) ||
            processStopped_ ||
            !processWitness_ || !processWitness_->aliveInOwnedJob()) {
            return {.error = VpnAdapterError::InvalidConfiguration};
        }
        const auto native = processApi_->health(processToken_, active_->interfaceLuid);
        if (!native.alive || !native.authenticated) return {.error = VpnAdapterError::ObservationFailure};
        if (role_ == Role::Active && !suspensionPending_) return managedNetworkHealthy()
            ? VpnAdapterResult{} : VpnAdapterResult{VpnAdapterError::ObservationFailure};
        if (!leakGuard_->setDirectLanChoice(directLanRequested_
                ? std::optional<WireGuardEndpoint>{endpoint_} : std::nullopt))
            return {.error = VpnAdapterError::NetworkGuardFailure};
        if (!configuration_.networkPolicy->resumeActive(active_->interfaceLuid, *payload_)) {
            return {.error = VpnAdapterError::NetworkCommitFailure};
        }
        role_ = Role::Active;
        suspensionPending_ = false;
        return managedNetworkHealthy() ? VpnAdapterResult{}
            : VpnAdapterResult{VpnAdapterError::ObservationFailure};
    } catch (...) { return {.error = VpnAdapterError::NetworkCommitFailure}; }
}

VpnAdapterHealth WindowsHysteria2Runtime::healthLocked() noexcept
{
    if (!active_ || processStopped_) return {.hardFailure = true};
    const auto native = processApi_->health(processToken_, active_->interfaceLuid);
    const bool guarded = managedNetworkHealthy();
    const auto probe = probeRequest_ && reserveProbe_
        ? reserveProbe_->sample(*probeRequest_) : WindowsUserspaceReserveProbeSnapshot{};
    const bool proofMatches = probe.slotEpoch == slotEpoch_ && processWitness_ &&
        probe.processIdentity == processWitness_->identity();
    const auto proofNow = std::chrono::steady_clock::now();
    const bool freshProof = probeRequest_.has_value() && probe.ready && probe.sequence != 0U && proofMatches &&
        probe.observedAt != std::chrono::steady_clock::time_point{} && probe.observedAt <= proofNow &&
        proofNow - probe.observedAt <= std::chrono::seconds(45);
    const bool healthyProof = probe.healthy() && proofMatches && freshProof;
    if (healthyProof) {
        lastProbeSequence_ = probe.sequence;
        consecutiveProbeFailures_ = 0U;
    } else if (probe.ready && proofMatches && probe.sequence > lastProbeSequence_) {
        const auto completed = (std::min)(probe.sequence - lastProbeSequence_, std::uint64_t{2U});
        lastProbeSequence_ = probe.sequence;
        consecutiveProbeFailures_ = (std::min)({std::size_t{2U}, probe.consecutiveFailures,
            consecutiveProbeFailures_ + static_cast<std::size_t>(completed)});
    } else if (probe.ready && proofMatches && probe.sequence < lastProbeSequence_) {
        // A restarted producer has no authority to reuse the previous proof.
        lastProbeSequence_ = probe.sequence;
        consecutiveProbeFailures_ = 0U;
    }
    const bool witnessAlive = processWitness_ && processWitness_->aliveInOwnedJob() &&
        processWitness_->identity().processToken == processToken_;
    const bool engineOwned = native.alive && witnessAlive && guarded;
    bool reconnecting = false;
    if (native.authenticated && engineOwned) {
        quicAuthenticated_ = true;
        quicReconnectDeadline_.reset();
    } else if (role_ == Role::Active && quicAuthenticated_ && engineOwned) {
        const auto now = configuration_.monotonicNow ? configuration_.monotonicNow() : proofNow;
        if (!quicReconnectDeadline_) {
            // The owned client reconnects on its next request. Wake its private
            // proxy probe even when the previous success put the worker to sleep.
            if (probeRequest_ && reserveProbe_) reserveProbe_->refresh();
            quicReconnectDeadline_ = now + std::chrono::seconds(10);
        }
        reconnecting = now < *quicReconnectDeadline_;
    }
    // Native QUIC authentication and closure are independent of public checks.
    return {
        .engineHealthy = engineOwned,
        .nativeAuthenticated = native.authenticated,
        .rxObserved = native.rxBytes > 0U,
        .hardFailure = !native.alive || !witnessAlive || !guarded,
        .rxBytes = native.rxBytes,
        .txBytes = native.txBytes,
        .receiveRequired = false,
        .error = native.unexpectedExitCode ? VpnAdapterError::EngineExited : VpnAdapterError::None,
        .peerStatisticsAvailable = !reconnecting,
        .dnsHealthy = healthyProof && native.alive && witnessAlive && guarded,
        .egressProbeHealthy = healthyProof && native.alive && witnessAlive && guarded,
        .probeFresh = healthyProof && probe.sequence != 0U && native.alive && witnessAlive && guarded,
        .probeAgeMilliseconds = windowsProbeAgeMilliseconds(
            healthyProof ? probe.observedAt : probe.lastProofAt, proofNow),
        .lastProofError = probe.lastProofError,
        .proofKind = probe.lastProofAt != decltype(probe.lastProofAt){}
            ? EgressProofKind::Https : EgressProofKind::None,
        .actualExitRegion = healthyProof ? probe.actualExitRegion : std::string{},
        .confirmedEgressFailure = role_ == Role::Active && freshProof &&
            probe.ready && !probe.hardFailure && probe.sustainedFailure && consecutiveProbeFailures_ >= 2U &&
            native.alive && native.authenticated && witnessAlive && guarded,
        .entryLiveness = native.authenticated ? EntryLiveness::Alive : reconnecting ? EntryLiveness::Unknown : EntryLiveness::Dead,
        .entryProbeUnanswered = !reconnecting && freshProof && probe.confirmedUnanswered &&
            proofNow - probe.observedAt <= std::chrono::seconds(10),
    };
}

VpnAdapterResult WindowsHysteria2Runtime::stopManagedLocked() noexcept
{
    try {
        // The first successful handoff already detached every payload row.
        // Only its retained worker may touch that slot/lease while native PnP
        // completes; repeated Disconnect/Recover remains an accepted handoff.
        if (!active_ && !payload_ && processToken_ == 0U && !endpointLeaseHeld_ &&
            processApi_->stopCleanupPending()) return {};
        const auto& slot = windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, configuration_.slot);
        if (reserveProbe_) reserveProbe_->stop();
        probeRequest_.reset();
        lastProbeSequence_ = 0U;
        consecutiveProbeFailures_ = 0U;
        auto realLuids = configuration_.networkPolicy->userspaceEndpointLeaseInterfaceLuids(slot.endpointLeaseKey);
        if (active_ && std::ranges::find(realLuids, active_->interfaceLuid) == realLuids.end()) {
            realLuids.push_back(active_->interfaceLuid);
        }
        bool payloadClean = configuration_.networkPolicy->journalHealthy();
        for (const auto luid : realLuids) {
            // Native retirement refuses a fixed TUN while its journal still
            // owns addresses or MTU. Clear those before stopping the child,
            // while retaining both payload guard and endpoint lifetime lease.
            payloadClean = configuration_.networkPolicy->prepareUserspaceAdapterRetirement(luid) && payloadClean;
        }
        // Detach payload before handoff, retaining the endpoint escape until
        // the worker proves child exit. Captures outlive the runtime safely.
        if (!payloadClean || !processApi_->stopAndCleanup(processToken_,
                [policy = configuration_.networkPolicy, realLuids, key = slot.endpointLeaseKey,
                 executable = configuration_.executablePath, trace = diagnostics::currentRequestTrace,
                 cleanup = configuration_.legacyFirewallCleanup] {
                    const diagnostics::RequestTraceScope traceScope(trace);
                    // Preserve the original fresh compatibility scan on each
                    // cleanup; its optional failure does not veto teardown.
                    (void)(cleanup ? cleanup() : cleanupHysteriaLegacyFirewall(executable));
                    bool clean = true;
                    for (const auto luid : realLuids) clean = policy->release(luid) && clean;
                    return clean && policy->rollback(key) && policy->release(key);
                })) {
            return {.error = VpnAdapterError::CleanupFailure};
        }
        active_.reset();
        payload_.reset();
        directLanPolicy_.reset();
        directLanRequested_ = false;
        proxy_.reset();
        processWitness_.reset();
        processToken_ = 0U;
        endpointLeaseHeld_ = false;
        processStopped_ = false;
        suspensionPending_ = false;
        endpoint_ = {};
        return {};
    } catch (...) { return {.error = VpnAdapterError::CleanupFailure}; }
}

VpnInstanceResult WindowsHysteria2Runtime::start(
    const std::string_view candidateIdValue,
    const WireGuardEndpoint& endpoint,
    const std::uint16_t mtu,
    profile::SecretBytes yamlConfiguration)
{
    std::scoped_lock lock(mutex_);
    if (configuration_.networkPolicy) {
        // A managed slot accepts only a validated typed profile. Raw YAML
        // cannot select names, routes, proxy listeners or credentials.
        return {.error = VpnAdapterError::InvalidConfiguration};
    }
    if (active_.has_value()) {
        return {.error = VpnAdapterError::AlreadyActive};
    }
    if (candidateIdValue.empty() || endpoint.port == 0U || mtu < 1280U ||
        mtu > 9000U ||
        yamlConfiguration.size() == 0U) {
        return {.error = VpnAdapterError::InvalidConfiguration};
    }
    if (const auto preflight = processApi_->preflightAdapterCreation(); preflight != VpnAdapterError::None)
        return {.error = preflight};

    if (!leakGuard_->install(WindowsHysteria2BootstrapLuid, endpoint)) {
        return {.error = VpnAdapterError::NetworkGuardFailure};
    }
    const auto started = processApi_->start(
        configuration_, std::move(yamlConfiguration));
    if (!started.has_value() || !started->started()) {
        const auto startError = processApi_->lastStartError();
        const auto primaryError = startError != VpnAdapterError::EngineStartFailure ? startError :
            processApi_->lastUnexpectedExitCode() ? VpnAdapterError::EngineExited : startError;
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::Hysteria2) + 1U},
            {diagnostics::Field::Operation, 111U},
            {diagnostics::Field::AdapterError, static_cast<std::uint64_t>(primaryError)},
        });
        const bool processClean = processApi_->stopAll();
        const bool guardClean =
            leakGuard_->remove(WindowsHysteria2BootstrapLuid);
        return {
            .error = processClean && guardClean
                ? primaryError
                : VpnAdapterError::CleanupFailure,
        };
    }
    if (!leakGuard_->install(started->interfaceLuid, endpoint) ||
        !leakGuard_->remove(WindowsHysteria2BootstrapLuid)) {
        const bool processClean = processApi_->stop(started->token);
        const bool realGuardClean =
            leakGuard_->remove(started->interfaceLuid);
        const bool bootstrapClean =
            leakGuard_->remove(WindowsHysteria2BootstrapLuid);
        return {
            .error = processClean && realGuardClean && bootstrapClean
                ? VpnAdapterError::NetworkGuardFailure
                : VpnAdapterError::CleanupFailure,
        };
    }

    VpnInstanceHandle handle = nextHandle_++;
    if (handle == InvalidVpnInstanceHandle) {
        handle = nextHandle_++;
    }
    active_ = VpnInstanceDescriptor{
        .handle = handle,
        .candidateId = std::string(candidateIdValue),
        .interfaceLuid = started->interfaceLuid,
    };
    processToken_ = started->token;
    endpoint_ = endpoint;
    return {.handle = handle};
}

VpnAdapterResult WindowsHysteria2Runtime::stopLocked() noexcept
{
    if (configuration_.networkPolicy) return stopManagedLocked();
    if (!active_.has_value()) {
        const bool processClean = processApi_->stopAll();
        const bool guardClean =
            leakGuard_->remove(WindowsHysteria2BootstrapLuid);
        return {
            .error = processClean && guardClean
                ? VpnAdapterError::None
                : VpnAdapterError::CleanupFailure,
        };
    }
    const std::uint64_t luid = active_->interfaceLuid;
    const bool processClean = processApi_->stop(processToken_);
    const bool guardClean = leakGuard_->remove(luid);
    const bool bootstrapClean =
        leakGuard_->remove(WindowsHysteria2BootstrapLuid);
    if (processClean && guardClean && bootstrapClean) {
        active_.reset();
        processToken_ = 0U;
        endpoint_ = {};
        return {};
    }
    return {.error = VpnAdapterError::CleanupFailure};
}

VpnAdapterResult WindowsHysteria2Runtime::stop(
    const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (active_ && active_->handle != handle) return {};
        const auto result = stopLocked();
        if (!result.succeeded()) queueRetirementLocked();
        return result;
    } catch (...) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
}

VpnAdapterResult WindowsHysteria2Runtime::stopAll() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto result = stopLocked();
        if (!result.succeeded()) queueRetirementLocked();
        return result;
    } catch (...) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
}

bool WindowsHysteria2Runtime::cleanupDebt() const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (active_ || payload_ || processToken_ != 0U || endpointLeaseHeld_ ||
            retirementPending_ || retirementDebt_ || processApi_->stopCleanupPending()) return true;
        if (!configuration_.networkPolicy) return false;
        const auto key = windowsUserspaceSlotIdentity(
            ProtocolEngineKind::Hysteria2, configuration_.slot).endpointLeaseKey;
        const auto pending = configuration_.networkPolicy->pendingInterfaceLuids();
        return !configuration_.networkPolicy->journalHealthy() ||
            std::ranges::find(pending, key) != pending.end() ||
            !configuration_.networkPolicy->userspaceEndpointLeaseInterfaceLuids(key).empty();
    } catch (...) { return true; }
}

bool WindowsHysteria2Runtime::ownedRetirementPending() const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return !retirementDebt_ && processApi_->stopCleanupError() != VpnAdapterError::RetirementDebt &&
            (retirementPending_ || processApi_->stopCleanupPending());
    } catch (...) { return false; }
}

std::optional<std::uint64_t> WindowsHysteria2Runtime::ownedRetirementLeaseKey() const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return retirementPending_ || retirementDebt_ || processApi_->stopCleanupPending()
            ? std::optional<std::uint64_t>{windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, configuration_.slot).endpointLeaseKey} : std::nullopt;
    } catch (...) { return std::nullopt; }
}

bool WindowsHysteria2Runtime::retirementPayloadDetached() const noexcept
{
    try { std::scoped_lock lock(mutex_); return !active_ && !payload_ && processToken_ == 0U && !endpointLeaseHeld_; }
    catch (...) { return false; }
}

bool WindowsHysteria2Runtime::retirementQuarantined() const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return retirementDebt_ || (processApi_->stopCleanupPending() &&
            processApi_->stopCleanupError() == VpnAdapterError::RetirementDebt);
    } catch (...) { return true; }
}

void WindowsHysteria2Runtime::queueRetirementLocked()
{
    if (retirementPending_ || !processApi_->asynchronousRetirement()) return;
    retirementPending_ = true;
    try {
        retirementWorker_ = std::jthread([this](const std::stop_token stop) {
            const auto result = detail::runWindowsUserspaceRetirement([&] {
                std::scoped_lock lock(mutex_);
                if (stopLocked().succeeded()) {
                    retirementPending_ = false;
                    retirementDebt_ = false;
                    return detail::WindowsUserspaceRetirementProgress::Complete;
                }
                return detail::WindowsUserspaceRetirementProgress::PayloadPending;
            }, [] { return std::chrono::steady_clock::now(); },
            [](const auto delay) { std::this_thread::sleep_for(delay); },
            [&] { return stop.stop_requested(); }, [this](const auto progress) {
                if (progress == detail::WindowsUserspaceRetirementProgress::TerminalDebt) {
                    std::scoped_lock lock(mutex_);
                    retirementDebt_ = true;
                }
                diagnostics::record(diagnostics::Event::CleanupResult, {
                    {diagnostics::Field::Operation, 125U},
                    {diagnostics::Field::ProbeStage, static_cast<std::uint64_t>(progress)},
                    {diagnostics::Field::AdapterError, static_cast<std::uint64_t>(
                        progress == detail::WindowsUserspaceRetirementProgress::TerminalDebt
                            ? VpnAdapterError::RetirementDebt
                            : progress == detail::WindowsUserspaceRetirementProgress::Complete
                                ? VpnAdapterError::None : VpnAdapterError::CleanupFailure)},
                });
            });
            if (result != detail::WindowsUserspaceRetirementResult::Complete) {
                std::scoped_lock lock(mutex_);
                // Cancellation keeps the exact outstanding debt; only a
                // successful native/payload proof may make this slot reusable.
                retirementPending_ = false;
            }
        });
    } catch (...) {
        retirementPending_ = false;
        throw;
    }
}

VpnAdapterResult WindowsHysteria2Runtime::recover() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto stopped = stopLocked();
        if (!stopped.succeeded()) {
            return stopped;
        }
        if (configuration_.networkPolicy) return {};
        // Reconcile any non-persistent per-tunnel filters left visible to WFP
        // after an unclean service termination. Persistent global protection
        // remains until the user explicitly requests its release.
        const bool bootstrapClean =
            leakGuard_->remove(WindowsHysteria2BootstrapLuid);
        return bootstrapClean
            ? VpnAdapterResult{}
            : VpnAdapterResult{VpnAdapterError::CleanupFailure};
    } catch (...) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
}

VpnAdapterResult WindowsHysteria2Runtime::releaseProtection() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!configuration_.networkPolicy || active_ || endpointLeaseHeld_ ||
            payload_ || processToken_ != 0U || !configuration_.networkPolicy->journalHealthy()) {
            return {.error = VpnAdapterError::CleanupFailure};
        }
        const auto key = windowsUserspaceSlotIdentity(
            ProtocolEngineKind::Hysteria2, configuration_.slot).endpointLeaseKey;
        const auto pending = configuration_.networkPolicy->pendingInterfaceLuids();
        if (std::ranges::find(pending, key) != pending.end() ||
            !configuration_.networkPolicy->userspaceEndpointLeaseInterfaceLuids(key).empty()) {
            return {.error = VpnAdapterError::CleanupFailure};
        }
        // The shared persistent guard is released exactly once by composition,
        // after every engine and every journal has supplied its own proof.
        return {};
    } catch (...) { return {.error = VpnAdapterError::CleanupFailure}; }
}

std::vector<VpnInstanceDescriptor>
WindowsHysteria2Runtime::instances() const
{
    std::scoped_lock lock(mutex_);
    return active_.has_value()
        ? std::vector<VpnInstanceDescriptor>{*active_}
        : std::vector<VpnInstanceDescriptor>{};
}

std::optional<std::string> WindowsHysteria2Runtime::candidateId(
    const VpnInstanceHandle handle) const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return active_.has_value() && active_->handle == handle
            ? std::optional<std::string>{active_->candidateId}
            : std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<std::uint64_t> WindowsHysteria2Runtime::interfaceLuid(
    const VpnInstanceHandle handle) const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return active_.has_value() && active_->handle == handle
            ? std::optional<std::uint64_t>{active_->interfaceLuid}
            : std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

VpnAdapterHealth WindowsHysteria2Runtime::health(
    const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!active_.has_value() || active_->handle != handle) {
            return {.hardFailure = true};
        }
        if (configuration_.networkPolicy) return healthLocked();
        const auto process = processApi_->health(
            processToken_, active_->interfaceLuid);
        const bool guarded = leakGuard_->observe(
            active_->interfaceLuid, endpoint_);
        return {
            .engineHealthy = process.alive && guarded,
            .nativeAuthenticated = process.authenticated,
            // TUN octets: traffic figures, and the wire's
            // rxObserved == (rxBytes != 0) contract. Readiness rests on the
            // authenticated connection instead (receiveRequired).
            .rxObserved = process.rxBytes > 0U,
            .hardFailure = !process.alive || !guarded,
            .rxBytes = process.rxBytes,
            .txBytes = process.txBytes,
            .receiveRequired = false,
            .error = process.unexpectedExitCode ? VpnAdapterError::EngineExited : VpnAdapterError::None,
            .entryLiveness = process.authenticated ? EntryLiveness::Alive : EntryLiveness::Dead,
        };
    } catch (...) {
        return {.hardFailure = true};
    }
}

} // namespace devour::agent

#endif
