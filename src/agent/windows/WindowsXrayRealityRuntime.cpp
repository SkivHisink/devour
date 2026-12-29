#include "agent/windows/WindowsXrayRealityRuntime.h"

#ifdef _WIN32

#include "agent/RoutingRulesCodec.h"
#include "agent/XrayRealityClientConfig.h"
#include "agent/windows/WindowsInterfaceTable.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsUpdateLaunch.h"
#include "agent/windows/WindowsTrafficJournalObserver.h"
#include "agent/windows/WindowsUserspaceAdapterCleanup.h"
#include "agent/windows/WindowsUserspaceConfigPipeIo.h"
#include "agent/windows/WindowsUserspaceEngineExit.h"
#include "agent/windows/WindowsUserspaceLogLines.h"
#include "agent/windows/WindowsWintunCoexistence.h"
#include "agent/windows/WindowsWireGuardRoutingRules.h"

#include <openssl/evp.h>

#define NOMINMAX
#include <windows.h>
#include <sddl.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

// Mirrors the managed configuration/replace frame bound in Xray's confloader.
constexpr std::size_t MaximumXrayConfigurationBytes = MaximumRoutingRulesDocumentBytes;
constexpr std::string_view XrayReadySignal = "Xray 26.3.27 started";

// Keep startup diagnostics bounded and numeric: no profile, path or stderr
// leaves this boundary. Record native errors before cleanup can replace them.
void recordXrayStartFailure(const std::uint64_t stage,
    const DWORD nativeError = ERROR_SUCCESS, const std::uint64_t detail = 0U) noexcept
{
    diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::XrayReality) + 1U},
        {diagnostics::Field::Operation, 113U},
        {diagnostics::Field::ProbeStage, stage},
        {diagnostics::Field::SystemError, nativeError},
        {diagnostics::Field::Error, detail},
    });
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
    [[nodiscard]] HANDLE release() noexcept { return std::exchange(handle_, nullptr); }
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

struct AttributeList final {
    AttributeList() = default;
    AttributeList(const AttributeList&) = delete;
    AttributeList& operator=(const AttributeList&) = delete;
    ~AttributeList()
    {
        if (value != nullptr) {
            DeleteProcThreadAttributeList(value);
        }
    }
    std::vector<std::byte> storage;
    LPPROC_THREAD_ATTRIBUTE_LIST value{nullptr};
};

[[nodiscard]] bool initializeHandleList(
    AttributeList& attributes,
    const std::span<const HANDLE> inheritedHandles)
{
    SIZE_T bytes = 0U;
    InitializeProcThreadAttributeList(nullptr, 1U, 0U, &bytes);
    if (bytes == 0U) {
        recordXrayStartFailure(14U, GetLastError(), 1U);
        return false;
    }
    attributes.storage.resize(bytes);
    attributes.value = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(
        attributes.storage.data());
    if (!InitializeProcThreadAttributeList(
            attributes.value, 1U, 0U, &bytes)) {
        const auto error = GetLastError();
        attributes.value = nullptr;
        recordXrayStartFailure(14U, error, 2U);
        return false;
    }
    const bool updated = UpdateProcThreadAttribute(
               attributes.value, 0U,
               PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
               const_cast<HANDLE*>(inheritedHandles.data()),
                inheritedHandles.size_bytes(), nullptr, nullptr) != FALSE;
    if (!updated) recordXrayStartFailure(14U, GetLastError(), 3U);
    return updated;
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

[[nodiscard]] std::optional<std::pair<std::uint64_t, std::uint64_t>>
interfaceCounters(const std::uint64_t luidValue) noexcept
{
    MIB_IF_ROW2 row{};
    row.InterfaceLuid.Value = luidValue;
    if (GetIfEntry2(&row) != NO_ERROR) {
        return std::nullopt;
    }
    return std::pair<std::uint64_t, std::uint64_t>{
        row.InOctets, row.OutOctets};
}

[[nodiscard]] std::optional<std::string> utf8Alias(
    const wchar_t* value) noexcept
{
    if (value == nullptr || *value == L'\0') {
        return std::nullopt;
    }
    const int required = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, value, -1,
        nullptr, 0, nullptr, nullptr);
    if (required <= 1 || required > 513) {
        return std::nullopt;
    }
    std::string result(static_cast<std::size_t>(required), '\0');
    if (WideCharToMultiByte(
            CP_UTF8, WC_ERR_INVALID_CHARS, value, -1,
            result.data(), required, nullptr, nullptr) != required) {
        return std::nullopt;
    }
    result.resize(static_cast<std::size_t>(required - 1));
    if (std::ranges::any_of(result, [](const unsigned char byte) {
            return byte < 0x20U || byte == 0x7fU;
        })) {
        return std::nullopt;
    }
    return result;
}

[[nodiscard]] SOCKADDR_INET socketAddress(
    const WireGuardIpAddress& value) noexcept
{
    SOCKADDR_INET result{};
    if (value.family == WireGuardAddressFamily::Ipv4) {
        result.Ipv4.sin_family = AF_INET;
        std::memcpy(&result.Ipv4.sin_addr, value.bytes.data(), 4U);
    } else {
        result.Ipv6.sin6_family = AF_INET6;
        std::memcpy(&result.Ipv6.sin6_addr, value.bytes.data(), 16U);
    }
    return result;
}

[[nodiscard]] WireGuardIpAddress ipv4(
    const std::array<std::uint8_t, 4U> bytes) noexcept
{
    WireGuardIpAddress result;
    result.family = WireGuardAddressFamily::Ipv4;
    std::ranges::copy(bytes, result.bytes.begin());
    return result;
}

[[nodiscard]] WireGuardIpAddress ipv6(
    const std::array<std::uint8_t, 16U> bytes) noexcept
{
    WireGuardIpAddress result;
    result.family = WireGuardAddressFamily::Ipv6;
    result.bytes = bytes;
    return result;
}

[[nodiscard]] WireGuardConfiguration xrayNetworkConfiguration(
    const WireGuardEndpoint& endpoint, const std::uint16_t mtu,
    const WindowsUserspaceSlotIdentity& slot, const bool excludeLan)
{
    WireGuardConfiguration result;
    result.interfaceConfiguration.addresses = {
        slot.ipv4Address, slot.ipv6Address,
    };
    result.interfaceConfiguration.dnsServers = {
        ipv4({1U, 1U, 1U, 1U}),
        ipv6({0x26U, 0x06U, 0x47U, 0U, 0x47U, 0U, 0U, 0U,
              0U, 0U, 0U, 0U, 0U, 0U, 0x11U, 0x11U}),
    };
    result.interfaceConfiguration.mtu = mtu;
    result.peer.endpoint = endpoint;
    result.peer.allowedNetworks = {
        // Both halves outrank a physical default independently of its metric.
        // The endpoint still uses the separately acquired physical host lease.
        {.address = ipv4({0U, 0U, 0U, 0U}), .prefixLength = 1U},
        {.address = ipv4({128U, 0U, 0U, 0U}), .prefixLength = 1U},
        {.address = ipv6({}), .prefixLength = 1U},
        {.address = ipv6({0x80U}), .prefixLength = 1U},
    };
    if (excludeLan) {
        const auto routes = wireGuardLanAllowedNetworks();
        result.peer.allowedNetworks.assign(routes.begin(), routes.end());
    }
    return result;
}

} // namespace

bool detail::allowWindowsXrayManagedChildToFinish(void* const nativeJob) noexcept
{ return nativeJob && configureWindowsEngineJob(nativeJob, false); }

WindowsXrayFatalCategory classifyWindowsXrayFatalLogLine(const std::string_view line) noexcept
{
    using Category = WindowsXrayFatalCategory;
    if (line.size() > WindowsUserspaceLogLines::MaximumLineBytes ||
        !line.starts_with("Failed to start: ")) return Category::None;
    // Fixed prefixes and source labels from pinned main/run.go and proxy/tun.
    // Variable tail text is inspected transiently and is never logged.
    if (line.find("proxy/tun:") != std::string_view::npos) return Category::TunInitialization;
    if (line.find("failed to listen") != std::string_view::npos ||
        line.find("failed to bind") != std::string_view::npos) return Category::LocalListener;
    if (line.find("failed to load config files:") != std::string_view::npos) return Category::ConfigurationLoad;
    if (line.find("failed to create server") != std::string_view::npos) return Category::ServerCreation;
    return Category::Startup;
}

WindowsXrayConnectLogEntry classifyWindowsXrayConnectLogLine(const std::string_view line) noexcept
{
    using Entry = WindowsXrayConnectLogEntry;
    if (line.size() > WindowsUserspaceLogLines::MaximumLineBytes) return Entry::Other;
    if (const auto entry = classifyWindowsXrayEntryLogLine(line)) {
        switch (*entry) {
        case EntryLiveness::Alive: return Entry::EntryTransportAlive;
        case EntryLiveness::Dead: return Entry::EntryTransportDead;
        case EntryLiveness::Unknown: return Entry::EntryTransportUnknown;
        }
    }
    if (line.find("Failed to start:") != std::string_view::npos) return Entry::Fatal;
    if (line.find("timeout") != std::string_view::npos || line.find("deadline exceeded") != std::string_view::npos)
        return Entry::HandshakeTimeout;
    if (line.find("certificate") != std::string_view::npos || line.find("x509:") != std::string_view::npos)
        return Entry::Certificate;
    if (line.find("invalid user") != std::string_view::npos || line.find("authentication") != std::string_view::npos)
        return Entry::Authentication;
    if (line.find("refused") != std::string_view::npos) return Entry::Refused;
    if (line.find("unreachable") != std::string_view::npos) return Entry::NetworkUnreachable;
    if (line.find("REALITY") != std::string_view::npos || line.find("reality:") != std::string_view::npos)
        return Entry::RealityHandshake;
    if (line.find("accepted") != std::string_view::npos) return Entry::Accepted;
    if (line.find("dialing") != std::string_view::npos || line.find("opening connection") != std::string_view::npos)
        return Entry::Dial;
    if (line.find("started") != std::string_view::npos) return Entry::Started;
    if (line.find("EOF") != std::string_view::npos) return Entry::Eof;
    return Entry::Other;
}

std::optional<EntryLiveness> classifyWindowsXrayEntryLogLine(const std::string_view line) noexcept
{
    if (line == "DEVOUR_XRAY_ENTRY_TRANSPORT_ALIVE") return EntryLiveness::Alive;
    if (line == "DEVOUR_XRAY_ENTRY_TRANSPORT_DEAD") return EntryLiveness::Dead;
    if (line == "DEVOUR_XRAY_ENTRY_TRANSPORT_UNKNOWN") return EntryLiveness::Unknown;
    return std::nullopt;
}

void WindowsXrayEntryObservation::observe(const std::string_view line) noexcept
{
    if (const auto entry = classifyWindowsXrayEntryLogLine(line)) {
        if (*entry == EntryLiveness::Unknown && liveness_ == EntryLiveness::Dead) return;
        liveness_ = *entry;
        if (*entry == EntryLiveness::Alive) authenticated_ = true;
        if (*entry == EntryLiveness::Dead) authenticated_ = false;
    }
}

void WindowsXrayConnectLogRing::observe(const std::string_view line) noexcept
{
    const auto entry = classifyWindowsXrayConnectLogLine(line);
    if (entry == WindowsXrayConnectLogEntry::Other) return;
    entries_[next_] = entry;
    next_ = (next_ + 1U) % Capacity;
    size_ = (std::min)(size_ + 1U, Capacity);
}

std::vector<WindowsXrayConnectLogEntry> WindowsXrayConnectLogRing::snapshot() const
{
    std::vector<WindowsXrayConnectLogEntry> result;
    result.reserve(size_);
    const auto first = (next_ + Capacity - size_) % Capacity;
    for (std::size_t index = 0U; index < size_; ++index)
        result.push_back(entries_[(first + index) % Capacity]);
    return result;
}

VpnAdapterError windowsXrayProbeFailureCode(const std::uint8_t stage) noexcept
{
    using Stage = WindowsUserspaceProxyProbeStage;
    switch (static_cast<Stage>(stage)) {
    case Stage::Connect: case Stage::OpenRequest: return VpnAdapterError::XrayProbeConnectFailure;
    case Stage::Send: return VpnAdapterError::XrayProbeSendFailure;
    case Stage::Receive: return VpnAdapterError::XrayProbeReceiveFailure;
    case Stage::TlsOptions: return VpnAdapterError::XrayProbeTlsFailure;
    case Stage::Ownership: case Stage::ProxyPeer: case Stage::Credentials:
        return VpnAdapterError::XrayProbeProxyFailure;
    case Stage::Status: case Stage::ExitHeader: return VpnAdapterError::XrayProbeInvalidResponse;
    default: return VpnAdapterError::ConnectDeadlineExceeded;
    }
}

struct WindowsSystemXrayProcessApi::State {
    struct ProcessRecord {
        std::uint64_t token{0U};
        std::uint64_t interfaceLuid{0U};
        std::uint32_t processId{0U};
        std::array<std::uint8_t, 16U> adapterGuid{};
        const WindowsUserspaceSlotIdentity* slotIdentity{nullptr};
        bool exitReported{false};
        UniqueHandle process;
        WindowsTrafficJournalOwnedProcess journalProcess;
        UniqueHandle job;
        UniqueHandle logRead;
        UniqueHandle stopInput;
        UniqueHandle routingAck;
        std::shared_ptr<void> wintunPath;
        std::shared_ptr<void> wintunImage;
        std::uint64_t nextRoutingRequest{1U};
        std::optional<bool> liveApplicationPolicy;
        bool resumed{false};
        std::atomic<bool> ready{false};
        std::atomic<bool> fatalReported{false};
        WindowsXrayEntryObservation entry;
        std::mutex logMutex;
        WindowsXrayConnectLogRing connectLog;
        bool logAttached{false};
        std::jthread logReader;
        ~ProcessRecord() {
            // EOF requests native close. A resumed child owns its PnP work
            // even when this service is exiting; no kill-on-close remains.
            stopInput.reset();
            if (logReader.joinable()) {
                logReader.request_stop();
                static_cast<void>(CancelSynchronousIo(logReader.native_handle()));
                logReader.join();
            }
        }
    };

    static void readLogs(ProcessRecord* const record,
                         const std::stop_token token) noexcept
    {
        try {
            WindowsUserspaceLogLines lines;
            WindowsUserspaceLogBackoff backoff;
            std::array<char, 1024U> buffer{};
            while (!token.stop_requested()) {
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
                lines.feed(std::string_view(buffer.data(), read), [record](const std::string_view line) {
                    observeWindowsXrayTrafficJournalLine(record->processId, line);
                    {
                        std::scoped_lock lock(record->logMutex);
                        record->connectLog.observe(line);
                        record->entry.observe(line);
                    }
                    if (line.find(XrayReadySignal) != std::string_view::npos) record->ready.store(true);
                    const auto fatal = classifyWindowsXrayFatalLogLine(line);
                    if (fatal != WindowsXrayFatalCategory::None && !record->fatalReported.exchange(true)) {
                        diagnostics::record(diagnostics::Event::RuntimeFailure, {
                            {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::XrayReality) + 1U},
                            {diagnostics::Field::Operation, 110U},
                            {diagnostics::Field::Error, static_cast<std::uint64_t>(fatal)},
                        });
                    }
                });
            }
        } catch (...) {
            // A diagnostic allocation failure cannot terminate the agent.
        }
    }

    static void attachConnectDiagnostics(ProcessRecord& record) noexcept
    {
        try {
            std::scoped_lock lock(record.logMutex);
            if (record.logAttached) return;
            record.logAttached = true;
            const auto entries = record.connectLog.snapshot();
            for (std::size_t index = 0U; index < entries.size(); ++index) {
                diagnostics::record(diagnostics::Event::RuntimeFailure, {
                    {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::XrayReality) + 1U},
                    {diagnostics::Field::Operation, 121U},
                    {diagnostics::Field::Count, index},
                    {diagnostics::Field::Error, static_cast<std::uint64_t>(entries[index])},
                });
            }
        } catch (...) { }
    }

    static bool terminate(ProcessRecord& record) noexcept
    {
        record.journalProcess.bindInterface(0U);
        if (record.resumed) {
            // The private config pipe remains open after its exact frame.
            // Closing its sole parent write end requests managed shutdown.
            record.stopInput.reset();
            if (record.process.valid() &&
                WaitForSingleObject(record.process.get(), 0U) != WAIT_OBJECT_0) return false;
        } else if (record.process.valid()) {
            if (record.job.valid()) static_cast<void>(TerminateJobObject(record.job.get(), 1U));
            DWORD wait = WaitForSingleObject(record.process.get(), 0U);
            if (wait != WAIT_OBJECT_0 && processAlive(record.process.get())) {
                // This child has never entered Xray or native PnP.
                if (!TerminateProcess(record.process.get(), 1U)) return false;
                wait = WaitForSingleObject(record.process.get(), 5000U);
            }
            if (wait != WAIT_OBJECT_0 && processAlive(record.process.get())) return false;
        }
        // Retain the exact job/process ownership when termination could not be
        // positively proved. A later retry must not mistake closed handles for
        // an already stopped child while the endpoint lease is outstanding.
        record.journalProcess.reset();
        record.job.reset();
        record.process.reset();
        record.stopInput.reset();
        // Drain the final bounded output after the held child is dead. There
        // is no writer left: the parent duplicate was closed before this
        // reader started and the job permits only the one child.
        if (record.logReader.joinable()) {
            record.logReader.join();
        }
        attachConnectDiagnostics(record);
        record.logRead.reset();
        // Keep this exact slot's cleanup debt until its asynchronous PnP
        // removal is visible. A later stop/recover retries the same proof.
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

bool isValidWindowsXrayRealityRuntimeConfiguration(
    const WindowsXrayRealityRuntimeConfiguration& configuration) noexcept
{
    try {
        const auto& slot = windowsUserspaceSlotIdentity(
            ProtocolEngineKind::XrayReality, configuration.slot);
        const std::wstring expectedAlias(slot.tunName.begin(), slot.tunName.end());
        if ((!configuration.recoveryOnly && (configuration.executablePath.filename() != L"xray.exe" ||
            configuration.wintunPath.filename() != L"wintun.dll" ||
            configuration.executablePath.parent_path() !=
                configuration.wintunPath.parent_path())) ||
            configuration.interfaceAlias != expectedAlias ||
            configuration.startupTimeout < std::chrono::seconds(5) ||
            configuration.startupTimeout > std::chrono::seconds(60) ||
            (!configuration.recoveryOnly &&
                (!isCanonicalSha256(configuration.expectedSha256) ||
                 !isCanonicalSha256(configuration.expectedWintunSha256))) ||
            configuration.excludedAdapterGuids.empty() ||
            configuration.excludedAdapterGuids.size() >
                MaximumWireGuardTunnelLegs) {
            return false;
        }
        const auto ownGuid = windowsXrayRealityAdapterGuid(
            slot.tunName);
        if (!ownGuid.has_value() ||
            std::ranges::find(configuration.excludedAdapterGuids, *ownGuid) ==
                configuration.excludedAdapterGuids.end()) {
            return false;
        }
        for (std::size_t index = 0U;
             index < configuration.excludedAdapterGuids.size(); ++index) {
            if (std::find(
                    configuration.excludedAdapterGuids.begin() +
                        static_cast<std::ptrdiff_t>(index + 1U),
                    configuration.excludedAdapterGuids.end(),
                    configuration.excludedAdapterGuids[index]) !=
                configuration.excludedAdapterGuids.end()) {
                return false;
            }
        }
        if (configuration.recoveryOnly) {
            return configuration.executablePath.empty() && configuration.wintunPath.empty() &&
                configuration.expectedSha256.empty() && configuration.expectedWintunSha256.empty();
        }
        const auto executableHash = fileSha256(configuration.executablePath);
        const auto wintunHash = fileSha256(configuration.wintunPath);
        return executableHash.has_value() && wintunHash.has_value() &&
            sha256Equals(*executableHash, configuration.expectedSha256) &&
            sha256Equals(*wintunHash, configuration.expectedWintunSha256);
    } catch (...) {
        return false;
    }
}

std::optional<std::array<std::uint8_t, 16U>>
windowsXrayRealityAdapterGuid(const std::string_view interfaceName) noexcept
{
    if (interfaceName != "DevourXray" && interfaceName != "DevourXrayS1") {
        return std::nullopt;
    }
    EVP_MD_CTX* const rawContext = EVP_MD_CTX_new();
    if (rawContext == nullptr) {
        return std::nullopt;
    }
    const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(
        rawContext, &EVP_MD_CTX_free);
    std::array<std::uint8_t, 16U> digest{};
    unsigned int digestBytes = 0U;
    if (EVP_DigestInit_ex(context.get(), EVP_md5(), nullptr) != 1 ||
        EVP_DigestUpdate(context.get(), interfaceName.data(),
                         interfaceName.size()) != 1 ||
        EVP_DigestFinal_ex(context.get(), digest.data(), &digestBytes) != 1 ||
        digestBytes != digest.size()) {
        return std::nullopt;
    }
    return digest;
}

std::optional<WindowsXrayUnderlay> WindowsSystemXrayUnderlayApi::resolve(
    const WireGuardIpAddress& endpoint,
    const std::span<const std::array<std::uint8_t, 16U>> excludedAdapterGuids)
    noexcept
{
    try {
        if (!isValidWireGuardEndpointAddress(endpoint) ||
            excludedAdapterGuids.empty()) {
            return std::nullopt;
        }
        const SOCKADDR_INET destination = socketAddress(endpoint);
        MIB_IPFORWARD_ROW2 route{};
        SOCKADDR_INET source{};
        if (GetBestRoute2(nullptr, 0U, nullptr, &destination, 0U,
                          &route, &source) != NO_ERROR ||
            route.InterfaceLuid.Value == 0U || route.Loopback != FALSE) {
            return std::nullopt;
        }
        GUID routeGuid{};
        if (ConvertInterfaceLuidToGuid(
                &route.InterfaceLuid, &routeGuid) != NO_ERROR) {
            return std::nullopt;
        }
        std::array<std::uint8_t, 16U> rawGuid{};
        static_assert(sizeof(routeGuid) == rawGuid.size());
        std::memcpy(rawGuid.data(), &routeGuid, rawGuid.size());
        if (std::ranges::find(excludedAdapterGuids, rawGuid) !=
            excludedAdapterGuids.end()) {
            return std::nullopt;
        }
        MIB_IF_ROW2 interfaceRow{};
        interfaceRow.InterfaceLuid = route.InterfaceLuid;
        if (readWindowsInterfaceRow(&interfaceRow) != NO_ERROR ||
            !isWindowsRoutedUnderlayInterface(interfaceRow)) {
            return std::nullopt;
        }
        std::array<wchar_t, IF_MAX_STRING_SIZE + 1U> alias{};
        if (ConvertInterfaceLuidToAlias(
                &route.InterfaceLuid, alias.data(), alias.size()) != NO_ERROR) {
            return std::nullopt;
        }
        auto encodedAlias = utf8Alias(alias.data());
        if (!encodedAlias.has_value() ||
            *encodedAlias == "DevourXray" || *encodedAlias == "DevourXrayS1") {
            return std::nullopt;
        }
        NET_LUID roundTrip{};
        if (ConvertInterfaceAliasToLuid(alias.data(), &roundTrip) != NO_ERROR ||
            roundTrip.Value != route.InterfaceLuid.Value) {
            return std::nullopt;
        }
        return WindowsXrayUnderlay{
            .interfaceLuid = route.InterfaceLuid.Value,
            .interfaceAlias = std::move(*encodedAlias),
        };
    } catch (...) {
        return std::nullopt;
    }
}

WindowsSystemXrayProcessApi::WindowsSystemXrayProcessApi()
    : state_(std::make_unique<State>())
{
}

std::vector<WireGuardIpPrefix> WindowsSystemXrayUnderlayApi::lanPrefixes(const std::uint64_t luid,
    const std::span<const std::array<std::uint8_t, 16U>> excluded) noexcept
{
    auto observed = readWindowsDirectLanPolicy(luid, excluded, true);
    return observed ? std::move(observed->prefixes) : std::vector<WireGuardIpPrefix>{};
}

WindowsSystemXrayProcessApi::~WindowsSystemXrayProcessApi()
{
    static_cast<void>(stopAll());
}

void WindowsSystemXrayProcessApi::resetConnectCancellation() noexcept
{ state_->connectCancelled.store(false); }

void WindowsSystemXrayProcessApi::requestConnectCancellation() noexcept
{ state_->connectCancelled.store(true); }

VpnAdapterError WindowsSystemXrayProcessApi::preflightAdapterCreation() noexcept
{ return windowsWintunDriverCompatible() ? VpnAdapterError::None : VpnAdapterError::SharedDriverUpgradeRequired; }

VpnAdapterError WindowsSystemXrayProcessApi::lastStartError() const noexcept
{
    try { std::scoped_lock lock(state_->mutex); return state_->startError; }
    catch (...) { return VpnAdapterError::EngineStartFailure; }
}

void WindowsSystemXrayProcessApi::attachConnectDiagnostics() noexcept
{
    try { std::scoped_lock lock(state_->mutex);
        if (state_->active) State::attachConnectDiagnostics(*state_->active);
    } catch (...) { }
}

std::optional<WindowsXrayProcessStart> WindowsSystemXrayProcessApi::start(
    const WindowsXrayRealityRuntimeConfiguration& configuration,
    profile::SecretBytes jsonConfiguration)
{
    std::scoped_lock lock(state_->mutex);
    if (state_->retirementDebt) {
        state_->startError = VpnAdapterError::RetirementDebt;
        return std::nullopt;
    }
    state_->startError = VpnAdapterError::EngineStartFailure;
    if (state_->connectCancelled.load()) {
        recordXrayStartFailure(32U, ERROR_CANCELLED);
        return std::nullopt;
    }
    if (state_->active) {
        recordXrayStartFailure(1U, ERROR_BUSY);
        return std::nullopt;
    }
    if (configuration.recoveryOnly) {
        recordXrayStartFailure(2U, ERROR_INVALID_STATE);
        return std::nullopt;
    }
    if (!isValidWindowsXrayRealityRuntimeConfiguration(configuration)) {
        recordXrayStartFailure(3U, ERROR_INVALID_DATA);
        return std::nullopt;
    }
    if (jsonConfiguration.size() == 0U ||
        jsonConfiguration.size() > MaximumXrayConfigurationBytes) {
        recordXrayStartFailure(4U, ERROR_INVALID_DATA);
        return std::nullopt;
    }
    state_->lastExitCode.reset();
    // A prior child may have exited just before reconnect. Wait for the exact
    // GUID, rather than refusing the first transient alias observation.
    const auto& expectedSlot = windowsUserspaceSlotIdentity(
        ProtocolEngineKind::XrayReality, configuration.slot);
    if (!windowsNetworkAdapterCreationReady(expectedSlot, configuration.adapterReadyDeadline.value_or(
            std::chrono::steady_clock::now() + std::chrono::seconds(10)))) {
        recordXrayStartFailure(5U, GetLastError());
        return std::nullopt;
    }
    const bool slotReady = waitForWindowsUserspaceSlotRetirement(expectedSlot, std::chrono::milliseconds(0));
    if (!slotReady) {
        const bool cancelled = state_->connectCancelled.load();
        recordXrayStartFailure(cancelled ? 32U : 5U,
            cancelled ? ERROR_CANCELLED : ERROR_BUSY);
        return std::nullopt;
    }
    const auto deadline = std::chrono::steady_clock::now() +
        (std::min)(configuration.startupTimeout, std::chrono::milliseconds(8000));

    SECURITY_ATTRIBUTES inherited{
        .nLength = sizeof(SECURITY_ATTRIBUTES),
        .lpSecurityDescriptor = nullptr,
        .bInheritHandle = TRUE,
    };
    // The child still reads its inherited stdin handle. A private named pipe
    // gives only the agent's write end valid overlapped/cancellable semantics;
    // CreatePipe's synchronous write can block forever on a stalled reader.
    GUID pipeId{};
    std::array<wchar_t, 64U> pipeIdText{};
    const auto pipeCreated = CoCreateGuid(&pipeId);
    if (pipeCreated != S_OK) {
        recordXrayStartFailure(6U, ERROR_SUCCESS, static_cast<std::uint32_t>(pipeCreated));
        return std::nullopt;
    }
    if (StringFromGUID2(pipeId, pipeIdText.data(), static_cast<int>(pipeIdText.size())) <= 0) {
        recordXrayStartFailure(7U, ERROR_INVALID_DATA);
        return std::nullopt;
    }
    const std::wstring inputName =
        std::wstring(L"\\\\.\\pipe\\ProtectedPrefix\\Administrators\\DevourXrayInput.") + pipeIdText.data();
    PSECURITY_DESCRIPTOR pipeDescriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)", SDDL_REVISION_1, &pipeDescriptor, nullptr)) {
        recordXrayStartFailure(8U, GetLastError());
        return std::nullopt;
    }
    SECURITY_ATTRIBUTES privatePipe{sizeof(SECURITY_ATTRIBUTES), pipeDescriptor, FALSE};
    UniqueHandle inputWrite(CreateNamedPipeW(inputName.c_str(),
        PIPE_ACCESS_OUTBOUND | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1U, 64U * 1024U, 0U, 0U, &privatePipe));
    const auto pipeError = inputWrite.valid() ? ERROR_SUCCESS : GetLastError();
    LocalFree(pipeDescriptor);
    if (!inputWrite.valid()) {
        recordXrayStartFailure(9U, pipeError);
        return std::nullopt;
    }
    UniqueHandle inputRead(CreateFileW(inputName.c_str(), GENERIC_READ, 0U,
        &inherited, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | SECURITY_SQOS_PRESENT |
            SECURITY_IDENTIFICATION, nullptr));
    if (!inputRead.valid()) {
        recordXrayStartFailure(22U, GetLastError());
        return std::nullopt;
    }

    HANDLE rawLogRead = nullptr;
    HANDLE rawLogWrite = nullptr;
    if (!CreatePipe(&rawLogRead, &rawLogWrite, &inherited, 64U * 1024U)) {
        recordXrayStartFailure(10U, GetLastError());
        return std::nullopt;
    }
    UniqueHandle logRead(rawLogRead);
    UniqueHandle logWrite(rawLogWrite);
    if (!SetHandleInformation(logRead.get(), HANDLE_FLAG_INHERIT, 0U)) {
        recordXrayStartFailure(11U, GetLastError());
        return std::nullopt;
    }
    HANDLE rawRoutingAckRead = nullptr;
    HANDLE rawRoutingAckWrite = nullptr;
    if (!CreatePipe(&rawRoutingAckRead, &rawRoutingAckWrite, &inherited, 4096U)) {
        return std::nullopt;
    }
    UniqueHandle routingAckRead(rawRoutingAckRead);
    UniqueHandle routingAckWrite(rawRoutingAckWrite);
    if (!SetHandleInformation(routingAckRead.get(), HANDLE_FLAG_INHERIT, 0U)) return std::nullopt;

    UniqueHandle job(static_cast<HANDLE>(makeWindowsUserspaceSlotProcessJob(expectedSlot)));
    if (!job.valid()) {
        recordXrayStartFailure(12U, GetLastError());
        return std::nullopt;
    }
    if (!configureWindowsEngineJob(job.get())) {
        recordXrayStartFailure(13U, GetLastError());
        return std::nullopt;
    }
    const std::array inheritedHandles{inputRead.get(), logWrite.get(), routingAckWrite.get()};
    AttributeList attributes;
    if (!initializeHandleList(attributes, inheritedHandles)) {
        return std::nullopt;
    }

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = inputRead.get();
    startup.StartupInfo.hStdOutput = logWrite.get();
    startup.StartupInfo.hStdError = logWrite.get();
    startup.lpAttributeList = attributes.value;

    std::wstring commandLine = L"\"" + configuration.executablePath.native() +
        L"\" run -config=managed-stdin: -format=json -managed-stop-stdin -managed-routing-ack-handle=" +
        std::to_wstring(reinterpret_cast<std::uintptr_t>(routingAckWrite.get()));
    std::vector<wchar_t> mutableCommand(commandLine.begin(), commandLine.end());
    mutableCommand.push_back(L'\0');
    PROCESS_INFORMATION processInformation{};
    if (state_->connectCancelled.load() || std::chrono::steady_clock::now() >= deadline) {
        recordXrayStartFailure(state_->connectCancelled.load() ? 32U : 20U,
            state_->connectCancelled.load() ? ERROR_CANCELLED : WAIT_TIMEOUT);
        return std::nullopt;
    }
    state_->startError = preflightAdapterCreation();
    if (state_->startError != VpnAdapterError::None) {
        recordXrayStartFailure(33U, ERROR_REVISION_MISMATCH);
        return std::nullopt;
    }
    state_->startError = VpnAdapterError::EngineStartFailure;
    if (state_->connectCancelled.load() || std::chrono::steady_clock::now() >= deadline) {
        recordXrayStartFailure(state_->connectCancelled.load() ? 32U : 20U,
            state_->connectCancelled.load() ? ERROR_CANCELLED : WAIT_TIMEOUT);
        return std::nullopt;
    }
    const DWORD creationFlags = CREATE_NO_WINDOW | CREATE_SUSPENDED |
        CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
    const auto trustedPath = holdWindowsProtectedPath(configuration.executablePath, false);
    const auto image = trustedPath ? holdWindowsVerifiedImage(configuration.executablePath,
        configuration.expectedSha256) : nullptr;
    auto trustedWintun = holdWindowsProtectedPath(configuration.wintunPath, false);
    auto wintun = trustedWintun ? holdWindowsVerifiedImage(configuration.wintunPath,
        configuration.expectedWintunSha256) : nullptr;
    if (!image || !wintun) {
        recordXrayStartFailure(3U, ERROR_INVALID_DATA);
        return std::nullopt;
    }
    if (state_->connectCancelled.load() || std::chrono::steady_clock::now() >= deadline) {
        recordXrayStartFailure(state_->connectCancelled.load() ? 32U : 20U,
            state_->connectCancelled.load() ? ERROR_CANCELLED : WAIT_TIMEOUT);
        return std::nullopt;
    }
    auto record = std::make_unique<State::ProcessRecord>();
    const auto launchError = createRestrictedWindowsEngineProcess(WindowsEnginePrivileges::WintunDeviceInstallation,
        configuration.executablePath, mutableCommand.data(), creationFlags, &startup.StartupInfo, &processInformation);
    if (launchError != ERROR_SUCCESS) {
        recordXrayStartFailure(15U, launchError);
        return std::nullopt;
    }
    UniqueHandle process(processInformation.hProcess);
    UniqueHandle primaryThread(processInformation.hThread);
    // The Go engine resolves wintun.dll lazily after its primary thread starts.
    record->wintunPath = std::move(trustedWintun);
    record->wintunImage = std::move(wintun);
    record->adapterGuid = expectedSlot.adapterGuid;
    record->slotIdentity = &expectedSlot;
    record->processId = processInformation.dwProcessId;
    record->token = state_->nextToken++;
    if (record->token == 0U) {
        record->token = state_->nextToken++;
    }
    record->process = std::move(process);
    record->job = std::move(job);
    record->logRead = std::move(logRead);
    record->stopInput = std::move(inputWrite);
    record->routingAck = std::move(routingAckRead);
    const auto failedStart = [&]() -> std::optional<WindowsXrayProcessStart> {
        state_->lastExitCode = detail::unexpectedWindowsUserspaceEngineExit(
            record->process.get(), ProtocolEngineKind::XrayReality, record->exitReported, 1U);
        if (!State::terminate(*record)) state_->active = std::move(record);
        return std::nullopt;
    };
    if (!AssignProcessToJobObject(record->job.get(), record->process.get())) {
        recordXrayStartFailure(16U, GetLastError());
        return failedStart();
    }
    if (!detail::allowWindowsXrayManagedChildToFinish(record->job.get())) {
        recordXrayStartFailure(13U, GetLastError(), 1U);
        return failedStart();
    }
    record->journalProcess.attach(record->processId);
    if (ResumeThread(primaryThread.get()) == static_cast<DWORD>(-1)) {
        recordXrayStartFailure(17U, GetLastError());
        return failedStart();
    }
    record->resumed = true;
    primaryThread.reset();
    inputRead.reset();
    logWrite.reset();
    routingAckWrite.reset();
    record->logReader = std::jthread(
        [pointer = record.get()](const std::stop_token token) {
            State::readLogs(pointer, token);
        });

    std::uint64_t configurationStep = 1U;
    bool configured = detail::userspaceConfigPipeIo(record->stopInput.get(), {}, true,
        deadline, &state_->connectCancelled);
    if (configured) {
        configurationStep = 7U;
        const auto size = static_cast<std::uint32_t>(jsonConfiguration.size());
        const std::array<std::uint8_t, 4U> frame{{static_cast<std::uint8_t>(size),
            static_cast<std::uint8_t>(size >> 8U), static_cast<std::uint8_t>(size >> 16U),
            static_cast<std::uint8_t>(size >> 24U)}};
        configured = detail::userspaceConfigPipeIo(record->stopInput.get(), frame, false,
            deadline, &state_->connectCancelled);
    }
    if (configured) {
        configurationStep = 5U;
        configured = detail::userspaceConfigPipeIo(record->stopInput.get(), jsonConfiguration.bytes(), false,
            deadline, &state_->connectCancelled, MaximumXrayConfigurationBytes);
    }
    if (configured) {
        configurationStep = 6U;
        configured = detail::flushWindowsUserspaceConfigPipe(record->stopInput.get(), deadline,
            &state_->connectCancelled);
    }
    if (!configured) recordXrayStartFailure(18U, GetLastError(), configurationStep);
    if (!configured) {
        return failedStart();
    }

    std::uint64_t readinessStep = 1U;
    while (!state_->connectCancelled.load() && std::chrono::steady_clock::now() < deadline) {
        if (!processAlive(record->process.get())) {
            recordXrayStartFailure(19U);
            return failedStart();
        }
        const auto luid = interfaceLuid(configuration.interfaceAlias);
        const bool ready = [&] {
            readinessStep = 1U;
            if (!luid.has_value()) return false;
            readinessStep = 2U;
            if (!record->ready.load()) return false;
            readinessStep = 3U;
            if (!interfaceCounters(*luid).has_value()) return false;
            readinessStep = 4U;
            return windowsUserspaceAdapterLiveReady(expectedSlot, *luid);
        }();
        if (ready) {
            NET_LUID nativeLuid{};
            nativeLuid.Value = *luid;
            GUID nativeGuid{};
            const auto& slot = windowsUserspaceSlotIdentity(
                ProtocolEngineKind::XrayReality, configuration.slot);
            const auto converted = ConvertInterfaceLuidToGuid(&nativeLuid, &nativeGuid);
            if (converted != NO_ERROR ||
                std::memcmp(&nativeGuid, slot.adapterGuid.data(), sizeof(nativeGuid)) != 0) {
                recordXrayStartFailure(23U, converted != NO_ERROR ? converted : ERROR_INVALID_DATA);
                return failedStart();
            }
            auto witness = makeWindowsUserspaceProcessWitness(
                record->process.get(), record->job.get(), record->token);
            if (!witness || !witness->aliveInOwnedJob()) {
                recordXrayStartFailure(21U);
                return failedStart();
            }
            record->interfaceLuid = *luid;
            record->journalProcess.bindInterface(*luid);
            const WindowsXrayProcessStart result{
                .token = record->token,
                .interfaceLuid = *luid,
                .witness = std::move(witness),
            };
            state_->active = std::move(record);
            return result;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    recordXrayStartFailure(state_->connectCancelled.load() ? 32U : 20U,
        state_->connectCancelled.load() ? ERROR_CANCELLED : WAIT_TIMEOUT, readinessStep);
    return failedStart();
}

bool WindowsSystemXrayProcessApi::stop(const std::uint64_t token) noexcept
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

bool WindowsSystemXrayProcessApi::stopAll() noexcept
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

bool WindowsSystemXrayProcessApi::stopAndCleanup(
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

bool WindowsSystemXrayProcessApi::waitForStopCleanup(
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

bool WindowsSystemXrayProcessApi::stopCleanupPending() const noexcept
{
    try { std::scoped_lock lock(state_->mutex); return state_->retiring; }
    catch (...) { return false; }
}

VpnAdapterError WindowsSystemXrayProcessApi::stopCleanupError() const noexcept
{
    try { std::scoped_lock lock(state_->mutex); return state_->retirementDebt
        ? VpnAdapterError::RetirementDebt : VpnAdapterError::CleanupFailure; }
    catch (...) { return VpnAdapterError::CleanupFailure; }
}

std::optional<std::uint32_t> WindowsSystemXrayProcessApi::lastUnexpectedExitCode() const noexcept
{
    try { std::scoped_lock lock(state_->mutex); return state_->lastExitCode; }
    catch (...) { return std::nullopt; }
}

namespace {

constexpr std::string_view ManagedApplicationPolicyProbe =
    "{\"rules\":false,\"devourApplicationPolicy\":\"probe\",\"revision\":0}";
constexpr std::size_t LegacyManagedRoutingPayloadBytes = 1024U * 1024U - 12U;

WindowsXrayRoutingUpdate sendManagedRoutingFrame(const HANDLE input, const HANDLE acknowledgement,
    const std::uint64_t sequence, const std::span<const std::uint8_t> json,
    const std::uint8_t acceptedReply) noexcept
{
    using Result = WindowsXrayRoutingUpdate;
    constexpr std::size_t HeaderSize = 12U;
    try {
        if (sequence == 0U || json.empty() || json.size() > MaximumXrayConfigurationBytes - HeaderSize)
            return Result::Rejected;
        std::vector<std::uint8_t> frame(HeaderSize);
        for (std::size_t byte = 0U; byte < 4U; ++byte)
            frame[byte] = static_cast<std::uint8_t>(json.size() >> (byte * 8U));
        for (std::size_t byte = 0U; byte < 8U; ++byte)
            frame[4U + byte] = static_cast<std::uint8_t>(sequence >> (byte * 8U));
        frame.insert(frame.end(), json.begin(), json.end());
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        if (!detail::userspaceConfigPipeIo(input, frame, false, deadline,
                nullptr, MaximumXrayConfigurationBytes)) return Result::Uncertain;
        std::array<std::uint8_t, 9U> response{};
        while (std::chrono::steady_clock::now() < deadline) {
            DWORD available = 0U;
            if (!PeekNamedPipe(acknowledgement, nullptr, 0U, nullptr, &available, nullptr)) break;
            if (available < response.size()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
                continue;
            }
            DWORD read = 0U;
            if (!ReadFile(acknowledgement, response.data(), static_cast<DWORD>(response.size()),
                    &read, nullptr) || read != response.size()) break;
            if (std::ranges::equal(std::span(response).first<8>(), std::span(frame).subspan(4U, 8U))) {
                if (response[8] == 0U) return Result::Rejected;
                if (response[8] == acceptedReply) return Result::Applied;
                break;
            }
        }
        return Result::Uncertain;
    } catch (...) { return Result::Uncertain; }
}

} // namespace

WindowsXrayRoutingUpdate WindowsSystemXrayProcessApi::replaceRoutingRules(const std::uint64_t token,
    const std::span<const std::uint8_t> json) noexcept
{
    using Result = WindowsXrayRoutingUpdate;
    try {
        std::scoped_lock lock(state_->mutex);
        auto* const child = state_->active.get();
        if (!child || state_->retiring || child->token != token || !child->ready.load() ||
            !processAlive(child->process.get())) return Result::Rejected;
        if (json.size() > LegacyManagedRoutingPayloadBytes && !child->liveApplicationPolicy) {
            const auto response = sendManagedRoutingFrame(child->stopInput.get(), child->routingAck.get(),
                child->nextRoutingRequest++, {reinterpret_cast<const std::uint8_t*>(ManagedApplicationPolicyProbe.data()),
                    ManagedApplicationPolicyProbe.size()}, 2U);
            if (response != Result::Uncertain) child->liveApplicationPolicy = response == Result::Applied;
        }
        // The historical child treats an oversized header as end of control,
        // then shuts itself down. Refuse before writing that header.
        if (json.size() > LegacyManagedRoutingPayloadBytes && child->liveApplicationPolicy != true)
            return Result::Rejected;
        return sendManagedRoutingFrame(child->stopInput.get(), child->routingAck.get(),
            child->nextRoutingRequest++, json, 1U);
    } catch (...) { return Result::Uncertain; }
}

WindowsXrayRoutingUpdate WindowsSystemXrayProcessApi::applicationPolicyControl(const std::uint64_t token,
    const WindowsXrayApplicationPolicyOperation operation, const std::uint64_t revision,
    const std::span<const std::uint8_t> routing) noexcept
{
    using Operation = WindowsXrayApplicationPolicyOperation;
    using Result = WindowsXrayRoutingUpdate;
    try {
        std::scoped_lock lock(state_->mutex);
        auto* const child = state_->active.get();
        if (!child || state_->retiring || child->token != token || !child->ready.load() ||
            !processAlive(child->process.get())) return Result::Rejected;
        if (operation == Operation::Probe && child->liveApplicationPolicy)
            return *child->liveApplicationPolicy ? Result::Applied : Result::Rejected;
        if (operation != Operation::Probe && child->liveApplicationPolicy != true) return Result::Rejected;
        std::string_view command;
        switch (operation) {
        case Operation::Probe: command = "probe"; break;
        case Operation::Prepare: command = "prepare"; break;
        case Operation::Publish: command = "publish"; break;
        case Operation::Hold: command = "hold"; break;
        case Operation::Rollback: command = "rollback"; break;
        }
        // A legacy RouterConfig decoder must reject this frame before build.
        std::string frame = "{\"rules\":false,\"devourApplicationPolicy\":\"";
        frame.append(command).append("\",\"revision\":").append(std::to_string(revision));
        if (operation == Operation::Prepare) {
            frame.append(",\"routing\":").append(reinterpret_cast<const char*>(routing.data()), routing.size());
        }
        frame.push_back('}');
        const auto response = sendManagedRoutingFrame(child->stopInput.get(), child->routingAck.get(),
            child->nextRoutingRequest++, {reinterpret_cast<const std::uint8_t*>(frame.data()), frame.size()}, 2U);
        if (operation == Operation::Probe && response != Result::Uncertain)
            child->liveApplicationPolicy = response == Result::Applied;
        return response;
    } catch (...) { return Result::Uncertain; }
}

WindowsXrayProcessHealth WindowsSystemXrayProcessApi::health(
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
                state_->active->process.get(), ProtocolEngineKind::XrayReality,
                state_->active->exitReported, 2U);
            return {.unexpectedExitCode = state_->lastExitCode};
        }
        const auto counters = interfaceCounters(interfaceLuidValue);
        std::scoped_lock logLock(state_->active->logMutex);
        return {
            .alive = true,
            .ready = state_->active->ready.load(),
            .rxBytes = counters ? counters->first : 0U,
            .txBytes = counters ? counters->second : 0U,
            .entryLiveness = state_->active->entry.liveness(),
            .nativeEntryAuthenticated = state_->active->entry.authenticated(),
        };
    } catch (...) {
        return {};
    }
}

WindowsXrayRealityRuntime::WindowsXrayRealityRuntime(
    WindowsXrayRealityRuntimeConfiguration configuration,
    std::shared_ptr<IWindowsWireGuardLeakGuard> leakGuard,
    std::shared_ptr<IWindowsWireGuardNetworkPolicy> networkPolicy,
    std::shared_ptr<IWindowsWireGuardEndpointResolver> endpointResolver,
    std::shared_ptr<IWindowsXrayUnderlayApi> underlayApi,
    std::shared_ptr<IWindowsXrayProcessApi> processApi,
    std::shared_ptr<IWindowsUserspaceReserveProbe> reserveProbe,
    std::shared_ptr<IWindowsXrayEndpointPermit> endpointPermit)
    : configuration_(std::move(configuration)),
      leakGuard_(std::move(leakGuard)),
      networkPolicy_(std::move(networkPolicy)),
      endpointResolver_(std::move(endpointResolver)),
      underlayApi_(underlayApi ? std::move(underlayApi)
          : std::make_shared<WindowsSystemXrayUnderlayApi>()),
      processApi_(processApi ? std::move(processApi)
          : std::make_shared<WindowsSystemXrayProcessApi>()),
      reserveProbe_(std::move(reserveProbe)),
      endpointPermit_(endpointPermit ? std::move(endpointPermit)
          : std::make_shared<WindowsXrayEndpointPermit>())
{
    if (!isValidWindowsXrayRealityRuntimeConfiguration(configuration_) ||
        !leakGuard_ || !networkPolicy_ || !endpointResolver_ ||
        !underlayApi_ || !processApi_ || !endpointPermit_ || !networkPolicy_->journalHealthy()) {
        throw std::invalid_argument("invalid Windows Xray/Reality runtime");
    }
}

WindowsXrayRealityRuntime::~WindowsXrayRealityRuntime()
{
    retirementWorker_.request_stop();
    if (retirementWorker_.joinable()) retirementWorker_.join();
    std::scoped_lock lock(mutex_);
    static_cast<void>(stopLocked());
}

const WindowsUserspaceSlotIdentity& WindowsXrayRealityRuntime::slotIdentity() const noexcept
{
    // The constructor validates this closed enum pair.
    return windowsUserspaceSlotIdentity(ProtocolEngineKind::XrayReality, configuration_.slot);
}

bool WindowsXrayRealityRuntime::sharesProtectionWith(
    const WindowsXrayRealityRuntime& other) const noexcept
{
    return networkPolicy_ == other.networkPolicy_ && leakGuard_ == other.leakGuard_ &&
        configuration_.splitTunnel == other.configuration_.splitTunnel &&
        configuration_.excludedAdapterGuids == other.configuration_.excludedAdapterGuids &&
        processApi_ != other.processApi_ &&
        (reserveProbe_ != other.reserveProbe_ ||
         (configuration_.recoveryOnly && other.configuration_.recoveryOnly &&
          !reserveProbe_ && !other.reserveProbe_));
}

std::size_t WindowsXrayRealityRuntime::capacity() const noexcept
{
    return configuration_.recoveryOnly ? 0U : 1U;
}

bool WindowsXrayRealityRuntime::supportsStandby() const noexcept
{
    return !configuration_.recoveryOnly && reserveProbe_ != nullptr;
}

bool WindowsXrayRealityRuntime::cleanupDebt() const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto pending = networkPolicy_->pendingInterfaceLuids();
        return active_.has_value() || processToken_ != 0U || endpointLeaseHeld_ || endpointPermitHeld_ || payloadLegHeld_ ||
            retirementPending_ || retirementDebt_ || processApi_->stopCleanupPending() ||
            !networkPolicy_->journalHealthy() ||
            std::ranges::find(pending, slotIdentity().endpointLeaseKey) != pending.end() ||
            !networkPolicy_->userspaceEndpointLeaseInterfaceLuids(slotIdentity().endpointLeaseKey).empty();
    } catch (...) { return true; }
}

VpnInstanceResult WindowsXrayRealityRuntime::start(
    const std::string_view candidateIdValue, XrayRealityConfiguration configuration)
{
    return startInternal(candidateIdValue, std::move(configuration), false);
}

VpnInstanceResult WindowsXrayRealityRuntime::startStandby(
    const std::string_view candidateIdValue, XrayRealityConfiguration configuration)
{
    if (!supportsStandby()) return {.error = VpnAdapterError::BackendUnavailable};
    return startInternal(candidateIdValue, std::move(configuration), true);
}

VpnInstanceResult WindowsXrayRealityRuntime::startWireGuard(
    const std::string_view candidateIdValue, WireGuardConfiguration configuration)
{
    return startInternal(candidateIdValue, std::move(configuration), false);
}

VpnInstanceResult WindowsXrayRealityRuntime::startWireGuardStandby(
    const std::string_view candidateIdValue, WireGuardConfiguration configuration)
{
    if (!supportsStandby()) return {.error = VpnAdapterError::BackendUnavailable};
    return startInternal(candidateIdValue, std::move(configuration), true);
}

VpnInstanceResult WindowsXrayRealityRuntime::startHysteria2(const std::string_view candidateId,
    Hysteria2Configuration configuration, const bool standby)
{
    return startInternal(candidateId, std::move(configuration), standby);
}

VpnInstanceResult WindowsXrayRealityRuntime::startAmneziaWireGuard(const std::string_view candidateId,
    AmneziaWireGuardConfiguration configuration, const bool standby)
{
    return startInternal(candidateId, std::move(configuration), standby);
}

std::optional<WireGuardIpAddress> WindowsXrayRealityRuntime::endpointAddress() const
{
    std::scoped_lock lock(mutex_);
    return networkConfiguration_ ? std::optional{networkConfiguration_->peer.endpoint.address} : std::nullopt;
}

bool WindowsXrayRealityRuntime::setUdpCaptureDirectModeLocked(const SplitTunnelMode mode)
{
    return endpointPermit_->armUdp(configuration_.executablePath, configuration_.expectedSha256,
        networkConfiguration_->peer.endpoint, underlayLuid_, mode) && endpointPermit_->observe();
}

bool WindowsXrayRealityRuntime::updateDirectPermitLocked(const SplitTunnelMode mode) noexcept
{
    if (!endpointPermitHeld_ && mode == SplitTunnelMode::Off) return true;
    endpointPermitHeld_ = true;
    if (udpCaptureEntry_) return setUdpCaptureDirectModeLocked(mode);
    return endpointPermit_->arm(configuration_.executablePath, configuration_.expectedSha256,
        networkConfiguration_->peer.endpoint, underlayLuid_, mode) && endpointPermit_->observe();
}

std::vector<std::string> WindowsXrayRealityRuntime::lanRoutingPrefixesLocked() const
{
    std::vector<std::string> result;
    if (!allowLan_) return result;
    for (const auto& prefix : underlayApi_->lanPrefixes(underlayLuid_, configuration_.excludedAdapterGuids)) {
        const auto address = socketAddress(prefix.address);
        std::array<char, INET6_ADDRSTRLEN> text{};
        const bool v4 = prefix.address.family == WireGuardAddressFamily::Ipv4;
        const void* const bytes = v4 ? static_cast<const void*>(&address.Ipv4.sin_addr)
                                     : static_cast<const void*>(&address.Ipv6.sin6_addr);
        if (InetNtopA(v4 ? AF_INET : AF_INET6, bytes, text.data(), text.size()))
            result.push_back(std::string(text.data()) + "/" + std::to_string(prefix.prefixLength));
    }
    return result;
}

std::optional<WindowsXrayRealityRuntime::LanRoutingProjection>
WindowsXrayRealityRuntime::projectLanRoutingLocked(const SplitTunnelPolicy& policy) const
{
    LanRoutingProjection result;
    if (!policy.routingRulesEnabled) return result;
    result.applicationBypass = policy.applicationsMode != SplitTunnelMode::Off;

    // The physical routing table can bypass the dispatcher for on-link
    // destinations. Project explicit selected IP coverage on that plane too.
    const auto onLink = underlayApi_->lanPrefixes(underlayLuid_, configuration_.excludedAdapterGuids);
    std::vector<WireGuardIpPrefix> local{
        {ipv4({10U, 0U, 0U, 0U}), 8U}, {ipv4({172U, 16U, 0U, 0U}), 12U},
        {ipv4({192U, 168U, 0U, 0U}), 16U}, {ipv4({169U, 254U, 0U, 0U}), 16U},
        {ipv4({224U, 0U, 0U, 0U}), 4U}, {ipv4({255U, 255U, 255U, 255U}), 32U},
        {ipv6({0xfcU}), 7U}, {ipv6({0xfeU, 0x80U}), 10U}, {ipv6({0xffU}), 8U},
    };
    local.insert(local.end(), onLink.begin(), onLink.end());
    const bool transportSelectors = std::ranges::any_of(policy.routingRules, [](const auto& rule) {
        return !rule.ips.empty() && rule.network != RoutingRuleNetwork::Any;
    });
    const auto& endpoint = networkConfiguration_->peer.endpoint.address;
    const auto addRoute = [&](const WireGuardIpPrefix& route) {
        if (std::ranges::find(result.routes, route) == result.routes.end()) result.routes.push_back(route);
    };
    for (const auto action : {RoutingRuleAction::Block, RoutingRuleAction::Proxy}) {
        if (std::ranges::none_of(policy.routingRules, [action](const auto& rule) {
                return rule.action == action && !rule.ips.empty();
            })) continue;
        // Only the selected action appears in the Block projection. Using
        // a synthetic marker keeps the existing ordered, disjoint compiler
        // independent of platform-specific defaults or IPv6 direct limits.
        const auto projectPrefix = [&](const WireGuardIpPrefix& selected, const RoutingRuleNetwork network) {
            for (const auto& prefix : local) {
                const auto& narrow = prefix.prefixLength >= selected.prefixLength ? prefix : selected;
                const auto& wide = prefix.prefixLength >= selected.prefixLength ? selected : prefix;
                if (!windowsWireGuardRoutingPrefixContains(wide, narrow.address)) continue;
                // Refuse rules that would deny this child's transport.
                if (windowsWireGuardRoutingPrefixContains(narrow, endpoint)) return false;
                const WindowsRoutingRuleBlock physicalEscape{narrow, network};
                if (std::ranges::find(result.blocks, physicalEscape) == result.blocks.end())
                    result.blocks.push_back(physicalEscape);
                // In combined mode even blocked destinations need to reach
                // the router, where an app bypass can precede the Block.
                if (action == RoutingRuleAction::Block && !result.applicationBypass) continue;
                if (std::ranges::find(onLink, narrow) == onLink.end()) {
                    addRoute(narrow);
                } else {
                    // Two subnets strictly outrank the physical on-link
                    // route without relying on the user's adapter metric.
                    auto half = narrow;
                    ++half.prefixLength;
                    addRoute(half);
                    const auto bit = narrow.prefixLength;
                    half.address.bytes[bit / 8U] |= static_cast<std::uint8_t>(0x80U >> (bit % 8U));
                    addRoute(half);
                }
            }
            return true;
        };
        for (const auto network : {RoutingRuleNetwork::Any, RoutingRuleNetwork::Tcp, RoutingRuleNetwork::Udp}) {
            if (transportSelectors == (network == RoutingRuleNetwork::Any)) continue;
            SplitTunnelPolicy orderedIps{.routingRulesEnabled = true};
            for (const auto& rule : policy.routingRules) {
                if (rule.ips.empty() || (rule.network != RoutingRuleNetwork::Any && rule.network != network)) continue;
                orderedIps.routingRules.push_back({
                    .action = rule.action == action ? RoutingRuleAction::Block : RoutingRuleAction::Proxy,
                    .ips = rule.ips,
                });
            }
            if (orderedIps.routingRules.empty()) continue;
            const auto compiled = WindowsWireGuardRoutingRules::compile(orderedIps,
                configuration_.executablePath.parent_path(), true);
            if (!compiled) return std::nullopt;
            for (const auto& rule : compiled->blocked()) {
                if (!projectPrefix(rule.prefix, network)) return std::nullopt;
            }
        }
    }
    return result;
}

SplitTunnelPolicy WindowsXrayRealityRuntime::appliedRoutingRules() const
{
    std::scoped_lock lock(mutex_);
    return appliedRoutingPolicy_;
}

bool WindowsXrayRealityRuntime::liveApplicationPolicyAvailable() noexcept
{
    using Operation = WindowsXrayApplicationPolicyOperation;
    try {
        std::scoped_lock lock(mutex_);
        return active_ && (role_ == Role::Active || role_ == Role::Standby) &&
            processWitness_ && processWitness_->aliveInOwnedJob() &&
            !routingStateUncertain_ && !pendingApplicationPolicy_ &&
            appliedRoutingPolicy_.applicationsMode != SplitTunnelMode::Off &&
            processApi_->applicationPolicyControl(processToken_, Operation::Probe, 0U) ==
                WindowsXrayRoutingUpdate::Applied;
    } catch (...) { return false; }
}

WindowsXrayRoutingUpdate WindowsXrayRealityRuntime::prepareApplicationPolicy(
    const SplitTunnelPolicy& policy) noexcept
{
    using Operation = WindowsXrayApplicationPolicyOperation;
    using Update = WindowsXrayRoutingUpdate;
    try {
        std::scoped_lock lock(mutex_);
        if (!active_ || !processWitness_ || !processWitness_->aliveInOwnedJob() ||
            routingStateUncertain_ || pendingApplicationPolicy_ ||
            (role_ != Role::Active && role_ != Role::Standby)) return Update::Rejected;
        auto unchanged = policy;
        unchanged.executables = appliedRoutingPolicy_.executables;
        if (unchanged != appliedRoutingPolicy_ || policy.applicationsMode == SplitTunnelMode::Off ||
            applicationPolicyRevision_ == UINT64_MAX) return Update::Rejected;
        const auto snapshot = configuration_.routingSnapshotPath.generic_u8string();
        const auto localPrefixes = lanRoutingPrefixesLocked();
        auto json = renderWindowsManagedXrayRoutingJson(policy,
            std::string_view(reinterpret_cast<const char*>(snapshot.data()), snapshot.size()),
            {.allowed = allowLan_, .onLink = localPrefixes});
        pendingApplicationPolicy_.emplace(PendingApplicationPolicy{++applicationPolicyRevision_, policy,
            std::move(json)});
        const auto result = processApi_->applicationPolicyControl(processToken_, Operation::Prepare,
            pendingApplicationPolicy_->revision, pendingApplicationPolicy_->json);
        if (result == Update::Rejected) pendingApplicationPolicy_.reset();
        return result;
    } catch (...) { return pendingApplicationPolicy_ ? Update::Uncertain : Update::Rejected; }
}

bool WindowsXrayRealityRuntime::publishApplicationPolicy() noexcept
{
    using Operation = WindowsXrayApplicationPolicyOperation;
    std::scoped_lock lock(mutex_);
    return pendingApplicationPolicy_ &&
        processApi_->applicationPolicyControl(processToken_, Operation::Publish,
            pendingApplicationPolicy_->revision) == WindowsXrayRoutingUpdate::Applied;
}

bool WindowsXrayRealityRuntime::holdApplicationPolicy() noexcept
{
    using Operation = WindowsXrayApplicationPolicyOperation;
    std::scoped_lock lock(mutex_);
    if (!pendingApplicationPolicy_) return true;
    if (processApi_->applicationPolicyControl(processToken_, Operation::Hold,
            pendingApplicationPolicy_->revision) == WindowsXrayRoutingUpdate::Applied) return true;
    routingStateUncertain_ = true;
    (void)updateDirectPermitLocked(SplitTunnelMode::Off);
    return false;
}

bool WindowsXrayRealityRuntime::rollbackApplicationPolicy() noexcept
{
    using Operation = WindowsXrayApplicationPolicyOperation;
    std::scoped_lock lock(mutex_);
    if (!pendingApplicationPolicy_) return true;
    if (processApi_->applicationPolicyControl(processToken_, Operation::Rollback,
            pendingApplicationPolicy_->revision) == WindowsXrayRoutingUpdate::Applied) {
        pendingApplicationPolicy_.reset();
        return !routingStateUncertain_;
    }
    routingStateUncertain_ = true;
    (void)updateDirectPermitLocked(SplitTunnelMode::Off);
    return false;
}

void WindowsXrayRealityRuntime::acceptApplicationPolicy() noexcept
{
    std::scoped_lock lock(mutex_);
    if (!pendingApplicationPolicy_) return;
    appliedRoutingPolicy_ = std::move(pendingApplicationPolicy_->policy);
    appliedRoutingJson_ = std::move(pendingApplicationPolicy_->json);
    pendingApplicationPolicy_.reset();
}

VpnAdapterResult WindowsXrayRealityRuntime::applyRoutingRules(const SplitTunnelPolicy& policy) noexcept
{
    using Update = WindowsXrayRoutingUpdate;
    try {
        std::scoped_lock lock(mutex_);
        if (!active_ || (role_ != Role::Active && role_ != Role::Standby) ||
            !processWitness_ || !processWitness_->aliveInOwnedJob() || appliedRoutingJson_.empty() ||
            pendingApplicationPolicy_) {
            return {.error = VpnAdapterError::ObservationFailure};
        }
        auto selected = policy;
        if (selected.routingRulesEnabled && selected.applicationsMode != SplitTunnelMode::Off &&
            processApi_->applicationPolicyControl(processToken_, WindowsXrayApplicationPolicyOperation::Probe, 0U) !=
                Update::Applied) return {.error = VpnAdapterError::ObservationFailure};
        const auto localPrefixes = lanRoutingPrefixesLocked();
        const auto snapshot = configuration_.routingSnapshotPath.generic_u8string();
        auto next = renderWindowsManagedXrayRoutingJson(selected,
            std::string_view(reinterpret_cast<const char*>(snapshot.data()), snapshot.size()),
            {.allowed = allowLan_, .onLink = localPrefixes});
        auto nextLan = projectLanRoutingLocked(selected);
        if (!nextLan) return {.error = VpnAdapterError::ConfigurationFailure};
        const auto mode = selected.routingRulesEnabled ? SplitTunnelMode::Exclude : selected.applicationsMode;
        const bool changePermit = (role_ == Role::Active || !udpCaptureEntry_) &&
            (mode != activeDirectMode_ || routingStateUncertain_);
        const bool changeLanBlocks = role_ == Role::Active &&
            (nextLan->blocks != appliedLanRouting_.blocks ||
                nextLan->applicationBypass != appliedLanRouting_.applicationBypass || routingStateUncertain_);
        const bool changeLanRoutes = role_ == Role::Active &&
            (nextLan->routes != appliedLanRouting_.routes || routingStateUncertain_);
        const auto failed = [&](const bool restored, const VpnAdapterError error) {
            if (restored && !routingStateUncertain_) return VpnAdapterResult{.error = error};
            // Keep this slot out of promotion until the agent can observe a
            // full ruleset again. A stale engine must not gain a direct escape.
            routingStateUncertain_ = true;
            (void)updateDirectPermitLocked(SplitTunnelMode::Off);
            return VpnAdapterResult{.error = VpnAdapterError::CleanupFailure};
        };
        // When broadening the engine-scoped permit, establish and observe it
        // first. The old router cannot use the new freedom until acknowledged.
        if (changePermit && mode != SplitTunnelMode::Off && !updateDirectPermitLocked(mode)) {
            return failed(updateDirectPermitLocked(activeDirectMode_), VpnAdapterError::NetworkGuardFailure);
        }
        const auto updated = processApi_->replaceRoutingRules(processToken_, next);
        if (updated != Update::Applied) {
            const bool restoredRouter = updated == Update::Rejected ||
                processApi_->replaceRoutingRules(processToken_, appliedRoutingJson_) == Update::Applied;
            const bool restoredPermit = !changePermit || updateDirectPermitLocked(activeDirectMode_);
            return failed(restoredRouter && restoredPermit, VpnAdapterError::ConfigurationFailure);
        }
        // On disable the new router stops assigning direct before we remove
        // that permit, preserving the entry's lease and existing proxy flows.
        const auto capture = changeLanRoutes
            ? networkPolicy_->updateUserspaceCaptureRoutes(active_->interfaceLuid, nextLan->routes)
            : VpnAdapterResult{};
        if (!capture.succeeded() ||
            (changeLanBlocks && !endpointPermit_->setLanRoutingBlocks(
                underlayLuid_, nextLan->blocks, nextLan->applicationBypass)) ||
            (changePermit && mode == SplitTunnelMode::Off && !updateDirectPermitLocked(mode))) {
            const bool restoredPermit = !changePermit || updateDirectPermitLocked(activeDirectMode_);
            const bool restoredLan = !changeLanBlocks ||
                endpointPermit_->setLanRoutingBlocks(
                    underlayLuid_, appliedLanRouting_.blocks, appliedLanRouting_.applicationBypass);
            const bool restoredRoutes = capture.error != VpnAdapterError::CleanupFailure &&
                (!changeLanRoutes || !capture.succeeded() ||
                    networkPolicy_->updateUserspaceCaptureRoutes(active_->interfaceLuid, appliedLanRouting_.routes).succeeded());
            const bool restoredRouter = processApi_->replaceRoutingRules(processToken_, appliedRoutingJson_) == Update::Applied;
            return failed(restoredPermit && restoredLan && restoredRoutes && restoredRouter,
                capture.succeeded() ? VpnAdapterError::NetworkGuardFailure : capture.error);
        }
        appliedRoutingPolicy_ = std::move(selected);
        appliedRoutingJson_ = std::move(next);
        appliedLanRouting_ = std::move(*nextLan);
        activeDirectMode_ = mode;
        routingStateUncertain_ = false;
        return {};
    } catch (...) { return {.error = VpnAdapterError::ConfigurationFailure}; }
}

VpnInstanceResult WindowsXrayRealityRuntime::failStartLocked(const VpnAdapterError error) noexcept
{
    diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::XrayReality) + 1U},
        {diagnostics::Field::Operation, 111U},
        {diagnostics::Field::AdapterError, static_cast<std::uint64_t>(error)},
    });
    const auto retainedHandle = active_.has_value() ? active_->handle : InvalidVpnInstanceHandle;
    const auto cleaned = stopLocked();
    return cleaned.succeeded() ? VpnInstanceResult{.error = error}
        : VpnInstanceResult{.handle = retainedHandle, .error = VpnAdapterError::CleanupFailure};
}

VpnInstanceResult WindowsXrayRealityRuntime::startInternal(
    const std::string_view candidateIdValue, WindowsXrayEntry configuration,
    const bool standby, const std::optional<WireGuardIpAddress> excludedEndpoint)
{
    std::scoped_lock lock(mutex_);
    configuration_.adapterReadyDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    if (retirementDebt_) return {.error = VpnAdapterError::RetirementDebt};
    if (retirementPending_) return {.error = VpnAdapterError::CleanupFailure};
    if (!processApi_->waitForStopCleanup(*configuration_.adapterReadyDeadline))
        return {.error = processApi_->stopCleanupError()};
    if (configuration_.recoveryOnly) return {.error = VpnAdapterError::BackendUnavailable};
    if (active_.has_value()) return {.error = VpnAdapterError::AlreadyActive};
    if (const auto preflight = processApi_->preflightAdapterCreation(); preflight != VpnAdapterError::None)
        return {.error = preflight};
    const auto& slot = slotIdentity();
    const auto pending = networkPolicy_->pendingInterfaceLuids();
    if (candidateIdValue.empty() || !networkPolicy_->journalHealthy() ||
        networkPolicy_->recoveryRequired() || endpointLeaseHeld_ || endpointPermitHeld_ ||
        std::ranges::find(pending, slot.endpointLeaseKey) != pending.end() ||
        !networkPolicy_->userspaceEndpointLeaseInterfaceLuids(slot.endpointLeaseKey).empty()) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
    // Other live legs in the shared policy are expected. Only this fixed slot's
    // recovered/failed obligations may block this child.
    try {
        auto* const awg = std::get_if<AmneziaWireGuardConfiguration>(&configuration);
        auto* const wireGuard = awg ? &awg->wireGuard : std::get_if<WireGuardConfiguration>(&configuration);
        auto* const hysteria = std::get_if<Hysteria2Configuration>(&configuration);
        auto* const entry = std::get_if<XrayRealityConfiguration>(&configuration);
        auto& endpoint = wireGuard ? wireGuard->peer.endpoint : hysteria ? hysteria->endpoint.address : entry->endpoint.address;
        auto& hostname = wireGuard ? wireGuard->peer.endpointHostname : hysteria ? hysteria->endpoint.hostname : entry->endpoint.hostname;
        if (hostname) {
            if (hysteria) return {.error = VpnAdapterError::EndpointResolutionFailure};
            const auto resolved = endpointResolver_->resolve(*hostname);
            if (!resolved) return {.error = VpnAdapterError::EndpointResolutionFailure};
            endpoint.address = *resolved;
            hostname.reset();
        }
        if (!isValidWireGuardEndpointAddress(endpoint.address) || endpoint.port == 0U ||
            (excludedEndpoint && *excludedEndpoint == endpoint.address)) {
            return {.error = VpnAdapterError::InvalidConfiguration};
        }
        VpnInstanceHandle handle = nextHandle_++;
        if (handle == InvalidVpnInstanceHandle) handle = nextHandle_++;
        active_ = VpnInstanceDescriptor{handle, std::string(candidateIdValue), 0U};
        role_ = Role::Starting;
        udpCaptureEntry_ = wireGuard != nullptr || hysteria != nullptr;
        nativeRealityAuthenticationAllowed_ = entry && entry->entryProtocol == XrayEntryProtocol::VlessReality;
        const auto mtu = wireGuard ? wireGuard->interfaceConfiguration.mtu : hysteria
            ? static_cast<std::uint16_t>(hysteria->mtu == 0U ? 1500U : hysteria->mtu) : entry->mtu;
        allowLan_ = wireGuard
            ? wireGuardAllowedNetworksExcludeLan(wireGuard->peer.allowedNetworks,
                wireGuard->interfaceConfiguration.dnsServers, wireGuard->localNetworkMemberAddresses)
            : hysteria ? hysteria->excludeLan : entry->excludeLan;
        networkConfiguration_ = xrayNetworkConfiguration(
            endpoint, mtu, slot, allowLan_);
        if (wireGuard) networkConfiguration_->interfaceConfiguration.dnsServers =
            wireGuard->interfaceConfiguration.dnsServers;
        // Mark ownership before the call: a durable intent can survive a failed
        // API invocation and must be reconciled instead of reused silently.
        const auto splitTunnel = configuration_.splitTunnel
            ? configuration_.splitTunnel->snapshot() : SplitTunnelPolicy{};
        const bool applicationRouting = splitTunnel.applicationsMode != SplitTunnelMode::Off;
        const bool liveRules = processApi_->supportsLiveRoutingRules();
        // Device routing rules may send any destination physical-direct, so the
        // engine needs the same pinned broad direct permit as application Exclude.
        const bool directRouting = applicationRouting || splitTunnel.routingRulesEnabled;
        if (splitTunnel.applicationsMode == SplitTunnelMode::Include &&
            (!configuration_.routingSnapshotPath.is_absolute() ||
             configuration_.routingSnapshotPath.filename() != L"xray-routing-v1.json" ||
             configuration_.routingSnapshotPath.parent_path().filename() != L"inverse-sites")) {
            return failStartLocked(VpnAdapterError::InvalidConfiguration);
        }
        const bool nativeUdp = udpCaptureEntry_ || (entry && entry->entryProtocol == XrayEntryProtocol::Shadowsocks);
        endpointLeaseHeld_ = true;
        if (!networkPolicy_->prepareUserspaceEndpointLease(
                slot.endpointLeaseKey, endpoint, !nativeUdp,
                configuration_.excludedAdapterGuids) ||
            !networkPolicy_->observeCurrent(slot.endpointLeaseKey)) {
            return failStartLocked(VpnAdapterError::NetworkGuardFailure);
        }
        // The exact endpoint host route now exists on the physical underlay.
        const auto underlay = underlayApi_->resolve(endpoint.address,
                                                    configuration_.excludedAdapterGuids);
        if (!underlay || underlay->interfaceLuid == 0U || underlay->interfaceAlias.empty()) {
            return failStartLocked(VpnAdapterError::EndpointResolutionFailure);
        }
        if (nativeUdp || directRouting || liveRules) {
            // The route lease, sockopt binding and both TCP/UDP WFP paths must
            // agree on one physical interface before the child can execute.
            if (networkPolicy_->userspaceEndpointLeaseUnderlayLuid(slot.endpointLeaseKey) !=
                std::optional<std::uint64_t>{underlay->interfaceLuid}) {
                return failStartLocked(VpnAdapterError::NetworkGuardFailure);
            }
            underlayLuid_ = underlay->interfaceLuid;
            activeDirectMode_ = splitTunnel.routingRulesEnabled ? SplitTunnelMode::Exclude : splitTunnel.applicationsMode;
        }
        if (nativeUdp || directRouting) {
            endpointPermitHeld_ = true;
            const bool permitted = udpCaptureEntry_
                ? setUdpCaptureDirectModeLocked(SplitTunnelMode::Off)
                : endpointPermit_->arm(configuration_.executablePath, configuration_.expectedSha256,
                    endpoint, underlayLuid_, activeDirectMode_) && endpointPermit_->observe();
            if (!permitted) {
                return failStartLocked(VpnAdapterError::NetworkGuardFailure);
            }
        }
        proxy_ = makeWindowsUserspaceProxyAccess();
        if (!proxy_) {
            recordXrayStartFailure(30U);
            return failStartLocked(VpnAdapterError::ConfigurationFailure);
        }
        const auto snapshotU8 = configuration_.routingSnapshotPath.generic_u8string();
        const std::string snapshotPath(reinterpret_cast<const char*>(snapshotU8.data()), snapshotU8.size());
        const auto localPrefixes = lanRoutingPrefixesLocked();
        const WindowsXrayLanRouting lan{.allowed = allowLan_, .onLink = localPrefixes};
        if (liveRules) {
            appliedRoutingPolicy_ = splitTunnel;
            appliedRoutingJson_ = renderWindowsManagedXrayRoutingJson(splitTunnel, snapshotPath, lan);
            auto lanProjection = projectLanRoutingLocked(splitTunnel);
            if (!lanProjection) return failStartLocked(VpnAdapterError::ConfigurationFailure);
            appliedLanRouting_ = std::move(*lanProjection);
        }
        auto rendered = std::visit([&](const auto& config) {
            return renderWindowsManagedXrayRealityClientJson(config, slot, underlay->interfaceAlias,
                proxy_->renderView(), &splitTunnel, snapshotPath,
                udpCaptureEntry_ || directRouting || liveRules ? underlay->interfaceLuid : 0U, lan);
        }, configuration);
        if (rendered.size() == 0U) return failStartLocked(VpnAdapterError::ConfigurationFailure);
        const auto started = processApi_->start(configuration_, std::move(rendered));
        if (!started || !started->started()) {
            return failStartLocked(processApi_->lastUnexpectedExitCode()
                ? VpnAdapterError::EngineExited : processApi_->lastStartError());
        }
        processToken_ = started->token;
        active_->interfaceLuid = started->interfaceLuid;
        processWitness_ = started->witness;
        if (!processWitness_ || !processWitness_->aliveInOwnedJob() ||
            (endpointPermitHeld_ && !endpointPermit_->observe()) ||
            processWitness_->identity().processToken != processToken_) {
            recordXrayStartFailure(21U);
            return failStartLocked(VpnAdapterError::ObservationFailure);
        }
        if (splitTunnel.routingRulesEnabled && applicationRouting &&
            processApi_->applicationPolicyControl(processToken_, WindowsXrayApplicationPolicyOperation::Probe, 0U) !=
                WindowsXrayRoutingUpdate::Applied) return failStartLocked(VpnAdapterError::ObservationFailure);
        ++epoch_;
        if (epoch_ == 0U) ++epoch_;
        proofEntryProcess_.reset();
        const auto livePolicy = networkPolicy_->pendingInterfaceLuids();
        if (active_->interfaceLuid == slot.endpointLeaseKey ||
            std::ranges::find(livePolicy, active_->interfaceLuid) != livePolicy.end()) {
            return failStartLocked(VpnAdapterError::ObservationFailure);
        }
        payloadLegHeld_ = true;
        if (!networkPolicy_->prepareUserspaceStandby(
                active_->interfaceLuid, *networkConfiguration_, slot.endpointLeaseKey) ||
            !networkPolicy_->observeCurrent(active_->interfaceLuid)) {
            return failStartLocked(VpnAdapterError::NetworkGuardFailure);
        }
        role_ = Role::Standby;
        if (!standby) {
            // Cold active creation has no old payload owner. Promotion itself
            // commits addresses/routes/DNS; a second commit would duplicate it.
            if (!networkPolicy_->promoteStandby(active_->interfaceLuid, *networkConfiguration_) ||
                !networkPolicy_->observeCurrent(active_->interfaceLuid) ||
                (!appliedLanRouting_.routes.empty() && !networkPolicy_->updateUserspaceCaptureRoutes(
                    active_->interfaceLuid, appliedLanRouting_.routes).succeeded()) ||
                (udpCaptureEntry_ && activeDirectMode_ != SplitTunnelMode::Off &&
                    !setUdpCaptureDirectModeLocked(activeDirectMode_)) ||
                !endpointPermit_->setLanRoutingBlocks(
                    underlayLuid_, appliedLanRouting_.blocks, appliedLanRouting_.applicationBypass)) {
                return failStartLocked(VpnAdapterError::NetworkCommitFailure);
            }
            role_ = Role::Active;
            if (reserveProbe_) reserveProbe_->setActive();
        }
        return {.handle = handle};
    } catch (...) {
        recordXrayStartFailure(31U);
        return active_.has_value() ? failStartLocked(VpnAdapterError::AdapterCreationFailure)
            : VpnInstanceResult{.error = VpnAdapterError::AdapterCreationFailure};
    }
}

VpnAdapterResult WindowsXrayRealityRuntime::armStandbyReadiness(
    const VpnInstanceHandle handle, const VpnStandbyProbeContext& context) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!active_ || active_->handle != handle ||
            (role_ != Role::Standby && role_ != Role::Active) ||
            !reserveProbe_ || !proxy_ || !processWitness_ ||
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
        if (!probeRequest_ || probeRequest_->context != context) proofEntryProcess_.reset();
        reserveProbe_->stop();
        probeRequest_.reset();
        WindowsUserspaceReserveProbeRequest request{context, epoch_, processWitness_, proxy_,
            ProtocolEngineKind::XrayReality, configuration_.slot, role_ == Role::Standby};
        if (!reserveProbe_->arm(request)) return {.error = VpnAdapterError::ObservationFailure};
        probeRequest_ = std::move(request);
        lastProbeSequence_ = 0U;
        consecutiveProbeFailures_ = 0U;
        return {};
    } catch (...) { return {.error = VpnAdapterError::ObservationFailure}; }
}

bool WindowsXrayRealityRuntime::standbyReadyLocked()
{
    return active_ && processWitness_ && !routingStateUncertain_ && vpnAdapterReady(healthLocked());
}

VpnAdapterResult WindowsXrayRealityRuntime::promoteStandby(const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!active_ || active_->handle != handle || role_ != Role::Standby) {
            return {.error = VpnAdapterError::ObservationFailure};
        }
        if (!networkConfiguration_ || !standbyReadyLocked()) {
            role_ = Role::FailedPromotion;
            return {.error = VpnAdapterError::ObservationFailure};
        }
        if (!networkPolicy_->promoteStandby(active_->interfaceLuid, *networkConfiguration_)) {
            role_ = Role::FailedPromotion;
            return {.error = VpnAdapterError::NetworkCommitFailure};
        }
        // Read back route/guard ownership while the old child is still held.
        // A UDP capture reserve must still have its private, exact-child proof.
        const bool directGranted = !udpCaptureEntry_ || activeDirectMode_ == SplitTunnelMode::Off ||
            setUdpCaptureDirectModeLocked(activeDirectMode_);
        if (!directGranted || (!appliedLanRouting_.routes.empty() &&
                !networkPolicy_->updateUserspaceCaptureRoutes(active_->interfaceLuid, appliedLanRouting_.routes).succeeded()) ||
            !standbyReadyLocked() || !endpointPermit_->setLanRoutingBlocks(
                underlayLuid_, appliedLanRouting_.blocks, appliedLanRouting_.applicationBypass)) {
            role_ = Role::FailedPromotion;
            const bool narrowed = !udpCaptureEntry_ || setUdpCaptureDirectModeLocked(SplitTunnelMode::Off);
            const bool lanWithdrawn = endpointPermit_->setLanRoutingBlocks(underlayLuid_, {});
            const bool withdrawn = networkPolicy_->suspendActive(active_->interfaceLuid);
            return {.error = withdrawn && narrowed && lanWithdrawn ? VpnAdapterError::ObservationFailure
                                                   : VpnAdapterError::CleanupFailure};
        }
        role_ = Role::Active;
        if (reserveProbe_) reserveProbe_->setActive();
        // Keep this exact child's independent diagnostic worker across handover.
        return {};
    } catch (...) { return {.error = VpnAdapterError::NetworkCommitFailure}; }
}

VpnAdapterResult WindowsXrayRealityRuntime::suspendActive(const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!active_ || active_->handle != handle || role_ != Role::Active ||
            !networkConfiguration_) return {.error = VpnAdapterError::InvalidConfiguration};
        const bool hasDirectGrant = udpCaptureEntry_ && activeDirectMode_ != SplitTunnelMode::Off;
        if (hasDirectGrant && !setUdpCaptureDirectModeLocked(SplitTunnelMode::Off)) {
            return {.error = VpnAdapterError::NetworkGuardFailure};
        }
        // A failed/dead active child still needs its payload removed so that an
        // already-established reserve can be promoted safely.
        if (!networkPolicy_->suspendActive(active_->interfaceLuid)) {
            // A rejected suspend may have left the old owner fully active, or
            // removed part of its native state. Only grant direct in the first
            // case, and let resume reconcile the second using the same slot.
            if (hasDirectGrant && networkPolicy_->observe(active_->interfaceLuid, *networkConfiguration_) &&
                !setUdpCaptureDirectModeLocked(activeDirectMode_)) {
                return {.error = VpnAdapterError::CleanupFailure};
            }
            return {.error = VpnAdapterError::NetworkCommitFailure};
        }
        if (!endpointPermit_->setLanRoutingBlocks(underlayLuid_, {}))
            return {.error = VpnAdapterError::CleanupFailure};
        role_ = Role::Suspended;
        return {};
    } catch (...) { return {.error = VpnAdapterError::NetworkCommitFailure}; }
}

VpnAdapterResult WindowsXrayRealityRuntime::resumeActive(const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!active_ || active_->handle != handle ||
            (role_ != Role::Suspended && role_ != Role::Active) || !networkConfiguration_ ||
            !processWitness_ || !processWitness_->aliveInOwnedJob()) {
            return {.error = VpnAdapterError::ObservationFailure};
        }
        const auto process = processApi_->health(processToken_, active_->interfaceLuid);
        if (!process.alive || !process.ready) return {.error = VpnAdapterError::ObservationFailure};
        const bool stillActive = role_ == Role::Active &&
            networkPolicy_->observe(active_->interfaceLuid, *networkConfiguration_);
        if (udpCaptureEntry_ && !stillActive && !setUdpCaptureDirectModeLocked(SplitTunnelMode::Off)) {
            return {.error = VpnAdapterError::NetworkGuardFailure};
        }
        if (endpointPermitHeld_ && (!udpCaptureEntry_ || activeDirectMode_ == SplitTunnelMode::Off) &&
            !endpointPermit_->observe()) {
            return {.error = VpnAdapterError::ObservationFailure};
        }
        if ((!stillActive && !networkPolicy_->resumeActive(active_->interfaceLuid, *networkConfiguration_)) ||
            !networkPolicy_->observeCurrent(active_->interfaceLuid) ||
            !networkPolicy_->observeCurrent(slotIdentity().endpointLeaseKey)) {
            return {.error = VpnAdapterError::NetworkCommitFailure};
        }
        if ((udpCaptureEntry_ && activeDirectMode_ != SplitTunnelMode::Off &&
                !setUdpCaptureDirectModeLocked(activeDirectMode_)) ||
            !endpointPermit_->setLanRoutingBlocks(
                underlayLuid_, appliedLanRouting_.blocks, appliedLanRouting_.applicationBypass)) {
            const bool narrowed = !udpCaptureEntry_ || setUdpCaptureDirectModeLocked(SplitTunnelMode::Off);
            const bool lanWithdrawn = endpointPermit_->setLanRoutingBlocks(underlayLuid_, {});
            const bool withdrawn = networkPolicy_->suspendActive(active_->interfaceLuid);
            return {.error = withdrawn && narrowed && lanWithdrawn ? VpnAdapterError::NetworkGuardFailure
                                                   : VpnAdapterError::CleanupFailure};
        }
        role_ = Role::Active;
        return {};
    } catch (...) { return {.error = VpnAdapterError::NetworkCommitFailure}; }
}

VpnAdapterResult WindowsXrayRealityRuntime::stopLocked() noexcept
{
    try {
        // The first successful handoff already detached every payload row.
        // Only its retained worker may touch that slot/lease while native PnP
        // completes; repeated Disconnect/Recover remains an accepted handoff.
        if (!active_ && !payloadLegHeld_ && processToken_ == 0U && !endpointLeaseHeld_ && !endpointPermitHeld_ &&
            processApi_->stopCleanupPending()) return {};
        if (reserveProbe_) reserveProbe_->stop();
        probeRequest_.reset();
        lastProbeSequence_ = 0U;
        consecutiveProbeFailures_ = 0U;
        proofEntryProcess_.reset();
        if (payloadLegHeld_ && active_ && active_->interfaceLuid != 0U) {
            const auto luid = active_->interfaceLuid;
            if (!networkPolicy_->rollback(luid) || !networkPolicy_->release(luid)) {
                return {.error = VpnAdapterError::CleanupFailure};
            }
            payloadLegHeld_ = false;
        }
        if (!endpointPermit_->setLanRoutingBlocks(underlayLuid_, {}))
            return {.error = VpnAdapterError::CleanupFailure};
        // Payload is detached. The owned worker retains the endpoint escape
        // until the exact child exits; pending retirement is a successful Stop.
        if (!processApi_->stopAndCleanup(processToken_,
                [policy = networkPolicy_, key = slotIdentity().endpointLeaseKey, held = endpointLeaseHeld_,
                    permit = endpointPermit_, permitHeld = endpointPermitHeld_] {
                    return (!permitHeld || permit->remove()) &&
                        (!held || (policy->rollback(key) && policy->release(key)));
                })) {
            return {.error = VpnAdapterError::CleanupFailure};
        }
        processToken_ = 0U;
        processWitness_.reset();
        proxy_.reset();
        endpointLeaseHeld_ = false;
        endpointPermitHeld_ = false;
        active_.reset();
        networkConfiguration_.reset();
        role_ = Role::Starting;
        nativeRealityAuthenticationAllowed_ = false;
        udpCaptureEntry_ = false;
        underlayLuid_ = 0U;
        activeDirectMode_ = SplitTunnelMode::Off;
        appliedRoutingPolicy_ = {};
        pendingApplicationPolicy_.reset();
        appliedRoutingJson_.clear();
        appliedLanRouting_ = {};
        allowLan_ = false;
        routingStateUncertain_ = false;
        return {};
    } catch (...) { return {.error = VpnAdapterError::CleanupFailure}; }
}

VpnAdapterResult WindowsXrayRealityRuntime::stop(const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!active_ || active_->handle != handle) return {};
        const auto result = stopLocked();
        if (!result.succeeded()) queueRetirementLocked();
        return result;
    } catch (...) { return {.error = VpnAdapterError::CleanupFailure}; }
}

VpnAdapterResult WindowsXrayRealityRuntime::stopAll() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto result = stopLocked();
        if (!result.succeeded()) queueRetirementLocked();
        return result;
    }
    catch (...) { return {.error = VpnAdapterError::CleanupFailure}; }
}

bool WindowsXrayRealityRuntime::ownedRetirementPending() const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return !retirementDebt_ && processApi_->stopCleanupError() != VpnAdapterError::RetirementDebt &&
            (retirementPending_ || processApi_->stopCleanupPending());
    } catch (...) { return false; }
}

std::optional<std::uint64_t> WindowsXrayRealityRuntime::ownedRetirementLeaseKey() const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return retirementPending_ || retirementDebt_ || processApi_->stopCleanupPending()
            ? std::optional<std::uint64_t>{slotIdentity().endpointLeaseKey} : std::nullopt;
    } catch (...) { return std::nullopt; }
}

bool WindowsXrayRealityRuntime::retirementPayloadDetached() const noexcept
{
    try { std::scoped_lock lock(mutex_); return !active_ && !payloadLegHeld_ && processToken_ == 0U && !endpointLeaseHeld_ && !endpointPermitHeld_; }
    catch (...) { return false; }
}

bool WindowsXrayRealityRuntime::retirementQuarantined() const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return retirementDebt_ || (processApi_->stopCleanupPending() &&
            processApi_->stopCleanupError() == VpnAdapterError::RetirementDebt);
    } catch (...) { return true; }
}

void WindowsXrayRealityRuntime::queueRetirementLocked()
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

VpnAdapterResult WindowsXrayRealityRuntime::recover() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!stopLocked().succeeded() || !networkPolicy_->journalHealthy()) {
            return {.error = VpnAdapterError::CleanupFailure};
        }
        // A detached owned retirement keeps its endpoint escape until the
        // exact process and adapter are gone. It is not a global recovery veto.
        if (processApi_->stopCleanupPending()) return {};
        const auto key = slotIdentity().endpointLeaseKey;
        // Narrow lease references bind vanished adapter debt to this fixed
        // child. Never sweep another engine's live shared-policy entries.
        for (const auto luid : networkPolicy_->userspaceEndpointLeaseInterfaceLuids(key)) {
            if (!networkPolicy_->releaseMissingInterface(luid) &&
                (!networkPolicy_->rollback(luid) || !networkPolicy_->release(luid))) {
                return {.error = VpnAdapterError::CleanupFailure};
            }
        }
        const auto pending = networkPolicy_->pendingInterfaceLuids();
        if (std::ranges::find(pending, key) != pending.end() &&
            (!networkPolicy_->rollback(key) || !networkPolicy_->release(key))) {
            return {.error = VpnAdapterError::CleanupFailure};
        }
        return {};
    } catch (...) { return {.error = VpnAdapterError::CleanupFailure}; }
}

VpnAdapterResult WindowsXrayRealityRuntime::releaseProtection() noexcept
{
    return cleanupDebt() ? VpnAdapterResult{.error = VpnAdapterError::CleanupFailure}
        : VpnAdapterResult{};
}

std::vector<VpnInstanceDescriptor> WindowsXrayRealityRuntime::instances() const
{
    std::scoped_lock lock(mutex_);
    return active_ ? std::vector<VpnInstanceDescriptor>{*active_}
        : std::vector<VpnInstanceDescriptor>{};
}

std::optional<std::string> WindowsXrayRealityRuntime::candidateId(const VpnInstanceHandle handle) const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return active_ && active_->handle == handle ? std::optional<std::string>{active_->candidateId}
            : std::nullopt;
    } catch (...) { return std::nullopt; }
}

std::optional<std::uint64_t> WindowsXrayRealityRuntime::interfaceLuid(const VpnInstanceHandle handle) const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return active_ && active_->handle == handle && active_->interfaceLuid != 0U
            ? std::optional<std::uint64_t>{active_->interfaceLuid} : std::nullopt;
    } catch (...) { return std::nullopt; }
}

VpnAdapterHealth WindowsXrayRealityRuntime::health(const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!active_ || active_->handle != handle || !processWitness_ || role_ == Role::FailedPromotion)
            return {.hardFailure = true};
        return healthLocked();
    } catch (...) { return {.hardFailure = true}; }
}

VpnAdapterHealth WindowsXrayRealityRuntime::healthLocked()
{
    const auto process = processApi_->health(processToken_, active_->interfaceLuid);
    const bool networkHealthy = (!endpointPermitHeld_ || endpointPermit_->observe()) &&
        networkPolicy_->observeCurrent(active_->interfaceLuid) &&
        networkPolicy_->observeCurrent(slotIdentity().endpointLeaseKey);
    const bool owned = processWitness_->aliveInOwnedJob() &&
        processWitness_->identity().processToken == processToken_;
    const auto proof = probeRequest_ && reserveProbe_
        ? reserveProbe_->sample(*probeRequest_) : WindowsUserspaceReserveProbeSnapshot{};
    const bool proofMatches = proof.slotEpoch == epoch_ &&
        proof.processIdentity == processWitness_->identity();
    const auto proofNow = std::chrono::steady_clock::now();
    const bool freshProof = probeRequest_ && proof.ready && proofMatches &&
        proof.observedAt != std::chrono::steady_clock::time_point{} && proof.observedAt <= proofNow &&
        proofNow - proof.observedAt <= std::chrono::seconds(45);
    // sample() binds the full request and only publishes strict HTTPS/204
    // through this private authenticated proxy, with no direct fallback.
    const bool healthyProof = proof.healthy() && freshProof && proof.sequence != 0U &&
        proxy_ && processWitness_->ownsExactIpv4LoopbackListener(proxy_->port);
    const bool newCycle = proof.ready && proofMatches && proof.sequence != lastProbeSequence_;
    if (healthyProof) {
        lastProbeSequence_ = proof.sequence;
        consecutiveProbeFailures_ = 0U;
    } else if (proof.ready && proofMatches && proof.sequence > lastProbeSequence_) {
        const auto completed = (std::min)(proof.sequence - lastProbeSequence_, std::uint64_t{2U});
        lastProbeSequence_ = proof.sequence;
        consecutiveProbeFailures_ = (std::min)({std::size_t{2U}, proof.consecutiveFailures,
            consecutiveProbeFailures_ + static_cast<std::size_t>(completed)});
    } else if (proof.ready && proofMatches && proof.sequence < lastProbeSequence_) {
        lastProbeSequence_ = proof.sequence;
        consecutiveProbeFailures_ = 0U;
    }
    if (newCycle && !healthyProof) {
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::XrayReality) + 1U},
            {diagnostics::Field::Operation, 120U},
            {diagnostics::Field::ProbeStage, proof.lastStage},
            {diagnostics::Field::AdapterError, static_cast<std::uint64_t>(windowsXrayProbeFailureCode(proof.lastStage))},
        });
    }
    const bool engineHealthy = process.alive && process.ready && owned && networkHealthy;
    auto entry = !process.alive || !owned ? EntryLiveness::Dead : process.entryLiveness;
    // Reject outer-TLS Alive even if an older/misbehaving child emits it. An
    // authenticated REALITY response proves the configured entry accepted its
    // key/short-id handshake; other proxy credentials need an owned response.
    if (!nativeRealityAuthenticationAllowed_ && entry == EntryLiveness::Alive)
        entry = EntryLiveness::Unknown;
    if (entry == EntryLiveness::Dead || proofEntryProcess_ != processWitness_->identity())
        proofEntryProcess_.reset();
    if (entry != EntryLiveness::Dead && engineHealthy && healthyProof) {
        proofEntryProcess_ = processWitness_->identity();
        entry = EntryLiveness::Alive;
    }
    const bool authenticated = udpCaptureEntry_ && role_ == Role::Standby ? healthyProof :
        (nativeRealityAuthenticationAllowed_ && process.nativeEntryAuthenticated) || proofEntryProcess_.has_value();
    return {.engineHealthy = engineHealthy,
            .nativeAuthenticated = (role_ == Role::Active || role_ == Role::Standby) &&
                engineHealthy && authenticated && entry != EntryLiveness::Dead,
            .rxObserved = process.rxBytes > 0U,
            .hardFailure = !engineHealthy || entry == EntryLiveness::Dead,
            .rxBytes = process.rxBytes, .txBytes = process.txBytes,
            .receiveRequired = false,
            .error = process.unexpectedExitCode ? VpnAdapterError::EngineExited : VpnAdapterError::None,
            .peerStatisticsAvailable = entry != EntryLiveness::Unknown,
            .dnsHealthy = healthyProof && engineHealthy,
            .egressProbeHealthy = healthyProof && engineHealthy,
            .probeFresh = healthyProof && proof.sequence != 0U && engineHealthy,
            .probeAgeMilliseconds = windowsProbeAgeMilliseconds(
                healthyProof ? proof.observedAt : proof.lastProofAt, proofNow),
            .lastProofError = proof.lastProofError,
            .proofKind = proof.lastProofAt != decltype(proof.lastProofAt){}
                ? EgressProofKind::Https : EgressProofKind::None,
            .actualExitRegion = healthyProof ? proof.actualExitRegion : std::string{},
            .confirmedEgressFailure = freshProof && proof.sustainedFailure && consecutiveProbeFailures_ >= 2U && engineHealthy,
            .entryLiveness = entry,
            .tracksVpnOutboundLiveness = nativeRealityAuthenticationAllowed_ && process.nativeEntryAuthenticated,
            .entryProbeUnanswered = freshProof && proof.confirmedUnanswered &&
                proofNow - proof.observedAt <= std::chrono::seconds(10)};
}

} // namespace devour::agent

#endif
