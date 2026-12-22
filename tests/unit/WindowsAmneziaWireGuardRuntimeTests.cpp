#include "agent/windows/WindowsAmneziaWireGuardRuntime.h"
#include "agent/windows/WindowsWintunCoexistence.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsAmneziaWireGuardUapi.h"
#include "agent/AgentManagedAwgContract.h"
#include "agent/ProtectionState.h"
#include "agent/windows/WindowsInversePolicyService.h"

#ifdef _WIN32

#define NOMINMAX
#include <windows.h>

#include <cstdint>
#include <filesystem>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <array>
#include <thread>
#include <utility>
#include <vector>

namespace {

using devour::agent::IWindowsAmneziaWireGuardRuntimeApi;
using devour::agent::IWindowsAmneziaWireGuardRuntimeStore;
using devour::agent::VpnAdapterError;
using devour::agent::VpnInstanceHandle;
using devour::agent::WindowsAmneziaWireGuardNativeObservation;
using devour::agent::WindowsAmneziaWireGuardRuntime;
using devour::agent::WindowsAmneziaWireGuardRuntimeConfiguration;
using devour::agent::WindowsAmneziaWireGuardRuntimeStoreError;
using devour::agent::WindowsAmneziaWireGuardRuntimeStoreLoad;
using devour::profile::SecretBytes;

constexpr std::string_view CandidateId =
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void stalledNativeUapiReplyCannotBlockReleaseOrShutdown()
{
    const std::wstring name = L"\\\\.\\pipe\\DevourUapiDeadlineTest-" +
        std::to_wstring(GetCurrentProcessId());
    const HANDLE pipe = CreateNamedPipeW(name.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1U, 4096U, 4096U, 0U, nullptr);
    expect(pipe != INVALID_HANDLE_VALUE, "unable to create isolated UAPI test pipe");
    const HANDLE release = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    expect(release != nullptr, "unable to create isolated UAPI test latch");
    std::jthread helper([&] {
        const HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        OVERLAPPED connected{};
        connected.hEvent = event;
        const BOOL immediate = ConnectNamedPipe(pipe, &connected);
        const auto error = immediate ? ERROR_SUCCESS : GetLastError();
        const bool accepted = immediate || error == ERROR_PIPE_CONNECTED ||
            (error == ERROR_IO_PENDING && WaitForSingleObject(event, 2500U) == WAIT_OBJECT_0);
        if (accepted) {
            // The helper accepts the request but never replies. Its eventual
            // exit bounds even the old broken synchronous implementation, so
            // this regression cannot leave a test worker stuck indefinitely.
            WaitForSingleObject(release, 2000U);
        } else {
            CancelIoEx(pipe, &connected);
            WaitForSingleObject(event, 1000U);
        }
        DisconnectNamedPipe(pipe);
        CloseHandle(event);
    });
    const auto began = std::chrono::steady_clock::now();
    const auto response = devour::agent::detail::exchangeWindowsAmneziaWireGuardUapi(
        name, std::chrono::milliseconds(150));
    const auto elapsed = std::chrono::steady_clock::now() - began;
    SetEvent(release);
    helper.join();
    CloseHandle(release);
    CloseHandle(pipe);
    expect(!response && elapsed < std::chrono::seconds(1),
        "a stalled native UAPI reply exceeded the absolute transaction/cancel budget");
}

[[nodiscard]] std::filesystem::path currentExecutable()
{
    std::vector<wchar_t> buffer(32768U);
    const DWORD size = GetModuleFileNameW(
        nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (size == 0U || size >= buffer.size()) {
        throw std::runtime_error("unable to resolve current executable");
    }
    return std::filesystem::path(std::wstring(buffer.data(), size));
}

[[nodiscard]] WindowsAmneziaWireGuardRuntimeConfiguration configuration()
{
    const auto executable = currentExecutable();
    const auto digest = devour::agent::fileSha256(executable);
    if (!digest.has_value()) {
        throw std::runtime_error("unable to hash current executable");
    }
    return {
        .helperExecutablePath = executable,
        .helperExecutableSha256 = *digest,
        .stateDirectory = executable.parent_path() / "awg-runtime-test-state",
        .startTimeout = std::chrono::seconds(1),
        .stopTimeout = std::chrono::seconds(1),
    };
}

class FakeStore final : public IWindowsAmneziaWireGuardRuntimeStore {
public:
    [[nodiscard]] WindowsAmneziaWireGuardRuntimeStoreError save(
        SecretBytes configuration) override
    {
        ++saveCalls;
        saved.assign(
            configuration.bytes().begin(), configuration.bytes().end());
        return saveError;
    }

    [[nodiscard]] WindowsAmneziaWireGuardRuntimeStoreLoad load() override
    {
        return saved.empty()
            ? WindowsAmneziaWireGuardRuntimeStoreLoad{
                  .error = WindowsAmneziaWireGuardRuntimeStoreError::NotFound}
            : WindowsAmneziaWireGuardRuntimeStoreLoad{
                  .quickConfiguration = SecretBytes(saved)};
    }

    [[nodiscard]] WindowsAmneziaWireGuardRuntimeStoreError
    clear() noexcept override
    {
        ++clearCalls;
        if (clearError == WindowsAmneziaWireGuardRuntimeStoreError::None) {
            saved.clear();
        }
        return clearError;
    }

    WindowsAmneziaWireGuardRuntimeStoreError saveError{
        WindowsAmneziaWireGuardRuntimeStoreError::None};
    WindowsAmneziaWireGuardRuntimeStoreError clearError{
        WindowsAmneziaWireGuardRuntimeStoreError::None};
    std::size_t saveCalls{0U};
    std::size_t clearCalls{0U};
    std::vector<std::uint8_t> saved;
};

class FakeApi final : public IWindowsAmneziaWireGuardRuntimeApi {
public:
    [[nodiscard]] bool sharedDriverCompatible() noexcept override { return driverCompatible; }
    [[nodiscard]] bool ensureService(
        std::wstring_view,
        const std::filesystem::path& helper,
        std::string_view hash) noexcept override
    {
        ++ensureCalls;
        receivedHelper = helper;
        receivedHash = std::string(hash);
        return ensureResult;
    }

    [[nodiscard]] bool startService(
        std::wstring_view,
        std::chrono::milliseconds) noexcept override
    {
        ++startCalls;
        if (onStart) onStart();
        return startResult;
    }

    [[nodiscard]] bool stopService(
        std::wstring_view,
        std::chrono::milliseconds) noexcept override
    {
        ++stopCalls;
        return stopResult;
    }

    [[nodiscard]] WindowsAmneziaWireGuardNativeObservation observe(
        std::wstring_view,
        std::chrono::seconds) noexcept override
    {
        ++observeCalls;
        return observation;
    }

    bool ensureResult{true};
    bool driverCompatible{true};
    bool startResult{true};
    bool stopResult{true};
    std::function<void()> onStart;
    std::size_t ensureCalls{0U};
    std::size_t startCalls{0U};
    std::size_t stopCalls{0U};
    std::size_t observeCalls{0U};
    std::filesystem::path receivedHelper;
    std::string receivedHash;
    WindowsAmneziaWireGuardNativeObservation observation{
        .engineHealthy = true,
        .interfaceLuid = 91U,
    };
};

[[nodiscard]] SecretBytes quickConfiguration()
{
    const std::string text =
        "[Interface]\nPrivateKey = secret\n[Peer]\nPublicKey = peer\n";
    return SecretBytes(std::vector<std::uint8_t>(text.begin(), text.end()));
}

void lifecycleIsInstanceAddressedAndObserved()
{
    auto store = std::make_shared<FakeStore>();
    auto api = std::make_shared<FakeApi>();
    WindowsAmneziaWireGuardRuntime runtime(configuration(), store, api);

    const auto started = runtime.start(CandidateId, quickConfiguration());
    expect(started.created() && store->saveCalls == 1U &&
               api->ensureCalls == 1U && api->startCalls == 1U &&
               api->observeCalls == 1U &&
               api->receivedHelper == configuration().helperExecutablePath &&
               api->receivedHash == configuration().helperExecutableSha256,
           "valid runtime start did not cross every durable/native gate");
    expect(runtime.candidateId(started.handle) == CandidateId &&
               runtime.interfaceLuid(started.handle) == 91U &&
               runtime.instances().size() == 1U,
           "started AWG instance lost its exact binding");
    expect(runtime.start(CandidateId, quickConfiguration()).error ==
               VpnAdapterError::AlreadyActive,
           "capacity-one runtime accepted a second instance");

    api->observation = {
        .engineHealthy = true,
        .nativeAuthenticated = true,
        .rxObserved = true,
        .interfaceLuid = 91U,
        .rxBytes = 17U,
        .txBytes = 19U,
        .counterIdentity =
            devour::traffic::TrafficCounterIdentity{
                .provenance =
                    devour::traffic::TrafficCounterProvenance::
                        AmneziaWireGuardPeer,
                .epoch = [] {
                    devour::traffic::TrafficCounterEpoch epoch{};
                    epoch[0] = 0x77U;
                    epoch[31] = 0x55U;
                    return epoch;
                }(),
            },
    };
    const auto health = runtime.health(started.handle);
    expect(health.engineHealthy && health.nativeAuthenticated &&
               health.rxObserved && !health.hardFailure &&
               health.rxBytes == 17U && health.txBytes == 19U &&
               health.counterIdentity.provenance ==
                   devour::traffic::TrafficCounterProvenance::
                       AmneziaWireGuardPeer &&
               health.counterIdentity.isPeer(),
           "native UAPI health or counter identity was not preserved");

    // Mock the native result when optional process/token epoch capture is
    // unavailable, while stable SCM/UAPI engine/handshake/RX proof is valid.
    api->observation.counterIdentity = {};
    const auto legacyHealth = runtime.health(started.handle);
    expect(legacyHealth.engineHealthy && legacyHealth.nativeAuthenticated &&
        legacyHealth.rxObserved && !legacyHealth.hardFailure &&
        legacyHealth.rxBytes == 17U && legacyHealth.txBytes == 19U &&
        legacyHealth.counterIdentity == devour::traffic::TrafficCounterIdentity{},
        "optional AWG identity failure regressed legacy readiness or fabricated peer evidence");

    expect(runtime.stop(started.handle).succeeded() &&
               api->stopCalls == 1U && store->clearCalls == 1U &&
               runtime.instances().empty(),
           "stop did not synchronously stop SCM and clear DPAPI state");
    expect(runtime.stop(999U).succeeded(),
           "unknown AWG handle was not idempotent");
}

void activationFailuresCleanConservatively()
{
    auto store = std::make_shared<FakeStore>();
    auto api = std::make_shared<FakeApi>();
    WindowsAmneziaWireGuardRuntime runtime(configuration(), store, api);

    api->ensureResult = false;
    expect(runtime.start(CandidateId, quickConfiguration()).error ==
               VpnAdapterError::BackendUnavailable &&
               api->stopCalls == 1U && store->clearCalls == 1U,
           "SCM composition failure did not clean the protected record");

    api->ensureResult = true;
    api->startResult = false;
    expect(runtime.start(CandidateId, quickConfiguration()).error ==
               VpnAdapterError::EngineStartFailure,
           "SCM start failure was misreported");

    api->startResult = true;
    api->observation = {.hardFailure = true};
    expect(runtime.start(CandidateId, quickConfiguration()).error ==
               VpnAdapterError::ObservationFailure,
           "unobservable native interface was accepted");

    api->ensureResult = false;
    api->stopResult = false;
    expect(runtime.start(CandidateId, quickConfiguration()).error ==
               VpnAdapterError::CleanupFailure,
           "failed conservative cleanup was hidden");
}

void cancellationDoesNotLoseTheStopRaceOrPublishAnInstance()
{
    auto store = std::make_shared<FakeStore>();
    auto api = std::make_shared<FakeApi>();
    WindowsAmneziaWireGuardRuntime runtime(configuration(), store, api);
    runtime.requestConnectCancellation();
    expect(!runtime.start(CandidateId, quickConfiguration()).created() &&
        store->saveCalls == 0U && api->ensureCalls == 0U && api->startCalls == 0U,
        "cancellation before admission was reset or reached native startup");
    runtime.resetConnectCancellation();
    api->onStart = [&runtime] { runtime.requestConnectCancellation(); };
    expect(!runtime.start(CandidateId, quickConfiguration()).created() &&
        runtime.instances().empty() && api->observeCalls == 0U &&
        api->stopCalls == 1U && store->clearCalls == 1U,
        "Stop during service startup published a tunnel or lost exact cleanup");
    runtime.resetConnectCancellation();
    api->onStart = {};
    const auto started = runtime.start(CandidateId, quickConfiguration());
    expect(started.created(), "new admitted generation could not reset cancellation");
    expect(runtime.stop(started.handle).succeeded(), "cancel regression fixture cleanup failed");
}

void foreignWintunDriverVersionIsReadOnlyAndFailClosed()
{
    using devour::agent::windowsWintunVersionAdmitted;
    // 0.14.0.0 is the driver package inside the pinned wintun.dll 0.14.1.
    for (const auto version : {L"0.14.0",L"0.14.0.0",L"0.14.1",L"0.14.1.0",L"0.14.2.0",L"1.0.0.0"})
        expect(windowsWintunVersionAdmitted(version), "compatible Wintun version was refused");
    for (const auto version : {L"",L"0.13.9.0",L"0.13",L"0.14",L"0.14.0.",L"0.14.0.0.0",L"0.14.0x",L"0.65536.1",L" 0.14.0"})
        expect(!windowsWintunVersionAdmitted(version), "old or unknown Wintun version was admitted");
    auto store = std::make_shared<FakeStore>();
    auto api = std::make_shared<FakeApi>();
    api->driverCompatible = false;
    WindowsAmneziaWireGuardRuntime runtime(configuration(),store,api);
    expect(runtime.start(CandidateId,quickConfiguration()).error == VpnAdapterError::SharedDriverUpgradeRequired &&
        api->ensureCalls == 0U && api->startCalls == 0U && api->observeCalls == 0U && runtime.instances().empty(),
        "incompatible foreign Wintun reached service/adapter creation or lost its specific error");
}

void missingPeerStatisticsDoNotRevokeExactHelperOwnership()
{
    auto store = std::make_shared<FakeStore>();
    auto api = std::make_shared<FakeApi>();
    const auto config = configuration();
    api->observation.helperPid = 27U;
    api->observation.helperCreationTime = 31U;
    api->observation.helperImageSha256 = config.helperExecutableSha256;
    api->observation.adapterGuid.front() = 1U;
    api->observation.helperIdentityVerified = true;
    WindowsAmneziaWireGuardRuntime runtime(config, store, api);
    const auto started = runtime.start(CandidateId, quickConfiguration());
    expect(started.created(), "statistics gap fixture did not establish exact helper ownership");
    api->observation.observationUnavailable = true;
    const auto absent = runtime.health(started.handle);
    expect(absent.engineHealthy && !absent.hardFailure && !absent.nativeAuthenticated &&
        !absent.peerStatisticsAvailable && absent.error == VpnAdapterError::None,
        "missing UAPI statistics were treated as definitive failure despite the same verified helper and interface");
    ++api->observation.helperPid;
    const auto replaced = runtime.health(started.handle);
    expect(replaced.hardFailure && replaced.error != VpnAdapterError::ObservationFailure,
        "a positively changed helper identity was classified as a waitable statistics gap");
}

void recoveryAndHealthFailClosed()
{
    auto store = std::make_shared<FakeStore>();
    auto api = std::make_shared<FakeApi>();
    WindowsAmneziaWireGuardRuntime runtime(configuration(), store, api);
    expect(runtime.recover().succeeded() && api->stopCalls == 1U &&
               store->clearCalls == 1U,
           "startup recovery did not sweep stale SCM/store state");

    const auto started = runtime.start(CandidateId, quickConfiguration());
    expect(started.created(), "setup for health mismatch failed");
    api->observation = {
        .engineHealthy = true,
        .interfaceLuid = 92U,
    };
    expect(runtime.health(started.handle).hardFailure,
           "replacement interface LUID was silently adopted");
    expect(runtime.health(999U).hardFailure,
           "unknown instance health was not fail-closed");
}

void stoppedInstalledOldHelperIsANoopForIncomingMaintenance()
{
    using devour::agent::detail::windowsAmneziaWireGuardServiceIdleObservation;
    // Sanitized real TrialStation SCM shape: fixed AWG primary, Manual,
    // LocalSystem, STOPPED/PID0; incoming maintenance runs another image.
    const std::wstring installed = L"\"C:\\ProgramData\\DevourAgent\\DevourVpnAgent.exe\" --amneziawg-tunnel-helper";
    const std::wstring incoming = L"\"C:\\Users\\User1\\DevourInstall-0106\\devour-vpn-agent.exe\" --amneziawg-tunnel-helper";
    std::size_t ownerChecks = 0U;
    const auto exactOwner = [&] { ++ownerChecks; return installed == incoming; };
    expect(installed != incoming, "regression did not model the staged-versus-installed command mismatch");
    const auto idle = windowsAmneziaWireGuardServiceIdleObservation(SERVICE_STOPPED, 0U, exactOwner);
    expect(idle && *idle && ownerChecks == 0U,
        "already-stopped installed helper was refused because incoming maintenance has a different path");
    // The no-op is no grant to operate on an unknown/running/transitional
    // service. Here the real command comparison fails, never assumes success.
    for (const auto state : {SERVICE_START_PENDING, SERVICE_STOP_PENDING, SERVICE_RUNNING,
                             SERVICE_CONTINUE_PENDING, SERVICE_PAUSE_PENDING, SERVICE_PAUSED}) {
        ownerChecks = 0U;
        expect(!windowsAmneziaWireGuardServiceIdleObservation(state, 123U, exactOwner) && ownerChecks == 1U,
            "staged command mismatch admitted a live or transitional service without its exact owner");
    }
    ownerChecks = 0U;
    expect(!windowsAmneziaWireGuardServiceIdleObservation(SERVICE_STOPPED, 123U, exactOwner) && ownerChecks == 0U,
        "inconsistent stopped service with a process was treated as an idle no-op");
    expect(!windowsAmneziaWireGuardServiceIdleObservation(0U, 0U, exactOwner) &&
        !windowsAmneziaWireGuardServiceIdleObservation(8U, 0U, exactOwner) && ownerChecks == 0U,
        "unknown native service state was accepted or reached ownership/mutation work");
}

void configurationAndGuidContractsAreExact()
{
    auto valid = configuration();
    expect(devour::agent::isValidWindowsAmneziaWireGuardRuntimeConfiguration(
               valid),
           "valid exact helper configuration was rejected");
    valid.helperExecutableSha256.front() =
        valid.helperExecutableSha256.front() == '0' ? '1' : '0';
    expect(!devour::agent::isValidWindowsAmneziaWireGuardRuntimeConfiguration(
               valid),
           "wrong helper digest was accepted");

    const auto first = devour::agent::windowsAmneziaWireGuardAdapterGuid(
        devour::agent::WindowsAmneziaWireGuardServiceName);
    const auto second = devour::agent::windowsAmneziaWireGuardAdapterGuid(
        devour::agent::WindowsAmneziaWireGuardServiceName);
    expect(first.has_value() && first == second &&
               !devour::agent::windowsAmneziaWireGuardAdapterGuid(
                    L"invalid service/name")
                    .has_value(),
           "fixed upstream adapter GUID contract is unstable or permissive");
    const auto reserve = devour::agent::windowsAmneziaWireGuardAdapterGuid(
        devour::agent::WindowsAmneziaWireGuardReserveServiceName);
    expect(reserve && reserve != first, "fixed reserve service did not have an independent adapter GUID");
    valid = configuration(); valid.serviceName = devour::agent::WindowsAmneziaWireGuardReserveServiceName;
    expect(devour::agent::isValidWindowsAmneziaWireGuardRuntimeConfiguration(valid), "fixed reserve helper configuration rejected");
    valid.serviceName = L"DevourArbitraryTunnel";
    expect(!devour::agent::isValidWindowsAmneziaWireGuardRuntimeConfiguration(valid), "arbitrary helper identity accepted");
}

void noBlockingHelperRequiresAuthenticatedMachineModeAndExactOwner()
{
    using namespace devour::agent;
    protection::JournalRecord state;
    state.mode = protection::ProtectionMode::NoBlocking;
    state.modeExplicitlyChosen = true;
    state.generation.value = 7U;
    state.generation.machineSessionId[0] = 0xabU;
    state.owner.principalDigest[0] = 0xcdU;
    state.owner.logonDigest[0] = 0xefU;
    state.owner.authorizationEpoch = 4U;
    AgentManagedAwgStartRequest request;
    request.machineSessionId = "ab000000-0000-0000-0000-000000000000";
    request.principalDigest = "cd" + std::string(62U, '0');
    request.logonDigest = "ef" + std::string(62U, '0');
    request.authorizationEpoch = state.owner.authorizationEpoch;
    expect(windowsManagedAwgHelperOpenModeAdmitted(state, request),
        "NoBlocking refused its exact authenticated helper owner");
    auto mismatch = request;
    mismatch.principalDigest[1] = 'e';
    expect(!windowsManagedAwgHelperOpenModeAdmitted(state, mismatch), "foreign owner obtained an open helper permit");
    mismatch = request; mismatch.machineSessionId[1] = 'c';
    expect(!windowsManagedAwgHelperOpenModeAdmitted(state, mismatch), "old machine session obtained an open helper permit");
    mismatch = request; mismatch.machineSessionId[0] = 'A';
    expect(!windowsManagedAwgHelperOpenModeAdmitted(state, mismatch), "noncanonical uppercase machine session was accepted");
    mismatch = request; mismatch.logonDigest[1] = '0';
    expect(!windowsManagedAwgHelperOpenModeAdmitted(state, mismatch), "old logon obtained an open helper permit");
    mismatch = request; ++mismatch.authorizationEpoch;
    expect(!windowsManagedAwgHelperOpenModeAdmitted(state, mismatch), "revoked authorization obtained an open helper permit");
    state.mode = protection::ProtectionMode::Normal;
    expect(!windowsManagedAwgHelperOpenModeAdmitted(state, request), "explicit Normal helper was allowed without its block");
    state.mode = protection::ProtectionMode::Strict;
    expect(!windowsManagedAwgHelperOpenModeAdmitted(state, request), "Strict helper was allowed without its block");
}

void inverseHelperRequiresDurableOwnerAndEverySelectedAddressGuard()
{
    using namespace devour::agent;
    protection::JournalRecord state;
    state.modeExplicitlyChosen = true;
    state.generation.value = 7U;
    state.generation.machineSessionId[0] = 0xabU;
    state.owner.principalDigest[0] = 0xcdU;
    state.owner.logonDigest[0] = 0xefU;
    state.owner.authorizationEpoch = 4U;
    AgentManagedAwgStartRequest request;
    request.machineSessionId = "ab000000-0000-0000-0000-000000000000";
    request.principalDigest = "cd" + std::string(62U, '0');
    request.logonDigest = "ef" + std::string(62U, '0');
    request.authorizationEpoch = 4U;
    WindowsInversePolicyRecord inverse;
    inverse.principal = state.owner.principalDigest;
    inverse.policy.mode = SplitTunnelMode::Include;
    inverse.policy.prefixes = {{0x08080808U, 32U}};
    for (const auto mode : {protection::ProtectionMode::NoBlocking,
                            protection::ProtectionMode::Normal, protection::ProtectionMode::Strict}) {
        state.mode = mode;
        expect(windowsManagedAwgHelperInverseModeAdmitted(state, request, inverse, true),
            "exact persisted inverse owner/guard could not start its managed helper");
        expect(!windowsManagedAwgHelperInverseModeAdmitted(state, request, inverse, false),
            "inverse helper admitted a numeric selector without exact persistent protection");
        auto foreign = inverse; foreign.principal[0] = 0xceU;
        expect(!windowsManagedAwgHelperInverseModeAdmitted(state, request, foreign, true),
            "foreign durable inverse owner obtained a helper permit");
        auto mismatch = request; ++mismatch.authorizationEpoch;
        expect(!windowsManagedAwgHelperInverseModeAdmitted(state, mismatch, inverse, true),
            "revoked inverse authorization obtained a helper permit");
    }
    auto invalid = inverse; invalid.policy.mode = SplitTunnelMode::Exclude;
    expect(!windowsManagedAwgHelperInverseModeAdmitted(state, request, invalid, true),
        "an exclusion record weakened the Normal/Strict helper guard");
    inverse.policy.prefixes.clear(); inverse.policy.domains = {"example.com"};
    expect(windowsManagedAwgHelperInverseModeAdmitted(state, request, inverse, false),
        "unresolved domain-only inverse policy required nonexistent address filters");
    WireGuardIpPrefix learned{.prefixLength = 32U}; learned.address.bytes = {8U, 8U, 4U, 4U};
    inverse.learned = {learned};
    expect(!windowsManagedAwgHelperInverseModeAdmitted(state, request, inverse, false) &&
        windowsManagedAwgHelperInverseModeAdmitted(state, request, inverse, true),
        "learned inverse DNS target did not require exact persistent address protection");
}

void inverseHelperSnapshotNeverCreatesMissingPolicyDirectories()
{
    const auto path = std::filesystem::temp_directory_path() /
        ("devour-inverse-helper-missing-" + std::to_string(GetCurrentProcessId()) + "-" +
         std::to_string(GetTickCount64()));
    expect(!std::filesystem::exists(path), "missing inverse snapshot fixture already exists");
    const auto loaded = devour::agent::readWindowsInversePolicyStateSnapshot(path);
    expect(loaded.status != devour::agent::WindowsInversePolicyLoadStatus::Loaded &&
        !std::filesystem::exists(path), "helper inverse snapshot created a directory or mutation lock");
}

void helperFailureCodesReachOnlyTheOwnedScmStatusBoundary()
{
    using namespace devour::agent;
    struct InertStatus final : IWindowsAwgHelperFailureStatus {
        bool own{true}, publish{true};
        unsigned admissions{}, publications{};
        std::wstring name;
        std::uint32_t win32{}, specific{};
        bool ownHelperContext(std::wstring_view) noexcept override { ++admissions; return own; }
        bool stopped(std::wstring_view service, std::uint32_t native, std::uint32_t detail) noexcept override
        { ++publications; name = service; win32 = native; specific = detail; if (!publish) SetLastError(ERROR_ACCESS_DENIED); return publish; }
    } status;
    for (const auto name : {WindowsAmneziaWireGuardServiceName, WindowsAmneziaWireGuardReserveServiceName}) {
        for (int code = 20; code <= 28; ++code) {
            expect(reportWindowsAwgHelperFailure(name, code, status) && status.name == name &&
                status.win32 == ERROR_SERVICE_SPECIFIC_ERROR && status.specific == static_cast<std::uint32_t>(code),
                "AWG helper 20-28 lost its exact service-specific startup status");
        }
    }
    const auto admissions = status.admissions, publications = status.publications;
    expect(!reportWindowsAwgHelperFailure(L"foreign-service", 21, status) &&
        !reportWindowsAwgHelperFailure(WindowsAmneziaWireGuardServiceName, 0, status) &&
        !reportWindowsAwgHelperFailure(WindowsAmneziaWireGuardServiceName, 19, status) &&
        !reportWindowsAwgHelperFailure(WindowsAmneziaWireGuardServiceName, 29, status) &&
        status.admissions == admissions && status.publications == publications,
        "unowned service argument or out-of-contract exit reached the SCM backend");
    status.own = false;
    SetLastError(ERROR_INVALID_NAME);
    expect(!reportWindowsAwgHelperFailure(WindowsAmneziaWireGuardServiceName, 21, status) &&
        status.publications == publications && GetLastError() == ERROR_ACCESS_DENIED,
        "unproved helper context registered a service or returned a stale error");
    status.own = true; status.publish = false;
    expect(!reportWindowsAwgHelperFailure(WindowsAmneziaWireGuardServiceName, 24, status) &&
        GetLastError() == ERROR_ACCESS_DENIED, "failed SCM publication was reported as success");
}

} // namespace

int main()
{
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"stalled native UAPI deadline", stalledNativeUapiReplyCannotBlockReleaseOrShutdown},
        {"lifecycle and observation", lifecycleIsInstanceAddressedAndObserved},
        {"activation cleanup", activationFailuresCleanConservatively},
        {"startup cancellation", cancellationDoesNotLoseTheStopRaceOrPublishAnInstance},
        {"foreign Wintun version preflight", foreignWintunDriverVersionIsReadOnlyAndFailClosed},
        {"statistics gaps preserve exact helper ownership", missingPeerStatisticsDoNotRevokeExactHelperOwnership},
        {"recovery and health", recoveryAndHealthFailClosed},
        {"stopped installed helper is a staging no-op", stoppedInstalledOldHelperIsANoopForIncomingMaintenance},
        {"configuration and GUID", configurationAndGuidContractsAreExact},
        {"NoBlocking helper owner and machine mode", noBlockingHelperRequiresAuthenticatedMachineModeAndExactOwner},
        {"inverse helper durable owner and exact selected guard", inverseHelperRequiresDurableOwnerAndEverySelectedAddressGuard},
        {"inverse helper snapshot does not create missing paths", inverseHelperSnapshotNeverCreatesMissingPolicyDirectories},
        {"owned helper service-specific 20-28 status", helperFailureCodesReachOnlyTheOwnedScmStatusBoundary},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}

#else

int main()
{
    return 77;
}

#endif
