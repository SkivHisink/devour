#include "agent/LocalAgentContract.h"
#include "agent/CredentialEnvelope.h"
#include "client/XrayShareLink.h"
#include "agent/StageProfileJournal.h"
#include "agent/ProfileValidityProof.h"
#include "agent/windows/WindowsAgentBootstrap.h"
#include "agent/windows/WindowsDpapiAgentEncryptionIdentityStore.h"
#include "agent/windows/WindowsNamedPipeAgent.h"
#include "agent/windows/WindowsNamedPipeRequestQueue.h"
#include "agent/windows/WindowsPipeIoRetention.h"
#include "agent/windows/WindowsUserspaceAdapterCleanup.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsStageProfileJournal.h"
#include "agent/windows/WindowsClientUserScopeRouter.h"
#include "agent/windows/WindowsWireGuardSessionJournal.h"
#include "agent/windows/WindowsWireGuardStandbyJournal.h"
#include "agent/windows/WindowsProtectionCoordinator.h"
#include "agent/windows/WindowsOwnerCleanupWake.h"
#include "agent/windows/WindowsTrafficJournalEtw.h"
#include "agent/windows/WindowsTrafficJournalObserver.h"
#include "client/ClientRuntime.h"
#include "diagnostics/DiagnosticLog.h"
#include "profile/SecretBytes.h"
#include "profile/StorageSupport.h"
#include "../helpers/LegacyStageJournalFixture.h"
#include "../helpers/NativeOwnWireGuardFixture.h"

#include <nlohmann/json.hpp>

#ifdef _WIN32

#define NOMINMAX
#include <windows.h>
#include <aclapi.h>

#include <chrono>
#include <algorithm>
#include <atomic>
#include <array>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <functional>
#include <fstream>
#include <future>
#include <iostream>
#include <iterator>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace devour::agent {
class DiagnosticActorTestFixture {
public:
    class Lifetime final : public IDiagnosticActorLifetime {
    public:
        explicit Lifetime(const bool alive) : alive_(alive) { }
        [[nodiscard]] bool alive() const noexcept override { return alive_; }
    private:
        bool alive_;
    };
    static AuthenticatedDiagnosticActor make(const std::uint8_t principal, const std::uint8_t logon,
        const std::uint64_t epoch = 1U, const bool alive = true)
    {
        AuthenticatedDiagnosticActor::OwnerKey owner{}, sid{}, login{};
        owner.fill(1U); sid.fill(principal); login.fill(logon);
        return {owner, epoch, std::make_shared<Lifetime>(alive), sid, login};
    }
};
// Calls the same admitted command dispatcher as serveOne, without opening a
// pipe, creating a process, querying an OS identity or running a native helper.
class WindowsNamedPipeAgentServerTestFixture {
public:
    static LocalAgentWireResponse dispatch(WindowsNamedPipeAgentServer& server,
        LocalAgentWireRequest request, const AuthenticatedDiagnosticActor& actor)
    { return server.handle(std::move(request), actor); }
};
} // namespace devour::agent

namespace {

using devour::agent::AgentProfileCandidate;
using devour::agent::LocalAgentError;
using devour::agent::LocalAgentCapabilities;
using devour::agent::LocalAgentProtocolVersion;
using devour::agent::LocalAgentConnectionState;
using devour::agent::LocalAgentSessionSelection;
using devour::agent::MaximumAgentRequestBytes;
using devour::agent::StageProfileRequest;
using devour::agent::WindowsNamedPipeAgentClient;
using devour::agent::WindowsNamedPipeAgentServer;
using devour::agent::WindowsNamedPipeClientConfiguration;
using devour::agent::WindowsNamedPipeServerConfiguration;
using devour::profile::CandidateTransport;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void commandBudgetsCoverLegalNativeWorkWithoutExtendingReads()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    expect(localAgentCommandBudget(LocalAgentCommand::ConnectSession, 10s) == 150s &&
        localAgentCommandBudget(LocalAgentCommand::PrepareStandby, 10s) >=
            std::chrono::seconds{MaximumConnectGraceSeconds + 30U} &&
        localAgentCommandBudget(LocalAgentCommand::ReleaseProtection, 10s) == 45s &&
        localAgentCommandBudget(LocalAgentCommand::CounterHealth, 10s) == 10s &&
        localAgentCommandBudget(LocalAgentCommand::SessionStatus, 80ms) == 80ms &&
        localAgentCommandBudget(LocalAgentCommand::CancelConnect, 10s) == 2s &&
        localAgentCommandBudget(LocalAgentCommand::SetDiagnosticsLogging, 10s) == 3s &&
        localAgentCommandBudget(LocalAgentCommand::ReleaseOwnedProtection, 10s) == 1500ms &&
        localAgentCommandHorizon(LocalAgentCommand::ReleaseOwnedProtection, 30s) == 60s &&
        LocalAgentOwnerReleaseStatusBudget + LocalAgentOwnerReleaseBudget == 2s &&
        localAgentCommandHorizon(LocalAgentCommand::ConnectSession, 30s) == 180s &&
        localAgentCommandHorizon(LocalAgentCommand::SessionStatus, 30s) == 30s,
        "command budgets cap legal signed grace or extend short read deadlines");
    expect(localAgentCommandBudget(LocalAgentCommand::DisconnectSession, 5s,
            LocalAgentNativeConnectBudget, LocalAgentDirectDisconnectBudget) == 25s &&
        localAgentCommandBudget(LocalAgentCommand::ReleaseProtection, 5s,
            LocalAgentNativeConnectBudget, LocalAgentDirectDisconnectBudget) == 25s &&
        localAgentCommandBudget(LocalAgentCommand::SessionStatus, 5s,
            LocalAgentNativeConnectBudget, LocalAgentDirectDisconnectBudget) == 5s &&
        LocalAgentUserspaceRetirementWaitBudget == 15s &&
        LocalAgentDirectDisconnectBudget >= LocalAgentUserspaceRetirementWaitBudget + 10s &&
        LocalAgentNativeCleanupBudget >= LocalAgentDirectDisconnectBudget &&
        detail::WindowsUserspaceProcessExitPollInterval <= 250ms &&
        WindowsUserspaceAdapterRetirementBudget + 5s + detail::WindowsUserspaceProcessExitPollInterval <
            LocalAgentUserspaceRetirementWaitBudget,
        "direct/GUI cleanup budget has no margin over service retirement or slow child/adapter cleanup");
    expect(windowsWireGuardAdapterErrorCode(WindowsWireGuardAdapterError::EngineExited) == "engine_exited" &&
        windowsWireGuardAdapterDiagnosticCode("engine_exited") == 13U,
        "appended native engine exit category lost its stable wire/diagnostic mapping");
    VpnAdapterHealth stalePositive{.engineHealthy = true, .nativeAuthenticated = true,
        .rxObserved = true, .error = VpnAdapterError::EngineExited};
    expect(!vpnAdapterReady(stalePositive), "typed engine exit was considered Ready because old flags remained positive");
    stalePositive.error = VpnAdapterError::None;
    expect(vpnAdapterReady(stalePositive), "error-free native proof stopped being eligible for readiness");
    using Clock = std::chrono::steady_clock;
    const auto admitted = Clock::time_point{};
    const auto deadline = boundedLocalAgentDeadline(admitted, 100ms);
    expect(deadline - (admitted + 70ms) == 30ms &&
        boundedLocalAgentDeadline(Clock::time_point::max() - 1ms, 100ms) == Clock::time_point::max() &&
        boundedLocalAgentDeadline(admitted, -1ms) == admitted,
        "absolute admission budget renews or overflows at a clock boundary");
    {
        const LocalAgentResponseDeadlineScope response(deadline);
        expect(localAgentResponseWait(2s, admitted + 65ms) == 35ms &&
            localAgentResponseWait(2s, admitted + 100ms) == 0ms,
            "service native wait extended the remaining response deadline");
    }
    expect(localAgentResponseWait(2s, admitted) == 2s,
        "an absent response scope changed independent native cleanup");
}

void ownerCleanupWakeKeepsRequestsBeforeAndDuringTheTimerWait()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    WindowsOwnerCleanupWake wake;
    const std::stop_source stop;
    const auto beforeWait = std::chrono::steady_clock::now();
    wake.request(); // A Stop arriving during the previous native tick.
    wake.wait(stop.get_token(), 1s);
    expect(std::chrono::steady_clock::now() - beforeWait < 200ms,
        "owner cleanup lost a Stop published before the timer wait");
    std::promise<void> entering;
    auto waiting = std::async(std::launch::async, [&] {
        entering.set_value();
        wake.wait(stop.get_token(), 1s);
    });
    entering.get_future().wait();
    wake.request();
    const bool promptlyWoken = waiting.wait_for(200ms) == std::future_status::ready;
    waiting.get();
    expect(promptlyWoken, "owner cleanup lost a Stop while entering its timer wait");
}

void cancellationGateKeepsExactAdmittedPrincipalAndOperation()
{
    using namespace devour::agent;
    constexpr std::string_view First = "connect-session:11111111-1111-4111-8111-111111111111";
    constexpr std::string_view Next = "connect-session:22222222-2222-4222-8222-222222222222";
    unsigned reset = 0U, cancelled = 0U;
    WindowsNamedPipeConnectCancellation gate([&] { ++reset; }, [&] { ++cancelled; });
    const auto owner = DiagnosticActorTestFixture::make(1U, 1U);
    const auto relogon = DiagnosticActorTestFixture::make(1U, 2U);
    expect(!gate.begin({}, First) && reset == 0U, "unverified caller published a cancellable attempt");
    expect(gate.begin(owner, First) && reset == 1U, "admitted attempt did not reset before publication");
    expect(!gate.begin(owner, Next) && reset == 1U, "second publication replaced a running attempt");
    expect(gate.cancel(DiagnosticActorTestFixture::make(2U, 1U), First) == LocalAgentError::AuthenticationRequired &&
        gate.cancel(DiagnosticActorTestFixture::make(1U, 1U, 2U), First) == LocalAgentError::AuthenticationRequired &&
        gate.cancel(DiagnosticActorTestFixture::make(1U, 1U, 1U, false), First) == LocalAgentError::AuthenticationRequired &&
        gate.cancel(owner, Next) == LocalAgentError::Rejected && cancelled == 0U,
        "foreign, stale, dead or wrong-operation caller sent a native cancellation");
    expect(gate.cancel(relogon, First) == LocalAgentError::None &&
        gate.cancel(relogon, First) == LocalAgentError::None && cancelled == 1U,
        "same admitted SID relogon failed or duplicate cancellation signalled twice");
    gate.finish(Next);
    expect(!gate.begin(owner, Next), "unrelated finish retired the active attempt");
    gate.finish(First);
    expect(gate.begin(owner, Next) && reset == 2U && gate.cancel(owner, First) == LocalAgentError::Rejected &&
        cancelled == 1U, "late cancellation targeted the following connection");
    gate.finish(Next);
    auto now = std::chrono::steady_clock::time_point{};
    WindowsNamedPipeConnectCancellation early([&] { ++reset; }, [&] { ++cancelled; }, [&] { return now; });
    const auto previousSignals = cancelled;
    expect(early.cancel(owner, First) == LocalAgentError::None && cancelled == previousSignals &&
        early.begin(owner, First) && cancelled == previousSignals + 1U,
        "Stop before primary admission was lost instead of latched for its exact operation");
    early.finish(First);
    expect(early.cancel(owner, First) == LocalAgentError::Rejected,
        "completed-operation cancellation was retained for a later connection");
    expect(early.cancel(owner, Next) == LocalAgentError::None, "early cancel could not target next operation");
    now += std::chrono::seconds(16);
    expect(early.begin(owner, Next) && cancelled == previousSignals + 1U,
        "expired early cancellation unexpectedly stopped a new attempt");
    early.finish(Next);
}

void delayedIoCancellationHasFixedAdmissionAndReapsOnlyTerminalOperations()
{
    struct DeferredOperation {
        bool terminal{false};
        unsigned* destroyed{nullptr};
        ~DeferredOperation() { ++*destroyed; }
    };
    unsigned destroyed = 0U;
    devour::agent::detail::WindowsPipeIoRetention<DeferredOperation, 8U> retained;
    std::array<DeferredOperation*, 8U> operations{};
    const auto terminal = [](const DeferredOperation& operation) { return operation.terminal; };
    for (auto& pointer : operations) {
        auto lease = retained.acquire(terminal);
        expect(static_cast<bool>(lease), "available deferred-I/O slot refused");
        auto operation = std::make_unique<DeferredOperation>();
        operation->destroyed = &destroyed;
        pointer = operation.get();
        lease.retain(operation);
        expect(!operation && !lease, "deferred kernel storage was not transferred");
    }
    for (unsigned attempt = 0U; attempt != 16U; ++attempt) {
        expect(!retained.acquire(terminal), "full quarantine admitted more kernel buffers");
    }
    expect(destroyed == 0U, "an operation still owned by the kernel was freed");
    operations[3]->terminal = true;
    {
        auto lease = retained.acquire(terminal);
        expect(static_cast<bool>(lease) && destroyed == 1U,
            "terminal cancellation did not reclaim its exact slot");
        expect(!retained.acquire(terminal), "in-flight lease did not count toward the cap");
    }
    {
        auto lease = retained.acquire(terminal);
        expect(static_cast<bool>(lease), "ordinary completed I/O did not release its slot");
    }
    for (std::size_t index = 0U; index != operations.size(); ++index) {
        if (index != 3U) operations[index]->terminal = true;
    }
    {
        auto lease = retained.acquire(terminal);
        expect(static_cast<bool>(lease) && destroyed == operations.size(),
            "completed retained buffers were not all reclaimed");
    }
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
                "unable to resolve temp directory");
        }
        static std::atomic<std::uint64_t> sequence{0U};
        root_ = std::filesystem::path(
                    std::wstring(buffer.data(), length)) /
            ("devour-agent-ipc-" +
             std::to_string(GetCurrentProcessId()) + "-" +
             std::to_string(sequence.fetch_add(1U)));
        if (!std::filesystem::create_directories(root_)) {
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

    [[nodiscard]] const std::filesystem::path& path() const noexcept
    {
        return root_;
    }

private:
    std::filesystem::path root_;
};

class UniqueHandle final {
public:
    explicit UniqueHandle(HANDLE handle = nullptr) noexcept
        : handle_(handle)
    {
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept
        : handle_(other.handle_)
    {
        other.handle_ = nullptr;
    }

    UniqueHandle& operator=(UniqueHandle&& other) noexcept
    {
        if (this != &other) {
            if (handle_ != nullptr &&
                handle_ != INVALID_HANDLE_VALUE) {
                CloseHandle(handle_);
            }
            handle_ = other.handle_;
            other.handle_ = nullptr;
        }
        return *this;
    }

    ~UniqueHandle()
    {
        if (handle_ != nullptr &&
            handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
        }
    }

    [[nodiscard]] HANDLE get() const noexcept
    {
        return handle_;
    }

private:
    HANDLE handle_;
};

class ChildProcess final {
public:
    ChildProcess(
        const std::wstring& mode,
        const std::wstring& pipeName,
        const std::wstring& allowedClientSid,
        const std::string& allowedClientHash,
        const std::size_t connections,
        const std::filesystem::path& stateDirectory,
        const bool currentExecutable = false)
    {
        const auto self = currentExecutable ? devour::agent::currentProcessImagePath() : std::nullopt;
        if (currentExecutable && !self) throw std::runtime_error("unable to locate recovery client test executable");
        const std::filesystem::path executable = currentExecutable ? *self : std::filesystem::path(DEVOUR_LOCAL_AGENT_TEST_SERVER);
        std::wstring command =
            L"\"" + executable.wstring() + L"\" " + mode +
            L" \"" + pipeName + L"\" \"" +
            allowedClientSid + L"\" " +
            std::wstring(
                allowedClientHash.begin(),
                allowedClientHash.end()) +
            L" " + std::to_wstring(connections) +
            L" \"" + stateDirectory.wstring() + L"\"";
        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        PROCESS_INFORMATION process{};
        if (!CreateProcessW(
                nullptr,
                command.data(),
                nullptr,
                nullptr,
                FALSE,
                CREATE_NO_WINDOW,
                nullptr,
                nullptr,
                &startup,
                &process)) {
            throw std::runtime_error(
                "unable to start test agent");
        }
        process_ = UniqueHandle(process.hProcess);
        thread_ = UniqueHandle(process.hThread);
        processId_ = process.dwProcessId;
    }

    ChildProcess(const ChildProcess&) = delete;
    ChildProcess& operator=(const ChildProcess&) = delete;

    ~ChildProcess()
    {
        if (process_.get() != nullptr &&
            WaitForSingleObject(process_.get(), 0U) ==
                WAIT_TIMEOUT) {
            TerminateProcess(process_.get(), 99U);
            WaitForSingleObject(process_.get(), 2000U);
        }
    }

    [[nodiscard]] DWORD wait()
    {
        const DWORD waited =
            WaitForSingleObject(process_.get(), 20000U);
        if (waited != WAIT_OBJECT_0) {
            throw std::runtime_error(
                "test agent did not exit");
        }
        DWORD exitCode = 0;
        if (!GetExitCodeProcess(process_.get(), &exitCode)) {
            throw std::runtime_error(
                "unable to read test agent exit code");
        }
        return exitCode;
    }

    [[nodiscard]] DWORD processId() const noexcept { return processId_; }
    void terminate(const DWORD exitCode)
    {
        if (!TerminateProcess(process_.get(), exitCode) || WaitForSingleObject(process_.get(), 5000U) != WAIT_OBJECT_0)
            throw std::runtime_error("unable to kill the inert recovery client child");
    }

private:
    UniqueHandle process_;
    UniqueHandle thread_;
    DWORD processId_{0U};
};

[[nodiscard]] AgentProfileCandidate candidate(
    std::string id,
    const std::uint8_t marker,
    const devour::agent::AgentEncryptionIdentity& identity)
{
    return {
        .id = std::move(id),
        .entryCode = marker == 1U ? "enx_01" : "enx_02",
        .faultDomain =
            marker == 1U ? "enx/rack-a" : "enx/rack-b",
        .protocol = "wg_adaptive",
        .priority = marker == 1U ? 100U : 90U,
        .transport = CandidateTransport::Udp,
        .envelopeVersion = 1U,
        .recipientKeyId = identity.keyId,
    };
}

[[nodiscard]] SecretBytes wireGuardPlaintext(
    const std::uint8_t marker)
{
    using Json = nlohmann::json;
    const auto binary =
        [](std::vector<std::uint8_t> bytes) {
            return Json::binary(std::move(bytes));
        };
    const std::vector<std::uint8_t> zeroV4(4U, 0U);
    const std::vector<std::uint8_t> zeroV6(16U, 0U);
    Json value = Json::array({
        1U,
        Json::array({
            binary(std::vector<std::uint8_t>(32U, marker)),
            0U,
            Json::array({
                Json::array({
                    4U,
                    binary(std::vector<std::uint8_t>{
                        10U, 66U, marker, 2U}),
                    32U,
                }),
            }),
            Json::array({
                Json::array({
                    4U,
                    binary(std::vector<std::uint8_t>{
                        1U, 1U, 1U, 1U}),
                }),
            }),
            1280U,
        }),
        Json::array({
            binary(std::vector<std::uint8_t>(
                32U,
                static_cast<std::uint8_t>(0x80U + marker))),
            nullptr,
            Json::array({
                4U,
                binary(std::vector<std::uint8_t>{
                    198U, 51U, 100U, marker}),
                51820U,
            }),
            Json::array({
                Json::array({
                    4U, binary(zeroV4), 0U}),
                Json::array({
                    6U, binary(zeroV6), 0U}),
            }),
            25U,
        }),
    });
    return SecretBytes(Json::to_cbor(value));
}

[[nodiscard]] StageProfileRequest stageRequest(
    const devour::agent::AgentEncryptionIdentity& identity,
    const std::uint8_t marker = 1U,
    const std::uint64_t manifestVersion = 42U,
    const bool validProtocolConfiguration = true,
    const std::optional<devour::agent::AgentProfileValidity> validity = std::nullopt,
    const bool includeAmneziaWg = false)
{
    StageProfileRequest request{
        .profileId =
            "22222222-2222-4222-8222-222222222222",
        .deviceId =
            "33333333-3333-4333-8333-333333333333",
        .manifestVersion = manifestVersion,
        .expectedExitRegion = "de",
        .connectGraceSeconds = 30U,
    };
    request.validity = validity;
    request.candidates.push_back(candidate(
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        marker,
        identity));
    request.candidates.push_back(candidate(
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        2U,
        identity));
    if (includeAmneziaWg) request.candidates.back().protocol = "amneziawg";
    for (std::size_t index = 0U;
         index < request.candidates.size();
         ++index) {
        const std::uint8_t plaintextMarker =
            index == 0U ? marker : 2U;
        SecretBytes plaintext =
            validProtocolConfiguration
            ? wireGuardPlaintext(plaintextMarker)
            : SecretBytes(std::vector<std::uint8_t>{
                  plaintextMarker, 0x02U, 0x03U, 0x04U});
        if (request.candidates[index].protocol == "amneziawg") {
            using Json = nlohmann::json;
            const auto bytes = plaintext.bytes();
            plaintext = SecretBytes(Json::to_cbor(Json::array({
                2U, Json::binary({bytes.begin(), bytes.end()}),
                Json::array({4U, 40U, 70U, 0U, 0U, 0U, 0U, 101U, 102U, 103U, 104U}),
            })));
        }
        auto sealed =
            devour::agent::sealCredentialEnvelope(
                identity,
                devour::agent::credentialEnvelopeContext(
                    request, request.candidates[index]),
                plaintext);
        if (!sealed.sealed()) {
            throw std::runtime_error(
                "unable to seal test credential envelope");
        }
        request.candidates[index].encryptedConfiguration =
            std::move(*sealed.ciphertext);
    }
    return request;
}

[[nodiscard]] StageProfileRequest cloneStageRequest(
    const StageProfileRequest& source)
{
    StageProfileRequest clone{
        .protocolVersion = source.protocolVersion,
        .profileId = source.profileId,
        .deviceId = source.deviceId,
        .manifestVersion = source.manifestVersion,
        .expectedExitRegion = source.expectedExitRegion,
        .connectGraceSeconds = source.connectGraceSeconds,
        .validity = source.validity,
        .operatorEgressProbe = source.operatorEgressProbe,
        .localKeySource = source.localKeySource,
    };
    clone.candidates.reserve(source.candidates.size());
    for (const auto& candidate : source.candidates) {
        clone.candidates.push_back({
            .id = candidate.id,
            .entryCode = candidate.entryCode,
            .faultDomain = candidate.faultDomain,
            .protocol = candidate.protocol,
            .priority = candidate.priority,
            .transport = candidate.transport,
            .probePolicy = candidate.probePolicy,
            .envelopeVersion = candidate.envelopeVersion,
            .recipientKeyId = candidate.recipientKeyId,
            .encryptedConfiguration =
                SecretBytes(std::vector<std::uint8_t>(
                    candidate.encryptedConfiguration
                        .bytes()
                        .begin(),
                    candidate.encryptedConfiguration
                        .bytes()
                        .end())),
        });
    }
    return clone;
}

[[nodiscard]] StageProfileRequest localStageRequest(
    const devour::agent::AgentEncryptionIdentity& identity, const bool validConfiguration = true,
    const bool nativeWireGuard = false)
{
    using namespace devour::agent;
    auto request = stageRequest(identity);
    request.expectedExitRegion = "local";
    request.localKeySource = LocalKeySource{request.profileId};
    request.candidates.resize(1U);
    auto& selected = request.candidates.front();
    selected.protocol = "trojan";
    selected.transport = CandidateTransport::TcpTls;
    selected.entryCode = "local";
    selected.faultDomain = request.profileId;
    selected.probePolicy = AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly;
    auto parsed = devour::client::parseXrayShareLink("trojan://synthetic@entry.example:443?sni=tls.example");
    expect(parsed.parsed(), "unable to parse local Trojan fixture");
    auto plaintext = validConfiguration ? encodeXrayEntryConfiguration(*parsed.configuration)
        : SecretBytes(std::vector<std::uint8_t>{1U, 2U, 3U, 4U});
    if (nativeWireGuard) {
        ++request.manifestVersion;
        selected.protocol = "wg_adaptive";
        selected.transport = CandidateTransport::Udp;
        auto native = devour::client::parseNativeWireGuardImport(devour::tests::ownWireGuardText(),
            devour::tests::ownWireGuardMetadata(request.profileId));
        expect(native.parsed(), "native IPC fixture parser failed");
        plaintext = devour::client::encodeNativeWireGuardConfiguration(*native.configuration);
    }
    auto sealed = sealCredentialEnvelope(identity, credentialEnvelopeContext(request, selected), plaintext);
    expect(sealed.sealed(), "unable to seal explicit local test source");
    selected.encryptedConfiguration = std::move(*sealed.ciphertext);
    return request;
}

[[nodiscard]] std::wstring uniquePipeName()
{
    devour::client::OpenSslRequestIdGenerator ids;
    const std::string id = ids.nextUuid();
    return LR"(\\.\pipe\Devour.test-)" +
        std::wstring(id.begin(), id.end());
}

[[nodiscard]] StageProfileRequest savedWireGuardStageRequest(
    const devour::agent::AgentEncryptionIdentity& identity, const std::string& protocol,
    const std::uint64_t revision, const unsigned mutation = 0U)
{
    using namespace devour::agent;
    using Json = nlohmann::json;
    auto request = localStageRequest(identity);
    request.manifestVersion = revision;
    auto& selected = request.candidates.front();
    selected.protocol = protocol;
    selected.transport = CandidateTransport::Udp;
    auto plaintext = wireGuardPlaintext(1U);
    auto payload = Json::from_cbor(plaintext.bytes());
    const auto member = Json::array({4U, Json::binary({10U, 77U, 0U, 3U}), 32U});
    if (mutation == 1U) payload[2][3].push_back(member);
    if (mutation == 2U) {
        payload[2][3].push_back(member);
        payload.push_back(Json::array({Json::array({4U, Json::binary({10U, 77U, 0U, 3U})})}));
    }
    if (mutation == 3U) payload[1][1] = 51820U;
    if (protocol == "amneziawg") {
        payload = Json::array({2U, Json::binary(Json::to_cbor(payload)),
            Json::array({4U, 40U, 70U, 0U, 0U, 0U, 0U, 101U, 102U, 103U, 104U})});
    }
    plaintext = SecretBytes(Json::to_cbor(payload));
    auto sealed = sealCredentialEnvelope(identity, credentialEnvelopeContext(request, selected), plaintext);
    expect(sealed.sealed(), "unable to seal synthetic saved WG/AWG IPC configuration");
    selected.encryptedConfiguration = std::move(*sealed.ciphertext);
    return request;
}

struct TestIdentity {
    std::wstring sid;
    std::string clientHash;
    std::string serverHash;
};

[[nodiscard]] TestIdentity testIdentity()
{
    const auto sid =
        devour::agent::currentProcessUserSid();
    const auto clientHash =
        devour::agent::currentProcessImageSha256();
    const std::filesystem::path serverPath(DEVOUR_LOCAL_AGENT_TEST_SERVER);
    const auto serverHash = devour::agent::fileSha256(
        serverPath);
    if (!sid.has_value()) {
        throw std::runtime_error("unable to resolve test process user SID");
    }
    if (!clientHash.has_value()) {
        throw std::runtime_error("unable to hash the running named-pipe test executable");
    }
    if (!serverHash.has_value()) {
        throw std::runtime_error("unable to hash named-pipe helper executable: " +
            serverPath.string() + (std::filesystem::exists(serverPath)
                ? " (unreadable or invalid image)" : " (missing build artifact)"));
    }
    return {
        .sid = *sid,
        .clientHash = *clientHash,
        .serverHash = *serverHash,
    };
}

[[nodiscard]] WindowsNamedPipeAgentClient client(
    const std::wstring& pipeName,
    const TestIdentity& identity,
    std::string serverHash)
{
    return WindowsNamedPipeAgentClient(
        WindowsNamedPipeClientConfiguration{
            .pipeName = pipeName,
            .expectedServerSid = identity.sid,
            .expectedServerImageSha256 =
                std::move(serverHash),
            .connectTimeout = std::chrono::seconds(5),
            .requestTimeout = std::chrono::seconds(10),
        });
}

[[nodiscard]] std::string differentHash(
    std::string hash)
{
    hash.front() = hash.front() == '0' ? '1' : '0';
    return hash;
}

void localKeysUseAuthenticatedScopeAndNeverManagedFallback()
{
    using namespace devour::agent;
    TemporaryDirectory temporary;
    const auto identity = testIdentity();
    const std::string sid(identity.sid.begin(), identity.sid.end());
    auto generated = generateAgentEncryptionIdentity();
    expect(generated.loaded(), "local source identity fixture failed");
    auto material = std::make_shared<AgentEncryptionIdentityMaterial>(std::move(*generated.material));
    auto scope = std::make_shared<WindowsClientUserScope>();
    scope->scopeDigest = windowsUserScopeDigest(sid);
    scope->principalDigest = windowsUserPrincipalDigest(sid);
    scope->identity = material;
    scope->clock = std::make_shared<SystemProfileValidityClock>();
    scope->stageJournal = std::make_shared<WindowsStageProfileJournal>(temporary.path() / "stage");
    const WindowsClientUserPolicy policy{.allowedSids = {sid}, .knownSids = {sid}, .legacySid = sid, .epoch = 100U};
    auto router = std::make_shared<WindowsClientUserScopeRouter>(temporary.path(), [policy] { return std::optional{policy}; },
        [scope](const WindowsClientUserPolicy&, const std::string&) { return scope; });
    const auto pipeName = uniquePipeName();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes, .supportedProtocols = {"wg_adaptive", "amneziawg", "trojan"}},
        .stageJournal = scope->stageJournal, .acceptTimeout = std::chrono::seconds{5},
        .validityClock = scope->clock, .userScopes = router, .sharedEncryptionIdentity = material});
    std::array<WindowsNamedPipeServerResult, 17U> served{};
    std::exception_ptr serverError;
    std::jthread serving([&] {
        try { for (auto& result : served) result = server.serveOne(); }
        catch (...) { serverError = std::current_exception(); }
    });
    auto agent = client(pipeName, identity, identity.clientHash);
    auto unsupported = localStageRequest(material->identity);
    unsupported.candidates.front().protocol = "wg_adaptive";
    expect(agent.stageLocalKeys(std::move(unsupported)).error == LocalAgentError::InvalidRequest,
        "local WireGuard configuration reached IPC with an invalid transport");
    auto managed = stageRequest(material->identity);
    auto managedReplay = cloneStageRequest(managed);
    expect(agent.stageProfile(std::move(managed)).succeeded(), "managed stage fixture failed");
    auto local = localStageRequest(material->identity);
    const auto ciphertext = std::vector<std::uint8_t>(local.candidates.front().encryptedConfiguration.bytes().begin(),
        local.candidates.front().encryptedConfiguration.bytes().end());
    auto replay = cloneStageRequest(local);
    expect(agent.stageLocalKeys(std::move(local)).succeeded(), "authenticated local source was refused");
    const auto stored = scope->stageJournal->load();
    expect(stored.loaded() && stored.record->request.localKeySource && stored.record->phase == StageProfileJournalPhase::Acknowledged &&
        std::ranges::equal(stored.record->request.candidates.front().encryptedConfiguration.bytes(), ciphertext),
        "local source or exact encrypted envelope was not durably acknowledged");
    expect(agent.stageLocalKeys(std::move(replay)).succeeded(), "explicit local replay failed");
    expect(agent.stageProfile(std::move(managedReplay)).succeeded(), "managed subscription could not be reselected after local source");
    auto invalid = localStageRequest(material->identity, false);
    ++invalid.manifestVersion;
    auto resealed = sealCredentialEnvelope(material->identity, credentialEnvelopeContext(invalid, invalid.candidates.front()),
        SecretBytes(std::vector<std::uint8_t>{1U, 2U, 3U, 4U}));
    expect(resealed.sealed(), "invalid typed test configuration did not seal");
    invalid.candidates.front().encryptedConfiguration = std::move(*resealed.ciphertext);
    expect(agent.stageLocalKeys(std::move(invalid)).error == LocalAgentError::Rejected,
        "explicit local admission ran an authenticated arbitrary configuration");
    const auto unchanged = scope->stageJournal->load();
    expect(unchanged.loaded() && !unchanged.record->request.localKeySource,
        "failed local typed admission replaced subscription stage");
    for (unsigned mutation = 0U; mutation < 3U; ++mutation) {
        auto bad = localStageRequest(material->identity, true, true);
        // Reopen against the original revision before constructing a freshly
        // authenticated but policy-invalid payload for privileged admission.
        auto opened = openCredentialEnvelope(*material, credentialEnvelopeContext(bad, bad.candidates.front()),
            bad.candidates.front().encryptedConfiguration);
        expect(opened.opened(), "unable to open synthetic native IPC payload");
        ++bad.manifestVersion;
        auto payload = nlohmann::json::from_cbor(opened.plaintext->bytes());
        if (mutation == 0U) payload[2][3].push_back(nlohmann::json::array({4U,nlohmann::json::binary({192U,168U,0U,0U}),16U}));
        if (mutation == 1U) payload[1][2][0][2] = 24U;
        if (mutation == 2U) payload[2][2][1] = nlohmann::json::binary({127U,0U,0U,1U});
        auto rejectedEnvelope = sealCredentialEnvelope(material->identity, credentialEnvelopeContext(bad, bad.candidates.front()),
            SecretBytes(nlohmann::json::to_cbor(payload)));
        expect(rejectedEnvelope.sealed(), "native negative payload sealing failed");
        bad.candidates.front().encryptedConfiguration = std::move(*rejectedEnvelope.ciphertext);
        expect(agent.stageLocalKeys(std::move(bad)).error == LocalAgentError::Rejected,
            "privileged IPC admitted authenticated arbitrary native routes/interface/endpoint");
    }
    auto native = localStageRequest(material->identity, true, true);
    expect(agent.stageLocalKeys(std::move(native)).succeeded(), "valid native local WG was refused by privileged IPC");
    std::uint64_t revision = 44U;
    for (const std::string protocol : {"wg_adaptive", "amneziawg"}) {
        auto saved = savedWireGuardStageRequest(material->identity, protocol, revision);
        expect(agent.stageLocalKeys(std::move(saved)).succeeded(),
            "ordinary saved full-tunnel WG/AWG was refused by authenticated IPC");
        for (unsigned mutation = 1U; mutation <= 3U; ++mutation) {
            auto bad = savedWireGuardStageRequest(material->identity, protocol, revision + 1U, mutation);
            expect(agent.stageLocalKeys(std::move(bad)).error == LocalAgentError::Rejected,
                "saved WG/AWG admitted extra routes, operator roster or listener authority");
        }
        const auto savedStored = scope->stageJournal->load();
        expect(savedStored.loaded() && savedStored.record->request.localKeySource &&
            savedStored.record->request.manifestVersion == revision &&
            savedStored.record->request.candidates.front().protocol == protocol,
            "saved WG/AWG rejection replaced the valid durable source");
        ++revision;
    }
    serving.join();
    if (serverError) std::rethrow_exception(serverError);
    expect(std::ranges::all_of(served, [](const auto result) { return result == WindowsNamedPipeServerResult::Served; }),
        "local source IPC did not finish authenticated receipts");
    const auto nativeStored = scope->stageJournal->load();
    expect(nativeStored.loaded() && nativeStored.record->request.localKeySource &&
        nativeStored.record->request.candidates.front().protocol == "amneziawg",
        "saved AWG source was not durably acknowledged");
}

void retiredLegacyManagedStageAdmitsLocalKeysWithoutRenewingRollbackFloor()
{
    using namespace devour::agent;
    TemporaryDirectory temporary;
    const auto identity = testIdentity();
    const std::string sid(identity.sid.begin(), identity.sid.end());
    auto generated = generateAgentEncryptionIdentity();
    expect(generated.loaded(), "retired local source identity fixture failed");
    auto material = std::make_shared<AgentEncryptionIdentityMaterial>(std::move(*generated.material));
    auto scope = std::make_shared<WindowsClientUserScope>();
    scope->scopeDigest = windowsUserScopeDigest(sid);
    scope->principalDigest = windowsUserPrincipalDigest(sid);
    scope->identity = material;
    scope->clock = std::make_shared<SystemProfileValidityClock>();
    const auto stageJournal = std::make_shared<WindowsStageProfileJournal>(temporary.path() / "stage");
    scope->stageJournal = stageJournal;
    const auto legacy = stageRequest(material->identity);
    const auto legacyBytes = devour::tests::legacyStageJournal(devour::tests::legacyStagePayload(legacy),
        stageProfileIdempotencyKey(legacy), StageProfileJournalPhase::Acknowledged, LocalAgentError::None);
    expect(devour::profile::storage::atomicWriteFile(stageJournal->journalPath(), legacyBytes) ==
        devour::profile::storage::AtomicWriteError::None, "retired managed IPC fixture write failed");
    const auto retired = scope->stageJournal->load();
    expect(retired.loaded() && retired.record->legacyRetired, "legacy IPC fixture was not retired");
    const WindowsClientUserPolicy policy{.allowedSids = {sid}, .knownSids = {sid}, .legacySid = sid, .epoch = 100U};
    auto router = std::make_shared<WindowsClientUserScopeRouter>(temporary.path(), [policy] { return std::optional{policy}; },
        [scope](const WindowsClientUserPolicy&, const std::string&) { return scope; });
    const auto pipeName = uniquePipeName();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes, .supportedProtocols = {"wg_adaptive", "trojan"}},
        .stageJournal = scope->stageJournal, .acceptTimeout = std::chrono::seconds{5},
        .validityClock = scope->clock, .userScopes = router, .sharedEncryptionIdentity = material});
    std::array<WindowsNamedPipeServerResult, 5U> served{};
    std::exception_ptr serverError;
    std::jthread serving([&] {
        try { for (auto& result : served) result = server.serveOne(); }
        catch (...) { serverError = std::current_exception(); }
    });
    auto agent = client(pipeName, identity, identity.clientHash);
    expect(agent.stageProfile(stageRequest(material->identity)).error == LocalAgentError::ProfileExpired,
        "retired managed source lost its renewal restriction");
    auto local = localStageRequest(material->identity);
    auto replay = cloneStageRequest(local);
    expect(agent.stageLocalKeys(std::move(local)).succeeded(),
        "retired managed source blocked authenticated local keys without validity");
    expect(agent.stageLocalKeys(std::move(replay)).succeeded(), "local stage replay was blocked by retired managed floor");
    expect(!agent.stageProfile(stageRequest(material->identity, 1U, 41U)).succeeded() &&
        !agent.stageProfile(stageRequest(material->identity)).succeeded(),
        "local selection bypassed the retired managed rollback floor");
    serving.join();
    if (serverError) std::rethrow_exception(serverError);
    expect(std::ranges::all_of(served, [](const auto result) { return result == WindowsNamedPipeServerResult::Served; }),
        "retired local source IPC did not finish authenticated receipts");
    const auto current = scope->stageJournal->load();
    const auto floor = scope->stageJournal->loadManagedFloor();
    expect(current.loaded() && current.record->request.localKeySource &&
        current.record->phase == StageProfileJournalPhase::Acknowledged &&
        floor.loaded() && floor.record->legacyRetired &&
        floor.record->request.manifestVersion == retired.record->request.manifestVersion &&
        floor.record->payloadDigest == retired.record->payloadDigest &&
        floor.record->idempotencyKey == retired.record->idempotencyKey,
        "local admission or managed rollback attempt replaced the retired subscription floor");
}

void startupPolicyBaselineUsesRealPipeAndNumericDiagnostics()
{
    using namespace devour::agent;
    struct DelayedLegacyScopes final : IWindowsClientUserScopes {
        WindowsClientUserPolicy snapshot;
        std::shared_ptr<const WindowsClientUserScope> scope;
        std::atomic<unsigned> evaluations{0U};
        mutable std::atomic<unsigned> requestEvaluations{0U};
        std::optional<WindowsClientUserPolicy> policy() override {
            ++evaluations;
            ++requestEvaluations;
            std::this_thread::sleep_for(std::chrono::milliseconds{30});
            return snapshot;
        }
        bool current(const AuthenticatedDiagnosticActor&) override { return policy().has_value(); }
        std::shared_ptr<const WindowsClientUserScope> resolve(const AuthenticatedDiagnosticActor& actor) override {
            if (!policy() || !current(actor)) return {};
            return scope;
        }
        bool allScopesSane() override { return true; }
        std::uint64_t requestPolicyEvaluationCount() const override { return requestEvaluations.exchange(0U); }
    };
    TemporaryDirectory temporary;
    const auto identity = testIdentity();
    auto generated = generateAgentEncryptionIdentity();
    expect(generated.loaded(), "startup timing identity fixture failed");
    auto material = std::make_shared<AgentEncryptionIdentityMaterial>(std::move(*generated.material));
    auto scope = std::make_shared<WindowsClientUserScope>();
    scope->scopeDigest = "synthetic-startup-timing-scope";
    scope->identity = material;
    scope->clock = std::make_shared<SystemProfileValidityClock>();
    scope->stageJournal = std::make_shared<WindowsStageProfileJournal>(temporary.path() / "stage");
    auto scopes = std::make_shared<DelayedLegacyScopes>();
    scopes->scope = scope;
    const std::string sid(identity.sid.begin(), identity.sid.end());
    scopes->snapshot = {.allowedSids = {sid}, .knownSids = {sid}, .legacySid = sid, .epoch = 1U};
    struct StopDiagnostics { ~StopDiagnostics() { devour::diagnostics::stop(); } } stopDiagnostics;
    devour::diagnostics::stop();
    const auto directory = temporary.path() / "diagnostics";
    expect(devour::diagnostics::start({.directory = directory, .role = devour::diagnostics::Role::Agent}),
        "startup timing diagnostics failed to start");
    const auto pipeName = uniquePipeName();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes, .supportedProtocols = {"wg_adaptive"}},
        .stageJournal = scope->stageJournal, .acceptTimeout = std::chrono::seconds{5},
        .validityClock = scope->clock, .userScopes = scopes, .sharedEncryptionIdentity = material});
    std::array<WindowsNamedPipeServerResult, 3U> served{};
    std::exception_ptr serverError;
    const auto started = std::chrono::steady_clock::now();
    std::jthread serving([&] {
        try { for (auto& result : served) result = server.serveOne(); }
        catch (...) { serverError = std::current_exception(); }
    });
    auto agent = client(pipeName, identity, identity.clientHash);
    const auto capabilities = agent.capabilities();
    const auto encryption = agent.encryptionIdentity();
    const auto stage = agent.stageProfile(stageRequest(material->identity));
    serving.join();
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started).count();
    if (serverError) std::rethrow_exception(serverError);
    expect(capabilities.available && encryption.succeeded() && stage.succeeded() &&
        std::ranges::all_of(served, [](const auto result) { return result == WindowsNamedPipeServerResult::Served; }),
        "startup baseline did not complete authenticated capabilities/identity/stage");
    expect(scopes->evaluations == 30U, "legacy startup baseline no longer reproduces ten evaluations per IPC");
    devour::diagnostics::stop();
    std::ifstream input(directory / "diagnostic-current.jsonl", std::ios::binary);
    expect(static_cast<bool>(input), "startup request diagnostics are missing");
    unsigned requests = 0U;
    std::string line;
    while (std::getline(input, line)) {
        const auto record = nlohmann::json::parse(line);
        if (record.at("event") != "agent_request_result") continue;
        const auto& fields = record.at("fields");
        expect(fields.at("user_policy_evaluations") == 10U &&
            fields.at("error") == static_cast<unsigned>(WindowsNamedPipeServerResult::Served) &&
            fields.at("duration_milliseconds").is_number_unsigned(),
            "startup request elapsed/result/evaluation diagnostics are incomplete");
        for (const auto& [field, value] : fields.items()) {
            static_cast<void>(field);
            expect(value.is_number_unsigned(), "request diagnostics contain a nonnumeric field");
        }
        ++requests;
    }
    expect(requests == served.size(), "not every serveOne request emitted timing diagnostics");
    std::cout << "[TIMING] startup_policy_baseline requests=3 evaluations=" << scopes->evaluations.load()
              << " predicate_delay_ms=30 elapsed_ms=" << elapsed << '\n';
}

void startupPolicySnapshotIsCountedAndRevocationDeniesTheNextPipeRequest()
{
    using namespace devour::agent;
    // A pipe DACL may have been created just before the policy changed. Keep
    // that grammar deliberately stale; every admission uses the real router.
    struct StaleAclScopes final : IWindowsClientUserScopes {
        std::shared_ptr<WindowsClientUserScopeRouter> router;
        WindowsClientUserPolicy pipeSnapshot;
        std::optional<WindowsClientUserPolicy> pipePolicy() override { return pipeSnapshot; }
        std::shared_ptr<void> beginRequest() override { return router->beginRequest(); }
        void revalidateRequest() override { router->revalidateRequest(); }
        std::uint64_t requestPolicyEvaluationCount() const override { return router->requestPolicyEvaluationCount(); }
        std::optional<WindowsClientUserPolicy> policy() override { return router->policy(); }
        bool current(const AuthenticatedDiagnosticActor& actor) override { return router->current(actor); }
        std::shared_ptr<const WindowsClientUserScope> resolve(const AuthenticatedDiagnosticActor& actor) override {
            return router->resolve(actor);
        }
        bool allScopesSane() override { return true; }
    };
    TemporaryDirectory temporary;
    const auto identity = testIdentity();
    const std::string sid(identity.sid.begin(), identity.sid.end());
    const std::string replacementSid = "S-1-5-21-111-222-333-1002";
    const WindowsClientUserPolicy initial{.allowedSids = {sid}, .knownSids = {sid, replacementSid},
        .legacySid = sid, .epoch = 100U};
    const WindowsClientUserPolicy changed{.allowedSids = {replacementSid}, .knownSids = {sid, replacementSid},
        .legacySid = sid, .epoch = 101U};
    expect(validWindowsClientUserPolicy(initial) && validWindowsClientUserPolicy(changed),
        "startup snapshot policy fixtures are invalid");
    auto generated = generateAgentEncryptionIdentity();
    expect(generated.loaded(), "startup snapshot identity fixture failed");
    auto material = std::make_shared<AgentEncryptionIdentityMaterial>(std::move(*generated.material));
    auto scope = std::make_shared<WindowsClientUserScope>();
    scope->scopeDigest = windowsUserScopeDigest(sid);
    scope->principalDigest = windowsUserPrincipalDigest(sid);
    scope->identity = material;
    scope->clock = std::make_shared<SystemProfileValidityClock>();
    scope->stageJournal = std::make_shared<WindowsStageProfileJournal>(temporary.path() / "stage");
    std::atomic<bool> revoked{false};
    std::atomic<unsigned> evaluations{0U};
    auto router = std::make_shared<WindowsClientUserScopeRouter>(temporary.path(), [&]() {
        ++evaluations;
        std::this_thread::sleep_for(std::chrono::milliseconds{30});
        return std::optional<WindowsClientUserPolicy>{revoked.load() ? changed : initial};
    }, [&](const WindowsClientUserPolicy&, const std::string& selected) -> std::shared_ptr<const WindowsClientUserScope> {
        return selected == sid ? scope : nullptr;
    });
    auto scopes = std::make_shared<StaleAclScopes>();
    scopes->router = router;
    scopes->pipeSnapshot = initial;
    struct StopDiagnostics { ~StopDiagnostics() { devour::diagnostics::stop(); } } stopDiagnostics;
    devour::diagnostics::stop();
    const auto directory = temporary.path() / "diagnostics";
    expect(devour::diagnostics::start({.directory = directory, .role = devour::diagnostics::Role::Agent}),
        "startup snapshot diagnostics failed to start");
    const auto pipeName = uniquePipeName();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes, .supportedProtocols = {"wg_adaptive"}},
        .stageJournal = scope->stageJournal, .acceptTimeout = std::chrono::seconds{5},
        .validityClock = scope->clock, .userScopes = scopes, .sharedEncryptionIdentity = material});
    std::array<WindowsNamedPipeServerResult, 3U> served{};
    std::exception_ptr serverError;
    const auto started = std::chrono::steady_clock::now();
    std::jthread serving([&] {
        try { for (auto& result : served) result = server.serveOne(); }
        catch (...) { serverError = std::current_exception(); }
    });
    auto agent = client(pipeName, identity, identity.clientHash);
    const auto capabilities = agent.capabilities();
    const auto encryption = agent.encryptionIdentity();
    const auto stage = agent.stageProfile(stageRequest(material->identity));
    serving.join();
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - started).count();
    const auto startupEvaluations = evaluations.load();
    if (serverError) std::rethrow_exception(serverError);
    expect(capabilities.available && encryption.succeeded() && stage.succeeded() &&
        std::ranges::all_of(served, [](const auto result) { return result == WindowsNamedPipeServerResult::Served; }),
        "startup snapshot did not complete authenticated capabilities/identity/stage");
    expect(startupEvaluations == 7U,
        "read IPC repeated policy evaluation or mutation commit/ACK checks disappeared");

    revoked = true;
    auto denied = WindowsNamedPipeServerResult::IoFailure;
    std::jthread denying([&] { denied = server.serveOne(); });
    const auto revokedCapabilities = agent.capabilities();
    denying.join();
    expect(!revokedCapabilities.available && denied == WindowsNamedPipeServerResult::Unauthorized &&
        evaluations == startupEvaluations + 1U,
        "revoked user was admitted by the next request through an old pipe DACL");
    devour::diagnostics::stop();
    std::ifstream input(directory / "diagnostic-current.jsonl", std::ios::binary);
    expect(static_cast<bool>(input), "startup snapshot diagnostics are missing");
    std::vector<unsigned> counts;
    std::string line;
    while (std::getline(input, line)) {
        const auto record = nlohmann::json::parse(line);
        if (record.at("event") != "agent_request_result") continue;
        counts.push_back(record.at("fields").at("user_policy_evaluations").get<unsigned>());
    }
    // Keep fast successful reads in the measured population. Both reads
    // still evaluate policy once; stage commit/ACK and refusal stay fresh.
    expect(counts == std::vector<unsigned>{1U, 1U, 5U, 1U},
        "actual router did not reuse read snapshots or revalidate mutation/next-request policy");

    // A read request retains its admitted snapshot. An explicit commit check
    // must discard it and reject the actor under the replacement epoch/SID.
    const auto actor = captureAuthenticatedDiagnosticActor(GetCurrentProcessId(), identity.sid,
        identity.clientHash, initial.epoch);
    expect(actor.has_value(), "startup snapshot revalidation actor fixture failed");
    revoked = false;
    {
        const auto request = router->beginRequest();
        expect(router->current(*actor) && router->requestPolicyEvaluationCount() == 1U,
            "router did not create exactly one policy snapshot");
        revoked = true;
        expect(router->current(*actor) && router->requestPolicyEvaluationCount() == 1U,
            "read checks evaluated policy twice within one request");
        router->revalidateRequest();
        expect(!router->current(*actor) && router->requestPolicyEvaluationCount() == 2U,
            "explicit commit revalidation retained revoked authorization");
    }
    std::cout << "[TIMING] startup_policy_snapshot requests=3 evaluations=" << startupEvaluations
              << " predicate_delay_ms=30 elapsed_ms=" << elapsed
              << " read_evaluations=1,1 stage_evaluations=5 next_request_revoked=1\n";
}

void authenticatedCrossProcessRoundTrip()
{
    TemporaryDirectory temporary;
    const TestIdentity identity = testIdentity();
    const std::wstring pipeName = uniquePipeName();
    ChildProcess server(
        L"happy",
        pipeName,
        identity.sid,
        identity.clientHash,
        8U,
        temporary.path());
    auto agent = client(
        pipeName, identity, identity.serverHash);

    const auto capabilities = agent.capabilities();
    expect(
        capabilities.available && capabilities.admissionError==LocalAgentError::None,
        "agent unavailable, client error " +
            std::to_string(
                static_cast<int>(agent.lastError())));
    expect(
        capabilities.protocolVersion ==
            LocalAgentProtocolVersion,
        "protocol version changed");
    expect(
        capabilities.maximumRequestBytes ==
            MaximumAgentRequestBytes,
        "request bound changed");
    expect(
        capabilities.supportedProtocols ==
            std::vector<std::string>{"wg_adaptive"},
        "capability changed");

    const auto encryptionIdentity =
        agent.encryptionIdentity();
    expect(
        encryptionIdentity.succeeded() &&
            devour::agent::isValidAgentEncryptionIdentity(
                *encryptionIdentity.identity),
        "agent encryption identity unavailable, client error " +
            std::to_string(
                static_cast<int>(agent.lastError())));

    auto firstStage =
        stageRequest(*encryptionIdentity.identity);
    auto replayStage = cloneStageRequest(firstStage);
    expect(
        agent.stageProfile(std::move(firstStage)).succeeded(),
        "stage request failed");
    expect(
        agent.stageProfile(std::move(replayStage)).succeeded(),
        "idempotent stage replay failed");
    expect(
        agent.stageProfile(stageRequest(
            *encryptionIdentity.identity, 9U)).error ==
            LocalAgentError::InvalidRequest,
        "idempotency conflict was accepted");

    auto tampered = stageRequest(
        *encryptionIdentity.identity, 1U, 43U);
    std::vector<std::uint8_t> tamperedBytes(
        tampered.candidates.front()
            .encryptedConfiguration.bytes().begin(),
        tampered.candidates.front()
            .encryptedConfiguration.bytes().end());
    tamperedBytes.back() ^= 0x01U;
    tampered.candidates.front().encryptedConfiguration =
        SecretBytes(std::move(tamperedBytes));
    expect(
        agent.stageProfile(std::move(tampered)).error ==
            LocalAgentError::Rejected,
        "tampered credential envelope was accepted");

    auto mismatchedRecipient = stageRequest(
        *encryptionIdentity.identity, 1U, 44U);
    for (auto& candidate : mismatchedRecipient.candidates) {
        candidate.recipientKeyId =
            "x25519-00000000000000000000000000000000000000000000000000000000";
    }
    expect(
        agent.stageProfile(
            std::move(mismatchedRecipient)).error ==
            LocalAgentError::Rejected,
        "wrong credential recipient was accepted");
    auto invalidConfiguration = stageRequest(
        *encryptionIdentity.identity, 1U, 45U, false);
    expect(
        agent.stageProfile(
            std::move(invalidConfiguration)).error ==
            LocalAgentError::Rejected,
        "authenticated malformed protocol configuration was accepted");
    const DWORD serverExit = server.wait();
    expect(
        serverExit == 0U,
        "test agent rejected round trip: " +
            std::to_string(serverExit));
}

void sessionCommandsCrossProcessAndAcknowledgeDurably()
{
    TemporaryDirectory temporary;
    const TestIdentity identity = testIdentity();
    const std::wstring pipeName = uniquePipeName();
    ChildProcess server(
        L"session",
        pipeName,
        identity.sid,
        identity.clientHash,
        13U,
        temporary.path());
    auto agent = client(
        pipeName, identity, identity.serverHash);

    const auto capabilities = agent.capabilities();
    expect(
        capabilities.available &&
            capabilities.sessionCommandsAvailable &&
            capabilities.healthCommandAvailable,
        "session commands unavailable");
    const auto encryptionIdentity =
        agent.encryptionIdentity();
    expect(
        encryptionIdentity.succeeded(),
        "session identity unavailable");
    auto staged =
        stageRequest(*encryptionIdentity.identity);
    const LocalAgentSessionSelection selected{
        .profileId = staged.profileId,
        .deviceId = staged.deviceId,
        .manifestVersion = staged.manifestVersion,
        .candidateId = staged.candidates.front().id,
    };
    expect(
        agent.stageProfile(std::move(staged)).succeeded(),
        "session profile stage failed");

    constexpr std::string_view ConnectKey =
        "connect-session:"
        "44444444-4444-4444-8444-444444444444";
    const auto connected = agent.connectSession(
        selected, std::string(ConnectKey));
    expect(
        connected.succeeded() &&
            connected.state ==
                LocalAgentConnectionState::Connected &&
            connected.selection ==
                std::optional<LocalAgentSessionSelection>{
                    selected},
        "cross-process connect changed state");
    constexpr std::string_view ReleaseKey =
        "release-protection:77777777-7777-4777-8777-777777777777";
    const auto activeRelease = agent.releaseProtection(std::string(ReleaseKey));
    expect(activeRelease.error == LocalAgentError::Rejected,
        "cross-process active protection release was not cleanly rejected");
    const auto online = agent.sessionStatus();
    expect(
        online.succeeded() &&
            online.state ==
                LocalAgentConnectionState::Connected &&
            online.selection ==
                std::optional<LocalAgentSessionSelection>{
                    selected},
        "cross-process status lost selection");
    const auto health = agent.sessionHealth();
    expect(
        health.succeeded() &&
            health.snapshot->selection == selected &&
            health.snapshot->engineHealthy &&
            health.snapshot->nativeAuthenticated &&
            health.snapshot->rxObserved &&
            health.snapshot->dnsHealthy &&
            health.snapshot->egressProbeHealthy &&
            !health.snapshot->hardFailure &&
            health.snapshot->rxBytes == 1024U &&
            health.snapshot->txBytes == 512U,
        "cross-process health changed or lost exact probe evidence");
    const auto route = agent.tunnelRoute();
    expect(route.succeeded() && route.route->selection == selected && route.route->interfaceId == 7U &&
        route.route->sourceAddresses == std::vector<std::string>{"10.7.0.2", "fd00::2"} &&
        route.route->dnsServers == std::vector<std::string>{"10.7.0.1", "fd00::1"},
        "cross-process route lost exact active interface/source/DNS evidence");

    constexpr std::string_view DisconnectKey =
        "disconnect-session:"
        "55555555-5555-4555-8555-555555555555";
    const auto disconnected = agent.disconnectSession(
        std::string(DisconnectKey));
    expect(
        disconnected.succeeded() &&
            disconnected.state ==
                LocalAgentConnectionState::Disconnected &&
            !disconnected.selection.has_value(),
        "cross-process disconnect changed state");
    const auto offline = agent.sessionStatus();
    expect(
        offline.succeeded() &&
            offline.state ==
                LocalAgentConnectionState::Disconnected &&
            !offline.selection.has_value(),
        "cross-process offline status changed");
    expect(agent.tunnelRoute().error == LocalAgentError::Unavailable,
        "disconnected agent returned a stale tunnel route");
    const auto released = agent.releaseProtection(std::string(ReleaseKey));
    expect(released.succeeded() &&
        released.state == LocalAgentConnectionState::Disconnected &&
        !released.selection.has_value() &&
        agent.releaseProtection(std::string(ReleaseKey)).succeeded(),
        "explicit protection release or its idempotent receipt failed");
    expect(
        server.wait() == 0U,
        "session helper rejected IPC flow");

    devour::agent::WindowsWireGuardSessionJournal journal(
        temporary.path());
    const auto durable = journal.load();
    expect(
        durable.loaded() &&
            durable.record->idempotencyKey ==
                ReleaseKey &&
            durable.record->phase ==
                devour::agent::
                    WindowsWireGuardSessionJournalPhase::
                        Acknowledged &&
            durable.record->state ==
                LocalAgentConnectionState::Disconnected,
        "acknowledgement receipt preceded durable state");
}

void wrongServerImageIsRejectedBeforeHandshake()
{
    TemporaryDirectory temporary;
    const TestIdentity identity = testIdentity();
    const std::wstring pipeName = uniquePipeName();
    ChildProcess server(
        L"invalid-handshake",
        pipeName,
        identity.sid,
        identity.clientHash,
        1U,
        temporary.path());
    auto agent = client(
        pipeName,
        identity,
        differentHash(identity.serverHash));

    const auto capabilities=agent.capabilities();
    expect(
        !capabilities.available && capabilities.admissionError==LocalAgentError::AuthenticationRequired,
        "wrong server image was trusted");
    expect(
        server.wait() == 0U,
        "server did not observe pre-handshake rejection");
}

void wrongClientImageIsRejectedBeforeHandshake()
{
    TemporaryDirectory temporary;
    const TestIdentity identity = testIdentity();
    const std::wstring pipeName = uniquePipeName();
    ChildProcess server(
        L"unauthorized",
        pipeName,
        identity.sid,
        differentHash(identity.clientHash),
        1U,
        temporary.path());
    auto agent = client(
        pipeName, identity, identity.serverHash);

    const auto capabilities=agent.capabilities();
    expect(
        !capabilities.available && capabilities.admissionError==LocalAgentError::InvalidRequest,
        "unauthorized client reached handshake");
    expect(
        server.wait() == 0U,
        "server did not reject client identity");
}

void recoveryScenario(const bool initiallyApplied)
{
    TemporaryDirectory temporary;
    devour::agent::WindowsDpapiAgentEncryptionIdentityStore
        identityStore(temporary.path());
    auto material = identityStore.loadOrCreate();
    expect(
        material.loaded(),
        "unable to create persistent recovery identity");
    const auto publicIdentity = material.material->identity;
    auto staged = stageRequest(publicIdentity, 1U, 42U);
    const auto digest =
        devour::agent::stageProfilePayloadDigest(staged);
    expect(
        digest.has_value(),
        "unable to digest recovery stage");
    const std::string idempotencyKey =
        devour::agent::stageProfileIdempotencyKey(staged);
    devour::agent::WindowsStageProfileJournal journal(
        temporary.path());
    expect(
        journal.prepare(
            idempotencyKey, *digest, staged) ==
            devour::agent::StageProfileJournalError::None,
        "unable to prepare recovery journal");
    if (initiallyApplied) {
        expect(
            journal.markApplied(
                idempotencyKey,
                *digest,
                LocalAgentError::None) ==
                devour::agent::
                    StageProfileJournalError::None,
            "unable to seed applied recovery state");
    }

    const TestIdentity processIdentity = testIdentity();
    const std::wstring pipeName = uniquePipeName();
    ChildProcess server(
        L"happy",
        pipeName,
        processIdentity.sid,
        processIdentity.clientHash,
        3U,
        temporary.path());
    auto agent = client(
        pipeName,
        processIdentity,
        processIdentity.serverHash);
    expect(
        agent.capabilities().available,
        "restarted agent unavailable, client error " +
            std::to_string(
                static_cast<int>(agent.lastError())));
    const auto restartedIdentity =
        agent.encryptionIdentity();
    expect(
        restartedIdentity.succeeded() &&
            restartedIdentity.identity->keyId ==
                publicIdentity.keyId &&
            restartedIdentity.identity->publicKey ==
                publicIdentity.publicKey,
        "restarted agent rotated identity");
    expect(
        agent.stageProfile(std::move(staged)).succeeded(),
        "restarted agent did not replay stage success");
    expect(
        server.wait() == 0U,
        "restarted agent failed recovery scenario");

    const auto recovered = journal.load();
    expect(
        recovered.loaded() &&
            recovered.record->phase ==
                devour::agent::
                    StageProfileJournalPhase::
                        Acknowledged &&
            recovered.record->result ==
                LocalAgentError::None,
        "client acknowledgement was not durable");
}

void preparedAndAppliedTransactionsRecoverAfterRestart()
{
    recoveryScenario(false);
    recoveryScenario(true);
}

void restartedClientReplaysStoredProbeWithoutReplacingAuthority()
{
    using namespace devour::agent;
    TemporaryDirectory temporary;
    WindowsDpapiAgentEncryptionIdentityStore identityStore(temporary.path());
    auto material = identityStore.loadOrCreate();
    expect(material.loaded(), "probe replay identity fixture failed");
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    ChildProcess server(L"happy", pipeName, identity.sid, identity.clientHash, 6U, temporary.path());
    auto staged = [&] {
        auto originalClient = client(pipeName, identity, identity.serverHash);
        const auto capabilities = originalClient.capabilities();
        expect(capabilities.available && capabilities.profileBootId && capabilities.profileBootElapsedMilliseconds,
            "probe replay authenticated clock challenge missing");
        const auto now = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
        const AgentProfileValidity bounds{.issuedAtUnixSeconds = now - 1U, .refreshAfterUnixSeconds = now + 100U,
            .notBeforeUnixSeconds = now - 1U, .offlineUsableUntilUnixSeconds = now + 300U,
            .continueExistingUntilUnixSeconds = now + 600U, .notAfterUnixSeconds = now + 900U,
            .epoch = 7U, .bootSessionId = *capabilities.profileBootId,
            .bootElapsedMilliseconds = *capabilities.profileBootElapsedMilliseconds};
        auto value = stageRequest(material.material->identity, 1U, 530U, true, bounds);
        value.operatorEgressProbe = OperatorEgressProbe{.origin = "https://probe-a.example"};
        expect(originalClient.stageProfile(cloneStageRequest(value)).succeeded(), "initial probe A stage failed");
        return value;
    }();
    const auto digest = stageProfilePayloadDigest(staged);
    WindowsStageProfileJournal journal(temporary.path());
    const auto original = journal.load();

    auto restartedClient = client(pipeName, identity, identity.serverHash);
    auto changedProbe = cloneStageRequest(staged);
    changedProbe.operatorEgressProbe = OperatorEgressProbe{.origin = "https://probe-b.example",
        .leafSha256 = std::string(64U, 'a'), .spkiSha256 = std::string(64U, 'b')};
    const auto withProbeB = restartedClient.stageProfile(std::move(changedProbe));
    auto noProbe = cloneStageRequest(staged);
    noProbe.operatorEgressProbe.reset();
    const auto withoutProbe = restartedClient.stageProfile(std::move(noProbe));
    auto changedCiphertext = cloneStageRequest(staged);
    auto bytes = changedCiphertext.candidates.front().encryptedConfiguration.bytes();
    std::vector<std::uint8_t> corrupted(bytes.begin(), bytes.end());
    corrupted.back() ^= 1U;
    changedCiphertext.candidates.front().encryptedConfiguration = SecretBytes(std::move(corrupted));
    const auto ciphertextResult = restartedClient.stageProfile(std::move(changedCiphertext));
    auto changedValidity = cloneStageRequest(staged);
    ++changedValidity.validity->notAfterUnixSeconds;
    const auto validityResult = restartedClient.stageProfile(std::move(changedValidity));
    expect(server.wait() == 0U, "probe replay child server failed");
    const auto replayed = journal.load();
    expect(withProbeB.succeeded() && withoutProbe.succeeded(), "restarted client could not reuse durable probe A");
    expect(ciphertextResult.error == LocalAgentError::InvalidRequest && validityResult.error == LocalAgentError::InvalidRequest,
        "probe replay admitted changed ciphertext or signed validity");
    expect(digest && original.loaded() && replayed.loaded() &&
        replayed.record->request.operatorEgressProbe == staged.operatorEgressProbe &&
        replayed.record->payloadDigest == *digest && replayed.record->idempotencyKey == original.record->idempotencyKey &&
        replayed.record->phase == StageProfileJournalPhase::Acknowledged && replayed.record->result == LocalAgentError::None &&
        replayed.record->request.validity == staged.validity,
        "probe replay replaced the durable hint, digest, receipt or validity");
}

void stageRefusalsHaveFixedNumericDiagnosticStages()
{
    using namespace devour::agent;
    TemporaryDirectory temporary;
    struct StopDiagnostics { ~StopDiagnostics() { devour::diagnostics::stop(); } } stopDiagnostics;
    devour::diagnostics::stop();
    const auto directory = temporary.path() / "diagnostics";
    expect(devour::diagnostics::start({.directory = directory, .role = devour::diagnostics::Role::Agent}),
        "stage refusal diagnostics did not start");
    auto generated = generateAgentEncryptionIdentity();
    expect(generated.loaded(), "stage refusal identity fixture failed");
    const auto staged = stageRequest(generated.material->identity, 1U, 530U);
    auto rollback = stageRequest(generated.material->identity, 1U, 529U);
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes, .supportedProtocols = {"wg_adaptive"}},
        .encryptionIdentityMaterial = std::move(*generated.material),
        .stageJournal = std::make_shared<WindowsStageProfileJournal>(temporary.path()),
        .acceptTimeout = std::chrono::seconds{5}});
    bool served = true;
    std::jthread serving([&] {
        try {
            for (unsigned request = 0U; request < 3U; ++request)
                if (server.serveOne() != WindowsNamedPipeServerResult::Served) { served = false; break; }
        } catch (...) { served = false; }
    });
    auto agent = client(pipeName, identity, identity.clientHash);
    const auto initial = agent.stageProfile(cloneStageRequest(staged));
    auto changed = cloneStageRequest(staged);
    ++changed.connectGraceSeconds;
    const auto conflict = agent.stageProfile(std::move(changed));
    const auto older = agent.stageProfile(std::move(rollback));
    serving.join();
    expect(served && initial.succeeded() && conflict.error == LocalAgentError::InvalidRequest &&
        older.error == LocalAgentError::Rejected, "stage refusal diagnostic fixture dispatch failed");
    devour::diagnostics::stop();
    expect(!devour::diagnostics::status().writeFailed, "stage refusal diagnostic write failed");
    std::ifstream input(directory / "diagnostic-current.jsonl", std::ios::binary);
    expect(static_cast<bool>(input), "stage refusal diagnostic log missing");
    unsigned failures = 0U;
    std::string line;
    while (std::getline(input, line)) {
        const auto record = nlohmann::json::parse(line);
        const auto& fields = record.at("fields");
        if (!fields.contains("stage_profile_failure")) continue;
        expect(failures < 2U && record.at("event") == "agent_command_result" && fields.at("operation") == 3U &&
            fields.at("command") == static_cast<unsigned>(LocalAgentCommand::StageProfile) &&
            fields.at("stage_profile_failure") == (failures == 0U ? 7U : 18U) &&
            fields.at("error") == static_cast<unsigned>(failures == 0U
                ? LocalAgentError::InvalidRequest : LocalAgentError::Rejected),
            "stage refusal lost its fixed cause or broad error");
        for (const auto& [field, value] : fields.items()) {
            static_cast<void>(field);
            expect(value.is_number_unsigned(), "stage refusal leaked nonnumeric request data");
        }
        ++failures;
    }
    expect(failures == 2U, "stage refusal cause diagnostics incomplete");
}

void restartedUnacknowledgedStageAllowsOnlyStrictlyNewerSuccessor()
{
    using namespace devour::agent;
    for (const bool initiallyApplied : {false, true}) {
        TemporaryDirectory temporary;
        WindowsDpapiAgentEncryptionIdentityStore identityStore(temporary.path());
        auto material = identityStore.loadOrCreate();
        expect(material.loaded(), "successor recovery identity fixture failed");
        const auto publicIdentity = material.material->identity;
        const auto staged = stageRequest(publicIdentity, 1U, 207U);
        const auto digest = stageProfilePayloadDigest(staged);
        const auto key = stageProfileIdempotencyKey(staged);
        WindowsStageProfileJournal journal(temporary.path());
        expect(digest && journal.prepare(key, *digest, staged) == StageProfileJournalError::None &&
            (!initiallyApplied || journal.markApplied(key, *digest, LocalAgentError::None) ==
                StageProfileJournalError::None), "successor recovery journal fixture failed");

        // This is a separate agent process with no memory of the v207 ACK.
        // Exercise recovery before inspecting the unchanged rollback floor.
        const auto identity = testIdentity();
        const auto pipeName = uniquePipeName();
        ChildProcess server(L"happy", pipeName, identity.sid, identity.clientHash, 4U, temporary.path());
        auto agent = client(pipeName, identity, identity.serverHash);
        expect(agent.capabilities().available, "successor recovery agent unavailable");
        const auto restored = journal.load();
        expect(restored.loaded() && restored.record->phase == StageProfileJournalPhase::Applied &&
            restored.record->request.manifestVersion == 207U && restored.record->payloadDigest == *digest,
            "recovery prematurely acknowledged or replaced v207");

        const auto rollback = agent.stageProfile(stageRequest(publicIdentity, 1U, 206U));
        const auto afterRollback = journal.load();
        const auto conflictingPayload = agent.stageProfile(stageRequest(publicIdentity, 2U, 207U));
        const auto afterConflict = journal.load();
        const auto successor = agent.stageProfile(stageRequest(publicIdentity, 1U, 208U));
        const auto fresh = journal.load();
        expect(server.wait() == 0U, "successor recovery child agent failed");
        expect(rollback.error == LocalAgentError::Rejected &&
            conflictingPayload.error == LocalAgentError::InvalidRequest &&
            afterRollback.loaded() && afterConflict.loaded() &&
            afterRollback.record->phase == StageProfileJournalPhase::Applied &&
            afterConflict.record->phase == StageProfileJournalPhase::Applied &&
            afterRollback.record->idempotencyKey == key && afterConflict.record->idempotencyKey == key &&
            afterRollback.record->payloadDigest == *digest && afterConflict.record->payloadDigest == *digest,
            "restarted unacknowledged stage admitted rollback or same-version replacement");
        expect(successor.succeeded() && fresh.loaded() &&
            fresh.record->phase == StageProfileJournalPhase::Acknowledged &&
            fresh.record->result == LocalAgentError::None && fresh.record->request.manifestVersion == 208U,
            "restarted unacknowledged v207 permanently blocked v208");
    }
}

void postPrepareFailuresAreTerminalAndRetainSignedVersionFloor()
{
    using namespace devour::agent;
    enum class Failure {
        MarkApplied, Checkpoint, ClockUnavailable, ClockUntrusted, Expired,
        CheckpointClockUntrusted, CheckpointExpired,
    };
    struct FaultClock final : IProfileValidityClock {
        std::atomic<Failure> failure{Failure::MarkApplied};
        std::atomic<bool> armed{false};
        std::optional<ProfileValidityClockSample> sample() const noexcept override {
            auto observed = SystemProfileValidityClock{}.sample();
            if (!observed || !armed) return observed;
            if (failure == Failure::ClockUnavailable) return std::nullopt;
            if (failure == Failure::ClockUntrusted)
                observed->bootId.assign(64U, observed->bootId.front() == 'a' ? 'b' : 'a');
            if (failure == Failure::CheckpointClockUntrusted)
                observed->elapsedMilliseconds = 0U;
            if (failure == Failure::Expired || failure == Failure::CheckpointExpired) {
                observed->wallUnixSeconds += 1000U;
                observed->elapsedMilliseconds += 1000000U;
            }
            return observed;
        }
    };
    struct FaultJournal final : IStageProfileJournal {
        FaultJournal(const std::filesystem::path& root, std::shared_ptr<IProfileValidityClock> clock,
            std::shared_ptr<FaultClock> source, const Failure failure)
            : durable(root, std::move(clock)), source(std::move(source)), failure(failure) {}
        StageProfileJournalLoad load() override { return durable.load(); }
        StageProfileJournalError prepare(const std::string& key, const LocalAgentPayloadDigest& digest,
            const StageProfileRequest& request) override { return durable.prepare(key, digest, request); }
        StageProfileJournalError prepare(const std::string& key, const LocalAgentPayloadDigest& digest,
            const StageProfileRequest& request, const bool allowSupersession) override {
            return durable.prepare(key, digest, request, allowSupersession);
        }
        StageProfileJournalError abandon(const std::string& key, const LocalAgentPayloadDigest& digest,
            const LocalAgentError result) override {
            ++abandons;
            return durable.abandon(key, digest, result);
        }
        StageProfileJournalError markApplied(const std::string& key, const LocalAgentPayloadDigest& digest,
            const LocalAgentError result) override {
            if (inject && failure == Failure::MarkApplied) return StageProfileJournalError::StorageFailure;
            const auto applied = durable.markApplied(key, digest, result);
            if (applied == StageProfileJournalError::None && inject &&
                (failure == Failure::ClockUnavailable || failure == Failure::ClockUntrusted ||
                    failure == Failure::Expired))
                source->armed = true;
            return applied;
        }
        StageProfileJournalError markAcknowledged(const std::string& key,
            const LocalAgentPayloadDigest& digest) override { return durable.markAcknowledged(key, digest); }
        StageProfileJournalError invalidateValidity(const LocalAgentSessionSelection& selection,
            const LocalAgentSessionError result) override {
            ++invalidations;
            if (inject && (failure == Failure::ClockUntrusted || failure == Failure::Expired))
                return StageProfileJournalError::StorageFailure;
            return durable.invalidateValidity(selection, result);
        }
        StageProfileJournalError checkpointValidity(const LocalAgentSessionSelection& selection,
            const ProfileValidityClockSample& checkpoint) override {
            if (inject && failure == Failure::Checkpoint) return StageProfileJournalError::StorageFailure;
            // Let the handler's lease check succeed, then change the clock
            // inside the real journal's independently validated checkpoint.
            // No storage error is injected in these two race scenarios.
            if (inject && (failure == Failure::CheckpointClockUntrusted || failure == Failure::CheckpointExpired))
                source->armed = true;
            return durable.checkpointValidity(selection, checkpoint);
        }
        StageProfileJournalError revalidateClockFailure(const LocalAgentSessionSelection& selection,
            const ProfileValidityClockSample& checkpoint) override {
            return durable.revalidateClockFailure(selection, checkpoint);
        }
        WindowsStageProfileJournal durable;
        std::shared_ptr<FaultClock> source;
        Failure failure;
        std::atomic<bool> inject{true};
        std::atomic<unsigned> abandons{0U};
        std::atomic<unsigned> invalidations{0U};
    };
    for (const auto failure : {Failure::MarkApplied, Failure::Checkpoint, Failure::ClockUnavailable,
             Failure::ClockUntrusted, Failure::Expired, Failure::CheckpointClockUntrusted, Failure::CheckpointExpired}) {
        TemporaryDirectory temporary;
        auto generated = generateAgentEncryptionIdentity();
        expect(generated.loaded(), "post-prepare failure identity fixture failed");
        auto material = std::make_shared<AgentEncryptionIdentityMaterial>(std::move(*generated.material));
        auto source = std::make_shared<FaultClock>();
        source->failure = failure;
        auto clock = std::make_shared<AuthenticatedProfileValidityClock>(source, *material);
        const auto challenge = sampleProfileValidityCapabilities(*clock);
        const auto sampled = clock->sample();
        expect(challenge && sampled, "post-prepare failure authenticated clock fixture failed");
        const auto now = sampled->wallUnixSeconds;
        const AgentProfileValidity bounds{.issuedAtUnixSeconds = now - 1U, .refreshAfterUnixSeconds = now + 100U,
            .notBeforeUnixSeconds = now - 1U, .offlineUsableUntilUnixSeconds = now + 300U,
            .continueExistingUntilUnixSeconds = now + 600U, .notAfterUnixSeconds = now + 900U,
            .epoch = 7U, .bootSessionId = challenge->profileBootId,
            .bootElapsedMilliseconds = challenge->profileBootElapsedMilliseconds};
        const auto staged = stageRequest(material->identity, 1U, 207U, true, bounds);
        const auto digest = stageProfilePayloadDigest(staged);
        const auto key = stageProfileIdempotencyKey(staged);
        auto journal = std::make_shared<FaultJournal>(temporary.path(), clock, source, failure);
        const auto identity = testIdentity();
        const auto pipeName = uniquePipeName();
        WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
            .allowedClientImageSha256 = identity.clientHash,
            .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
                .maximumRequestBytes = MaximumAgentRequestBytes, .supportedProtocols = {"wg_adaptive"}},
            .stageJournal = journal, .validityClock = clock, .sharedEncryptionIdentity = material});
        bool served = true;
        std::jthread serving([&] {
            try {
                for (unsigned count = 0U; count != 3U; ++count)
                    if (server.serveOne() != WindowsNamedPipeServerResult::Served) served = false;
            } catch (...) { served = false; }
        });
        auto agent = client(pipeName, identity, identity.clientHash);
        const auto rejected = agent.stageProfile(cloneStageRequest(staged));
        const auto failed = journal->durable.load();
        journal->inject = false;
        source->armed = false;
        const auto rollback = agent.stageProfile(stageRequest(material->identity, 1U, 206U, true, bounds));
        const auto afterRollback = journal->durable.load();
        const auto successor = agent.stageProfile(stageRequest(material->identity, 1U, 208U, true, bounds));
        serving.join();
        const auto accepted = journal->durable.load();
        const auto context = " (failure=" + std::to_string(static_cast<unsigned>(failure)) + ")";
        expect(served && rejected.error == LocalAgentError::Rejected && digest && failed.loaded() &&
            failed.record->phase == StageProfileJournalPhase::Acknowledged &&
            failed.record->result != LocalAgentError::None && failed.record->idempotencyKey == key &&
            failed.record->payloadDigest == *digest && failed.record->request.validity == staged.validity &&
            failed.record->request.manifestVersion == 207U && failed.record->validityAnchor &&
            !failed.record->validityAcceptancePolicy && journal->abandons == 1U,
            "post-prepare failure left a nonterminal or altered signed journal" + context);
        expect(rollback.error == LocalAgentError::Rejected && afterRollback.loaded() &&
            afterRollback.record->idempotencyKey == key && afterRollback.record->payloadDigest == *digest &&
            afterRollback.record->phase == StageProfileJournalPhase::Acknowledged &&
            afterRollback.record->result == failed.record->result,
            "abandoned stage lost its rollback floor" + context);
        expect(successor.succeeded() && accepted.loaded() &&
            accepted.record->phase == StageProfileJournalPhase::Acknowledged &&
            accepted.record->result == LocalAgentError::None && accepted.record->request.manifestVersion == 208U &&
            accepted.record->request.validity == staged.validity,
            "post-prepare failure permanently blocked its higher successor" + context);
        expect(journal->invalidations ==
            (failure == Failure::ClockUntrusted || failure == Failure::Expired ? 1U : 0U),
            "post-prepare validity failure did not exercise the failing invalidation fallback" + context);
        if (failure == Failure::CheckpointClockUntrusted || failure == Failure::CheckpointExpired) {
            expect(failed.record->validityFailure == (failure == Failure::CheckpointClockUntrusted
                    ? LocalAgentSessionError::ClockUntrusted : LocalAgentSessionError::ProfileExpired),
                "real checkpoint race did not preserve its typed terminal validity failure" + context);
        }
    }
}

class FixedValidityClock final : public devour::agent::IProfileValidityClock {
public:
    explicit FixedValidityClock(devour::agent::ProfileValidityClockSample value)
        : value_(std::move(value)) {}

    [[nodiscard]] std::optional<devour::agent::ProfileValidityClockSample>
    sample() const noexcept override { return value_; }

private:
    devour::agent::ProfileValidityClockSample value_;
};

// Supplemental offline cohort: real WindowsNamedPipeAgentServer::handle with
// held update admission and fake actor/scope/control. The complete pipe suite
// still requires native child fixtures and retains its existing CTest guard.
struct UpdateDispatchScopes final : devour::agent::IWindowsClientUserScopes {
    devour::agent::AuthenticatedDiagnosticActor owner = devour::agent::DiagnosticActorTestFixture::make(1U, 1U);
    bool allowed{true};
    unsigned checks{0U};
    std::optional<devour::agent::WindowsClientUserPolicy> policy() override { return std::nullopt; }
    bool current(const devour::agent::AuthenticatedDiagnosticActor& actor) override {
        ++checks;
        return allowed && actor.authenticated() && actor.alive() && actor.hasProtectionScope() &&
            actor.principalKey() == owner.principalKey() && actor.logonKey() == owner.logonKey() &&
            actor.authorizationEpoch() == owner.authorizationEpoch();
    }
    std::shared_ptr<const devour::agent::WindowsClientUserScope> resolve(
        const devour::agent::AuthenticatedDiagnosticActor&) override { return {}; }
    bool allScopesSane() override { return true; }
};

struct UpdateDispatchControl final : devour::agent::IProtectionControl {
    devour::agent::AuthenticatedDiagnosticActor owner = devour::agent::DiagnosticActorTestFixture::make(1U, 1U);
    unsigned calls{0U};
    unsigned admitted{0U};
    devour::agent::protection::Generation captureGeneration() const noexcept override { return {}; }
    devour::agent::LocalAgentWireResponse handle(const devour::agent::AuthenticatedDiagnosticActor& actor,
        const devour::agent::LocalAgentWireRequest& request, const devour::agent::protection::Generation&,
        const std::function<devour::agent::LocalAgentWireResponse()>&) override {
        ++calls;
        if (!actor.authenticated() || !actor.alive() || !actor.hasProtectionScope() ||
            actor.principalKey() != owner.principalKey() || actor.logonKey() != owner.logonKey())
            return {.requestId = request.context.requestId, .error = LocalAgentError::AuthenticationRequired};
        ++admitted;
        return {.requestId = request.context.requestId};
    }
};

devour::agent::LocalAgentWireRequest updateDispatchRequest(const devour::agent::LocalAgentCommand command,
    const devour::agent::protection::ProtectionMode mode = devour::agent::protection::ProtectionMode::NoBlocking)
{
    using namespace devour::agent;
    const auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    LocalAgentWireRequest request{.command = command,
        .context = {.requestId = "11111111-1111-4111-8111-111111111111",
            .deadlineUnixMilliseconds = now + 10000,
            .idempotencyKey = "owner-stop:11111111-1111-4111-8111-111111111111"}};
    if (command == LocalAgentCommand::SetProtectionMode) request.protectionMutation = ProtectionMutation{.mode = mode};
    return request;
}

WindowsNamedPipeServerConfiguration updateDispatchConfiguration(
    const std::shared_ptr<UpdateDispatchScopes>& scopes, const std::shared_ptr<UpdateDispatchControl>& control,
    std::function<bool()> updateAllows)
{
    return {.pipeName = LR"(\\.\pipe\Devour.Unit.UpdateDispatchNeverOpened)",
        .allowedClientSid = L"S-1-5-18", .allowedClientImageSha256 = std::string(64U, 'a'),
        .capabilities = {.available = true, .protocolVersion = devour::agent::LocalAgentProtocolVersion,
            .maximumRequestBytes = devour::agent::MaximumAgentRequestBytes},
        .validityClock = std::make_shared<FixedValidityClock>(devour::agent::ProfileValidityClockSample{
            .wallUnixSeconds = 1000U, .elapsedMilliseconds = 1000U, .bootId = std::string(64U, 'b')}),
        .protectionControl = control, .updateAllowsMachineMutation = std::move(updateAllows), .userScopes = scopes};
}

void cleanupAndReadsNeverInvokeUpdateAdmission()
{
    using namespace devour::agent;
    const auto scopes = std::make_shared<UpdateDispatchScopes>();
    const auto control = std::make_shared<UpdateDispatchControl>();
    unsigned reads = 0U;
    WindowsNamedPipeAgentServer server(updateDispatchConfiguration(scopes, control, [&] { ++reads; return false; }));
    const std::array cleanup{LocalAgentCommand::ReleaseOwnedProtection, LocalAgentCommand::ReleaseProtection,
        LocalAgentCommand::DisconnectSession, LocalAgentCommand::SetProtectionMode,
        LocalAgentCommand::DisconnectOpenVpnLan, LocalAgentCommand::ReleaseOpenVpnLanProtection};
    for (const auto command : cleanup) {
        const auto before = control->admitted;
        const auto response = WindowsNamedPipeAgentServerTestFixture::dispatch(server, updateDispatchRequest(command), scopes->owner);
        expect(reads == 0U && control->admitted == before + 1U && response.error == LocalAgentError::None,
            "cleanup entered update I/O before protection admission; command=" + std::to_string(static_cast<unsigned>(command)));
    }
    const std::array readOnly{LocalAgentCommand::Capabilities, LocalAgentCommand::EncryptionIdentity,
        LocalAgentCommand::EgressProofCapabilities, LocalAgentCommand::SplitTunnelCapabilities,
        LocalAgentCommand::ApplicationSplitTunnelCapabilities, LocalAgentCommand::EgressHealth,
        LocalAgentCommand::StandbyHealthProof, LocalAgentCommand::SessionStatus, LocalAgentCommand::SessionHealth,
        LocalAgentCommand::CounterHealth, LocalAgentCommand::ExtensionCapabilities, LocalAgentCommand::StandbyHealth,
        LocalAgentCommand::ProtectionStatus, LocalAgentCommand::OpenVpnLanStatus, LocalAgentCommand::DropStandby};
    for (const auto command : readOnly) {
        (void)WindowsNamedPipeAgentServerTestFixture::dispatch(server, updateDispatchRequest(command), scopes->owner);
        expect(reads == 0U, "read/cleanup command entered update I/O; command=" + std::to_string(static_cast<unsigned>(command)));
    }
    std::cout << "R4_UPDATE_DISPATCH cleanup=" << cleanup.size() << " reads=" << readOnly.size()
              << " updateCallbacks=" << reads << '\n';
}

void heldUpdateAdmissionCannotDelayOwnerCleanup()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    // Each Stop gets its own held callback. A regression cannot deadlock this
    // fixture: release is unconditional before waiting for the dispatch result.
    for (const auto command : {LocalAgentCommand::ReleaseOwnedProtection, LocalAgentCommand::ReleaseProtection,
            LocalAgentCommand::DisconnectSession, LocalAgentCommand::SetProtectionMode,
            LocalAgentCommand::DisconnectOpenVpnLan, LocalAgentCommand::ReleaseOpenVpnLanProtection}) {
        const auto scopes = std::make_shared<UpdateDispatchScopes>();
        const auto control = std::make_shared<UpdateDispatchControl>();
        std::promise<void> release;
        const auto released = release.get_future().share();
        std::atomic<unsigned> reads{0U};
        WindowsNamedPipeAgentServer server(updateDispatchConfiguration(scopes, control, [&] {
            ++reads; released.wait(); return false;
        }));
        auto reply = std::async(std::launch::async, [&] {
            return WindowsNamedPipeAgentServerTestFixture::dispatch(server, updateDispatchRequest(command), scopes->owner);
        });
        const bool completedWithoutRead = reply.wait_for(200ms) == std::future_status::ready;
        release.set_value();
        const auto response = reply.get();
        expect(completedWithoutRead && reads == 0U && control->admitted == 1U && response.error == LocalAgentError::None,
            "held update I/O delayed owner cleanup; command=" + std::to_string(static_cast<unsigned>(command)));
    }
    std::cout << "R4_UPDATE_DISPATCH heldCallbacks=6 StopCompletedBeforeRelease=6\n";
}

void updateAdmissionStillGuardsMutationsAndActorOwnership()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    const auto scopes = std::make_shared<UpdateDispatchScopes>();
    const auto control = std::make_shared<UpdateDispatchControl>();
    unsigned reads = 0U;
    bool permit = false;
    WindowsNamedPipeAgentServer server(updateDispatchConfiguration(scopes, control, [&] { ++reads; return permit; }));
    const std::array mutations{LocalAgentCommand::ConnectSession, LocalAgentCommand::StageProfile,
        LocalAgentCommand::SetProtectionMode, LocalAgentCommand::PauseProtection, LocalAgentCommand::ResumeProtection,
        LocalAgentCommand::ReattachProtectionOwner, LocalAgentCommand::DisconnectProtected,
        LocalAgentCommand::ConnectOpenVpnLan, LocalAgentCommand::SetSplitTunnelPolicy};
    for (const auto command : mutations) {
        const auto before = reads;
        const auto response = WindowsNamedPipeAgentServerTestFixture::dispatch(server,
            updateDispatchRequest(command, protection::ProtectionMode::Strict), scopes->owner);
        expect(reads == before + 1U && response.error == LocalAgentError::CapabilityUnavailable && control->calls == 0U,
            "mutating command bypassed update refusal; command=" + std::to_string(static_cast<unsigned>(command)));
    }
    permit = true;
    const auto connect = WindowsNamedPipeAgentServerTestFixture::dispatch(server,
        updateDispatchRequest(LocalAgentCommand::ConnectSession), scopes->owner);
    expect(reads == mutations.size() + 1U && control->admitted == 1U && connect.error == LocalAgentError::None,
        "permitted mutation failed to reach protection admission after update check");
    const auto beforeReads = reads;
    const auto beforeControl = control->calls;
    for (const auto actor : {AuthenticatedDiagnosticActor{}, DiagnosticActorTestFixture::make(1U, 1U, 1U, false),
            DiagnosticActorTestFixture::make(2U, 1U), DiagnosticActorTestFixture::make(1U, 2U),
            DiagnosticActorTestFixture::make(1U, 1U, 2U)}) {
        const auto response = WindowsNamedPipeAgentServerTestFixture::dispatch(server,
            updateDispatchRequest(LocalAgentCommand::ReleaseOwnedProtection), actor);
        expect(response.error == LocalAgentError::AuthenticationRequired && reads == beforeReads && control->calls == beforeControl,
            "cleanup exemption bypassed current actor/scope admission");
    }
    // Current policy can remain valid for a different former owner. Keep the
    // separate coordinator owner check in the real dispatch chain as well.
    control->owner = DiagnosticActorTestFixture::make(2U, 1U);
    const auto foreign = WindowsNamedPipeAgentServerTestFixture::dispatch(server,
        updateDispatchRequest(LocalAgentCommand::ReleaseOwnedProtection), scopes->owner);
    expect(foreign.error == LocalAgentError::AuthenticationRequired && reads == beforeReads && control->admitted == 1U,
        "cleanup exemption bypassed coordinator owner admission");
    std::promise<void> release, entered;
    const auto released = release.get_future().share();
    auto gateEntered = entered.get_future();
    WindowsNamedPipeAgentServer held(updateDispatchConfiguration(scopes, control, [&] {
        entered.set_value(); released.wait(); return false;
    }));
    auto reply = std::async(std::launch::async, [&] {
        return WindowsNamedPipeAgentServerTestFixture::dispatch(held,
            updateDispatchRequest(LocalAgentCommand::ConnectSession), scopes->owner);
    });
    const bool reachedGate = gateEntered.wait_for(1s) == std::future_status::ready;
    const bool waitedForGate = reachedGate && reply.wait_for(20ms) != std::future_status::ready;
    release.set_value();
    const auto refused = reply.get();
    expect(reachedGate && waitedForGate && refused.error == LocalAgentError::CapabilityUnavailable,
        "mutating command stopped waiting for update admission");
    std::cout << "R4_UPDATE_DISPATCH guardedMutations=" << mutations.size()
              << " deniedActors=5 deniedOwner=1 blockedMutation=1\n";
}

void retainSameBootOnlyV2Journal(const std::filesystem::path& path)
{
    std::vector<std::uint8_t> bytes;
    {
        std::ifstream stream(path, std::ios::binary);
        expect(static_cast<bool>(stream), "legacy same-boot journal fixture could not be read");
        bytes.assign(std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>());
    }
    // Frozen RBSJ0002 has no local acceptance policy. Keep its signed CBOR,
    // digest, idempotency key, receipt and original anchor intact; remove only
    // the v3 policy version/deadline/original-boot field after byte 49.
    expect(bytes.size() > 61U && std::string(bytes.begin(), bytes.begin() + 8U) == "RBSJ0003",
        "legacy same-boot fixture did not start with a v3 journal");
    const std::size_t bootBytes = (static_cast<std::size_t>(bytes[59U]) << 8U) | bytes[60U];
    expect(bytes.size() >= 61U + bootBytes + 32U, "legacy same-boot journal fixture is truncated");
    bytes[7U] = '2';
    bytes.erase(bytes.begin() + 50, bytes.begin() + static_cast<std::ptrdiff_t>(61U + bootBytes));
    devour::tests::refreshLegacyFixtureChecksum(bytes);
    expect(devour::profile::storage::atomicWriteFile(path, bytes) ==
            devour::profile::storage::AtomicWriteError::None,
        "legacy same-boot journal fixture could not be written");
}

void scopedStageRecoveryRunsOnceAndCannotBlockReadOrRelease()
{
    using namespace devour::agent;
    struct CountingJournal final : IStageProfileJournal {
        explicit CountingJournal(const std::filesystem::path& root, const unsigned failure)
            : durable(root), failure(failure) {}
        StageProfileJournalLoad load() override {
            ++loads;
            if (failure == 1U) return {.error = StageProfileJournalError::StorageFailure};
            if (failure == 2U) throw std::runtime_error("synthetic sharing violation");
            return durable.load();
        }
        StageProfileJournalError prepare(const std::string& key, const LocalAgentPayloadDigest& digest,
            const StageProfileRequest& request) override { return durable.prepare(key, digest, request); }
        StageProfileJournalError markApplied(const std::string& key, const LocalAgentPayloadDigest& digest,
            const LocalAgentError result) override { return durable.markApplied(key, digest, result); }
        StageProfileJournalError markAcknowledged(const std::string& key,
            const LocalAgentPayloadDigest& digest) override { return durable.markAcknowledged(key, digest); }
        WindowsStageProfileJournal durable;
        std::atomic<unsigned> failure;
        std::atomic<unsigned> loads{0U};
    };
    struct Scopes final : IWindowsClientUserScopes {
        std::shared_ptr<const WindowsClientUserScope> scope;
        WindowsClientUserPolicy snapshot;
        std::optional<WindowsClientUserPolicy> policy() override { return snapshot; }
        bool current(const AuthenticatedDiagnosticActor&) override { return true; }
        std::shared_ptr<const WindowsClientUserScope> resolve(const AuthenticatedDiagnosticActor&) override {
            return scope;
        }
        bool allScopesSane() override { return true; }
    };
    struct ReadAndReleaseControl final : IProtectionControl {
        unsigned releases{0U};
        protection::Generation captureGeneration() const noexcept override { return {}; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest& request,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>& legacy) override {
            if (request.command == LocalAgentCommand::SessionStatus ||
                request.command == LocalAgentCommand::ReleaseProtection) {
                if (request.command == LocalAgentCommand::ReleaseProtection) ++releases;
                return {.requestId = request.context.requestId, .session = LocalAgentSessionResult{}};
            }
            return legacy();
        }
    };
    // Healthy, locked, throwing and disabled-protocol journals all go through
    // the authenticated pipe. The old scoped path loaded on every IPC, and
    // the last three cases closed the pipe before even reading the command.
    for (unsigned failure = 0U; failure != 4U; ++failure) {
        TemporaryDirectory temporary;
        auto generated = generateAgentEncryptionIdentity();
        expect(generated.loaded(), "scoped recovery identity generation failed");
        auto material = std::make_shared<AgentEncryptionIdentityMaterial>(std::move(*generated.material));
        auto journal = std::make_shared<CountingJournal>(temporary.path(), failure);
        const auto staged = stageRequest(material->identity);
        const auto digest = stageProfilePayloadDigest(staged);
        const auto key = stageProfileIdempotencyKey(staged);
        expect(digest && journal->durable.prepare(key, *digest, staged) == StageProfileJournalError::None &&
            journal->durable.markApplied(key, *digest, LocalAgentError::None) == StageProfileJournalError::None &&
            journal->durable.markAcknowledged(key, *digest) == StageProfileJournalError::None,
            "scoped recovery stage fixture failed");
        auto scope = std::make_shared<WindowsClientUserScope>();
        scope->scopeDigest = "synthetic-user-scope";
        scope->identity = material;
        scope->stageJournal = journal;
        scope->clock = std::make_shared<SystemProfileValidityClock>();
        auto scopes = std::make_shared<Scopes>();
        scopes->scope = scope;
        auto protection = std::make_shared<ReadAndReleaseControl>();
        const auto identity = testIdentity();
        const std::string sid(identity.sid.begin(), identity.sid.end());
        // Real pipe actor capture resolves the configured policy before it
        // calls current()/resolve(). A null policy means Unauthorized; that
        // tests authentication failure instead of optional-stage recovery.
        scopes->snapshot = {.allowedSids = {sid}, .knownSids = {sid}, .legacySid = sid, .epoch = 1U};
        const auto pipeName = uniquePipeName();
        WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
            .allowedClientImageSha256 = identity.clientHash,
            .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
                .maximumRequestBytes = MaximumAgentRequestBytes,
                .supportedProtocols = failure == 3U ? std::vector<std::string>{} : std::vector<std::string>{"wg_adaptive"}},
            .stageJournal = journal, .acceptTimeout = std::chrono::seconds{5},
            .protectionControl = protection, .userScopes = scopes, .sharedEncryptionIdentity = material});
        bool served = true;
        const bool repair = failure == 1U || failure == 2U;
        std::jthread serving([&] {
            try {
                for (unsigned request = 0U; request != (repair ? 8U : 5U); ++request)
                    if (server.serveOne() != WindowsNamedPipeServerResult::Served) served = false;
            } catch (...) { served = false; }
        });
        auto agent = client(pipeName, identity, identity.clientHash);
        const auto capabilities = agent.capabilities();
        // An AV lock after a successful restore must not invalidate that
        // committed in-memory stage merely because another IPC is received.
        journal->failure = failure == 0U ? 1U : failure;
        const auto status = agent.sessionStatus();
        const auto released = agent.releaseProtection("release-protection:66666666-6666-4666-8666-666666666666");
        const auto encryption = agent.encryptionIdentity();
        const auto connected = agent.connectSession({.profileId = staged.profileId, .deviceId = staged.deviceId,
            .manifestVersion = staged.manifestVersion, .candidateId = staged.candidates.front().id},
            "connect-session:44444444-4444-4444-8444-444444444444");
        const auto restoredCount = server.stagedProfileCount();
        bool repaired = true;
        if (repair) {
            journal->failure = 0U;
            const auto restaged = agent.stageProfile(stageRequest(material->identity, 1U, 43U));
            const auto afterRepair = agent.connectSession({.profileId = staged.profileId, .deviceId = staged.deviceId,
                .manifestVersion = 43U, .candidateId = staged.candidates.front().id},
                "connect-session:55555555-5555-4555-8555-555555555555");
            repaired = restaged.succeeded() && agent.sessionStatus().succeeded() &&
                afterRepair.error == LocalAgentError::CapabilityUnavailable &&
                afterRepair.sessionError == LocalAgentSessionError::None && server.stagedProfileCount() == 1U;
        }
        serving.join();
        expect(served && capabilities.available && status.succeeded() && released.succeeded() &&
            encryption.succeeded() && protection->releases == 1U,
            "optional stage recovery blocked authenticated reads, API identity or protection release: case=" +
                std::to_string(failure) + " served=" + std::to_string(served) +
                " capabilities=" + std::to_string(capabilities.available) +
                " status=" + std::to_string(static_cast<unsigned>(status.error)) +
                "/" + std::to_string(static_cast<unsigned>(status.sessionError)) +
                " release=" + std::to_string(static_cast<unsigned>(released.error)) +
                "/" + std::to_string(static_cast<unsigned>(released.sessionError)) +
                " identity=" + std::to_string(static_cast<unsigned>(encryption.error)) +
                " release_calls=" + std::to_string(protection->releases));
        expect(journal->loads == (repair ? 2U : 1U), "unchanged user scope replayed its stage for each IPC");
        expect(restoredCount == (failure == 0U ? 1U : 0U),
            "stage recovery published an unavailable or damaged stage");
        expect(repaired, "valid successor could not repair an unavailable stage in the same user scope");
        if (failure != 0U) {
            expect(connected.sessionError == (failure == 3U ? LocalAgentSessionError::UnsupportedProtocol :
                    LocalAgentSessionError::JournalFailure) && !connected.succeeded(),
                "bad stage did not refuse only connect with its actual typed reason");
        }
    }
}

int runSessionRecoveryChild(const char role, const std::wstring& pipeName, const std::wstring& serverSid,
    const std::string& serverHash, const std::wstring& readyEvent)
{
    using namespace devour::agent;
    WindowsNamedPipeAgentClient agent({.pipeName = pipeName, .expectedServerSid = serverSid,
        .expectedServerImageSha256 = serverHash});
    const auto capabilities = agent.capabilities();
    expect(capabilities.available && capabilities.sessionCommandsAvailable && agent.sessionStatus().succeeded(),
        "fresh child could not reach authenticated Ready discovery");
    const LocalAgentSessionSelection selection{.profileId = "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 14U,
        .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"};
    const std::string uuid = role == 'A' ? "44444444-4444-4444-8444-444444444444"
        : role == 'B' ? "55555555-5555-4555-8555-555555555555" : "66666666-6666-4666-8666-666666666666";
    expect(agent.connectSession(selection, "connect-session:" + uuid).succeeded(), "recovery child Connect failed");
    if (role == 'B') {
        UniqueHandle ready(OpenEventW(EVENT_MODIFY_STATE, FALSE, readyEvent.c_str()));
        expect(ready.get() && SetEvent(ready.get()), "recovery child readiness signal failed");
        Sleep(INFINITE); // The parent must terminate this connected process.
        return 91;
    }
    expect(agent.disconnectSession("disconnect-session:" + uuid).succeeded() &&
        agent.releaseProtection("release-protection:" + uuid).succeeded(), "recovery child cleanup failed");
    return 0;
}

void killedChildRecoversWithFreshAuthenticatedClientAndRetainedFakeAgent()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    struct RetainedProtection final : IProtectionControl {
        protection::Generation generation = [] {
            protection::Generation value; value.machineSessionId.fill(7U); value.value = 7U; return value;
        }();
        unsigned connectAttempts{0U};
        unsigned successfulConnects{0U};
        unsigned capabilitiesRead{0U};
        unsigned statusReads{0U};
        bool connected{false};
        bool deadOwnerReplaced{false};
        std::optional<LocalAgentSessionSelection> retainedSelection;
        std::vector<AuthenticatedDiagnosticActor> connectedActors;
        protection::Generation captureGeneration() const noexcept override { return generation; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor& actor, const LocalAgentWireRequest& request,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>&) override
        {
            expect(actor.authenticated() && actor.alive() && actor.hasProtectionScope(), "child fixture actor was not authenticated");
            LocalAgentWireResponse response{.requestId = request.context.requestId};
            if (request.command == LocalAgentCommand::Capabilities) {
                ++capabilitiesRead;
                response.capabilities = LocalAgentCapabilities{.available = true, .protocolVersion = LocalAgentProtocolVersion,
                    .maximumRequestBytes = MaximumAgentRequestBytes, .supportedProtocols = {"wg_adaptive"},
                    .sessionCommandsAvailable = true};
            } else if (request.command == LocalAgentCommand::ProtectionStatus) {
                expect(!request.includeConnectAuthority,
                    "legacy stale Connect refresh changed its protection request shape");
                response.protection = ProtectionSnapshot{.available = true, .generation = generation,
                    .observed = ProtectionObservation::Open, .error = protection::ProtectionError::None};
            } else if (request.command == LocalAgentCommand::SessionStatus) {
                ++statusReads;
                response.session = LocalAgentSessionResult{.state = connected ? LocalAgentConnectionState::Connected
                    : LocalAgentConnectionState::Disconnected, .selection = connected ? retainedSelection : std::nullopt};
            } else if (request.command == LocalAgentCommand::ConnectSession) {
                ++connectAttempts;
                if (connectAttempts == 2U) {
                    response.protection = ProtectionSnapshot{.available = true, .generation = generation,
                        .observed = ProtectionObservation::Open, .error = protection::ProtectionError::StaleGeneration};
                    return response;
                }
                if (successfulConnects == 2U) {
                    const auto& killedOwner = connectedActors.back();
                    deadOwnerReplaced = !killedOwner.alive() && actor.ownerKey() != killedOwner.ownerKey() &&
                        actor.principalKey() == killedOwner.principalKey() && actor.logonKey() == killedOwner.logonKey() &&
                        actor.authorizationEpoch() == killedOwner.authorizationEpoch();
                    if (!deadOwnerReplaced) return {.requestId = request.context.requestId, .error = LocalAgentError::AuthenticationRequired};
                }
                connectedActors.push_back(actor); ++successfulConnects; ++generation.value; connected = true;
                retainedSelection = request.sessionSelection;
                response.session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Connected,
                    .selection = request.sessionSelection};
            } else {
                connected = false; ++generation.value;
                response.session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Disconnected};
            }
            return response;
        }
    };
    const auto identity = testIdentity(); const auto pipeName = uniquePipeName();
    const std::wstring eventName = L"Local\\Devour.SessionRecovery." + std::to_wstring(GetCurrentProcessId()) + L"." +
        std::to_wstring(GetTickCount64());
    UniqueHandle ready(CreateEventW(nullptr, TRUE, FALSE, eventName.c_str()));
    expect(ready.get(), "unable to create child readiness event");
    auto control = std::make_shared<RetainedProtection>();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes}, .acceptTimeout = 2s, .protectionControl = control});
    std::exception_ptr serverError;
    std::jthread serving([&] { try { for (unsigned count = 0U; count != 15U; ++count)
        expect(server.serveOne() == WindowsNamedPipeServerResult::Served, "child recovery pipe did not serve its expected exchange"); }
        catch (...) { serverError = std::current_exception(); } });
    ChildProcess processA(L"recovery-client-A", pipeName, identity.sid, identity.clientHash, 1U, eventName, true);
    expect(processA.wait() == 0U, "process A did not disconnect cleanly");
    ChildProcess processB(L"recovery-client-B", pipeName, identity.sid, identity.clientHash, 1U, eventName, true);
    expect(WaitForSingleObject(ready.get(), 10000U) == WAIT_OBJECT_0, "process B never connected before the kill");
    constexpr DWORD KilledExitCode = 0x413U;
    processB.terminate(KilledExitCode);
    expect(processB.wait() == KilledExitCode, "process B did not terminate with the forced-kill exit code");
    ChildProcess processC(L"recovery-client-C", pipeName, identity.sid, identity.clientHash, 1U, eventName, true);
    const auto recovered = processC.wait();
    serving.join(); if (serverError) std::rethrow_exception(serverError);
    expect(recovered == 0U && processA.processId() != processB.processId() && processA.processId() != processC.processId() &&
        processB.processId() != processC.processId() && control->capabilitiesRead == 3U && control->statusReads == 3U &&
        control->connectAttempts == 4U && control->successfulConnects == 3U && control->deadOwnerReplaced &&
        control->connectedActors.size() == 3U && !control->connected,
        "a real killed client prevented a fresh authenticated process from discovery/Connect on the retained fake agent");
    std::cout << "[EVIDENCE] recovery children pid A=" << processA.processId() << " B=" << processB.processId()
        << " killed_exit=" << KilledExitCode << " C=" << processC.processId() << " retained_agent_pid=" << GetCurrentProcessId() << '\n';
}

void freshClientRetriesStaleConnectOnceAfterAuthenticatedStatus()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    struct ChangingProtection final : IProtectionControl {
        protection::Generation generation = [] {
            protection::Generation value; value.machineSessionId.fill(7U); value.value = 7U; return value;
        }();
        std::vector<LocalAgentCommand> commands;
        std::vector<LocalAgentRequestContext> connects;
        std::vector<LocalAgentSessionSelection> selections;
        std::vector<SplitTunnelPolicy> policies;
        protection::Generation captureGeneration() const noexcept override { return generation; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor& actor, const LocalAgentWireRequest& request,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>&) override
        {
            expect(actor.authenticated() && actor.alive() && actor.hasProtectionScope(), "retry fixture received an unauthenticated actor");
            commands.push_back(request.command);
            LocalAgentWireResponse response{.requestId = request.context.requestId};
            if (request.command == LocalAgentCommand::ConnectSession) {
                connects.push_back(request.context); selections.push_back(*request.sessionSelection);
                policies.push_back(*request.splitTunnelPolicy);
                ++generation.value;
                if (connects.size() == 2U) {
                    response.protection = ProtectionSnapshot{.available = true, .generation = generation,
                        .observed = ProtectionObservation::Open, .error = protection::ProtectionError::StaleGeneration};
                    return response;
                }
                response.session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Connected,
                    .selection = request.sessionSelection};
            } else if (request.command == LocalAgentCommand::ProtectionStatus) {
                response.protection = ProtectionSnapshot{.available = true, .generation = generation,
                    .observed = ProtectionObservation::Open, .error = protection::ProtectionError::None};
            } else {
                ++generation.value;
                response.session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Disconnected};
            }
            return response;
        }
    };
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    auto control = std::make_shared<ChangingProtection>();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes}, .acceptTimeout = 750ms, .protectionControl = control});
    std::array<WindowsNamedPipeServerResult, 6U> served{};
    std::exception_ptr serverError;
    std::jthread serving([&] { try { for (auto& result : served) result = server.serveOne(); }
        catch (...) { serverError = std::current_exception(); } });
    const LocalAgentSessionSelection selection{.profileId = "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 14U,
        .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"};
    auto processA = client(pipeName, identity, identity.clientHash);
    const auto first = processA.connectSession(selection, "connect-session:44444444-4444-4444-8444-444444444444");
    const auto disconnected = processA.disconnectSession("disconnect-session:55555555-5555-4555-8555-555555555555");
    const auto released = processA.releaseProtection("release-protection:66666666-6666-4666-8666-666666666666");
    auto processB = client(pipeName, identity, identity.clientHash);
    const SplitTunnelPolicy policy{.mode = SplitTunnelMode::Exclude, .prefixes = {{0x08080800U, 24U}}};
    const auto next = processB.connectSession(selection, "connect-session:77777777-7777-4777-8777-777777777777", policy);
    serving.join(); if (serverError) std::rethrow_exception(serverError);
    expect(std::ranges::all_of(served, [](const auto result) { return result == WindowsNamedPipeServerResult::Served; }) &&
        first.succeeded() && disconnected.succeeded() && released.succeeded() && next.succeeded(),
        "A connect/disconnect/release left a fresh client's stale generation terminal");
    expect(control->commands == std::vector<LocalAgentCommand>{LocalAgentCommand::ConnectSession,
        LocalAgentCommand::DisconnectSession, LocalAgentCommand::ReleaseProtection, LocalAgentCommand::ConnectSession,
        LocalAgentCommand::ProtectionStatus, LocalAgentCommand::ConnectSession},
        "stale Connect did not refresh authenticated status before one new admission");
    expect(control->connects.size() == 3U && control->connects[1].idempotencyKey == control->connects[2].idempotencyKey &&
        control->connects[1].requestId != control->connects[2].requestId &&
        control->connects[1].deadlineUnixMilliseconds == control->connects[2].deadlineUnixMilliseconds &&
        control->selections[1] == control->selections[2] && control->policies[1] == control->policies[2] &&
        control->policies[2] == policy,
        "retry changed its operation identity, renewed its budget, or lost selection/policy");
    expect(processB.cancelConnect().error == LocalAgentError::Rejected, "successful retry retained a cancellable operation key");
}

void automaticConnectRetryRetainsOriginalAuthorityAcrossStop()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    for (const bool ownerStopDuringRefresh : {false, true}) {
        struct AuthorityProtection final : IProtectionControl {
            bool ownerStopDuringRefresh{false};
            protection::Generation generation = [] {
                protection::Generation value; value.machineSessionId.fill(7U); value.value = 7U; return value;
            }();
            std::optional<protection::Generation> lastStop;
            std::vector<LocalAgentCommand> commands;
            std::vector<LocalAgentRequestContext> connects;
            std::vector<std::optional<protection::Generation>> authorities;
            protection::Generation captureGeneration() const noexcept override { return generation; }
            LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor& actor, const LocalAgentWireRequest& request,
                const protection::Generation&, const std::function<LocalAgentWireResponse()>&) override
            {
                expect(actor.authenticated() && actor.alive() && actor.hasProtectionScope(),
                    "authority retry fixture received an unauthenticated actor");
                commands.push_back(request.command);
                LocalAgentWireResponse response{.requestId = request.context.requestId};
                if (request.command == LocalAgentCommand::ProtectionStatus) {
                    expect(request.includeConnectAuthority,
                        "bound stale Connect refresh did not negotiate its authority proof");
                    // This is an external Stop completed between stale admission
                    // and its authenticated refresh, never a new explicit Start.
                    if (ownerStopDuringRefresh) lastStop = generation;
                    response.protection = ProtectionSnapshot{.available = true, .generation = generation,
                        .observed = ProtectionObservation::Open, .error = protection::ProtectionError::None,
                        .lastOwnerStop = lastStop};
                    return response;
                }
                expect(request.command == LocalAgentCommand::ConnectSession,
                    "authority retry issued an unexpected command");
                connects.push_back(request.context); authorities.push_back(request.connectAuthority);
                if (connects.size() == 1U) ++generation.value;
                if (connects.size() == 1U || !request.connectAuthority ||
                    request.connectAuthority->machineSessionId != generation.machineSessionId ||
                    (lastStop && request.connectAuthority->value < lastStop->value)) {
                    response.protection = ProtectionSnapshot{.available = true, .generation = generation,
                        .observed = ProtectionObservation::Open, .error = protection::ProtectionError::StaleGeneration,
                        .lastOwnerStop = lastStop};
                    return response;
                }
                response.session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Connected,
                    .selection = request.sessionSelection};
                return response;
            }
        };
        const auto identity = testIdentity(); const auto pipeName = uniquePipeName();
        auto control = std::make_shared<AuthorityProtection>(); control->ownerStopDuringRefresh = ownerStopDuringRefresh;
        const auto originalAuthority = control->generation;
        WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
            .allowedClientImageSha256 = identity.clientHash,
            .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
                .maximumRequestBytes = MaximumAgentRequestBytes}, .acceptTimeout = 750ms, .protectionControl = control});
        std::array<WindowsNamedPipeServerResult, 4U> served{};
        std::exception_ptr serverError;
        std::jthread serving([&] { try { for (auto& result : served) result = server.serveOne(); }
            catch (...) { serverError = std::current_exception(); } });
        auto nativeClient = client(pipeName, identity, identity.clientHash);
        const LocalAgentSessionSelection selected{.profileId = "22222222-2222-4222-8222-222222222222",
            .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 14U,
            .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"};
        const auto automatic = nativeClient.connectSession(selected,
            "connect-session:44444444-4444-4444-8444-444444444444", {}, originalAuthority);
        auto newStartAuthority = originalAuthority; ++newStartAuthority.value;
        const auto explicitStart = nativeClient.connectSession(selected,
            "connect-session:55555555-5555-4555-8555-555555555555", {}, newStartAuthority);
        serving.join(); if (serverError) std::rethrow_exception(serverError);
        expect(std::ranges::all_of(served, [](const auto result) { return result == WindowsNamedPipeServerResult::Served; }) &&
            explicitStart.succeeded() && automatic.succeeded() == !ownerStopDuringRefresh,
            "stale refresh renewed an automatic Start across Stop or refused genuine recovery/new explicit Start");
        expect(control->commands == std::vector<LocalAgentCommand>{LocalAgentCommand::ConnectSession,
            LocalAgentCommand::ProtectionStatus, LocalAgentCommand::ConnectSession, LocalAgentCommand::ConnectSession} &&
            control->authorities == std::vector<std::optional<protection::Generation>>{
                originalAuthority, originalAuthority, newStartAuthority},
            "stale retry dropped or replaced the original Start authority with refreshed service generation");
        expect(control->connects[0].idempotencyKey == control->connects[1].idempotencyKey &&
            control->connects[0].requestId != control->connects[1].requestId &&
            control->connects[0].deadlineUnixMilliseconds == control->connects[1].deadlineUnixMilliseconds,
            "authority retry changed the operation identity or renewed its absolute budget");
        if (ownerStopDuringRefresh) expect(automatic.adapterErrorCode == "protection_stale_generation",
            "invalidated automatic authority lost its typed refusal");
        expect(nativeClient.cancelConnect().error == LocalAgentError::Rejected,
            "authority retry retained a completed cancellable operation");
    }
}

void automaticConnectWithoutAuthorityRefusesBeforeAnyIpc()
{
    using namespace devour::agent;
    WindowsNamedPipeAgentClient nativeClient({
        .pipeName = LR"(\\.\pipe\Devour.Unit.AuthorityNeverOpened)",
        .expectedServerSid = L"S-1-5-18", .expectedServerImageSha256 = std::string(64U, 'a')});
    const LocalAgentSessionSelection selected{.profileId = "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 14U,
        .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"};
    expect(nativeClient.connectSession(selected, "connect-session:44444444-4444-4444-8444-444444444444",
        {}, std::nullopt).error == LocalAgentError::CapabilityUnavailable,
        "missing authority silently downgraded an automatic Connect to a legacy Start");
    protection::Generation invalid; invalid.machineSessionId.fill(7U);
    for (const bool zeroSession : {false, true}) {
        auto authority = invalid;
        if (zeroSession) { authority.machineSessionId.fill(0U); authority.value = 1U; }
        expect(nativeClient.connectSession(selected, "connect-session:44444444-4444-4444-8444-444444444444",
            {}, authority).error == LocalAgentError::InvalidRequest,
            "zero Start authority reached the transport");
    }
    expect(nativeClient.lastError() == WindowsNamedPipeClientError::None &&
        nativeClient.cancelConnect().error == LocalAgentError::Rejected,
        "authority validation opened the pipe or registered a cancellable Connect");
}

void staleConnectRetryIsBoundedAndPreservesDenialsAndStop()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    for (unsigned scenario = 0U; scenario != 6U; ++scenario) {
        struct RefusingProtection final : IProtectionControl {
            unsigned scenario{0U};
            std::vector<LocalAgentCommand> commands;
            std::atomic<bool> statusEntered{false};
            std::atomic<bool> statusMayFinish{false};
            protection::Generation captureGeneration() const noexcept override
            { protection::Generation value; value.machineSessionId.fill(7U); value.value = 7U; return value; }
            LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest& request,
                const protection::Generation&, const std::function<LocalAgentWireResponse()>&) override
            {
                commands.push_back(request.command);
                if (scenario == 3U) return {.requestId = request.context.requestId, .error = LocalAgentError::AuthenticationRequired};
                auto error = protection::ProtectionError::StaleGeneration;
                if (scenario == 2U) error = protection::ProtectionError::MachineBusy;
                if (request.command == LocalAgentCommand::ProtectionStatus) {
                    error = scenario == 1U ? protection::ProtectionError::Unauthorized : protection::ProtectionError::None;
                    if (scenario == 5U) {
                        statusEntered = true;
                        const auto limit = std::chrono::steady_clock::now() + 3s;
                        while (!statusMayFinish && std::chrono::steady_clock::now() < limit) std::this_thread::sleep_for(1ms);
                    }
                }
                return {.requestId = request.context.requestId,
                    .protection = ProtectionSnapshot{.available = true, .generation = captureGeneration(),
                        .observed = ProtectionObservation::Open, .error = error}};
            }
        };
        const auto identity = testIdentity(); const auto pipeName = uniquePipeName();
        auto control = std::make_shared<RefusingProtection>(); control->scenario = scenario;
        WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
            .allowedClientImageSha256 = identity.clientHash,
            .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
                .maximumRequestBytes = MaximumAgentRequestBytes}, .acceptTimeout = 500ms, .protectionControl = control});
        const unsigned requests = scenario == 0U ? 3U : scenario == 1U || scenario == 5U ? 2U : 1U;
        std::exception_ptr serverError;
        std::jthread serving([&] { try { for (unsigned count = 0U; count != requests; ++count)
            expect(server.serveOne() == WindowsNamedPipeServerResult::Served, "bounded retry fixture did not serve the expected request"); }
            catch (...) { serverError = std::current_exception(); } });
        WindowsNamedPipeAgentClient agent({.pipeName = pipeName, .expectedServerSid = identity.sid,
            .expectedServerImageSha256 = identity.clientHash, .connectTimeout = 100ms});
        auto connecting = std::async(std::launch::async, [&] {
            if (scenario == 4U) return agent.releaseProtection("release-protection:44444444-4444-4444-8444-444444444444");
            return agent.connectSession({.profileId = "22222222-2222-4222-8222-222222222222",
                .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 14U,
                .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
                "connect-session:44444444-4444-4444-8444-444444444444");
        });
        if (scenario == 5U) {
            const auto limit = std::chrono::steady_clock::now() + 2s;
            while (!control->statusEntered && std::chrono::steady_clock::now() < limit) std::this_thread::sleep_for(1ms);
            // Even an unavailable cancel endpoint records the user's Stop
            // before the fresh admission; it must suppress the retry.
            (void)agent.cancelConnect(); control->statusMayFinish = true;
        }
        const auto result = connecting.get(); serving.join(); if (serverError) std::rethrow_exception(serverError);
        expect(!result.succeeded() && control->commands.size() == requests,
            "stale retry was unbounded, crossed a denial, retried Release, or lost Stop");
        if (scenario == 0U || scenario == 1U || scenario == 4U || scenario == 5U)
            expect(result.adapterErrorCode == "protection_stale_generation", "retry lost the original typed stale refusal");
        if (scenario == 2U) expect(result.adapterErrorCode == "protection_machine_busy", "foreign owner denial was retried");
        if (scenario == 3U) expect(result.error == LocalAgentError::AuthenticationRequired, "authentication refusal was retried");
        expect(agent.cancelConnect().error == LocalAgentError::Rejected, "terminal refusal retained a cancellable key");
    }
}

void disablingBlockingUsesIndependentAuthenticatedLaneDuringConnect()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    struct ConcurrentProtection final : IProtectionControl {
        std::atomic<bool> connecting{false};
        std::atomic<bool> finishConnect{false};
        std::atomic<bool> blocking{true};

        protection::Generation captureGeneration() const noexcept override
        {
            protection::Generation value;
            value.machineSessionId.fill(7U);
            value.value = 7U;
            return value;
        }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest& request,
            const protection::Generation& captured, const std::function<LocalAgentWireResponse()>&) override
        {
            if (request.command == LocalAgentCommand::ConnectSession) {
                connecting = true;
                const auto deadline = std::chrono::steady_clock::now() + 3s;
                while (!finishConnect && std::chrono::steady_clock::now() < deadline)
                    std::this_thread::sleep_for(1ms);
                return {.requestId = request.context.requestId,
                    .session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Connected,
                        .selection = request.sessionSelection}};
            }
            if (request.command == LocalAgentCommand::SetProtectionMode && request.protectionMutation &&
                request.protectionMutation->expected == captured &&
                request.protectionMutation->mode == protection::ProtectionMode::NoBlocking) {
                blocking = false;
                return {.requestId = request.context.requestId,
                    .protection = ProtectionSnapshot{.available = true, .mode = protection::ProtectionMode::NoBlocking,
                        .phase = protection::ProtectionPhase::IdleOpen, .generation = captured,
                        .capabilities = {.status = true, .mode = true},
                        .observed = ProtectionObservation::Open, .error = protection::ProtectionError::None}};
            }
            return {.requestId = request.context.requestId, .error = LocalAgentError::Rejected};
        }
    };
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    auto protectionControl = std::make_shared<ConcurrentProtection>();
    const LocalAgentCapabilities capabilities{.available = true, .protocolVersion = LocalAgentProtocolVersion,
        .maximumRequestBytes = MaximumAgentRequestBytes};
    WindowsNamedPipeAgentServer primary({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash, .capabilities = capabilities,
        .acceptTimeout = 3s, .protectionControl = protectionControl});
    WindowsNamedPipeAgentServer lane({.pipeName = pipeName + L"-protection", .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash, .capabilities = capabilities,
        .acceptTimeout = 3s, .protectionCommandsOnly = true, .protectionControl = protectionControl});
    bool primaryServed = false;
    bool laneServed = true;
    std::jthread primaryThread([&] {
        try { primaryServed = primary.serveOne() == WindowsNamedPipeServerResult::Served; } catch (...) {}
    });
    std::jthread laneThread([&] {
        try {
            for (unsigned count = 0U; count < 2U; ++count)
                if (lane.serveOne() != WindowsNamedPipeServerResult::Served) laneServed = false;
        } catch (...) { laneServed = false; }
    });
    auto connected = std::async(std::launch::async, [&] {
        auto nativeClient = client(pipeName, identity, identity.clientHash);
        return nativeClient.connectSession({.profileId = "22222222-2222-4222-8222-222222222222",
                .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 14U,
                .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
            "connect-session:44444444-4444-4444-8444-444444444444");
    });
    const auto deadline = std::chrono::steady_clock::now() + 1s;
    while (!protectionControl->connecting && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(1ms);
    auto protectionClient = client(pipeName, identity, identity.clientHash);
    const auto disabled = protectionClient.mutateProtection(ProtectionOperation::SetMode,
        {.expected = protectionControl->captureGeneration(), .mode = protection::ProtectionMode::NoBlocking},
        "66666666-6666-4666-8666-666666666666");
    const bool completedBeforeConnect = connected.wait_for(0ms) != std::future_status::ready;
    auto laneMisuseClient = client(pipeName + L"-protection", identity, identity.clientHash);
    const auto rejectedConnect = laneMisuseClient.connectSession({.profileId = "22222222-2222-4222-8222-222222222222",
            .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 14U,
            .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
        "connect-session:55555555-5555-4555-8555-555555555555");
    protectionControl->finishConnect = true;
    const auto connection = connected.get();
    primaryThread.join();
    laneThread.join();
    expect(primaryServed && laneServed && connection.succeeded() && completedBeforeConnect &&
        disabled.available && disabled.mode == protection::ProtectionMode::NoBlocking &&
        disabled.observed == ProtectionObservation::Open && !protectionControl->blocking,
        "explicit disable waited for the primary connect or lost authenticated protection state");
    expect(rejectedConnect.error == LocalAgentError::CapabilityUnavailable,
        "protection-only lane accepted a native VPN command");
}

void ownerStopUsesProtectionLaneWhilePrimaryIsBlocked()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    for (const auto mode : {protection::ProtectionMode::Normal, protection::ProtectionMode::Strict}) {
        for (const auto command : {LocalAgentCommand::DisconnectProtected, LocalAgentCommand::ConnectSession}) {
            struct HeldProtection final : IProtectionControl {
                protection::ProtectionMode mode{protection::ProtectionMode::Normal};
                LocalAgentCommand held{LocalAgentCommand::DisconnectProtected};
                std::atomic<bool> entered{false}, finish{false}, blocking{true};
                protection::Generation captureGeneration() const noexcept override
                { protection::Generation value; value.machineSessionId.fill(7U); value.value = 7U; return value; }
                LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor& actor,
                    const LocalAgentWireRequest& request, const protection::Generation& captured,
                    const std::function<LocalAgentWireResponse()>&) override
                {
                    if (!actor.authenticated() || !actor.alive())
                        return {.requestId = request.context.requestId, .error = LocalAgentError::AuthenticationRequired};
                    if (request.command == held) {
                        entered = true;
                        const auto timeout = std::chrono::steady_clock::now() + 5s;
                        while (!finish && std::chrono::steady_clock::now() < timeout) std::this_thread::sleep_for(1ms);
                        if (held == LocalAgentCommand::ConnectSession)
                            return {.requestId = request.context.requestId, .session = LocalAgentSessionResult{}};
                    } else if (request.command == LocalAgentCommand::ReleaseOwnedProtection) {
                        if (!request.protectionMutation || request.protectionMutation->expected != captured)
                            return {.requestId = request.context.requestId, .error = LocalAgentError::Rejected};
                        blocking = false;
                    } else if (request.command != LocalAgentCommand::ProtectionStatus) {
                        return {.requestId = request.context.requestId, .error = LocalAgentError::Rejected};
                    }
                    return {.requestId = request.context.requestId,
                        .protection = ProtectionSnapshot{.available = true, .mode = mode,
                            .phase = blocking ? protection::ProtectionPhase::DisconnectedProtected : protection::ProtectionPhase::IdleOpen,
                            .generation = captured, .capabilities = {.status = true, .mode = true},
                            .observed = blocking ? ProtectionObservation::Protected : ProtectionObservation::Open,
                            .error = protection::ProtectionError::None}};
                }
            };
            const auto identity = testIdentity();
            const auto pipeName = uniquePipeName();
            auto control = std::make_shared<HeldProtection>(); control->mode = mode; control->held = command;
            const LocalAgentCapabilities capabilities{.available = true, .protocolVersion = LocalAgentProtocolVersion,
                .maximumRequestBytes = MaximumAgentRequestBytes};
            WindowsNamedPipeAgentServer primary({.pipeName = pipeName, .allowedClientSid = identity.sid,
                .allowedClientImageSha256 = identity.clientHash, .capabilities = capabilities,
                .acceptTimeout = 3s, .protectionControl = control});
            WindowsNamedPipeAgentServer lane({.pipeName = pipeName + L"-protection", .allowedClientSid = identity.sid,
                .allowedClientImageSha256 = identity.clientHash, .capabilities = capabilities,
                .acceptTimeout = 3s, .protectionCommandsOnly = true, .protectionControl = control});
            bool primaryServed = false, laneServed = true;
            std::jthread serving([&] { primaryServed = primary.serveOne() == WindowsNamedPipeServerResult::Served; });
            std::jthread opening([&] { for (unsigned i = 0U; i < 2U; ++i)
                if (lane.serveOne() != WindowsNamedPipeServerResult::Served) laneServed = false; });
            auto held = std::async(std::launch::async, [&] {
                auto nativeClient = client(pipeName, identity, identity.clientHash);
                if (command == LocalAgentCommand::ConnectSession) {
                    (void)nativeClient.connectSession({.profileId = "22222222-2222-4222-8222-222222222222",
                        .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 14U,
                        .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
                        "connect-session:44444444-4444-4444-8444-444444444444");
                } else {
                    (void)nativeClient.mutateProtection(ProtectionOperation::DisconnectProtected,
                        {.expected = control->captureGeneration()}, "44444444-4444-4444-8444-444444444444");
                }
            });
            const auto enterDeadline = std::chrono::steady_clock::now() + 1s;
            while (!control->entered && std::chrono::steady_clock::now() < enterDeadline) std::this_thread::sleep_for(1ms);
            // A held worker cannot answer a health read in time. The client
            // must still know that the service itself is running.
            WindowsNamedPipeAgentClient waiting({.pipeName = pipeName, .expectedServerSid = identity.sid,
                .expectedServerImageSha256 = identity.clientHash, .connectTimeout = 200ms, .requestTimeout = 200ms});
            const auto unanswered = waiting.sessionHealth();
            expect(unanswered.error == LocalAgentError::Unavailable && unanswered.unanswered &&
                    waiting.serviceProcess() == GetCurrentProcessId(),
                "a running service with a held worker looked like a missing one");
            const auto pressed = std::chrono::steady_clock::now();
            auto stopClient = client(pipeName, identity, identity.clientHash);
            const auto status = stopClient.protectionStatusForOwnerRelease();
            const auto released = stopClient.mutateProtection(ProtectionOperation::Release,
                {.expected = status.generation}, "66666666-6666-4666-8666-666666666666");
            const auto latency = std::chrono::steady_clock::now() - pressed;
            const bool releasedWhileHeld = control->entered && !control->blocking && held.wait_for(0ms) != std::future_status::ready;
            control->finish = true; held.get(); serving.join(); opening.join();
            std::cout << "owner Stop pipe latency ms=" << std::chrono::duration_cast<std::chrono::milliseconds>(latency).count()
                << " mode=" << static_cast<unsigned>(mode) << " command=" << static_cast<unsigned>(command) << '\n';
            expect(primaryServed && laneServed && releasedWhileHeld && latency < 2s && released.available &&
                released.error == protection::ProtectionError::None && released.phase == protection::ProtectionPhase::IdleOpen &&
                released.observed == ProtectionObservation::Open && !control->blocking,
                "owner Stop did not release on independent protection lane within 2s before held native work ended");
        }
    }
}

void ownerStopBypassesHeldPolicyWorker(const bool holdReconnectObservation,
    const bool delayedDns = false, const bool stuckDns = false)
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    using namespace std::chrono_literals;
    struct MemoryIo final : IWindowsProtectionStateFileIo {
        std::array<std::optional<std::vector<std::uint8_t>>, 3U> files;
        WindowsProtectionStateFileIoError lock() override { return WindowsProtectionStateFileIoError::None; }
        WindowsProtectionStateFileRead readProtected(const WindowsProtectionStateFile file, std::size_t) override
        {
            const auto& bytes = files[static_cast<unsigned>(file) - 1U];
            return bytes ? WindowsProtectionStateFileRead{.bytes = *bytes}
                : WindowsProtectionStateFileRead{.error = WindowsProtectionStateFileIoError::NotFound};
        }
        WindowsProtectionStateFileIoError writeAtomicProtected(const WindowsProtectionStateFile file,
            const std::span<const std::uint8_t> bytes) override
        { files[static_cast<unsigned>(file) - 1U] = std::vector<std::uint8_t>(bytes.begin(), bytes.end()); return WindowsProtectionStateFileIoError::None; }
        WindowsProtectionStateFileRead readOwnerStopProtected(std::size_t maximum) override
        { return readProtected(WindowsProtectionStateFile::OwnerStop, maximum); }
        WindowsProtectionStateFileIoError writeOwnerStopProtected(std::span<const std::uint8_t> bytes) override
        { return writeAtomicProtected(WindowsProtectionStateFile::OwnerStop, bytes); }
    };
    const auto ioOwner = std::make_shared<MemoryIo>();
    struct Native final : IWindowsProtectionCoordinatorNative {
        std::atomic<bool> selectiveBlock{false}, modeEntered{false};
        std::atomic<bool> holdObservation{false}, observationEntered{false}, finishObservation{false};
        ProtectionError configureProtectionMode(const ProtectionMode mode) override
        { if (mode == ProtectionMode::NoBlocking) modeEntered = true; return ProtectionError::None; }
        ClockSample trustedClock() override
        { ClockSample clock; clock.bootIdDigest.fill(1U); clock.bootElapsedMs = 10'000U; clock.wallUnixSeconds = 2'000'000'000U; clock.trusted = true; return clock; }
        WindowsProtectionObservation observeProtection() override
        {
            if (holdObservation) {
                observationEntered = true;
                while (!finishObservation) std::this_thread::sleep_for(1ms);
            }
            return {.state = selectiveBlock ? WindowsProtectionObservedState::OwnedGuarded : WindowsProtectionObservedState::CleanOpen,
            .nativeOwnedGuard = selectiveBlock.load(), .selectiveGuard = selectiveBlock.load()}; }
        bool guardedEngineAvailable(const std::optional<LocalAgentSessionSelection>&) override { return true; }
        WindowsProtectionSelectionProofResult originalSelectionProof(const std::optional<LocalAgentSessionSelection>&) override { return {}; }
        ConnectionReadinessEvidence readinessEvidence() override { return {}; }
        ProtectionError armAndObserveBlock(const Generation&) override { selectiveBlock = true; return ProtectionError::None; }
        ProtectionError stopAllAndProveClean(ProtectionReleaseReason, const Generation&) override { selectiveBlock = false; return ProtectionError::None; }
        ProtectionError releaseOwnedGuard(ProtectionReleaseReason, const Generation&) override { selectiveBlock = false; return ProtectionError::None; }
        ProtectionError resumeOriginalSelection(const SelectionReference&, const Generation&) override { return ProtectionError::None; }
        bool resetAfterCompletedOwnerRelease() override { return !selectiveBlock; }
        bool userInternetReleased() override { return true; }
    } native;
    WindowsProtectionStateStore store(ioOwner);
    WindowsProtectionCoordinatorConfig coordinatorConfig;
    coordinatorConfig.machineSessionId.fill(7U);
    coordinatorConfig.defaultMode = ProtectionMode::Normal;
    coordinatorConfig.cancelUnreadyConnect = [] {};
    coordinatorConfig.emergencyReleaseOwnedPolicy = [&] { native.selectiveBlock = false; return true; };
    std::atomic<bool> dnsClean{true};
    WindowsOwnerCleanupWake cleanupWake;
    coordinatorConfig.connectionDnsCleanupComplete = [&] { return dnsClean.load(); };
    coordinatorConfig.disarmConnectionDns = [&] { return dnsClean.load(); };
    coordinatorConfig.ownerReleaseCleanupRequested = [&] { cleanupWake.request(); };
    auto coordinator = std::make_shared<WindowsProtectionCoordinator>(store, native, coordinatorConfig);
    expect(coordinator->initialize().error == ProtectionError::None, "mode/Stop pipe coordinator initialization failed");
    native.modeEntered = false;
    native.selectiveBlock = true;
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    const LocalAgentCapabilities capabilities{.available = true, .protocolVersion = LocalAgentProtocolVersion,
        .maximumRequestBytes = MaximumAgentRequestBytes};
    WindowsNamedPipeAgentServer owner({.pipeName = pipeName + L"-protection", .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash, .capabilities = capabilities, .acceptTimeout = 3s,
        .ownerReleaseCommandsOnly = true, .protectionControl = coordinator});
    WindowsNamedPipeAgentServer mode({.pipeName = pipeName + L"-protection-mode", .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash, .capabilities = capabilities, .acceptTimeout = 3s,
        .protectionModeCommandsOnly = true, .protectionControl = coordinator});
    bool ownerServed = true, modeServed = false;
    std::jthread ownerThread([&] { for (unsigned count = 0U; count != 2U; ++count)
        if (owner.serveOne() != WindowsNamedPipeServerResult::Served) ownerServed = false; });
    std::jthread modeThread([&] { modeServed = mode.serveOne() == WindowsNamedPipeServerResult::Served; });
    std::promise<void> entered, finish;
    const auto finished = finish.get_future().share();
    auto busy = std::async(std::launch::async, [&] {
        if (holdReconnectObservation) { entered.set_value(); finished.wait(); }
        else coordinator->runSerializedNative([&] { entered.set_value(); finished.wait(); });
    });
    entered.get_future().wait();
    native.holdObservation = holdReconnectObservation;
    auto changing = std::async(std::launch::async, [&] {
        auto modeClient = client(pipeName, identity, identity.clientHash);
        if (holdReconnectObservation)
            return modeClient.protectionStatusForReconnect(coordinator->captureGeneration());
        return modeClient.mutateProtection(ProtectionOperation::SetMode,
            {.expected = coordinator->captureGeneration(), .mode = ProtectionMode::NoBlocking},
            "55555555-5555-4555-8555-555555555555");
    });
    const auto modeDeadline = std::chrono::steady_clock::now() + 1s;
    while (!(holdReconnectObservation ? native.observationEntered.load() : native.modeEntered.load()) &&
        std::chrono::steady_clock::now() < modeDeadline) std::this_thread::sleep_for(1ms);
    const bool modeWaiting = holdReconnectObservation ? native.observationEntered.load() :
        native.modeEntered && changing.wait_for(0ms) != std::future_status::ready;
    // Sites Exclude owns a DNS path as well as selective WFP filters. Its
    // independent opening can finish before the cleanup executor retires DNS.
    // Keep the primary/mode workers held so only the separate cleanup lane
    // can satisfy that final proof; a permanent failure must stay unconfirmed.
    dnsClean = !delayedDns;
    std::jthread dnsRetirement([&](const std::stop_token stop) {
        cleanupWake.wait(stop, 3s);
        if (delayedDns && !stuckDns && !stop.stop_requested()) {
            std::this_thread::sleep_for(450ms);
            dnsClean = true;
        }
    });
    const auto pressed = std::chrono::steady_clock::now();
    auto stopClient = client(pipeName, identity, identity.clientHash);
    const auto status = stopClient.protectionStatusForOwnerRelease();
    // Exercise the real timer's publication/wait pairing as well as the
    // coordinator response: cleanup may be requested before its worker waits.
    const auto stopped = stopClient.mutateProtection(ProtectionOperation::Release,
        {.expected = status.generation}, "66666666-6666-4666-8666-666666666666");
    const auto latency = std::chrono::steady_clock::now() - pressed;
    const bool openedWhileBothHeld = !native.selectiveBlock && busy.wait_for(0ms) != std::future_status::ready &&
        (holdReconnectObservation ? !native.finishObservation : changing.wait_for(0ms) != std::future_status::ready);
    native.finishObservation = true;
    finish.set_value(); busy.get(); (void)changing.get(); modeThread.join(); ownerThread.join();
    dnsRetirement.request_stop(); dnsRetirement.join();
    const auto cleanup = coordinator->tick();
    std::cout << "owner Stop behind busy policy worker reconnect=" << holdReconnectObservation << " pipe latency ms=" <<
        std::chrono::duration_cast<std::chrono::milliseconds>(latency).count() << '\n';
    const bool confirmed = stopped.available && stopped.phase == ProtectionPhase::IdleOpen &&
        stopped.observed == ProtectionObservation::Open &&
        (stopped.error == ProtectionError::None || stopped.error == ProtectionError::DurableWriteRequired);
    const bool pendingDns = stopped.available && stopped.phase == ProtectionPhase::RecoveryProtected &&
        stopped.error == ProtectionError::DurableWriteRequired && cleanup.error == ProtectionError::CleanupRequired;
    expect(ownerServed && modeServed && modeWaiting && openedWhileBothHeld && latency < 1500ms &&
        status.available && (stuckDns ? pendingDns : confirmed) && !native.selectiveBlock &&
        (!delayedDns || stuckDns || (dnsClean && latency >= 450ms)),
        "held policy worker observation/mode occupied owner Status/Stop or Stop exceeded 1500 ms");
}

void ownerStopBypassesModeWorkerHeldBehindRealCoordinator()
{ ownerStopBypassesHeldPolicyWorker(false); }

void ownerStopBypassesReconnectObservationHeldOnModeWorker()
{ ownerStopBypassesHeldPolicyWorker(true); }

void sitesExcludeStopConfirmsAfterIndependentDnsRetirementWithinOriginalBudget()
{ ownerStopBypassesHeldPolicyWorker(false, true); }

void sitesExcludeStopNeverConfirmsUnprovedDnsAfterOriginalBudget()
{ ownerStopBypassesHeldPolicyWorker(false, true, true); }

void ownerLaneRejectsModesAndModeLaneRejectsStopBeforeCoordinator()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    struct CountingControl final : IProtectionControl {
        std::atomic<unsigned> calls{0U};
        protection::Generation captureGeneration() const noexcept override
        { protection::Generation value; value.machineSessionId.fill(7U); value.value = 7U; return value; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest& request,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>&) override
        { ++calls; return {.requestId = request.context.requestId, .error = LocalAgentError::Rejected}; }
    };
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    const LocalAgentCapabilities capabilities{.available = true, .protocolVersion = LocalAgentProtocolVersion,
        .maximumRequestBytes = MaximumAgentRequestBytes};
    auto control = std::make_shared<CountingControl>();
    WindowsNamedPipeAgentServer owner({.pipeName = pipeName + L"-protection", .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash, .capabilities = capabilities, .acceptTimeout = 3s,
        .ownerReleaseCommandsOnly = true, .protectionControl = control});
    bool served = true;
    std::jthread serving([&] { for (unsigned count = 0U; count != 3U; ++count)
        if (owner.serveOne() != WindowsNamedPipeServerResult::Served) served = false; });
    // With the new mode endpoint absent, the old-service compatibility route
    // reaches owner admission and must return without touching the coordinator.
    auto modeClient = client(pipeName, identity, identity.clientHash);
    const auto deniedMode = modeClient.mutateProtection(ProtectionOperation::SetMode,
        {.expected = control->captureGeneration(), .mode = protection::ProtectionMode::NoBlocking},
        "55555555-5555-4555-8555-555555555555");
    auto misuse = client(pipeName + L"-protection", identity, identity.clientHash);
    const auto deniedPrimary = misuse.mutateProtection(ProtectionOperation::Pause,
        {.expected = control->captureGeneration(), .pauseSeconds = 300U}, "77777777-7777-4777-8777-777777777777");
    const auto deniedCapabilities = misuse.capabilities();
    serving.join();
    WindowsNamedPipeAgentServer mode({.pipeName = pipeName + L"-mode-protection", .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash, .capabilities = capabilities, .acceptTimeout = 3s,
        .protectionModeCommandsOnly = true, .protectionControl = control});
    bool modeServed = false;
    std::jthread modeServing([&] { modeServed = mode.serveOne() == WindowsNamedPipeServerResult::Served; });
    auto modeMisuse = client(pipeName + L"-mode", identity, identity.clientHash);
    const auto deniedStop = modeMisuse.mutateProtection(ProtectionOperation::Release,
        {.expected = control->captureGeneration()}, "88888888-8888-4888-8888-888888888888");
    modeServing.join();
    expect(served && modeServed && control->calls == 0U && !deniedMode.available && !deniedPrimary.available &&
        !deniedCapabilities.available && !deniedStop.available,
        "owner/mode lane isolation admitted an ordinary mutation or reached the coordinator on compatibility fallback");
    expect(modeClient.protectionMutationCapabilityRefused() && misuse.protectionMutationCapabilityRefused(),
        "authenticated mutation capability refusal was collapsed into an ambiguous lost reply");
}

void ownerReleaseFallsBackAfterOldServiceLaneRefusal()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    struct OldLane final : IProtectionControl {
        bool primary{false};
        protection::Generation captureGeneration() const noexcept override
        { protection::Generation generation; generation.machineSessionId.fill(7U); generation.value = 7U; return generation; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor& actor, const LocalAgentWireRequest& request,
            const protection::Generation& captured, const std::function<LocalAgentWireResponse()>&) override
        {
            if (!primary) return {.requestId = request.context.requestId, .error = LocalAgentError::CapabilityUnavailable};
            if (!actor.authenticated() || request.command != LocalAgentCommand::ReleaseOwnedProtection ||
                !request.protectionMutation || request.protectionMutation->expected != captured)
                return {.requestId = request.context.requestId, .error = LocalAgentError::Rejected};
            return {.requestId = request.context.requestId,
                .protection = ProtectionSnapshot{.available = true, .mode = protection::ProtectionMode::Normal,
                    .phase = protection::ProtectionPhase::IdleOpen, .generation = captured,
                    .capabilities = {.status = true, .mode = true}, .observed = ProtectionObservation::Open,
                    .error = protection::ProtectionError::None}};
        }
    };
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    auto primaryControl = std::make_shared<OldLane>(); primaryControl->primary = true;
    const LocalAgentCapabilities capabilities{.available = true, .protocolVersion = LocalAgentProtocolVersion,
        .maximumRequestBytes = MaximumAgentRequestBytes};
    WindowsNamedPipeAgentServer primary({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash, .capabilities = capabilities,
        .acceptTimeout = 3s, .protectionControl = primaryControl});
    WindowsNamedPipeAgentServer lane({.pipeName = pipeName + L"-protection", .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash, .capabilities = capabilities,
        .acceptTimeout = 3s, .protectionCommandsOnly = true, .protectionControl = std::make_shared<OldLane>()});
    bool primaryServed = false, laneServed = false;
    std::jthread serving([&] { primaryServed = primary.serveOne() == WindowsNamedPipeServerResult::Served; });
    std::jthread refusing([&] {
        laneServed = lane.serveOne() == WindowsNamedPipeServerResult::Served;
        laneServed = lane.serveOne() == WindowsNamedPipeServerResult::Served && laneServed;
    });
    auto nativeClient = client(pipeName, identity, identity.clientHash);
    const auto unsupportedStatus = nativeClient.protectionStatusForOwnerRelease();
    expect(!unsupportedStatus.available && nativeClient.ownerReleaseStatusCapabilityRefused(),
        "explicit authenticated protection Status capability refusal was lost");
    const auto released = nativeClient.mutateProtection(ProtectionOperation::Release,
        {.expected = primaryControl->captureGeneration()}, "66666666-6666-4666-8666-666666666666");
    serving.join(); refusing.join();
    expect(primaryServed && laneServed && released.available && released.error == protection::ProtectionError::None &&
        released.observed == ProtectionObservation::Open,
        "0.4.5 independent-lane refusal lost the original authenticated primary owner Release");
    const auto lostStatus = nativeClient.protectionStatusForOwnerRelease();
    expect(!lostStatus.available && !nativeClient.ownerReleaseStatusCapabilityRefused(),
        "unavailable protection Status reused an earlier capability refusal");
}

void protectedDisconnectCapabilityRefusalDiffersFromLostReply()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    struct OldProtectionControl final : IProtectionControl {
        std::atomic<unsigned> calls{0U};
        protection::Generation captureGeneration() const noexcept override
        { protection::Generation value; value.machineSessionId.fill(7U); value.value = 7U; return value; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest& request,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>&) override
        { ++calls; return {.requestId = request.context.requestId, .error = LocalAgentError::CapabilityUnavailable}; }
    };
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    auto control = std::make_shared<OldProtectionControl>();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes}, .acceptTimeout = 3s, .protectionControl = control});
    bool served = false;
    std::jthread serving([&] { served = server.serveOne() == WindowsNamedPipeServerResult::Served; });
    WindowsNamedPipeAgentClient nativeClient({.pipeName = pipeName, .expectedServerSid = identity.sid,
        .expectedServerImageSha256 = identity.clientHash, .connectTimeout = 100ms, .requestTimeout = 2s});
    const auto refused = nativeClient.mutateProtection(ProtectionOperation::DisconnectProtected,
        {.expected = control->captureGeneration()}, "protected-reconnect:explicit-old-service-refusal");
    serving.join();
    expect(served && control->calls == 1U && !refused.available && nativeClient.protectionMutationCapabilityRefused(),
        "command39 old-service authenticated refusal was reported as an ambiguous mutation reply");
    const auto lost = nativeClient.mutateProtection(ProtectionOperation::DisconnectProtected,
        {.expected = control->captureGeneration()}, "protected-reconnect:later-unavailable-reply");
    expect(!lost.available && !nativeClient.protectionMutationCapabilityRefused(),
        "command39 transport failure reused a previous explicit capability refusal");
}

void cancelConnectUsesAuthenticatedLaneWhilePrimaryIsBlocked()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    struct ConnectingControl final : IProtectionControl {
        std::shared_ptr<WindowsNamedPipeConnectCancellation> cancellation;
        std::atomic<bool> entered{false};
        std::atomic<bool> stop{false};
        protection::Generation captureGeneration() const noexcept override { return {}; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor& actor, const LocalAgentWireRequest& request,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>&) override
        {
            if (request.command != LocalAgentCommand::ConnectSession ||
                !cancellation->begin(actor, request.context.idempotencyKey))
                return {.requestId = request.context.requestId, .error = LocalAgentError::Rejected};
            entered = true;
            const auto deadline = std::chrono::steady_clock::now() + 5s;
            while (!stop && std::chrono::steady_clock::now() < deadline) std::this_thread::sleep_for(1ms);
            cancellation->finish(request.context.idempotencyKey);
            return {.requestId = request.context.requestId,
                .session = LocalAgentSessionResult{.sessionError = LocalAgentSessionError::ConnectDeadlineExceeded,
                    .state = LocalAgentConnectionState::Disconnected}};
        }
    };
    auto control = std::make_shared<ConnectingControl>();
    auto gate = std::make_shared<WindowsNamedPipeConnectCancellation>(
        [control] { control->stop = false; }, [control] { control->stop = true; });
    control->cancellation = gate;
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    const LocalAgentCapabilities caps{.available = true, .protocolVersion = LocalAgentProtocolVersion,
        .maximumRequestBytes = MaximumAgentRequestBytes};
    WindowsNamedPipeAgentServer primary({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash, .capabilities = caps, .acceptTimeout = 3s,
        .protectionControl = control, .connectCancellation = gate});
    WindowsNamedPipeAgentServer lane({.pipeName = pipeName + L"-cancel", .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash, .capabilities = caps, .acceptTimeout = 3s,
        .cancelCommandsOnly = true, .protectionControl = control, .connectCancellation = gate});
    bool primaryServed = false, laneServed = true;
    std::jthread primaryThread([&] {
        try { primaryServed = primary.serveOne() == WindowsNamedPipeServerResult::Served; } catch (...) {}
    });
    std::jthread laneThread([&] {
        try {
            for (unsigned count = 0U; count != 2U; ++count)
                if (lane.serveOne() != WindowsNamedPipeServerResult::Served) laneServed = false;
        } catch (...) { laneServed = false; }
    });
    auto nativeClient = client(pipeName, identity, identity.clientHash);
    auto connection = std::async(std::launch::async, [&] {
        return nativeClient.connectSession({.profileId = "22222222-2222-4222-8222-222222222222",
                .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 14U,
                .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
            "connect-session:44444444-4444-4444-8444-444444444444");
    });
    const auto waiting = std::chrono::steady_clock::now() + 2s;
    while (!control->entered && std::chrono::steady_clock::now() < waiting) std::this_thread::sleep_for(1ms);
    auto misuseClient = client(pipeName + L"-cancel", identity, identity.clientHash);
    const auto misuse = misuseClient.connectSession({.profileId = "22222222-2222-4222-8222-222222222222",
            .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 14U,
            .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
        "connect-session:55555555-5555-4555-8555-555555555555");
    const auto start = std::chrono::steady_clock::now();
    const auto cancelled = nativeClient.cancelConnect();
    const auto result = connection.get();
    const auto elapsed = std::chrono::steady_clock::now() - start;
    primaryThread.join(); laneThread.join();
    // Break the test-only callback ownership cycle after both lanes stop.
    control->cancellation.reset();
    expect(primaryServed && laneServed && cancelled.succeeded() && control->stop &&
        misuse.error == LocalAgentError::CapabilityUnavailable &&
        elapsed < 3s && result.state == LocalAgentConnectionState::Disconnected &&
        result.sessionError == LocalAgentSessionError::ConnectDeadlineExceeded,
        "authenticated CancelConnect waited for the occupied primary pipe or failed its exact native signal");
    expect(nativeClient.cancelConnect().error == LocalAgentError::Rejected,
        "completed client retained a cancellation target for another attempt");
}

void slowNativeCommandUsesItsOwnBudgetWhileReadsRemainBounded()
{
    using namespace devour::agent;
    struct SlowControl final : IProtectionControl {
        protection::Generation captureGeneration() const noexcept override { return {}; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest& request,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>&) override {
            std::this_thread::sleep_for(std::chrono::milliseconds{450});
            if (request.command == LocalAgentCommand::ConnectSession)
                return {.requestId = request.context.requestId,
                    .session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Connected,
                        .selection = request.sessionSelection}};
            return {.requestId = request.context.requestId, .session = LocalAgentSessionResult{}};
        }
    };
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes},
        .acceptTimeout = std::chrono::seconds{2}, .requestTimeout = std::chrono::milliseconds{300},
        .nativeConnectTimeout = std::chrono::milliseconds{1000}, .protectionControl = std::make_shared<SlowControl>()});
    std::array<WindowsNamedPipeServerResult, 2U> results{};
    std::jthread serving([&] { for (auto& result : results) result = server.serveOne(); });
    WindowsNamedPipeAgentClient agent({.pipeName = pipeName, .expectedServerSid = identity.sid,
        .expectedServerImageSha256 = identity.clientHash, .connectTimeout = std::chrono::seconds{2},
        .requestTimeout = std::chrono::milliseconds{300}, .nativeConnectTimeout = std::chrono::milliseconds{1000}});
    const auto connected = agent.connectSession({.profileId = "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 14U,
        .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
        "connect-session:44444444-4444-4444-8444-444444444444");
    const auto status = agent.sessionStatus();
    const auto statusError = agent.lastError();
    serving.join();
    expect(connected.succeeded() && results[0] == WindowsNamedPipeServerResult::Served,
        "native Connect lost its response/ACK at the ordinary read deadline");
    expect(status.error == LocalAgentError::Unavailable && statusError == WindowsNamedPipeClientError::ReadFailure &&
        results[1] == WindowsNamedPipeServerResult::IoFailure,
        "a long native budget also extended an ordinary status request");
}

void pipeOpenTimeConsumesTheSameAbsoluteRequestBudget()
{
    using namespace devour::agent;
    struct SlowStatus final : IProtectionControl {
        protection::Generation captureGeneration() const noexcept override { return {}; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest& request,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>&) override {
            std::this_thread::sleep_for(std::chrono::milliseconds{250});
            return {.requestId = request.context.requestId, .session = LocalAgentSessionResult{}};
        }
    };
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes},
        .acceptTimeout = std::chrono::seconds{2}, .requestTimeout = std::chrono::milliseconds{400},
        .protectionControl = std::make_shared<SlowStatus>()});
    WindowsNamedPipeServerResult served{};
    std::jthread serving([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds{250});
        served = server.serveOne();
    });
    WindowsNamedPipeAgentClient agent({.pipeName = pipeName, .expectedServerSid = identity.sid,
        .expectedServerImageSha256 = identity.clientHash, .connectTimeout = std::chrono::seconds{2},
        .requestTimeout = std::chrono::milliseconds{400}});
    const auto status = agent.sessionStatus();
    serving.join();
    expect(status.error == LocalAgentError::Unavailable && served == WindowsNamedPipeServerResult::IoFailure,
        "opening the pipe renewed the request deadline before native dispatch/response");
}

void serviceStopDoesNotWaitForASilentClient()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    struct Status final : IProtectionControl {
        protection::Generation captureGeneration() const noexcept override { return {}; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest& request,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>&) override {
            return {.requestId = request.context.requestId, .session = LocalAgentSessionResult{}};
        }
    };
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    std::atomic<bool> stopping{false};
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes},
        .acceptTimeout = 5s, .requestTimeout = 20s, .stopping = [&] { return stopping.load(); },
        .protectionControl = std::make_shared<Status>()});
    expect(server.prepareListener(), "silent client fixture could not listen");
    const UniqueHandle silent(CreateFileW(pipeName.c_str(), FILE_GENERIC_READ | FILE_WRITE_DATA, 0U,
        nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
    expect(silent.get() != INVALID_HANDLE_VALUE, "silent client could not connect");
    WindowsNamedPipeServerResult result{WindowsNamedPipeServerResult::Served};
    std::atomic<bool> finished{false};
    std::jthread serving([&] { result = server.serveOne(); finished = true; });
    std::this_thread::sleep_for(500ms);
    expect(!finished.load(), "a silent client was dropped before the service was stopped");
    const auto stopped = std::chrono::steady_clock::now();
    stopping = true;
    serving.join();
    expect(result != WindowsNamedPipeServerResult::Served && std::chrono::steady_clock::now() - stopped < 8s,
        "service stop waited for a silent client");

    std::jthread last([&] { result = server.serveOne(); });
    WindowsNamedPipeAgentClient agent({.pipeName = pipeName, .expectedServerSid = identity.sid,
        .expectedServerImageSha256 = identity.clientHash, .connectTimeout = 2s, .requestTimeout = 5s});
    const auto status = agent.sessionStatus();
    last.join();
    expect(status.error == LocalAgentError::None && result == WindowsNamedPipeServerResult::Served,
        "an answering client was refused while the service stopped");
}

void coldTeardownAndSerialAdmissionLeaveTimeForReplacementConnect()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    namespace diag = devour::diagnostics;
    using Queue = detail::WindowsNamedPipeRequestQueue;
    Queue queue;
    std::vector<unsigned> order;
    std::future<void> maintenance;
    std::optional<Queue::Reservation> owner;
    owner.emplace(queue, Queue::Clock::now() + 4s, false);
    const auto queueCall = [&](const unsigned number, const bool recovery) {
        return std::async(std::launch::async, [&, number, recovery] {
            Queue::Reservation reservation(queue, Queue::Clock::now() + 4s, false, {}, recovery);
            expect(reservation.admitted(), "queued call lost its deadline in the test");
            order.push_back(number);
        });
    };
    const auto waitUntilQueued = [&](const std::size_t count) {
        const auto until = Queue::Clock::now() + 2s;
        while (queue.pending() < count && Queue::Clock::now() < until) std::this_thread::yield();
        return queue.pending() == count;
    };
    maintenance = queueCall(0U, false);
    const bool maintenanceQueued = waitUntilQueued(1U);
    auto replacement = queueCall(1U, true);
    const bool bothQueued = waitUntilQueued(2U);
    owner.reset();
    replacement.get();
    maintenance.get();
    expect(maintenanceQueued && bothQueued && order == std::vector<unsigned>{1U, 0U},
        "replacement Connect entered the ordinary pipe behind queued maintenance");

    struct BoundCleanup final : IProtectionControl {
        std::atomic<std::int64_t> cleanupBudgetMs{-1};
        std::atomic<unsigned> connects{0U};
        protection::Generation captureGeneration() const noexcept override { return {}; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest& request,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>&) override
        {
            if (request.command == LocalAgentCommand::DisconnectSession) {
                cleanupBudgetMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                    localAgentResponseDeadline - std::chrono::steady_clock::now()).count();
                std::this_thread::sleep_until(localAgentResponseDeadline + 10ms);
                return {.requestId = request.context.requestId, .session = LocalAgentSessionResult{}};
            }
            if (request.command == LocalAgentCommand::ConnectSession) ++connects;
            return {.requestId = request.context.requestId,
                .session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Connected,
                    .selection = request.sessionSelection}};
        }
    };
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    const auto native = std::make_shared<BoundCleanup>();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes},
        .acceptTimeout = 3s, .requestTimeout = 1s, .protectionControl = native});
    expect(server.prepareListener(), "could not prime the recovery pipe fixture");
    std::jthread serving([&] { (void)server.serveOne(); (void)server.serveOne(); });
    WindowsNamedPipeAgentClient client({.pipeName = pipeName, .expectedServerSid = identity.sid,
        .expectedServerImageSha256 = identity.clientHash, .connectTimeout = 2s});
    const auto started = diag::SpanClock::now();
    {
        const diag::RequestDeadlineScope deadline(started + 700ms);
        const diag::RequestDeadlineScope laterRead(started + 2s);
        expect(client.disconnectSession("disconnect-session:44444444-4444-4444-8444-444444444444").error ==
            LocalAgentError::Unavailable, "a lost cleanup response was treated as confirmed");
    }
    const auto elapsed = diag::SpanClock::now() - started;
    const diag::RequestPurposeScope purpose(diag::RecoveryRequestPurpose);
    const auto connected = client.connectSession({.profileId = "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 14U,
        .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
        "connect-session:55555555-5555-4555-8555-555555555555");
    expect(native->cleanupBudgetMs > 0 && native->cleanupBudgetMs <= 700 && elapsed < 2s &&
            connected.succeeded() && native->connects == 1U,
        "bounded cleanup renewed its outer deadline or prevented native replacement dispatch");
}

void oldOwnedClockFailureRecoversThroughFreshAuthenticatedProof()
{
    using namespace devour::agent;
    struct TransientCheckpoint final : IStageProfileJournal {
        explicit TransientCheckpoint(std::shared_ptr<WindowsStageProfileJournal> value) : durable(std::move(value)) {}
        StageProfileJournalLoad load() override { return durable->load(); }
        StageProfileJournalError prepare(const std::string& key, const LocalAgentPayloadDigest& digest,
            const StageProfileRequest& request) override { return durable->prepare(key, digest, request); }
        StageProfileJournalError markApplied(const std::string& key, const LocalAgentPayloadDigest& digest,
            const LocalAgentError result) override { return durable->markApplied(key, digest, result); }
        StageProfileJournalError markAcknowledged(const std::string& key,
            const LocalAgentPayloadDigest& digest) override { return durable->markAcknowledged(key, digest); }
        StageProfileJournalError invalidateValidity(const LocalAgentSessionSelection& selection,
            const LocalAgentSessionError failure) override { return durable->invalidateValidity(selection, failure); }
        StageProfileJournalError checkpointValidity(const LocalAgentSessionSelection& selection,
            const ProfileValidityClockSample& checkpoint) override {
            return failCheckpoint ? StageProfileJournalError::StorageFailure : durable->checkpointValidity(selection, checkpoint);
        }
        StageProfileJournalError revalidateClockFailure(const LocalAgentSessionSelection& selection,
            const ProfileValidityClockSample& checkpoint) override { return durable->revalidateClockFailure(selection, checkpoint); }
        std::shared_ptr<WindowsStageProfileJournal> durable;
        std::atomic<bool> failCheckpoint{false};
    };
    TemporaryDirectory temporary;
    auto generated = generateAgentEncryptionIdentity();
    expect(generated.loaded(), "clock repair IPC identity generation failed");
    auto material = std::make_shared<AgentEncryptionIdentityMaterial>(std::move(*generated.material));
    auto clock = std::make_shared<AuthenticatedProfileValidityClock>(std::make_shared<SystemProfileValidityClock>(), *material);
    const auto challenge = sampleProfileValidityCapabilities(*clock);
    const auto sampled = clock->sample();
    expect(challenge && sampled, "clock repair IPC authenticated challenge unavailable");
    const auto now = sampled->wallUnixSeconds;
    const AgentProfileValidity bounds{.issuedAtUnixSeconds = now - 1U, .refreshAfterUnixSeconds = now + 100U,
        .notBeforeUnixSeconds = now - 1U, .offlineUsableUntilUnixSeconds = now + 300U,
        .continueExistingUntilUnixSeconds = now + 600U, .notAfterUnixSeconds = now + 900U,
        .epoch = 7U, .bootSessionId = challenge->profileBootId,
        .bootElapsedMilliseconds = challenge->profileBootElapsedMilliseconds};
    const auto staged = stageRequest(material->identity, 1U, 42U, true, bounds);
    const auto digest = stageProfilePayloadDigest(staged);
    const auto key = stageProfileIdempotencyKey(staged);
    auto journal = std::make_shared<WindowsStageProfileJournal>(temporary.path(), clock);
    auto transient = std::make_shared<TransientCheckpoint>(journal);
    const LocalAgentSessionSelection selected{.profileId = staged.profileId, .deviceId = staged.deviceId,
        .manifestVersion = staged.manifestVersion};
    expect(digest && journal->prepare(key, *digest, staged) == StageProfileJournalError::None &&
        journal->markApplied(key, *digest, LocalAgentError::None) == StageProfileJournalError::None,
        "clock repair IPC applied fixture failed");
    // This compatibility repair applies only to old same-boot receipts. A
    // terminal ClockUntrusted on a newly accepted v3 policy needs fresh API
    // authority, so constructing the old record with today's markApplied()
    // alone would test a different admission rule.
    retainSameBootOnlyV2Journal(journal->journalPath());
    const auto legacy = journal->load();
    expect(legacy.loaded() && legacy.record->validityAnchor && !legacy.record->validityAcceptancePolicy &&
        legacy.record->payloadDigest == *digest && legacy.record->idempotencyKey == key &&
        legacy.record->request.validity == staged.validity &&
        journal->invalidateValidity(selected, LocalAgentSessionError::ClockUntrusted) == StageProfileJournalError::None,
        "clock repair IPC old same-boot failure fixture failed");
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes, .supportedProtocols = {"wg_adaptive"}},
        .stageJournal = transient, .validityClock = clock, .sharedEncryptionIdentity = material});
    bool served = true;
    std::jthread serving([&] {
        for (unsigned count = 0U; count != 3U; ++count)
            if (server.serveOne() != WindowsNamedPipeServerResult::Served) served = false;
    });
    auto agent = client(pipeName, identity, identity.clientHash);
    const auto capabilities = agent.capabilities();
    transient->failCheckpoint = true;
    const auto refused = agent.stageProfile(cloneStageRequest(staged));
    const auto afterSharingFailure = journal->load();
    transient->failCheckpoint = false;
    const auto replay = agent.stageProfile(cloneStageRequest(staged));
    serving.join();
    const auto recovered = journal->load();
    expect(refused.error == LocalAgentError::Rejected && afterSharingFailure.loaded() &&
        afterSharingFailure.record->validityFailure == LocalAgentSessionError::None,
        "a transient checkpoint write permanently poisoned the signed clock");
    expect(served && capabilities.available && replay.succeeded() && server.stagedProfileCount() == 1U &&
        recovered.loaded() && recovered.record->validityFailure == LocalAgentSessionError::None &&
        recovered.record->request.validity == staged.validity && recovered.record->payloadDigest == *digest &&
        recovered.record->idempotencyKey == key && recovered.record->request.manifestVersion == staged.manifestVersion &&
        recovered.record->validityAcceptancePolicy &&
        recovered.record->validityAcceptancePolicy->originalOfflineUsableUntilUnixSeconds ==
            staged.validity->offlineUsableUntilUnixSeconds &&
        recovered.record->validityAcceptancePolicy->originalBootId == legacy.record->validityAnchor->bootId,
        "old own ClockUntrusted remained poisoned or fresh proof changed signed bounds/identity");
}

void obsoleteSchema2StageRecoversWithoutDecryptingOrRenewing()
{
    for (const bool anotherBoot : {false, true}) {
        TemporaryDirectory temporary;
        devour::agent::WindowsDpapiAgentEncryptionIdentityStore identityStore(temporary.path());
        auto material = identityStore.loadOrCreate();
        expect(material.loaded(), "schema2 recovery identity unavailable");
        const auto publicIdentity = material.material->identity;
        auto sample = devour::agent::SystemProfileValidityClock{}.sample();
        expect(sample.has_value(), "platform validity clock unavailable");
        const auto now = sample->wallUnixSeconds;
        if (anotherBoot) {
            sample->bootId = std::string(64U, 'f');
        } else {
            sample->wallUnixSeconds = 1000U;
        }
        const auto bounds = [](const std::uint64_t base, const std::string& bootId,
            const std::uint64_t bootElapsedMilliseconds) {
            return devour::agent::AgentProfileValidity{
                .issuedAtUnixSeconds = base - 1U,
                .refreshAfterUnixSeconds = base + 100U,
                .notBeforeUnixSeconds = base,
                .offlineUsableUntilUnixSeconds = base + 300U,
                .continueExistingUntilUnixSeconds = base + 600U,
                .notAfterUnixSeconds = base + 900U,
                .epoch = 7U,
                .bootSessionId = bootId,
                .bootElapsedMilliseconds = bootElapsedMilliseconds,
            };
        };
        const auto oldClock =
            std::make_shared<devour::agent::AuthenticatedProfileValidityClock>(
                std::make_shared<FixedValidityClock>(*sample), *material.material);
        const auto oldChallenge = devour::agent::sampleProfileValidityCapabilities(*oldClock);
        expect(oldChallenge.has_value(), "obsolete fixture challenge unavailable");
        auto old = stageRequest(publicIdentity, 1U, 42U, true,
            bounds(sample->wallUnixSeconds, oldChallenge->profileBootId,
                oldChallenge->profileBootElapsedMilliseconds));
        auto corrupted = std::vector<std::uint8_t>(
            old.candidates.front().encryptedConfiguration.bytes().begin(),
            old.candidates.front().encryptedConfiguration.bytes().end());
        corrupted.back() ^= 1U;
        old.candidates.front().encryptedConfiguration = SecretBytes(std::move(corrupted));
        const auto digest = devour::agent::stageProfilePayloadDigest(old);
        expect(digest.has_value(), "schema2 old stage digest unavailable");
        const auto oldKey = devour::agent::stageProfileIdempotencyKey(old);
        devour::agent::WindowsStageProfileJournal journal(temporary.path(),
            oldClock);
        expect(journal.prepare(oldKey, *digest, old) ==
            devour::agent::StageProfileJournalError::None,
            "schema2 obsolete journal seed failed");
        if (anotherBoot) {
            expect(journal.markApplied(oldKey, *digest, LocalAgentError::None) ==
                devour::agent::StageProfileJournalError::None,
                "schema2 obsolete applied seed failed");
        }
        // RBSJ0002 accepted state was bound to its original boot. Newly
        // accepted v3 state intentionally survives that boot change until its
        // original offline deadline, so seed the actual pre-policy wrapper.
        retainSameBootOnlyV2Journal(journal.journalPath());
        const auto obsolete = journal.load();
        expect(obsolete.loaded() && !obsolete.record->validityAcceptancePolicy &&
            obsolete.record->request.validity == old.validity &&
            obsolete.record->payloadDigest == *digest && obsolete.record->idempotencyKey == oldKey,
            "obsolete schema2 fixture changed its signed payload or gained cross-boot authority");
        const auto processIdentity = testIdentity();
        const auto pipeName = uniquePipeName();
        ChildProcess server(L"happy", pipeName, processIdentity.sid,
            processIdentity.clientHash, 4U, temporary.path());
        auto agent = client(pipeName, processIdentity, processIdentity.serverHash);
        const auto capabilities = agent.capabilities();
        expect(capabilities.available && capabilities.profileBootId.has_value() &&
            devour::agent::isValidProfileBootSessionId(*capabilities.profileBootId) &&
            capabilities.profileBootElapsedMilliseconds.has_value() &&
            *capabilities.profileBootElapsedMilliseconds >= sample->elapsedMilliseconds,
            "obsolete schema2 blocked service startup or attempted envelope decryption");
        expect(agent.stageProfile(std::move(old)).error ==
                (anotherBoot ? LocalAgentError::ClockUntrusted : LocalAgentError::ProfileExpired),
            "obsolete schema2 exact replay renewed old signed validity");
        const auto refused = journal.load();
        expect(refused.loaded() && !refused.record->validityAcceptancePolicy &&
            refused.record->request.validity == obsolete.record->request.validity &&
            refused.record->payloadDigest == *digest && refused.record->idempotencyKey == oldKey &&
            refused.record->validityAnchor == obsolete.record->validityAnchor &&
            refused.record->validityFailure == (anotherBoot ? devour::agent::LocalAgentSessionError::ClockUntrusted :
                devour::agent::LocalAgentSessionError::ProfileExpired),
            "obsolete schema2 refusal changed the original deadline, binding or rollback floor");
        expect(agent.stageProfile(stageRequest(publicIdentity, 1U, 43U, true,
                bounds(now, std::string(64U, 'e'),
                    *capabilities.profileBootElapsedMilliseconds))).error == LocalAgentError::ClockUntrusted,
            "previous-boot unstaged higher version bypassed the boot challenge");
        expect(agent.stageProfile(stageRequest(publicIdentity, 1U, 43U,
                true, bounds(now, *capabilities.profileBootId,
                    *capabilities.profileBootElapsedMilliseconds))).succeeded(),
            "fresh authenticated successor could not replace obsolete stage");
        expect(server.wait() == 0U, "schema2 recovery helper failed");
        const auto fresh = journal.load();
        expect(fresh.loaded() && fresh.record->request.manifestVersion == 43U &&
            fresh.record->validityAnchor.has_value() &&
            fresh.record->phase == devour::agent::StageProfileJournalPhase::Acknowledged,
            "fresh schema2 acknowledgement or anchor was not durable");
    }
}

void legacyStageUpgradeKeepsIdentityAndRecoversSession()
{
    using devour::agent::StageProfileJournalPhase;
    using devour::agent::WindowsWireGuardSessionOperation;
    for (const auto phase : {StageProfileJournalPhase::Prepared,
             StageProfileJournalPhase::Applied, StageProfileJournalPhase::Acknowledged}) {
        TemporaryDirectory temporary;
        devour::agent::WindowsDpapiAgentEncryptionIdentityStore identityStore(temporary.path());
        auto material = identityStore.loadOrCreate();
        expect(material.loaded(), "legacy upgrade identity unavailable");
        const auto publicIdentity = material.material->identity;
        auto old = stageRequest(publicIdentity);
        const LocalAgentSessionSelection selected{
            .profileId = old.profileId, .deviceId = old.deviceId,
            .manifestVersion = old.manifestVersion, .candidateId = old.candidates.front().id,
        };
        // Corrupt the old envelope, not its journal digest: upgrade must not
        // authenticate or activate obsolete ciphertext at all.
        auto opaque = std::vector<std::uint8_t>(old.candidates.front().encryptedConfiguration.bytes().begin(),
            old.candidates.front().encryptedConfiguration.bytes().end());
        opaque.back() ^= 1U;
        old.candidates.front().encryptedConfiguration = SecretBytes(std::move(opaque));
        const auto bytes = devour::tests::legacyStageJournal(devour::tests::legacyStagePayload(old),
            devour::agent::stageProfileIdempotencyKey(old), phase,
            phase == StageProfileJournalPhase::Prepared ? LocalAgentError::Rejected : LocalAgentError::None);
        devour::agent::WindowsStageProfileJournal stageJournal(temporary.path());
        expect(devour::profile::storage::atomicWriteFile(stageJournal.journalPath(), bytes) ==
            devour::profile::storage::AtomicWriteError::None, "legacy pipe fixture write failed");
        devour::agent::WindowsWireGuardSessionJournal sessionJournal(temporary.path());
        const std::string oldConnectKey = "connect-session:44444444-4444-4444-8444-444444444444";
        expect(sessionJournal.prepare(WindowsWireGuardSessionOperation::Connect, oldConnectKey, selected) ==
                devour::agent::WindowsWireGuardSessionJournalError::None &&
            sessionJournal.markApplied(oldConnectKey, devour::agent::LocalAgentSessionError::None,
                devour::agent::WindowsWireGuardAdapterError::None, LocalAgentConnectionState::Connected) ==
                devour::agent::WindowsWireGuardSessionJournalError::None,
            "legacy active session fixture failed");

        const auto processIdentity = testIdentity();
        const auto pipeName = uniquePipeName();
        ChildProcess server(L"session", pipeName, processIdentity.sid,
            processIdentity.clientHash, 9U, temporary.path());
        auto agent = client(pipeName, processIdentity, processIdentity.serverHash);
        const auto capabilities = agent.capabilities();
        expect(capabilities.available && capabilities.profileBootId && capabilities.profileBootElapsedMilliseconds,
            "legacy upgrade blocked agent startup");
        const auto preservedIdentity = agent.encryptionIdentity();
        expect(preservedIdentity.succeeded() && preservedIdentity.identity->keyId == publicIdentity.keyId &&
            preservedIdentity.identity->publicKey == publicIdentity.publicKey,
            "legacy upgrade rotated the HPKE identity");
        const auto recovered = agent.sessionStatus();
        const auto recoveredJournal = sessionJournal.load();
        expect(recovered.state == LocalAgentConnectionState::Disconnected && !recovered.selection &&
            recovered.sessionError == devour::agent::LocalAgentSessionError::RecoveryFailure &&
            recoveredJournal.loaded() && recoveredJournal.record->phase ==
                devour::agent::WindowsWireGuardSessionJournalPhase::Acknowledged &&
            recoveredJournal.record->state == LocalAgentConnectionState::Disconnected &&
            recoveredJournal.record->result == devour::agent::LocalAgentSessionError::RecoveryFailure &&
            recoveredJournal.record->idempotencyKey == oldConnectKey && recoveredJournal.record->selection == selected,
            "legacy upgrade skipped cleanup or failed to durably acknowledge its recovered outcome");
        const auto deniedConnect = agent.connectSession(selected,
            "connect-session:44444444-4444-4444-8444-444444444445");
        expect(deniedConnect.error == LocalAgentError::None &&
            deniedConnect.sessionError == devour::agent::LocalAgentSessionError::ProfileExpired,
            "legacy cached activation did not return the renewal-triggering error");
        expect(agent.stageProfile(std::move(old)).error == LocalAgentError::ProfileExpired,
            "legacy cached stage was reported applied or lacked typed renewal error");
        const auto afterDeniedLegacy = sessionJournal.load();
        expect(afterDeniedLegacy.loaded() && afterDeniedLegacy.record == recoveredJournal.record,
            "rejected legacy activation mutated the acknowledged recovered session journal");
        // Match production issuance: the authenticated elapsed/proof pair is
        // sampled immediately before issuing a successor, not at startup.
        // Reusing the startup pair after the recovery IPC sequence counts
        // that sequence again in the signed-time projection and can make a
        // healthy raw clock appear behind the durable effective-time floor.
        const auto issuance = agent.capabilities();
        expect(issuance.available && issuance.profileBootId && issuance.profileBootElapsedMilliseconds,
            "fresh upgrade issuance challenge unavailable");
        const auto sample = devour::agent::SystemProfileValidityClock{}.sample();
        expect(sample.has_value(), "legacy upgrade clock unavailable");
        const auto now = sample->wallUnixSeconds;
        const devour::agent::AgentProfileValidity bounds{
            .issuedAtUnixSeconds = now - 1U, .refreshAfterUnixSeconds = now + 100U,
            .notBeforeUnixSeconds = now - 1U, .offlineUsableUntilUnixSeconds = now + 300U,
            .continueExistingUntilUnixSeconds = now + 600U, .notAfterUnixSeconds = now + 900U,
            .epoch = 7U, .bootSessionId = *issuance.profileBootId,
            .bootElapsedMilliseconds = *issuance.profileBootElapsedMilliseconds,
        };
        expect(agent.stageProfile(stageRequest(publicIdentity, 1U, 43U, true, bounds)).succeeded(),
            "fresh authenticated schema2 successor was rejected");
        const auto afterFreshStage = sessionJournal.load();
        expect(afterFreshStage.loaded() && afterFreshStage.record == recoveredJournal.record,
            "fresh profile staging replaced the session operation before connect");
        auto freshSelection = selected;
        freshSelection.manifestVersion = 43U;
        const auto freshConnect = agent.connectSession(freshSelection,
            "connect-session:44444444-4444-4444-8444-444444444446");
        expect(freshConnect.succeeded(),
            "fresh upgraded session could not connect: phase=" + std::to_string(static_cast<unsigned>(phase)) +
            " error=" + std::string(devour::agent::localAgentErrorCode(freshConnect.error)) +
            " session=" + std::string(devour::agent::localAgentSessionErrorCode(freshConnect.sessionError)) +
            " adapter=" + freshConnect.adapterErrorCode +
            " ipc=" + std::to_string(static_cast<unsigned>(agent.lastError())));
        expect(agent.disconnectSession("disconnect-session:55555555-5555-4555-8555-555555555555").succeeded(),
            "upgraded session did not cleanly disconnect");
        expect(server.wait() == 0U, "legacy upgrade helper rejected the flow");
        const auto fresh = stageJournal.load();
        expect(fresh.loaded() && !fresh.record->legacyRetired && fresh.record->request.manifestVersion == 43U &&
            fresh.record->phase == StageProfileJournalPhase::Acknowledged && fresh.record->validityAnchor,
            "upgraded stage lost its durable version/anchor/ACK");
    }
}

devour::agent::OpenVpnLanConnectRequest syntheticLanRequest()
{
    return {.profile = SecretBytes(std::vector<std::uint8_t>{'c', 'l', 'i', 'e', 'n', 't', '\n'}),
        .routesText = "10.20.0.0/16", .serverNameOverride = "lan.example.test"};
}

void lanPipeIsIndependentAndAcknowledgesOnlyItsSession()
{
    TemporaryDirectory temporary;
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName() + L"-lan";
    ChildProcess server(L"lan", pipeName, identity.sid, identity.clientHash, 12U, temporary.path());
    auto agent = client(pipeName, identity, identity.serverHash);
    const auto caps = agent.capabilities();
    expect(caps.available, "LAN capability exchange failed: admission=" +
        std::string(devour::agent::localAgentErrorCode(caps.admissionError)) +
        " transport=" + std::to_string(static_cast<unsigned>(agent.lastError())));
    expect(caps.supportedProtocols.empty() && !caps.sessionCommandsAvailable &&
        !caps.healthCommandAvailable && !caps.profileBootId, "LAN lane advertised primary capability or issuance proof");
    expect(agent.openVpnLanStatus().available, "LAN status capability unavailable");
    const auto connected = agent.connectOpenVpnLan(syntheticLanRequest(),
        "openvpn-lan-connect:11111111-1111-4111-8111-111111111111");
    expect(connected.error == LocalAgentError::None && connected.connected && connected.nativeAuthenticated &&
        connected.protectionRetained && connected.interfaceLuid == 0x123456789U &&
        connected.routes == std::vector<std::string>{"10.20.0.0/16"}, "LAN connect lost authenticated scoped status");
    expect(agent.openVpnLanStatus().connected, "ACK did not retain LAN connection");
    const auto disconnected = agent.disconnectOpenVpnLan("openvpn-lan-disconnect:22222222-2222-4222-8222-222222222222");
    expect(disconnected.error == LocalAgentError::None && !disconnected.connected && disconnected.protectionRetained,
        "LAN disconnect released protection implicitly");
    expect(!agent.releaseOpenVpnLanProtection("openvpn-lan-release-protection:33333333-3333-4333-8333-333333333333").protectionRetained,
        "explicit LAN release failed");
    expect(agent.encryptionIdentity().error == LocalAgentError::CapabilityUnavailable, "LAN lane exposed primary HPKE identity");
    // Decodable staged metadata; lane dispatch must reject before decryption/journal access.
    StageProfileRequest stage{.profileId = "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 1U,
        .expectedExitRegion = "de", .connectGraceSeconds = 30U};
    stage.candidates.push_back({.id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", .entryCode = "enx_01",
        .faultDomain = "enx/rack-a", .protocol = "wg_adaptive", .priority = 100U,
        .transport = CandidateTransport::Udp, .envelopeVersion = 1U, .recipientKeyId = "device-key-1",
        .encryptedConfiguration = SecretBytes(std::vector<std::uint8_t>{1U, 2U, 3U})});
    stage.candidates.push_back({.id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", .entryCode = "enx_02",
        .faultDomain = "enx/rack-b", .protocol = "wg_adaptive", .priority = 90U,
        .transport = CandidateTransport::Udp, .envelopeVersion = 1U, .recipientKeyId = "device-key-1",
        .encryptedConfiguration = SecretBytes(std::vector<std::uint8_t>{4U, 5U, 6U})});
    expect(agent.stageProfile(std::move(stage)).error == LocalAgentError::CapabilityUnavailable,
        "LAN lane accepted primary stage or rejected too late");
    expect(agent.connectSession({.profileId = "22222222-2222-4222-8222-222222222222",
            .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 1U,
            .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
        "connect-session:44444444-4444-4444-8444-444444444444").error == LocalAgentError::CapabilityUnavailable,
        "LAN lane reached primary session connect");
    expect(agent.sessionHealth().error == LocalAgentError::CapabilityUnavailable, "LAN lane reached primary health");
    expect(agent.tunnelRoute().error == LocalAgentError::CapabilityUnavailable, "LAN lane exposed primary route");
    expect(agent.releaseProtection("release-protection:55555555-5555-4555-8555-555555555555").error == LocalAgentError::CapabilityUnavailable,
        "LAN lane released primary protection");
    expect(server.wait() == 0U, "LAN helper observed wrong ACK ownership or primary storage mutation");
}

void unconfiguredLanStatusUsesAuthenticatedIsolatedLane()
{
    using namespace devour::agent;
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName() + L"-lan";
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes},
        .acceptTimeout = std::chrono::seconds{5}, .openVpnLanCommandsOnly = true});
    auto served = WindowsNamedPipeServerResult::TimedOut;
    std::jthread serving([&] { served = server.serveOne(); });
    auto agent = client(pipeName, identity, identity.clientHash);
    const auto status = agent.openVpnLanStatus();
    serving.join();
    expect(served == WindowsNamedPipeServerResult::Served && status.error == LocalAgentError::CapabilityUnavailable &&
        !status.available && !status.connected && !status.protectionRetained,
        "unconfigured LAN lane did not give an authenticated unavailable status");

    auto missing = WindowsNamedPipeAgentClient({.pipeName = uniquePipeName() + L"-lan",
        .expectedServerSid = identity.sid, .expectedServerImageSha256 = identity.clientHash});
    const auto started = std::chrono::steady_clock::now();
    const auto missingStatus = missing.openVpnLanStatus();
    expect(missingStatus.error == LocalAgentError::Unavailable &&
        std::chrono::steady_clock::now() - started < std::chrono::seconds{2},
        "missing service waited for the default pipe timeout or looked like a known unconfigured session");

    const auto gonePipe = uniquePipeName();
    WindowsNamedPipeAgentClient gone({.pipeName = gonePipe, .expectedServerSid = identity.sid,
        .expectedServerImageSha256 = identity.clientHash, .connectTimeout = std::chrono::milliseconds{200},
        .requestTimeout = std::chrono::milliseconds{200}});
    {
        WindowsNamedPipeAgentServer running({.pipeName = gonePipe, .allowedClientSid = identity.sid,
            .allowedClientImageSha256 = identity.clientHash,
            .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
                .maximumRequestBytes = MaximumAgentRequestBytes},
            .acceptTimeout = std::chrono::seconds{5}});
        std::jthread answering([&] { served = running.serveOne(); });
        expect(gone.capabilities().available && gone.serviceProcess() == GetCurrentProcessId(),
            "an answering service was not observed");
    }
    const auto left = gone.sessionHealth();
    expect(left.error == LocalAgentError::Unavailable && left.unanswered && gone.serviceProcess() == 0U,
        "a service that left was still called busy");
}

void replacedServiceIsNotTheSlowOneBeforeIt()
{
    using namespace devour::agent;
    TemporaryDirectory temporary;
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName() + L"-lan";
    auto agent = client(pipeName, identity, identity.serverHash);
    for (unsigned run = 0U; run < 2U; ++run) {
        ChildProcess server(L"lan", pipeName, identity.sid, identity.clientHash, 12U, temporary.path());
        // A decoded refusal is an answer, whatever it says.
        const auto answered = agent.sessionHealth();
        expect(answered.error == LocalAgentError::CapabilityUnavailable && !answered.unanswered &&
                agent.serviceProcess() == server.processId(),
            "a restarted service was not told apart by its process");
        server.terminate(0U);
    }
    expect(agent.sessionHealth().unanswered && agent.serviceProcess() == 0U, "a killed service was still called running");
    // Busy pipe instances may already belong to its successor.
    detail::WindowsNamedPipeRequestQueue queue;
    queue.observeEndpoint(7U);
    queue.refreshEndpoint([](std::uint64_t) { return true; });
    expect(queue.endpoint() == 7U, "a busy service was forgotten");
    queue.refreshEndpoint([](std::uint64_t) { return false; });
    expect(queue.endpoint() == 0U, "busy pipe instances revived a service that had ended");
}

void lanAcknowledgementFailureRetainsGuardAndAbandonsOnlyLan()
{
    TemporaryDirectory temporary;
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName() + L"-lan";
    ChildProcess server(L"lan-ack-fail", pipeName, identity.sid, identity.clientHash, 2U, temporary.path());
    auto agent = client(pipeName, identity, identity.serverHash);
    const auto failed = agent.connectOpenVpnLan(syntheticLanRequest(),
        "openvpn-lan-connect:11111111-1111-4111-8111-111111111111");
    expect(failed.error == LocalAgentError::Unavailable && failed.errorCode == "lan_ipc_failure",
        "LAN failed ACK was reported successful");
    const auto reconciled = agent.openVpnLanStatus();
    expect(reconciled.available && !reconciled.connected && reconciled.protectionRetained && !reconciled.nativeAuthenticated,
        "LAN failed ACK did not abandon dedicated instance while retaining guard");
    expect(server.wait() == 0U, "failed LAN ACK touched primary journal or did not invoke abandon exactly once");
}

void rawFrameWrite(HANDLE pipe, devour::agent::LocalAgentWireBytes frame)
{
    const auto size = static_cast<std::uint32_t>(frame.size());
    const std::array<std::uint8_t, 4U> header{static_cast<std::uint8_t>(size >> 24U),
        static_cast<std::uint8_t>(size >> 16U), static_cast<std::uint8_t>(size >> 8U), static_cast<std::uint8_t>(size)};
    DWORD written = 0U;
    expect(WriteFile(pipe, header.data(), 4U, &written, nullptr) && written == 4U, "test frame header write failed");
    const bool success = WriteFile(pipe, frame.data(), size, &written, nullptr) && written == size;
    devour::profile::secureWipe(frame);
    expect(success, "test frame body write failed");
}

devour::agent::LocalAgentWireBytes rawFrameRead(HANDLE pipe)
{
    std::array<std::uint8_t, 4U> header{};
    DWORD read = 0U;
    expect(ReadFile(pipe, header.data(), 4U, &read, nullptr) && read == 4U, "test frame header read failed");
    const auto size = (static_cast<std::uint32_t>(header[0]) << 24U) |
        (static_cast<std::uint32_t>(header[1]) << 16U) | (static_cast<std::uint32_t>(header[2]) << 8U) | header[3];
    expect(size > 0U && size <= MaximumAgentRequestBytes, "test response bound invalid");
    devour::agent::LocalAgentWireBytes frame(size);
    std::size_t offset = 0U;
    while (offset < size) {
        expect(ReadFile(pipe, frame.data() + offset, size - static_cast<DWORD>(offset), &read, nullptr) && read > 0U,
            "test frame body read failed");
        offset += read;
    }
    return frame;
}

UniqueHandle authenticatedRawPipe(const std::wstring& pipeName)
{
    using namespace devour::agent;
    HANDLE raw = INVALID_HANDLE_VALUE;
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds{2};
    while (raw == INVALID_HANDLE_VALUE && std::chrono::steady_clock::now() < until) {
        raw = CreateFileW(pipeName.c_str(), FILE_GENERIC_READ | FILE_WRITE_DATA, 0U, nullptr, OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        if (raw == INVALID_HANDLE_VALUE) std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }
    expect(raw != INVALID_HANDLE_VALUE, "bounded raw IPC fixture could not open its pipe");
    UniqueHandle pipe(raw);
    LocalAgentNonce nonce{};
    nonce.fill(0x73U);
    rawFrameWrite(pipe.get(), encodeClientHello(nonce));
    const auto hello = decodeServerHello(rawFrameRead(pipe.get()));
    expect(hello.decoded() && hello.value->echoedClientNonce == nonce, "bounded raw IPC handshake failed");
    rawFrameWrite(pipe.get(), encodeClientFinish(hello.value->serverNonce));
    return pipe;
}

void privateExplicitStartGrantRequiresSeparateNegotiationOnRealPipe()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    struct PrivateGrant final : IProtectionControl {
        protection::Generation generation = [] {
            protection::Generation value; value.machineSessionId.fill(7U); value.value = 42U; return value;
        }();
        unsigned explicitRequests{0U};
        protection::Generation captureGeneration() const noexcept override { return generation; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest& request,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>&) override
        {
            if (request.explicitStartAuthorityRequest) ++explicitRequests;
            // Deliberately include the grant even for unnegotiated requests:
            // the production transport must enforce response negotiation.
            return {.requestId = request.context.requestId,
                .protection = ProtectionSnapshot{.error = protection::ProtectionError::None, .explicitStartAuthority = generation}};
        }
    };
    const auto identity = testIdentity(); const auto pipeName = uniquePipeName();
    auto control = std::make_shared<PrivateGrant>();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes}, .acceptTimeout = 750ms, .protectionControl = control});
    std::array<WindowsNamedPipeServerResult, 3U> served{};
    std::exception_ptr serverError;
    std::jthread serving([&] { try { for (auto& result : served) result = server.serveOne(); }
        catch (...) { serverError = std::current_exception(); } });
    auto native = client(pipeName, identity, identity.clientHash);
    const auto ordinary = native.protectionStatus();
    const auto ordinaryTransport = native.lastError();
    const auto explicitStart = native.protectionStatusForExplicitStart();
    const auto explicitStartTransport = native.lastError();
    const LocalAgentRequestContext requestContext{.requestId = "11111111-1111-4111-8111-111111111111",
        .deadlineUnixMilliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count() + 3000};
    auto pipe = authenticatedRawPipe(pipeName);
    rawFrameWrite(pipe.get(), encodeProtectionStatusRequest(requestContext));
    const auto legacyBytes = rawFrameRead(pipe.get());
    const auto legacy = decodeLocalAgentResponse(legacyBytes);
    expect(legacy.decoded() && legacy.value->protection, "private grant fixture returned invalid legacy reply");
    rawFrameWrite(pipe.get(), encodeResponseAcknowledgement(legacy.value->requestId));
    expect(decodeResponseAcknowledgementReceipt(rawFrameRead(pipe.get())).decoded(), "private grant legacy ACK failed");
    // Match the native client's lifecycle: the server confirms receipt delivery
    // by observing peer close under the original request deadline.
    pipe = UniqueHandle{};
    serving.join(); if (serverError) std::rethrow_exception(serverError);
    expect(std::ranges::all_of(served, [](const auto result) { return result == WindowsNamedPipeServerResult::Served; }),
        "private explicit Start fixture did not complete every authenticated pipe exchange: " +
        std::to_string(static_cast<unsigned>(served[0])) + "," +
        std::to_string(static_cast<unsigned>(served[1])) + "," +
        std::to_string(static_cast<unsigned>(served[2])));
    expect(ordinaryTransport == WindowsNamedPipeClientError::None &&
        !ordinary.explicitStartAuthority && !ordinary.available,
        "ordinary production status minted explicit Start authority or failed transport: " +
        std::to_string(static_cast<unsigned>(ordinaryTransport)));
    expect(explicitStartTransport == WindowsNamedPipeClientError::None &&
        explicitStart.explicitStartAuthority == control->generation,
        "production explicit Start negotiation lost its private authority: transport=" +
        std::to_string(static_cast<unsigned>(explicitStartTransport)) + ", grant=" +
        std::to_string(explicitStart.explicitStartAuthority ? explicitStart.explicitStartAuthority->value : 0U));
    expect(!explicitStart.available && explicitStart.generation == protection::Generation{} &&
        !explicitStart.lastOwnerStop && !explicitStart.reconnectEpoch,
        "production explicit Start negotiation leaked former-owner status");
    expect(control->explicitRequests == 1U,
        "ordinary status requested an explicit Start grant or explicit negotiation was not dispatched");
    expect(!legacy.value->protection->explicitStartAuthority &&
        nlohmann::json::from_cbor(legacyBytes)[4].size() == 11U,
        "legacy production status exposed an unnegotiated grant or changed its exact reply shape");
}

void ownerStopMarkerReplyRequiresNegotiationOnRealPipe()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    using Json = nlohmann::json;
    struct MarkerProtection final : IProtectionControl {
        protection::Generation generation = [] {
            protection::Generation value; value.machineSessionId.fill(7U); value.value = 42U; return value;
        }();
        bool cleanupPending{false};
        ProtectionSnapshot status() const
        {
            auto stopped = generation; stopped.value = 39U;
            if (cleanupPending) return {.available = true, .phase = protection::ProtectionPhase::RecoveryProtected,
                .generation = generation, .observed = ProtectionObservation::Open,
                .error = protection::ProtectionError::DurableWriteRequired, .lastOwnerStop = generation,
                .ownerStopCleanup = OwnerStopCleanup::Retrying};
            return {.available = true, .generation = generation, .observed = ProtectionObservation::Open,
                .error = protection::ProtectionError::None, .lastOwnerStop = stopped};
        }
        protection::Generation captureGeneration() const noexcept override { return generation; }
        ProtectionSnapshot ownerReleaseStatus(const AuthenticatedDiagnosticActor&) override { return status(); }
        ProtectionSnapshot reconnectStatus(const AuthenticatedDiagnosticActor&, const protection::Generation& epoch) override
        { auto result = status(); result.reconnectEpoch = epoch; return result; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest& request,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>&) override
        {
            if (request.command == LocalAgentCommand::ReleaseOwnedProtection &&
                request.context.idempotencyKey == "owner-stop:77777777-7777-4777-8777-777777777777")
                cleanupPending = true;
            auto result = status();
            if (request.command == LocalAgentCommand::ReleaseOwnedProtection && !cleanupPending)
                result.normalRequestReleased = true;
            return {.requestId = request.context.requestId, .protection = result};
        }
    };
    const auto identity = testIdentity(); const auto pipeName = uniquePipeName();
    auto control = std::make_shared<MarkerProtection>();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes}, .acceptTimeout = 750ms, .protectionControl = control});
    std::array<WindowsNamedPipeServerResult, 8U> served{};
    std::exception_ptr serverError;
    std::jthread serving([&] { try { for (auto& result : served) result = server.serveOne(); }
        catch (...) { serverError = std::current_exception(); } });
    const auto requestContext = [&](std::string key = {}) {
        return LocalAgentRequestContext{.requestId = "11111111-1111-4111-8111-111111111111",
            .deadlineUnixMilliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count() + 3000,
            .idempotencyKey = std::move(key)};
    };
    const auto exchange = [&](const LocalAgentWireBytes& bytes, const std::size_t fields, const bool includesMarker) {
        auto pipe = authenticatedRawPipe(pipeName);
        rawFrameWrite(pipe.get(), bytes);
        const auto responseBytes = rawFrameRead(pipe.get());
        const auto response = decodeLocalAgentResponse(responseBytes);
        expect(response.decoded() && response.value->protection,
            "negotiated marker fixture returned an invalid protection response");
        rawFrameWrite(pipe.get(), encodeResponseAcknowledgement(response.value->requestId));
        expect(decodeResponseAcknowledgementReceipt(rawFrameRead(pipe.get())).decoded(),
            "negotiated marker response was not acknowledged");
        expect(Json::from_cbor(responseBytes)[4].size() == fields &&
            response.value->protection->lastOwnerStop.has_value() == includesMarker,
            "service exposed an unnegotiated watermark or changed a legacy protection reply shape");
    };
    const LocalAgentSessionSelection selected{.profileId = "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 14U,
        .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"};
    exchange(encodeProtectionStatusRequest(requestContext()), 11U, false);
    exchange(encodeProtectionStatusRequest(requestContext(), true), 14U, true);
    exchange(encodeConnectSessionRequest(requestContext("connect-session:44444444-4444-4444-8444-444444444444"),
        selected, {}), 11U, false);
    exchange(encodeConnectSessionRequest(requestContext("connect-session:55555555-5555-4555-8555-555555555555"),
        selected, {}, control->generation), 14U, true);
    auto reconnect = control->generation; --reconnect.value;
    exchange(encodeProtectionReconnectStatusRequest(requestContext(), reconnect), 13U, false);
    exchange(encodeProtectionMutationRequest(requestContext("owner-stop:66666666-6666-4666-8666-666666666666"),
        ProtectionOperation::Release, {.expected = control->generation}), 12U, false);
    exchange(encodeProtectionMutationRequest(requestContext("owner-stop:77777777-7777-4777-8777-777777777777"),
        ProtectionOperation::Release, {.expected = control->generation}), 11U, false);
    auto nativeClient = client(pipeName, identity, identity.clientHash);
    const auto modern = nativeClient.protectionStatus();
    serving.join(); if (serverError) std::rethrow_exception(serverError);
    expect(std::ranges::all_of(served, [](const auto result) { return result == WindowsNamedPipeServerResult::Served; }) &&
        modern.available && modern.lastOwnerStop == control->status().lastOwnerStop &&
        modern.ownerStopCleanup == OwnerStopCleanup::Retrying,
        "production status client did not opt in to the watermark");

    WindowsNamedPipeAgentServer ownerServer({.pipeName = pipeName + L"-protection", .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes}, .acceptTimeout = 750ms,
        .ownerReleaseCommandsOnly = true, .protectionControl = control});
    WindowsNamedPipeServerResult ownerServed{};
    std::exception_ptr ownerError;
    std::jthread ownerServing([&] { try { ownerServed = ownerServer.serveOne(); }
        catch (...) { ownerError = std::current_exception(); } });
    const auto ownerStatus = nativeClient.protectionStatusForOwnerRelease();
    ownerServing.join(); if (ownerError) std::rethrow_exception(ownerError);
    expect(ownerServed == WindowsNamedPipeServerResult::Served && ownerStatus.available &&
        ownerStatus.lastOwnerStop == modern.lastOwnerStop && ownerStatus.ownerStopCleanup == OwnerStopCleanup::Retrying,
        "production owner-release status client did not opt in to the watermark");
}

void liveStageAcknowledgementBarrierSurvivesLostPipeAndReads()
{
    using namespace devour::agent;
    TemporaryDirectory temporary;
    auto generated = generateAgentEncryptionIdentity();
    expect(generated.loaded(), "stage ACK barrier identity fixture failed");
    auto material = std::make_shared<AgentEncryptionIdentityMaterial>(std::move(*generated.material));
    auto journal = std::make_shared<WindowsStageProfileJournal>(temporary.path());
    const auto olderStage = stageRequest(material->identity, 1U, 206U);
    const auto staged = stageRequest(material->identity, 1U, 207U);
    const auto digest = stageProfilePayloadDigest(staged);
    const auto key = stageProfileIdempotencyKey(staged);
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes, .supportedProtocols = {"wg_adaptive"}},
        .stageJournal = journal, .acceptTimeout = std::chrono::seconds{3},
        .requestTimeout = std::chrono::seconds{3}, .sharedEncryptionIdentity = material});
    std::array<WindowsNamedPipeServerResult, 8U> served{};
    std::exception_ptr serverError;
    std::jthread serving([&] {
        try { for (auto& result : served) result = server.serveOne(); }
        catch (...) { serverError = std::current_exception(); }
    });
    auto agent = client(pipeName, identity, identity.clientHash);
    const auto olderSuccess = agent.stageProfile(cloneStageRequest(olderStage));
    {
        auto pipe = authenticatedRawPipe(pipeName);
        const LocalAgentRequestContext context{.requestId = "11111111-1111-4111-8111-111111111111",
            .deadlineUnixMilliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count() + 3000,
            .idempotencyKey = key};
        rawFrameWrite(pipe.get(), encodeStageProfileRequest(context, staged));
        const auto response = decodeLocalAgentResponse(rawFrameRead(pipe.get()));
        expect(response.decoded() && response.value->error == LocalAgentError::None,
            "stage ACK barrier did not reach a successful unacknowledged response");
        // Drop the response without its ACK, then run another command. The
        // response slot is reset by that command, but v207 remains pending in
        // this process and cannot use the restart-only supersession policy.
    }
    const auto capabilities = agent.capabilities();
    const auto obsoleteReplay = agent.stageProfile(cloneStageRequest(olderStage));
    const auto blocked = agent.stageProfile(stageRequest(material->identity, 1U, 208U));
    const auto retried = agent.stageProfile(stageRequest(material->identity, 1U, 208U));
    const auto pending = journal->load();
    const auto replayed = agent.stageProfile(cloneStageRequest(staged));
    const auto acknowledged = journal->load();
    const auto successor = agent.stageProfile(stageRequest(material->identity, 1U, 208U));
    serving.join();
    if (serverError) std::rethrow_exception(serverError);
    expect(served.front() == WindowsNamedPipeServerResult::Served &&
        served[1] == WindowsNamedPipeServerResult::IoFailure &&
        std::all_of(served.begin() + 2, served.end(), [](const auto result) {
            return result == WindowsNamedPipeServerResult::Served;
        }), "lost stage ACK damaged subsequent authenticated pipe requests");
    expect(olderSuccess.succeeded() && obsoleteReplay.error == LocalAgentError::Rejected &&
        capabilities.available && blocked.error == LocalAgentError::Rejected &&
        retried.error == LocalAgentError::Rejected && digest && pending.loaded() &&
        pending.record->phase == StageProfileJournalPhase::Applied &&
        pending.record->request.manifestVersion == 207U && pending.record->idempotencyKey == key &&
        pending.record->payloadDigest == *digest,
        "live stage ACK barrier was erased by a failed delivery, read, obsolete cached replay or rejected successor");
    expect(replayed.succeeded() && acknowledged.loaded() &&
        acknowledged.record->phase == StageProfileJournalPhase::Acknowledged &&
        acknowledged.record->idempotencyKey == key && acknowledged.record->payloadDigest == *digest &&
        successor.succeeded(), "exact replay ACK did not release the live stage successor barrier");
    const auto fresh = journal->load();
    expect(fresh.loaded() && fresh.record->phase == StageProfileJournalPhase::Acknowledged &&
        fresh.record->request.manifestVersion == 208U && fresh.record->result == LocalAgentError::None,
        "acknowledged live stage successor was not durable");
}

void liveStageAcknowledgementBarrierSurvivesUserScopeSwitch()
{
    using namespace devour::agent;
    struct Scopes final : IWindowsClientUserScopes {
        std::array<std::shared_ptr<const WindowsClientUserScope>, 2U> users;
        std::atomic<unsigned> selected{0U};
        WindowsClientUserPolicy snapshot;
        std::optional<WindowsClientUserPolicy> policy() override { return snapshot; }
        bool current(const AuthenticatedDiagnosticActor&) override { return true; }
        std::shared_ptr<const WindowsClientUserScope> resolve(const AuthenticatedDiagnosticActor&) override {
            return users.at(selected.load());
        }
        bool allScopesSane() override { return true; }
    };
    TemporaryDirectory temporary;
    auto scopes = std::make_shared<Scopes>();
    for (unsigned index = 0U; index != scopes->users.size(); ++index) {
        auto generated = generateAgentEncryptionIdentity();
        expect(generated.loaded(), "scope-switch stage ACK identity fixture failed");
        auto scope = std::make_shared<WindowsClientUserScope>();
        scope->scopeDigest = "synthetic-user-" + std::to_string(index);
        scope->identity = std::make_shared<AgentEncryptionIdentityMaterial>(std::move(*generated.material));
        scope->clock = std::make_shared<AuthenticatedProfileValidityClock>(
            std::make_shared<SystemProfileValidityClock>(), *scope->identity);
        scope->stageJournal = std::make_shared<WindowsStageProfileJournal>(
            temporary.path() / std::to_string(index), scope->clock);
        scopes->users[index] = std::move(scope);
    }
    const auto& owner = scopes->users[0];
    const auto staged = stageRequest(owner->identity->identity, 1U, 207U);
    const auto digest = stageProfilePayloadDigest(staged);
    const auto key = stageProfileIdempotencyKey(staged);
    const auto identity = testIdentity();
    const std::string sid(identity.sid.begin(), identity.sid.end());
    // Real pipe authentication uses the actual test process SID. This fake
    // router chooses A/B storage scopes independently, exercising the same
    // in-process scope transitions as requests from two admitted users.
    scopes->snapshot = {.allowedSids = {sid}, .knownSids = {sid}, .legacySid = sid, .epoch = 1U};
    const auto pipeName = uniquePipeName();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes, .supportedProtocols = {"wg_adaptive"}},
        .stageJournal = owner->stageJournal, .acceptTimeout = std::chrono::seconds{3},
        .requestTimeout = std::chrono::seconds{3}, .validityClock = owner->clock,
        .userScopes = scopes, .sharedEncryptionIdentity = owner->identity});
    std::array<WindowsNamedPipeServerResult, 5U> served{};
    std::exception_ptr serverError;
    std::jthread serving([&] {
        try { for (auto& result : served) result = server.serveOne(); }
        catch (...) { serverError = std::current_exception(); }
    });
    {
        auto pipe = authenticatedRawPipe(pipeName);
        const LocalAgentRequestContext context{.requestId = "11111111-1111-4111-8111-111111111111",
            .deadlineUnixMilliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count() + 3000,
            .idempotencyKey = key};
        rawFrameWrite(pipe.get(), encodeStageProfileRequest(context, staged));
        const auto response = decodeLocalAgentResponse(rawFrameRead(pipe.get()));
        expect(response.decoded() && response.value->error == LocalAgentError::None,
            "scope-switch stage ACK fixture did not reach owner A's pending response");
    }
    auto agent = client(pipeName, identity, identity.clientHash);
    scopes->selected = 1U;
    const auto otherUserRead = agent.capabilities();
    scopes->selected = 0U;
    const auto blocked = agent.stageProfile(stageRequest(owner->identity->identity, 1U, 208U));
    const auto pending = owner->stageJournal->load();
    const auto replayed = agent.stageProfile(cloneStageRequest(staged));
    const auto successor = agent.stageProfile(stageRequest(owner->identity->identity, 1U, 208U));
    serving.join();
    if (serverError) std::rethrow_exception(serverError);
    const auto fresh = owner->stageJournal->load();
    const auto untouchedOther = scopes->users[1]->stageJournal->load();
    expect(served.front() == WindowsNamedPipeServerResult::IoFailure &&
        std::all_of(served.begin() + 1, served.end(), [](const auto result) {
            return result == WindowsNamedPipeServerResult::Served;
        }), "scope-switch stage ACK scenario damaged authenticated pipe requests");
    expect(otherUserRead.available && blocked.error == LocalAgentError::Rejected && digest && pending.loaded() &&
        pending.record->phase == StageProfileJournalPhase::Applied && pending.record->idempotencyKey == key &&
        pending.record->payloadDigest == *digest && pending.record->request.manifestVersion == 207U,
        "user B's read erased live user A's stage ACK barrier");
    expect(replayed.succeeded() && successor.succeeded() && fresh.loaded() &&
        fresh.record->phase == StageProfileJournalPhase::Acknowledged &&
        fresh.record->request.manifestVersion == 208U && fresh.record->result == LocalAgentError::None &&
        untouchedOther.error == StageProfileJournalError::NotFound,
        "scope-switch exact ACK did not release only its owner's stage barrier");
}

void inverseCapabilityAndPolicyAdmissionUseAuthenticatedPipe(const bool readManagedXrayProof = false)
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    struct AdmittedControl final : IProtectionControl {
        unsigned dispatches{0U};
        protection::Generation captureGeneration() const noexcept override { return {}; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor& actor, const LocalAgentWireRequest&,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>& legacy) override {
            expect(actor.authenticated() && actor.alive() && actor.hasProtectionScope(), "inverse policy lost authenticated owner");
            ++dispatches;
            return legacy();
        }
    };
    const auto identity = testIdentity();
    const auto context = [](std::string key = {}) {
        return LocalAgentRequestContext{.requestId = "11111111-1111-4111-8111-111111111111",
            .deadlineUnixMilliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count() + 5000,
            .idempotencyKey = std::move(key)};
    };
    const auto exchange = [&](WindowsNamedPipeAgentServer& server, const std::wstring& name,
        const LocalAgentWireBytes& request) {
        WindowsNamedPipeServerResult served{};
        std::exception_ptr failed;
        std::jthread serving([&] { try { served = server.serveOne(); } catch (...) { failed = std::current_exception(); } });
        auto pipe = authenticatedRawPipe(name);
        rawFrameWrite(pipe.get(), request);
        auto response = decodeLocalAgentResponse(rawFrameRead(pipe.get()));
        expect(response.decoded(), "inverse policy response was malformed");
        rawFrameWrite(pipe.get(), encodeResponseAcknowledgement(response.value->requestId));
        const auto receipt = decodeResponseAcknowledgementReceipt(rawFrameRead(pipe.get()));
        pipe = UniqueHandle{};
        serving.join();
        if (failed) std::rethrow_exception(failed);
        expect(receipt.decoded() && served == WindowsNamedPipeServerResult::Served,
            "inverse policy exchange did not finish authenticated receipt");
        return std::move(*response.value);
    };
    // An engine/session is not needed to keep selected destinations blocked
    // while disconnected. Every security component still defaults to absent.
    for (unsigned composition = 0U; composition != 16U; ++composition) {
        const auto name = uniquePipeName();
        WindowsNamedPipeServerConfiguration configuration{.pipeName = name, .allowedClientSid = identity.sid,
            .allowedClientImageSha256 = identity.clientHash,
            .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
                .maximumRequestBytes = MaximumAgentRequestBytes}, .acceptTimeout = 2s};
        configuration.enableInverseSplitTunnel = (composition & 1U) != 0U;
        if ((composition & 2U) != 0U) configuration.splitTunnelPolicy = std::make_shared<SplitTunnelPolicyStore>();
        if ((composition & 4U) != 0U) configuration.protectionControl = std::make_shared<AdmittedControl>();
        if ((composition & 8U) != 0U) configuration.applyInverseSplitPolicy = [](const auto&, const auto&, bool) {
            return LocalAgentError::None;
        };
        WindowsNamedPipeAgentServer server(std::move(configuration));
        const auto response = exchange(server, name, encodeSplitTunnelCapabilitiesRequest(context()));
        expect(response.error == LocalAgentError::None && response.inverseSplitTunnelCapabilities == (composition == 15U),
            "incomplete inverse composition advertised enforcement");
        const SplitTunnelPolicy excludedDomain{.mode = SplitTunnelMode::Exclude, .domains = {"api.ipify.org"}};
        const auto excluded = exchange(server, name, encodeSetSplitTunnelPolicyRequest(context(), excludedDomain));
        expect(excluded.error == (composition == 15U ? LocalAgentError::None : LocalAgentError::CapabilityUnavailable),
            "Exclude domain suffix bypassed complete DNS/service/coordinator capability admission");
        if (composition == 15U) {
            const SplitTunnelPolicy legacyRange{.mode = SplitTunnelMode::Exclude, .prefixes = {{0x08080808U, 32U}}};
            const auto legacy = exchange(server, name, encodeSetSplitTunnelPolicyRequest(context(), legacyRange));
            expect(legacy.error == LocalAgentError::CapabilityUnavailable,
                "domain extension admission widened legacy unwrapped range-only Exclude authority");
        }
    }
    TemporaryDirectory temporary;
    auto generated = generateAgentEncryptionIdentity();
    expect(generated.loaded(), "inverse admission stage identity generation failed");
    auto material = std::make_shared<AgentEncryptionIdentityMaterial>(std::move(*generated.material));
    auto journal = std::make_shared<WindowsStageProfileJournal>(temporary.path());
    const auto name = uniquePipeName() + (readManagedXrayProof ? L"-dev-0610" : L"");
    const auto store = std::make_shared<SplitTunnelPolicyStore>();
    const auto control = std::make_shared<AdmittedControl>();
    const SplitTunnelPolicy included{.mode = SplitTunnelMode::Include, .domains = {"example.org"}};
    const SplitTunnelPolicy excluded{.mode = SplitTunnelMode::Exclude, .prefixes = {{0x08080800U, 24U}}};
    unsigned callbacks = 0U;
    bool refuse = false;
    bool lastExplicit = false;
    bool ready = true;
    bool liveApplicationsReady = false;
    AuthenticatedDiagnosticActor::OwnerKey owner{};
    WindowsNamedPipeServerConfiguration configuration{.pipeName = name, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes, .supportedProtocols = {"wg_adaptive"}},
        .stageJournal = journal, .acceptTimeout = 2s,
        .splitTunnelPolicy = store, .enableInverseSplitTunnel = true,
        .inverseSplitTunnelReady = [&] { return ready; },
        .applyInverseSplitPolicy = [&](const auto& actor, const auto& policy, const bool explicitUpdate) {
            ++callbacks; lastExplicit = explicitUpdate;
            if (owner != AuthenticatedDiagnosticActor::OwnerKey{} && owner != actor.principalKey())
                return LocalAgentError::AuthenticationRequired;
            if (refuse || (store->snapshot().mode == SplitTunnelMode::Include &&
                (policy.mode == SplitTunnelMode::Exclude || (!explicitUpdate && policy != store->snapshot()))))
                return LocalAgentError::Rejected;
            owner = actor.principalKey();
            return LocalAgentError::None;
        }, .enableLiveRoutingRules = true, .enableLiveApplicationPolicy = true,
        .liveApplicationPolicyReady = [&] {
            if (!readManagedXrayProof || !liveApplicationsReady) return liveApplicationsReady;
            // The offline launcher connects stdin to the real child's inherited
            // acknowledgement pipe. Sequence 1 and status 2 prove the probe.
            std::array<std::uint8_t, 9U> reply{};
            DWORD received = 0U;
            return ReadFile(GetStdHandle(STD_INPUT_HANDLE), reply.data(),
                static_cast<DWORD>(reply.size()), &received, nullptr) != FALSE &&
                received == reply.size() && reply == std::array<std::uint8_t, 9U>{1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 2U};
        },
        .enableApplicationSplitTunnel = true, .protectionControl = control, .sharedEncryptionIdentity = material};
    WindowsNamedPipeAgentServer server(std::move(configuration));
    const auto live = exchange(server, name, encodeLiveRoutingRulesCapabilitiesRequest(context()));
    expect(live.error == LocalAgentError::None && live.liveRoutingRulesCapabilities == true &&
        callbacks == 0U && control->dispatches == 0U, "live routing capability query entered policy mutation");
    for (const bool available : {false, true}) {
        liveApplicationsReady = available;
        const auto applications = exchange(server, name, encodeLiveApplicationPolicyCapabilitiesRequest(context()));
        expect(applications.error == LocalAgentError::None && applications.liveApplicationPolicyCapabilities == available &&
            callbacks == 0U && control->dispatches == 0U, "live application capability ignored readiness or entered mutation");
    }
    if (readManagedXrayProof) return;
    const auto staged = stageRequest(material->identity);
    const auto stageResult = exchange(server, name, encodeStageProfileRequest(context(stageProfileIdempotencyKey(staged)), staged));
    expect(stageResult.error == LocalAgentError::None, "inverse admission trusted stage fixture failed");
    const LocalAgentSessionSelection selected{.profileId = "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 42U,
        .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"};
    auto transportRestricted = SplitTunnelPolicy{.routingRulesEnabled = true, .routingRules = {{
        .action = RoutingRuleAction::Direct, .ips = {"203.0.113.9"}, .network = RoutingRuleNetwork::Tcp}}};
    const auto beforeRefusal = control->dispatches;
    const auto invalidConnect = exchange(server, name, encodeConnectSessionRequest(
        context("connect-session:44444444-4444-4444-8444-444444444444"), selected, transportRestricted));
    transportRestricted.routingRules.front().action = RoutingRuleAction::Proxy;
    transportRestricted.routingRules.front().network = RoutingRuleNetwork::Udp;
    const auto invalidStandby = exchange(server, name, encodePrepareStandbyRequest(
        context("prepare-standby:44444444-4444-4444-8444-444444444444"), selected, transportRestricted));
    expect(invalidConnect.error == LocalAgentError::RoutingRuleNetworkUnsupported &&
        invalidStandby.error == LocalAgentError::RoutingRuleNetworkUnsupported && control->dispatches == beforeRefusal &&
        callbacks == 0U && store->snapshot() == SplitTunnelPolicy{},
        "unsupported WireGuard transport restriction did not preserve policy and return a typed IPC error");
    const auto admitted = exchange(server, name, encodeSetSplitTunnelPolicyRequest(context(), included));
    expect(admitted.error == LocalAgentError::None && callbacks == 1U && lastExplicit && store->snapshot() == included &&
        owner != AuthenticatedDiagnosticActor::OwnerKey{}, "owner inverse update did not apply before policy binding");
    refuse = true;
    const SplitTunnelPolicy replacement{.mode = SplitTunnelMode::Include, .domains = {"other.example"}};
    const auto rejectedSet = exchange(server, name, encodeSetSplitTunnelPolicyRequest(context(), replacement));
    const auto rejectedConnect = exchange(server, name, encodeConnectSessionRequest(
        context("connect-session:44444444-4444-4444-8444-444444444444"), selected, replacement));
    expect(rejectedSet.error == LocalAgentError::Rejected && rejectedConnect.error == LocalAgentError::Rejected &&
        callbacks == 3U && !lastExplicit && store->snapshot() == included,
        "refused inverse update changed the bound policy or reached engine dispatch");
    refuse = false;
    const auto conflicting = exchange(server, name, encodeConnectSessionRequest(
        context("connect-session:44444444-4444-4444-8444-444444444444"), selected, excluded));
    const auto legacyOff = exchange(server, name, encodeConnectSessionRequest(
        context("connect-session:44444444-4444-4444-8444-444444444444"), selected));
    expect(conflicting.error == LocalAgentError::Rejected && legacyOff.error == LocalAgentError::Rejected &&
        callbacks == 5U && store->snapshot() == included, "exclusion or legacy Off silently disabled retained inverse protection");
    const auto beforePrepare = callbacks;
    const auto mismatchedReserve = exchange(server, name, encodePrepareStandbyRequest(
        context("prepare-standby:44444444-4444-4444-8444-444444444444"), selected, replacement));
    expect(mismatchedReserve.error == LocalAgentError::Rejected && callbacks == beforePrepare && store->snapshot() == included,
        "reserve preparation mutated owner inverse policy");
    const auto changed = exchange(server, name, encodeSetSplitTunnelPolicyRequest(context(), replacement));
    const auto staleConnect = exchange(server, name, encodeConnectSessionRequest(
        context("connect-session:44444444-4444-4444-8444-444444444444"), selected, included));
    expect(changed.error == LocalAgentError::None && staleConnect.error == LocalAgentError::Rejected &&
        store->snapshot() == replacement, "replayed old Connect replaced a newer explicit inverse selection");
    ready = false;
    const auto unhealthy = exchange(server, name, encodeSplitTunnelCapabilitiesRequest(context()));
    expect(unhealthy.inverseSplitTunnelCapabilities == false, "unhealthy inverse service kept advertising enforcement");
    const auto disabled = exchange(server, name, encodeSetSplitTunnelPolicyRequest(context(), {}));
    expect(disabled.error == LocalAgentError::None && lastExplicit && store->snapshot().mode == SplitTunnelMode::Off,
        "explicit owner Off failed to release inverse policy");
    ready = true;
    bool clientServed = true;
    std::jthread clientThread([&] {
        try {
            for (unsigned index = 0U; index < 2U; ++index)
                if (server.serveOne() != WindowsNamedPipeServerResult::Served) clientServed = false;
        } catch (...) { clientServed = false; }
    });
    auto modernClient = client(name, identity, identity.clientHash);
    const auto clientUpdate = modernClient.setSplitTunnelPolicy(included);
    clientThread.join();
    expect(clientServed && clientUpdate.succeeded() && store->snapshot() == included,
        "capable client failed capability negotiation before explicit inverse update");
    // The new client asks the old service before emitting an Include request.
    const auto oldName = uniquePipeName();
    auto oldControl = std::make_shared<AdmittedControl>();
    WindowsNamedPipeAgentServer oldServer({.pipeName = oldName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes}, .acceptTimeout = 2s, .protectionControl = oldControl});
    bool oldServed = false;
    // This modern but unconfigured service recognizes the extension grammar.
    // It refuses the subsequent Connect before protection/engine dispatch.
    std::jthread oldThread([&] {
        oldServed = oldServer.serveOne() == WindowsNamedPipeServerResult::Served &&
            oldServer.serveOne() == WindowsNamedPipeServerResult::Served;
    });
    auto oldClient = client(oldName, identity, identity.clientHash);
    const auto unsupported = oldClient.connectSession(selected,
        "connect-session:44444444-4444-4444-8444-444444444444", included);
    oldThread.join();
    expect(oldServed && unsupported.error == LocalAgentError::CapabilityUnavailable && oldControl->dispatches == 0U,
        "unconfigured inverse service reached protection dispatch or failed structural refusal");

    for (unsigned composition = 0U; composition != 32U; ++composition) {
        const auto applicationName = uniquePipeName();
        WindowsNamedPipeServerConfiguration applicationConfiguration{.pipeName = applicationName, .allowedClientSid = identity.sid,
            .allowedClientImageSha256 = identity.clientHash,
            .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
                .maximumRequestBytes = MaximumAgentRequestBytes}, .acceptTimeout = 2s};
        applicationConfiguration.enableApplicationSplitTunnel = (composition & 1U) != 0U;
        if ((composition & 2U) != 0U) applicationConfiguration.splitTunnelPolicy = std::make_shared<SplitTunnelPolicyStore>();
        if ((composition & 4U) != 0U) applicationConfiguration.protectionControl = std::make_shared<AdmittedControl>();
        if ((composition & 8U) != 0U) applicationConfiguration.applyInverseSplitPolicy = [](const auto&, const auto&, bool) {
            return LocalAgentError::None;
        };
        if ((composition & 16U) != 0U) applicationConfiguration.applicationSplitTunnelReady = [] { return true; };
        WindowsNamedPipeAgentServer applicationServer(std::move(applicationConfiguration));
        const auto observed = exchange(applicationServer, applicationName, encodeApplicationSplitTunnelCapabilitiesRequest(context()));
        expect(observed.applicationSplitTunnelCapabilities == (composition == 31U),
            "incomplete application composition advertised enforcement");
    }
    const auto applicationName = uniquePipeName();
    const auto applicationStore = std::make_shared<SplitTunnelPolicyStore>();
    const auto applicationControl = std::make_shared<AdmittedControl>();
    bool applicationReady = true;
    unsigned applicationCalls = 0U;
    const SplitTunnelPolicy applicationPolicy{.mode = SplitTunnelMode::Exclude,
        .applicationsMode = SplitTunnelMode::Exclude, .executables = {R"(C:\Browser\browser.exe)"}};
    WindowsNamedPipeServerConfiguration applicationConfiguration{.pipeName = applicationName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes, .supportedProtocols = {"wg_adaptive", "amneziawg"}},
        .stageJournal = journal, .acceptTimeout = 2s, .splitTunnelPolicy = applicationStore,
        .enableInverseSplitTunnel = true, .inverseSplitTunnelReady = [] { return true; },
        .applyInverseSplitPolicy = [&](const auto&, const auto& policy, const bool explicitUpdate) {
            ++applicationCalls;
            return !explicitUpdate && applicationStore->snapshot().applicationsMode != SplitTunnelMode::Off &&
                policy != applicationStore->snapshot() ? LocalAgentError::Rejected : LocalAgentError::None;
        }, .enableApplicationSplitTunnel = true, .applicationSplitTunnelReady = [&] { return applicationReady; },
        .protectionControl = applicationControl, .sharedEncryptionIdentity = material};
    WindowsNamedPipeAgentServer applicationServer(std::move(applicationConfiguration));
    const auto appStaged = stageRequest(material->identity, 1U, 43U, true, std::nullopt, true);
    expect(exchange(applicationServer, applicationName,
        encodeStageProfileRequest(context(stageProfileIdempotencyKey(appStaged)), appStaged)).error == LocalAgentError::None,
        "application admission failed trusted stage");
    const auto appAdmitted = exchange(applicationServer, applicationName,
        encodeSetSplitTunnelPolicyRequest(context(), applicationPolicy, true));
    expect(appAdmitted.error == LocalAgentError::None && applicationStore->snapshot() == applicationPolicy && applicationCalls == 1U,
        "application exclusion policy was not explicitly admitted");
    const auto legacyAppRelease = exchange(applicationServer, applicationName, encodeSetSplitTunnelPolicyRequest(context(), {}));
    auto applicationSelection = selected; applicationSelection.manifestVersion = 43U;
    const auto legacyAppConnect = exchange(applicationServer, applicationName, encodeConnectSessionRequest(
        context("connect-session:44444444-4444-4444-8444-444444444444"), applicationSelection));
    expect(legacyAppRelease.error == LocalAgentError::Rejected && legacyAppConnect.error == LocalAgentError::Rejected &&
        applicationStore->snapshot() == applicationPolicy && applicationCalls == 2U,
        "old explicit or implicit Off released retained application guard");
    auto selectedApplicationPolicy = applicationPolicy;
    for (const auto mode : {SplitTunnelMode::Exclude, SplitTunnelMode::Include}) {
        if (mode != selectedApplicationPolicy.applicationsMode) {
            selectedApplicationPolicy.mode = mode;
            selectedApplicationPolicy.applicationsMode = mode;
            expect(exchange(applicationServer, applicationName,
                encodeSetSplitTunnelPolicyRequest(context(), selectedApplicationPolicy, true)).error == LocalAgentError::None,
                "explicit inverse application policy was refused");
        }
        const auto callsBefore = applicationCalls;
        const auto dispatchesBefore = applicationControl->dispatches;
        for (const auto& candidate : appStaged.candidates) {
            applicationSelection.candidateId = candidate.id;
            for (const bool standby : {false, true}) {
                const auto refused = exchange(applicationServer, applicationName, standby ? encodePrepareStandbyRequest(
                    context("prepare-standby:44444444-4444-4444-8444-444444444444"), applicationSelection, selectedApplicationPolicy)
                    : encodeConnectSessionRequest(context("connect-session:44444444-4444-4444-8444-444444444444"),
                        applicationSelection, selectedApplicationPolicy));
                const auto expectedError = candidate.protocol == "amneziawg"
                    ? LocalAgentError::ApplicationSplitAmneziaWireGuardUnsupported : LocalAgentError::CapabilityUnavailable;
                expect(refused.error == expectedError &&
                    applicationCalls == callsBefore && applicationControl->dispatches == dispatchesBefore &&
                    applicationStore->snapshot() == selectedApplicationPolicy,
                    "application policy reached protection dispatch for " + candidate.protocol);
            }
        }
    }
    for (const auto& candidate : appStaged.candidates) {
        applicationSelection.candidateId = candidate.id;
        const auto dispatchesBefore = applicationControl->dispatches;
        const auto siteControl = exchange(applicationServer, applicationName, encodePrepareStandbyRequest(
            context("prepare-standby:44444444-4444-4444-8444-444444444444"), applicationSelection, included));
        // A valid native site policy reaches admission, where the existing
        // connection policy rejects the mismatch without starting a reserve.
        expect(siteControl.error == LocalAgentError::Rejected && applicationControl->dispatches == dispatchesBefore + 1U &&
            applicationStore->snapshot() == selectedApplicationPolicy, "staged native protocol did not reach site policy admission");
    }
    applicationReady = false;
    expect(exchange(applicationServer, applicationName, encodeApplicationSplitTunnelCapabilitiesRequest(context()))
        .applicationSplitTunnelCapabilities == false, "unhealthy application service advertised enforcement");
    const auto appReleased = exchange(applicationServer, applicationName, encodeSetSplitTunnelPolicyRequest(context(), {}, true));
    expect(appReleased.error == LocalAgentError::None && applicationStore->snapshot() == SplitTunnelPolicy{} && applicationCalls == 4U,
        "explicit modern owner Off repair was blocked by unhealthy application readiness");

    const auto wgName = uniquePipeName();
    auto wgControl = std::make_shared<AdmittedControl>();
    auto wgStore = std::make_shared<SplitTunnelPolicyStore>();
    WindowsNamedPipeAgentServer wgServer({.pipeName = wgName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes, .supportedProtocols = {"wg_adaptive", "amneziawg", "xray_client"}},
        .stageJournal = journal, .acceptTimeout = 2s, .splitTunnelPolicy = wgStore,
        .enableInverseSplitTunnel = true, .inverseSplitTunnelReady = [] { return true; },
        .applyInverseSplitPolicy = [](const auto&, const auto&, bool) { return LocalAgentError::None; },
        .enableApplicationSplitTunnel = true, .enableWireGuardApplicationSplitTunnel = true,
        .applicationSplitTunnelReady = [] { return true; }, .protectionControl = wgControl, .sharedEncryptionIdentity = material});
    const auto wgCapabilities = exchange(wgServer, wgName, encodeApplicationSplitTunnelCapabilitiesRequest(context(), true));
    const auto legacyCapabilities = exchange(wgServer, wgName, encodeApplicationSplitTunnelCapabilitiesRequest(context()));
    expect(wgCapabilities.applicationSplitTunnelCapabilities == true && wgCapabilities.applicationSplitTunnelProtocols ==
            std::optional{std::vector<std::string>{"wg_adaptive", "xray_client"}} &&
        legacyCapabilities.applicationSplitTunnelCapabilities == true && !legacyCapabilities.applicationSplitTunnelProtocols,
        "modern WireGuard capability lost per-protocol or legacy wire compatibility");
    const auto wgStaged = stageRequest(material->identity, 1U, 44U, true, std::nullopt, true);
    expect(exchange(wgServer, wgName, encodeStageProfileRequest(context(stageProfileIdempotencyKey(wgStaged)), wgStaged))
        .error == LocalAgentError::None, "WireGuard application composition failed trusted stage");
    applicationSelection.manifestVersion = wgStaged.manifestVersion;
    for (const auto& candidate : wgStaged.candidates) {
        applicationSelection.candidateId = candidate.id;
        const auto before = wgControl->dispatches;
        const auto response = exchange(wgServer, wgName, encodeConnectSessionRequest(
            context("connect-session:44444444-4444-4444-8444-444444444444"), applicationSelection, applicationPolicy));
        if (candidate.protocol == "wg_adaptive") {
            expect(wgControl->dispatches == before + 1U && wgStore->snapshot() == applicationPolicy,
                "advertised WireGuard application policy did not reach authenticated connection binding");
        } else {
            expect(response.error == LocalAgentError::ApplicationSplitAmneziaWireGuardUnsupported &&
                wgControl->dispatches == before, "AWG app-policy refusal reached protection dispatch");
        }
    }

    const auto captureName = uniquePipeName();
    WindowsNamedPipeAgentServer captureServer({.pipeName = captureName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes,
            .supportedProtocols = {"wg_adaptive", "amneziawg", "hy2_adaptive", "hysteria2", "openvpn"}},
        .stageJournal = journal, .acceptTimeout = 2s, .splitTunnelPolicy = wgStore,
        .enableInverseSplitTunnel = true, .inverseSplitTunnelReady = [] { return true; },
        .applyInverseSplitPolicy = [](const auto&, const auto&, bool) { return LocalAgentError::None; },
        .enableApplicationSplitTunnel = true, .enableWireGuardApplicationSplitTunnel = true,
        .enableHysteria2Capture = true, .enableAmneziaWireGuardApplicationSplitTunnel = true,
        .applicationSplitTunnelReady = [] { return true; }, .protectionControl = wgControl, .sharedEncryptionIdentity = material});
    const auto captureCapabilities = exchange(captureServer, captureName, encodeApplicationSplitTunnelCapabilitiesRequest(context(), true));
    expect(captureCapabilities.applicationSplitTunnelCapabilities == true && captureCapabilities.applicationSplitTunnelProtocols ==
        std::optional{std::vector<std::string>{"wg_adaptive", "amneziawg", "hy2_adaptive", "hysteria2"}},
        "the agent failed to advertise the pinned capture engines and their canonical codes");

    bool oldApplicationServed = false;
    std::jthread oldApplicationThread([&] {
        oldApplicationServed = oldServer.serveOne() == WindowsNamedPipeServerResult::Served &&
            oldServer.serveOne() == WindowsNamedPipeServerResult::Served;
    });
    const auto unsupportedApplication = oldClient.connectSession(selected,
        "connect-session:44444444-4444-4444-8444-444444444444", applicationPolicy);
    oldApplicationThread.join();
    expect(oldApplicationServed && unsupportedApplication.error == LocalAgentError::CapabilityUnavailable && oldControl->dispatches == 0U,
        "unconfigured application service reached protection dispatch or failed structural refusal");
}

void unreadyModernCompositionAdmitsExplicitDormantPolicy()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    struct AdmittedControl final : IProtectionControl {
        unsigned dispatches{0U};
        protection::Generation captureGeneration() const noexcept override { return {}; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor& actor, const LocalAgentWireRequest&,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>& legacy) override {
            expect(actor.authenticated() && actor.alive() && actor.hasProtectionScope(),
                "dormant policy lost authenticated admission");
            ++dispatches;
            return legacy();
        }
    };
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    const auto store = std::make_shared<SplitTunnelPolicyStore>();
    const auto control = std::make_shared<AdmittedControl>();
    std::vector<SplitTunnelPolicy> applied;
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes}, .acceptTimeout = 2s,
        .splitTunnelPolicy = store, .enableInverseSplitTunnel = true,
        .inverseSplitTunnelReady = [] { return false; },
        .applyInverseSplitPolicy = [&](const auto&, const auto& policy, const bool explicitUpdate) {
            expect(explicitUpdate, "dormant Set was converted to an implicit Connect rewrite");
            applied.push_back(policy);
            return LocalAgentError::None;
        }, .enableApplicationSplitTunnel = true, .applicationSplitTunnelReady = [] { return false; },
        .protectionControl = control});
    const std::vector<SplitTunnelPolicy> policies{
        {.mode = SplitTunnelMode::Exclude, .applicationsMode = SplitTunnelMode::Exclude,
            .executables = {R"(C:\Browser\browser.exe)"}},
        {.mode = SplitTunnelMode::Include, .applicationsMode = SplitTunnelMode::Include,
            .executables = {R"(C:\Browser\browser.exe)"}},
        {.mode = SplitTunnelMode::Include, .domains = {"example.org"}},
    };
    std::vector<LocalAgentWireResponse> responses;
    // Each exchange authenticates a new pipe lifetime, as a newly launched
    // CLI does after the previous process has stopped its session.
    const auto exchange = [&](const LocalAgentWireBytes& request) {
        WindowsNamedPipeServerResult served{};
        std::exception_ptr serverError;
        std::jthread serving([&] { try { served = server.serveOne(); } catch (...) { serverError = std::current_exception(); } });
        auto pipe = authenticatedRawPipe(pipeName);
        rawFrameWrite(pipe.get(), request);
        const auto response = decodeLocalAgentResponse(rawFrameRead(pipe.get()));
        expect(response.decoded(), "dormant policy response was malformed");
        rawFrameWrite(pipe.get(), encodeResponseAcknowledgement(response.value->requestId));
        const auto receipt = decodeResponseAcknowledgementReceipt(rawFrameRead(pipe.get()));
        pipe = UniqueHandle{};
        serving.join();
        if (serverError) std::rethrow_exception(serverError);
        expect(receipt.decoded() && served == WindowsNamedPipeServerResult::Served,
            "dormant policy exchange lost authenticated receipt");
        return *response.value;
    };
    const auto context = [] {
        return LocalAgentRequestContext{.requestId = "11111111-1111-4111-8111-111111111111",
            .deadlineUnixMilliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count() + 5000};
    };
    const auto inverse = exchange(encodeSplitTunnelCapabilitiesRequest(context()));
    const auto applications = exchange(encodeApplicationSplitTunnelCapabilitiesRequest(context()));
    for (const auto& policy : policies)
        responses.push_back(exchange(encodeSetSplitTunnelPolicyRequest(context(), policy, true)));
    expect(inverse.inverseSplitTunnelCapabilities == false && applications.applicationSplitTunnelCapabilities == false,
        "unhealthy composition incorrectly advertised ready native enforcement");
    expect(std::ranges::all_of(responses, [](const auto& response) { return response.error == LocalAgentError::None; }) &&
        control->dispatches == policies.size() && applied == policies && store->snapshot() == policies.back(),
        "explicit same-principal dormant policy was rejected by a readiness gate before coordinator/policy service admission");
}

void freshModernClientSendsStartupPolicyBeforeConnectWhenNativeReadinessIsFalse()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    struct AdmittedControl final : IProtectionControl {
        protection::Generation captureGeneration() const noexcept override { return {}; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest&,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>& legacy) override { return legacy(); }
    };
    TemporaryDirectory temporary;
    struct StopDiagnostics { ~StopDiagnostics() { devour::diagnostics::stop(); } } stopDiagnostics;
    devour::diagnostics::stop();
    const auto directory = temporary.path() / "diagnostics";
    expect(devour::diagnostics::start({.directory = directory, .role = devour::diagnostics::Role::Agent}),
        "startup policy diagnostics did not start");
    const auto identity = testIdentity();
    const std::vector<SplitTunnelPolicy> policies{
        {.mode = SplitTunnelMode::Exclude, .applicationsMode = SplitTunnelMode::Exclude,
            .executables = {R"(C:\Browser\browser.exe)"}},
        {.mode = SplitTunnelMode::Include, .applicationsMode = SplitTunnelMode::Include,
            .executables = {R"(C:\Browser\browser.exe)"}},
        {.mode = SplitTunnelMode::Include, .domains = {"example.org"}},
    };
    const LocalAgentSessionSelection selected{.profileId = "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 42U,
        .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"};
    bool allSupported = true;
    bool allAdmitted = true;
    unsigned explicitCalls = 0U;
    for (const auto& policy : policies) {
        const auto pipeName = uniquePipeName();
        WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
            .allowedClientImageSha256 = identity.clientHash,
            .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
                .maximumRequestBytes = MaximumAgentRequestBytes}, .acceptTimeout = 100ms,
            .splitTunnelPolicy = std::make_shared<SplitTunnelPolicyStore>(), .enableInverseSplitTunnel = true,
            .inverseSplitTunnelReady = [] { return false; },
            .applyInverseSplitPolicy = [&](const auto&, const auto&, const bool explicitUpdate) {
                if (explicitUpdate) ++explicitCalls;
                return LocalAgentError::None;
            }, .enableApplicationSplitTunnel = true, .applicationSplitTunnelReady = [] { return false; },
            .protectionControl = std::make_shared<AdmittedControl>()});
        std::atomic<bool> finished{false};
        std::exception_ptr serverError;
        std::jthread serving([&] {
            try {
                while (!finished.load()) {
                    const auto result = server.serveOne();
                    expect(result == WindowsNamedPipeServerResult::Served || result == WindowsNamedPipeServerResult::TimedOut,
                        "startup readiness fixture damaged an authenticated pipe request");
                }
            } catch (...) { serverError = std::current_exception(); }
        });
        WindowsNamedPipeAgentClient freshClient({.pipeName = pipeName, .expectedServerSid = identity.sid,
            .expectedServerImageSha256 = identity.clientHash, .enableInverseSplitTunnel = true,
            .enableApplicationSplitTunnel = true});
        const auto capabilities = freshClient.capabilities();
        const auto admitted = freshClient.setSplitTunnelPolicy(policy);
        // This fixture intentionally has no staged profile/engine: the test
        // proves that the first Connect is emitted, not native activation.
        static_cast<void>(freshClient.connectSession(selected,
            "connect-session:44444444-4444-4444-8444-444444444444", policy));
        finished.store(true);
        serving.join();
        if (serverError) std::rethrow_exception(serverError);
        allSupported = allSupported && capabilities.available && capabilities.inverseSplitTunnelAvailable &&
            capabilities.applicationSplitTunnelAvailable;
        allAdmitted = allAdmitted && admitted.succeeded();
    }
    devour::diagnostics::stop();
    expect(!devour::diagnostics::status().writeFailed, "startup readiness diagnostics write failed");
    std::ifstream input(directory / "diagnostic-current.jsonl", std::ios::binary);
    expect(static_cast<bool>(input), "startup readiness diagnostic log missing");
    std::vector<unsigned> mutations;
    std::string line;
    while (std::getline(input, line)) {
        const auto entry = nlohmann::json::parse(line);
        if (entry.at("event") != "agent_request_result") continue;
        const auto command = entry.at("fields").at("command").get<unsigned>();
        if (command == static_cast<unsigned>(LocalAgentCommand::SetSplitTunnelPolicy) ||
            command == static_cast<unsigned>(LocalAgentCommand::ConnectSession)) mutations.push_back(command);
    }
    const auto set = static_cast<unsigned>(LocalAgentCommand::SetSplitTunnelPolicy);
    const auto connect = static_cast<unsigned>(LocalAgentCommand::ConnectSession);
    expect(allSupported && allAdmitted && explicitCalls == policies.size() &&
        mutations == std::vector<unsigned>{set, connect, set, connect, set, connect},
        "fresh modern client confused readiness=false with unsupported grammar and skipped startup command 13 before Connect");
}

void splitPolicyRefusalsHaveFixedNumericLeafDiagnostics()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    struct AdmissionControl final : IProtectionControl {
        bool refuse{false};
        protection::Generation captureGeneration() const noexcept override { return {}; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest& request,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>& legacy) override {
            return refuse ? LocalAgentWireResponse{.requestId = request.context.requestId, .error = LocalAgentError::Rejected}
                : legacy();
        }
    };
    TemporaryDirectory temporary;
    struct StopDiagnostics { ~StopDiagnostics() { devour::diagnostics::stop(); } } stopDiagnostics;
    devour::diagnostics::stop();
    const auto directory = temporary.path() / "diagnostics";
    expect(devour::diagnostics::start({.directory = directory, .role = devour::diagnostics::Role::Agent}),
        "split leaf diagnostics did not start");
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    const auto store = std::make_shared<SplitTunnelPolicyStore>();
    const auto control = std::make_shared<AdmissionControl>();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes}, .acceptTimeout = 2s,
        .splitTunnelPolicy = store, .enableInverseSplitTunnel = true,
        .inverseSplitTunnelReady = [] { return true; },
        .applyInverseSplitPolicy = [](const auto&, const auto&, bool) { return LocalAgentError::Rejected; },
        .enableApplicationSplitTunnel = true, .applicationSplitTunnelReady = [] { return true; },
        .protectionControl = control});
    const auto context = [](std::string key = {}) {
        return LocalAgentRequestContext{.requestId = "11111111-1111-4111-8111-111111111111",
            .deadlineUnixMilliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count() + 5000,
            .idempotencyKey = std::move(key)};
    };
    const auto exchange = [&](const LocalAgentWireBytes& request) {
        WindowsNamedPipeServerResult served{};
        std::exception_ptr serverError;
        std::jthread serving([&] { try { served = server.serveOne(); } catch (...) { serverError = std::current_exception(); } });
        auto pipe = authenticatedRawPipe(pipeName);
        rawFrameWrite(pipe.get(), request);
        const auto response = decodeLocalAgentResponse(rawFrameRead(pipe.get()));
        expect(response.decoded(), "split refusal response was malformed");
        rawFrameWrite(pipe.get(), encodeResponseAcknowledgement(response.value->requestId));
        const auto receipt = decodeResponseAcknowledgementReceipt(rawFrameRead(pipe.get()));
        pipe = UniqueHandle{};
        serving.join();
        if (serverError) std::rethrow_exception(serverError);
        expect(receipt.decoded() && served == WindowsNamedPipeServerResult::Served,
            "split refusal diagnostics fixture lost an authenticated receipt");
        return response.value->error;
    };
    control->refuse = true;
    std::vector<LocalAgentError> errors{exchange(encodeSetSplitTunnelPolicyRequest(context(), {}, true))};
    control->refuse = false;
    store->set({.mode = SplitTunnelMode::Exclude, .applicationsMode = SplitTunnelMode::Exclude,
        .executables = {R"(C:\Browser\browser.exe)"}});
    errors.push_back(exchange(encodeSetSplitTunnelPolicyRequest(context(), {})));
    store->set({});
    errors.push_back(exchange(encodeSetSplitTunnelPolicyRequest(context(), {}, true)));
    const LocalAgentSessionSelection selected{.profileId = "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 42U,
        .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"};
    errors.push_back(exchange(encodeConnectSessionRequest(
        context("connect-session:44444444-4444-4444-8444-444444444444"), selected)));
    devour::diagnostics::stop();
    expect(!devour::diagnostics::status().writeFailed && std::ranges::all_of(errors,
        [](const auto error) { return error == LocalAgentError::Rejected; }),
        "split refusal fixture changed broad admission errors");
    std::ifstream input(directory / "diagnostic-current.jsonl", std::ios::binary);
    expect(static_cast<bool>(input), "split refusal diagnostic log missing");
    std::vector<unsigned> reasons;
    std::vector<unsigned> commands;
    std::string line;
    while (std::getline(input, line)) {
        const auto record = nlohmann::json::parse(line);
        const auto& fields = record.at("fields");
        if (record.at("event") != "agent_command_result" || !fields.contains("operation") ||
            fields.at("operation") != 760U) continue;
        expect(fields.at("error") == static_cast<unsigned>(LocalAgentError::Rejected),
            "split leaf diagnostic lost its broad error");
        for (const auto& [field, value] : fields.items()) {
            static_cast<void>(field);
            expect(value.is_number_unsigned(), "split refusal diagnostic exposed paths or identities");
        }
        reasons.push_back(fields.at("native_substep").get<unsigned>());
        commands.push_back(fields.at("command").get<unsigned>());
    }
    expect(reasons == std::vector<unsigned>{111U, 105U, 107U, 109U} &&
        commands == std::vector<unsigned>{13U, 13U, 13U, 3U},
        "split refusals did not report exact numeric coordinator, application-marker, Set-apply and Connect-apply leaves");
}

void stalledReceiptReaderCannotBlockTheServerBeyondItsDeadline()
{
    using namespace devour::agent;
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes},
        .acceptTimeout = std::chrono::seconds{2}, .requestTimeout = std::chrono::milliseconds{300}});
    std::promise<WindowsNamedPipeServerResult> completion;
    auto completed = completion.get_future();
    std::jthread serving([&] { completion.set_value(server.serveOne()); });
    auto pipe = authenticatedRawPipe(pipeName);
    const LocalAgentRequestContext context{.requestId = "11111111-1111-4111-8111-111111111111",
        .deadlineUnixMilliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count() + 300};
    rawFrameWrite(pipe.get(), encodeCapabilitiesRequest(context));
    const auto response = decodeLocalAgentResponse(rawFrameRead(pipe.get()));
    expect(response.decoded() && response.value->capabilities, "receipt stall fixture did not receive its response");
    rawFrameWrite(pipe.get(), encodeResponseAcknowledgement(context.requestId));
    // Deliberately retain the pipe without reading the receipt. Close it
    // before joining even on the old unbounded-flush failure path.
    const auto ready = completed.wait_for(std::chrono::seconds{2}) == std::future_status::ready;
    pipe = UniqueHandle{};
    serving.join();
    const auto result = completed.get();
    expect(ready && result == WindowsNamedPipeServerResult::IoFailure,
        "a stalled receipt reader held the server outside its absolute deadline");
}

void authenticatedVersionMismatchGetsAnExactReplyWithoutNativeDispatch()
{
    using namespace devour::agent;
    struct NoDispatch final : IProtectionControl {
        unsigned dispatched{0U};
        protection::Generation captureGeneration() const noexcept override { return {}; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest& request,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>&) override {
            ++dispatched;
            return {.requestId = request.context.requestId};
        }
    };
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    auto control = std::make_shared<NoDispatch>();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes},
        .acceptTimeout = std::chrono::seconds{2}, .protectionControl = control});
    WindowsNamedPipeServerResult result{};
    std::jthread serving([&] { result = server.serveOne(); });
    auto pipe = authenticatedRawPipe(pipeName);
    const LocalAgentRequestContext context{.requestId = "11111111-1111-4111-8111-111111111111",
        .deadlineUnixMilliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count() + 5000};
    auto frame = nlohmann::json::from_cbor(encodeCapabilitiesRequest(context));
    frame[0] = LocalAgentProtocolVersion - 1U;
    rawFrameWrite(pipe.get(), nlohmann::json::to_cbor(frame));
    const auto response = decodeLocalAgentResponse(rawFrameRead(pipe.get()));
    rawFrameWrite(pipe.get(), encodeResponseAcknowledgement(context.requestId));
    const auto receipt = decodeResponseAcknowledgementReceipt(rawFrameRead(pipe.get()));
    pipe = UniqueHandle{};
    serving.join();
    expect(response.decoded() && response.value->requestId == context.requestId &&
        response.value->error == LocalAgentError::ProtocolVersionMismatch && receipt.decoded() &&
        control->dispatched == 0U && result == WindowsNamedPipeServerResult::Served,
        "authenticated version mismatch closed the pipe or reached native dispatch");
}

void missingOrMismatchedLanAcknowledgementAbandonsDedicatedConnect()
{
    using namespace devour::agent;
    for (const bool wrongAck : {false, true}) {
        TemporaryDirectory temporary;
        const auto identity = testIdentity();
        const auto pipeName = uniquePipeName() + L"-lan";
        ChildProcess server(wrongAck ? L"lan-wrong-ack" : L"lan-no-ack", pipeName, identity.sid,
            identity.clientHash, 2U, temporary.path());
        {
            HANDLE opened = INVALID_HANDLE_VALUE;
            const auto until = std::chrono::steady_clock::now() + std::chrono::seconds{5};
            while (opened == INVALID_HANDLE_VALUE && std::chrono::steady_clock::now() < until) {
                opened = CreateFileW(pipeName.c_str(), FILE_GENERIC_READ | FILE_WRITE_DATA, 0U, nullptr,
                    OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
                if (opened == INVALID_HANDLE_VALUE) std::this_thread::sleep_for(std::chrono::milliseconds{10});
            }
            expect(opened != INVALID_HANDLE_VALUE, "raw LAN test could not open pipe");
            UniqueHandle pipe(opened);
            LocalAgentNonce nonce{}; nonce.fill(0x5aU);
            rawFrameWrite(pipe.get(), encodeClientHello(nonce));
            const auto hello = decodeServerHello(rawFrameRead(pipe.get()));
            expect(hello.decoded() && hello.value->echoedClientNonce == nonce, "raw LAN handshake failed");
            rawFrameWrite(pipe.get(), encodeClientFinish(hello.value->serverNonce));
            const LocalAgentRequestContext context{.requestId = "11111111-1111-4111-8111-111111111111",
                .deadlineUnixMilliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count() + 45000,
                .idempotencyKey = "openvpn-lan-connect:11111111-1111-4111-8111-111111111111"};
            rawFrameWrite(pipe.get(), encodeConnectOpenVpnLanRequest(context, syntheticLanRequest()));
            const auto response = decodeLocalAgentResponse(rawFrameRead(pipe.get()));
            expect(response.decoded() && response.value->openVpnLanStatus && response.value->openVpnLanStatus->connected,
                "raw LAN connect did not reach pending ACK");
            if (wrongAck) {
                rawFrameWrite(pipe.get(), encodeResponseAcknowledgement("22222222-2222-4222-8222-222222222222"));
                // Ensure server consumed the bad ACK before the handle closes.
                FlushFileBuffers(pipe.get());
            }
        }
        auto agent = client(pipeName, identity, identity.serverHash);
        const auto status = agent.openVpnLanStatus();
        expect(status.available && !status.connected && status.protectionRetained,
            "lost or mismatched ACK left unacknowledged LAN connected");
        expect(server.wait() == 0U, "lost ACK did not remain confined to LAN session");
    }
}

void coldStandbyPolicyRefusesOldClientBeforePolicyOrCoordinatorAdmission()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    struct CountingAdapter final : IWindowsWireGuardAdapter {
        unsigned mutations{0U};
        std::size_t capacity() const noexcept override { return 2U; }
        bool supportsStandby() const noexcept override { return true; }
        VpnInstanceResult create(const AgentProfileCandidate&, SecretBytes) override {
            ++mutations; return {.error = VpnAdapterError::BackendUnavailable};
        }
        VpnAdapterResult destroy(VpnInstanceHandle) noexcept override { ++mutations; return {}; }
        VpnAdapterResult destroyAll() noexcept override { ++mutations; return {}; }
        VpnAdapterResult recover() noexcept override { ++mutations; return {}; }
        VpnAdapterResult releaseProtection() noexcept override { ++mutations; return {}; }
        std::vector<VpnInstanceDescriptor> instances() const override { return {}; }
        std::optional<std::string> candidateId(VpnInstanceHandle) const noexcept override { return {}; }
        std::optional<std::uint64_t> interfaceLuid(VpnInstanceHandle) const noexcept override { return {}; }
        VpnAdapterHealth health(VpnInstanceHandle) noexcept override { return {}; }
    };
    struct CountingProbe final : IWindowsTunnelHealthProbe {
        unsigned mutations{0U};
        bool arm(const WindowsTunnelHealthProbeRequest&) override { ++mutations; return false; }
        void stop() noexcept override { ++mutations; }
        WindowsTunnelHealthProbeSnapshot sample(const WindowsTunnelHealthProbeRequest&) noexcept override { return {}; }
    };
    struct CountingControl final : IProtectionControl {
        unsigned dispatches{0U};
        protection::Generation captureGeneration() const noexcept override { return {}; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest&,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>& legacy) override {
            ++dispatches; return legacy();
        }
    };
    TemporaryDirectory temporary;
    const auto identity = testIdentity();
    auto generated = generateAgentEncryptionIdentity();
    expect(generated.loaded(), "cold standby pipe identity fixture failed");
    auto material = std::make_shared<AgentEncryptionIdentityMaterial>(std::move(*generated.material));
    auto stage = std::make_shared<WindowsStageProfileJournal>(temporary.path() / "stage");
    auto journal = std::make_shared<WindowsWireGuardSessionJournal>(temporary.path() / "session");
    auto standby = std::make_shared<WindowsWireGuardStandbyJournal>(temporary.path() / "standby");
    auto adapter = std::make_shared<CountingAdapter>();
    auto probe = std::make_shared<CountingProbe>();
    unsigned workers = 0U, policyWrites = 0U, capabilityReads = 0U;
    auto session = std::make_shared<WindowsWireGuardSession>(material, stage, journal, adapter, probe,
        nullptr, nullptr, nullptr, std::function<bool()>{}, WindowsTunnelRouteReader{}, standby,
        [&](std::function<void()>) { ++workers; }, std::shared_ptr<IWindowsDiagnosticSteadyClock>{},
        WindowsForeignVpnRouteChecker{}, std::shared_ptr<IWindowsTunnelHealthProbe>{},
        std::function<std::chrono::steady_clock::time_point()>{}, WindowsWarmStandbyPolicy::ColdFailover);
    auto control = std::make_shared<CountingControl>();
    auto policy = std::make_shared<SplitTunnelPolicyStore>();
    const SplitTunnelPolicy retained{.mode = SplitTunnelMode::Exclude, .domains = {"example.org"}};
    policy->set(retained);
    const auto pipeName = uniquePipeName();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes, .supportedProtocols = {"wg_adaptive"},
            .sessionCommandsAvailable = true},
        .stageJournal = stage, .session = session, .acceptTimeout = 2s,
        .splitTunnelPolicy = policy, .enableInverseSplitTunnel = true,
        .inverseSplitTunnelReady = [&] { ++capabilityReads; return true; },
        .applyInverseSplitPolicy = [&](const auto&, const auto&, bool) { ++policyWrites; return LocalAgentError::None; },
        .enableApplicationSplitTunnel = true, .applicationSplitTunnelReady = [&] { ++capabilityReads; return true; },
        .protectionControl = control, .sharedEncryptionIdentity = material});
    const LocalAgentSessionSelection selected{.profileId = "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 42U,
        .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"};
    for (const bool promote : {false, true}) {
        const LocalAgentRequestContext context{.requestId = "11111111-1111-4111-8111-111111111111",
            .deadlineUnixMilliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count() + 5000,
            .idempotencyKey = promote ? "promote-standby:22222222-2222-4222-8222-222222222222"
                : "prepare-standby:22222222-2222-4222-8222-222222222222"};
        auto reserve = selected; reserve.candidateId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        const auto bytes = promote ? encodePromoteStandbyRequest(context,
            {.selection = selected, .generation = 1U, .interfaceId = 2U},
            {.selection = reserve, .generation = 2U, .interfaceId = 3U})
            : encodePrepareStandbyRequest(context, reserve, {});
        WindowsNamedPipeServerResult served{};
        std::exception_ptr serverError;
        std::jthread serving([&] { try { served = server.serveOne(); } catch (...) { serverError = std::current_exception(); } });
        auto pipe = authenticatedRawPipe(pipeName);
        rawFrameWrite(pipe.get(), bytes);
        const auto response = decodeLocalAgentResponse(rawFrameRead(pipe.get()));
        expect(response.decoded() && response.value->error == LocalAgentError::CapabilityUnavailable,
            "authenticated old client bypassed cold standby admission");
        rawFrameWrite(pipe.get(), encodeResponseAcknowledgement(context.requestId));
        const auto receipt = decodeResponseAcknowledgementReceipt(rawFrameRead(pipe.get()));
        pipe = UniqueHandle{}; serving.join();
        if (serverError) std::rethrow_exception(serverError);
        expect(receipt.decoded() && served == WindowsNamedPipeServerResult::Served,
            "cold standby refusal lost authenticated response receipt");
    }
    expect(!session->warmStandbyEnabled() && control->dispatches == 0U && policyWrites == 0U &&
        capabilityReads == 0U && adapter->mutations == 0U && probe->mutations == 0U && workers == 0U &&
        policy->snapshot() == retained && standby->load().error == WindowsWireGuardStandbyJournalError::NotFound,
        "cold standby admission touched coordinator, policy, native engine, probe or WAL");
}

void recoveredStatusAcknowledgementRechecksRevocationBeforeJournalCommit()
{
    using namespace devour::agent;
    struct IdleAdapter final : IWindowsWireGuardAdapter {
        std::size_t capacity() const noexcept override { return 1U; }
        VpnInstanceResult create(const AgentProfileCandidate&, SecretBytes) override {
            return {.error = VpnAdapterError::BackendUnavailable};
        }
        VpnAdapterResult destroy(VpnInstanceHandle) noexcept override { return {}; }
        VpnAdapterResult destroyAll() noexcept override { return {}; }
        VpnAdapterResult recover() noexcept override { return {}; }
        VpnAdapterResult releaseProtection() noexcept override { return {}; }
        std::vector<VpnInstanceDescriptor> instances() const override { return {}; }
        std::optional<std::string> candidateId(VpnInstanceHandle) const noexcept override { return {}; }
        std::optional<std::uint64_t> interfaceLuid(VpnInstanceHandle) const noexcept override { return {}; }
        VpnAdapterHealth health(VpnInstanceHandle) noexcept override { return {}; }
    };
    struct IdleProbe final : IWindowsTunnelHealthProbe {
        bool arm(const WindowsTunnelHealthProbeRequest&) override { return false; }
        void stop() noexcept override { }
        WindowsTunnelHealthProbeSnapshot sample(const WindowsTunnelHealthProbeRequest&) noexcept override { return {}; }
    };
    TemporaryDirectory temporary;
    const auto identity = testIdentity();
    const std::string sid(identity.sid.begin(), identity.sid.end());
    const std::string replacementSid = "S-1-5-21-111-222-333-1003";
    const WindowsClientUserPolicy initial{.allowedSids = {sid}, .knownSids = {sid, replacementSid},
        .legacySid = sid, .epoch = 200U};
    const WindowsClientUserPolicy changed{.allowedSids = {replacementSid}, .knownSids = {sid, replacementSid},
        .legacySid = sid, .epoch = 201U};
    auto generated = generateAgentEncryptionIdentity();
    expect(generated.loaded(), "recovered status revocation identity fixture failed");
    auto material = std::make_shared<AgentEncryptionIdentityMaterial>(std::move(*generated.material));
    auto scope = std::make_shared<WindowsClientUserScope>();
    scope->scopeDigest = windowsUserScopeDigest(sid);
    scope->principalDigest = windowsUserPrincipalDigest(sid);
    scope->identity = material;
    scope->clock = std::make_shared<SystemProfileValidityClock>();
    scope->stageJournal = std::make_shared<WindowsStageProfileJournal>(temporary.path() / "stage");
    auto journal = std::make_shared<WindowsWireGuardSessionJournal>(temporary.path() / "session");
    const LocalAgentSessionSelection selected{.profileId = "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 42U,
        .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"};
    const std::string oldKey = "connect-session:44444444-4444-4444-8444-444444444444";
    expect(journal->prepare(WindowsWireGuardSessionOperation::Connect, oldKey, selected) ==
            WindowsWireGuardSessionJournalError::None &&
        journal->markApplied(oldKey, LocalAgentSessionError::None, WindowsWireGuardAdapterError::None,
            LocalAgentConnectionState::Connected) == WindowsWireGuardSessionJournalError::None,
        "recovered status revocation journal fixture failed");
    auto session = std::make_shared<WindowsWireGuardSession>(material, scope->stageJournal, journal,
        std::make_shared<IdleAdapter>(), std::make_shared<IdleProbe>());
    expect(session->recover().succeeded(), "recovered status revocation cleanup fixture failed");
    std::atomic<bool> revoked{false};
    auto router = std::make_shared<WindowsClientUserScopeRouter>(temporary.path(), [&]() {
        return std::optional<WindowsClientUserPolicy>{revoked.load() ? changed : initial};
    }, [&](const WindowsClientUserPolicy&, const std::string& selectedSid) -> std::shared_ptr<const WindowsClientUserScope> {
        return selectedSid == sid ? scope : nullptr;
    });
    const auto pipeName = uniquePipeName();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes, .supportedProtocols = {"wg_adaptive"},
            .sessionCommandsAvailable = true},
        .stageJournal = scope->stageJournal, .session = session, .acceptTimeout = std::chrono::seconds{3},
        .requestTimeout = std::chrono::seconds{3}, .validityClock = scope->clock,
        .userScopes = router, .sharedEncryptionIdentity = material});
    std::promise<WindowsNamedPipeServerResult> completion;
    auto completed = completion.get_future();
    std::jthread serving([&] { completion.set_value(server.serveOne()); });
    auto pipe = authenticatedRawPipe(pipeName);
    const LocalAgentRequestContext context{.requestId = "11111111-1111-4111-8111-111111111111",
        .deadlineUnixMilliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count() + 3000};
    rawFrameWrite(pipe.get(), encodeSessionStatusRequest(context));
    const auto response = decodeLocalAgentResponse(rawFrameRead(pipe.get()));
    expect(response.decoded() && response.value->session &&
        response.value->session->sessionError == LocalAgentSessionError::RecoveryFailure,
        "recovered status did not expose its pending durable ACK");
    revoked = true;
    rawFrameWrite(pipe.get(), encodeResponseAcknowledgement(context.requestId));
    const auto deniedPromptly = completed.wait_for(std::chrono::seconds{2}) == std::future_status::ready;
    pipe = UniqueHandle{};
    serving.join();
    const auto unacknowledged = journal->load();
    expect(deniedPromptly && completed.get() == WindowsNamedPipeServerResult::Unauthorized &&
        unacknowledged.loaded() && unacknowledged.record->phase == WindowsWireGuardSessionJournalPhase::Recovered &&
        unacknowledged.record->idempotencyKey == oldKey && unacknowledged.record->selection == selected,
        "SessionStatus ACK committed its recovered journal after user revocation");

    revoked = false;
    auto served = WindowsNamedPipeServerResult::IoFailure;
    std::jthread allowed([&] { served = server.serveOne(); });
    auto agent = client(pipeName, identity, identity.clientHash);
    const auto retried = agent.sessionStatus();
    allowed.join();
    const auto acknowledged = journal->load();
    expect(served == WindowsNamedPipeServerResult::Served && retried.error == LocalAgentError::None &&
        retried.sessionError == LocalAgentSessionError::RecoveryFailure && acknowledged.loaded() &&
        acknowledged.record->phase == WindowsWireGuardSessionJournalPhase::Acknowledged &&
        acknowledged.record->idempotencyKey == oldKey,
        "an admitted exact recovered-status ACK could not complete after denied revocation");
}

void recoveredSessionStatusRequiresExactAcknowledgementBeforeReplacement()
{
    using namespace devour::agent;
    for (const bool wrongAck : {false, true}) {
        TemporaryDirectory temporary;
        WindowsDpapiAgentEncryptionIdentityStore identityStore(temporary.path());
        auto material = identityStore.loadOrCreate();
        expect(material.loaded(), "status recovery identity fixture failed");
        const auto staged = stageRequest(material.material->identity);
        const auto digest = stageProfilePayloadDigest(staged);
        const auto stageKey = stageProfileIdempotencyKey(staged);
        WindowsStageProfileJournal stageJournal(temporary.path());
        expect(digest && stageJournal.prepare(stageKey, *digest, staged) == StageProfileJournalError::None &&
            stageJournal.markApplied(stageKey, *digest, LocalAgentError::None) == StageProfileJournalError::None &&
            stageJournal.markAcknowledged(stageKey, *digest) == StageProfileJournalError::None,
            "status recovery stage fixture failed");
        const LocalAgentSessionSelection selected{.profileId = staged.profileId, .deviceId = staged.deviceId,
            .manifestVersion = staged.manifestVersion, .candidateId = staged.candidates.front().id};
        const std::string oldKey = "connect-session:44444444-4444-4444-8444-444444444444";
        const std::string freshKey = "connect-session:55555555-5555-4555-8555-555555555555";
        WindowsWireGuardSessionJournal journal(temporary.path());
        expect(journal.prepare(WindowsWireGuardSessionOperation::Connect, oldKey, selected) ==
                WindowsWireGuardSessionJournalError::None &&
            journal.markApplied(oldKey, LocalAgentSessionError::None, WindowsWireGuardAdapterError::None,
                LocalAgentConnectionState::Connected) == WindowsWireGuardSessionJournalError::None,
            "status recovery unacknowledged connect fixture failed");
        const auto identity = testIdentity();
        const auto pipeName = uniquePipeName();
        ChildProcess server(wrongAck ? L"session-status-wrong-ack" : L"session-status-no-ack",
            pipeName, identity.sid, identity.clientHash, 5U, temporary.path());
        {
            HANDLE opened = INVALID_HANDLE_VALUE;
            const auto until = std::chrono::steady_clock::now() + std::chrono::seconds{5};
            while (opened == INVALID_HANDLE_VALUE && std::chrono::steady_clock::now() < until) {
                opened = CreateFileW(pipeName.c_str(), FILE_GENERIC_READ | FILE_WRITE_DATA, 0U, nullptr,
                    OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
                if (opened == INVALID_HANDLE_VALUE) std::this_thread::sleep_for(std::chrono::milliseconds{10});
            }
            expect(opened != INVALID_HANDLE_VALUE, "raw recovered-status test could not open pipe");
            UniqueHandle pipe(opened);
            LocalAgentNonce nonce{}; nonce.fill(0x7aU);
            rawFrameWrite(pipe.get(), encodeClientHello(nonce));
            const auto hello = decodeServerHello(rawFrameRead(pipe.get()));
            expect(hello.decoded() && hello.value->echoedClientNonce == nonce, "status recovery handshake failed");
            rawFrameWrite(pipe.get(), encodeClientFinish(hello.value->serverNonce));
            const LocalAgentRequestContext context{.requestId = "11111111-1111-4111-8111-111111111111",
                .deadlineUnixMilliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count() + 10000};
            rawFrameWrite(pipe.get(), encodeSessionStatusRequest(context));
            const auto frame = rawFrameRead(pipe.get());
            const auto response = decodeLocalAgentResponse(frame);
            expect(response.decoded() && response.value->session &&
                response.value->session->state == LocalAgentConnectionState::Disconnected &&
                response.value->session->sessionError == LocalAgentSessionError::RecoveryFailure &&
                !response.value->session->selection,
                "recovered status did not report the disconnected lost-operation outcome");
            expect(std::search(frame.begin(), frame.end(), oldKey.begin(), oldKey.end()) == frame.end(),
                "native recovered operation key leaked onto the wire");
            if (wrongAck) {
                rawFrameWrite(pipe.get(), encodeResponseAcknowledgement("22222222-2222-4222-8222-222222222222"));
                FlushFileBuffers(pipe.get());
            }
        }
        auto agent = client(pipeName, identity, identity.serverHash);
        const auto blocked = agent.connectSession(selected, freshKey);
        expect(blocked.error == LocalAgentError::None && blocked.sessionError == LocalAgentSessionError::JournalFailure,
            "missing or mismatched recovered-status ACK permitted journal replacement");
        const auto unacknowledged = journal.load();
        expect(unacknowledged.loaded() && unacknowledged.record->phase == WindowsWireGuardSessionJournalPhase::Recovered &&
            unacknowledged.record->idempotencyKey == oldKey && unacknowledged.record->selection == selected &&
            unacknowledged.record->state == LocalAgentConnectionState::Disconnected &&
            unacknowledged.record->result == LocalAgentSessionError::RecoveryFailure,
            "failed status ACK or blocked mutation altered the recovered journal barrier");
        const auto status = agent.sessionStatus();
        const auto acknowledged = journal.load();
        expect(status.error == LocalAgentError::None && status.sessionError == LocalAgentSessionError::RecoveryFailure &&
            status.state == LocalAgentConnectionState::Disconnected && acknowledged.loaded() &&
            acknowledged.record->phase == WindowsWireGuardSessionJournalPhase::Acknowledged &&
            acknowledged.record->idempotencyKey == oldKey && acknowledged.record->selection == selected &&
            acknowledged.record->result == LocalAgentSessionError::RecoveryFailure,
            "authenticated exact status ACK did not durably acknowledge the original recovered outcome");
        expect(agent.connectSession(selected, freshKey).succeeded(),
            "correct recovered-status ACK did not allow the previously blocked new connect");
        expect(agent.disconnectSession("disconnect-session:66666666-6666-4666-8666-666666666666").succeeded(),
            "status recovery successor cleanup failed");
        expect(server.wait() == 0U, "recovered-status ACK helper did not observe exact transport outcomes");
    }
}

void unknownExtensionCloseStillAllowsBaseCapabilities()
{
    using namespace devour::agent;

    TemporaryDirectory temporary;
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    ChildProcess server(
        L"unknown-then-happy",
        pipeName,
        identity.sid,
        identity.clientHash,
        2U,
        temporary.path());

    {
        HANDLE opened = INVALID_HANDLE_VALUE;
        const auto until =
            std::chrono::steady_clock::now() +
            std::chrono::seconds{5};
        while (opened == INVALID_HANDLE_VALUE &&
               std::chrono::steady_clock::now() < until) {
            opened = CreateFileW(
                pipeName.c_str(),
                FILE_GENERIC_READ | FILE_WRITE_DATA,
                0U,
                nullptr,
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT |
                    SECURITY_IDENTIFICATION,
                nullptr);
            if (opened == INVALID_HANDLE_VALUE) {
                std::this_thread::sleep_for(
                    std::chrono::milliseconds{10});
            }
        }
        expect(
            opened != INVALID_HANDLE_VALUE,
            "raw unknown-command test could not open pipe");
        UniqueHandle pipe(opened);
        LocalAgentNonce nonce{};
        nonce.fill(0x6bU);
        rawFrameWrite(pipe.get(), encodeClientHello(nonce));
        const auto hello =
            decodeServerHello(rawFrameRead(pipe.get()));
        expect(
            hello.decoded() &&
                hello.value->echoedClientNonce == nonce,
            "raw unknown-command handshake failed");
        rawFrameWrite(
            pipe.get(),
            encodeClientFinish(hello.value->serverNonce));

        const auto deadline =
            std::chrono::duration_cast<
                std::chrono::milliseconds>(
                std::chrono::system_clock::now()
                    .time_since_epoch())
                .count() +
            10000;
        const auto frame = nlohmann::json::to_cbor(
            nlohmann::json::array({
                LocalAgentProtocolVersion,
                3U,
                // Keep this outside negotiated extension command numbers.
                // C5 now assigns 19 to DiagnosticCapabilities.
                255U,
                nlohmann::json::array({
                    "11111111-1111-4111-8111-111111111111",
                    deadline,
                    "",
                }),
                nullptr,
            }));
        rawFrameWrite(pipe.get(), frame);

        std::array<std::uint8_t, 4U> header{};
        DWORD read = 0U;
        const BOOL gotResponse = ReadFile(
            pipe.get(),
            header.data(),
            static_cast<DWORD>(header.size()),
            &read,
            nullptr);
        expect(
            !gotResponse || read == 0U,
            "unknown command produced a response instead of closing");
    }

    auto agent = client(pipeName, identity, identity.serverHash);
    const auto capabilities = agent.capabilities();
    expect(
        capabilities.available &&
            capabilities.protocolVersion ==
                LocalAgentProtocolVersion &&
            capabilities.supportedProtocols ==
                std::vector<std::string>{"wg_adaptive"},
        "base capabilities did not recover after unknown command close");
    expect(server.wait() == 0U, "unknown-command fallback helper failed");
}

void serveMalformedPayloadResponse(const std::wstring& pipeName,
    const LocalAgentError responseError=LocalAgentError::None,
    const bool capabilitiesReply=false,const unsigned wireFault=0U,
    const std::function<devour::agent::LocalAgentWireResponse(const devour::agent::LocalAgentWireRequest&)>& reply = {},
    const bool dropReceipt = false)
{
    using namespace devour::agent;

    HANDLE opened = CreateNamedPipeW(
        pipeName.c_str(),
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT |
            PIPE_REJECT_REMOTE_CLIENTS,
        1U,
        MaximumAgentRequestBytes,
        MaximumAgentRequestBytes,
        0U,
        nullptr);
    expect(
        opened != INVALID_HANDLE_VALUE,
        "malformed payload pipe create failed");
    UniqueHandle pipe(opened);
    const BOOL connected = ConnectNamedPipe(pipe.get(), nullptr);
    expect(
        connected || GetLastError() == ERROR_PIPE_CONNECTED,
        "malformed payload pipe connect failed");

    const auto clientHello =
        decodeClientHello(rawFrameRead(pipe.get()));
    expect(clientHello.decoded(), "malformed payload hello failed");
    LocalAgentNonce serverNonce{};
    serverNonce.fill(0x5aU);
    rawFrameWrite(
        pipe.get(),
        encodeServerHello(*clientHello.value, serverNonce));
    const auto clientFinish =
        decodeClientFinish(rawFrameRead(pipe.get()));
    expect(
        clientFinish.decoded() &&
            *clientFinish.value == serverNonce,
        "malformed payload finish failed");

    const auto request =
        decodeLocalAgentRequest(rawFrameRead(pipe.get()));
    expect(request.decoded(), "malformed payload request failed");
    auto response=encodeLocalAgentResponse(reply ? reply(*request.value) : LocalAgentWireResponse{
            .requestId = request.value->context.requestId,
            .error = responseError,
            .capabilities=capabilitiesReply?std::optional{LocalAgentCapabilities{
                .available=true,.protocolVersion=LocalAgentProtocolVersion,
                .maximumRequestBytes=MaximumAgentRequestBytes,.supportedProtocols={"wg_adaptive"}}}:std::nullopt,
        });
    if(wireFault==1U)response={0xffU};
    if(wireFault==2U){auto value=nlohmann::json::from_cbor(response);value[0]=LocalAgentProtocolVersion+1U;response=nlohmann::json::to_cbor(value);}
    rawFrameWrite(pipe.get(),response);
    expect(
        FlushFileBuffers(pipe.get()) != FALSE,
        "malformed payload response flush failed");
    if(wireFault){DisconnectNamedPipe(pipe.get());return;}
    const auto acknowledgement =
        decodeResponseAcknowledgement(rawFrameRead(pipe.get()));
    expect(
        acknowledgement.decoded() &&
            *acknowledgement.value ==
                request.value->context.requestId,
        "malformed payload ACK failed");
    if (dropReceipt) {
        DisconnectNamedPipe(pipe.get());
        return;
    }
    rawFrameWrite(
        pipe.get(),
        encodeResponseAcknowledgementReceipt(
            request.value->context.requestId));
    expect(
        FlushFileBuffers(pipe.get()) != FALSE,
        "malformed payload receipt flush failed");
    DisconnectNamedPipe(pipe.get());
}

void committedApplicationPolicyWithLostReceiptHasUnknownOutcome()
{
    using namespace devour::agent;
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    const SplitTunnelPolicy policy{.mode = SplitTunnelMode::Exclude,
        .applicationsMode = SplitTunnelMode::Exclude, .executables = {"C:\\Apps\\browser.exe"}};
    SplitTunnelPolicy applied;
    std::vector<SplitTunnelPolicy> attempts;
    unsigned commits = 0U;
    std::exception_ptr serverError;
    std::jthread serving([&] {
        try {
            for (unsigned index = 0U; index < 4U; ++index) {
                serveMalformedPayloadResponse(pipeName, LocalAgentError::None, false, 0U,
                    [&](const LocalAgentWireRequest& request) {
                        LocalAgentWireResponse response{.requestId = request.context.requestId};
                        if (request.command == LocalAgentCommand::ApplicationSplitTunnelCapabilities) {
                            response.applicationSplitTunnelCapabilities = true;
                        } else {
                            expect(request.command == LocalAgentCommand::SetSplitTunnelPolicy &&
                                request.applicationPolicyUpdate && request.splitTunnelPolicy.has_value(),
                                "live application policy replay changed the wire shape");
                            attempts.push_back(*request.splitTunnelPolicy);
                            if (applied != *request.splitTunnelPolicy) {
                                applied = *request.splitTunnelPolicy;
                                ++commits;
                            }
                        }
                        return response;
                    }, index == 1U);
            }
        } catch (...) { serverError = std::current_exception(); }
    });
    WindowsNamedPipeAgentClient agent({.pipeName = pipeName, .expectedServerSid = identity.sid,
        .expectedServerImageSha256 = identity.clientHash, .enableApplicationSplitTunnel = true});
    const auto lost = agent.setSplitTunnelPolicy(policy);
    const auto confirmed = agent.setSplitTunnelPolicy(policy);
    serving.join();
    if (serverError) std::rethrow_exception(serverError);
    expect(lost.error == LocalAgentError::Unavailable && lost.policyOutcomeUnknown &&
        confirmed.succeeded() && !confirmed.policyOutcomeUnknown &&
        applied == policy && attempts == std::vector<SplitTunnelPolicy>{policy, policy} && commits == 1U,
        "receipt loss hid a possibly committed application policy or replay changed it");
}

void staleConnectLostRetryReplyReplaysTheSameOperation()
{
    using namespace devour::agent;
    const auto identity = testIdentity(); const auto pipeName = uniquePipeName();
    const LocalAgentSessionSelection selection{.profileId = "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 14U,
        .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"};
    const std::string originalKey = "connect-session:44444444-4444-4444-8444-444444444444";
    protection::Generation generation; generation.machineSessionId.fill(7U); generation.value = 7U;
    std::vector<LocalAgentCommand> commands;
    std::vector<std::string> connectKeys;
    std::string committedKey;
    unsigned executions = 0U;
    std::exception_ptr serverError;
    std::jthread serving([&] {
        try {
            for (unsigned index = 0U; index != 4U; ++index) {
                // The retry commits at index 2, but its usable reply is lost.
                // A caller replay must resolve that exact committed receipt.
                serveMalformedPayloadResponse(pipeName, LocalAgentError::None, false, index == 2U ? 1U : 0U,
                    [&](const LocalAgentWireRequest& request) {
                        commands.push_back(request.command);
                        LocalAgentWireResponse response{.requestId = request.context.requestId};
                        if (request.command == LocalAgentCommand::ProtectionStatus) {
                            response.protection = ProtectionSnapshot{.available = true, .generation = generation,
                                .observed = ProtectionObservation::Open, .error = protection::ProtectionError::None};
                        } else {
                            connectKeys.push_back(request.context.idempotencyKey);
                            expect(request.sessionSelection == std::optional{selection}, "replayed retry changed selection");
                            if (index == 0U) {
                                response.protection = ProtectionSnapshot{.available = true, .generation = generation,
                                    .observed = ProtectionObservation::Open, .error = protection::ProtectionError::StaleGeneration};
                            } else {
                                if (request.context.idempotencyKey != committedKey) {
                                    committedKey = request.context.idempotencyKey; ++executions;
                                }
                                response.session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Connected,
                                    .selection = selection};
                            }
                        }
                        return response;
                    });
            }
        } catch (...) { serverError = std::current_exception(); }
    });
    auto agent = client(pipeName, identity, identity.clientHash);
    const auto lost = agent.connectSession(selection, originalKey);
    const auto replayed = agent.connectSession(selection, originalKey);
    serving.join(); if (serverError) std::rethrow_exception(serverError);
    expect(lost.error == LocalAgentError::Unavailable && replayed.succeeded() && executions == 1U &&
        commands == std::vector<LocalAgentCommand>{LocalAgentCommand::ConnectSession, LocalAgentCommand::ProtectionStatus,
            LocalAgentCommand::ConnectSession, LocalAgentCommand::ConnectSession} &&
        connectKeys == std::vector<std::string>{originalKey, originalKey, originalKey},
        "lost retry reply caused an original-key replay to execute a second Connect");
}

void inverseOnlyLegacyReleaseAndModernUnreadyRepairUseNegotiatedShapes()
{
    using namespace devour::agent;
    for (const bool modernGrammar : {false, true}) {
        const auto identity = testIdentity();
        const auto pipeName = uniquePipeName();
        std::vector<SplitTunnelPolicy> policies;
        std::vector<bool> markers;
        std::exception_ptr serverError;
        std::jthread serving([&] {
            try {
                for (unsigned index = 0U; index < 5U; ++index) serveMalformedPayloadResponse(pipeName,
                    LocalAgentError::None, false, 0U, [&](const LocalAgentWireRequest& request) {
                        LocalAgentWireResponse response{.requestId = request.context.requestId};
                        if (request.command == LocalAgentCommand::SplitTunnelCapabilities)
                            response.inverseSplitTunnelCapabilities = true;
                        else if (request.command == LocalAgentCommand::ApplicationSplitTunnelCapabilities) {
                            if (modernGrammar) response.applicationSplitTunnelCapabilities = false;
                            else response.error = LocalAgentError::InvalidRequest;
                        } else if (request.command == LocalAgentCommand::SetSplitTunnelPolicy) {
                            policies.push_back(*request.splitTunnelPolicy);
                            markers.push_back(request.applicationPolicyUpdate);
                            // A pre-application decoder refuses the wrapper;
                            // the modern service requires it for app release.
                            if (request.applicationPolicyUpdate != modernGrammar) response.error = LocalAgentError::InvalidRequest;
                        } else response.error = LocalAgentError::InvalidRequest;
                        return response;
                    });
            } catch (...) { serverError = std::current_exception(); }
        });
        WindowsNamedPipeAgentClient agent({.pipeName = pipeName, .expectedServerSid = identity.sid,
            .expectedServerImageSha256 = identity.clientHash, .enableInverseSplitTunnel = true,
            .enableApplicationSplitTunnel = true});
        const SplitTunnelPolicy inverse{.mode = SplitTunnelMode::Include, .domains = {"example.org"}};
        const auto admitted = agent.setSplitTunnelPolicy(inverse);
        const auto released = agent.setSplitTunnelPolicy({});
        serving.join();
        if (serverError) std::rethrow_exception(serverError);
        expect(admitted.succeeded() && released.succeeded() && policies == std::vector<SplitTunnelPolicy>{inverse, {}} &&
            markers == std::vector<bool>{modernGrammar, modernGrammar},
            "new application-enabled client could not release legacy inverse policy or modern unready protection");
    }
}

void optionalEgressProofNegotiatesAndFallsBackWithoutChangingLegacyPayloads()
{
    using namespace devour::agent;
    namespace diagnostics = devour::diagnostics;
    TemporaryDirectory temporary;
    struct StopDiagnostics { ~StopDiagnostics() { diagnostics::stop(); } } stopDiagnostics;
    const auto directory = temporary.path() / "diagnostics";
    expect(diagnostics::start({.directory = directory, .role = diagnostics::Role::Client}),
        "standby client diagnostic sink did not start");
    using Details = LocalAgentStandbyProofDetails;
    for (const auto accepted : {Details::Kind, Details::Diagnostics, Details::None}) {
        const bool supported = accepted != Details::None;
        const auto identity = testIdentity();
        const auto pipeName = uniquePipeName();
        std::vector<LocalAgentCommand> commands;
        std::vector<Details> requestedDetails;
        bool requestedNameRulesDnsState = false;
        LocalAgentHealthSnapshot sample{.selection = {
            .profileId = "22222222-2222-4222-8222-222222222222",
            .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 42U,
            .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
            .engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true,
            .dnsHealthy = true, .egressProbeHealthy = true, .rxBytes = 12U, .txBytes = 14U,
            .probeFresh = true, .probeAgeMilliseconds = 175U, .proofKind = EgressProofKind::BoundUdpDns,
            .actualExitRegion = "dk"};
        std::exception_ptr serverError;
        std::jthread serving([&] {
            try {
                const unsigned count = accepted == Details::Diagnostics ? 6U : 4U;
                for (unsigned index = 0U; index < count; ++index) serveMalformedPayloadResponse(pipeName,
                    LocalAgentError::None, false, 0U, [&](const LocalAgentWireRequest& request) {
                        commands.push_back(request.command);
                        LocalAgentWireResponse response{.requestId = request.context.requestId};
                        if (request.command == LocalAgentCommand::Capabilities) response.capabilities = LocalAgentCapabilities{
                            .available = true, .protocolVersion = LocalAgentProtocolVersion,
                            .maximumRequestBytes = MaximumAgentRequestBytes, .supportedProtocols = {"wg_adaptive"},
                            .sessionCommandsAvailable = true, .healthCommandAvailable = true};
                        else if (request.command == LocalAgentCommand::EgressProofCapabilities) {
                            if (supported) response.egressProofCapabilities = true;
                            else response.error = LocalAgentError::InvalidRequest;
                        } else if (request.command == LocalAgentCommand::CounterHealth || request.command == LocalAgentCommand::EgressHealth) {
                            response.counterHealth = LocalAgentHealthResult{.snapshot = sample};
                            response.includeEgressProof = supported;
                            requestedNameRulesDnsState = request.includeNameRulesDnsState;
                            if (request.includeNameRulesDnsState) {
                                response.includeNameRulesDnsState = true;
                                response.counterHealth->snapshot->nameRulesDnsState = LocalAgentNameRulesDnsState::PausedDnsUnavailable;
                            }
                        } else {
                            requestedDetails.push_back(request.standbyProofDetails);
                            if (request.standbyProofDetails > accepted) {
                                response.error = LocalAgentError::InvalidRequest;
                                return response;
                            }
                            response.standbyHealth = LocalAgentStandbyHealthResult{
                                .status = {.state = LocalAgentStandbyState::Ready,
                                    .reserve = LocalAgentTunnelIdentity{sample.selection, 1U, 2U}},
                                .reserveHealth = sample};
                            if (accepted == Details::Kind) response.standbyHealth->reserveHealth->actualExitRegion.clear();
                            response.includeEgressProof = supported;
                            response.standbyProofDetails = request.standbyProofDetails;
                        }
                        return response;
                    });
            } catch (...) { serverError = std::current_exception(); }
        });
        WindowsNamedPipeAgentClient agent({.pipeName = pipeName, .expectedServerSid = identity.sid,
            .expectedServerImageSha256 = identity.clientHash, .enableEgressProof = true, .enableNameRulesDnsState = true});
        const auto capabilities = agent.capabilities();
        const auto active = agent.counterHealth();
        const auto standby = agent.standbyHealth();
        if (accepted == Details::Diagnostics) {
            const auto cached = agent.standbyHealth();
            expect(cached.reserveHealth == standby.reserveHealth, "cached v4 request changed reserve health");
        }
        serving.join();
        if (serverError) std::rethrow_exception(serverError);
        expect(capabilities.available && capabilities.egressProofAvailable == supported && active.snapshot && standby.reserveHealth,
            "optional proof negotiation prevented normal capabilities/health");
        std::vector<LocalAgentCommand> expectedCommands{LocalAgentCommand::Capabilities, LocalAgentCommand::EgressProofCapabilities,
            supported ? LocalAgentCommand::EgressHealth : LocalAgentCommand::CounterHealth,
            supported ? LocalAgentCommand::StandbyHealthProof : LocalAgentCommand::StandbyHealth};
        if (accepted == Details::Diagnostics)
            expectedCommands.insert(expectedCommands.end(), 2U, LocalAgentCommand::StandbyHealthProof);
        expect(commands == expectedCommands, "proof feature used wrong wire commands");
        const auto expectedDetails = accepted == Details::Diagnostics
            ? std::vector{Details::Kind, Details::Diagnostics, Details::Diagnostics} : std::vector{accepted};
        expect(requestedDetails == expectedDetails, "proof request did not fall back to and cache v4");
        expect(active.snapshot->actualExitRegion == (supported ? "dk" : "") &&
            standby.reserveHealth->probeFresh == supported &&
            standby.reserveHealth->actualExitRegion == (accepted == Details::Diagnostics ? "dk" : ""),
            "proof metadata was lost after negotiation or fabricated for legacy service");
        expect(standby.reserveHealth->proofKind == (accepted == Details::Kind
                ? EgressProofKind::BoundUdpDns : EgressProofKind::None) &&
            standby.reserveHealth->probeAgeMilliseconds == (supported ? sample.probeAgeMilliseconds : std::nullopt),
            "proof kind or age did not survive negotiated IPC");
        expect(requestedNameRulesDnsState == supported && active.snapshot->nameRulesDnsState ==
            (supported ? LocalAgentNameRulesDnsState::PausedDnsUnavailable : LocalAgentNameRulesDnsState::Unavailable) &&
            standby.reserveHealth->nameRulesDnsState == LocalAgentNameRulesDnsState::Unavailable,
            "active DNS state negotiation affected legacy or reserve health");
    }
    diagnostics::stop();
    std::ifstream input(directory / "diagnostic-current.jsonl", std::ios::binary);
    expect(static_cast<bool>(input), "standby client diagnostics file missing");
    std::vector<unsigned> phases;
    std::uint64_t candidateFingerprint = 0U;
    std::string line;
    while (std::getline(input, line)) {
        const auto record = nlohmann::json::parse(line);
        if (record.at("event") != "standby_transition") continue;
        const auto& fields = record.at("fields");
        const auto phase = fields.at("standby_phase").get<unsigned>();
        const bool proof = phase == static_cast<unsigned>(diagnostics::StandbyPhase::Proof);
        // The refused v5 request is also logged before the v4 fallback.
        if (fields.at("agent_error") == static_cast<unsigned>(LocalAgentError::InvalidRequest)) continue;
        phases.push_back(phase);
        const auto fingerprint = fields.at("candidate_fingerprint").get<std::uint64_t>();
        if (candidateFingerprint == 0U) candidateFingerprint = fingerprint;
        expect(fingerprint != 0U && fingerprint == candidateFingerprint &&
            line.find("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa") == std::string::npos &&
            fields.at("standby_reason") == static_cast<unsigned>(proof
                ? diagnostics::StandbyReason::ProofAvailable : diagnostics::StandbyReason::Ready) &&
            fields.at("standby_error_code") == 0U && fields.at("native_authenticated") == 1U &&
            fields.at("probe_age_milliseconds") == (proof ? 175U : UINT32_MAX) &&
            fields.at("proof_kind") == (phases.size() == 1U ? 2U : 0U),
            "standby diagnostic lost candidate correlation or typed proof outcome");
    }
    expect(phases == std::vector<unsigned>{static_cast<unsigned>(diagnostics::StandbyPhase::Proof),
            static_cast<unsigned>(diagnostics::StandbyPhase::Proof),
            static_cast<unsigned>(diagnostics::StandbyPhase::Health)}, "standby client diagnostic emitted wrong phases");
}

void optionalEgressProofRetriesAfterTransportFailure()
{
    using namespace devour::agent;
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    std::vector<LocalAgentCommand> commands;
    std::exception_ptr serverError;
    const LocalAgentHealthSnapshot sample{.selection = {
        .profileId = "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 42U,
        .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
        .engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true,
        .dnsHealthy = true, .egressProbeHealthy = true, .rxBytes = 12U, .txBytes = 14U,
        .probeFresh = true, .probeAgeMilliseconds = 175U, .proofKind = EgressProofKind::BoundUdpDns,
        .actualExitRegion = "dk"};
    const auto reply = [&](const LocalAgentWireRequest& request) {
        commands.push_back(request.command);
        LocalAgentWireResponse response{.requestId = request.context.requestId};
        if (request.command == LocalAgentCommand::Capabilities) {
            response.capabilities = LocalAgentCapabilities{.available = true,
                .protocolVersion = LocalAgentProtocolVersion, .maximumRequestBytes = MaximumAgentRequestBytes,
                .supportedProtocols = {"wg_adaptive"}, .sessionCommandsAvailable = true,
                .healthCommandAvailable = true};
        } else if (request.command == LocalAgentCommand::EgressProofCapabilities) {
            response.egressProofCapabilities = true;
        } else {
            response.counterHealth = LocalAgentHealthResult{.snapshot = sample};
            response.includeEgressProof = request.command == LocalAgentCommand::EgressHealth;
        }
        return response;
    };
    std::jthread serving([&] {
        try {
            serveMalformedPayloadResponse(pipeName, LocalAgentError::None, false, 0U, reply);
            serveMalformedPayloadResponse(pipeName, LocalAgentError::None, false, 0U, reply, true);
            serveMalformedPayloadResponse(pipeName, LocalAgentError::None, false, 0U, reply);
            serveMalformedPayloadResponse(pipeName, LocalAgentError::None, false, 0U, reply);
            if (commands.back() == LocalAgentCommand::EgressProofCapabilities)
                serveMalformedPayloadResponse(pipeName, LocalAgentError::None, false, 0U, reply);
        } catch (...) { serverError = std::current_exception(); }
    });
    WindowsNamedPipeAgentClient agent({.pipeName = pipeName, .expectedServerSid = identity.sid,
        .expectedServerImageSha256 = identity.clientHash, .enableEgressProof = true});
    const auto first = agent.capabilities();
    const auto retried = agent.capabilities();
    const auto health = agent.counterHealth();
    serving.join();
    if (serverError) std::rethrow_exception(serverError);
    expect(first.available && !first.egressProofAvailable, "a lost receipt changed base capabilities");
    expect(retried.available && retried.egressProofAvailable,
        "transient transport failure permanently disabled egress proof negotiation");
    expect(commands == std::vector{LocalAgentCommand::Capabilities, LocalAgentCommand::EgressProofCapabilities,
        LocalAgentCommand::Capabilities, LocalAgentCommand::EgressProofCapabilities, LocalAgentCommand::EgressHealth},
        "the recovered capability did not select and cache EgressHealth");
    expect(health.snapshot && health.snapshot->probeFresh && health.snapshot->actualExitRegion == "dk",
        "the recovered egress proof was absent from health");
}

void capabilitiesPreserveTypedAdmissionCauseAndRecover()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    const auto identity=testIdentity();
    const auto pipeName=uniquePipeName();
    WindowsNamedPipeAgentClient agent({.pipeName=pipeName,.expectedServerSid=identity.sid,
        .expectedServerImageSha256=identity.clientHash,.connectTimeout=150ms,.requestTimeout=3s});
    ILocalAgentClient& contract=agent;
    const auto missing=contract.capabilities();
    std::exception_ptr serverError;
    std::jthread serving([&]{try{
        serveMalformedPayloadResponse(pipeName,LocalAgentError::AuthenticationRequired);
        serveMalformedPayloadResponse(pipeName); // typed success without capabilities payload
        serveMalformedPayloadResponse(pipeName,LocalAgentError::None,false,1U);
        serveMalformedPayloadResponse(pipeName,LocalAgentError::None,false,2U);
        serveMalformedPayloadResponse(pipeName,LocalAgentError::None,true);
    }catch(...){serverError=std::current_exception();}});
    // Complete every exchange before assertions so a failed assertion cannot
    // leave a synchronous fixture server waiting forever for its next client.
    const auto denied=contract.capabilities();
    const auto absentPayload=contract.capabilities();
    const auto malformed=contract.capabilities();
    const auto wrongVersion=contract.capabilities();
    const auto recovered=contract.capabilities();
    serving.join();if(serverError)std::rethrow_exception(serverError);
    expect(!missing.available&&missing.admissionError==LocalAgentError::Unavailable,
        "missing pipe must preserve unavailable cause through ILocalAgentClient");
    expect(!denied.available&&denied.admissionError==LocalAgentError::AuthenticationRequired,
        "typed authenticated server denial became a stopped service");
    expect(!absentPayload.available&&absentPayload.admissionError==LocalAgentError::InvalidRequest&&
        !malformed.available&&malformed.admissionError==LocalAgentError::InvalidRequest,
        "malformed/missing capabilities payload lost its protocol failure cause");
    expect(!wrongVersion.available&&wrongVersion.admissionError==LocalAgentError::ProtocolVersionMismatch,
        "wire version mismatch collapsed into unavailable");
    expect(recovered.available&&recovered.admissionError==LocalAgentError::None,
        "successful capabilities response retained a stale previous admission failure");
}

void malformedStandbyPayloadsAreProtocolErrors()
{
    using namespace devour::agent;

    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    std::exception_ptr serverError;
    std::jthread serving([&] {
        try {
            for (unsigned request = 0U; request < 4U; ++request) {
                serveMalformedPayloadResponse(pipeName);
            }
        } catch (...) {
            serverError = std::current_exception();
        }
    });
    auto agent = client(pipeName, identity, identity.clientHash);
    const LocalAgentSessionSelection activeSelection{
        .profileId = "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333",
        .manifestVersion = 42U,
        .candidateId =
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    };
    const LocalAgentSessionSelection reserveSelection{
        .profileId = activeSelection.profileId,
        .deviceId = activeSelection.deviceId,
        .manifestVersion = activeSelection.manifestVersion,
        .candidateId =
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    };
    const LocalAgentTunnelIdentity active{
        .selection = activeSelection,
        .generation = 10U,
        .interfaceId = 100U,
    };
    const LocalAgentTunnelIdentity reserve{
        .selection = reserveSelection,
        .generation = 11U,
        .interfaceId = 200U,
    };

    const auto prepared = agent.prepareStandby(
        reserveSelection,
        "prepare-standby:11111111-1111-4111-8111-111111111111");
    const auto preparedLastError = agent.lastError();

    const auto health = agent.standbyHealth();
    const auto healthLastError = agent.lastError();

    const auto promoted = agent.promoteStandby(
        active,
        reserve,
        "promote-standby:22222222-2222-4222-8222-222222222222");
    const auto promotedLastError = agent.lastError();

    const auto dropped = agent.dropStandby(
        reserve,
        "drop-standby:33333333-3333-4333-8333-333333333333");
    const auto droppedLastError = agent.lastError();

    serving.join();
    if (serverError) {
        std::rethrow_exception(serverError);
    }
    expect(
        prepared.error == LocalAgentError::InvalidRequest &&
            preparedLastError ==
                WindowsNamedPipeClientError::InvalidResponse,
        "malformed prepare payload was accepted: error=" +
            std::to_string(static_cast<unsigned>(prepared.error)) +
            " last=" +
            std::to_string(
                static_cast<unsigned>(preparedLastError)));
    expect(
        health.error == LocalAgentError::InvalidRequest &&
            healthLastError ==
                WindowsNamedPipeClientError::InvalidResponse,
        "malformed standby health payload was accepted");
    expect(
        promoted.error == LocalAgentError::InvalidRequest &&
            promotedLastError ==
                WindowsNamedPipeClientError::InvalidResponse,
        "malformed promote payload was accepted");
    expect(
        dropped.error == LocalAgentError::InvalidRequest &&
            droppedLastError ==
                WindowsNamedPipeClientError::InvalidResponse,
        "malformed drop payload was accepted");
}

void lanLaneRejectsPrimaryOwnedConfiguration()
{
    const auto identity = testIdentity();
    TemporaryDirectory temporary;
    for (const bool journal : {false, true}) {
        bool rejected = false;
        try {
            WindowsNamedPipeServerConfiguration config{.pipeName = uniquePipeName(), .allowedClientSid = identity.sid,
                .allowedClientImageSha256 = identity.clientHash,
                .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
                    .maximumRequestBytes = MaximumAgentRequestBytes}, .openVpnLanCommandsOnly = true};
            if (journal) config.stageJournal = std::make_shared<devour::agent::WindowsStageProfileJournal>(temporary.path());
            else {
                auto generated = devour::agent::generateAgentEncryptionIdentity();
                expect(generated.loaded(), "synthetic identity generation failed");
                config.encryptionIdentityMaterial = std::move(generated.material);
            }
            WindowsNamedPipeAgentServer server(std::move(config));
        } catch (const std::invalid_argument&) { rejected = true; }
        expect(rejected, "LAN lane accepted primary storage/identity configuration");
    }
    expect(std::filesystem::is_empty(temporary.path()), "LAN rejection accessed primary persistent state");
}

void lanCommandDiagnosticsUseFixedCategoriesAndPreservePrimaryFields()
{
    using namespace devour::agent;
    struct ErrorSession final : IOpenVpnLanSession {
        std::size_t index{0U};
        OpenVpnLanStatus connect(OpenVpnLanConnectRequest, std::string) override {
            constexpr std::array Codes{"pkcs12_password_or_integrity", "pkcs12_unsupported_encryption",
                "invalid_tls_identity", "lan_start_failed", "lan_routes_unavailable", "synthetic-secret-error-detail"};
            const auto current = index++;
            return {.error = current < 3U ? LocalAgentError::InvalidRequest : LocalAgentError::Rejected,
                .errorCode = Codes.at(current), .available = true};
        }
        OpenVpnLanStatus status() override { return {.error = LocalAgentError::None, .available = true}; }
        OpenVpnLanStatus disconnect(std::string) override { return status(); }
        OpenVpnLanStatus releaseProtection(std::string) override { return status(); }
    };
    TemporaryDirectory temporary;
    struct StopDiagnostics { ~StopDiagnostics() { devour::diagnostics::stop(); } } stopDiagnostics;
    devour::diagnostics::stop();
    const auto directory = temporary.path() / "diagnostics";
    expect(devour::diagnostics::start({.directory = directory, .role = devour::diagnostics::Role::Agent}),
        "private command diagnostics sink did not start");
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName() + L"-lan";
    auto session = std::make_shared<ErrorSession>();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes},
        .acceptTimeout = std::chrono::seconds{5}, .openVpnLanSession = session, .openVpnLanCommandsOnly = true});
    bool served = true;
    std::jthread serving([&] {
        try {
            for (unsigned request = 0U; request < 7U; ++request)
                if (server.serveOne() != WindowsNamedPipeServerResult::Served) { served = false; break; }
        } catch (...) { served = false; }
    });
    auto agent = client(pipeName, identity, identity.clientHash);
    for (unsigned request = 0U; request < 6U; ++request) {
        auto key = std::string("openvpn-lan-connect:11111111-1111-4111-8111-111111111111");
        key.back() = static_cast<char>('1' + request);
        auto imported = syntheticLanRequest();
        constexpr std::string_view SensitiveMarker = "synthetic-sensitive-profile";
        imported.profile = SecretBytes(std::vector<std::uint8_t>(SensitiveMarker.begin(), SensitiveMarker.end()));
        const auto result = agent.connectOpenVpnLan(std::move(imported), key);
        expect(result.error == (request < 3U ? LocalAgentError::InvalidRequest : LocalAgentError::Rejected),
            "diagnostic test command did not reach expected bounded error");
    }
    const auto primary = agent.connectSession({.profileId = "22222222-2222-4222-8222-222222222222",
            .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 1U,
            .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
        "connect-session:44444444-4444-4444-8444-444444444444");
    expect(primary.error == LocalAgentError::CapabilityUnavailable, "primary diagnostic control request changed");
    serving.join();
    expect(served, "command diagnostic server exchange failed");
    devour::diagnostics::stop();
    expect(!devour::diagnostics::status().writeFailed, "command diagnostics write failed");
    std::ifstream input(directory / "diagnostic-current.jsonl", std::ios::binary);
    expect(static_cast<bool>(input), "command diagnostics file missing");
    constexpr std::array<std::uint64_t, 6U> Expected{126U, 127U, 111U, 8U, 12U, 65535U};
    std::size_t lanCount = 0U;
    bool primarySeen = false;
    std::string line;
    while (std::getline(input, line)) {
        expect(line.find("synthetic-sensitive-profile") == std::string::npos &&
            line.find("synthetic-secret-error-detail") == std::string::npos &&
            line.find("pkcs12_password_or_integrity") == std::string::npos &&
            line.find("pkcs12_unsupported_encryption") == std::string::npos &&
            line.find("lan.example.test") == std::string::npos && line.find("10.20.0.0") == std::string::npos,
            "raw profile, error text, hostname or route entered command diagnostics");
        const auto record = nlohmann::json::parse(line);
        const auto& fields = record.at("fields");
        for (const auto& [field, value] : fields.items()) {
            static_cast<void>(field);
            expect(value.is_number_unsigned(), "nonnumeric command diagnostic field");
        }
        if (record.at("event") != "agent_command_result" || !fields.contains("operation") || fields.at("operation") != 0U)
            continue;
        if (fields.at("command") == 9U) {
            expect(lanCount < Expected.size() && fields.at("error") == Expected[lanCount] &&
                fields.at("agent_error") == static_cast<unsigned>(lanCount < 3U ? LocalAgentError::InvalidRequest : LocalAgentError::Rejected) &&
                fields.at("success") == 0U, "LAN error category or broad error collapsed in actual command event");
            ++lanCount;
        } else if (fields.at("command") == 3U) {
            expect(fields.at("error") == static_cast<unsigned>(LocalAgentError::CapabilityUnavailable) &&
                fields.at("agent_error") == 0U && fields.at("adapter_error") == 0U && fields.at("success") == 0U,
                "LAN diagnostics enhancement changed primary command field semantics");
            primarySeen = true;
        }
    }
    expect(lanCount == Expected.size() && primarySeen, "actual command result diagnostics incomplete");
}

void protectionOnlyAdmissionDenialsRemainFailuresAcrossLegacySessionIpc()
{
    using namespace devour::agent;
    struct DeniedProtection final : IProtectionControl {
        protection::Generation captureGeneration() const noexcept override { return {}; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor&,
            const LocalAgentWireRequest& request, const protection::Generation&,
            const std::function<LocalAgentWireResponse()>&) override
        {
            // This is the real coordinator's early-admission response shape:
            // transport success, a typed protection denial, no session payload.
            return {.requestId = request.context.requestId,
                .protection = ProtectionSnapshot{.error = protection::ProtectionError::RecoveryRequired}};
        }
    };
    TemporaryDirectory temporary;
    struct StopDiagnostics { ~StopDiagnostics() { devour::diagnostics::stop(); } } stopDiagnostics;
    devour::diagnostics::stop();
    const auto directory = temporary.path() / "diagnostics";
    expect(devour::diagnostics::start({.directory = directory, .role = devour::diagnostics::Role::Agent}),
        "protection-denial diagnostics did not start");
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    auto protectionControl = std::make_shared<DeniedProtection>();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes},
        .acceptTimeout = std::chrono::seconds{5}, .protectionControl = protectionControl});
    bool served = true;
    std::jthread serving([&] {
        try {
            for (unsigned request = 0U; request < 7U; ++request)
                if (server.serveOne() != WindowsNamedPipeServerResult::Served) { served = false; break; }
        } catch (...) { served = false; }
    });
    auto agent = client(pipeName, identity, identity.clientHash);
    const auto connected = agent.connectSession({.profileId = "22222222-2222-4222-8222-222222222222",
            .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 14U,
            .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
        "connect-session:44444444-4444-4444-8444-444444444444");
    const auto disconnected = agent.disconnectSession("disconnect-session:55555555-5555-4555-8555-555555555555");
    const auto released = agent.releaseProtection("release-protection:66666666-6666-4666-8666-666666666666");
    const auto status = agent.sessionStatus();
    const auto health = agent.sessionHealth();
    const auto counters = agent.counterHealth();
    const auto modern = agent.protectionStatus();
    serving.join();
    expect(served, "protection-denial authenticated IPC exchange failed");
    for (const auto& result : {connected, disconnected, released, status}) {
        expect(!result.succeeded() && result.error == LocalAgentError::Rejected &&
            result.sessionError == LocalAgentSessionError::RecoveryRequired &&
            result.state == LocalAgentConnectionState::CleanupRequired,
            "protection-only admission denial became an error-free legacy session");
    }
    expect(health.error == LocalAgentError::Rejected && !health.snapshot &&
        counters.error == LocalAgentError::Rejected && !counters.snapshot,
        "protection health denial was lost or retried through a legacy fallback");
    expect(modern.error == protection::ProtectionError::RecoveryRequired,
        "modern typed protection payload changed");
    devour::diagnostics::stop();
    expect(!devour::diagnostics::status().writeFailed, "protection-denial diagnostics write failed");
    std::ifstream input(directory / "diagnostic-current.jsonl", std::ios::binary);
    expect(static_cast<bool>(input), "protection-denial diagnostic log missing");
    unsigned deniedResults = 0U;
    unsigned deniedHealthReads = 0U;
    std::string line;
    while (std::getline(input, line)) {
        const auto record = nlohmann::json::parse(line);
        const auto& fields = record.at("fields");
        if ((record.at("event") != "agent_command_result" && record.at("event") != "protection_release") ||
            !fields.contains("operation") || fields.at("operation") != 0U) continue;
        expect(fields.at("success") == 0U &&
            fields.at("error") == static_cast<unsigned>(LocalAgentError::Rejected) &&
            fields.at("agent_error") == static_cast<unsigned>(LocalAgentSessionError::RecoveryRequired) &&
            fields.at("protection_error") == static_cast<unsigned>(protection::ProtectionError::RecoveryRequired),
            "early protection admission refusal was logged as a successful command");
        const auto command = fields.at("command").get<unsigned>();
        if (command == static_cast<unsigned>(LocalAgentCommand::SessionHealth) ||
            command == static_cast<unsigned>(LocalAgentCommand::CounterHealth)) ++deniedHealthReads;
        else ++deniedResults;
    }
    expect(deniedResults == 3U, "connect/disconnect/release typed denial diagnostics incomplete");
    expect(deniedHealthReads == 2U, "refused health reads were not kept in the agent diagnostics");
}

void requestTimingSeparatesIdleAcceptAndCorrelatesClient()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    TemporaryDirectory temporary;
    struct StopDiagnostics { ~StopDiagnostics() { devour::diagnostics::stop(); } } stopDiagnostics;
    const auto directory = temporary.path() / "diagnostics";
    expect(devour::diagnostics::start({.directory = directory, .role = devour::diagnostics::Role::Agent}),
        "timing diagnostic sink did not start");
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes}, .acceptTimeout = 5s});
    WindowsNamedPipeServerResult served{WindowsNamedPipeServerResult::IoFailure};
    std::jthread serving([&] { served = server.serveOne(); });
    const auto deadline = std::chrono::steady_clock::now() + 3s;
    while (!WaitNamedPipeW(pipeName.c_str(), 10U) && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(1ms);
    std::this_thread::sleep_for(150ms);
    auto agent = client(pipeName, identity, identity.clientHash);
    const auto status = agent.sessionStatus();
    serving.join();
    expect(served == WindowsNamedPipeServerResult::Served && status.error == LocalAgentError::CapabilityUnavailable,
        "timing fixture did not complete authenticated test IPC");
    devour::diagnostics::stop();
    expect(!devour::diagnostics::status().writeFailed && devour::diagnostics::status().dropped == 0U,
        "timing diagnostics were lost");
    std::ifstream input(directory / "diagnostic-current.jsonl", std::ios::binary);
    nlohmann::json begin, end, result;
    std::vector<nlohmann::json> spans;
    std::string line;
    while (std::getline(input, line)) {
        const auto entry = nlohmann::json::parse(line);
        for (const auto& [key, value] : entry.at("fields").items()) {
            (void)key; expect(value.is_number_unsigned(), "timing diagnostic exposed request data");
        }
        const auto event = entry.at("event");
        if (event == "agent_call_begin") begin = entry;
        if (event == "agent_call_end") end = entry;
        if (event == "agent_request_result") result = entry;
        if (event == "agent_request_span") spans.push_back(entry);
    }
    expect(!begin.is_null() && !end.is_null() && !result.is_null(), "fast read timing was suppressed");
    const auto& key = begin.at("fields");
    expect(key.at("request_correlation") != 0U && key.at("request_correlation_high") != 0U,
        "request timing has no random correlation");
    const auto correlated = [&](const auto& entry) {
        const auto& fields = entry.at("fields");
        return fields.at("request_correlation") == key.at("request_correlation") &&
            fields.at("request_correlation_high") == key.at("request_correlation_high") &&
            fields.at("command") == 5U;
    };
    expect(correlated(end) && correlated(result), "client and server timing correlation differ");
    std::uint64_t accept = 0U;
    std::set<std::uint64_t> phases;
    for (const auto& span : spans) {
        expect(correlated(span), "server span correlation differs");
        const auto& fields = span.at("fields");
        const auto phase = fields.at("span_phase").get<std::uint64_t>();
        phases.insert(phase);
        if (phase == 2U) accept = fields.at("duration_microseconds").get<std::uint64_t>();
        expect(fields.at("elapsed_microseconds") >= fields.at("duration_microseconds"),
            "server span is not monotonic");
    }
    using Phase = devour::diagnostics::SpanPhase;
    expect(phases == std::set<std::uint64_t>{1U, 2U, 3U, 4U, 6U, 7U,
        static_cast<std::uint64_t>(Phase::PipeActorCapture), static_cast<std::uint64_t>(Phase::PipePolicyResolve),
        static_cast<std::uint64_t>(Phase::PipeHandshake), static_cast<std::uint64_t>(Phase::PipeFrameDecode)} && accept >= 100000U,
        "listener/accept/admission/dispatch/handler/ACK spans incomplete or idle accept not measured");
    const auto& totals = result.at("fields");
    expect(totals.at("duration_milliseconds").get<std::uint64_t>() * 1000U + 1000U >=
        totals.at("request_duration_microseconds").get<std::uint64_t>() + accept,
        "request duration still includes idle accept");
    expect(end.at("monotonic_ms") >= begin.at("monotonic_ms"), "client call timing reversed");
}

void steadyCapabilitiesAndReconnectPollsKeepOnlyChangedDetail()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    namespace diag = devour::diagnostics;
    TemporaryDirectory temporary;
    const auto directory = temporary.path() / "diagnostics";
    struct StopDiagnostics { ~StopDiagnostics() { diag::stop(); } } stopDiagnostics;
    expect(diag::start({.directory = directory}), "poll diagnostic sink did not start");
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    struct ProtectionRead final : IProtectionControl {
        protection::Generation captureGeneration() const noexcept override { return {}; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest&,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>& dispatch) override
        { return dispatch(); }
        ProtectionSnapshot reconnectStatus(const AuthenticatedDiagnosticActor&, const protection::Generation& epoch) override
        {
            return {.available = true, .generation = epoch, .observed = ProtectionObservation::Open,
                .error = protection::ProtectionError::None, .reconnectEpoch = epoch};
        }
    };
    struct IdleEtw final : IWindowsTrafficJournalEtw {
        std::uint32_t cleanupStale() noexcept override { return 0U; }
        std::uint32_t start(WindowsTrafficJournalEtwSink, void*) noexcept override { return ERROR_NOT_READY; }
        void stop() noexcept override {}
        std::uint32_t failure() const noexcept override { return 0U; }
        std::uint64_t dropped() const noexcept override { return 0U; }
    };
    TrafficJournal journal;
    auto observer = std::make_shared<WindowsTrafficJournalObserver>(journal, std::make_unique<IdleEtw>(),
        [] { return WindowsTrafficJournalBindingObservation{}; },
        [](const auto&) { return WindowsTrafficJournalAccess::Idle; });
    const auto configuration = [&] {
        return WindowsNamedPipeServerConfiguration{.pipeName = pipeName, .allowedClientSid = identity.sid,
            .allowedClientImageSha256 = identity.clientHash, .capabilities = {.available = true,
                .protocolVersion = LocalAgentProtocolVersion, .maximumRequestBytes = MaximumAgentRequestBytes},
            .acceptTimeout = 2s};
    };
    auto ordinaryOptions = configuration();
    ordinaryOptions.protectionControl = std::make_shared<ProtectionRead>();
    ordinaryOptions.trafficJournal = observer;
    WindowsNamedPipeAgentServer ordinary(std::move(ordinaryOptions));
    auto options = configuration();
    options.pipeName += L"-protection-mode";
    options.protectionModeCommandsOnly = true;
    options.protectionControl = std::make_shared<ProtectionRead>();
    WindowsNamedPipeAgentServer mode(std::move(options));
    auto agent = client(pipeName, identity, identity.clientHash);
    protection::Generation epoch;
    epoch.machineSessionId.fill(1U);
    epoch.value = 42U;
    for (unsigned index = 0U; index < 4U; ++index) {
        std::jthread serveCapabilities([&] { (void)ordinary.serveOne(); });
        expect(agent.capabilities().available, "capability poll did not complete");
        serveCapabilities.join();
        if (index == 3U) ++epoch.value;
        std::jthread serveMode([&] { (void)mode.serveOne(); });
        expect(agent.protectionStatusForReconnect(epoch).generation == epoch, "reconnect poll did not complete");
        serveMode.join();
    }
    for (unsigned index = 0U; index < 5U; ++index) {
        std::jthread serveJournal([&] { (void)ordinary.serveOne(); });
        const auto snapshot = static_cast<ILocalAgentClient&>(agent).trafficJournal({.setEnabled = index < 4U});
        expect(snapshot && snapshot->enabled == (index < 4U), "journal renew or explicit disable failed");
        serveJournal.join();
    }
    diag::record(diag::Event::RouteSwitchDecision, {{diag::Field::SwitchDecision, 1U}});
    diag::stop();
    expect(!diag::status().writeFailed && diag::status().dropped == 0U, "poll fixture lost diagnostic records");
    std::ifstream input(directory / "diagnostic-current.jsonl", std::ios::binary);
    std::array<unsigned, 4U> capabilities{}, reconnect{}, journalPolls{};
    unsigned decisions = 0U;
    std::string line;
    while (std::getline(input, line)) {
        const auto entry = nlohmann::json::parse(line);
        const auto& fields = entry.at("fields");
        const auto& event = entry.at("event");
        if (event == "route_switch_decision") ++decisions;
        if (!fields.contains("command")) continue;
        const auto command = fields.at("command").get<unsigned>();
        if (command != 0U && command != 40U && command != 41U) continue;
        auto& counts = command == 0U ? capabilities : command == 40U ? reconnect : journalPolls;
        if (event == "agent_call_begin") ++counts[0];
        if (event == "agent_call_end") ++counts[1];
        if (event == "agent_request_result") ++counts[2];
        if (event == "agent_request_span") ++counts[3];
    }
    expect(capabilities[0] == 1U && capabilities[1] == 1U && capabilities[2] == 1U && capabilities[3] > 0U,
        "unchanged capability polls retained repeated traces or lost the initial trace");
    expect(reconnect[0] == 2U && reconnect[1] == 2U && reconnect[2] == 2U && reconnect[3] > 0U,
        "reconnect polls retained repeated traces or lost a changed epoch");
    expect(journalPolls[0] == 2U && journalPolls[1] == 2U && journalPolls[2] == 2U && journalPolls[3] > 0U,
        "journal lease renewals retained repeated traces or lost explicit opt-out detail");
    expect(decisions == 1U, "poll suppression lost the failover decision");
}

void diagnosticsSwitchReachesTheServiceLogOnly()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    // With protection control, as in the product, the server identifies its caller.
    struct Identified final : IProtectionControl {
        protection::Generation captureGeneration() const noexcept override { return {}; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest&,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>& dispatch) override
        { return dispatch(); }
    };
    std::vector<bool> choices;
    bool stored = true;
    const auto ask = [&](const bool configured, const bool enabled, const bool identified = true) {
        WindowsNamedPipeServerConfiguration options{.pipeName = pipeName, .allowedClientSid = identity.sid,
            .allowedClientImageSha256 = identity.clientHash, .capabilities = {.available = true,
                .protocolVersion = LocalAgentProtocolVersion, .maximumRequestBytes = MaximumAgentRequestBytes},
            .acceptTimeout = 2s};
        if (identified) options.protectionControl = std::make_shared<Identified>();
        if (configured) options.setDiagnosticsLogging = [&](const bool value) { choices.push_back(value); return stored; };
        WindowsNamedPipeAgentServer server(std::move(options));
        auto agent = client(pipeName, identity, identity.clientHash);
        std::jthread serve([&] { (void)server.serveOne(); });
        return static_cast<ILocalAgentClient&>(agent).setDiagnosticsLogging(enabled);
    };
    expect(ask(true, false) == LocalAgentError::None && ask(true, true) == LocalAgentError::None &&
        choices == std::vector<bool>({false, true}), "the log switch did not reach the service");
    stored = false;
    expect(ask(true, false) == LocalAgentError::Unavailable, "a choice that was not stored looked successful");
    expect(ask(false, false) == LocalAgentError::CapabilityUnavailable && choices.size() == 3U,
        "a service without the switch did not say so");
    expect(ask(true, false, false) == LocalAgentError::AuthenticationRequired && choices.size() == 3U,
        "an unidentified caller turned the service log off");

    unsigned erased = 0U;
    bool deleted = true;
    const auto askErase = [&](const bool configured, const bool identified = true) {
        WindowsNamedPipeServerConfiguration options{.pipeName = pipeName, .allowedClientSid = identity.sid,
            .allowedClientImageSha256 = identity.clientHash, .capabilities = {.available = true,
                .protocolVersion = LocalAgentProtocolVersion, .maximumRequestBytes = MaximumAgentRequestBytes},
            .acceptTimeout = 2s};
        if (identified) options.protectionControl = std::make_shared<Identified>();
        if (configured) options.eraseDiagnosticLog = [&] { ++erased; return deleted; };
        WindowsNamedPipeAgentServer server(std::move(options));
        auto agent = client(pipeName, identity, identity.clientHash);
        std::jthread serve([&] { (void)server.serveOne(); });
        return static_cast<ILocalAgentClient&>(agent).eraseDiagnosticLog();
    };
    expect(askErase(true) == LocalAgentError::None && erased == 1U, "the erase did not reach the service");
    deleted = false;
    expect(askErase(true) == LocalAgentError::Unavailable, "log files that were left looked erased");
    expect(askErase(false) == LocalAgentError::CapabilityUnavailable, "a service that cannot erase did not say so");
    expect(askErase(true, false) == LocalAgentError::AuthenticationRequired && erased == 2U && choices.size() == 3U,
        "an unidentified caller erased the service log");
}

void pendingFirstHealthPrecedesOptionalRequestsWithBoundedFairness()
{
    using Queue = devour::agent::detail::WindowsNamedPipeRequestQueue;
    using namespace std::chrono_literals;
    Queue queue;
    std::vector<unsigned> order;
    std::vector<std::future<bool>> calls; // Destroy owner before joining on failure.
    std::optional<Queue::Reservation> owner;
    owner.emplace(queue, Queue::Clock::now() + 5s, false);
    const auto submit = [&](const unsigned id, const bool proof) {
        calls.push_back(std::async(std::launch::async, [&, id, proof] {
            Queue::Reservation reservation(queue, Queue::Clock::now() + 5s, proof);
            if (reservation.admitted()) order.push_back(id);
            return reservation.admitted();
        }));
    };
    const auto waitPending = [&](const std::size_t count) {
        const auto deadline = Queue::Clock::now() + 2s;
        while (queue.pending() < count && Queue::Clock::now() < deadline) std::this_thread::yield();
        return queue.pending() == count;
    };
    submit(0U, false); // Already queued optional route capture.
    bool allQueued = waitPending(1U);
    for (unsigned proof = 1U; proof <= Queue::MaximumProofBypasses + 1U; ++proof) {
        submit(proof, true);
        allQueued = waitPending(proof + 1U) && allQueued;
    }
    owner.reset(); // An accepted transaction completes before any queued work.
    for (auto& call : calls) expect(call.get(), "queued first-health request exceeded its original deadline");
    expect(allQueued && order.size() == Queue::MaximumProofBypasses + 2U,
        "first-health queue fixture did not admit each pending call");
    for (unsigned index = 0U; index < Queue::MaximumProofBypasses; ++index)
        expect(order[index] == index + 1U, "optional route capture ran ahead of pending first-health proof");
    expect(order[Queue::MaximumProofBypasses] == 0U && order.back() == Queue::MaximumProofBypasses + 1U,
        "repeated proof priority starved optional work beyond its fairness cap");
}

void queuedRequestsKeepAbsoluteDeadlineAndReleaseExpiredWaiter()
{
    using Queue = devour::agent::detail::WindowsNamedPipeRequestQueue;
    using namespace std::chrono_literals;
    Queue queue;
    std::future<bool> expired;
    std::optional<Queue::Reservation> owner;
    owner.emplace(queue, Queue::Clock::now() + 2s, false);
    expired = std::async(std::launch::async, [&] {
        Queue::Reservation waiting(queue, Queue::Clock::now() + 40ms, true);
        return waiting.admitted();
    });
    const bool incorrectlyAdmitted = expired.get();
    const auto pending = queue.pending();
    owner.reset();
    Queue::Reservation next(queue, Queue::Clock::now() + 1s, false);
    expect(!incorrectlyAdmitted && pending == 0U && next.admitted(),
        "expired first-health waiter opened transport or poisoned later admission");
    Queue::Reservation alreadyExpired(queue, Queue::Clock::now(), true);
    expect(!alreadyExpired.admitted() && queue.pending() == 0U,
        "expired request was queued behind an accepted transaction");
}

void stopCancelsQueuedConnectBeforeItsServiceLatchCanExpire()
{
    using Queue = devour::agent::detail::WindowsNamedPipeRequestQueue;
    using namespace std::chrono_literals;
    Queue queue;
    std::atomic<bool> stopped{false};
    std::future<bool> connect;
    std::optional<Queue::Reservation> owner;
    owner.emplace(queue, Queue::Clock::now() + 5s, false);
    connect = std::async(std::launch::async, [&] {
        Queue::Reservation waiting(queue, Queue::Clock::now() + 70s, false,
            [&] { return stopped.load(); });
        return waiting.admitted();
    });
    const auto deadline = Queue::Clock::now() + 2s;
    while (queue.pending() == 0U && Queue::Clock::now() < deadline) std::this_thread::yield();
    const bool wasQueued = queue.pending() == 1U;
    stopped = true;
    const bool completedWhileOwnerHeld = connect.wait_for(2s) == std::future_status::ready;
    owner.reset();
    const bool admitted = connect.get();
    expect(wasQueued && completedWhileOwnerHeld && !admitted && queue.pending() == 0U,
        "Stop left queued Connect waiting for old request or allowed a later native dispatch");
}

void queuedPredicateExceptionCannotLeaveDanglingAdmission()
{
    using Queue = devour::agent::detail::WindowsNamedPipeRequestQueue;
    using namespace std::chrono_literals;
    Queue queue;
    std::optional<Queue::Reservation> owner;
    owner.emplace(queue, Queue::Clock::now() + 2s, false);
    bool propagated = false;
    try {
        Queue::Reservation pending(queue, Queue::Clock::now() + 1s, true,
            []() -> bool { throw std::runtime_error("predicate failure"); });
    } catch (const std::runtime_error&) { propagated = true; }
    const auto pending = queue.pending();
    owner.reset();
    Queue::Reservation next(queue, Queue::Clock::now() + 1s, false);
    expect(propagated && pending == 0U && next.admitted(),
        "predicate exception left a dangling waiter or poisoned later queue admission");
}

void primedListenerAndFirstProofPriorityRetainFreshEnvironmentFence()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    struct ProofControl final : IProtectionControl {
        unsigned dispatches{0U};
        bool authenticated{false}, received{false};
        LocalAgentSessionSelection selected{.profileId = "22222222-2222-4222-8222-222222222222",
            .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 42U,
            .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"};
        protection::Generation captureGeneration() const noexcept override { return {}; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor& actor, const LocalAgentWireRequest& request,
            const protection::Generation&, const std::function<LocalAgentWireResponse()>&) override {
            expect(actor.authenticated() && actor.alive(), "proof scheduler lost held actor admission");
            ++dispatches;
            LocalAgentWireResponse response{.requestId = request.context.requestId};
            if (request.command == LocalAgentCommand::ConnectSession)
                response.session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Connected, .selection = selected};
            else {
                response.counterHealth = LocalAgentHealthResult{.snapshot = LocalAgentHealthSnapshot{
                    .selection = selected, .engineHealthy = true, .nativeAuthenticated = authenticated,
                    .rxObserved = received, .rxBytes = received ? 1U : 0U}};
                response.includeEgressProof = true;
            }
            return response;
        }
    };
    const auto identity = testIdentity();
    const auto pipeName = uniquePipeName();
    auto control = std::make_shared<ProofControl>();
    bool environmentValid = true;
    unsigned validations = 0U;
    WindowsNamedPipeServerConfiguration configuration{.pipeName = pipeName, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes}, .acceptTimeout = 2s,
        .protectionControl = control};
    configuration.validateEnvironmentBeforeRequest = [&](const auto command) {
        expect(command == LocalAgentCommand::ConnectSession || command == LocalAgentCommand::EgressHealth,
            "unexpected first-proof request");
        ++validations; return environmentValid;
    };
    WindowsNamedPipeAgentServer server(std::move(configuration));
    const auto exchange = [&](const bool connect) {
        expect(server.prepareListener() && server.prepareListener() && WaitNamedPipeW(pipeName.c_str(), 0U),
            "next listener was absent before optional maintenance or priming duplicated its instance");
        WindowsNamedPipeServerResult served{};
        std::jthread serving([&] { served = server.serveOne(); });
        auto pipe = authenticatedRawPipe(pipeName);
        const LocalAgentRequestContext context{.requestId = "11111111-1111-4111-8111-111111111111",
            .deadlineUnixMilliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count() + 5000,
            .idempotencyKey = connect ? "connect-session:44444444-4444-4444-8444-444444444444" : ""};
        rawFrameWrite(pipe.get(), connect ? encodeConnectSessionRequest(context, control->selected)
            : encodeEgressProofRequest(context, LocalAgentCommand::EgressHealth));
        const auto response = decodeLocalAgentResponse(rawFrameRead(pipe.get()));
        expect(response.decoded(), "first-proof scheduler response was malformed");
        rawFrameWrite(pipe.get(), encodeResponseAcknowledgement(context.requestId));
        const auto receipt = decodeResponseAcknowledgementReceipt(rawFrameRead(pipe.get()));
        pipe = UniqueHandle{}; serving.join();
        expect(receipt.decoded() && served == WindowsNamedPipeServerResult::Served,
            "first-proof scheduler lost the authenticated receipt");
        return response.value->error;
    };
    expect(exchange(true) == LocalAgentError::None && server.firstProofHasPriority(),
        "accepted Connect did not prioritize its first proof");
    expect(exchange(false) == LocalAgentError::None && server.firstProofHasPriority(),
        "zero-auth/zero-RX observation prematurely released first-proof priority");
    control->authenticated = true;
    expect(exchange(false) == LocalAgentError::None && server.firstProofHasPriority(),
        "authentication without exact-instance RX prematurely released priority");
    environmentValid = false;
    control->received = true;
    const auto before = control->dispatches;
    expect(exchange(false) == LocalAgentError::Unavailable && control->dispatches == before && server.firstProofHasPriority(),
        "first native proof bypassed a changed environment or cleared priority on refusal");
    environmentValid = true;
    expect(exchange(false) == LocalAgentError::None && !server.firstProofHasPriority() && validations == 5U,
        "fresh authenticated/RX proof did not promptly release optional service maintenance");
    expect(exchange(true) == LocalAgentError::None && server.firstProofHasPriority(), "second proof fixture did not arm");
    std::this_thread::sleep_for(2050ms);
    expect(!server.firstProofHasPriority(), "missing health client starved optional maintenance beyond two seconds");
}

void diagnosticInputGuardsReturnWithoutOpeningPipe()
{
    // Synthetic identity and a pipe that is never opened. All three methods
    // must reject malformed local IDs before requestContext()/call()/IPC.
    WindowsNamedPipeAgentClient client({
        .pipeName = LR"(\\.\pipe\Devour.Unit.DiagnosticNeverOpened)",
        .expectedServerSid = L"S-1-5-18", .expectedServerImageSha256 = std::string(64U, 'a'),
    });
    for (const auto id : {"", "invalid", "44444444-4444-4444-7444-444444444444", "44444444-4444-4444-8444-44444444444A"}) {
        expect(client.startConnectionDiagnostic(id).error == devour::agent::ConnectionDiagnosticError::InvalidRequest &&
            client.pollConnectionDiagnostic(id).error == devour::agent::ConnectionDiagnosticError::InvalidRequest &&
            client.cancelConnectionDiagnostic(id).error == devour::agent::ConnectionDiagnosticError::InvalidRequest &&
            client.lastError() == devour::agent::WindowsNamedPipeClientError::None,
            "malformed diagnostic ID reached pipe connection or fallback");
    }
}

void namedPipeKeepsListenerAcrossAcceptAndTimeout()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    const auto identity = testIdentity();
    constexpr auto systemSid = L"S-1-5-18";
    const auto pipeExit = windowsBootstrapServiceExit(WindowsBootstrapReason::Pipe);
    expect(detail::windowsAgentPipeBindFailed(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR, pipeExit) &&
        !detail::windowsAgentPipeBindFailed(SERVICE_RUNNING, ERROR_SERVICE_SPECIFIC_ERROR, pipeExit) &&
        !detail::windowsAgentPipeBindFailed(SERVICE_STOPPED, NO_ERROR, pipeExit) &&
        !detail::windowsAgentPipeBindFailed(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR,
            windowsBootstrapServiceExit(WindowsBootstrapReason::RuntimeRecovery)),
        "SCM status confused a pipe startup refusal with a different service state");
    expect(!detail::isInstalledWindowsAgentPipe(LR"(\\.\pipe\Devour.test)", systemSid) &&
        !detail::isInstalledWindowsAgentPipe(LR"(\\.\pipe\Devour.VpnAgent.v1)", L"S-1-5-19"),
        "SCM status lookup escaped the pinned product endpoint");
    const auto clientGrantCount = [](const HANDLE pipe) {
        PACL dacl{};
        PSECURITY_DESCRIPTOR descriptor{};
        const auto status = GetSecurityInfo(pipe, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION,
            nullptr, nullptr, &dacl, nullptr, &descriptor);
        const std::unique_ptr<void, decltype(&LocalFree)> heldDescriptor(descriptor, &LocalFree);
        expect(status == ERROR_SUCCESS && dacl && dacl->AceCount > 0U, "test pipe DACL was unavailable");
        for (DWORD index = 1U; index < dacl->AceCount; ++index) {
            void* clientAce{};
            expect(GetAce(dacl, index, &clientAce) &&
                static_cast<ACCESS_ALLOWED_ACE*>(clientAce)->Mask == (FILE_GENERIC_READ | FILE_WRITE_DATA),
                "client grant includes rights beyond ordinary stream access");
        }
        return dacl->AceCount - 1U;
    };
    for (const std::wstring_view lane : {L"", L"-lan", L"-protection", L"-protection-mode", L"-cancel"}) {
        expect(detail::isInstalledWindowsAgentPipe(LR"(\\.\pipe\Devour.VpnAgent.v1)" + std::wstring(lane), systemSid),
            "one published lane missed SCM startup failure classification");
        const auto pipeName = uniquePipeName() + std::wstring(lane);
        const auto configuration = [&] {
            return WindowsNamedPipeServerConfiguration{
                .pipeName = pipeName, .allowedClientSid = identity.sid, .allowedClientImageSha256 = identity.clientHash,
                .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
                    .maximumRequestBytes = MaximumAgentRequestBytes}, .acceptTimeout = 100ms, .requestTimeout = 2s};
        };
        WindowsNamedPipeAgentServer server(configuration());
        expect(server.prepareListener(), "failed to prime fixture listener");
        WindowsNamedPipeAgentServer secondOwner(configuration());
        expect(!secondOwner.prepareListener() && secondOwner.listenerError() == ERROR_ACCESS_DENIED,
            "a second owner claimed an existing endpoint or the startup error was ambiguous");
        expect(server.serveOne() == WindowsNamedPipeServerResult::TimedOut, "fixture did not reach accept timeout");
        expect(WaitNamedPipeW(pipeName.c_str(), 0U), "accept timeout removed the listening instance");
        auto wrongPin = client(pipeName, identity, differentHash(identity.clientHash));
        const auto invalid = wrongPin.capabilities();
        expect(!invalid.available && invalid.admissionError == LocalAgentError::AuthenticationRequired &&
            wrongPin.lastError() == WindowsNamedPipeClientError::ServerIdentityRejected,
            "invalid peer was confused with an unavailable endpoint");
        (void)server.serveOne();

        WindowsNamedPipeServerResult served{};
        auto pipe = UniqueHandle(CreateFileW(pipeName.c_str(), FILE_GENERIC_READ | FILE_WRITE_DATA, 0U,
            nullptr, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
        expect(pipe.get() != INVALID_HANDLE_VALUE, "test client could not open the listener");
        expect(clientGrantCount(pipe.get()) == 1U, "test pipe did not retain its client grant");

        std::jthread serving([&] { served = server.serveOne(); });
        LocalAgentNonce nonce{};
        nonce.fill(0x73U);
        rawFrameWrite(pipe.get(), encodeClientHello(nonce));
        expect(decodeServerHello(rawFrameRead(pipe.get())).decoded(), "fixture handshake did not reach the server");
        expect(WaitNamedPipeW(pipeName.c_str(), 0U), "connected client consumed the last listening instance");
        pipe = UniqueHandle{};
        serving.join();
        expect(served == WindowsNamedPipeServerResult::InvalidRequest && WaitNamedPipeW(pipeName.c_str(), 0U),
            "closing the current connection removed the replacement listener");
    }

    TemporaryDirectory temporary;
    const auto name = uniquePipeName();
    const std::string sid(identity.sid.begin(), identity.sid.end());
    const std::string addedSid = "S-1-5-21-111-222-333-1002";
    bool addClient = false;
    auto scopes = std::make_shared<WindowsClientUserScopeRouter>(temporary.path(), [&] {
        return WindowsClientUserPolicy{.allowedSids = addClient ? std::vector{sid, addedSid} : std::vector{sid},
            .knownSids = {sid, addedSid}, .legacySid = sid, .epoch = addClient ? 2U : 1U};
    }, [](const WindowsClientUserPolicy&, const std::string&) { return nullptr; });
    WindowsNamedPipeAgentServer server({.pipeName = name, .allowedClientSid = identity.sid,
        .allowedClientImageSha256 = identity.clientHash, .capabilities = {.available = true,
            .protocolVersion = LocalAgentProtocolVersion, .maximumRequestBytes = MaximumAgentRequestBytes},
        .acceptTimeout = 100ms, .userScopes = std::move(scopes)});
    expect(server.prepareListener(), "failed to prime the enrollment-policy fixture");
    addClient = true;
    expect(server.serveOne() == WindowsNamedPipeServerResult::TimedOut, "policy fixture did not reach accept timeout");
    expect(WaitNamedPipeW(name.c_str(), 0U) && server.prepareListener(),
        "live endpoint was unavailable before its next accept");
    const UniqueHandle pipe(CreateFileW(name.c_str(), FILE_GENERIC_READ | FILE_WRITE_DATA, 0U,
        nullptr, OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr));
    expect(pipe.get() != INVALID_HANDLE_VALUE && clientGrantCount(pipe.get()) == 2U,
        "live endpoint did not publish the updated enrollment ACL");
}

void namedPipeCallerRequiresMediumIntegrity()
{
    using namespace devour::agent;
    const auto identity = testIdentity();
    expect(captureAuthenticatedDiagnosticActor(GetCurrentProcessId(), identity.sid, identity.clientHash, 1U).has_value(),
        "normal-integrity fixture did not pass pinned caller admission");
    ChildProcess low(L"integrity-client-low", uniquePipeName(), identity.sid, identity.clientHash, 0U, L".", true);
    const auto result = low.wait();
    expect(result == 0U, "low-integrity caller fixture exit " + std::to_string(result) + " (94 admitted, 95 cached)");
}

void configurationRejectsRemoteOrUnpinnedPipe()
{
    const TestIdentity identity = testIdentity();
    bool remoteRejected = false;
    try {
        WindowsNamedPipeAgentClient remote(
            WindowsNamedPipeClientConfiguration{
                .pipeName =
                    LR"(\\server\pipe\Devour.remote)",
                .expectedServerSid = identity.sid,
                .expectedServerImageSha256 =
                    identity.serverHash,
            });
        static_cast<void>(remote);
    } catch (const std::invalid_argument&) {
        remoteRejected = true;
    }
    expect(remoteRejected, "remote pipe name was accepted");

    bool unpinnedRejected = false;
    try {
        WindowsNamedPipeAgentClient unpinned(
            WindowsNamedPipeClientConfiguration{
                .pipeName = uniquePipeName(),
                .expectedServerSid = identity.sid,
                .expectedServerImageSha256 = {},
            });
        static_cast<void>(unpinned);
    } catch (const std::invalid_argument&) {
        unpinnedRejected = true;
    }
    expect(unpinnedRejected, "un-pinned server was accepted");

    bool invalidCapabilityRejected = false;
    try {
        WindowsNamedPipeAgentServer invalidCapabilities(
            WindowsNamedPipeServerConfiguration{
                .pipeName = uniquePipeName(),
                .allowedClientSid = identity.sid,
                .allowedClientImageSha256 =
                    identity.clientHash,
                .capabilities =
                    LocalAgentCapabilities{
                        .available = true,
                        .protocolVersion =
                            LocalAgentProtocolVersion,
                        .maximumRequestBytes =
                            MaximumAgentRequestBytes,
                        .supportedProtocols =
                            {"WG_adaptive"},
                    },
            });
        static_cast<void>(invalidCapabilities);
    } catch (const std::invalid_argument&) {
        invalidCapabilityRejected = true;
    }
    expect(
        invalidCapabilityRejected,
        "non-canonical capability token was accepted");
}

} // namespace

int main(const int argc, char* argv[])
{
    if (argc == 2 && std::string_view(argv[1]) == "--egress-capability-only") {
        try {
            optionalEgressProofRetriesAfterTransportFailure();
            std::cout << "[PASS] optional egress proof retries after transport failure\n";
            return 0;
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] optional egress proof: " << error.what() << '\n';
            return 1;
        }
    }
    if (argc == 2 && std::string_view(argv[1]) == "--managed-xray-ack") {
        try {
            inverseCapabilityAndPolicyAdmissionUseAuthenticatedPipe(true);
            std::cout << "[PASS] isolated LiveApplicationPolicyCapabilities confirmed by the managed Xray child\n";
            return 0;
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] managed Xray capability: " << error.what() << '\n';
            return 1;
        }
    }
    if (argc == 7 && std::string_view(argv[1]) == "integrity-client-low") {
        using devour::agent::captureAuthenticatedDiagnosticActor;
        const std::string allowedSid(argv[3]);
        const std::wstring expectedSid(allowedSid.begin(), allowedSid.end());
        const auto admitted = captureAuthenticatedDiagnosticActor(GetCurrentProcessId(), expectedSid, argv[4], 1U);
        if (!admitted) return 90;
        HANDLE rawToken{};
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_DEFAULT, &rawToken)) return 91;
        UniqueHandle token(rawToken);
        SID_IDENTIFIER_AUTHORITY mandatoryAuthority = SECURITY_MANDATORY_LABEL_AUTHORITY;
        PSID sid{};
        if (!AllocateAndInitializeSid(&mandatoryAuthority, 1, SECURITY_MANDATORY_LOW_RID,
                0U, 0U, 0U, 0U, 0U, 0U, 0U, &sid)) return 92;
        const std::unique_ptr<void, decltype(&FreeSid)> heldSid(sid, &FreeSid);
        TOKEN_MANDATORY_LABEL label{{sid, SE_GROUP_INTEGRITY}};
        if (!SetTokenInformation(token.get(), TokenIntegrityLevel, &label,
                static_cast<DWORD>(sizeof(label)) + GetLengthSid(sid))) return 93;
        if (captureAuthenticatedDiagnosticActor(GetCurrentProcessId(), expectedSid, argv[4], 1U)) return 94;
        return admitted->alive() ? 95 : 0;
    }
    if (argc == 2 && std::string_view(argv[1]) == "--stop-marker-only") {
        try {
            ownerStopMarkerReplyRequiresNegotiationOnRealPipe();
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] owner Stop marker negotiation: " << error.what() << '\n';
            return 1;
        }
        std::cout << "[PASS] owner Stop marker negotiation\n";
        return 0;
    }
    if (argc == 2 && std::string_view(argv[1]) == "--pipe-boundary-only") {
        unsigned passed = 0U;
        for (const auto& [name, test] : std::array<std::pair<const char*, void(*)()>, 2U>{{
            {"pipe listener continuity and client rights", namedPipeKeepsListenerAcrossAcceptAndTimeout},
            {"pipe caller minimum integrity", namedPipeCallerRequiresMediumIntegrity}}}) {
            try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
            catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
        }
        return passed == 2U ? 0 : 1;
    }
    if (argc == 2 && std::string_view(argv[1]) == "--protection-update-dispatch-only") {
        // Offline supplemental selector; full CTest registration is unchanged.
        const std::array<std::pair<const char*, void(*)()>, 3U> offline{{
            {"cleanup/read skips update I/O", cleanupAndReadsNeverInvokeUpdateAdmission},
            {"held update I/O cannot delay Stop", heldUpdateAdmissionCannotDelayOwnerCleanup},
            {"mutations and actor/owner checks retained", updateAdmissionStillGuardsMutationsAndActorOwnership}}};
        unsigned passed = 0U;
        for (const auto& [name, test] : offline) {
            try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
            catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
        }
        std::cout << passed << '/' << offline.size() << " offline update-dispatch tests passed\n";
        return passed == offline.size() ? 0 : 1;
    }
    if (argc == 7 && std::string_view(argv[1]).starts_with("recovery-client-")) {
        try {
            const std::string mode = argv[1];
            expect(mode == "recovery-client-A" || mode == "recovery-client-B" || mode == "recovery-client-C", "invalid recovery child role");
            const auto wide = [](const char* value) { const std::string text(value); return std::wstring(text.begin(), text.end()); };
            return runSessionRecoveryChild(mode.back(), wide(argv[2]), wide(argv[3]), argv[4], wide(argv[6]));
        } catch (const std::exception& error) { std::cerr << "recovery child failed: " << error.what() << '\n'; return 92; }
    }
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{
            {"pipe listener continuity and client rights", namedPipeKeepsListenerAcrossAcceptAndTimeout},
            {"pipe caller minimum integrity", namedPipeCallerRequiresMediumIntegrity},
            {"cleanup/read skips update I/O", cleanupAndReadsNeverInvokeUpdateAdmission},
            {"held update I/O cannot delay Stop", heldUpdateAdmissionCannotDelayOwnerCleanup},
            {"mutations and actor/owner checks retained", updateAdmissionStillGuardsMutationsAndActorOwnership},
            {"restarted client probe hint replay retains durable authority", restartedClientReplaysStoredProbeWithoutReplacingAuthority},
            {"stage refusals have fixed numeric diagnostic causes", stageRefusalsHaveFixedNumericDiagnosticStages},
            {"local keys have explicit authenticated source and preserve subscription", localKeysUseAuthenticatedScopeAndNeverManagedFallback},
            {"retired managed source admits local keys and preserves rollback floor", retiredLegacyManagedStageAdmitsLocalKeysWithoutRenewingRollbackFloor},
            {"optional active/standby egress proof negotiates and legacy fallback", optionalEgressProofNegotiatesAndFallsBackWithoutChangingLegacyPayloads},
            {"optional egress proof retries after transport failure", optionalEgressProofRetriesAfterTransportFailure},
            {"inverse legacy release and modern unready application repair", inverseOnlyLegacyReleaseAndModernUnreadyRepairUseNegotiatedShapes},
            {"startup policy baseline and numeric IPC timing", startupPolicyBaselineUsesRealPipeAndNumericDiagnostics},
            {"startup policy snapshot and next-request revocation", startupPolicySnapshotIsCountedAndRevocationDeniesTheNextPipeRequest},
            {"command budgets cover legal native grace without extending reads", commandBudgetsCoverLegalNativeWorkWithoutExtendingReads},
            {"owner cleanup wake retains Stop before and during timer wait", ownerCleanupWakeKeepsRequestsBeforeAndDuringTheTimerWait},
            {"fresh client stale Connect refreshes authenticated generation and retries once", freshClientRetriesStaleConnectOnceAfterAuthenticatedStatus},
            {"automatic Connect retry retains original authority across Stop", automaticConnectRetryRetainsOriginalAuthorityAcrossStop},
            {"automatic Connect missing authority fails before IPC", automaticConnectWithoutAuthorityRefusesBeforeAnyIpc},
            {"owner Stop marker reply negotiation preserves legacy pipe shapes", ownerStopMarkerReplyRequiresNegotiationOnRealPipe},
            {"private explicit Start grant negotiation on production pipe", privateExplicitStartGrantRequiresSeparateNegotiationOnRealPipe},
            {"real killed child recovers through retained inert named-pipe agent", killedChildRecoversWithFreshAuthenticatedClientAndRetainedFakeAgent},
            {"stale Connect retry preserves bounds, denials, release fence and Stop", staleConnectRetryIsBoundedAndPreservesDenialsAndStop},
            {"lost stale-retry reply preserves original-key replay", staleConnectLostRetryReplyReplaysTheSameOperation},
            {"committed application policy with lost receipt has an unknown outcome", committedApplicationPolicyWithLostReceiptHasUnknownOutcome},
            {"cancel gate exact principal and operation", cancellationGateKeepsExactAdmittedPrincipalAndOperation},
            {"cancel uses authenticated lane during blocked primary", cancelConnectUsesAuthenticatedLaneWhilePrimaryIsBlocked},
            {"native mutation has a separate bounded IPC budget", slowNativeCommandUsesItsOwnBudgetWhileReadsRemainBounded},
            {"disable blocking remains authenticated and independent during connect", disablingBlockingUsesIndependentAuthenticatedLaneDuringConnect},
            {"owner Stop independent during protected teardown and replacement connect", ownerStopUsesProtectionLaneWhilePrimaryIsBlocked},
            {"owner Stop bypasses mode worker held behind real coordinator", ownerStopBypassesModeWorkerHeldBehindRealCoordinator},
            {"owner Stop bypasses reconnect observation held on mode worker", ownerStopBypassesReconnectObservationHeldOnModeWorker},
            {"Sites Exclude Stop confirms independent DNS retirement within original budget", sitesExcludeStopConfirmsAfterIndependentDnsRetirementWithinOriginalBudget},
            {"Sites Exclude Stop refuses unproved DNS within original budget", sitesExcludeStopNeverConfirmsUnprovedDnsAfterOriginalBudget},
            {"owner and mode lanes reject cross-lane commands before coordinator", ownerLaneRejectsModesAndModeLaneRejectsStopBeforeCoordinator},
            {"owner Release compatibility with old protection lane refusal", ownerReleaseFallsBackAfterOldServiceLaneRefusal},
            {"command39 capability refusal differs from lost reply", protectedDisconnectCapabilityRefusalDiffersFromLostReply},
            {"pipe open consumes the original absolute budget", pipeOpenTimeConsumesTheSameAbsoluteRequestBudget},
            {"service stop does not wait for a silent client", serviceStopDoesNotWaitForASilentClient},
            {"cold teardown and serial admission leave time for replacement Connect", coldTeardownAndSerialAdmissionLeaveTimeForReplacementConnect},
            {"old own clock failure repairs through fresh authenticated proof", oldOwnedClockFailureRecoversThroughFreshAuthenticatedProof},
            {"post-prepare stage failures are terminal and retain signed version floor",
                postPrepareFailuresAreTerminalAndRetainSignedVersionFloor},
            {"live stage ACK barrier survives lost pipe and reads",
                liveStageAcknowledgementBarrierSurvivesLostPipeAndReads},
            {"live stage ACK barrier survives user scope switch",
                liveStageAcknowledgementBarrierSurvivesUserScopeSwitch},
            {"stalled receipt reader cannot exceed server deadline", stalledReceiptReaderCannotBlockTheServerBeyondItsDeadline},
            {"authenticated protocol mismatch has an actionable reply", authenticatedVersionMismatchGetsAnExactReplyWithoutNativeDispatch},
            {"delayed IPC cancellation has fixed storage and reaps terminal operations",
                delayedIoCancellationHasFixedAdmissionAndReapsOnlyTerminalOperations},
            {"diagnostic IDs reject before any IPC", diagnosticInputGuardsReturnWithoutOpeningPipe},
            {"correlated request timing excludes idle accept and retains fast reads", requestTimingSeparatesIdleAcceptAndCorrelatesClient},
            {"steady capability and reconnect polls retain change detail", steadyCapabilitiesAndReconnectPollsKeepOnlyChangedDetail},
            {"primed listener and first proof priority retain fresh environment fence",
                primedListenerAndFirstProofPriorityRetainFreshEnvironmentFence},
            {"diagnostics switch reaches the service log only", diagnosticsSwitchReachesTheServiceLogOnly},
            {"pending first health precedes optional requests with bounded fairness",
                pendingFirstHealthPrecedesOptionalRequestsWithBoundedFairness},
            {"queued requests retain absolute deadlines and remove expired waiters",
                queuedRequestsKeepAbsoluteDeadlineAndReleaseExpiredWaiter},
            {"Stop cancels queued Connect before service pending latch expiry",
                stopCancelsQueuedConnectBeforeItsServiceLatchCanExpire},
            {"queued predicate exception cannot leave dangling admission",
                queuedPredicateExceptionCannotLeaveDanglingAdmission},
            {"protection-only admission denials stay typed failures", protectionOnlyAdmissionDenialsRemainFailuresAcrossLegacySessionIpc},
            {"LAN dedicated authenticated lane", lanPipeIsIndependentAndAcknowledgesOnlyItsSession},
            {"LAN authenticated unconfigured status and missing lane", unconfiguredLanStatusUsesAuthenticatedIsolatedLane},
            {"replaced service is not the slow one before it", replacedServiceIsNotTheSlowOneBeforeIt},
            {"LAN durable ACK failure ownership", lanAcknowledgementFailureRetainsGuardAndAbandonsOnlyLan},
            {"LAN lost and mismatched ACK ownership", missingOrMismatchedLanAcknowledgementAbandonsDedicatedConnect},
            {"LAN primary configuration isolation", lanLaneRejectsPrimaryOwnedConfiguration},
            {"LAN numeric error diagnostics and primary compatibility", lanCommandDiagnosticsUseFixedCategoriesAndPreservePrimaryFields},
            {
                "authenticated cross-process round trip",
                authenticatedCrossProcessRoundTrip,
            },
            {
                "session commands cross-process",
                sessionCommandsCrossProcessAndAcknowledgeDurably,
            },
            {
                "wrong server image rejected",
                wrongServerImageIsRejectedBeforeHandshake,
            },
            {
                "wrong client image rejected",
                wrongClientImageIsRejectedBeforeHandshake,
            },
            {
                "prepared/applied restart recovery",
                preparedAndAppliedTransactionsRecoverAfterRestart,
            },
            {"restarted unacknowledged stage permits only a strictly newer successor",
                restartedUnacknowledgedStageAllowsOnlyStrictlyNewerSuccessor},
            {"obsolete schema2 recovery and fresh successor",
                obsoleteSchema2StageRecoversWithoutDecryptingOrRenewing},
            {"scoped stage recovery is once-only and independent of reads/release",
                scopedStageRecoveryRunsOnceAndCannotBlockReadOrRelease},
            {"legacy v5 upgrade preserves identity and cleans session",
                legacyStageUpgradeKeepsIdentityAndRecoversSession},
            {"recovered status exact ACK barrier", recoveredSessionStatusRequiresExactAcknowledgementBeforeReplacement},
            {"recovered status ACK rechecks revocation before commit", recoveredStatusAcknowledgementRechecksRevocationBeforeJournalCommit},
            {"cold standby policy refuses old client before policy or coordinator admission",
                coldStandbyPolicyRefusesOldClientBeforePolicyOrCoordinatorAdmission},
            {"inverse authenticated capability and owner policy admission", [] { inverseCapabilityAndPolicyAdmissionUseAuthenticatedPipe(); }},
            {"unready modern service admits explicit dormant app and site policies", unreadyModernCompositionAdmitsExplicitDormantPolicy},
            {"fresh modern startup sends policy before Connect despite false native readiness",
                freshModernClientSendsStartupPolicyBeforeConnectWhenNativeReadinessIsFalse},
            {"split policy refusals expose fixed numeric leaves", splitPolicyRefusalsHaveFixedNumericLeafDiagnostics},
            {"unknown command close falls back to base capabilities",
                unknownExtensionCloseStillAllowsBaseCapabilities},
            {"malformed standby payloads are protocol errors",
                malformedStandbyPayloadsAreProtocolErrors},
            {"capability admission causes survive interface and recover",capabilitiesPreserveTypedAdmissionCauseAndRecover},
            {
                "remote and unpinned configuration rejected",
                configurationRejectsRemoteOrUnpinnedPipe,
            },
        };

    std::size_t passed = 0;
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

#else

int main()
{
    return 77;
}

#endif
