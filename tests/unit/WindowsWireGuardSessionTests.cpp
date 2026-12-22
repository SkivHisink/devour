#include "agent/CredentialEnvelope.h"
#include "client/XrayShareLink.h"
#include "agent/LocalAgentWire.h"
#include "agent/ProfileValidityProof.h"
#include "agent/ProtocolConfiguration.h"
#include "agent/ProtectionJournalCodec.h"
#include "agent/windows/WindowsStageProfileJournal.h"
#include "agent/windows/WindowsWireGuardSession.h"
#include "agent/windows/WindowsWireGuardSessionJournal.h"
#include "agent/windows/WindowsWireGuardStandbyJournal.h"
#include "agent/windows/WindowsProtectionRuntime.h"
#include "agent/windows/WindowsStandbyRollbackCleanup.h"
#include "agent/windows/WindowsProtectionLifecycleGate.h"
#include "agent/windows/WindowsNamedPipeBudget.h"
#include "agent/windows/WindowsNamedPipeAgent.h"
#include "agent/windows/WindowsClientUserScopeRouter.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticSpan.h"
#include "../helpers/LegacyStageJournalFixture.h"
#include "../helpers/NativeOwnWireGuardFixture.h"

#include <nlohmann/json.hpp>

#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

namespace devour::agent {
class DiagnosticActorTestFixture {
public:
    static AuthenticatedDiagnosticActor make(std::shared_ptr<const IDiagnosticActorLifetime> lifetime)
    {
        AuthenticatedDiagnosticActor::OwnerKey key{}; key[0] = 1;
        return AuthenticatedDiagnosticActor(key, 1, std::move(lifetime));
    }
    static AuthenticatedDiagnosticActor scoped(std::shared_ptr<const IDiagnosticActorLifetime> lifetime)
    {
        AuthenticatedDiagnosticActor::OwnerKey key{}, principal{}, logon{};
        key.fill(1U); principal.fill(2U); logon.fill(3U);
        return AuthenticatedDiagnosticActor(key, 1U, std::move(lifetime), principal, logon);
    }
    static AuthenticatedDiagnosticActor forUser(std::shared_ptr<const IDiagnosticActorLifetime> lifetime,
        const std::string& sid, const std::uint64_t epoch)
    {
        AuthenticatedDiagnosticActor::OwnerKey key{}, logon{};
        key.fill(1U); logon.fill(3U);
        return AuthenticatedDiagnosticActor(key, epoch, std::move(lifetime), windowsUserPrincipalDigest(sid), logon);
    }
};
}

namespace {

class DiagnosticClock final : public devour::agent::IWindowsDiagnosticSteadyClock {
public:
    std::int64_t ticks{12000000000LL};
    devour::agent::WindowsDiagnosticSteadyTime now() const noexcept override
    { return devour::agent::WindowsDiagnosticSteadyTime(std::chrono::nanoseconds(ticks)); }
};
class DiagnosticLifetime final : public devour::agent::IDiagnosticActorLifetime {
public:
    bool available{true};
    bool alive() const noexcept override { return available; }
};

using devour::agent::AgentEncryptionIdentity;
using devour::agent::AgentEncryptionIdentityMaterial;
using devour::agent::AgentProfileCandidate;
using devour::agent::AgentProfileValidity;
using devour::agent::IProfileValidityClock;
using devour::agent::ProfileValidityClockSample;
using devour::agent::IWindowsWireGuardSessionJournal;
using devour::agent::IWindowsWireGuardConnectWatchdog;
using devour::agent::IWindowsWireGuardAdapter;
using devour::agent::LocalAgentError;
using devour::agent::StageProfileJournalError;
using devour::agent::StageProfileRequest;
using devour::agent::WindowsStageProfileJournal;
using devour::agent::WindowsWireGuardAdapterError;
using devour::agent::WindowsWireGuardAdapterResult;
using devour::agent::WindowsWireGuardConnectionState;
using devour::agent::WindowsWireGuardConnectWatchdogCallback;
using devour::agent::WindowsWireGuardConnectWatchdogDecision;
using devour::agent::WindowsWireGuardSession;
using devour::agent::WindowsWireGuardSessionError;
using devour::agent::WindowsWireGuardSessionJournal;
using devour::agent::WindowsWireGuardSessionJournalError;
using devour::agent::WindowsWireGuardSessionJournalLoad;
using devour::agent::WindowsWireGuardSessionOperation;
using devour::agent::WindowsWireGuardSessionSelection;
using devour::agent::ProtocolEngineKind;
using devour::agent::VpnAdapterRegistration;
using devour::agent::VpnAdapterRegistry;
using devour::failover::INetworkScopeProvider;
using devour::failover::NetworkChangeEvents;
using devour::failover::NetworkScopeResult;
using devour::failover::NetworkScopeStatus;
using devour::profile::CandidateTransport;
using devour::profile::SecretBytes;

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
        wchar_t base[MAX_PATH]{};
        if (GetTempPathW(MAX_PATH, base) == 0U) {
            throw std::runtime_error(
                "unable to resolve temp path");
        }
        for (std::uint32_t attempt = 0U;
             attempt < 100U;
             ++attempt) {
            path_ = std::filesystem::path(base) /
                (L"DevourWireGuardSession-" +
                    std::to_wstring(GetCurrentProcessId()) +
                    L"-" +
                    std::to_wstring(GetTickCount64()) +
                    L"-" +
                    std::to_wstring(attempt));
            std::error_code error;
            if (std::filesystem::create_directory(
                    path_, error)) {
                return;
            }
        }
        throw std::runtime_error(
            "unable to create temp directory");
    }

    ~TemporaryDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }

    [[nodiscard]] const std::filesystem::path&
    path() const noexcept
    {
        return path_;
    }

private:
    std::filesystem::path path_;
};

class FakeAdapter final : public IWindowsWireGuardAdapter {
public:
    [[nodiscard]] bool agentManagedProtectionAvailable() const noexcept override
    { return managedProtection; }
    [[nodiscard]] std::size_t capacity() const noexcept override
    {
        return 1U;
    }

    [[nodiscard]] devour::agent::WindowsWireGuardInstanceResult
    create(
        const AgentProfileCandidate& candidate,
        SecretBytes plaintext) override
    {
        events.emplace_back("activate:" + candidate.id);
        receivedPlaintextBytes = plaintext.size();
        if (throwOnActivate) {
            // The real pool claims its slot before any step that can throw, so
            // an exception leaves an instance behind. A fake that threw with
            // nothing claimed would let a caller skip cleanup and still look
            // correct.
            handle = nextHandle++;
            activeCandidateId = candidate.id;
            throw std::runtime_error(
                "simulated adapter exception");
        }
        if (activateError !=
            WindowsWireGuardAdapterError::None) {
            return {.error = activateError};
        }
        handle = nextHandle++;
        activeCandidateId = candidate.id;
        if (onCreate) {
            onCreate();
        }
        return {.handle = handle};
    }

    [[nodiscard]] WindowsWireGuardAdapterResult destroy(
        const devour::agent::WindowsWireGuardInstanceHandle
            released) noexcept override
    {
        events.emplace_back("disconnect");
        if (disconnectError !=
            WindowsWireGuardAdapterError::None) {
            return {.error = disconnectError};
        }
        if (released == handle) {
            handle = Invalid;
            activeCandidateId.reset();
        }
        return {};
    }

    [[nodiscard]] WindowsWireGuardAdapterResult
    destroyAll() noexcept override
    {
        ++destroyAllCalls;
        if (destroyAllError != WindowsWireGuardAdapterError::None) return {.error = destroyAllError};
        // Releasing an empty pool touches nothing, so it records nothing. A
        // fake that logged the call anyway would make callers look as though
        // they repeated cleanup they never performed.
        if (handle == Invalid) {
            return {};
        }
        events.emplace_back("disconnect");
        if (disconnectError !=
            WindowsWireGuardAdapterError::None) {
            return {.error = disconnectError};
        }
        handle = Invalid;
        activeCandidateId.reset();
        return {};
    }

    std::size_t destroyAllCalls{0U};
    WindowsWireGuardAdapterError destroyAllError{WindowsWireGuardAdapterError::None};

    [[nodiscard]] WindowsWireGuardAdapterResult
    recover() noexcept override
    {
        events.emplace_back("recover");
        if (recoverError !=
            WindowsWireGuardAdapterError::None) {
            return {.error = recoverError};
        }
        handle = Invalid;
        activeCandidateId.reset();
        return {};
    }

    [[nodiscard]] std::vector<
        devour::agent::WindowsWireGuardInstanceDescriptor>
    instances() const override
    {
        if (handle == Invalid ||
            !activeCandidateId.has_value()) {
            return {};
        }
        return {
            {
                .handle = handle,
                .candidateId = *activeCandidateId,
                .interfaceLuid = interfaceLuidValue,
            },
        };
    }

    [[nodiscard]] std::optional<std::string> candidateId(
        const devour::agent::WindowsWireGuardInstanceHandle
            queried) const noexcept override
    {
        return queried == handle && queried != Invalid
            ? activeCandidateId
            : std::nullopt;
    }

    [[nodiscard]] std::optional<std::uint64_t> interfaceLuid(
        const devour::agent::WindowsWireGuardInstanceHandle
            queried) const noexcept override
    {
        return queried == handle && queried != Invalid
            ? std::optional<std::uint64_t>{interfaceLuidValue}
            : std::nullopt;
    }

    [[nodiscard]] devour::agent::
        WindowsWireGuardAdapterHealth
    health(const devour::agent::WindowsWireGuardInstanceHandle
               queried) noexcept override
    {
        ++healthCalls;
        if (beforeHealth) beforeHealth();
        return queried == handle && queried != Invalid
            ? healthResult
            : devour::agent::WindowsWireGuardAdapterHealth{
                  .hardFailure = true};
    }

    [[nodiscard]] WindowsWireGuardAdapterResult armStandbyReadiness(
        const devour::agent::VpnInstanceHandle armed,
        const devour::agent::VpnStandbyProbeContext& context) noexcept override
    {
        events.emplace_back("arm-engine-proof");
        readinessHandle = armed;
        readinessContext = context;
        return {.error = readinessError};
    }

    // Test-side convenience: whether the fake is holding anything at all.
    // Deliberately not part of the contract — the production interface makes
    // callers name the instance they mean.
    [[nodiscard]] bool active() const noexcept
    {
        return handle != Invalid;
    }

    unsigned healthCalls{0};
    bool managedProtection{false};
    std::function<void()> beforeHealth;

    static constexpr devour::agent::
        WindowsWireGuardInstanceHandle Invalid =
            devour::agent::InvalidWindowsWireGuardInstanceHandle;

    WindowsWireGuardAdapterError activateError{
        WindowsWireGuardAdapterError::None};
    WindowsWireGuardAdapterError disconnectError{
        WindowsWireGuardAdapterError::None};
    WindowsWireGuardAdapterError recoverError{
        WindowsWireGuardAdapterError::None};
    bool throwOnActivate{false};
    devour::agent::WindowsWireGuardInstanceHandle handle{
        Invalid};
    devour::agent::WindowsWireGuardInstanceHandle nextHandle{
        1U};
    std::uint64_t interfaceLuidValue{7U};
    std::optional<std::string> activeCandidateId;
    devour::agent::WindowsWireGuardAdapterHealth
        healthResult;
    std::size_t receivedPlaintextBytes{0U};
    std::function<void()> onCreate;
    devour::agent::VpnInstanceHandle readinessHandle{Invalid};
    std::optional<devour::agent::VpnStandbyProbeContext> readinessContext;
    WindowsWireGuardAdapterError readinessError{WindowsWireGuardAdapterError::None};
    std::vector<std::string> events;
};

class FakeValidityClock final : public IProfileValidityClock {
public:
    [[nodiscard]] std::optional<ProfileValidityClockSample> sample() const noexcept override
    {
        std::scoped_lock lock(mutex_);
        return available ? std::optional<ProfileValidityClockSample>{value}
                         : std::nullopt;
    }

    void advance(const std::uint64_t seconds)
    {
        std::scoped_lock lock(mutex_);
        value.wallUnixSeconds += seconds;
        value.elapsedMilliseconds += seconds * 1000U;
    }

    [[nodiscard]] std::optional<std::string> issuanceProof(
        const std::uint64_t elapsed) const noexcept override
    {
        std::scoped_lock lock(mutex_);
        return available && elapsed <= value.elapsedMilliseconds
            ? std::optional<std::string>{value.bootId} : std::nullopt;
    }
    [[nodiscard]] std::optional<bool> verifyAcceptedIssuance(
        const std::string_view originalBootId, std::uint64_t,
        const std::string_view proof) const noexcept override
    {
        std::scoped_lock lock(mutex_);
        return available ? std::optional(originalBootId == proof) : std::nullopt;
    }

    ProfileValidityClockSample value{
        .wallUnixSeconds = 1000U,
        .elapsedMilliseconds = 500000U,
        .bootId = std::string(64U, 'a'),
    };
    bool available{true};
    mutable std::mutex mutex_;
};

[[nodiscard]] AgentProfileValidity profileValidity()
{
    return {
        .issuedAtUnixSeconds = 900U,
        .refreshAfterUnixSeconds = 1050U,
        .notBeforeUnixSeconds = 950U,
        .offlineUsableUntilUnixSeconds = 1100U,
        .continueExistingUntilUnixSeconds = 1200U,
        .notAfterUnixSeconds = 1300U,
        .epoch = 7U,
        .bootSessionId = std::string(64U, 'a'),
        .bootElapsedMilliseconds = 400000U,
    };
}

class FakeTunnelHealthProbe final
    : public devour::agent::IWindowsTunnelHealthProbe {
public:
    [[nodiscard]] bool arm(
        const devour::agent::
            WindowsTunnelHealthProbeRequest& request) override
    {
        ++armCalls;
        if (throwOnArm) throw std::runtime_error("diagnostic worker start failed");
        if (!armSucceeds ||
            !devour::agent::
                isValidWindowsTunnelHealthProbeRequest(
                    request)) {
            return false;
        }
        activeRequest = request;
        return true;
    }

    void stop() noexcept override
    {
        ++stopCalls;
        activeRequest.reset();
    }

    [[nodiscard]] devour::agent::
        WindowsTunnelHealthProbeSnapshot
    sample(
        const devour::agent::
            WindowsTunnelHealthProbeRequest& request) noexcept override
    {
        ++sampleCalls;
        return activeRequest.has_value() &&
                *activeRequest == request
            ? snapshot
            : devour::agent::
                  WindowsTunnelHealthProbeSnapshot{
                      .hardFailure = true,
                  };
    }

    bool armSucceeds{true};
    bool throwOnArm{false};
    devour::agent::WindowsTunnelHealthProbeSnapshot
        snapshot{
            .ready = true,
            .dnsHealthy = true,
            .egressHealthy = true,
        };
    std::optional<devour::agent::
        WindowsTunnelHealthProbeRequest> activeRequest;
    std::size_t armCalls{0U};
    std::size_t stopCalls{0U};
    std::size_t sampleCalls{0U};
};

class FakeNetworkScopeProvider final
    : public INetworkScopeProvider {
public:
    [[nodiscard]] NetworkScopeResult currentScopeForEndpoint(const std::string_view endpoint) override
    {
        lastEndpoint = endpoint;
        if (endpointResult) { ++calls; return *endpointResult; }
        return currentScope();
    }
    [[nodiscard]] NetworkScopeResult currentScope() override
    {
        ++calls;
        if (throwOnRead) {
            throw std::runtime_error(
                "simulated network-scope failure");
        }
        return result;
    }

    NetworkScopeResult result{
        .status = NetworkScopeStatus::Available,
        .scopeId = std::string(64U, 'a'),
    };
    bool throwOnRead{false};
    std::string lastEndpoint;
    std::optional<NetworkScopeResult> endpointResult;
    std::size_t calls{0U};
};

[[nodiscard]] std::shared_ptr<FakeTunnelHealthProbe>
healthyProbe()
{
    return std::make_shared<FakeTunnelHealthProbe>();
}

class FakeConnectWatchdog final
    : public IWindowsWireGuardConnectWatchdog {
public:
    [[nodiscard]] bool arm(
        const std::chrono::steady_clock::duration grace,
        WindowsWireGuardConnectWatchdogCallback value) override
    {
        ++armCalls;
        if (!armSucceeds ||
            grace <=
                std::chrono::steady_clock::duration::zero() ||
            !value) {
            return false;
        }
        armedGrace = grace;
        callback.emplace(std::move(value));
        return true;
    }

    void stop() noexcept override
    {
        ++stopCalls;
        callback.reset();
    }

    [[nodiscard]] WindowsWireGuardConnectWatchdogDecision
    evaluate(const bool deadlineReached)
    {
        if (!callback.has_value()) {
            throw std::runtime_error(
                "connect watchdog is not armed");
        }
        const auto decision = (*callback)(deadlineReached);
        if (decision ==
            WindowsWireGuardConnectWatchdogDecision::Stop) {
            callback.reset();
        }
        return decision;
    }

    bool armSucceeds{true};
    std::optional<std::chrono::steady_clock::duration>
        armedGrace;
    std::optional<WindowsWireGuardConnectWatchdogCallback>
        callback;
    std::size_t armCalls{0U};
    std::size_t stopCalls{0U};
};

[[nodiscard]] std::shared_ptr<FakeConnectWatchdog>
passiveWatchdog()
{
    return std::make_shared<FakeConnectWatchdog>();
}

class FaultingSessionJournal final
    : public IWindowsWireGuardSessionJournal {
public:
    explicit FaultingSessionJournal(
        std::shared_ptr<IWindowsWireGuardSessionJournal>
            inner)
        : inner_(std::move(inner))
    {
    }

    [[nodiscard]] WindowsWireGuardSessionJournalLoad
    load() override
    {
        return inner_->load();
    }

    [[nodiscard]] WindowsWireGuardSessionJournalError
    prepare(
        const WindowsWireGuardSessionOperation operation,
        const std::string& idempotencyKey,
        const WindowsWireGuardSessionSelection&
            selected) override
    {
        return inner_->prepare(
            operation, idempotencyKey, selected);
    }

    [[nodiscard]] WindowsWireGuardSessionJournalError
    markApplied(
        const std::string& idempotencyKey,
        const WindowsWireGuardSessionError result,
        const WindowsWireGuardAdapterError adapterError,
        const devour::agent::
            WindowsWireGuardConnectionState state) override
    {
        return failMarkApplied
            ? WindowsWireGuardSessionJournalError::
                  StorageFailure
            : inner_->markApplied(
                  idempotencyKey,
                  result,
                  adapterError,
                  state);
    }

    [[nodiscard]] WindowsWireGuardSessionJournalError
    markConnectTerminated(
        const std::string& idempotencyKey,
        const WindowsWireGuardSessionError result,
        const WindowsWireGuardAdapterError adapterError,
        const devour::agent::
            WindowsWireGuardConnectionState state) override
    {
        return failMarkConnectTerminated
            ? WindowsWireGuardSessionJournalError::
                  StorageFailure
            : inner_->markConnectTerminated(
                  idempotencyKey,
                  result,
                  adapterError,
                  state);
    }

    [[nodiscard]] WindowsWireGuardSessionJournalError
    markRecovered(
        const std::string& idempotencyKey) override
    {
        return inner_->markRecovered(idempotencyKey);
    }

    [[nodiscard]] WindowsWireGuardSessionJournalError
    markAcknowledged(
        const std::string& idempotencyKey) override
    {
        return failMarkAcknowledged
            ? WindowsWireGuardSessionJournalError::StorageFailure
            : inner_->markAcknowledged(idempotencyKey);
    }

    bool failMarkApplied{false};
    bool failMarkAcknowledged{false};
    bool failMarkConnectTerminated{false};

private:
    std::shared_ptr<IWindowsWireGuardSessionJournal>
        inner_;
};

[[nodiscard]] std::shared_ptr<
    const AgentEncryptionIdentityMaterial>
identity()
{
    auto generated =
        devour::agent::generateAgentEncryptionIdentity();
    if (!generated.loaded()) {
        throw std::runtime_error(
            "unable to generate test identity");
    }
    return std::make_shared<
        const AgentEncryptionIdentityMaterial>(
        std::move(*generated.material));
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
                static_cast<std::uint8_t>(
                    0x80U + marker))),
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

[[nodiscard]] AgentProfileCandidate candidate(
    std::string id,
    const std::uint8_t marker,
    const AgentEncryptionIdentity& recipient,
    std::string protocol = "wg_adaptive")
{
    return {
        .id = std::move(id),
        .entryCode = marker == 1U ? "enx_01" : "enx_02",
        .faultDomain =
            marker == 1U ? "enx/rack-a" : "enx/rack-b",
        .protocol = std::move(protocol),
        .priority = marker == 1U ? 100U : 90U,
        .transport = CandidateTransport::Udp,
        .envelopeVersion = 1U,
        .recipientKeyId = recipient.keyId,
    };
}

[[nodiscard]] StageProfileRequest stageRequest(
    const AgentEncryptionIdentity& recipient,
    const bool tamperFirst = false,
    const bool unsupported = false,
    const std::uint32_t connectGraceSeconds = 30U,
    const std::optional<AgentProfileValidity> validity = std::nullopt,
    const std::uint64_t manifestVersion = 42U)
{
    StageProfileRequest request{
        .profileId =
            "22222222-2222-4222-8222-222222222222",
        .deviceId =
            "33333333-3333-4333-8333-333333333333",
        .manifestVersion = manifestVersion,
        .expectedExitRegion = "de",
        .connectGraceSeconds = connectGraceSeconds,
    };
    request.validity = validity;
    request.candidates.push_back(candidate(
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        1U,
        recipient,
        unsupported ? "hysteria2" : "wg_adaptive"));
    request.candidates.push_back(candidate(
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        2U,
        recipient));
    for (std::size_t index = 0U;
         index < request.candidates.size();
         ++index) {
        const SecretBytes plaintext =
            wireGuardPlaintext(
                static_cast<std::uint8_t>(index + 1U));
        auto sealed = devour::agent::sealCredentialEnvelope(
            recipient,
            devour::agent::credentialEnvelopeContext(
                request, request.candidates[index]),
            plaintext);
        if (!sealed.sealed()) {
            throw std::runtime_error(
                "unable to seal test credential");
        }
        if (tamperFirst && index == 0U) {
            std::vector<std::uint8_t> bytes(
                sealed.ciphertext->bytes().begin(),
                sealed.ciphertext->bytes().end());
            bytes.back() ^= 0x01U;
            request.candidates[index].
                encryptedConfiguration =
                    SecretBytes(std::move(bytes));
        } else {
            request.candidates[index].
                encryptedConfiguration =
                    std::move(*sealed.ciphertext);
        }
    }
    return request;
}

[[nodiscard]] StageProfileRequest localStageRequest(const AgentEncryptionIdentity& recipient, const bool nativeWireGuard = false)
{
    auto request = stageRequest(recipient);
    request.expectedExitRegion = "local";
    request.localKeySource = devour::agent::LocalKeySource{request.profileId};
    for (std::size_t index = 0U; index < request.candidates.size(); ++index) {
        auto& entry = request.candidates[index];
        entry.protocol = "trojan";
        entry.transport = devour::profile::CandidateTransport::TcpTls;
        entry.entryCode = "local";
        entry.faultDomain = request.profileId;
        entry.probePolicy = devour::agent::AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly;
        auto parsed = devour::client::parseXrayShareLink("trojan://synthetic@entry.example:443?sni=tls.example");
        expect(parsed.parsed(), "unable to parse local Trojan fixture");
        auto plaintext = devour::agent::encodeXrayEntryConfiguration(*parsed.configuration);
        if (nativeWireGuard) {
            auto native = devour::client::parseNativeWireGuardImport(devour::tests::ownWireGuardText(),
                devour::tests::ownWireGuardMetadata(request.profileId));
            expect(native.parsed(), "native local protection fixture failed");
            entry.protocol = "wg_adaptive";
            entry.transport = devour::profile::CandidateTransport::Udp;
            plaintext = devour::client::encodeNativeWireGuardConfiguration(*native.configuration);
        }
        auto sealed = devour::agent::sealCredentialEnvelope(recipient,
            devour::agent::credentialEnvelopeContext(request, entry), plaintext);
        expect(sealed.sealed(), "unable to seal explicit local key fixture");
        entry.encryptedConfiguration = std::move(*sealed.ciphertext);
    }
    expect(devour::agent::isValidLocalKeyStage(request), "invalid explicit local key fixture");
    return request;
}

[[nodiscard]] StageProfileRequest savedWireGuardStageRequest(
    const AgentEncryptionIdentity& recipient, const std::string& protocol)
{
    using Json = nlohmann::json;
    auto request = localStageRequest(recipient);
    for (std::size_t index = 0U; index < request.candidates.size(); ++index) {
        auto& entry = request.candidates[index];
        entry.protocol = protocol;
        entry.transport = CandidateTransport::Udp;
        auto plaintext = wireGuardPlaintext(static_cast<std::uint8_t>(index + 1U));
        if (protocol == "amneziawg") {
            plaintext = SecretBytes(Json::to_cbor(Json::array({2U,
                Json::binary(std::vector<std::uint8_t>(plaintext.bytes().begin(), plaintext.bytes().end())),
                Json::array({4U, 40U, 70U, 0U, 0U, 0U, 0U, 101U, 102U, 103U, 104U})})));
        }
        auto sealed = devour::agent::sealCredentialEnvelope(recipient,
            devour::agent::credentialEnvelopeContext(request, entry), plaintext);
        expect(sealed.sealed(), "unable to seal saved full-tunnel WG/AWG fixture");
        entry.encryptedConfiguration = std::move(*sealed.ciphertext);
    }
    expect(devour::agent::isValidLocalKeyStage(request), "invalid saved full-tunnel stage");
    return request;
}

[[nodiscard]] WindowsWireGuardSessionSelection selection()
{
    return {
        .profileId =
            "22222222-2222-4222-8222-222222222222",
        .deviceId =
            "33333333-3333-4333-8333-333333333333",
        .manifestVersion = 42U,
        .candidateId =
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    };
}

[[nodiscard]] StageProfileRequest ownLeaseStageRequest(
    const AgentEncryptionIdentity& recipient, const std::uint64_t expiry,
    const std::function<void(devour::agent::WireGuardConfiguration&)>& changeConfiguration = {},
    const std::function<void(StageProfileRequest&)>& changeStage = {})
{
    auto request = localStageRequest(recipient, true);
    request.candidates.resize(1U);
    auto native = devour::client::parseNativeWireGuardImport(devour::tests::ownWireGuardText(),
        devour::tests::ownWireGuardMetadata(request.profileId));
    expect(native.parsed(), "own lease import fixture failed");
    if (expiry != 0U) {
        const devour::agent::WireGuardIpAddress member{.bytes = {10U,77U,0U,3U}};
        native.configuration->localNetworkMemberAddresses.push_back(member);
        native.configuration->peer.allowedNetworks.push_back({.address = member, .prefixLength = 32U});
        native.configuration->ownLocalNetwork->rosterExpiresAtUnixSeconds = expiry;
    }
    if (changeConfiguration) changeConfiguration(*native.configuration);
    if (changeStage) changeStage(request);
    const auto plaintext = devour::client::encodeNativeWireGuardConfiguration(*native.configuration);
    expect(plaintext.size() != 0U, "own lease fixture is not typed-valid");
    auto sealed = devour::agent::sealCredentialEnvelope(recipient,
        devour::agent::credentialEnvelopeContext(request, request.candidates.front()), plaintext);
    expect(sealed.sealed(), "own lease envelope fixture failed");
    request.candidates.front().encryptedConfiguration = std::move(*sealed.ciphertext);
    return request;
}

[[nodiscard]] std::string connectKey(
    const char suffix = '1')
{
    return
        "connect-session:"
        "11111111-1111-4111-8111-11111111111" +
        std::string(1U, suffix);
}

[[nodiscard]] std::string disconnectKey(
    const char suffix = '1')
{
    return
        "disconnect-session:"
        "99999999-9999-4999-8999-99999999999" +
        std::string(1U, suffix);
}

[[nodiscard]] std::string releaseKey(const char suffix = '1')
{
    return "release-protection:77777777-7777-4777-8777-77777777777" +
        std::string(1U, suffix);
}

void persist(
    WindowsStageProfileJournal& journal,
    const StageProfileRequest& request,
    const bool applied)
{
    const auto digest =
        devour::agent::stageProfilePayloadDigest(request);
    expect(digest.has_value(), "unable to digest stage");
    const std::string key =
        devour::agent::stageProfileIdempotencyKey(request);
    expect(
        journal.prepare(key, *digest, request) ==
            StageProfileJournalError::None,
        "unable to prepare stage");
    if (applied) {
        expect(
            journal.markApplied(
                key, *digest, LocalAgentError::None) ==
                StageProfileJournalError::None,
            "unable to apply stage");
    }
}

struct OwnLeaseSessionFixture {
    TemporaryDirectory temporary;
    std::shared_ptr<FakeValidityClock> clock{std::make_shared<FakeValidityClock>()};
    std::shared_ptr<const AgentEncryptionIdentityMaterial> material{identity()};
    std::shared_ptr<WindowsStageProfileJournal> stage{std::make_shared<WindowsStageProfileJournal>(temporary.path(), clock)};
    std::shared_ptr<WindowsWireGuardSessionJournal> journal{std::make_shared<WindowsWireGuardSessionJournal>(temporary.path())};
    std::shared_ptr<FakeAdapter> adapter{std::make_shared<FakeAdapter>()};
    std::shared_ptr<FakeConnectWatchdog> watchdog{passiveWatchdog()};
    std::shared_ptr<FakeTunnelHealthProbe> probe{healthyProbe()};
    std::shared_ptr<WindowsWireGuardSession> session;

    explicit OwnLeaseSessionFixture(const std::uint64_t expiry = 1040U)
    {
        restart(); // The fresh GUI stage is admitted after service recovery.
        auto request = ownLeaseStageRequest(material->identity, expiry);
        persist(*stage, request, true);
    }
    void restart()
    {
        session.reset();
        session = std::make_shared<WindowsWireGuardSession>(material, stage, journal, adapter, probe, watchdog,
            std::shared_ptr<INetworkScopeProvider>{}, clock);
        expect(session->recover().succeeded(), "own lease fake recovery failed");
    }
    void connect()
    {
        expect(session->connect(selection(), connectKey()).succeeded(), "own lease connect failed");
        adapter->healthResult = {.engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true};
        expect(session->acknowledge(connectKey()), "own lease connect ACK failed");
    }
};

void ownRosterLeaseExpiresWithoutGuiAndBootstrapDoesNot()
{
    OwnLeaseSessionFixture leased;
    leased.connect();
    expect(leased.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
        "Online own LAN retired its privileged lease watchdog");
    leased.clock->advance(40U);
    expect(leased.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop && !leased.adapter->active(),
        "GUI-free own roster expiry left its tunnel/routes active");
    const auto terminal = leased.journal->load();
    expect(terminal.loaded() && terminal.record->result == WindowsWireGuardSessionError::ProfileExpired &&
        terminal.record->state == WindowsWireGuardConnectionState::Disconnected,
        "own lease expiry lost its durable terminal receipt");

    OwnLeaseSessionFixture bootstrap(0U);
    bootstrap.connect();
    // Live 0.4.6 keeps observing native ownership even without a validity
    // lease. Continuing this watchdog does not grant dynamic member routes.
    expect(bootstrap.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
        "control-only bootstrap lost the native ownership watchdog");
    bootstrap.clock->advance(101U);
    expect(bootstrap.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue &&
        bootstrap.session->status().state == WindowsWireGuardConnectionState::Connected && bootstrap.adapter->active(),
        "control-only bootstrap acquired a dynamic lease or expired ordinary own VPN connectivity");
}

void ownRosterRenewalDoesNotReconnectOrExtendReplays()
{
    OwnLeaseSessionFixture fixture;
    fixture.connect();
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue, "lease watchdog not Online");
    const auto saved = fixture.stage->load();
    const auto events = fixture.adapter->events;
    const auto generation = fixture.session->activeSelection();
    fixture.clock->advance(20U);
    expect(fixture.session->renewOwnLocalNetworkLease(ownLeaseStageRequest(fixture.material->identity,1060U)).succeeded(),
        "exact active own roster renewal was refused");
    const auto after = fixture.stage->load();
    expect(saved.loaded() && after.loaded() && saved.record->payloadDigest == after.record->payloadDigest &&
        fixture.adapter->events == events && fixture.session->activeSelection() == generation && fixture.watchdog->armCalls == 1U,
        "lease-only renewal replaced journal, routes, tunnel or watchdog generation");
    fixture.clock->advance(20U);
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue && fixture.adapter->active(),
        "old roster expiry interrupted an unchanged renewed tunnel");
    expect(fixture.session->renewOwnLocalNetworkLease(ownLeaseStageRequest(fixture.material->identity,1060U)).succeeded() &&
        !fixture.session->renewOwnLocalNetworkLease(ownLeaseStageRequest(fixture.material->identity,1040U)).succeeded(),
        "equal expiry was not idempotent or a captured older expiry was renewed");
    fixture.clock->advance(20U);
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop && !fixture.adapter->active(),
        "equal-expiry replay restarted the monotonic lease deadline");
    expect(!fixture.session->renewOwnLocalNetworkLease(ownLeaseStageRequest(fixture.material->identity,1100U)).succeeded(),
        "expired disconnected own roster gained renewal authority");
}

void ownRosterRenewalRejectsAllAuthorityChanges()
{
    OwnLeaseSessionFixture fixture;
    fixture.connect();
    const auto unchanged = fixture.adapter->events;
    const std::vector<std::function<void(devour::agent::WireGuardConfiguration&)>> configurationMutations{
        [](auto& value) { value.interfaceConfiguration.privateKey = SecretBytes(std::vector<std::uint8_t>(32U,7U)); },
        [](auto& value) { value.interfaceConfiguration.addresses.front().address.bytes[3] = 9U; },
        [](auto& value) { value.interfaceConfiguration.dnsServers.front().bytes = {1U,1U,1U,1U}; },
        [](auto& value) { value.interfaceConfiguration.mtu = 1400U; },
        [](auto& value) { value.peer.publicKey.fill(8U); },
        [](auto& value) { value.peer.presharedKey = SecretBytes(std::vector<std::uint8_t>(32U,9U)); },
        [](auto& value) { value.peer.endpoint.address.bytes[3] = 26U; },
        [](auto& value) { value.peer.endpoint.port = 51821U; },
        [](auto& value) { value.peer.persistentKeepaliveSeconds = 26U; },
        [](auto& value) { value.localNetworkMemberAddresses.back().bytes[3] = 4U; value.peer.allowedNetworks.back().address.bytes[3] = 4U; },
        [](auto& value) { value.ownLocalNetwork->controlAddress.bytes[3] = 8U;
            value.localNetworkMemberAddresses.front().bytes[3] = 8U; value.peer.allowedNetworks[2].address.bytes[3] = 8U; },
    };
    for (const auto& mutate : configurationMutations) {
        auto changed = ownLeaseStageRequest(fixture.material->identity,1050U,mutate);
        expect(!fixture.session->renewOwnLocalNetworkLease(changed).succeeded(),
            "own lease renewal changed typed configuration authority");
    }
    const std::vector<std::function<void(StageProfileRequest&)>> metadataMutations{
        [](auto& value) { ++value.manifestVersion; },
        [](auto& value) { value.deviceId = "44444444-4444-4444-8444-444444444444"; },
        [](auto& value) { value.candidates.front().id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"; },
        [](auto& value) { ++value.candidates.front().priority; },
        [](auto& value) { ++value.connectGraceSeconds; },
        [](auto& value) { value.localKeySource.reset(); },
    };
    for (const auto& mutate : metadataMutations) {
        auto changed = ownLeaseStageRequest(fixture.material->identity,1050U,{},mutate);
        expect(!fixture.session->renewOwnLocalNetworkLease(changed).succeeded(),
            "own lease renewal changed source/profile/candidate authority");
    }
    expect(fixture.adapter->events == unchanged && fixture.adapter->active(), "rejected renewal changed the active tunnel");
    fixture.clock->advance(40U);
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop,
        "rejected lease mutation extended the original deadline");
}

void ownRosterLeaseRejectsBoundsClockChangesAndColdRecovery()
{
    for (const auto expiry : {1000ULL,1061ULL,(std::numeric_limits<unsigned long long>::max)()}) {
        OwnLeaseSessionFixture fixture(expiry);
        expect(!fixture.session->connect(selection(),connectKey()).succeeded() && !fixture.adapter->active() &&
            fixture.watchdog->armCalls == 0U, "expired/unbounded own roster reached native create");
    }
    for (unsigned mutation = 0U; mutation < 5U; ++mutation) {
        OwnLeaseSessionFixture fixture;
        fixture.connect();
        if (mutation == 0U) fixture.clock->value.wallUnixSeconds = 999U;
        if (mutation == 1U) --fixture.clock->value.elapsedMilliseconds;
        if (mutation == 2U) fixture.clock->value.bootId = std::string(64U,'b');
        if (mutation == 3U) fixture.clock->available = false;
        if (mutation == 4U) fixture.clock->value.elapsedMilliseconds += 40000U; // Wall frozen, elapsed expiry still wins.
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop && !fixture.adapter->active(),
            "clock rollback/boot change/suspend-like elapsed advance retained stale own routes");
    }
    OwnLeaseSessionFixture recovered;
    recovered.connect();
    recovered.clock->advance(41U);
    recovered.restart();
    expect(!recovered.adapter->active() &&
        recovered.session->connect(selection(),connectKey('2')).error == WindowsWireGuardSessionError::ProfileExpired &&
        !recovered.session->renewOwnLocalNetworkLease(ownLeaseStageRequest(recovered.material->identity,1080U)).succeeded(),
        "cold recovery reactivated or renewed an expired persisted own roster");

    OwnLeaseSessionFixture rollback;
    rollback.connect();
    rollback.clock->value.elapsedMilliseconds += 200000U;
    rollback.clock->value.wallUnixSeconds = 1010U; // Reboot/restart with old expiry apparently in the future.
    rollback.restart();
    expect(rollback.session->connect(selection(),connectKey('2')).error == WindowsWireGuardSessionError::ProfileExpired &&
        !rollback.adapter->active(), "cold wall rollback revived an old encrypted dynamic roster");

    OwnLeaseSessionFixture resumed;
    resumed.connect();
    expect(resumed.session->disconnect(disconnectKey()).succeeded() && resumed.session->acknowledge(disconnectKey()),
        "own same-process pause fixture failed");
    resumed.clock->value.elapsedMilliseconds += 200000U;
    resumed.clock->value.wallUnixSeconds = 1010U;
    expect(resumed.session->connect(selection(),connectKey('2')).error == WindowsWireGuardSessionError::ProfileExpired &&
        !resumed.adapter->active(), "disconnected wall rollback re-anchored a consumed dynamic roster");

    OwnLeaseSessionFixture paused;
    paused.connect();
    expect(paused.session->disconnect(disconnectKey()).succeeded() && paused.session->acknowledge(disconnectKey()),
        "own protected pause fixture failed");
    paused.clock->advance(41U);
    expect(paused.session->connect(selection(),connectKey('2')).error == WindowsWireGuardSessionError::ProfileExpired &&
        !paused.adapter->active(), "protection pause/resume restarted the old absolute own roster lease");
}

void selectedSignedHy2LanChoiceSurvivesRestartAndCannotLeakToNextWg()
{
    using Json = nlohmann::json;
    using ChoiceError = devour::agent::WindowsDirectLanChoiceError;
    TemporaryDirectory temporary;
    const auto material = identity();
    const auto clock = std::make_shared<FakeValidityClock>();
    const auto stage = std::make_shared<WindowsStageProfileJournal>(temporary.path(),clock);
    const auto journal = std::make_shared<WindowsWireGuardSessionJournal>(temporary.path());
    const auto adapter = std::make_shared<FakeAdapter>();
    auto request = stageRequest(material->identity,false,false,30U,profileValidity());
    request.candidates.front().protocol = "hy2_adaptive_lan";
    request.candidates.front().transport = CandidateTransport::UdpQuic;
    const auto plaintext = SecretBytes(Json::to_cbor(Json::array({1U,
        Json::array({4U,Json::binary(std::vector<std::uint8_t>{203U,0U,113U,7U}),36712U}),
        "client@hy2",Json::binary(std::vector<std::uint8_t>(32U,'c')),"www.microsoft.com",2U,
        Json::binary(std::vector<std::uint8_t>(32U,0x44U)),1500U,true})));
    expect(devour::agent::validateProtocolConfiguration(request.candidates.front(), plaintext).validated(),
        "Hy2 LAN fixture does not match the actual protocol/transport/configuration contract");
    auto sealed = devour::agent::sealCredentialEnvelope(material->identity,
        devour::agent::credentialEnvelopeContext(request,request.candidates.front()),plaintext);
    expect(sealed.sealed(),"unable to seal real Hy2 LAN choice fixture");
    request.candidates.front().encryptedConfiguration = std::move(*sealed.ciphertext);
    persist(*stage,request,true);
    const auto before = stage->load();
    const auto create = [&] {
        return std::make_unique<WindowsWireGuardSession>(material,stage,journal,adapter,healthyProbe(),
            passiveWatchdog(),std::shared_ptr<INetworkScopeProvider>{},clock);
    };
    auto session = create();
    const auto choice = session->selectedDirectLanChoice(selection(),clock);
    expect(choice.error == ChoiceError::None && choice.enabled && choice.endpoint.port == 36712U &&
        choice.endpoint.address.bytes[0] == 203U && choice.endpoint.address.bytes[3] == 7U,
        "exact selected authenticated staged Hy2 choice did not restore its LAN flag and endpoint");
    session.reset(); session = create();
    expect(session->selectedDirectLanChoice(selection(),clock).enabled,
        "service restart lost the same signed offline-protected Hy2 LAN choice");
    auto nextWg = selection(); nextWg.candidateId = request.candidates.back().id;
    const auto disabled = session->selectedDirectLanChoice(nextWg,clock);
    expect(disabled.error == ChoiceError::None && !disabled.enabled,
        "next selected WireGuard candidate inherited the previous Hy2 LAN flag");
    auto mismatched = selection(); ++mismatched.manifestVersion;
    expect(session->selectedDirectLanChoice(mismatched,clock).error == ChoiceError::StageMismatch &&
        session->selectedDirectLanChoice(std::nullopt,clock).error == ChoiceError::SelectionUnavailable,
        "missing or different selected staged generation restored a LAN flag");
    const auto after = stage->load();
    expect(before.loaded() && after.loaded() && before.record->payloadDigest == after.record->payloadDigest &&
        before.record->validityAnchor == after.record->validityAnchor &&
        before.record->validityAcceptancePolicy == after.record->validityAcceptancePolicy && adapter->events.empty(),
        "LAN choice getter changed staged validity or touched a native adapter");
    clock->advance(101U);
    const auto expired = session->selectedDirectLanChoice(selection(),clock);
    expect(!expired.enabled && expired.error == ChoiceError::ValidityUnavailable,
        "expired same-profile evidence restored a stale offline LAN exception");
    const auto otherIdentity = identity();
    WindowsWireGuardSession wrongRecipient(otherIdentity,stage,journal,adapter,healthyProbe(),passiveWatchdog(),
        std::shared_ptr<INetworkScopeProvider>{},std::make_shared<FakeValidityClock>());
    expect(wrongRecipient.selectedDirectLanChoice(selection(),std::make_shared<FakeValidityClock>()).error ==
        ChoiceError::DecryptionFailure,"other recipient identity recovered the selected Hy2 LAN choice");
}

void selectedLanChoiceRestoresEverySignedEngineAndHostnameWithoutNativeMutation()
{
    using namespace devour::agent;
    using Json = nlohmann::json;
    struct Resolver final : IWindowsWireGuardEndpointResolver {
        std::size_t calls{0U}; bool available{true}; std::string seen;
        std::optional<WireGuardIpAddress> resolve(const std::string_view hostname) noexcept override
        {
            ++calls; seen = hostname;
            if (!available) return std::nullopt;
            return WireGuardIpAddress{.family = WireGuardAddressFamily::Ipv4,.bytes = {203U,0U,113U,77U}};
        }
    };
    for (const std::string protocol : {"wg_adaptive","amneziawg","xray_client","hysteria2"}) {
        TemporaryDirectory temporary;
        const auto material = identity();
        const auto clock = std::make_shared<FakeValidityClock>();
        const auto stage = std::make_shared<WindowsStageProfileJournal>(temporary.path(),clock);
        const auto journal = std::make_shared<WindowsWireGuardSessionJournal>(temporary.path());
        const auto adapter = std::make_shared<FakeAdapter>();
        auto request = stageRequest(material->identity,false,false,30U,profileValidity());
        auto& selected = request.candidates.front(); selected.protocol = protocol;
        selected.transport = protocol == "xray_client" ? CandidateTransport::TcpTls :
            protocol == "hysteria2" ? CandidateTransport::UdpQuic : CandidateTransport::Udp;
        const auto binary = [](const auto& bytes) { return Json::binary(std::vector<std::uint8_t>(bytes.begin(),bytes.end())); };
        Json payload;
        if (protocol == "wg_adaptive" || protocol == "amneziawg") {
            const auto old = wireGuardPlaintext(1U);
            payload = Json::from_cbor(old.bytes().begin(),old.bytes().end());
            payload[0] = 2U; payload[2][2] = Json::array({"wg-lan.example.net",51820U});
            payload[2][3] = Json::array();
            for (const auto& prefix : wireGuardLanAllowedNetworks()) {
                const auto count = prefix.address.family == WireGuardAddressFamily::Ipv4 ? 4U : 16U;
                payload[2][3].push_back(Json::array({static_cast<unsigned>(prefix.address.family),
                    binary(std::span(prefix.address.bytes).first(count)),prefix.prefixLength}));
            }
            if (protocol == "amneziawg") payload = Json::array({2U,binary(Json::to_cbor(payload)),
                Json::array({4U,40U,70U,0U,0U,0U,0U,101U,102U,103U,104U})});
        } else if (protocol == "xray_client") {
            auto uuid = std::vector<std::uint8_t>(16U,0x11U); uuid[6] = 0x41U; uuid[8] = 0x81U;
            payload = Json::array({1U,Json::array({"wg-lan.example.net",443U}),binary(uuid),
                binary(std::vector<std::uint8_t>(32U,0x22U)),"www.microsoft.com",
                binary(std::vector<std::uint8_t>(4U,0x33U)),1U,1U,1500U,true});
        } else {
            payload = Json::array({1U,Json::array({"wg-lan.example.net",36712U}),"client@hy2",
                binary(std::vector<std::uint8_t>(32U,'c')),"www.microsoft.com",2U,
                binary(std::vector<std::uint8_t>(32U,0x44U)),1500U,true});
        }
        const SecretBytes plaintext(Json::to_cbor(payload));
        expect(validateProtocolConfiguration(selected,plaintext).validated(),"selected LAN engine fixture invalid");
        auto sealed = sealCredentialEnvelope(material->identity,credentialEnvelopeContext(request,selected),plaintext);
        expect(sealed.sealed(),"selected LAN engine seal failed");
        selected.encryptedConfiguration = std::move(*sealed.ciphertext);
        persist(*stage,request,true);
        const auto resolver = std::make_shared<Resolver>();
        const auto create = [&] {
            auto value = std::make_unique<WindowsWireGuardSession>(material,stage,journal,adapter,healthyProbe(),
                passiveWatchdog(),std::shared_ptr<INetworkScopeProvider>{},clock);
            expect(value->setDirectLanEndpointResolver(resolver),"LAN resolver composition rejected");
            return value;
        };
        auto session = create();
        const auto first = session->selectedDirectLanChoice(selection(),clock);
        expect(first.enabled && first.error == WindowsDirectLanChoiceError::None &&
            first.endpoint.address.bytes[3] == 77U && resolver->seen == "wg-lan.example.net",
            "selected signed LAN hostname did not restore a proven physical endpoint");
        session.reset(); session = create();
        expect(session->selectedDirectLanChoice(selection(),clock).enabled && adapter->events.empty(),
            "restart lost signed LAN choice or touched a native adapter");
        resolver->available = false;
        expect(!session->selectedDirectLanChoice(selection(),clock).enabled,
            "failed hostname resolution reused a stale LAN exception");
        auto next = selection(); next.candidateId = request.candidates.back().id;
        const auto calls = resolver->calls;
        expect(!session->selectedDirectLanChoice(next,clock).enabled && resolver->calls == calls,
            "normal profile inherited LAN or performed unnecessary DNS");
        clock->advance(101U);
        expect(session->selectedDirectLanChoice(selection(),clock).error == WindowsDirectLanChoiceError::ValidityUnavailable &&
            resolver->calls == calls,"expired signed LAN profile resolved or restored an endpoint");
    }
}

void connectAttemptEndsEarlyWithoutLink()
{
    using namespace std::chrono_literals;
    using devour::agent::connectAttemptOverdue;
    expect(!connectAttemptOverdue(11s, false) && connectAttemptOverdue(12s, false) &&
        !connectAttemptOverdue(29s, false, 30s) && connectAttemptOverdue(30s, false, 30s) &&
        !connectAttemptOverdue(119s, false, 120s) && connectAttemptOverdue(120s, false, 120s),
        "LTE minimum or longer signed connect grace was shortened");
    // The profile's own grace always ends the attempt.
    expect(connectAttemptOverdue(1s, true),
           "an expired profile grace did not end the attempt");
    using devour::agent::wireGuardHandshakeOverdue;
    expect(!wireGuardHandshakeOverdue(5s, true, false) &&
        wireGuardHandshakeOverdue(6s, true, false) &&
        !wireGuardHandshakeOverdue(6s, true, true) &&
        !wireGuardHandshakeOverdue(6s, false, false),
        "six-second dead-peer deadline was missing or shortened another engine's budget");
}

void signedGraceMinimumAndMaximumReachTheActualWatchdog()
{
    using namespace std::chrono_literals;
    for (const std::uint32_t grace : {devour::agent::MinimumConnectGraceSeconds, 15U,
             devour::agent::MaximumConnectGraceSeconds}) {
        TemporaryDirectory temporary;
        const auto material = identity();
        auto stage = std::make_shared<WindowsStageProfileJournal>(temporary.path());
        const auto request = stageRequest(material->identity, false, false, grace);
        persist(*stage, request, true);
        auto adapter = std::make_shared<FakeAdapter>();
        auto watchdog = passiveWatchdog();
        WindowsWireGuardSession session(material, stage,
            std::make_shared<WindowsWireGuardSessionJournal>(temporary.path()), adapter, healthyProbe(), watchdog);
        const auto budget = grace < 12U ? 12s : std::chrono::seconds(grace);
        expect(session.recover().succeeded() && session.connect(selection(), connectKey()).succeeded() &&
            watchdog->armedGrace == budget && watchdog->armCalls == 1U,
            "native watchdog shortened a legal signed grace or the LTE minimum");
    }
}

void pendingUserspaceEntriesKeepSignedGraceWithoutInventingReadiness()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    using Json = nlohmann::json;
    for (const bool xray : {true, false}) {
        // Late native success, elapsed grace, owner deadline and hard failure
        // exercise the real session callback with fake time and native I/O.
        for (const unsigned outcome : {0U, 1U, 2U, 3U}) {
            TemporaryDirectory temporary;
            const auto material = identity();
            auto request = stageRequest(material->identity, false, false, 30U);
            auto& candidate = request.candidates.front();
            candidate.protocol = xray ? "xray_client" : "hysteria2";
            candidate.transport = xray ? CandidateTransport::TcpTls : CandidateTransport::UdpQuic;
            const auto binary = [](const std::vector<std::uint8_t>& bytes) { return Json::binary(bytes); };
            auto uuid = std::vector<std::uint8_t>(16U, 0x11U);
            uuid[6] = 0x41U; uuid[8] = 0x81U;
            const auto endpoint = Json::array({4U, binary({203U, 0U, 113U, 7U}), xray ? 443U : 36712U});
            const auto payload = xray
                ? Json::array({1U, endpoint, binary(uuid), binary(std::vector<std::uint8_t>(32U, 0x22U)),
                    "www.microsoft.com", binary(std::vector<std::uint8_t>(4U, 0x33U)), 1U, 1U, 1500U})
                : Json::array({1U, endpoint, "client@hy2", binary(std::vector<std::uint8_t>(32U, 'c')),
                    "www.microsoft.com", 2U, binary(std::vector<std::uint8_t>(32U, 0x44U)), 1500U, false});
            const SecretBytes plaintext(Json::to_cbor(payload));
            expect(validateProtocolConfiguration(candidate, plaintext).validated(),
                "userspace budget fixture does not describe a valid entry configuration");
            auto sealed = sealCredentialEnvelope(material->identity,
                credentialEnvelopeContext(request, candidate), plaintext);
            expect(sealed.sealed(), "userspace budget fixture could not seal its candidate");
            candidate.encryptedConfiguration = std::move(*sealed.ciphertext);
            const auto stage = std::make_shared<WindowsStageProfileJournal>(temporary.path());
            persist(*stage, request, true);
            const auto journal = std::make_shared<WindowsWireGuardSessionJournal>(temporary.path());
            const auto adapter = std::make_shared<FakeAdapter>();
            const auto adapters = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{{
                xray ? ProtocolEngineKind::XrayReality : ProtocolEngineKind::Hysteria2, adapter}});
            const auto probe = healthyProbe();
            probe->snapshot = {};
            const auto watchdog = passiveWatchdog();
            auto now = std::chrono::steady_clock::time_point{} + 1h;
            const auto armedAt = now;
            WindowsWireGuardSession session(material, stage, journal, adapters, probe, watchdog,
                {}, {}, {}, {}, {}, {}, {}, {}, {}, [&now] { return now; });
            expect(session.recover().succeeded() && session.connect(selection(), connectKey()).succeeded() &&
                    session.acknowledge(connectKey()) && watchdog->armedGrace == 30s,
                "userspace budget fixture failed to connect with its signed grace");
            adapter->healthResult = {.engineHealthy = true, .receiveRequired = false};
            const auto exactHandle = adapter->handle;
            for (const auto elapsed : {8s, 16s, 29s}) {
                now = armedAt + elapsed;
                expect(watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue &&
                        adapter->handle == exactHandle && adapter->active() &&
                        !session.health().snapshot->nativeAuthenticated && watchdog->armCalls == 1U,
                    "pending userspace dial lost its admitted grace, reused the child or manufactured Online");
            }
            if (outcome == 0U) {
                adapter->healthResult.nativeAuthenticated = true;
                expect(watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue &&
                        session.health().snapshot->nativeAuthenticated && adapter->handle == exactHandle,
                    "late native entry authentication could not establish the retained exact path");
                now = armedAt + 31s;
                expect(watchdog->evaluate(true) == WindowsWireGuardConnectWatchdogDecision::Continue && adapter->active(),
                    "connect-only grace tore down an already authenticated native entry");
            } else {
                if (outcome == 1U) now = armedAt + 30s;
                if (outcome == 3U) adapter->healthResult.hardFailure = true;
                expect(watchdog->evaluate(outcome == 2U) == WindowsWireGuardConnectWatchdogDecision::Stop &&
                        !adapter->active() && session.status().state == WindowsWireGuardConnectionState::Disconnected &&
                        session.status().result.error == (outcome == 3U ? WindowsWireGuardSessionError::HealthUnavailable
                            : WindowsWireGuardSessionError::ConnectDeadlineExceeded),
                    "userspace grace suppressed native failure or escaped the elapsed/owner deadline");
            }
        }
    }
}

void wireGuardPeerDeadlineStillEndsTheActualAttemptAtSixSeconds()
{
    using namespace std::chrono_literals;
    TemporaryDirectory temporary;
    const auto material = identity();
    const auto stage = std::make_shared<WindowsStageProfileJournal>(temporary.path());
    persist(*stage, stageRequest(material->identity, false, false, 30U), true);
    const auto adapter = std::make_shared<FakeAdapter>();
    const auto watchdog = passiveWatchdog();
    auto now = std::chrono::steady_clock::time_point{} + 1h;
    const auto armedAt = now;
    WindowsWireGuardSession session(material, stage,
        std::make_shared<WindowsWireGuardSessionJournal>(temporary.path()), adapter, healthyProbe(), watchdog,
        {}, {}, {}, {}, {}, {}, {}, {}, {}, [&now] { return now; });
    expect(session.recover().succeeded() && session.connect(selection(), connectKey()).succeeded(),
        "WireGuard peer-budget fixture failed to connect");
    adapter->healthResult = {.engineHealthy = true};
    now = armedAt + 5s;
    expect(watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue && adapter->active(),
        "WireGuard native peer budget was shortened");
    now = armedAt + 6s;
    expect(watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop && !adapter->active() &&
            session.status().result.error == WindowsWireGuardSessionError::ConnectDeadlineExceeded,
        "userspace grace change extended the separate WireGuard dead-peer deadline");
}

void recoveryIsMandatoryBeforeConnect()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto journal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*journal, request, true);
    auto adapter = std::make_shared<FakeAdapter>();
    WindowsWireGuardSession session(
        material,
        journal,
        std::make_shared<WindowsWireGuardSessionJournal>(
            temporary.path()),
        adapter,
        healthyProbe(),
        passiveWatchdog());

    expect(
        session.connect(selection(), connectKey()).error ==
                WindowsWireGuardSessionError::
                    RecoveryRequired &&
            session.tunnelRoute().error == LocalAgentError::Unavailable &&
            adapter->events.empty(),
        "connect bypassed startup recovery");
}

struct ValiditySessionFixture {
    TemporaryDirectory temporary;
    std::shared_ptr<FakeValidityClock> clock{
        std::make_shared<FakeValidityClock>()};
    std::shared_ptr<DiagnosticClock> diagnosticClock{std::make_shared<DiagnosticClock>()};
    std::shared_ptr<const AgentEncryptionIdentityMaterial> material{identity()};
    std::shared_ptr<WindowsStageProfileJournal> stageJournal{
        std::make_shared<WindowsStageProfileJournal>(temporary.path(), clock)};
    std::shared_ptr<WindowsWireGuardSessionJournal> sessionJournal{
        std::make_shared<WindowsWireGuardSessionJournal>(temporary.path())};
    std::shared_ptr<FakeAdapter> adapter{std::make_shared<FakeAdapter>()};
    std::shared_ptr<FakeTunnelHealthProbe> probe{healthyProbe()};
    std::shared_ptr<FakeConnectWatchdog> watchdog{passiveWatchdog()};
    std::size_t releaseCalls{0U};
    std::size_t releaseBaseline{0U};
    bool releaseSucceeds{true};
    std::size_t routeReadCalls{0U};
    std::uint64_t lastRouteLuid{0U};
    std::optional<devour::agent::WindowsTunnelRouteAddresses> routeSnapshot{
        devour::agent::WindowsTunnelRouteAddresses{.interfaceLuid = 7U,
            .sourceAddresses = {"10.7.0.2", "fd00::2"}, .dnsServers = {"10.7.0.1", "fd00::1"},
            .interfaceIndex = 7U, .tunnelPrefixes = {"10.7.0.0/24", "fd00::/64"}}};
    std::function<void()> onRouteRead;
    devour::agent::WindowsInverseTunnelDnsReader inverseDnsReader;
    devour::agent::WindowsInverseTunnelRouteReader inverseRouteReader;
    std::function<void()> onRelease;
    std::shared_ptr<INetworkScopeProvider> networkScope;
    devour::agent::WindowsForeignVpnRouteAssessment foreignRouteAssessment{
        .status = devour::agent::WindowsForeignVpnRouteStatus::Clear};
    devour::agent::WindowsForeignVpnRoutePlan lastForeignRoutePlan;
    std::size_t foreignRouteChecks{0U};
    bool nonWireGuard{false};
    bool amneziaWireGuard{false};
    bool xray{false};
    std::unique_ptr<WindowsWireGuardSession> session;
    std::shared_ptr<devour::agent::IWindowsWireGuardStandbyJournal> standbyJournal;

    explicit ValiditySessionFixture(const bool useNonWireGuard = false, const bool useAwg = false,
        const bool withValidity = true, const bool withStandbyJournal = false, const bool useXray = false)
        : nonWireGuard(useNonWireGuard), amneziaWireGuard(useAwg), xray(useXray)
    {
        auto request = stageRequest(
            material->identity, false, nonWireGuard, 30U,
            withValidity ? std::optional<AgentProfileValidity>{profileValidity()} : std::nullopt);
        if (amneziaWireGuard || xray) {
            auto& entry = request.candidates.front();
            entry.protocol = xray ? "xray_client" : "amneziawg";
            if (xray) entry.transport = CandidateTransport::TcpTls;
            auto sealed = devour::agent::sealCredentialEnvelope(material->identity,
                devour::agent::credentialEnvelopeContext(request, entry), wireGuardPlaintext(1U));
            expect(sealed.sealed(), "unable to seal the continuation fixture");
            entry.encryptedConfiguration = std::move(*sealed.ciphertext);
        }
        persist(*stageJournal, request, true);
        if (withStandbyJournal) standbyJournal =
            std::make_shared<devour::agent::WindowsWireGuardStandbyJournal>(temporary.path());
        restart();
    }

    void restart()
    {
        session.reset();
        session = std::make_unique<WindowsWireGuardSession>(
            material, stageJournal, sessionJournal,
            std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{{
                xray ? ProtocolEngineKind::XrayReality : nonWireGuard ? ProtocolEngineKind::Hysteria2 : amneziaWireGuard
                    ? ProtocolEngineKind::AmneziaWireGuard : ProtocolEngineKind::WireGuard, adapter}}),
            probe, watchdog,
            networkScope, clock,
            [this] { ++releaseCalls; if (onRelease) onRelease(); return releaseSucceeds; },
            [this](const std::uint64_t luid) {
                ++routeReadCalls;
                lastRouteLuid = luid;
                if (onRouteRead) onRouteRead();
                return routeSnapshot;
            }, standbyJournal,
            devour::agent::WindowsWireGuardStandbyExecutor{}, diagnosticClock,
            [this](const devour::agent::WindowsForeignVpnRoutePlan& plan) {
                ++foreignRouteChecks; lastForeignRoutePlan = plan;
                return foreignRouteAssessment;
            });
        if (inverseDnsReader) expect(session->setInverseTunnelDnsReader(inverseDnsReader),
            "inverse route DNS reader was not accepted before recovery");
        if (inverseRouteReader) expect(session->setInverseTunnelRouteReader(inverseRouteReader),
            "inverse route plan reader was not accepted before recovery");
        expect(session->recover().succeeded(), "validity fixture recovery failed");
        markReleaseBaseline();
    }

    void markReleaseBaseline() noexcept
    {
        releaseBaseline = releaseCalls;
    }

    [[nodiscard]] std::size_t releaseCallsSinceRestart() const noexcept
    {
        return releaseCalls - releaseBaseline;
    }

    void connect()
    {
        expect(session->connect(selection(), connectKey()).succeeded(),
            "validity fixture connect failed");
        adapter->healthResult = {
            .engineHealthy = true,
            .nativeAuthenticated = true,
            .rxObserved = true,
        };
    }
};

void tunnelRouteUsesFreshExactReadback()
{
    ValiditySessionFixture fixture;
    expect(fixture.session->tunnelRoute().error == LocalAgentError::Unavailable && fixture.routeReadCalls == 0U,
        "disconnected session exposed a tunnel route");
    fixture.connect();
    expect(fixture.session->acknowledge(connectKey()), "route fixture connect ACK failed");
    const auto first = fixture.session->tunnelRoute();
    expect(first.succeeded() && first.route->selection == selection() && first.route->interfaceId == 7U &&
        first.route->sourceAddresses == fixture.routeSnapshot->sourceAddresses &&
        first.route->dnsServers == fixture.routeSnapshot->dnsServers &&
        fixture.routeReadCalls == 1U && fixture.lastRouteLuid == 7U,
        "route did not bind current readback to the exact active instance");
    fixture.routeSnapshot->sourceAddresses = {"10.7.0.3"};
    const auto changed = fixture.session->tunnelRoute();
    expect(changed.succeeded() && changed.route->sourceAddresses == std::vector<std::string>{"10.7.0.3"} &&
        fixture.routeReadCalls == 2U, "route reused cached rather than current interface evidence");
    expect(fixture.session->disconnect(disconnectKey()).succeeded(), "route fixture disconnect failed");
    expect(fixture.session->tunnelRoute().error == LocalAgentError::Unavailable && fixture.routeReadCalls == 2U,
        "disconnect left a usable stale route");
}

void incompleteOrUnhealthyTunnelRouteFailsClosed()
{
    for (unsigned int mode = 0U; mode < 9U; ++mode) {
        ValiditySessionFixture fixture;
        fixture.connect();
        switch (mode) {
        case 0U: fixture.routeSnapshot.reset(); break;
        case 1U: fixture.routeSnapshot->interfaceLuid = 8U; break;
        case 2U: fixture.routeSnapshot->dnsServers.clear(); break;
        case 3U: fixture.routeSnapshot->sourceAddresses = {"127.0.0.1"}; break;
        case 4U: fixture.adapter->healthResult.nativeAuthenticated = false; break;
        case 5U: fixture.adapter->healthResult.hardFailure = true; break;
        case 6U: fixture.adapter->activeCandidateId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"; break;
        case 7U: fixture.onRouteRead = [] { throw std::runtime_error("readback failed"); }; break;
        case 8U: fixture.adapter->healthResult.rxObserved = false; break;
        default: break;
        }
        const auto result = fixture.session->tunnelRoute();
        expect(result.error == LocalAgentError::Unavailable && !result.route &&
                fixture.releaseCallsSinceRestart() == 0U,
            "route returned incomplete/unhealthy/cross-instance evidence: " + std::to_string(mode));
        if ((mode >= 4U && mode <= 6U) || mode == 8U) {
            expect(fixture.routeReadCalls == 0U, "unhealthy session reached OS route readback");
        }
    }
}

void inverseRouteDnsRequiresFreshNativeBindingAndOwnedInterfaceSources()
{
    ValiditySessionFixture fixture;
    unsigned dnsReads = 0U;
    std::optional<std::vector<std::string>> admittedDns{std::vector<std::string>{"1.1.1.1"}};
    fixture.inverseDnsReader = [&](const std::uint64_t luid) {
        ++dnsReads;
        expect(luid == 7U, "inverse route DNS was read for a foreign interface");
        return admittedDns;
    };
    fixture.restart();
    fixture.routeSnapshot->dnsServers.clear();
    fixture.connect();
    expect(fixture.session->acknowledge(connectKey()), "inverse route fixture ACK failed");
    const auto route = fixture.session->tunnelRoute();
    expect(route.succeeded() && route.route->dnsServers == *admittedDns && dnsReads == 1U,
        "inverse route required advertising tunnel DNS globally or omitted approved DNS");
    admittedDns = std::vector<std::string>{};
    fixture.routeSnapshot->dnsServers = {"192.168.1.1"};
    expect(!fixture.session->tunnelRoute().succeeded(),
        "missing inverse binding silently reused interface/underlay DNS");
    admittedDns = std::vector<std::string>{"1.1.1.1"};
    fixture.routeSnapshot->sourceAddresses.clear();
    expect(!fixture.session->tunnelRoute().succeeded(),
        "approved inverse DNS replaced missing fresh source ownership evidence");
    expect(!fixture.session->setInverseTunnelDnsReader(fixture.inverseDnsReader),
        "live session allowed its inverse DNS owner to be replaced");
}

void connectPhaseDiagnosticsRetainOrderingAndCorrelation()
{
    using namespace devour::diagnostics;
    ValiditySessionFixture fixture;
    TemporaryDirectory temporary;
    struct StopDiagnostics { ~StopDiagnostics() { devour::diagnostics::stop(); } } stopDiagnostics;
    const auto directory = temporary.path() / "diagnostics";
    expect(start({.directory = directory, .role = Role::Agent}), "connect phase diagnostic sink unavailable");
    const auto trace = requestTrace("12345678-9abc-4def-8123-456789abcdef", 3U);
    {
        RequestTraceScope scope(trace);
        fixture.connect();
    }
    stop();
    expect(!status().writeFailed && status().dropped == 0U, "connect phase diagnostics lost");
    std::ifstream input(directory / "diagnostic-current.jsonl", std::ios::binary);
    std::map<std::uint64_t, nlohmann::json> phases;
    std::string line;
    while (std::getline(input, line)) {
        const auto entry = nlohmann::json::parse(line);
        if (entry.at("event") != "connect_phase") continue;
        const auto& fields = entry.at("fields");
        expect(fields.at("request_correlation") == trace.correlation &&
            fields.at("request_correlation_high") == trace.correlationHigh && fields.at("command") == 3U,
            "connect phase lost parent request correlation");
        expect(fields.at("elapsed_microseconds") >= fields.at("duration_microseconds"),
            "connect phase clock is not monotonic");
        phases.emplace(fields.at("span_phase").get<std::uint64_t>(), fields);
    }
    for (const auto phase : {8U, 9U, 10U, 13U, 15U, 16U})
        expect(phases.contains(phase), "required connect phase not recorded");
    expect(phases.at(8U).at("elapsed_microseconds") <= phases.at(9U).at("elapsed_microseconds") &&
        phases.at(9U).at("elapsed_microseconds") <= phases.at(10U).at("elapsed_microseconds") &&
        phases.at(10U).at("elapsed_microseconds") <= phases.at(13U).at("elapsed_microseconds"),
        "admission, durable intent, adapter creation and publication order changed");
    expect(fixture.adapter->active(), "phase instrumentation changed primary activation");
}

void probeFailureNeverGatesReadiness()
{
    // Official WireGuard client semantics: engine up, handshake and received
    // data make the path ready. A failing DNS/egress probe (a TLS-intercepting
    // antivirus, a blocked check site) neither holds it back nor ends it.
    ValiditySessionFixture fixture;
    fixture.probe->snapshot = {
        .ready = false,
        .dnsHealthy = false,
        .egressHealthy = false,
        .hardFailure = true,
    };
    fixture.connect();
    expect(fixture.session->acknowledge(connectKey()), "probe-failure fixture ACK failed");
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue &&
            fixture.adapter->active() && fixture.releaseCallsSinceRestart() == 0U,
        "a failing probe held back or ended a native-ready attempt");
    expect(fixture.session->tunnelRoute().succeeded() && fixture.session->primaryVpnTransport(),
        "a failing probe hid the route or primary transport of a native-ready tunnel");
    const auto health = fixture.session->health();
    expect(health.succeeded() && health.snapshot->engineHealthy && !health.snapshot->hardFailure &&
            !health.snapshot->dnsHealthy && !health.snapshot->egressProbeHealthy,
        "probe verdicts were not reported as diagnostics only");
    // Even past the profile grace an established path stays up.
    expect(fixture.watchdog->evaluate(true) == WindowsWireGuardConnectWatchdogDecision::Continue &&
            fixture.adapter->active(),
        "a failing probe tore down an established tunnel at the deadline");
}

void nativeWatchdogKeepsProtectionReadyWithoutGuiPastFortyFiveSeconds()
{
    for (const bool withValidity : {false, true}) {
        ValiditySessionFixture fixture(false, false, withValidity);
        fixture.probe->snapshot = {.ready = true, .sequence = 2U, .consecutiveFailures = 2U};
        fixture.connect();
        for (unsigned seconds = 0U; seconds <= 70U; seconds += 2U) {
            fixture.diagnosticClock->ticks += 2000000000LL;
            expect(fixture.watchdog->evaluate(true) == WindowsWireGuardConnectWatchdogDecision::Continue &&
                fixture.session->protectionReadiness().engineAccepted &&
                fixture.session->protectionReadiness().nativeHandshakeFresh && fixture.adapter->active(),
                "no-GUI diagnostic outage expired native readiness after Online");
        }
        fixture.adapter->healthResult.entryLiveness = devour::agent::EntryLiveness::Dead;
        fixture.diagnosticClock->ticks += 2000000000LL;
        expect(fixture.watchdog->evaluate(true) == WindowsWireGuardConnectWatchdogDecision::Stop &&
            !fixture.adapter->active(), "no-GUI retention hid positively classified native entry death");
    }
}

void foreignFullVpnRefusesBeforeCreatingOrBlocking()
{
    using namespace devour::agent;
    for (const auto status : {WindowsForeignVpnRouteStatus::ForeignFullTunnel, WindowsForeignVpnRouteStatus::Unavailable}) {
        ValiditySessionFixture fixture;
        fixture.foreignRouteAssessment = {.status = status, .interfaceLuid = 16U, .interfaceName = L"CorpVpn"};
        const auto before = fixture.adapter->events.size();
        const auto refused = fixture.session->connect(selection(), connectKey());
        const auto expected = status == WindowsForeignVpnRouteStatus::ForeignFullTunnel
            ? WindowsWireGuardAdapterError::ForeignVpnFullTunnel : WindowsWireGuardAdapterError::ForeignVpnInventoryUnavailable;
        expect(refused.error == WindowsWireGuardSessionError::AdapterFailure && refused.adapterError == expected &&
            fixture.foreignRouteChecks == 1U && fixture.adapter->events.size() == before &&
            !fixture.adapter->active() && fixture.probe->armCalls == 0U && fixture.releaseCallsSinceRestart() == 0U,
            "foreign full tunnel/unknown inventory reached adapter creation, probe arm or global guard mutation");
        expect(!fixture.lastForeignRoutePlan.proposedRoutes.empty() &&
            !fixture.lastForeignRoutePlan.dnsServers.empty() && fixture.lastForeignRoutePlan.entryEndpoint,
            "preflight did not receive actual authenticated routes, tunnel DNS and real numeric entry endpoint");
    }
}

void inverseForeignObserverSeesSelectedRoutesAndNoGlobalDnsChange()
{
    using namespace devour::agent;
    for (const bool userspace : {false, true}) {
        ValiditySessionFixture fixture(userspace);
        fixture.networkScope = std::make_shared<FakeNetworkScopeProvider>();
        WireGuardIpPrefix selected{.prefixLength = 32U};
        selected.address.bytes = {8U, 8U, 8U, 8U};
        std::vector<WireGuardIpPrefix> actual{selected};
        fixture.inverseRouteReader = [&]() -> std::optional<std::vector<WireGuardIpPrefix>> { return actual; };
        fixture.restart();
        fixture.connect();
        expect(fixture.lastForeignRoutePlan.dnsServers.empty() &&
            std::ranges::find(fixture.lastForeignRoutePlan.proposedRoutes, selected) !=
                fixture.lastForeignRoutePlan.proposedRoutes.end() &&
            std::ranges::none_of(fixture.lastForeignRoutePlan.proposedRoutes,
                [](const auto& route) { return route.prefixLength == 0U; }) &&
            fixture.lastForeignRoutePlan.entryEndpoint.has_value() == !userspace,
            "inverse preflight claimed default capture/global DNS or changed the known numeric entry");
        expect(fixture.session->acknowledge(connectKey()), "inverse observer fixture ACK failed");
        actual.front().address.bytes = {9U, 9U, 9U, 9U};
        const auto before = fixture.foreignRouteChecks;
        expect(fixture.session->handleEnvironmentEvents({.networkChanged = true}).succeeded() &&
            fixture.foreignRouteChecks == before + 1U &&
            fixture.lastForeignRoutePlan.proposedRoutes == actual &&
            fixture.lastForeignRoutePlan.dnsServers.empty(),
            "inverse observer retained stale DNS-TTL routes or restored the profile default proposal");
    }
}

void foreignTakeoverCannotHideBehindStableEntryScope()
{
    using namespace devour::agent;
    ValiditySessionFixture fixture;
    auto scope = std::make_shared<FakeNetworkScopeProvider>();
    fixture.networkScope = scope; fixture.restart(); fixture.connect();
    expect(fixture.session->acknowledge(connectKey()), "foreign route fixture ACK failed");
    fixture.foreignRouteAssessment = {.status = WindowsForeignVpnRouteStatus::ForeignFullTunnel,
        .interfaceLuid = 16U, .interfaceName = L"CorpVpn"};
    const auto stopped = fixture.session->handleEnvironmentEvents({.networkChanged = true});
    const auto durable = fixture.sessionJournal->load();
    expect(stopped.error == WindowsWireGuardSessionError::AdapterFailure &&
        stopped.adapterError == WindowsWireGuardAdapterError::ForeignVpnFullTunnel && !fixture.adapter->active() &&
        durable.loaded() && durable.record->state == LocalAgentConnectionState::Disconnected &&
        durable.record->adapterError == WindowsWireGuardAdapterError::ForeignVpnFullTunnel &&
        fixture.session->health().adapterErrorCode == "foreign_vpn_full_tunnel",
        "unchanged entry /32 scope hid a foreign payload takeover or lost its terminal machine reason");
}

struct UserspaceForeignRouteReadback {
    std::array<MIB_IF_ROW2, 3U> interfaces{};
    std::array<MIB_IPINTERFACE_ROW, 6U> ipInterfaces{};
    std::array<std::array<std::uint8_t, 16U>, 1U> ownedGuids{};
    std::vector<MIB_IPFORWARD_ROW2> routes;

    UserspaceForeignRouteReadback()
    {
        ownedGuids.front().fill(0x33U);
        for (std::size_t i = 0U; i < interfaces.size(); ++i) {
            auto& row = interfaces[i];
            row.InterfaceLuid.Value = i == 0U ? 1U : i == 1U ? 7U : 16U;
            row.OperStatus = IfOperStatusUp;
            row.Type = i == 0U ? IF_TYPE_ETHERNET_CSMACD : IF_TYPE_PROP_VIRTUAL;
            row.InterfaceAndOperStatusFlags.HardwareInterface = i == 0U;
            row.InterfaceGuid.Data1 = static_cast<ULONG>(row.InterfaceLuid.Value);
            for (std::size_t family = 0U; family < 2U; ++family) {
                auto& ip = ipInterfaces[i * 2U + family];
                ip.InterfaceLuid = row.InterfaceLuid;
                ip.Family = family == 0U ? AF_INET : AF_INET6;
                ip.Connected = TRUE;
                ip.Metric = i == 2U ? 25U : 5U;
            }
        }
        std::memcpy(&interfaces[1].InterfaceGuid, ownedGuids.front().data(), ownedGuids.front().size());
    }

    void route(const std::uint64_t luid, const devour::agent::WireGuardAddressFamily family,
        const std::uint8_t first, const std::uint8_t prefix, const ULONG metric = 0U)
    {
        MIB_IPFORWARD_ROW2 row{};
        row.InterfaceLuid.Value = luid;
        row.ValidLifetime = 0xffffffffU;
        row.DestinationPrefix.PrefixLength = prefix;
        row.DestinationPrefix.Prefix.si_family = family == devour::agent::WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6;
        if (family == devour::agent::WireGuardAddressFamily::Ipv4)
            row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr = htonl(static_cast<std::uint32_t>(first) << 24U);
        else row.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte[0] = first;
        row.Metric = metric;
        routes.push_back(row);
    }

    void capture(const std::uint64_t luid, const std::uint8_t prefix = 1U)
    {
        for (unsigned first = 0U; first < 256U; first += 1U << (8U - prefix)) {
            route(luid, devour::agent::WireGuardAddressFamily::Ipv4, static_cast<std::uint8_t>(first), prefix);
            route(luid, devour::agent::WireGuardAddressFamily::Ipv6, static_cast<std::uint8_t>(first), prefix);
        }
    }

    devour::agent::WindowsForeignVpnRouteAssessment assess(const devour::agent::WindowsForeignVpnRoutePlan& plan) const
    {
        return devour::agent::assessWindowsForeignVpnRoutes(interfaces, routes, ipInterfaces, ownedGuids, plan);
    }
};

void userspaceForeignAssessmentUsesExactOwnedRoutesAndMetrics()
{
    using namespace devour::agent;
    UserspaceForeignRouteReadback readback;
    readback.capture(7U);
    readback.capture(16U);
    WindowsForeignVpnRoutePlan plan;
    plan.activeInterfaceLuid = 7U;
    // Deliberately optimistic predictions must have no authority after arm.
    plan.proposedRoutes = {{.prefixLength = 0U}};
    auto legacyProjection = plan; legacyProjection.activeInterfaceLuid = 0U;
    expect(readback.assess(legacyProjection).status == WindowsForeignVpnRouteStatus::ForeignFullTunnel,
        "fixture no longer reproduces the old excluded-own plus fictional-default false takeover");
    expect(readback.assess(plan).status == WindowsForeignVpnRouteStatus::Clear,
        "less-preferred foreign /1 defeated the actual active owned /1");
    expect(assessWindowsForeignVpnRoutes(readback.interfaces, readback.routes, {}, readback.ownedGuids, plan).status ==
        WindowsForeignVpnRouteStatus::Unavailable, "missing live IP interface table fabricated metric zero");
    const std::array<std::uint64_t, 1U> excludedActive{7U};
    expect(assessWindowsForeignVpnRoutes(readback.interfaces, readback.routes, readback.ipInterfaces,
        readback.ownedGuids, plan, {}, excludedActive).status == WindowsForeignVpnRouteStatus::Unavailable,
        "live assessment overrode the caller's explicit active interface exclusion");
    readback.ipInterfaces[2].InterfaceLuid.Value = 99U;
    expect(readback.assess(plan).status == WindowsForeignVpnRouteStatus::Unavailable,
        "missing active-family IP row fabricated metric zero");
    readback.ipInterfaces[2].InterfaceLuid.Value = 7U;
    readback.ipInterfaces[2].Connected = FALSE;
    expect(readback.assess(plan).status == WindowsForeignVpnRouteStatus::Unavailable,
        "disconnected active-family IP row retained live route authority");
    readback.ipInterfaces[2].Connected = TRUE;
    readback.ipInterfaces[2].Metric = readback.ipInterfaces[3].Metric = 25U;
    readback.ipInterfaces[4].Metric = readback.ipInterfaces[5].Metric = 5U;
    const auto lowerCost = readback.assess(plan);
    expect(lowerCost.status == WindowsForeignVpnRouteStatus::ForeignFullTunnel &&
        lowerCost.addressFamily == AF_INET && lowerCost.routeWitness.available && lowerCost.routeWitness.controlIndex == 0U &&
        lowerCost.routeWitness.prefixLength == 1U && lowerCost.routeWitness.metric == 5U &&
        lowerCost.routeWitness.ownedPresent && lowerCost.routeWitness.ownedPrefixLength == 1U &&
        lowerCost.routeWitness.ownedMetric == 25U,
        "synthetic own metric zero hid a real lower-cost foreign /1 takeover");
    plan.entryEndpoint = WireGuardIpAddress{.bytes = {1U, 1U, 1U, 1U}};
    expect(readback.assess(plan).routeWitness.controlIndex == 1U,
        "route witness reused the excluded entry control");
    plan.entryEndpoint.reset();
    const auto dualStackRoutes = readback.routes;
    std::erase_if(readback.routes, [](const auto& route) {
        return route.InterfaceLuid.Value == 16U && route.DestinationPrefix.Prefix.si_family == AF_INET;
    });
    const auto lowerCostV6 = readback.assess(plan);
    expect(lowerCostV6.status == WindowsForeignVpnRouteStatus::ForeignFullTunnel && lowerCostV6.addressFamily == AF_INET6 &&
        lowerCostV6.routeWitness.available && lowerCostV6.routeWitness.controlIndex == 0U &&
        lowerCostV6.routeWitness.metric == 5U && lowerCostV6.routeWitness.ownedPresent && lowerCostV6.routeWitness.ownedMetric == 25U,
        "IPv6 takeover did not retain its fixed-control route witness");
    readback.routes = dualStackRoutes;
    readback.ipInterfaces[2].Metric = readback.ipInterfaces[3].Metric = 5U;
    readback.ipInterfaces[4].Metric = readback.ipInterfaces[5].Metric = 25U;
    for (auto& route : readback.routes) if (route.InterfaceLuid.Value == 7U) route.Metric = 30U;
    expect(readback.assess(plan).status == WindowsForeignVpnRouteStatus::ForeignFullTunnel,
        "native route metric was omitted from effective route cost");
    readback.routes.clear(); readback.capture(16U);
    const auto missingPayload = readback.assess(plan);
    expect(missingPayload.status == WindowsForeignVpnRouteStatus::ForeignFullTunnel &&
        missingPayload.routeWitness.available && !missingPayload.routeWitness.ownedPresent,
        "planned routes concealed missing actual payload routes");
    plan.activeInterfaceLuid = 99U;
    expect(readback.assess(plan).status == WindowsForeignVpnRouteStatus::Unavailable,
        "missing exact active interface became a clear route inventory");
    plan.activeInterfaceLuid = 16U;
    expect(readback.assess(plan).status == WindowsForeignVpnRouteStatus::Unavailable,
        "foreign interface LUID was adopted as exact owned route authority");
    plan.activeInterfaceLuid = 7U;
    readback.interfaces[1].InterfaceGuid.Data1 ^= 1U;
    expect(readback.assess(plan).status == WindowsForeignVpnRouteStatus::Unavailable,
        "reused active LUID with a different GUID retained route authority");
}

void userspaceForeignObservationRetainsHealthyCaptureAndStillStopsTakeover()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    using Json = nlohmann::json;
    for (const bool xray : {false, true}) for (const bool excludeLan : {false, true}) {
        for (const bool takeover : {false, true}) {
            if (excludeLan && takeover) continue;
            TemporaryDirectory temporary;
            const auto material = identity();
            auto request = stageRequest(material->identity);
            auto& candidate = request.candidates.front();
            candidate.protocol = xray ? "xray_client" : "hysteria2";
            candidate.transport = xray ? CandidateTransport::TcpTls : CandidateTransport::UdpQuic;
            const auto binary = [](const std::vector<std::uint8_t>& bytes) { return Json::binary(bytes); };
            auto uuid = std::vector<std::uint8_t>(16U, 0x11U); uuid[6] = 0x41U; uuid[8] = 0x81U;
            const auto endpoint = Json::array({4U, binary({203U, 0U, 113U, 7U}), xray ? 443U : 36712U});
            const auto payload = xray
                ? Json::array({1U, endpoint, binary(uuid), binary(std::vector<std::uint8_t>(32U, 0x22U)),
                    "www.microsoft.com", binary(std::vector<std::uint8_t>(4U, 0x33U)), 1U, 1U, 1500U, excludeLan})
                : Json::array({1U, endpoint, "client@hy2", binary(std::vector<std::uint8_t>(32U, 'c')),
                    "www.microsoft.com", 2U, binary(std::vector<std::uint8_t>(32U, 0x44U)), 1500U, excludeLan});
            const SecretBytes plaintext(Json::to_cbor(payload));
            expect(validateProtocolConfiguration(candidate, plaintext).validated(), "invalid userspace route fixture");
            auto sealed = sealCredentialEnvelope(material->identity, credentialEnvelopeContext(request, candidate), plaintext);
            expect(sealed.sealed(), "unable to seal userspace route fixture");
            candidate.encryptedConfiguration = std::move(*sealed.ciphertext);
            auto stage = std::make_shared<WindowsStageProfileJournal>(temporary.path()); persist(*stage, request, true);
            auto journal = std::make_shared<WindowsWireGuardSessionJournal>(temporary.path());
            auto adapter = std::make_shared<FakeAdapter>();
            auto adapters = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{{
                xray ? ProtocolEngineKind::XrayReality : ProtocolEngineKind::Hysteria2, adapter}});
            auto probe = healthyProbe(); auto watchdog = passiveWatchdog();
            auto scope = std::make_shared<FakeNetworkScopeProvider>();
            auto diagnosticClock = std::make_shared<DiagnosticClock>();
            auto now = std::chrono::steady_clock::time_point{} + 1h;
            UserspaceForeignRouteReadback readback;
            WindowsForeignVpnRoutePlan lastPlan;
            WindowsWireGuardSession session(material, stage, journal, adapters, probe, watchdog, scope,
                {}, {}, {}, {}, {}, diagnosticClock,
                [&](const WindowsForeignVpnRoutePlan& plan) {
                    lastPlan = plan;
                    if (plan.activeInterfaceLuid == 0U) {
                        auto preflight = readback; preflight.capture(16U);
                        expect(preflight.assess(plan).status == WindowsForeignVpnRouteStatus::Clear,
                            "userspace capture preflight falsely yielded to foreign /1 routes");
                    }
                    return readback.assess(plan);
                },
                {}, [&now] { return now; });
            expect(session.recover().succeeded() && session.connect(selection(), connectKey()).succeeded() &&
                session.acknowledge(connectKey()), "userspace route fixture did not connect");
            if (excludeLan) {
                const auto expected = wireGuardLanAllowedNetworks();
                expect(lastPlan.proposedRoutes == std::vector<WireGuardIpPrefix>(expected.begin(), expected.end()),
                    "foreign route preflight changed the renderer's exclude-LAN complement");
            } else {
                expect(lastPlan.proposedRoutes.size() == 4U && std::ranges::all_of(lastPlan.proposedRoutes,
                    [](const auto& route) { return route.prefixLength == 1U; }),
                    "userspace preflight still projected fictional default routes instead of capture halves");
            }
            expect(lastPlan.activeInterfaceLuid == 0U, "preflight claimed an unpublished active interface");
            adapter->healthResult = {.engineHealthy = true, .nativeAuthenticated = true,
                .receiveRequired = false, .dnsHealthy = true, .egressProbeHealthy = true,
                .probeFresh = true, .entryLiveness = EntryLiveness::Alive};
            expect(watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
                "userspace route fixture did not establish healthy Online");
            now += 104s; diagnosticClock->ticks += 104000000000LL;
            readback.capture(7U); readback.capture(16U, takeover ? 2U : 1U);
            const auto observed = session.handleEnvironmentEvents({.networkChanged = true});
            expect(lastPlan.activeInterfaceLuid == 7U, "live userspace assessment lacked the exact active interface");
            if (takeover) {
                expect(observed.error == WindowsWireGuardSessionError::AdapterFailure &&
                    observed.adapterError == WindowsWireGuardAdapterError::ForeignVpnFullTunnel && !adapter->active(),
                    "a healthy proxy proof concealed a real more-specific foreign payload takeover");
            } else {
                expect(observed.succeeded() && adapter->active() &&
                    session.handleEnvironmentEvents({.networkChanged = true}).succeeded() && adapter->active(),
                    "foreign observation tore down healthy userspace capture after Online");
            }
            expect(session.disconnect(disconnectKey()).succeeded() && !adapter->active(),
                "foreign observation prevented explicit Stop from cleaning the userspace session");
        }
    }
}

void authenticatedEngineWithoutReceiveProofIsReady()
{
    // Hysteria2 reports its authenticated connection as the proof, with no
    // received data on its TUN yet: ready, as route and primary transport.
    ValiditySessionFixture fixture;
    fixture.connect();
    fixture.adapter->healthResult.rxObserved = false;
    fixture.adapter->healthResult.receiveRequired = false;
    expect(fixture.session->acknowledge(connectKey()), "receive-proof fixture ACK failed");
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue &&
            fixture.adapter->active() && fixture.releaseCallsSinceRestart() == 0U,
        "an authenticated engine without receive proof was held back");
    expect(fixture.session->tunnelRoute().succeeded() && fixture.session->primaryVpnTransport(),
        "an authenticated engine without receive proof hid its route");
    fixture.adapter->healthResult.receiveRequired = true;
    expect(fixture.session->primaryVpnTransport().has_value(),
        "a soft missing RX observation discarded an established owned path");
    fixture.adapter->healthResult.entryLiveness = devour::agent::EntryLiveness::Dead;
    expect(!fixture.session->primaryVpnTransport(),
        "positively classified native entry death retained the primary transport");
}

void tunnelRouteRechecksValidityAfterReadback()
{
    ValiditySessionFixture fixture;
    fixture.connect();
    fixture.onRouteRead = [&] { fixture.clock->advance(200U); };
    const auto result = fixture.session->tunnelRoute();
    const auto durable = fixture.stageJournal->load();
    expect(!result.route && result.error == LocalAgentError::ProfileExpired &&
        !fixture.adapter->active() &&
            fixture.releaseCallsSinceRestart() == 1U && durable.loaded() &&
        durable.record->validityFailure == WindowsWireGuardSessionError::ProfileExpired,
        "slow route readback exposed an expired tunnel or failed to release the global guard");
}

void establishPrimaryBinding(ValiditySessionFixture& fixture, const std::string& key = connectKey())
{
    expect(fixture.session->acknowledge(key), "primary transport connect ACK failed");
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
        "primary transport health was not established");
}

void protectionReadinessNeverWaitsForNativeHealthAndRejectsStaleSamples()
{
    ValiditySessionFixture fixture;
    fixture.connect();
    establishPrimaryBinding(fixture);
    const auto healthReads = fixture.adapter->healthCalls;
    const auto ready = fixture.session->protectionReadiness();
    expect(ready.engineAccepted && ready.nativeHandshakeFresh && ready.peerRxObserved &&
        fixture.adapter->healthCalls == healthReads, "protection timer refreshed native health instead of using exact fresh evidence");
    fixture.diagnosticClock->ticks += 3000000001LL;
    expect(!fixture.session->protectionReadiness().engineAccepted && fixture.adapter->healthCalls == healthReads,
        "stale health evidence extended the Normal blocking lease");
    std::promise<void> entered, release;
    const auto released = release.get_future().share();
    std::atomic<bool> enteredOnce{false};
    fixture.adapter->beforeHealth = [&] {
        if (!enteredOnce.exchange(true)) entered.set_value();
        released.wait();
    };
    auto health = std::async(std::launch::async, [&] { (void)fixture.session->health(); });
    const bool held = entered.get_future().wait_for(std::chrono::seconds(2)) == std::future_status::ready;
    if (!held) { release.set_value(); health.wait(); expect(false, "native health fixture did not hold the session mutex"); }
    auto timer = std::async(std::launch::async, [&] { return fixture.session->protectionReadiness(); });
    const bool immediate = timer.wait_for(std::chrono::milliseconds(100)) == std::future_status::ready;
    release.set_value(); health.get();
    const auto unavailable = timer.get();
    fixture.adapter->beforeHealth = {};
    expect(immediate && !unavailable.engineAccepted, "protection timer waited for a busy driver operation");
}

void diagnosticCaptureIsReadOnlyAndNeverRefreshesOwnerTime()
{
    using namespace devour::agent;
    ValiditySessionFixture fixture;
    auto lifetime = std::make_shared<DiagnosticLifetime>();
    const auto actor = DiagnosticActorTestFixture::make(lifetime);
    expect(!fixture.session->captureConnectionDiagnosticBinding(actor).binding, "disconnected diagnostic binding exposed");
    fixture.connect();
    expect(!fixture.session->captureConnectionDiagnosticBinding(actor).binding, "unacknowledged diagnostic binding exposed");
    establishPrimaryBinding(fixture);
    const auto healthCalls = fixture.adapter->healthCalls;
    const auto events = fixture.adapter->events.size();
    const auto journalBefore = fixture.sessionJournal->load();
    const auto profileBefore = fixture.stageJournal->load();
    const auto captured = fixture.session->captureConnectionDiagnosticBinding(actor);
    expect(captured.binding && captured.binding->interfaceLuid == 7U &&
        captured.binding->ownerObservation.observedAt == fixture.diagnosticClock->now(), "owner snapshot lost identity/time");
    fixture.diagnosticClock->ticks += 3000000000LL;
    const auto edge = fixture.session->captureConnectionDiagnosticBinding(actor);
    expect(edge.binding && edge.binding->ownerObservation.observedAt == captured.binding->ownerObservation.observedAt,
        "capture changed original observation time or rejected exact 3s edge");
    ++fixture.diagnosticClock->ticks;
    expect(!fixture.session->captureConnectionDiagnosticBinding(actor).binding, "stale owner observation passed");
    expect(fixture.adapter->healthCalls == healthCalls && fixture.adapter->events.size() == events &&
        fixture.releaseCallsSinceRestart() == 0U && fixture.routeReadCalls == 0U,
        "capture performed native health/route/control mutation");
    const auto journalAfter = fixture.sessionJournal->load();
    const auto profileAfter = fixture.stageJournal->load();
    expect(journalBefore.loaded() && journalAfter.loaded() && *journalBefore.record == *journalAfter.record &&
        profileBefore.loaded() && profileAfter.loaded() &&
        profileBefore.record->phase == profileAfter.record->phase &&
        profileBefore.record->result == profileAfter.record->result &&
        profileBefore.record->payloadDigest == profileAfter.record->payloadDigest &&
        profileBefore.record->validityFailure == profileAfter.record->validityFailure &&
        profileBefore.record->validityAnchor == profileAfter.record->validityAnchor,
        "capture checkpointed validity/journal");
    lifetime->available = false;
    expect(fixture.session->connectionDiagnosticBindingCurrent(actor, *captured.binding) == WindowsDiagnosticSessionCaptureError::OwnerMismatch,
        "dead actor retained admission");
}

void diagnosticRouteReadsOutsideLocksAndFencesOwnerGeneration()
{
    using namespace devour::agent;
    ValiditySessionFixture fixture; fixture.connect(); establishPrimaryBinding(fixture);
    const auto actor = DiagnosticActorTestFixture::make(std::make_shared<DiagnosticLifetime>());
    const auto captured = fixture.session->captureConnectionDiagnosticBinding(actor);
    expect(captured.binding.has_value(), "diagnostic snapshot missing");
    const auto calls = fixture.adapter->healthCalls;
    fixture.onRouteRead = [&] {
        // Reentrancy proves neither session lock is held over OS readback.
        expect(fixture.session->connectionDiagnosticBindingCurrent(actor, *captured.binding) == WindowsDiagnosticSessionCaptureError::None,
            "route readback held primary locks");
    };
    const auto route = fixture.session->readConnectionDiagnosticRoute(actor, *captured.binding);
    expect(route.route && route.network && route.network->interfaceIndex == 7 &&
        route.network->bindingEpoch == captured.binding->activeGeneration && fixture.adapter->healthCalls == calls &&
        fixture.releaseCallsSinceRestart() == 0U, "route23 lost binding or performed health/cleanup");
    fixture.onRouteRead = [&] { expect(fixture.session->disconnect(disconnectKey()).succeeded(), "fake disconnect failed"); };
    const auto changed = fixture.session->readConnectionDiagnosticRoute(actor, *captured.binding);
    expect(!changed.route && changed.error == WindowsDiagnosticSessionCaptureError::SessionChanged,
        "route readback exposed binding after disconnect");
}

void diagnosticExtremeClocksAreUnavailableWithoutNativeCalls()
{
    using namespace devour::agent;
    ValiditySessionFixture fixture; fixture.connect(); establishPrimaryBinding(fixture);
    const auto actor = DiagnosticActorTestFixture::make(std::make_shared<DiagnosticLifetime>());
    const auto calls = fixture.adapter->healthCalls;
    fixture.diagnosticClock->ticks = (std::numeric_limits<std::int64_t>::max)();
    expect(!fixture.session->captureConnectionDiagnosticBinding(actor).binding, "extreme future clock passed");
    fixture.diagnosticClock->ticks = (std::numeric_limits<std::int64_t>::min)();
    expect(!fixture.session->captureConnectionDiagnosticBinding(actor).binding && fixture.adapter->healthCalls == calls &&
        fixture.releaseCallsSinceRestart() == 0U, "extreme time arithmetic invoked health/mutation");
}

void primaryTransportRequiresAcknowledgedReadyManagedVpn()
{
    ValiditySessionFixture fixture;
    expect(!fixture.session->primaryVpnTransport() && fixture.routeReadCalls == 0U,
        "disconnected primary exposed transport binding");
    fixture.connect();
    expect(!fixture.session->primaryVpnTransport() && fixture.routeReadCalls == 0U,
        "unacknowledged primary exposed transport binding");
    expect(fixture.session->acknowledge(connectKey()), "primary connect ACK failed");
    expect(!fixture.session->primaryVpnTransport() && fixture.routeReadCalls == 0U,
        "pending primary health exposed transport binding");
    establishPrimaryBinding(fixture);
    const auto binding = fixture.session->primaryVpnTransport();
    expect(binding && binding->route.selection == selection() && binding->route.interfaceId == 7U &&
        binding->instanceHandle == fixture.adapter->handle && binding->generation != 0U &&
        binding->route.sourceAddresses == fixture.routeSnapshot->sourceAddresses,
        "primary binding lost exact selection, instance, generation or current source");
    fixture.routeSnapshot->sourceAddresses = {"10.7.0.3"};
    const auto changed = fixture.session->primaryVpnTransport();
    expect(changed && changed->generation == binding->generation &&
        changed->route.sourceAddresses == std::vector<std::string>{"10.7.0.3"},
        "primary getter returned cached interface evidence");

    ValiditySessionFixture alternate(true);
    alternate.connect();
    establishPrimaryBinding(alternate);
    const auto nonWireGuard = alternate.session->primaryVpnTransport();
    expect(nonWireGuard && nonWireGuard->route.selection == selection() &&
        nonWireGuard->instanceHandle == alternate.adapter->handle &&
        nonWireGuard->route.sourceAddresses == alternate.routeSnapshot->sourceAddresses &&
        alternate.adapter->active(), "non-WireGuard managed primary was not accepted as LAN parent");
}

void primaryTransportRejectsUnhealthyOrChangedReadback()
{
    for (unsigned mode = 0U; mode < 10U; ++mode) {
        ValiditySessionFixture fixture;
        fixture.connect();
        establishPrimaryBinding(fixture);
        const auto events = fixture.adapter->events.size();
        switch (mode) {
        case 0U: fixture.adapter->healthResult.nativeAuthenticated = false;
            fixture.adapter->healthResult.entryLiveness = devour::agent::EntryLiveness::Dead; break;
        case 1U: fixture.adapter->healthResult.engineHealthy = false; break;
        case 2U: ++fixture.adapter->handle; break;
        case 3U: ++fixture.adapter->interfaceLuidValue; break;
        case 4U: fixture.routeSnapshot->sourceAddresses = {"fd00::2"}; break;
        case 5U: fixture.routeSnapshot->sourceAddresses = {"127.0.0.1"}; break;
        case 6U: fixture.routeSnapshot->interfaceLuid = 8U; break;
        case 7U: fixture.onRouteRead = [&] { fixture.adapter->healthResult.engineHealthy = false; }; break;
        case 8U: fixture.onRouteRead = [] { throw std::runtime_error("synthetic readback failure"); }; break;
        case 9U: fixture.clock->advance(200U); break;
        default: break;
        }
        expect(!fixture.session->primaryVpnTransport() && fixture.adapter->events.size() == events &&
            fixture.releaseCallsSinceRestart() == 0U,
            "unhealthy, expired or mismatched primary binding escaped, or getter mutated network: " + std::to_string(mode));
    }
}

void primaryTransportExpiryDuringReadbackLeavesTeardownToPrimaryWatchdog()
{
    ValiditySessionFixture fixture;
    fixture.connect();
    establishPrimaryBinding(fixture);
    fixture.onRouteRead = [&] { fixture.clock->advance(200U); };
    expect(!fixture.session->primaryVpnTransport() && fixture.adapter->active() &&
            fixture.releaseCallsSinceRestart() == 0U,
        "expired readback exposed transport or performed primary teardown under LAN lock");
    const auto observed = fixture.stageJournal->load();
    expect(observed.loaded() && observed.record->validityFailure == WindowsWireGuardSessionError::ProfileExpired,
        "getter deferred a terminal observation until after a possible process crash");
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop &&
        !fixture.adapter->active(), "reject-only getter disabled primary expiry cleanup");
    const auto durable = fixture.stageJournal->load();
    expect(durable.loaded() && durable.record->validityFailure == WindowsWireGuardSessionError::ProfileExpired,
        "primary watchdog did not durably invalidate expired transport profile");
}

void primaryTransportGenerationDetectsReusedHandleAndFailover()
{
    ValiditySessionFixture fixture;
    fixture.connect();
    establishPrimaryBinding(fixture);
    const auto first = fixture.session->primaryVpnTransport();
    expect(first.has_value(), "initial primary transport unavailable");
    expect(fixture.session->disconnect(disconnectKey()).succeeded() &&
        fixture.session->acknowledge(disconnectKey()) && !fixture.session->primaryVpnTransport(),
        "disconnect left a usable primary transport");
    fixture.adapter->nextHandle = first->instanceHandle;
    expect(fixture.session->connect(selection(), connectKey('2')).succeeded(), "same-handle primary reconnect failed");
    establishPrimaryBinding(fixture, connectKey('2'));
    const auto replaced = fixture.session->primaryVpnTransport();
    expect(replaced && replaced->route == first->route && replaced->instanceHandle == first->instanceHandle &&
        replaced->generation != first->generation, "same-selection same-LUID same-handle reconnect reused transport identity");
    expect(fixture.session->disconnect(disconnectKey('2')).succeeded() &&
        fixture.session->acknowledge(disconnectKey('2')), "primary failover disconnect failed");
    auto next = selection();
    next.candidateId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    expect(fixture.session->connect(next, connectKey('3')).succeeded(), "primary candidate failover failed");
    establishPrimaryBinding(fixture, connectKey('3'));
    const auto failover = fixture.session->primaryVpnTransport();
    expect(failover && failover->route.selection == next && failover->generation != replaced->generation,
        "primary failover did not invalidate prior transport identity");
    fixture.adapter->disconnectError = WindowsWireGuardAdapterError::CleanupFailure;
    expect(!fixture.session->disconnect(disconnectKey('3')).succeeded() &&
        !fixture.session->primaryVpnTransport(), "cleanup-required primary remained transport eligible");
}

void primaryTransportRejectsSameThreadCallbacksWithoutRecursiveMutexUse()
{
    ValiditySessionFixture fixture;
    bool duringCreate = false;
    fixture.adapter->onCreate = [&] { duringCreate = !fixture.session->primaryVpnTransport(); };
    fixture.connect();
    establishPrimaryBinding(fixture);
    bool duringReadback = false;
    fixture.onRouteRead = [&] { duringReadback = !fixture.session->primaryVpnTransport(); };
    expect(fixture.session->primaryVpnTransport().has_value() && duringCreate && duringReadback,
        "same-thread primary callback did not reject before nonrecursive mutex acquisition");
    fixture.onRouteRead = {};
    expect(fixture.session->disconnect(disconnectKey()).succeeded() &&
        fixture.session->acknowledge(disconnectKey()), "callback fixture disconnect failed");
    bool duringRelease = false;
    fixture.onRelease = [&] { duringRelease = !fixture.session->primaryVpnTransport(); };
    expect(fixture.session->releaseProtection(releaseKey()).succeeded() && duringRelease,
        "global-release LAN callback did not fail closed on same-thread primary lock ownership");
}

void primaryTransportBusyLocksNeverWaitForPrimaryOperation()
{
    ValiditySessionFixture fixture;
    fixture.connect();
    establishPrimaryBinding(fixture);
    std::mutex gate;
    std::condition_variable condition;
    bool entered = false;
    bool release = false;
    bool getterDone = false;
    bool getterUnavailable = false;
    fixture.onRouteRead = [&] {
        std::unique_lock lock(gate);
        entered = true;
        condition.notify_all();
        condition.wait(lock, [&] { return release; });
    };
    std::thread holder([&] { (void)fixture.session->tunnelRoute(); });
    {
        std::unique_lock lock(gate);
        if (!condition.wait_for(lock, std::chrono::seconds(2), [&] { return entered; })) {
            release = true;
            condition.notify_all();
            lock.unlock();
            holder.join();
            throw std::runtime_error("primary lock holder did not enter readback");
        }
    }
    std::thread reader([&] {
        bool busy = false;
        const bool unavailable = !fixture.session->primaryVpnTransport(&busy) && busy;
        std::scoped_lock lock(gate);
        getterUnavailable = unavailable;
        getterDone = true;
        condition.notify_all();
    });
    bool returnedWhileBusy = false;
    {
        std::unique_lock lock(gate);
        returnedWhileBusy = condition.wait_for(lock, std::chrono::seconds(2), [&] { return getterDone; });
        release = true;
        condition.notify_all();
    }
    reader.join();
    holder.join();
    fixture.onRouteRead = {};
    expect(returnedWhileBusy && getterUnavailable && fixture.adapter->active() &&
            fixture.releaseCallsSinceRestart() == 0U,
        "LAN primary getter waited for a busy lifecycle/state lock or changed network state");
}

class FaultingValidityStageJournal final : public devour::agent::IStageProfileJournal {
public:
    explicit FaultingValidityStageJournal(std::shared_ptr<WindowsStageProfileJournal> inner)
        : inner_(std::move(inner)) {}
    devour::agent::StageProfileJournalLoad load() override
    {
        auto result = inner_->load();
        if (result.loaded() && onLoad) onLoad(*result.record);
        return result;
    }
    StageProfileJournalError prepare(const std::string& key,
        const devour::agent::LocalAgentPayloadDigest& digest,
        const StageProfileRequest& request) override { return inner_->prepare(key, digest, request); }
    StageProfileJournalError markApplied(const std::string& key,
        const devour::agent::LocalAgentPayloadDigest& digest,
        const LocalAgentError result) override { return inner_->markApplied(key, digest, result); }
    StageProfileJournalError markAcknowledged(const std::string& key,
        const devour::agent::LocalAgentPayloadDigest& digest) override
    { return inner_->markAcknowledged(key, digest); }
    StageProfileJournalError invalidateValidity(
        const devour::agent::LocalAgentSessionSelection& selected,
        const devour::agent::LocalAgentSessionError failure) override
    {
        return failInvalidation ? StageProfileJournalError::StorageFailure
                                : inner_->invalidateValidity(selected, failure);
    }
    StageProfileJournalError checkpointValidity(
        const devour::agent::LocalAgentSessionSelection& selected,
        const ProfileValidityClockSample& checkpoint) override
    {
        ++checkpointCalls;
        return failCheckpoint ? StageProfileJournalError::StorageFailure
                              : inner_->checkpointValidity(selected, checkpoint);
    }
    std::size_t checkpointCalls{0U};
    bool failInvalidation{false};
    bool failCheckpoint{false};
    std::function<void(devour::agent::StageProfileJournalRecord&)> onLoad;
private:
    std::shared_ptr<WindowsStageProfileJournal> inner_;
};

void expiredProfileCannotReachCredentialOrAdapter()
{
    ValiditySessionFixture fixture;
    fixture.clock->advance(100U);
    expect(fixture.session->connect(selection(), connectKey()).error ==
            WindowsWireGuardSessionError::ProfileExpired &&
        fixture.adapter->receivedPlaintextBytes == 0U &&
        !fixture.adapter->active() && fixture.watchdog->armCalls == 0U,
        "expired stage reached credential decryption or adapter activation");
}

void healthyTunnelRetainsPrivilegedValidityWatchdog()
{
    ValiditySessionFixture fixture;
    fixture.connect();
    expect(fixture.session->acknowledge(connectKey()), "connect acknowledgement failed");
    expect(fixture.watchdog->evaluate(false) ==
            WindowsWireGuardConnectWatchdogDecision::Continue,
        "complete health retired the signed validity watchdog");
    fixture.clock->advance(100U);
    expect(fixture.watchdog->evaluate(true) ==
            WindowsWireGuardConnectWatchdogDecision::Continue &&
        fixture.adapter->active(),
        "healthy continuation incorrectly reused the new-connection deadline");
    fixture.clock->advance(100U);
    expect(fixture.watchdog->evaluate(true) ==
            WindowsWireGuardConnectWatchdogDecision::Stop &&
        !fixture.adapter->active(),
        "hard signed deadline did not destroy the tunnel without GUI polling");
    const auto durable = fixture.sessionJournal->load();
    expect(durable.loaded() &&
        durable.record->result == WindowsWireGuardSessionError::ProfileExpired &&
        durable.record->state == WindowsWireGuardConnectionState::Disconnected &&
        durable.record->phase ==
            devour::agent::WindowsWireGuardSessionJournalPhase::Acknowledged,
        "hard expiry did not preserve the acknowledged terminal outcome");
}

void onlineDefaultRouteLossBecomesVisibleFailureOnTheNextNativePoll()
{
    using namespace devour::agent;
    for (const bool cleanupFails : {false, true}) {
        ValiditySessionFixture fixture;
        fixture.connect();
        expect(fixture.session->acknowledge(connectKey()), "route-loss watchdog Connect ACK");
        bool activeDefaultRoutePresent = true;
        // This boundary is deliberately a native-adapter health bridge. The
        // IP Helper suite removes actual fake route rows through production
        // Policy; the NtAdapter suite checks its hardFailure projection. Here
        // the real established-session watchdog consumes that typed result.
        fixture.adapter->beforeHealth = [&] {
            fixture.adapter->healthResult.engineHealthy = activeDefaultRoutePresent;
            fixture.adapter->healthResult.hardFailure = !activeDefaultRoutePresent;
        };
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue &&
            fixture.session->status().state == WindowsWireGuardConnectionState::Connected,
            "route-loss watchdog did not establish native Online");
        const auto healthyPolls = fixture.adapter->healthCalls;
        activeDefaultRoutePresent = false;
        if (cleanupFails) fixture.adapter->disconnectError = WindowsWireGuardAdapterError::CleanupFailure;
        fixture.diagnosticClock->ticks += 2'000'000'000LL;
        // Peer authentication/RX remain healthy. Missing native routing must
        // end the visible session instead of waiting for the 30 s grace or a
        // UI health command while cached native readiness still looks good.
        expect(fixture.adapter->healthResult.nativeAuthenticated && fixture.adapter->healthResult.rxObserved &&
            fixture.watchdog->evaluate(false) == (cleanupFails ? WindowsWireGuardConnectWatchdogDecision::Continue
                : WindowsWireGuardConnectWatchdogDecision::Stop) &&
            fixture.adapter->healthCalls > healthyPolls,
            "established session hid missing default-route hardFailure behind cached peer authentication");
        const auto status = fixture.session->status();
        const auto durable = fixture.sessionJournal->load();
        const auto error = cleanupFails ? WindowsWireGuardSessionError::CleanupFailure
            : WindowsWireGuardSessionError::HealthUnavailable;
        const auto state = cleanupFails ? WindowsWireGuardConnectionState::CleanupRequired
            : WindowsWireGuardConnectionState::Disconnected;
        expect(status.result.error == error && status.state == state && durable.loaded() &&
            durable.record->result == error && durable.record->state == state &&
            !fixture.session->protectionReadiness().engineAccepted && fixture.adapter->active() == cleanupFails,
            "route-loss watchdog left Online readiness or lost the durable visible failure/cleanup debt");
    }
}

void onlineTunnelSurvivesBriefUnavailableUnderlay()
{
    using namespace devour::agent;
    for (const bool awg : {false, true}) {
        ValiditySessionFixture fixture(false, awg, false);
        auto scope = std::make_shared<FakeNetworkScopeProvider>();
        fixture.networkScope = scope;
        fixture.restart();
        fixture.connect();
        expect(fixture.session->acknowledge(connectKey()) &&
            fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
            "unavailable-underlay fixture did not establish the tunnel");
        scope->result = {.status = NetworkScopeStatus::Unavailable};
        expect(fixture.session->handleEnvironmentEvents({.networkChanged = true, .resumed = true}).succeeded() &&
            fixture.adapter->active(), "Wi-Fi unavailable after resume retired an established entry immediately");
        fixture.diagnosticClock->ticks += 3'000'000'000LL;
        scope->result = {.status = NetworkScopeStatus::Available, .scopeId = std::string(64U, 'a')};
        expect(fixture.session->handleEnvironmentEvents({.networkChanged = true}).succeeded() && fixture.adapter->active(),
            "return to the exact original Wi-Fi scope discarded the owned tunnel");
        scope->result = {.status = NetworkScopeStatus::Unavailable};
        expect(fixture.session->handleEnvironmentEvents({.networkChanged = true}).succeeded(),
            "a new outage inherited a previous underlay deadline");
        fixture.diagnosticClock->ticks += 19'000'000'000LL;
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue &&
            fixture.adapter->active(), "an underlay timeout retired the tunnel before its grace elapsed");
        fixture.diagnosticClock->ticks += 1'000'000'000LL;
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop &&
            fixture.session->protectionPayloadRetired(), "sustained underlay loss needed another OS event to retire its route");
    }
}

void onlineTunnelSurvivesRecoveredUnderlayWithNewScope()
{
    using namespace devour::agent;
    for (const bool awg : {false, true}) {
        ValiditySessionFixture fixture(false, awg, false);
        auto scope = std::make_shared<FakeNetworkScopeProvider>();
        fixture.networkScope = scope;
        fixture.restart();
        fixture.connect();
        auto& health = fixture.adapter->healthResult;
        health.counterIdentity.provenance = awg ? devour::traffic::TrafficCounterProvenance::AmneziaWireGuardPeer
            : devour::traffic::TrafficCounterProvenance::WireGuardPeer;
        health.counterIdentity.epoch.front() = 1U;
        health.peerHandshakeTimestamp = 42U;
        health.rxBytes = 512U;
        expect(fixture.session->acknowledge(connectKey()) &&
            fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
            "roaming-underlay fixture did not establish the tunnel");
        scope->result = {.status = NetworkScopeStatus::Unavailable};
        expect(fixture.session->handleEnvironmentEvents({.networkChanged = true}).succeeded(),
            "roam did not enter the unavailable-underlay window");
        fixture.diagnosticClock->ticks += 3'000'000'000LL;
        scope->result = {.status = NetworkScopeStatus::Available, .scopeId = std::string(64U, 'b')};
        expect(fixture.session->handleEnvironmentEvents({.networkChanged = true}).succeeded() && fixture.adapter->active(),
            "a new Wi-Fi scope retired the tunnel before the existing grace deadline");
        fixture.diagnosticClock->ticks += 16'750'000'000LL;
        ++health.rxBytes;
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
            "the exact peer could not record receive progress on the recovered underlay");
        fixture.diagnosticClock->ticks += 250'000'000LL;
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue && fixture.adapter->active(),
            "the deadline discarded peer receive recorded by the preceding watchdog sample");
        expect(fixture.session->handleEnvironmentEvents({.networkChanged = true}).succeeded() && fixture.adapter->active(),
            "the recovered tunnel did not keep its new network scope");

        scope->result = {.status = NetworkScopeStatus::Unavailable};
        expect(fixture.session->handleEnvironmentEvents({.networkChanged = true}).succeeded(),
            "a later underlay loss did not enter its own window");
        fixture.diagnosticClock->ticks += 3'000'000'000LL;
        scope->result = {.status = NetworkScopeStatus::Available, .scopeId = std::string(64U, 'c')};
        expect(fixture.session->handleEnvironmentEvents({.networkChanged = true}).succeeded(),
            "the next network scope cut its original window short");
        fixture.diagnosticClock->ticks += 17'000'000'000LL;
        health.engineHealthy = false;
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop &&
            fixture.session->protectionPayloadRetired(), "a new scope concealed native loss at the original deadline");
    }
}

void onlineTunnelConfirmsUncertainNativeReadback()
{
    using namespace devour::agent;
    ValiditySessionFixture fixture(false, true, false);
    fixture.connect();
    expect(fixture.session->acknowledge(connectKey()) &&
        fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
        "native readback fixture did not establish AWG");
    const auto healthy = fixture.adapter->healthResult;
    const auto poll = [&] {
        fixture.diagnosticClock->ticks += 2'000'000'000LL;
        return fixture.watchdog->evaluate(false);
    };
    const WindowsWireGuardAdapterHealth unavailable{.hardFailure = true,
        .error = WindowsWireGuardAdapterError::ObservationFailure, .peerStatisticsAvailable = false};
    fixture.adapter->healthResult = unavailable;
    const auto first = poll();
    const auto transient = fixture.session->health();
    expect(first == WindowsWireGuardConnectWatchdogDecision::Continue && fixture.adapter->active() &&
        transient.snapshot && !transient.snapshot->hardFailure,
        "a single uncertain AWG native observation retired the engine or published a hard GUI failure");
    fixture.adapter->healthResult = healthy;
    expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue && fixture.adapter->active(),
        "AWG did not recover from an isolated readback delay");
    fixture.adapter->healthResult = unavailable;
    expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue &&
        poll() == WindowsWireGuardConnectWatchdogDecision::Continue,
        "the recovered native observation did not clear the prior failure");
    expect(poll() == WindowsWireGuardConnectWatchdogDecision::Stop && fixture.session->protectionPayloadRetired(),
        "a confirmed, persistent native observation failure outlived its bounded grace");
}

void idleTunnelSurvivesRecoveredUnderlay()
{
    using namespace devour::agent;
    for (const auto engine : {ProtocolEngineKind::WireGuard, ProtocolEngineKind::AmneziaWireGuard,
             ProtocolEngineKind::Hysteria2, ProtocolEngineKind::XrayReality}) {
        const bool hy2 = engine == ProtocolEngineKind::Hysteria2;
        const bool awg = engine == ProtocolEngineKind::AmneziaWireGuard;
        const bool xray = engine == ProtocolEngineKind::XrayReality;
        ValiditySessionFixture fixture(hy2, awg, false, false, xray);
        const auto scope = std::make_shared<FakeNetworkScopeProvider>();
        fixture.networkScope = scope;
        fixture.restart();
        fixture.connect();
        auto& health = fixture.adapter->healthResult;
        if (hy2 || xray) {
            health.entryLiveness = EntryLiveness::Alive;
            health.receiveRequired = false;
            health.tracksVpnOutboundLiveness = xray;
        } else {
            health.counterIdentity.provenance = awg ? devour::traffic::TrafficCounterProvenance::AmneziaWireGuardPeer
                : devour::traffic::TrafficCounterProvenance::WireGuardPeer;
            health.counterIdentity.epoch.front() = 1U;
            health.peerHandshakeTimestamp = 42U;
            health.rxBytes = 512U;
        }
        expect(fixture.session->acknowledge(connectKey()) &&
            fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
            "idle roaming fixture did not establish the tunnel");
        fixture.diagnosticClock->ticks += 181'000'000'000LL;
        if (!hy2 && !xray) health.nativeAuthenticated = false;
        scope->result = {.status = NetworkScopeStatus::Unavailable};
        expect(fixture.session->handleEnvironmentEvents({.networkChanged = true}).succeeded(),
            "idle roam did not enter the unavailable-underlay window");
        fixture.diagnosticClock->ticks += 11'000'000'000LL;
        if (hy2) {
            health.entryLiveness = EntryLiveness::Dead;
            health.nativeAuthenticated = false;
            expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
                "the QUIC loss preempted the original underlay recovery window");
            health.entryLiveness = EntryLiveness::Alive;
            health.nativeAuthenticated = true;
        }
        scope->result = {.status = NetworkScopeStatus::Available, .scopeId = std::string(64U, 'b')};
        expect(fixture.session->handleEnvironmentEvents({.networkChanged = true}).succeeded(),
            "idle roam discarded its grace when the new network appeared");
        fixture.diagnosticClock->ticks += 9'000'000'000LL;
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue &&
            fixture.adapter->active(), "the recovered underlay required traffic from an idle tunnel");
        expect(fixture.session->handleEnvironmentEvents({.networkChanged = true}).succeeded() &&
            fixture.adapter->active(), "the idle tunnel did not adopt its recovered scope");
        scope->result = {.status = NetworkScopeStatus::Unavailable};
        expect(fixture.session->handleEnvironmentEvents({.networkChanged = true}).succeeded(),
            "a later underlay loss did not start a fresh grace period");
        fixture.diagnosticClock->ticks += 20'000'000'000LL;
        if (hy2 || xray) {
            expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
                "unavailable scope overrode positive native userspace liveness");
            fixture.diagnosticClock->ticks += 2'000'000'000LL;
            health.entryLiveness = EntryLiveness::Unknown;
        }
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop &&
            fixture.session->protectionPayloadRetired(), "sustained underlay loss retained a silent entry");
    }
}

void slowPeerWithIntermittentEgressSurvivesTimeouts()
{
    using namespace devour::agent;
    ValiditySessionFixture fixture(false, false, false);
    fixture.connect();
    auto& native = fixture.adapter->healthResult;
    native.counterIdentity.provenance = devour::traffic::TrafficCounterProvenance::WireGuardPeer;
    native.counterIdentity.epoch.front() = 1U;
    native.peerHandshakeTimestamp = 42U;
    native.rxBytes = 512U;
    expect(fixture.session->health().succeeded(), "egress timeout fixture did not establish native health");
    for (std::uint64_t cycle = 2U; cycle < 26U; ++cycle) {
        fixture.diagnosticClock->ticks += 2'000'000'000LL;
        ++native.rxBytes;
        const bool succeeded = cycle % 8U == 1U;
        fixture.probe->snapshot = {.ready = true, .dnsHealthy = succeeded, .egressHealthy = succeeded,
            .sequence = cycle, .consecutiveFailures = succeeded ? 0U : 2U};
        const auto sample = fixture.session->health();
        expect(sample.snapshot && sample.snapshot->engineHealthy && !sample.snapshot->hardFailure &&
            sample.adapterErrorCode.empty(), "probe timeouts between successful checks triggered recovery");
    }
}

void sustainedBoundEgressLossRemainsActionableWithPeerRx()
{
    using namespace devour::agent;
    ValiditySessionFixture fixture(false, false, false);
    fixture.connect();
    auto& native = fixture.adapter->healthResult;
    native.counterIdentity.provenance = devour::traffic::TrafficCounterProvenance::WireGuardPeer;
    native.counterIdentity.epoch.front() = 1U;
    native.peerHandshakeTimestamp = 42U;
    native.rxBytes = 512U;
    expect(fixture.session->health().succeeded(), "directional loss fixture did not establish native health");
    for (std::uint64_t cycle = 2U; cycle < 12U; ++cycle) {
        fixture.diagnosticClock->ticks += 2'000'000'000LL;
        native.rxBytes += 92U;
        native.txBytes += 148U;
        const bool sustained = cycle >= 10U;
        fixture.probe->snapshot = {.ready = true, .dnsHealthy = true, .sequence = cycle,
            .consecutiveFailures = 2U, .sustainedFailure = sustained};
        const auto sample = fixture.session->health();
        expect(sample.snapshot && sample.snapshot->engineHealthy && !sample.snapshot->hardFailure &&
            (sample.adapterErrorCode == "egress_probe_failed") == sustained,
            "native peer traffic overrode a sustained bound HTTPS loss or a brief timeout triggered recovery");
    }
}

void liveEntryWithBrokenExit(const devour::agent::ProtocolEngineKind engine, const bool tracksOutbound = false)
{
    using namespace devour::agent;
    const bool hy2 = engine == ProtocolEngineKind::Hysteria2;
    const bool awg = engine == ProtocolEngineKind::AmneziaWireGuard;
    const bool xray = engine == ProtocolEngineKind::XrayReality;
    ValiditySessionFixture fixture(hy2, awg, false, false, xray);
    fixture.connect();
    auto& native = fixture.adapter->healthResult;
    if (hy2 || xray) {
        native.entryLiveness = hy2 || tracksOutbound ? EntryLiveness::Alive : EntryLiveness::Unknown;
        native.receiveRequired = false;
        native.peerStatisticsAvailable = false;
        native.tracksVpnOutboundLiveness = tracksOutbound;
    } else {
        native.counterIdentity.provenance = awg ? devour::traffic::TrafficCounterProvenance::AmneziaWireGuardPeer
            : devour::traffic::TrafficCounterProvenance::WireGuardPeer;
        native.counterIdentity.epoch.front() = 1U;
        native.peerHandshakeTimestamp = 42U;
    }
    native.rxBytes = 512U;
    std::uint64_t sequence = 0U;
    const auto sample = [&](const bool succeeds, const bool sustained, const bool failoverExpected) {
        fixture.diagnosticClock->ticks += 2'000'000'000LL;
        if (!hy2 && !tracksOutbound) native.rxBytes += 92U;
        fixture.probe->snapshot = {.ready = true, .dnsHealthy = succeeds, .egressHealthy = succeeds,
            .sequence = ++sequence, .consecutiveFailures = succeeds ? 0U : 2U,
            .sustainedFailure = sustained};
        const auto result = fixture.session->health();
        expect(result.snapshot && result.snapshot->engineHealthy && !result.snapshot->hardFailure &&
            (!succeeds || result.snapshot->probeFresh), "the live entry or successful HTTPS check was lost");
        expect((result.adapterErrorCode == "egress_probe_failed") == failoverExpected,
            failoverExpected ? "the live entry masked the sustained exit outage with bound DNS down"
                : "a slow, intermittently successful link started failover");
    };
    sample(true, false, false);
    for (int window = 0; window < 3; ++window) {
        for (int cycle = 0; cycle < 7; ++cycle) sample(false, false, false);
        sample(true, false, false);
    }
    // Eight two-second gaps between the first and ninth consecutive failures.
    for (int cycle = 0; cycle < 8; ++cycle) sample(false, false, false);
    sample(false, true, true);
    sample(true, false, false);
}

void headlessWatchdogRetiresAnExactPeerWithSustainedDemandAndNoRx()
{
    using namespace devour::agent;
    for (const bool awg : {false, true}) {
        ValiditySessionFixture fixture(false, awg, false);
        fixture.connect();
        expect(fixture.session->acknowledge(connectKey()), "peer watchdog Connect ACK");
        auto& health = fixture.adapter->healthResult;
        health.counterIdentity.provenance = awg
            ? devour::traffic::TrafficCounterProvenance::AmneziaWireGuardPeer
            : devour::traffic::TrafficCounterProvenance::WireGuardPeer;
        health.counterIdentity.epoch.front() = 1U;
        health.rxBytes = 512U;
        health.handshakeAgeBucket = 2U;
        health.peerHandshakeTimestamp = 42U;
        const auto poll = [&] {
            fixture.diagnosticClock->ticks += 2'000'000'000LL;
            return fixture.watchdog->evaluate(false);
        };
        expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue,
            "peer watchdog did not establish the tunnel");
        health.nativeAuthenticated = false;
        health.handshakeAgeBucket = 3U;
        for (int sample = 0; sample < 31; ++sample) {
            expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue,
                "an idle stale peer was treated as dead");
        }
        for (int sample = 0; sample < 29; ++sample) {
            health.txBytes += 1024U;
            expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue,
                "short-lived peer demand was treated as a stall");
        }
        health.peerStatisticsAvailable = false;
        expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue,
            "an unknown statistics sample was treated as a stall");
        health.peerStatisticsAvailable = true;
        expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue,
            "the first real sample after a gap inherited old demand");
        for (int sample = 0; sample < 29; ++sample) {
            health.txBytes += 1024U;
            ++health.rxBytes;
            expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue,
                "an aging handshake masked continuing authenticated receive progress");
        }
        for (int sample = 0; sample < 29; ++sample) {
            health.txBytes += 1024U;
            expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue,
                "the stall window inherited the preceding receive progress");
        }
        health.nativeAuthenticated = true;
        health.handshakeAgeBucket = 2U;
        ++health.peerHandshakeTimestamp;
        health.txBytes += 1024U;
        expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue,
            "a newly completed handshake did not clear the stall window");
        for (int sample = 0; sample < 29; ++sample) {
            health.txBytes += 1024U;
            expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue,
                "demand before the new handshake carried over");
        }
        health.txBytes += 1024U;
        expect(poll() == WindowsWireGuardConnectWatchdogDecision::Stop && !fixture.adapter->active(),
            "the headless watchdog retained a stale peer despite sustained demand and no RX");
        const auto durable = fixture.sessionJournal->load();
        expect(durable.loaded() && durable.record->result == WindowsWireGuardSessionError::HealthUnavailable &&
            fixture.session->protectionPayloadRetired() && !fixture.session->protectionReadiness().engineAccepted,
            "peer loss did not publish the same retirement as a native failure");
    }
}

void headlessWatchdogRetiresAnExactPeerWithSparseDemand()
{
    using namespace devour::agent;
    for (const bool awg : {false, true}) {
        ValiditySessionFixture fixture(false, awg, false);
        fixture.connect();
        expect(fixture.session->acknowledge(connectKey()), "sparse peer watchdog Connect ACK");
        auto& health = fixture.adapter->healthResult;
        health.counterIdentity.provenance = awg
            ? devour::traffic::TrafficCounterProvenance::AmneziaWireGuardPeer
            : devour::traffic::TrafficCounterProvenance::WireGuardPeer;
        health.counterIdentity.epoch.front() = 1U;
        health.rxBytes = 512U;
        health.handshakeAgeBucket = 2U;
        health.peerHandshakeTimestamp = 42U;
        const auto poll = [&] {
            fixture.diagnosticClock->ticks += 2'000'000'000LL;
            return fixture.watchdog->evaluate(false);
        };
        expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue,
            "sparse peer watchdog did not establish the tunnel");
        health.nativeAuthenticated = false;
        health.handshakeAgeBucket = 3U;
        for (int sample = 1; sample <= 184; ++sample) {
            if (sample % 8 == 0) {
                health.txBytes += 48U;
                ++health.rxBytes;
            }
            expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue,
                "the handshake age rule retired an entry still returning traffic");
        }
        for (int sample = 1; sample < 30; ++sample) {
            if (sample == 3) health.txBytes += 48U;
            health.peerStatisticsAvailable = sample != 4;
            expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue,
                "sparse demand inherited evidence from before proven receive progress");
        }
        expect(poll() == WindowsWireGuardConnectWatchdogDecision::Stop &&
            fixture.session->protectionPayloadRetired(),
            "a dead peer with sparse small sends survived a 180-second handshake age plus 60 seconds without RX");
    }
}

void headlessWatchdogRetriesDeadPeerRetirementCleanup()
{
    using namespace devour::agent;
    ValiditySessionFixture fixture(false, false, false);
    fixture.connect();
    expect(fixture.session->acknowledge(connectKey()), "retirement cleanup watchdog Connect ACK");
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
        "retirement cleanup watchdog did not establish the tunnel");
    fixture.diagnosticClock->ticks += 2'000'000'000LL;
    fixture.adapter->healthResult.entryLiveness = EntryLiveness::Dead;
    fixture.adapter->disconnectError = WindowsWireGuardAdapterError::CleanupFailure;
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue &&
        !fixture.session->protectionPayloadRetired() && fixture.adapter->active() &&
        fixture.session->status().state == WindowsWireGuardConnectionState::CleanupRequired &&
        fixture.releaseCalls == fixture.releaseBaseline,
        "transient destroy failure discarded the cleanup watchdog or released protection prematurely");
    fixture.adapter->disconnectError = WindowsWireGuardAdapterError::None;
    fixture.adapter->healthResult.entryLiveness = EntryLiveness::Alive;
    expect(fixture.session->handleEnvironmentEvents({.networkChanged = true}).error ==
            WindowsWireGuardSessionError::CleanupFailure && fixture.adapter->active(),
        "an unrelated network event stole the retry for the exact retiring role");
    fixture.diagnosticClock->ticks += 2'000'000'000LL;
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop &&
        fixture.session->protectionPayloadRetired() && !fixture.adapter->active() &&
        fixture.session->status().result.error == WindowsWireGuardSessionError::HealthUnavailable &&
        fixture.releaseCalls == fixture.releaseBaseline + 1U,
        "the watchdog did not finish exact retirement or publish the terminal result after cleanup recovered");
}

void firstSendAfterIdleAllowsPeerRekey()
{
    using namespace devour::agent;
    for (const bool awg : {false, true}) {
        ValiditySessionFixture fixture(false, awg, false);
        fixture.connect();
        auto& health = fixture.adapter->healthResult;
        health.counterIdentity.provenance = awg ? devour::traffic::TrafficCounterProvenance::AmneziaWireGuardPeer
            : devour::traffic::TrafficCounterProvenance::WireGuardPeer;
        health.counterIdentity.epoch.front() = 1U;
        health.peerHandshakeTimestamp = 42U;
        health.rxBytes = 512U;
        expect(fixture.session->acknowledge(connectKey()) &&
            fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
            "idle rekey fixture did not establish the tunnel");
        fixture.diagnosticClock->ticks += 182'000'000'000LL;
        health.nativeAuthenticated = false;
        health.handshakeAgeBucket = 3U;
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
            "an established idle tunnel was treated as dead");
        ++health.txBytes;
        fixture.diagnosticClock->ticks += 2'000'000'000LL;
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue &&
            fixture.adapter->active(), "the first send after idle retired the peer before its handshake reply");
        ++health.peerHandshakeTimestamp;
        ++health.rxBytes;
        health.nativeAuthenticated = true;
        health.handshakeAgeBucket = 2U;
        fixture.diagnosticClock->ticks += 2'000'000'000LL;
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue &&
            fixture.adapter->active(), "the first post-idle rekey could not finish");
        fixture.diagnosticClock->ticks += 182'000'000'000LL;
        health.nativeAuthenticated = false;
        health.handshakeAgeBucket = 3U;
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
            "the successful rekey left outstanding demand armed across the next idle period");
        ++health.txBytes;
        fixture.diagnosticClock->ticks += 2'000'000'000LL;
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
            "a later first send inherited the preceding handshake's demand");
        ++health.rxBytes;
        fixture.diagnosticClock->ticks += 20'000'000'000LL;
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
            "authenticated receive could not cancel outstanding demand without a new handshake");
        fixture.diagnosticClock->ticks += 182'000'000'000LL;
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
            "resolved demand remained armed while the tunnel idled");
        ++health.txBytes;
        fixture.diagnosticClock->ticks += 2'000'000'000LL;
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
            "the next new send did not receive its own response window");
        fixture.diagnosticClock->ticks += 60'000'000'000LL;
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop &&
            fixture.session->protectionPayloadRetired(), "an unanswered rekey held the dead path indefinitely");
    }
}

void headlessWatchdogRetiresUserspaceAfterConfirmedUnansweredEntry()
{
    using namespace devour::agent;
    for (const auto mode : {0, 1, 2}) {
        const bool xray = mode != 0;
        const bool trackedOutbound = mode == 1;
        TemporaryDirectory temporary;
        const auto material = identity();
        auto staged = stageRequest(material->identity, false, false, 12U);
        auto& candidate = staged.candidates.front();
        candidate.protocol = xray ? "xray_client" : "hysteria2";
        candidate.transport = xray ? CandidateTransport::TcpTls : CandidateTransport::UdpQuic;
        auto sealed = sealCredentialEnvelope(material->identity,
            credentialEnvelopeContext(staged, candidate), wireGuardPlaintext(1U));
        expect(sealed.sealed(), "unable to seal the fake userspace entry");
        candidate.encryptedConfiguration = std::move(*sealed.ciphertext);
        auto stage = std::make_shared<WindowsStageProfileJournal>(temporary.path());
        persist(*stage, staged, true);
        const auto adapter = std::make_shared<FakeAdapter>();
        const auto adapters = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{{
            xray ? ProtocolEngineKind::XrayReality : ProtocolEngineKind::Hysteria2, adapter}});
        const auto probe = healthyProbe();
        const auto watchdog = passiveWatchdog();
        const auto clock = std::make_shared<DiagnosticClock>();
        std::size_t releasedOpenGuard = 0U;
        WindowsWireGuardSession session(material, stage,
            std::make_shared<WindowsWireGuardSessionJournal>(temporary.path()), adapters, probe,
            watchdog, {}, {}, [&] { ++releasedOpenGuard; return true; }, {}, {}, {}, clock);
        expect(session.recover().succeeded() && session.connect(selection(), connectKey()).succeeded() &&
            session.acknowledge(connectKey()), "userspace watchdog fixture failed to connect");
        auto& health = adapter->healthResult;
        health = {.engineHealthy = true, .nativeAuthenticated = true, .receiveRequired = false,
            .entryLiveness = EntryLiveness::Alive, .tracksVpnOutboundLiveness = trackedOutbound};
        const auto poll = [&] {
            clock->ticks += 2'000'000'000LL;
            return watchdog->evaluate(false);
        };
        expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue,
            "userspace watchdog did not establish the tunnel");
        const auto initialGuardReleases = releasedOpenGuard;
        probe->snapshot = {.ready = true, .sequence = 2U, .consecutiveFailures = 2U};
        health.confirmedEgressFailure = true;
        expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue,
            "a generic diagnostic failure retired the userspace entry");
        health.entryProbeUnanswered = true;
        ++health.rxBytes;
        expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue && adapter->active(),
            "an unanswered entry probe overrode current receive progress");
        expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue && adapter->active(),
            "an unanswered entry probe overrode recent receive progress");
        for (int sample = 0; sample < 16; ++sample) {
            expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue && adapter->active(),
                "failed private probes alone tore down a userspace entry with positive native liveness");
        }
        health.entryLiveness = EntryLiveness::Unknown;
        if (trackedOutbound) {
            // Direct traffic returns through the same Xray TUN. Only the
            // authenticated VPN stream signal can attribute this RX.
            ++health.rxBytes;
        } else if (xray) {
            ++health.rxBytes;
            expect(poll() == WindowsWireGuardConnectWatchdogDecision::Continue && adapter->active(),
                "private silence alone retired a capture engine while its TUN received traffic");
            expect(session.health().adapterErrorCode.empty(),
                "private silence displaced a capture engine with current TUN traffic");
            clock->ticks += 30'000'000'000LL;
        }
        expect(poll() == WindowsWireGuardConnectWatchdogDecision::Stop && !adapter->active() &&
            session.protectionPayloadRetired() &&
            releasedOpenGuard == initialGuardReleases + 1U &&
            session.status().result.error == WindowsWireGuardSessionError::HealthUnavailable,
            "the headless watchdog retained an entry after confirmed unanswered native demand");
    }
}

void onlineNativePollingIsSlowerWithoutDelayingSignedExpiry()
{
    using namespace std::chrono_literals;
    using namespace devour::agent;
    expect(WireGuardConnectWatchdogPollInterval == 250ms && WireGuardOnlineNativePollInterval == 2s,
        "connect or Online native polling interval changed");
    ValiditySessionFixture fixture;
    fixture.connect();
    // Connecting has no cache throttle, even when repeated timer callbacks
    // observe the same monotonic instant.
    fixture.adapter->healthResult.nativeAuthenticated = false;
    const auto connectingCalls = fixture.adapter->healthCalls;
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue &&
        fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue &&
        fixture.adapter->healthCalls == connectingCalls + 2U,
        "connecting native health was throttled by the Online interval");
    fixture.adapter->healthResult.nativeAuthenticated = true;
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
        "ready native connection did not reach Online");
    const auto onlineCalls = fixture.adapter->healthCalls;
    for (std::int64_t elapsed = 250000000LL; elapsed <= 1750000000LL; elapsed += 250000000LL) {
        fixture.diagnosticClock->ticks = 12000000000LL + elapsed;
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue &&
            fixture.adapter->healthCalls == onlineCalls,
            "Online timer repeated native/IP Helper polling before two seconds");
    }
    fixture.diagnosticClock->ticks = 14000000000LL;
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue &&
        fixture.adapter->healthCalls == onlineCalls + 1U &&
        fixture.session->protectionReadiness().engineAccepted,
        "Online native polling missed its interval or left stale protection evidence");
    // The lease clock can reach its signed deadline before the next native
    // poll. That callback must still terminate the live tunnel immediately.
    fixture.clock->advance(200U);
    fixture.diagnosticClock->ticks += 250000000LL;
    const auto expired = fixture.watchdog->evaluate(false);
    const auto durable = fixture.sessionJournal->load();
    expect(expired == WindowsWireGuardConnectWatchdogDecision::Stop &&
        !fixture.adapter->active() && durable.loaded() &&
        durable.record->result == WindowsWireGuardSessionError::ProfileExpired,
        "Online native throttling delayed signed expiry enforcement");
}

void skippedSplitVpnProbeCannotEstablishHy2OrTriggerOnlineFailover()
{
    ValiditySessionFixture fixture(true);
    fixture.connect();
    fixture.probe->snapshot = {.ready = true, .dnsHealthy = true, .sequence = 1U,
        .inconclusive = true};
    const auto initial = fixture.session->health();
    expect(initial.succeeded() && initial.snapshot->nativeAuthenticated,
        "inconclusive public probe suppressed actual native Hy2 authentication");
    fixture.probe->snapshot = {.ready = true, .dnsHealthy = true, .egressHealthy = true, .sequence = 2U};
    const auto established = fixture.session->health();
    expect(established.succeeded() && established.snapshot->nativeAuthenticated,
        "actual Hy2 TCP proof did not establish Online");
    for (std::uint64_t cycle = 3U; cycle < 6U; ++cycle) {
        fixture.probe->snapshot = {.ready = true, .dnsHealthy = true, .sequence = cycle,
            .consecutiveFailures = 2U, .inconclusive = true};
        const auto current = fixture.session->health();
        expect(current.succeeded() && current.snapshot->nativeAuthenticated &&
            !current.snapshot->hardFailure && fixture.adapter->active(),
            "inconclusive split-VPN cycles triggered a generic Online egress failure");
    }
    fixture.probe->snapshot = {.ready = true, .dnsHealthy = true, .sequence = 6U,
        .consecutiveFailures = 1U};
    expect(fixture.session->health().succeeded(), "inconclusive history was joined to a real failure");
    fixture.probe->snapshot = {.ready = true, .dnsHealthy = true, .sequence = 7U,
        .consecutiveFailures = 2U, .sustainedFailure = true};
    const auto failed = fixture.session->health();
    expect(failed.succeeded() && failed.snapshot->nativeAuthenticated && !failed.snapshot->hardFailure &&
        failed.adapterErrorCode == "egress_probe_failed",
        "completed failed public checks discarded native Hy2 health instead of diagnostic evidence");
}

void diagnosticsPersistBackgroundExpiryWithoutSensitiveState()
{
    ValiditySessionFixture fixture;
    const auto directory = fixture.temporary.path() / "diagnostics";
    expect(devour::diagnostics::start({.directory = directory,
               .role = devour::diagnostics::Role::Agent}),
        "private diagnostic sink did not start");
    struct StopDiagnostics final {
        ~StopDiagnostics() { devour::diagnostics::stop(); }
    } stopDiagnostics;
    fixture.restart();
    fixture.connect();
    expect(fixture.session->acknowledge(connectKey()), "diagnostic connect acknowledgement failed");
    for (unsigned int attempt = 0U; attempt < 20U; ++attempt) {
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
            "healthy diagnostic fixture lost the privileged watchdog");
    }
    fixture.clock->advance(200U);
    expect(fixture.watchdog->evaluate(true) == WindowsWireGuardConnectWatchdogDecision::Stop &&
            !fixture.adapter->active(),
        "diagnostics changed autonomous hard-expiry cleanup");
    fixture.session.reset();
    devour::diagnostics::stop();

    std::ifstream stream(directory / "diagnostic-current.jsonl", std::ios::binary);
    expect(stream.is_open(), "diagnostic output is missing");
    std::string line;
    std::string contents;
    std::size_t expirations = 0U;
    std::size_t cleanups = 0U;
    std::size_t stateChanges = 0U;
    std::size_t recoveries = 0U;
    while (std::getline(stream, line)) {
        contents += line;
        const auto event = nlohmann::json::parse(line).at("event").get<std::string>();
        expirations += event == "deadline_expired" ? 1U : 0U;
        cleanups += event == "cleanup_result" ? 1U : 0U;
        stateChanges += event == "session_state_changed" ? 1U : 0U;
        recoveries += event == "recovery_result" ? 1U : 0U;
    }
    expect(expirations == 1U && cleanups == 1U && stateChanges == 3U && recoveries == 1U,
        "background expiry evidence was lost or successful watchdog polls flooded the log");
    const auto selected = selection();
    for (const auto& forbidden : {selected.profileId, selected.deviceId, selected.candidateId,
             connectKey(), std::string("10.7.0.2"), std::string("fd00::2"), std::string("PrivateKey")}) {
        expect(!forbidden.empty() && contents.find(forbidden) == std::string::npos,
            "diagnostics persisted sensitive session or configuration data");
    }
}

void diagnosticStorageFailureDoesNotDisableExpiry()
{
    ValiditySessionFixture fixture;
    const auto unsafeDirectory = fixture.temporary.path() / "diagnostics-is-a-file";
    {
        std::ofstream file(unsafeDirectory, std::ios::binary);
        expect(file.is_open(), "unable to prepare rejected diagnostic sink");
        file << "not a directory";
    }
    expect(!devour::diagnostics::start({.directory = unsafeDirectory,
               .role = devour::diagnostics::Role::Agent}),
        "diagnostics accepted a file as its private directory");
    fixture.connect();
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
        "failed diagnostic initialization disabled the validity watchdog");
    fixture.clock->advance(200U);
    expect(fixture.watchdog->evaluate(true) == WindowsWireGuardConnectWatchdogDecision::Stop &&
            !fixture.adapter->active(),
        "failed diagnostic storage prevented hard-expiry cleanup");
}

void exactReplayCannotExtendProfileLease()
{
    ValiditySessionFixture fixture;
    fixture.connect();
    expect(fixture.watchdog->evaluate(false) ==
            WindowsWireGuardConnectWatchdogDecision::Continue,
        "profile replay fixture did not reach complete health");
    fixture.clock->advance(199U);
    expect(fixture.session->connect(selection(), connectKey()).succeeded() &&
        fixture.watchdog->armCalls == 1U,
        "exact continuation replay rearmed or rejected the original lease");
    fixture.clock->advance(1U);
    expect(fixture.session->connect(selection(), connectKey()).error ==
            WindowsWireGuardSessionError::ProfileExpired &&
        !fixture.adapter->active() && fixture.watchdog->armCalls == 1U,
        "exact replay reset the signed continuation cutoff");
}

void wallCorrectionRetainsTunnelButElapsedRollbackRetiresIt()
{
    for (const bool elapsedRollback : {false, true}) {
        ValiditySessionFixture fixture;
        fixture.connect();
        fixture.clock->advance(10U);
        expect(fixture.watchdog->evaluate(false) ==
                WindowsWireGuardConnectWatchdogDecision::Continue,
            "healthy deadline monitor was not retained");
        if (elapsedRollback) {
            --fixture.clock->value.elapsedMilliseconds;
        } else {
            --fixture.clock->value.wallUnixSeconds;
        }
        const auto decision = fixture.watchdog->evaluate(false);
        if (elapsedRollback) {
            expect(decision == WindowsWireGuardConnectWatchdogDecision::Stop && !fixture.adapter->active() &&
                fixture.session->status().result.error == WindowsWireGuardSessionError::ClockUntrusted,
                "observed elapsed rollback left the established tunnel usable");
        } else {
            const auto stage = fixture.stageJournal->load();
            expect(decision == WindowsWireGuardConnectWatchdogDecision::Continue && fixture.adapter->active() &&
                stage.loaded() && stage.record->validityFailure == WindowsWireGuardSessionError::None,
                "a wall clock correction retired the tunnel or poisoned the stage");
        }
    }
}

void adapterCreationCannotCrossNewConnectionCutoff()
{
    ValiditySessionFixture fixture;
    fixture.adapter->onCreate = [&] { fixture.clock->advance(100U); };
    expect(fixture.session->connect(selection(), connectKey()).error ==
            WindowsWireGuardSessionError::ProfileExpired &&
        !fixture.adapter->active() && fixture.probe->armCalls == 0U &&
        fixture.watchdog->armCalls == 0U,
        "slow adapter creation reported connected after offline cutoff");
    const auto durable = fixture.sessionJournal->load();
    expect(durable.loaded() &&
        durable.record->result == WindowsWireGuardSessionError::ProfileExpired &&
        durable.record->state == WindowsWireGuardConnectionState::Disconnected,
        "slow creation expiry did not persist its terminal outcome");
}

void restartCannotRenewPersistedProfileLease()
{
    for (const bool reboot : {false, true}) {
        ValiditySessionFixture fixture;
        fixture.connect();
        fixture.clock->advance(100U);
        if (reboot) {
            fixture.clock->value.bootId = std::string(64U, 'b');
            fixture.clock->value.elapsedMilliseconds = 1000U;
        }
        fixture.restart();
        fixture.adapter->receivedPlaintextBytes = 0U;
        expect(fixture.session->connect(selection(), connectKey('2')).error ==
                WindowsWireGuardSessionError::ProfileExpired &&
            fixture.adapter->receivedPlaintextBytes == 0U &&
            !fixture.adapter->active(),
            "process restart or reboot renewed cached profile validity");
    }
}

void statusAndHealthCannotReportAnExpiredTunnel()
{
    for (const bool healthQuery : {false, true}) {
        ValiditySessionFixture fixture;
        fixture.connect();
        fixture.clock->advance(200U);
        const auto error = healthQuery
            ? fixture.session->health().sessionError
            : fixture.session->status().result.error;
        expect(error == WindowsWireGuardSessionError::ProfileExpired &&
            !fixture.adapter->active(),
            "status or health exposed an expired connected tunnel");
    }
}

void freshAppliedSuccessorCanReplaceAnUntrustedBootLease()
{
    ValiditySessionFixture fixture;
    --fixture.clock->value.elapsedMilliseconds;
    expect(fixture.session->connect(selection(), connectKey()).error ==
            WindowsWireGuardSessionError::ClockUntrusted,
        "accepted stage ignored a same-boot elapsed rollback");
    const auto oldStage = fixture.stageJournal->load();
    expect(oldStage.loaded() &&
        fixture.stageJournal->markAcknowledged(oldStage.record->idempotencyKey,
            oldStage.record->payloadDigest) == StageProfileJournalError::None,
        "old stage retirement failed");
    fixture.clock->value.bootId = std::string(64U, 'b');
    fixture.clock->value.elapsedMilliseconds = 1000U;
    fixture.clock->value.wallUnixSeconds = 999U;
    auto freshBounds = profileValidity();
    freshBounds.bootSessionId = fixture.clock->value.bootId;
    freshBounds.issuedAtUnixSeconds = fixture.clock->value.wallUnixSeconds;
    freshBounds.notBeforeUnixSeconds = fixture.clock->value.wallUnixSeconds;
    freshBounds.bootElapsedMilliseconds = fixture.clock->value.elapsedMilliseconds;
    const auto fresh = stageRequest(fixture.material->identity,
        false, false, 30U, freshBounds, 43U);
    persist(*fixture.stageJournal, fresh, true);
    auto updatedSelection = selection();
    updatedSelection.manifestVersion = 43U;
    expect(fixture.session->connect(updatedSelection, connectKey('2')).succeeded() &&
        fixture.adapter->active(),
        "fresh authenticated durable successor could not establish a new boot lease");
}

void protectionReleaseRequiresDisconnectedCleanState()
{
    ValiditySessionFixture fixture;
    fixture.connect();
    expect(fixture.session->acknowledge(connectKey()), "connect ack failed");
    expect(!fixture.session->releaseProtection(releaseKey()).succeeded() &&
        fixture.releaseCallsSinceRestart() == 0U, "active tunnel released the global guard");
    expect(fixture.session->disconnect(disconnectKey()).succeeded() &&
        fixture.session->acknowledge(disconnectKey()) &&
            fixture.releaseCallsSinceRestart() == 0U,
        "ordinary disconnect released guard or failed teardown");
    expect(fixture.session->releaseProtection(releaseKey()).succeeded() &&
        fixture.releaseCallsSinceRestart() == 1U &&
        fixture.session->acknowledge(releaseKey()),
        "explicit release was not durably applied and acknowledged");
    const auto released = fixture.sessionJournal->load();
    expect(released.loaded() &&
        released.record->operation == WindowsWireGuardSessionOperation::ReleaseProtection &&
        released.record->selection == WindowsWireGuardSessionSelection{} &&
        released.record->state == WindowsWireGuardConnectionState::Disconnected,
        "global release journal invented a tunnel selection");
    expect(fixture.session->releaseProtection(releaseKey()).succeeded() &&
        fixture.releaseCallsSinceRestart() == 1U,
        "release replay repeated the native mutation");
    const auto beforeRestart = fixture.releaseCalls;
    fixture.restart();
    expect(fixture.releaseCalls == beforeRestart &&
        fixture.session->releaseProtection(releaseKey()).succeeded() &&
        fixture.releaseCallsSinceRestart() == 0U,
        "acknowledged release replay was lost on restart");
}

void successfulOwnedStopPersistsDisconnectedOnItsFirstReceipt()
{
    ValiditySessionFixture fixture;
    fixture.connect();
    expect(fixture.session->acknowledge(connectKey()), "connect acknowledgement failed");
    expect(fixture.session->disconnect(disconnectKey()).succeeded(), "first owned Stop reported cleanup failure");
    const auto durable = fixture.sessionJournal->load();
    expect(durable.loaded() && durable.record->state == WindowsWireGuardConnectionState::Disconnected &&
        durable.record->result == WindowsWireGuardSessionError::None &&
        durable.record->adapterError == WindowsWireGuardAdapterError::None &&
        fixture.session->status().state == WindowsWireGuardConnectionState::Disconnected &&
        fixture.releaseCallsSinceRestart() == 0U,
        "accepted owned cleanup became CleanupRequired or released global protection");
}

void releaseFailureAndCrashCannotInventSuccess()
{
    ValiditySessionFixture fixture;
    fixture.releaseSucceeds = false;
    expect(!fixture.session->releaseProtection(releaseKey()).succeeded() &&
        fixture.releaseCallsSinceRestart() == 1U &&
            fixture.session->acknowledge(releaseKey()),
        "native release failure was not returned and recorded");
    fixture.releaseSucceeds = true;
    expect(fixture.session->releaseProtection(releaseKey('2')).succeeded() &&
        fixture.releaseCallsSinceRestart() == 2U,
        "explicit retry after a failed release was blocked");
    const auto beforeRestart = fixture.releaseCalls;
    fixture.restart();
    expect(fixture.releaseCalls == beforeRestart &&
        fixture.session->releaseProtection(releaseKey('2')).error ==
            WindowsWireGuardSessionError::RecoveryFailure &&
        fixture.releaseCallsSinceRestart() == 0U &&
        fixture.session->acknowledge(releaseKey('2')),
        "unacknowledged crash recovery asserted guard-release success");
    expect(fixture.session->releaseProtection(releaseKey('3')).succeeded() &&
        fixture.releaseCallsSinceRestart() == 1U,
        "new explicit release after recovery failed");
}

void failedConnectReleasesGlobalGuardAfterCleanTerminalFailure()
{
    ValiditySessionFixture fixture;
    fixture.adapter->activateError =
        WindowsWireGuardAdapterError::NetworkGuardFailure;
    const auto failed = fixture.session->connect(selection(), connectKey());
    const auto durable = fixture.sessionJournal->load();
    expect(
        failed.error == WindowsWireGuardSessionError::AdapterFailure &&
            failed.adapterError ==
                WindowsWireGuardAdapterError::NetworkGuardFailure &&
            fixture.releaseCallsSinceRestart() == 1U &&
            !fixture.adapter->active() &&
            !fixture.session->activeSelection().has_value() &&
            durable.loaded() &&
            durable.record->operation ==
                WindowsWireGuardSessionOperation::Connect &&
            durable.record->result ==
                WindowsWireGuardSessionError::AdapterFailure &&
            durable.record->state ==
                WindowsWireGuardConnectionState::Disconnected,
        "clean terminal connect failure retained the global guard or lost the typed failure");
}

void failedConnectReportsGuardReleaseFailureWithoutRewritingCause()
{
    ValiditySessionFixture fixture;
    fixture.adapter->activateError =
        WindowsWireGuardAdapterError::NetworkGuardFailure;
    fixture.releaseSucceeds = false;
    const auto failed = fixture.session->connect(selection(), connectKey());
    const auto status = fixture.session->status();
    expect(
        failed.error == WindowsWireGuardSessionError::AdapterFailure &&
            failed.adapterError == WindowsWireGuardAdapterError::NetworkGuardFailure &&
            fixture.releaseCallsSinceRestart() == 1U &&
            status.result.error ==
                WindowsWireGuardSessionError::AdapterFailure &&
            status.state == WindowsWireGuardConnectionState::Disconnected,
        "guard release failure was hidden or overwrote the connect failure journal");
}

void failedConnectCleanupFailureDoesNotReleaseGlobalGuard()
{
    ValiditySessionFixture fixture;
    fixture.adapter->activateError =
        WindowsWireGuardAdapterError::CleanupFailure;
    const auto failed = fixture.session->connect(selection(), connectKey());
    const auto status = fixture.session->status();
    expect(
        failed.error == WindowsWireGuardSessionError::AdapterFailure &&
            failed.adapterError == WindowsWireGuardAdapterError::CleanupFailure &&
            fixture.releaseCallsSinceRestart() == 0U &&
            status.result.error ==
                WindowsWireGuardSessionError::AdapterFailure &&
            status.result.adapterError ==
                WindowsWireGuardAdapterError::CleanupFailure &&
            status.state == WindowsWireGuardConnectionState::CleanupRequired,
        "cleanup-required failed connect released the global guard");
}

void recoveryRetriesGuardReleaseForDisconnectedFailedConnect()
{
    ValiditySessionFixture fixture;
    fixture.adapter->activateError =
        WindowsWireGuardAdapterError::NetworkGuardFailure;
    fixture.releaseSucceeds = false;
    expect(
        fixture.session->connect(selection(), connectKey()).error ==
                WindowsWireGuardSessionError::AdapterFailure &&
            fixture.releaseCallsSinceRestart() == 1U,
        "failed connect did not attempt the first guard release");
    fixture.releaseSucceeds = true;
    const auto beforeRestart = fixture.releaseCalls;
    fixture.restart();
    const auto status = fixture.session->status();
    expect(
        fixture.releaseCalls == beforeRestart + 1U &&
            status.result.error ==
                WindowsWireGuardSessionError::RecoveryFailure &&
            status.state == WindowsWireGuardConnectionState::Disconnected,
        "recovery did not retry release for a durable disconnected failed connect");
}

void recoveryReleasesGuardForCleanDisconnectedJournal()
{
    ValiditySessionFixture fixture;
    fixture.connect();
    expect(
        fixture.session->acknowledge(connectKey()) &&
            fixture.session->disconnect(disconnectKey()).succeeded() &&
            fixture.session->acknowledge(disconnectKey()),
        "clean disconnected recovery fixture journal setup failed");
    const auto beforeRestart = fixture.releaseCalls;
    fixture.restart();
    expect(
        fixture.releaseCalls == beforeRestart + 1U &&
            fixture.session->status().state ==
                WindowsWireGuardConnectionState::Disconnected,
        "clean disconnected recovery did not release orphan global guard");
}

void coordinatorAcknowledgesAlreadyDisconnectedCleanup()
{
    for (const bool failedConnect : {false, true}) {
        ValiditySessionFixture fixture;
        expect(!fixture.session->acknowledgeDisconnectedCleanup(connectKey()),
            "cleanup accepted a non-Disconnect operation key");
        if (failedConnect) {
            fixture.adapter->activateError = WindowsWireGuardAdapterError::NetworkGuardFailure;
            expect(!fixture.session->connect(selection(), connectKey()).succeeded(),
                "failed-connect cleanup fixture connected");
        } else {
            fixture.connect();
            expect(!fixture.session->acknowledgeDisconnectedCleanup(disconnectKey()),
                "cleanup acknowledged while the tunnel was live");
            expect(fixture.session->acknowledge(connectKey()) &&
                fixture.session->disconnect(disconnectKey()).succeeded() &&
                fixture.session->acknowledge(disconnectKey()),
                "disconnected cleanup fixture could not stop");
        }
        expect(fixture.session->disconnect(disconnectKey('2')).succeeded() &&
            fixture.session->acknowledgeDisconnectedCleanup(disconnectKey('2')),
            "new coordinator generation refused an already-disconnected receipt");
        const auto durable = fixture.sessionJournal->load();
        expect(durable.loaded() &&
            durable.record->phase == devour::agent::WindowsWireGuardSessionJournalPhase::Acknowledged &&
            durable.record->state == WindowsWireGuardConnectionState::Disconnected &&
            !fixture.adapter->active(),
            "clean acknowledgement invented or left live network state");
    }
}

void coordinatorAcknowledgesCleanFirstBootWithoutInventingASelection()
{
    ValiditySessionFixture fixture;
    expect(fixture.session->disconnect(disconnectKey()).succeeded() &&
        fixture.session->acknowledgeDisconnectedCleanup(disconnectKey()) &&
        fixture.sessionJournal->load().error == WindowsWireGuardSessionJournalError::NotFound,
        "clean first boot required a nonexistent tunnel receipt");
}

void failedResumeReceiptCleanupPermitsFreshConnection()
{
    ValiditySessionFixture fixture;
    fixture.connect();
    expect(fixture.session->acknowledge(connectKey()) &&
        fixture.session->disconnect(disconnectKey()).succeeded() &&
        fixture.session->acknowledgeDisconnectedCleanup(disconnectKey()) &&
        fixture.session->releaseProtection(releaseKey()).succeeded() && fixture.session->acknowledge(releaseKey()),
        "pause cleanup could not release its old selection");
    fixture.adapter->activateError = WindowsWireGuardAdapterError::NetworkGuardFailure;
    expect(fixture.session->connect(selection(), connectKey('2')).error == WindowsWireGuardSessionError::AdapterFailure,
        "failed-resume fixture did not fail its engine activation");
    expect(fixture.session->disconnect(disconnectKey('2')).succeeded() &&
        fixture.session->acknowledgeDisconnectedCleanup(disconnectKey('2')),
        "failed-resume Applied receipt could not be reconciled locally");
    fixture.adapter->activateError = WindowsWireGuardAdapterError::None;
    expect(fixture.session->connect(selection(), connectKey('3')).succeeded() && fixture.adapter->active(),
        "failed Resume poisoned the next fresh connection");
}

void temporaryClockReadFailureDoesNotPoisonTheSignedProfile()
{
    ValiditySessionFixture fixture;
    fixture.connect();
    fixture.clock->available = false;
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop &&
        !fixture.adapter->active() && fixture.session->status().result.error == WindowsWireGuardSessionError::JournalFailure &&
        fixture.stageJournal->load().record->validityFailure == WindowsWireGuardSessionError::None,
        "temporary clock read failure became a permanent signed-profile tombstone");
    fixture.clock->available = true;
    expect(fixture.session->disconnect(disconnectKey()).succeeded() &&
        fixture.session->acknowledgeDisconnectedCleanup(disconnectKey()) &&
        fixture.session->connect(selection(), connectKey('2')).succeeded(),
        "temporary clock read recovery required new credentials or a new manifest");
}

void actualEngineExitSurvivesHealthAndTerminalCleanup()
{
    for (const auto cause : {WindowsWireGuardAdapterError::EngineExited,
             WindowsWireGuardAdapterError::ConnectDeadlineExceeded,
             WindowsWireGuardAdapterError::Unauthorized,
             WindowsWireGuardAdapterError::CertificatePinFailure}) {
    const auto code = devour::agent::windowsWireGuardAdapterErrorCode(cause);
    ValiditySessionFixture fixture;
    fixture.connect();
    fixture.probe->snapshot.sequence = 1U;
    expect(fixture.session->health().succeeded(), "engine-exit fixture failed to establish Online");
    fixture.probe->snapshot = {.ready = true, .sequence = 3U, .consecutiveFailures = 2U};
    fixture.adapter->healthResult.error = cause;
    fixture.adapter->healthResult.engineHealthy = false;
    fixture.adapter->healthResult.hardFailure = true;
    const auto health = fixture.session->health();
    expect(health.sessionError == WindowsWireGuardSessionError::AdapterFailure &&
        health.adapterErrorCode == code, "positive engine exit lost its public reason on health");
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop && !fixture.adapter->active(),
        "engine exit retained a live tunnel");
    const auto status = fixture.session->status();
    expect(status.result.error == WindowsWireGuardSessionError::AdapterFailure &&
        status.result.adapterError == cause,
        "terminal cleanup replaced the real child exit with a generic health error");
    const auto after = fixture.session->health();
    expect(after.sessionError == WindowsWireGuardSessionError::AdapterFailure &&
        after.adapterErrorCode == code, "post-cleanup health hid the exited engine behind HealthUnavailable");
    }
}

void twoFreshPostOnlineProbeFailuresInvalidateHealth()
{
    ValiditySessionFixture fixture;
    fixture.connect();
    fixture.probe->snapshot.sequence = 1U;
    expect(fixture.session->acknowledge(connectKey()), "egress diagnostic fixture ACK failed");
    expect(fixture.session->health().snapshot->nativeAuthenticated, "native session failed to become online");
    const auto initialEvents = fixture.adapter->events.size();
    for (std::uint64_t cycle = 2U; cycle <= 8U; ++cycle) {
        fixture.diagnosticClock->ticks += 10000000000LL;
        fixture.probe->snapshot = {.ready = true, .hardFailure = cycle == 8U,
            .sequence = cycle, .consecutiveFailures = 2U, .sustainedFailure = true};
        const auto failed = fixture.session->health();
        expect(failed.succeeded() && failed.snapshot->engineHealthy && failed.snapshot->nativeAuthenticated &&
            !failed.snapshot->hardFailure && !failed.snapshot->dnsHealthy && !failed.snapshot->egressProbeHealthy &&
            failed.adapterErrorCode == "egress_probe_failed",
            "completed failed checks discarded or poisoned the native health snapshot");
        expect(fixture.session->tunnelRoute().succeeded() && fixture.session->primaryVpnTransport() &&
            fixture.session->protectionReadiness().nativeHandshakeFresh &&
            fixture.watchdog->evaluate(true) == WindowsWireGuardConnectWatchdogDecision::Continue,
            "egress-only failure poisoned a shared native readiness consumer");
    }
    expect(fixture.adapter->active() && fixture.adapter->events.size() == initialEvents,
        "diagnostic failure performed a destructive native operation");
    // Seventy seconds of independent observations exceed the Normal 45 s deadline.
    fixture.probe->snapshot = {.ready = true, .dnsHealthy = true, .egressHealthy = true, .sequence = 9U};
    const auto recovered = fixture.session->health();
    expect(recovered.succeeded() && recovered.adapterErrorCode.empty() && recovered.snapshot->egressProbeHealthy,
        "fresh successful check did not clear the separate diagnostic result");
    fixture.probe->snapshot = {};
    expect(fixture.session->health().adapterErrorCode.empty(), "missing diagnostic proof became a failed check");
    fixture.probe->snapshot = {.ready = true, .sequence = 10U, .inconclusive = true};
    expect(fixture.session->health().adapterErrorCode.empty(), "inconclusive diagnostic proof became a failed check");
}

void nativeFailureTakesPriorityOverCompletedProbeFailures()
{
    for (const auto [engineHealthy, hardFailure] : {
             std::pair{false, true}, std::pair{true, true}, std::pair{false, false}}) {
        ValiditySessionFixture fixture;
        fixture.connect();
        fixture.probe->snapshot.sequence = 1U;
        expect(fixture.session->health().succeeded(),
            "native-failure fixture failed to establish Online");
        fixture.probe->snapshot = {.ready = true, .sequence = 3U, .consecutiveFailures = 2U};
        fixture.adapter->healthResult.engineHealthy = engineHealthy;
        fixture.adapter->healthResult.hardFailure = hardFailure;

        const auto health = fixture.session->health();

        expect(health.snapshot.has_value() && health.adapterErrorCode.empty() &&
                !health.snapshot->engineHealthy && health.snapshot->hardFailure == (hardFailure || !engineHealthy),
            "concurrent native failure was hidden behind an egress-only failure");
    }
}

void privateUserspaceOutageCannotFallThroughIntoEntryAuthenticationLoss()
{
    ValiditySessionFixture fixture(true);
    fixture.connect();
    fixture.probe->snapshot.sequence = 1U;
    expect(fixture.session->health().succeeded(), "private proxy outage fixture did not establish Online");
    fixture.adapter->healthResult.confirmedEgressFailure = true;
    const auto mixed = fixture.session->health();
    const auto decodedMixed = devour::agent::decodeLocalAgentResponse(devour::agent::encodeLocalAgentResponse({
        .requestId = "11111111-1111-4111-8111-111111111111", .counterHealth = mixed, .includeEgressProof = true}));
    expect(mixed.succeeded() && mixed.snapshot->nativeAuthenticated && !mixed.snapshot->egressProbeHealthy &&
        !mixed.snapshot->probeFresh && decodedMixed.decoded() && decodedMixed.value->counterHealth->succeeded() &&
        decodedMixed.value->counterHealth->adapterErrorCode == "egress_probe_failed",
        "private failed egress and successful bound worker emitted contradictory or undecodable health");
    // The private engine worker observed two distinct failures before the
    // generic TUN worker completed its second failed cycle.
    fixture.probe->snapshot = {.ready = true, .sequence = 2U, .consecutiveFailures = 1U};
    fixture.adapter->healthResult.nativeAuthenticated = false;
    fixture.adapter->healthResult.peerStatisticsAvailable = false;
    fixture.adapter->healthResult.confirmedEgressFailure = true;
    const auto outage = fixture.session->health();
    expect(outage.succeeded() && outage.adapterErrorCode == "egress_probe_failed" &&
        !outage.snapshot->nativeAuthenticated && !outage.snapshot->peerStatisticsAvailable &&
        fixture.session->tunnelRoute().succeeded() && fixture.adapter->active(),
        "private diagnostic failure discarded native evidence or lost an established owner");
    fixture.adapter->healthResult.hardFailure = true;
    const auto nativeFailure = fixture.session->health();
    expect(nativeFailure.adapterErrorCode.empty() && nativeFailure.snapshot && nativeFailure.snapshot->hardFailure,
        "a stale private outage marker hid actual native failure");
    fixture.adapter->healthResult.hardFailure = false;
    fixture.adapter->healthResult.confirmedEgressFailure = false;
    fixture.adapter->healthResult.nativeAuthenticated = true;
    fixture.probe->snapshot = {.ready = true, .dnsHealthy = true, .egressHealthy = true, .sequence = 3U};
    expect(fixture.session->health().succeeded(), "fresh restored path retained the private outage category");
}

void authenticatedConnectCancellationIsObservedBeforeAndAfterCreate()
{
    {
        ValiditySessionFixture fixture;
        const auto before = fixture.adapter->events.size();
        fixture.session->requestConnectCancellation();
        expect(!fixture.session->connect(selection(), connectKey()).succeeded() &&
            fixture.adapter->events.size() == before && !fixture.adapter->active(),
            "cancellation queued before Connect still created an adapter");
        fixture.session->resetConnectCancellation();
        fixture.connect();
        fixture.session->requestConnectCancellation();
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop &&
            !fixture.adapter->active(), "watchdog ignored authenticated request cancellation");
        expect(fixture.session->health().sessionError == WindowsWireGuardSessionError::ConnectDeadlineExceeded,
            "known terminal cancellation became unknown telemetry and added an observation grace");
    }
    {
        ValiditySessionFixture fixture;
        fixture.adapter->onCreate = [&] { fixture.session->requestConnectCancellation(); };
        expect(!fixture.session->connect(selection(), connectKey()).succeeded() &&
            !fixture.adapter->active(), "Stop racing native create left a live session");
    }
}

void recoveryReleasesGuardWhenJournalMissingAndAdaptersClean()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto stageJournal = std::make_shared<WindowsStageProfileJournal>(
        temporary.path());
    auto sessionJournal = std::make_shared<WindowsWireGuardSessionJournal>(
        temporary.path());
    auto adapter = std::make_shared<FakeAdapter>();
    std::size_t releaseCalls = 0U;
    WindowsWireGuardSession session(
        material,
        stageJournal,
        sessionJournal,
        adapter,
        healthyProbe(),
        passiveWatchdog(),
        std::shared_ptr<INetworkScopeProvider>{},
        std::shared_ptr<IProfileValidityClock>{},
        [&] {
            ++releaseCalls;
            return true;
        });
    expect(
        session.recover().succeeded() &&
            releaseCalls == 1U &&
            session.status().state ==
                WindowsWireGuardConnectionState::Disconnected,
        "missing session journal recovery did not release orphan global guard");
}

void terminalExpirySurvivesReleaseRestartAndWallRollback()
{
    ValiditySessionFixture fixture;
    fixture.connect();
    expect(fixture.session->acknowledge(connectKey()) &&
        fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
        "terminal clock fixture did not establish a lease");
    fixture.clock->value.wallUnixSeconds = 1200U;
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop,
        "forward wall jump did not terminate expired tunnel");
    expect(fixture.session->releaseProtection(releaseKey()).succeeded() &&
        fixture.session->acknowledge(releaseKey()),
        "explicit release after expiry failed");
    fixture.clock->value.wallUnixSeconds = 1001U;
    fixture.clock->value.elapsedMilliseconds = 501000U;
    fixture.restart();
    fixture.adapter->receivedPlaintextBytes = 0U;
    expect(fixture.session->connect(selection(), connectKey('2')).error ==
            WindowsWireGuardSessionError::ProfileExpired &&
        fixture.adapter->receivedPlaintextBytes == 0U &&
        !fixture.adapter->active(),
        "release or process restart erased the terminal profile expiry tombstone");
    const auto stage = fixture.stageJournal->load();
    expect(stage.loaded() && stage.record->validityFailure ==
        WindowsWireGuardSessionError::ProfileExpired,
        "signed stage lost its persistent terminal expiry");
}

void nonterminalWallHighWaterSurvivesProcessRestart()
{
    ValiditySessionFixture fixture;
    fixture.connect();
    expect(fixture.session->acknowledge(connectKey()), "connect acknowledgement failed");
    fixture.clock->value.wallUnixSeconds = 1050U;
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
        "valid forward clock observation was rejected");
    const auto advanced = fixture.stageJournal->load();
    expect(advanced.loaded() && advanced.record->validityAnchor.has_value() &&
        advanced.record->validityAnchor->wallUnixSeconds == 1050U,
        "forward wall high-water was not durably checkpointed");
    fixture.clock->value.wallUnixSeconds = 1001U;
    fixture.clock->value.elapsedMilliseconds = 501000U;
    fixture.restart();
    fixture.adapter->receivedPlaintextBytes = 0U;
    expect(fixture.session->connect(selection(), connectKey('2')).succeeded() &&
        fixture.adapter->receivedPlaintextBytes != 0U,
        "wall correction poisoned an otherwise valid durable monotonic anchor");
    fixture.adapter->healthResult = {.engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true};
    fixture.clock->value.elapsedMilliseconds += 149000U;
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop &&
        fixture.session->status().result.error == WindowsWireGuardSessionError::ProfileExpired,
        "restart wall correction extended the preserved high-water signed deadline");
}

void oldTunnelExpiryCannotPoisonAlreadyStagedSuccessor()
{
    ValiditySessionFixture fixture;
    fixture.connect();
    expect(fixture.session->acknowledge(connectKey()) &&
        fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
        "successor fixture did not establish a lease");
    const auto previous = fixture.stageJournal->load();
    expect(previous.loaded() && fixture.stageJournal->markAcknowledged(
            previous.record->idempotencyKey, previous.record->payloadDigest) ==
        StageProfileJournalError::None, "stage acknowledgement failed");
    fixture.clock->advance(199U);
    auto bounds = profileValidity();
    bounds.issuedAtUnixSeconds = 1190U;
    bounds.notBeforeUnixSeconds = 1190U;
    bounds.refreshAfterUnixSeconds = 1250U;
    bounds.offlineUsableUntilUnixSeconds = 1300U;
    bounds.continueExistingUntilUnixSeconds = 1400U;
    bounds.notAfterUnixSeconds = 1500U;
    bounds.bootElapsedMilliseconds = 690000U;
    const auto next = stageRequest(fixture.material->identity, false, false,
        30U, bounds, 43U);
    persist(*fixture.stageJournal, next, true);
    fixture.clock->advance(1U);
    expect(fixture.watchdog->evaluate(true) == WindowsWireGuardConnectWatchdogDecision::Stop,
        "old signed continuation did not expire");
    const auto staged = fixture.stageJournal->load();
    expect(staged.loaded() && staged.record->request.manifestVersion == 43U &&
        staged.record->validityFailure == WindowsWireGuardSessionError::None,
        "old tunnel invalidation poisoned the fresh staged successor");
    auto nextSelection = selection();
    nextSelection.manifestVersion = 43U;
    expect(fixture.session->connect(nextSelection, connectKey('2')).succeeded(),
        "fresh successor could not connect after old tunnel expiry");
}

void validityCheckpointFailureIsTransientStorageFailure()
{
    ValiditySessionFixture fixture;
    auto faulting = std::make_shared<FaultingValidityStageJournal>(fixture.stageJournal);
    faulting->failCheckpoint = true;
    fixture.session.reset();
    fixture.session = std::make_unique<WindowsWireGuardSession>(
        fixture.material, faulting, fixture.sessionJournal, fixture.adapter,
        fixture.probe, fixture.watchdog, std::shared_ptr<INetworkScopeProvider>{}, fixture.clock);
    expect(fixture.session->recover().succeeded() &&
        fixture.session->connect(selection(), connectKey()).error ==
            WindowsWireGuardSessionError::JournalFailure &&
        fixture.adapter->receivedPlaintextBytes == 0U,
        "unpersistable clock observation reached credential decryption");
    expect(fixture.stageJournal->load().record->validityFailure == WindowsWireGuardSessionError::None,
        "checkpoint I/O poisoned signed clock authority");
    faulting->failCheckpoint = false;
    expect(fixture.session->connect(selection(), connectKey('2')).succeeded() && fixture.adapter->active(),
        "checkpoint I/O recovery required a replacement signed profile");
}

void steadyValidityWatchdogSparesTheProtectedJournal()
{
    ValiditySessionFixture fixture;
    auto journal = std::make_shared<FaultingValidityStageJournal>(fixture.stageJournal);
    fixture.session.reset();
    fixture.session = std::make_unique<WindowsWireGuardSession>(
        fixture.material, journal, fixture.sessionJournal, fixture.adapter,
        fixture.probe, fixture.watchdog, std::shared_ptr<INetworkScopeProvider>{}, fixture.clock);
    expect(fixture.session->recover().succeeded(), "steady watchdog fixture recovery failed");
    fixture.connect();
    expect(fixture.session->acknowledge(connectKey()) &&
        fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
        "steady watchdog fixture did not connect");
    expect(fixture.watchdog->evaluate(true) == WindowsWireGuardConnectWatchdogDecision::Continue,
        "steady watchdog stopped a healthy tunnel");
    const auto before = journal->checkpointCalls;
    for (unsigned second = 0U; second < 9U; ++second) {
        fixture.clock->advance(1U);
        expect(fixture.watchdog->evaluate(true) == WindowsWireGuardConnectWatchdogDecision::Continue,
            "steady watchdog stopped a healthy tunnel");
    }
    expect(journal->checkpointCalls == before, "steady watchdog reopened the protected journal every second");
    fixture.clock->advance(1U);
    expect(fixture.watchdog->evaluate(true) == WindowsWireGuardConnectWatchdogDecision::Continue &&
        journal->checkpointCalls == before + 1U, "steady watchdog stopped checkpointing its high water");
    fixture.clock->value.wallUnixSeconds += 5U;
    expect(fixture.watchdog->evaluate(true) == WindowsWireGuardConnectWatchdogDecision::Continue &&
        journal->checkpointCalls == before + 2U, "short forward clock correction waited for the interval");
    // A failed checkpoint is never remembered as covered.
    journal->failCheckpoint = true;
    fixture.clock->advance(10U);
    expect(fixture.watchdog->evaluate(true) == WindowsWireGuardConnectWatchdogDecision::Stop &&
        !fixture.adapter->active(), "unpersistable high water kept the tunnel running");
}

void acceptedClockFailureRequiresFreshApiAuthority()
{
    for (const bool wrongBoot : {false, true}) {
        ValiditySessionFixture fixture;
        const auto original = fixture.stageJournal->load();
        expect(original.loaded() && fixture.stageJournal->invalidateValidity(selection(),
            WindowsWireGuardSessionError::ClockUntrusted) == StageProfileJournalError::None,
            "unable to preserve the previous-version ClockUntrusted receipt");
        if (wrongBoot) fixture.clock->value.bootId = std::string(64U, 'b');
        else --fixture.clock->value.wallUnixSeconds;
        const auto connected = fixture.session->connect(selection(), connectKey());
        const auto repaired = fixture.stageJournal->load();
        expect(repaired.loaded() && repaired.record->request.validity == original.record->request.validity &&
            repaired.record->payloadDigest == original.record->payloadDigest,
            "own clock repair changed signed bounds or candidate payload");
        expect(connected.error == WindowsWireGuardSessionError::ClockUntrusted &&
            repaired.record->validityFailure == WindowsWireGuardSessionError::ClockUntrusted && !fixture.adapter->active(),
            "local clock repair erased an accepted-policy rollback receipt without fresh API authority");
    }
}

void failedTombstoneWriteKeepsGuardAndRetriesRecovery()
{
    ValiditySessionFixture fixture;
    auto faulting = std::make_shared<FaultingValidityStageJournal>(fixture.stageJournal);
    fixture.session.reset();
    fixture.session = std::make_unique<WindowsWireGuardSession>(
        fixture.material, faulting, fixture.sessionJournal, fixture.adapter,
        fixture.probe, fixture.watchdog, std::shared_ptr<INetworkScopeProvider>{}, fixture.clock,
        [&] { ++fixture.releaseCalls; return true; });
    expect(fixture.session->recover().succeeded(), "faulting stage recovery failed");
    fixture.markReleaseBaseline();
    fixture.connect();
    expect(fixture.session->acknowledge(connectKey()) &&
        fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
        "faulting tombstone fixture did not connect");
    faulting->failInvalidation = true;
    fixture.clock->value.wallUnixSeconds = 1200U;
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop &&
        !fixture.adapter->active() && !fixture.session->recoveryCompleted() &&
        fixture.session->releaseProtection(releaseKey()).error ==
            WindowsWireGuardSessionError::RecoveryRequired &&
            fixture.releaseCallsSinceRestart() == 0U,
        "failed tombstone persistence released guard or left an active tunnel");
    const auto fallback = fixture.sessionJournal->load();
    expect(fallback.loaded() && fallback.record->result == WindowsWireGuardSessionError::ProfileExpired,
        "session journal lost fallback terminal expiry evidence");
    fixture.clock->value.wallUnixSeconds = 1001U;
    fixture.clock->value.elapsedMilliseconds = 501000U;
    fixture.restart();
    const auto stage = fixture.stageJournal->load();
    expect(stage.loaded() && stage.record->validityFailure == WindowsWireGuardSessionError::ProfileExpired &&
        fixture.session->connect(selection(), connectKey('2')).error == WindowsWireGuardSessionError::ProfileExpired,
        "recovery erased fallback expiry instead of retrying the stage tombstone");
}

void appliedProfileConnectsExactlyOnce()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto journal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*journal, request, true);
    auto adapter = std::make_shared<FakeAdapter>();
    WindowsWireGuardSession session(
        material,
        journal,
        std::make_shared<WindowsWireGuardSessionJournal>(
            temporary.path()),
        adapter,
        healthyProbe(),
        passiveWatchdog());

    expect(session.recover().succeeded(), "recovery failed");
    const auto expected = selection();
    expect(
        session.connect(expected, connectKey()).succeeded(),
        "connect failed");
    expect(
        session.connect(expected, connectKey()).succeeded(),
        "exact connect retry was not idempotent");
    expect(
        session.activeSelection() ==
                std::optional<
                    WindowsWireGuardSessionSelection>{
                    expected} &&
            adapter->receivedPlaintextBytes > 0U &&
            adapter->events ==
                std::vector<std::string>{
                    "recover",
                    "activate:" + expected.candidateId},
        "session did not bind the durable candidate");

    auto different = expected;
    different.candidateId =
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    const auto rejected =
        session.connect(different, connectKey('2'));
    expect(
        rejected.error ==
                WindowsWireGuardSessionError::
                    AdapterFailure &&
            rejected.adapterError ==
                WindowsWireGuardAdapterError::AlreadyActive,
        "different candidate replaced an active session");
    expect(
        session.acknowledge(connectKey()) &&
            session.disconnect(disconnectKey()).succeeded() &&
            !session.activeSelection().has_value(),
        "disconnect did not clear the session");
}

void selectionMustMatchDurableProfile()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto journal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*journal, request, true);
    auto adapter = std::make_shared<FakeAdapter>();
    WindowsWireGuardSession session(
        material,
        journal,
        std::make_shared<WindowsWireGuardSessionJournal>(
            temporary.path()),
        adapter,
        healthyProbe(),
        passiveWatchdog());
    expect(session.recover().succeeded(), "recovery failed");

    auto wrongProfile = selection();
    wrongProfile.profileId =
        "44444444-4444-4444-8444-444444444444";
    auto wrongDevice = selection();
    wrongDevice.deviceId =
        "55555555-5555-4555-8555-555555555555";
    auto wrongVersion = selection();
    wrongVersion.manifestVersion = 43U;
    auto wrongCandidate = selection();
    wrongCandidate.candidateId =
        "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
    expect(
        session.connect(wrongProfile, connectKey()).error ==
                WindowsWireGuardSessionError::
                    SelectionMismatch &&
            session.connect(wrongDevice, connectKey()).error ==
                WindowsWireGuardSessionError::
                    SelectionMismatch &&
            session.connect(wrongVersion, connectKey()).error ==
                WindowsWireGuardSessionError::
                    SelectionMismatch &&
            session.connect(
                wrongCandidate, connectKey()).error ==
                WindowsWireGuardSessionError::
                    CandidateUnavailable &&
            adapter->events ==
                std::vector<std::string>{"recover"},
        "mismatched selection reached the adapter");
}

void preparedOrMissingProfileCannotConnect()
{
    for (const bool prepared : {true, false}) {
        TemporaryDirectory temporary;
        const auto material = identity();
        auto journal = std::make_shared<
            WindowsStageProfileJournal>(temporary.path());
        if (prepared) {
            const auto request =
                stageRequest(material->identity);
            persist(*journal, request, false);
        }
        auto adapter = std::make_shared<FakeAdapter>();
        WindowsWireGuardSession session(
            material,
            journal,
            std::make_shared<
                WindowsWireGuardSessionJournal>(
                temporary.path()),
            adapter,
            healthyProbe(),
            passiveWatchdog());
        expect(session.recover().succeeded(), "recovery failed");
        expect(
            session.connect(
                selection(), connectKey()).error ==
                (prepared
                     ? WindowsWireGuardSessionError::
                           ProfileNotApplied
                     : WindowsWireGuardSessionError::
                           ProfileUnavailable),
            "unavailable stage was connected");
    }
}

void envelopeAndProtocolAreRevalidated()
{
    for (const bool unsupported : {false, true}) {
        TemporaryDirectory temporary;
        const auto material = identity();
        auto journal = std::make_shared<
            WindowsStageProfileJournal>(temporary.path());
        const auto request = stageRequest(
            material->identity, !unsupported, unsupported);
        persist(*journal, request, true);
        auto adapter = std::make_shared<FakeAdapter>();
        WindowsWireGuardSession session(
            material,
            journal,
            std::make_shared<
                WindowsWireGuardSessionJournal>(
                temporary.path()),
            adapter,
            healthyProbe(),
            passiveWatchdog());
        expect(session.recover().succeeded(), "recovery failed");
        expect(
            session.connect(
                selection(), connectKey()).error ==
                (unsupported
                     ? WindowsWireGuardSessionError::
                           UnsupportedProtocol
                     : WindowsWireGuardSessionError::
                           DecryptionFailure),
            "invalid staged candidate reached the adapter");
    }
}

void registeredProtocolUsesItsExactAdapter()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto journal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(
        material->identity, false, true);
    persist(*journal, request, true);
    auto wireGuard = std::make_shared<FakeAdapter>();
    auto hysteria = std::make_shared<FakeAdapter>();
    auto adapters = std::make_shared<VpnAdapterRegistry>(
        std::vector<VpnAdapterRegistration>{
            {ProtocolEngineKind::WireGuard, wireGuard},
            {ProtocolEngineKind::Hysteria2, hysteria},
        });
    WindowsWireGuardSession session(
        material,
        journal,
        std::make_shared<WindowsWireGuardSessionJournal>(
            temporary.path()),
        adapters,
        healthyProbe(),
        passiveWatchdog());

    expect(session.recover().succeeded(), "registry recovery failed");
    expect(session.connect(selection(), connectKey()).succeeded() &&
               hysteria->active() && !wireGuard->active() &&
               hysteria->activeCandidateId ==
                   std::optional<std::string>{
                       selection().candidateId},
           "registered non-WireGuard protocol used the wrong adapter");
    expect(session.acknowledge(connectKey()) &&
               session.disconnect(disconnectKey()).succeeded(),
           "registered non-WireGuard adapter did not clean up");
}

// Only the native WFP and durable-file IO boundaries are faked here. The
// service's coordinator, protection runtime, adapter registry, session and
// session journal are the production implementations used by DisconnectSession.
class ServiceProtectionIo final : public devour::agent::IWindowsProtectionStateFileIo {
public:
    devour::agent::WindowsProtectionStateFileIoError lock() override
    { return devour::agent::WindowsProtectionStateFileIoError::None; }
    devour::agent::WindowsProtectionStateFileRead readProtected(
        const devour::agent::WindowsProtectionStateFile file, const std::size_t limit) override
    {
        using namespace devour::agent;
        const auto& bytes = files[file == WindowsProtectionStateFile::Record ? 0U : 1U];
        if (!bytes) return {.error = WindowsProtectionStateFileIoError::NotFound};
        if (bytes->size() > limit) return {.error = WindowsProtectionStateFileIoError::Oversize};
        return {.bytes = *bytes};
    }
    devour::agent::WindowsProtectionStateFileIoError writeAtomicProtected(
        const devour::agent::WindowsProtectionStateFile file, const std::span<const std::uint8_t> bytes) override
    {
        files[file == devour::agent::WindowsProtectionStateFile::Record ? 0U : 1U] =
            std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        return devour::agent::WindowsProtectionStateFileIoError::None;
    }
    devour::agent::WindowsProtectionStateFileRead readOwnerStopProtected(const std::size_t limit) override
    {
        using namespace devour::agent;
        if (!ownerStop) return {.error = WindowsProtectionStateFileIoError::NotFound};
        if (ownerStop->size() > limit) return {.error = WindowsProtectionStateFileIoError::Oversize};
        return {.bytes = *ownerStop};
    }
    devour::agent::WindowsProtectionStateFileIoError writeOwnerStopProtected(
        const std::span<const std::uint8_t> bytes) override
    {
        if (!ownerStopEnabled) return devour::agent::WindowsProtectionStateFileIoError::Unavailable;
        ownerStop = std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        return devour::agent::WindowsProtectionStateFileIoError::None;
    }
    devour::agent::WindowsProtectionStateFileRead readReplacementSessionProtected(const std::size_t limit) override
    {
        using namespace devour::agent;
        if (!replacement) return {.error = WindowsProtectionStateFileIoError::NotFound};
        if (replacement->size() > limit) return {.error = WindowsProtectionStateFileIoError::Oversize};
        return {.bytes = *replacement};
    }
    devour::agent::WindowsProtectionStateFileIoError writeReplacementSessionProtected(
        const std::span<const std::uint8_t> bytes) override
    {
        replacement = std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        return devour::agent::WindowsProtectionStateFileIoError::None;
    }
    std::optional<std::vector<std::uint8_t>> replacement;
    bool ownerStopEnabled{false};
    std::optional<std::vector<std::uint8_t>> ownerStop;
    std::array<std::optional<std::vector<std::uint8_t>>, 2U> files;
};

class ServiceWfpApi final : public devour::agent::IWindowsWfpNativeApi {
public:
    void interruptBlockingOpenOnly() noexcept override
    {
        nativeInterrupted = true;
        if (stoppedCleanupNative) stoppedCleanupNative->interruptBlockingOpenOnly();
    }
    bool reconcileAtomically(const devour::agent::WindowsWfpGuardDesiredState& value,
        const bool createIfAbsent) noexcept override
    { return reconcile(value, createIfAbsent, false); }
    bool reconcileAuthorizedSelectorPolicyAtomically(const devour::agent::WindowsWfpGuardDesiredState& value,
        const bool createIfAbsent) noexcept override
    { return reconcile(value, createIfAbsent, true); }
    bool observeExactly(const devour::agent::WindowsWfpGuardDesiredState& value) noexcept override
    { return policyPresent ? current == value : value.filters.empty() && value.tunnels.empty(); }
    bool disableGlobally() noexcept override { return removeOwnedPolicy(); }
    bool removeOwnedPolicy() noexcept override
    {
        if (!nativeCleanupLeaseAvailable) return false;
        nativeMetadataRetained = false; current = {}; policyPresent = false; return true;
    }
    bool removeOwnedBlocks() noexcept override
    {
        ++ordinaryBlockSweeps;
        if (!nativeCleanupLeaseAvailable) { ++nativeCleanupLeaseRefusals; return false; }
        nativeMetadataRetained = false; return removeBlocks(true);
    }
    bool removeOwnedBlocksForOwnerRelease() noexcept override
    { ++independentBlockSweeps; return removeBlocks(true); }
    bool removeOwnedGlobalBlocks() noexcept override
    {
        if (!nativeCleanupLeaseAvailable) { ++nativeCleanupLeaseRefusals; return false; }
        nativeMetadataRetained = false; return removeBlocks(false);
    }
    bool observeOwnedBlocksAbsent() noexcept override { return blocksAbsent(true); }
    bool observeOwnedGlobalBlocksAbsent() noexcept override { return blocksAbsent(false); }
    bool prepareOpenPolicy(const bool createIfAbsent) noexcept override
    { return prepareOpen(createIfAbsent, true); }
    bool prepareGlobalOpenPolicy(const bool createIfAbsent) noexcept override
    { return prepareOpen(createIfAbsent, false); }
    bool resetBlockingInterruptionAfterCleanup() noexcept override
    {
        ++resetCalls;
        const bool reset = resetAllowed && (!enforceNativeMetadataReset || !nativeMetadataRetained) && observeOwnedBlocksAbsent();
        if (reset) nativeInterrupted = false;
        return reset;
    }
    bool retireStoppedOwnerReleaseAfterCleanup() noexcept override
    {
        ++nativeMetadataRetirements;
        if (!nativeCleanupLeaseAvailable || !nativeRetirementAllowed ||
            !nativeInterrupted || !observeOwnedBlocksAbsent()) return false;
        nativeMetadataRetained = false;
        return true;
    }
    bool retireAndResetStoppedOwnerReleaseAfterCleanup() noexcept override
    {
        if (!stoppedCleanupNative) return IWindowsWfpNativeApi::retireAndResetStoppedOwnerReleaseAfterCleanup();
        ++nativeMetadataRetirements;
        if (!nativeCleanupLeaseAvailable || !nativeRetirementAllowed || !nativeInterrupted ||
            !observeOwnedBlocksAbsent() || !stoppedCleanupNative->retireAndResetStoppedOwnerReleaseAfterCleanup()) return false;
        nativeMetadataRetained = false;
        nativeInterrupted = false;
        return true;
    }
    std::optional<std::vector<devour::agent::WireGuardIpPrefix>> retainedLanRoutes() noexcept override
    { return current.retainedLanRoutes; }
    std::optional<bool> inversePolicyPresent() noexcept override
    {
        return std::ranges::any_of(current.filters, [](const auto& filter) {
            return !devour::agent::detail::windowsWfpOwnedBlockSweepIncludesRole(filter.role, false);
        });
    }
    devour::agent::WindowsWfpProtectionObservation observeProtectionPolicy() noexcept override
    {
        ++protectionObservations;
        using Observation = devour::agent::WindowsWfpProtectionObservation;
        return !policyPresent ? Observation::Absent : blocksAbsent(true) ? Observation::OwnedOpen : Observation::Protected;
    }
    devour::agent::WindowsWfpGuardDesiredState current;
    unsigned protectionObservations{0U};
    bool resetAllowed{true};
    unsigned resetCalls{0U};
    bool enforceNativeMetadataReset{false}, nativeMetadataRetained{false};
    unsigned ordinaryBlockSweeps{0U}, independentBlockSweeps{0U};
    bool nativeInterrupted{false};
    bool nativeRetirementAllowed{true};
    unsigned nativeMetadataRetirements{0U};
    bool nativeCleanupLeaseAvailable{true};
    unsigned nativeCleanupLeaseRefusals{0U};
    std::shared_ptr<devour::agent::WindowsSystemWfpNativeApi> stoppedCleanupNative;
private:
    bool reconcile(const devour::agent::WindowsWfpGuardDesiredState& value,
        const bool createIfAbsent, const bool authorizedSelectorReplacement) noexcept
    {
        if (!value.inverseMode && *inversePolicyPresent() && !authorizedSelectorReplacement) return false;
        if (!policyPresent && !createIfAbsent) return value.filters.empty() && value.tunnels.empty();
        current = value;
        policyPresent = true;
        nativeMetadataRetained = !value.filters.empty() || !value.tunnels.empty();
        return true;
    }
    bool blocksAbsent(const bool includeRetainedSplit) const noexcept
    {
        return std::ranges::none_of(current.filters, [includeRetainedSplit](const auto& filter) {
            return filter.action == devour::agent::WindowsWfpGuardAction::Block &&
                devour::agent::detail::windowsWfpOwnedBlockSweepIncludesRole(filter.role, includeRetainedSplit);
        });
    }
    bool removeBlocks(const bool includeRetainedSplit) noexcept
    {
        // This fake has only the last published live permits, with no stale
        // native debt. Full removal includes Q; global removal preserves all
        // retained selector roles, and each proof uses that same scope.
        std::erase_if(current.filters, [includeRetainedSplit](const auto& filter) {
            return filter.action == devour::agent::WindowsWfpGuardAction::Block &&
                devour::agent::detail::windowsWfpOwnedBlockSweepIncludesRole(filter.role, includeRetainedSplit);
        });
        current.globalGuardEnabled = false;
        current.retainedLanRoutes.clear();
        if (current.filters.empty()) { current = {}; policyPresent = false; }
        return blocksAbsent(includeRetainedSplit);
    }
    bool prepareOpen(const bool createIfAbsent, const bool includeRetainedSplit) noexcept
    {
        if (!removeBlocks(includeRetainedSplit)) return false;
        if (createIfAbsent) policyPresent = true;
        return blocksAbsent(includeRetainedSplit);
    }
    bool policyPresent{false};
};

// Production coordinator/runtime/session composition. Only native engine/WFP
// calls and protected-file IO are replaced. In particular, the release callback
// inspects the same adapter/debt/owner-permit dependencies as AgentServiceMain;
// a Prepared session release WAL is not invented as native network debt.
struct OwnerStopReconnectFixture {
    using ProtectionError = devour::agent::protection::ProtectionError;
    using ProtectionReleaseReason = devour::agent::protection::ProtectionReleaseReason;
    TemporaryDirectory temporary;
    std::shared_ptr<const AgentEncryptionIdentityMaterial> material{identity()};
    std::shared_ptr<FakeValidityClock> clock{std::make_shared<FakeValidityClock>()};
    std::shared_ptr<WindowsStageProfileJournal> stage{
        std::make_shared<WindowsStageProfileJournal>(temporary.path(), clock)};
    std::shared_ptr<WindowsWireGuardSessionJournal> durable{
        std::make_shared<WindowsWireGuardSessionJournal>(temporary.path())};
    std::shared_ptr<FaultingSessionJournal> journal{std::make_shared<FaultingSessionJournal>(durable)};
    std::array<std::shared_ptr<FakeAdapter>, 4U> engines{
        std::make_shared<FakeAdapter>(), std::make_shared<FakeAdapter>(),
        std::make_shared<FakeAdapter>(), std::make_shared<FakeAdapter>()};
    std::shared_ptr<VpnAdapterRegistry> adapters;
    std::shared_ptr<ServiceWfpApi> wfp{std::make_shared<ServiceWfpApi>()};
    std::shared_ptr<devour::agent::WindowsWireGuardWfpLeakGuard> guard{
        std::make_shared<devour::agent::WindowsWireGuardWfpLeakGuard>(wfp)};
    std::shared_ptr<FakeConnectWatchdog> watchdog{passiveWatchdog()};
    std::shared_ptr<WindowsWireGuardSession> session;
    std::shared_ptr<std::atomic<ProtectionReleaseReason>> releaseReason{
        std::make_shared<std::atomic<ProtectionReleaseReason>>(ProtectionReleaseReason::NormalPause)};
    std::shared_ptr<ServiceProtectionIo> ioOwner{std::make_shared<ServiceProtectionIo>()};
    ServiceProtectionIo& io{*ioOwner};
    devour::agent::WindowsProtectionStateStore store{ioOwner};
    std::unique_ptr<devour::agent::WindowsProtectionRuntime> runtime;
    std::unique_ptr<devour::agent::WindowsProtectionCoordinator> coordinator;
    devour::agent::AuthenticatedDiagnosticActor actor{
        devour::agent::DiagnosticActorTestFixture::scoped(std::make_shared<DiagnosticLifetime>())};
    std::array<std::string, 4U> candidates;
    bool nativeDebt{false};
    unsigned releaseRefusalsRemaining{0U}, releaseAttempts{0U}, debtProofs{0U};
    unsigned requestOrdinal{0U};
    bool ownerCleanupWakeRequested{false};
    unsigned ownerCleanupWakeRequests{0U};
    std::function<bool()> independentOpening;
    std::function<void()> beforeProtectionInterrupt;
    std::function<void()> cancellationSignalled;

    explicit OwnerStopReconnectFixture(const bool modernOwnerStop = false)
    {
        using namespace devour::agent;
        using namespace devour::agent::protection;
        auto request = stageRequest(material->identity, false, false, 30U, profileValidity());
        request.candidates.push_back(candidate("cccccccc-cccc-4ccc-8ccc-cccccccccccc", 3U, material->identity));
        request.candidates.push_back(candidate("dddddddd-dddd-4ddd-8ddd-dddddddddddd", 4U, material->identity));
        const std::array<std::pair<std::string, CandidateTransport>, 4U> protocols{{
            {"wg_adaptive", CandidateTransport::Udp}, {"amneziawg", CandidateTransport::Udp},
            {"xray_client", CandidateTransport::TcpTls}, {"hysteria2", CandidateTransport::UdpQuic}}};
        for (std::size_t index = 0U; index < engines.size(); ++index) {
            auto& selected = request.candidates[index];
            selected.protocol = protocols[index].first;
            selected.transport = protocols[index].second;
            candidates[index] = selected.id;
            auto sealed = sealCredentialEnvelope(material->identity,
                credentialEnvelopeContext(request, selected), wireGuardPlaintext(static_cast<std::uint8_t>(index + 1U)));
            expect(sealed.sealed(), "owner Stop reconnect fixture could not seal candidate");
            selected.encryptedConfiguration = std::move(*sealed.ciphertext);
            engines[index]->managedProtection = true;
            engines[index]->healthResult = {.engineHealthy = true, .nativeAuthenticated = true,
                .rxObserved = true, .rxBytes = 100U, .txBytes = 100U};
        }
        persist(*stage, request, true);
        adapters = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
            {ProtocolEngineKind::WireGuard, engines[0]}, {ProtocolEngineKind::AmneziaWireGuard, engines[1]},
            {ProtocolEngineKind::XrayReality, engines[2]}, {ProtocolEngineKind::Hysteria2, engines[3]}});
        session = std::make_shared<WindowsWireGuardSession>(material, stage, journal, adapters,
            healthyProbe(), watchdog, std::shared_ptr<INetworkScopeProvider>{}, clock, [this] {
                const auto current = durable->load();
                const bool explicitRelease = current.loaded() &&
                    current.record->operation == WindowsWireGuardSessionOperation::ReleaseProtection &&
                    current.record->phase == WindowsWireGuardSessionJournalPhase::Prepared;
                if (explicitRelease) {
                    ++releaseAttempts;
                    if (releaseRefusalsRemaining != 0U) { --releaseRefusalsRemaining; return false; }
                }
                if (nativeDebt || adapters->hasInstances()) return false;
                // Initial recovery may prove an already-open native policy;
                // later mutation requires the coordinator's exact release permit.
                if (!coordinator) return wfp->observeProtectionPolicy() == WindowsWfpProtectionObservation::Absent;
                return coordinator->allowsNativeRelease(releaseReason->load()) && guard->disableGlobalGuard();
            });
        expect(session->recover().succeeded(), "owner Stop reconnect session recovery failed");
        runtime = std::make_unique<WindowsProtectionRuntime>(WindowsProtectionRuntimeConfig{
            .session = session, .stageJournal = stage, .sessionJournal = journal,
            .adapters = adapters, .guard = guard, .clock = clock,
            .allNetworkDebtsClean = [this] { ++debtProofs; return !nativeDebt; }, .releaseReason = releaseReason});
        WindowsProtectionCoordinatorConfig config;
        config.machineSessionId.fill(29U);
        config.emergencyReleaseOwnedPolicy = [this] {
            return (!independentOpening || independentOpening()) && wfp->removeOwnedBlocksForOwnerRelease();
        };
        config.interruptOwnedProtection = [this] {
            if (beforeProtectionInterrupt) beforeProtectionInterrupt();
            guard->interruptBlockingOpenOnly();
        };
        config.cancelUnreadyConnect = [this] {
            session->requestConnectCancellation();
            if (cancellationSignalled) cancellationSignalled();
        };
        if (modernOwnerStop) config.ownerReleaseCleanupRequested = [this] {
            ownerCleanupWakeRequested = true;
            ++ownerCleanupWakeRequests;
        };
        coordinator = std::make_unique<WindowsProtectionCoordinator>(store, *runtime, config);
        expect(coordinator->initialize().error == ProtectionError::None,
            "owner Stop reconnect coordinator initialization failed");
    }

    void selectNormalMode()
    {
        using namespace devour::agent;
        LocalAgentWireRequest mode;
        mode.command = LocalAgentCommand::SetProtectionMode;
        mode.context = {.requestId = "owner-stop-normal-mode", .deadlineUnixMilliseconds = 1234,
            .idempotencyKey = "owner-stop-normal-mode-key"};
        mode.protectionMutation = ProtectionMutation{.expected = coordinator->captureGeneration(),
            .mode = protection::ProtectionMode::Normal};
        const auto selected = coordinator->handle(actor, mode, coordinator->captureGeneration(), [] {
            return LocalAgentWireResponse{};
        });
        expect(selected.protection && selected.protection->error == ProtectionError::None,
            "owner Stop reconnect fixture could not select Normal protection");
    }

    [[nodiscard]] devour::agent::LocalAgentWireResponse connect(const std::size_t protocol)
    {
        using namespace devour::agent;
        auto selected = selection(); selected.candidateId = candidates[protocol];
        const auto ordinal = ++requestOrdinal;
        LocalAgentWireRequest request;
        request.command = LocalAgentCommand::ConnectSession;
        request.context = {.requestId = "owner-reconnect-" + std::to_string(ordinal),
            .deadlineUnixMilliseconds = 1234, .idempotencyKey = "owner-reconnect-key-" + std::to_string(ordinal)};
        request.sessionSelection = selected;
        const auto key = connectKey(static_cast<char>('1' + ordinal));
        return coordinator->handle(actor, request, coordinator->captureGeneration(), [&] {
            // The production pipe's admitted cancellation begin invokes this
            // service callback only after coordinator admission succeeds.
            session->resetConnectCancellation();
            const auto result = session->connect(selected, key);
            if (result.succeeded()) expect(session->acknowledge(key), "owner reconnect Connect ACK failed");
            return LocalAgentWireResponse{.requestId = request.context.requestId,
                .session = LocalAgentSessionResult{.sessionError = result.error,
                    .state = LocalAgentConnectionState::Connected, .selection = selected}};
        });
    }

    void hold(const std::size_t protocol)
    {
        clock->advance(1U);
        ++engines[protocol]->healthResult.rxBytes;
        const auto health = session->health();
        expect(health.succeeded() && health.snapshot && health.snapshot->engineHealthy &&
            health.snapshot->nativeAuthenticated && health.snapshot->rxObserved &&
            watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
            "owner Stop reconnect fixture did not hold authenticated Online health");
        (void)coordinator->observeConnection();
    }

    [[nodiscard]] devour::agent::LocalAgentWireResponse stop(const bool deadlineBeforeCleanup = false)
    {
        using namespace devour::agent;
        LocalAgentWireRequest release;
        release.command = LocalAgentCommand::ReleaseOwnedProtection;
        release.context = {.requestId = "owner-stop-" + std::to_string(requestOrdinal),
            .deadlineUnixMilliseconds = 1234, .idempotencyKey = "owner-stop-key-" + std::to_string(requestOrdinal)};
        release.protectionMutation = ProtectionMutation{.expected = coordinator->captureGeneration()};
        const auto opened = coordinator->handle(actor, release, coordinator->captureGeneration(), [] {
            return LocalAgentWireResponse{};
        });
        expect(opened.protection && opened.protection->error == ProtectionError::DurableWriteRequired &&
            opened.protection->phase == protection::ProtectionPhase::IdleOpen,
            "ordinary owner Stop did not reproduce command 28 DurableWriteRequired");
        if (deadlineBeforeCleanup) {
            expect(watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop,
                "owner Stop cancellation did not reach production deadline/terminal cleanup");
        }
        LocalAgentWireRequest cleanup;
        cleanup.command = LocalAgentCommand::DisconnectSession;
        cleanup.context = {.requestId = "owner-stop-cleanup-" + std::to_string(requestOrdinal),
            .deadlineUnixMilliseconds = 1234,
            .idempotencyKey = "owner-stop-cleanup-key-" + std::to_string(requestOrdinal)};
        return coordinator->handle(actor, cleanup, coordinator->captureGeneration(), [] {
            throw std::runtime_error("owner Stop bypassed production runtime cleanup");
            return LocalAgentWireResponse{};
        });
    }

    [[nodiscard]] devour::agent::LocalAgentWireResponse modernOwnerStopOnly()
    {
        using namespace devour::agent;
        LocalAgentWireRequest release;
        release.command = LocalAgentCommand::ReleaseOwnedProtection;
        release.context = {.requestId = "modern-owner-stop-" + std::to_string(requestOrdinal),
            .deadlineUnixMilliseconds = 1234,
            .idempotencyKey = "release-owned-protection:77777777-7777-4777-8777-777777777777:" +
                std::to_string(requestOrdinal)};
        release.protectionMutation = ProtectionMutation{.expected = coordinator->captureGeneration()};
        return coordinator->handle(actor, release, coordinator->captureGeneration(), [] {
            throw std::runtime_error("modern owner Stop dispatched a legacy session command");
            return LocalAgentWireResponse{};
        });
    }

    [[nodiscard]] devour::agent::WindowsProtectionCoordinatorSnapshot runOwnerCleanupTimer()
    {
        expect(ownerCleanupWakeRequested, "modern command 28 did not notify the service cleanup executor");
        ownerCleanupWakeRequested = false;
        // Execute the production timer entry point after the independent IPC
        // response returns. The notification grants no release/Connect rights
        // and never invokes native cleanup inside command 28's response budget.
        return coordinator->tick();
    }
};

void productionModernOwnerStopFencesBeforeOpeningAndDefersSessionTeardown()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    OwnerStopReconnectFixture fixture(true);
    fixture.selectNormalMode();
    const auto first = fixture.connect(0U);
    expect(first.session && first.session->succeeded(), "ordered Stop initial Connect");
    fixture.hold(0U);
    bool opening = false, canceledAfterProof = false, fencedWithoutTeardown = false;
    fixture.independentOpening = [&] {
        opening = true;
        // Execute the real session monitor at the exact independent sweep
        // boundary. Before the repair, its cancellation branch eagerly runs
        // teardown here, competing for the native WFP writer inside Stop.
        fencedWithoutTeardown = fixture.wfp->nativeInterrupted && !fixture.guard->blockingEnabled() &&
            fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue &&
            fixture.adapters->hasInstances();
        return true;
    };
    fixture.cancellationSignalled = [&] {
        canceledAfterProof = opening && fixture.wfp->observeOwnedBlocksAbsent();
    };
    const auto stopped = fixture.modernOwnerStopOnly();
    expect(fencedWithoutTeardown && canceledAfterProof && stopped.protection &&
        stopped.protection->phase == ProtectionPhase::IdleOpen &&
        stopped.protection->observed == ProtectionObservation::Open &&
        stopped.protection->error == ProtectionError::DurableWriteRequired && fixture.adapters->hasInstances(),
        "command 28 woke native session teardown before independent opening or confirmed without fresh Open");
    fixture.independentOpening = {};
    fixture.cancellationSignalled = {};
    expect(fixture.runOwnerCleanupTimer().error == ProtectionError::None,
        "ordered Stop timer did not finish its separate native cleanup");
    const auto second = fixture.connect(0U);
    expect(second.session && second.session->succeeded(), "ordered Stop poisoned the next WG Connect");
    fixture.hold(0U);
    (void)fixture.modernOwnerStopOnly();
    expect(fixture.runOwnerCleanupTimer().error == ProtectionError::None, "ordered successor Stop cleanup");
}

void productionModernOwnerStopConfirmsWhileActualNativeStateMutexIsHeld()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    class GatedProof final : public IWindowsWfpOwnedBlockProof {
    public:
        std::promise<void> entered, resume, contended;
        std::shared_future<void> release{resume.get_future().share()};
        std::atomic<unsigned> observations{0U};
        std::atomic<bool> contentionPublished{false};
        WindowsWfpOwnedBlockObservation observeOwnedBlockDebt() noexcept override
        {
            if (observations.fetch_add(1U) == 0U) { entered.set_value(); release.wait(); }
            return WindowsWfpOwnedBlockObservation::Absent;
        }
        void cleanupLeaseContended() noexcept override
        { if (!contentionPublished.exchange(true)) contended.set_value(); }
    };
    struct HeldState {
        std::shared_ptr<GatedProof> proof{std::make_shared<GatedProof>()};
        std::shared_ptr<WindowsSystemWfpNativeApi> native{std::make_shared<WindowsSystemWfpNativeApi>(proof)};
        std::future<void> entered{proof->entered.get_future()}, contended{proof->contended.get_future()};
        std::future<WindowsWfpOwnedBlockObservation> holder{std::async(std::launch::async,
            [held = native] { return held->observeOwnedBlockDebt(); })};
        bool resumed{false};
        void release() { if (!resumed) { resumed = true; proof->resume.set_value(); } }
        ~HeldState() { release(); if (holder.valid()) (void)holder.get(); }
    } held;
    OwnerStopReconnectFixture fixture(true);
    fixture.selectNormalMode();
    const auto first = fixture.connect(0U);
    expect(first.session && first.session->succeeded(), "actual-State Stop initial Connect");
    fixture.hold(0U);
    expect(held.entered.wait_for(std::chrono::seconds(2)) == std::future_status::ready,
        "actual-State Stop holder did not acquire the production State mutex");
    fixture.wfp->stoppedCleanupNative = held.native;
    const auto started = std::chrono::steady_clock::now();
    auto stopping = std::async(std::launch::async, [&] { return fixture.modernOwnerStopOnly(); });
    const bool withinBudget = stopping.wait_for(std::chrono::milliseconds(1500)) == std::future_status::ready;
    if (!withinBudget) held.release();
    const auto stopped = stopping.get();
    const auto stopDuration = std::chrono::steady_clock::now() - started;
    std::cout << "[STOP_TIMING] actual State mutex held: " <<
        std::chrono::duration_cast<std::chrono::microseconds>(stopDuration).count() << " microseconds\n";
    expect(withinBudget && stopDuration < std::chrono::seconds(2) && stopped.protection &&
        stopped.protection->phase == ProtectionPhase::IdleOpen && stopped.protection->observed == ProtectionObservation::Open &&
        stopped.protection->error == ProtectionError::DurableWriteRequired && held.proof->observations == 1U &&
        !held.proof->contentionPublished && fixture.adapters->hasInstances(),
        "Stop RPC waited for the 2500 ms State reset/teardown lease or lacked confirmed exact-owned Open");
    auto cleanup = std::async(std::launch::async, [&] { return fixture.runOwnerCleanupTimer(); });
    const bool waitedOutsideRpc = held.contended.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
    // This is transient contention inside the production 75 ms acquisition
    // budget. A holder beyond that deadline now correctly leaves cleanup debt;
    // the WFP composition regression covers that refusal and its safe retry.
    const bool completedBeforeRelease = cleanup.wait_for(std::chrono::milliseconds(15)) == std::future_status::ready;
    held.release();
    const auto cleaned = cleanup.get();
    expect(waitedOutsideRpc && !completedBeforeRelease && cleaned.error == ProtectionError::None &&
        held.proof->observations == 3U && !fixture.adapters->hasInstances(),
        "Stop did not leave the literal contended State wait and both fresh native proofs to its cleanup executor");
    const auto second = fixture.connect(0U);
    expect(second.session && second.session->succeeded(), "confirmed Stop plus actual-State contention poisoned next WG Connect");
    fixture.hold(0U);
    (void)fixture.modernOwnerStopOnly();
    expect(fixture.runOwnerCleanupTimer().error == ProtectionError::None,
        "actual-State successor Stop did not finish native cleanup");
}

void productionModernOwnerStopRefusesUnprovenOpeningAndRetriesFreshProof()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    for (const bool interruptionThrows : {false, true}) {
        OwnerStopReconnectFixture fixture(true);
        fixture.selectNormalMode();
        const auto first = fixture.connect(0U);
        expect(first.session && first.session->succeeded(), "unproven Stop initial Connect");
        fixture.hold(0U);
        bool canceled = false;
        if (interruptionThrows) fixture.beforeProtectionInterrupt = [] { throw std::runtime_error("native fence unavailable"); };
        fixture.independentOpening = [=] { return interruptionThrows; };
        fixture.cancellationSignalled = [&] { canceled = true; };
        const auto refused = fixture.modernOwnerStopOnly();
        expect(refused.protection && refused.protection->error == ProtectionError::RecoveryRequired &&
            refused.protection->observed != ProtectionObservation::Open && canceled &&
            (interruptionThrows ? fixture.wfp->independentBlockSweeps != 0U && fixture.wfp->observeOwnedBlocksAbsent()
                : fixture.wfp->nativeInterrupted),
            "failed independent transaction/native fence falsely confirmed Stop or skipped opening/cancellation");
        fixture.beforeProtectionInterrupt = {};
        fixture.independentOpening = [] { return true; };
        const auto retried = fixture.modernOwnerStopOnly();
        expect(retried.protection && retried.protection->phase == ProtectionPhase::IdleOpen &&
            retried.protection->observed == ProtectionObservation::Open &&
            retried.protection->error == ProtectionError::DurableWriteRequired,
            "Stop retry reused failed opening/interruption instead of a new fenced absence proof");
        fixture.independentOpening = {};
        fixture.cancellationSignalled = {};
        expect(fixture.runOwnerCleanupTimer().error == ProtectionError::None, "retried Stop cleanup did not complete");
        const auto second = fixture.connect(0U);
        expect(second.session && second.session->succeeded(), "fresh independent Stop retry poisoned next WG Connect");
        fixture.hold(0U);
        (void)fixture.modernOwnerStopOnly();
        expect(fixture.runOwnerCleanupTimer().error == ProtectionError::None, "retried successor Stop cleanup");
    }
}

void productionModernOwnerStopCompletesThroughItsServiceTimerWithoutCommand4()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    for (const bool deadlineBeforeTimer : {false, true}) {
        OwnerStopReconnectFixture fixture(true);
        fixture.selectNormalMode();
        std::optional<std::size_t> previousCleanSweeps;
        unsigned previousReleaseAttempts = 0U;
        const auto sweeps = [&] {
            std::size_t count = 0U;
            for (const auto& engine : fixture.engines) count += engine->destroyAllCalls;
            return count;
        };
        for (const auto protocol : {0U, 0U, 1U, 2U, 3U}) {
            const auto connected = fixture.connect(protocol);
            expect(connected.session && connected.session->succeeded(),
                "modern command 28-only Stop blocked a same/WG/AWG/Xray/Hy2 successor Connect");
            expect(!previousCleanSweeps || (sweeps() == *previousCleanSweeps &&
                fixture.releaseAttempts == previousReleaseAttempts),
                "successor Connect performed cleanup already owed to the modern Stop timer");
            fixture.hold(protocol);
            const auto beforeWake = fixture.ownerCleanupWakeRequests;
            const auto opened = fixture.modernOwnerStopOnly();
            expect(opened.protection && opened.protection->phase == ProtectionPhase::IdleOpen &&
                opened.protection->error == ProtectionError::DurableWriteRequired &&
                fixture.ownerCleanupWakeRequests == beforeWake + 1U && fixture.wfp->observeOwnedBlocksAbsent(),
                "modern command 28 did not independently open and schedule its own cleanup");
            if (deadlineBeforeTimer) expect(fixture.watchdog->evaluate(false) ==
                WindowsWireGuardConnectWatchdogDecision::Stop,
                "modern Stop did not reproduce cancellation/deadline before its service timer");
            const auto completed = fixture.runOwnerCleanupTimer();
            const auto durable = fixture.store.load();
            const auto sessionStatus = fixture.session->status();
            expect(completed.error == ProtectionError::None && durable.loaded() &&
                durable.record->mode == ProtectionMode::Normal && durable.record->phase == ProtectionPhase::IdleOpen &&
                !durable.record->pendingTransition && !durable.record->pendingStage &&
                durable.record->lastError == ProtectionError::None &&
                sessionStatus.state == LocalAgentConnectionState::Disconnected && sessionStatus.result.succeeded() &&
                !fixture.adapters->hasInstances(),
                "modern command 28-only Stop required another IPC to complete durable owner release");
            previousCleanSweeps = sweeps();
            previousReleaseAttempts = fixture.releaseAttempts;
        }
    }
    // A timer wake is only execution scheduling. Real network debt or an
    // unavailable native reset lease remains pending and blocks new effects;
    // once that exact dependency recovers, Connect owns one bounded retry.
    for (const bool networkDebt : {false, true}) {
        OwnerStopReconnectFixture fixture(true);
        fixture.selectNormalMode();
        const auto first = fixture.connect(0U);
        expect(first.session && first.session->succeeded(), "modern pending Stop first Connect failed");
        fixture.hold(0U);
        fixture.nativeDebt = networkDebt;
        fixture.wfp->nativeRetirementAllowed = networkDebt;
        const auto opened = fixture.modernOwnerStopOnly();
        expect(opened.protection && opened.protection->error == ProtectionError::DurableWriteRequired &&
            fixture.wfp->observeOwnedBlocksAbsent(), "modern pending Stop failed its independent opening");
        (void)fixture.runOwnerCleanupTimer();
        const auto before = fixture.engines[0]->nextHandle;
        const auto blocked = fixture.connect(0U);
        expect((!blocked.session || !blocked.session->succeeded()) && fixture.engines[0]->nextHandle == before,
            "modern Stop timer cleared unresolved network debt or native retirement refusal");
        fixture.nativeDebt = false;
        fixture.wfp->nativeRetirementAllowed = true;
        const auto recovered = fixture.connect(1U);
        expect(recovered.session && recovered.session->succeeded(),
            "modern Stop's exact recovered debt could not finish on request-entry retry");
        fixture.hold(1U);
        (void)fixture.modernOwnerStopOnly();
        const auto completed = fixture.runOwnerCleanupTimer();
        expect(completed.error == ProtectionError::None && !fixture.adapters->hasInstances(),
            "modern recovered successor Stop left owner cleanup debt");
    }
}

void productionOwnerStopReconnectsSameAndSequentialProtocols()
{
    for (const bool deadline : {false, true}) {
        OwnerStopReconnectFixture fixture;
        std::optional<std::size_t> cleanStopSweeps;
        const auto sweeps = [&] {
            std::size_t count = 0U;
            for (const auto& engine : fixture.engines) count += engine->destroyAllCalls;
            return count;
        };
        for (const auto protocol : {0U, 0U, 1U, 2U, 3U}) {
            const auto connected = fixture.connect(protocol);
            expect(connected.session && connected.session->succeeded(),
                "ordinary command 28/4 Stop left owner-release debt before same/WG/AWG/Xray/Hy2 Connect");
            expect(!cleanStopSweeps || sweeps() == *cleanStopSweeps,
                "debt-free successor Connect repeated an all-engine cleanup sweep");
            fixture.hold(protocol);
            const auto stopped = fixture.stop(deadline);
            expect(stopped.session && stopped.session->succeeded() && !fixture.adapters->hasInstances(),
                "ordinary owner Stop did not complete its production session cleanup");
            cleanStopSweeps = sweeps();
        }
    }
}

void liveDeadlineStopLegacyCleanupMustNotReplaceAcceptedOwnerRelease()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    TemporaryDirectory diagnosticsDirectory;
    struct StopDiagnostics { ~StopDiagnostics() { devour::diagnostics::stop(); } } stopDiagnostics;
    expect(devour::diagnostics::start({.directory = diagnosticsDirectory.path() / "diagnostics",
        .role = devour::diagnostics::Role::Agent}), "live Stop diagnostics did not start");
    for (const auto successor : {0U, 1U, 2U, 3U}) {
        OwnerStopReconnectFixture fixture(true);
        fixture.io.ownerStopEnabled = true;
        fixture.selectNormalMode();
        expect(fixture.connect(0U).session->succeeded(), "live Stop first WG Connect failed");
        fixture.hold(0U);
        // The service cancellation callback may run while command 28's IPC
        // is still in flight. Reproduce the actual terminal session receipt,
        // including the missing owner release permit, before its adoption.
        fixture.session->requestConnectCancellation();
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop,
            "live Stop did not emit cancellation deadline");
        const auto terminal = fixture.session->status();
        expect(terminal.state == LocalAgentConnectionState::Disconnected &&
            terminal.result.error == LocalAgentSessionError::ConnectDeadlineExceeded,
            "live Stop must retain terminal deadline 13");
        const auto opened = fixture.modernOwnerStopOnly();
        expect(opened.protection &&
            opened.protection->error == ProtectionError::DurableWriteRequired &&
            opened.protection->phase == ProtectionPhase::IdleOpen,
            "live command 28 must retain Rejected/DurableWriteRequired with Internet open");
        const auto stoppedGeneration = fixture.coordinator->captureGeneration();
        expect(fixture.store.loadOwnerStop().tombstone.has_value(),
            "live accepted Stop did not persist its independent tombstone");
        fixture.wfp->nativeCleanupLeaseAvailable = false;
        (void)fixture.runOwnerCleanupTimer();
        const auto before = fixture.engines[successor]->nextHandle;
        const auto refused = fixture.connect(successor);
        expect((!refused.session || !refused.session->succeeded()) &&
            fixture.engines[successor]->nextHandle == before,
            "live busy native cleanup lease must fence fresh engine work");
        // The CLI always sends legacy release (7) after failed Connect. This
        // is completion of the accepted command 28, not a new owner Release.
        LocalAgentWireRequest cleanup;
        cleanup.command = LocalAgentCommand::ReleaseProtection;
        cleanup.context = {.requestId = "live-cli-failed-connect-cleanup",
            .deadlineUnixMilliseconds = 1234,
            .idempotencyKey = "release-protection:88888888-8888-4888-8888-888888888888"};
        const auto stillBusy = fixture.coordinator->handle(fixture.actor, cleanup,
            fixture.coordinator->captureGeneration(), [] { return LocalAgentWireResponse{}; });
        expect(stillBusy.session && !stillBusy.session->succeeded() &&
            fixture.engines[successor]->nextHandle == before &&
            fixture.coordinator->captureGeneration() == stoppedGeneration,
            "CLI cleanup 7 acknowledged unresolved native debt or changed Stop authority");
        fixture.wfp->nativeCleanupLeaseAvailable = true;
        const auto completed = fixture.coordinator->handle(fixture.actor, cleanup,
            fixture.coordinator->captureGeneration(), [] { return LocalAgentWireResponse{}; });
        expect(completed.session && completed.session->succeeded() &&
            fixture.coordinator->captureGeneration() == stoppedGeneration,
            "CLI cleanup 7 replaced accepted owner Stop generation instead of completing it");
        const auto durable = fixture.store.load();
        expect(durable.loaded() && durable.record->generation == stoppedGeneration &&
            durable.record->phase == ProtectionPhase::IdleOpen &&
            durable.record->lastError == ProtectionError::None &&
            !durable.record->pendingTransition && !durable.record->pendingStage,
            "CLI cleanup 7 falsely acknowledged an undurable owner Stop");
        const auto reconnected = fixture.connect(successor);
        expect(reconnected.session && reconnected.session->succeeded(),
            "live deadline Stop/221/CLI cleanup 7 poisoned same or other protocol reconnect");
        fixture.hold(successor);
        (void)fixture.modernOwnerStopOnly();
        expect(fixture.runOwnerCleanupTimer().error == ProtectionError::None,
            "live successor Stop did not durably settle");
    }
    devour::diagnostics::stop();
    expect(!devour::diagnostics::status().writeFailed && devour::diagnostics::status().dropped == 0U,
        "live Stop diagnostics were lost");
    std::ifstream input(diagnosticsDirectory.path() / "diagnostics" / "diagnostic-current.jsonl");
    unsigned deadlines = 0U, failedTerminalReleases = 0U, refusedConnects = 0U, explainedDebts = 0U;
    std::string line;
    while (std::getline(input, line)) {
        const auto event = nlohmann::json::parse(line);
        const auto& fields = event.at("fields");
        if (event.at("event") == "deadline_expired" && fields.value("agent_error", 0U) == 13U) ++deadlines;
        if (event.at("event") == "protection_release" && fields.value("operation", 0U) == 3U &&
            fields.value("agent_error", 0U) == 12U) ++failedTerminalReleases;
        if (fields.value("operation", 0U) == 760U && fields.value("native_substep", 0U) == 221U) ++refusedConnects;
        if (fields.value("operation", 0U) == 779U && fields.value("native_substep", 0U) == 221U &&
            fields.value("cleanup_debt_kind", 0U) == 8U &&
            (fields.value("cleanup_debt_predicate", 0U) & 3U) == 3U &&
            (fields.value("cleanup_debt_predicate", 0U) & 8U) == 0U) ++explainedDebts;
    }
    expect(deadlines >= 4U && failedTerminalReleases >= 4U && refusedConnects == 4U && explainedDebts == 4U,
        "live regression did not execute deadline13/release12/221 or expose exact NativeReset debt predicates");
}

void productionOwnerStopRetriesTransientReleaseBeforeNextConnect()
{
    OwnerStopReconnectFixture fixture;
    expect(fixture.connect(0U).session->succeeded(), "transient owner release first Connect failed");
    fixture.hold(0U);
    fixture.releaseRefusalsRemaining = 1U;
    (void)fixture.stop(true);
    expect(fixture.releaseRefusalsRemaining == 0U,
        "transient owner release fixture did not reach the native release boundary");
    const auto next = fixture.connect(0U);
    expect(next.session && next.session->succeeded() && fixture.engines[0]->active(),
        "request-entry owner cleanup replayed a failed release receipt instead of bounded recovery");
    fixture.hold(0U);
    expect(fixture.stop().session->succeeded(), "recovered owner release successor Stop failed");
}

void productionOwnerStopRetiresNativeMetadataBeforeResetAndNextConnect()
{
    for (const bool deadline : {false, true}) {
        OwnerStopReconnectFixture fixture;
        fixture.wfp->enforceNativeMetadataReset = true;
        fixture.selectNormalMode();
        const auto first = fixture.connect(0U);
        expect(first.session && first.session->succeeded(), "native metadata first Connect failed");
        fixture.hold(0U);
        expect(fixture.wfp->nativeMetadataRetained,
            "Normal Connect did not populate the native lastDesired/protectionRequested model");
        // The independent BLOCK sweep does not take the ordinary native
        // cleanup lease. Its successful absence proof can populate the
        // wrapper's Open cache while serialized native metadata retirement
        // is temporarily busy. This models a bounded native lease refusal,
        // not the tolerated ERROR_NOT_FOUND cleanup diagnostic.
        fixture.wfp->nativeCleanupLeaseAvailable = false;
        (void)fixture.stop(deadline);
        expect(fixture.wfp->independentBlockSweeps != 0U &&
            fixture.wfp->nativeCleanupLeaseRefusals != 0U && fixture.wfp->nativeMetadataRetained &&
            fixture.wfp->observeOwnedBlocksAbsent(),
            "owner Stop fixture did not retain native metadata after independent BLOCK absence");
        fixture.wfp->nativeCleanupLeaseAvailable = true;
        const auto next = fixture.connect(0U);
        expect(next.session && next.session->succeeded(),
            "native lastDesired/protectionRequested survived independent Stop and poisoned interruption reset");
        expect(fixture.wfp->nativeMetadataRetirements != 0U,
            "owner cleanup bypassed serialized native metadata retirement before strict reset");
        fixture.hold(0U);
        expect(fixture.stop().session->succeeded(), "native metadata successor cleanup failed");
    }
}

void productionOwnerStopRetriesTimedOutEngineCleanup()
{
    OwnerStopReconnectFixture fixture;
    const auto first = fixture.connect(0U);
    expect(first.session && first.session->succeeded(), "timed-out owner Stop first Connect failed");
    fixture.hold(0U);
    fixture.engines[0]->disconnectError = WindowsWireGuardAdapterError::AdapterOperationTimedOut;
    const auto stopped = fixture.stop(true);
    expect(stopped.session && !stopped.session->succeeded() && fixture.engines[0]->active(),
        "timed-out owner Stop invented native cleanup completion");
    const auto before = fixture.engines[0]->nextHandle;
    const auto blocked = fixture.connect(0U);
    expect((!blocked.session || !blocked.session->succeeded()) &&
        fixture.engines[0]->nextHandle == before,
        "Connect created a second instance while timed-out native cleanup was still pending");
    fixture.engines[0]->disconnectError = WindowsWireGuardAdapterError::None;
    const auto next = fixture.connect(0U);
    expect(next.session && next.session->succeeded() && fixture.engines[0]->nextHandle > before,
        "bounded request-entry retry could not finish a recovered native teardown");
    fixture.hold(0U);
    expect(fixture.stop().session->succeeded(), "timed-out cleanup successor Stop failed");
}

void productionOwnerStopCannotClearNativeDebtAckOrResetFailures()
{
    enum class Fence { NativeDebt, JournalAck, NativeReset, NativeRetirementBusy };
    for (const auto fence : {Fence::NativeDebt, Fence::JournalAck, Fence::NativeReset, Fence::NativeRetirementBusy}) {
        OwnerStopReconnectFixture fixture;
        expect(fixture.connect(0U).session->succeeded(), "owner release fence first Connect failed");
        fixture.hold(0U);
        fixture.nativeDebt = fence == Fence::NativeDebt;
        fixture.journal->failMarkAcknowledged = fence == Fence::JournalAck;
        fixture.wfp->resetAllowed = fence != Fence::NativeReset;
        fixture.wfp->nativeRetirementAllowed = fence != Fence::NativeRetirementBusy;
        (void)fixture.stop(true);
        const auto before = fixture.engines[0]->nextHandle;
        const auto refused = fixture.connect(0U);
        expect((!refused.session || !refused.session->succeeded()) &&
            fixture.engines[0]->nextHandle == before && !fixture.adapters->hasInstances(),
            "new Connect crossed unresolved native debt, failed durable ACK or interruption reset");
        fixture.nativeDebt = false;
        fixture.journal->failMarkAcknowledged = false;
        fixture.wfp->resetAllowed = true;
        fixture.wfp->nativeRetirementAllowed = true;
        const auto recovered = fixture.connect(1U);
        expect(recovered.session && recovered.session->succeeded(),
            "owner release fence remained absorbing after its exact dependency recovered");
        fixture.hold(1U);
        expect(fixture.stop().session->succeeded(), "owner release fence successor cleanup failed");
    }
}

void admissionRestoresEagerDebtInspectionAndKeepsStrictProofsFresh()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    struct Scopes final : IWindowsClientUserScopes {
        WindowsClientUserPolicy enrolled{.allowedSids = {"S-1-5-21-1-2-3-1001"},
            .knownSids = {"S-1-5-21-1-2-3-1001"}, .legacySid = "S-1-5-21-1-2-3-1001", .epoch = 100U};
        std::optional<WindowsClientUserPolicy> policy() override { return enrolled; }
        bool current(const AuthenticatedDiagnosticActor&) override { return admitted; }
        std::shared_ptr<const WindowsClientUserScope> resolve(const AuthenticatedDiagnosticActor&) override { return {}; }
        bool allScopesSane() override { return true; }
        bool admitted{true};
    };
    OwnLeaseSessionFixture fixture;
    const auto scopes = std::make_shared<Scopes>();
    const auto caller = DiagnosticActorTestFixture::forUser(std::make_shared<DiagnosticLifetime>(),
        scopes->enrolled.allowedSids.front(), scopes->enrolled.epoch);
    const auto adapters = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
        {ProtocolEngineKind::WireGuard, fixture.adapter}});
    const auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(std::make_shared<ServiceWfpApi>());
    fixture.session = std::make_shared<WindowsWireGuardSession>(fixture.material, fixture.stage, fixture.journal,
        adapters, fixture.probe, fixture.watchdog, std::shared_ptr<INetworkScopeProvider>{}, fixture.clock,
        [] { return true; });
    expect(fixture.session->recover().succeeded(), "lazy proof fixture recovery failed");
    unsigned strictProofs = 0U, independentProofs = 0U;
    bool strictClean = true;
    WindowsProtectionRuntime runtime({.session = fixture.session, .stageJournal = fixture.stage,
        .sessionJournal = fixture.journal, .adapters = adapters, .guard = guard, .clock = fixture.clock,
        .allNetworkDebtsClean = [&] { ++strictProofs; return strictClean; },
        .releaseReason = std::make_shared<std::atomic<ProtectionReleaseReason>>(ProtectionReleaseReason::NormalPause),
        .userScopes = scopes, .boundPrincipal = caller.principalKey(), .machineRoot = fixture.temporary.path(),
        .independentNetworkDebtsClean = [&] { ++independentProofs; return true; }});
    JournalRecord record;
    record.mode = ProtectionMode::NoBlocking;
    record.phase = ProtectionPhase::IdleOpen;
    record.owner = {.principalDigest = caller.principalKey(), .logonDigest = caller.logonKey(),
        .authorizationEpoch = caller.authorizationEpoch()};
    record.generation.machineSessionId.fill(1U);
    record.generation.value = 3U; record.generationFloor = 2U;
    LocalAgentWireRequest request;
    for (const auto command : {LocalAgentCommand::ConnectSession, LocalAgentCommand::SessionStatus,
            LocalAgentCommand::SetSplitTunnelPolicy}) {
        request.command = command;
        expect(runtime.admitUserCommand(caller, request, record, record.generation) == ProtectionError::None,
            "eager same-owner command changed admission");
    }
    expect(strictProofs == 0U && independentProofs == 3U,
        "same-owner admission omitted the restored fresh machine debt proofs");
    request.command = LocalAgentCommand::UpdatePrepare;
    expect(runtime.admitUserCommand(caller, request, record, record.generation) == ProtectionError::None &&
        strictProofs == 1U && independentProofs == 3U,
        "update admission skipped its strict debt inspection");
    record.owner.principalDigest.fill(7U);
    record.idempotencyReceiptCount = 1U;
    auto& receipt = record.idempotencyReceipts[0];
    receipt.command = ProtectionCommandKind::Release; receipt.generation = record.generation;
    receipt.completed = true; receipt.result = ProtectionError::None;
    receipt.idempotency.keyDigest.fill(1U); receipt.idempotency.requestDigest.fill(2U);
    request.command = LocalAgentCommand::ConnectSession;
    strictClean = false;
    expect(runtime.admitUserCommand(caller, request, record, record.generation) == ProtectionError::MachineBusy &&
        strictProofs == 2U && independentProofs == 3U,
        "cross-principal admission consumed quarantine's weaker independent proof");
    strictClean = true;
    expect(runtime.admitUserCommand(caller, request, record, record.generation) == ProtectionError::None &&
        strictProofs == 3U, "cross-principal retry reused a stale failed proof");
    scopes->admitted = false;
    expect(runtime.admitUserCommand(caller, request, record, record.generation) == ProtectionError::Unauthorized &&
        strictProofs == 3U, "revoked enrollment reached expensive proof or was admitted");
    // Teardown and release independently prove debt, as before the speed
    // optimization. Interruption reset also retains its fresh strict proof.
    guard->interruptBlockingOpenOnly();
    expect(runtime.configureProtectionMode(ProtectionMode::NoBlocking) == ProtectionError::None,
        "cleanup proof fixture did not suppress the old blocking selector before Stop");
    const auto beforeIndependent = independentProofs;
    expect(runtime.stopAllAndReleaseOwnedGuard(ProtectionReleaseReason::ExplicitOwnerRelease, record.generation) ==
        ProtectionError::None && independentProofs == beforeIndependent + 2U,
        "owner cleanup reused its teardown debt proof for guard release");
    const auto beforeStrict = strictProofs;
    expect(runtime.resetAfterCompletedOwnerRelease() && strictProofs == beforeStrict + 1U,
        "native interruption reset inherited a pre-release debt proof");
    expect(runtime.releaseOwnedGuard(ProtectionReleaseReason::ExplicitOwnerRelease, record.generation) ==
        ProtectionError::None && independentProofs == beforeIndependent + 3U,
        "ordinary release reused a proof from a previous combined cleanup");
}

void diagnosticCapabilityAdmissionDoesNotInspectNetworkDebt()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    struct Scopes final : IWindowsClientUserScopes {
        WindowsClientUserPolicy enrolled{.allowedSids = {"S-1-5-21-1-2-3-1001"},
            .knownSids = {"S-1-5-21-1-2-3-1001"}, .legacySid = "S-1-5-21-1-2-3-1001", .epoch = 100U};
        std::optional<WindowsClientUserPolicy> policy() override { ++policyReads; return enrolled; }
        bool current(const AuthenticatedDiagnosticActor& actor) override
        {
            ++actorChecks;
            return actor.authenticated() && actor.alive() && actor.hasProtectionScope() &&
                actor.authorizationEpoch() == enrolled.epoch;
        }
        std::shared_ptr<const WindowsClientUserScope> resolve(const AuthenticatedDiagnosticActor&) override
        { ++scopeLoads; return {}; }
        bool allScopesSane() override { ++scopeScans; return true; }
        unsigned policyReads{0U}, actorChecks{0U}, scopeLoads{0U}, scopeScans{0U};
    };
    OwnLeaseSessionFixture fixture;
    const auto scopes = std::make_shared<Scopes>();
    const auto lifetime = std::make_shared<DiagnosticLifetime>();
    const auto caller = DiagnosticActorTestFixture::forUser(lifetime,
        scopes->enrolled.allowedSids.front(), scopes->enrolled.epoch);
    const auto adapters = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
        {ProtocolEngineKind::WireGuard, fixture.adapter}});
    const auto wfp = std::make_shared<ServiceWfpApi>();
    const auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(wfp);
    unsigned strictProofs = 0U, independentProofs = 0U;
    WindowsProtectionRuntime runtime({.session = fixture.session, .stageJournal = fixture.stage,
        .sessionJournal = fixture.journal, .adapters = adapters, .guard = guard, .clock = fixture.clock,
        .allNetworkDebtsClean = [&] { ++strictProofs; return false; },
        .releaseReason = std::make_shared<std::atomic<ProtectionReleaseReason>>(ProtectionReleaseReason::NormalPause),
        .userScopes = scopes, .boundPrincipal = caller.principalKey(), .machineRoot = fixture.temporary.path(),
        .independentNetworkDebtsClean = [&] { ++independentProofs; return false; }});
    JournalRecord record;
    record.mode = ProtectionMode::NoBlocking; record.phase = ProtectionPhase::IdleOpen;
    record.owner = {.principalDigest = caller.principalKey(), .logonDigest = caller.logonKey(),
        .authorizationEpoch = caller.authorizationEpoch()};
    record.generation.machineSessionId.fill(1U);
    record.generation.value = 3U; record.generationFloor = 2U;
    const auto beforeRecord = digestJournalRecord(record);
    const auto adapterEvents = fixture.adapter->events;
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::DiagnosticCapabilities;
    expect(runtime.admitUserCommand(caller, request, record, record.generation) == ProtectionError::None &&
        scopes->policyReads == 1U && scopes->actorChecks == 1U &&
        strictProofs == 0U && independentProofs == 0U && wfp->protectionObservations == 0U &&
        scopes->scopeLoads == 0U && scopes->scopeScans == 0U,
        "diagnostic capability discovery touched native, debt or credential-scope inspection");
    lifetime->available = false;
    expect(runtime.admitUserCommand(caller, request, record, record.generation) == ProtectionError::Unauthorized,
        "dead diagnostic capability actor was admitted");
    lifetime->available = true;
    ++scopes->enrolled.epoch;
    expect(runtime.admitUserCommand(caller, request, record, record.generation) == ProtectionError::Unauthorized,
        "stale diagnostic capability actor was admitted");
    --scopes->enrolled.epoch;
    scopes->enrolled.allowedSids.clear();
    expect(runtime.admitUserCommand(caller, request, record, record.generation) == ProtectionError::Unauthorized,
        "revoked diagnostic capability principal was admitted");
    scopes->enrolled.allowedSids = {scopes->enrolled.legacySid};
    expect(runtime.admitUserCommand({}, request, record, record.generation) == ProtectionError::Unauthorized &&
        strictProofs == 0U && independentProofs == 0U && wfp->protectionObservations == 0U,
        "unauthenticated diagnostic capability discovery reached network inspection");
    // Jobs and route observations still traverse their existing owner and
    // freshly evaluated network-debt admission; discovery grants no such use.
    for (const auto command : {LocalAgentCommand::StartConnectionDiagnostic,
            LocalAgentCommand::PollConnectionDiagnostic, LocalAgentCommand::DiagnosticTunnelRoute}) {
        request.command = command;
        (void)runtime.admitUserCommand(caller, request, record, record.generation);
    }
    expect(strictProofs == 3U && independentProofs == 3U && wfp->protectionObservations == 3U &&
        digestJournalRecord(record) == beforeRecord && fixture.adapter->events == adapterEvents,
        "capability metadata admission bypassed diagnostic job/route proof or mutated session authority");
}

void ownLeaseRenewalTraversesProtectionAdmissionWithoutMutation()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    OwnLeaseSessionFixture fixture;
    fixture.connect();
    const auto adapters = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{{ProtocolEngineKind::WireGuard,fixture.adapter}});
    const auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(std::make_shared<ServiceWfpApi>());
    WindowsProtectionRuntime runtime({.session = fixture.session, .stageJournal = fixture.stage,
        .sessionJournal = fixture.journal,.adapters = adapters,.guard = guard,.clock = fixture.clock,
        .allNetworkDebtsClean = [] { return true; },
        .releaseReason = std::make_shared<std::atomic<ProtectionReleaseReason>>(ProtectionReleaseReason::NormalPause)});
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::StageLocalKeys;
    request.stageProfile = ownLeaseStageRequest(fixture.material->identity,1050U);
    JournalRecord record;
    record.phase = ProtectionPhase::OnlineProtected;
    expect(runtime.admitUserCommand(AuthenticatedDiagnosticActor{},request,record,{}) == ProtectionError::None,
        "active local-stage protection admission rejected exact lease renewal");
    record.pendingTransition.emplace();
    expect(runtime.admitUserCommand(AuthenticatedDiagnosticActor{},request,record,{}) == ProtectionError::CleanupRequired,
        "own renewal crossed an unfinished protection transition");
    record.pendingTransition.reset();
    record.phase = ProtectionPhase::PausePreparing;
    expect(runtime.admitUserCommand(AuthenticatedDiagnosticActor{},request,record,{}) == ProtectionError::CleanupRequired,
        "own renewal crossed a protected pause");
    record.phase = ProtectionPhase::OnlineProtected;
    request.stageProfile = ownLeaseStageRequest(fixture.material->identity,1050U,[](auto& value) { value.peer.endpoint.port = 51821U; });
    expect(runtime.admitUserCommand(AuthenticatedDiagnosticActor{},request,record,{}) == ProtectionError::CleanupRequired,
        "active protection admitted changed own authority as lease-only");
    fixture.clock->advance(40U);
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop && !fixture.adapter->active(),
        "read-only protection admission itself renewed the active lease");
}

void ownLeaseRenewalUsesAuthenticatedPipeAndProtectedAdmission()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    OwnLeaseSessionFixture fixture;
    fixture.connect();
    const auto sid = currentProcessUserSid();
    const auto hash = currentProcessImageSha256();
    expect(sid && hash, "own lease in-process pipe identity fixture failed");
    const std::string sidText(sid->begin(),sid->end());
    auto scope = std::make_shared<WindowsClientUserScope>();
    scope->scopeDigest = windowsUserScopeDigest(sidText);
    scope->principalDigest = windowsUserPrincipalDigest(sidText);
    scope->identity = fixture.material;
    scope->clock = fixture.clock;
    scope->stageJournal = fixture.stage;
    const WindowsClientUserPolicy policy{.allowedSids = {sidText},.knownSids = {sidText},.legacySid = sidText,.epoch = 100U};
    const auto scopes = std::make_shared<WindowsClientUserScopeRouter>(fixture.temporary.path(),
        [policy] { return std::optional{policy}; },[scope](const WindowsClientUserPolicy&,const std::string&) { return scope; });
    const auto adapters = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{{ProtocolEngineKind::WireGuard,fixture.adapter}});
    const auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(std::make_shared<ServiceWfpApi>());
    WindowsProtectionRuntime runtime({.session = fixture.session,.stageJournal = fixture.stage,.sessionJournal = fixture.journal,
        .adapters = adapters,.guard = guard,.clock = fixture.clock,.allNetworkDebtsClean = [] { return true; },
        .releaseReason = std::make_shared<std::atomic<ProtectionReleaseReason>>(ProtectionReleaseReason::NormalPause),
        .userScopes = scopes,.boundPrincipal = scope->principalDigest});
    struct AdmittedControl final : IProtectionControl {
        WindowsProtectionRuntime& runtime;
        unsigned admissions{0U};
        explicit AdmittedControl(WindowsProtectionRuntime& value) : runtime(value) {}
        Generation captureGeneration() const noexcept override { return {}; }
        LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor& actor,const LocalAgentWireRequest& request,
            const Generation& generation,const std::function<LocalAgentWireResponse()>& dispatch) override
        {
            expect(actor.authenticated() && actor.alive() && actor.hasProtectionScope(), "lease renewal lost pipe actor authority");
            JournalRecord record;
            record.phase = ProtectionPhase::OnlineProtected;
            record.owner.principalDigest = actor.principalKey();
            ++admissions;
            const auto admitted = runtime.admitUserCommand(actor,request,record,generation);
            return admitted == ProtectionError::None ? dispatch()
                : LocalAgentWireResponse{.requestId = request.context.requestId,.error = LocalAgentError::Rejected};
        }
    };
    const auto control = std::make_shared<AdmittedControl>(runtime);
    const auto pipe = LR"(\\.\pipe\Devour.lease-test-)" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    WindowsNamedPipeAgentServer server({.pipeName = pipe,.allowedClientSid = *sid,.allowedClientImageSha256 = *hash,
        .capabilities = {.available = true,.protocolVersion = LocalAgentProtocolVersion,.maximumRequestBytes = MaximumAgentRequestBytes,
            .supportedProtocols = {"wg_adaptive"},.sessionCommandsAvailable = true},
        .stageJournal = fixture.stage,.session = fixture.session,.acceptTimeout = std::chrono::seconds(2),
        .requestTimeout = std::chrono::seconds(2),.validityClock = fixture.clock,.protectionControl = control,
        .userScopes = scopes,.sharedEncryptionIdentity = fixture.material});
    std::array<WindowsNamedPipeServerResult,4U> results{};
    std::jthread serving([&] { for (auto& result : results) result = server.serveOne(); });
    WindowsNamedPipeAgentClient client({.pipeName = pipe,.expectedServerSid = *sid,.expectedServerImageSha256 = *hash,
        .connectTimeout = std::chrono::seconds(3),.requestTimeout = std::chrono::seconds(3)});
    const auto events = fixture.adapter->events;
    const auto before = fixture.stage->load();
    expect(client.stageLocalKeys(ownLeaseStageRequest(fixture.material->identity,1050U)).succeeded(),
        "authenticated same-revision own renewal did not traverse protected admission and handler");
    expect(client.stageLocalKeys(ownLeaseStageRequest(fixture.material->identity,1050U)).succeeded(),
        "authenticated equal-expiry renewal was not idempotent");
    expect(!client.stageLocalKeys(ownLeaseStageRequest(fixture.material->identity,1060U,
        [](auto& value) { value.peer.endpoint.port = 51821U; })).succeeded(), "pipe renewal changed own server endpoint");
    expect(!client.stageLocalKeys(ownLeaseStageRequest(fixture.material->identity,1040U)).succeeded(),
        "pipe renewal replayed a captured older deadline");
    serving.join();
    const auto after = fixture.stage->load();
    expect(control->admissions == 4U && std::ranges::all_of(results,[](const auto value) { return value == WindowsNamedPipeServerResult::Served; }) &&
        before.loaded() && after.loaded() && before.record->payloadDigest == after.record->payloadDigest && fixture.adapter->events == events,
        "pipe lease-only renewal replaced durable stage/tunnel or skipped normal actor admission");
    fixture.clock->advance(50U);
    expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop && !fixture.adapter->active(),
        "protected pipe renewal failed to retain its bounded GUI-free deadline");
}

void replacementRestoresRealSelectionProofAfterOldServiceRelease(
    const devour::agent::protection::ProtectionMode mode = devour::agent::protection::ProtectionMode::Normal,
    const bool ownerStopBeforeRestore = false, const bool cancellationRestage = false,
    const bool ownerStopAfterSuccess = false)
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    OwnerStopReconnectFixture fixture;
    fixture.io.ownerStopEnabled = true;
    if (mode == ProtectionMode::Normal) fixture.selectNormalMode();
    if (mode == ProtectionMode::Strict) {
        LocalAgentWireRequest request;
        request.command = LocalAgentCommand::SetProtectionMode;
        request.context = {.requestId = "upgrade-strict", .deadlineUnixMilliseconds = 1234,
            .idempotencyKey = "upgrade-strict-key"};
        request.protectionMutation = ProtectionMutation{.expected = fixture.coordinator->captureGeneration(), .mode = mode};
        const auto set = fixture.coordinator->handle(fixture.actor, request, fixture.coordinator->captureGeneration(),
            [] { return LocalAgentWireResponse{}; });
        expect(set.protection && set.protection->error == ProtectionError::None, "upgrade Strict mode failed");
    }
    expect(fixture.connect(0U).session->succeeded(), "real upgrade Connect failed");
    fixture.hold(0U);
    const auto captured = fixture.coordinator->snapshot().record;
    expect(captured.phase == ProtectionPhase::OnlineProtected && captured.resumeSelection,
        "real upgrade Connect did not retain its selection proof");
    if (cancellationRestage) {
        const auto previousStage = fixture.stage->load();
        expect(previousStage.loaded() && fixture.stage->markAcknowledged(previousStage.record->idempotencyKey,
            previousStage.record->payloadDigest) == StageProfileJournalError::None,
            "OLD live stage ACK failed before accepted restage");
        const auto refreshed = stageRequest(fixture.material->identity, false, false, 30U, profileValidity(),
            selection().manifestVersion + 1U);
        persist(*fixture.stage, refreshed, true);
        const auto currentStage = fixture.stage->load();
        expect(currentStage.loaded() && fixture.stage->markAcknowledged(currentStage.record->idempotencyKey,
            currentStage.record->payloadDigest) == StageProfileJournalError::None,
            "successor live stage ACK failed");
    }
    std::optional<WindowsProtectionReplacementSelection> successor;
    if (cancellationRestage) {
        const auto beforeStop = fixture.durable->load();
        const auto acceptedStage = fixture.stage->load();
        expect(beforeStop.loaded() && acceptedStage.loaded(), "live successor snapshot failed");
        successor = captureWindowsProtectionReplacementSelection(captured, *beforeStop.record, *acceptedStage.record, fixture.clock);
        expect(successor.has_value(), "pre-stop signed successor attestation failed");
    }
    expect(fixture.store.saveReplacementSession(captured, successor) == WindowsProtectionStateStoreError::None,
        "incoming capsule capture failed");
    const auto capturedAgain = fixture.store.loadReplacementSession();
    expect(capturedAgain.record && digestJournalRecord(*capturedAgain.record) == digestJournalRecord(captured) &&
        capturedAgain.replacementSelection == successor, "projection changed immutable OLD authority or lost locator binding");
    // SCM STOP sets cancellation before the ordered shutdown reaches Stop.
    // This executes the REAL Online watchdog branch and its failed owner-permit
    // release, then the REAL recovery which preserves the original Connect WAL.
    if (cancellationRestage) {
        fixture.session->requestConnectCancellation();
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop,
            "OLD SCM cancellation did not terminate its Online watchdog");
        const auto terminal = fixture.durable->load();
        expect(terminal.loaded() && terminal.record->operation == WindowsWireGuardSessionOperation::Connect &&
            terminal.record->phase == WindowsWireGuardSessionJournalPhase::Acknowledged &&
            terminal.record->state == WindowsWireGuardConnectionState::Disconnected &&
            terminal.record->result == WindowsWireGuardSessionError::ConnectDeadlineExceeded &&
            terminal.record->selection == selection(), "OLD cancellation did not retain its exact Connect locator");
        expect(fixture.session->recover().error == WindowsWireGuardSessionError::HealthUnavailable &&
            fixture.durable->load().record == terminal.record,
            "OLD failed recovery invented a ReleaseProtection WAL or changed its terminated Connect");
    } else {
        // The deployed Normal service discarded its native locator on SCM
        // shutdown. Exercise the same real release path without the new
        // retained-orderly marker so this fixture still creates the old WAL.
        if (mode != ProtectionMode::Normal)
            expect(fixture.coordinator->recordOrderlyServiceStop(), "OLD orderly Stop failed");
        (void)fixture.coordinator->stopForService(false);
    }
    const auto released = fixture.durable->load();
    expect(released.loaded(), "OLD service Stop lost the session journal");
    if (mode == ProtectionMode::Normal && !cancellationRestage) expect(released.record->operation == WindowsWireGuardSessionOperation::ReleaseProtection &&
        released.record->phase == WindowsWireGuardSessionJournalPhase::Acknowledged &&
        released.record->state == WindowsWireGuardConnectionState::Disconnected &&
        released.record->result == WindowsWireGuardSessionError::None &&
        !isValidWindowsWireGuardSessionSelection(released.record->selection),
        "OLD native release fixture did not write the actual empty selection receipt");
    const auto current = fixture.store.load();
    const auto prepared = prepareWindowsProtectionUninstallIntent(*current.record,
        ProtectionReleaseReason::AdministrativeRecovery, WindowsProtectionMaintenanceOrigin::InternalCleanup);
    expect(prepared && fixture.store.saveRecord(*prepared, current.stamp).saved(), "internal maintenance preparation failed");
    // Exact production cleanup algorithm and actual journal writers; every
    // adapter, network and WFP boundary is inert and checkout-local.
    const auto cleaned = prepareWindowsStandbyRollbackState({
        .requireWireGuardRecovery = true, .environmentReady = [] { return true; },
        .wireGuardAvailable = [] { return true; },
        .recoverWireGuard = [&] { return fixture.engines[0]->recover(); },
        .loadStandbyJournal = [] { return WindowsWireGuardStandbyJournalLoad{.error = WindowsWireGuardStandbyJournalError::NotFound}; },
        .finalizeStandbyJournal = [] { return WindowsWireGuardStandbyJournalError::None; },
        .loadNetworkJournal = [] { return WindowsWireGuardNetworkJournalLoad{}; },
        .loadSessionJournal = [&] { return fixture.durable->load(); },
        .markSessionRecovered = [&](const auto& key) { return fixture.durable->markRecovered(key); },
        .markSessionAcknowledged = [&](const auto& key) { return fixture.durable->markAcknowledged(key); },
        .normalizeSessionForRollback = [&](const auto& key) { return fixture.durable->normalizeRecoveredForRollback(key); },
        .recoverChildBackends = {[] { return true; }, [] { return true; }, [] { return true; }},
        .confirmAllNetworkJournalsEmpty = [] { return true; },
        .removeOwnedWfpPolicy = [&] { return fixture.wfp->removeOwnedPolicy(); }});
    const auto afterCleanup = fixture.durable->load();
    expect(cleaned.succeeded() && afterCleanup.loaded() &&
        afterCleanup.record->selection == released.record->selection &&
        afterCleanup.record->phase == WindowsWireGuardSessionJournalPhase::Acknowledged &&
        afterCleanup.record->state == WindowsWireGuardConnectionState::Disconnected,
        "internal replacement cleanup changed the exact OLD selection or did not ACK recovery");
    if (mode == ProtectionMode::Normal) expect(afterCleanup.record == released.record,
        "internal replacement cleanup changed the exact OLD release receipt");
    const auto complete = completeWindowsProtectionUninstallIntent(*prepared, true, false,
        WindowsProtectionMaintenanceOrigin::InternalCleanup);
    expect(complete && fixture.store.saveRecord(*complete, fixture.store.load().stamp).saved() &&
        fixture.store.restoreReplacementSession().saved(), "capsule import failed");
    fixture.coordinator.reset(); fixture.runtime.reset(); fixture.session.reset();
    // A process restart discards the OLD guard/native interruption atomics.
    // Keep the positively observed clean native state, not an old object's
    // stopped lifetime. Real service constructs both objects on each startup.
    expect(fixture.wfp->observeProtectionPolicy() == WindowsWfpProtectionObservation::Absent,
        "incoming cleanup did not prove native policy absence before process restart");
    fixture.wfp = std::make_shared<ServiceWfpApi>();
    fixture.guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(fixture.wfp);
    fixture.clock->advance(65U);
    fixture.session = std::make_shared<WindowsWireGuardSession>(fixture.material, fixture.stage, fixture.journal,
        fixture.adapters, healthyProbe(), passiveWatchdog(), std::shared_ptr<INetworkScopeProvider>{}, fixture.clock,
        [] { return true; });
    expect(fixture.session->recover().succeeded(), "replacement session recovery failed");
    fixture.runtime = std::make_unique<WindowsProtectionRuntime>(WindowsProtectionRuntimeConfig{
        .session = fixture.session, .stageJournal = fixture.stage, .sessionJournal = fixture.journal,
        .adapters = fixture.adapters, .guard = fixture.guard, .clock = fixture.clock,
        .allNetworkDebtsClean = [] { return true; }, .releaseReason = fixture.releaseReason});
    // This is the real runtime proof path, not MaintenanceNative's constant.
    expect(fixture.runtime->originalSelectionProof(std::nullopt).proof.has_value() == (mode != ProtectionMode::Normal && !cancellationRestage),
        "fresh OLD cleanup fixture did not reproduce the real selection locator lifetime");
    fixture.coordinator = std::make_unique<WindowsProtectionCoordinator>(fixture.store, *fixture.runtime,
        WindowsProtectionCoordinatorConfig{.machineSessionId = captured.generation.machineSessionId,
            .cancelUnreadyConnect = [&] { fixture.session->requestConnectCancellation(); },
            .emergencyReleaseOwnedPolicy = [&] { return fixture.wfp->removeOwnedBlocksForOwnerRelease(); },
            .interruptOwnedProtection = [&] { fixture.guard->interruptBlockingOpenOnly(); }});
    const auto initialized = fixture.coordinator->initialize();
    expect(initialized.initialized, "replacement coordinator initialize failed");
    if (ownerStopBeforeRestore) {
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = {.requestId = "upgrade-owner-stop", .deadlineUnixMilliseconds = 1234,
            .idempotencyKey = "upgrade-owner-stop-key"};
        stop.protectionMutation = ProtectionMutation{.expected = initialized.record.generation};
        const auto stopped = fixture.coordinator->handle(fixture.actor, stop, initialized.record.generation,
            [] { return LocalAgentWireResponse{}; });
        expect(stopped.protection && (stopped.protection->error == ProtectionError::None ||
            stopped.protection->error == ProtectionError::CleanupRequired || stopped.protection->error == ProtectionError::DurableWriteRequired),
            "real owner Stop after imported capsule was not admitted: wire=" +
                std::to_string(static_cast<unsigned>(stopped.error)) + " protection=" +
                std::to_string(stopped.protection ? static_cast<unsigned>(stopped.protection->error) : 999U));
        const auto refused = fixture.coordinator->restoreConnectionAfterUnexpectedRestart(fixture.coordinator->captureGeneration());
        expect(refused.automaticRestoreDecision == 2U && !fixture.engines[0]->active(),
            "real selection reconstruction bypassed owner Stop after capsule import");
        return;
    }
    const auto restored = fixture.coordinator->restoreConnectionAfterUnexpectedRestart(initialized.record.generation);
    expect(restored.error == ProtectionError::None &&
        (restored.record.phase == ProtectionPhase::ConnectingProtected || restored.record.phase == ProtectionPhase::OnlineProtected) &&
        fixture.engines[0]->active() && fixture.session->activeSelection() == std::optional{[&] {
            auto expected = selection(); if (cancellationRestage) ++expected.manifestVersion; return expected;
        }()},
        "capsule carried over but REAL originalSelectionProof declined after OLD release: decision=" +
            std::to_string(restored.automaticRestoreDecision) + " subreason=" + std::to_string(restored.automaticRestoreSubreason) +
            " error=" + std::to_string(static_cast<unsigned>(restored.error)) + " phase=" +
            std::to_string(static_cast<unsigned>(restored.record.phase)));
    if (!cancellationRestage || mode != ProtectionMode::Normal) return;
    // A successor receipt remains pinned as an anti-replay floor. It must not
    // poison ordinary agent-kill restore after its first successful Resume.
    expect(fixture.session->health().succeeded(), "successor first Resume health failed");
    const auto online = fixture.coordinator->observeConnection();
    expect(online.record.phase == ProtectionPhase::OnlineProtected,
        "successor Resume did not publish durable Online before next process death");
    if (ownerStopAfterSuccess) {
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = {.requestId = "successor-next-crash-stop", .deadlineUnixMilliseconds = 1234,
            .idempotencyKey = "successor-next-crash-stop-key"};
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator->captureGeneration()};
        const auto stopped = fixture.coordinator->handle(fixture.actor, stop, fixture.coordinator->captureGeneration(),
            [] { return LocalAgentWireResponse{}; });
        expect(stopped.protection.has_value(), "owner Stop after successor success was not admitted");
    }
    fixture.coordinator.reset(); fixture.runtime.reset(); fixture.session.reset();
    fixture.guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(fixture.wfp);
    fixture.clock->advance(1U);
    fixture.session = std::make_shared<WindowsWireGuardSession>(fixture.material, fixture.stage, fixture.journal,
        fixture.adapters, healthyProbe(), passiveWatchdog(), std::shared_ptr<INetworkScopeProvider>{}, fixture.clock,
        [] { return true; });
    expect(fixture.session->recover().succeeded(), "ordinary next-process successor cleanup failed");
    fixture.runtime = std::make_unique<WindowsProtectionRuntime>(WindowsProtectionRuntimeConfig{
        .session = fixture.session, .stageJournal = fixture.stage, .sessionJournal = fixture.journal,
        .adapters = fixture.adapters, .guard = fixture.guard, .clock = fixture.clock,
        .allNetworkDebtsClean = [] { return true; }, .releaseReason = fixture.releaseReason});
    fixture.coordinator = std::make_unique<WindowsProtectionCoordinator>(fixture.store, *fixture.runtime,
        WindowsProtectionCoordinatorConfig{.machineSessionId = captured.generation.machineSessionId,
            .cancelUnreadyConnect = [&] { fixture.session->requestConnectCancellation(); },
            .emergencyReleaseOwnedPolicy = [&] { return fixture.wfp->removeOwnedBlocksForOwnerRelease(); },
            .interruptOwnedProtection = [&] { fixture.guard->interruptBlockingOpenOnly(); }});
    const auto nextProcess = fixture.coordinator->initialize();
    expect(nextProcess.initialized, "ordinary next-process successor initialize failed");
    const auto afterCrash = fixture.coordinator->restoreConnectionAfterUnexpectedRestart(nextProcess.record.generation);
    if (ownerStopAfterSuccess) {
        expect(afterCrash.automaticRestoreDecision == 2U && !fixture.engines[0]->active(),
            "pinned successor consumed receipt overrode owner Stop on later agent restart");
    } else {
        expect(afterCrash.error == ProtectionError::None && fixture.engines[0]->active(),
            "pinned successor consumed receipt blocked ordinary next-agent crash restore decision=" +
                std::to_string(afterCrash.automaticRestoreDecision) + " subreason=" +
                std::to_string(afterCrash.automaticRestoreSubreason));
    }
}

void replacementSignedSuccessorCaptureAndRestoreFailClosed()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    // Each input starts from REAL accepted stage + successful ACK Connect WAL.
    // Only native adapter/WFP/clock boundaries are inert. Invalid/corrupt read
    // views cannot be written by the real codec and are injected after load.
    for (unsigned fault = 0U; fault < 19U; ++fault) {
        OwnerStopReconnectFixture fixture;
        fixture.selectNormalMode();
        expect(fixture.connect(0U).session->succeeded(), "successor capture Connect failed");
        fixture.hold(0U);
        auto authority = fixture.coordinator->snapshot().record;
        if (fault == 0U) {
            const auto unchanged = fixture.stage->load();
            const auto primary = windowsProtectionStagedSelectionProof(*unchanged.record, selection(), fixture.clock);
            auto withLan = *authority.resumeSelection;
            withLan.lanRequested = true; withLan.lanSelectionPresent = true; withLan.lanSelectionDigest.fill(71U);
            expect(primary.proof && windowsProtectionStagedProofMatchesReference(*primary.proof, withLan),
                "same-stage capture incorrectly required primary stage to reconstruct independent LAN proof");
            auto changed = *primary.proof; changed.stagedSelectionDigest[0] ^= 1U;
            expect(!windowsProtectionStagedProofMatchesReference(changed, withLan),
                "LAN-preserving exact-stage comparison ignored changed primary authority");
        }
        const auto prior = fixture.stage->load();
        expect(prior.loaded() && fixture.stage->markAcknowledged(prior.record->idempotencyKey,
            prior.record->payloadDigest) == StageProfileJournalError::None, "capture original stage ACK failed");
        const auto next = stageRequest(fixture.material->identity, false, false, 30U, profileValidity(), 43U);
        persist(*fixture.stage, next, true);
        auto staged = fixture.stage->load();
        expect(staged.loaded() && fixture.stage->markAcknowledged(staged.record->idempotencyKey,
            staged.record->payloadDigest) == StageProfileJournalError::None, "capture successor stage ACK failed");
        staged = fixture.stage->load();
        auto locator = *fixture.durable->load().record;
        if (fault == 1U) authority.phase = ProtectionPhase::RecoveryProtected;
        if (fault == 2U) authority.pendingTransition.emplace();
        if (fault == 3U) authority.resumeSelection->lanRequested = true;
        if (fault == 4U) locator.phase = WindowsWireGuardSessionJournalPhase::Applied;
        if (fault == 5U) { locator.state = LocalAgentConnectionState::Disconnected;
            locator.result = LocalAgentSessionError::ConnectDeadlineExceeded; }
        if (fault == 6U) locator.selection.candidateId = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
        if (fault == 7U) staged.record->phase = StageProfileJournalPhase::Prepared;
        if (fault == 8U) staged.record->result = LocalAgentError::Rejected;
        if (fault == 9U) staged.record->legacyRetired = true;
        if (fault == 10U) staged.record->request.deviceId = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
        if (fault == 11U) staged.record->validityAcceptancePolicy.reset();
        if (fault == 12U) fixture.clock->advance(150U);
        if (fault == 13U) {
            auto duplicate = decodeStageProfilePayload(encodeStageProfilePayload(staged.record->request));
            expect(duplicate.decoded(), "successor duplicate bounded codec failed");
            staged.record->request.candidates.push_back(std::move(duplicate.value->candidates.front()));
        }
        if (fault == 14U) staged.record->request.localKeySource = LocalKeySource{staged.record->request.profileId};
        if (fault == 15U) fixture.clock->available = false;
        if (fault == 16U) staged.record->request.manifestVersion = locator.selection.manifestVersion;
        if (fault == 17U) staged.record->payloadDigest[0] ^= 1U;
        if (fault == 18U) {
            authority.resumeSelection->lanRequested = true;
            authority.resumeSelection->lanSelectionPresent = true;
            authority.resumeSelection->lanSelectionDigest.fill(71U);
        }
        const auto projection = captureWindowsProtectionReplacementSelection(authority, locator, *staged.record, fixture.clock);
        expect(projection.has_value() == (fault == 0U || fault == 18U),
            "pre-stop successor accepted revoked/unproved input fault=" + std::to_string(fault));
        if (fault == 18U) {
            expect(projection->refreshedSelection.lanRequested && projection->refreshedSelection.lanSelectionPresent &&
                projection->refreshedSelection.lanSelectionDigest == authority.resumeSelection->lanSelectionDigest &&
                fixture.store.saveReplacementSession(authority, projection) == WindowsProtectionStateStoreError::None &&
                fixture.store.loadReplacementSession().replacementSelection == projection,
                "signed refresh lost the previously authenticated LAN request during installer capture");
            auto substituted = projection;
            substituted->refreshedSelection.lanSelectionDigest[0] ^= 1U;
            expect(fixture.store.saveReplacementSession(authority, substituted) == WindowsProtectionStateStoreError::CodecInvalid,
                "successor projection substituted a different LAN proof");
        }
        if (fault == 0U) {
            expect(projection->originalLocatorDigest == windowsProtectionSessionLocatorDigest(locator.selection) &&
                fixture.store.saveReplacementSession(authority, projection) == WindowsProtectionStateStoreError::None,
                "successor capture did not publish exact old locator attestation");
            const auto originalBytes = *fixture.io.replacement;
            const auto capsule = fixture.store.loadReplacementSession();
            expect(capsule.record && digestJournalRecord(*capsule.record) == digestJournalRecord(authority) &&
                capsule.replacementSelection == projection, "successor codec changed original authority");
            // Fixed projection tail cannot alter source fields. Truncation,
            // missing flags, zero locator and unsupported bits all refuse.
            for (unsigned corruption = 0U; corruption < 4U; ++corruption) {
                auto bytes = originalBytes;
                if (corruption == 0U) bytes.pop_back();
                if (corruption == 1U) bytes.back() = 0U;
                if (corruption == 2U) bytes.back() |= 0x80U;
                if (corruption == 3U) std::fill(bytes.end() - 129, bytes.end() - 97, 0U);
                fixture.io.replacement = std::move(bytes);
                expect(fixture.store.loadReplacementSession().error == WindowsProtectionStateStoreError::CodecInvalid,
                    "malformed successor capsule gained authority corruption=" + std::to_string(corruption));
            }
            fixture.io.replacement = originalBytes;
            const auto current = fixture.store.load();
            const auto prepared = prepareWindowsProtectionUninstallIntent(*current.record,
                ProtectionReleaseReason::AdministrativeRecovery, WindowsProtectionMaintenanceOrigin::InternalCleanup);
            expect(prepared && fixture.store.saveRecord(*prepared, current.stamp).saved(),
                "mode3 replay fixture preparation failed");
            const auto complete = completeWindowsProtectionUninstallIntent(*prepared, true, false,
                WindowsProtectionMaintenanceOrigin::InternalCleanup);
            expect(complete && fixture.store.saveRecord(*complete, fixture.store.load().stamp).saved() &&
                fixture.store.restoreReplacementSession().saved(), "mode3 first import failed");
            const auto imported = fixture.store.load();
            expect(imported.record->resumeSelection == std::optional{projection->refreshedSelection},
                "mode3 import did not apply only its signed successor proof");
            expect(fixture.store.saveReplacementSession(authority, projection) == WindowsProtectionStateStoreError::None,
                "mode3 replay fixture republish failed");
            const auto replay = fixture.store.restoreReplacementSession();
            const auto afterReplay = fixture.store.load();
            expect(replay.error == WindowsProtectionStateStoreError::None &&
                digestJournalRecord(*afterReplay.record) == digestJournalRecord(*imported.record) &&
                fixture.store.loadReplacementSession().error == WindowsProtectionStateStoreError::NotFound,
                "mode3 consumed capture replayed or changed live authority");
        }
    }
    for (unsigned fault = 0U; fault < 7U; ++fault) {
        OwnerStopReconnectFixture fixture;
        fixture.selectNormalMode();
        expect(fixture.connect(0U).session->succeeded(), "successor post-capture Connect failed"); fixture.hold(0U);
        const auto source = fixture.coordinator->snapshot().record;
        auto stage = fixture.stage->load();
        expect(stage.loaded() && fixture.stage->markAcknowledged(stage.record->idempotencyKey, stage.record->payloadDigest) ==
            StageProfileJournalError::None, "post-capture original stage ACK failed");
        const auto next = stageRequest(fixture.material->identity, false, false, 30U, profileValidity(), 43U);
        persist(*fixture.stage, next, true); stage = fixture.stage->load();
        expect(stage.loaded() && fixture.stage->markAcknowledged(stage.record->idempotencyKey, stage.record->payloadDigest) ==
            StageProfileJournalError::None, "post-capture successor stage ACK failed"); stage = fixture.stage->load();
        const auto live = fixture.durable->load();
        const auto projection = captureWindowsProtectionReplacementSelection(source, *live.record, *stage.record, fixture.clock);
        expect(projection.has_value(), "post-capture fixture could not attest signed successor");
        fixture.session->requestConnectCancellation();
        expect(fixture.watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Stop,
            "post-capture cancellation did not terminate OLD Connect");
        (void)fixture.session->recover();
        auto expected = projection->refreshedSelection;
        auto locatorDigest = projection->originalLocatorDigest;
        if (fault == 1U) fixture.clock->advance(150U);
        if (fault == 2U) {
            const auto newer = stageRequest(fixture.material->identity, false, false, 30U, profileValidity(), 44U);
            persist(*fixture.stage, newer, true);
        }
        if (fault == 3U) locatorDigest[0] ^= 1U;
        if (fault == 4U) expected.stagedSelectionDigest[0] ^= 1U;
        if (fault == 5U) {
            auto other = selection(); other.candidateId = next.candidates.back().id;
            expect(fixture.durable->prepare(WindowsWireGuardSessionOperation::Connect, connectKey('7'), other) ==
                    WindowsWireGuardSessionJournalError::None &&
                fixture.durable->markApplied(connectKey('7'), LocalAgentSessionError::None, WindowsWireGuardAdapterError::None,
                    LocalAgentConnectionState::Connected) == WindowsWireGuardSessionJournalError::None &&
                fixture.durable->markAcknowledged(connectKey('7')) == WindowsWireGuardSessionJournalError::None,
                "newer unrelated Connect WAL failed");
        }
        if (fault == 6U) {
            expected.lanRequested = true;
            expected.lanSelectionPresent = true;
            expected.lanSelectionDigest.fill(71U);
        }
        WindowsProtectionRuntime restarted({.session = fixture.session, .stageJournal = fixture.stage,
            .sessionJournal = fixture.journal, .adapters = fixture.adapters, .guard = fixture.guard, .clock = fixture.clock,
            .allNetworkDebtsClean = [] { return true; }, .releaseReason = fixture.releaseReason});
        const auto restored = restarted.restoreReplacementSelectionProof(expected, locatorDigest);
        if (fault == 6U) {
            expect(windowsProtectionMatchesPrimaryWithoutLan(expected, restored),
                "the refreshed successor could not recover the exact primary without its LAN lease");
        } else {
            expect((restored.proof && *restored.proof == expected) == (fault == 0U),
                "successor restoration bypassed post-capture proof fault=" + std::to_string(fault));
            if (fault != 0U) expect(!fixture.adapters->hasInstances(), "failed successor proof started an engine");
        }
    }
}

void resumePreparesExactStagedProtocolRoutingBeforeConnect()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    TemporaryDirectory temporary;
    const auto material = identity();
    const auto clock = std::make_shared<FakeValidityClock>();
    const auto stage = std::make_shared<WindowsStageProfileJournal>(temporary.path(), clock);
    const auto request = stageRequest(material->identity, false, false, 30U, profileValidity());
    persist(*stage, request, true);
    const auto journal = std::make_shared<WindowsWireGuardSessionJournal>(temporary.path());
    const auto adapter = std::make_shared<FakeAdapter>();
    adapter->managedProtection = true;
    adapter->healthResult = {.engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true};
    const auto adapters = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
        {ProtocolEngineKind::WireGuard, adapter}});
    const auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(std::make_shared<ServiceWfpApi>());
    const auto session = std::make_shared<WindowsWireGuardSession>(material, stage, journal, adapters,
        healthyProbe(), passiveWatchdog(), std::shared_ptr<INetworkScopeProvider>{}, clock, [] { return true; });
    bool prepareSucceeded = false;
    unsigned preparations = 0;
    WindowsProtectionRuntime runtime({.session = session, .stageJournal = stage, .sessionJournal = journal,
        .adapters = adapters, .guard = guard, .clock = clock, .allNetworkDebtsClean = [] { return true; },
        .releaseReason = std::make_shared<std::atomic<ProtectionReleaseReason>>(ProtectionReleaseReason::StartupRecovery),
        .prepareResumeRoutingRules = [&](std::string_view protocol) {
            ++preparations;
            return protocol == request.candidates.back().protocol && !adapter->active() && prepareSucceeded;
        }});
    expect(session->recover().succeeded(), "Resume routing fixture recovery failed");
    auto selected = selection();
    selected.candidateId = request.candidates.back().id;
    const auto proof = runtime.originalSelectionProof(selected).proof;
    expect(proof.has_value(), "Resume routing fixture lost the exact staged selection");
    Generation generation{.machineSessionId = SessionId{1U}, .value = 1U};
    expect(runtime.resumeOriginalSelection(*proof, generation) == ProtectionError::RecoveryRequired &&
        preparations == 1U && !adapter->active(), "Resume bypassed refused routing rules preparation");
    prepareSucceeded = true;
    ++generation.value;
    expect(runtime.resumeOriginalSelection(*proof, generation) == ProtectionError::None &&
        preparations == 2U && adapter->active(), "Resume did not apply exact routing rules before dispatch");
}

void ordinaryBootSuccessorRequiresTheSavedCandidateTuple()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    enum class StageChange { SameCandidate, Removed, DifferentEntry, DifferentProtocol, LegacyBindingMissing };
    for (const auto change : {StageChange::SameCandidate, StageChange::Removed,
             StageChange::DifferentEntry, StageChange::DifferentProtocol, StageChange::LegacyBindingMissing}) {
        TemporaryDirectory temporary;
        const auto material = identity();
        const auto clock = std::make_shared<FakeValidityClock>();
        const auto stage = std::make_shared<WindowsStageProfileJournal>(temporary.path(), clock);
        const auto journal = std::make_shared<WindowsWireGuardSessionJournal>(temporary.path());
        const auto adapter = std::make_shared<FakeAdapter>();
        adapter->managedProtection = true;
        const auto adapters = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
            {ProtocolEngineKind::WireGuard, adapter}});
        const auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(std::make_shared<ServiceWfpApi>());
        const auto session = std::make_shared<WindowsWireGuardSession>(material, stage, journal, adapters,
            healthyProbe(), passiveWatchdog(), std::shared_ptr<INetworkScopeProvider>{}, clock, [] { return true; });
        const auto runtimeConfig = [&] { return WindowsProtectionRuntimeConfig{
            .session = session, .stageJournal = stage, .sessionJournal = journal, .adapters = adapters,
            .guard = guard, .clock = clock, .allNetworkDebtsClean = [] { return true; },
            .releaseReason = std::make_shared<std::atomic<ProtectionReleaseReason>>(ProtectionReleaseReason::StartupRecovery)}; };
        const auto persistAcknowledged = [&](const StageProfileRequest& request) {
            persist(*stage, request, true);
            const auto saved = stage->load();
            expect(saved.loaded() && stage->markAcknowledged(saved.record->idempotencyKey, saved.record->payloadDigest) ==
                StageProfileJournalError::None, "ordinary successor stage was not acknowledged");
        };
        const auto originalRequest = stageRequest(material->identity, false, false, 30U, profileValidity());
        persistAcknowledged(originalRequest);
        auto selected = selection();
        selected.candidateId = originalRequest.candidates.back().id;
        WindowsProtectionRuntime original(runtimeConfig());
        const auto prior = original.originalSelectionProof(selected).proof;
        expect(prior.has_value(), "ordinary successor fixture could not prove the old selection");
        const auto continuity = change == StageChange::LegacyBindingMissing ? std::nullopt :
            original.startupSelectionContinuity(*prior);

        // A planned service shutdown can leave only an acknowledged Release
        // in the native WAL. The managed journal still owns the desired choice.
        const auto key = releaseKey();
        expect(journal->prepare(WindowsWireGuardSessionOperation::ReleaseProtection, key, {}) == WindowsWireGuardSessionJournalError::None &&
            journal->markApplied(key, LocalAgentSessionError::None, WindowsWireGuardAdapterError::None,
                LocalAgentConnectionState::Disconnected) == WindowsWireGuardSessionJournalError::None &&
            journal->markAcknowledged(key) == WindowsWireGuardSessionJournalError::None,
            "ordinary successor fixture could not publish the orderly release");
        auto newer = stageRequest(material->identity, false, false, 30U, profileValidity(), 45U);
        if (change == StageChange::Removed || change == StageChange::DifferentEntry || change == StageChange::DifferentProtocol) {
            auto& target = newer.candidates.back();
            if (change == StageChange::Removed) target.id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
            else if (change == StageChange::DifferentEntry) target.entryCode = "alternate-entry";
            else target.protocol = "hysteria2";
            auto sealed = sealCredentialEnvelope(material->identity, credentialEnvelopeContext(newer, target), wireGuardPlaintext(2U));
            expect(sealed.sealed(), "ordinary successor changed candidate fixture could not be sealed");
            target.encryptedConfiguration = std::move(*sealed.ciphertext);
        }
        persistAcknowledged(newer);
        expect(session->recover().succeeded(), "ordinary successor session recovery failed");
        WindowsProtectionRuntime restarted(runtimeConfig());
        const auto successor = restarted.restoreSuccessorSelectionProof(*prior, continuity);
        if (change == StageChange::SameCandidate) {
            expect(successor.startupSuccessor && successor.proof && *successor.proof != *prior,
                "newer authenticated stage for the same tuple did not prove a successor");
            expect(restarted.resumeOriginalSelection(*successor.proof, Generation{.machineSessionId = SessionId{1U}, .value = 1U}) ==
                ProtectionError::None, "proved successor did not resume");
            selected.manifestVersion = newer.manifestVersion;
            expect(session->activeSelection() == std::optional{selected}, "startup resumed a different candidate");
        } else {
            expect(successor.startupProofPermanentFailure && !successor.proof && !adapter->active(),
                "startup accepted or kept retrying a candidate without continuity");
        }
    }
}

void realReleaseSelectionProofRecoveryIsExactAndFailsClosed()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    // Both positive cases deliberately select the SECOND staged candidate.
    // The controls use actual stage/session journal writers, with an
    // injected read view only where a corrupt record cannot be persisted.
    for (unsigned fault = 0U; fault < 13U; ++fault) {
        TemporaryDirectory temporary;
        const auto material = identity();
        const auto clock = std::make_shared<FakeValidityClock>();
        const auto stage = std::make_shared<WindowsStageProfileJournal>(temporary.path(), clock);
        const auto request = stageRequest(material->identity, false, false, 30U, profileValidity());
        persist(*stage, request, true);
        const auto view = std::make_shared<FaultingValidityStageJournal>(stage);
        const auto journal = std::make_shared<WindowsWireGuardSessionJournal>(temporary.path());
        const auto adapter = std::make_shared<FakeAdapter>(); adapter->managedProtection = true;
        adapter->healthResult = {.engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true};
        const auto adapters = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
            {ProtocolEngineKind::WireGuard, adapter}});
        const auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(std::make_shared<ServiceWfpApi>());
        auto selected = selection(); selected.candidateId = request.candidates.back().id;
        const auto session = std::make_shared<WindowsWireGuardSession>(material, stage, journal, adapters,
            healthyProbe(), passiveWatchdog(), std::shared_ptr<INetworkScopeProvider>{}, clock, [] { return true; });
        const auto config = [&] { return WindowsProtectionRuntimeConfig{
            .session = session, .stageJournal = view, .sessionJournal = journal,
            .adapters = adapters, .guard = guard, .clock = clock,
            .allNetworkDebtsClean = [] { return true; },
            .releaseReason = std::make_shared<std::atomic<ProtectionReleaseReason>>(ProtectionReleaseReason::ServiceStop)}; };
        WindowsProtectionRuntime original(config());
        const auto accepted = original.originalSelectionProof(selected);
        expect(accepted.proof.has_value(), "negative release fixture has no original REAL proof");
        auto expected = *accepted.proof;
        const auto key = std::string("release-protection:11111111-1111-4111-8111-111111111111");
        if (fault != 10U) {
            expect(journal->prepare(WindowsWireGuardSessionOperation::ReleaseProtection, key, {}) == WindowsWireGuardSessionJournalError::None &&
                journal->markApplied(key, LocalAgentSessionError::None, WindowsWireGuardAdapterError::None,
                    LocalAgentConnectionState::Disconnected) == WindowsWireGuardSessionJournalError::None,
                "release proof WAL fixture failed");
            if (fault != 7U) expect(journal->markAcknowledged(key) == WindowsWireGuardSessionJournalError::None,
                "release proof WAL ACK failed");
        }
        if (fault == 6U) {
            // A real later Connect B is present: captured candidate A cannot
            // replace it, even though A still exists in the stage.
            expect(journal->prepare(WindowsWireGuardSessionOperation::Connect, connectKey(), selection()) == WindowsWireGuardSessionJournalError::None &&
                journal->markApplied(connectKey(), LocalAgentSessionError::None, WindowsWireGuardAdapterError::None,
                    LocalAgentConnectionState::Connected) == WindowsWireGuardSessionJournalError::None &&
                journal->markAcknowledged(connectKey()) == WindowsWireGuardSessionJournalError::None,
                "newer valid session fixture failed");
        }
        // Startup recovery is the production session path; adapter/WFP are
        // inert. It preserves the receipt selection and its ACK as deployed.
        expect(session->recover().succeeded(), "negative release session recovery failed");
        if (fault == 1U) expected.stagedSelectionDigest[0] ^= 1U;
        if (fault == 2U) clock->advance(150U);
        if (fault == 3U) view->onLoad = [](auto& record) { record.phase = StageProfileJournalPhase::Prepared; };
        if (fault == 4U) view->onLoad = [](auto& record) { record.legacyRetired = true; };
        if (fault == 5U) view->onLoad = [](auto& record) { record.payloadDigest[0] ^= 1U; };
        if (fault == 8U) view->onLoad = [](auto& record) { record.result = LocalAgentError::Rejected; };
        if (fault == 9U) view->onLoad = [](auto& record) {
            // Candidate owns move-only ciphertext. Use the bounded production
            // codec to clone the exact fixture, then move one duplicate into
            // the corrupt read view; never copy SecretBytes or omit its data.
            auto duplicate = decodeStageProfilePayload(encodeStageProfilePayload(record.request));
            expect(duplicate.decoded() && !duplicate.value->candidates.empty(), "duplicate candidate codec fixture failed");
            record.request.candidates.push_back(std::move(duplicate.value->candidates.back()));
        };
        if (fault == 11U) view->onLoad = [](auto& record) { ++record.request.manifestVersion; };
        if (fault == 12U) { expected.lanRequested = true; expected.lanSelectionPresent = true; expected.lanSelectionDigest.fill(91U); }
        WindowsProtectionRuntime restarted(config());
        const auto recovered = restarted.restoreOriginalSelectionProof(expected);
        if (fault == 0U || fault == 12U) {
            const auto& primary = *accepted.proof;
            expect(recovered.proof == std::optional{primary} && restarted.originalSelectionProof(std::nullopt).proof == recovered.proof &&
                restarted.guardedEngineAvailable(std::nullopt), "unique nondefault candidate did not recover exact REAL proof");
            if (fault == 12U) {
                expect(restarted.resumeOriginalSelection(expected, Generation{.machineSessionId = SessionId{1U}, .value = 1U}) ==
                        ProtectionError::RecoveryRequired && !adapter->active(),
                    "native Resume admitted an unproven LAN lease");
            }
            expect(restarted.resumeOriginalSelection(primary, Generation{.machineSessionId = SessionId{1U}, .value = 1U}) == ProtectionError::None &&
                session->activeSelection() == std::optional{selected} && adapter->active(),
                "recovered proof did not drive the actual Resume to its exact nondefault candidate");
        } else {
            expect(!recovered.proof || *recovered.proof != expected,
                "release recovery accepted changed/unproved authority fault=" + std::to_string(fault));
            const auto cached = restarted.originalSelectionProof(std::nullopt);
            expect(!cached.proof || *cached.proof != expected,
                "failed candidate search leaked a matching cache fault=" + std::to_string(fault));
            expect(restarted.resumeOriginalSelection(expected, Generation{.machineSessionId = SessionId{1U}, .value = 1U}) != ProtectionError::None &&
                !adapter->active(), "failed release proof started an engine fault=" + std::to_string(fault));
        }
    }
}

void acceptedProtectionResumeProofSurvivesCheckpointsAndBoots()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    TemporaryDirectory temporary;
    const auto material = identity();
    auto source = std::make_shared<FakeValidityClock>();
    auto clock = std::make_shared<AuthenticatedProfileValidityClock>(source, *material);
    const auto capabilities = sampleProfileValidityCapabilities(clock);
    expect(capabilities.has_value(), "resume-proof authenticated challenge fixture failed");
    auto bounds = profileValidity();
    bounds.bootSessionId = capabilities->profileBootId;
    bounds.bootElapsedMilliseconds = capabilities->profileBootElapsedMilliseconds;
    const auto request = stageRequest(material->identity, false, false, 30U, bounds);
    const auto stage = std::make_shared<WindowsStageProfileJournal>(temporary.path(), clock);
    persist(*stage, request, true);
    const auto sessionJournal = std::make_shared<WindowsWireGuardSessionJournal>(temporary.path());
    const auto adapters = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
        {ProtocolEngineKind::WireGuard, std::make_shared<FakeAdapter>()}});
    const auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(std::make_shared<ServiceWfpApi>());
    const auto session = std::make_shared<WindowsWireGuardSession>(material, stage, sessionJournal,
        adapters, healthyProbe(), passiveWatchdog(), std::shared_ptr<INetworkScopeProvider>{}, clock);
    const auto config = [&](const std::shared_ptr<IProfileValidityClock>& requestedClock) {
        return WindowsProtectionRuntimeConfig{.session = session, .stageJournal = stage,
            .sessionJournal = sessionJournal, .adapters = adapters, .guard = guard, .clock = requestedClock,
            .allNetworkDebtsClean = [] { return true; },
            .releaseReason = std::make_shared<std::atomic<ProtectionReleaseReason>>(ProtectionReleaseReason::ExplicitOwnerRelease)};
    };
    WindowsProtectionRuntime runtime(config(clock));
    const auto original = runtime.originalSelectionProof(selection());
    expect(original.proof && original.proof->profileValidityAnchorPresent &&
        original.proof->originalValidityProofPreserved, "accepted profile has no original protection resume proof");
    const auto accepted = stage->load();
    source->advance(10U);
    ProfileValidityLease checked(clock);
    expect(checked.restore(request.validity, *accepted.record->validityAnchor,
        accepted.record->validityAcceptancePolicy) == LocalAgentSessionError::None &&
        stage->checkpointValidity(selection(), *checked.checkpoint()) == StageProfileJournalError::None,
        "resume-proof high-water checkpoint failed");
    const auto advanced = runtime.originalSelectionProof(selection());
    expect(advanced.proof && advanced.proof->profileValidityAnchorDigest == original.proof->profileValidityAnchorDigest &&
        advanced.proof->stagedSelectionDigest == original.proof->stagedSelectionDigest,
        "ordinary accepted-policy high-water checkpoint changed the original protection resume proof");
    source->value = {.wallUnixSeconds = 1050U, .elapsedMilliseconds = 1000U, .bootId = std::string(64U, 'b')};
    const auto digest = stageProfilePayloadDigest(request);
    expect(digest && stage->prepare(stageProfileIdempotencyKey(request), *digest, request) == StageProfileJournalError::None,
        "resume-proof accepted boot transition failed");
    const auto rebooted = runtime.originalSelectionProof(selection());
    expect(rebooted.proof && rebooted.proof->profileValidityAnchorDigest == original.proof->profileValidityAnchorDigest &&
        rebooted.proof->stagedSelectionDigest == original.proof->stagedSelectionDigest,
        "accepted boot transition changed immutable original protection resume authority");
    auto wrongSelection = selection();
    wrongSelection.deviceId = "77777777-7777-4777-8777-777777777777";
    expect(!runtime.originalSelectionProof(wrongSelection).proof, "resume proof accepted a different device");
    wrongSelection = selection();
    wrongSelection.profileId = "77777777-7777-4777-8777-777777777777";
    expect(!runtime.originalSelectionProof(wrongSelection).proof, "resume proof accepted a different profile");
    wrongSelection = selection();
    ++wrongSelection.manifestVersion;
    expect(!runtime.originalSelectionProof(wrongSelection).proof, "resume proof accepted a different profile version");
    const auto otherMaterial = identity();
    auto otherClock = std::make_shared<AuthenticatedProfileValidityClock>(source, *otherMaterial);
    WindowsProtectionRuntime wrongAgent(config(otherClock));
    expect(!wrongAgent.originalSelectionProof(selection()).proof, "resume proof transferred to a different agent key");

    std::ifstream input(stage->journalPath(), std::ios::binary);
    const std::vector<std::uint8_t> saved((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
    input.close();
    expect(saved.size() > 125U, "resume-proof durable policy fixture is truncated");
    const auto rewrite = [&](const std::vector<std::uint8_t>& bytes) {
        std::ofstream output(stage->journalPath(), std::ios::binary | std::ios::trunc);
        output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        expect(static_cast<bool>(output), "unable to write corrupt resume-proof fixture");
    };
    for (const std::size_t alteredByte : {12U, 50U, 58U}) {
        auto corrupted = saved;
        corrupted[alteredByte] ^= 1U;
        devour::tests::refreshLegacyFixtureChecksum(corrupted);
        rewrite(corrupted);
        expect(!runtime.originalSelectionProof(selection()).proof,
            "resume proof accepted changed payload digest, policy version or original offline deadline");
    }
    rewrite(saved);
    expect(runtime.originalSelectionProof(selection()).proof.has_value(),
        "negative resume-proof fixture damaged the unchanged accepted profile");
}

void localSourceProtectionResumePreservesExactServerAndPayload()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    for (const auto [mode, native] : std::array{
        std::pair{ProtectionMode::Normal, false}, std::pair{ProtectionMode::Strict, false},
        std::pair{ProtectionMode::Normal, true}, std::pair{ProtectionMode::Strict, true}}) {
        TemporaryDirectory temporary;
        const auto material = identity();
        const auto clock = std::make_shared<FakeValidityClock>();
        const auto request = localStageRequest(material->identity, native);
        const auto stage = std::make_shared<WindowsStageProfileJournal>(temporary.path(), clock);
        persist(*stage, request, true);
        const auto proofView = std::make_shared<FaultingValidityStageJournal>(stage);
        const auto sessionJournal = std::make_shared<WindowsWireGuardSessionJournal>(temporary.path());
        const auto adapter = std::make_shared<FakeAdapter>();
        const auto adapters = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
            {native ? ProtocolEngineKind::WireGuard : ProtocolEngineKind::XrayReality, adapter}});
        const auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(std::make_shared<ServiceWfpApi>());
        const auto session = std::make_shared<WindowsWireGuardSession>(material, stage, sessionJournal,
            adapters, healthyProbe(), passiveWatchdog(), std::shared_ptr<INetworkScopeProvider>{}, clock);
        WindowsProtectionRuntime runtime({.session = session, .stageJournal = proofView,
            .sessionJournal = sessionJournal, .adapters = adapters, .guard = guard, .clock = clock,
            .allNetworkDebtsClean = [] { return true; },
            .releaseReason = std::make_shared<std::atomic<ProtectionReleaseReason>>(ProtectionReleaseReason::NormalPause)});
        expect(session->recover().succeeded() && runtime.configureProtectionMode(mode) == ProtectionError::None,
            "local protection fixture recovery/configuration failed");
        JournalRecord stageAdmission;
        stageAdmission.phase = ProtectionPhase::IdleOpen;
        LocalAgentWireRequest restartedGuiBootstrap;
        restartedGuiBootstrap.command = LocalAgentCommand::StageProfile;
        restartedGuiBootstrap.stageProfile = stageRequest(material->identity);
        const auto admitBootstrap = [&] { return runtime.admitUserCommand(AuthenticatedDiagnosticActor{},
            restartedGuiBootstrap, stageAdmission, Generation{}); };
        expect(session->canReplaceLocalSourceStage() && admitBootstrap() == ProtectionError::None,
            "clean disconnected local source prevented explicit return to the service");
        const auto original = runtime.originalSelectionProof(selection());
        expect(original.proof && original.proof->stagedSelectionPresent &&
            original.proof->profileValidityAnchorPresent && original.proof->originalValidityProofPreserved,
            "local source did not produce a usable exact-selection lifetime proof");
        const auto loaded = stage->load();
        expect(loaded.loaded() && !loaded.record->request.validity && !loaded.record->validityAnchor &&
            !loaded.record->validityAcceptancePolicy,
            "local protection invented signed validity or a boot lease");
        expect(session->connect(selection(), connectKey()).succeeded() && session->acknowledge(connectKey()),
            "explicit local source did not connect through the session");
        expect(!session->canReplaceLocalSourceStage() && admitBootstrap() == ProtectionError::CleanupRequired,
            "restarted GUI bootstrap could overwrite an active local stage");
        const auto survivingSource = stage->load();
        expect(survivingSource.loaded() && survivingSource.record->request.localKeySource &&
            survivingSource.record->payloadDigest == loaded.record->payloadDigest && adapter->active(),
            "refused bootstrap damaged the surviving local session or source admission");
        Generation generation{.machineSessionId = SessionId{1U}, .value = 1U};
        expect(runtime.stopAllAndProveClean(ProtectionReleaseReason::NormalPause, generation) == ProtectionError::None &&
            !adapter->active(), "local pause did not prove engine cleanup");
        stageAdmission.phase = ProtectionPhase::PausedOpen;
        stageAdmission.resumeSelection = original.proof;
        expect(admitBootstrap() == ProtectionError::CleanupRequired,
            "source replacement erased retained paused local protection authority");
        stageAdmission.phase = ProtectionPhase::IdleOpen;
        stageAdmission.resumeSelection.reset();
        expect(session->canReplaceLocalSourceStage() && admitBootstrap() == ProtectionError::None,
            "explicit clean Stop did not reopen source staging");
        ++generation.value;
        expect(runtime.resumeOriginalSelection(*original.proof, generation) == ProtectionError::None && adapter->active(),
            "Normal/Strict local resume rejected its unchanged explicit source");
        ++generation.value;
        expect(runtime.stopAllAndProveClean(ProtectionReleaseReason::NormalPause, generation) == ProtectionError::None,
            "local resumed engine cleanup failed");
        clock->advance(200U);
        const auto later = runtime.originalSelectionProof(selection());
        expect(later.proof == original.proof, "elapsed local time changed immutable explicit-source authority");

        for (unsigned failure = 0U; failure < 8U; ++failure) {
            proofView->onLoad = [failure](StageProfileJournalRecord& record) {
                switch (failure) {
                case 0U: record.request.localKeySource->serverId = "77777777-7777-4777-8777-777777777777"; break;
                case 1U: record.request.candidates.front().faultDomain = "77777777-7777-4777-8777-777777777777"; break;
                case 2U: record.request.validity = profileValidity(); break;
                case 3U: record.validityAnchor = ProfileValidityClockSample{
                    .wallUnixSeconds = 1000U, .elapsedMilliseconds = 400000U, .bootId = std::string(64U, 'a')}; break;
                case 4U: record.validityFailure = LocalAgentSessionError::ClockUntrusted; break;
                case 5U: record.payloadDigest[0] ^= 1U; break;
                case 6U: record.request.localKeySource.reset(); break;
                case 7U: record.validityAcceptancePolicy = ProfileValidityAcceptancePolicy{
                    .version = 1U, .originalOfflineUsableUntilUnixSeconds = 1100U,
                    .originalBootId = std::string(64U, 'a')}; break;
                }
            };
            ++generation.value;
            expect(runtime.resumeOriginalSelection(*original.proof, generation) == ProtectionError::RecoveryRequired &&
                !adapter->active(), "local resume accepted changed source, payload or managed validity authority");
        }
        proofView->onLoad = {};
        auto foreign = selection();
        foreign.profileId = "77777777-7777-4777-8777-777777777777";
        expect(!runtime.originalSelectionProof(foreign).proof,
            "local protection accepted a different server selection");
        ++generation.value;
        expect(runtime.resumeOriginalSelection(*original.proof, generation) == ProtectionError::None,
            "rejected source-confusion reads damaged unchanged local authority");
        ++generation.value;
        expect(runtime.stopAllAndProveClean(ProtectionReleaseReason::NormalPause, generation) == ProtectionError::None,
            "local protection final cleanup failed");
    }
}

void localCandidatesReconnectOnlyWithinTheirStagedServer()
{
    using namespace devour::agent;
    TemporaryDirectory temporary;
    const auto material = identity();
    const auto stage = std::make_shared<WindowsStageProfileJournal>(temporary.path());
    persist(*stage, localStageRequest(material->identity), true);
    const auto adapter = std::make_shared<FakeAdapter>();
    const auto adapters = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
        {ProtocolEngineKind::XrayReality, adapter}});
    WindowsWireGuardSession session(material, stage,
        std::make_shared<WindowsWireGuardSessionJournal>(temporary.path()), adapters, healthyProbe(), passiveWatchdog());
    expect(session.recover().succeeded(), "local same-server session recovery failed");
    auto selected = selection();
    for (const auto candidateId : {"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}) {
        selected.candidateId = candidateId;
        const char suffix = candidateId[0] == 'a' ? '1' : '2';
        expect(session.connect(selected, connectKey(suffix)).succeeded() && session.acknowledge(connectKey(suffix)) &&
            adapter->activeCandidateId == selected.candidateId,
            "same-server local candidate replacement failed");
        expect(session.disconnect(disconnectKey(suffix)).succeeded() && !session.canReplaceLocalSourceStage() &&
            session.acknowledge(disconnectKey(suffix)) && session.canReplaceLocalSourceStage(),
            "local candidate replacement did not clean up the prior engine");
    }
    selected.profileId = "77777777-7777-4777-8777-777777777777";
    expect(!session.connect(selected, connectKey('3')).succeeded() && !adapter->active(),
        "local candidate selection escaped its staged server");
}

void disconnectRetainsIndependentRegistryProofsAndNeverReusesAFailedProof()
{
    for (const bool active : {false, true}) {
        ValiditySessionFixture fixture(false, false, true, true);
        if (active) {
            fixture.connect();
            expect(fixture.session->acknowledge(connectKey()), "single-sweep connect receipt did not ACK");
        }
        const auto before = fixture.adapter->destroyAllCalls;
        const auto firstSweeps = active ? 2U : 3U;
        expect(fixture.session->disconnect(disconnectKey()).succeeded() &&
            fixture.adapter->destroyAllCalls == before + firstSweeps && !fixture.adapter->active(),
            "disconnect omitted the pre-speed independent journal completion cleanup");
        expect(fixture.session->acknowledgeDisconnectedCleanup(disconnectKey()), "single-sweep Stop did not ACK");
        fixture.adapter->destroyAllError = WindowsWireGuardAdapterError::CleanupFailure;
        expect(!fixture.session->disconnect(disconnectKey('2')).succeeded() &&
            fixture.adapter->destroyAllCalls == before + firstSweeps + 1U,
            "later disconnect reused an old proof over newly discovered registry debt");
        fixture.adapter->destroyAllError = WindowsWireGuardAdapterError::None;
        expect(fixture.session->disconnect(disconnectKey('2')).succeeded() &&
            fixture.adapter->destroyAllCalls == before + firstSweeps + 4U,
            "retry did not repeat independent registry cleanup after failure");
    }
}

void savedWireGuardAndAwgStayInsideTheirServerThroughReconnectAndProtection()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    for (const std::string protocol : {"wg_adaptive", "amneziawg"}) {
        for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict}) {
            TemporaryDirectory temporary;
            const auto material = identity();
            const auto clock = std::make_shared<FakeValidityClock>();
            const auto stage = std::make_shared<WindowsStageProfileJournal>(temporary.path(), clock);
            persist(*stage, savedWireGuardStageRequest(material->identity, protocol), true);
            const auto sessionJournal = std::make_shared<WindowsWireGuardSessionJournal>(temporary.path());
            const auto adapter = std::make_shared<FakeAdapter>();
            const auto engine = protocol == "amneziawg" ? ProtocolEngineKind::AmneziaWireGuard : ProtocolEngineKind::WireGuard;
            const auto adapters = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{{engine, adapter}});
            const auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(std::make_shared<ServiceWfpApi>());
            const auto session = std::make_shared<WindowsWireGuardSession>(material, stage, sessionJournal,
                adapters, healthyProbe(), passiveWatchdog(), std::shared_ptr<INetworkScopeProvider>{}, clock);
            WindowsProtectionRuntime runtime({.session = session, .stageJournal = stage,
                .sessionJournal = sessionJournal, .adapters = adapters, .guard = guard, .clock = clock,
                .allNetworkDebtsClean = [] { return true; },
                .releaseReason = std::make_shared<std::atomic<ProtectionReleaseReason>>(ProtectionReleaseReason::NormalPause)});
            expect(session->recover().succeeded() && runtime.configureProtectionMode(mode) == ProtectionError::None,
                "saved WG/AWG protection fixture failed");
            const auto original = runtime.originalSelectionProof(selection());
            expect(original.proof.has_value(), "saved WG/AWG had no exact source resume proof");
            expect(session->connect(selection(), connectKey()).succeeded() && session->acknowledge(connectKey()) &&
                adapter->active(), "saved WG/AWG did not connect through the ordinary session");
            Generation generation{.machineSessionId = SessionId{1U}, .value = 1U};
            expect(runtime.stopAllAndProveClean(ProtectionReleaseReason::NormalPause, generation) == ProtectionError::None &&
                !adapter->active(), "saved WG/AWG protected pause did not clean its engine");
            ++generation.value;
            expect(runtime.resumeOriginalSelection(*original.proof, generation) == ProtectionError::None && adapter->active(),
                "saved WG/AWG protected resume lost its exact staged source");
            ++generation.value;
            expect(runtime.stopAllAndProveClean(ProtectionReleaseReason::ExplicitOwnerRelease, generation) == ProtectionError::None &&
                !adapter->active(), "saved WG/AWG Stop did not clean its engine");
            auto alternate = selection();
            alternate.candidateId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
            expect(session->connect(alternate, connectKey('2')).succeeded() && session->acknowledge(connectKey('2')) &&
                adapter->activeCandidateId == alternate.candidateId,
                "saved WG/AWG same-server failover did not retain the local group");
            expect(session->disconnect(disconnectKey('2')).succeeded() && session->acknowledge(disconnectKey('2')) &&
                !adapter->active(), "saved WG/AWG failover Stop did not clean its engine");
            auto foreign = selection();
            foreign.profileId = "77777777-7777-4777-8777-777777777777";
            expect(!session->connect(foreign, connectKey('3')).succeeded() && !adapter->active(),
                "saved WG/AWG escaped to another server or managed subscription");
        }
    }
}

void serviceDisconnectWaitsForOwnedRetirementAndStillProvesClean()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    using namespace std::chrono_literals;
    enum class Outcome { Retired, Persistent, UnrelatedDebt, TerminalDebt, RetiredWithOtherDebt };
    for (const auto& [code, engine, transport] : std::vector<std::tuple<std::string,
             ProtocolEngineKind, CandidateTransport>>{
             {"hysteria2", ProtocolEngineKind::Hysteria2, CandidateTransport::UdpQuic},
             {"xray_client", ProtocolEngineKind::XrayReality, CandidateTransport::TcpTls}}) {
        for (const auto outcome : {Outcome::Retired, Outcome::Persistent, Outcome::UnrelatedDebt,
                 Outcome::TerminalDebt, Outcome::RetiredWithOtherDebt}) {
            TemporaryDirectory temporary;
            const auto material = identity();
            const auto validityClock = std::make_shared<FakeValidityClock>();
            const auto stage = std::make_shared<WindowsStageProfileJournal>(temporary.path(), validityClock);
            auto request = stageRequest(material->identity, false, false, 30U, profileValidity());
            auto& selected = request.candidates.front();
            selected.protocol = code; selected.transport = transport;
            auto sealed = sealCredentialEnvelope(material->identity,
                credentialEnvelopeContext(request, selected), wireGuardPlaintext(1U));
            expect(sealed.sealed(), "unable to seal service retirement fixture");
            selected.encryptedConfiguration = std::move(*sealed.ciphertext);
            persist(*stage, request, true);
            const auto sessionJournal = std::make_shared<WindowsWireGuardSessionJournal>(temporary.path());
            const auto adapter = std::make_shared<FakeAdapter>();
            const auto adapters = std::make_shared<VpnAdapterRegistry>(
                std::vector<VpnAdapterRegistration>{{engine, adapter}});
            const auto wfp = std::make_shared<ServiceWfpApi>();
            const auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(wfp);
            const auto session = std::make_shared<WindowsWireGuardSession>(material, stage, sessionJournal,
                adapters, healthyProbe(), passiveWatchdog(), std::shared_ptr<INetworkScopeProvider>{},
                validityClock, [guard] { return guard->releaseFailedNormalPolicy(); });
            expect(session->recover().succeeded(), "service retirement session recovery failed");
            auto elapsed = std::chrono::milliseconds(0);
            bool wasConnected = false;
            unsigned prematurePolicyInspections = 0U;
            const auto retired = [&] { return elapsed >= 250ms && outcome != Outcome::Persistent; };
            const auto networkClean = [&] {
                if (!wasConnected) return true;
                if (!adapter->active() && !retired() && outcome != Outcome::UnrelatedDebt && outcome != Outcome::TerminalDebt)
                    ++prematurePolicyInspections;
                return !adapter->active() && retired() && outcome == Outcome::Retired;
            };
            const auto pending = [&] {
                return wasConnected && !adapter->active() && !retired() &&
                    outcome != Outcome::UnrelatedDebt && outcome != Outcome::TerminalDebt;
            };
            auto releaseReason = std::make_shared<std::atomic<ProtectionReleaseReason>>(
                ProtectionReleaseReason::ExplicitOwnerRelease);
            WindowsProtectionRuntime runtime({.session = session, .stageJournal = stage,
                .sessionJournal = sessionJournal, .adapters = adapters, .guard = guard,
                .clock = validityClock, .allNetworkDebtsClean = networkClean, .releaseReason = releaseReason,
                .ownedBackgroundRetirementPending = pending,
                .retirementNow = [&] { return std::chrono::steady_clock::time_point{} + elapsed; },
                .retirementWait = [&](const auto delay) {
                    expect(delay > 0ms && delay <= 50ms, "service retirement used an unbounded wait");
                    elapsed += delay;
                }});
            auto ioOwner = std::make_shared<ServiceProtectionIo>();
            WindowsProtectionStateStore store(ioOwner);
            WindowsProtectionCoordinatorConfig coordinatorConfig;
            coordinatorConfig.machineSessionId.fill(9U);
            WindowsProtectionCoordinator coordinator(store, runtime, coordinatorConfig);
            expect(coordinator.initialize().error == ProtectionError::None,
                "service retirement coordinator initialization failed");
            const auto actor = DiagnosticActorTestFixture::scoped(std::make_shared<DiagnosticLifetime>());
            LocalAgentWireRequest connectRequest;
            connectRequest.command = LocalAgentCommand::ConnectSession;
            connectRequest.context = {.requestId = "service-connect", .deadlineUnixMilliseconds = 1234,
                .idempotencyKey = "service-retirement-connect"};
            connectRequest.sessionSelection = selection();
            const auto connected = coordinator.handle(actor, connectRequest, coordinator.captureGeneration(), [&] {
                const auto result = session->connect(selection(), connectKey());
                return LocalAgentWireResponse{.requestId = "service-connect",
                    .session = LocalAgentSessionResult{.sessionError = result.error,
                        .state = LocalAgentConnectionState::Connected, .selection = selection()}};
            });
            expect(connected.session && connected.session->succeeded() && session->acknowledge(connectKey()),
                "service retirement production connect route failed");
            wasConnected = true;
            LocalAgentWireRequest disconnectRequest;
            disconnectRequest.command = LocalAgentCommand::DisconnectSession;
            disconnectRequest.context = {.requestId = "service-disconnect", .deadlineUnixMilliseconds = 1234,
                .idempotencyKey = "service-retirement-disconnect"};
            disconnectRequest.sessionSelection = selection();
            bool legacyCalled = false;
            const auto disconnected = coordinator.handle(actor, disconnectRequest, coordinator.captureGeneration(), [&] {
                legacyCalled = true; return LocalAgentWireResponse{};
            });
            expect(!legacyCalled && !adapters->hasInstances() &&
                session->status().state == LocalAgentConnectionState::Disconnected,
                "managed service disconnect bypassed real runtime/session cleanup");
            if (outcome == Outcome::Retired) {
                expect(disconnected.session && disconnected.session->succeeded() && elapsed == 250ms &&
                    disconnected.session->state == LocalAgentConnectionState::Disconnected &&
                    coordinator.snapshot().record.phase == ProtectionPhase::IdleOpen &&
                    retainsReconnectProtection(coordinator.snapshot().record),
                    "service rejected a successful owned background retirement");
            } else {
                expect(disconnected.session && !disconnected.session->succeeded() &&
                    disconnected.session->sessionError == LocalAgentSessionError::CleanupFailure,
                    "service accepted outstanding or terminal cleanup debt");
                const auto expectedWait = outcome == Outcome::Persistent ? LocalAgentUserspaceRetirementWaitBudget :
                    outcome == Outcome::RetiredWithOtherDebt ? 250ms : 0ms;
                expect(elapsed == expectedWait,
                    "service fallback repeated the disconnect grace or waited for unrelated debt");
            }
            expect(wfp->observeProtectionPolicy() == WindowsWfpProtectionObservation::Absent,
                "NoBlocking service disconnect armed a block");
            expect(prematurePolicyInspections == 0U,
                "service entered the cleanup callback's policy mutex before its bounded retirement wait completed");
        }
    }
}

void serviceQuarantinesOnlyTheDetachedUserspaceRetirement()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    using namespace std::chrono_literals;
    // Backend proofs model native journal/slot inspection. The coordinator,
    // runtime, session, durable selection and adapter registry stay real.
    enum class Debt { OwnedDetached, ActivePayload, UnknownJournal, ForeignState };
    for (const auto& [code, engine, transport] : std::vector<std::tuple<std::string,
             ProtocolEngineKind, CandidateTransport>>{
             {"wg_adaptive", ProtocolEngineKind::WireGuard, CandidateTransport::Udp},
             {"amneziawg", ProtocolEngineKind::AmneziaWireGuard, CandidateTransport::Udp},
             {"xray_client", ProtocolEngineKind::XrayReality, CandidateTransport::TcpTls}}) {
        for (const auto debt : {Debt::OwnedDetached, Debt::ActivePayload, Debt::UnknownJournal, Debt::ForeignState}) {
            TemporaryDirectory temporary;
            const auto material = identity();
            const auto clock = std::make_shared<FakeValidityClock>();
            const auto stage = std::make_shared<WindowsStageProfileJournal>(temporary.path(), clock);
            auto request = stageRequest(material->identity, false, false, 30U, profileValidity());
            request.candidates[0].protocol = "hysteria2";
            request.candidates[0].transport = CandidateTransport::UdpQuic;
            request.candidates[1].protocol = code;
            request.candidates[1].transport = transport;
            for (std::size_t index = 0; index < request.candidates.size(); ++index) {
                auto sealed = sealCredentialEnvelope(material->identity,
                    credentialEnvelopeContext(request, request.candidates[index]), wireGuardPlaintext(1U));
                expect(sealed.sealed(), "unable to seal independent retirement fixture");
                request.candidates[index].encryptedConfiguration = std::move(*sealed.ciphertext);
            }
            persist(*stage, request, true);
            const auto sessionJournal = std::make_shared<WindowsWireGuardSessionJournal>(temporary.path());
            const auto hy2 = std::make_shared<FakeAdapter>();
            const auto target = std::make_shared<FakeAdapter>();
            target->managedProtection = true;
            const auto adapters = std::make_shared<VpnAdapterRegistry>(
                std::vector<VpnAdapterRegistration>{{ProtocolEngineKind::Hysteria2, hy2}, {engine, target}});
            const auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(std::make_shared<ServiceWfpApi>());
            bool retirementExists = false;
            const auto isolated = [&] {
                return retirementExists && debt == Debt::OwnedDetached && !hy2->active() && !target->active();
            };
            const auto session = std::make_shared<WindowsWireGuardSession>(material, stage, sessionJournal,
                adapters, healthyProbe(), passiveWatchdog(), std::shared_ptr<INetworkScopeProvider>{}, clock,
                [guard, &retirementExists, &isolated] {
                    return (!retirementExists || isolated()) && guard->releaseFailedNormalPolicy();
                });
            expect(session->recover().succeeded(), "independent retirement session recovery failed");
            auto elapsed = 0ms;
            WindowsProtectionRuntime runtime({.session = session, .stageJournal = stage,
                .sessionJournal = sessionJournal, .adapters = adapters, .guard = guard, .clock = clock,
                .allNetworkDebtsClean = [&] { return !retirementExists; },
                .releaseReason = std::make_shared<std::atomic<ProtectionReleaseReason>>(ProtectionReleaseReason::ExplicitOwnerRelease),
                .ownedBackgroundRetirementPending = [&] { return retirementExists; },
                .retirementNow = [&] { return std::chrono::steady_clock::time_point{} + elapsed; },
                .retirementWait = [&](const auto delay) { elapsed += delay; },
                .independentNetworkDebtsClean = isolated});
            auto ioOwner = std::make_shared<ServiceProtectionIo>();
            WindowsProtectionStateStore store(ioOwner);
            WindowsProtectionCoordinatorConfig config;
            config.machineSessionId.fill(17U);
            WindowsProtectionCoordinator coordinator(store, runtime, config);
            expect(coordinator.initialize().error == ProtectionError::None, "independent retirement initialization failed");
            const auto actor = DiagnosticActorTestFixture::scoped(std::make_shared<DiagnosticLifetime>());
            LocalAgentWireRequest connect;
            connect.command = LocalAgentCommand::ConnectSession;
            connect.context = {.requestId = "hy2-connect", .deadlineUnixMilliseconds = 1234,
                .idempotencyKey = "independent-retirement-connect"};
            connect.sessionSelection = selection();
            const auto first = coordinator.handle(actor, connect, coordinator.captureGeneration(), [&] {
                const auto result = session->connect(selection(), connectKey());
                return LocalAgentWireResponse{.requestId = "hy2-connect",
                    .session = LocalAgentSessionResult{.sessionError = result.error,
                        .state = LocalAgentConnectionState::Connected, .selection = selection()}};
            });
            expect(first.session && first.session->succeeded() && session->acknowledge(connectKey()),
                "independent retirement first connect failed");
            retirementExists = true;
            LocalAgentWireRequest disconnect;
            disconnect.command = LocalAgentCommand::DisconnectSession;
            disconnect.context = {.requestId = "hy2-stop", .deadlineUnixMilliseconds = 1234,
                .idempotencyKey = "independent-retirement-stop"};
            const auto stopped = coordinator.handle(actor, disconnect, coordinator.captureGeneration(), [] {
                return LocalAgentWireResponse{};
            });
            if (debt != Debt::OwnedDetached) {
                expect(stopped.session && !stopped.session->succeeded(),
                    "service accepted active, foreign or unreadable retirement debt");
                continue;
            }
            expect(stopped.session && stopped.session->succeeded() && elapsed == 0ms && retirementExists,
                "exact detached retirement was waited for globally or erased");
            expect(!runtime.cleanHandoffNativeProof(),
                "isolated retirement was accepted as a cross-user clean handoff");
            LocalAgentWireRequest release;
            release.command = LocalAgentCommand::ReleaseProtection;
            release.context = {.requestId = "hy2-release", .deadlineUnixMilliseconds = 1234,
                .idempotencyKey = "independent-retirement-release"};
            const auto released = coordinator.handle(actor, release, coordinator.captureGeneration(), [] {
                return LocalAgentWireResponse{};
            });
            expect(released.session && released.session->succeeded(), "isolated retirement blocked service release");
            auto targetSelection = selection(); targetSelection.candidateId = request.candidates[1].id;
            connect.sessionSelection = targetSelection;
            connect.context.requestId = "independent-connect";
            connect.context.idempotencyKey = "independent-retirement-successor";
            const auto next = coordinator.handle(actor, connect, coordinator.captureGeneration(), [&] {
                const auto result = session->connect(targetSelection, connectKey('2'));
                return LocalAgentWireResponse{.requestId = "independent-connect",
                    .session = LocalAgentSessionResult{.sessionError = result.error,
                        .state = LocalAgentConnectionState::Connected, .selection = targetSelection}};
            });
            expect(next.session && next.session->succeeded() && target->active() && retirementExists,
                "detached Hy2 debt blocked an independent WG/AWG/Xray connection");
            expect(session->acknowledge(connectKey('2')) && session->disconnect(disconnectKey('2')).succeeded(),
                "independent successor cleanup failed");
        }
    }
}

void activeXrayArmsAuthenticatedInstanceProof()
{
    for (const bool probeRefused : {false, true}) {
        TemporaryDirectory temporary;
        const auto material = identity();
        auto journal = std::make_shared<WindowsStageProfileJournal>(temporary.path());
        auto request = stageRequest(material->identity);
        auto& selected = request.candidates.front();
        selected.protocol = "xray_client";
        selected.transport = CandidateTransport::TcpTls;
        auto sealed = devour::agent::sealCredentialEnvelope(material->identity,
            devour::agent::credentialEnvelopeContext(request, selected), wireGuardPlaintext(1U));
        expect(sealed.sealed(), "unable to seal Xray fixture");
        selected.encryptedConfiguration = std::move(*sealed.ciphertext);
        persist(*journal, request, true);
        auto adapter = std::make_shared<FakeAdapter>();
        if (probeRefused) adapter->readinessError = WindowsWireGuardAdapterError::NetworkGuardFailure;
        auto adapters = std::make_shared<VpnAdapterRegistry>(
            std::vector<VpnAdapterRegistration>{{ProtocolEngineKind::XrayReality, adapter}});
        WindowsWireGuardSession session(material, journal,
            std::make_shared<WindowsWireGuardSessionJournal>(temporary.path()),
            adapters, healthyProbe(), passiveWatchdog());
        expect(session.recover().succeeded(), "Xray proof fixture recovery failed");
        const auto connected = session.connect(selection(), connectKey());
        expect(adapter->readinessContext &&
            adapter->readinessContext->selection == selection() &&
            adapter->readinessContext->expectedExitRegion == request.expectedExitRegion &&
            adapter->readinessContext->policy == selected.probePolicy,
            "active Xray did not receive the exact signed readiness context");
        expect(connected.succeeded() && adapter->active() &&
            adapter->readinessHandle == adapter->handle,
            "private diagnostic worker refusal vetoed native Xray ownership");
    }
}

void public204ShapePreservesAllEngineOnlineAndPostOnlineGates()
{
    using namespace devour::agent;
    struct EndpointResponse {
        std::uint32_t status;
        bool strictTls;
        bool completed;
        WindowsTunnelProbeExitRegion region;
    };
    const std::array<EndpointResponse, 4U> negativeResponses{{
        {204U, true, true, WindowsTunnelProbeExitRegion::Invalid},
        {0U, false, false, WindowsTunnelProbeExitRegion::Unknown}, // TLS failed before HTTP.
        {200U, true, true, WindowsTunnelProbeExitRegion::Unknown},
        {0U, true, false, WindowsTunnelProbeExitRegion::Unknown}, // No origin response.
    }};
    const auto parseResponse = [](const EndpointResponse response) {
        auto observed = classifyWindowsTunnelProbeHttpResponse(response.status,
            WindowsTunnelProbeBinding::Bound, response.region);
        observed.healthy = observed.healthy && response.strictTls && response.completed;
        return observed;
    };
    for (const auto& [code, engine, transport] : std::vector<std::tuple<std::string,
             ProtocolEngineKind, CandidateTransport>>{
             {"wg_adaptive", ProtocolEngineKind::WireGuard, CandidateTransport::Udp},
             {"amneziawg", ProtocolEngineKind::AmneziaWireGuard, CandidateTransport::Udp},
             {"hysteria2", ProtocolEngineKind::Hysteria2, CandidateTransport::UdpQuic},
             {"xray_client", ProtocolEngineKind::XrayReality, CandidateTransport::TcpTls},
             {"openvpn", ProtocolEngineKind::OpenVpn, CandidateTransport::Udp}}) {
        TemporaryDirectory temporary;
        const auto material = identity();
        auto journal = std::make_shared<WindowsStageProfileJournal>(temporary.path());
        auto staged = stageRequest(material->identity, false, false, 12U);
        auto& selected = staged.candidates.front();
        selected.protocol = code;
        selected.transport = transport;
        auto sealed = sealCredentialEnvelope(material->identity,
            credentialEnvelopeContext(staged, selected), wireGuardPlaintext(1U));
        expect(sealed.sealed(), "unable to seal no-header profile fixture");
        selected.encryptedConfiguration = std::move(*sealed.ciphertext);
        persist(*journal, staged, true);
        auto adapter = std::make_shared<FakeAdapter>();
        auto probe = healthyProbe();
        auto watchdog = passiveWatchdog();
        auto adapters = std::make_shared<VpnAdapterRegistry>(
            std::vector<VpnAdapterRegistration>{{engine, adapter}});
        WindowsWireGuardSession session(material, journal,
            std::make_shared<WindowsWireGuardSessionJournal>(temporary.path()), adapters, probe, watchdog);
        expect(session.recover().succeeded() && session.connect(selection(), connectKey()).succeeded(),
            "no-header engine fixture could not start");
        adapter->healthResult = {.engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true};
        // Every engine publishes its actual native authentication independently
        // of public endpoint diagnostics; the fixture supplies that native proof.
        for (const auto response : negativeResponses) {
            const auto rejected = parseResponse(response);
            expect(!rejected.healthy, "negative public endpoint facts produced a valid response");
            probe->snapshot = {.ready = true, .dnsHealthy = true,
                .egressHealthy = rejected.healthy, .hardFailure = rejected.hardFailure};
            adapter->healthResult.nativeAuthenticated = true;
            const auto initial = session.health();
            expect(initial.succeeded() && initial.snapshot->nativeAuthenticated,
                "a public endpoint result suppressed actual native entry authentication");
        }
        adapter->healthResult.nativeAuthenticated = true;
        const auto verdict = classifyWindowsTunnelProbeHttpResponse(204U, WindowsTunnelProbeBinding::Bound,
            classifyWindowsTunnelProbeExitRegion("de", std::nullopt));
        expect(verdict.healthy && verdict.exitRegion == WindowsTunnelProbeExitRegion::Unknown,
            "real public endpoint response did not classify as connectivity success");
        probe->snapshot = {.ready = true, .dnsHealthy = true, .egressHealthy = verdict.healthy,
            .hardFailure = verdict.hardFailure, .sequence = 1U};
        expect(session.acknowledge(connectKey()) &&
            watchdog->evaluate(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
            "engine " + code + " lost native Online observations on a headerless public 204");
        expect(probe->activeRequest && probe->activeRequest->requireTcpEgress ==
            (engine == ProtocolEngineKind::Hysteria2 || engine == ProtocolEngineKind::XrayReality),
            "userspace gate lost its TUN TCP requirement or changed another engine");
        for (std::uint64_t cycle = 2U; cycle <= 4U; ++cycle) {
            probe->snapshot.sequence = cycle;
            const auto health = session.health();
            expect(health.succeeded() && health.snapshot->engineHealthy && !health.snapshot->hardFailure,
                "headerless public 204 tore down an Online engine");
        }
        std::uint64_t cycle = 4U;
        for (const auto response : negativeResponses) {
            const auto rejected = parseResponse(response);
            probe->snapshot = {.ready = true, .dnsHealthy = true,
                .egressHealthy = rejected.healthy, .hardFailure = rejected.hardFailure,
                .sequence = ++cycle, .consecutiveFailures = 1U};
            const auto firstFailure = session.health();
            expect(firstFailure.succeeded() && firstFailure.snapshot->nativeAuthenticated &&
                !firstFailure.snapshot->hardFailure,
                "one post-Online endpoint failure tore down a five-engine session");
            for (int repeat = 0; repeat < 3; ++repeat)
                expect(session.health().snapshot->nativeAuthenticated,
                    "repeated reads of one failed cycle removed authenticated Online");
            probe->snapshot.sequence = ++cycle;
            probe->snapshot.consecutiveFailures = 2U;
            probe->snapshot.sustainedFailure = true;
            const auto secondFailure = session.health();
            expect(secondFailure.succeeded() && secondFailure.snapshot->nativeAuthenticated &&
                !secondFailure.snapshot->hardFailure && secondFailure.adapterErrorCode == "egress_probe_failed",
                "negative public endpoint cycles invalidated native authentication");
            probe->snapshot = {.ready = true, .dnsHealthy = true, .egressHealthy = verdict.healthy,
                .hardFailure = verdict.hardFailure, .sequence = ++cycle};
            const auto recovered = session.health();
            expect(recovered.succeeded() && recovered.snapshot->engineHealthy &&
                !recovered.snapshot->hardFailure,
                "a new headerless 204 did not reset the post-Online failure counter");
        }
    }
    // Actual native QUIC authentication establishes entry readiness.
    ValiditySessionFixture hy2(true);
    hy2.connect();
    hy2.probe->snapshot = {.ready = true, .dnsHealthy = true};
    expect(hy2.session->health().snapshot->nativeAuthenticated,
        "missing public TCP proof suppressed native Hy2 authentication");
}

void adapterFailuresRemainTypedAndRetryable()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto journal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*journal, request, true);
    auto adapter = std::make_shared<FakeAdapter>();
    WindowsWireGuardSession session(
        material,
        journal,
        std::make_shared<WindowsWireGuardSessionJournal>(
            temporary.path()),
        adapter,
        healthyProbe(),
        passiveWatchdog());
    expect(session.recover().succeeded(), "recovery failed");

    adapter->activateError =
        WindowsWireGuardAdapterError::NetworkGuardFailure;
    const auto failed =
        session.connect(selection(), connectKey());
    expect(
        failed.error ==
                WindowsWireGuardSessionError::AdapterFailure &&
            failed.adapterError ==
                WindowsWireGuardAdapterError::
                    NetworkGuardFailure &&
            !session.activeSelection().has_value(),
        "adapter failure was hidden");
    adapter->activateError =
        WindowsWireGuardAdapterError::None;
    expect(
        session.acknowledge(connectKey()) &&
            session.connect(
                selection(), connectKey('2')).succeeded(),
        "connect retry failed");
    expect(
        session.acknowledge(connectKey('2')),
        "connect acknowledgement failed");
    adapter->disconnectError =
        WindowsWireGuardAdapterError::CleanupFailure;
    expect(
        session.disconnect(disconnectKey()).error ==
                WindowsWireGuardSessionError::
                    CleanupFailure &&
            session.activeSelection().has_value(),
        "cleanup failure discarded active selection");
    adapter->disconnectError =
        WindowsWireGuardAdapterError::None;
    expect(
        session.acknowledge(disconnectKey()) &&
            session.disconnect(
                disconnectKey('2')).succeeded(),
        "cleanup retry failed");
    expect(
        session.acknowledge(disconnectKey('2')),
        "disconnect acknowledgement failed");

    adapter->throwOnActivate = true;
    const auto exception =
        session.connect(selection(), connectKey('3'));
    expect(
        exception.error ==
                WindowsWireGuardSessionError::AdapterFailure &&
            !session.activeSelection().has_value() &&
            adapter->events.back() == "disconnect",
        "adapter exception bypassed conservative cleanup");
}

void recoveryFailureBlocksAllSessionMutation()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto journal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*journal, request, true);
    auto adapter = std::make_shared<FakeAdapter>();
    adapter->recoverError =
        WindowsWireGuardAdapterError::CleanupFailure;
    WindowsWireGuardSession session(
        material,
        journal,
        std::make_shared<WindowsWireGuardSessionJournal>(
            temporary.path()),
        adapter,
        healthyProbe(),
        passiveWatchdog());

    const auto failed = session.recover();
    expect(
        failed.error ==
                WindowsWireGuardSessionError::
                    RecoveryFailure &&
            failed.adapterError ==
                WindowsWireGuardAdapterError::
                    CleanupFailure &&
            !session.recoveryCompleted() &&
            session.connect(
                selection(), connectKey()).error ==
                WindowsWireGuardSessionError::
                    RecoveryRequired &&
            session.disconnect(disconnectKey()).error ==
                WindowsWireGuardSessionError::
                    RecoveryFailure,
        "failed startup recovery did not fail closed");
}

void lostConnectResponseBecomesRecoveredFailure()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto stageJournal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*stageJournal, request, true);
    auto sessionJournal = std::make_shared<
        WindowsWireGuardSessionJournal>(temporary.path());
    auto adapter = std::make_shared<FakeAdapter>();
    {
        WindowsWireGuardSession first(
            material,
            stageJournal,
            sessionJournal,
            adapter,
            healthyProbe(),
            passiveWatchdog());
        expect(
            first.recover().succeeded() &&
                first.connect(
                    selection(), connectKey()).succeeded(),
            "initial connect failed");
    }

    WindowsWireGuardSession restarted(
        material,
        stageJournal,
        sessionJournal,
        adapter,
        healthyProbe(),
        passiveWatchdog());
    expect(
        restarted.recover().succeeded(),
        "restart recovery failed");
    const auto recoveredStatus = restarted.status();
    expect(recoveredStatus.state == devour::agent::LocalAgentConnectionState::Disconnected &&
        recoveredStatus.result.error == WindowsWireGuardSessionError::RecoveryFailure &&
        recoveredStatus.recoveredOperationIdempotencyKey == std::optional<std::string>{connectKey()},
        "recovered status omitted the native-only exact operation receipt key");
    const auto replay =
        restarted.connect(selection(), connectKey());
    expect(
        replay.error ==
                WindowsWireGuardSessionError::
                    RecoveryFailure &&
            !adapter->active(),
        "lost connect response was replayed as online");
    expect(
        restarted.acknowledge(connectKey()) &&
            restarted.connect(
                selection(), connectKey('2')).succeeded(),
        "recovered connect did not permit a new operation");
    expect(!restarted.status().recoveredOperationIdempotencyKey,
        "live unacknowledged successor was exposed as a recovered status receipt");
}

void lostDisconnectResponseRecoversAsSuccess()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto stageJournal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*stageJournal, request, true);
    auto sessionJournal = std::make_shared<
        WindowsWireGuardSessionJournal>(temporary.path());
    auto adapter = std::make_shared<FakeAdapter>();
    {
        WindowsWireGuardSession first(
            material,
            stageJournal,
            sessionJournal,
            adapter,
            healthyProbe(),
            passiveWatchdog());
        expect(
            first.recover().succeeded() &&
                first.connect(
                    selection(), connectKey()).succeeded() &&
                first.acknowledge(connectKey()) &&
                first.disconnect(
                    disconnectKey()).succeeded(),
            "initial disconnect failed");
    }

    WindowsWireGuardSession restarted(
        material,
        stageJournal,
        sessionJournal,
        adapter,
        healthyProbe(),
        passiveWatchdog());
    expect(
        restarted.recover().succeeded() &&
            restarted.disconnect(
                disconnectKey()).succeeded() &&
            restarted.acknowledge(disconnectKey()),
        "lost disconnect response was not recovered");
}

void failedOutcomeCheckpointCleansAndRecovers()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto stageJournal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*stageJournal, request, true);
    auto concreteJournal = std::make_shared<
        WindowsWireGuardSessionJournal>(temporary.path());
    auto faultingJournal = std::make_shared<
        FaultingSessionJournal>(concreteJournal);
    auto adapter = std::make_shared<FakeAdapter>();
    WindowsWireGuardSession session(
        material,
        stageJournal,
        faultingJournal,
        adapter,
        healthyProbe(),
        passiveWatchdog());
    expect(session.recover().succeeded(), "recovery failed");
    faultingJournal->failMarkApplied = true;
    expect(
        session.connect(
            selection(), connectKey()).error ==
                WindowsWireGuardSessionError::
                    JournalFailure &&
            !adapter->active() &&
            adapter->events ==
                std::vector<std::string>{
                    "recover",
                    "activate:" +
                        selection().candidateId,
                    "disconnect"},
        "failed outcome checkpoint left adapter active");

    faultingJournal->failMarkApplied = false;
    WindowsWireGuardSession restarted(
        material,
        stageJournal,
        faultingJournal,
        adapter,
        healthyProbe(),
        passiveWatchdog());
    expect(
        restarted.recover().succeeded() &&
            restarted.connect(
                selection(), connectKey()).error ==
                WindowsWireGuardSessionError::
                    RecoveryFailure,
        "prepared checkpoint was not reconciled");
}

void statusTracksDurableConnectionState()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto stageJournal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*stageJournal, request, true);
    auto adapter = std::make_shared<FakeAdapter>();
    WindowsWireGuardSession session(
        material,
        stageJournal,
        std::make_shared<WindowsWireGuardSessionJournal>(
            temporary.path()),
        adapter,
        healthyProbe(),
        passiveWatchdog());
    expect(
        session.recover().succeeded(),
        "recovery failed");
    const auto initiallyDisconnected = session.status();
    expect(
        initiallyDisconnected.result.succeeded() &&
            initiallyDisconnected.state ==
                devour::agent::
                    LocalAgentConnectionState::
                        Disconnected &&
            !initiallyDisconnected.selection.has_value(),
        "initial status was not disconnected");

    expect(
        session.connect(
            selection(), connectKey()).succeeded(),
        "connect failed");
    const auto connected = session.status();
    expect(
        connected.result.succeeded() &&
            connected.state ==
                devour::agent::
                    LocalAgentConnectionState::Connected &&
            connected.selection ==
                std::optional<
                    WindowsWireGuardSessionSelection>{
                    selection()} &&
            !connected.recoveredOperationIdempotencyKey,
        "connected status lost exact selection");

    expect(
        session.acknowledge(connectKey()),
        "connect acknowledgement failed");
    adapter->disconnectError =
        WindowsWireGuardAdapterError::CleanupFailure;
    expect(
        session.disconnect(disconnectKey()).error ==
            WindowsWireGuardSessionError::CleanupFailure,
        "cleanup failure was not returned");
    const auto cleanup = session.status();
    expect(
        cleanup.result.error ==
                WindowsWireGuardSessionError::
                    CleanupFailure &&
            cleanup.state ==
                devour::agent::
                    LocalAgentConnectionState::
                        CleanupRequired &&
            cleanup.selection ==
                std::optional<
                    WindowsWireGuardSessionSelection>{
                    selection()},
        "cleanup-required status was not durable");

    expect(
        session.acknowledge(disconnectKey()),
        "cleanup acknowledgement failed");
    adapter->disconnectError =
        WindowsWireGuardAdapterError::None;
    expect(
        session.disconnect(
            disconnectKey('2')).succeeded(),
        "disconnect retry failed");
    const auto disconnected = session.status();
    expect(
        disconnected.result.succeeded() &&
            disconnected.state ==
                devour::agent::
                    LocalAgentConnectionState::
                        Disconnected &&
            !disconnected.selection.has_value(),
        "disconnected status retained selection");
}

void stopRetriesCleanupAfterJournalFailureWithoutServiceRestart()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto stage = std::make_shared<WindowsStageProfileJournal>(temporary.path());
    persist(*stage, stageRequest(material->identity), true);
    auto durable = std::make_shared<WindowsWireGuardSessionJournal>(temporary.path());
    auto journal = std::make_shared<FaultingSessionJournal>(durable);
    auto adapter = std::make_shared<FakeAdapter>();
    WindowsWireGuardSession session(material, stage, journal, adapter,
        healthyProbe(), passiveWatchdog());
    expect(session.recover().succeeded(), "initial recovery failed");
    journal->failMarkApplied = true;
    expect(!session.connect(selection(), connectKey()).succeeded(),
        "journal fault did not fail Connect");
    journal->failMarkApplied = false;
    expect(session.disconnect(disconnectKey()).succeeded(),
        "Stop refused a session whose prior journal write failed");
    expect(session.status().state == WindowsWireGuardConnectionState::Disconnected &&
        !adapter->active() && session.acknowledgeDisconnectedCleanup(disconnectKey()),
        "Stop did not reconcile the failed receipt and release its adapter");
    expect(session.connect(selection(), connectKey('2')).succeeded(),
        "successful Stop still required a service restart before Start");
    expect(session.disconnect(disconnectKey('2')).succeeded() &&
        session.acknowledgeDisconnectedCleanup(disconnectKey('2')),
        "second Stop failed");
    adapter->recoverError = WindowsWireGuardAdapterError::CleanupFailure;
    expect(!session.recover().succeeded() && !session.recoveryCompleted(),
        "cleanup failure did not invalidate recovery");
    adapter->recoverError = WindowsWireGuardAdapterError::None;
    expect(session.disconnect(disconnectKey('3')).succeeded() &&
        session.recoveryCompleted() && !adapter->active(),
        "Stop refused recovery-required state after a cleanup failure");
}

void stopCompletesTheSameFailedCleanupReceiptOnFirstRetry()
{
    ValiditySessionFixture fixture;
    fixture.connect();
    expect(fixture.session->acknowledge(connectKey()), "connect acknowledgement failed");
    fixture.adapter->disconnectError = WindowsWireGuardAdapterError::AdapterOperationTimedOut;
    expect(fixture.session->disconnect(disconnectKey()).error == WindowsWireGuardSessionError::CleanupFailure,
        "teardown timeout fixture did not retain cleanup debt");
    fixture.adapter->disconnectError = WindowsWireGuardAdapterError::None;
    expect(fixture.session->disconnect(disconnectKey()).succeeded() &&
        fixture.session->acknowledgeDisconnectedCleanup(disconnectKey()),
        "completed native cleanup could not finish the same Stop receipt on its first retry");
    expect(fixture.session->status().result.succeeded() &&
        fixture.session->connect(selection(), connectKey('2')).succeeded(),
        "completed Stop receipt poisoned later Start");
}

void establishedWireGuardUsesFreshBoundProofWithoutRenewingInitialAuthentication()
{
    for (const bool awg : {false, true}) {
        ValiditySessionFixture fixture(false, awg);
        fixture.connect();
        fixture.adapter->healthResult.rxBytes = 4096U;
        fixture.probe->snapshot.sequence = 1U;
        expect(fixture.session->health().snapshot->nativeAuthenticated,
            "initial authenticated path was not established");
        fixture.adapter->healthResult.nativeAuthenticated = false;
        fixture.probe->snapshot.sequence = 2U;
        const auto continued = fixture.session->health();
        expect(continued.succeeded() && !continued.snapshot->nativeAuthenticated &&
            continued.snapshot->peerStatisticsAvailable && fixture.session->tunnelRoute().succeeded() &&
            fixture.session->protectionReadiness().nativeHandshakeFresh,
            "established unknown WG entry lost ownership or fabricated fresh authentication");

        // A new connect generation cannot use that old Online authorization.
        expect(fixture.session->disconnect(disconnectKey()).succeeded(), "disconnect failed");
        expect(fixture.session->acknowledge(disconnectKey()), "disconnect ACK failed");
        expect(fixture.session->connect(selection(), connectKey('2')).succeeded(), "reconnect failed");
        expect(!fixture.session->health().snapshot->nativeAuthenticated,
            "bound probe bypassed strict authentication of a new connect generation");
    }
}

void establishedWireGuardRxProofExpiresAndNeverMasksHardFailure()
{
    for (const bool awg : {false, true}) {
        ValiditySessionFixture fixture(false, awg);
        fixture.connect();
        auto& native = fixture.adapter->healthResult;
        native.rxBytes = 4096U;
        native.txBytes = 2048U;
        native.counterIdentity.provenance = devour::traffic::TrafficCounterProvenance::WireGuardPeer;
        native.counterIdentity.epoch[0] = 1U;
        fixture.probe->snapshot = {};
        expect(fixture.session->health().snapshot->nativeAuthenticated, "initial auth failed");
        native.nativeAuthenticated = false;
        native.rxBytes += 100U;
        expect(!fixture.session->health().snapshot->nativeAuthenticated &&
            fixture.session->tunnelRoute().succeeded(),
            "fresh peer RX lost established WG ownership or fabricated a new handshake");
        fixture.diagnosticClock->ticks += 61000000000LL;
        native.txBytes += 100U;
        expect(!fixture.session->health().snapshot->nativeAuthenticated,
            "old RX proof hid a real RX stall");
        native.peerStatisticsAvailable = false;
        expect(!fixture.session->health().snapshot->nativeAuthenticated &&
            fixture.session->tunnelRoute().succeeded(),
            "unavailable statistics declared an established exact binding dead");
        native.peerStatisticsAvailable = true;
        native.counterIdentity.epoch[0] = 2U;
        expect(!fixture.session->health().snapshot->nativeAuthenticated &&
            !fixture.session->tunnelRoute().succeeded(),
            "new native peer epoch inherited an older peer's established readiness");
        native.nativeAuthenticated = true;
        expect(fixture.session->health().snapshot->nativeAuthenticated &&
            fixture.session->tunnelRoute().succeeded(), "new native authentication did not establish the new peer epoch");
        native.nativeAuthenticated = false;
        fixture.probe->snapshot = {.ready = true, .dnsHealthy = true, .egressHealthy = true, .sequence = 2U};
        native.hardFailure = true;
        native.engineHealthy = false;
        const auto hard = fixture.session->health();
        expect(!hard.snapshot->nativeAuthenticated,
            "bound proof hid native hard failure");
        const auto decodedHard = devour::agent::decodeLocalAgentResponse(
            devour::agent::encodeLocalAgentResponse({
                .requestId = "11111111-1111-4111-8111-111111111111", .counterHealth = hard}));
        expect(decodedHard.decoded() && decodedHard.value->counterHealth->succeeded() &&
            decodedHard.value->counterHealth->snapshot->hardFailure &&
            decodedHard.value->counterHealth->snapshot->probeFresh,
            "native hard failure after fresh probe became unavailable counter telemetry");
    }
}

void healthIsExactAndDoesNotInventConnectivity()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto stageJournal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*stageJournal, request, true);
    auto adapter = std::make_shared<FakeAdapter>();
    WindowsWireGuardSession session(
        material,
        stageJournal,
        std::make_shared<WindowsWireGuardSessionJournal>(
            temporary.path()),
        adapter,
        healthyProbe(),
        passiveWatchdog());
    expect(session.recover().succeeded(), "recovery failed");
    expect(
        session.health().sessionError ==
            WindowsWireGuardSessionError::HealthUnavailable,
        "disconnected session exposed health");
    expect(
        session.connect(
            selection(), connectKey()).succeeded(),
        "connect failed");
    adapter->healthResult = {
        .engineHealthy = true,
        .nativeAuthenticated = true,
        .rxObserved = true,
        .hardFailure = false,
        .rxBytes = 4096U,
        .txBytes = 2048U,
    };
    const auto health = session.health();
    expect(
        health.succeeded() &&
            health.snapshot->selection == selection() &&
            health.snapshot->engineHealthy &&
            health.snapshot->nativeAuthenticated &&
            health.snapshot->rxObserved &&
            health.snapshot->dnsHealthy &&
            health.snapshot->egressProbeHealthy &&
            !health.snapshot->hardFailure &&
            health.snapshot->rxBytes == 4096U &&
            health.snapshot->txBytes == 2048U,
        "native or exact probe evidence changed");
}

void probeHardFailureSurvivesTheWire()
{
    // An egress hard failure on a live adapter used to leave `engineHealthy`
    // set, and `decodeHealthResult` rejects that combination -- so the client
    // got no snapshot at all, only LocalAgentError::Unavailable.
    TemporaryDirectory temporary;
    const auto material = identity();
    auto stageJournal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*stageJournal, request, true);
    auto adapter = std::make_shared<FakeAdapter>();
    auto probe = healthyProbe();
    WindowsWireGuardSession session(
        material,
        stageJournal,
        std::make_shared<WindowsWireGuardSessionJournal>(
            temporary.path()),
        adapter,
        probe,
        passiveWatchdog());
    expect(session.recover().succeeded(), "recovery failed");
    expect(
        session.connect(
            selection(), connectKey()).succeeded(),
        "connect failed");
    adapter->healthResult = {
        .engineHealthy = true,
        .nativeAuthenticated = true,
        .rxObserved = true,
        .hardFailure = false,
        .rxBytes = 4096U,
        .txBytes = 2048U,
    };
    probe->snapshot = {
        .ready = true,
        .dnsHealthy = true,
        .egressHealthy = false,
        .hardFailure = true,
    };
    const auto health = session.health();
    // The probe is diagnostics only: its verdict travels as a failed egress
    // check, never as a hard failure of a live tunnel.
    expect(
        health.succeeded() &&
            !health.snapshot->hardFailure &&
            health.snapshot->engineHealthy &&
            health.snapshot->dnsHealthy &&
            !health.snapshot->egressProbeHealthy &&
            health.snapshot->rxBytes == 4096U,
        "a probe verdict became a tunnel hard failure");
    adapter->healthResult.hardFailure = true;
    const auto nativeFailure = session.health();
    expect(
        nativeFailure.succeeded() &&
            nativeFailure.snapshot->hardFailure &&
            !nativeFailure.snapshot->engineHealthy,
        "a hard failure claimed a healthy engine");

    devour::agent::LocalAgentWireResponse response{
        .requestId = "11111111-1111-4111-8111-111111111111",
        .health = health,
    };
    const auto decoded = devour::agent::decodeLocalAgentResponse(
        devour::agent::encodeLocalAgentResponse(response));
    expect(
        decoded.decoded() && decoded.value->health.has_value() &&
            decoded.value->health->succeeded() &&
            decoded.value->health->snapshot == health.snapshot,
        "a hard-failure health report did not survive the wire");
}

void probeArmFailureCleansActivatedAdapter()
{
    for (const bool throws : {false, true}) {
        ValiditySessionFixture fixture;
        fixture.probe->armSucceeds = false;
        fixture.probe->throwOnArm = throws;
        fixture.connect();
        const auto durable = fixture.session->status();
        expect(fixture.adapter->active() && fixture.session->activeSelection() == selection() &&
            fixture.watchdog->armCalls == 1U && fixture.watchdog->callback,
            "diagnostic worker arm failure destroyed ownership or prevented the native watchdog");
        expect(durable.result.succeeded() && durable.state == WindowsWireGuardConnectionState::Connected &&
            fixture.session->health().succeeded(), "worker arm failure persisted a disconnected outcome");
        expect(fixture.watchdog->evaluate(true) == WindowsWireGuardConnectWatchdogDecision::Continue &&
            fixture.adapter->active(), "diagnostic worker failure ended a natively ready path at its deadline");
        fixture.adapter->healthResult.error = WindowsWireGuardAdapterError::EngineExited;
        fixture.adapter->healthResult.engineHealthy = false;
        fixture.adapter->healthResult.hardFailure = true;
        fixture.diagnosticClock->ticks += 3000000000LL;
        expect(fixture.watchdog->evaluate(true) == WindowsWireGuardConnectWatchdogDecision::Stop &&
            !fixture.adapter->active(), "worker arm failure hid a later genuine engine death");
    }
}

void sessionBindsAndStopsExactProbeRequest()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto stageJournal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*stageJournal, request, true);
    auto adapter = std::make_shared<FakeAdapter>();
    auto probe = healthyProbe();
    WindowsWireGuardSession session(
        material,
        stageJournal,
        std::make_shared<WindowsWireGuardSessionJournal>(
            temporary.path()),
        adapter,
        probe,
        passiveWatchdog());
    expect(session.recover().succeeded(), "recovery failed");
    expect(
        session.connect(
            selection(), connectKey()).succeeded(),
        "connect failed");
    expect(
        probe->activeRequest.has_value() &&
            probe->activeRequest->selection == selection() &&
            probe->activeRequest->interfaceLuid ==
                adapter->interfaceLuidValue &&
            probe->activeRequest->expectedExitRegion == "de" &&
            probe->activeRequest->policy ==
                devour::agent::AgentHealthProbePolicy::
                    TunnelNativeHttps204,
        "session did not bind exact selection, LUID, region, and policy");
    expect(
        session.acknowledge(connectKey()) &&
            session.disconnect(
                disconnectKey()).succeeded() &&
            !probe->activeRequest.has_value() &&
            probe->stopCalls >= 2U,
        "disconnect retained the active probe binding");
}

void signedGraceArmsOnceAndCompleteHealthStopsWatchdog()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto stageJournal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(
        material->identity, false, false, 73U);
    persist(*stageJournal, request, true);
    auto sessionJournal = std::make_shared<
        WindowsWireGuardSessionJournal>(temporary.path());
    auto adapter = std::make_shared<FakeAdapter>();
    auto probe = healthyProbe();
    auto watchdog = std::make_shared<FakeConnectWatchdog>();
    WindowsWireGuardSession session(
        material,
        stageJournal,
        sessionJournal,
        adapter,
        probe,
        watchdog);

    expect(
        session.recover().succeeded() &&
            session.connect(
                selection(), connectKey()).succeeded(),
        "signed-grace connect failed");
    expect(
        watchdog->armCalls == 1U &&
            watchdog->armedGrace ==
                std::optional<
                    std::chrono::steady_clock::duration>{
                    std::chrono::seconds(73)},
        "signed grace did not reach the privileged watchdog");

    adapter->healthResult = {
        .engineHealthy = true,
        .nativeAuthenticated = true,
        .rxObserved = true,
        .rxBytes = 1024U,
        .txBytes = 512U,
    };
    expect(
        watchdog->evaluate(false) ==
                WindowsWireGuardConnectWatchdogDecision::Continue &&
            adapter->active() &&
            session.status().state ==
                WindowsWireGuardConnectionState::Connected,
        "complete health did not retire only the connect watchdog");
    expect(
        session.connect(
            selection(), connectKey()).succeeded() &&
            watchdog->armCalls == 1U,
        "idempotent connect retry reset the signed deadline");
}

void softHealthExpiresAtExactPrivilegedDeadline()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto stageJournal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(
        material->identity, false, false, 5U);
    persist(*stageJournal, request, true);
    auto sessionJournal = std::make_shared<
        WindowsWireGuardSessionJournal>(temporary.path());
    auto adapter = std::make_shared<FakeAdapter>();
    auto probe = healthyProbe();
    auto watchdog = std::make_shared<FakeConnectWatchdog>();
    WindowsWireGuardSession session(
        material,
        stageJournal,
        sessionJournal,
        adapter,
        probe,
        watchdog);

    expect(
        session.recover().succeeded() &&
            session.connect(
                selection(), connectKey()).succeeded() &&
            session.acknowledge(connectKey()),
        "deadline fixture connect failed");
    expect(
        session.connect(
            selection(), connectKey()).succeeded() &&
            watchdog->armCalls == 1U,
        "lost-response replay extended the connect deadline");
    expect(
        watchdog->evaluate(false) ==
                WindowsWireGuardConnectWatchdogDecision::
                    Continue &&
            adapter->active() &&
            adapter->events.back() != "disconnect",
        "soft incomplete health bypassed grace");
    expect(
        watchdog->evaluate(true) ==
            WindowsWireGuardConnectWatchdogDecision::Stop,
        "exact deadline did not stop the watchdog");

    const auto status = session.status();
    const auto durable = sessionJournal->load();
    expect(
        !adapter->active() &&
            !session.activeSelection().has_value() &&
            status.result.error ==
                WindowsWireGuardSessionError::
                    ConnectDeadlineExceeded &&
            status.state ==
                WindowsWireGuardConnectionState::Disconnected &&
            durable.loaded() &&
            durable.record->phase ==
                devour::agent::
                    WindowsWireGuardSessionJournalPhase::
                        Acknowledged &&
            durable.record->result ==
                WindowsWireGuardSessionError::
                    ConnectDeadlineExceeded,
        "deadline expiry was not cleaned and persisted exactly");
}

void watchdogTimeoutReleasesGuardBeforeExplicitStop()
{
    ValiditySessionFixture fixture;
    expect(
        fixture.session->connect(selection(), connectKey()).succeeded() &&
            fixture.releaseCallsSinceRestart() == 0U,
        "watchdog timeout fixture connect failed");
    expect(
        fixture.watchdog->evaluate(false) ==
                WindowsWireGuardConnectWatchdogDecision::Continue &&
            fixture.releaseCallsSinceRestart() == 0U,
        "watchdog timeout released guard before terminal deadline");
    expect(
        fixture.watchdog->evaluate(true) ==
                WindowsWireGuardConnectWatchdogDecision::Stop &&
            fixture.releaseCallsSinceRestart() == 1U,
        "watchdog timeout did not release guard before explicit stop");
    const auto status = fixture.session->status();
    expect(
        status.result.error ==
                WindowsWireGuardSessionError::ConnectDeadlineExceeded &&
            status.state == WindowsWireGuardConnectionState::Disconnected &&
            !fixture.session->activeSelection().has_value(),
        "watchdog timeout did not leave a disconnected terminal failure");
}

void pendingConnectRecoveryReleasesGuardAfterAbandon()
{
    ValiditySessionFixture fixture;
    expect(
        fixture.session->connect(selection(), connectKey()).succeeded() &&
            fixture.watchdog->callback.has_value() &&
            fixture.releaseCallsSinceRestart() == 0U,
        "pending connect abandon fixture did not arm watchdog");
    const auto beforeRestart = fixture.releaseCalls;
    fixture.restart();
    const auto status = fixture.session->status();
    expect(
        fixture.releaseCalls == beforeRestart + 1U &&
            status.result.error ==
                WindowsWireGuardSessionError::RecoveryFailure &&
            status.state == WindowsWireGuardConnectionState::Disconnected &&
            !fixture.session->activeSelection().has_value(),
        "pending connect recovery did not release guard after abandoned response");
}

void hardHealthBypassesGraceAndCleanupFailurePersists()
{
    for (const bool cleanupFails : {false, true}) {
        TemporaryDirectory temporary;
        const auto material = identity();
        auto stageJournal = std::make_shared<
            WindowsStageProfileJournal>(temporary.path());
        const auto request = stageRequest(material->identity);
        persist(*stageJournal, request, true);
        auto sessionJournal = std::make_shared<
            WindowsWireGuardSessionJournal>(temporary.path());
        auto adapter = std::make_shared<FakeAdapter>();
        auto probe = healthyProbe();
        auto watchdog =
            std::make_shared<FakeConnectWatchdog>();
        auto networkScope =
            std::make_shared<FakeNetworkScopeProvider>();
        WindowsWireGuardSession session(
            material,
            stageJournal,
            sessionJournal,
            adapter,
            probe,
            watchdog,
            networkScope);
        expect(
            session.recover().succeeded() &&
                session.connect(
                    selection(), connectKey()).succeeded(),
            "hard-health fixture connect failed");
        adapter->healthResult.hardFailure = true;
        if (cleanupFails) {
            adapter->disconnectError =
                WindowsWireGuardAdapterError::CleanupFailure;
        }

        expect(
            watchdog->evaluate(false) ==
                WindowsWireGuardConnectWatchdogDecision::Stop,
            "hard failure waited for the grace deadline");
        const auto status = session.status();
        expect(
            status.result.error ==
                    (cleanupFails
                         ? WindowsWireGuardSessionError::
                               CleanupFailure
                         : WindowsWireGuardSessionError::
                               HealthUnavailable) &&
                status.state ==
                    (cleanupFails
                         ? WindowsWireGuardConnectionState::
                               CleanupRequired
                         : WindowsWireGuardConnectionState::
                               Disconnected) &&
                session.activeSelection().has_value() ==
                    cleanupFails,
            "hard failure cleanup outcome was not durable");
    }
}

void watchdogJournalFailureRequiresRecovery()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto stageJournal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*stageJournal, request, true);
    auto concreteJournal = std::make_shared<
        WindowsWireGuardSessionJournal>(temporary.path());
    auto faultingJournal = std::make_shared<
        FaultingSessionJournal>(concreteJournal);
    auto adapter = std::make_shared<FakeAdapter>();
    auto watchdog = std::make_shared<FakeConnectWatchdog>();
    WindowsWireGuardSession session(
        material,
        stageJournal,
        faultingJournal,
        adapter,
        healthyProbe(),
        watchdog);
    expect(
        session.recover().succeeded() &&
            session.connect(
                selection(), connectKey()).succeeded(),
        "watchdog journal-failure fixture failed");
    faultingJournal->failMarkConnectTerminated = true;
    expect(
        watchdog->evaluate(true) ==
                WindowsWireGuardConnectWatchdogDecision::Stop &&
            !adapter->active() &&
            !session.recoveryCompleted() &&
            session.status().result.error ==
                WindowsWireGuardSessionError::
                    RecoveryRequired,
        "watchdog journal failure did not fail closed");

    faultingJournal->failMarkConnectTerminated = false;
    expect(
        session.recover().succeeded() &&
            session.status().result.error ==
                WindowsWireGuardSessionError::RecoveryFailure,
        "watchdog journal failure was not reconciled on recovery");
}

void watchdogArmFailureCleansConnectedAdapter()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto stageJournal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*stageJournal, request, true);
    auto adapter = std::make_shared<FakeAdapter>();
    auto watchdog = std::make_shared<FakeConnectWatchdog>();
    watchdog->armSucceeds = false;
    WindowsWireGuardSession session(
        material,
        stageJournal,
        std::make_shared<WindowsWireGuardSessionJournal>(
            temporary.path()),
        adapter,
        healthyProbe(),
        watchdog);

    expect(session.recover().succeeded(), "recovery failed");
    const auto connected =
        session.connect(selection(), connectKey());
    const auto status = session.status();
    expect(
        connected.error ==
                WindowsWireGuardSessionError::
                    HealthUnavailable &&
            !adapter->active() &&
            !session.activeSelection().has_value() &&
            status.result.error ==
                WindowsWireGuardSessionError::
                    HealthUnavailable &&
            status.state ==
                WindowsWireGuardConnectionState::Disconnected &&
            adapter->events ==
                std::vector<std::string>{
                    "recover",
                    "activate:" + selection().candidateId,
                    "disconnect"},
        "watchdog arm failure left a connected adapter");
}

void disconnectAndRecoveryCancelPendingWatchdog()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto stageJournal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*stageJournal, request, true);
    auto sessionJournal = std::make_shared<
        WindowsWireGuardSessionJournal>(temporary.path());
    auto adapter = std::make_shared<FakeAdapter>();
    auto watchdog = std::make_shared<FakeConnectWatchdog>();
    WindowsWireGuardSession session(
        material,
        stageJournal,
        sessionJournal,
        adapter,
        healthyProbe(),
        watchdog);

    expect(
        session.recover().succeeded() &&
            session.connect(
                selection(), connectKey()).succeeded(),
        "watchdog cancellation fixture failed");
    expect(
        session.disconnect("invalid").error ==
                WindowsWireGuardSessionError::
                    SelectionMismatch &&
            watchdog->callback.has_value(),
        "invalid disconnect disabled the watchdog");
    expect(
        session.acknowledge(connectKey()) &&
            session.disconnect(disconnectKey()).succeeded() &&
            !watchdog->callback.has_value(),
        "valid disconnect retained a watchdog callback");
    expect(
        session.acknowledge(disconnectKey()) &&
            session.connect(
                selection(), connectKey('2')).succeeded() &&
            watchdog->callback.has_value() &&
            session.recover().succeeded() &&
            !watchdog->callback.has_value() &&
            !adapter->active(),
        "startup recovery did not synchronously cancel watchdog");
    // The instance this session named is released BEFORE the pool-wide sweep.
    // A real pool refuses to reclaim anything while an instance is live, so
    // the reverse order would drop the handle and leave the tunnel running
    // with nobody able to address it.
    expect(
        adapter->events.size() >= 2U &&
            adapter->events[adapter->events.size() - 2U] ==
                "disconnect" &&
            adapter->events.back() == "recover",
        "recovery swept the pool before releasing its own instance");
}

void emptyEnvironmentBatchDoesNotMutateSession()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto stageJournal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*stageJournal, request, true);
    auto adapter = std::make_shared<FakeAdapter>();
    auto probe = healthyProbe();
    auto watchdog = std::make_shared<FakeConnectWatchdog>();
    WindowsWireGuardSession session(
        material,
        stageJournal,
        std::make_shared<WindowsWireGuardSessionJournal>(
            temporary.path()),
        adapter,
        probe,
        watchdog);

    expect(
        session.recover().succeeded() &&
            session.connect(
                selection(), connectKey()).succeeded(),
        "empty environment fixture failed");
    const auto stopCalls = probe->stopCalls;
    const auto result =
        session.handleEnvironmentEvents({});
    expect(
        result.succeeded() &&
            adapter->active() &&
            session.activeSelection() ==
                std::optional<WindowsWireGuardSessionSelection>{
                    selection()} &&
            watchdog->callback.has_value() &&
            probe->stopCalls == stopCalls,
        "empty environment batch mutated the active session");
}

void typedEnvironmentEventsInvalidateActiveSession()
{
    const std::array<NetworkChangeEvents, 3U> events{
        NetworkChangeEvents{.networkChanged = true},
        NetworkChangeEvents{.suspended = true},
        NetworkChangeEvents{.resumed = true},
    };
    for (std::size_t index = 0U;
         index < events.size();
         ++index) {
        TemporaryDirectory temporary;
        const auto material = identity();
        auto stageJournal = std::make_shared<
            WindowsStageProfileJournal>(temporary.path());
        const auto request = stageRequest(material->identity);
        persist(*stageJournal, request, true);
        auto sessionJournal = std::make_shared<
            WindowsWireGuardSessionJournal>(temporary.path());
        auto adapter = std::make_shared<FakeAdapter>();
        auto probe = healthyProbe();
        auto watchdog =
            std::make_shared<FakeConnectWatchdog>();
        auto networkScope =
            std::make_shared<FakeNetworkScopeProvider>();
        WindowsWireGuardSession session(
            material,
            stageJournal,
            sessionJournal,
            adapter,
            probe,
            watchdog,
            networkScope);
        expect(
            session.recover().succeeded() &&
                session.connect(
                    selection(), connectKey()).succeeded(),
            "typed environment fixture failed");
        const bool acknowledged = index != 0U;
        if (acknowledged) {
            expect(
                session.acknowledge(connectKey()),
                "unable to acknowledge environment fixture");
        }
        if (events[index].networkChanged) {
            networkScope->result.scopeId =
                std::string(64U, 'b');
            adapter->healthResult = {.engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true};
        } else {
            adapter->healthResult.hardFailure = true;
        }

        const auto invalidated =
            session.handleEnvironmentEvents(events[index]);
        const auto durable = sessionJournal->load();
        expect(
            invalidated.error ==
                    WindowsWireGuardSessionError::
                        HealthUnavailable &&
                invalidated.adapterError ==
                    WindowsWireGuardAdapterError::None &&
                !adapter->active() &&
                !session.activeSelection().has_value() &&
                !watchdog->callback.has_value() &&
                !probe->activeRequest.has_value() &&
                durable.loaded() &&
                durable.record->result ==
                    WindowsWireGuardSessionError::
                        HealthUnavailable &&
                durable.record->state ==
                    WindowsWireGuardConnectionState::
                        Disconnected &&
                durable.record->phase ==
                    (acknowledged
                         ? devour::agent::
                               WindowsWireGuardSessionJournalPhase::
                                   Acknowledged
                         : devour::agent::
                               WindowsWireGuardSessionJournalPhase::
                                   Applied),
            "typed environment event was not fail closed");
    }
}

void stableUnderlayIgnoresOwnedAdapterEvents()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto stageJournal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*stageJournal, request, true);
    auto adapter = std::make_shared<FakeAdapter>();
    auto probe = healthyProbe();
    auto watchdog = std::make_shared<FakeConnectWatchdog>();
    auto networkScope =
        std::make_shared<FakeNetworkScopeProvider>();
    WindowsWireGuardSession session(
        material,
        stageJournal,
        std::make_shared<WindowsWireGuardSessionJournal>(
            temporary.path()),
        adapter,
        probe,
        watchdog,
        networkScope);

    expect(
        session.recover().succeeded() &&
            session.connect(
                selection(), connectKey()).succeeded(),
        "stable-underlay fixture failed");
    adapter->healthResult.engineHealthy = true;
    expect(session.handleEnvironmentEvents({.networkChanged = true}).succeeded() && adapter->active() &&
        !session.health().snapshot->nativeAuthenticated && watchdog->callback.has_value(),
        "own adapter event cancelled a pending native handshake before its signed grace");
    adapter->healthResult.nativeAuthenticated = true;
    adapter->healthResult.rxObserved = true;
    const auto eventCount = adapter->events.size();
    const auto stopCalls = probe->stopCalls;
    const auto unchanged =
        session.handleEnvironmentEvents(
            {.networkChanged = true});
    expect(
        unchanged.succeeded() &&
            networkScope->calls == 3U &&
            adapter->active() &&
            adapter->events.size() == eventCount &&
            probe->stopCalls == stopCalls &&
            watchdog->callback.has_value() &&
            session.activeSelection().has_value(),
        "owned-adapter event invalidated an unchanged underlay");

    expect(networkScope->lastEndpoint == "198.51.100.1", "session did not scope the exact validated entry endpoint");
    networkScope->endpointResult = networkScope->result;
    networkScope->result.scopeId = std::string(64U, 'b');
    for (const auto event : {NetworkChangeEvents{.resumed = true},
             NetworkChangeEvents{.suspended = true}, NetworkChangeEvents{.networkChanged = true}}) {
        expect(session.handleEnvironmentEvents(event).succeeded() && adapter->active() &&
            adapter->events.size() == eventCount && probe->stopCalls == stopCalls,
            "resume or an unrelated network change tore down the exact healthy entry path");
    }

    adapter->healthResult.hardFailure = true;
    expect(
        session.handleEnvironmentEvents(
            {.networkChanged = true}).error ==
                WindowsWireGuardSessionError::
                    HealthUnavailable &&
            !adapter->active() &&
            !session.activeSelection().has_value(),
        "stable scope hid committed network-plan drift");
}

void unavailableOptionalScopeDoesNotBlockNativeActivation()
{
    for (const std::size_t failureCase : {0U, 1U, 2U, 3U}) {
        TemporaryDirectory temporary;
        const auto material = identity();
        auto stageJournal = std::make_shared<
            WindowsStageProfileJournal>(temporary.path());
        const auto request = stageRequest(material->identity);
        persist(*stageJournal, request, true);
        auto sessionJournal = std::make_shared<
            WindowsWireGuardSessionJournal>(temporary.path());
        auto adapter = std::make_shared<FakeAdapter>();
        auto probe = healthyProbe();
        auto networkScope =
            std::make_shared<FakeNetworkScopeProvider>();
        if (failureCase == 0U) {
            networkScope->result = {
                .status = NetworkScopeStatus::Unavailable,
            };
        } else if (failureCase == 1U) {
            networkScope->result = {
                .status = NetworkScopeStatus::Failure,
            };
        } else if (failureCase == 2U) {
            networkScope->result.scopeId = "not-a-scope";
        } else {
            networkScope->throwOnRead = true;
        }
        WindowsWireGuardSession session(
            material,
            stageJournal,
            sessionJournal,
            adapter,
            probe,
            passiveWatchdog(),
            networkScope);

        expect(
            session.recover().succeeded(),
            "unavailable-underlay recovery failed");
        const auto connected =
            session.connect(selection(), connectKey());
        expect(
            connected.succeeded() && adapter->active() &&
                probe->armCalls == 1U &&
                session.activeSelection().has_value() &&
                session.recoveryCompleted() &&
                sessionJournal->load().loaded(),
            "optional scope discovery prevented native engine activation");
    }
}

void coalescedEnvironmentEventsDisconnectOnce()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto stageJournal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*stageJournal, request, true);
    auto adapter = std::make_shared<FakeAdapter>();
    WindowsWireGuardSession session(
        material,
        stageJournal,
        std::make_shared<WindowsWireGuardSessionJournal>(
            temporary.path()),
        adapter,
        healthyProbe(),
        passiveWatchdog());

    expect(
        session.recover().succeeded() &&
            session.connect(
                selection(), connectKey()).succeeded() &&
            session.acknowledge(connectKey()),
        "coalesced environment fixture failed");
    const NetworkChangeEvents allEvents{
        .networkChanged = true,
        .suspended = true,
        .resumed = true,
    };
    expect(
        session.handleEnvironmentEvents(allEvents).error ==
                WindowsWireGuardSessionError::
                    HealthUnavailable &&
            session.handleEnvironmentEvents(allEvents).succeeded() &&
            std::ranges::count(
                adapter->events, std::string{"disconnect"}) == 1 &&
            session.connect(
                selection(), connectKey('2')).succeeded(),
        "coalesced environment events repeated cleanup or blocked explicit reconnect");
}

void environmentCleanupFailureIsDurable()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto stageJournal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*stageJournal, request, true);
    auto sessionJournal = std::make_shared<
        WindowsWireGuardSessionJournal>(temporary.path());
    auto adapter = std::make_shared<FakeAdapter>();
    WindowsWireGuardSession session(
        material,
        stageJournal,
        sessionJournal,
        adapter,
        healthyProbe(),
        passiveWatchdog());

    expect(
        session.recover().succeeded() &&
            session.connect(
                selection(), connectKey()).succeeded() &&
            session.acknowledge(connectKey()),
        "environment cleanup-failure fixture failed");
    adapter->disconnectError =
        WindowsWireGuardAdapterError::CleanupFailure;
    const auto invalidated =
        session.handleEnvironmentEvents(
            {.networkChanged = true});
    const auto status = session.status();
    const auto durable = sessionJournal->load();
    expect(
        invalidated.error ==
                WindowsWireGuardSessionError::CleanupFailure &&
            invalidated.adapterError ==
                WindowsWireGuardAdapterError::CleanupFailure &&
            adapter->active() &&
            session.activeSelection().has_value() &&
            status.result.error ==
                WindowsWireGuardSessionError::CleanupFailure &&
            status.state ==
                WindowsWireGuardConnectionState::
                    CleanupRequired &&
            durable.loaded() &&
            durable.record->result ==
                WindowsWireGuardSessionError::CleanupFailure &&
            durable.record->state ==
                WindowsWireGuardConnectionState::
                    CleanupRequired,
        "environment cleanup failure was not durable");
}

void environmentJournalFailureRequiresRecovery()
{
    TemporaryDirectory temporary;
    const auto material = identity();
    auto stageJournal = std::make_shared<
        WindowsStageProfileJournal>(temporary.path());
    const auto request = stageRequest(material->identity);
    persist(*stageJournal, request, true);
    auto concreteJournal = std::make_shared<
        WindowsWireGuardSessionJournal>(temporary.path());
    auto faultingJournal = std::make_shared<
        FaultingSessionJournal>(concreteJournal);
    auto adapter = std::make_shared<FakeAdapter>();
    WindowsWireGuardSession session(
        material,
        stageJournal,
        faultingJournal,
        adapter,
        healthyProbe(),
        passiveWatchdog());

    expect(
        session.recover().succeeded() &&
            session.connect(
                selection(), connectKey()).succeeded(),
        "environment journal-failure fixture failed");
    faultingJournal->failMarkConnectTerminated = true;
    const auto invalidated =
        session.handleEnvironmentEvents(
            {.suspended = true});
    expect(
        invalidated.error ==
                WindowsWireGuardSessionError::JournalFailure &&
            !adapter->active() &&
            !session.recoveryCompleted() &&
            session.status().result.error ==
                WindowsWireGuardSessionError::
                    RecoveryRequired,
        "environment journal failure did not fail closed");

    faultingJournal->failMarkConnectTerminated = false;
    expect(
        session.recover().succeeded() &&
            session.status().result.error ==
                WindowsWireGuardSessionError::RecoveryFailure,
        "environment journal failure was not reconciled");
}

void realWatchdogUsesMonotonicDeadlineAndSynchronousStop()
{
    using namespace std::chrono_literals;
    devour::agent::WindowsWireGuardConnectWatchdog watchdog(
        5ms);
    std::mutex mutex;
    std::condition_variable condition;
    bool sawPreDeadline = false;
    bool sawDeadline = false;
    const auto started = std::chrono::steady_clock::now();
    expect(
        watchdog.arm(
            35ms,
            [&](const bool deadlineReached) {
                std::scoped_lock lock(mutex);
                sawPreDeadline =
                    sawPreDeadline || !deadlineReached;
                sawDeadline =
                    sawDeadline || deadlineReached;
                condition.notify_all();
                return deadlineReached
                    ? WindowsWireGuardConnectWatchdogDecision::
                          Stop
                    : WindowsWireGuardConnectWatchdogDecision::
                          Continue;
            }),
        "real watchdog did not arm");
    {
        std::unique_lock lock(mutex);
        condition.wait_for(lock, 2s, [&] {
            return sawPreDeadline && sawDeadline;
        });
    }
    const auto elapsed =
        std::chrono::steady_clock::now() - started;
    expect(
        sawPreDeadline && sawDeadline && elapsed >= 25ms,
        "real watchdog skipped grace or used a non-monotonic deadline");

    bool callbackEntered = false;
    bool releaseCallback = false;
    std::atomic<bool> stopReturned{false};
    expect(
        watchdog.arm(
            1s,
            [&](const bool) {
                std::unique_lock lock(mutex);
                callbackEntered = true;
                condition.notify_all();
                condition.wait(lock, [&] {
                    return releaseCallback;
                });
                return WindowsWireGuardConnectWatchdogDecision::
                    Continue;
            }),
        "synchronous-stop watchdog did not arm");
    {
        std::unique_lock lock(mutex);
        condition.wait_for(lock, 2s, [&] {
            return callbackEntered;
        });
    }
    std::thread stopper([&] {
        watchdog.stop();
        stopReturned.store(true, std::memory_order_release);
    });
    Sleep(20U);
    const bool returnedWhileCallbackActive =
        stopReturned.load(std::memory_order_acquire);
    {
        std::scoped_lock lock(mutex);
        releaseCallback = true;
        condition.notify_all();
    }
    stopper.join();
    expect(
        callbackEntered && !returnedWhileCallbackActive &&
            stopReturned.load(std::memory_order_acquire),
        "watchdog stop returned before its callback completed");
}

} // namespace

int main(int argc, char** argv)
{
    std::string_view filter;
    if (argc != 1) {
        if (argc != 3 || std::string_view(argv[1]) != "--case-filter" || std::string_view(argv[2]).empty()) {
            std::cerr << "Usage: devour_windows_wireguard_session_tests [--case-filter substring]\n";
            return 2;
        }
        filter = argv[2];
    }
    const std::vector<std::pair<
        std::string,
        std::function<void()>>> tests{
        {"connect phases retain monotonic ordering and request correlation", connectPhaseDiagnosticsRetainOrderingAndCorrelation},
        {"public 204 shape all engine gates", public204ShapePreservesAllEngineOnlineAndPostOnlineGates},
        {"native link signed grace deadline", connectAttemptEndsEarlyWithoutLink},
        {"same signed Hy2 LAN choice restart and next WG clears", selectedSignedHy2LanChoiceSurvivesRestartAndCannotLeakToNextWg},
        {"signed LAN engine and hostname restore", selectedLanChoiceRestoresEverySignedEngineAndHostnameWithoutNativeMutation},
        {"actual watchdog minimum and maximum signed grace", signedGraceMinimumAndMaximumReachTheActualWatchdog},
        {"userspace pending dial retains signed grace and authoritative failures", pendingUserspaceEntriesKeepSignedGraceWithoutInventingReadiness},
        {"WireGuard peer deadline stays six seconds in actual callback", wireGuardPeerDeadlineStillEndsTheActualAttemptAtSixSeconds},
        {"recovery gate", recoveryIsMandatoryBeforeConnect},
        {"Stop after failed journal write accepts Start", stopRetriesCleanupAfterJournalFailureWithoutServiceRestart},
        {"Stop completes failed same-key cleanup on first retry", stopCompletesTheSameFailedCleanupReceiptOnFirstRetry},
        {"protection readiness never waits", protectionReadinessNeverWaitsForNativeHealthAndRejectsStaleSamples},
        {"fresh exact tunnel route", tunnelRouteUsesFreshExactReadback},
        {"tunnel route fail-closed readback", incompleteOrUnhealthyTunnelRouteFailsClosed},
        {"inverse route DNS and current exact interface sources", inverseRouteDnsRequiresFreshNativeBindingAndOwnedInterfaceSources},
        {"probe failure never gates readiness", probeFailureNeverGatesReadiness},
        {"no-GUI native readiness beyond Normal deadline", nativeWatchdogKeepsProtectionReadyWithoutGuiPastFortyFiveSeconds},
        {"foreign full VPN preflight precedes native create/block", foreignFullVpnRefusesBeforeCreatingOrBlocking},
        {"inverse foreign observer actual routes and no global DNS", inverseForeignObserverSeesSelectedRoutesAndNoGlobalDnsChange},
        {"foreign takeover beats stable entry scope", foreignTakeoverCannotHideBehindStableEntryScope},
        {"userspace foreign assessment exact owned routes and metrics", userspaceForeignAssessmentUsesExactOwnedRoutesAndMetrics},
        {"userspace foreign observation capture retention takeover and Stop", userspaceForeignObservationRetainsHealthyCaptureAndStillStopsTakeover},
        {"authenticated engine needs no receive proof", authenticatedEngineWithoutReceiveProofIsReady},
        {"tunnel route expiry during readback", tunnelRouteRechecksValidityAfterReadback},
        {"primary VPN transport ACK and readiness", primaryTransportRequiresAcknowledgedReadyManagedVpn},
        {"primary VPN transport fail-closed readback", primaryTransportRejectsUnhealthyOrChangedReadback},
        {"primary VPN transport expiry without teardown", primaryTransportExpiryDuringReadbackLeavesTeardownToPrimaryWatchdog},
        {"primary VPN transport generation and failover", primaryTransportGenerationDetectsReusedHandleAndFailover},
        {"primary VPN transport reentrant callbacks", primaryTransportRejectsSameThreadCallbacksWithoutRecursiveMutexUse},
        {"primary VPN transport nonblocking busy locks", primaryTransportBusyLocksNeverWaitForPrimaryOperation},
        {"profile expiry before credentials", expiredProfileCannotReachCredentialOrAdapter},
        {"signed continuation watchdog", healthyTunnelRetainsPrivilegedValidityWatchdog},
        {"own roster GUI-free expiry and control-only bootstrap", ownRosterLeaseExpiresWithoutGuiAndBootstrapDoesNot},
        {"own roster same-revision renewal without reconnect or replay extension", ownRosterRenewalDoesNotReconnectOrExtendReplays},
        {"own roster renewal rejects configuration and source mutations", ownRosterRenewalRejectsAllAuthorityChanges},
        {"own roster bounds clocks cold recovery and protected pause", ownRosterLeaseRejectsBoundsClockChangesAndColdRecovery},
        {"own roster protection admission remains exact and read-only", ownLeaseRenewalTraversesProtectionAdmissionWithoutMutation},
        {"own roster authenticated pipe protection renewal", ownLeaseRenewalUsesAuthenticatedPipeAndProtectedAdmission},
        {"Online native interval preserves fast connect and signed expiry", onlineNativePollingIsSlowerWithoutDelayingSignedExpiry},
        {"Online default-route loss becomes visible on next native poll", onlineDefaultRouteLossBecomesVisibleFailureOnTheNextNativePoll},
        {"online tunnel survives brief unavailable underlay", onlineTunnelSurvivesBriefUnavailableUnderlay},
        {"online tunnel survives recovered underlay with a new scope", onlineTunnelSurvivesRecoveredUnderlayWithNewScope},
        {"idle tunnel survives recovered underlay", idleTunnelSurvivesRecoveredUnderlay},
        {"online tunnel confirms uncertain native readback", onlineTunnelConfirmsUncertainNativeReadback},
        {"intermittent HTTPS success keeps a slow peer online", slowPeerWithIntermittentEgressSurvivesTimeouts},
        {"sustained bound egress loss remains actionable with peer RX", sustainedBoundEgressLossRemainsActionableWithPeerRx},
        {"live entry with broken exit: WG and AWG peer RX", [] {
            liveEntryWithBrokenExit(devour::agent::ProtocolEngineKind::WireGuard);
            liveEntryWithBrokenExit(devour::agent::ProtocolEngineKind::AmneziaWireGuard);
        }},
        {"live entry with broken exit: Hysteria2 QUIC", [] {
            liveEntryWithBrokenExit(devour::agent::ProtocolEngineKind::Hysteria2);
        }},
        {"live entry with broken exit: Xray REALITY stream", [] {
            liveEntryWithBrokenExit(devour::agent::ProtocolEngineKind::XrayReality, true);
        }},
        {"live entry with broken exit: Xray TUN SYN-ACK RX", [] {
            liveEntryWithBrokenExit(devour::agent::ProtocolEngineKind::XrayReality);
        }},
        {"headless watchdog peer receive stall", headlessWatchdogRetiresAnExactPeerWithSustainedDemandAndNoRx},
        {"headless watchdog sparse peer demand", headlessWatchdogRetiresAnExactPeerWithSparseDemand},
        {"first send after idle allows peer rekey", firstSendAfterIdleAllowsPeerRekey},
        {"headless watchdog retries retirement cleanup", headlessWatchdogRetriesDeadPeerRetirementCleanup},
        {"headless watchdog userspace unanswered entry", headlessWatchdogRetiresUserspaceAfterConfirmedUnansweredEntry},
        {"split probe is inconclusive without inventing Hy2 initial readiness", skippedSplitVpnProbeCannotEstablishHy2OrTriggerOnlineFailover},
        {"private background expiry diagnostics", diagnosticsPersistBackgroundExpiryWithoutSensitiveState},
        {"diagnostic failure preserves hard expiry", diagnosticStorageFailureDoesNotDisableExpiry},
        {"profile lease replay", exactReplayCannotExtendProfileLease},
        {"profile wall correction and elapsed rollback", wallCorrectionRetainsTunnelButElapsedRollbackRetiresIt},
        {"profile expiry during adapter creation", adapterCreationCannotCrossNewConnectionCutoff},
        {"persisted profile lease restart", restartCannotRenewPersistedProfileLease},
        {"expired status and health", statusAndHealthCannotReportAnExpiredTunnel},
        {"fresh successor after boot rejection", freshAppliedSuccessorCanReplaceAnUntrustedBootLease},
        {"explicit clean protection release", protectionReleaseRequiresDisconnectedCleanState},
        {"first owned Stop persists Disconnected", successfulOwnedStopPersistsDisconnectedOnItsFirstReceipt},
        {"service DisconnectSession owned retirement boundary", serviceDisconnectWaitsForOwnedRetirementAndStillProvesClean},
        {"production owner Stop same and sequential protocol reconnect", productionOwnerStopReconnectsSameAndSequentialProtocols},
        {"live deadline Stop and CLI cleanup preserve owner generation", liveDeadlineStopLegacyCleanupMustNotReplaceAcceptedOwnerRelease},
        {"production owner Stop native metadata reset and reconnect", productionOwnerStopRetiresNativeMetadataBeforeResetAndNextConnect},
        {"production owner Stop transient release retry", productionOwnerStopRetriesTransientReleaseBeforeNextConnect},
        {"production owner Stop timed-out native teardown retry", productionOwnerStopRetriesTimedOutEngineCleanup},
        {"production owner Stop native debt ACK and reset fences", productionOwnerStopCannotClearNativeDebtAckOrResetFailures},
        {"production modern owner Stop timer without command 4", productionModernOwnerStopCompletesThroughItsServiceTimerWithoutCommand4},
        {"production modern Stop fences opening before session teardown", productionModernOwnerStopFencesBeforeOpeningAndDefersSessionTeardown},
        {"production modern Stop confirms despite actual native State contention", productionModernOwnerStopConfirmsWhileActualNativeStateMutexIsHeld},
        {"production modern Stop refuses unproven opening and retries", productionModernOwnerStopRefusesUnprovenOpeningAndRetriesFreshProof},
        {"upgrade REAL cancellation terminated Connect plus accepted restage", [] {
            replacementRestoresRealSelectionProofAfterOldServiceRelease(devour::agent::protection::ProtectionMode::Normal, false, true);
        }},
        {"successor successful Resume then next agent crash respects owner Stop", [] {
            replacementRestoresRealSelectionProofAfterOldServiceRelease(devour::agent::protection::ProtectionMode::Normal, false, true, true);
        }},
        {"upgrade REAL restage cancellation NoBlocking", [] {
            replacementRestoresRealSelectionProofAfterOldServiceRelease(devour::agent::protection::ProtectionMode::NoBlocking, false, true);
        }},
        {"upgrade REAL restage cancellation Strict", [] {
            replacementRestoresRealSelectionProofAfterOldServiceRelease(devour::agent::protection::ProtectionMode::Strict, false, true);
        }},
        {"upgrade REAL restage cancellation owner Stop Normal", [] {
            replacementRestoresRealSelectionProofAfterOldServiceRelease(devour::agent::protection::ProtectionMode::Normal, true, true);
        }},
        {"upgrade REAL restage cancellation owner Stop NoBlocking", [] {
            replacementRestoresRealSelectionProofAfterOldServiceRelease(devour::agent::protection::ProtectionMode::NoBlocking, true, true);
        }},
        {"upgrade REAL restage cancellation owner Stop Strict", [] {
            replacementRestoresRealSelectionProofAfterOldServiceRelease(devour::agent::protection::ProtectionMode::Strict, true, true);
        }},
        {"upgrade restores REAL selection proof after OLD service release", [] { replacementRestoresRealSelectionProofAfterOldServiceRelease(); }},
        {"upgrade REAL selection proof NoBlocking", [] { replacementRestoresRealSelectionProofAfterOldServiceRelease(devour::agent::protection::ProtectionMode::NoBlocking); }},
        {"upgrade REAL selection proof Strict", [] { replacementRestoresRealSelectionProofAfterOldServiceRelease(devour::agent::protection::ProtectionMode::Strict); }},
        {"upgrade REAL selection owner Stop NoBlocking", [] { replacementRestoresRealSelectionProofAfterOldServiceRelease(devour::agent::protection::ProtectionMode::NoBlocking, true); }},
        {"upgrade REAL selection owner Stop Normal", [] { replacementRestoresRealSelectionProofAfterOldServiceRelease(devour::agent::protection::ProtectionMode::Normal, true); }},
        {"upgrade REAL selection owner Stop Strict", [] { replacementRestoresRealSelectionProofAfterOldServiceRelease(devour::agent::protection::ProtectionMode::Strict, true); }},
        {"signed successor capture, restore and LAN fallback with real journals", replacementSignedSuccessorCaptureAndRestoreFailClosed},
        {"ordinary boot successor requires the saved candidate tuple", ordinaryBootSuccessorRequiresTheSavedCandidateTuple},
        {"REAL release proof exact primary with or without a LAN lease", realReleaseSelectionProofRecoveryIsExactAndFailsClosed},
        {"Resume prepares the exact staged protocol routing before Connect", resumePreparesExactStagedProtocolRoutingBeforeConnect},
        {"accepted protection resume proof is immutable across checkpoints and boots", acceptedProtectionResumeProofSurvivesCheckpointsAndBoots},
        {"local source Normal and Strict exact resume authority", localSourceProtectionResumePreservesExactServerAndPayload},
        {"local same-server candidates and cross-server refusal", localCandidatesReconnectOnlyWithinTheirStagedServer},
        {"saved WG/AWG same-server failover and protected resume", savedWireGuardAndAwgStayInsideTheirServerThroughReconnectAndProtection},
        {"service independent engine retirement quarantine", serviceQuarantinesOnlyTheDetachedUserspaceRetirement},
        {"already disconnected coordinator cleanup", coordinatorAcknowledgesAlreadyDisconnectedCleanup},
        {"first boot coordinator cleanup", coordinatorAcknowledgesCleanFirstBootWithoutInventingASelection},
        {"independent registry cleanup across disconnect journal completion", disconnectRetainsIndependentRegistryProofsAndNeverReusesAFailedProof},
        {"eager user admission and fresh strict cleanup proofs", admissionRestoresEagerDebtInspectionAndKeepsStrictProofsFresh},
        {"diagnostic capabilities authenticate without network debt inspection", diagnosticCapabilityAdmissionDoesNotInspectNetworkDebt},
        {"failed resume fresh connection", failedResumeReceiptCleanupPermitsFreshConnection},
        {"temporary clock read recovery", temporaryClockReadFailureDoesNotPoisonTheSignedProfile},
        {"engine exit typed health and cleanup", actualEngineExitSurvivesHealthAndTerminalCleanup},
        {"completed failed checks retain native shared readiness", twoFreshPostOnlineProbeFailuresInvalidateHealth},
        {"private userspace outage precedes generic TUN failure", privateUserspaceOutageCannotFallThroughIntoEntryAuthenticationLoss},
        {"native failure takes priority over completed probes", nativeFailureTakesPriorityOverCompletedProbeFailures},
        {"authenticated connect cancellation races", authenticatedConnectCancellationIsObservedBeforeAndAfterCreate},
        {"release failure and crash", releaseFailureAndCrashCannotInventSuccess},
        {
            "failed connect guard release",
            failedConnectReleasesGlobalGuardAfterCleanTerminalFailure,
        },
        {
            "failed connect release failure",
            failedConnectReportsGuardReleaseFailureWithoutRewritingCause,
        },
        {
            "failed connect cleanup retains guard",
            failedConnectCleanupFailureDoesNotReleaseGlobalGuard,
        },
        {
            "failed connect release recovery",
            recoveryRetriesGuardReleaseForDisconnectedFailedConnect,
        },
        {
            "clean disconnected recovery guard release",
            recoveryReleasesGuardForCleanDisconnectedJournal,
        },
        {
            "missing journal recovery guard release",
            recoveryReleasesGuardWhenJournalMissingAndAdaptersClean,
        },
        {"expiry tombstone across release and restart", terminalExpirySurvivesReleaseRestartAndWallRollback},
        {"durable clock high-water", nonterminalWallHighWaterSurvivesProcessRestart},
        {"old lease cannot invalidate successor", oldTunnelExpiryCannotPoisonAlreadyStagedSuccessor},
        {"transient clock checkpoint storage", validityCheckpointFailureIsTransientStorageFailure},
        {"steady validity watchdog spares the protected journal", steadyValidityWatchdogSparesTheProtectedJournal},
        {"accepted clock failure requires fresh API authority", acceptedClockFailureRequiresFreshApiAuthority},
        {"terminal tombstone write recovery", failedTombstoneWriteKeepsGuardAndRetriesRecovery},
        {"exact durable connect", appliedProfileConnectsExactlyOnce},
        {"selection binding", selectionMustMatchDurableProfile},
        {
            "stage availability",
            preparedOrMissingProfileCannotConnect,
        },
        {
            "envelope and protocol",
            envelopeAndProtocolAreRevalidated,
        },
        {
            "exact protocol adapter routing",
            registeredProtocolUsesItsExactAdapter,
        },
        {"active Xray authenticated instance proof", activeXrayArmsAuthenticatedInstanceProof},
        {
            "adapter failure",
            adapterFailuresRemainTypedAndRetryable,
        },
        {
            "recovery failure",
            recoveryFailureBlocksAllSessionMutation,
        },
        {
            "lost connect response",
            lostConnectResponseBecomesRecoveredFailure,
        },
        {
            "lost disconnect response",
            lostDisconnectResponseRecoversAsSuccess,
        },
        {
            "outcome checkpoint",
            failedOutcomeCheckpointCleansAndRecovers,
        },
        {
            "durable status",
            statusTracksDurableConnectionState,
        },
        {
            "exact native health",
            healthIsExactAndDoesNotInventConnectivity,
        },
        {"established WG bound proof and strict reconnect", establishedWireGuardUsesFreshBoundProofWithoutRenewingInitialAuthentication},
        {"established WG RX proof expiry and hard failure", establishedWireGuardRxProofExpiresAndNeverMasksHardFailure},
        {
            "hard failure on the wire",
            probeHardFailureSurvivesTheWire,
        },
        {
            "probe arm failure retains native owner and watchdog",
            probeArmFailureCleansActivatedAdapter,
        },
        {
            "exact probe session binding",
            sessionBindsAndStopsExactProbeRequest,
        },
        {
            "signed grace watchdog",
            signedGraceArmsOnceAndCompleteHealthStopsWatchdog,
        },
        {
            "exact privileged deadline",
            softHealthExpiresAtExactPrivilegedDeadline,
        },
        {
            "watchdog timeout guard release",
            watchdogTimeoutReleasesGuardBeforeExplicitStop,
        },
        {
            "pending connect abandon guard release",
            pendingConnectRecoveryReleasesGuardAfterAbandon,
        },
        {
            "hard watchdog cleanup",
            hardHealthBypassesGraceAndCleanupFailurePersists,
        },
        {
            "watchdog journal recovery",
            watchdogJournalFailureRequiresRecovery,
        },
        {
            "watchdog arm cleanup",
            watchdogArmFailureCleansConnectedAdapter,
        },
        {
            "watchdog cancellation",
            disconnectAndRecoveryCancelPendingWatchdog,
        },
        {
            "empty environment batch",
            emptyEnvironmentBatchDoesNotMutateSession,
        },
        {
            "typed environment invalidation",
            typedEnvironmentEventsInvalidateActiveSession,
        },
        {
            "stable underlay self-event",
            stableUnderlayIgnoresOwnedAdapterEvents,
        },
        {
            "optional scope native activation",
            unavailableOptionalScopeDoesNotBlockNativeActivation,
        },
        {
            "coalesced environment invalidation",
            coalescedEnvironmentEventsDisconnectOnce,
        },
        {
            "environment cleanup failure",
            environmentCleanupFailureIsDurable,
        },
        {
            "environment journal recovery",
            environmentJournalFailureRequiresRecovery,
        },
        {
            "real watchdog scheduler",
            realWatchdogUsesMonotonicDeadlineAndSynchronousStop,
        },
    };

    std::size_t selected = 0U;
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        if (name.find(filter) == std::string::npos) continue;
        ++selected;
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << selected << " tests passed\n";
    return selected != 0U && passed == selected ? 0 : 1;
}
