#include "agent/CredentialEnvelope.h"
#include "agent/LocalAgentWire.h"
#include "agent/LocalAgentVpnAgent.h"
#include "agent/SplitTunnelPolicyStore.h"
#include "agent/windows/WindowsStageProfileJournal.h"
#include "agent/windows/WindowsTrafficJournalObserver.h"
#include "agent/windows/WindowsWireGuardSession.h"
#include "agent/windows/WindowsWireGuardSessionJournal.h"
#include "agent/windows/WindowsWireGuardStandbyJournal.h"
#include "agent/windows/WindowsStandbyRollbackCleanup.h"
#include "agent/windows/WindowsNamedPipeAgent.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "diagnostics/DiagnosticLog.h"
#include "agent/windows/WindowsRouteDiagnostics.h"
#include "FrozenWindowsSessionJournalV1Reader.h"

#include <nlohmann/json.hpp>

#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <functional>
#include <fstream>
#include <future>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

using devour::agent::AgentEncryptionIdentity;
using devour::agent::AgentEncryptionIdentityMaterial;
using devour::agent::AgentProfileCandidate;
using devour::agent::AgentProfileValidity;
using devour::agent::IProfileValidityClock;
using devour::agent::IStageProfileJournal;
using devour::agent::IWindowsTunnelHealthProbe;
using devour::agent::IWindowsWireGuardConnectWatchdog;
using devour::agent::IWindowsWireGuardAdapter;
using devour::agent::IWindowsWireGuardSessionJournal;
using devour::agent::IWindowsWireGuardStandbyJournal;
using devour::agent::InvalidVpnInstanceHandle;
using devour::agent::LocalAgentConnectionState;
using devour::agent::LocalAgentError;
using devour::agent::LocalAgentHealthSnapshot;
using devour::agent::LocalAgentSessionError;
using devour::agent::LocalAgentSessionSelection;
using devour::agent::LocalAgentStandbyState;
using devour::agent::LocalAgentTunnelIdentity;
using devour::agent::ProfileValidityClockSample;
using devour::agent::ProtocolEngineKind;
using devour::agent::StageProfileJournalError;
using devour::agent::StageProfileRequest;
using devour::agent::VpnAdapterError;
using devour::agent::VpnAdapterHealth;
using devour::agent::VpnAdapterRegistration;
using devour::agent::VpnAdapterRegistry;
using devour::agent::VpnInstanceDescriptor;
using devour::agent::VpnInstanceHandle;
using devour::agent::VpnInstanceResult;
using devour::agent::WindowsStageProfileJournal;
using devour::agent::WindowsPrimaryVpnTransport;
using devour::agent::WindowsTunnelHealthProbeRequest;
using devour::agent::WindowsTunnelHealthProbeSnapshot;
using devour::agent::WindowsTunnelRouteAddresses;
using devour::agent::WindowsWireGuardAdapterResult;
using devour::agent::WindowsWireGuardConnectWatchdogCallback;
using devour::agent::WindowsWireGuardConnectWatchdogDecision;
using devour::agent::WindowsWireGuardSession;
using devour::agent::WindowsWireGuardSessionJournal;
using devour::agent::WindowsWireGuardSessionJournalError;
using devour::agent::WindowsWireGuardSessionJournalLoad;
using devour::agent::WindowsWireGuardSessionJournalPhase;
using devour::agent::WindowsWireGuardSessionOperation;
using devour::agent::WindowsWireGuardSessionSelection;
using devour::agent::WindowsWireGuardStandbyExecutor;
using devour::agent::WindowsWireGuardStandbyJournal;
using devour::agent::WindowsWireGuardStandbyJournalError;
using devour::agent::WindowsWireGuardStandbyJournalLoad;
using devour::agent::WindowsWireGuardStandbyJournalPhase;
using devour::agent::WindowsWireGuardStandbyJournalRecord;
using devour::agent::WindowsWireGuardStandbyOperation;
using devour::profile::CandidateTransport;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] bool contains(
    const std::vector<std::string>& values,
    const std::string& needle)
{
    return std::find(values.begin(), values.end(), needle) != values.end();
}

[[nodiscard]] bool waitForTrue(
    const std::atomic<bool>& value,
    const std::chrono::milliseconds timeout)
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        if (value.load(std::memory_order_acquire)) {
            return true;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return value.load(std::memory_order_acquire);
}

class TemporaryDirectory final {
public:
    TemporaryDirectory()
    {
        wchar_t base[MAX_PATH]{};
        if (GetTempPathW(MAX_PATH, base) == 0U) {
            throw std::runtime_error("unable to resolve temp path");
        }
        for (std::uint32_t attempt = 0U; attempt < 100U; ++attempt) {
            path_ = std::filesystem::path(base) /
                (L"DevourStandbySession-" +
                 std::to_wstring(GetCurrentProcessId()) + L"-" +
                 std::to_wstring(GetTickCount64()) + L"-" +
                 std::to_wstring(attempt));
            std::error_code error;
            if (std::filesystem::create_directory(path_, error)) {
                return;
            }
        }
        throw std::runtime_error("unable to create temp directory");
    }

    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;

    ~TemporaryDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }

    [[nodiscard]] const std::filesystem::path& path() const noexcept
    {
        return path_;
    }

private:
    std::filesystem::path path_;
};

class ScopeExit final {
public:
    explicit ScopeExit(std::function<void()> callback)
        : callback_(std::move(callback))
    {
    }

    ScopeExit(const ScopeExit&) = delete;
    ScopeExit& operator=(const ScopeExit&) = delete;

    ~ScopeExit()
    {
        if (callback_) {
            callback_();
        }
    }

private:
    std::function<void()> callback_;
};

class ControlledStandbyExecutor final {
public:
    [[nodiscard]] WindowsWireGuardStandbyExecutor callback()
    {
        return [this](std::function<void()> work) {
            queued_.push_back(std::move(work));
        };
    }

    [[nodiscard]] std::size_t queued() const noexcept
    {
        return queued_.size();
    }

    void runOne()
    {
        expect(!queued_.empty(), "standby executor queue empty");
        auto work = std::move(queued_.front());
        queued_.pop_front();
        work();
    }

    void drain()
    {
        while (!queued_.empty()) {
            runOne();
        }
    }

private:
    std::deque<std::function<void()>> queued_;
};

class FakeStandbyJournal final : public IWindowsWireGuardStandbyJournal {
public:
    [[nodiscard]] WindowsWireGuardStandbyJournalError prepareReserveForProtocols(
        const std::string& key, const LocalAgentTunnelIdentity& reserve,
        const std::string_view activeProtocol, const std::string_view reserveProtocol) override
    {
        const auto result = prepareReserveForProtocol(key, reserve, reserveProtocol);
        if (result == WindowsWireGuardStandbyJournalError::None) record->activeProtocol = activeProtocol;
        return result;
    }

    [[nodiscard]] WindowsWireGuardStandbyJournalError prepareReserveForProtocol(
        const std::string& key, const LocalAgentTunnelIdentity& reserve,
        const std::string_view protocol) override
    {
        const auto result = prepareReserve(key, reserve);
        if (result == WindowsWireGuardStandbyJournalError::None) record->reserveProtocol = protocol;
        return result;
    }

    [[nodiscard]] WindowsWireGuardStandbyJournalError prepareDropForProtocol(
        const std::string& key, const LocalAgentTunnelIdentity& reserve,
        const std::string_view protocol) override
    {
        const auto result = prepareDrop(key, reserve);
        if (result == WindowsWireGuardStandbyJournalError::None) record->reserveProtocol = protocol;
        return result;
    }

    [[nodiscard]] WindowsWireGuardStandbyJournalError preparePromotionForProtocols(
        const std::string& key, const LocalAgentTunnelIdentity& active,
        const LocalAgentTunnelIdentity& reserve, const std::string_view activeProtocol,
        const std::string_view reserveProtocol) override
    {
        const auto result = preparePromotion(key, active, reserve);
        if (result == WindowsWireGuardStandbyJournalError::None) {
            record->activeProtocol = activeProtocol;
            record->reserveProtocol = reserveProtocol;
        }
        return result;
    }

    [[nodiscard]] WindowsWireGuardStandbyJournalLoad load() override
    {
        calls.push_back("load");
        return record.has_value()
            ? WindowsWireGuardStandbyJournalLoad{.record = record}
            : WindowsWireGuardStandbyJournalLoad{
                  .error = WindowsWireGuardStandbyJournalError::NotFound};
    }

    [[nodiscard]] WindowsWireGuardStandbyJournalError prepareReserve(
        const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& reserve) override
    {
        calls.push_back("prepare:" + idempotencyKey);
        if (prepareError != WindowsWireGuardStandbyJournalError::None) {
            return prepareError;
        }
        record = WindowsWireGuardStandbyJournalRecord{
            .operation = WindowsWireGuardStandbyOperation::PrepareReserve,
            .phase = WindowsWireGuardStandbyJournalPhase::ReservePreparing,
            .idempotencyKey = idempotencyKey,
            .reserve = reserve,
        };
        return WindowsWireGuardStandbyJournalError::None;
    }

    [[nodiscard]] WindowsWireGuardStandbyJournalError markReserveReady(
        const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& reserve) override
    {
        calls.push_back("ready:" + idempotencyKey);
        if (readyError != WindowsWireGuardStandbyJournalError::None) {
            return readyError;
        }
        return update(idempotencyKey, [&](auto& value) {
            value.phase = WindowsWireGuardStandbyJournalPhase::ReserveReady;
            value.reserve = reserve;
        });
    }

    [[nodiscard]] WindowsWireGuardStandbyJournalError prepareDrop(
        const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& reserve) override
    {
        calls.push_back("drop:" + idempotencyKey);
        if (dropError != WindowsWireGuardStandbyJournalError::None) {
            return dropError;
        }
        record = WindowsWireGuardStandbyJournalRecord{
            .operation = WindowsWireGuardStandbyOperation::DropReserve,
            .phase = WindowsWireGuardStandbyJournalPhase::DropPrepared,
            .idempotencyKey = idempotencyKey,
            .reserve = reserve,
        };
        return WindowsWireGuardStandbyJournalError::None;
    }

    [[nodiscard]] WindowsWireGuardStandbyJournalError markDropApplied(
        const std::string& idempotencyKey) override
    {
        calls.push_back("drop-applied:" + idempotencyKey);
        if (dropAppliedError != WindowsWireGuardStandbyJournalError::None) {
            return dropAppliedError;
        }
        return advance(idempotencyKey, WindowsWireGuardStandbyJournalPhase::DropApplied);
    }

    [[nodiscard]] WindowsWireGuardStandbyJournalError preparePromotion(
        const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& active,
        const LocalAgentTunnelIdentity& reserve) override
    {
        calls.push_back("promote:" + idempotencyKey);
        if (promoteError != WindowsWireGuardStandbyJournalError::None) {
            return promoteError;
        }
        record = WindowsWireGuardStandbyJournalRecord{
            .operation = WindowsWireGuardStandbyOperation::Promote,
            .phase = WindowsWireGuardStandbyJournalPhase::Intent,
            .idempotencyKey = idempotencyKey,
            .active = active,
            .reserve = reserve,
        };
        return WindowsWireGuardStandbyJournalError::None;
    }

    [[nodiscard]] WindowsWireGuardStandbyJournalError markFreshnessVerified(
        const std::string& idempotencyKey) override
    {
        calls.push_back("fresh:" + idempotencyKey);
        if (freshError != WindowsWireGuardStandbyJournalError::None) {
            return freshError;
        }
        return advance(idempotencyKey, WindowsWireGuardStandbyJournalPhase::FreshnessVerified);
    }

    [[nodiscard]] WindowsWireGuardStandbyJournalError markOldSuspended(
        const std::string& idempotencyKey) override
    {
        calls.push_back("suspended:" + idempotencyKey);
        if (oldSuspendedError != WindowsWireGuardStandbyJournalError::None) {
            return oldSuspendedError;
        }
        return advance(idempotencyKey, WindowsWireGuardStandbyJournalPhase::OldSuspended);
    }

    [[nodiscard]] WindowsWireGuardStandbyJournalError markReserveCommitted(
        const std::string& idempotencyKey) override
    {
        calls.push_back("committed:" + idempotencyKey);
        if (reserveCommittedError != WindowsWireGuardStandbyJournalError::None) {
            return reserveCommittedError;
        }
        return advance(idempotencyKey, WindowsWireGuardStandbyJournalPhase::ReserveCommitted);
    }

    [[nodiscard]] WindowsWireGuardStandbyJournalError markActivePublished(
        const std::string& idempotencyKey) override
    {
        calls.push_back("published:" + idempotencyKey);
        if (activePublishedError != WindowsWireGuardStandbyJournalError::None) {
            return activePublishedError;
        }
        return advance(idempotencyKey, WindowsWireGuardStandbyJournalPhase::ActivePublished);
    }

    [[nodiscard]] WindowsWireGuardStandbyJournalError markOldDestroyed(
        const std::string& idempotencyKey) override
    {
        calls.push_back("destroyed:" + idempotencyKey);
        if (oldDestroyedError != WindowsWireGuardStandbyJournalError::None) {
            return oldDestroyedError;
        }
        return advance(idempotencyKey, WindowsWireGuardStandbyJournalPhase::OldDestroyed);
    }

    [[nodiscard]] WindowsWireGuardStandbyJournalError markProtectedTerminal(
        const std::string& idempotencyKey,
        const LocalAgentSessionError result,
        const VpnAdapterError adapterError) override
    {
        calls.push_back("protected:" + idempotencyKey);
        if (protectedError != WindowsWireGuardStandbyJournalError::None) {
            return protectedError;
        }
        return update(idempotencyKey, [&](auto& value) {
            value.phase = WindowsWireGuardStandbyJournalPhase::ProtectedTerminal;
            value.result = result;
            value.adapterError = adapterError;
            value.protectedTerminal = true;
        });
    }

    [[nodiscard]] WindowsWireGuardStandbyJournalError markRolledBack(
        const std::string& idempotencyKey,
        const bool oldActiveRetained,
        const LocalAgentSessionError result,
        const VpnAdapterError adapterError) override
    {
        calls.push_back("rolled-back:" + idempotencyKey);
        if (rolledBackError != WindowsWireGuardStandbyJournalError::None) {
            return rolledBackError;
        }
        return update(idempotencyKey, [&](auto& value) {
            value.phase = WindowsWireGuardStandbyJournalPhase::RolledBack;
            value.result = result;
            value.adapterError = adapterError;
            value.oldActiveRetained = oldActiveRetained;
        });
    }

    [[nodiscard]] WindowsWireGuardStandbyJournalError markAcknowledged(
        const std::string& idempotencyKey) override
    {
        calls.push_back("ack:" + idempotencyKey);
        if (ackError != WindowsWireGuardStandbyJournalError::None) {
            return ackError;
        }
        return update(idempotencyKey, [](auto& value) {
            value.acknowledged = true;
        });
    }

    [[nodiscard]] WindowsWireGuardStandbyJournalError markRecoveredAfterCleanup() override
    {
        calls.push_back("recovered-cleanup");
        if (recoveredError != WindowsWireGuardStandbyJournalError::None) {
            return recoveredError;
        }
        record.reset();
        return WindowsWireGuardStandbyJournalError::None;
    }

    std::optional<WindowsWireGuardStandbyJournalRecord> record;
    WindowsWireGuardStandbyJournalError prepareError{
        WindowsWireGuardStandbyJournalError::None};
    WindowsWireGuardStandbyJournalError readyError{
        WindowsWireGuardStandbyJournalError::None};
    WindowsWireGuardStandbyJournalError dropError{
        WindowsWireGuardStandbyJournalError::None};
    WindowsWireGuardStandbyJournalError dropAppliedError{
        WindowsWireGuardStandbyJournalError::None};
    WindowsWireGuardStandbyJournalError promoteError{
        WindowsWireGuardStandbyJournalError::None};
    WindowsWireGuardStandbyJournalError freshError{
        WindowsWireGuardStandbyJournalError::None};
    WindowsWireGuardStandbyJournalError oldSuspendedError{
        WindowsWireGuardStandbyJournalError::None};
    WindowsWireGuardStandbyJournalError reserveCommittedError{
        WindowsWireGuardStandbyJournalError::None};
    WindowsWireGuardStandbyJournalError activePublishedError{
        WindowsWireGuardStandbyJournalError::None};
    WindowsWireGuardStandbyJournalError oldDestroyedError{
        WindowsWireGuardStandbyJournalError::None};
    WindowsWireGuardStandbyJournalError protectedError{
        WindowsWireGuardStandbyJournalError::None};
    WindowsWireGuardStandbyJournalError rolledBackError{
        WindowsWireGuardStandbyJournalError::None};
    WindowsWireGuardStandbyJournalError ackError{
        WindowsWireGuardStandbyJournalError::None};
    WindowsWireGuardStandbyJournalError recoveredError{
        WindowsWireGuardStandbyJournalError::None};
    std::vector<std::string> calls;

private:
    template <typename Mutator>
    [[nodiscard]] WindowsWireGuardStandbyJournalError update(
        const std::string& idempotencyKey,
        Mutator mutator)
    {
        if (!record.has_value()) {
            return WindowsWireGuardStandbyJournalError::NotFound;
        }
        if (record->idempotencyKey != idempotencyKey) {
            return WindowsWireGuardStandbyJournalError::Conflict;
        }
        mutator(*record);
        return WindowsWireGuardStandbyJournalError::None;
    }

    [[nodiscard]] WindowsWireGuardStandbyJournalError advance(
        const std::string& idempotencyKey,
        const WindowsWireGuardStandbyJournalPhase phase)
    {
        return update(idempotencyKey, [phase](auto& value) {
            value.phase = phase;
        });
    }
};

class MirrorFailingSessionJournal final : public IWindowsWireGuardSessionJournal {
public:
    explicit MirrorFailingSessionJournal(
        std::shared_ptr<IWindowsWireGuardSessionJournal> inner)
        : inner_(std::move(inner))
    {
    }

    [[nodiscard]] WindowsWireGuardSessionJournalLoad load() override
    {
        return inner_->load();
    }

    [[nodiscard]] WindowsWireGuardSessionJournalError prepare(
        const WindowsWireGuardSessionOperation operation,
        const std::string& idempotencyKey,
        const WindowsWireGuardSessionSelection& selection) override
    {
        if (prepareError != WindowsWireGuardSessionJournalError::None) {
            return prepareError;
        }
        return inner_->prepare(operation, idempotencyKey, selection);
    }

    [[nodiscard]] WindowsWireGuardSessionJournalError markApplied(
        const std::string& idempotencyKey,
        const LocalAgentSessionError result,
        const VpnAdapterError adapterError,
        const LocalAgentConnectionState state) override
    {
        if (appliedError != WindowsWireGuardSessionJournalError::None) {
            if (persistAppliedBeforeFailure) {
                const auto persisted = inner_->markApplied(
                    idempotencyKey, result, adapterError, state);
                if (persisted != WindowsWireGuardSessionJournalError::None) {
                    return persisted;
                }
            }
            return appliedError;
        }
        return inner_->markApplied(idempotencyKey, result, adapterError, state);
    }

    [[nodiscard]] WindowsWireGuardSessionJournalError markConnectTerminated(
        const std::string& idempotencyKey,
        const LocalAgentSessionError result,
        const VpnAdapterError adapterError,
        const LocalAgentConnectionState state) override
    {
        return inner_->markConnectTerminated(
            idempotencyKey, result, adapterError, state);
    }

    [[nodiscard]] WindowsWireGuardSessionJournalError markRecovered(
        const std::string& idempotencyKey) override
    {
        return inner_->markRecovered(idempotencyKey);
    }

    [[nodiscard]] WindowsWireGuardSessionJournalError markAcknowledged(
        const std::string& idempotencyKey) override
    {
        return inner_->markAcknowledged(idempotencyKey);
    }

    [[nodiscard]] WindowsWireGuardSessionJournalError mirrorPromotedActive(
        const std::string& idempotencyKey,
        const WindowsWireGuardSessionSelection& selection) override
    {
        calls.push_back("mirror:" + idempotencyKey + ":" + selection.candidateId);
        if (persistMirrorBeforeFailure) {
            const auto persisted = inner_->mirrorPromotedActive(idempotencyKey, selection);
            if (persisted != WindowsWireGuardSessionJournalError::None) {
                return persisted;
            }
        }
        return mirrorError;
    }

    WindowsWireGuardSessionJournalError mirrorError{
        WindowsWireGuardSessionJournalError::StorageFailure};
    WindowsWireGuardSessionJournalError prepareError{
        WindowsWireGuardSessionJournalError::None};
    WindowsWireGuardSessionJournalError appliedError{
        WindowsWireGuardSessionJournalError::None};
    bool persistMirrorBeforeFailure{false};
    bool persistAppliedBeforeFailure{false};
    std::vector<std::string> calls;

private:
    std::shared_ptr<IWindowsWireGuardSessionJournal> inner_;
};

class FakeValidityClock final : public IProfileValidityClock {
public:
    [[nodiscard]] std::optional<ProfileValidityClockSample>
    sample() const noexcept override
    {
        return available ? std::optional<ProfileValidityClockSample>{value}
                         : std::nullopt;
    }

    [[nodiscard]] std::optional<std::string> issuanceProof(
        const std::uint64_t elapsedMilliseconds) const noexcept override
    {
        return available && elapsedMilliseconds <= value.elapsedMilliseconds
            ? std::optional<std::string>{value.bootId}
            : std::nullopt;
    }
    [[nodiscard]] std::optional<bool> verifyAcceptedIssuance(
        const std::string_view originalBootId, std::uint64_t,
        const std::string_view proof) const noexcept override
    {
        return available ? std::optional(originalBootId == proof) : std::nullopt;
    }

    void advance(const std::uint64_t seconds) noexcept
    {
        value.wallUnixSeconds += seconds;
        value.elapsedMilliseconds += seconds * 1000U;
    }

    ProfileValidityClockSample value{
        .wallUnixSeconds = 1000U,
        .elapsedMilliseconds = 500000U,
        .bootId = std::string(64U, 'a'),
    };
    bool available{true};
};

class FakeConnectWatchdog final : public IWindowsWireGuardConnectWatchdog {
public:
    [[nodiscard]] bool arm(
        const std::chrono::steady_clock::duration grace,
        WindowsWireGuardConnectWatchdogCallback callback) override
    {
        ++armCalls;
        if (!armSucceeds ||
            grace <= std::chrono::steady_clock::duration::zero() ||
            !callback) {
            return false;
        }
        armedGrace = grace;
        callbacks.push_back(std::move(callback));
        return true;
    }

    void stop() noexcept override
    {
        ++stopCalls;
    }

    [[nodiscard]] WindowsWireGuardConnectWatchdogDecision evaluate(
        const std::size_t index,
        const bool deadlineReached)
    {
        expect(index < callbacks.size(), "connect watchdog callback missing");
        return callbacks[index](deadlineReached);
    }

    [[nodiscard]] WindowsWireGuardConnectWatchdogDecision evaluateLatest(
        const bool deadlineReached)
    {
        expect(!callbacks.empty(), "connect watchdog was not armed");
        return evaluate(callbacks.size() - 1U, deadlineReached);
    }

    bool armSucceeds{true};
    std::optional<std::chrono::steady_clock::duration> armedGrace;
    std::vector<WindowsWireGuardConnectWatchdogCallback> callbacks;
    std::size_t armCalls{0U};
    std::size_t stopCalls{0U};
};

class FakeHealthProbe final : public IWindowsTunnelHealthProbe {
public:
    bool validatePolicyChange(const WindowsTunnelHealthProbeRequest& request) override
    {
        ++policyChecks;
        return armed == request && policyHealthy;
    }
    void refresh(const WindowsTunnelHealthProbeRequest& request) noexcept override
    {
        if (armed == request) ++refreshCalls;
    }
    [[nodiscard]] bool arm(const WindowsTunnelHealthProbeRequest& request) override
    {
        armed = request;
        return armSucceeds;
    }

    void stop() noexcept override
    {
        armed.reset();
        ++stopCalls;
    }

    [[nodiscard]] WindowsTunnelHealthProbeSnapshot sample(
        const WindowsTunnelHealthProbeRequest& request) noexcept override
    {
        return armed.has_value() && *armed == request
            ? sampleResult
            : WindowsTunnelHealthProbeSnapshot{.hardFailure = true};
    }

    bool armSucceeds{true};
    WindowsTunnelHealthProbeSnapshot sampleResult{
        .ready = true,
        .dnsHealthy = true,
        .egressHealthy = true,
    };
    std::optional<WindowsTunnelHealthProbeRequest> armed;
    unsigned stopCalls{0U};
    unsigned refreshCalls{0U};
    unsigned policyChecks{0U};
    bool policyHealthy{true};
};

class FakeStandbyAdapter final : public IWindowsWireGuardAdapter {
public:
    [[nodiscard]] std::size_t capacity() const noexcept override
    {
        ++capacityCalls;
        return maximumCapacity;
    }

    [[nodiscard]] VpnInstanceResult create(
        const AgentProfileCandidate& candidate,
        SecretBytes plaintext) override
    {
        return createRole("create-active:", candidate, std::move(plaintext), activeHandle);
    }

    [[nodiscard]] bool abandonedCreationSettled() noexcept override { return creationSettled; }

    [[nodiscard]] bool supportsStandby() const noexcept override
    {
        ++standbySupportCalls;
        return standbySupported;
    }

    [[nodiscard]] bool supportsActiveHandover() const noexcept override
    {
        ++activeHandoverSupportCalls;
        return activeHandoverSupported.value_or(standbySupported);
    }

    [[nodiscard]] bool credentialAdmissionAvailable() const noexcept override
    {
        ++credentialAdmissionCalls;
        return admissionAvailable;
    }

    [[nodiscard]] WindowsWireGuardAdapterResult armStandbyReadiness(
        const VpnInstanceHandle handle,
        const devour::agent::VpnStandbyProbeContext& context) noexcept override
    {
        if (observeReadinessArm) {
            readinessArmHandle = handle;
            readinessArmContext = context;
            readinessArmBound = handle != InvalidVpnInstanceHandle &&
                candidateId(handle) == std::optional<std::string>{context.selection.candidateId} &&
                interfaceLuid(handle).value_or(0U) != 0U;
            events.push_back("arm-readiness:" + std::to_string(handle));
        }
        return {.error = readinessArmError};
    }

    [[nodiscard]] VpnInstanceResult createStandby(
        const AgentProfileCandidate& candidate,
        SecretBytes plaintext) override
    {
        if (onBeforeStandbyCreate) {
            onBeforeStandbyCreate();
        }
        if (throwBeforeStandbyCreate) {
            events.push_back("throw-create-standby:" + candidate.id);
            throw std::runtime_error("simulated standby create exception");
        }
        auto result = createRole("create-standby:", candidate, std::move(plaintext), standbyHandle);
        if (result.created() && onStandbyCreated) {
            onStandbyCreated();
        }
        return result;
    }

    [[nodiscard]] WindowsWireGuardAdapterResult promoteStandby(
        const VpnInstanceHandle handle) noexcept override
    {
        events.push_back("promote:" + std::to_string(handle));
        if (onPromoteStandby) {
            onPromoteStandby();
        }
        if (promoteError != VpnAdapterError::None) {
            return {.error = promoteError};
        }
        if (handle != standbyHandle || handle == InvalidVpnInstanceHandle) {
            return {.error = VpnAdapterError::InvalidConfiguration};
        }
        promotedStandby = true;
        return {};
    }

    [[nodiscard]] WindowsWireGuardAdapterResult suspendActive(
        const VpnInstanceHandle handle) noexcept override
    {
        events.push_back("suspend:" + std::to_string(handle));
        if (onSuspendActive) {
            onSuspendActive();
        }
        if (suspendError != VpnAdapterError::None) {
            return {.error = suspendError};
        }
        if (handle != activeHandle || handle == InvalidVpnInstanceHandle) {
            return {.error = VpnAdapterError::InvalidConfiguration};
        }
        activeSuspended = true;
        return {};
    }

    [[nodiscard]] WindowsWireGuardAdapterResult resumeActive(
        const VpnInstanceHandle handle) noexcept override
    {
        events.push_back("resume:" + std::to_string(handle));
        if (resumeError != VpnAdapterError::None) {
            return {.error = resumeError};
        }
        if (handle != activeHandle || handle == InvalidVpnInstanceHandle) {
            return {.error = VpnAdapterError::InvalidConfiguration};
        }
        activeSuspended = false;
        return {};
    }

    [[nodiscard]] WindowsWireGuardAdapterResult destroy(
        const VpnInstanceHandle handle) noexcept override
    {
        destroyedRouteGenerations.emplace_back(handle,
            devour::agent::windowsRouteDiagnosticContext.roleGeneration);
        events.push_back("destroy:" + std::to_string(handle));
        if (destroyError != VpnAdapterError::None) {
            return {.error = destroyError};
        }
        if (handle == activeHandle) {
            activeHandle = InvalidVpnInstanceHandle;
            activeCandidateId.clear();
            activeSuspended = false;
        }
        if (handle == standbyHandle) {
            standbyHandle = InvalidVpnInstanceHandle;
            standbyCandidateId.clear();
            promotedStandby = false;
        }
        return {};
    }

    [[nodiscard]] WindowsWireGuardAdapterResult destroyAll() noexcept override
    {
        events.push_back("destroy-all");
        if (destroyError != VpnAdapterError::None) {
            return {.error = destroyError};
        }
        activeHandle = InvalidVpnInstanceHandle;
        standbyHandle = InvalidVpnInstanceHandle;
        activeCandidateId.clear();
        standbyCandidateId.clear();
        activeSuspended = false;
        promotedStandby = false;
        return {};
    }

    [[nodiscard]] WindowsWireGuardAdapterResult recover() noexcept override
    {
        events.push_back("recover");
        if (recoverError != VpnAdapterError::None) {
            return {.error = recoverError};
        }
        activeHandle = InvalidVpnInstanceHandle;
        standbyHandle = InvalidVpnInstanceHandle;
        activeCandidateId.clear();
        standbyCandidateId.clear();
        activeSuspended = false;
        promotedStandby = false;
        return {};
    }

    [[nodiscard]] std::vector<VpnInstanceDescriptor> instances() const override
    {
        std::vector<VpnInstanceDescriptor> result;
        if (activeHandle != InvalidVpnInstanceHandle) {
            result.push_back({.handle = activeHandle,
                .candidateId = activeCandidateId,
                .interfaceLuid = activeLuid});
        }
        if (standbyHandle != InvalidVpnInstanceHandle) {
            result.push_back({.handle = standbyHandle,
                .candidateId = standbyCandidateId,
                .interfaceLuid = standbyLuid});
        }
        return result;
    }

    [[nodiscard]] std::optional<std::string> candidateId(
        const VpnInstanceHandle handle) const noexcept override
    {
        if (handle == activeHandle && handle != InvalidVpnInstanceHandle) {
            return activeCandidateId;
        }
        if (handle == standbyHandle && handle != InvalidVpnInstanceHandle) {
            return standbyCandidateId;
        }
        return std::nullopt;
    }

    [[nodiscard]] std::optional<std::uint64_t> interfaceLuid(
        const VpnInstanceHandle handle) const noexcept override
    {
        if (handle == activeHandle && handle != InvalidVpnInstanceHandle) {
            return activeLuid;
        }
        if (handle == standbyHandle && handle != InvalidVpnInstanceHandle) {
            return standbyLuid;
        }
        return std::nullopt;
    }

    [[nodiscard]] VpnAdapterHealth health(
        const VpnInstanceHandle handle) noexcept override
    {
        if (handle == standbyHandle && handle != InvalidVpnInstanceHandle) {
            if (observeReadinessArm && !readinessArmContext) standbyHealthReadBeforeArm = true;
            return standbyHealth;
        }
        if (handle == activeHandle && handle != InvalidVpnInstanceHandle) {
            return activeHealth;
        }
        return {.hardFailure = true};
    }

    bool standbySupported{true};
    std::optional<bool> activeHandoverSupported;
    bool observeReadinessArm{false};
    VpnAdapterError readinessArmError{VpnAdapterError::None};
    VpnInstanceHandle readinessArmHandle{InvalidVpnInstanceHandle};
    std::optional<devour::agent::VpnStandbyProbeContext> readinessArmContext;
    bool readinessArmBound{false};
    bool standbyHealthReadBeforeArm{false};
    std::size_t maximumCapacity{2U};
    bool admissionAvailable{true};
    mutable std::size_t capacityCalls{0U}, standbySupportCalls{0U}, activeHandoverSupportCalls{0U}, credentialAdmissionCalls{0U};
    VpnAdapterError createError{VpnAdapterError::None};
    bool quarantineFailedStandbyCreate{false};
    bool creationSettled{false};
    VpnAdapterError promoteError{VpnAdapterError::None};
    VpnAdapterError suspendError{VpnAdapterError::None};
    VpnAdapterError resumeError{VpnAdapterError::None};
    VpnAdapterError destroyError{VpnAdapterError::None};
    VpnAdapterError recoverError{VpnAdapterError::None};
    VpnAdapterHealth activeHealth{.engineHealthy = true,
        .nativeAuthenticated = true, .rxObserved = true,
        .rxBytes = 1000U, .txBytes = 2000U};
    VpnAdapterHealth standbyHealth{.engineHealthy = true,
        .nativeAuthenticated = true, .rxObserved = true,
        .rxBytes = 7000U, .txBytes = 9000U};
    VpnInstanceHandle activeHandle{InvalidVpnInstanceHandle};
    VpnInstanceHandle standbyHandle{InvalidVpnInstanceHandle};
    std::uint64_t activeLuid{0x100000002ULL};
    std::uint64_t standbyLuid{0x100000003ULL};
    std::string activeCandidateId;
    std::string standbyCandidateId;
    bool activeSuspended{false};
    bool promotedStandby{false};
    bool throwBeforeStandbyCreate{false};
    std::function<void()> onBeforeStandbyCreate;
    std::function<void()> onStandbyCreated;
    std::function<void()> onSuspendActive;
    std::function<void()> onPromoteStandby;
    std::vector<std::string> events;
    std::vector<std::pair<VpnInstanceHandle, std::uint64_t>> destroyedRouteGenerations;

private:
    [[nodiscard]] VpnInstanceResult createRole(
        const std::string& prefix,
        const AgentProfileCandidate& candidate,
        SecretBytes plaintext,
        VpnInstanceHandle& destination)
    {
        events.push_back(prefix + candidate.id);
        if (plaintext.size() == 0U) {
            return {.error = VpnAdapterError::InvalidConfiguration};
        }
        if (createError != VpnAdapterError::None) {
            if (quarantineFailedStandbyCreate && &destination == &standbyHandle) {
                destination = nextHandle++;
                return {.handle = destination, .error = createError};
            }
            return {.error = createError};
        }
        destination = nextHandle++;
        if (&destination == &activeHandle) {
            activeCandidateId = candidate.id;
        } else {
            standbyCandidateId = candidate.id;
        }
        return {.handle = destination};
    }

    VpnInstanceHandle nextHandle{1U};
};

[[nodiscard]] std::shared_ptr<const AgentEncryptionIdentityMaterial> identity()
{
    auto generated = devour::agent::generateAgentEncryptionIdentity();
    expect(generated.loaded(), "unable to generate test identity");
    return std::make_shared<const AgentEncryptionIdentityMaterial>(
        std::move(*generated.material));
}

[[nodiscard]] SecretBytes wireGuardPlaintext(const std::uint8_t marker, const bool hostname = false)
{
    using Json = nlohmann::json;
    const auto binary = [](std::vector<std::uint8_t> bytes) {
        return Json::binary(std::move(bytes));
    };
    const std::vector<std::uint8_t> zeroV4(4U, 0U);
    const std::vector<std::uint8_t> zeroV6(16U, 0U);
    Json value = Json::array({
        hostname ? 2U : 1U,
        Json::array({
            binary(std::vector<std::uint8_t>(32U, marker)),
            0U,
            Json::array({Json::array({4U,
                binary(std::vector<std::uint8_t>{10U, 66U, marker, 2U}),
                32U})}),
            Json::array({Json::array({4U,
                binary(std::vector<std::uint8_t>{1U, 1U, 1U, 1U})})}),
            1280U,
        }),
        Json::array({
            binary(std::vector<std::uint8_t>(
                32U, static_cast<std::uint8_t>(0x80U + marker))),
            nullptr,
            hostname ? Json::array({"reserve.example.net", 51820U}) : Json::array({4U,
                binary(std::vector<std::uint8_t>{198U, 51U, 100U, marker}),
                51820U}),
            Json::array({Json::array({4U, binary(zeroV4), 0U}),
                Json::array({6U, binary(zeroV6), 0U})}),
            25U,
        }),
    });
    return SecretBytes(Json::to_cbor(value));
}

[[nodiscard]] AgentProfileCandidate candidate(
    std::string id,
    const std::uint8_t marker,
    const AgentEncryptionIdentity& recipient)
{
    return {.id = std::move(id),
        .entryCode = marker == 1U ? "enx_01" : "enx_02",
        .faultDomain = marker == 1U ? "enx/rack-a" : "enx/rack-b",
        .protocol = "wg_adaptive",
        .priority = marker == 1U ? 100U : 90U,
        .transport = CandidateTransport::Udp,
        .envelopeVersion = 1U,
        .recipientKeyId = recipient.keyId};
}

[[nodiscard]] AgentProfileValidity profileValidity()
{
    return {.issuedAtUnixSeconds = 900U,
        .refreshAfterUnixSeconds = 1050U,
        .notBeforeUnixSeconds = 950U,
        .offlineUsableUntilUnixSeconds = 1100U,
        .continueExistingUntilUnixSeconds = 1200U,
        .notAfterUnixSeconds = 1300U,
        .epoch = 7U,
        .bootSessionId = std::string(64U, 'a'),
        .bootElapsedMilliseconds = 400000U};
}

[[nodiscard]] StageProfileRequest stageRequest(
    const AgentEncryptionIdentity& recipient,
    std::optional<AgentProfileValidity> validity = std::nullopt)
{
    StageProfileRequest request{.profileId =
            "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333",
        .manifestVersion = 42U,
        .expectedExitRegion = "de",
        .connectGraceSeconds = 30U,
        .validity = std::move(validity)};
    request.candidates.push_back(candidate(
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", 1U, recipient));
    request.candidates.push_back(candidate(
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", 2U, recipient));
    for (std::size_t index = 0U; index < request.candidates.size(); ++index) {
        const SecretBytes plaintext = wireGuardPlaintext(
            static_cast<std::uint8_t>(index + 1U));
        auto sealed = devour::agent::sealCredentialEnvelope(
            recipient,
            devour::agent::credentialEnvelopeContext(
                request, request.candidates[index]),
            plaintext);
        expect(sealed.sealed(), "unable to seal test credential");
        request.candidates[index].encryptedConfiguration =
            std::move(*sealed.ciphertext);
    }
    return request;
}

void persistAppliedStage(
    WindowsStageProfileJournal& journal,
    const StageProfileRequest& request)
{
    const auto digest = devour::agent::stageProfilePayloadDigest(request);
    expect(digest.has_value(), "unable to digest stage");
    const std::string key = devour::agent::stageProfileIdempotencyKey(request);
    expect(journal.prepare(key, *digest, request) == StageProfileJournalError::None,
        "unable to prepare stage");
    expect(journal.markApplied(key, *digest, LocalAgentError::None) ==
            StageProfileJournalError::None,
        "unable to apply stage");
}

[[nodiscard]] bool tryPersistAppliedStage(
    WindowsStageProfileJournal& journal,
    const StageProfileRequest& request)
{
    const auto digest = devour::agent::stageProfilePayloadDigest(request);
    expect(digest.has_value(), "unable to digest stage");
    const std::string key = devour::agent::stageProfileIdempotencyKey(request);
    if (journal.prepare(key, *digest, request) != StageProfileJournalError::None) {
        return false;
    }
    return journal.markApplied(key, *digest, LocalAgentError::None) ==
        StageProfileJournalError::None;
}

[[nodiscard]] LocalAgentSessionSelection activeSelection()
{
    return {.profileId = "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333",
        .manifestVersion = 42U,
        .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"};
}

[[nodiscard]] LocalAgentSessionSelection reserveSelection()
{
    auto result = activeSelection();
    result.candidateId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    return result;
}

[[nodiscard]] std::string connectKey(const char suffix = '1')
{
    return "connect-session:11111111-1111-4111-8111-11111111111" +
        std::string(1U, suffix);
}

[[nodiscard]] std::string disconnectKey(const char suffix = '1')
{
    return "disconnect-session:99999999-9999-4999-8999-99999999999" +
        std::string(1U, suffix);
}

[[nodiscard]] std::string prepareKey(const char suffix = '1')
{
    return "prepare-standby:11111111-1111-4111-8111-11111111111" +
        std::string(1U, suffix);
}

[[nodiscard]] std::string promoteKey(const char suffix = '1')
{
    return "promote-standby:22222222-2222-4222-8222-22222222222" +
        std::string(1U, suffix);
}

[[nodiscard]] std::string dropKey(const char suffix = '1')
{
    return "drop-standby:33333333-3333-4333-8333-33333333333" +
        std::string(1U, suffix);
}

[[nodiscard]] std::string releaseKey(const char suffix = '1')
{
    return "release-protection:44444444-4444-4444-8444-44444444444" +
        std::string(1U, suffix);
}

struct StandbySessionFixture {
    TemporaryDirectory directory;
    std::shared_ptr<const AgentEncryptionIdentityMaterial> material{identity()};
    std::shared_ptr<WindowsStageProfileJournal> stageJournal{
        std::make_shared<WindowsStageProfileJournal>(directory.path())};
    std::shared_ptr<WindowsWireGuardSessionJournal> sessionJournal{
        std::make_shared<WindowsWireGuardSessionJournal>(directory.path())};
    std::shared_ptr<FakeStandbyAdapter> adapter{
        std::make_shared<FakeStandbyAdapter>()};
    std::shared_ptr<FakeHealthProbe> healthProbe{
        std::make_shared<FakeHealthProbe>()};
    std::shared_ptr<FakeHealthProbe> standbyHealthProbe{
        std::make_shared<FakeHealthProbe>()};
    std::shared_ptr<FakeStandbyJournal> standbyJournal{
        std::make_shared<FakeStandbyJournal>()};
    ControlledStandbyExecutor executor;
    bool stageAccepted{true};
    std::shared_ptr<VpnAdapterRegistry> adapters{
        std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
            {.engine = ProtocolEngineKind::WireGuard, .adapter = adapter}})};

    StandbySessionFixture()
    {
        persistAppliedStage(*stageJournal, stageRequest(material->identity));
    }

    explicit StandbySessionFixture(
        const std::function<void(StageProfileRequest&)>& mutateStage)
    {
        auto request = stageRequest(material->identity);
        mutateStage(request);
        stageAccepted = tryPersistAppliedStage(*stageJournal, request);
    }

    [[nodiscard]] WindowsWireGuardSession makeSession()
    {
        return WindowsWireGuardSession(
            material,
            stageJournal,
            sessionJournal,
            adapters,
            healthProbe,
            {},
            {},
            {},
            {},
            {},
            standbyJournal,
            executor.callback(), {}, {}, standbyHealthProbe, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly);
    }

    void recoverAndConnect(WindowsWireGuardSession& session)
    {
        expect(session.recover().succeeded(), "session recovery failed");
        expect(session.connect(activeSelection(), connectKey()).succeeded(),
            "active connect failed");
    }
};

struct RealJournalStandbySessionFixture {
    TemporaryDirectory directory;
    std::shared_ptr<const AgentEncryptionIdentityMaterial> material{identity()};
    std::shared_ptr<WindowsStageProfileJournal> stageJournal{
        std::make_shared<WindowsStageProfileJournal>(directory.path())};
    std::shared_ptr<WindowsWireGuardSessionJournal> sessionJournal{
        std::make_shared<WindowsWireGuardSessionJournal>(directory.path())};
    std::shared_ptr<FakeStandbyAdapter> adapter{
        std::make_shared<FakeStandbyAdapter>()};
    std::shared_ptr<FakeHealthProbe> healthProbe{
        std::make_shared<FakeHealthProbe>()};
    std::shared_ptr<WindowsWireGuardStandbyJournal> standbyJournal{
        std::make_shared<WindowsWireGuardStandbyJournal>(directory.path())};
    ControlledStandbyExecutor executor;
    std::shared_ptr<VpnAdapterRegistry> adapters{
        std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
            {.engine = ProtocolEngineKind::WireGuard, .adapter = adapter}})};

    RealJournalStandbySessionFixture()
    {
        persistAppliedStage(*stageJournal, stageRequest(material->identity));
    }

    [[nodiscard]] WindowsWireGuardSession makeSession()
    {
        return WindowsWireGuardSession(
            material,
            stageJournal,
            sessionJournal,
            adapters,
            healthProbe,
            {},
            {},
            {},
            {},
            {},
            standbyJournal,
            executor.callback(), {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly);
    }

    void recoverAndConnect(WindowsWireGuardSession& session)
    {
        expect(session.recover().succeeded(), "real-journal session recovery failed");
        expect(session.connect(activeSelection(), connectKey()).succeeded(),
            "real-journal active connect failed");
    }
};

struct ValidityStandbySessionFixture {
    TemporaryDirectory directory;
    std::shared_ptr<FakeValidityClock> clock{
        std::make_shared<FakeValidityClock>()};
    std::shared_ptr<const AgentEncryptionIdentityMaterial> material{identity()};
    std::shared_ptr<WindowsStageProfileJournal> stageJournal{
        std::make_shared<WindowsStageProfileJournal>(directory.path(), clock)};
    std::shared_ptr<WindowsWireGuardSessionJournal> sessionJournal{
        std::make_shared<WindowsWireGuardSessionJournal>(directory.path())};
    std::shared_ptr<FakeStandbyAdapter> adapter{
        std::make_shared<FakeStandbyAdapter>()};
    std::shared_ptr<FakeHealthProbe> healthProbe{
        std::make_shared<FakeHealthProbe>()};
    std::shared_ptr<FakeStandbyJournal> standbyJournal{
        std::make_shared<FakeStandbyJournal>()};
    std::shared_ptr<FakeConnectWatchdog> watchdog{
        std::make_shared<FakeConnectWatchdog>()};
    ControlledStandbyExecutor executor;
    std::size_t releaseCalls{0U};
    std::size_t routeReadCalls{0U};
    std::uint64_t lastRouteLuid{0U};
    std::optional<WindowsTunnelRouteAddresses> routeSnapshot{
        WindowsTunnelRouteAddresses{.interfaceLuid = 0x100000002ULL,
            .sourceAddresses = {"10.66.1.2"},
            .dnsServers = {"10.66.1.1"}}};
    std::shared_ptr<VpnAdapterRegistry> adapters{
        std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
            {.engine = ProtocolEngineKind::WireGuard, .adapter = adapter}})};

    ValidityStandbySessionFixture()
    {
        auto request = stageRequest(material->identity, profileValidity());
        persistAppliedStage(*stageJournal, request);
    }

    [[nodiscard]] WindowsWireGuardSession makeSession()
    {
        return WindowsWireGuardSession(
            material,
            stageJournal,
            sessionJournal,
            adapters,
            healthProbe,
            watchdog,
            {},
            clock,
            [&] {
                ++releaseCalls;
                return true;
            },
            [&](const std::uint64_t luid) {
                ++routeReadCalls;
                lastRouteLuid = luid;
                if (!routeSnapshot.has_value()) {
                    return std::optional<WindowsTunnelRouteAddresses>{};
                }
                auto copy = *routeSnapshot;
                copy.interfaceLuid = luid;
                return std::optional<WindowsTunnelRouteAddresses>{copy};
            },
            standbyJournal,
            executor.callback(), {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly);
    }

    void recoverConnectAcknowledgeAndEstablish(WindowsWireGuardSession& session)
    {
        expect(session.recover().succeeded(), "validity session recovery failed");
        expect(session.connect(activeSelection(), connectKey()).succeeded(),
            "validity active connect failed");
        expect(watchdog->callbacks.size() == 1U,
            "validity active connect did not arm watchdog");
        expect(session.acknowledge(connectKey()),
            "validity active connect ACK failed");
        expect(watchdog->evaluateLatest(false) ==
                WindowsWireGuardConnectWatchdogDecision::Continue,
            "validity active watchdog did not establish health");
    }
};

[[nodiscard]] LocalAgentTunnelIdentity requireActive(
    const devour::agent::LocalAgentStandbyStatus& status)
{
    expect(status.active.has_value(), "standby status lost active identity");
    expect(status.active->selection == activeSelection(),
        "standby active identity used wrong selection");
    expect(status.active->generation != 0U,
        "standby active identity has zero generation");
    expect(status.active->interfaceId == 0x100000002ULL,
        "standby active identity has wrong interface");
    return *status.active;
}

[[nodiscard]] LocalAgentTunnelIdentity requireReserve(
    const devour::agent::LocalAgentStandbyStatus& status)
{
    expect(status.reserve.has_value(), "standby status lost reserve identity");
    expect(status.reserve->selection == reserveSelection(),
        "standby reserve identity used wrong selection");
    expect(status.reserve->generation != 0U,
        "standby reserve identity has zero generation");
    expect(status.reserve->interfaceId == 0x100000003ULL,
        "standby reserve identity has wrong interface");
    return *status.reserve;
}

[[nodiscard]] std::pair<LocalAgentTunnelIdentity, LocalAgentTunnelIdentity>
prepareReadyReserve(StandbySessionFixture& fixture,
    WindowsWireGuardSession& session,
    const std::string& key = prepareKey())
{
    const auto requested = session.prepareStandby(reserveSelection(), key);
    expect(requested.succeeded(), "prepare standby request failed");
    expect(requested.status.state == LocalAgentStandbyState::Preparing,
        "prepare standby did not publish Preparing");
    const auto active = requireActive(requested.status);
    expect(fixture.executor.queued() == 1U,
        "prepare standby did not schedule exactly one worker");
    fixture.executor.runOne();
    const auto health = session.standbyHealth();
    expect(health.succeeded(), "standby health after prepare failed");
    expect(health.status.state == LocalAgentStandbyState::Ready,
        "standby did not become Ready");
    expect(health.reserveHealth.has_value(),
        "ready standby health did not include reserve native snapshot");
    expect(health.reserveHealth->selection == reserveSelection(),
        "ready standby health used wrong reserve selection");
    expect(health.reserveHealth->engineHealthy &&
            health.reserveHealth->nativeAuthenticated,
        "ready standby health lost native readiness");
    const auto reserve = requireReserve(health.status);
    expect(reserve.generation != active.generation,
        "active and reserve generations must differ");
    expect(session.standbyOperationAwaitingAcknowledgement(key),
        "ready standby operation did not require ACK");
    expect(contains(fixture.adapter->events,
            "create-standby:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
        "standby adapter was not created");
    expect(contains(fixture.standbyJournal->calls, "ready:" + key),
        "standby WAL was not advanced to ready");
    return {active, reserve};
}

[[nodiscard]] std::pair<LocalAgentTunnelIdentity, LocalAgentTunnelIdentity>
prepareReadyReserve(ValidityStandbySessionFixture& fixture,
    WindowsWireGuardSession& session,
    const std::string& key)
{
    const auto requested = session.prepareStandby(reserveSelection(), key);
    expect(requested.succeeded(), "validity prepare standby request failed");
    expect(requested.status.state == LocalAgentStandbyState::Preparing,
        "validity prepare standby did not publish Preparing");
    const auto active = requireActive(requested.status);
    expect(fixture.executor.queued() == 1U,
        "validity prepare standby did not schedule exactly one worker");
    fixture.executor.runOne();
    const auto health = session.standbyHealth();
    expect(health.succeeded() &&
            health.status.state == LocalAgentStandbyState::Ready,
        "validity standby did not become Ready");
    const auto reserve = requireReserve(health.status);
    return {active, reserve};
}

[[nodiscard]] std::pair<LocalAgentTunnelIdentity, LocalAgentTunnelIdentity>
prepareReadyReserve(RealJournalStandbySessionFixture& fixture,
    WindowsWireGuardSession& session,
    const std::string& key)
{
    const auto requested = session.prepareStandby(reserveSelection(), key);
    expect(requested.succeeded(), "real-journal prepare standby request failed");
    expect(requested.status.state == LocalAgentStandbyState::Preparing,
        "real-journal prepare did not publish Preparing");
    const auto active = requireActive(requested.status);
    auto preparedWal = fixture.standbyJournal->load();
    expect(preparedWal.loaded() &&
            preparedWal.record->operation ==
                WindowsWireGuardStandbyOperation::PrepareReserve &&
            preparedWal.record->phase ==
                WindowsWireGuardStandbyJournalPhase::ReservePreparing &&
            preparedWal.record->idempotencyKey == key &&
            preparedWal.record->reserve.has_value() &&
            preparedWal.record->reserve->selection == reserveSelection() &&
            preparedWal.record->reserve->interfaceId == 0U,
        "real standby WAL did not durably record ReservePreparing before worker");

    expect(fixture.executor.queued() == 1U,
        "real-journal prepare did not schedule exactly one worker");
    fixture.executor.runOne();

    const auto health = session.standbyHealth();
    expect(health.succeeded() && health.status.state == LocalAgentStandbyState::Ready,
        "real-journal standby did not become Ready");
    const auto reserve = requireReserve(health.status);
    auto readyWal = fixture.standbyJournal->load();
    expect(readyWal.loaded() &&
            readyWal.record->phase == WindowsWireGuardStandbyJournalPhase::ReserveReady &&
            readyWal.record->reserve == reserve,
        "real standby WAL did not publish ReserveReady after worker completion");
    return {active, reserve};
}

class StageProfileView final : public IStageProfileJournal {
public:
    explicit StageProfileView(std::shared_ptr<IStageProfileJournal> source) : source_(std::move(source)) {}
    [[nodiscard]] devour::agent::StageProfileJournalLoad load() override
    {
        auto loaded = source_->load();
        if (loaded.loaded() && mutateReadback) mutateReadback(loaded.record->request);
        return loaded;
    }
    [[nodiscard]] StageProfileJournalError prepare(const std::string& key,
        const devour::agent::LocalAgentPayloadDigest& digest, const StageProfileRequest& request) override
    { return source_->prepare(key, digest, request); }
    [[nodiscard]] StageProfileJournalError markApplied(const std::string& key,
        const devour::agent::LocalAgentPayloadDigest& digest, const LocalAgentError result) override
    { return source_->markApplied(key, digest, result); }
    [[nodiscard]] StageProfileJournalError markAcknowledged(const std::string& key,
        const devour::agent::LocalAgentPayloadDigest& digest) override
    { return source_->markAcknowledged(key, digest); }
    [[nodiscard]] StageProfileJournalError invalidateValidity(const LocalAgentSessionSelection& selection,
        const LocalAgentSessionError failure) override
    { return source_->invalidateValidity(selection, failure); }
    [[nodiscard]] StageProfileJournalError checkpointValidity(const LocalAgentSessionSelection& selection,
        const ProfileValidityClockSample& checkpoint) override
    { return source_->checkpointValidity(selection, checkpoint); }
    std::function<void(StageProfileRequest&)> mutateReadback;
private:
    std::shared_ptr<IStageProfileJournal> source_;
};

struct GenericStandbySessionFixture {
    TemporaryDirectory directory;
    std::shared_ptr<const AgentEncryptionIdentityMaterial> material{identity()};
    std::shared_ptr<WindowsStageProfileJournal> stageJournal{
        std::make_shared<WindowsStageProfileJournal>(directory.path())};
    std::shared_ptr<StageProfileView> stageView{std::make_shared<StageProfileView>(stageJournal)};
    std::shared_ptr<WindowsWireGuardSessionJournal> sessionJournal{
        std::make_shared<WindowsWireGuardSessionJournal>(directory.path())};
    std::shared_ptr<FakeStandbyAdapter> activeAdapter{std::make_shared<FakeStandbyAdapter>()};
    std::shared_ptr<FakeStandbyAdapter> reserveAdapter;
    std::shared_ptr<FakeHealthProbe> healthProbe{std::make_shared<FakeHealthProbe>()};
    std::shared_ptr<FakeHealthProbe> standbyHealthProbe{std::make_shared<FakeHealthProbe>()};
    std::shared_ptr<FakeStandbyJournal> standbyJournal{std::make_shared<FakeStandbyJournal>()};
    ControlledStandbyExecutor executor;
    std::shared_ptr<VpnAdapterRegistry> adapters;

    GenericStandbySessionFixture(const std::string& activeProtocol, const std::string& reserveProtocol,
        const devour::agent::AgentHealthProbePolicy reserveProbePolicy =
            devour::agent::AgentHealthProbePolicy::TunnelNativeHttps204,
        const bool reserveHostname = false)
    {
        reserveAdapter = activeProtocol == reserveProtocol ? activeAdapter : std::make_shared<FakeStandbyAdapter>();
        std::vector<VpnAdapterRegistration> registrations{{
            .engine = devour::agent::findProtocolDescriptor(activeProtocol)->engine, .adapter = activeAdapter}};
        if (reserveAdapter != activeAdapter) registrations.push_back({
            .engine = devour::agent::findProtocolDescriptor(reserveProtocol)->engine, .adapter = reserveAdapter});
        adapters = std::make_shared<VpnAdapterRegistry>(std::move(registrations));
        auto request = stageRequest(material->identity);
        request.candidates[0].protocol = activeProtocol;
        request.candidates[1].protocol = reserveProtocol;
        request.candidates[1].probePolicy = reserveProbePolicy;
        for (std::size_t index = 0U; index < request.candidates.size(); ++index) {
            const auto* descriptor = devour::agent::findProtocolDescriptor(request.candidates[index].protocol);
            if (descriptor->engine == ProtocolEngineKind::XrayReality)
                request.candidates[index].transport = CandidateTransport::TcpTls;
            if (descriptor->engine == ProtocolEngineKind::Hysteria2)
                request.candidates[index].transport = CandidateTransport::UdpQuic;
            const auto plaintext = wireGuardPlaintext(static_cast<std::uint8_t>(index + 1U), reserveHostname && index == 1U);
            auto sealed = devour::agent::sealCredentialEnvelope(material->identity,
                devour::agent::credentialEnvelopeContext(request, request.candidates[index]), plaintext);
            expect(sealed.sealed(), "unable to seal protocol-bound generic test credential");
            request.candidates[index].encryptedConfiguration = std::move(*sealed.ciphertext);
        }
        persistAppliedStage(*stageJournal, request);
    }

    [[nodiscard]] WindowsWireGuardSession makeSession()
    {
        return WindowsWireGuardSession(material, stageView, sessionJournal, adapters,
            healthProbe, {}, {}, {}, {}, {}, standbyJournal, executor.callback(), {}, {}, standbyHealthProbe, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly);
    }

    [[nodiscard]] std::pair<LocalAgentTunnelIdentity, LocalAgentTunnelIdentity> ready(
        WindowsWireGuardSession& session)
    {
        expect(session.recover().succeeded(), "generic recovery failed");
        expect(session.connect(activeSelection(), connectKey()).succeeded(), "generic active connect failed");
        expect(session.prepareStandby(reserveSelection(), prepareKey()).succeeded(), "generic prepare failed");
        executor.runOne();
        const auto health = session.standbyHealth();
        expect(health.succeeded() && health.status.state == LocalAgentStandbyState::Ready,
            "generic reserve did not become ready");
        return {*health.status.active, *health.status.reserve};
    }
};

void duplicateConnectKeepsReadyReserve()
{
    GenericStandbySessionFixture fixture("wg_adaptive", "wg_adaptive");
    auto session = fixture.makeSession();
    const auto [active, reserve] = fixture.ready(session);
    expect(session.acknowledge(connectKey()), "original Connect acknowledgement failed");
    const auto events = fixture.activeAdapter->events;
    const auto duplicate = connectKey('2');

    expect(session.isDuplicateActiveConnect(active.selection, duplicate) &&
        !session.isDuplicateActiveConnect(reserve.selection, duplicate),
        "Connect preflight matched a different selection or missed the live one");
    expect(session.connect(active.selection, duplicate).succeeded(),
        "same-session Connect with a fresh request key was refused");
    expect(!session.operationAwaitingAcknowledgement(duplicate),
        "duplicate Connect wrote a new operation receipt");
    expect(!session.connect(reserve.selection, connectKey('3')).succeeded(),
        "different candidate was accepted as an idempotent Connect");
    const auto health = session.standbyHealth();
    expect(health.succeeded() && health.status.state == LocalAgentStandbyState::Ready &&
        health.status.active == active && health.status.reserve == reserve &&
        fixture.activeAdapter->events == events,
        "duplicate Connect restarted a native role or withdrew the ready reserve");
}

void openVpnActiveOnlyHandoverUsesExactOldOwnerAndRejectsReserve()
{
    for (const bool promoteSucceeds : {true, false}) {
        GenericStandbySessionFixture fixture("openvpn", "wg_adaptive");
        fixture.activeAdapter->activeHandoverSupported = true;
        fixture.activeAdapter->standbySupported = false;
        fixture.activeAdapter->maximumCapacity = 1U;
        fixture.reserveAdapter->observeReadinessArm = true;
        auto session = fixture.makeSession();
        expect(devour::agent::localAgentStandbyPairSupported(
            session.extensionCapabilities(), "openvpn", "wg_adaptive"),
            "active-only single-slot OpenVPN did not advertise a handover to another engine");
        const auto identities = fixture.ready(session);
        const auto oldHandle = fixture.activeAdapter->activeHandle;
        const auto reserveHandle = fixture.reserveAdapter->standbyHandle;
        expect(oldHandle == reserveHandle && fixture.reserveAdapter->readinessArmContext &&
            fixture.reserveAdapter->readinessArmContext->expectedExitRegion == "de",
            "OpenVPN handover fixture lost its chosen exit or engine-local handle collision");
        if (!promoteSucceeds) fixture.reserveAdapter->promoteError = VpnAdapterError::NetworkCommitFailure;
        const auto promoted = session.promoteStandby(identities.first, identities.second, promoteKey());
        expect(contains(fixture.activeAdapter->events, "suspend:" + std::to_string(oldHandle)) &&
            contains(fixture.reserveAdapter->events, "promote:" + std::to_string(reserveHandle)) &&
            !contains(fixture.reserveAdapter->events, "suspend:" + std::to_string(oldHandle)) &&
            fixture.stageView->load().record->request.expectedExitRegion == "de",
            "handover changed the chosen exit or suspended an adapter other than the old OpenVPN owner");
        if (promoteSucceeds) {
            expect(promoted.succeeded() && session.activeSelection() == reserveSelection() &&
                fixture.activeAdapter->activeHandle == InvalidVpnInstanceHandle &&
                fixture.reserveAdapter->standbyHandle == reserveHandle &&
                contains(fixture.activeAdapter->events, "destroy:" + std::to_string(oldHandle)) &&
                !contains(fixture.activeAdapter->events, "resume:" + std::to_string(oldHandle)),
                "active-only OpenVPN handover did not transfer ownership to the exact reserve");
        } else {
            expect(!promoted.succeeded() && promoted.rollbackAttempted && promoted.rollbackSucceeded &&
                promoted.oldActiveRetained && session.activeSelection() == activeSelection() &&
                fixture.activeAdapter->activeHandle == oldHandle && !fixture.activeAdapter->activeSuspended &&
                fixture.reserveAdapter->standbyHandle == InvalidVpnInstanceHandle &&
                contains(fixture.activeAdapter->events, "resume:" + std::to_string(oldHandle)) &&
                !contains(fixture.reserveAdapter->events, "resume:" + std::to_string(oldHandle)) &&
                !contains(fixture.activeAdapter->events, "destroy:" + std::to_string(oldHandle)),
                "failed handover did not resume the exact old OpenVPN owner while cleaning only the reserve");
        }
    }

    GenericStandbySessionFixture fixture("wg_adaptive", "openvpn");
    fixture.reserveAdapter->activeHandoverSupported = true;
    fixture.reserveAdapter->standbySupported = false;
    fixture.reserveAdapter->maximumCapacity = 1U;
    auto session = fixture.makeSession();
    expect(!devour::agent::localAgentStandbyPairSupported(
        session.extensionCapabilities(), "wg_adaptive", "openvpn"),
        "active-only OpenVPN was advertised as a reserve");
    expect(session.recover().succeeded() && session.connect(activeSelection(), connectKey()).succeeded(),
        "WG active setup failed for the unsupported OpenVPN reserve case");
    const auto oldHandle = fixture.activeAdapter->activeHandle;
    const auto prepared = session.prepareStandby(reserveSelection(), prepareKey());
    expect(prepared.error == LocalAgentError::CapabilityUnavailable &&
        prepared.sessionError == LocalAgentSessionError::UnsupportedProtocol && fixture.executor.queued() == 0U &&
        fixture.reserveAdapter->instances().empty() && fixture.activeAdapter->activeHandle == oldHandle &&
        !fixture.activeAdapter->activeSuspended,
        "OpenVPN reserve rejection created a worker or disturbed the active owner");
}

void standbyReadinessArmBindsExactContextAndFailureCleansOnlyReserve()
{
    constexpr auto Policy = devour::agent::AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly;
    const devour::agent::VpnStandbyProbeContext expectedContext{
        .selection = reserveSelection(), .expectedExitRegion = "de", .policy = Policy};
    for (const bool armSucceeds : {true, false}) {
        GenericStandbySessionFixture fixture("wg_adaptive", "amneziawg", Policy);
        fixture.reserveAdapter->observeReadinessArm = true;
        if (!armSucceeds) fixture.reserveAdapter->readinessArmError = VpnAdapterError::ObservationFailure;
        auto session = fixture.makeSession();
        expect(session.recover().succeeded() && session.connect(activeSelection(), connectKey()).succeeded(),
            "active setup failed for readiness-arm case");
        const auto oldHandle = fixture.activeAdapter->activeHandle;
        expect(session.prepareStandby(reserveSelection(), prepareKey()).succeeded(),
            "readiness-arm prepare was not admitted");
        fixture.executor.runOne();
        const auto createdReserve = fixture.reserveAdapter->standbyHandle;
        expect(createdReserve != InvalidVpnInstanceHandle && createdReserve == oldHandle &&
            fixture.reserveAdapter->readinessArmHandle == createdReserve &&
            fixture.reserveAdapter->readinessArmContext == expectedContext &&
            fixture.reserveAdapter->readinessArmBound && !fixture.reserveAdapter->standbyHealthReadBeforeArm,
            "readiness arm did not receive the exact admitted context after instance binding and before health");
        const auto health = session.standbyHealth();
        expect(health.succeeded() && health.status.state == LocalAgentStandbyState::Ready &&
            health.status.reserve && health.status.reserve->selection == expectedContext.selection &&
            health.status.reserve->interfaceId == fixture.reserveAdapter->standbyLuid &&
            fixture.reserveAdapter->standbyHandle == createdReserve,
            "diagnostic worker arm failure destroyed a natively ready exact reserve");
        expect(session.activeSelection() == activeSelection() && fixture.activeAdapter->activeHandle == oldHandle &&
            !fixture.activeAdapter->activeSuspended &&
            !contains(fixture.activeAdapter->events, "destroy:" + std::to_string(oldHandle)) &&
            !contains(fixture.activeAdapter->events, "suspend:" + std::to_string(oldHandle)) &&
            fixture.activeAdapter->readinessArmHandle == InvalidVpnInstanceHandle,
            "reserve readiness arming or cleanup disturbed the old active owner");
    }
}

void sameAndMixedProtocolPairsPromoteWithEngineLocalHandleCollisions()
{
    for (const auto& active : {"wg_adaptive", "amneziawg"}) {
        for (const auto& reserve : {"wg_adaptive", "amneziawg"}) {
            GenericStandbySessionFixture fixture(active, reserve);
            auto session = fixture.makeSession();
            const auto caps = session.extensionCapabilities();
            expect(caps.extensionVersion == 2U &&
                devour::agent::localAgentStandbyPairSupported(caps, active, reserve),
                "registered standby pair was not advertised");
            const auto identities = fixture.ready(session);
            const auto oldHandle = fixture.activeAdapter->activeHandle;
            const auto reserveHandle = fixture.reserveAdapter->standbyHandle;
            if (fixture.activeAdapter != fixture.reserveAdapter)
                expect(oldHandle == reserveHandle, "mixed-protocol test must exercise colliding engine-local handles");
            const auto promoted = session.promoteStandby(identities.first, identities.second, promoteKey());
            expect(promoted.succeeded() && session.activeSelection() == reserveSelection(),
                "same or mixed registered pair failed promotion");
            expect(fixture.activeAdapter->activeHandle == InvalidVpnInstanceHandle &&
                fixture.reserveAdapter->standbyHandle == reserveHandle,
                "promotion destroyed the wrong adapter-local handle");
            expect(fixture.standbyJournal->record->activeProtocol == active &&
                fixture.standbyJournal->record->reserveProtocol == reserve,
                "promotion WAL lost role protocol bindings");
        }
    }
}

void mixedProtocolFailureResumesExactOldOwnerAndRecoverySweepsBothEngines()
{
    GenericStandbySessionFixture fixture("amneziawg", "wg_adaptive");
    auto session = fixture.makeSession();
    const auto identities = fixture.ready(session);
    const auto oldHandle = fixture.activeAdapter->activeHandle;
    fixture.reserveAdapter->promoteError = VpnAdapterError::NetworkCommitFailure;
    const auto failed = session.promoteStandby(identities.first, identities.second, promoteKey());
    expect(!failed.succeeded() && failed.oldActiveRetained && failed.rollbackAttempted && failed.rollbackSucceeded &&
        fixture.activeAdapter->activeHandle == oldHandle && !fixture.activeAdapter->activeSuspended &&
        fixture.reserveAdapter->standbyHandle == InvalidVpnInstanceHandle &&
        contains(fixture.activeAdapter->events, "resume:" + std::to_string(oldHandle)),
        "mixed promotion failure did not restore the exact old engine owner");
    expect(session.recover().succeeded() && fixture.activeAdapter->instances().empty() &&
        fixture.reserveAdapter->instances().empty() && contains(fixture.activeAdapter->events, "recover") &&
        contains(fixture.reserveAdapter->events, "recover"), "recovery did not sweep both registered engines");
}

void pairCapacityAndReserveBindingMustRemainCurrent()
{
    {
        GenericStandbySessionFixture fixture("amneziawg", "amneziawg");
        fixture.activeAdapter->maximumCapacity = 1U;
        auto session = fixture.makeSession();
        expect(!session.extensionCapabilities().available, "one-slot engine advertised a same-engine pair");
        expect(session.recover().succeeded() && session.connect(activeSelection(), connectKey()).succeeded(),
            "single-slot active connect failed");
        expect(!session.prepareStandby(reserveSelection(), prepareKey()).succeeded() && fixture.executor.queued() == 0U,
            "one-slot engine accepted a reserve before decrypt/create");
    }
    for (const bool wrongCandidate : {true, false}) {
        GenericStandbySessionFixture fixture("wg_adaptive", "amneziawg");
        auto session = fixture.makeSession();
        const auto identities = fixture.ready(session);
        if (wrongCandidate) fixture.reserveAdapter->standbyCandidateId = activeSelection().candidateId;
        else ++fixture.reserveAdapter->standbyLuid;
        expect(!session.standbyHealth().succeeded(), "reserve health accepted changed engine-local binding");
        expect(!session.promoteStandby(identities.first, identities.second, promoteKey()).succeeded() &&
            !fixture.activeAdapter->activeSuspended && !contains(fixture.reserveAdapter->events, "promote:1"),
            "promotion touched network ownership after reserve binding changed");
    }
}

void restartCannotFinalizeProtocolRoleWithoutItsRegisteredEngine()
{
    StandbySessionFixture fixture;
    fixture.standbyJournal->record = WindowsWireGuardStandbyJournalRecord{
        .operation = WindowsWireGuardStandbyOperation::PrepareReserve,
        .phase = WindowsWireGuardStandbyJournalPhase::ReservePreparing,
        .idempotencyKey = prepareKey(),
        .reserve = LocalAgentTunnelIdentity{.selection = reserveSelection(), .generation = 2U},
        .reserveProtocol = "amneziawg",
    };
    auto session = fixture.makeSession();
    const auto recovered = session.recover();
    expect(recovered.error == LocalAgentSessionError::RecoveryFailure &&
        recovered.adapterError == VpnAdapterError::BackendUnavailable &&
        fixture.standbyJournal->record.has_value() && !session.recoveryCompleted(),
        "restart finalized a role whose exact engine was not registered");
}

void promotionFreshlyRequiresChosenExitAndIndependentEntryMetadata()
{
    for (const int changedField : {0, 1, 2}) {
        GenericStandbySessionFixture fixture("wg_adaptive", "amneziawg");
        auto session = fixture.makeSession();
        const auto identities = fixture.ready(session);
        fixture.stageView->mutateReadback = [changedField](StageProfileRequest& request) {
            if (changedField == 0) request.expectedExitRegion = "fr";
            else if (changedField == 1) request.candidates[1].entryCode = request.candidates[0].entryCode;
            else request.candidates[1].protocol = "wg_adaptive";
        };
        const auto promoted = session.promoteStandby(identities.first, identities.second, promoteKey());
        expect(!promoted.succeeded() && promoted.sessionError == LocalAgentSessionError::SelectionMismatch &&
            !fixture.activeAdapter->activeSuspended && !fixture.reserveAdapter->promotedStandby,
            "promotion used stale exit, entry, or role protocol metadata");
    }
}

void capabilitiesAdvertiseWarmStandbyOnlyWhenBackendAndWalExist()
{
    StandbySessionFixture fixture;
    auto session = fixture.makeSession();

    const auto beforeRecovery = session.extensionCapabilities();
    expect(beforeRecovery.available,
        "standby capabilities should be discoverable before recovery");
    expect(beforeRecovery.prepareCommandAvailable &&
            beforeRecovery.healthCommandAvailable &&
            beforeRecovery.promoteCommandAvailable &&
            beforeRecovery.dropCommandAvailable,
        "standby capability flags are incomplete");
    expect(beforeRecovery.wireGuardReserveAvailable &&
            !beforeRecovery.activeAwgWireGuardReserveAvailable &&
            beforeRecovery.maximumReserveTunnels == 1U,
        "standby capabilities must expose exactly one WG reserve and no AWG reserve");

    fixture.adapter->standbySupported = false;
    const auto disabled = session.extensionCapabilities();
    expect(!disabled.available && !disabled.wireGuardReserveAvailable,
        "standby capabilities ignored backend support");
}

constexpr std::array NativeStandbyPairs{
    std::pair{"wg_adaptive", "wg_adaptive"}, std::pair{"amneziawg", "wg_adaptive"},
    std::pair{"wg_adaptive", "amneziawg"}, std::pair{"amneziawg", "amneziawg"},
};

void productionGuardedPreparesNativePairsWithBoundProof()
{
    using devour::agent::WindowsWarmStandbyHandover;
    for (const auto& [primary, reserve] : NativeStandbyPairs) {
        GenericStandbySessionFixture fixture(primary, reserve);
        bool protectedHandover = true;
        WindowsWireGuardSession session(fixture.material, fixture.stageView, fixture.sessionJournal,
            fixture.adapters, fixture.healthProbe, {}, {}, {}, {}, {}, fixture.standbyJournal,
            fixture.executor.callback(), {}, {}, fixture.standbyHealthProbe);
        expect(!session.extensionCapabilities().available, "native protection integration was missing");
        expect(session.setWarmStandbyHandoverCheck([&] {
            return protectedHandover ? WindowsWarmStandbyHandover::Guarded
                : WindowsWarmStandbyHandover::Unavailable;
        }), "could not bind protection check");
        const auto caps = session.extensionCapabilities();
        expect(devour::agent::localAgentStandbyPairSupported(caps, primary, reserve), "production omitted a native pair");
        const auto [oldOwner, reserveOwner] = fixture.ready(session);
        fixture.standbyHealthProbe->sampleResult = {.ready = true, .dnsHealthy = true,
            .egressHealthy = true, .sequence = 1U, .probeAgeMilliseconds = 125U};
        auto other = reserveOwner;
        ++other.generation;
        expect(session.standbyHealth(other).succeeded() && fixture.standbyHealthProbe->refreshCalls == 0U,
            "a different reservation could refresh the probe");
        const auto health = session.standbyHealth(reserveOwner);
        expect(health.reserveHealth && health.reserveHealth->probeFresh &&
            health.reserveHealth->probeAgeMilliseconds == 125U &&
            fixture.standbyHealthProbe->armed && fixture.standbyHealthProbe->armed->interfaceBoundStandby &&
            fixture.standbyHealthProbe->armed->interfaceLuid == reserveOwner.interfaceId &&
            fixture.standbyHealthProbe->refreshCalls == 1U,
            "production did not refresh and report the exact reserve's bound proof");
        auto& native = fixture.reserveAdapter->standbyHealth;
        native.nativeAuthenticated = false;
        native.handshakeAgeBucket = 3U;
        const auto stale = session.standbyHealth();
        expect(stale.reserveHealth && stale.reserveHealth->hardFailure, "stale reserve handshake stayed promotable");
        native.nativeAuthenticated = true;
        native.handshakeAgeBucket = 2U;
        protectedHandover = false;
        expect(session.promoteStandby(oldOwner, reserveOwner, promoteKey()).error == LocalAgentError::CapabilityUnavailable &&
            session.activeSelection() == activeSelection(), "open protection permitted a payload handover");
        protectedHandover = true;
        expect(session.promoteStandby(oldOwner, reserveOwner, promoteKey()).succeeded() &&
            session.activeSelection() == reserveSelection() && session.acknowledgeStandby(promoteKey()),
            "production promotion did not publish and acknowledge the reserve");
    }
}

void productionNoBlockingPreparesAndPromotesEveryNativePair()
{
    using devour::agent::WindowsWarmStandbyHandover;
    for (const auto& [primary, reserve] : NativeStandbyPairs) {
        GenericStandbySessionFixture fixture(primary, reserve);
        WindowsWireGuardSession session(fixture.material, fixture.stageView, fixture.sessionJournal,
            fixture.adapters, fixture.healthProbe, {}, {}, {}, {}, {}, fixture.standbyJournal,
            fixture.executor.callback(), {}, {}, fixture.standbyHealthProbe);
        expect(session.setWarmStandbyHandoverCheck([] { return WindowsWarmStandbyHandover::NoBlocking; }),
            "could not bind NoBlocking handover admission");
        expect(devour::agent::localAgentStandbyPairSupported(session.extensionCapabilities(), primary, reserve),
            "NoBlocking omitted a native pair");
        const auto [oldOwner, reserveOwner] = fixture.ready(session);
        const auto ready = session.standbyHealth();
        expect(ready.reserveHealth && ready.reserveHealth->nativeAuthenticated &&
            !ready.reserveHealth->probeFresh && fixture.standbyHealthProbe->armed &&
            fixture.standbyHealthProbe->armed->interfaceLuid == reserveOwner.interfaceId &&
            !fixture.activeAdapter->activeSuspended && !fixture.reserveAdapter->promotedStandby,
            "NoBlocking bound proof disturbed the primary or fabricated readiness evidence");

        const auto oldHandle = fixture.activeAdapter->activeHandle;
        bool oldAdapterPresentAtPromotion = false;
        fixture.reserveAdapter->onPromoteStandby = [&] {
            oldAdapterPresentAtPromotion = fixture.activeAdapter->activeHandle == oldHandle &&
                fixture.activeAdapter->activeSuspended;
        };
        expect(session.promoteStandby(oldOwner, reserveOwner, promoteKey()).succeeded() &&
            session.activeSelection() == reserveSelection() && session.acknowledgeStandby(promoteKey()) &&
            oldAdapterPresentAtPromotion && fixture.activeAdapter->activeHandle == InvalidVpnInstanceHandle &&
            fixture.reserveAdapter->promotedStandby,
            "NoBlocking failed to grant and verify reserve payload before old adapter retirement");
    }
}

void profileRefreshReplenishesReserveAndPromotesCurrentCredentials()
{
    using namespace devour::agent;
    using Json = nlohmann::json;
    // Every reserve credential changes unless the case is named ReserveKept*.
    enum class Refresh { Unchanged, ActiveRemoved, ActiveChanged, ReserveRemoved, ApplicationCapture, QueuedPrepare,
        ReserveKept, ReserveKeptActiveChanged, ReserveKeptThenDropped, ReservePolicyChanged, ReserveUnacknowledged,
        ReserveRestored };
    struct Trace {
        const char* primary;
        const char* reserve;
        Refresh change{Refresh::Unchanged};
    };
    const Trace traces[] = {
        {"wg_adaptive", "wg_adaptive"},
        {"wg_adaptive", "amneziawg"},
        {"amneziawg", "wg_adaptive"},
        {"amneziawg", "amneziawg"},
        {"wg_adaptive", "wg_adaptive", Refresh::ActiveRemoved},
        {"wg_adaptive", "wg_adaptive", Refresh::ActiveChanged},
        {"wg_adaptive", "wg_adaptive", Refresh::ReserveRemoved},
        {"wg_adaptive", "wg_adaptive", Refresh::ApplicationCapture},
        {"wg_adaptive", "wg_adaptive", Refresh::QueuedPrepare},
        {"hysteria2", "hysteria2"},
        {"wg_adaptive", "wg_adaptive", Refresh::ReserveKept},
        {"wg_adaptive", "amneziawg", Refresh::ReserveKept},
        {"amneziawg", "amneziawg", Refresh::ReserveKept},
        {"hysteria2", "hysteria2", Refresh::ReserveKept},
        {"wg_adaptive", "wg_adaptive", Refresh::ReserveKeptActiveChanged},
        {"wg_adaptive", "wg_adaptive", Refresh::ReserveKeptThenDropped},
        {"wg_adaptive", "wg_adaptive", Refresh::ReservePolicyChanged},
        {"wg_adaptive", "wg_adaptive", Refresh::ReserveUnacknowledged},
        {"wg_adaptive", "wg_adaptive", Refresh::ReserveRestored},
    };
    for (const auto& trace : traces) {
        const bool kept = trace.change == Refresh::ReserveKept || trace.change == Refresh::ReserveKeptActiveChanged ||
            trace.change == Refresh::ReserveKeptThenDropped;
        const bool sameReserveKey = kept || trace.change == Refresh::ReservePolicyChanged ||
            trace.change == Refresh::ReserveUnacknowledged;
        GenericStandbySessionFixture fixture(trace.primary, trace.reserve);
        auto clock = std::make_shared<FakeValidityClock>();
        TemporaryDirectory refreshedDirectory;
        auto stage = std::make_shared<WindowsStageProfileJournal>(refreshedDirectory.path(), clock);
        auto wal = std::make_shared<WindowsWireGuardStandbyJournal>(refreshedDirectory.path());
        auto request = std::move(fixture.stageJournal->load().record->request);
        const auto persist = [&] {
            const auto key = stageProfileIdempotencyKey(request);
            const auto digest = stageProfilePayloadDigest(request);
            expect(digest.has_value(), "refresh stage payload digest failed");
            const auto prepared = stage->prepare(key, *digest, request);
            expect(prepared == StageProfileJournalError::None,
                "could not stage " + std::to_string(request.manifestVersion) + " for " + trace.primary + "/" +
                    trace.reserve + ": " + std::string(stageProfileJournalErrorCode(prepared)));
            expect(stage->markApplied(key, *digest, LocalAgentError::None) == StageProfileJournalError::None &&
                stage->markAcknowledged(key, *digest) ==
                StageProfileJournalError::None, "refresh stage acknowledgement failed");
        };
        const auto seal = [&](AgentProfileCandidate& candidate, const std::uint8_t marker) {
            auto plaintext = wireGuardPlaintext(marker);
            if (candidate.protocol == "amneziawg") {
                plaintext = SecretBytes(Json::to_cbor(Json::array({
                    2U, Json::binary(std::vector<std::uint8_t>(plaintext.bytes().begin(), plaintext.bytes().end())),
                    Json::array({5U, 40U, 1000U, 128U, 128U, 0U, 0U,
                        4136342092U, 1554590791U, 384387082U, 3318813352U}),
                })));
            } else if (candidate.protocol == "hysteria2") {
                plaintext = SecretBytes(Json::to_cbor(Json::array({
                    1U, Json::array({4U, Json::binary({198U, 51U, 100U, marker}), 443U}),
                    "u123456@hy2", Json::binary({'t', 'o', 'k', 'e', 'n', marker}),
                    "fixture.example", 2U, Json::binary(std::vector<std::uint8_t>(32U, 0x44U)), 1500U, false,
                })));
            }
            auto encrypted = sealCredentialEnvelope(fixture.material->identity,
                credentialEnvelopeContext(request, candidate), plaintext);
            expect(encrypted.sealed(), "refresh credential could not be sealed for its generation");
            candidate.encryptedConfiguration = std::move(*encrypted.ciphertext);
        };
        request.manifestVersion = 24U;
        request.validity = profileValidity();
        seal(request.candidates[0], 1U);
        seal(request.candidates[1], 2U);
        persist();

        auto oldAdapter = fixture.activeAdapter;
        auto reserveAdapter = fixture.reserveAdapter;
        auto policy = std::make_shared<SplitTunnelPolicyStore>();
        if (trace.change == Refresh::ApplicationCapture) {
            auto xray = std::make_shared<FakeStandbyAdapter>();
            fixture.adapters = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
                {.engine = ProtocolEngineKind::WireGuard, .adapter = oldAdapter},
                {.engine = ProtocolEngineKind::XrayReality, .adapter = xray},
            });
            policy->set(SplitTunnelPolicy{.applicationsMode = SplitTunnelMode::Exclude,
                .executables = {R"(c:\fixtures\selected.exe)"}});
            oldAdapter = reserveAdapter = xray;
        }
        auto watchdog = std::make_shared<FakeConnectWatchdog>();
        WindowsWireGuardSession session(fixture.material, stage, fixture.sessionJournal, fixture.adapters,
            fixture.healthProbe, watchdog, {}, clock, {}, {}, wal, fixture.executor.callback(), {}, {}, fixture.standbyHealthProbe);
        expect(session.setWarmStandbyHandoverCheck([] { return WindowsWarmStandbyHandover::NoBlocking; }) &&
            session.setCaptureRoutingPolicy(policy) && session.recover().succeeded(), "refresh session setup failed");
        auto primary24 = activeSelection();
        auto reserve24 = reserveSelection();
        primary24.manifestVersion = reserve24.manifestVersion = 24U;
        expect(session.connect(primary24, connectKey()).succeeded() && session.acknowledge(connectKey()),
            "generation 24 Connect failed");
        expect(session.prepareStandby(reserve24, prepareKey()).succeeded() &&
            (trace.change == Refresh::ReserveUnacknowledged || session.acknowledgeStandby(prepareKey())),
            "generation 24 Prepare failed");
        const bool queued = trace.change == Refresh::QueuedPrepare;
        if (!queued) fixture.executor.runOne();
        const auto ready24 = session.standbyHealth();
        expect(ready24.succeeded() && ready24.status.active && ready24.status.reserve &&
            ready24.status.state == (queued ? LocalAgentStandbyState::Preparing : LocalAgentStandbyState::Ready),
            "generation 24 reserve did not reach its expected state");
        const auto primaryHandle = oldAdapter->activeHandle;
        const auto nativeBeforeRefresh = oldAdapter->events;

        clock->advance(50U);
        request.manifestVersion = 25U;
        ++request.validity->epoch;
        request.validity->refreshAfterUnixSeconds += 300U;
        request.validity->offlineUsableUntilUnixSeconds += 300U;
        request.validity->continueExistingUntilUnixSeconds += 300U;
        request.validity->notAfterUnixSeconds += 300U;
        const bool activeChanged = trace.change == Refresh::ActiveChanged ||
            trace.change == Refresh::ReserveKeptActiveChanged;
        seal(request.candidates[0], activeChanged ? 3U : 1U);
        auto reserve25 = reserve24;
        reserve25.manifestVersion = 25U;
        const bool retained = trace.change == Refresh::ActiveRemoved || activeChanged;
        if (trace.change == Refresh::ReserveRemoved) {
            reserve25.candidateId = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
            request.candidates[1].id = reserve25.candidateId;
        }
        if (trace.change == Refresh::ReservePolicyChanged)
            request.candidates[1].probePolicy = AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly;
        seal(request.candidates[1], sameReserveKey ? 2U : 4U);
        if (trace.change == Refresh::ActiveRemoved) {
            request.candidates.erase(request.candidates.begin());
            auto alternate = candidate("dddddddd-dddd-4ddd-8ddd-dddddddddddd", 1U, fixture.material->identity);
            alternate.entryCode = "enx_03";
            alternate.faultDomain = "enx/rack-c";
            seal(alternate, 5U);
            request.candidates.push_back(std::move(alternate));
        }
        persist();
        session.stagedProfileChanged();
        if (trace.change == Refresh::ReserveRestored) {
            // The next refresh repeats the credentials of the superseded reserve.
            request.manifestVersion = 26U;
            ++request.validity->epoch;
            seal(request.candidates[0], 1U);
            seal(request.candidates[1], 2U);
            persist();
            session.stagedProfileChanged();
            reserve25.manifestVersion = 26U;
        }
        if (queued) fixture.executor.runOne();
        auto expectedPrimary = primary24;
        if (!retained) expectedPrimary.manifestVersion = reserve25.manifestVersion;
        expect(session.status().selection == expectedPrimary && oldAdapter->activeHandle == primaryHandle &&
            oldAdapter->events == nativeBeforeRefresh, "refresh replaced or mislabeled the live primary");
        expect(watchdog->evaluateLatest(false) == WindowsWireGuardConnectWatchdogDecision::Continue &&
            watchdog->armCalls == 1U, "profile refresh invalidated the original primary watchdog");

        if (kept) {
            auto keptReserve = *ready24.status.reserve;
            keptReserve.selection = reserve25;
            const auto current = session.standbyHealth(keptReserve);
            const auto record = wal->load();
            expect(current.succeeded() && current.status.state == LocalAgentStandbyState::Ready &&
                current.status.reserve == keptReserve && current.status.active &&
                current.status.active->selection == expectedPrimary && current.reserveHealth &&
                current.reserveHealth->selection == reserve25 && oldAdapter->events == nativeBeforeRefresh &&
                record.loaded() && record.record->reserve == keptReserve && record.record->acknowledged,
                "refresh did not keep the unchanged reserve under its new version");
            if (std::string_view(trace.reserve) != "hysteria2") {
                const auto refreshes = fixture.standbyHealthProbe->refreshCalls;
                auto otherGeneration = *ready24.status.reserve;
                ++otherGeneration.generation;
                expect(session.standbyHealth(*ready24.status.reserve).succeeded() &&
                    fixture.standbyHealthProbe->refreshCalls == refreshes + 1U &&
                    session.standbyHealth(otherGeneration).succeeded() &&
                    fixture.standbyHealthProbe->refreshCalls == refreshes + 1U,
                    "a proof request under the previous version was lost");
            }
            expect(session.promoteStandby(*ready24.status.active, *ready24.status.reserve, promoteKey('3'))
                    .status.detailCode == StandbyProfileSuperseded && !reserveAdapter->promotedStandby,
                "a promotion named by the previous version reached the reserve");
            if (trace.change == Refresh::ReserveKeptThenDropped) {
                // The client can retire the reserve before it reads the new version.
                expect(session.dropStandby(*ready24.status.reserve, dropKey()).succeeded() &&
                    session.dropStandby(*ready24.status.reserve, dropKey()).succeeded() &&
                    session.acknowledgeStandby(dropKey()) && oldAdapter->activeHandle == primaryHandle &&
                    session.standbyHealth().status.state == LocalAgentStandbyState::Empty,
                    "a kept reserve could not be retired by its previous version");
                continue;
            }
            expect(session.promoteStandby(*current.status.active, keptReserve, promoteKey('2')).succeeded() &&
                session.acknowledgeStandby(promoteKey('2')) && session.activeSelection() == reserve25 &&
                reserveAdapter->promotedStandby, "a kept reserve was not promoted");
            clock->advance(151U);
            expect(session.health().snapshot && session.status().selection == reserve25,
                "a kept reserve inherited the previous continuation lease");
            continue;
        }

        const auto stale = session.standbyHealth();
        const auto staleWire = decodeLocalAgentResponse(encodeLocalAgentResponse({
            .requestId = "44444444-4444-4444-8444-444444444444", .standbyHealth = stale,
            .includeEgressProof = true,
        }));
        expect(stale.succeeded() && stale.status.state == LocalAgentStandbyState::Dropping &&
            staleWire.decoded() && staleWire.value->standbyHealth &&
            staleWire.value->standbyHealth->status.detailCode == StandbyProfileSuperseded &&
            stale.status.reserve == ready24.status.reserve && !stale.reserveHealth,
            "intentional refresh retirement was reported as Ready or a health failure");
        expect(!session.promoteStandby(*ready24.status.active, *ready24.status.reserve, promoteKey()).succeeded() &&
            !oldAdapter->activeSuspended && !reserveAdapter->promotedStandby, "superseded credentials reached promotion");
        expect(session.dropStandby(*ready24.status.reserve, dropKey()).succeeded() &&
            session.acknowledgeStandby(dropKey()) && oldAdapter->activeHandle == primaryHandle,
            "refresh cleanup did not isolate the reserve");
        if (!queued) {
            const auto retired = session.promoteStandby(*ready24.status.active, *ready24.status.reserve, promoteKey());
            expect(retired.oldActiveRetained && retired.status.detailCode == StandbyProfileSuperseded,
                "an obsolete promotion retry did not settle after reserve cleanup");
        }
        const auto stalePrepare = session.prepareStandby(reserve24, prepareKey('2'));
        expect(stalePrepare.sessionError == LocalAgentSessionError::SelectionMismatch &&
            stalePrepare.status.detailCode == StandbyProfileSuperseded,
            "obsolete prepare was admitted or did not report profile supersession");
        if (trace.change == Refresh::ReserveRemoved) {
            auto removed = reserve24;
            removed.manifestVersion = 25U;
            expect(session.prepareStandby(removed, prepareKey('3')).sessionError == LocalAgentSessionError::CandidateUnavailable,
                "removed reserve could be prepared using the new generation");
        }
        expect(session.prepareStandby(reserve25, prepareKey('4')).succeeded() &&
            session.acknowledgeStandby(prepareKey('4')), "generation 25 reserve prepare failed");
        fixture.executor.runOne();
        const auto ready25 = session.standbyHealth();
        expect(ready25.succeeded() && ready25.status.state == LocalAgentStandbyState::Ready &&
            ready25.status.active && ready25.status.active->selection == expectedPrimary &&
            ready25.status.active->generation == ready24.status.active->generation &&
            ready25.status.active->interfaceId == ready24.status.active->interfaceId &&
            ready25.status.reserve && ready25.status.reserve->selection == reserve25 &&
            ready25.status.reserve->generation > ready24.status.reserve->generation,
            "generation 25 reserve did not replenish beside the live primary");
        const auto promotion = decodeLocalAgentRequest(encodePromoteStandbyRequest({
            .requestId = "55555555-5555-4555-8555-555555555555",
            .deadlineUnixMilliseconds = 1785157200000LL, .idempotencyKey = promoteKey('2'),
        }, *ready25.status.active, *ready25.status.reserve));
        expect(promotion.decoded() && promotion.value->activeIdentity && promotion.value->reserveIdentity &&
            session.promoteStandby(*promotion.value->activeIdentity, *promotion.value->reserveIdentity,
                promoteKey('2')).succeeded() &&
            session.activeSelection() == reserve25 && reserveAdapter->promotedStandby,
            "current reserve failed wire, WAL, or native promotion");
        if (trace.change == Refresh::Unchanged && std::string_view(trace.primary) == "wg_adaptive" &&
            std::string_view(trace.reserve) == "wg_adaptive") {
            request.manifestVersion = 26U;
            ++request.validity->epoch;
            seal(request.candidates[0], 1U);
            seal(request.candidates[1], 4U);
            persist();
            session.stagedProfileChanged();
            reserve25.manifestVersion = 26U;
            expect(session.activeSelection() == reserve25 &&
                session.promoteStandby(*promotion.value->activeIdentity, *promotion.value->reserveIdentity,
                    promoteKey('2')).succeeded(), "refresh invalidated the exact lost promotion receipt");
        }
        expect(session.acknowledgeStandby(promoteKey('2')), "promotion acknowledgement failed");
        clock->advance(151U);
        expect(session.health().snapshot && session.status().selection == reserve25,
            "promoted path inherited generation 24's expired continuation lease");
    }
}

void routeFreeNativeStandbyReportsOneHandshakeThroughProofCommand()
{
    using namespace devour::agent;
    const LocalAgentRequestContext prepareContext{
        .requestId = "44444444-4444-4444-8444-444444444444",
        .deadlineUnixMilliseconds = 1785157200000LL,
        .idempotencyKey = prepareKey(),
    };
    const LocalAgentRequestContext proofContext{
        .requestId = "55555555-5555-4555-8555-555555555555",
        .deadlineUnixMilliseconds = prepareContext.deadlineUnixMilliseconds,
    };
    const auto prepare = decodeLocalAgentRequest(encodePrepareStandbyRequest(prepareContext, reserveSelection()));
    const auto proof = decodeLocalAgentRequest(encodeEgressProofRequest(proofContext, LocalAgentCommand::StandbyHealthProof));
    expect(prepare.decoded() && prepare.value->command == LocalAgentCommand::PrepareStandby &&
        prepare.value->sessionSelection && proof.decoded() &&
        proof.value->command == LocalAgentCommand::StandbyHealthProof, "standby requests did not decode");

    for (const auto& [primary, reserve] : NativeStandbyPairs) {
        GenericStandbySessionFixture fixture(primary, reserve);
        WindowsWireGuardSession session(fixture.material, fixture.stageView, fixture.sessionJournal,
            fixture.adapters, fixture.healthProbe, {}, {}, {}, {}, {}, fixture.standbyJournal,
            fixture.executor.callback(), {}, {}, fixture.standbyHealthProbe);
        expect(session.setWarmStandbyHandoverCheck([] { return WindowsWarmStandbyHandover::NoBlocking; }) &&
            session.recover().succeeded() && session.connect(activeSelection(), connectKey()).succeeded(),
            "NoBlocking primary setup failed");

        auto& native = fixture.reserveAdapter->standbyHealth;
        native = {.engineHealthy = true, .receiveRequired = false, .handshakeAgeBucket = 1U};
        const auto accepted = decodeLocalAgentResponse(encodeLocalAgentResponse({
            .requestId = prepare.value->context.requestId,
            .standby = session.prepareStandby(*prepare.value->sessionSelection, prepare.value->context.idempotencyKey),
        }));
        expect(accepted.decoded() && accepted.value->standby && accepted.value->standby->succeeded() &&
            accepted.value->standby->status.state == LocalAgentStandbyState::Preparing &&
            session.acknowledgeStandby(prepare.value->context.idempotencyKey),
            "command 15 did not accept an asynchronous prepare");
        fixture.executor.runOne();

        const auto readProof = [&] {
            const auto observed = decodeLocalAgentResponse(encodeLocalAgentResponse({
                .requestId = proof.value->context.requestId,
                .standbyHealth = session.standbyHealth(),
                .includeEgressProof = proof.value->command == LocalAgentCommand::StandbyHealthProof,
            }));
            expect(observed.decoded() && observed.value->standbyHealth, "command 35 response did not decode");
            return *observed.value->standbyHealth;
        };
        expect(readProof().status.state == LocalAgentStandbyState::Preparing,
            "reserve was ready before the first handshake");
        const auto reserveHandle = fixture.reserveAdapter->standbyHandle;
        expect(reserveHandle != InvalidVpnInstanceHandle, "reserve lost its handle before handshake");
        native.nativeAuthenticated = true;
        native.handshakeAgeBucket = 2U;
        native.rxObserved = true;
        native.rxBytes = 124U;
        native.txBytes = 180U;
        const auto destroyEvent = "destroy:" + std::to_string(reserveHandle);
        fixture.standbyHealthProbe->sampleResult = {};
        for (unsigned poll = 0U; poll < 11U; ++poll) {
            const auto observed = readProof();
            expect(observed.succeeded() && observed.status.state == LocalAgentStandbyState::Ready &&
                observed.status.reserve && observed.status.reserve->interfaceId == fixture.reserveAdapter->standbyLuid &&
                observed.reserveHealth && observed.reserveHealth->engineHealthy && observed.reserveHealth->nativeAuthenticated &&
                observed.reserveHealth->rxBytes == native.rxBytes && observed.reserveHealth->txBytes == native.txBytes &&
                !observed.reserveHealth->hardFailure && !observed.reserveHealth->dnsHealthy &&
                !observed.reserveHealth->egressProbeHealthy && !observed.reserveHealth->probeFresh &&
                observed.reserveHealth->actualExitRegion.empty() && fixture.standbyHealthProbe->armed &&
                fixture.reserveAdapter->standbyHandle == reserveHandle &&
                !contains(fixture.reserveAdapter->events, destroyEvent),
                "command 35 lost the healthy route-free reserve after one handshake");
        }

        native.nativeAuthenticated = false;
        native.handshakeAgeBucket = 3U;
        const auto stale = readProof();
        expect(stale.reserveHealth && stale.reserveHealth->hardFailure && !stale.reserveHealth->engineHealthy &&
            !stale.reserveHealth->nativeAuthenticated && stale.reserveHealth->handshakeAgeBucket == 3U &&
            stale.status.reserve && stale.status.reserve->interfaceId == fixture.reserveAdapter->standbyLuid,
            "command 35 lost a genuine stale-handshake verdict or its reserve identity");

        native.nativeAuthenticated = true;
        native.handshakeAgeBucket = 2U;
        native.hardFailure = true;
        native.error = VpnAdapterError::ObservationFailure;
        const auto rejected = readProof();
        expect(rejected.sessionError == LocalAgentSessionError::AdapterFailure &&
            rejected.adapterErrorCode == "observation_failure" && rejected.status.reserve &&
            rejected.reserveHealth && rejected.reserveHealth->hardFailure && !rejected.reserveHealth->engineHealthy,
            "command 35 lost a failed post-Ready native observation");
        const LocalAgentRequestContext dropContext{
            .requestId = "66666666-6666-4666-8666-666666666666",
            .deadlineUnixMilliseconds = prepareContext.deadlineUnixMilliseconds,
            .idempotencyKey = dropKey(),
        };
        const auto drop = decodeLocalAgentRequest(encodeDropStandbyRequest(dropContext, *rejected.status.reserve));
        expect(drop.decoded() && drop.value->command == LocalAgentCommand::DropStandby && drop.value->reserveIdentity,
            "command 18 did not decode the failed reserve identity");
        const auto dropped = decodeLocalAgentResponse(encodeLocalAgentResponse({
            .requestId = drop.value->context.requestId,
            .standby = session.dropStandby(*drop.value->reserveIdentity, drop.value->context.idempotencyKey),
        }));
        expect(dropped.decoded() && dropped.value->standby && dropped.value->standby->succeeded() &&
            dropped.value->standby->status.state == LocalAgentStandbyState::Empty &&
            fixture.reserveAdapter->standbyHandle == InvalidVpnInstanceHandle &&
            contains(fixture.reserveAdapter->events, destroyEvent) && session.activeSelection() == activeSelection(),
            "command 18 did not retire only the genuinely failed reserve");
    }
}

void productionGuardedPromotionRollsBackWhenGuardIsLost()
{
    using devour::agent::WindowsWarmStandbyHandover;
    GenericStandbySessionFixture fixture("wg_adaptive", "amneziawg");
    auto handover = WindowsWarmStandbyHandover::Guarded;
    WindowsWireGuardSession session(fixture.material, fixture.stageView, fixture.sessionJournal,
        fixture.adapters, fixture.healthProbe, {}, {}, {}, {}, {}, fixture.standbyJournal,
        fixture.executor.callback(), {}, {}, fixture.standbyHealthProbe);
    expect(session.setWarmStandbyHandoverCheck([&] { return handover; }), "could not bind guarded handover admission");
    const auto [oldOwner, reserveOwner] = fixture.ready(session);
    const auto oldHandle = fixture.activeAdapter->activeHandle;
    fixture.reserveAdapter->onPromoteStandby = [&] { handover = WindowsWarmStandbyHandover::NoBlocking; };

    const auto failed = session.promoteStandby(oldOwner, reserveOwner, promoteKey());
    expect(!failed.succeeded() && failed.rollbackAttempted && failed.rollbackSucceeded && failed.oldActiveRetained &&
        session.activeSelection() == activeSelection() && fixture.activeAdapter->activeHandle == oldHandle &&
        !fixture.activeAdapter->activeSuspended && fixture.reserveAdapter->standbyHandle == InvalidVpnInstanceHandle,
        "a guarded promotion retired the previous owner after losing the guard");
}

void wireGuardApplicationPolicyUsesXrayForActiveAndReserve()
{
    using devour::agent::SplitTunnelMode;
    using devour::agent::SplitTunnelPolicy;
    using devour::agent::SplitTunnelPolicyStore;
    using devour::agent::WindowsWarmStandbyHandover;
    for (const auto mode : {SplitTunnelMode::Off, SplitTunnelMode::Exclude, SplitTunnelMode::Include}) {
        GenericStandbySessionFixture fixture("wg_adaptive", "wg_adaptive");
        auto xray = std::make_shared<FakeStandbyAdapter>();
        auto awg = std::make_shared<FakeStandbyAdapter>();
        fixture.adapters = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
            {.engine = ProtocolEngineKind::WireGuard, .adapter = fixture.activeAdapter},
            {.engine = ProtocolEngineKind::AmneziaWireGuard, .adapter = awg},
            {.engine = ProtocolEngineKind::XrayReality, .adapter = xray},
        });
        auto policy = std::make_shared<SplitTunnelPolicyStore>();
        if (mode != SplitTunnelMode::Off) {
            policy->set(SplitTunnelPolicy{.applicationsMode = mode, .executables = {R"(c:\fixtures\selected.exe)"}});
        }
        xray->standbyHealth.dnsHealthy = true;
        xray->standbyHealth.egressProbeHealthy = true;
        xray->standbyHealth.probeFresh = true;
        xray->observeReadinessArm = true;
        WindowsWireGuardSession session(fixture.material, fixture.stageView, fixture.sessionJournal,
            fixture.adapters, fixture.healthProbe, {}, {}, {}, {}, {}, fixture.standbyJournal,
            fixture.executor.callback(), {}, {}, fixture.standbyHealthProbe);
        expect(session.setCaptureRoutingPolicy(policy) &&
            session.setWarmStandbyHandoverCheck([] { return WindowsWarmStandbyHandover::NoBlocking; }),
            "could not bind WireGuard application policy fixture");

        const bool viaXray = mode != SplitTunnelMode::Off;
        const auto caps = session.extensionCapabilities();
        expect(caps.protocolPairs.size() == NativeStandbyPairs.size() &&
            devour::agent::localAgentStandbyPairSupported(caps, "wg_adaptive", "wg_adaptive"),
            "WireGuard application policy advertised the wrong standby pairs");
        const auto [oldOwner, reserveOwner] = fixture.ready(session);
        const auto health = session.standbyHealth();
        expect(health.reserveHealth && health.reserveHealth->probeFresh == viaXray &&
            (!viaXray || (xray->readinessArmBound && !xray->standbyHealthReadBeforeArm)) &&
            fixture.standbyHealthProbe->armed.has_value() != viaXray,
            "WireGuard reserve did not use the selected engine's private readiness proof");

        const auto& selected = viaXray ? xray : fixture.activeAdapter;
        const auto& inactive = viaXray ? fixture.activeAdapter : xray;
        const auto activeHandle = selected->activeHandle;
        const auto reserveHandle = selected->standbyHandle;
        expect(activeHandle != InvalidVpnInstanceHandle && reserveHandle != InvalidVpnInstanceHandle,
            "WireGuard path created its roles on a different engine");
        if (viaXray) {
            selected->activeHealth.tracksVpnOutboundLiveness = true;
            selected->activeHealth.entryProbeUnanswered = true;
            const auto failed = session.health();
            expect(failed.snapshot && !failed.snapshot->hardFailure && failed.snapshot->engineHealthy &&
                failed.adapterErrorCode == "egress_probe_failed" &&
                session.standbyHealth().succeeded() && session.activeSelection() == activeSelection(),
                "private proxy silence did not reach active health while retaining the Ready reserve");
        }
        expect(session.promoteStandby(oldOwner, reserveOwner, promoteKey()).succeeded() &&
            session.activeSelection() == reserveSelection() && session.acknowledgeStandby(promoteKey()) &&
            selected->activeHandle == InvalidVpnInstanceHandle && selected->standbyHandle == reserveHandle &&
            selected->promotedStandby &&
            contains(selected->events, "promote:" + std::to_string(reserveHandle)) &&
            contains(selected->events, "destroy:" + std::to_string(activeHandle)),
            "WireGuard path did not promote the exact owner on its selected engine");
        expect(std::ranges::none_of(inactive->events, [](const auto& event) {
                return event.starts_with("create-") || event.starts_with("promote:") ||
                    event.starts_with("suspend:") || event.starts_with("destroy:");
            }), "WireGuard path mutated the inactive engine");
    }
}

void hysteriaPrivateEntrySilenceLeavesReadyReserveForPromotion()
{
    GenericStandbySessionFixture fixture("hysteria2", "amneziawg");
    WindowsWireGuardSession session(fixture.material, fixture.stageView, fixture.sessionJournal,
        fixture.adapters, fixture.healthProbe, {}, {}, {}, {}, {}, fixture.standbyJournal,
        fixture.executor.callback(), {}, {}, fixture.standbyHealthProbe);
    using devour::agent::WindowsWarmStandbyHandover;
    expect(session.setWarmStandbyHandoverCheck([] { return WindowsWarmStandbyHandover::NoBlocking; }),
        "Hysteria 2 NoBlocking setup failed");
    const auto [active, reserve] = fixture.ready(session);
    fixture.activeAdapter->activeHealth.confirmedEgressFailure = true;
    const auto failedEgress = session.health();
    expect(failedEgress.snapshot && !failedEgress.snapshot->hardFailure &&
        failedEgress.adapterErrorCode == "egress_probe_failed",
        "a failed Hysteria 2 egress check invalidated native authentication");
    fixture.activeAdapter->activeHealth.entryProbeUnanswered = true;
    const auto silent = session.health();
    expect(silent.snapshot && !silent.snapshot->hardFailure && silent.adapterErrorCode == "egress_probe_failed" &&
        session.standbyHealth().succeeded() && session.promoteStandby(active, reserve, promoteKey()).succeeded(),
        "confirmed Hysteria 2 proxy silence did not preserve and promote the Ready reserve");
}

void hostnameReserveBindsItsOwnNetworkScopeAtPromotion()
{
    using namespace devour::agent;
    using namespace devour::failover;
    class Scope final : public INetworkScopeProvider {
    public:
        NetworkScopeResult currentScope() override { return {NetworkScopeStatus::Available, std::string(64U, 'b')}; }
        NetworkScopeResult currentScopeForEndpoint(std::string_view) override {
            return {NetworkScopeStatus::Available, std::string(64U, 'a')};
        }
    };
    GenericStandbySessionFixture fixture("wg_adaptive", "wg_adaptive", AgentHealthProbePolicy::TunnelNativeHttps204, true);
    WindowsWireGuardSession session(fixture.material, fixture.stageView, fixture.sessionJournal,
        fixture.adapters, fixture.healthProbe, {}, std::make_shared<Scope>(), {}, {}, {},
        fixture.standbyJournal, fixture.executor.callback(), {}, {}, fixture.standbyHealthProbe);
    expect(session.setWarmStandbyHandoverCheck([] { return WindowsWarmStandbyHandover::NoBlocking; }),
        "hostname reserve fixture rejected the standby handover mode");
    const auto [active, reserve] = fixture.ready(session);
    expect(session.promoteStandby(active, reserve, promoteKey()).succeeded() && session.acknowledgeStandby(promoteKey()),
        "hostname reserve fixture did not promote the authenticated reserve");
    expect(session.handleEnvironmentEvents({.networkChanged = true}).succeeded() && session.activeSelection() == reserveSelection(),
        "the first harmless environment event retained the old numeric endpoint scope and retired the hostname reserve");
}

void watchdogPrivateEntrySilenceBoundsTheTimeForReadyStandby()
{
    using namespace devour::agent;
    using namespace std::chrono_literals;
    class Clock final : public IWindowsDiagnosticSteadyClock {
    public:
        WindowsDiagnosticSteadyTime current{WindowsDiagnosticSteadyTime{} + 1h};
        WindowsDiagnosticSteadyTime now() const noexcept override { return current; }
    };
    enum class Outcome { Promoted, Deadline, Unready, RecoveredThenStalled };
    for (const auto outcome : {Outcome::Promoted, Outcome::Deadline, Outcome::Unready,
            Outcome::RecoveredThenStalled}) {
        GenericStandbySessionFixture fixture("hysteria2", "amneziawg");
        const auto watchdog = std::make_shared<FakeConnectWatchdog>();
        const auto clock = std::make_shared<Clock>();
        WindowsWireGuardSession session(fixture.material, fixture.stageView, fixture.sessionJournal,
            fixture.adapters, fixture.healthProbe, watchdog, {}, {}, {}, {}, fixture.standbyJournal,
            fixture.executor.callback(), clock, {}, fixture.standbyHealthProbe, [clock] { return clock->now(); });
        expect(session.setWarmStandbyHandoverCheck([] { return WindowsWarmStandbyHandover::NoBlocking; }),
            "standby watchdog could not enable native handover");
        const auto [active, reserve] = fixture.ready(session);
        expect(session.acknowledge(connectKey()) &&
            watchdog->evaluateLatest(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
            "standby watchdog could not establish the primary");
        fixture.activeAdapter->activeHealth.entryProbeUnanswered = true;
        if (outcome == Outcome::Unready) fixture.reserveAdapter->standbyHealth.nativeAuthenticated = false;
        // A foreground health sample may have just populated the cache when
        // the next watchdog tick needs to act on a failed private entry.
        const auto silent = session.health();
        const auto firstDecision = watchdog->evaluateLatest(false);
        if (outcome == Outcome::Unready) {
            expect(firstDecision == WindowsWireGuardConnectWatchdogDecision::Stop && session.protectionPayloadRetired(),
                "an unready reserve granted private-entry handover grace");
            continue;
        }
        expect(silent.snapshot && !silent.snapshot->hardFailure && silent.adapterErrorCode == "egress_probe_failed" &&
            firstDecision == WindowsWireGuardConnectWatchdogDecision::Continue,
            "the ready reserve did not get a bounded chance to take over");
        clock->current += 7s;
        expect(watchdog->evaluateLatest(false) == WindowsWireGuardConnectWatchdogDecision::Continue &&
            session.standbyHealth().status.state == LocalAgentStandbyState::Ready,
            "the watchdog tore down the ready reserve before the handover deadline");
        if (outcome == Outcome::RecoveredThenStalled) {
            fixture.activeAdapter->activeHealth.entryProbeUnanswered = false;
            expect(session.health().adapterErrorCode.empty() &&
                watchdog->evaluateLatest(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
                "recovered entry did not publish healthy evidence");
            clock->current += 1s;
            fixture.activeAdapter->activeHealth.entryProbeUnanswered = true;
            expect(session.health().adapterErrorCode == "egress_probe_failed" &&
                watchdog->evaluateLatest(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
                "an independent outage inherited the previous handover deadline");
            clock->current += 7s;
        }
        if (outcome == Outcome::Promoted) {
            expect(session.promoteStandby(active, reserve, promoteKey()).succeeded() &&
                session.activeSelection() == reserveSelection(),
                "watchdog grace did not permit foreground promotion");
        } else {
            clock->current += 1s;
            expect(watchdog->evaluateLatest(false) == WindowsWireGuardConnectWatchdogDecision::Stop &&
                session.protectionPayloadRetired(),
                "headless recovery did not retire the silent path when the handover window elapsed");
        }
    }
}

void liveNativePolicyFailureRetainsTheActiveAndReserve()
{
    using namespace devour::agent;
    GenericStandbySessionFixture fixture("wg_adaptive", "wg_adaptive");
    auto session = fixture.makeSession();
    const auto [active, reserve] = fixture.ready(session);
    const auto original = fixture.activeAdapter->activeHandle;
    const auto standby = fixture.reserveAdapter->standbyHandle;
    bool enabled = false;
    const auto apply = [&](const bool next) {
        return session.withLiveRoutingRulesRoles([&](const WindowsLiveRoutingRulesRoles& roles) {
            expect(roles.nativeActive && roles.nativeReserve && roles.validateNativeHealth,
                "ready native roles failed to admit a live health check");
            const auto previous = std::exchange(enabled, next);
            if (roles.validateNativeHealth()) return LocalAgentError::None;
            enabled = previous;
            return LocalAgentError::RoutingRulesApplyFailed;
        });
    };
    for (const bool next : {true, false, true}) {
        fixture.healthProbe->policyHealthy = false;
        expect(apply(next) == LocalAgentError::RoutingRulesApplyFailed && enabled != next &&
            session.health().snapshot->egressProbeHealthy,
            "failed speculative health escaped the policy transaction");
        fixture.healthProbe->policyHealthy = true;
        expect(apply(next) == LocalAgentError::None && enabled == next &&
            session.health().snapshot->egressProbeHealthy && fixture.activeAdapter->activeHandle == original &&
            fixture.reserveAdapter->standbyHandle == standby && session.standbyHealth().succeeded(),
            "successful rules cycle replaced the active or reserve");
    }
    expect(fixture.healthProbe->policyChecks == 6U && session.promoteStandby(active, reserve, promoteKey()).succeeded(),
        "live policy health checks disqualified the healthy reserve");
}

void liveRulesKeepHysteriaCaptureAndMoveDnsToNativeOnPromotion()
{
    using namespace devour::agent;
    GenericStandbySessionFixture fixture("hysteria2", "amneziawg");
    auto capture = std::make_shared<FakeStandbyAdapter>();
    fixture.adapters = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
        {.engine = ProtocolEngineKind::Hysteria2, .adapter = fixture.activeAdapter},
        {.engine = ProtocolEngineKind::AmneziaWireGuard, .adapter = fixture.reserveAdapter},
        {.engine = ProtocolEngineKind::XrayReality, .adapter = capture},
    });
    auto policy = std::make_shared<SplitTunnelPolicyStore>();
    std::vector<bool> dnsOwner;
    WindowsWireGuardSession session(fixture.material, fixture.stageView, fixture.sessionJournal,
        fixture.adapters, fixture.healthProbe, {}, {}, {}, {}, {}, fixture.standbyJournal,
        fixture.executor.callback(), {}, {}, fixture.standbyHealthProbe);
    expect(session.setCaptureRoutingPolicy(policy, true) &&
        session.setWarmStandbyHandoverCheck([] { return WindowsWarmStandbyHandover::NoBlocking; }) &&
        session.setRoutingRulesDnsHandover([&](const bool native) { dnsOwner.push_back(native); return true; }),
        "failed to configure live-capture handover");
    const auto [active, reserve] = fixture.ready(session);
    const auto original = capture->activeHandle;
    const auto standby = fixture.reserveAdapter->standbyHandle;
    expect(original != InvalidVpnInstanceHandle && standby != InvalidVpnInstanceHandle &&
        fixture.activeAdapter->activeHandle == InvalidVpnInstanceHandle, "Hysteria started outside prepared capture");
    for (const bool enabled : {true, false, true}) {
        expect(session.withLiveRoutingRulesRoles([&](const WindowsLiveRoutingRulesRoles& roles) {
            expect(roles.captureActive && roles.nativeReserve && !roles.nativeActive && !roles.captureReserve,
                "transaction observed different active or reserve roles");
            policy->set({.routingRulesEnabled = enabled});
            return LocalAgentError::None;
        }) == LocalAgentError::None && capture->activeHandle == original && fixture.reserveAdapter->standbyHandle == standby,
            "applying the current rule policy replaced a tunnel role");
    }
    expect(session.promoteStandby(active, reserve, promoteKey()).succeeded() &&
        dnsOwner == std::vector<bool>{true} && session.activeSelection() == reserveSelection(),
        "mixed reserve promotion did not transfer DNS steering to native");
}

void hysteriaCaptureCanPromoteAmneziaAndRetainsTheDeviceRulesDnsOwner()
{
    using devour::agent::LocalAgentStandbyCapabilities;
    using devour::agent::SplitTunnelMode;
    using devour::agent::SplitTunnelPolicyStore;
    using devour::agent::WindowsWarmStandbyHandover;
    GenericStandbySessionFixture fixture("hysteria2", "amneziawg");
    auto capture = std::make_shared<FakeStandbyAdapter>();
    capture->standbyHealth.dnsHealthy = capture->standbyHealth.egressProbeHealthy = capture->standbyHealth.probeFresh = true;
    capture->observeReadinessArm = true;
    fixture.adapters = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
        {.engine = ProtocolEngineKind::Hysteria2, .adapter = fixture.activeAdapter},
        {.engine = ProtocolEngineKind::AmneziaWireGuard, .adapter = fixture.reserveAdapter},
        {.engine = ProtocolEngineKind::XrayReality, .adapter = capture},
    });
    auto policy = std::make_shared<SplitTunnelPolicyStore>();
    auto watchdog = std::make_shared<FakeConnectWatchdog>();
    WindowsWireGuardSession session(fixture.material, fixture.stageView, fixture.sessionJournal,
        fixture.adapters, fixture.healthProbe, watchdog, {}, {}, {}, {}, fixture.standbyJournal,
        fixture.executor.callback(), {}, {}, fixture.standbyHealthProbe);
    expect(session.setCaptureRoutingPolicy(policy) &&
        session.setWarmStandbyHandoverCheck([] { return WindowsWarmStandbyHandover::NoBlocking; }),
        "could not bind mixed capture fixture");
    policy->set({.routingRulesEnabled = true});
    const LocalAgentStandbyCapabilities rules = session.extensionCapabilities();
    expect(devour::agent::localAgentStandbyPairSupported(rules, "hysteria2", "hy2_adaptive") &&
        !devour::agent::localAgentStandbyPairSupported(rules, "hysteria2", "amneziawg"),
        "device rules advertised an incompatible DNS owner");
    policy->set({.mode = SplitTunnelMode::Exclude, .applicationsMode = SplitTunnelMode::Exclude,
        .executables = {R"(C:\Fixtures\selected.exe)"}});
    expect(devour::agent::localAgentStandbyPairSupported(session.extensionCapabilities(), "hysteria2", "amneziawg"),
        "application policy refused a compatible capture reserve");
    const auto [active, reserve] = fixture.ready(session);
    expect(watchdog->evaluateLatest(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
        "mixed application primary did not establish watchdog readiness");
    const auto journal = session.trafficJournalBinding();
    expect(journal.binding && journal.binding->engine == ProtocolEngineKind::XrayReality &&
        journal.binding->interfaceLuid == active.interfaceId,
        "mixed application journal did not observe the live capture owner");
    const auto reserveHealth = session.standbyHealth();
    expect(capture->readinessArmBound && reserveHealth.reserveHealth && reserveHealth.reserveHealth->probeFresh,
        "mixed application reserve did not acquire private proof");
    expect(session.promoteStandby(active, reserve, promoteKey()).succeeded(),
        "mixed application reserve failed promotion");
    expect(capture->promotedStandby && fixture.activeAdapter->instances().empty() && fixture.reserveAdapter->instances().empty(),
        "mixed application reserve did not promote the exact capture child");
    const auto promotedJournal = session.trafficJournalBinding();
    expect(promotedJournal.binding && promotedJournal.binding->engine == ProtocolEngineKind::XrayReality &&
        promotedJournal.binding->interfaceLuid == reserve.interfaceId,
        "mixed capture promotion left the journal bound to the previous process");
}

void productionColdPolicyRefusesStandbyWithoutTouchingHealthyPrimary()
{
    for (const auto* protocol : {"wg_adaptive", "amneziawg", "xray_client", "hysteria2"}) {
        GenericStandbySessionFixture fixture(protocol, "wg_adaptive");
        auto watchdog = std::make_shared<FakeConnectWatchdog>();
        WindowsWireGuardSession session(fixture.material, fixture.stageView, fixture.sessionJournal,
            fixture.adapters, fixture.healthProbe, watchdog, {}, {}, {}, {},
            fixture.standbyJournal, fixture.executor.callback(), {}, {}, fixture.standbyHealthProbe, {},
            devour::agent::WindowsWarmStandbyPolicy::ColdFailover);
        expect(session.recover().succeeded() &&
            session.connect(activeSelection(), connectKey()).succeeded() && session.acknowledge(connectKey()),
            "cold policy primary fixture failed");
        expect(watchdog->evaluateLatest(false) == WindowsWireGuardConnectWatchdogDecision::Continue,
            "cold policy primary did not establish readiness");
        const auto events = fixture.activeAdapter->events;
        const auto reserveEvents = fixture.reserveAdapter->events;
        const auto journalCalls = fixture.standbyJournal->calls;
        const auto primaryProbe = fixture.healthProbe->armed;
        const auto activeHandle = fixture.activeAdapter->activeHandle;
        const auto capacities = fixture.activeAdapter->capacityCalls;
        const auto caps = session.extensionCapabilities();
        expect(!caps.available && caps.extensionVersion == 2U && !caps.prepareCommandAvailable &&
            !caps.healthCommandAvailable && !caps.promoteCommandAvailable && !caps.dropCommandAvailable &&
            !caps.wireGuardReserveAvailable && !caps.activeAwgWireGuardReserveAvailable &&
            caps.maximumReserveTunnels == 0U && caps.protocolPairs.empty() &&
            fixture.activeAdapter->capacityCalls == capacities,
            "production policy advertised or queried a warm backend");
        for (const auto& key : {prepareKey(), std::string{"invalid-old-client-key"}}) {
            const auto refused = session.prepareStandby(reserveSelection(), key);
            expect(refused.error == LocalAgentError::CapabilityUnavailable &&
                refused.sessionError == LocalAgentSessionError::UnsupportedProtocol &&
                refused.status.state == LocalAgentStandbyState::Unavailable,
                "old client bypassed production cold policy");
        }
        const LocalAgentTunnelIdentity active{.selection = activeSelection(), .generation = 1U,
            .interfaceId = fixture.activeAdapter->activeLuid};
        const LocalAgentTunnelIdentity reserve{.selection = reserveSelection(), .generation = 2U,
            .interfaceId = fixture.reserveAdapter->standbyLuid};
        expect(session.promoteStandby(active, reserve, promoteKey()).error == LocalAgentError::CapabilityUnavailable,
            "old client bypassed production promotion gate");
        expect(fixture.executor.queued() == 0U && !fixture.standbyHealthProbe->armed &&
            fixture.healthProbe->armed == primaryProbe && fixture.activeAdapter->events == events &&
            fixture.reserveAdapter->events == reserveEvents && fixture.standbyJournal->calls == journalCalls &&
            fixture.activeAdapter->activeHandle == activeHandle && !fixture.activeAdapter->activeSuspended &&
            fixture.reserveAdapter->standbyHandle == InvalidVpnInstanceHandle,
            "production standby refusal touched native route/guard/probe ownership");
        expect(session.health().succeeded() && session.activeSelection() == activeSelection(),
            "production standby refusal damaged primary readiness");
        expect(session.disconnect(disconnectKey()).succeeded() && session.acknowledge(disconnectKey()) &&
            session.connect(reserveSelection(), connectKey('2')).succeeded(),
            "production cold policy prevented Stop or subsequent cold Connect");
    }
}

void productionColdPolicyStillRecoversLegacyWarmStandbyDebt()
{
    StandbySessionFixture fixture;
    {
        auto oldSession = fixture.makeSession();
        fixture.recoverAndConnect(oldSession);
        (void)prepareReadyReserve(fixture, oldSession);
        // Leave real native-role debt through the old process lifetime. An
        // ordinary successful destructor would remove the reserve before the
        // new production policy ever had a chance to demonstrate recovery.
        fixture.adapter->destroyError = VpnAdapterError::CleanupFailure;
    }
    expect(fixture.standbyJournal->record.has_value() &&
        fixture.adapter->activeHandle != InvalidVpnInstanceHandle &&
        fixture.adapter->standbyHandle != InvalidVpnInstanceHandle,
        "legacy warm fixture did not retain native roles and durable receipt");
    fixture.adapter->destroyError = VpnAdapterError::None;
    WindowsWireGuardSession restarted(fixture.material, fixture.stageJournal, fixture.sessionJournal,
        fixture.adapters, fixture.healthProbe, {}, {}, {}, {}, {}, fixture.standbyJournal, fixture.executor.callback(),
        {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::ColdFailover);
    expect(!restarted.extensionCapabilities().available && restarted.recover().succeeded() &&
        !fixture.standbyJournal->record && fixture.adapter->activeHandle == InvalidVpnInstanceHandle &&
        fixture.adapter->standbyHandle == InvalidVpnInstanceHandle &&
        contains(fixture.standbyJournal->calls, "recovered-cleanup"),
        "cold production policy abandoned existing warm standby cleanup debt");
}

void independentReserveProofRequiresItsOwnCurrentProducer()
{
    using devour::agent::EgressProofKind;
    StandbySessionFixture fixture;
    fixture.standbyHealthProbe->sampleResult = {.ready = true, .lastProofError = 12175U};
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);
    const auto identities = prepareReadyReserve(fixture, session);
    auto observed = session.standbyHealth();
    expect(observed.reserveHealth && !observed.reserveHealth->probeFresh &&
        !observed.reserveHealth->dnsHealthy && !observed.reserveHealth->egressProbeHealthy &&
        !observed.reserveHealth->probeAgeMilliseconds && observed.reserveHealth->lastProofError == 12175U &&
        observed.reserveHealth->proofKind == EgressProofKind::None,
        "native handshake or active probe fabricated standby internet proof");
    expect(fixture.standbyHealthProbe->armed && fixture.standbyHealthProbe->armed->interfaceBoundStandby &&
        fixture.standbyHealthProbe->armed->interfaceLuid == identities.second.interfaceId &&
        !fixture.standbyHealthProbe->armed->dnsServers.empty() && fixture.healthProbe->armed &&
        fixture.healthProbe->armed->interfaceLuid == identities.first.interfaceId,
        "standby probe lost its exact native interface or replaced the active worker");
    fixture.standbyHealthProbe->sampleResult = {.ready = true, .dnsHealthy = true,
        .egressHealthy = true, .sequence = 1U, .probeAgeMilliseconds = 10U, .actualExitRegion = "dk",
        .proofKind = EgressProofKind::Https};
    observed = session.standbyHealth();
    expect(observed.reserveHealth && observed.reserveHealth->probeFresh && observed.reserveHealth->dnsHealthy &&
        observed.reserveHealth->egressProbeHealthy && observed.reserveHealth->actualExitRegion == "dk" &&
        observed.reserveHealth->probeAgeMilliseconds == 10U && observed.reserveHealth->lastProofError == 0U &&
        observed.reserveHealth->proofKind == EgressProofKind::Https,
        "fresh independent standby DNS+HTTPS proof did not reach authenticated health");
    fixture.standbyHealthProbe->sampleResult = {.ready = true, .dnsHealthy = true,
        .egressHealthy = true, .sequence = 2U, .probeAgeMilliseconds = 15U, .proofKind = EgressProofKind::BoundUdpDns};
    observed = session.standbyHealth();
    expect(observed.reserveHealth && observed.reserveHealth->probeFresh && observed.reserveHealth->actualExitRegion.empty() &&
        observed.reserveHealth->probeAgeMilliseconds == 15U && observed.reserveHealth->proofKind == EgressProofKind::BoundUdpDns,
        "fresh independent UDP proof lost its kind or invented a country");
    fixture.standbyHealthProbe->sampleResult = {.probeAgeMilliseconds = 46000U, .lastProofError = 12175U,
        .proofKind = EgressProofKind::BoundUdpDns};
    observed = session.standbyHealth();
    expect(observed.reserveHealth && !observed.reserveHealth->probeFresh && observed.reserveHealth->actualExitRegion.empty() &&
        observed.reserveHealth->probeAgeMilliseconds == 46000U && observed.reserveHealth->proofKind == EgressProofKind::BoundUdpDns,
        "an aged proof lost diagnostic metadata or became fresh");
    expect(session.dropStandby(identities.second, dropKey()).succeeded() && !fixture.standbyHealthProbe->armed,
        "reserve cleanup left independent worker armed on a retired interface");
}

void userspaceReserveProofUsesNativeEngineEvidenceForEveryAlias()
{
    for (const auto& protocol : {"xray_client", "hysteria2", "hy2_adaptive", "amneziawg"}) {
        GenericStandbySessionFixture fixture("wg_adaptive", protocol);
        auto session = fixture.makeSession();
        (void)fixture.ready(session);
        fixture.reserveAdapter->standbyHealth.dnsHealthy = true;
        fixture.reserveAdapter->standbyHealth.egressProbeHealthy = true;
        fixture.reserveAdapter->standbyHealth.probeFresh = true;
        fixture.reserveAdapter->standbyHealth.actualExitRegion = "dk";
        const auto* descriptor = devour::agent::findProtocolDescriptor(protocol);
        const bool userspace = descriptor->engine == ProtocolEngineKind::XrayReality ||
            descriptor->engine == ProtocolEngineKind::Hysteria2;
        if (!userspace) fixture.standbyHealthProbe->sampleResult = {.ready = true,
            .dnsHealthy = true, .egressHealthy = true, .sequence = 5U, .actualExitRegion = "dk"};
        const auto observed = session.standbyHealth();
        expect(observed.reserveHealth && observed.reserveHealth->probeFresh && observed.reserveHealth->dnsHealthy &&
            observed.reserveHealth->egressProbeHealthy && observed.reserveHealth->actualExitRegion == "dk",
            "a supported native reserve alias lost fresh independent path evidence");
        fixture.reserveAdapter->standbyHealth.probeFresh = false;
        fixture.standbyHealthProbe->sampleResult = {};
        const auto stale = session.standbyHealth();
        expect(stale.reserveHealth && !stale.reserveHealth->probeFresh && stale.reserveHealth->actualExitRegion.empty(),
            "a supported native reserve alias reused stale path evidence");
    }
}

void prepareHealthDropReserveLifecycle()
{
    StandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);

    const auto identities = prepareReadyReserve(fixture, session);
    const auto dropped = session.dropStandby(identities.second, dropKey());
    expect(dropped.succeeded(), "drop standby failed");
    expect(dropped.status.state == LocalAgentStandbyState::Empty,
        "drop standby did not publish Empty");
    expect(!dropped.status.reserve.has_value(),
        "drop standby retained reserve identity");
    expect(session.standbyOperationAwaitingAcknowledgement(dropKey()),
        "drop standby did not require receipt ACK");
    expect(session.acknowledgeStandby(dropKey()),
        "drop standby ACK failed");
    expect(!session.standbyOperationAwaitingAcknowledgement(dropKey()),
        "drop standby ACK did not clear receipt");
    expect(fixture.adapter->standbyHandle == InvalidVpnInstanceHandle,
        "drop standby did not destroy reserve handle");
    expect(contains(fixture.standbyJournal->calls, "drop:" + dropKey()) &&
            contains(fixture.standbyJournal->calls, "drop-applied:" + dropKey()),
        "drop standby WAL phases were not recorded");
}

void prepareRejectsSameEntrySameDomainMissingDomainAndWrongScope()
{
    {
        StandbySessionFixture fixture([](StageProfileRequest& request) {
            request.candidates[1].entryCode = request.candidates[0].entryCode;
        });
        if (fixture.stageAccepted) {
            auto session = fixture.makeSession();
            fixture.recoverAndConnect(session);
            const auto result = session.prepareStandby(reserveSelection(), prepareKey('2'));
            expect(!result.succeeded() && fixture.executor.queued() == 0U,
                "prepare accepted reserve on the same entry");
        }
    }
    {
        StandbySessionFixture fixture([](StageProfileRequest& request) {
            request.candidates[1].faultDomain = request.candidates[0].faultDomain;
        });
        if (fixture.stageAccepted) {
            auto session = fixture.makeSession();
            fixture.recoverAndConnect(session);
            const auto result = session.prepareStandby(reserveSelection(), prepareKey('3'));
            expect(!result.succeeded() && fixture.executor.queued() == 0U,
                "prepare accepted reserve in the same fault domain");
        }
    }
    {
        StandbySessionFixture fixture([](StageProfileRequest& request) {
            request.candidates[1].faultDomain.clear();
        });
        if (fixture.stageAccepted) {
            auto session = fixture.makeSession();
            fixture.recoverAndConnect(session);
            const auto result = session.prepareStandby(reserveSelection(), prepareKey('4'));
            expect(!result.succeeded() && fixture.executor.queued() == 0U,
                "prepare accepted reserve with missing fault domain");
        }
    }
    {
        StandbySessionFixture fixture;
        auto session = fixture.makeSession();
        fixture.recoverAndConnect(session);
        auto wrongScope = reserveSelection();
        wrongScope.manifestVersion = 43U;
        const auto result = session.prepareStandby(wrongScope, prepareKey('5'));
        expect(!result.succeeded() && fixture.executor.queued() == 0U,
            "prepare accepted reserve outside active profile scope");
    }
}

void initialReserveWithoutHandshakeStaysPreparingUntilCurrentHealthIsFresh()
{
    StandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);

    fixture.adapter->standbyHealth.engineHealthy = true;
    fixture.adapter->standbyHealth.nativeAuthenticated = false;
    fixture.adapter->standbyHealth.rxObserved = false;
    fixture.adapter->standbyHealth.rxBytes = 0U;
    fixture.adapter->standbyHealth.txBytes = 64U;
    const auto requested = session.prepareStandby(reserveSelection(), prepareKey('6'));
    expect(requested.succeeded(), "initial no-handshake prepare request failed");
    expect(requested.status.state == LocalAgentStandbyState::Preparing,
        "initial no-handshake prepare did not publish Preparing");
    const auto initialActive = requireActive(requested.status);
    expect(fixture.executor.queued() == 1U,
        "initial no-handshake prepare did not enqueue worker");
    fixture.executor.runOne();

    const auto afterInitialSample = session.standbyHealth();
    expect(afterInitialSample.succeeded() &&
            afterInitialSample.status.state == LocalAgentStandbyState::Preparing,
        "initial unauthenticated reserve sample did not stay Preparing");
    expect(fixture.adapter->standbyHandle != InvalidVpnInstanceHandle,
        "initial unauthenticated reserve sample destroyed the pending handle");
    expect(!contains(fixture.adapter->events,
            "destroy:" + std::to_string(fixture.adapter->standbyHandle)),
        "initial unauthenticated reserve sample attempted cleanup");
    expect(fixture.standbyJournal->record.has_value() &&
            fixture.standbyJournal->record->phase ==
                WindowsWireGuardStandbyJournalPhase::ReservePreparing,
        "initial unauthenticated reserve sample advanced WAL out of Preparing");

    const auto pendingHandle = fixture.adapter->standbyHandle;
    fixture.adapter->standbyHealth.nativeAuthenticated = true;
    fixture.adapter->standbyHealth.rxObserved = true;
    fixture.adapter->standbyHealth.rxBytes = 128U;
    fixture.adapter->standbyHealth.txBytes = 256U;
    const auto ready = session.standbyHealth();
    expect(ready.succeeded() &&
            ready.status.state == LocalAgentStandbyState::Ready,
        "current fresh native health did not publish pending reserve Ready");
    const auto readyActive = requireActive(ready.status);
    const auto readyReserve = requireReserve(ready.status);
    expect(readyActive == initialActive,
        "initial no-handshake retry changed active identity");
    expect(readyReserve.interfaceId == fixture.adapter->standbyLuid &&
            readyReserve.generation != 0U,
        "current fresh native health published invalid reserve identity");
    expect(fixture.adapter->standbyHandle == pendingHandle,
        "current fresh native health recreated standby instead of reusing pending handle");
    expect(fixture.standbyJournal->record.has_value() &&
            fixture.standbyJournal->record->phase ==
                WindowsWireGuardStandbyJournalPhase::ReserveReady &&
            fixture.standbyJournal->record->reserve == readyReserve,
        "current fresh native health did not persist Ready for the pending reserve");
}

void readyReserveThatTurnsStaleMustNotPromote()
{
    StandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);

    const auto identities = prepareReadyReserve(fixture, session, prepareKey('7'));
    fixture.adapter->standbyHealth.nativeAuthenticated = false;
    fixture.adapter->standbyHealth.rxObserved = false;
    const auto promoted = session.promoteStandby(
        identities.first, identities.second, promoteKey('1'));
    expect(!promoted.succeeded() && !promoted.promoted,
        "stale ready reserve was promoted");
    expect(!fixture.adapter->promotedStandby,
        "stale ready reserve reached native promote");
    expect(fixture.standbyJournal->record.has_value() &&
            (fixture.standbyJournal->record->phase ==
                 WindowsWireGuardStandbyJournalPhase::RolledBack ||
             fixture.standbyJournal->record->phase ==
                 WindowsWireGuardStandbyJournalPhase::ProtectedTerminal),
        "stale ready reserve promotion did not leave terminal WAL evidence");
}

void staleReserveCleanupFailureRetainsDebt()
{
    StandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);

    fixture.adapter->standbyHealth.nativeAuthenticated = false;
    fixture.adapter->standbyHealth.rxObserved = false;
    fixture.adapter->standbyHealth.hardFailure = true;
    fixture.adapter->destroyError = VpnAdapterError::CleanupFailure;
    const auto requested = session.prepareStandby(reserveSelection(), prepareKey('6'));
    expect(requested.succeeded(), "cleanup-debt prepare request should be accepted");
    fixture.executor.runOne();

    const auto health = session.standbyHealth();
    expect(!health.succeeded() &&
            health.status.state == LocalAgentStandbyState::ProtectedTerminal,
        "failed late-worker cleanup did not publish protected terminal");
    expect(fixture.adapter->standbyHandle != InvalidVpnInstanceHandle,
        "failed cleanup forgot the reserve handle debt");
    expect(fixture.standbyJournal->record.has_value() &&
            fixture.standbyJournal->record->phase ==
                WindowsWireGuardStandbyJournalPhase::ProtectedTerminal &&
            fixture.standbyJournal->record->adapterError ==
                VpnAdapterError::CleanupFailure,
        "failed cleanup did not retain durable protected WAL evidence");
    expect(health.status.reserve.has_value(),
        "failed cleanup did not retain reserve identity for retry");

    fixture.adapter->destroyError = VpnAdapterError::None;
    const auto retriedDrop =
        session.dropStandby(*health.status.reserve, dropKey('9'));
    expect(retriedDrop.succeeded() &&
            retriedDrop.status.state == LocalAgentStandbyState::Empty,
        "retry drop after retained cleanup debt failed");
    expect(fixture.adapter->standbyHandle == InvalidVpnInstanceHandle,
        "retry drop did not release retained standby handle");
}

void realFailedPrepareRequiresExactDropThenAllowsReadyReplenishment()
{
    for (const bool nativeCreated : {false, true}) {
        RealJournalStandbySessionFixture fixture;
        auto session = fixture.makeSession();
        fixture.recoverAndConnect(session);
        const auto active = fixture.adapter->activeHandle;
        if (nativeCreated) {
            fixture.adapter->standbyHealth.hardFailure = true;
            fixture.adapter->standbyHealth.error = VpnAdapterError::NetworkGuardFailure;
        } else {
            fixture.adapter->createError = VpnAdapterError::NetworkGuardFailure;
        }
        const auto requested = session.prepareStandby(reserveSelection(), prepareKey('6'));
        expect(requested.succeeded(), "real failed prepare was not scheduled");
        fixture.executor.runOne();
        const auto failed = session.standbyHealth();
        expect(failed.status.state == LocalAgentStandbyState::ProtectedTerminal && failed.status.reserve &&
            failed.status.active && fixture.adapter->activeHandle == active,
            "failed prepare lost exact cleanup role or disturbed active");
        const auto primaryHealth = session.health();
        expect(primaryHealth.succeeded() && primaryHealth.snapshot &&
            primaryHealth.snapshot->selection == activeSelection() && primaryHealth.snapshot->engineHealthy &&
            !primaryHealth.snapshot->hardFailure,
            "standby terminal cleanup debt poisoned healthy active telemetry");
        const auto replay = session.prepareStandby(reserveSelection(), prepareKey('6'));
        expect(!replay.succeeded() && replay.status.state == LocalAgentStandbyState::ProtectedTerminal &&
            replay.adapterErrorCode == "network_guard_failure" && fixture.executor.queued() == 0U,
            "failed prepare replay invented Ready or repeated native create");
        auto wrong = *failed.status.reserve;
        ++wrong.generation;
        expect(!session.dropStandby(wrong, dropKey('7')).succeeded(),
            "failed prepare drop accepted a different generation");
        expect(session.dropStandby(*failed.status.reserve, dropKey('7')).succeeded() &&
            session.acknowledgeStandby(dropKey('7')),
            "real protected prepare WAL could not finish exact cleanup");
        fixture.adapter->createError = VpnAdapterError::None;
        fixture.adapter->standbyHealth.hardFailure = false;
        fixture.adapter->standbyHealth.error = VpnAdapterError::None;
        expect(session.prepareStandby(reserveSelection(), prepareKey('8')).succeeded(),
            "cleaned prepare WAL blocked replenishment");
        fixture.executor.runOne();
        expect(session.standbyHealth().status.state == LocalAgentStandbyState::Ready &&
            fixture.adapter->activeHandle == active && session.activeSelection() == activeSelection(),
            "replenished reserve did not become Ready beside the original active");
    }
}

void capabilitySnapshotsBoundUniqueEngineCallsAndPreserveAliasPairs()
{
    GenericStandbySessionFixture fixture("wg_adaptive", "amneziawg");
    auto session = fixture.makeSession();
    for (const auto& registration : fixture.adapters->registrations()) {
        const auto adapter = std::static_pointer_cast<FakeStandbyAdapter>(registration.adapter);
        adapter->capacityCalls = adapter->standbySupportCalls = adapter->activeHandoverSupportCalls = adapter->credentialAdmissionCalls = 0U;
    }
    const auto capabilities = session.extensionCapabilities();
    const auto protocols = fixture.adapters->supportedProtocolCodes();
    expect(capabilities.protocolPairs.size() == protocols.size() * protocols.size(),
        "capability snapshot lost supported pair aliases");
    std::size_t index = 0U;
    for (const auto& active : protocols) {
        for (const auto& reserve : protocols) {
            const auto& pair = capabilities.protocolPairs.at(index++);
            expect(pair.activeProtocol == active && pair.reserveProtocol == reserve,
                "capability snapshot changed pair expansion or ordering");
        }
    }
    for (const auto& registration : fixture.adapters->registrations()) {
        const auto adapter = std::static_pointer_cast<FakeStandbyAdapter>(registration.adapter);
        expect(adapter->capacityCalls == 1U && adapter->standbySupportCalls == 1U &&
            adapter->activeHandoverSupportCalls == 1U && adapter->credentialAdmissionCalls == 1U,
            "capability discovery repeated engine queries per protocol pair or alias");
    }
    fixture.reserveAdapter->maximumCapacity = 1U;
    fixture.activeAdapter->activeHandoverSupported = false;
    const auto restricted = session.extensionCapabilities();
    for (const auto& active : protocols) {
        for (const auto& reserve : protocols) {
            const auto activeAdapter = std::static_pointer_cast<FakeStandbyAdapter>(fixture.adapters->adapterFor(active));
            const auto reserveAdapter = std::static_pointer_cast<FakeStandbyAdapter>(fixture.adapters->adapterFor(reserve));
            const bool expected = activeAdapter->activeHandoverSupported.value_or(activeAdapter->standbySupported) &&
                reserveAdapter->standbySupported && activeAdapter->admissionAvailable && reserveAdapter->admissionAvailable &&
                activeAdapter->maximumCapacity != 0U && reserveAdapter->maximumCapacity != 0U &&
                (activeAdapter != reserveAdapter || activeAdapter->maximumCapacity >= 2U);
            expect(devour::agent::localAgentStandbyPairSupported(restricted, active, reserve) == expected,
                "snapshot changed active-only handover or same-engine capacity admission");
        }
    }
}

void failedCreateQuarantineHandleRemainsAddressableUntilExactCleanup()
{
    RealJournalStandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);
    const auto active = fixture.adapter->activeHandle;
    fixture.adapter->createError = VpnAdapterError::CleanupFailure;
    fixture.adapter->quarantineFailedStandbyCreate = true;
    fixture.adapter->destroyError = VpnAdapterError::CleanupFailure;
    expect(session.prepareStandby(reserveSelection(), prepareKey('9')).succeeded(), "quarantine prepare failed");
    fixture.executor.runOne();
    const auto failed = session.standbyHealth();
    const auto quarantined = fixture.adapter->standbyHandle;
    expect(failed.status.state == LocalAgentStandbyState::ProtectedTerminal && failed.status.reserve &&
        quarantined != InvalidVpnInstanceHandle &&
        contains(fixture.adapter->events, "destroy:" + std::to_string(quarantined)),
        "failed create lost the quarantined exact handle");
    expect(!session.dropStandby(*failed.status.reserve, dropKey('9')).succeeded() &&
        fixture.adapter->standbyHandle == quarantined && fixture.adapter->activeHandle == active,
        "failed exact cleanup erased quarantine debt or active ownership");
    fixture.adapter->destroyError = VpnAdapterError::None;
    expect(session.dropStandby(*failed.status.reserve, dropKey('9')).succeeded() &&
        fixture.adapter->standbyHandle == InvalidVpnInstanceHandle && fixture.adapter->activeHandle == active,
        "same-key cleanup did not destroy the quarantined reserve alone");
}

void noHandlePrepareTimeoutRequiresAllRoleCleanupProof()
{
    RealJournalStandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);
    const auto active = fixture.adapter->activeHandle;
    fixture.adapter->createError = VpnAdapterError::AdapterOperationTimedOut;
    expect(session.prepareStandby(reserveSelection(), prepareKey('a')).succeeded(), "timeout prepare failed");
    fixture.executor.runOne();
    const auto failed = session.standbyHealth();
    expect(failed.status.reserve && failed.status.state == LocalAgentStandbyState::ProtectedTerminal &&
        !session.dropStandby(*failed.status.reserve, dropKey('a')).succeeded() &&
        fixture.adapter->activeHandle == active,
        "no-handle timeout was treated as scoped cleanup proof");
    expect(session.disconnect(disconnectKey('a')).succeeded() &&
        fixture.adapter->activeHandle == InvalidVpnInstanceHandle &&
        contains(fixture.adapter->events, "destroy-all"),
        "all-role Stop could not settle unaddressable timeout cleanup");
}

void finishedLateCreateFreesTheReserveWithoutStoppingTheActiveTunnel()
{
    for (const bool canceled : {false, true}) {
        RealJournalStandbySessionFixture fixture;
        auto session = fixture.makeSession();
        fixture.recoverAndConnect(session);
        const auto active = fixture.adapter->activeHandle;
        fixture.adapter->createError = VpnAdapterError::AdapterOperationTimedOut;
        const auto preparing = session.prepareStandby(reserveSelection(), prepareKey('a'));
        expect(preparing.succeeded() && preparing.status.reserve, "late create fixture did not prepare");
        const auto reserve = *preparing.status.reserve;
        if (canceled) {
            std::atomic<bool> entered{false};
            std::atomic<bool> release{false};
            fixture.adapter->onBeforeStandbyCreate = [&] {
                entered.store(true, std::memory_order_release);
                while (!release.load(std::memory_order_acquire)) std::this_thread::yield();
            };
            std::thread worker([&] { fixture.executor.runOne(); });
            const bool started = waitForTrue(entered, std::chrono::seconds(2));
            const bool dropped = session.dropStandby(reserve, dropKey('a')).succeeded();
            release.store(true, std::memory_order_release);
            worker.join();
            fixture.adapter->onBeforeStandbyCreate = {};
            expect(started && !dropped, "an unfinished create was reported as dropped");
        } else {
            fixture.executor.runOne();
        }
        expect(!session.dropStandby(reserve, dropKey('a')).succeeded(),
            "an unproven late create was reported as cleaned");
        fixture.adapter->creationSettled = true;
        expect(session.dropStandby(reserve, dropKey('a')).succeeded() &&
                session.acknowledgeStandby(dropKey('a')) && fixture.adapter->activeHandle == active &&
                !contains(fixture.adapter->events, "destroy-all"),
            "a finished late create kept the reserve blocked or disturbed the active tunnel");
        fixture.adapter->createError = VpnAdapterError::None;
        expect(session.prepareStandby(reserveSelection(), prepareKey('b')).succeeded(),
            "the freed reserve could not be prepared again");
        fixture.executor.runOne();
        expect(session.standbyHealth().status.state == LocalAgentStandbyState::Ready &&
                fixture.adapter->activeHandle == active,
            "the reserve did not return after a late create had finished");
    }
}

void cancelledInflightAmbiguousNoHandlePrepareRetainsTerminalWal()
{
    for (const auto error : {VpnAdapterError::CleanupFailure,
             VpnAdapterError::AdapterOperationTimedOut, VpnAdapterError::RetirementDebt,
             VpnAdapterError::AdapterCreationFailure}) {
        RealJournalStandbySessionFixture fixture;
        auto session = fixture.makeSession();
        fixture.recoverAndConnect(session);
        const auto active = fixture.adapter->activeHandle;
        fixture.adapter->createError = error;
        fixture.adapter->throwBeforeStandbyCreate = error == VpnAdapterError::AdapterCreationFailure;
        std::atomic<bool> enteredCreate{false};
        std::atomic<bool> releaseCreate{false};
        fixture.adapter->onBeforeStandbyCreate = [&] {
            enteredCreate.store(true, std::memory_order_release);
            while (!releaseCreate.load(std::memory_order_acquire)) {
                std::this_thread::yield();
            }
        };
        const auto preparing = session.prepareStandby(reserveSelection(), prepareKey('a'));
        expect(preparing.succeeded() && preparing.status.reserve,
            "ambiguous cancellation prepare did not retain its pending identity");
        const auto reserve = *preparing.status.reserve;
        std::thread worker([&] { fixture.executor.runOne(); });
        const bool entered = waitForTrue(enteredCreate, std::chrono::seconds(2));
        const auto cancelled = session.dropStandby(reserve, dropKey('a'));
        releaseCreate.store(true, std::memory_order_release);
        worker.join();
        expect(entered && !cancelled.succeeded() &&
                cancelled.status.state == LocalAgentStandbyState::ProtectedTerminal,
            "inflight canceled create was reported as a successful DropReserve");

        const auto terminal = session.standbyHealth();
        expect(!terminal.succeeded() && terminal.status.reserve == preparing.status.reserve &&
                terminal.status.state == LocalAgentStandbyState::ProtectedTerminal &&
                fixture.adapter->activeHandle == active,
            "ambiguous no-handle completion forgot reserve ownership or disturbed active");
        for (int replay = 0; replay < 3; ++replay) {
            const auto dropped = session.dropStandby(reserve, dropKey('a'));
            const auto wal = fixture.standbyJournal->load();
            expect(!dropped.succeeded() &&
                    dropped.sessionError == LocalAgentSessionError::CleanupFailure &&
                    dropped.status.state == LocalAgentStandbyState::ProtectedTerminal &&
                    dropped.status.reserve == preparing.status.reserve && wal.loaded() &&
                    wal.record->phase == WindowsWireGuardStandbyJournalPhase::ProtectedTerminal &&
                    wal.record->protectedTerminal && wal.record->idempotencyKey == dropKey('a'),
                "ambiguous cancellation replay advanced its terminal WAL to DropApplied");
        }
        expect(session.acknowledgeStandby(dropKey('a')),
            "ambiguous cancellation error receipt could not be acknowledged");
        expect(!session.dropStandby(reserve, dropKey('a')).succeeded() &&
                !session.dropStandby(reserve, dropKey('b')).succeeded(),
            "ACK or a new drop key turned ambiguous cleanup into success");
        expect(!session.prepareStandby(reserveSelection(), prepareKey('a')).succeeded() &&
                !session.prepareStandby(reserveSelection(), prepareKey('b')).succeeded() &&
                fixture.executor.queued() == 0U,
            "ambiguous cancellation made its WAL reusable or scheduled another create");
        const auto retainedWal = fixture.standbyJournal->load();
        expect(retainedWal.loaded() && retainedWal.record->protectedTerminal &&
                retainedWal.record->phase != WindowsWireGuardStandbyJournalPhase::DropApplied &&
                fixture.adapter->activeHandle == active &&
                !contains(fixture.adapter->events, "destroy:0"),
            "scoped cancellation used no-handle sentinel cleanup as proof or erased debt");

        expect(session.disconnect(disconnectKey('a')).succeeded() &&
                contains(fixture.adapter->events, "destroy-all") &&
                fixture.standbyJournal->load().error == WindowsWireGuardStandbyJournalError::NotFound,
            "all-role cleanup proof could not settle canceled ambiguous debt");
        fixture.adapter->createError = VpnAdapterError::None;
        fixture.adapter->throwBeforeStandbyCreate = false;
        fixture.adapter->onBeforeStandbyCreate = {};
        expect(session.acknowledge(disconnectKey('a')) &&
                session.connect(activeSelection(), connectKey('b')).succeeded() &&
                session.prepareStandby(reserveSelection(), prepareKey('b')).succeeded(),
            "proven all-role cleanup did not restore reserve reuse");
        fixture.executor.runOne();
        expect(session.standbyHealth().status.state == LocalAgentStandbyState::Ready,
            "reserve did not become ready after canceled cleanup was proven");
    }
}

void cancelledInflightPrepareCompletesDropAfterExactCleanupProof(const bool delivered)
{
    RealJournalStandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);
    const auto active = fixture.adapter->activeHandle;
    VpnInstanceHandle lateReserve{InvalidVpnInstanceHandle};
    std::atomic<bool> enteredCreate{false};
    std::atomic<bool> releaseCreate{false};
    fixture.adapter->onBeforeStandbyCreate = [&] {
        enteredCreate.store(true, std::memory_order_release);
        while (!releaseCreate.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
    };
    fixture.adapter->onStandbyCreated = [&] { lateReserve = fixture.adapter->standbyHandle; };
    const auto preparing = session.prepareStandby(reserveSelection(), prepareKey('a'));
    expect(preparing.succeeded() && preparing.status.reserve,
        "clean cancellation prepare did not retain pending identity");
    std::thread worker([&] { fixture.executor.runOne(); });
    const bool entered = waitForTrue(enteredCreate, std::chrono::seconds(2));
    const auto cancelled = session.dropStandby(*preparing.status.reserve, dropKey('a'));
    releaseCreate.store(true, std::memory_order_release);
    worker.join();
    expect(entered && !cancelled.succeeded(), "canceled worker was not held inflight");
    expect(lateReserve != InvalidVpnInstanceHandle &&
            fixture.adapter->standbyHandle == InvalidVpnInstanceHandle &&
            contains(fixture.adapter->events, "destroy:" + std::to_string(lateReserve)),
        "late successful create did not prove exact reserve destruction");
    // The client that received the failure asks again with a key of its own.
    if (delivered) expect(session.acknowledgeStandby(dropKey('a')), "failed drop receipt was not delivered");
    const auto retryKey = dropKey(delivered ? 'c' : 'a');
    const auto replay = session.dropStandby(*preparing.status.reserve, retryKey);
    const auto wal = fixture.standbyJournal->load();
    expect(replay.succeeded() && replay.status.state == LocalAgentStandbyState::Empty &&
            wal.loaded() && wal.record->phase == WindowsWireGuardStandbyJournalPhase::DropApplied &&
            wal.record->idempotencyKey == retryKey && fixture.adapter->activeHandle == active,
        "proven late cleanup did not finish the original DropReserve receipt");
    expect(session.acknowledgeStandby(retryKey) &&
            session.prepareStandby(reserveSelection(), prepareKey('b')).succeeded(),
        "proven late cleanup did not permit next reserve preparation");
    fixture.executor.runOne();
    expect(session.standbyHealth().status.state == LocalAgentStandbyState::Ready,
        "replacement reserve did not become ready after exact cleanup");
}

void throwingStandbyCreateDoesNotEscapeWorkerOrPublishCleanState()
{
    StandbySessionFixture fixture;
    std::atomic<unsigned> guardReleaseCalls{0U};
    auto session = WindowsWireGuardSession(
        fixture.material,
        fixture.stageJournal,
        fixture.sessionJournal,
        fixture.adapters,
        fixture.healthProbe,
        {},
        {},
        {},
        [&] {
            guardReleaseCalls.fetch_add(1U, std::memory_order_relaxed);
            return true;
        },
        devour::agent::WindowsTunnelRouteReader{},
        fixture.standbyJournal,
        fixture.executor.callback(), {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly);
    fixture.recoverAndConnect(session);
    const auto guardReleaseBaseline =
        guardReleaseCalls.load(std::memory_order_relaxed);

    fixture.adapter->throwBeforeStandbyCreate = true;
    const auto requested = session.prepareStandby(reserveSelection(), prepareKey('e'));
    expect(requested.succeeded(), "throwing create prepare request failed");
    expect(fixture.executor.queued() == 1U,
        "throwing create prepare did not enqueue worker");

    bool escaped = false;
    try {
        fixture.executor.runOne();
    } catch (...) {
        escaped = true;
    }
    expect(!escaped, "standby create exception escaped the worker");

    const auto health = session.standbyHealth();
    expect(!health.succeeded() &&
            health.status.state == LocalAgentStandbyState::ProtectedTerminal,
        "standby create exception published a clean standby state");
    expect(fixture.adapter->standbyHandle == InvalidVpnInstanceHandle,
        "standby create exception retained a handle that was never created");
    expect(fixture.standbyJournal->record.has_value() &&
            fixture.standbyJournal->record->phase ==
                WindowsWireGuardStandbyJournalPhase::ProtectedTerminal &&
            fixture.standbyJournal->record->result ==
                LocalAgentSessionError::AdapterFailure &&
            fixture.standbyJournal->record->adapterError ==
                VpnAdapterError::AdapterCreationFailure,
        "standby create exception did not publish durable adapter failure");
    expect(health.status.reserve &&
        !session.dropStandby(*health.status.reserve, dropKey('e')).succeeded() &&
        session.standbyHealth().status.state == LocalAgentStandbyState::ProtectedTerminal &&
        fixture.adapter->activeHandle != InvalidVpnInstanceHandle,
        "scoped drop claimed absence after an unaddressable throwing create");

    // The failed worker is already joined. Check Stop's result and native
    // guard ordering directly without racing an unrelated async dispatch.
    const auto stoppedResult = session.disconnect(disconnectKey('8'));
    expect(stoppedResult.succeeded(),
        "disconnect after terminal standby create exception failed");
    expect(guardReleaseCalls.load(std::memory_order_relaxed) ==
            guardReleaseBaseline,
        "global guard was released after terminal standby create exception");
}

void queuedPrepareDestroyedSessionCancelsBeforeAdapterMutation()
{
    StandbySessionFixture fixture;
    {
        auto session = std::unique_ptr<WindowsWireGuardSession>(
            new WindowsWireGuardSession(
            fixture.material,
            fixture.stageJournal,
            fixture.sessionJournal,
            fixture.adapters,
            fixture.healthProbe,
            {},
            {},
            {},
            {},
            {},
            fixture.standbyJournal,
            fixture.executor.callback(), {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly));
        fixture.recoverAndConnect(*session);

        const auto requested =
            session->prepareStandby(reserveSelection(), prepareKey('f'));
        expect(requested.succeeded(),
            "queued destruction prepare request failed");
        expect(fixture.executor.queued() == 1U,
            "queued destruction prepare did not enqueue worker");
    }

    fixture.executor.drain();
    expect(!contains(fixture.adapter->events,
            "create-standby:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
        "queued worker created standby after owning session was destroyed");
    expect(fixture.adapter->standbyHandle == InvalidVpnInstanceHandle,
        "queued worker retained standby handle after owning session was destroyed");
    expect(fixture.standbyJournal->record.has_value() &&
            fixture.standbyJournal->record->phase ==
                WindowsWireGuardStandbyJournalPhase::ReservePreparing,
        "queued worker published standby WAL after owning session was destroyed");
}

void inflightPrepareDestroyedSessionReturnsAndLateCleansWithSharedState()
{
    StandbySessionFixture fixture;
    std::atomic<unsigned> guardReleaseCalls{0U};
    auto session = std::unique_ptr<WindowsWireGuardSession>(
        new WindowsWireGuardSession(
        fixture.material,
        fixture.stageJournal,
        fixture.sessionJournal,
        fixture.adapters,
        fixture.healthProbe,
        {},
        {},
        {},
        [&] {
            guardReleaseCalls.fetch_add(1U, std::memory_order_relaxed);
            return true;
        },
        {},
        fixture.standbyJournal,
        fixture.executor.callback(), {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly));
    fixture.recoverAndConnect(*session);
    const auto guardReleaseBaseline =
        guardReleaseCalls.load(std::memory_order_relaxed);

    std::atomic<bool> enteredCreate{false};
    std::atomic<bool> releaseCreate{false};
    fixture.adapter->onStandbyCreated = [&] {
        enteredCreate.store(true, std::memory_order_release);
        while (!releaseCreate.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
    };

    const auto requested = session->prepareStandby(reserveSelection(), prepareKey('a'));
    expect(requested.succeeded(), "inflight destruction prepare request failed");
    expect(fixture.executor.queued() == 1U,
        "inflight destruction prepare did not enqueue worker");

    // Futures join on destruction. Declare this before the release guard so
    // a failed bounded assertion releases the fake before joining teardown.
    std::future<bool> destroyed;
    std::jthread worker([&] {
        fixture.executor.runOne();
    });
    const ScopeExit releaseCreateOnExit([&] {
        releaseCreate.store(true, std::memory_order_release);
    });
    expect(waitForTrue(enteredCreate, std::chrono::milliseconds(500)),
        "standby worker did not enter blocked create before session destruction");

    destroyed = std::async(std::launch::async, [&] {
        session.reset();
        return true;
    });
    expect(destroyed.wait_for(std::chrono::milliseconds(500)) ==
            std::future_status::ready,
        "session destructor waited behind inflight standby create");
    expect(destroyed.get(), "session destructor task failed");
    expect(guardReleaseCalls.load(std::memory_order_relaxed) ==
            guardReleaseBaseline,
        "global guard was released while destroyed session's worker could mutate");

    releaseCreate.store(true, std::memory_order_release);
    worker.join();
    expect(fixture.adapter->standbyHandle == InvalidVpnInstanceHandle,
        "late worker did not clean standby created after session destruction");
    expect(!contains(fixture.standbyJournal->calls,
            "ready:" + prepareKey('a')),
        "late worker published ReserveReady after owning session was destroyed");
}

void lateStaleWorkerCleanupFailureAfterSessionDestructionHasDurableDebt()
{
    StandbySessionFixture fixture;
    std::atomic<unsigned> guardReleaseCalls{0U};
    const auto key = prepareKey('b');
    std::uint64_t reserveGeneration{0U};
    auto session = std::make_unique<WindowsWireGuardSession>(
        fixture.material,
        fixture.stageJournal,
        fixture.sessionJournal,
        fixture.adapters,
        fixture.healthProbe,
        std::shared_ptr<IWindowsWireGuardConnectWatchdog>{},
        std::shared_ptr<devour::failover::INetworkScopeProvider>{},
        std::shared_ptr<IProfileValidityClock>{},
        [&] {
            guardReleaseCalls.fetch_add(1U, std::memory_order_relaxed);
            return true;
        },
        devour::agent::WindowsTunnelRouteReader{},
        fixture.standbyJournal,
        fixture.executor.callback(),
        std::shared_ptr<devour::agent::IWindowsDiagnosticSteadyClock>{},
        devour::agent::WindowsForeignVpnRouteChecker{},
        std::shared_ptr<IWindowsTunnelHealthProbe>{},
        std::function<std::chrono::steady_clock::time_point()>{},
        devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly);
    fixture.recoverAndConnect(*session);
    const auto guardReleaseBaseline =
        guardReleaseCalls.load(std::memory_order_relaxed);

    std::atomic<bool> enteredCreate{false};
    std::atomic<bool> releaseCreate{false};
    fixture.adapter->onStandbyCreated = [&] {
        enteredCreate.store(true, std::memory_order_release);
        while (!releaseCreate.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
    };

    const auto requested = session->prepareStandby(reserveSelection(), key);
    expect(requested.succeeded(), "stale cleanup debt prepare request failed");
    expect(requested.status.reserve.has_value(),
        "stale cleanup debt prepare did not publish reserve identity");
    reserveGeneration = requested.status.reserve->generation;
    std::future<bool> destroyed;
    std::jthread worker([&] {
        fixture.executor.runOne();
    });
    const ScopeExit releaseCreateOnExit([&] {
        releaseCreate.store(true, std::memory_order_release);
    });
    expect(waitForTrue(enteredCreate, std::chrono::milliseconds(500)),
        "stale cleanup debt worker did not enter blocked create");

    destroyed = std::async(std::launch::async, [&] {
        session.reset();
        return true;
    });
    expect(destroyed.wait_for(std::chrono::milliseconds(500)) ==
            std::future_status::ready,
        "session destructor waited behind stale cleanup debt worker");
    expect(destroyed.get(), "session destructor task failed");

    fixture.adapter->destroyError = VpnAdapterError::CleanupFailure;
    releaseCreate.store(true, std::memory_order_release);
    worker.join();

    if (fixture.adapter->standbyHandle != InvalidVpnInstanceHandle) {
        expect(fixture.standbyJournal->record.has_value() &&
                fixture.standbyJournal->record->idempotencyKey == key &&
                fixture.standbyJournal->record->reserve.has_value() &&
                fixture.standbyJournal->record->reserve->generation ==
                    reserveGeneration &&
                fixture.standbyJournal->record->phase ==
                    WindowsWireGuardStandbyJournalPhase::ProtectedTerminal &&
                fixture.standbyJournal->record->adapterError ==
                    VpnAdapterError::CleanupFailure,
            "late stale worker cleanup failure left unreachable async-only debt");
    }
    expect(guardReleaseCalls.load(std::memory_order_relaxed) ==
            guardReleaseBaseline,
        "global guard was released while stale cleanup debt remained possible");
}

void disconnectCancelsQueuedPrepareAndLateWorkerDoesNotPublishReserve()
{
    StandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);

    const auto requested = session.prepareStandby(reserveSelection(), prepareKey('7'));
    expect(requested.succeeded(), "queued prepare failed");
    expect(fixture.executor.queued() == 1U, "queued prepare did not enqueue worker");
    const auto disconnected = session.disconnect(disconnectKey());
    expect(disconnected.succeeded(), "disconnect while prepare queued failed");

    fixture.executor.drain();
    const auto health = session.standbyHealth();
    expect(health.status.state == LocalAgentStandbyState::Empty ||
            health.status.state == LocalAgentStandbyState::Unavailable,
        "late reserve worker published after disconnect");
    expect(fixture.adapter->standbyHandle == InvalidVpnInstanceHandle,
        "late reserve worker left standby handle after disconnect");
    expect(!session.standbyOperationAwaitingAcknowledgement(prepareKey('7')),
        "canceled prepare still awaited ACK");
}

void disconnectDuringInflightReserveCreateDoesNotWaitOrPublish()
{
    RealJournalStandbySessionFixture fixture;
    std::atomic<unsigned> guardReleaseCalls{0U};
    auto session = WindowsWireGuardSession(
        fixture.material,
        fixture.stageJournal,
        fixture.sessionJournal,
        fixture.adapters,
        fixture.healthProbe,
        {},
        {},
        {},
        [&] {
            guardReleaseCalls.fetch_add(1U, std::memory_order_relaxed);
            return true;
        },
        {},
        fixture.standbyJournal,
        fixture.executor.callback(), {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly);
    fixture.recoverAndConnect(session);
    const auto guardReleaseBaseline =
        guardReleaseCalls.load(std::memory_order_relaxed);

    std::atomic<bool> enteredCreate{false};
    std::atomic<bool> releaseCreate{false};
    fixture.adapter->onStandbyCreated = [&] {
        enteredCreate.store(true, std::memory_order_release);
        while (!releaseCreate.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
    };

    const auto requested = session.prepareStandby(reserveSelection(), prepareKey('7'));
    expect(requested.succeeded(), "inflight create prepare request failed");
    expect(session.acknowledgeStandby(prepareKey('7')),
        "inflight prepare ACK failed");
    expect(fixture.executor.queued() == 1U,
        "inflight create prepare did not enqueue worker");
    std::jthread worker([&] {
        fixture.executor.runOne();
    });
    const ScopeExit releaseCreateOnExit([&] {
        releaseCreate.store(true, std::memory_order_release);
    });

    expect(waitForTrue(enteredCreate, std::chrono::seconds(5)),
        "standby worker did not enter blocked create");

    std::promise<void> stopDispatched;
    auto dispatched = stopDispatched.get_future();
    auto stopped = std::async(std::launch::async, [&] {
        stopDispatched.set_value();
        return session.disconnect(disconnectKey('3'));
    });
    // This scope guard must run before the future joins if dispatch or Stop
    // stalls. No native create is allowed to finish before a successful Stop.
    const ScopeExit unblockBeforeStopJoin([&] { releaseCreate.store(true, std::memory_order_release); });
    expect(dispatched.wait_for(std::chrono::seconds(5)) == std::future_status::ready,
        "Stop worker was never scheduled");
    const bool stopReturned =
        stopped.wait_for(std::chrono::seconds(5)) ==
        std::future_status::ready;
    const bool guardHeldWhileWorkerCouldMutate =
        guardReleaseCalls.load(std::memory_order_relaxed) ==
        guardReleaseBaseline;
    const bool activeStoppedWhileWorkerCouldMutate =
        stopReturned &&
        fixture.adapter->activeHandle == InvalidVpnInstanceHandle;
    const auto protectedDuringCreate = stopReturned
        ? session.releaseProtection(releaseKey('3'))
        : devour::agent::WindowsWireGuardSessionResult{
              .error = LocalAgentSessionError::CleanupFailure};
    releaseCreate.store(true, std::memory_order_release);
    const auto stopResult = stopped.get();
    expect(stopReturned, "disconnect waited behind inflight reserve create");
    expect(guardHeldWhileWorkerCouldMutate,
        "global guard was released while reserve worker could still mutate");
    expect(activeStoppedWhileWorkerCouldMutate,
        "Stop left active running while canceled reserve create was blocked");
    expect(!protectedDuringCreate.succeeded(),
        "protection released before canceled reserve worker completed");
    expect(stopResult.succeeded() ||
            stopResult.error == LocalAgentSessionError::CleanupFailure,
        "disconnect during inflight create returned unexpected error");
    worker.join();

    const auto retry = session.disconnect(disconnectKey('4'));
    expect(retry.succeeded(), "retry disconnect after inflight create did not clean debt");
    expect(fixture.standbyJournal->load().error ==
            WindowsWireGuardStandbyJournalError::NotFound,
        "repeated Stop retained canceled preparing WAL after cleanup proof");
    expect(fixture.adapter->standbyHandle == InvalidVpnInstanceHandle,
        "retry disconnect retained standby handle after inflight create");
    const auto health = session.standbyHealth();
    expect(health.status.state == LocalAgentStandbyState::Empty ||
            health.status.state == LocalAgentStandbyState::Unavailable,
        "inflight reserve worker published after disconnect cleanup");
    expect(guardReleaseCalls.load(std::memory_order_relaxed) ==
            guardReleaseBaseline,
        "global guard was released during inflight reserve cleanup");
}

void promotionWalFailuresRollbackBeforePublishAndProtectAfterPublish()
{
    const auto runWalFailure = [](
        const char prepareSuffix,
        const char promoteSuffix,
        const std::string& name,
        const std::function<void(FakeStandbyJournal&)>& inject,
        const bool postPublish) {
        StandbySessionFixture fixture;
        auto session = fixture.makeSession();
        fixture.recoverAndConnect(session);
        const auto identities =
            prepareReadyReserve(fixture, session, prepareKey(prepareSuffix));
        inject(*fixture.standbyJournal);
        const auto promoted = session.promoteStandby(
            identities.first, identities.second, promoteKey(promoteSuffix));
        expect(!promoted.succeeded() && !promoted.promoted,
            name + " unexpectedly promoted");
        expect(fixture.standbyJournal->record.has_value(),
            name + " lost promotion WAL evidence");
        if (postPublish) {
            expect(promoted.protectedTerminal &&
                    fixture.standbyJournal->record->phase ==
                        WindowsWireGuardStandbyJournalPhase::ProtectedTerminal,
                name + " did not enter protected terminal after publication boundary");
        } else {
            expect(promoted.rollbackAttempted && promoted.rollbackSucceeded &&
                    promoted.oldActiveRetained &&
                    fixture.standbyJournal->record->phase ==
                        WindowsWireGuardStandbyJournalPhase::RolledBack,
                name + " did not rollback to retained active before publication");
            expect(fixture.adapter->activeHandle != InvalidVpnInstanceHandle &&
                    fixture.adapter->standbyHandle == InvalidVpnInstanceHandle,
                name + " did not clean reserve and retain active");
        }
    };

    runWalFailure('8', '2', "freshness WAL failure",
        [](FakeStandbyJournal& journal) {
            journal.freshError =
                WindowsWireGuardStandbyJournalError::StorageFailure;
        },
        false);
    runWalFailure('9', '3', "old-suspended WAL failure",
        [](FakeStandbyJournal& journal) {
            journal.oldSuspendedError =
                WindowsWireGuardStandbyJournalError::StorageFailure;
        },
        false);
    runWalFailure('a', '4', "reserve-committed WAL failure",
        [](FakeStandbyJournal& journal) {
            journal.reserveCommittedError =
                WindowsWireGuardStandbyJournalError::StorageFailure;
        },
        false);
    runWalFailure('b', '5', "active-published WAL failure",
        [](FakeStandbyJournal& journal) {
            journal.activePublishedError =
                WindowsWireGuardStandbyJournalError::StorageFailure;
        },
        true);
    runWalFailure('c', '6', "old-destroyed WAL failure",
        [](FakeStandbyJournal& journal) {
            journal.oldDestroyedError =
                WindowsWireGuardStandbyJournalError::StorageFailure;
        },
        true);
}

void promotionNativeFailuresRollbackOrProtectByBoundary()
{
    const auto runNativeFailure = [](
        const char prepareSuffix,
        const char promoteSuffix,
        const std::string& name,
        const std::function<void(FakeStandbyAdapter&)>& inject,
        const bool expectedProtected) {
        StandbySessionFixture fixture;
        auto session = fixture.makeSession();
        fixture.recoverAndConnect(session);
        const auto identities =
            prepareReadyReserve(fixture, session, prepareKey(prepareSuffix));
        inject(*fixture.adapter);
        const auto promoted = session.promoteStandby(
            identities.first, identities.second, promoteKey(promoteSuffix));
        expect(!promoted.succeeded() && !promoted.promoted,
            name + " unexpectedly promoted");
        expect(fixture.standbyJournal->record.has_value() &&
                (fixture.standbyJournal->record->phase ==
                     WindowsWireGuardStandbyJournalPhase::RolledBack ||
                 fixture.standbyJournal->record->phase ==
                     WindowsWireGuardStandbyJournalPhase::ProtectedTerminal),
            name + " did not leave terminal WAL evidence");
        if (expectedProtected) {
            expect(promoted.protectedTerminal,
                name + " did not report protected terminal");
        } else {
            expect(promoted.rollbackAttempted && promoted.rollbackSucceeded &&
                    promoted.oldActiveRetained,
                name + " did not report successful rollback with old active retained");
        }
    };

    runNativeFailure('d', '7', "native suspend failure",
        [](FakeStandbyAdapter& adapter) {
            adapter.suspendError = VpnAdapterError::NetworkGuardFailure;
        },
        false);
    runNativeFailure('e', '8', "native promote failure",
        [](FakeStandbyAdapter& adapter) {
            adapter.promoteError = VpnAdapterError::NetworkCommitFailure;
        },
        false);
    runNativeFailure('f', '9', "native resume rollback failure",
        [](FakeStandbyAdapter& adapter) {
            adapter.promoteError = VpnAdapterError::NetworkCommitFailure;
            adapter.resumeError = VpnAdapterError::NetworkGuardFailure;
        },
        true);
    runNativeFailure('g', 'a', "native reserve cleanup failure",
        [](FakeStandbyAdapter& adapter) {
            adapter.promoteError = VpnAdapterError::NetworkCommitFailure;
            adapter.destroyError = VpnAdapterError::CleanupFailure;
        },
        true);
    runNativeFailure('h', 'b', "native old destroy failure",
        [](FakeStandbyAdapter& adapter) {
            adapter.destroyError = VpnAdapterError::CleanupFailure;
        },
        true);
}

void promotionRechecksReserveFreshnessImmediatelyBeforeNativePromote()
{
    {
        StandbySessionFixture fixture;
        auto session = fixture.makeSession();
        fixture.recoverAndConnect(session);
        const auto identities =
            prepareReadyReserve(fixture, session, prepareKey('1'));

        fixture.adapter->standbyHealth.nativeAuthenticated = false;
        fixture.adapter->standbyHealth.rxObserved = false;
        const auto promoted = session.promoteStandby(
            identities.first, identities.second, promoteKey('1'));
        expect(!promoted.succeeded() && !promoted.promoted,
            "promotion trusted stale ready reserve without immediate freshness recheck");
        expect(!fixture.adapter->promotedStandby &&
                !contains(fixture.adapter->events,
                    "promote:" + std::to_string(fixture.adapter->standbyHandle)),
            "promotion called native promote after reserve freshness was revoked");
        expect(fixture.standbyJournal->record.has_value() &&
                (fixture.standbyJournal->record->phase ==
                     WindowsWireGuardStandbyJournalPhase::RolledBack ||
                 fixture.standbyJournal->record->phase ==
                     WindowsWireGuardStandbyJournalPhase::ProtectedTerminal),
            "stale immediate freshness recheck did not leave terminal WAL evidence");
    }

    StandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);
    const auto identities = prepareReadyReserve(fixture, session, prepareKey('2'));
    const auto reserveHandle = fixture.adapter->standbyHandle;

    fixture.adapter->onSuspendActive = [&] {
        fixture.adapter->standbyHealth.nativeAuthenticated = false;
        fixture.adapter->standbyHealth.rxObserved = false;
    };
    const auto promoted = session.promoteStandby(
        identities.first, identities.second, promoteKey('2'));
    expect(!promoted.succeeded() && !promoted.promoted,
        "promotion trusted reserve health captured before old active suspend");
    expect(!fixture.adapter->promotedStandby &&
            !contains(fixture.adapter->events,
                "promote:" + std::to_string(reserveHandle)),
        "promotion called native promote after post-suspend freshness loss");
    expect(promoted.rollbackAttempted && promoted.rollbackSucceeded &&
            promoted.oldActiveRetained,
        "post-suspend freshness loss did not roll back to retained active");
    expect(fixture.adapter->activeHandle != InvalidVpnInstanceHandle &&
            fixture.adapter->standbyHandle == InvalidVpnInstanceHandle,
        "post-suspend freshness rollback did not keep only the old active");
    expect(fixture.standbyJournal->record.has_value() &&
            fixture.standbyJournal->record->phase ==
                WindowsWireGuardStandbyJournalPhase::RolledBack,
        "post-suspend freshness loss did not leave rolled-back WAL evidence");
}

void stopDuringBlockedPromotionDoesNotInterleaveOrReleaseGuard()
{
    StandbySessionFixture fixture;
    std::atomic<unsigned> guardReleaseCalls{0U};
    auto session = WindowsWireGuardSession(
        fixture.material,
        fixture.stageJournal,
        fixture.sessionJournal,
        fixture.adapters,
        fixture.healthProbe,
        {},
        {},
        {},
        [&] {
            guardReleaseCalls.fetch_add(1U, std::memory_order_relaxed);
            return true;
        },
        {},
        fixture.standbyJournal,
        fixture.executor.callback(), {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly);
    fixture.recoverAndConnect(session);
    const auto guardReleaseBaseline =
        guardReleaseCalls.load(std::memory_order_relaxed);
    const auto identities = prepareReadyReserve(fixture, session, prepareKey('2'));

    std::atomic<bool> enteredPromote{false};
    std::atomic<bool> releasePromote{false};
    fixture.adapter->onPromoteStandby = [&] {
        enteredPromote.store(true, std::memory_order_release);
        while (!releasePromote.load(std::memory_order_acquire)) {
            std::this_thread::yield();
        }
    };

    auto promoting = std::async(std::launch::async, [&] {
        return session.promoteStandby(
            identities.first, identities.second, promoteKey('2'));
    });
    const ScopeExit releasePromoteOnExit([&] {
        releasePromote.store(true, std::memory_order_release);
    });
    expect(waitForTrue(enteredPromote, std::chrono::milliseconds(500)),
        "promotion did not enter blocked native promote");

    auto stopping = std::async(std::launch::async, [&] {
        return session.disconnect(disconnectKey('5'));
    });
    const bool stopWaitedForPromotion =
        stopping.wait_for(std::chrono::milliseconds(100)) !=
        std::future_status::ready;
    const bool guardHeldWhilePromoteCouldMutate =
        guardReleaseCalls.load(std::memory_order_relaxed) ==
        guardReleaseBaseline;

    releasePromote.store(true, std::memory_order_release);
    const auto promoted = promoting.get();
    const auto stopped = stopping.get();
    expect(stopWaitedForPromotion,
        "stop interleaved while promotion native phase was blocked");
    expect(guardHeldWhilePromoteCouldMutate,
        "global guard was released while promotion native phase could still mutate");
    expect(promoted.succeeded() || promoted.protectedTerminal ||
            promoted.rollbackAttempted,
        "blocked promotion completed with an unclassified outcome");
    expect(stopped.succeeded() ||
            stopped.error == LocalAgentSessionError::CleanupFailure,
        "queued stop after blocked promotion returned unexpected error");
    expect(guardReleaseCalls.load(std::memory_order_relaxed) ==
            guardReleaseBaseline,
        "global guard was released during promotion/stop serialization");
}

void promotionValidatesExpectedIdentitiesAndPublishesReserveAsActive()
{
    StandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);
    auto identities = prepareReadyReserve(fixture, session, prepareKey('a'));

    auto wrongGeneration = identities.second;
    ++wrongGeneration.generation;
    const auto rejected = session.promoteStandby(
        identities.first, wrongGeneration, promoteKey('4'));
    expect(!rejected.succeeded(), "promotion accepted mismatched reserve generation");
    expect(!fixture.adapter->promotedStandby,
        "promotion touched adapter after identity mismatch");

    const auto oldActiveHandle = fixture.adapter->activeHandle;
    const auto originalReserveHandle = fixture.adapter->standbyHandle;
    fixture.adapter->standbyHealth.rxBytes = 7000U;
    fixture.adapter->standbyHealth.txBytes = 9000U;
    const auto promoted = session.promoteStandby(
        identities.first, identities.second, promoteKey('5'));
    expect(promoted.succeeded() && promoted.promoted,
        "promotion did not succeed");
    expect(promoted.status.state == LocalAgentStandbyState::Empty,
        "successful promotion did not clear reserve status");
    expect(fixture.adapter->promotedStandby,
        "adapter promoteStandby was not invoked");
    const auto suspended =
        std::find(fixture.adapter->events.begin(), fixture.adapter->events.end(),
            "suspend:" + std::to_string(oldActiveHandle));
    const auto nativePromoted =
        std::find(fixture.adapter->events.begin(), fixture.adapter->events.end(),
            "promote:" + std::to_string(originalReserveHandle));
    expect(suspended != fixture.adapter->events.end() &&
            nativePromoted != fixture.adapter->events.end() &&
            suspended < nativePromoted,
        "promotion did not suspend old active and promote reserve");
    expect(contains(fixture.standbyJournal->calls, "fresh:" + promoteKey('5')) &&
            contains(fixture.standbyJournal->calls, "suspended:" + promoteKey('5')) &&
            contains(fixture.standbyJournal->calls, "committed:" + promoteKey('5')) &&
            contains(fixture.standbyJournal->calls, "published:" + promoteKey('5')) &&
            contains(fixture.standbyJournal->calls, "destroyed:" + promoteKey('5')),
        "promotion WAL phases are incomplete");

    fixture.adapter->standbyHealth.rxBytes = 7000U;
    fixture.adapter->standbyHealth.txBytes = 9000U;
    const auto rawReady = session.health();
    expect(rawReady.succeeded() && rawReady.snapshot->selection == reserveSelection() &&
            !rawReady.snapshot->rxObserved && rawReady.snapshot->rxBytes == 0U &&
            rawReady.snapshot->txBytes == 0U,
        "promoted active did not use reserve selection with relative traffic baseline");
    const auto immediateWire = devour::agent::decodeLocalAgentResponse(devour::agent::encodeLocalAgentResponse({
        .requestId = "11111111-1111-4111-8111-111111111111", .counterHealth = rawReady}));
    expect(immediateWire.decoded() && immediateWire.value->counterHealth &&
        immediateWire.value->counterHealth->snapshot &&
        !immediateWire.value->counterHealth->snapshot->rxObserved &&
        immediateWire.value->counterHealth->snapshot->rxBytes == 0U,
        "immediate promoted health reused cumulative RX with a zero relative baseline and broke CBOR");
    fixture.adapter->standbyHealth.rxBytes = 7123U;
    fixture.adapter->standbyHealth.txBytes = 9456U;
    const auto relative = session.health();
    expect(relative.succeeded() && relative.snapshot->rxBytes == 123U &&
            relative.snapshot->txBytes == 456U,
        "promoted active traffic was not counted relative to promotion");
}

void promotionBaselinesTrafficAfterNativePromote()
{
    StandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);
    const auto identities = prepareReadyReserve(fixture, session, prepareKey('4'));

    fixture.adapter->standbyHealth.rxBytes = 7000U;
    fixture.adapter->standbyHealth.txBytes = 9000U;
    fixture.adapter->onPromoteStandby = [&] {
        fixture.adapter->standbyHealth.rxBytes = 7777U;
        fixture.adapter->standbyHealth.txBytes = 9999U;
    };
    const auto promoted = session.promoteStandby(
        identities.first, identities.second, promoteKey('3'));
    expect(promoted.succeeded() && promoted.promoted,
        "counter-changing promotion did not succeed");

    const auto assigned = session.health();
    expect(assigned.succeeded() &&
            assigned.snapshot->selection == reserveSelection() &&
            assigned.snapshot->rxBytes == 0U &&
            assigned.snapshot->txBytes == 0U,
        "promotion traffic baseline was captured before native promote");

    fixture.adapter->standbyHealth.rxBytes = 7890U;
    fixture.adapter->standbyHealth.txBytes = 10012U;
    const auto later = session.health();
    expect(later.succeeded() && later.snapshot->rxBytes == 113U &&
            later.snapshot->txBytes == 13U,
        "promoted active traffic did not use post-promote native baseline");
}

void promotionRearmsWatchdogAndPrimaryTransportUsesPromotedBindingAfterAck()
{
    ValidityStandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverConnectAcknowledgeAndEstablish(session);
    const auto releaseBaseline = fixture.releaseCalls;

    const auto oldBinding = session.primaryVpnTransport();
    expect(oldBinding.has_value() &&
            oldBinding->route.interfaceId == fixture.adapter->activeLuid &&
            fixture.lastRouteLuid == fixture.adapter->activeLuid,
        "validity fixture did not expose initial active primary binding");
    const auto oldRouteReads = fixture.routeReadCalls;
    const auto identities = prepareReadyReserve(fixture, session, prepareKey('8'));
    const auto reserveHandle = fixture.adapter->standbyHandle;
    const auto reserveLuid = fixture.adapter->standbyLuid;

    const auto promoted = session.promoteStandby(
        identities.first, identities.second, promoteKey('8'));
    expect(promoted.succeeded() && promoted.promoted,
        "validity promotion did not succeed");
    expect(fixture.watchdog->callbacks.size() == 2U,
        "promotion did not arm a fresh continuation watchdog");

    const auto preAckBinding = session.primaryVpnTransport();
    expect(!preAckBinding.has_value() &&
            fixture.routeReadCalls == oldRouteReads,
        "promotion exposed primary transport before mirrored promotion ACK");

    expect(fixture.watchdog->evaluate(0U, true) ==
            WindowsWireGuardConnectWatchdogDecision::Stop,
        "old-generation watchdog callback did not retire itself after promotion");
    expect(fixture.adapter->standbyHandle == reserveHandle,
        "old-generation watchdog callback killed the promoted active handle");

    expect(session.acknowledgeStandby(promoteKey('8')),
        "promotion standby ACK failed");
    const auto promotedBinding = session.primaryVpnTransport();
    expect(promotedBinding.has_value() &&
            promotedBinding->route.selection == reserveSelection() &&
            promotedBinding->route.interfaceId == reserveLuid &&
            promotedBinding->instanceHandle == reserveHandle &&
            fixture.lastRouteLuid == reserveLuid,
        "primary transport did not bind to promoted reserve after ACK");
    expect(promotedBinding->route.interfaceId != fixture.adapter->activeLuid,
        "primary transport returned old active LUID after promotion");

    fixture.clock->advance(300U);
    expect(fixture.watchdog->evaluate(1U, true) ==
            WindowsWireGuardConnectWatchdogDecision::Stop,
        "promoted continuation watchdog did not stop expired profile");
    expect(fixture.adapter->activeHandle == InvalidVpnInstanceHandle &&
            fixture.adapter->standbyHandle == InvalidVpnInstanceHandle,
        "promoted watchdog expiry did not clean active and reserve roles");
    expect(fixture.releaseCalls == releaseBaseline + 1U,
        "promoted watchdog expiry did not release guard after clean teardown");
}

void promotionProvesTheCommittedPathBeforePublishing()
{
    for (const int diagnosticOutcome : {0, 1, 2}) {
        StandbySessionFixture fixture;
        auto session = fixture.makeSession();
        fixture.recoverAndConnect(session);
        const auto roles = prepareReadyReserve(fixture, session, prepareKey('f'));
        fixture.healthProbe->sampleResult = diagnosticOutcome == 0
            ? WindowsTunnelHealthProbeSnapshot{.ready = true, .dnsHealthy = true, .egressHealthy = true}
            : WindowsTunnelHealthProbeSnapshot{.ready = true, .hardFailure = true};
        if (diagnosticOutcome == 2) fixture.healthProbe->armSucceeds = false;
        const auto promoted = session.promoteStandby(roles.first, roles.second, promoteKey('f'));
        expect(promoted.promoted && !promoted.rollbackAttempted &&
            session.activeSelection() == reserveSelection(),
            "missing or failed public proof rolled back a natively alive committed path");
        if (diagnosticOutcome != 2)
            expect(fixture.healthProbe->armed && fixture.healthProbe->armed->selection == reserveSelection() &&
                fixture.healthProbe->armed->interfaceLuid == roles.second.interfaceId,
                "committed diagnostics retained the old interface binding");
        expect(session.disconnect(disconnectKey()).succeeded(), "diagnostic outcome poisoned promoted Stop");
    }
}

void failedPromotedProofRoundTripsEmptyRollbackAndExactReplay()
{
    using namespace devour::agent;
    RealJournalStandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);
    const auto roles = prepareReadyReserve(fixture, session, prepareKey('c'));
    fixture.adapter->onPromoteStandby = [&] {
        fixture.adapter->standbyHealth.engineHealthy = false;
        fixture.adapter->standbyHealth.hardFailure = true;
        fixture.adapter->standbyHealth.error = VpnAdapterError::EngineExited;
    };
    const auto key = promoteKey('c');
    const auto failed = session.promoteStandby(roles.first, roles.second, key);
    const auto eventsAfterRollback = fixture.adapter->events.size();
    const auto roundTrip = [](const LocalAgentPromotionResult& result) {
        auto decoded = decodeLocalAgentResponse(encodeLocalAgentResponse({
            .requestId = "11111111-1111-4111-8111-111111111111", .promotion = result}));
        expect(decoded.decoded() && decoded.value->promotion.has_value(),
            "real completed rollback could not be decoded; client would close before ACK");
        return *decoded.value->promotion;
    };
    const auto decoded = roundTrip(failed);
    expect(!decoded.succeeded() && decoded.sessionError == LocalAgentSessionError::HealthUnavailable &&
        decoded.adapterErrorCode == "engine_exited" && !decoded.promoted &&
        decoded.rollbackAttempted && decoded.rollbackSucceeded && decoded.oldActiveRetained &&
        decoded.status.state == LocalAgentStandbyState::Empty && !decoded.status.reserve &&
        decoded.status.active == std::optional<LocalAgentTunnelIdentity>{roles.first},
        "completed native-death rollback lost semantic failure or advertised a nonexistent ready reserve");
    expect(session.activeSelection() == activeSelection() && !fixture.adapter->activeSuspended,
        "completed native-death rollback did not retain the original active path");
    expect(session.standbyOperationAwaitingAcknowledgement(key), "rollback receipt was not awaiting ACK");
    const auto ack = decodeResponseAcknowledgement(encodeResponseAcknowledgement(
        "11111111-1111-4111-8111-111111111111"));
    expect(ack.decoded() && *ack.value == "11111111-1111-4111-8111-111111111111" &&
        session.acknowledgeStandby(key), "decoded rollback ACK did not commit its durable receipt");
    expect(!session.standbyOperationAwaitingAcknowledgement(key), "rollback remained unacknowledged");
    const auto replay = roundTrip(session.promoteStandby(roles.first, roles.second, key));
    expect(replay.sessionError == decoded.sessionError && replay.adapterErrorCode == decoded.adapterErrorCode &&
        replay.status.state == LocalAgentStandbyState::Empty && !replay.status.reserve &&
        replay.rollbackSucceeded && replay.oldActiveRetained && !replay.promoted,
        "same-key rollback replay changed the completed semantic result");
    expect(fixture.adapter->events.size() == eventsAfterRollback && session.activeSelection() == activeSelection(),
        "same-key rollback replay repeated a native transition or replaced old active");
}

void failedPromotedProofPipeAcknowledgesAndLogsSemanticFailure()
{
    using namespace devour::agent;
    RealJournalStandbySessionFixture fixture;
    auto session = std::shared_ptr<WindowsWireGuardSession>(new WindowsWireGuardSession(
        fixture.material, fixture.stageJournal, fixture.sessionJournal, fixture.adapters,
        fixture.healthProbe, {}, {}, {}, {}, {}, fixture.standbyJournal, fixture.executor.callback(), {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly));
    fixture.recoverAndConnect(*session);
    const auto roles = prepareReadyReserve(fixture, *session, prepareKey('b'));
    fixture.adapter->onPromoteStandby = [&] {
        fixture.adapter->standbyHealth.engineHealthy = false;
        fixture.adapter->standbyHealth.hardFailure = true;
        fixture.adapter->standbyHealth.error = VpnAdapterError::EngineExited;
    };
    const auto sid = currentProcessUserSid();
    const auto hash = currentProcessImageSha256();
    expect(sid.has_value() && hash.has_value(), "rollback pipe identity unavailable");
    const auto pipeName = std::wstring(LR"(\\.\pipe\Devour.rollback-test-)") +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
    struct StopDiagnostics { ~StopDiagnostics() { devour::diagnostics::stop(); } } stopDiagnostics;
    devour::diagnostics::stop();
    const auto directory = fixture.directory.path() / "diagnostics";
    expect(devour::diagnostics::start({.directory = directory, .role = devour::diagnostics::Role::Agent}),
        "rollback pipe diagnostics did not start");
    WindowsNamedPipeAgentServer server({.pipeName = pipeName, .allowedClientSid = *sid,
        .allowedClientImageSha256 = *hash,
        .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes, .supportedProtocols = {"wg_adaptive"},
            .sessionCommandsAvailable = true, .healthCommandAvailable = true},
        .stageJournal = fixture.stageJournal, .session = session, .acceptTimeout = std::chrono::seconds{5},
        .sharedEncryptionIdentity = fixture.material});
    WindowsNamedPipeServerResult firstServe{}, replayServe{};
    std::exception_ptr serverError;
    std::jthread serving([&] {
        try { firstServe = server.serveOne(); replayServe = server.serveOne(); }
        catch (...) { serverError = std::current_exception(); }
    });
    WindowsNamedPipeAgentClient client({.pipeName = pipeName, .expectedServerSid = *sid,
        .expectedServerImageSha256 = *hash, .connectTimeout = std::chrono::seconds{5},
        .requestTimeout = std::chrono::seconds{10}});
    const auto key = promoteKey('b');
    const auto failed = client.promoteStandby(roles.first, roles.second, key);
    const auto replay = client.promoteStandby(roles.first, roles.second, key);
    serving.join();
    if (serverError) std::rethrow_exception(serverError);
    expect(firstServe == WindowsNamedPipeServerResult::Served && replayServe == WindowsNamedPipeServerResult::Served,
        "rollback CBOR did not complete real named-pipe ACK and receipt");
    expect(failed.error == LocalAgentError::None && failed.sessionError == LocalAgentSessionError::HealthUnavailable &&
        failed.rollbackSucceeded && failed.status.state == LocalAgentStandbyState::Empty && !failed.status.reserve &&
        replay.sessionError == failed.sessionError && replay.adapterErrorCode == failed.adapterErrorCode &&
        replay.status.state == LocalAgentStandbyState::Empty && !session->standbyOperationAwaitingAcknowledgement(key),
        "real named-pipe rollback did not retain and acknowledge its exact semantic failure");
    devour::diagnostics::stop();
    std::ifstream input(directory / "diagnostic-current.jsonl", std::ios::binary);
    expect(static_cast<bool>(input), "rollback command diagnostics missing");
    unsigned failures = 0U;
    std::string line;
    while (std::getline(input, line)) {
        const auto record = nlohmann::json::parse(line);
        if (record.at("event") != "agent_command_result") continue;
        const auto& fields = record.at("fields");
        if (fields.at("command") != static_cast<unsigned>(LocalAgentCommand::PromoteStandby) ||
            fields.at("operation") != 0U) continue;
        expect(fields.at("success") == 0U &&
            fields.at("agent_error") == static_cast<unsigned>(LocalAgentSessionError::HealthUnavailable) &&
            fields.at("adapter_error") == windowsWireGuardAdapterDiagnosticCode("engine_exited"),
            "nested promotion failure was logged as success or lost its numeric cause");
        ++failures;
    }
    expect(failures == 2U, "initial and replay promotion execution diagnostics missing");
}

void realRollbackWireAckCompletesBridgePendingAcrossThirtySecondMaintenance()
{
    using namespace devour::agent;
    struct SessionWireClient final : ILocalAgentClient {
        explicit SessionWireClient(WindowsWireGuardSession& value) : session(value) { }
        LocalAgentCapabilities capabilities() override { return {}; }
        LocalAgentResult stageProfile(StageProfileRequest) override { return {.error = LocalAgentError::Unavailable}; }
        LocalAgentStandbyCapabilities extensionCapabilities() override { return session.extensionCapabilities(); }
        static LocalAgentWireResponse roundTrip(LocalAgentWireResponse response) {
            response.requestId = "11111111-1111-4111-8111-111111111111";
            const auto decoded = decodeLocalAgentResponse(encodeLocalAgentResponse(response));
            expect(decoded.decoded(), "real session result broke CBOR before bridge could ACK");
            return *decoded.value;
        }
        LocalAgentStandbyResult prepareStandby(LocalAgentSessionSelection selected, std::string key) override {
            auto response = roundTrip({.standby = session.prepareStandby(selected, key)});
            expect(response.standby && session.acknowledgeStandby(key), "real bridge prepare ACK failed");
            return *response.standby;
        }
        LocalAgentStandbyHealthResult standbyHealth() override {
            auto response = roundTrip({.standbyHealth = session.standbyHealth()});
            expect(response.standbyHealth.has_value(), "real bridge standby health payload missing");
            return *response.standbyHealth;
        }
        LocalAgentPromotionResult promoteStandby(LocalAgentTunnelIdentity active,
            LocalAgentTunnelIdentity reserve, std::string key) override {
            keys.push_back(key);
            auto response = roundTrip({.promotion = session.promoteStandby(active, reserve, key)});
            expect(response.promotion.has_value(), "real bridge promotion payload missing");
            lastPromotion = *response.promotion;
            if (keys.size() == 1U) return {.error = LocalAgentError::Unavailable}; // Lost response: no ACK.
            const auto ack = decodeResponseAcknowledgement(encodeResponseAcknowledgement(response.requestId));
            expect(ack.decoded() && *ack.value == response.requestId && session.acknowledgeStandby(key),
                "real final rollback ACK failed");
            const auto receipt = decodeResponseAcknowledgementReceipt(encodeResponseAcknowledgementReceipt(response.requestId));
            expect(receipt.decoded() && *receipt.value == response.requestId, "real rollback receipt failed");
            return *response.promotion;
        }
        WindowsWireGuardSession& session;
        std::vector<std::string> keys;
        LocalAgentPromotionResult lastPromotion;
    };
    RealJournalStandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);
    SessionWireClient client(session);
    devour::client::OpenSslRequestIdGenerator ids;
    auto now = std::chrono::steady_clock::time_point{};
    LocalAgentVpnAgent bridge({.profileId = activeSelection().profileId,
        .deviceId = activeSelection().deviceId, .manifestVersion = activeSelection().manifestVersion},
        client, ids, [&] { return now; });
    const devour::failover::Candidate activeCandidate{.id = activeSelection().candidateId,
        .entryCode = "enx_01", .protocol = "wg_adaptive", .priority = 0, .faultDomain = "enx/rack-a"};
    const devour::failover::Candidate reserveCandidate{.id = reserveSelection().candidateId,
        .entryCode = "enx_02", .protocol = "wg_adaptive", .priority = 1, .faultDomain = "enx/rack-b"};
    const auto serviceState = session.status();
    expect(serviceState.result.succeeded() && bridge.adoptServiceSession({
        .sessionError = serviceState.result.error, .state = serviceState.state, .selection = serviceState.selection},
        {activeCandidate, reserveCandidate}),
        "real session could not be adopted by pending-operation bridge");
    bridge.enableKillSwitch();
    const auto active = bridge.activeTunnel();
    const auto reserve = bridge.prepareStandby(reserveCandidate);
    expect(active && reserve.prepared() && fixture.executor.queued() == 1U,
        "real pending-operation bridge did not prepare a standby");
    fixture.executor.runOne();
    expect(bridge.health(reserve.handle).isOnline(), "real bridge reserve was not ready");
    fixture.adapter->onPromoteStandby = [&] {
        fixture.adapter->standbyHealth.engineHealthy = false;
        fixture.adapter->standbyHealth.hardFailure = true;
        fixture.adapter->standbyHealth.error = VpnAdapterError::EngineExited;
    };
    const auto failed = bridge.promoteStandby(*active, reserve.handle);
    expect(!failed.promoted && client.keys.size() == 1U &&
        session.standbyOperationAwaitingAcknowledgement(client.keys.front()) &&
        client.lastPromotion.status.state == LocalAgentStandbyState::Empty &&
        !client.lastPromotion.status.reserve && client.lastPromotion.rollbackSucceeded,
        "lost real rollback response did not retain the unacknowledged pending operation");
    now += std::chrono::seconds{30};
    expect(bridge.prepareStandby(reserveCandidate).prepared() && client.keys.size() == 2U &&
        client.keys.front() == client.keys.back() &&
        !session.standbyOperationAwaitingAcknowledgement(client.keys.front()) &&
        client.lastPromotion.sessionError == LocalAgentSessionError::HealthUnavailable &&
        client.lastPromotion.adapterErrorCode == "engine_exited" && client.lastPromotion.rollbackSucceeded &&
        client.lastPromotion.status.state == LocalAgentStandbyState::Empty && !client.lastPromotion.status.reserve &&
        bridge.activeTunnel() == active && session.activeSelection() == activeSelection(),
        "same-key real rollback ACK did not complete pending work and retain the old active");
    for (unsigned tick = 0U; tick < 40U; ++tick) {
        now += std::chrono::seconds{30};
        expect(bridge.prepareStandby(reserveCandidate).prepared(), "healthy maintenance after real rollback failed");
    }
    expect(client.keys.size() == 2U, "real completed rollback repeated command 17 after a 30-second tick");
}

void completedUnreconciledPrepareDestructorCleansOrRetainsDurableDebt()
{
    StandbySessionFixture fixture;
    std::atomic<unsigned> guardReleaseCalls{0U};
    unsigned guardReleaseBaseline = 0U;
    {
        auto session = std::unique_ptr<WindowsWireGuardSession>(
            new WindowsWireGuardSession(
                fixture.material,
                fixture.stageJournal,
                fixture.sessionJournal,
                fixture.adapters,
                fixture.healthProbe,
                {},
                {},
                {},
                [&] {
                    guardReleaseCalls.fetch_add(1U, std::memory_order_relaxed);
                    return true;
                },
                {},
                fixture.standbyJournal,
                fixture.executor.callback(), {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly));
        fixture.recoverAndConnect(*session);
        guardReleaseBaseline =
            guardReleaseCalls.load(std::memory_order_relaxed);

        const auto requested =
            session->prepareStandby(reserveSelection(), prepareKey('0'));
        expect(requested.succeeded(),
            "completed-unreconciled prepare request failed");
        fixture.executor.runOne();
        expect(fixture.adapter->standbyHandle != InvalidVpnInstanceHandle,
            "completed worker did not create standby handle before destructor");
    }

    const bool cleaned =
        fixture.adapter->standbyHandle == InvalidVpnInstanceHandle;
    const bool retainedDurableDebt =
        fixture.adapter->standbyHandle != InvalidVpnInstanceHandle &&
        fixture.standbyJournal->record.has_value() &&
        fixture.standbyJournal->record->phase ==
            WindowsWireGuardStandbyJournalPhase::ProtectedTerminal &&
        fixture.standbyJournal->record->protectedTerminal;
    expect(cleaned || retainedDurableDebt,
        "session destructor forgot completed unreconciled standby handle");
    expect(guardReleaseCalls.load(std::memory_order_relaxed) ==
            guardReleaseBaseline,
        "global guard was released while unreconciled reserve work remained");
}

void profileExpiryWatchdogStopsActiveAndReadyReserveBeforeGuardRelease()
{
    ValidityStandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverConnectAcknowledgeAndEstablish(session);
    const auto releaseBaseline = fixture.releaseCalls;

    (void)prepareReadyReserve(fixture, session, prepareKey('9'));
    const auto activeHandle = fixture.adapter->activeHandle;
    const auto reserveHandle = fixture.adapter->standbyHandle;
    expect(activeHandle != InvalidVpnInstanceHandle &&
            reserveHandle != InvalidVpnInstanceHandle,
        "expiry fixture did not hold both active and ready reserve");

    fixture.clock->advance(300U);
    expect(fixture.watchdog->evaluate(0U, true) ==
            WindowsWireGuardConnectWatchdogDecision::Stop,
        "profile expiry watchdog did not stop the active continuation");
    expect(fixture.adapter->activeHandle == InvalidVpnInstanceHandle,
        "profile expiry watchdog left active endpoint alive");
    expect(fixture.adapter->standbyHandle == InvalidVpnInstanceHandle,
        "profile expiry watchdog left ready reserve endpoint alive");
    expect(fixture.releaseCalls == releaseBaseline + 1U,
        "profile expiry released guard before all tunnel roles were cleaned");
    expect(contains(fixture.adapter->events,
            "destroy:" + std::to_string(activeHandle)) &&
            contains(fixture.adapter->events,
            "destroy:" + std::to_string(reserveHandle)),
        "profile expiry did not explicitly destroy both held roles");
}

void standbyCommandsRefuseExpiredProfileBeforeNativeMutation()
{
    {
        ValidityStandbySessionFixture fixture;
        auto session = fixture.makeSession();
        fixture.recoverConnectAcknowledgeAndEstablish(session);
        fixture.clock->advance(300U);

        const auto prepared = session.prepareStandby(
            reserveSelection(), prepareKey('e'));
        expect(!prepared.succeeded(),
            "expired profile accepted standby prepare");
        expect(fixture.executor.queued() == 0U,
            "expired standby prepare scheduled native worker");
        expect(!contains(fixture.adapter->events,
                "create-standby:bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"),
            "expired standby prepare touched native adapter");
    }

    ValidityStandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverConnectAcknowledgeAndEstablish(session);
    const auto identities = prepareReadyReserve(fixture, session, prepareKey('e'));
    const auto reserveHandle = fixture.adapter->standbyHandle;
    fixture.clock->advance(300U);

    const auto promoted = session.promoteStandby(
        identities.first, identities.second, promoteKey('e'));
    expect(!promoted.succeeded() && !promoted.promoted,
        "expired profile accepted standby promotion");
    expect(!contains(fixture.adapter->events,
            "promote:" + std::to_string(reserveHandle)),
        "expired standby promotion touched native promote");
}

void expiredProfileBeforePrepareReconcileDoesNotPublishReadyReserve()
{
    ValidityStandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverConnectAcknowledgeAndEstablish(session);

    const auto prepared = session.prepareStandby(reserveSelection(), prepareKey('f'));
    expect(prepared.succeeded(), "prepare before expiry failed");
    fixture.executor.runOne();
    fixture.clock->advance(300U);

    const auto health = session.standbyHealth();
    expect(!health.succeeded() ||
            health.status.state != LocalAgentStandbyState::Ready,
        "expired profile published fresh Ready reserve after async create");
    expect(!contains(fixture.standbyJournal->calls,
            "ready:" + prepareKey('f')),
        "expired profile advanced standby WAL to Ready after async create");
}

void stopDestroysActiveAndReserve()
{
    StandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);
    (void)prepareReadyReserve(fixture, session, prepareKey('b'));

    const auto disconnected = session.disconnect(disconnectKey('2'));
    expect(disconnected.succeeded(), "disconnect with standby failed");
    expect(fixture.adapter->activeHandle == InvalidVpnInstanceHandle &&
            fixture.adapter->standbyHandle == InvalidVpnInstanceHandle,
        "disconnect did not stop both active and reserve");
    const auto health = session.standbyHealth();
    expect(health.status.state == LocalAgentStandbyState::Empty ||
            health.status.state == LocalAgentStandbyState::Unavailable,
        "disconnect retained standby status");
}

void restartRecoveryCleansAllRolesAndStandbyWal()
{
    StandbySessionFixture fixture;
    {
        auto session = fixture.makeSession();
        fixture.recoverAndConnect(session);
        (void)prepareReadyReserve(fixture, session, prepareKey('c'));
    }

    auto restarted = fixture.makeSession();
    const auto recovered = restarted.recover();
    expect(recovered.succeeded(), "restart recovery failed");
    expect(contains(fixture.adapter->events, "recover"),
        "restart recovery did not ask adapter to recover roles");
    expect(contains(fixture.standbyJournal->calls, "recovered-cleanup"),
        "restart recovery did not clear standby WAL after cleanup proof");
    expect(!fixture.standbyJournal->record.has_value(),
        "restart recovery retained standby WAL record");
}

void receiptsAreExactAndLostResponsesReplayWithoutDuplicateWorker()
{
    StandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);
    (void)prepareReadyReserve(fixture, session, prepareKey('d'));
    expect(!session.acknowledgeStandby(prepareKey('e')),
        "standby ACK accepted wrong idempotency key");
    expect(session.standbyOperationAwaitingAcknowledgement(prepareKey('d')),
        "wrong ACK cleared standby receipt");

    const auto replay = session.prepareStandby(reserveSelection(), prepareKey('d'));
    expect(replay.succeeded() && replay.status.state == LocalAgentStandbyState::Ready,
        "lost prepare response replay did not return existing ready reserve");
    expect(fixture.executor.queued() == 0U,
        "lost prepare response replay scheduled duplicate worker");
    expect(session.acknowledgeStandby(prepareKey('d')),
        "standby ACK for exact key failed");
    expect(!session.standbyOperationAwaitingAcknowledgement(prepareKey('d')),
        "exact ACK did not clear standby receipt");
}

void promotionReceiptsReplayWithoutDuplicateNativeTransition()
{
    StandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);
    const auto identities = prepareReadyReserve(fixture, session, prepareKey('e'));

    const auto oldActiveHandle = fixture.adapter->activeHandle;
    const auto reserveHandle = fixture.adapter->standbyHandle;
    const auto promoted = session.promoteStandby(
        identities.first, identities.second, promoteKey('d'));
    expect(promoted.succeeded() && promoted.promoted,
        "initial promotion for receipt replay failed");
    const auto eventsAfterPromotion = fixture.adapter->events.size();

    const auto replay = session.promoteStandby(
        identities.first, identities.second, promoteKey('d'));
    expect(replay.succeeded() && replay.promoted,
        "lost promotion response replay did not return promoted outcome");
    expect(fixture.adapter->events.size() == eventsAfterPromotion,
        "lost promotion response replay repeated native transition");
    expect(contains(fixture.adapter->events,
            "suspend:" + std::to_string(oldActiveHandle)) &&
            contains(fixture.adapter->events,
                "promote:" + std::to_string(reserveHandle)),
        "initial promotion did not exercise expected native roles");
    expect(session.standbyOperationAwaitingAcknowledgement(promoteKey('d')),
        "promotion receipt was not awaiting exact ACK");
    expect(!session.acknowledgeStandby(promoteKey('e')),
        "promotion ACK accepted wrong idempotency key");
    expect(session.acknowledgeStandby(promoteKey('d')),
        "promotion ACK for exact key failed");

    const auto replayAfterAck = session.promoteStandby(
        identities.first, identities.second, promoteKey('d'));
    expect(replayAfterAck.succeeded() && replayAfterAck.promoted,
        "acknowledged promotion replay did not return exact promoted outcome");
    expect(fixture.adapter->events.size() == eventsAfterPromotion,
        "acknowledged promotion replay repeated native transition");

    auto wrongReserve = identities.second;
    ++wrongReserve.generation;
    const auto wrongIdentity = session.promoteStandby(
        identities.first, wrongReserve, promoteKey('e'));
    expect(!wrongIdentity.succeeded() && !wrongIdentity.promoted,
        "promotion receipt path accepted wrong reserve identity");
}

void dropReceiptsReplayExactlyAndRejectWrongIdentity()
{
    StandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);
    const auto identities = prepareReadyReserve(fixture, session, prepareKey('f'));

    const auto reserveHandle = fixture.adapter->standbyHandle;
    const auto dropped = session.dropStandby(identities.second, dropKey('a'));
    expect(dropped.succeeded() && dropped.status.state == LocalAgentStandbyState::Empty,
        "initial drop for receipt replay failed");
    const auto eventsAfterDrop = fixture.adapter->events.size();
    expect(contains(fixture.adapter->events,
            "destroy:" + std::to_string(reserveHandle)),
        "initial drop did not destroy reserve handle");

    const auto replay = session.dropStandby(identities.second, dropKey('a'));
    expect(replay.succeeded() && replay.status.state == LocalAgentStandbyState::Empty,
        "lost drop response replay did not return exact empty outcome");
    expect(fixture.adapter->events.size() == eventsAfterDrop,
        "lost drop response replay repeated native destroy");
    expect(session.standbyOperationAwaitingAcknowledgement(dropKey('a')),
        "drop receipt was not awaiting exact ACK");
    expect(!session.acknowledgeStandby(dropKey('b')),
        "drop ACK accepted wrong idempotency key");

    auto wrongReserve = identities.second;
    ++wrongReserve.generation;
    const auto wrongIdentity = session.dropStandby(wrongReserve, dropKey('b'));
    expect(!wrongIdentity.succeeded(),
        "drop receipt path accepted wrong reserve identity after role cleanup");
    expect(!session.acknowledgeStandby(dropKey('b')),
        "wrong drop key became acknowledged after rejected replay");
    expect(session.acknowledgeStandby(dropKey('a')),
        "drop ACK for exact key failed");
}

void dropAppliedJournalFailureReplaysCheckpointWithoutDuplicateDestroy()
{
    StandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);
    const auto identities = prepareReadyReserve(fixture, session, prepareKey('c'));
    const auto reserveHandle = fixture.adapter->standbyHandle;

    fixture.standbyJournal->dropAppliedError =
        WindowsWireGuardStandbyJournalError::StorageFailure;
    const auto dropped = session.dropStandby(identities.second, dropKey('c'));
    expect(!dropped.succeeded() &&
            dropped.sessionError == LocalAgentSessionError::JournalFailure,
        "drop applied journal failure was reported as clean success");
    expect(fixture.adapter->standbyHandle == InvalidVpnInstanceHandle,
        "drop applied journal failure did not destroy native reserve");
    const auto destroysAfterFirstDrop = std::count(
        fixture.adapter->events.begin(),
        fixture.adapter->events.end(),
        "destroy:" + std::to_string(reserveHandle));
    expect(destroysAfterFirstDrop == 1,
        "initial drop did not destroy reserve exactly once");
    expect(fixture.standbyJournal->record.has_value() &&
            fixture.standbyJournal->record->phase ==
                WindowsWireGuardStandbyJournalPhase::DropPrepared,
        "drop applied journal failure did not retain DropPrepared receipt");

    fixture.standbyJournal->dropAppliedError =
        WindowsWireGuardStandbyJournalError::None;
    const auto replay = session.dropStandby(identities.second, dropKey('c'));
    expect(replay.succeeded() &&
            replay.status.state == LocalAgentStandbyState::Empty,
        "drop replay did not complete the durable DropApplied checkpoint");
    const auto destroysAfterReplay = std::count(
        fixture.adapter->events.begin(),
        fixture.adapter->events.end(),
        "destroy:" + std::to_string(reserveHandle));
    expect(destroysAfterReplay == destroysAfterFirstDrop,
        "drop replay repeated native destroy after it had already succeeded");
    expect(fixture.standbyJournal->record.has_value() &&
            fixture.standbyJournal->record->phase ==
                WindowsWireGuardStandbyJournalPhase::DropApplied,
        "drop replay did not advance retained DropPrepared receipt");
    expect(session.acknowledgeStandby(dropKey('c')),
        "drop replay receipt could not be acknowledged");

    const auto nextPrepare = session.prepareStandby(reserveSelection(), prepareKey('d'));
    expect(nextPrepare.succeeded() &&
            nextPrepare.status.state == LocalAgentStandbyState::Preparing,
        "acknowledged replayed drop receipt blocked the next prepare");
}

void recoveryWithConfiguredEmptyStandbyWalReleasesAfterCleanupProof()
{
    StandbySessionFixture fixture;
    std::size_t releaseCalls = 0U;
    auto session = WindowsWireGuardSession(
        fixture.material,
        fixture.stageJournal,
        fixture.sessionJournal,
        fixture.adapters,
        fixture.healthProbe,
        {},
        {},
        {},
        [&] {
            ++releaseCalls;
            return true;
        },
        {},
        fixture.standbyJournal,
        fixture.executor.callback(), {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly);

    const auto recovered = session.recover();
    expect(recovered.succeeded(),
        "configured empty standby WAL recovery failed");
    expect(releaseCalls == 1U,
        "configured empty standby WAL did not release orphan guard after cleanup proof");
    expect(contains(fixture.standbyJournal->calls, "recovered-cleanup"),
        "configured empty standby WAL recovery did not checkpoint standby cleanup proof");
}

void recoveryDoesNotReleaseConfiguredStandbyWalWhenNativeCleanupFails()
{
    StandbySessionFixture fixture;
    fixture.adapter->recoverError = VpnAdapterError::CleanupFailure;
    std::size_t releaseCalls = 0U;
    auto session = WindowsWireGuardSession(
        fixture.material,
        fixture.stageJournal,
        fixture.sessionJournal,
        fixture.adapters,
        fixture.healthProbe,
        {},
        {},
        {},
        [&] {
            ++releaseCalls;
            return true;
        },
        {},
        fixture.standbyJournal,
        fixture.executor.callback(), {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly);

    const auto recovered = session.recover();
    expect(!recovered.succeeded(),
        "native cleanup failure was reported as recovered");
    expect(releaseCalls == 0U,
        "native cleanup failure released orphan guard");
    expect(!contains(fixture.standbyJournal->calls, "recovered-cleanup"),
        "standby WAL was finalized without native cleanup proof");
}

void recoveryKeepsProtectedStandbyWalUntilNativeCleanupIsProven()
{
    StandbySessionFixture fixture;
    fixture.standbyJournal->record = WindowsWireGuardStandbyJournalRecord{
        .operation = WindowsWireGuardStandbyOperation::PrepareReserve,
        .phase = WindowsWireGuardStandbyJournalPhase::ProtectedTerminal,
        .idempotencyKey = prepareKey('p'),
        .reserve = LocalAgentTunnelIdentity{
            .selection = reserveSelection(),
            .generation = 42U,
            .interfaceId = fixture.adapter->standbyLuid,
        },
        .result = LocalAgentSessionError::CleanupFailure,
        .adapterError = VpnAdapterError::CleanupFailure,
        .protectedTerminal = true,
        .acknowledged = true,
    };
    fixture.adapter->recoverError = VpnAdapterError::CleanupFailure;
    bool released = false;
    auto failed = WindowsWireGuardSession(
        fixture.material,
        fixture.stageJournal,
        fixture.sessionJournal,
        fixture.adapters,
        fixture.healthProbe,
        {},
        {},
        {},
        [&] {
            released = true;
            return true;
        },
        {},
        fixture.standbyJournal,
        fixture.executor.callback(), {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly);

    const auto failedRecovery = failed.recover();
    expect(!failedRecovery.succeeded(),
        "protected standby WAL native failure was reported as recovered");
    expect(!released,
        "protected standby WAL native failure released orphan guard");
    expect(fixture.standbyJournal->record.has_value() &&
            fixture.standbyJournal->record->phase ==
                WindowsWireGuardStandbyJournalPhase::ProtectedTerminal,
        "protected standby WAL was erased before native cleanup proof");

    fixture.adapter->recoverError = VpnAdapterError::None;
    auto clean = WindowsWireGuardSession(
        fixture.material,
        fixture.stageJournal,
        fixture.sessionJournal,
        fixture.adapters,
        fixture.healthProbe,
        {},
        {},
        {},
        [&] {
            released = true;
            return true;
        },
        {},
        fixture.standbyJournal,
        fixture.executor.callback(), {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly);
    released = false;
    const auto cleanRecovery = clean.recover();
    expect(cleanRecovery.succeeded(),
        "protected standby WAL clean recovery failed");
    expect(released,
        "protected standby WAL clean recovery did not release after cleanup proof");
    expect(!fixture.standbyJournal->record.has_value(),
        "protected standby WAL survived proven native cleanup");
}
void cleanupJournalFailureDoesNotPretendRelease()
{
    StandbySessionFixture fixture;
    {
        auto session = fixture.makeSession();
        fixture.recoverAndConnect(session);
        (void)prepareReadyReserve(fixture, session, prepareKey('f'));
    }

    fixture.standbyJournal->recoveredError =
        WindowsWireGuardStandbyJournalError::StorageFailure;
    bool released = false;
    auto session = WindowsWireGuardSession(
        fixture.material,
        fixture.stageJournal,
        fixture.sessionJournal,
        fixture.adapters,
        fixture.healthProbe,
        {},
        {},
        {},
        [&] {
            released = true;
            return true;
        },
        {},
        fixture.standbyJournal,
        fixture.executor.callback(), {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly);
    const auto recovered = session.recover();
    expect(!recovered.succeeded(), "standby cleanup journal failure was reported as recovered");
    expect(!released, "global guard was released despite failed standby cleanup proof");
}

void mirrorPromotedActiveFailureStopsBothRolesWithoutGuardRelease()
{
    StandbySessionFixture fixture;
    std::atomic<unsigned> guardReleaseCalls{0U};
    auto failingSessionJournal =
        std::make_shared<MirrorFailingSessionJournal>(fixture.sessionJournal);
    auto session = WindowsWireGuardSession(
        fixture.material,
        fixture.stageJournal,
        failingSessionJournal,
        fixture.adapters,
        fixture.healthProbe,
        {},
        {},
        {},
        [&] {
            guardReleaseCalls.fetch_add(1U, std::memory_order_relaxed);
            return true;
        },
        {},
        fixture.standbyJournal,
        fixture.executor.callback(), {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly);
    fixture.recoverAndConnect(session);
    const auto guardReleaseBaseline =
        guardReleaseCalls.load(std::memory_order_relaxed);

    const auto identities = prepareReadyReserve(fixture, session, prepareKey('b'));
    const auto promoted = session.promoteStandby(
        identities.first, identities.second, promoteKey('c'));
    expect(!promoted.succeeded() && !promoted.promoted &&
            promoted.protectedTerminal,
        "promotion mirror failure was not reported as protected terminal");
    expect(contains(failingSessionJournal->calls,
            "mirror:" + promoteKey('c') + ":" + reserveSelection().candidateId),
        "promotion did not attempt to mirror reserve as legacy active");
    expect(fixture.adapter->activeHandle != InvalidVpnInstanceHandle &&
            fixture.adapter->standbyHandle != InvalidVpnInstanceHandle,
        "mirror failure did not retain both roles for explicit cleanup");
    const auto health = session.standbyHealth();
    expect(!health.succeeded() &&
            health.status.state == LocalAgentStandbyState::ProtectedTerminal,
        "mirror failure did not keep protected terminal health before stop");

    const auto stopped = session.disconnect(disconnectKey('9'));
    expect(stopped.succeeded(), "stop after promotion mirror failure failed");
    expect(fixture.adapter->activeHandle == InvalidVpnInstanceHandle &&
            fixture.adapter->standbyHandle == InvalidVpnInstanceHandle,
        "stop after promotion mirror failure did not drop both roles");
    expect(guardReleaseCalls.load(std::memory_order_relaxed) ==
            guardReleaseBaseline,
        "global guard was released after promotion mirror failure cleanup");
}

void writeThroughMirrorFailureStopReconcilesDurableSelectionAfterNativeProof()
{
    for (const bool delayReceipt : {false, true}) {
        RealJournalStandbySessionFixture fixture;
        std::size_t releaseCalls = 0U;
        auto failing = std::make_shared<MirrorFailingSessionJournal>(fixture.sessionJournal);
        failing->persistMirrorBeforeFailure = true;
        auto session = WindowsWireGuardSession(
            fixture.material, fixture.stageJournal, failing,
            fixture.adapters, fixture.healthProbe, {}, {}, {},
            [&] { ++releaseCalls; return true; }, {},
            fixture.standbyJournal, fixture.executor.callback(), {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly);
        fixture.recoverAndConnect(session);
        const auto releaseBaseline = releaseCalls;
        const auto roles = prepareReadyReserve(fixture, session, prepareKey('8'));
        const auto promoted = session.promoteStandby(
            roles.first, roles.second, promoteKey('8'));
        expect(!promoted.promoted && promoted.protectedTerminal,
            "write-through mirror failure did not retain protected roles");
        const auto persisted = fixture.sessionJournal->load();
        expect(persisted.loaded() && persisted.record->selection == reserveSelection() &&
                persisted.record->idempotencyKey == promoteKey('8') &&
                persisted.record->state == LocalAgentConnectionState::Connected &&
                session.activeSelection() == activeSelection() &&
                fixture.adapter->instances().size() == 2U,
            "test did not reproduce disk B versus in-memory A mirror discrepancy");
        if (delayReceipt) {
            failing->prepareError = WindowsWireGuardSessionJournalError::StorageFailure;
            const auto blockedReceipt = session.disconnect(disconnectKey('8'));
            expect(!blockedReceipt.succeeded() && fixture.adapter->instances().empty(),
                "legacy receipt failure prevented teardown of owned native roles");
            const auto retained = fixture.standbyJournal->load();
            expect(retained.loaded() && retained.record->protectedTerminal &&
                    !session.releaseProtection(releaseKey('8')).succeeded() &&
                    releaseCalls == releaseBaseline,
                "legacy reconciliation failure lost WAL or released global protection");
            failing->prepareError = WindowsWireGuardSessionJournalError::None;
        }
        expect(session.disconnect(disconnectKey('8')).succeeded() &&
                fixture.adapter->instances().empty(),
            "ordinary Stop could not tear down the write-through mirror discrepancy");
        const auto disconnected = fixture.sessionJournal->load();
        expect(disconnected.loaded() && disconnected.record->operation ==
                WindowsWireGuardSessionOperation::Disconnect &&
                disconnected.record->idempotencyKey == disconnectKey('8') &&
                disconnected.record->selection == reserveSelection() &&
                disconnected.record->state == LocalAgentConnectionState::Disconnected &&
                disconnected.record->result == LocalAgentSessionError::None &&
                fixture.standbyJournal->load().error ==
                    WindowsWireGuardStandbyJournalError::NotFound,
            "Stop did not seal the authoritative durable B selection after cleanup proof");
        expect(session.acknowledge(disconnectKey('8')) &&
                session.disconnect(disconnectKey('8')).succeeded() &&
                session.status().state == LocalAgentConnectionState::Disconnected &&
                session.status().result.succeeded(),
            "write-through mirror Stop receipt did not ACK and replay cleanly");
        expect(session.releaseProtection(releaseKey('8')).succeeded() &&
                releaseCalls == releaseBaseline + 1U,
            "write-through mirror cleanup left no ordinary path to block release");
    }
}

void newStopKeyCompletesOldPreparedOrAppliedDisconnectAfterNativeCleanup()
{
    for (const bool writeThrough : {false, true}) {
    RealJournalStandbySessionFixture fixture;
    std::size_t releaseCalls = 0U;
    auto failing = std::make_shared<MirrorFailingSessionJournal>(fixture.sessionJournal);
    auto session = WindowsWireGuardSession(
        fixture.material, fixture.stageJournal, failing,
        fixture.adapters, fixture.healthProbe, {}, {}, {},
        [&] { ++releaseCalls; return true; }, {},
        fixture.standbyJournal, fixture.executor.callback(), {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly);
    fixture.recoverAndConnect(session);
    const auto releaseBaseline = releaseCalls;
    static_cast<void>(prepareReadyReserve(fixture, session, prepareKey('9')));
    failing->persistAppliedBeforeFailure = writeThrough;
    failing->appliedError = WindowsWireGuardSessionJournalError::StorageFailure;
    expect(!session.disconnect(disconnectKey('9')).succeeded() &&
            fixture.adapter->instances().empty(),
        "failed disconnect receipt prevented teardown of native roles");
    const auto prepared = fixture.sessionJournal->load();
    expect(prepared.loaded() && prepared.record->operation ==
            WindowsWireGuardSessionOperation::Disconnect &&
            prepared.record->idempotencyKey == disconnectKey('9') &&
            prepared.record->phase == (writeThrough
                ? WindowsWireGuardSessionJournalPhase::Applied
                : WindowsWireGuardSessionJournalPhase::Prepared) &&
            fixture.standbyJournal->load().loaded(),
        "test did not retain actual old Prepared/Applied Disconnect with cleanup WAL");
    if (!writeThrough) {
        expect(!session.acknowledge(disconnectKey('9')),
            "old Prepared Disconnect was incorrectly ACKed before cleanup recovery");
    }
    expect(!session.releaseProtection(releaseKey('9')).succeeded() &&
            releaseCalls == releaseBaseline,
        "unreconciled Prepared Disconnect allowed protection release");
    failing->appliedError = WindowsWireGuardSessionJournalError::None;
    expect(session.disconnect(disconnectKey('a')).succeeded(),
        "new ordinary Stop key could not finish old Prepared receipt");
    const auto completed = fixture.sessionJournal->load();
    expect(completed.loaded() && completed.record->idempotencyKey == disconnectKey('9') &&
            completed.record->phase == WindowsWireGuardSessionJournalPhase::Acknowledged &&
            completed.record->state == LocalAgentConnectionState::Disconnected &&
            completed.record->result == LocalAgentSessionError::None &&
            completed.record->selection == prepared.record->selection &&
            fixture.standbyJournal->load().error ==
                WindowsWireGuardStandbyJournalError::NotFound,
        "proven cleanup did not recover and ACK the old durable selection");
    expect(session.disconnect(disconnectKey('b')).succeeded() &&
            session.status().result.succeeded() &&
            session.releaseProtection(releaseKey('9')).succeeded() &&
            releaseCalls == releaseBaseline + 1U,
        "new-key cleanup was not repeatable or left global block stuck");
    }
}

void realJournalsSerializePrepareDropPromotionAndMirrorActive()
{
    RealJournalStandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);

    const auto droppedIdentities =
        prepareReadyReserve(fixture, session, prepareKey('1'));
    expect(session.acknowledgeStandby(prepareKey('1')),
        "real standby prepare ACK failed");
    const auto dropped = session.dropStandby(droppedIdentities.second, dropKey('2'));
    expect(dropped.succeeded() && dropped.status.state == LocalAgentStandbyState::Empty,
        "real standby drop failed");
    auto dropWal = fixture.standbyJournal->load();
    expect(dropWal.loaded() &&
            dropWal.record->operation == WindowsWireGuardStandbyOperation::DropReserve &&
            dropWal.record->phase == WindowsWireGuardStandbyJournalPhase::DropApplied &&
            dropWal.record->idempotencyKey == dropKey('2'),
        "real standby WAL did not serialize DropApplied");
    expect(session.acknowledgeStandby(dropKey('2')),
        "real standby drop ACK failed");
    dropWal = fixture.standbyJournal->load();
    expect(dropWal.loaded() &&
            dropWal.record->phase == WindowsWireGuardStandbyJournalPhase::Acknowledged,
        "real standby drop ACK did not persist acknowledged phase");

    const auto promotedIdentities =
        prepareReadyReserve(fixture, session, prepareKey('3'));
    const auto promoted = session.promoteStandby(
        promotedIdentities.first, promotedIdentities.second, promoteKey('7'));
    expect(promoted.succeeded() && promoted.promoted,
        "real-journal promotion failed");

    auto standbyWal = fixture.standbyJournal->load();
    expect(standbyWal.loaded() &&
            standbyWal.record->operation == WindowsWireGuardStandbyOperation::Promote &&
            standbyWal.record->phase == WindowsWireGuardStandbyJournalPhase::OldDestroyed &&
            standbyWal.record->active == promotedIdentities.first &&
            standbyWal.record->reserve == promotedIdentities.second,
        "real standby WAL did not serialize ordered successful promotion");

    auto legacy = fixture.sessionJournal->load();
    expect(legacy.loaded() &&
            legacy.record->operation == WindowsWireGuardSessionOperation::Connect &&
            legacy.record->phase == WindowsWireGuardSessionJournalPhase::Applied &&
            legacy.record->state == LocalAgentConnectionState::Connected &&
            legacy.record->idempotencyKey == promoteKey('7') &&
            legacy.record->selection == reserveSelection(),
        "legacy V1 session journal did not mirror promoted active selection");
    expect(session.operationAwaitingAcknowledgement(promoteKey('7')),
        "legacy V1 promotion mirror did not await ACK");
    expect(session.acknowledge(promoteKey('7')),
        "legacy V1 promotion mirror ACK failed");
    legacy = fixture.sessionJournal->load();
    expect(legacy.loaded() &&
            legacy.record->phase == WindowsWireGuardSessionJournalPhase::Acknowledged &&
            legacy.record->selection == reserveSelection(),
        "legacy V1 promotion mirror ACK did not persist");

    expect(session.standbyOperationAwaitingAcknowledgement(promoteKey('7')),
        "real standby promotion WAL did not await ACK");
    expect(session.acknowledgeStandby(promoteKey('7')),
        "real standby promotion ACK failed");
    standbyWal = fixture.standbyJournal->load();
    expect(standbyWal.loaded() &&
            standbyWal.record->phase == WindowsWireGuardStandbyJournalPhase::Acknowledged,
        "real standby promotion ACK did not persist acknowledged phase");

    const auto stopped = session.disconnect(disconnectKey('4'));
    expect(stopped.succeeded(), "stop after real-journal promotion failed");
    expect(fixture.adapter->activeHandle == InvalidVpnInstanceHandle &&
            fixture.adapter->standbyHandle == InvalidVpnInstanceHandle,
        "stop after real-journal promotion did not destroy all roles");
}

void stopCompletesLatePromotionDebtBeforeReleasingProtection()
{
    for (const unsigned failure : {0U, 1U, 2U}) {
        StandbySessionFixture fixture;
        std::size_t releaseCalls = 0U;
        auto session = WindowsWireGuardSession(
            fixture.material, fixture.stageJournal, fixture.sessionJournal,
            fixture.adapters, fixture.healthProbe, {}, {}, {},
            [&] { ++releaseCalls; return true; }, {},
            fixture.standbyJournal, fixture.executor.callback(), {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly);
        fixture.recoverAndConnect(session);
        const auto releaseBaseline = releaseCalls;
        const auto roles = prepareReadyReserve(fixture, session, prepareKey('a'));
        const auto oldHandle = fixture.adapter->activeHandle;
        if (failure == 0U) {
            fixture.standbyJournal->activePublishedError =
                WindowsWireGuardStandbyJournalError::StorageFailure;
        } else if (failure == 1U) {
            fixture.adapter->onPromoteStandby = [&] {
                fixture.adapter->destroyError = VpnAdapterError::CleanupFailure;
            };
        } else {
            fixture.standbyJournal->oldDestroyedError =
                WindowsWireGuardStandbyJournalError::StorageFailure;
        }
        const auto failed = session.promoteStandby(
            roles.first, roles.second, promoteKey('a'));
        expect(failed.protectedTerminal && !failed.promoted,
            "late promotion failure did not retain protection");
        expect(!session.releaseProtection(releaseKey('a')).succeeded() &&
                releaseCalls == releaseBaseline,
            "late promotion debt permitted early global block release");
        fixture.adapter->destroyError = VpnAdapterError::None;
        fixture.standbyJournal->recoveredError =
            WindowsWireGuardStandbyJournalError::StorageFailure;
        const auto firstStop = session.disconnect(disconnectKey('a'));
        expect(!firstStop.succeeded() && fixture.adapter->instances().empty(),
            "Stop did not clean all native roles despite late WAL cleanup failure");
        expect(contains(fixture.adapter->events,
                "destroy:" + std::to_string(oldHandle)),
            "Stop lost the superseded old-active handle");
        expect(fixture.standbyJournal->record.has_value() &&
                !session.releaseProtection(releaseKey('a')).succeeded() &&
                releaseCalls == releaseBaseline,
            "failed WAL finalization lost debt or released global block");
        expect(session.acknowledge(disconnectKey('a')),
            "failed Stop cleanup receipt could not be acknowledged");
        fixture.standbyJournal->recoveredError =
            WindowsWireGuardStandbyJournalError::None;
        expect(session.disconnect(disconnectKey('a')).succeeded(),
            "same Stop did not retry proven native cleanup plus WAL finalization");
        expect(session.status().result.succeeded() &&
                session.status().state == LocalAgentConnectionState::Disconnected,
            "ACKed failed Stop kept its old error after proven cleanup retry");
        expect(!fixture.standbyJournal->record.has_value() &&
                session.standbyHealth().status.state == LocalAgentStandbyState::Empty,
            "successful repeated Stop retained terminal flag or standby WAL");
        expect(session.disconnect(disconnectKey('a')).succeeded(),
            "completed Stop was not idempotent");
        expect(session.releaseProtection(releaseKey('a')).succeeded() &&
                releaseCalls == releaseBaseline + 1U,
            "ordinary Stop left no working path to global block release");
    }
}

void transientDropFailureCanRetrySameKeyAndOrdinaryStop()
{
    for (const bool retryDrop : {false, true}) {
        RealJournalStandbySessionFixture fixture;
        std::size_t releaseCalls = 0U;
        auto session = WindowsWireGuardSession(
            fixture.material, fixture.stageJournal, fixture.sessionJournal,
            fixture.adapters, fixture.healthProbe, {}, {}, {},
            [&] { ++releaseCalls; return true; }, {},
            fixture.standbyJournal, fixture.executor.callback(), {}, {}, {}, {}, devour::agent::WindowsWarmStandbyPolicy::IsolatedTestsOnly);
        fixture.recoverAndConnect(session);
        const auto releaseBaseline = releaseCalls;
        const auto roles = prepareReadyReserve(fixture, session, prepareKey('b'));
        fixture.adapter->destroyError = VpnAdapterError::CleanupFailure;
        const auto failed = session.dropStandby(roles.second, dropKey('b'));
        expect(!failed.succeeded() && failed.status.state ==
                LocalAgentStandbyState::ProtectedTerminal,
            "transient drop failure was reported clean");
        expect(!session.releaseProtection(releaseKey('b')).succeeded(),
            "failed reserve cleanup allowed global release");
        fixture.adapter->destroyError = VpnAdapterError::None;
        if (retryDrop) {
            const auto retry = session.dropStandby(roles.second, dropKey('b'));
            expect(retry.succeeded() && fixture.adapter->standbyHandle ==
                    InvalidVpnInstanceHandle && fixture.adapter->activeHandle !=
                    InvalidVpnInstanceHandle,
                "same-key drop returned cached failure or destroyed active");
            expect(session.acknowledgeStandby(dropKey('b')),
                "retried drop receipt ACK failed");
        }
        expect(session.disconnect(disconnectKey('b')).succeeded(),
            "ordinary Stop could not finish transient drop cleanup debt");
        expect(fixture.adapter->instances().empty() &&
                fixture.standbyJournal->load().error ==
                    WindowsWireGuardStandbyJournalError::NotFound,
            "Stop lost native cleanup or left failed-drop WAL");
        expect(session.acknowledge(disconnectKey('b')) &&
                session.releaseProtection(releaseKey('b')).succeeded() &&
                releaseCalls == releaseBaseline + 1U,
            "transient drop terminal flag prevented explicit global release");
    }
}

void ownerStopRetriesTimedOutCleanupOfReplacedReserve()
{
    RealJournalStandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);
    const auto original = prepareReadyReserve(fixture, session, prepareKey('1'));
    expect(session.acknowledgeStandby(prepareKey('1')), "original reserve ACK failed");
    expect(session.dropStandby(original.second, dropKey('1')).succeeded() &&
        session.acknowledgeStandby(dropKey('1')), "original reserve retirement failed");
    const auto replacement = prepareReadyReserve(fixture, session, prepareKey('2'));
    expect(replacement.first == original.first && replacement.second != original.second &&
        session.acknowledgeStandby(prepareKey('2')), "replacement did not preserve the primary");

    const auto stopKey = disconnectKey('f');
    fixture.adapter->destroyError = VpnAdapterError::AdapterOperationTimedOut;
    const auto pending = session.disconnect(stopKey);
    expect(pending.error == LocalAgentSessionError::CleanupFailure &&
        pending.adapterError == VpnAdapterError::AdapterOperationTimedOut &&
        session.status().state == LocalAgentConnectionState::CleanupRequired &&
        !session.acknowledgeDisconnectedCleanup(stopKey),
        "timed-out cleanup lost its native debt or acknowledged Stop early");

    fixture.adapter->destroyError = VpnAdapterError::None;
    expect(session.disconnect(stopKey).succeeded() &&
        session.acknowledgeDisconnectedCleanup(stopKey) &&
        session.status().state == LocalAgentConnectionState::Disconnected &&
        fixture.adapter->instances().empty() &&
        fixture.standbyJournal->load().error == WindowsWireGuardStandbyJournalError::NotFound,
        "same-generation retry failed to retire the replaced reserve and its journal");
}

void acknowledgedPreparingReserveWithoutHandshakeCanStopBothRoles()
{
    for (const bool directDrop : {false, true}) {
        RealJournalStandbySessionFixture fixture;
        auto session = fixture.makeSession();
        fixture.recoverAndConnect(session);
        fixture.adapter->standbyHealth.nativeAuthenticated = false;
        fixture.adapter->standbyHealth.rxObserved = false;
        const auto preparing = session.prepareStandby(reserveSelection(), prepareKey('c'));
        expect(preparing.succeeded() && preparing.status.reserve.has_value() &&
                session.acknowledgeStandby(prepareKey('c')),
            "waiting-handshake prepare ACK failed");
        fixture.executor.runOne();
        expect(session.standbyHealth().status.state == LocalAgentStandbyState::Preparing,
            "reserve without handshake unexpectedly became ready");
        const auto wal = fixture.standbyJournal->load();
        expect(wal.loaded() && wal.record->acknowledged && wal.record->phase ==
                WindowsWireGuardStandbyJournalPhase::ReservePreparing,
            "test did not reach real ACKed preparing file WAL");
        if (directDrop) {
            expect(session.dropStandby(*preparing.status.reserve, dropKey('c')).succeeded(),
                "drop could not cancel preparing reserve whose LUID was learned later");
            expect(session.acknowledgeStandby(dropKey('c')),
                "preparing cancel receipt ACK failed");
        }
        expect(session.disconnect(disconnectKey('c')).succeeded() &&
                fixture.adapter->instances().empty(),
            "Stop did not tear down active and waiting-handshake reserve");
        expect(fixture.standbyJournal->load().error ==
                WindowsWireGuardStandbyJournalError::NotFound,
            "Stop retained preparing file WAL after both roles were cleaned");
    }
}

void failedSuspendRequiresProvenResumeBeforeRetainedActiveReceipt()
{
    for (const bool restorationFails : {false, true}) {
        StandbySessionFixture fixture;
        auto session = fixture.makeSession();
        fixture.recoverAndConnect(session);
        const auto roles = prepareReadyReserve(fixture, session, prepareKey('d'));
        const auto oldHandle = fixture.adapter->activeHandle;
        fixture.adapter->onSuspendActive = [&] {
            fixture.adapter->activeSuspended = true;
        };
        fixture.adapter->suspendError = VpnAdapterError::NetworkGuardFailure;
        fixture.adapter->resumeError = restorationFails
            ? VpnAdapterError::ObservationFailure : VpnAdapterError::None;
        const auto failed = session.promoteStandby(
            roles.first, roles.second, promoteKey('d'));
        expect(!failed.promoted && contains(fixture.adapter->events,
                "resume:" + std::to_string(oldHandle)),
            "failed suspend was assumed to leave old active unchanged");
        if (restorationFails) {
            expect(failed.protectedTerminal && !failed.oldActiveRetained &&
                    !failed.rollbackSucceeded,
                "failed partial-suspend restoration claimed retained active");
        } else {
            expect(!failed.protectedTerminal && failed.oldActiveRetained &&
                    failed.rollbackSucceeded && !fixture.adapter->activeSuspended,
                "successful partial-suspend restoration did not prove rollback");
        }
        expect(session.disconnect(disconnectKey('d')).succeeded(),
            "Stop could not clean partial-suspend outcome");
    }
}

void actualPromotionRollbackCleanupIsReadableByFrozen0345Reader()
{
    RealJournalStandbySessionFixture fixture;
    auto session = fixture.makeSession();
    fixture.recoverAndConnect(session);
    const auto roles = prepareReadyReserve(fixture, session, prepareKey('e'));
    expect(session.promoteStandby(roles.first, roles.second, promoteKey('e')).promoted,
        "actual file-journal promotion failed");
    const auto readJournal = [&] {
        std::ifstream input(fixture.sessionJournal->journalPath(), std::ios::binary);
        expect(input.is_open(), "promoted session journal missing");
        return std::vector<std::uint8_t>{
            std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    };
    expect(!devour::test::frozenSessionJournalV1Readable(readJournal()),
        "frozen 0.3.45 reader accepted the incompatible live promote receipt");
    bool wfpRemoved = false;
    unsigned childRecoveries = 0;
    devour::agent::WindowsStandbyRollbackCleanupDependencies dependencies{
        .requireWireGuardRecovery = true,
        .environmentReady = [] { return true; },
        .wireGuardAvailable = [] { return true; },
        .recoverWireGuard = [&] { return fixture.adapter->destroyAll(); },
        .loadStandbyJournal = [&] { return fixture.standbyJournal->load(); },
        .finalizeStandbyJournal = [&] {
            return fixture.standbyJournal->markRecoveredAfterCleanup();
        },
        .loadNetworkJournal = [] {
            return devour::agent::WindowsWireGuardNetworkJournalLoad{};
        },
        .loadSessionJournal = [&] { return fixture.sessionJournal->load(); },
        .markSessionRecovered = [&](const std::string& key) {
            return fixture.sessionJournal->markRecovered(key);
        },
        .markSessionAcknowledged = [&](const std::string& key) {
            return fixture.sessionJournal->markAcknowledged(key);
        },
        .normalizeSessionForRollback = [&](const std::string& key) {
            return fixture.sessionJournal->normalizeRecoveredForRollback(key);
        },
        .recoverChildBackends = {
            [&] { ++childRecoveries; return true; },
            [&] { ++childRecoveries; return true; },
            [&] { ++childRecoveries; return true; }},
        .confirmAllNetworkJournalsEmpty = [&] {
            return childRecoveries == 3 &&
                devour::agent::confirmEmptyWindowsRollbackNetworkJournals(
                fixture.directory.path());
        },
        .removeOwnedWfpPolicy = [&] {
            wfpRemoved = fixture.adapter->instances().empty() &&
                devour::test::frozenSessionJournalV1Readable(readJournal());
            return wfpRemoved;
        },
    };
    const auto cleanup = devour::agent::prepareWindowsStandbyRollbackState(dependencies);
    expect(cleanup.succeeded() && cleanup.legacySessionNormalized &&
            cleanup.childBackendsRecovered && childRecoveries == 3 && wfpRemoved,
        "promotion cleanup reported success before frozen-reader compatibility");
    expect(devour::test::frozenSessionJournalV1Readable(readJournal()) &&
            fixture.standbyJournal->load().error ==
                WindowsWireGuardStandbyJournalError::NotFound,
        "promotion to cleanup to frozen 0.3.45 file-reader chain failed");
}

void promotionWhileInitialConnectIsForbidden()
{
    StandbySessionFixture fixture;
    auto session = fixture.makeSession();
    expect(session.recover().succeeded(), "session recovery failed");
    const auto beforeConnect = session.promoteStandby(
        LocalAgentTunnelIdentity{.selection = activeSelection(), .generation = 1U,
            .interfaceId = 0x100000002ULL},
        LocalAgentTunnelIdentity{.selection = reserveSelection(), .generation = 2U,
            .interfaceId = 0x100000003ULL},
        promoteKey('6'));
    expect(!beforeConnect.succeeded() &&
            fixture.adapter->activeHandle == InvalidVpnInstanceHandle &&
            fixture.adapter->standbyHandle == InvalidVpnInstanceHandle,
        "promotion without a completed active connection mutated adapter state");
}

void standbyPollingCannotHideEstablishedPrimaryNativeFailure()
{
    for (const bool nativeFailure : {false, true}) {
        ValidityStandbySessionFixture fixture;
        auto session = fixture.makeSession();
        fixture.recoverConnectAcknowledgeAndEstablish(session);
        const auto identities = prepareReadyReserve(fixture, session, prepareKey());
        const auto primary = fixture.adapter->activeHandle;
        const auto reserve = fixture.adapter->standbyHandle;
        if (nativeFailure) {
            // NtAdapter maps a failed exact IP Helper route observation to
            // this native hard-failure boundary, covered by its own suite.
            fixture.adapter->activeHealth.hardFailure = true;
            fixture.adapter->activeHealth.engineHealthy = false;
        } else {
            fixture.adapter->activeHealth.confirmedEgressFailure = true;
            fixture.healthProbe->sampleResult = {.ready = true, .dnsHealthy = false,
                .egressHealthy = false, .hardFailure = true};
        }
        const auto result = session.standbyHealth();
        if (nativeFailure) {
            expect(result.sessionError == LocalAgentSessionError::HealthUnavailable &&
                result.status.state == LocalAgentStandbyState::Unavailable &&
                !result.status.active && !session.activeSelection() &&
                fixture.adapter->activeHandle == InvalidVpnInstanceHandle &&
                fixture.adapter->standbyHandle == InvalidVpnInstanceHandle,
                "command 35 returned a healthy reserve while the established primary failed");
            expect(std::ranges::find(fixture.adapter->destroyedRouteGenerations,
                    std::pair{primary, identities.first.generation}) != fixture.adapter->destroyedRouteGenerations.end() &&
                std::ranges::find(fixture.adapter->destroyedRouteGenerations,
                    std::pair{reserve, identities.second.generation}) != fixture.adapter->destroyedRouteGenerations.end(),
                "primary failure cleanup attributed reserve routes to the primary generation");
            const auto state = session.status();
            expect(state.state == LocalAgentConnectionState::Disconnected &&
                state.result.error == LocalAgentSessionError::HealthUnavailable,
                "primary route/native loss did not persist a client-visible failed session");
        } else {
            expect(result.succeeded() && result.status.active &&
                fixture.adapter->activeHandle == primary && session.activeSelection(),
                "diagnostic probe failure became primary route/native failure");
        }
    }
}

void nativeWorkerTeardownRetainsStopNotification()
{
    using namespace devour::agent;
    constexpr unsigned idleWatchdogs = 256U;
    constexpr unsigned completedWatchdogs = 128U;
    constexpr unsigned idleProbes = 128U;
    const auto started = std::chrono::steady_clock::now();
    for (unsigned index = 0U; index != idleWatchdogs; ++index) {
        WindowsWireGuardConnectWatchdog watchdog;
        if ((index % 2U) != 0U) std::this_thread::yield();
    }
    for (unsigned index = 0U; index != completedWatchdogs; ++index) {
        std::atomic<bool> evaluated{false};
        WindowsWireGuardConnectWatchdog watchdog;
        expect(watchdog.arm(std::chrono::seconds(1), [&](bool) {
            evaluated.store(true, std::memory_order_release);
            return WindowsWireGuardConnectWatchdogDecision::Stop;
        }), "teardown watchdog did not arm");
        expect(waitForTrue(evaluated, std::chrono::seconds(2)),
            "teardown watchdog did not complete its callback");
    }
    class IdleNativeApi final : public IWindowsTunnelProbeNativeApi {
    public:
        WindowsTunnelProbeEndpointObservation probeEndpoint(
            std::uint64_t, const WindowsTunnelProbeEndpoint&, const std::string&,
            AgentHealthProbePolicy, std::chrono::milliseconds) noexcept override
        {
            calls.fetch_add(1U, std::memory_order_relaxed);
            return {};
        }
        std::atomic<unsigned> calls{0U};
    };
    const auto native = std::make_shared<IdleNativeApi>();
    const WindowsTunnelHealthProbeConfiguration configuration{
        .endpoints = {WindowsTunnelProbeEndpoint{
            .host = "first.devour.example", .path = "/health", .faultDomain = "first"},
            WindowsTunnelProbeEndpoint{
            .host = "second.devour.example", .path = "/health", .faultDomain = "second"}}};
    for (unsigned index = 0U; index != idleProbes; ++index) {
        WindowsTunnelHealthProbe probe(configuration, native);
        if ((index % 2U) != 0U) std::this_thread::yield();
    }
    expect(native->calls.load(std::memory_order_relaxed) == 0U,
        "idle teardown regression performed a native network probe");
    std::cout << "WORKER_TEARDOWN idle_watchdogs=" << idleWatchdogs
        << " completed_watchdogs=" << completedWatchdogs << " idle_probes=" << idleProbes
        << " native_calls=0 elapsed_ms=" << std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - started).count() << '\n';
}

void failedBoundedAssertionReleasesFakeBeforeFutureJoin()
{
    std::atomic<bool> released{false};
    std::atomic<bool> entered{false};
    std::atomic<bool> unwound{false};
    std::atomic<bool> rescued{false};
    std::jthread rescue([&] {
        if (!waitForTrue(unwound, std::chrono::seconds(2))) {
            rescued.store(true, std::memory_order_release);
            released.store(true, std::memory_order_release);
        }
    });
    bool caught = false;
    try {
        std::future<void> blocked;
        const ScopeExit releaseOnExit([&] {
            released.store(true, std::memory_order_release);
        });
        blocked = std::async(std::launch::async, [&] {
            entered.store(true, std::memory_order_release);
            while (!released.load(std::memory_order_acquire)) std::this_thread::yield();
        });
        expect(waitForTrue(entered, std::chrono::seconds(1)),
            "assertion-unwind fake did not enter its blocked operation");
        expect(blocked.wait_for(std::chrono::milliseconds(1)) == std::future_status::ready,
            "injected bounded assertion timeout");
    } catch (const std::exception& error) {
        caught = std::string(error.what()) == "injected bounded assertion timeout";
    }
    unwound.store(true, std::memory_order_release);
    rescue.join();
    expect(caught && !rescued.load(std::memory_order_acquire),
        "assertion unwind joined a future before releasing its blocked fake");
    std::cout << "HARNESS_UNWIND injected_timeout=1 release_before_future_join=1 rescue_wake=0\n";
}

} // namespace

int main(const int argc, char* argv[])
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"real failed prepare requires exact drop before Ready replenishment",
            realFailedPrepareRequiresExactDropThenAllowsReadyReplenishment},
        {"failed create quarantine handle remains addressable until exact cleanup",
            failedCreateQuarantineHandleRemainsAddressableUntilExactCleanup},
        {"no-handle prepare timeout requires all-role cleanup proof", noHandlePrepareTimeoutRequiresAllRoleCleanupProof},
        {"finished late create frees the reserve without stopping the active tunnel",
            finishedLateCreateFreesTheReserveWithoutStoppingTheActiveTunnel},
        {"canceled inflight ambiguous no-handle prepare retains terminal WAL",
            cancelledInflightAmbiguousNoHandlePrepareRetainsTerminalWal},
        {"canceled inflight prepare completes drop after exact cleanup proof",
            [] { cancelledInflightPrepareCompletesDropAfterExactCleanupProof(false); }},
        {"delivered cleanup failure is finished by a later drop request",
            [] { cancelledInflightPrepareCompletesDropAfterExactCleanupProof(true); }},
        {"OpenVPN active-only handover uses exact old owner and rejects reserve",
            openVpnActiveOnlyHandoverUsesExactOldOwnerAndRejectsReserve},
        {"standby readiness arm binds exact context and failure cleans only reserve",
            standbyReadinessArmBindsExactContextAndFailureCleansOnlyReserve},
        {"same and mixed protocol pairs promote with engine-local handle collisions",
            sameAndMixedProtocolPairsPromoteWithEngineLocalHandleCollisions},
        {"mixed protocol failure resumes exact old owner and recovery sweeps both engines",
            mixedProtocolFailureResumesExactOldOwnerAndRecoverySweepsBothEngines},
        {"independent reserve proof requires its current worker", independentReserveProofRequiresItsOwnCurrentProducer},
        {"userspace reserve proof follows native engine aliases", userspaceReserveProofUsesNativeEngineEvidenceForEveryAlias},
        {"pair capacity and reserve binding must remain current", pairCapacityAndReserveBindingMustRemainCurrent},
        {"restart cannot finalize protocol role without its registered engine",
            restartCannotFinalizeProtocolRoleWithoutItsRegisteredEngine},
        {"promotion freshly requires chosen exit and independent entry metadata",
            promotionFreshlyRequiresChosenExitAndIndependentEntryMetadata},
        {"capabilities advertise warm standby only when backend and WAL exist",
            capabilitiesAdvertiseWarmStandbyOnlyWhenBackendAndWalExist},
        {"production guarded mode proves native reserves on their own interfaces",
            productionGuardedPreparesNativePairsWithBoundProof},
        {"production NoBlocking admits and promotes every advertised native pair",
            productionNoBlockingPreparesAndPromotesEveryNativePair},
        {"duplicate Connect keeps the same ready reserve", duplicateConnectKeepsReadyReserve},
        {"profile refresh replenishes and promotes the current reserve across Windows engines",
            profileRefreshReplenishesReserveAndPromotesCurrentCredentials},
        {"command 35 retains a route-free native reserve after one handshake",
            routeFreeNativeStandbyReportsOneHandshakeThroughProofCommand},
        {"production guarded promotion rolls back when the handover guard is lost",
            productionGuardedPromotionRollsBackWhenGuardIsLost},
        {"WireGuard application policy routes active and reserve ownership through Xray",
            wireGuardApplicationPolicyUsesXrayForActiveAndReserve},
        {"Hysteria private entry silence leaves a Ready reserve for promotion",
            hysteriaPrivateEntrySilenceLeavesReadyReserveForPromotion},
        {"hostname reserve binds its own network scope", hostnameReserveBindsItsOwnNetworkScopeAtPromotion},
        {"watchdog private entry silence grants only bounded Ready standby grace",
            watchdogPrivateEntrySilenceBoundsTheTimeForReadyStandby},
        {"Hysteria and Amnezia use a mixed capture reserve", hysteriaCaptureCanPromoteAmneziaAndRetainsTheDeviceRulesDnsOwner},
        {"live Hysteria rules retain roles and transfer DNS on native promotion", liveRulesKeepHysteriaCaptureAndMoveDnsToNativeOnPromotion},
        {"live native policy health failure retains active and reserve", liveNativePolicyFailureRetainsTheActiveAndReserve},
        {"explicit cold policy refuses standby without touching healthy primary",
            productionColdPolicyRefusesStandbyWithoutTouchingHealthyPrimary},
        {"production cold policy still recovers legacy warm standby debt",
            productionColdPolicyStillRecoversLegacyWarmStandbyDebt},
        {"capability snapshots bound unique engine calls and preserve alias pairs",
            capabilitySnapshotsBoundUniqueEngineCallsAndPreserveAliasPairs},
        {"prepare health drop reserve lifecycle",
            prepareHealthDropReserveLifecycle},
        {"prepare rejects same entry same domain missing domain and wrong scope",
            prepareRejectsSameEntrySameDomainMissingDomainAndWrongScope},
        {"initial reserve without handshake stays preparing until current health is fresh",
            initialReserveWithoutHandshakeStaysPreparingUntilCurrentHealthIsFresh},
        {"ready reserve that turns stale must not promote",
            readyReserveThatTurnsStaleMustNotPromote},
        {"stale reserve cleanup failure retains debt",
            staleReserveCleanupFailureRetainsDebt},
        {"throwing standby create does not escape worker or publish clean state",
            throwingStandbyCreateDoesNotEscapeWorkerOrPublishCleanState},
        {"queued prepare destroyed session cancels before adapter mutation",
            queuedPrepareDestroyedSessionCancelsBeforeAdapterMutation},
        {"inflight prepare destroyed session returns and late cleans with shared state",
            inflightPrepareDestroyedSessionReturnsAndLateCleansWithSharedState},
        {"late stale worker cleanup failure after session destruction has durable debt",
            lateStaleWorkerCleanupFailureAfterSessionDestructionHasDurableDebt},
        {"disconnect cancels queued prepare and late worker does not publish reserve",
            disconnectCancelsQueuedPrepareAndLateWorkerDoesNotPublishReserve},
        {"disconnect during inflight reserve create does not wait or publish",
            disconnectDuringInflightReserveCreateDoesNotWaitOrPublish},
        {"promotion WAL failures rollback before publish and protect after publish",
            promotionWalFailuresRollbackBeforePublishAndProtectAfterPublish},
        {"promotion native failures rollback or protect by boundary",
            promotionNativeFailuresRollbackOrProtectByBoundary},
        {"promotion rechecks reserve freshness immediately before native promote",
            promotionRechecksReserveFreshnessImmediatelyBeforeNativePromote},
        {"stop during blocked promotion does not interleave or release guard",
            stopDuringBlockedPromotionDoesNotInterleaveOrReleaseGuard},
        {"promotion validates expected identities and publishes reserve as active",
            promotionValidatesExpectedIdentitiesAndPublishesReserveAsActive},
        {"promotion baselines traffic after native promote",
            promotionBaselinesTrafficAfterNativePromote},
        {"promotion rearms watchdog and primary transport uses promoted binding after ACK",
            promotionRearmsWatchdogAndPrimaryTransportUsesPromotedBindingAfterAck},
        {"promotion proves committed path before publication", promotionProvesTheCommittedPathBeforePublishing},
        {"native postcommit death CBOR ACK and exact empty rollback replay", failedPromotedProofRoundTripsEmptyRollbackAndExactReplay},
        {"native postcommit death real pipe ACK and numeric failure diagnostics", failedPromotedProofPipeAcknowledgesAndLogsSemanticFailure},
        {"real rollback CBOR ACK completes bridge pending across 30-second maintenance",
            realRollbackWireAckCompletesBridgePendingAcrossThirtySecondMaintenance},
        {"completed unreconciled prepare destructor cleans or retains durable debt",
            completedUnreconciledPrepareDestructorCleansOrRetainsDurableDebt},
        {"profile expiry watchdog stops active and ready reserve before guard release",
            profileExpiryWatchdogStopsActiveAndReadyReserveBeforeGuardRelease},
        {"standby commands refuse expired profile before native mutation",
            standbyCommandsRefuseExpiredProfileBeforeNativeMutation},
        {"expired profile before prepare reconcile does not publish ready reserve",
            expiredProfileBeforePrepareReconcileDoesNotPublishReadyReserve},
        {"stop destroys active and reserve", stopDestroysActiveAndReserve},
        {"restart recovery cleans all roles and standby WAL",
            restartRecoveryCleansAllRolesAndStandbyWal},
        {"receipts are exact and lost responses replay without duplicate worker",
            receiptsAreExactAndLostResponsesReplayWithoutDuplicateWorker},
        {"promotion receipts replay without duplicate native transition",
            promotionReceiptsReplayWithoutDuplicateNativeTransition},
        {"drop receipts replay exactly and reject wrong identity",
            dropReceiptsReplayExactlyAndRejectWrongIdentity},
        {"drop applied journal failure replays checkpoint without duplicate destroy",
            dropAppliedJournalFailureReplaysCheckpointWithoutDuplicateDestroy},
        {"configured empty standby WAL releases after cleanup proof",
            recoveryWithConfiguredEmptyStandbyWalReleasesAfterCleanupProof},
        {"configured standby WAL native cleanup failure keeps guard",
            recoveryDoesNotReleaseConfiguredStandbyWalWhenNativeCleanupFails},
        {"protected standby WAL waits for native cleanup proof",
            recoveryKeepsProtectedStandbyWalUntilNativeCleanupIsProven},
        {"cleanup journal failure does not pretend release",
            cleanupJournalFailureDoesNotPretendRelease},
        {"mirror promoted active failure stops both roles without guard release",
            mirrorPromotedActiveFailureStopsBothRolesWithoutGuardRelease},
        {"write-through mirror failure Stop reconciles durable selection after native proof",
            writeThroughMirrorFailureStopReconcilesDurableSelectionAfterNativeProof},
        {"new Stop key completes old Prepared or Applied Disconnect after native cleanup",
            newStopKeyCompletesOldPreparedOrAppliedDisconnectAfterNativeCleanup},
        {"real journals serialize prepare drop promotion and mirror active",
            realJournalsSerializePrepareDropPromotionAndMirrorActive},
        {"Stop completes late promotion debt before releasing protection",
            stopCompletesLatePromotionDebtBeforeReleasingProtection},
        {"transient drop failure can retry same key and ordinary Stop",
            transientDropFailureCanRetrySameKeyAndOrdinaryStop},
        {"owner Stop retries timed-out cleanup of a replaced reserve",
            ownerStopRetriesTimedOutCleanupOfReplacedReserve},
        {"ACKed preparing reserve without handshake can Stop both roles",
            acknowledgedPreparingReserveWithoutHandshakeCanStopBothRoles},
        {"failed suspend requires proven resume before retained active receipt",
            failedSuspendRequiresProvenResumeBeforeRetainedActiveReceipt},
        {"actual promotion rollback cleanup is readable by frozen 0.3.45 reader",
            actualPromotionRollbackCleanupIsReadableByFrozen0345Reader},
        {"promotion while initial connect is forbidden",
            promotionWhileInitialConnectIsForbidden},
        {"standby polling cannot hide established primary native failure",
            standbyPollingCannotHideEstablishedPrimaryNativeFailure},
        {"native worker teardown retains stop notification", nativeWorkerTeardownRetainsStopNotification},
        {"failed bounded assertion releases fake before future join", failedBoundedAssertionReleasesFakeBeforeFutureJoin},
    };

    const bool teardownOnly = argc == 2 && std::string_view(argv[1]) == "--worker-teardown-only";
    if (argc != 1 && !teardownOnly) return 64;
    std::size_t passed = 0U;
    std::size_t selected = 0U;
    for (const auto& test : tests) {
        if (teardownOnly && test.first != "native worker teardown retains stop notification" &&
            test.first != "failed bounded assertion releases fake before future join") continue;
        ++selected;
        std::cout << "RUN " << test.first << std::endl;
        try {
            test.second();
            ++passed;
            std::cout << "PASS " << test.first << std::endl;
        } catch (const std::exception& error) {
            std::cerr << "FAIL " << test.first << ": " << error.what() << '\n';
        }
    }
    if (passed != selected) {
        std::cerr << passed << "/" << selected << " standby session tests passed\n";
        return 1;
    }
    std::cout << passed << "/" << selected << " standby session tests passed\n";
    return 0;
}
