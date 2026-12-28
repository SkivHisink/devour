#include "agent/windows/WindowsProtectionCoordinator.h"
#include "agent/windows/WindowsNamedPipeBudget.h"
#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"
#include "agent/windows/WindowsWireGuardNetworkPolicy.h"
#include "agent/LocalAgentVpnAgent.h"
#include "agent/LocalAgentWire.h"
#include "agent/ProtectionJournalCodec.h"
#include "FrozenWindowsProtectionLegacy042Fixture.h"
#include "agent/WindowsClientUserContract.h"
#include "agent/WindowsUserReattachReceipt.h"
#include "agent/SplitTunnelPolicyStore.h"
#include "agent/windows/WindowsProtectionLifecycleGate.h"
#include "agent/windows/WindowsAgentServiceLifetime.h"
#include "agent/windows/WindowsBootstrapProtectionRelease.h"
#ifdef _WIN32
#include "agent/windows/WindowsClientUserScopeRouter.h"
#include "agent/windows/WindowsRestoredConnectionPolicy.h"
#endif
#include "client/ClientRuntime.h"
#include "failover/FailoverController.h"
#include "failover/FailoverStateStore.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <filesystem>
#include <future>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <thread>
#include <string>
#include <utility>
#include <vector>

namespace devour::agent {
class DiagnosticActorTestFixture final {
public:
    [[nodiscard]] static AuthenticatedDiagnosticActor forRecord(const protection::JournalRecord& record,
        const std::shared_ptr<const IDiagnosticActorLifetime>& lifetime)
    {
        AuthenticatedDiagnosticActor::OwnerKey key{}; key.fill(81U);
        return AuthenticatedDiagnosticActor(key, record.owner.authorizationEpoch, lifetime,
            record.owner.principalDigest, record.owner.logonDigest);
    }
    [[nodiscard]] static AuthenticatedDiagnosticActor forSid(
        const std::string_view sid, const std::shared_ptr<const IDiagnosticActorLifetime>& lifetime)
    {
        AuthenticatedDiagnosticActor::OwnerKey owner{}; owner.fill(81U);
        AuthenticatedDiagnosticActor::OwnerKey logon{}; logon.fill(82U);
        return AuthenticatedDiagnosticActor(owner, 9U, lifetime, windowsUserPrincipalDigest(sid), logon);
    }
    [[nodiscard]] static AuthenticatedDiagnosticActor forSidLogon(const std::string_view sid, const std::uint8_t marker,
        const std::shared_ptr<const IDiagnosticActorLifetime>& lifetime)
    {
        AuthenticatedDiagnosticActor::OwnerKey owner{}; owner.fill(81U);
        AuthenticatedDiagnosticActor::OwnerKey logon{}; logon.fill(marker);
        return AuthenticatedDiagnosticActor(owner, 9U, lifetime, windowsUserPrincipalDigest(sid), logon);
    }
    [[nodiscard]] static AuthenticatedDiagnosticActor forSidProcess(const std::string_view sid,
        const std::uint8_t process, const std::uint8_t logon,
        const std::shared_ptr<const IDiagnosticActorLifetime>& lifetime)
    {
        AuthenticatedDiagnosticActor::OwnerKey processKey{}; processKey.fill(process);
        AuthenticatedDiagnosticActor::OwnerKey logonKey{}; logonKey.fill(logon);
        return AuthenticatedDiagnosticActor(processKey, 9U, lifetime, windowsUserPrincipalDigest(sid), logonKey);
    }
    [[nodiscard]] static AuthenticatedDiagnosticActor make(
        const std::uint8_t process, const std::uint8_t principal,
        const std::uint8_t logon,
        const std::shared_ptr<const IDiagnosticActorLifetime>& lifetime,
        const std::uint64_t epoch = 9U)
    {
        AuthenticatedDiagnosticActor::OwnerKey ownerKey{};
        AuthenticatedDiagnosticActor::OwnerKey principalKey{};
        AuthenticatedDiagnosticActor::OwnerKey logonKey{};
        for (std::size_t index = 0U; index < ownerKey.size(); ++index) {
            ownerKey[index] = static_cast<std::uint8_t>(process + index + 1U);
            principalKey[index] = static_cast<std::uint8_t>(principal + index + 1U);
            logonKey[index] = static_cast<std::uint8_t>(logon + index + 1U);
        }
        return AuthenticatedDiagnosticActor(ownerKey, epoch, lifetime, principalKey, logonKey);
    }
};
}

namespace {
using namespace devour::agent;
using namespace devour::agent::protection;
using namespace std::chrono_literals;

void expect(const bool condition, const std::string& message)
{ if (!condition) throw std::runtime_error(message); }

Digest32 digest(const std::uint8_t seed)
{
    Digest32 value{};
    for (std::size_t index = 0U; index < value.size(); ++index) value[index] = static_cast<std::uint8_t>(seed + index + 1U);
    return value;
}

SessionId session(const std::uint8_t seed)
{
    SessionId value{};
    for (std::size_t index = 0U; index < value.size(); ++index) value[index] = static_cast<std::uint8_t>(seed + index + 1U);
    return value;
}

ClockSample clock(const std::uint64_t elapsed, const std::uint8_t boot = 1U, const bool trusted = true)
{ return {.bootIdDigest = digest(boot), .bootElapsedMs = elapsed, .wallUnixSeconds = 2'000'000'000U + elapsed / 1000U, .trusted = trusted}; }

PrincipalIdentity principal(const std::uint8_t sid = 10U, const std::uint8_t logon = 20U)
{ return {.principalDigest = digest(sid), .logonDigest = digest(logon), .authorizationEpoch = 9U}; }

Generation generation(const std::uint64_t value = 1U)
{ return {.machineSessionId = session(40U), .value = value}; }

SelectionReference selectionProof(const bool valid = true)
{
    return {.stagedSelectionDigest = digest(60U), .profileValidityAnchorDigest = digest(70U), .lanSelectionDigest = digest(80U),
        .stagedSelectionPresent = valid, .profileValidityAnchorPresent = valid, .lanSelectionPresent = true,
        .lanRequested = true, .originalValidityProofPreserved = valid};
}

ProtectionCapabilities capabilities()
{ return {.status = true, .mode = true, .normalPause = true, .strictPause = false, .ownerReattach = true, .guardedEngineAvailable = true}; }

JournalRecord ownedRecord(const ProtectionMode mode = ProtectionMode::Normal, const ProtectionPhase phase = ProtectionPhase::OnlineProtected)
{
    JournalRecord record;
    record.mode = mode;
    record.modeExplicitlyChosen = true;
    record.phase = phase;
    record.owner = principal();
    record.generation = generation(7U);
    record.generationFloor = 6U;
    record.capabilities = capabilities();
    record.clockAnchor = clock(10'000U);
    record.resumeSelection = selectionProof();
    return record;
}

class Lifetime final : public IDiagnosticActorLifetime {
public:
    bool alive() const noexcept override { return alive_; }
    bool alive_{true};
};

AuthenticatedDiagnosticActor actor(const std::uint8_t process = 30U, const std::uint8_t sid = 10U, const std::uint8_t logon = 20U,
    const std::shared_ptr<Lifetime>& lifetime = std::make_shared<Lifetime>(), const std::uint64_t epoch = 9U)
{ return DiagnosticActorTestFixture::make(process, sid, logon, lifetime, epoch); }

LocalAgentRequestContext context(const std::string& id, const std::string& key = "idem")
{ return {.requestId = id, .deadlineUnixMilliseconds = 1234, .idempotencyKey = key}; }

LocalAgentSessionSelection sessionSelection()
{ return {.profileId = "11111111-1111-4111-8111-111111111111", .deviceId = "22222222-2222-4222-8222-222222222222", .manifestVersion = 4U, .candidateId = "33333333-3333-4333-8333-333333333333"}; }

LocalAgentSessionSelection unmanagedAwgSelection()
{ auto selected = sessionSelection(); selected.candidateId = "awg-unmanaged"; return selected; }

class FakeIo final : public IWindowsProtectionStateFileIo {
public:
    bool retainsJournalLease() const noexcept override { return journalLeaseAcquired; }
    WindowsProtectionStateFileRead readOwnerStopProtected(const std::size_t maximumBytes) override
    {
        const std::lock_guard lock(ownerStopMutex);
        ++ownerStopReads;
        if (ownerStopReadError != WindowsProtectionStateFileIoError::None) return {.error = ownerStopReadError};
        if (!ownerStop) return {.error = WindowsProtectionStateFileIoError::NotFound};
        if (ownerStop->size() > maximumBytes) return {.error = WindowsProtectionStateFileIoError::Oversize};
        return {.bytes = *ownerStop};
    }
    WindowsProtectionStateFileIoError writeOwnerStopProtected(const std::span<const std::uint8_t> bytes) override
    {
        if (onOwnerStopWrite) onOwnerStopWrite(bytes);
        const std::lock_guard lock(ownerStopMutex);
        ++ownerStopWrites;
        if (ownerStopWriteFaults != 0U) {
            --ownerStopWriteFaults;
            ++ownerStopWriteFaultHits;
            return WindowsProtectionStateFileIoError::StorageFailure;
        }
        if (ownerStopWriteError != WindowsProtectionStateFileIoError::None) return ownerStopWriteError;
        ownerStop = std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        return WindowsProtectionStateFileIoError::None;
    }
    WindowsProtectionStateFileIoError lock() override
    {
        ++locks;
        if (lockError == WindowsProtectionStateFileIoError::None) journalLeaseAcquired = true;
        return lockError;
    }

    WindowsProtectionStateFileRead readProtected(const WindowsProtectionStateFile file, const std::size_t maximumBytes) override
    {
        if (requireJournalLease && !journalLeaseAcquired)
            return {.error = WindowsProtectionStateFileIoError::LockFailure};
        const auto index = slot(file);
        const auto read = ++reads[index];
        if (onRead) {
            const auto error = onRead(file, read);
            if (error != WindowsProtectionStateFileIoError::None) return {.error = error};
        }
        if (readErrors[index] != WindowsProtectionStateFileIoError::None) return {.error = readErrors[index]};
        if (!files[index]) return {.error = WindowsProtectionStateFileIoError::NotFound};
        if (files[index]->size() > maximumBytes) return {.error = WindowsProtectionStateFileIoError::Oversize};
        return {.bytes = *files[index], .error = WindowsProtectionStateFileIoError::None};
    }

    WindowsProtectionStateFileIoError writeAtomicProtected(const WindowsProtectionStateFile file, std::span<const std::uint8_t> plaintext) override
    {
        writes.push_back(file);
        if (!writeFaults.empty()) {
            const auto fault = writeFaults.front();
            writeFaults.erase(writeFaults.begin());
            if (fault != WindowsProtectionStateFileIoError::None) return fault;
        }
        files[slot(file)] = std::vector<std::uint8_t>(plaintext.begin(), plaintext.end());
        if (onWrite) onWrite(file, plaintext);
        return WindowsProtectionStateFileIoError::None;
    }

    static std::size_t slot(const WindowsProtectionStateFile file) noexcept
    { return file == WindowsProtectionStateFile::Record ? 0U : 1U; }

    std::array<std::optional<std::vector<std::uint8_t>>, 2> files{};
    std::array<WindowsProtectionStateFileIoError, 2> readErrors{WindowsProtectionStateFileIoError::None, WindowsProtectionStateFileIoError::None};
    std::array<unsigned, 2> reads{};
    std::function<WindowsProtectionStateFileIoError(WindowsProtectionStateFile, unsigned)> onRead;
    std::vector<WindowsProtectionStateFileIoError> writeFaults;
    std::vector<WindowsProtectionStateFile> writes;
    WindowsProtectionStateFileIoError lockError{WindowsProtectionStateFileIoError::None};
    int locks{0};
    bool requireJournalLease{false};
    bool journalLeaseAcquired{false};
    std::function<void(WindowsProtectionStateFile, std::span<const std::uint8_t>)> onWrite;
    std::mutex ownerStopMutex;
    std::optional<std::vector<std::uint8_t>> ownerStop;
    std::function<void(std::span<const std::uint8_t>)> onOwnerStopWrite;
    std::atomic<unsigned> ownerStopWrites{0U};
    unsigned ownerStopReads{0U};
    unsigned ownerStopWriteFaults{0U};
    unsigned ownerStopWriteFaultHits{0U};
    WindowsProtectionStateFileIoError ownerStopReadError{WindowsProtectionStateFileIoError::None};
    WindowsProtectionStateFileIoError ownerStopWriteError{WindowsProtectionStateFileIoError::None};
};

class FakeNative final : public IWindowsProtectionCoordinatorNative {
public:
    ProtectionError configureProtectionMode(const ProtectionMode mode) override
    {
        configuredModes.push_back(mode);
        if (mode != ProtectionMode::NoBlocking && nativeInterrupted.load(std::memory_order_acquire))
            return ProtectionError::CleanupRequired;
        if (configureError != ProtectionError::None) return configureError;
        if (guard && !guard->setBlockingEnabled(mode != ProtectionMode::NoBlocking)) return ProtectionError::RecoveryRequired;
        configuredMode = mode;
        if (mode == ProtectionMode::NoBlocking) {
            observation.state = WindowsProtectionObservedState::CleanOpen;
            observation.preexistingGuard = false; observation.nativeOwnedGuard = false;
        }
        if (onConfigure) onConfigure(mode);
        return ProtectionError::None;
    }
    ProtectionError admitUserCommand(const AuthenticatedDiagnosticActor& actor,
        const LocalAgentWireRequest& request, const JournalRecord& record, const Generation& captured) override
    {
        ++admitCalls;
        lastAdmitCommand = request.command;
        if (onAdmit) return onAdmit(actor, request, record, captured);
        return admitError;
    }
    ProtectionError prepareCallerScope(const AuthenticatedDiagnosticActor& actor) override
    {
        ++prepareScopeCalls;
        lastPreparedPrincipal = actor.principalKey();
        if (onPrepareScope) return onPrepareScope(actor);
        return prepareScopeError;
    }
    bool hasUserScopes() const noexcept override { ++hasUserScopeCalls; return userScopes; }
    bool cleanHandoffNativeProof() override
    { return cleanHandoffProof && windowsProtectionOpenAdmissionAllowed(configuredMode, observation); }
    bool resetAfterCompletedOwnerRelease() override
    {
        ++interruptionResets;
        if (guard && !guard->resetBlockingInterruptionAfterCleanup()) return false;
        if (resetInterruptionOk) nativeInterrupted.store(false, std::memory_order_release);
        return resetInterruptionOk;
    }
    bool userInternetReleased() override { return payloadReleased; }
    bool validateUserReattach(const JournalRecord& record) override
    {
        ++validateReattachCalls;
        lastValidatedGeneration = record.generation;
        if (onValidateReattach) return onValidateReattach(record);
        return validateReattachOk;
    }
    bool userReattachAuthorityUncertain() const noexcept override { return reattachAuthorityUncertain; }
    bool userReattachRetryIntent() const noexcept { return reattachRetryIntent; }
    bool beginUserReattach(const AuthenticatedDiagnosticActor& actor, const JournalRecord& record) override
    {
        ++beginReattachCalls;
        beginRecord = record;
        beginActor = actor.principalKey();
        if (onBeginReattach) return onBeginReattach(actor, record);
        return beginReattachOk;
    }
    bool completeUserReattach(const JournalRecord& record) override
    {
        ++completeReattachCalls;
        completeRecord = record;
        if (onCompleteReattach) return onCompleteReattach(record);
        return completeReattachOk;
    }
    ClockSample trustedClock() override
    {
        // WindowsProtectionRuntime supplies no elapsed/boot evidence when its
        // underlying clock sample is invalid. Keeping stale elapsed bytes in a
        // fake hides reinitialization accidentally replenishing a live lease.
        return now.trusted ? now : ClockSample{};
    }
    WindowsProtectionObservation observeProtection() override
    {
        ++observations;
        if (onObserve) onObserve();
        if (guard) {
            const auto value = guard->observeProtectionPolicy();
            observation = {.state = value == WindowsWfpProtectionObservation::Protected
                ? WindowsProtectionObservedState::OwnedGuarded : value == WindowsWfpProtectionObservation::OwnedOpen
                ? WindowsProtectionObservedState::CleanOpen : WindowsProtectionObservedState::Unknown,
                .preexistingGuard = value == WindowsWfpProtectionObservation::Protected,
                .nativeOwnedGuard = value == WindowsWfpProtectionObservation::Protected,
                .selectiveGuard = guard->observeInverseProtection()};
        }
        return observation;
    }
    ProtectionError beginConnectionProtection() override
    { ++beginProtectionCalls; return !guard || guard->beginConnectionProtection() ? ProtectionError::None : ProtectionError::RecoveryRequired; }
    void stopConnectionProtection() noexcept override
    { if (guard) guard->stopConnectionProtection(); }
    bool guardedEngineAvailable(const std::optional<LocalAgentSessionSelection>& selection) override
    { lastAvailabilityHadSelection = selection.has_value(); return available; }
    bool unmanagedEngineAvailable(const LocalAgentSessionSelection& selection) override
    { ++unmanagedChecks; lastUnmanagedCandidate = selection.candidateId; return unmanagedAvailable && selection.candidateId == unmanagedCandidateId; }
    WindowsProtectionSelectionProofResult originalSelectionProof(const std::optional<LocalAgentSessionSelection>& selection) override
    {
        if (onSelectionProof) onSelectionProof();
        lastProofHadSelection = selection.has_value();
        return {.proof = proof, .originalValidityExpired = originalValidityExpired,
            .lanRestoreProofMissing = lanRestoreProofMissing, .originalSelectionRemoved = originalSelectionRemoved,
            .lanConnected = lanConnected,
            .originalSignedProfile = originalSignedProfile,
            .originalValidityRefreshRequired = originalValidityRefreshRequired};
    }
    std::optional<Digest32> startupSelectionContinuity(const SelectionReference&) override { return selectionContinuity; }
    WindowsProtectionSelectionProofResult restoreSuccessorSelectionProof(const SelectionReference&,
        const std::optional<Digest32>& continuity) override
    {
        if (onSuccessorProof) return onSuccessorProof(continuity);
        return {};
    }
    ConnectionReadinessEvidence readinessEvidence() override { ++readinessCalls; return readiness; }
    bool connectionPayloadRetired() override { return payloadRetired; }

    ProtectionError armAndObserveBlock(const Generation& expected) override
    {
        ++arms; armedGenerations.push_back(expected.value);
        if (nativeInterrupted.load(std::memory_order_acquire)) return ProtectionError::CleanupRequired;
        if (guard && !guard->armAndObserveGlobalGuard()) return ProtectionError::RecoveryRequired;
        if (armError == ProtectionError::None) observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
            .preexistingGuard = true, .nativeOwnedGuard = true};
        if (onArm) onArm(expected);
        return armError;
    }
    ProtectionError stopAllAndProveClean(ProtectionReleaseReason reason, const Generation& expected) override
    {
        ++stops; stopReasons.push_back(reason); stoppedGenerations.push_back(expected.value);
        if (onStop) onStop(reason, expected);
        if (guard) for (const auto& tunnel : guard->tunnels())
            if (!guard->remove(tunnel.interfaceLuid)) return ProtectionError::CleanupRequired;
        const auto result = stopResult ? stopResult(reason) : stopError;
        if (configuredMode == ProtectionMode::NoBlocking && result == ProtectionError::None) observation.legacyV1Journal = false;
        return result;
    }
    ProtectionError releaseOwnedGuard(ProtectionReleaseReason reason, const Generation& expected) override
    {
        ++releases; releaseReasons.push_back(reason); releasedGenerations.push_back(expected.value);
        if (onRelease) onRelease(reason, expected);
        if (guard && !guard->disableGlobalGuard()) return ProtectionError::RecoveryRequired;
        if (releaseError == ProtectionError::None) observation = {.state = WindowsProtectionObservedState::CleanOpen};
        return releaseError;
    }
    ProtectionError releaseNormalFailureGuard(ProtectionReleaseReason reason, const Generation& expected) override
    {
        ++failureReleases; failureReleaseReason = reason; failureReleaseGeneration = expected;
        if (guard && !guard->releaseFailedNormalPolicy()) return ProtectionError::RecoveryRequired;
        if (failureReleaseError == ProtectionError::None) {
            observation.state = unverifiedRelease ? WindowsProtectionObservedState::OpenUnverified : WindowsProtectionObservedState::CleanOpen;
            observation.nativeOwnedGuard = false; observation.preexistingGuard = false;
        }
        return failureReleaseError;
    }
    ProtectionError resumeOriginalSelection(const SelectionReference& value, const Generation& expected) override
    { ++resumes; resumedGenerations.push_back(expected.value); lastResume = value; return resumeError; }

    ClockSample now{clock(10'000U)};
    std::shared_ptr<WindowsWireGuardWfpLeakGuard> guard;
    WindowsProtectionObservation observation{.state = WindowsProtectionObservedState::CleanOpen};
    bool available{true};
    bool unmanagedAvailable{false};
    std::string unmanagedCandidateId{"awg-unmanaged"};
    std::optional<SelectionReference> proof{selectionProof()};
    std::optional<Digest32> selectionContinuity;
    std::function<WindowsProtectionSelectionProofResult(const std::optional<Digest32>&)> onSuccessorProof;
    bool originalValidityExpired{false};
    bool originalSignedProfile{false};
    bool originalValidityRefreshRequired{false};
    bool lanRestoreProofMissing{false};
    bool lanConnected{false};
    bool originalSelectionRemoved{false};
    ConnectionReadinessEvidence readiness{.engineAccepted = false, .nativeHandshakeFresh = false, .peerRxObserved = false, .peerRxRequired = true};
    bool payloadRetired{false};
    ProtectionError armError{ProtectionError::None};
    ProtectionError configureError{ProtectionError::None};
    ProtectionError stopError{ProtectionError::None};
    std::function<ProtectionError(ProtectionReleaseReason)> stopResult;
    ProtectionError releaseError{ProtectionError::None};
    ProtectionError resumeError{ProtectionError::None};
    ProtectionError admitError{ProtectionError::None};
    ProtectionError prepareScopeError{ProtectionError::None};
    bool userScopes{false};
    bool cleanHandoffProof{false};
    bool resetInterruptionOk{true};
    std::atomic<bool> nativeInterrupted{false};
    bool payloadReleased{true};
    int interruptionResets{0};
    bool validateReattachOk{true};
    bool reattachAuthorityUncertain{false};
    bool reattachRetryIntent{false};
    bool beginReattachOk{true};
    bool completeReattachOk{true};
    int observations{0};
    int arms{0};
    int stops{0};
    int releases{0};
    int failureReleases{0};
    ProtectionError failureReleaseError{ProtectionError::None};
    bool unverifiedRelease{false};
    ProtectionReleaseReason failureReleaseReason{ProtectionReleaseReason::FailedConnectTerminal};
    Generation failureReleaseGeneration{};
    std::vector<ProtectionMode> configuredModes;
    ProtectionMode configuredMode{ProtectionMode::NoBlocking};
    std::function<void(ProtectionMode)> onConfigure;
    std::function<void()> onSelectionProof;
    std::function<void()> onObserve;
    int resumes{0};
    int readinessCalls{0};
    int beginProtectionCalls{0};
    int unmanagedChecks{0};
    mutable int hasUserScopeCalls{0};
    int admitCalls{0};
    int prepareScopeCalls{0};
    int validateReattachCalls{0};
    int beginReattachCalls{0};
    int completeReattachCalls{0};
    bool lastAvailabilityHadSelection{false};
    bool lastProofHadSelection{false};
    LocalAgentCommand lastAdmitCommand{LocalAgentCommand::Capabilities};
    Digest32 lastPreparedPrincipal{};
    Generation lastValidatedGeneration{};
    std::optional<JournalRecord> beginRecord;
    std::optional<JournalRecord> completeRecord;
    Digest32 beginActor{};
    std::string lastUnmanagedCandidate;
    std::vector<std::uint64_t> armedGenerations;
    std::vector<std::uint64_t> stoppedGenerations;
    std::vector<std::uint64_t> releasedGenerations;
    std::vector<std::uint64_t> resumedGenerations;
    std::vector<ProtectionReleaseReason> stopReasons;
    std::vector<ProtectionReleaseReason> releaseReasons;
    std::optional<SelectionReference> lastResume;
    std::function<void(ProtectionReleaseReason, Generation)> onRelease;
    std::function<void(Generation)> onArm;
    std::function<void(ProtectionReleaseReason, Generation)> onStop;
    std::function<ProtectionError(const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest&, const JournalRecord&, const Generation&)> onAdmit;
    std::function<ProtectionError(const AuthenticatedDiagnosticActor&)> onPrepareScope;
    std::function<bool(const JournalRecord&)> onValidateReattach;
    std::function<bool(const AuthenticatedDiagnosticActor&, const JournalRecord&)> onBeginReattach;
    std::function<bool(const JournalRecord&)> onCompleteReattach;
};

struct Fixture {
    std::shared_ptr<FakeIo> ioOwner{std::make_shared<FakeIo>()};
    FakeIo& io{*ioOwner};
    WindowsProtectionStateStore store{ioOwner};
    FakeNative native;
    std::chrono::steady_clock::time_point retryNow{};
    ProtectionError connectionAdmissionError{ProtectionError::None};
    std::function<ProtectionError()> startupRecovery;
    std::function<void()> cancelUnreadyConnect;
    bool atomicOnlyInterruption{false};
    std::string wfpConflictCode;
    std::function<bool()> emergencyReleaseOwnedPolicy;
    std::function<void(bool)> authorityReadBlocked;
    std::function<LocalAgentError(const AuthenticatedDiagnosticActor&, const SplitTunnelPolicy&)> validateConnectionSplitPolicy;
    std::function<void()> interruptConnectionDns;
    std::function<bool()> disarmConnectionDns;
    std::function<bool()> connectionDnsCleanupComplete;
    std::function<std::uint64_t()> captureConnectionDnsAuthorizationEpoch;
    std::function<bool(const JournalRecord&, std::uint64_t)> restoreConnectionPolicy;
    std::function<std::uint64_t()> networkIdentity;
    // Most existing cases exercise the explicitly selected Normal contract.
    // Fresh-install and migration cases request NoBlocking separately.
    explicit Fixture(const ProtectionMode mode = ProtectionMode::Normal, std::function<void()> wakeCleanup = {})
        : coordinator(store, native, WindowsProtectionCoordinatorConfig{
              .machineSessionId = session(40U), .defaultMode = mode, .initialGeneration = 1U,
              .cleanupRetryNow = [this] { return retryNow; },
              .connectionAdmission = [this] { return connectionAdmissionError; },
              .startupRecovery = [this] { return startupRecovery ? startupRecovery() : ProtectionError::None; },
              .cancelUnreadyConnect = [this] {
                  // Model the separate atomic-only guard interruption, not a
                  // configure() call that could own the simulated WFP mutex.
                  native.nativeInterrupted.store(true, std::memory_order_release);
                  if (!atomicOnlyInterruption) native.configuredMode = ProtectionMode::NoBlocking;
                  if (cancelUnreadyConnect) cancelUnreadyConnect();
              },
              .knownWfpConflictCode = [this] { return wfpConflictCode; },
              .emergencyReleaseOwnedPolicy = [this] {
                  if (emergencyReleaseOwnedPolicy) return emergencyReleaseOwnedPolicy();
                  native.observation = {.state = WindowsProtectionObservedState::CleanOpen,
                      .foreignGuard = native.observation.foreignGuard};
                  return true;
              },
              .authorityReadBlocked = [this](const bool blocked) {
                  if (authorityReadBlocked) authorityReadBlocked(blocked);
              },
              .validateConnectionSplitPolicy = [this](const AuthenticatedDiagnosticActor& caller, const SplitTunnelPolicy& policy) {
                  return validateConnectionSplitPolicy ? validateConnectionSplitPolicy(caller, policy) : LocalAgentError::None;
              },
              .ownerReleaseCleanupRequested = std::move(wakeCleanup),
              .interruptConnectionDns = [this] { if (interruptConnectionDns) interruptConnectionDns(); },
              .disarmConnectionDns = [this] { return !disarmConnectionDns || disarmConnectionDns(); },
              .connectionDnsCleanupComplete = [this] { return !connectionDnsCleanupComplete || connectionDnsCleanupComplete(); },
              .captureConnectionDnsAuthorizationEpoch = [this] {
                  return captureConnectionDnsAuthorizationEpoch ? captureConnectionDnsAuthorizationEpoch() : 0U;
              },
              .restoreConnectionPolicy = [this](const auto& record, const std::uint64_t epoch) {
                  return !restoreConnectionPolicy || restoreConnectionPolicy(record, epoch);
              },
              .networkIdentity = [this] { return networkIdentity ? networkIdentity() : 1U; }}) {}
    WindowsProtectionCoordinator coordinator;
    std::optional<JournalRecord> seededRecord;
};

class DeterministicIds final : public devour::client::IRequestIdGenerator {
public:
    [[nodiscard]] std::string nextUuid() override
    {
        const char marker = static_cast<char>('1' + next_++);
        return std::string(8U, marker) + "-" + std::string(4U, marker) + "-4" + std::string(3U, marker) +
            "-8" + std::string(3U, marker) + "-" + std::string(12U, marker);
    }

private:
    std::size_t next_{0U};
};

class IntegrationClock final : public devour::failover::IClock {
public:
    [[nodiscard]] devour::failover::MonotonicTimePoint now() const override { return now_; }

private:
    devour::failover::MonotonicTimePoint now_{};
};

class IntegrationSessionTime final : public devour::failover::IFailoverSessionTimeSource {
public:
    [[nodiscard]] std::optional<devour::failover::FailoverSessionTimePoint> sample() const noexcept override
    { return devour::failover::FailoverSessionTimePoint{.sessionAnchorId = std::string(64U, 'a'), .monotonicMilliseconds = 1'000'000U}; }
};

class IntegrationFailoverStore final : public devour::failover::IFailoverStateStore {
public:
    [[nodiscard]] devour::failover::FailoverStateLoadResult load(const devour::failover::FailoverStateContext&) override
    {
        return state ? devour::failover::FailoverStateLoadResult{.status = devour::failover::FailoverStateLoadStatus::Loaded,
                         .revision = revision, .state = state}
            : devour::failover::FailoverStateLoadResult{.status = devour::failover::FailoverStateLoadStatus::NotFound,
                  .revision = revision, .state = std::nullopt};
    }

    [[nodiscard]] devour::failover::FailoverStateSaveResult save(const devour::failover::FailoverStateContext&,
        const std::uint64_t expectedRevision, const devour::failover::PersistedFailoverState& value) override
    {
        if (expectedRevision != revision)
            return {.status = devour::failover::FailoverStateSaveStatus::Conflict, .revision = revision};
        state = value;
        return {.status = devour::failover::FailoverStateSaveStatus::Saved, .revision = ++revision};
    }

    std::uint64_t revision{0U};
    std::optional<devour::failover::PersistedFailoverState> state;
};

devour::agent::LocalAgentVpnProfileBinding integrationProfile()
{ const auto selected = sessionSelection(); return {.profileId = selected.profileId, .deviceId = selected.deviceId, .manifestVersion = selected.manifestVersion}; }

std::vector<devour::failover::Candidate> integrationCandidates()
{ return {{.id = "33333333-3333-4333-8333-333333333333", .entryCode = "entry-a", .protocol = "wireguard", .priority = 10, .faultDomain = "fd-a"}}; }

devour::failover::FailoverPolicy integrationPolicy()
{ return {.failureThreshold = 1U, .connectGrace = 1s, .candidateCooldown = 1s, .minimumDwell = 0s, .maxAutomaticSwitches = 2U, .switchWindow = 1min}; }

devour::failover::FailoverStateContext integrationStateContext()
{ const auto selected = sessionSelection(); return {.profileId = selected.profileId, .deviceId = selected.deviceId, .manifestVersion = selected.manifestVersion, .networkScopeId = std::string(64U, 'b')}; }

class CoordinatorBackedClient final : public ILocalAgentClient {
public:
    explicit CoordinatorBackedClient(Fixture& value) : fixture(value) {}

    [[nodiscard]] LocalAgentCapabilities capabilities() override { return {}; }
    [[nodiscard]] LocalAgentResult stageProfile(StageProfileRequest) override { return {.error = LocalAgentError::Unavailable}; }

    [[nodiscard]] LocalAgentSessionResult connectSession(LocalAgentSessionSelection selection, std::string idempotencyKey) override
    {
        connectKeys.push_back(std::move(idempotencyKey));
        current = {.state = LocalAgentConnectionState::Connected, .selection = std::move(selection)};
        return current;
    }

    [[nodiscard]] LocalAgentSessionResult disconnectSession(std::string idempotencyKey) override
    {
        disconnectKeys.push_back(idempotencyKey);
        LocalAgentWireRequest request;
        request.command = LocalAgentCommand::DisconnectSession;
        request.context = context("bridge-disconnect-" + std::to_string(disconnectKeys.size()), idempotencyKey);
        auto response = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [&] {
            ++legacyDisconnectCallbacks;
            LocalAgentWireResponse legacy;
            legacy.requestId = request.context.requestId;
            legacy.session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Disconnected};
            return legacy;
        });
        current = response.session.value_or(LocalAgentSessionResult{.error = response.error,
            .sessionError = LocalAgentSessionError::CleanupFailure, .state = LocalAgentConnectionState::CleanupRequired});
        return current;
    }

    [[nodiscard]] LocalAgentSessionResult releaseProtection(std::string idempotencyKey) override
    {
        releaseKeys.push_back(idempotencyKey);
        LocalAgentWireRequest request;
        request.command = LocalAgentCommand::ReleaseProtection;
        request.context = context("bridge-release-" + std::to_string(releaseKeys.size()), idempotencyKey);
        auto response = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [&] {
            LocalAgentWireResponse legacy;
            legacy.requestId = request.context.requestId;
            legacy.session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Disconnected};
            return legacy;
        });
        current = response.session.value_or(LocalAgentSessionResult{.error = response.error,
            .sessionError = LocalAgentSessionError::CleanupFailure, .state = LocalAgentConnectionState::CleanupRequired});
        return current;
    }

    [[nodiscard]] LocalAgentSessionResult sessionStatus() override { return current; }

    [[nodiscard]] LocalAgentHealthResult sessionHealth() override
    {
        if (!current.selection) return {.error = LocalAgentError::Unavailable};
        return {.snapshot = LocalAgentHealthSnapshot{.selection = *current.selection, .engineHealthy = true,
            .nativeAuthenticated = true, .rxObserved = true, .dnsHealthy = true, .egressProbeHealthy = true,
            .rxBytes = 1024U, .txBytes = 512U}};
    }

    Fixture& fixture;
    LocalAgentSessionResult current{.state = LocalAgentConnectionState::Disconnected};
    std::vector<std::string> connectKeys;
    std::vector<std::string> disconnectKeys;
    std::vector<std::string> releaseKeys;
    int legacyDisconnectCallbacks{0};
};

void seed(Fixture& fixture, const JournalRecord& record)
{
    auto saved = fixture.store.saveRecord(record, std::nullopt);
    expect(saved.saved(), "seed save failed");
    fixture.seededRecord = record;
}

LocalAgentWireResponse legacySession(LocalAgentError error = LocalAgentError::None)
{
    LocalAgentWireResponse response;
    response.requestId = "legacy";
    response.error = error;
    response.session = LocalAgentSessionResult{.error = error, .sessionError = LocalAgentSessionError::None,
        .state = error == LocalAgentError::None ? LocalAgentConnectionState::Connected : LocalAgentConnectionState::CleanupRequired,
        .selection = sessionSelection()};
    return response;
}

bool ownerStopAccepted(const LocalAgentWireResponse& response)
{
    // Opening is acknowledged independently of disk I/O. DurableWriteRequired
    // is explicit pending persistence, which background assertions must prove.
    return response.protection && (response.protection->error == ProtectionError::None ||
        response.protection->error == ProtectionError::DurableWriteRequired);
}

void resetNativeEffects(Fixture& fixture)
{
    fixture.native.arms = 0; fixture.native.stops = 0; fixture.native.releases = 0; fixture.native.resumes = 0;
    fixture.native.armedGenerations.clear(); fixture.native.stopReasons.clear(); fixture.native.stoppedGenerations.clear();
    fixture.native.releaseReasons.clear(); fixture.native.releasedGenerations.clear(); fixture.native.resumedGenerations.clear();
}

std::string describeCoordinator(const WindowsProtectionCoordinatorSnapshot& value)
{
    return " mode=" + std::to_string(static_cast<unsigned>(value.record.mode)) +
        " phase=" + std::to_string(static_cast<unsigned>(value.record.phase)) +
        " error=" + std::to_string(static_cast<unsigned>(value.error)) +
        " storage=" + std::to_string(static_cast<unsigned>(value.storageError)) +
        " generation=" + std::to_string(value.record.generation.value) +
        " floor=" + std::to_string(value.record.generationFloor) +
        " pendingTransition=" + std::to_string(value.record.pendingTransition.has_value()) +
        " pendingStage=" + std::to_string(value.record.pendingStage.has_value());
}

void startFreshLiveNormal(Fixture& fixture)
{
    const auto caller = fixture.seededRecord && !isZeroDigest(fixture.seededRecord->owner.principalDigest)
        ? DiagnosticActorTestFixture::forRecord(*fixture.seededRecord, std::make_shared<Lifetime>()) : actor();
    fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
    LocalAgentWireRequest request; request.command = LocalAgentCommand::ConnectSession;
    request.context = context("fresh-live-session", "fresh-live-session-key"); request.sessionSelection = sessionSelection();
    const auto result = fixture.coordinator.handle(caller, request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(result.session && result.session->succeeded() && fixture.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
        "live Normal test did not establish a fresh post-startup connection");
    resetNativeEffects(fixture);
}

void atomicConnectionPolicyFollowsActualWireAndScopedOwnerHandoff()
{
    constexpr std::string_view sidA = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    constexpr std::string_view sidB = "S-1-5-21-1111111111-2222222222-3333333333-1002";
    const WindowsClientUserPolicy users{.allowedSids = {std::string(sidA), std::string(sidB)},
        .knownSids = {std::string(sidA), std::string(sidB)}, .legacySid = std::string(sidA), .epoch = 9U};
    const auto a = DiagnosticActorTestFixture::forSid(sidA, std::make_shared<Lifetime>());
    const auto b = DiagnosticActorTestFixture::forSid(sidB, std::make_shared<Lifetime>());
    const SplitTunnelPolicy policyA{.mode = SplitTunnelMode::Exclude, .prefixes = {{0x08080800U, 24U}}};
    const SplitTunnelPolicy policyB{.mode = SplitTunnelMode::Exclude, .prefixes = {{0x01010100U, 24U}}};
    for (const bool legacyB : {false, true}) {
        Fixture fixture;
        SplitTunnelPolicyStore policies;
        fixture.native.userScopes = true; fixture.native.cleanHandoffProof = true;
        fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
            .peerRxObserved = true, .peerRxRequired = true};
        fixture.native.onAdmit = [&](const AuthenticatedDiagnosticActor& caller, const LocalAgentWireRequest& request,
            const JournalRecord& record, const Generation& captured) {
            const auto sid = caller.principalKey() == a.principalKey() ? sidA : sidB;
            switch (admitWindowsUserCommand(users, sid, caller, record, windowsUserCommandForAgentCommand(request.command),
                captured.value, fixture.native.observation.state == WindowsProtectionObservedState::CleanOpen,
                fixture.native.cleanHandoffProof)) {
            case WindowsUserAdmission::Allowed: return ProtectionError::None;
            case WindowsUserAdmission::MachineBusy: return ProtectionError::MachineBusy;
            case WindowsUserAdmission::StaleGeneration: return ProtectionError::StaleGeneration;
            case WindowsUserAdmission::CleanupRequired: return ProtectionError::CleanupRequired;
            default: return ProtectionError::Unauthorized;
            }
        };
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "policy handoff fixture init failed");
        unsigned networkCalls = 0U;
        auto dispatch = [&](const AuthenticatedDiagnosticActor& caller, LocalAgentWireRequest& request) {
            return fixture.coordinator.handle(caller, request, fixture.coordinator.captureGeneration(), [&] {
                // This is the same binding gate used by the pipe handler,
                // inside the actual coordinator's admitted connection lease.
                const auto error = bindWindowsConnectionSplitPolicy(request, caller, &policies);
                if (error != LocalAgentError::None)
                    return LocalAgentWireResponse{.requestId = request.context.requestId, .error = error};
                ++networkCalls;
                if (request.command == LocalAgentCommand::PrepareStandby)
                    return LocalAgentWireResponse{.requestId = request.context.requestId,
                        .standby = LocalAgentStandbyResult{.status = {.state = LocalAgentStandbyState::Empty}}};
                return legacySession();
            });
        };
        auto wireContext = context("11111111-1111-4111-8111-111111111111", "connect-session:11111111-1111-4111-8111-111111111111");
        auto connectA = decodeLocalAgentRequest(encodeConnectSessionRequest(wireContext, sessionSelection(), policyA));
        expect(connectA.decoded(), "A connection wire refused");
        auto connected = dispatch(a, *connectA.value);
        expect(connected.session && connected.session->succeeded() && policies.snapshot() == policyA &&
            policies.ownedBy(a.principalKey(), a.authorizationEpoch()), "A policy was not bound to admitted owner");
        auto legacySet = decodeLocalAgentRequest(encodeSetSplitTunnelPolicyRequest(
            context("22222222-2222-4222-8222-222222222222", ""), policyB));
        expect(legacySet.decoded(), "legacy policy request fixture invalid");
        const auto busy = dispatch(b, *legacySet.value);
        expect(busy.protection && busy.protection->error == ProtectionError::MachineBusy && networkCalls == 1U &&
            policies.snapshot() == policyA && policies.ownedBy(a.principalKey(), a.authorizationEpoch()),
            "B MachineBusy policy request changed A connection policy");
        wireContext = context("33333333-3333-4333-8333-333333333333", "connect-session:33333333-3333-4333-8333-333333333333");
        auto connectB = decodeLocalAgentRequest(legacyB ? encodeConnectSessionRequest(wireContext, sessionSelection())
            : encodeConnectSessionRequest(wireContext, sessionSelection(), policyB));
        expect(connectB.decoded(), "B connection wire refused");
        const auto denied = dispatch(b, *connectB.value);
        expect(denied.protection && denied.protection->error == ProtectionError::MachineBusy && networkCalls == 1U &&
            policies.snapshot() == policyA, "busy B Connect bound a policy before owner admission");
        LocalAgentWireRequest release; release.command = LocalAgentCommand::ReleaseProtection;
        release.context = context("release-a", "release-a-key");
        const auto released = fixture.coordinator.handle(a, release, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(released.session && released.session->succeeded(), "A release did not complete clean handoff");
        connected = dispatch(b, *connectB.value);
        const auto expectedB = legacyB ? SplitTunnelPolicy{} : policyB;
        expect(connected.session && connected.session->succeeded() && networkCalls == 2U && policies.snapshot() == expectedB &&
            policies.ownedBy(b.principalKey(), b.authorizationEpoch()) &&
            fixture.coordinator.snapshot().record.owner.principalDigest == b.principalKey(),
            "B connection inherited A policy or failed to bind explicit legacy Off");
        auto changed = decodeLocalAgentRequest(encodeConnectSessionRequest(wireContext, sessionSelection(), policyA));
        expect(changed.decoded(), "changed Connect wire refused before conflict check");
        const auto conflict = dispatch(b, *changed.value);
        expect(conflict.session && !conflict.session->succeeded() && networkCalls == 2U &&
            fixture.coordinator.snapshot().error == ProtectionError::IdempotencyConflict && policies.snapshot() == expectedB,
            "same Connect key with changed policy bypassed idempotency or changed snapshot");
        auto prepare = decodeLocalAgentRequest(encodePrepareStandbyRequest(
            context("44444444-4444-4444-8444-444444444444", "prepare-standby:44444444-4444-4444-8444-444444444444"),
            sessionSelection(), expectedB));
        expect(prepare.decoded(), "B standby wire refused");
        const auto prepared = dispatch(b, *prepare.value);
        expect(prepared.standby && prepared.standby->succeeded() && networkCalls == 3U && policies.snapshot() == expectedB,
            "same-owner reserve did not use accepted connection policy");
        prepare.value->splitTunnelPolicy = policyA;
        const auto changedPrepare = dispatch(b, *prepare.value);
        expect(changedPrepare.error == LocalAgentError::Rejected && networkCalls == 3U && policies.snapshot() == expectedB,
            "standby replay mutated active connection policy");
        const auto ownerSet = dispatch(b, *legacySet.value);
        expect(ownerSet.error == LocalAgentError::CapabilityUnavailable && policies.snapshot() == expectedB,
            "standalone policy command falsely acknowledged a hot update");
    }
}

void inverseSelectiveGuardRemainsOnlineWithoutBlockingUnselectedTraffic()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "selective fixture init failed");
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("inverse-online", "inverse-online-key");
        connect.sessionSelection = sessionSelection();
        const auto response = fixture.coordinator.handle(actor(), connect,
            fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(response.session && response.session->succeeded(), "selective Connect fixture failed");
        fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen, .selectiveGuard = true};
        fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
            .peerRxObserved = true, .peerRxRequired = true};
        const auto observed = fixture.coordinator.observeConnection();
        expect(observed.record.phase == ProtectionPhase::OnlineProtected,
            "selective connectivity could not become online");
        expect(fixture.coordinator.allowsNoBlockingWarmStandby() == (mode == ProtectionMode::NoBlocking),
            "a selective policy changed the authorized handover mode");
        LocalAgentWireRequest status;
        status.command = LocalAgentCommand::ProtectionStatus;
        status.context = context("inverse-status", "");
        const auto current = fixture.coordinator.handle(actor(), status,
            fixture.coordinator.captureGeneration(), [] { return LocalAgentWireResponse{}; });
        expect(current.protection && current.protection->phase == ProtectionPhase::OnlineProtected &&
            current.protection->error == ProtectionError::None,
            "verified selective protection was mistaken for failed global protection");
        expect(!windowsProtectionOpenAdmissionAllowed(mode, fixture.native.observation),
            "an owned selective BLOCK was accepted as an open cleanup/handoff proof");
        LocalAgentWireRequest release;
        release.command = LocalAgentCommand::ReleaseOwnedProtection;
        release.context = context("inverse-release", "inverse-release-key");
        release.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        const auto released = fixture.coordinator.handle(actor(), release,
            fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(released.protection && released.protection->phase == ProtectionPhase::IdleOpen &&
            ownerStopAccepted(released) && !fixture.native.observation.selectiveGuard,
            "selective owner Stop acknowledged completion while an owned selective BLOCK remained");
        // A later observation of even one retained selector must invalidate
        // the completed-open projection, regardless of the global guard state.
        fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen, .selectiveGuard = true};
        const auto stopped = fixture.coordinator.handle(actor(), status,
            fixture.coordinator.captureGeneration(), [] { return LocalAgentWireResponse{}; });
        expect(stopped.protection && stopped.protection->observed != ProtectionObservation::Open,
            "Stop status falsely reported Open while a selective BLOCK remained");
    }
}

void disconnectedInversePolicyPassesActualScopedAdmission()
{
    constexpr std::string_view sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    const WindowsClientUserPolicy users{.allowedSids = {std::string(sid)},
        .knownSids = {std::string(sid)}, .legacySid = std::string(sid), .epoch = 9U};
    const auto caller = DiagnosticActorTestFixture::forSid(sid, std::make_shared<Lifetime>());
    Fixture fixture(ProtectionMode::NoBlocking);
    fixture.native.userScopes = true;
    fixture.native.cleanHandoffProof = true;
    fixture.native.onAdmit = [&](const AuthenticatedDiagnosticActor& value, const LocalAgentWireRequest& request,
        const JournalRecord& record, const Generation& captured) {
        return admitWindowsUserCommand(users, sid, value, record, windowsUserCommandForAgentCommand(request.command),
            captured.value, true, true) == WindowsUserAdmission::Allowed
            ? ProtectionError::None : ProtectionError::Unauthorized;
    };
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "scoped inverse fixture init failed");
    auto request = decodeLocalAgentRequest(encodeSetSplitTunnelPolicyRequest(
        context("66666666-6666-4666-8666-666666666666", ""),
        {.mode = SplitTunnelMode::Include, .domains = {"example.test"}}));
    expect(request.decoded(), "scoped inverse Set fixture did not decode");
    unsigned applied = 0U;
    const auto result = fixture.coordinator.handle(caller, *request.value,
        fixture.coordinator.captureGeneration(), [&] { ++applied; return LocalAgentWireResponse{}; });
    expect(result.error == LocalAgentError::None && !result.protection && applied == 1U &&
        fixture.native.arms == 0 && fixture.native.stops == 0,
        "initial disconnected inverse policy was denied or started a VPN");
}

void stoppedOwnerStagesExplicitSplitPolicyBeforeNextConnect()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        for (const auto appMode : {SplitTunnelMode::Off, SplitTunnelMode::Exclude, SplitTunnelMode::Include}) {
            Fixture fixture(mode);
            expect(fixture.coordinator.initialize().error == ProtectionError::None, "dormant staging init");
            startFreshLiveNormal(fixture);
            LocalAgentWireRequest stop;
            stop.command = LocalAgentCommand::ReleaseOwnedProtection;
            stop.context = context("dormant-stage-stop", "dormant-stage-stop-key");
            stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
            const auto stopped = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
                [] { return legacySession(); });
            expect(ownerStopAccepted(stopped) && fixture.native.nativeInterrupted.load(),
                "ordinary Stop did not retain its native interruption");
            const auto journal = fixture.io.files;
            const auto marker = fixture.io.ownerStop;
            const auto resets = fixture.native.interruptionResets;
            const auto writes = fixture.io.writes.size();
            const auto stops = fixture.native.stops;
            const auto configured = fixture.native.configuredModes.size();
            unsigned enrollmentAdmissions = 0U;
            fixture.native.onAdmit = [&](const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest& request,
                const JournalRecord&, const Generation&) {
                // Model the real runtime's pending-release reattach gate:
                // enrollment/current-actor discovery remains available while
                // native network mutation must wait for Connect cleanup.
                if (windowsUserCommandForAgentCommand(request.command) != WindowsUserCommand::ScopeStage || request.stageProfile)
                    return ProtectionError::RecoveryRequired;
                ++enrollmentAdmissions;
                return fixture.native.admitError;
            };
            LocalAgentWireRequest set;
            set.command = LocalAgentCommand::SetSplitTunnelPolicy;
            set.context = context("dormant-stage-set", "");
            set.applicationPolicyUpdate = true;
            set.splitTunnelPolicy = SplitTunnelPolicy{.mode = appMode, .applicationsMode = appMode,
                .executables = appMode == SplitTunnelMode::Off ? std::vector<std::string>{}
                    : std::vector<std::string>{"C:\\Apps\\Selected.exe"}};
            unsigned applied = 0U;
            const auto foreign = fixture.coordinator.handle(actor(42U, 11U), set,
                fixture.coordinator.captureGeneration(), [&] { ++applied; return LocalAgentWireResponse{}; });
            expect((foreign.error != LocalAgentError::None ||
                (foreign.protection && foreign.protection->error != ProtectionError::None)) && applied == 0U,
                "foreign principal staged policy through an ordinary owner Stop");
            auto staleGeneration = fixture.coordinator.captureGeneration();
            ++staleGeneration.value;
            const auto stale = fixture.coordinator.handle(actor(41U), set, staleGeneration,
                [&] { ++applied; return LocalAgentWireResponse{}; });
            expect((stale.error != LocalAgentError::None ||
                (stale.protection && stale.protection->error != ProtectionError::None)) && applied == 0U,
                "dormant staging ignored the captured protection generation");
            fixture.native.admitError = ProtectionError::Unauthorized;
            const auto revoked = fixture.coordinator.handle(actor(41U), set,
                fixture.coordinator.captureGeneration(), [&] { ++applied; return LocalAgentWireResponse{}; });
            expect((revoked.error != LocalAgentError::None ||
                (revoked.protection && revoked.protection->error != ProtectionError::None)) && applied == 0U,
                "dormant staging bypassed native user enrollment/current-actor admission");
            fixture.native.admitError = ProtectionError::None;
            const auto admitted = fixture.coordinator.handle(actor(41U), set,
                fixture.coordinator.captureGeneration(), [&] { ++applied; return LocalAgentWireResponse{}; });
            expect(admitted.error == LocalAgentError::None && applied == 1U,
                "fresh same-principal Set was rejected by the previous Stop's pending release" +
                    describeCoordinator(fixture.coordinator.snapshot()));
            expect(enrollmentAdmissions == 2U,
                "dormant staging skipped current-actor admission or entered the native mutation/reattach gate");
            expect(fixture.native.nativeInterrupted.load() && fixture.native.interruptionResets == resets &&
                fixture.io.files == journal && fixture.io.ownerStop == marker && fixture.io.writes.size() == writes &&
                fixture.native.stops == stops && fixture.native.configuredModes.size() == configured && fixture.native.arms == 0,
                "dormant Set retired interruption, rewrote protection authority or performed native cleanup");
            LocalAgentWireRequest connect;
            connect.command = LocalAgentCommand::ConnectSession;
            connect.context = context("dormant-stage-next-connect", "dormant-stage-next-connect-key");
            connect.sessionSelection = sessionSelection();
            fixture.native.onAdmit = {};
            const auto connected = fixture.coordinator.handle(actor(41U), connect,
                fixture.coordinator.captureGeneration(), [] { return legacySession(); });
            expect(connected.session && connected.session->succeeded() && fixture.native.interruptionResets > resets &&
                !fixture.native.nativeInterrupted.load(), "next Connect did not prove cleanup before resetting the Stop fence");
        }
    }
}

void dormantSplitStagingPreservesFailedOwnerCleanupDebt()
{
    Fixture fixture;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "dormant cleanup-debt init");
    startFreshLiveNormal(fixture);
    fixture.native.stopError = ProtectionError::CleanupRequired;
    fixture.native.payloadReleased = false;
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("dormant-debt-stop", "dormant-debt-stop-key");
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
        [] { return legacySession(); })), "dormant cleanup-debt Stop");
    (void)fixture.coordinator.tick();
    const auto before = fixture.coordinator.snapshot();
    const auto journal = fixture.io.files;
    const auto resets = fixture.native.interruptionResets;
    unsigned stages = 0U, starts = 0U;
    LocalAgentWireRequest set;
    set.command = LocalAgentCommand::SetSplitTunnelPolicy;
    set.context = context("dormant-debt-set", "");
    set.splitTunnelPolicy = SplitTunnelPolicy{};
    const auto admitted = fixture.coordinator.handle(actor(41U), set, fixture.coordinator.captureGeneration(), [&] {
        ++stages; return LocalAgentWireResponse{};
    });
    expect(admitted.error == LocalAgentError::None && stages == 1U,
        "authenticated dormant Off was refused while only owner cleanup debt remained" + describeCoordinator(before));
    expect(fixture.io.files == journal && fixture.native.nativeInterrupted.load() && fixture.native.interruptionResets == resets &&
        digestJournalRecord(fixture.coordinator.snapshot().record) == digestJournalRecord(before.record),
        "dormant Off erased owner cleanup debt or reset interruption");
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("dormant-debt-connect", "dormant-debt-connect-key");
    connect.sessionSelection = sessionSelection();
    const auto refused = fixture.coordinator.handle(actor(41U), connect, fixture.coordinator.captureGeneration(), [&] {
        ++starts; return legacySession();
    });
    expect(starts == 0U && (!refused.session || !refused.session->succeeded()) && fixture.native.nativeInterrupted.load(),
        "dormant staging admitted Connect without resolving Stop cleanup debt");
}

#ifdef _WIN32
void dormantSplitStagingRefreshesAcceptedPolicyBeforeRevocationOrEpochCheck()
{
    constexpr std::string_view sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    constexpr std::string_view otherSid = "S-1-5-21-1111111111-2222222222-3333333333-1002";
    for (const bool changedEpoch : {false, true}) {
        Fixture fixture;
        const auto caller = DiagnosticActorTestFixture::forSid(sid, std::make_shared<Lifetime>());
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "dormant enrollment init");
        fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
            .peerRxObserved = true, .peerRxRequired = true};
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("dormant-enrollment-connect", "dormant-enrollment-connect-key");
        connect.sessionSelection = sessionSelection();
        const auto connected = fixture.coordinator.handle(caller, connect, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); });
        expect(connected.session && connected.session->succeeded(), "dormant enrollment Connect");
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("dormant-enrollment-stop", "dormant-enrollment-stop-key");
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        expect(ownerStopAccepted(fixture.coordinator.handle(caller, stop, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); })), "dormant enrollment Stop");
        WindowsClientUserPolicy livePolicy{.allowedSids = {std::string(sid)},
            .knownSids = {std::string(sid), std::string(otherSid)}, .legacySid = std::string(sid), .epoch = 9U};
        WindowsClientUserScopeRouter scopes(std::filesystem::path(L"C:\\inert-split-admission"),
            [&]() -> std::optional<WindowsClientUserPolicy> { return livePolicy; },
            [](const WindowsClientUserPolicy&, const std::string&) -> std::shared_ptr<const WindowsClientUserScope> { return {}; },
            {.refresh = [](const std::vector<std::string>&, const std::vector<std::string>&) { return true; },
                .individualUser = [](std::uint64_t, std::string_view) { return true; },
                .generation = [] { return std::optional<std::uint64_t>{1U}; },
                .now = [] { return std::chrono::steady_clock::time_point{}; }});
        const auto requestLease = scopes.beginRequest();
        expect(requestLease && scopes.policy() && scopes.current(caller) && scopes.requestPolicyEvaluationCount() == 1U,
            "accept-time user policy was not cached in the production router");
        const auto captured = fixture.coordinator.captureGeneration();
        const auto journal = fixture.io.files;
        const auto marker = fixture.io.ownerStop;
        const auto resets = fixture.native.interruptionResets;
        if (changedEpoch) ++livePolicy.epoch;
        else livePolicy.allowedSids = {std::string(otherSid)};
        unsigned refreshes = 0U, saves = 0U;
        fixture.native.onAdmit = [&](const AuthenticatedDiagnosticActor& value, const LocalAgentWireRequest& request,
            const JournalRecord& record, const Generation& generation) {
            const auto category = windowsUserCommandForAgentCommand(request.command);
            // Match the production runtime admission boundary, backed by its
            // actual request-scoped policy cache and admission contract.
            if (category != WindowsUserCommand::ScopeIdentity && category != WindowsUserCommand::ReadNetwork) {
                scopes.revalidateRequest();
                ++refreshes;
            }
            const auto policy = scopes.policy();
            if (!policy || !scopes.current(value)) return ProtectionError::Unauthorized;
            return admitWindowsUserCommand(*policy, sid, value, record, category, generation.value, false, false)
                    == WindowsUserAdmission::Allowed
                ? ProtectionError::None : ProtectionError::Unauthorized;
        };
        LocalAgentWireRequest set;
        set.command = LocalAgentCommand::SetSplitTunnelPolicy;
        set.context = context("dormant-enrollment-set", "");
        set.applicationPolicyUpdate = true;
        set.splitTunnelPolicy = SplitTunnelPolicy{.mode = SplitTunnelMode::Exclude,
            .applicationsMode = SplitTunnelMode::Exclude, .executables = {"C:\\Apps\\Selected.exe"}};
        const auto refused = fixture.coordinator.handle(caller, set, captured, [&] {
            ++saves; return LocalAgentWireResponse{};
        });
        expect(refused.protection && refused.protection->error == ProtectionError::Unauthorized && saves == 0U &&
            refreshes == 1U && scopes.requestPolicyEvaluationCount() == 2U,
            changedEpoch ? "dormant policy saved through an accept-time stale authorization epoch"
                         : "dormant policy saved after current enrollment revoked the accepted actor");
        expect(fixture.io.files == journal && fixture.io.ownerStop == marker && fixture.native.interruptionResets == resets &&
            fixture.native.nativeInterrupted.load(), "revocation admission changed the Stop journal or native fence");
    }
}
#endif

void inverseDestinationChangesAreBoundToTheConnectIdempotencyKey()
{
    for (const unsigned variant : {0U, 1U, 2U}) {
        const bool changeDomain = variant != 0U;
        Fixture fixture;
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "inverse fixture init failed");
        SplitTunnelPolicy policy{.mode = SplitTunnelMode::Include,
            .ipv6Prefixes = {{{0x20U, 0x01U, 0x0dU, 0xb8U}, 32U}}, .domains = {"example.test"}};
        if (variant == 2U) { policy.mode = SplitTunnelMode::Exclude; policy.ipv6Prefixes.clear(); }
        const auto wireContext = context("55555555-5555-4555-8555-555555555555",
            "connect-session:55555555-5555-4555-8555-555555555555");
        auto first = decodeLocalAgentRequest(encodeConnectSessionRequest(wireContext, sessionSelection(), policy));
        expect(first.decoded(), "inverse first Connect wire refused");
        unsigned nativeCalls = 0U;
        const auto connected = fixture.coordinator.handle(actor(), *first.value,
            fixture.coordinator.captureGeneration(), [&] { ++nativeCalls; return legacySession(); });
        expect(connected.session && connected.session->succeeded(), "inverse Connect fixture failed");
        if (changeDomain) policy.domains = {"other.test"};
        else policy.ipv6Prefixes.front().address[3] = 0xb9U;
        auto changed = decodeLocalAgentRequest(encodeConnectSessionRequest(wireContext, sessionSelection(), policy));
        expect(changed.decoded(), "inverse changed Connect wire refused");
        const auto conflict = fixture.coordinator.handle(actor(), *changed.value,
            fixture.coordinator.captureGeneration(), [&] { ++nativeCalls; return legacySession(); });
        expect(conflict.session && !conflict.session->succeeded() && nativeCalls == 1U &&
            fixture.coordinator.snapshot().error == ProtectionError::IdempotencyConflict,
            "domain/IPv6 change reused a Connect idempotency key without conflict");
    }
}

void missingCleanInitializesNormalGenerationFromServiceConfig()
{
    Fixture fixture(ProtectionMode::NoBlocking);
    expect(!fixture.coordinator.allowsNoBlockingWarmStandby(), "uninitialized authority admitted an open handover");
    const auto snapshot = fixture.coordinator.initialize();
    expect(snapshot.initialized, "coordinator did not initialize missing clean store");
    expect(snapshot.record.mode == ProtectionMode::NoBlocking && snapshot.record.phase == ProtectionPhase::IdleOpen, "missing clean store did not initialize without blocking");
    expect(snapshot.record.generation == generation(1U), "initial generation did not use service machine session");
    expect(fixture.native.arms == 0, "clean missing state armed native protection");
    expect(fixture.coordinator.allowsNoBlockingWarmStandby(), "fresh default omitted open handover");
    expect(fixture.io.writes.size() == 3U, "initial state was not durably written floor-state-floor");
}

void freshAndCompletedMaintenanceReachLegacyThroughActualScopedAdmission()
{
    constexpr std::string_view sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    const WindowsClientUserPolicy policy{.allowedSids = {std::string(sid)}, .knownSids = {std::string(sid)},
        .legacySid = std::string(sid), .epoch = 9U};
    const auto caller = DiagnosticActorTestFixture::forSid(sid, std::make_shared<Lifetime>());
    for (const bool maintenance : {false, true}) for (const bool rebootBeforeFirstConnect : {false, true}) {
        Fixture fixture(ProtectionMode::NoBlocking);
        fixture.native.userScopes = true;
        fixture.native.cleanHandoffProof = true;
        if (maintenance) {
            JournalRecord original;
            original.mode = ProtectionMode::Normal; original.phase = ProtectionPhase::IdleOpen;
            original.generation = generation(15U); original.generationFloor = 14U;
            original.clockAnchor = clock(10'000U, 8U); original.capabilities = capabilities();
            const auto intent = prepareWindowsProtectionUninstallIntent(original, ProtectionReleaseReason::AdministrativeRecovery);
            expect(intent.has_value(), "maintenance intent fixture refused");
            const auto completed = completeWindowsProtectionUninstallIntent(*intent, true);
            expect(completed && completed->generation.value == completed->generationFloor,
                "maintenance fixture did not match the installed G=floor state");
            seed(fixture, *completed);
        }
        fixture.native.onAdmit = [&](const AuthenticatedDiagnosticActor& observed,
            const LocalAgentWireRequest& request, const JournalRecord& record, const Generation& captured) {
            switch (admitWindowsUserCommand(policy, sid, observed, record, windowsUserCommandForAgentCommand(request.command),
                captured.value, fixture.native.observation.state == WindowsProtectionObservedState::CleanOpen,
                fixture.native.cleanHandoffProof)) {
            case WindowsUserAdmission::Allowed: return ProtectionError::None;
            case WindowsUserAdmission::MachineBusy: return ProtectionError::MachineBusy;
            case WindowsUserAdmission::StaleGeneration: return ProtectionError::StaleGeneration;
            case WindowsUserAdmission::CleanupRequired: return ProtectionError::CleanupRequired;
            default: return ProtectionError::Unauthorized;
            }
        };
        const auto initialized = fixture.coordinator.initialize();
        const auto expected = maintenance ? 17U : 2U;
        expect(initialized.error == ProtectionError::None && initialized.record.generation.value == expected &&
            initialized.record.generationFloor == expected - 1U &&
            initialized.record.clockAnchor.bootIdDigest == fixture.native.now.bootIdDigest &&
            canWindowsUserIdleHandoff(initialized.record, true, true), "startup did not publish canonical scoped handoff proof");
        const auto durable = fixture.store.load();
        expect(durable.loaded() && durable.record->generation == initialized.record.generation &&
            durable.record->generationFloor == initialized.record.generationFloor,
            "new handoff generation was not committed before connection admission");
        WindowsProtectionCoordinator* current = &fixture.coordinator;
        std::unique_ptr<WindowsProtectionCoordinator> restarted;
        if (rebootBeforeFirstConnect) {
            fixture.native.now = clock(500U, 9U);
            restarted = std::make_unique<WindowsProtectionCoordinator>(fixture.store, fixture.native,
                WindowsProtectionCoordinatorConfig{.machineSessionId = session(90U), .initialGeneration = 1U});
            const auto afterReboot = restarted->initialize();
            expect(afterReboot.error == ProtectionError::None &&
                afterReboot.record.generation == initialized.record.generation &&
                afterReboot.record.generationFloor == initialized.record.generationFloor &&
                afterReboot.record.clockAnchor.bootIdDigest == fixture.native.now.bootIdDigest &&
                afterReboot.record.clockAnchor.bootElapsedMs == fixture.native.now.bootElapsedMs,
                "canonical clean handoff was not reanchored after OS reboot without changing its generation");
            const auto persisted = fixture.store.load();
            expect(persisted.loaded() && persisted.stamp->revision > durable.stamp->revision &&
                persisted.record->clockAnchor.bootIdDigest == fixture.native.now.bootIdDigest,
                "reboot clock handoff was not durably committed before admission");
            current = restarted.get();
        }
        LocalAgentWireRequest request;
        request.command = LocalAgentCommand::SessionStatus;
        request.context = context("real-scoped-status");
        const auto writesBeforeStatus = fixture.io.writes.size();
        int statusCallbacks = 0;
        const auto status = current->handle(caller, request, current->captureGeneration(), [&] {
            ++statusCallbacks;
            LocalAgentWireResponse response;
            response.requestId = request.context.requestId;
            response.session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Disconnected};
            return response;
        });
        expect(status.session && status.session->succeeded() &&
            status.session->state == LocalAgentConnectionState::Disconnected && !status.protection &&
            statusCallbacks == 0 && fixture.io.writes.size() == writesBeforeStatus &&
            fixture.native.arms == 0 && fixture.native.stops == 0 && fixture.native.releases == 0 &&
            fixture.native.prepareScopeCalls == 0,
            "clean unowned status did not reach the real disconnected legacy observation without side effects");
        request.command = LocalAgentCommand::ConnectSession;
        request.context = context("real-scoped-connect", "real-scoped-connect-key");
        request.sessionSelection = sessionSelection();
        int legacyCalls = 0;
        const auto connected = current->handle(caller, request, current->captureGeneration(), [&] {
            ++legacyCalls; return legacySession();
        });
        expect(connected.session && connected.session->succeeded() && legacyCalls == 1 &&
            fixture.native.admitCalls == 2 && fixture.native.arms == 0,
            "fresh/maintenance connection did not pass actual scoped admission and durable guard before legacy");
        const auto afterConnect = current->snapshot().record;
        const auto durableConnect = fixture.store.load();
        // acceptedPersist advances the ordinary ConnectIntent generation and
        // its anti-replay floor. The invariant is monotonicity, not equality
        // with the pre-connect release generation.
        expect(afterConnect.generationFloor >= initialized.record.generationFloor &&
            afterConnect.generation.value >= initialized.record.generation.value &&
            afterConnect.generationFloor == afterConnect.generation.value - 1U &&
            durableConnect.loaded() && durableConnect.record->generation == afterConnect.generation &&
            durableConnect.record->generationFloor == afterConnect.generationFloor,
            "connect lowered the generation floor or exposed an uncommitted generation/floor");
    }
}

void canonicalHandoffClockRebindRequiresCleanProofAndDurableWrite()
{
    JournalRecord fresh;
    fresh.mode = ProtectionMode::Normal; fresh.phase = ProtectionPhase::IdleOpen;
    fresh.modeExplicitlyChosen = true;
    fresh.generation = generation(1U); fresh.generationFloor = 0U;
    fresh.clockAnchor = clock(10'000U);
    const auto canonical = initializeWindowsUserIdleHandoff(fresh, true, true);
    expect(canonical.has_value(), "canonical reboot refusal fixture failed");
    for (unsigned mutation = 0U; mutation < 5U; ++mutation) {
        if (mutation == 2U) continue; // An owned clean Normal record is now deliberately reanchored.
        Fixture fixture;
        fixture.native.userScopes = true; fixture.native.cleanHandoffProof = mutation != 0U;
        fixture.native.now = clock(500U, 9U);
        auto before = *canonical;
        switch (mutation) {
        case 1U: before.mode = ProtectionMode::Strict; break;
        case 2U: before.owner = principal(); break;
        case 3U: before.pendingTransition = PendingTransition{}; break;
        case 4U: before.idempotencyReceiptCount = 0U; break;
        default: break;
        }
        seed(fixture, before);
        const auto result = fixture.coordinator.initialize();
        if (mutation == 3U) {
            expect(result.record.phase == ProtectionPhase::IdleOpen && !result.record.pendingTransition &&
                !result.record.pendingStage && fixture.native.arms == 0 && fixture.native.releases == 1,
                "our interrupted Normal idle intent was not reconciled without rearming");
            continue;
        }
        expect(result.record.clockAnchor.bootIdDigest == before.clockAnchor.bootIdDigest &&
            result.record.generation == before.generation && result.record.generationFloor == before.generationFloor &&
            fixture.native.arms == 0 && fixture.native.stops == 0 && fixture.native.releases == 0,
            "dirty/Strict/owned/pending/unproven state received a clean reboot clock rebind");
    }
    Fixture failed;
    failed.native.userScopes = true; failed.native.cleanHandoffProof = true;
    failed.native.now = clock(500U, 9U);
    seed(failed, *canonical);
    failed.io.writeFaults.push_back(WindowsProtectionStateFileIoError::StorageFailure);
    const auto denied = failed.coordinator.initialize();
    expect(denied.error == ProtectionError::RecoveryRequired &&
        denied.record.clockAnchor.bootIdDigest == canonical->clockAnchor.bootIdDigest &&
        denied.record.generation == canonical->generation && denied.record.generationFloor == canonical->generationFloor,
        "failed reboot clock CAS exposed an uncommitted clock or changed generation/floor");
}

void maintenanceHandoffWriteFailureDoesNotPublishANewOwner()
{
    Fixture fixture;
    fixture.native.userScopes = true; fixture.native.cleanHandoffProof = true;
    JournalRecord original;
    original.mode = ProtectionMode::Normal; original.phase = ProtectionPhase::IdleOpen;
    original.modeExplicitlyChosen = true;
    original.generation = generation(15U); original.generationFloor = 14U;
    const auto intent = prepareWindowsProtectionUninstallIntent(original, ProtectionReleaseReason::AdministrativeRecovery);
    expect(intent.has_value(), "maintenance CAS fixture intent refused");
    const auto complete = completeWindowsProtectionUninstallIntent(*intent, true);
    expect(complete.has_value(), "maintenance CAS fixture completion refused");
    seed(fixture, *complete);
    fixture.io.writeFaults.push_back(WindowsProtectionStateFileIoError::StorageFailure);
    const auto denied = fixture.coordinator.initialize();
    expect(denied.error == ProtectionError::RecoveryRequired && denied.record.generation.value == 16U &&
        denied.record.generationFloor == 16U && denied.record.owner == PrincipalIdentity{} &&
        fixture.native.arms == 0 && fixture.native.stops == 0 && fixture.native.releases == 0,
        "failed handoff publication exposed an uncommitted generation, owner, or native mutation");
}

void observedLegacyGuardIsPreservedInsteadOfOpened()
{
    Fixture fixture(ProtectionMode::NoBlocking);
    fixture.native.userScopes = true; fixture.native.cleanHandoffProof = true;
    fixture.native.observation = {.state = WindowsProtectionObservedState::LegacyProtected, .preexistingGuard = true, .legacyV1Journal = true, .nativeOwnedGuard = true};
    const auto snapshot = fixture.coordinator.initialize();
    expect(snapshot.record.mode == ProtectionMode::NoBlocking, "legacy observed guard did not adopt new default");
    expect(snapshot.record.phase == ProtectionPhase::IdleOpen && fixture.native.arms == 0 && fixture.native.releases == 1,
        "legacy observed block was retained or rearmed");
    expect(snapshot.record.generation.value >= 1U, "legacy cleanup lost service generation");
    expect(snapshot.record.generation.value == snapshot.record.generationFloor + 1U,
        "unowned legacy adoption required a second restart before canonical handoff");
    LocalAgentWireRequest connect; connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("adopted-first-connect", "adopted-first-connect-key"); connect.sessionSelection = sessionSelection();
    const auto connected = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(connected.session && connected.session->succeeded() && fixture.native.arms == 0 &&
        fixture.store.load().record->generationFloor >= snapshot.record.generationFloor,
        "first connect after unowned legacy adoption regressed its floor or armed blocking");
}

void corruptStoreRefusesConnectWithoutBlockingOrPromotingAuthority()
{
    Fixture fixture;
    fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Record)] = WindowsProtectionStateFileIoError::Unavailable;
    const auto snapshot = fixture.coordinator.initialize();
    expect(snapshot.error == ProtectionError::RecoveryRequired, "unavailable protected store did not enter recovery");
    expect(fixture.native.arms == 0, "unavailable storage manufactured fresh WFP blocking authority");
    expect(snapshot.record.phase == ProtectionPhase::RecoveryProtected, "store recovery did not retain protected state");
    const auto writes = fixture.io.writes.size();
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("corrupt-refused-connect", "corrupt-refused-connect-key");
    connect.sessionSelection = sessionSelection();
    int legacyCalls = 0;
    const auto refused = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
        ++legacyCalls; return legacySession();
    });
    fixture.retryNow += 15s;
    const auto retriedCleanup = fixture.coordinator.tick();
    expect(refused.session && refused.session->sessionError == LocalAgentSessionError::RecoveryRequired &&
        retriedCleanup.error == ProtectionError::RecoveryRequired && legacyCalls == 0 &&
        fixture.io.writes.size() == writes && fixture.native.arms == 0 && fixture.native.stops == 0 &&
        fixture.native.releases == 0 && fixture.native.failureReleases == 0 && fixture.native.configuredModes.empty(),
        "open-only corrupt-state cleanup promoted unauthenticated journal bytes to Connect authority responseError=" +
            std::to_string(static_cast<unsigned>(refused.error)) + " sessionError=" +
            std::to_string(refused.session ? static_cast<unsigned>(refused.session->sessionError) : 255U) +
            " legacyCalls=" + std::to_string(legacyCalls) + " writes=" + std::to_string(fixture.io.writes.size() - writes) +
            " arms=" + std::to_string(fixture.native.arms) + " stops=" + std::to_string(fixture.native.stops) +
            " releases=" + std::to_string(fixture.native.releases) + " failureReleases=" + std::to_string(fixture.native.failureReleases) +
            " configureCalls=" + std::to_string(fixture.native.configuredModes.size()) + describeCoordinator(retriedCleanup));
}

void connectIntentPersistsAndBlocksBeforeLegacyCallback()
{
    Fixture fixture;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "init failed");
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::ConnectSession;
    request.context = context("connect", "connect-key");
    request.sessionSelection = sessionSelection();
    int legacyCalls = 0;
    auto response = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [&] {
        ++legacyCalls;
        return legacySession();
    });
    expect(response.session && response.session->succeeded(), "connect did not call legacy after durable guard");
    expect(legacyCalls == 1, "legacy connect callback was not called exactly once");
    expect(fixture.native.arms == 1, "connect did not arm guard before legacy connect");
    const auto snapshot = fixture.coordinator.snapshot();
    expect(snapshot.record.owner == principal(), "connect did not acquire durable owner");
    expect(snapshot.record.phase == ProtectionPhase::ConnectingProtected, "connect promoted online before readiness evidence");
}

void foreignOwnerAndDelayedGenerationCannotMutate()
{
    Fixture fixture;
    seed(fixture, ownedRecord());
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "init failed");
    startFreshLiveNormal(fixture);
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::PauseProtection;
    request.context = context("pause", "pause-key");
    request.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .pauseSeconds = PauseDurationShortSeconds};
    auto foreign = fixture.coordinator.handle(actor(31U, 99U, 20U), request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(foreign.protection && foreign.protection->error == ProtectionError::MachineBusy, "foreign principal was not rejected as machine busy");
    auto stale = fixture.coordinator.handle(actor(), request, generation(6U), [] { return legacySession(); });
    expect(stale.protection && stale.protection->error == ProtectionError::Unauthorized, "delayed captured generation was not rejected before mutation");
    expect(fixture.native.stops == 0 && fixture.native.releases == 0, "rejected mutation reached native effects");
}

void releasePermitExistsOnlyDuringAcceptedNativeReleaseStage()
{
    Fixture fixture;
    seed(fixture, ownedRecord(ProtectionMode::Normal, ProtectionPhase::OnlineProtected));
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "init failed");
    startFreshLiveNormal(fixture);
    bool observedPermit = false;
    fixture.native.onRelease = [&](ProtectionReleaseReason reason, Generation gen) {
        observedPermit = fixture.coordinator.allowsNativeRelease(reason) && fixture.coordinator.allowsNativeRelease(reason, gen);
    };
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::ReleaseProtection;
    request.context = context("release", "release-key");
    auto response = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(response.session && response.session->succeeded(), "raw release did not return legacy session success");
    (void)fixture.coordinator.tick();
    expect(fixture.native.stops == 1 && fixture.native.releases == 1, "release did not run cleanup then release guard");
    expect(observedPermit, "native release callback did not see exact atomic permit");
    expect(!fixture.coordinator.allowsNativeRelease(ProtectionReleaseReason::ExplicitOwnerRelease, generation(7U)), "release permit remained published after native callback");
}

void strictDisconnectDoesNotOpenOrPermitNormalRelease()
{
    Fixture fixture;
    seed(fixture, ownedRecord(ProtectionMode::Strict, ProtectionPhase::DisconnectedProtected));
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "init failed");
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::DisconnectSession;
    request.context = context("disconnect", "disconnect-key");
    int legacyCalls = 0;
    auto response = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [&] { ++legacyCalls; return legacySession(); });
    expect(response.session && response.session->succeeded(), "strict disconnect did not preserve legacy success after cleanup");
    expect(legacyCalls == 0, "strict disconnect repeated cleanup through the legacy callback");
    expect(fixture.native.stops == 1 && fixture.native.releases == 0, "strict disconnect opened guard instead of cleanup-only");
}

void managedNormalLegacyDisconnectCleansOnlyUntilExplicitRelease()
{
    Fixture fixture;
    seed(fixture, ownedRecord(ProtectionMode::Normal, ProtectionPhase::OnlineProtected));
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "managed normal disconnect fixture init failed");
    startFreshLiveNormal(fixture);

    LocalAgentWireRequest disconnect;
    disconnect.command = LocalAgentCommand::DisconnectSession;
    disconnect.context = context("normal-disconnect", "normal-disconnect-key");
    int legacyCalls = 0;
    auto disconnected = fixture.coordinator.handle(actor(), disconnect, fixture.coordinator.captureGeneration(), [&] {
        ++legacyCalls;
        return legacySession();
    });
    expect(disconnected.session && disconnected.session->succeeded() &&
            disconnected.session->state == LocalAgentConnectionState::Disconnected,
        "managed normal DisconnectSession did not return legacy disconnected success");
    expect(legacyCalls == 0, "managed normal DisconnectSession delegated cleanup to legacy callback");
    expect(fixture.native.stops == 1 && fixture.native.releases == 0, "managed normal DisconnectSession released guard");
    expect(fixture.native.stopReasons == std::vector<ProtectionReleaseReason>{ProtectionReleaseReason::AdministrativeRecovery},
        "managed normal DisconnectSession used wrong cleanup reason");
    expect(fixture.coordinator.snapshot().record.phase == ProtectionPhase::DisconnectedProtected &&
        retainsReconnectProtection(fixture.coordinator.snapshot().record) &&
        fixture.coordinator.snapshot().record.resumeSelection == selectionProof(),
        "managed normal DisconnectSession did not retain disconnected protection");
    expect(!fixture.coordinator.allowsNativeRelease(ProtectionReleaseReason::ExplicitOwnerRelease),
        "cleanup-only DisconnectSession published native release permit");

    LocalAgentWireRequest release;
    release.command = LocalAgentCommand::ReleaseProtection;
    release.context = context("normal-explicit-release", "normal-explicit-release-key");
    auto released = fixture.coordinator.handle(actor(), release, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(released.session && released.session->succeeded(), "explicit legacy ReleaseProtection after cleanup was rejected");
    (void)fixture.coordinator.tick();
    expect(fixture.native.stops == 2 && fixture.native.releases == 1, "explicit release did not clean then open guard once");
    expect(fixture.native.releaseReasons == std::vector<ProtectionReleaseReason>{ProtectionReleaseReason::ExplicitOwnerRelease},
        "explicit release used wrong native release reason");
    expect(fixture.coordinator.snapshot().record.phase == ProtectionPhase::IdleOpen,
        "explicit ReleaseProtection did not reach IdleOpen");
}

void localAgentFailoverNetworkLossRetainsNormalUntilOwnerStop()
{
    Fixture fixture;
    seed(fixture, ownedRecord(ProtectionMode::Normal, ProtectionPhase::OnlineProtected));
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "integration coordinator fixture init failed");
    startFreshLiveNormal(fixture);
    CoordinatorBackedClient client(fixture);
    DeterministicIds ids;
    devour::agent::LocalAgentVpnAgent bridge(integrationProfile(), client, ids);
    IntegrationClock clock;
    IntegrationFailoverStore stateStore;
    IntegrationSessionTime sessionTime;
    devour::failover::FailoverController controller(integrationCandidates(), integrationPolicy(), bridge, clock,
        integrationStateContext(), stateStore, sessionTime);

    controller.connect();
    expect(controller.state() == devour::failover::ConnectionState::Connecting, "integration connect did not enter Connecting");
    controller.pollHealth();
    expect(controller.state() == devour::failover::ConnectionState::Online, "integration fixture did not reach Online");
    expect(bridge.isKillSwitchEnabled() && client.connectKeys.size() == 1U, "integration fixture did not arm protected active tunnel");

    controller.onNetworkUnavailable();
    (void)fixture.coordinator.tick();
    expect(controller.state() == devour::failover::ConnectionState::OfflineProtected &&
        controller.automaticRecoveryPending() && bridge.isKillSwitchEnabled(),
        "network loss lost Normal protection or the pending recovery");
    expect(client.disconnectKeys.size() == 1U && client.releaseKeys.empty(),
        "Normal network-loss teardown requested protection release");
    expect(client.legacyDisconnectCallbacks == 0, "automatic network-loss cleanup delegated managed normal disconnect to legacy");
    expect(fixture.native.stops == 1 && fixture.native.releases == 0 &&
        fixture.coordinator.snapshot().record.phase != ProtectionPhase::IdleOpen,
        "automatic cleanup opened the managed Normal guard");

    controller.disconnect();
    expect(controller.state() == devour::failover::ConnectionState::Disconnected &&
        !controller.automaticRecoveryPending() && !bridge.isKillSwitchEnabled(),
        "owner Stop did not release Normal protection and retire recovery");
    expect(fixture.native.stopReasons == std::vector<ProtectionReleaseReason>{ProtectionReleaseReason::AdministrativeRecovery,
        ProtectionReleaseReason::ExplicitOwnerRelease} &&
        fixture.native.releaseReasons == std::vector<ProtectionReleaseReason>{ProtectionReleaseReason::ExplicitOwnerRelease},
        "owner Stop bypassed the authorized cleanup and release stages");
    expect(fixture.coordinator.snapshot().record.phase == ProtectionPhase::IdleOpen && !bridge.isKillSwitchEnabled(),
        "owner Stop left the managed guard enabled");
    expect(client.disconnectKeys.size() == 1U && client.releaseKeys.size() == 1U &&
        fixture.native.stops == 2 && fixture.native.releases == 1 &&
        fixture.coordinator.snapshot().record.phase == ProtectionPhase::IdleOpen,
        "owner Stop failed to complete Normal cleanup and release exactly once");
    expect(!bridge.isKillSwitchEnabled(), "explicit disconnect left bridge protection enabled");
}

void readinessObservationIsRequiredBeforeOnlinePublication()
{
    Fixture fixture;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "init failed");
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::ConnectSession;
    request.context = context("connect-readiness", "connect-readiness-key");
    request.sessionSelection = sessionSelection();
    (void)fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(fixture.coordinator.snapshot().record.phase == ProtectionPhase::ConnectingProtected, "connect went online without readiness");
    fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
    const auto observed = fixture.coordinator.observeConnection();
    expect(observed.record.phase == ProtectionPhase::OnlineProtected, "full readiness did not publish online state");
}

void ownerHealthReadSurvivesReadinessGenerationAdvance()
{
    Fixture fixture;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "health-read fixture init failed");
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("health-read-connect", "health-read-connect-key");
    connect.sessionSelection = sessionSelection();
    (void)fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    // A health read admitted to the pipe before the 1 Hz readiness tick.
    const auto captured = fixture.coordinator.captureGeneration();
    fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
    const auto online = fixture.coordinator.observeConnection();
    expect(online.record.phase == ProtectionPhase::OnlineProtected && !(online.record.generation == captured),
        "readiness fixture did not advance the generation");
    int legacyCalls = 0;
    for (const auto command : {LocalAgentCommand::CounterHealth,
             LocalAgentCommand::EgressHealth, LocalAgentCommand::StandbyHealthProof}) {
        LocalAgentWireRequest health;
        health.command = command;
        health.context = context("health-read-after-advance");
        const auto read = fixture.coordinator.handle(actor(), health, captured, [&] { ++legacyCalls; return legacySession(); });
        expect(read.error == LocalAgentError::None &&
            (!read.protection || read.protection->error == ProtectionError::None),
            "the owner's health read was refused because readiness advanced the generation");
    }
    expect(legacyCalls == 3, "a health observation did not reach the read-only handler");
    LocalAgentWireRequest mutation;
    mutation.command = LocalAgentCommand::DisconnectSession;
    mutation.context = context("stale-disconnect", "stale-disconnect-key");
    const auto refused = fixture.coordinator.handle(actor(), mutation, captured, [&] { ++legacyCalls; return legacySession(); });
    expect(legacyCalls == 3 && !(refused.session && refused.session->succeeded()),
        "a stale mutation was admitted with the read-only generation rebind");
}

void busySessionLockHoldsPhaseForBoundedWindow()
{
    Fixture fixture;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "busy-lock fixture init failed");
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("busy-lock-connect", "busy-lock-connect-key");
    connect.sessionSelection = sessionSelection();
    (void)fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
    const auto online = fixture.coordinator.observeConnection();
    expect(online.record.phase == ProtectionPhase::OnlineProtected, "busy-lock fixture did not reach online");
    fixture.native.readiness = {.unknown = true};
    const auto held = fixture.coordinator.observeConnection();
    fixture.retryNow += 2s;
    const auto stillHeld = fixture.coordinator.observeConnection();
    expect(held.record.phase == ProtectionPhase::OnlineProtected && held.record.generation == online.record.generation &&
        stillHeld.record.phase == ProtectionPhase::OnlineProtected && stillHeld.record.generation == online.record.generation,
        "a busy session lock downgraded the online phase");
    fixture.retryNow += 2s;
    const auto expired = fixture.coordinator.observeConnection();
    expect(expired.record.phase == ProtectionPhase::ConnectingProtected,
        "an unreadable session was held online past its bounded window");
}


void transientWfpFailureDuringReadinessNeverStopsAWorkingTunnelInAnyMode()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "readiness WFP fixture init failed");
        LocalAgentWireRequest request;
        request.command = LocalAgentCommand::ConnectSession;
        request.context = context("wfp-readiness-connect", "wfp-readiness-connect-key");
        request.sessionSelection = sessionSelection();
        (void)fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        const auto stops = fixture.native.stops;
        const auto releases = fixture.native.releases + fixture.native.failureReleases;
        const auto configurations = fixture.native.configuredModes.size();
        fixture.native.configureError = ProtectionError::RecoveryRequired;
        fixture.native.observation = {.state = WindowsProtectionObservedState::Unknown};
        fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
        for (unsigned tick = 0U; tick < 5U; ++tick) {
            (void)fixture.coordinator.tick();
            const auto observed = fixture.coordinator.observeConnection();
            expect(observed.record.phase == ProtectionPhase::OnlineProtected,
                "a transient WFP read/configuration failure changed a ready engine to terminal recovery");
        }
        expect(fixture.native.stops == stops && fixture.native.releases + fixture.native.failureReleases == releases &&
            fixture.native.configuredModes.size() == configurations,
            "readiness publication reapplied WFP mode or stopped a working tunnel");
    }
}

void unverifiedNoBlockingStartupDoesNotGateConnectOrClaimACleanupProof()
{
    Fixture fixture(ProtectionMode::NoBlocking);
    fixture.native.userScopes = true; fixture.native.cleanHandoffProof = true;
    fixture.native.observation = {.state = WindowsProtectionObservedState::OpenUnverified};
    fixture.native.onConfigure = [&](const ProtectionMode mode) {
        if (mode == ProtectionMode::NoBlocking)
            fixture.native.observation = {.state = WindowsProtectionObservedState::OpenUnverified};
    };
    const auto initialized = fixture.coordinator.initialize();
    expect(initialized.error == ProtectionError::None && initialized.record.phase == ProtectionPhase::IdleOpen &&
        initialized.observation.state == WindowsProtectionObservedState::OpenUnverified && fixture.native.stops == 0,
        "optional unavailable WFP inspection became terminal startup cleanup debt");
    expect(windowsProtectionOpenAdmissionAllowed(ProtectionMode::NoBlocking, initialized.observation) &&
        !windowsProtectionOpenAdmissionAllowed(ProtectionMode::Normal, initialized.observation) &&
        !windowsProtectionOpenAdmissionAllowed(ProtectionMode::Strict, initialized.observation),
        "unverified WFP admission escaped NoBlocking scope");
    auto ownedDebt = initialized.observation; ownedDebt.nativeOwnedGuard = true;
    expect(!windowsProtectionOpenAdmissionAllowed(ProtectionMode::NoBlocking, ownedDebt),
        "NoBlocking optional inspection hid confirmed owned BLOCK debt");
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::ConnectSession;
    request.context = context("unverified-open-connect", "unverified-open-connect-key");
    request.sessionSelection = sessionSelection();
    int legacyCalls = 0;
    const auto connected = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [&] {
        ++legacyCalls; return legacySession();
    });
    fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
    const auto online = fixture.coordinator.observeConnection();
    expect(legacyCalls == 1 && connected.session && connected.session->sessionError == LocalAgentSessionError::None &&
        online.record.phase == ProtectionPhase::OnlineProtected && fixture.native.stops == 0 && fixture.native.arms == 0 &&
        fixture.coordinator.allowsNoBlockingWarmStandby(),
        "NoBlocking Connect still depended on optional BFE availability");
}

void expiredOriginalSelectionProofRejectsConnectBeforeLegacyOrNativeArm()
{
    Fixture fixture;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "init failed");
    fixture.native.proof.reset();
    fixture.native.originalValidityExpired = true;
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::ConnectSession;
    request.context = context("connect-expired", "connect-expired-key");
    request.sessionSelection = sessionSelection();
    int legacyCalls = 0;
    auto response = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [&] { ++legacyCalls; return legacySession(); });
    expect(response.session && response.session->sessionError == LocalAgentSessionError::ProfileExpired, "expired original selection proof did not fail closed");
    expect(legacyCalls == 0, "expired original proof reached legacy connect");
    expect(fixture.native.arms == 0, "expired original proof armed native guard");
}

void missingLanRestoreProofRejectsPauseBeforeCleanup()
{
    Fixture fixture;
    seed(fixture, ownedRecord(ProtectionMode::Normal, ProtectionPhase::OnlineProtected));
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "init failed");
    startFreshLiveNormal(fixture);
    fixture.native.proof.reset();
    fixture.native.lanRestoreProofMissing = true;
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::PauseProtection;
    request.context = context("pause-lan-missing", "pause-lan-missing-key");
    request.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .pauseSeconds = PauseDurationShortSeconds};
    auto response = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(response.protection && response.protection->error == ProtectionError::ProfileExpired, "missing LAN restore proof did not fail closed");
    expect(fixture.native.stops == 0 && fixture.native.releases == 0, "missing LAN restore proof reached cleanup/release");
}

void receiveOptionalReadinessCanPublishWithoutPeerRx()
{
    Fixture fixture;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "init failed");
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::ConnectSession;
    request.context = context("connect-rx-optional", "connect-rx-optional-key");
    request.sessionSelection = sessionSelection();
    (void)fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = false, .peerRxRequired = false};
    const auto observed = fixture.coordinator.observeConnection();
    expect(observed.record.phase == ProtectionPhase::OnlineProtected, "receive-optional readiness still required peer RX");
}

void idleOpenNativeMismatchOnStartupEntersRecovery()
{
    Fixture fixture;
    seed(fixture, ownedRecord(ProtectionMode::Normal, ProtectionPhase::IdleOpen));
    fixture.native.observation = {.state = WindowsProtectionObservedState::Unknown};
    fixture.native.onConfigure = [&](ProtectionMode) {
        fixture.native.observation = {.state = WindowsProtectionObservedState::Unknown};
    };
    const auto snapshot = fixture.coordinator.initialize();
    expect(snapshot.error == ProtectionError::RecoveryRequired, "unknown native observation for IdleOpen did not fail closed");
    expect(snapshot.record.phase == ProtectionPhase::IdleOpen, "Normal startup mismatch did not cleanly open the network");
    expect(fixture.native.releases == 1 && fixture.native.stops == 1 && fixture.native.arms == 0,
        "Normal startup mismatch did not perform exact-owned release without rearming");
}

void expiredPausedOpenInitializationDoesNotPublishPaused()
{
    Fixture fixture;
    auto record = ownedRecord(ProtectionMode::Normal, ProtectionPhase::PausedOpen);
    record.pause = PauseLease{PauseDurationShortSeconds, clock(10'000U), 310'000U, selectionProof()};
    record.resumeSelection = selectionProof();
    seed(fixture, record);
    fixture.native.now = clock(310'000U);
    const auto snapshot = fixture.coordinator.initialize();
    expect(snapshot.record.phase != ProtectionPhase::PausedOpen, "expired same-boot paused record was republished as paused");
    expect(snapshot.record.phase == ProtectionPhase::IdleOpen, "expired paused startup retained a disconnected block");
    expect(fixture.native.arms == 0 && fixture.native.releases == 1, "expired paused startup rearmed protection");
}

void pauseCountdownZeroesOnBootOrElapsedRollback()
{
    Fixture fixture;
    auto record = ownedRecord(ProtectionMode::Normal, ProtectionPhase::PausedOpen);
    record.pause = PauseLease{PauseDurationShortSeconds, clock(10'000U), 310'000U, selectionProof()};
    record.resumeSelection = selectionProof();
    seed(fixture, record);
    fixture.native.now = clock(20'000U);
    expect(fixture.coordinator.initialize().record.phase == ProtectionPhase::PausedOpen, "paused fixture did not initialize");

    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::ProtectionStatus;
    request.context = {.requestId = "paused-status"};
    auto fresh = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(fresh.protection && fresh.protection->remainingPauseSeconds > 0U, "fresh paused status did not expose service remaining time");
    fixture.native.now = clock(9'000U);
    auto rollback = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(rollback.protection && rollback.protection->remainingPauseSeconds == 0U, "elapsed rollback did not zero paused countdown");
    fixture.native.now = clock(20'000U, 2U);
    auto newBoot = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(newBoot.protection && newBoot.protection->remainingPauseSeconds == 0U, "boot change did not zero paused countdown");
}

void strictAndNoBlockingReconnectRetainIntentAcrossFailureRestartAndStop()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Strict}) {
        Fixture fixture(mode);
        auto initial = ownedRecord(mode, mode == ProtectionMode::Strict ? ProtectionPhase::DisconnectedProtected : ProtectionPhase::IdleOpen);
        initial.resumeSelection.reset();
        seed(fixture, initial);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "protected reconnect fixture initialization failed");
        startFreshLiveNormal(fixture);
        fixture.native.failureReleases = 0;
        const auto noRelease = [&] {
            expect(fixture.native.releases == 0 && fixture.native.failureReleases == 0,
                "protected reconnect released owned protection");
            if (mode != ProtectionMode::NoBlocking)
                expect(fixture.native.observation.nativeOwnedGuard, "protected reconnect opened the native guard");
            else
                expect(fixture.native.arms == 0 && !fixture.native.observation.nativeOwnedGuard &&
                    fixture.native.configuredMode == ProtectionMode::NoBlocking &&
                    std::find(fixture.native.configuredModes.begin(), fixture.native.configuredModes.end(), ProtectionMode::Strict) == fixture.native.configuredModes.end(),
                    "NoBlocking reconnect armed protection across teardown, failure, deadline or restart");
        };
        LocalAgentWireRequest disconnect;
        const auto generationBefore = fixture.coordinator.captureGeneration();
        const auto encoded = encodeProtectionMutationRequest(
            context("11111111-1111-4111-8111-111111111111", "protected-reconnect:11111111-1111-4111-8111-111111111111"),
            ProtectionOperation::DisconnectProtected, {.expected = generationBefore});
        auto decoded = decodeLocalAgentRequest(encoded);
        expect(decoded.decoded() && decoded.value->command == LocalAgentCommand::DisconnectProtected,
            "protected reconnect operation did not roundtrip on appended wire command");
        disconnect = std::move(*decoded.value);
        const auto cleaned = fixture.coordinator.handle(actor(), disconnect, generationBefore, [] { return legacySession(); });
        expect(cleaned.protection && cleaned.protection->error == ProtectionError::None &&
            cleaned.protection->phase == (mode == ProtectionMode::NoBlocking ? ProtectionPhase::IdleOpen : ProtectionPhase::DisconnectedProtected) &&
            retainsReconnectProtection(fixture.coordinator.snapshot().record), "typed cleanup did not retain reconnect ownership: mode=" +
                std::to_string(static_cast<unsigned>(mode)) + " error=" +
                std::to_string(cleaned.protection ? static_cast<unsigned>(cleaned.protection->error) : 999U) + " phase=" +
                std::to_string(cleaned.protection ? static_cast<unsigned>(cleaned.protection->phase) : 0U) + " retained=" +
                std::to_string(retainsReconnectProtection(fixture.coordinator.snapshot().record)));
        noRelease();
        fixture.native.readiness = {};
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("replacement-failed", "replacement-failed-key");
        connect.sessionSelection = sessionSelection();
        const auto failed = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [] {
            auto result = legacySession(); result.session->error = LocalAgentError::Rejected;
            result.session->sessionError = LocalAgentSessionError::AdapterFailure; return result;
        });
        expect(failed.session && !failed.session->succeeded() && retainsReconnectProtection(fixture.coordinator.snapshot().record),
            "replacement failure lost the retained lease");
        noRelease();
        fixture.retryNow += 10min;
        (void)fixture.coordinator.tick();
        noRelease();

        // Model service process restart while the failed reconnect still owns
        // its original block. The same schema-3 store is loaded unchanged.
        WindowsProtectionCoordinator restarted(fixture.store, fixture.native,
            {.machineSessionId = session(40U), .defaultMode = mode, .cleanupRetryNow = [&] { return fixture.retryNow; },
                .cancelUnreadyConnect = [&] {
                    fixture.native.nativeInterrupted.store(true, std::memory_order_release);
                    fixture.native.configuredMode = ProtectionMode::NoBlocking;
                },
                .emergencyReleaseOwnedPolicy = [&] {
                    fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
                    return true;
                }});
        expect(restarted.initialize().error == ProtectionError::None && retainsReconnectProtection(restarted.snapshot().record),
            "service restart revoked retained reconnect ownership");
        noRelease();
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("owner-stop", "owner-stop-key");
        stop.protectionMutation = ProtectionMutation{.expected = restarted.captureGeneration()};
        const auto stopped = restarted.handle(actor(), stop, restarted.captureGeneration(), [] { return legacySession(); });
        (void)restarted.tick();
        expect(ownerStopAccepted(stopped) && stopped.protection->phase == ProtectionPhase::IdleOpen &&
            !retainsReconnectProtection(restarted.snapshot().record) && !fixture.native.observation.nativeOwnedGuard,
            "explicit Stop did not win after protected reconnect failure");
        LocalAgentWireRequest stale;
        stale.command = disconnect.command; stale.context = disconnect.context;
        stale.protectionMutation = disconnect.protectionMutation;
        stale.context.idempotencyKey += ":stale";
        const auto late = restarted.handle(actor(), stale, generationBefore, [] { return legacySession(); });
        expect(late.protection && late.protection->error != ProtectionError::None && restarted.snapshot().record.phase == ProtectionPhase::IdleOpen,
            "late protected reconnect request superseded explicit Stop");
    }
}

LocalAgentWireResponse protectedCleanup(Fixture& fixture, const std::string& name)
{
    LocalAgentWireRequest cleanup;
    cleanup.command = LocalAgentCommand::DisconnectProtected;
    cleanup.context = context(name, name + "-key");
    cleanup.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    return fixture.coordinator.handle(actor(), cleanup, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
}

void normalProtectedReconnectHasOneWindowAndDemotesAfterOnline()
{
    Fixture fixture;
    seed(fixture, ownedRecord(ProtectionMode::Normal, ProtectionPhase::IdleOpen));
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "busy reconnect fixture init failed");
    startFreshLiveNormal(fixture);
    fixture.native.failureReleases = 0;
    LocalAgentWireRequest cleanup;
    cleanup.command = LocalAgentCommand::DisconnectProtected;
    cleanup.context = context("busy-reconnect-cleanup", "busy-reconnect-cleanup-key");
    cleanup.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    expect(fixture.coordinator.handle(actor(), cleanup, fixture.coordinator.captureGeneration(), [] { return legacySession(); }).protection->error == ProtectionError::None,
        "busy reconnect cleanup failed");
    fixture.native.readiness = {};
    const auto deadline = fixture.coordinator.snapshot().record.recoveryDeadlineElapsedMs;
    expect(deadline && *deadline == fixture.native.now.bootElapsedMs + NormalUnreadyWindowMilliseconds,
        "Normal protected teardown did not persist its original 45-second deadline");
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("busy-replacement", "busy-replacement-key"); connect.sessionSelection = sessionSelection();
    const auto result = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
        fixture.retryNow += 44s;
        fixture.native.now.bootElapsedMs += 44'000U;
        (void)fixture.coordinator.tick();
        return legacySession();
    });
    expect(result.session && result.session->succeeded() &&
        fixture.native.releases == 0 && fixture.native.failureReleases == 0 && retainsReconnectProtection(fixture.coordinator.snapshot().record),
        "Normal replacement lost protection before its single deadline");
    expect(fixture.coordinator.snapshot().record.recoveryDeadlineElapsedMs == deadline,
        "replacement Connect advanced the original protected reconnect deadline");
    fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true};
    const auto online = fixture.coordinator.observeConnection();
    expect(online.record.phase == ProtectionPhase::OnlineProtected && !retainsReconnectProtection(online.record),
        "replacement online readiness did not finish retained reconnect ownership");
    expect(fixture.native.configuredMode == ProtectionMode::Normal,
        "completed Normal reconnect retained Strict native persistence after healthy replacement");
    const auto configurations = fixture.native.configuredModes.size();
    (void)fixture.coordinator.observeConnection();
    expect(fixture.native.configuredModes.size() == configurations, "ordinary readiness polling repeatedly configured Normal persistence");
}

void protectedReconnectOwnerStopBypassesHeldTeardownAndNewConnect()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict}) {
        for (const bool duringNewConnect : {false, true}) {
          for (const bool cleanupFails : {false, true}) {
            Fixture fixture(mode);
            expect(fixture.coordinator.initialize().error == ProtectionError::None, "priority Stop fixture init failed");
            startFreshLiveNormal(fixture);
            if (duringNewConnect)
                expect(protectedCleanup(fixture, "priority-stop-old-cleanup").protection->error == ProtectionError::None,
                    "priority Stop old teardown did not complete");
            fixture.native.readiness = {};
            if (cleanupFails) fixture.native.stopError = ProtectionError::CleanupRequired;
            std::promise<void> entered, retire, opened;
            const auto retirement = retire.get_future().share();
            auto opening = opened.get_future();
            std::atomic<unsigned> emergencyReleases{0U};
            std::atomic<bool> retirementEntered{false};
            std::atomic<bool> cancellation{false};
            fixture.cancelUnreadyConnect = [&] { cancellation.store(true, std::memory_order_release); };
            fixture.emergencyReleaseOwnedPolicy = [&] {
                if (emergencyReleases.fetch_add(1U, std::memory_order_acq_rel) == 0U) opened.set_value();
                fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
                return true;
            };
            if (!duringNewConnect) {
                // This models a userspace retirement that still owns the
                // coordinator machine mutex. Stop must not wait for it.
                fixture.native.onStop = [&](ProtectionReleaseReason, Generation) {
                    if (!retirementEntered.exchange(true)) { entered.set_value(); retirement.wait(); }
                };
            }
            LocalAgentWireRequest connect;
            connect.command = LocalAgentCommand::ConnectSession;
            connect.context = context("priority-stop-new-connect", "priority-stop-new-connect-key");
            connect.sessionSelection = sessionSelection();
            auto busy = std::async(std::launch::async, [&] {
                if (!duringNewConnect) return protectedCleanup(fixture, "priority-stop-command39");
                return fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
                    entered.set_value(); retirement.wait(); return legacySession();
                });
            });
            if (entered.get_future().wait_for(2s) != std::future_status::ready) {
                retire.set_value(); busy.wait();
                expect(false, "priority Stop fixture did not hold command 39 retirement or the replacement Connect");
            }
            const auto oldArms = fixture.native.arms;
            const auto heldGeneration = fixture.coordinator.captureGeneration();
            LocalAgentWireRequest stop;
            stop.command = LocalAgentCommand::ReleaseOwnedProtection;
            stop.context = context("priority-owner-stop", "priority-owner-stop-key");
            stop.protectionMutation = ProtectionMutation{.expected = heldGeneration};
            const auto pressed = std::chrono::steady_clock::now();
            auto stopping = std::async(std::launch::async, [&] {
                return fixture.coordinator.handle(actor(), stop, heldGeneration, [] { return legacySession(); });
            });
            const bool openedWithinBound = opening.wait_for(1500ms) == std::future_status::ready &&
                std::chrono::steady_clock::now() - pressed < 2s;
            const bool acknowledgedWithoutRetirement = stopping.wait_for(100ms) == std::future_status::ready;
            const bool oldStillHeld = busy.wait_for(0ms) != std::future_status::ready;
            const bool noServiceFailureBeforeRetirement = !fixture.coordinator.unsafeNonStrictRelease();
            retire.set_value();
            const auto delayed = busy.get();
            const auto stopped = stopping.get();
            fixture.native.onStop = {};
            const auto after = fixture.coordinator.tick();
            const auto durable = fixture.store.load();
            const bool durableStop = durable.loaded() && durable.record->phase == ProtectionPhase::IdleOpen &&
                !retainsReconnectProtection(*durable.record) && !durable.record->pendingTransition;
            Fixture restarted(mode);
            restarted.io.files = fixture.io.files;
            restarted.native.now = fixture.native.now;
            restarted.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
                .preexistingGuard = true, .nativeOwnedGuard = true};
            const auto recovered = restarted.coordinator.initialize();
            const bool durableAndRestartedOpen = durableStop && !retainsReconnectProtection(recovered.record) &&
                recovered.record.phase == ProtectionPhase::IdleOpen && restarted.native.arms == 0 &&
                !restarted.native.observation.nativeOwnedGuard;
            expect(openedWithinBound && acknowledgedWithoutRetirement && oldStillHeld && cancellation.load(std::memory_order_acquire),
                "owner Stop waited for command 39 retirement/coordinator mutex or replacement Connect instead of opening within 2 seconds");
            expect(durableAndRestartedOpen,
                "background owner Stop did not persist durable revocation or a restarted service rearmed its released connection: mode=" +
                std::to_string(static_cast<unsigned>(mode)) + " connect=" + std::to_string(duringNewConnect) +
                " cleanupFails=" + std::to_string(cleanupFails) + " loaded=" + std::to_string(durable.loaded()) +
                " durablePhase=" + std::to_string(durable.record ? static_cast<unsigned>(durable.record->phase) : 999U) +
                " pending=" + std::to_string(durable.record && durable.record->pendingTransition.has_value()) +
                " durableRetained=" + std::to_string(durable.record && retainsReconnectProtection(*durable.record)) +
                " afterError=" + std::to_string(static_cast<unsigned>(after.error)) +
                " afterStorage=" + std::to_string(static_cast<unsigned>(after.storageError)) +
                " restartPhase=" + std::to_string(static_cast<unsigned>(recovered.record.phase)) +
                " restartError=" + std::to_string(static_cast<unsigned>(recovered.error)) +
                " restartArms=" + std::to_string(restarted.native.arms) +
                " restartOwned=" + std::to_string(restarted.native.observation.nativeOwnedGuard));
            expect(noServiceFailureBeforeRetirement && !fixture.coordinator.unsafeNonStrictRelease(),
                "successful priority Stop requested service failure because its harmless rearm fence was mistaken for failed opening");
            expect(ownerStopAccepted(stopped) && emergencyReleases.load() >= 1U &&
                fixture.native.arms == oldArms && !fixture.native.observation.nativeOwnedGuard &&
                !retainsReconnectProtection(after.record) && after.record.phase == ProtectionPhase::IdleOpen,
                "late protected cleanup/Connect completion rearmed Stop or retained reconnect ownership");
            if (duringNewConnect)
                expect(delayed.session && !delayed.session->succeeded(), "a replacement Connect succeeded after the owner had already stopped it");
            if (cleanupFails)
                expect(after.record.lastError == ProtectionError::CleanupRequired,
                    "priority Stop hid background cleanup failure instead of reporting its debt independently");
            const auto armsAfterStop = fixture.native.arms;
            connect.context = context("late-priority-connect", "late-priority-connect-key");
            const auto stale = fixture.coordinator.handle(actor(), connect, heldGeneration, [] { return legacySession(); });
            expect((!stale.session || !stale.session->succeeded()) && fixture.native.arms == armsAfterStop,
                "old connection generation rearmed the owner's released block");
          }
        }
    }
}

void normalProtectedReconnectDeadlineSurvivesRetriesGenerationAndRestart()
{
    for (const bool restart : {false, true}) {
        Fixture fixture;
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "bounded reconnect init failed");
        startFreshLiveNormal(fixture);
        fixture.native.failureReleases = 0;
        expect(protectedCleanup(fixture, "bounded-old-teardown").protection->error == ProtectionError::None,
            "bounded reconnect old teardown failed");
        const auto deadline = fixture.coordinator.snapshot().record.recoveryDeadlineElapsedMs;
        expect(deadline && *deadline == 10'000U + NormalUnreadyWindowMilliseconds,
            "protected reconnect did not anchor 45 seconds at the start of old teardown");
        fixture.native.readiness = {};
        auto previousGeneration = fixture.coordinator.captureGeneration().value;
        for (unsigned retry = 0U; retry != 3U; ++retry) {
            fixture.retryNow += 10s;
            fixture.native.now.bootElapsedMs += 10'000U;
            LocalAgentWireRequest connect;
            connect.command = LocalAgentCommand::ConnectSession;
            connect.context = context("bounded-retry-" + std::to_string(retry), "bounded-retry-key-" + std::to_string(retry));
            connect.sessionSelection = sessionSelection();
            const auto result = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
            const auto current = fixture.coordinator.snapshot();
            expect(result.session && result.session->succeeded() && current.record.generation.value > previousGeneration &&
                current.record.recoveryDeadlineElapsedMs == deadline && retainsReconnectProtection(current.record),
                "a reconnect retry/generation change extended or lost the original deadline");
            previousGeneration = current.record.generation.value;
        }
        fixture.retryNow += 14s; fixture.native.now.bootElapsedMs += 14'000U;
        (void)fixture.coordinator.tick();
        expect(fixture.native.failureReleases == 0 && fixture.native.observation.nativeOwnedGuard,
            "protected reconnect expired before 45 seconds");
        std::unique_ptr<WindowsProtectionCoordinator> resumed;
        auto* active = &fixture.coordinator;
        if (restart) {
            // A restarted process has a fresh local retry clock. Only the
            // persisted same-boot elapsed deadline grants its last second.
            fixture.retryNow = {};
            resumed = std::make_unique<WindowsProtectionCoordinator>(fixture.store, fixture.native,
                WindowsProtectionCoordinatorConfig{.machineSessionId = session(40U), .defaultMode = ProtectionMode::Normal,
                    .cleanupRetryNow = [&] { return fixture.retryNow; }});
            const auto loaded = resumed->initialize();
            expect(loaded.record.recoveryDeadlineElapsedMs == deadline && retainsReconnectProtection(loaded.record),
                "service restart replenished or discarded an unexpired Normal reconnect window");
            active = resumed.get();
        }
        const auto armsBeforeExpiry = fixture.native.arms;
        fixture.native.stopError = ProtectionError::CleanupRequired;
        fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
        const auto expired = active->tick();
        expect(!retainsReconnectProtection(expired.record) && !expired.record.recoveryDeadlineElapsedMs &&
            !fixture.native.observation.nativeOwnedGuard && fixture.native.failureReleases >= 1 &&
            fixture.native.configuredMode != ProtectionMode::Strict && fixture.native.arms == armsBeforeExpiry &&
            expired.record.phase == ProtectionPhase::IdleOpen && expired.record.lastError == ProtectionError::CleanupRequired,
            restart ? "service restart extended the Normal reconnect block beyond its original 45-second deadline" :
                "retry/generation changes extended the Normal reconnect block or cleanup failure retained it");
        LocalAgentWireRequest status;
        status.command = LocalAgentCommand::ProtectionStatus;
        status.context = context("expired-cleanup-debt-status");
        const auto visible = active->handle(actor(), status, active->captureGeneration(), [] { return legacySession(); });
        expect(visible.protection && visible.protection->phase == ProtectionPhase::IdleOpen &&
            visible.protection->observed == ProtectionObservation::Open,
            "Normal deadline opened the internet but displayed protected recovery because background cleanup remained");
        fixture.retryNow += 60s; fixture.native.now.bootElapsedMs += 60'000U;
        (void)active->tick();
        expect(fixture.native.arms == armsBeforeExpiry && !fixture.native.observation.nativeOwnedGuard,
            "background cleanup rearmed an expired Normal reconnect");
    }
}

void priorityStopAdoptsItsFinalDurableGenerationAfterOldOperationFinishesDuringSweep()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict}) {
        for (const bool duringNewConnect : {false, true}) {
            Fixture fixture(mode);
            expect(fixture.coordinator.initialize().error == ProtectionError::None, "Stop publication race init failed");
            startFreshLiveNormal(fixture);
            if (duringNewConnect)
                expect(protectedCleanup(fixture, "publication-race-old-cleanup").protection->error == ProtectionError::None,
                    "Stop publication race old teardown failed");
            fixture.native.readiness = {};
            std::promise<void> entered, retire, sweepEntered, finishSweep;
            const auto retirement = retire.get_future().share();
            const auto sweeping = finishSweep.get_future().share();
            std::atomic<bool> firstRetirement{true};
            if (!duringNewConnect)
                fixture.native.onStop = [&](ProtectionReleaseReason, Generation) {
                    if (firstRetirement.exchange(false)) { entered.set_value(); retirement.wait(); }
                };
            fixture.emergencyReleaseOwnedPolicy = [&] {
                sweepEntered.set_value(); sweeping.wait();
                fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen}; return true;
            };
            LocalAgentWireRequest connect;
            connect.command = LocalAgentCommand::ConnectSession;
            connect.context = context("publication-race-connect", "publication-race-connect-key"); connect.sessionSelection = sessionSelection();
            auto busy = std::async(std::launch::async, [&] {
                if (!duringNewConnect) return protectedCleanup(fixture, "publication-race-command39");
                return fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
                    entered.set_value(); retirement.wait(); return legacySession();
                });
            });
            if (entered.get_future().wait_for(2s) != std::future_status::ready) {
                retire.set_value(); busy.wait(); expect(false, "Stop publication race did not hold old operation");
            }
            const auto captured = fixture.coordinator.captureGeneration();
            const auto armsBeforeStop = fixture.native.arms;
            LocalAgentWireRequest stop;
            stop.command = LocalAgentCommand::ReleaseOwnedProtection;
            stop.context = context("publication-race-stop", "publication-race-stop-key");
            stop.protectionMutation = ProtectionMutation{.expected = captured};
            auto stopping = std::async(std::launch::async, [&] {
                return fixture.coordinator.handle(actor(), stop, captured, [] { return legacySession(); });
            });
            const bool sweepReached = sweepEntered.get_future().wait_for(2s) == std::future_status::ready;
            retire.set_value();
            const bool oldFinishedBeforeFinalRelease = busy.wait_for(500ms) == std::future_status::ready;
            finishSweep.set_value();
            busy.get(); const auto stopped = stopping.get(); fixture.native.onStop = {};
            const auto complete = fixture.coordinator.tick();
            const auto durable = fixture.store.load();
            expect(sweepReached && oldFinishedBeforeFinalRelease && stopped.protection &&
                ownerStopAccepted(stopped) && complete.record.phase == ProtectionPhase::IdleOpen &&
                !retainsReconnectProtection(complete.record) && durable.loaded() &&
                durable.record->generation == complete.record.generation && fixture.native.arms == armsBeforeStop &&
                !fixture.native.observation.nativeOwnedGuard && !fixture.coordinator.unsafeNonStrictRelease(),
                "old native completion during the priority sweep adopted a provisional generation, overwrote durable Stop or rearmed it");
            fixture.emergencyReleaseOwnedPolicy = {};
            fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true};
            connect.context = context("explicit-new-session-after-raced-stop", "explicit-new-session-after-raced-stop-key");
            const auto fresh = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
            expect(fresh.session && fresh.session->succeeded() && fixture.native.arms == armsBeforeStop + 1 &&
                fixture.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
                "a final priority release generation was never adopted and left a later explicit Connect permanently stuck");
            const auto releasesAfterFreshConnect = fixture.native.releases + fixture.native.failureReleases;
            fixture.retryNow += 60s; fixture.native.now.bootElapsedMs += 60'000U;
            (void)fixture.coordinator.tick();
            expect(fixture.native.observation.nativeOwnedGuard &&
                fixture.native.releases + fixture.native.failureReleases == releasesAfterFreshConnect,
                "an old priority Stop cleanup swept a newer explicitly connected generation");
        }
    }
}

void priorityOwnerStopRejectsForeignDeadAndStaleCallersWithoutOpening()
{
    Fixture fixture(ProtectionMode::Strict);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "priority Stop admission init failed");
    startFreshLiveNormal(fixture);
    std::promise<void> entered, retire;
    const auto retirement = retire.get_future().share();
    std::atomic<unsigned> emergencyReleases{0U};
    fixture.emergencyReleaseOwnedPolicy = [&] { emergencyReleases.fetch_add(1U); return true; };
    fixture.native.onStop = [&](ProtectionReleaseReason, Generation) { entered.set_value(); retirement.wait(); };
    auto busy = std::async(std::launch::async, [&] { return protectedCleanup(fixture, "priority-stop-admission-cleanup"); });
    if (entered.get_future().wait_for(2s) != std::future_status::ready) {
        retire.set_value(); busy.wait(); expect(false, "priority Stop admission did not hold coordinator mutex");
    }
    const auto captured = fixture.coordinator.captureGeneration();
    auto deadLifetime = std::make_shared<Lifetime>(); deadLifetime->alive_ = false;
    const std::array callers{actor(30U, 99U), actor(30U, 10U, 20U, deadLifetime), actor()};
    bool allRejectedBeforeRetirement = true;
    std::vector<std::future<LocalAgentWireResponse>> responses;
    for (std::size_t index = 0U; index < callers.size(); ++index) {
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("rejected-priority-stop-" + std::to_string(index), "rejected-priority-stop-key-" + std::to_string(index));
        stop.protectionMutation = ProtectionMutation{.expected = captured};
        if (index == 2U) --stop.protectionMutation->expected.value;
        responses.push_back(std::async(std::launch::async, [&, index, stop = std::move(stop)] {
            return fixture.coordinator.handle(callers[index], stop, captured, [] { return legacySession(); });
        }));
        allRejectedBeforeRetirement = responses.back().wait_for(100ms) == std::future_status::ready && allRejectedBeforeRetirement;
    }
    const bool keptBlock = fixture.native.observation.nativeOwnedGuard && emergencyReleases.load() == 0U;
    retire.set_value(); busy.get(); fixture.native.onStop = {};
    for (auto& response : responses) {
        const auto denied = response.get();
        expect(denied.protection && denied.protection->error != ProtectionError::None,
            "priority Stop accepted a foreign, dead or stale caller");
    }
    expect(allRejectedBeforeRetirement && keptBlock && emergencyReleases.load() == 0U,
        "priority owner release bypassed authentication/ownership/generation fencing or waited for retirement to reject");
}

void normalReconnectDeadlineReleasesWhileRetirementOrReplacementOwnsMutex()
{
    for (const bool duringNewConnect : {false, true}) {
        Fixture fixture;
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "busy reconnect expiry init failed");
        startFreshLiveNormal(fixture);
        if (duringNewConnect)
            expect(protectedCleanup(fixture, "busy-expiry-old-cleanup").protection->error == ProtectionError::None,
                "busy reconnect expiry old teardown failed");
        const auto reconnectEpoch = fixture.coordinator.captureGeneration();
        fixture.native.readiness = {};
        std::promise<void> entered, retire;
        const auto retirement = retire.get_future().share();
        std::atomic<bool> firstRetirement{true};
        std::atomic<bool> opened{false};
        fixture.emergencyReleaseOwnedPolicy = [&] {
            fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
            opened.store(true, std::memory_order_release); return true;
        };
        if (!duringNewConnect)
            fixture.native.onStop = [&](ProtectionReleaseReason, Generation) {
                if (firstRetirement.exchange(false)) { entered.set_value(); retirement.wait(); }
            };
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("busy-expiry-replacement", "busy-expiry-replacement-key"); connect.sessionSelection = sessionSelection();
        auto busy = std::async(std::launch::async, [&] {
            if (!duringNewConnect) return protectedCleanup(fixture, "busy-expiry-command39");
            return fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
                entered.set_value(); retirement.wait(); return legacySession();
            });
        });
        if (entered.get_future().wait_for(2s) != std::future_status::ready) {
            retire.set_value(); busy.wait(); expect(false, "busy expiry fixture did not hold protected teardown/new Connect");
        }
        const auto armsBeforeExpiry = fixture.native.arms;
        fixture.retryNow += 44s; fixture.native.now.bootElapsedMs += 44'000U;
        (void)fixture.coordinator.tick();
        const bool heldBeforeDeadline = !opened.load(std::memory_order_acquire);
        fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
        const auto started = std::chrono::steady_clock::now();
        (void)fixture.coordinator.tick();
        const bool expiredWithoutMutex = opened.load(std::memory_order_acquire) &&
            std::chrono::steady_clock::now() - started < 2s && busy.wait_for(0ms) != std::future_status::ready &&
            !fixture.coordinator.unsafeNonStrictRelease();
        LocalAgentWireRequest status;
        status.command = LocalAgentCommand::ProtectionStatus;
        status.context = context("busy-expiry-visible-status");
        const auto visible = fixture.coordinator.handle(actor(), status, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        const bool visiblyDisconnectedOpen = visible.protection && visible.protection->phase == ProtectionPhase::IdleOpen &&
            visible.protection->observed == ProtectionObservation::Open;
        const auto reconnectVisible = duringNewConnect ? fixture.coordinator.reconnectStatus(actor(), reconnectEpoch) : ProtectionSnapshot{};
        retire.set_value(); busy.get(); fixture.native.onStop = {};
        const auto after = fixture.coordinator.tick();
        expect(heldBeforeDeadline && expiredWithoutMutex && fixture.native.arms == armsBeforeExpiry &&
            !fixture.native.observation.nativeOwnedGuard && !retainsReconnectProtection(after.record),
            "the one Normal reconnect deadline waited for command 39 retirement/new Connect or late work rearmed it");
        expect(visiblyDisconnectedOpen,
            "Normal expired its reconnect block but kept publishing protected/retained status while old native work owned the mutex");
        if (duringNewConnect)
            expect(reconnectVisible.error == ProtectionError::None && reconnectVisible.phase == ProtectionPhase::IdleOpen &&
                reconnectVisible.observed == ProtectionObservation::Open,
                "epoch-bound reconnect status did not prove the Normal deadline release while replacement owned the mutex");
    }
}

void normalProtectedReconnectTerminalFailureAndForeignVpnReleaseImmediately()
{
    for (const unsigned failure : {0U, 1U, 2U, 3U}) {
        const bool foreignVpn = failure != 0U;
        Fixture fixture;
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "terminal reconnect init failed");
        startFreshLiveNormal(fixture);
        fixture.native.failureReleases = 0;
        expect(protectedCleanup(fixture, "terminal-old-teardown").protection->error == ProtectionError::None,
            "terminal reconnect old teardown failed");
        fixture.native.readiness = {};
        if (failure == 1U) {
            fixture.wfpConflictCode = "foreign_vpn_full_tunnel";
            fixture.native.armError = ProtectionError::RecoveryRequired;
            fixture.native.observation.foreignGuard = true;
        }
        if (failure == 2U) {
            fixture.wfpConflictCode = "foreign_vpn_full_tunnel";
            fixture.connectionAdmissionError = ProtectionError::RecoveryRequired;
            fixture.native.observation.foreignGuard = true;
        }
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("terminal-replacement", "terminal-replacement-key"); connect.sessionSelection = sessionSelection();
        const auto result = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
            auto failed = legacySession(); failed.session->error = LocalAgentError::Rejected;
            failed.session->sessionError = LocalAgentSessionError::AdapterFailure;
            if (failure == 3U) failed.session->adapterErrorCode = "foreign_vpn_full_tunnel";
            return failed;
        });
        const auto pending = fixture.coordinator.snapshot();
        expect(result.session && !result.session->succeeded() && retainsReconnectProtection(pending.record) &&
            pending.record.recoveryDeadlineElapsedMs && !fixture.native.failureReleases &&
            fixture.native.configuredMode != ProtectionMode::Strict,
            "replacement failure revoked its accepted request before the original Normal deadline failure=" + std::to_string(failure));
        const auto originalDeadline = pending.record.recoveryDeadlineElapsedMs;
        fixture.retryNow += 44s; fixture.native.now.bootElapsedMs += 44'000U;
        const auto beforeDeadline = fixture.coordinator.tick();
        expect(retainsReconnectProtection(beforeDeadline.record) && beforeDeadline.record.recoveryDeadlineElapsedMs == originalDeadline &&
            fixture.native.failureReleases == 0,
            "replacement failure renewed or released the original window before 45s failure=" + std::to_string(failure));
        fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
        const auto terminal = fixture.coordinator.tick();
        expect(result.session && !result.session->succeeded() && terminal.record.phase == ProtectionPhase::IdleOpen &&
            !retainsReconnectProtection(terminal.record) && !terminal.record.recoveryDeadlineElapsedMs &&
            !fixture.native.observation.nativeOwnedGuard && fixture.native.failureReleases >= 1 &&
            fixture.native.configuredMode != ProtectionMode::Strict,
            foreignVpn ? "foreign VPN converted the expired Normal window into retained persistent protection" :
                "expired replacement failure kept Normal blocked until Stop");
        LocalAgentWireRequest status;
        status.command = LocalAgentCommand::ProtectionStatus;
        status.context = context("terminal-open-status");
        const auto publicStatus = fixture.coordinator.handle(actor(), status, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(publicStatus.protection && publicStatus.protection->phase == ProtectionPhase::IdleOpen &&
            publicStatus.protection->observed == ProtectionObservation::Open,
            "foreign VPN or cleanup debt concealed Normal's released Disconnected status");
        const auto armsAfterFailure = fixture.native.arms;
        LocalAgentWireRequest automaticRetry;
        automaticRetry.command = LocalAgentCommand::ConnectSession;
        automaticRetry.context = context("terminal-automatic-retry", "terminal-automatic-retry-key");
        automaticRetry.sessionSelection = sessionSelection();
        int retryStarts = 0;
        const auto retried = fixture.coordinator.handle(actor(), automaticRetry, fixture.coordinator.captureGeneration(), [&] {
            ++retryStarts; return legacySession();
        });
        expect(retried.session && !retried.session->succeeded() && retryStarts == 0 && fixture.native.arms == armsAfterFailure,
            "automatic Connect error retry created a fresh Normal protection window after terminal release");
        fixture.retryNow += 10min;
        (void)fixture.coordinator.tick();
        expect(fixture.native.arms == armsAfterFailure && !fixture.native.observation.nativeOwnedGuard,
            "terminal Normal reconnect background cleanup rearmed protection");
        if (failure == 0U) {
            LocalAgentWireRequest freshIntent;
            freshIntent.command = LocalAgentCommand::ReleaseOwnedProtection;
            freshIntent.context = context("explicit-fresh-owner-start", "explicit-fresh-owner-start-key");
            freshIntent.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
            const auto retired = fixture.coordinator.handle(actor(), freshIntent, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
            expect(ownerStopAccepted(retired),
                "explicit fresh Start could not retire the canceled Normal episode");
            fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true};
            automaticRetry.context = context("explicit-fresh-connect", "explicit-fresh-connect-key");
            const auto fresh = fixture.coordinator.handle(actor(), automaticRetry, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
            expect(fresh.session && fresh.session->succeeded() && fixture.native.arms == armsAfterFailure + 1 &&
                fixture.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
                "canceled Normal episode permanently rejected an explicit fresh Start");
        }
    }
}

void normalProtectedReconnectRestartsOpenOnNewBootOrUntrustedDeadline()
{
    for (const unsigned badClock : {0U, 1U, 2U, 3U, 4U, 5U}) {
        Fixture fixture;
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "restart clock reconnect init failed");
        startFreshLiveNormal(fixture);
        expect(protectedCleanup(fixture, "clock-old-teardown").protection->error == ProtectionError::None,
            "restart clock reconnect old teardown failed");
        switch (badClock) {
        case 0U: fixture.native.now = clock(11'000U, 2U); break;
        case 1U: fixture.native.now = clock(11'000U, 1U, false); break;
        case 2U: fixture.native.now = clock(9'000U); break;
        case 3U: fixture.native.now = clock(55'000U); break;
        default: {
            // r046a's schema-3 marker had no finite window. A missing or
            // impossible deadline cannot grant a new 45-second block on load.
            const auto loaded = fixture.store.load();
            expect(loaded.loaded(), "restart deadline trust fixture could not load the protected record");
            auto invalid = *loaded.record;
            invalid.recoveryDeadlineElapsedMs = badClock == 4U ? std::nullopt : std::optional<std::uint64_t>{UINT64_MAX};
            expect(fixture.store.saveRecord(invalid, loaded.stamp).saved(), "restart deadline trust fixture could not persist its old/untrusted deadline");
            fixture.native.now = clock(11'000U);
            break;
        }
        }
        WindowsProtectionCoordinator restarted(fixture.store, fixture.native,
            {.machineSessionId = session(40U), .defaultMode = ProtectionMode::Normal,
                .cleanupRetryNow = [&] { return fixture.retryNow; }});
        const auto opened = restarted.initialize();
        expect(!retainsReconnectProtection(opened.record) && !opened.record.recoveryDeadlineElapsedMs &&
            !fixture.native.observation.nativeOwnedGuard && fixture.native.configuredMode != ProtectionMode::Strict,
            "restarted Normal service retained a block whose original boot/deadline was expired or untrusted");
    }
}

void normalLeaseExpiryKeepsAuthenticatedRecoveryOpenUntilReady()
{
    Fixture fixture(ProtectionMode::Normal);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "Normal fail-open fixture init");
    startFreshLiveNormal(fixture);
    const auto authority = fixture.coordinator.captureGeneration();
    expect(protectedCleanup(fixture, "intent-after-expiry").protection->error == ProtectionError::None,
        "Normal fail-open fixture protected teardown");
    fixture.native.readiness = {};
    fixture.retryNow += 45s; fixture.native.now.bootElapsedMs += 45'000U;
    const auto opened = fixture.coordinator.tick();
    expect(opened.record.phase == ProtectionPhase::IdleOpen && opened.record.resumeSelection == selectionProof() &&
        !opened.record.recoveryDeadlineElapsedMs && !fixture.native.observation.nativeOwnedGuard,
        "Normal did not open while preserving its authenticated selection");

    // Same state survives both an authenticated GUI retry and an agent restart
    // with the consumed lease certificate and no GUI participation.
    Fixture restarted(ProtectionMode::Normal);
    restarted.io.files = fixture.io.files; restarted.io.ownerStop = fixture.io.ownerStop;
    restarted.native.now = fixture.native.now;
    (void)restarted.coordinator.initialize();
    (void)restarted.coordinator.tick();
    const auto resumed = restarted.coordinator.retryStartupConnectionRestore();
    expect(resumed.error == ProtectionError::None && restarted.native.resumes == 1 && restarted.native.arms == 0 &&
        !resumed.record.recoveryDeadlineElapsedMs, "agent reopened a lease while resuming Normal" + describeCoordinator(resumed));

    LocalAgentWireRequest retry;
    retry.command = LocalAgentCommand::ConnectSession;
    retry.context = context("intent-after-expiry-retry", "intent-after-expiry-retry-key");
    retry.sessionSelection = sessionSelection(); retry.connectAuthority = authority;
    const auto arms = fixture.native.arms;
    unsigned attempts = 0U;
    const auto attempted = fixture.coordinator.handle(actor(), retry, fixture.coordinator.captureGeneration(), [&] {
        ++attempts;
        expect(fixture.native.configuredMode == ProtectionMode::NoBlocking && fixture.native.arms == arms,
            "Normal retry armed before proving readiness");
        return legacySession();
    });
    expect(attempted.session && attempted.session->succeeded() && attempts == 1U, "Normal expiry vetoed native retry");
    expect(fixture.coordinator.snapshot().record.phase == ProtectionPhase::ConnectingProtected &&
        !fixture.coordinator.snapshot().record.recoveryDeadlineElapsedMs && fixture.native.arms == arms,
        "pending Normal retry replenished old lease");
    fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true};
    expect(fixture.coordinator.observeConnection().record.phase == ProtectionPhase::OnlineProtected &&
        fixture.native.arms == arms + 1, "proven replacement did not regain Normal protection");
}

void normalLeaseExpiryThenModeChangeAdmitsTheRetainedOwner()
{
    for (const auto mode : {ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        Fixture fixture(ProtectionMode::Normal);
        (void)fixture.coordinator.initialize();
        startFreshLiveNormal(fixture);
        const auto authority = fixture.coordinator.captureGeneration();
        expect(protectedCleanup(fixture, "lease-mode-prior-cleanup").protection->error == ProtectionError::None,
            "mode-change test did not reserve the Normal teardown");
        fixture.native.readiness = {};
        fixture.retryNow += 45s;
        fixture.native.now.bootElapsedMs += 45'000U;
        expect(fixture.coordinator.tick().record.phase == ProtectionPhase::IdleOpen,
            "mode-change test did not expire the Normal lease");
        LocalAgentWireRequest preference;
        preference.command = LocalAgentCommand::SetProtectionMode;
        preference.context = context("lease-mode-change", "lease-mode-change-key");
        preference.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = mode};
        const auto selected = fixture.coordinator.handle(actor(), preference, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); });
        expect(selected.protection && selected.protection->mode == mode &&
            !fixture.native.observation.nativeOwnedGuard, "mode-only preference installed a guard");

        Fixture restarted(mode);
        restarted.io.files = fixture.io.files;
        restarted.io.ownerStop = fixture.io.ownerStop;
        restarted.native.now = fixture.native.now;
        (void)restarted.coordinator.initialize();
        (void)restarted.coordinator.tick();
        const auto resumed = restarted.coordinator.retryStartupConnectionRestore();
        expect(resumed.error == ProtectionError::None && restarted.native.resumes == 1 &&
            (restarted.native.arms != 0) == (mode == ProtectionMode::Strict),
            "service restart lost the selected mode or retained intent" + describeCoordinator(resumed));

        LocalAgentWireRequest retry;
        retry.command = LocalAgentCommand::ConnectSession;
        retry.context = context("lease-mode-recovery", "lease-mode-recovery-key");
        retry.sessionSelection = sessionSelection();
        retry.connectAuthority = authority;
        int attempts = 0;
        const auto result = fixture.coordinator.handle(actor(), retry, fixture.coordinator.captureGeneration(), [&] {
            ++attempts;
            return legacySession();
        });
        expect(result.session && result.session->succeeded() && attempts == 1 &&
            fixture.native.observation.nativeOwnedGuard == (mode == ProtectionMode::Strict),
            "retired Normal interruption blocked the authenticated retry in the selected mode");
    }
}

void protectedReconnectRefusesNonDurableIntentBeforeAnyOldTunnelCleanup()
{
    for (const unsigned failedWrites : {1U, 3U}) {
        Fixture fixture;
        seed(fixture, ownedRecord(ProtectionMode::Normal, ProtectionPhase::IdleOpen));
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "persistence reconnect fixture init failed");
        startFreshLiveNormal(fixture);
        fixture.native.failureReleases = 0;
        const auto before = fixture.coordinator.snapshot().record;
        const auto writesBefore = fixture.io.writes.size();
        fixture.io.writeFaults.assign(failedWrites, WindowsProtectionStateFileIoError::StorageFailure);
        LocalAgentWireRequest cleanup;
        cleanup.command = LocalAgentCommand::DisconnectProtected;
        cleanup.context = context("persist-failed-reconnect", "persist-failed-reconnect-key");
        cleanup.protectionMutation = ProtectionMutation{.expected = before.generation};
        const auto result = fixture.coordinator.handle(actor(), cleanup, before.generation, [] { return legacySession(); });
        expect(result.protection && result.protection->error != ProtectionError::None && fixture.native.stops == 0 && fixture.native.arms == 0 &&
            fixture.native.releases == 0 && fixture.native.failureReleases == 0 && fixture.native.observation.nativeOwnedGuard,
            "non-durable protected reconnect tore down the old tunnel or released protection");
        const auto after = fixture.coordinator.snapshot().record;
        expect(after.generation == before.generation && after.phase == ProtectionPhase::OnlineProtected &&
            !after.pendingTransition && !after.pendingStage && fixture.io.writes.size() == writesBefore + 1U,
            "non-durable reconnect manufactured cleanup authority or retried persistence after native teardown");
    }
}

void protectedReconnectPartialDurableIntentNeverPromotesNormalLifetime()
{
    for (const bool laterWritesFail : {false, true}) {
        Fixture fixture;
        seed(fixture, ownedRecord(ProtectionMode::Normal, ProtectionPhase::IdleOpen));
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "partial reconnect fixture init failed");
        startFreshLiveNormal(fixture);
        fixture.native.failureReleases = 0;
        fixture.io.writeFaults = {WindowsProtectionStateFileIoError::None, WindowsProtectionStateFileIoError::StorageFailure};
        if (laterWritesFail)
            fixture.io.writeFaults.insert(fixture.io.writeFaults.end(), 4U, WindowsProtectionStateFileIoError::StorageFailure);
        fixture.native.onStop = [&](ProtectionReleaseReason, Generation) {
            expect(fixture.native.configuredMode == ProtectionMode::Normal &&
                std::find(fixture.native.configuredModes.begin(), fixture.native.configuredModes.end(), ProtectionMode::Strict) == fixture.native.configuredModes.end(),
                "partial durable Normal reconnect promoted native lifetime to Strict/persistent");
        };
        LocalAgentWireRequest cleanup;
        cleanup.command = LocalAgentCommand::DisconnectProtected;
        cleanup.context = context("partial-reconnect", "partial-reconnect-key");
        cleanup.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        const auto result = fixture.coordinator.handle(actor(), cleanup, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(result.protection && result.protection->error != ProtectionError::None && fixture.native.releases == 0 &&
            fixture.native.failureReleases == 0 && fixture.native.observation.nativeOwnedGuard &&
            retainsReconnectProtection(fixture.coordinator.snapshot().record),
            "partial durable reconnect lost protection after a persistence fault");
        expect(fixture.native.stops != 0 && fixture.coordinator.snapshot().record.recoveryDeadlineElapsedMs ==
            std::optional<std::uint64_t>{10'000U + NormalUnreadyWindowMilliseconds},
            "partial durable reconnect lost its bounded deadline or never retired the old tunnel");
    }
}

void protectedReconnectOnlineReceiptWriteFailureRetainsItsOriginalBlock()
{
    Fixture fixture;
    seed(fixture, ownedRecord(ProtectionMode::Normal, ProtectionPhase::IdleOpen));
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "online publication reconnect fixture init failed");
    startFreshLiveNormal(fixture);
    fixture.native.failureReleases = 0;
    LocalAgentWireRequest cleanup;
    cleanup.command = LocalAgentCommand::DisconnectProtected;
    cleanup.context = context("online-write-cleanup", "online-write-cleanup-key");
    cleanup.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    expect(fixture.coordinator.handle(actor(), cleanup, fixture.coordinator.captureGeneration(), [] { return legacySession(); }).protection->error == ProtectionError::None,
        "online publication reconnect cleanup failed");
    fixture.native.readiness = {};
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("online-write-connect", "online-write-connect-key"); connect.sessionSelection = sessionSelection();
    expect(fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [] { return legacySession(); }).session->succeeded(),
        "online publication replacement did not start");
    bool faultArmed = false;
    fixture.io.onWrite = [&](WindowsProtectionStateFile file, std::span<const std::uint8_t> bytes) {
        if (file != WindowsProtectionStateFile::Record || faultArmed) return;
        const auto decoded = decodeProtectionJournal(bytes);
        if (decoded.error == ProtectionError::None && decoded.record.phase == ProtectionPhase::OnlineProtected && decoded.record.pendingTransition &&
            decoded.record.pendingTransition->command == ProtectionCommandKind::ObserveConnection) {
            // Finish the prepared Online record, then reject the first floor
            // write of the final receipt which would revoke reconnect retention.
            fixture.io.writeFaults = {WindowsProtectionStateFileIoError::None, WindowsProtectionStateFileIoError::StorageFailure};
            faultArmed = true;
        }
    };
    fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true};
    const auto failed = fixture.coordinator.observeConnection();
    expect(faultArmed && failed.error != ProtectionError::None && retainsReconnectProtection(failed.record) &&
        fixture.native.releases == 0 && fixture.native.failureReleases == 0 && fixture.native.observation.nativeOwnedGuard,
        "failed final Online receipt released Normal reconnect protection");
}

void normalServiceStopReleasesButStrictAndShutdownDoNot()
{
    {
        Fixture fixture;
        seed(fixture, ownedRecord(ProtectionMode::Normal, ProtectionPhase::OnlineProtected));
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "normal stop fixture init failed");
        startFreshLiveNormal(fixture);
        const auto stopped = fixture.coordinator.stopForService(false);
        expect(stopped.record.phase == ProtectionPhase::IdleOpen, "normal service stop did not open after cleanup");
        expect(fixture.native.stops == 1 && fixture.native.releases == 1, "normal service stop did not run cleanup and guard release");
        expect(fixture.native.stopReasons == std::vector<ProtectionReleaseReason>{ProtectionReleaseReason::ServiceStop} &&
                fixture.native.releaseReasons == std::vector<ProtectionReleaseReason>{ProtectionReleaseReason::ServiceStop},
            "normal service stop did not use ServiceStop release reason");
    }
    {
        Fixture fixture;
        seed(fixture, ownedRecord(ProtectionMode::Strict, ProtectionPhase::DisconnectedProtected));
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "strict stop fixture init failed");
        const auto phaseBeforeStop = fixture.coordinator.snapshot().record.phase;
        const auto stopped = fixture.coordinator.stopForService(false);
        expect(stopped.record.phase == phaseBeforeStop, "strict service stop changed protection state");
        expect(fixture.native.stops == 0 && fixture.native.releases == 0, "strict service stop released native guard");
    }
    {
        Fixture fixture;
        seed(fixture, ownedRecord(ProtectionMode::Normal, ProtectionPhase::OnlineProtected));
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "shutdown stop fixture init failed");
        startFreshLiveNormal(fixture);
        const auto stopped = fixture.coordinator.stopForService(true);
        expect(stopped.record.phase == ProtectionPhase::IdleOpen, "Normal shutdown retained its WFP block");
        expect(fixture.native.stops == 1 && fixture.native.releases == 1, "Normal shutdown skipped cleanup and owned guard release");
    }
}

void selectiveOnlineProtectionStatusRoundTripsWithNoBlocking()
{
    Fixture fixture(ProtectionMode::NoBlocking);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "selective status fixture init failed");
    startFreshLiveNormal(fixture);
    fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen,
        .legacyV1Journal = true, .selectiveGuard = true};
    const auto readStatus = [&](const bool includeConnectAuthority) {
        LocalAgentWireRequest request;
        request.command = LocalAgentCommand::ProtectionStatus;
        request.context = context("b63bdc0e-0f1c-47f4-8f58-be9ef3acf88b", "");
        request.includeConnectAuthority = includeConnectAuthority;
        const auto result = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); });
        return decodeLocalAgentResponse(encodeLocalAgentResponse(result));
    };
    const auto expectOpen = [&](const auto& response) {
        expect(response.decoded() && response.value->protection,
            "selective NoBlocking status did not round-trip through the response codec");
        expect(response.value->protection->phase == ProtectionPhase::OnlineProtected &&
            response.value->protection->error == ProtectionError::None &&
            response.value->protection->observed == ProtectionObservation::Open,
            "selective filters changed the NoBlocking global state");
    };
    expectOpen(readStatus(false));
    expect(fixture.coordinator.snapshot().observation.selectiveGuard,
        "public status discarded the native selective observation used for cleanup proof");

    std::promise<void> entered, retire;
    const auto retirement = retire.get_future().share();
    auto held = std::async(std::launch::async, [&] {
        fixture.coordinator.runSerializedNative([&] { entered.set_value(); retirement.wait(); });
    });
    const bool locked = entered.get_future().wait_for(2s) == std::future_status::ready;
    auto reading = std::async(std::launch::async, [&] { return readStatus(true); });
    const bool bounded = reading.wait_for(2s) == std::future_status::ready;
    retire.set_value();
    held.get();
    expect(locked && bounded, "selective status did not use the nonblocking snapshot while the native lane was held");
    expectOpen(reading.get());
}

void runtimeFailureRecoveryPreservesActiveDnsUntilServiceShutdown()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "DNS recovery fixture init failed");
        startFreshLiveNormal(fixture);
        unsigned disarms = 0U;
        fixture.disarmConnectionDns = [&] { ++disarms; return true; };
        const auto before = fixture.coordinator.snapshot().record;
        const auto recovered = fixture.coordinator.recoverAfterRuntimeFailure();
        expect(recovered.record.phase == ProtectionPhase::OnlineProtected && recovered.record.generation == before.generation &&
            disarms == 0U && fixture.native.stops == 0 && fixture.native.releases == 0,
            "request recovery interrupted DNS or tore down a retained active connection");
        (void)fixture.coordinator.stopForService(false);
        expect(disarms > 0U, "actual service stop did not disarm the resolver");
    }

    Fixture idle;
    expect(idle.coordinator.initialize().error == ProtectionError::None, "idle runtime recovery fixture init failed");
    resetNativeEffects(idle);
    unsigned disarms = 0U;
    idle.disarmConnectionDns = [&] { ++disarms; return true; };
    const auto recovered = idle.coordinator.recoverAfterRuntimeFailure();
    expect(recovered.record.phase == ProtectionPhase::IdleOpen && disarms == 1U && idle.native.releases == 1,
        "runtime recovery skipped otherwise eligible idle cleanup");
}

void strictLegacyReleaseProtectionDeniedButTypedOwnerReleaseAllowed()
{
    Fixture fixture;
    seed(fixture, ownedRecord(ProtectionMode::Strict, ProtectionPhase::DisconnectedProtected));
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "strict release fixture init failed");
    LocalAgentWireRequest legacy;
    legacy.command = LocalAgentCommand::ReleaseProtection;
    legacy.context = context("legacy-strict-release", "legacy-strict-release-key");
    auto denied = fixture.coordinator.handle(actor(), legacy, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(denied.session && denied.session->sessionError == LocalAgentSessionError::RecoveryRequired, "strict legacy ReleaseProtection was not denied");
    expect(fixture.native.stops == 0 && fixture.native.releases == 0, "denied strict legacy release reached native effects");

    LocalAgentWireRequest typed;
    typed.command = LocalAgentCommand::ReleaseOwnedProtection;
    typed.context = context("typed-strict-release", "typed-strict-release-key");
    typed.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    bool sawPermit = false;
    fixture.native.onRelease = [&](ProtectionReleaseReason reason, Generation gen) {
        sawPermit = fixture.coordinator.allowsNativeRelease(reason, gen);
    };
    auto accepted = fixture.coordinator.handle(actor(), typed, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(ownerStopAccepted(accepted), "typed strict owner release was not accepted");
    (void)fixture.coordinator.tick();
    expect(fixture.native.stops == 1 && fixture.native.releases == 1, "typed strict owner release did not run cleanup and release");
    expect(fixture.native.releaseReasons == std::vector<ProtectionReleaseReason>{ProtectionReleaseReason::ExplicitOwnerRelease},
        "typed strict owner release did not use explicit owner reason");
    expect(sawPermit, "typed strict native release callback did not see permit");
}

void unmanagedAwgCleanupOpensOnlyOwnedPolicyAndRetainsRealCleanupRefusals()
{
    {
        Fixture fixture;
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "unmanaged clean fixture init failed");
        fixture.native.available = false;
        fixture.native.unmanagedAvailable = true;
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("unmanaged-connect", "unmanaged-connect-key");
        connect.sessionSelection = unmanagedAwgSelection();
        int legacyCalls = 0;
        auto connected = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
            ++legacyCalls;
            return legacySession();
        });
        expect(connected.session && connected.session->succeeded() && legacyCalls == 1, "unmanaged AWG connect did not delegate to legacy");
        expect(fixture.native.unmanagedChecks == 1 && fixture.native.lastUnmanagedCandidate == "awg-unmanaged", "unmanaged AWG eligibility did not bind selected candidate");
        expect(fixture.coordinator.snapshot().record.legacyUnmanagedSession, "unmanaged AWG marker was not persisted");

        LocalAgentWireRequest release;
        release.command = LocalAgentCommand::ReleaseProtection;
        release.context = context("unmanaged-release", "unmanaged-release-key");
        auto released = fixture.coordinator.handle(actor(), release, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(released.session && released.session->succeeded(), "unmanaged AWG release did not succeed after clean proof");
        (void)fixture.coordinator.tick();
        const auto snapshot = fixture.coordinator.snapshot();
        expect(snapshot.record.phase == ProtectionPhase::IdleOpen && !snapshot.record.legacyUnmanagedSession,
            "unmanaged AWG cleanup did not clear marker into IdleOpen");
        expect(fixture.native.stops == 1 && fixture.native.releases == 0, "unmanaged AWG cleanup released an agent-owned guard");
    }
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::NoBlocking}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "unmanaged owned-guard fixture init failed");
        fixture.native.available = false;
        fixture.native.unmanagedAvailable = true;
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("unmanaged-connect-unsafe", "unmanaged-connect-unsafe-key");
        connect.sessionSelection = unmanagedAwgSelection();
        (void)fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded, .nativeOwnedGuard = true};
        bool ownPolicyOpenedBeforeCleanup = false;
        fixture.native.onStop = [&](ProtectionReleaseReason reason, Generation expected) {
            ownPolicyOpenedBeforeCleanup = fixture.native.configuredMode == ProtectionMode::NoBlocking &&
                fixture.native.observation.state == WindowsProtectionObservedState::CleanOpen &&
                fixture.coordinator.allowsNativeRelease(reason, expected);
        };
        LocalAgentWireRequest release;
        release.command = LocalAgentCommand::ReleaseProtection;
        release.context = context("unmanaged-release-unsafe", "unmanaged-release-unsafe-key");
        auto released = fixture.coordinator.handle(actor(), release, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        (void)fixture.coordinator.tick();
        expect(released.session && released.session->succeeded() && ownPolicyOpenedBeforeCleanup,
            "explicit non-Strict unmanaged cleanup retained an owned block or refused its proven early opening");
        expect(fixture.native.stops == 1 && fixture.native.releases == 0 && fixture.native.arms == 0,
            "unmanaged owned-block cleanup entered managed guard release or rearmed protection");
        expect(fixture.coordinator.snapshot().record.phase == ProtectionPhase::IdleOpen &&
            !fixture.coordinator.snapshot().record.legacyUnmanagedSession,
            "unmanaged own-block cleanup did not publish its proven disconnected release");
    }
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::NoBlocking}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "unmanaged cleanup-debt fixture init failed");
        fixture.native.available = false;
        fixture.native.unmanagedAvailable = true;
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("unmanaged-debt-connect", "unmanaged-debt-connect-key");
        connect.sessionSelection = unmanagedAwgSelection();
        (void)fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        fixture.native.stopError = ProtectionError::CleanupRequired;
        fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
            .nativeOwnedGuard = true, .foreignGuard = true};
        LocalAgentWireRequest release;
        release.command = LocalAgentCommand::ReleaseProtection;
        release.context = context("unmanaged-debt-release", "unmanaged-debt-release-key");
        const auto denied = fixture.coordinator.handle(actor(), release, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); });
        (void)fixture.coordinator.tick();
        expect(denied.session && denied.session->sessionError == LocalAgentSessionError::CleanupFailure &&
            fixture.coordinator.snapshot().record.phase == ProtectionPhase::RecoveryProtected &&
            fixture.coordinator.snapshot().record.legacyUnmanagedSession,
            "real unmanaged engine cleanup debt was hidden by opening only the owned internet block");
        expect(fixture.native.arms == 0 && fixture.native.releases == 0 && fixture.native.failureReleases >= 1 &&
            fixture.native.observation.foreignGuard && !fixture.coordinator.releasePermit().allowed,
            "unmanaged cleanup debt rearmed protection, released foreign policy or leaked release authority");
    }
}

void recoveryDeadlineIsBoundedToOriginalStartupWindow()
{
    Fixture fixture;
    auto record = ownedRecord(ProtectionMode::Normal, ProtectionPhase::RecoveryProtected);
    record.recoveryDeadlineElapsedMs.reset();
    record.resumeSelection = selectionProof();
    seed(fixture, record);
    fixture.native.now = clock(50'000U);
    const auto initialized = fixture.coordinator.initialize();
    expect(initialized.record.phase == ProtectionPhase::IdleOpen && !initialized.record.recoveryDeadlineElapsedMs,
        "Normal startup retained the old recovery grace instead of opening internet");
    fixture.native.now = clock(50'000U + RecoveryAttemptMilliseconds);
    const auto expired = fixture.coordinator.tick();
    expect(expired.record.phase == ProtectionPhase::IdleOpen, "expired Normal recovery window retained its block");
    expect(fixture.native.resumes == 0 && fixture.native.releases == 1 && fixture.native.stops == 1,
        "expired Normal recovery window did not clean and release instead of resuming");
}

void repeatedExplicitStrictStopsDoNotEnterSafeModeOrRetainTheGuard()
{
    Fixture fixture;
    seed(fixture, ownedRecord(ProtectionMode::Strict, ProtectionPhase::DisconnectedProtected));
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "safe-mode fixture init failed");
    resetNativeEffects(fixture);
    fixture.native.stopError = ProtectionError::CleanupRequired;
    for (int attempt = 0; attempt < 3; ++attempt) {
        LocalAgentWireRequest typed;
        typed.command = LocalAgentCommand::ReleaseOwnedProtection;
        typed.context = context("strict-failing-release-" + std::to_string(attempt), "strict-failing-release-key-" + std::to_string(attempt));
        typed.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        auto response = fixture.coordinator.handle(actor(), typed, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(ownerStopAccepted(response) &&
            response.protection->observed == ProtectionObservation::Open,
            "explicit strict Stop retained the block because optional cleanup was incomplete");
        fixture.retryNow += 15s;
        (void)fixture.coordinator.tick();
        fixture.native.now = clock(10'000U + static_cast<std::uint64_t>(attempt + 1) * 1000U);
    }
    const auto snapshot = fixture.coordinator.snapshot();
    expect(snapshot.record.phase == ProtectionPhase::IdleOpen && snapshot.record.lastError == ProtectionError::CleanupRequired &&
        snapshot.record.mode == ProtectionMode::Strict,
        "explicit strict Stop lost its separate cleanup debt or changed the selected mode");
    expect(fixture.native.stops == 3 && fixture.native.arms == 0, "repeated explicit Stop rearmed the guard");
    expect(!fixture.coordinator.allowsNativeRelease(ProtectionReleaseReason::ExplicitOwnerRelease), "safe-mode failure left native release permit published");
}

void weakResumeProofDoesNotAdvertisePauseCapability()
{
    Fixture fixture;
    auto record = ownedRecord(ProtectionMode::Normal, ProtectionPhase::OnlineProtected);
    auto weak = selectionProof(false);
    weak.stagedSelectionPresent = true;
    weak.stagedSelectionDigest = digest(60U);
    weak.profileValidityAnchorPresent = false;
    weak.originalValidityProofPreserved = false;
    weak.lanRequested = true;
    weak.lanSelectionPresent = false;
    record.resumeSelection.reset();
    fixture.native.proof = weak;
    fixture.native.lanRestoreProofMissing = true;
    seed(fixture, record);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "init failed");
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::ProtectionStatus;
    request.context = {.requestId = "status"};
    const auto response = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(response.protection && !response.protection->capabilities.normalPause, "weak resume proof advertised pause capability");
    expect(response.protection->lanRestoreRequired, "weak LAN proof did not advertise restore-required status");
}

void tickUsesStoredOwnerWithoutGuiActorAndBlocksOnUntrustedClock()
{
    Fixture fixture;
    auto record = ownedRecord(ProtectionMode::Normal, ProtectionPhase::PausedOpen);
    record.pause = PauseLease{PauseDurationShortSeconds, clock(10'000U), 310'000U, selectionProof()};
    record.resumeSelection = selectionProof();
    seed(fixture, record);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "init failed");
    fixture.native.now = clock(320'000U, 9U, true);
    const auto tick = fixture.coordinator.tick();
    expect(tick.record.phase == ProtectionPhase::IdleOpen, "Normal pause with a stale boot clock retained its block");
    expect(fixture.native.arms == 0 && fixture.native.stops == 1 && fixture.native.releases == 1,
        "Normal stale-clock pause did not release without a GUI actor");
}

void nativeFailureRetainsRecoveryAndDoesNotCallLegacy()
{
    Fixture fixture;
    seed(fixture, ownedRecord());
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "init failed");
    startFreshLiveNormal(fixture);
    fixture.native.stopError = ProtectionError::CleanupRequired;
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::ReleaseProtection;
    request.context = context("release-fault", "release-fault-key");
    int legacyCalls = 0;
    auto response = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [&] { ++legacyCalls; return legacySession(); });
    expect(response.session && response.session->succeeded(), "optional cleanup failure rejected explicit Stop");
    (void)fixture.coordinator.tick();
    expect(legacyCalls == 0, "legacy release ran after failed native cleanup proof");
    expect(fixture.coordinator.snapshot().record.phase == ProtectionPhase::IdleOpen &&
        fixture.coordinator.snapshot().record.lastError == ProtectionError::CleanupRequired,
        "explicit Stop did not retain optional cleanup debt separately from the open network");
}

void scopedPrivateStageAndIdentityDoNotMutateMachineOwner()
{
    Fixture fixture;
    seed(fixture, ownedRecord());
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "init failed");
    startFreshLiveNormal(fixture);
    fixture.native.userScopes = true;
    const auto before = fixture.coordinator.snapshot().record;
    const auto priorArms=fixture.native.arms, priorStops=fixture.native.stops, priorReleases=fixture.native.releases;
    const auto b = actor(31U, 99U, 21U);

    LocalAgentWireRequest stage;
    stage.context = context("scope-stage", "scope-stage-key");
    stage.stageProfile = StageProfileRequest{.profileId = "p", .deviceId = "d", .manifestVersion = 1U};
    int stageLegacy = 0;
    for (const auto command : {LocalAgentCommand::StageProfile, LocalAgentCommand::StageLocalKeys}) {
        stage.command = command;
        const auto stageResponse = fixture.coordinator.handle(b, stage, generation(999U), [&] {
            ++stageLegacy;
            return LocalAgentWireResponse{.requestId = stage.context.requestId, .error = LocalAgentError::None};
        });
        expect(stageResponse.error == LocalAgentError::None, "scoped stage did not route to private legacy handler");
    }
    expect(stageLegacy == 2, "managed/local staging bypassed private legacy handler");

    LocalAgentWireRequest identity;
    identity.command = LocalAgentCommand::EncryptionIdentity;
    identity.context = context("scope-identity", "scope-identity-key");
    int identityLegacy = 0;
    auto identityResponse = fixture.coordinator.handle(b, identity, generation(998U), [&] {
        ++identityLegacy;
        return LocalAgentWireResponse{.requestId = identity.context.requestId, .error = LocalAgentError::None};
    });
    expect(identityResponse.error == LocalAgentError::None && identityLegacy == 1,
           "scoped encryption identity did not route to private legacy handler");

    const auto after = fixture.coordinator.snapshot().record;
    expect(after.owner == before.owner && after.generation == before.generation && after.phase == before.phase,
           "private scoped stage or identity mutated machine owner state");
    expect(fixture.native.prepareScopeCalls == 0 && fixture.native.arms == priorArms && fixture.native.stops == priorStops &&
               fixture.native.releases == priorReleases,
           "private scoped read/stage reached machine mutation hooks");
}

void typedOffRecoveryRefusesBeforeNewConnectEffectsAndChecksCurrentActorGeneration()
{
    Fixture fixture(ProtectionMode::NoBlocking);
    auto idle = ownedRecord(ProtectionMode::NoBlocking, ProtectionPhase::IdleOpen);
    idle.resumeSelection.reset();
    seed(fixture, idle);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "typed Off fixture init failed");
    fixture.native.userScopes = true;
    unsigned checks = 0U;
    fixture.validateConnectionSplitPolicy = [&](const AuthenticatedDiagnosticActor& caller, const SplitTunnelPolicy& policy) {
        ++checks;
        expect(caller.principalKey() == idle.owner.principalDigest && policy == SplitTunnelPolicy{},
            "typed Off probe lost current actor or canonical no-intent policy");
        return LocalAgentError::SplitPolicyRecoveryRequired;
    };
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("typed-off-connect", "typed-off-connect-key");
    connect.sessionSelection = sessionSelection();
    const auto captured = fixture.coordinator.captureGeneration();
    const auto before = fixture.coordinator.snapshot().record;
    const auto writes = fixture.io.writes.size();
    const auto begins = fixture.native.beginProtectionCalls;
    const auto arms = fixture.native.arms;
    unsigned dispatched = 0U;
    const auto dispatch = [&] { ++dispatched; return legacySession(); };
    const auto refused = fixture.coordinator.handle(actor(), connect, captured, dispatch);
    expect(refused.error == LocalAgentError::SplitPolicyRecoveryRequired && checks == 1U && dispatched == 0U &&
        fixture.io.writes.size() == writes && fixture.native.beginProtectionCalls == begins &&
        fixture.native.arms == arms && fixture.native.prepareScopeCalls == 0 &&
        digestJournalRecord(fixture.coordinator.snapshot().record) == digestJournalRecord(before),
        "typed Off recovery created ConnectIntent, bound scope, armed guard or dispatched engine");
    auto stale = captured; --stale.value;
    const auto staleRefused = fixture.coordinator.handle(actor(), connect, stale, dispatch);
    expect(staleRefused.protection && staleRefused.protection->error == ProtectionError::StaleGeneration &&
        checks == 1U && dispatched == 0U, "stale generation obtained a typed policy recovery probe");
    const auto dead = std::make_shared<Lifetime>(); dead->alive_ = false;
    const auto deadRefused = fixture.coordinator.handle(actor(30U, 10U, 20U, dead), connect, captured, dispatch);
    const bool actorRefused = deadRefused.error != LocalAgentError::None ||
        (deadRefused.protection && deadRefused.protection->error != ProtectionError::None) ||
        (deadRefused.session && deadRefused.session->sessionError != LocalAgentSessionError::None);
    expect(actorRefused && checks == 1U && dispatched == 0U,
        "dead actor obtained a typed policy recovery probe");
}

void scopedAdmissionDeniesBeforeLegacyOrBinding()
{
    {
        Fixture fixture;
        seed(fixture, ownedRecord());
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "init failed");
    startFreshLiveNormal(fixture);
        const auto priorArms=fixture.native.arms;
        fixture.native.userScopes = true;
        fixture.native.onAdmit = [](const AuthenticatedDiagnosticActor& candidate, const LocalAgentWireRequest&,
                                      const JournalRecord& record, const Generation&) {
            return candidate.principalKey() == record.owner.principalDigest ? ProtectionError::None : ProtectionError::MachineBusy;
        };
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("busy-connect", "busy-connect-key");
        connect.sessionSelection = sessionSelection();
        int legacyCalls = 0;
        auto denied = fixture.coordinator.handle(actor(31U, 99U, 20U), connect, fixture.coordinator.captureGeneration(), [&] {
            ++legacyCalls;
            return legacySession();
        });
        expect(denied.protection && denied.protection->error == ProtectionError::MachineBusy,
               "B mutation admission was not denied as machine busy");
        expect(legacyCalls == 0 && fixture.native.prepareScopeCalls == 0 && fixture.native.arms == priorArms,
               "machine-busy admission reached binding, native, or legacy");
    }
    {
        Fixture fixture;
        seed(fixture, ownedRecord());
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "init failed");
    startFreshLiveNormal(fixture);
        const auto priorArms=fixture.native.arms;
        fixture.native.userScopes = true;
        const auto beforeAdmission = fixture.coordinator.snapshot().record;
        const auto writesBeforeAdmission = fixture.io.writes.size();
        unsigned policyReads = 0U;
        ProtectionError policyResult = ProtectionError::None;
        fixture.native.onAdmit = [&](const AuthenticatedDiagnosticActor& candidate, const LocalAgentWireRequest& request,
                                      const JournalRecord&, const Generation&) {
            if (request.command == LocalAgentCommand::ProtectionStatus) ++policyReads;
            policyResult = candidate.authorizationEpoch() == 9U ? ProtectionError::None : ProtectionError::StaleGeneration;
            return policyResult;
        };
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("stale-epoch-connect", "stale-epoch-key");
        connect.sessionSelection = sessionSelection();
        int legacyCalls = 0;
        auto denied = fixture.coordinator.handle(actor(30U, 10U, 20U, std::make_shared<Lifetime>(), 8U),
            connect, fixture.coordinator.captureGeneration(), [&] {
                ++legacyCalls;
                return legacySession();
            });
        expect(policyReads == 1U && policyResult == ProtectionError::StaleGeneration &&
            denied.error == LocalAgentError::None && denied.session && denied.session->error == LocalAgentError::Rejected &&
            denied.session->sessionError == LocalAgentSessionError::SelectionMismatch && !denied.session->succeeded(),
            "stale actor epoch was not denied by read-only policy admission before metadata retry");
        const auto afterAdmission = fixture.coordinator.snapshot().record;
        expect(legacyCalls == 0 && fixture.native.prepareScopeCalls == 0 && fixture.native.arms == priorArms &&
            fixture.native.beginReattachCalls == 0 && fixture.native.completeReattachCalls == 0 &&
            fixture.io.writes.size() == writesBeforeAdmission && afterAdmission.owner == beforeAdmission.owner &&
            afterAdmission.generation == beforeAdmission.generation,
            "stale epoch admission reached Reattach, binding, native, journal, or legacy");
    }
}

void reattachReceiptBeginPrecedesOwnerChangeAndCompletionPrecedesResponse()
{
    Fixture fixture;
    seed(fixture, ownedRecord());
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "init failed");
    startFreshLiveNormal(fixture);
    const auto old = fixture.coordinator.snapshot().record;
    const auto newActor = actor(31U, 10U, 21U);
    bool beginSawOld = false;
    bool completeSawNew = false;
    fixture.native.onBeginReattach = [&](const AuthenticatedDiagnosticActor&, const JournalRecord& record) {
        beginSawOld = record.owner == old.owner && record.generation == old.generation;
        return true;
    };
    fixture.native.onCompleteReattach = [&](const JournalRecord& record) {
        completeSawNew = beginSawOld && record.owner.principalDigest == old.owner.principalDigest &&
            record.owner.logonDigest == newActor.logonKey() && record.generation.value == old.generation.value + 1U;
        return true;
    };
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::ReattachProtectionOwner;
    request.context = context("reattach-ok", "reattach-ok-key");
    request.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    auto response = fixture.coordinator.handle(newActor, request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(response.protection && response.protection->error == ProtectionError::None, "reattach was not accepted");
    expect(beginSawOld && completeSawNew && fixture.native.beginReattachCalls == 1 && fixture.native.completeReattachCalls == 1,
           "reattach receipt begin/complete ordering was not enforced");
    const auto after = fixture.coordinator.snapshot().record;
    expect(after.owner.logonDigest == newActor.logonKey() && after.generation.value == old.generation.value + 1U,
           "reattach response returned before durable owner generation advanced");
}

void reattachReceiptBeginAndCompleteFaultsFailClosed()
{
    {
        Fixture fixture;
        seed(fixture, ownedRecord());
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "begin fault init failed");
    startFreshLiveNormal(fixture);
        fixture.native.beginReattachOk = false;
        const auto old = fixture.coordinator.snapshot().record;
        LocalAgentWireRequest request;
        request.command = LocalAgentCommand::ReattachProtectionOwner;
        request.context = context("reattach-begin-fault", "reattach-begin-key");
        request.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        auto denied = fixture.coordinator.handle(actor(31U, 10U, 21U), request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(denied.protection && denied.protection->error == ProtectionError::RecoveryRequired,
               "begin reattach fault did not fail closed");
        expect(fixture.native.beginReattachCalls == 1 && fixture.native.completeReattachCalls == 0,
               "begin reattach fault still completed receipt");
        expect(fixture.coordinator.snapshot().record.owner == old.owner &&
                   fixture.coordinator.snapshot().record.generation == old.generation,
               "begin reattach fault mutated main owner");
    }
    {
        Fixture fixture;
        seed(fixture, ownedRecord());
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "complete fault init failed");
    startFreshLiveNormal(fixture);
        fixture.native.completeReattachOk = false;
        const auto old = fixture.coordinator.snapshot().record;
        LocalAgentWireRequest request;
        request.command = LocalAgentCommand::ReattachProtectionOwner;
        request.context = context("reattach-complete-fault", "reattach-complete-key");
        request.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        auto denied = fixture.coordinator.handle(actor(31U, 10U, 21U), request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(denied.protection && denied.protection->error == ProtectionError::RecoveryRequired,
               "complete reattach fault did not fail closed");
        expect(fixture.native.beginReattachCalls == 1 && fixture.native.completeReattachCalls == 1,
               "complete reattach fault did not execute exact begin/complete pair");
        expect(fixture.coordinator.snapshot().record.generation.value == old.generation.value + 1U,
               "complete reattach fault lost the already-persisted main owner change");
    }
}

void unresolvedReattachReceiptStartupAndTickKeepOldGeneration()
{
    Fixture fixture;
    auto record = ownedRecord(ProtectionMode::Normal, ProtectionPhase::OnlineProtected);
    seed(fixture, record);
    fixture.native.validateReattachOk = false;
    fixture.native.reattachRetryIntent = true;
    fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
        .preexistingGuard = true, .nativeOwnedGuard = true, .selectiveGuard = true};
    const auto initialized = fixture.coordinator.initialize();
    expect(initialized.error == ProtectionError::RecoveryRequired, "unresolved reattach receipt did not fail startup closed");
    expect(initialized.record.generation == record.generation, "startup unresolved receipt advanced generation");
    expect(fixture.native.arms == 0 && fixture.native.stops == 0 && fixture.native.releases == 0 &&
        fixture.native.failureReleases == 0 && fixture.native.observation.nativeOwnedGuard && fixture.native.observation.selectiveGuard,
        "authenticated unapplied same-SID receipt released B/Q or advanced native authority before metadata retry");
    const auto ticked = fixture.coordinator.tick();
    expect(ticked.record.generation == record.generation, "tick advanced generation for unresolved reattach receipt");
    expect(ticked.record.recoveryDeadlineElapsedMs == 55'000U && fixture.native.observation.nativeOwnedGuard &&
        fixture.native.observation.selectiveGuard, "authenticated RetryIntent discarded or replenished the original Normal budget");
}

JournalRecord retiredOwnerIdleRecord()
{
    JournalRecord record;
    record.phase = ProtectionPhase::IdleOpen;
    record.mode = ProtectionMode::Normal;
    record.generation = generation(8U);
    record.generationFloor = 7U;
    record.capabilities = capabilities();
    record.clockAnchor = clock(10'000U);
    return record;
}

void retiredOwnerIdleHandoffBindingFailurePreventsAcquire()
{
    Fixture fixture;
    seed(fixture, retiredOwnerIdleRecord());
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "retired owner init failed");
    fixture.native.userScopes = true;
    fixture.native.prepareScopeError = ProtectionError::RecoveryRequired;
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::ConnectSession;
    request.context = context("retired-bind-fail", "retired-bind-key");
    request.sessionSelection = sessionSelection();
    int legacyCalls = 0;
    const auto captured = fixture.coordinator.captureGeneration();
    auto denied = fixture.coordinator.handle(actor(31U, 99U, 21U), request, captured, [&] {
        ++legacyCalls;
        return legacySession();
    });
    expect(denied.protection && denied.protection->error == ProtectionError::RecoveryRequired,
           "retired owner binding failure did not fail closed");
    const auto after = fixture.coordinator.snapshot().record;
    expect(after.owner == PrincipalIdentity{} && after.generation == captured, "binding failure acquired or advanced owner");
    expect(legacyCalls == 0 && fixture.native.prepareScopeCalls == 1 && fixture.native.arms == 0,
           "binding failure reached legacy, native arm, or skipped binding");
}

void staleCapturedGenerationCannotBindScope()
{
    Fixture fixture;
    seed(fixture, retiredOwnerIdleRecord());
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "stale capture init failed");
    fixture.native.userScopes = true;
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::ConnectSession;
    request.context = context("stale-bind", "stale-bind-key");
    request.sessionSelection = sessionSelection();
    auto stale = fixture.coordinator.captureGeneration();
    ++stale.value;
    int legacyCalls = 0;
    auto denied = fixture.coordinator.handle(actor(31U, 99U, 21U), request, stale, [&] {
        ++legacyCalls;
        return legacySession();
    });
    expect(denied.protection && denied.protection->error == ProtectionError::StaleGeneration,
           "stale captured generation was allowed to bind scope");
    expect(legacyCalls == 0 && fixture.native.prepareScopeCalls == 0 && fixture.coordinator.snapshot().record.generation.value == 8U,
           "stale captured generation reached binding, legacy, or advanced generation");
}

void cleanOwnedPreviousBootReadsAndConnectsAfterSameSidRelogon()
{
    constexpr std::string_view sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    const WindowsClientUserPolicy policy{.allowedSids = {std::string(sid)}, .knownSids = {std::string(sid)},
        .legacySid = std::string(sid), .epoch = 9U};
    const auto caller = DiagnosticActorTestFixture::forSid(sid, std::make_shared<Lifetime>());
    Fixture fixture; fixture.native.userScopes = true; fixture.native.cleanHandoffProof = true;
    auto previous = ownedRecord(ProtectionMode::Normal, ProtectionPhase::IdleOpen);
    previous.owner.principalDigest = caller.principalKey(); // Same user, different old logon.
    previous.recoveryDeadlineElapsedMs = 100'000U;
    fixture.native.now = clock(500U, 9U);
    seed(fixture, previous);
    fixture.native.onAdmit = [&](const AuthenticatedDiagnosticActor& observed,
        const LocalAgentWireRequest& request, const JournalRecord& record, const Generation& captured) {
        const auto admission = admitWindowsUserCommand(policy, sid, observed, record,
            windowsUserCommandForAgentCommand(request.command), captured.value,
            fixture.native.observation.state == WindowsProtectionObservedState::CleanOpen, fixture.native.cleanHandoffProof);
        return admission == WindowsUserAdmission::Allowed ? ProtectionError::None : ProtectionError::Unauthorized;
    };
    const auto initialized = fixture.coordinator.initialize();
    expect(initialized.error == ProtectionError::None && initialized.record.owner == previous.owner &&
        initialized.record.clockAnchor.bootIdDigest == fixture.native.now.bootIdDigest &&
        !initialized.record.resumeSelection && !initialized.record.recoveryDeadlineElapsedMs &&
        initialized.record.generation == previous.generation && initialized.record.generationFloor == previous.generationFloor,
        "clean owned previous boot did not discard only its obsolete clock/resume lease");
    LocalAgentWireRequest request; request.command = LocalAgentCommand::SessionStatus;
    request.context = context("relogon-read");
    const auto writesBefore = fixture.io.writes.size();
    int reads = 0;
    const auto status = fixture.coordinator.handle(caller, request, fixture.coordinator.captureGeneration(), [&] {
        ++reads; auto response = legacySession(); response.session->state = LocalAgentConnectionState::Disconnected; return response;
    });
    expect(status.session && status.session->succeeded() && reads == 0 && fixture.io.writes.size() == writesBefore &&
        fixture.native.beginReattachCalls == 0 && fixture.native.arms == 0,
        "same SID clean status required a mutation or an explicit Settings recovery action");
    request.command = LocalAgentCommand::ConnectSession; request.context = context("relogon-connect", "relogon-connect-key");
    request.sessionSelection = sessionSelection();
    int connects = 0;
    const auto connected = fixture.coordinator.handle(caller, request, fixture.coordinator.captureGeneration(), [&] {
        ++connects; return legacySession();
    });
    const auto final = fixture.coordinator.snapshot();
    expect(connected.session && connected.session->succeeded() && connects == 1 &&
        fixture.native.beginReattachCalls == 1 && fixture.native.completeReattachCalls == 1 &&
        final.record.owner.logonDigest == caller.logonKey() && final.record.generation.value > previous.generation.value &&
        final.record.generationFloor >= previous.generationFloor && fixture.native.arms == 1,
        "same SID connect did not complete the durable relogon receipt before arming the fresh tunnel");
}

void normalFailuresReleaseOnlyOwnedGuardAndNeverRearm()
{
    for (const bool diskFailure : {false, true}) {
        Fixture fixture;
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "terminal failure fixture init failed");
        const auto original = fixture.coordinator.snapshot();
        const auto originalBytes = fixture.io.files;
        const auto configurations = fixture.native.configuredModes.size();
        if (diskFailure) fixture.io.writeFaults.push_back(WindowsProtectionStateFileIoError::StorageFailure);
        else fixture.native.stopError = ProtectionError::CleanupRequired;
        LocalAgentWireRequest request; request.command = LocalAgentCommand::ConnectSession;
        request.context = context("terminal-connect", "terminal-connect-key"); request.sessionSelection = sessionSelection();
        unsigned legacyCalls = 0U;
        const auto response = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(),
            [&] { ++legacyCalls; return legacySession(LocalAgentError::Rejected); });
        const auto pending = fixture.coordinator.snapshot();
        if (diskFailure) {
            expect(response.session && !response.session->succeeded() && legacyCalls == 0U &&
                pending.record.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(pending.record) &&
                !pending.record.recoveryDeadlineElapsedMs && digestJournalRecord(pending.record) == digestJournalRecord(original.record) &&
                pending.stamp == original.stamp && fixture.io.files == originalBytes && fixture.native.arms == 0 &&
                fixture.native.beginProtectionCalls == 0 && fixture.native.stops == 0 && fixture.native.releases == 0 &&
                fixture.native.failureReleases == 0 && fixture.native.configuredModes.size() == configurations,
                "failed first Prepared Floor write admitted a Normal request or changed canonical Idle/native authority");
            fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
                .peerRxObserved = true, .peerRxRequired = true};
            request.context = context("terminal-after-unpublished-fresh-start", "terminal-after-unpublished-fresh-start-key");
            const auto cleanStart = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [&] {
                ++legacyCalls; return legacySession();
            });
            expect(cleanStart.session && cleanStart.session->succeeded() && legacyCalls == 1U &&
                fixture.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
                "a newly issued clean Start remained blocked after refusing an unpublished Normal intent");
            continue;
        }
        expect((response.error != LocalAgentError::None || (response.session && !response.session->succeeded())) &&
            retainsReconnectProtection(pending.record) && pending.record.recoveryDeadlineElapsedMs == 55'000U &&
            fixture.native.releases == 0 && fixture.native.failureReleases == 0,
            "failed Normal Start hid its failure or revoked the original requested window");
        const auto arms = fixture.native.arms;
        fixture.retryNow += 45s; fixture.native.now.bootElapsedMs += 45'000U;
        const auto terminal = fixture.coordinator.tick();
        expect(terminal.record.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(terminal.record) &&
            fixture.native.arms == arms && fixture.native.failureReleases >= 1 &&
            fixture.native.observation.state == WindowsProtectionObservedState::CleanOpen,
            "expired Normal failure retained its block, rearmed or failed exact-owned release");
        expect(!fixture.coordinator.allowsNativeRelease(ProtectionReleaseReason::FailedConnectTerminal),
            "terminal recovery leaked a reusable native release permit");
        expect(!fixture.native.configuredModes.empty() && std::all_of(fixture.native.configuredModes.begin(),
            fixture.native.configuredModes.end(), [](const auto mode) { return mode != ProtectionMode::Strict; }) &&
            fixture.coordinator.snapshot().record.mode == ProtectionMode::Normal,
            "terminal cleanup changed the durable Normal choice or configured persistent Strict protection");
    }
}

void sameSidActiveRelogonCanStopWithoutExtendingItsOldLease()
{
    constexpr std::string_view sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    const auto caller = DiagnosticActorTestFixture::forSid(sid, std::make_shared<Lifetime>());
    Fixture fixture; fixture.native.userScopes = true;
    auto previous = ownedRecord(); previous.owner.principalDigest = caller.principalKey();
    seed(fixture, previous);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "active relogon fixture init failed");
    startFreshLiveNormal(fixture);
    const auto clockBefore = fixture.coordinator.snapshot().record.clockAnchor;
    const auto selectionBefore = fixture.coordinator.snapshot().record.resumeSelection;
    fixture.native.onCompleteReattach = [&](const JournalRecord& record) {
        return record.clockAnchor.bootIdDigest == clockBefore.bootIdDigest &&
            record.clockAnchor.bootElapsedMs == clockBefore.bootElapsedMs && record.resumeSelection == selectionBefore;
    };
    LocalAgentWireRequest request; request.command = LocalAgentCommand::SessionStatus; request.context = context("active-relogon-status");
    const auto writesBefore = fixture.io.writes.size();
    const auto status = fixture.coordinator.handle(caller, request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(status.session && status.session->succeeded() && fixture.io.writes.size() == writesBefore,
        "active same SID status failed or modified the old owner");
    request.command = LocalAgentCommand::ReleaseProtection; request.context = context("active-relogon-stop", "active-relogon-stop-key");
    const auto stopped = fixture.coordinator.handle(caller, request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    (void)fixture.coordinator.tick();
    expect(stopped.session && stopped.session->succeeded() && fixture.native.beginReattachCalls == 1 &&
        fixture.native.completeReattachCalls == 1 && fixture.native.stops == 1 && fixture.native.releases == 1 &&
        fixture.coordinator.snapshot().record.phase == ProtectionPhase::IdleOpen,
        "same SID's explicit Stop required a separate settings repair after relogon");
}

void legacyDefaultIsMigratedAfterDigestValidationAndStrictChoiceIsPreserved()
{
    for (const auto previousMode : {ProtectionMode::Normal, ProtectionMode::Strict}) {
        Fixture fixture(ProtectionMode::NoBlocking);
        auto previous = ownedRecord(previousMode);
        previous.schema = LegacyProtectionJournalSchema; previous.modeExplicitlyChosen = false;
        seed(fixture, previous);
        fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
            .preexistingGuard = true, .nativeOwnedGuard = true};
        const auto result = fixture.coordinator.initialize();
        const auto durable = fixture.store.load();
        expect(result.error == ProtectionError::None && durable.loaded() &&
            result.record.schema == ProtectionJournalSchema && result.record.generationFloor >= previous.generationFloor,
            "authenticated legacy mode migration did not persist without lowering its floor");
        if (previousMode == ProtectionMode::Normal) {
            expect(result.record.mode == ProtectionMode::NoBlocking && durable.record->mode == ProtectionMode::NoBlocking &&
                fixture.native.arms == 0 && fixture.native.configuredMode == ProtectionMode::NoBlocking &&
                fixture.native.observation.state == WindowsProtectionObservedState::CleanOpen &&
                !fixture.native.observation.nativeOwnedGuard && !fixture.native.observation.preexistingGuard &&
                !fixture.native.observation.selectiveGuard,
                "old implicit Normal policy was retained or rearmed during migration");
        } else {
            expect(result.record.mode == ProtectionMode::Strict && durable.record->mode == ProtectionMode::Strict &&
                fixture.native.releases == 0, "old explicit Strict choice was opened during migration");
        }
    }
}

void explicitNoBlockingOpensImmediatelyAndConnectsWithoutAnyArm()
{
    Fixture fixture;
    auto previous = ownedRecord(ProtectionMode::Strict);
    seed(fixture, previous);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "strict no-block switch fixture init failed");
    const auto armsBefore = fixture.native.arms;
    LocalAgentWireRequest mode;
    mode.command = LocalAgentCommand::SetProtectionMode; mode.context = context("disable-blocking", "disable-blocking-key");
    mode.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::NoBlocking};
    const auto result = fixture.coordinator.handle(actor(), mode, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(result.protection && result.protection->error == ProtectionError::None &&
        result.protection->mode == ProtectionMode::NoBlocking && fixture.native.configuredMode == ProtectionMode::NoBlocking &&
        fixture.native.observation.state == WindowsProtectionObservedState::CleanOpen && fixture.native.arms == armsBefore,
        "NoBlocking selection did not immediately configure open native state");
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession; connect.context = context("no-block-connect", "no-block-connect-key");
    connect.sessionSelection = sessionSelection();
    fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
    const auto connected = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(connected.session && connected.session->succeeded() && fixture.native.arms == armsBefore,
        "a connect after NoBlocking selection armed a guard");
    fixture.native.observation.legacyV1Journal = true; // active session journal is not evidence of a WFP block
    LocalAgentWireRequest status; status.command = LocalAgentCommand::ProtectionStatus; status.context = context("no-block-online-status");
    const auto observed = fixture.coordinator.handle(actor(), status, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(observed.protection && observed.protection->phase == ProtectionPhase::OnlineProtected &&
        observed.protection->observed == ProtectionObservation::Open && validProtectionSnapshot(*observed.protection),
        "a no-blocking connected session was misreported as protected or recovery-required");
}

void terminalRecoveryOpensBeforeCleanupAndScopesItsPermit()
{
    Fixture fixture;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "terminal cleanup fixture init failed");
    fixture.native.stopError = ProtectionError::CleanupRequired;
    std::vector<bool> cleanupPermits;
    bool openBeforeTerminalCleanup = false;
    fixture.native.onStop = [&](ProtectionReleaseReason reason, Generation expected) {
        const bool allowed = fixture.coordinator.allowsNativeRelease(reason, expected);
        cleanupPermits.push_back(allowed);
        if (allowed) openBeforeTerminalCleanup = fixture.native.failureReleases > 0 &&
            fixture.native.observation.state == WindowsProtectionObservedState::CleanOpen;
    };
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::ConnectSession;
    request.context = context("terminal-permit-connect", "terminal-permit-connect-key");
    request.sessionSelection = sessionSelection();
    const auto failed = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(),
        [] { return legacySession(LocalAgentError::Rejected); });
    expect((failed.error != LocalAgentError::None || (failed.session && !failed.session->succeeded())) &&
        retainsReconnectProtection(fixture.coordinator.snapshot().record) && cleanupPermits == std::vector<bool>{false},
        "failed Start revoked requested protection or granted cleanup an ambient release permit");
    const auto arms = fixture.native.arms;
    cleanupPermits.clear();
    fixture.retryNow += 45s; fixture.native.now.bootElapsedMs += 45'000U;
    (void)fixture.coordinator.tick();
    expect(cleanupPermits == std::vector<bool>{true} &&
        openBeforeTerminalCleanup, "terminal release did not open WFP before retry cleanup with its exact permit");
    expect(!fixture.coordinator.releasePermit().allowed && fixture.native.arms == arms,
        "terminal cleanup left an ambient release permit or rearmed protection");
}

void optionalCleanupDebtHasBoundedBackgroundRetriesAndExplicitRetryStillWorks()
{
    Fixture fixture(ProtectionMode::NoBlocking);
    auto oldCleanup = ownedRecord(ProtectionMode::NoBlocking, ProtectionPhase::RecoveryProtected);
    oldCleanup.resumeSelection.reset(); oldCleanup.recoveryDeadlineElapsedMs.reset();
    seed(fixture, oldCleanup);
    fixture.native.stopError = ProtectionError::CleanupRequired;
    expect(fixture.coordinator.initialize().error == ProtectionError::CleanupRequired, "bounded cleanup fixture init hid its actual debt");
    const auto initialStops = fixture.native.stops;
    expect(fixture.coordinator.snapshot().record.phase == ProtectionPhase::RecoveryProtected,
        "unproven optional cleanup was presented as clean");
    (void)fixture.coordinator.tick();
    expect(fixture.native.stops == initialStops, "cleanup retry ignored its first backoff");
    fixture.retryNow += 15s;
    (void)fixture.coordinator.tick();
    expect(fixture.native.stops == initialStops + 1, "first bounded cleanup retry was skipped");
    fixture.retryNow += 59s;
    (void)fixture.coordinator.tick();
    expect(fixture.native.stops == initialStops + 1, "cleanup retry did not back off after another failure");
    fixture.retryNow += 1s;
    (void)fixture.coordinator.tick();
    expect(fixture.native.stops == initialStops + 2, "second bounded cleanup retry was skipped");
    fixture.retryNow += 24h;
    for (int i = 0; i < 20; ++i) (void)fixture.coordinator.tick();
    expect(fixture.native.stops == initialStops + 3 && fixture.native.arms == 0 &&
        fixture.coordinator.snapshot().record.mode == ProtectionMode::NoBlocking,
        "optional cleanup retry exceeded one per minute or changed the no-blocking choice");
    fixture.native.stopError = ProtectionError::None;
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::ReleaseProtection;
    request.context = context("bounded-explicit-release", "bounded-explicit-release-key");
    const auto retried = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(),
        [] { return legacySession(); });
    (void)fixture.coordinator.tick();
    expect(retried.session && retried.session->succeeded() &&
        fixture.coordinator.snapshot().record.phase == ProtectionPhase::IdleOpen,
        "background retry exhaustion prevented an explicit successful cleanup");
}

void noBlockingChoicePersistsWithoutRebindingAnUncleanOptionalEngine()
{
    Fixture fixture;
    fixture.native.userScopes = true;
    seed(fixture, ownedRecord());
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "no-blocking debt fixture init failed");
    fixture.native.prepareScopeError = ProtectionError::CleanupRequired;
    const auto bindings = fixture.native.prepareScopeCalls;
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::SetProtectionMode;
    request.context = context("no-blocking-cleanup-debt", "no-blocking-cleanup-debt-key");
    request.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(),
        .mode = ProtectionMode::NoBlocking};
    const auto changed = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(),
        [] { return legacySession(); });
    const auto durable = fixture.store.load();
    expect(changed.protection && changed.protection->error == ProtectionError::None && durable.loaded() &&
        durable.record->mode == ProtectionMode::NoBlocking && durable.record->modeExplicitlyChosen &&
        fixture.native.prepareScopeCalls == bindings && fixture.native.configuredMode == ProtectionMode::NoBlocking,
        "optional scope cleanup blocked the durable machine-wide no-blocking choice");
}

void terminalCleanupNeverResumesAStillValidOldNormalSelection()
{
    Fixture fixture;
    auto previous = ownedRecord(ProtectionMode::Normal, ProtectionPhase::RecoveryProtected);
    previous.recoveryDeadlineElapsedMs = 120'000U;
    seed(fixture, previous);
    fixture.native.stopError = ProtectionError::CleanupRequired;
    const auto initialized = fixture.coordinator.initialize();
    expect(initialized.error == ProtectionError::CleanupRequired && fixture.native.stops == 1,
        "terminal old-selection cleanup fixture did not retain its real debt");
    fixture.retryNow += 15s;
    (void)fixture.coordinator.tick();
    expect(fixture.native.stops == 2 && fixture.native.resumes == 0 && fixture.native.arms == 0 &&
        fixture.native.observation.state == WindowsProtectionObservedState::CleanOpen,
        "terminal Normal cleanup reused an old valid lease to resume and rearm protection");
}

void serviceRecoveryCannotBypassCoordinatorOrRetryForever()
{
    WindowsProtectionCoordinatorSnapshot snapshot;
    snapshot.initialized = true;
    snapshot.record.phase = ProtectionPhase::RecoveryProtected;
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::NoBlocking}) {
        snapshot.record.mode = mode;
        expect(windowsProtectionCoordinatorOwnsCleanupRetry(snapshot),
            "service recovery can bypass the non-Strict coordinator cleanup budget");
    }
    snapshot.record.mode = ProtectionMode::Strict;
    expect(!windowsProtectionCoordinatorOwnsCleanupRetry(snapshot), "Strict was treated as Normal terminal cleanup");
    snapshot.record.mode = ProtectionMode::NoBlocking;
    snapshot.record.phase = ProtectionPhase::IdleOpen;
    expect(!windowsProtectionCoordinatorOwnsCleanupRetry(snapshot), "initial service recovery was suppressed while idle");
    WindowsProtectionAutomaticRecoveryBudget budget;
    const auto start = std::chrono::steady_clock::time_point{};
    expect(budget.admit(start) && !budget.admit(start + 14s) && budget.admit(start + 15s) &&
        !budget.admit(start + 74s) && budget.admit(start + 75s) && !budget.admit(start + 24h),
        "independent service recovery ignored its finite 15/60-second budget");
    snapshot.record.generation.value = 23U;
    snapshot.error = ProtectionError::None;
    budget.observeSuccessfulConnection(snapshot);
    expect(!budget.admit(start + 24h), "an idle persisted generation replenished a failing loop");
    snapshot.record.phase = ProtectionPhase::OnlineProtected;
    budget.observeSuccessfulConnection(snapshot);
    expect(budget.admit(start + 24h) && budget.admit(start + 24h + 15s) &&
        budget.admit(start + 24h + 75s), "a newly successful connection could not recover after an earlier episode");
    budget.observeSuccessfulConnection(snapshot);
    expect(!budget.admit(start + 48h), "the same Online record endlessly reset the recovery budget");
    ++snapshot.record.generation.value;
    snapshot.error = ProtectionError::RecoveryRequired;
    budget.observeSuccessfulConnection(snapshot);
    expect(!budget.admit(start + 48h), "an unsuccessful newer generation replenished recovery");
    snapshot.error = ProtectionError::None;
    budget.observeSuccessfulConnection(snapshot);
    expect(budget.admit(start + 48h), "a second positively successful generation did not open a new episode");
}

void normalUnreadyConnectionHasServiceOwnedFortyFiveSecondDeadline()
{
    Fixture fixture;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "deadline fixture init failed");
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("bounded-unready-connect", "bounded-unready-connect-key");
    connect.sessionSelection = sessionSelection();
    const auto connected = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(),
        [] { return legacySession(); });
    expect(connected.session && connected.session->succeeded(), "unready connection was not accepted");
    fixture.native.now = clock(1U, 99U, false); // Profile/boot clock cannot extend a service deadline.
    fixture.retryNow += 44s;
    expect(fixture.coordinator.tick().record.phase == ProtectionPhase::ConnectingProtected,
        "normal readiness deadline expired early");
    bool openedBeforeCleanup = false;
    fixture.native.onStop = [&](ProtectionReleaseReason reason, Generation expected) {
        openedBeforeCleanup = fixture.native.failureReleases > 0 &&
            fixture.native.configuredMode == ProtectionMode::NoBlocking &&
            fixture.coordinator.allowsNativeRelease(reason, expected);
    };
    fixture.retryNow += 1s;
    const auto terminal = fixture.coordinator.tick();
    expect(terminal.record.phase == ProtectionPhase::IdleOpen && fixture.native.stops == 1 &&
        openedBeforeCleanup && fixture.native.arms == 1 && fixture.native.resumes == 0,
        "Normal held a dead/unready tunnel block beyond 45 seconds without GUI recovery");
    expect(!fixture.coordinator.releasePermit().allowed,
        "deadline cleanup leaked its exact-generation native permit");
}

void liveEntryWithFailedEgressNeverStartsNormalDeadline()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "egress deadline fixture init failed");
        fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
            .peerRxObserved = true, .peerRxRequired = true};
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("live-entry-egress-connect", "live-entry-egress-connect-key");
        connect.sessionSelection = sessionSelection();
        expect(fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); }).session->succeeded(), "egress deadline fixture connect failed");
        (void)fixture.coordinator.observeConnection();
        for (unsigned seconds = 0U; seconds < 180U; seconds += 10U) {
            LocalAgentWireRequest request;
            request.command = LocalAgentCommand::EgressHealth;
            request.context = context("failed-diagnostic-health");
            const auto result = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [&] {
                return LocalAgentWireResponse{.health = LocalAgentHealthResult{
                    .adapterErrorCode = "egress_probe_failed",
                    .snapshot = LocalAgentHealthSnapshot{.selection = sessionSelection(),
                        .engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true, .rxBytes = 1U}}};
            });
            expect(result.health && result.health->succeeded() &&
                result.health->adapterErrorCode == "egress_probe_failed", "failed diagnostic discarded native health");
            fixture.retryNow += 10s;
            const auto observed = fixture.coordinator.observeConnection();
            (void)fixture.coordinator.tick();
            expect(fixture.native.stops == 0 && fixture.native.releases == 0 &&
                (mode == ProtectionMode::NoBlocking || observed.record.phase == ProtectionPhase::OnlineProtected),
                "egress-only failure started the genuine-unready protection deadline");
        }
        // Genuine entry loss retains the Normal deadline and Strict policy.
        fixture.native.readiness.engineAccepted = false;
        (void)fixture.coordinator.tick();
        fixture.retryNow += 45s;
        (void)fixture.coordinator.tick();
        expect(mode == ProtectionMode::Normal ? fixture.native.stops == 1 : fixture.native.stops == 0,
            "diagnostic retention disabled genuine-death Normal cleanup or released Strict");
    }
}

void failedNativeArmReturnsOnlyKnownForeignVpnConflictDetails()
{
    for (const auto* code : {"foreign_vpn_full_tunnel", "foreign_vpn_transport_unsupported",
             "foreign_vpn_transport_untrusted", "foreign_vpn_inventory_unavailable", "unknown_private_native_detail"}) {
        Fixture fixture;
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "foreign conflict fixture init failed");
        fixture.wfpConflictCode = code;
        fixture.native.armError = ProtectionError::RecoveryRequired;
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("11111111-1111-4111-8111-111111111111", "foreign-conflict-connect-key");
        connect.sessionSelection = sessionSelection();
        int legacyCalls = 0;
        const auto response = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
            ++legacyCalls; return legacySession();
        });
        const bool known = std::string_view(code) != "unknown_private_native_detail";
        expect(response.error == LocalAgentError::None && response.session && !response.session->succeeded() &&
            response.session->sessionError != LocalAgentSessionError::None && legacyCalls == 0 &&
            response.session->selection == connect.sessionSelection &&
            response.session->adapterErrorCode == (known ? code : ""),
            "failed block-first Connect lost a known foreign VPN reason or leaked an unknown native detail");
        const auto decoded = decodeLocalAgentResponse(encodeLocalAgentResponse(response));
        expect(decoded.decoded() && decoded.value->session &&
            decoded.value->session->adapterErrorCode == response.session->adapterErrorCode,
            "foreign VPN conflict detail did not survive the existing session response codec");
        fixture.native.admitError = ProtectionError::Unauthorized;
        connect.context = context("foreign-conflict-auth-denied", "foreign-conflict-auth-denied-key");
        const auto denied = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); });
        expect(denied.protection && denied.protection->error == ProtectionError::Unauthorized &&
            (!denied.session || denied.session->adapterErrorCode.empty()),
            "a prior foreign VPN conflict replaced a later authorization refusal");
    }
}

void coordinatorSessionFailureSiblingsRespectWireEnvelopeAndSelection()
{
    for (const auto scenario : {0, 1, 2}) {
        Fixture fixture(scenario == 2 ? ProtectionMode::Strict : ProtectionMode::NoBlocking);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "session failure wire fixture init failed");
        LocalAgentWireRequest request;
        request.context = context("22222222-2222-4222-8222-222222222222", "session-failure-wire-key");
        request.command = scenario == 2 ? LocalAgentCommand::ReleaseProtection : LocalAgentCommand::ConnectSession;
        if (scenario != 2) request.sessionSelection = sessionSelection();
        if (scenario == 0) fixture.connectionAdmissionError = ProtectionError::CleanupRequired;
        if (scenario == 1) { fixture.native.proof.reset(); fixture.native.originalValidityExpired = true; }
        int legacyCalls = 0;
        const auto response = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [&] {
            ++legacyCalls; return legacySession();
        });
        expect(response.error == LocalAgentError::None && response.session &&
            response.session->sessionError != LocalAgentSessionError::None && legacyCalls == 0,
            "coordinator session failure mixed a transport error with a result payload");
        expect(response.session->selection == request.sessionSelection &&
            response.session->state == (request.sessionSelection ? LocalAgentConnectionState::CleanupRequired : LocalAgentConnectionState::Disconnected),
            "coordinator session failure omitted the selection required by its wire state");
        const auto decoded = decodeLocalAgentResponse(encodeLocalAgentResponse(response));
        expect(decoded.decoded() && decoded.value->session &&
            decoded.value->session->sessionError == response.session->sessionError &&
            decoded.value->session->selection == response.session->selection,
            "startup debt, expired proof or Strict-release refusal did not survive the session wire contract");
    }
}

void normalDeadlineInterruptsNativeConnectWithoutWaitingForMachineMutex()
{
    Fixture fixture;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "in-flight deadline fixture init failed");
    std::promise<void> entered, release;
    const auto releaseFuture = release.get_future().share();
    bool cancellationSignalled = false;
    fixture.cancelUnreadyConnect = [&] { cancellationSignalled = true; };
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("held-deadline-connect", "held-deadline-connect-key");
    connect.sessionSelection = sessionSelection();
    auto connecting = std::async(std::launch::async, [&] {
        return fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
            entered.set_value(); releaseFuture.wait(); return legacySession();
        });
    });
    if (entered.get_future().wait_for(2s) != std::future_status::ready) {
        release.set_value(); connecting.wait(); expect(false, "native Connect did not hold the coordinator machine mutex");
    }
    fixture.retryNow += 45s;
    (void)fixture.coordinator.tick();
    const bool openedBeforeCallbackReturned = cancellationSignalled &&
        fixture.native.configuredMode == ProtectionMode::NoBlocking &&
        connecting.wait_for(0ms) != std::future_status::ready;
    release.set_value();
    const auto result = connecting.get();
    expect(openedBeforeCallbackReturned && result.session &&
        result.session->sessionError == LocalAgentSessionError::RecoveryRequired &&
        fixture.coordinator.snapshot().record.phase == ProtectionPhase::IdleOpen,
        "45-second timer waited for a synchronous engine or published its late success as Online");
    // The interrupted old guard cannot be reused before explicit Stop proves
    // its cleanup. Successful opening itself must not request service failure.
    connect.context = context("after-deadline-connect", "after-deadline-connect-key");
    const auto retried = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(),
        [] { return legacySession(); });
    expect(retried.session && retried.session->sessionError == LocalAgentSessionError::RecoveryRequired &&
        fixture.native.arms == 1 && !fixture.coordinator.unsafeNonStrictRelease(),
        "an emergency-interrupted guard was reused or successful opening requested service failure");
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("stop-after-emergency", "stop-after-emergency-key");
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    const auto stopped = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    connect.context = context("restart-after-emergency-stop", "restart-after-emergency-stop-key");
    const auto restarted = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(ownerStopAccepted(stopped) && restarted.session &&
        restarted.session->succeeded() && !fixture.coordinator.unsafeNonStrictRelease() && fixture.native.arms == 2,
        "an explicit Stop with proven clean teardown left the agent permanently unable to Start");
}

void onlineLossDeadlineResetsOnlyAfterPositiveReadinessAndNeverReleasesStrict()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "online deadline fixture init failed");
        fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
            .peerRxObserved = true, .peerRxRequired = true};
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("online-deadline-connect", "online-deadline-connect-key");
        connect.sessionSelection = sessionSelection();
        (void)fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); });
        expect(fixture.coordinator.tick().record.phase == ProtectionPhase::OnlineProtected,
            "healthy tunnel did not publish Online");
        fixture.native.readiness.engineAccepted = false;
        (void)fixture.coordinator.tick();
        fixture.retryNow += 20s;
        fixture.native.readiness.engineAccepted = true;
        (void)fixture.coordinator.tick();
        fixture.native.readiness.engineAccepted = false;
        (void)fixture.coordinator.tick();
        fixture.retryNow += 44s;
        expect(fixture.coordinator.tick().record.phase == ProtectionPhase::OnlineProtected,
            "positive readiness failed to reset the earlier loss episode");
        fixture.retryNow += 1s;
        const auto terminal = fixture.coordinator.tick();
        expect(mode == ProtectionMode::Normal
            ? terminal.record.phase == ProtectionPhase::IdleOpen && fixture.native.releases == 1
            : terminal.record.phase == ProtectionPhase::OnlineProtected && fixture.native.releases == 0,
            "service health deadline retained Normal or released an explicit Strict choice");
    }
}

void normalDeadlineDoesNotWaitForModeOrGuardConfigureMutex()
{
    Fixture fixture;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "blocked configure fixture init failed");
    std::promise<void> entered, release;
    const auto released = release.get_future().share();
    std::atomic<bool> enteredOnce{false};
    fixture.native.onConfigure = [&](const ProtectionMode mode) {
        if (mode != ProtectionMode::Normal || enteredOnce.exchange(true)) return;
        // The callback runs while configureNativeProtectionMode owns the
        // coordinator mode mutex, modelling a live WFP guard/native wait.
        fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
            .preexistingGuard = true, .nativeOwnedGuard = true};
        entered.set_value(); released.wait();
    };
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("blocked-configure", "blocked-configure-key");
    connect.sessionSelection = sessionSelection();
    unsigned legacyCalls = 0U;
    auto connecting = std::async(std::launch::async, [&] {
        return fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
            ++legacyCalls; return legacySession();
        });
    });
    const bool held = entered.get_future().wait_for(2s) == std::future_status::ready;
    if (!held) { release.set_value(); connecting.wait(); expect(false, "configure did not hold the mode/guard lock chain"); }
    fixture.retryNow += 45s;
    auto timer = std::async(std::launch::async, [&] { return fixture.coordinator.tick(); });
    const bool returnedWithoutGuard = timer.wait_for(100ms) == std::future_status::ready;
    const bool opened = returnedWithoutGuard && !fixture.coordinator.unsafeNonStrictRelease() &&
        fixture.native.observation.state == WindowsProtectionObservedState::CleanOpen;
    release.set_value();
    (void)timer.get();
    const auto result = connecting.get();
    fixture.native.onConfigure = {};
    expect(opened && legacyCalls == 0U && fixture.native.arms == 0 && result.session &&
        result.session->sessionError == LocalAgentSessionError::RecoveryRequired,
        "the 45-second emergency waited for mode/WFP configure or rearmed after its late return");
}

void explicitStrictRetiresTheOldNormalDeadlineBeforeItsEffects()
{
    Fixture fixture;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "Strict deadline fence fixture init failed");
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("strict-predecessor", "strict-predecessor-key");
    connect.sessionSelection = sessionSelection();
    (void)fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    std::promise<void> entered, release;
    const auto released = release.get_future().share();
    std::atomic<bool> checked{false};
    fixture.native.onConfigure = [&](const ProtectionMode mode) {
        if (mode != ProtectionMode::Strict || checked.exchange(true)) return;
        entered.set_value(); released.wait(); // modeControlMutex is held here.
    };
    LocalAgentWireRequest strict;
    strict.command = LocalAgentCommand::SetProtectionMode;
    strict.context = context("strict-wins-deadline", "strict-wins-deadline-key");
    const auto generation = fixture.coordinator.captureGeneration();
    strict.protectionMutation = ProtectionMutation{.expected = generation, .mode = ProtectionMode::Strict};
    auto changing = std::async(std::launch::async, [&] {
        return fixture.coordinator.handle(actor(), strict, generation, [] { return legacySession(); });
    });
    const bool held = entered.get_future().wait_for(2s) == std::future_status::ready;
    if (!held) { release.set_value(); changing.wait(); expect(false, "Strict native configure did not hold its mutex"); }
    fixture.retryNow += 50s;
    auto timer = std::async(std::launch::async, [&] { return fixture.coordinator.tick(); });
    const bool nonblocking = timer.wait_for(100ms) == std::future_status::ready;
    release.set_value(); (void)timer.get();
    const auto response = changing.get();
    fixture.native.onConfigure = {};
    expect(checked.load() && nonblocking && response.protection && response.protection->error == ProtectionError::None &&
        response.protection->mode == ProtectionMode::Strict && !fixture.coordinator.unsafeNonStrictRelease() &&
        fixture.native.configuredMode == ProtectionMode::Strict,
        "a stale Normal deadline opened or interrupted a newly explicit Strict mode");
}

void normalDeadlineCoversFirstArmBeforeLegacyConnect()
{
    for (const bool previouslyOnline : {false, true}) {
        Fixture fixture;
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "first-arm deadline fixture init failed");
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("before-first-arm", "before-first-arm-key");
        connect.sessionSelection = sessionSelection();
        if (previouslyOnline) {
            fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
                .peerRxObserved = true, .peerRxRequired = true};
            (void)fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(),
                [] { return legacySession(); });
            expect(fixture.coordinator.tick().record.phase == ProtectionPhase::OnlineProtected,
                "healthy predecessor did not clear its old blocking deadline");
            fixture.native.readiness.engineAccepted = false;
        }
        std::promise<void> entered, release;
        const auto released = release.get_future().share();
        fixture.native.onArm = [&](Generation) { entered.set_value(); released.wait(); };
        bool cancelled = false;
        fixture.cancelUnreadyConnect = [&] { cancelled = true; };
        unsigned legacyCalls = 0U;
        connect.context = context("held-first-arm", "held-first-arm-key");
        auto armed = std::async(std::launch::async, [&] {
            return fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
                ++legacyCalls; return legacySession();
            });
        });
        const bool held = entered.get_future().wait_for(2s) == std::future_status::ready;
        if (!held) { release.set_value(); armed.wait(); expect(false, "native first arm did not reach the held block"); }
        fixture.retryNow += 44s;
        (void)fixture.coordinator.tick();
        const bool beforeDeadline = !cancelled && fixture.native.configuredMode == ProtectionMode::Normal;
        fixture.retryNow += 1s;
        (void)fixture.coordinator.tick();
        const bool interruptedBeforeLegacy = cancelled && fixture.native.configuredMode == ProtectionMode::NoBlocking &&
            armed.wait_for(0ms) != std::future_status::ready;
        release.set_value();
        const auto result = armed.get();
        fixture.native.onArm = {};
        expect(beforeDeadline && interruptedBeforeLegacy && legacyCalls == 0U && result.session &&
            result.session->sessionError == LocalAgentSessionError::RecoveryRequired &&
            fixture.coordinator.snapshot().record.phase == ProtectionPhase::IdleOpen,
            "first native block waited outside the 45-second lease or its late acknowledgement started legacy Connect");
    }
}

void normalDeadlineOpenFailureRequestsIndependentSafetyAndNeverRearms()
{
    Fixture fixture;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "failed open deadline fixture init failed");
    std::promise<void> entered, release;
    const auto released = release.get_future().share();
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("deadline-open-failure", "deadline-open-failure-key");
    connect.sessionSelection = sessionSelection();
    unsigned sweeps = 0U;
    fixture.emergencyReleaseOwnedPolicy = [&] {
        ++sweeps;
        return false; // The independent sweep itself refused; fail honestly.
    };
    auto busy = std::async(std::launch::async, [&] {
        return fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
            entered.set_value(); released.wait(); return legacySession();
        });
    });
    const bool held = entered.get_future().wait_for(2s) == std::future_status::ready;
    if (!held) { release.set_value(); busy.wait(); expect(false, "failed open fixture did not enter native callback"); }
    fixture.native.configureError = ProtectionError::RecoveryRequired;
    const auto configurationCalls = fixture.native.configuredModes.size();
    fixture.retryNow += 45s;
    (void)fixture.coordinator.tick();
    (void)fixture.coordinator.tick();
    // Every tick repeats the open-only sweep after the first refusal, even
    // when the negative certificate is already durable and work stays busy.
    const bool safelyInterrupted = fixture.coordinator.unsafeNonStrictRelease() && sweeps == 2U &&
        fixture.native.arms == 1 && busy.wait_for(0ms) != std::future_status::ready &&
        fixture.native.configuredModes.size() == configurationCalls && fixture.native.observation.nativeOwnedGuard;
    fixture.native.configureError = ProtectionError::None;
    release.set_value();
    const auto response = busy.get();
    const auto arms = fixture.native.arms;
    connect.context = context("after-unsafe-open", "after-unsafe-open-key");
    unsigned nativeCalls = 0U;
    const auto refused = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
        ++nativeCalls; return legacySession();
    });
    expect(safelyInterrupted && response.session && !response.session->succeeded() && refused.session &&
        refused.session->sessionError == LocalAgentSessionError::RecoveryRequired && nativeCalls == 0U &&
        fixture.native.arms == arms, "failed deadline release hid its fatal state, skipped independent cleanup, or rearmed");
}

void normalOnlineLossDeadlineInterruptsBusyNativeWorkAndReconnectSeries()
{
    for (const bool reconnect : {false, true}) {
        Fixture fixture;
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "busy Online fixture init failed");
        fixture.native.readiness = {.engineAccepted = !reconnect, .nativeHandshakeFresh = !reconnect,
            .peerRxObserved = !reconnect, .peerRxRequired = true};
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("busy-online-first", "busy-online-first-key");
        connect.sessionSelection = sessionSelection();
        (void)fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); });
        (void)fixture.coordinator.tick();
        fixture.native.readiness.engineAccepted = false;
        (void)fixture.coordinator.tick(); // Start the Online-loss lease.
        fixture.retryNow += 30s;
        std::promise<void> entered, release;
        const auto released = release.get_future().share();
        bool cancelled = false;
        fixture.cancelUnreadyConnect = [&] { cancelled = true; };
        auto busy = std::async(std::launch::async, [&] {
            if (reconnect) {
                connect.context = context("busy-online-next", "busy-online-next-key");
                (void)fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
                    entered.set_value(); released.wait(); return legacySession();
                });
            } else fixture.coordinator.runSerializedNative([&] { entered.set_value(); released.wait(); });
        });
        const bool held = entered.get_future().wait_for(2s) == std::future_status::ready;
        if (!held) { release.set_value(); busy.wait(); expect(false, "native work did not hold machine mutex"); }
        fixture.retryNow += 15s;
        (void)fixture.coordinator.tick();
        const bool interrupted = cancelled && fixture.native.configuredMode == ProtectionMode::NoBlocking &&
            busy.wait_for(0ms) != std::future_status::ready;
        release.set_value(); busy.get();
        expect(interrupted, reconnect ? "reconnect granted a fresh blocking deadline in the same unready series" :
            "Online loss deadline waited behind a native operation's mutex");
    }
}

void unresolvedNonStrictOwnedBlockRequiresServiceFailure()
{
    WindowsProtectionCoordinatorSnapshot snapshot;
    snapshot.initialized = true;
    snapshot.record.mode = ProtectionMode::NoBlocking;
    snapshot.record.phase = ProtectionPhase::RecoveryProtected;
    snapshot.error = ProtectionError::CleanupRequired;
    snapshot.observation.nativeOwnedGuard = true;
    expect(windowsProtectionCoordinatorMustStopService(snapshot), "NoBlocking Running service retained its own failed block");
    snapshot.record.mode = ProtectionMode::Strict;
    expect(!windowsProtectionCoordinatorMustStopService(snapshot), "an explicit Strict choice was treated as service failure");
    snapshot.record.mode = ProtectionMode::Normal;
    snapshot.observation = {.state = WindowsProtectionObservedState::ForeignBusy, .foreignGuard = true};
    expect(!windowsProtectionCoordinatorMustStopService(snapshot), "foreign-only filtering was treated as our blocking failure");
}

void startupDebtRetriesWhileUnownedAndCannotAuthorizeConnect()
{
    Fixture fixture;
    fixture.connectionAdmissionError = ProtectionError::CleanupRequired;
    int recoveries = 0;
    fixture.startupRecovery = [&] { ++recoveries; return ProtectionError::CleanupRequired; };
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "startup debt fixture init failed");
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("debt-denied-connect", "debt-denied-connect-key");
    connect.sessionSelection = sessionSelection();
    int legacyCalls = 0;
    const auto refused = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
        ++legacyCalls; return legacySession();
    });
    expect(refused.session && refused.session->sessionError == LocalAgentSessionError::CleanupFailure &&
        legacyCalls == 0 && fixture.native.arms == 0 && isZeroDigest(fixture.coordinator.snapshot().record.owner.principalDigest),
        "startup debt acquired an owner, armed WFP or entered a native connection");
    (void)fixture.coordinator.tick();
    fixture.retryNow += 59s; (void)fixture.coordinator.tick();
    expect(recoveries == 1, "explicit startup cleanup retry ignored its backoff");
    fixture.retryNow += 1s; (void)fixture.coordinator.tick();
    expect(recoveries == 2, "periodic startup retry was skipped");
    fixture.retryNow += 60s; (void)fixture.coordinator.tick();
    fixture.retryNow += 60s;
    for (int count = 0; count < 10; ++count) (void)fixture.coordinator.tick();
    expect(recoveries == 4 && fixture.native.arms == 0,
        "unowned startup debt was abandoned or retried more than once per minute");
}

void completedStartupCleanupReopensConnectionAdmissionWithoutChangingAuthorization()
{
    Fixture fixture;
    fixture.connectionAdmissionError = ProtectionError::CleanupRequired;
    fixture.startupRecovery = [&] {
        fixture.connectionAdmissionError = ProtectionError::None;
        return ProtectionError::None;
    };
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "startup completion fixture init failed");
    (void)fixture.coordinator.tick();
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("debt-cleared-connect", "debt-cleared-connect-key");
    connect.sessionSelection = sessionSelection();
    fixture.native.admitError = ProtectionError::Unauthorized;
    int legacyCalls = 0;
    const auto refused = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
        ++legacyCalls; return legacySession();
    });
    expect(refused.protection && refused.protection->error == ProtectionError::Unauthorized &&
        legacyCalls == 0 && fixture.native.arms == 0,
        "successful cleanup bypassed caller authorization");
    fixture.native.admitError = ProtectionError::None;
    const auto admitted = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
        ++legacyCalls; return legacySession();
    });
    expect(admitted.session && admitted.session->succeeded() && legacyCalls == 1,
        "proven startup cleanup left a healthy service permanently unavailable");
}

void authenticatedNoBlockingInterruptsAnInFlightConnectBeforeDurableReply()
{
    Fixture fixture;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "in-flight fixture init failed");
    std::promise<void> entered, release;
    const auto releaseFuture = release.get_future().share();
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession; connect.context = context("blocking-connect", "blocking-connect-key");
    connect.sessionSelection = sessionSelection();
    auto connection = std::async(std::launch::async, [&] {
        return fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
            entered.set_value(); releaseFuture.wait(); return legacySession();
        });
    });
    const bool waiting = entered.get_future().wait_for(2s) == std::future_status::ready;
    if (!waiting) { release.set_value(); connection.wait(); expect(false, "connect did not reach the held native operation"); }
    const auto current = fixture.coordinator.captureGeneration();
    LocalAgentWireRequest status; status.command = LocalAgentCommand::ProtectionStatus; status.context = context("in-flight-status");
    const auto observed = fixture.coordinator.handle(actor(), status, current, [] { return legacySession(); });
    const bool statusReady = observed.protection && observed.protection->available && observed.protection->generation == current;
    LocalAgentWireRequest mode;
    mode.command = LocalAgentCommand::SetProtectionMode; mode.context = context("in-flight-disable", "in-flight-disable-key");
    mode.protectionMutation = ProtectionMutation{.expected = current, .mode = ProtectionMode::NoBlocking};
    LocalAgentWireRequest stale;
    stale.command = mode.command; stale.context = mode.context; stale.protectionMutation = mode.protectionMutation;
    --stale.protectionMutation->expected.value;
    const auto beforeConfigure = fixture.native.configuredModes.size();
    const auto refused = fixture.coordinator.handle(actor(), stale, current, [] { return legacySession(); });
    const bool staleRefused = refused.protection && refused.protection->error == ProtectionError::StaleGeneration &&
        refused.protection->generation == current && fixture.native.configuredModes.size() == beforeConfigure;
    std::promise<void> opened;
    std::atomic<bool> openedOnce{false};
    fixture.native.onConfigure = [&](const ProtectionMode selected) {
        if (selected == ProtectionMode::NoBlocking && !openedOnce.exchange(true)) opened.set_value();
    };
    auto disable = std::async(std::launch::async, [&] {
        return fixture.coordinator.handle(actor(), mode, current, [] { return legacySession(); });
    });
    const bool immediate = opened.get_future().wait_for(2s) == std::future_status::ready;
    const bool notAcknowledgedBeforeCommit = disable.wait_for(0ms) != std::future_status::ready;
    release.set_value();
    const auto connected = connection.get();
    const auto disabled = disable.get();
    expect(statusReady && staleRefused, "in-flight status/generation admission blocked or allowed stale native changes");
    expect(immediate && notAcknowledgedBeforeCommit, "NoBlocking waited for connect or acknowledged before durable commit");
    expect(connected.session && connected.session->succeeded() && disabled.protection &&
        disabled.protection->error == ProtectionError::None && disabled.protection->mode == ProtectionMode::NoBlocking &&
        fixture.native.configuredMode == ProtectionMode::NoBlocking && fixture.store.load().record->mode == ProtectionMode::NoBlocking,
        "in-flight old Normal effects rearmed blocking or the explicit mode was not committed");
}

void oldCallerCannotOpenOrSuppressANewOwnersGuardDuringHandoff()
{
    for (const bool pauseBeforePublication : {false, true}) {
        Fixture fixture;
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "owner fence fixture init failed");
        startFreshLiveNormal(fixture);
        LocalAgentWireRequest release;
        release.command = LocalAgentCommand::ReleaseProtection; release.context = context("old-owner-stop", "old-owner-stop-key");
        const auto released = fixture.coordinator.handle(actor(), release, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(released.session && released.session->succeeded(), "old-owner fixture could not reach clean handoff");
        (void)fixture.coordinator.tick();
        fixture.native.userScopes = true;
        const auto oldGeneration = fixture.coordinator.captureGeneration();
        const auto nextOwner = actor(31U, 99U, 21U);
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession; connect.context = context("next-owner-connect", "next-owner-connect-key");
        connect.sessionSelection = sessionSelection();
        std::promise<void> gapEntered, releaseGap;
        const auto releaseFuture = releaseGap.get_future().share();
        std::atomic<bool> gapOnce{false};
        if (pauseBeforePublication) {
            fixture.io.onWrite = [&](const WindowsProtectionStateFile file, const std::span<const std::uint8_t> bytes) {
                if (file != WindowsProtectionStateFile::Record) return;
                const auto parsed = decodeProtectionJournal(bytes);
                if (parsed.error == ProtectionError::None && parsed.record.owner.principalDigest == nextOwner.principalKey() &&
                    !gapOnce.exchange(true)) {
                    gapEntered.set_value(); releaseFuture.wait();
                }
            };
        } else {
            fixture.native.onAdmit = [&](const AuthenticatedDiagnosticActor& caller, const LocalAgentWireRequest& request,
                const JournalRecord&, const Generation&) {
                if (caller.principalKey() == actor().principalKey() && request.command == LocalAgentCommand::SetProtectionMode &&
                    !gapOnce.exchange(true)) {
                    gapEntered.set_value(); releaseFuture.wait();
                }
                return ProtectionError::None;
            };
        }
        std::future<LocalAgentWireResponse> nextConnection;
        std::future<LocalAgentWireResponse> oldDisable;
        auto beginOldDisable = [&](const Generation expected) {
            LocalAgentWireRequest mode;
            mode.command = LocalAgentCommand::SetProtectionMode; mode.context = context("old-owner-disable", "old-owner-disable-key");
            mode.protectionMutation = ProtectionMutation{.expected = expected, .mode = ProtectionMode::NoBlocking};
            return std::async(std::launch::async, [&, mode = std::move(mode), expected] {
                return fixture.coordinator.handle(actor(), mode, expected, [] { return legacySession(); });
            });
        };
        if (pauseBeforePublication) {
            nextConnection = std::async(std::launch::async, [&] {
                return fixture.coordinator.handle(nextOwner, connect, oldGeneration, [] { return legacySession(); });
            });
        } else oldDisable = beginOldDisable(oldGeneration);
        const bool reachedGap = gapEntered.get_future().wait_for(2s) == std::future_status::ready;
        if (!reachedGap) {
            releaseGap.set_value();
            if (nextConnection.valid()) nextConnection.wait();
            if (oldDisable.valid()) oldDisable.wait();
            expect(false, "owner transfer did not reach the intended authorization/publication race");
        }
        bool interrupted = true;
        if (pauseBeforePublication) {
            std::promise<void> opened;
            std::atomic<bool> openedOnce{false};
            fixture.native.onConfigure = [&](const ProtectionMode selected) {
                if (selected == ProtectionMode::NoBlocking && !openedOnce.exchange(true)) opened.set_value();
            };
            oldDisable = beginOldDisable(fixture.coordinator.captureGeneration());
            interrupted = opened.get_future().wait_for(2s) == std::future_status::ready;
            releaseGap.set_value();
            const auto connected = nextConnection.get();
            const auto refused = oldDisable.get();
            fixture.native.onConfigure = {};
            expect(interrupted && connected.session && connected.session->succeeded() && refused.protection &&
                refused.protection->error == ProtectionError::MachineBusy,
                "old caller was not fenced out after the in-progress recipient committed ownership");
        } else {
            const auto connected = fixture.coordinator.handle(nextOwner, connect, oldGeneration, [] { return legacySession(); });
            const auto configurationsBeforeResume = fixture.native.configuredModes.size();
            releaseGap.set_value();
            const auto refused = oldDisable.get();
            expect(connected.session && connected.session->succeeded() && refused.protection &&
                refused.protection->error == ProtectionError::MachineBusy &&
                fixture.native.configuredModes.size() == configurationsBeforeResume,
                "a completed owner handoff did not fence an already admitted old caller before its WFP effect");
        }
        const auto final = fixture.coordinator.snapshot();
        expect(final.record.owner.principalDigest == nextOwner.principalKey() && final.record.mode == ProtectionMode::Normal &&
            fixture.native.configuredMode == ProtectionMode::Normal &&
            fixture.native.observation.state == WindowsProtectionObservedState::OwnedGuarded,
            "a foreign pending NoBlocking latch survived owner publication and suppressed the recipient's guard");
    }
}

void explicitOwnerStopOpensBeforeFailedCleanupAndRetriesWithoutRearming()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        for (const auto phase : {ProtectionPhase::DisconnectedProtected, ProtectionPhase::RecoveryProtected,
                 ProtectionPhase::SafeModeProtected}) {
            Fixture fixture(mode);
            seed(fixture, ownedRecord(mode, phase));
            (void)fixture.coordinator.initialize();
            resetNativeEffects(fixture);
            fixture.native.stopError = ProtectionError::CleanupRequired;
            fixture.native.validateReattachOk = false;
            fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
                .preexistingGuard = true, .legacyV1Journal = true, .nativeOwnedGuard = true};
            bool openedBeforeCleanup = false;
            fixture.native.onStop = [&](ProtectionReleaseReason reason, Generation expected) {
                openedBeforeCleanup = fixture.native.configuredMode == ProtectionMode::NoBlocking &&
                    fixture.native.observation.state == WindowsProtectionObservedState::CleanOpen &&
                    fixture.coordinator.allowsNativeRelease(reason, expected);
            };
            LocalAgentWireRequest stop;
            stop.command = LocalAgentCommand::ReleaseOwnedProtection;
            stop.context = context("failed-owner-stop", "failed-owner-stop-key");
            stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
            const auto stopped = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
            (void)fixture.coordinator.tick();
            expect(ownerStopAccepted(stopped) &&
                stopped.protection->observed == ProtectionObservation::Open && openedBeforeCleanup,
                "explicit Stop retained the block or failed because optional engine teardown was incomplete");
            expect(fixture.native.arms == 0 && fixture.coordinator.snapshot().record.mode == mode,
                "explicit Stop rearmed protection or changed the user's selected blocking mode");
            fixture.native.onStop = {};
            fixture.native.stopError = ProtectionError::None;
            fixture.native.validateReattachOk = true;
            fixture.retryNow += 15s;
            const auto cleaned = fixture.coordinator.tick();
            expect(cleaned.record.phase == ProtectionPhase::IdleOpen && fixture.native.arms == 0,
                "explicit Stop cleanup debt did not finish in the background without rearming");
            stop.context = context("repeated-owner-stop", "repeated-owner-stop-key");
            stop.protectionMutation->expected = fixture.coordinator.captureGeneration();
            const auto repeated = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
            expect(ownerStopAccepted(repeated),
                "a later Stop was refused after optional teardown failed");
        }
    }
}

void explicitStopCleanupDebtRestartsOpenAndKeepsTheSelectedMode()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        Fixture fixture(mode);
        seed(fixture, ownedRecord(mode, ProtectionPhase::DisconnectedProtected));
        (void)fixture.coordinator.initialize();
        fixture.native.stopError = ProtectionError::CleanupRequired;
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("owner-stop-before-restart", "owner-stop-before-restart-key");
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        const auto stopped = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(ownerStopAccepted(stopped),
            "Stop before restart was refused because optional cleanup was incomplete");
        (void)fixture.coordinator.tick();
        const auto durable = fixture.store.load();
        expect(durable.loaded() && durable.record->phase == ProtectionPhase::IdleOpen &&
            durable.record->lastError == ProtectionError::CleanupRequired,
            "Stop lost its separate durable optional-cleanup debt");
        resetNativeEffects(fixture);
        fixture.native.now = clock(1'000U, 2U);
        WindowsProtectionCoordinator restarted(fixture.store, fixture.native,
            {.machineSessionId = session(40U), .defaultMode = mode, .cleanupRetryNow = [&] { return fixture.retryNow; }});
        const auto initialized = restarted.initialize();
        expect(initialized.record.mode == mode && initialized.record.phase == ProtectionPhase::IdleOpen &&
            fixture.native.arms == 0 && fixture.native.configuredMode == ProtectionMode::NoBlocking,
            "an agent restart rearmed an explicitly stopped connection or lost the selected mode");
        fixture.native.stopError = ProtectionError::None;
        fixture.retryNow += 15s;
        const auto cleaned = restarted.tick();
        expect(cleaned.record.phase == ProtectionPhase::IdleOpen && fixture.native.arms == 0 &&
            cleaned.record.lastError == ProtectionError::None && cleaned.record.clockAnchor.bootIdDigest == digest(2U),
            "restart cleanup did not clear only the optional debt while keeping internet open");
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("new-boot-connect-after-stop", "new-boot-connect-after-stop-key");
        connect.sessionSelection = sessionSelection();
        const auto connected = restarted.handle(actor(), connect, restarted.captureGeneration(), [] { return legacySession(); });
        expect(connected.session && connected.session->succeeded(), "clean Stop debt retained the old boot clock and prevented Start");
    }
}

void optionalStopDebtFencesNewBlockingModeAndUnverifiedInspectionDoesNotVetoTeardown()
{
    Fixture fixture(ProtectionMode::NoBlocking);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "unverified Stop init failed");
    fixture.native.unverifiedRelease = true;
    fixture.native.stopError = ProtectionError::CleanupRequired;
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("unverified-stop", "unverified-stop-key");
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    const auto stopped = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    (void)fixture.coordinator.tick();
    LocalAgentWireRequest status;
    status.command = LocalAgentCommand::ProtectionStatus;
    status.context = context("unverified-stop-status", "");
    const auto observed = fixture.coordinator.handle(actor(), status, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(ownerStopAccepted(stopped) && fixture.native.stops == 1 && observed.protection &&
        observed.protection->observed == ProtectionObservation::Unknown,
        "optional WFP inspection prevented Stop teardown or invented a positive open proof");
    LocalAgentWireRequest strict;
    strict.command = LocalAgentCommand::SetProtectionMode;
    strict.context = context("strict-during-stop-debt", "strict-during-stop-debt-key");
    strict.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::Strict};
    const auto deferred = fixture.coordinator.handle(actor(), strict, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(deferred.protection && deferred.protection->error == ProtectionError::CleanupRequired && fixture.native.arms == 0,
        "a new blocking mode was armed while old Stop still owned open-only cleanup authority");
    fixture.native.stopError = ProtectionError::None;
    fixture.retryNow += 15s;
    (void)fixture.coordinator.tick();
    fixture.native.unverifiedRelease = false;
    strict.context = context("strict-after-stop-debt", "strict-after-stop-debt-key");
    strict.protectionMutation->expected = fixture.coordinator.captureGeneration();
    const auto selected = fixture.coordinator.handle(actor(), strict, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(selected.protection && selected.protection->error == ProtectionError::None && fixture.native.arms == 0 &&
        fixture.coordinator.snapshot().record.mode == ProtectionMode::Strict &&
        fixture.coordinator.snapshot().record.phase == ProtectionPhase::IdleOpen,
        "completed Stop cleanup did not save Strict as an open-only preference");
    fixture.retryNow += 60s;
    (void)fixture.coordinator.tick();
    expect(fixture.native.configuredMode == ProtectionMode::NoBlocking && !fixture.native.observation.nativeOwnedGuard,
        "a mode preference rearmed the explicitly stopped connection without a new Start");
}

void payloadRouteDebtNeverReportsACompletedStopAndBackgroundRetryCanFinishIt()
{
    Fixture fixture;
    seed(fixture, ownedRecord(ProtectionMode::Strict, ProtectionPhase::RecoveryProtected));
    (void)fixture.coordinator.initialize();
    resetNativeEffects(fixture);
    fixture.native.stopError = ProtectionError::CleanupRequired;
    fixture.native.payloadReleased = false;
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("payload-debt-stop", "payload-debt-stop-key");
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    const auto stopped = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    const auto debt = fixture.coordinator.tick();
    expect(ownerStopAccepted(stopped) && debt.error == ProtectionError::CleanupRequired &&
        debt.record.phase != ProtectionPhase::IdleOpen && !fixture.native.observation.nativeOwnedGuard && fixture.native.arms == 0,
        "failed payload route cleanup was presented as working internet or rearmed the owner's block");
    fixture.native.stopError = ProtectionError::None;
    fixture.native.payloadReleased = true;
    fixture.retryNow += 15s;
    const auto cleaned = fixture.coordinator.tick();
    expect(cleaned.record.phase == ProtectionPhase::IdleOpen && fixture.native.arms == 0,
        "a transient payload cleanup error could not finish through the open-only retry");
}

void unmanagedConnectCannotOvertakeStopWhoseFinalReceiptFailedStorage()
{
    Fixture fixture(ProtectionMode::NoBlocking);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "unmanaged pending Stop init failed");
    fixture.native.onStop = [&](ProtectionReleaseReason, Generation) {
        fixture.io.writeFaults.push_back(WindowsProtectionStateFileIoError::StorageFailure);
    };
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("receipt-failed-stop", "receipt-failed-stop-key");
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    const auto stopped = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    (void)fixture.coordinator.tick();
    expect(ownerStopAccepted(stopped) &&
        fixture.coordinator.snapshot().storageError != WindowsProtectionStateStoreError::None,
        "Stop final receipt write failure fixture did not retain storage cleanup debt");
    fixture.native.available = false; fixture.native.unmanagedAvailable = true;
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("unmanaged-overtakes-stop", "unmanaged-overtakes-stop-key");
    connect.sessionSelection = unmanagedAwgSelection();
    int starts = 0;
    const auto deferred = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
        ++starts; return legacySession();
    });
    expect(starts == 0 && deferred.session && deferred.session->sessionError == LocalAgentSessionError::CleanupFailure,
        "unmanaged AWG Start bypassed pending Stop and could be torn down by its old retry");
    fixture.native.onStop = {};
}

// Inert WFP storage: exercise the production guard/reducer together, including
// cached selectors and the post-Stop native reset, without touching Windows WFP.
class SelectiveWfpApi final : public IWindowsWfpNativeApi {
public:
    std::optional<std::vector<std::uint8_t>> applicationIdForExecutable(std::string_view path) noexcept override
    { return std::vector<std::uint8_t>(path.begin(), path.end()); }
    bool reconcileAtomically(const WindowsWfpGuardDesiredState& desired, const bool createIfAbsent = true) noexcept override
    {
        const std::lock_guard lock(mutex);
        ++reconcileAttempts;
        const bool retainedSelectors = state && std::ranges::any_of(state->filters, [](const auto& filter) {
            return !detail::windowsWfpOwnedBlockSweepIncludesRole(filter.role, false);
        });
        if (failReconcile || (!createIfAbsent && !state) || (retainedSelectors && !desired.inverseMode)) return false;
        state = desired;
        return true;
    }
    bool reconcileAuthorizedSelectorPolicyAtomically(const WindowsWfpGuardDesiredState& desired,
        const bool createIfAbsent = true) noexcept override
    {
        const std::lock_guard lock(mutex);
        ++reconcileAttempts;
        if (failReconcile || (!createIfAbsent && !state)) return false;
        state = desired;
        return true;
    }
    bool observeExactly(const WindowsWfpGuardDesiredState& desired) noexcept override
    { const std::lock_guard lock(mutex); if (readbackFaults != 0U) { --readbackFaults; return false; } return state == desired; }
    bool disableGlobally() noexcept override { return removeOwnedPolicy(); }
    bool removeOwnedPolicy() noexcept override
    { const std::lock_guard lock(mutex); state.reset(); return true; }
    bool removeOwnedGlobalBlocks() noexcept override
    {
        const std::lock_guard lock(mutex);
        if (state) {
            std::erase_if(state->filters, [](const auto& filter) {
                return filter.action == WindowsWfpGuardAction::Block &&
                    windowsWfpGuardRoleScope(filter.role) == WindowsWfpGuardFilterScope::Global;
            });
            state->globalGuardEnabled = false;
        }
        return true;
    }
    bool observeOwnedBlocksAbsent() noexcept override
    {
        const std::lock_guard lock(mutex);
        return !state || std::ranges::none_of(state->filters, [](const auto& filter) {
            return filter.action == WindowsWfpGuardAction::Block;
        });
    }
    bool observeOwnedGlobalBlocksAbsent() noexcept
    {
        const std::lock_guard lock(mutex);
        return !state || std::ranges::none_of(state->filters, [](const auto& filter) {
            return filter.action == WindowsWfpGuardAction::Block &&
                windowsWfpGuardRoleScope(filter.role) == WindowsWfpGuardFilterScope::Global;
        });
    }
    WindowsWfpProtectionObservation observeProtectionPolicy() noexcept override
    { return observeOwnedBlocksAbsent() ? WindowsWfpProtectionObservation::OwnedOpen : WindowsWfpProtectionObservation::Protected; }
    bool resetBlockingInterruptionAfterCleanup() noexcept override { return observeOwnedBlocksAbsent(); }
    std::optional<std::vector<WireGuardIpPrefix>> retainedLanRoutes() noexcept override
    { return std::vector<WireGuardIpPrefix>{}; }
    bool releaseLanPolicy() noexcept override { return true; }
    bool failReconcile{false};
    unsigned readbackFaults{0U};
    unsigned reconcileAttempts{0U};
private:
    std::mutex mutex;
    std::optional<WindowsWfpGuardDesiredState> state;
};

// Native seams only: the coordinator, WFP wrapper and route rollback below
// are production objects. In particular, Stop opens WFP before route cleanup.
class StopSequenceNetworkApi final : public IWindowsWireGuardNetworkApi {
public:
    explicit StopSequenceNetworkApi(std::shared_ptr<WindowsWireGuardWfpLeakGuard> value) : guard(std::move(value)) {}
    std::optional<WindowsRouteInterfaceGuid> routeInterfaceGuid(std::uint64_t luid) noexcept override
    { return luid == 7U ? std::optional{interfaceGuid} : std::nullopt; }
    std::optional<bool> ownedRouteInterfaceExists(std::uint64_t luid, const WindowsRouteInterfaceGuid& guid) noexcept override
    { return luid == 7U && guid == interfaceGuid; }
    std::optional<bool> interfaceExists(std::uint64_t) noexcept override { return true; }
    bool installLeakGuard(std::uint64_t luid, const WireGuardEndpoint& endpoint) override { return guard->install(luid, endpoint); }
    bool removeLeakGuard(std::uint64_t luid) noexcept override { return guard->remove(luid); }
    std::optional<WindowsWireGuardNetworkSnapshot> capture(std::uint64_t) override { return WindowsWireGuardNetworkSnapshot{}; }
    bool addAddress(std::uint64_t, const WireGuardIpPrefix&) override { return true; }
    bool removeAddress(std::uint64_t, const WireGuardIpPrefix&) noexcept override { return true; }
    bool setMtu(std::uint64_t, WireGuardAddressFamily, std::uint32_t) override { return true; }
    bool restoreMtu(std::uint64_t, WireGuardAddressFamily, std::optional<std::uint32_t>) noexcept override { return true; }
    bool addRoute(std::uint64_t, const WireGuardIpPrefix& route) override { routes.push_back(route); return true; }
    bool removeRoute(std::uint64_t, const WireGuardIpPrefix& route) noexcept override
    { if (failRouteRemoval) return false; std::erase(routes, route); return true; }
    bool setDns(std::uint64_t, std::span<const WireGuardIpAddress>) override { dnsChanged = true; return true; }
    bool restoreDns(std::uint64_t, const WindowsWireGuardNetworkSnapshot&) noexcept override { dnsChanged = false; return true; }
    bool observe(std::uint64_t, const WindowsWireGuardNetworkPlan&) override { return true; }
    bool setInversePolicy(bool enabled, const std::vector<WireGuardIpPrefix>& prefixes) override { return guard->setInversePolicy(enabled, prefixes); }
    std::optional<WindowsLanUnderlayRoute> selectBypassUnderlay() override
    { WireGuardIpAddress gateway; gateway.bytes = {192U, 168U, 0U, 1U}; return WindowsLanUnderlayRoute{.interfaceLuid = 900U, .nextHop = gateway}; }
    WindowsLanUnderlayCreateResult addBypassRoute(const WindowsBypassRoute& route) override
    { bypass.push_back(route); return WindowsLanUnderlayCreateResult::Created; }
    bool removeBypassRoute(const WindowsBypassRoute& route) noexcept override
    { if (failBypassRemoval) return false; ++removedBypass; std::erase(bypass, route); return true; }
    bool observeBypassRoute(const WindowsBypassRoute& route) override { return std::ranges::find(bypass, route) != bypass.end(); }
    bool setBypassPermits(std::uint64_t luid, const std::vector<WireGuardIpPrefix>& prefixes) override
    { ++bypassWithdrawals; return guard->setBypass(luid, prefixes); }
    std::shared_ptr<WindowsWireGuardWfpLeakGuard> guard;
    std::vector<WireGuardIpPrefix> routes;
    std::vector<WindowsBypassRoute> bypass;
    bool dnsChanged{false}, failBypassRemoval{false}, failRouteRemoval{false};
    unsigned removedBypass{0U}, bypassWithdrawals{0U};
    WindowsRouteInterfaceGuid interfaceGuid{7U};
};

class StopSequenceNetworkJournal final : public IWindowsWireGuardNetworkJournal {
public:
    WindowsWireGuardNetworkJournalLoad load() override { return {.records = records}; }
    WindowsWireGuardNetworkJournalError save(const WindowsWireGuardNetworkJournalRecord& record) override
    {
        const auto found = std::ranges::find(records, record.interfaceLuid, &WindowsWireGuardNetworkJournalRecord::interfaceLuid);
        if (found == records.end()) records.push_back(record); else *found = record;
        return WindowsWireGuardNetworkJournalError::None;
    }
    WindowsWireGuardNetworkJournalError clear(const WindowsWireGuardNetworkJournalRecord& record) override
    { std::erase(records, record); return WindowsWireGuardNetworkJournalError::None; }
    std::vector<WindowsWireGuardNetworkJournalRecord> records;
};

void splitStopSequencesWithdrawOpenedBypassAndRetryDebtWithoutRestart()
{
    for (const bool applications : {false, true}) {
        for (const bool transientRouteFailure : {false, true}) {
            Fixture fixture(ProtectionMode::NoBlocking);
            expect(fixture.coordinator.initialize().error == ProtectionError::None, "split Stop sequence initialization");
            auto api = std::make_shared<SelectiveWfpApi>();
            auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
            fixture.native.guard = guard;
            fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
            fixture.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
            fixture.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
            auto network = std::make_shared<StopSequenceNetworkApi>(guard);
            auto journal = std::make_shared<StopSequenceNetworkJournal>();
            auto store = std::make_shared<SplitTunnelPolicyStore>();
            WindowsWireGuardNetworkPolicy policy(network, journal, store);
            policy.setInverseRoutingPublisher([](const std::vector<WireGuardIpPrefix>&) { return true; });
            WireGuardConfiguration configuration;
            WireGuardIpAddress local; local.bytes = {10U, 66U, 0U, 2U};
            WireGuardIpAddress remote; remote.bytes = {198U, 51U, 100U, 9U};
            WireGuardIpAddress resolver; resolver.bytes = {1U, 1U, 1U, 1U};
            configuration.interfaceConfiguration.addresses = {{local, 32U}};
            configuration.interfaceConfiguration.dnsServers = {resolver};
            configuration.interfaceConfiguration.mtu = 1280U;
            configuration.peer.endpoint = {remote, 51820U};
            configuration.peer.allowedNetworks = {{WireGuardIpAddress{}, 0U}};
            bool payloadPresent = false;
            fixture.native.stopResult = [&](ProtectionReleaseReason) {
                const bool cleaned = !payloadPresent || (policy.rollback(7U) && policy.release(7U));
                payloadPresent = !cleaned;
                fixture.native.payloadReleased = cleaned;
                return cleaned ? ProtectionError::None : ProtectionError::CleanupRequired;
            };
            for (unsigned stage = 0U; stage < 4U; ++stage) {
                const auto mode = stage == 0U ? SplitTunnelMode::Exclude : stage == 2U ? SplitTunnelMode::Include : SplitTunnelMode::Off;
                SplitTunnelPolicy selected;
                selected.mode = mode;
                if (mode != SplitTunnelMode::Off) {
                    if (applications) {
                        selected.applicationsMode = mode;
                        selected.executables = {"C:\\Apps\\Selected.exe"};
                    }
                    else selected.prefixes = {{0xac434a98U, 32U}, {0x681a0dcdU, 32U}, {0x681a0ccdU, 32U}};
                }
                store->set(selected);
                expect(guard->setApplicationPolicy(applications ? mode : SplitTunnelMode::Off,
                    applications ? selected.executables : std::vector<std::string>{}) && policy.synchronizeInversePolicy(),
                    "split preference after Stop failed to stage");
                LocalAgentWireRequest connect;
                connect.command = LocalAgentCommand::ConnectSession;
                connect.context = context("split-stop-connect-" + std::to_string(stage), "split-stop-connect-key-" + std::to_string(stage));
                connect.sessionSelection = sessionSelection(); connect.splitTunnelPolicy = selected;
                const auto connected = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
                    const bool activated = policy.prepare(7U, configuration) && policy.commit(7U, configuration) && policy.observe(7U, configuration);
                    payloadPresent = activated;
                    return legacySession(activated ? LocalAgentError::None : LocalAgentError::Unavailable);
                });
                expect(connected.session && connected.session->succeeded() && payloadPresent &&
                    fixture.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
                    "split Stop/Off/Include/Off sequence failed to reach Online at stage=" + std::to_string(stage) + describeCoordinator(fixture.coordinator.snapshot()));
                if (!applications && stage == 0U) expect(network->bypass.size() == 3U, "Exclude did not own all three physical /32 rows");
                network->failBypassRemoval = transientRouteFailure && !applications && stage == 0U;
                network->failRouteRemoval = transientRouteFailure && applications && stage == 0U;
                LocalAgentWireRequest stop;
                stop.command = LocalAgentCommand::ReleaseOwnedProtection;
                stop.context = context("split-stop-" + std::to_string(stage), "split-stop-key-" + std::to_string(stage));
                stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
                expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); })),
                    "split Stop was not independently accepted");
                (void)fixture.coordinator.tick();
                if (network->failBypassRemoval || network->failRouteRemoval) {
                    expect(payloadPresent && (applications ? !network->routes.empty() : network->bypass.size() == 3U) &&
                        fixture.coordinator.snapshot().record.lastError == ProtectionError::CleanupRequired,
                        "actual route rollback failure did not preserve durable cleanup debt");
                    // No new Connect or service reconstruction supplies this retry.
                    network->failBypassRemoval = false;
                    network->failRouteRemoval = false;
                    fixture.retryNow += 16s;
                    (void)fixture.coordinator.tick();
                }
                expect(!payloadPresent && network->bypass.empty() && network->routes.empty() && !network->dnsChanged && journal->records.empty() &&
                    fixture.coordinator.snapshot().record.phase == ProtectionPhase::IdleOpen &&
                    fixture.coordinator.snapshot().record.lastError == ProtectionError::None && !fixture.native.nativeInterrupted.load() &&
                    api->observeOwnedBlocksAbsent(), "split Stop left route/DNS/selector debt until restart" + describeCoordinator(fixture.coordinator.snapshot()));
            }
            if (!applications) expect(network->removedBypass == 3U, "cleanup removed a foreign or duplicate bypass row");
        }
    }
    std::cout << "SPLIT_STOP_SEQUENCE scenarios=4 online=16 clean_stops=16 timer_retry_sites=1 timer_retry_apps=1 service_restarts=0\n";
}

void fastStopTombstoneSurvivesCrashBeforeJournalSaveAndLaterConnectProtects()
{
    for (const auto mode : {ProtectionMode::Strict, ProtectionMode::Normal, ProtectionMode::NoBlocking}) {
        for (const auto appMode : {SplitTunnelMode::Off, SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
            Fixture fixture(mode);
            expect(fixture.coordinator.initialize().error == ProtectionError::None, "crash Stop init");
            startFreshLiveNormal(fixture);
            auto api = std::make_shared<SelectiveWfpApi>();
            auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
            fixture.native.guard = guard;
            fixture.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
            fixture.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
            WireGuardIpAddress remote; remote.family = WireGuardAddressFamily::Ipv4;
            remote.bytes[0] = 203U; remote.bytes[2] = 113U; remote.bytes[3] = 19U;
            const std::vector<WireGuardIpPrefix> prefixes{{remote, 32U}};
            const auto configureSelectors = [&](const std::shared_ptr<WindowsWireGuardWfpLeakGuard>& target) {
                return target->setApplicationPolicy(appMode,
                    appMode == SplitTunnelMode::Off ? std::vector<std::string>{} : std::vector<std::string>{"C:\\Apps\\Selected.exe"}) &&
                    target->setInversePolicy(true, prefixes);
            };
            expect(guard->setBlockingEnabled(mode != ProtectionMode::NoBlocking) && configureSelectors(guard) &&
                (mode == ProtectionMode::NoBlocking || guard->armAndObserveGlobalGuard()) &&
                !api->observeOwnedBlocksAbsent(), "crash fixture must really contain selective BLOCK");
            const auto oldJournal = fixture.store.load();
            expect(oldJournal.loaded() && !windowsProtectionOwnerStopRequested(*oldJournal.record), "pre-Stop journal fixture");
            const auto journalWrites = fixture.io.writes.size();
            const auto journalLocks = fixture.io.locks;
            std::promise<void> entered, release;
            const auto gate = release.get_future().share();
            auto busy = std::async(std::launch::async, [&] {
                fixture.coordinator.runSerializedNative([&] { entered.set_value(); gate.wait(); });
            });
            if (entered.get_future().wait_for(2s) != std::future_status::ready) {
                release.set_value(); busy.wait(); expect(false, "crash Stop mutex barrier");
            }
            const auto expected = fixture.coordinator.captureGeneration();
            LocalAgentWireRequest stop;
            stop.command = LocalAgentCommand::ReleaseOwnedProtection;
            stop.context = context("crash-fast-stop", "crash-fast-stop-key");
            stop.protectionMutation = ProtectionMutation{.expected = expected};
            auto stopping = std::async(std::launch::async, [&] {
                return fixture.coordinator.handle(actor(), stop, expected, [] { return legacySession(); });
            });
            const bool bounded = stopping.wait_for(1500ms) == std::future_status::ready;
            if (!bounded) { release.set_value(); busy.get(); }
            const auto stopped = stopping.get();
            const auto marker = fixture.store.loadOwnerStop();
            const bool independent = bounded && fixture.io.writes.size() == journalWrites && fixture.io.locks == journalLocks &&
                marker.tombstone && marker.tombstone->matches(*oldJournal.record) && api->observeOwnedBlocksAbsent() &&
                stopped.protection && stopped.protection->observed == ProtectionObservation::Open &&
                stopped.protection->error == ProtectionError::DurableWriteRequired;
            // Capture only durable bytes while the old coordinator is still
            // blocked. No tick/background save is allowed into this crash image.
            FakeIo crashedIo;
            crashedIo.requireJournalLease = true;
            crashedIo.files = fixture.io.files;
            crashedIo.ownerStop = fixture.io.ownerStop;
            if (bounded) { release.set_value(); busy.get(); }
            expect(independent, "fast Stop marker waited on/mutated the journal or failed to open before crash");
            WindowsProtectionStateStore crashedStore(crashedIo);
            const auto crashJournal = crashedStore.load();
            const auto crashMarker = crashedStore.loadOwnerStop();
            expect(crashJournal.loaded() && crashMarker.tombstone && crashMarker.tombstone->matches(*crashJournal.record) &&
                !windowsProtectionOwnerStopRequested(*crashJournal.record), "crash image already contained a journal Stop");
            // Same ordering as service bootstrap: consult the marker before
            // selecting global persistence or restoring inverse selectors.
            auto restoredGuard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
            restoredGuard->stopConnectionProtection();
            expect(restoredGuard->setBlockingEnabled(false) && configureSelectors(restoredGuard) && api->observeOwnedBlocksAbsent(),
                "startup inverse restore rearmed selectors after durable fast Stop");
            FakeNative restartedNative;
            restartedNative.guard = restoredGuard;
            WindowsProtectionCoordinator restarted(crashedStore, restartedNative, {
                .machineSessionId = session(40U), .defaultMode = mode,
                .cleanupRetryNow = [&] { return fixture.retryNow; },
                .cancelUnreadyConnect = [restoredGuard] { restoredGuard->interruptBlockingOpenOnly(); },
                .emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); }});
            const auto restored = restarted.initialize();
            expect(restored.error == ProtectionError::None && restored.record.phase == ProtectionPhase::IdleOpen &&
                restored.record.mode == mode && restartedNative.arms == 0 && api->observeOwnedBlocksAbsent() &&
                windowsProtectionOwnerStopRequested(*crashedStore.load().record) && !crashedStore.loadOwnerStop().tombstone,
                "restart restored Strict/selective protection or retired Stop before durable journal replacement");
            fixture.retryNow += 10min;
            (void)restarted.tick();
            expect(configureSelectors(restoredGuard) && restoredGuard->releaseFailedNormalPolicy() && api->observeOwnedBlocksAbsent(),
                "stopped connection rearmed on a late selector update or background tick");
            // A failed retirement may leave the old marker on disk. Its exact
            // interval must not cancel the later accepted Connect on restart.
            expect(crashedStore.writeOwnerStop(*crashMarker.tombstone) == WindowsProtectionStateStoreError::None,
                "stale marker replay fixture");
            LocalAgentWireRequest connect;
            connect.command = LocalAgentCommand::ConnectSession;
            connect.context = context("crash-next-user-connect", "crash-next-user-connect-key");
            connect.sessionSelection = sessionSelection();
            bool selectedBeforeEngine = false;
            const auto connected = restarted.handle(actor(), connect, restarted.captureGeneration(), [&] {
                selectedBeforeEngine = !api->observeOwnedBlocksAbsent(); return legacySession();
            });
            const auto nextJournal = crashedStore.load();
            expect(connected.session && connected.session->succeeded() && selectedBeforeEngine && !api->observeOwnedBlocksAbsent() &&
                nextJournal.loaded() && !crashMarker.tombstone->matches(*nextJournal.record),
                "later user Connect did not restore protection or remained inside the old Stop epoch");
        }
    }
}

void ownerStopConfirmsDelayedConnectionDnsCleanup()
{
    Fixture fixture;
    seed(fixture, ownedRecord(ProtectionMode::Normal, ProtectionPhase::RecoveryProtected));
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "delayed DNS Stop fixture init");
    resetNativeEffects(fixture);
    std::optional<std::chrono::steady_clock::time_point> openedAt;
    fixture.emergencyReleaseOwnedPolicy = [&] {
        openedAt = std::chrono::steady_clock::now();
        fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
        return true;
    };
    bool dnsConfirmed = false;
    fixture.connectionDnsCleanupComplete = [&] {
        dnsConfirmed = openedAt && std::chrono::steady_clock::now() >= *openedAt + 450ms;
        return dnsConfirmed;
    };
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("delayed-dns-stop", "delayed-dns-stop-key");
    stop.context.deadlineUnixMilliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count() + LocalAgentOwnerReleaseBudget.count();
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    const auto stopped = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
        [] { return legacySession(); });
    expect(dnsConfirmed && ownerStopAccepted(stopped) && validProtectionSnapshot(*stopped.protection) &&
        stopped.protection->phase == ProtectionPhase::IdleOpen &&
        stopped.protection->observed == ProtectionObservation::Open,
        "Stop reported CleanupRequired before delayed DNS cleanup could confirm");
}

void ownerStopKeepsDelegatedDnsCleanupPendingUntilTheWorkerReportsFailure()
{
    bool cleanupQueued = false;
    Fixture fixture(ProtectionMode::Normal, [&] { cleanupQueued = true; });
    seed(fixture, ownedRecord(ProtectionMode::Normal, ProtectionPhase::RecoveryProtected));
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "pending DNS Stop fixture init");
    resetNativeEffects(fixture);
    bool dnsClean = false;
    fixture.connectionDnsCleanupComplete = [&] { return dnsClean; };
    fixture.disarmConnectionDns = [] { return false; };
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("pending-dns-stop", "pending-dns-stop-key");
    stop.context.deadlineUnixMilliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count() + 250;
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    const auto stopped = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
        [] { return legacySession(); });
    expect(cleanupQueued && ownerStopAccepted(stopped) && validProtectionSnapshot(*stopped.protection) &&
        stopped.protection->lastOwnerStop == stopped.protection->generation &&
        stopped.protection->phase == ProtectionPhase::RecoveryProtected &&
        stopped.protection->observed == ProtectionObservation::Open && fixture.native.stops == 0U,
        "Stop treated pending DNS confirmation as failure or acknowledged completed cleanup");
    LocalAgentWireRequest status;
    status.command = LocalAgentCommand::ProtectionStatus;
    status.context = context("pending-dns-stop-status", "");
    const auto readStatus = [&] {
        return fixture.coordinator.handle(actor(), status, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); }).protection;
    };
    const auto pending = readStatus();
    expect(pending && pending->error == ProtectionError::DurableWriteRequired &&
        pending->ownerStopCleanup == OwnerStopCleanup::Retrying &&
        pending->lastOwnerStop == stopped.protection->lastOwnerStop && validProtectionSnapshot(*pending),
        "first status converted queued DNS cleanup into a failure");
    dnsClean = true;
    const auto dnsConfirmed = readStatus();
    expect(dnsConfirmed && dnsConfirmed->error == ProtectionError::DurableWriteRequired &&
        dnsConfirmed->ownerStopCleanup == OwnerStopCleanup::Retrying && validProtectionSnapshot(*dnsConfirmed),
        "DNS readback was confused with completion of the queued release pass");
    dnsClean = false;
    const auto failed = fixture.coordinator.tick();
    const auto failedStatus = readStatus();
    expect(failed.error == ProtectionError::CleanupRequired && fixture.native.stops == 1U &&
        failedStatus && failedStatus->error == ProtectionError::CleanupRequired && validProtectionSnapshot(*failedStatus),
        "an actual DNS cleanup failure did not preserve the retry debt");
}

void ownedDnsDebtCannotCompleteStopAndRetriesWithoutRearming()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict})
    for (const auto direction : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        Fixture fixture(mode);
        seed(fixture, ownedRecord(mode, ProtectionPhase::RecoveryProtected));
        (void)fixture.coordinator.initialize();
        resetNativeEffects(fixture);
        bool answersInterrupted = false, dnsPathPresent = true, cleanupAllowed = false;
        unsigned cleanups = 0U;
        fixture.interruptConnectionDns = [&] { answersInterrupted = true; };
        fixture.connectionDnsCleanupComplete = [&] { return !dnsPathPresent; };
        fixture.disarmConnectionDns = [&] {
            ++cleanups;
            expect(answersInterrupted, "serialized DNS cleanup preceded the independent answer cancellation");
            if (!cleanupAllowed) return false;
            dnsPathPresent = false; return true;
        };
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("owned-dns-stop", "owned-dns-stop-" + std::to_string(static_cast<unsigned>(direction)));
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        const auto stopped = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(stopped.protection && stopped.protection->error == ProtectionError::CleanupRequired &&
            validProtectionSnapshot(*stopped.protection) &&
            stopped.protection->phase == ProtectionPhase::RecoveryProtected &&
            stopped.protection->observed == ProtectionObservation::Open && answersInterrupted &&
            cleanups == 0U, "fast Stop waited for DNS cleanup or acknowledged complete cleanup before disarm");
        const auto debt = fixture.coordinator.tick();
        expect(debt.error == ProtectionError::CleanupRequired && dnsPathPresent && cleanups > 0U &&
            fixture.native.arms == 0, "failed owned DNS cleanup was hidden by successful WFP opening");
        LocalAgentWireRequest status;
        status.command = LocalAgentCommand::ProtectionStatus;
        status.context = context("owned-dns-pending-status", "");
        const auto pending = fixture.coordinator.handle(actor(), status, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(pending.protection && pending.protection->phase == ProtectionPhase::RecoveryProtected &&
            validProtectionSnapshot(*pending.protection) &&
            pending.protection->error == ProtectionError::CleanupRequired &&
            pending.protection->observed == ProtectionObservation::Open,
            "status allowed the client's IdleOpen cleanup-debt rule to present DNS debt as completed Stop");
        cleanupAllowed = true; fixture.retryNow += 15s;
        const auto completed = fixture.coordinator.tick();
        expect(completed.error == ProtectionError::None && completed.record.phase == ProtectionPhase::IdleOpen &&
            !dnsPathPresent && fixture.native.arms == 0,
            "background Stop retry did not disarm DNS before successful completion");
        const auto settled = fixture.coordinator.handle(actor(), status, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(settled.protection && settled.protection->phase == ProtectionPhase::IdleOpen &&
            settled.protection->error == ProtectionError::None && validProtectionSnapshot(*settled.protection),
            "positive DNS cleanup did not release the public pending Stop projection");
    }
}

void ownerStopEscalatesPersistentOpenCleanupDebt()
{
    for (const bool durableDebt : {false, true})
    for (const bool sweepSucceeds : {false, true}) {
        Fixture fixture(ProtectionMode::NoBlocking);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "Stop escalation fixture init");
        resetNativeEffects(fixture);
        fixture.native.payloadReleased = true;
        bool cleanupAllowed = false;
        fixture.native.stopResult = [&](const ProtectionReleaseReason) {
            return cleanupAllowed || durableDebt ? ProtectionError::None : ProtectionError::CleanupRequired;
        };
        unsigned sweeps = 0U;
        fixture.emergencyReleaseOwnedPolicy = [&] {
            fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
            return ++sweeps == 1U || sweepSucceeds;
        };
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("stop-escalation", "stop-escalation-key");
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        const auto reply = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(ownerStopAccepted(reply) && sweeps == 1U, "Stop did not use the independent opening path");
        if (durableDebt) fixture.io.writeFaults.assign(20U, WindowsProtectionStateFileIoError::StorageFailure);
        const auto expectedError = durableDebt ? ProtectionError::DurableWriteRequired : ProtectionError::CleanupRequired;

        LocalAgentWireRequest status;
        status.command = LocalAgentCommand::ProtectionStatus;
        status.context = context("stop-escalation-status", "");
        const auto readStatus = [&] {
            return fixture.coordinator.handle(actor(), status, fixture.coordinator.captureGeneration(), [] { return legacySession(); }).protection;
        };
        for (unsigned attempt = 0U; attempt < 3U; ++attempt) {
            const auto debt = fixture.coordinator.tick();
            expect(debt.record.phase == ProtectionPhase::IdleOpen &&
                debt.observation.state == WindowsProtectionObservedState::CleanOpen,
                "open cleanup debt lost its nonblocking state");
            expect(sweeps == (attempt == 2U ? 2U : 1U), "Stop cleanup did not escalate once on the third failed pass");
            if (attempt != 2U) {
                const auto pending = readStatus();
                expect(pending && pending->error == expectedError && pending->ownerStopCleanup == OwnerStopCleanup::Retrying,
                    "status lost the owner's pending cleanup before escalation");
                fixture.retryNow += 15s;
            }
        }
        const auto escalated = readStatus();
        expect(escalated && escalated->error == expectedError &&
            escalated->lastOwnerStop == reply.protection->lastOwnerStop && escalated->observed == ProtectionObservation::Open &&
            escalated->ownerStopCleanup == (sweepSucceeds ? OwnerStopCleanup::EmergencySweepCompleted : OwnerStopCleanup::EmergencySweepFailed) &&
            validProtectionSnapshot(*escalated),
            "failed cleanup or emergency sweep lost the exact open Stop status");
        const auto discovery = fixture.coordinator.ownerReleaseStatus(actor());
        expect(discovery.ownerStopCleanup == escalated->ownerStopCleanup && discovery.observed == ProtectionObservation::Unknown,
            "owner discovery lost the escalation outcome or used cached traffic proof");
        const auto unrelated = fixture.coordinator.ownerReleaseStatus(actor(30U, 31U));
        expect(unrelated.ownerStopCleanup == OwnerStopCleanup::None, "Stop cleanup debt leaked to a different owner");
        const auto passes = fixture.native.stops;
        fixture.retryNow += 15s;
        (void)fixture.coordinator.tick();
        expect(fixture.native.stops == passes && sweeps == 2U, "open debt remained in the original fifteen-second retry loop");
        fixture.retryNow += 45s;
        cleanupAllowed = true;
        fixture.io.writeFaults.clear();
        const auto completed = fixture.coordinator.tick();
        const auto settled = readStatus();
        expect(completed.error == ProtectionError::None && settled && settled->error == ProtectionError::None &&
            settled->lastOwnerStop == reply.protection->lastOwnerStop && settled->ownerStopCleanup == OwnerStopCleanup::None &&
            fixture.native.arms == 0 && sweeps == 2U,
            "recovered dependency did not settle the same Stop without rearming");
    }
}

void ownerStopRetiresPayloadWhileDnsCleanupIsPending()
{
    Fixture fixture;
    seed(fixture, ownedRecord(ProtectionMode::Normal, ProtectionPhase::RecoveryProtected));
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "owner Stop fixture init");
    resetNativeEffects(fixture);
    bool interrupted = false;
    bool payloadPresent = true;
    bool dnsPresent = true;
    fixture.interruptConnectionDns = [&] { interrupted = true; };
    fixture.disarmConnectionDns = [&] {
        expect(interrupted, "owner Stop tried disarming live DNS answers");
        if (payloadPresent) return false;
        dnsPresent = false;
        return true;
    };
    fixture.connectionDnsCleanupComplete = [&] { return !dnsPresent; };
    fixture.native.stopResult = [&](ProtectionReleaseReason reason) {
        expect(reason == ProtectionReleaseReason::ExplicitOwnerRelease, "unexpected cleanup authority");
        if (fixture.native.stops == 1U) return ProtectionError::CleanupRequired;
        payloadPresent = false;
        return ProtectionError::None;
    };
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("stop-dns-route-debt", "stop-dns-route-debt-key");
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    const auto reply = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
        [] { return legacySession(); });
    expect(reply.protection && reply.protection->error == ProtectionError::CleanupRequired &&
        reply.protection->lastOwnerStop && interrupted,
        "bounded fast Stop failed to report its accepted owner watermark and cleanup debt");
    const auto pending = fixture.coordinator.tick();
    expect(pending.error == ProtectionError::CleanupRequired && fixture.native.stops == 1U &&
        payloadPresent && dnsPresent, "DNS cleanup debt prevented the first all-role Stop attempt");
    (void)fixture.coordinator.tick();
    expect(fixture.native.stops == 1U, "immediate tick bypassed Stop cleanup backoff");
    fixture.retryNow += 15s;
    const auto released = fixture.coordinator.tick();
    expect(fixture.native.stops == 2U && !payloadPresent && !dnsPresent &&
        released.error == ProtectionError::None && released.record.phase == ProtectionPhase::IdleOpen &&
        fixture.native.arms == 0U,
        "background Stop could not settle dependent cleanup without a GUI request");
}

void lateDisconnectCannotReplaceCompletedOwnerStop()
{
    Fixture fixture(ProtectionMode::NoBlocking);
    seed(fixture, ownedRecord(ProtectionMode::NoBlocking, ProtectionPhase::RecoveryProtected));
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "late Disconnect fixture init");
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("stop-before-late-disconnect", "stop-before-late-disconnect-key");
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    const auto reply = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
        [] { return legacySession(); });
    expect(reply.protection && reply.protection->lastOwnerStop, "owner Stop was not accepted");
    const auto released = fixture.coordinator.tick();
    expect(released.error == ProtectionError::None && released.record.phase == ProtectionPhase::IdleOpen,
        "owner Stop did not finish");
    const auto generation = released.record.generation;
    for (const auto command : {LocalAgentCommand::DisconnectSession, LocalAgentCommand::DisconnectProtected}) {
        LocalAgentWireRequest late;
        late.command = command;
        late.context = context("late-disconnect", "late-disconnect-key");
        if (command == LocalAgentCommand::DisconnectProtected)
            late.protectionMutation = ProtectionMutation{.expected = generation};
        (void)fixture.coordinator.handle(actor(), late, generation, [] { return legacySession(); });
        const auto after = fixture.coordinator.snapshot();
        expect(after.record.generation == generation && after.record.phase == ProtectionPhase::IdleOpen &&
            lastExplicitOwnerStopGeneration(after.record) == generation && fixture.native.arms == 0U,
            "late auto-disconnect moved a completed owner Stop back into protected state");
    }
}

void disconnectedAndServiceStopDisarmDnsInEveryProtectionMode()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        Fixture fixture(mode);
        seed(fixture, ownedRecord(mode, ProtectionPhase::DisconnectedProtected));
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "disconnected DNS cleanup fixture init");
        bool dnsPathPresent = true;
        unsigned cleanups = 0U;
        fixture.disarmConnectionDns = [&] { ++cleanups; dnsPathPresent = false; return true; };
        const auto disconnected = fixture.coordinator.observeConnection();
        expect(disconnected.error == ProtectionError::None && !dnsPathPresent && cleanups > 0U,
            "disconnected state retained an owned DNS path");
        dnsPathPresent = true;
        (void)fixture.coordinator.stopForService(false);
        expect(!dnsPathPresent, "service stop retained DNS while preserving selected protection mode");
    }
}

void explicitDisconnectRequiresDnsDisarmBeforeNativeTeardown()
{
    Fixture fixture;
    seed(fixture, ownedRecord(ProtectionMode::Strict, ProtectionPhase::DisconnectedProtected));
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "disconnect DNS fixture init");
    bool dnsPathPresent = true;
    fixture.disarmConnectionDns = [&] { dnsPathPresent = false; return true; };
    fixture.native.onStop = [&](ProtectionReleaseReason, Generation) {
        expect(!dnsPathPresent, "native disconnect ran before selected DNS disarm");
    };
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::DisconnectSession;
    request.context = context("disconnect-dns", "disconnect-dns-key");
    const auto response = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(response.session && response.session->succeeded() && !dnsPathPresent,
        "successful Disconnect left selected DNS steering installed");
}

void staleBootstrapMetadataUsesCurrentGenerationWithoutMutationAuthority()
{
    Fixture fixture;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "metadata recovery init failed");
    const auto beforeStart = fixture.coordinator.captureGeneration();
    startFreshLiveNormal(fixture);
    const auto current = fixture.coordinator.captureGeneration();
    expect(current != beforeStart, "metadata recovery fixture did not advance the protection generation");
    const auto writesBefore = fixture.io.writes.size();
    const auto armsBefore = fixture.native.arms;
    unsigned metadataReads = 0U;
    for (const auto command : {LocalAgentCommand::Capabilities, LocalAgentCommand::EgressProofCapabilities,
            LocalAgentCommand::ExtensionCapabilities, LocalAgentCommand::EncryptionIdentity}) {
        LocalAgentWireRequest request;
        request.command = command; request.context = context("metadata-after-start");
        const auto response = fixture.coordinator.handle(actor(32U), request, beforeStart, [&] {
            ++metadataReads;
            return LocalAgentWireResponse{.requestId = request.context.requestId,
                .capabilities = LocalAgentCapabilities{.available = true}};
        });
        expect(response.error == LocalAgentError::None && response.capabilities && !response.protection,
            "read-only bootstrap metadata inherited a stale protection generation");
    }
    expect(metadataReads == 4U && fixture.coordinator.captureGeneration() == current &&
        fixture.io.writes.size() == writesBefore && fixture.native.arms == armsBefore && fixture.native.stops == 0,
        "metadata recovery changed protection or dispatched a native session mutation");

    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::Capabilities; request.context = context("metadata-dead-caller");
    auto dead = std::make_shared<Lifetime>(); dead->alive_ = false;
    const auto deadResponse = fixture.coordinator.handle(actor(33U, 10U, 20U, dead), request, beforeStart, [&] {
        ++metadataReads; return LocalAgentWireResponse{};
    });
    expect(deadResponse.error == LocalAgentError::AuthenticationRequired && metadataReads == 4U,
        "metadata retry admitted a dead process");
    fixture.native.admitError = ProtectionError::Unauthorized;
    const auto revoked = fixture.coordinator.handle(actor(34U), request, beforeStart, [&] {
        ++metadataReads; return LocalAgentWireResponse{};
    });
    expect(revoked.protection && revoked.protection->error == ProtectionError::Unauthorized && metadataReads == 4U,
        "metadata retry bypassed current native user admission");
}

void killedGuiProcessCanBootstrapAndConnectAgainstTheSameAgent()
{
    constexpr std::string_view sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    constexpr std::string_view otherSid = "S-1-5-21-1111111111-2222222222-3333333333-1002";
    const WindowsClientUserPolicy policy{.allowedSids = {std::string(sid), std::string(otherSid)},
        .knownSids = {std::string(sid), std::string(otherSid)}, .legacySid = std::string(sid), .epoch = 9U};
    auto lifetimeA = std::make_shared<Lifetime>();
    auto lifetimeB = std::make_shared<Lifetime>();
    auto lifetimeC = std::make_shared<Lifetime>();
    const auto a = DiagnosticActorTestFixture::forSidProcess(sid, 30U, 82U, lifetimeA);
    const auto b = DiagnosticActorTestFixture::forSidProcess(sid, 31U, 82U, lifetimeB);
    const auto c = DiagnosticActorTestFixture::forSidProcess(sid, 32U, 82U, lifetimeC);
    Fixture fixture;
    fixture.native.userScopes = true;
    fixture.native.cleanHandoffProof = true;
    fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
        .peerRxObserved = true, .peerRxRequired = true};
    fixture.native.onAdmit = [&](const AuthenticatedDiagnosticActor& caller, const LocalAgentWireRequest& request,
        const JournalRecord& record, const Generation& captured) {
        const auto callerSid = caller.principalKey() == a.principalKey() ? sid : otherSid;
        if (request.command == LocalAgentCommand::Capabilities || request.command == LocalAgentCommand::ProtectionStatus ||
            request.command == LocalAgentCommand::ExtensionCapabilities)
            return windowsUserActorAdmitted(policy, callerSid, caller, true) ? ProtectionError::None : ProtectionError::Unauthorized;
        switch (admitWindowsUserCommand(policy, callerSid, caller, record,
            windowsUserCommandForAgentCommand(request.command), captured.value,
            fixture.native.observation.state == WindowsProtectionObservedState::CleanOpen, fixture.native.cleanHandoffProof)) {
        case WindowsUserAdmission::Allowed: return ProtectionError::None;
        case WindowsUserAdmission::MachineBusy: return ProtectionError::MachineBusy;
        case WindowsUserAdmission::StaleGeneration: return ProtectionError::StaleGeneration;
        case WindowsUserAdmission::CleanupRequired: return ProtectionError::CleanupRequired;
        default: return ProtectionError::Unauthorized;
        }
    };
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "process recovery fixture init failed");
    const auto bootstrapCapture = fixture.coordinator.captureGeneration();
    const auto connect = [&](const AuthenticatedDiagnosticActor& caller, const std::string& label) {
        LocalAgentWireRequest request;
        request.command = LocalAgentCommand::ConnectSession; request.context = context(label, label + "-key");
        request.sessionSelection = sessionSelection();
        return fixture.coordinator.handle(caller, request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    };
    const auto connectedA = connect(a, "diagnostic-process-a");
    expect(connectedA.session && connectedA.session->succeeded(), "diagnostic process A did not connect");
    for (const auto command : {LocalAgentCommand::DisconnectSession, LocalAgentCommand::ReleaseProtection}) {
        LocalAgentWireRequest request;
        request.command = command; request.context = context("process-a-stop", "process-a-stop-" + std::to_string(static_cast<unsigned>(command)));
        const auto response = fixture.coordinator.handle(a, request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(response.session && response.session->succeeded(), "diagnostic process A did not disconnect/release");
    }
    lifetimeA->alive_ = false;
    unsigned bootstrapSteps = 0U;
    const auto bootstrap = [&](const AuthenticatedDiagnosticActor& caller) {
        for (const auto command : {LocalAgentCommand::Capabilities, LocalAgentCommand::EncryptionIdentity, LocalAgentCommand::StageProfile}) {
            LocalAgentWireRequest request;
            request.command = command; request.context = context("fresh-process-bootstrap", "fresh-process-stage");
            const auto response = fixture.coordinator.handle(caller, request, bootstrapCapture, [&] {
                ++bootstrapSteps;
                return LocalAgentWireResponse{.requestId = request.context.requestId};
            });
            expect(response.error == LocalAgentError::None && !response.protection,
                "fresh process bootstrap was blocked by a predecessor's protection generation");
        }
    };
    bootstrap(b);
    const auto connectedB = connect(b, "gui-process-b");
    expect(connectedB.session && connectedB.session->succeeded(), "GUI process B did not connect after diagnostic A");
    const auto ownerBeforeCrash = fixture.coordinator.snapshot().record.owner;
    lifetimeB->alive_ = false; // Force-kill model: no disconnect/destructor/service restart.
    bootstrap(c);
    expect(bootstrapSteps == 6U && c.ownerKey() != b.ownerKey() &&
        fixture.coordinator.snapshot().record.owner == ownerBeforeCrash,
        "fresh process C required an owner takeover or bootstrap changed the retained owner");
    const auto reconnected = connect(c, "gui-process-c");
    expect(reconnected.session && reconnected.session->succeeded() &&
        fixture.coordinator.snapshot().record.owner == ownerBeforeCrash && fixture.native.beginReattachCalls == 0,
        "same SID/logon process C could not connect against the surviving agent");

    const auto generationBeforeStranger = fixture.coordinator.captureGeneration();
    const auto other = DiagnosticActorTestFixture::forSidProcess(otherSid, 33U, 82U, std::make_shared<Lifetime>());
    const auto foreignConnect = connect(other, "foreign-process");
    expect(foreignConnect.protection && foreignConnect.protection->error == ProtectionError::MachineBusy,
        "a different SID took over the killed GUI's retained session");
    LocalAgentWireRequest release;
    release.command = LocalAgentCommand::ReleaseOwnedProtection; release.context = context("foreign-release", "foreign-release-key");
    release.protectionMutation = ProtectionMutation{.expected = generationBeforeStranger};
    const auto foreignRelease = fixture.coordinator.handle(other, release, generationBeforeStranger, [] { return legacySession(); });
    expect(foreignRelease.protection && foreignRelease.protection->error != ProtectionError::None &&
        fixture.coordinator.captureGeneration() == generationBeforeStranger && fixture.coordinator.snapshot().record.owner == ownerBeforeCrash,
        "a different SID released or changed the retained protection owner");
    const auto otherLogon = DiagnosticActorTestFixture::forSidProcess(sid, 34U, 83U, std::make_shared<Lifetime>());
    const auto writesBeforeLogonRead = fixture.io.writes.size();
    LocalAgentWireRequest status;
    status.command = LocalAgentCommand::SessionStatus; status.context = context("other-logon-observe");
    (void)fixture.coordinator.handle(otherLogon, status, bootstrapCapture, [] { return legacySession(); });
    expect(fixture.coordinator.snapshot().record.owner == ownerBeforeCrash && fixture.io.writes.size() == writesBeforeLogonRead &&
        fixture.native.beginReattachCalls == 0,
        "another logon's read silently took over retained session ownership");
}

void reconnectModeChoicesKeepEpochAndNeverRenewAnExpiredNormalWindow()
{
    for (const auto detour : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        Fixture fixture(ProtectionMode::Normal);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "mode reconnect init");
        startFreshLiveNormal(fixture);
        const auto disconnected = protectedCleanup(fixture, "mode-reconnect-original");
        expect(disconnected.protection && disconnected.protection->error == ProtectionError::None, "mode reconnect command39");
        fixture.native.readiness = {};
        const auto retained = fixture.coordinator.snapshot();
        fixture.retryNow += 20s; fixture.native.now.bootElapsedMs += 20'000U;
        LocalAgentWireRequest change;
        change.command = LocalAgentCommand::SetProtectionMode;
        change.context = context("mode-reconnect-detour", "mode-reconnect-detour-key");
        change.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = detour};
        const auto selected = fixture.coordinator.handle(actor(), change, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(selected.protection && selected.protection->error == ProtectionError::None &&
            retainsReconnectProtection(fixture.coordinator.snapshot().record) &&
            fixture.coordinator.snapshot().reconnectEpoch == retained.reconnectEpoch &&
            fixture.coordinator.snapshot().record.recoveryDeadlineElapsedMs == retained.record.recoveryDeadlineElapsedMs,
            "mode change discarded the reconnect epoch, request, or original Normal deadline");
        if (detour == ProtectionMode::Normal) {
            expect(fixture.native.observation.nativeOwnedGuard && fixture.native.releases == 0 && fixture.native.failureReleases == 0,
                "reselecting Normal prematurely released a still-requested protected reconnect");
        }
        fixture.retryNow += 30s; fixture.native.now.bootElapsedMs += 30'000U;
        const auto arms = fixture.native.arms;
        change.context = context("mode-reconnect-return-normal", "mode-reconnect-return-normal-key");
        change.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::Normal};
        (void)fixture.coordinator.handle(actor(), change, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        const auto opened = fixture.coordinator.snapshot();
        expect(opened.record.mode == ProtectionMode::Normal && opened.record.phase == ProtectionPhase::IdleOpen &&
            !retainsReconnectProtection(opened.record) && !fixture.native.observation.nativeOwnedGuard &&
            !fixture.native.observation.selectiveGuard && fixture.native.arms == arms,
            "return to Normal renewed an expired window or rearmed before its immediate terminal release");
        const auto terminalProof = fixture.coordinator.reconnectStatus(actor(), fixture.coordinator.captureGeneration());
        expect(terminalProof.normalRequestReleased && terminalProof.observed == ProtectionObservation::Open,
            "mode reconnect expiry lacked authenticated terminal proof for explicit Start");
        LocalAgentWireRequest release;
        release.command = LocalAgentCommand::ReleaseOwnedProtection;
        release.context = context("start-after-mode-expiry-release", "start-after-mode-expiry-release-key");
        release.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        expect(ownerStopAccepted(fixture.coordinator.handle(actor(), release, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); })), "explicit mode-expiry Start could not retire the ended request");
        fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("start-after-mode-reconnect-expiry", "start-after-mode-reconnect-expiry-key");
        connect.sessionSelection = sessionSelection();
        expect(fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); }).session->succeeded(), "mode reconnect deadline left subsequent Start refused");
    }
}

void ownerReleaseDiscoveryNeverObservesNativeWhileModeConfigurationIsHeld()
{
    Fixture fixture(ProtectionMode::Normal);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "bounded owner discovery init");
    startFreshLiveNormal(fixture);
    std::promise<void> entered, release;
    const auto gate = release.get_future().share();
    std::atomic<bool> signalled{false};
    fixture.native.onConfigure = [&](const ProtectionMode mode) {
        if (mode == ProtectionMode::NoBlocking && !signalled.exchange(true)) { entered.set_value(); gate.wait(); }
    };
    LocalAgentWireRequest mode;
    mode.command = LocalAgentCommand::SetProtectionMode;
    mode.context = context("held-native-mode", "held-native-mode-key");
    mode.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::NoBlocking};
    auto changing = std::async(std::launch::async, [&] {
        return fixture.coordinator.handle(actor(), mode, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    });
    const bool held = entered.get_future().wait_for(1500ms) == std::future_status::ready;
    const auto before = fixture.native.observations;
    auto stopping = std::async(std::launch::async, [&] {
        const auto status = fixture.coordinator.ownerReleaseStatus(actor());
        if (!status.available || !validProtectionSnapshot(status) || status.observed != ProtectionObservation::Unknown ||
            fixture.native.observations != before) return false;
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("held-native-mode-stop", "held-native-mode-stop-key");
        stop.protectionMutation = ProtectionMutation{.expected = status.generation};
        const auto response = fixture.coordinator.handle(actor(), stop, status.generation, [] { return legacySession(); });
        return ownerStopAccepted(response) && response.protection->observed == ProtectionObservation::Open;
    });
    const bool bounded = stopping.wait_for(1500ms) == std::future_status::ready;
    const bool stillChanging = changing.wait_for(0ms) != std::future_status::ready;
    release.set_value();
    const bool stopped = stopping.get();
    (void)changing.get();
    fixture.native.onConfigure = {};
    expect(held && bounded && stillChanging && stopped,
        "owner discovery entered native readback or queued Stop behind an in-flight mode configuration");
}

void reconnectStatusUsesItsOwnEpochAndNeverCachedOpenDuringSelectiveMutation()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "reconnect status init");
        startFreshLiveNormal(fixture);
        const auto disconnected = protectedCleanup(fixture, "epoch-status-disconnect");
        expect(disconnected.protection && disconnected.protection->error == ProtectionError::None,
            "reconnect status protected teardown failed");
        const auto epoch = disconnected.protection->generation;
        const auto retained = fixture.coordinator.reconnectStatus(actor(), epoch);
        expect(retained.error == ProtectionError::None &&
            retained.observed == (mode == ProtectionMode::NoBlocking ? ProtectionObservation::Open : ProtectionObservation::Protected) &&
            fixture.coordinator.ownerReleaseStatus(actor()).observed == ProtectionObservation::Unknown,
            "reconnect status failed fresh native proof or reused Stop discovery");
        auto stale = epoch; --stale.value;
        expect(fixture.coordinator.reconnectStatus(actor(), stale).error == ProtectionError::StaleGeneration,
            "reconnect status accepted a stale generation as reconnect authority");

        std::promise<void> entered, release;
        const auto gate = release.get_future().share();
        auto changing = std::async(std::launch::async, [&] {
            fixture.coordinator.runSerializedNative([&] {
                fixture.native.observation.selectiveGuard = true;
                entered.set_value(); gate.wait();
            });
        });
        const bool held = entered.get_future().wait_for(1500ms) == std::future_status::ready;
        const auto observations = fixture.native.observations;
        auto reading = std::async(std::launch::async, [&] { return fixture.coordinator.reconnectStatus(actor(), epoch); });
        const bool bounded = reading.wait_for(1500ms) == std::future_status::ready;
        if (!bounded) { release.set_value(); changing.get(); }
        const auto busy = reading.get();
        const bool noNativeRead = fixture.native.observations == observations;
        if (bounded) { release.set_value(); changing.get(); }
        expect(held && bounded && noNativeRead && busy.observed == ProtectionObservation::Unknown,
            "reconnect status reused cached Open/Protected or waited for native observation during selective mutation");
        const auto selected = fixture.coordinator.reconnectStatus(actor(), epoch);
        expect(selected.observed == ProtectionObservation::Protected,
            "fresh reconnect proof ignored active selective protection");

        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("epoch-status-stop", "epoch-status-stop-key");
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); })), "epoch status Stop failed");
        (void)fixture.coordinator.tick();
        expect(fixture.coordinator.reconnectStatus(actor(), epoch).error == ProtectionError::StaleGeneration,
            "Stop kept an old reconnect receipt active");
        LocalAgentWireRequest next;
        next.command = LocalAgentCommand::ConnectSession;
        next.context = context("epoch-status-next-start", "epoch-status-next-start-key");
        next.sessionSelection = sessionSelection();
        expect(fixture.coordinator.handle(actor(), next, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); }).session->succeeded() &&
            fixture.coordinator.reconnectStatus(actor(), epoch).error == ProtectionError::StaleGeneration,
            "new independent connection revived the previous reconnect epoch");
    }
}

void failedStopFullSweepRetriesBeforeAFreeCoordinatorCanWaitOnJournal()
{
    Fixture fixture(ProtectionMode::NoBlocking);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "retry-before-journal init");
    startFreshLiveNormal(fixture);
    fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
        .preexistingGuard = true, .nativeOwnedGuard = true, .selectiveGuard = true};
    std::atomic<unsigned> sweeps{0U};
    fixture.emergencyReleaseOwnedPolicy = [&] {
        if (sweeps.fetch_add(1U, std::memory_order_acq_rel) == 0U) return false;
        fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
        return true;
    };
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("retry-before-journal-stop", "retry-before-journal-stop-key");
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    const auto failed = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(failed.protection && failed.protection->observed != ProtectionObservation::Open &&
        fixture.native.observation.selectiveGuard, "failed first full sweep claimed Open");
    std::promise<void> writerEntered, releaseWriter;
    const auto gate = releaseWriter.get_future().share();
    std::atomic<bool> firstWrite{true};
    std::atomic<bool> openAtWrite{false};
    fixture.io.onWrite = [&](WindowsProtectionStateFile, std::span<const std::uint8_t>) {
        if (!firstWrite.exchange(false, std::memory_order_acq_rel)) return;
        openAtWrite.store(sweeps.load(std::memory_order_acquire) >= 2U &&
            !fixture.native.observation.nativeOwnedGuard && !fixture.native.observation.selectiveGuard,
            std::memory_order_release);
        writerEntered.set_value(); gate.wait();
    };
    auto cleanup = std::async(std::launch::async, [&] { return fixture.coordinator.tick(); });
    const bool entered = writerEntered.get_future().wait_for(1500ms) == std::future_status::ready;
    const bool openBeforeWriterWait = entered && openAtWrite.load(std::memory_order_acquire) &&
        cleanup.wait_for(0ms) != std::future_status::ready;
    releaseWriter.set_value();
    const auto cleaned = cleanup.get();
    expect(openBeforeWriterWait && cleaned.record.phase == ProtectionPhase::IdleOpen &&
        !fixture.native.observation.selectiveGuard,
        "free-coordinator retry waited on journal IO before repeating the failed full selective sweep");
}

void failedStopTombstoneWriteStillOpensAndLeavesCrashDurabilityDebt()
{
    for (const auto mode : {ProtectionMode::Strict, ProtectionMode::Normal, ProtectionMode::NoBlocking}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "failed marker fixture init");
        startFreshLiveNormal(fixture);
        fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
            .preexistingGuard = true, .nativeOwnedGuard = true, .selectiveGuard = true};
        fixture.io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("marker-write-fails", "marker-write-fails-key");
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        const auto stopped = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        const auto durable = fixture.store.load();
        expect(ownerStopAccepted(stopped) && stopped.protection->observed == ProtectionObservation::Open &&
            fixture.native.observation.state == WindowsProtectionObservedState::CleanOpen && !fixture.store.loadOwnerStop().tombstone &&
            durable.loaded() && !windowsProtectionOwnerStopRequested(*durable.record),
            "marker IO failure vetoed opening or falsely claimed crash-durable Stop");
        // Accepted residual: the crash image still contains the old Connect.
        // Whatever startup restores, a new explicit Stop must work immediately,
        // before any repair/tick in the restarted coordinator.
        Fixture restarted(mode);
        restarted.io.files = fixture.io.files;
        restarted.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
            .preexistingGuard = true, .nativeOwnedGuard = true, .selectiveGuard = true};
        (void)restarted.coordinator.initialize();
        LocalAgentWireRequest restartStop;
        restartStop.command = LocalAgentCommand::ReleaseOwnedProtection;
        restartStop.context = context("stop-immediately-after-marker-failure-restart", "stop-after-marker-failure-restart-key");
        restartStop.protectionMutation = ProtectionMutation{.expected = restarted.coordinator.captureGeneration()};
        const auto restartedStopped = restarted.coordinator.handle(actor(), restartStop,
            restarted.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(ownerStopAccepted(restartedStopped) && restartedStopped.protection->observed == ProtectionObservation::Open &&
            !restarted.native.observation.nativeOwnedGuard && !restarted.native.observation.selectiveGuard,
            "Stop did not immediately reopen the residual crash/restart connection");
        (void)restarted.coordinator.tick();
        expect(windowsProtectionOwnerStopRequested(*restarted.store.load().record),
            "Stop immediately after residual restart did not become durable");
        // Until journal retry succeeds, a crash has only the previous Connect:
        // startup may restore Strict/selectors. Background save repairs this.
        (void)fixture.coordinator.tick();
        expect(windowsProtectionOwnerStopRequested(*fixture.store.load().record), "journal retry failed to repair Stop durability");
    }
}

void newerConnectionSupersedesUnretiredStopAndTransientInitializeNeverSweepsIt()
{
    for (const auto mode : {ProtectionMode::Strict, ProtectionMode::Normal, ProtectionMode::NoBlocking}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "superseded marker init");
        startFreshLiveNormal(fixture);
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("superseded-marker-stop", "superseded-marker-stop-key");
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); })), "superseded marker Stop failed");
        const auto oldMarker = fixture.io.ownerStop;
        fixture.io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
        expect(fixture.coordinator.tick().record.phase == ProtectionPhase::IdleOpen && fixture.io.ownerStop == oldMarker,
            "Stop retirement failure fixture was not durable and open");
        LocalAgentWireRequest newer;
        newer.command = LocalAgentCommand::ConnectSession;
        newer.context = context("newer-than-unretired-stop", "newer-than-unretired-stop-key");
        newer.sessionSelection = sessionSelection();
        const auto connected = fixture.coordinator.handle(actor(), newer, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); });
        const auto durable = fixture.store.load();
        expect(connected.session && connected.session->succeeded() && durable.loaded() &&
            !fixture.store.loadOwnerStop().tombstone && fixture.io.ownerStop == oldMarker,
            "new Connect did not durably supersede the failed-retirement Stop marker");

        Fixture restarted(mode);
        restarted.io.files = fixture.io.files;
        restarted.io.ownerStop = fixture.io.ownerStop;
        restarted.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
            .preexistingGuard = mode != ProtectionMode::NoBlocking,
            .nativeOwnedGuard = mode != ProtectionMode::NoBlocking, .selectiveGuard = true};
        restarted.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Record)] = WindowsProtectionStateFileIoError::StorageFailure;
        const auto failed = restarted.coordinator.initialize();
        expect(failed.error == ProtectionError::RecoveryRequired && restarted.native.stops == 0 &&
            restarted.native.releases == 0 && restarted.native.configuredModes.empty() && restarted.native.observation.selectiveGuard,
            "transient journal read applied an old Stop or swept newer connection protection");
        restarted.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Record)] = WindowsProtectionStateFileIoError::None;
        (void)restarted.coordinator.tick();
        const auto recovered = restarted.coordinator.snapshot();
        expect(recovered.record.generationFloor >= durable.record->generationFloor &&
            !windowsProtectionOwnerStopRequested(recovered.record), "journal reload persisted the stale Stop authority");
        restarted.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
        LocalAgentWireRequest fresh;
        fresh.command = LocalAgentCommand::ConnectSession;
        fresh.context = context("start-after-transient-marker-read", "start-after-transient-marker-read-key");
        fresh.sessionSelection = sessionSelection();
        const auto freshResult = restarted.coordinator.handle(actor(), fresh, restarted.coordinator.captureGeneration(),
            [] { return legacySession(); });
        expect(freshResult.session && freshResult.session->succeeded() &&
            restarted.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
            "recovered newer authority left subsequent Start in CleanupRequired");
    }
}

void staleReleaseStampConflictAdoptsNewerDurableAuthorityBeforeAnotherSweep()
{
    Fixture fixture(ProtectionMode::Strict);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "conflicting release init");
    startFreshLiveNormal(fixture);
    fixture.native.stopError = ProtectionError::CleanupRequired;
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("conflicting-release-stop", "conflicting-release-stop-key");
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
        [] { return legacySession(); })), "conflicting release Stop failed");
    (void)fixture.coordinator.tick();
    const auto old = fixture.store.load();
    expect(old.loaded(), "conflicting release debt was not durable");
    auto newer = ownedRecord(ProtectionMode::Strict);
    newer.generation = old.record->generation;
    newer.generation.value += 2U;
    newer.generationFloor = newer.generation.value - 1U;
    expect(fixture.store.saveRecord(newer, old.stamp).saved(), "newer authority publication failed");
    fixture.native.stopError = ProtectionError::None;
    LocalAgentWireRequest request;
    fixture.retryNow += 15s;
    const auto conflict = fixture.coordinator.tick();
    expect(conflict.storageError == WindowsProtectionStateStoreError::StampConflict,
        "stale lower-floor release did not surface its newer durable stamp");
    const auto sweepsBeforeReconcile = fixture.native.failureReleases;
    const auto reconciled = fixture.coordinator.tick();
    expect(reconciled.record.generationFloor >= newer.generationFloor &&
        !windowsProtectionOwnerStopRequested(reconciled.record) &&
        fixture.native.failureReleases == sweepsBeforeReconcile &&
        !fixture.native.nativeInterrupted.load(std::memory_order_acquire),
        "newer authenticated journal was swept again or retained the old Stop interruption");
    fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
    LocalAgentWireRequest next;
    next.command = LocalAgentCommand::ConnectSession;
    next.context = context("start-after-stale-release-conflict", "start-after-stale-release-conflict-key");
    next.sessionSelection = sessionSelection();
    const auto connected = fixture.coordinator.handle(actor(), next, fixture.coordinator.captureGeneration(),
        [] { return legacySession(); });
    expect(connected.session && connected.session->succeeded() &&
        fixture.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
        "reconciled newer record left Start behind an obsolete Stop cleanup fence");
}

void disconnectCannotAcknowledgeOwnerStopAfterAdoptingNewerDurableAuthority()
{
    for (const auto cleanupCommand : {LocalAgentCommand::DisconnectSession, LocalAgentCommand::ReleaseProtection}) {
    Fixture fixture(ProtectionMode::Strict);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "stale Stop disconnect init");
    startFreshLiveNormal(fixture);
    fixture.native.stopError = ProtectionError::CleanupRequired;
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("stale-disconnect-owner-stop", "stale-disconnect-owner-stop-key");
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
        [] { return legacySession(); })), "stale Stop disconnect owner opening failed");
    (void)fixture.coordinator.tick();
    const auto old = fixture.store.load();
    expect(old.loaded() && windowsProtectionOwnerStopRequested(*old.record),
        "stale Stop disconnect did not retain its pending owner cleanup");
    auto newer = ownedRecord(ProtectionMode::Strict);
    newer.generation = old.record->generation;
    newer.generation.value += 2U;
    newer.generationFloor = newer.generation.value - 1U;
    expect(fixture.store.saveRecord(newer, old.stamp).saved(),
        "stale Stop disconnect newer authority publication failed");
    fixture.native.stopError = ProtectionError::None;
    fixture.retryNow += 15s;
    expect(fixture.coordinator.tick().storageError == WindowsProtectionStateStoreError::StampConflict,
        "stale Stop disconnect did not discover its superseded durable stamp");
    const auto captured = fixture.coordinator.captureGeneration();
    const auto sweepsBefore = fixture.native.failureReleases;
    const auto stopsBefore = fixture.native.stoppedGenerations.size();
    unsigned legacyDispatches = 0U;
    LocalAgentWireRequest disconnect;
    disconnect.command = cleanupCommand;
    disconnect.context = context("stale-disconnect-after-owner-stop", "stale-disconnect-after-owner-stop-key");
    const auto response = fixture.coordinator.handle(actor(), disconnect, captured, [&] {
        ++legacyDispatches;
        return legacySession();
    });
    expect(response.session && !response.session->succeeded() &&
        response.session->sessionError == LocalAgentSessionError::SelectionMismatch,
        "old captured Disconnect falsely acknowledged Stop after adopting newer durable authority");
    const auto current = fixture.coordinator.snapshot();
    const auto durable = fixture.store.load();
    // Reinitializing the authenticated newer Strict Online record retains its
    // startup request, proves native teardown and rearms that newer generation.
    // The stale Disconnect may not continue the old owner's cleanup instead.
    bool onlyNewerGenerationCleanup = true;
    for (std::size_t index = stopsBefore; index < fixture.native.stoppedGenerations.size(); ++index) {
        onlyNewerGenerationCleanup = onlyNewerGenerationCleanup &&
            fixture.native.stoppedGenerations[index] > captured.value &&
            fixture.native.stoppedGenerations[index] >= newer.generation.value &&
            fixture.native.stopReasons[index] == ProtectionReleaseReason::NormalDisconnect;
    }
    expect(current.record.mode == ProtectionMode::Strict && current.record.generationFloor >= newer.generationFloor &&
        current.record.owner == newer.owner && !windowsProtectionOwnerStopRequested(current.record) &&
        current.record.phase != ProtectionPhase::IdleOpen && durable.loaded() &&
        durable.record->generationFloor >= newer.generationFloor &&
        durable.record->owner == newer.owner && !windowsProtectionOwnerStopRequested(*durable.record) &&
        fixture.native.failureReleases == sweepsBefore && onlyNewerGenerationCleanup && legacyDispatches == 0U,
        "old Disconnect swept, replaced or dispatched cleanup against the newer durable authority" +
            describeCoordinator(current) + " oldGeneration=" + std::to_string(captured.value) +
            " newerGeneration=" + std::to_string(newer.generation.value) +
            " failureReleasesBefore=" + std::to_string(sweepsBefore) +
            " failureReleasesAfter=" + std::to_string(fixture.native.failureReleases) +
            " stopsBefore=" + std::to_string(stopsBefore) +
            " stopsAfter=" + std::to_string(fixture.native.stoppedGenerations.size()) +
            " onlyNewerGenerationCleanup=" + std::to_string(onlyNewerGenerationCleanup) +
            " legacyDispatches=" + std::to_string(legacyDispatches));
    }
}

void stopDuringTransientStartupReadFailureBindsRecoveredOwnerBeforeAnyRearm()
{
    for (const auto mode : {ProtectionMode::Strict, ProtectionMode::Normal, ProtectionMode::NoBlocking}) {
        for (const bool reloggedOwner : {false, true}) {
        Fixture live(mode);
        expect(live.coordinator.initialize().error == ProtectionError::None, "pending startup Stop live init");
        startFreshLiveNormal(live);
        const auto connected = live.store.load();
        Fixture restarted(mode);
        restarted.io.files = live.io.files;
        restarted.io.requireJournalLease = true;
        restarted.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Record)] = WindowsProtectionStateFileIoError::StorageFailure;
        restarted.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
            .preexistingGuard = mode != ProtectionMode::NoBlocking, .nativeOwnedGuard = mode != ProtectionMode::NoBlocking,
            .selectiveGuard = true};
        expect(restarted.coordinator.initialize().error == ProtectionError::RecoveryRequired,
            "pending startup Stop did not enter unauthenticated recovery");
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("stop-during-startup-read-error", "stop-during-startup-read-error-key");
        stop.protectionMutation = ProtectionMutation{.expected = restarted.coordinator.captureGeneration()};
        const auto stopCaller = actor(30U, 10U, reloggedOwner ? 21U : 20U,
            std::make_shared<Lifetime>(), reloggedOwner ? 10U : 9U);
        const auto stopped = restarted.coordinator.handle(stopCaller, stop, restarted.coordinator.captureGeneration(),
            [] { return legacySession(); });
        expect(ownerStopAccepted(stopped) && stopped.protection->observed == ProtectionObservation::Open,
            "startup journal read failure blocked immediate explicit Stop opening");
        (void)restarted.coordinator.tick();
        expect(restarted.native.arms == 0 && !restarted.native.observation.selectiveGuard,
            "unresolved startup Stop rearmed before durable owner authentication");
        restarted.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Record)] = WindowsProtectionStateFileIoError::None;
        const auto settled = restarted.coordinator.tick();
        const auto durable = restarted.store.load();
        expect(settled.record.phase == ProtectionPhase::IdleOpen && durable.loaded() &&
            durable.record->generation.value > connected.record->generation.value && durable.record->mode == mode &&
            windowsProtectionOwnerStopRequested(*durable.record) && restarted.native.arms == 0 &&
            !restarted.native.observation.nativeOwnedGuard && !restarted.native.observation.selectiveGuard,
            "recovered startup journal rearmed or lost the accepted Stop instead of binding its authenticated owner/generation");
        restarted.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
        LocalAgentWireRequest next;
        next.command = LocalAgentCommand::ConnectSession;
        next.context = context("start-after-pending-startup-stop", "start-after-pending-startup-stop-key");
        next.sessionSelection = sessionSelection();
        expect(restarted.coordinator.handle(actor(), next, restarted.coordinator.captureGeneration(),
            [] { return legacySession(); }).session->succeeded(), "bound startup Stop left the next Start unavailable");
        }
    }
}

void startupReadFailureStopSurvivesCrashBeforeBindingAndEachJournalCutPoint()
{
    for (const auto mode : {ProtectionMode::Strict, ProtectionMode::Normal, ProtectionMode::NoBlocking}) {
        for (const bool reloggedOwner : {false, true}) {
            for (const auto unreadable : {WindowsProtectionStateFile::Record, WindowsProtectionStateFile::Floor}) {
                for (unsigned cut = 0U; cut < 5U; ++cut) {
                    Fixture failed(mode);
                    auto original = ownedRecord(mode);
                    original.generation = {.machineSessionId = session(80U), .value = 17U};
                    original.generationFloor = 16U;
                    expect(failed.store.saveRecord(original, std::nullopt).saved(), "startup crash Stop journal seed failed");
                    failed.io.requireJournalLease = true;
                    failed.io.readErrors[FakeIo::slot(unreadable)] = WindowsProtectionStateFileIoError::StorageFailure;
                    failed.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
                        .preexistingGuard = mode != ProtectionMode::NoBlocking,
                        .nativeOwnedGuard = mode != ProtectionMode::NoBlocking, .selectiveGuard = true};
                    expect(failed.coordinator.initialize().error == ProtectionError::RecoveryRequired &&
                        failed.coordinator.captureGeneration().machineSessionId != original.generation.machineSessionId,
                        "startup crash Stop did not use an unauthenticated synthetic session");
                    LocalAgentWireRequest stop;
                    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
                    stop.context = context("startup-crash-stop", "startup-crash-stop-key");
                    stop.protectionMutation = ProtectionMutation{.expected = failed.coordinator.captureGeneration()};
                    const auto caller = actor(30U, 10U, reloggedOwner ? 21U : 20U,
                        std::make_shared<Lifetime>(), reloggedOwner ? 10U : 9U);
                    const auto stopped = failed.coordinator.handle(caller, stop, failed.coordinator.captureGeneration(),
                        [] { return legacySession(); });
                    expect(ownerStopAccepted(stopped) && stopped.protection->observed == ProtectionObservation::Open &&
                        failed.io.ownerStop && !failed.native.observation.selectiveGuard && failed.native.arms == 0,
                        "startup crash Stop did not publish its independent durable request and open immediately");
                    if (cut == 1U) (void)failed.coordinator.tick(); // crash while binding is still unreadable
                    if (cut >= 2U) {
                        failed.io.readErrors[FakeIo::slot(unreadable)] = WindowsProtectionStateFileIoError::None;
                        failed.io.writeFaults.assign(cut - 2U, WindowsProtectionStateFileIoError::None);
                        failed.io.writeFaults.insert(failed.io.writeFaults.end(), 16U, WindowsProtectionStateFileIoError::StorageFailure);
                        (void)failed.coordinator.tick(); // crash at Prepared / Record / Completed journal publication
                    }
                    Fixture restarted(mode);
                    restarted.io.files = failed.io.files;
                    restarted.io.ownerStop = failed.io.ownerStop;
                    restarted.io.requireJournalLease = true;
                    restarted.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
                        .preexistingGuard = mode != ProtectionMode::NoBlocking,
                        .nativeOwnedGuard = mode != ProtectionMode::NoBlocking, .selectiveGuard = true};
                    // Bootstrap authenticates the pending request before any
                    // global-mode or selective-policy restoration can rearm it.
                    const auto bootJournal = restarted.store.load();
                    const auto bootStop = restarted.store.loadOwnerStop();
                    expect(bootJournal.loaded() && bootStop.tombstone && bootStop.tombstone->matches(*bootJournal.record),
                        "successful startup Stop tombstone lost authority at a crash cut point");
                    const auto opened = restarted.coordinator.initialize();
                    expect(opened.record.phase == ProtectionPhase::IdleOpen && opened.record.mode == mode &&
                        restarted.native.arms == 0 && !restarted.native.observation.nativeOwnedGuard &&
                        !restarted.native.observation.selectiveGuard && windowsProtectionOwnerStopRequested(*restarted.store.load().record),
                        "restart restored Strict/selective protection after a successfully durable startup Stop");
                    restarted.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
                        .peerRxObserved = true, .peerRxRequired = true};
                    restarted.io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
                    LocalAgentWireRequest next;
                    next.command = LocalAgentCommand::ConnectSession;
                    next.context = context("start-after-startup-stop-crash", "start-after-startup-stop-crash-key");
                    next.sessionSelection = sessionSelection();
                    const auto connected = restarted.coordinator.handle(actor(), next, restarted.coordinator.captureGeneration(),
                        [] { return legacySession(); });
                    expect(connected.session && connected.session->succeeded() &&
                        restarted.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected &&
                        !restarted.store.loadOwnerStop().tombstone,
                        "startup Stop crash binding blocked or later stripped the next accepted Start");
                }
            }
        }
    }
}

void stoppedConnectionModePreferencesStayOpenAcrossRestartUntilTheNextStart()
{
    for (const auto mode : {ProtectionMode::Strict, ProtectionMode::Normal, ProtectionMode::NoBlocking}) {
        for (const auto appMode : {SplitTunnelMode::Off, SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
            Fixture fixture(mode);
            expect(fixture.coordinator.initialize().error == ProtectionError::None, "idle preference fixture init");
            startFreshLiveNormal(fixture);
            auto api = std::make_shared<SelectiveWfpApi>();
            auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
            fixture.native.guard = guard;
            fixture.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
            fixture.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
            WireGuardIpAddress remote; remote.family = WireGuardAddressFamily::Ipv4;
            remote.bytes[0] = 203U; remote.bytes[2] = 113U; remote.bytes[3] = 29U;
            const auto configure = [&](const std::shared_ptr<WindowsWireGuardWfpLeakGuard>& target) {
                return target->setApplicationPolicy(appMode, appMode == SplitTunnelMode::Off
                        ? std::vector<std::string>{} : std::vector<std::string>{"C:\\Apps\\Selected.exe"}) &&
                    target->setInversePolicy(true, {{remote, 32U}});
            };
            expect(guard->setBlockingEnabled(mode != ProtectionMode::NoBlocking) && configure(guard),
                "idle preference selective fixture");
            LocalAgentWireRequest stop;
            stop.command = LocalAgentCommand::ReleaseOwnedProtection;
            stop.context = context("idle-preference-stop", "idle-preference-stop-key");
            stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
            expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
                [] { return legacySession(); })) && fixture.coordinator.tick().record.phase == ProtectionPhase::IdleOpen &&
                api->observeOwnedBlocksAbsent(), "idle preference Stop failed");
            unsigned index = 0U;
            for (const auto selected : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking, ProtectionMode::Strict}) {
                LocalAgentWireRequest change;
                change.command = LocalAgentCommand::SetProtectionMode;
                change.context = context("idle-preference-mode-" + std::to_string(index), "idle-preference-mode-key-" + std::to_string(index));
                ++index;
                change.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = selected};
                const auto changed = fixture.coordinator.handle(actor(), change, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
                expect(changed.protection && changed.protection->error == ProtectionError::None &&
                    fixture.coordinator.snapshot().record.phase == ProtectionPhase::IdleOpen && api->observeOwnedBlocksAbsent(),
                    "mode preference rearmed selective/global protection after Stop");
            }
            auto restoredGuard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
            restoredGuard->stopConnectionProtection();
            expect(restoredGuard->setBlockingEnabled(false) && configure(restoredGuard) && api->observeOwnedBlocksAbsent(),
                "bootstrap restored selectors for a stopped connection after a mode preference change");
            fixture.native.guard = restoredGuard;
            fixture.native.configuredModes.clear();
            WindowsProtectionCoordinator restarted(fixture.store, fixture.native, {
                .machineSessionId = session(90U), .defaultMode = ProtectionMode::NoBlocking,
                .cleanupRetryNow = [&] { return fixture.retryNow; },
                .cancelUnreadyConnect = [restoredGuard] { restoredGuard->interruptBlockingOpenOnly(); },
                .emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); }});
            const auto loaded = restarted.initialize();
            fixture.retryNow += 60s;
            (void)restarted.tick();
            expect(loaded.record.mode == ProtectionMode::Strict && loaded.record.phase == ProtectionPhase::IdleOpen &&
                fixture.native.configuredMode == ProtectionMode::NoBlocking && api->observeOwnedBlocksAbsent(),
                "restart reinterpreted a stopped Strict preference as a requested connection");
            fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
                .peerRxObserved = true, .peerRxRequired = true};
            LocalAgentWireRequest connect;
            connect.command = LocalAgentCommand::ConnectSession;
            connect.context = context("idle-preference-next-start", "idle-preference-next-start-key");
            connect.sessionSelection = sessionSelection();
            bool selectedBeforeEngine = false;
            const auto connected = restarted.handle(actor(), connect, restarted.captureGeneration(), [&] {
                selectedBeforeEngine = restoredGuard->observeInverseProtection() && !api->observeOwnedBlocksAbsent();
                return legacySession();
            });
            expect(connected.session && connected.session->succeeded() && selectedBeforeEngine &&
                restarted.snapshot().record.phase == ProtectionPhase::OnlineProtected,
                "next explicit Start did not restore selected protection and reach Online after idle mode changes");
        }
    }
}

void immediateNoBlockingPreferenceCannotOverwriteAnAcceptedStopBeforeItsCleanup()
{
    for (const auto initialMode : {ProtectionMode::Strict, ProtectionMode::Normal, ProtectionMode::NoBlocking}) {
        Fixture fixture(initialMode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "immediate Stop preference init");
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("immediate-preference-stop", "immediate-preference-stop-key");
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); })), "immediate preference Stop was not accepted");
        // No tick is allowed between Stop and mode choice: that request used
        // to replace the still-authoritative release with another generation.
        LocalAgentWireRequest mode;
        mode.command = LocalAgentCommand::SetProtectionMode;
        mode.context = context("immediate-preference-no-blocking", "immediate-preference-no-blocking-key");
        mode.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::NoBlocking};
        const auto selected = fixture.coordinator.handle(actor(), mode, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        const auto durable = fixture.store.load();
        expect(selected.protection && selected.protection->error == ProtectionError::None && durable.loaded() &&
            durable.record->mode == ProtectionMode::NoBlocking && durable.record->phase == ProtectionPhase::IdleOpen &&
            !durable.record->pendingTransition && !fixture.native.observation.nativeOwnedGuard,
            "immediate NoBlocking preference falsely acknowledged or corrupted the accepted Stop cleanup generation");
        fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
            .peerRxObserved = true, .peerRxRequired = true};
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("start-after-immediate-preference", "start-after-immediate-preference-key");
        connect.sessionSelection = sessionSelection();
        const auto connected = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(connected.session && connected.session->succeeded() &&
            fixture.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
            "Stop -> NoBlocking -> Start retained a stale Stop persistence fence");
    }
}

void startupStopCleanupStorageFailureStillPublishesBoundedOwnerDiscovery()
{
    for (const auto mode : {ProtectionMode::Strict, ProtectionMode::Normal, ProtectionMode::NoBlocking}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "startup Stop discovery init");
        startFreshLiveNormal(fixture);
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("startup-discovery-stop", "startup-discovery-stop-key");
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); })), "startup discovery initial Stop");
        Fixture restarted(mode);
        restarted.io.files = fixture.io.files; restarted.io.ownerStop = fixture.io.ownerStop;
        restarted.io.writeFaults.assign(16U, WindowsProtectionStateFileIoError::StorageFailure);
        (void)restarted.coordinator.initialize();
        const auto discovered = restarted.coordinator.ownerReleaseStatus(actor());
        expect(discovered.available && discovered.generation.value != 0U &&
            discovered.generation == restarted.coordinator.captureGeneration(),
            "startup Stop debt left bounded owner discovery Unavailable/generation zero");
        stop.context = context("startup-discovery-stop-again", "startup-discovery-stop-again-key");
        stop.protectionMutation = ProtectionMutation{.expected = discovered.generation};
        const auto again = restarted.coordinator.handle(actor(), stop, discovered.generation, [] { return legacySession(); });
        expect(ownerStopAccepted(again) && !restarted.native.observation.nativeOwnedGuard &&
            !restarted.native.observation.selectiveGuard, "Stop immediately after failed startup cleanup was Unauthorized");
    }
}

void modePublicationFaultKeepsTheExistingConnectionAndRetriesItsExactStage()
{
    for (const auto initialMode : {ProtectionMode::Strict, ProtectionMode::Normal, ProtectionMode::NoBlocking}) {
        for (const auto requestedMode : {ProtectionMode::Strict, ProtectionMode::Normal, ProtectionMode::NoBlocking}) {
            for (unsigned fault = 0U; fault < 4U; ++fault) {
                Fixture fixture(initialMode);
                const auto row = " initialMode=" + std::to_string(static_cast<unsigned>(initialMode)) +
                    " requestedMode=" + std::to_string(static_cast<unsigned>(requestedMode)) + " fault=" + std::to_string(fault);
                expect(fixture.coordinator.initialize().error == ProtectionError::None, "mode fault init");
                startFreshLiveNormal(fixture);
                auto api = std::make_shared<SelectiveWfpApi>();
                auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
                fixture.native.guard = guard;
                fixture.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
                fixture.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
                WireGuardIpAddress selected; selected.family = WireGuardAddressFamily::Ipv4;
                selected.bytes[0] = 203U; selected.bytes[2] = 113U; selected.bytes[3] = 59U;
                expect(guard->setBlockingEnabled(initialMode != ProtectionMode::NoBlocking) &&
                    guard->setInversePolicy(true, {{selected, 32U}}) &&
                    (initialMode == ProtectionMode::NoBlocking || guard->armAndObserveGlobalGuard()), "mode fault selectors");
                resetNativeEffects(fixture);
                if (fault == 0U) fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
                else {
                    fixture.io.writeFaults.assign(fault - 1U, WindowsProtectionStateFileIoError::None);
                    fixture.io.writeFaults.insert(fixture.io.writeFaults.end(), 16U, WindowsProtectionStateFileIoError::StorageFailure);
                }
                LocalAgentWireRequest mode;
                mode.command = LocalAgentCommand::SetProtectionMode;
                mode.context = context("online-mode-publication-fault", "online-mode-publication-fault-key");
                mode.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = requestedMode};
                (void)fixture.coordinator.handle(actor(), mode, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
                expect(fixture.native.stops == 0 && guard->observeInverseProtection() && !api->observeOwnedBlocksAbsent() &&
                    fixture.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
                    "pure preference journal fault stopped the working VPN or removed requested selectors" + row +
                        describeCoordinator(fixture.coordinator.snapshot()));
                fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::None;
                fixture.io.writeFaults.clear();
                const auto repaired = fixture.coordinator.tick();
                expect(repaired.record.mode == requestedMode && repaired.record.phase == ProtectionPhase::OnlineProtected &&
                    !repaired.record.pendingTransition && fixture.native.stops == 0 && guard->observeInverseProtection(),
                    "mode publication retry changed connection intent instead of resuming the exact reducer stage" + row +
                        describeCoordinator(repaired) + " nativeMode=" + std::to_string(static_cast<unsigned>(fixture.native.configuredMode)) +
                        " stops=" + std::to_string(fixture.native.stops) + " selected=" + std::to_string(guard->observeInverseProtection()));
            }
        }
    }
}

void deferredModeRetryAdmitsTheCapturedStartAndStopCancelsItsReservedGeneration()
{
    for (const bool stopBeforeStart : {false, true}) {
        Fixture fixture(ProtectionMode::NoBlocking);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "deferred mode Start init");
        startFreshLiveNormal(fixture);
        fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
        LocalAgentWireRequest mode;
        mode.command = LocalAgentCommand::SetProtectionMode;
        mode.context = context("deferred-mode-before-start", "deferred-mode-before-start-key");
        mode.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::Normal};
        (void)fixture.coordinator.handle(actor(), mode, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        if (stopBeforeStart) {
            LocalAgentWireRequest stop;
            stop.command = LocalAgentCommand::ReleaseOwnedProtection;
            stop.context = context("stop-deferred-mode", "stop-deferred-mode-key");
            stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
            expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
                [] { return legacySession(); })), "Stop failed to cancel deferred mode publication");
            // Crash before any journal repair: the successful marker must
            // cover the older durable generation as well as its reservation.
            Fixture crash(ProtectionMode::NoBlocking);
            crash.io.files = fixture.io.files; crash.io.ownerStop = fixture.io.ownerStop;
            const auto journal = crash.store.load();
            const auto marker = crash.store.loadOwnerStop();
            expect(journal.loaded() && marker.tombstone && marker.tombstone->matches(*journal.record),
                "Stop marker missed the durable generation behind a failed mode reservation");
            expect(crash.coordinator.initialize().record.phase == ProtectionPhase::IdleOpen && crash.native.arms == 0,
                "crash replayed a mode decision whose connection had already been stopped");
        }
        fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::None;
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("captured-start-after-deferred-mode", "captured-start-after-deferred-mode-key");
        connect.sessionSelection = sessionSelection();
        const auto capturedBeforeRecovery = fixture.coordinator.captureGeneration();
        unsigned legacyCalls = 0U;
        const auto response = fixture.coordinator.handle(actor(), connect, capturedBeforeRecovery, [&] {
            ++legacyCalls; return legacySession();
        });
        expect(response.session && response.session->succeeded() && legacyCalls == 1U &&
            fixture.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
            "internal deferred-mode/Stop recovery invalidated the same authenticated captured Start stopBeforeStart=" +
                std::to_string(stopBeforeStart) + " captured=" + std::to_string(capturedBeforeRecovery.value) +
                " legacyCalls=" + std::to_string(legacyCalls) + " responseError=" + std::to_string(static_cast<unsigned>(response.error)) +
                " protectionError=" + std::to_string(response.protection ? static_cast<unsigned>(response.protection->error) : 255U) +
                describeCoordinator(fixture.coordinator.snapshot()));
    }
}

void deferredNoBlockingCompletionAndStopRetireOnlyTheirOwnSuppression()
{
    for (unsigned path = 0U; path < 3U; ++path) {
        Fixture fixture(ProtectionMode::Strict);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "deferred NoBlocking latch init");
        startFreshLiveNormal(fixture);
        LocalAgentWireRequest mode;
        mode.command = LocalAgentCommand::SetProtectionMode;
        mode.context = context("deferred-no-block-latch", "deferred-no-block-latch-key");
        mode.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::NoBlocking};
        if (path == 2U) fixture.native.configureError = ProtectionError::RecoveryRequired;
        else fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
        (void)fixture.coordinator.handle(actor(), mode, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        fixture.native.configureError = ProtectionError::None;
        if (path == 1U) {
            LocalAgentWireRequest stop;
            stop.command = LocalAgentCommand::ReleaseOwnedProtection;
            stop.context = context("stop-deferred-no-block-latch", "stop-deferred-no-block-latch-key");
            stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
            expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
                [] { return legacySession(); })), "Stop did not supersede deferred NoBlocking");
        }
        fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::None;
        (void)fixture.coordinator.tick();
        const auto beforeStrict = fixture.coordinator.snapshot();
        const auto armsBeforeStrict = fixture.native.arms;
        mode.context = context("strict-after-no-block-latch", "strict-after-no-block-latch-key");
        mode.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::Strict};
        const auto strict = fixture.coordinator.handle(actor(), mode, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        const auto afterStrict = fixture.coordinator.snapshot();
        expect(strict.protection && strict.protection->error == ProtectionError::None, "Strict after NoBlocking retry refused path=" +
            std::to_string(path) + " error=" + std::to_string(strict.protection ? static_cast<unsigned>(strict.protection->error) : 255U) +
            " before=" + std::to_string(static_cast<unsigned>(beforeStrict.error)) + ":" + std::to_string(beforeStrict.record.generation.value) +
            ":" + std::to_string(static_cast<unsigned>(beforeStrict.record.phase)) + ":" + std::to_string(beforeStrict.record.pendingTransition.has_value()) +
            " after=" + std::to_string(static_cast<unsigned>(afterStrict.error)) + ":" + std::to_string(afterStrict.record.generation.value) +
            ":" + std::to_string(static_cast<unsigned>(afterStrict.record.phase)) + ":" + std::to_string(static_cast<unsigned>(afterStrict.storageError)) +
            " nativeMode=" + std::to_string(static_cast<unsigned>(fixture.native.configuredMode)) +
            " guard=" + std::to_string(fixture.native.observation.nativeOwnedGuard) +
            " arms=" + std::to_string(fixture.native.arms - armsBeforeStrict));
        if (path == 1U) {
            expect(!fixture.native.observation.nativeOwnedGuard, "post-Stop Strict preference rearmed without Start");
            LocalAgentWireRequest start;
            start.command = LocalAgentCommand::ConnectSession;
            start.context = context("strict-start-after-no-block-stop", "strict-start-after-no-block-stop-key");
            start.sessionSelection = sessionSelection();
            expect(fixture.coordinator.handle(actor(), start, fixture.coordinator.captureGeneration(),
                [] { return legacySession(); }).session->succeeded(), "new Strict Start inherited a cancelled NoBlocking latch");
        }
        fixture.native.readiness = {};
        (void)fixture.coordinator.tick();
        expect(fixture.native.observation.nativeOwnedGuard && fixture.native.configuredMode == ProtectionMode::Strict,
            "completed/refused/cancelled NoBlocking latch suppressed a later Strict connection path=" + std::to_string(path) +
                describeCoordinator(fixture.coordinator.snapshot()) + " nativeMode=" +
                std::to_string(static_cast<unsigned>(fixture.native.configuredMode)) +
                " nativeOwnedGuard=" + std::to_string(fixture.native.observation.nativeOwnedGuard));
    }
}

void olderDeferredNoBlockingCompletionCannotClearANewerWaitingRequest()
{
    Fixture fixture(ProtectionMode::Strict);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "overlapping NoBlocking latch init");
    startFreshLiveNormal(fixture);
    LocalAgentWireRequest first;
    first.command = LocalAgentCommand::SetProtectionMode;
    first.context = context("old-no-block-latch", "old-no-block-latch-key");
    first.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::NoBlocking};
    fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
    (void)fixture.coordinator.handle(actor(), first, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::None;
    std::promise<void> newerFastEntered;
    auto newerFast = newerFastEntered.get_future();
    std::atomic<bool> newerAdmitted{false}, newerConfigured{false}, newerSerialized{false}, wrongArm{false};
    unsigned newerAdmissions = 0U;
    fixture.native.onAdmit = [&](const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest& request,
        const JournalRecord&, const Generation&) {
        if (request.context.requestId == "new-no-block-latch") {
            ++newerAdmissions;
            newerAdmitted.store(true, std::memory_order_release);
            if (newerAdmissions == 3U) newerSerialized.store(true, std::memory_order_release);
        }
        return ProtectionError::None;
    };
    fixture.native.onConfigure = [&](const ProtectionMode mode) {
        if (mode == ProtectionMode::NoBlocking && newerAdmitted.load(std::memory_order_acquire) &&
            !newerConfigured.exchange(true, std::memory_order_acq_rel)) newerFastEntered.set_value();
    };
    fixture.native.onArm = [&](Generation) {
        if (newerConfigured.load(std::memory_order_acquire) && !newerSerialized.load(std::memory_order_acquire))
            wrongArm.store(true, std::memory_order_release);
    };
    std::future<LocalAgentWireResponse> newer;
    bool launched = false;
    fixture.io.onWrite = [&](WindowsProtectionStateFile, std::span<const std::uint8_t>) {
        if (launched) return;
        launched = true;
        newer = std::async(std::launch::async, [&] {
            LocalAgentWireRequest request;
            request.command = LocalAgentCommand::SetProtectionMode;
            request.context = context("new-no-block-latch", "new-no-block-latch-key");
            const auto captured = fixture.coordinator.captureGeneration();
            request.protectionMutation = ProtectionMutation{.expected = captured, .mode = ProtectionMode::NoBlocking};
            return fixture.coordinator.handle(actor(), request, captured, [] { return legacySession(); });
        });
        expect(newerFast.wait_for(2s) == std::future_status::ready, "newer NoBlocking fast request did not reach native suppression");
    };
    LocalAgentWireRequest strict;
    strict.command = LocalAgentCommand::SetProtectionMode;
    strict.context = context("strict-retries-old-no-block", "strict-retries-old-no-block-key");
    strict.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::Strict};
    const auto response = fixture.coordinator.handle(actor(), strict, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(newer.valid(), "overlapping NoBlocking test did not execute a journal write/launch newer request launched=" +
        std::to_string(launched) + " newerAdmissions=" + std::to_string(newerAdmissions) +
        " responseError=" + std::to_string(response.protection ? static_cast<unsigned>(response.protection->error) : 255U) +
        describeCoordinator(fixture.coordinator.snapshot()));
    const auto newerResponse = newer.get();
    fixture.io.onWrite = {}; fixture.native.onAdmit = {}; fixture.native.onConfigure = {}; fixture.native.onArm = {};
    // The newer authenticated NoBlocking intent suppresses this intermediate
    // Strict arm. Its RPC must truthfully report Open/RecoveryRequired rather
    // than claiming OnlineProtected while that newer publication is pending.
    expect(response.protection && response.protection->available && response.protection->mode == ProtectionMode::Strict &&
        response.protection->error == ProtectionError::RecoveryRequired &&
        response.protection->phase == ProtectionPhase::RecoveryProtected && response.protection->observed == ProtectionObservation::Open,
        "suppressed intermediate Strict response was not truthful error=" +
            std::to_string(response.protection ? static_cast<unsigned>(response.protection->error) : 255U) +
            " phase=" + std::to_string(response.protection ? static_cast<unsigned>(response.protection->phase) : 255U) +
            " observed=" + std::to_string(response.protection ? static_cast<unsigned>(response.protection->observed) : 255U));
    expect(newerResponse.protection && newerResponse.protection->error == ProtectionError::None,
        "newer NoBlocking publication failed error=" +
            std::to_string(newerResponse.protection ? static_cast<unsigned>(newerResponse.protection->error) : 255U));
    expect(!wrongArm.load(std::memory_order_acquire) &&
        fixture.coordinator.snapshot().record.mode == ProtectionMode::NoBlocking && !fixture.native.observation.nativeOwnedGuard,
        "an older deferred completion cleared the newer NoBlocking identity before its serialized publication");
}

void authenticatedStartupRequestRestoresSelectorsBeforeModeAndWithinItsOriginalLease()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        Fixture live(mode);
        expect(live.coordinator.initialize().error == ProtectionError::None, "startup selector recovery init");
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("request-before-startup-read-fault", "request-before-startup-read-fault-key");
        connect.sessionSelection = sessionSelection();
        expect(live.coordinator.handle(actor(), connect, live.coordinator.captureGeneration(),
            [] { return legacySession(LocalAgentError::Unavailable); }).session.has_value(), "startup selector pending request");
        const auto deadline = live.coordinator.snapshot().record.recoveryDeadlineElapsedMs;
        Fixture restarted(ProtectionMode::NoBlocking);
        restarted.io.files = live.io.files;
        restarted.native.now = live.native.now; restarted.native.now.bootElapsedMs += 5'000U;
        restarted.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
        expect(!restarted.store.load().loaded(), "bootstrap first read did not fail");
        restarted.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::None;
        auto api = std::make_shared<SelectiveWfpApi>();
        auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
        restarted.native.guard = guard;
        guard->deferSelectivePolicyRestoration();
        unsigned callbacks = 0U;
        restarted.startupRecovery = [&] {
            ++callbacks;
            expect(restarted.coordinator.captureGeneration().value != 0U,
                "authenticated requested authority was unavailable before restoration mode=" + std::to_string(static_cast<unsigned>(mode)));
            WireGuardIpAddress selected; selected.family = WireGuardAddressFamily::Ipv4;
            selected.bytes[0] = 203U; selected.bytes[2] = 113U; selected.bytes[3] = 79U;
            expect(guard->setInversePolicy(true, {{selected, 32U}}), "bootstrap selected restore failed");
            guard->completeSelectivePolicyRestoration();
            return ProtectionError::None;
        };
        const auto restored = restarted.coordinator.initialize();
        expect(callbacks == 1U && retainsReconnectProtection(restored.record) && guard->observeInverseProtection() &&
            restored.record.recoveryDeadlineElapsedMs == deadline,
            "authenticated retry configured mode before requested selectors were restored mode=" + std::to_string(static_cast<unsigned>(mode)) +
                " callbacks=" + std::to_string(callbacks) + " error=" + std::to_string(static_cast<unsigned>(restored.error)) +
                " selected=" + std::to_string(guard->observeInverseProtection()) +
                " deadline=" + std::to_string(restored.record.recoveryDeadlineElapsedMs.value_or(0U)) +
                " expectedDeadline=" + std::to_string(deadline.value_or(0U)));
        if (mode == ProtectionMode::Normal) {
            restarted.retryNow += 40s; restarted.native.now.bootElapsedMs += 40'000U;
            expect(restarted.coordinator.tick().record.phase == ProtectionPhase::IdleOpen && api->observeOwnedBlocksAbsent(),
                "startup selector restoration renewed the original Normal window or retained selected BLOCK after expiry");
        }
    }
}

void explicitOwnerStopDoesNotWaitForStartupRecoveryInAnyMode()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        Fixture live(mode);
        expect(live.coordinator.initialize().error == ProtectionError::None, "held startup Stop source init");
        LocalAgentWireRequest start;
        start.command = LocalAgentCommand::ConnectSession;
        start.context = context("requested-before-held-startup", "requested-before-held-startup-key");
        start.sessionSelection = sessionSelection();
        (void)live.coordinator.handle(actor(), start, live.coordinator.captureGeneration(),
            [] { return legacySession(LocalAgentError::Unavailable); });
        Fixture restarted(ProtectionMode::NoBlocking);
        restarted.io.files = live.io.files; restarted.native.now = live.native.now;
        restarted.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
            .preexistingGuard = true, .nativeOwnedGuard = true, .selectiveGuard = true};
        std::promise<void> entered, release;
        const auto enteredFuture = entered.get_future();
        const auto released = release.get_future().share();
        restarted.startupRecovery = [&] { entered.set_value(); released.wait(); return ProtectionError::None; };
        auto initialization = std::async(std::launch::async, [&] { return restarted.coordinator.initialize(); });
        if (enteredFuture.wait_for(2s) != std::future_status::ready) {
            release.set_value(); initialization.wait();
            expect(false, "startup callback did not hold its coordinator mutex");
        }
        const auto owner = restarted.coordinator.ownerReleaseStatus(actor());
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("owner-stop-during-startup", "owner-stop-during-startup-key");
        stop.protectionMutation = ProtectionMutation{.expected = owner.generation};
        auto stopping = std::async(std::launch::async, [&] {
            return restarted.coordinator.handle(actor(), stop, owner.generation, [] { return legacySession(); });
        });
        const bool bounded = stopping.wait_for(1s) == std::future_status::ready;
        release.set_value();
        const auto response = stopping.get();
        (void)initialization.get();
        expect(owner.available && owner.generation.value != 0U && bounded && ownerStopAccepted(response) &&
            !restarted.native.observation.nativeOwnedGuard && !restarted.native.observation.selectiveGuard && restarted.native.arms == 0,
            "Stop waited for startup recovery or late recovery rearmed owned blocks mode=" + std::to_string(static_cast<unsigned>(mode)) +
                " available=" + std::to_string(owner.available) + " bounded=" + std::to_string(bounded));
        restarted.startupRecovery = {};
        (void)restarted.coordinator.tick();
        restarted.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
            .peerRxObserved = true, .peerRxRequired = true};
        start.context = context("new-start-after-held-startup-stop", "new-start-after-held-startup-stop-key");
        const auto next = restarted.coordinator.handle(actor(), start, restarted.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(next.session && next.session->succeeded() && restarted.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
            "Stop during startup prevented the next explicit Start mode=" + std::to_string(static_cast<unsigned>(mode)));
    }
}

void transientReconnectRefusalPreservesTheOriginalNormalWindow()
{
    Fixture fixture(ProtectionMode::Normal);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "transient reconnect init");
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("transient-reconnect-start", "transient-reconnect-start-key");
    connect.sessionSelection = sessionSelection();
    expect(fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(),
        [] { return legacySession(); }).session->succeeded(), "transient reconnect pending Start");
    const auto deadline = fixture.coordinator.snapshot().record.recoveryDeadlineElapsedMs;
    fixture.io.writeFaults = {WindowsProtectionStateFileIoError::StorageFailure};
    (void)protectedCleanup(fixture, "transient-reconnect-first-refusal");
    fixture.connectionAdmissionError = ProtectionError::RecoveryRequired;
    connect.context = context("transient-reconnect-admission-refusal", "transient-reconnect-admission-refusal-key");
    (void)fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(retainsReconnectProtection(fixture.coordinator.snapshot().record) &&
        fixture.coordinator.snapshot().record.recoveryDeadlineElapsedMs == deadline && fixture.native.observation.nativeOwnedGuard &&
        fixture.native.failureReleases == 0, "transient cmd39/admission refusal terminated a valid 45-second Normal request");
    fixture.connectionAdmissionError = ProtectionError::None;
    fixture.retryNow += 45s; fixture.native.now.bootElapsedMs += 45'000U;
    expect(fixture.coordinator.tick().record.phase == ProtectionPhase::IdleOpen && !fixture.native.observation.nativeOwnedGuard,
        "transient refusal incorrectly extended the first Normal window");
}

void blockingModeRetriesPendingBootstrapReadbackAfterAnOpenOnlyPreference()
{
    for (const bool selected : {false, true}) {
        Fixture live(ProtectionMode::Strict);
        expect(live.coordinator.initialize().error == ProtectionError::None, "pending bootstrap mode init");
        LocalAgentWireRequest start;
        start.command = LocalAgentCommand::ConnectSession;
        start.context = context("strict-request-before-bootstrap-fault", "strict-request-before-bootstrap-fault-key");
        start.sessionSelection = sessionSelection();
        (void)live.coordinator.handle(actor(), start, live.coordinator.captureGeneration(),
            [] { return legacySession(LocalAgentError::Unavailable); });
        Fixture restarted(ProtectionMode::NoBlocking);
        restarted.io.files = live.io.files;
        auto api = std::make_shared<SelectiveWfpApi>();
        auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
        restarted.native.guard = guard;
        guard->deferSelectivePolicyRestoration();
        unsigned callbacks = 0U;
        bool firstPublicationReadbackFailed = false;
        restarted.startupRecovery = [&] {
            ++callbacks;
            const auto durable = restarted.store.load();
            if (!durable.loaded()) return ProtectionError::RecoveryRequired;
            const bool global = durable.record->mode != ProtectionMode::NoBlocking;
            guard->setBootstrapGlobalProtectionRequested(global);
            WireGuardIpAddress destination; destination.family = WireGuardAddressFamily::Ipv4;
            destination.bytes[0] = 203U; destination.bytes[2] = 113U; destination.bytes[3] = 89U;
            // Initialization observes the preexisting policy before this
            // callback. Inject at the publication under test, after those
            // unrelated observations have completed.
            if (callbacks == 1U) api->readbackFaults = 1U;
            if (!guard->setInversePolicy(selected, selected ? std::vector<WireGuardIpPrefix>{{destination, 32U}}
                    : std::vector<WireGuardIpPrefix>{})) {
                if (callbacks == 1U) firstPublicationReadbackFailed = true;
                return ProtectionError::CleanupRequired;
            }
            guard->completeSelectivePolicyRestoration();
            return ProtectionError::None;
        };
        const auto boot = restarted.coordinator.initialize();
        expect(boot.error == ProtectionError::CleanupRequired && callbacks == 1U && firstPublicationReadbackFailed &&
            !api->observeOwnedBlocksAbsent(),
            "first bootstrap readback failure did not preserve requested native block selected=" + std::to_string(selected) +
                " error=" + std::to_string(static_cast<unsigned>(boot.error)) + " callbacks=" + std::to_string(callbacks) +
                " faultedPublication=" + std::to_string(firstPublicationReadbackFailed) +
                " block=" + std::to_string(!api->observeOwnedBlocksAbsent()));
        LocalAgentWireRequest mode;
        mode.command = LocalAgentCommand::SetProtectionMode;
        mode.context = context("open-mode-after-bootstrap-readback", "open-mode-after-bootstrap-readback-key");
        mode.protectionMutation = ProtectionMutation{.expected = restarted.coordinator.captureGeneration(), .mode = ProtectionMode::NoBlocking};
        expect(restarted.coordinator.handle(actor(), mode, restarted.coordinator.captureGeneration(),
            [] { return legacySession(); }).protection->error == ProtectionError::None,
            "open-only mode after bootstrap readback failed selected=" + std::to_string(selected));
        mode.context = context("strict-mode-after-bootstrap-readback", "strict-mode-after-bootstrap-readback-key");
        mode.protectionMutation = ProtectionMutation{.expected = restarted.coordinator.captureGeneration(), .mode = ProtectionMode::Strict};
        const auto strict = restarted.coordinator.handle(actor(), mode, restarted.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(strict.protection && strict.protection->error == ProtectionError::None && callbacks == 2U &&
            retainsReconnectProtection(restarted.coordinator.snapshot().record) && !api->observeOwnedBlocksAbsent(),
            "Strict could not retire bootstrap restoration debt left behind by NoBlocking selected=" + std::to_string(selected) +
                " error=" + std::to_string(strict.protection ? static_cast<unsigned>(strict.protection->error) : 255U) +
                " callbacks=" + std::to_string(callbacks));
    }
}

void onlineRestartJournalReservationFaultStillStartsBoundedNormalProtection()
{
    for (unsigned writeCut = 0U; writeCut < 3U; ++writeCut) {
        Fixture live(ProtectionMode::Normal);
        expect(live.coordinator.initialize().error == ProtectionError::None, "Online crash journal fault init");
        startFreshLiveNormal(live);
        Fixture restarted(ProtectionMode::NoBlocking);
        restarted.io.files = live.io.files; restarted.native.now = live.native.now;
        restarted.io.writeFaults.assign(writeCut, WindowsProtectionStateFileIoError::None);
        restarted.io.writeFaults.push_back(WindowsProtectionStateFileIoError::StorageFailure);
        bool boundedBeforeArm = false;
        restarted.native.onArm = [&](Generation) {
            boundedBeforeArm = restarted.coordinator.captureGeneration().value != 0U;
        };
        const auto restored = restarted.coordinator.initialize();
        restarted.native.onArm = {};
        expect(boundedBeforeArm && retainsReconnectProtection(restored.record) && restored.record.recoveryDeadlineElapsedMs &&
            *restored.record.recoveryDeadlineElapsedMs == restarted.native.now.bootElapsedMs + 45'000U &&
            restarted.native.observation.nativeOwnedGuard,
            "journal reservation fault left an authenticated Online request unguarded after crash cut=" + std::to_string(writeCut) +
                " error=" + std::to_string(static_cast<unsigned>(restored.error)) + " bounded=" + std::to_string(boundedBeforeArm) +
                " guard=" + std::to_string(restarted.native.observation.nativeOwnedGuard) +
                " deadline=" + std::to_string(restored.record.recoveryDeadlineElapsedMs.value_or(0U)));
        restarted.retryNow += 44s; restarted.native.now.bootElapsedMs += 44'000U;
        (void)restarted.coordinator.tick();
        expect(restarted.native.observation.nativeOwnedGuard, "Online crash write retry released before its original deadline");
        restarted.retryNow += 1s; restarted.native.now.bootElapsedMs += 1'000U;
        expect(restarted.coordinator.tick().record.phase == ProtectionPhase::IdleOpen && !restarted.native.observation.nativeOwnedGuard,
            "Online crash journal failure extended the bounded Normal window");
    }
    Fixture live(ProtectionMode::Normal);
    expect(live.coordinator.initialize().error == ProtectionError::None, "carried crash budget init");
    startFreshLiveNormal(live);
    Fixture retrying(ProtectionMode::NoBlocking);
    retrying.io.files = live.io.files; retrying.native.now = live.native.now;
    retrying.io.writeFaults.assign(128U, WindowsProtectionStateFileIoError::StorageFailure);
    const auto first = retrying.coordinator.initialize();
    const auto originalDeadline = first.record.recoveryDeadlineElapsedMs;
    expect(originalDeadline && retrying.native.observation.nativeOwnedGuard, "persistent write fault had no bounded request");
    retrying.retryNow += 20s; retrying.native.now.bootElapsedMs += 20'000U;
    retrying.io.writeFaults.clear();
    const auto repaired = retrying.coordinator.tick();
    expect(repaired.record.recoveryDeadlineElapsedMs == originalDeadline, "successful reservation repair renewed the first crash deadline=" +
        std::to_string(repaired.record.recoveryDeadlineElapsedMs.value_or(0U)) + " expected=" + std::to_string(originalDeadline.value_or(0U)));
    Fixture crashedAgain(ProtectionMode::NoBlocking);
    crashedAgain.io.files = retrying.io.files; crashedAgain.native.now = retrying.native.now;
    const auto afterCrash = crashedAgain.coordinator.initialize();
    expect(afterCrash.record.recoveryDeadlineElapsedMs == originalDeadline && crashedAgain.native.observation.nativeOwnedGuard,
        "second crash lost the original repaired deadline");
    crashedAgain.retryNow += 25s; crashedAgain.native.now.bootElapsedMs += 25'000U;
    expect(crashedAgain.coordinator.tick().record.phase == ProtectionPhase::IdleOpen && !crashedAgain.native.observation.nativeOwnedGuard,
        "repaired journal plus another crash extended protection beyond the first 45 seconds");
}

void normalLeaseTimerNeverRunsBlockingStartupOrModeRecovery()
{
    Fixture live(ProtectionMode::Normal);
    expect(live.coordinator.initialize().error == ProtectionError::None, "timer recovery source init");
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("timer-recovery-initial-request", "timer-recovery-initial-request-key");
    connect.sessionSelection = sessionSelection();
    (void)live.coordinator.handle(actor(), connect, live.coordinator.captureGeneration(), [] { return legacySession(); });
    const auto deadline = live.coordinator.snapshot().record.recoveryDeadlineElapsedMs;
    for (const bool firstJournalLoadFailed : {false, true}) {
        Fixture restarted(ProtectionMode::NoBlocking);
        restarted.io.files = live.io.files; restarted.native.now = live.native.now;
        restarted.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
            .preexistingGuard = true, .nativeOwnedGuard = true};
        unsigned callbacks = 0U;
        restarted.startupRecovery = [&] { ++callbacks; return ProtectionError::CleanupRequired; };
        if (firstJournalLoadFailed)
            restarted.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
        (void)restarted.coordinator.initialize();
        restarted.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::None;
        const auto callbacksAfterWorker = callbacks;
        restarted.retryNow += 5s; restarted.native.now.bootElapsedMs += 5'000U;
        const auto tick = restarted.coordinator.tick();
        expect(callbacks == callbacksAfterWorker && retainsReconnectProtection(tick.record) &&
            tick.record.recoveryDeadlineElapsedMs == deadline,
            "the sole Normal deadline timer executed blocking startup recovery firstLoadFault=" + std::to_string(firstJournalLoadFailed) +
                " callbacks=" + std::to_string(callbacks) + " expected=" + std::to_string(callbacksAfterWorker) +
                " deadline=" + std::to_string(tick.record.recoveryDeadlineElapsedMs.value_or(0U)));
        if (firstJournalLoadFailed) {
            restarted.startupRecovery = [&] { ++callbacks; return ProtectionError::None; };
            connect.context = context("worker-retries-authenticated-startup", "worker-retries-authenticated-startup-key");
            const auto worker = restarted.coordinator.handle(actor(), connect, restarted.coordinator.captureGeneration(), [] { return legacySession(); });
            expect(worker.session && worker.session->succeeded() && callbacks == callbacksAfterWorker + 1U,
                "the admitted Connect worker could not finish recovery deferred by the timer callbacks=" + std::to_string(callbacks) +
                    " expected=" + std::to_string(callbacksAfterWorker + 1U));
        }
        restarted.retryNow += 40s; restarted.native.now.bootElapsedMs += 40'000U;
        expect(restarted.coordinator.tick().record.phase == ProtectionPhase::IdleOpen && !restarted.native.observation.nativeOwnedGuard,
            "deferred startup recovery occupied the deadline executor or renewed its original lease firstLoadFault=" +
                std::to_string(firstJournalLoadFailed));
    }
    Fixture pendingMode(ProtectionMode::NoBlocking);
    expect(pendingMode.coordinator.initialize().error == ProtectionError::None, "timer pending mode init");
    connect.context = context("timer-mode-pending-start", "timer-mode-pending-start-key");
    (void)pendingMode.coordinator.handle(actor(), connect, pendingMode.coordinator.captureGeneration(), [] { return legacySession(); });
    pendingMode.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
    LocalAgentWireRequest mode;
    mode.command = LocalAgentCommand::SetProtectionMode;
    mode.context = context("timer-deferred-normal-mode", "timer-deferred-normal-mode-key");
    mode.protectionMutation = ProtectionMutation{.expected = pendingMode.coordinator.captureGeneration(), .mode = ProtectionMode::Normal};
    (void)pendingMode.coordinator.handle(actor(), mode, pendingMode.coordinator.captureGeneration(), [] { return legacySession(); });
    pendingMode.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::None;
    unsigned nativeModeCalls = 0U;
    pendingMode.native.onConfigure = [&](ProtectionMode) { ++nativeModeCalls; };
    (void)pendingMode.coordinator.tick();
    expect(nativeModeCalls == 0U, "the sole Normal deadline timer executed deferred native mode recovery nativeModeCalls=" +
        std::to_string(nativeModeCalls) + describeCoordinator(pendingMode.coordinator.snapshot()) + " nativeMode=" +
        std::to_string(static_cast<unsigned>(pendingMode.native.configuredMode)));
    pendingMode.native.onConfigure = {};
}

void completedNormalRequestCertificateSurvivesAnotherModePreferenceAndRestart()
{
    for (const auto preference : {ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        Fixture fixture(ProtectionMode::Normal);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "cross-mode certificate init");
        startFreshLiveNormal(fixture);
        expect(protectedCleanup(fixture, "cross-mode-terminal-command39").protection->error == ProtectionError::None,
            "cross-mode terminal command39");
        const auto epoch = fixture.coordinator.snapshot().reconnectEpoch;
        fixture.native.readiness = {};
        fixture.retryNow += 45s; fixture.native.now.bootElapsedMs += 45'000U;
        (void)fixture.coordinator.tick();
        LocalAgentWireRequest mode;
        mode.command = LocalAgentCommand::SetProtectionMode;
        mode.context = context("cross-mode-terminal-preference", "cross-mode-terminal-preference-key");
        mode.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = preference};
        const auto changed = fixture.coordinator.handle(actor(), mode, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(changed.protection && changed.protection->error == ProtectionError::None &&
            changed.protection->mode == preference && !fixture.native.observation.nativeOwnedGuard,
            "terminal Normal interruption prevented an open-only mode preference");
        Fixture restarted(ProtectionMode::NoBlocking);
        restarted.io.files = fixture.io.files; restarted.native.now = fixture.native.now;
        const auto restored = restarted.coordinator.initialize();
        const auto proof = restarted.coordinator.reconnectStatus(actor(), epoch);
        expect(restored.record.mode == preference && restored.record.phase == ProtectionPhase::IdleOpen &&
            proof.normalRequestReleased && proof.observed == ProtectionObservation::Open && !restarted.native.observation.nativeOwnedGuard,
            "new preference hid the durable ended Normal request or rearmed it during restart");
        const auto currentGenerationProof = restarted.coordinator.reconnectStatus(actor(), restarted.coordinator.captureGeneration());
        auto unrelatedGeneration = restarted.coordinator.captureGeneration(); ++unrelatedGeneration.value;
        expect(currentGenerationProof.normalRequestReleased && currentGenerationProof.observed == ProtectionObservation::Open &&
            restarted.coordinator.reconnectStatus(actor(), unrelatedGeneration).error == ProtectionError::StaleGeneration,
            "ended command39 request lacked exact current-generation proof or admitted an unrelated generation");
    }
}

void initialNormalDeadlineReleasesSelectedPolicyAndTheNextStartRestoresIt()
{
    for (const auto appMode : {SplitTunnelMode::Off, SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        Fixture fixture(ProtectionMode::Normal);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "initial Normal selective deadline init");
        expect(fixture.coordinator.reconnectStatus(actor(), fixture.coordinator.captureGeneration()).error == ProtectionError::StaleGeneration,
            "a virgin IdleOpen generation falsely proved an initial Normal terminal release");
        auto api = std::make_shared<SelectiveWfpApi>();
        auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
        fixture.native.guard = guard;
        fixture.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
        fixture.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
        guard->stopConnectionProtection();
        WireGuardIpAddress remote; remote.family = WireGuardAddressFamily::Ipv4;
        remote.bytes[0] = 203U; remote.bytes[2] = 113U; remote.bytes[3] = 39U;
        expect(guard->setBlockingEnabled(false) && guard->setApplicationPolicy(appMode, appMode == SplitTunnelMode::Off
                ? std::vector<std::string>{} : std::vector<std::string>{"C:\\Apps\\Selected.exe"}) &&
            guard->setInversePolicy(true, {{remote, 32U}}), "initial Normal selective deadline policy");
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("initial-normal-selective-start", "initial-normal-selective-start-key");
        connect.sessionSelection = sessionSelection();
        expect(fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); }).session->succeeded() && guard->observeInverseProtection(),
            "initial Normal Start failed to protect requested selectors");
        fixture.retryNow += 45s;
        fixture.native.now.bootElapsedMs += 45'000U;
        const auto expired = fixture.coordinator.tick();
        expect(expired.record.phase == ProtectionPhase::IdleOpen && api->observeOwnedBlocksAbsent() &&
            !guard->observeInverseProtection(), "initial Normal deadline left selected BLOCK after terminal Disconnected");
        const auto terminalGeneration = fixture.coordinator.captureGeneration();
        const auto proof = fixture.coordinator.reconnectStatus(actor(), terminalGeneration);
        auto staleGeneration = terminalGeneration; ++staleGeneration.value;
        expect(proof.normalRequestReleased && proof.observed == ProtectionObservation::Open && proof.phase == ProtectionPhase::IdleOpen &&
            fixture.coordinator.reconnectStatus(actor(), staleGeneration).error == ProtectionError::StaleGeneration,
            "initial Normal terminal lookup lacked exact current-generation native release proof");
        LocalAgentWireRequest release;
        release.command = LocalAgentCommand::ReleaseOwnedProtection;
        release.context = context("initial-normal-explicit-fresh-start", "initial-normal-explicit-fresh-start-key");
        release.protectionMutation = ProtectionMutation{.expected = terminalGeneration};
        expect(ownerStopAccepted(fixture.coordinator.handle(actor(), release, terminalGeneration, [] { return legacySession(); })),
            "initial Normal explicit Start could not retire its authenticated terminal request");
        fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
            .peerRxObserved = true, .peerRxRequired = true};
        connect.context = context("next-normal-selective-start", "next-normal-selective-start-key");
        bool protectedAtEngine = false;
        const auto restarted = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
            protectedAtEngine = guard->observeInverseProtection(); return legacySession();
        });
        expect(restarted.session && restarted.session->succeeded() && protectedAtEngine &&
            fixture.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
            "Normal terminal selected release prevented the next protected Start");
        expect(fixture.coordinator.reconnectStatus(actor(), terminalGeneration).error == ProtectionError::StaleGeneration,
            "an old initial Normal terminal generation survived a newer successful Start");
    }
}

void admittedInitialAndOnlineRequestsKeepSelectorsThroughFailureAndCrash()
{
    for (const auto mode : {ProtectionMode::Strict, ProtectionMode::Normal, ProtectionMode::NoBlocking}) {
        for (const auto appMode : {SplitTunnelMode::Off, SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
            for (const bool onlineBeforeCrash : {false, true}) {
                Fixture fixture(mode);
                expect(fixture.coordinator.initialize().error == ProtectionError::None, "requested crash init");
                auto api = std::make_shared<SelectiveWfpApi>();
                auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
                fixture.native.guard = guard;
                fixture.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
                fixture.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
                guard->stopConnectionProtection();
                WireGuardIpAddress remote; remote.family = WireGuardAddressFamily::Ipv4;
                remote.bytes[0] = 203U; remote.bytes[2] = 113U; remote.bytes[3] = 49U;
                const auto configure = [&](const std::shared_ptr<WindowsWireGuardWfpLeakGuard>& target) {
                    return target->setApplicationPolicy(appMode, appMode == SplitTunnelMode::Off
                            ? std::vector<std::string>{} : std::vector<std::string>{"C:\\Apps\\Selected.exe"}) &&
                        target->setInversePolicy(true, {{remote, 32U}});
                };
                expect(guard->setBlockingEnabled(false) && configure(guard), "requested crash policy");
                fixture.native.readiness = {.engineAccepted = onlineBeforeCrash, .nativeHandshakeFresh = onlineBeforeCrash,
                    .peerRxObserved = onlineBeforeCrash, .peerRxRequired = true};
                LocalAgentWireRequest connect;
                connect.command = LocalAgentCommand::ConnectSession;
                connect.context = context("requested-crash-first", "requested-crash-first-key");
                connect.sessionSelection = sessionSelection();
                (void)fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
                    return legacySession(onlineBeforeCrash ? LocalAgentError::None : LocalAgentError::Rejected);
                });
                const auto before = fixture.coordinator.snapshot();
                expect(guard->observeInverseProtection() && !api->observeOwnedBlocksAbsent() &&
                    (onlineBeforeCrash ? before.record.phase == ProtectionPhase::OnlineProtected &&
                        !retainsReconnectProtection(before.record) && !before.record.recoveryDeadlineElapsedMs
                        : retainsReconnectProtection(before.record)),
                    "initial failure lost requested selectors or Online retained an old Normal deadline");
                auto restoredGuard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
                expect(restoredGuard->setBlockingEnabled(false) && configure(restoredGuard) &&
                    restoredGuard->observeInverseProtection(), "bootstrap lost requested selected BLOCK");
                Fixture restarted(mode);
                restarted.io.files = fixture.io.files; restarted.io.ownerStop = fixture.io.ownerStop;
                restarted.native.guard = restoredGuard;
                restarted.cancelUnreadyConnect = [restoredGuard] { restoredGuard->interruptBlockingOpenOnly(); };
                restarted.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
                const auto loaded = restarted.coordinator.initialize();
                expect(retainsReconnectProtection(loaded.record) && restoredGuard->observeInverseProtection() &&
                    !api->observeOwnedBlocksAbsent(), "service restart turned a requested initial/Online connection into Stop");
                restarted.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
                    .peerRxObserved = true, .peerRxRequired = true};
                connect.context = context("requested-crash-next", "requested-crash-next-key");
                const auto connected = restarted.coordinator.handle(actor(), connect, restarted.coordinator.captureGeneration(),
                    [] { return legacySession(); });
                expect(connected.session && connected.session->succeeded() &&
                    restarted.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected &&
                    !retainsReconnectProtection(restarted.coordinator.snapshot().record) &&
                    !restarted.coordinator.snapshot().record.recoveryDeadlineElapsedMs,
                    "requested crash recovery failed to reach Online and clear its bounded request window");
            }
        }
    }
}

void normalRequestWriteFailureKeepsTheOriginalMonotonicLeaseWhenClockTrustIsLost()
{
    for (const bool protectedReplacement : {false, true}) {
        for (const auto appMode : {SplitTunnelMode::Off, SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
            const auto row = " replacement=" + std::to_string(protectedReplacement) +
                " apps=" + std::to_string(static_cast<unsigned>(appMode));
            Fixture fixture(ProtectionMode::Normal);
            expect(fixture.coordinator.initialize().error == ProtectionError::None, "lease lineage init" + row);
            auto api = std::make_shared<SelectiveWfpApi>();
            auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
            fixture.native.guard = guard;
            fixture.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
            unsigned sweeps = 0U;
            fixture.emergencyReleaseOwnedPolicy = [api, &sweeps] { ++sweeps; return api->removeOwnedBlocksForOwnerRelease(); };
            guard->stopConnectionProtection();
            WireGuardIpAddress remote; remote.family = WireGuardAddressFamily::Ipv4;
            remote.bytes[0] = 203U; remote.bytes[2] = 113U; remote.bytes[3] = 119U;
            expect(guard->setBlockingEnabled(false) && guard->setApplicationPolicy(appMode,
                appMode == SplitTunnelMode::Off ? std::vector<std::string>{} : std::vector<std::string>{"C:\\Apps\\Selected.exe"}) &&
                guard->setInversePolicy(appMode == SplitTunnelMode::Off, appMode == SplitTunnelMode::Off
                    ? std::vector<WireGuardIpPrefix>{{remote, 32U}} : std::vector<WireGuardIpPrefix>{}), "lease lineage selectors" + row);
            LocalAgentWireRequest connect;
            connect.command = LocalAgentCommand::ConnectSession;
            connect.context = context("lease-lineage-first", "lease-lineage-first-key");
            connect.sessionSelection = sessionSelection();
            fixture.native.readiness = {.engineAccepted = protectedReplacement, .nativeHandshakeFresh = protectedReplacement,
                .peerRxObserved = protectedReplacement, .peerRxRequired = true};
            expect(fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(),
                [] { return legacySession(); }).session->succeeded(), "lease lineage initial Start" + row);
            if (protectedReplacement)
                expect(protectedCleanup(fixture, "lease-lineage-command39").protection->error == ProtectionError::None,
                    "lease lineage protected reconnect" + row);
            fixture.native.readiness = {};
            const auto original = fixture.coordinator.snapshot();
            expect(retainsReconnectProtection(original.record) && original.record.recoveryDeadlineElapsedMs,
                "lease lineage lacked original request" + row);
            fixture.retryNow += 10s; fixture.native.now.bootElapsedMs += 10'000U;
            fixture.io.writeFaults = {WindowsProtectionStateFileIoError::None, WindowsProtectionStateFileIoError::StorageFailure};
            bool clockLostAtPreparedFloor = false;
            fixture.io.onWrite = [&](const WindowsProtectionStateFile file, std::span<const std::uint8_t>) {
                if (file == WindowsProtectionStateFile::Floor && !clockLostAtPreparedFloor) {
                    clockLostAtPreparedFloor = true;
                    fixture.native.now.trusted = false;
                }
            };
            connect.context = context("lease-lineage-write-failure", "lease-lineage-write-failure-key");
            unsigned engineCalls = 0U;
            const auto failed = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
                ++engineCalls; return legacySession();
            });
            fixture.io.onWrite = {};
            const auto pending = fixture.coordinator.snapshot();
            expect(clockLostAtPreparedFloor && failed.session && !failed.session->succeeded() && engineCalls == 0U &&
                pending.record.generation.value > original.record.generation.value && retainsReconnectProtection(pending.record) &&
                pending.record.clockAnchor == original.record.clockAnchor &&
                pending.record.recoveryDeadlineElapsedMs == original.record.recoveryDeadlineElapsedMs &&
                sweeps == 0U && guard->observeInverseProtection() && !api->observeOwnedBlocksAbsent(),
                "unpublished receipt generation lost the same request's monotonic lease" + row);
            const auto arms = fixture.native.arms;
            fixture.retryNow += 34s; fixture.native.now.bootElapsedMs += 34'000U;
            const auto beforeDeadline = fixture.coordinator.tick();
            expect(retainsReconnectProtection(beforeDeadline.record) && sweeps == 0U && guard->observeInverseProtection() &&
                beforeDeadline.record.recoveryDeadlineElapsedMs == original.record.recoveryDeadlineElapsedMs,
                "write-fault recovery shortened or renewed the original lease at 44s" + row);
            fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
            const auto terminal = fixture.coordinator.tick();
            expect(terminal.record.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(terminal.record) &&
                api->observeOwnedBlocksAbsent() && !guard->observeInverseProtection() && fixture.native.arms == arms,
                "write-fault recovery extended or rearmed the original lease after 45s" + row);
            fixture.native.now.trusted = true;
            const auto ended = fixture.coordinator.captureGeneration();
            expect(fixture.coordinator.reconnectStatus(actor(), ended).normalRequestReleased,
                "write-fault terminal request lacked exact release proof" + row);
            LocalAgentWireRequest stop;
            stop.command = LocalAgentCommand::ReleaseOwnedProtection;
            stop.context = context("lease-lineage-explicit-start-release", "lease-lineage-explicit-start-release-key");
            stop.protectionMutation = ProtectionMutation{.expected = ended};
            expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, ended, [] { return legacySession(); })),
                "write-fault explicit Start could not retire the ended request" + row);
            fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
                .peerRxObserved = true, .peerRxRequired = true};
            connect.context = context("lease-lineage-fresh-start", "lease-lineage-fresh-start-key");
            const auto online = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
            expect(online.session && online.session->succeeded() && fixture.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected &&
                guard->observeInverseProtection() && fixture.coordinator.reconnectStatus(actor(), ended).error == ProtectionError::StaleGeneration,
                "write-fault lease stripped or refused a newer successful connection" + row);
        }
    }
}

void normalTerminalCertificateSurvivesRestartPreferencesAndAnInterruptedFirstStage()
{
    for (const bool protectedReplacement : {false, true}) {
        Fixture fixture(ProtectionMode::Normal);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "terminal certificate init");
        Generation epoch;
        if (protectedReplacement) {
            startFreshLiveNormal(fixture);
            expect(protectedCleanup(fixture, "certificate-command39").protection->error == ProtectionError::None,
                "terminal certificate command39");
            epoch = fixture.coordinator.snapshot().reconnectEpoch;
        } else {
            LocalAgentWireRequest initial;
            initial.command = LocalAgentCommand::ConnectSession;
            initial.context = context("certificate-initial", "certificate-initial-key");
            initial.sessionSelection = sessionSelection();
            expect(fixture.coordinator.handle(actor(), initial, fixture.coordinator.captureGeneration(),
                [] { return legacySession(); }).session->succeeded(), "terminal certificate initial request");
        }
        fixture.native.readiness = {};
        fixture.retryNow += 45s; fixture.native.now.bootElapsedMs += 45'000U;
        expect(fixture.coordinator.tick().record.phase == ProtectionPhase::IdleOpen, "terminal certificate expiry");
        // Preferences may outlive the receipt-ring capacity while the GUI is
        // disconnected. They must not evict the original command39 identity.
        for (unsigned index = 0U; index < MaxProtectionReceipts + 4U; ++index) {
            LocalAgentWireRequest preference;
            preference.command = LocalAgentCommand::SetProtectionMode;
            preference.context = context("terminal-preference-" + std::to_string(index), "terminal-preference-key-" + std::to_string(index));
            preference.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::Normal};
            const auto selected = fixture.coordinator.handle(actor(), preference, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
            expect(selected.protection && selected.protection->error == ProtectionError::None, "terminal preference publication");
        }
        Fixture restarted(ProtectionMode::NoBlocking);
        restarted.io.files = fixture.io.files; restarted.io.ownerStop = fixture.io.ownerStop;
        restarted.native.now = fixture.native.now;
        const auto restored = restarted.coordinator.initialize();
        const auto requestedEpoch = protectedReplacement ? epoch : restarted.coordinator.captureGeneration();
        const auto proof = restarted.coordinator.reconnectStatus(actor(), requestedEpoch);
        expect(restored.record.phase == ProtectionPhase::IdleOpen && restored.record.mode == ProtectionMode::Normal &&
            proof.normalRequestReleased && proof.phase == ProtectionPhase::IdleOpen && proof.observed == ProtectionObservation::Open &&
            restarted.native.arms == 0 && (protectedReplacement ? restored.reconnectEpoch == epoch : restored.reconnectEpoch.value == 0U),
            "crash/preferences lost exact terminal request proof or rearmed a released Normal connection");
        LocalAgentWireRequest confirm;
        confirm.command = LocalAgentCommand::ReleaseOwnedProtection;
        confirm.context = context("certificate-confirm-stop", "certificate-confirm-stop-key");
        confirm.protectionMutation = ProtectionMutation{.expected = restarted.coordinator.captureGeneration()};
        expect(ownerStopAccepted(restarted.coordinator.handle(actor(), confirm, restarted.coordinator.captureGeneration(),
            [] { return legacySession(); })), "terminal certificate fresh Start confirmation");
        (void)restarted.coordinator.tick();
        restarted.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
        LocalAgentWireRequest next;
        next.command = LocalAgentCommand::ConnectSession;
        next.context = context("start-after-durable-terminal", "start-after-durable-terminal-key");
        next.sessionSelection = sessionSelection();
        expect(restarted.coordinator.handle(actor(), next, restarted.coordinator.captureGeneration(),
            [] { return legacySession(); }).session->succeeded() &&
            restarted.coordinator.reconnectStatus(actor(), requestedEpoch).error == ProtectionError::StaleGeneration,
            "durable terminal certificate blocked Start or remained authoritative over its newer connection");
    }
    for (const bool protectedReplacement : {false, true}) {
        Fixture fixture(ProtectionMode::Normal);
        auto original = ownedRecord(ProtectionMode::Normal,
            protectedReplacement ? ProtectionPhase::OnlineProtected : ProtectionPhase::IdleOpen);
        ProtectionCommand request{.kind = protectedReplacement ? ProtectionCommandKind::DisconnectProtected : ProtectionCommandKind::ConnectIntent,
            .actor = {.identity = original.owner, .processOwnerKey = digest(110U), .authenticated = true},
            .expected = original.generation, .idempotency = {.keyDigest = digest(111U), .requestDigest = digest(112U)},
            .releaseReason = ProtectionReleaseReason::AdministrativeRecovery, .selection = selectionProof()};
        const auto pending = reduceProtection(original, request, clock(10'000U));
        expect(pending.error == ProtectionError::None && fixture.store.saveRecord(pending.record, std::nullopt).saved(),
            "interrupted terminal certificate first stage seed");
        fixture.native.now = clock(55'000U);
        expect(fixture.coordinator.initialize().record.phase == ProtectionPhase::IdleOpen,
            "expired first pending stage did not become terminal");
        Fixture restarted(ProtectionMode::NoBlocking);
        restarted.io.files = fixture.io.files; restarted.native.now = fixture.native.now;
        (void)restarted.coordinator.initialize();
        const auto epoch = protectedReplacement ? pending.record.generation : restarted.coordinator.captureGeneration();
        expect(restarted.coordinator.reconnectStatus(actor(), epoch).observed == ProtectionObservation::Open,
            "terminal release before the first completed request receipt was lost across crash");
    }
}

void failedStoppedModePreferenceNeverArmsAndRecoversItsInterruptedPublication()
{
    for (unsigned cut = 0U; cut < 3U; ++cut) {
        Fixture fixture(ProtectionMode::NoBlocking);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "failed idle preference init");
        startFreshLiveNormal(fixture);
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("failed-idle-preference-stop", "failed-idle-preference-stop-key");
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); })), "failed idle preference Stop");
        (void)fixture.coordinator.tick();
        fixture.io.writeFaults.assign(cut, WindowsProtectionStateFileIoError::None);
        fixture.io.writeFaults.insert(fixture.io.writeFaults.end(), 16U, WindowsProtectionStateFileIoError::StorageFailure);
        LocalAgentWireRequest strict;
        strict.command = LocalAgentCommand::SetProtectionMode;
        strict.context = context("failed-idle-preference", "failed-idle-preference-key");
        strict.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::Strict};
        (void)fixture.coordinator.handle(actor(), strict, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(fixture.native.arms == 0 && !fixture.native.observation.nativeOwnedGuard &&
            fixture.coordinator.snapshot().record.phase == ProtectionPhase::IdleOpen,
            "failed Strict preference persistence rearmed an explicitly stopped connection");
        Fixture restarted(ProtectionMode::NoBlocking);
        restarted.io.files = fixture.io.files;
        restarted.io.ownerStop = fixture.io.ownerStop;
        (void)restarted.coordinator.initialize();
        expect(restarted.native.arms == 0 && !restarted.native.observation.nativeOwnedGuard &&
            restarted.coordinator.snapshot().record.phase == ProtectionPhase::IdleOpen,
            "partial idle preference publication restored blocking after crash");
        restarted.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("start-after-failed-idle-preference", "start-after-failed-idle-preference-key");
        connect.sessionSelection = sessionSelection();
        expect(restarted.coordinator.handle(actor(), connect, restarted.coordinator.captureGeneration(),
            [] { return legacySession(); }).session->succeeded(), "partial idle preference left the next Start refused forever");
    }
}

void unmanagedSelectedRequestsRetryRestoreAndReconnectWithoutUnsupportedGlobalGuard()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal}) {
        for (const auto appMode : {SplitTunnelMode::Off, SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
            for (const bool failFirstPublication : {false, true}) {
                const auto row = " mode=" + std::to_string(static_cast<unsigned>(mode)) +
                    " apps=" + std::to_string(static_cast<unsigned>(appMode)) + " failedFirst=" + std::to_string(failFirstPublication);
                Fixture live(mode);
                expect(live.coordinator.initialize().error == ProtectionError::None, "unmanaged request source init" + row);
                auto api = std::make_shared<SelectiveWfpApi>();
                auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
                live.native.guard = guard; live.native.available = false; live.native.unmanagedAvailable = true;
                guard->stopConnectionProtection();
                WireGuardIpAddress remote; remote.family = WireGuardAddressFamily::Ipv4;
                remote.bytes[0] = 203U; remote.bytes[2] = 113U; remote.bytes[3] = 99U;
                const auto selectors = [&](const std::shared_ptr<WindowsWireGuardWfpLeakGuard>& target) {
                    return target->setApplicationPolicy(appMode, appMode == SplitTunnelMode::Off
                            ? std::vector<std::string>{} : std::vector<std::string>{"C:\\Apps\\Selected.exe"}) &&
                        target->setInversePolicy(appMode == SplitTunnelMode::Off, appMode == SplitTunnelMode::Off
                            ? std::vector<WireGuardIpPrefix>{{remote, 32U}} : std::vector<WireGuardIpPrefix>{});
                };
                expect(guard->setBlockingEnabled(false) && selectors(guard) && api->observeOwnedBlocksAbsent(),
                    "unmanaged dormant policy before Start" + row);
                LocalAgentWireRequest start;
                start.command = LocalAgentCommand::ConnectSession;
                start.sessionSelection = unmanagedAwgSelection();
                unsigned engineCalls = 0U;
                api->failReconcile = failFirstPublication;
                for (unsigned attempt = 0U; attempt < (failFirstPublication ? 2U : 1U); ++attempt) {
                    const auto before = api->reconcileAttempts;
                    start.context = context("unmanaged-first-" + std::to_string(attempt), "unmanaged-first-key-" + std::to_string(attempt));
                    const auto result = live.coordinator.handle(actor(), start, live.coordinator.captureGeneration(), [&] {
                        ++engineCalls; return legacySession();
                    });
                    expect(result.session && result.session->succeeded() != failFirstPublication &&
                        (!failFirstPublication || (engineCalls == 0U && api->reconcileAttempts > before)),
                        "unmanaged retry skipped fresh native publication or started engine without proof" + row);
                }
                expect(live.coordinator.snapshot().record.legacyUnmanagedSession &&
                    (mode != ProtectionMode::NoBlocking || retainsReconnectProtection(live.coordinator.snapshot().record)),
                    "unmanaged request lacked durable authority" + row);
                api->failReconcile = false;
                Fixture restarted(ProtectionMode::NoBlocking);
                restarted.io.files = live.io.files; restarted.native.now = live.native.now;
                auto restoredGuard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
                restarted.native.guard = restoredGuard; restarted.native.available = false; restarted.native.unmanagedAvailable = true;
                restarted.cancelUnreadyConnect = [restoredGuard] { restoredGuard->interruptBlockingOpenOnly(); };
                restarted.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
                const auto journal = restarted.store.load();
                expect(journal.loaded() && !windowsBootstrapProtectionHasNoConnectionRequest(*journal.record),
                    "bootstrap mistook unmanaged request for Stop" + row);
                const bool retainedGlobal = retainsReconnectProtection(*journal.record) &&
                    (journal.record->mode == ProtectionMode::Strict ||
                        normalReconnectWindowValid(*journal.record, restarted.native.trustedClock()));
                const auto plan = makeWindowsBootstrapProtectionRestorePlan(&*journal.record, false, false,
                    api->observeOwnedBlocksAbsent(), retainedGlobal);
                beginWindowsBootstrapProtectionRestore(*restoredGuard, plan.stopConnection);
                expect((!plan.openGlobal || restoredGuard->setBlockingEnabled(false)) &&
                    restoreWindowsBootstrapSelectivePolicy(*restoredGuard, plan.globalProtectionRequested, plan.persistent,
                        [&] { return selectors(restoredGuard); }) &&
                    restoredGuard->setProtectionPersistence(plan.persistent), "unmanaged bootstrap selective restore" + row);
                const auto recovered = restarted.coordinator.initialize();
                expect(recovered.record.legacyUnmanagedSession && restoredGuard->observeInverseProtection() &&
                    !api->observeOwnedBlocksAbsent() && api->observeOwnedGlobalBlocksAbsent() && restarted.native.arms == 0 &&
                    restarted.native.configuredMode == ProtectionMode::NoBlocking &&
                    (mode != ProtectionMode::Normal || !recovered.record.recoveryDeadlineElapsedMs),
                    "unmanaged crash dropped Q or armed an unsupported global guard" + row);
                restarted.retryNow += 120s; restarted.native.now.bootElapsedMs += 120'000U;
                (void)restarted.coordinator.tick();
                expect(restoredGuard->observeInverseProtection() && api->observeOwnedGlobalBlocksAbsent(),
                    "unsupported unmanaged fallback lost requested Q or invented a protected timeout" + row);
                const auto reconnect = protectedCleanup(restarted, "unmanaged-protected-replacement");
                expect(reconnect.protection && reconnect.protection->error == (mode == ProtectionMode::NoBlocking
                        ? ProtectionError::None : ProtectionError::Unavailable) && restoredGuard->observeInverseProtection(),
                    "unmanaged command39 changed its advertised support or released selected traffic" + row);
                bool selectedAtEngine = false;
                start.context = context("unmanaged-after-restart", "unmanaged-after-restart-key");
                const auto online = restarted.coordinator.handle(actor(), start, restarted.coordinator.captureGeneration(), [&] {
                    selectedAtEngine = restoredGuard->observeInverseProtection(); return legacySession();
                });
                expect(online.session && online.session->succeeded() && selectedAtEngine && api->observeOwnedGlobalBlocksAbsent(),
                    "unmanaged replacement stayed gated or bypassed selected native proof" + row);
                restarted.native.available = true;
                restarted.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
                    .peerRxObserved = true, .peerRxRequired = true};
                start.context = context("guarded-after-unmanaged", "guarded-after-unmanaged-key");
                start.sessionSelection = sessionSelection();
                const auto guarded = restarted.coordinator.handle(actor(), start, restarted.coordinator.captureGeneration(), [] { return legacySession(); });
                expect(guarded.session && guarded.session->succeeded() &&
                    restarted.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected &&
                    !restarted.coordinator.snapshot().record.legacyUnmanagedSession &&
                    !retainsReconnectProtection(restarted.coordinator.snapshot().record),
                    "new guarded Start inherited the previous unmanaged capability gate" + row);
                LocalAgentWireRequest stop;
                stop.command = LocalAgentCommand::ReleaseOwnedProtection;
                stop.context = context("stop-restored-unmanaged-request", "stop-restored-unmanaged-request-key");
                stop.protectionMutation = ProtectionMutation{.expected = restarted.coordinator.captureGeneration()};
                expect(ownerStopAccepted(restarted.coordinator.handle(actor(), stop, restarted.coordinator.captureGeneration(),
                    [] { return legacySession(); })) && api->observeOwnedBlocksAbsent(), "Stop did not release restored unmanaged selectors" + row);
            }
        }
    }
}

void unmanagedAutomaticDisconnectPreservesSelectedRequestAcrossCrash()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal}) {
    for (const auto appMode : {SplitTunnelMode::Off, SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        const auto row = " mode=" + std::to_string(static_cast<unsigned>(mode)) + " apps=" + std::to_string(static_cast<unsigned>(appMode));
        auto api = std::make_shared<SelectiveWfpApi>();
        auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
        WireGuardIpAddress address; address.family = WireGuardAddressFamily::Ipv4;
        address.bytes[0] = 203U; address.bytes[2] = 113U; address.bytes[3] = 109U;
        const auto selectors = [&](const std::shared_ptr<WindowsWireGuardWfpLeakGuard>& target) {
            return target->setApplicationPolicy(appMode, appMode == SplitTunnelMode::Off
                    ? std::vector<std::string>{} : std::vector<std::string>{"C:\\Apps\\Selected.exe"}) &&
                target->setInversePolicy(appMode == SplitTunnelMode::Off, appMode == SplitTunnelMode::Off
                    ? std::vector<WireGuardIpPrefix>{{address, 32U}} : std::vector<WireGuardIpPrefix>{});
        };
        Fixture live(mode);
        expect(live.coordinator.initialize().error == ProtectionError::None, "unmanaged automatic cleanup init" + row);
        live.native.guard = guard; live.native.available = false; live.native.unmanagedAvailable = true;
        guard->stopConnectionProtection();
        expect(guard->setBlockingEnabled(false) && selectors(guard), "unmanaged automatic dormant selectors" + row);
        LocalAgentWireRequest start;
        start.command = LocalAgentCommand::ConnectSession;
        start.context = context("unmanaged-before-automatic-disconnect", "unmanaged-before-automatic-disconnect-key");
        start.sessionSelection = unmanagedAwgSelection();
        expect(live.coordinator.handle(actor(), start, live.coordinator.captureGeneration(),
            [] { return legacySession(); }).session->succeeded(), "unmanaged automatic initial Start" + row);
        LocalAgentWireRequest automatic;
        automatic.command = LocalAgentCommand::DisconnectSession;
        automatic.context = context("automatic-unmanaged-disconnect", "automatic-unmanaged-disconnect-key");
        unsigned legacyTeardowns = 0U;
        const auto disconnected = live.coordinator.handle(actor(), automatic, live.coordinator.captureGeneration(), [&] {
            ++legacyTeardowns;
            auto result = legacySession(); result.session->state = LocalAgentConnectionState::Disconnected; return result;
        });
        expect(disconnected.session && disconnected.session->error == LocalAgentError::None && legacyTeardowns == 1U &&
            (mode == ProtectionMode::NoBlocking ? retainsReconnectProtection(live.coordinator.snapshot().record) &&
                !live.coordinator.snapshot().record.legacyUnmanagedSession : live.coordinator.snapshot().record.legacyUnmanagedSession &&
                    !live.coordinator.snapshot().record.recoveryDeadlineElapsedMs) &&
            guard->observeInverseProtection() && !api->observeOwnedBlocksAbsent(),
            "automatic unmanaged Disconnect revoked the selected request or skipped legacy cleanup" + row);
        Fixture restarted(ProtectionMode::NoBlocking);
        restarted.io.files = live.io.files; restarted.native.now = live.native.now;
        auto restored = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
        restarted.native.guard = restored; restarted.native.available = false; restarted.native.unmanagedAvailable = true;
        restarted.cancelUnreadyConnect = [restored] { restored->interruptBlockingOpenOnly(); };
        restarted.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
        beginWindowsBootstrapProtectionRestore(*restored, false);
        expect(restored->setBlockingEnabled(false) && restoreWindowsBootstrapSelectivePolicy(*restored, false, false,
            [&] { return selectors(restored); }), "automatic unmanaged crash restore" + row);
        const auto recovered = restarted.coordinator.initialize();
        expect((retainsReconnectProtection(recovered.record) || recovered.record.legacyUnmanagedSession) && restored->observeInverseProtection(),
            "automatic unmanaged cleanup lost Q on restart" + row);
        bool selectedAtEngine = false;
        start.context = context("unmanaged-after-automatic-restart", "unmanaged-after-automatic-restart-key");
        const auto next = restarted.coordinator.handle(actor(), start, restarted.coordinator.captureGeneration(), [&] {
            selectedAtEngine = restored->observeInverseProtection(); return legacySession();
        });
        expect(next.session && next.session->succeeded() && selectedAtEngine && api->observeOwnedGlobalBlocksAbsent(),
            "automatic unmanaged reconnect stayed closed or entered engine without Q" + row);
        LocalAgentWireRequest terminal;
        terminal.command = LocalAgentCommand::ReleaseProtection;
        terminal.context = context("terminal-unmanaged-release", "terminal-unmanaged-release-key");
        const auto released = restarted.coordinator.handle(actor(), terminal, restarted.coordinator.captureGeneration(), [] { return legacySession(); });
        const auto terminalSnapshot = restarted.coordinator.snapshot();
        expect(released.session && released.session->succeeded() && api->observeOwnedBlocksAbsent() &&
            !terminalSnapshot.record.legacyUnmanagedSession && !retainsReconnectProtection(terminalSnapshot.record),
            "explicit legacy ReleaseProtection failed to terminate the unmanaged selected request" + row +
                " error=" + std::to_string(static_cast<unsigned>(terminalSnapshot.error)) +
                " retained=" + std::to_string(retainsReconnectProtection(terminalSnapshot.record)) +
                " legacy=" + std::to_string(terminalSnapshot.record.legacyUnmanagedSession) +
                " selective=" + std::to_string(restored->observeInverseProtection()));
        start.context = context("unmanaged-after-terminal-release", "unmanaged-after-terminal-release-key");
        selectedAtEngine = false;
        const auto afterRelease = restarted.coordinator.handle(actor(), start, restarted.coordinator.captureGeneration(), [&] {
            selectedAtEngine = restored->observeInverseProtection(); return legacySession();
        });
        expect(afterRelease.session && afterRelease.session->succeeded() && afterRelease.session->state == LocalAgentConnectionState::Connected &&
            selectedAtEngine && api->observeOwnedGlobalBlocksAbsent() && restarted.coordinator.snapshot().record.mode == mode &&
            restarted.coordinator.snapshot().record.legacyUnmanagedSession,
            "explicit legacy release left the next Start gated or skipped selected proof" + row);
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("stop-after-unmanaged-terminal-restart", "stop-after-unmanaged-terminal-restart-key");
        stop.protectionMutation = ProtectionMutation{.expected = restarted.coordinator.captureGeneration()};
        const auto stopped = restarted.coordinator.handle(actor(), stop, restarted.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(ownerStopAccepted(stopped) && stopped.protection->observed == ProtectionObservation::Open &&
            api->observeOwnedBlocksAbsent() && !restored->observeInverseProtection(),
            "owner Stop after terminal release and unmanaged restart did not revoke every block" + row +
                " response=" + std::to_string(stopped.protection ? static_cast<unsigned>(stopped.protection->error) : 255U) +
                " ownedAbsent=" + std::to_string(api->observeOwnedBlocksAbsent()) +
                " selective=" + std::to_string(restored->observeInverseProtection()));
        // The independent Stop opens immediately. Its journal retirement is
        // intentionally adopted by the next serialized cleanup tick.
        const auto retired = restarted.coordinator.tick();
        const auto durableStop = restarted.store.load();
        expect(!retainsReconnectProtection(retired.record) && !retired.record.legacyUnmanagedSession &&
            durableStop.loaded() && windowsBootstrapProtectionHasNoConnectionRequest(*durableStop.record) && api->observeOwnedBlocksAbsent(),
            "owner Stop did not retire the unmanaged request on its first cleanup tick" + row +
                " error=" + std::to_string(static_cast<unsigned>(retired.error)) +
                " retained=" + std::to_string(retainsReconnectProtection(retired.record)) +
                " legacy=" + std::to_string(retired.record.legacyUnmanagedSession));
    }
    }
}

void noBlockingSelectiveFailureReconnectAndOwnerStopUseRealGuardWithFreeOrBusyMutex()
{
    for (const auto appMode : {SplitTunnelMode::Off, SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        for (const bool reconnect : {false, true}) {
            for (const bool busyMutex : {false, true}) {
                Fixture fixture(ProtectionMode::NoBlocking);
                expect(fixture.coordinator.initialize().error == ProtectionError::None, "real selective init");
                auto api = std::make_shared<SelectiveWfpApi>();
                auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
                fixture.native.guard = guard;
                fixture.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
                fixture.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
                WireGuardIpAddress remote; remote.family = WireGuardAddressFamily::Ipv4;
                remote.bytes[0] = 203U; remote.bytes[2] = 113U; remote.bytes[3] = 9U;
                const std::vector<WireGuardIpPrefix> prefixes = appMode == SplitTunnelMode::Off
                    ? std::vector<WireGuardIpPrefix>{{remote, 32U}} : std::vector<WireGuardIpPrefix>{};
                expect(guard->setBlockingEnabled(false) && guard->setApplicationPolicy(appMode,
                    appMode == SplitTunnelMode::Off ? std::vector<std::string>{} : std::vector<std::string>{"C:\\Apps\\Selected.exe"}) &&
                    guard->setInversePolicy(appMode == SplitTunnelMode::Off, prefixes), "real selective policy fixture");
                const auto protectedSelection = [&] {
                    return guard->observeInverseProtection() && !api->observeOwnedBlocksAbsent() &&
                        !windowsProtectionOpenAdmissionAllowed(ProtectionMode::NoBlocking, fixture.native.observeProtection());
                };
                if (reconnect) {
                    startFreshLiveNormal(fixture);
                    expect(protectedCleanup(fixture, "real-selective-protected-reconnect").protection->error == ProtectionError::None &&
                        retainsReconnectProtection(fixture.coordinator.snapshot().record) && protectedSelection(),
                        "NoBlocking protected teardown released selected traffic");
                }
                LocalAgentWireRequest connect;
                connect.command = LocalAgentCommand::ConnectSession;
                connect.context = context("real-selective-failure", "real-selective-failure-key");
                connect.sessionSelection = sessionSelection();
                const auto failed = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
                    expect(protectedSelection(), "selected traffic was unprotected before engine acceptance");
                    return legacySession(LocalAgentError::Rejected);
                });
                fixture.retryNow += 10min;
                (void)fixture.coordinator.tick();
                expect(failed.session && !failed.session->succeeded() && protectedSelection() && fixture.native.arms == 0,
                    "NoBlocking failure/reconnect released selected BLOCK or armed a global guard");
                expect(!windowsProtectionCoordinatorMustStopService(fixture.coordinator.snapshot()),
                    "intentional selected BLOCK was mistaken for a failed global release and stopped the service");
                std::promise<void> entered, retire;
                const auto retirement = retire.get_future().share();
                std::future<void> held;
                if (busyMutex) {
                    held = std::async(std::launch::async, [&] {
                        fixture.coordinator.runSerializedNative([&] { entered.set_value(); retirement.wait(); });
                    });
                    if (entered.get_future().wait_for(2s) != std::future_status::ready) {
                        retire.set_value(); held.get(); expect(false, "real selective mutex barrier");
                    }
                }
                const auto expected = fixture.coordinator.captureGeneration();
                LocalAgentWireRequest stop;
                stop.command = LocalAgentCommand::ReleaseOwnedProtection;
                stop.context = context("real-selective-owner-stop", "real-selective-owner-stop-key");
                stop.protectionMutation = ProtectionMutation{.expected = expected};
                auto stopping = std::async(std::launch::async, [&] {
                    return fixture.coordinator.handle(actor(), stop, expected, [] { return legacySession(); });
                });
                const bool bounded = stopping.wait_for(1500ms) == std::future_status::ready;
                const bool everyBlockGone = api->observeOwnedBlocksAbsent();
                if (busyMutex) { retire.set_value(); held.get(); }
                const auto stopped = stopping.get();
                (void)fixture.coordinator.tick();
                fixture.retryNow += 60s;
                const auto cleaned = fixture.coordinator.tick();
                expect(bounded && everyBlockGone && ownerStopAccepted(stopped) &&
                    stopped.protection->observed == ProtectionObservation::Open &&
                    cleaned.record.phase == ProtectionPhase::IdleOpen && fixture.native.interruptionResets > 0 &&
                    guard->setInversePolicy(appMode == SplitTunnelMode::Off, prefixes) &&
                    guard->releaseFailedNormalPolicy() && api->observeOwnedBlocksAbsent(),
                    "Stop/reset/late inverse update retained or rearmed a selected BLOCK");
                // Service startup restores the durable Stop before inverse
                // configuration. Caching it must succeed without a BLOCK or
                // a recovery loop that would reject the next explicit Start.
                guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
                fixture.native.guard = guard;
                guard->stopConnectionProtection();
                expect(guard->setBlockingEnabled(false) && guard->setApplicationPolicy(appMode,
                    appMode == SplitTunnelMode::Off ? std::vector<std::string>{} : std::vector<std::string>{"C:\\Apps\\Selected.exe"}) &&
                    guard->setInversePolicy(appMode == SplitTunnelMode::Off, prefixes) && api->observeOwnedBlocksAbsent(),
                    "startup selector restore rearmed completed owner Stop");
                WindowsProtectionCoordinator restarted(fixture.store, fixture.native, {
                    .machineSessionId = session(40U), .defaultMode = ProtectionMode::NoBlocking,
                    .cleanupRetryNow = [&] { return fixture.retryNow; },
                    .cancelUnreadyConnect = [&] { guard->interruptBlockingOpenOnly(); },
                    .emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); }});
                const auto restored = restarted.initialize();
                expect(restored.error == ProtectionError::None && restored.record.phase == ProtectionPhase::IdleOpen &&
                    api->observeOwnedBlocksAbsent(), "completed Stop restart lost open state or entered recovery loop");
                connect.context = context("real-selective-fresh-connect", "real-selective-fresh-connect-key");
                const bool unmanaged = appMode == SplitTunnelMode::Include && reconnect && busyMutex;
                if (unmanaged) {
                    fixture.native.available = false; fixture.native.unmanagedAvailable = true;
                    connect.sessionSelection = unmanagedAwgSelection();
                }
                bool selectedBeforeEngine = false;
                api->failReconcile = true;
                const auto attemptsBefore = api->reconcileAttempts;
                for (const auto retryName : {"real-selective-begin-fail-1", "real-selective-begin-fail-2"}) {
                    connect.context = context(retryName, std::string(retryName) + "-key");
                    const auto refused = restarted.handle(actor(), connect, restarted.captureGeneration(), [&] {
                        selectedBeforeEngine = true; return legacySession();
                    });
                    expect(refused.session && !refused.session->succeeded() && !selectedBeforeEngine,
                        "failed selected publication allowed a later engine callback without BLOCK proof");
                }
                expect(api->reconcileAttempts >= attemptsBefore + 2U, "second selected begin skipped the failed native publication: mode=" +
                    std::to_string(static_cast<unsigned>(appMode)) + " reconnect=" + std::to_string(reconnect) +
                    " busy=" + std::to_string(busyMutex) + " unmanaged=" + std::to_string(unmanaged) +
                    " attempts=" + std::to_string(api->reconcileAttempts - attemptsBefore));
                api->failReconcile = false;
                connect.context = context("real-selective-fresh-connect", "real-selective-fresh-connect-key");
                const auto fresh = restarted.handle(actor(), connect, restarted.captureGeneration(), [&] {
                    selectedBeforeEngine = protectedSelection(); return legacySession();
                });
                expect(fresh.session && fresh.session->succeeded() && selectedBeforeEngine && protectedSelection(),
                    "new admitted NoBlocking Start failed to restore selectors before engine work: mode=" +
                    std::to_string(static_cast<unsigned>(appMode)) + " reconnect=" + std::to_string(reconnect) +
                    " busy=" + std::to_string(busyMutex) + " error=" +
                    std::to_string(fresh.session ? static_cast<unsigned>(fresh.session->error) : 999U) + " session=" +
                    std::to_string(fresh.session ? static_cast<unsigned>(fresh.session->sessionError) : 999U) +
                    " before=" + std::to_string(selectedBeforeEngine));
            }
        }
    }
}

void ownerStopSweepsEverySelectiveBlockWithFreeOrBusyMutexInEveryMode()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        for (const bool busyMutex : {false, true}) {
            Fixture fixture(mode);
            expect(fixture.coordinator.initialize().error == ProtectionError::None, "selective Stop fixture init failed");
            startFreshLiveNormal(fixture);
            fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen, .selectiveGuard = true};
            (void)fixture.coordinator.observeConnection();
            std::atomic<unsigned> remainingOwnedBlocks{3U}; // sites, IPs and apps
            std::atomic<unsigned> sweeps{0U};
            fixture.emergencyReleaseOwnedPolicy = [&] {
                ++sweeps;
                remainingOwnedBlocks.store(0U, std::memory_order_release);
                fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
                return true;
            };
            std::promise<void> entered, retire;
            const auto retirement = retire.get_future().share();
            std::future<void> held;
            if (busyMutex) {
                held = std::async(std::launch::async, [&] {
                    fixture.coordinator.runSerializedNative([&] { entered.set_value(); retirement.wait(); });
                });
                if (entered.get_future().wait_for(2s) != std::future_status::ready) {
                    retire.set_value(); held.wait(); expect(false, "selective Stop did not hold the coordinator mutex");
                }
            }
            const auto beforeStop = fixture.coordinator.captureGeneration();
            LocalAgentWireRequest stop;
            stop.command = LocalAgentCommand::ReleaseOwnedProtection;
            stop.context = context("selective-all-blocks-stop", "selective-all-blocks-stop-key");
            stop.protectionMutation = ProtectionMutation{.expected = beforeStop};
            auto stopping = std::async(std::launch::async, [&] {
                return fixture.coordinator.handle(actor(), stop, beforeStop, [] { return legacySession(); });
            });
            const bool bounded = stopping.wait_for(1500ms) == std::future_status::ready;
            const bool everyBlockGone = remainingOwnedBlocks.load(std::memory_order_acquire) == 0U;
            if (busyMutex) { retire.set_value(); held.get(); }
            const auto stopped = stopping.get();
            const auto cleaned = fixture.coordinator.tick();
            expect(bounded && everyBlockGone && sweeps.load() > 0U && stopped.protection &&
                ownerStopAccepted(stopped) && stopped.protection->phase == ProtectionPhase::IdleOpen &&
                stopped.protection->observed == ProtectionObservation::Open && !fixture.native.observation.selectiveGuard &&
                !fixture.native.observation.nativeOwnedGuard && !retainsReconnectProtection(cleaned.record),
                "owner Stop kept sites/IPs/apps blocked or skipped the independent full sweep with a free/busy mutex");
            const auto arms = fixture.native.arms;
            fixture.retryNow += 60s;
            (void)fixture.coordinator.tick();
            expect(fixture.native.arms == arms && remainingOwnedBlocks.load() == 0U,
                "late cleanup rearmed a selective block after explicit Stop");
        }
    }
}

void ownerStopDoesNotWaitForAnInFlightJournalWrite()
{
    Fixture fixture(ProtectionMode::Strict);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "blocked writer Stop fixture init failed");
    startFreshLiveNormal(fixture);
    std::promise<void> writerEntered, finishWriter;
    const auto writing = finishWriter.get_future().share();
    std::atomic<bool> firstRecordWrite{true};
    fixture.io.onWrite = [&](WindowsProtectionStateFile file, std::span<const std::uint8_t>) {
        if (file == WindowsProtectionStateFile::Record && firstRecordWrite.exchange(false)) {
            writerEntered.set_value(); writing.wait();
        }
    };
    auto oldOperation = std::async(std::launch::async, [&] { return protectedCleanup(fixture, "held-journal-writer-cleanup"); });
    if (writerEntered.get_future().wait_for(2s) != std::future_status::ready) {
        finishWriter.set_value(); oldOperation.wait(); expect(false, "journal writer fixture did not pause inside the disk write");
    }
    const auto arms = fixture.native.arms;
    const auto captured = fixture.coordinator.captureGeneration();
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("owner-stop-during-journal-write", "owner-stop-during-journal-write-key");
    stop.protectionMutation = ProtectionMutation{.expected = captured};
    auto stopping = std::async(std::launch::async, [&] {
        return fixture.coordinator.handle(actor(), stop, captured, [] { return legacySession(); });
    });
    const bool bounded = stopping.wait_for(1500ms) == std::future_status::ready;
    const bool openedBeforeWriteReturned = bounded && !fixture.native.observation.nativeOwnedGuard &&
        fixture.native.nativeInterrupted.load(std::memory_order_acquire) && oldOperation.wait_for(0ms) != std::future_status::ready;
    finishWriter.set_value();
    (void)oldOperation.get();
    const auto stopped = stopping.get();
    fixture.io.onWrite = {};
    const auto cleaned = fixture.coordinator.tick();
    const auto durable = fixture.store.load();
    expect(bounded && openedBeforeWriteReturned && stopped.protection &&
        stopped.protection->error == ProtectionError::DurableWriteRequired && stopped.protection->observed == ProtectionObservation::Open &&
        cleaned.record.phase == ProtectionPhase::IdleOpen && cleaned.storageError == WindowsProtectionStateStoreError::None &&
        durable.loaded() && durable.record->phase == ProtectionPhase::IdleOpen &&
        !retainsReconnectProtection(*durable.record) && fixture.native.arms == arms,
        "owner Stop waited for journal I/O, let its old writer rearm, or failed to persist the later release");
}

void failedOwnerStopSweepRetriesWithoutWaitingForTheCoordinatorMutex()
{
    Fixture fixture(ProtectionMode::Strict);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "failed Stop sweep fixture init failed");
    startFreshLiveNormal(fixture);
    // Model native arm committed while the coordinator's immutable snapshot
    // still predates that arm. Failed opening must not reuse the old Open.
    fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
    LocalAgentWireRequest oldStatus;
    oldStatus.command = LocalAgentCommand::ProtectionStatus;
    oldStatus.context = context("old-open-before-native-arm", "");
    (void)fixture.coordinator.handle(actor(), oldStatus, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
        .preexistingGuard = true, .nativeOwnedGuard = true, .selectiveGuard = true};
    std::promise<void> entered, retire;
    const auto retirement = retire.get_future().share();
    auto busy = std::async(std::launch::async, [&] {
        fixture.coordinator.runSerializedNative([&] { entered.set_value(); retirement.wait(); });
    });
    if (entered.get_future().wait_for(2s) != std::future_status::ready) {
        retire.set_value(); busy.wait(); expect(false, "failed Stop sweep did not hold the coordinator mutex");
    }
    std::atomic<unsigned> sweeps{0U};
    fixture.emergencyReleaseOwnedPolicy = [&] {
        if (sweeps.fetch_add(1U, std::memory_order_acq_rel) == 0U) return false;
        fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
        return true;
    };
    const auto captured = fixture.coordinator.captureGeneration();
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("retry-failed-independent-stop", "retry-failed-independent-stop-key");
    stop.protectionMutation = ProtectionMutation{.expected = captured};
    const auto failed = fixture.coordinator.handle(actor(), stop, captured, [] { return legacySession(); });
    const bool failureWasHonest = failed.protection && failed.protection->error == ProtectionError::RecoveryRequired &&
        failed.protection->observed != ProtectionObservation::Open && fixture.native.observation.nativeOwnedGuard &&
        fixture.native.observation.selectiveGuard && !fixture.coordinator.unsafeNonStrictRelease();
    fixture.retryNow += 15s;
    const auto retried = fixture.coordinator.tick();
    const bool openedBeforeRetirement = busy.wait_for(0ms) != std::future_status::ready && sweeps.load() >= 2U &&
        !fixture.native.observation.nativeOwnedGuard && !fixture.native.observation.selectiveGuard &&
        retried.observation.state == WindowsProtectionObservedState::CleanOpen;
    retire.set_value(); busy.get();
    const auto cleaned = fixture.coordinator.tick();
    const auto durable = fixture.store.load();
    expect(failureWasHonest && openedBeforeRetirement && cleaned.record.phase == ProtectionPhase::IdleOpen &&
        durable.loaded() && durable.record->phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(*durable.record),
        "failed owner Stop sweep claimed Open or waited for the busy coordinator before retrying exact-owned blocks");
}

void ownerStopJournalReadFailureStillOpensAndFencesConnectionsUntilDurable()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "journal-fault Stop fixture init failed");
        startFreshLiveNormal(fixture);
        std::promise<void> entered, retire;
        const auto retirement = retire.get_future().share();
        auto busy = std::async(std::launch::async, [&] {
            fixture.coordinator.runSerializedNative([&] { entered.set_value(); retirement.wait(); });
        });
        if (entered.get_future().wait_for(2s) != std::future_status::ready) {
            retire.set_value(); busy.wait(); expect(false, "journal-fault Stop did not hold the coordinator mutex");
        }
        fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Record)] = WindowsProtectionStateFileIoError::StorageFailure;
        std::atomic<unsigned> sweeps{0U};
        fixture.emergencyReleaseOwnedPolicy = [&] {
            ++sweeps;
            fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
            return true;
        };
        const auto captured = fixture.coordinator.captureGeneration();
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("read-fault-stop", "read-fault-stop-key");
        stop.protectionMutation = ProtectionMutation{.expected = captured};
        auto stopping = std::async(std::launch::async, [&] {
            return fixture.coordinator.handle(actor(), stop, captured, [] { return legacySession(); });
        });
        const bool bounded = stopping.wait_for(1500ms) == std::future_status::ready;
        const bool openedWhileBusy = bounded && sweeps.load(std::memory_order_acquire) > 0U &&
            !fixture.native.observation.nativeOwnedGuard && busy.wait_for(0ms) != std::future_status::ready;
        retire.set_value(); busy.get();
        const auto stopped = stopping.get();
        expect(bounded && openedWhileBusy && stopped.protection &&
            stopped.protection->observed == ProtectionObservation::Open &&
            stopped.protection->error == ProtectionError::DurableWriteRequired,
            "a journal read failure kept the authenticated owner's internet blocked instead of retaining only durable debt");
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("read-fault-new-connect", "read-fault-new-connect-key");
        connect.sessionSelection = sessionSelection();
        unsigned starts = 0U;
        const auto refused = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
            ++starts; return legacySession();
        });
        connect.context = context("read-fault-foreign-connect", "read-fault-foreign-connect-key");
        const auto foreign = fixture.coordinator.handle(actor(40U, 11U), connect, fixture.coordinator.captureGeneration(), [&] {
            ++starts; return legacySession();
        });
        expect(starts == 0U && (!refused.session || !refused.session->succeeded()) &&
            (!foreign.session || !foreign.session->succeeded()) && !fixture.native.observation.nativeOwnedGuard,
            "new Connect or ownership transfer bypassed unresolved Stop durability");
        fixture.io.readErrors.fill(WindowsProtectionStateFileIoError::None);
        fixture.retryNow += 15s;
        const auto cleaned = fixture.coordinator.tick();
        connect.context = context("read-recovered-new-connect", "read-recovered-new-connect-key");
        const auto connected = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
            ++starts; return legacySession();
        });
        expect(cleaned.storageError == WindowsProtectionStateStoreError::None && connected.session && connected.session->succeeded() && starts == 1U,
            "restored Stop durability left the next explicit Start permanently unavailable");
    }
}

void explicitStartAfterSynchronousNormalDeadlineAndStartupInterruptionConnectsAgain()
{
    for (const bool startupInterruption : {false, true}) {
        Fixture fixture;
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "interruption reset fixture init failed");
        startFreshLiveNormal(fixture);
        expect(protectedCleanup(fixture, "interruption-reset-old-teardown").protection->error == ProtectionError::None,
            "interruption reset teardown failed");
        fixture.native.readiness = {};
        std::unique_ptr<WindowsProtectionCoordinator> restarted;
        auto* coordinator = &fixture.coordinator;
        if (startupInterruption) {
            // AgentServiceMain can interrupt the native guard before the
            // coordinator exists. No coordinator emergency flag accompanies it.
            fixture.native.nativeInterrupted.store(true, std::memory_order_release);
            fixture.native.now = clock(1'000U, 2U);
            restarted = std::make_unique<WindowsProtectionCoordinator>(fixture.store, fixture.native,
                WindowsProtectionCoordinatorConfig{.machineSessionId = session(40U), .defaultMode = ProtectionMode::Normal,
                    .cleanupRetryNow = [&] { return fixture.retryNow; },
                    .cancelUnreadyConnect = [&] {
                        fixture.native.nativeInterrupted.store(true, std::memory_order_release);
                        fixture.native.configuredMode = ProtectionMode::NoBlocking;
                    },
                    .emergencyReleaseOwnedPolicy = [&] {
                        fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
                        return true;
                    }});
            coordinator = restarted.get();
            (void)coordinator->initialize();
        } else {
            fixture.retryNow += 45s;
            fixture.native.now.bootElapsedMs += 45'000U;
            (void)coordinator->tick();
        }
        expect(!fixture.native.observation.nativeOwnedGuard && !retainsReconnectProtection(coordinator->snapshot().record),
            "terminal Normal window did not release before the next explicit Start");
        // Both terminal origins are authenticated ended requests. Production
        // GUI Start proves that certificate, then confirms the owner release
        // before submitting a new Connect; automatic Connect remains fenced.
        const auto terminalProof = coordinator->reconnectStatus(actor(), coordinator->captureGeneration());
        expect(terminalProof.normalRequestReleased && terminalProof.observed == ProtectionObservation::Open,
            "interrupted Normal request lacked exact terminal proof before explicit Start");
        LocalAgentWireRequest release;
        release.command = LocalAgentCommand::ReleaseOwnedProtection;
        release.context = context("explicit-start-reset-release", "explicit-start-reset-release-key");
        release.protectionMutation = ProtectionMutation{.expected = coordinator->captureGeneration()};
        const auto released = coordinator->handle(actor(), release, coordinator->captureGeneration(), [] { return legacySession(); });
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("explicit-start-after-interruption", "explicit-start-after-interruption-key");
        connect.sessionSelection = sessionSelection();
        fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true};
        const auto connected = coordinator->handle(actor(), connect, coordinator->captureGeneration(), [] { return legacySession(); });
        expect(ownerStopAccepted(released) && connected.session && connected.session->succeeded() &&
            !fixture.native.nativeInterrupted.load(std::memory_order_acquire) && fixture.native.interruptionResets > 0,
            startupInterruption ? "bootstrap native interruption permanently refused a later explicit Start" :
                "synchronous Normal deadline interruption permanently refused a later explicit Start");
        LocalAgentWireRequest cleanup;
        cleanup.command = LocalAgentCommand::DisconnectProtected;
        cleanup.context = context("interruption-reset-later-reconnect", "interruption-reset-later-reconnect-key");
        cleanup.protectionMutation = ProtectionMutation{.expected = coordinator->captureGeneration()};
        const auto protectedAgain = coordinator->handle(actor(), cleanup, coordinator->captureGeneration(), [] { return legacySession(); });
        const auto later = coordinator->snapshot();
        expect(protectedAgain.protection && protectedAgain.protection->error == ProtectionError::None && retainsReconnectProtection(later.record) &&
            later.record.recoveryDeadlineElapsedMs == fixture.native.now.bootElapsedMs + NormalUnreadyWindowMilliseconds,
            "resetting an old interruption disabled a later protected reconnect window");
    }
}

void fastStopTransientCleanupDebtAdvancesStampAndLaterConnects()
{
    Fixture fixture(ProtectionMode::Strict);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "fast Stop stamp fixture init failed");
    startFreshLiveNormal(fixture);
    std::promise<void> entered, retire;
    const auto retirement = retire.get_future().share();
    auto busy = std::async(std::launch::async, [&] {
        fixture.coordinator.runSerializedNative([&] { entered.set_value(); retirement.wait(); });
    });
    if (entered.get_future().wait_for(2s) != std::future_status::ready) {
        retire.set_value(); busy.wait(); expect(false, "stamp regression did not hold the coordinator mutex");
    }
    fixture.native.stopError = ProtectionError::CleanupRequired;
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("stamp-debt-stop", "stamp-debt-stop-key");
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    const auto stopped = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    const auto intent = fixture.store.load();
    retire.set_value(); busy.get();
    const auto debt = fixture.coordinator.tick();
    const auto durableDebt = fixture.store.load();
    expect(ownerStopAccepted(stopped) && intent.loaded() && durableDebt.loaded() &&
        debt.record.lastError == ProtectionError::CleanupRequired && intent.stamp != durableDebt.stamp &&
        debt.storageError == WindowsProtectionStateStoreError::None,
        "stamp regression did not persist a distinct cleanup-debt receipt after fast Stop");
    fixture.native.stopError = ProtectionError::None;
    fixture.retryNow += 15s;
    const auto cleaned = fixture.coordinator.tick();
    const auto final = fixture.store.load();
    expect(cleaned.record.phase == ProtectionPhase::IdleOpen && cleaned.record.lastError == ProtectionError::None &&
        cleaned.storageError == WindowsProtectionStateStoreError::None && final.loaded() && final.stamp != durableDebt.stamp,
        "cleanup retry reused the original fast Stop stamp and entered a permanent StampConflict loop");
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("connect-after-stamp-debt", "connect-after-stamp-debt-key");
    connect.sessionSelection = sessionSelection();
    const auto connected = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(connected.session && connected.session->succeeded(), "resolved fast Stop cleanup debt permanently refused the next Connect");
}

void transientOwnerResetSettlesOnTimerBeforeNextConnect()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "short owner retry init failed");
        startFreshLiveNormal(fixture);
        fixture.native.resetInterruptionOk = false;
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("short-retry-owner-stop", "short-retry-owner-stop-key");
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        const auto stopped = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        const auto failed = fixture.coordinator.tick();
        const auto resets = fixture.native.interruptionResets;
        const auto teardowns = fixture.native.stops;
        expect(ownerStopAccepted(stopped) && failed.record.lastError == ProtectionError::CleanupRequired &&
            resets > 0 && fixture.native.nativeInterrupted.load(), "transient reset failure did not retain Stop debt");
        fixture.retryNow += 999ms;
        (void)fixture.coordinator.tick();
        expect(fixture.native.interruptionResets == resets && fixture.native.stops == teardowns,
            "owner cleanup retried before its bounded short delay");
        fixture.native.resetInterruptionOk = true;
        fixture.retryNow += 1ms;
        const auto cleaned = fixture.coordinator.tick();
        const auto durable = fixture.store.load();
        expect(cleaned.record.lastError == ProtectionError::None && cleaned.error == ProtectionError::None &&
            cleaned.record.generation == stopped.protection->generation && durable.loaded() &&
            durable.record->generation == cleaned.record.generation &&
            fixture.native.interruptionResets == resets + 1 && fixture.native.stops == teardowns + 1 &&
            !fixture.native.nativeInterrupted.load(),
            "short timer retry skipped fresh teardown/reset or failed exact Stop durability");
        const auto settledTeardowns = fixture.native.stops;
        const auto settledResets = fixture.native.interruptionResets;
        LocalAgentWireRequest connect;
        connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("connect-after-short-reset-retry", "connect-after-short-reset-retry-key");
        connect.sessionSelection = sessionSelection();
        unsigned starts = 0U;
        const auto connected = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
            ++starts; return legacySession();
        });
        expect(connected.session && connected.session->succeeded() && starts == 1U &&
            fixture.native.stops == settledTeardowns && fixture.native.interruptionResets == settledResets,
            "settled next Connect repeated owner teardown or bypassed the admitted engine");
    }
}

void persistentOwnerResetFailureExhaustsShortRetriesAndKeepsConnectFenced()
{
    Fixture fixture;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "persistent owner retry init failed");
    startFreshLiveNormal(fixture);
    fixture.native.resetInterruptionOk = false;
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("persistent-reset-owner-stop", "persistent-reset-owner-stop-key");
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
        [] { return legacySession(); })), "persistent reset Stop was not accepted");
    (void)fixture.coordinator.tick();
    const auto firstResets = fixture.native.interruptionResets;
    for (unsigned attempt = 0U; attempt < 2U; ++attempt) {
        fixture.retryNow += 1s;
        const auto failed = fixture.coordinator.tick();
        expect(failed.record.lastError == ProtectionError::CleanupRequired && fixture.native.nativeInterrupted.load() &&
            fixture.native.interruptionResets == firstResets + static_cast<int>(attempt) + 1,
            "persistent native reset did not perform each fresh bounded short retry");
    }
    const auto exhaustedResets = fixture.native.interruptionResets;
    stop.context = context("repeat-persistent-reset-stop", "repeat-persistent-reset-stop-key");
    stop.protectionMutation->expected = fixture.coordinator.captureGeneration();
    expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
        [] { return legacySession(); })), "repeated same-release Stop lost its independent opening authority");
    fixture.retryNow += 1s;
    (void)fixture.coordinator.tick();
    expect(fixture.native.interruptionResets == exhaustedResets,
        "repeated same-release Stop renewed the exhausted short cleanup retry budget");
    fixture.retryNow += 58'999ms;
    (void)fixture.coordinator.tick();
    expect(fixture.native.interruptionResets == exhaustedResets,
        "persistent native reset remained in a short retry loop after exhausting its burst");
    fixture.retryNow += 1ms;
    (void)fixture.coordinator.tick();
    expect(fixture.native.interruptionResets == exhaustedResets + 1,
        "persistent native reset lost the slower post-sweep retry");
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("connect-during-persistent-reset", "connect-during-persistent-reset-key");
    connect.sessionSelection = sessionSelection();
    unsigned starts = 0U;
    const auto denied = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
        ++starts; return legacySession();
    });
    expect(starts == 0U && (!denied.session || !denied.session->succeeded()) && fixture.native.nativeInterrupted.load(),
        "retry scheduling treated persistent cleanup debt as authority for new engine work");
}

void newerOwnerStopHasItsOwnNativeResetRetryBudget()
{
    Fixture fixture;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "new Stop retry init failed");
    startFreshLiveNormal(fixture);
    const auto stopFor = [&](const std::string& suffix) {
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("retry-budget-stop-" + suffix, "retry-budget-stop-key-" + suffix);
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        return fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    };
    fixture.native.resetInterruptionOk = false;
    const auto firstStop = stopFor("old");
    expect(ownerStopAccepted(firstStop), "old Stop retry budget was not accepted");
    (void)fixture.coordinator.tick();
    for (unsigned attempt = 0U; attempt < 2U; ++attempt) {
        fixture.retryNow += 1s;
        (void)fixture.coordinator.tick();
    }
    // An explicit Start still has to finish all old cleanup before it can
    // acquire a new connection generation; the retry budget grants no lease.
    fixture.native.resetInterruptionOk = true;
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("new-request-after-old-retry-burst", "new-request-after-old-retry-burst-key");
    connect.sessionSelection = sessionSelection();
    const auto connected = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(connected.session && connected.session->succeeded(), "old cleanup could not finish before newer Start");
    fixture.native.resetInterruptionOk = false;
    const auto newerStop = stopFor("new");
    expect(ownerStopAccepted(newerStop) && newerStop.protection->generation.value > firstStop.protection->generation.value,
        "new Stop did not capture newer connection authority");
    (void)fixture.coordinator.tick();
    const auto resets = fixture.native.interruptionResets;
    fixture.retryNow += 1s;
    fixture.native.resetInterruptionOk = true;
    const auto cleaned = fixture.coordinator.tick();
    expect(fixture.native.interruptionResets == resets + 1 && cleaned.error == ProtectionError::None &&
        cleaned.record.generation == newerStop.protection->generation && !fixture.native.nativeInterrupted.load(),
        "older release exhausted the newer Stop retry budget or replaced its exact generation");
    const auto settled = fixture.native.interruptionResets;
    fixture.retryNow += 15s;
    (void)fixture.coordinator.tick();
    expect(fixture.native.interruptionResets == settled && fixture.coordinator.captureGeneration() == newerStop.protection->generation,
        "obsolete owner retry mutated the fully completed newer Stop");
}

void deadlineSweepRacingFastStopFencesNewConnectionUntilEverySweepRetires()
{
    Fixture fixture;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "sweep race fixture init failed");
    startFreshLiveNormal(fixture);
    expect(protectedCleanup(fixture, "sweep-race-old-teardown").protection->error == ProtectionError::None, "sweep race teardown failed");
    std::promise<void> held, retire, timerEntered, finishTimer;
    const auto retirement = retire.get_future().share();
    const auto timerRetirement = finishTimer.get_future().share();
    auto busy = std::async(std::launch::async, [&] {
        fixture.coordinator.runSerializedNative([&] { held.set_value(); retirement.wait(); });
    });
    if (held.get_future().wait_for(2s) != std::future_status::ready) {
        retire.set_value(); busy.wait(); expect(false, "sweep race did not hold the coordinator mutex");
    }
    std::atomic<unsigned> sweeps{0U};
    fixture.emergencyReleaseOwnedPolicy = [&] {
        if (sweeps.fetch_add(1U, std::memory_order_acq_rel) == 0U) {
            timerEntered.set_value(); timerRetirement.wait();
        }
        fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
        return true;
    };
    fixture.retryNow += 45s;
    fixture.native.now.bootElapsedMs += 45'000U;
    auto timer = std::async(std::launch::async, [&] { return fixture.coordinator.tick(); });
    if (timerEntered.get_future().wait_for(2s) != std::future_status::ready) {
        finishTimer.set_value(); retire.set_value(); busy.wait(); timer.wait();
        expect(false, "Normal deadline did not start the independent delayed sweep");
    }
    const auto captured = fixture.coordinator.captureGeneration();
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("stop-racing-deadline", "stop-racing-deadline-key");
    stop.protectionMutation = ProtectionMutation{.expected = captured};
    auto stopping = std::async(std::launch::async, [&] {
        return fixture.coordinator.handle(actor(), stop, captured, [] { return legacySession(); });
    });
    const bool stopBounded = stopping.wait_for(1500ms) == std::future_status::ready;
    if (!stopBounded) {
        finishTimer.set_value(); retire.set_value(); busy.wait(); timer.wait(); stopping.wait();
        expect(false, "fast Stop waited for the older independent deadline sweep");
    }
    const auto stopped = stopping.get();
    retire.set_value(); busy.get();
    const auto resetsBefore = fixture.native.interruptionResets;
    (void)fixture.coordinator.tick();
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("connect-during-old-sweep", "connect-during-old-sweep-key");
    connect.sessionSelection = sessionSelection();
    unsigned starts = 0U;
    const auto refused = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
        ++starts; return legacySession();
    });
    const bool fenced = starts == 0U && (!refused.session || !refused.session->succeeded()) &&
        fixture.native.interruptionResets == resetsBefore && fixture.native.nativeInterrupted.load(std::memory_order_acquire);
    finishTimer.set_value();
    (void)timer.get();
    const bool noStalePublication = stopped.protection &&
        fixture.coordinator.captureGeneration() == stopped.protection->generation;
    fixture.retryNow += 15s;
    const auto cleaned = fixture.coordinator.tick();
    expect(ownerStopAccepted(stopped) && fenced && noStalePublication && sweeps.load() >= 2U &&
        cleaned.record.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(cleaned.record),
        "one completed sweep cleared interruption, admitted Connect, or published a stale snapshot while another sweep could still delete blocks");
    LocalAgentWireRequest strict;
    strict.command = LocalAgentCommand::SetProtectionMode;
    strict.context = context("new-strict-after-all-sweeps", "new-strict-after-all-sweeps-key");
    strict.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::Strict};
    const auto selected = fixture.coordinator.handle(actor(), strict, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    connect.context = context("new-connect-after-all-sweeps", "new-connect-after-all-sweeps-key");
    const auto connected = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
        ++starts; return legacySession();
    });
    const auto newGeneration = fixture.coordinator.captureGeneration();
    fixture.retryNow += 60s;
    (void)fixture.coordinator.tick();
    const auto current = fixture.coordinator.snapshot();
    expect(selected.protection && selected.protection->error == ProtectionError::None && connected.session && connected.session->succeeded() &&
        starts == 1U && current.record.mode == ProtectionMode::Strict && current.record.generation == newGeneration &&
        fixture.native.observation.nativeOwnedGuard && !fixture.native.nativeInterrupted.load(),
        "an old sweep/snapshot affected the newer Strict connection or prevented its explicit Start");
}

void oldLegacyStopReceiptCannotSweepANewerConnection()
{
    Fixture fixture;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "legacy Stop replay fixture init failed");
    startFreshLiveNormal(fixture);
    unsigned sweeps = 0U;
    fixture.emergencyReleaseOwnedPolicy = [&] {
        ++sweeps;
        fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
        return true;
    };
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseProtection;
    stop.context = context("legacy-stop-replay", "legacy-stop-replay-key");
    const auto first = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(first.session && first.session->succeeded(), "legacy Stop replay fixture failed its first release");
    (void)fixture.coordinator.tick();
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("new-connection-after-legacy-stop", "new-connection-after-legacy-stop-key");
    connect.sessionSelection = sessionSelection();
    const auto connected = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(connected.session && connected.session->succeeded(), "legacy Stop replay fixture failed to create its newer connection");
    const auto current = fixture.coordinator.snapshot();
    const auto priorSweeps = sweeps;
    const auto replay = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    const auto after = fixture.coordinator.snapshot();
    expect(replay.session && replay.session->succeeded() && sweeps == priorSweeps &&
        after.record.generation == current.record.generation && after.record.phase == ProtectionPhase::OnlineProtected &&
        fixture.native.observation.nativeOwnedGuard,
        "an old legacy Stop receipt swept or replaced a newer connection's owned protection");
}

void authorityReadErrorsPreserveEveryNativeBlockUntilAuthenticatedStopRetry()
{
    constexpr std::array errors{WindowsProtectionStateFileIoError::Unavailable,
        WindowsProtectionStateFileIoError::ReparseDetected, WindowsProtectionStateFileIoError::Oversize,
        WindowsProtectionStateFileIoError::StorageFailure, WindowsProtectionStateFileIoError::LockFailure};
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking})
        for (unsigned nativeBlocks = 0U; nativeBlocks != 4U; ++nativeBlocks)
            for (unsigned authorityRead = 0U; authorityRead != 4U; ++authorityRead)
                for (const auto error : errors) {
                    Fixture fixture(mode);
                    const auto original = ownedRecord(mode);
                    seed(fixture, original);
                    ProtectionCommand stop{.kind = ProtectionCommandKind::Release,
                        .actor = {.identity = original.owner, .processOwnerKey = digest(110U), .authenticated = true},
                        .expected = original.generation,
                        .idempotency = {.keyDigest = digest(111U), .requestDigest = digest(112U)},
                        .releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease};
                    const auto released = reduceProtection(original, stop, fixture.native.now);
                    expect(released.error == ProtectionError::None &&
                        fixture.store.writeOwnerStop({.earliestConnection = original.generation,
                            .latestConnection = released.record.generation, .releasedRecord = released.record}) == WindowsProtectionStateStoreError::None,
                        "authority read fixture did not write a valid Stop tombstone");
                    fixture.native.observation = {.state = (nativeBlocks & 1U) != 0U
                            ? WindowsProtectionObservedState::OwnedGuarded : WindowsProtectionObservedState::CleanOpen,
                        .preexistingGuard = (nativeBlocks & 1U) != 0U, .nativeOwnedGuard = (nativeBlocks & 1U) != 0U,
                        .selectiveGuard = (nativeBlocks & 2U) != 0U};
                    const auto before = fixture.native.observation;
                    fixture.io.reads.fill(0U);
                    if (authorityRead == 0U) fixture.io.ownerStopReadError = error;
                    if (authorityRead == 1U) fixture.io.onRead = [error](const WindowsProtectionStateFile file, const unsigned read) {
                        // First Floor authenticates the journal; second Floor
                        // authenticates the independent Stop leaf's interval.
                        return file == WindowsProtectionStateFile::Floor && read % 2U == 0U
                            ? error : WindowsProtectionStateFileIoError::None;
                    };
                    if (authorityRead >= 2U)
                        fixture.io.readErrors[FakeIo::slot(authorityRead == 2U ? WindowsProtectionStateFile::Record
                            : WindowsProtectionStateFile::Floor)] = error;
                    const auto writes = fixture.io.writes.size();
                    unsigned startupCalls = 0U;
                    fixture.startupRecovery = [&] { ++startupCalls; return ProtectionError::None; };
                    const auto assertUnchanged = [&](const WindowsProtectionCoordinatorSnapshot& state) {
                        expect(state.error == ProtectionError::RecoveryRequired && fixture.native.arms == 0 &&
                            fixture.native.stops == 0 && fixture.native.releases == 0 && fixture.native.failureReleases == 0 &&
                            fixture.native.configuredModes.empty() && fixture.native.resumes == 0 && startupCalls == 0U &&
                            fixture.io.writes.size() == writes && fixture.native.observation.state == before.state &&
                            fixture.native.observation.preexistingGuard == before.preexistingGuard &&
                            fixture.native.observation.nativeOwnedGuard == before.nativeOwnedGuard &&
                            fixture.native.observation.selectiveGuard == before.selectiveGuard,
                            "authority read error changed native B/Q or authenticated state mode=" +
                                std::to_string(static_cast<unsigned>(mode)) + " blocks=" + std::to_string(nativeBlocks) +
                                " read=" + std::to_string(authorityRead) + " error=" + std::to_string(static_cast<unsigned>(error)));
                    };
                    assertUnchanged(fixture.coordinator.initialize());
                    assertUnchanged(fixture.coordinator.tick());
                    fixture.io.ownerStopReadError = WindowsProtectionStateFileIoError::None;
                    fixture.io.readErrors.fill(WindowsProtectionStateFileIoError::None);
                    fixture.io.onRead = {};
                    const auto authenticated = fixture.coordinator.tick();
                    expect(authenticated.record.phase == ProtectionPhase::IdleOpen &&
                        !retainsReconnectProtection(authenticated.record) && fixture.native.arms == 0 &&
                        !fixture.native.observation.nativeOwnedGuard && !fixture.native.observation.selectiveGuard,
                        "authenticated Stop retry rearmed or retained an old connection");
                }
}

void journalReloadWithNoClockSampleRetainsOnlyTheOriginalNormalDeadline()
{
    for (const bool protectedReplacement : {false, true}) {
        Fixture fixture(ProtectionMode::Normal);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "empty-clock reload init");
        if (protectedReplacement) {
            startFreshLiveNormal(fixture);
            expect(protectedCleanup(fixture, "empty-clock-reload-command39").protection->error == ProtectionError::None,
                "empty-clock reload command39");
        } else {
            LocalAgentWireRequest initial;
            initial.command = LocalAgentCommand::ConnectSession;
            initial.context = context("empty-clock-reload-first", "empty-clock-reload-first-key");
            initial.sessionSelection = sessionSelection();
            expect(fixture.coordinator.handle(actor(), initial, fixture.coordinator.captureGeneration(),
                [] { return legacySession(); }).session->succeeded(), "empty-clock reload initial Start");
        }
        fixture.native.readiness = {};
        const auto deadline = fixture.coordinator.snapshot().record.recoveryDeadlineElapsedMs;
        fixture.retryNow += 10s; fixture.native.now.bootElapsedMs += 10'000U;
        fixture.io.writeFaults = {WindowsProtectionStateFileIoError::None, WindowsProtectionStateFileIoError::StorageFailure};
        fixture.io.onWrite = [&](const WindowsProtectionStateFile file, std::span<const std::uint8_t>) {
            if (file == WindowsProtectionStateFile::Floor) fixture.native.now.trusted = false;
        };
        LocalAgentWireRequest replacement;
        replacement.command = LocalAgentCommand::ConnectSession;
        replacement.context = context("empty-clock-reload-pending", "empty-clock-reload-pending-key");
        replacement.sessionSelection = sessionSelection();
        const auto failed = fixture.coordinator.handle(actor(), replacement, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); });
        fixture.io.onWrite = {};
        expect(failed.session && !failed.session->succeeded() && fixture.native.trustedClock() == ClockSample{} &&
            retainsReconnectProtection(fixture.coordinator.snapshot().record), "empty-clock reload did not retain a pending request");
        const auto arms = fixture.native.arms;
        fixture.retryNow += 34s; fixture.native.now.bootElapsedMs += 34'000U;
        const auto at44 = fixture.coordinator.tick();
        expect(retainsReconnectProtection(at44.record) && at44.record.recoveryDeadlineElapsedMs == deadline &&
            fixture.native.failureReleases == 0 && fixture.native.observation.nativeOwnedGuard,
            "journal reinitialize discarded the existing Normal lease before its original 45 seconds");
        fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
        const auto at45 = fixture.coordinator.tick();
        expect(at45.record.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(at45.record) &&
            !fixture.native.observation.nativeOwnedGuard && fixture.native.arms == arms,
            "journal reinitialize with {} clock extended the original Normal lease beyond 45 seconds");
    }
}

void typedMaintenanceIntentAndCompletionStayTerminalAfterCrashInEveryMode()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking})
        for (const auto reason : {ProtectionReleaseReason::AdministrativeRecovery, ProtectionReleaseReason::Uninstall})
            for (const bool completed : {false, true}) {
                Fixture live(mode);
                expect(live.coordinator.initialize().error == ProtectionError::None, "typed maintenance live init");
                startFreshLiveNormal(live);
                expect(protectedCleanup(live, "typed-maintenance-command39").protection->error == ProtectionError::None,
                    "typed maintenance retained fixture");
                const auto prior = live.coordinator.snapshot().record;
                const auto intent = prepareWindowsProtectionUninstallIntent(prior, reason);
                expect(intent && !retainsReconnectProtection(*intent) && !intent->recoveryDeadlineElapsedMs,
                    "typed maintenance intent retained connection authority");
                const auto clean = completeWindowsProtectionUninstallIntent(*intent, true);
                expect(clean && !retainsReconnectProtection(*clean) && !clean->recoveryDeadlineElapsedMs,
                    "typed maintenance completion retained connection authority");
                Fixture restarted(mode);
                seed(restarted, completed ? *clean : *intent);
                restarted.native.observation = {.state = completed ? WindowsProtectionObservedState::CleanOpen
                        : WindowsProtectionObservedState::OwnedGuarded,
                    .preexistingGuard = !completed && mode != ProtectionMode::NoBlocking,
                    .nativeOwnedGuard = !completed && mode != ProtectionMode::NoBlocking,
                    .selectiveGuard = !completed};
                const auto restored = restarted.coordinator.initialize();
                expect(restored.record.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(restored.record) &&
                    restarted.native.arms == 0 && !restarted.native.observation.nativeOwnedGuard &&
                    !restarted.native.observation.selectiveGuard,
                    "maintenance crash restart rearmed canceled connection mode=" + std::to_string(static_cast<unsigned>(mode)) +
                        " completed=" + std::to_string(completed));
                restarted.retryNow += 10min;
                (void)restarted.coordinator.tick();
                expect(restarted.native.arms == 0 && !restarted.native.observation.nativeOwnedGuard &&
                    !restarted.native.observation.selectiveGuard, "maintenance background retry rearmed without Start");
            }
}

void command39AfterSameSidRelogonReturnsTheCommittedReconnectEpoch()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "relogon command39 init");
        startFreshLiveNormal(fixture);
        const auto before = fixture.coordinator.captureGeneration();
        const auto relogged = actor(31U, 10U, 21U);
        LocalAgentWireRequest cleanup;
        cleanup.command = LocalAgentCommand::DisconnectProtected;
        cleanup.context = context("relogon-command39", "relogon-command39-key");
        cleanup.protectionMutation = ProtectionMutation{.expected = before};
        const auto accepted = fixture.coordinator.handle(relogged, cleanup, before, [] { return legacySession(); });
        const auto current = fixture.coordinator.snapshot();
        expect(accepted.protection && accepted.protection->error == ProtectionError::None &&
            fixture.native.beginReattachCalls == 1 && fixture.native.completeReattachCalls == 1 &&
            current.record.owner.logonDigest == relogged.logonKey() && current.reconnectEpoch.value == before.value + 2U &&
            accepted.protection->reconnectEpoch == current.reconnectEpoch,
            "successful relogon command39 returned captured/pre-reattach generation as reconnect epoch");
        expect(fixture.coordinator.reconnectStatus(relogged, *accepted.protection->reconnectEpoch).error == ProtectionError::None &&
            fixture.coordinator.reconnectStatus(relogged, before).error == ProtectionError::StaleGeneration,
            "relogon GUI epoch did not authenticate exact committed command39");
        LocalAgentWireRequest preference;
        preference.command = LocalAgentCommand::SetProtectionMode;
        preference.context = context("relogon-command39-preference", "relogon-command39-preference-key");
        preference.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = mode};
        expect(fixture.coordinator.handle(relogged, preference, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); }).protection->error == ProtectionError::None, "relogon epoch preference mutation");
        const auto replayed = fixture.coordinator.handle(relogged, cleanup, before, [] { return legacySession(); });
        expect(replayed.protection && replayed.protection->error == ProtectionError::None &&
            replayed.protection->reconnectEpoch == accepted.protection->reconnectEpoch,
            "duplicate command39 after preference returned a newer generation instead of its receipt epoch");
    }
}

void activeCommand39EpochSurvivesReceiptPressureAndRestart()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "active receipt pressure init");
        startFreshLiveNormal(fixture);
        const auto disconnected = protectedCleanup(fixture, "active-receipt-pressure-command39");
        expect(disconnected.protection && disconnected.protection->error == ProtectionError::None &&
            disconnected.protection->reconnectEpoch, "active receipt pressure command39 lacks epoch");
        const auto epoch = *disconnected.protection->reconnectEpoch;
        fixture.native.readiness = {};
        const auto deadline = fixture.coordinator.snapshot().record.recoveryDeadlineElapsedMs;
        for (unsigned index = 0U; index < MaxProtectionReceipts + 8U; ++index) {
            LocalAgentWireRequest preference;
            preference.command = LocalAgentCommand::SetProtectionMode;
            preference.context = context("active-pressure-" + std::to_string(index), "active-pressure-key-" + std::to_string(index));
            preference.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = mode};
            const auto changed = fixture.coordinator.handle(actor(), preference, fixture.coordinator.captureGeneration(),
                [] { return legacySession(); });
            expect(changed.protection && changed.protection->error == ProtectionError::None,
                "active receipt pressure preference rejected before the bounded ring filled");
        }
        const auto before = fixture.coordinator.snapshot();
        expect(before.record.idempotencyReceiptCount == MaxProtectionReceipts && before.reconnectEpoch == epoch &&
            retainsReconnectProtection(before.record) && before.record.recoveryDeadlineElapsedMs == deadline,
            "receipt pressure changed active reconnect authority or original deadline");
        Fixture restarted(mode);
        restarted.io.files = fixture.io.files;
        restarted.native.now = fixture.native.now;
        const auto restored = restarted.coordinator.initialize();
        const auto proof = restarted.coordinator.reconnectStatus(actor(), epoch);
        expect(restored.reconnectEpoch == epoch && retainsReconnectProtection(restored.record) &&
            restored.record.recoveryDeadlineElapsedMs == deadline && proof.error == ProtectionError::None &&
            proof.reconnectEpoch == epoch && !proof.normalRequestReleased,
            "receipt eviction lost exact active command39 reconnect epoch after restart");
    }
}

void activeCommand39EpochSurvivesSameSidRelogonPreferenceAndRestart()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "retained relogon init");
        startFreshLiveNormal(fixture);
        const auto disconnected = protectedCleanup(fixture, "retained-relogon-command39");
        expect(disconnected.protection && disconnected.protection->error == ProtectionError::None &&
            disconnected.protection->reconnectEpoch, "retained relogon command39 epoch");
        const auto epoch = *disconnected.protection->reconnectEpoch;
        const auto deadline = fixture.coordinator.snapshot().record.recoveryDeadlineElapsedMs;
        const auto relogged = actor(31U, 10U, 21U);
        LocalAgentWireRequest preference;
        preference.command = LocalAgentCommand::SetProtectionMode;
        preference.context = context("retained-relogon-preference", "retained-relogon-preference-key");
        preference.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = mode};
        const auto changed = fixture.coordinator.handle(relogged, preference, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); });
        const auto after = fixture.coordinator.snapshot();
        const bool openOnlyPreference = mode == ProtectionMode::NoBlocking;
        expect(changed.protection && changed.protection->error == ProtectionError::None &&
            fixture.native.beginReattachCalls == (openOnlyPreference ? 0 : 1) &&
            fixture.native.completeReattachCalls == (openOnlyPreference ? 0 : 1) &&
            after.record.owner.logonDigest == (openOnlyPreference ? principal().logonDigest : relogged.logonKey()) && after.reconnectEpoch == epoch &&
            after.record.recoveryDeadlineElapsedMs == deadline &&
            fixture.coordinator.reconnectStatus(relogged, epoch).error == ProtectionError::None,
            "a same-SID relogon preference discarded the already active command39 epoch or deadline" +
                describeCoordinator(after) + " reconnectEpoch=" + std::to_string(after.reconnectEpoch.value) +
                " expectedEpoch=" + std::to_string(epoch.value) + " beginReattach=" + std::to_string(fixture.native.beginReattachCalls));
        Fixture restarted(mode);
        restarted.io.files = fixture.io.files;
        restarted.native.now = fixture.native.now;
        const auto restored = restarted.coordinator.initialize();
        expect(restored.reconnectEpoch == epoch && restored.record.recoveryDeadlineElapsedMs == deadline &&
            restarted.coordinator.reconnectStatus(relogged, epoch).error == ProtectionError::None,
            "relogon preference did not preserve its old command39 epoch durably across restart");
    }
}

void admittedNormalDeadlineExpiresBeforeASustainedAuthorityReloadOutage()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "live authority outage init");
        startFreshLiveNormal(fixture);
        expect(protectedCleanup(fixture, "live-authority-outage-command39").protection->error == ProtectionError::None,
            "live authority outage request");
        fixture.native.observation.selectiveGuard = true;
        const auto armed = fixture.native.arms;
        fixture.io.ownerStopReadError = WindowsProtectionStateFileIoError::StorageFailure;
        expect(fixture.coordinator.initialize().error == ProtectionError::RecoveryRequired,
            "live authority outage failed to request journal reload");
        fixture.retryNow += 44s; fixture.native.now.bootElapsedMs += 44'000U;
        const auto before = fixture.coordinator.tick();
        expect(before.error == ProtectionError::RecoveryRequired && fixture.native.failureReleases == 0 &&
            fixture.native.observation.selectiveGuard && fixture.native.arms == armed,
            "authority reload outage mutated an admitted request before its deadline");
        fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
        const auto expired = fixture.coordinator.tick();
        if (mode == ProtectionMode::Normal)
            expect(expired.record.phase == ProtectionPhase::IdleOpen && !fixture.native.observation.nativeOwnedGuard &&
                !fixture.native.observation.selectiveGuard && fixture.native.failureReleases != 0 && fixture.native.arms == armed,
                "journal reload outage starved the already admitted original Normal deadline");
        else
            expect(expired.error == ProtectionError::RecoveryRequired && fixture.native.failureReleases == 0 &&
                fixture.native.observation.selectiveGuard && fixture.native.arms == armed,
                "Normal deadline released Strict/NoBlocking during authority reload outage");
    }
}

void startupReservationWriteOutageAndClockLossKeepTheFirstLiveNormalLease()
{
    for (const bool uncertainAtReload : {false, true}) {
    Fixture fixture(ProtectionMode::Normal);
    Fixture live(ProtectionMode::Normal);
    expect(live.coordinator.initialize().error == ProtectionError::None, "startup outage real Online seed init");
    startFreshLiveNormal(live);
    const auto online = live.coordinator.snapshot().record;
    seed(fixture, online);
    fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
        .preexistingGuard = true, .nativeOwnedGuard = true};
    fixture.io.writeFaults.assign(100U, WindowsProtectionStateFileIoError::StorageFailure);
    const auto first = fixture.coordinator.initialize();
    const auto originalDeadline = first.record.recoveryDeadlineElapsedMs;
    expect(retainsReconnectProtection(first.record) && originalDeadline == 55'000U && fixture.native.failureReleases == 0,
        "startup reservation outage did not admit the first bounded Normal request");
    fixture.retryNow += 10s; fixture.native.now.bootElapsedMs += 10'000U;
    (void)fixture.coordinator.tick();
    expect(fixture.store.load().record->generation == online.generation,
        "startup reservation outage unexpectedly replaced the old durable Online record");
    fixture.retryNow += 34s; fixture.native.now.bootElapsedMs += 34'000U; fixture.native.now.trusted = false;
    fixture.native.validateReattachOk = !uncertainAtReload;
    fixture.native.reattachAuthorityUncertain = uncertainAtReload;
    const auto at44 = fixture.coordinator.tick();
    expect(retainsReconnectProtection(at44.record) && at44.record.recoveryDeadlineElapsedMs == originalDeadline &&
        fixture.native.failureReleases == 0 && fixture.native.observation.nativeOwnedGuard,
        "old-journal reload plus {} clock lost the original startup Normal lease before 45 seconds uncertainReattach=" +
            std::to_string(uncertainAtReload));
    const auto armed = fixture.native.arms;
    fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
    const auto at45 = fixture.coordinator.tick();
    expect(at45.record.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(at45.record) &&
        !fixture.native.observation.nativeOwnedGuard && fixture.native.arms == armed,
        "sustained startup write outage plus clock loss replenished the first Normal lease uncertainReattach=" +
            std::to_string(uncertainAtReload));
    }
}

void uncertainReattachReadsPreserveNativeAuthorityAndTheOriginalNormalBudget()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking})
        for (const bool existingBudget : {false, true})
            for (const bool authenticatedRetry : {false, true}) {
                Fixture fixture(mode);
                Fixture live(mode);
                expect(live.coordinator.initialize().error == ProtectionError::None, "uncertain real Online seed init");
                startFreshLiveNormal(live);
                auto original = live.coordinator.snapshot().record;
                if (existingBudget && mode == ProtectionMode::Normal) original.recoveryDeadlineElapsedMs = 55'000U;
                seed(fixture, original);
                fixture.native.validateReattachOk = false;
                fixture.native.reattachAuthorityUncertain = true;
                fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
                    .preexistingGuard = mode != ProtectionMode::NoBlocking,
                    .nativeOwnedGuard = mode != ProtectionMode::NoBlocking, .selectiveGuard = true};
                const auto before = fixture.native.observation;
                const auto assertUncertain = [&](const WindowsProtectionCoordinatorSnapshot& result) {
                    expect(result.error == ProtectionError::RecoveryRequired && result.record.generation == original.generation &&
                        result.record.owner == original.owner && fixture.native.configuredModes.empty() &&
                        fixture.native.arms == 0 && fixture.native.stops == 0 && fixture.native.releases == 0 &&
                        fixture.native.failureReleases == 0 && fixture.native.observation.state == before.state &&
                        fixture.native.observation.nativeOwnedGuard == before.nativeOwnedGuard &&
                        fixture.native.observation.preexistingGuard == before.preexistingGuard && fixture.native.observation.selectiveGuard,
                        "uncertain reattach read advanced owner/generation or changed native B/Q");
                };
                const auto initialized = fixture.coordinator.initialize();
                assertUncertain(initialized);
                if (mode == ProtectionMode::Normal)
                    expect(initialized.record.phase == ProtectionPhase::DisconnectedProtected && retainsReconnectProtection(initialized.record),
                        "same-generation uncertainty ledger lost to a real current-generation Online receipt tie");
                const auto persisted = fixture.store.load();
                expect(persisted.loaded() && persisted.record->generation == original.generation &&
                    persisted.record->owner == original.owner && (mode != ProtectionMode::Normal ||
                        persisted.record->recoveryDeadlineElapsedMs == 55'000U),
                    "uncertain startup did not durably preserve same-generation Normal clock metadata");
                fixture.retryNow += 44s; fixture.native.now.bootElapsedMs += 44'000U;
                assertUncertain(fixture.coordinator.tick());
                if (authenticatedRetry) {
                    fixture.native.validateReattachOk = true;
                    fixture.native.reattachAuthorityUncertain = false;
                    const auto recovered = fixture.coordinator.tick();
                    expect(recovered.record.owner == original.owner && recovered.record.generation.value >= original.generation.value &&
                        (mode != ProtectionMode::Normal || recovered.record.recoveryDeadlineElapsedMs == 55'000U),
                        "successful authenticated reattach retry lost the old owner or renewed its Normal budget");
                }
                fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
                const auto at45 = fixture.coordinator.tick();
                if (mode == ProtectionMode::Normal)
                    expect(at45.record.phase == ProtectionPhase::IdleOpen && !fixture.native.observation.nativeOwnedGuard &&
                        !fixture.native.observation.selectiveGuard &&
                        fixture.coordinator.reconnectStatus(actor(), fixture.coordinator.captureGeneration()).normalRequestReleased,
                        "ongoing reattach read uncertainty retained Normal B/Q beyond its first 45 seconds");
                else if (!authenticatedRetry) assertUncertain(at45);
                if (mode == ProtectionMode::Normal) {
                    LocalAgentWireRequest late;
                    late.command = LocalAgentCommand::ConnectSession;
                    late.context = context("uncertain-late-no-owner-release", "uncertain-late-no-owner-release-key");
                    late.sessionSelection = sessionSelection();
                    unsigned lateEngineCalls = 0U;
                    const auto lateResult = fixture.coordinator.handle(actor(), late, fixture.coordinator.captureGeneration(), [&] {
                        ++lateEngineCalls; return legacySession();
                    });
                    expect(lateResult.session && !lateResult.session->succeeded() && lateEngineCalls == 0U,
                        "late Connect bypassed the expired uncertainty request without explicit owner release");
                    fixture.native.validateReattachOk = true;
                    fixture.native.reattachAuthorityUncertain = false;
                    LocalAgentWireRequest stop;
                    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
                    stop.context = context("uncertain-explicit-stop", "uncertain-explicit-stop-key");
                    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
                    expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
                        [] { return legacySession(); })), "uncertainty terminal request could not accept explicit Stop");
                    (void)fixture.coordinator.tick();
                    fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
                        .peerRxObserved = true, .peerRxRequired = true};
                    late.context = context("uncertain-new-user-start", "uncertain-new-user-start-key");
                    const auto fresh = fixture.coordinator.handle(actor(), late, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
                    expect(fresh.session && fresh.session->succeeded() && fixture.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
                        "explicit Stop plus fresh Start failed after uncertain reattach's terminal Normal release");
                }
            }
}

void failedButAppliedCommand39RelogonReturnsItsEpochAndRestoresItAfterRestart()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "failed applied epoch init");
        startFreshLiveNormal(fixture);
        const auto before = fixture.coordinator.captureGeneration();
        const auto relogged = actor(31U, 10U, 21U);
        fixture.native.stopResult = [](const ProtectionReleaseReason reason) {
            return reason == ProtectionReleaseReason::AdministrativeRecovery
                ? ProtectionError::CleanupRequired : ProtectionError::None;
        };
        LocalAgentWireRequest cleanup;
        cleanup.command = LocalAgentCommand::DisconnectProtected;
        cleanup.context = context("failed-applied-relogon-command39", "failed-applied-relogon-command39-key");
        cleanup.protectionMutation = ProtectionMutation{.expected = before};
        const auto applied = fixture.coordinator.handle(relogged, cleanup, before, [] { return legacySession(); });
        const auto after = fixture.coordinator.snapshot();
        expect(applied.protection && applied.protection->error != ProtectionError::None &&
            applied.protection->reconnectEpoch == after.reconnectEpoch && after.reconnectEpoch.value == before.value + 2U &&
            retainsReconnectProtection(after.record),
            "failed-but-applied command39 lost its committed epoch after automatic relogon");
        const auto epoch = *applied.protection->reconnectEpoch;
        const auto deadline = after.record.recoveryDeadlineElapsedMs;
        const auto liveProof = fixture.coordinator.reconnectStatus(relogged, epoch);
        expect(liveProof.error == ProtectionError::None && liveProof.reconnectEpoch == epoch && !liveProof.normalRequestReleased &&
            fixture.native.stopReasons.size() >= 2U && fixture.native.stopReasons[0U] == ProtectionReleaseReason::AdministrativeRecovery &&
            fixture.native.stopReasons[1U] == ProtectionReleaseReason::NormalDisconnect,
            "fresh exact-epoch proof kept the historical command39 cleanup error after native fallback completed");
        Fixture restarted(mode);
        restarted.io.files = fixture.io.files;
        restarted.native.now = fixture.native.now;
        const auto restored = restarted.coordinator.initialize();
        const auto proof = restarted.coordinator.reconnectStatus(relogged, epoch);
        expect(restored.reconnectEpoch == epoch && retainsReconnectProtection(restored.record) &&
            restored.record.recoveryDeadlineElapsedMs == deadline && proof.reconnectEpoch == epoch &&
            proof.error != ProtectionError::StaleGeneration,
            "restart discarded the retained epoch because command39 cleanup had returned an error");
    }
}

void freshNormalWithoutALiveLeaseCannotInventAWindowFromAnEmptyClock()
{
    for (const bool uncertainReattach : {false, true}) {
        Fixture live(ProtectionMode::Normal);
        expect(live.coordinator.initialize().error == ProtectionError::None, "fresh empty-clock real Online init");
        startFreshLiveNormal(live);
        Fixture restarted(ProtectionMode::Normal);
        seed(restarted, live.coordinator.snapshot().record);
        restarted.native.now.trusted = false;
        restarted.native.validateReattachOk = !uncertainReattach;
        restarted.native.reattachAuthorityUncertain = uncertainReattach;
        restarted.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
            .preexistingGuard = true, .nativeOwnedGuard = true};
        const auto result = restarted.coordinator.initialize();
        const auto terminalProof = restarted.coordinator.reconnectStatus(actor(), restarted.coordinator.captureGeneration());
        expect((result.error == ProtectionError::None || result.error == ProtectionError::ClockUntrusted) &&
            result.record.phase == ProtectionPhase::IdleOpen &&
            !retainsReconnectProtection(result.record) && !result.record.recoveryDeadlineElapsedMs &&
            restarted.native.arms == 0 && !restarted.native.observation.nativeOwnedGuard &&
            terminalProof.available && terminalProof.normalRequestReleased && terminalProof.observed == ProtectionObservation::Open,
            "fresh authenticated Normal startup invented 45 seconds from {} clock uncertainReattach=" +
                std::to_string(uncertainReattach) + describeCoordinator(result));
        restarted.native.now.trusted = true;
        restarted.native.validateReattachOk = true;
        restarted.native.reattachAuthorityUncertain = false;
        LocalAgentWireRequest late;
        late.command = LocalAgentCommand::ConnectSession;
        late.context = context("fresh-empty-clock-late-connect", "fresh-empty-clock-late-connect-key");
        late.sessionSelection = sessionSelection();
        unsigned engineCalls = 0U;
        const auto refused = restarted.coordinator.handle(actor(), late, restarted.coordinator.captureGeneration(), [&] {
            ++engineCalls; return legacySession();
        });
        expect(refused.session && !refused.session->succeeded() && engineCalls == 0U && restarted.native.arms == 0,
            "restored clock bypassed the terminal Normal request fence without explicit owner release");
    }
}

void rawNormalPreferenceWithEmptyClockPreservesTheAdmittedPendingStartLease()
{
    for (const bool uncertainReceiptAt44 : {false, true}) {
        Fixture fixture(ProtectionMode::Normal);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "raw Normal empty-clock init");
        LocalAgentWireRequest start;
        start.command = LocalAgentCommand::ConnectSession;
        start.context = context("raw-normal-pending-start", "raw-normal-pending-start-key");
        start.sessionSelection = sessionSelection();
        expect(fixture.coordinator.handle(actor(), start, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); }).session->succeeded(), "raw Normal pending Start admission");
        const auto deadline = fixture.coordinator.snapshot().record.recoveryDeadlineElapsedMs;
        fixture.retryNow += 10s; fixture.native.now.bootElapsedMs += 10'000U; fixture.native.now.trusted = false;
        LocalAgentWireRequest preference;
        preference.command = LocalAgentCommand::SetProtectionMode;
        preference.context = context("raw-normal-empty-clock-preference", "raw-normal-empty-clock-preference-key");
        preference.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::Normal};
        const auto changed = fixture.coordinator.handle(actor(), preference, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(changed.protection && changed.protection->error == ProtectionError::None &&
            retainsReconnectProtection(fixture.coordinator.snapshot().record) && fixture.native.failureReleases == 0,
            "raw SetMode Normal used {} profile clock to revoke an already admitted monotonic lease");
        fixture.native.validateReattachOk = !uncertainReceiptAt44;
        fixture.native.reattachAuthorityUncertain = uncertainReceiptAt44;
        fixture.retryNow += 34s; fixture.native.now.bootElapsedMs += 34'000U;
        const auto at44 = fixture.coordinator.tick();
        expect(retainsReconnectProtection(at44.record) && at44.record.recoveryDeadlineElapsedMs == deadline &&
            fixture.native.failureReleases == 0 && fixture.native.observation.nativeOwnedGuard,
            "raw Normal preference/uncertain receipt shortened the original monotonic lease before 45 seconds");
        fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
        const auto at45 = fixture.coordinator.tick();
        expect(at45.record.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(at45.record) &&
            !fixture.native.observation.nativeOwnedGuard,
            "raw Normal preference/uncertain receipt extended the original monotonic lease past 45 seconds");
    }
}

void noBlockingOnlineServiceStopPreservesSelectedRequestThroughRestartAndOwnerStop()
{
    for (const auto appMode : {SplitTunnelMode::Off, SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        Fixture fixture(ProtectionMode::NoBlocking);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "online NoBlocking service Stop init");
        auto api = std::make_shared<SelectiveWfpApi>();
        auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
        fixture.native.guard = guard;
        fixture.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
        fixture.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
        WireGuardIpAddress selected; selected.family = WireGuardAddressFamily::Ipv4;
        selected.bytes[0] = 203U; selected.bytes[2] = 113U; selected.bytes[3] = 171U;
        expect(guard->setBlockingEnabled(false) && guard->setApplicationPolicy(appMode,
                appMode == SplitTunnelMode::Off ? std::vector<std::string>{} : std::vector<std::string>{"C:\\Apps\\Selected.exe"}) &&
            guard->setInversePolicy(appMode == SplitTunnelMode::Off, appMode == SplitTunnelMode::Off
                ? std::vector<WireGuardIpPrefix>{{selected, 32U}} : std::vector<WireGuardIpPrefix>{}),
            "online NoBlocking service Stop selected policy");
        startFreshLiveNormal(fixture);
        const auto online = fixture.coordinator.snapshot();
        expect(online.record.phase == ProtectionPhase::OnlineProtected && !retainsReconnectProtection(online.record) &&
            !windowsBootstrapProtectionHasNoConnectionRequest(online.record) && guard->observeInverseProtection(),
            "service Stop fixture must have real Online receipt and requested Q without retained marker");
        const auto before = fixture.store.load();
        const auto writes = fixture.io.writes.size();
        const auto configured = fixture.native.configuredModes.size();
        const auto stoppedService = fixture.coordinator.stopForService(false);
        const auto after = fixture.store.load();
        expect(stoppedService.record.generation == online.record.generation &&
            stoppedService.record.phase == ProtectionPhase::OnlineProtected && fixture.native.stops == 0 &&
            fixture.native.releases == 0 && fixture.native.failureReleases == 0 && fixture.native.arms == 0 &&
            fixture.native.configuredModes.size() == configured && fixture.io.writes.size() == writes &&
            before.loaded() && after.loaded() && digestJournalRecord(*before.record) == digestJournalRecord(*after.record) &&
            guard->observeInverseProtection() && !api->observeOwnedBlocksAbsent() && api->observeOwnedGlobalBlocksAbsent(),
            "service Stop revoked working NoBlocking selected request without owner Stop" + describeCoordinator(stoppedService));
        Fixture restarted(ProtectionMode::NoBlocking);
        restarted.io.files = fixture.io.files;
        restarted.native.guard = guard;
        restarted.native.now = fixture.native.now;
        restarted.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
        restarted.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
        const auto restored = restarted.coordinator.initialize();
        expect(retainsReconnectProtection(restored.record) && !windowsBootstrapProtectionHasNoConnectionRequest(restored.record) &&
            guard->observeInverseProtection() && !api->observeOwnedBlocksAbsent() && api->observeOwnedGlobalBlocksAbsent(),
            "NoBlocking restart lost the Online service's requested Q");
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("no-blocking-online-service-owner-stop", "no-blocking-online-service-owner-stop-key");
        stop.protectionMutation = ProtectionMutation{.expected = restarted.coordinator.captureGeneration()};
        expect(ownerStopAccepted(restarted.coordinator.handle(actor(), stop, restarted.coordinator.captureGeneration(),
            [] { return legacySession(); })) && api->observeOwnedBlocksAbsent() && !guard->observeInverseProtection(),
            "explicit owner Stop did not clear selected Q after NoBlocking service restart");
        (void)restarted.coordinator.tick();
        restarted.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
            .peerRxObserved = true, .peerRxRequired = true};
        LocalAgentWireRequest start;
        start.command = LocalAgentCommand::ConnectSession;
        start.context = context("no-blocking-online-service-next-start", "no-blocking-online-service-next-start-key");
        start.sessionSelection = sessionSelection();
        bool selectedAtEngine = false;
        const auto next = restarted.coordinator.handle(actor(), start, restarted.coordinator.captureGeneration(), [&] {
            selectedAtEngine = guard->observeInverseProtection() && !api->observeOwnedBlocksAbsent();
            return legacySession();
        });
        expect(next.session && next.session->succeeded() && selectedAtEngine &&
            restarted.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected && api->observeOwnedGlobalBlocksAbsent(),
            "NoBlocking service restart/owner Stop prevented the next Start or skipped its selected protection");
    }
}

void serviceStopWithUncertainAuthorityPreservesActualNativeBlocksInEveryMode()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking})
        for (const bool shutdown : {false, true}) {
            Fixture fixture(mode);
            expect(fixture.coordinator.initialize().error == ProtectionError::None, "uncertain authority service Stop init");
            auto api = std::make_shared<SelectiveWfpApi>();
            auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
            fixture.native.guard = guard;
            fixture.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
            fixture.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
            WireGuardIpAddress selected; selected.family = WireGuardAddressFamily::Ipv4;
            selected.bytes[0] = 203U; selected.bytes[2] = 113U; selected.bytes[3] = 172U;
            expect(guard->setBlockingEnabled(mode != ProtectionMode::NoBlocking) && guard->setInversePolicy(true, {{selected, 32U}}),
                "uncertain authority service Stop selected policy");
            startFreshLiveNormal(fixture);
            fixture.io.ownerStopReadError = WindowsProtectionStateFileIoError::StorageFailure;
            expect(fixture.coordinator.initialize().error == ProtectionError::RecoveryRequired,
                "uncertain authority service Stop did not enter authenticated reload");
            const auto before = fixture.native.observeProtection();
            const auto writes = fixture.io.writes.size();
            const auto configured = fixture.native.configuredModes.size();
            const auto state = fixture.coordinator.stopForService(shutdown);
            const auto after = fixture.native.observeProtection();
            expect(state.error == ProtectionError::RecoveryRequired && fixture.native.stops == 0 &&
                fixture.native.releases == 0 && fixture.native.failureReleases == 0 && fixture.native.arms == 0 &&
                fixture.native.configuredModes.size() == configured && fixture.io.writes.size() == writes &&
                after.state == before.state && after.preexistingGuard == before.preexistingGuard &&
                after.nativeOwnedGuard == before.nativeOwnedGuard && after.selectiveGuard == before.selectiveGuard &&
                guard->observeInverseProtection() && !api->observeOwnedBlocksAbsent(),
                "service Stop mutated actual B/Q on authority read error shutdown=" + std::to_string(shutdown) + describeCoordinator(state));
        }
}

void durablePendingReattachReadbackFaultCompletesMetadataBeforeReceiptValidation()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking})
        for (const bool restart : {false, true}) {
            Fixture fixture(mode);
            expect(fixture.coordinator.initialize().error == ProtectionError::None, "pending Reattach readback init");
            auto api = std::make_shared<SelectiveWfpApi>();
            auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
            fixture.native.guard = guard;
            fixture.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
            fixture.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
            WireGuardIpAddress selected; selected.family = WireGuardAddressFamily::Ipv4;
            selected.bytes[0] = 203U; selected.bytes[2] = 113U; selected.bytes[3] = 173U;
            expect(guard->setBlockingEnabled(mode != ProtectionMode::NoBlocking) && guard->setInversePolicy(true, {{selected, 32U}}),
                "pending Reattach readback selected policy");
            startFreshLiveNormal(fixture);
            const auto old = fixture.coordinator.snapshot().record;
            const auto relogged = actor(31U, 10U, 21U);
            bool externalPrepared = false, externalCompleted = false;
            std::optional<JournalRecord> exactCompletedMain;
            const auto receiptContract = [&](FakeNative& native) {
                native.onBeginReattach = [&](const AuthenticatedDiagnosticActor& observed, const JournalRecord& record) {
                    externalPrepared = observed.logonKey() == relogged.logonKey() && record.owner == old.owner &&
                        record.generation == old.generation && !record.pendingStage && !record.pendingTransition;
                    return externalPrepared;
                };
                native.onCompleteReattach = [&](const JournalRecord& record) {
                    externalCompleted = externalPrepared && record.owner.principalDigest == old.owner.principalDigest &&
                        record.owner.logonDigest == relogged.logonKey() && record.generation.value == old.generation.value + 1U &&
                        !record.pendingStage && !record.pendingTransition;
                    if (externalCompleted) exactCompletedMain = record;
                    return externalCompleted;
                };
                native.onValidateReattach = [&native, &externalPrepared, &externalCompleted, &old, &relogged](const JournalRecord& record) {
                    if (!externalPrepared) return record.owner == old.owner;
                    if (record.owner.logonDigest != relogged.logonKey() || record.owner.principalDigest != old.owner.principalDigest ||
                        record.pendingStage || record.pendingTransition) return false;
                    // Production receipt validation can complete its prepared
                    // external receipt only after mainMatchesNewComplete.
                    return externalCompleted || native.completeUserReattach(record);
                };
            };
            receiptContract(fixture.native);
            bool injected = false;
            fixture.io.onWrite = [&](const WindowsProtectionStateFile file, const std::span<const std::uint8_t> bytes) {
                if (file != WindowsProtectionStateFile::Record || injected) return;
                const auto decoded = decodeProtectionJournal(bytes);
                if (decoded.error == ProtectionError::None && decoded.record.pendingTransition &&
                    decoded.record.pendingTransition->command == ProtectionCommandKind::Reattach) {
                    injected = true;
                    fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
                }
            };
            LocalAgentWireRequest reattach;
            reattach.command = LocalAgentCommand::ReattachProtectionOwner;
            reattach.context = context("pending-readback-reattach", "pending-readback-reattach-key");
            reattach.protectionMutation = ProtectionMutation{.expected = old.generation};
            const auto refused = fixture.coordinator.handle(relogged, reattach, old.generation, [] { return legacySession(); });
            fixture.io.onWrite = {};
            fixture.io.readErrors.fill(WindowsProtectionStateFileIoError::None);
            const auto durablePending = fixture.store.load();
            expect(injected && refused.protection && refused.protection->error != ProtectionError::None &&
                externalPrepared && !externalCompleted && fixture.native.beginReattachCalls == 1 && fixture.native.completeReattachCalls == 0 &&
                durablePending.loaded() && durablePending.record->generation.value == old.generation.value + 1U &&
                durablePending.record->owner.logonDigest == relogged.logonKey() && durablePending.record->pendingStage &&
                durablePending.record->pendingTransition && durablePending.record->pendingTransition->command == ProtectionCommandKind::Reattach &&
                guard->observeInverseProtection() && !api->observeOwnedBlocksAbsent() && fixture.native.releases == 0 && fixture.native.failureReleases == 0,
                "readback fault failed to preserve durable pending Reattach and actual Q mode=" +
                    std::to_string(static_cast<unsigned>(mode)) + " restart=" + std::to_string(restart));
            Fixture* active = &fixture;
            std::unique_ptr<Fixture> afterCrash;
            if (restart) {
                afterCrash = std::make_unique<Fixture>(mode);
                afterCrash->io.files = fixture.io.files;
                afterCrash->native.guard = guard;
                afterCrash->native.now = fixture.native.now;
                afterCrash->cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
                afterCrash->emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
                receiptContract(afterCrash->native);
                active = afterCrash.get();
            }
            const auto recovered = restart ? active->coordinator.initialize() : active->coordinator.tick();
            const auto durableRecovered = active->store.load();
            expect(externalCompleted && exactCompletedMain && exactCompletedMain->generation.value == old.generation.value + 1U &&
                exactCompletedMain->owner.logonDigest == relogged.logonKey() && !exactCompletedMain->pendingStage &&
                !exactCompletedMain->pendingTransition && recovered.record.owner.logonDigest == relogged.logonKey() &&
                recovered.record.generation.value >= old.generation.value + 1U && !recovered.record.pendingTransition &&
                durableRecovered.loaded() && !durableRecovered.record->pendingTransition && guard->observeInverseProtection() &&
                !api->observeOwnedBlocksAbsent() && active->native.releases == 0 && active->native.failureReleases == 0,
                "pending Reattach was validated before exact metadata completion or released Q" + describeCoordinator(recovered));
            active->native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
                .peerRxObserved = true, .peerRxRequired = true};
            LocalAgentWireRequest connect;
            connect.command = LocalAgentCommand::ConnectSession;
            connect.context = context("after-pending-reattach-connect", "after-pending-reattach-connect-key");
            connect.sessionSelection = sessionSelection();
            const auto connected = active->coordinator.handle(relogged, connect, active->coordinator.captureGeneration(), [] { return legacySession(); });
            expect(connected.session && connected.session->succeeded() &&
                active->coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected && guard->observeInverseProtection(),
                "completed interrupted Reattach left authenticated Connect gated");
            LocalAgentWireRequest cleanup;
            cleanup.command = LocalAgentCommand::DisconnectProtected;
            cleanup.context = context("after-pending-reattach-command39", "after-pending-reattach-command39-key");
            cleanup.protectionMutation = ProtectionMutation{.expected = active->coordinator.captureGeneration()};
            const auto cleaned = active->coordinator.handle(relogged, cleanup, active->coordinator.captureGeneration(), [] { return legacySession(); });
            expect(cleaned.protection && cleaned.protection->error == ProtectionError::None && cleaned.protection->reconnectEpoch &&
                guard->observeInverseProtection(), "completed interrupted Reattach left protected reconnect gated or unprotected");
            connect.context = context("after-pending-reattach-replacement", "after-pending-reattach-replacement-key");
            const auto replacement = active->coordinator.handle(relogged, connect, active->coordinator.captureGeneration(), [] { return legacySession(); });
            expect(replacement.session && replacement.session->succeeded() &&
                active->coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected && guard->observeInverseProtection(),
                "protected replacement after completed interrupted Reattach could not reach Online");
        }
}

void authorityReadBarrierPrecedesPotentiallyReconcilingNativeObservation()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking})
        for (const bool reload : {false, true}) {
            Fixture fixture(mode);
            seed(fixture, ownedRecord(mode));
            if (reload) (void)fixture.coordinator.initialize();
            fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
                .preexistingGuard = true, .nativeOwnedGuard = true, .selectiveGuard = true};
            resetNativeEffects(fixture);
            const auto configured = fixture.native.configuredModes.size();
            const auto writes = fixture.io.writes.size();
            bool reconciliationBlocked = false;
            unsigned blockedPublications = 0U, observationsDuringOutage = 0U, unauthorizedReconciliations = 0U;
            fixture.authorityReadBlocked = [&](const bool blocked) {
                reconciliationBlocked = blocked;
                if (blocked) ++blockedPublications;
            };
            fixture.native.onObserve = [&] {
                ++observationsDuringOutage;
                // Runtime observation can reconcile native coexistence. Its
                // adapter must see the read barrier before this first call.
                if (!reconciliationBlocked) {
                    ++unauthorizedReconciliations;
                    fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
                }
            };
            fixture.io.ownerStopReadError = WindowsProtectionStateFileIoError::StorageFailure;
            const auto failed = fixture.coordinator.initialize();
            const auto retried = fixture.coordinator.tick();
            expect(failed.error == ProtectionError::RecoveryRequired && retried.error == ProtectionError::RecoveryRequired &&
                observationsDuringOutage >= 2U && blockedPublications >= 2U && reconciliationBlocked && unauthorizedReconciliations == 0U &&
                fixture.native.observation.state == WindowsProtectionObservedState::OwnedGuarded &&
                fixture.native.observation.nativeOwnedGuard && fixture.native.observation.preexistingGuard && fixture.native.observation.selectiveGuard &&
                fixture.native.arms == 0 && fixture.native.stops == 0 && fixture.native.releases == 0 && fixture.native.failureReleases == 0 &&
                fixture.native.configuredModes.size() == configured && fixture.io.writes.size() == writes,
                "authority read barrier was published after potentially effectful native observation mode=" +
                    std::to_string(static_cast<unsigned>(mode)) + " reload=" + std::to_string(reload) +
                    " observations=" + std::to_string(observationsDuringOutage) + " unauthorizedReconciliations=" +
                    std::to_string(unauthorizedReconciliations) + describeCoordinator(retried));
            fixture.native.onObserve = {};
            fixture.io.ownerStopReadError = WindowsProtectionStateFileIoError::None;
            (void)fixture.coordinator.initialize();
            expect(!reconciliationBlocked, "successful authority reconciliation left the native read barrier permanently latched");
        }
}

void pendingAuthorityBlocksReadinessAndSerializedNativeUntilCombinedReconciliation()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking})
        for (const bool online : {false, true}) {
            Fixture fixture(mode);
            expect(fixture.coordinator.initialize().error == ProtectionError::None, "authority readiness guard init");
            fixture.native.readiness = {.engineAccepted = online, .nativeHandshakeFresh = online,
                .peerRxObserved = online, .peerRxRequired = true};
            LocalAgentWireRequest start;
            start.command = LocalAgentCommand::ConnectSession;
            start.context = context("authority-readiness-start", "authority-readiness-start-key");
            start.sessionSelection = sessionSelection();
            expect(fixture.coordinator.handle(actor(), start, fixture.coordinator.captureGeneration(),
                [] { return legacySession(); }).session->succeeded(), "authority readiness initial Start");
            fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
            LocalAgentWireRequest preference;
            preference.command = LocalAgentCommand::SetProtectionMode;
            preference.context = context("authority-readiness-later-save", "authority-readiness-later-save-key");
            preference.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = mode};
            const auto failedSave = fixture.coordinator.handle(actor(), preference, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
            expect(failedSave.protection && failedSave.protection->error == ProtectionError::RecoveryRequired,
                "later save did not establish authority read fence");
            const auto fenced = fixture.coordinator.snapshot();
            expect(fenced.record.phase == (online ? ProtectionPhase::OnlineProtected : ProtectionPhase::ConnectingProtected),
                "authority readiness regression must retain active Online/Connecting RAM before observation" + describeCoordinator(fenced));
            const auto digestBefore = digestJournalRecord(fenced.record);
            const auto readinessBefore = fixture.native.readinessCalls;
            const auto writes = fixture.io.writes.size();
            const auto arms = fixture.native.arms, stops = fixture.native.stops, releases = fixture.native.releases;
            const auto failures = fixture.native.failureReleases;
            const auto configured = fixture.native.configuredModes.size();
            unsigned serialized = 0U;
            fixture.native.readiness = {.engineAccepted = !online, .nativeHandshakeFresh = !online,
                .peerRxObserved = !online, .peerRxRequired = true};
            const auto observed = fixture.coordinator.observeConnection();
            fixture.coordinator.runSerializedNative([&] { ++serialized; });
            fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
            const auto ticked = fixture.coordinator.tick();
            const auto observedAgain = fixture.coordinator.observeConnection();
            fixture.coordinator.runSerializedNative([&] { ++serialized; });
            expect(observed.error == ProtectionError::RecoveryRequired && ticked.error == ProtectionError::RecoveryRequired &&
                observedAgain.error == ProtectionError::RecoveryRequired && serialized == 0U &&
                (online && mode == ProtectionMode::Normal ? fixture.native.readinessCalls > readinessBefore :
                    fixture.native.readinessCalls == readinessBefore) && digestJournalRecord(observed.record) == digestBefore &&
                digestJournalRecord(ticked.record) == digestBefore && digestJournalRecord(observedAgain.record) == digestBefore &&
                fixture.io.writes.size() == writes && fixture.native.arms == arms && fixture.native.stops == stops &&
                fixture.native.releases == releases && fixture.native.failureReleases == failures &&
                fixture.native.configuredModes.size() == configured,
                "pending authority allowed readiness/lease/journal/native mutation mode=" + std::to_string(static_cast<unsigned>(mode)) +
                    " online=" + std::to_string(online) + " readinessDelta=" + std::to_string(fixture.native.readinessCalls - readinessBefore) +
                    " serialized=" + std::to_string(serialized) + describeCoordinator(observedAgain));
            fixture.io.readErrors.fill(WindowsProtectionStateFileIoError::None);
            (void)fixture.coordinator.initialize();
            fixture.coordinator.runSerializedNative([&] { ++serialized; });
            expect(serialized == 1U, "combined authenticated reconciliation failed to reopen the serialized native lane");
        }
}

void originalCommand39ReplaysItsAutomaticReattachParentAcrossReadbackFailureSafely()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking})
        for (const bool restart : {false, true})
            for (unsigned intervening = 0U; intervening != 3U; ++intervening) {
                Fixture fixture(mode);
                expect(fixture.coordinator.initialize().error == ProtectionError::None, "parent command39 replay init");
                startFreshLiveNormal(fixture);
                const auto original = fixture.coordinator.snapshot().record;
                const auto relogged = actor(31U, 10U, 21U);
                bool prepared = false, completed = false;
                unsigned begins = 0U;
                const auto bindReceipt = [&](FakeNative& native) {
                    native.onBeginReattach = [&](const AuthenticatedDiagnosticActor&, const JournalRecord& record) {
                        ++begins; prepared = record.owner == original.owner && record.generation == original.generation;
                        return prepared;
                    };
                    native.onCompleteReattach = [&](const JournalRecord& record) {
                        completed = prepared && record.owner.logonDigest == relogged.logonKey() &&
                            !record.pendingStage && !record.pendingTransition;
                        return completed;
                    };
                    native.onValidateReattach = [&native, &prepared, &completed, &original, &relogged](const JournalRecord& record) {
                        if (!prepared) return record.owner == original.owner;
                        if (record.owner.logonDigest != relogged.logonKey() || record.pendingStage || record.pendingTransition) return false;
                        return completed || native.completeUserReattach(record);
                    };
                };
                bindReceipt(fixture.native);
                bool injected = false;
                fixture.io.onWrite = [&](const WindowsProtectionStateFile file, const std::span<const std::uint8_t> bytes) {
                    if (file != WindowsProtectionStateFile::Record || injected) return;
                    const auto decoded = decodeProtectionJournal(bytes);
                    if (decoded.error == ProtectionError::None && decoded.record.pendingTransition &&
                        decoded.record.pendingTransition->command == ProtectionCommandKind::Reattach) {
                        injected = true;
                        fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
                    }
                };
                LocalAgentWireRequest cleanup;
                cleanup.command = LocalAgentCommand::DisconnectProtected;
                cleanup.context = context("parent39-first-transport", "parent39-stable-key");
                cleanup.protectionMutation = ProtectionMutation{.expected = original.generation};
                const auto uncertain = fixture.coordinator.handle(relogged, cleanup, original.generation, [] { return legacySession(); });
                fixture.io.onWrite = {};
                fixture.io.readErrors.fill(WindowsProtectionStateFileIoError::None);
                expect(injected && prepared && !completed && uncertain.protection && uncertain.protection->error != ProtectionError::None,
                    "original39 did not stop at its durable automatic Reattach parent readback cut");
                Fixture* active = &fixture;
                std::unique_ptr<Fixture> afterCrash;
                if (restart) {
                    afterCrash = std::make_unique<Fixture>(mode);
                    afterCrash->io.files = fixture.io.files;
                    afterCrash->native.now = fixture.native.now;
                    afterCrash->native.observation = fixture.native.observation;
                    bindReceipt(afterCrash->native);
                    active = afterCrash.get();
                }
                (void)(restart ? active->coordinator.initialize() : active->coordinator.tick());
                expect(completed && begins == 1U, "automatic Reattach parent did not complete exactly once before original39 replay");
                if (intervening == 1U) {
                    active->native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
                        .peerRxObserved = true, .peerRxRequired = true};
                    LocalAgentWireRequest independent;
                    independent.command = LocalAgentCommand::ConnectSession;
                    independent.context = context("parent39-independent-start", "parent39-independent-start-key");
                    independent.sessionSelection = sessionSelection();
                    expect(active->coordinator.handle(relogged, independent, active->coordinator.captureGeneration(),
                        [] { return legacySession(); }).session->succeeded(), "independent newer Start fixture failed");
                } else if (intervening == 2U) {
                    LocalAgentWireRequest stop;
                    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
                    stop.context = context("parent39-independent-stop", "parent39-independent-stop-key");
                    stop.protectionMutation = ProtectionMutation{.expected = active->coordinator.captureGeneration()};
                    expect(ownerStopAccepted(active->coordinator.handle(relogged, stop, active->coordinator.captureGeneration(),
                        [] { return legacySession(); })), "independent owner Stop fixture failed");
                    (void)active->coordinator.tick();
                }
                const auto beforeReplay = active->coordinator.snapshot();
                const auto stops = active->native.stops;
                cleanup.context.requestId = "parent39-new-transport-id";
                const auto replay = active->coordinator.handle(relogged, cleanup, original.generation, [] { return legacySession(); });
                const auto afterReplay = active->coordinator.snapshot();
                if (intervening != 0U)
                    expect(replay.protection && replay.protection->error != ProtectionError::None &&
                        active->native.stops == stops && afterReplay.record.generation == beforeReplay.record.generation && begins == 1U,
                        "old automatic Reattach parent crossed independent Start/Stop lineage mode=" +
                            std::to_string(static_cast<unsigned>(mode)) + " restart=" + std::to_string(restart) + " intervening=" +
                            std::to_string(intervening) + describeCoordinator(afterReplay));
                else {
                    expect(replay.protection && replay.protection->error == ProtectionError::None && replay.protection->reconnectEpoch &&
                        replay.protection->reconnectEpoch == afterReplay.reconnectEpoch && afterReplay.reconnectEpoch.value > original.generation.value &&
                        retainsReconnectProtection(afterReplay.record) && begins == 1U,
                        "same-key new-transport original39 could not adopt only its completed automatic Reattach parent mode=" +
                            std::to_string(static_cast<unsigned>(mode)) + " restart=" + std::to_string(restart) + describeCoordinator(afterReplay));
                    const auto epoch = *replay.protection->reconnectEpoch;
                    const auto childStops = active->native.stops;
                    cleanup.context.requestId = "parent39-third-transport-id";
                    const auto duplicate = active->coordinator.handle(relogged, cleanup, original.generation, [] { return legacySession(); });
                    expect(duplicate.protection && duplicate.protection->error == ProtectionError::None && duplicate.protection->reconnectEpoch == epoch &&
                        active->native.stops == childStops && begins == 1U,
                        "committed original39 child replay repeated teardown or recomputed its epoch");
                }
            }
}

void duplicateCommand39RevalidatesCurrentAdmissionBeforeReturningItsExactEpoch()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "duplicate39 admission init");
        startFreshLiveNormal(fixture);
        const auto captured = fixture.coordinator.captureGeneration();
        LocalAgentWireRequest cleanup;
        cleanup.command = LocalAgentCommand::DisconnectProtected;
        cleanup.context = context("duplicate39-admitted-first", "duplicate39-stable-key");
        cleanup.protectionMutation = ProtectionMutation{.expected = captured};
        const auto first = fixture.coordinator.handle(actor(), cleanup, captured, [] { return legacySession(); });
        expect(first.protection && first.protection->error == ProtectionError::None && first.protection->reconnectEpoch,
            "duplicate39 admission fixture command failed");
        const auto epoch = *first.protection->reconnectEpoch;
        const auto current = fixture.coordinator.snapshot();
        const auto stops = fixture.native.stops, arms = fixture.native.arms;
        const auto writes = fixture.io.writes.size();
        const auto admits = fixture.native.admitCalls;
        fixture.native.admitError = ProtectionError::Unauthorized;
        cleanup.context.requestId = "duplicate39-revoked-new-transport";
        const auto revoked = fixture.coordinator.handle(actor(), cleanup, captured, [] { return legacySession(); });
        expect(revoked.protection && revoked.protection->error == ProtectionError::Unauthorized &&
            fixture.native.admitCalls == admits + 1 && fixture.native.stops == stops && fixture.native.arms == arms &&
            fixture.io.writes.size() == writes && fixture.coordinator.snapshot().record.generation == current.record.generation,
            "cached command39 bypassed current revoked admission or repeated native/journal effects");
        fixture.native.admitError = ProtectionError::None;
        cleanup.context.requestId = "duplicate39-readmitted-new-transport";
        const auto readmitted = fixture.coordinator.handle(actor(), cleanup, captured, [] { return legacySession(); });
        expect(readmitted.protection && readmitted.protection->error == ProtectionError::None && readmitted.protection->reconnectEpoch == epoch &&
            fixture.native.stops == stops && fixture.native.arms == arms && fixture.io.writes.size() == writes,
            "readmitted duplicate39 lost its exact epoch or replayed teardown");
    }
}

void actualReattachIntentReadbackFailurePreservesRequestAndRetriesOriginalCommand39()
{
    class ReceiptIo final : public IWindowsUpdateAuthorizationFileIo {
    public:
        WindowsUpdateAuthorizationFileIoError lock() override { return WindowsUpdateAuthorizationFileIoError::None; }
        WindowsUpdateAuthorizationFileRead readProtected(const WindowsUpdateAuthorizationFile file, const std::size_t maximumBytes) override
        {
            if (readbackBlocked) return {.error = WindowsUpdateAuthorizationFileIoError::StorageFailure};
            const auto& value = files[file == WindowsUpdateAuthorizationFile::Record ? 0U : 1U];
            if (!value) return {.error = WindowsUpdateAuthorizationFileIoError::NotFound};
            if (value->size() > maximumBytes) return {.error = WindowsUpdateAuthorizationFileIoError::Oversize};
            return {.bytes = *value};
        }
        WindowsUpdateAuthorizationFileIoError writeAtomicProtected(const WindowsUpdateAuthorizationFile file,
            const std::span<const std::uint8_t> bytes) override
        {
            files[file == WindowsUpdateAuthorizationFile::Record ? 0U : 1U] = std::vector<std::uint8_t>(bytes.begin(), bytes.end());
            if (file == WindowsUpdateAuthorizationFile::Record && faultAfterIntentPublication) {
                const auto decoded = decodeWindowsUserReattachReceipt(bytes);
                if (decoded.decoded() && decoded.receipt->phase == WindowsUserReattachPhase::Intent) {
                    readbackBlocked = true;
                    ++intentCutPoints;
                }
            }
            return WindowsUpdateAuthorizationFileIoError::None;
        }
        std::array<std::optional<std::vector<std::uint8_t>>, 2U> files;
        bool faultAfterIntentPublication{false}, readbackBlocked{false};
        unsigned intentCutPoints{0U};
    };
    constexpr std::string_view sid = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking})
        for (const bool restart : {false, true}) {
            Fixture fixture(mode);
            const auto oldActor = DiagnosticActorTestFixture::forSidLogon(sid, 20U, std::make_shared<Lifetime>());
            const auto relogged = DiagnosticActorTestFixture::forSidLogon(sid, 21U, std::make_shared<Lifetime>());
            auto initial = ownedRecord(mode, ProtectionPhase::IdleOpen);
            initial.owner = {oldActor.principalKey(), oldActor.logonKey(), oldActor.authorizationEpoch()};
            seed(fixture, initial);
            expect(fixture.coordinator.initialize().error == ProtectionError::None, "actual external Intent cut init");
            auto api = std::make_shared<SelectiveWfpApi>();
            auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
            fixture.native.guard = guard;
            fixture.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
            fixture.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
            WireGuardIpAddress selected; selected.family = WireGuardAddressFamily::Ipv4;
            selected.bytes[0] = 203U; selected.bytes[2] = 113U; selected.bytes[3] = 174U;
            expect(guard->setBlockingEnabled(mode != ProtectionMode::NoBlocking) && guard->setInversePolicy(true, {{selected, 32U}}),
                "actual external Intent selected policy");
            startFreshLiveNormal(fixture);
            const auto original = fixture.coordinator.snapshot().record;
            ReceiptIo receiptIo;
            WindowsUserReattachReceiptStore receiptStore(receiptIo);
            const auto bindReceipt = [&](FakeNative& native) {
                native.onBeginReattach = [&native, &receiptStore, sid](const AuthenticatedDiagnosticActor& observed, const JournalRecord& record) {
                    const auto now = native.trustedClock();
                    WindowsUserReattachReceipt intent{.canonicalSid = std::string(sid), .scopeDigest = windowsUserScopeDigest(sid),
                        .oldOwner = record.owner, .newOwner = {observed.principalKey(), observed.logonKey(), observed.authorizationEpoch()},
                        .processOwnerKey = observed.ownerKey(), .oldGeneration = record.generation, .newGeneration = record.generation,
                        .issuedClock = {now.bootIdDigest, now.bootElapsedMs, now.wallUnixSeconds, now.trusted}};
                    ++intent.newGeneration.value;
                    intent.receiptDigest = digestWindowsUserReattachReceipt(intent);
                    const auto prior = receiptStore.load();
                    return (prior.receipt && prior.receipt->phase == WindowsUserReattachPhase::Intent
                        ? receiptStore.replaceUnappliedIntent(intent, record) : receiptStore.beginIntent(intent)).ok();
                };
                native.onCompleteReattach = [&receiptStore](const JournalRecord& record) {
                    const auto loaded = receiptStore.load();
                    if (!loaded.receipt) return false;
                    auto completed = *loaded.receipt;
                    completed.phase = WindowsUserReattachPhase::Completed;
                    completed.receiptDigest = digestWindowsUserReattachReceipt(completed);
                    return receiptStore.commitCompleted(completed, record).ok();
                };
                native.onValidateReattach = [&native, &receiptStore](const JournalRecord& record) {
                    native.reattachAuthorityUncertain = false;
                    native.reattachRetryIntent = false;
                    const auto recovered = receiptStore.recover(record);
                    if (!recovered.ok()) { native.reattachAuthorityUncertain = true; return false; }
                    if (recovered.action == WindowsUserReattachRecoveryAction::RetryIntent) {
                        native.reattachRetryIntent = true;
                        return false;
                    }
                    if (recovered.action == WindowsUserReattachRecoveryAction::CommitCompleted)
                        return native.completeUserReattach(record);
                    return true;
                };
            };
            bindReceipt(fixture.native);
            receiptIo.faultAfterIntentPublication = true;
            const auto mainWrites = fixture.io.writes.size();
            LocalAgentWireRequest cleanup;
            cleanup.command = LocalAgentCommand::DisconnectProtected;
            cleanup.context = context("actual-intent-first-transport", "actual-intent-original39-key");
            cleanup.protectionMutation = ProtectionMutation{.expected = original.generation};
            const auto uncertain = fixture.coordinator.handle(relogged, cleanup, original.generation, [] { return legacySession(); });
            receiptIo.faultAfterIntentPublication = false;
            receiptIo.readbackBlocked = false;
            const auto retryIntent = receiptStore.recover(original);
            const auto unchangedMain = fixture.store.load();
            expect(uncertain.protection && uncertain.protection->error != ProtectionError::None && receiptIo.intentCutPoints == 1U &&
                retryIntent.ok() && retryIntent.action == WindowsUserReattachRecoveryAction::RetryIntent &&
                unchangedMain.loaded() && unchangedMain.record->owner == original.owner && unchangedMain.record->generation == original.generation &&
                fixture.io.writes.size() == mainWrites && guard->observeInverseProtection() && !api->observeOwnedBlocksAbsent(),
                "external Intent readback fault did not retain real RetryIntent before the first main Reattach write");
            Fixture* active = &fixture;
            std::unique_ptr<Fixture> afterCrash;
            if (restart) {
                afterCrash = std::make_unique<Fixture>(mode);
                afterCrash->io.files = fixture.io.files;
                afterCrash->native.guard = guard;
                afterCrash->native.now = fixture.native.now;
                afterCrash->cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
                afterCrash->emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
                bindReceipt(afterCrash->native);
                active = afterCrash.get();
            }
            const auto configurationsBeforeRetry = active->native.configuredModes.size();
            const auto armsBeforeRetry = active->native.arms;
            const auto held = active->coordinator.initialize();
            const auto ticked = active->coordinator.tick();
            expect(held.error == ProtectionError::RecoveryRequired && ticked.error == ProtectionError::RecoveryRequired &&
                held.record.owner == original.owner && ticked.record.generation == original.generation &&
                active->native.reattachRetryIntent && !active->native.reattachAuthorityUncertain &&
                guard->observeInverseProtection() && !api->observeOwnedBlocksAbsent() && active->native.stops == 0 &&
                active->native.releases == 0 && active->native.failureReleases == 0 &&
                active->native.arms == armsBeforeRetry && active->native.configuredModes.size() == configurationsBeforeRetry,
                "authenticated unapplied external Intent released Q or manufactured another owner/generation mode=" +
                    std::to_string(static_cast<unsigned>(mode)) + " restart=" + std::to_string(restart) + describeCoordinator(ticked));
            if (mode == ProtectionMode::Normal)
                expect(restart ? ticked.record.recoveryDeadlineElapsedMs == 55'000U :
                        ticked.record.phase == ProtectionPhase::OnlineProtected && !ticked.record.recoveryDeadlineElapsedMs,
                    "authenticated external RetryIntent confused healthy live Online with fresh startup budget");
            cleanup.context.requestId = "actual-intent-new-transport";
            const auto replay = active->coordinator.handle(relogged, cleanup, original.generation, [] { return legacySession(); });
            expect(replay.protection && replay.protection->error == ProtectionError::None && replay.protection->reconnectEpoch &&
                active->coordinator.snapshot().record.owner.logonDigest == relogged.logonKey() &&
                guard->observeInverseProtection() && !api->observeOwnedBlocksAbsent(),
                "fresh same-SID original39 could not retry authenticated external Intent metadata before full admission");
            const auto receiptCompleted = receiptStore.load();
            expect(receiptCompleted.receipt && receiptCompleted.receipt->phase == WindowsUserReattachPhase::Completed,
                "original39 retry succeeded without committing the actual external receipt");
            active->native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
                .peerRxObserved = true, .peerRxRequired = true};
            LocalAgentWireRequest connect;
            connect.command = LocalAgentCommand::ConnectSession;
            connect.context = context("actual-intent-replacement-start", "actual-intent-replacement-start-key");
            connect.sessionSelection = sessionSelection();
            bool protectedAtEngine = false;
            const auto online = active->coordinator.handle(relogged, connect, active->coordinator.captureGeneration(), [&] {
                protectedAtEngine = guard->observeInverseProtection(); return legacySession();
            });
            expect(online.session && online.session->succeeded() && protectedAtEngine &&
                active->coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
                "actual external Intent retry could not reach Online without owner Stop");
        }
}

void externalReceiptUncertaintyKeepsThePhysicalReadBarrierUntilValidationCompletes()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking})
        for (const bool existingJournal : {false, true}) {
            Fixture fixture(mode);
            if (existingJournal) {
                expect(fixture.coordinator.initialize().error == ProtectionError::None, "external barrier existing journal init");
                startFreshLiveNormal(fixture);
            }
            fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
                .preexistingGuard = true, .nativeOwnedGuard = true, .selectiveGuard = true};
            resetNativeEffects(fixture);
            const auto configured = fixture.native.configuredModes.size();
            bool physicalBarrier = false, receiptReadError = true, externallyValidated = false;
            unsigned prematureThaws = 0U, unguardedReceiptReads = 0U, observationsBeforeValidation = 0U;
            unsigned unsafeObservationMutations = 0U, startupBeforeValidation = 0U, validationReads = 0U;
            fixture.authorityReadBlocked = [&](const bool blocked) {
                if (!blocked && !externallyValidated) ++prematureThaws;
                physicalBarrier = blocked;
            };
            fixture.native.onValidateReattach = [&](const JournalRecord&) {
                ++validationReads;
                if (!externallyValidated && !physicalBarrier) ++unguardedReceiptReads;
                fixture.native.reattachAuthorityUncertain = receiptReadError;
                fixture.native.reattachRetryIntent = false;
                if (receiptReadError) return false;
                externallyValidated = true;
                return true;
            };
            fixture.native.onObserve = [&] {
                if (!externallyValidated) {
                    ++observationsBeforeValidation;
                    if (!physicalBarrier) {
                        ++unsafeObservationMutations;
                        fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
                    }
                }
            };
            fixture.startupRecovery = [&] {
                if (!externallyValidated) ++startupBeforeValidation;
                return ProtectionError::None;
            };
            const auto first = fixture.coordinator.initialize();
            const auto second = fixture.coordinator.initialize();
            const auto third = fixture.coordinator.tick();
            expect(first.error == ProtectionError::RecoveryRequired && second.error == ProtectionError::RecoveryRequired &&
                third.error == ProtectionError::RecoveryRequired && validationReads >= 3U && physicalBarrier && prematureThaws == 0U &&
                unguardedReceiptReads == 0U && observationsBeforeValidation == 0U && unsafeObservationMutations == 0U && startupBeforeValidation == 0U &&
                fixture.native.observation.state == WindowsProtectionObservedState::OwnedGuarded &&
                fixture.native.observation.nativeOwnedGuard && fixture.native.observation.preexistingGuard && fixture.native.observation.selectiveGuard &&
                fixture.native.arms == 0 && fixture.native.stops == 0 && fixture.native.releases == 0 && fixture.native.failureReleases == 0 &&
                fixture.native.configuredModes.size() == configured,
                "external receipt IO failure thawed physical reads or reconciled native policy before validation mode=" +
                    std::to_string(static_cast<unsigned>(mode)) + " existingJournal=" + std::to_string(existingJournal) +
                    " prematureThaws=" + std::to_string(prematureThaws) + " unguardedReceiptReads=" + std::to_string(unguardedReceiptReads) +
                    " observationsBeforeValidation=" + std::to_string(observationsBeforeValidation) + describeCoordinator(third));
            receiptReadError = false;
            (void)fixture.coordinator.initialize();
            expect(externallyValidated && !physicalBarrier && prematureThaws == 0U && unguardedReceiptReads == 0U,
                "successful external receipt validation failed to release the physical barrier exactly afterward");
            fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
                .peerRxObserved = true, .peerRxRequired = true};
            LocalAgentWireRequest start;
            start.command = LocalAgentCommand::ConnectSession;
            start.context = context("external-barrier-positive-start", "external-barrier-positive-start-key");
            start.sessionSelection = sessionSelection();
            const auto connected = fixture.coordinator.handle(actor(), start, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
            expect(connected.session && connected.session->succeeded() && fixture.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
                "combined journal/external-receipt validation left a positive Start permanently gated" +
                    describeCoordinator(fixture.coordinator.snapshot()));
        }
}

void originalCommand39SurvivesSyntheticStartupBeforeItsAutomaticReattachParent()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking})
        for (const bool restart : {false, true})
            for (unsigned intervening = 0U; intervening != 3U; ++intervening) {
                Fixture fixture(mode);
                expect(fixture.coordinator.initialize().error == ProtectionError::None, "startup-before-parent init");
                startFreshLiveNormal(fixture);
                const auto original = fixture.coordinator.snapshot().record;
                const auto relogged = actor(31U, 10U, 21U);
                bool preIntentReadError = true, prepared = false, completed = false;
                std::optional<Generation> preparedFrom;
                const auto bind = [&](FakeNative& native) {
                    native.onBeginReattach = [&native, &preIntentReadError, &prepared, &preparedFrom](const AuthenticatedDiagnosticActor&, const JournalRecord& record) {
                        if (preIntentReadError) { native.reattachAuthorityUncertain = true; return false; }
                        prepared = true; preparedFrom = record.generation;
                        return true;
                    };
                    native.onCompleteReattach = [&](const JournalRecord& record) {
                        completed = prepared && preparedFrom && record.generation.value == preparedFrom->value + 1U &&
                            record.owner.logonDigest == relogged.logonKey() && !record.pendingStage && !record.pendingTransition;
                        return completed;
                    };
                    native.onValidateReattach = [&native, &prepared, &completed, &original, &relogged](const JournalRecord& record) {
                        native.reattachAuthorityUncertain = false;
                        native.reattachRetryIntent = false;
                        if (!prepared) return record.owner == original.owner;
                        if (record.owner.logonDigest != relogged.logonKey() || record.pendingStage || record.pendingTransition) return false;
                        return completed || native.completeUserReattach(record);
                    };
                };
                bind(fixture.native);
                LocalAgentWireRequest cleanup;
                cleanup.command = LocalAgentCommand::DisconnectProtected;
                cleanup.context = context("startup-parent-first-transport", "startup-parent-original39-key");
                cleanup.protectionMutation = ProtectionMutation{.expected = original.generation};
                const auto first = fixture.coordinator.handle(relogged, cleanup, original.generation, [] { return legacySession(); });
                expect(first.protection && first.protection->error != ProtectionError::None && !prepared &&
                    fixture.store.load().record->generation == original.generation,
                    "pre-Intent read fault unexpectedly persisted an automatic Reattach parent");
                preIntentReadError = false;
                Fixture* active = &fixture;
                std::unique_ptr<Fixture> afterCrash;
                if (restart) {
                    afterCrash = std::make_unique<Fixture>(mode);
                    afterCrash->io.files = fixture.io.files;
                    afterCrash->native.now = fixture.native.now;
                    afterCrash->native.observation = fixture.native.observation;
                    bind(afterCrash->native);
                    active = afterCrash.get();
                }
                const auto startup = active->coordinator.initialize();
                const auto startupOffset = restart ? 1U : 0U;
                expect(startup.record.generation.value == original.generation.value + startupOffset && startup.record.owner == original.owner &&
                    (restart ? retainsReconnectProtection(startup.record) :
                        startup.record.phase == ProtectionPhase::OnlineProtected && !retainsReconnectProtection(startup.record) && !startup.record.recoveryDeadlineElapsedMs),
                    "reconciliation confused exact healthy live Online with fresh-process startup recovery");
                if (intervening == 1U) {
                    active->native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
                        .peerRxObserved = true, .peerRxRequired = true};
                    LocalAgentWireRequest independent;
                    independent.command = LocalAgentCommand::ConnectSession;
                    independent.context = context("startup-parent-independent-start", "startup-parent-independent-start-key");
                    independent.sessionSelection = sessionSelection();
                    const auto oldCaller = DiagnosticActorTestFixture::forRecord(original, std::make_shared<Lifetime>());
                    expect(active->coordinator.handle(oldCaller, independent, active->coordinator.captureGeneration(),
                        [] { return legacySession(); }).session->succeeded(), "startup-before-parent independent Start failed");
                } else if (intervening == 2U) {
                    LocalAgentWireRequest stop;
                    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
                    stop.context = context("startup-parent-independent-stop", "startup-parent-independent-stop-key");
                    stop.protectionMutation = ProtectionMutation{.expected = active->coordinator.captureGeneration()};
                    expect(ownerStopAccepted(active->coordinator.handle(relogged, stop, active->coordinator.captureGeneration(),
                        [] { return legacySession(); })), "startup-before-parent independent Stop failed");
                    (void)active->coordinator.tick();
                }
                bool parentReadbackFault = false;
                active->io.onWrite = [&](const WindowsProtectionStateFile file, const std::span<const std::uint8_t> bytes) {
                    if (file != WindowsProtectionStateFile::Record || parentReadbackFault) return;
                    const auto decoded = decodeProtectionJournal(bytes);
                    if (decoded.error == ProtectionError::None && decoded.record.pendingTransition &&
                        decoded.record.pendingTransition->command == ProtectionCommandKind::Reattach) {
                        parentReadbackFault = true;
                        active->io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
                    }
                };
                const auto before = active->coordinator.snapshot();
                const auto stops = active->native.stops;
                cleanup.context.requestId = "startup-parent-second-transport";
                const auto second = active->coordinator.handle(relogged, cleanup, original.generation, [] { return legacySession(); });
                active->io.onWrite = {};
                active->io.readErrors.fill(WindowsProtectionStateFileIoError::None);
                if (intervening != 0U) {
                    expect(second.protection && second.protection->error != ProtectionError::None && !parentReadbackFault && !prepared &&
                        active->native.stops == stops && active->coordinator.snapshot().record.generation == before.record.generation,
                        "startup-only preparent repair crossed an independent Start/Stop lineage");
                    continue;
                }
                expect(second.protection && second.protection->error != ProtectionError::None && parentReadbackFault && preparedFrom &&
                    preparedFrom->value == original.generation.value + startupOffset,
                    "original39 could not rebase only metadata through its exact startup predecessor");
                const auto pending = active->store.load();
                expect(pending.loaded() && pending.record->generation.value == original.generation.value + startupOffset + 1U &&
                    pending.record->pendingTransition && pending.record->pendingTransition->command == ProtectionCommandKind::Reattach,
                    "startup-before-parent readback fault did not preserve the exact metadata parent");
                (void)active->coordinator.initialize();
                cleanup.context.requestId = "startup-parent-third-transport";
                const auto third = active->coordinator.handle(relogged, cleanup, original.generation, [] { return legacySession(); });
                const auto current = active->coordinator.snapshot();
                expect(third.protection && third.protection->error == ProtectionError::None && third.protection->reconnectEpoch &&
                    third.protection->reconnectEpoch == current.reconnectEpoch && current.reconnectEpoch.value > original.generation.value + startupOffset + 1U &&
                    completed && retainsReconnectProtection(current.record),
                    "original39 could not replay its immutable body after startup-before-parent metadata/readback repair mode=" +
                        std::to_string(static_cast<unsigned>(mode)) + " restart=" + std::to_string(restart) + describeCoordinator(current));
            }
}

void delayedFirstAuthorityReadKeepsTheOriginalBootstrapNormalRecoveryBudget()
{
    for (const bool earlierBootstrapOrigin : {false, true})
        for (const bool externalReadError : {false, true})
            for (const unsigned retryAtSeconds : {44U, 45U, 46U}) {
                Fixture live(ProtectionMode::Normal);
                expect(live.coordinator.initialize().error == ProtectionError::None, "delayed authority old Online init");
                auto api = std::make_shared<SelectiveWfpApi>();
                auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
                live.native.guard = guard;
                WireGuardIpAddress selected; selected.family = WireGuardAddressFamily::Ipv4;
                selected.bytes[0] = 203U; selected.bytes[2] = 113U; selected.bytes[3] = 175U;
                expect(guard->setBlockingEnabled(true) && guard->setInversePolicy(true, {{selected, 32U}}), "delayed authority selected Q");
                startFreshLiveNormal(live);
                const auto oldOnline = live.coordinator.snapshot().record;
                expect(!oldOnline.recoveryDeadlineElapsedMs && !retainsReconnectProtection(oldOnline), "delayed authority must seed old Online without a budget");
                Fixture storage(ProtectionMode::Normal);
                storage.io.files = live.io.files;
                storage.native.guard = guard;
                storage.retryNow += 10s;
                storage.native.now = clock(20'000U);
                unsigned selectorRecoveryCalls = 0U;
                WindowsProtectionCoordinatorConfig config{.machineSessionId = session(40U), .defaultMode = ProtectionMode::Normal,
                    .cleanupRetryNow = [&] { return storage.retryNow; },
                    .startupRecovery = [&] { ++selectorRecoveryCalls; return ProtectionError::None; },
                    .cancelUnreadyConnect = [guard, &storage] { storage.native.nativeInterrupted.store(true); guard->interruptBlockingOpenOnly(); },
                    .emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); }};
                if (earlierBootstrapOrigin) config.bootstrapRecoveryStartedAt = std::chrono::steady_clock::time_point{};
                WindowsProtectionCoordinator recovering(storage.store, storage.native, config);
                if (externalReadError) {
                    storage.native.validateReattachOk = false;
                    storage.native.reattachAuthorityUncertain = true;
                } else storage.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
                const auto first = recovering.initialize();
                expect(first.error == ProtectionError::RecoveryRequired && guard->observeInverseProtection() && storage.native.arms == 0 &&
                    storage.native.failureReleases == 0, "initial authority outage did not preserve old Online Q without rearming");
                const auto originSeconds = earlierBootstrapOrigin ? 0U : 10U;
                storage.retryNow = std::chrono::steady_clock::time_point{} + std::chrono::seconds(originSeconds + retryAtSeconds);
                storage.native.now = clock(10'000U + 1000U * (originSeconds + retryAtSeconds));
                storage.io.readErrors.fill(WindowsProtectionStateFileIoError::None);
                storage.native.validateReattachOk = true;
                storage.native.reattachAuthorityUncertain = false;
                const auto retried = recovering.initialize();
                if (retryAtSeconds == 44U) {
                    expect(retainsReconnectProtection(retried.record) && retried.record.recoveryDeadlineElapsedMs ==
                            10'000U + 1000U * (originSeconds + 45U) && guard->observeInverseProtection() && storage.native.failureReleases == 0,
                        "late successful authority read replenished the first bootstrap Normal lease at 44 seconds" + describeCoordinator(retried));
                    const auto armsAt44 = storage.native.arms;
                    storage.retryNow += 1s; storage.native.now.bootElapsedMs += 1'000U;
                    const auto at45 = recovering.tick();
                    expect(at45.record.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(at45.record) &&
                        api->observeOwnedBlocksAbsent() && storage.native.arms == armsAt44,
                        "late authority authentication extended the original bootstrap recovery block beyond 45 seconds");
                } else {
                    expect(retried.record.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(retried.record) &&
                        api->observeOwnedBlocksAbsent() && storage.native.arms == 0 && selectorRecoveryCalls == 0U,
                        "expired bootstrap Normal budget rearmed or restored selectors before terminal release retryAt=" +
                            std::to_string(retryAtSeconds) + " earlierOrigin=" + std::to_string(earlierBootstrapOrigin) +
                            " externalError=" + std::to_string(externalReadError) + describeCoordinator(retried));
                }
            }
}

void healthyLiveOnlineMetadataReadFailuresDoNotInventStartupOrNormalDeadlines()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking})
        for (const bool failedChildAuthorityRead : {false, true})
            for (const bool engineReady : {false, true}) {
                Fixture fixture(mode);
                expect(fixture.coordinator.initialize().error == ProtectionError::None, "healthy live reconciliation init");
                auto api = std::make_shared<SelectiveWfpApi>();
                auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
                fixture.native.guard = guard;
                fixture.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
                fixture.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
                WireGuardIpAddress selected; selected.family = WireGuardAddressFamily::Ipv4;
                selected.bytes[0] = 203U; selected.bytes[2] = 113U; selected.bytes[3] = 176U;
                expect(guard->setBlockingEnabled(mode != ProtectionMode::NoBlocking) && guard->setInversePolicy(true, {{selected, 32U}}),
                    "healthy live selected policy");
                startFreshLiveNormal(fixture);
                const auto original = fixture.coordinator.snapshot().record;
                const auto relogged = actor(31U, 10U, 21U);
                bool workingEngine = true, injected = false;
                fixture.native.onStop = [&](ProtectionReleaseReason, Generation) { workingEngine = false; };
                fixture.native.onBeginReattach = [&](const AuthenticatedDiagnosticActor&, const JournalRecord&) {
                    if (!failedChildAuthorityRead) {
                        injected = true; fixture.native.reattachAuthorityUncertain = true; return false;
                    }
                    return true;
                };
                fixture.native.onCompleteReattach = [&](const JournalRecord& record) {
                    if (record.pendingStage || record.pendingTransition) return false;
                    if (!injected) {
                        injected = true;
                        fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
                    }
                    return true;
                };
                LocalAgentWireRequest cleanup;
                cleanup.command = LocalAgentCommand::DisconnectProtected;
                cleanup.context = context("healthy-live-unadmitted39", "healthy-live-unadmitted39-key");
                cleanup.protectionMutation = ProtectionMutation{.expected = original.generation};
                const auto refused = fixture.coordinator.handle(relogged, cleanup, original.generation, [] { return legacySession(); });
                fixture.io.readErrors.fill(WindowsProtectionStateFileIoError::None);
                fixture.native.reattachAuthorityUncertain = false;
                fixture.native.onBeginReattach = {};
                fixture.native.onCompleteReattach = {};
                expect(injected && refused.protection && refused.protection->error != ProtectionError::None && workingEngine &&
                    fixture.native.stops == 0 && fixture.native.releases == 0 && fixture.native.failureReleases == 0 && guard->observeInverseProtection(),
                    "metadata/external read cut executed the unadmitted child teardown");
                const auto before = fixture.coordinator.snapshot().record;
                const auto arms = fixture.native.arms;
                fixture.native.readiness = {.engineAccepted = engineReady, .nativeHandshakeFresh = engineReady,
                    .peerRxObserved = engineReady, .peerRxRequired = true};
                const auto reconciled = fixture.coordinator.tick();
                if (engineReady) {
                    expect(reconciled.record.phase == ProtectionPhase::OnlineProtected && reconciled.record.owner == before.owner &&
                        reconciled.record.generation == before.generation && !retainsReconnectProtection(reconciled.record) &&
                        !reconciled.record.recoveryDeadlineElapsedMs && workingEngine && fixture.native.stops == 0 &&
                        fixture.native.releases == 0 && fixture.native.failureReleases == 0 && fixture.native.arms == arms &&
                        guard->observeInverseProtection() && !api->observeOwnedBlocksAbsent(),
                        "exact healthy Online read reconciliation invented startup/Normal lease or tore down working engine mode=" +
                            std::to_string(static_cast<unsigned>(mode)) + " failedChildAuthorityRead=" + std::to_string(failedChildAuthorityRead) +
                            describeCoordinator(reconciled));
                    fixture.retryNow += 46s; fixture.native.now.bootElapsedMs += 46'000U;
                    const auto after45 = fixture.coordinator.tick();
                    expect(after45.record.phase == ProtectionPhase::OnlineProtected && !after45.record.recoveryDeadlineElapsedMs &&
                        workingEngine && fixture.native.failureReleases == 0 && guard->observeInverseProtection(),
                        "invented Normal startup timer released a healthy working connection after metadata reconciliation");
                } else {
                    expect(retainsReconnectProtection(reconciled.record) && reconciled.record.phase != ProtectionPhase::OnlineProtected &&
                        (mode != ProtectionMode::Normal || reconciled.record.recoveryDeadlineElapsedMs == 55'000U) && guard->observeInverseProtection(),
                        "unready native evidence incorrectly preserved Online instead of bounded startup recovery");
                }
            }
}

void normalTerminalAuthorityReadCutRepairsItsCertificateBeforeRestartWithoutRearming()
{
    for (const bool protectedReplacement : {false, true}) {
        Fixture fixture(ProtectionMode::Normal);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "terminal authority read cut init");
        auto api = std::make_shared<SelectiveWfpApi>();
        auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
        fixture.native.guard = guard;
        fixture.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
        fixture.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
        WireGuardIpAddress selected; selected.family = WireGuardAddressFamily::Ipv4;
        selected.bytes[0] = 203U; selected.bytes[2] = 113U; selected.bytes[3] = 177U;
        expect(guard->setBlockingEnabled(true) && guard->setInversePolicy(true, {{selected, 32U}}), "terminal authority Q fixture");
        if (protectedReplacement) {
            startFreshLiveNormal(fixture);
            expect(protectedCleanup(fixture, "terminal-authority-command39").protection->error == ProtectionError::None,
                "terminal authority protected replacement");
        } else {
            LocalAgentWireRequest initial;
            initial.command = LocalAgentCommand::ConnectSession;
            initial.context = context("terminal-authority-initial", "terminal-authority-initial-key");
            initial.sessionSelection = sessionSelection();
            expect(fixture.coordinator.handle(actor(), initial, fixture.coordinator.captureGeneration(),
                [] { return legacySession(); }).session->succeeded(), "terminal authority initial request");
        }
        fixture.native.readiness = {};
        bool terminalCleanupReached = false, readCut = false;
        fixture.native.onStop = [&](ProtectionReleaseReason reason, Generation) {
            if (reason == ProtectionReleaseReason::FailedConnectTerminal) terminalCleanupReached = true;
        };
        fixture.io.onRead = [&](const WindowsProtectionStateFile file, unsigned) {
            if (terminalCleanupReached && !readCut && file == WindowsProtectionStateFile::Floor) {
                readCut = true;
                return WindowsProtectionStateFileIoError::StorageFailure;
            }
            return WindowsProtectionStateFileIoError::None;
        };
        fixture.retryNow += 45s; fixture.native.now.bootElapsedMs += 45'000U;
        const auto terminal = fixture.coordinator.tick();
        const auto arms = fixture.native.arms;
        expect(readCut && terminal.record.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(terminal.record) &&
            api->observeOwnedBlocksAbsent() && !guard->observeInverseProtection(),
            "terminal publication authority read cut retained live Normal Q after 45 seconds");
        fixture.io.onRead = {};
        fixture.native.onStop = {};
        const auto repaired = fixture.coordinator.tick();
        const auto durable = fixture.store.load();
        expect(repaired.record.phase == ProtectionPhase::IdleOpen && durable.loaded() && durable.record->phase == ProtectionPhase::IdleOpen &&
            !retainsReconnectProtection(*durable.record) && api->observeOwnedBlocksAbsent() && fixture.native.arms == arms,
            "authenticated terminal compare-stamp repair reloaded the old requested journal or never committed its release certificate");
        Fixture restarted(ProtectionMode::Normal);
        restarted.io.files = fixture.io.files;
        restarted.native.guard = guard;
        restarted.native.now = fixture.native.now;
        const auto restored = restarted.coordinator.initialize();
        const auto proof = restarted.coordinator.reconnectStatus(actor(), restarted.coordinator.captureGeneration());
        expect(restored.record.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(restored.record) && proof.normalRequestReleased &&
            restarted.native.arms == 0 && api->observeOwnedBlocksAbsent() && !guard->observeInverseProtection(),
            "restart after terminal authority-read repair rearmed Q or lost its exact durable Normal release proof");
    }
}

void pendingAuthorityBoundsNewNormalOnlineLossWithoutTouchingTheJournalOrRearming()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking})
        for (const bool stillOnline : {false, true}) {
            Fixture fixture(mode);
            expect(fixture.coordinator.initialize().error == ProtectionError::None, "pending Online loss init");
            auto api = std::make_shared<SelectiveWfpApi>();
            auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
            fixture.native.guard = guard;
            fixture.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
            fixture.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
            WireGuardIpAddress selected; selected.family = WireGuardAddressFamily::Ipv4;
            selected.bytes[0] = 203U; selected.bytes[2] = 113U; selected.bytes[3] = 178U;
            expect(guard->setBlockingEnabled(mode != ProtectionMode::NoBlocking) && guard->setInversePolicy(true, {{selected, 32U}}),
                "pending Online loss selected policy");
            startFreshLiveNormal(fixture);
            const auto original = fixture.coordinator.snapshot().record;
            expect(original.phase == ProtectionPhase::OnlineProtected && !retainsReconnectProtection(original) &&
                !original.recoveryDeadlineElapsedMs, "pending Online loss must start without a preexisting Normal deadline");
            fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
            LocalAgentWireRequest preference;
            preference.command = LocalAgentCommand::SetProtectionMode;
            preference.context = context("pending-online-same-mode", "pending-online-same-mode-key");
            preference.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = mode};
            const auto refused = fixture.coordinator.handle(actor(), preference, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
            expect(refused.protection && refused.protection->error == ProtectionError::RecoveryRequired,
                "pending Online loss did not reach persistent main authority read outage");
            const auto fenced = fixture.coordinator.snapshot();
            const auto digestBefore = digestJournalRecord(fenced.record);
            const auto writes = fixture.io.writes.size();
            const auto arms = fixture.native.arms;
            const auto readinessBefore = fixture.native.readinessCalls;
            fixture.native.readiness = {.engineAccepted = stillOnline, .nativeHandshakeFresh = stillOnline,
                .peerRxObserved = stillOnline, .peerRxRequired = true};
            const auto at0 = fixture.coordinator.observeConnection();
            (void)fixture.coordinator.tick();
            fixture.retryNow += 44s; fixture.native.now.bootElapsedMs += 44'000U;
            const auto at44 = fixture.coordinator.tick();
            (void)fixture.coordinator.observeConnection();
            expect(at0.error == ProtectionError::RecoveryRequired && at44.error == ProtectionError::RecoveryRequired &&
                digestJournalRecord(at44.record) == digestBefore && fixture.io.writes.size() == writes &&
                guard->observeInverseProtection() && !api->observeOwnedBlocksAbsent() && fixture.native.arms == arms &&
                fixture.native.stops == 0 && fixture.native.releases == 0 && fixture.native.failureReleases == 0,
                "authority outage mutated ledger/native state or released before the first 45 seconds of new Online loss");
            fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
            const auto at45 = fixture.coordinator.tick();
            (void)fixture.coordinator.observeConnection();
            fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
            const auto at46 = fixture.coordinator.tick();
            if (mode == ProtectionMode::Normal && !stillOnline)
                expect(at45.record.phase == ProtectionPhase::IdleOpen && at46.record.phase == ProtectionPhase::IdleOpen &&
                    !retainsReconnectProtection(at46.record) && api->observeOwnedBlocksAbsent() && !guard->observeInverseProtection() &&
                    fixture.native.failureReleases != 0 && fixture.native.arms == arms && fixture.native.readinessCalls > readinessBefore,
                    "persistent authority outage prevented the original new Normal loss deadline from opening B/Q at 45 seconds" +
                        describeCoordinator(at46));
            else
                expect(at45.record.phase == ProtectionPhase::OnlineProtected && at46.record.phase == ProtectionPhase::OnlineProtected &&
                    guard->observeInverseProtection() && !api->observeOwnedBlocksAbsent() && fixture.native.arms == arms &&
                    fixture.native.stops == 0 && fixture.native.releases == 0 && fixture.native.failureReleases == 0 &&
                    (mode == ProtectionMode::Normal || fixture.native.readinessCalls == readinessBefore),
                    "pending authority invented a Normal timer while positively Online or released Strict/NoBlocking Q mode=" +
                        std::to_string(static_cast<unsigned>(mode)) + " stillOnline=" + std::to_string(stillOnline) + describeCoordinator(at46));
        }
}

void pendingNormalUnknownReadinessUsesFirstUnknownDeadlineAndMetadataOwnerProof()
{
    for (const bool sameSidMetadataOwner : {false, true}) {
        Fixture fixture(ProtectionMode::Normal);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "pending unknown Normal init");
        auto api = std::make_shared<SelectiveWfpApi>();
        auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
        fixture.native.guard = guard;
        fixture.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
        fixture.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
        WireGuardIpAddress selected; selected.family = WireGuardAddressFamily::Ipv4;
        selected.bytes[0] = 203U; selected.bytes[2] = 113U; selected.bytes[3] = 179U;
        expect(guard->setBlockingEnabled(true) && guard->setInversePolicy(true, {{selected, 32U}}), "pending unknown selected Q");
        startFreshLiveNormal(fixture);
        const auto caller = sameSidMetadataOwner ? actor(31U, 10U, 21U) : actor();
        if (sameSidMetadataOwner) {
            LocalAgentWireRequest reattach;
            reattach.command = LocalAgentCommand::ReattachProtectionOwner;
            reattach.context = context("pending-unknown-metadata-owner", "pending-unknown-metadata-owner-key");
            reattach.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
            const auto rebound = fixture.coordinator.handle(caller, reattach, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
            expect(rebound.protection && rebound.protection->error == ProtectionError::None &&
                fixture.coordinator.snapshot().record.owner.logonDigest == caller.logonKey() &&
                fixture.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
                "same-SID metadata cache fixture did not preserve the actual working Online request");
        }
        fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
        LocalAgentWireRequest preference;
        preference.command = LocalAgentCommand::SetProtectionMode;
        preference.context = context("pending-unknown-normal-preference", "pending-unknown-normal-preference-key");
        preference.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::Normal};
        const auto refused = fixture.coordinator.handle(caller, preference, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(refused.protection && refused.protection->error == ProtectionError::RecoveryRequired, "pending unknown authority outage fixture failed");
        const auto digestBefore = digestJournalRecord(fixture.coordinator.snapshot().record);
        const auto writes = fixture.io.writes.size();
        const auto arms = fixture.native.arms;
        fixture.native.readiness = {.unknown = true};
        (void)fixture.coordinator.observeConnection();
        (void)fixture.coordinator.tick();
        const auto readsAt0 = fixture.native.readinessCalls;
        fixture.retryNow += 2s; fixture.native.now.bootElapsedMs += 2'000U;
        (void)fixture.coordinator.observeConnection();
        const auto readsAt2 = fixture.native.readinessCalls;
        fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
        (void)fixture.coordinator.tick();
        const auto readsAfterAdmission = fixture.native.readinessCalls;
        expect(readsAt2 > readsAt0 && readsAfterAdmission > readsAt2 && guard->observeInverseProtection() &&
            fixture.native.failureReleases == 0 && fixture.native.stops == 0 && fixture.native.arms == arms &&
            digestJournalRecord(fixture.coordinator.snapshot().record) == digestBefore && fixture.io.writes.size() == writes,
            "unknown-readiness freshness grace changed journal/native state or never admitted its bounded outage lease");
        fixture.retryNow += 7s; fixture.native.now.bootElapsedMs += 7'000U;
        fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
        (void)fixture.coordinator.observeConnection();
        (void)fixture.coordinator.tick();
        expect(fixture.native.readinessCalls == readsAfterAdmission && guard->observeInverseProtection() && fixture.native.failureReleases == 0,
            "later positive readiness under unknown authority retired or re-evaluated the already admitted outage deadline");
        fixture.retryNow += 34s; fixture.native.now.bootElapsedMs += 34'000U;
        (void)fixture.coordinator.tick();
        expect(guard->observeInverseProtection() && fixture.native.failureReleases == 0 && fixture.native.arms == arms,
            "unknown-readiness grace shortened the first-unknown deadline before 45 seconds");
        fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
        const auto at45 = fixture.coordinator.tick();
        expect(at45.record.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(at45.record) &&
            api->observeOwnedBlocksAbsent() && !guard->observeInverseProtection() && fixture.native.arms == arms,
            "three-second unknown grace or later positive readiness extended firstUnknown+45 to 48 seconds metadataOwner=" +
                std::to_string(sameSidMetadataOwner) + describeCoordinator(at45));
    }
}

void firstConnectIntentPreparedWriteFailureCannotReviveSelectorsAfterExplicitStop()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "first request write failure init");
        auto api = std::make_shared<SelectiveWfpApi>();
        auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
        fixture.native.guard = guard;
        fixture.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
        fixture.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
        WireGuardIpAddress selected; selected.family = WireGuardAddressFamily::Ipv4;
        selected.bytes[0] = 203U; selected.bytes[2] = 113U; selected.bytes[3] = 180U;
        expect(guard->setBlockingEnabled(mode != ProtectionMode::NoBlocking) && guard->setInversePolicy(true, {{selected, 32U}}),
            "first request write failure selected policy");
        startFreshLiveNormal(fixture);
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("first-request-write-explicit-stop", "first-request-write-explicit-stop-key");
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); })), "first request write failure owner Stop");
        (void)fixture.coordinator.tick();
        const auto stopped = fixture.coordinator.snapshot();
        const auto durableBefore = fixture.store.load();
        expect(stopped.record.phase == ProtectionPhase::IdleOpen && durableBefore.loaded() &&
            windowsProtectionOwnerStopRequested(*durableBefore.record) && !retainsReconnectProtection(stopped.record) &&
            api->observeOwnedBlocksAbsent() && !guard->observeInverseProtection(),
            "first request write failure requires canonical explicit Stop and dormant selectors");
        const auto journalBytes = fixture.io.files;
        const auto stopBytes = fixture.io.ownerStop;
        const auto begins = fixture.native.beginProtectionCalls, arms = fixture.native.arms, stops = fixture.native.stops;
        const auto releases = fixture.native.releases, failures = fixture.native.failureReleases;
        const auto configured = fixture.native.configuredModes.size();
        const auto nativeMode = fixture.native.configuredMode;
        const auto selectorPublications = api->reconcileAttempts;
        unsigned startupCallbacks = 0U, engineCalls = 0U;
        fixture.startupRecovery = [&] { ++startupCallbacks; return ProtectionError::None; };
        fixture.io.writeFaults = {WindowsProtectionStateFileIoError::StorageFailure};
        LocalAgentWireRequest fresh;
        fresh.command = LocalAgentCommand::ConnectSession;
        fresh.context = context("first-request-write-failed-start", "first-request-write-failed-start-key");
        fresh.sessionSelection = sessionSelection();
        const auto refused = fixture.coordinator.handle(actor(), fresh, fixture.coordinator.captureGeneration(), [&] {
            ++engineCalls; return legacySession();
        });
        const auto after = fixture.coordinator.snapshot();
        const auto durableAfter = fixture.store.load();
        expect(refused.session && !refused.session->succeeded() && engineCalls == 0U && startupCallbacks == 0U &&
            fixture.native.beginProtectionCalls == begins && fixture.native.arms == arms && fixture.native.stops == stops &&
            fixture.native.releases == releases && fixture.native.failureReleases == failures &&
            fixture.native.configuredModes.size() == configured && fixture.native.configuredMode == nativeMode &&
            api->reconcileAttempts == selectorPublications && api->observeOwnedBlocksAbsent() && !guard->observeInverseProtection() &&
            fixture.io.files == journalBytes && fixture.io.ownerStop == stopBytes && after.record.mode == stopped.record.mode &&
            digestJournalRecord(after.record) == digestJournalRecord(stopped.record) && after.stamp == stopped.stamp &&
            durableAfter.loaded() && durableAfter.stamp == durableBefore.stamp &&
            windowsProtectionOwnerStopRequested(*durableAfter.record),
            "non-durable first ConnectIntent revived Stop's selectors/native recovery or replaced old authority mode=" +
                std::to_string(static_cast<unsigned>(mode)) + describeCoordinator(after));
        fresh.context = context("first-request-write-clean-start", "first-request-write-clean-start-key");
        bool selectedAtEngine = false;
        const auto retried = fixture.coordinator.handle(actor(), fresh, fixture.coordinator.captureGeneration(), [&] {
            ++engineCalls; selectedAtEngine = guard->observeInverseProtection(); return legacySession();
        });
        expect(retried.session && retried.session->succeeded() && engineCalls == 1U && selectedAtEngine &&
            fixture.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
            "clean newly issued Start could not connect after refusing an unpublished ConnectIntent");
    }
}

void pendingIdleAcquireMetadataRecoversWithoutCreatingAConnectionRequest()
{
    for (const auto initialMode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking})
        for (const bool restart : {false, true}) {
            Fixture fixture(initialMode);
            expect(fixture.coordinator.initialize().error == ProtectionError::None, "pending idle Acquire init");
            const auto original = fixture.coordinator.snapshot().record;
            expect(isZeroDigest(original.owner.principalDigest) && original.phase == ProtectionPhase::IdleOpen,
                "pending idle Acquire requires canonical fresh unowned Idle");
            auto api = std::make_shared<SelectiveWfpApi>();
            auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
            fixture.native.guard = guard;
            guard->stopConnectionProtection();
            WireGuardIpAddress selected; selected.family = WireGuardAddressFamily::Ipv4;
            selected.bytes[0] = 203U; selected.bytes[2] = 113U; selected.bytes[3] = 181U;
            expect(guard->setBlockingEnabled(false) && guard->setInversePolicy(true, {{selected, 32U}}) && api->observeOwnedBlocksAbsent(),
                "pending idle Acquire cached selectors must remain dormant");
            fixture.io.writeFaults = {WindowsProtectionStateFileIoError::None, WindowsProtectionStateFileIoError::StorageFailure};
            LocalAgentWireRequest mode;
            mode.command = LocalAgentCommand::SetProtectionMode;
            mode.context = context("pending-idle-acquire-mode", "pending-idle-acquire-mode-key");
            mode.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::Strict};
            unsigned engines = 0U;
            const auto refused = fixture.coordinator.handle(actor(), mode, fixture.coordinator.captureGeneration(), [&] {
                ++engines; return legacySession();
            });
            const auto durablePending = fixture.store.load();
            expect(refused.protection && refused.protection->error != ProtectionError::None && durablePending.loaded() &&
                durablePending.record->generation.value == original.generation.value + 1U &&
                durablePending.record->owner.principalDigest == actor().principalKey() && durablePending.record->mode == initialMode &&
                durablePending.record->phase == ProtectionPhase::IdleOpen && durablePending.record->pendingTransition &&
                durablePending.record->pendingTransition->command == ProtectionCommandKind::Acquire && durablePending.record->pendingStage &&
                !retainsReconnectProtection(*durablePending.record) && fixture.native.arms == 0 && engines == 0U &&
                fixture.native.beginProtectionCalls == 0 && api->observeOwnedBlocksAbsent(),
                "preliminary idle Acquire write cut created a request/arm instead of authenticated metadata only");
            const auto pendingGeneration = durablePending.record->generation;
            const auto pendingOwner = durablePending.record->owner;
            Fixture* active = &fixture;
            std::unique_ptr<Fixture> afterCrash;
            if (restart) {
                afterCrash = std::make_unique<Fixture>(initialMode);
                afterCrash->io.files = fixture.io.files;
                afterCrash->native.guard = guard;
                afterCrash->native.now = fixture.native.now;
                active = afterCrash.get();
            }
            active->io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
            const auto blocked = active->coordinator.initialize();
            expect(blocked.error == ProtectionError::RecoveryRequired && active->native.arms == 0 && active->native.beginProtectionCalls == 0 &&
                api->observeOwnedBlocksAbsent(), "unreadable main authority completed Acquire or restored dormant Q");
            active->io.readErrors.fill(WindowsProtectionStateFileIoError::None);
            const auto recovered = active->coordinator.initialize();
            const auto durableRecovered = active->store.load();
            expect(recovered.error == ProtectionError::None && recovered.record.owner == pendingOwner &&
                recovered.record.generation == pendingGeneration && recovered.record.mode == initialMode &&
                recovered.record.phase == ProtectionPhase::IdleOpen && !recovered.record.pendingStage && !recovered.record.pendingTransition &&
                !retainsReconnectProtection(recovered.record) && !recovered.record.recoveryDeadlineElapsedMs &&
                durableRecovered.loaded() && !durableRecovered.record->pendingStage && !durableRecovered.record->pendingTransition &&
                active->native.arms == 0 && active->native.beginProtectionCalls == 0 && engines == 0U && api->observeOwnedBlocksAbsent(),
                "authenticated idle Acquire metadata failed to complete exactly without generation/mode/request/native changes" +
                    describeCoordinator(recovered));
            active->native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
            LocalAgentWireRequest start;
            start.command = LocalAgentCommand::ConnectSession;
            start.context = context("pending-idle-acquire-fresh-start", "pending-idle-acquire-fresh-start-key");
            start.sessionSelection = sessionSelection();
            bool selectedAtEngine = false;
            const auto connected = active->coordinator.handle(actor(), start, active->coordinator.captureGeneration(), [&] {
                ++engines; selectedAtEngine = guard->observeInverseProtection(); return legacySession();
            });
            expect(connected.session && connected.session->succeeded() && engines == 1U && selectedAtEngine &&
                active->coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
                "completed preliminary idle Acquire metadata left fresh Start blocked");
        }
}

void unrelatedAdvancedCleanupStampCannotAdmitANewConnectIntent()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking})
        for (const bool physicalReadError : {false, true}) {
            Fixture fixture(mode);
            expect(fixture.coordinator.initialize().error == ProtectionError::None, "unrelated reservation stamp init");
            auto api = std::make_shared<SelectiveWfpApi>();
            auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
            fixture.native.guard = guard;
            fixture.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
            fixture.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
            WireGuardIpAddress selected; selected.family = WireGuardAddressFamily::Ipv4;
            selected.bytes[0] = 203U; selected.bytes[2] = 113U; selected.bytes[3] = 182U;
            expect(guard->setBlockingEnabled(mode != ProtectionMode::NoBlocking) && guard->setInversePolicy(true, {{selected, 32U}}),
                "unrelated reservation stamp selected policy");
            startFreshLiveNormal(fixture);
            LocalAgentWireRequest stop;
            stop.command = LocalAgentCommand::ReleaseOwnedProtection;
            stop.context = context("unrelated-stamp-owner-stop", "unrelated-stamp-owner-stop-key");
            stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
            expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
                [] { return legacySession(); })), "unrelated reservation stamp owner Stop");
            (void)fixture.coordinator.tick();
            const auto oldRam = fixture.coordinator.snapshot();
            const auto oldDurable = fixture.store.load();
            expect(oldDurable.loaded() && oldRam.record.phase == ProtectionPhase::IdleOpen &&
                windowsProtectionOwnerStopRequested(oldRam.record) && api->observeOwnedBlocksAbsent(),
                "unrelated reservation stamp requires canonical completed Stop");
            // Another already-issued cleanup publication finishes after the
            // coordinator captured its RAM stamp. Its floor happens to equal
            // the next ConnectIntent floor; only exact record digest proves
            // that a returned stamp belongs to this new user request.
            auto cleanupMetadata = *oldDurable.record;
            cleanupMetadata.generationFloor = cleanupMetadata.generation.value;
            ++cleanupMetadata.clockAnchor.wallUnixSeconds;
            const auto advanced = fixture.store.saveRecord(cleanupMetadata, oldDurable.stamp);
            expect(advanced.saved() && advanced.stamp->revision > oldRam.stamp->revision &&
                advanced.stamp->generationFloor == oldRam.record.generation.value &&
                advanced.stamp->recordDigest == digestJournalRecord(cleanupMetadata),
                "unrelated cleanup publication did not produce the matching-floor/different-digest adversarial stamp");
            const auto publishedBytes = fixture.io.files;
            const auto begins = fixture.native.beginProtectionCalls, arms = fixture.native.arms, stops = fixture.native.stops;
            const auto publications = api->reconcileAttempts;
            bool readCut = false;
            bool exactFreshConnectAdmitted = false;
            unsigned recordReadsBeforeAdmission = 0U, recordReadsAfterAdmission = 0U;
            fixture.native.onAdmit = [&](const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest& request,
                const JournalRecord& record, const Generation& captured) {
                if (request.command == LocalAgentCommand::ConnectSession && request.context.requestId == "unrelated-stamp-refused-start")
                    exactFreshConnectAdmitted = captured == oldRam.record.generation && record.owner == oldRam.record.owner &&
                        digestJournalRecord(record) == digestJournalRecord(oldRam.record);
                return ProtectionError::None;
            };
            fixture.io.onRead = [&](const WindowsProtectionStateFile file, unsigned) {
                if (file == WindowsProtectionStateFile::Record) {
                    if (exactFreshConnectAdmitted) ++recordReadsAfterAdmission;
                    else ++recordReadsBeforeAdmission;
                }
                // This same-owner fixture's native admission does not read
                // the main store. The first Record read after that exact
                // admission belongs to the new ConnectIntent save, not to
                // an admission load or the already-completed Stop cleanup.
                if (physicalReadError && !readCut && exactFreshConnectAdmitted && file == WindowsProtectionStateFile::Record) {
                    readCut = true;
                    return WindowsProtectionStateFileIoError::StorageFailure;
                }
                return WindowsProtectionStateFileIoError::None;
            };
            LocalAgentWireRequest start;
            start.command = LocalAgentCommand::ConnectSession;
            start.context = context("unrelated-stamp-refused-start", "unrelated-stamp-refused-start-key");
            start.sessionSelection = sessionSelection();
            unsigned engineCalls = 0U;
            const auto refused = fixture.coordinator.handle(actor(), start, oldRam.record.generation, [&] {
                ++engineCalls; return legacySession();
            });
            fixture.io.onRead = {};
            fixture.native.onAdmit = {};
            const auto after = fixture.coordinator.snapshot();
            expect(refused.session && !refused.session->succeeded() && engineCalls == 0U && exactFreshConnectAdmitted &&
                (!physicalReadError || readCut) && recordReadsAfterAdmission >= 1U &&
                fixture.native.beginProtectionCalls == begins && fixture.native.arms == arms && fixture.native.stops == stops &&
                api->reconcileAttempts == publications && api->observeOwnedBlocksAbsent() && !guard->observeInverseProtection() &&
                fixture.io.files == publishedBytes && digestJournalRecord(after.record) == digestJournalRecord(oldRam.record) &&
                !retainsReconnectProtection(after.record) && after.record.phase == ProtectionPhase::IdleOpen,
                "unrelated newer cleanup stamp was mistaken for this ConnectIntent's own durable reservation mode=" +
                    std::to_string(static_cast<unsigned>(mode)) + " physicalReadError=" + std::to_string(physicalReadError) +
                    " admitted=" + std::to_string(exactFreshConnectAdmitted) + " readCut=" + std::to_string(readCut) +
                    " recordReadsBeforeAdmission=" + std::to_string(recordReadsBeforeAdmission) +
                    " recordReadsAfterAdmission=" + std::to_string(recordReadsAfterAdmission) +
                    " engineCalls=" + std::to_string(engineCalls) +
                    " beginDelta=" + std::to_string(fixture.native.beginProtectionCalls - begins) +
                    " armDelta=" + std::to_string(fixture.native.arms - arms) +
                    " stopDelta=" + std::to_string(fixture.native.stops - stops) +
                    " publicationDelta=" + std::to_string(api->reconcileAttempts - publications) +
                    " bytesEqual=" + std::to_string(fixture.io.files == publishedBytes) +
                    " recordEqual=" + std::to_string(digestJournalRecord(after.record) == digestJournalRecord(oldRam.record)) +
                    describeCoordinator(after));
            (void)fixture.coordinator.initialize();
            fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
            start.context = context("unrelated-stamp-authenticated-fresh-start", "unrelated-stamp-authenticated-fresh-start-key");
            bool selectedAtEngine = false;
            const auto connected = fixture.coordinator.handle(actor(), start, fixture.coordinator.captureGeneration(), [&] {
                ++engineCalls; selectedAtEngine = guard->observeInverseProtection(); return legacySession();
            });
            expect(connected.session && connected.session->succeeded() && engineCalls == 1U && selectedAtEngine &&
                fixture.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
                "authenticated reconciliation could not admit a genuinely new own ConnectIntent after unrelated-stamp refusal");
        }
}

void independentNormalTerminalCertificateSurvivesImmediateRestartAfterAuthorityOutage()
{
    for (const bool protectedReplacement : {false, true}) {
        Fixture fixture(ProtectionMode::Normal);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "independent Normal terminal init");
        auto api = std::make_shared<SelectiveWfpApi>();
        auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(api);
        fixture.native.guard = guard;
        fixture.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
        fixture.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
        WireGuardIpAddress selected; selected.family = WireGuardAddressFamily::Ipv4;
        selected.bytes[0] = 203U; selected.bytes[2] = 113U; selected.bytes[3] = 183U;
        expect(guard->setBlockingEnabled(true) && guard->setInversePolicy(true, {{selected, 32U}}),
            "independent Normal terminal selected policy");
        startFreshLiveNormal(fixture);
        Generation originalReconnectEpoch{};
        if (protectedReplacement) {
            const auto disconnected = protectedCleanup(fixture, "independent-terminal-command39");
            expect(disconnected.protection && disconnected.protection->error == ProtectionError::None &&
                disconnected.protection->reconnectEpoch && retainsReconnectProtection(fixture.coordinator.snapshot().record),
                "independent terminal command39 did not retain its authenticated reconnect request");
            originalReconnectEpoch = *disconnected.protection->reconnectEpoch;
        } else {
            const auto online = fixture.coordinator.snapshot();
            expect(online.record.phase == ProtectionPhase::OnlineProtected && !retainsReconnectProtection(online.record) &&
                !online.record.recoveryDeadlineElapsedMs, "independent terminal Online request unexpectedly has an old lease");
        }
        const auto requestedJournal = fixture.io.files;
        const auto markerWritesBefore = fixture.io.ownerStopWrites.load();
        fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
        LocalAgentWireRequest preference;
        preference.command = LocalAgentCommand::SetProtectionMode;
        preference.context = context("independent-terminal-failed-normal-mode", "independent-terminal-failed-normal-mode-key");
        preference.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::Normal};
        const auto refused = fixture.coordinator.handle(actor(), preference, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(refused.protection && refused.protection->error == ProtectionError::RecoveryRequired,
            "independent terminal fixture did not enter a persistent main authority read outage");
        fixture.native.readiness = {.engineAccepted = false, .nativeHandshakeFresh = false, .peerRxObserved = false, .peerRxRequired = true};
        (void)fixture.coordinator.observeConnection();
        (void)fixture.coordinator.tick();
        const auto armsBeforeExpiry = fixture.native.arms;
        fixture.retryNow += 44s; fixture.native.now.bootElapsedMs += 44'000U;
        const auto at44 = fixture.coordinator.tick();
        expect(guard->observeInverseProtection() && !api->observeOwnedBlocksAbsent() && fixture.native.arms == armsBeforeExpiry &&
            fixture.io.files == requestedJournal && fixture.io.ownerStopWrites == markerWritesBefore,
            "independent terminal certificate opened or mutated durable authority before the original 45-second deadline" +
                describeCoordinator(at44));
        fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
        const auto at45 = fixture.coordinator.tick();
        expect(at45.record.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(at45.record) &&
            !at45.record.recoveryDeadlineElapsedMs && api->observeOwnedBlocksAbsent() && !guard->observeInverseProtection() &&
            fixture.native.arms == armsBeforeExpiry && fixture.io.files == requestedJournal && fixture.io.ownerStop &&
            fixture.io.ownerStopWrites > markerWritesBefore,
            "Normal expiry did not independently persist its terminal certificate while the main journal remained unreadable" +
                std::string(" protectedReplacement=") + std::to_string(protectedReplacement) + describeCoordinator(at45));
        // Restore dependencies and crash immediately: no tick, background
        // save, status, or reconciliation can repair the stale main journal.
        fixture.io.readErrors.fill(WindowsProtectionStateFileIoError::None);
        Fixture restarted(ProtectionMode::Normal);
        restarted.io.files = fixture.io.files;
        restarted.io.ownerStop = fixture.io.ownerStop;
        restarted.native.guard = guard;
        restarted.native.now = fixture.native.now;
        restarted.retryNow = fixture.retryNow;
        restarted.cancelUnreadyConnect = [guard] { guard->interruptBlockingOpenOnly(); };
        restarted.emergencyReleaseOwnedPolicy = [api] { return api->removeOwnedBlocksForOwnerRelease(); };
        const auto restored = restarted.coordinator.initialize();
        const auto proofEpoch = protectedReplacement ? originalReconnectEpoch : restored.record.generation;
        const auto proof = restarted.coordinator.reconnectStatus(actor(), proofEpoch);
        expect(restored.record.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(restored.record) &&
            !restored.record.recoveryDeadlineElapsedMs && restarted.native.arms == 0 &&
            restarted.native.beginProtectionCalls == 0 && api->observeOwnedBlocksAbsent() && !guard->observeInverseProtection() &&
            proof.normalRequestReleased && (protectedReplacement ? restored.reconnectEpoch == originalReconnectEpoch &&
                proof.reconnectEpoch == originalReconnectEpoch : restored.reconnectEpoch.value == 0U),
            "immediate restart ignored independent terminal authority, invented a fresh lease, rearmed B/Q, or lost the original command39 epoch" +
                std::string(" protectedReplacement=") + std::to_string(protectedReplacement) + describeCoordinator(restored));
        restarted.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
        LocalAgentWireRequest start;
        start.command = LocalAgentCommand::ConnectSession;
        start.context = context("independent-terminal-new-start", "independent-terminal-new-start-key");
        start.sessionSelection = sessionSelection();
        start.connectAuthority = restarted.coordinator.captureGeneration();
        unsigned engineCalls = 0U;
        bool selectedAtEngine = false;
        const auto connected = restarted.coordinator.handle(actor(), start, restarted.coordinator.captureGeneration(), [&] {
            ++engineCalls; selectedAtEngine = guard->observeInverseProtection(); return legacySession();
        });
        expect(connected.session && connected.session->succeeded() && engineCalls == 1U && selectedAtEngine &&
            restarted.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
            "independent terminal certificate prevented the authenticated retry from restoring selected protection");
    }
}

// This oracle records commands and elapsed time supplied by the test owner.
// It never reads the coordinator's phase, error, requested flag or restore
// decision to decide whether another native begin is authorized.
struct A2StartStopAuthorityOracle {
    unsigned issuedStarts{0U};
    unsigned revokedStarts{0U};
    unsigned ownerStops{0U};
    void start() { ++issuedStarts; }
    void normalDeadline() { revokedStarts = issuedStarts; }
    void stop() { ++ownerStops; revokedStarts = issuedStarts; }
    [[nodiscard]] bool permitsNativeBegin() const { return issuedStarts > revokedStarts; }
};

void a2ReplayNegativeAuthorityWriteFailure(const bool explicitStop, const bool selected,
    const bool permanentWriteOutage = false, const bool recoverWriteOutage = false)
{
    A2StartStopAuthorityOracle oracle;
    Fixture fixture(ProtectionMode::NoBlocking);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "A2 replay initialize");
    const auto chooseNormal = [&](const char* key) {
        LocalAgentWireRequest request;
        request.command = LocalAgentCommand::SetProtectionMode;
        request.context = context(key, key);
        request.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(),
            .mode = ProtectionMode::Normal};
        return fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    };
    expect(chooseNormal("a2-trace-Normal").protection->error == ProtectionError::None, "A2 replay first Normal");
    oracle.start();
    startFreshLiveNormal(fixture);
    expect(oracle.permitsNativeBegin(), "A2 independent oracle rejected issued Start");
    // Authenticate a separate byte copy to prove the initial Start really
    // reached the production journal; this does not consume SUT read faults.
    FakeIo image;
    image.files = fixture.io.files;
    WindowsProtectionStateStore independent(image);
    const auto admitted = independent.load();
    expect(admitted.loaded() && admitted.record->phase == ProtectionPhase::OnlineProtected &&
        !admitted.record->recoveryDeadlineElapsedMs, "A2 replay did not begin from durable Online without an old deadline");
    const auto startsAtRevocation = oracle.issuedStarts;
    const auto beginsBefore = fixture.native.beginProtectionCalls;
    fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
        .preexistingGuard = true, .nativeOwnedGuard = true, .selectiveGuard = selected};
    // Exact A1 physical outage: Record, Floor and independent Stop reads all
    // fail, while atomic writes have their separately injected failure.
    fixture.io.readErrors.fill(WindowsProtectionStateFileIoError::Unavailable);
    fixture.io.ownerStopReadError = WindowsProtectionStateFileIoError::Unavailable;
    expect(chooseNormal("a2-trace-Normal-under-AuthorityReadOutage").protection->error == ProtectionError::RecoveryRequired,
        "A2 replay did not establish AuthorityReadOutage");
    fixture.native.readiness = {.engineAccepted = false, .nativeHandshakeFresh = false,
        .peerRxObserved = false, .peerRxRequired = true};
    (void)fixture.coordinator.observeConnection(); // Offline at boot elapsed 10,000.
    fixture.retryNow += 44s; fixture.native.now.bootElapsedMs += 44'000U;
    (void)fixture.coordinator.tick();
    expect(fixture.native.failureReleases == 0 && fixture.native.beginProtectionCalls == beginsBefore,
        "A2 replay opened/rearmed before the original +44s point");
    if (permanentWriteOutage) {
        fixture.io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
        fixture.io.writeFaults.assign(32U, WindowsProtectionStateFileIoError::StorageFailure);
    } else fixture.io.ownerStopWriteFaults = 1U; // NextTombstoneFault.
    if (explicitStop) {
        oracle.stop();
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("a2-explicit-Stop-after-NextTombstoneFault", "a2-explicit-Stop-after-NextTombstoneFault");
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        const auto released = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(ownerStopAccepted(released), "A2 explicit owner Stop was not accepted");
    }
    fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
    if (!explicitStop) oracle.normalDeadline();
    const auto terminal = fixture.coordinator.tick();
    expect(!oracle.permitsNativeBegin() && oracle.issuedStarts == startsAtRevocation &&
        fixture.native.beginProtectionCalls == beginsBefore && !fixture.native.observation.nativeOwnedGuard &&
        !fixture.native.observation.selectiveGuard,
        "A2 revoked request did not open at the original +45s deadline");
    if (!permanentWriteOutage) expect(fixture.io.ownerStopWriteFaultHits == 1U, "A2 physical tombstone fault was not hit");
    fixture.io.readErrors.fill(WindowsProtectionStateFileIoError::None);
    fixture.io.ownerStopReadError = WindowsProtectionStateFileIoError::None; // RestoreDependencies.
    if (permanentWriteOutage) {
        // An unavailable durable publication remains debt. Re-reading old
        // Online authority in this same process cannot renew the revoked Start.
        const auto retried = fixture.coordinator.initialize();
        expect(fixture.native.beginProtectionCalls == beginsBefore && retried.record.phase == ProtectionPhase::IdleOpen &&
            retried.error == ProtectionError::DurableWriteRequired &&
            retried.storageError != WindowsProtectionStateStoreError::None && !oracle.permitsNativeBegin(),
            "A2 permanent negative-publication failure lost its RAM revocation or durability debt" + describeCoordinator(terminal) +
                " after=" + describeCoordinator(retried));
        expect(fixture.io.ownerStopWrites >= 4U, "A2 pending publication did not survive more than two failed atomic writes");
        if (!recoverWriteOutage) return;
        const auto failedPublicationAttempts = fixture.io.ownerStopWrites.load();
        fixture.io.ownerStopWriteError = WindowsProtectionStateFileIoError::None;
        fixture.io.writeFaults.clear();
        const auto recovered = fixture.coordinator.initialize();
        expect(fixture.native.beginProtectionCalls == beginsBefore && recovered.record.phase == ProtectionPhase::IdleOpen &&
            !retainsReconnectProtection(recovered.record) && !oracle.permitsNativeBegin(),
            "A2 recovered pending publication reloaded/rearmed old Online" + describeCoordinator(recovered));
        Fixture afterRecoveryCrash(ProtectionMode::Normal);
        afterRecoveryCrash.io.files = fixture.io.files;
        afterRecoveryCrash.io.ownerStop = fixture.io.ownerStop;
        afterRecoveryCrash.native.now = fixture.native.now;
        afterRecoveryCrash.retryNow = fixture.retryNow;
        const auto afterCrash = afterRecoveryCrash.coordinator.initialize();
        expect(afterRecoveryCrash.native.beginProtectionCalls == 0 && afterRecoveryCrash.native.arms == 0 &&
            afterRecoveryCrash.native.resumes == 0 && afterCrash.record.phase == ProtectionPhase::IdleOpen &&
            !retainsReconnectProtection(afterCrash.record) && !oracle.permitsNativeBegin(),
            "A2 immediate crash after pending publication recovery revived revoked authority" + describeCoordinator(afterCrash));
        // The GUI's explicit-Start handshake first adopts the completed
        // release through owner Stop. A fresh command then owns new authority;
        // an immortal pending latch would incorrectly refuse it.
        LocalAgentWireRequest release;
        release.command = LocalAgentCommand::ReleaseOwnedProtection;
        release.context = context("a2-fresh-Start-release-handshake", "a2-fresh-Start-release-handshake");
        release.protectionMutation = ProtectionMutation{.expected = afterRecoveryCrash.coordinator.captureGeneration()};
        oracle.stop();
        expect(ownerStopAccepted(afterRecoveryCrash.coordinator.handle(actor(), release,
            afterRecoveryCrash.coordinator.captureGeneration(), [] { return legacySession(); })),
            "A2 recovered terminal authority refused explicit-Start release handshake");
        (void)afterRecoveryCrash.coordinator.tick();
        afterRecoveryCrash.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
            .peerRxObserved = true, .peerRxRequired = true};
        LocalAgentWireRequest fresh;
        fresh.command = LocalAgentCommand::ConnectSession;
        fresh.context = context("a2-genuinely-fresh-Start-after-recovery", "a2-genuinely-fresh-Start-after-recovery");
        fresh.sessionSelection = sessionSelection();
        oracle.start();
        const auto connected = afterRecoveryCrash.coordinator.handle(actor(), fresh,
            afterRecoveryCrash.coordinator.captureGeneration(), [] { return legacySession(); });
        const auto durableFresh = afterRecoveryCrash.store.load();
        expect(oracle.permitsNativeBegin() && oracle.issuedStarts == 2U && connected.session && connected.session->succeeded() &&
            afterRecoveryCrash.native.beginProtectionCalls > 0 && durableFresh.loaded() &&
            durableFresh.record->phase == ProtectionPhase::OnlineProtected &&
            durableFresh.record->generation.value > afterCrash.record.generation.value,
            "A2 pending negative certificate became an immortal latch against a genuinely fresh durable Start");
        std::cout << "A2_PENDING_RECOVERY selected=" << selected << " failedMarkerWrites=" << failedPublicationAttempts <<
            " oldRequestBegins=0 starts=" << oracle.issuedStarts << " revoked=" << oracle.revokedStarts <<
            " freshNativeBegins=" << afterRecoveryCrash.native.beginProtectionCalls << '\n';
        return;
    }
    // Crash immediately after dependency restoration. No tick/status/save on
    // the live coordinator may repair the persisted bytes before copying them.
    Fixture restarted(ProtectionMode::Normal);
    restarted.io.files = fixture.io.files;
    restarted.io.ownerStop = fixture.io.ownerStop;
    restarted.native.now = fixture.native.now;
    restarted.retryNow = fixture.retryNow;
    const auto restored = restarted.coordinator.initialize();
    std::cout << "A2_PRODUCTION_REPLAY explicitStop=" << explicitStop << " selected=" << selected <<
        " starts=" << oracle.issuedStarts << " revoked=" << oracle.revokedStarts << " ownerStops=" << oracle.ownerStops <<
        " nativeBeginsAfterCrash=" << restarted.native.beginProtectionCalls << " markerFaultHits=" <<
        fixture.io.ownerStopWriteFaultHits << " markerWrites=" << fixture.io.ownerStopWrites << describeCoordinator(restored) << '\n';
    expect(!oracle.permitsNativeBegin() && oracle.issuedStarts == startsAtRevocation &&
        restarted.native.beginProtectionCalls == 0 && restarted.native.arms == 0 && restarted.native.resumes == 0 &&
        restored.record.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(restored.record) &&
        !restored.record.recoveryDeadlineElapsedMs,
        "A2 production coordinator/store revived revoked Start after failed negative publication and immediate crash" +
            std::string(" explicitStop=") + std::to_string(explicitStop) + " selected=" + std::to_string(selected) +
            " nativeBegins=" + std::to_string(restarted.native.beginProtectionCalls) + describeCoordinator(restored));
}

void a2ExactNormalTerminalTraceUsesIndependentStartStopOracle()
{
    for (const bool selected : {false, true}) a2ReplayNegativeAuthorityWriteFailure(false, selected);
}

void a2ExplicitStopWithFailedNegativePublicationCannotReviveAfterCrash()
{
    for (const bool selected : {false, true}) a2ReplayNegativeAuthorityWriteFailure(true, selected);
}

void a2PermanentNegativePublicationOutageKeepsRamRevocationAndDebt()
{
    for (const bool selected : {false, true}) a2ReplayNegativeAuthorityWriteFailure(false, selected, true);
}

void a2PendingNegativePublicationRecoversAndAdmitsOnlyFreshStart()
{
    for (const bool selected : {false, true}) a2ReplayNegativeAuthorityWriteFailure(false, selected, true, true);
}


void r2PendingTerminalNeverStarvesNativeOrMainRecovery()
{
    for (const bool selected : {false, true}) {
        Fixture fixture(ProtectionMode::Normal);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "R2 terminal init");
        startFreshLiveNormal(fixture);
        const auto begins = fixture.native.beginProtectionCalls, arms = fixture.native.arms, resumes = fixture.native.resumes;
        fixture.io.readErrors.fill(WindowsProtectionStateFileIoError::Unavailable);
        fixture.io.ownerStopReadError = WindowsProtectionStateFileIoError::Unavailable;
        LocalAgentWireRequest mode;
        mode.command = LocalAgentCommand::SetProtectionMode;
        mode.context = context("r2-read-outage", "r2-read-outage");
        mode.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::Normal};
        (void)fixture.coordinator.handle(actor(), mode, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        fixture.native.readiness = {};
        (void)fixture.coordinator.observeConnection();
        fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
            .preexistingGuard = true, .nativeOwnedGuard = true, .selectiveGuard = selected};
        fixture.io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
        fixture.native.configureError = fixture.native.releaseError = fixture.native.failureReleaseError =
            fixture.native.stopError = ProtectionError::RecoveryRequired;
        fixture.emergencyReleaseOwnedPolicy = [] { return false; };
        fixture.retryNow += 45s; fixture.native.now.bootElapsedMs += 45'000U;
        (void)fixture.coordinator.tick();
        expect(fixture.io.ownerStopWrites >= 2U && fixture.native.observation.nativeOwnedGuard,
            "R2 did not reach both failed certificate writes with a blocked native release");
        fixture.io.readErrors.fill(WindowsProtectionStateFileIoError::None);
        fixture.io.ownerStopReadError = WindowsProtectionStateFileIoError::None;
        fixture.native.configureError = fixture.native.releaseError = fixture.native.failureReleaseError =
            fixture.native.stopError = ProtectionError::None;
        fixture.emergencyReleaseOwnedPolicy = {};
        for (unsigned tick = 0; tick != 3U; ++tick) {
            fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
            (void)fixture.coordinator.tick();
        }
        const auto durable = fixture.store.load();
        expect(!fixture.native.observation.nativeOwnedGuard && !fixture.native.observation.selectiveGuard &&
            durable.loaded() && windowsBootstrapProtectionHasNoConnectionRequest(*durable.record) &&
            fixture.native.beginProtectionCalls == begins && fixture.native.arms == arms && fixture.native.resumes == resumes,
            "R2 pending certificate starved healthy native/main recovery or rearmed old Online" +
                describeCoordinator(fixture.coordinator.snapshot()));
        expect(fixture.coordinator.initialize().error != ProtectionError::DurableWriteRequired,
            "R2 durable main terminal release did not supersede pending certificate");
    }
}

void r2DurableLegacyReleaseRetiresPendingEpochOnSameCoordinator()
{
    Fixture fixture(ProtectionMode::Normal);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "R2 legacy init");
    startFreshLiveNormal(fixture);
    fixture.native.readiness = {};
    (void)fixture.coordinator.observeConnection();
    fixture.io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
    fixture.io.writeFaults.assign(32U, WindowsProtectionStateFileIoError::StorageFailure);
    fixture.retryNow += 45s; fixture.native.now.bootElapsedMs += 45'000U;
    expect(fixture.coordinator.tick().error == ProtectionError::DurableWriteRequired, "R2 missing pending epoch E");
    fixture.io.writeFaults.clear();
    LocalAgentWireRequest release;
    release.command = LocalAgentCommand::ReleaseProtection;
    release.context = context("r2-legacy-release", "r2-legacy-release");
    const auto released = fixture.coordinator.handle(actor(), release, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    const auto durable = fixture.store.load();
    expect(released.session && released.session->succeeded() && durable.loaded() &&
        windowsProtectionOwnerStopRequested(*durable.record), "R2 durable legacy Release was not reached");
    const auto reloaded = fixture.coordinator.initialize();
    expect(reloaded.error != ProtectionError::DurableWriteRequired && reloaded.error != ProtectionError::RecoveryRequired,
        "R2 stale native epoch E permanently refused durable Release E+1" + describeCoordinator(reloaded));
    fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
    LocalAgentWireRequest start;
    start.command = LocalAgentCommand::ConnectSession;
    start.context = context("r2-fresh-start-same-instance", "r2-fresh-start-same-instance");
    start.sessionSelection = sessionSelection();
    const auto connected = fixture.coordinator.handle(actor(), start, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(connected.session && connected.session->succeeded() && fixture.store.load().record->phase == ProtectionPhase::OnlineProtected,
        "R2 pending epoch refused a fresh explicit Start on the same instance");
}

void r2PendingOwnerStopRetriesExactPublicationBeforeCrash()
{
    for (const auto mode : {ProtectionMode::Strict, ProtectionMode::Normal, ProtectionMode::NoBlocking}) {
        for (const bool terminalFirst : {false, true}) {
            if (terminalFirst && mode != ProtectionMode::Normal) continue;
            Fixture fixture(mode);
            expect(fixture.coordinator.initialize().error == ProtectionError::None, "R2 Stop init");
            startFreshLiveNormal(fixture);
            fixture.io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
            fixture.io.readErrors.fill(WindowsProtectionStateFileIoError::Unavailable);
            fixture.io.ownerStopReadError = WindowsProtectionStateFileIoError::Unavailable;
            if (terminalFirst) {
                fixture.native.readiness = {};
                (void)fixture.coordinator.observeConnection();
                fixture.retryNow += 45s; fixture.native.now.bootElapsedMs += 45'000U;
                (void)fixture.coordinator.tick();
            }
            const auto begins = fixture.native.beginProtectionCalls, arms = fixture.native.arms, resumes = fixture.native.resumes;
            std::vector<std::vector<std::uint8_t>> attempts;
            fixture.io.onOwnerStopWrite = [&](std::span<const std::uint8_t> bytes) { attempts.emplace_back(bytes.begin(), bytes.end()); };
            LocalAgentWireRequest stop;
            stop.command = LocalAgentCommand::ReleaseOwnedProtection;
            stop.context = context("r2-pending-owner-stop", "r2-pending-owner-stop");
            stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
            expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
                [] { return legacySession(); })), "R2 Stop refused during negative publication outage");
            expect(!attempts.empty(), "R2 Stop first publication attempt missing");
            const auto exactStopBytes = attempts.front();
            (void)fixture.coordinator.initialize();
            fixture.io.ownerStopWriteError = WindowsProtectionStateFileIoError::None;
            // Only the independent lane recovers. Main authority stays unreadable.
            for (unsigned tick = 0U; tick != 3U; ++tick) {
                fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
                (void)fixture.coordinator.tick();
            }
            expect(fixture.io.ownerStop && *fixture.io.ownerStop == exactStopBytes && attempts.back() == exactStopBytes,
                "R2 failed Stop was discarded instead of retrying its exact immutable publication");
            Fixture restarted(mode);
            restarted.io.files = fixture.io.files; restarted.io.ownerStop = fixture.io.ownerStop;
            restarted.native.now = fixture.native.now;
            const auto restored = restarted.coordinator.initialize();
            expect(restarted.native.beginProtectionCalls == 0 && restarted.native.arms == 0 && restarted.native.resumes == 0 &&
                fixture.native.beginProtectionCalls == begins && fixture.native.arms == arms && fixture.native.resumes == resumes &&
                windowsProtectionOwnerStopRequested(restored.record) && lastExplicitOwnerStopGeneration(restored.record),
                "R2 recovered Stop tombstone revived a revoked request at crash or lost owner Stop authority");
        }
    }
}

void r2SlowCertificateWriterCannotDelayNativeStopOpening()
{
    Fixture fixture(ProtectionMode::Normal);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "R2 Stop timing init");
    startFreshLiveNormal(fixture);
    fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
        .preexistingGuard = true, .nativeOwnedGuard = true, .selectiveGuard = true};
    std::optional<std::chrono::steady_clock::time_point> openedAt;
    fixture.emergencyReleaseOwnedPolicy = [&] {
        openedAt = std::chrono::steady_clock::now();
        fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
        return true;
    };
    fixture.io.onOwnerStopWrite = [](auto) { std::this_thread::sleep_for(800ms); };
    fixture.io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("r2-slow-stop", "r2-slow-stop");
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    const auto started = std::chrono::steady_clock::now();
    const auto result = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    const auto openingMs = openedAt ? std::chrono::duration_cast<std::chrono::milliseconds>(*openedAt - started).count() : -1;
    std::cout << "R2_STOP_TIMING openingMs=" << openingMs << " attempts=" << fixture.io.ownerStopWrites << '\n';
    expect(ownerStopAccepted(result) && openedAt && openingMs < LocalAgentOwnerReleaseBudget.count() && fixture.io.ownerStopWrites <= 1U,
        "R2 slow failing certificate retry delayed actual native opening beyond the Stop budget");
}

void r2BlockedFirstStopWriteStillAllowsMainNegativePublication()
{
    Fixture fixture(ProtectionMode::Normal);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "R2 blocked Stop init");
    startFreshLiveNormal(fixture);
    const auto begins = fixture.native.beginProtectionCalls, arms = fixture.native.arms, resumes = fixture.native.resumes;
    std::promise<void> entered, release;
    const auto gate = release.get_future().share();
    std::atomic<unsigned> attempts{0U};
    fixture.io.onOwnerStopWrite = [&](auto) {
        if (attempts.fetch_add(1U) == 0U) { entered.set_value(); gate.wait(); }
    };
    fixture.io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("r2-blocked-first-stop", "r2-blocked-first-stop");
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    auto stopping = std::async(std::launch::async, [&] {
        return fixture.coordinator.handle(actor(), stop, stop.protectionMutation->expected, [] { return legacySession(); });
    });
    const bool writerBlocked = entered.get_future().wait_for(1500ms) == std::future_status::ready;
    auto cleanup = std::async(std::launch::async, [&] { return fixture.coordinator.tick(); });
    const bool mainBounded = cleanup.wait_for(1500ms) == std::future_status::ready;
    if (!mainBounded) release.set_value();
    const auto cleaned = cleanup.get();
    const auto durable = fixture.store.load();
    const bool mainRevokedWhileWriterBlocked = mainBounded && stopping.wait_for(0ms) != std::future_status::ready &&
        durable.loaded() && windowsProtectionOwnerStopRequested(*durable.record) &&
        lastExplicitOwnerStopGeneration(*durable.record).has_value();
    if (mainBounded) release.set_value();
    const auto stopped = stopping.get();
    expect(writerBlocked && mainRevokedWhileWriterBlocked && ownerStopAccepted(stopped) &&
        fixture.native.beginProtectionCalls == begins && fixture.native.arms == arms && fixture.native.resumes == resumes &&
        !fixture.native.observation.nativeOwnedGuard && !fixture.native.observation.selectiveGuard,
        "R2 a blocked independent Stop writer starved the healthy main negative lane" + describeCoordinator(cleaned));
}



struct R3HeldNegativeWrite {
    std::promise<void> entered;
    std::promise<void> release;
    std::shared_future<void> released{release.get_future().share()};
    std::atomic<unsigned> attempts{0U};
    std::atomic<bool> didRelease{false};

    void unblock()
    {
        if (!didRelease.exchange(true)) release.set_value();
    }
};


bool r3RoundTripNegativeControl{false};

LocalAgentWireResponse r3StopThroughProductionWire(Fixture& fixture, const LocalAgentWireRequest& request,
    const bool delayPostOpeningReply = false)
{
    expect(request.command == LocalAgentCommand::ReleaseOwnedProtection && request.protectionMutation,
        "R3 wire transport received a non-Stop request");
    auto wireContext = request.context;
    wireContext.requestId = "e3111111-1111-4111-8111-111111111111";
    wireContext.deadlineUnixMilliseconds = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count() + LocalAgentOwnerReleaseBudget.count();
    // Inert in-process transport: execute the production request/response CBOR
    // codecs on both sides of the real coordinator. The caller's stopwatch
    // includes all four codec operations; no pipe, service or native helper.
    const auto requestFrame = encodeProtectionMutationRequest(wireContext, ProtectionOperation::Release, *request.protectionMutation);
    const auto admitted = decodeLocalAgentRequest(requestFrame);
    expect(admitted.decoded() && admitted.value->command == LocalAgentCommand::ReleaseOwnedProtection &&
        admitted.value->context.requestId == wireContext.requestId && admitted.value->protectionMutation &&
        admitted.value->protectionMutation->expected == request.protectionMutation->expected,
        "R3 production request codec lost exact Stop authority");
    const auto response = fixture.coordinator.handle(actor(), *admitted.value, request.protectionMutation->expected,
        [] { return legacySession(); });
    // Mutation control delays only delivery after native opening. The same
    // existing 1500ms round-trip assertion must reject this completed Stop.
    if (delayPostOpeningReply) std::this_thread::sleep_for(1600ms);
    const auto responseFrame = encodeLocalAgentResponse(response);
    const auto received = decodeLocalAgentResponse(responseFrame);
    expect(received.decoded() && received.value->requestId == wireContext.requestId && received.value->protection,
        "R3 production response codec did not deliver the matching Stop reply");
    return *received.value;
}

void r3HealthyStopPublishesBeforeOpeningAndImmediateCrash()
{
    for (const auto mode : {ProtectionMode::Strict, ProtectionMode::Normal, ProtectionMode::NoBlocking}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "R3 healthy Stop init");
        startFreshLiveNormal(fixture);
        const auto onlineImage = fixture.io.files;
        std::optional<std::vector<std::uint8_t>> leafAtOpening;
        bool opened = false;
        fixture.emergencyReleaseOwnedPolicy = [&] {
            const std::lock_guard lock(fixture.io.ownerStopMutex);
            leafAtOpening = fixture.io.ownerStop;
            opened = true;
            fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
            return true;
        };
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("r3-healthy-stop", "r3-healthy-stop");
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        const auto started = std::chrono::steady_clock::now();
        const auto response = r3StopThroughProductionWire(fixture, stop, r3RoundTripNegativeControl);
        const auto replyMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
        std::cout << "R3_STOP_TIMING transport=production-wire-in-process case=healthy mode=" << static_cast<unsigned>(mode) << " replyMs=" << replyMs
            << " confirmedNegativeAtOpening=" << leafAtOpening.has_value() << '\n';
        expect(ownerStopAccepted(response) && opened && leafAtOpening && replyMs <= LocalAgentOwnerReleaseBudget.count(),
            "R3 healthy Stop opened before its first durable negative publication or exceeded reply budget");
        // Crash exactly at opening: retain the old Online main files and only
        // the negative bytes already confirmed before the native callback.
        Fixture crashed(mode);
        crashed.io.files = onlineImage; crashed.io.ownerStop = leafAtOpening;
        const auto restored = crashed.coordinator.initialize();
        expect(windowsProtectionOwnerStopRequested(restored.record) && lastExplicitOwnerStopGeneration(restored.record) &&
            crashed.native.beginProtectionCalls == 0 && crashed.native.arms == 0 && crashed.native.resumes == 0,
            "R3 crash after healthy bounded publication revived old Online authority");
    }
}

void r3SlowStopOpeningAndReplyAreBounded()
{
    for (const bool fail : {false, true}) {
        Fixture fixture(ProtectionMode::Normal);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "R3 slow Stop init");
        startFreshLiveNormal(fixture);
        fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
            .preexistingGuard = true, .nativeOwnedGuard = true, .selectiveGuard = true};
        std::optional<std::chrono::steady_clock::time_point> openedAt;
        fixture.emergencyReleaseOwnedPolicy = [&] {
            openedAt = std::chrono::steady_clock::now();
            fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
            return true;
        };
        const auto entered = std::make_shared<std::atomic<unsigned>>(0U);
        fixture.io.onOwnerStopWrite = [entered](auto) {
            if (entered->fetch_add(1U) == 0U) std::this_thread::sleep_for(800ms);
        };
        fixture.io.ownerStopWriteError = fail ? WindowsProtectionStateFileIoError::StorageFailure : WindowsProtectionStateFileIoError::None;
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("r3-slow-stop", "r3-slow-stop");
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        const auto started = std::chrono::steady_clock::now();
        const auto response = r3StopThroughProductionWire(fixture, stop);
        const auto returnedAt = std::chrono::steady_clock::now();
        const auto openingMs = openedAt ? std::chrono::duration_cast<std::chrono::milliseconds>(*openedAt - started).count() : -1;
        const auto replyMs = std::chrono::duration_cast<std::chrono::milliseconds>(returnedAt - started).count();
        // The configured wait is 350ms. Permit only 50ms of scheduling and
        // millisecond sampling overhead around the native callback.
        std::cout << "R3_STOP_TIMING transport=production-wire-in-process case=slow-" << (fail ? "failure" : "success")
            << " openingMs=" << openingMs << " replyMs=" << replyMs << " writesStarted=" << entered->load() << '\n';
        const bool bounded = ownerStopAccepted(response) && openedAt && openingMs >= 300 && openingMs <= 400 &&
            replyMs <= LocalAgentOwnerReleaseBudget.count() && entered->load() == 1U;
        // Finish the inert writer before its captured test variables die.
        std::this_thread::sleep_until(started + 850ms);
        expect(bounded, "R3 slow Stop skipped bounded write-before-open, waited for post-opening retries, or exceeded reply budget");
    }
}

void r3HeldNegativeWriteDoesNotHoldStopReplyAndIsJoined()
{
    auto fixture = std::make_unique<Fixture>(ProtectionMode::Normal);
    expect(fixture->coordinator.initialize().error == ProtectionError::None, "R3 held Stop init");
    startFreshLiveNormal(*fixture);
    const auto writer = std::make_shared<R3HeldNegativeWrite>();
    const auto releaseOnExit = std::shared_ptr<void>(nullptr, [writer](void*) { writer->unblock(); });
    fixture->io.onOwnerStopWrite = [writer](auto) {
        if (writer->attempts.fetch_add(1U) == 0U) { writer->entered.set_value(); writer->released.wait(); }
    };
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("r3-held-stop", "r3-held-stop");
    stop.protectionMutation = ProtectionMutation{.expected = fixture->coordinator.captureGeneration()};
    const auto started = std::chrono::steady_clock::now();
    auto stopping = std::async(std::launch::async, [&] {
        return fixture->coordinator.handle(actor(), stop, stop.protectionMutation->expected, [] { return legacySession(); });
    });
    const bool entered = writer->entered.get_future().wait_for(1500ms) == std::future_status::ready;
    const bool repliedWhileHeld = stopping.wait_until(started + LocalAgentOwnerReleaseBudget) == std::future_status::ready;
    if (!repliedWhileHeld) writer->unblock();
    const auto response = stopping.get();
    const auto replyMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
    bool destructorWaitedForWriter = false;
    bool destructorFinished = false;
    if (repliedWhileHeld) {
        auto destroying = std::async(std::launch::async, [owned = std::move(fixture)]() mutable { owned.reset(); });
        destructorWaitedForWriter = destroying.wait_for(100ms) != std::future_status::ready;
        writer->unblock();
        destructorFinished = destroying.wait_for(1500ms) == std::future_status::ready;
        destroying.get();
    }
    std::cout << "R3_STOP_TIMING case=held-until-after-reply replyMs=" << replyMs
        << " replyBeforeWriteFinished=" << repliedWhileHeld << " destructorJoined=" << destructorWaitedForWriter << '\n';
    expect(entered && repliedWhileHeld && ownerStopAccepted(response) && replyMs <= LocalAgentOwnerReleaseBudget.count() &&
        destructorWaitedForWriter && destructorFinished, "R3 held writer blocked Stop reply or outlived coordinator/store ownership");
}

void r3TerminalNormalPublishesBeforeOpeningWithinSameBound()
{
    for (const unsigned scenario : {0U, 1U, 2U}) {
        Fixture fixture(ProtectionMode::Normal);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "R3 terminal init");
        startFreshLiveNormal(fixture);
        const auto onlineImage = fixture.io.files;
        fixture.io.readErrors.fill(WindowsProtectionStateFileIoError::Unavailable);
        fixture.io.ownerStopReadError = WindowsProtectionStateFileIoError::Unavailable;
        LocalAgentWireRequest preference;
        preference.command = LocalAgentCommand::SetProtectionMode;
        preference.context = context("r3-terminal-read-outage", "r3-terminal-read-outage");
        preference.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::Normal};
        (void)fixture.coordinator.handle(actor(), preference, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        fixture.native.readiness = {};
        (void)fixture.coordinator.observeConnection();
        fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
            .preexistingGuard = true, .nativeOwnedGuard = true, .selectiveGuard = true};
        std::optional<std::vector<std::uint8_t>> leafAtOpening;
        std::optional<std::chrono::steady_clock::time_point> openedAt;
        fixture.emergencyReleaseOwnedPolicy = [&] {
            const std::lock_guard lock(fixture.io.ownerStopMutex);
            leafAtOpening = fixture.io.ownerStop;
            openedAt = std::chrono::steady_clock::now();
            fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
            return true;
        };
        const auto entered = std::make_shared<std::atomic<unsigned>>(0U);
        fixture.io.onOwnerStopWrite = [entered, scenario](auto) {
            if (entered->fetch_add(1U) == 0U && scenario != 0U) std::this_thread::sleep_for(800ms);
        };
        if (scenario == 2U) fixture.io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
        fixture.retryNow += 45s; fixture.native.now.bootElapsedMs += 45'000U;
        const auto started = std::chrono::steady_clock::now();
        const auto terminal = fixture.coordinator.tick();
        const auto replyMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
        const auto openingMs = openedAt ? std::chrono::duration_cast<std::chrono::milliseconds>(*openedAt - started).count() : -1;
        const bool ordered = scenario == 0U ? leafAtOpening.has_value() : !leafAtOpening && openingMs >= 300 && openingMs <= 400;
        const bool bounded = openedAt && openingMs <= 400 && replyMs <= LocalAgentOwnerReleaseBudget.count();
        std::cout << "R3_TERMINAL_TIMING scenario=" << scenario << " openingMs=" << openingMs << " replyMs=" << replyMs
            << " confirmedNegativeAtOpening=" << leafAtOpening.has_value() << '\n';
        std::this_thread::sleep_until(started + (scenario == 0U ? 0ms : 850ms));
        expect(ordered && bounded && terminal.record.phase == ProtectionPhase::IdleOpen &&
            !fixture.native.observation.nativeOwnedGuard && !fixture.native.observation.selectiveGuard,
            "R3 terminal Normal skipped bounded first publication or opening/reply exceeded bound");
        if (scenario == 0U) {
            Fixture crashed(ProtectionMode::Normal);
            crashed.io.files = onlineImage; crashed.io.ownerStop = leafAtOpening;
            crashed.native.now = fixture.native.now; crashed.retryNow = fixture.retryNow;
            const auto restored = crashed.coordinator.initialize();
            expect(restored.record.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(restored.record) &&
                crashed.native.beginProtectionCalls == 0 && crashed.native.arms == 0 && crashed.native.resumes == 0,
                "R3 crash after successful bounded terminal certificate revived old Online");
        }
    }
}


void r3LateWriterCannotReplaceFreshStartOrNewerStop()
{
    for (const bool stopNewConnection : {false, true}) {
        Fixture fixture(ProtectionMode::Normal);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "R3 supersession init");
        startFreshLiveNormal(fixture);
        const auto writer = std::make_shared<R3HeldNegativeWrite>();
        const auto releaseOnExit = std::shared_ptr<void>(nullptr, [writer](void*) { writer->unblock(); });
        fixture.io.onOwnerStopWrite = [writer](auto) {
            if (writer->attempts.fetch_add(1U) == 0U) { writer->entered.set_value(); writer->released.wait(); }
        };
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("r3-old-held-stop", "r3-old-held-stop");
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        const auto started = std::chrono::steady_clock::now();
        auto stopping = std::async(std::launch::async, [&] {
            return fixture.coordinator.handle(actor(), stop, stop.protectionMutation->expected, [] { return legacySession(); });
        });
        const bool entered = writer->entered.get_future().wait_for(1500ms) == std::future_status::ready;
        const bool bounded = stopping.wait_until(started + LocalAgentOwnerReleaseBudget) == std::future_status::ready;
        if (!bounded) writer->unblock();
        const auto firstStop = stopping.get();
        expect(entered && bounded && ownerStopAccepted(firstStop), "R3 old writer held reply before supersession could proceed");
        (void)fixture.coordinator.tick();
        const auto oldStopDurable = fixture.store.load();
        expect(oldStopDurable.loaded() && windowsProtectionOwnerStopRequested(*oldStopDurable.record),
            "R3 blocked old writer prevented healthy main Stop publication before supersession");
        fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
        LocalAgentWireRequest start;
        start.command = LocalAgentCommand::ConnectSession;
        start.context = context("r3-new-start-while-old-writer-held", "r3-new-start-while-old-writer-held");
        start.sessionSelection = sessionSelection();
        const auto connected = fixture.coordinator.handle(actor(), start, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        const auto newerGeneration = fixture.coordinator.captureGeneration();
        const bool freshStartAccepted = connected.session && connected.session->succeeded() &&
            fixture.coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected;
        bool newerStopAccepted = true;
        Generation newerStopGeneration{};
        if (freshStartAccepted && stopNewConnection) {
            stop.context = context("r3-newer-stop-while-old-writer-held", "r3-newer-stop-while-old-writer-held");
            stop.protectionMutation = ProtectionMutation{.expected = newerGeneration};
            const auto secondStop = fixture.coordinator.handle(actor(), stop, newerGeneration, [] { return legacySession(); });
            newerStopAccepted = ownerStopAccepted(secondStop);
            if (secondStop.protection) newerStopGeneration = secondStop.protection->generation;
        }
        unsigned writesBeforeUnblock = 0U;
        { const std::lock_guard lock(fixture.io.ownerStopMutex); writesBeforeUnblock = fixture.io.ownerStopWrites; }
        writer->unblock();
        const auto writeDeadline = std::chrono::steady_clock::now() + 1500ms;
        bool oldWriteFinished = false;
        do {
            { const std::lock_guard lock(fixture.io.ownerStopMutex); oldWriteFinished = fixture.io.ownerStopWrites > writesBeforeUnblock; }
            if (!oldWriteFinished) std::this_thread::yield();
        } while (!oldWriteFinished && std::chrono::steady_clock::now() < writeDeadline);
        for (unsigned retry = 0U; retry != 3U; ++retry) {
            fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
            (void)fixture.coordinator.tick();
        }
        std::optional<std::vector<std::uint8_t>> finalLeaf;
        { const std::lock_guard lock(fixture.io.ownerStopMutex); finalLeaf = fixture.io.ownerStop; }
        Fixture crashed(ProtectionMode::Normal);
        crashed.io.files = fixture.io.files; crashed.io.ownerStop = finalLeaf;
        crashed.native.now = fixture.native.now; crashed.retryNow = fixture.retryNow;
        // Inspect the authenticated durable image before startup creates its
        // deliberate G+1 recovery reservation for an unstopped Online Start.
        const auto beforeRestart = crashed.store.load();
        const bool exactDurableAuthority = beforeRestart.loaded() && (stopNewConnection
            ? windowsProtectionOwnerStopRequested(*beforeRestart.record) &&
                lastExplicitOwnerStopGeneration(*beforeRestart.record) == newerStopGeneration
            : beforeRestart.record->phase == ProtectionPhase::OnlineProtected &&
                beforeRestart.record->generation == newerGeneration && !windowsProtectionOwnerStopRequested(*beforeRestart.record));
        const auto restored = crashed.coordinator.initialize();
        const bool latestAuthorityPreserved = stopNewConnection
            ? windowsProtectionOwnerStopRequested(restored.record) &&
                lastExplicitOwnerStopGeneration(restored.record) == newerStopGeneration &&
                crashed.native.beginProtectionCalls == 0 && crashed.native.arms == 0 && crashed.native.resumes == 0
            : restored.record.phase == ProtectionPhase::DisconnectedProtected && retainsReconnectProtection(restored.record) &&
                restored.record.generation.machineSessionId == newerGeneration.machineSessionId &&
                restored.record.generation.value == newerGeneration.value + 1U &&
                restored.record.generationFloor == newerGeneration.value && !windowsProtectionOwnerStopRequested(restored.record);
        std::cout << "R3_SUPERSESSION stopNewConnection=" << stopNewConnection << " freshStartAccepted=" << freshStartAccepted
            << " newerStopAccepted=" << newerStopAccepted << " newerGeneration=" << newerGeneration.value
            << " newerStopGeneration=" << newerStopGeneration.value << " oldWriteFinished=" << oldWriteFinished
            << " beforeRestartLoaded=" << beforeRestart.loaded()
            << " beforeRestartGeneration=" << (beforeRestart.record ? beforeRestart.record->generation.value : 0U)
            << " beforeRestartPhase=" << (beforeRestart.record ? static_cast<unsigned>(beforeRestart.record->phase) : 0U)
            << " exactDurableAuthority=" << exactDurableAuthority << " latestAuthorityPreserved=" << latestAuthorityPreserved
            << describeCoordinator(restored) << '\n';
        expect(freshStartAccepted && newerStopAccepted && oldWriteFinished && exactDurableAuthority && latestAuthorityPreserved,
            "R3 late old writer replaced fresh Start or newer Stop authority" + describeCoordinator(restored));
    }
}


void r5SeedLegacy042StoppedStartup(Fixture& fixture)
{
    // These are frozen plaintext outputs of the preserved 0.4.42 encoder,
    // including its old floor writer and tag-3 pending-Stop writer. Do not
    // regenerate them with the implementation under test.
    fixture.io.files[FakeIo::slot(WindowsProtectionStateFile::Record)] =
        std::vector<std::uint8_t>(legacy042_fixture::ActiveRecord.begin(), legacy042_fixture::ActiveRecord.end());
    fixture.io.files[FakeIo::slot(WindowsProtectionStateFile::Floor)] =
        std::vector<std::uint8_t>(legacy042_fixture::ActiveFloor.begin(), legacy042_fixture::ActiveFloor.end());
    fixture.io.ownerStop = std::vector<std::uint8_t>(legacy042_fixture::PendingOwnerStop.begin(),
        legacy042_fixture::PendingOwnerStop.end());
    const auto old = decodeProtectionJournal(legacy042_fixture::ActiveRecord);
    expect(old.error == ProtectionError::None && old.record.mode == ProtectionMode::Strict &&
        old.record.phase == ProtectionPhase::OnlineProtected && !windowsProtectionOwnerStopRequested(old.record),
        "R5 frozen legacy fixture did not contain the old active Strict Online request");
    fixture.seededRecord = old.record;
    fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
        .preexistingGuard = true, .nativeOwnedGuard = true, .selectiveGuard = true};
}

bool r5ExplicitMigrationDebt(const ProtectionError error)
{
    return error == ProtectionError::CleanupRequired || error == ProtectionError::DurableWriteRequired ||
        error == ProtectionError::RecoveryRequired;
}

void r5Legacy042PendingStopMigratesBeforeStartupAndAdmitsOnlyFreshStart()
{
    Fixture fixture(ProtectionMode::Strict);
    r5SeedLegacy042StoppedStartup(fixture);
    const auto restored = fixture.coordinator.initialize();
    const auto durable = fixture.store.load();
    const auto stop = fixture.store.loadOwnerStop();
    std::optional<std::vector<std::uint8_t>> migratedLeaf;
    { const std::lock_guard lock(fixture.io.ownerStopMutex); migratedLeaf = fixture.io.ownerStop; }
    const bool released = restored.error == ProtectionError::None && restored.record.phase == ProtectionPhase::IdleOpen &&
        !retainsReconnectProtection(restored.record) && windowsProtectionOwnerStopRequested(restored.record) &&
        durable.loaded() && durable.record->phase == ProtectionPhase::IdleOpen &&
        windowsProtectionOwnerStopRequested(*durable.record) &&
        fixture.native.beginProtectionCalls == 0 && fixture.native.arms == 0 && fixture.native.resumes == 0 &&
        !fixture.native.observation.nativeOwnedGuard && !fixture.native.observation.selectiveGuard &&
        migratedLeaf && migratedLeaf->size() > 8U && (*migratedLeaf)[8U] != 3U;
    std::cout << "R5_LEGACY042 case=healthy released=" << released << " leafTag="
        << (migratedLeaf && migratedLeaf->size() > 8U ? static_cast<unsigned>((*migratedLeaf)[8U]) : 255U)
        << " leafError=" << static_cast<unsigned>(stop.error) << describeCoordinator(restored) << '\n';
    expect(released,
        "R5 confirmed legacy Stop was lost or its leaf was not migrated before startup recovery" + describeCoordinator(restored));

    // Startup, status, ordinary tick and automatic restore cannot stand in for
    // a second owner Start. The test owner supplies the first new Start below.
    (void)fixture.coordinator.tick();
    (void)fixture.coordinator.restoreConnectionAfterUnexpectedRestart(fixture.coordinator.captureGeneration());
    expect(fixture.native.beginProtectionCalls == 0 && fixture.native.arms == 0 && fixture.native.resumes == 0,
        "R5 completed legacy Stop allowed native begin/arm/resume without a fresh Start");
    fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
        .peerRxObserved = true, .peerRxRequired = true};
    LocalAgentWireRequest fresh;
    fresh.command = LocalAgentCommand::ConnectSession;
    fresh.context = context("r5-explicit-Start-after-legacy-Stop", "r5-explicit-Start-after-legacy-Stop");
    fresh.sessionSelection = sessionSelection();
    unsigned connects = 0U;
    const auto connected = fixture.coordinator.handle(actor(), fresh, fixture.coordinator.captureGeneration(),
        [&] { ++connects; return legacySession(); });
    const auto accepted = fixture.store.load();
    expect(connected.session && connected.session->succeeded() && connects == 1U &&
        fixture.native.beginProtectionCalls > 0 && accepted.loaded() &&
        accepted.record->phase == ProtectionPhase::OnlineProtected &&
        accepted.record->generation.value > restored.record.generation.value,
        "R5 migrated legacy Stop permanently refused the genuinely fresh explicit Start" +
            describeCoordinator(fixture.coordinator.snapshot()));
    std::cout << "R5_LEGACY042 case=healthy freshStartAccepted=1 freshNativeBegins=" <<
        fixture.native.beginProtectionCalls << '\n';
}

void r5Legacy042OrderedStartSurvivesButHigherFloorAloneDoesNotDefeatStop()
{
    for (const bool provenNewerStart : {true, false}) {
        Fixture fixture(ProtectionMode::Strict);
        r5SeedLegacy042StoppedStartup(fixture);
        fixture.io.files[FakeIo::slot(WindowsProtectionStateFile::Record)] = provenNewerStart
            ? std::vector<std::uint8_t>(legacy042_fixture::NewerExplicitStartRecord.begin(),
                legacy042_fixture::NewerExplicitStartRecord.end())
            : std::vector<std::uint8_t>(legacy042_fixture::AmbiguousHigherRecord.begin(),
                legacy042_fixture::AmbiguousHigherRecord.end());
        fixture.io.files[FakeIo::slot(WindowsProtectionStateFile::Floor)] = provenNewerStart
            ? std::vector<std::uint8_t>(legacy042_fixture::NewerExplicitStartFloor.begin(),
                legacy042_fixture::NewerExplicitStartFloor.end())
            : std::vector<std::uint8_t>(legacy042_fixture::AmbiguousHigherFloor.begin(),
                legacy042_fixture::AmbiguousHigherFloor.end());
        const auto before = decodeProtectionJournal(*fixture.io.files[FakeIo::slot(WindowsProtectionStateFile::Record)]);
        expect(before.error == ProtectionError::None && before.record.mode == ProtectionMode::Strict &&
            before.record.phase == ProtectionPhase::OnlineProtected,
            "R5 frozen ordering fixture was not an authenticated active Strict Online record");
        fixture.seededRecord = before.record;
        unsigned startupRecoveries = 0U, negativeSweeps = 0U;
        fixture.startupRecovery = [&] { ++startupRecoveries; return ProtectionError::None; };
        fixture.emergencyReleaseOwnedPolicy = [&] {
            ++negativeSweeps;
            fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
            return true;
        };
        const auto restored = fixture.coordinator.initialize();
        const auto durable = fixture.store.load();
        bool ordered = false;
        if (provenNewerStart) {
            // The frozen old reducer completed this exact pending Stop at
            // generation 8, then accepted explicit ConnectIntent at 9 and
            // Online at 10 in the SAME authenticated machine session. That
            // receipt chain orders Start after Stop; floor 19 alone cannot.
            const auto stop = fixture.store.loadOwnerStop();
            const bool explicitReleaseSweep = std::find(fixture.native.stopReasons.begin(), fixture.native.stopReasons.end(),
                ProtectionReleaseReason::ExplicitOwnerRelease) != fixture.native.stopReasons.end();
            ordered = restored.error == ProtectionError::None && restored.record.mode == ProtectionMode::Strict &&
                restored.record.owner == before.record.owner &&
                restored.record.generation.machineSessionId == before.record.generation.machineSessionId &&
                restored.record.generation.value >= before.record.generation.value &&
                retainsReconnectProtection(restored.record) && restored.record.phase != ProtectionPhase::IdleOpen &&
                !windowsProtectionOwnerStopRequested(restored.record) && durable.loaded() &&
                retainsReconnectProtection(*durable.record) && !windowsProtectionOwnerStopRequested(*durable.record) &&
                negativeSweeps == 0U && fixture.native.failureReleases == 0 && !explicitReleaseSweep &&
                fixture.native.arms > 0 && fixture.native.observation.nativeOwnedGuard &&
                !stop.tombstone && stop.error == WindowsProtectionStateStoreError::NotFound;
        } else {
            // This second record has a much higher generation/floor but no
            // exact successful Stop -> explicit Start receipt chain. Legacy
            // tag 3 has no ceiling, so those numbers do not order the events.
            ordered = restored.error == ProtectionError::None && restored.record.phase == ProtectionPhase::IdleOpen &&
                windowsProtectionOwnerStopRequested(restored.record) && !retainsReconnectProtection(restored.record) &&
                durable.loaded() && durable.record->phase == ProtectionPhase::IdleOpen &&
                windowsProtectionOwnerStopRequested(*durable.record) && startupRecoveries == 0U &&
                negativeSweeps > 0U && fixture.native.beginProtectionCalls == 0 && fixture.native.arms == 0 &&
                fixture.native.resumes == 0 && !fixture.native.observation.nativeOwnedGuard &&
                !fixture.native.observation.selectiveGuard;
        }
        std::cout << "R5_LEGACY042 case=ordering provenNewerStart=" << provenNewerStart <<
            " ordered=" << ordered << " startupRecoveries=" << startupRecoveries <<
            " negativeSweeps=" << negativeSweeps << " arms=" << fixture.native.arms <<
            describeCoordinator(restored) << '\n';
        expect(ordered, provenNewerStart
            ? "R5 legacy Stop revoked a provably newer explicit Start or ran a negative sweep" + describeCoordinator(restored)
            : "R5 ambiguous higher generation/floor defeated confirmed legacy Stop" + describeCoordinator(restored));
    }
}

void r5Legacy042MigrationWriteFailureKeepsInternetOpenAndStopWorking()
{
    for (const bool leafWriteFails : {false, true}) {
        Fixture fixture(ProtectionMode::Strict);
        r5SeedLegacy042StoppedStartup(fixture);
        if (leafWriteFails)
            fixture.io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
        else fixture.io.writeFaults.assign(64U, WindowsProtectionStateFileIoError::StorageFailure);
        const auto failed = fixture.coordinator.initialize();
        const bool safeDebt = r5ExplicitMigrationDebt(failed.error) &&
            fixture.native.beginProtectionCalls == 0 && fixture.native.arms == 0 && fixture.native.resumes == 0 &&
            !fixture.native.observation.nativeOwnedGuard && !fixture.native.observation.selectiveGuard;
        std::cout << "R5_LEGACY042 case=migration-write-failure leaf=" << leafWriteFails <<
            " stopSafeDebt=" << safeDebt << describeCoordinator(failed) << '\n';
        expect(safeDebt, "R5 failed legacy Stop migration rearmed or left the internet blocked without explicit debt" +
            describeCoordinator(failed));
        LocalAgentWireRequest fresh;
        fresh.command = LocalAgentCommand::ConnectSession;
        fresh.context = context("r5-refused-Start-during-migration-debt", "r5-refused-Start-during-migration-debt");
        fresh.sessionSelection = sessionSelection();
        unsigned connects = 0U;
        const auto refused = fixture.coordinator.handle(actor(), fresh, fixture.coordinator.captureGeneration(),
            [&] { ++connects; return legacySession(); });
        const bool visibleError = (refused.protection && r5ExplicitMigrationDebt(refused.protection->error)) ||
            (refused.session && (refused.session->sessionError == LocalAgentSessionError::CleanupFailure ||
                refused.session->sessionError == LocalAgentSessionError::RecoveryRequired));
        expect((!refused.session || !refused.session->succeeded()) && connects == 0U && visibleError &&
            fixture.native.beginProtectionCalls == 0 && fixture.native.arms == 0 && fixture.native.resumes == 0,
            "R5 incomplete legacy Stop migration admitted Start or hid the reason for refusal");
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("r5-Stop-during-legacy-migration-debt", "r5-Stop-during-legacy-migration-debt");
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        const auto stopped = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(),
            [] { return legacySession(); });
        expect(ownerStopAccepted(stopped) && !fixture.native.observation.nativeOwnedGuard &&
            !fixture.native.observation.selectiveGuard,
            "R5 migration persistence failure broke owner Stop or closed the internet");
        fixture.io.ownerStopWriteError = WindowsProtectionStateFileIoError::None;
        fixture.io.writeFaults.clear();
        for (unsigned retry = 0U; retry != 3U; ++retry) {
            fixture.retryNow += 1s;
            (void)fixture.coordinator.tick();
        }
        const auto recovered = fixture.coordinator.initialize();
        const auto durable = fixture.store.load();
        expect(recovered.error == ProtectionError::None && recovered.record.phase == ProtectionPhase::IdleOpen &&
            durable.loaded() && windowsProtectionOwnerStopRequested(*durable.record) &&
            fixture.native.beginProtectionCalls == 0 && fixture.native.arms == 0 && fixture.native.resumes == 0 &&
            !fixture.native.observation.nativeOwnedGuard && !fixture.native.observation.selectiveGuard,
            "R5 healthy-disk retry failed to settle the legacy Stop migration without rearming" + describeCoordinator(recovered));
        std::cout << "R5_LEGACY042 case=migration-write-failure leaf=" << leafWriteFails <<
            " refusedStart=1 ownerStopWorks=1 recovered=1\n";
    }
}

#ifdef _WIN32
void r5Legacy042BootstrapNeverTreatsConfirmedStopAsAbsence()
{
    for (const bool leafWriteFails : {false, true}) {
        Fixture fixture(ProtectionMode::Strict);
        r5SeedLegacy042StoppedStartup(fixture);
        if (leafWriteFails)
            fixture.io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
        const auto authority = readWindowsBootstrapProtectionAuthority(fixture.store);
        expect(authority.authenticated() && authority.ownerStopRequested(),
            "R5 owning bootstrap lost confirmed legacy Stop before the coordinator could release");
        const auto plan = makeWindowsBootstrapProtectionRestorePlan(&*authority.state.record, false,
            authority.ownerStopRequested(), false, retainsReconnectProtection(*authority.state.record));
        expect(plan.stopConnection && plan.openGlobal && !plan.persistent && !plan.globalProtectionRequested &&
            fixture.native.beginProtectionCalls == 0 && fixture.native.arms == 0 && fixture.native.resumes == 0,
            "R5 legacy Stop bootstrap authorized active Strict/selective restoration");
        std::cout << "R5_LEGACY042 case=bootstrap leafWriteFails=" << leafWriteFails <<
            " stopConnection=" << plan.stopConnection << " openGlobal=" << plan.openGlobal << '\n';
    }
}

void r5Legacy042ObservationOnlySnapshotDoesNotMigrateOrGrantNoStop()
{
    Fixture fixture(ProtectionMode::Strict);
    r5SeedLegacy042StoppedStartup(fixture);
    const auto originalFiles = fixture.io.files;
    const auto originalLeaf = fixture.io.ownerStop;
    struct SnapshotSource {
        FakeIo& io;
        WindowsProtectionStateFileRead readOnlySnapshotProtected(const WindowsProtectionStateFile file,
            const std::size_t maximum) { return io.readProtected(file, maximum); }
        WindowsProtectionStateFileRead readOwnerStopProtected(const std::size_t maximum)
        { return io.readOwnerStopProtected(maximum); }
    } source{fixture.io};
    auto snapshotIo = std::make_shared<WindowsProtectionStateSnapshotIo<SnapshotSource>>(source);
    WindowsProtectionStateStore observer(snapshotIo);
    const auto authority = readWindowsBootstrapProtectionAuthority(observer, true);
    expect(authority.state.loaded() && !observer.hasRetainedJournalLease() &&
        (!authority.authenticated() || authority.ownerStopRequested()) &&
        authority.ownerStop.error != WindowsProtectionStateStoreError::NotFound &&
        fixture.io.files == originalFiles && fixture.io.ownerStop == originalLeaf &&
        fixture.io.writes.empty() && fixture.io.ownerStopWrites.load() == 0U,
        "R5 observation-only snapshot migrated legacy bytes or authenticated absence of the confirmed Stop");
    std::cout << "R5_LEGACY042 case=observation-only lease=" << observer.hasRetainedJournalLease() <<
        " authenticated=" << authority.authenticated() << " ownerStopError=" <<
        static_cast<unsigned>(authority.ownerStop.error) << " writes=0\n";
}
#endif

void r4LateUnboundStartupStopCannotRevokeFreshStart()
{
    bool allPreserved = true;
    for (const bool crossInstance : {false, true}) {
        for (const bool evictReleaseReceipt : {false, true}) {
            Fixture fixture;
            auto old = ownedRecord();
            old.generation = {.machineSessionId = session(80U), .value = 17U};
            old.generationFloor = 16U;
            expect(fixture.store.saveRecord(old, std::nullopt).saved(), "R4 unbound journal seed");
            fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Record)] = WindowsProtectionStateFileIoError::StorageFailure;
            expect(fixture.coordinator.initialize().error == ProtectionError::RecoveryRequired,
                "R4 unbound startup outage did not produce synthetic authority");
            const auto writer = std::make_shared<R3HeldNegativeWrite>();
            const auto releaseOnExit = std::shared_ptr<void>(nullptr, [writer](void*) { writer->unblock(); });
            fixture.io.onOwnerStopWrite = [writer](auto) {
                if (writer->attempts.fetch_add(1U) == 0U) { writer->entered.set_value(); writer->released.wait(); }
            };
            LocalAgentWireRequest stop;
            stop.command = LocalAgentCommand::ReleaseOwnedProtection;
            stop.context = context("r4-held-unbound-stop", "r4-held-unbound-stop");
            stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
            const auto beforeStop = std::chrono::steady_clock::now();
            const auto stopped = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
            const bool writerEntered = writer->entered.get_future().wait_for(1500ms) == std::future_status::ready;
            const auto stopMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - beforeStop).count();
            expect(writerEntered && ownerStopAccepted(stopped) && stopMs <= LocalAgentOwnerReleaseBudget.count(),
                "R4 unbound writer blocked Stop/opening");
            fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Record)] = WindowsProtectionStateFileIoError::None;
            (void)fixture.coordinator.tick();
            const auto released = fixture.store.load();
            expect(released.loaded() && released.record->phase == ProtectionPhase::IdleOpen && windowsProtectionOwnerStopRequested(*released.record),
                "R4 held unbound writer blocked healthy main binding/save");
            std::unique_ptr<WindowsProtectionCoordinator> successor;
            if (crossInstance) {
                successor = std::make_unique<WindowsProtectionCoordinator>(fixture.store, fixture.native,
                    WindowsProtectionCoordinatorConfig{.machineSessionId = session(90U), .defaultMode = ProtectionMode::Normal});
                expect(successor->initialize().record.phase == ProtectionPhase::IdleOpen, "R4 successor did not load main Stop");
            }
            auto& coordinator = successor ? *successor : fixture.coordinator;
            fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
            LocalAgentWireRequest start;
            start.command = LocalAgentCommand::ConnectSession;
            start.context = context("r4-start-after-unbound-binding", "r4-start-after-unbound-binding");
            start.sessionSelection = sessionSelection();
            const auto connected = coordinator.handle(actor(), start, coordinator.captureGeneration(), [] { return legacySession(); });
            expect(connected.session && connected.session->succeeded() && coordinator.snapshot().record.phase == ProtectionPhase::OnlineProtected,
                "R4 authenticated higher-floor Start rejected after main binding/save");
            if (evictReleaseReceipt) {
                for (unsigned index = 0U; index != 24U; ++index) {
                    LocalAgentWireRequest preference;
                    preference.command = LocalAgentCommand::SetProtectionMode;
                    preference.context = context("r4-fill-receipts-" + std::to_string(index), "r4-fill-receipts-" + std::to_string(index));
                    preference.protectionMutation = ProtectionMutation{.expected = coordinator.captureGeneration(), .mode = ProtectionMode::Normal};
                    const auto changed = coordinator.handle(actor(), preference, coordinator.captureGeneration(), [] { return legacySession(); });
                    expect(changed.protection && changed.protection->error == ProtectionError::None, "R4 receipt eviction preference failed");
                }
            }
            const auto accepted = fixture.store.load();
            expect(accepted.loaded() && accepted.record->phase == ProtectionPhase::OnlineProtected, "R4 fresh main authority missing");
            const bool releaseReceiptPresent = std::any_of(accepted.record->idempotencyReceipts.begin(),
                accepted.record->idempotencyReceipts.begin() + accepted.record->idempotencyReceiptCount, [](const auto& receipt) {
                    return receipt.command == ProtectionCommandKind::Release && !protectionReceiptIsExplicitOwnerStopMarker(receipt);
                });
            expect(releaseReceiptPresent != evictReleaseReceipt, "R4 fixture did not retain/evict original Release receipt");
            const auto writesBeforeUnblock = fixture.io.ownerStopWrites.load();
            writer->unblock();
            const auto finishedBy = std::chrono::steady_clock::now() + 1500ms;
            while (fixture.io.ownerStopWrites.load() <= writesBeforeUnblock && std::chrono::steady_clock::now() < finishedBy)
                std::this_thread::yield();
            const bool lateBytesLanded = fixture.io.ownerStopWrites.load() > writesBeforeUnblock;
            std::optional<std::vector<std::uint8_t>> leaf;
            { const std::lock_guard lock(fixture.io.ownerStopMutex); leaf = fixture.io.ownerStop; }
            Fixture crashed;
            crashed.io.files = fixture.io.files; crashed.io.ownerStop = leaf;
            const auto durableBeforeReload = crashed.store.load();
            const auto lateStop = crashed.store.loadOwnerStop();
            const auto reloaded = crashed.coordinator.initialize();
            const bool preserved = durableBeforeReload.loaded() &&
                digestJournalRecord(*durableBeforeReload.record) == digestJournalRecord(*accepted.record) &&
                lateStop.error == WindowsProtectionStateStoreError::NotFound && !lateStop.tombstone &&
                reloaded.error == ProtectionError::None && reloaded.record.phase == ProtectionPhase::DisconnectedProtected &&
                retainsReconnectProtection(reloaded.record) && !windowsProtectionOwnerStopRequested(reloaded.record);
            std::cout << "R4_UNBOUND crossInstance=" << crossInstance << " evicted=" << evictReleaseReceipt
                << " stopMs=" << stopMs << " lateBytesLanded=" << lateBytesLanded << " freshAuthorityPreserved=" << preserved
                << describeCoordinator(reloaded) << '\n';
            allPreserved = allPreserved && lateBytesLanded && preserved;
        }
    }
    expect(allPreserved, "R4 late unbound Stop leaf revoked or poisoned a later durable Start");
}

bool r4LeaveWriterStuckAtProcessExit{false};

void r4UncachedFloorOutageStopSurvivesCrashWithoutFreshStart()
{
    Fixture fixture;
    WindowsProtectionStateStore independentSeed(fixture.ioOwner);
    auto original = ownedRecord();
    original.generation = {.machineSessionId = session(80U), .value = 17U};
    original.generationFloor = 16U;
    expect(independentSeed.saveRecord(original, std::nullopt).saved() && !fixture.store.lastAuthenticatedFloor(),
        "R4 unknown-floor fixture accidentally cached the separately seeded journal");
    fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
    expect(fixture.coordinator.initialize().error == ProtectionError::RecoveryRequired && fixture.io.journalLeaseAcquired &&
        !fixture.store.lastAuthenticatedFloor(), "R4 unknown-floor startup did not retain a real writer lease without a floor");
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("r4-uncached-floor-stop", "r4-uncached-floor-stop");
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    const auto started = std::chrono::steady_clock::now();
    const auto stopped = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    const auto stopMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
    std::optional<std::vector<std::uint8_t>> physicalLeaf;
    { const std::lock_guard lock(fixture.io.ownerStopMutex); physicalLeaf = fixture.io.ownerStop; }
    expect(ownerStopAccepted(stopped) && physicalLeaf && fixture.io.ownerStopWrites.load() != 0U &&
        stopMs <= LocalAgentOwnerReleaseBudget.count(), "R4 uncached-floor Stop failed to publish actual leaf bytes and open bounded");
    Fixture crashed;
    crashed.io.files = fixture.io.files; crashed.io.ownerStop = physicalLeaf;
    crashed.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
        .preexistingGuard = true, .nativeOwnedGuard = true, .selectiveGuard = true};
    const auto durableBefore = crashed.store.load();
    const auto restored = crashed.coordinator.initialize();
    const bool keptReleased = durableBefore.loaded() && restored.record.phase == ProtectionPhase::IdleOpen &&
        windowsProtectionOwnerStopRequested(restored.record) && crashed.native.arms == 0 &&
        crashed.native.beginProtectionCalls == 0 && crashed.native.resumes == 0 &&
        !crashed.native.observation.nativeOwnedGuard && !crashed.native.observation.selectiveGuard;
    std::cout << "R4_UNKNOWN_FLOOR case=crash-no-new-Start stopMs=" << stopMs << " leafTag="
        << static_cast<unsigned>((*physicalLeaf)[8U]) << " keptReleased=" << keptReleased << describeCoordinator(restored) << '\n';
    expect(keptReleased, "R4 Stop with no cached floor revived old protection after a no-new-Start crash");
}

void r4UncachedFloorWriterFencesStartAcrossStoresUntilPublicationEnds()
{
    bool allPassed = true;
    for (const bool crossStore : {false, true}) {
        Fixture fixture;
        WindowsProtectionStateStore independentSeed(fixture.ioOwner);
        auto original = ownedRecord();
        original.generation = {.machineSessionId = session(80U), .value = 17U};
        original.generationFloor = 16U;
        expect(independentSeed.saveRecord(original, std::nullopt).saved() && !fixture.store.lastAuthenticatedFloor(),
            "R4 held unknown fixture accidentally inherited a floor cache");
        fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
        expect(fixture.coordinator.initialize().error == ProtectionError::RecoveryRequired && fixture.io.journalLeaseAcquired,
            "R4 held unknown fixture lacks initial unreadable floor/retained writer lease");
        const auto writer = std::make_shared<R3HeldNegativeWrite>();
        const auto releaseOnExit = std::shared_ptr<void>(nullptr, [writer](void*) { writer->unblock(); });
        fixture.io.onOwnerStopWrite = [writer](auto) {
            if (writer->attempts.fetch_add(1U) == 0U) { writer->entered.set_value(); writer->released.wait(); }
        };
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("r4-held-unknown-floor-stop", "r4-held-unknown-floor-stop");
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        const auto stopped = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(writer->entered.get_future().wait_for(1500ms) == std::future_status::ready && ownerStopAccepted(stopped),
            "R4 held unknown writer blocked Stop");
        fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::None;
        (void)fixture.coordinator.tick();
        const auto mainNegative = fixture.store.load();
        expect(mainNegative.loaded() && windowsProtectionOwnerStopRequested(*mainNegative.record) &&
            mainNegative.record->phase == ProtectionPhase::IdleOpen, "R4 unknown writer blocked healthy main binding/save");
        std::unique_ptr<WindowsProtectionStateStore> successorStore;
        std::unique_ptr<WindowsProtectionCoordinator> successor;
        if (crossStore) {
            successorStore = std::make_unique<WindowsProtectionStateStore>(fixture.ioOwner);
            successor = std::make_unique<WindowsProtectionCoordinator>(*successorStore, fixture.native,
                WindowsProtectionCoordinatorConfig{.machineSessionId = session(90U), .defaultMode = ProtectionMode::Normal});
            expect(successor->initialize().record.phase == ProtectionPhase::IdleOpen, "R4 other Store failed to load bound main Stop");
        }
        auto& coordinator = successor ? *successor : fixture.coordinator;
        fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
        LocalAgentWireRequest start;
        start.command = LocalAgentCommand::ConnectSession;
        start.context = context("r4-start-while-unknown-writer-held", "r4-start-while-unknown-writer-held");
        start.sessionSelection = sessionSelection();
        unsigned legacyCalls = 0U;
        const auto attempted = coordinator.handle(actor(), start, coordinator.captureGeneration(), [&] { ++legacyCalls; return legacySession(); });
        const bool refusedWhileHeld = attempted.session && !attempted.session->succeeded() && legacyCalls == 0U &&
            (attempted.session->sessionError == LocalAgentSessionError::CleanupFailure ||
                attempted.session->sessionError == LocalAgentSessionError::RecoveryRequired);
        const auto writesBeforeRelease = fixture.io.ownerStopWrites.load();
        writer->unblock();
        const auto finishedBy = std::chrono::steady_clock::now() + 1500ms;
        while (fixture.io.ownerStopWrites.load() <= writesBeforeRelease && std::chrono::steady_clock::now() < finishedBy)
            std::this_thread::yield();
        const bool bytesLanded = fixture.io.ownerStopWrites.load() > writesBeforeRelease;
        while (fixture.store.hasUnknownPublicationDebt() && std::chrono::steady_clock::now() < finishedBy)
            std::this_thread::yield();
        bool freshAccepted = attempted.session && attempted.session->succeeded();
        if (!freshAccepted) {
            for (unsigned retry = 0U; retry != 3U; ++retry) {
                fixture.retryNow += 1s;
                (void)coordinator.tick();
            }
            start.context = context("r4-start-after-unknown-writer-finished", "r4-start-after-unknown-writer-finished");
            const auto fresh = coordinator.handle(actor(), start, coordinator.captureGeneration(), [] { return legacySession(); });
            freshAccepted = fresh.session && fresh.session->succeeded();
        }
        const auto accepted = fixture.store.load();
        std::optional<std::vector<std::uint8_t>> leaf;
        { const std::lock_guard lock(fixture.io.ownerStopMutex); leaf = fixture.io.ownerStop; }
        Fixture crashed;
        crashed.io.files = fixture.io.files; crashed.io.ownerStop = leaf;
        const auto restored = crashed.coordinator.initialize();
        const bool freshPreserved = accepted.loaded() && accepted.record->phase == ProtectionPhase::OnlineProtected &&
            restored.error == ProtectionError::None && restored.record.phase == ProtectionPhase::DisconnectedProtected &&
            retainsReconnectProtection(restored.record) && !windowsProtectionOwnerStopRequested(restored.record);
        std::cout << "R4_UNKNOWN_FLOOR case=held-writer crossStore=" << crossStore << " refusedWhileHeld=" << refusedWhileHeld
            << " bytesLanded=" << bytesLanded << " freshAccepted=" << freshAccepted << " freshPreserved=" << freshPreserved
            << describeCoordinator(restored) << '\n';
        allPassed = allPassed && refusedWhileHeld && bytesLanded && freshAccepted && freshPreserved;
    }
    expect(allPassed, "R4 unscoped leased writer failed to fence Start across Store instances or lost the later fresh Start");
}

void r4FailedUncachedFloorLeafIsOneShotUntilExactMainBinding()
{
    Fixture fixture;
    WindowsProtectionStateStore independentSeed(fixture.ioOwner);
    expect(independentSeed.saveRecord(ownedRecord(), std::nullopt).saved() && !fixture.store.lastAuthenticatedFloor(),
        "R4 failed leased leaf fixture inherited a floor cache");
    fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
    expect(fixture.coordinator.initialize().error == ProtectionError::RecoveryRequired,
        "R4 failed leased leaf fixture startup");
    const auto unboundAttempts = std::make_shared<std::atomic<unsigned>>(0U);
    fixture.io.onOwnerStopWrite = [unboundAttempts](const auto bytes) {
        if (bytes.size() > 8U && bytes[8U] == 7U) unboundAttempts->fetch_add(1U);
    };
    fixture.io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("r4-failed-leased-leaf", "r4-failed-leased-leaf");
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    const auto stopped = fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(ownerStopAccepted(stopped) && unboundAttempts->load() == 1U && !fixture.store.hasUnknownPublicationDebt(),
        "R4 failed first leased attempt did not open or release admission debt");
    for (unsigned retry = 0U; retry != 3U; ++retry) (void)fixture.coordinator.tick();
    expect(unboundAttempts->load() == 1U, "R4 synchronous retry repeated an unbound leased write without its original task fence");
    fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::None;
    fixture.io.ownerStopWriteError = WindowsProtectionStateFileIoError::None;
    for (unsigned retry = 0U; retry != 3U; ++retry) {
        fixture.retryNow += 1s;
        (void)fixture.coordinator.tick();
    }
    const auto durable = fixture.store.load();
    expect(durable.loaded() && durable.record->phase == ProtectionPhase::IdleOpen &&
        windowsProtectionOwnerStopRequested(*durable.record) && unboundAttempts->load() == 1U,
        "R4 failed leased leaf did not recover through exact healthy main binding");
    fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
    LocalAgentWireRequest start;
    start.command = LocalAgentCommand::ConnectSession;
    start.context = context("r4-start-after-failed-leased-main-recovery", "r4-start-after-failed-leased-main-recovery");
    start.sessionSelection = sessionSelection();
    const auto connected = fixture.coordinator.handle(actor(), start, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(connected.session && connected.session->succeeded(), "R4 exact main recovery failed to admit a fresh Start");
    std::cout << "R4_UNKNOWN_FLOOR case=failed-one-shot unboundAttempts=" << unboundAttempts->load() << " freshAccepted=1\n";
}

void r4NeverFinishingWriterDoesNotHoldServiceStoppedOrLaterStop()
{
    auto fixture = std::make_unique<Fixture>();
    expect(fixture->coordinator.initialize().error == ProtectionError::None, "R4 shutdown init");
    startFreshLiveNormal(*fixture);
    const auto writer = std::make_shared<R3HeldNegativeWrite>();
    const auto releaseOnExit = std::shared_ptr<void>(nullptr, [writer, forever = r4LeaveWriterStuckAtProcessExit](void*) {
        if (!forever) writer->unblock();
    });
    fixture->io.onOwnerStopWrite = [writer](auto) {
        if (writer->attempts.fetch_add(1U) == 0U) { writer->entered.set_value(); writer->released.wait(); }
    };
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("r4-never-finishing-stop", "r4-never-finishing-stop");
    stop.protectionMutation = ProtectionMutation{.expected = fixture->coordinator.captureGeneration()};
    const auto stopped = fixture->coordinator.handle(actor(), stop, fixture->coordinator.captureGeneration(), [] { return legacySession(); });
    expect(writer->entered.get_future().wait_for(1500ms) == std::future_status::ready && ownerStopAccepted(stopped),
        "R4 never-finishing writer blocked first Stop");
    Fixture later;
    expect(later.coordinator.initialize().error == ProtectionError::None, "R4 later coordinator init");
    startFreshLiveNormal(later);
    stop.context = context("r4-later-stop-with-worker-stuck", "r4-later-stop-with-worker-stuck");
    stop.protectionMutation = ProtectionMutation{.expected = later.coordinator.captureGeneration()};
    const auto laterStarted = std::chrono::steady_clock::now();
    const auto laterResponse = later.coordinator.handle(actor(), stop, later.coordinator.captureGeneration(), [] { return legacySession(); });
    const auto laterStopMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - laterStarted).count();
    std::atomic<bool> publishedStopped{false};
    const auto shutdownStarted = std::chrono::steady_clock::now();
    auto shutdown = std::async(std::launch::async, [owned = std::move(fixture), &publishedStopped]() mutable {
        WindowsAgentServiceCompletion complete([&] { publishedStopped.store(true); });
        owned.reset();
    });
    const bool finite = shutdown.wait_for(2100ms) == std::future_status::ready;
    const bool stoppedBeforeWriterFinished = publishedStopped.load();
    const auto shutdownMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - shutdownStarted).count();
    // The fixture releases the inert writer only after observing the deadline.
    if (!r4LeaveWriterStuckAtProcessExit || !finite) writer->unblock();
    shutdown.get();
    std::cout << "R4_SHUTDOWN stoppedBeforeWriterFinished=" << stoppedBeforeWriterFinished << " shutdownMs=" << shutdownMs
        << " laterStopMs=" << laterStopMs << " writerReleased=" << writer->didRelease.load() << '\n';
    expect(finite && stoppedBeforeWriterFinished && shutdownMs <= 2100 && ownerStopAccepted(laterResponse) &&
        laterStopMs <= LocalAgentOwnerReleaseBudget.count() && !later.native.observation.nativeOwnedGuard,
        "R4 stuck writer held coordinator/service STOPPED or later Stop beyond bound");
}

void r4RetryWriterCannotHoldTimerJoinOrServiceStopped()
{
    auto fixture = std::make_unique<Fixture>();
    expect(fixture->coordinator.initialize().error == ProtectionError::None, "R4 retry writer init");
    startFreshLiveNormal(*fixture);
    const auto writer = std::make_shared<R3HeldNegativeWrite>();
    fixture->io.onOwnerStopWrite = [writer](auto) {
        if (writer->attempts.fetch_add(1U) == 1U) { writer->entered.set_value(); writer->released.wait(); }
    };
    fixture->io.ownerStopWriteFaults = 1U;
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("r4-first-leaf-fails-before-held-retry", "r4-first-leaf-fails-before-held-retry");
    stop.protectionMutation = ProtectionMutation{.expected = fixture->coordinator.captureGeneration()};
    const auto first = fixture->coordinator.handle(actor(), stop, fixture->coordinator.captureGeneration(), [] { return legacySession(); });
    // Stop may reply before its independent writer runs. Observe the injected
    // fault before asking the timer to exercise a second, blocked write.
    const auto firstWriteDeadline = std::chrono::steady_clock::now() + 1500ms;
    while (fixture->io.ownerStopWrites.load() == 0U && std::chrono::steady_clock::now() < firstWriteDeadline)
        std::this_thread::sleep_for(1ms);
    {
        const std::lock_guard lock(fixture->io.ownerStopMutex);
        expect(ownerStopAccepted(first) && writer->attempts.load() == 1U && fixture->io.ownerStopWriteFaultHits == 1U,
            "R4 retry setup did not fail exactly the first leaf");
    }
    fixture->io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Record)] = WindowsProtectionStateFileIoError::StorageFailure;
    auto* timerOwner = fixture.get();
    const auto tickStarted = std::chrono::steady_clock::now();
    auto ticking = std::async(std::launch::async, [timerOwner, writer, tickStarted] {
        do {
            (void)timerOwner->coordinator.tick();
        } while (writer->attempts.load() < 2U && std::chrono::steady_clock::now() < tickStarted + 600ms);
    });
    const auto releaseOnExit = std::shared_ptr<void>(nullptr, [writer](void*) { writer->unblock(); });
    const bool entered = writer->entered.get_future().wait_for(1500ms) == std::future_status::ready;
    const bool tickReturnedBounded = ticking.wait_until(tickStarted + 600ms) == std::future_status::ready;
    bool repeatedRetriesBounded = false;
    if (tickReturnedBounded) {
        const auto repeatStarted = std::chrono::steady_clock::now();
        for (unsigned retry = 0U; retry != 10U; ++retry) (void)fixture->coordinator.tick();
        repeatedRetriesBounded = std::chrono::steady_clock::now() - repeatStarted <= 200ms;
    }
    Fixture later;
    expect(later.coordinator.initialize().error == ProtectionError::None, "R4 later Stop during retry init");
    startFreshLiveNormal(later);
    stop.context = context("r4-later-stop-during-held-retry", "r4-later-stop-during-held-retry");
    stop.protectionMutation = ProtectionMutation{.expected = later.coordinator.captureGeneration()};
    const auto laterStarted = std::chrono::steady_clock::now();
    const auto laterStopped = later.coordinator.handle(actor(), stop, later.coordinator.captureGeneration(), [] { return legacySession(); });
    const auto laterMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - laterStarted).count();
    std::atomic<bool> publishedStopped{false};
    const auto shutdownStarted = std::chrono::steady_clock::now();
    auto shuttingDown = std::async(std::launch::async,
        [owned = std::move(fixture), timer = std::move(ticking), &publishedStopped]() mutable {
            WindowsAgentServiceCompletion complete([&] { publishedStopped.store(true); });
            timer.get(); // The real service joins its protection timer first.
            owned.reset();
        });
    const bool finite = shuttingDown.wait_for(2100ms) == std::future_status::ready;
    const bool stoppedBeforeWriterFinished = publishedStopped.load();
    const auto shutdownMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - shutdownStarted).count();
    writer->unblock();
    shuttingDown.get();
    std::cout << "R4_RETRY_SHUTDOWN entered=" << entered << " tickReturnedBounded=" << tickReturnedBounded
        << " repeatedRetriesBounded=" << repeatedRetriesBounded
        << " stoppedBeforeWriterFinished=" << stoppedBeforeWriterFinished << " shutdownMs=" << shutdownMs
        << " laterStopMs=" << laterMs << '\n';
    expect(entered && tickReturnedBounded && repeatedRetriesBounded && finite && stoppedBeforeWriterFinished && shutdownMs <= 2100 &&
        ownerStopAccepted(laterStopped) && laterMs <= LocalAgentOwnerReleaseBudget.count(),
        "R4 independent retry writer held protection timer join/service STOPPED or later Stop beyond bound");
}

void r4BorrowedStoreRefusesUnsafeAsyncLifetimeWithExplicitDebt()
{
    FakeIo io;
    WindowsProtectionStateStore store(io);
    FakeNative native;
    WindowsProtectionCoordinator coordinator(store, native, {
        .machineSessionId = session(40U), .defaultMode = ProtectionMode::Normal,
        .emergencyReleaseOwnedPolicy = [&] {
            native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
            return true;
        }});
    expect(coordinator.initialize().error == ProtectionError::None, "R4 borrowed init");
    native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
    LocalAgentWireRequest start;
    start.command = LocalAgentCommand::ConnectSession;
    start.context = context("r4-borrowed-start", "r4-borrowed-start");
    start.sessionSelection = sessionSelection();
    const auto connected = coordinator.handle(actor(), start, coordinator.captureGeneration(), [] { return legacySession(); });
    expect(connected.session && connected.session->succeeded(), "R4 borrowed Start");
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("r4-borrowed-stop", "r4-borrowed-stop");
    stop.protectionMutation = ProtectionMutation{.expected = coordinator.captureGeneration()};
    const auto writesBefore = io.ownerStopWrites.load();
    const auto started = std::chrono::steady_clock::now();
    const auto stopped = coordinator.handle(actor(), stop, coordinator.captureGeneration(), [] { return legacySession(); });
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started);
    expect(stopped.protection && stopped.protection->error == ProtectionError::DurableWriteRequired &&
        stopped.protection->observed == ProtectionObservation::Open && io.ownerStopWrites.load() == writesBefore &&
        elapsed <= WindowsProtectionNegativePublicationBudget && !store.sharedPublicationStore(),
        "R4 borrowed Store queued unsafe work or concealed negative-publication debt");
}

void r3ImmediateFailedWriteStillPrecedesBoundedStopOpening()
{
    Fixture fixture(ProtectionMode::Normal);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "R3 immediate failed Stop init");
    startFreshLiveNormal(fixture);
    const auto attempts = std::make_shared<std::atomic<unsigned>>(0U);
    fixture.io.onOwnerStopWrite = [attempts](auto) { attempts->fetch_add(1U); };
    fixture.io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
    std::optional<std::chrono::steady_clock::time_point> openedAt;
    unsigned attemptsAtOpening = 0U;
    fixture.emergencyReleaseOwnedPolicy = [&] {
        attemptsAtOpening = attempts->load();
        openedAt = std::chrono::steady_clock::now();
        fixture.native.observation = {.state = WindowsProtectionObservedState::CleanOpen};
        return true;
    };
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("r3-immediate-failed-stop", "r3-immediate-failed-stop");
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    const auto started = std::chrono::steady_clock::now();
    const auto response = r3StopThroughProductionWire(fixture, stop);
    const auto replyMs = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
    const auto openingMs = openedAt ? std::chrono::duration_cast<std::chrono::milliseconds>(*openedAt - started).count() : -1;
    std::cout << "R3_STOP_TIMING transport=production-wire-in-process case=immediate-failure openingMs=" << openingMs << " replyMs=" << replyMs
        << " attemptsAtOpening=" << attemptsAtOpening << '\n';
    expect(ownerStopAccepted(response) && openedAt && attemptsAtOpening == 1U && attempts->load() == 1U &&
        openingMs <= 400 && replyMs <= LocalAgentOwnerReleaseBudget.count(),
        "R3 immediate failed first write did not precede bounded opening or post-opening retry delayed reply");
}

void r3ConcurrentTickRespectsTerminalFirstWrite(const bool busyMutex)
{
    Fixture fixture(ProtectionMode::Normal);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "R3 concurrent terminal init");
    startFreshLiveNormal(fixture);
    fixture.atomicOnlyInterruption = true;
    fixture.native.readiness = {};
    (void)fixture.coordinator.observeConnection();
    fixture.native.observation = {.state = WindowsProtectionObservedState::OwnedGuarded,
        .preexistingGuard = true, .nativeOwnedGuard = true, .selectiveGuard = true};
    const auto writer = std::make_shared<R3HeldNegativeWrite>();
    const auto releaseOnExit = std::shared_ptr<void>(nullptr, [writer](void*) { writer->unblock(); });
    fixture.io.onOwnerStopWrite = [writer](auto) {
        if (writer->attempts.fetch_add(1U) == 0U) { writer->entered.set_value(); writer->released.wait(); }
    };
    std::atomic<unsigned> openings{0U};
    std::atomic<bool> openedWithoutConfirmedNegative{false};
    fixture.emergencyReleaseOwnedPolicy = [&] {
        const std::lock_guard lock(fixture.io.ownerStopMutex);
        if (!fixture.io.ownerStop) openedWithoutConfirmedNegative.store(true);
        openings.fetch_add(1U);
        return true;
    };
    std::promise<void> mutexEntered, retireMutex;
    const auto mutexRetired = retireMutex.get_future().share();
    std::future<void> holdingMutex;
    bool mutexHeld = !busyMutex;
    if (busyMutex) {
        holdingMutex = std::async(std::launch::async, [&] {
            fixture.coordinator.runSerializedNative([&] { mutexEntered.set_value(); mutexRetired.wait(); });
        });
        mutexHeld = mutexEntered.get_future().wait_for(1500ms) == std::future_status::ready;
    }
    fixture.retryNow += 45s; fixture.native.now.bootElapsedMs += 45'000U;
    const auto started = std::chrono::steady_clock::now();
    auto firstTick = std::async(std::launch::async, [&] { return fixture.coordinator.tick(); });
    const bool entered = writer->entered.get_future().wait_for(1500ms) == std::future_status::ready;
    // The first emergency tick remains inside its certificate wait. Retire
    // the separate machine operation now so the concurrent timer can enter
    // the ordinary terminal path while that same write is still in flight.
    if (busyMutex) { retireMutex.set_value(); holdingMutex.get(); }
    std::promise<void> concurrentStarted;
    auto concurrentTick = std::async(std::launch::async, [&] {
        concurrentStarted.set_value();
        return fixture.coordinator.tick();
    });
    const bool concurrentRan = concurrentStarted.get_future().wait_for(100ms) == std::future_status::ready;
    // Keep the first write in flight for 100ms, strictly inside the 350ms
    // first-publication wait. A pending RAM certificate is not permission for
    // this second timer to open while the first publication can still succeed.
    (void)concurrentTick.wait_for(100ms);
    const bool observedBeforeBound = std::chrono::steady_clock::now() - started < 350ms;
    const bool openedBeforeConfirmation = openings.load() != 0U;
    writer->unblock();
    const auto first = firstTick.get();
    const auto concurrent = concurrentTick.get();
    std::cout << "R3_TERMINAL_CONCURRENT busyMutex=" << busyMutex << " concurrentRan=" << concurrentRan
        << " observedBeforeBound=" << observedBeforeBound << " openedBeforeConfirmation=" << openedBeforeConfirmation
        << " openedWithoutConfirmedNegative=" << openedWithoutConfirmedNegative.load() << '\n';
    expect(mutexHeld && entered && concurrentRan && observedBeforeBound && !openedBeforeConfirmation &&
        !openedWithoutConfirmedNegative.load() && openings.load() != 0U,
        "R3 concurrent tick opened terminal Normal before its bounded first publication completed");
    (void)first; (void)concurrent;
}

void r3ConcurrentOrdinaryTerminalTickCannotBypassFirstWrite()
{ r3ConcurrentTickRespectsTerminalFirstWrite(false); }

void r3ConcurrentEmergencyTerminalTickCannotBypassFirstWrite()
{ r3ConcurrentTickRespectsTerminalFirstWrite(true); }

void automaticAgentRestartRestoresOnceAndPublishesOnlineInEveryMode()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        Fixture fixture(mode);
        seed(fixture, ownedRecord(mode));
        const auto initialized = fixture.coordinator.initialize();
        expect(initialized.error == ProtectionError::None, "restart initialization" + describeCoordinator(initialized));
        const auto expected = fixture.coordinator.captureGeneration();
        const auto restored = fixture.coordinator.restoreConnectionAfterUnexpectedRestart(expected);
        expect(restored.error == ProtectionError::None && fixture.native.resumes == 1 &&
            restored.record.phase == ProtectionPhase::ConnectingProtected &&
            protectionHasAutomaticRestoreAttempt(restored.record), "restart did not resume exactly once" + describeCoordinator(restored));
        const auto durable = fixture.store.load();
        expect(durable.loaded() && protectionHasAutomaticRestoreAttempt(*durable.record), "restore attempt was not durable");
        (void)fixture.coordinator.restoreConnectionAfterUnexpectedRestart(fixture.coordinator.captureGeneration());
        expect(fixture.native.resumes == 1, "same process repeated restart restore");
        fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
            .peerRxObserved = true, .peerRxRequired = true};
        const auto online = fixture.coordinator.observeConnection();
        expect(online.error == ProtectionError::None && online.record.phase == ProtectionPhase::OnlineProtected &&
            !protectionHasAutomaticRestoreAttempt(online.record), "fresh readiness did not expose restored Online" + describeCoordinator(online));
        // A later actual crash of a successfully restored episode may restore.
        Fixture next(mode); next.io.files = fixture.io.files;
        expect(next.coordinator.initialize().error == ProtectionError::None, "next crash initialization");
        const auto again = next.coordinator.restoreConnectionAfterUnexpectedRestart(next.coordinator.captureGeneration());
        expect(again.error == ProtectionError::None && next.native.resumes == 1, "positive Online did not permit next real crash restore" + describeCoordinator(again));
    }
}

void repeatedRetiredOutagesRetainHeadlessBackoff()
{
    Fixture fixture(ProtectionMode::Strict);
    seed(fixture, ownedRecord(ProtectionMode::Strict));
    (void)fixture.coordinator.initialize();
    expect(fixture.coordinator.retryStartupConnectionRestore().error == ProtectionError::None && fixture.native.resumes == 1,
        "backoff fixture did not restore its saved request");
    const auto online = [&] {
        fixture.native.payloadRetired = false;
        fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true};
        expect(fixture.coordinator.observeConnection().record.phase == ProtectionPhase::OnlineProtected,
            "backoff fixture could not publish Online");
    };
    const auto outage = [&] {
        fixture.native.payloadRetired = true;
        fixture.native.readiness = {};
        expect(fixture.coordinator.observeConnection().record.phase == ProtectionPhase::ConnectingProtected,
            "backoff fixture could not publish a retired outage");
        (void)fixture.coordinator.retryStartupConnectionRestore();
    };

    online();
    outage();
    expect(fixture.native.resumes == 2, "the first retired outage did not try immediate recovery");
    online();
    fixture.retryNow += 31s;
    outage();
    expect(fixture.native.resumes == 2, "a newly Online replacement cleared the repeat-outage backoff");
    fixture.retryNow += 3s;
    (void)fixture.coordinator.retryStartupConnectionRestore();
    expect(fixture.native.resumes == 3, "repeat-outage backoff did not allow the bounded retry");
    online();
    fixture.retryNow += 31s;
    outage();
    fixture.retryNow += 3s;
    (void)fixture.coordinator.retryStartupConnectionRestore();
    expect(fixture.native.resumes == 3, "repeat-outage backoff did not grow");
    fixture.retryNow += 3s;
    (void)fixture.coordinator.retryStartupConnectionRestore();
    expect(fixture.native.resumes == 4, "grown backoff did not allow the bounded retry");
    online();
    fixture.retryNow += 6min;
    outage();
    expect(fixture.native.resumes == 5, "an old outage delayed first recovery after a stable interval");
}

JournalRecord selectorlessStartupHistory()
{
    auto record = ownedRecord(ProtectionMode::NoBlocking, ProtectionPhase::IdleOpen);
    record.generation = generation(417U);
    record.generationFloor = 416U;
    record.resumeSelection.reset();
    record.lastError = ProtectionError::RecoveryRequired;
    for (const auto& receipt : {
        IdempotencyReceipt{.idempotency = {.keyDigest = digest(81U), .requestDigest = digest(91U)},
            .generation = generation(406U), .command = ProtectionCommandKind::Release,
            .deadlineElapsedMs = ExplicitOwnerStopDeadline, .completed = true},
        IdempotencyReceipt{.idempotency = {.keyDigest = digest(82U), .requestDigest = digest(92U)},
            .generation = generation(415U), .command = ProtectionCommandKind::StartupObserved,
            .deadlineElapsedMs = AutomaticRestoreAttemptDeadline, .completed = true},
        IdempotencyReceipt{.idempotency = {.keyDigest = digest(83U), .requestDigest = digest(93U)},
            .generation = generation(416U), .command = ProtectionCommandKind::StartupObserved,
            .deadlineElapsedMs = OrderlyServiceStopDeadline, .completed = true}})
        expect(retainProtectionReceipt(record, receipt), "could not seed historical receipt");
    return record;
}

void selectorlessStartupHistorySettlesAndAdmitsConnect()
{
    Fixture fixture(ProtectionMode::NoBlocking);
    const auto history = selectorlessStartupHistory();
    seed(fixture, history);
    fixture.native.now = clock(4'000U, 2U);
    fixture.native.cleanHandoffProof = true;
    (void)fixture.coordinator.initialize();
    (void)fixture.coordinator.tick();
    const auto settled = fixture.coordinator.retryStartupConnectionRestore();
    expect(settled.error == ProtectionError::None && !settled.automaticRestoreAdmissionPending &&
        settled.automaticRestoreDecision == static_cast<std::uint64_t>(WindowsProtectionAutomaticRestoreDecision::RetiredStale) &&
        settled.record.phase == ProtectionPhase::IdleOpen && settled.record.mode == ProtectionMode::NoBlocking &&
        settled.record.generation.value > history.generation.value && !settled.record.resumeSelection &&
        settled.record.lastError == ProtectionError::None && settled.record.clockAnchor == fixture.native.now &&
        lastExplicitOwnerStopGeneration(settled.record) == generation(406U) && fixture.native.resumes == 0U,
        "selectorless boot history did not retire to clean idle" + describeCoordinator(settled));
    expect(protectionHasAutomaticRestoreAttempt(settled.record) && protectionHasOrderlyServiceStop(settled.record),
        "startup retirement deleted historical receipts");
    const auto writes = fixture.io.writes.size();
    fixture.retryNow += 1min;
    expect(!fixture.coordinator.retryStartupConnectionRestore().automaticRestoreAdmissionPending &&
        fixture.io.writes.size() == writes && fixture.native.resumes == 0U, "settled history ran another restore");

    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::ConnectSession;
    request.context = context("87000000-0000-4000-8000-000000000009", "r9-clean-idle-connect");
    request.sessionSelection = sessionSelection();
    const auto captured = fixture.coordinator.captureGeneration();
    request.connectAuthority = captured;
    unsigned connects = 0U;
    const auto connected = fixture.coordinator.handle(actor(), request, captured, [&] { ++connects; return legacySession(); });
    expect(connected.session && connected.session->succeeded() && connects == 1U &&
        fixture.coordinator.snapshot().record.resumeSelection &&
        lastExplicitOwnerStopGeneration(fixture.coordinator.snapshot().record) == generation(406U),
        "authenticated Connect after old Stop did not supersede retired history");
}

void selectorlessStartupHistoryDoesNotReattachIntent()
{
    const auto history = selectorlessStartupHistory();
    expect(!retainsReconnectProtection(history), "historical receipts acquired a selectorless connection request");
    Fixture fixture(ProtectionMode::NoBlocking);
    seed(fixture, history);
    fixture.native.cleanHandoffProof = true;
    (void)fixture.coordinator.initialize();
    (void)fixture.coordinator.tick();
    LocalAgentWireRequest reattach;
    reattach.command = LocalAgentCommand::ReattachProtectionOwner;
    reattach.context = context("r9-selectorless-reattach", "r9-selectorless-reattach-key");
    const auto captured = fixture.coordinator.captureGeneration();
    reattach.protectionMutation = ProtectionMutation{.expected = captured};
    const auto rebound = fixture.coordinator.handle(actor(31U, 10U, 21U), reattach, captured, [] { return legacySession(); });
    const auto record = fixture.coordinator.snapshot().record;
    expect(rebound.protection && rebound.protection->error == ProtectionError::None &&
        record.generation.value > captured.value && !retainsReconnectProtection(record) && !record.resumeSelection &&
        lastExplicitOwnerStopGeneration(record) == generation(406U), "metadata Reattach revived or replaced old history");
    const auto settled = fixture.coordinator.retryStartupConnectionRestore();
    expect(settled.automaticRestoreDecision ==
        static_cast<std::uint64_t>(WindowsProtectionAutomaticRestoreDecision::RetiredStale) &&
        settled.record.generation.value > record.generation.value && !settled.automaticRestoreAdmissionPending,
        "metadata Reattach prevented startup from retiring the stale history");
}

void bootRestoreUsesSuccessorAndOnlyRetriesNetwork()
{
    Fixture before(ProtectionMode::NoBlocking);
    auto old = ownedRecord(ProtectionMode::NoBlocking, ProtectionPhase::IdleOpen);
    old.resumeSelection.reset();
    seed(before, old);
    expect(before.coordinator.initialize().error == ProtectionError::None, "initial selection authority");
    before.native.selectionContinuity = digest(81U);
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::ConnectSession;
    request.context = context("87000000-0000-4000-8000-000000000017", "r9-connect-before-stage-update");
    request.sessionSelection = sessionSelection();
    const auto captured = before.coordinator.captureGeneration();
    request.connectAuthority = captured;
    const auto connected = before.coordinator.handle(actor(), request, captured, [] { return legacySession(); });
    expect(connected.session && connected.session->succeeded(), "could not capture the original Connect");

    for (const bool removed : {true, false}) {
        Fixture boot(ProtectionMode::NoBlocking);
        boot.io.files = before.io.files;
        boot.native.now = clock(4'000U, 2U);
        boot.native.now.wallUnixSeconds = before.native.now.wallUnixSeconds + 60U;
        boot.native.proof = selectionProof();
        boot.native.proof->stagedSelectionDigest = digest(88U);
        boot.native.selectionContinuity = digest(82U);
        boot.native.onSuccessorProof = [&](const std::optional<Digest32>& continuity) {
            expect(continuity == before.native.selectionContinuity, "boot lost the signed candidate identity receipt");
            if (removed) return WindowsProtectionSelectionProofResult{.startupProofPermanentFailure = true};
            return WindowsProtectionSelectionProofResult{
                .proof = boot.native.proof, .originalSignedProfile = true, .startupSuccessor = true};
        };
        (void)boot.coordinator.initialize();
        boot.native.resumeError = ProtectionError::Unavailable;
        const auto first = boot.coordinator.retryStartupConnectionRestore();
        if (removed) {
            expect(first.automaticRestoreDecision ==
                static_cast<std::uint64_t>(WindowsProtectionAutomaticRestoreDecision::RetiredUnusable) &&
                first.record.phase == ProtectionPhase::IdleOpen && !first.record.resumeSelection &&
                !first.automaticRestoreAdmissionPending && boot.native.resumes == 0,
                "removed candidate did not retire" + describeCoordinator(first));
            const auto writes = boot.io.writes.size();
            boot.retryNow += 1min;
            expect(!boot.coordinator.retryStartupConnectionRestore().automaticRestoreAdmissionPending &&
                boot.io.writes.size() == writes && boot.native.resumes == 0, "removed candidate retried");
            continue;
        }
        expect(first.automaticRestoreAdmissionPending && boot.native.resumes == 1 &&
            first.record.resumeSelection == boot.native.proof, "network outage lost the successor" + describeCoordinator(first) +
            " decision=" + std::to_string(first.automaticRestoreDecision) +
            " reason=" + std::to_string(first.automaticRestoreSubreason));
        boot.native.resumeError = ProtectionError::None;
        (void)boot.coordinator.retryStartupConnectionRestore();
        expect(boot.native.resumes == 1, "network retry ignored backoff");
        boot.retryNow += 3s;
        boot.native.now.bootElapsedMs += 3'000U;
        const auto restored = boot.coordinator.retryStartupConnectionRestore();
        expect(restored.error == ProtectionError::None && boot.native.resumes == 2 &&
            boot.native.lastResume == boot.native.proof, "network recovery did not restore the successor");
        boot.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true};
        expect(boot.coordinator.observeConnection().record.phase == ProtectionPhase::OnlineProtected,
            "successor did not reach Online");
        (void)boot.coordinator.retryStartupConnectionRestore();
        expect(boot.native.resumes == 2, "successor restored more than once after network recovery");
    }
}

void bootRestorePreservesTheExactRequestAndOwnerStop()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        Fixture before(mode);
        seed(before, ownedRecord(mode));
        const auto interrupted = before.coordinator.initialize();
        expect(retainsReconnectProtection(interrupted.record), "power-loss fixture must retain intent before reboot");

        Fixture boot(mode);
        boot.io.files = before.io.files;
        boot.native.now = clock(4'000U, 2U);
        boot.native.now.wallUnixSeconds = before.native.now.wallUnixSeconds + 60U;
        const auto initial = boot.coordinator.initialize();
        (void)boot.coordinator.tick();
        boot.native.resumeError = ProtectionError::Unavailable;
        const auto offline = boot.coordinator.retryStartupConnectionRestore();
        expect(offline.automaticRestoreAdmissionPending && boot.native.resumes == 1,
            "new boot did not try the exact saved selection with network unavailable, decision=" +
            std::to_string(offline.automaticRestoreDecision) + ", initial=" + describeCoordinator(initial) +
            describeCoordinator(offline));
        expect(mode != ProtectionMode::NoBlocking || boot.native.arms == 0,
            "boot recovery armed a global block with blocking disabled");
        LocalAgentWireRequest status;
        status.command = LocalAgentCommand::SessionStatus;
        status.context = context("88000000-0000-4000-8000-000000000001", "");
        const auto disconnected = [&status] {
            return LocalAgentWireResponse{.requestId = status.context.requestId,
                .session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Disconnected}};
        };
        const auto ownPending = boot.coordinator.handle(actor(), status, boot.coordinator.captureGeneration(), disconnected);
        const auto foreignPending = boot.coordinator.handle(actor(31U, 11U), status, boot.coordinator.captureGeneration(), disconnected);
        const auto pendingWire = decodeLocalAgentResponse(encodeLocalAgentResponse(ownPending));
        expect(pendingWire.decoded() && pendingWire.value->session &&
            pendingWire.value->session->adapterErrorCode == "service_reconnect_pending" &&
            (!foreignPending.session || foreignPending.session->adapterErrorCode != "service_reconnect_pending"),
            "owner could not stop a pending service reconnect or the signal leaked to another principal");
        boot.native.resumeError = ProtectionError::None;
        boot.retryNow += 3s;
        boot.native.now.bootElapsedMs += 3'000U;
        const auto reconnecting = boot.coordinator.retryStartupConnectionRestore();
        expect(reconnecting.error == ProtectionError::None && boot.native.resumes == 2 &&
            boot.native.lastResume == interrupted.record.resumeSelection && reconnecting.record.owner == interrupted.record.owner &&
            reconnecting.record.generation.machineSessionId == interrupted.record.generation.machineSessionId,
            "late network did not recover the captured owner and exact selection" + describeCoordinator(reconnecting));
        boot.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true};
        expect(boot.coordinator.observeConnection().record.phase == ProtectionPhase::OnlineProtected,
            "boot restore never reached Online");
        boot.native.readiness = {};
        expect(boot.coordinator.observeConnection().record.phase == ProtectionPhase::ConnectingProtected,
            "unready health sample was not reflected in the service snapshot");
        (void)boot.coordinator.retryStartupConnectionRestore();
        expect(boot.native.resumes == 2, "unready cached health retired a still-owned native payload");
        boot.native.payloadRetired = true;
        const auto resumed = boot.coordinator.retryStartupConnectionRestore();
        expect(boot.native.resumes == 3 && resumed.record.phase == ProtectionPhase::ConnectingProtected,
            "sleep/network outage did not schedule a new service connection" + describeCoordinator(resumed));
        boot.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true};
        expect(boot.coordinator.observeConnection().record.phase == ProtectionPhase::OnlineProtected,
            "sleep/network outage did not restore Online");

        const auto generation = boot.coordinator.captureGeneration();
        LocalAgentWireRequest stop;
        stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("boot-resume-owner-stop", "boot-resume-owner-stop-key");
        stop.protectionMutation = ProtectionMutation{.expected = generation};
        expect(ownerStopAccepted(boot.coordinator.handle(actor(), stop, generation, [] { return legacySession(); })),
            "owner Stop after reboot was refused");
        boot.retryNow += 1min;
        (void)boot.coordinator.tick();
        const auto stoppedJournal = boot.store.loadReadOnly();
        const auto stopLeaf = boot.store.loadOwnerStop();
        expect(stoppedJournal.loaded() && (windowsProtectionOwnerStopRequested(*stoppedJournal.record) ||
            (stopLeaf.tombstone && stopLeaf.tombstone->matches(*stoppedJournal.record))),
            "owner Stop was not durable before the simulated reboot");
        Fixture next(mode);
        next.io.files = boot.io.files;
        {
            const std::lock_guard lock(boot.io.ownerStopMutex);
            next.io.ownerStop = boot.io.ownerStop;
        }
        next.native.now = clock(3'000U, 3U);
        next.native.now.wallUnixSeconds = boot.native.now.wallUnixSeconds + 60U;
        (void)next.coordinator.initialize();
        const auto stoppedOnBoot = next.coordinator.retryStartupConnectionRestore();
        expect(next.native.resumes == 0 && next.native.arms == 0 && !retainsReconnectProtection(stoppedOnBoot.record),
            "second reboot revived an explicitly stopped request" + describeCoordinator(stoppedOnBoot));
    }
}

void signedValidityBootRecoveryOrOwnerRenewal()
{
    Fixture before(ProtectionMode::Strict);
    seed(before, ownedRecord(ProtectionMode::Strict));
    const auto interrupted = before.coordinator.initialize();
    expect(retainsReconnectProtection(interrupted.record), "signed boot fixture lost connection intent");
    for (const bool renewalRequired : {false, true}) {
        Fixture boot(ProtectionMode::Strict);
        boot.io.files = before.io.files;
        boot.native.now = clock(4'000U, 2U);
        boot.native.now.wallUnixSeconds = before.native.now.wallUnixSeconds - 5U;
        (void)boot.coordinator.initialize();
        boot.native.originalSignedProfile = true;
        if (renewalRequired) {
            boot.native.proof.reset();
            boot.native.originalValidityRefreshRequired = true;
        }
        const auto restore = boot.coordinator.retryStartupConnectionRestore();
        if (!renewalRequired) {
            expect(restore.error == ProtectionError::None && boot.native.resumes == 1,
                "signed validity proof did not restore across backward RTC" + describeCoordinator(restore));
            continue;
        }
        expect(restore.error == ProtectionError::ClockUntrusted && boot.native.resumes == 0 &&
            restore.record.phase == ProtectionPhase::IdleOpen && !restore.observation.nativeOwnedGuard,
            "unrenewable old lease retained a block or started a tunnel" + describeCoordinator(restore));
        LocalAgentWireRequest status;
        status.command = LocalAgentCommand::ProtectionStatus;
        status.context = context("88000000-0000-4000-8000-000000000007", "");
        const auto own = boot.coordinator.handle(actor(), status, boot.coordinator.captureGeneration(), [] { return legacySession(); });
        const auto other = boot.coordinator.handle(actor(31U, 11U), status, boot.coordinator.captureGeneration(), [] { return legacySession(); });
        const auto wire = decodeLocalAgentResponse(encodeLocalAgentResponse(own));
        expect(wire.decoded() && wire.value->protection && wire.value->protection->profileExpired &&
            wire.value->protection->error == ProtectionError::ClockUntrusted &&
            other.protection && !other.protection->profileExpired,
            "signed renewal was indistinguishable from a missing stage or leaked to another principal");
    }
}

void expiredStartupSelectionOpensStrictAndReportsToOwner()
{
    Fixture fixture(ProtectionMode::Strict);
    seed(fixture, ownedRecord(ProtectionMode::Strict));
    (void)fixture.coordinator.initialize();
    fixture.native.originalValidityExpired = true;
    const auto expired = fixture.coordinator.retryStartupConnectionRestore();
    expect(!expired.automaticRestoreAdmissionPending && fixture.native.resumes == 0 &&
        expired.error == ProtectionError::ProfileExpired && expired.record.mode == ProtectionMode::Strict &&
        expired.record.phase == ProtectionPhase::IdleOpen && !expired.observation.nativeOwnedGuard,
        "expired profile left a block or lost the owner's protection preference" + describeCoordinator(expired));
    LocalAgentWireRequest status;
    status.command = LocalAgentCommand::ProtectionStatus;
    status.context = context("expired-startup-status", "");
    const auto own = fixture.coordinator.handle(actor(), status, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    const auto other = fixture.coordinator.handle(actor(31U, 11U), status, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(own.protection && own.protection->profileExpired &&
        other.protection && !other.protection->profileExpired,
        "startup failure was hidden from the owner or leaked to another principal");
    Fixture next(ProtectionMode::Strict);
    next.io.files = fixture.io.files;
    next.native.now = clock(4'000U, 2U);
    (void)next.coordinator.initialize();
    const auto afterReboot = next.coordinator.retryStartupConnectionRestore();
    expect(next.native.arms == 0 && next.native.resumes == 0 &&
        afterReboot.record.mode == ProtectionMode::Strict && afterReboot.error == ProtectionError::ProfileExpired,
        "retired Strict intent rearmed or lost the owner's notice on a later reboot" + describeCoordinator(afterReboot));

    Fixture unavailable(ProtectionMode::Strict);
    unavailable.native.proof.reset();
    unavailable.native.originalSelectionRemoved = true;
    seed(unavailable, ownedRecord(ProtectionMode::Strict));
    (void)unavailable.coordinator.initialize();
    const auto opened = unavailable.coordinator.retryStartupConnectionRestore();
    expect(opened.error == ProtectionError::ProfileExpired && opened.record.mode == ProtectionMode::Strict &&
        opened.record.phase == ProtectionPhase::IdleOpen && !opened.automaticRestoreAdmissionPending &&
        !opened.observation.nativeOwnedGuard && unavailable.native.resumes == 0,
        "deleted stage retained Strict enforcement" + describeCoordinator(opened));
}

void startupRestoresExactPrimaryWhenLanLeaseIsMissing()
{
    const auto primary = [] {
        auto proof = selectionProof();
        proof.lanRequested = false;
        proof.lanSelectionPresent = false;
        proof.lanSelectionDigest = {};
        return proof;
    }();
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        Fixture boot(mode);
        seed(boot, ownedRecord(mode));
        boot.native.proof = primary;
        boot.native.now = clock(3'000U, 2U);
        boot.native.now.wallUnixSeconds += 60U;
        (void)boot.coordinator.initialize();
        (void)boot.coordinator.tick();
        const auto result = boot.coordinator.retryStartupConnectionRestore();
        expect(result.error == ProtectionError::None && boot.native.resumes == 1 &&
            boot.native.lastResume == primary && result.record.resumeSelection == selectionProof(),
            "lost LAN lease discarded the exact primary request" + describeCoordinator(result));
        boot.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true};
        expect(boot.coordinator.observeConnection().record.phase == ProtectionPhase::OnlineProtected,
            "primary alone could not reach Online");
        LocalAgentWireRequest status;
        status.command = LocalAgentCommand::ProtectionStatus;
        status.context = context("startup-lan-status", "");
        const auto own = boot.coordinator.handle(actor(), status, boot.coordinator.captureGeneration(), [] { return legacySession(); });
        const auto other = boot.coordinator.handle(actor(31U, 11U), status, boot.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(own.protection && own.protection->lanRestoreRequired && !own.protection->profileExpired &&
            other.protection && !other.protection->lanRestoreRequired,
            "LAN notice was hidden from the owner or leaked to another principal");
        if (mode == ProtectionMode::Normal) {
            expect(!own.protection->capabilities.normalPause,
                "Pause was offered with the saved LAN lease missing");
            boot.native.proof = selectionProof();
            const auto withLan = boot.coordinator.handle(actor(), status, boot.coordinator.captureGeneration(),
                [] { return legacySession(); });
            expect(withLan.protection && withLan.protection->capabilities.normalPause &&
                !withLan.protection->lanRestoreRequired,
                "an exact replacement of the original proof did not restore Pause");
        }
        Fixture anotherBoot(mode);
        anotherBoot.io.files = boot.io.files;
        anotherBoot.native.proof = primary;
        anotherBoot.native.now = clock(3'000U, 3U);
        anotherBoot.native.now.wallUnixSeconds = boot.native.now.wallUnixSeconds + 60U;
        (void)anotherBoot.coordinator.initialize();
        (void)anotherBoot.coordinator.tick();
        const auto restarted = anotherBoot.coordinator.retryStartupConnectionRestore();
        expect(restarted.error == ProtectionError::None && anotherBoot.native.lastResume == primary &&
            restarted.record.resumeSelection == selectionProof(), "second boot lost the primary or LAN notice");
    }

    Fixture wrongPrimary(ProtectionMode::NoBlocking);
    seed(wrongPrimary, ownedRecord(ProtectionMode::NoBlocking));
    wrongPrimary.native.proof = primary;
    wrongPrimary.native.proof->stagedSelectionDigest[0] ^= 0x01U;
    (void)wrongPrimary.coordinator.initialize();
    const auto refused = wrongPrimary.coordinator.retryStartupConnectionRestore();
    expect(wrongPrimary.native.resumes == 0 && refused.error == ProtectionError::RecoveryRequired,
        "missing LAN lease authorized an unrelated primary");

    Fixture shutdown(ProtectionMode::NoBlocking);
    auto prior = ownedRecord(ProtectionMode::NoBlocking);
    prior.resumeSelection = primary;
    seed(shutdown, prior);
    shutdown.native.proof = primary;
    (void)shutdown.coordinator.initialize();
    expect(shutdown.coordinator.retryStartupConnectionRestore().error == ProtectionError::None,
        "shutdown capture fixture lost its primary");
    shutdown.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true};
    expect(shutdown.coordinator.observeConnection().record.phase == ProtectionPhase::OnlineProtected,
        "shutdown capture fixture never reached Online");
    shutdown.native.proof = selectionProof();
    expect(shutdown.coordinator.recordOrderlyServiceStop(false) &&
        shutdown.coordinator.snapshot().record.resumeSelection == primary,
        "SCM stop altered a selection already captured by the installer");
    expect(shutdown.coordinator.recordOrderlyServiceStop(true) &&
        shutdown.coordinator.snapshot().record.resumeSelection == selectionProof(),
        "system shutdown did not remember a separately connected LAN leg");
}

void explicitLanDisconnectRetiresOnlyItsSavedSelection()
{
    Fixture fixture(ProtectionMode::Normal);
    const auto primary = windowsProtectionPrimarySelection(selectionProof());
    seed(fixture, ownedRecord());
    fixture.native.proof = primary;
    (void)fixture.coordinator.initialize();
    expect(fixture.coordinator.retryStartupConnectionRestore().error == ProtectionError::None,
        "LAN Stop fixture could not restore its primary");
    fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true};
    expect(fixture.coordinator.observeConnection().record.phase == ProtectionPhase::OnlineProtected,
        "LAN Stop fixture did not reach Online");
    fixture.native.proof = selectionProof();
    fixture.native.lanConnected = true;
    LocalAgentWireRequest disconnect;
    disconnect.command = LocalAgentCommand::DisconnectOpenVpnLan;
    disconnect.context = context("standalone-lan-stop", "openvpn-lan-disconnect:22222222-2222-4222-8222-222222222222");
    const auto disconnected = fixture.coordinator.handle(actor(), disconnect, fixture.coordinator.captureGeneration(), [&] {
        fixture.native.lanConnected = false;
        fixture.native.proof = primary;
        return LocalAgentWireResponse{.requestId = disconnect.context.requestId,
            .openVpnLanStatus = OpenVpnLanStatus{.error = LocalAgentError::None, .available = true}};
    });
    expect(disconnected.openVpnLanStatus && disconnected.openVpnLanStatus->error == LocalAgentError::None,
        "standalone LAN Disconnect did not complete");
    LocalAgentWireRequest status;
    status.command = LocalAgentCommand::ProtectionStatus;
    status.context = context("standalone-lan-stop-status", "");
    const auto observed = fixture.coordinator.handle(actor(), status, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    const auto durable = fixture.store.loadReadOnly();
    expect(observed.protection && !observed.protection->lanRestoreRequired && durable.loaded() &&
        durable.record->resumeSelection == primary && durable.record->phase == ProtectionPhase::OnlineProtected,
        "explicit LAN-only Disconnect brought back LAN recovery or retired the primary request");
}

void independentlyAttachedLanSurvivesServiceReplacementAsNotice()
{
    Fixture fixture(ProtectionMode::NoBlocking);
    const auto primary = windowsProtectionPrimarySelection(selectionProof());
    auto prior = ownedRecord(ProtectionMode::NoBlocking);
    prior.resumeSelection = primary;
    seed(fixture, prior);
    fixture.native.proof = primary;
    (void)fixture.coordinator.initialize();
    expect(fixture.coordinator.retryStartupConnectionRestore().error == ProtectionError::None,
        "LAN replacement fixture could not restore its primary");
    fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true};
    expect(fixture.coordinator.observeConnection().record.phase == ProtectionPhase::OnlineProtected,
        "LAN replacement fixture did not reach Online");
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectOpenVpnLan;
    connect.context = context("standalone-lan-connect", "openvpn-lan-connect:11111111-1111-4111-8111-111111111111");
    connect.openVpnLanConnect = OpenVpnLanConnectRequest{
        .profile = devour::profile::SecretBytes(std::vector<std::uint8_t>{'c', 'l', 'i', 'e', 'n', 't', '\n'}),
        .routesText = "10.20.0.0/16"};
    const auto connected = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
        fixture.native.lanConnected = true;
        fixture.native.proof = selectionProof();
        return LocalAgentWireResponse{.requestId = connect.context.requestId,
            .openVpnLanStatus = OpenVpnLanStatus{.error = LocalAgentError::None, .available = true,
                .connected = true, .protectionRetained = true, .interfaceLuid = 123U,
                .nativeAuthenticated = true, .routes = {"10.20.0.0/16"}}};
    });
    expect(connected.openVpnLanStatus && connected.openVpnLanStatus->connected,
        "standalone LAN Connect did not complete");
    // The updater's read-only capture runs before SCM Stop can take any new
    // observation. It must see the acknowledged LAN request in the journal.
    const auto captured = fixture.store.loadReadOnly();
    expect(captured.loaded() && captured.record->resumeSelection == selectionProof(),
        "replacement capture lost a separately connected LAN leg");
    fixture.native.lanConnected = false;
    fixture.native.proof = primary;
    expect(fixture.coordinator.recordOrderlyServiceStop(false), "SCM stop could not record orderly retirement");
    Fixture restart(ProtectionMode::NoBlocking);
    restart.io.files = fixture.io.files;
    restart.native.proof = primary;
    restart.native.now = fixture.native.now;
    (void)restart.coordinator.initialize();
    expect(restart.coordinator.retryStartupConnectionRestore().error == ProtectionError::None &&
        restart.native.resumes == 1 && restart.native.lastResume == primary,
        "SCM restart did not recover the exact available primary");
    LocalAgentWireRequest status;
    status.command = LocalAgentCommand::ProtectionStatus;
    status.context = context("standalone-lan-restart-status", "");
    const auto observed = restart.coordinator.handle(actor(), status, restart.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(observed.protection && observed.protection->lanRestoreRequired,
        "SCM restart did not publish the saved LAN reconnect notice");
}

void explicitConnectRetriesRetiredSelectionCleanup()
{
    Fixture fixture(ProtectionMode::NoBlocking);
    seed(fixture, ownedRecord(ProtectionMode::NoBlocking));
    (void)fixture.coordinator.initialize();
    fixture.native.originalValidityExpired = true;
    unsigned passes = 0U;
    bool dnsClean = false;
    fixture.disarmConnectionDns = [&] { ++passes; return dnsClean; };
    const auto retired = fixture.coordinator.retryStartupConnectionRestore();
    expect(retired.record.phase == ProtectionPhase::IdleOpen && !retired.record.resumeSelection &&
        retired.automaticRestoreAdmissionPending && passes != 0U,
        "expired startup selection did not publish its pending cleanup");
    const auto startupPasses = passes;
    fixture.native.originalValidityExpired = false;
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::ConnectSession;
    request.context = context("87000000-0000-4000-8000-000000000001", "r7-retired-selection-connect-key");
    request.sessionSelection = sessionSelection();
    const auto generation = fixture.coordinator.captureGeneration();
    unsigned connects = 0U;
    const auto dispatch = [&] { ++connects; return legacySession(); };

    (void)fixture.coordinator.handle(actor(31U, 11U), request, generation, dispatch);
    expect(passes == startupPasses && connects == 0U, "another principal triggered the retired owner's cleanup retry");
    const auto blocked = fixture.coordinator.handle(actor(), request, generation, dispatch);
    const auto wire = decodeLocalAgentResponse(encodeLocalAgentResponse(blocked));
    expect(passes == startupPasses + 1U && connects == 0U && wire.decoded() && wire.value->session &&
        wire.value->session->adapterErrorCode == "protection_startup_dns_cleanup_required",
        "owner Connect did not retry cleanup or explain remaining DNS debt");

    dnsClean = true;
    const auto connected = fixture.coordinator.handle(actor(), request, generation, dispatch);
    expect(connected.session && connected.session->succeeded() && passes == startupPasses + 2U && connects == 1U,
        "owner needed to wait for background cleanup after DNS recovered");
}

void terminalRestoreFailureAndConsumedReceiptKeepRetrying()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        Fixture fixture(mode); seed(fixture, ownedRecord(mode));
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "failed restart init");
        fixture.native.resumeError = ProtectionError::Unavailable;
        const auto failed = fixture.coordinator.retryStartupConnectionRestore();
        expect(failed.automaticRestoreAdmissionPending && failed.error != ProtectionError::None && fixture.native.resumes == 1 &&
            protectionHasAutomaticRestoreAttempt(failed.record), "failed restore lost its durable attempt");
        for (unsigned tick = 0; tick < 10U; ++tick) {
            (void)fixture.coordinator.tick();
            (void)fixture.coordinator.retryStartupConnectionRestore();
        }
        expect(fixture.native.resumes == 1, "failed resume retried on maintenance");
        Fixture restarted(mode); restarted.io.files = fixture.io.files;
        (void)restarted.coordinator.initialize();
        restarted.native.resumeError = ProtectionError::Unavailable;
        const auto retried = restarted.coordinator.retryStartupConnectionRestore();
        expect(restarted.native.resumes == 1 && retried.automaticRestoreAdmissionPending &&
            protectionHasAutomaticRestoreAttempt(retried.record), "consumed receipt ended the request across restart");
        restarted.native.resumeError = ProtectionError::None;
        restarted.retryNow += 3s; restarted.native.now.bootElapsedMs += 3'000U;
        const auto restored = restarted.coordinator.retryStartupConnectionRestore();
        expect(restored.error == ProtectionError::None && restarted.native.resumes == 2,
            "native Resume did not recover after the normal backoff" + describeCoordinator(restored));
    }
}

void signInDuringFailedBootRestoreKeepsTheRequestAndAcceptsPolicy()
{
    // The machine starts without a network, the service retries the saved
    // connection, and the owner signs in between two attempts.
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        for (const bool stopAfterSignIn : {false, true}) {
            Fixture fixture(mode); seed(fixture, ownedRecord(mode));
            fixture.native.cleanHandoffProof = true;
            fixture.native.now = clock(4'000U, 2U);
            expect(fixture.coordinator.initialize().error == ProtectionError::None, "sign-in boot init");
            fixture.native.resumeError = ProtectionError::CleanupRequired;
            int attempts = 0;
            for (const auto backoff : {3s, 6s}) {
                const auto failed = fixture.coordinator.retryStartupConnectionRestore();
                expect(failed.automaticRestoreAdmissionPending && fixture.native.resumes == ++attempts,
                    "offline boot did not keep retrying" + describeCoordinator(failed));
                fixture.retryNow += backoff;
                fixture.native.now.bootElapsedMs += static_cast<std::uint64_t>(backoff.count()) * 1'000U;
            }
            const auto before = fixture.coordinator.snapshot().record;
            const auto signedIn = actor(41U, 10U, 22U);
            LocalAgentWireRequest set;
            set.command = LocalAgentCommand::SetSplitTunnelPolicy;
            set.context = context("sign-in-policy", "");
            set.applicationPolicyUpdate = true;
            set.splitTunnelPolicy = SplitTunnelPolicy{.mode = SplitTunnelMode::Exclude,
                .applicationsMode = SplitTunnelMode::Exclude, .executables = {"C:\\Apps\\Selected.exe"}};
            unsigned applied = 0U;
            const auto admitted = fixture.coordinator.handle(signedIn, set, fixture.coordinator.captureGeneration(),
                [&] { ++applied; return LocalAgentWireResponse{}; });
            const auto after = fixture.coordinator.snapshot();
            expect(admitted.error == LocalAgentError::None && !admitted.protection && applied == 1U,
                "a failed boot attempt made the owner's first policy request look refused" + describeCoordinator(after));
            expect(after.record.owner.logonDigest == signedIn.logonKey() &&
                after.record.generation.value > before.generation.value && after.record.resumeSelection == before.resumeSelection,
                "sign-in did not adopt the saved request" + describeCoordinator(after));
            if (stopAfterSignIn) {
                LocalAgentWireRequest stop; stop.command = LocalAgentCommand::ReleaseOwnedProtection;
                stop.context = context("sign-in-stop", "sign-in-stop-key");
                stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
                expect(ownerStopAccepted(fixture.coordinator.handle(signedIn, stop, fixture.coordinator.captureGeneration(),
                    [] { return legacySession(); })), "sign-in Stop was not accepted");
            }
            fixture.native.resumeError = ProtectionError::None;
            fixture.retryNow += 6s; fixture.native.now.bootElapsedMs += 6'000U;
            const auto resumes = fixture.native.resumes;
            const auto restored = fixture.coordinator.retryStartupConnectionRestore();
            if (stopAfterSignIn) {
                expect(fixture.native.resumes == resumes && !restored.automaticRestoreAdmissionPending,
                    "boot restore crossed the owner's Stop after sign-in" + describeCoordinator(restored));
            } else {
                expect(restored.error == ProtectionError::None && fixture.native.resumes == resumes + 1 &&
                    restored.record.phase == ProtectionPhase::ConnectingProtected,
                    "signing in ended the automatic connection" + describeCoordinator(restored) +
                        " decision=" + std::to_string(restored.automaticRestoreDecision));
            }
        }
    }
}

void unconfirmedSignInDoesNotHandOverTheBootRestore()
{
    // The first command of a new sign-in takes the owner along; an explicit one
    // does the same. Either may leave its receipt to a later write.
    for (const bool explicitReattach : {false, true}) {
        Fixture fixture(ProtectionMode::NoBlocking); seed(fixture, ownedRecord(ProtectionMode::NoBlocking));
        fixture.native.cleanHandoffProof = true;
        fixture.native.now = clock(4'000U, 2U);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "unconfirmed sign-in boot init");
        fixture.native.resumeError = ProtectionError::CleanupRequired;
        expect(fixture.coordinator.retryStartupConnectionRestore().automaticRestoreAdmissionPending, "offline boot fixture");
        // The journal accepts the sign-in, its receipt does not become durable.
        fixture.native.completeReattachOk = false;
        fixture.native.onValidateReattach = [&](const JournalRecord&) { return fixture.native.completeReattachOk; };
        LocalAgentWireRequest set;
        set.command = LocalAgentCommand::SetSplitTunnelPolicy;
        set.context = context("unconfirmed-policy", "");
        set.applicationPolicyUpdate = true;
        set.splitTunnelPolicy = SplitTunnelPolicy{.mode = SplitTunnelMode::Exclude,
            .applicationsMode = SplitTunnelMode::Exclude, .executables = {"C:\\Apps\\Selected.exe"}};
        if (explicitReattach) {
            set.command = LocalAgentCommand::ReattachProtectionOwner;
            set.context = context("unconfirmed-reattach", "unconfirmed-reattach-key");
            set.applicationPolicyUpdate = false;
            set.splitTunnelPolicy.reset();
            set.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        }
        unsigned applied = 0U;
        const auto refused = fixture.coordinator.handle(actor(41U, 10U, 22U), set, fixture.coordinator.captureGeneration(),
            [&] { ++applied; return LocalAgentWireResponse{}; });
        expect(applied == 0U && (refused.error != LocalAgentError::None || refused.protection),
            "a sign-in without a receipt admitted the policy");
        fixture.native.resumeError = ProtectionError::None;
        fixture.retryNow += 30s; fixture.native.now.bootElapsedMs += 30'000U;
        const auto resumes = fixture.native.resumes;
        (void)fixture.coordinator.retryStartupConnectionRestore();
        expect(fixture.native.resumes == resumes, "boot restore continued under an unconfirmed sign-in" +
            describeCoordinator(fixture.coordinator.snapshot()));
        // The next journal reload completes the receipt: the request goes on.
        fixture.native.completeReattachOk = true;
        fixture.retryNow += 6s; fixture.native.now.bootElapsedMs += 6'000U;
        const auto restored = fixture.coordinator.retryStartupConnectionRestore();
        expect(fixture.native.resumes == resumes + 1 && restored.record.phase == ProtectionPhase::ConnectingProtected,
            "a late receipt ended the automatic connection" + describeCoordinator(restored));
    }
}

void bootRestoreWaitsForTheNetworkAndConnectsWhenItAppears()
{
    std::uint64_t network = 0U;
    unsigned probes = 0U;
    const auto start = [&](Fixture& fixture) {
        seed(fixture, ownedRecord(ProtectionMode::NoBlocking));
        fixture.native.now = clock(4'000U, 2U);
        fixture.networkIdentity = [&] { ++probes; return network; };
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "network boot init");
    };
    const auto second = [](Fixture& fixture) {
        fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
        return fixture.coordinator.retryStartupConnectionRestore();
    };

    // The first attempt is made at once: only the system knows for certain that
    // a peer is out of reach. After it fails, nothing is tried until a network.
    Fixture offline(ProtectionMode::NoBlocking); start(offline);
    offline.native.resumeError = ProtectionError::CleanupRequired;
    for (unsigned tick = 0U; tick < 20U; ++tick)
        expect(second(offline).automaticRestoreAdmissionPending && offline.native.resumes == 1,
            "boot restore repeated an attempt without a network");
    offline.native.resumeError = ProtectionError::None;
    network = 7U;
    const auto connected = second(offline);
    expect(connected.error == ProtectionError::None && offline.native.resumes == 2 &&
        connected.record.phase == ProtectionPhase::ConnectingProtected,
        "boot restore slept through the new network" + describeCoordinator(connected));

    // The probe may miss an unusual route. It can only delay an attempt.
    network = 0U;
    Fixture unseen(ProtectionMode::NoBlocking); start(unseen);
    unseen.native.resumeError = ProtectionError::CleanupRequired;
    for (unsigned tick = 0U; tick < 31U && unseen.native.resumes < 2; ++tick) (void)second(unseen);
    expect(unseen.native.resumes == 2, "an unrecognised network ended the automatic connection");

    // Another default route is present first; the real one follows it.
    network = 3U;
    Fixture late(ProtectionMode::NoBlocking); start(late);
    late.native.resumeError = ProtectionError::CleanupRequired;
    for (unsigned tick = 0U; tick < 25U; ++tick) (void)second(late);
    const auto attempts = late.native.resumes;
    expect(attempts == 4, "failed attempts lost their backoff");
    late.native.resumeError = ProtectionError::None;
    network = 4U;
    for (unsigned tick = 0U; tick < 3U && late.native.resumes == attempts; ++tick) (void)second(late);
    expect(late.native.resumes == attempts + 1 &&
        late.coordinator.snapshot().record.phase == ProtectionPhase::ConnectingProtected,
        "a changed network did not end the backoff" + describeCoordinator(late.coordinator.snapshot()));

    // Nothing waits for a connection: the network is not polled.
    Fixture idle(ProtectionMode::NoBlocking);
    idle.networkIdentity = [&] { ++probes; return network; };
    expect(idle.coordinator.initialize().error == ProtectionError::None, "idle network init");
    probes = 0U;
    for (unsigned tick = 0U; tick < 5U; ++tick) (void)second(idle);
    expect(probes == 0U, "an idle service polled the network");
}

void normalBootRestoreOutlivesItsWindow()
{
    std::uint64_t network = 0U;
    const auto start = [&](Fixture& fixture) {
        seed(fixture, ownedRecord(ProtectionMode::Normal));
        fixture.native.cleanHandoffProof = true;
        fixture.native.now = clock(4'000U, 2U);
        fixture.networkIdentity = [&] { return network; };
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "Normal boot init");
        fixture.native.resumeError = ProtectionError::CleanupRequired;
    };
    // The service does both every second: its timer ends the window, its
    // worker connects.
    const auto second = [](Fixture& fixture) {
        fixture.retryNow += 1s; fixture.native.now.bootElapsedMs += 1'000U;
        (void)fixture.coordinator.tick();
        (void)fixture.coordinator.observeConnection();
        return fixture.coordinator.retryStartupConnectionRestore();
    };
    const auto windowEnded = [](const Fixture& fixture) {
        const auto opened = fixture.coordinator.snapshot();
        return opened.record.phase == ProtectionPhase::IdleOpen && opened.record.resumeSelection == selectionProof() &&
            !opened.record.recoveryDeadlineElapsedMs && !fixture.native.observation.nativeOwnedGuard;
    };

    // The window ends the block, not the request saved before the restart.
    for (const unsigned offlineSeconds : {46U, 60U, 75U, 200U}) {
        network = 0U;
        Fixture offline; start(offline);
        for (unsigned tick = 0U; tick < offlineSeconds; ++tick) (void)second(offline);
        expect(windowEnded(offline), "the Normal window kept its block" + describeCoordinator(offline.coordinator.snapshot()));
        const auto attempts = offline.native.resumes;
        const auto arms = offline.native.arms;
        offline.native.resumeError = ProtectionError::None;
        network = 7U;
        for (unsigned tick = 0U; tick < 3U && offline.native.resumes == attempts; ++tick) (void)second(offline);
        expect(offline.native.resumes == attempts + 1 && offline.native.arms == arms &&
            offline.coordinator.snapshot().record.phase == ProtectionPhase::ConnectingProtected,
            "a network that came " + std::to_string(offlineSeconds) + " s after the start did not connect" +
                describeCoordinator(offline.coordinator.snapshot()));
    }

    // With a network but no answer the attempts go on at their usual pace.
    network = 3U;
    Fixture unanswered; start(unanswered);
    for (unsigned tick = 0U; tick < 46U; ++tick) (void)second(unanswered);
    expect(windowEnded(unanswered), "the Normal window kept its block without an answer");
    const auto attempts = unanswered.native.resumes;
    for (unsigned tick = 0U; tick < 60U; ++tick) (void)second(unanswered);
    expect(unanswered.native.resumes >= attempts + 2 && unanswered.native.resumes <= attempts + 3,
        "the end of the window changed the pace of the attempts: " + std::to_string(unanswered.native.resumes - attempts));

    // Stop still ends the request for good.
    network = 0U;
    Fixture stopped; start(stopped);
    for (unsigned tick = 0U; tick < 50U; ++tick) (void)second(stopped);
    LocalAgentWireRequest stop;
    stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("normal-boot-stop", "normal-boot-stop-key");
    stop.protectionMutation = ProtectionMutation{.expected = stopped.coordinator.captureGeneration()};
    expect(ownerStopAccepted(stopped.coordinator.handle(actor(), stop, stopped.coordinator.captureGeneration(),
        [] { return legacySession(); })), "Stop after the Normal window was refused");
    const auto beforeStop = stopped.native.resumes;
    stopped.native.resumeError = ProtectionError::None;
    network = 7U;
    for (unsigned tick = 0U; tick < 60U; ++tick) (void)second(stopped);
    expect(stopped.native.resumes == beforeStop, "a stopped request was connected again");

    // Connect by hand is still accepted after the window, and the worker leaves
    // that request alone.
    network = 0U;
    Fixture manual; start(manual);
    for (unsigned tick = 0U; tick < 50U; ++tick) (void)second(manual);
    const auto beforeManual = manual.native.resumes;
    LocalAgentWireRequest again;
    again.command = LocalAgentCommand::ConnectSession;
    again.context = context("normal-boot-manual", "normal-boot-manual-key");
    again.sessionSelection = sessionSelection();
    again.connectAuthority = manual.coordinator.captureGeneration();
    const auto connected = manual.coordinator.handle(actor(), again, manual.coordinator.captureGeneration(),
        [] { return legacySession(); });
    expect(connected.session && connected.session->succeeded(), "the pending restore refused a Connect by hand");
    network = 7U;
    manual.native.resumeError = ProtectionError::None;
    for (unsigned tick = 0U; tick < 10U; ++tick) (void)second(manual);
    expect(manual.native.resumes == beforeManual, "the worker repeated a Connect made by hand");

    // A connection the user started is not taken over when its window ends.
    Fixture own;
    own.networkIdentity = [&] { return network; };
    expect(own.coordinator.initialize().error == ProtectionError::None, "own Connect init");
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("normal-own-connect", "normal-own-connect-key");
    connect.sessionSelection = sessionSelection();
    expect(own.coordinator.handle(actor(), connect, own.coordinator.captureGeneration(),
        [] { return legacySession(); }).session->succeeded(), "own Connect");
    for (unsigned tick = 0U; tick < 120U; ++tick) (void)second(own);
    expect(own.coordinator.snapshot().record.phase == ProtectionPhase::IdleOpen && own.native.resumes == 0,
        "the service took over the user's own request" + describeCoordinator(own.coordinator.snapshot()));
}

void startupRestoreRecapturesAuthorityAfterTransientJournalRead()
{
    for (const bool stopWhileUnreadable : {false, true}) {
        Fixture fixture(ProtectionMode::NoBlocking);
        seed(fixture, ownedRecord(ProtectionMode::NoBlocking));
        fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Record)] = WindowsProtectionStateFileIoError::StorageFailure;
        const auto unreadable = fixture.coordinator.initialize();
        expect(unreadable.error == ProtectionError::RecoveryRequired, "startup test did not lose journal");
        const auto pending = fixture.coordinator.retryStartupConnectionRestore();
        expect(pending.automaticRestoreAdmissionPending && fixture.native.resumes == 0,
            "unreadable authority was treated as terminal or resumed natively");
        fixture.io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Record)] = WindowsProtectionStateFileIoError::None;
        (void)fixture.coordinator.tick();
        if (stopWhileUnreadable) {
            const auto captured = fixture.coordinator.captureGeneration();
            LocalAgentWireRequest stop; stop.command = LocalAgentCommand::ReleaseOwnedProtection;
            stop.context = context("startup-transient-stop", "startup-transient-stop-key");
            stop.protectionMutation = ProtectionMutation{.expected = captured};
            expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, captured, [] { return legacySession(); })),
                "read recovery fixture did not record owner Stop");
        }
        const auto result = fixture.coordinator.retryStartupConnectionRestore();
        expect(fixture.native.resumes == (stopWhileUnreadable ? 0 : 1) &&
            result.automaticRestoreAdmissionPending == !stopWhileUnreadable,
            "startup recapture lost the request or crossed owner Stop" + describeCoordinator(result));
    }
}

void acceptedStartupRestoreWithoutReadinessRetriesBeforeThirtySeconds()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        Fixture fixture(mode);
        seed(fixture, ownedRecord(mode));
        (void)fixture.coordinator.initialize();
        const auto connecting = fixture.coordinator.retryStartupConnectionRestore();
        expect(fixture.native.resumes == 1 && connecting.automaticRestoreAdmissionPending &&
            connecting.record.phase == ProtectionPhase::ConnectingProtected,
            "startup worker retired on acceptance without readiness");
        fixture.retryNow += 24s; fixture.native.now.bootElapsedMs += 24'000U;
        const auto retried = fixture.coordinator.retryStartupConnectionRestore();
        expect(fixture.native.resumes == 2 && retried.record.phase == ProtectionPhase::ConnectingProtected &&
            retried.automaticRestoreAdmissionPending, "unready startup attempt blocked its replacement" + describeCoordinator(retried));
        fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true};
        expect(fixture.coordinator.observeConnection().record.phase == ProtectionPhase::OnlineProtected,
            "startup replacement did not reach Online after readiness");
        fixture.retryNow += 30s; fixture.native.now.bootElapsedMs += 30'000U;
        expect(!fixture.coordinator.retryStartupConnectionRestore().automaticRestoreAdmissionPending &&
            fixture.native.resumes == 2, "startup worker replaced a proven working tunnel");
    }
}

void restartRestoreRequiresDurableAttemptAndOriginalAuthenticatedSelection()
{
    using Failure = WindowsProtectionAutomaticRestoreFailure;
    constexpr std::array expectedFailures{Failure::DurableWrite, Failure::ProfileExpired, Failure::ProofMismatch,
        Failure::BootAnchorMismatch, Failure::Authority, Failure::EngineUnavailable,
        Failure::NativeSelectionMissing, Failure::ClockUntrusted, Failure::ClockRegressed, Failure::LanProofMissing};
    for (unsigned fault = 0U; fault < expectedFailures.size(); ++fault) {
        Fixture fixture(ProtectionMode::NoBlocking); seed(fixture, ownedRecord(ProtectionMode::NoBlocking));
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "restore proof init");
        if (fault == 0U) fixture.io.writeFaults.push_back(WindowsProtectionStateFileIoError::StorageFailure);
        if (fault == 1U) fixture.native.originalValidityExpired = true;
        if (fault == 2U) fixture.native.proof->stagedSelectionDigest = digest(99U);
        if (fault == 3U) fixture.native.now = clock(10'001U, 2U);
        if (fault == 4U) fixture.io.ownerStopReadError = WindowsProtectionStateFileIoError::StorageFailure;
        if (fault == 5U) fixture.native.available = false;
        if (fault == 6U) fixture.native.proof.reset();
        if (fault == 7U) fixture.native.now.trusted = false;
        if (fault == 8U) fixture.native.now.bootElapsedMs = 9'999U;
        if (fault == 9U) fixture.native.lanRestoreProofMissing = true;
        const auto failed = fixture.coordinator.restoreConnectionAfterUnexpectedRestart(fixture.coordinator.captureGeneration());
        expect(failed.automaticRestoreDecision == 10U && (failed.automaticRestoreSubreason & expectedFailures[fault]) != 0U,
            "op94 decision10 omitted evaluated failure bit, fault=" + std::to_string(fault));
        expect(fixture.native.resumes == 0, "unproved restore reached native engine, fault=" + std::to_string(fault));
        expect(fixture.coordinator.snapshot().error != ProtectionError::None, "restore refusal vanished from subsequent snapshot");
        (void)fixture.coordinator.observeConnection();
        LocalAgentWireRequest status; status.command = LocalAgentCommand::ProtectionStatus;
        status.context = context("restore-refusal-status", "");
        const auto visible = fixture.coordinator.handle(actor(), status, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(visible.protection && visible.protection->error != ProtectionError::None,
            "ordinary ProtectionStatus erased restore refusal, fault=" + std::to_string(fault));
    }
}

void automaticRestoreReportsPolicyAndResumeFailure()
{
    using Failure = WindowsProtectionAutomaticRestoreFailure;
    for (const bool policyFailure : {true, false}) {
        Fixture fixture(ProtectionMode::NoBlocking); seed(fixture, ownedRecord(ProtectionMode::NoBlocking));
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "restore policy diagnostic init");
        if (policyFailure) fixture.restoreConnectionPolicy = [](const auto&, auto) { return false; };
        else fixture.native.resumeError = ProtectionError::RecoveryRequired;
        const auto failed = fixture.coordinator.restoreConnectionAfterUnexpectedRestart(fixture.coordinator.captureGeneration());
        expect(failed.automaticRestoreDecision == 10U && failed.automaticRestoreSubreason ==
            (policyFailure ? Failure::PolicyRestore : Failure::Resume), "op94 conflated policy and Resume failures");
        expect(fixture.native.resumes == (policyFailure ? 0 : 1), "policy failure crossed native Resume boundary");
    }
}

void orderlyServiceStopRetainsConnectedIntent()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        Fixture fixture(mode); seed(fixture, ownedRecord(mode));
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "orderly stop init");
        expect(fixture.coordinator.recordOrderlyServiceStop(), "orderly stop receipt save");
        const auto saved = fixture.store.load();
        expect(saved.loaded() && protectionHasOrderlyServiceStop(*saved.record), "orderly stop missing durable receipt");
        expect(fixture.coordinator.stopForService(false).error == ProtectionError::None,
            "orderly SCM stop did not clean up payload");
        Fixture restarted(mode); restarted.io.files = fixture.io.files;
        (void)restarted.coordinator.initialize();
        const auto result = restarted.coordinator.retryStartupConnectionRestore();
        expect(restarted.native.resumes == 1 && result.record.resumeSelection == saved.record->resumeSelection,
            "planned SCM stop lost authenticated selection or intent" + describeCoordinator(result));
    }
}

void safeModeCrashGuardRetriesRetainedIntentOnBoundedCadence()
{
    Fixture initial(ProtectionMode::Strict);
    seed(initial, ownedRecord(ProtectionMode::Strict));
    (void)initial.coordinator.initialize();
    const auto admitted = initial.coordinator.retryStartupConnectionRestore();
    expect(admitted.error == ProtectionError::None && admitted.record.crash.markerOpen && initial.native.resumes == 1,
        "safe-mode fixture did not start a risky native attempt");

    auto files = initial.io.files;
    auto elapsedMs = initial.native.now.bootElapsedMs;
    for (unsigned crash = 1U; crash <= 24U; ++crash) {
        Fixture restarted(ProtectionMode::Strict);
        restarted.io.files = files;
        const std::uint64_t downtime = 10'000U;
        elapsedMs += downtime; restarted.native.now.bootElapsedMs = elapsedMs;
        (void)restarted.coordinator.initialize();
        const auto immediate = restarted.coordinator.retryStartupConnectionRestore();
        if (crash >= SafeModeFailureThreshold) {
            expect(immediate.automaticRestoreAdmissionPending && restarted.native.resumes == 0 &&
                immediate.record.phase == ProtectionPhase::SafeModeProtected,
                "crash guard allowed an immediate native attempt");
            restarted.retryNow += std::chrono::milliseconds(SafeModeRetryMilliseconds - downtime - 1U);
            restarted.native.now.bootElapsedMs += SafeModeRetryMilliseconds - downtime - 1U;
            expect(restarted.coordinator.retryStartupConnectionRestore().automaticRestoreAdmissionPending &&
                restarted.native.resumes == 0, "crash guard retried before its deadline");
            restarted.retryNow += 1ms; ++restarted.native.now.bootElapsedMs;
            expect(restarted.coordinator.retryStartupConnectionRestore().error == ProtectionError::None,
                "crash guard suppressed the retry that would clear it");
        }
        expect(restarted.native.resumes == 1 &&
            restarted.coordinator.snapshot().record.crash.markerOpen,
            "service crash lost retained intent or did not attempt by the cap");
        files = restarted.io.files; elapsedMs = restarted.native.now.bootElapsedMs;
    }
}

void preOnlineRecoveryProtectionAllowsReplacementConnect()
{
    Fixture fixture(ProtectionMode::Strict);
    seed(fixture, ownedRecord(ProtectionMode::Strict));
    (void)fixture.coordinator.initialize();
    LocalAgentWireRequest connect;
    connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("pre-online-recovery", "pre-online-recovery-key");
    connect.sessionSelection = sessionSelection();
    connect.connectAuthority = fixture.coordinator.captureGeneration();
    fixture.native.readiness = {};
    fixture.native.stopError = ProtectionError::CleanupRequired;
    const auto failed = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [] {
        auto failure = legacySession();
        failure.session->error = LocalAgentError::Rejected;
        failure.session->sessionError = LocalAgentSessionError::AdapterFailure;
        return failure;
    });
    const auto protectedState = fixture.coordinator.snapshot();
    expect(failed.session && !failed.session->succeeded() && protectedState.record.phase == ProtectionPhase::RecoveryProtected &&
        retainsReconnectProtection(protectedState.record), "failed first Connect did not preserve protected retry");
    fixture.native.stopError = ProtectionError::None;
    connect.context = context("pre-online-recovery-retry", "pre-online-recovery-retry-key");
    int attempts = 0;
    const auto retried = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] {
        ++attempts;
        return legacySession();
    });
    expect(retried.session && retried.session->succeeded() && attempts == 1,
        "RecoveryProtected vetoed pre-Online native Connect");
}

void exactProtectedDisconnectSettlesLateAfterTransientCleanupFailure()
{
    for (const auto mode : {ProtectionMode::Strict, ProtectionMode::NoBlocking, ProtectionMode::Normal}) {
        Fixture fixture(mode);
        (void)fixture.coordinator.initialize();
        startFreshLiveNormal(fixture);
        fixture.native.stopError = ProtectionError::CleanupRequired;
        const auto failed = protectedCleanup(fixture, "late-transient-native-cleanup");
        const auto waiting = fixture.coordinator.snapshot();
        expect(failed.protection && failed.protection->error != ProtectionError::None &&
            waiting.record.phase == ProtectionPhase::RecoveryProtected && waiting.reconnectEpoch.value != 0U,
            "typed teardown did not publish an exact pending cleanup");
        fixture.native.stopError = ProtectionError::None;
        fixture.retryNow += 3s; fixture.native.now.bootElapsedMs += 3'000U;
        (void)fixture.coordinator.tick();
        const auto settled = fixture.coordinator.reconnectStatus(actor(), waiting.reconnectEpoch);
        expect(settled.available && settled.error == ProtectionError::None &&
            settled.reconnectEpoch == waiting.reconnectEpoch && !settled.normalRequestReleased &&
            fixture.coordinator.snapshot().record.resumeSelection == selectionProof(),
            "same authenticated cleanup epoch never confirmed safe replacement");
    }
}

void ownerStopAndNewerGenerationFenceAutomaticRestartRestore()
{
    for (const bool stopFirst : {false, true}) {
        Fixture fixture(ProtectionMode::NoBlocking); seed(fixture, ownedRecord(ProtectionMode::NoBlocking));
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "restore Stop fence init");
        const auto old = fixture.coordinator.captureGeneration();
        if (stopFirst) {
            LocalAgentWireRequest stop; stop.command = LocalAgentCommand::ReleaseOwnedProtection;
            stop.context = context("restart-owner-stop", "restart-owner-stop-key");
            stop.protectionMutation = ProtectionMutation{.expected = old};
            expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, old, [] { return legacySession(); })), "owner Stop refused");
        } else {
            LocalAgentWireRequest mode; mode.command = LocalAgentCommand::SetProtectionMode;
            mode.context = context("restart-new-generation", "restart-new-generation-key");
            mode.protectionMutation = ProtectionMutation{.expected = old, .mode = ProtectionMode::NoBlocking};
            const auto changed = fixture.coordinator.handle(actor(), mode, old, [] { return legacySession(); });
            expect(changed.protection && changed.protection->error == ProtectionError::None, "new generation preference refused");
        }
        (void)fixture.coordinator.restoreConnectionAfterUnexpectedRestart(old);
        expect(fixture.native.resumes == 0, "automatic restore overtook newer owner intent");
    }
}

void durableStopTombstoneWinsBeforeAutomaticRestoreReservation()
{
    Fixture fixture(ProtectionMode::NoBlocking); seed(fixture, ownedRecord(ProtectionMode::NoBlocking));
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "durable Stop race init");
    const auto before = fixture.coordinator.snapshot();
    auto released = before.record; ++released.generation.value; released.generationFloor = before.record.generation.value;
    released.phase = ProtectionPhase::IdleOpen; released.resumeSelection.reset(); released.pendingStage.reset(); released.pendingTransition.reset();
    released.idempotencyReceiptCount = 1U;
    released.idempotencyReceipts[0] = {.idempotency = {.keyDigest = digest(91U), .requestDigest = digest(92U)},
        .generation = released.generation, .command = ProtectionCommandKind::Release, .completed = true};
    expect(fixture.store.writeOwnerStop({.earliestConnection = before.record.generation,
        .latestConnection = released.generation, .releasedRecord = released}) == WindowsProtectionStateStoreError::None,
        "independent Stop leaf reservation");
    (void)fixture.coordinator.restoreConnectionAfterUnexpectedRestart(before.record.generation);
    expect(fixture.native.resumes == 0, "authenticated independent Stop lost before restore");
}

void independentOwnerStopWinsDuringAutomaticRestoreDurableReservation()
{
    Fixture fixture(ProtectionMode::NoBlocking); seed(fixture, ownedRecord(ProtectionMode::NoBlocking));
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "mid-reservation Stop init");
    const auto expected = fixture.coordinator.captureGeneration();
    std::promise<void> entered, release;
    const auto gate = release.get_future().share();
    std::atomic<bool> claimed{false};
    fixture.io.onWrite = [&](const WindowsProtectionStateFile file, const std::span<const std::uint8_t> bytes) {
        if (file != WindowsProtectionStateFile::Record || claimed.load()) return;
        const auto decoded = decodeProtectionJournal(bytes);
        if (decoded.error == ProtectionError::None && protectionHasAutomaticRestoreAttempt(decoded.record) && !claimed.exchange(true)) {
            entered.set_value(); gate.wait();
        }
    };
    auto restoring = std::async(std::launch::async, [&] {
        return fixture.coordinator.restoreConnectionAfterUnexpectedRestart(expected);
    });
    const bool blocked = entered.get_future().wait_for(1500ms) == std::future_status::ready;
    if (!blocked) { release.set_value(); restoring.get(); expect(false, "automatic reservation write was not exercised"); }
    LocalAgentWireRequest stop; stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("restore-inflight-owner-stop", "restore-inflight-owner-stop-key");
    stop.protectionMutation = ProtectionMutation{.expected = expected};
    auto stopping = std::async(std::launch::async, [&] {
        return fixture.coordinator.handle(actor(), stop, expected, [] { return legacySession(); });
    });
    const bool bounded = stopping.wait_for(1500ms) == std::future_status::ready;
    release.set_value();
    const auto stopped = stopping.get();
    (void)restoring.get();
    expect(bounded && ownerStopAccepted(stopped) && fixture.native.resumes == 0,
        "explicit Stop waited for attempt persistence or a late write resumed the engine");
    Fixture restarted(ProtectionMode::NoBlocking); restarted.io.files = fixture.io.files;
    restarted.io.ownerStop = fixture.io.ownerStop;
    (void)restarted.coordinator.initialize();
    (void)restarted.coordinator.restoreConnectionAfterUnexpectedRestart(restarted.coordinator.captureGeneration());
    expect(restarted.native.resumes == 0, "Stop lost to late automatic reservation across crash");
}

void lateOfflineOwnerStopFencesAutomaticRestore()
{
    for (const bool duringReservation : {false, true}) {
        Fixture fixture(ProtectionMode::Strict);
        seed(fixture, ownedRecord(ProtectionMode::Strict));
        bool queued = false;
        Generation expected{};
        fixture.store.setOfflineOwnerStopMailbox([&](const auto&) -> std::optional<Generation> {
            return queued ? std::optional{expected} : std::nullopt;
        }, {});
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "late offline Stop fixture initialization failed");
        expected = fixture.coordinator.captureGeneration();
        if (duringReservation) {
            fixture.io.onWrite = [&](const WindowsProtectionStateFile file, const std::span<const std::uint8_t> bytes) {
                if (file != WindowsProtectionStateFile::Record) return;
                const auto decoded = decodeProtectionJournal(bytes);
                if (decoded.error == ProtectionError::None && protectionHasAutomaticRestoreAttempt(decoded.record)) queued = true;
            };
        } else {
            queued = true;
        }
        const auto stopped = fixture.coordinator.restoreConnectionAfterUnexpectedRestart(expected);
        expect(queued && fixture.native.resumes == 0 && stopped.automaticRestoreDecision == 2U,
            "automatic restore crossed a late offline owner Stop after initialization");
        const auto stored = fixture.store.load();
        expect(stored.loaded() && !stored.record->resumeSelection &&
            lastExplicitOwnerStopGeneration(*stored.record).has_value(),
            "late offline Stop did not preserve the durable negative authority");
    }
}

void supersededServiceMarkersNeverResurrectWhenOnlineWitnessIsEvicted()
{
    for (const auto marker : {AutomaticRestoreAttemptDeadline, OrderlyServiceStopDeadline}) {
        auto record = ownedRecord(ProtectionMode::NoBlocking, ProtectionPhase::IdleOpen);
        record.generation.value = 40U; record.generationFloor = 39U;
        record.idempotencyReceiptCount = static_cast<std::uint8_t>(MaxProtectionReceipts);
        record.idempotencyReceipts[0] = {.idempotency = {.keyDigest = digest(90U), .requestDigest = digest(91U)},
            .generation = generation(39U), .command = ProtectionCommandKind::ObserveConnection, .completed = true};
        record.idempotencyReceipts[1] = {.idempotency = {.keyDigest = digest(92U), .requestDigest = digest(93U)},
            .generation = generation(8U), .command = ProtectionCommandKind::StartupObserved,
            .deadlineElapsedMs = marker, .completed = true};
        for (std::size_t i = 2U; i < MaxProtectionReceipts; ++i)
            record.idempotencyReceipts[i] = {.idempotency = {.keyDigest = digest(static_cast<std::uint8_t>(110U + i)), .requestDigest = digest(100U)},
                .generation = generation(9U), .command = ProtectionCommandKind::SetMode, .completed = true};
        expect(!protectionHasAutomaticRestoreAttempt(record) && !protectionHasOrderlyServiceStop(record), "Online witness fixture");
        for (unsigned i = 0U; i < 60U; ++i) {
            const IdempotencyReceipt ordinary{.idempotency = {.keyDigest = digest(static_cast<std::uint8_t>(150U + i)), .requestDigest = digest(101U)},
                .generation = generation(40U), .command = ProtectionCommandKind::SetMode, .completed = true};
            // A full current-generation ring may legitimately refuse more metadata.
            (void)retainProtectionReceipt(record, ordinary);
        }
        const auto encoded = encodeProtectionJournal(record);
        expect(encoded.error == ProtectionError::None, "compacted service marker journal encodes");
        const auto decoded = decodeProtectionJournal(std::span(encoded.bytes.data(), encoded.size));
        expect(decoded.error == ProtectionError::None && !protectionHasAutomaticRestoreAttempt(decoded.record) &&
            !protectionHasOrderlyServiceStop(decoded.record), "eviction resurrected obsolete service marker across durable roundtrip");
    }
}

void automaticRestoreWaitsOnlyForStartupAdmissionWithoutConsumingAttempt()
{
    for (const bool startupDebt : {false, true}) {
        Fixture fixture(ProtectionMode::NoBlocking); seed(fixture, ownedRecord(ProtectionMode::NoBlocking));
        bool recovered = !startupDebt;
        fixture.startupRecovery = [&] { return recovered ? ProtectionError::None : ProtectionError::CleanupRequired; };
        (void)fixture.coordinator.initialize();
        const auto expected = fixture.coordinator.captureGeneration();
        if (!startupDebt) fixture.connectionAdmissionError = ProtectionError::CleanupRequired;
        const auto pending = fixture.coordinator.restoreConnectionAfterUnexpectedRestart(expected);
        expect(pending.automaticRestoreAdmissionPending && fixture.native.resumes == 0 &&
            !protectionHasAutomaticRestoreAttempt(pending.record), "boot admission debt consumed restore attempt or reached native");
        recovered = true; fixture.connectionAdmissionError = ProtectionError::None;
        fixture.retryNow += 6s;
        (void)fixture.coordinator.tick();
        const auto restored = fixture.coordinator.restoreConnectionAfterUnexpectedRestart(expected);
        expect(!restored.automaticRestoreAdmissionPending && restored.error == ProtectionError::None && fixture.native.resumes == 1,
            "bounded admission retry could not restore after cleanup" + describeCoordinator(restored));
    }
}

void skippedIpcRestoreFailureStaysVisibleAndExplicitConnectClearsIt()
{
    Fixture fixture(ProtectionMode::NoBlocking); seed(fixture, ownedRecord(ProtectionMode::NoBlocking));
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "IPC skip init");
    fixture.coordinator.failConnectionRestore(fixture.coordinator.captureGeneration(), ProtectionError::Unavailable);
    (void)fixture.coordinator.observeConnection();
    LocalAgentWireRequest status; status.command = LocalAgentCommand::ProtectionStatus;
    status.context = context("ipc-skip-status", "");
    const auto visible = fixture.coordinator.handle(actor(), status, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(visible.protection && visible.protection->error == ProtectionError::Unavailable && fixture.native.resumes == 0,
        "skipped IPC restore had no stable terminal status");
    startFreshLiveNormal(fixture);
    expect(fixture.coordinator.snapshot().error == ProtectionError::None, "explicit fresh Connect retained old automatic failure");
}

#ifdef _WIN32
class RestoreInverseState final : public IWindowsInversePolicyState {
public:
    WindowsInversePolicyRecord record;
    WindowsInversePolicyLoad load() override { return {WindowsInversePolicyLoadStatus::Loaded, record}; }
    bool save(const WindowsInversePolicyRecord& value) override { record = value; return true; }
};
class RestoreDnsBackend final : public IWindowsInverseDnsBackend {
public:
    std::vector<std::uint8_t> exchange(const WindowsInverseDnsNetwork&, std::span<const std::uint8_t>, bool) override { return {}; }
};

void automaticRestoreComposesSavedSitePolicyDnsAuthorizationAndRacingStop()
{
    for (const auto protectionMode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict})
    for (const auto mode : {SplitTunnelMode::Include, SplitTunnelMode::Exclude})
    for (const unsigned stopTiming : {0U, 1U, 2U}) {
        const bool stopDuringPolicy = stopTiming == 1U, expectStopped = stopTiming != 0U;
        Fixture fixture(protectionMode); seed(fixture, ownedRecord(protectionMode));
        auto policy = std::make_shared<SplitTunnelPolicyStore>();
        auto saved = std::make_shared<RestoreInverseState>();
        saved->record.principal = principal().principalDigest;
        saved->record.policy.mode = mode; saved->record.policy.domains = {"example.test"};
        saved->record.learned = {
            {.address = {.family = WireGuardAddressFamily::Ipv4, .bytes = {104U, 26U, 12U, 205U}}, .prefixLength = 32U},
            {.address = {.family = WireGuardAddressFamily::Ipv4, .bytes = {104U, 26U, 13U, 205U}}, .prefixLength = 32U},
            {.address = {.family = WireGuardAddressFamily::Ipv4, .bytes = {172U, 67U, 74U, 152U}}, .prefixLength = 32U}};
        const auto savedPolicy = saved->record;
        std::vector<std::string> rules;
        WindowsInverseDnsService dns(std::make_shared<RestoreDnsBackend>(), [](const auto&) { return true; },
            {.updateRules = [&](const auto& domains) { rules = domains; return true; }});
        std::atomic<bool> suppressed{false}; bool active = false, stopped = false, injectStop = false;
        unsigned protections = 0U; bool stopAccepted = false;
        // The live Sites Exclude policy initially meets a recovered network
        // leg. Its retry follows a successful pre-coordinator session recover.
        bool networkRecovered = mode != SplitTunnelMode::Exclude;
        struct StartupSession {
            struct Result { bool success; bool succeeded() const { return success; } };
            unsigned recoveries{0U};
            Result recover()
            {
                ++recoveries;
                return {completeWindowsBootstrapProtectionCleanup([] { return WindowsWfpOwnedBlockObservation::Present; }) ==
                    WindowsProtectionRecoveryReleaseFailure::None};
            }
        } startupSession;
        std::atomic<bool> startupSessionComplete{false};
        std::unique_ptr<WindowsInversePolicyService> inverse;
        inverse = std::make_unique<WindowsInversePolicyService>(policy, saved, WindowsInversePolicyOperations{
            .configureApplications = [](const auto&) { return true; },
            .protect = [&](const auto&) {
                ++protections;
                if (!networkRecovered) return false;
                if (injectStop) {
                    injectStop = false;
                    LocalAgentWireRequest stop; stop.command = LocalAgentCommand::ReleaseOwnedProtection;
                    stop.context = context("composed-restore-stop", "composed-restore-stop-key");
                    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
                    stopAccepted = ownerStopAccepted(fixture.coordinator.handle(actor(), stop,
                        fixture.coordinator.captureGeneration(), [] { return legacySession(); }));
                }
                return true;
            },
            .configureDns = [&](const auto& selected) {
                return selected.mode == SplitTunnelMode::Off || selected.domains.empty()
                    ? dns.stopAndDisarm() : dns.start(selected.domains, selected.mode == SplitTunnelMode::Exclude);
            },
            .dnsConnectionAvailable = [&] { return !suppressed.load() && !stopped && active; },
            .noOrphanDns = [&] { return rules.empty(); },
            .dormantStagingAllowed = [&] { return stopped; },
        });
        bool startupPending = !inverse->restore();
        expect(startupPending == (mode == SplitTunnelMode::Exclude), "saved Sites recovery did not exercise old leg admission");
        const auto recoverSession = [&] { return startupSession.recover(); };
        expect(recoverWindowsBootstrapSession(recoverSession, startupSessionComplete), "pre-coordinator native recovery failed");
        networkRecovered = true;
        unsigned startupRetries = 0U;
        fixture.startupRecovery = [&] {
            if (!startupPending) return ProtectionError::None;
            ++startupRetries;
            const bool clean = recoverWindowsBootstrapSession(recoverSession, startupSessionComplete);
            const bool selectors = inverse->restore();
            startupPending = !(clean && selectors);
            return startupPending ? ProtectionError::CleanupRequired : ProtectionError::None;
        };
        fixture.interruptConnectionDns = [&] { stopped = true; suppressed.store(true); dns.interruptAnswers(); };
        fixture.disarmConnectionDns = [&] { suppressed.store(true); dns.interruptAnswers(); return inverse->suspendDns(); };
        fixture.connectionDnsCleanupComplete = [&] { return inverse->dnsCleanupComplete(); };
        fixture.captureConnectionDnsAuthorizationEpoch = [&] { return dns.authorizationEpoch(); };
        fixture.restoreConnectionPolicy = [&](const auto& record, const std::uint64_t epoch) {
            const auto durable = fixture.store.load();
            expect(durable.loaded() && protectionHasAutomaticRestoreAttempt(*durable.record), "DNS authorized before durable restore attempt");
            return restoreWindowsConnectionPolicyForService(record.owner.principalDigest, record.owner.authorizationEpoch,
                epoch, *inverse, dns, suppressed, [&] { return stopped; });
        };
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "composed coordinator startup");
        expect(startupSession.recoveries == 1U && !startupPending &&
            startupRetries == (mode == SplitTunnelMode::Exclude ? 1U : 0U),
            "saved Sites retry repeated completed native recovery or remained pending");
        (void)fixture.coordinator.observeConnection();
        expect(suppressed.load() && (dns.authorizationEpoch() & 1U) && rules.empty(), "disconnected timer did not model interrupted DNS");
        injectStop = stopDuringPolicy;
        const auto expected = fixture.coordinator.captureGeneration();
        if (stopTiming == 2U) {
            LocalAgentWireRequest stop; stop.command = LocalAgentCommand::ReleaseOwnedProtection;
            stop.context = context("saved-sites-stop-before-restore", "saved-sites-stop-before-restore-key");
            stop.protectionMutation = ProtectionMutation{.expected = expected};
            stopAccepted = ownerStopAccepted(fixture.coordinator.handle(actor(), stop,
                expected, [] { return legacySession(); }));
        }
        const auto restored = fixture.coordinator.restoreConnectionAfterUnexpectedRestart(expected);
        if (expectStopped) {
            expect(stopAccepted && fixture.native.resumes == 0 && suppressed.load() && (dns.authorizationEpoch() & 1U),
                "new owner Stop was revoked by automatic DNS authorization");
        } else {
            expect(restored.error == ProtectionError::None && fixture.native.resumes == 1 && !suppressed.load() &&
                (dns.authorizationEpoch() & 1U) == 0U && policy->ownedBy(principal().principalDigest, principal().authorizationEpoch),
                "automatic restore did not reauthorize saved owner policy/DNS");
        }
        active = true;
        dns.setNetwork(WindowsInverseDnsNetwork{.interfaceIndex = 17U,
            .dnsServers = {{.family = WireGuardAddressFamily::Ipv4, .bytes = {10U, 7U, 0U, 1U}}},
            .interfaceLuid = 69U, .sourceAddresses = {{.family = WireGuardAddressFamily::Ipv4, .bytes = {10U, 7U, 0U, 2U}}}});
        expect(inverse->synchronizeDns(), "composed active binding DNS synchronization");
        expect(rules == (expectStopped ? std::vector<std::string>{} : saved->record.policy.domains),
            "restored Sites policy did not start owned DNS on actual binding or restarted it after Stop");
        expect(saved->record == savedPolicy && policy->snapshot() == savedPolicy.policy,
            "saved Sites policy or learned endpoints changed during crash restoration");
        if (!expectStopped) {
            fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true,
                .peerRxObserved = true, .peerRxRequired = true};
            const auto online = fixture.coordinator.observeConnection();
            expect(online.error == ProtectionError::None && online.record.phase == ProtectionPhase::OnlineProtected &&
                !protectionHasAutomaticRestoreAttempt(online.record),
                "restored saved Sites connection did not publish fresh Online");
        } else {
            fixture.retryNow += 6s;
            (void)fixture.coordinator.tick();
            (void)fixture.coordinator.restoreConnectionAfterUnexpectedRestart(fixture.coordinator.captureGeneration());
            expect(fixture.native.resumes == 0 && suppressed.load() && rules.empty() && (dns.authorizationEpoch() & 1U),
                "later timer/restore attempt revived a stopped saved Sites connection");
        }
        expect(protections >= (stopTiming == 2U && mode == SplitTunnelMode::Include ? 1U : 2U),
            "saved policy activation was not exercised");
    }
}
#endif

void serviceRestoreReceiptsSurviveOrdinaryReceiptPressure()
{
    auto record = ownedRecord(ProtectionMode::NoBlocking, ProtectionPhase::IdleOpen);
    record.generation.value = 40U; record.generationFloor = 39U;
    const IdempotencyReceipt attempt{.idempotency = {.keyDigest = digest(90U), .requestDigest = digest(91U)},
        .generation = generation(8U), .command = ProtectionCommandKind::StartupObserved,
        .deadlineElapsedMs = AutomaticRestoreAttemptDeadline, .completed = true};
    expect(retainProtectionReceipt(record, attempt), "attempt receipt fixture");
    for (unsigned i = 0U; i < 60U; ++i) {
        const IdempotencyReceipt ordinary{.idempotency = {.keyDigest = digest(static_cast<std::uint8_t>(110U + i)), .requestDigest = digest(100U)},
            .generation = generation(9U), .command = ProtectionCommandKind::SetMode, .completed = true};
        expect(retainProtectionReceipt(record, ordinary), "ordinary receipt pressure overflow");
    }
    expect(protectionHasAutomaticRestoreAttempt(record), "receipt pressure evicted restart no-loop proof");
}

void originalConnectAuthoritySurvivesAutomaticCleanupButNeverExplicitStop()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "authority fixture init");
        const auto original = fixture.coordinator.captureGeneration();
        startFreshLiveNormal(fixture);
        LocalAgentWireRequest cleanup; cleanup.command = LocalAgentCommand::DisconnectSession;
        cleanup.context = context("authority-network-cleanup", "authority-network-cleanup-key");
        const auto disconnected = fixture.coordinator.handle(actor(), cleanup, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(disconnected.session && disconnected.session->succeeded(), "authority automatic cleanup failed");
        expect(!lastExplicitOwnerStopGeneration(fixture.coordinator.snapshot().record), "automatic cleanup created explicit Stop authority");
        unsigned connects = 0U;
        LocalAgentWireRequest connect; connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("authority-network-reconnect", "authority-network-reconnect-key");
        connect.sessionSelection = sessionSelection(); connect.connectAuthority = original;
        const auto recovered = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] { ++connects; return legacySession(); });
        expect(recovered.session && recovered.session->succeeded() && connects == 1U,
            "automatic cleanup without Stop revoked original Start authority");
        LocalAgentWireRequest stop; stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("authority-other-client-stop", "authority-other-client-stop-key");
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        expect(ownerStopAccepted(fixture.coordinator.handle(actor(31U), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); })),
            "external authority Stop refused");
        expect(fixture.coordinator.tick().error == ProtectionError::None, "external Stop cleanup failed");
        const auto stopped = fixture.coordinator.captureGeneration();
        for (unsigned retry = 0U; retry < 2U; ++retry) {
            connect.context = context("authority-stale-retry-" + std::to_string(retry), "authority-stale-retry-key");
            const auto rejected = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] { ++connects; return legacySession(); });
            expect(rejected.protection && rejected.protection->error == ProtectionError::StaleGeneration &&
                rejected.protection->lastOwnerStop == stopped && connects == 1U,
                "Stop was bypassed by automatic Connect or fresh StaleGeneration admission");
        }
        connect.context = context("authority-new-explicit-start", "authority-new-explicit-start-key"); connect.connectAuthority = stopped;
        const auto restarted = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] { ++connects; return legacySession(); });
        expect(restarted.session && restarted.session->succeeded() && connects == 2U, "new explicit Start after Stop was refused");
        connect.context = context("authority-old-gui-after-other-start", "authority-old-gui-after-other-start-key"); connect.connectAuthority = original;
        const auto oldGui = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] { ++connects; return legacySession(); });
        expect(oldGui.protection && oldGui.protection->error == ProtectionError::StaleGeneration && connects == 2U,
            "later explicit Start laundered the stopped GUI's original authority");
    }
}

void explicitStopWatermarkSurvivesPreferencePressureAndServiceRestart()
{
    Fixture fixture(ProtectionMode::NoBlocking);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "durable authority init");
    const auto original = fixture.coordinator.captureGeneration(); startFreshLiveNormal(fixture);
    LocalAgentWireRequest stop; stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("durable-authority-stop", "durable-authority-stop-key");
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    expect(ownerStopAccepted(fixture.coordinator.handle(actor(), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); })), "durable authority Stop refused");
    expect(fixture.coordinator.tick().error == ProtectionError::None, "durable authority Stop cleanup failed");
    const auto stopped = fixture.coordinator.captureGeneration();
    for (unsigned i = 0U; i < MaxProtectionReceipts * 3U; ++i) {
        LocalAgentWireRequest preference; preference.command = LocalAgentCommand::SetProtectionMode;
        preference.context = context("durable-authority-preference-" + std::to_string(i), "durable-authority-preference-key-" + std::to_string(i));
        preference.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration(), .mode = ProtectionMode::NoBlocking};
        const auto changed = fixture.coordinator.handle(actor(), preference, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(changed.protection && changed.protection->error == ProtectionError::None && changed.protection->lastOwnerStop == stopped,
            "preference pressure erased Stop watermark");
    }
    Fixture afterCrash(ProtectionMode::NoBlocking); afterCrash.io.files = fixture.io.files; afterCrash.io.ownerStop = fixture.io.ownerStop;
    expect(afterCrash.coordinator.initialize().error == ProtectionError::None, "watermark service restart failed");
    unsigned connects = 0U;
    LocalAgentWireRequest connect; connect.command = LocalAgentCommand::ConnectSession; connect.context = context("durable-authority-old-reconnect", "durable-authority-old-reconnect-key");
    connect.sessionSelection = sessionSelection(); connect.connectAuthority = original;
    const auto rejected = afterCrash.coordinator.handle(actor(), connect, afterCrash.coordinator.captureGeneration(), [&] { ++connects; return legacySession(); });
    expect(rejected.protection && rejected.protection->error == ProtectionError::StaleGeneration && rejected.protection->lastOwnerStop == stopped && connects == 0U,
        "service restart replenished stopped automatic authority");
    connect.context = context("durable-authority-new-start", "durable-authority-new-start-key"); connect.connectAuthority = afterCrash.coordinator.captureGeneration();
    afterCrash.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
    const auto fresh = afterCrash.coordinator.handle(actor(), connect, afterCrash.coordinator.captureGeneration(), [&] { ++connects; return legacySession(); });
    expect(fresh.session && fresh.session->succeeded() && connects == 1U &&
        lastExplicitOwnerStopGeneration(afterCrash.coordinator.snapshot().record) == stopped, "fresh Start erased watermark or failed after restart");
}

void externalMaintenanceRestartRevokesOnlyTheOldConnectAuthority()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        for (const auto reason : {ProtectionReleaseReason::AdministrativeRecovery, ProtectionReleaseReason::Uninstall}) {
            for (const bool crashBeforeCleanup : {false, true}) {
                Fixture fixture(mode);
                expect(fixture.coordinator.initialize().error == ProtectionError::None, "administrative authority init");
                const auto original = fixture.coordinator.captureGeneration();
                startFreshLiveNormal(fixture);
                const auto current = fixture.store.load();
                expect(current.loaded(), "administrative cleanup source journal unavailable");
                const auto intent = prepareWindowsProtectionUninstallIntent(*current.record, reason,
                    WindowsProtectionMaintenanceOrigin::ExternalAdministrative);
                expect(intent.has_value(), "administrative cleanup preparation failed");
                const auto prepared = fixture.store.saveRecord(*intent, current.stamp);
                expect(prepared.saved(), "administrative cleanup intent was not durable");
                if (!crashBeforeCleanup) {
                    const auto complete = completeWindowsProtectionUninstallIntent(*intent, true, false,
                        WindowsProtectionMaintenanceOrigin::ExternalAdministrative);
                    expect(complete && fixture.store.saveRecord(*complete, prepared.stamp).saved(),
                        "verified administrative cleanup was not durable");
                }
                Fixture restarted(mode); restarted.io.files = fixture.io.files; restarted.io.ownerStop = fixture.io.ownerStop;
                const auto initialized = restarted.coordinator.initialize();
                expect(initialized.error == ProtectionError::None, "administrative cleanup restart failed");
                LocalAgentWireRequest status; status.command = LocalAgentCommand::ProtectionStatus;
                status.context = context("administrative-restart-status");
                const auto observed = restarted.coordinator.handle(actor(), status, restarted.coordinator.captureGeneration(), [] { return legacySession(); });
                expect(observed.protection && observed.protection->available &&
                    observed.protection->lastOwnerStop == intent->generation,
                    "successful status across administrative restart left old Connect authority valid");
                unsigned connects = 0U;
                LocalAgentWireRequest connect; connect.command = LocalAgentCommand::ConnectSession;
                connect.context = context("administrative-old-reconnect", "administrative-old-reconnect-key");
                connect.sessionSelection = sessionSelection(); connect.connectAuthority = original;
                const auto denied = restarted.coordinator.handle(actor(), connect, restarted.coordinator.captureGeneration(), [&] { ++connects; return legacySession(); });
                expect(denied.protection && denied.protection->error == ProtectionError::StaleGeneration &&
                    denied.protection->lastOwnerStop == intent->generation && connects == 0U,
                    "old authority reached native Connect after external administrative cleanup");
                connect.context = context("administrative-new-explicit-start", "administrative-new-explicit-start-key");
                connect.connectAuthority = restarted.coordinator.captureGeneration();
                restarted.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
                const auto accepted = restarted.coordinator.handle(actor(), connect, restarted.coordinator.captureGeneration(), [&] { ++connects; return legacySession(); });
                expect(accepted.session && accepted.session->succeeded() && connects == 1U,
                    "external maintenance revocation prevented a fresh explicit Start");
            }
        }
    }
}

void independentStopAfterAuthorityCheckFencesTheConnectReservation()
{
    Fixture fixture(ProtectionMode::NoBlocking);
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "reservation authority init");
    const auto original = fixture.coordinator.captureGeneration();
    bool stopped = false; unsigned connects = 0U;
    fixture.native.onSelectionProof = [&] {
        if (stopped) return;
        stopped = true;
        LocalAgentWireRequest stop; stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("reservation-racing-stop", "reservation-racing-stop-key");
        stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
        expect(ownerStopAccepted(fixture.coordinator.handle(actor(31U), stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); })),
            "Stop after authority check was refused");
    };
    LocalAgentWireRequest connect; connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("reservation-racing-connect", "reservation-racing-connect-key"); connect.sessionSelection = sessionSelection(); connect.connectAuthority = original;
    (void)fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] { ++connects; return legacySession(); });
    fixture.native.onSelectionProof = {};
    expect(stopped && connects == 0U, "Stop after authority check allowed native Connect");
    (void)fixture.coordinator.tick();
    const auto retry = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] { ++connects; return legacySession(); });
    expect(retry.protection && retry.protection->error == ProtectionError::StaleGeneration && connects == 0U,
        "StaleGeneration retry crossed a Stop accepted before reservation");
}

void crossPrincipalStopWatermarkIsBoundedAndRevokedConnectCannotRebindScope()
{
    Fixture fixture(ProtectionMode::NoBlocking);
    fixture.native.userScopes = true; fixture.native.cleanHandoffProof = true;
    expect(fixture.coordinator.initialize().error == ProtectionError::None, "cross-principal watermark init");
    const auto a = actor(); const auto b = actor(31U, 11U, 21U); const auto excluded = actor(32U, 12U, 22U);
    const auto original = fixture.coordinator.captureGeneration(); startFreshLiveNormal(fixture);
    LocalAgentWireRequest stop; stop.command = LocalAgentCommand::ReleaseOwnedProtection;
    stop.context = context("cross-principal-stop", "cross-principal-stop-key");
    stop.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
    expect(ownerStopAccepted(fixture.coordinator.handle(a, stop, fixture.coordinator.captureGeneration(), [] { return legacySession(); })),
        "cross-principal original owner Stop failed");
    expect(fixture.coordinator.tick().error == ProtectionError::None, "cross-principal Stop cleanup failed");
    const auto stopped = fixture.coordinator.captureGeneration();
    unsigned connectAdmissions = 0U, enrollmentReads = 0U, legacyConnects = 0U;
    fixture.native.onAdmit = [&](const AuthenticatedDiagnosticActor& caller, const LocalAgentWireRequest& request,
        const JournalRecord& record, const Generation&) {
        if (caller.principalKey() == excluded.principalKey()) return ProtectionError::Unauthorized;
        if (request.command == LocalAgentCommand::ProtectionStatus) { ++enrollmentReads; return ProtectionError::None; }
        if (request.command == LocalAgentCommand::ConnectSession) {
            ++connectAdmissions;
            if (!isZeroDigest(record.owner.principalDigest) && record.owner.principalDigest != caller.principalKey() &&
                !canWindowsUserIdleHandoff(record, true, true)) return ProtectionError::MachineBusy;
        }
        return ProtectionError::None;
    };
    LocalAgentWireRequest connect; connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("cross-principal-revoked-before-handoff", "cross-principal-revoked-before-handoff-key");
    connect.sessionSelection = sessionSelection(); connect.connectAuthority = original;
    const auto beforeHandoff = fixture.coordinator.snapshot().record;
    const auto oldPrepares = fixture.native.prepareScopeCalls; const auto oldWrites = fixture.io.writes.size();
    auto stale = fixture.coordinator.handle(b, connect, fixture.coordinator.captureGeneration(), [&] { ++legacyConnects; return legacySession(); });
    expect(stale.protection && !stale.protection->available && validProtectionSnapshot(*stale.protection) &&
        stale.protection->error == ProtectionError::StaleGeneration && stale.protection->lastOwnerStop == stopped &&
        stale.protection->generation == stopped && connectAdmissions == 0U && legacyConnects == 0U &&
        fixture.native.prepareScopeCalls == oldPrepares && fixture.io.writes.size() == oldWrites &&
        digestJournalRecord(fixture.coordinator.snapshot().record) == digestJournalRecord(beforeHandoff),
        "revoked cross-principal authority reached Connect admission, durable owner handoff or native scope binding");
    connect.context = context("cross-principal-new-start", "cross-principal-new-start-key"); connect.connectAuthority = stopped;
    const auto started = fixture.coordinator.handle(b, connect, fixture.coordinator.captureGeneration(), [&] { ++legacyConnects; return legacySession(); });
    expect(started.session && started.session->succeeded() && legacyConnects == 1U &&
        fixture.coordinator.snapshot().record.owner.principalDigest == b.principalKey(), "new principal Start after Stop failed");
    const auto newer = fixture.coordinator.snapshot().record;
    const auto prepares = fixture.native.prepareScopeCalls; const auto writes = fixture.io.writes.size();
    const auto arms = fixture.native.arms; const auto stops = fixture.native.stops; const auto releases = fixture.native.releases;
    const auto admittedConnects = connectAdmissions;
    LocalAgentWireRequest status; status.command = LocalAgentCommand::ProtectionStatus;
    status.context = context("cross-principal-old-gui-status", "");
    const auto bounded = [&](const ProtectionSnapshot& value, const ProtectionError error) {
        return !value.available && validProtectionSnapshot(value) && value.error == error && value.lastOwnerStop == stopped &&
            value.generation == stopped && value.mode == ProtectionMode::NoBlocking && value.phase == ProtectionPhase::IdleOpen &&
            value.observed == ProtectionObservation::Unknown && !value.capabilities.status && !value.capabilities.mode &&
            !value.capabilities.guardedEngineAvailable && !value.reconnectEpoch;
    };
    const auto ordinary = fixture.coordinator.handle(a, status, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(ordinary.protection && bounded(*ordinary.protection, ProtectionError::MachineBusy),
        "ordinary enrolled old-owner status hid Stop watermark or exposed current owner/session metadata");
    const auto denied = fixture.coordinator.handle(excluded, status, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(denied.protection && !denied.protection->available && !denied.protection->lastOwnerStop &&
        denied.protection->error == ProtectionError::Unauthorized, "unenrolled status caller learned Stop watermark");
    std::promise<void> entered, retire;
    const auto retirement = retire.get_future().share();
    auto busy = std::async(std::launch::async, [&] {
        fixture.coordinator.runSerializedNative([&] { entered.set_value(); retirement.wait(); });
    });
    if (entered.get_future().wait_for(2s) != std::future_status::ready) {
        retire.set_value(); busy.wait(); expect(false, "cross-principal busy status fixture did not hold coordinator");
    }
    const auto fast = fixture.coordinator.handle(a, status, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
    const auto deniedFast = fixture.coordinator.ownerReleaseStatus(excluded);
    retire.set_value(); busy.get();
    expect(fast.protection && bounded(*fast.protection, ProtectionError::MachineBusy) &&
        !deniedFast.available && !deniedFast.lastOwnerStop && deniedFast.error == ProtectionError::Unauthorized,
        "busy/independent old-owner status lost minimal marker or bypassed enrollment");
    connect.context = context("cross-principal-old-gui-reconnect", "cross-principal-old-gui-reconnect-key"); connect.connectAuthority = original;
    stale = fixture.coordinator.handle(a, connect, fixture.coordinator.captureGeneration(), [&] { ++legacyConnects; return legacySession(); });
    expect(stale.protection && bounded(*stale.protection, ProtectionError::StaleGeneration) &&
        connectAdmissions == admittedConnects && legacyConnects == 1U && enrollmentReads >= 4U &&
        fixture.native.prepareScopeCalls == prepares && fixture.io.writes.size() == writes &&
        fixture.native.arms == arms && fixture.native.stops == stops && fixture.native.releases == releases &&
        digestJournalRecord(fixture.coordinator.snapshot().record) == digestJournalRecord(newer),
        "old GUI reconnect or marker reads mutated another principal's newer session");
}

void futureOwnerObtainsOnlyExplicitCleanHandoffAuthorityIncludingOldSchemaThree()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal}) {
        Fixture original(mode);
        expect(original.coordinator.initialize().error == ProtectionError::None, "explicit handoff original init");
        const auto oldAutomatic = original.coordinator.captureGeneration();
        startFreshLiveNormal(original);
        LocalAgentWireRequest stop; stop.command = LocalAgentCommand::ReleaseOwnedProtection;
        stop.context = context("explicit-handoff-stop", "explicit-handoff-stop-key");
        stop.protectionMutation = ProtectionMutation{.expected = original.coordinator.captureGeneration()};
        expect(ownerStopAccepted(original.coordinator.handle(actor(), stop, original.coordinator.captureGeneration(), [] { return legacySession(); })),
            "explicit handoff original Stop refused");
        expect(original.coordinator.tick().error == ProtectionError::None, "explicit handoff original Stop cleanup failed");
        const auto stopped = original.coordinator.snapshot().record;
        for (const bool oldSchema : {false, true}) {
            auto clean = stopped;
            if (oldSchema) {
                const auto end = std::remove_if(clean.idempotencyReceipts.begin(),
                    clean.idempotencyReceipts.begin() + clean.idempotencyReceiptCount, protectionReceiptIsExplicitOwnerStopMarker);
                clean.idempotencyReceiptCount = static_cast<std::uint8_t>(end - clean.idempotencyReceipts.begin());
                std::fill(end, clean.idempotencyReceipts.end(), IdempotencyReceipt{});
                expect(clean.schema == 3U && !lastExplicitOwnerStopGeneration(clean), "old schema fixture retained new watermark");
            }
            Fixture fixture(mode); fixture.native.userScopes = true; fixture.native.cleanHandoffProof = true;
            seed(fixture, clean);
            expect(fixture.coordinator.initialize().error == ProtectionError::None, "explicit handoff restart init");
            const auto b = actor(31U, 11U, 21U); const auto excluded = actor(32U, 12U, 22U);
            unsigned handoffAdmissions = 0U, nativeConnects = 0U;
            bool enrollmentRevoked = false, connectAdmissionRevoked = false;
            fixture.native.onAdmit = [&](const AuthenticatedDiagnosticActor& caller, const LocalAgentWireRequest& request,
                const JournalRecord& record, const Generation&) {
                if (enrollmentRevoked || caller.principalKey() == excluded.principalKey()) return ProtectionError::Unauthorized;
                if (request.command == LocalAgentCommand::ConnectSession) {
                    ++handoffAdmissions;
                    if (connectAdmissionRevoked) return ProtectionError::Unauthorized;
                    if (record.owner.principalDigest != caller.principalKey() && !canWindowsUserIdleHandoff(record, true, true))
                        return ProtectionError::MachineBusy;
                }
                return ProtectionError::None;
            };
            if (oldSchema) {
                LocalAgentWireRequest stale; stale.command = LocalAgentCommand::ConnectSession;
                stale.context = context("old-schema-before-handoff-stale", "old-schema-before-handoff-key");
                stale.sessionSelection = sessionSelection(); stale.connectAuthority = oldAutomatic;
                const auto preGrant = fixture.coordinator.handle(actor(), stale, fixture.coordinator.captureGeneration(),
                    [&] { ++nativeConnects; return legacySession(); });
                expect(preGrant.protection && preGrant.protection->error == ProtectionError::StaleGeneration &&
                    nativeConnects == 0U && handoffAdmissions == 0U &&
                    lastExplicitOwnerStopGeneration(fixture.coordinator.snapshot().record) == stopped.generation,
                    "old schema-3 owner automatic authority survived restart before B explicit Start queried a grant");
            }
            LocalAgentWireRequest status; status.command = LocalAgentCommand::ProtectionStatus;
            status.context = context("future-owner-ordinary-status", ""); status.includeConnectAuthority = true;
            const auto ordinary = fixture.coordinator.handle(b, status, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
            expect(ordinary.protection && !ordinary.protection->available && !ordinary.protection->explicitStartAuthority,
                "automatic status minted a future owner's explicit Start authority");
            status.explicitStartAuthorityRequest = true;
            const auto denied = [&](const AuthenticatedDiagnosticActor& caller) {
                const auto response = fixture.coordinator.handle(caller, status, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
                return response.protection && !response.protection->available && !response.protection->explicitStartAuthority &&
                    response.protection->generation == Generation{} && !response.protection->lastOwnerStop;
            };
            expect(denied(excluded), "excluded future owner learned a grant or former owner epoch");
            fixture.native.cleanHandoffProof = false;
            expect(denied(b), "unknown machine debt granted explicit handoff authority");
            fixture.native.cleanHandoffProof = true;
            fixture.connectionAdmissionError = ProtectionError::CleanupRequired;
            expect(denied(b), "pending startup debt granted explicit handoff authority");
            fixture.connectionAdmissionError = ProtectionError::None;
            enrollmentRevoked = true; expect(denied(b), "revoked enrollment granted explicit handoff authority"); enrollmentRevoked = false;
            connectAdmissionRevoked = true; expect(denied(b), "failed fresh Connect admission granted handoff authority"); connectAdmissionRevoked = false;
            const auto bindings = fixture.native.prepareScopeCalls, arms = fixture.native.arms, stops = fixture.native.stops;
            const auto owner = fixture.coordinator.snapshot().record.owner;
            const auto granted = fixture.coordinator.handle(b, status, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
            expect(granted.protection && validProtectionSnapshot(*granted.protection) && !granted.protection->available &&
                granted.protection->explicitStartAuthority == fixture.coordinator.captureGeneration() &&
                granted.protection->error == ProtectionError::None && granted.protection->generation == Generation{} &&
                !granted.protection->lastOwnerStop && !granted.protection->reconnectEpoch &&
                !granted.protection->capabilities.status && !granted.protection->capabilities.mode &&
                fixture.native.prepareScopeCalls == bindings && fixture.native.arms == arms && fixture.native.stops == stops &&
                fixture.coordinator.snapshot().record.owner == owner && handoffAdmissions >= 2U,
                "future owner grant exposed prior owner status, skipped fresh admission or performed owner/native effects");
            expect(lastExplicitOwnerStopGeneration(fixture.coordinator.snapshot().record) == stopped.generation &&
                fixture.store.load().loaded() &&
                lastExplicitOwnerStopGeneration(*fixture.store.load().record) == stopped.generation,
                "explicit handoff grant did not durably preserve/migrate the schema-3 Stop watermark");
            LocalAgentWireRequest connect; connect.command = LocalAgentCommand::ConnectSession;
            connect.context = context("future-owner-stale-connect", "future-owner-stale-key");
            connect.sessionSelection = sessionSelection(); connect.connectAuthority = oldAutomatic;
            const auto stale = fixture.coordinator.handle(b, connect, fixture.coordinator.captureGeneration(), [&] { ++nativeConnects; return legacySession(); });
            expect(stale.protection && stale.protection->error == ProtectionError::StaleGeneration && nativeConnects == 0U,
                "private handoff grant replenished a pre-Stop automatic authority");
            connect.context = context("future-owner-explicit-connect", "future-owner-explicit-key");
            connect.connectAuthority = granted.protection->explicitStartAuthority;
            fixture.native.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true};
            const auto connected = fixture.coordinator.handle(b, connect, fixture.coordinator.captureGeneration(), [&] { ++nativeConnects; return legacySession(); });
            expect(connected.session && connected.session->succeeded() && nativeConnects == 1U &&
                fixture.coordinator.snapshot().record.owner.principalDigest == b.principalKey(),
                "fresh future-owner Start did not pass ordinary Connect handoff");
            connect.context = context("former-owner-stale-connect", "former-owner-stale-key"); connect.connectAuthority = oldAutomatic;
            const auto former = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] { ++nativeConnects; return legacySession(); });
            expect(former.protection && former.protection->error == ProtectionError::StaleGeneration && nativeConnects == 1U,
                "new owner handoff revived the former owner's automatic authority");
        }
    }
}

void explicitHandoffAuthorityRefusesBusyStrictAndFailedWatermarkPersistence()
{
    const auto cleanOldRecord = [](const ProtectionMode mode) {
        auto record = ownedRecord(mode, ProtectionPhase::IdleOpen);
        record.resumeSelection.reset();
        record.idempotencyReceiptCount = 1U;
        record.idempotencyReceipts[0] = {.idempotency = {.keyDigest = digest(90U), .requestDigest = digest(91U)},
            .generation = record.generation, .command = ProtectionCommandKind::Release,
            .responseDigest = digest(92U), .completed = true};
        return record;
    };
    const auto b = actor(31U, 11U, 21U);
    LocalAgentWireRequest status; status.command = LocalAgentCommand::ProtectionStatus;
    status.context = context("private-handoff-negative-status", "");
    status.includeConnectAuthority = true; status.explicitStartAuthorityRequest = true;
    for (unsigned failedWrite = 0U; failedWrite != 2U; ++failedWrite) {
        Fixture fixture(ProtectionMode::NoBlocking);
        fixture.native.userScopes = true; fixture.native.cleanHandoffProof = true;
        const auto clean = cleanOldRecord(ProtectionMode::NoBlocking); seed(fixture, clean);
        if (failedWrite == 1U) fixture.io.writeFaults.push_back(WindowsProtectionStateFileIoError::None);
        fixture.io.writeFaults.push_back(WindowsProtectionStateFileIoError::StorageFailure);
        expect(fixture.coordinator.initialize().error != ProtectionError::None, "failed migration initialization claimed durable authority");
        const auto result = fixture.coordinator.handle(b, status, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(result.protection && !result.protection->explicitStartAuthority && !result.protection->available &&
            result.protection->generation == Generation{} && !result.protection->lastOwnerStop &&
            result.protection->error != ProtectionError::None && fixture.native.prepareScopeCalls == 0 &&
            fixture.coordinator.snapshot().record.owner == clean.owner,
            "failed watermark persistence granted authority, leaked former owner or bound credentials");
        auto staleAuthority = clean.generation; --staleAuthority.value;
        LocalAgentWireRequest connect; connect.command = LocalAgentCommand::ConnectSession;
        connect.context = context("migration-failure-stale-connect", "migration-failure-stale-key");
        connect.sessionSelection = sessionSelection(); connect.connectAuthority = staleAuthority;
        unsigned connects = 0U;
        const auto stale = fixture.coordinator.handle(actor(), connect, fixture.coordinator.captureGeneration(), [&] { ++connects; return legacySession(); });
        expect(connects == 0U && (!stale.session || !stale.session->succeeded()),
            "failed migration let old automatic authority reach native Connect");
        Fixture restarted(ProtectionMode::NoBlocking);
        restarted.io.files = fixture.io.files; restarted.io.ownerStop = fixture.io.ownerStop;
        restarted.native.userScopes = true; restarted.native.cleanHandoffProof = true;
        (void)restarted.coordinator.initialize();
        const auto afterCrash = restarted.coordinator.handle(b, status, restarted.coordinator.captureGeneration(), [] { return legacySession(); });
        expect(afterCrash.protection && (!afterCrash.protection->explicitStartAuthority ||
            (restarted.store.load().loaded() && lastExplicitOwnerStopGeneration(*restarted.store.load().record))),
            "restart granted authority without a durable migrated Stop watermark");
    }
    Fixture newer(ProtectionMode::NoBlocking); newer.native.userScopes = true; newer.native.cleanHandoffProof = true;
    auto laterRelease = cleanOldRecord(ProtectionMode::NoBlocking);
    auto oldStop = laterRelease.generation; --oldStop.value;
    laterRelease.idempotencyReceipts[laterRelease.idempotencyReceiptCount++] = {
        .idempotency = {.keyDigest = digest(93U), .requestDigest = digest(94U)}, .generation = oldStop,
        .command = ProtectionCommandKind::Release, .deadlineElapsedMs = ExplicitOwnerStopDeadline, .completed = true};
    seed(newer, laterRelease);
    expect(newer.coordinator.initialize().error == ProtectionError::None &&
        lastExplicitOwnerStopGeneration(newer.coordinator.snapshot().record) == laterRelease.generation,
        "later authenticated completed Release failed to strengthen an older pinned watermark");
    LocalAgentWireRequest formerConnect; formerConnect.command = LocalAgentCommand::ConnectSession;
    formerConnect.context = context("migration-old-marker-stale-connect", "migration-old-marker-stale-key");
    formerConnect.sessionSelection = sessionSelection(); formerConnect.connectAuthority = oldStop;
    unsigned staleConnects = 0U;
    const auto former = newer.coordinator.handle(actor(), formerConnect, newer.coordinator.captureGeneration(),
        [&] { ++staleConnects; return legacySession(); });
    expect(former.protection && former.protection->error == ProtectionError::StaleGeneration && staleConnects == 0U,
        "older marker admitted stale authority from before the later completed Release");
    Fixture overflow(ProtectionMode::NoBlocking); overflow.native.userScopes = true; overflow.native.cleanHandoffProof = true;
    auto full = cleanOldRecord(ProtectionMode::NoBlocking);
    for (std::size_t i = 1U; i < MaxProtectionReceipts; ++i) {
        full.idempotencyReceipts[i] = {.idempotency = {.keyDigest = digest(static_cast<std::uint8_t>(100U + i)), .requestDigest = digest(95U)},
            .generation = full.generation, .command = ProtectionCommandKind::SetMode, .completed = true};
    }
    full.idempotencyReceiptCount = MaxProtectionReceipts;
    expect(validProtectionJournalRecord(full), "bounded current-generation cache fixture invalid");
    seed(overflow, full);
    expect(overflow.coordinator.initialize().error == ProtectionError::Overflow, "full cache migration unexpectedly granted durable authority");
    const auto deniedOverflow = overflow.coordinator.handle(b, status, overflow.coordinator.captureGeneration(), [] { return legacySession(); });
    formerConnect.connectAuthority = oldStop;
    const auto overflowConnect = overflow.coordinator.handle(actor(), formerConnect, overflow.coordinator.captureGeneration(),
        [&] { ++staleConnects; return legacySession(); });
    expect(deniedOverflow.protection && !deniedOverflow.protection->explicitStartAuthority &&
        staleConnects == 0U && (!overflowConnect.session || !overflowConnect.session->succeeded()) && overflow.native.prepareScopeCalls == 0,
        "bounded migration overflow admitted an explicit grant, old automatic Connect or native scope binding");
    Fixture strict(ProtectionMode::Strict); strict.native.userScopes = true; strict.native.cleanHandoffProof = true;
    seed(strict, cleanOldRecord(ProtectionMode::Strict));
    expect(strict.coordinator.initialize().error == ProtectionError::None, "Strict clean-owner admission init");
    const auto deniedStrict = strict.coordinator.handle(b, status, strict.coordinator.captureGeneration(), [] { return legacySession(); });
    expect(deniedStrict.protection && !deniedStrict.protection->explicitStartAuthority && !deniedStrict.protection->available,
        "explicit Start handshake weakened the existing Strict owner-handoff policy");
    Fixture busy(ProtectionMode::NoBlocking); busy.native.userScopes = true; busy.native.cleanHandoffProof = true;
    seed(busy, cleanOldRecord(ProtectionMode::NoBlocking));
    expect(busy.coordinator.initialize().error == ProtectionError::None, "busy explicit Start admission init");
    std::promise<void> entered, retire;
    const auto retired = retire.get_future().share();
    auto held = std::async(std::launch::async, [&] {
        busy.coordinator.runSerializedNative([&] { entered.set_value(); retired.wait(); });
    });
    if (entered.get_future().wait_for(2s) != std::future_status::ready) {
        retire.set_value(); held.wait(); expect(false, "busy explicit Start fixture did not hold coordinator");
    }
    const auto deferred = busy.coordinator.handle(b, status, busy.coordinator.captureGeneration(), [] { return legacySession(); });
    retire.set_value(); held.get();
    expect(deferred.protection && !deferred.protection->explicitStartAuthority && !deferred.protection->available,
        "busy cached status minted authority without fresh serialized native/debt proof");
}

void sessionStatusCannotRecreateIntentAfterOrDuringExplicitStop()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        Fixture fixture(mode);
        expect(fixture.coordinator.initialize().error == ProtectionError::None, "sanitized session status init");
        startFreshLiveNormal(fixture);
        LocalAgentWireRequest status; status.command = LocalAgentCommand::SessionStatus;
        status.context = context("11111111-1111-4111-8111-111111111111", "");
        unsigned reads = 0U;
        const auto live = fixture.coordinator.handle(actor(), status, fixture.coordinator.captureGeneration(), [&] { ++reads; return legacySession(); });
        expect(live.session && live.session->succeeded() && live.session->state == LocalAgentConnectionState::Connected && reads == 1U,
            "requested live session status was suppressed without Stop");
        const auto stop = [&](const std::string& key) {
            LocalAgentWireRequest request; request.command = LocalAgentCommand::ReleaseOwnedProtection;
            request.context = context(key, key + "-key"); request.protectionMutation = ProtectionMutation{.expected = fixture.coordinator.captureGeneration()};
            expect(ownerStopAccepted(fixture.coordinator.handle(actor(31U), request, fixture.coordinator.captureGeneration(), [] { return legacySession(); })),
                "session status external Stop refused");
        };
        stop("status-stop-before-read");
        expect(fixture.coordinator.tick().error == ProtectionError::None, "session status completed Stop cleanup failed");
        const auto stopped = fixture.coordinator.handle(actor(), status, fixture.coordinator.captureGeneration(), [&] { ++reads; return legacySession(); });
        expect(stopped.session && stopped.session->succeeded() && stopped.session->state == LocalAgentConnectionState::Disconnected &&
            !stopped.session->selection && reads == 1U, "completed Stop exposed stale native Connected status");
        const auto start = [&](const std::string& key) {
            LocalAgentWireRequest request; request.command = LocalAgentCommand::ConnectSession;
            request.context = context(key, key + "-key"); request.sessionSelection = sessionSelection();
            request.connectAuthority = fixture.coordinator.captureGeneration();
            const auto result = fixture.coordinator.handle(actor(), request, fixture.coordinator.captureGeneration(), [] { return legacySession(); });
            expect(result.session && result.session->succeeded(), "new Start failed after sanitized Stop status");
        };
        start("status-new-explicit-start");
        const auto returned = fixture.coordinator.handle(actor(), status, fixture.coordinator.captureGeneration(), [&] { ++reads; return legacySession(); });
        expect(returned.session && returned.session->succeeded() && returned.session->state == LocalAgentConnectionState::Connected && reads == 2U,
            "new explicit Start's native session remained suppressed");
        const auto during = fixture.coordinator.handle(actor(), status, fixture.coordinator.captureGeneration(), [&] {
            ++reads; stop("status-stop-during-native-read"); return legacySession();
        });
        expect(during.session && !during.session->succeeded() && during.session->error == LocalAgentError::Rejected &&
            during.session->sessionError == LocalAgentSessionError::CleanupFailure &&
            during.session->state == LocalAgentConnectionState::Disconnected && !during.session->selection && reads == 3U,
            "Stop during native status read exposed Connected or claimed pending cleanup was clean");
        expect(decodeLocalAgentResponse(encodeLocalAgentResponse(during)).decoded(), "pending status sanitation broke wire response shape");
        expect(fixture.coordinator.tick().error == ProtectionError::None, "Stop during status cleanup failed");
        const auto clean = fixture.coordinator.handle(actor(), status, fixture.coordinator.captureGeneration(), [&] { ++reads; return legacySession(); });
        expect(clean.session && clean.session->succeeded() && clean.session->state == LocalAgentConnectionState::Disconnected && reads == 3U,
            "settled Stop status did not become clean Disconnected");
        start("status-second-new-explicit-start");
    }
    Fixture unmanaged(ProtectionMode::NoBlocking);
    unmanaged.native.available = false; unmanaged.native.unmanagedAvailable = true;
    expect(unmanaged.coordinator.initialize().error == ProtectionError::None, "unmanaged status control init");
    LocalAgentWireRequest connect; connect.command = LocalAgentCommand::ConnectSession;
    connect.context = context("unmanaged-live-status-start", "unmanaged-live-status-start-key"); connect.sessionSelection = unmanagedAwgSelection();
    connect.connectAuthority = unmanaged.coordinator.captureGeneration();
    const auto connected = unmanaged.coordinator.handle(actor(), connect, unmanaged.coordinator.captureGeneration(), [&] {
        auto result = legacySession(); result.session->selection = unmanagedAwgSelection(); return result;
    });
    expect(connected.session && connected.session->succeeded() && unmanaged.coordinator.snapshot().record.legacyUnmanagedSession &&
        unmanaged.coordinator.snapshot().record.phase == ProtectionPhase::IdleOpen, "unmanaged IdleOpen live control did not connect");
    LocalAgentWireRequest status; status.command = LocalAgentCommand::SessionStatus; status.context = context("unmanaged-live-status", "");
    unsigned reads = 0U;
    const auto observed = unmanaged.coordinator.handle(actor(), status, unmanaged.coordinator.captureGeneration(), [&] {
        ++reads; auto result = legacySession(); result.session->selection = unmanagedAwgSelection(); return result;
    });
    expect(observed.session && observed.session->succeeded() && observed.session->state == LocalAgentConnectionState::Connected && reads == 1U,
        "SessionStatus sanitation erased a live unmanaged IdleOpen session without Stop");
}

} // namespace

int main(int argc, char** argv)
{
    std::size_t attempted = 0U, failures = 0U;
    const auto run = [&](const char* name, const auto& test) {
        ++attempted;
        std::cout << "[RUN] " << name << std::endl;
        try {
            test();
            std::cout << "[PASS] " << name << std::endl;
        } catch (const std::exception& ex) {
            ++failures;
            std::cerr << "[FAIL] " << name << ": " << ex.what() << std::endl;
        }
    };
    if (argc == 2 && std::string(argv[1]) == "--owner-stop-dns") {
        run("ownerStopConfirmsDelayedConnectionDnsCleanup", ownerStopConfirmsDelayedConnectionDnsCleanup);
        run("ownerStopKeepsDelegatedDnsCleanupPendingUntilTheWorkerReportsFailure", ownerStopKeepsDelegatedDnsCleanupPendingUntilTheWorkerReportsFailure);
        run("ownedDnsDebtCannotCompleteStopAndRetriesWithoutRearming", ownedDnsDebtCannotCompleteStopAndRetriesWithoutRearming);
        return failures == 0U ? 0 : 1;
    }
    if (argc == 2 && std::string(argv[1]) == "--owner-stop-escalation") {
        run("ownerStopEscalatesPersistentOpenCleanupDebt", ownerStopEscalatesPersistentOpenCleanupDebt);
        return failures == 0U ? 0 : 1;
    }
    if (argc == 2 && std::string(argv[1]) == "--r5-legacy-replay") {
        run("r5Legacy042PendingStopMigratesBeforeStartupAndAdmitsOnlyFreshStart", r5Legacy042PendingStopMigratesBeforeStartupAndAdmitsOnlyFreshStart);
        run("r5Legacy042OrderedStartSurvivesButHigherFloorAloneDoesNotDefeatStop", r5Legacy042OrderedStartSurvivesButHigherFloorAloneDoesNotDefeatStop);
        run("r5Legacy042MigrationWriteFailureKeepsInternetOpenAndStopWorking", r5Legacy042MigrationWriteFailureKeepsInternetOpenAndStopWorking);
#ifdef _WIN32
        run("r5Legacy042BootstrapNeverTreatsConfirmedStopAsAbsence", r5Legacy042BootstrapNeverTreatsConfirmedStopAsAbsence);
        run("r5Legacy042ObservationOnlySnapshotDoesNotMigrateOrGrantNoStop", r5Legacy042ObservationOnlySnapshotDoesNotMigrateOrGrantNoStop);
#endif
        std::cout << "[SUMMARY] total=" << attempted << " passed=" << attempted - failures << " failed=" << failures << std::endl;
        return failures == 0U ? 0 : 1;
    }
    if (argc == 2 && std::string(argv[1]) == "--r4-retry-writer-shutdown") {
        run("r4RetryWriterCannotHoldTimerJoinOrServiceStopped", r4RetryWriterCannotHoldTimerJoinOrServiceStopped);
        std::cout << "[SUMMARY] total=" << attempted << " passed=" << attempted - failures << " failed=" << failures << std::endl;
        return failures == 0U ? 0 : 1;
    }
    if (argc == 2 && std::string(argv[1]) == "--r4-unknown-floor-replay") {
        run("r4UncachedFloorOutageStopSurvivesCrashWithoutFreshStart", r4UncachedFloorOutageStopSurvivesCrashWithoutFreshStart);
        run("r4UncachedFloorWriterFencesStartAcrossStoresUntilPublicationEnds", r4UncachedFloorWriterFencesStartAcrossStoresUntilPublicationEnds);
        run("r4FailedUncachedFloorLeafIsOneShotUntilExactMainBinding", r4FailedUncachedFloorLeafIsOneShotUntilExactMainBinding);
        std::cout << "[SUMMARY] total=" << attempted << " passed=" << attempted - failures << " failed=" << failures << std::endl;
        return failures == 0U ? 0 : 1;
    }
    if (argc == 2 && std::string(argv[1]) == "--r4-forever-writer") {
        r4LeaveWriterStuckAtProcessExit = true;
        run("r4NeverFinishingWriterDoesNotHoldServiceStoppedOrLaterStop", r4NeverFinishingWriterDoesNotHoldServiceStoppedOrLaterStop);
        std::cout << "[SUMMARY] total=" << attempted << " passed=" << attempted - failures << " failed=" << failures << std::endl;
        return failures == 0U ? 0 : 1;
    }
    if (argc == 2 && std::string(argv[1]) == "--r4-protection-replay") {
        run("r4LateUnboundStartupStopCannotRevokeFreshStart", r4LateUnboundStartupStopCannotRevokeFreshStart);
        run("r4NeverFinishingWriterDoesNotHoldServiceStoppedOrLaterStop", r4NeverFinishingWriterDoesNotHoldServiceStoppedOrLaterStop);
        run("r4BorrowedStoreRefusesUnsafeAsyncLifetimeWithExplicitDebt", r4BorrowedStoreRefusesUnsafeAsyncLifetimeWithExplicitDebt);
        std::cout << "[SUMMARY] total=" << attempted << " passed=" << attempted - failures << " failed=" << failures << std::endl;
        return failures == 0U ? 0 : 1;
    }
    if (argc == 2 && std::string(argv[1]) == "--r7-lan-boot-recovery") {
        run("startupRestoresExactPrimaryWhenLanLeaseIsMissing", startupRestoresExactPrimaryWhenLanLeaseIsMissing);
        return failures == 0U ? 0 : 1;
    }
    if (argc == 2 && std::string(argv[1]) == "--r8-lan-lifecycle") {
        run("startupRestoresExactPrimaryWhenLanLeaseIsMissing", startupRestoresExactPrimaryWhenLanLeaseIsMissing);
        run("explicitLanDisconnectRetiresOnlyItsSavedSelection", explicitLanDisconnectRetiresOnlyItsSavedSelection);
        run("independentlyAttachedLanSurvivesServiceReplacementAsNotice", independentlyAttachedLanSurvivesServiceReplacementAsNotice);
        return failures == 0U ? 0 : 1;
    }
    if (argc == 2 && std::string(argv[1]) == "--r9-startup") {
        run("selectorlessStartupHistorySettlesAndAdmitsConnect", selectorlessStartupHistorySettlesAndAdmitsConnect);
        run("selectorlessStartupHistoryDoesNotReattachIntent", selectorlessStartupHistoryDoesNotReattachIntent);
        run("bootRestoreUsesSuccessorAndOnlyRetriesNetwork", bootRestoreUsesSuccessorAndOnlyRetriesNetwork);
        return failures == 0U ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (argc == 2 && std::string(argv[1]) == "--r7-startup-cleanup") {
        run("explicitConnectRetriesRetiredSelectionCleanup", explicitConnectRetriesRetiredSelectionCleanup);
        return failures == 0U ? 0 : 1;
    }
    if (argc == 2 && std::string(argv[1]) == "--r7-signed-validity") {
        run("signedValidityBootRecoveryOrOwnerRenewal", signedValidityBootRecoveryOrOwnerRenewal);
        return failures == 0U ? 0 : 1;
    }
    if (argc == 2 && std::string(argv[1]) == "--r8-outage-backoff") {
        run("repeatedRetiredOutagesRetainHeadlessBackoff", repeatedRetiredOutagesRetainHeadlessBackoff);
        return failures == 0U ? 0 : 1;
    }
    if (argc == 2 && std::string(argv[1]) == "--r8-late-offline-stop") {
        run("lateOfflineOwnerStopFencesAutomaticRestore", lateOfflineOwnerStopFencesAutomaticRestore);
        return failures == 0U ? 0 : 1;
    }
    if (argc == 2 && std::string(argv[1]) == "--r6-boot-recovery") {
        run("bootRestorePreservesTheExactRequestAndOwnerStop", bootRestorePreservesTheExactRequestAndOwnerStop);
        run("expiredStartupSelectionOpensStrictAndReportsToOwner", expiredStartupSelectionOpensStrictAndReportsToOwner);
        std::cout << "[SUMMARY] total=" << attempted << " passed=" << attempted - failures << " failed=" << failures << std::endl;
        return failures == 0U ? 0 : 1;
    }
    if (argc == 2 && std::string(argv[1]) == "--r3-roundtrip-negative-control") {
        r3RoundTripNegativeControl = true;
        run("r3HealthyStopPublishesBeforeOpeningAndImmediateCrash", r3HealthyStopPublishesBeforeOpeningAndImmediateCrash);
        std::cout << "[SUMMARY] total=" << attempted << " passed=" << attempted - failures << " failed=" << failures << std::endl;
        return failures == 0U ? 0 : 1;
    }
    if (argc == 2 && std::string(argv[1]) == "--r3-protection-replay") {
        run("r3HealthyStopPublishesBeforeOpeningAndImmediateCrash", r3HealthyStopPublishesBeforeOpeningAndImmediateCrash);
        run("r3SlowStopOpeningAndReplyAreBounded", r3SlowStopOpeningAndReplyAreBounded);
        run("r3HeldNegativeWriteDoesNotHoldStopReplyAndIsJoined", r3HeldNegativeWriteDoesNotHoldStopReplyAndIsJoined);
        run("r3TerminalNormalPublishesBeforeOpeningWithinSameBound", r3TerminalNormalPublishesBeforeOpeningWithinSameBound);
        run("r3LateWriterCannotReplaceFreshStartOrNewerStop", r3LateWriterCannotReplaceFreshStartOrNewerStop);
        run("r3ImmediateFailedWriteStillPrecedesBoundedStopOpening", r3ImmediateFailedWriteStillPrecedesBoundedStopOpening);
        run("r3ConcurrentOrdinaryTerminalTickCannotBypassFirstWrite", r3ConcurrentOrdinaryTerminalTickCannotBypassFirstWrite);
        run("r3ConcurrentEmergencyTerminalTickCannotBypassFirstWrite", r3ConcurrentEmergencyTerminalTickCannotBypassFirstWrite);
        std::cout << "[SUMMARY] total=" << attempted << " passed=" << attempted - failures << " failed=" << failures << std::endl;
        return failures == 0U ? 0 : 1;
    }
    if (argc == 2 && std::string(argv[1]) == "--r2-protection-replay") {
        run("r2PendingTerminalNeverStarvesNativeOrMainRecovery", r2PendingTerminalNeverStarvesNativeOrMainRecovery);
        run("r2DurableLegacyReleaseRetiresPendingEpochOnSameCoordinator", r2DurableLegacyReleaseRetiresPendingEpochOnSameCoordinator);
        run("r2PendingOwnerStopRetriesExactPublicationBeforeCrash", r2PendingOwnerStopRetriesExactPublicationBeforeCrash);
        run("r2SlowCertificateWriterCannotDelayNativeStopOpening", r2SlowCertificateWriterCannotDelayNativeStopOpening);
        run("r2BlockedFirstStopWriteStillAllowsMainNegativePublication", r2BlockedFirstStopWriteStillAllowsMainNegativePublication);
        std::cout << "[SUMMARY] total=" << attempted << " passed=" << attempted - failures << " failed=" << failures << std::endl;
        return failures == 0U ? 0 : 1;
    }
    if (argc == 2 && std::string(argv[1]) == "--a2-protection-replay") {
        run("a2ExactNormalTerminalTraceUsesIndependentStartStopOracle", a2ExactNormalTerminalTraceUsesIndependentStartStopOracle);
        run("a2ExplicitStopWithFailedNegativePublicationCannotReviveAfterCrash", a2ExplicitStopWithFailedNegativePublicationCannotReviveAfterCrash);
        run("a2PermanentNegativePublicationOutageKeepsRamRevocationAndDebt", a2PermanentNegativePublicationOutageKeepsRamRevocationAndDebt);
        run("a2PendingNegativePublicationRecoversAndAdmitsOnlyFreshStart", a2PendingNegativePublicationRecoversAndAdmitsOnlyFreshStart);
        std::cout << "[SUMMARY] total=" << attempted << " passed=" << attempted - failures << " failed=" << failures << std::endl;
        return failures == 0U ? 0 : 1;
    }
    try {
        run("r5Legacy042PendingStopMigratesBeforeStartupAndAdmitsOnlyFreshStart", r5Legacy042PendingStopMigratesBeforeStartupAndAdmitsOnlyFreshStart);
        run("r5Legacy042OrderedStartSurvivesButHigherFloorAloneDoesNotDefeatStop", r5Legacy042OrderedStartSurvivesButHigherFloorAloneDoesNotDefeatStop);
        run("r5Legacy042MigrationWriteFailureKeepsInternetOpenAndStopWorking", r5Legacy042MigrationWriteFailureKeepsInternetOpenAndStopWorking);
#ifdef _WIN32
        run("r5Legacy042BootstrapNeverTreatsConfirmedStopAsAbsence", r5Legacy042BootstrapNeverTreatsConfirmedStopAsAbsence);
        run("r5Legacy042ObservationOnlySnapshotDoesNotMigrateOrGrantNoStop", r5Legacy042ObservationOnlySnapshotDoesNotMigrateOrGrantNoStop);
#endif
        run("r4RetryWriterCannotHoldTimerJoinOrServiceStopped", r4RetryWriterCannotHoldTimerJoinOrServiceStopped);
        run("r4UncachedFloorOutageStopSurvivesCrashWithoutFreshStart", r4UncachedFloorOutageStopSurvivesCrashWithoutFreshStart);
        run("r4UncachedFloorWriterFencesStartAcrossStoresUntilPublicationEnds", r4UncachedFloorWriterFencesStartAcrossStoresUntilPublicationEnds);
        run("r4FailedUncachedFloorLeafIsOneShotUntilExactMainBinding", r4FailedUncachedFloorLeafIsOneShotUntilExactMainBinding);
        run("r4LateUnboundStartupStopCannotRevokeFreshStart", r4LateUnboundStartupStopCannotRevokeFreshStart);
        run("r4NeverFinishingWriterDoesNotHoldServiceStoppedOrLaterStop", r4NeverFinishingWriterDoesNotHoldServiceStoppedOrLaterStop);
        run("r4BorrowedStoreRefusesUnsafeAsyncLifetimeWithExplicitDebt", r4BorrowedStoreRefusesUnsafeAsyncLifetimeWithExplicitDebt);
        run("r3HealthyStopPublishesBeforeOpeningAndImmediateCrash", r3HealthyStopPublishesBeforeOpeningAndImmediateCrash);
        run("r3SlowStopOpeningAndReplyAreBounded", r3SlowStopOpeningAndReplyAreBounded);
        run("r3HeldNegativeWriteDoesNotHoldStopReplyAndIsJoined", r3HeldNegativeWriteDoesNotHoldStopReplyAndIsJoined);
        run("r3TerminalNormalPublishesBeforeOpeningWithinSameBound", r3TerminalNormalPublishesBeforeOpeningWithinSameBound);
        run("r3LateWriterCannotReplaceFreshStartOrNewerStop", r3LateWriterCannotReplaceFreshStartOrNewerStop);
        run("r3ImmediateFailedWriteStillPrecedesBoundedStopOpening", r3ImmediateFailedWriteStillPrecedesBoundedStopOpening);
        run("r3ConcurrentOrdinaryTerminalTickCannotBypassFirstWrite", r3ConcurrentOrdinaryTerminalTickCannotBypassFirstWrite);
        run("r3ConcurrentEmergencyTerminalTickCannotBypassFirstWrite", r3ConcurrentEmergencyTerminalTickCannotBypassFirstWrite);
        run("r2PendingTerminalNeverStarvesNativeOrMainRecovery", r2PendingTerminalNeverStarvesNativeOrMainRecovery);
        run("r2DurableLegacyReleaseRetiresPendingEpochOnSameCoordinator", r2DurableLegacyReleaseRetiresPendingEpochOnSameCoordinator);
        run("r2PendingOwnerStopRetriesExactPublicationBeforeCrash", r2PendingOwnerStopRetriesExactPublicationBeforeCrash);
        run("r2SlowCertificateWriterCannotDelayNativeStopOpening", r2SlowCertificateWriterCannotDelayNativeStopOpening);
        run("r2BlockedFirstStopWriteStillAllowsMainNegativePublication", r2BlockedFirstStopWriteStillAllowsMainNegativePublication);
        run("a2ExactNormalTerminalTraceUsesIndependentStartStopOracle", a2ExactNormalTerminalTraceUsesIndependentStartStopOracle);
        run("a2ExplicitStopWithFailedNegativePublicationCannotReviveAfterCrash", a2ExplicitStopWithFailedNegativePublicationCannotReviveAfterCrash);
        run("a2PermanentNegativePublicationOutageKeepsRamRevocationAndDebt", a2PermanentNegativePublicationOutageKeepsRamRevocationAndDebt);
        run("a2PendingNegativePublicationRecoversAndAdmitsOnlyFreshStart", a2PendingNegativePublicationRecoversAndAdmitsOnlyFreshStart);
        run("sessionStatusCannotRecreateIntentAfterOrDuringExplicitStop", sessionStatusCannotRecreateIntentAfterOrDuringExplicitStop);
        run("crossPrincipalStopWatermarkIsBoundedAndRevokedConnectCannotRebindScope", crossPrincipalStopWatermarkIsBoundedAndRevokedConnectCannotRebindScope);
        run("futureOwnerObtainsOnlyExplicitCleanHandoffAuthorityIncludingOldSchemaThree", futureOwnerObtainsOnlyExplicitCleanHandoffAuthorityIncludingOldSchemaThree);
        run("explicitHandoffAuthorityRefusesBusyStrictAndFailedWatermarkPersistence", explicitHandoffAuthorityRefusesBusyStrictAndFailedWatermarkPersistence);
        run("originalConnectAuthoritySurvivesAutomaticCleanupButNeverExplicitStop", originalConnectAuthoritySurvivesAutomaticCleanupButNeverExplicitStop);
        run("externalMaintenanceRestartRevokesOnlyTheOldConnectAuthority", externalMaintenanceRestartRevokesOnlyTheOldConnectAuthority);
        run("explicitStopWatermarkSurvivesPreferencePressureAndServiceRestart", explicitStopWatermarkSurvivesPreferencePressureAndServiceRestart);
        run("independentStopAfterAuthorityCheckFencesTheConnectReservation", independentStopAfterAuthorityCheckFencesTheConnectReservation);
        run("automaticAgentRestartRestoresOnceAndPublishesOnlineInEveryMode", automaticAgentRestartRestoresOnceAndPublishesOnlineInEveryMode);
        run("terminalRestoreFailureAndConsumedReceiptKeepRetrying", terminalRestoreFailureAndConsumedReceiptKeepRetrying);
        run("signInDuringFailedBootRestoreKeepsTheRequestAndAcceptsPolicy", signInDuringFailedBootRestoreKeepsTheRequestAndAcceptsPolicy);
        run("unconfirmedSignInDoesNotHandOverTheBootRestore", unconfirmedSignInDoesNotHandOverTheBootRestore);
        run("bootRestoreWaitsForTheNetworkAndConnectsWhenItAppears", bootRestoreWaitsForTheNetworkAndConnectsWhenItAppears);
        run("normalBootRestoreOutlivesItsWindow", normalBootRestoreOutlivesItsWindow);
        run("selectorlessStartupHistorySettlesAndAdmitsConnect", selectorlessStartupHistorySettlesAndAdmitsConnect);
        run("selectorlessStartupHistoryDoesNotReattachIntent", selectorlessStartupHistoryDoesNotReattachIntent);
        run("bootRestoreUsesSuccessorAndOnlyRetriesNetwork", bootRestoreUsesSuccessorAndOnlyRetriesNetwork);
        run("startupRestoreRecapturesAuthorityAfterTransientJournalRead", startupRestoreRecapturesAuthorityAfterTransientJournalRead);
        run("acceptedStartupRestoreWithoutReadinessRetriesBeforeThirtySeconds", acceptedStartupRestoreWithoutReadinessRetriesBeforeThirtySeconds);
        run("restartRestoreRequiresDurableAttemptAndOriginalAuthenticatedSelection", restartRestoreRequiresDurableAttemptAndOriginalAuthenticatedSelection);
        run("automaticRestoreReportsPolicyAndResumeFailure", automaticRestoreReportsPolicyAndResumeFailure);
        run("orderlyServiceStopRetainsConnectedIntent", orderlyServiceStopRetainsConnectedIntent);
        run("bootRestorePreservesTheExactRequestAndOwnerStop", bootRestorePreservesTheExactRequestAndOwnerStop);
        run("repeatedRetiredOutagesRetainHeadlessBackoff", repeatedRetiredOutagesRetainHeadlessBackoff);
        run("expiredStartupSelectionOpensStrictAndReportsToOwner", expiredStartupSelectionOpensStrictAndReportsToOwner);
        run("startupRestoresExactPrimaryWhenLanLeaseIsMissing", startupRestoresExactPrimaryWhenLanLeaseIsMissing);
        run("explicitLanDisconnectRetiresOnlyItsSavedSelection", explicitLanDisconnectRetiresOnlyItsSavedSelection);
        run("independentlyAttachedLanSurvivesServiceReplacementAsNotice", independentlyAttachedLanSurvivesServiceReplacementAsNotice);
        run("signedValidityBootRecoveryOrOwnerRenewal", signedValidityBootRecoveryOrOwnerRenewal);
        run("explicitConnectRetriesRetiredSelectionCleanup", explicitConnectRetriesRetiredSelectionCleanup);
        run("safeModeCrashGuardRetriesRetainedIntentOnBoundedCadence", safeModeCrashGuardRetriesRetainedIntentOnBoundedCadence);
        run("preOnlineRecoveryProtectionAllowsReplacementConnect", preOnlineRecoveryProtectionAllowsReplacementConnect);
        run("exactProtectedDisconnectSettlesLateAfterTransientCleanupFailure", exactProtectedDisconnectSettlesLateAfterTransientCleanupFailure);
        run("normalLeaseExpiryKeepsAuthenticatedRecoveryOpenUntilReady", normalLeaseExpiryKeepsAuthenticatedRecoveryOpenUntilReady);
        run("normalLeaseExpiryThenModeChangeAdmitsTheRetainedOwner", normalLeaseExpiryThenModeChangeAdmitsTheRetainedOwner);
        run("ownerStopAndNewerGenerationFenceAutomaticRestartRestore", ownerStopAndNewerGenerationFenceAutomaticRestartRestore);
        run("durableStopTombstoneWinsBeforeAutomaticRestoreReservation", durableStopTombstoneWinsBeforeAutomaticRestoreReservation);
        run("independentOwnerStopWinsDuringAutomaticRestoreDurableReservation", independentOwnerStopWinsDuringAutomaticRestoreDurableReservation);
        run("lateOfflineOwnerStopFencesAutomaticRestore", lateOfflineOwnerStopFencesAutomaticRestore);
        run("supersededServiceMarkersNeverResurrectWhenOnlineWitnessIsEvicted", supersededServiceMarkersNeverResurrectWhenOnlineWitnessIsEvicted);
        run("automaticRestoreWaitsOnlyForStartupAdmissionWithoutConsumingAttempt", automaticRestoreWaitsOnlyForStartupAdmissionWithoutConsumingAttempt);
        run("skippedIpcRestoreFailureStaysVisibleAndExplicitConnectClearsIt", skippedIpcRestoreFailureStaysVisibleAndExplicitConnectClearsIt);
#ifdef _WIN32
        run("automaticRestoreComposesSavedSitePolicyDnsAuthorizationAndRacingStop", automaticRestoreComposesSavedSitePolicyDnsAuthorizationAndRacingStop);
#endif
        run("serviceRestoreReceiptsSurviveOrdinaryReceiptPressure", serviceRestoreReceiptsSurviveOrdinaryReceiptPressure);
        run("stoppedOwnerStagesExplicitSplitPolicyBeforeNextConnect", stoppedOwnerStagesExplicitSplitPolicyBeforeNextConnect);
        run("dormantSplitStagingPreservesFailedOwnerCleanupDebt", dormantSplitStagingPreservesFailedOwnerCleanupDebt);
#ifdef _WIN32
        run("dormantSplitStagingRefreshesAcceptedPolicyBeforeRevocationOrEpochCheck", dormantSplitStagingRefreshesAcceptedPolicyBeforeRevocationOrEpochCheck);
#endif
        run("authorityReadErrorsPreserveEveryNativeBlockUntilAuthenticatedStopRetry", authorityReadErrorsPreserveEveryNativeBlockUntilAuthenticatedStopRetry);
        run("journalReloadWithNoClockSampleRetainsOnlyTheOriginalNormalDeadline", journalReloadWithNoClockSampleRetainsOnlyTheOriginalNormalDeadline);
        run("typedMaintenanceIntentAndCompletionStayTerminalAfterCrashInEveryMode", typedMaintenanceIntentAndCompletionStayTerminalAfterCrashInEveryMode);
        run("command39AfterSameSidRelogonReturnsTheCommittedReconnectEpoch", command39AfterSameSidRelogonReturnsTheCommittedReconnectEpoch);
        run("activeCommand39EpochSurvivesReceiptPressureAndRestart", activeCommand39EpochSurvivesReceiptPressureAndRestart);
        run("activeCommand39EpochSurvivesSameSidRelogonPreferenceAndRestart", activeCommand39EpochSurvivesSameSidRelogonPreferenceAndRestart);
        run("admittedNormalDeadlineExpiresBeforeASustainedAuthorityReloadOutage", admittedNormalDeadlineExpiresBeforeASustainedAuthorityReloadOutage);
        run("startupReservationWriteOutageAndClockLossKeepTheFirstLiveNormalLease", startupReservationWriteOutageAndClockLossKeepTheFirstLiveNormalLease);
        run("uncertainReattachReadsPreserveNativeAuthorityAndTheOriginalNormalBudget", uncertainReattachReadsPreserveNativeAuthorityAndTheOriginalNormalBudget);
        run("failedButAppliedCommand39RelogonReturnsItsEpochAndRestoresItAfterRestart", failedButAppliedCommand39RelogonReturnsItsEpochAndRestoresItAfterRestart);
        run("freshNormalWithoutALiveLeaseCannotInventAWindowFromAnEmptyClock", freshNormalWithoutALiveLeaseCannotInventAWindowFromAnEmptyClock);
        run("rawNormalPreferenceWithEmptyClockPreservesTheAdmittedPendingStartLease", rawNormalPreferenceWithEmptyClockPreservesTheAdmittedPendingStartLease);
        run("noBlockingOnlineServiceStopPreservesSelectedRequestThroughRestartAndOwnerStop", noBlockingOnlineServiceStopPreservesSelectedRequestThroughRestartAndOwnerStop);
        run("serviceStopWithUncertainAuthorityPreservesActualNativeBlocksInEveryMode", serviceStopWithUncertainAuthorityPreservesActualNativeBlocksInEveryMode);
        run("durablePendingReattachReadbackFaultCompletesMetadataBeforeReceiptValidation", durablePendingReattachReadbackFaultCompletesMetadataBeforeReceiptValidation);
        run("authorityReadBarrierPrecedesPotentiallyReconcilingNativeObservation", authorityReadBarrierPrecedesPotentiallyReconcilingNativeObservation);
        run("pendingAuthorityBlocksReadinessAndSerializedNativeUntilCombinedReconciliation", pendingAuthorityBlocksReadinessAndSerializedNativeUntilCombinedReconciliation);
        run("originalCommand39ReplaysItsAutomaticReattachParentAcrossReadbackFailureSafely", originalCommand39ReplaysItsAutomaticReattachParentAcrossReadbackFailureSafely);
        run("duplicateCommand39RevalidatesCurrentAdmissionBeforeReturningItsExactEpoch", duplicateCommand39RevalidatesCurrentAdmissionBeforeReturningItsExactEpoch);
        run("actualReattachIntentReadbackFailurePreservesRequestAndRetriesOriginalCommand39", actualReattachIntentReadbackFailurePreservesRequestAndRetriesOriginalCommand39);
        run("externalReceiptUncertaintyKeepsThePhysicalReadBarrierUntilValidationCompletes", externalReceiptUncertaintyKeepsThePhysicalReadBarrierUntilValidationCompletes);
        run("originalCommand39SurvivesSyntheticStartupBeforeItsAutomaticReattachParent", originalCommand39SurvivesSyntheticStartupBeforeItsAutomaticReattachParent);
        run("delayedFirstAuthorityReadKeepsTheOriginalBootstrapNormalRecoveryBudget", delayedFirstAuthorityReadKeepsTheOriginalBootstrapNormalRecoveryBudget);
        run("healthyLiveOnlineMetadataReadFailuresDoNotInventStartupOrNormalDeadlines", healthyLiveOnlineMetadataReadFailuresDoNotInventStartupOrNormalDeadlines);
        run("normalTerminalAuthorityReadCutRepairsItsCertificateBeforeRestartWithoutRearming", normalTerminalAuthorityReadCutRepairsItsCertificateBeforeRestartWithoutRearming);
        run("pendingAuthorityBoundsNewNormalOnlineLossWithoutTouchingTheJournalOrRearming", pendingAuthorityBoundsNewNormalOnlineLossWithoutTouchingTheJournalOrRearming);
        run("pendingNormalUnknownReadinessUsesFirstUnknownDeadlineAndMetadataOwnerProof", pendingNormalUnknownReadinessUsesFirstUnknownDeadlineAndMetadataOwnerProof);
        run("firstConnectIntentPreparedWriteFailureCannotReviveSelectorsAfterExplicitStop", firstConnectIntentPreparedWriteFailureCannotReviveSelectorsAfterExplicitStop);
        run("pendingIdleAcquireMetadataRecoversWithoutCreatingAConnectionRequest", pendingIdleAcquireMetadataRecoversWithoutCreatingAConnectionRequest);
        run("unrelatedAdvancedCleanupStampCannotAdmitANewConnectIntent", unrelatedAdvancedCleanupStampCannotAdmitANewConnectIntent);
        run("independentNormalTerminalCertificateSurvivesImmediateRestartAfterAuthorityOutage", independentNormalTerminalCertificateSurvivesImmediateRestartAfterAuthorityOutage);
        run("fastStopTombstoneSurvivesCrashBeforeJournalSaveAndLaterConnectProtects", fastStopTombstoneSurvivesCrashBeforeJournalSaveAndLaterConnectProtects);
        run("ownerReleaseDiscoveryNeverObservesNativeWhileModeConfigurationIsHeld", ownerReleaseDiscoveryNeverObservesNativeWhileModeConfigurationIsHeld);
        run("reconnectStatusUsesItsOwnEpochAndNeverCachedOpenDuringSelectiveMutation", reconnectStatusUsesItsOwnEpochAndNeverCachedOpenDuringSelectiveMutation);
        run("failedStopFullSweepRetriesBeforeAFreeCoordinatorCanWaitOnJournal", failedStopFullSweepRetriesBeforeAFreeCoordinatorCanWaitOnJournal);
        run("failedStopTombstoneWriteStillOpensAndLeavesCrashDurabilityDebt", failedStopTombstoneWriteStillOpensAndLeavesCrashDurabilityDebt);
        run("newerConnectionSupersedesUnretiredStopAndTransientInitializeNeverSweepsIt", newerConnectionSupersedesUnretiredStopAndTransientInitializeNeverSweepsIt);
        run("staleReleaseStampConflictAdoptsNewerDurableAuthorityBeforeAnotherSweep", staleReleaseStampConflictAdoptsNewerDurableAuthorityBeforeAnotherSweep);
        run("disconnectCannotAcknowledgeOwnerStopAfterAdoptingNewerDurableAuthority", disconnectCannotAcknowledgeOwnerStopAfterAdoptingNewerDurableAuthority);
        run("stopDuringTransientStartupReadFailureBindsRecoveredOwnerBeforeAnyRearm", stopDuringTransientStartupReadFailureBindsRecoveredOwnerBeforeAnyRearm);
        run("startupReadFailureStopSurvivesCrashBeforeBindingAndEachJournalCutPoint", startupReadFailureStopSurvivesCrashBeforeBindingAndEachJournalCutPoint);
        run("stoppedConnectionModePreferencesStayOpenAcrossRestartUntilTheNextStart", stoppedConnectionModePreferencesStayOpenAcrossRestartUntilTheNextStart);
        run("immediateNoBlockingPreferenceCannotOverwriteAnAcceptedStopBeforeItsCleanup", immediateNoBlockingPreferenceCannotOverwriteAnAcceptedStopBeforeItsCleanup);
        run("startupStopCleanupStorageFailureStillPublishesBoundedOwnerDiscovery", startupStopCleanupStorageFailureStillPublishesBoundedOwnerDiscovery);
        run("modePublicationFaultKeepsTheExistingConnectionAndRetriesItsExactStage", modePublicationFaultKeepsTheExistingConnectionAndRetriesItsExactStage);
        run("deferredModeRetryAdmitsTheCapturedStartAndStopCancelsItsReservedGeneration", deferredModeRetryAdmitsTheCapturedStartAndStopCancelsItsReservedGeneration);
        run("deferredNoBlockingCompletionAndStopRetireOnlyTheirOwnSuppression", deferredNoBlockingCompletionAndStopRetireOnlyTheirOwnSuppression);
        run("olderDeferredNoBlockingCompletionCannotClearANewerWaitingRequest", olderDeferredNoBlockingCompletionCannotClearANewerWaitingRequest);
        run("authenticatedStartupRequestRestoresSelectorsBeforeModeAndWithinItsOriginalLease", authenticatedStartupRequestRestoresSelectorsBeforeModeAndWithinItsOriginalLease);
        run("explicitOwnerStopDoesNotWaitForStartupRecoveryInAnyMode", explicitOwnerStopDoesNotWaitForStartupRecoveryInAnyMode);
        run("transientReconnectRefusalPreservesTheOriginalNormalWindow", transientReconnectRefusalPreservesTheOriginalNormalWindow);
        run("normalLeaseTimerNeverRunsBlockingStartupOrModeRecovery", normalLeaseTimerNeverRunsBlockingStartupOrModeRecovery);
        run("blockingModeRetriesPendingBootstrapReadbackAfterAnOpenOnlyPreference", blockingModeRetriesPendingBootstrapReadbackAfterAnOpenOnlyPreference);
        run("onlineRestartJournalReservationFaultStillStartsBoundedNormalProtection", onlineRestartJournalReservationFaultStillStartsBoundedNormalProtection);
        run("completedNormalRequestCertificateSurvivesAnotherModePreferenceAndRestart", completedNormalRequestCertificateSurvivesAnotherModePreferenceAndRestart);
        run("initialNormalDeadlineReleasesSelectedPolicyAndTheNextStartRestoresIt", initialNormalDeadlineReleasesSelectedPolicyAndTheNextStartRestoresIt);
        run("admittedInitialAndOnlineRequestsKeepSelectorsThroughFailureAndCrash", admittedInitialAndOnlineRequestsKeepSelectorsThroughFailureAndCrash);
        run("normalTerminalCertificateSurvivesRestartPreferencesAndAnInterruptedFirstStage", normalTerminalCertificateSurvivesRestartPreferencesAndAnInterruptedFirstStage);
        run("normalRequestWriteFailureKeepsTheOriginalMonotonicLeaseWhenClockTrustIsLost", normalRequestWriteFailureKeepsTheOriginalMonotonicLeaseWhenClockTrustIsLost);
        run("failedStoppedModePreferenceNeverArmsAndRecoversItsInterruptedPublication", failedStoppedModePreferenceNeverArmsAndRecoversItsInterruptedPublication);
        run("noBlockingSelectiveFailureReconnectAndOwnerStopUseRealGuardWithFreeOrBusyMutex", noBlockingSelectiveFailureReconnectAndOwnerStopUseRealGuardWithFreeOrBusyMutex);
        run("unmanagedSelectedRequestsRetryRestoreAndReconnectWithoutUnsupportedGlobalGuard", unmanagedSelectedRequestsRetryRestoreAndReconnectWithoutUnsupportedGlobalGuard);
        run("unmanagedAutomaticDisconnectPreservesSelectedRequestAcrossCrash", unmanagedAutomaticDisconnectPreservesSelectedRequestAcrossCrash);
        run("ownerStopSweepsEverySelectiveBlockWithFreeOrBusyMutexInEveryMode", ownerStopSweepsEverySelectiveBlockWithFreeOrBusyMutexInEveryMode);
        run("ownerStopDoesNotWaitForAnInFlightJournalWrite", ownerStopDoesNotWaitForAnInFlightJournalWrite);
        run("failedOwnerStopSweepRetriesWithoutWaitingForTheCoordinatorMutex", failedOwnerStopSweepRetriesWithoutWaitingForTheCoordinatorMutex);
        run("ownerStopJournalReadFailureStillOpensAndFencesConnectionsUntilDurable", ownerStopJournalReadFailureStillOpensAndFencesConnectionsUntilDurable);
        run("explicitStartAfterSynchronousNormalDeadlineAndStartupInterruptionConnectsAgain", explicitStartAfterSynchronousNormalDeadlineAndStartupInterruptionConnectsAgain);
        run("fastStopTransientCleanupDebtAdvancesStampAndLaterConnects", fastStopTransientCleanupDebtAdvancesStampAndLaterConnects);
        run("transientOwnerResetSettlesOnTimerBeforeNextConnect", transientOwnerResetSettlesOnTimerBeforeNextConnect);
        run("persistentOwnerResetFailureExhaustsShortRetriesAndKeepsConnectFenced", persistentOwnerResetFailureExhaustsShortRetriesAndKeepsConnectFenced);
        run("newerOwnerStopHasItsOwnNativeResetRetryBudget", newerOwnerStopHasItsOwnNativeResetRetryBudget);
        run("deadlineSweepRacingFastStopFencesNewConnectionUntilEverySweepRetires", deadlineSweepRacingFastStopFencesNewConnectionUntilEverySweepRetires);
        run("oldLegacyStopReceiptCannotSweepANewerConnection", oldLegacyStopReceiptCannotSweepANewerConnection);
        run("strictAndNoBlockingReconnectRetainIntentAcrossFailureRestartAndStop", strictAndNoBlockingReconnectRetainIntentAcrossFailureRestartAndStop);
        run("normalProtectedReconnectHasOneWindowAndDemotesAfterOnline", normalProtectedReconnectHasOneWindowAndDemotesAfterOnline);
        run("reconnectModeChoicesKeepEpochAndNeverRenewAnExpiredNormalWindow", reconnectModeChoicesKeepEpochAndNeverRenewAnExpiredNormalWindow);
        run("protectedReconnectOwnerStopBypassesHeldTeardownAndNewConnect", protectedReconnectOwnerStopBypassesHeldTeardownAndNewConnect);
        run("normalProtectedReconnectDeadlineSurvivesRetriesGenerationAndRestart", normalProtectedReconnectDeadlineSurvivesRetriesGenerationAndRestart);
        run("priorityStopAdoptsItsFinalDurableGenerationAfterOldOperationFinishesDuringSweep", priorityStopAdoptsItsFinalDurableGenerationAfterOldOperationFinishesDuringSweep);
        run("priorityOwnerStopRejectsForeignDeadAndStaleCallersWithoutOpening", priorityOwnerStopRejectsForeignDeadAndStaleCallersWithoutOpening);
        run("normalReconnectDeadlineReleasesWhileRetirementOrReplacementOwnsMutex", normalReconnectDeadlineReleasesWhileRetirementOrReplacementOwnsMutex);
        run("normalProtectedReconnectTerminalFailureAndForeignVpnReleaseImmediately", normalProtectedReconnectTerminalFailureAndForeignVpnReleaseImmediately);
        run("normalProtectedReconnectRestartsOpenOnNewBootOrUntrustedDeadline", normalProtectedReconnectRestartsOpenOnNewBootOrUntrustedDeadline);
        run("protectedReconnectRefusesNonDurableIntentBeforeAnyOldTunnelCleanup", protectedReconnectRefusesNonDurableIntentBeforeAnyOldTunnelCleanup);
        run("protectedReconnectPartialDurableIntentNeverPromotesNormalLifetime", protectedReconnectPartialDurableIntentNeverPromotesNormalLifetime);
        run("protectedReconnectOnlineReceiptWriteFailureRetainsItsOriginalBlock", protectedReconnectOnlineReceiptWriteFailureRetainsItsOriginalBlock);
        run("unmanagedConnectCannotOvertakeStopWhoseFinalReceiptFailedStorage", unmanagedConnectCannotOvertakeStopWhoseFinalReceiptFailedStorage);
        run("explicitOwnerStopOpensBeforeFailedCleanupAndRetriesWithoutRearming", explicitOwnerStopOpensBeforeFailedCleanupAndRetriesWithoutRearming);
        run("explicitStopCleanupDebtRestartsOpenAndKeepsTheSelectedMode", explicitStopCleanupDebtRestartsOpenAndKeepsTheSelectedMode);
        run("optionalStopDebtFencesNewBlockingModeAndUnverifiedInspectionDoesNotVetoTeardown", optionalStopDebtFencesNewBlockingModeAndUnverifiedInspectionDoesNotVetoTeardown);
        run("payloadRouteDebtNeverReportsACompletedStopAndBackgroundRetryCanFinishIt", payloadRouteDebtNeverReportsACompletedStopAndBackgroundRetryCanFinishIt);
        run("splitStopSequencesWithdrawOpenedBypassAndRetryDebtWithoutRestart", splitStopSequencesWithdrawOpenedBypassAndRetryDebtWithoutRestart);
        run("ownerStopConfirmsDelayedConnectionDnsCleanup", ownerStopConfirmsDelayedConnectionDnsCleanup);
        run("ownerStopKeepsDelegatedDnsCleanupPendingUntilTheWorkerReportsFailure", ownerStopKeepsDelegatedDnsCleanupPendingUntilTheWorkerReportsFailure);
        run("ownedDnsDebtCannotCompleteStopAndRetriesWithoutRearming", ownedDnsDebtCannotCompleteStopAndRetriesWithoutRearming);
        run("ownerStopRetiresPayloadWhileDnsCleanupIsPending", ownerStopRetiresPayloadWhileDnsCleanupIsPending);
        run("lateDisconnectCannotReplaceCompletedOwnerStop", lateDisconnectCannotReplaceCompletedOwnerStop);
        run("disconnectedAndServiceStopDisarmDnsInEveryProtectionMode", disconnectedAndServiceStopDisarmDnsInEveryProtectionMode);
        run("explicitDisconnectRequiresDnsDisarmBeforeNativeTeardown", explicitDisconnectRequiresDnsDisarmBeforeNativeTeardown);
        run("missingCleanInitializesNormalGenerationFromServiceConfig", missingCleanInitializesNormalGenerationFromServiceConfig);
        run("atomicConnectionPolicyFollowsActualWireAndScopedOwnerHandoff", atomicConnectionPolicyFollowsActualWireAndScopedOwnerHandoff);
        run("inverseDestinationChangesAreBoundToTheConnectIdempotencyKey", inverseDestinationChangesAreBoundToTheConnectIdempotencyKey);
        run("inverseSelectiveGuardRemainsOnlineWithoutBlockingUnselectedTraffic", inverseSelectiveGuardRemainsOnlineWithoutBlockingUnselectedTraffic);
        run("disconnectedInversePolicyPassesActualScopedAdmission", disconnectedInversePolicyPassesActualScopedAdmission);
        run("freshAndCompletedMaintenanceReachLegacyThroughActualScopedAdmission", freshAndCompletedMaintenanceReachLegacyThroughActualScopedAdmission);
        run("canonicalHandoffClockRebindRequiresCleanProofAndDurableWrite", canonicalHandoffClockRebindRequiresCleanProofAndDurableWrite);
        run("maintenanceHandoffWriteFailureDoesNotPublishANewOwner", maintenanceHandoffWriteFailureDoesNotPublishANewOwner);
        run("observedLegacyGuardIsPreservedInsteadOfOpened", observedLegacyGuardIsPreservedInsteadOfOpened);
        run("corruptStoreRefusesConnectWithoutBlockingOrPromotingAuthority", corruptStoreRefusesConnectWithoutBlockingOrPromotingAuthority);
        run("connectIntentPersistsAndBlocksBeforeLegacyCallback", connectIntentPersistsAndBlocksBeforeLegacyCallback);
        run("foreignOwnerAndDelayedGenerationCannotMutate", foreignOwnerAndDelayedGenerationCannotMutate);
        run("releasePermitExistsOnlyDuringAcceptedNativeReleaseStage", releasePermitExistsOnlyDuringAcceptedNativeReleaseStage);
        run("strictDisconnectDoesNotOpenOrPermitNormalRelease", strictDisconnectDoesNotOpenOrPermitNormalRelease);
        run("managedNormalLegacyDisconnectCleansOnlyUntilExplicitRelease", managedNormalLegacyDisconnectCleansOnlyUntilExplicitRelease);
        run("localAgentFailoverNetworkLossRetainsNormalUntilOwnerStop", localAgentFailoverNetworkLossRetainsNormalUntilOwnerStop);
        run("readinessObservationIsRequiredBeforeOnlinePublication", readinessObservationIsRequiredBeforeOnlinePublication);
        run("ownerHealthReadSurvivesReadinessGenerationAdvance", ownerHealthReadSurvivesReadinessGenerationAdvance);
        run("busySessionLockHoldsPhaseForBoundedWindow", busySessionLockHoldsPhaseForBoundedWindow);
        run("transientWfpFailureDuringReadinessNeverStopsAWorkingTunnelInAnyMode", transientWfpFailureDuringReadinessNeverStopsAWorkingTunnelInAnyMode);
        run("unverifiedNoBlockingStartupDoesNotGateConnectOrClaimACleanupProof", unverifiedNoBlockingStartupDoesNotGateConnectOrClaimACleanupProof);
        run("expiredOriginalSelectionProofRejectsConnectBeforeLegacyOrNativeArm", expiredOriginalSelectionProofRejectsConnectBeforeLegacyOrNativeArm);
        run("missingLanRestoreProofRejectsPauseBeforeCleanup", missingLanRestoreProofRejectsPauseBeforeCleanup);
        run("receiveOptionalReadinessCanPublishWithoutPeerRx", receiveOptionalReadinessCanPublishWithoutPeerRx);
        run("idleOpenNativeMismatchOnStartupEntersRecovery", idleOpenNativeMismatchOnStartupEntersRecovery);
        run("expiredPausedOpenInitializationDoesNotPublishPaused", expiredPausedOpenInitializationDoesNotPublishPaused);
        run("pauseCountdownZeroesOnBootOrElapsedRollback", pauseCountdownZeroesOnBootOrElapsedRollback);
        run("normalServiceStopReleasesButStrictAndShutdownDoNot", normalServiceStopReleasesButStrictAndShutdownDoNot);
        run("selectiveOnlineProtectionStatusRoundTripsWithNoBlocking", selectiveOnlineProtectionStatusRoundTripsWithNoBlocking);
        run("runtimeFailureRecoveryPreservesActiveDnsUntilServiceShutdown", runtimeFailureRecoveryPreservesActiveDnsUntilServiceShutdown);
        run("strictLegacyReleaseProtectionDeniedButTypedOwnerReleaseAllowed", strictLegacyReleaseProtectionDeniedButTypedOwnerReleaseAllowed);
        run("unmanagedAwgCleanupOpensOnlyOwnedPolicyAndRetainsRealCleanupRefusals", unmanagedAwgCleanupOpensOnlyOwnedPolicyAndRetainsRealCleanupRefusals);
        run("recoveryDeadlineIsBoundedToOriginalStartupWindow", recoveryDeadlineIsBoundedToOriginalStartupWindow);
        run("repeatedExplicitStrictStopsDoNotEnterSafeModeOrRetainTheGuard", repeatedExplicitStrictStopsDoNotEnterSafeModeOrRetainTheGuard);
        run("weakResumeProofDoesNotAdvertisePauseCapability", weakResumeProofDoesNotAdvertisePauseCapability);
        run("tickUsesStoredOwnerWithoutGuiActorAndBlocksOnUntrustedClock", tickUsesStoredOwnerWithoutGuiActorAndBlocksOnUntrustedClock);
        run("nativeFailureRetainsRecoveryAndDoesNotCallLegacy", nativeFailureRetainsRecoveryAndDoesNotCallLegacy);
        run("scopedPrivateStageAndIdentityDoNotMutateMachineOwner", scopedPrivateStageAndIdentityDoNotMutateMachineOwner);
        run("scopedAdmissionDeniesBeforeLegacyOrBinding", scopedAdmissionDeniesBeforeLegacyOrBinding);
        run("typedOffRecoveryRefusesBeforeNewConnectEffectsAndChecksCurrentActorGeneration", typedOffRecoveryRefusesBeforeNewConnectEffectsAndChecksCurrentActorGeneration);
        run("reattachReceiptBeginPrecedesOwnerChangeAndCompletionPrecedesResponse", reattachReceiptBeginPrecedesOwnerChangeAndCompletionPrecedesResponse);
        run("reattachReceiptBeginAndCompleteFaultsFailClosed", reattachReceiptBeginAndCompleteFaultsFailClosed);
        run("unresolvedReattachReceiptStartupAndTickKeepOldGeneration", unresolvedReattachReceiptStartupAndTickKeepOldGeneration);
        run("retiredOwnerIdleHandoffBindingFailurePreventsAcquire", retiredOwnerIdleHandoffBindingFailurePreventsAcquire);
        run("staleCapturedGenerationCannotBindScope", staleCapturedGenerationCannotBindScope);
        run("staleBootstrapMetadataUsesCurrentGenerationWithoutMutationAuthority", staleBootstrapMetadataUsesCurrentGenerationWithoutMutationAuthority);
        run("killedGuiProcessCanBootstrapAndConnectAgainstTheSameAgent", killedGuiProcessCanBootstrapAndConnectAgainstTheSameAgent);
        run("cleanOwnedPreviousBootReadsAndConnectsAfterSameSidRelogon", cleanOwnedPreviousBootReadsAndConnectsAfterSameSidRelogon);
        run("normalFailuresReleaseOnlyOwnedGuardAndNeverRearm", normalFailuresReleaseOnlyOwnedGuardAndNeverRearm);
        run("terminalRecoveryOpensBeforeCleanupAndScopesItsPermit", terminalRecoveryOpensBeforeCleanupAndScopesItsPermit);
        run("optionalCleanupDebtHasBoundedBackgroundRetriesAndExplicitRetryStillWorks", optionalCleanupDebtHasBoundedBackgroundRetriesAndExplicitRetryStillWorks);
        run("ownerStopEscalatesPersistentOpenCleanupDebt", ownerStopEscalatesPersistentOpenCleanupDebt);
        run("noBlockingChoicePersistsWithoutRebindingAnUncleanOptionalEngine", noBlockingChoicePersistsWithoutRebindingAnUncleanOptionalEngine);
        run("terminalCleanupNeverResumesAStillValidOldNormalSelection", terminalCleanupNeverResumesAStillValidOldNormalSelection);
        run("serviceRecoveryCannotBypassCoordinatorOrRetryForever", serviceRecoveryCannotBypassCoordinatorOrRetryForever);
        run("normalUnreadyConnectionHasServiceOwnedFortyFiveSecondDeadline", normalUnreadyConnectionHasServiceOwnedFortyFiveSecondDeadline);
        run("liveEntryWithFailedEgressNeverStartsNormalDeadline", liveEntryWithFailedEgressNeverStartsNormalDeadline);
        run("failedNativeArmReturnsOnlyKnownForeignVpnConflictDetails", failedNativeArmReturnsOnlyKnownForeignVpnConflictDetails);
        run("coordinatorSessionFailureSiblingsRespectWireEnvelopeAndSelection", coordinatorSessionFailureSiblingsRespectWireEnvelopeAndSelection);
        run("normalDeadlineInterruptsNativeConnectWithoutWaitingForMachineMutex", normalDeadlineInterruptsNativeConnectWithoutWaitingForMachineMutex);
        run("onlineLossDeadlineResetsOnlyAfterPositiveReadinessAndNeverReleasesStrict", onlineLossDeadlineResetsOnlyAfterPositiveReadinessAndNeverReleasesStrict);
        run("normalDeadlineDoesNotWaitForModeOrGuardConfigureMutex", normalDeadlineDoesNotWaitForModeOrGuardConfigureMutex);
        run("explicitStrictRetiresTheOldNormalDeadlineBeforeItsEffects", explicitStrictRetiresTheOldNormalDeadlineBeforeItsEffects);
        run("normalDeadlineCoversFirstArmBeforeLegacyConnect", normalDeadlineCoversFirstArmBeforeLegacyConnect);
        run("normalDeadlineOpenFailureRequestsIndependentSafetyAndNeverRearms", normalDeadlineOpenFailureRequestsIndependentSafetyAndNeverRearms);
        run("normalOnlineLossDeadlineInterruptsBusyNativeWorkAndReconnectSeries", normalOnlineLossDeadlineInterruptsBusyNativeWorkAndReconnectSeries);
        run("unresolvedNonStrictOwnedBlockRequiresServiceFailure", unresolvedNonStrictOwnedBlockRequiresServiceFailure);
        run("startupDebtRetriesWhileUnownedAndCannotAuthorizeConnect", startupDebtRetriesWhileUnownedAndCannotAuthorizeConnect);
        run("completedStartupCleanupReopensConnectionAdmissionWithoutChangingAuthorization", completedStartupCleanupReopensConnectionAdmissionWithoutChangingAuthorization);
        run("sameSidActiveRelogonCanStopWithoutExtendingItsOldLease", sameSidActiveRelogonCanStopWithoutExtendingItsOldLease);
        run("legacyDefaultIsMigratedAfterDigestValidationAndStrictChoiceIsPreserved", legacyDefaultIsMigratedAfterDigestValidationAndStrictChoiceIsPreserved);
        run("explicitNoBlockingOpensImmediatelyAndConnectsWithoutAnyArm", explicitNoBlockingOpensImmediatelyAndConnectsWithoutAnyArm);
        run("authenticatedNoBlockingInterruptsAnInFlightConnectBeforeDurableReply", authenticatedNoBlockingInterruptsAnInFlightConnectBeforeDurableReply);
        run("oldCallerCannotOpenOrSuppressANewOwnersGuardDuringHandoff", oldCallerCannotOpenOrSuppressANewOwnersGuardDuringHandoff);
    } catch (const std::exception& ex) {
        std::cerr << ex.what() << '\n';
        return 1;
    }
    std::cout << "[SUMMARY] total=" << attempted << " passed=" << attempted - failures << " failed=" << failures << std::endl;
    return failures == 0U ? 0 : 1;
}
