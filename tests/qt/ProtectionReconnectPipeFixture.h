#pragma once

#if defined(_WIN32) || defined(WIN32)

#include "agent/LocalAgentVpnAgent.h"
#include "agent/ProtectionJournalCodec.h"
#include "agent/WindowsClientUserContract.h"
#include "agent/WindowsUserReattachReceipt.h"
#include "agent/windows/WindowsNamedPipeAgent.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsProtectionCoordinator.h"
#include "agent/windows/WindowsProtectionLifecycleGate.h"

#include <QDebug>
#include <QUuid>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <optional>
#include <shared_mutex>
#include <stdexcept>
#include <thread>
#include <vector>

// All native policy/engine effects below are inert memory seams. The GUI,
// failover bridge, authenticated named-pipe transport, coordinator and journal
// codec/store are the production implementations.
namespace reconnect_pipe_test {
using namespace devour;
using namespace agent;
using namespace agent::protection;

inline std::string canonicalCurrentUserSid()
{
    const auto sid = currentProcessUserSid();
    if (!sid) throw std::runtime_error("reconnect fixture user SID unavailable");
    return std::string(sid->begin(), sid->end());
}

class MemoryIo final : public IWindowsProtectionStateFileIo {
public:
    std::array<std::atomic<WindowsProtectionStateFileIoError>, 3U> readErrors{};
    std::array<std::atomic<WindowsProtectionStateFileIoError>, 3U> writeErrors{};
    std::atomic<std::uint64_t> readCalls{0U}, failReadAt{0U}, ordinalReadFaultHits{0U};
    std::atomic<bool> failReadbackAfterReattachWrite{false};
    std::atomic<std::uint64_t> reattachRecordFaultArmed{0U};
    WindowsProtectionStateFileIoError lock() override { return WindowsProtectionStateFileIoError::None; }
    WindowsProtectionStateFileRead readProtected(WindowsProtectionStateFile file, std::size_t maximum) override
    {
        const std::lock_guard lock(mutex_);
        const auto call = ++readCalls;
        if (call == failReadAt.load()) {
            ++ordinalReadFaultHits;
            return {.error = WindowsProtectionStateFileIoError::Unavailable};
        }
        if (const auto error = readErrors.at(static_cast<std::size_t>(file) - 1U).load();
            error != WindowsProtectionStateFileIoError::None) return {.error = error};
        const auto& bytes = files_.at(static_cast<std::size_t>(file) - 1U);
        if (!bytes) return {.error = WindowsProtectionStateFileIoError::NotFound};
        if (bytes->size() > maximum) return {.error = WindowsProtectionStateFileIoError::Oversize};
        return {.bytes = *bytes};
    }
    WindowsProtectionStateFileIoError writeAtomicProtected(WindowsProtectionStateFile file,
        std::span<const std::uint8_t> bytes) override
    {
        const std::lock_guard lock(mutex_);
        if (const auto error = writeErrors.at(static_cast<std::size_t>(file) - 1U).load();
            error != WindowsProtectionStateFileIoError::None) return error;
        files_.at(static_cast<std::size_t>(file) - 1U) = std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        if (file == WindowsProtectionStateFile::Record && failReadbackAfterReattachWrite) {
            const auto decoded = decodeProtectionJournal(bytes);
            if (decoded.error == ProtectionError::None && decoded.record.pendingTransition &&
                decoded.record.pendingTransition->command == ProtectionCommandKind::Reattach &&
                failReadbackAfterReattachWrite.exchange(false)) {
                ++reattachRecordFaultArmed;
                failReadAt = readCalls.load() + 1U;
            }
        }
        return WindowsProtectionStateFileIoError::None;
    }
    WindowsProtectionStateFileRead readOwnerStopProtected(std::size_t maximum) override
    { return readProtected(WindowsProtectionStateFile::OwnerStop, maximum); }
    WindowsProtectionStateFileIoError writeOwnerStopProtected(std::span<const std::uint8_t> bytes) override
    { return writeAtomicProtected(WindowsProtectionStateFile::OwnerStop, bytes); }
private:
    std::mutex mutex_;
    std::array<std::optional<std::vector<std::uint8_t>>, 3U> files_;
};

class ReattachReceiptIo final : public IWindowsUpdateAuthorizationFileIo {
public:
    std::array<std::atomic<WindowsUpdateAuthorizationFileIoError>, 2U> readErrors{}, writeErrors{};
    std::array<std::atomic<std::uint64_t>, 2U> perFileReadFaultHits{};
    std::atomic<std::uint64_t> readCalls{0U}, readFaultHits{0U}, recordWrites{0U}, floorWrites{0U};
    std::atomic<std::uint64_t> failReadAt{0U}, intentReadbackFaultArmed{0U}, oneShotReadFaultHits{0U};
    std::atomic<bool> failReadbackAfterIntentWrite{false};
    WindowsUpdateAuthorizationFileIoError lock() override { return WindowsUpdateAuthorizationFileIoError::None; }
    WindowsUpdateAuthorizationFileRead readProtected(WindowsUpdateAuthorizationFile file, std::size_t maximum) override
    {
        const std::lock_guard lock(mutex_);
        const auto call = ++readCalls;
        if (call == failReadAt.load()) {
            ++readFaultHits;
            ++oneShotReadFaultHits;
            return {.error = WindowsUpdateAuthorizationFileIoError::Unavailable};
        }
        const auto index = static_cast<std::size_t>(file) - 1U;
        if (index >= files_.size()) return {.error = WindowsUpdateAuthorizationFileIoError::Unavailable};
        if (const auto error = readErrors[index].load(); error != WindowsUpdateAuthorizationFileIoError::None) {
            ++readFaultHits;
            ++perFileReadFaultHits[index];
            return {.error = error};
        }
        const auto& bytes = files_[index];
        if (!bytes) return {.error = WindowsUpdateAuthorizationFileIoError::NotFound};
        if (bytes->size() > maximum) return {.error = WindowsUpdateAuthorizationFileIoError::Oversize};
        return {.bytes = *bytes};
    }
    WindowsUpdateAuthorizationFileIoError writeAtomicProtected(WindowsUpdateAuthorizationFile file,
        std::span<const std::uint8_t> bytes) override
    {
        const std::lock_guard lock(mutex_);
        const auto index = static_cast<std::size_t>(file) - 1U;
        if (index >= files_.size()) return WindowsUpdateAuthorizationFileIoError::StorageFailure;
        if (const auto error = writeErrors[index].load(); error != WindowsUpdateAuthorizationFileIoError::None) return error;
        files_[index] = std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        if (file == WindowsUpdateAuthorizationFile::Record && failReadbackAfterIntentWrite) {
            const auto decoded = decodeWindowsUserReattachReceipt(bytes);
            if (decoded.decoded() && decoded.receipt->phase == WindowsUserReattachPhase::Intent &&
                failReadbackAfterIntentWrite.exchange(false)) {
                ++intentReadbackFaultArmed;
                failReadAt = readCalls.load() + 1U;
            }
        }
        if (file == WindowsUpdateAuthorizationFile::Record) ++recordWrites;
        else ++floorWrites;
        return WindowsUpdateAuthorizationFileIoError::None;
    }
private:
    std::mutex mutex_;
    std::array<std::optional<std::vector<std::uint8_t>>, 2U> files_;
};

class Native final : public IWindowsProtectionCoordinatorNative {
public:
    std::string canonicalSid{canonicalCurrentUserSid()};
    ReattachReceiptIo reattachIo;
    std::atomic<bool> reattachRootExists{false}, reattachRootAvailable{true};
    std::atomic<bool> reattachAuthorityUncertain{false}, reattachRetryIntent{false};
    std::atomic<std::uint64_t> reattachRootFaultHits{0U};
    std::atomic<std::uint64_t> elapsed{10'000U};
    std::atomic<bool> clockTrusted{true};
    std::atomic<bool> nativeProofAvailable{true}, networkDebtsClean{true};
    std::atomic<bool> global{false}, selective{false}, requested{false}, connected{false};
    std::atomic<unsigned> arms{0U}, protectedTeardowns{0U};
    std::atomic<ProtectionError> protectedTeardownError{ProtectionError::None};
    std::atomic<bool> lostRetainedBlock{false}, retentionWatch{false};
    std::atomic<bool> restoreNativeOnResume{false};
    std::atomic<unsigned> resumes{0U};
    std::atomic<ProtectionMode> mode{ProtectionMode::NoBlocking};
    std::atomic<bool> scopedUsers{false};

    bool hasUserScopes() const noexcept override { return scopedUsers; }
    ProtectionError admitUserCommand(const AuthenticatedDiagnosticActor& actor,
        const LocalAgentWireRequest& request, const JournalRecord& record, const Generation&) override
    {
        if (!scopedUsers) return ProtectionError::None;
        if (!actor.alive() || !actor.hasProtectionScope() ||
            actor.principalKey() != windowsUserPrincipalDigest(canonicalSid)) return ProtectionError::Unauthorized;
        if (request.command == LocalAgentCommand::ProtectionStatus) return ProtectionError::None;
        if (!isZeroDigest(record.owner.principalDigest) && record.owner.principalDigest != actor.principalKey() &&
            !canWindowsUserIdleHandoff(record, cleanHandoffNativeProof(), networkDebtsClean)) return ProtectionError::MachineBusy;
        return ProtectionError::None;
    }

    ProtectionError configureProtectionMode(ProtectionMode value) override
    {
        mode = value;
        if (value == ProtectionMode::NoBlocking) {
            if (retentionWatch && global) lostRetainedBlock = true;
            global = false;
        }
        return ProtectionError::None;
    }
    ProtectionError beginConnectionProtection() override
    {
        // These full-tunnel rows transmit the real bridge's default Off
        // split policy. No selective BLOCK is invented by the native seam.
        requested = true;
        return ProtectionError::None;
    }
    void stopConnectionProtection() noexcept override { requested = false; selective = false; }
    bool cleanHandoffNativeProof() override
    {
        // Match WindowsProtectionRuntime: positive open policy, no adapter
        // instances and no network debt. An unavailable proof is not clean.
        return nativeProofAvailable && networkDebtsClean && !connected &&
            windowsProtectionOpenAdmissionAllowed(mode.load(), observeProtection());
    }
    bool resetAfterCompletedOwnerRelease() override { return !global && !selective && !connected; }
    bool userInternetReleased() override { return !global && !selective; }
    bool validateUserReattach(const JournalRecord& record) override
    {
        reattachAuthorityUncertain = false;
        reattachRetryIntent = false;
        const auto uncertain = [this] { reattachAuthorityUncertain = true; return false; };
        if (!reattachRootAvailable) { ++reattachRootFaultHits; return uncertain(); }
        if (!reattachRootExists) return true;
        WindowsUserReattachReceiptStore receipts(reattachIo);
        const auto recovery = receipts.recover(record);
        if (!recovery.ok()) return uncertain();
        if (recovery.action == WindowsUserReattachRecoveryAction::RetryIntent) {
            reattachRetryIntent = true;
            return false;
        }
        if (recovery.action == WindowsUserReattachRecoveryAction::CommitCompleted) {
            if (!recovery.receipt) return uncertain();
            auto completed = *recovery.receipt;
            completed.phase = WindowsUserReattachPhase::Completed;
            completed.receiptDigest = digestWindowsUserReattachReceipt(completed);
            if (!receipts.commitCompleted(completed, record).ok()) return uncertain();
        }
        return true;
    }
    bool userReattachAuthorityUncertain() const noexcept override { return reattachAuthorityUncertain.load(); }
    bool userReattachRetryIntent() const noexcept override { return reattachRetryIntent.load(); }
    bool beginUserReattach(const AuthenticatedDiagnosticActor& actor, const JournalRecord& record) override
    {
        if (!actor.alive() || !actor.hasProtectionScope() || !reattachRootAvailable || record.generation.value == UINT64_MAX ||
            record.owner.principalDigest != actor.principalKey() || actor.principalKey() != windowsUserPrincipalDigest(canonicalSid)) return false;
        reattachRootExists = true;
        const auto now = trustedClock();
        WindowsUserReattachReceipt intent{.canonicalSid = canonicalSid, .scopeDigest = windowsUserScopeDigest(canonicalSid),
            .oldOwner = record.owner, .newOwner = {actor.principalKey(), actor.logonKey(), actor.authorizationEpoch()},
            .processOwnerKey = actor.ownerKey(), .oldGeneration = record.generation, .newGeneration = record.generation,
            .issuedClock = {now.bootIdDigest, now.bootElapsedMs, now.wallUnixSeconds, now.trusted}};
        ++intent.newGeneration.value;
        intent.receiptDigest = digestWindowsUserReattachReceipt(intent);
        WindowsUserReattachReceiptStore receipts(reattachIo);
        const auto previous = receipts.load();
        if (previous.receipt && previous.receipt->phase == WindowsUserReattachPhase::Intent)
            return receipts.replaceUnappliedIntent(intent, record).ok();
        return receipts.beginIntent(intent).ok();
    }
    bool completeUserReattach(const JournalRecord& record) override
    {
        if (!reattachRootAvailable) return false;
        WindowsUserReattachReceiptStore receipts(reattachIo);
        const auto loaded = receipts.load();
        if (!loaded.receipt) return false;
        auto completed = *loaded.receipt;
        completed.phase = WindowsUserReattachPhase::Completed;
        completed.receiptDigest = digestWindowsUserReattachReceipt(completed);
        return receipts.commitCompleted(completed, record).ok();
    }
    ClockSample trustedClock() override
    {
        if (!clockTrusted) return {};
        ClockSample value{.bootElapsedMs = elapsed.load(), .wallUnixSeconds = 2'000'000'000U + elapsed / 1000U,
            .trusted = true};
        value.bootIdDigest.fill(11U);
        return value;
    }
    WindowsProtectionObservation observeProtection() override
    {
        return {.state = global ? WindowsProtectionObservedState::OwnedGuarded : WindowsProtectionObservedState::CleanOpen,
            .preexistingGuard = global.load(), .nativeOwnedGuard = global.load(), .selectiveGuard = selective.load()};
    }
    bool guardedEngineAvailable(const std::optional<LocalAgentSessionSelection>&) override { return true; }
    WindowsProtectionSelectionProofResult originalSelectionProof(const std::optional<LocalAgentSessionSelection>&) override
    {
        SelectionReference proof{.stagedSelectionPresent = true, .profileValidityAnchorPresent = true,
            .originalValidityProofPreserved = true};
        proof.stagedSelectionDigest.fill(21U); proof.profileValidityAnchorDigest.fill(22U);
        return {.proof = proof};
    }
    ConnectionReadinessEvidence readinessEvidence() override
    { return {.engineAccepted = connected.load(), .nativeHandshakeFresh = connected.load(),
        .peerRxObserved = connected.load(), .peerRxRequired = true}; }
    ProtectionError armAndObserveBlock(const Generation&) override
    { ++arms; global = true; return ProtectionError::None; }
    ProtectionError stopAllAndProveClean(ProtectionReleaseReason reason, const Generation&) override
    {
        connected = false;
        if (reason == ProtectionReleaseReason::AdministrativeRecovery) {
            ++protectedTeardowns;
            if (mode != ProtectionMode::NoBlocking && !global) lostRetainedBlock = true;
            return protectedTeardownError.load();
        }
        return ProtectionError::None;
    }
    ProtectionError releaseOwnedGuard(ProtectionReleaseReason, const Generation&) override
    {
        // Ordinary NoBlocking reconnect drops global policy while the selected
        // selectors remain owned by the still-requested connection.
        if (retentionWatch && global) lostRetainedBlock = true;
        global = false;
        if (!requested) selective = false;
        return ProtectionError::None;
    }
    ProtectionError resumeOriginalSelection(const SelectionReference&, const Generation&) override
    { ++resumes; if (restoreNativeOnResume) connected = true; return ProtectionError::None; }
    bool openEverything() noexcept
    {
        if (retentionWatch && global) lostRetainedBlock = true;
        requested = false; global = false; selective = false; connected = false; return true;
    }
};

class FakeService final : public IProtectionControl {
public:
    explicit FakeService(ProtectionMode mode)
        : store(ioOwner), coordinator(store, native, configuration(mode))
    {
        const auto initial = coordinator.initialize();
        if (!initial.initialized || initial.error != ProtectionError::None)
            throw std::runtime_error("named-pipe reconnect coordinator did not initialize");
    }
    Generation captureGeneration() const noexcept override
    { std::shared_lock lifetime(coordinatorLifetime); return coordinator.captureGeneration(); }
    ProtectionSnapshot ownerReleaseStatus(const AuthenticatedDiagnosticActor& actor) override
    {
        runProtectionStatusBarrier();
        std::shared_lock lifetime(coordinatorLifetime);
        ++ownerStatusReads;
        auto snapshot = coordinator.ownerReleaseStatus(actor);
        recordProtectionStatus(snapshot);
        return snapshot;
    }
    ProtectionSnapshot reconnectStatus(const AuthenticatedDiagnosticActor& actor, const Generation& epoch) override
    { std::shared_lock lifetime(coordinatorLifetime); ++reconnectStatusReads; return coordinator.reconnectStatus(actor, epoch); }
    LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor& actor, const LocalAgentWireRequest& request,
        const Generation& captured, const std::function<LocalAgentWireResponse()>& legacy) override
    {
        if (request.command == LocalAgentCommand::ProtectionStatus) runProtectionStatusBarrier();
        std::shared_lock lifetime(coordinatorLifetime);
        if (request.command == LocalAgentCommand::ProtectionStatus && loseNextProtectionStatus.exchange(false)) {
            ++lostProtectionStatuses;
            return {.requestId = request.context.requestId, .error = LocalAgentError::Unavailable};
        }
        if ((request.command == LocalAgentCommand::SessionHealth || request.command == LocalAgentCommand::CounterHealth) &&
            healthUnavailable) return {.requestId = request.context.requestId, .error = LocalAgentError::Unavailable};
        if (request.command == LocalAgentCommand::ConnectSession) {
            const std::lock_guard lock(mutex);
            ++connectAttempts;
            connectAuthorities.push_back(request.connectAuthority);
        }
        if (request.command == LocalAgentCommand::DisconnectSession) ++legacyDisconnectCalls;
        if (request.command == LocalAgentCommand::ReleaseProtection) ++legacyReleaseCalls;
        if (request.command == LocalAgentCommand::ReleaseOwnedProtection) ++explicitOwnerReleases;
        auto response = coordinator.handle(actor, request, captured, [&] {
            LocalAgentWireResponse response{.requestId = request.context.requestId};
            switch (request.command) {
            case LocalAgentCommand::Capabilities:
                response.capabilities = LocalAgentCapabilities{.available = true, .protocolVersion = LocalAgentProtocolVersion,
                    .maximumRequestBytes = MaximumAgentRequestBytes,
                    .supportedProtocols = {"trojan", "vmess", "wg_adaptive", "xray_client"},
                    .sessionCommandsAvailable = true, .healthCommandAvailable = true};
                return response;
            case LocalAgentCommand::ConnectSession: {
                std::unique_lock lock(mutex);
                ++connects;
                if (connects == 1U) {
                    initialEntered = true;
                    changed.wait_for(lock, std::chrono::seconds(8), [&] { return !holdInitial || releaseReplacement; });
                }
                if (connects > 1U) {
                    replacementEntered = true;
                    if (native.mode != ProtectionMode::NoBlocking && !native.global)
                        native.lostRetainedBlock = true;
                    changed.wait_for(lock, std::chrono::seconds(8), [&] { return !holdReplacement || releaseReplacement; });
                }
                if (!native.requested) {
                    response.session = LocalAgentSessionResult{.error = LocalAgentError::Rejected,
                        .sessionError = LocalAgentSessionError::CleanupFailure};
                    return response;
                }
                selection = request.sessionSelection;
                native.connected = true;
                response.session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Connected, .selection = selection};
                return response;
            }
            case LocalAgentCommand::SessionStatus: {
                const std::lock_guard lock(mutex);
                if (native.connected && loseProtectionAfterConnectedStatus.exchange(false)) loseNextProtectionStatus = true;
                response.session = LocalAgentSessionResult{.state = native.connected ? LocalAgentConnectionState::Connected
                    : LocalAgentConnectionState::Disconnected, .selection = native.connected ? selection : std::nullopt};
                return response;
            }
            case LocalAgentCommand::SessionHealth:
            case LocalAgentCommand::CounterHealth: {
                const std::lock_guard lock(mutex);
                LocalAgentHealthResult health;
                if (native.connected && selection) {
                    ++healthySamples;
                    health.snapshot = LocalAgentHealthSnapshot{.selection = *selection,
                    .engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true,
                    .dnsHealthy = true, .egressProbeHealthy = true, .rxBytes = 4096U, .txBytes = 2048U,
                    .handshakeAgeBucket = 2U, .probeFresh = true};
                }
                // The service answered: an absent native instance is typed
                // missing health, as in WindowsWireGuardSession::health().
                // Transport-loss injection remains a separate client fault.
                else { ++missingHealthSamples; health.sessionError = LocalAgentSessionError::HealthUnavailable; }
                if (request.command == LocalAgentCommand::CounterHealth) response.counterHealth = std::move(health);
                else response.health = std::move(health);
                return response;
            }
            case LocalAgentCommand::ExtensionCapabilities:
                response.extensionCapabilities = LocalAgentStandbyCapabilities{};
                return response;
            default: return legacy();
            }
        });
        if (request.command == LocalAgentCommand::ProtectionStatus && response.protection)
            recordProtectionStatus(*response.protection);
        return response;
    }
    void unblock()
    {
        { const std::lock_guard lock(mutex); releaseReplacement = true; }
        changed.notify_all();
    }
    void expireNormalWindow()
    {
        native.elapsed += 46'000U;
        (void)coordinator.tick();
    }
    void restartCoordinator(bool requireSuccess = true)
    {
        std::unique_lock lifetime(coordinatorLifetime);
        const auto mode = native.mode.load();
        std::destroy_at(&coordinator);
        std::construct_at(&coordinator, store, native, configuration(mode));
        const auto restored = coordinator.initialize();
        if (requireSuccess && (!restored.initialized || restored.error != ProtectionError::None))
            throw std::runtime_error("named-pipe coordinator crash reconstruction failed");
    }
    // Same durable lifecycle publications as the stopped-service external
    // recovery/uninstall entry points. Only native removal is inert here;
    // journal codec/store, helper functions and restarted coordinator are real.
    void externalAdministrativeCleanupAndRestart(const bool retireOwner)
    {
        {
            std::unique_lock lifetime(coordinatorLifetime);
            const auto loaded = store.load();
            if (!loaded.loaded()) throw std::runtime_error("administrative cleanup journal unavailable");
            if (isZeroDigest(loaded.record->owner.principalDigest) ||
                isZeroDigest(loaded.record->owner.logonDigest) || !loaded.record->owner.authorizationEpoch)
                throw std::runtime_error("administrative regression requires the existing authenticated owner");
            const auto intent = prepareWindowsProtectionUninstallIntent(*loaded.record,
                retireOwner ? ProtectionReleaseReason::Uninstall : ProtectionReleaseReason::AdministrativeRecovery,
                WindowsProtectionMaintenanceOrigin::ExternalAdministrative);
            if (!intent) throw std::runtime_error("administrative cleanup intent was refused");
            const auto prepared = store.saveRecord(*intent, loaded.stamp);
            if (!prepared.saved()) throw std::runtime_error("administrative cleanup intent did not persist");
            if (!native.openEverything()) throw std::runtime_error("inert administrative cleanup failed");
            { const std::lock_guard lock(mutex); selection.reset(); }
            const auto completed = completeWindowsProtectionUninstallIntent(*intent, true, retireOwner,
                WindowsProtectionMaintenanceOrigin::ExternalAdministrative);
            if (!completed || !store.saveRecord(*completed, prepared.stamp).saved())
                throw std::runtime_error("administrative cleanup completion did not persist");
        }
        restartCoordinator();
    }
    void seedOldLogonOwnerForNextMutation()
    {
        {
            std::unique_lock lifetime(coordinatorLifetime);
            const auto loaded = store.load();
            if (!loaded.loaded()) throw std::runtime_error("relogon journal unavailable");
            auto record = *loaded.record;
            // The next pipe actor keeps the SID and presents its real new
            // logon/authorization epoch. Persist the former logon only.
            record.owner.logonDigest[0] ^= 0x5aU;
            if (record.owner.authorizationEpoch > 1U) --record.owner.authorizationEpoch;
            if (!store.saveRecord(record, loaded.stamp).saved())
                throw std::runtime_error("relogon journal seed failed");
        }
        restartCoordinator();
    }
    void restoreRestartedSession()
    {
        std::shared_lock lifetime(coordinatorLifetime);
        native.restoreNativeOnResume = true;
        const auto restored = coordinator.restoreConnectionAfterUnexpectedRestart(coordinator.captureGeneration());
        const auto observed = coordinator.observeConnection();
        if (restored.error != ProtectionError::None || observed.error != ProtectionError::None ||
            observed.record.phase != ProtectionPhase::OnlineProtected || !native.connected)
            throw std::runtime_error("service automatic crash restore failed: error=" +
                std::to_string(static_cast<unsigned>(restored.error)) + " observed=" +
                std::to_string(static_cast<unsigned>(observed.error)) + " phase=" +
                std::to_string(static_cast<unsigned>(observed.record.phase)));
    }
    void completeOwnerStop()
    {
        std::shared_lock lifetime(coordinatorLifetime);
        (void)coordinator.tick();
    }
    // The pipe still authenticates the real admitted test process as B. Only
    // the persisted former owner's principal is changed to represent A; no
    // operating-system identity, user profile or network setting is touched.
    void seedForeignStoppedOwner(bool legacySchemaWithoutWatermark)
    {
        {
            std::unique_lock lifetime(coordinatorLifetime);
            const auto loaded = store.load();
            if (!loaded.loaded()) throw std::runtime_error("handoff journal unavailable");
            auto record = *loaded.record;
            if (record.phase != ProtectionPhase::IdleOpen || native.connected || native.requested)
                throw std::runtime_error("handoff fixture requires a confirmed clean owner Stop");
            record.owner.principalDigest[0] ^= 0x5aU;
            if (legacySchemaWithoutWatermark) {
                std::uint8_t kept = 0U;
                for (std::uint8_t index = 0U; index < record.idempotencyReceiptCount; ++index)
                    if (!protectionReceiptIsExplicitOwnerStopMarker(record.idempotencyReceipts[index]))
                        record.idempotencyReceipts[kept++] = record.idempotencyReceipts[index];
                for (auto index = kept; index < record.idempotencyReceiptCount; ++index)
                    record.idempotencyReceipts[index] = {};
                record.idempotencyReceiptCount = kept;
                if (lastExplicitOwnerStopGeneration(record))
                    throw std::runtime_error("legacy schema-3 seed still contains its Stop watermark");
            }
            if (!store.saveRecord(record, loaded.stamp).saved())
                throw std::runtime_error("handoff journal seed failed");
        }
        restartCoordinator();
        if (legacySchemaWithoutWatermark && !lastExplicitOwnerStopGeneration(coordinator.snapshot().record))
            throw std::runtime_error("legacy schema-3 clean Release did not restore its Stop watermark at startup");
    }
    std::shared_ptr<MemoryIo> ioOwner{std::make_shared<MemoryIo>()};
    MemoryIo& io{*ioOwner};
    WindowsProtectionStateStore store;
    Native native;
    WindowsProtectionCoordinator coordinator;
    mutable std::shared_mutex coordinatorLifetime;
    std::mutex mutex;
    std::condition_variable changed;
    std::optional<LocalAgentSessionSelection> selection;
    std::vector<std::optional<Generation>> connectAuthorities;
    std::atomic<unsigned> connects{0U}, connectAttempts{0U};
    std::atomic<unsigned> healthySamples{0U}, missingHealthSamples{0U};
    std::atomic<unsigned> successfulProtectionStatuses{0U};
    std::optional<ProtectionSnapshot> lastSuccessfulProtectionStatus;
    std::function<void()> beforeNextProtectionStatus;
    std::atomic<unsigned> legacyDisconnectCalls{0U}, legacyReleaseCalls{0U};
    std::atomic<unsigned> explicitOwnerReleases{0U};
    std::atomic<unsigned> ownerStatusReads{0U}, reconnectStatusReads{0U};
    std::atomic<bool> replacementEntered{false};
    std::atomic<bool> initialEntered{false}, holdInitial{false};
    std::atomic<bool> holdReplacement{false}, releaseReplacement{false};
    std::atomic<bool> loseNextProtectionStatus{false}, healthUnavailable{false};
    std::atomic<bool> loseProtectionAfterConnectedStatus{false};
    std::atomic<unsigned> lostProtectionStatuses{0U};
private:
    void runProtectionStatusBarrier()
    {
        std::function<void()> barrier;
        { const std::lock_guard lock(mutex); barrier = std::move(beforeNextProtectionStatus); beforeNextProtectionStatus = {}; }
        if (barrier) barrier();
    }
    void recordProtectionStatus(const ProtectionSnapshot& snapshot)
    {
        if (!snapshot.available || snapshot.error != ProtectionError::None) return;
        const std::lock_guard lock(mutex);
        lastSuccessfulProtectionStatus = snapshot;
        ++successfulProtectionStatuses;
    }
    WindowsProtectionCoordinatorConfig configuration(ProtectionMode mode)
    {
        WindowsProtectionCoordinatorConfig config{.defaultMode = mode,
            .cleanupRetryNow = [this] { return std::chrono::steady_clock::time_point{
                std::chrono::milliseconds(native.elapsed.load())}; },
            .emergencyReleaseOwnedPolicy = [this] { return native.openEverything(); }};
        config.machineSessionId.fill(31U);
        return config;
    }
};

class Service final {
public:
    explicit Service(ProtectionMode mode) try : control(std::make_shared<FakeService>(mode))
    {
        const auto sid = currentProcessUserSid();
        const auto hash = currentProcessImageSha256();
        if (!sid || !hash) throw std::runtime_error("named-pipe reconnect identity unavailable");
        clientConfig = {.pipeName = L"\\\\.\\pipe\\Devour.r046f-" + QUuid::createUuid().toString(QUuid::WithoutBraces).toStdWString(),
            .expectedServerSid = *sid, .expectedServerImageSha256 = *hash,
            .connectTimeout = std::chrono::seconds(2), .requestTimeout = std::chrono::seconds(3)};
        for (unsigned lane = 0; lane != 3U; ++lane) {
            WindowsNamedPipeServerConfiguration config{.pipeName = clientConfig.pipeName,
                .allowedClientSid = *sid, .allowedClientImageSha256 = *hash,
                .capabilities = {.available = true, .protocolVersion = LocalAgentProtocolVersion,
                    .maximumRequestBytes = MaximumAgentRequestBytes},
                // Match the service's idle listener cadence. A 50-ms accept
                // churn races client handshakes, unrelated to proof deadlines.
                .acceptTimeout = std::chrono::milliseconds(500), .requestTimeout = std::chrono::seconds(3)};
            if (lane == 1U) { config.pipeName += L"-protection"; config.ownerReleaseCommandsOnly = true; }
            if (lane == 2U) { config.pipeName += L"-protection-mode"; config.protectionModeCommandsOnly = true; }
            config.protectionControl = control;
            config.diagnosticAuthorizationEpoch = 9U;
            servers.push_back(std::make_unique<WindowsNamedPipeAgentServer>(std::move(config)));
            auto* server = servers.back().get();
            if (!server->prepareListener()) throw std::runtime_error("named-pipe reconnect listener unavailable");
            threads.emplace_back([this, server](std::stop_token stop) {
                try {
                    while (!stop.stop_requested()) {
                        const auto result = server->serveOne();
                        if (result != WindowsNamedPipeServerResult::Served && result != WindowsNamedPipeServerResult::TimedOut)
                            transportFailures = true;
                    }
                } catch (...) { transportFailures = true; }
            });
        }
    }
    catch (const std::exception& error) {
        qCritical("Reconnect pipe fixture construction failed: %s", error.what());
        throw;
    }
    ~Service()
    {
        control->unblock();
        for (auto& thread : threads) thread.request_stop();
        for (auto& thread : threads) thread.join();
    }
    std::unique_ptr<WindowsNamedPipeAgentClient> client() const
    { return std::make_unique<WindowsNamedPipeAgentClient>(clientConfig); }
    std::shared_ptr<FakeService> control;
    std::atomic<bool> transportFailures{false};
private:
    WindowsNamedPipeClientConfiguration clientConfig;
    std::vector<std::unique_ptr<WindowsNamedPipeAgentServer>> servers;
    std::vector<std::jthread> threads;
};

// Own the pipe client for the real LocalAgentVpnAgent's full lifetime, while
// preserving ApplicationController's production session-adoption interface.
class Bridge final : public failover::IVpnAgent, public ILocalAgentSessionControl {
public:
    Bridge(LocalAgentVpnProfileBinding profile, const Service& service,
        std::function<std::chrono::steady_clock::time_point()> healthClock = {})
        : client_(service.client()), agent_(std::move(profile), *client_, ids_, std::move(healthClock)) {}
    void enableKillSwitch() override { agent_.enableKillSwitch(); }
    void disableKillSwitch() override { agent_.disableKillSwitch(); }
    bool isKillSwitchEnabled() const override { return agent_.isKillSwitchEnabled(); }
    failover::AgentConnectResult connect(const failover::Candidate& candidate) override { return agent_.connect(candidate); }
    void disconnect() override { agent_.disconnect(); }
    failover::HealthSnapshot health() override { return agent_.health(); }
    bool adoptServiceOwnedCleanup(bool retain, bool protectedState) override
    { return agent_.adoptServiceOwnedCleanup(retain, protectedState); }
    void cancelPendingConnect() noexcept override { agent_.cancelPendingConnect(); }
    void setReconnectAuthority(std::optional<Generation> authority) noexcept override
    { agent_.setReconnectAuthority(authority); }
    bool adoptServiceSession(const LocalAgentSessionResult& status, const std::vector<failover::Candidate>& candidates) override
    { return agent_.adoptServiceSession(status, candidates); }
    bool adoptExplicitOwnerRelease(const ProtectionSnapshot& status) override { return agent_.adoptExplicitOwnerRelease(status); }
    bool adoptProtectedDisconnect(const ProtectionSnapshot& status) override { return agent_.adoptProtectedDisconnect(status); }
private:
    std::unique_ptr<WindowsNamedPipeAgentClient> client_;
    client::OpenSslRequestIdGenerator ids_;
    LocalAgentVpnAgent agent_;
};
} // namespace reconnect_pipe_test
#endif
