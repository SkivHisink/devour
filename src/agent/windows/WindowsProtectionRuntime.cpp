#include "agent/windows/WindowsProtectionRuntime.h"
#ifdef _WIN32
#include "agent/ProtocolDescriptor.h"
#include "agent/windows/WindowsNamedPipeBudget.h"
#include "agent/WindowsUserReattachReceipt.h"
#include "agent/windows/WindowsClientUsersPolicy.h"
#include "agent/windows/WindowsUpdateAuthorizationFileIo.h"
#include "profile/OpenSslCrypto.h"
#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticSpan.h"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <limits>
#include <stdexcept>
#include <system_error>
#include <thread>

namespace devour::agent {
namespace {
using namespace protection;
Digest32 hash(const std::string& text) { return profile::sha256(text).value_or(Digest32{}); }
std::string operationUuid(const Generation& generation, const std::uint64_t cleanupAttempt = 0U)
{
    auto operation = nlohmann::json::array({generation.machineSessionId, generation.value});
    if (cleanupAttempt != 0U) operation.push_back(cleanupAttempt);
    const auto digest = hash(operation.dump());
    constexpr char hex[] = "0123456789abcdef";
    std::string value; value.reserve(36U);
    for (std::size_t index = 0U; index < 16U; ++index) {
        if (index == 4U || index == 6U || index == 8U || index == 10U) value.push_back('-');
        auto byte = digest[index];
        if (index == 6U) byte = static_cast<std::uint8_t>((byte & 15U) | 64U);
        if (index == 8U) byte = static_cast<std::uint8_t>((byte & 63U) | 128U);
        value.push_back(hex[byte >> 4U]); value.push_back(hex[byte & 15U]);
    }
    return value;
}
// Numeric-only leaf evidence from already evaluated cleanup results. This
// helper performs no native observation, file IO or additional proof callback.
void recordOwnerCleanupFailure(const unsigned kind, const std::uint64_t predicate,
    const std::uint64_t sessionError = 0U, const std::uint64_t adapterError = 0U,
    const ProtectionError error = ProtectionError::CleanupRequired) noexcept
{
    diagnostics::record(diagnostics::Event::ConnectPhase, {
        {diagnostics::Field::Operation, 782U}, {diagnostics::Field::CleanupDebtKind, kind},
        {diagnostics::Field::CleanupDebtPredicate, predicate},
        {diagnostics::Field::AgentError, sessionError}, {diagnostics::Field::AdapterError, adapterError},
        {diagnostics::Field::ProtectionError, static_cast<std::uint64_t>(error)},
        {diagnostics::Field::Command, diagnostics::currentRequestTrace.command},
        {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
        {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
        {diagnostics::Field::Success, false},
    });
}
ProtectionError failure(const LocalAgentSessionError error)
{
    if (error == LocalAgentSessionError::None) return ProtectionError::None;
    if (error == LocalAgentSessionError::ProfileExpired) return ProtectionError::ProfileExpired;
    if (error == LocalAgentSessionError::ClockUntrusted) return ProtectionError::ClockUntrusted;
    return ProtectionError::CleanupRequired;
}
}
WindowsProtectionRuntime::WindowsProtectionRuntime(WindowsProtectionRuntimeConfig config) : config_(std::move(config))
{
    if (!config_.session || !config_.stageJournal || !config_.sessionJournal || !config_.adapters || !config_.guard ||
        !config_.clock || !config_.allNetworkDebtsClean || !config_.releaseReason) throw std::invalid_argument("missing protection runtime");
}
bool WindowsProtectionRuntime::networkDebtsClean() const
{
    diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::CleanupDebtProof);
    if (config_.independentNetworkDebtsClean) {
        diagnostics::DiagnosticSpan independent(diagnostics::SpanPhase::IndependentDebtProof);
        if (config_.independentNetworkDebtsClean()) return true;
    }
    return strictNetworkDebtsClean();
}
bool WindowsProtectionRuntime::strictNetworkDebtsClean() const
{
    diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::StrictDebtProof);
    return config_.allNetworkDebtsClean() ||
        (protectionMode_.load(std::memory_order_acquire) == ProtectionMode::NoBlocking &&
            config_.noBlockingNetworkDebtsClean && config_.noBlockingNetworkDebtsClean());
}
bool WindowsProtectionRuntime::waitForOwnedRetirementAndProveClean(const Generation& expected)
{
    diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::RetirementWait);
    std::uint64_t iterations = 0U, scheduledWaitMs = 0U;
    bool initialPending = false;
    const auto complete = [&](const bool success) {
        diagnostics::record(diagnostics::Event::ConnectPhase, {
            {diagnostics::Field::Operation, 773U}, {diagnostics::Field::Count, iterations},
            {diagnostics::Field::DelayMilliseconds, scheduledWaitMs},
            {diagnostics::Field::Busy, initialPending}, {diagnostics::Field::Success, success},
            {diagnostics::Field::Epoch, expected.value},
            {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
            {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
        });
        return success;
    };
    using Clock = std::chrono::steady_clock;
    const auto now = [&] { return config_.retirementNow ? config_.retirementNow() : Clock::now(); };
    // A quarantined endpoint-only worker owns no shared payload mutation.
    // Its debt still gates its own slot, never an independent engine/session.
    const auto independentClean = [&] {
        if (!config_.independentNetworkDebtsClean) return false;
        diagnostics::DiagnosticSpan independent(diagnostics::SpanPhase::IndependentDebtProof);
        return config_.independentNetworkDebtsClean();
    };
    if (independentClean()) {
        retirementDeadline_.reset();
        return complete(true);
    }
    // Stop has already transferred the exact instance to its native worker.
    // A successful handoff is not yet a journal/adapter absence proof. Allow
    // that owned retirement to finish, without extending the bounded grace
    // for an unrelated debt or accepting a terminal cleanup failure as clean.
    // The cleanup callback can hold the network-policy mutex while doing
    // native I/O. Poll its independent retirement state first: entering the
    // full journal/policy proof during that work would wait on its mutex
    // outside this deadline, and needlessly re-read all journals every 50ms.
    while (config_.ownedBackgroundRetirementPending && config_.ownedBackgroundRetirementPending()) {
        if (iterations == 0U) initialPending = true;
        // The coordinator's failure fallback may call cleanup again in the
        // same transition. It shares this deadline instead of waiting twice.
        if (!retirementDeadline_ || retirementDeadline_->first != expected)
            retirementDeadline_ = std::pair{expected, now() + LocalAgentUserspaceRetirementWaitBudget};
        const auto deadline = (std::min)(retirementDeadline_->second, localAgentResponseDeadline);
        const auto current = now();
        if (current >= deadline) {
            recordOwnerCleanupFailure(107U, 1U);
            return complete(false);
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - current);
        const auto delay = std::min(std::chrono::milliseconds(50), remaining);
        ++iterations;
        scheduledWaitMs += static_cast<std::uint64_t>(delay.count());
        if (config_.retirementWait) config_.retirementWait(delay);
        else std::this_thread::sleep_for(delay);
    }
    if (!networkDebtsClean()) {
        recordOwnerCleanupFailure(107U, 2U);
        return complete(false);
    }
    retirementDeadline_.reset();
    return complete(true);
}
ClockSample WindowsProtectionRuntime::trustedClock()
{
    const auto sample = config_.clock->sample();
    if (!sample || !isValidProfileValidityClockSample(*sample)) return {};
    const auto boot = hash("Devour protection boot v2:" + sample->bootId);
    return {.bootIdDigest = boot, .bootElapsedMs = sample->elapsedMilliseconds,
        .wallUnixSeconds = sample->wallUnixSeconds, .trusted = !isZeroDigest(boot)};
}

ProtectionError WindowsProtectionRuntime::admitUserCommand(const AuthenticatedDiagnosticActor& actor,
    const LocalAgentWireRequest& request,const JournalRecord& record,const Generation& captured)
{
    if ((request.command == LocalAgentCommand::StageProfile || request.command == LocalAgentCommand::StageLocalKeys) &&
        request.stageProfile) {
        const auto current = config_.stageJournal->load();
        const bool localSource = request.stageProfile->localKeySource ||
            (current.loaded() && current.record->request.localKeySource);
        const bool ownLeaseRenewal = request.command == LocalAgentCommand::StageLocalKeys &&
            request.stageProfile->localKeySource && !record.pendingStage && !record.pendingTransition &&
            !record.legacyUnmanagedSession &&
            (record.phase == ProtectionPhase::ConnectingProtected || record.phase == ProtectionPhase::OnlineProtected) &&
            (!config_.userScopes || (config_.boundPrincipal == actor.principalKey() &&
                record.owner.principalDigest == actor.principalKey())) &&
            config_.session->canRenewOwnLocalNetworkLease(*request.stageProfile);
        // Renewal changes no durable profile/source/route authority. The
        // ordinary fresh user-scope checks below still run under the machine
        // operation lease; the handler repeats exact validation before use.
        if (localSource && !ownLeaseRenewal && (!config_.session->canReplaceLocalSourceStage() || record.resumeSelection ||
            record.pendingStage || record.pendingTransition || record.legacyUnmanagedSession ||
            (record.phase != ProtectionPhase::IdleOpen && record.phase != ProtectionPhase::DisconnectedProtected)))
            return ProtectionError::CleanupRequired;
    }
    if(!config_.userScopes)return ProtectionError::None;
    const auto category=windowsUserCommandForAgentCommand(request.command);
    const bool readOnly=request.command==LocalAgentCommand::Capabilities ||
        request.command==LocalAgentCommand::ExtensionCapabilities ||
        request.command==LocalAgentCommand::EgressProofCapabilities ||
        request.command==LocalAgentCommand::ProtectionStatus ||
        category==WindowsUserCommand::ScopeIdentity || category==WindowsUserCommand::ReadNetwork;
    // The coordinator calls admission under its operation lease. Mutations
    // waiting for that lease must not commit using the earlier pipe snapshot.
    if(!readOnly)config_.userScopes->revalidateRequest();
    const auto policy=config_.userScopes->policy();if(!policy || !config_.userScopes->current(actor))return ProtectionError::Unauthorized;
    const auto sid=std::ranges::find_if(policy->allowedSids,[&](const auto& candidate){return windowsUserPrincipalDigest(candidate)==actor.principalKey();});
    if(sid==policy->allowedSids.end())return ProtectionError::Unauthorized;
    const auto c=request.command;
    // Capability discovery returns static supported operations. It neither
    // inspects a session nor acquires a diagnostic job/route; those commands
    // retain the full owner, reattach and fresh network-debt admission below.
    // A queued capabilities read must not spend that cleanup budget ahead of
    // an explicit Connect on the ordinary authenticated pipe.
    if(c==LocalAgentCommand::Capabilities || c==LocalAgentCommand::DiagnosticCapabilities ||
        c==LocalAgentCommand::ExtensionCapabilities ||
        c==LocalAgentCommand::EgressProofCapabilities || c==LocalAgentCommand::ProtectionStatus)
        return ProtectionError::None;
    const auto command=windowsUserCommandForAgentCommand(c);
    const bool disableBlocking = c == LocalAgentCommand::SetProtectionMode && request.protectionMutation &&
        request.protectionMutation->mode == ProtectionMode::NoBlocking &&
        validProtectionMutation(ProtectionOperation::SetMode, *request.protectionMutation) &&
        request.protectionMutation->expected == captured &&
        canWindowsUserDisableBlocking(*policy, *sid, actor, record, captured);
    const bool explicitOwnerRelease = c == LocalAgentCommand::ReleaseOwnedProtection && request.protectionMutation &&
        validProtectionMutation(ProtectionOperation::Release, *request.protectionMutation) &&
        request.protectionMutation->expected == captured &&
        canWindowsUserDisableBlocking(*policy, *sid, actor, record, captured);
    // An enrolled same-principal caller may always turn our blocking off. An
    // unfinished reattach receipt must not lock the user out of internet access.
    if (disableBlocking || explicitOwnerRelease) return ProtectionError::None;
    if(command!=WindowsUserCommand::ScopeIdentity && command!=WindowsUserCommand::ScopeStage &&
        command!=WindowsUserCommand::Reattach &&
        !validateUserReattach(record,command!=WindowsUserCommand::ReadNetwork))return ProtectionError::RecoveryRequired;
    // Staging B's envelope must not read or repair A's native session journal.
    const bool privateScope=command==WindowsUserCommand::ScopeIdentity || command==WindowsUserCommand::ScopeStage;
    // Restore the original eager observation ordering. The user-admission
    // contract still decides authority; every eligible command freshly proves
    // Open/debt state before evaluating that contract.
    const bool clean = !privateScope && windowsProtectionOpenAdmissionAllowed(record.mode, observeProtection());
    const bool strictDebtProof = record.owner.principalDigest != actor.principalKey() ||
        command == WindowsUserCommand::PrepareUpdate;
    const bool debtCommand = command == WindowsUserCommand::Connect || command == WindowsUserCommand::ReadNetwork ||
        command == WindowsUserCommand::MutateNetwork || command == WindowsUserCommand::PrepareUpdate;
    const bool debts = debtCommand && clean &&
        (strictDebtProof ? strictNetworkDebtsClean() : networkDebtsClean());
    const auto admission = admitWindowsUserCommand(*policy, *sid, actor, record, command, captured.value, clean, debts);
    diagnostics::record(diagnostics::Event::ConnectPhase, {
        {diagnostics::Field::Operation, 770U},
        {diagnostics::Field::Command, static_cast<std::uint64_t>(request.command)},
        {diagnostics::Field::Ready, debtCommand && clean},
        {diagnostics::Field::Success, admission == WindowsUserAdmission::Allowed},
        {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
        {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
    });
    switch(admission){
    case WindowsUserAdmission::Allowed:return ProtectionError::None;
    case WindowsUserAdmission::MachineBusy:return ProtectionError::MachineBusy;
    case WindowsUserAdmission::StaleGeneration:return ProtectionError::StaleGeneration;
    case WindowsUserAdmission::CleanupRequired:return ProtectionError::CleanupRequired;
    default:return ProtectionError::Unauthorized;
    }
}
ProtectionError WindowsProtectionRuntime::prepareCallerScope(const AuthenticatedDiagnosticActor& actor)
{
    if(!config_.userScopes)return ProtectionError::None;
    config_.userScopes->revalidateRequest();
    if(!config_.userScopes->current(actor))return ProtectionError::Unauthorized;
    if(config_.boundPrincipal==actor.principalKey())return ProtectionError::None;
    if(!windowsProtectionOpenAdmissionAllowed(protectionMode_.load(std::memory_order_acquire), observeProtection()) ||
        !strictNetworkDebtsClean())return ProtectionError::CleanupRequired;
    const auto scope=config_.userScopes->resolve(actor);
    if(!scope || !config_.session->rebindCredentialScope(scope->identity,scope->stageJournal,scope->clock))return ProtectionError::CleanupRequired;
    config_.stageJournal=scope->stageJournal;config_.clock=scope->clock;originalSelection_.reset();
    config_.boundPrincipal=scope->principalDigest;
    if(config_.activeStageSlot)config_.activeStageSlot->store(scope->stageJournal);
    return ProtectionError::None;
}
bool WindowsProtectionRuntime::cleanHandoffNativeProof()
{
    // NoBlocking has no WFP admission requirement after an unconfirmed startup
    // warning. The journal/adapter proof remains mandatory; the observation
    // stays OpenUnverified and is never published as positive BLOCK absence.
    return windowsProtectionOpenAdmissionAllowed(protectionMode_.load(std::memory_order_acquire), observeProtection()) &&
        !config_.adapters->hasInstances() && strictNetworkDebtsClean();
}

bool WindowsProtectionRuntime::validateUserReattach(const JournalRecord& record)
{
    return validateUserReattach(record,true);
}
bool WindowsProtectionRuntime::resetAfterCompletedOwnerRelease()
{
    diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::StrictDebtProof);
    const auto complete = [](const unsigned reason) {
        diagnostics::record(diagnostics::Event::ConnectPhase, {
            {diagnostics::Field::Operation, 776U}, {diagnostics::Field::NativeSubstep, reason},
            {diagnostics::Field::Success, reason == 0U},
            {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
            {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
        });
        return reason == 0U;
    };
    // Quarantine isolation is enough for ordinary unrelated engine use, but
    // resetting an old arm fence requires every old engine/worker to be gone.
    if (config_.adapters->hasInstances()) return complete(1U);
    if (!config_.allNetworkDebtsClean()) return complete(2U);
    if (config_.ownedBackgroundRetirementPending && config_.ownedBackgroundRetirementPending()) return complete(3U);
    const auto status = config_.session->status();
    if (status.state != LocalAgentConnectionState::Disconnected || !status.result.succeeded()) return complete(4U);
    return complete(config_.guard->resetBlockingInterruptionAfterCleanup() ? 0U : 5U);
}
bool WindowsProtectionRuntime::userInternetReleased()
{
    // A still-running payload worker may own the network-policy mutex. Its
    // absence cannot be inferred from WFP release or a detached native handle.
    if (config_.ownedBackgroundRetirementPending && config_.ownedBackgroundRetirementPending())
        return config_.independentNetworkDebtsClean && config_.independentNetworkDebtsClean();
    return networkDebtsClean();
}
bool WindowsProtectionRuntime::validateUserReattach(const JournalRecord& record,const bool allowCompletionWrite)
{
    userReattachAuthorityUncertain_.store(false, std::memory_order_release);
    userReattachRetryIntent_.store(false, std::memory_order_release);
    if(!config_.userScopes)return true;
    const auto uncertain = [&] {
        userReattachAuthorityUncertain_.store(true, std::memory_order_release);
        return false;
    };
    try {
        const auto root=config_.machineRoot/L"user-reattach-v1";
        std::error_code filesystemError;
        const bool exists = std::filesystem::exists(root, filesystemError);
        if (filesystemError) return uncertain();
        if(!exists)return true;
        if(!windowsSystemPrivatePath(root,true))return uncertain();
        WindowsUpdateAuthorizationFileIo io(root);WindowsUserReattachReceiptStore store(io);
        const auto recovery=store.recover(record);if(!recovery.ok())return uncertain();
        // A positively authenticated unapplied intent is a refusal to adopt,
        // distinct from unavailable authority that cannot release native Q.
        if(recovery.action==WindowsUserReattachRecoveryAction::RetryIntent){
            userReattachRetryIntent_.store(true, std::memory_order_release);
            return false;
        }
        if(recovery.action==WindowsUserReattachRecoveryAction::CommitCompleted){
            if(!allowCompletionWrite || !recovery.receipt)return uncertain();
            auto completed=*recovery.receipt;completed.phase=WindowsUserReattachPhase::Completed;
            completed.receiptDigest=digestWindowsUserReattachReceipt(completed);
            if(!store.commitCompleted(completed,record).ok())return uncertain();
        }
        return true;
    } catch (...) {
        return uncertain();
    }
}
bool WindowsProtectionRuntime::beginUserReattach(const AuthenticatedDiagnosticActor& actor,const JournalRecord& record)
{
    if(!config_.userScopes)return true;
    config_.userScopes->revalidateRequest();
    if(!config_.userScopes->current(actor) || record.generation.value==UINT64_MAX)return false;
    const auto policy=config_.userScopes->policy();if(!policy)return false;
    const auto sid=std::ranges::find_if(policy->allowedSids,[&](const auto& s){return windowsUserPrincipalDigest(s)==actor.principalKey();});
    if(sid==policy->allowedSids.end() || record.owner.principalDigest!=actor.principalKey())return false;
    const auto root=config_.machineRoot/L"user-reattach-v1";
    if(!ensureWindowsSystemPrivateDirectory(root))return false;
    WindowsUpdateAuthorizationFileIo io(root);WindowsUserReattachReceiptStore store(io);
    const auto now=trustedClock();
    WindowsUserReattachReceipt intent{.canonicalSid=*sid,.scopeDigest=windowsUserScopeDigest(*sid),
        .oldOwner=record.owner,.newOwner={actor.principalKey(),actor.logonKey(),actor.authorizationEpoch()},
        .processOwnerKey=actor.ownerKey(),.oldGeneration=record.generation,.newGeneration=record.generation,
        .issuedClock={now.bootIdDigest,now.bootElapsedMs,now.wallUnixSeconds,now.trusted}};
    ++intent.newGeneration.value;intent.receiptDigest=digestWindowsUserReattachReceipt(intent);
    const auto previous=store.load();
    if(previous.receipt && previous.receipt->phase==WindowsUserReattachPhase::Intent)
        return store.replaceUnappliedIntent(intent,record).ok();
    return store.beginIntent(intent).ok();
}
bool WindowsProtectionRuntime::completeUserReattach(const JournalRecord& record)
{
    if(!config_.userScopes)return true;
    WindowsUpdateAuthorizationFileIo io(config_.machineRoot/L"user-reattach-v1");WindowsUserReattachReceiptStore store(io);
    const auto receipt=store.load();if(!receipt.receipt)return false;
    auto completed=*receipt.receipt;completed.phase=WindowsUserReattachPhase::Completed;
    completed.receiptDigest=digestWindowsUserReattachReceipt(completed);
    return store.commitCompleted(completed,record).ok();
}
WindowsProtectionObservation WindowsProtectionRuntime::observeProtection()
{
    WindowsProtectionObservation result;
    const auto observed = config_.guard->observeProtectionPolicy();
    if (observed == WindowsWfpProtectionObservation::Unknown &&
        protectionMode_.load(std::memory_order_acquire) == ProtectionMode::NoBlocking &&
        config_.guard->openPolicyInspectionDeferred())
        result.state = WindowsProtectionObservedState::OpenUnverified;
    if (observed == WindowsWfpProtectionObservation::Absent || observed == WindowsWfpProtectionObservation::OwnedOpen)
        result.state = WindowsProtectionObservedState::CleanOpen;
    if (observed == WindowsWfpProtectionObservation::OwnedOpen || observed == WindowsWfpProtectionObservation::Protected)
        result.selectiveGuard = config_.guard->observeInverseProtection();
    if (observed == WindowsWfpProtectionObservation::Protected) {
        result.state = WindowsProtectionObservedState::OwnedGuarded;
        result.preexistingGuard = true; result.nativeOwnedGuard = true;
    }
    const auto v1 = config_.sessionJournal->load();
    result.legacyV1Journal = v1.loaded() && (v1.record->state != LocalAgentConnectionState::Disconnected ||
        v1.record->phase == WindowsWireGuardSessionJournalPhase::Prepared);
    if (result.legacyV1Journal && result.nativeOwnedGuard) result.state = WindowsProtectionObservedState::LegacyProtected;
    return result;
}
std::optional<LocalAgentSessionSelection> WindowsProtectionRuntime::selection(const std::optional<LocalAgentSessionSelection>& requested)
{
    if (requested) return requested;
    if (originalSelection_) return originalSelection_;
    const auto active = config_.session->activeSelection();
    if (active) return active;
    const auto journal = config_.sessionJournal->load();
    if (journal.loaded() && isValidWindowsWireGuardSessionSelection(journal.record->selection)) return journal.record->selection;
    return std::nullopt;
}
bool WindowsProtectionRuntime::guardedEngineAvailable(const std::optional<LocalAgentSessionSelection>& requested)
{
    const auto selected = selection(requested);
    if (!selected) {
        return std::ranges::any_of(config_.adapters->registrations(), [](const auto& entry) {
            return entry.engine != ProtocolEngineKind::AmneziaWireGuard || entry.adapter->agentManagedProtectionAvailable();
        });
    }
    const auto stage = config_.stageJournal->load();
    if (!stage.loaded()) return false;
    const auto candidate = std::ranges::find(stage.record->request.candidates, selected->candidateId, &AgentProfileCandidate::id);
    if (candidate == stage.record->request.candidates.end()) return false;
    const auto* protocol = findProtocolDescriptor(candidate->protocol);
    const auto adapter = config_.adapters->adapterFor(candidate->protocol);
    return protocol && adapter && (protocol->engine != ProtocolEngineKind::AmneziaWireGuard || adapter->agentManagedProtectionAvailable());
}
bool WindowsProtectionRuntime::unmanagedEngineAvailable(const LocalAgentSessionSelection& selected)
{
    const auto stage = config_.stageJournal->load();
    if (!stage.loaded()) return false;
    const auto candidate = std::ranges::find(stage.record->request.candidates, selected.candidateId, &AgentProfileCandidate::id);
    if (candidate == stage.record->request.candidates.end()) return false;
    const auto* protocol = findProtocolDescriptor(candidate->protocol);
    const auto adapter = config_.adapters->adapterFor(candidate->protocol);
    return protocol && protocol->engine == ProtocolEngineKind::AmneziaWireGuard && adapter && !adapter->agentManagedProtectionAvailable();
}

WindowsProtectionSelectionProofResult WindowsProtectionRuntime::originalSelectionProof(const std::optional<LocalAgentSessionSelection>& requested)
{
    return selectionProof(selection(requested), true);
}

static Digest32 stagedSelectionDigest(const StageProfileJournalRecord& stage, const LocalAgentSessionSelection& selected)
{
    return hash(nlohmann::json::array({"Devour staged protection selection v2", stage.payloadDigest,
        selected.profileId, selected.deviceId, selected.manifestVersion, selected.candidateId}).dump());
}

static Digest32 startupContinuityDigest(
    const StageProfileRequest& stage, const AgentProfileCandidate& candidate, const std::uint64_t savedManifest)
{
    auto digest = hash(nlohmann::json::array({"Devour startup candidate continuity v1", savedManifest,
        stage.profileId, stage.deviceId, candidate.entryCode, candidate.protocol, candidate.id}).dump());
    if (isZeroDigest(digest)) return {};
    // Keep the accepted manifest in the authenticated receipt alongside the
    // tuple digest. An orderly native release can discard its own locator.
    for (std::size_t byte = 0U; byte < sizeof(savedManifest); ++byte)
        digest[byte] = static_cast<std::uint8_t>(savedManifest >> (8U * byte));
    return digest;
}

static void classifyStartupValidity(const StageProfileJournalRecord& stage,
    const std::shared_ptr<IProfileValidityClock>& clock, WindowsProtectionSelectionProofResult& proof)
{
    if (!proof.originalValidityRefreshRequired || !stage.request.validity) return;
    const auto& validity = *stage.request.validity;
    bool unusable = proof.originalValidityExpired;
    if (!unusable && stage.validityAcceptancePolicy) {
        const auto verified = clock->verifyAcceptedIssuance(stage.validityAcceptancePolicy->originalBootId,
            validity.bootElapsedMilliseconds, validity.bootSessionId);
        unusable = (verified && !*verified) || stage.validityFailure == LocalAgentSessionError::ClockUntrusted;
    } else if (!unusable) {
        const auto now = clock->sample();
        // A legacy validity anchor without the accepted-issuance policy must
        // still belong to this boot. A clock sample may itself be unavailable.
        unusable = now && stage.validityAnchor && now->bootId != stage.validityAnchor->bootId;
    }
    proof.originalValidityRefreshRequired = unusable;
    proof.startupProofPermanentFailure = unusable;
}

WindowsProtectionSelectionProofResult WindowsProtectionRuntime::restoreOriginalSelectionProof(const SelectionReference& expected)
{
    // Deployed .38/.39 may replace the Connect locator with a successful
    // ReleaseProtection(empty) receipt on the planned SCM stop. The incoming
    // capsule retains an exact digest, not credentials or a candidate default.
    // Never substitute another candidate for a still-present old locator.
    if (const auto selected = selection(std::nullopt)) {
        const auto stage = config_.stageJournal->load();
        auto proof = originalSelectionProof(std::nullopt);
        if (proof.originalValidityRefreshRequired) {
            if (stage.loaded() && stagedSelectionDigest(*stage.record, *selected) == expected.stagedSelectionDigest)
                classifyStartupValidity(*stage.record, config_.clock, proof);
            else
                proof.originalValidityRefreshRequired = false;
        }
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Operation, 94U}, {diagnostics::Field::NativeSubstep, 6U},
            {diagnostics::Field::ProbeStage, !stage.loaded() ? 1U :
                stage.record->request.manifestVersion != selected->manifestVersion ? 2U : !proof.proof ? 3U :
                *proof.proof != expected ? 4U : 5U},
            {diagnostics::Field::Count, selected->manifestVersion},
            {diagnostics::Field::ManifestVersion, stage.loaded() ? stage.record->request.manifestVersion : 0U},
            {diagnostics::Field::Success, proof.proof && *proof.proof == expected}});
        return proof;
    }
    const auto journal = config_.sessionJournal->load();
    if (!journal.loaded() || !isValidWindowsWireGuardSessionJournalRecord(*journal.record) ||
        journal.record->operation != WindowsWireGuardSessionOperation::ReleaseProtection ||
        journal.record->phase != WindowsWireGuardSessionJournalPhase::Acknowledged ||
        journal.record->state != LocalAgentConnectionState::Disconnected ||
        journal.record->result != LocalAgentSessionError::None ||
        journal.record->selection != LocalAgentSessionSelection{}) return {};
    const auto stage = config_.stageJournal->load();
    if (!stage.loaded()) return {.originalSelectionRemoved = stage.error == StageProfileJournalError::NotFound};
    WindowsProtectionSelectionProofResult observed;
    std::optional<LocalAgentSessionSelection> matched;
    for (const auto& candidate : stage.record->request.candidates) {
        const LocalAgentSessionSelection selected{.profileId = stage.record->request.profileId,
            .deviceId = stage.record->request.deviceId, .manifestVersion = stage.record->request.manifestVersion,
            .candidateId = candidate.id};
        auto proof = selectionProof(selected, false);
        observed.originalValidityExpired = observed.originalValidityExpired || proof.originalValidityExpired;
        if (proof.originalValidityRefreshRequired && stagedSelectionDigest(*stage.record, selected) == expected.stagedSelectionDigest) {
            classifyStartupValidity(*stage.record, config_.clock, proof);
            observed.originalValidityRefreshRequired = proof.originalValidityRefreshRequired;
            observed.startupProofPermanentFailure = proof.startupProofPermanentFailure;
        }
        observed.lanRestoreProofMissing = observed.lanRestoreProofMissing || proof.lanRestoreProofMissing;
        if (!proof.proof) continue;
        if (!observed.proof) observed.proof = proof.proof;
        if (*proof.proof != expected && !windowsProtectionMatchesPrimaryWithoutLan(expected, proof)) continue;
        // Ambiguity is a refusal, even if a corrupted/injected stage view
        // repeats an identical candidate. No exploratory candidate is cached.
        if (matched) return {};
        matched = selected;
    }
    if (!matched) return observed;
    // Re-evaluate after the bounded search, then remember only the exact match
    // for the later real Resume, which verifies its proof again before Connect.
    const auto verified = selectionProof(matched, false);
    if (!verified.proof || (*verified.proof != expected &&
        !windowsProtectionMatchesPrimaryWithoutLan(expected, verified))) return verified;
    originalSelection_ = matched;
    return verified;
}

std::optional<Digest32> WindowsProtectionRuntime::startupSelectionContinuity(const SelectionReference& expected)
{
    const auto selected = selection(std::nullopt);
    const auto stage = config_.stageJournal->load();
    if (!selected || !stage.loaded() || !stage.record->request.validity || !stage.record->validityAcceptancePolicy)
        return std::nullopt;
    const auto observed = windowsProtectionStagedSelectionProof(*stage.record, *selected, config_.clock);
    if (!observed.proof || !windowsProtectionStagedProofMatchesReference(*observed.proof, expected)) return std::nullopt;
    const auto& candidates = stage.record->request.candidates;
    if (std::ranges::count(candidates, selected->candidateId, &AgentProfileCandidate::id) != 1) return std::nullopt;
    const auto candidate = std::ranges::find(candidates, selected->candidateId, &AgentProfileCandidate::id);
    const auto continuity = startupContinuityDigest(stage.record->request, *candidate, selected->manifestVersion);
    return isZeroDigest(continuity) ? std::nullopt : std::optional{continuity};
}

WindowsProtectionSelectionProofResult WindowsProtectionRuntime::restoreSuccessorSelectionProof(
    const SelectionReference& expected, const std::optional<Digest32>& continuity)
{
    const WindowsProtectionSelectionProofResult unusable{.startupProofPermanentFailure = true};
    const auto stage = config_.stageJournal->load();
    if (!stage.loaded()) {
        return stage.error == StageProfileJournalError::NotFound || stage.error == StageProfileJournalError::InvalidRecord
            ? unusable : WindowsProtectionSelectionProofResult{};
    }
    const auto& current = *stage.record;
    if (current.legacyRetired) return unusable;
    if (current.phase == StageProfileJournalPhase::Prepared) return {};
    if (current.result != LocalAgentError::None || !expected.stagedSelectionPresent) return unusable;

    const auto& request = current.request;
    LocalAgentSessionSelection selected{.profileId = request.profileId, .deviceId = request.deviceId,
        .manifestVersion = request.manifestVersion};
    const AgentProfileCandidate* matched = nullptr;
    std::uint64_t savedManifest = 0U;
    if (continuity) {
        for (std::size_t byte = 0U; byte < sizeof(savedManifest); ++byte)
            savedManifest |= static_cast<std::uint64_t>((*continuity)[byte]) << (8U * byte);
    }
    for (const auto& candidate : request.candidates) {
        selected.candidateId = candidate.id;
        if (stagedSelectionDigest(current, selected) == expected.stagedSelectionDigest) {
            const auto staged = windowsProtectionStagedSelectionProof(current, selected, config_.clock);
            if (staged.proof && !windowsProtectionStagedProofMatchesReference(*staged.proof, expected)) return unusable;
            // An unavailable journal can recover. A known unrelated or lost
            // native locator cannot prove this exact staged selection.
            const auto journal = config_.sessionJournal->load();
            if (journal.error == WindowsWireGuardSessionJournalError::StorageFailure) return {};
            if (!journal.loaded()) return unusable;
            const auto& receipt = *journal.record;
            if (receipt.selection == selected || (receipt.selection == LocalAgentSessionSelection{} &&
                    receipt.operation == WindowsWireGuardSessionOperation::ReleaseProtection &&
                    receipt.phase == WindowsWireGuardSessionJournalPhase::Acknowledged &&
                    receipt.state == LocalAgentConnectionState::Disconnected && receipt.result == LocalAgentSessionError::None)) return {};
            return unusable;
        }
        if (savedManifest != 0U && startupContinuityDigest(request, candidate, savedManifest) == *continuity) {
            if (matched) return unusable;
            matched = &candidate;
        }
    }
    if (!matched || !request.validity || request.localKeySource || !current.validityAcceptancePolicy ||
        selected.manifestVersion <= savedManifest || stageProfilePayloadDigest(request) != std::optional{current.payloadDigest} ||
        stageProfileIdempotencyKey(request) != current.idempotencyKey) return unusable;
    if (config_.session->activeSelection() || config_.adapters->hasInstances()) return {};

    selected.candidateId = matched->id;
    if (std::ranges::count(request.candidates, selected.candidateId, &AgentProfileCandidate::id) != 1) return unusable;
    // Re-read the stage in the ordinary full proof, and reject a stage swap
    // even if the concurrently published record kept the manifest number.
    auto proof = selectionProof(selected, false);
    classifyStartupValidity(current, config_.clock, proof);
    if (!proof.proof) {
        // A stage replacement between reads has not proved that the original
        // request is obsolete. Retry against a fresh stage on the next pass.
        proof.originalSelectionRemoved = false;
        return proof;
    }
    if (stagedSelectionDigest(current, selected) != proof.proof->stagedSelectionDigest ||
        !proof.originalSignedProfile || !proof.proof->originalValidityProofPreserved) return {};
    if (proof.proof->lanRequested && (!expected.lanRequested || !expected.lanSelectionPresent ||
        proof.proof->lanSelectionDigest != expected.lanSelectionDigest)) return unusable;
    originalSelection_ = selected;
    proof.startupSuccessor = true;
    return proof;
}

WindowsProtectionSelectionProofResult WindowsProtectionRuntime::restoreReplacementSelectionProof(
    const SelectionReference& expected, const Digest32& oldLocatorDigest)
{
    // After a successful replacement Resume, subsequent ordinary agent kills
    // retain the NEW Connect locator. Its exact original proof wins directly;
    // the pre-stop attestation cannot force a second old-locator rebase.
    const auto matches = [&expected](const WindowsProtectionSelectionProofResult& observed) {
        return (observed.proof && *observed.proof == expected) || windowsProtectionMatchesPrimaryWithoutLan(expected, observed);
    };
    const auto exact = originalSelectionProof(std::nullopt);
    if (matches(exact)) return exact;
    const auto journal = config_.sessionJournal->load();
    const auto stage = config_.stageJournal->load();
    std::uint64_t verdict = 1U;
    const auto diagnostic = std::shared_ptr<void>(nullptr, [&](void*) {
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Operation, 94U}, {diagnostics::Field::NativeSubstep, 7U},
            {diagnostics::Field::ProbeStage, verdict},
            {diagnostics::Field::Count, journal.loaded() ? journal.record->selection.manifestVersion : 0U},
            {diagnostics::Field::ManifestVersion, stage.loaded() ? stage.record->request.manifestVersion : 0U},
            {diagnostics::Field::Success, verdict == 5U}});
    });
    const WindowsProtectionSelectionProofResult unusable{.startupProofPermanentFailure = true};
    if ((!journal.loaded() && journal.error == WindowsWireGuardSessionJournalError::StorageFailure) ||
        (!stage.loaded() && stage.error == StageProfileJournalError::StorageFailure) ||
        config_.session->activeSelection() || config_.adapters->hasInstances()) return {};
    if (isZeroDigest(oldLocatorDigest) || !journal.loaded() ||
        !isValidWindowsWireGuardSessionJournalRecord(*journal.record) ||
        journal.record->operation != WindowsWireGuardSessionOperation::Connect ||
        journal.record->phase != WindowsWireGuardSessionJournalPhase::Acknowledged ||
        journal.record->state != LocalAgentConnectionState::Disconnected ||
        journal.record->result != LocalAgentSessionError::ConnectDeadlineExceeded ||
        windowsProtectionSessionLocatorDigest(journal.record->selection) != oldLocatorDigest) return unusable;
    verdict = 2U;
    if (!stage.loaded() || stage.record->phase != StageProfileJournalPhase::Acknowledged ||
        stage.record->request.localKeySource || !stage.record->validityAcceptancePolicy ||
        stage.record->request.profileId != journal.record->selection.profileId ||
        stage.record->request.deviceId != journal.record->selection.deviceId ||
        stage.record->request.manifestVersion <= journal.record->selection.manifestVersion ||
        std::ranges::count(stage.record->request.candidates, journal.record->selection.candidateId,
            &AgentProfileCandidate::id) != 1) return unusable;
    auto selected = journal.record->selection;
    selected.manifestVersion = stage.record->request.manifestVersion;
    verdict = 3U;
    auto verified = selectionProof(selected, false);
    classifyStartupValidity(*stage.record, config_.clock, verified);
    if (!matches(verified)) {
        if (verified.proof) verified.startupProofPermanentFailure = true;
        return verified;
    }
    // A second bounded read closes stage replacement/locator races before a
    // cache is installed. Resume repeats the exact full proof before Connect.
    verdict = 4U;
    const auto after = config_.sessionJournal->load();
    const auto repeated = selectionProof(selected, false);
    if (!after.loaded() || *after.record != *journal.record || !matches(repeated)) return {};
    originalSelection_ = selected;
    verdict = 5U;
    return repeated;
}

WindowsProtectionSelectionProofResult windowsProtectionStagedSelectionProof(
    const StageProfileJournalRecord& stage, const LocalAgentSessionSelection& requested,
    const std::shared_ptr<IProfileValidityClock>& clock, std::string* const verifiedProtocol)
{
    const std::optional<LocalAgentSessionSelection> selected{requested};
    WindowsProtectionSelectionProofResult result;
    if (!selected || stage.legacyRetired || stage.phase == StageProfileJournalPhase::Prepared ||
        stage.result != LocalAgentError::None || stage.request.profileId != selected->profileId ||
        stage.request.deviceId != selected->deviceId || stage.request.manifestVersion != selected->manifestVersion) return result;
    const auto candidate = std::ranges::find(stage.request.candidates, selected->candidateId, &AgentProfileCandidate::id);
    if (candidate == stage.request.candidates.end()) return result;
    SelectionReference proof;
    proof.stagedSelectionDigest = stagedSelectionDigest(stage, *selected);
    proof.stagedSelectionPresent = !isZeroDigest(proof.stagedSelectionDigest);
    if (stage.request.localKeySource) {
        const auto payloadDigest = stageProfilePayloadDigest(stage.request);
        if (!isValidLocalKeyStage(stage.request) || !payloadDigest ||
            *payloadDigest != stage.payloadDigest || stage.validityAnchor ||
            stage.validityAcceptancePolicy || stage.validityFailure != LocalAgentSessionError::None)
            return result;
        // This field carries the immutable source-lifetime proof required by
        // pause/resume. Local consent lasts until this exact staged source is
        // replaced; it is not a signed subscription expiry or boot lease.
        proof.profileValidityAnchorDigest = hash(nlohmann::json::array({"Devour explicit local key source lifetime v1",
            stage.request.localKeySource->serverId, stage.payloadDigest}).dump());
        proof.profileValidityAnchorPresent = !isZeroDigest(proof.profileValidityAnchorDigest);
        proof.originalValidityProofPreserved = proof.profileValidityAnchorPresent;
    }
    result.originalSignedProfile = stage.request.validity.has_value();
    const auto requireRenewal = [&result](const LocalAgentSessionError error) {
        result.originalValidityExpired = error == LocalAgentSessionError::ProfileExpired;
        result.originalValidityRefreshRequired = result.originalSignedProfile &&
            (result.originalValidityExpired || error == LocalAgentSessionError::ClockUntrusted ||
                error == LocalAgentSessionError::ProfileNotYetValid);
    };
    if (stage.validityFailure != LocalAgentSessionError::None) {
        requireRenewal(stage.validityFailure);
        return result;
    }
    if (stage.request.validity && stage.validityAnchor && stage.validityFailure == LocalAgentSessionError::None) {
        ProfileValidityLease original(clock);
        const auto restored = original.restore(stage.request.validity, *stage.validityAnchor,
            stage.validityAcceptancePolicy);
        const auto valid = restored == LocalAgentSessionError::None ? original.checkNewConnection() : restored;
        if (valid != LocalAgentSessionError::None) { requireRenewal(valid); return result; }
        if (stage.validityAcceptancePolicy) {
            const auto& policy = *stage.validityAcceptancePolicy;
            const auto& validity = *stage.request.validity;
            const auto signedProof = hash(nlohmann::json::array({validity.bootSessionId,
                validity.bootElapsedMilliseconds}).dump());
            // Durable high water and the current boot anchor advance without
            // replacing the original accepted selection or its resume proof.
            proof.profileValidityAnchorDigest = hash(nlohmann::json::array({"Devour original accepted validity v3",
                stage.payloadDigest, policy.version, policy.originalBootId,
                policy.originalOfflineUsableUntilUnixSeconds, signedProof}).dump());
        } else {
            const auto& anchor = *stage.validityAnchor;
            proof.profileValidityAnchorDigest = hash(nlohmann::json::array({"Devour original validity anchor v2",
                stage.payloadDigest, anchor.bootId, anchor.elapsedMilliseconds, anchor.wallUnixSeconds}).dump());
        }
        proof.profileValidityAnchorPresent = !isZeroDigest(proof.profileValidityAnchorDigest);
        proof.originalValidityProofPreserved = proof.profileValidityAnchorPresent;
    }
    if (verifiedProtocol) *verifiedProtocol = candidate->protocol;
    result.proof = proof;
    return result;
}

bool windowsProtectionStagedProofMatchesReference(
    const SelectionReference& observed, const SelectionReference& expected) noexcept
{
    // The optional independent LAN proof is not derivable from primary stage
    // bytes. Preserve it unchanged; native Resume still proves that exact LAN.
    return observed.stagedSelectionDigest == expected.stagedSelectionDigest &&
        observed.stagedSelectionPresent == expected.stagedSelectionPresent &&
        observed.profileValidityAnchorDigest == expected.profileValidityAnchorDigest &&
        observed.profileValidityAnchorPresent == expected.profileValidityAnchorPresent &&
        observed.originalValidityProofPreserved == expected.originalValidityProofPreserved;
}

Digest32 windowsProtectionSessionLocatorDigest(const LocalAgentSessionSelection& selected)
{
    return hash(nlohmann::json::array({"Devour replacement old live locator v1", selected.profileId,
        selected.deviceId, selected.manifestVersion, selected.candidateId}).dump());
}

std::optional<WindowsProtectionReplacementSelection> captureWindowsProtectionReplacementSelection(
    const JournalRecord& authority, const WindowsWireGuardSessionJournalRecord& journal,
    const StageProfileJournalRecord& stage, const std::shared_ptr<IProfileValidityClock>& clock)
{
    // A refresh is legal only while the original desired request is positively
    // Online. Failed/terminal/recovered receipts cannot manufacture this grant.
    if (!authority.resumeSelection || authority.phase != ProtectionPhase::OnlineProtected ||
        authority.pendingStage || authority.pendingTransition || authority.pause || authority.legacyUnmanagedSession ||
        windowsProtectionOwnerStopRequested(authority) || protectionHasOrderlyServiceStop(authority) ||
        protectionHasAutomaticRestoreAttempt(authority) || retainsReconnectProtection(authority) ||
        !isValidWindowsWireGuardSessionJournalRecord(journal) ||
        journal.operation != WindowsWireGuardSessionOperation::Connect ||
        journal.phase != WindowsWireGuardSessionJournalPhase::Acknowledged ||
        journal.state != LocalAgentConnectionState::Connected || journal.result != LocalAgentSessionError::None ||
        stage.phase != StageProfileJournalPhase::Acknowledged || stage.request.localKeySource ||
        !stage.request.validity || !stage.validityAnchor || !stage.validityAcceptancePolicy ||
        stage.request.profileId != journal.selection.profileId ||
        stage.request.deviceId != journal.selection.deviceId ||
        stage.request.manifestVersion <= journal.selection.manifestVersion ||
        stageProfilePayloadDigest(stage.request) != std::optional{stage.payloadDigest} ||
        stageProfileIdempotencyKey(stage.request) != stage.idempotencyKey ||
        std::ranges::count(stage.request.candidates, journal.selection.candidateId, &AgentProfileCandidate::id) != 1)
        return std::nullopt;
    auto refreshed = journal.selection;
    refreshed.manifestVersion = stage.request.manifestVersion;
    const auto proof = windowsProtectionStagedSelectionProof(stage, refreshed, clock);
    const auto& original = *authority.resumeSelection;
    if (!proof.proof || proof.originalValidityExpired || proof.lanRestoreProofMissing ||
        !proof.proof->stagedSelectionPresent || !proof.proof->profileValidityAnchorPresent ||
        !proof.proof->originalValidityProofPreserved || *proof.proof == windowsProtectionPrimarySelection(original) ||
        (original.lanRequested && (!original.lanSelectionPresent || isZeroDigest(original.lanSelectionDigest))))
        return std::nullopt;
    // Signed refresh replaces the staged primary proof only. The LAN proof
    // is already bound to this journal owner, and carries no credentials.
    auto successor = *proof.proof;
    successor.lanRequested = original.lanRequested;
    successor.lanSelectionPresent = original.lanSelectionPresent;
    successor.lanSelectionDigest = original.lanSelectionDigest;
    return WindowsProtectionReplacementSelection{.originalLocatorDigest = windowsProtectionSessionLocatorDigest(journal.selection),
        .refreshedSelection = successor};
}

WindowsProtectionSelectionProofResult WindowsProtectionRuntime::selectionProof(
    const std::optional<LocalAgentSessionSelection>& selected, const bool rememberSelection,
    std::string* const verifiedProtocol)
{
    const auto stage = config_.stageJournal->load();
    if (!selected) return {};
    if (!stage.loaded()) return {.originalSelectionRemoved = stage.error == StageProfileJournalError::NotFound};
    auto result = windowsProtectionStagedSelectionProof(*stage.record, *selected, config_.clock, verifiedProtocol);
    if (!result.proof) return result;
    auto proof = *result.proof;
    if (config_.lan) {
        const auto lan = config_.lan->status();
        result.lanConnected = lan.connected && lan.nativeAuthenticated;
        proof.lanSelectionDigest = config_.lan->resumeProof();
        proof.lanRequested = lan.connected || !isZeroDigest(proof.lanSelectionDigest);
        proof.lanSelectionPresent = !isZeroDigest(proof.lanSelectionDigest);
        result.lanRestoreProofMissing = proof.lanRequested && !proof.lanSelectionPresent;
    }
    if (result.lanRestoreProofMissing) result.proof.reset();
    if (!result.lanRestoreProofMissing) {
        result.proof = proof;
        if (rememberSelection) originalSelection_ = selected;
    }
    return result;
}
ConnectionReadinessEvidence WindowsProtectionRuntime::readinessEvidence() { return config_.session->protectionReadiness(); }
bool WindowsProtectionRuntime::connectionPayloadRetired() { return config_.session->protectionPayloadRetired(); }
ProtectionError WindowsProtectionRuntime::armAndObserveBlock(const Generation&)
{
    if (protectionMode_.load(std::memory_order_acquire) == ProtectionMode::NoBlocking) return ProtectionError::None;
    const auto choice = config_.session->selectedDirectLanChoice(selection(std::nullopt), config_.clock);
    const bool unavailable = choice.error != WindowsDirectLanChoiceError::None &&
        choice.error != WindowsDirectLanChoiceError::SelectionUnavailable;
    const bool restored = config_.guard->setDirectLanChoice(choice.enabled && !unavailable
        ? std::optional<WireGuardEndpoint>{choice.endpoint} : std::nullopt, unavailable);
    if (unavailable || !restored) diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Operation, 148U},
        {diagnostics::Field::InitializationFailure, static_cast<std::uint64_t>(choice.error)},
        {diagnostics::Field::GuardError, restored ? 0U : 1U},
    });
    // A missing exact LAN choice narrows the exceptions. It never prevents
    // the owner from arming Internet protection or releases existing BLOCKs.
    return config_.guard->armAndObserveGlobalGuard() ? ProtectionError::None : ProtectionError::RecoveryRequired;
}
ProtectionError WindowsProtectionRuntime::beginConnectionProtection()
{
    return config_.guard->beginConnectionProtection() ? ProtectionError::None : ProtectionError::RecoveryRequired;
}
void WindowsProtectionRuntime::stopConnectionProtection() noexcept
{
    config_.guard->stopConnectionProtection();
}
ProtectionError WindowsProtectionRuntime::configureProtectionMode(const ProtectionMode mode)
{
    // Publish fail-closed native intent before LAN/enable reconciliation can
    // encounter a foreign-VPN conflict. Only an explicit Strict choice uses
    // persistent lifetime; Normal reconnect protection remains dynamic.
    if (mode == ProtectionMode::Strict && !config_.guard->setProtectionPersistence(true))
        return ProtectionError::RecoveryRequired;
    if (mode == ProtectionMode::NoBlocking) {
        // No profile decryption or LAN proof can gate explicit open mode.
        (void)config_.guard->setDirectLanChoice(std::nullopt);
    } else {
        const auto choice = config_.session->selectedDirectLanChoice(selection(std::nullopt), config_.clock);
        const bool unavailable = choice.error != WindowsDirectLanChoiceError::None &&
            choice.error != WindowsDirectLanChoiceError::SelectionUnavailable;
        const bool restored = config_.guard->setDirectLanChoice(choice.enabled && !unavailable
            ? std::optional<WireGuardEndpoint>{choice.endpoint} : std::nullopt, unavailable);
        if (unavailable || !restored) diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Operation, 148U},
            {diagnostics::Field::InitializationFailure, static_cast<std::uint64_t>(choice.error)},
            {diagnostics::Field::GuardError, restored ? 0U : 1U},
        });
    }
    // NoBlocking suppresses the global guard beneath session/adapter paths.
    // Independently selected VPN traffic keeps its selective protection.
    if (!config_.guard->setBlockingEnabled(mode != ProtectionMode::NoBlocking))
        return ProtectionError::RecoveryRequired;
    protectionMode_.store(mode, std::memory_order_release);
    return config_.guard->setProtectionPersistence(mode == ProtectionMode::Strict)
        ? ProtectionError::None : ProtectionError::RecoveryRequired;
}
ProtectionError WindowsProtectionRuntime::stopAllAndProveClean(const ProtectionReleaseReason reason, const Generation& expected)
{
    const auto id = operationUuid(expected);
    // LAN caches failed replies in memory. A background cleanup retry is a new
    // native attempt, not replay of that failure; its cache resets on restart.
    const auto lanId = config_.lan ? operationUuid(expected, ++lanCleanupAttempt_) : id;
    auto cleanup = ProtectionError::None;
    if (config_.lan) {
        const auto stopped = config_.lan->stopForPause("openvpn-lan-disconnect:" + lanId);
        if (stopped.error != LocalAgentError::None || stopped.connected || stopped.cleanupRequired) {
            recordOwnerCleanupFailure(101U, (stopped.error != LocalAgentError::None ? 1U : 0U) |
                (stopped.connected ? 2U : 0U) | (stopped.cleanupRequired ? 4U : 0U),
                static_cast<std::uint64_t>(stopped.error));
            cleanup = ProtectionError::CleanupRequired;
        }
        if (reason != ProtectionReleaseReason::NormalPause) config_.lan->forgetResume();
    }
    // A secondary failure cannot veto teardown of the primary route, and a
    // primary failure cannot skip releasing the secondary's owned protection.
    const auto stopped = config_.session->disconnect("disconnect-session:" + id);
    if (!stopped.succeeded()) {
        recordOwnerCleanupFailure(102U, 1U, static_cast<std::uint64_t>(stopped.error),
            static_cast<std::uint64_t>(stopped.adapterError), failure(stopped.error));
        cleanup = failure(stopped.error);
    } else if (!config_.session->acknowledgeDisconnectedCleanup("disconnect-session:" + id)) {
        recordOwnerCleanupFailure(103U, 1U);
        cleanup = ProtectionError::CleanupRequired;
    }
    if (config_.adapters->hasInstances()) {
        recordOwnerCleanupFailure(104U, 1U);
        cleanup = ProtectionError::CleanupRequired;
    }
    if (config_.lan) {
        const auto released = config_.lan->releaseProtection("openvpn-lan-release-protection:" + lanId);
        if (released.error != LocalAgentError::None || released.connected || released.cleanupRequired ||
            released.protectionRetained || !released.routes.empty()) {
            recordOwnerCleanupFailure(105U, (released.error != LocalAgentError::None ? 1U : 0U) |
                (released.connected ? 2U : 0U) | (released.cleanupRequired ? 4U : 0U) |
                (released.protectionRetained ? 8U : 0U) | (!released.routes.empty() ? 16U : 0U),
                static_cast<std::uint64_t>(released.error));
            cleanup = ProtectionError::CleanupRequired;
        } else if (!config_.lan->acknowledge("openvpn-lan-release-protection:" + lanId)) {
            recordOwnerCleanupFailure(106U, 1U);
            cleanup = ProtectionError::CleanupRequired;
        }
    }
    if (cleanup != ProtectionError::None) return cleanup;
    return waitForOwnedRetirementAndProveClean(expected) ? ProtectionError::None : ProtectionError::CleanupRequired;
}
ProtectionError WindowsProtectionRuntime::releaseOwnedGuard(const ProtectionReleaseReason reason, const Generation& expected)
{
    return releaseOwnedGuard(reason, expected, false);
}
ProtectionError WindowsProtectionRuntime::stopAllAndReleaseOwnedGuard(
    const ProtectionReleaseReason reason, const Generation& expected)
{
    const auto cleaned = stopAllAndProveClean(reason, expected);
    // A successful teardown authorizes a fresh release attempt key. Guard
    // release independently proves current network debt again, preserving the
    // original cleanup ordering without reusing the teardown proof.
    return cleaned == ProtectionError::None ? releaseOwnedGuard(reason, expected, true) : cleaned;
}
ProtectionError WindowsProtectionRuntime::releaseOwnedGuard(
    const ProtectionReleaseReason reason, const Generation& expected, const bool freshAttempt)
{
    diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::CleanupGuardRelease);
    if (config_.adapters->hasInstances()) {
        recordOwnerCleanupFailure(108U, 1U);
        return ProtectionError::CleanupRequired;
    }
    if (!networkDebtsClean()) {
        recordOwnerCleanupFailure(109U, 1U);
        return ProtectionError::CleanupRequired;
    }
    const auto previous = config_.releaseReason->exchange(reason);
    struct Restore { std::atomic<ProtectionReleaseReason>& value; ProtectionReleaseReason previous; ~Restore() { value.store(previous); } } restore{*config_.releaseReason, previous};
    auto key = "release-protection:" + operationUuid(expected);
    if (freshAttempt) {
        // A proven cleanup retry is a new native release attempt, not replay
        // of a transient failed Applied receipt. Generic same-key session
        // replay remains immutable. A restart can reset our counter: avoid
        // the current durable key as well, without rewriting that old receipt.
        const auto previousRelease = config_.sessionJournal->load();
        do {
            if (ownerReleaseCleanupAttempt_ == (std::numeric_limits<std::uint64_t>::max)()) {
                recordOwnerCleanupFailure(113U, 1U);
                return ProtectionError::CleanupRequired;
            }
            key = "release-protection:" + operationUuid(expected, ++ownerReleaseCleanupAttempt_);
        } while (previousRelease.loaded() && previousRelease.record->idempotencyKey == key);
    }
    const auto released = config_.session->releaseProtection(key);
    if (!released.succeeded()) {
        recordOwnerCleanupFailure(110U, 1U, static_cast<std::uint64_t>(released.error),
            static_cast<std::uint64_t>(released.adapterError), failure(released.error));
        return failure(released.error);
    }
    if (!config_.session->acknowledge(key)) {
        recordOwnerCleanupFailure(111U, 1U, 0U, 0U, ProtectionError::DurableWriteRequired);
        return ProtectionError::DurableWriteRequired;
    }
    const auto observed = config_.guard->observeProtectionPolicy();
    if (protectionMode_.load(std::memory_order_acquire) == ProtectionMode::NoBlocking &&
        config_.guard->openPolicyInspectionDeferred()) return ProtectionError::None;
    // Successful selective cleanup is not a full Open/admission proof.
    if (observed == WindowsWfpProtectionObservation::Protected && config_.guard->observeInverseProtection())
        return ProtectionError::None;
    if (observed == WindowsWfpProtectionObservation::Absent || observed == WindowsWfpProtectionObservation::OwnedOpen)
        return ProtectionError::None;
    recordOwnerCleanupFailure(112U, static_cast<std::uint64_t>(observed) + 1U, 0U, 0U,
        ProtectionError::RecoveryRequired);
    return ProtectionError::RecoveryRequired;
}
ProtectionError WindowsProtectionRuntime::releaseNormalFailureGuard(
    const ProtectionReleaseReason reason, const Generation&)
{
    // Called by non-Strict failure recovery or accepted explicit owner Stop,
    // after native suppression and with a release permit. Journal trouble must not retain our internet
    // block; keep the cleanup error visible while releasing only owned WFP.
    const auto previous = config_.releaseReason->exchange(reason);
    struct Restore {
        std::atomic<ProtectionReleaseReason>& value;
        ProtectionReleaseReason previous;
        ~Restore() { value.store(previous); }
    } restore{*config_.releaseReason, previous};
    if (protectionMode_.load(std::memory_order_acquire) == ProtectionMode::Strict)
        return ProtectionError::RecoveryRequired;
    // The coordinator attempts engine cleanup and retains its result
    // separately. Do not run another potentially blocking
    // recovery before opening the internet, or conflate cleanup debt with WFP.
    if (!config_.guard->releaseFailedNormalPolicy()) return ProtectionError::RecoveryRequired;
    if (config_.guard->openPolicyInspectionDeferred()) return ProtectionError::None;
    const auto observed = config_.guard->observeProtectionPolicy();
    if (observed == WindowsWfpProtectionObservation::Protected && config_.guard->observeInverseProtection())
        return ProtectionError::None;
    if (observed != WindowsWfpProtectionObservation::Absent &&
        observed != WindowsWfpProtectionObservation::OwnedOpen) {
        return ProtectionError::RecoveryRequired;
    }
    return ProtectionError::None;
}
ProtectionError WindowsProtectionRuntime::resumeOriginalSelection(const SelectionReference& expectedSelection, const Generation& expected)
{
    std::string protocol;
    const auto proof = selectionProof(selection(std::nullopt), true, &protocol);
    if (proof.originalValidityExpired) return ProtectionError::ProfileExpired;
    if (!proof.proof || *proof.proof != expectedSelection || !originalSelection_) return ProtectionError::RecoveryRequired;
    if (config_.prepareResumeRoutingRules && !config_.prepareResumeRoutingRules(protocol))
        return ProtectionError::RecoveryRequired;
    const auto id = operationUuid(expected);
    const auto connected = config_.session->connect(*originalSelection_, "connect-session:" + id);
    if (!connected.succeeded()) {
        // A failed Resume owns an Applied Connect receipt too. Reconcile only
        // positively completed teardown, so a new operation need not wait for
        // a process restart or conflict with this previous failed attempt.
        const auto stopped = config_.session->disconnect("disconnect-session:" + id);
        if (stopped.succeeded()) {
            (void)config_.session->acknowledgeDisconnectedCleanup("disconnect-session:" + id);
        }
        return failure(connected.error);
    }
    if (!config_.session->acknowledge("connect-session:" + id)) return ProtectionError::DurableWriteRequired;
    if (expectedSelection.lanRequested) {
        if (!config_.lan || config_.lan->resumeProof() != expectedSelection.lanSelectionDigest) return ProtectionError::RecoveryRequired;
        const auto lan = config_.lan->resumeForPause("openvpn-lan-connect:" + id);
        if (lan.error != LocalAgentError::None || !lan.connected || !lan.nativeAuthenticated) return ProtectionError::RecoveryRequired;
    }
    return ProtectionError::None;
}
} // namespace devour::agent
#endif
