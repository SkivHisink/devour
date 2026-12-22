#include "app/ProtectionController.h"

#include <QCoreApplication>
#include <QUuid>

#include <algorithm>
#include <limits>
#include <utility>

namespace devour::app {
namespace {
using Mode = devour::agent::protection::ProtectionMode;
using Phase = devour::agent::protection::ProtectionPhase;
using Error = devour::agent::protection::ProtectionError;
using Operation = devour::agent::ProtectionOperation;

QString modeCode(const Mode mode)
{
    switch (mode) {
    case Mode::NoBlocking: return QStringLiteral("no_blocking");
    case Mode::LegacyProtected: return QStringLiteral("legacy");
    case Mode::Normal: return QStringLiteral("normal");
    case Mode::Strict: return QStringLiteral("strict");
    }
    return QStringLiteral("no_blocking");
}

QString phaseCode(const Phase phase)
{
    switch (phase) {
    case Phase::IdleOpen: return QStringLiteral("idle_open");
    case Phase::ConnectingProtected: return QStringLiteral("connecting_protected");
    case Phase::OnlineProtected: return QStringLiteral("online_protected");
    case Phase::DisconnectedProtected: return QStringLiteral("disconnected_protected");
    case Phase::PausePreparing: return QStringLiteral("pause_preparing");
    case Phase::PausedOpen: return QStringLiteral("paused_open");
    case Phase::ResumePreparing: return QStringLiteral("resume_preparing");
    case Phase::RecoveryProtected: return QStringLiteral("recovery_protected");
    case Phase::SafeModeProtected: return QStringLiteral("safe_mode_protected");
    case Phase::ReleasePreparing: return QStringLiteral("release_preparing");
    }
    return QStringLiteral("idle_open");
}

QString errorText(const Error error)
{
    switch (error) {
    case Error::None: return {};
    case Error::Unavailable: return QStringLiteral("Защита недоступна");
    case Error::Unauthorized: return QStringLiteral("Нет прав для управления защитой");
    case Error::MachineBusy: return QStringLiteral("Защитой управляет другой сеанс");
    case Error::StaleGeneration:
    case Error::IdempotencyConflict:
    case Error::NativeStageMismatch:
    case Error::CodecInvalid:
    case Error::Overflow:
        return QCoreApplication::translate("ProtectionController", "Protection could not be updated. Try again.");
    case Error::InvalidDuration: return QStringLiteral("Недопустимая длительность паузы");
    case Error::StrictPauseUnavailable: return QStringLiteral("Пауза в строгом режиме недоступна");
    case Error::ClockUntrusted: return QStringLiteral("Часы системы недостоверны");
    case Error::ProfileExpired: return QStringLiteral("Профиль VPN истёк");
    case Error::CleanupRequired: return QStringLiteral("Требуется безопасная очистка туннеля");
    case Error::DurableWriteRequired: return QStringLiteral("Не удалось сохранить состояние защиты");
    case Error::RecoveryRequired: return QStringLiteral("Требуется восстановление защиты");
    case Error::SafeModeActive: return QStringLiteral("Включён безопасный режим защиты");
    }
    return QStringLiteral("Неизвестная ошибка защиты");
}

} // namespace

ProtectionController::ProtectionController(ProtectionControllerOptions options, QObject* parent)
    : QObject(parent), options_(std::move(options))
{
    connect(this, &ProtectionController::changed, this, &ProtectionController::errorMessageChanged);
    qRegisterMetaType<devour::agent::ProtectionOperation>("devour::agent::ProtectionOperation");
    qRegisterMetaType<devour::agent::ProtectionMutation>("devour::agent::ProtectionMutation");
}

std::chrono::steady_clock::time_point ProtectionController::steadyNow() const noexcept
{
    try { return options_.steadyNow ? options_.steadyNow() : std::chrono::steady_clock::now(); }
    catch (...) { return std::chrono::steady_clock::time_point::max(); }
}

bool ProtectionController::fresh() const noexcept
{
    if (!hasSnapshot_) return false;
    const auto now = steadyNow();
    if (now == std::chrono::steady_clock::time_point::max() || now < snapshotReceivedAt_ ||
        snapshotReceivedAt_ > std::chrono::steady_clock::time_point::max() - std::chrono::seconds{3}) return false;
    return now <= snapshotReceivedAt_ + std::chrono::seconds{3};
}

bool ProtectionController::currentGeneration() const noexcept
{
    return hasSnapshot_ && snapshot_.available && snapshot_.generation.value != 0U &&
        !devour::agent::protection::isZeroSessionId(snapshot_.generation.machineSessionId);
}

bool ProtectionController::available() const noexcept
{ return currentGeneration() && fresh() && !statusRefreshFailed_; }

bool ProtectionController::busy() const noexcept
{ return outstanding_ == Outstanding::Mutation; }

bool ProtectionController::refreshing() const noexcept
{ return outstanding_ == Outstanding::Status; }

QString ProtectionController::mode() const
{ return hasSnapshot_ ? modeCode(snapshot_.mode) : QStringLiteral("no_blocking"); }

QString ProtectionController::phase() const
{ return hasSnapshot_ ? phaseCode(snapshot_.phase) : QStringLiteral("idle_open"); }

bool ProtectionController::protectedObserved() const noexcept
{
    return hasSnapshot_ && snapshot_.observed == devour::agent::ProtectionObservation::Protected;
}

bool ProtectionController::offlineBlockingObserved() const noexcept
{
    // The last Online snapshot can outlive a locally completed disconnect.
    // Only an observation outside that phase establishes offline blocking.
    return protectedObserved() && snapshot_.phase != Phase::OnlineProtected;
}

int ProtectionController::remainingPauseSeconds() const noexcept
{
    if (!fresh() || snapshot_.phase != Phase::PausedOpen) return 0;
    return static_cast<int>((std::min<std::uint32_t>)(snapshot_.remainingPauseSeconds, devour::agent::protection::PauseDurationLongSeconds));
}

bool ProtectionController::pauseAllowed() const noexcept
{
    return available() && !busy() && pausePolicyAllowed_ && snapshot_.mode == Mode::Normal &&
        snapshot_.phase == Phase::OnlineProtected && snapshot_.capabilities.normalPause &&
        snapshot_.capabilities.guardedEngineAvailable && !snapshot_.profileExpired && !safeMode();
}

bool ProtectionController::strictModeAllowed() const noexcept
{ return available() && !busy() && strictPolicyAllowed_ && snapshot_.capabilities.mode && !safeMode(); }

bool ProtectionController::modeChangeAllowed() const noexcept
{ return available() && !busy() && snapshot_.capabilities.mode; }

bool ProtectionController::disableBlockingAllowed() const noexcept
{
    // A slow connect can outlive a status observation. Only the explicit
    // request to remove our blocking may use that last authenticated fence;
    // the service still authenticates its owner and checks the generation.
    return currentGeneration() && !busy() && snapshot_.capabilities.mode;
}

bool ProtectionController::resumeAllowed() const noexcept
{ return available() && !busy() && connectAllowed_ && snapshot_.phase == Phase::PausedOpen && !safeMode(); }

bool ProtectionController::releaseAllowed() const noexcept
{ return available() && !busy(); }

bool ProtectionController::reattachAllowed() const noexcept
{ return available() && !busy() && snapshot_.capabilities.ownerReattach; }

bool ProtectionController::safeMode() const noexcept
{ return externalRecoveryRequired_ || (hasSnapshot_ && snapshot_.phase == Phase::SafeModeProtected); }

bool ProtectionController::recoveryRequired() const noexcept
{
    return safeMode() || (hasSnapshot_ && (snapshot_.phase == Phase::RecoveryProtected ||
        (snapshot_.phase == Phase::DisconnectedProtected && protectedObserved())));
}

void ProtectionController::setExternalRecoveryRequired(const bool required)
{
    if (externalRecoveryRequired_ == required) return;
    externalRecoveryRequired_ = required;
    ++consentRevision_;
    emit changed();
}

bool ProtectionController::lanRestoreRequired() const noexcept
{ return hasSnapshot_ && snapshot_.lanRestoreRequired; }

bool ProtectionController::profileExpired() const noexcept
{ return hasSnapshot_ && snapshot_.profileExpired; }

QString ProtectionController::errorMessage() const
{
    if (hasSnapshot_ && !fresh()) return QStringLiteral("Состояние защиты устарело");
    if (statusRefreshFailed_) return QStringLiteral("Не удалось получить состояние защиты");
    if (!hasSnapshot_) return QStringLiteral("Нет данных о защите");
    return errorText(snapshot_.error == Error::ClockUntrusted && snapshot_.profileExpired
        ? Error::ProfileExpired : snapshot_.error);
}

void ProtectionController::retranslate() { emit errorMessageChanged(); }

QVariant ProtectionController::generationValue() const
{
    if (!currentGeneration()) return {};
    return QVariant::fromValue<qulonglong>(static_cast<qulonglong>(snapshot_.generation.value));
}

void ProtectionController::setContext(const quint64 contextGeneration,
    const bool connectAllowed, const bool pauseAllowedValue, const bool strictAllowed)
{
    const bool changedContext = contextGeneration_ != contextGeneration;
    const bool changedPolicy = connectAllowed_ != connectAllowed || pausePolicyAllowed_ != pauseAllowedValue || strictPolicyAllowed_ != strictAllowed;
    if (!changedContext && !changedPolicy) return;
    ++consentRevision_;
    contextGeneration_ = contextGeneration;
    connectAllowed_ = connectAllowed;
    pausePolicyAllowed_ = pauseAllowedValue;
    strictPolicyAllowed_ = strictAllowed;
    if (changedContext) {
        hasSnapshot_ = false;
        statusRefreshFailed_ = false;
        snapshot_ = {};
        snapshotReceivedAt_ = {};
        lastAppliedSequence_ = 0U;
        outstandingSequence_ = 0U;
        outstanding_ = Outstanding::None;
        lastMutation_.reset();
        lastMutationOutcome_.reset();
    }
    emit changed();
}

bool ProtectionController::applyStatus(devour::agent::ProtectionSnapshot snapshot,
    const quint64 contextGeneration, const quint64 requestSequence)
{
    if (contextGeneration != contextGeneration_) return false;
    if (requestSequence < lastAppliedSequence_ || (lastAppliedSequence_ != 0U && requestSequence == lastAppliedSequence_)) return false;
    if (outstanding_ != Outstanding::None && requestSequence < outstandingSequence_) return false;
    const bool valid = devour::agent::validProtectionSnapshot(snapshot);
    const bool retryDisableBlocking = valid && snapshot.available &&
        snapshot.error == Error::StaleGeneration && outstanding_ == Outstanding::Mutation &&
        requestSequence == outstandingSequence_ && lastMutation_ &&
        lastMutation_->contextGeneration == contextGeneration_ &&
        lastMutation_->operation == Operation::SetMode && lastMutation_->mutation.mode == Mode::NoBlocking &&
        !lastMutation_->noBlockingGenerationRetryUsed &&
        snapshot.generation != lastMutation_->mutation.expected && snapshot.capabilities.mode;
    if (valid && outstanding_ == Outstanding::Status && requestSequence == outstandingSequence_ &&
        !snapshot.available && snapshot.error == Error::Unavailable) {
        // A lost read-only reply is not a mode/phase transition. Preserve the
        // last observation for presentation, but revoke command eligibility
        // until a new authenticated status succeeds. Malformed data below
        // still clears the projection and fails closed.
        statusReplyFailed(contextGeneration, requestSequence);
        return true;
    }
    if (!valid) snapshot = {};
    if (outstanding_ == Outstanding::Mutation && requestSequence == outstandingSequence_ &&
        lastMutation_ && lastMutation_->contextGeneration == contextGeneration_) {
        lastMutationOutcome_ = ProtectionMutationOutcome{lastMutation_->operation,
            lastMutation_->mutation, lastMutation_->idempotencyKey, contextGeneration,
            requestSequence, snapshot};
    }
    if (!hasSnapshot_ || !fresh() || statusRefreshFailed_ || snapshot_.available != snapshot.available || snapshot_.generation != snapshot.generation ||
        snapshot_.mode != snapshot.mode || snapshot_.phase != snapshot.phase || snapshot_.observed != snapshot.observed ||
        snapshot_.profileExpired != snapshot.profileExpired || snapshot_.lanRestoreRequired != snapshot.lanRestoreRequired ||
        snapshot_.normalRequestReleased != snapshot.normalRequestReleased ||
        snapshot_.capabilities.mode != snapshot.capabilities.mode ||
        snapshot_.capabilities.normalPause != snapshot.capabilities.normalPause ||
        snapshot_.capabilities.guardedEngineAvailable != snapshot.capabilities.guardedEngineAvailable ||
        snapshot_.capabilities.ownerReattach != snapshot.capabilities.ownerReattach) ++consentRevision_;
    snapshot_ = snapshot;
    hasSnapshot_ = true;
    statusRefreshFailed_ = false;
    snapshotReceivedAt_ = steadyNow();
    sequence_ = (std::max)(sequence_, requestSequence);
    lastAppliedSequence_ = requestSequence;
    if (requestSequence == outstandingSequence_) clearOutstanding();
    if (retryDisableBlocking) {
        // The authenticated refusal carries the current generation. A
        // renewed explicit intent gets a new key: never alter the payload
        // behind an existing idempotency key, and never retry in a loop.
        devour::agent::ProtectionMutation refreshed;
        refreshed.mode = Mode::NoBlocking;
        refreshed.expected = snapshot_.generation;
        if (startMutation(Operation::SetMode, refreshed, std::nullopt, true)) return true;
    }
    emit changed();
    return true;
}

bool ProtectionController::adoptExplicitOwnerRelease(devour::agent::ProtectionSnapshot snapshot,
    const quint64 contextGeneration)
{
    const bool released = snapshot.observed == devour::agent::ProtectionObservation::Open ||
        snapshot.observed == devour::agent::ProtectionObservation::Absent ||
        (snapshot.mode == Mode::NoBlocking && snapshot.observed == devour::agent::ProtectionObservation::Unknown);
    if (contextGeneration != contextGeneration_ || !snapshot.available ||
        !devour::agent::validProtectionSnapshot(snapshot) || snapshot.error != Error::None ||
        snapshot.phase != Phase::IdleOpen || !released || snapshot.lanRestoreRequired ||
        sequence_ == (std::numeric_limits<quint64>::max)()) return false;
    const auto releaseSequence = ++sequence_;
    clearOutstanding();
    lastMutation_.reset();
    return applyStatus(std::move(snapshot), contextGeneration, releaseSequence);
}

void ProtectionController::statusReplyFailed(const quint64 contextGeneration, const quint64 requestSequence)
{
    if (contextGeneration != contextGeneration_ || requestSequence != outstandingSequence_ || outstanding_ != Outstanding::Status) return;
    clearOutstanding();
    lastAppliedSequence_ = (std::max)(lastAppliedSequence_, requestSequence);
    statusRefreshFailed_ = true;
    ++consentRevision_;
    emit changed();
}

bool ProtectionController::refreshStatus()
{
    if (outstanding_ != Outstanding::None || sequence_ == (std::numeric_limits<quint64>::max)()) return false;
    outstanding_ = Outstanding::Status;
    outstandingSequence_ = ++sequence_;
    emit changed();
    emit statusRequested(contextGeneration_, outstandingSequence_);
    return true;
}

bool ProtectionController::requestMode(const bool strict)
{
    return requestProtectionMode(strict ? QStringLiteral("strict") : QStringLiteral("normal"));
}

bool ProtectionController::requestProtectionMode(const QString& mode)
{
    Mode requested;
    if (mode == QStringLiteral("no_blocking")) requested = Mode::NoBlocking;
    else if (mode == QStringLiteral("normal")) requested = Mode::Normal;
    else if (mode == QStringLiteral("strict")) requested = Mode::Strict;
    else return false;
    if (requested == Mode::NoBlocking ? !disableBlockingAllowed() : !modeChangeAllowed()) return false;
    // Disabling blocking remains available during recovery. It uses the
    // same authenticated, generation-fenced mutation as every other mode.
    if (requested != Mode::NoBlocking && safeMode()) return false;
    if (requested == Mode::Strict && !strictModeAllowed()) return false;
    devour::agent::ProtectionMutation mutation;
    mutation.expected = snapshot_.generation;
    mutation.mode = requested;
    return startMutation(Operation::SetMode, mutation);
}

bool ProtectionController::requestPause(const int seconds, const bool explicitConsent)
{
    if (!explicitConsent || !pauseAllowed()) return false;
    if (seconds != static_cast<int>(devour::agent::protection::PauseDurationShortSeconds) &&
        seconds != static_cast<int>(devour::agent::protection::PauseDurationMediumSeconds) &&
        seconds != static_cast<int>(devour::agent::protection::PauseDurationLongSeconds)) return false;
    devour::agent::ProtectionMutation mutation;
    mutation.expected = snapshot_.generation;
    mutation.pauseSeconds = static_cast<std::uint32_t>(seconds);
    return startMutation(Operation::Pause, mutation);
}

bool ProtectionController::requestResume()
{
    if (!resumeAllowed()) return false;
    devour::agent::ProtectionMutation mutation;
    mutation.expected = snapshot_.generation;
    return startMutation(Operation::Resume, mutation);
}

bool ProtectionController::requestRelease()
{
    if (!releaseAllowed()) return false;
    devour::agent::ProtectionMutation mutation;
    mutation.expected = snapshot_.generation;
    return startMutation(Operation::Release, mutation);
}

bool ProtectionController::requestReattach()
{
    if (!reattachAllowed()) return false;
    devour::agent::ProtectionMutation mutation;
    mutation.expected = snapshot_.generation;
    return startMutation(Operation::Reattach, mutation);
}

bool ProtectionController::retryLastMutation()
{
    if (!available() || busy() || !lastMutation_ || lastMutation_->contextGeneration != contextGeneration_) return false;
    return startMutation(lastMutation_->operation, lastMutation_->mutation, lastMutation_->idempotencyKey,
        lastMutation_->noBlockingGenerationRetryUsed);
}

QString ProtectionController::nextIdempotencyKey() const
{ return QUuid::createUuid().toString(QUuid::WithoutBraces); }

bool ProtectionController::startMutation(const Operation operation,
    devour::agent::ProtectionMutation mutation,
    std::optional<QString> existingKey,
    const bool noBlockingGenerationRetryUsed)
{
    const bool disablingBlocking = operation == Operation::SetMode && mutation.mode == Mode::NoBlocking;
    if (busy() || (disablingBlocking ? !disableBlockingAllowed() : !available()) ||
        sequence_ == (std::numeric_limits<quint64>::max)()) return false;
    if (!devour::agent::validProtectionMutation(operation, mutation)) return false;
    const QString key = existingKey ? *existingKey : nextIdempotencyKey();
    // An explicit action may supersede a pending read. Its newer sequence
    // fences out that read's delayed reply; the service still checks the
    // unchanged expected generation before applying the mutation.
    outstanding_ = Outstanding::Mutation;
    outstandingSequence_ = ++sequence_;
    lastMutation_ = LastMutation{operation, mutation, key, contextGeneration_, noBlockingGenerationRetryUsed};
    emit changed();
    emit mutationRequested(operation, mutation, key, contextGeneration_, outstandingSequence_);
    return true;
}

void ProtectionController::clearOutstanding() noexcept
{
    outstanding_ = Outstanding::None;
    outstandingSequence_ = 0U;
}

} // namespace devour::app
