#include "agent/ProtectionControl.h"

namespace devour::agent {

bool validProtectionMutation(const ProtectionOperation operation, const ProtectionMutation& request) noexcept
{
    using namespace protection;
    if (isZeroSessionId(request.expected.machineSessionId) || request.expected.value == 0U) return false;
    if (request.mode != ProtectionMode::NoBlocking && request.mode != ProtectionMode::Normal && request.mode != ProtectionMode::Strict) return false;
    if (operation != ProtectionOperation::SetMode && request.mode != ProtectionMode::Normal && request.mode != ProtectionMode::NoBlocking) return false;
    return operation >= ProtectionOperation::SetMode && operation <= ProtectionOperation::DisconnectProtected &&
        (operation == ProtectionOperation::Pause ? validPauseDuration(request.pauseSeconds) : request.pauseSeconds == 0U);
}

bool validProtectionSnapshot(const ProtectionSnapshot& snapshot) noexcept
{
    using namespace protection;
    if (snapshot.mode < ProtectionMode::LegacyProtected || snapshot.mode > ProtectionMode::NoBlocking ||
        snapshot.phase < ProtectionPhase::IdleOpen || snapshot.phase > ProtectionPhase::ReleasePreparing ||
        snapshot.observed > ProtectionObservation::Protected || snapshot.error > ProtectionError::Overflow ||
        snapshot.remainingPauseSeconds > PauseDurationLongSeconds || snapshot.capabilities.strictPause ||
        snapshot.capabilities.pauseSeconds != std::array<std::uint32_t, 3>{300U, 900U, 3600U}) return false;
    if (snapshot.available && (isZeroSessionId(snapshot.generation.machineSessionId) || snapshot.generation.value == 0U)) return false;
    if (snapshot.explicitStartAuthority &&
        (snapshot.explicitStartAuthority->value == 0U || isZeroSessionId(snapshot.explicitStartAuthority->machineSessionId) ||
            snapshot.available || !isZeroSessionId(snapshot.generation.machineSessionId) || snapshot.generation.value != 0U ||
            snapshot.error != ProtectionError::None || snapshot.mode != ProtectionMode::NoBlocking ||
            snapshot.phase != ProtectionPhase::IdleOpen || snapshot.observed != ProtectionObservation::Unknown ||
            snapshot.capabilities.status || snapshot.capabilities.mode || snapshot.capabilities.normalPause ||
            snapshot.capabilities.ownerReattach || snapshot.capabilities.guardedEngineAvailable ||
            snapshot.remainingPauseSeconds != 0U || snapshot.profileExpired || snapshot.lanRestoreRequired ||
            snapshot.normalRequestReleased || snapshot.reconnectEpoch || snapshot.lastOwnerStop)) return false;
    if (snapshot.reconnectEpoch && (!snapshot.available || snapshot.reconnectEpoch->value == 0U ||
        snapshot.reconnectEpoch->machineSessionId != snapshot.generation.machineSessionId ||
        snapshot.reconnectEpoch->value > snapshot.generation.value)) return false;
    if (snapshot.lastOwnerStop && (snapshot.lastOwnerStop->value == 0U ||
        isZeroSessionId(snapshot.lastOwnerStop->machineSessionId) ||
        snapshot.lastOwnerStop->machineSessionId != snapshot.generation.machineSessionId ||
        snapshot.lastOwnerStop->value > snapshot.generation.value)) return false;
    if (snapshot.ownerStopCleanup > OwnerStopCleanup::EmergencySweepFailed ||
        (snapshot.ownerStopCleanup != OwnerStopCleanup::None && (!snapshot.available ||
            snapshot.lastOwnerStop != snapshot.generation || snapshot.error == ProtectionError::None ||
            snapshot.normalRequestReleased || snapshot.reconnectEpoch))) return false;
    if (!snapshot.available && snapshot.lastOwnerStop &&
        (*snapshot.lastOwnerStop != snapshot.generation ||
            (snapshot.error != ProtectionError::MachineBusy && snapshot.error != ProtectionError::StaleGeneration) ||
            snapshot.mode != ProtectionMode::NoBlocking || snapshot.phase != ProtectionPhase::IdleOpen ||
            snapshot.observed != ProtectionObservation::Unknown || snapshot.capabilities.status || snapshot.capabilities.mode ||
            snapshot.capabilities.normalPause || snapshot.capabilities.ownerReattach || snapshot.capabilities.guardedEngineAvailable ||
            snapshot.remainingPauseSeconds != 0U || snapshot.profileExpired || snapshot.lanRestoreRequired)) return false;
    if (snapshot.remainingPauseSeconds != 0U && snapshot.phase != ProtectionPhase::PausedOpen) return false;
    if (snapshot.normalRequestReleased && (!snapshot.available || snapshot.phase != ProtectionPhase::IdleOpen ||
        (snapshot.observed != ProtectionObservation::Open && snapshot.observed != ProtectionObservation::Absent) ||
        snapshot.lanRestoreRequired || (snapshot.error != ProtectionError::None &&
            snapshot.error != ProtectionError::CleanupRequired && snapshot.error != ProtectionError::DurableWriteRequired))) return false;
    if (snapshot.available && snapshot.mode != ProtectionMode::NoBlocking && snapshot.phase == ProtectionPhase::OnlineProtected &&
        snapshot.observed != ProtectionObservation::Protected) return false;
    if (snapshot.available && snapshot.mode == ProtectionMode::NoBlocking && snapshot.phase == ProtectionPhase::OnlineProtected &&
        snapshot.observed != ProtectionObservation::Open && snapshot.observed != ProtectionObservation::Absent) return false;
    return true;
}

} // namespace devour::agent
