#include "agent/android/AndroidMobileVpnPlatformRuntime.h"

#if defined(__ANDROID__) || \
    defined(DEVOUR_ANDROID_VPN_HOST_CONTRACT)

namespace devour::agent::android_vpn {
namespace {

[[nodiscard]] mobile::MobileVpnPlatformState mapState(
    const protocol::State state) noexcept
{
    switch (state) {
    case protocol::State::Unavailable:
        return mobile::MobileVpnPlatformState::Unavailable;
    case protocol::State::ConsentRequired:
        return mobile::MobileVpnPlatformState::ConsentRequired;
    case protocol::State::ConsentPending:
        return mobile::MobileVpnPlatformState::ConsentPending;
    case protocol::State::Ready:
        return mobile::MobileVpnPlatformState::Ready;
    case protocol::State::Starting:
        return mobile::MobileVpnPlatformState::Starting;
    case protocol::State::Active:
        return mobile::MobileVpnPlatformState::Active;
    case protocol::State::Stopping:
        return mobile::MobileVpnPlatformState::Stopping;
    case protocol::State::Revoked:
        return mobile::MobileVpnPlatformState::Revoked;
    case protocol::State::Failed:
        return mobile::MobileVpnPlatformState::Failed;
    }
    return mobile::MobileVpnPlatformState::Unavailable;
}

[[nodiscard]] mobile::MobileVpnPlatformError mapError(
    const protocol::Status status) noexcept
{
    switch (status) {
    case protocol::Status::None:
        return mobile::MobileVpnPlatformError::None;
    case protocol::Status::ConsentRequired:
        return mobile::MobileVpnPlatformError::ConsentRequired;
    case protocol::Status::ConsentPending:
        return mobile::MobileVpnPlatformError::ConsentPending;
    case protocol::Status::ConsentDenied:
        return mobile::MobileVpnPlatformError::ConsentDenied;
    case protocol::Status::InvalidRequest:
        return mobile::MobileVpnPlatformError::InvalidRequest;
    case protocol::Status::EngineUnavailable:
        return mobile::MobileVpnPlatformError::EngineUnavailable;
    case protocol::Status::ActivityUnavailable:
    case protocol::Status::ServiceUnavailable:
        return mobile::MobileVpnPlatformError::PlatformUnavailable;
    case protocol::Status::SystemFailure:
        return mobile::MobileVpnPlatformError::SystemFailure;
    case protocol::Status::DeadlineEnforcementUnavailable:
        return mobile::MobileVpnPlatformError::DeadlineEnforcementUnavailable;
    case protocol::Status::ProfileValidityRejected:
        return mobile::MobileVpnPlatformError::ProfileValidityRejected;
    }
    return mobile::MobileVpnPlatformError::SystemFailure;
}

} // namespace

mobile::MobileVpnPlatformSnapshot
AndroidMobileVpnPlatformRuntime::snapshot() noexcept
{
    if (const auto owned = bridge_.queryOwnedSession()) {
        auto result = map(owned->snapshot);
        result.userStopEpoch = owned->userStopEpoch;
        if (result.userStopEpoch != 0U) return result;
        result.ownedSession = mobile::MobileVpnOwnedSession{
            .profileBinding = owned->profileBinding,
            .manifestVersion = owned->manifestVersion,
            .candidateDigest = owned->candidateDigest,
            .epoch = owned->epoch,
            .rxBytes = owned->rxBytes,
            .txBytes = owned->txBytes,
            .statisticsAvailable = owned->statisticsAvailable,
            .counterProvenance = owned->counterProvenance,
            .standbyState = owned->standbyState,
            .standbyHandshakeReady = owned->standbyHandshakeReady,
            .standbyEgressVerified = owned->standbyEgressVerified,
            .standbyReason = owned->standbyReason,
            .standbyCandidateDigest = owned->standbyCandidateDigest,
        };
        return result;
    }
    return map(bridge_.query());
}

mobile::MobileVpnPlatformSnapshot
AndroidMobileVpnPlatformRuntime::requestConsent() noexcept
{
    return map(bridge_.requestConsent());
}

mobile::MobileVpnPlatformSnapshot
AndroidMobileVpnPlatformRuntime::startPreparedOwned(
    profile::SecretBytes handoff,
    profile::SecretBytes routeToken) noexcept
{
    return map(bridge_.requestPreparedStart(
        std::move(handoff), std::move(routeToken)));
}

mobile::MobileVpnPlatformSnapshot
AndroidMobileVpnPlatformRuntime::stop() noexcept
{
    return map(bridge_.requestStop());
}

mobile::MobileVpnPlatformSnapshot AndroidMobileVpnPlatformRuntime::startPreparedPlanOwned(
    profile::SecretBytes plan) noexcept
{
    const auto accepted = map(bridge_.requestPreparedPlan(std::move(plan)));
    // Query the private owner immediately; the response includes the exact
    // session nonce required for Stop, including before the engine is Active.
    if (accepted.error == mobile::MobileVpnPlatformError::None) return snapshot();
    return accepted;
}

void AndroidMobileVpnPlatformRuntime::clearUserStop(const std::uint64_t epoch) noexcept
{
    bridge_.clearUserStop(epoch);
}

mobile::MobileVpnPlatformSnapshot AndroidMobileVpnPlatformRuntime::stopOwned(
    const mobile::MobileVpnOwnedSession& expected) noexcept
{
    const protocol::OwnedSnapshot owner{
        .snapshot = {.status = protocol::Status::None, .state = protocol::State::Active,
            .consentPrepared = true, .foregroundService = true, .tunOwned = true,
            .packetEngineRunning = true},
        .profileBinding = expected.profileBinding,
        .manifestVersion = expected.manifestVersion,
        .candidateDigest = expected.candidateDigest,
        .epoch = expected.epoch,
    };
    return map(bridge_.requestOwnedStop(owner));
}

mobile::MobileVpnPlatformSnapshot
AndroidMobileVpnPlatformRuntime::map(
    const protocol::Snapshot& snapshot) noexcept
{
    return {
        .state = mapState(snapshot.state),
        .error = mapError(snapshot.status),
        .trafficContained = (snapshot.state == protocol::State::Active ||
            snapshot.state == protocol::State::Starting) && snapshot.foregroundService && snapshot.tunOwned,
        .engineRunning = snapshot.state == protocol::State::Active &&
            snapshot.packetEngineRunning,
        .generation = snapshot.generation,
    };
}

} // namespace devour::agent::android_vpn

#endif
