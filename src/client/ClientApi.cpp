#include "client/ClientApi.h"
#include "client/DiagnosticsContract.h"
#include "profile/StorageSupport.h"

#include <limits>

namespace devour::client {

std::optional<std::string> localNetworkRequestPath(const LocalNetworkCommand& command)
{
    switch (command.action) {
    case LocalNetworkAction::Refresh: case LocalNetworkAction::Create:
        return "/v1/local-networks";
    case LocalNetworkAction::Join: return "/v1/local-networks/join";
    case LocalNetworkAction::Leave: case LocalNetworkAction::Kick:
    case LocalNetworkAction::RotateInvite: case LocalNetworkAction::Close:
    case LocalNetworkAction::SetActive: case LocalNetworkAction::Rename: break;
    default: return std::nullopt;
    }
    if (!profile::storage::isCanonicalUuid(command.networkId)) return std::nullopt;
    const auto suffix = command.action == LocalNetworkAction::Leave ? "/leave"
        : command.action == LocalNetworkAction::Kick ? "/kick"
        : command.action == LocalNetworkAction::RotateInvite ? "/rotate-invite"
        : command.action == LocalNetworkAction::SetActive ? "/activation"
        : command.action == LocalNetworkAction::Rename ? "/rename" : "/close";
    return "/v1/local-networks/" + command.networkId + suffix;
}

std::optional<std::int64_t> localSessionAccessExpiry(const SessionTokens& session,
    const std::int64_t receivedAtUnixSeconds, const std::int64_t maximumLifetimeSeconds) noexcept
{
    if (session.serverTimeUnixSeconds == 0) {
        if (!session.localAccessLeaseSeconds) return session.accessExpiresAtUnixSeconds;
        const auto lease = *session.localAccessLeaseSeconds;
        if (receivedAtUnixSeconds <= 0 || session.accessExpiresAtUnixSeconds <= 0 ||
            lease < 1 || lease > ClientApiUncertainAccessLeaseSeconds || lease > maximumLifetimeSeconds ||
            receivedAtUnixSeconds > (std::numeric_limits<std::int64_t>::max)() - lease) return std::nullopt;
        if (session.accessExpiresAtUnixSeconds < receivedAtUnixSeconds &&
            receivedAtUnixSeconds - session.accessExpiresAtUnixSeconds > ClientApiAcceptedClockSkewSeconds) {
            // An obviously old idempotent response keeps its expired lease;
            // accepting its profile/refresh credential must not revive it.
            return session.accessExpiresAtUnixSeconds;
        }
        if (session.accessExpiresAtUnixSeconds > receivedAtUnixSeconds &&
            session.accessExpiresAtUnixSeconds - receivedAtUnixSeconds > maximumLifetimeSeconds &&
            session.accessExpiresAtUnixSeconds - receivedAtUnixSeconds - maximumLifetimeSeconds >
                ClientApiAcceptedClockSkewSeconds) return std::nullopt;
        return receivedAtUnixSeconds + lease;
    }
    if (receivedAtUnixSeconds <= 0 || session.serverTimeUnixSeconds <= 0 ||
        session.accessExpiresAtUnixSeconds <= 0 || maximumLifetimeSeconds < 1) return std::nullopt;
    // Expired idempotent replays remain expired. Never renew a token merely by
    // receiving it again, and never let clock correction extend its lease.
    const auto remaining = session.accessExpiresAtUnixSeconds - session.serverTimeUnixSeconds;
    if (remaining > maximumLifetimeSeconds || remaining < -maximumLifetimeSeconds ||
        (remaining > 0 && receivedAtUnixSeconds > (std::numeric_limits<std::int64_t>::max)() - remaining) ||
        (remaining < 0 && receivedAtUnixSeconds < -remaining)) return std::nullopt;
    return receivedAtUnixSeconds + remaining;
}

bool isValidDiagnosticsSubmission(const std::string_view canonicalPackage,
    const std::string_view idempotencyKey) noexcept
{
    try {
        const auto key = DiagnosticsIdempotencyKey::parse(idempotencyKey);
        if (!key || canonicalPackage.empty() || canonicalPackage.size() > 32768U) {
            return false;
        }
        const auto parsed = parseDiagnosticsPackage(canonicalPackage);
        if (!parsed.accepted()) {
            return false;
        }
        const auto prepared = prepareDiagnosticsRequest(*parsed.package, *key);
        return prepared.accepted() && prepared.request->canonicalBody() == canonicalPackage;
    } catch (...) {
        return false;
    }
}

std::string_view clientSignedResourcePath(
    const ClientSignedResource resource) noexcept
{
    switch (resource) {
    case ClientSignedResource::ClientConfig:
        return "/v1/client-config";
    case ClientSignedResource::Notices:
        return "/v1/notices";
    case ClientSignedResource::Status:
        return "/v1/status";
    case ClientSignedResource::Devices:
        return "/v1/devices";
    case ClientSignedResource::Subscription:
        return "/v1/subscription";
    case ClientSignedResource::Locations:
        return "/v1/locations";
    }
    return {};
}

std::string_view clientApiErrorCode(const ClientApiError error) noexcept
{
    switch (error) {
    case ClientApiError::LocalNetworkPremiumRequired: return "local_network_premium_required";
    case ClientApiError::LocalNetworkInviteInvalid: return "invalid_local_network_invite";
    case ClientApiError::LocalNetworkOwnerRequired: return "local_network_owner_required";
    case ClientApiError::LocalNetworkOwnerMustClose: return "local_network_owner_must_close";
    case ClientApiError::LocalNetworkMembershipExists: return "local_network_membership_exists";
    case ClientApiError::LocalNetworkFull: return "local_network_full";
    case ClientApiError::LocalNetworkOwnedRoomLimit: return "local_network_owned_room_limit";
    case ClientApiError::LocalNetworkSavedMembershipLimit: return "local_network_saved_membership_limit";
    case ClientApiError::LocalNetworkRouteLimit: return "local_network_route_limit";
    case ClientApiError::None:
        return "none";
    case ClientApiError::InvalidRequest:
        return "invalid_request";
    case ClientApiError::Unauthorized:
        return "unauthorized";
    case ClientApiError::ReplayRejected:
        return "replay_rejected";
    case ClientApiError::EnrollmentExpired:
        return "enrollment_expired";
    case ClientApiError::Revoked:
        return "revoked";
    case ClientApiError::Conflict:
        return "conflict";
    case ClientApiError::AccessKeyBound:
        return "access_key_bound";
    case ClientApiError::RateLimited:
        return "rate_limited";
    case ClientApiError::TransportFailure:
        return "transport_failure";
    case ClientApiError::InvalidResponse:
        return "invalid_response";
    case ClientApiError::Cancelled:
        return "cancelled";
    case ClientApiError::RequestInProgress:
        return "request_in_progress";
    case ClientApiError::CapabilityUnavailable:
        return "capability_unavailable";
    case ClientApiError::ProvisioningFailed:
        return "provisioning_failed";
    case ClientApiError::DeviceLimitReached:
        return "device_limit_reached";
    case ClientApiError::UpgradeRequired:
        return "client_upgrade_required";
    case ClientApiError::ClockSkew:
        return "clock_skew";
    case ClientApiError::ServerUnavailable:
        return "server_unavailable";
    case ClientApiError::RequestTimeout:
        return "request_timeout";
    case ClientApiError::InvalidDpopProof:
        return "invalid_dpop_proof";
    case ClientApiError::SubscriptionInactive:
        return "subscription_inactive";
    case ClientApiError::PlanQuotaExhausted:
        return "plan_quota_exhausted";
    case ClientApiError::NoRoutes:
        return "no_routes";
    case ClientApiError::TlsIntercepted:
        return "tls_intercepted";
    case ClientApiError::ProfileNotFound:
        return "profile_not_found";
    case ClientApiError::ExitUnavailable:
        return "exit_unavailable";
    case ClientApiError::ProfileMismatch:
        return "profile_mismatch";
    case ClientApiError::InvalidDeviceKey:
        return "invalid_device_key";
    case ClientApiError::StaleOperation:
        return "stale_operation";
    }
    return "unknown";
}

std::string_view reconcileReasonCode(
    const ReconcileReason reason) noexcept
{
    switch (reason) {
    case ReconcileReason::MissingCandidate:
        return "missing_candidate";
    case ReconcileReason::CredentialRotation:
        return "credential_rotation";
    case ReconcileReason::CacheRecovery:
        return "cache_recovery";
    case ReconcileReason::ManualRepair:
        return "manual_repair";
    }
    return "unknown";
}

} // namespace devour::client
