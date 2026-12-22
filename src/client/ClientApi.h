#pragma once

#include "profile/ServerDescription.h"

#include "client/DeviceIdentity.h"
#include "profile/SecretBytes.h"

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::client {

inline constexpr auto ExitSwitchTimeout = std::chrono::seconds(120);

enum class ClientApiError {
    None,
    InvalidRequest,
    Unauthorized,
    ReplayRejected,
    EnrollmentExpired,
    Revoked,
    Conflict,
    // The access key is already bound to a different device.
    AccessKeyBound,
    RateLimited,
    TransportFailure,
    InvalidResponse,
    Cancelled,
    RequestInProgress,
    CapabilityUnavailable,
    // Authenticated service problem: peer/profile provisioning failed. The
    // protected enrollment journal must be retained for idempotent replay.
    ProvisioningFailed,
    // Append-only: numeric diagnostics emitted by older clients stay stable.
    DeviceLimitReached,
    UpgradeRequired,
    ClockSkew,
    // Authenticated HTTP 5xx; the service, rather than the local network,
    // failed. Keep it distinct so UI and origin selection preserve the cause.
    ServerUnavailable,
    // The original deadline elapsed, possibly after delivery. Never fan out
    // a mutation to another door merely because its response was slow/lost.
    RequestTimeout,
    InvalidDpopProof,
    SubscriptionInactive,
    PlanQuotaExhausted,
    NoRoutes,
    // Append-only: preserve the authenticated service or TLS trust refusal.
    TlsIntercepted,
    ProfileNotFound,
    ExitUnavailable,
    ProfileMismatch,
    InvalidDeviceKey,
    // This operation already succeeded, but its stored output expired or was
    // superseded. Keep its original journal/idempotency and credential state.
    StaleOperation,
    LocalNetworkPremiumRequired,
    LocalNetworkInviteInvalid,
    LocalNetworkOwnerRequired,
    LocalNetworkOwnerMustClose,
    LocalNetworkMembershipExists,
    LocalNetworkFull,
    LocalNetworkOwnedRoomLimit,
    LocalNetworkSavedMembershipLimit,
    LocalNetworkRouteLimit,
};

struct ClientRequestContext {
    std::string requestId;
    std::string idempotencyKey;
    // GET /v1/profile only. Return a signed version strictly newer than this
    // rejected version; the accompanying ETag fences retryable issuance.
    std::optional<std::uint64_t> requiredProfileVersion;
    // Transient, synchronous transport retry only; never serialized. The
    // caller reloads its existing identity and signs for this exact operation.
    // The transport supplies the ORIGINAL request token, never a newer session.
    std::function<std::optional<std::string>(std::string_view accessToken)> freshDpopProof;
};

struct CatalogFetchResponse {
    std::string signedCatalog;
};

struct EnrollmentChallengeRequest {
    // Exactly one authorisation is presented. A single-use enrollment code is
    // a bearer secret and travels in the body; an account access key never
    // does — only its id travels, and possession is proven by the signature in
    // accessKeyProof.
    std::span<const std::uint8_t> enrollmentCode;
    std::string accessKeyId;
    std::string accessKeyProof;
    DevicePublicKey signingPublicKey{};
    DevicePublicKey encryptionPublicKey{};
    std::string encryptionKeyId;
    std::string platform;
    std::string appVersion;
};

struct EnrollmentChallenge {
    std::string challengeId;
    std::string nonce;
    std::int64_t expiresAtUnixSeconds{0};
    std::int64_t serverTimeUnixSeconds{0};
};

struct SessionTokens {
    profile::SecretBytes accessToken;
    std::int64_t accessExpiresAtUnixSeconds{0};
    profile::SecretBytes refreshCredential;
    std::string refreshFamilyId;
    // Authenticated response Date, never persisted as credential authority.
    // Translate a server-relative lease at local receipt, before journaling.
    std::int64_t serverTimeUnixSeconds{0};
    // Missing HTTP Date is compatible. A short local advisory lease avoids
    // treating a newly received opaque token as expired solely due to clock
    // skew; server authentication remains authoritative for every use.
    std::optional<std::int64_t> localAccessLeaseSeconds;
};

inline constexpr std::int64_t ClientApiUncertainAccessLeaseSeconds = 120;
inline constexpr std::int64_t ClientApiAcceptedClockSkewSeconds = 300;

[[nodiscard]] std::optional<std::int64_t> localSessionAccessExpiry(
    const SessionTokens& session, std::int64_t receivedAtUnixSeconds,
    std::int64_t maximumLifetimeSeconds) noexcept;

struct EnrollmentCompletion {
    std::string deviceId;
    std::string profileId;
    std::string encryptionKeyId;
    SessionTokens session;
    std::string signedManifest;
};

struct PairingClaimRequest {
    // Exact protected 40-character owner-issued code. It is carried in the
    // claim body, never through snapshots or diagnostics.
    std::span<const std::uint8_t> code;
    DevicePublicKey signingPublicKey{};
    DevicePublicKey encryptionPublicKey{};
    std::string encryptionKeyId;
    std::string platform;
    std::string appVersion;
};

struct PairingClaimResponse {
    // Raw signed devour-pairing document. Signature, audience, fingerprint,
    // state, nonce and TTL validation are core decisions.
    std::string signedReceipt;
};

enum class ProfileFetchStatus {
    Modified,
    NotModified,
};

struct PairingStatusResponse {
    ProfileFetchStatus status{ProfileFetchStatus::Modified};
    std::string etag;
    // Empty only for 304 Not Modified.
    std::string signedReceipt;
};

struct PairingCompletion {
    EnrollmentCompletion enrollment;
    // Raw signed devour-pairing-completion document. It must be verified
    // before adopting enrollment credentials or installing the profile.
    std::string pairingReceipt;
};

struct ProfileFetchResponse {
    ProfileFetchStatus status{ProfileFetchStatus::Modified};
    std::string etag;
    std::string signedManifest;
};

// Optional signed metadata capabilities. The transport returns bytes only;
// schema, signature, trusted time and version acceptance remain in the core.
enum class ClientSignedResource {
    ClientConfig,
    Notices,
    Status,
    Devices,
    Subscription,
    Locations,
};

struct SignedResourceResponse {
    bool available{false};
    ProfileFetchStatus status{ProfileFetchStatus::Modified};
    std::string etag;
    std::string document;
};

// The caller's original deadline is never restarted by a transport stage.
struct ClientApiRequestControl {
    std::stop_token stopToken{};
    std::optional<std::chrono::steady_clock::time_point> deadline;
};

struct DiagnosticsSubmitResponse {
    bool available{false};
    // Transport bytes only. Signature, binding and ticket acceptance are core
    // decisions; HTTP 201 alone never authorizes displaying a ticket.
    std::string signedReceipt;
};

// Exact allowlisted canonical preview bytes and the stable caller key.
[[nodiscard]] bool isValidDiagnosticsSubmission(
    std::string_view canonicalPackage, std::string_view idempotencyKey) noexcept;

[[nodiscard]] std::string_view clientSignedResourcePath(
    ClientSignedResource resource) noexcept;

struct ReconcileResponse {
    std::string operationId;
};

enum class ReconcileReason {
    MissingCandidate,
    CredentialRotation,
    CacheRecovery,
    ManualRepair,
};

struct RevokeResponse {
    std::string operationId;
};

// GET /v1/subscription, an optional operator capability. `available` is false
// when the operator publishes no plan data (HTTP 404); that is an answer, not
// a failure, and the app simply shows nothing.
struct SubscriptionStatus {
    bool available{false};
    std::string title;
    // Two-letter language code -> plan title, as the operator names it.
    std::vector<std::pair<std::string, std::string>> titles;
    std::int64_t expiresAtUnixSeconds{0};
    bool autoRenew{false};
    // The whole plan in the current period, and this device alone.
    std::uint64_t usedBytes{0};
    // Empty for an unlimited plan.
    std::optional<std::uint64_t> limitBytes;
    std::uint64_t deviceUsedBytes{0};
};

// GET/POST /v1/exits, an optional operator capability: the exits this device
// may switch to and the one it uses now. `available` is false on HTTP 404.
struct ExitEntryPing {
    std::string entry;
    int milliseconds;
};

struct ExitOption {
    std::string code;
    std::string region;
    std::string label;
    // Entry codes that reach this exit. Empty: every entry does (an older
    // service that offers only exits common to all entries).
    std::vector<std::string> entries;
    // Listed but not selectable: a higher plan would unlock it (schema 3).
    bool locked{false};
    profile::ServerDescription description;
    std::string pingHost;
    std::vector<ExitEntryPing> entryPings;
    // Public codes of this device's protocols whose traffic leaves through
    // this exit or not at all (schema 4). Empty: the exit cannot be required.
    std::vector<std::string> exactProtocols;
};

struct DeviceExits {
    bool available{false};
    std::string current;
    // False when the plan fixes the route (e.g. a group plan): entry and
    // exit then stay automatic in the app.
    bool chooseEntry{true};
    bool chooseExit{true};
    std::vector<ExitOption> options;
    // Served by the entry's own exit-switch service while the Client API was
    // unreachable; the operator reconciles the choice later.
    bool fromEntry{false};

    [[nodiscard]] const ExitOption* currentOption() const noexcept
    {
        for (const auto& option : options) if (option.code == current) return &option;
        return nullptr;
    }
};

// GET /v1/entry-control, an optional operator capability: where each entry's
// own exit-switch service listens (its tunnel gateway addresses). The app
// keeps it and talks to that service, through the tunnel, only while the
// Client API is unreachable. `available` is false on HTTP 404.
struct EntryControlEndpoint {
    std::string entry;
    std::vector<std::string> addresses;
};

struct EntryControlDiscovery {
    bool available{false};
    std::uint16_t port{0U};
    std::vector<EntryControlEndpoint> entries;
};

// Append actions so diagnostics and callers retain the original numeric values.
enum class LocalNetworkAction { Refresh, Create, Join, Leave, Kick, RotateInvite, Close, SetActive, Rename };
struct LocalNetworkCommand {
    LocalNetworkAction action{LocalNetworkAction::Refresh};
    std::string audience;
    std::string networkId;
    std::string entryCode;
    std::string name;
    std::string invite;
    std::string targetDeviceId;
    std::string idempotencyKey;
    bool active{true};
};
struct LocalNetworkMember {
    std::string deviceId;
    std::string name;
    std::vector<std::string> tunnelAddresses;
    bool online{false};
    bool availableOnEntry{false};
    bool active{true};
    // A provisioned peer alone does not prove an online status.
    bool onlineKnown{false};
    bool operator==(const LocalNetworkMember&) const = default;
};
struct LocalNetwork {
    std::string id;
    std::string name;
    std::string entryCode;
    std::string ownerDeviceId;
    std::vector<LocalNetworkMember> members;
    bool active{true};
    bool operator==(const LocalNetwork&) const = default;
};
struct LocalNetworks {
    bool available{false};
    std::vector<LocalNetwork> networks;
    // Transient, displayed only after create/rotation. Never cached or logged.
    std::string invite;
    // Missing metadata from an older service stays unknown. A null cap is
    // unspecified; only tariffExempt explicitly promises no tariff limit.
    std::optional<int> ownedRoomLimit;
    std::optional<int> savedMembershipLimit;
    int ownedRooms{0};
    int savedMemberships{0};
    bool tariffExempt{false};
    bool limitsKnown{false};
    // Each optional operation requires an explicit authenticated server offer.
    // Schema 1 and quota metadata alone do not confirm endpoint support.
    bool activationSupported{false};
    bool renameSupported{false};
    // A mutation succeeded but the complete roster GET failed. Never replay
    // that mutation or use retained presentation data as route authority.
    bool refreshRequired{false};
};
[[nodiscard]] std::optional<std::string> localNetworkRequestPath(const LocalNetworkCommand& command);

template <typename T>
struct ClientApiResult {
    std::optional<T> value;
    ClientApiError error{ClientApiError::None};
    // Validated, bounded service scheduling metadata. An outer owner must
    // preserve this minimum delay when the current operation cannot wait.
    std::optional<std::chrono::milliseconds> retryAfter;
    // Authenticated, request-bound problem code when exposed by the endpoint.
    std::string problemCode;

    [[nodiscard]] bool succeeded() const noexcept
    {
        return value.has_value() && error == ClientApiError::None;
    }
};

class IClientApi {
public:
    [[nodiscard]] virtual ClientApiResult<LocalNetworks> localNetworks(
        const ClientRequestContext&, std::string_view,
        std::span<const std::uint8_t>, std::string_view,
        const LocalNetworkCommand&)
    { return {.value = LocalNetworks{}}; }
    [[nodiscard]] virtual ClientApiResult<DiagnosticsSubmitResponse> submitDiagnostics(
        const ClientRequestContext& /*context*/, std::string_view /*deviceId*/,
        std::span<const std::uint8_t> /*accessToken*/, std::string_view /*dpopProof*/,
        std::string_view /*canonicalPackage*/, const ClientApiRequestControl& /*control*/ = {})
    {
        return {.value = DiagnosticsSubmitResponse{}};
    }

    [[nodiscard]] virtual ClientApiResult<SignedResourceResponse>
    fetchSignedResource(
        const ClientRequestContext& /*context*/,
        ClientSignedResource /*resource*/,
        std::string_view /*deviceId*/,
        std::span<const std::uint8_t> /*accessToken*/,
        std::string_view /*dpopProof*/,
        std::string_view /*etag*/,
        std::string_view /*locale*/ = "ru")
    {
        return {.value = SignedResourceResponse{}};
    }

    [[nodiscard]] virtual ClientApiResult<SignedResourceResponse>
    renameAccountDevice(
        const ClientRequestContext& /*context*/,
        std::string_view /*targetId*/,
        std::span<const std::uint8_t> /*accessToken*/,
        std::string_view /*dpopProof*/,
        std::string_view /*canonicalNameJson*/)
    {
        return {.value = SignedResourceResponse{}};
    }

    [[nodiscard]] virtual ClientApiResult<SignedResourceResponse>
    revokeAccountDevice(
        const ClientRequestContext& /*context*/,
        std::string_view /*targetId*/,
        std::span<const std::uint8_t> /*accessToken*/,
        std::string_view /*dpopProof*/)
    {
        return {.value = SignedResourceResponse{}};
    }

    [[nodiscard]] virtual ClientApiResult<CatalogFetchResponse>
    fetchCatalog(const ClientRequestContext& context) = 0;

    [[nodiscard]] virtual ClientApiResult<EnrollmentChallenge>
    createEnrollmentChallenge(
        const ClientRequestContext& context,
        const EnrollmentChallengeRequest& request) = 0;

    [[nodiscard]] virtual ClientApiResult<EnrollmentCompletion>
    completeEnrollment(
        const ClientRequestContext& context,
        std::string_view challengeId,
        std::string_view dpopProof) = 0;

    [[nodiscard]] virtual ClientApiResult<PairingClaimResponse>
    claimPairing(
        const ClientRequestContext& /*context*/,
        const PairingClaimRequest& /*request*/,
        std::string_view /*dpopProof*/)
    {
        return {.error = ClientApiError::InvalidRequest};
    }

    [[nodiscard]] virtual ClientApiResult<PairingStatusResponse>
    fetchPairingStatus(
        const ClientRequestContext& /*context*/,
        std::string_view /*pairingId*/,
        std::string_view /*dpopProof*/,
        std::string_view /*etag*/ = {})
    {
        return {.error = ClientApiError::InvalidRequest};
    }

    [[nodiscard]] virtual ClientApiResult<PairingCompletion>
    completePairing(
        const ClientRequestContext& /*context*/,
        std::string_view /*pairingId*/,
        std::string_view /*dpopProof*/)
    {
        return {.error = ClientApiError::InvalidRequest};
    }

    [[nodiscard]] virtual ClientApiResult<SessionTokens> refreshSession(
        const ClientRequestContext& context,
        std::string_view deviceId,
        std::span<const std::uint8_t> refreshCredential,
        std::string_view dpopProof) = 0;

    [[nodiscard]] virtual ClientApiResult<ProfileFetchResponse>
    fetchProfile(
        const ClientRequestContext& context,
        std::string_view deviceId,
        std::span<const std::uint8_t> accessToken,
        std::string_view dpopProof,
        std::string_view etag) = 0;

    [[nodiscard]] virtual ClientApiResult<ReconcileResponse>
    reconcileProfile(
        const ClientRequestContext& context,
        std::string_view deviceId,
        std::string_view profileId,
        ReconcileReason reason,
        std::uint64_t lastAcceptedVersion,
        std::span<const std::uint8_t> accessToken,
        std::string_view dpopProof) = 0;

    [[nodiscard]] virtual ClientApiResult<RevokeResponse> revokeDevice(
        const ClientRequestContext& context,
        std::string_view deviceId,
        std::span<const std::uint8_t> accessToken,
        std::string_view dpopProof) = 0;

    // Not pure: an implementation without the capability reports it as not
    // available, exactly as an operator without it would.
    [[nodiscard]] virtual ClientApiResult<SubscriptionStatus>
    fetchSubscription(
        const ClientRequestContext& /*context*/,
        std::string_view /*deviceId*/,
        std::span<const std::uint8_t> /*accessToken*/,
        std::string_view /*dpopProof*/)
    {
        return {.value = SubscriptionStatus{}};
    }

    [[nodiscard]] virtual ClientApiResult<DeviceExits> fetchExits(
        const ClientRequestContext& /*context*/,
        std::string_view /*deviceId*/,
        std::span<const std::uint8_t> /*accessToken*/,
        std::string_view /*dpopProof*/)
    {
        return {.value = DeviceExits{}};
    }

    [[nodiscard]] virtual ClientApiResult<DeviceExits> selectExit(
        const ClientRequestContext& /*context*/,
        std::string_view /*deviceId*/,
        std::span<const std::uint8_t> /*accessToken*/,
        std::string_view /*dpopProof*/,
        std::string_view /*exitCode*/)
    {
        return {.error = ClientApiError::InvalidRequest};
    }

    [[nodiscard]] virtual ClientApiResult<EntryControlDiscovery> fetchEntryControl(
        const ClientRequestContext& /*context*/,
        std::string_view /*deviceId*/,
        std::span<const std::uint8_t> /*accessToken*/,
        std::string_view /*dpopProof*/)
    {
        return {.value = EntryControlDiscovery{}};
    }

    virtual ~IClientApi() = default;
};

[[nodiscard]] std::string_view clientApiErrorCode(
    ClientApiError error) noexcept;

[[nodiscard]] std::string_view reconcileReasonCode(
    ReconcileReason reason) noexcept;

} // namespace devour::client
