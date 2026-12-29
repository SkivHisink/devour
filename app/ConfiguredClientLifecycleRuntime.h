#pragma once

#include "agent/LocalAgentContract.h"
#include "app/ClientLifecycleController.h"
#include "client/CatalogRefreshStateStore.h"
#include "client/ClientControlOperationJournal.h"
#include "client/DeviceCredentialStore.h"
#include "client/PendingEnrollmentStore.h"
#include "client/PendingPairingStore.h"
#include "profile/ManifestTrust.h"

#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <vector>
#include <functional>
#include <utility>

namespace devour::app {

// A mutation response is a partial room document. Only a complete GET may
// replace the roster. This memory-only cache belongs to one device audience;
// a failed read after an applied mutation retains display data and explicitly
// requires both roster and signed-profile revalidation, without replaying POST.
class ConfiguredLocalNetworksRoster final {
public:
    using Request = std::function<client::ClientApiResult<client::LocalNetworks>(
        const client::LocalNetworkCommand&)>;
    [[nodiscard]] client::ClientApiResult<client::LocalNetworks> execute(
        const client::LocalNetworkCommand& command, const Request& request);

private:
    std::string audience_;
    std::optional<client::LocalNetworks> complete_;
    bool refreshRequired_{false};
};

// The bootstrap build setting uses canonical lowercase digest hex; transport
// trust uses the signed-policy sha256/base64 representation. Empty means no
// independently configured TCP fallback, never an inferred trust decision.
[[nodiscard]] std::string configuredClientApiSpkiPin(std::string_view digestHex);
// The operator country probe is HTTPS/TCP. Keep its corresponding SPKI
// trust anchor, converting the API representation back to native digest hex.
// Invalid explicit pins disable the optional probe, never downgrade trust.
[[nodiscard]] std::optional<agent::OperatorEgressProbe> configuredOperatorEgressProbe(
    std::string_view origin, std::string_view leafDigestHex, std::string_view tcpSpkiPin);
// A missing service boot binding is a local refusal, never an API request
// with an empty boot-id. The returned cause is retained for repair guidance.
[[nodiscard]] agent::LocalAgentError configuredProfileBootContextError(
    const agent::LocalAgentCapabilities& capabilities) noexcept;

// Only a confirmed clean disconnected snapshot may select direct Client API
// transport. A historical operation failure is not an IPC or cleanup failure.
[[nodiscard]] bool isConfirmedDisconnectedApiState(
    const agent::LocalAgentSessionResult& status) noexcept;

struct ConfiguredClientApiRoute {
    bool available{false};
    bool required{true};
    std::optional<agent::LocalAgentTunnelRoute> route;
};

// Captures one fresh immutable route decision for the entire API operation.
// Control-plane availability is independent of agent health. Only a known
// connected session with an exact valid tuple requires the tunnel. Once that
// tuple is captured, a disappearing tunnel never downgrades the operation.
[[nodiscard]] ConfiguredClientApiRoute captureClientApiTunnelRoute(
    agent::ILocalAgentClient& agentClient) noexcept;

struct ConfiguredClientApiDoorPosition {
    bool signedPolicy{false};
    std::size_t index{0U};
};
[[nodiscard]] std::optional<ConfiguredClientApiDoorPosition> nextConfiguredClientApiDoor(
    ConfiguredClientApiDoorPosition current, std::size_t signedDoors, std::size_t keyDoors) noexcept;

// An individually unsupported/unadoptable signed door is not the end of the
// list. Walk each remaining candidate at most once and never retry the old
// origin merely because adoption failed.
template <typename Adopt>
[[nodiscard]] bool advanceConfiguredClientApiDoor(ConfiguredClientApiDoorPosition current,
    const std::size_t signedDoors, const std::size_t keyDoors, Adopt&& adopt)
{
    if (current.signedPolicy) {
        if (current.index >= signedDoors) return false;
        // A prior successful selection may be in the middle of the signed
        // list. Wrap within that list before considering bootstrap hints.
        for (std::size_t offset = 1U; offset < signedDoors; ++offset) {
            if (std::invoke(adopt, ConfiguredClientApiDoorPosition{true, (current.index + offset) % signedDoors}))
                return true;
        }
        for (std::size_t index = 0U; index < keyDoors; ++index) {
            if (std::invoke(adopt, ConfiguredClientApiDoorPosition{false, index})) return true;
        }
        return false;
    }
    const auto count = signedDoors + keyDoors;
    for (std::size_t attempt = 1U; attempt < count; ++attempt) {
        const auto next = nextConfiguredClientApiDoor(current, signedDoors, keyDoors);
        if (!next) return false;
        current = *next;
        if (std::invoke(adopt, current)) return true;
    }
    return false;
}

// Every door authenticates independently. The transport reports TLS refusal
// for a mutation only when it can rule out delivery. Read-only operations can
// also rotate after an ambiguous timeout or an authenticated infrastructure error.
[[nodiscard]] constexpr bool configuredClientApiDoorRetryAllowed(
    const client::ClientApiError error, const bool replaySafeRead) noexcept
{
    return error == client::ClientApiError::TransportFailure ||
        error == client::ClientApiError::TlsIntercepted ||
        (replaySafeRead && (error == client::ClientApiError::RequestTimeout ||
            error == client::ClientApiError::ServerUnavailable));
}

// Retry once per configured door, without changing
// the immutable tunnel requirement captured for this operation. Each selected
// door retains its own TLS trust; authenticated refusals are never retried as
// another operator's answer. Pending completion retains its original challenge
// and idempotency key; only known pre-delivery transport failures may rotate.
template <typename Request, typename TransportFailed, typename NextDoor>
[[nodiscard]] auto retryConfiguredClientApiDoors(const std::size_t maximumAttempts,
    Request&& request, TransportFailed&& transportFailed, NextDoor&& nextDoor)
{
    auto result = std::invoke(request);
    for (std::size_t attempt = 1U; attempt < maximumAttempts && std::invoke(transportFailed, result); ++attempt) {
        if (!std::invoke(nextDoor)) break;
        result = std::invoke(request);
    }
    return result;
}

// One attempt never replays a session renewal that a door may have handled.
// The next attempt repeats the same journaled operation through another door:
// one that answers reads but not renewals must not hold the profile for ever.
template <typename NextDoor, typename Request>
[[nodiscard]] auto renewSessionThroughNextDoor(bool& doorFailed, NextDoor&& nextDoor, Request&& request)
{
    if (std::exchange(doorFailed, false)) std::invoke(nextDoor);
    auto session = std::invoke(request);
    doorFailed = session.apiError == client::ClientApiError::ServerUnavailable ||
        session.apiError == client::ClientApiError::RequestTimeout;
    return session;
}

// Public routing hints only; the access-key secret is never persisted here.
// The selected key door is retained across a pending enrollment retry. TLS
// authentication remains mandatory even when these hints came from disk.
struct ConfiguredClientBootstrapOrigins {
    std::vector<std::string> origins;
    std::size_t selectedIndex{0U};
};
[[nodiscard]] bool validClientBootstrapOrigins(
    const ConfiguredClientBootstrapOrigins& origins) noexcept;
// A protected pending journal is sufficient routing recovery authority; an
// auxiliary bootstrap cache is not required. TLS trust still comes from the
// configured transport, and this validates a canonical HTTPS origin only.
[[nodiscard]] bool validPendingClientApiOrigin(std::string_view origin) noexcept;
[[nodiscard]] ConfiguredClientBootstrapOrigins pendingEnrollmentBootstrapOrigins(
    const client::PendingEnrollmentLoad& pending, ConfiguredClientBootstrapOrigins cached);
[[nodiscard]] ConfiguredClientBootstrapOrigins loadClientBootstrapOrigins(
    const std::filesystem::path& rootDirectory);
[[nodiscard]] bool saveClientBootstrapOrigins(
    const std::filesystem::path& rootDirectory,
    const ConfiguredClientBootstrapOrigins& origins,
    std::function<bool(const std::function<void()>&)> storageMutationAdmission = {});

// Address-only recovery may reuse an existing activated identity only when
// the secure store's identity still belongs to this exact running agent.
[[nodiscard]] bool clientApiDiscoveryCredentialsCompatible(
    const client::EnrolledDeviceCredentials& credentials,
    const agent::AgentEncryptionIdentity& currentAgent) noexcept;
[[nodiscard]] bool clientApiDiscoveryOperationCompatible(
    const client::ClientControlOperationRecord& operation,
    const client::EnrolledDeviceCredentials& credentials) noexcept;

// Explicit new-key consent may isolate unusable old stores in a retained
// encrypted account slot. This is never profile or credential authority and
// never retires a compatible, identifiable pending enrollment.
[[nodiscard]] bool localEnrollmentRequiresFreshAccount(
    const client::DeviceCredentialLoad& credentials,
    const client::PendingEnrollmentLoad& pending,
    const client::ClientControlOperationLoad& control,
    const std::optional<agent::AgentEncryptionIdentity>& currentAgent,
    bool requireAgentEncryptionIdentity) noexcept;

// Platform compositions own the secure storage and local-agent choices. This
// portable layer owns the Client API, signed-manifest, catalog, and enrolment
// orchestration that must behave identically on every supported platform.
struct ConfiguredClientLifecycleDependencies {
    std::filesystem::path rootDirectory;
    std::string accountScope; // Empty denotes the original credential slot.
    std::unique_ptr<agent::ILocalAgentClient> agentClient;
    bool requireAgentEncryptionIdentity{false};
    std::unique_ptr<client::IDeviceCredentialStore> credentialStore;
    std::unique_ptr<client::IPendingEnrollmentStore> pendingEnrollmentStore;
    // Optional protected platform capability; absence never falls back to
    // plaintext pairing records or another account's storage.
    std::unique_ptr<client::IPendingPairingStore> pendingPairingStore;
    std::unique_ptr<client::IClientControlOperationJournal>
        controlOperationJournal;
    std::shared_ptr<profile::IManifestVersionStore>
        profileVersionStore;
    std::shared_ptr<profile::IManifestVersionReset>
        profileVersionReset;
    std::shared_ptr<profile::IManifestVersionStore>
        catalogVersionStore;
    std::shared_ptr<profile::IManifestVersionStore>
        policyVersionStore;
    std::unique_ptr<client::ICatalogRefreshStateStore>
        catalogRefreshStateStore;
    // Composition-owned trust dependency. Production uses the compiled trust
    // roots; isolated integration tests can supply their own signed profiles.
    std::optional<profile::TrustedSigningKeys> profileSigningKeys;
    // Composition-owned trust pin for an isolated bootstrap transport.
    std::optional<std::string> bootstrapApiSpkiPin;
    std::function<bool(const std::function<void()>&)> storageMutationAdmission;
    std::function<bool(const std::function<void()>&)> diagnosticStorageMutationAdmission;

    [[nodiscard]] bool valid() const noexcept;
};

[[nodiscard]] std::unique_ptr<IClientLifecycleRuntime>
makeConfiguredClientLifecycleRuntime(
    ConfiguredClientLifecycleDependencies dependencies);

} // namespace devour::app
