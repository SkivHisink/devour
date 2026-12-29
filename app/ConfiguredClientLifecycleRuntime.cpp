#include "app/ConfiguredClientLifecycleRuntime.h"

#include "app/ApplicationVersion.h"
#include "app/ResponsiveTunnelAgent.h"
#include "app/ClientBootstrapConfiguration.h"
#include "app/ClientLifecycleComposition.h"
#include "app/CachedSubscriptionOnlyRuntime.h"
#include "app/SignedClientMetadataRuntime.h"
#include "app/SignedSubscriptionRuntime.h"
#include "app/SignedClientDevicesRuntime.h"
#include "app/DiagnosticsSubmissionRuntime.h"
#include "app/DiagnosticsAgentBridge.h"

#if defined(__ANDROID__)
#include <android/log.h>
#endif
#include "agent/ProfileValidityLease.h"
#include "client/AccessKey.h"
#include "client/CatalogLifecycle.h"
#include "client/EnrollmentLifecycle.h"
#include "client/PairingLifecycle.h"
#include "client/OfflineProfileRequest.h"
#include "client/ProfileActivation.h"
#include "client/ProfileLifecycle.h"
#include "client/SignedPolicy.h"
#include "client/QtNetworkClientApi.h"
#include "diagnostics/DiagnosticLog.h"
#include "profile/CatalogTrust.h"
#include "profile/ManifestCache.h"
#include "profile/ManifestTrust.h"
#include "profile/ManifestParser.h"
#include "profile/OpenSslCrypto.h"
#include "profile/SigningTrustConfiguration.h"
#include "profile/StorageSupport.h"

#include <QByteArray>
#include <QCoreApplication>
#include <QFile>
#include <QHostAddress>
#include <QSaveFile>
#include <QUrl>

#ifdef _WIN32
#include "agent/windows/WindowsPrivateReceipt.h"
#endif

#include <algorithm>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <optional>
#include <limits>
#include <span>
#include <stdexcept>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace devour::app {

client::ClientApiResult<client::LocalNetworks> ConfiguredLocalNetworksRoster::execute(
    const client::LocalNetworkCommand& command, const Request& request)
{
    if (audience_ != command.audience) {
        audience_ = command.audience;
        complete_.reset();
        refreshRequired_ = false;
    }
    auto result = request(command);
    if (result.succeeded() && command.action != client::LocalNetworkAction::Refresh) {
        // POST has already succeeded. Its partial value must never become the
        // list or route authority, even if the following GET cannot complete.
        refreshRequired_ = true;
        auto transientInvite = std::move(result.value->invite);
        result = request({.audience = command.audience});
        if (result.succeeded() && !result.value->available)
            result = {.error = client::ClientApiError::CapabilityUnavailable};
        if (result.succeeded()) result.value->invite = std::move(transientInvite);
    }
    if (result.succeeded()) {
        result.value->refreshRequired = false;
        complete_ = *result.value;
        complete_->invite.clear();
        refreshRequired_ = false;
        return result;
    }
    if (refreshRequired_) {
        // A value alongside an error is stale display data, never a successful
        // roster. Preserve the read's actual cause and bounded retry metadata.
        result.value = complete_.value_or(client::LocalNetworks{.available = true});
        result.value->invite.clear();
        result.value->refreshRequired = true;
    }
    return result;
}

agent::LocalAgentError configuredProfileBootContextError(
    const agent::LocalAgentCapabilities& capabilities) noexcept
{
    using Error = agent::LocalAgentError;
    if (!capabilities.available) return capabilities.admissionError == Error::None
        ? Error::Unavailable : capabilities.admissionError;
    if (capabilities.protocolVersion != agent::LocalAgentProtocolVersion ||
        !capabilities.profileBootId || !capabilities.profileBootElapsedMilliseconds ||
        !agent::isValidProfileBootSessionId(*capabilities.profileBootId))
        return Error::ProtocolVersionMismatch;
    return Error::None;
}

std::string configuredClientApiSpkiPin(const std::string_view digestHex)
{
    if (digestHex.empty()) return {};
    if (digestHex.size() != 64U || !std::ranges::all_of(digestHex, [](const char value) {
            return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f');
        })) throw std::invalid_argument("invalid compiled Client API SPKI digest hex");
    const auto encoded = QByteArray(digestHex.data(), static_cast<qsizetype>(digestHex.size()));
    return "sha256/" + QByteArray::fromHex(encoded).toBase64().toStdString();
}

std::optional<agent::OperatorEgressProbe> configuredOperatorEgressProbe(
    const std::string_view origin, const std::string_view leafDigestHex, const std::string_view tcpSpkiPin)
{
    agent::OperatorEgressProbe probe{.origin = std::string(origin)};
    if (!tcpSpkiPin.empty()) {
        if (!tcpSpkiPin.starts_with("sha256/")) return {};
        const auto encoded = QByteArray(tcpSpkiPin.data() + 7U, static_cast<qsizetype>(tcpSpkiPin.size() - 7U));
        const auto digest = QByteArray::fromBase64(encoded, QByteArray::AbortOnBase64DecodingErrors);
        if (digest.size() != 32 || digest.toBase64() != encoded) return {};
        probe.spkiSha256 = digest.toHex().toStdString();
    } else {
        probe.leafSha256 = leafDigestHex;
    }
    return agent::isValidOperatorEgressProbe(probe) ? std::optional(std::move(probe)) : std::nullopt;
}

bool isConfirmedDisconnectedApiState(
    const agent::LocalAgentSessionResult& status) noexcept
{
    using agent::LocalAgentSessionError;
    if (status.error != agent::LocalAgentError::None ||
        status.state != agent::LocalAgentConnectionState::Disconnected || status.selection) {
        return false;
    }
    const bool profileTimeError = status.sessionError == LocalAgentSessionError::ProfileNotYetValid ||
        status.sessionError == LocalAgentSessionError::ProfileExpired ||
        status.sessionError == LocalAgentSessionError::ClockUntrusted;
    if (!status.adapterErrorCode.empty() &&
        !(profileTimeError && status.adapterErrorCode == "linux_profile_validity")) {
        return false;
    }
    switch (status.sessionError) {
    case LocalAgentSessionError::None:
    case LocalAgentSessionError::RecoveryFailure:
    case LocalAgentSessionError::HealthUnavailable:
    case LocalAgentSessionError::ConnectDeadlineExceeded:
    case LocalAgentSessionError::ProfileNotYetValid:
    case LocalAgentSessionError::ProfileExpired:
    case LocalAgentSessionError::ClockUntrusted:
        return true;
    default:
        return false;
    }
}

ConfiguredClientApiRoute captureClientApiTunnelRoute(
    agent::ILocalAgentClient& agentClient) noexcept
{
    // No speculative SessionStatus/GetTunnelRoute while the first native
    // authentication/RX proof is pending. Required+unavailable prevents an
    // optional API operation from falling back to the direct network.
    if (primaryProofHasPriority()) return {};
    const diagnostics::RequestPurposeScope purpose(1U);
    const auto direct = [](const agent::LocalAgentSessionResult& status) {
        using diagnostics::Field;
        diagnostics::record(diagnostics::Event::TunnelRouteSelected, {
            {Field::Operation, 0U}, // Before a Client API request exists.
            {Field::RouteRequired, 0U}, {Field::RouteAvailable, 1U},
            {Field::Success, 1U}, {Field::AgentError, static_cast<std::uint64_t>(status.error)},
            {Field::Error, static_cast<std::uint64_t>(status.sessionError)},
            {Field::ConnectionState, static_cast<std::uint64_t>(status.state)},
        });
        return ConfiguredClientApiRoute{.available = true, .required = false};
    };
    try {
        const auto status = agentClient.sessionStatus();
        if (primaryProofHasPriority()) return {};
        if (isConfirmedDisconnectedApiState(status)) {
            return {.available = true, .required = false};
        }
        if (!status.succeeded() || !status.adapterErrorCode.empty() ||
            status.state != agent::LocalAgentConnectionState::Connected || !status.selection) {
            return direct(status);
        }
        auto route = agentClient.tunnelRoute();
        if (primaryProofHasPriority()) return {};
        if (!route.succeeded() || route.route->selection != *status.selection ||
            !agent::isValidLocalAgentTunnelRoute(*route.route)) {
            return direct(status);
        }
        return {.available = true, .required = true, .route = std::move(route.route)};
    } catch (...) {
        return direct({.error = agent::LocalAgentError::Unavailable});
    }
}

std::optional<ConfiguredClientApiDoorPosition> nextConfiguredClientApiDoor(
    const ConfiguredClientApiDoorPosition current, const std::size_t signedDoors, const std::size_t keyDoors) noexcept
{
    if (current.signedPolicy) {
        if (current.index >= signedDoors) return {};
        if (current.index + 1U < signedDoors) return ConfiguredClientApiDoorPosition{true, current.index + 1U};
        if (keyDoors != 0U) return ConfiguredClientApiDoorPosition{false, 0U};
        return ConfiguredClientApiDoorPosition{true, 0U};
    }
    if (current.index >= keyDoors) return {};
    if (current.index + 1U < keyDoors) return ConfiguredClientApiDoorPosition{false, current.index + 1U};
    if (signedDoors != 0U) return ConfiguredClientApiDoorPosition{true, 0U};
    return ConfiguredClientApiDoorPosition{false, 0U};
}

bool validPendingClientApiOrigin(const std::string_view origin) noexcept
{
    try {
        if (!origin.starts_with("https://") || origin.size() > 1024U ||
            origin.find_first_of("/?#@\\", 8U) != std::string_view::npos ||
            !std::ranges::all_of(origin, [](const unsigned char c) { return c >= 0x21U && c <= 0x7eU; })) return false;
        const auto url = QUrl::fromEncoded(QByteArray(origin.data(), static_cast<qsizetype>(origin.size())), QUrl::StrictMode);
        return url.isValid() && url.scheme() == QStringLiteral("https") && !url.host().isEmpty() &&
            url.userInfo().isEmpty() && url.path().isEmpty() && !url.hasQuery() && !url.hasFragment() &&
            (url.port(-1) == -1 || (url.port() > 0 && url.port() <= 65535)) &&
            url.toEncoded().toStdString() == origin;
    } catch (...) { return false; }
}

ConfiguredClientBootstrapOrigins pendingEnrollmentBootstrapOrigins(
    const client::PendingEnrollmentLoad& pending, ConfiguredClientBootstrapOrigins cached)
{
    if (pending.loaded() && validPendingClientApiOrigin(pending.pending->apiOrigin)) {
        const auto found = std::ranges::find(cached.origins, pending.pending->apiOrigin);
        if (found != cached.origins.end()) cached.selectedIndex = static_cast<std::size_t>(found - cached.origins.begin());
        else cached = {.origins = {pending.pending->apiOrigin}};
    }
    return cached;
}

bool validClientBootstrapOrigins(
    const ConfiguredClientBootstrapOrigins& origins) noexcept
{
    try {
        if (origins.origins.empty() || origins.origins.size() > 2U ||
            origins.selectedIndex >= origins.origins.size()) return false;
        for (const auto& text : origins.origins) {
            if (text.size() > 64U || text.find('\0') != std::string::npos) return false;
            const auto url = QUrl::fromEncoded(QByteArray::fromStdString(text), QUrl::StrictMode);
            const QHostAddress address(url.host());
            if (!url.isValid() || url.scheme() != QStringLiteral("https") ||
                address.protocol() != QAbstractSocket::IPv4Protocol ||
                address.toString() != url.host() || address.toIPv4Address() == 0U ||
                address.toIPv4Address() == 0xffffffffU || url.port() < 1 || url.port() > 65535 ||
                text != "https://" + url.host().toStdString() + ":" + std::to_string(url.port())) {
                return false;
            }
        }
        return origins.origins.size() != 2U || origins.origins[0] != origins.origins[1];
    } catch (...) {
        return false;
    }
}

ConfiguredClientBootstrapOrigins loadClientBootstrapOrigins(
    const std::filesystem::path& rootDirectory)
{
    const auto path = rootDirectory / "api-bootstrap" / "origins-v2";
#ifdef _WIN32
    const auto admission = agent::admitWindowsStateStoragePath(path);
    if (admission.route != agent::WindowsStateStorageRoute::CurrentUser) return {};
#endif
    const auto stored = profile::storage::readFileBounded(path, 256U);
    if (!stored.loaded()) return {};
    const std::string document(stored.bytes.begin(), stored.bytes.end());
    constexpr std::string_view prefix = "devour-key-bootstrap-v2\n";
    if (!document.starts_with(prefix) || document.empty() || document.back() != '\n') return {};
    const auto selectionEnd = document.find('\n', prefix.size());
    if (selectionEnd == std::string::npos) return {};
    ConfiguredClientBootstrapOrigins origins;
    const auto* begin = document.data() + prefix.size();
    const auto* end = document.data() + selectionEnd;
    const auto parsed = std::from_chars(begin, end, origins.selectedIndex);
    if (parsed.ec != std::errc{} || parsed.ptr != end || end - begin != 1) return {};
    for (auto offset = selectionEnd + 1U; offset < document.size();) {
        const auto next = document.find('\n', offset);
        if (next == std::string::npos || origins.origins.size() == 2U) return {};
        origins.origins.push_back(document.substr(offset, next - offset));
        offset = next + 1U;
    }
    return validClientBootstrapOrigins(origins) ? origins : ConfiguredClientBootstrapOrigins{};
}

bool saveClientBootstrapOrigins(
    const std::filesystem::path& rootDirectory,
    const ConfiguredClientBootstrapOrigins& origins,
    std::function<bool(const std::function<void()>&)> admission)
{
    const auto mutation=[&] {
    if (!validClientBootstrapOrigins(origins)) return false;
    const auto directory = rootDirectory / "api-bootstrap";
    if (profile::storage::ensurePrivateDirectory(directory) !=
        profile::storage::PrivateDirectoryError::None) return false;
    std::string document = "devour-key-bootstrap-v2\n" + std::to_string(origins.selectedIndex) + "\n";
    for (const auto& origin : origins.origins) document += origin + "\n";
    return profile::storage::atomicWriteFile(directory / "origins-v2",
        std::span(reinterpret_cast<const std::uint8_t*>(document.data()), document.size())) ==
        profile::storage::AtomicWriteError::None;
    };
    if(!admission)return mutation();
    bool saved=false,executed=false;
    const bool allowed=admission([&]{if(!executed){executed=true;saved=mutation();}});
    return allowed && executed && saved;
}

bool clientApiDiscoveryCredentialsCompatible(
    const client::EnrolledDeviceCredentials& saved,
    const agent::AgentEncryptionIdentity& currentAgent) noexcept
{
    return profile::storage::isCanonicalUuid(saved.deviceId) &&
        profile::storage::isCanonicalUuid(saved.profileId) &&
        client::isValidDeviceIdentityMaterial(saved.identity) &&
        saved.identity.encryptionKeyOwner == client::DeviceEncryptionKeyOwner::LocalAgent &&
        saved.identity.encryptionKeyId == currentAgent.keyId &&
        saved.identity.encryptionPublicKey == currentAgent.publicKey;
}

bool clientApiDiscoveryOperationCompatible(
    const client::ClientControlOperationRecord& operation,
    const client::EnrolledDeviceCredentials& saved) noexcept
{
    // Exactly the normal lifecycle's journal binding; discovery grants only
    // a route, never permission to discard, replace or retarget an operation.
    return client::isValidClientControlOperationRecord(operation) &&
        operation.deviceId == saved.deviceId && operation.profileId == saved.profileId &&
        operation.refreshFamilyId == saved.refreshFamilyId &&
        operation.signingPublicKey == saved.identity.signingPublicKey &&
        operation.encryptionKeyId == saved.identity.encryptionKeyId;
}

bool localEnrollmentRequiresFreshAccount(
    const client::DeviceCredentialLoad& credentials,
    const client::PendingEnrollmentLoad& pending,
    const client::ClientControlOperationLoad& control,
    const std::optional<agent::AgentEncryptionIdentity>& currentAgent,
    const bool requireAgentEncryptionIdentity) noexcept
{
    // A missing service key is a service problem, never a reason to spend
    // another device identity. Runtime composition separately reports it.
    if (requireAgentEncryptionIdentity &&
        (!currentAgent || !agent::isValidAgentEncryptionIdentity(*currentAgent))) return false;
    // Isolate unreadable bytes, rather than treating them as authority to
    // reset/delete an old server operation. Ordinary I/O and service failures
    // remain retryable; they are not evidence of an obsolete identity.
    if (credentials.error == client::DeviceCredentialStoreError::InvalidRecord ||
        credentials.error == client::DeviceCredentialStoreError::UnprotectFailure ||
        pending.error == client::PendingEnrollmentStoreError::InvalidRecord ||
        pending.error == client::PendingEnrollmentStoreError::UnprotectFailure ||
        control.error == client::ClientControlOperationJournalError::InvalidRecord ||
        control.error == client::ClientControlOperationJournalError::UnprotectFailure) return true;

    const auto compatible = [&](const client::DeviceIdentityMaterial& identity) {
        return client::isValidDeviceIdentityMaterial(identity) &&
            (!requireAgentEncryptionIdentity ||
                (currentAgent && agent::isValidAgentEncryptionIdentity(*currentAgent) &&
                 identity.encryptionKeyOwner == client::DeviceEncryptionKeyOwner::LocalAgent &&
                 identity.encryptionKeyId == currentAgent->keyId &&
                 identity.encryptionPublicKey == currentAgent->publicKey));
    };
    const bool activePending = pending.loaded() &&
        pending.pending->retryUntilUnixSeconds != client::AbandonedEnrollmentRetryUntilUnixSeconds &&
        pending.pending->retryUntilUnixSeconds != client::RevokedEnrollmentRetryUntilUnixSeconds;
    if (activePending) {
        if (!compatible(pending.pending->identity)) return true;
        // Older records do not identify the supplied access key. In the real
        // prior-version shape they also conflict with the committed identity:
        // replay cannot adopt credentials, while every new key repeats that
        // same local rejection. Keep both encrypted records in the old slot.
        if (pending.pending->accessKeyId.empty() && credentials.loaded()) {
            const auto& saved = credentials.credentials->identity;
            const auto& attempted = pending.pending->identity;
            if (saved.signingPublicKey != attempted.signingPublicKey ||
                saved.encryptionPublicKey != attempted.encryptionPublicKey ||
                saved.encryptionKeyId != attempted.encryptionKeyId) return true;
        }
        // In particular, a compatible known same-key pending completion must
        // retain its challenge, identity and idempotency across retries.
        return false;
    }
    return credentials.loaded() && !compatible(credentials.credentials->identity);
}

namespace {

[[nodiscard]] std::filesystem::path configuredUdpHelperPath()
{
    if (!bootstrap::ClientApiUdpOnly) return {};
    const auto relative = std::filesystem::path(bootstrap::ClientApiUdpHelperRelativePath);
    if (relative.empty() || relative.is_absolute() || relative.has_root_path() ||
        bootstrap::ClientApiUdpHelperRelativePath.find('\0') != std::string_view::npos) {
        throw std::invalid_argument("invalid configured Client API helper path");
    }
    for (const auto& component : relative) {
        if (component == "." || component == "..") {
            throw std::invalid_argument("invalid configured Client API helper path");
        }
    }
    // Never resolve a helper through cwd, PATH, an access key, or a response.
    const auto appDirectory = QCoreApplication::applicationDirPath();
    if (appDirectory.isEmpty()) throw std::invalid_argument("Client API application directory unavailable");
#ifdef _WIN32
    const auto root = std::filesystem::path(appDirectory.toStdWString());
#else
    const auto root = std::filesystem::path(appDirectory.toStdString());
#endif
    if (!root.is_absolute()) throw std::invalid_argument("invalid Client API application directory");
    return root / relative;
}

class ScopedApiTunnelRoute final {
public:
    explicit ScopedApiTunnelRoute(client::QtNetworkClientApi& api, const bool enabled = true)
        : api_(api), enabled_(enabled) {}
    ~ScopedApiTunnelRoute()
    {
        if (enabled_) {
            try { (void)api_.setTunnelRoute(false); } catch (...) { }
        }
    }
    ScopedApiTunnelRoute(const ScopedApiTunnelRoute&) = delete;
    ScopedApiTunnelRoute& operator=(const ScopedApiTunnelRoute&) = delete;
private:
    client::QtNetworkClientApi& api_;
    bool enabled_;
};

[[nodiscard]] profile::ManifestTrustPolicy manifestPolicy(
    std::unordered_set<std::string> supportedProtocols)
{
    return {
        .maxDocumentBytes = 5U * 1024U * 1024U,
        .maxJsonDepth = 8,
        .maxForwardClockSkew = std::chrono::seconds(300),
        .maxValidity = std::chrono::hours(48),
        .currentClientVersion = {
            .major = version::Major,
            .minor = version::Minor,
            .patch = version::Patch,
        },
        .supportedProtocols = std::move(supportedProtocols),
        .supportedSchemas = {1U, 2U},
    };
}

[[nodiscard]] profile::CatalogTrustPolicy catalogPolicy(
    std::unordered_set<std::string> supportedProtocols)
{
    return {
        .maxDocumentBytes = 64U * 1024U,
        .maxJsonDepth = 4,
        .maxForwardClockSkew = std::chrono::seconds(300),
        .maxValidity = std::chrono::hours(1),
        .stateId = std::string(bootstrap::CatalogStateId),
        .currentClientVersion = {
            .major = version::Major,
            .minor = version::Minor,
            .patch = version::Patch,
        },
        .supportedProtocols = std::move(supportedProtocols),
    };
}

[[nodiscard]] profile::TrustedSigningKeys trustedSigningKeys()
{
    return profile::trustedSigningKeysFromConfiguration(
        bootstrap::ManifestSigningKeyId, bootstrap::ManifestSigningPublicKeyHex,
        bootstrap::ManifestNextSigningKeyId, bootstrap::ManifestNextSigningPublicKeyHex);
}

[[nodiscard]] agent::LocalAgentCapabilities loadAgentCapabilities(
    agent::ILocalAgentClient& agentClient)
{
    auto capabilities = agentClient.capabilities();
    if (!capabilities.available) return capabilities;
    if (capabilities.protocolVersion !=
            agent::LocalAgentProtocolVersion ||
        capabilities.maximumRequestBytes == 0U ||
        capabilities.maximumRequestBytes >
            agent::MaximumAgentRequestBytes) {
        return {.admissionError = agent::LocalAgentError::ProtocolVersionMismatch};
    }
    return capabilities;
}

// Every managed protocol, the catalog policy and profile staging depend on the
// privileged service. Fail composition with a specific, retryable cause.
[[nodiscard]] const agent::LocalAgentCapabilities& requireAvailableAgent(
    const agent::LocalAgentCapabilities& capabilities)
{
    if (!capabilities.available) {
        throw LocalVpnServiceUnavailable(capabilities.admissionError == agent::LocalAgentError::None
            ? agent::LocalAgentError::Unavailable : capabilities.admissionError);
    }
    return capabilities;
}

[[nodiscard]] std::optional<agent::AgentEncryptionIdentity>
loadAgentEncryptionIdentity(
    agent::ILocalAgentClient& agentClient,
    const agent::LocalAgentCapabilities& capabilities)
{
    if (!capabilities.available) {
        return std::nullopt;
    }
    auto identity = agentClient.encryptionIdentity();
    if (!identity.succeeded() ||
        !agent::isValidAgentEncryptionIdentity(*identity.identity)) {
        return std::nullopt;
    }
    return std::move(identity.identity);
}

[[nodiscard]] std::unordered_set<std::string> supportedProtocols(
    const agent::LocalAgentCapabilities& capabilities)
{
    return std::unordered_set<std::string>(
        capabilities.supportedProtocols.begin(),
        capabilities.supportedProtocols.end());
}

[[nodiscard]] ClientLifecycleSnapshot snapshotFrom(
    client::EnrollmentLifecycleResult result,
    client::ProfileActivationBridge& activation,
    client::ProfileActivationRenewalState& renewal,
    const agent::LocalAgentCapabilities& capabilities,
    const std::chrono::steady_clock::time_point capabilitiesCapturedAt)
{
    ClientLifecycleSnapshot snapshot{
        .state = result.state,
        .error = result.error,
        .apiError = result.apiError,
        .credentialStoreError = result.credentialStoreError,
        .pendingEnrollmentStoreError =
            result.pendingEnrollmentStoreError,
        .controlOperationJournalError = result.controlOperationJournalError,
        .profileError = result.profileError,
        .identityReactivationRequired = result.identityReactivationRequired,
    };
    snapshot.pendingDeactivation = result.pendingDeactivation;
    snapshot.retryAfter = result.retryAfter;
    if (!result.succeeded() || !result.manifest.has_value()) {
        return snapshot;
    }

    agent::LocalAgentVpnProfileBinding connectionProfile{
        .profileId = result.manifest->profileId,
        .deviceId = result.manifest->deviceId,
        .manifestVersion = result.manifest->version,
    };
    std::vector<failover::Candidate> connectionCandidates;
    std::map<std::string, EntryDisplayLabel> connectionEntryLabels;
    connectionCandidates.reserve(result.manifest->candidates.size());
    for (const auto& candidate : result.manifest->candidates) {
        connectionCandidates.push_back({
            .id = candidate.id,
            .entryCode = candidate.entryCode,
            .protocol = candidate.protocol,
            .priority = static_cast<int>(candidate.priority),
            .faultDomain = candidate.faultDomain,
        });
        if (!candidate.displayName.empty() || !candidate.city.empty() || !candidate.description.empty() ||
            !candidate.countryCode.empty() || !candidate.pingHost.empty()) {
            auto [label, inserted] = connectionEntryLabels.try_emplace(
                candidate.entryCode,
                EntryDisplayLabel{
                    .displayName = candidate.displayName,
                    .city = candidate.city,
                    .description = candidate.description,
                    .countryCode = candidate.countryCode,
                    .pingHost = candidate.pingHost,
                });
            if (!inserted) {
                if (label->second.description.empty()) label->second.description = candidate.description;
                if (label->second.countryCode.empty()) label->second.countryCode = candidate.countryCode;
                if (label->second.pingHost.empty()) label->second.pingHost = candidate.pingHost;
            }
        }
    }
    const failover::FailoverPolicy connectionPolicy =
        connectionPolicyFromManifest(result.manifest->failover);
    std::string connectionExitRegion = result.manifest->exitPolicy.region;
    const auto profileRefreshAfter = result.manifest->validityV2
        ? result.manifest->validityV2->refreshAfter
        : result.manifest->issuedAt +
            (result.manifest->expiresAt - result.manifest->issuedAt) / 2;
    const auto activationResult = activation.stage(
        std::move(*result.manifest), capabilities, capabilitiesCapturedAt);
    if (activationResult.activated() && !activationResult.effectiveStagedCandidateIds.empty()) {
        const std::unordered_set<std::string> stagedIds(
            activationResult.effectiveStagedCandidateIds.begin(), activationResult.effectiveStagedCandidateIds.end());
        std::erase_if(connectionCandidates, [&](const auto& candidate) {
            return !stagedIds.contains(candidate.id);
        });
        std::erase_if(connectionEntryLabels, [&](const auto& label) {
            return std::ranges::none_of(connectionCandidates, [&](const auto& candidate) {
                return candidate.entryCode == label.first;
            });
        });
    }
    renewal.observe(connectionProfile.manifestVersion, activationResult);
    snapshot.activationError = activationResult.error;
    snapshot.agentError = activationResult.agentError;
    snapshot.profileReady = activationResult.activated();
#if defined(__ANDROID__)
    snapshot.profileReady = snapshot.profileReady && !connectionCandidates.empty();
#endif
    if (!snapshot.profileReady) {
        snapshot.cachedConnection = CachedConnectionPresentation{
            .candidates = connectionCandidates,
            .exitRegion = connectionExitRegion,
            .entryLabels = connectionEntryLabels};
    }
    if (snapshot.profileReady) {
        snapshot.profileRefreshAfter = profileRefreshAfter;
    }
    if (snapshot.profileReady &&
        capabilities.sessionCommandsAvailable &&
        capabilities.healthCommandAvailable) {
        snapshot.connectionProfile = std::move(connectionProfile);
        snapshot.connectionCandidates = std::move(connectionCandidates);
        snapshot.connectionPolicy = connectionPolicy;
        snapshot.connectionExitRegion = std::move(connectionExitRegion);
        snapshot.connectionEntryLabels = std::move(connectionEntryLabels);
    }
    return snapshot;
}

[[nodiscard]] CatalogRefreshSnapshot catalogSnapshotFrom(
    client::CatalogLifecycleResult result,
    const bool startupCache = false)
{
    CatalogRefreshSnapshot snapshot{
        .error = result.error,
        .apiError = result.apiError,
        .trustError = result.trustError,
        .cacheError = result.cacheError,
        .source = result.source,
        .ready = result.accepted(),
        .startupCache = startupCache,
        .retryAfter = result.retryAfter,
    };
    if (result.accepted()) {
        snapshot.protocols = std::move(result.catalog->protocols);
        snapshot.expiresAt = result.catalog->expiresAt;
    }
    return snapshot;
}

[[nodiscard]] client::ClientApiTrustMode configuredApiTrustMode()
{
    if (bootstrap::ClientApiTlsTrustMode == "ca") return client::ClientApiTrustMode::CertificateAuthority;
    if (bootstrap::ClientApiTlsTrustMode == "spki-sha256") return client::ClientApiTrustMode::SpkiSha256;
    if (bootstrap::ClientApiTlsTrustMode == "leaf-sha256") return client::ClientApiTrustMode::LeafSha256;
    throw std::invalid_argument("invalid compiled Client API trust mode");
}

class ConfiguredClientLifecycleRuntime final
    : public IClientLifecycleRuntime {
    template <typename Request, typename Error>
    [[nodiscard]] auto withApiDoorFallback(Request&& request, Error&& error,
        const bool replaySafeRead = false)
    {
        ScopedOperationDeadline operation(api_, operationControl_, std::chrono::seconds(30));
        const auto maximum = (std::max)(std::size_t{1U}, bootstrapOrigins_.origins.size() + policyOrigins_.size());
        std::vector<ConfiguredClientApiDoorPosition> visited{
            {.signedPolicy = signedOriginIndex_.has_value(), .index = signedOriginIndex_.value_or(originIndex_)}};
        bool signedTlsRefused = false;
        return retryConfiguredClientApiDoors(maximum, std::forward<Request>(request),
            [this, &error, replaySafeRead, &signedTlsRefused](const auto& result) {
                const auto failure = std::invoke(error, result);
                signedTlsRefused |= signedOriginIndex_.has_value() && failure == client::ClientApiError::TlsIntercepted;
                return configuredClientApiDoorRetryAllowed(failure, replaySafeRead);
            },
            [this, &visited, &signedTlsRefused] { return rotateOrigin(visited, signedTlsRefused); });
    }

    [[nodiscard]] client::EnrollmentLifecycleResult refreshSessionThroughDoors()
    {
        return renewSessionThroughNextDoor(sessionDoorFailed_, [this] {
            std::vector<ConfiguredClientApiDoorPosition> visited{
                {.signedPolicy = signedOriginIndex_.has_value(), .index = signedOriginIndex_.value_or(originIndex_)}};
            (void)rotateOrigin(visited, false);
        }, [this] {
            return withApiDoorFallback([this] { return lifecycle_.refreshSession(); },
                [](const auto& result) { return result.apiError; });
        });
    }

    // Nested refresh/profile/door retries borrow the caller's remaining time;
    // changing doors must never create another full request budget.
    class ScopedOperationDeadline final {
    public:
        ScopedOperationDeadline(client::QtNetworkClientApi& api, client::ClientApiRequestControl& control,
            const std::chrono::seconds maximum)
            : api_(api), control_(control), previous_(control)
        {
            const auto deadline = std::chrono::steady_clock::now() + maximum;
            if (!control_.deadline || deadline < *control_.deadline) control_.deadline = deadline;
            api_.setOperationControl(control_);
        }
        ~ScopedOperationDeadline() { control_ = previous_; api_.setOperationControl(control_); }
    private:
        client::QtNetworkClientApi& api_;
        client::ClientApiRequestControl& control_;
        client::ClientApiRequestControl previous_;
    };


public:
    explicit ConfiguredClientLifecycleRuntime(
        ConfiguredClientLifecycleDependencies dependencies,
        agent::LocalAgentCapabilities agentCapabilities,
        const std::chrono::steady_clock::time_point agentCapabilitiesCapturedAt)
        : dependencies_(std::move(dependencies))
        , bootstrapOrigins_(loadClientBootstrapOrigins(dependencies_.rootDirectory))
        , originIndex_(bootstrapOrigins_.selectedIndex)
        , agentCapabilities_(std::move(agentCapabilities))
        , agentCapabilitiesCapturedAt_(agentCapabilitiesCapturedAt)
        , agentEncryptionIdentity_(
              loadAgentEncryptionIdentity(
                  *dependencies_.agentClient,
                  agentCapabilities_))
        , api_({
              .baseUrl = keyOriginAt(originIndex_),
              .trustedCaPem =
                  std::string(bootstrap::ClientApiTrustedCaPem),
              .appVersion = std::string(version::String),
              .profileBootId = agentCapabilities_.profileBootId.value_or(""),
              .profileBootElapsedMilliseconds =
                  agentCapabilities_.profileBootElapsedMilliseconds,
              .requestDeadline = std::chrono::seconds(15),
              .maximumResponseBytes = 6U * 1024U * 1024U,
              .maximumErrorResponseBytes = 16U * 1024U,
              .transportMode = bootstrap::ClientApiUdpOnly
                  ? client::ClientApiTransportMode::Http3Udp : client::ClientApiTransportMode::HttpsTcp,
              .udpHelperPath = configuredUdpHelperPath(),
              .udpHelperExpectedSha256 = std::string(bootstrap::ClientApiUdpHelperSha256),
              .trustMode = dependencies_.bootstrapApiSpkiPin
                  ? client::ClientApiTrustMode::SpkiSha256 : configuredApiTrustMode(),
              .leafCertificateSha256 = std::string(bootstrap::ClientApiTlsLeafSha256),
              .spkiSha256 = dependencies_.bootstrapApiSpkiPin.value_or(
                  bootstrap::ClientApiTlsTrustMode == "spki-sha256"
                      ? configuredClientApiSpkiPin(bootstrap::ClientApiTlsSpkiSha256) : std::string{}),
              .tcpFallbackSpkiSha256 = configuredClientApiSpkiPin(bootstrap::ClientApiTlsSpkiSha256),
          })
        , manifestCache_(
              dependencies_.rootDirectory / "profiles",
              5U * 1024U * 1024U,dependencies_.storageMutationAdmission)
        , catalogCache_(
              dependencies_.rootDirectory / "catalog",
              64U * 1024U,dependencies_.storageMutationAdmission)
        , policyCache_(dependencies_.rootDirectory / "client-config", 64U * 1024U,dependencies_.storageMutationAdmission)
        , catalogTrust_(
              catalogPolicy(
                  publicCatalogProtocolsFromAgent(
                      requireAvailableAgent(agentCapabilities_))),
              trustedSigningKeys(),
              *dependencies_.catalogVersionStore,
              wallClock_)
        , catalogLifecycle_(
              api_,
              catalogTrust_,
              catalogCache_,
              requestIds_)
        , profileLifecycle_(
              manifestPolicy(supportedProtocols(agentCapabilities_)),
              dependencies_.profileSigningKeys.value_or(trustedSigningKeys()),
              manifestCache_,
              *dependencies_.profileVersionStore,
              *dependencies_.profileVersionReset,
              wallClock_)
        , activation_(*dependencies_.agentClient)
        , lifecycle_(
              {
                  .apiBaseUrl = keyOriginAt(originIndex_),
                  .platform = std::string(bootstrap::TargetPlatform),
                  .appVersion = std::string(version::String),
                  .agentEncryptionIdentity =
                      agentEncryptionIdentity_,
                  .requireAgentEncryptionIdentity =
                      dependencies_.requireAgentEncryptionIdentity,
              },
              api_,
              *dependencies_.credentialStore,
              *dependencies_.pendingEnrollmentStore,
              *dependencies_.controlOperationJournal,
              profileLifecycle_,
              clientClock_,
              requestIds_)
    {
        metadataRuntime_ = std::make_unique<SignedClientMetadataRuntime>(
            SignedClientMetadataConfiguration{
                .cacheDirectory = dependencies_.rootDirectory / "metadata",
                .signingKeys = trustedSigningKeys(),
                .currentClientVersion = currentVersion(),
                .storageMutationAdmission = dependencies_.storageMutationAdmission,
            }, *dependencies_.policyVersionStore, wallClock_,
            [this](const auto resource, const auto etag, const auto locale) {
                if (metadataTransportError_ != client::ClientApiError::None) {
                    return client::ClientApiResult<client::SignedResourceResponse>{.error = metadataTransportError_};
                }
                return lifecycle_.fetchSignedResource(resource, etag, locale);
            });
        subscriptionRuntime_ = std::make_unique<SignedSubscriptionRuntime>(
            SignedSubscriptionConfiguration{
                .cacheDirectory = dependencies_.rootDirectory / "subscription",
                .signingKeys = trustedSigningKeys(),
                .currentClientVersion = currentVersion(),
                .storageMutationAdmission = dependencies_.storageMutationAdmission,
            }, *dependencies_.policyVersionStore, wallClock_,
            [this](const auto etag) {
                if (subscriptionTransportError_ != client::ClientApiError::None) {
                    return client::ClientApiResult<client::SignedResourceResponse>{.error = subscriptionTransportError_};
                }
                return lifecycle_.fetchSignedResource(client::ClientSignedResource::Subscription, etag);
            }, [this] {
                if (subscriptionTransportError_ != client::ClientApiError::None) {
                    return client::ClientApiResult<client::SubscriptionStatus>{.error = subscriptionTransportError_};
                }
                return lifecycle_.fetchSubscription();
            });
        devicesRuntime_=std::make_unique<SignedClientDevicesRuntime>(SignedClientDevicesConfiguration{
            .cacheDirectory=dependencies_.rootDirectory/"devices",
            .signingKeys=trustedSigningKeys(),.currentClientVersion=currentVersion(),
            .accountScope=dependencies_.accountScope,
            .pendingStorage=makeDeviceMutationStorage(dependencies_.rootDirectory/"devices-pending",dependencies_.diagnosticStorageMutationAdmission),
            .pendingProtector=makeCurrentUserRecordProtector(),
            .storageMutationAdmission=dependencies_.storageMutationAdmission},*dependencies_.policyVersionStore,wallClock_,
            [this](const auto etag){
                if(devicesTransportError_!=client::ClientApiError::None)
                    return client::ClientApiResult<client::SignedResourceResponse>{.error=devicesTransportError_};
                return lifecycle_.fetchSignedResource(client::ClientSignedResource::Devices,etag);
            },[this](const auto action,const auto target,const auto body,const auto key){
                if(devicesTransportError_!=client::ClientApiError::None)
                    return client::ClientApiResult<client::SignedResourceResponse>{.error=devicesTransportError_};
                return action==ClientDeviceAction::Rename ? lifecycle_.renameAccountDevice(target,body,key)
                    :lifecycle_.revokeAccountDevice(target,key);
            });
        diagnosticsAgent_ = std::make_unique<DiagnosticsAgentBridge>(*dependencies_.agentClient);
        DiagnosticsSubmissionRuntimeOptions diagnosticOptions;
        diagnosticOptions.identity = [this] {
            DiagnosticsRuntimeIdentity identity;
            identity.scope.accountScope = dependencies_.accountScope;
            const auto loaded = dependencies_.credentialStore->load();
            if (!loaded.loaded() || !profile::storage::isCanonicalUuid(loaded.credentials->deviceId) ||
                !profile::storage::isCanonicalUuid(loaded.credentials->profileId)) return identity;
            identity.scope.audience = loaded.credentials->deviceId;
            identity.enrolled = lifecycle_.state() != client::EnrollmentState::Revoked && lifecycle_.state() != client::EnrollmentState::Unenrolled;
            identity.authenticatedSubmissionAvailable = identity.enrolled && lifecycle_.hasUsableAccessToken() && !policySnapshot().restricted;
            if (!diagnosticCapabilities_) {
                try { diagnosticCapabilities_ = dependencies_.agentClient->diagnosticCapabilities(); }
                catch (...) { diagnosticCapabilities_ = agent::ConnectionDiagnosticCapabilities{}; }
            }
            identity.checkAvailable = diagnosticCapabilities_->available;
            return identity;
        };
        diagnosticOptions.currentProtocol = [this] { return diagnosticProtocol_; };
        diagnosticOptions.currentAttempt = [this](const DiagnosticUiFence& fence) {
            return !diagnosticControl_.stopToken.stop_requested() &&
                fence.accountGeneration == diagnosticFence_.accountGeneration &&
                fence.deviceGeneration == diagnosticFence_.deviceGeneration && fence.routeGeneration == diagnosticFence_.routeGeneration;
        };
        diagnosticOptions.newKey = [this] { return client::DiagnosticsIdempotencyKey::parse(requestIds_.nextUuid()); };
        diagnosticOptions.newOperationId = [this] { return std::optional<std::string>(requestIds_.nextUuid()); };
        diagnosticOptions.nativeStart = [this](const auto generation, const auto deadline, const auto& control) {
            return diagnosticsAgent_->start(generation, deadline, control);
        };
        diagnosticOptions.nativePoll = [this](const auto generation, const auto deadline, const auto& control) {
            return diagnosticsAgent_->poll(generation, deadline, control);
        };
        diagnosticOptions.nativeCancel = [this](const auto generation, const auto& control) { diagnosticsAgent_->cancel(generation, control); };
        diagnosticOptions.submit = [this](const client::PreparedDiagnosticsRequest& request, const client::ClientApiRequestControl& control) {
            if (control.stopToken.stop_requested()) return client::ClientApiResult<client::DiagnosticsSubmitResponse>{.error = client::ClientApiError::Cancelled};
            applyPolicyOrigins(policySnapshot().fresh);
            const ScopedApiTunnelRoute routeScope(api_);
            (void)api_.setTunnelRoute(true);
            const auto captured = dependencies_.agentClient->diagnosticTunnelRoute();
            if (!captured.succeeded() || !agent::isValidLocalAgentTunnelRoute(*captured.route) ||
                !api_.setTunnelRoute(true, captured.route))
                return client::ClientApiResult<client::DiagnosticsSubmitResponse>{.error = client::ClientApiError::TransportFailure};
            auto result = lifecycle_.submitDiagnostics(request.canonicalBody(), request.idempotencyKey().value(), control);
            if (control.stopToken.stop_requested()) return client::ClientApiResult<client::DiagnosticsSubmitResponse>{.error = client::ClientApiError::Cancelled};
            // Reject route replacement before the runtime can verify or advance
            // a receipt floor. This command has no continuation/cleanup side effects.
            const auto after = dependencies_.agentClient->diagnosticTunnelRoute();
            if (!after.succeeded() || *after.route != *captured.route)
                return client::ClientApiResult<client::DiagnosticsSubmitResponse>{.error = client::ClientApiError::Cancelled};
            return result;
        };
        const auto diagnosticPlatform = bootstrap::TargetPlatform == "windows" ? client::DiagnosticPlatform::Windows :
            bootstrap::TargetPlatform == "android" ? client::DiagnosticPlatform::Android :
            bootstrap::TargetPlatform == "ios" ? client::DiagnosticPlatform::Ios :
            bootstrap::TargetPlatform == "macos" ? client::DiagnosticPlatform::Macos :
            bootstrap::TargetPlatform == "linux" ? client::DiagnosticPlatform::Linux : client::DiagnosticPlatform::Unknown;
        diagnosticsRuntime_ = std::make_unique<DiagnosticsSubmissionRuntime>(DiagnosticsSubmissionConfiguration{
            .platform = diagnosticPlatform, .appVersion = currentVersion(), .signingKeys = trustedSigningKeys(),
            .wallClock = std::make_shared<profile::SystemWallClock>(),
        }, std::make_shared<DiagnosticsPendingStore>(DiagnosticsPendingStoreOptions{
            .rootDirectory = dependencies_.rootDirectory / "diagnostics-pending",
            .storageMutationAdmission = dependencies_.diagnosticStorageMutationAdmission,
        }), dependencies_.policyVersionStore, std::move(diagnosticOptions));
#if defined(__ANDROID__)
        __android_log_print(ANDROID_LOG_INFO, "DevourClient",
            "code=100 event=runtime_ready platform=android transport=https-tcp spki=1 agent_identity=%d protocols=%zu",
            agentEncryptionIdentity_.has_value() ? 1 : 0, agentCapabilities_.supportedProtocols.size());
#endif
    }

    [[nodiscard]] bool diagnosticsEnabled() const noexcept override { return true; }
    [[nodiscard]] agent::ProtectionSnapshot protectionStatus() override
    { return dependencies_.agentClient ? dependencies_.agentClient->protectionStatus() : agent::ProtectionSnapshot{}; }
    [[nodiscard]] agent::ProtectionSnapshot mutateProtection(agent::ProtectionOperation operation,
        agent::ProtectionMutation mutation, const std::string& key) override
    {
        if (!dependencies_.agentClient) return {};
        const auto policy = policySnapshot();
        if (policy.restricted && (operation == agent::ProtectionOperation::Pause ||
            operation == agent::ProtectionOperation::Resume ||
            (operation == agent::ProtectionOperation::SetMode && mutation.mode == agent::protection::ProtectionMode::Strict))) {
            auto snapshot = dependencies_.agentClient->protectionStatus();
            snapshot.error = agent::protection::ProtectionError::Unavailable;
            return snapshot;
        }
        return dependencies_.agentClient->mutateProtection(operation, mutation, key);
    }
    void setDiagnosticsContext(const DiagnosticUiFence& fence, diagnostics::LocalDiagnosticProtocol protocol) override
    {
        diagnosticFence_ = fence; diagnosticProtocol_ = protocol;
        if (diagnosticsRuntime_) diagnosticsRuntime_->setContext(fence, protocol);
    }
    [[nodiscard]] DiagnosticUiSnapshot loadSavedDiagnostics(const DiagnosticUiFence& fence) override
    { diagnosticControl_ = {}; return diagnosticsRuntime_->loadSaved(fence); }
    [[nodiscard]] DiagnosticUiSnapshot executeDiagnosticsCommand(const DiagnosticUiCommand& command,
        const client::ClientApiRequestControl& control) override
    { diagnosticControl_ = control; return diagnosticsRuntime_->execute(command, control); }

    void setEnrollmentRequestControl(const client::ClientApiRequestControl& control) override
    { setOperationRequestControl(control); }
    void setOperationRequestControl(const client::ClientApiRequestControl& control) override
    { operationControl_ = control; api_.setOperationControl(control); }

    [[nodiscard]] ClientLifecycleSnapshot observe() override
    {
        return withLocalEnrollmentRecovery(observeStoredState());
    }

    [[nodiscard]] ClientLifecycleSnapshot observeStoredState()
    {
        // In particular, --status is not enrollment consent. Do not use
        // recoverAtStartup(), describe() (profile activation), or cache trust
        // acceptance here: only authenticated local store reads are allowed.
        auto pending = dependencies_.pendingEnrollmentStore->load();
        if (!pending.loaded() && pending.error != client::PendingEnrollmentStoreError::NotFound) {
            return {.state = client::EnrollmentState::RecoveryRequired,
                .error = client::EnrollmentLifecycleError::PendingEnrollmentStoreFailure,
                .pendingEnrollmentStoreError = pending.error};
        }
        auto operation = dependencies_.controlOperationJournal->load();
        if (!operation.loaded() && operation.error != client::ClientControlOperationJournalError::NotFound) {
            return {.state = client::EnrollmentState::RecoveryRequired,
                .error = client::EnrollmentLifecycleError::ControlOperationJournalFailure,
                .controlOperationJournalError = operation.error};
        }
        auto loaded = dependencies_.credentialStore->load();
        if (!loaded.loaded() && loaded.error != client::DeviceCredentialStoreError::NotFound) {
            return {.state = client::EnrollmentState::RecoveryRequired,
                .error = client::EnrollmentLifecycleError::CredentialStoreFailure,
                .credentialStoreError = loaded.error};
        }
        if (pending.loaded()) {
            if (pending.pending->retryUntilUnixSeconds == client::RevokedEnrollmentRetryUntilUnixSeconds &&
                client::isValidDeviceIdentityMaterial(pending.pending->identity))
                return {.state = client::EnrollmentState::Revoked};
            if (pending.pending->retryUntilUnixSeconds == client::AbandonedEnrollmentRetryUntilUnixSeconds &&
                client::isValidDeviceIdentityMaterial(pending.pending->identity))
                return {.state = client::EnrollmentState::Unenrolled};
            if (!client::isValidDeviceIdentityMaterial(pending.pending->identity)) {
                return {.state = client::EnrollmentState::RecoveryRequired,
                    .error = client::EnrollmentLifecycleError::IdentityFailure};
            }
            if (agentEncryptionIdentity_ &&
                    (pending.pending->identity.encryptionKeyId != agentEncryptionIdentity_->keyId ||
                     pending.pending->identity.encryptionPublicKey != agentEncryptionIdentity_->publicKey)) {
                // The secure store authenticated this old attempt. It may be
                // retired locally, even though this agent cannot resume it.
                return {.state = client::EnrollmentState::RecoveryRequired,
                    .error = client::EnrollmentLifecycleError::IdentityFailure,
                    .pendingEnrollment = true, .pendingAccessKeyId = pending.pending->accessKeyId};
            }
            if (!loaded.loaded()) {
                return {.state = client::EnrollmentState::RecoveryRequired,
                    .error = client::EnrollmentLifecycleError::ApiFailure,
                    .pendingEnrollment = true, .pendingAccessKeyId = pending.pending->accessKeyId};
            }
        }
        if (loaded.loaded()) {
            const bool valid = !agentEncryptionIdentity_ ||
                clientApiDiscoveryCredentialsCompatible(*loaded.credentials, *agentEncryptionIdentity_);
            if (!valid) return {.state = client::EnrollmentState::RecoveryRequired,
                .error = client::EnrollmentLifecycleError::IdentityFailure,
                .identityReactivationRequired = lifecycle_.canReactivateStoredIdentity(*loaded.credentials)};
            return {.state = client::EnrollmentState::EnrolledOffline,
                .credentialIdentityEvaluated = true,
                .enrolledDeviceId = loaded.credentials->deviceId,
                .pendingDeactivation = lifecycle_.hasPendingDeactivation()};
        }
        return {.state = client::EnrollmentState::Unenrolled};
    }

    [[nodiscard]] ClientLifecycleSnapshot bootstrap() override
    {
        // A completion may have committed credentials and its signed profile
        // before clearing the retry journal. Prove that local state first;
        // replaying a now-unavailable service must not undo activation.
        (void)loadCachedPolicy();
        auto committed = lifecycle_.loadCommittedOfflineProfile();
        if (committed.succeeded()) {
            auto snapshot = describe(std::move(committed));
            if (snapshot.pendingDeactivation) return snapshot;
            if (deferCachedProfileActivation(snapshot)) return snapshot;
            if (!bootBoundProfileRefused(snapshot)) return snapshot;
            auto refreshed = refreshProfile();
            return refreshed.profileReady ? std::move(refreshed) : std::move(snapshot);
        }
        // Pending activation is presented immediately. The controller resumes
        // it with a bounded, cancellable and backed-off request, never an
        // unbounded bootstrap replay that prevents editing the key form.
        const auto local = observe();
        if (local.pendingEnrollment) return local;
        // Authentication of this cache is entirely local. It supplies the
        // first door for already enrolled devices before any replay/refresh.
        (void)loadCachedPolicy();
        auto snapshot = recoverAtStartup();
        if (snapshot.pendingDeactivation) return snapshot;
        if (snapshot.apiDiscoveryRequired) return snapshot;
        if (deferCachedProfileActivation(snapshot)) return snapshot;
        // An expired profile needs server renewal. A clock/service startup
        // refusal first gets a bounded local retry of the authenticated cache.
        if (bootBoundProfileRefused(snapshot)) {
            auto refreshed = refreshProfile();
            // The remembered door may be the one that stopped answering; the
            // catalog refresh walks the doors until one does.
            if (!refreshed.profileReady &&
                refreshed.apiError == client::ClientApiError::TransportFailure &&
                refreshCatalog().apiError == client::ClientApiError::None) {
                refreshed = refreshProfile();
            }
            if (refreshed.profileReady) {
                return refreshed;
            }
        }
        // Local recovery failed and nothing half-done is waiting: only the
        // service can tell whether this device still exists. Ask once. A
        // device signed out there (its key moved or was reissued) drops its
        // local copy and asks for a key, instead of sitting on "activation
        // state unknown" with every button refused.
        if (snapshot.state == client::EnrollmentState::RecoveryRequired &&
            !snapshot.initializationFailure && !snapshot.pendingEnrollment &&
            !snapshot.identityReactivationRequired) {
            auto asked = refreshProfile();
            if (asked.profileReady) {
                return asked;
            }
            if (asked.apiError == client::ClientApiError::Revoked) {
                auto forgotten = describe(lifecycle_.forgetRevokedDevice());
                if (forgotten.error == client::EnrollmentLifecycleError::None) {
                    return forgotten;
                }
            }
        }
        return snapshot;
    }

    [[nodiscard]] ClientLifecycleSnapshot restageCachedProfile() override
    {
        if (auto unavailable = refreshAgentBootContext()) {
            auto snapshot = std::move(*unavailable);
            if (const auto loaded = dependencies_.credentialStore->load(); loaded.loaded()) {
                snapshot.credentialIdentityEvaluated = true;
                snapshot.enrolledDeviceId = loaded.credentials->deviceId;
            }
            (void)deferCachedProfileActivation(snapshot);
            return snapshot;
        }
        // Reload and authenticate the exact cached document/floor every time;
        // a retry does not turn remembered UI metadata into staging authority.
        auto snapshot = describe(lifecycle_.loadCommittedOfflineProfile());
        if (snapshot.profileReady) renewal_ = {};
        (void)deferCachedProfileActivation(snapshot);
        return snapshot;
    }

    [[nodiscard]] ClientLifecycleSnapshot activateReplacement(const std::string& key) override
    {
        return activate(key);
    }

    [[nodiscard]] ClientLifecycleSnapshot abandonPendingEnrollment() override
    {
        auto committed = lifecycle_.loadCommittedOfflineProfile();
        if (committed.succeeded()) return describe(std::move(committed));
        auto result = lifecycle_.abandonPendingEnrollment();
        if (!result.succeeded()) return describe(std::move(result));
        identityReactivationRequired_ = false;
        apiDiscoveryRequired_ = false;
        return {.state = client::EnrollmentState::Unenrolled};
    }

    [[nodiscard]] ClientLifecycleSnapshot activate(
        const std::string& accessKey) override
    {
        ScopedOperationDeadline operation(api_, operationControl_, std::chrono::seconds(30));
        auto parsed = client::parseAccessKey(accessKey);
        if (!parsed.parsed()) {
            return {
                .state = client::EnrollmentState::Unenrolled,
                .error =
                    client::EnrollmentLifecycleError::InvalidInput,
            };
        }
        // The controller will switch to an independent account on this explicit
        // key action. Do not replay an unusable old operation first, and do not
        // reset any protected record merely to make this request possible.
        auto local = observe();
        if (local.localEnrollmentResetRequired) return local;
        auto committed = lifecycle_.loadCommittedOfflineProfile();
        if (committed.succeeded()) return describe(std::move(committed));
        const auto pending = dependencies_.pendingEnrollmentStore->load();
        if (pending.loaded() &&
            (pending.pending->retryUntilUnixSeconds == client::AbandonedEnrollmentRetryUntilUnixSeconds ||
             pending.pending->retryUntilUnixSeconds == client::RevokedEnrollmentRetryUntilUnixSeconds)) {
            auto cleaned = lifecycle_.resumePendingEnrollment();
            if (!cleaned.succeeded()) return describe(std::move(cleaned));
        } else if (pending.loaded()) {
            if (!pending.pending->accessKeyId.empty() && pending.pending->accessKeyId != parsed.material->keyId) {
                // The controller creates a different account slot. Direct
                // runtime callers cannot overwrite an ambiguous old attempt.
                return describe({.error = client::EnrollmentLifecycleError::ControlOperationConflict,
                    .state = client::EnrollmentState::RecoveryRequired});
            }
            // Legacy journals cannot identify the key; conservatively retain
            // their exact operation. Supplied addresses may repair discovery,
            // but never authorize a fresh challenge or journal retirement.
            bootstrapOrigins_ = {.origins = parsed.material->bootstrapOrigins};
            (void)saveClientBootstrapOrigins(dependencies_.rootDirectory, bootstrapOrigins_, dependencies_.storageMutationAdmission);
            restorePendingOrigin();
            return recover();
        }
        if (!pending.loaded() && pending.error != client::PendingEnrollmentStoreError::NotFound) {
            // A new-key request must not enter any old recovery/control path
            // merely to report that its local pending record is unreadable.
            return {.state = client::EnrollmentState::RecoveryRequired,
                .error = client::EnrollmentLifecycleError::PendingEnrollmentStoreFailure,
                .pendingEnrollmentStoreError = pending.error};
        }
        // Only after inspecting actual protected pending state may an existing
        // activated device take the address-only path. A stale UI/runtime hint
        // must never send a newly supplied key back into the old enrollment.
        const bool resumeExistingDevice = apiDiscoveryRequired_ &&
            currentDeviceCanDiscoverApi();
        if (apiDiscoveryRequired_ && !resumeExistingDevice) {
            return describe(lifecycle_.loadOfflineProfile());
        }
        ConfiguredClientBootstrapOrigins discovered{
            .origins = parsed.material->bootstrapOrigins,
        };
        if (!saveClientBootstrapOrigins(dependencies_.rootDirectory, discovered, dependencies_.storageMutationAdmission)) {
            return {.state = lifecycle_.state(),
                .error = client::EnrollmentLifecycleError::CredentialStoreFailure,
                .credentialStoreError = client::DeviceCredentialStoreError::StorageFailure,
                .identityReactivationRequired = identityReactivationRequired_};
        }
        bootstrapOrigins_ = std::move(discovered);
        moveToOrigin(0U);
        const ScopedApiTunnelRoute routeScope(api_, bootstrap::ClientApiUdpOnly);
        if (bootstrap::ClientApiUdpOnly && !captureApiTunnelRoute()) {
            return activationRequestFailure(client::EnrollmentLifecycleError::ApiFailure,
                client::ClientApiError::TransportFailure);
        }
        if (auto unavailable = refreshAgentBootContext()) {
            return std::move(*unavailable);
        }

        // Select a responding authenticated door before sending the first
        // enrollment POST. This request contains no key or device credential.
        client::ClientApiError probeError = client::ClientApiError::TransportFailure;
        for (std::size_t index = 0U; index < bootstrapOrigins_.origins.size(); ++index) {
            moveToOrigin(index);
            try {
                const auto probe = api_.probeOrigin({.requestId = requestIds_.nextUuid()});
                probeError = probe.error;
                if (probe.succeeded()) break;
            } catch (...) {
                return activationRequestFailure(client::EnrollmentLifecycleError::RequestIdentityFailure,
                    client::ClientApiError::None);
            }
            // A malformed public availability reply is isolated to this door.
            // Select a usable trusted door before sending enrollment material.
            if (!configuredClientApiDoorRetryAllowed(probeError, true) &&
                probeError != client::ClientApiError::InvalidResponse) break;
        }
        if (probeError != client::ClientApiError::None) {
            return activationRequestFailure(client::EnrollmentLifecycleError::ApiFailure, probeError);
        }
        // Selection must reach disk before a possibly ambiguous completion
        // POST, so restart recovery retains exactly the same key door.
        if (!saveClientBootstrapOrigins(dependencies_.rootDirectory, bootstrapOrigins_, dependencies_.storageMutationAdmission)) {
            return {.state = lifecycle_.state(),
                .error = client::EnrollmentLifecycleError::CredentialStoreFailure,
                .credentialStoreError = client::DeviceCredentialStoreError::StorageFailure,
                .identityReactivationRequired = identityReactivationRequired_};
        }

        const auto attemptActivationRequest = [this](const auto& request) {
            auto result = request();
            // The transport only reports TLS refusal for a mutation when it
            // can rule out delivery. The next key door must verify its own
            // fresh handshake, regardless of the previous health response.
            for (std::size_t next = originIndex_ + 1U; next < bootstrapOrigins_.origins.size() &&
                    result.apiError == client::ClientApiError::TlsIntercepted; ++next) {
                if (!moveToOrigin(next)) continue;
                if (!saveClientBootstrapOrigins(dependencies_.rootDirectory, bootstrapOrigins_,
                        dependencies_.storageMutationAdmission)) {
                    return client::EnrollmentLifecycleResult{
                        .error = client::EnrollmentLifecycleError::CredentialStoreFailure,
                        .credentialStoreError = client::DeviceCredentialStoreError::StorageFailure,
                        .state = lifecycle_.state(), .identityReactivationRequired = identityReactivationRequired_};
                }
                result = request();
            }
            return result;
        };

        if (resumeExistingDevice) {
            // Replay an existing refresh/reconcile/revoke first with its
            // original idempotency key and credentials. This also handles a
            // response lost before the previous binary saved its outcome.
            auto resumed = attemptActivationRequest([this] { return lifecycle_.resumePendingControlOperation(); });
            if (resumed.error == client::EnrollmentLifecycleError::NoPendingControlOperation ||
                (resumed.succeeded() && resumed.state != client::EnrollmentState::Revoked &&
                    !lifecycle_.hasUsableAccessToken())) {
                resumed = attemptActivationRequest([this] { return lifecycle_.refreshSession(); });
            }
            if (!resumed.succeeded()) {
                // The normal lifecycle retains an ambiguous refresh journal
                // for replay. No key enrollment or local credential deletion
                // follows a failed request in this address-only recovery.
                return describe(std::move(resumed));
            }
            apiDiscoveryRequired_ = false;
            if (resumed.state == client::EnrollmentState::Revoked) {
                return describe(std::move(resumed));
            }
            auto result = describe(attemptActivationRequest([this] {
                return lifecycle_.updateProfile(renewal_.requiredVersion());
            }));
            if (result.error == client::EnrollmentLifecycleError::None) (void)refreshPolicy();
            return result;
        }

        auto result = describe(attemptActivationRequest([this, &parsed, &accessKey] {
            if (!parsed.material) parsed = client::parseAccessKey(accessKey);
            if (!parsed.parsed()) return client::EnrollmentLifecycleResult{
                .error = client::EnrollmentLifecycleError::InvalidInput, .state = lifecycle_.state()};
            auto material = std::move(*parsed.material);
            parsed.material.reset();
            // The lifecycle reuses the exact pending completion, if any. Its
            // new DPoP target is persisted with the original idempotency key.
            return identityReactivationRequired_ ? lifecycle_.reenrollWithAccessKey(std::move(material))
                : lifecycle_.enrollWithAccessKey(std::move(material));
        }));
        if (!result.pendingEnrollment && result.state == client::EnrollmentState::Enrolling &&
            result.error != client::EnrollmentLifecycleError::None) {
            result.state = client::EnrollmentState::Unenrolled;
        }
        if (result.error == client::EnrollmentLifecycleError::None) {
            // Persist the server's signed doors immediately after activation;
            // the key doors remain available as the final fallback.
            (void)refreshPolicy();
        }
        return result;
    }

    [[nodiscard]] ClientLifecycleSnapshot recover() override
    {
        ScopedOperationDeadline operation(api_, operationControl_, std::chrono::seconds(30));
        auto committed = lifecycle_.loadCommittedOfflineProfile();
        if (committed.succeeded()) return describe(std::move(committed));
        if (dependencies_.pendingEnrollmentStore->load().loaded()) {
            restorePendingOrigin();
        }
        const ScopedApiTunnelRoute routeScope(api_, bootstrap::ClientApiUdpOnly);
        if (bootstrap::ClientApiUdpOnly) {
            // Bind only to a fresh usable tunnel; local recovery does not
            // depend on an optional agent status read.
            (void)captureApiTunnelRoute();
        }
        if (dependencies_.pendingEnrollmentStore->load().loaded() && dependencies_.credentialStore->load().loaded()) {
            if (auto unavailable = refreshAgentBootContext()) return std::move(*unavailable);
        }
        auto finalized = lifecycle_.recoverCommittedEnrollment();
        if (finalized.error != client::EnrollmentLifecycleError::NoPendingEnrollment)
            return describe(std::move(finalized));
        auto result = withApiDoorFallback([this] { return lifecycle_.resumePendingEnrollment(); },
            [](const auto& result) { return result.apiError; });
        return describe(std::move(result));
    }

    [[nodiscard]] ClientLifecycleSnapshot deactivate() override
    {
        const ScopedApiTunnelRoute routeScope(api_);
        if (!captureApiTunnelRoute()) {
            return {.state = lifecycle_.state(),
                .error = client::EnrollmentLifecycleError::ApiFailure,
                .apiError = client::ClientApiError::TransportFailure};
        }
        client::EnrollmentLifecycleResult result;
        if (lifecycle_.hasPendingDeactivation()) {
            result = lifecycle_.finishPendingDeactivation();
        } else if (!lifecycle_.hasUsableAccessToken()) {
            result = lifecycle_.refreshSession();
            if (result.succeeded()) result = lifecycle_.revokeDevice();
        } else {
            result = lifecycle_.revokeDevice();
        }
        // The service no longer knows the device: nothing is left to revoke
        // there, only the local copy to drop.
        if (!result.succeeded() &&
            result.apiError == client::ClientApiError::Revoked) {
            result = lifecycle_.forgetRevokedDevice();
        }
        auto snapshot = describe(std::move(result));
        if (snapshot.state == client::EnrollmentState::Revoked &&
            snapshot.error == client::EnrollmentLifecycleError::None) {
            snapshot = {.state = client::EnrollmentState::Unenrolled};
        }
        return snapshot;
    }

    [[nodiscard]] ClientLifecycleSnapshot cancelDeactivation() override
    {
        // Explicit local retirement never needs the unavailable old service.
        return describe(lifecycle_.cancelPendingDeactivation());
    }

    [[nodiscard]] bool
    catalogRefreshEnabled() const noexcept override
    {
        return true;
    }

    [[nodiscard]] bool profileRefreshEnabled() const noexcept override
    {
        return true;
    }

    [[nodiscard]] bool policyRefreshEnabled() const noexcept override { return true; }

    [[nodiscard]] ClientPolicySnapshot loadCachedPolicy() override
    {
        if (!preparePolicyIdentity()) return {};
        const auto cached = policyCache_.load(policyDeviceId_);
        if (!cached.loaded()) {
            auto snapshot = policySnapshot();
            snapshot.cacheError = cached.error;
            // Optional cache durability is not an authenticated upgrade ban.
            return snapshot;
        }
        const auto accepted = policyTrust_->acceptCachedClientConfig(cached.document);
        if (!accepted.authenticated()) {
            auto snapshot = policySnapshot();
            snapshot.trustError = accepted.error;
            // Retain only a previously authenticated explicit restriction.
            return snapshot;
        }
        acceptPolicyConfig(*accepted.config);
        policyCacheError_ = profile::ManifestCacheError::None;
        policyDocument_ = cached.document;
        auto snapshot = policySnapshot();
        snapshot.trustError = accepted.error;
        applyPolicyOrigins(snapshot.fresh);
        return snapshot;
    }

    [[nodiscard]] ClientPolicySnapshot refreshPolicy() override
    {
        if (!preparePolicyIdentity()) return {};
        if (!policyConfig_) {
            // Re-read and authenticate the cache before honoring a 304. A
            // missing cache cannot authorize optional policy-controlled work.
            lastPolicySnapshot_ = loadCachedPolicy();
        }
        applyPolicyOrigins(policySnapshot().fresh);
        const ScopedApiTunnelRoute routeScope(api_);
        if (!captureApiTunnelRoute()) return policyFailure(client::ClientApiError::TransportFailure);
        if (!lifecycle_.hasUsableAccessToken()) {
            const auto session = refreshSessionThroughDoors();
            if (!session.succeeded()) return policyFailure(session.apiError);
        }
        const auto response = withApiDoorFallback([this] {
            return lifecycle_.fetchSignedResource(client::ClientSignedResource::ClientConfig, policyEtag_);
        }, [](const auto& result) { return result.error; }, true);
        if (!response.succeeded()) return policyFailure(response.error);
        if (!response.value->available) return policyFailure(client::ClientApiError::None);
        const auto& document = response.value->status == client::ProfileFetchStatus::NotModified
            ? policyDocument_ : response.value->document;
        if (document.empty()) return policyFailure(client::ClientApiError::InvalidResponse);
        const auto accepted = policyTrust_->acceptClientConfig(document);
        if (!accepted.accepted()) {
            auto snapshot = policySnapshot();
            snapshot.trustError = accepted.error;
            return snapshot;
        }
        const auto cacheError = policyCache_.store(policyDeviceId_, document);
        policyCacheError_ = cacheError;
        acceptPolicyConfig(*accepted.config);
        policyDocument_ = document;
        policyEtag_ = response.value->etag;
        auto snapshot = policySnapshot();
        snapshot.cacheError = cacheError;
        applyPolicyOrigins(snapshot.fresh);
        lastPolicySnapshot_ = snapshot;
        return snapshot;
    }

    [[nodiscard]] bool metadataRefreshEnabled() const noexcept override { return true; }

    [[nodiscard]] client::ClientApiResult<client::LocalNetworks> executeLocalNetworks(
        const client::LocalNetworkCommand& command) override
    {
        if (!preparePolicyIdentity() || command.audience != policyDeviceId_)
            return {.error = client::ClientApiError::InvalidRequest};
        const auto policy = policySnapshot();
        applyPolicyOrigins(policy.fresh);
        const bool admission = command.action == client::LocalNetworkAction::Create ||
            command.action == client::LocalNetworkAction::Join || command.action == client::LocalNetworkAction::RotateInvite;
        if (admission && policy.fresh && policyConfig_ && policyConfig_->flags.contains("local_networks") &&
            !policyConfig_->flagEnabled("local_networks", policyDeviceId_, wallClock_.now()))
            return {.error = client::ClientApiError::CapabilityUnavailable};
        const ScopedApiTunnelRoute routeScope(api_);
        if (!captureApiTunnelRoute()) return {.error = client::ClientApiError::TransportFailure};
        if (!lifecycle_.hasUsableAccessToken()) {
            const auto session = refreshSessionThroughDoors();
            if (!session.succeeded()) return {.error = session.apiError == client::ClientApiError::None
                ? client::ClientApiError::InvalidResponse : session.apiError};
        }
        return localNetworksRoster_.execute(command,
            [this](const auto& request) { return lifecycle_.localNetworks(request); });
    }

    [[nodiscard]] ClientDevicesResourceSnapshot executeDevices(const ClientDeviceCommand& command) override
    {
        if(!preparePolicyIdentity() || command.audience!=policyDeviceId_)
            return {.apiError=client::ClientApiError::InvalidRequest};
        if(command.action==ClientDeviceAction::DiscardPending)return devicesRuntime_->execute(command);
        const auto policy=policySnapshot();applyPolicyOrigins(policy.fresh);
        if(command.action!=ClientDeviceAction::Refresh && (!policy.fresh || policy.restricted ||
            (policyConfig_ && policyConfig_->flags.contains("device_management") &&
                !policyConfig_->flagEnabled("device_management",policyDeviceId_,wallClock_.now()))))
            return {.apiError=client::ClientApiError::CapabilityUnavailable};
        const ScopedApiTunnelRoute routeScope(api_);
        devicesTransportError_=captureApiTunnelRoute() ? client::ClientApiError::None:client::ClientApiError::TransportFailure;
        if(devicesTransportError_==client::ClientApiError::None && !lifecycle_.hasUsableAccessToken()) {
            const auto session=lifecycle_.refreshSession();
            if(!session.succeeded())devicesTransportError_=session.apiError==client::ClientApiError::None
                ? client::ClientApiError::InvalidResponse:session.apiError;
        }
        return devicesRuntime_->execute(command);
    }

    [[nodiscard]] ClientPairingResult executePairing(const ClientPairingOperation operation,const std::string& code) override
    {
        if(!dependencies_.pendingPairingStore)return {.apiError=client::ClientApiError::CapabilityUnavailable};
        const auto policy=policySnapshot();
        if(!policy.fresh || policy.restricted || (policyConfig_ && policyConfig_->flags.contains("device_pairing") &&
            !policyConfig_->flagEnabled("device_pairing",policyDeviceId_,wallClock_.now())))
            return {.apiError=client::ClientApiError::CapabilityUnavailable};
        const ScopedApiTunnelRoute routeScope(api_,bootstrap::ClientApiUdpOnly);
        if(bootstrap::ClientApiUdpOnly && !captureApiTunnelRoute())return {.apiError=client::ClientApiError::TransportFailure};
        if(auto unavailable=refreshAgentBootContext())return {.apiError=client::ClientApiError::CapabilityUnavailable};
        client::SignedPolicyTrustService trust({.maxDocumentBytes=256U*1024U,.currentClientVersion=currentVersion()},
            trustedSigningKeys(),*dependencies_.policyVersionStore,wallClock_);
        const auto origin=signedOriginIndex_ && *signedOriginIndex_<policyOrigins_.size()
            ? policyOrigins_[*signedOriginIndex_].url:keyOriginAt(originIndex_);
        if (origin.empty()) return {.apiError=client::ClientApiError::CapabilityUnavailable};
        client::PairingLifecycle pairing({.apiBaseUrl=origin,.platform=std::string(bootstrap::TargetPlatform),
            .appVersion=std::string(version::String),.agentEncryptionIdentity=agentEncryptionIdentity_,
            .requireAgentEncryptionIdentity=dependencies_.requireAgentEncryptionIdentity},api_,*dependencies_.credentialStore,
            *dependencies_.pendingPairingStore,profileLifecycle_,trust,clientClock_,requestIds_);
        auto result=operation==ClientPairingOperation::Begin
            ? pairing.beginPairing(profile::SecretBytes(std::vector<std::uint8_t>(code.begin(),code.end())))
            : operation==ClientPairingOperation::Poll ? pairing.pollPairing()
            : operation==ClientPairingOperation::Complete ? pairing.completePairing():pairing.resumePendingPairing();
        ClientPairingResult output{.snapshot=result.snapshot,.error=result.error,.apiError=result.apiError};
        if(result.manifest)output.enrollment=recoverAtStartup();
        return output;
    }

    [[nodiscard]] ClientMetadataSnapshot loadCachedMetadata(const std::string_view locale) override
    {
        if (!preparePolicyIdentity()) return {};
        return metadataRuntime_->loadCached(policyDeviceId_, locale, metadataContext(),
            policySnapshot().trustedNoticeActionOrigins);
    }

    [[nodiscard]] ClientMetadataSnapshot refreshMetadata(const std::string_view locale) override
    {
        if (!preparePolicyIdentity()) return {};
        const auto policy = policySnapshot();
        applyPolicyOrigins(policy.fresh);
        const ScopedApiTunnelRoute routeScope(api_);
        metadataTransportError_ = captureApiTunnelRoute()
            ? client::ClientApiError::None : client::ClientApiError::TransportFailure;
        if (metadataTransportError_ == client::ClientApiError::None && !lifecycle_.hasUsableAccessToken()) {
            const auto session = lifecycle_.refreshSession();
            if (!session.succeeded()) metadataTransportError_ = session.apiError == client::ClientApiError::None
                ? client::ClientApiError::InvalidResponse : session.apiError;
        }
        // Both resources share this immutable route/session decision. A failed
        // route still returns independently authenticated cache diagnostics.
        return metadataRuntime_->refresh(policyDeviceId_, locale, metadataContext(),
            policy.trustedNoticeActionOrigins);
    }

    [[nodiscard]] bool recordConnectionProfileFailure(
        const agent::LocalAgentVpnProfileBinding& failedProfile) override
    {
        const auto rejectedVersion = renewal_.requiredVersion();
        const bool exactObservedVersion = failedProfile.manifestVersion == lastObservedManifestVersion_;
        const bool alreadyRejectedVersion = rejectedVersion &&
            *rejectedVersion >= failedProfile.manifestVersion &&
            lastObservedManifestVersion_ >= failedProfile.manifestVersion;
        if (!profileRefreshEnabled() || identityReactivationRequired_ || apiDiscoveryRequired_ ||
            failedProfile.manifestVersion == 0U ||
            failedProfile.profileId != lastObservedProfileId_ ||
            failedProfile.deviceId != lastObservedDeviceId_ ||
            (!exactObservedVersion && !alreadyRejectedVersion) ||
            (lifecycle_.state() != client::EnrollmentState::EnrolledOnline &&
             lifecycle_.state() != client::EnrollmentState::EnrolledOffline)) return false;
        const auto credentials = dependencies_.credentialStore->load();
        const auto pending = dependencies_.pendingEnrollmentStore->load();
        if (!credentials.loaded() || credentials.credentials->profileId != failedProfile.profileId ||
            credentials.credentials->deviceId != failedProfile.deviceId || pending.loaded() ||
            pending.error != client::PendingEnrollmentStoreError::NotFound) return false;
        // A newer fetched revision may itself fail staging. Keep subsequent
        // retries authorized for this same enrolled identity; observe() takes
        // the maximum, so reporting its older failed binding never lowers the
        // floor already advanced by that newer rejected stage.
        renewal_.observe(failedProfile.manifestVersion, {
            .error = client::ProfileActivationError::AgentRejected,
            .agentError = agent::LocalAgentError::ClockUntrusted});
#if defined(__ANDROID__)
        __android_log_print(ANDROID_LOG_WARN, "DevourClient",
            "code=128 event=connection_profile_floor rejected_version=%llu required_version=%llu",
            static_cast<unsigned long long>(failedProfile.manifestVersion),
            static_cast<unsigned long long>(renewal_.requiredVersion().value_or(0U)));
#endif
        return true;
    }

    [[nodiscard]] ClientLifecycleSnapshot refreshProfile() override { return refreshProfileNewerThan(std::nullopt); }

    [[nodiscard]] ClientLifecycleSnapshot refreshProfileAfterExitChange(
        const agent::LocalAgentVpnProfileBinding& superseded) override
    {
        const bool observed = superseded.manifestVersion != 0U &&
            superseded.profileId == lastObservedProfileId_ && superseded.deviceId == lastObservedDeviceId_;
        return refreshProfileNewerThan(observed ? std::optional(superseded.manifestVersion) : std::nullopt);
    }

    [[nodiscard]] ClientLifecycleSnapshot refreshProfileNewerThan(const std::optional<std::uint64_t> superseded)
    {
        ScopedOperationDeadline operation(api_, operationControl_, std::chrono::seconds(30));
        if (identityReactivationRequired_ || apiDiscoveryRequired_) {
            // Old credentials cannot authorize profile staging. Keep the
            // explicit activation action until the owner supplies a key.
            return describe(lifecycle_.loadOfflineProfile());
        }
        applyPolicyOrigins(policySnapshot().fresh);
        const ScopedApiTunnelRoute routeScope(api_);
        if (!captureApiTunnelRoute()) {
            return {.state = lifecycle_.state(),
                .error = client::EnrollmentLifecycleError::ApiFailure,
                .apiError = client::ClientApiError::TransportFailure};
        }
        if (auto unavailable = refreshAgentBootContext()) {
            return std::move(*unavailable);
        }
        if (!lifecycle_.hasUsableAccessToken()) {
            auto session = refreshSessionThroughDoors();
            if (!session.succeeded()) {
                return describe(std::move(session));
            }
        }
        const auto update = [this](const std::optional<std::uint64_t> version) {
            return withApiDoorFallback([this, version] { return lifecycle_.updateProfile(version); },
                [](const auto& result) { return result.apiError; }, true);
        };
        const auto required = renewal_.requiredVersion();
        if (superseded && (!required || *superseded > *required)) {
            auto result = update(superseded);
            // The profile in use is valid. A service that keeps its version
            // when the exit changes must not turn it into a lasting failure.
            if (result.apiError != client::ClientApiError::InvalidResponse) return describe(std::move(result));
        }
        return describe(update(required));
    }

    [[nodiscard]] bool signedSubscriptionRefreshEnabled() const noexcept override { return true; }

    [[nodiscard]] ClientSubscriptionResourceSnapshot loadCachedSubscriptionMetadata() override
    {
        if (!preparePolicyIdentity()) return {};
        return subscriptionRuntime_->loadCached(policyDeviceId_);
    }

    [[nodiscard]] ClientSubscriptionResourceSnapshot refreshSubscriptionMetadata() override
    {
        return refreshSubscriptionMetadataWithCapabilityCheck(false);
    }

    [[nodiscard]] ClientSubscriptionResourceSnapshot revalidateSubscriptionMetadata() override
    {
        return refreshSubscriptionMetadataWithCapabilityCheck(true);
    }

    [[nodiscard]] ClientSubscriptionResourceSnapshot refreshSubscriptionMetadataWithCapabilityCheck(const bool forceUnconditional)
    {
        if (!preparePolicyIdentity()) return {};
        applyPolicyOrigins(policySnapshot().fresh);
        const ScopedApiTunnelRoute routeScope(api_);
        subscriptionTransportError_ = captureApiTunnelRoute()
            ? client::ClientApiError::None : client::ClientApiError::TransportFailure;
        if (subscriptionTransportError_ == client::ClientApiError::None && !lifecycle_.hasUsableAccessToken()) {
            const auto session = lifecycle_.refreshSession();
            if (!session.succeeded()) subscriptionTransportError_ = session.apiError == client::ClientApiError::None
                ? client::ClientApiError::InvalidResponse : session.apiError;
        }
        // This scope freezes one tunnel/session decision for schema2 and the
        // narrowly permitted first-use schema1 request. Route failure never
        // becomes an underlay fallback; cache diagnostics remain available.
        return subscriptionRuntime_->refresh(policyDeviceId_, forceUnconditional);
    }

    [[nodiscard]] std::optional<client::SubscriptionStatus>
    refreshSubscription() override
    {
        const ScopedApiTunnelRoute routeScope(api_);
        if (!captureApiTunnelRoute()) {
            return std::nullopt;
        }
        if (!lifecycle_.hasUsableAccessToken() &&
            !lifecycle_.refreshSession().succeeded()) {
            return std::nullopt;
        }
        auto result = lifecycle_.fetchSubscription();
        if (!result.succeeded()) {
            return std::nullopt;
        }
        return std::move(*result.value);
    }

    [[nodiscard]] bool exitsRefreshEnabled() const noexcept override { return true; }

    [[nodiscard]] std::optional<client::DeviceExits> refreshExits() override
    {
        auto result = exitsRequest([this] { return lifecycle_.fetchExits(); }, false);
        if (!result.succeeded()) return std::nullopt;
        return std::move(result.value);
    }

    [[nodiscard]] client::ClientApiResult<client::DeviceExits> selectExit(
        const std::string& code) override
    {
        return exitsRequest([this, &code] { return lifecycle_.selectExit(code); }, true);
    }

    // Roadmap item 14: the list on screen came from the entry this tunnel
    // ends at (the API was unreachable), so the switch goes there and only
    // there. A switch is never sent to both the API and an entry.
    [[nodiscard]] client::ClientApiResult<client::DeviceExits> selectExitThroughEntry(
        const std::string& code) override
    {
        const ScopedApiTunnelRoute routeScope(api_);
        if (!captureApiTunnelRoute()) {
            return {.error = client::ClientApiError::TransportFailure};
        }
        const auto discovery = entryControlDiscovery();
        if (!discovery) {
            return {.error = client::ClientApiError::CapabilityUnavailable};
        }
        return api_.entryControlExits(*discovery, std::string_view(code));
    }

    template <typename Request>
    [[nodiscard]] client::ClientApiResult<client::DeviceExits> exitsRequest(
        Request&& request, const bool selection)
    {
        const ScopedApiTunnelRoute routeScope(api_);
        if (!captureApiTunnelRoute()) {
            return {.error = client::ClientApiError::TransportFailure};
        }
        client::ClientApiResult<client::DeviceExits> result;
        if (!lifecycle_.hasUsableAccessToken()) {
            const auto session = lifecycle_.refreshSession();
            if (!session.succeeded()) {
                result.error = session.apiError == client::ClientApiError::None
                    ? client::ClientApiError::InvalidResponse : session.apiError;
            }
        }
        if (result.error == client::ClientApiError::None) {
            result = request();
            if (result.succeeded()) {
                refreshEntryControlDiscovery();
                if (!selection && result.value->available) {
                    fillExitDescriptionsFromLocations(*result.value);
                }
                return result;
            }
        }
        // Only the list falls back: while the API is unreachable, the entry
        // this tunnel ends at serves it (marked fromEntry). A switch through
        // the API is never repeated anywhere else.
        const bool unreachable = result.error == client::ClientApiError::TransportFailure ||
            result.error == client::ClientApiError::RequestTimeout ||
            result.error == client::ClientApiError::ServerUnavailable;
        const auto discovery = (!selection && unreachable) ? entryControlDiscovery() : std::nullopt;
        if (discovery) return api_.entryControlExits(*discovery, std::nullopt);
        return result;
    }

    void fillExitDescriptionsFromLocations(client::DeviceExits& exits)
    {
        if (std::ranges::none_of(exits.options, [](const auto& option) { return option.description.empty(); })) {
            return;
        }
        const auto credentials = dependencies_.credentialStore->load();
        if (!credentials.loaded()) return;
        const auto response = lifecycle_.fetchSignedResource(client::ClientSignedResource::Locations, {});
        if (!response.succeeded() || !response.value->available) return;

        client::SignedPolicyTrustService trust(
            {.currentClientVersion = currentVersion(), .deviceId = credentials.credentials->deviceId},
            trustedSigningKeys(), *dependencies_.policyVersionStore, wallClock_);
        std::optional<client::LocationDescriptions> descriptions;
        const auto accept = [&] {
            descriptions = trust.acceptLocations(response.value->document, credentials.credentials->deviceId);
        };
        if (dependencies_.storageMutationAdmission) {
            if (!dependencies_.storageMutationAdmission(accept)) return;
        } else {
            accept();
        }
        if (!descriptions) return;
        for (auto& exit : exits.options) {
            if (!exit.description.empty()) continue;
            if (const auto found = descriptions->find(exit.code); found != descriptions->end()) {
                exit.description = std::move(found->second);
            }
        }
    }

    [[nodiscard]] std::filesystem::path entryControlPath() const
    {
        return dependencies_.rootDirectory / "entry-control.json";
    }

    [[nodiscard]] std::optional<client::EntryControlDiscovery> entryControlDiscovery()
    {
        if (!entryControl_) {
            QFile file(QString::fromStdWString(entryControlPath().wstring()));
            if (file.open(QIODevice::ReadOnly)) {
                entryControl_ = client::parseEntryControlDiscovery(file.read(8193));
            }
        }
        if (!entryControl_ || !entryControl_->available) {
            return std::nullopt;
        }
        return entryControl_;
    }

    // At most every 12 hours, piggybacked on a successful exits exchange so it
    // never adds a wake-up of its own. A failed fetch keeps the cached copy.
    void refreshEntryControlDiscovery()
    {
        const auto now = std::chrono::steady_clock::now();
        if (entryControlCheckedAt_ && now - *entryControlCheckedAt_ < std::chrono::hours(12)) {
            return;
        }
        entryControlCheckedAt_ = now;
        const auto result = lifecycle_.fetchEntryControl();
        if (!result.succeeded()) {
            return;
        }
        entryControl_ = *result.value;
        const auto save=[&] {
        const QString path = QString::fromStdWString(entryControlPath().wstring());
        if (!entryControl_->available) {
            QFile::remove(path);
            return;
        }
        QSaveFile file(path);
        if (file.open(QIODevice::WriteOnly)) {
            file.write(client::serializeEntryControlDiscovery(*entryControl_));
            (void)file.commit();
        }
        };
        if(dependencies_.storageMutationAdmission)(void)dependencies_.storageMutationAdmission(save);
        else save();
    }

    [[nodiscard]] ClientLifecycleSnapshot importProfile(
        const std::string& signedManifest) override
    {
        if (auto unavailable = refreshAgentBootContext()) {
            return std::move(*unavailable);
        }
        // Reject a future elapsed sample before touching monotonic state. The
        // opaque boot proof authenticates its specific elapsed sample, so it
        // must NOT be compared to the newer capability sample. Only the agent
        // can authenticate it against bootSessionIdForElapsed(signed elapsed).
        // Install still verifies signature, identity, epoch, version and time.
        const auto parsed = profile::ManifestParser::parse(signedManifest,
            client::MaximumSignedProfileImportBytes, 8);
        if (parsed.parsed && parsed.parsed->manifest.validityV2) {
            const auto& validity = *parsed.parsed->manifest.validityV2;
            if (validity.bootElapsedMilliseconds >
                    *agentCapabilities_.profileBootElapsedMilliseconds) {
                return {.state = lifecycle_.state(),
                    .activationError = client::ProfileActivationError::AgentRejected,
                    .agentError = agent::LocalAgentError::ClockUntrusted};
            }
        }
        return describe(lifecycle_.importSignedProfile(signedManifest));
    }

    [[nodiscard]] client::SignedProfileImportDocument offlineProfileRequest() override
    {
        if (refreshAgentBootContext()) {
            return {.error = client::SignedProfileImportError::AgentRejected};
        }
        const auto pending = dependencies_.pendingEnrollmentStore->load();
        auto loaded = dependencies_.credentialStore->load();
        if (!loaded.loaded() || lifecycle_.state() == client::EnrollmentState::Revoked ||
            pending.loaded() || pending.error != client::PendingEnrollmentStoreError::NotFound) {
            return {.error = client::SignedProfileImportError::NotEnrolled};
        }
        const auto& credentials = *loaded.credentials;
        if (!profile::storage::isCanonicalUuid(credentials.deviceId) ||
            !profile::storage::isCanonicalUuid(credentials.profileId) ||
            !agentEncryptionIdentity_ || credentials.identity.encryptionKeyId !=
                agentEncryptionIdentity_->keyId || credentials.identity.encryptionPublicKey !=
                agentEncryptionIdentity_->publicKey) {
            return {.error = client::SignedProfileImportError::NotEnrolled};
        }
        const bool sameObservedIdentity = credentials.profileId == lastObservedProfileId_ &&
            credentials.deviceId == lastObservedDeviceId_;
        auto versionFloor = sameObservedIdentity ? lastObservedManifestVersion_ : 0U;
        if (const auto rejected = renewal_.requiredVersion(); sameObservedIdentity && rejected) {
            versionFloor = (std::max)(versionFloor, *rejected);
        }
        const auto cached = manifestCache_.load(credentials.profileId);
        if (cached.loaded()) {
            const auto parsed = profile::ManifestParser::parse(cached.document,
                client::MaximumSignedProfileImportBytes, 8);
            if (parsed.parsed && parsed.parsed->manifest.deviceId == credentials.deviceId &&
                parsed.parsed->manifest.profileId == credentials.profileId) {
                const auto keys = trustedSigningKeys();
                const auto key = keys.find(parsed.parsed->signingKeyId);
                if (key != keys.end() && profile::verifyEd25519(key->second,
                        parsed.parsed->signature, parsed.parsed->canonicalUnsignedPayload) ==
                        profile::SignatureVerification::Valid) {
                    versionFloor = (std::max)(versionFloor, parsed.parsed->manifest.version);
                }
            }
        }
        if (versionFloor >= static_cast<std::uint64_t>(
                (std::numeric_limits<std::int64_t>::max)())) {
            return {.error = client::SignedProfileImportError::Unavailable};
        }
        return client::makeOfflineProfileRequestDocument({
            .deviceId = credentials.deviceId, .profileId = credentials.profileId,
            .recipientKeyId = credentials.identity.encryptionKeyId,
            .bootSessionId = *agentCapabilities_.profileBootId,
            .bootElapsedMilliseconds = *agentCapabilities_.profileBootElapsedMilliseconds,
            .minimumManifestVersion = versionFloor + 1U,
        });
    }

    [[nodiscard]] CatalogRefreshSnapshot refreshCatalog() override
    {
        const ScopedApiTunnelRoute routeScope(api_);
        if (!captureApiTunnelRoute()) {
            return {.error = client::CatalogLifecycleError::ApiFailure,
                .apiError = client::ClientApiError::TransportFailure};
        }
        // A signed door is preferred on each cycle; only after all of those
        // are unavailable do we use the public hints retained from the key.
        applyPolicyOrigins(policySnapshot().fresh);
        if (!signedOriginIndex_ && !policyOrigins_.empty()) {
            (void)selectPreferredPolicyOrigin();
        }
        return catalogSnapshotFrom(withApiDoorFallback([this] { return catalogLifecycle_.refresh(); },
            [](const auto& result) { return result.apiError; }, true));
    }

    // Signed policy doors first, original key doors last. No address comes
    // from an executable or from a numeric index saved by an older version.
    bool rotateOrigin(std::vector<ConfiguredClientApiDoorPosition>& visited, const bool signedTlsRefused)
    {
        // A signed pin refusal may try other signed pins. It cannot reach
        // bootstrap hints, even if a later signed door is unreachable.
        return advanceConfiguredClientApiDoor(
            {.signedPolicy = signedOriginIndex_.has_value(), .index = signedOriginIndex_.value_or(originIndex_)},
            policyOrigins_.size(), signedTlsRefused ? 0U : bootstrapOrigins_.origins.size(),
            [this, &visited](const auto next) {
                if (std::ranges::any_of(visited, [next](const auto previous) {
                        return previous.signedPolicy == next.signedPolicy && previous.index == next.index;
                    })) return false;
                visited.push_back(next);
                return next.signedPolicy ? moveToSignedOrigin(next.index) : moveToOrigin(next.index);
            });
    }

    [[nodiscard]] std::string keyOriginAt(const std::size_t index) const
    {
        return index < bootstrapOrigins_.origins.size() ? bootstrapOrigins_.origins[index] : std::string{};
    }

    bool moveToOrigin(const std::size_t index)
    {
        if (index >= bootstrapOrigins_.origins.size()) {
            if (bootstrapOrigins_.origins.empty()) {
                (void)api_.setOrigin({});
                (void)lifecycle_.setApiOrigin({});
                signedOriginIndex_.reset();
            }
            return false;
        }
        const std::string origin = keyOriginAt(index);
        if (api_.setOrigin(origin) && lifecycle_.setApiOrigin(origin)) {
            signedOriginIndex_.reset();
            originIndex_ = index;
            bootstrapOrigins_.selectedIndex = index;
            (void)saveClientBootstrapOrigins(dependencies_.rootDirectory, bootstrapOrigins_, dependencies_.storageMutationAdmission);
            return true;
        }
        return false;
    }

    void restorePendingOrigin()
    {
        const auto loaded = dependencies_.pendingEnrollmentStore->load();
        // Select from the authenticated journal before touching the transport.
        // Cache absence or write failure cannot clear its proof target.
        bootstrapOrigins_ = pendingEnrollmentBootstrapOrigins(loaded, std::move(bootstrapOrigins_));
        (void)moveToOrigin(bootstrapOrigins_.selectedIndex);
    }

    [[nodiscard]] bool catalogRefreshStatePersistenceEnabled()
        const noexcept override
    {
        return true;
    }

    [[nodiscard]] CatalogRefreshSnapshot loadCachedCatalog() override
    {
        return catalogSnapshotFrom(
            catalogLifecycle_.loadTrustedCache(), true);
    }

    [[nodiscard]] client::CatalogRefreshStateLoad
    loadCatalogRefreshState() override
    {
        return dependencies_.catalogRefreshStateStore->load();
    }

    [[nodiscard]] client::CatalogRefreshStateStoreError
    saveCatalogRefreshState(
        const client::CatalogRefreshState& state) override
    {
        return dependencies_.catalogRefreshStateStore->save(state);
    }

private:
    [[nodiscard]] ClientLifecycleSnapshot activationRequestFailure(
        const client::EnrollmentLifecycleError error, const client::ClientApiError apiError)
    {
        return describe({.error = error, .apiError = apiError,
            .state = lifecycle_.state(),
            .identityReactivationRequired = identityReactivationRequired_});
    }

    [[nodiscard]] bool currentDeviceCanDiscoverApi()
    {
        if (!agentEncryptionIdentity_) return false;
        const auto pending = dependencies_.pendingEnrollmentStore->load();
        const auto operation = dependencies_.controlOperationJournal->load();
        if (pending.error != client::PendingEnrollmentStoreError::NotFound ||
            (!operation.loaded() &&
                operation.error != client::ClientControlOperationJournalError::NotFound)) return false;
        const auto loaded = dependencies_.credentialStore->load();
        if (!loaded.loaded()) return false;
        return clientApiDiscoveryCredentialsCompatible(*loaded.credentials,
            *agentEncryptionIdentity_) && (!operation.loaded() ||
                clientApiDiscoveryOperationCompatible(*operation.record, *loaded.credentials));
    }

    [[nodiscard]] static profile::SemanticVersion currentVersion() noexcept
    {
        return {.major = version::Major, .minor = version::Minor, .patch = version::Patch};
    }

    [[nodiscard]] static std::string versionText(const profile::SemanticVersion value)
    {
        return std::to_string(value.major) + "." + std::to_string(value.minor) + "." + std::to_string(value.patch);
    }

    [[nodiscard]] client::NoticeContext metadataContext() const
    {
        auto context = lastNoticeContext_;
        context.currentAppVersion = currentVersion();
        if (lastObservedDeviceId_ != policyDeviceId_) context.keys.clear();
        return context;
    }

    [[nodiscard]] static std::optional<std::string> noticeProtocol(const std::string_view protocol)
    {
        if (protocol.starts_with("wg_")) return "wireguard";
        if (protocol.starts_with("hy2_")) return "hysteria2";
        if (protocol.starts_with("openvpn")) return "openvpn";
        if (protocol == "wireguard" || protocol == "amneziawg" || protocol == "hysteria2" ||
            protocol == "xray" || protocol == "xray_client" || protocol == "vless" ||
            protocol == "vmess" || protocol == "trojan" ||
            protocol == "shadowsocks" || protocol == "vless_tls") return std::string(protocol);
        return std::nullopt;
    }

    [[nodiscard]] bool preparePolicyIdentity()
    {
        auto loaded = dependencies_.credentialStore->load();
        if (!loaded.loaded() || !profile::storage::isCanonicalUuid(loaded.credentials->deviceId) ||
            !profile::storage::isCanonicalUuid(loaded.credentials->profileId)) return false;
        if (policyDeviceId_ != loaded.credentials->deviceId) {
            policyDeviceId_ = loaded.credentials->deviceId;
            policyConfig_.reset();
            policyDocument_.clear();
            policyEtag_.clear();
            policyOrigins_.clear();
            policyCacheError_ = profile::ManifestCacheError::None;
            lastPolicySnapshot_ = {};
            if (signedOriginIndex_) moveToOrigin(originIndex_);
            policyTrust_ = std::make_unique<client::SignedPolicyTrustService>(
                client::SignedPolicyTrustPolicy{.currentClientVersion = currentVersion(), .deviceId = policyDeviceId_},
                trustedSigningKeys(), *dependencies_.policyVersionStore, wallClock_);
        }
        return true;
    }

    void acceptPolicyConfig(const client::ClientConfig& config)
    {
        // Revalidation/304 of one immutable signed revision cannot extend its
        // monotonic lifetime after a local wall-clock adjustment.
        if (!policyConfig_ || policyConfig_->version != config.version) {
            policyFreshUntil_ = std::chrono::steady_clock::now() +
                (std::max)(std::chrono::system_clock::duration::zero(), config.expiresAt - wallClock_.now());
        }
        policyConfig_ = config;
    }

    [[nodiscard]] ClientPolicySnapshot policySnapshot() const
    {
        if (!policyConfig_) return lastPolicySnapshot_;
        const auto now = wallClock_.now();
        const bool fresh = now < policyConfig_->expiresAt && std::chrono::steady_clock::now() < policyFreshUntil_;
        ClientPolicySnapshot snapshot{
            .available = true, .fresh = fresh,
            .restricted = currentVersion() < policyConfig_->minVersion ||
                std::ranges::find(policyConfig_->blockedVersions, currentVersion()) != policyConfig_->blockedVersions.end(),
            .updateRecommended = fresh && policyConfig_->updateRecommended(currentVersion()),
            .minimumVersion = versionText(policyConfig_->minVersion),
            .recommendedVersion = versionText(policyConfig_->recommendedVersion),
            .expiresAt = policyConfig_->expiresAt,
            .freshnessRemaining = std::chrono::duration_cast<std::chrono::milliseconds>(
                (std::max)(std::chrono::steady_clock::duration::zero(), policyFreshUntil_ - std::chrono::steady_clock::now())),
            .freshnessDeadline = policyFreshUntil_,
            .cacheError = policyCacheError_,
        };
        snapshot.apiEndpoints = policyConfig_->apiEndpoints;
        // Retain signed feed identity through expiry or an offline refresh.
        // The bridge separately requires a fresh, durable policy lease before
        // it can request metadata or expose the cached release action.
        snapshot.updateFeed = policyConfig_->updateFeed;
        snapshot.updateDeviceId = policyDeviceId_;
        if (fresh) {
            for (const auto& [name, flag] : policyConfig_->flags) {
                (void)flag;
                snapshot.flags.emplace(name, !snapshot.restricted && policyConfig_->flagEnabled(name, policyDeviceId_, now));
            }
            if (policyCacheError_ == profile::ManifestCacheError::None) {
                for (const auto& supportUrl : {policyConfig_->support.tg, policyConfig_->support.web}) {
                    if (!supportUrl) continue;
                    const auto origin = client::noticeActionOrigin(*supportUrl);
                    if (origin && std::ranges::find(snapshot.trustedNoticeActionOrigins, *origin) ==
                        snapshot.trustedNoticeActionOrigins.end()) {
                        snapshot.trustedNoticeActionOrigins.push_back(*origin);
                    }
                }
            }
        }
        return snapshot;
    }

    [[nodiscard]] ClientPolicySnapshot policyFailure(const client::ClientApiError error) const
    {
        auto snapshot = policySnapshot();
        snapshot.apiError = error;
        return snapshot;
    }

    bool moveToSignedOrigin(const std::size_t index)
    {
        if (dependencies_.pendingEnrollmentStore->load().loaded()) {
            return false;
        }
        if (index >= policyOrigins_.size()) return false;
        const auto& endpoint = policyOrigins_[index];
        // An unhonorable pin never becomes an unpinned request to that URL.
        if (api_.setSignedOrigin(endpoint.url, endpoint.pin) && lifecycle_.setApiOrigin(endpoint.url)) {
            signedOriginIndex_ = index;
            return true;
        }
        return false;
    }

    bool selectPreferredPolicyOrigin()
    {
        for (std::size_t index = 0U; index < policyOrigins_.size(); ++index) {
            if (moveToSignedOrigin(index)) return true;
        }
        return false;
    }

    void applyPolicyOrigins(const bool /*fresh*/)
    {
        // An expired authenticated policy still proves these routing hints
        // and their SPKI pins. It grants no expired feature or profile rights.
        if (!policyConfig_) {
            if (signedOriginIndex_) moveToOrigin(originIndex_);
            policyOrigins_.clear();
            return;
        }
        if (!policyOrigins_.empty() && policyOriginVersion_ == policyConfig_->version) return;
        if (signedOriginIndex_) moveToOrigin(originIndex_);
        policyOrigins_ = policyConfig_->apiEndpoints;
        std::stable_sort(policyOrigins_.begin(), policyOrigins_.end(),
            [](const auto& left, const auto& right) { return left.priority < right.priority; });
        policyOriginVersion_ = policyConfig_->version;
        if (!policyOrigins_.empty()) (void)selectPreferredPolicyOrigin();
    }

    [[nodiscard]] ClientLifecycleSnapshot recoverAtStartup()
    {
        ScopedOperationDeadline operation(api_, operationControl_, std::chrono::seconds(30));
        restorePendingOrigin();
        const ScopedApiTunnelRoute routeScope(api_, bootstrap::ClientApiUdpOnly);
        if (bootstrap::ClientApiUdpOnly) {
            // Local journals and control-plane recovery remain available
            // without a usable agent/tunnel snapshot.
            (void)captureApiTunnelRoute();
        }
        if (dependencies_.pendingEnrollmentStore->load().loaded() && dependencies_.credentialStore->load().loaded()) {
            if (auto unavailable = refreshAgentBootContext()) return std::move(*unavailable);
        }
        auto finalized = lifecycle_.recoverCommittedEnrollment();
        if (finalized.error != client::EnrollmentLifecycleError::NoPendingEnrollment)
            return describe(std::move(finalized));
        auto result = lifecycle_.recoverAtStartup();
        if (result.error ==
                client::EnrollmentLifecycleError::
                    CredentialStoreFailure &&
            result.credentialStoreError ==
                client::DeviceCredentialStoreError::NotFound &&
            result.state == client::EnrollmentState::Unenrolled) {
            return {
                .state = client::EnrollmentState::Unenrolled,
            };
        }
        return describe(std::move(result));
    }

    [[nodiscard]] static bool bootBoundProfileRefused(
        const ClientLifecycleSnapshot& snapshot) noexcept
    {
        return (snapshot.state == client::EnrollmentState::EnrolledOnline ||
                   snapshot.state == client::EnrollmentState::EnrolledOffline) &&
            snapshot.error == client::EnrollmentLifecycleError::None &&
            snapshot.activationError ==
                client::ProfileActivationError::AgentRejected &&
            (snapshot.agentError == agent::LocalAgentError::ClockUntrusted ||
                snapshot.agentError == agent::LocalAgentError::ProfileExpired ||
                snapshot.agentError == agent::LocalAgentError::ProfileNotYetValid);
    }

    [[nodiscard]] static bool deferCachedProfileActivation(ClientLifecycleSnapshot& snapshot) noexcept
    {
        const bool enrolled = snapshot.state == client::EnrollmentState::EnrolledOnline ||
            snapshot.state == client::EnrollmentState::EnrolledOffline;
        snapshot.cachedProfileRetryPending = enrolled &&
            snapshot.error == client::EnrollmentLifecycleError::None &&
            ((snapshot.activationError == client::ProfileActivationError::AgentRejected &&
                snapshot.agentError == agent::LocalAgentError::ClockUntrusted) ||
             (snapshot.activationError == client::ProfileActivationError::AgentUnavailable &&
                snapshot.agentError == agent::LocalAgentError::Unavailable));
        return snapshot.cachedProfileRetryPending;
    }

    [[nodiscard]] bool captureApiTunnelRoute() noexcept
    {
        // The tuple is frozen for the entire operation, including a token
        // refresh preceding GET /profile. A disappearing tunnel never turns
        // that in-flight operation into an underlay request.
        try {
            (void)api_.setTunnelRoute(true);
            auto captured = captureClientApiTunnelRoute(*dependencies_.agentClient);
            return captured.available && api_.setTunnelRoute(captured.required, std::move(captured.route));
        } catch (...) {
            try { (void)api_.setTunnelRoute(true); } catch (...) { }
            return false;
        }
    }

    [[nodiscard]] std::optional<ClientLifecycleSnapshot> refreshAgentBootContext()
    {
        const auto capabilities = loadAgentCapabilities(*dependencies_.agentClient);
        const auto cause = configuredProfileBootContextError(capabilities);
        if (cause != agent::LocalAgentError::None) {
            // The profile contract requires a fresh service boot binding.
            // Missing IPC is a local failure, not a malformed API request.
            (void)api_.setProfileBootContext({}, std::nullopt);
            return ClientLifecycleSnapshot{
                .state = lifecycle_.state(),
                .activationError = client::ProfileActivationError::AgentUnavailable,
                .agentError = cause,
            };
        }
        if (!api_.setProfileBootContext(*capabilities.profileBootId,
                capabilities.profileBootElapsedMilliseconds)) {
            return ClientLifecycleSnapshot{
                .state = lifecycle_.state(),
                .activationError = client::ProfileActivationError::AgentProtocolMismatch,
                .agentError = agent::LocalAgentError::ProtocolVersionMismatch,
            };
        }
        agentCapabilities_ = capabilities;
        agentCapabilitiesCapturedAt_ = std::chrono::steady_clock::now();
        return std::nullopt;
    }

    [[nodiscard]] ClientLifecycleSnapshot describe(
        client::EnrollmentLifecycleResult result)
    {
        const bool committedProfile = result.succeeded() && result.manifest.has_value() &&
            (result.state == client::EnrollmentState::EnrolledOnline ||
             result.state == client::EnrollmentState::EnrolledOffline);
        if (result.succeeded() && result.manifest) {
            if (result.manifest->profileId != lastObservedProfileId_ ||
                result.manifest->deviceId != lastObservedDeviceId_) {
                // Memory-only renewal hints belong to one enrolled identity.
                // Persistent profile/epoch antirollback state is never reset.
                lastObservedProfileId_ = result.manifest->profileId;
                lastObservedDeviceId_ = result.manifest->deviceId;
                lastObservedManifestVersion_ = 0U;
                renewal_ = {};
            }
            lastObservedManifestVersion_ = (std::max)(
                lastObservedManifestVersion_, result.manifest->version);
            lastNoticeContext_.keys.clear();
            for (const auto& candidate : result.manifest->candidates) {
                // A signed region is not an exit code. Until the server emits
                // an exact signed exit identity, exit-targeted notices remain
                // hidden; global/entry/protocol targets still work.
                lastNoticeContext_.keys.push_back({
                    .entry = candidate.entryCode.empty() ? std::nullopt : std::optional(candidate.entryCode),
                    .exit = std::nullopt,
                    .protocol = noticeProtocol(candidate.protocol),
                });
            }
        } else if (result.state == client::EnrollmentState::Unenrolled) {
            lastNoticeContext_.keys.clear();
        }
        const auto operatorProbe = signedOriginIndex_ && *signedOriginIndex_ < policyOrigins_.size()
            ? configuredOperatorEgressProbe(policyOrigins_[*signedOriginIndex_].url, {}, policyOrigins_[*signedOriginIndex_].pin)
            : configuredOperatorEgressProbe(keyOriginAt(originIndex_), bootstrap::ClientApiTlsLeafSha256,
                configuredClientApiSpkiPin(bootstrap::ClientApiTlsSpkiSha256));
        activation_.setOperatorEgressProbe(operatorProbe);
        auto snapshot = snapshotFrom(
            std::move(result), activation_, renewal_, agentCapabilities_, agentCapabilitiesCapturedAt_);
        const auto pending = dependencies_.pendingEnrollmentStore->load();
        snapshot.pendingEnrollment = !committedProfile && pending.loaded();
        if (snapshot.pendingEnrollment) snapshot.pendingAccessKeyId = pending.pending->accessKeyId;
        identityReactivationRequired_ = snapshot.identityReactivationRequired;
        apiDiscoveryRequired_ = !snapshot.identityReactivationRequired &&
            snapshot.state != client::EnrollmentState::Unenrolled &&
            snapshot.state != client::EnrollmentState::Revoked &&
            snapshot.apiError != client::ClientApiError::Revoked &&
            (apiDiscoveryRequired_ ||
                (bootstrapOrigins_.origins.empty() && policyOrigins_.empty())) &&
            currentDeviceCanDiscoverApi();
        if (apiDiscoveryRequired_) {
            snapshot.apiDiscoveryRequired = true;
            snapshot.state = client::EnrollmentState::RecoveryRequired;
            snapshot.error = client::EnrollmentLifecycleError::SessionUnavailable;
            snapshot.profileReady = false;
        }
        snapshot.credentialIdentityEvaluated = true;
        if (snapshot.state != client::EnrollmentState::Revoked &&
            snapshot.state != client::EnrollmentState::Unenrolled &&
            snapshot.apiError != client::ClientApiError::Revoked) {
            const auto loaded = dependencies_.credentialStore->load();
            if (loaded.loaded() && profile::storage::isCanonicalUuid(loaded.credentials->deviceId) &&
                profile::storage::isCanonicalUuid(loaded.credentials->profileId)) {
                snapshot.enrolledDeviceId = loaded.credentials->deviceId;
            }
        }
        return withLocalEnrollmentRecovery(std::move(snapshot));
    }

    [[nodiscard]] ClientLifecycleSnapshot withLocalEnrollmentRecovery(ClientLifecycleSnapshot snapshot)
    {
        if (snapshot.state != client::EnrollmentState::RecoveryRequired ||
            snapshot.error == client::EnrollmentLifecycleError::None || snapshot.profileReady ||
            snapshot.initializationFailure || snapshot.serviceUnavailable || snapshot.storageUnavailable) return snapshot;
        const auto credentials = dependencies_.credentialStore->load();
        const auto pending = dependencies_.pendingEnrollmentStore->load();
        const auto control = dependencies_.controlOperationJournal->load();
        snapshot.localEnrollmentResetRequired = localEnrollmentRequiresFreshAccount(
            credentials, pending, control, agentEncryptionIdentity_, dependencies_.requireAgentEncryptionIdentity);
        if (snapshot.localEnrollmentResetRequired) {
            snapshot.identityReactivationRequired = false;
            snapshot.apiDiscoveryRequired = false;
            snapshot.credentialIdentityEvaluated = false;
            snapshot.enrolledDeviceId.clear();
        }
        return snapshot;
    }

    ConfiguredClientLifecycleDependencies dependencies_;
    bool identityReactivationRequired_{false};
    bool apiDiscoveryRequired_{false};
    ConfiguredClientBootstrapOrigins bootstrapOrigins_;
    std::size_t originIndex_{0};
    std::uint64_t lastObservedManifestVersion_{0U};
    std::string lastObservedProfileId_;
    std::string lastObservedDeviceId_;
    agent::LocalAgentCapabilities agentCapabilities_;
    std::chrono::steady_clock::time_point agentCapabilitiesCapturedAt_;
    std::optional<agent::AgentEncryptionIdentity>
        agentEncryptionIdentity_;
    client::QtNetworkClientApi api_;
    profile::FileManifestCache manifestCache_;
    client::ProfileActivationRenewalState renewal_;
    profile::FileManifestCache catalogCache_;
    profile::FileManifestCache policyCache_;
    std::unique_ptr<client::SignedPolicyTrustService> policyTrust_;
    std::optional<client::ClientConfig> policyConfig_;
    ClientPolicySnapshot lastPolicySnapshot_;
    profile::ManifestCacheError policyCacheError_{profile::ManifestCacheError::None};
    std::chrono::steady_clock::time_point policyFreshUntil_;
    std::string policyDeviceId_;
    std::string policyDocument_;
    std::string policyEtag_;
    std::vector<client::PolicyApiEndpoint> policyOrigins_;
    std::optional<std::size_t> signedOriginIndex_;
    bool sessionDoorFailed_{false};
    std::uint64_t policyOriginVersion_{0U};
    profile::SystemWallClock wallClock_;
    client::OpenSslRequestIdGenerator requestIds_;
    profile::CatalogTrustService catalogTrust_;
    client::CatalogLifecycle catalogLifecycle_;
    client::ProfileLifecycle profileLifecycle_;
    client::ProfileActivationBridge activation_;
    client::SystemClientClock clientClock_;
    client::EnrollmentLifecycle lifecycle_;
    ConfiguredLocalNetworksRoster localNetworksRoster_;
    std::unique_ptr<SignedClientMetadataRuntime> metadataRuntime_;
    std::unique_ptr<SignedSubscriptionRuntime> subscriptionRuntime_;
    std::unique_ptr<SignedClientDevicesRuntime> devicesRuntime_;
    client::ClientApiError devicesTransportError_{client::ClientApiError::None};
    client::ClientApiError subscriptionTransportError_{client::ClientApiError::None};
    client::ClientApiError metadataTransportError_{client::ClientApiError::None};
    client::NoticeContext lastNoticeContext_;
    DiagnosticUiFence diagnosticFence_;
    diagnostics::LocalDiagnosticProtocol diagnosticProtocol_{diagnostics::LocalDiagnosticProtocol::None};
    client::ClientApiRequestControl diagnosticControl_;
    client::ClientApiRequestControl operationControl_;
    std::optional<agent::ConnectionDiagnosticCapabilities> diagnosticCapabilities_;
    std::unique_ptr<DiagnosticsAgentBridge> diagnosticsAgent_;
    std::unique_ptr<DiagnosticsSubmissionRuntime> diagnosticsRuntime_;
    // Entry control (item 14): where this device's entries switch the exit
    // themselves, kept on disk for the time the Client API is unreachable.
    std::optional<client::EntryControlDiscovery> entryControl_;
    std::optional<std::chrono::steady_clock::time_point> entryControlCheckedAt_;
};

} // namespace

bool ConfiguredClientLifecycleDependencies::valid() const noexcept
{
    return !rootDirectory.empty() && agentClient && credentialStore &&
        pendingEnrollmentStore && controlOperationJournal &&
        profileVersionStore && profileVersionReset &&
        catalogVersionStore && policyVersionStore && catalogRefreshStateStore;
}

std::unique_ptr<IClientLifecycleRuntime>
makeConfiguredClientLifecycleRuntime(
    ConfiguredClientLifecycleDependencies dependencies)
{
    if (!dependencies.valid()) {
        return {};
    }
    auto capabilities = loadAgentCapabilities(*dependencies.agentClient);
    const auto capabilitiesCapturedAt = std::chrono::steady_clock::now();
    if (!capabilities.available) {
        return makeCachedSubscriptionOnlyRuntime(CachedSubscriptionOnlyConfiguration{
            .rootDirectory = dependencies.rootDirectory,
            .signingKeys = trustedSigningKeys(),
            .currentClientVersion = {.major = version::Major, .minor = version::Minor, .patch = version::Patch},
            .storageMutationAdmission = dependencies.storageMutationAdmission,
        }, std::move(dependencies.credentialStore), std::move(dependencies.policyVersionStore));
    }
    return std::make_unique<ConfiguredClientLifecycleRuntime>(
        std::move(dependencies), std::move(capabilities), capabilitiesCapturedAt);
}

} // namespace devour::app
