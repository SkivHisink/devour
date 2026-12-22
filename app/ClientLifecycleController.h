#pragma once

#include "agent/LocalAgentContract.h"
#include "agent/LocalAgentVpnAgent.h"
#include "client/CatalogLifecycle.h"
#include "client/CatalogRefreshStateStore.h"
#include "client/ClientApi.h"
#include "client/DeviceCredentialStore.h"
#include "client/EnrollmentLifecycle.h"
#include "client/PendingEnrollmentStore.h"
#include "client/ProfileActivation.h"
#include "client/ProfileLifecycle.h"
#include "client/SignedProfileImportFile.h"
#include "client/SignedPolicy.h"
#include "failover/FailoverStateStore.h"
#include "failover/FailoverControllerLease.h"
#include "failover/FailoverTypes.h"
#include "failover/NetworkScope.h"
#include "app/SignedClientMetadataRuntime.h"
#include "app/SignedSubscriptionRuntime.h"
#include "app/SignedClientDevicesRuntime.h"
#include "client/PairingLifecycle.h"
#include "app/DiagnosticsUiSnapshot.h"
#include <stop_token>

#include <QElapsedTimer>
#include <QObject>
#include <QString>
#include <QStringList>
#include <QThread>
#include <QTimer>
#include <QUrl>
#include <QVariantMap>

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace devour::app {

class ClientAccounts;

// Thrown while composing a lifecycle runtime when the local privileged VPN
// service cannot be used: not installed, not running, or an incompatible
// version. Reported as "service_unavailable", not as a storage failure.
class LocalVpnServiceUnavailable final : public std::runtime_error {
public:
    explicit LocalVpnServiceUnavailable(agent::LocalAgentError error = agent::LocalAgentError::Unavailable)
        : std::runtime_error("local VPN service unavailable"), error_(error)
    {
    }
    [[nodiscard]] agent::LocalAgentError error() const noexcept { return error_; }
private:
    agent::LocalAgentError error_;
};

class ClientStorageUnavailable final : public std::runtime_error {
public:
    ClientStorageUnavailable() : std::runtime_error("client account storage unavailable") {}
};

// Directory metadata of one entry from the verified manifest.
struct EntryDisplayLabel {
    std::string displayName;
    std::string city;
    profile::ServerDescription description;
    std::string countryCode;
    std::string pingHost;

    [[nodiscard]] bool operator==(const EntryDisplayLabel&) const = default;
};

// Verified cached metadata for presentation while the agent admits the exact
// profile. It deliberately carries no usable profile binding or policy.
struct CachedConnectionPresentation {
    std::vector<failover::Candidate> candidates;
    std::string exitRegion;
    std::map<std::string, EntryDisplayLabel> entryLabels;
};

struct ClientLifecycleSnapshot {
    client::EnrollmentState state{client::EnrollmentState::Unenrolled};
    client::EnrollmentLifecycleError error{
        client::EnrollmentLifecycleError::None};
    client::ClientApiError apiError{client::ClientApiError::None};
    client::DeviceCredentialStoreError credentialStoreError{
        client::DeviceCredentialStoreError::None};
    client::PendingEnrollmentStoreError pendingEnrollmentStoreError{
        client::PendingEnrollmentStoreError::None};
    client::ClientControlOperationJournalError controlOperationJournalError{
        client::ClientControlOperationJournalError::None};
    client::ProfileLifecycleError profileError{
        client::ProfileLifecycleError::None};
    client::ProfileActivationError activationError{
        client::ProfileActivationError::None};
    agent::LocalAgentError agentError{
        agent::LocalAgentError::None};
    client::CatalogLifecycleError catalogError{
        client::CatalogLifecycleError::None};
    client::ClientApiError catalogApiError{
        client::ClientApiError::None};
    profile::CatalogError catalogTrustError{
        profile::CatalogError::None};
    profile::ManifestCacheError catalogCacheError{
        profile::ManifestCacheError::None};
    client::CatalogSource catalogSource{
        client::CatalogSource::None};
    std::vector<std::string> catalogProtocols;
    std::optional<agent::LocalAgentVpnProfileBinding>
        connectionProfile;
    std::vector<failover::Candidate>
        connectionCandidates;
    std::optional<failover::FailoverPolicy>
        connectionPolicy;
    // Exit region of the verified manifest's exit policy, for display only.
    std::string connectionExitRegion;
    // Entry code -> optional display labels, for display only.
    std::map<std::string, EntryDisplayLabel> connectionEntryLabels;
    // The verified manifest's soft deadline. Agent deadlines independently
    // govern new connections and existing-session continuation.
    std::optional<std::chrono::system_clock::time_point>
        profileRefreshAfter;
    bool profileReady{false};
    bool catalogEvaluated{false};
    bool catalogReady{false};
    bool initializationFailure{false};
    // An authenticated enrollment is on file. It can be retired locally even
    // if an older agent identity prevents resuming it. Separates
    // "the key was accepted and provisioning stopped half way" from every other
    // reason a device ends up in recovery, which decides both what the user is
    // told and whether there is anything to offer them.
    bool pendingEnrollment{false};
    std::string pendingAccessKeyId;
    // Local secure records cannot safely resume this enrollment. An explicit
    // valid access key uses a separate account, retaining the old ciphertext.
    bool localEnrollmentResetRequired{false};
    // Refines initializationFailure: the local VPN service is unavailable.
    bool serviceUnavailable{false};
    bool storageUnavailable{false};
    // Authenticated local credential identity is independent of profile
    // activation and is never authority to admit a VPN connection.
    bool credentialIdentityEvaluated{false};
    std::string enrolledDeviceId;
    // A valid current-user legacy record cannot be used by this agent. The
    // owner may explicitly enroll again; no stored record is deleted first.
    bool identityReactivationRequired{false};
    // Authenticated existing credentials match the current agent, but no
    // bootstrap origin or signed endpoint cache is available. A key supplies
    // discovery addresses; the runtime preserves the enrolled identity.
    bool apiDiscoveryRequired{false};
    bool pendingDeactivation{false};
    std::optional<std::chrono::milliseconds> retryAfter;
    std::optional<CachedConnectionPresentation> cachedConnection;
    bool cachedProfileRetryPending{false};
};

struct CatalogRefreshSnapshot {
    client::CatalogLifecycleError error{
        client::CatalogLifecycleError::None};
    client::ClientApiError apiError{
        client::ClientApiError::None};
    profile::CatalogError trustError{
        profile::CatalogError::None};
    profile::ManifestCacheError cacheError{
        profile::ManifestCacheError::None};
    client::CatalogSource source{
        client::CatalogSource::None};
    std::vector<std::string> protocols;
    std::chrono::system_clock::time_point expiresAt;
    bool ready{false};
    bool startupCache{false};
    bool exitsRefreshFailed{false};
    std::optional<std::chrono::milliseconds> retryAfter;
};

// Only authenticated configuration contributes to available/flags/endpoints.
// A stale previously accepted policy inhibits new risky operations; it never
// asks the agent to tear down an existing tunnel or release its protection.
struct ClientPolicySnapshot {
    bool available{false};
    bool fresh{false};
    bool restricted{false};
    bool updateRecommended{false};
    std::string minimumVersion;
    std::string recommendedVersion;
    std::map<std::string, bool> flags;
    std::vector<client::PolicyApiEndpoint> apiEndpoints;
    std::vector<std::string> trustedNoticeActionOrigins;
    std::chrono::system_clock::time_point expiresAt;
    std::optional<std::chrono::milliseconds> freshnessRemaining;
    // Process-local authority deadline captured by the runtime. Queueing a
    // snapshot for the UI must never restart its remaining monotonic lease.
    std::optional<std::chrono::steady_clock::time_point> freshnessDeadline;
    std::optional<client::PolicyUpdateFeed> updateFeed;
    std::string updateDeviceId;
    client::SignedPolicyError trustError{client::SignedPolicyError::None};
    client::ClientApiError apiError{client::ClientApiError::None};
    profile::ManifestCacheError cacheError{profile::ManifestCacheError::None};
};

struct CatalogRefreshSchedule {
    std::chrono::milliseconds regularInterval{
        std::chrono::minutes(30)};
    std::chrono::milliseconds initialRetry{
        std::chrono::seconds(30)};
    std::chrono::milliseconds maximumRetry{
        std::chrono::minutes(5)};
    std::chrono::milliseconds expirySafetyMargin{
        std::chrono::seconds(30)};
    std::chrono::milliseconds minimumInterval{
        std::chrono::seconds(1)};
    std::chrono::milliseconds eventMinimumInterval{
        std::chrono::seconds(1)};
    std::chrono::milliseconds eventJitterMaximum{
        std::chrono::seconds(30)};
    std::chrono::milliseconds startupJitterMaximum{
        std::chrono::seconds(30)};
};

struct MetadataRefreshSchedule {
    std::chrono::milliseconds regularInterval{std::chrono::minutes(30)};
    std::chrono::milliseconds initialRetry{std::chrono::seconds(30)};
    std::chrono::milliseconds maximumRetry{std::chrono::minutes(5)};
    std::chrono::milliseconds minimumInterval{std::chrono::seconds(1)};
};

using CatalogRefreshJitterSource = std::function<
    std::chrono::milliseconds(std::chrono::milliseconds)>;

enum class ClientPairingOperation { Begin, Resume, Poll, Complete };
struct ClientPairingResult {
    std::optional<client::PairingSnapshot> snapshot;
    client::PairingLifecycleError error{client::PairingLifecycleError::None};
    client::ClientApiError apiError{client::ClientApiError::None};
    std::optional<ClientLifecycleSnapshot> enrollment;
};
class IClientLifecycleRuntime {
public:
    [[nodiscard]] virtual ClientLifecycleSnapshot bootstrap() = 0;
    // Local verification/staging only. Never fetches or renews a profile.
    [[nodiscard]] virtual ClientLifecycleSnapshot restageCachedProfile()
    { return {.state = client::EnrollmentState::RecoveryRequired,
        .error = client::EnrollmentLifecycleError::SessionUnavailable}; }
    // Observation must never replay enrollment, refresh sessions or install a
    // profile. Used by --status and by the explicit edit-another-key barrier.
    [[nodiscard]] virtual ClientLifecycleSnapshot observe()
    { return {.state = client::EnrollmentState::RecoveryRequired,
        .error = client::EnrollmentLifecycleError::SessionUnavailable}; }
    virtual void setEnrollmentRequestControl(const client::ClientApiRequestControl&) {}
    virtual void setOperationRequestControl(const client::ClientApiRequestControl& control)
    { setEnrollmentRequestControl(control); }
    [[nodiscard]] virtual ClientLifecycleSnapshot abandonPendingEnrollment()
    { return {.state = client::EnrollmentState::RecoveryRequired,
        .error = client::EnrollmentLifecycleError::SessionUnavailable}; }
    [[nodiscard]] virtual ClientLifecycleSnapshot activateReplacement(const std::string& key)
    { return activate(key); }
    [[nodiscard]] virtual bool policyRefreshEnabled() const noexcept { return false; }
    [[nodiscard]] virtual ClientPolicySnapshot loadCachedPolicy() { return {}; }
    [[nodiscard]] virtual ClientPolicySnapshot refreshPolicy() { return {}; }
    [[nodiscard]] virtual bool metadataRefreshEnabled() const noexcept { return false; }
    [[nodiscard]] virtual ClientDevicesResourceSnapshot executeDevices(const ClientDeviceCommand&)
    { return {.apiError=client::ClientApiError::CapabilityUnavailable}; }
    [[nodiscard]] virtual client::ClientApiResult<client::LocalNetworks> executeLocalNetworks(const client::LocalNetworkCommand&)
    { return {.value=client::LocalNetworks{}}; }
    [[nodiscard]] virtual ClientPairingResult executePairing(ClientPairingOperation,const std::string&)
    { return {.apiError=client::ClientApiError::CapabilityUnavailable}; }
    [[nodiscard]] virtual ClientMetadataSnapshot loadCachedMetadata(std::string_view) { return {}; }
    [[nodiscard]] virtual ClientMetadataSnapshot refreshMetadata(std::string_view) { return {}; }
    [[nodiscard]] virtual bool signedSubscriptionRefreshEnabled() const noexcept { return false; }
    [[nodiscard]] virtual ClientSubscriptionResourceSnapshot loadCachedSubscriptionMetadata() { return {}; }
    [[nodiscard]] virtual ClientSubscriptionResourceSnapshot refreshSubscriptionMetadata() { return {}; }
    [[nodiscard]] virtual ClientSubscriptionResourceSnapshot revalidateSubscriptionMetadata() { return refreshSubscriptionMetadata(); }
    [[nodiscard]] virtual bool retryCompositionOnBootstrap() const noexcept { return false; }
    [[nodiscard]] virtual bool diagnosticsEnabled() const noexcept { return false; }
    [[nodiscard]] virtual agent::ProtectionSnapshot protectionStatus() { return {}; }
    [[nodiscard]] virtual agent::ProtectionSnapshot mutateProtection(agent::ProtectionOperation,
        agent::ProtectionMutation, const std::string&) { return {}; }
    virtual void setDiagnosticsContext(const DiagnosticUiFence&, diagnostics::LocalDiagnosticProtocol) {}
    [[nodiscard]] virtual DiagnosticUiSnapshot loadSavedDiagnostics(const DiagnosticUiFence& fence) { return {.fence = fence}; }
    [[nodiscard]] virtual DiagnosticUiSnapshot executeDiagnosticsCommand(
        const DiagnosticUiCommand& command, const client::ClientApiRequestControl&)
    { return std::visit([](const auto& value) { return DiagnosticUiSnapshot{.fence = value.expected}; }, command); }
    // Enrols this device with the account access key the user typed. A runtime
    // that cannot enrol must say so rather than report a state it did not
    // reach, so the default fails closed instead of returning Unenrolled.
    [[nodiscard]] virtual ClientLifecycleSnapshot activate(
        const std::string&)
    {
        return {
            .state = client::EnrollmentState::RecoveryRequired,
            .initializationFailure = true,
        };
    }
    // Finishes an enrolment that was interrupted after the service had already
    // accepted the key.
    //
    // Without this the device is stuck: the key was consumed, so the state is
    // no longer Unenrolled and the interface will not take a key again, while
    // nothing else offers to complete what was started. That is the state a
    // single dropped SSH connection to an entry server leaves behind, and it
    // needs an answer other than reinstalling.
    [[nodiscard]] virtual ClientLifecycleSnapshot recover()
    {
        return {
            .state = client::EnrollmentState::RecoveryRequired,
            .initializationFailure = true,
        };
    }
    // Signs this device out of its key: the service revokes the device (its
    // slot is freed) and the local credentials and profile are removed, so
    // another key can be entered. Unenrolled on success.
    [[nodiscard]] virtual ClientLifecycleSnapshot deactivate()
    {
        return {
            .state = client::EnrollmentState::RecoveryRequired,
            .error = client::EnrollmentLifecycleError::SessionUnavailable,
        };
    }
    [[nodiscard]] virtual ClientLifecycleSnapshot cancelDeactivation()
    { return {.state = client::EnrollmentState::RecoveryRequired,
        .error = client::EnrollmentLifecycleError::SessionUnavailable}; }
    [[nodiscard]] virtual bool
    catalogRefreshEnabled() const noexcept
    {
        return false;
    }
    [[nodiscard]] virtual bool profileRefreshEnabled() const noexcept
    {
        return false;
    }
    // Explicit connection-recovery mutation, separate from observational
    // status reads. Accept only this runtime's enrolled identity and a version
    // it has already observed; repeated older failures cannot lower its floor.
    [[nodiscard]] virtual bool recordConnectionProfileFailure(
        const agent::LocalAgentVpnProfileBinding&) { return false; }
    [[nodiscard]] virtual ClientLifecycleSnapshot refreshProfile()
    {
        return {
            .state = client::EnrollmentState::RecoveryRequired,
            .error = client::EnrollmentLifecycleError::SessionUnavailable,
        };
    }
    // A profile issued after the exit changed: newer than the one in use, or
    // the current one from a service that does not renew it for an exit.
    [[nodiscard]] virtual ClientLifecycleSnapshot refreshProfileAfterExitChange(
        const agent::LocalAgentVpnProfileBinding&) { return refreshProfile(); }
    [[nodiscard]] virtual ClientLifecycleSnapshot importProfile(const std::string&)
    {
        return {.error = client::EnrollmentLifecycleError::SessionUnavailable};
    }
    // Plan and traffic status for an enrolled device. Empty when the read did
    // not happen or failed; a value with available == false when the operator
    // publishes nothing.
    [[nodiscard]] virtual std::optional<client::SubscriptionStatus>
    refreshSubscription()
    {
        return std::nullopt;
    }
    // Exit choice. Empty when the read did not happen or failed.
    [[nodiscard]] virtual bool exitsRefreshEnabled() const noexcept { return false; }
    [[nodiscard]] virtual std::optional<client::DeviceExits> refreshExits()
    {
        return std::nullopt;
    }
    [[nodiscard]] virtual client::ClientApiResult<client::DeviceExits> selectExit(
        const std::string&)
    {
        return {.error = client::ClientApiError::CapabilityUnavailable};
    }
    // The switch for a list the entry served (the API was unreachable):
    // sent to that entry only, never to the API (roadmap item 14).
    [[nodiscard]] virtual client::ClientApiResult<client::DeviceExits> selectExitThroughEntry(
        const std::string&)
    {
        return {.error = client::ClientApiError::CapabilityUnavailable};
    }
    [[nodiscard]] virtual client::SignedProfileImportDocument offlineProfileRequest()
    {
        return {.error = client::SignedProfileImportError::Unavailable};
    }
    [[nodiscard]] virtual CatalogRefreshSnapshot refreshCatalog()
    {
        return {
            .error = client::CatalogLifecycleError::ApiFailure,
            .apiError = client::ClientApiError::InvalidResponse,
        };
    }
    [[nodiscard]] virtual bool
    catalogRefreshStatePersistenceEnabled() const noexcept
    {
        return false;
    }
    [[nodiscard]] virtual CatalogRefreshSnapshot
    loadCachedCatalog()
    {
        return {
            .error = client::CatalogLifecycleError::CacheFailure,
            .cacheError = profile::ManifestCacheError::NotFound,
        };
    }
    [[nodiscard]] virtual client::CatalogRefreshStateLoad
    loadCatalogRefreshState()
    {
        return {};
    }
    [[nodiscard]] virtual client::CatalogRefreshStateStoreError
    saveCatalogRefreshState(
        const client::CatalogRefreshState&)
    {
        return client::CatalogRefreshStateStoreError::InvalidState;
    }
    virtual ~IClientLifecycleRuntime() = default;
};

using ClientLifecycleRuntimeFactory =
    std::function<std::unique_ptr<IClientLifecycleRuntime>()>;
using LocalAgentVpnAgentFactory = std::function<
    std::unique_ptr<failover::IVpnAgent>(
        agent::LocalAgentVpnProfileBinding)>;

struct FailoverPersistenceRuntime {
    std::unique_ptr<failover::IFailoverControllerLease>
        controllerLease;
    std::unique_ptr<failover::INetworkScopeProvider>
        networkScopeProvider;
    std::unique_ptr<failover::INetworkChangeMonitor>
        networkChangeMonitor;
    std::unique_ptr<failover::IFailoverStateStore>
        stateStore;
    std::unique_ptr<failover::IFailoverSessionTimeSource>
        sessionTimeSource;

    [[nodiscard]] bool valid() const noexcept
    {
        return controllerLease != nullptr &&
            networkScopeProvider != nullptr &&
            networkChangeMonitor != nullptr &&
            stateStore != nullptr &&
            sessionTimeSource != nullptr;
    }
};

using FailoverPersistenceRuntimeFactory = std::function<
    std::unique_ptr<FailoverPersistenceRuntime>()>;

// Additive owner-side observation for one explicit exit request. Existing GUI
// state/signals keep their old behavior; generic Online is no completion proof.
struct ExitIntentObservation {
    std::uint64_t sequence{};
    QString requestedCode;
    std::uint64_t accountGeneration{};
    bool pending{};
    bool succeeded{};
    QString reason;
};

// How the exit point is chosen. Automatic and Preferred leave a replacement
// to the operator when the exit fails; Required refuses every other exit.
enum class ExitMode { Automatic, Preferred, Required };

struct ExitPreference {
    ExitMode mode{ExitMode::Automatic};
    // The exit the user picked; empty in Automatic.
    std::string code;
};

// What a required exit admits right now.
struct ExitRequirement {
    std::string code;
    // Entry codes that reach it; empty: every entry does.
    std::vector<std::string> entries;
    // Public codes of the protocols that never leave through another exit.
    // Empty: nothing may connect, and `reason` says why.
    std::vector<std::string> protocols;
    QString reason;
};

// Runtime-only exact callback receipt. It carries no private request bytes and
// does not participate in the shipped GUI property/signal contract.
struct LifecycleWorkflowObservation {
    std::uint64_t sequence{};
    QString effect;
    QString target;
    std::uint64_t accountGeneration{};
    std::uint64_t backendGeneration{};
    bool pending{};
    bool succeeded{};
    bool outcomeUnknown{};
    QString reason;
};

class ClientLifecycleController final : public QObject {
    Q_OBJECT

    Q_PROPERTY(bool configured READ configured CONSTANT)
    Q_PROPERTY(bool policyAvailable READ policyAvailable NOTIFY changed)
    Q_PROPERTY(bool policyBusy READ policyBusy NOTIFY changed)
    Q_PROPERTY(bool policyFresh READ policyFresh NOTIFY changed)
    Q_PROPERTY(bool policyRestricted READ policyRestricted NOTIFY changed)
    Q_PROPERTY(bool policyUpdateRecommended READ policyUpdateRecommended NOTIFY changed)
    Q_PROPERTY(QString policyMinimumVersion READ policyMinimumVersion NOTIFY changed)
    Q_PROPERTY(QString policyRecommendedVersion READ policyRecommendedVersion NOTIFY changed)
    Q_PROPERTY(QString policyError READ policyError NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(QString state READ state NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)
    Q_PROPERTY(bool profileReady READ profileReady NOTIFY changed)
    Q_PROPERTY(bool canImportProfile READ canImportProfile NOTIFY changed)
    Q_PROPERTY(QString profileImportState READ profileImportState NOTIFY changed)
    Q_PROPERTY(QString profileImportError READ profileImportError NOTIFY changed)
    Q_PROPERTY(QString profileImportRequest READ profileImportRequest NOTIFY changed)
    Q_PROPERTY(bool needsAccessKey READ needsAccessKey NOTIFY changed)
    Q_PROPERTY(bool recoverable READ recoverable NOTIFY changed)
    Q_PROPERTY(bool catalogBusy READ catalogBusy NOTIFY changed)
    Q_PROPERTY(bool catalogReady READ catalogReady NOTIFY changed)
    Q_PROPERTY(QString catalogError READ catalogError NOTIFY changed)
    Q_PROPERTY(QString catalogSource READ catalogSource NOTIFY changed)
    Q_PROPERTY(
        QString catalogScheduleError
        READ catalogScheduleError
        NOTIFY changed)
    Q_PROPERTY(
        QStringList catalogProtocols
        READ catalogProtocols
        NOTIFY changed)

public:
    explicit ClientLifecycleController(
        ClientLifecycleRuntimeFactory factory = {},
        QObject* parent = nullptr);
    ClientLifecycleController(
        ClientLifecycleRuntimeFactory factory,
        CatalogRefreshSchedule catalogSchedule,
        QObject* parent = nullptr);
    ClientLifecycleController(
        ClientLifecycleRuntimeFactory factory,
        CatalogRefreshSchedule catalogSchedule,
        CatalogRefreshJitterSource catalogJitterSource,
        QObject* parent = nullptr);
    ~ClientLifecycleController() override;

    ClientLifecycleController(const ClientLifecycleController&) = delete;
    ClientLifecycleController& operator=(
        const ClientLifecycleController&) = delete;

    [[nodiscard]] bool configured() const noexcept;
    [[nodiscard]] bool policyAvailable() const noexcept;
    [[nodiscard]] bool policyBusy() const noexcept;
    [[nodiscard]] bool policyFresh() const noexcept;
    [[nodiscard]] bool policyRestricted() const noexcept;
    [[nodiscard]] bool policyUpdateRecommended() const noexcept;
    [[nodiscard]] QString policyMinimumVersion() const;
    [[nodiscard]] QString policyRecommendedVersion() const;
    [[nodiscard]] QString policyError() const;
    // Typed operator feed identity and its current discovery authority.
    // Expired identity may be retained, with fresh=false and an expired lease,
    // so renewal does not discard a verified release or spend another request.
    [[nodiscard]] ClientPolicySnapshot updateDiscoveryPolicy() const;
    [[nodiscard]] bool policyFlagEnabled(const QString& name) const;
    // Existing capabilities keep their accepted baseline when a policy does
    // not name them. An explicit signed rollout flag may disable new use.
    [[nodiscard]] bool policyAllowsLegacyFeature(const QString& name) const;
    void refreshPolicy();
    [[nodiscard]] bool allowsNoticeAction(std::string_view origin) const noexcept;
    [[nodiscard]] bool metadataEnabled() const noexcept;
    [[nodiscard]] const ClientDevicesResourceSnapshot& devicesSnapshot() const noexcept { return devices_; }
    [[nodiscard]] bool devicesBusy() const noexcept { return devicesBusy_; }
    [[nodiscard]] bool requestDevices(ClientDeviceCommand command);
    [[nodiscard]] bool requestLocalNetworks(client::LocalNetworkCommand command);
    [[nodiscard]] bool localNetworksBusy() const noexcept { return localNetworksBusy_; }
    [[nodiscard]] bool localNetworksEnabled() const noexcept { return !localSourceActive_ && !subscriptionAudience().empty(); }
    [[nodiscard]] const client::ClientApiResult<client::LocalNetworks>& localNetworksSnapshot() const noexcept { return localNetworks_; }
    [[nodiscard]] std::uint64_t localNetworkRoutesRevision() const noexcept { return localNetworkRoutesRevision_; }
    [[nodiscard]] QVariantMap pairingSnapshot() const;
    [[nodiscard]] bool requestPairing(ClientPairingOperation,const QString& code={});
    [[nodiscard]] bool metadataBusy() const noexcept;
    [[nodiscard]] QString metadataLocale() const;
    [[nodiscard]] const ClientMetadataSnapshot& metadataSnapshot() const noexcept;
    void setMetadataLocale(const QString& locale);
    void refreshMetadata();
    // Composition/test seam, configured before start(). Production defaults
    // are bounded; callers cannot lower the one-second network coalescing floor.
    void setMetadataRefreshSchedule(MetadataRefreshSchedule schedule);
    [[nodiscard]] bool subscriptionRefreshEnabled() const noexcept;
    [[nodiscard]] bool signedSubscriptionBusy() const noexcept;
    [[nodiscard]] const ClientSubscriptionResourceSnapshot& subscriptionSnapshot() const noexcept;
    [[nodiscard]] std::string subscriptionAccountScope() const;
    [[nodiscard]] std::string subscriptionAudience() const;
    [[nodiscard]] std::uint64_t subscriptionGeneration() const noexcept;
    void refreshSignedSubscription();
    void setSubscriptionRefreshSchedule(MetadataRefreshSchedule schedule);
    [[nodiscard]] bool diagnosticsEnabled() const noexcept;
    [[nodiscard]] const DiagnosticUiSnapshot& diagnosticsSnapshot() const noexcept;
    [[nodiscard]] DiagnosticUiFence diagnosticsFence() const noexcept;
    [[nodiscard]] bool requestDiagnostics(const DiagnosticUiCommand& command);
    void requestProtectionStatus(quint64 context, quint64 sequence);
    void requestProtectionMutation(agent::ProtectionOperation, agent::ProtectionMutation,
        QString idempotencyKey, quint64 context, quint64 sequence);
    // Cached core context only; never initiates a health read or VPN action.
    void setDiagnosticsRouteContext(std::uint64_t activeGeneration, std::string selectionIdentity,
        diagnostics::LocalDiagnosticProtocol protocol);
    // Cached connection state only: never queries the agent or metadata.
    void setConnectionOnline(bool online) noexcept;
    // Primary admission and its first native proof own the serial agent pipe.
    // Optional API discovery resumes after Online, Stop or a terminal refusal.
    void setConnectionProofPending(bool pending);
    void setWindowVisible(bool visible);
    void setConnectionActive(bool active);
    [[nodiscard]] bool dormant() const noexcept;
    [[nodiscard]] bool busy() const noexcept;
    // Enabling is an admission barrier: queued operator work must drain
    // before user-owned pool keys can replace the agent's staged profile.
    [[nodiscard]] bool localSourceActivationReady() const noexcept;
    [[nodiscard]] bool setLocalSourceActive(bool active, bool resumeOperator = true);
    [[nodiscard]] bool localSourceActive() const noexcept;
    [[nodiscard]] QString state() const;
    [[nodiscard]] QString error() const;
    [[nodiscard]] bool profileReady() const noexcept;
    // A one-shot command line request has no window that outlives the jittered
    // startup catalog or the profile retry backoff. It may ask for the device
    // profile once (a foreground action, like a fresh activation) and wait
    // only while one is genuinely on its way.
    [[nodiscard]] bool profileAcquisitionPending() const noexcept;
    enum class ProfileExpedite { Started, Deferred, Unavailable };
    // Deferred: other refresh work is in flight; ask again once it settles.
    [[nodiscard]] ProfileExpedite expediteProfileAcquisition();
    [[nodiscard]] bool serviceStarting() const noexcept;
    [[nodiscard]] const std::vector<failover::Candidate>& cachedConnectionCandidates() const noexcept;
    [[nodiscard]] const std::string& cachedConnectionExitRegion() const noexcept;
    [[nodiscard]] const std::map<std::string, EntryDisplayLabel>& cachedConnectionEntryLabels() const noexcept;
    [[nodiscard]] bool canImportProfile() const noexcept;
    [[nodiscard]] QString profileImportState() const;
    [[nodiscard]] QString profileImportError() const;
    [[nodiscard]] QString profileImportRequest() const;
    void importProfileText(const QString& document);
    void importProfileFile(const QUrl& file);
    void prepareOfflineProfileRequest();
    [[nodiscard]] bool needsAccessKey() const noexcept;
    // Whether recover() would do anything. The interface offers the action only
    // where this is true, so nobody is invited to press a button that cannot
    // help.
    [[nodiscard]] bool recoverable() const noexcept;
    [[nodiscard]] bool catalogBusy() const noexcept;
    [[nodiscard]] bool catalogReady() const noexcept;
    [[nodiscard]] QString catalogError() const;
    [[nodiscard]] QString catalogSource() const;
    [[nodiscard]] QString catalogScheduleError() const;
    [[nodiscard]] QStringList catalogProtocols() const;
    [[nodiscard]] const std::optional<
        agent::LocalAgentVpnProfileBinding>&
    connectionProfile() const noexcept;
    [[nodiscard]] const std::vector<
        failover::Candidate>&
    connectionCandidates() const noexcept;
    [[nodiscard]] const std::optional<
        failover::FailoverPolicy>&
    connectionPolicy() const noexcept;
    [[nodiscard]] const std::string&
    connectionExitRegion() const noexcept;
    [[nodiscard]] const std::map<std::string, EntryDisplayLabel>&
    connectionEntryLabels() const noexcept;
    // Last plan/traffic status the operator published for this device. Empty
    // until one arrives, and when it publishes none or the device is not
    // enrolled.
    [[nodiscard]] const std::optional<client::SubscriptionStatus>&
    subscription() const noexcept;
    // Exits the operator offers this device; empty when it offers no choice.
    [[nodiscard]] const std::optional<client::DeviceExits>&
    exits() const noexcept;
    [[nodiscard]] bool exitsRefreshing() const noexcept { return exitsRefreshBusy_; }
    [[nodiscard]] bool exitsFromCache() const noexcept { return exitsFromCache_; }
    [[nodiscard]] bool exitBusy() const noexcept;
    [[nodiscard]] QString exitError() const;
    [[nodiscard]] int exitSwitchElapsedSeconds() const noexcept;
    [[nodiscard]] QString pendingExitCode() const;
    void cancelExitSwitch();
    // `automatic`: the app's own pick, which leaves the mode as it is.
    void selectExit(const QString& code, bool automatic = false);
    [[nodiscard]] ExitPreference exitPreference() const;
    // Preferred and Required keep the exit in use now. False when the list
    // cannot support the mode; nothing changes then.
    [[nodiscard]] bool setExitMode(ExitMode mode);
    // Empty unless the user made the exit mandatory and the plan allows it.
    [[nodiscard]] std::optional<ExitRequirement> exitRequirement() const;
    // Asks the operator for the required exit back after it moved the device.
    void returnToRequiredExit(bool userRequested = false);
    // No route to the required exit works: the list or the profile in use may
    // be older than the operator's, so both are read again.
    void setRequiredExitUnreached(bool unreached);
    void scheduleRequiredExitCheck();
    [[nodiscard]] ExitIntentObservation exitIntentObservation() const { return exitIntentObservation_; }
    LifecycleWorkflowObservation beginRuntimeWorkflowObservation(QString effect,QString target);
    [[nodiscard]] LifecycleWorkflowObservation runtimeWorkflowObservation() const
    {
        auto value=runtimeWorkflowObservation_;
        if(value.accountGeneration!=accountGeneration_) {
            value.accountGeneration=accountGeneration_;value.pending=false;value.succeeded=false;
            value.reason=QStringLiteral("account_switched");
        }
        return value;
    }

    void start(bool observational = false);
    // A network/resume hint may accelerate an already authorized bootstrap
    // retry; it never restarts an initialized lifecycle or a key operation.
    void retryInitialization();
    void setInitializationRetrySchedule(std::chrono::milliseconds initialRetry,
        std::chrono::milliseconds maximumRetry);
    void setProfileRetrySchedule(std::chrono::milliseconds initialRetry,
        std::chrono::milliseconds maximumRetry);
    void activate(const QString& accessKey);
    void beginNewAccessKey();
    void suspendBackgroundWork();
    void setMobileApplicationActive(bool active);
    // Test/composition seam. Production is 45s per whole operation, with 5s
    // initial and 2min maximum retry. It cannot be changed after start().
    void setEnrollmentSchedule(std::chrono::milliseconds requestTimeout,
        std::chrono::milliseconds initialRetry, std::chrono::milliseconds maximumRetry);
    // Finishes an interrupted enrolment. Only meaningful in
    // recovery_required; a no-op everywhere else.
    void recover();
    // Whether deactivate() would do anything: an activated (or stuck) device
    // with nothing else in progress.
    [[nodiscard]] bool canDeactivate() const noexcept;
    [[nodiscard]] bool pendingDeactivation() const noexcept { return pendingDeactivation_; }
    void finishDeactivation();
    void cancelDeactivation();
    // Signs this device out when no key is supplied. An explicit replacement
    // activates in an isolated account using the new key's own provider;
    // the previous credentials remain available and require no online revoke.
    // Callers keep the VPN disconnected meanwhile.
    void deactivate(const QString& replacementKey = {});
    void refreshCatalogAfterNetworkEvent();
    // Plan/fleet refusals are revisited slowly and on an explicit window,
    // network, subscription or Connect event; they are never permanent.
    void revalidateProvisioningAfterEvent();
    // A native terminal validity refusal invalidates this exact connection
    // binding. Recovery records its renewal floor before fetching a higher
    // signed revision; repeated health samples coalesce into its retry path.
    void requestProfileRenewalAfterConnectionFailure(
        const agent::LocalAgentVpnProfileBinding& failedProfile);

    // The access keys this device holds, when the platform keeps several.
    // Set once, before start().
    void setAccounts(std::shared_ptr<ClientAccounts> accounts);
    using AccountMutationAdmission = std::function<bool(const std::function<void()>&)>;
    using AccountMutationAdmissionFactory = std::function<AccountMutationAdmission()>;
    // Optional runtime-only fence. One factory result belongs to the entire
    // command, including delayed rollback/removal; it must not acquire fresh
    // authority when those callbacks finish after Stop. The GUI leaves it unset.
    void setAccountMutationAdmission(AccountMutationAdmissionFactory factory);
    // Runtime-only permanent A3 writer admission for auxiliary settings.
    // Account mutation tokens continue to provide their separate A4 fence.
    void setStorageMutationAdmission(AccountMutationAdmission admission);
    [[nodiscard]] const std::shared_ptr<ClientAccounts>& accounts() const noexcept;
    // Whether the active key can change now. A catalog/profile refresh or an
    // exit request of the current key does not block it: the switch supersedes
    // them and their late results are discarded (see accountGeneration_).
    // Only a key operation of its own (activation, sign-out, import, an
    // earlier switch) does. Callers keep the VPN disconnected meanwhile.
    [[nodiscard]] bool canSwitchAccount() const noexcept;
    void switchAccount(const QString& id);
    // Explicit runtime removal: an active account is never deleted or switched implicitly.
    bool removeAccount(const QString& id);
    // Activates another key on this device, next to the ones it holds, and
    // makes it the active one. A key the service refuses leaves the device
    // on its previous key, with the reason in accountError().
    void addAccount(const QString& accessKey);
    [[nodiscard]] QString accountError() const;
    [[nodiscard]] bool canResetSavedAccounts() const noexcept;
    // Explicit local-index recovery only. Platform storage refuses unsafe
    // objects; old encrypted account stores are retained in their own scopes.
    void resetSavedAccounts();

signals:
    void changed();
    void exitsRefreshChanged();
    void exitSwitchProgressChanged();
    // A bootstrap attempt completed, independently of snapshot acceptance.
    void bootstrapFinished();
    // Only an explicit activation/recovery command emits this. Background
    // refresh and startup errors remain available to diagnostics separately.
    void activationFinished(const QString& errorCode);
    // Metadata cannot trigger profile replacement or failover updates.
    void metadataChanged();
    void devicesChanged();
    void localNetworksChanged();
    void pairingChanged();
    void subscriptionChanged();
    void diagnosticsChanged();
    void protectionStatusReceived(agent::ProtectionSnapshot snapshot, quint64 context, quint64 sequence);

private:
    friend struct ClientLifecycleIdleHarness;
    [[nodiscard]] std::chrono::system_clock::time_point refreshWallNow() const;
    [[nodiscard]] std::chrono::steady_clock::time_point refreshSteadyNow() const;
    void updateRefreshActivity(bool wasDormant);
    void refreshForegroundResources();
    void scheduleProfileRenewal(bool attempted = false);
    class Worker;
    void resetDiagnosticsScope(bool deviceChanged);
    void requestSavedDiagnostics();
    void publishDiagnosticResult(DiagnosticUiSnapshot snapshot, const DiagnosticUiFence& expected, std::uint64_t request);
    void startProfileImport(QString document, QUrl file, bool fromFile);
    void finishProfileImport(ClientLifecycleSnapshot snapshot,
        client::SignedProfileImportError error);

    void applySnapshot(
        ClientLifecycleSnapshot snapshot,
        bool preserveCatalog = false,
        bool preserveAccountError = false);
    // `exitProfileDemanded`: the request asked for the profile of a new exit.
    void applyProfileRefreshSnapshot(ClientLifecycleSnapshot snapshot, bool exitProfileDemanded = false,
        std::optional<std::uint64_t> localNetworkRosterRevision = {});
    void requestCachedProfileRetry();
    void applySubscription(client::SubscriptionStatus status);
    void applyExits(client::DeviceExits exits);
    // The exits list (and the chosen one) of the active key survives a
    // restart: shown from disk at once, then replaced by a fresh fetch that
    // does not wait for the catalog schedule.
    void requestExitsRefresh();
    [[nodiscard]] std::optional<client::DeviceExits> loadCachedExits() const;
    void storeCachedExits(const std::optional<client::DeviceExits>& exits) const;
    void storeExitPreference(const std::optional<ExitPreference>& preference) const;
    // Asks once for the profile issued after an exit change: the one in use
    // still carries the addresses of the previous exit.
    void requestExitProfile();
    [[nodiscard]] bool exitProfilePending() const noexcept;
    // `immediate`: after the user's own action (activation, a key change)
    // the plan, exits and catalog are fetched at once; only an app start
    // waits out the startup jitter.
    void requestCatalogBootstrap(bool immediate = false);
    void applyCatalogBootstrap(
        CatalogRefreshSnapshot cacheSnapshot,
        client::CatalogRefreshStateLoad stateLoad,
        bool persistenceEnabled);
    void requestCatalogRefresh();
    void applyCatalogSnapshot(
        CatalogRefreshSnapshot snapshot,
        client::CatalogRefreshStateStoreError guardError,
        bool profileRefreshAttempted);
    void updateCatalogState(
        CatalogRefreshSnapshot snapshot,
        bool requireExpiry);
    void scheduleNextCatalogRefresh(
        const CatalogRefreshSnapshot& snapshot,
        bool profileRefreshAttempted,
        client::CatalogRefreshStateStoreError guardError);
    void scheduleCatalogRefreshAfterEvent();
    void persistCatalogRefreshState(
        std::chrono::milliseconds delay);
    void applyCatalogRefreshStateSave(
        client::CatalogRefreshStateStoreError error);
    void expireCatalogIfNeeded();
    [[nodiscard]] AccountMutationAdmission captureAccountMutationAdmission() const;
    void resetForAccountSwitch();
    void restartOnActiveAccount(std::string removedAccountId, bool removeAccount,
        AccountMutationAdmission mutationAdmission);
    void describeActiveAccount();
    void applyPolicySnapshot(ClientPolicySnapshot snapshot);
    void expirePolicyIfNeeded();
    void requestMetadata(bool cached);
    void resetSignedSubscription();
    void requestSignedSubscription(bool cached);
    void scheduleSubscriptionRefresh();
    void retainSubscriptionAuthority(ClientSubscriptionResourceSnapshot& snapshot,
        const std::string& account, const std::string& audience);
    void resetMetadata();
    void scheduleMetadataRefresh();
    [[nodiscard]] bool backgroundRefreshAllowed() const noexcept;
    void publishActivationResult();
    void startEnrollmentRequest(const QString& key, bool recovery, bool background);
    void finishEnrollmentRequest(std::uint64_t generation, ClientLifecycleSnapshot snapshot);
    void scheduleEnrollmentRetry(bool resuming = false);
    void clearEnrollmentRetryKey();
    void cancelBackgroundRequests();
    [[nodiscard]] client::ClientApiRequestControl backgroundRequestControl() const;
    void requestProfileRetry();
    void scheduleProfileRetry();

    bool configured_{false};
    ClientPolicySnapshot policy_;
    bool policyRefreshEnabled_{false};
    bool policyBusy_{false};
    std::chrono::steady_clock::time_point policyFreshUntil_;
    QTimer policyExpiryTimer_;
    ClientMetadataSnapshot metadata_;
    ClientDevicesResourceSnapshot devices_;
    client::ClientApiResult<client::LocalNetworks> localNetworks_;
    bool localNetworksBusy_{false};
    std::uint64_t localNetworksRequestGeneration_{0U};
    std::uint64_t localNetworkRoutesRevision_{0U};
    std::uint64_t localNetworkRosterRevision_{0U};
    std::optional<std::uint64_t> localNetworkProfileVersionFloor_;
    bool devicesBusy_{false};
    std::uint64_t devicesRequestGeneration_{0U};
    ClientPairingResult pairing_;
    std::uint64_t pairingRequestGeneration_{0U};
    bool pairingBusy_{false};
    bool metadataRefreshEnabled_{false};
    bool metadataBusy_{false};
    bool metadataCacheLoaded_{false};
    QString metadataLocale_{QStringLiteral("ru")};
    std::uint64_t metadataLocaleGeneration_{0};
    MetadataRefreshSchedule metadataSchedule_;
    std::uint32_t metadataRetryAttempt_{0};
    std::chrono::steady_clock::time_point lastMetadataAttempt_;
    std::chrono::steady_clock::time_point metadataRefreshNotBefore_;
    QTimer metadataRefreshTimer_;
    DiagnosticUiSnapshot diagnosticsSnapshot_;
    DiagnosticUiFence diagnosticFence_{1U, 1U, 1U, 0U};
    bool diagnosticsEnabled_{false};
    bool diagnosticBusy_{false};
    bool diagnosticCacheLoaded_{false};
    std::uint64_t diagnosticRequestGeneration_{0U};
    std::stop_source diagnosticStop_;
    std::uint64_t diagnosticActiveGeneration_{0U};
    std::string diagnosticSelectionIdentity_;
    diagnostics::LocalDiagnosticProtocol diagnosticProtocol_{diagnostics::LocalDiagnosticProtocol::None};
    QTimer diagnosticPollTimer_;
    std::optional<std::chrono::steady_clock::time_point> diagnosticDeadline_;
    ClientSubscriptionResourceSnapshot signedSubscription_;
    struct SubscriptionLeaseRecord {
        std::uint64_t version{0};
        std::optional<std::chrono::steady_clock::time_point> metadataDeadline;
        std::optional<std::chrono::steady_clock::time_point> actionableDeadline;
        bool capabilityUnavailable{false};
    };
    // Process-level expiry tombstones survive runtime recomposition, account
    // switches and service recovery. New namespaces fail closed at capacity.
    std::map<std::pair<std::string, std::string>, SubscriptionLeaseRecord> subscriptionLeases_;
    std::string subscriptionAudience_;
    bool subscriptionRefreshEnabled_{false};
    bool signedSubscriptionBusy_{false};
    bool subscriptionCacheLoaded_{false};
    std::uint64_t subscriptionGeneration_{0};
    MetadataRefreshSchedule subscriptionSchedule_;
    std::uint32_t subscriptionRetryAttempt_{0};
    std::chrono::steady_clock::time_point lastSubscriptionAttempt_;
    std::chrono::steady_clock::time_point subscriptionRefreshNotBefore_;
    QTimer subscriptionRefreshTimer_;
    bool busy_{false};
    bool localSourceActive_{false};
    bool bootstrapped_{false};
    bool initializationRetryNeeded_{false};
    bool automaticInitializationRetry_{false};
    std::optional<std::stop_token> bootstrapRequest_;
    std::optional<std::stop_token> mobileCancelledBootstrap_;
    std::chrono::milliseconds initializationInitialRetry_{std::chrono::seconds(2)};
    std::chrono::milliseconds initializationMaximumRetry_{std::chrono::seconds(5)};
    std::uint32_t initializationRetryAttempt_{0U};
    QTimer initializationRetryTimer_;
    bool profileReady_{false};
    CachedConnectionPresentation cachedConnection_;
    bool cachedProfileRetryPending_{false};
    bool cachedProfileRetryBusy_{false};
    std::uint32_t cachedProfileRetryAttempt_{0U};
    QTimer cachedProfileRetryTimer_;
    bool connectionOnline_{false};
    bool windowVisible_{true};
    bool connectionActive_{false};
    std::function<std::chrono::system_clock::time_point()> refreshWallClock_;
    std::function<std::chrono::steady_clock::time_point()> refreshSteadyClock_;
    std::chrono::steady_clock::time_point lastCatalogSuccess_;
    std::chrono::steady_clock::time_point lastMetadataSuccess_;
    std::chrono::steady_clock::time_point lastSubscriptionSuccess_;
    QTimer profileRenewalTimer_;
    bool pendingEnrollment_{false};
    std::string pendingAccessKeyId_;
    bool localEnrollmentResetRequired_{false};
    bool pendingDeactivation_{false};
    bool observational_{false};
    bool backgroundSuspended_{false};
    bool connectionProofPending_{false};
    unsigned connectionProofDeferredRefreshes_{0U};
    bool optionalMetadataSuspended_{false};
    QTimer optionalMetadataResumeTimer_;
    bool keyEditing_{false};
    bool keyResetInFlight_{false};
    bool enrollmentRequestInFlight_{false};
    bool enrollmentForeground_{false};
    bool enrollmentTimedOut_{false};
    std::uint64_t enrollmentGeneration_{0U};
    std::stop_source enrollmentStop_;
    std::chrono::milliseconds enrollmentTimeout_{std::chrono::seconds(45)};
    std::chrono::milliseconds enrollmentInitialRetry_{std::chrono::seconds(5)};
    std::chrono::milliseconds enrollmentMaximumRetry_{std::chrono::minutes(2)};
    std::uint32_t enrollmentRetryAttempt_{0U};
    std::chrono::steady_clock::time_point enrollmentRetryNotBefore_;
    bool pendingEnrollmentRetryAfter_{false};
    QString enrollmentRetryKey_;
    std::optional<std::chrono::steady_clock::time_point> enrollmentRetryKeyDeadline_;
    QTimer enrollmentDeadlineTimer_;
    QTimer enrollmentRetryTimer_;
    // A valid enrolled runtime may need a fresh boot-bound profile before
    // it can publish a usable binding. Keep its guarded retry authority
    // separate from the normalized recovery_required presentation state.
    bool enrolledRefreshAuthorized_{false};
    bool catalogRefreshEnabled_{false};
    bool catalogScheduleInitialized_{false};
    std::chrono::steady_clock::time_point profileScheduleNotBefore_;
    bool profileRefreshEnabled_{false};
    bool profileRefreshFailed_{false};
    bool profileRetryBusy_{false};
    std::optional<agent::LocalAgentVpnProfileBinding> connectionProfileFailure_;
    bool catalogProfileInFlight_{false};
    bool exitsRefreshBusy_{false};
    std::stop_source backgroundStop_;
    std::chrono::milliseconds profileInitialRetry_{std::chrono::seconds(5)};
    std::chrono::milliseconds profileMaximumRetry_{std::chrono::seconds(60)};
    std::uint32_t profileRetryAttempt_{0U};
    QTimer profileRetryTimer_;
    std::chrono::steady_clock::time_point apiRetryNotBefore_;
    bool catalogBusy_{false};
    bool catalogBootstrapImmediate_{false};
    bool catalogReady_{false};
    std::optional<agent::LocalAgentVpnProfileBinding>
        connectionProfile_;
    std::vector<failover::Candidate>
        connectionCandidates_;
    std::optional<failover::FailoverPolicy>
        connectionPolicy_;
    std::string connectionExitRegion_;
    std::map<std::string, EntryDisplayLabel> connectionEntryLabels_;
    std::optional<client::SubscriptionStatus> subscription_;
    std::optional<client::DeviceExits> exits_;
    bool exitsFromCache_{false};
    // The profile in use when the exit changed, until a newer one arrives.
    std::optional<agent::LocalAgentVpnProfileBinding> exitProfileFloor_;
    bool exitProfileAskedAgain_{false};
    std::optional<std::chrono::steady_clock::time_point> requiredExitRetryAt_;
    bool requiredExitUnreached_{false};
    std::optional<std::chrono::steady_clock::time_point> requiredExitCheckedAt_;
    // Reads the list again while the required exit is missing.
    QTimer requiredExitTimer_;
    bool exitBusy_{false};
    std::stop_source exitSwitchStop_;
    QElapsedTimer exitSwitchElapsed_;
    QTimer exitSwitchProgressTimer_;
    QString exitError_;
    QString state_;
    QString error_;
    QString profileImportState_{QStringLiteral("idle")};
    QString profileImportError_{QStringLiteral("none")};
    QString profileImportRequest_;
    int profileImportResumeDelayMs_{1000};
    QString catalogError_{QStringLiteral("not_evaluated")};
    QString catalogSource_{QStringLiteral("none")};
    QString catalogScheduleError_{QStringLiteral("disabled")};
    QStringList catalogProtocols_;
    std::chrono::system_clock::time_point catalogExpiresAt_;
    std::optional<std::chrono::system_clock::time_point>
        profileRefreshAfter_;
    CatalogRefreshSchedule catalogSchedule_;
    std::uint32_t catalogRetryAttempt_{0};
    bool catalogRefreshStatePersistenceEnabled_{false};
    bool catalogRetryPending_{false};
    std::chrono::steady_clock::time_point catalogNextAttempt_;
    client::CatalogRefreshStateStoreError lastCatalogGuardError_{client::CatalogRefreshStateStoreError::None};
    std::chrono::steady_clock::time_point
        lastCatalogAttempt_;
    std::chrono::steady_clock::time_point
        catalogEventEligibleAt_;
    bool catalogEventPending_{false};
    CatalogRefreshJitterSource catalogJitterSource_;
    QTimer catalogRefreshTimer_;
    std::shared_ptr<ClientAccounts> accounts_;
    AccountMutationAdmissionFactory accountMutationAdmissionFactory_;
    AccountMutationAdmission storageMutationAdmission_;
    // Bumped whenever the active key changes. Every asynchronous request of
    // the catalog/profile/exits refresh captures it, and a result that comes
    // back under another generation belongs to the previous key: it is
    // dropped instead of being applied to (or cached under) the new one.
    std::uint64_t accountGeneration_{0};
    ExitIntentObservation exitIntentObservation_;
    LifecycleWorkflowObservation runtimeWorkflowObservation_;
    std::uint64_t runtimeProfileImportSequence_{};
    QString accountError_;
    QThread thread_;
    Worker* worker_{nullptr};
    bool mobileApplicationActive_{true};
};

[[nodiscard]] std::chrono::milliseconds catalogRetryDelay(
    const CatalogRefreshSchedule& schedule,
    std::uint32_t attempt) noexcept;

[[nodiscard]] std::chrono::milliseconds boundedCatalogRefreshJitter(
    const CatalogRefreshJitterSource& source,
    std::chrono::milliseconds maximum) noexcept;

} // namespace devour::app
