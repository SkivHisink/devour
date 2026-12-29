#include "app/ClientLifecycleController.h"

#include "app/ClientAccounts.h"
#include "app/ResponsiveTunnelAgent.h"
#include "client/AccessKey.h"
#include "diagnostics/DiagnosticLog.h"
#include "profile/ServerDirectoryMetadata.h"
#include "profile/StorageSupport.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMetaObject>
#include <QPointer>
#include <QRandomGenerator>
#include <QSettings>

#if defined(__ANDROID__)
#include <android/log.h>
#endif

#include <algorithm>
#include <atomic>
#include <exception>
#include <deque>
#include <limits>
#include <mutex>
#include <type_traits>
#include <string_view>
#include <unordered_set>
#include <utility>

namespace devour::app {
namespace {

using DiagnosticEvent = diagnostics::Event;
using DiagnosticField = diagnostics::Field;
constexpr unsigned ProofDeferredMetadata = 1U, ProofDeferredSubscription = 2U,
    ProofDeferredCatalog = 4U, ProofDeferredPolicy = 8U, ProofDeferredForeground = 16U,
    ProofDeferredExits = 32U, ProofDeferredExitProfile = 64U;

[[nodiscard]] bool deferredProvisioningFailure(const QString& code) noexcept
{
    return code == QStringLiteral("subscription_inactive") ||
        code == QStringLiteral("plan_quota_exhausted") ||
        code == QStringLiteral("no_routes");
}

template <typename Value>
[[nodiscard]] std::uint64_t diagnosticCode(const Value value) noexcept
{
    return static_cast<std::uint64_t>(value);
}

[[nodiscard]] bool lifecycleSucceeded(const ClientLifecycleSnapshot& snapshot) noexcept
{
    return !snapshot.initializationFailure &&
        snapshot.error == client::EnrollmentLifecycleError::None &&
        snapshot.apiError == client::ClientApiError::None &&
        snapshot.credentialStoreError == client::DeviceCredentialStoreError::None &&
        snapshot.pendingEnrollmentStoreError == client::PendingEnrollmentStoreError::None &&
        snapshot.controlOperationJournalError == client::ClientControlOperationJournalError::None &&
        snapshot.profileError == client::ProfileLifecycleError::None &&
        snapshot.activationError == client::ProfileActivationError::None &&
        snapshot.agentError == agent::LocalAgentError::None;
}

[[nodiscard]] bool reactivationFailureConsistent(
    const ClientLifecycleSnapshot& snapshot) noexcept
{
    // Eligibility is freshly checked by the lifecycle. Preserve the actual
    // pre-publication error while allowing the owner to retry explicitly.
    using Error = client::EnrollmentLifecycleError;
    using Api = client::ClientApiError;
    using Pending = client::PendingEnrollmentStoreError;
    if (snapshot.error == Error::PendingEnrollmentStoreFailure) {
        return snapshot.apiError == Api::None &&
            snapshot.pendingEnrollmentStoreError != Pending::None;
    }
    if (snapshot.pendingEnrollmentStoreError != Pending::None) return false;
    switch (snapshot.error) {
    case Error::IdentityFailure:
    case Error::InvalidInput:
    case Error::RequestIdentityFailure:
    case Error::ProofFailure:
        return snapshot.apiError == Api::None;
    case Error::ApiFailure:
        return snapshot.apiError != Api::None;
    case Error::InvalidApiResponse:
        return snapshot.apiError == Api::InvalidResponse;
    case Error::ClockSkew:
        return snapshot.apiError == Api::ClockSkew;
    default:
        return false;
    }
}

[[nodiscard]] bool profileImportAccepted(const ClientLifecycleSnapshot& snapshot,
    const client::SignedProfileImportError importError) noexcept
{
    return importError == client::SignedProfileImportError::None &&
        lifecycleSucceeded(snapshot) && snapshot.profileReady &&
        (snapshot.state == client::EnrollmentState::EnrolledOnline ||
         snapshot.state == client::EnrollmentState::EnrolledOffline) &&
        snapshot.connectionProfile && !snapshot.connectionCandidates.empty() &&
        snapshot.connectionPolicy && snapshot.profileRefreshAfter &&
        *snapshot.profileRefreshAfter > std::chrono::system_clock::time_point{};
}

void recordLifecycleResult(const DiagnosticEvent event,
    const ClientLifecycleSnapshot& snapshot,
    const client::SignedProfileImportError importError = client::SignedProfileImportError::None,
    const client::CatalogRefreshStateStoreError guardError = client::CatalogRefreshStateStoreError::None) noexcept
{
    diagnostics::record(event, {
        {DiagnosticField::Error, diagnosticCode(snapshot.error)},
        {DiagnosticField::ApiError, diagnosticCode(snapshot.apiError)},
        {DiagnosticField::ProfileError, diagnosticCode(snapshot.profileError)},
        {DiagnosticField::ActivationError, diagnosticCode(snapshot.activationError)},
        {DiagnosticField::AgentError, diagnosticCode(snapshot.agentError)},
        {DiagnosticField::CredentialStoreError, diagnosticCode(snapshot.credentialStoreError)},
        {DiagnosticField::PendingEnrollmentStoreError, diagnosticCode(snapshot.pendingEnrollmentStoreError)},
        {DiagnosticField::InitializationFailure, diagnosticCode(snapshot.initializationFailure)},
        {DiagnosticField::IdentityReactivationRequired, diagnosticCode(snapshot.identityReactivationRequired)},
        {DiagnosticField::EnrollmentState, diagnosticCode(snapshot.state)},
        {DiagnosticField::Ready, diagnosticCode(snapshot.profileReady)},
        {DiagnosticField::Success, diagnosticCode(event == DiagnosticEvent::ProfileImportResult
            ? profileImportAccepted(snapshot, importError) : lifecycleSucceeded(snapshot))},
        {DiagnosticField::ManifestVersion, snapshot.connectionProfile ? snapshot.connectionProfile->manifestVersion : 0U},
        {DiagnosticField::ImportError, diagnosticCode(importError)},
        {DiagnosticField::GuardError, diagnosticCode(guardError)},
    });
}

void recordCatalogResult(const CatalogRefreshSnapshot& snapshot,
    const client::CatalogRefreshStateStoreError guardError,
    const DiagnosticEvent operation = DiagnosticEvent::CatalogRefreshStarted) noexcept
{
    diagnostics::record(DiagnosticEvent::CatalogRefreshResult, {
        {DiagnosticField::Operation, diagnosticCode(operation)},
        {DiagnosticField::CatalogError, diagnosticCode(snapshot.error)},
        {DiagnosticField::ApiError, diagnosticCode(snapshot.apiError)},
        {DiagnosticField::TrustError, diagnosticCode(snapshot.trustError)},
        {DiagnosticField::CacheError, diagnosticCode(snapshot.cacheError)},
        {DiagnosticField::GuardError, diagnosticCode(guardError)},
        {DiagnosticField::Ready, diagnosticCode(snapshot.ready)},
        {DiagnosticField::Success, diagnosticCode(snapshot.ready &&
            snapshot.error == client::CatalogLifecycleError::None &&
            snapshot.trustError == profile::CatalogError::None &&
            snapshot.cacheError == profile::ManifestCacheError::None &&
            guardError == client::CatalogRefreshStateStoreError::None)},
    });
}

void recordWorkerException(const DiagnosticEvent operation) noexcept
{
    diagnostics::record(DiagnosticEvent::RuntimeFailure, {
        {DiagnosticField::Operation, diagnosticCode(operation)},
    });
}

void recordRefreshScheduled(const std::int64_t delayMilliseconds,
    const std::uint32_t retryAttempt,
    const client::CatalogRefreshStateStoreError guardError = client::CatalogRefreshStateStoreError::None) noexcept
{
    diagnostics::record(DiagnosticEvent::RefreshScheduled, {
        {DiagnosticField::DelayMilliseconds, static_cast<std::uint64_t>((std::max)(std::int64_t{0}, delayMilliseconds))},
        {DiagnosticField::RetryAttempt, retryAttempt},
        {DiagnosticField::GuardError, diagnosticCode(guardError)},
    });
}

[[nodiscard]] QString fixedCode(const std::string_view value)
{
    return QString::fromLatin1(
        value.data(), static_cast<qsizetype>(value.size()));
}

[[nodiscard]] bool hasSpecificApiFailure(const client::ClientApiError error) noexcept
{
    return error != client::ClientApiError::None &&
        client::clientApiErrorCode(error) != "unknown";
}

// Why adding a key failed, in the codes the keys page explains.
[[nodiscard]] QString serviceFailureCode(const agent::LocalAgentError error)
{
    using Error = agent::LocalAgentError;
    if (error == Error::AuthenticationRequired) return QStringLiteral("service_identity_rejected");
    if (error == Error::ProtocolVersionMismatch || error == Error::InvalidRequest)
        return QStringLiteral("service_incompatible");
    return QStringLiteral("service_unavailable");
}

[[nodiscard]] QString activationFailureCode(const ClientLifecycleSnapshot& snapshot)
{
    if (snapshot.initializationFailure) {
        return snapshot.storageUnavailable
            ? QStringLiteral("client_storage_unavailable")
            : snapshot.serviceUnavailable
            ? serviceFailureCode(snapshot.agentError)
            : QStringLiteral("initialization_failure");
    }
    if (snapshot.error == client::EnrollmentLifecycleError::ApiFailure &&
        hasSpecificApiFailure(snapshot.apiError)) {
        return fixedCode(client::clientApiErrorCode(snapshot.apiError));
    }
    if (snapshot.error != client::EnrollmentLifecycleError::None) {
        return fixedCode(client::enrollmentLifecycleErrorCode(snapshot.error));
    }
    return QStringLiteral("api_failure");
}

// A stored profile the service refused only because it was issued before the
// computer restarted (or simply ran out) is not a rejection to report: the
// app fetches a fresh one on its own.
[[nodiscard]] QString activationErrorCode(const ClientLifecycleSnapshot& snapshot)
{
    if (snapshot.activationError == client::ProfileActivationError::AgentUnavailable &&
        snapshot.agentError != agent::LocalAgentError::Unavailable)
        return serviceFailureCode(snapshot.agentError);
    if (snapshot.activationError == client::ProfileActivationError::AgentRejected &&
        (snapshot.agentError == agent::LocalAgentError::ClockUntrusted ||
            snapshot.agentError == agent::LocalAgentError::ProfileExpired ||
            snapshot.agentError == agent::LocalAgentError::ProfileNotYetValid)) {
        return QStringLiteral("profile_refresh_required");
    }
    return fixedCode(client::profileActivationErrorCode(snapshot.activationError));
}

[[nodiscard]] bool validCatalogProtocols(
    const std::vector<std::string>& protocols)
{
    if (protocols.empty() || protocols.size() > 64U) {
        return false;
    }
    std::unordered_set<std::string_view> seen;
    for (const auto& protocol : protocols) {
        if (protocol.size() < 2U || protocol.size() > 64U ||
            !std::all_of(
                protocol.begin(),
                protocol.end(),
                [](const unsigned char value) {
                    return (value >= 'a' && value <= 'z') ||
                        (value >= '0' && value <= '9') ||
                        value == '_' || value == '-';
                }) ||
            !seen.insert(protocol).second) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool validCatalogSchedule(
    const CatalogRefreshSchedule& schedule) noexcept
{
    constexpr auto MaximumInterval = std::chrono::hours(24);
    return schedule.regularInterval > std::chrono::milliseconds::zero() &&
        schedule.initialRetry > std::chrono::milliseconds::zero() &&
        schedule.maximumRetry >= schedule.initialRetry &&
        schedule.expirySafetyMargin >=
            std::chrono::milliseconds::zero() &&
        schedule.minimumInterval >
            std::chrono::milliseconds::zero() &&
        schedule.eventMinimumInterval >
            std::chrono::milliseconds::zero() &&
        schedule.eventJitterMaximum >=
            std::chrono::milliseconds::zero() &&
        schedule.startupJitterMaximum >=
            std::chrono::milliseconds::zero() &&
        schedule.regularInterval <= MaximumInterval &&
        schedule.maximumRetry <= MaximumInterval &&
        schedule.expirySafetyMargin <= MaximumInterval &&
        schedule.eventJitterMaximum <= MaximumInterval &&
        schedule.startupJitterMaximum <= MaximumInterval &&
        schedule.minimumInterval <= schedule.regularInterval &&
        schedule.eventMinimumInterval <=
            schedule.regularInterval;
}

[[nodiscard]] CatalogRefreshJitterSource
systemCatalogRefreshJitterSource()
{
    return [](const std::chrono::milliseconds maximum) {
        if (maximum <= std::chrono::milliseconds::zero()) {
            return std::chrono::milliseconds::zero();
        }
        const auto exclusiveUpper =
            static_cast<quint32>(maximum.count() + 1);
        return std::chrono::milliseconds(
            QRandomGenerator::system()->bounded(exclusiveUpper));
    };
}

struct WorkerBootstrapResult {
    ClientLifecycleSnapshot snapshot;
    bool catalogRefreshEnabled{false};
    bool profileRefreshEnabled{false};
    bool policyRefreshEnabled{false};
    bool metadataRefreshEnabled{false};
    bool subscriptionRefreshEnabled{false};
    bool diagnosticsEnabled{false};
    ClientPolicySnapshot policy;
};

struct WorkerCatalogBootstrapResult {
    CatalogRefreshSnapshot cacheSnapshot;
    client::CatalogRefreshStateLoad stateLoad;
    bool persistenceEnabled{false};
};

struct WorkerCatalogRefreshResult {
    CatalogRefreshSnapshot snapshot;
    client::CatalogRefreshStateStoreError guardError{
        client::CatalogRefreshStateStoreError::None};
    std::optional<ClientLifecycleSnapshot> profileSnapshot;
    std::optional<client::SubscriptionStatus> subscription;
    std::optional<client::DeviceExits> exits;
};

struct WorkerProfileImportResult {
    ClientLifecycleSnapshot snapshot;
    client::SignedProfileImportError error{client::SignedProfileImportError::None};
};

[[nodiscard]] std::int64_t wallClockUnixMilliseconds() noexcept
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

} // namespace

class ClientLifecycleController::Worker final : public QObject {
    class RequestScope final {
    public:
        RequestScope(IClientLifecycleRuntime* runtime, const client::ClientApiRequestControl& control)
            : runtime_(runtime)
        {
            if (control.stopToken.stop_requested() ||
                (control.deadline && std::chrono::steady_clock::now() >= *control.deadline))
                throw std::runtime_error("background request cancelled");
            if (runtime_) runtime_->setOperationRequestControl(control);
        }
        ~RequestScope() { try { if (runtime_) runtime_->setOperationRequestControl({}); } catch (...) { } }
    private:
        IClientLifecycleRuntime* runtime_;
    };
public:
    explicit Worker(ClientLifecycleRuntimeFactory factory)
        : factory_(std::move(factory))
    {
    }

    template <typename Function>
    void enqueue(Function&& operation)
    {
        // Qt network requests run a nested event loop. Posting every operation
        // as a MetaCall would let that loop re-enter this same runtime while a
        // credential rotation is still in flight. One drain owns the runtime;
        // later actions only append to its queue until the call has unwound.
        auto retained = std::make_shared<std::decay_t<Function>>(std::forward<Function>(operation));
        const std::lock_guard lock(queueMutex_);
        operations_.push_back([retained] { (*retained)(); });
        ++pendingOperations_;
        if (drainScheduled_) return;
        drainScheduled_ = true;
        QMetaObject::invokeMethod(this, [this] {
            for (;;) {
                std::function<void()> next;
                {
                    const std::lock_guard queueLock(queueMutex_);
                    if (operations_.empty()) { drainScheduled_ = false; return; }
                    next = std::move(operations_.front());
                    operations_.pop_front();
                }
                try { next(); } catch (...) { recordWorkerException(DiagnosticEvent::RecoveryResult); }
                --pendingOperations_;
            }
        }, Qt::QueuedConnection);
    }

    [[nodiscard]] bool idle() const noexcept
    {
        return pendingOperations_.load() == 0U;
    }

    [[nodiscard]] WorkerBootstrapResult bootstrap(const bool observational = false,
        const client::ClientApiRequestControl& control = {}) noexcept
    {
        try {
            if (runtime_ && runtime_->retryCompositionOnBootstrap()) runtime_.reset();
            if (runtime_ == nullptr) {
                runtime_ = factory_();
            }
            if (runtime_ == nullptr) {
                return {
                    .snapshot = {
                        .state =
                            client::EnrollmentState::RecoveryRequired,
                        .initializationFailure = true,
                    },
                };
            }
            if (observational) return {.snapshot = runtime_->observe()};
            RequestScope request(runtime_.get(), control);
            auto snapshot = runtime_->bootstrap();
            auto policy = runtime_->policyRefreshEnabled()
                ? runtime_->loadCachedPolicy() : ClientPolicySnapshot{};
            return {
                .snapshot = std::move(snapshot),
                .catalogRefreshEnabled =
                    runtime_->catalogRefreshEnabled(),
                .profileRefreshEnabled = runtime_->profileRefreshEnabled(),
                .policyRefreshEnabled = runtime_->policyRefreshEnabled(),
                .metadataRefreshEnabled = runtime_->metadataRefreshEnabled(),
                .subscriptionRefreshEnabled = runtime_->signedSubscriptionRefreshEnabled(),
                .diagnosticsEnabled = runtime_->diagnosticsEnabled(),
                .policy = std::move(policy),
            };
        } catch (const ClientStorageUnavailable&) {
            return {.snapshot = {.state = client::EnrollmentState::RecoveryRequired,
                .initializationFailure = true, .storageUnavailable = true}};
        } catch (const LocalVpnServiceUnavailable& unavailable) {
            // runtime_ stays empty, so the next bootstrap retries composition.
            ClientLifecycleSnapshot snapshot{
                .state = client::EnrollmentState::RecoveryRequired,
                .initializationFailure = true,
            };
            snapshot.serviceUnavailable = true;
            snapshot.agentError = unavailable.error();
            return {.snapshot = std::move(snapshot)};
        } catch (const std::exception& exception) {
#if defined(__ANDROID__)
            // Never render exception text on Android: future API/storage
            // exceptions may contain externally supplied values.
            static_cast<void>(exception);
            __android_log_print(ANDROID_LOG_ERROR, "DevourClient",
                "code=101 event=bootstrap_exception");
#else
            // Compiled-in messages only; stderr, never the persisted log.
            qWarning("client lifecycle bootstrap failed: %s", exception.what());
#endif
            recordWorkerException(DiagnosticEvent::BootstrapResult);
        } catch (...) {
            recordWorkerException(DiagnosticEvent::BootstrapResult);
        }
        return {
            .snapshot = {
                .state =
                    client::EnrollmentState::RecoveryRequired,
                .initializationFailure = true,
            },
        };
    }

    [[nodiscard]] ClientLifecycleSnapshot activate(
        const std::string& accessKey, const bool replacement = false,
        const client::ClientApiRequestControl& control = {}) noexcept
    {
        try {
            if (runtime_ == nullptr) {
                runtime_ = factory_();
            }
            if (runtime_ == nullptr) {
                return {
                    .state = client::EnrollmentState::RecoveryRequired,
                    .initializationFailure = true,
                };
            }
            runtime_->setEnrollmentRequestControl(control);
#if defined(__ANDROID__)
            __android_log_print(ANDROID_LOG_INFO, "DevourClient",
                "code=110 event=activate_begin replacement=%d", replacement ? 1 : 0);
#endif
            auto result = replacement ? runtime_->activateReplacement(accessKey) : runtime_->activate(accessKey);
            runtime_->setEnrollmentRequestControl({});
            return result;
        } catch (const ClientStorageUnavailable&) {
            return {.state = client::EnrollmentState::RecoveryRequired,
                .initializationFailure = true, .storageUnavailable = true};
        } catch (...) {
            if (runtime_) runtime_->setEnrollmentRequestControl({});
#if defined(__ANDROID__)
            __android_log_print(ANDROID_LOG_ERROR, "DevourClient",
                "code=111 event=activate_exception");
#endif
            recordWorkerException(DiagnosticEvent::ActivationResult);
            return {
                .state = client::EnrollmentState::RecoveryRequired,
                .initializationFailure = true,
            };
        }
    }

    [[nodiscard]] ClientLifecycleSnapshot recover(
        const client::ClientApiRequestControl& control = {}) noexcept
    {
        try {
            if (runtime_ == nullptr) {
                runtime_ = factory_();
            }
            if (runtime_ == nullptr) {
                return {
                    .state = client::EnrollmentState::RecoveryRequired,
                    .initializationFailure = true,
                };
            }
            runtime_->setEnrollmentRequestControl(control);
            auto result = runtime_->recover();
            runtime_->setEnrollmentRequestControl({});
            return result;
        } catch (...) {
            if (runtime_) runtime_->setEnrollmentRequestControl({});
            recordWorkerException(DiagnosticEvent::RecoveryResult);
            return {
                .state = client::EnrollmentState::RecoveryRequired,
                .initializationFailure = true,
            };
        }
    }

    [[nodiscard]] ClientLifecycleSnapshot abandonPendingEnrollment() noexcept
    {
        try {
            if (!runtime_) runtime_ = factory_();
            if (runtime_) return runtime_->abandonPendingEnrollment();
        } catch (...) { recordWorkerException(DiagnosticEvent::RecoveryResult); }
        return {.state = client::EnrollmentState::RecoveryRequired,
            .error = client::EnrollmentLifecycleError::PendingEnrollmentStoreFailure,
            .pendingEnrollmentStoreError = client::PendingEnrollmentStoreError::StorageFailure};
    }

    [[nodiscard]] ClientLifecycleSnapshot deactivate() noexcept
    {
        try {
            if (runtime_ == nullptr) {
                runtime_ = factory_();
            }
            if (runtime_ == nullptr) {
                return {
                    .state = client::EnrollmentState::RecoveryRequired,
                    .initializationFailure = true,
                };
            }
            return runtime_->deactivate();
        } catch (...) {
            recordWorkerException(DiagnosticEvent::RecoveryResult);
            return {
                .state = client::EnrollmentState::RecoveryRequired,
                .error = client::EnrollmentLifecycleError::ApiFailure,
                .apiError = client::ClientApiError::TransportFailure,
            };
        }
    }

    [[nodiscard]] ClientLifecycleSnapshot cancelDeactivation() noexcept
    {
        try { if (runtime_) return runtime_->cancelDeactivation(); }
        catch (...) { recordWorkerException(DiagnosticEvent::RecoveryResult); }
        return {.state = client::EnrollmentState::RecoveryRequired,
            .error = client::EnrollmentLifecycleError::LocalCleanupFailure};
    }

    [[nodiscard]] ClientLifecycleSnapshot refreshProfile(const client::ClientApiRequestControl& control,
        const client::CatalogRefreshStateStoreError guardError,
        const std::optional<agent::LocalAgentVpnProfileBinding>& rejectedProfile = std::nullopt,
        const std::optional<agent::LocalAgentVpnProfileBinding>& supersededProfile = std::nullopt) noexcept
    {
        diagnostics::record(DiagnosticEvent::ProfileRefreshStarted);
        ClientLifecycleSnapshot snapshot;
        try {
            RequestScope request(runtime_.get(), control);
            if (runtime_ && runtime_->profileRefreshEnabled()) {
                // Status observation deliberately never stages or mutates.
                // Seed the current connection's monotonic renewal floor at
                // this explicit recovery boundary before requesting a profile.
                if (rejectedProfile && !runtime_->recordConnectionProfileFailure(*rejectedProfile)) {
                    return {.state = client::EnrollmentState::EnrolledOffline,
                        .activationError = client::ProfileActivationError::AgentRejected,
                        .agentError = agent::LocalAgentError::ClockUntrusted};
                }
                snapshot = supersededProfile ? runtime_->refreshProfileAfterExitChange(*supersededProfile)
                    : runtime_->refreshProfile();
                recordLifecycleResult(DiagnosticEvent::ProfileRefreshResult, snapshot,
                    client::SignedProfileImportError::None, guardError);
                return snapshot;
            }
        } catch (...) { recordWorkerException(DiagnosticEvent::ProfileRefreshResult); }
        snapshot = {.state = client::EnrollmentState::RecoveryRequired,
            .error = client::EnrollmentLifecycleError::ApiFailure,
            .apiError = control.stopToken.stop_requested() ? client::ClientApiError::Cancelled
                                                        : client::ClientApiError::TransportFailure};
        recordLifecycleResult(DiagnosticEvent::ProfileRefreshResult, snapshot,
            client::SignedProfileImportError::None, guardError);
        return snapshot;
    }

    [[nodiscard]] ClientLifecycleSnapshot restageCachedProfile(const client::ClientApiRequestControl& control) noexcept
    {
        try {
            RequestScope request(runtime_.get(), control);
            if (runtime_) return runtime_->restageCachedProfile();
        } catch (...) { recordWorkerException(DiagnosticEvent::BootstrapResult); }
        return {.state = client::EnrollmentState::RecoveryRequired,
            .error = client::EnrollmentLifecycleError::SessionUnavailable};
    }

    // The next operation composes a runtime from whichever key is active
    // by then.
    void resetRuntime() noexcept
    {
        runtime_.reset();
    }

    [[nodiscard]] ClientPolicySnapshot refreshPolicy(const client::ClientApiRequestControl& control) noexcept
    {
        try {
            RequestScope request(runtime_.get(), control);
            if (runtime_ && runtime_->policyRefreshEnabled()) return runtime_->refreshPolicy();
        } catch (...) { }
        return {.apiError = client::ClientApiError::TransportFailure};
    }

    [[nodiscard]] client::ClientApiResult<client::LocalNetworks> localNetworks(const client::LocalNetworkCommand& command) noexcept
    {
        try { if(runtime_) return runtime_->executeLocalNetworks(command); } catch (...) {}
        return {.error=client::ClientApiError::TransportFailure};
    }
    [[nodiscard]] ClientDevicesResourceSnapshot devices(const ClientDeviceCommand& command) noexcept
    {
        try { if(runtime_)return runtime_->executeDevices(command); }catch(...){}
        return {.apiError=client::ClientApiError::TransportFailure};
    }
    [[nodiscard]] ClientPairingResult pairing(const ClientPairingOperation operation,const std::string& code) noexcept
    {
        try { if(runtime_)return runtime_->executePairing(operation,code); }catch(...){}
        return {.apiError=client::ClientApiError::TransportFailure};
    }

    [[nodiscard]] ClientMetadataSnapshot metadata(const bool cached,
        const std::string& locale, const client::ClientApiRequestControl& control) noexcept
    {
        try {
            RequestScope request(runtime_.get(), control);
            if (runtime_ && runtime_->metadataRefreshEnabled()) {
                return cached ? runtime_->loadCachedMetadata(locale)
                              : runtime_->refreshMetadata(locale);
            }
        } catch (...) { }
        ClientMetadataSnapshot snapshot;
        snapshot.locale = locale;
        snapshot.notices.apiError = client::ClientApiError::TransportFailure;
        snapshot.status.apiError = client::ClientApiError::TransportFailure;
        return snapshot;
    }

    [[nodiscard]] std::optional<client::DeviceExits> refreshExits(const client::ClientApiRequestControl& control) noexcept
    {
        try {
            RequestScope request(runtime_.get(), control);
            if (runtime_ == nullptr) {
                return std::nullopt;
            }
            return runtime_->refreshExits();
        } catch (...) {
            return std::nullopt;
        }
    }

    [[nodiscard]] DiagnosticUiSnapshot diagnosticsSaved(const DiagnosticUiFence& fence,
        diagnostics::LocalDiagnosticProtocol protocol) noexcept
    {
        try {
            if (runtime_ && runtime_->diagnosticsEnabled()) {
                runtime_->setDiagnosticsContext(fence, protocol);
                return runtime_->loadSavedDiagnostics(fence);
            }
        } catch (...) { }
        return {.fence = fence, .error = DiagnosticUiError::CapabilityUnavailable};
    }
    [[nodiscard]] agent::ProtectionSnapshot protectionStatus() noexcept
    {
        try { if (runtime_) return runtime_->protectionStatus(); } catch (...) { }
        return {};
    }
    [[nodiscard]] agent::ProtectionSnapshot protectionMutation(agent::ProtectionOperation operation,
        agent::ProtectionMutation mutation, const std::string& key) noexcept
    {
        try { if (runtime_) return runtime_->mutateProtection(operation, mutation, key); } catch (...) { }
        return {};
    }
    [[nodiscard]] DiagnosticUiSnapshot diagnosticsCommand(const DiagnosticUiCommand& command,
        diagnostics::LocalDiagnosticProtocol protocol, const client::ClientApiRequestControl& control) noexcept
    {
        const auto fence = std::visit([](const auto& value) { return value.expected; }, command);
        try {
            if (runtime_ && runtime_->diagnosticsEnabled()) {
                runtime_->setDiagnosticsContext(fence, protocol);
                return runtime_->executeDiagnosticsCommand(command, control);
            }
        } catch (...) { }
        return {.fence = fence, .error = DiagnosticUiError::CapabilityUnavailable};
    }

    [[nodiscard]] ClientSubscriptionResourceSnapshot subscriptionMetadata(const bool cached, const bool revalidate,
        const client::ClientApiRequestControl& control) noexcept
    {
        try {
            RequestScope request(runtime_.get(), control);
            if (runtime_ && runtime_->signedSubscriptionRefreshEnabled()) {
                return cached ? runtime_->loadCachedSubscriptionMetadata()
                    : revalidate ? runtime_->revalidateSubscriptionMetadata() : runtime_->refreshSubscriptionMetadata();
            }
        } catch (...) { }
        return {.apiError = client::ClientApiError::TransportFailure};
    }

    [[nodiscard]] client::ClientApiResult<client::DeviceExits> selectExit(
        const std::string& code, const bool throughEntry,
        const client::ClientApiRequestControl& control) noexcept
    {
        if (control.stopToken.stop_requested()) return {.error = client::ClientApiError::Cancelled};
        if (control.deadline && std::chrono::steady_clock::now() >= *control.deadline)
            return {.error = client::ClientApiError::RequestTimeout};
        try {
            RequestScope request(runtime_.get(), control);
            if (runtime_ == nullptr) {
                return {.error = client::ClientApiError::CapabilityUnavailable};
            }
            return throughEntry ? runtime_->selectExitThroughEntry(code) : runtime_->selectExit(code);
        } catch (...) {
            return {.error = control.stopToken.stop_requested() ? client::ClientApiError::Cancelled
                : client::ClientApiError::TransportFailure};
        }
    }

    [[nodiscard]] WorkerProfileImportResult importProfile(
        const QString& text, const QUrl& file, const bool fromFile) noexcept
    {
        try {
            if (!runtime_) return {.error = client::SignedProfileImportError::Unavailable};
            client::SignedProfileImportDocument input;
            if (fromFile) {
                if (!file.isValid() || !file.isLocalFile() || !file.host().isEmpty() ||
                    file.hasQuery() || file.hasFragment()) {
                    return {.error = client::SignedProfileImportError::UnsafePath};
                }
#ifdef _WIN32
                input = client::readSignedProfileImportFile(file.toLocalFile().toStdWString());
#else
                input = client::readSignedProfileImportFile(file.toLocalFile().toStdString());
#endif
            } else {
                if (text.size() > static_cast<qsizetype>(client::MaximumSignedProfileImportBytes)) {
                    return {.error = client::SignedProfileImportError::TooLarge};
                }
                const auto bytes = text.toUtf8();
                if (bytes.size() > static_cast<qsizetype>(client::MaximumSignedProfileImportBytes)) {
                    return {.error = client::SignedProfileImportError::TooLarge};
                }
                input.document = bytes.toStdString();
            }
            if (input.error != client::SignedProfileImportError::None) {
                return {.error = input.error};
            }
            if (input.document.empty()) {
                return {.error = client::SignedProfileImportError::InvalidInput};
            }
            return {.snapshot = runtime_->importProfile(input.document)};
        } catch (...) {
            recordWorkerException(DiagnosticEvent::ProfileImportResult);
            return {.error = client::SignedProfileImportError::Unavailable};
        }
    }

    [[nodiscard]] client::SignedProfileImportDocument offlineProfileRequest() noexcept
    {
        try {
            if (!runtime_) return {.error = client::SignedProfileImportError::Unavailable};
            auto result = runtime_->offlineProfileRequest();
            if (result.document.size() > 4096U) {
                return {.error = client::SignedProfileImportError::TooLarge};
            }
            return result;
        } catch (...) {
            recordWorkerException(DiagnosticEvent::OfflineRequestResult);
            return {.error = client::SignedProfileImportError::Unavailable};
        }
    }

    [[nodiscard]] WorkerCatalogBootstrapResult
    bootstrapCatalog() noexcept
    {
        try {
            if (runtime_ == nullptr ||
                !runtime_->catalogRefreshEnabled()) {
                return {};
            }
            const bool persistenceEnabled =
                runtime_->
                    catalogRefreshStatePersistenceEnabled();
            if (!persistenceEnabled) {
                return {};
            }
            auto cacheSnapshot = runtime_->loadCachedCatalog();
            cacheSnapshot.startupCache = true;
            return {
                .cacheSnapshot = std::move(cacheSnapshot),
                .stateLoad =
                    runtime_->loadCatalogRefreshState(),
                .persistenceEnabled = true,
            };
        } catch (...) {
            recordWorkerException(DiagnosticEvent::CatalogRefreshResult);
            return {
                .cacheSnapshot = {
                    .error =
                        client::CatalogLifecycleError::CacheFailure,
                    .cacheError =
                        profile::ManifestCacheError::ReadFailure,
                    .startupCache = true,
                },
                .stateLoad = {
                    .error =
                        client::CatalogRefreshStateStoreError::
                            ReadFailure,
                },
                .persistenceEnabled = true,
            };
        }
    }

    [[nodiscard]] WorkerCatalogRefreshResult
    refreshCatalog(
        const client::CatalogRefreshState& guardState,
        const bool refreshProfile,
        const bool refreshSubscription, const client::ClientApiRequestControl& control) noexcept
    {
        if (refreshProfile) diagnostics::record(DiagnosticEvent::ProfileRefreshStarted);
        try {
            RequestScope request(runtime_.get(), control);
            if (runtime_ == nullptr ||
                !runtime_->catalogRefreshEnabled()) {
                if (refreshProfile) recordLifecycleResult(DiagnosticEvent::ProfileRefreshResult,
                    {.error = client::EnrollmentLifecycleError::SessionUnavailable});
                return {
                    .snapshot = {
                        .error =
                            client::CatalogLifecycleError::
                                ApiFailure,
                        .apiError =
                            client::ClientApiError::
                                InvalidResponse,
                    },
                };
            }
            const bool persistenceEnabled =
                runtime_->
                    catalogRefreshStatePersistenceEnabled();
            const auto guardError = persistenceEnabled
                ? runtime_->saveCatalogRefreshState(guardState)
                : client::CatalogRefreshStateStoreError::None;
            std::optional<ClientLifecycleSnapshot> profileSnapshot;
            if (refreshProfile && runtime_->profileRefreshEnabled()) {
                // The optional catalog schedule cannot veto baseline renewal.
                // Credential rotation has its own mandatory durable journal;
                // this process still enforces bounded profile retry backoff.
                try {
                    profileSnapshot = runtime_->refreshProfile();
                } catch (...) {
                    recordWorkerException(DiagnosticEvent::ProfileRefreshResult);
                    profileSnapshot = ClientLifecycleSnapshot{
                        .state = client::EnrollmentState::RecoveryRequired,
                        .error = client::EnrollmentLifecycleError::ApiFailure,
                        .apiError = client::ClientApiError::TransportFailure,
                    };
                }
            }
            if (refreshProfile) {
                if (profileSnapshot) {
                    recordLifecycleResult(DiagnosticEvent::ProfileRefreshResult, *profileSnapshot,
                        client::SignedProfileImportError::None, guardError);
                } else {
                    recordLifecycleResult(DiagnosticEvent::ProfileRefreshResult,
                        {.error = client::EnrollmentLifecycleError::SessionUnavailable},
                        client::SignedProfileImportError::None, guardError);
                }
            }
            CatalogRefreshSnapshot catalogSnapshot;
            try {
                catalogSnapshot = runtime_->refreshCatalog();
            } catch (...) {
                recordWorkerException(DiagnosticEvent::CatalogRefreshResult);
                catalogSnapshot = {
                    .error = client::CatalogLifecycleError::ApiFailure,
                    .apiError = client::ClientApiError::TransportFailure,
                };
            }
            // Optional and best effort: an operator without plan data, or
            // any failure here, leaves the catalog and profile results alone.
            std::optional<client::SubscriptionStatus> subscription;
            std::optional<client::DeviceExits> exits;
            if (refreshSubscription) {
                try {
                    if (!runtime_->signedSubscriptionRefreshEnabled()) {
                        subscription = runtime_->refreshSubscription();
                    }
                } catch (...) {
                    subscription.reset();
                }
                try {
                    exits = runtime_->refreshExits();
                } catch (...) {
                    exits.reset();
                }
            }
            catalogSnapshot.exitsRefreshFailed = refreshSubscription &&
                runtime_->exitsRefreshEnabled() && !exits.has_value();
            return {
                .snapshot = std::move(catalogSnapshot),
                .guardError = guardError,
                .profileSnapshot = std::move(profileSnapshot),
                .subscription = std::move(subscription),
                .exits = std::move(exits),
            };
        } catch (...) {
            recordWorkerException(DiagnosticEvent::CatalogRefreshResult);
            if (refreshProfile) recordLifecycleResult(DiagnosticEvent::ProfileRefreshResult,
                {.error = client::EnrollmentLifecycleError::ApiFailure,
                 .apiError = client::ClientApiError::TransportFailure},
                client::SignedProfileImportError::None,
                client::CatalogRefreshStateStoreError::WriteFailure);
            return {
                .snapshot = {
                    .error =
                        client::CatalogLifecycleError::ApiFailure,
                    .apiError =
                        client::ClientApiError::TransportFailure,
                },
                .guardError =
                    client::CatalogRefreshStateStoreError::
                        WriteFailure,
            };
        }
    }

    [[nodiscard]] client::CatalogRefreshStateStoreError
    saveCatalogRefreshState(
        const client::CatalogRefreshState& state) noexcept
    {
        try {
            if (runtime_ == nullptr ||
                !runtime_->
                    catalogRefreshStatePersistenceEnabled()) {
                return client::CatalogRefreshStateStoreError::
                    InvalidState;
            }
            return runtime_->saveCatalogRefreshState(state);
        } catch (...) {
            recordWorkerException(DiagnosticEvent::RefreshScheduled);
            return client::CatalogRefreshStateStoreError::
                WriteFailure;
        }
    }

private:
    std::mutex queueMutex_;
    std::deque<std::function<void()>> operations_;
    bool drainScheduled_{false};
    // Counts queued and executing work even after cancellation releases the
    // UI flags. Local-source admission must wait until the worker unwinds.
    std::atomic<std::size_t> pendingOperations_{0U};
    ClientLifecycleRuntimeFactory factory_;
    std::unique_ptr<IClientLifecycleRuntime> runtime_;
};

ClientLifecycleController::ClientLifecycleController(
    ClientLifecycleRuntimeFactory factory,
    QObject* parent)
    : ClientLifecycleController(
          std::move(factory),
          CatalogRefreshSchedule{},
          parent)
{
}

ClientLifecycleController::ClientLifecycleController(
    ClientLifecycleRuntimeFactory factory,
    CatalogRefreshSchedule catalogSchedule,
    QObject* parent)
    : ClientLifecycleController(
          std::move(factory),
          catalogSchedule,
          systemCatalogRefreshJitterSource(),
          parent)
{
}

ClientLifecycleController::ClientLifecycleController(
    ClientLifecycleRuntimeFactory factory,
    CatalogRefreshSchedule catalogSchedule,
    CatalogRefreshJitterSource catalogJitterSource,
    QObject* parent)
    : QObject(parent)
    , configured_(static_cast<bool>(factory))
    , state_(
          configured_ ? QStringLiteral("idle")
                      : QStringLiteral("unconfigured"))
    , error_(QStringLiteral("none"))
    , catalogSchedule_(
          validCatalogSchedule(catalogSchedule)
              ? catalogSchedule
              : CatalogRefreshSchedule{})
    , catalogJitterSource_(
          catalogJitterSource
              ? std::move(catalogJitterSource)
              : systemCatalogRefreshJitterSource())
{
    profileRenewalTimer_.setSingleShot(true);
    profileRenewalTimer_.setTimerType(Qt::PreciseTimer);
    profileRenewalTimer_.setParent(this);
    profileRenewalTimer_.setObjectName(QStringLiteral("profileRenewalTimer"));
    connect(&profileRenewalTimer_, &QTimer::timeout, this, [this] {
        // A catalog already in flight will rearm renewal after its result and
        // existing retry floor. Never cancel that operation at refresh_after.
        if (catalogBusy_) return;
        if (profileRefreshAfter_ && refreshWallNow() < *profileRefreshAfter_) {
            scheduleProfileRenewal();
            return;
        }
        requestProfileRetry();
    });
    catalogRefreshTimer_.setSingleShot(true);
    catalogRefreshTimer_.setTimerType(Qt::PreciseTimer);
    enrollmentDeadlineTimer_.setSingleShot(true);
    enrollmentDeadlineTimer_.setTimerType(Qt::PreciseTimer);
    connect(&enrollmentDeadlineTimer_, &QTimer::timeout, this, [this] {
        if (!enrollmentRequestInFlight_) return;
        enrollmentTimedOut_ = true;
        if(runtimeWorkflowObservation_.pending && runtimeWorkflowObservation_.accountGeneration==accountGeneration_ &&
            runtimeWorkflowObservation_.backendGeneration==enrollmentGeneration_ &&
            (runtimeWorkflowObservation_.effect=="activate" || runtimeWorkflowObservation_.effect=="recover")) {
            runtimeWorkflowObservation_.outcomeUnknown=true;
            runtimeWorkflowObservation_.reason=QStringLiteral("request_timeout");
        }
        enrollmentStop_.request_stop();
        clearEnrollmentRetryKey();
        busy_ = false;
        error_ = QStringLiteral("request_timeout");
        if (state_ == QStringLiteral("enrolling")) state_ = QStringLiteral("unenrolled");
        emit changed();
        if (enrollmentForeground_) publishActivationResult();
    });
    enrollmentRetryTimer_.setSingleShot(true);
    enrollmentRetryTimer_.setParent(this);
    enrollmentRetryTimer_.setObjectName(QStringLiteral("enrollmentRetryTimer"));
    enrollmentRetryTimer_.setTimerType(Qt::PreciseTimer);
    connect(&enrollmentRetryTimer_, &QTimer::timeout, this, [this] {
        if (dormant()) return;
        const auto now = std::chrono::steady_clock::now();
        if (now < enrollmentRetryNotBefore_) {
            // Millisecond timers can wake before the complete monotonic
            // interval has elapsed. Keep retries bounded by the backoff itself,
            // independently of event-loop or timer tick rounding.
            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
                enrollmentRetryNotBefore_ - now);
            enrollmentRetryTimer_.start(static_cast<int>(remaining.count()));
            return;
        }
        if (pendingEnrollment_ && !localEnrollmentResetRequired_ && !keyEditing_ && !observational_ && !busy_ && !enrollmentRequestInFlight_)
            startEnrollmentRequest({}, true, true);
        else if (!enrollmentRetryKey_.isEmpty() && enrollmentRetryKeyDeadline_ &&
            now < *enrollmentRetryKeyDeadline_ && !keyEditing_ && !observational_ && !busy_ && !enrollmentRequestInFlight_)
            startEnrollmentRequest(enrollmentRetryKey_, false, true);
        else scheduleEnrollmentRetry();
    });
    optionalMetadataResumeTimer_.setSingleShot(true);
    connect(&optionalMetadataResumeTimer_, &QTimer::timeout, this, [this] {
        optionalMetadataSuspended_ = false;
        if (metadataRefreshEnabled_) requestMetadata(!metadataCacheLoaded_);
        if (subscriptionRefreshEnabled_) requestSignedSubscription(!subscriptionCacheLoaded_);
    });
    initializationRetryTimer_.setSingleShot(true);
    initializationRetryTimer_.setParent(this);
    initializationRetryTimer_.setObjectName(QStringLiteral("initializationRetryTimer"));
    initializationRetryTimer_.setTimerType(Qt::PreciseTimer);
    connect(&initializationRetryTimer_, &QTimer::timeout,
        this, &ClientLifecycleController::retryInitialization);
    profileRetryTimer_.setSingleShot(true);
    profileRetryTimer_.setParent(this);
    profileRetryTimer_.setObjectName(QStringLiteral("profileRetryTimer"));
    profileRetryTimer_.setTimerType(Qt::PreciseTimer);
    connect(&profileRetryTimer_, &QTimer::timeout, this, &ClientLifecycleController::requestProfileRetry);
    requiredExitTimer_.setSingleShot(true);
    requiredExitTimer_.setParent(this);
    requiredExitTimer_.setObjectName(QStringLiteral("requiredExitTimer"));
    requiredExitTimer_.setTimerType(Qt::PreciseTimer);
    connect(&requiredExitTimer_, &QTimer::timeout, this, [this] {
        scheduleRequiredExitCheck();
        requestExitsRefresh();
    });
    cachedProfileRetryTimer_.setSingleShot(true);
    cachedProfileRetryTimer_.setParent(this);
    cachedProfileRetryTimer_.setTimerType(Qt::PreciseTimer);
    cachedProfileRetryTimer_.setObjectName(QStringLiteral("cachedProfileRetryTimer"));
    connect(&cachedProfileRetryTimer_, &QTimer::timeout, this, &ClientLifecycleController::requestCachedProfileRetry);
    policyExpiryTimer_.setSingleShot(true);
    policyExpiryTimer_.setTimerType(Qt::PreciseTimer);
    connect(&policyExpiryTimer_, &QTimer::timeout, this, [this] {
        expirePolicyIfNeeded();
        refreshPolicy();
    });
    metadataRefreshTimer_.setSingleShot(true);
    metadataRefreshTimer_.setTimerType(Qt::PreciseTimer);
    connect(&metadataRefreshTimer_, &QTimer::timeout, this, &ClientLifecycleController::refreshMetadata);
    diagnosticsSnapshot_.fence = diagnosticFence_;
    diagnosticPollTimer_.setSingleShot(true);
    diagnosticPollTimer_.setTimerType(Qt::PreciseTimer);
    connect(&diagnosticPollTimer_, &QTimer::timeout, this, [this] {
        if (diagnosticsSnapshot_.model.state == diagnostics::ConnectionDiagnosticState::Checking && !diagnosticBusy_) {
            if (diagnosticDeadline_ && std::chrono::steady_clock::now() >= *diagnosticDeadline_)
                (void)requestDiagnostics(CancelDiagnosticUiOperation{diagnosticFence_});
            else (void)requestDiagnostics(PollDiagnosticCheck{diagnosticFence_});
        }
    });
    subscriptionRefreshTimer_.setSingleShot(true);
    subscriptionRefreshTimer_.setTimerType(Qt::PreciseTimer);
    subscriptionRefreshTimer_.setParent(this);
    subscriptionRefreshTimer_.setObjectName(QStringLiteral("subscriptionRefreshTimer"));
    connect(&subscriptionRefreshTimer_, &QTimer::timeout, this, [this] {
        if (!mobileApplicationActive_) return;
        // A millisecond timer wakeup is a scheduling hint, not authority to
        // bypass the monotonic retry deadline (including doubled backoff).
        const auto remaining = subscriptionRefreshNotBefore_ - refreshSteadyNow();
        if (remaining > std::chrono::steady_clock::duration::zero()) {
            subscriptionRefreshTimer_.start(static_cast<int>(
                std::chrono::ceil<std::chrono::milliseconds>(remaining).count()));
            return;
        }
        refreshSignedSubscription();
    });
    // The timeout authorizes credential/profile network work after a durable
    // retry floor. Qt's default CoarseTimer may fire up to 5% early.
    catalogRefreshTimer_.setTimerType(Qt::PreciseTimer);
    connect(
        &catalogRefreshTimer_,
        &QTimer::timeout,
        this,
        &ClientLifecycleController::requestCatalogRefresh);
    exitSwitchProgressTimer_.setSingleShot(true);
    exitSwitchProgressTimer_.setTimerType(Qt::PreciseTimer);
    connect(&exitSwitchProgressTimer_, &QTimer::timeout, this, [this] {
        // Align each wakeup with the monotonic whole-second boundary, even
        // when the platform timer rounded the previous interval down.
        const auto remaining = 1000 - exitSwitchElapsed_.elapsed() % 1000;
        exitSwitchProgressTimer_.start(static_cast<int>(remaining));
        emit exitSwitchProgressChanged();
    });
    if (!configured_) {
        return;
    }

    worker_ = new Worker(std::move(factory));
    worker_->moveToThread(&thread_);
    connect(
        &thread_,
        &QThread::finished,
        worker_,
        &QObject::deleteLater);
    thread_.start();
}

ClientLifecycleController::~ClientLifecycleController()
{
    if (connectionProofPending_) detail::primaryProofWaiters.fetch_sub(1U, std::memory_order_release);
    clearEnrollmentRetryKey();
    backgroundStop_.request_stop();
    exitSwitchStop_.request_stop();
    profileRetryTimer_.stop();
    cachedProfileRetryTimer_.stop();
    initializationRetryTimer_.stop();
    enrollmentStop_.request_stop();
    enrollmentRetryTimer_.stop();
    enrollmentDeadlineTimer_.stop();
    diagnosticStop_.request_stop();
    diagnosticPollTimer_.stop();
    if (thread_.isRunning()) {
        thread_.quit();
        thread_.wait();
    }
    worker_ = nullptr;
}

bool ClientLifecycleController::configured() const noexcept
{
    return configured_;
}

bool ClientLifecycleController::policyAvailable() const noexcept { return policy_.available; }
bool ClientLifecycleController::policyBusy() const noexcept { return policyBusy_; }
bool ClientLifecycleController::policyFresh() const noexcept
{
    return policy_.available && policy_.fresh &&
        std::chrono::system_clock::now() < policy_.expiresAt &&
        std::chrono::steady_clock::now() < policyFreshUntil_;
}
bool ClientLifecycleController::policyRestricted() const noexcept
{
    // Document age and optional cache availability cannot revoke a valid VPN
    // profile. Only an authenticated explicit restriction has that authority.
    return policy_.restricted;
}
bool ClientLifecycleController::policyUpdateRecommended() const noexcept
{
    return policyFresh() && policy_.updateRecommended;
}
QString ClientLifecycleController::policyMinimumVersion() const { return QString::fromStdString(policy_.minimumVersion); }
QString ClientLifecycleController::policyRecommendedVersion() const { return QString::fromStdString(policy_.recommendedVersion); }
QString ClientLifecycleController::policyError() const
{
    if (policy_.available && !policyFresh()) return QStringLiteral("expired");
    if (policy_.trustError != client::SignedPolicyError::None) return fixedCode(client::signedPolicyErrorCode(policy_.trustError));
    if (policy_.cacheError != profile::ManifestCacheError::None) return fixedCode(profile::manifestCacheErrorCode(policy_.cacheError));
    if (policy_.apiError != client::ClientApiError::None) return QStringLiteral("api_failure");
    return QStringLiteral("none");
}
bool ClientLifecycleController::policyFlagEnabled(const QString& name) const
{
    const auto flag = policy_.flags.find(name.toStdString());
    return policyFresh() && !policyRestricted() && flag != policy_.flags.end() && flag->second;
}

bool ClientLifecycleController::policyAllowsLegacyFeature(const QString& name) const
{
    if (policyRestricted()) return false;
    const auto flag = policy_.flags.find(name.toStdString());
    return flag == policy_.flags.end() || (policyFresh() && flag->second);
}

bool ClientLifecycleController::allowsNoticeAction(const std::string_view origin) const noexcept
{
    // A version restriction inhibits risky operations, not fresh authenticated
    // support links. Failed persistence and stale authority still fail closed.
    return policyFresh() && policy_.trustError == client::SignedPolicyError::None &&
        policy_.cacheError == profile::ManifestCacheError::None &&
        std::ranges::any_of(policy_.trustedNoticeActionOrigins,
            [origin](const std::string& trusted) { return trusted == origin; });
}

bool ClientLifecycleController::metadataEnabled() const noexcept
{
    return metadataRefreshEnabled_ && backgroundRefreshAllowed();
}

bool ClientLifecycleController::backgroundRefreshAllowed() const noexcept
{
    // A blank key form has no API address or enrolled audience. A cached
    // policy is local authority only; it must not trigger startup requests
    // for an unenrolled/revoked device or an identity awaiting activation.
    return mobileApplicationActive_ && !connectionProofPending_ && !localSourceActive_ && !cachedProfileRetryPending_ && !observational_ && !backgroundSuspended_ && !enrollmentRequestInFlight_ && bootstrapped_ &&
        (state_ == QStringLiteral("enrolled_online") ||
         state_ == QStringLiteral("enrolled_offline") ||
         (state_ == QStringLiteral("recovery_required") &&
          !pendingEnrollment_ &&
          (enrolledRefreshAuthorized_ || !subscriptionAudience_.empty())));
}

void ClientLifecycleController::publishActivationResult()
{
    emit activationFinished(profileReady_ && error_ == QStringLiteral("none")
        ? QString{} : error_ == QStringLiteral("none")
            ? QStringLiteral("activation_incomplete") : error_);
}
QVariantMap ClientLifecycleController::pairingSnapshot()const
{
    QVariantMap result{{"busy",pairingBusy_},{"available",!localSourceActive_ && configured_ && bootstrapped_ && !busy_ && subscriptionAudience().empty()},
        {"state",QStringLiteral("unpaired")},{"fingerprint",QString{}},{"expiresAt",QString{}},{"error",QStringLiteral("none")}};
    if(pairing_.snapshot){
        result.insert("state",QString::fromLatin1(client::pairingLifecycleStateCode(pairing_.snapshot->state).data()));
        result.insert("fingerprint",QString::fromStdString(pairing_.snapshot->fingerprint));
        result.insert("expiresAt",QString::number(pairing_.snapshot->expiresAtUnixSeconds));
    }
    if(pairing_.error!=client::PairingLifecycleError::None)
        result.insert("error",QString::fromLatin1(client::pairingLifecycleErrorCode(pairing_.error).data()));
    else if(pairing_.apiError!=client::ClientApiError::None)result.insert("error",QStringLiteral("api_unavailable"));
    return result;
}
bool ClientLifecycleController::requestPairing(const ClientPairingOperation operation,const QString& code)
{
    if (localSourceActive_ || backgroundSuspended_ || observational_) return false;
    if(!configured_ || !bootstrapped_ || busy_ || pairingBusy_ || !worker_ || !subscriptionAudience().empty() ||
        !policyAllowsLegacyFeature(QStringLiteral("device_pairing")))return false;
    QString normalized;
    if (operation == ClientPairingOperation::Begin) {
        if (code.size() <= 4096) {
            for (const QChar character : code) {
                if (character.isSpace() || character == u'-' || character == QChar(0x2011) || character == QChar(0x2013)) continue;
                normalized.append(character.toUpper());
            }
        }
        if (normalized.size() != 40 || !std::ranges::all_of(normalized, [](QChar c) {
            return (c >= u'A' && c <= u'Z') || (c >= u'0' && c <= u'9'); })) {
            pairing_.error = client::PairingLifecycleError::InvalidInput;
            emit pairingChanged();
            return false;
        }
    }
    cancelBackgroundRequests();
    pairingBusy_=true;busy_=true;emit pairingChanged();emit changed();
    QPointer<ClientLifecycleController> guard(this);Worker* const worker=worker_;
    const auto account=accountGeneration_;const auto request=++pairingRequestGeneration_;
    worker->enqueue([worker,guard,account,request,operation,secret=normalized.toStdString()]()mutable{
        auto result=worker->pairing(operation,secret);
        profile::secureWipe(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(secret.data()),secret.size()));secret.clear();
        if(!guard)return;
        QMetaObject::invokeMethod(guard,[guard,account,request,result=std::move(result)]()mutable{
            if(!guard || guard->accountGeneration_!=account || guard->pairingRequestGeneration_!=request)return;
            guard->pairingBusy_=false;guard->busy_=false;
            if(!guard->subscriptionAudience().empty())return;
            auto enrollment=std::move(result.enrollment);result.enrollment.reset();guard->pairing_=std::move(result);
            if(enrollment)guard->applySnapshot(std::move(*enrollment));
            emit guard->pairingChanged();emit guard->changed();
        },Qt::QueuedConnection);
    });
    return true;
}
bool ClientLifecycleController::requestLocalNetworks(client::LocalNetworkCommand command)
{
    if (localSourceActive_ || backgroundSuspended_ || observational_ || !configured_ || !bootstrapped_ || busy_ ||
        localNetworksBusy_ || !worker_ || subscriptionAudience().empty() || command.audience != subscriptionAudience()) return false;
    const bool admission=command.action==client::LocalNetworkAction::Create || command.action==client::LocalNetworkAction::Join ||
        command.action==client::LocalNetworkAction::RotateInvite;
    if (admission && !policyAllowsLegacyFeature(QStringLiteral("local_networks"))) return false;
    // The serial worker preserves an already queued signed-profile refresh.
    // A page/list refresh must not cancel the route change it is observing.
    localNetworksBusy_=true; emit localNetworksChanged();
    QPointer<ClientLifecycleController> guard(this); Worker* const worker=worker_;
    const auto account=accountGeneration_, generation=subscriptionGeneration(), request=++localNetworksRequestGeneration_;
    const auto audience=command.audience;
    const bool routeMutation=command.action==client::LocalNetworkAction::Create ||
        command.action==client::LocalNetworkAction::Join || command.action==client::LocalNetworkAction::Leave ||
        command.action==client::LocalNetworkAction::Kick || command.action==client::LocalNetworkAction::Close ||
        command.action==client::LocalNetworkAction::SetActive;
    worker->enqueue([worker,guard,account,generation,request,audience,routeMutation,command=std::move(command)] {
        auto snapshot=worker->localNetworks(command);
        if (!guard) return;
        QMetaObject::invokeMethod(guard,[guard,account,generation,request,audience,routeMutation,snapshot=std::move(snapshot)]() mutable {
            if (!guard || guard->accountGeneration_ != account || guard->subscriptionGeneration() != generation ||
                guard->localNetworksRequestGeneration_ != request || guard->subscriptionAudience() != audience) return;
            const auto routes=[](const client::LocalNetworks& value) {
                std::vector<std::string> result;
                for (const auto& network:value.networks) for (const auto& member:network.members)
                    for (const auto& address:member.tunnelAddresses)
                        result.push_back(network.entryCode+(network.active ? ":active:" : ":inactive:")+address);
                std::ranges::sort(result);
                result.erase(std::unique(result.begin(),result.end()),result.end());
                return result;
            };
            const bool refreshRequired=(snapshot.value && snapshot.value->refreshRequired) ||
                (!snapshot.succeeded() && guard->localNetworks_.value && guard->localNetworks_.value->refreshRequired);
            // Only an applied route mutation needs a mandatory signed-profile
            // recheck. Rename/RotateInvite can make the display stale without
            // changing routing, and must preserve any earlier pending floor.
            const bool routeMutationApplied=routeMutation && (snapshot.succeeded() || refreshRequired);
            if (refreshRequired && guard->localNetworks_.value) {
                // The runtime may have no cached GET yet. Retain the UI's last
                // complete list and never let an empty stale sentinel hide it.
                auto previous=*guard->localNetworks_.value;
                previous.invite.clear(); previous.refreshRequired=true;
                snapshot.value=std::move(previous);
            }
            const bool rosterChanged=snapshot.succeeded() && snapshot.value->available &&
                routes(guard->localNetworks_.value.value_or(client::LocalNetworks{})) != routes(*snapshot.value);
            guard->localNetworksBusy_=false; guard->localNetworks_=std::move(snapshot); emit guard->localNetworksChanged();
            if (rosterChanged || routeMutationApplied) {
                ++guard->localNetworkRosterRevision_;
                if (!guard->localNetworkProfileVersionFloor_ && guard->connectionProfile_)
                    guard->localNetworkProfileVersionFloor_=guard->connectionProfile_->manifestVersion;
            }
            if (guard->localNetworkProfileVersionFloor_) guard->requestProfileRetry();
        },Qt::QueuedConnection);
    });
    return true;
}

bool ClientLifecycleController::requestDevices(ClientDeviceCommand command)
{
    if (localSourceActive_ || backgroundSuspended_ || observational_) return false;
    if(!configured_ || !bootstrapped_ || busy_ || devicesBusy_ || !worker_ ||
        subscriptionAudience().empty() || command.audience!=subscriptionAudience())return false;
    if(command.action!=ClientDeviceAction::Refresh &&
        ((command.action!=ClientDeviceAction::DiscardPending && !policyAllowsLegacyFeature(QStringLiteral("device_management"))) ||
            !command.deadline || std::chrono::steady_clock::now()>=*command.deadline))return false;
    cancelBackgroundRequests();
    devicesBusy_=true;emit devicesChanged();
    QPointer<ClientLifecycleController> guard(this);Worker* const worker=worker_;
    const auto accountGeneration=accountGeneration_;
    const auto generation=subscriptionGeneration();const auto request=++devicesRequestGeneration_;
    const auto audience=command.audience;
    worker->enqueue([worker,guard,accountGeneration,generation,request,audience,command=std::move(command)]{
        auto snapshot=worker->devices(command);
        if(!guard)return;
        QMetaObject::invokeMethod(guard,[guard,accountGeneration,generation,request,audience,snapshot=std::move(snapshot)]()mutable{
            if(!guard || guard->accountGeneration_!=accountGeneration || guard->subscriptionGeneration()!=generation ||
                guard->devicesRequestGeneration_!=request || guard->subscriptionAudience()!=audience)return;
            guard->devicesBusy_=false;
            if(snapshot.value && snapshot.value->audience!=audience)snapshot={.trustError=client::SignedPolicyError::WrongAudience};
            guard->devices_=std::move(snapshot);emit guard->devicesChanged();
        },Qt::QueuedConnection);
    });
    return true;
}
bool ClientLifecycleController::metadataBusy() const noexcept { return metadataBusy_; }
QString ClientLifecycleController::metadataLocale() const { return metadataLocale_; }
const ClientMetadataSnapshot& ClientLifecycleController::metadataSnapshot() const noexcept { return metadata_; }

void ClientLifecycleController::resetMetadata()
{
    metadataRefreshTimer_.stop();
    metadataRetryAttempt_ = 0;
    lastMetadataAttempt_ = {};
    metadataRefreshNotBefore_ = {};
    ++metadataLocaleGeneration_;
    metadata_ = {};
    metadata_.locale = metadataLocale_.toStdString();
    metadataBusy_ = false;
    metadataCacheLoaded_ = false;
    emit metadataChanged();
}

void ClientLifecycleController::setMetadataLocale(const QString& locale)
{
    if (locale != QStringLiteral("ru") && locale != QStringLiteral("en") &&
        locale != QStringLiteral("zh") && locale != QStringLiteral("fr") &&
        locale != QStringLiteral("de")) return;
    if (metadataLocale_ == locale) return;
    metadataLocale_ = locale;
    resetMetadata();
    requestMetadata(true);
}

void ClientLifecycleController::refreshMetadata() { requestMetadata(false); }

void ClientLifecycleController::setMetadataRefreshSchedule(MetadataRefreshSchedule schedule)
{
    if (bootstrapped_) return;
    if (schedule.minimumInterval < std::chrono::seconds{1} ||
        schedule.minimumInterval > std::chrono::minutes{5} ||
        schedule.regularInterval < schedule.minimumInterval || schedule.regularInterval > std::chrono::minutes{30} ||
        schedule.initialRetry < schedule.minimumInterval || schedule.maximumRetry < schedule.initialRetry ||
        schedule.maximumRetry > std::chrono::minutes{5}) return;
    metadataSchedule_ = schedule;
}

void ClientLifecycleController::scheduleMetadataRefresh()
{
    if (dormant() || backgroundSuspended_ || optionalMetadataSuspended_ || observational_) return;
    const auto wall = refreshWallNow();
    const auto steady = refreshSteadyNow();
    const auto healthy = [wall, steady](const auto& resource) {
        if (resource.empty && resource.fresh && resource.freshnessDeadline &&
            steady < *resource.freshnessDeadline && resource.apiError == client::ClientApiError::None) return true;
        return resource.available && resource.fresh && resource.value && resource.freshnessDeadline &&
            steady < *resource.freshnessDeadline && resource.value->freshAt(wall) &&
            resource.apiError == client::ClientApiError::None &&
            resource.trustError == client::SignedPolicyError::None &&
            resource.cacheError == profile::ManifestCacheError::None;
    };
    auto delay = metadataSchedule_.regularInterval;
    if (healthy(metadata_.notices) && healthy(metadata_.status)) {
        metadataRetryAttempt_ = 0;
    } else {
        delay = metadataSchedule_.initialRetry;
        for (std::uint32_t step = 0; step < metadataRetryAttempt_ && delay < metadataSchedule_.maximumRetry; ++step) {
            delay = delay > metadataSchedule_.maximumRetry / 2
                ? metadataSchedule_.maximumRetry : delay * 2;
        }
        if (metadataRetryAttempt_ != (std::numeric_limits<std::uint32_t>::max)()) ++metadataRetryAttempt_;
    }
    delay = (std::max)(metadataSchedule_.minimumInterval, delay);
    metadataRefreshNotBefore_ = steady + delay;
    metadataRefreshTimer_.start(static_cast<int>(delay.count()));
}

void ClientLifecycleController::requestMetadata(const bool cached)
{
    if (dormant() || optionalMetadataSuspended_) return;
    if (connectionProofPending_) { connectionProofDeferredRefreshes_ |= ProofDeferredMetadata; return; }
    if (!configured_ || !backgroundRefreshAllowed() || !metadataRefreshEnabled_ || metadataBusy_ || !worker_) return;
    if (busy_) {
        metadataRefreshTimer_.start(static_cast<int>(metadataSchedule_.minimumInterval.count()));
        return;
    }
    if (!cached && lastMetadataAttempt_ != std::chrono::steady_clock::time_point{}) {
        const auto remaining = metadataSchedule_.minimumInterval -
            std::chrono::duration_cast<std::chrono::milliseconds>(refreshSteadyNow() - lastMetadataAttempt_);
        if (remaining > std::chrono::milliseconds::zero()) {
            metadataRefreshTimer_.start(static_cast<int>(remaining.count() + 1));
            return;
        }
    }
    metadataRefreshTimer_.stop();
    if (!cached) lastMetadataAttempt_ = refreshSteadyNow();
    metadataBusy_ = true;
    emit metadataChanged();
    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    const auto accountGeneration = accountGeneration_;
    const auto localeGeneration = metadataLocaleGeneration_;
    const auto locale = metadataLocale_.toStdString();
    const auto control = backgroundRequestControl();
    worker->enqueue([worker, guard, accountGeneration, localeGeneration, locale, cached, control] {
        auto snapshot = worker->metadata(cached, locale, control);
        if (!guard) return;
        QMetaObject::invokeMethod(guard,
            [guard, accountGeneration, localeGeneration, locale, cached, control, snapshot = std::move(snapshot)]() mutable {
                if (control.stopToken.stop_requested() || !guard || guard->accountGeneration_ != accountGeneration ||
                    guard->metadataLocaleGeneration_ != localeGeneration ||
                    guard->metadataLocale_.toStdString() != locale) return;
                guard->metadataBusy_ = false;
                // A runtime response for another namespace never reaches UI.
                if (snapshot.locale == locale) guard->metadata_ = std::move(snapshot);
                if (cached) guard->metadataCacheLoaded_ = true;
                else if (guard->metadata_.notices.apiError == client::ClientApiError::None &&
                    guard->metadata_.status.apiError == client::ClientApiError::None &&
                    (guard->metadata_.notices.empty || guard->metadata_.notices.fresh) &&
                    (guard->metadata_.status.empty || guard->metadata_.status.fresh))
                    guard->lastMetadataSuccess_ = guard->refreshSteadyNow();
                emit guard->metadataChanged();
                if (cached) guard->refreshMetadata();
                else guard->scheduleMetadataRefresh();
            }, Qt::QueuedConnection);
    });
}

bool ClientLifecycleController::subscriptionRefreshEnabled() const noexcept { return subscriptionRefreshEnabled_; }
bool ClientLifecycleController::signedSubscriptionBusy() const noexcept { return signedSubscriptionBusy_; }
const ClientSubscriptionResourceSnapshot& ClientLifecycleController::subscriptionSnapshot() const noexcept { return signedSubscription_; }
std::string ClientLifecycleController::subscriptionAccountScope() const { return accounts_ ? accounts_->activeId() : std::string{}; }
std::string ClientLifecycleController::subscriptionAudience() const
{
    return subscriptionAudience_;
}
std::uint64_t ClientLifecycleController::subscriptionGeneration() const noexcept { return subscriptionGeneration_; }

void ClientLifecycleController::resetSignedSubscription()
{
    subscriptionRefreshTimer_.stop();
    ++subscriptionGeneration_;
    subscriptionRetryAttempt_ = 0;
    lastSubscriptionAttempt_ = {};
    subscriptionRefreshNotBefore_ = {};
    signedSubscription_ = {};
    signedSubscriptionBusy_ = false;
    subscriptionCacheLoaded_ = false;
    emit subscriptionChanged();
}

void ClientLifecycleController::refreshSignedSubscription() { requestSignedSubscription(false); }

void ClientLifecycleController::retainSubscriptionAuthority(ClientSubscriptionResourceSnapshot& snapshot,
    const std::string& account, const std::string& audience)
{
    if (snapshot.audience != audience) return;
    const auto key = std::pair{account, audience};
    auto found = subscriptionLeases_.find(key);
    const bool signedDocument = snapshot.authenticated && snapshot.signedValue && !snapshot.legacyValue &&
        snapshot.provenance == SubscriptionProvenance::SignedSchema2 && snapshot.signedValue->audience == audience;
    // An authenticated endpoint's unavailable result can carry no usable
    // document after cache loss. Its withdrawal still belongs to this scoped
    // request, and must survive cache restoration/runtime recomposition.
    if (!signedDocument && !snapshot.capabilityUnavailable) {
        if (found != subscriptionLeases_.end() && found->second.capabilityUnavailable) {
            snapshot.capabilityUnavailable = true;
            snapshot.freshSigned = false;
        }
        return;
    }
    if (found == subscriptionLeases_.end()) {
        if (subscriptionLeases_.size() >= 1024U) {
            snapshot.freshSigned = false;
            snapshot.apiError = client::ClientApiError::InvalidResponse;
            return;
        }
        found = subscriptionLeases_.emplace(key, SubscriptionLeaseRecord{}).first;
    }
    auto& record = found->second;
    if (!signedDocument) {
        record.capabilityUnavailable = true;
        snapshot.capabilityUnavailable = true;
        snapshot.freshSigned = false;
        return;
    }
    const auto version = snapshot.signedValue->version;
    if (version == 0U || version < record.version) {
        snapshot.freshSigned = false;
        snapshot.trustError = client::SignedPolicyError::Rollback;
        return;
    }
    if (version > record.version) {
        record.version = version;
        record.metadataDeadline.reset();
        record.actionableDeadline.reset();
    }
    const auto retainMinimum = [](auto& retained, auto& incoming) {
        if (!incoming) return;
        if (retained) *incoming = (std::min)(*incoming, *retained);
        retained = incoming;
    };
    retainMinimum(record.metadataDeadline, snapshot.freshnessDeadline);
    retainMinimum(record.actionableDeadline, snapshot.actionableDeadline);
    if (snapshot.durableModifiedResponse && snapshot.signedFloorPresence == profile::VersionRecordPresence::Present &&
        snapshot.trustError == client::SignedPolicyError::None && snapshot.cacheError == profile::ManifestCacheError::None) {
        record.capabilityUnavailable = false;
    }
    record.capabilityUnavailable = record.capabilityUnavailable || snapshot.capabilityUnavailable;
    snapshot.capabilityUnavailable = record.capabilityUnavailable;
    // Clock interpretation belongs to the runtime/view; retaining minima is
    // independent of UI timer delivery. Never manufacture a missing lease.
    if (!snapshot.freshnessDeadline || !snapshot.actionableDeadline || snapshot.capabilityUnavailable) {
        snapshot.freshSigned = false;
    }
}

void ClientLifecycleController::setSubscriptionRefreshSchedule(MetadataRefreshSchedule schedule)
{
    if (bootstrapped_) return;
    if (schedule.minimumInterval < std::chrono::seconds{1} ||
        schedule.minimumInterval > std::chrono::minutes{5} ||
        schedule.regularInterval < schedule.minimumInterval || schedule.regularInterval > std::chrono::minutes{30} ||
        schedule.initialRetry < schedule.minimumInterval || schedule.maximumRetry < schedule.initialRetry ||
        schedule.maximumRetry > std::chrono::minutes{5}) return;
    subscriptionSchedule_ = schedule;
}

void ClientLifecycleController::scheduleSubscriptionRefresh()
{
    if (dormant() || backgroundSuspended_ || optionalMetadataSuspended_ || observational_) return;
    const auto steady = refreshSteadyNow();
    // Authority expiry is enforced by runtime/view leases. A successful
    // authenticated response does not become a transport outage when its
    // data expires before the next planned refresh.
    const bool healthy = signedSubscription_.apiError == client::ClientApiError::None &&
        signedSubscription_.trustError == client::SignedPolicyError::None &&
        signedSubscription_.cacheError == profile::ManifestCacheError::None &&
        (signedSubscription_.authenticated || signedSubscription_.legacyValue ||
            signedSubscription_.capabilityUnavailable);
    auto delay = subscriptionSchedule_.regularInterval;
    if (healthy) {
        subscriptionRetryAttempt_ = 0;
    } else {
        delay = subscriptionSchedule_.initialRetry;
        for (std::uint32_t step = 0; step < subscriptionRetryAttempt_ && delay < subscriptionSchedule_.maximumRetry; ++step) {
            delay = delay > subscriptionSchedule_.maximumRetry / 2
                ? subscriptionSchedule_.maximumRetry : delay * 2;
        }
        if (subscriptionRetryAttempt_ != (std::numeric_limits<std::uint32_t>::max)()) ++subscriptionRetryAttempt_;
    }
    const auto selected = (std::max)(subscriptionSchedule_.minimumInterval, delay);
    subscriptionRefreshNotBefore_ = steady + selected;
    subscriptionRefreshTimer_.start(static_cast<int>(selected.count() + 1));
}

void ClientLifecycleController::requestSignedSubscription(const bool cached)
{
    if (dormant() || optionalMetadataSuspended_) return;
    if (connectionProofPending_) { connectionProofDeferredRefreshes_ |= ProofDeferredSubscription; return; }
    const auto audience = subscriptionAudience();
    if (!configured_ || !backgroundRefreshAllowed() || !subscriptionRefreshEnabled_ || audience.empty() ||
        signedSubscriptionBusy_ || !worker_) return;
    if (busy_) {
        subscriptionRefreshNotBefore_ = refreshSteadyNow() + subscriptionSchedule_.minimumInterval;
        subscriptionRefreshTimer_.start(static_cast<int>(subscriptionSchedule_.minimumInterval.count()));
        return;
    }
    if (!cached && lastSubscriptionAttempt_ != std::chrono::steady_clock::time_point{}) {
        const auto remaining = subscriptionSchedule_.minimumInterval -
            std::chrono::duration_cast<std::chrono::milliseconds>(refreshSteadyNow() - lastSubscriptionAttempt_);
        if (remaining > std::chrono::milliseconds::zero()) {
            subscriptionRefreshNotBefore_ = lastSubscriptionAttempt_ + subscriptionSchedule_.minimumInterval;
            subscriptionRefreshTimer_.start(static_cast<int>(remaining.count() + 1));
            return;
        }
    }
    subscriptionRefreshTimer_.stop();
    subscriptionRefreshNotBefore_ = {};
    if (!cached) lastSubscriptionAttempt_ = refreshSteadyNow();
    signedSubscriptionBusy_ = true;
    emit subscriptionChanged();
    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    const auto accountGeneration = accountGeneration_;
    const auto generation = subscriptionGeneration_;
    const auto account = subscriptionAccountScope();
    const bool revalidate = signedSubscription_.capabilityUnavailable;
    const auto control = backgroundRequestControl();
    worker->enqueue([worker, guard, accountGeneration, generation, audience, account, cached, revalidate, control] {
        auto snapshot = worker->subscriptionMetadata(cached, revalidate, control);
        if (!guard) return;
        QMetaObject::invokeMethod(guard,
            [guard, accountGeneration, generation, audience, account, cached, control, snapshot = std::move(snapshot)]() mutable {
                if (control.stopToken.stop_requested() || !guard || guard->accountGeneration_ != accountGeneration ||
                    guard->subscriptionGeneration_ != generation ||
                    guard->subscriptionAudience() != audience || guard->subscriptionAccountScope() != account) return;
                guard->signedSubscriptionBusy_ = false;
                const bool sameAudience = snapshot.audience == audience &&
                    (!snapshot.signedValue || snapshot.signedValue->audience == audience);
                if (sameAudience) {
                    guard->retainSubscriptionAuthority(snapshot, account, audience);
                    guard->signedSubscription_ = std::move(snapshot);
                } else {
                    // Empty failures clear only this request's busy state.
                    // No identity or signed authority is repaired from UI.
                    guard->signedSubscription_ = {.audience = audience,
                        .apiError = snapshot.apiError == client::ClientApiError::None
                            ? client::ClientApiError::InvalidResponse : snapshot.apiError,
                        .trustError = snapshot.trustError, .cacheError = snapshot.cacheError};
                }
                if (cached) guard->subscriptionCacheLoaded_ = true;
                else if (guard->signedSubscription_.apiError == client::ClientApiError::None &&
                    guard->signedSubscription_.freshSigned) guard->lastSubscriptionSuccess_ = guard->refreshSteadyNow();
                guard->describeActiveAccount();
                emit guard->subscriptionChanged();
                if (!cached && guard->signedSubscription_.freshSigned &&
                    guard->signedSubscription_.signedValue &&
                    guard->signedSubscription_.signedValue->entitlementState == client::SubscriptionEntitlementState::Active)
                    guard->revalidateProvisioningAfterEvent();
                if (cached) guard->refreshSignedSubscription();
                else guard->scheduleSubscriptionRefresh();
            }, Qt::QueuedConnection);
    });
}

void ClientLifecycleController::applyPolicySnapshot(ClientPolicySnapshot snapshot)
{
    if (backgroundSuspended_) return;
    if (!snapshot.available && policy_.available) {
        policy_.restricted = policy_.restricted || snapshot.restricted;
        policy_.apiError = snapshot.apiError;
        policy_.trustError = snapshot.trustError;
        policy_.cacheError = snapshot.cacheError;
        expirePolicyIfNeeded();
        if (policyRestricted()) resetDiagnosticsScope(false);
        emit changed();
        return;
    }
    policy_ = std::move(snapshot);
    policyExpiryTimer_.stop();
    policyFreshUntil_ = {};
    if (policy_.available && policy_.fresh) {
        const auto monotonicNow = std::chrono::steady_clock::now();
        auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(
            policy_.expiresAt - std::chrono::system_clock::now());
        if (policy_.freshnessRemaining) remaining = (std::min)(remaining, *policy_.freshnessRemaining);
        auto deadline = monotonicNow + remaining;
        if (policy_.freshnessDeadline) deadline = (std::min)(deadline, *policy_.freshnessDeadline);
        if (deadline > monotonicNow) {
            policyFreshUntil_ = deadline;
            const auto boundedRemaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - monotonicNow);
            policyExpiryTimer_.start(static_cast<int>((std::min)(boundedRemaining.count() + 1,
                static_cast<std::chrono::milliseconds::rep>((std::numeric_limits<int>::max)()))));
        } else {
            policy_.fresh = false;
            policy_.flags.clear();
        }
    }
    if (policyRestricted()) resetDiagnosticsScope(false);
    emit changed();
    // Re-enabling a policy can leave the same profile/route in place. Restore
    // the protected pending operation locally; this never submits it.
    if (!policyRestricted()) requestSavedDiagnostics();
}

void ClientLifecycleController::expirePolicyIfNeeded()
{
    if (policy_.available && policy_.fresh && !policyFresh()) {
        policy_.fresh = false;
        policy_.flags.clear();
        // Stop an in-flight request on the GUI timer immediately; a queued
        // credential-worker refresh cannot revoke its receipt authority in time.
        resetDiagnosticsScope(false);
        emit changed();
    }
}

void ClientLifecycleController::refreshPolicy()
{
    if (connectionProofPending_) { connectionProofDeferredRefreshes_ |= ProofDeferredPolicy; return; }
    if (dormant() || !configured_ || !backgroundRefreshAllowed() || !policyRefreshEnabled_ || policyBusy_ || !worker_) return;
    policyBusy_ = true;
    emit changed();
    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    const auto generation = accountGeneration_;
    const auto control = backgroundRequestControl();
    worker->enqueue([worker, guard, generation, control] {
        auto snapshot = worker->refreshPolicy(control);
        if (!guard) return;
        QMetaObject::invokeMethod(guard, [guard, generation, control, snapshot = std::move(snapshot)]() mutable {
            if (control.stopToken.stop_requested() || !guard || guard->accountGeneration_ != generation) return;
            guard->policyBusy_ = false;
            guard->applyPolicySnapshot(std::move(snapshot));
        }, Qt::QueuedConnection);
    });
}

bool ClientLifecycleController::busy() const noexcept
{
    return busy_ && !(initializationRetryNeeded_ && error_ == QStringLiteral("service_unavailable"));
}

bool ClientLifecycleController::localSourceActive() const noexcept
{
    return localSourceActive_;
}

bool ClientLifecycleController::localSourceActivationReady() const noexcept
{
    // Read-only projection of the existing setLocalSourceActive(true) barrier.
    // The mutating method below remains the authoritative admission check.
    return localSourceActive_ || !(busy_ || enrollmentRequestInFlight_ || keyResetInFlight_ ||
        exitBusy_ || catalogBusy_ || catalogProfileInFlight_ || profileRetryBusy_ ||
        exitsRefreshBusy_ || pairingBusy_ || devicesBusy_ || localNetworksBusy_ ||
        (worker_ && !worker_->idle()));
}

bool ClientLifecycleController::setLocalSourceActive(const bool active, const bool resumeOperator)
{
    if (localSourceActive_ == active) return true;
    if (active && (busy_ || enrollmentRequestInFlight_ || keyResetInFlight_ ||
        exitBusy_ || catalogBusy_ || catalogProfileInFlight_ || profileRetryBusy_ ||
        exitsRefreshBusy_ || pairingBusy_ || devicesBusy_ || localNetworksBusy_ ||
        (worker_ && !worker_->idle()))) return false;

    localSourceActive_ = active;
    cachedProfileRetryTimer_.stop();
    cachedProfileRetryPending_ = false;
    cachedProfileRetryBusy_ = false;
    cachedProfileRetryAttempt_ = 0U;
    cachedConnection_ = {};
    cancelBackgroundRequests();
    initializationRetryTimer_.stop();
    enrollmentRetryTimer_.stop();
    catalogRefreshTimer_.stop();
    profileRetryTimer_.stop();
    profileRenewalTimer_.stop();
    metadataRefreshTimer_.stop();
    subscriptionRefreshTimer_.stop();
    catalogEventPending_ = false;
    catalogEventEligibleAt_ = {};
    // The agent now belongs to another source. Preserve operator credentials,
    // audience and subscription, but never reuse the old connection binding.
    profileReady_ = false;
    connectionProfile_.reset();
    connectionCandidates_.clear();
    connectionPolicy_.reset();
    profileRefreshAfter_.reset();
    emit changed();
    // Bootstrap explicitly stages the verified cached operator manifest. A
    // restored UI binding alone cannot replace the agent's local admission.
    if (!active && resumeOperator && configured_) start(observational_);
    return true;
}

QString ClientLifecycleController::state() const
{
    return state_;
}

QString ClientLifecycleController::error() const
{
    return error_;
}

bool ClientLifecycleController::profileReady() const noexcept
{
    return profileReady_;
}

bool ClientLifecycleController::profileAcquisitionPending() const noexcept
{
    if (profileReady_ || localSourceActive_ || policyRestricted() || deferredProvisioningFailure(error_))
        return false;
    // A timer further away than this is a schedule, not an answer the caller
    // can usefully wait for (e.g. a server Retry-After or the 15 min deferral).
    constexpr int horizonMs = 60000;
    const auto soon = [](const QTimer& timer) {
        return timer.isActive() && timer.remainingTime() <= horizonMs;
    };
    return busy_ || catalogBusy_ || catalogProfileInFlight_ || profileRetryBusy_ ||
        cachedProfileRetryBusy_ || cachedProfileRetryPending_ ||
        soon(profileRetryTimer_) || soon(cachedProfileRetryTimer_) ||
        (!catalogRetryPending_ && soon(catalogRefreshTimer_));
}

ClientLifecycleController::ProfileExpedite ClientLifecycleController::expediteProfileAcquisition()
{
    if (profileReady_ || localSourceActive_ || policyRestricted() || deferredProvisioningFailure(error_))
        return ProfileExpedite::Unavailable;
    // A profile request already on its way is the answer; asking again after
    // it fails would skip that attempt's backoff.
    if (catalogProfileInFlight_ || profileRetryBusy_ || cachedProfileRetryBusy_ || cachedProfileRetryPending_)
        return ProfileExpedite::Started;
    // Never supersede other work in flight: requestProfileRetry() would cancel
    // an optional catalog/exits/policy refresh the command may need.
    if (busy_ || catalogBusy_ || policyBusy_ || metadataBusy_ || signedSubscriptionBusy_ || exitsRefreshBusy_)
        return ProfileExpedite::Deferred;
    // The server's Retry-After, account/enrolment guards and the backoff of a
    // failed attempt all still apply inside requestProfileRetry().
    requestProfileRetry();
    return profileRetryBusy_ || profileRetryTimer_.isActive()
        ? ProfileExpedite::Started : ProfileExpedite::Unavailable;
}

bool ClientLifecycleController::serviceStarting() const noexcept
{
    return !localSourceActive_ && !profileReady_ &&
        ((busy_ && state_ == QStringLiteral("loading")) || cachedProfileRetryPending_);
}

const std::vector<failover::Candidate>& ClientLifecycleController::cachedConnectionCandidates() const noexcept
{ return cachedConnection_.candidates; }
const std::string& ClientLifecycleController::cachedConnectionExitRegion() const noexcept
{ return cachedConnection_.exitRegion; }
const std::map<std::string, EntryDisplayLabel>& ClientLifecycleController::cachedConnectionEntryLabels() const noexcept
{ return cachedConnection_.entryLabels; }

bool ClientLifecycleController::needsAccessKey() const noexcept
{
    // Bootstrap must authorize either enrollment or address-only discovery
    // for the authenticated existing device before a key can be accepted.
    // A revoked device has already dropped its credentials, so it is free to
    // take a key exactly like an unenrolled one.
    return !localSourceActive_ && configured_ && bootstrapped_ && !busy_ && (!accounts_ || accounts_->indexReadable()) &&
        error_ != QStringLiteral("initialization_failure") &&
        error_ != QStringLiteral("service_unavailable") &&
        error_ != QStringLiteral("client_storage_unavailable") &&
        error_ != QStringLiteral("invalid_snapshot") &&
        (keyEditing_ ||
        (state_ == QStringLiteral("unenrolled") ||
         state_ == QStringLiteral("activation_required") ||
         state_ == QStringLiteral("discovery_required") ||
         state_ == QStringLiteral("revoked") ||
         (localEnrollmentResetRequired_ && accounts_) ||
         (state_ == QStringLiteral("recovery_required") && accounts_ && !pendingEnrollment_ &&
          error_ != QStringLiteral("initialization_failure") &&
          error_ != QStringLiteral("service_unavailable") &&
          error_ != QStringLiteral("invalid_snapshot"))));
}

bool ClientLifecycleController::recoverable() const noexcept
{
    return !localSourceActive_ && configured_ && bootstrapped_ && !busy_ && !keyEditing_ && pendingEnrollment_ &&
        !localEnrollmentResetRequired_ &&
        error_ != QStringLiteral("invalid_snapshot") &&
        error_ != QStringLiteral("initialization_failure") &&
        error_ != QStringLiteral("service_unavailable") &&
        error_ != QStringLiteral("client_storage_unavailable") &&
        error_ != QStringLiteral("identity_failure") &&
        state_ == QStringLiteral("recovery_required");
}

bool ClientLifecycleController::catalogBusy() const noexcept
{
    return catalogBusy_;
}

bool ClientLifecycleController::catalogReady() const noexcept
{
    return catalogReady_;
}

QString ClientLifecycleController::catalogError() const
{
    return catalogError_;
}

QString ClientLifecycleController::catalogSource() const
{
    return catalogSource_;
}

QString ClientLifecycleController::catalogScheduleError() const
{
    return catalogScheduleError_;
}

QStringList ClientLifecycleController::catalogProtocols() const
{
    return catalogProtocols_;
}

const std::optional<
    agent::LocalAgentVpnProfileBinding>&
ClientLifecycleController::connectionProfile() const noexcept
{
    return connectionProfile_;
}

const std::vector<failover::Candidate>&
ClientLifecycleController::connectionCandidates() const noexcept
{
    return connectionCandidates_;
}

const std::optional<failover::FailoverPolicy>&
ClientLifecycleController::connectionPolicy() const noexcept
{
    return connectionPolicy_;
}

const std::string&
ClientLifecycleController::connectionExitRegion() const noexcept
{
    return connectionExitRegion_;
}

const std::map<std::string, EntryDisplayLabel>&
ClientLifecycleController::connectionEntryLabels() const noexcept
{
    return connectionEntryLabels_;
}

const std::optional<client::SubscriptionStatus>&
ClientLifecycleController::subscription() const noexcept
{
    return subscription_;
}

void ClientLifecycleController::applySubscription(
    client::SubscriptionStatus status)
{
    // Only for a device that is still enrolled: a reply that raced an
    // unenrolment must not bring the previous plan back on screen.
    if (state_ != QStringLiteral("enrolled_online") &&
        state_ != QStringLiteral("enrolled_offline")) {
        return;
    }
    if (status.available) {
        subscription_ = std::move(status);
    } else {
        subscription_.reset();
    }
    describeActiveAccount();
    emit changed();
    if (subscription_ && subscription_->expiresAtUnixSeconds > wallClockUnixMilliseconds() / 1000)
        revalidateProvisioningAfterEvent();
}

const std::optional<client::DeviceExits>&
ClientLifecycleController::exits() const noexcept
{
    return exits_;
}

bool ClientLifecycleController::exitBusy() const noexcept
{
    return exitBusy_;
}

QString ClientLifecycleController::exitError() const
{
    return exitError_;
}

int ClientLifecycleController::exitSwitchElapsedSeconds() const noexcept
{
    if (!exitBusy_) return 0;
    return static_cast<int>((std::min)(exitSwitchElapsed_.elapsed() / 1000,
        static_cast<qint64>(client::ExitSwitchTimeout.count())));
}

QString ClientLifecycleController::pendingExitCode() const
{
    return exitBusy_ ? exitIntentObservation_.requestedCode : QString{};
}

void ClientLifecycleController::cancelExitSwitch()
{
    if (!exitBusy_) return;
    exitSwitchStop_.request_stop();
    exitSwitchProgressTimer_.stop();
    exitIntentObservation_.pending = false;
    exitIntentObservation_.succeeded = false;
    exitIntentObservation_.reason = QStringLiteral("request_cancelled");
    exitBusy_ = false;
    emit changed();
    emit exitSwitchProgressChanged();
}

namespace {

[[nodiscard]] QString activeAccountName(const std::shared_ptr<ClientAccounts>& accounts)
{
    const std::string id = accounts != nullptr ? accounts->activeId() : std::string{};
    return id.empty() ? QStringLiteral("default") : QString::fromStdString(id);
}

[[nodiscard]] QString exitsCacheKey(const std::shared_ptr<ClientAccounts>& accounts)
{
    return QStringLiteral("clientExits/") + activeAccountName(accounts);
}

[[nodiscard]] QString exitPreferenceKey(const std::shared_ptr<ClientAccounts>& accounts)
{
    return QStringLiteral("clientExitMode/") + activeAccountName(accounts);
}

} // namespace

void ClientLifecycleController::applyExits(client::DeviceExits exits)
{
    if (state_ != QStringLiteral("enrolled_online") &&
        state_ != QStringLiteral("enrolled_offline")) {
        return;
    }
    if (exits.available && !exits.options.empty()) {
        if (exits.fromEntry && exits_) {
            // An entry's own list does not name the exact protocols. They
            // belong to the exit, not to the service that answered.
            for (auto& option : exits.options) {
                const auto known = std::ranges::find(exits_->options, option.code, &client::ExitOption::code);
                if (known != exits_->options.end()) option.exactProtocols = known->exactProtocols;
            }
        }
        // The signed profile names the country of its exit, nothing finer: it
        // cannot tell two exits of one country apart, so neither is exact.
        for (auto& option : exits.options)
            if (std::ranges::count(exits.options, option.region, &client::ExitOption::region) > 1)
                option.exactProtocols.clear();
        // Read before the list is stored: a remembered list without a mode is
        // an earlier version's choice, no list at all is a new device.
        const auto preference = exitPreference();
        exits_ = std::move(exits);
        storeExitPreference(preference);
    } else {
        exits_.reset();
    }
    exitsFromCache_ = false;
    storeCachedExits(exits_);
    describeActiveAccount();
    emit changed();
}

ExitPreference ClientLifecycleController::exitPreference() const
{
    // Not cached: the command line shares this setting with the window.
    const auto stored = QJsonDocument::fromJson(
        QSettings().value(exitPreferenceKey(accounts_)).toByteArray()).object();
    const auto mode = stored.value(QStringLiteral("mode")).toString();
    const auto code = stored.value(QStringLiteral("code")).toString().left(16).toStdString();
    ExitPreference preference;
    if (mode == QStringLiteral("required") && !code.empty()) preference = {ExitMode::Required, code};
    else if (mode == QStringLiteral("preferred")) preference = {ExitMode::Preferred, code};
    // Versions before the modes kept the exit the user had picked.
    else if (mode.isEmpty()) {
        const auto cached = loadCachedExits();
        if (!cached) return preference;
        preference = {ExitMode::Preferred, cached->current};
    }
    return preference;
}

void ClientLifecycleController::storeExitPreference(const std::optional<ExitPreference>& preference) const
{
    const auto mutation = [&] {
        QSettings settings;
        const auto key = exitPreferenceKey(accounts_);
        if (!preference) {
            settings.remove(key);
            return;
        }
        const auto value = QJsonDocument(QJsonObject{
            {QStringLiteral("mode"), preference->mode == ExitMode::Required ? QStringLiteral("required")
                : preference->mode == ExitMode::Preferred ? QStringLiteral("preferred") : QStringLiteral("automatic")},
            {QStringLiteral("code"), QString::fromStdString(preference->code)},
        }).toJson(QJsonDocument::Compact);
        if (settings.value(key).toByteArray() != value) settings.setValue(key, value);
    };
    if (storageMutationAdmission_) (void)storageMutationAdmission_(mutation);
    else mutation();
}

bool ClientLifecycleController::setExitMode(const ExitMode mode)
{
    if (localSourceActive_ || exitBusy_) return false;
    ExitPreference preference{.mode = mode};
    if (mode != ExitMode::Automatic) {
        if (!exits_ || !exits_->chooseExit) return false;
        const auto option = std::ranges::find(exits_->options, exits_->current, &client::ExitOption::code);
        if (option == exits_->options.end() ||
            (mode == ExitMode::Required && option->exactProtocols.empty())) return false;
        preference.code = option->code;
    }
    storeExitPreference(preference);
    if (exitPreference().mode != mode) return false;
    exitError_.clear();
    returnToRequiredExit(true);
    emit changed();
    return true;
}

std::optional<ExitRequirement> ClientLifecycleController::exitRequirement() const
{
    if (localSourceActive_ || (exits_ && !exits_->chooseExit)) return std::nullopt;
    const auto preference = exitPreference();
    if (preference.mode != ExitMode::Required) return std::nullopt;
    ExitRequirement result{.code = preference.code};
    if (!exits_) {
        result.reason = QStringLiteral("list_unavailable");
        return result;
    }
    const auto option = std::ranges::find(exits_->options, preference.code, &client::ExitOption::code);
    if (option == exits_->options.end() || option->locked) {
        result.reason = QStringLiteral("exit_unavailable");
    } else if (exits_->current != preference.code) {
        result.reason = QStringLiteral("exit_replaced");
    } else if (option->exactProtocols.empty()) {
        result.reason = QStringLiteral("protocol_unavailable");
    } else if (exitProfilePending() || connectionExitRegion_ != option->region) {
        // The signed profile, not the list, proves where the addresses lead.
        result.reason = QStringLiteral("profile_pending");
    } else {
        result.entries = option->entries;
        result.protocols = option->exactProtocols;
    }
    return result;
}

bool ClientLifecycleController::exitProfilePending() const noexcept
{
    return exitProfileFloor_ && (!connectionProfile_ ||
        connectionProfile_->manifestVersion <= exitProfileFloor_->manifestVersion);
}

void ClientLifecycleController::requestExitProfile()
{
    if (!connectionProfile_) return;
    exitProfileFloor_ = *connectionProfile_;
    exitProfileAskedAgain_ = false;
    if (connectionProofPending_) { connectionProofDeferredRefreshes_ |= ProofDeferredExitProfile; return; }
    requestProfileRetry();
}

void ClientLifecycleController::returnToRequiredExit(const bool userRequested)
{
    // The operator moves a device off a failed or exhausted exit by itself.
    // Nothing connects through the replacement, so ask for the exit back.
    scheduleRequiredExitCheck();
    const auto requirement = exitRequirement();
    if (!requirement || !exits_ || exits_->fromEntry || observational_ || exitBusy_) return;
    if (requirement->reason.isEmpty()) {
        // The exit is still this device's; its paths may have been reissued.
        if (requiredExitUnreached_ && !userRequested) requestProfileRetry();
        return;
    }
    const bool replaced = requirement->reason == QStringLiteral("exit_replaced");
    if (!replaced && (requirement->reason != QStringLiteral("profile_pending") || exitProfilePending())) return;
    const auto now = refreshSteadyNow();
    if (!userRequested && requiredExitRetryAt_ && now < *requiredExitRetryAt_) return;
    requiredExitRetryAt_ = now + std::chrono::minutes(5);
    if (replaced) selectExit(QString::fromStdString(requirement->code));
    else requestExitProfile();
}

void ClientLifecycleController::setRequiredExitUnreached(const bool unreached)
{
    if (requiredExitUnreached_ == unreached) return;
    requiredExitUnreached_ = unreached;
    scheduleRequiredExitCheck();
    const auto now = refreshSteadyNow();
    if (!unreached || (requiredExitCheckedAt_ && now - *requiredExitCheckedAt_ < std::chrono::minutes(1))) return;
    requiredExitCheckedAt_ = now;
    requestExitsRefresh();
}

void ClientLifecycleController::scheduleRequiredExitCheck()
{
    const auto requirement = exitRequirement();
    if (!requirement || (requirement->reason.isEmpty() && !requiredExitUnreached_) || observational_ || dormant())
        requiredExitTimer_.stop();
    // The regular refresh is too rare for a device that waits offline.
    else if (!requiredExitTimer_.isActive()) requiredExitTimer_.start(std::chrono::minutes(5));
}

void ClientLifecycleController::requestExitsRefresh()
{
    if (connectionProofPending_) { connectionProofDeferredRefreshes_ |= ProofDeferredExits; return; }
    if (localSourceActive_ || dormant() || backgroundSuspended_ || observational_) return;
    if (worker_ == nullptr || exitBusy_ || exitsRefreshBusy_ ||
        (state_ != QStringLiteral("enrolled_online") &&
            state_ != QStringLiteral("enrolled_offline"))) {
        return;
    }
    exitsRefreshBusy_ = true;
    const auto control = backgroundRequestControl();
    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    const std::uint64_t generation = accountGeneration_;
    worker->enqueue([worker, guard, generation, control] {
            auto result = worker->refreshExits(control);
            if (guard.isNull()) {
                return;
            }
            QMetaObject::invokeMethod(
                guard,
                [guard, generation, control, result = std::move(result)]() mutable {
                    if (control.stopToken.stop_requested() || !guard || guard->accountGeneration_ != generation) return;
                    guard->exitsRefreshBusy_ = false;
                    if (result.has_value() && !guard->exitBusy_ &&
                        guard->accountGeneration_ == generation) {
                        guard->applyExits(std::move(*result));
                        if (guard) guard->returnToRequiredExit();
                    } else {
                        guard->scheduleRequiredExitCheck();
                        emit guard->exitsRefreshChanged();
                    }
                },
                Qt::QueuedConnection);
        });
    emit exitsRefreshChanged();
}

std::optional<client::DeviceExits> ClientLifecycleController::loadCachedExits() const
{
    const QByteArray stored =
        QSettings().value(exitsCacheKey(accounts_)).toByteArray();
    const QJsonDocument document = QJsonDocument::fromJson(stored);
    if (!document.isObject()) {
        return std::nullopt;
    }
    const QJsonObject root = document.object();
    client::DeviceExits exits;
    exits.available = true;
    exits.current = root.value(QStringLiteral("current")).toString().left(16).toStdString();
    exits.chooseEntry = root.value(QStringLiteral("chooseEntry")).toBool(true);
    // Where the list came from decides where a switch goes; records written
    // before this field existed came from the API.
    exits.fromEntry = root.value(QStringLiteral("fromEntry")).toBool(false);
    exits.chooseExit = root.value(QStringLiteral("chooseExit")).toBool(true);
    const QJsonArray options = root.value(QStringLiteral("options")).toArray();
    for (const QJsonValue& value : options) {
        const QJsonObject item = value.toObject();
        client::ExitOption option;
        option.code = item.value(QStringLiteral("code")).toString().left(16).toStdString();
        option.region = item.value(QStringLiteral("region")).toString().left(2).toStdString();
        const auto label = item.value(QStringLiteral("label")).toString();
        // Keep the entire label, including both halves of any surrogate pair.
        if (label.isEmpty() || label.size() > 128 || !label.isValidUtf16() ||
            label.toUcs4().size() > 64 || std::ranges::any_of(label, [](QChar c) {
                return c.unicode() < 0x20U || c.unicode() == 0x7FU;
            })) return std::nullopt;
        option.label = label.toStdString();
        option.locked = item.value(QStringLiteral("locked")).toBool(false);
        const auto pingHost = item.value(QStringLiteral("pingHost")).toString();
        if (pingHost.size() <= 253) {
            const auto hostname = pingHost.toStdString();
            if (profile::isServerPingHost(hostname)) option.pingHost = hostname;
        }
        for (const QJsonValue& entry : item.value(QStringLiteral("entries")).toArray()) {
            option.entries.push_back(entry.toString().left(64).toStdString());
        }
        for (const QJsonValue& protocol : item.value(QStringLiteral("exactProtocols")).toArray()) {
            option.exactProtocols.push_back(protocol.toString().left(16).toStdString());
        }
        if (option.code.size() < 2U || option.region.size() != 2U) {
            return std::nullopt;
        }
        exits.options.push_back(std::move(option));
        if (exits.options.size() > 64U) {
            return std::nullopt;
        }
    }
    if (exits.options.empty()) {
        return std::nullopt;
    }
    return exits;
}

void ClientLifecycleController::storeCachedExits(
    const std::optional<client::DeviceExits>& exits) const
{
    const auto mutation=[&] {
    QSettings settings;
    if (!exits.has_value()) {
        settings.remove(exitsCacheKey(accounts_));
        return;
    }
    QJsonArray options;
    for (const auto& option : exits->options) {
        QJsonArray entries;
        for (const auto& entry : option.entries) {
            entries.append(QString::fromStdString(entry));
        }
        QJsonObject cachedOption{
            {QStringLiteral("code"), QString::fromStdString(option.code)},
            {QStringLiteral("region"), QString::fromStdString(option.region)},
            {QStringLiteral("label"), QString::fromStdString(option.label)},
            {QStringLiteral("locked"), option.locked},
            {QStringLiteral("entries"), entries},
        };
        if (!option.pingHost.empty()) {
            cachedOption.insert(QStringLiteral("pingHost"), QString::fromStdString(option.pingHost));
        }
        if (!option.exactProtocols.empty()) {
            QJsonArray protocols;
            for (const auto& protocol : option.exactProtocols) protocols.append(QString::fromStdString(protocol));
            cachedOption.insert(QStringLiteral("exactProtocols"), protocols);
        }
        options.append(cachedOption);
    }
    const QJsonObject root{
        {QStringLiteral("current"), QString::fromStdString(exits->current)},
        {QStringLiteral("chooseEntry"), exits->chooseEntry},
        {QStringLiteral("chooseExit"), exits->chooseExit},
        {QStringLiteral("fromEntry"), exits->fromEntry},
        {QStringLiteral("options"), options},
    };
    settings.setValue(exitsCacheKey(accounts_),
        QJsonDocument(root).toJson(QJsonDocument::Compact));
    };
    if(storageMutationAdmission_)(void)storageMutationAdmission_(mutation);
    else mutation();
}

void ClientLifecycleController::selectExit(const QString& code, const bool automatic)
{
    if (localSourceActive_ || policyRestricted() || worker_ == nullptr || exitBusy_ || !exits_.has_value() ||
        code.isEmpty() || code.size() > 16) {
        return;
    }
    if (!automatic && exits_->fromEntry && exitPreference().mode == ExitMode::Required) {
        // An entry can move the device but cannot issue the profile that
        // proves the new exit, so a required one would only cut the VPN off.
        exitError_ = QStringLiteral("required_exit_needs_service");
        emit changed();
        return;
    }
    if (exitIntentObservation_.sequence!=std::numeric_limits<std::uint64_t>::max())
        ++exitIntentObservation_.sequence;
    exitIntentObservation_.requestedCode=code;
    exitIntentObservation_.accountGeneration=accountGeneration_;
    exitIntentObservation_.pending=true;
    exitIntentObservation_.succeeded=false;
    exitIntentObservation_.reason.clear();
    const auto sequence=exitIntentObservation_.sequence;
    cancelBackgroundRequests();
    exitSwitchStop_ = std::stop_source{};
    const client::ClientApiRequestControl control{
        .stopToken = exitSwitchStop_.get_token(),
        .deadline = std::chrono::steady_clock::now() + client::ExitSwitchTimeout,
    };
    exitSwitchElapsed_.start();
    exitBusy_ = true;
    exitError_.clear();
    exitSwitchProgressTimer_.start(1000);
    emit changed();
    emit exitSwitchProgressChanged();

    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    const std::string requested = code.toStdString();
    const std::uint64_t generation = accountGeneration_;
    // The list on screen decides the route: one the entry served goes back
    // to that entry, one the API served goes to the API.
    const bool throughEntry = exits_->fromEntry;
    const std::string previous = exits_->current;
    worker->enqueue([worker, guard, requested, previous, automatic, generation, throughEntry, sequence, control] {
            auto result = worker->selectExit(requested, throughEntry, control);
            if (guard.isNull()) {
                return;
            }
            QMetaObject::invokeMethod(
                guard,
                [guard, generation, requested, previous, automatic, throughEntry, sequence, stop = control.stopToken,
                    result = std::move(result)]() mutable {
                    // A key switch already cleared exitBusy_ and the exits
                    // of the key this request was made for.
                    if (stop.stop_requested() || guard.isNull() || guard->accountGeneration_ != generation) {
                        return;
                    }
                    if (guard->exitIntentObservation_.sequence != sequence) return;
                    auto& observation = guard->exitIntentObservation_;
                    observation.pending = false;
                    const bool hasExits = result.succeeded() && result.value->available;
                    observation.succeeded = hasExits && result.value->current == requested;
                    if (!observation.succeeded) {
                        observation.reason = !result.problemCode.empty()
                            ? QString::fromStdString(result.problemCode)
                            : result.error != client::ClientApiError::None
                                ? QString::fromLatin1(client::clientApiErrorCode(result.error).data())
                                : QStringLiteral("exit_switch_failed");
                    }
                    guard->exitBusy_ = false;
                    guard->exitSwitchProgressTimer_.stop();
                    guard->exitError_ = observation.reason;
                    if (observation.succeeded && !automatic) {
                        const auto mode = guard->exitPreference().mode;
                        guard->storeExitPreference(ExitPreference{
                            .mode = mode == ExitMode::Automatic ? ExitMode::Preferred : mode, .code = requested});
                    }
                    if (hasExits) {
                        // The profile in use belongs to the previous exit. An
                        // entry has no newer one; the service issues it later.
                        if (!throughEntry && result.value->current != previous) guard->requestExitProfile();
                        guard->applyExits(std::move(*result.value));
                    } else {
                        emit guard->changed();
                    }
                    emit guard->exitSwitchProgressChanged();
                },
                Qt::QueuedConnection);
        });
}

void ClientLifecycleController::start(const bool observational)
{
    if (localSourceActive_) return;
    if (accounts_ && !accounts_->indexReadable()) {
        observational_ = observational;
        bootstrapped_ = true;
        busy_ = false;
        state_ = QStringLiteral("recovery_required");
        error_ = QStringLiteral("local_activation_unreadable");
        accountError_ = QString::fromStdString(accounts_->storageError());
        emit changed();
        emit bootstrapFinished();
        return;
    }
    if (!busy_ && !enrollmentRequestInFlight_ && !keyResetInFlight_) cancelBackgroundRequests();
    diagnostics::record(DiagnosticEvent::BootstrapStarted, {
        {DiagnosticField::Configured, diagnosticCode(configured_)},
        {DiagnosticField::Busy, diagnosticCode(busy_ || catalogBusy_)},
    });
    if (backgroundSuspended_ || !configured_ || busy_ || catalogBusy_ ||
        enrollmentRequestInFlight_ || keyResetInFlight_ || worker_ == nullptr) {
        diagnostics::record(DiagnosticEvent::BootstrapResult, {
            {DiagnosticField::Error, diagnosticCode(client::EnrollmentLifecycleError::SessionUnavailable)},
            {DiagnosticField::Success, 0U},
        });
        return;
    }

    catalogRefreshTimer_.stop();
    initializationRetryTimer_.stop();
    observational_ = observational;
    keyEditing_ = false;
    busy_ = true;
    // Keep an established unavailable result visible while retrying bootstrap.
    if (observational || !initializationRetryNeeded_ || error_ != QStringLiteral("service_unavailable")) {
        state_ = QStringLiteral("loading");
        error_ = QStringLiteral("none");
    }
    emit changed();

    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    const auto generation = accountGeneration_;
    const auto enrollmentGeneration = enrollmentGeneration_;
    const client::ClientApiRequestControl control{.stopToken = backgroundStop_.get_token(),
        .deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15)};
    bootstrapRequest_ = control.stopToken;
    worker->enqueue([worker, guard, observational, generation, enrollmentGeneration, control] {
            WorkerBootstrapResult result =
                worker->bootstrap(observational, control);
            recordLifecycleResult(DiagnosticEvent::BootstrapResult, result.snapshot);
            if (guard.isNull()) {
                return;
            }
            QMetaObject::invokeMethod(
                guard,
                [guard, generation, enrollmentGeneration, control, result = std::move(result)]() mutable {
                    const bool mobileCancelled = !guard.isNull() && guard->mobileCancelledBootstrap_ &&
                        *guard->mobileCancelledBootstrap_ == control.stopToken;
                    const bool ownsBusy = mobileCancelled && guard->bootstrapRequest_ &&
                        *guard->bootstrapRequest_ == control.stopToken &&
                        guard->accountGeneration_ == generation &&
                        guard->enrollmentGeneration_ == enrollmentGeneration &&
                        !guard->enrollmentRequestInFlight_ && !guard->keyResetInFlight_;
                    if (!guard.isNull() && guard->bootstrapRequest_ &&
                        *guard->bootstrapRequest_ == control.stopToken) guard->bootstrapRequest_.reset();
                    if (mobileCancelled) guard->mobileCancelledBootstrap_.reset();
                    if (!guard.isNull() && guard->accountGeneration_ == generation && !control.stopToken.stop_requested()) {
                        guard->catalogRefreshEnabled_ =
                            result.catalogRefreshEnabled;
                        guard->profileRefreshEnabled_ =
                            result.profileRefreshEnabled;
                        guard->policyRefreshEnabled_ = result.policyRefreshEnabled;
                        guard->metadataRefreshEnabled_ = result.metadataRefreshEnabled;
                        guard->subscriptionRefreshEnabled_ = result.subscriptionRefreshEnabled;
                        guard->diagnosticsEnabled_ = result.diagnosticsEnabled;
                        guard->resetDiagnosticsScope(false);
                        guard->applyPolicySnapshot(std::move(result.policy));
                        guard->applySnapshot(
                            std::move(result.snapshot));
                        if (!guard->cachedProfileRetryPending_) {
                            guard->requestExitsRefresh();
                            guard->requestCatalogBootstrap();
                            guard->refreshPolicy();
                        }
                    } else if (ownsBusy) {
                        // Only the bootstrap cancelled by mobile inactivity may
                        // release its busy state. A replacement account or
                        // enrollment operation retains its own ownership.
                        guard->busy_ = false;
                        guard->initializationRetryNeeded_ = true;
                        emit guard->changed();
                        if (!guard.isNull() && guard->mobileApplicationActive_) guard->retryInitialization();
                    }
                    // Cancellation/account replacement can reject a snapshot,
                    // but the first worker has still completed its bootstrap.
                    // Deferred session discovery must not depend on acceptance.
                    if (!guard.isNull()) emit guard->bootstrapFinished();
                },
                Qt::QueuedConnection);
        });
}

void ClientLifecycleController::setInitializationRetrySchedule(
    const std::chrono::milliseconds initialRetry,
    const std::chrono::milliseconds maximumRetry)
{
    if (bootstrapped_ || busy_ || initialRetry < std::chrono::milliseconds(20) ||
        maximumRetry < initialRetry || maximumRetry > std::chrono::seconds(60)) return;
    initializationInitialRetry_ = initialRetry;
    initializationMaximumRetry_ = maximumRetry;
}

void ClientLifecycleController::setProfileRetrySchedule(
    const std::chrono::milliseconds initialRetry, const std::chrono::milliseconds maximumRetry)
{
    if (bootstrapped_ || busy_ || initialRetry < std::chrono::milliseconds(20) ||
        maximumRetry < initialRetry || maximumRetry > std::chrono::seconds(60)) return;
    profileInitialRetry_ = initialRetry;
    profileMaximumRetry_ = maximumRetry;
}

client::ClientApiRequestControl ClientLifecycleController::backgroundRequestControl() const
{
    return {.stopToken = backgroundStop_.get_token(),
        .deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30)};
}

void ClientLifecycleController::cancelBackgroundRequests()
{
    backgroundStop_.request_stop();
    backgroundStop_ = std::stop_source{};
    // Queued old work checks its token before touching the runtime. A running
    // request stops through the normal API cancellation path; any rotation
    // already committed remains in the durable lifecycle journal.
    const bool catalogInterrupted = std::exchange(catalogBusy_, false);
    policyBusy_ = false;
    metadataBusy_ = false;
    signedSubscriptionBusy_ = false;
    const bool profileInterrupted = std::exchange(profileRetryBusy_, false);
    // The old cache-stage completion is fenced by its canceled token. It may
    // therefore never clear this busy bit itself. Re-arm the same local work
    // under the replacement token; cancellation does not consume a failure.
    if (cachedProfileRetryBusy_ && cachedProfileRetryAttempt_ > 0U) --cachedProfileRetryAttempt_;
    cachedProfileRetryBusy_ = false;
    if (mobileApplicationActive_ && cachedProfileRetryPending_ && !localSourceActive_ && !observational_ && !backgroundSuspended_)
        cachedProfileRetryTimer_.start(250);
    catalogProfileInFlight_ = false;
    if (std::exchange(exitsRefreshBusy_, false)) emit exitsRefreshChanged();
    if (!localSourceActive_ && !dormant() && !observational_ && !backgroundSuspended_) {
        // The canceled completion would have armed the next renewal. A catalog
        // that carried the profile takes it along again when it is still due.
        if (catalogInterrupted && catalogRefreshEnabled_)
            catalogRefreshTimer_.start(static_cast<int>(catalogSchedule_.minimumInterval.count()));
        if (profileInterrupted) scheduleProfileRetry();
        if (metadataRefreshEnabled_ && metadataCacheLoaded_)
            metadataRefreshTimer_.start(static_cast<int>(metadataSchedule_.minimumInterval.count()));
        if (subscriptionRefreshEnabled_ && subscriptionCacheLoaded_)
            subscriptionRefreshTimer_.start(static_cast<int>(subscriptionSchedule_.minimumInterval.count()));
    }
}

void ClientLifecycleController::scheduleProfileRetry()
{
    if (dormant()) return;
    if (localSourceActive_ || cachedProfileRetryPending_ || backgroundSuspended_ || observational_ || !profileRefreshEnabled_ || pendingEnrollment_ ||
        pendingDeactivation_ || (!enrolledRefreshAuthorized_ && subscriptionAudience().empty()) || profileRetryBusy_)
        return;
    auto delay = profileInitialRetry_;
    if (deferredProvisioningFailure(error_)) {
        delay = std::chrono::minutes(15);
    } else {
        for (std::uint32_t step = 0; step < profileRetryAttempt_ && delay < profileMaximumRetry_; ++step)
            delay = delay > profileMaximumRetry_ / 2 ? profileMaximumRetry_ : delay * 2;
        if (profileRetryAttempt_ < 16U) ++profileRetryAttempt_;
    }
    delay = (std::max)(delay, std::chrono::ceil<std::chrono::milliseconds>(
        apiRetryNotBefore_ - std::chrono::steady_clock::now()));
    profileRetryTimer_.start(static_cast<int>(delay.count()));
}

void ClientLifecycleController::requestCachedProfileRetry()
{
    if (!mobileApplicationActive_) return;
    if (!cachedProfileRetryPending_ || cachedProfileRetryBusy_ || !worker_ || !configured_ ||
        localSourceActive_ || backgroundSuspended_ || observational_ || enrollmentRequestInFlight_ || keyResetInFlight_)
        return;
    if (busy_) { cachedProfileRetryTimer_.start(250); return; }
    cachedProfileRetryBusy_ = true;
    ++cachedProfileRetryAttempt_;
    const auto generation = accountGeneration_;
    const auto control = backgroundRequestControl();
    QPointer<ClientLifecycleController> guard(this);
    auto* const worker = worker_;
    worker->enqueue([worker, guard, generation, control] {
        auto snapshot = worker->restageCachedProfile(control);
        recordLifecycleResult(DiagnosticEvent::BootstrapResult, snapshot);
        if (!guard) return;
        QMetaObject::invokeMethod(guard, [guard, generation, control, snapshot = std::move(snapshot)]() mutable {
            if (!guard || generation != guard->accountGeneration_ || control.stopToken.stop_requested()) return;
            guard->cachedProfileRetryBusy_ = false;
            // Local retries cannot repair a genuine boot/proof/rollback
            // rejection. After three attempts, normal guarded renewal wins.
            if (guard->cachedProfileRetryAttempt_ >= 3U) snapshot.cachedProfileRetryPending = false;
            guard->applySnapshot(std::move(snapshot), true);
            if (!guard->cachedProfileRetryPending_) {
                guard->requestExitsRefresh();
                guard->requestCatalogBootstrap();
                guard->refreshPolicy();
            }
        }, Qt::QueuedConnection);
    });
}

void ClientLifecycleController::requestProfileRenewalAfterConnectionFailure(
    const agent::LocalAgentVpnProfileBinding& failedProfile)
{
    if (localSourceActive_ || !configured_ || !worker_ || !profileRefreshEnabled_ ||
        pendingEnrollment_ || pendingDeactivation_ || !connectionProfile_ ||
        *connectionProfile_ != failedProfile || connectionProfileFailure_ == failedProfile) return;
    connectionProfileFailure_ = failedProfile;
    profileReady_ = false;
    profileRefreshFailed_ = true;
    connectionProfile_.reset();
    connectionCandidates_.clear();
    connectionPolicy_.reset();
    connectionEntryLabels_.clear();
    connectionExitRegion_.clear();
    profileRenewalTimer_.stop();
    error_ = QStringLiteral("profile_refresh_required");
#if defined(__ANDROID__)
    __android_log_print(ANDROID_LOG_WARN, "DevourClient",
        "code=127 event=connection_profile_renewal reason_code=1 reason=native_validity_refused rejected_version=%llu",
        static_cast<unsigned long long>(failedProfile.manifestVersion));
#endif
    emit changed();
    requestProfileRetry();
}

void ClientLifecycleController::requestProfileRetry()
{
    if (dormant() || !configured_ || !worker_ || !backgroundRefreshAllowed() || !profileRefreshEnabled_ ||
        pendingEnrollment_ || pendingDeactivation_ || profileRetryBusy_) return;
    if (std::chrono::steady_clock::now() < apiRetryNotBefore_) { scheduleProfileRetry(); return; }
    if (busy_) { scheduleProfileRetry(); return; }
    if (catalogProfileInFlight_) { scheduleProfileRetry(); return; }
    // Baseline profile recovery may supersede slow optional metadata, while
    // an already running profile operation keeps its own journalled deadline.
    if (catalogBusy_ || policyBusy_ || metadataBusy_ || signedSubscriptionBusy_ || exitsRefreshBusy_)
        cancelBackgroundRequests();
    profileRetryTimer_.stop();
    profileRetryBusy_ = true;
    const auto control = backgroundRequestControl();
    const auto generation = accountGeneration_;
    QPointer<ClientLifecycleController> guard(this);
    auto* const worker = worker_;
    const auto guardError = lastCatalogGuardError_;
    const auto localNetworkRosterRevision=localNetworkRosterRevision_;
    const auto rejectedProfile = connectionProfileFailure_;
    const auto supersededProfile = exitProfileFloor_;
    worker->enqueue([worker, guard, generation, control, guardError, localNetworkRosterRevision, rejectedProfile, supersededProfile] {
        auto snapshot = worker->refreshProfile(control, guardError, rejectedProfile, supersededProfile);
        if (!guard) return;
        QMetaObject::invokeMethod(guard, [guard, generation, control, localNetworkRosterRevision,
            demanded = supersededProfile.has_value(), snapshot = std::move(snapshot)]() mutable {
            if (!guard || control.stopToken.stop_requested() || guard->accountGeneration_ != generation) return;
            guard->profileRetryBusy_ = false;
            guard->applyProfileRefreshSnapshot(std::move(snapshot),demanded,localNetworkRosterRevision);
        }, Qt::QueuedConnection);
    });
}

void ClientLifecycleController::retryInitialization()
{
    if (!mobileApplicationActive_) return;
    if (localSourceActive_) return;
    if (!initializationRetryNeeded_) {
        if (!dormant() || pendingEnrollmentRetryAfter_) revalidateProvisioningAfterEvent();
        return;
    }
    if (dormant() || busy_ || enrollmentRequestInFlight_ ||
        keyResetInFlight_ || observational_ || backgroundSuspended_) return;
    start();
}

LifecycleWorkflowObservation ClientLifecycleController::beginRuntimeWorkflowObservation(QString effect,QString target)
{
    if(QThread::currentThread()!=thread()) return {};
    if(runtimeWorkflowObservation_.sequence==std::numeric_limits<std::uint64_t>::max()) return {};
    const auto sequence=runtimeWorkflowObservation_.sequence+1U;
    runtimeWorkflowObservation_={sequence,std::move(effect),std::move(target),accountGeneration_,0U,true,false,false,{}};
    return runtimeWorkflowObservation_;
}

void ClientLifecycleController::activate(const QString& accessKey)
{
    if (localSourceActive_) return;
    if (accounts_ && !accounts_->indexReadable()) {
        accountError_ = QString::fromStdString(accounts_->storageError());
        error_ = QStringLiteral("local_activation_unreadable");
        emit changed();
        publishActivationResult();
        return;
    }
    clearEnrollmentRetryKey();
    accountError_.clear();
    diagnostics::record(DiagnosticEvent::ActivationStarted);
    const bool replaceablePending = pendingEnrollment_ && !profileReady_ &&
        error_ != QStringLiteral("invalid_snapshot") &&
        error_ != QStringLiteral("initialization_failure") &&
        error_ != QStringLiteral("service_unavailable") &&
        error_ != QStringLiteral("client_storage_unavailable");
    // Bootstrap authorizes this operation. For discovery_required the runtime
    // uses only the key's addresses and refreshes the existing device session;
    // it never enrolls a replacement device.
    if (!configured_ || !bootstrapped_ || worker_ == nullptr ||
        (!needsAccessKey() && !replaceablePending &&
            !enrollmentRequestInFlight_ && !keyResetInFlight_)) {
        diagnostics::record(DiagnosticEvent::ActivationResult, {
            {DiagnosticField::Error, diagnosticCode(client::EnrollmentLifecycleError::SessionUnavailable)},
            {DiagnosticField::Success, 0U},
        });
        // A visible user action always gets a result, even if bootstrap or
        // another state transition invalidated the form immediately before it.
        if (error_.isEmpty() || error_ == QStringLiteral("none"))
            error_ = profileReady_ ? QStringLiteral("already_activated")
                                  : QStringLiteral("initialization_failure");
        emit changed();
        publishActivationResult();
        return;
    }
    const std::string key = accessKey.toStdString();
    if (!client::isCompleteAccessKeyInput(key)) {
        diagnostics::record(DiagnosticEvent::ActivationResult, {
            {DiagnosticField::Error, diagnosticCode(client::EnrollmentLifecycleError::InvalidInput)},
            {DiagnosticField::Success, 0U},
        });
        error_ = QStringLiteral("invalid_access_key");
        emit changed();
        publishActivationResult();
        return;
    }

    const auto parsed = client::parseAccessKey(key);
    if (localEnrollmentResetRequired_ && accounts_) {
        // Even a legacy pending record without a key ID can contain a
        // different, unusable identity. Explicit submission starts fresh in
        // independent stores; the old encrypted account remains the backup.
        addAccount(accessKey);
        return;
    }
    if (pendingEnrollment_ && accounts_ && parsed.parsed() && !pendingAccessKeyId_.empty() &&
        pendingAccessKeyId_ != parsed.material->keyId) {
        // A different key gets independent stores. The prior ambiguous
        // completion stays reachable through its original account slot.
        if (enrollmentRequestInFlight_ || keyResetInFlight_) {
            enrollmentStop_.request_stop();
            ++enrollmentGeneration_;
            enrollmentRequestInFlight_ = false;
            keyResetInFlight_ = false;
            busy_ = false;
        }
        addAccount(accessKey);
        return;
    }

    if (state_ == QStringLiteral("recovery_required") && !pendingEnrollment_ && accounts_) {
        // A lost DPAPI/user profile cannot authenticate the old record. Keep
        // it isolated and untouched; explicit new-key consent creates fresh
        // stores rather than trusting, deleting or silently ignoring it.
        addAccount(accessKey);
        return;
    }
    startEnrollmentRequest(accessKey, false, false);
}

void ClientLifecycleController::recover()
{
    diagnostics::record(DiagnosticEvent::RecoveryStarted);
    // Offered exactly where activation is not: the key has already been spent,
    // so there is nothing to type, and the only thing left is to finish what
    // was started.
    if (!recoverable() || worker_ == nullptr) {
        diagnostics::record(DiagnosticEvent::RecoveryResult, {
            {DiagnosticField::Error, diagnosticCode(client::EnrollmentLifecycleError::SessionUnavailable)},
            {DiagnosticField::Success, 0U},
        });
        return;
    }

    startEnrollmentRequest({}, true, false);
}

void ClientLifecycleController::setEnrollmentSchedule(const std::chrono::milliseconds timeout,
    const std::chrono::milliseconds initialRetry, const std::chrono::milliseconds maximumRetry)
{
    if (bootstrapped_ || busy_ || timeout < std::chrono::milliseconds(20) ||
        timeout > std::chrono::seconds(45) || initialRetry < std::chrono::milliseconds(20) ||
        maximumRetry < initialRetry || maximumRetry > std::chrono::minutes(2)) return;
    enrollmentTimeout_ = timeout;
    enrollmentInitialRetry_ = initialRetry;
    enrollmentMaximumRetry_ = maximumRetry;
}

void ClientLifecycleController::startEnrollmentRequest(const QString& key,
    const bool recovery, const bool background)
{
    if (localSourceActive_ || !worker_ || observational_ || backgroundSuspended_ || localEnrollmentResetRequired_) return;
    if (!recovery && (enrollmentRequestInFlight_ || keyResetInFlight_)) {
        // Valid new key submission supersedes the old operation in one step.
        // The worker remains serial: cancellation does not let an old response
        // write after the new activation or its local retirement.
        enrollmentStop_.request_stop();
        ++enrollmentGeneration_;
        enrollmentDeadlineTimer_.stop();
        enrollmentRequestInFlight_ = false;
        keyResetInFlight_ = false;
        keyEditing_ = true;
    }
    if (enrollmentRequestInFlight_) {
        if(runtimeWorkflowObservation_.pending && (runtimeWorkflowObservation_.effect=="activate" ||
            runtimeWorkflowObservation_.effect=="recover")) {
            runtimeWorkflowObservation_.backendGeneration=enrollmentGeneration_;
            runtimeWorkflowObservation_.accountGeneration=accountGeneration_;
        }
        // A manual click can watch an already-running background replay, but
        // must never enqueue a second completion or reset its deadline.
        if (!background && !enrollmentTimedOut_) {
            enrollmentForeground_ = true;
            busy_ = true;
            emit changed();
        }
        return;
    }
    if (!background) cancelBackgroundRequests();
    enrollmentRetryTimer_.stop();
    enrollmentRetryNotBefore_ = {};
    pendingEnrollmentRetryAfter_ = false;
    catalogRefreshTimer_.stop();
    enrollmentRequestInFlight_ = true;
    enrollmentForeground_ = !background;
    enrollmentTimedOut_ = false;
    enrollmentStop_ = std::stop_source{};
    const auto generation = ++enrollmentGeneration_;
    if(runtimeWorkflowObservation_.pending && (runtimeWorkflowObservation_.effect=="activate" ||
        runtimeWorkflowObservation_.effect=="recover")) {
        runtimeWorkflowObservation_.backendGeneration=generation;
        runtimeWorkflowObservation_.accountGeneration=accountGeneration_;
    }
    const bool replacement = !recovery && (keyEditing_ || pendingEnrollment_);
    if (!recovery && !background) {
        clearEnrollmentRetryKey();
        enrollmentRetryKey_ = key;
        enrollmentRetryKey_.detach();
        enrollmentRetryKeyDeadline_ = std::chrono::steady_clock::now() + enrollmentTimeout_;
    }
    const auto deadline = !recovery && enrollmentRetryKeyDeadline_
        ? *enrollmentRetryKeyDeadline_ : std::chrono::steady_clock::now() + enrollmentTimeout_;
    const client::ClientApiRequestControl control{
        .stopToken = enrollmentStop_.get_token(),
        .deadline = deadline};
    busy_ = !background;
    if (!recovery) {
        state_ = QStringLiteral("enrolling");
        keyEditing_ = false;
    }
    if (!background) error_ = QStringLiteral("none");
    enrollmentDeadlineTimer_.start(static_cast<int>((std::max)(std::chrono::milliseconds::rep{1},
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()).count())));
    emit changed();
    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    std::string input = key.toStdString();
    worker->enqueue([worker, guard, generation, input = std::move(input), recovery, replacement, control]() mutable {
        auto snapshot = recovery ? worker->recover(control) : worker->activate(input, replacement, control);
        profile::secureWipe(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(input.data()), input.size()));
        input.clear();
        recordLifecycleResult(recovery ? DiagnosticEvent::RecoveryResult : DiagnosticEvent::ActivationResult, snapshot);
        if (!guard) return;
        QMetaObject::invokeMethod(guard, [guard, generation, snapshot = std::move(snapshot)]() mutable {
            if (guard) guard->finishEnrollmentRequest(generation, std::move(snapshot));
        }, Qt::QueuedConnection);
    });
}

void ClientLifecycleController::finishEnrollmentRequest(const std::uint64_t generation,
    ClientLifecycleSnapshot snapshot)
{
    if (generation != enrollmentGeneration_) return;
    if(runtimeWorkflowObservation_.pending && runtimeWorkflowObservation_.backendGeneration==generation &&
        runtimeWorkflowObservation_.accountGeneration==accountGeneration_ &&
        (runtimeWorkflowObservation_.effect=="activate" || runtimeWorkflowObservation_.effect=="recover")) {
        runtimeWorkflowObservation_.pending=false;
        runtimeWorkflowObservation_.succeeded=snapshot.profileReady && lifecycleSucceeded(snapshot);
        runtimeWorkflowObservation_.outcomeUnknown=enrollmentTimedOut_ && !runtimeWorkflowObservation_.succeeded;
        runtimeWorkflowObservation_.reason=runtimeWorkflowObservation_.succeeded ? QString{} :
            enrollmentTimedOut_ ? QStringLiteral("request_timeout") : QStringLiteral("enrollment_attempt_failed");
    }
    enrollmentDeadlineTimer_.stop();
    enrollmentRequestInFlight_ = false;
    const bool foreground = enrollmentForeground_;
    const bool timedOut = enrollmentTimedOut_;
    enrollmentForeground_ = false;
    if (snapshot.profileReady && snapshot.error == client::EnrollmentLifecycleError::None &&
        snapshot.activationError == client::ProfileActivationError::None) keyEditing_ = false;
    applySnapshot(std::move(snapshot));
    if (profileReady_) keyEditing_ = false;
    if (timedOut && !profileReady_) {
        error_ = QStringLiteral("request_timeout");
        emit changed();
    }
    if (pendingEnrollment_ || profileReady_ || (error_ != QStringLiteral("server_unavailable") &&
        error_ != QStringLiteral("request_timeout"))) clearEnrollmentRetryKey();
    if (foreground && !timedOut) publishActivationResult();
    scheduleEnrollmentRetry();
    requestCatalogBootstrap(true);
    refreshPolicy();
}

void ClientLifecycleController::scheduleEnrollmentRetry(const bool resuming)
{
    if (dormant()) return;
    const auto now = std::chrono::steady_clock::now();
    const bool retryChallenge = !enrollmentRetryKey_.isEmpty() && enrollmentRetryKeyDeadline_ &&
        now < *enrollmentRetryKeyDeadline_ &&
        (error_ == QStringLiteral("server_unavailable") || error_ == QStringLiteral("request_timeout"));
    if (!retryChallenge && !pendingEnrollment_) clearEnrollmentRetryKey();
    if (localSourceActive_ || observational_ || backgroundSuspended_ || keyEditing_ || localEnrollmentResetRequired_ || (!pendingEnrollment_ && !retryChallenge) || profileReady_ ||
        error_ == QStringLiteral("invalid_snapshot") || error_ == QStringLiteral("initialization_failure") ||
        error_ == QStringLiteral("service_unavailable") || error_ == QStringLiteral("client_storage_unavailable") ||
        error_ == QStringLiteral("identity_failure")) {
        enrollmentRetryTimer_.stop();
        if (!pendingEnrollment_) {
            enrollmentRetryAttempt_ = 0U;
            enrollmentRetryNotBefore_ = {};
        }
        return;
    }
    if (busy_ || enrollmentRequestInFlight_ || keyResetInFlight_ || enrollmentRetryTimer_.isActive()) return;
    if (!resuming || enrollmentRetryNotBefore_ == std::chrono::steady_clock::time_point{}) {
        auto delay = enrollmentInitialRetry_;
        for (std::uint32_t i = 0; i < enrollmentRetryAttempt_ && delay < enrollmentMaximumRetry_; ++i)
            delay = (std::min)(delay * 2, enrollmentMaximumRetry_);
        if (enrollmentRetryAttempt_ < 16U) ++enrollmentRetryAttempt_;
        if (deferredProvisioningFailure(error_)) delay = std::chrono::minutes(15);
        enrollmentRetryNotBefore_ = now + delay;
    }
    enrollmentRetryNotBefore_ = (std::max)(enrollmentRetryNotBefore_, apiRetryNotBefore_);
    if (retryChallenge && enrollmentRetryNotBefore_ >= *enrollmentRetryKeyDeadline_) {
        clearEnrollmentRetryKey();
        return;
    }
    const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(enrollmentRetryNotBefore_ - now);
    enrollmentRetryTimer_.start(static_cast<int>((std::max)(std::chrono::milliseconds::zero(), remaining).count()));
}

void ClientLifecycleController::clearEnrollmentRetryKey()
{
    if (!enrollmentRetryKey_.isEmpty()) {
        profile::secureWipe(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(enrollmentRetryKey_.data()),
            static_cast<std::size_t>(enrollmentRetryKey_.size()) * sizeof(QChar)));
        enrollmentRetryKey_.clear();
        enrollmentRetryKey_.squeeze();
    }
    enrollmentRetryKeyDeadline_.reset();
}

void ClientLifecycleController::beginNewAccessKey()
{
    if (localSourceActive_) return;
    clearEnrollmentRetryKey();
    accountError_.clear();
    if (!configured_ || !worker_ || observational_ || backgroundSuspended_ ||
        (!bootstrapped_ && !busy_ && !enrollmentRequestInFlight_) || keyResetInFlight_ ||
        error_ == QStringLiteral("invalid_snapshot") || error_ == QStringLiteral("initialization_failure") ||
        error_ == QStringLiteral("service_unavailable") || error_ == QStringLiteral("client_storage_unavailable")) return;
    if (profileReady_ && !pendingEnrollment_ && !enrollmentRequestInFlight_) {
        // Opening an ordinary draft next to an already activated key is not
        // consent to remove that key or its working profile.
        error_ = QStringLiteral("none");
        emit changed();
        return;
    }
    cancelBackgroundRequests();
    enrollmentRetryTimer_.stop();
    enrollmentDeadlineTimer_.stop();
    enrollmentStop_.request_stop();
    const auto generation = ++enrollmentGeneration_;
    keyResetInFlight_ = true;
    keyEditing_ = true;
    busy_ = true;
    error_ = QStringLiteral("none");
    emit changed();
    // Read the result of the cancelled operation on the same serial worker.
    // Editing never retires the protected journal, even if completion committed
    // while cancellation was being delivered.
    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    worker->enqueue([worker, guard, generation] {
        auto snapshot = worker->bootstrap(true).snapshot;
        if (!guard) return;
        QMetaObject::invokeMethod(guard, [guard, generation, snapshot = std::move(snapshot)]() mutable {
            if (!guard || generation != guard->enrollmentGeneration_) return;
            guard->enrollmentRequestInFlight_ = false;
            guard->keyResetInFlight_ = false;
            guard->keyEditing_ = true;
            guard->applySnapshot(std::move(snapshot));
            if (guard->error_ != QStringLiteral("invalid_snapshot") &&
                guard->error_ != QStringLiteral("initialization_failure") &&
                guard->error_ != QStringLiteral("service_unavailable") &&
                guard->error_ != QStringLiteral("client_storage_unavailable"))
                guard->error_ = QStringLiteral("none");
            emit guard->changed();
        }, Qt::QueuedConnection);
    });
}

void ClientLifecycleController::suspendBackgroundWork()
{
    // Bound optional metadata work only. Security expiry, activation, profile
    // renewal and pending recovery remain available under memory pressure.
    optionalMetadataSuspended_ = true;
    metadataRefreshTimer_.stop();
    subscriptionRefreshTimer_.stop();
    if (!dormant()) optionalMetadataResumeTimer_.start(30000);
}

void ClientLifecycleController::setMobileApplicationActive(const bool active)
{
    if (mobileApplicationActive_ == active) return;
    const bool wasDormant = dormant();
    mobileApplicationActive_ = active;
    if (!active) {
        if (bootstrapRequest_) mobileCancelledBootstrap_ = bootstrapRequest_;
        cancelBackgroundRequests();
        // These are soft refresh/retry deadlines. The VPN service separately
        // enforces the signed hard validity deadline with its one-shot alarm.
        catalogRefreshTimer_.stop();
        metadataRefreshTimer_.stop();
        subscriptionRefreshTimer_.stop();
        optionalMetadataResumeTimer_.stop();
        profileRenewalTimer_.stop();
        profileRetryTimer_.stop();
        cachedProfileRetryTimer_.stop();
        initializationRetryTimer_.stop();
        enrollmentRetryTimer_.stop();
        diagnosticPollTimer_.stop();
        catalogEventPending_ = false;
    } else {
        updateRefreshActivity(wasDormant);
        retryInitialization();
        if (cachedProfileRetryPending_) cachedProfileRetryTimer_.start(250);
        if (profileRefreshFailed_) scheduleProfileRetry();
        scheduleEnrollmentRetry();
        if (diagnosticsSnapshot_.model.state == diagnostics::ConnectionDiagnosticState::Checking)
            diagnosticPollTimer_.start(0);
    }
    emit changed();
}

bool ClientLifecycleController::canDeactivate() const noexcept
{
    return !localSourceActive_ && configured_ && bootstrapped_ && !busy_ && !pendingEnrollment_ &&
        worker_ != nullptr &&
        (state_ == QStringLiteral("enrolled_online") ||
         state_ == QStringLiteral("enrolled_offline") ||
         state_ == QStringLiteral("activation_required") ||
         state_ == QStringLiteral("discovery_required") ||
         state_ == QStringLiteral("recovery_required"));
}

void ClientLifecycleController::deactivate(const QString& replacementKey)
{
    accountError_.clear();
    if (!canDeactivate()) {
        return;
    }
    const std::string key = replacementKey.toStdString();
    if (!key.empty() && !client::isCompleteAccessKeyInput(key)) {
        error_ = QStringLiteral("invalid_access_key");
        emit changed();
        return;
    }

    if (!key.empty()) {
        // A new key can belong to another provider. Its activation must use
        // its own isolated stores and embedded addresses, never depend on the
        // old provider acknowledging a revoke first. Keep the old activation
        // available for switching back and an eventual normal sign-out; do
        // not discard its credentials or silently strand its device slot.
        if (accounts_ == nullptr) {
            error_ = QStringLiteral("initialization_failure");
            emit changed();
            return;
        }
        addAccount(replacementKey);
        return;
    }

    const auto mutationAdmission = captureAccountMutationAdmission();
    cancelBackgroundRequests();
    catalogRefreshTimer_.stop();
    busy_ = true;
    error_ = QStringLiteral("none");
    emit changed();

    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    worker->enqueue([worker, guard, key, mutationAdmission] {
            ClientLifecycleSnapshot snapshot = worker->deactivate();
            if (guard.isNull()) {
                return;
            }
            QMetaObject::invokeMethod(
                guard,
                [guard, key, mutationAdmission, snapshot = std::move(snapshot)]() mutable {
                    if (guard.isNull()) {
                        return;
                    }
                    // A sign-out that did not happen leaves the device as it
                    // was: its profile must keep working, so the failed
                    // snapshot (which carries no profile) is not applied.
                    if (snapshot.error != client::EnrollmentLifecycleError::None &&
                        snapshot.apiError != client::ClientApiError::Revoked) {
                        guard->busy_ = false;
                        guard->pendingDeactivation_ = snapshot.pendingDeactivation || guard->pendingDeactivation_;
                        guard->error_ = hasSpecificApiFailure(snapshot.apiError)
                            ? fixedCode(client::clientApiErrorCode(snapshot.apiError))
                            : snapshot.error == client::EnrollmentLifecycleError::ApiFailure
                                ? QStringLiteral("deactivation_failed")
                                : fixedCode(client::enrollmentLifecycleErrorCode(snapshot.error));
                        emit guard->changed();
                        guard->requestCatalogBootstrap(true);
                        return;
                    }
                    // Signed out of one of several keys: the device moves on
                    // to another key it holds and forgets the one it left.
                    const auto& accounts = guard->accounts_;
                    if (key.empty() && accounts && accounts->size() > 1U &&
                        snapshot.state == client::EnrollmentState::Unenrolled &&
                        snapshot.error == client::EnrollmentLifecycleError::None) {
                        const std::string left = accounts->activeId();
                        for (const auto& account : accounts->list()) {
                            if (account.id == left) continue;
                            bool switched = false;
                            if (!mutationAdmission([&] { switched = accounts->setActive(account.id); })) {
                                guard->busy_ = false;
                                guard->accountError_ = QStringLiteral("account_mutation_not_admitted");
                                emit guard->changed();
                                return;
                            }
                            if (switched) {
                                guard->resetForAccountSwitch();
                                emit guard->changed();
                                guard->restartOnActiveAccount(left, true, mutationAdmission);
                                return;
                            }
                        }
                    }
                    guard->applySnapshot(std::move(snapshot));
                    guard->requestCatalogBootstrap(true);
                    guard->refreshPolicy();
                },
                Qt::QueuedConnection);
        });
}

void ClientLifecycleController::finishDeactivation()
{
    if (pendingDeactivation_) deactivate();
}

void ClientLifecycleController::cancelDeactivation()
{
    if (!pendingDeactivation_ || !canDeactivate() || !worker_) return;
    cancelBackgroundRequests();
    accountError_.clear();
    busy_ = true;
    error_ = QStringLiteral("none");
    emit changed();
    const auto generation = accountGeneration_;
    QPointer<ClientLifecycleController> guard(this);
    auto* const worker = worker_;
    worker->enqueue([worker, guard, generation] {
        auto snapshot = worker->cancelDeactivation();
        if (!guard) return;
        QMetaObject::invokeMethod(guard, [guard, generation, snapshot = std::move(snapshot)]() mutable {
            if (!guard || guard->accountGeneration_ != generation) return;
            if (lifecycleSucceeded(snapshot) || snapshot.apiError == client::ClientApiError::Revoked) {
                guard->applySnapshot(std::move(snapshot), true);
            } else {
                guard->busy_ = false;
                guard->pendingDeactivation_ = snapshot.pendingDeactivation;
                guard->error_ = fixedCode(client::enrollmentLifecycleErrorCode(snapshot.error));
                emit guard->changed();
            }
            guard->requestCatalogBootstrap(true);
        }, Qt::QueuedConnection);
    });
}

void ClientLifecycleController::setAccounts(std::shared_ptr<ClientAccounts> accounts)
{
    accounts_ = std::move(accounts);
}

void ClientLifecycleController::setAccountMutationAdmission(AccountMutationAdmissionFactory factory)
{
    accountMutationAdmissionFactory_ = std::move(factory);
}

void ClientLifecycleController::setStorageMutationAdmission(AccountMutationAdmission admission)
{
    storageMutationAdmission_=std::move(admission);
}

ClientLifecycleController::AccountMutationAdmission
ClientLifecycleController::captureAccountMutationAdmission() const
{
    if (!accountMutationAdmissionFactory_) {
        return [](const std::function<void()>& mutation) { mutation(); return true; };
    }
    try {
        auto admission = accountMutationAdmissionFactory_();
        if (admission) return admission;
    } catch (...) {
    }
    return [](const std::function<void()>&) { return false; };
}

const std::shared_ptr<ClientAccounts>& ClientLifecycleController::accounts() const noexcept
{
    return accounts_;
}

QString ClientLifecycleController::accountError() const
{
    return accountError_;
}

bool ClientLifecycleController::canSwitchAccount() const noexcept
{
    // A catalog/profile refresh or an exit request in flight is superseded by
    // the switch (resetForAccountSwitch), not waited for.
    return !localSourceActive_ && configured_ && bootstrapped_ && accounts_ != nullptr && accounts_->indexReadable() &&
        worker_ != nullptr && !busy_;
}

void ClientLifecycleController::resetForAccountSwitch()
{
    connectionProfileFailure_.reset();
    exitProfileFloor_.reset();
    requiredExitRetryAt_.reset();
    requiredExitUnreached_ = false;
    requiredExitCheckedAt_.reset();
    requiredExitTimer_.stop();
    cachedProfileRetryTimer_.stop();
    cachedProfileRetryPending_ = false;
    cachedProfileRetryBusy_ = false;
    cachedProfileRetryAttempt_ = 0U;
    cachedConnection_ = {};
    catalogScheduleInitialized_ = false;
    profileScheduleNotBefore_ = {};
    catalogRetryPending_ = false;
    catalogNextAttempt_ = {};
    lastCatalogGuardError_ = client::CatalogRefreshStateStoreError::None;
    lastCatalogSuccess_ = {};
    lastMetadataSuccess_ = {};
    lastSubscriptionSuccess_ = {};
    profileRenewalTimer_.stop();
    cancelBackgroundRequests();
    profileRetryTimer_.stop();
    profileRetryAttempt_ = 0U;
    pendingDeactivation_ = false;
    ++enrollmentGeneration_;
    enrollmentStop_.request_stop();
    enrollmentRetryTimer_.stop();
    enrollmentRetryNotBefore_ = {};
    pendingEnrollmentRetryAfter_ = false;
    enrollmentDeadlineTimer_.stop();
    enrollmentRequestInFlight_ = false;
    keyResetInFlight_ = false;
    keyEditing_ = false;
    // Requests still in flight for the previous key finish on the worker (it
    // is serial, so the new key's bootstrap runs after them) and their results
    // are dropped by generation; they no longer hold the UI busy.
    ++accountGeneration_;
    exitIntentObservation_.accountGeneration=accountGeneration_;
    exitIntentObservation_.pending=false;
    exitIntentObservation_.succeeded=false;
    exitIntentObservation_.reason=QStringLiteral("account_switched");
    ++pairingRequestGeneration_;pairing_={};pairingBusy_=false;emit pairingChanged();
    ++devicesRequestGeneration_;devices_={};devicesBusy_=false;emit devicesChanged();
        ++localNetworksRequestGeneration_;localNetworks_={};localNetworksBusy_=false;localNetworkProfileVersionFloor_.reset();emit localNetworksChanged();
    resetDiagnosticsScope(false);
    resetMetadata();
    subscriptionAudience_.clear();
    resetSignedSubscription();
    policyExpiryTimer_.stop();
    policy_ = {};
    policyBusy_ = false;
    policyFreshUntil_ = {};
    catalogBusy_ = false;
    const bool wasSwitchingExit = exitBusy_;
    exitSwitchStop_.request_stop();
    exitSwitchProgressTimer_.stop();
    exitBusy_ = false;
    catalogBootstrapImmediate_ = false;
    catalogRefreshTimer_.stop();
    busy_ = true;
    state_ = QStringLiteral("loading");
    error_ = QStringLiteral("none");
    profileReady_ = false;
    pendingEnrollment_ = false;
    pendingAccessKeyId_.clear();
    localEnrollmentResetRequired_ = false;
    enrolledRefreshAuthorized_ = false;
    connectionProfile_.reset();
    connectionCandidates_.clear();
    connectionPolicy_.reset();
    connectionExitRegion_.clear();
    connectionEntryLabels_.clear();
    subscription_.reset();
    exits_.reset();
    exitError_.clear();
    if (wasSwitchingExit) emit exitSwitchProgressChanged();
    profileRefreshAfter_.reset();
    profileRefreshFailed_ = false;
    profileImportState_ = QStringLiteral("idle");
    profileImportError_ = QStringLiteral("none");
    profileImportRequest_.clear();
    catalogRetryAttempt_ = 0U;
}

void ClientLifecycleController::restartOnActiveAccount(
    std::string removedAccountId, const bool removeAccount,
    AccountMutationAdmission mutationAdmission)
{
    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    std::shared_ptr<ClientAccounts> accounts = accounts_;
    const auto workflowSequence=runtimeWorkflowObservation_.sequence;
    const auto workflowAccount=accountGeneration_;
    const auto workflowTarget=accounts?accounts->activeId():std::string{};
    worker->enqueue([worker, guard, accounts, removedAccountId = std::move(removedAccountId),
            removeAccount, mutationAdmission, workflowSequence, workflowAccount, workflowTarget] {
            // The runtime of the key left behind must be gone before its
            // directory is.
            worker->resetRuntime();
            if (removeAccount) {
                if (!mutationAdmission([&] { (void)accounts->remove(removedAccountId); })) {
                    if (!guard.isNull()) QMetaObject::invokeMethod(guard, [guard] {
                        if (guard.isNull()) return;
                        guard->busy_ = false;
                        guard->accountError_ = QStringLiteral("account_mutation_not_admitted");
                        emit guard->changed();
                    }, Qt::QueuedConnection);
                    return;
                }
            }
            WorkerBootstrapResult result = worker->bootstrap();
            recordLifecycleResult(DiagnosticEvent::BootstrapResult, result.snapshot);
            if (guard.isNull()) {
                return;
            }
            QMetaObject::invokeMethod(
                guard,
                [guard, result = std::move(result), workflowSequence, workflowAccount, workflowTarget]() mutable {
                    if (!guard.isNull()) {
                        auto& observation=guard->runtimeWorkflowObservation_;
                        if(observation.pending && observation.effect=="account.select" &&
                            observation.sequence==workflowSequence && observation.accountGeneration==workflowAccount &&
                            guard->accountGeneration_==workflowAccount) {
                            observation.pending=false;
                            observation.succeeded=guard->accounts_ && guard->accounts_->activeId()==workflowTarget &&
                                !result.snapshot.initializationFailure && !result.snapshot.storageUnavailable;
                            observation.reason=observation.succeeded?QString{}:QStringLiteral("account_bootstrap_failed");
                        }
                        guard->catalogRefreshEnabled_ = result.catalogRefreshEnabled;
                        guard->profileRefreshEnabled_ = result.profileRefreshEnabled;
                        guard->policyRefreshEnabled_ = result.policyRefreshEnabled;
                        guard->metadataRefreshEnabled_ = result.metadataRefreshEnabled;
                        guard->subscriptionRefreshEnabled_ = result.subscriptionRefreshEnabled;
                        guard->diagnosticsEnabled_ = result.diagnosticsEnabled;
                        guard->resetDiagnosticsScope(false);
                        guard->applyPolicySnapshot(std::move(result.policy));
                        guard->applySnapshot(std::move(result.snapshot));
                        guard->requestCatalogBootstrap(true);
                        guard->refreshPolicy();
                    }
                },
                Qt::QueuedConnection);
        });
}

void ClientLifecycleController::switchAccount(const QString& id)
{
    if (!canSwitchAccount()) {
        return;
    }
    const std::string target = id.toStdString();
    if (target == accounts_->activeId()) {
        return;
    }
    const auto mutationAdmission = captureAccountMutationAdmission();
    bool switched = false;
    const bool admitted = mutationAdmission([&] { switched = accounts_->setActive(target); });
    if (!admitted || !switched) {
        accountError_ = admitted ? QString::fromStdString(accounts_->storageError())
                                : QStringLiteral("account_mutation_not_admitted");
        emit changed();
        return;
    }
    accountError_.clear();
    resetForAccountSwitch();
    if(runtimeWorkflowObservation_.pending && runtimeWorkflowObservation_.effect=="account.select") {
        runtimeWorkflowObservation_.accountGeneration=accountGeneration_;
        runtimeWorkflowObservation_.backendGeneration=accountGeneration_;
    }
    emit changed();
    restartOnActiveAccount({}, false, mutationAdmission);
}

bool ClientLifecycleController::removeAccount(const QString& id)
{
    if (!canSwitchAccount()) return false;
    const auto target=id.toStdString();
    if (target==accounts_->activeId()) {
        accountError_=QStringLiteral("active_account_selected");
        emit changed();return false;
    }
    const auto entries=accounts_->list();
    if (std::ranges::none_of(entries,[&](const auto& value) { return value.id==target; })) {
        accountError_=QStringLiteral("account_not_found");
        emit changed();return false;
    }
    const auto admission=captureAccountMutationAdmission();
    bool removed=false;
    const bool admitted=admission([&] { removed=accounts_->remove(target); });
    if (!admitted || !removed) {
        const auto error=accounts_->storageError();
        accountError_=!admitted ? QStringLiteral("account_mutation_not_admitted") :
            error.empty() ? QStringLiteral("account_remove_failed") : QString::fromStdString(error);
        emit changed();return false;
    }
    accountError_.clear();emit changed();return true;
}

void ClientLifecycleController::addAccount(const QString& accessKey)
{
    if (!canSwitchAccount() || error_ == QStringLiteral("invalid_snapshot") ||
        error_ == QStringLiteral("initialization_failure") || error_ == QStringLiteral("service_unavailable") ||
        error_ == QStringLiteral("client_storage_unavailable")) {
        return;
    }
    const std::string key = accessKey.toStdString();
    if (!client::isCompleteAccessKeyInput(key)) {
        accountError_ = QStringLiteral("invalid_access_key");
        emit changed();
        return;
    }
    const std::string previous = accounts_->activeId();
    const auto mutationAdmission = captureAccountMutationAdmission();
    std::string created;
    bool switched = false;
    const bool admitted = mutationAdmission([&] {
        created = accounts_->create();
        if (!created.empty()) {
            switched = accounts_->setActive(created);
            if (!switched) (void)accounts_->remove(created);
        }
    });
    if (!admitted || !switched) {
        const auto storageError = accounts_->storageError();
        accountError_ = !admitted ? QStringLiteral("account_mutation_not_admitted")
            : storageError.empty() ? QStringLiteral("account_limit") : QString::fromStdString(storageError);
        emit changed();
        return;
    }
    accountError_.clear();
    resetForAccountSwitch();
    if(runtimeWorkflowObservation_.pending && (runtimeWorkflowObservation_.effect=="account.add" ||
        runtimeWorkflowObservation_.effect=="activate")) {
        runtimeWorkflowObservation_.accountGeneration=accountGeneration_;
        runtimeWorkflowObservation_.backendGeneration=accountGeneration_;
        runtimeWorkflowObservation_.target=QString::fromStdString(created);
    }
    const auto workflowSequence=runtimeWorkflowObservation_.sequence;
    const auto workflowAccount=accountGeneration_;
    state_ = QStringLiteral("enrolling");
    emit changed();

    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    std::shared_ptr<ClientAccounts> accounts = accounts_;
    worker->enqueue([worker, guard, accounts, key, previous, created, mutationAdmission, workflowSequence, workflowAccount] {
            worker->resetRuntime();
            WorkerBootstrapResult result = worker->bootstrap();
            if (result.snapshot.state == client::EnrollmentState::Unenrolled &&
                !result.snapshot.initializationFailure) {
                diagnostics::record(DiagnosticEvent::ActivationStarted);
                result.snapshot = worker->activate(key);
                recordLifecycleResult(DiagnosticEvent::ActivationResult, result.snapshot);
            }
            const bool enrolled =
                (result.snapshot.state == client::EnrollmentState::EnrolledOnline ||
                    result.snapshot.state == client::EnrollmentState::EnrolledOffline) &&
                result.snapshot.error == client::EnrollmentLifecycleError::None;
            // A key the service accepted but did not finish setting up stays:
            // finishing it must not spend another device slot.
            QString failure;
            if (!enrolled && !result.snapshot.pendingEnrollment) {
                failure = activationFailureCode(result.snapshot);
                const bool rollbackAdmitted = mutationAdmission([&] {
                    (void)accounts->setActive(previous);
                    worker->resetRuntime();
                    (void)accounts->remove(created);
                });
                if (rollbackAdmitted) {
                    result = worker->bootstrap();
                    recordLifecycleResult(DiagnosticEvent::BootstrapResult, result.snapshot);
                } else {
                    failure = QStringLiteral("account_mutation_not_admitted");
                }
            }
            if (guard.isNull()) {
                return;
            }
            QMetaObject::invokeMethod(
                guard,
                [guard, result = std::move(result), failure, enrolled, workflowSequence, workflowAccount]() mutable {
                    if (!guard.isNull()) {
                        auto& observation=guard->runtimeWorkflowObservation_;
                        if(observation.pending && observation.sequence==workflowSequence &&
                            observation.accountGeneration==workflowAccount && guard->accountGeneration_==workflowAccount &&
                            (observation.effect=="account.add" || observation.effect=="activate")) {
                            observation.pending=false;
                            observation.succeeded=enrolled && failure.isEmpty() && lifecycleSucceeded(result.snapshot);
                            observation.reason=observation.succeeded?QString{}:
                                failure.isEmpty()?QStringLiteral("account_activation_pending"):failure;
                            observation.outcomeUnknown=failure==QStringLiteral("account_mutation_not_admitted");
                        }
                        guard->catalogRefreshEnabled_ = result.catalogRefreshEnabled;
                        guard->profileRefreshEnabled_ = result.profileRefreshEnabled;
                        guard->policyRefreshEnabled_ = result.policyRefreshEnabled;
                        guard->metadataRefreshEnabled_ = result.metadataRefreshEnabled;
                        guard->subscriptionRefreshEnabled_ = result.subscriptionRefreshEnabled;
                        guard->diagnosticsEnabled_ = result.diagnosticsEnabled;
                        guard->resetDiagnosticsScope(false);
                        guard->applyPolicySnapshot(std::move(result.policy));
                        // Publish the new provider's refusal together with
                        // the restored old account. Otherwise applySnapshot
                        // briefly announces a successful activation and the
                        // key page clears the draft before seeing the error.
                        guard->accountError_ = failure;
                        guard->applySnapshot(std::move(result.snapshot), false, !failure.isEmpty());
                        emit guard->changed();
                        guard->requestCatalogBootstrap(true);
                        guard->refreshPolicy();
                    }
                },
                Qt::QueuedConnection);
        });
}

void ClientLifecycleController::describeActiveAccount()
{
    if (!accounts_ || (state_ != QStringLiteral("enrolled_online") &&
                          state_ != QStringLiteral("enrolled_offline"))) {
        return;
    }
    ClientAccount description{.enrolled = true};
    if (subscriptionRefreshEnabled_ && signedSubscription_.authenticated && signedSubscription_.signedValue) {
        const auto& value = *signedSubscription_.signedValue;
        description.title = value.plan.titleUtf8;
        for (const auto& [locale, title] : value.plan.titlesUtf8) description.titles.emplace_back(locale, title);
        description.expiresAtUnixSeconds = std::chrono::duration_cast<std::chrono::seconds>(value.paidExpiresAt.time_since_epoch()).count();
    } else if (subscriptionRefreshEnabled_ && signedSubscription_.legacyValue) {
        description.title = signedSubscription_.legacyValue->title;
        description.titles = signedSubscription_.legacyValue->titles;
        description.expiresAtUnixSeconds = signedSubscription_.legacyValue->expiresAtUnixSeconds;
    } else if (subscription_.has_value()) {
        description.title = subscription_->title;
        description.titles = subscription_->titles;
        description.expiresAtUnixSeconds = subscription_->expiresAtUnixSeconds;
    }
    description.exitRegion = connectionExitRegion_;
    if (exits_.has_value()) {
        for (const auto& option : exits_->options) {
            if (option.code == exits_->current) {
                description.exitRegion = option.region;
            }
        }
    }
    accounts_->describe(description);
}

bool ClientLifecycleController::canImportProfile() const noexcept
{
    return !localSourceActive_ && configured_ && bootstrapped_ && !busy_ &&
        !pendingEnrollment_ && worker_ != nullptr &&
        (state_ == QStringLiteral("enrolled_online") ||
         state_ == QStringLiteral("enrolled_offline") ||
         state_ == QStringLiteral("recovery_required"));
}

QString ClientLifecycleController::profileImportState() const { return profileImportState_; }
QString ClientLifecycleController::profileImportError() const { return profileImportError_; }
QString ClientLifecycleController::profileImportRequest() const { return profileImportRequest_; }

void ClientLifecycleController::importProfileText(const QString& document)
{
    startProfileImport(document, {}, false);
}

void ClientLifecycleController::importProfileFile(const QUrl& file)
{
    startProfileImport({}, file, true);
}

void ClientLifecycleController::startProfileImport(QString document, QUrl file, const bool fromFile)
{
    diagnostics::record(DiagnosticEvent::ProfileImportStarted);
    if (!canImportProfile()) {
        diagnostics::record(DiagnosticEvent::ProfileImportResult, {
            {DiagnosticField::ImportError, diagnosticCode(client::SignedProfileImportError::Unavailable)},
            {DiagnosticField::Success, 0U},
        });
        return;
    }
    const auto workflowSequence=runtimeWorkflowObservation_.sequence;
    const auto workflowAccount=accountGeneration_;
    const auto importSequence=++runtimeProfileImportSequence_;
    if(runtimeWorkflowObservation_.pending && runtimeWorkflowObservation_.effect=="profile.import") {
        runtimeWorkflowObservation_.accountGeneration=workflowAccount;
        runtimeWorkflowObservation_.backendGeneration=importSequence;
    }
    profileImportResumeDelayMs_ = catalogRefreshTimer_.remainingTime();
    cancelBackgroundRequests();
    catalogRefreshTimer_.stop();
    busy_ = true;
    profileImportState_ = QStringLiteral("importing");
    profileImportError_ = QStringLiteral("none");
    emit changed();
    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    worker->enqueue([worker, guard, document = std::move(document), file = std::move(file), fromFile, workflowSequence, workflowAccount, importSequence] {
            auto result = worker->importProfile(document, file, fromFile);
            recordLifecycleResult(DiagnosticEvent::ProfileImportResult, result.snapshot, result.error);
            if (!guard) return;
            QMetaObject::invokeMethod(guard,
                [guard, result = std::move(result), workflowSequence, workflowAccount, importSequence]() mutable {
                    if (guard) {
                        auto& observation=guard->runtimeWorkflowObservation_;
                        if(observation.pending && observation.effect=="profile.import" &&
                            observation.sequence==workflowSequence && observation.accountGeneration==workflowAccount &&
                            observation.backendGeneration==importSequence && guard->accountGeneration_==workflowAccount) {
                            observation.pending=false;
                            observation.succeeded=profileImportAccepted(result.snapshot,result.error);
                            observation.reason=observation.succeeded?QString{}:QStringLiteral("signed_profile_import_rejected");
                        }
                        guard->finishProfileImport(std::move(result.snapshot), result.error);
                    }
                }, Qt::QueuedConnection);
        });
}

void ClientLifecycleController::finishProfileImport(
    ClientLifecycleSnapshot snapshot, client::SignedProfileImportError importError)
{
    busy_ = false;
    const bool accepted = profileImportAccepted(snapshot, importError);
    if (!accepted && importError == client::SignedProfileImportError::None) {
        importError = snapshot.activationError != client::ProfileActivationError::None
            ? client::SignedProfileImportError::AgentRejected
            : snapshot.credentialStoreError != client::DeviceCredentialStoreError::None ||
              snapshot.error == client::EnrollmentLifecycleError::IdentityFailure
            ? client::SignedProfileImportError::NotEnrolled
            : client::SignedProfileImportError::TrustRejected;
    }
    profileImportError_ = fixedCode(client::signedProfileImportErrorCode(importError));
    profileImportState_ = accepted ? QStringLiteral("imported") : QStringLiteral("failed");
    if (accepted) {
        applySnapshot(std::move(snapshot), true);
    } else {
        // No publication of a failed candidate: the current staged binding
        // and its independent privileged deadlines remain in effect.
        emit changed();
    }
    if (mobileApplicationActive_ && catalogRefreshEnabled_ && profileImportResumeDelayMs_ >= 0) {
        catalogRefreshTimer_.start((std::max)(1, profileImportResumeDelayMs_));
        recordRefreshScheduled((std::max)(1, profileImportResumeDelayMs_), catalogRetryAttempt_);
    }
}

void ClientLifecycleController::prepareOfflineProfileRequest()
{
    if (!canImportProfile()) {
        diagnostics::record(DiagnosticEvent::OfflineRequestResult, {
            {DiagnosticField::ImportError, diagnosticCode(client::SignedProfileImportError::Unavailable)},
            {DiagnosticField::Success, 0U},
        });
        return;
    }
    profileImportResumeDelayMs_ = catalogRefreshTimer_.remainingTime();
    catalogRefreshTimer_.stop();
    busy_ = true;
    profileImportState_ = QStringLiteral("preparing_request");
    profileImportError_ = QStringLiteral("none");
    profileImportRequest_.clear();
    emit changed();
    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    worker->enqueue([worker, guard] {
        auto result = worker->offlineProfileRequest();
        const bool requestSucceeded = result.error == client::SignedProfileImportError::None && !result.document.empty();
        diagnostics::record(DiagnosticEvent::OfflineRequestResult, {
            {DiagnosticField::ImportError, diagnosticCode(requestSucceeded ? client::SignedProfileImportError::None :
                result.error == client::SignedProfileImportError::None ? client::SignedProfileImportError::Unavailable : result.error)},
            {DiagnosticField::Success, diagnosticCode(requestSucceeded)},
        });
        if (!guard) return;
        QMetaObject::invokeMethod(guard, [guard, result = std::move(result)] {
            if (!guard) return;
            guard->busy_ = false;
            const bool ready = result.error == client::SignedProfileImportError::None &&
                !result.document.empty();
            guard->profileImportState_ = ready ? QStringLiteral("request_ready") : QStringLiteral("failed");
            guard->profileImportError_ = fixedCode(client::signedProfileImportErrorCode(
                ready ? client::SignedProfileImportError::None :
                result.error == client::SignedProfileImportError::None
                    ? client::SignedProfileImportError::Unavailable : result.error));
            if (ready) guard->profileImportRequest_ = QString::fromStdString(result.document);
            emit guard->changed();
            if (guard->mobileApplicationActive_ && guard->catalogRefreshEnabled_ && guard->profileImportResumeDelayMs_ >= 0) {
                guard->catalogRefreshTimer_.start((std::max)(1, guard->profileImportResumeDelayMs_));
                recordRefreshScheduled((std::max)(1, guard->profileImportResumeDelayMs_), guard->catalogRetryAttempt_);
            }
        }, Qt::QueuedConnection);
    });
}

void ClientLifecycleController::requestCatalogBootstrap(const bool immediate)
{
    if (!configured_ || !backgroundRefreshAllowed() || !catalogRefreshEnabled_ ||
        worker_ == nullptr) {
        return;
    }
    catalogBootstrapImmediate_ = immediate;

    catalogBusy_ = true;
    diagnostics::record(DiagnosticEvent::CatalogRefreshStarted, {
        {DiagnosticField::Operation, diagnosticCode(DiagnosticEvent::BootstrapStarted)},
    });
    emit changed();
    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    const std::uint64_t generation = accountGeneration_;
    worker->enqueue([worker, guard, generation] {
            auto result = worker->bootstrapCatalog();
            recordCatalogResult(result.cacheSnapshot, result.stateLoad.error, DiagnosticEvent::BootstrapStarted);
            if (guard.isNull()) {
                return;
            }
            QMetaObject::invokeMethod(
                guard,
                [guard, generation, result = std::move(result)]() mutable {
                    if (!guard.isNull() &&
                        guard->accountGeneration_ == generation) {
                        guard->applyCatalogBootstrap(
                            std::move(result.cacheSnapshot),
                            result.stateLoad,
                            result.persistenceEnabled);
                    }
                },
                Qt::QueuedConnection);
        });
}

void ClientLifecycleController::applyCatalogBootstrap(
    CatalogRefreshSnapshot cacheSnapshot,
    const client::CatalogRefreshStateLoad stateLoad,
    const bool persistenceEnabled)
{
    catalogBusy_ = false;
    catalogScheduleInitialized_ = true;
    if (stateLoad.loaded() && stateLoad.state.retryAttempt > 0) {
        const auto remaining = stateLoad.state.nextAttemptUnixMilliseconds - wallClockUnixMilliseconds();
        if (remaining > 0 && remaining <= catalogSchedule_.regularInterval.count()) {
            profileScheduleNotBefore_ = refreshSteadyNow() + std::chrono::milliseconds(remaining);
            catalogNextAttempt_ = profileScheduleNotBefore_;
            catalogRetryPending_ = true;
        }
    }
    scheduleProfileRenewal();
    catalogRefreshStatePersistenceEnabled_ =
        persistenceEnabled;
    catalogRetryAttempt_ = 0;
    if (dormant()) return;
    if (!persistenceEnabled) {
        catalogScheduleError_ = QStringLiteral("disabled");
        requestCatalogRefresh();
        return;
    }

    if (cacheSnapshot.ready ||
        cacheSnapshot.cacheError !=
            profile::ManifestCacheError::NotFound) {
        updateCatalogState(std::move(cacheSnapshot), true);
    }

    // The user just activated or changed the key and is looking at an
    // empty plan and a single country: no startup jitter, no persisted
    // schedule of the previous key - fetch now.
    if (std::exchange(catalogBootstrapImmediate_, false)) {
        catalogScheduleError_ = QStringLiteral("none");
        emit changed();
        requestCatalogRefresh();
        return;
    }

    if (stateLoad.error ==
        client::CatalogRefreshStateStoreError::NotFound) {
        catalogScheduleError_ = QStringLiteral("none");
        emit changed();
        const auto startupDelay = boundedCatalogRefreshJitter(
            catalogJitterSource_,
            catalogSchedule_.startupJitterMaximum);
        if (startupDelay >
            std::chrono::milliseconds::zero()) {
            catalogRefreshTimer_.start(
                static_cast<int>(startupDelay.count()));
            recordRefreshScheduled(startupDelay.count(), catalogRetryAttempt_);
            persistCatalogRefreshState(startupDelay);
            return;
        }
        requestCatalogRefresh();
        return;
    }
    if (!stateLoad.loaded()) {
        catalogScheduleError_ = fixedCode(
            client::catalogRefreshStateStoreErrorCode(
                stateLoad.error));
        emit changed();
        requestCatalogRefresh();
        return;
    }

    const std::int64_t now = wallClockUnixMilliseconds();
    if (stateLoad.state.nextAttemptUnixMilliseconds <= now) {
        catalogRetryAttempt_ = stateLoad.state.retryAttempt;
        catalogScheduleError_ = QStringLiteral("none");
        emit changed();
        requestCatalogRefresh();
        return;
    }
    const std::int64_t remaining =
        stateLoad.state.nextAttemptUnixMilliseconds - now;
    if (remaining > catalogSchedule_.regularInterval.count()) {
        catalogScheduleError_ =
            QStringLiteral("invalid_state");
        emit changed();
        requestCatalogRefresh();
        return;
    }

    catalogRetryAttempt_ = stateLoad.state.retryAttempt;
    catalogScheduleError_ = QStringLiteral("none");
    catalogRefreshTimer_.start(static_cast<int>(remaining));
    recordRefreshScheduled(remaining, catalogRetryAttempt_);
    emit changed();
}

std::chrono::milliseconds catalogRetryDelay(
    const CatalogRefreshSchedule& schedule,
    const std::uint32_t attempt) noexcept
{
    auto delay = schedule.initialRetry;
    for (std::uint32_t index = 0;
         index < attempt && delay < schedule.maximumRetry;
         ++index) {
        if (delay > schedule.maximumRetry / 2) {
            delay = schedule.maximumRetry;
        } else {
            delay *= 2;
        }
    }
    return std::min(delay, schedule.maximumRetry);
}

std::chrono::milliseconds boundedCatalogRefreshJitter(
    const CatalogRefreshJitterSource& source,
    const std::chrono::milliseconds maximum) noexcept
{
    if (maximum <= std::chrono::milliseconds::zero()) {
        return std::chrono::milliseconds::zero();
    }
    try {
        if (!source) {
            return maximum;
        }
        const auto jitter = source(maximum);
        if (jitter < std::chrono::milliseconds::zero() ||
            jitter > maximum) {
            return maximum;
        }
        return jitter;
    } catch (...) {
        return maximum;
    }
}

void ClientLifecycleController::requestCatalogRefresh()
{
    if (connectionProofPending_) { connectionProofDeferredRefreshes_ |= ProofDeferredCatalog; return; }
    if ((dormant() && !catalogEventPending_) || !configured_ || !backgroundRefreshAllowed() || !catalogRefreshEnabled_ ||
        busy_ || catalogBusy_ || worker_ == nullptr) {
        return;
    }

    catalogRefreshTimer_.stop();
    expireCatalogIfNeeded();
    catalogEventPending_ = false;
    catalogEventEligibleAt_ = {};
    lastCatalogAttempt_ = refreshSteadyNow();
    catalogBusy_ = true;
    emit changed();

    const auto attemptGuardDelay = std::max(
        catalogRetryDelay(
            catalogSchedule_, catalogRetryAttempt_),
        catalogSchedule_.minimumInterval);
    const client::CatalogRefreshState guardState{
        .nextAttemptUnixMilliseconds =
            wallClockUnixMilliseconds() +
            attemptGuardDelay.count(),
        .retryAttempt = catalogRetryAttempt_,
    };
    const bool refreshProfile = refreshSteadyNow() >= profileScheduleNotBefore_ &&
        !deferredProvisioningFailure(error_) &&
        !policyRestricted() && profileRefreshEnabled_ && !profileRetryBusy_ &&
        !pendingEnrollment_ && !pendingDeactivation_ &&
        (state_ == QStringLiteral("enrolled_online") ||
            state_ == QStringLiteral("enrolled_offline") ||
            state_ == QStringLiteral("recovery_required")) &&
        (!profileRefreshAfter_.has_value() ||
            refreshWallNow() >= *profileRefreshAfter_);
    const bool refreshSubscription = !pendingEnrollment_ &&
        (state_ == QStringLiteral("enrolled_online") ||
            state_ == QStringLiteral("enrolled_offline"));
    catalogProfileInFlight_ = refreshProfile;
    if (refreshProfile) profileRenewalTimer_.stop();
    diagnostics::record(DiagnosticEvent::CatalogRefreshStarted, {
        {DiagnosticField::Operation, diagnosticCode(DiagnosticEvent::CatalogRefreshStarted)},
        {DiagnosticField::RetryAttempt, catalogRetryAttempt_},
        {DiagnosticField::DelayMilliseconds, diagnosticCode(attemptGuardDelay.count())},
    });
    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    const std::uint64_t generation = accountGeneration_;
    const auto control = backgroundRequestControl();
    worker->enqueue([worker, guard, generation, guardState, refreshProfile, refreshSubscription, control] {
            auto result = worker->refreshCatalog(
                guardState, refreshProfile, refreshSubscription, control);
            recordCatalogResult(result.snapshot, result.guardError);
            if (guard.isNull()) {
                return;
            }
            QMetaObject::invokeMethod(
                guard,
                [guard, generation, control, result = std::move(result)]() mutable {
                    // The profile, plan and exits of a key the user switched
                    // away from must never land on (or be cached for) the new
                    // key; the switch already requested its own refresh.
                    if (!control.stopToken.stop_requested() && !guard.isNull() &&
                        guard->accountGeneration_ == generation) {
                        const bool profileRefreshAttempted = result.profileSnapshot.has_value();
                        if (result.profileSnapshot.has_value()) {
                            guard->applyProfileRefreshSnapshot(
                                std::move(*result.profileSnapshot));
                        }
                        if (result.subscription.has_value()) {
                            guard->applySubscription(
                                std::move(*result.subscription));
                        }
                        if (result.exits.has_value()) {
                            guard->applyExits(std::move(*result.exits));
                        }
                        guard->applyCatalogSnapshot(
                            std::move(result.snapshot),
                            result.guardError,
                            profileRefreshAttempted);
                        if (guard) guard->returnToRequiredExit();
                    }
                },
                Qt::QueuedConnection);
        });
}

void ClientLifecycleController::applyCatalogSnapshot(
    CatalogRefreshSnapshot snapshot,
    const client::CatalogRefreshStateStoreError guardError,
    const bool profileRefreshAttempted)
{
    if (snapshot.retryAfter && *snapshot.retryAfter > std::chrono::milliseconds::zero())
        apiRetryNotBefore_ = std::chrono::steady_clock::now() +
            (std::min)(*snapshot.retryAfter, std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::hours(24)));
    catalogBusy_ = false;
    catalogProfileInFlight_ = false;
    lastCatalogGuardError_ = guardError;
    if (catalogRefreshStatePersistenceEnabled_) {
        catalogScheduleError_ = fixedCode(
            client::catalogRefreshStateStoreErrorCode(
                guardError));
    }
    updateCatalogState(snapshot, true);
    if (catalogReady_ && catalogError_ == QStringLiteral("none") &&
        snapshot.source == client::CatalogSource::Network &&
        snapshot.apiError == client::ClientApiError::None) lastCatalogSuccess_ = refreshSteadyNow();
    scheduleNextCatalogRefresh(snapshot, profileRefreshAttempted, guardError);
    scheduleCatalogRefreshAfterEvent();
    refreshPolicy();
    emit changed();
}

void ClientLifecycleController::updateCatalogState(
    CatalogRefreshSnapshot snapshot,
    const bool requireExpiry)
{
    if (snapshot.startupCache && !snapshot.ready && snapshot.error == client::CatalogLifecycleError::None &&
        snapshot.apiError == client::ClientApiError::None && snapshot.trustError == profile::CatalogError::None &&
        snapshot.cacheError == profile::ManifestCacheError::None && snapshot.source == client::CatalogSource::None &&
        snapshot.protocols.empty()) {
        catalogReady_ = false;
        catalogError_ = QStringLiteral("none");
        catalogSource_ = QStringLiteral("none");
        catalogProtocols_.clear();
        catalogExpiresAt_ = {};
        return;
    }
    const std::string_view errorCode =
        client::catalogLifecycleErrorCode(snapshot.error);
    const std::string_view sourceCode =
        client::catalogSourceCode(snapshot.source);
    const bool networkAccepted =
        !snapshot.startupCache &&
        snapshot.source == client::CatalogSource::Network &&
        snapshot.apiError == client::ClientApiError::None;
    const bool cacheAccepted =
        snapshot.source == client::CatalogSource::Cache &&
        ((snapshot.startupCache &&
             snapshot.apiError == client::ClientApiError::None) ||
         (!snapshot.startupCache &&
          (snapshot.apiError ==
                client::ClientApiError::TransportFailure ||
            snapshot.apiError == client::ClientApiError::RequestTimeout ||
            snapshot.apiError == client::ClientApiError::ServerUnavailable ||
            snapshot.apiError ==
                client::ClientApiError::RateLimited)));
    const bool expiryValid =
        !requireExpiry ||
        snapshot.expiresAt >
            std::chrono::system_clock::now() +
                catalogSchedule_.minimumInterval;
    const bool accepted =
        snapshot.ready &&
        snapshot.error == client::CatalogLifecycleError::None &&
        snapshot.trustError == profile::CatalogError::None &&
        snapshot.cacheError ==
            profile::ManifestCacheError::None &&
        validCatalogProtocols(snapshot.protocols) &&
        expiryValid &&
        (networkAccepted || cacheAccepted);
    const bool failureDetailsValid =
        (snapshot.error ==
                client::CatalogLifecycleError::ApiFailure &&
            snapshot.apiError != client::ClientApiError::None &&
            snapshot.trustError == profile::CatalogError::None) ||
        (snapshot.error ==
                client::CatalogLifecycleError::TrustRejected &&
            snapshot.trustError != profile::CatalogError::None &&
            snapshot.cacheError ==
                profile::ManifestCacheError::None) ||
        (snapshot.error ==
                client::CatalogLifecycleError::CacheFailure &&
            snapshot.cacheError !=
                profile::ManifestCacheError::None &&
            snapshot.trustError == profile::CatalogError::None);
    const bool rejected =
        !snapshot.ready &&
        snapshot.error != client::CatalogLifecycleError::None &&
        snapshot.source == client::CatalogSource::None &&
        snapshot.protocols.empty() &&
        failureDetailsValid;

    if ((!accepted && !rejected) ||
        errorCode == "unknown" || sourceCode == "unknown") {
        catalogReady_ = false;
        catalogError_ = QStringLiteral("invalid_snapshot");
        catalogSource_ = QStringLiteral("none");
        catalogProtocols_.clear();
        catalogExpiresAt_ = {};
    } else if (accepted) {
        catalogReady_ = true;
        catalogError_ = QStringLiteral("none");
        catalogSource_ = fixedCode(sourceCode);
        catalogProtocols_.clear();
        catalogProtocols_.reserve(
            static_cast<qsizetype>(snapshot.protocols.size()));
        for (const auto& protocol : snapshot.protocols) {
            catalogProtocols_.push_back(fixedCode(protocol));
        }
        catalogExpiresAt_ =
            requireExpiry ? snapshot.expiresAt
                          : std::chrono::system_clock::time_point{};
    } else {
        catalogReady_ = false;
        catalogError_ = fixedCode(errorCode);
        catalogSource_ = QStringLiteral("none");
        catalogProtocols_.clear();
        catalogExpiresAt_ = {};
    }
}

void ClientLifecycleController::scheduleNextCatalogRefresh(
    const CatalogRefreshSnapshot& snapshot,
    const bool profileRefreshAttempted,
    const client::CatalogRefreshStateStoreError guardError)
{
    if (!mobileApplicationActive_ || localSourceActive_ || backgroundSuspended_ || observational_ || !catalogRefreshEnabled_) {
        return;
    }

    const bool catalogRetryable =
        guardError != client::CatalogRefreshStateStoreError::None ||
        snapshot.apiError == client::ClientApiError::TransportFailure ||
        snapshot.apiError == client::ClientApiError::RequestTimeout ||
        snapshot.apiError == client::ClientApiError::ServerUnavailable ||
        snapshot.apiError == client::ClientApiError::RateLimited ||
        profileRefreshFailed_;
    const bool retryable = catalogRetryable || snapshot.exitsRefreshFailed;
    std::chrono::milliseconds delay;
    if (retryable) {
        delay = catalogRetryDelay(
            catalogSchedule_, catalogRetryAttempt_);
        if (catalogRetryAttempt_ <
            client::MaximumCatalogRefreshRetryAttempt) {
            ++catalogRetryAttempt_;
        }
    } else {
        catalogRetryAttempt_ = 0;
        delay = catalogSchedule_.regularInterval;
    }

    if (catalogReady_ && catalogExpiresAt_ >
            std::chrono::system_clock::time_point{}) {
        const auto now = refreshWallNow();
        const auto safetyMargin =
            snapshot.source == client::CatalogSource::Network
            ? catalogSchedule_.expirySafetyMargin
            : std::chrono::milliseconds::zero();
        auto expiryDelay =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                catalogExpiresAt_ - now) -
            safetyMargin;
        expiryDelay = std::max(
            expiryDelay, catalogSchedule_.minimumInterval);
        delay = std::min(delay, expiryDelay);
    }

    delay = std::clamp(
        delay,
        catalogSchedule_.minimumInterval,
        catalogSchedule_.regularInterval);
    delay = (std::max)(delay, std::chrono::ceil<std::chrono::milliseconds>(
        apiRetryNotBefore_ - refreshSteadyNow()));
    catalogRetryPending_ = retryable;
    catalogNextAttempt_ = refreshSteadyNow() + delay;
    if (catalogRetryable) profileScheduleNotBefore_ = catalogNextAttempt_;
    scheduleProfileRenewal(profileRefreshAttempted);
    if (dormant()) return;
    catalogRefreshTimer_.start(
        static_cast<int>(delay.count()));
    recordRefreshScheduled(delay.count(), catalogRetryAttempt_, guardError);
    persistCatalogRefreshState(delay);
}

void ClientLifecycleController::refreshCatalogAfterNetworkEvent()
{
    retryInitialization();
    if (profileRefreshFailed_ || exitProfileFloor_ || (!profileReady_ && enrolledRefreshAuthorized_)) requestProfileRetry();
    if (!configured_ || !backgroundRefreshAllowed() || !catalogRefreshEnabled_) {
        return;
    }
    if (!catalogEventPending_) {
        catalogEventPending_ = true;
        catalogEventEligibleAt_ =
            refreshSteadyNow() +
            boundedCatalogRefreshJitter(
                catalogJitterSource_,
                catalogSchedule_.eventJitterMaximum);
    }
    scheduleCatalogRefreshAfterEvent();
}

ClientPolicySnapshot ClientLifecycleController::updateDiscoveryPolicy() const
{
    if (!backgroundRefreshAllowed() || !policy_.updateFeed || policy_.updateDeviceId.empty() ||
        policy_.updateDeviceId != subscriptionAudience_) return {};
    auto snapshot = policy_;
    snapshot.fresh = policyFresh() && policy_.trustError == client::SignedPolicyError::None &&
        policy_.cacheError == profile::ManifestCacheError::None;
    snapshot.freshnessDeadline = snapshot.fresh ? policyFreshUntil_ : std::chrono::steady_clock::time_point{};
    return snapshot;
}

bool ClientLifecycleController::canResetSavedAccounts() const noexcept
{
    try{return !localSourceActive_&&configured_&&bootstrapped_&&accounts_&&worker_&&!busy_&&!enrollmentRequestInFlight_&&
        !keyResetInFlight_&&!observational_&&!backgroundSuspended_&&accounts_->canResetLocalIndex();}
    catch(...){return false;}
}

void ClientLifecycleController::resetSavedAccounts()
{
    if(!canResetSavedAccounts())return;
    const auto mutationAdmission=captureAccountMutationAdmission();
    resetForAccountSwitch();keyResetInFlight_=true;accountError_.clear();emit changed();
    QPointer<ClientLifecycleController> guard(this);Worker* const worker=worker_;
    const auto accounts=accounts_;
    worker->enqueue([worker,guard,accounts,mutationAdmission]{
        worker->resetRuntime();
        bool reset=false,admitted=true;
        try{admitted=mutationAdmission([&]{reset=accounts->resetLocalIndex();});}catch(...){reset=false;}
        if(!admitted)reset=false;
        WorkerBootstrapResult result;
        if(reset){result=worker->bootstrap();recordLifecycleResult(DiagnosticEvent::BootstrapResult,result.snapshot);}
        const auto error=admitted?QString::fromStdString(accounts->storageError()):QStringLiteral("account_mutation_not_admitted");
        if(guard.isNull())return;
        QMetaObject::invokeMethod(guard,[guard,reset,error,result=std::move(result)]()mutable{
            if(guard.isNull())return;
            guard->keyResetInFlight_=false;
            if(!reset){
                guard->busy_=false;guard->state_=QStringLiteral("recovery_required");
                guard->error_=QStringLiteral("local_activation_unreadable");
                guard->accountError_=error.isEmpty()?QStringLiteral("account_index_reset_failed"):error;
                emit guard->changed();return;
            }
            guard->accountError_.clear();
            guard->catalogRefreshEnabled_=result.catalogRefreshEnabled;
            guard->profileRefreshEnabled_=result.profileRefreshEnabled;
            guard->policyRefreshEnabled_=result.policyRefreshEnabled;
            guard->metadataRefreshEnabled_=result.metadataRefreshEnabled;
            guard->subscriptionRefreshEnabled_=result.subscriptionRefreshEnabled;
            guard->diagnosticsEnabled_=result.diagnosticsEnabled;
            guard->resetDiagnosticsScope(false);
            guard->applyPolicySnapshot(std::move(result.policy));guard->applySnapshot(std::move(result.snapshot));
            guard->requestCatalogBootstrap(true);guard->refreshPolicy();
        },Qt::QueuedConnection);
    });
}

void ClientLifecycleController::revalidateProvisioningAfterEvent()
{
    if (localSourceActive_ || !deferredProvisioningFailure(error_) || observational_ || backgroundSuspended_ ||
        busy_ || enrollmentRequestInFlight_ || keyResetInFlight_ || keyEditing_) return;
    if (refreshSteadyNow() < apiRetryNotBefore_) return;
    if (pendingEnrollment_ && !localEnrollmentResetRequired_) {
        enrollmentRetryTimer_.stop();
        startEnrollmentRequest({}, true, true);
    } else if (profileRefreshEnabled_) {
        profileRetryTimer_.stop();
        requestProfileRetry();
    }
}

void ClientLifecycleController::scheduleCatalogRefreshAfterEvent()
{
    if (!mobileApplicationActive_) return;
    if (!catalogEventPending_ || busy_ || catalogBusy_ ||
        worker_ == nullptr) {
        return;
    }

    const auto now = refreshSteadyNow();
    auto eligibleAt = catalogEventEligibleAt_;
    if (lastCatalogAttempt_ !=
        std::chrono::steady_clock::time_point{}) {
        eligibleAt = std::max(
            eligibleAt,
            lastCatalogAttempt_ +
                catalogSchedule_.eventMinimumInterval);
    }
    if (now >= eligibleAt) {
        requestCatalogRefresh();
        return;
    }

    const auto remaining =
        std::chrono::ceil<std::chrono::milliseconds>(
            eligibleAt - now);
    const int remainingTimer = catalogRefreshTimer_.remainingTime();
    if (remainingTimer < 0 ||
        remainingTimer > remaining.count()) {
        catalogRefreshTimer_.start(
            static_cast<int>(remaining.count()));
        recordRefreshScheduled(remaining.count(), catalogRetryAttempt_);
    }
}

void ClientLifecycleController::persistCatalogRefreshState(
    const std::chrono::milliseconds delay)
{
    if (!catalogRefreshStatePersistenceEnabled_ ||
        worker_ == nullptr ||
        delay <= std::chrono::milliseconds::zero()) {
        return;
    }

    const client::CatalogRefreshState state{
        .nextAttemptUnixMilliseconds =
            wallClockUnixMilliseconds() + delay.count(),
        .retryAttempt = catalogRetryAttempt_,
    };
    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    const std::uint64_t generation = accountGeneration_;
    worker->enqueue([worker, guard, generation, state] {
            const auto error =
                worker->saveCatalogRefreshState(state);
            if (error != client::CatalogRefreshStateStoreError::None) {
                diagnostics::record(DiagnosticEvent::RuntimeFailure, {
                    {DiagnosticField::Operation, diagnosticCode(DiagnosticEvent::RefreshScheduled)},
                    {DiagnosticField::GuardError, diagnosticCode(error)},
                });
            }
            if (guard.isNull()) {
                return;
            }
            QMetaObject::invokeMethod(
                guard,
                [guard, generation, error] {
                    if (!guard.isNull() &&
                        guard->accountGeneration_ == generation) {
                        guard->applyCatalogRefreshStateSave(
                            error);
                    }
                },
                Qt::QueuedConnection);
        });
}

void ClientLifecycleController::applyCatalogRefreshStateSave(
    const client::CatalogRefreshStateStoreError error)
{
    const QString nextError = fixedCode(
        client::catalogRefreshStateStoreErrorCode(error));
    if (catalogScheduleError_ == nextError) {
        return;
    }
    catalogScheduleError_ = nextError;
    emit changed();
}

void ClientLifecycleController::expireCatalogIfNeeded()
{
    if (!catalogReady_ ||
        catalogExpiresAt_ ==
            std::chrono::system_clock::time_point{} ||
        std::chrono::system_clock::now() < catalogExpiresAt_) {
        return;
    }
    catalogReady_ = false;
    catalogError_ = QStringLiteral("trust_rejected");
    catalogSource_ = QStringLiteral("none");
    catalogProtocols_.clear();
    catalogExpiresAt_ = {};
}

std::chrono::system_clock::time_point ClientLifecycleController::refreshWallNow() const
{
    return refreshWallClock_ ? refreshWallClock_() : std::chrono::system_clock::now();
}

std::chrono::steady_clock::time_point ClientLifecycleController::refreshSteadyNow() const
{
    return refreshSteadyClock_ ? refreshSteadyClock_() : std::chrono::steady_clock::now();
}

bool ClientLifecycleController::dormant() const noexcept
{
    return !mobileApplicationActive_ || (!windowVisible_ && !connectionActive_ && !connectionOnline_);
}

void ClientLifecycleController::setConnectionOnline(const bool online) noexcept
{
    if (connectionOnline_ == online) return;
    const bool wasDormant = dormant();
    connectionOnline_ = online;
    updateRefreshActivity(wasDormant);
}

void ClientLifecycleController::setConnectionProofPending(const bool pending)
{
    if (connectionProofPending_ == pending) return;
    connectionProofPending_ = pending;
    if (pending) {
        detail::primaryProofWaiters.fetch_add(1U, std::memory_order_release);
        // Startup may have admitted optional route/API work just before Start.
        // The scheduling gate alone cannot stop that request's continuation.
        // Use its ordinary cancellation contract, then replay only the actual
        // optional categories after proof. Mandatory bootstrap, enrollment and
        // profile work retain their own durable authority and finish normally.
        if (!busy_ && !enrollmentRequestInFlight_ && !keyResetInFlight_ &&
            !profileRetryBusy_ && !catalogProfileInFlight_ && !cachedProfileRetryBusy_ &&
            (catalogBusy_ || policyBusy_ || metadataBusy_ || signedSubscriptionBusy_ || exitsRefreshBusy_)) {
            if (catalogBusy_) connectionProofDeferredRefreshes_ |= ProofDeferredCatalog;
            if (policyBusy_) connectionProofDeferredRefreshes_ |= ProofDeferredPolicy;
            if (metadataBusy_) connectionProofDeferredRefreshes_ |= ProofDeferredMetadata;
            if (signedSubscriptionBusy_) connectionProofDeferredRefreshes_ |= ProofDeferredSubscription;
            if (exitsRefreshBusy_) connectionProofDeferredRefreshes_ |= ProofDeferredExits;
            const auto metadataRemaining = metadataRefreshTimer_.remainingTime();
            const auto subscriptionRemaining = subscriptionRefreshTimer_.remainingTime();
            cancelBackgroundRequests();
            // Cancellation's generic resume hint must not replace an already
            // admitted timer; a proof-only pause needs no new speculative one.
            if (metadataRemaining >= 0) metadataRefreshTimer_.start(metadataRemaining);
            else metadataRefreshTimer_.stop();
            if (subscriptionRemaining >= 0) subscriptionRefreshTimer_.start(subscriptionRemaining);
            else subscriptionRefreshTimer_.stop();
        }
        return;
    }
    detail::primaryProofWaiters.fetch_sub(1U, std::memory_order_release);
    // Resume only requested work after the proof continuation returns. An
    // unconditional foreground refresh would overwrite an explicit one-second
    // metadata refresh queued immediately after Online with a thirty-minute
    // periodic timer. Existing freshness/backoff and rate floors still apply.
    QTimer::singleShot(0, this, [this] {
        if (connectionProofPending_) return;
        const auto deferred = std::exchange(connectionProofDeferredRefreshes_, 0U);
        const auto metadataRemaining = metadataRefreshTimer_.remainingTime();
        const auto subscriptionRemaining = subscriptionRefreshTimer_.remainingTime();
        const auto subscriptionNotBefore = subscriptionRefreshNotBefore_;
        if ((deferred & ProofDeferredForeground) != 0U) refreshForegroundResources();
        if ((deferred & ProofDeferredCatalog) != 0U) requestCatalogRefresh();
        if ((deferred & ProofDeferredPolicy) != 0U) refreshPolicy();
        if ((deferred & ProofDeferredMetadata) != 0U) requestMetadata(!metadataCacheLoaded_);
        if ((deferred & ProofDeferredSubscription) != 0U) requestSignedSubscription(!subscriptionCacheLoaded_);
        if ((deferred & ProofDeferredExits) != 0U) requestExitsRefresh();
        if ((deferred & ProofDeferredExitProfile) != 0U) requestProfileRetry();
        // A deferred foreground hint cannot postpone a newer explicit refresh
        // that already passed the minimum-interval/backoff admission checks.
        if (metadataRemaining >= 0 && !metadataBusy_ && metadataRefreshTimer_.isActive() &&
            metadataRefreshTimer_.remainingTime() > metadataRemaining)
            metadataRefreshTimer_.start(metadataRemaining);
        if (subscriptionRemaining >= 0 && !signedSubscriptionBusy_ && subscriptionRefreshTimer_.isActive() &&
            subscriptionRefreshTimer_.remainingTime() > subscriptionRemaining) {
            // The timeout enforces this monotonic admission floor as well as
            // its QTimer. Restore the exact earlier admitted pair together.
            subscriptionRefreshNotBefore_ = subscriptionNotBefore;
            subscriptionRefreshTimer_.start(subscriptionRemaining);
        }
    });
}

void ClientLifecycleController::setConnectionActive(const bool active)
{
    if (connectionActive_ == active) return;
    const bool wasDormant = dormant();
    connectionActive_ = active;
    updateRefreshActivity(wasDormant);
}

void ClientLifecycleController::setWindowVisible(const bool visible)
{
    if (windowVisible_ == visible) return;
    const bool wasDormant = dormant();
    windowVisible_ = visible;
    if (!dormant() && !wasDormant && visible) refreshForegroundResources();
    updateRefreshActivity(wasDormant);
}

void ClientLifecycleController::updateRefreshActivity(const bool wasDormant)
{
    if (dormant()) {
        catalogRefreshTimer_.stop();
        metadataRefreshTimer_.stop();
        subscriptionRefreshTimer_.stop();
        optionalMetadataResumeTimer_.stop();
        profileRenewalTimer_.stop();
        profileRetryTimer_.stop();
        requiredExitTimer_.stop();
        enrollmentRetryTimer_.stop();
        initializationRetryTimer_.stop();
        if (!mobileApplicationActive_) diagnosticPollTimer_.stop();
        else if (diagnosticPollTimer_.isActive()) diagnosticPollTimer_.start(60000);
        catalogEventPending_ = false;
    } else if (wasDormant) {
        optionalMetadataSuspended_ = false;
        if (automaticInitializationRetry_) retryInitialization();
        if (profileRefreshFailed_ || exitProfileFloor_ || (!profileReady_ && enrolledRefreshAuthorized_)) requestProfileRetry();
        scheduleRequiredExitCheck();
        scheduleEnrollmentRetry(true);
        refreshForegroundResources();
    }
}

void ClientLifecycleController::refreshForegroundResources()
{
    if (connectionProofPending_) { connectionProofDeferredRefreshes_ |= ProofDeferredForeground; return; }
    if (!backgroundRefreshAllowed() || busy_) return;
    const auto old = [this](const auto last) {
        return last == std::chrono::steady_clock::time_point{} ||
            refreshSteadyNow() - last > std::chrono::minutes(5);
    };
    if (catalogRetryPending_) {
        // Hide/Show is not a successful response and cannot reset a pending
        // catalog/exits retry or the restored absolute profile retry floor.
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(catalogNextAttempt_ - refreshSteadyNow());
        if (remaining <= std::chrono::milliseconds::zero()) requestCatalogRefresh();
        else if (catalogRefreshEnabled_) catalogRefreshTimer_.start(static_cast<int>(remaining.count()));
    } else if (old(lastCatalogSuccess_)) requestCatalogRefresh();
    else if (catalogRefreshEnabled_) {
        auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
            lastCatalogSuccess_ + catalogSchedule_.regularInterval - refreshSteadyNow());
        if (catalogNextAttempt_ > refreshSteadyNow())
            remaining = (std::min)(remaining, std::chrono::ceil<std::chrono::milliseconds>(catalogNextAttempt_ - refreshSteadyNow()));
        catalogRefreshTimer_.start(static_cast<int>((std::max)(catalogSchedule_.minimumInterval, remaining).count()));
    }
    scheduleProfileRenewal();
    if (metadataRetryAttempt_ > 0 && metadataRefreshNotBefore_ > refreshSteadyNow()) {
        metadataRefreshTimer_.start(static_cast<int>(std::chrono::ceil<std::chrono::milliseconds>(
            metadataRefreshNotBefore_ - refreshSteadyNow()).count()));
    } else if (old(lastMetadataSuccess_)) refreshMetadata();
    else {
        scheduleMetadataRefresh();
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
            lastMetadataSuccess_ + metadataSchedule_.regularInterval - refreshSteadyNow());
        if (metadataRefreshTimer_.isActive() && remaining.count() < metadataRefreshTimer_.interval())
            metadataRefreshTimer_.start(static_cast<int>((std::max)(metadataSchedule_.minimumInterval, remaining).count()));
    }
    if (subscriptionRetryAttempt_ > 0 && subscriptionRefreshNotBefore_ > refreshSteadyNow()) {
        subscriptionRefreshTimer_.start(static_cast<int>(std::chrono::ceil<std::chrono::milliseconds>(
            subscriptionRefreshNotBefore_ - refreshSteadyNow()).count()));
    } else if (old(lastSubscriptionSuccess_)) refreshSignedSubscription();
    else {
        scheduleSubscriptionRefresh();
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
            lastSubscriptionSuccess_ + subscriptionSchedule_.regularInterval - refreshSteadyNow());
        if (subscriptionRefreshTimer_.isActive() && remaining.count() < subscriptionRefreshTimer_.interval()) {
            const auto delay = (std::max)(subscriptionSchedule_.minimumInterval, remaining);
            subscriptionRefreshNotBefore_ = refreshSteadyNow() + delay;
            subscriptionRefreshTimer_.start(static_cast<int>(delay.count()));
        }
    }
}

void ClientLifecycleController::scheduleProfileRenewal(const bool attempted)
{
    profileRenewalTimer_.stop();
    if (dormant() || !backgroundRefreshAllowed() || !profileRefreshEnabled_ || !profileReady_ ||
        !profileRefreshAfter_ || profileRefreshFailed_ || profileRetryBusy_ || catalogProfileInFlight_ ||
        (catalogRefreshEnabled_ && !catalogScheduleInitialized_)) return;
    auto delay = std::chrono::ceil<std::chrono::milliseconds>(*profileRefreshAfter_ - refreshWallNow());
    // An unchanged signed revision can keep the same past soft deadline. Do
    // not spin on 304; retain the normal recheck cadence and hard agent lease.
    if (delay <= std::chrono::milliseconds::zero() && attempted) delay = catalogSchedule_.regularInterval;
    delay = (std::max)(catalogSchedule_.minimumInterval, delay);
    delay = (std::max)(delay, std::chrono::ceil<std::chrono::milliseconds>(
        profileScheduleNotBefore_ - refreshSteadyNow()));
    profileRenewalTimer_.start(static_cast<int>((std::min)(delay.count(),
        static_cast<std::chrono::milliseconds::rep>((std::numeric_limits<int>::max)()))));
}

void ClientLifecycleController::applyProfileRefreshSnapshot(
    ClientLifecycleSnapshot snapshot, const bool exitProfileDemanded,
    const std::optional<std::uint64_t> localNetworkRosterRevision)
{
    if (localSourceActive_) return;
    if (connectionProfileFailure_ && snapshot.profileReady && snapshot.connectionProfile &&
        snapshot.connectionProfile->profileId == connectionProfileFailure_->profileId &&
        snapshot.connectionProfile->deviceId == connectionProfileFailure_->deviceId) {
        if (snapshot.connectionProfile->manifestVersion <= connectionProfileFailure_->manifestVersion) {
            snapshot.profileReady = false;
            snapshot.activationError = client::ProfileActivationError::AgentRejected;
            snapshot.agentError = agent::LocalAgentError::ClockUntrusted;
        }
    }
    if (snapshot.retryAfter && *snapshot.retryAfter > std::chrono::milliseconds::zero())
        apiRetryNotBefore_ = std::chrono::steady_clock::now() +
            (std::min)(*snapshot.retryAfter, std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::hours(24)));
    const bool accepted = snapshot.profileReady &&
        !snapshot.initializationFailure &&
        (snapshot.state == client::EnrollmentState::EnrolledOnline ||
            snapshot.state == client::EnrollmentState::EnrolledOffline) &&
        snapshot.error == client::EnrollmentLifecycleError::None &&
        snapshot.apiError == client::ClientApiError::None &&
        snapshot.credentialStoreError == client::DeviceCredentialStoreError::None &&
        snapshot.pendingEnrollmentStoreError ==
            client::PendingEnrollmentStoreError::None &&
        snapshot.controlOperationJournalError == client::ClientControlOperationJournalError::None &&
        snapshot.profileError == client::ProfileLifecycleError::None &&
        snapshot.activationError == client::ProfileActivationError::None &&
        snapshot.agentError == agent::LocalAgentError::None &&
        snapshot.profileRefreshAfter.has_value() &&
        *snapshot.profileRefreshAfter > std::chrono::system_clock::time_point{};
    profileRefreshFailed_ = !accepted;
    if (accepted) connectionProfileFailure_.reset();
    if (accepted && exitProfileFloor_ && snapshot.connectionProfile) {
        const bool newer = snapshot.connectionProfile->manifestVersion > exitProfileFloor_->manifestVersion;
        const auto* const exit = exits_ ? exits_->currentOption() : nullptr;
        // After two quick switches the newer profile can still be the one
        // issued for the first of them. Its region tells; ask once more.
        if (newer && exit && snapshot.connectionExitRegion != exit->region &&
            !std::exchange(exitProfileAskedAgain_, true)) exitProfileFloor_ = *snapshot.connectionProfile;
        else if (newer || exitProfileDemanded) exitProfileFloor_.reset();
    }
    if (accepted && localNetworkProfileVersionFloor_ && snapshot.connectionProfile &&
        localNetworkRosterRevision && *localNetworkRosterRevision==localNetworkRosterRevision_ &&
        snapshot.connectionProfile->manifestVersion >= *localNetworkProfileVersionFloor_) {
        ++localNetworkRoutesRevision_;
        localNetworkProfileVersionFloor_.reset();
    }
    if (accepted || snapshot.state == client::EnrollmentState::Revoked ||
        snapshot.apiError == client::ClientApiError::Revoked) {
        applySnapshot(std::move(snapshot), true);
        scheduleProfileRenewal(true);
        if (accepted && (localNetworkProfileVersionFloor_ || exitProfileFloor_)) requestProfileRetry();
        return;
    }
    // A refresh failure cannot replace the last successfully staged profile.
    // Its independent privileged-agent hard deadlines remain authoritative.
    // A background access-token rejection starts credential recovery. It is
    // not evidence that the user's access key or active tunnel was revoked.
    const bool quietTokenRefresh = profileReady_ &&
        snapshot.apiError == client::ClientApiError::Unauthorized;
    const bool transientBackgroundFailure = snapshot.error == client::EnrollmentLifecycleError::ApiFailure &&
        (snapshot.apiError == client::ClientApiError::ServerUnavailable ||
         snapshot.apiError == client::ClientApiError::TransportFailure ||
         snapshot.apiError == client::ClientApiError::RequestTimeout ||
         snapshot.apiError == client::ClientApiError::RateLimited ||
         snapshot.apiError == client::ClientApiError::RequestInProgress ||
         snapshot.apiError == client::ClientApiError::ProvisioningFailed);
    const bool quietOnlineRefresh = connectionOnline_ && profileReady_ && transientBackgroundFailure;
    error_ = quietTokenRefresh || quietOnlineRefresh ? QStringLiteral("none")
        : snapshot.activationError != client::ProfileActivationError::None
        ? activationErrorCode(snapshot)
        : snapshot.error == client::EnrollmentLifecycleError::ApiFailure &&
            hasSpecificApiFailure(snapshot.apiError)
        ? fixedCode(client::clientApiErrorCode(snapshot.apiError))
        : snapshot.error != client::EnrollmentLifecycleError::None
        ? fixedCode(client::enrollmentLifecycleErrorCode(snapshot.error))
        : QStringLiteral("invalid_snapshot");
    scheduleProfileRetry();
    emit changed();
}

void ClientLifecycleController::applySnapshot(
    ClientLifecycleSnapshot snapshot,
    const bool preserveCatalog,
    const bool preserveAccountError)
{
#if defined(__ANDROID__)
    // Only enums, flags and counts. No key, identity, URL, body or profile bytes.
    __android_log_print(ANDROID_LOG_INFO, "DevourClient",
        "code=120 event=lifecycle state=%u lifecycle=%u api=%u credentials=%u pending=%u journal=%u profile=%u activation=%u agent=%u init=%d ready=%d candidates=%zu",
        static_cast<unsigned>(snapshot.state), static_cast<unsigned>(snapshot.error),
        static_cast<unsigned>(snapshot.apiError), static_cast<unsigned>(snapshot.credentialStoreError),
        static_cast<unsigned>(snapshot.pendingEnrollmentStoreError),
        static_cast<unsigned>(snapshot.controlOperationJournalError),
        static_cast<unsigned>(snapshot.profileError), static_cast<unsigned>(snapshot.activationError),
        static_cast<unsigned>(snapshot.agentError), snapshot.initializationFailure ? 1 : 0,
        snapshot.profileReady ? 1 : 0, snapshot.connectionCandidates.size());
#endif
    if (localSourceActive_) return;
    pendingEnrollmentRetryAfter_ = snapshot.pendingEnrollment && snapshot.retryAfter &&
        *snapshot.retryAfter >= std::chrono::milliseconds::zero();
    if (lifecycleSucceeded(snapshot)) apiRetryNotBefore_ = {};
    else if (snapshot.retryAfter && *snapshot.retryAfter > std::chrono::milliseconds::zero())
        apiRetryNotBefore_ = std::chrono::steady_clock::now() +
            (std::min)(*snapshot.retryAfter, std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::hours(24)));
    if (!preserveAccountError && lifecycleSucceeded(snapshot)) accountError_.clear();
    const auto previousSubscriptionAudience = subscriptionAudience();
    const bool metadataProfileChanged = snapshot.connectionProfile && connectionProfile_ &&
        *snapshot.connectionProfile != *connectionProfile_;
    if (metadataProfileChanged && snapshot.connectionProfile->deviceId == connectionProfile_->deviceId) {
        // Hide tuple-targeted notices immediately while the serial worker
        // derives a replacement context from the new authenticated manifest.
        ++metadataLocaleGeneration_;
        metadataBusy_ = false;
        metadataCacheLoaded_ = false;
        metadata_.context.keys.clear();
        emit metadataChanged();
    }
    if (snapshot.connectionProfile && connectionProfile_ &&
        snapshot.connectionProfile->deviceId != connectionProfile_->deviceId) {
        // Buckets belong to one canonical enrolled identity. Do not carry an
        // old device's feature decision into a replacement enrollment.
        policyExpiryTimer_.stop();
        policyFreshUntil_ = {};
        policy_ = {};
        resetMetadata();
    }
    busy_ = false;
    bootstrapped_ = true;
    pendingDeactivation_ = snapshot.pendingDeactivation;
    initializationRetryNeeded_ = snapshot.initializationFailure;
    automaticInitializationRetry_ = initializationRetryNeeded_ &&
        (snapshot.agentError == agent::LocalAgentError::None || snapshot.agentError == agent::LocalAgentError::Unavailable);
    if (!initializationRetryNeeded_) {
        initializationRetryTimer_.stop();
        initializationRetryAttempt_ = 0U;
    } else if (!dormant() && !observational_ && !backgroundSuspended_ && automaticInitializationRetry_) {
        auto delay = initializationInitialRetry_;
        for (std::uint32_t step = 0; step < initializationRetryAttempt_ &&
            delay < initializationMaximumRetry_; ++step)
            delay = delay > initializationMaximumRetry_ / 2
                ? initializationMaximumRetry_ : delay * 2;
        if (initializationRetryAttempt_ < 16U) ++initializationRetryAttempt_;
        initializationRetryTimer_.start(static_cast<int>(delay.count()));
    } else {
        initializationRetryTimer_.stop();
    }
    pendingEnrollment_ = snapshot.pendingEnrollment;
    pendingAccessKeyId_ = snapshot.pendingEnrollment ? snapshot.pendingAccessKeyId : std::string{};
    const bool catalogDefaults =
        !snapshot.catalogReady &&
        snapshot.catalogError ==
            client::CatalogLifecycleError::None &&
        snapshot.catalogApiError == client::ClientApiError::None &&
        snapshot.catalogTrustError == profile::CatalogError::None &&
        snapshot.catalogCacheError ==
            profile::ManifestCacheError::None &&
        snapshot.catalogSource == client::CatalogSource::None &&
        snapshot.catalogProtocols.empty();
    if (!preserveCatalog && !snapshot.catalogEvaluated && catalogDefaults) {
        catalogReady_ = false;
        catalogError_ = QStringLiteral("not_evaluated");
        catalogSource_ = QStringLiteral("none");
        catalogProtocols_.clear();
        catalogExpiresAt_ = {};
    } else if (!preserveCatalog) {
        updateCatalogState(
            {
                .error = snapshot.catalogError,
                .apiError = snapshot.catalogApiError,
                .trustError = snapshot.catalogTrustError,
                .cacheError = snapshot.catalogCacheError,
                .source = snapshot.catalogSource,
                .protocols =
                    std::move(snapshot.catalogProtocols),
                .ready = snapshot.catalogReady,
            },
            false);
    }

    const std::string_view stateCode =
        client::enrollmentStateCode(snapshot.state);
    const std::string_view errorCode =
        client::enrollmentLifecycleErrorCode(snapshot.error);
    const bool enrolled =
        snapshot.state == client::EnrollmentState::EnrolledOnline ||
        snapshot.state == client::EnrollmentState::EnrolledOffline;
    const bool lifecycleErrorsClear =
        snapshot.apiError == client::ClientApiError::None &&
        snapshot.credentialStoreError ==
            client::DeviceCredentialStoreError::None &&
        snapshot.pendingEnrollmentStoreError ==
            client::PendingEnrollmentStoreError::None &&
        snapshot.controlOperationJournalError == client::ClientControlOperationJournalError::None &&
        snapshot.profileError ==
            client::ProfileLifecycleError::None;
    const bool activationSucceeded =
        snapshot.activationError ==
            client::ProfileActivationError::None &&
        snapshot.agentError == agent::LocalAgentError::None;
    const bool activationFailedConsistently =
        snapshot.activationError !=
            client::ProfileActivationError::None &&
        snapshot.agentError != agent::LocalAgentError::None;
    const bool activationStateValid =
        activationSucceeded ||
        (activationFailedConsistently &&
            snapshot.error ==
                client::EnrollmentLifecycleError::None &&
            lifecycleErrorsClear && enrolled);
    const bool invalidSnapshot =
        stateCode == "unknown" || errorCode == "unknown" ||
        (snapshot.localEnrollmentResetRequired &&
            (snapshot.state != client::EnrollmentState::RecoveryRequired ||
             snapshot.error == client::EnrollmentLifecycleError::None ||
             snapshot.profileReady || snapshot.initializationFailure ||
             snapshot.serviceUnavailable || snapshot.storageUnavailable ||
             snapshot.identityReactivationRequired || snapshot.apiDiscoveryRequired)) ||
        (snapshot.apiDiscoveryRequired &&
            (snapshot.state != client::EnrollmentState::RecoveryRequired ||
             snapshot.error != client::EnrollmentLifecycleError::SessionUnavailable ||
             snapshot.credentialStoreError != client::DeviceCredentialStoreError::None ||
             snapshot.pendingEnrollmentStoreError != client::PendingEnrollmentStoreError::None ||
             snapshot.profileError != client::ProfileLifecycleError::None ||
             !activationSucceeded ||
             !snapshot.credentialIdentityEvaluated ||
             !profile::storage::isCanonicalUuid(snapshot.enrolledDeviceId) ||
             snapshot.identityReactivationRequired || snapshot.pendingEnrollment ||
             snapshot.profileReady || snapshot.initializationFailure)) ||
        (snapshot.identityReactivationRequired &&
            (snapshot.state != client::EnrollmentState::RecoveryRequired ||
             !reactivationFailureConsistent(snapshot) ||
             snapshot.pendingEnrollment ||
             snapshot.credentialStoreError != client::DeviceCredentialStoreError::None ||
             snapshot.profileError != client::ProfileLifecycleError::None ||
             snapshot.profileReady || snapshot.initializationFailure)) ||
        (snapshot.error == client::EnrollmentLifecycleError::None &&
            !lifecycleErrorsClear) ||
        !activationStateValid ||
        (snapshot.cachedProfileRetryPending &&
            (!enrolled || snapshot.profileReady || snapshot.pendingEnrollment || snapshot.pendingDeactivation ||
                snapshot.error != client::EnrollmentLifecycleError::None || !lifecycleErrorsClear ||
                !((snapshot.activationError == client::ProfileActivationError::AgentRejected &&
                    snapshot.agentError == agent::LocalAgentError::ClockUntrusted) ||
                  (snapshot.activationError == client::ProfileActivationError::AgentUnavailable &&
                    snapshot.agentError == agent::LocalAgentError::Unavailable)))) ||
        (snapshot.profileRefreshAfter.has_value() &&
            (!snapshot.profileReady || *snapshot.profileRefreshAfter <=
                std::chrono::system_clock::time_point{})) ||
        (snapshot.profileReady &&
            (!enrolled ||
                snapshot.error !=
                    client::EnrollmentLifecycleError::None ||
                !lifecycleErrorsClear ||
                !activationSucceeded));

    localEnrollmentResetRequired_ = snapshot.localEnrollmentResetRequired &&
        !invalidSnapshot && !snapshot.initializationFailure;
    cachedProfileRetryPending_ = snapshot.cachedProfileRetryPending && !invalidSnapshot && !snapshot.initializationFailure;
    if (cachedProfileRetryPending_ && snapshot.cachedConnection) {
        cachedConnection_ = std::move(*snapshot.cachedConnection);
    } else if (!cachedProfileRetryPending_) {
        cachedConnection_ = {};
    }
    if (!cachedProfileRetryPending_) {
        cachedProfileRetryTimer_.stop();
        cachedProfileRetryAttempt_ = 0U;
    }

    // An agent rejecting an otherwise valid enrolled profile for its boot
    // clock changes the presentation to recovery_required and removes the
    // unusable binding. It must retain the persisted catalog/profile retry
    // path, including after a failed refresh, without granting that path to
    // blank, discovery-only, invalid or reactivation-required snapshots.
    enrolledRefreshAuthorized_ = enrolled && !snapshot.initializationFailure &&
        !invalidSnapshot;
    profileRefreshAfter_.reset();
    if (snapshot.initializationFailure) {
        profileReady_ = false;
        connectionProfile_.reset();
        connectionCandidates_.clear();
        connectionPolicy_.reset();
        connectionExitRegion_.clear();
        connectionEntryLabels_.clear();
        subscription_.reset();
        exits_.reset();
        state_ = QStringLiteral("recovery_required");
        error_ = snapshot.storageUnavailable
            ? QStringLiteral("client_storage_unavailable")
            : snapshot.serviceUnavailable
            ? serviceFailureCode(snapshot.agentError)
            : QStringLiteral("initialization_failure");
    } else if (invalidSnapshot) {
        profileReady_ = false;
        connectionProfile_.reset();
        connectionCandidates_.clear();
        connectionPolicy_.reset();
        connectionExitRegion_.clear();
        connectionEntryLabels_.clear();
        subscription_.reset();
        exits_.reset();
        state_ = QStringLiteral("recovery_required");
        error_ = QStringLiteral("invalid_snapshot");
    } else if (
        snapshot.activationError !=
        client::ProfileActivationError::None) {
        profileReady_ = false;
        connectionProfile_.reset();
        connectionCandidates_.clear();
        connectionPolicy_.reset();
        connectionExitRegion_.clear();
        connectionEntryLabels_.clear();
        subscription_.reset();
        exits_.reset();
        // An authenticated enrolled identity remains activated when its trusted
        // profile needs renewal for this boot. The unusable binding stays absent;
        // refresh/backoff and the agent's hard deadlines still control readiness.
        const bool knownEnrolledIdentity = enrolled &&
            snapshot.credentialIdentityEvaluated &&
            profile::storage::isCanonicalUuid(snapshot.enrolledDeviceId);
        state_ = knownEnrolledIdentity ? QStringLiteral("enrolled_offline")
                                      : QStringLiteral("recovery_required");
        if (knownEnrolledIdentity) {
            pendingEnrollment_ = false;
            keyEditing_ = false;
        }
        error_ = activationErrorCode(snapshot);
    } else {
        profileReady_ = snapshot.profileReady;
        connectionProfile_ =
            std::move(snapshot.connectionProfile);
        connectionCandidates_ =
            std::move(snapshot.connectionCandidates);
        connectionPolicy_ =
            std::move(snapshot.connectionPolicy);
        connectionExitRegion_ =
            std::move(snapshot.connectionExitRegion);
        connectionEntryLabels_ =
            std::move(snapshot.connectionEntryLabels);
        profileRefreshAfter_ = snapshot.profileRefreshAfter;
        if (profileReady_) {
            profileRefreshFailed_ = false;
            profileRetryAttempt_ = 0U;
            profileRetryTimer_.stop();
            pendingEnrollment_ = false;
            keyEditing_ = false;
        }
        state_ = snapshot.identityReactivationRequired
            ? QStringLiteral("activation_required")
            : snapshot.apiDiscoveryRequired
                ? QStringLiteral("discovery_required") : fixedCode(stateCode);
        if (!enrolled) {
            subscription_.reset();
            exits_.reset();
            // A key that left this device takes its remembered list along.
            if (snapshot.state == client::EnrollmentState::Unenrolled ||
                snapshot.state == client::EnrollmentState::Revoked) {
                storeCachedExits(std::nullopt);
                storeExitPreference(std::nullopt);
            }
        } else if (!exits_.has_value()) {
            // The last list the service sent for this key: the chosen
            // location is on screen at once instead of the profile's region
            // until the next fetch.
            exits_ = loadCachedExits();
            exitsFromCache_ = exits_.has_value();
        }
        // Preserve actionable fixed API categories. In particular a request
        // that never reached the challenge endpoint says nothing about whether
        // the key is valid, and must not use the key-rejection wording.
        error_ = snapshot.apiDiscoveryRequired &&
                snapshot.apiError != client::ClientApiError::None
            ? hasSpecificApiFailure(snapshot.apiError)
                ? fixedCode(client::clientApiErrorCode(snapshot.apiError))
                : QStringLiteral("api_failure")
            : snapshot.error == client::EnrollmentLifecycleError::ApiFailure &&
                hasSpecificApiFailure(snapshot.apiError)
            ? fixedCode(client::clientApiErrorCode(snapshot.apiError))
            : fixedCode(errorCode);
        if (snapshot.credentialStoreError == client::DeviceCredentialStoreError::UnprotectFailure ||
            snapshot.pendingEnrollmentStoreError == client::PendingEnrollmentStoreError::UnprotectFailure ||
            snapshot.controlOperationJournalError == client::ClientControlOperationJournalError::UnprotectFailure)
            error_ = QStringLiteral("local_activation_unreadable");
        if (localEnrollmentResetRequired_)
            error_ = QStringLiteral("local_activation_unusable");
    }
    if (snapshot.credentialIdentityEvaluated) {
        subscriptionAudience_ = !invalidSnapshot && snapshot.apiError != client::ClientApiError::Revoked &&
            snapshot.state != client::EnrollmentState::Revoked && snapshot.state != client::EnrollmentState::Unenrolled &&
            snapshot.credentialStoreError == client::DeviceCredentialStoreError::None &&
            profile::storage::isCanonicalUuid(snapshot.enrolledDeviceId) ? snapshot.enrolledDeviceId : std::string{};
    } else {
        // Compatibility for old runtimes: a successfully verified binding can
        // identify informational metadata. New production runtimes explicitly
        // report credential loss instead of falling back to a cached profile.
        subscriptionAudience_ = connectionProfile_ && profile::storage::isCanonicalUuid(connectionProfile_->deviceId)
            ? connectionProfile_->deviceId : std::string{};
    }
    const auto currentSubscriptionAudience = subscriptionAudience();
    if (currentSubscriptionAudience != previousSubscriptionAudience || currentSubscriptionAudience.empty()) {
        ++devicesRequestGeneration_;devices_={};devicesBusy_=false;emit devicesChanged();
        ++localNetworksRequestGeneration_;localNetworks_={};localNetworksBusy_=false;localNetworkProfileVersionFloor_.reset();emit localNetworksChanged();
        resetDiagnosticsScope(true);
        resetSignedSubscription();
    }
    describeActiveAccount();
    if (mobileApplicationActive_ && cachedProfileRetryPending_ && !cachedProfileRetryBusy_ && !observational_ && !backgroundSuspended_) {
        // This local-only grace is independent of server/catalog retry floors.
        // Optional network refreshes remain paused until cache staging settles.
        cachedProfileRetryTimer_.start(250 * (1 << (std::min)(cachedProfileRetryAttempt_, 2U)));
    }
    if (!profileReady_ && enrolledRefreshAuthorized_ && profileRefreshEnabled_) {
        profileRefreshFailed_ = true;
        scheduleProfileRetry();
    }
    scheduleProfileRenewal();
    emit changed();
    scheduleEnrollmentRetry();
    if (!backgroundRefreshAllowed()) {
        catalogRefreshTimer_.stop();
        catalogEventPending_ = false;
        subscriptionRefreshTimer_.stop();
        resetMetadata();
    } else if (!metadataCacheLoaded_) {
        requestMetadata(true);
    }
    if (!cachedProfileRetryPending_ && !snapshot.apiDiscoveryRequired && !currentSubscriptionAudience.empty() && !subscriptionCacheLoaded_) requestSignedSubscription(true);
    if (!cachedProfileRetryPending_ && !snapshot.apiDiscoveryRequired && !currentSubscriptionAudience.empty() && diagnosticsEnabled_) requestSavedDiagnostics();
}


bool ClientLifecycleController::diagnosticsEnabled() const noexcept
{
    return !backgroundSuspended_ && !observational_ && configured_ && bootstrapped_ && diagnosticsEnabled_ && !policyRestricted();
}
const DiagnosticUiSnapshot& ClientLifecycleController::diagnosticsSnapshot() const noexcept { return diagnosticsSnapshot_; }
DiagnosticUiFence ClientLifecycleController::diagnosticsFence() const noexcept { return diagnosticFence_; }

void ClientLifecycleController::resetDiagnosticsScope(const bool deviceChanged)
{
    diagnosticStop_.request_stop();
    diagnosticPollTimer_.stop();
    diagnosticDeadline_.reset();
    ++diagnosticRequestGeneration_;
    ++diagnosticFence_.accountGeneration;
    if (deviceChanged) ++diagnosticFence_.deviceGeneration;
    diagnosticFence_.operationGeneration = 0U;
    diagnosticBusy_ = false;
    diagnosticsSnapshot_ = {.fence = diagnosticFence_};
    diagnosticCacheLoaded_ = false;
    emit diagnosticsChanged();
}

void ClientLifecycleController::setDiagnosticsRouteContext(const std::uint64_t activeGeneration,
    std::string selectionIdentity, const diagnostics::LocalDiagnosticProtocol protocol)
{
    if (diagnosticActiveGeneration_ == activeGeneration && diagnosticSelectionIdentity_ == selectionIdentity &&
        diagnosticProtocol_ == protocol) return;
    diagnosticStop_.request_stop();
    diagnosticPollTimer_.stop();
    diagnosticDeadline_.reset();
    ++diagnosticRequestGeneration_;
    ++diagnosticFence_.routeGeneration;
    diagnosticFence_.operationGeneration = 0U;
    diagnosticActiveGeneration_ = activeGeneration;
    diagnosticSelectionIdentity_ = std::move(selectionIdentity);
    diagnosticProtocol_ = protocol;
    diagnosticBusy_ = false;
    diagnosticsSnapshot_ = {.fence = diagnosticFence_};
    diagnosticCacheLoaded_ = false;
    emit diagnosticsChanged();
    requestSavedDiagnostics();
}

void ClientLifecycleController::publishDiagnosticResult(DiagnosticUiSnapshot snapshot,
    const DiagnosticUiFence& expected, const std::uint64_t request)
{
    if (request != diagnosticRequestGeneration_ || expected.accountGeneration != diagnosticFence_.accountGeneration ||
        expected.deviceGeneration != diagnosticFence_.deviceGeneration || expected.routeGeneration != diagnosticFence_.routeGeneration ||
        snapshot.fence.accountGeneration != expected.accountGeneration || snapshot.fence.deviceGeneration != expected.deviceGeneration ||
        snapshot.fence.routeGeneration != expected.routeGeneration) return;
    diagnosticBusy_ = false;
    diagnosticFence_.operationGeneration = snapshot.fence.operationGeneration;
    diagnosticsSnapshot_ = std::move(snapshot);
    if (!diagnosticsEnabled()) {
        diagnosticsSnapshot_.checkAvailable = false;
        diagnosticsSnapshot_.authenticatedSubmissionAvailable = false;
        diagnosticsSnapshot_.previewPreparationAvailable = false;
    }
    emit diagnosticsChanged();
    if (mobileApplicationActive_ && diagnosticsSnapshot_.model.state == diagnostics::ConnectionDiagnosticState::Checking)
        diagnosticPollTimer_.start(dormant() ? 60000 : 100);
    else diagnosticDeadline_.reset();
}

void ClientLifecycleController::requestSavedDiagnostics()
{
    if (backgroundSuspended_ || observational_) return;
    if (!diagnosticsEnabled() || !worker_ || diagnosticBusy_ || diagnosticCacheLoaded_ || subscriptionAudience().empty() ||
        diagnosticsSnapshot_.previewPreparationAvailable || diagnosticsSnapshot_.unresolvedPending || diagnosticsSnapshot_.receipt) return;
    const auto expected = diagnosticFence_;
    const auto protocol = diagnosticProtocol_;
    const auto request = ++diagnosticRequestGeneration_;
    diagnosticBusy_ = true;
    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    diagnosticCacheLoaded_ = true;
    worker->enqueue([worker, guard, expected, protocol, request] {
        auto snapshot = worker->diagnosticsSaved(expected, protocol);
        if (!guard) return;
        QMetaObject::invokeMethod(guard, [guard, expected, request, snapshot = std::move(snapshot)]() mutable {
            if (guard) guard->publishDiagnosticResult(std::move(snapshot), expected, request);
        }, Qt::QueuedConnection);
    });
}

void ClientLifecycleController::requestProtectionStatus(const quint64 context, const quint64 sequence)
{
    if (backgroundSuspended_ || observational_) return;
    if (!worker_) { emit protectionStatusReceived({}, context, sequence); return; }
    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    const auto account = accountGeneration_;
    worker->enqueue([worker, guard, context, sequence, account] {
        auto snapshot = worker->protectionStatus();
        if (!guard) return;
        QMetaObject::invokeMethod(guard, [guard, context, sequence, account, snapshot = std::move(snapshot)] {
            if (guard && guard->accountGeneration_ == account) emit guard->protectionStatusReceived(snapshot, context, sequence);
        }, Qt::QueuedConnection);
    });
}

void ClientLifecycleController::requestProtectionMutation(const agent::ProtectionOperation operation,
    agent::ProtectionMutation mutation, QString key, const quint64 context, const quint64 sequence)
{
    if (!worker_) { emit protectionStatusReceived({}, context, sequence); return; }
    cancelBackgroundRequests();
    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    const auto account = accountGeneration_;
    worker->enqueue([worker, guard, operation, mutation, key = key.toStdString(), context, sequence, account] {
        auto snapshot = worker->protectionMutation(operation, mutation, key);
        if (!guard) return;
        QMetaObject::invokeMethod(guard, [guard, context, sequence, account, snapshot = std::move(snapshot)] {
            if (guard && guard->accountGeneration_ == account) emit guard->protectionStatusReceived(snapshot, context, sequence);
        }, Qt::QueuedConnection);
    });
}

bool ClientLifecycleController::requestDiagnostics(const DiagnosticUiCommand& command)
{
    const auto expected = std::visit([](const auto& value) { return value.expected; }, command);
    const bool cancellation = std::holds_alternative<CancelDiagnosticUiOperation>(command);
    if (backgroundSuspended_ || observational_ || !worker_ || expected != diagnosticFence_ ||
        (!cancellation && (!diagnosticsEnabled() || busy_ || diagnosticBusy_))) return false;
    diagnosticPollTimer_.stop();
    if (cancellation) {
        // Signal immediately, before waiting for the serial credential worker.
        // An in-flight POST may already have reached the server.
        diagnosticStop_.request_stop();
        diagnosticsSnapshot_.model.consentChecked = false;
        diagnosticsSnapshot_.model.consentRevision = 0U;
        diagnosticsSnapshot_.model.state = diagnosticsSnapshot_.unresolvedPending ||
            diagnosticsSnapshot_.model.state == diagnostics::ConnectionDiagnosticState::Sending
            ? diagnostics::ConnectionDiagnosticState::ReceiptUnconfirmed : diagnostics::ConnectionDiagnosticState::Cancelled;
        emit diagnosticsChanged();
    }
    const auto now = std::chrono::steady_clock::now();
    const bool poll = std::holds_alternative<PollDiagnosticCheck>(command);
    if (!poll) cancelBackgroundRequests();
    if (!poll) diagnosticStop_ = std::stop_source{};
    if (std::holds_alternative<StartDiagnosticCheck>(command)) diagnosticDeadline_ = now + std::chrono::seconds(15);
    const auto deadline = poll && diagnosticDeadline_ ? *diagnosticDeadline_ : now + std::chrono::seconds(15);
    const client::ClientApiRequestControl control{.stopToken = diagnosticStop_.get_token(), .deadline = deadline};
    diagnosticBusy_ = true;
    const auto request = ++diagnosticRequestGeneration_;
    const auto protocol = diagnosticProtocol_;
    QPointer<ClientLifecycleController> guard(this);
    Worker* const worker = worker_;
    worker->enqueue([worker, guard, expected, protocol, request, command, control] {
        auto snapshot = worker->diagnosticsCommand(command, protocol, control);
        if (!guard) return;
        QMetaObject::invokeMethod(guard, [guard, expected, request, snapshot = std::move(snapshot)]() mutable {
            if (guard) guard->publishDiagnosticResult(std::move(snapshot), expected, request);
        }, Qt::QueuedConnection);
    });
    return true;
}

} // namespace devour::app
