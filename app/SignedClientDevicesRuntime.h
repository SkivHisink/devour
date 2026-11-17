#pragma once

#include "app/ClientDevicesContract.h"
#include "app/DiagnosticsPendingStore.h"
#include "client/ClientApi.h"
#include "profile/ManifestCache.h"

#include <functional>
#include <memory>

namespace devour::app {
enum class ClientDeviceAction { Refresh, Rename, Revoke, Retry, DiscardPending };
struct ClientDeviceCommand {
    ClientDeviceAction action{ClientDeviceAction::Refresh};
    std::string audience;
    std::string target;
    std::string name;
    std::uint64_t expectedVersion{0U};
    std::optional<std::chrono::steady_clock::time_point> deadline;
};
struct ClientDevicesResourceSnapshot {
    std::optional<ClientDevicesSnapshot> value;
    std::optional<std::chrono::steady_clock::time_point> freshnessDeadline;
    bool available{false};
    bool fresh{false};
    bool durable{false};
    bool pending{false};
    std::string pendingTarget;
    std::string pendingOperationId;
    std::optional<ClientDeviceOperation> operation;
    client::ClientApiError apiError{client::ClientApiError::None};
    client::SignedPolicyError trustError{client::SignedPolicyError::None};
    profile::ManifestCacheError cacheError{profile::ManifestCacheError::None};
    DiagnosticsPendingStoreError pendingError{DiagnosticsPendingStoreError::None};
};
using ClientDevicesFetch = std::function<client::ClientApiResult<client::SignedResourceResponse>(std::string_view)>;
using ClientDevicesMutate = std::function<client::ClientApiResult<client::SignedResourceResponse>(
    ClientDeviceAction,std::string_view target,std::string_view canonicalBody,std::string_view idempotency)>;
struct SignedClientDevicesConfiguration {
    std::filesystem::path cacheDirectory;
    profile::TrustedSigningKeys signingKeys;
    profile::SemanticVersion currentClientVersion;
    std::string accountScope;
    std::shared_ptr<IDiagnosticsPendingStorage> pendingStorage;
    std::shared_ptr<IDiagnosticsPendingProtector> pendingProtector;
    std::function<bool(const std::function<void()>&)> storageMutationAdmission;
};
// Runs only on the existing serial lifecycle worker. No agent operations,
// listeners, timers or direct network fallback. Mutation bytes/key are saved
// under current-user protection before POST and retained after uncertainty.
class SignedClientDevicesRuntime final {
public:
    SignedClientDevicesRuntime(SignedClientDevicesConfiguration,profile::IManifestVersionStore&,
        const profile::IWallClock&,ClientDevicesFetch,ClientDevicesMutate,
        std::function<std::chrono::steady_clock::time_point()> steadyNow={},
        std::function<std::string()> newUuid={});
    ~SignedClientDevicesRuntime();
    [[nodiscard]] ClientDevicesResourceSnapshot loadCached(std::string_view actor);
    [[nodiscard]] ClientDevicesResourceSnapshot execute(const ClientDeviceCommand&);
private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace devour::app
