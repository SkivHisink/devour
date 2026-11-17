#pragma once
#include "client_runtime/RuntimeStorageOwnership.h"
#include "client/DeviceCredentialStore.h"
#include "client/PendingEnrollmentStore.h"
#include "client/PendingPairingStore.h"
#include "client/ClientControlOperationJournal.h"
#include "client/CatalogRefreshStateStore.h"
#include "profile/ManifestTrust.h"
#include "failover/FailoverStateStore.h"
#include "failover/FailoverControllerLease.h"
#include "client_runtime/RuntimeStateTransaction.h"
#include "app/DiagnosticsPendingStore.h"

namespace devour::client_runtime {
// Each adapter owns its existing concrete store. Even a load can create the
// old sidecar lock, so it also crosses short storage admission. No API or
// agent call runs under these guards, and native codecs remain unchanged.
[[nodiscard]] std::unique_ptr<client::IDeviceCredentialStore> runtimeOwnedCredentialStore(
    std::shared_ptr<RuntimeStorageOwnership>,std::unique_ptr<client::IDeviceCredentialStore>);
[[nodiscard]] std::unique_ptr<client::IPendingEnrollmentStore> runtimeOwnedPendingEnrollmentStore(
    std::shared_ptr<RuntimeStorageOwnership>,std::unique_ptr<client::IPendingEnrollmentStore>);
[[nodiscard]] std::unique_ptr<client::IPendingPairingStore> runtimeOwnedPendingPairingStore(
    std::shared_ptr<RuntimeStorageOwnership>,std::unique_ptr<client::IPendingPairingStore>);
[[nodiscard]] std::unique_ptr<client::IClientControlOperationJournal> runtimeOwnedControlJournal(
    std::shared_ptr<RuntimeStorageOwnership>,std::unique_ptr<client::IClientControlOperationJournal>);
[[nodiscard]] std::unique_ptr<client::ICatalogRefreshStateStore> runtimeOwnedScheduleStore(
    std::shared_ptr<RuntimeStorageOwnership>,std::unique_ptr<client::ICatalogRefreshStateStore>);
struct RuntimeOwnedVersionPorts {
    std::shared_ptr<profile::IManifestVersionStore> store;
    std::shared_ptr<profile::IManifestVersionReset> reset;
};
[[nodiscard]] RuntimeOwnedVersionPorts runtimeOwnedVersionStore(std::shared_ptr<RuntimeStorageOwnership>,
    std::shared_ptr<profile::IManifestVersionStore>,std::shared_ptr<profile::IManifestVersionReset> = {});
[[nodiscard]] std::unique_ptr<failover::IFailoverStateStore> runtimeOwnedFailoverStore(
    std::shared_ptr<RuntimeStorageOwnership>,std::unique_ptr<failover::IFailoverStateStore>);
[[nodiscard]] std::unique_ptr<failover::IFailoverControllerLease> runtimeOwnedFailoverLease(
    std::shared_ptr<RuntimeStorageOwnership>,std::unique_ptr<failover::IFailoverControllerLease>);
[[nodiscard]] std::shared_ptr<IRuntimeStateStorage> runtimeOwnedStateStore(
    std::shared_ptr<RuntimeStorageOwnership>,std::shared_ptr<IRuntimeStateStorage>);
[[nodiscard]] std::shared_ptr<app::IDiagnosticsPendingStorage> runtimeOwnedDiagnosticStorage(
    std::shared_ptr<RuntimeStorageOwnership>,std::shared_ptr<app::IDiagnosticsPendingStorage>);
} // namespace devour::client_runtime
