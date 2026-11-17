#pragma once

#if defined(__linux__) || \
    defined(DEVOUR_LINUX_STORAGE_HOST_CONTRACT)

#include "client/CatalogRefreshStateStore.h"
#include "client/ClientControlOperationJournal.h"
#include "client/DeviceCredentialStore.h"
#include "client/PendingEnrollmentStore.h"
#include "failover/FailoverStateStore.h"
#include "profile/ManifestTrust.h"

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>

namespace devour::client {

class LinuxSecretServiceDeviceCredentialStore final
    : public IDeviceCredentialStore {
public:
    explicit LinuxSecretServiceDeviceCredentialStore(std::string service);
    ~LinuxSecretServiceDeviceCredentialStore() override;
    [[nodiscard]] DeviceCredentialStoreError save(
        const EnrolledDeviceCredentials& credentials) override;
    [[nodiscard]] DeviceCredentialLoad load() override;
    [[nodiscard]] DeviceCredentialClearDecision clearAuthorized(
        const AuthorizedDeviceCredentialClear& request) override;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

class LinuxSecretServicePendingEnrollmentStore final
    : public IPendingEnrollmentStore {
public:
    explicit LinuxSecretServicePendingEnrollmentStore(std::string service);
    ~LinuxSecretServicePendingEnrollmentStore() override;
    [[nodiscard]] PendingEnrollmentStoreError save(
        const PendingEnrollmentCompletion& pending) override;
    [[nodiscard]] PendingEnrollmentLoad load() override;
    [[nodiscard]] PendingEnrollmentClearDecision clear() override;
    [[nodiscard]] PendingEnrollmentResetDecision resetAuthorized(
        const AuthorizedPendingEnrollmentReset& request) override;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

class LinuxSecretServiceCatalogRefreshStateStore final
    : public ICatalogRefreshStateStore {
public:
    LinuxSecretServiceCatalogRefreshStateStore(
        std::string service,
        std::string stateId);
    ~LinuxSecretServiceCatalogRefreshStateStore() override;
    [[nodiscard]] CatalogRefreshStateLoad load() override;
    [[nodiscard]] CatalogRefreshStateStoreError save(
        const CatalogRefreshState& state) override;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

class LinuxSecretServiceClientControlOperationJournal final
    : public IClientControlOperationJournal {
public:
    explicit LinuxSecretServiceClientControlOperationJournal(
        std::string service);
    ~LinuxSecretServiceClientControlOperationJournal() override;
    [[nodiscard]] ClientControlOperationJournalError prepare(
        const ClientControlOperationRecord& record) override;
    [[nodiscard]] ClientControlOperationJournalError markRefreshApplied(
        std::string_view idempotencyKey,
        const SessionTokens& response) override;
    [[nodiscard]] ClientControlOperationJournalError markMutationApplied(
        std::string_view idempotencyKey,
        std::string_view lifecycleOperationId) override;
    [[nodiscard]] ClientControlOperationLoad load() override;
    [[nodiscard]] ClientControlOperationJournalError clear(
        std::string_view idempotencyKey) override;
    [[nodiscard]] ClientControlOperationResetDecision resetAuthorized(
        const AuthorizedClientControlOperationReset& request) override;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace devour::client

namespace devour::profile {

class LinuxSecretServiceManifestVersionStore final
    : public IManifestVersionStore
    , public IManifestVersionReset {
public:
    explicit LinuxSecretServiceManifestVersionStore(std::string service);
    ~LinuxSecretServiceManifestVersionStore() override;
    [[nodiscard]] VersionRecordPresence recordPresence(
        std::string_view stateId) override;
    [[nodiscard]] VersionDecision checkAndAdvance(
        std::string_view profileId,
        std::uint64_t version,
        std::span<const std::uint8_t, 32> canonicalDigest) override;
    [[nodiscard]] VersionDecision checkAndAdvanceEpoch(
        std::string_view profileId,
        std::uint64_t version,
        std::uint64_t epoch,
        std::span<const std::uint8_t, 32> canonicalDigest) override;
    [[nodiscard]] VersionResetDecision resetAuthorized(
        const AuthorizedManifestVersionReset& request) override;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace devour::profile

namespace devour::failover {

class LinuxSecretServiceFailoverStateStore final
    : public IFailoverStateStore
    , public IFailoverStateMaintenance {
public:
    explicit LinuxSecretServiceFailoverStateStore(std::string service);
    ~LinuxSecretServiceFailoverStateStore() override;
    [[nodiscard]] FailoverStateLoadResult load(
        const FailoverStateContext& context) override;
    [[nodiscard]] FailoverStateSaveResult save(
        const FailoverStateContext& context,
        std::uint64_t expectedRevision,
        const PersistedFailoverState& state) override;
    [[nodiscard]] FailoverStateResetDecision resetAuthorized(
        const AuthorizedFailoverStateReset& request) override;
    [[nodiscard]] FailoverStatePruneResult pruneAuthorized(
        const AuthorizedFailoverStatePrune& request) override;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace devour::failover

#endif
