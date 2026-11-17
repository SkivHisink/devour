#pragma once

#if defined(__ANDROID__) || \
    defined(DEVOUR_ANDROID_STORAGE_HOST_CONTRACT)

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

class AndroidKeystoreDeviceCredentialStore final
    : public IDeviceCredentialStore {
public:
    explicit AndroidKeystoreDeviceCredentialStore(std::string service);
    ~AndroidKeystoreDeviceCredentialStore() override;
    [[nodiscard]] DeviceCredentialStoreError save(
        const EnrolledDeviceCredentials& credentials) override;
    [[nodiscard]] DeviceCredentialLoad load() override;
    [[nodiscard]] DeviceCredentialClearDecision clearAuthorized(
        const AuthorizedDeviceCredentialClear& request) override;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

class AndroidKeystorePendingEnrollmentStore final
    : public IPendingEnrollmentStore {
public:
    explicit AndroidKeystorePendingEnrollmentStore(std::string service);
    ~AndroidKeystorePendingEnrollmentStore() override;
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

class AndroidKeystoreCatalogRefreshStateStore final
    : public ICatalogRefreshStateStore {
public:
    AndroidKeystoreCatalogRefreshStateStore(
        std::string service,
        std::string stateId);
    ~AndroidKeystoreCatalogRefreshStateStore() override;
    [[nodiscard]] CatalogRefreshStateLoad load() override;
    [[nodiscard]] CatalogRefreshStateStoreError save(
        const CatalogRefreshState& state) override;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

class AndroidKeystoreClientControlOperationJournal final
    : public IClientControlOperationJournal {
public:
    explicit AndroidKeystoreClientControlOperationJournal(
        std::string service);
    ~AndroidKeystoreClientControlOperationJournal() override;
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

class AndroidKeystoreManifestVersionStore final
    : public IManifestVersionStore
    , public IManifestVersionReset {
public:
    explicit AndroidKeystoreManifestVersionStore(std::string service);
    ~AndroidKeystoreManifestVersionStore() override;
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

class AndroidKeystoreFailoverStateStore final
    : public IFailoverStateStore
    , public IFailoverStateMaintenance {
public:
    explicit AndroidKeystoreFailoverStateStore(std::string service);
    ~AndroidKeystoreFailoverStateStore() override;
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
