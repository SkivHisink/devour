#include "client_runtime/RuntimeOwnedStores.h"
#include <optional>
#include <utility>

namespace devour::client_runtime {
namespace {
template<class Result,class Function>
Result guarded(const std::shared_ptr<RuntimeStorageOwnership>& owner,RuntimeStorageFamily family,
    Result refused,Function&& function)
{
    if(!owner)return refused;
    std::optional<Result> result;
    if(!owner->runMutation(family,[&] {result.emplace(function());}) || !result)return refused;
    return std::move(*result);
}
class Credential final:public client::IDeviceCredentialStore {
public:
    Credential(std::shared_ptr<RuntimeStorageOwnership> owner,std::unique_ptr<client::IDeviceCredentialStore> store)
        :owner_(std::move(owner)),store_(std::move(store)) {}
    client::DeviceCredentialStoreError save(const client::EnrolledDeviceCredentials& value) override
    {return guarded(owner_,RuntimeStorageFamily::Credential,client::DeviceCredentialStoreError::StorageFailure,[&]{return store_->save(value);});}
    client::DeviceCredentialLoad load() override
    {
        auto result=guarded(owner_,RuntimeStorageFamily::Credential,
            client::DeviceCredentialLoad{.error=client::DeviceCredentialStoreError::StorageFailure},[&]{return store_->load();});
        if(result.error==client::DeviceCredentialStoreError::UnprotectFailure)owner_->protectionUnavailable();
        return result;
    }
    client::DeviceCredentialClearDecision clearAuthorized(const client::AuthorizedDeviceCredentialClear& value) override
    {return guarded(owner_,RuntimeStorageFamily::Credential,client::DeviceCredentialClearDecision::Failure,[&]{return store_->clearAuthorized(value);});}
private:std::shared_ptr<RuntimeStorageOwnership> owner_;std::unique_ptr<client::IDeviceCredentialStore> store_;
};
class Pending final:public client::IPendingEnrollmentStore {
public:
    Pending(std::shared_ptr<RuntimeStorageOwnership> owner,std::unique_ptr<client::IPendingEnrollmentStore> store)
        :owner_(std::move(owner)),store_(std::move(store)) {}
    client::PendingEnrollmentStoreError save(const client::PendingEnrollmentCompletion& value) override
    {return guarded(owner_,RuntimeStorageFamily::Pending,client::PendingEnrollmentStoreError::StorageFailure,[&]{return store_->save(value);});}
    client::PendingEnrollmentLoad load() override
    {
        auto result=guarded(owner_,RuntimeStorageFamily::Pending,
            client::PendingEnrollmentLoad{.error=client::PendingEnrollmentStoreError::StorageFailure},[&]{return store_->load();});
        if(result.error==client::PendingEnrollmentStoreError::UnprotectFailure)owner_->protectionUnavailable();
        return result;
    }
    client::PendingEnrollmentClearDecision clear() override
    {return guarded(owner_,RuntimeStorageFamily::Pending,client::PendingEnrollmentClearDecision::Failure,[&]{return store_->clear();});}
    client::PendingEnrollmentResetDecision resetAuthorized(const client::AuthorizedPendingEnrollmentReset& value) override
    {return guarded(owner_,RuntimeStorageFamily::Pending,client::PendingEnrollmentResetDecision::Failure,[&]{return store_->resetAuthorized(value);});}
private:std::shared_ptr<RuntimeStorageOwnership> owner_;std::unique_ptr<client::IPendingEnrollmentStore> store_;
};
class Pairing final:public client::IPendingPairingStore {
public:
    Pairing(std::shared_ptr<RuntimeStorageOwnership> owner,std::unique_ptr<client::IPendingPairingStore> store)
        :owner_(std::move(owner)),store_(std::move(store)) {}
    client::PendingPairingStoreError save(const client::PendingPairingRecord& value) override
    {return guarded(owner_,RuntimeStorageFamily::Pending,client::PendingPairingStoreError::StorageFailure,[&]{return store_->save(value);});}
    client::PendingPairingLoad load() override
    {
        auto result=guarded(owner_,RuntimeStorageFamily::Pending,
            client::PendingPairingLoad{.error=client::PendingPairingStoreError::StorageFailure},[&]{return store_->load();});
        if(result.error==client::PendingPairingStoreError::UnprotectFailure)owner_->protectionUnavailable();
        return result;
    }
    client::PendingPairingClearDecision clear(std::string_view first,std::string_view second) override
    {return guarded(owner_,RuntimeStorageFamily::Pending,client::PendingPairingClearDecision::Failure,[&]{return store_->clear(first,second);});}
private:std::shared_ptr<RuntimeStorageOwnership> owner_;std::unique_ptr<client::IPendingPairingStore> store_;
};
class Journal final:public client::IClientControlOperationJournal {
public:
    Journal(std::shared_ptr<RuntimeStorageOwnership> owner,std::unique_ptr<client::IClientControlOperationJournal> store)
        :owner_(std::move(owner)),store_(std::move(store)) {}
    client::ClientControlOperationJournalError replaceForContinuation(const client::ClientControlOperationRecord& a,const client::ClientControlOperationRecord& b) override
    {return guarded(owner_,RuntimeStorageFamily::Pending,client::ClientControlOperationJournalError::StorageFailure,[&]{return store_->replaceForContinuation(a,b);});}
    client::ClientControlOperationJournalError prepare(const client::ClientControlOperationRecord& value) override
    {return guarded(owner_,RuntimeStorageFamily::Pending,client::ClientControlOperationJournalError::StorageFailure,[&]{return store_->prepare(value);});}
    client::ClientControlOperationJournalError markRefreshApplied(std::string_view id,const client::SessionTokens& value) override
    {return guarded(owner_,RuntimeStorageFamily::Pending,client::ClientControlOperationJournalError::StorageFailure,[&]{return store_->markRefreshApplied(id,value);});}
    client::ClientControlOperationJournalError markMutationApplied(std::string_view id,std::string_view operation) override
    {return guarded(owner_,RuntimeStorageFamily::Pending,client::ClientControlOperationJournalError::StorageFailure,[&]{return store_->markMutationApplied(id,operation);});}
    client::ClientControlOperationLoad load() override
    {
        auto result=guarded(owner_,RuntimeStorageFamily::Pending,
            client::ClientControlOperationLoad{.error=client::ClientControlOperationJournalError::StorageFailure},[&]{return store_->load();});
        if(result.error==client::ClientControlOperationJournalError::UnprotectFailure)owner_->protectionUnavailable();
        return result;
    }
    client::ClientControlOperationJournalError clear(std::string_view id) override
    {return guarded(owner_,RuntimeStorageFamily::Pending,client::ClientControlOperationJournalError::StorageFailure,[&]{return store_->clear(id);});}
    client::ClientControlOperationResetDecision resetAuthorized(const client::AuthorizedClientControlOperationReset& value) override
    {return guarded(owner_,RuntimeStorageFamily::Pending,client::ClientControlOperationResetDecision::Failure,[&]{return store_->resetAuthorized(value);});}
private:std::shared_ptr<RuntimeStorageOwnership> owner_;std::unique_ptr<client::IClientControlOperationJournal> store_;
};
class Schedule final:public client::ICatalogRefreshStateStore {
public:
    Schedule(std::shared_ptr<RuntimeStorageOwnership> owner,std::unique_ptr<client::ICatalogRefreshStateStore> store)
        :owner_(std::move(owner)),store_(std::move(store)) {}
    client::CatalogRefreshStateStoreError save(const client::CatalogRefreshState& value) override
    {return guarded(owner_,RuntimeStorageFamily::Schedule,client::CatalogRefreshStateStoreError::WriteFailure,[&]{return store_->save(value);});}
    client::CatalogRefreshStateLoad load() override
    {
        auto result=guarded(owner_,RuntimeStorageFamily::Schedule,
            client::CatalogRefreshStateLoad{.error=client::CatalogRefreshStateStoreError::ReadFailure},[&]{return store_->load();});
        if(result.error==client::CatalogRefreshStateStoreError::UnprotectFailure)owner_->protectionUnavailable();
        return result;
    }
private:std::shared_ptr<RuntimeStorageOwnership> owner_;std::unique_ptr<client::ICatalogRefreshStateStore> store_;
};
class Versions final:public profile::IManifestVersionStore,public profile::IManifestVersionReset {
public:
    Versions(std::shared_ptr<RuntimeStorageOwnership> owner,std::shared_ptr<profile::IManifestVersionStore> store,
        std::shared_ptr<profile::IManifestVersionReset> reset):owner_(std::move(owner)),store_(std::move(store)),reset_(std::move(reset)) {}
    profile::VersionRecordPresence recordPresence(std::string_view id) override
    {return guarded(owner_,RuntimeStorageFamily::Floors,profile::VersionRecordPresence::Failure,[&]{return store_->recordPresence(id);});}
    profile::VersionDecision checkExisting(std::string_view id,std::uint64_t version,std::span<const std::uint8_t,32> digest) override
    {return guarded(owner_,RuntimeStorageFamily::Floors,profile::VersionDecision::Failure,[&]{return store_->checkExisting(id,version,digest);});}
    profile::VersionDecision checkAndAdvance(std::string_view id,std::uint64_t version,std::span<const std::uint8_t,32> digest) override
    {return guarded(owner_,RuntimeStorageFamily::Floors,profile::VersionDecision::Failure,[&]{return store_->checkAndAdvance(id,version,digest);});}
    profile::VersionDecision checkAndAdvanceEpoch(std::string_view id,std::uint64_t version,std::uint64_t epoch,std::span<const std::uint8_t,32> digest) override
    {return guarded(owner_,RuntimeStorageFamily::Floors,profile::VersionDecision::Failure,[&]{return store_->checkAndAdvanceEpoch(id,version,epoch,digest);});}
    profile::VersionResetDecision resetAuthorized(const profile::AuthorizedManifestVersionReset& value) override
    {return guarded(owner_,RuntimeStorageFamily::Floors,profile::VersionResetDecision::Failure,[&]{return reset_?reset_->resetAuthorized(value):profile::VersionResetDecision::Failure;});}
private:std::shared_ptr<RuntimeStorageOwnership> owner_;std::shared_ptr<profile::IManifestVersionStore> store_;std::shared_ptr<profile::IManifestVersionReset> reset_;
};
class Failover final:public failover::IFailoverStateStore {
public:
    Failover(std::shared_ptr<RuntimeStorageOwnership> owner,std::unique_ptr<failover::IFailoverStateStore> store)
        :owner_(std::move(owner)),store_(std::move(store)) {}
    failover::FailoverStateLoadResult load(const failover::FailoverStateContext& context) override
    {return guarded(owner_,RuntimeStorageFamily::Failover,failover::FailoverStateLoadResult{},[&]{return store_->load(context);});}
    failover::FailoverStateSaveResult save(const failover::FailoverStateContext& context,std::uint64_t revision,const failover::PersistedFailoverState& state) override
    {return guarded(owner_,RuntimeStorageFamily::Failover,failover::FailoverStateSaveResult{},[&]{return store_->save(context,revision,state);});}
private:std::shared_ptr<RuntimeStorageOwnership> owner_;std::unique_ptr<failover::IFailoverStateStore> store_;
};
class FailoverLease final:public failover::IFailoverControllerLease {
public:
    FailoverLease(std::shared_ptr<RuntimeStorageOwnership> owner,std::unique_ptr<failover::IFailoverControllerLease> lease)
        :owner_(std::move(owner)),lease_(std::move(lease)) {}
    failover::FailoverControllerLeaseStatus tryAcquire() noexcept override
    {
        try {return guarded(owner_,RuntimeStorageFamily::Failover,failover::FailoverControllerLeaseStatus::Failure,
            [&]{return lease_->tryAcquire();});}catch(...){return failover::FailoverControllerLeaseStatus::Failure;}
    }
    failover::FailoverControllerLeaseStatus status() const noexcept override
    {
        try {return guarded(owner_,RuntimeStorageFamily::Failover,failover::FailoverControllerLeaseStatus::Failure,
            [&]{return lease_->status();});}catch(...){return failover::FailoverControllerLeaseStatus::Failure;}
    }
private:std::shared_ptr<RuntimeStorageOwnership> owner_;std::unique_ptr<failover::IFailoverControllerLease> lease_;
};
class State final:public IRuntimeStateStorage {
public:
    State(std::shared_ptr<RuntimeStorageOwnership> owner,std::shared_ptr<IRuntimeStateStorage> store)
        :owner_(std::move(owner)),store_(std::move(store)) {}
    RuntimeStateBytes read() override
    {return guarded(owner_,RuntimeStorageFamily::RuntimeState,RuntimeStateBytes{RuntimeStateError::AdmissionDenied,{}},[&]{return store_->read();});}
    RuntimeStateError compareExchange(std::span<const std::uint8_t> expected,std::span<const std::uint8_t> replacement) override
    {return guarded(owner_,RuntimeStorageFamily::RuntimeState,RuntimeStateError::AdmissionDenied,[&]{return store_->compareExchange(expected,replacement);});}
private:std::shared_ptr<RuntimeStorageOwnership> owner_;std::shared_ptr<IRuntimeStateStorage> store_;
};
class DiagnosticStorage final:public app::IDiagnosticsPendingStorage {
public:
    DiagnosticStorage(std::shared_ptr<RuntimeStorageOwnership> owner,std::shared_ptr<app::IDiagnosticsPendingStorage> store)
        :owner_(std::move(owner)),store_(std::move(store)) {}
    app::DiagnosticsPendingStoreError lock() override
    {return guarded(owner_,RuntimeStorageFamily::Diagnostic,app::DiagnosticsPendingStoreError::Unavailable,[&]{return store_->lock();});}
    void unlock() noexcept override {store_->unlock();}
    app::DiagnosticsProtectedRead read(std::size_t maximum) override
    {return guarded(owner_,RuntimeStorageFamily::Diagnostic,app::DiagnosticsProtectedRead{.error=app::DiagnosticsPendingStoreError::Unavailable},[&]{return store_->read(maximum);});}
    bool storeAtomically(std::span<const std::uint8_t> value) override
    {return guarded(owner_,RuntimeStorageFamily::Diagnostic,false,[&]{return store_->storeAtomically(value);});}
    bool remove() override
    {return guarded(owner_,RuntimeStorageFamily::Diagnostic,false,[&]{return store_->remove();});}
private:std::shared_ptr<RuntimeStorageOwnership> owner_;std::shared_ptr<app::IDiagnosticsPendingStorage> store_;
};
}
std::unique_ptr<client::IDeviceCredentialStore> runtimeOwnedCredentialStore(std::shared_ptr<RuntimeStorageOwnership> owner,std::unique_ptr<client::IDeviceCredentialStore> store)
{return owner && store?std::make_unique<Credential>(std::move(owner),std::move(store)):nullptr;}
std::unique_ptr<client::IPendingEnrollmentStore> runtimeOwnedPendingEnrollmentStore(std::shared_ptr<RuntimeStorageOwnership> owner,std::unique_ptr<client::IPendingEnrollmentStore> store)
{return owner && store?std::make_unique<Pending>(std::move(owner),std::move(store)):nullptr;}
std::unique_ptr<client::IPendingPairingStore> runtimeOwnedPendingPairingStore(std::shared_ptr<RuntimeStorageOwnership> owner,std::unique_ptr<client::IPendingPairingStore> store)
{return owner && store?std::make_unique<Pairing>(std::move(owner),std::move(store)):nullptr;}
std::unique_ptr<client::IClientControlOperationJournal> runtimeOwnedControlJournal(std::shared_ptr<RuntimeStorageOwnership> owner,std::unique_ptr<client::IClientControlOperationJournal> store)
{return owner && store?std::make_unique<Journal>(std::move(owner),std::move(store)):nullptr;}
std::unique_ptr<client::ICatalogRefreshStateStore> runtimeOwnedScheduleStore(std::shared_ptr<RuntimeStorageOwnership> owner,std::unique_ptr<client::ICatalogRefreshStateStore> store)
{return owner && store?std::make_unique<Schedule>(std::move(owner),std::move(store)):nullptr;}
RuntimeOwnedVersionPorts runtimeOwnedVersionStore(std::shared_ptr<RuntimeStorageOwnership> owner,
    std::shared_ptr<profile::IManifestVersionStore> store,std::shared_ptr<profile::IManifestVersionReset> reset)
{
    if(!owner || !store)return {};
    auto ports=std::make_shared<Versions>(std::move(owner),std::move(store),std::move(reset));return {ports,ports};
}
std::unique_ptr<failover::IFailoverStateStore> runtimeOwnedFailoverStore(std::shared_ptr<RuntimeStorageOwnership> owner,std::unique_ptr<failover::IFailoverStateStore> store)
{return owner && store?std::make_unique<Failover>(std::move(owner),std::move(store)):nullptr;}
std::unique_ptr<failover::IFailoverControllerLease> runtimeOwnedFailoverLease(std::shared_ptr<RuntimeStorageOwnership> owner,std::unique_ptr<failover::IFailoverControllerLease> lease)
{return owner && lease?std::make_unique<FailoverLease>(std::move(owner),std::move(lease)):nullptr;}
std::shared_ptr<IRuntimeStateStorage> runtimeOwnedStateStore(std::shared_ptr<RuntimeStorageOwnership> owner,std::shared_ptr<IRuntimeStateStorage> store)
{return owner && store?std::make_shared<State>(std::move(owner),std::move(store)):nullptr;}
std::shared_ptr<app::IDiagnosticsPendingStorage> runtimeOwnedDiagnosticStorage(std::shared_ptr<RuntimeStorageOwnership> owner,std::shared_ptr<app::IDiagnosticsPendingStorage> store)
{return owner && store?std::make_shared<DiagnosticStorage>(std::move(owner),std::move(store)):nullptr;}
}
