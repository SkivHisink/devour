#include "app/SignedClientDevicesRuntime.h"

#include "profile/OpenSslCrypto.h"
#include "profile/StorageSupport.h"

#include <QUuid>
#include <algorithm>
#include <map>
#include <nlohmann/json.hpp>
#include <stdexcept>

namespace devour::app {
namespace {
using Json=nlohmann::json;
using StoreError=DiagnosticsPendingStoreError;
constexpr std::size_t MaxDocument=256U*1024U;
constexpr std::size_t MaxPending=16U*1024U;
class ExistingFloor final:public profile::IManifestVersionStore {
public:
    explicit ExistingFloor(profile::IManifestVersionStore& value):value_(value){}
    profile::VersionDecision checkAndAdvance(std::string_view id,std::uint64_t version,
        std::span<const std::uint8_t,32> digest) override {return checkExisting(id,version,digest);}
    profile::VersionDecision checkExisting(std::string_view id,std::uint64_t version,
        std::span<const std::uint8_t,32> digest) override {
        const auto decision=value_.checkExisting(id,version,digest);
        return decision==profile::VersionDecision::Idempotent || decision==profile::VersionDecision::Rollback ||
            decision==profile::VersionDecision::Conflict ? decision : profile::VersionDecision::Failure;
    }
private: profile::IManifestVersionStore& value_;
};
struct Pending {
    std::string actor,target,body,key;
    ClientDeviceAction action{ClientDeviceAction::Rename};
};
struct State {
    ClientDevicesResourceSnapshot snapshot;
    std::string document,etag;
    bool loaded{false},withdrawn{false};
};
std::string etagFor(const std::string& document) {
    const auto digest=profile::sha256(Json::parse(document).dump());
    if(!digest)return {};
    constexpr char digits[]="0123456789abcdef";
    std::string result="\"";
    for(auto byte:*digest){result+=digits[byte>>4U];result+=digits[byte&15U];}
    return result+'"';
}
bool exactPending(const Pending& value,std::string_view actor) {
    if(value.actor!=actor || !canonicalClientDeviceId(actor) || !canonicalClientDeviceId(value.target) ||
        !canonicalClientDeviceId(value.key))return false;
    if(value.action==ClientDeviceAction::Revoke)return value.target!=actor && value.body=="{}";
    if(value.action!=ClientDeviceAction::Rename)return false;
    try {
        const auto body=Json::parse(value.body);
        if(!body.is_object() || body.size()!=1U || !body.contains("name") || !body["name"].is_string())return false;
        const auto canonical=canonicalClientDeviceRenameBody(body["name"].get<std::string>());
        return canonical && *canonical==value.body;
    } catch(...){return false;}
}
} // namespace

class SignedClientDevicesRuntime::Impl {
public:
    Impl(SignedClientDevicesConfiguration configuration,profile::IManifestVersionStore& floor,
        const profile::IWallClock& wall,ClientDevicesFetch fetch,ClientDevicesMutate mutate,
        std::function<std::chrono::steady_clock::time_point()> steady,std::function<std::string()> uuid)
        :configuration_(std::move(configuration)),floor_(floor),wall_(wall),fetch_(std::move(fetch)),mutate_(std::move(mutate)),
         steady_(steady ? std::move(steady):[]{return std::chrono::steady_clock::now();}),
         uuid_(uuid ? std::move(uuid):[]{return QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString();}),
         cache_(configuration_.cacheDirectory,MaxDocument,configuration_.storageMutationAdmission) {
        if(!fetch_ || !mutate_ || (!configuration_.accountScope.empty() && !canonicalClientDeviceId(configuration_.accountScope)))
            throw std::invalid_argument("invalid device runtime");
    }
    ClientDevicesResourceSnapshot run(const ClientDeviceCommand& command,const bool cached) {
        if(!canonicalClientDeviceId(command.audience))return {.apiError=client::ClientApiError::InvalidRequest};
        auto found=states_.find(command.audience);
        if(found==states_.end() && states_.size()<32U)found=states_.try_emplace(command.audience).first;
        if(found==states_.end())return {.apiError=client::ClientApiError::InvalidRequest};
        auto& state=found->second;
        if(!state.loaded)load(state,command.audience);
        state.snapshot.apiError=client::ClientApiError::None;
        state.snapshot.pendingError=StoreError::None;
        if(!cached) {
            if(command.action==ClientDeviceAction::Refresh)refresh(state,command.audience);
            else if(command.deadline && steady_()>=*command.deadline)
                state.snapshot.apiError=client::ClientApiError::InvalidRequest;
            else mutation(state,command);
        }
        readPending(state,command.audience);
        auto snapshot=state.snapshot;
        snapshot.available=snapshot.value.has_value();
        snapshot.fresh=snapshot.durable && !state.withdrawn && snapshot.value &&
            snapshot.value->freshAt(wall_.now()) && snapshot.freshnessDeadline && steady_()<*snapshot.freshnessDeadline;
        return snapshot;
    }
private:
    client::SignedPolicyTrustService trust(std::string_view actor,profile::IManifestVersionStore& store) {
        return client::SignedPolicyTrustService({.maxDocumentBytes=MaxDocument,
            .currentClientVersion=configuration_.currentClientVersion,.deviceId=std::string(actor)},
            configuration_.signingKeys,store,wall_);
    }
    void remember(State& state,ClientDevicesSnapshot value,const std::string& document,const bool durable) {
        const bool same=state.snapshot.value && state.snapshot.value->version==value.version;
        const auto ceiling=value.asOf>std::chrono::system_clock::time_point::max()-std::chrono::seconds(60)
            ? std::chrono::system_clock::time_point::max():value.asOf+std::chrono::seconds(60);
        const auto end=(std::min)(value.expiresAt,ceiling);
        const auto remaining=value.freshAt(wall_.now())
            ? (std::min)(std::chrono::duration_cast<std::chrono::system_clock::duration>(std::chrono::seconds(60)),end-wall_.now())
            :std::chrono::system_clock::duration::zero();
        const auto deadline=steady_()+std::chrono::duration_cast<std::chrono::steady_clock::duration>(remaining);
        if(!same || !state.snapshot.freshnessDeadline)state.snapshot.freshnessDeadline=deadline;
        else state.snapshot.freshnessDeadline=(std::min)(*state.snapshot.freshnessDeadline,deadline);
        state.snapshot.value=std::move(value);state.snapshot.durable=durable;
        state.document=document;state.etag=etagFor(document);
    }
    void load(State& state,std::string_view actor) {
        state.loaded=true;
        const auto id=client::signedEnvelopeStateId("devour-devices",1U,actor);
        if(!id)return;
        const auto loaded=cache_.load(*id);state.snapshot.cacheError=loaded.error;
        if(!loaded.loaded())return;
        ExistingFloor existing(floor_);auto verifier=trust(actor,existing);
        const auto accepted=acceptClientDevices(loaded.document,verifier,actor,client::SignedEnvelopeMode::AuthenticatedCache);
        state.snapshot.trustError=accepted.error;
        if(accepted.authenticated())remember(state,*accepted.snapshot,loaded.document,true);
    }
    bool accept(State& state,std::string_view actor,const std::string& document,
        const std::optional<ClientDeviceRenameBinding>& rename={}) {
        auto verifier=trust(actor,floor_);
        const auto accepted=acceptClientDevices(document,verifier,actor,client::SignedEnvelopeMode::FreshOnly,rename);
        state.snapshot.trustError=accepted.error;
        if(!accepted.accepted())return false;
        const auto id=client::signedEnvelopeStateId("devour-devices",1U,actor);
        state.snapshot.cacheError=id ? cache_.store(*id,document):profile::ManifestCacheError::InvalidProfileId;
        remember(state,*accepted.snapshot,document,state.snapshot.cacheError==profile::ManifestCacheError::None);
        state.withdrawn=false;
        return state.snapshot.durable;
    }
    void refresh(State& state,std::string_view actor) {
        const auto response=fetch_(state.withdrawn ? std::string_view{}:state.etag);
        state.snapshot.apiError=response.error;
        if(!response.succeeded()) {
            if(response.error==client::ClientApiError::CapabilityUnavailable)state.withdrawn=true;
            return;
        }
        if(!response.value->available){state.withdrawn=true;state.snapshot.apiError=client::ClientApiError::CapabilityUnavailable;return;}
        if(response.value->status==client::ProfileFetchStatus::NotModified)return; // Never recreates authority/deadline.
        (void)accept(state,actor,response.value->document);
    }
    std::string binding(std::string_view actor)const
    {return "devour-device-mutation-v1:"+configuration_.accountScope+":"+std::string(actor);}
    std::optional<Pending> read(std::string_view actor,StoreError& error) {
        error=StoreError::None;
        const auto& storage=configuration_.pendingStorage;const auto& protector=configuration_.pendingProtector;
        if(!storage || !protector){error=StoreError::Unavailable;return {};}
        const auto bytes=storage->read(MaxPending);error=bytes.error;
        if(error!=StoreError::None)return {};
        const auto plain=protector->unprotect(bytes.bytes,binding(actor));
        if(!plain){error=StoreError::InvalidRecord;return {};}
        try {
            auto value=Json::parse(plain->bytes().begin(),plain->bytes().end());
            if(!value.is_object() || value.size()!=6U || value.at("kind")!="devour-device-mutation-v1")throw std::runtime_error("shape");
            Pending record{.actor=value.at("actor").get<std::string>(),.target=value.at("target").get<std::string>(),
                .body=value.at("body").get<std::string>(),.key=value.at("key").get<std::string>(),
                .action=value.at("action")=="rename" ? ClientDeviceAction::Rename:
                    value.at("action")=="revoke" ? ClientDeviceAction::Revoke:ClientDeviceAction::Refresh};
            if(!exactPending(record,actor))throw std::runtime_error("binding");
            return record;
        } catch(...){error=StoreError::InvalidRecord;return {};}
    }
    bool write(const Pending& record) {
        auto encoded=Json{{"kind","devour-device-mutation-v1"},{"actor",record.actor},{"target",record.target},
            {"body",record.body},{"key",record.key},{"action",record.action==ClientDeviceAction::Rename ? "rename":"revoke"}}.dump();
        const auto protectedBytes=configuration_.pendingProtector->protect(
            std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(encoded.data()),encoded.size()),binding(record.actor));
        profile::secureWipe(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(encoded.data()),encoded.size()));
        return protectedBytes && protectedBytes->size()<=MaxPending && configuration_.pendingStorage->storeAtomically(protectedBytes->bytes());
    }
    void readPending(State& state,std::string_view actor) {
        const auto& storage=configuration_.pendingStorage;
        state.snapshot.pending=false;state.snapshot.pendingTarget.clear();state.snapshot.pendingOperationId.clear();
        if(!storage || !configuration_.pendingProtector){state.snapshot.pendingError=StoreError::Unavailable;return;}
        const auto locked=storage->lock();if(locked!=StoreError::None){state.snapshot.pendingError=locked;return;}
        struct Unlock{IDiagnosticsPendingStorage& value;~Unlock(){value.unlock();}} unlock{*storage};
        StoreError readError=StoreError::None;
        auto record=read(actor,readError);
        if(state.snapshot.pendingError==StoreError::None || state.snapshot.pendingError==StoreError::NotFound)
            state.snapshot.pendingError=readError;
        if(record){state.snapshot.pending=true;state.snapshot.pendingTarget=record->target;state.snapshot.pendingOperationId=record->key;}
    }
    void mutation(State& state,const ClientDeviceCommand& command) {
        auto& snapshot=state.snapshot;
        const auto& storage=configuration_.pendingStorage;
        if(!storage || !configuration_.pendingProtector){snapshot.pendingError=StoreError::Unavailable;return;}
        const auto locked=storage->lock();if(locked!=StoreError::None){snapshot.pendingError=locked;return;}
        struct Unlock{IDiagnosticsPendingStorage& value;~Unlock(){value.unlock();}} unlock{*storage};
        auto pending=read(command.audience,snapshot.pendingError);
        if(snapshot.pendingError!=StoreError::None && snapshot.pendingError!=StoreError::NotFound)return;
        if(command.action==ClientDeviceAction::DiscardPending){
            if(!pending || pending->key!=command.target){snapshot.pendingError=StoreError::PendingConflict;return;}
            snapshot.operation.reset();snapshot.pendingError=storage->remove() ? StoreError::None:StoreError::StorageFailure;
            return; // Local discard never claims to cancel/undo remote delivery.
        }
        if(command.action==ClientDeviceAction::Retry) {
            if(!pending){snapshot.apiError=client::ClientApiError::InvalidRequest;return;}
        } else {
            if(pending){snapshot.pendingError=StoreError::PendingConflict;return;}
            snapshot.operation.reset();
            if(!snapshot.durable || state.withdrawn || !snapshot.value || snapshot.value->version!=command.expectedVersion ||
                !snapshot.value->freshAt(wall_.now()) || !snapshot.freshnessDeadline || steady_()>=*snapshot.freshnessDeadline){
                snapshot.apiError=client::ClientApiError::InvalidRequest;return;}
            // A previously durable cache is no longer action authority if its
            // protected floor was removed or replaced after the GET.
            ExistingFloor existing(floor_);auto verifier=trust(command.audience,existing);
            const auto stillTrusted=acceptClientDevices(state.document,verifier,command.audience);
            if(!stillTrusted.accepted()){
                snapshot.trustError=stillTrusted.error;snapshot.durable=false;return;
            }
            const auto row=std::ranges::find(snapshot.value->devices,command.target,&ClientDeviceRow::id);
            if(row==snapshot.value->devices.end() ||
                (command.action==ClientDeviceAction::Rename && !row->canRename) ||
                (command.action==ClientDeviceAction::Revoke && (!row->canRevoke || row->id==command.audience))){
                snapshot.apiError=client::ClientApiError::InvalidRequest;return;}
            const auto body=command.action==ClientDeviceAction::Rename ? canonicalClientDeviceRenameBody(command.name):std::optional<std::string>{"{}"};
            if(!body){snapshot.apiError=client::ClientApiError::InvalidRequest;return;}
            pending=Pending{.actor=command.audience,.target=command.target,.body=*body,.key=uuid_(),.action=command.action};
            if(!exactPending(*pending,command.audience) || !write(*pending)){snapshot.pendingError=StoreError::StorageFailure;return;}
        }
        if(command.deadline && steady_()>=*command.deadline){snapshot.apiError=client::ClientApiError::InvalidRequest;return;}
        const auto response=mutate_(pending->action,pending->target,pending->body,pending->key);
        snapshot.apiError=response.error;
        if(!response.succeeded() || !response.value->available || response.value->status==client::ProfileFetchStatus::NotModified)return;
        bool accepted=false;
        if(pending->action==ClientDeviceAction::Rename) {
            const auto name=Json::parse(pending->body).at("name").get<std::string>();
            accepted=accept(state,command.audience,response.value->document,ClientDeviceRenameBinding{pending->target,name});
        } else {
            auto verifier=trust(command.audience,floor_);
            const auto operation=acceptClientDeviceOperation(response.value->document,verifier,command.audience,pending->target);
            snapshot.trustError=operation.error;
            if(operation.accepted()){snapshot.operation=operation.operation;accepted=true;}
        }
        // An authenticated accepted receipt means API acceptance only. Remote
        // peer cleanup is unknown unless the signed operation says completed.
        if(accepted && !storage->remove())snapshot.pendingError=StoreError::StorageFailure;
        else if(accepted)snapshot.pendingError=StoreError::None;
    }
    SignedClientDevicesConfiguration configuration_;profile::IManifestVersionStore& floor_;const profile::IWallClock& wall_;
    ClientDevicesFetch fetch_;ClientDevicesMutate mutate_;std::function<std::chrono::steady_clock::time_point()> steady_;
    std::function<std::string()> uuid_;profile::FileManifestCache cache_;std::map<std::string,State> states_;
};
SignedClientDevicesRuntime::SignedClientDevicesRuntime(SignedClientDevicesConfiguration configuration,
    profile::IManifestVersionStore& floor,const profile::IWallClock& wall,ClientDevicesFetch fetch,ClientDevicesMutate mutate,
    std::function<std::chrono::steady_clock::time_point()> steady,std::function<std::string()> uuid)
    :impl_(std::make_unique<Impl>(std::move(configuration),floor,wall,std::move(fetch),std::move(mutate),std::move(steady),std::move(uuid))){}
SignedClientDevicesRuntime::~SignedClientDevicesRuntime()=default;
ClientDevicesResourceSnapshot SignedClientDevicesRuntime::loadCached(std::string_view actor){return impl_->run({.audience=std::string(actor)},true);}
ClientDevicesResourceSnapshot SignedClientDevicesRuntime::execute(const ClientDeviceCommand& command){return impl_->run(command,false);}
} // namespace devour::app
