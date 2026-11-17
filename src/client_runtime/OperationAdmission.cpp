#include "client_runtime/OperationAdmission.h"
#include "profile/OpenSslCrypto.h"
#include <algorithm>
#include <limits>
#include <string_view>
#include <utility>
#include <type_traits>
namespace devour::client_runtime {
namespace {
template<class Result,class Mutation>
Result underOwner(const RuntimeMutationTicket& ticket,const OperationAdmission::AdmissionAttemptHook& attempt,Mutation&& mutation) {
    if(attempt) attempt();
    Result out{};
    if constexpr(!std::is_same_v<Result,bool>) out.error=RuntimeStateError::AdmissionDenied;
    const bool allowed=ticket.run([&]{out=mutation();}); // A4_OPERATION_OWNER_FENCE
    if(!allowed) {
        if constexpr(std::is_same_v<Result,bool>) return false;
        else return Result{.error=RuntimeStateError::AdmissionDenied};
    }
    return out;
}
bool operationIdValid(const std::string& id) {
    return !id.empty() && id.size()<=256U && std::all_of(id.begin(),id.end(),[](unsigned char c){return c>=0x20U && c!=0x7fU;});
}
bool workflowDigestValid(const std::string& digest) {
    return digest.size()==64U && std::all_of(digest.begin(),digest.end(),[](char c) {
        return (c>='0' && c<='9') || (c>='a' && c<='f');
    });
}
void field(std::string& out,const std::string& value) { out+=std::to_string(value.size()); out+=':'; out+=value; }
void bindingFields(std::string& out,const RuntimeConnectionBinding& b) {
    field(out,b.accountId); field(out,b.profileId); field(out,b.deviceId); field(out,std::to_string(b.manifestVersion));
    field(out,b.route); field(out,b.protocol);
}
std::string requestDigest(const RuntimeOperationRequest& r,RuntimeOperationKind kind) {
    std::string canonical="Devour.RuntimeOperation.v1:";
    field(canonical,std::to_string(static_cast<unsigned>(kind))); bindingFields(canonical,r.binding);
    field(canonical,r.expectedReceipt?"receipt":"none");
    if(r.expectedReceipt) {
        const auto& q=*r.expectedReceipt; field(canonical,q.operationId); bindingFields(canonical,q.binding);
        field(canonical,std::to_string(q.requestGeneration)); field(canonical,std::to_string(q.coreGeneration));
        field(canonical,std::to_string(q.serviceGeneration)); field(canonical,q.principalId); field(canonical,q.machineId);
        field(canonical,q.selectionId); field(canonical,q.sessionId);
    }
    // Preserve the A4 digest for requests without a target. A targeted Cancel
    // has its own canonical suffix and cannot replay against another target.
    if(!r.targetOperationId.empty()) { field(canonical,"target"); field(canonical,r.targetOperationId); }
    const auto hash=profile::sha256(canonical); if(!hash) return {};
    constexpr char hex[]="0123456789abcdef"; std::string out; out.reserve(64U);
    for(const auto c:*hash) { out.push_back(hex[c>>4U]); out.push_back(hex[c&15U]); }
    return out;
}
RuntimeOperationRecord* mutableOperation(RuntimeStateSnapshot& s,const std::string& id) {
    const auto it=std::find_if(s.operations.begin(),s.operations.end(),[&](const auto& r){return r.token.operationId==id;});
    return it==s.operations.end()?nullptr:&*it;
}
RuntimeOperationResult resultFrom(const RuntimeStateLoad& loaded,const std::string& id,bool replayed=false) {
    RuntimeOperationResult out{loaded.error,loaded.state,{},replayed};
    if(const auto* record=findRuntimeOperation(loaded.state,id)) out.operation=*record;
    return out;
}
RuntimeOperationResult failure(RuntimeStateError error,const RuntimeStateSnapshot& state={}) {
    return {error,state,{},false};
}
bool sameIdentity(const RuntimeConnectionBinding& a,const RuntimeConnectionBinding& b) {
    return a.accountId==b.accountId && a.profileId==b.profileId && a.deviceId==b.deviceId &&
        a.route==b.route && a.protocol==b.protocol && b.manifestVersion>=a.manifestVersion;
}
bool exactPromotionReceipt(const RuntimeOperationRecord& record,const RuntimeConnectionReceipt& receipt) {
    if(!record.token.expectedReceipt || record.lastNativeBoundary!="promote_standby" ||
        record.lastNativeSelectionId.empty() || record.lastNativeOutcome==RuntimeNativeOutcome::Failed) return false;
    auto expected=*record.token.expectedReceipt;
    expected.selectionId=record.lastNativeSelectionId;
    return expected==receipt;
}
bool unsettledPromotion(const RuntimeOperationRecord& record) {
    return record.phase==RuntimeOperationPhase::Queued && record.lastNativeBoundary=="promote_standby" &&
        record.lastNativeOutcome==RuntimeNativeOutcome::Succeeded && record.token.expectedReceipt &&
        record.lastNativeSelectionId!=record.token.expectedReceipt->selectionId;
}
}
OperationAdmission::OperationAdmission(std::shared_ptr<RuntimeStateTransaction> transaction,AdmissionAttemptHook attempt)
    : transaction_(std::move(transaction)),admissionAttempt_(std::move(attempt)) {}
RuntimeStateLoad OperationAdmission::snapshot(const RuntimeMutationTicket& ticket) {
    return underOwner<RuntimeStateLoad>(ticket,admissionAttempt_,[&]() -> RuntimeStateLoad {
        const std::lock_guard lock(mutex_);
        auto loaded=transaction_?transaction_->load(ticket):RuntimeStateLoad{};
        if(loaded.loaded()) for(const auto& token:unpublishedOutcomes_) {
            auto* record=mutableOperation(loaded.state,token.operationId);
        if(record && record->token==token && record->phase!=RuntimeOperationPhase::Revoked) {
            record->phase=RuntimeOperationPhase::OutcomeUnknown; record->receipt.reset();
            record->lastNativeOutcome=RuntimeNativeOutcome::OutcomeUnknown;
                record->completedRevision=loaded.state.revision;
            }
        }
        return loaded;
    });
}
void OperationAdmission::latchUnknown(const RuntimeOperationToken& token) {
    if(std::find(unpublishedOutcomes_.begin(),unpublishedOutcomes_.end(),token)==unpublishedOutcomes_.end())
        unpublishedOutcomes_.push_back(token);
    if(unpublishedOutcomes_.size()>RuntimeOperationRetention) unpublishedOutcomes_.erase(unpublishedOutcomes_.begin());
}
bool OperationAdmission::freezeForMaintenance(const RuntimeMutationTicket& ticket)
{
    return underOwner<bool>(ticket,admissionAttempt_,[&]() -> bool {
        const std::lock_guard lock(mutex_);
        maintenanceFrozen_=true;
        // Durable desired state is restore/discovery authority only. Freezing
        // the retiring process cannot mint native authority for its successor.
        liveStarts_.clear(); liveWorkflows_.clear();
        return true;
    });
}
RuntimeOperationResult OperationAdmission::explicitStart(const RuntimeMutationTicket& ticket,const RuntimeOperationRequest& request)
{
    return underOwner<RuntimeOperationResult>(ticket,admissionAttempt_,[&]() -> RuntimeOperationResult {
        return admit(ticket,request,RuntimeOperationKind::Start);
    });
}
RuntimeOperationResult OperationAdmission::revoke(const RuntimeMutationTicket& ticket,const RuntimeOperationRequest& request,RuntimeOperationKind kind) {
    return underOwner<RuntimeOperationResult>(ticket,admissionAttempt_,[&]() -> RuntimeOperationResult {
        const std::lock_guard lock(mutex_);
        if(kind==RuntimeOperationKind::Start || kind<RuntimeOperationKind::Stop || kind>RuntimeOperationKind::Uninstall)
            return failure(RuntimeStateError::InvalidRequest);
        return admit(ticket,request,kind);
    });
}
RuntimeOperationResult OperationAdmission::beginWorkflow(const RuntimeMutationTicket& ticket,
    const std::string& operationId,std::uint64_t expectedRevision,const std::string& parameterDigest64) {
    return underOwner<RuntimeOperationResult>(ticket,admissionAttempt_,[&]() -> RuntimeOperationResult {
        const std::lock_guard lock(mutex_);
        if(!transaction_ || !operationIdValid(operationId) || !workflowDigestValid(parameterDigest64))
            return failure(RuntimeStateError::InvalidRequest);
        const auto before=snapshot(ticket); if(!before.loaded()) return failure(before.error);
        // The exact durable proof precedes CAS so a lost reply can be queried
        // using its original revision, without admitting a second execution.
        if(const auto* existing=findRuntimeOperation(before.state,operationId)) {
            if(existing->token.kind!=RuntimeOperationKind::Workflow || existing->parameterDigest!=parameterDigest64)
                return failure(RuntimeStateError::ParameterMismatch,before.state);
            return resultFrom(before,operationId,true);
        }
        if(runtimeOperationWasUsed(before.state,operationId)) return failure(RuntimeStateError::OutcomeUnknown,before.state);
        if(expectedRevision!=before.state.revision) return failure(RuntimeStateError::StaleRevision,before.state);
        if(maintenanceFrozen_) return failure(RuntimeStateError::InvalidTransition,before.state);
        if(failedRevocation_) return failure(RuntimeStateError::Revoked,before.state);
        const auto committed=transaction_->update(ticket,expectedRevision,[&](auto& state) {
            RuntimeOperationToken token{operationId,RuntimeOperationKind::Workflow,state.revision,state.cancelEpoch,{},{}};
            // The first workflow supplies a disconnected journal anchor only;
            // subsequent workflows leave the current desired intent untouched.
            if(state.desired.revision==0U) state.desired={false,state.revision,operationId,{},{}};
            if(!rememberRuntimeOperation(state,operationId)) return RuntimeStateError::Unavailable;
            RuntimeOperationRecord record{token,parameterDigest64,RuntimeOperationPhase::Queued,{},0U};
            record.admittedParameters=RuntimeOperationParameters{};
            state.operations.push_back(std::move(record));
            retainRuntimeOperations(state);
            return state.operations.size()<=RuntimeOperationRetention?RuntimeStateError::None:RuntimeStateError::LedgerFull;
        });
        if(!committed.loaded()) return resultFrom(committed,operationId);
        const auto fresh=snapshot(ticket); if(!fresh.loaded()) return failure(fresh.error);
        const auto* current=findRuntimeOperation(fresh.state,operationId);
        const auto* admitted=findRuntimeOperation(committed.state,operationId);
        if(maintenanceFrozen_) return failure(RuntimeStateError::InvalidTransition,fresh.state);
        if(failedRevocation_ || !current || !admitted || current->token!=admitted->token ||
            current->phase!=RuntimeOperationPhase::Queued)
            return failure(RuntimeStateError::Revoked,fresh.state);
        liveWorkflows_.push_back(current->token);
        if(liveWorkflows_.size()>RuntimeOperationRetention) liveWorkflows_.erase(liveWorkflows_.begin());
        return resultFrom(fresh,operationId);
    });
}
RuntimeOperationResult OperationAdmission::finishWorkflow(const RuntimeMutationTicket& ticket,
    const RuntimeOperationToken& token,RuntimeOperationPhase outcome) {
    return underOwner<RuntimeOperationResult>(ticket,admissionAttempt_,[&]() -> RuntimeOperationResult {
        const std::lock_guard lock(mutex_);
        if(!transaction_ || token.kind!=RuntimeOperationKind::Workflow ||
            (outcome!=RuntimeOperationPhase::Succeeded && outcome!=RuntimeOperationPhase::Failed &&
                outcome!=RuntimeOperationPhase::OutcomeUnknown)) return failure(RuntimeStateError::InvalidRequest);
        const auto before=snapshot(ticket);
        if(!before.loaded()) {
            if(before.error!=RuntimeStateError::AdmissionDenied) latchUnknown(token);
            return failure(before.error);
        }
        const auto* record=findRuntimeOperation(before.state,token.operationId);
        if(failedRevocation_ || !record || record->token!=token || record->phase==RuntimeOperationPhase::Revoked)
            return failure(RuntimeStateError::Revoked,before.state);
        if(terminalRuntimeOperation(record->phase)) return failure(RuntimeStateError::InvalidTransition,before.state);
        const auto committed=transaction_->update(ticket,before.state.revision,[&](auto& state) {
            auto* current=mutableOperation(state,token.operationId);
            if(failedRevocation_ || !current || current->token!=token || current->phase==RuntimeOperationPhase::Revoked)
                return RuntimeStateError::Revoked;
            if(terminalRuntimeOperation(current->phase)) return RuntimeStateError::InvalidTransition;
            current->phase=outcome; current->completedRevision=state.revision;
            return RuntimeStateError::None;
        });
        if(!committed.loaded() && committed.error!=RuntimeStateError::Revoked &&
            committed.error!=RuntimeStateError::AdmissionDenied && committed.error!=RuntimeStateError::InvalidTransition) {
            latchUnknown(token);
            auto observed=snapshot(ticket); observed.error=committed.error;
            return resultFrom(observed,token.operationId);
        }
        if(committed.loaded()) std::erase(liveWorkflows_,token);
        return resultFrom(committed,token.operationId);
    });
}
RuntimeOperationResult OperationAdmission::admit(const RuntimeMutationTicket& ticket,const RuntimeOperationRequest& request,RuntimeOperationKind kind) {
    const std::lock_guard lock(mutex_);
    if(!transaction_ || !operationIdValid(request.operationId) ||
        (!request.targetOperationId.empty() &&
            (kind!=RuntimeOperationKind::Cancel || !operationIdValid(request.targetOperationId))))
        return failure(RuntimeStateError::InvalidRequest);
    const auto digest=requestDigest(request,kind); if(digest.empty()) return failure(RuntimeStateError::Unavailable);
    const auto before=snapshot(ticket);
    if(!before.loaded()) {
        if(kind!=RuntimeOperationKind::Start && before.error!=RuntimeStateError::AdmissionDenied) {
            failedRevocation_=true; liveStarts_.clear();
        }
        return failure(before.error);
    }
    if(const auto* existing=findRuntimeOperation(before.state,request.operationId)) {
        if(existing->parameterDigest!=digest) return failure(RuntimeStateError::ParameterMismatch,before.state);
        return resultFrom(before,request.operationId,true);
    }
    if(request.expectedRevision!=before.state.revision) return failure(RuntimeStateError::StaleRevision,before.state);
    if(kind==RuntimeOperationKind::Start) {
        if(!validRuntimeBinding(request.binding) || !request.expectedReceipt || !validRuntimeReceipt(*request.expectedReceipt) ||
            request.expectedReceipt->operationId!=request.operationId || request.expectedReceipt->binding!=request.binding)
            return failure(RuntimeStateError::InvalidRequest,before.state);
    } else if(request.binding!=RuntimeConnectionBinding{} || request.expectedReceipt) return failure(RuntimeStateError::InvalidRequest,before.state);
    if(request.workflowOrigin) {
        const auto& origin=*request.workflowOrigin;
        const auto* parent=findRuntimeOperation(before.state,origin.operationId);
        if(kind==RuntimeOperationKind::ExternalOwnerStop || kind==RuntimeOperationKind::AdministratorStop ||
            kind==RuntimeOperationKind::Uninstall) return failure(RuntimeStateError::InvalidRequest,before.state);
        if(failedRevocation_ || origin.kind!=RuntimeOperationKind::Workflow || !parent || parent->token!=origin ||
            parent->phase!=RuntimeOperationPhase::Queued || origin.cancelEpoch!=before.state.cancelEpoch ||
            std::find(liveWorkflows_.begin(),liveWorkflows_.end(),origin)==liveWorkflows_.end())
            return failure(RuntimeStateError::Revoked,before.state);
    }
    if(runtimeOperationWasUsed(before.state,request.operationId)) {
        // Retired IDs still fail closed, but an obsolete targeted Cancel must
        // never revoke the authority of a different, newer connected intent.
        const bool currentTarget=request.targetOperationId.empty() ||
            (before.state.desired.connected && before.state.desired.operationId==request.targetOperationId);
        if(kind!=RuntimeOperationKind::Start && currentTarget) { failedRevocation_=true; liveStarts_.clear(); }
        return failure(RuntimeStateError::OutcomeUnknown,before.state);
    }
    if(maintenanceFrozen_ && (kind==RuntimeOperationKind::Start || kind==RuntimeOperationKind::AccountSwitch))
        return failure(RuntimeStateError::InvalidTransition,before.state);
    if(!request.targetOperationId.empty() &&
        (!before.state.desired.connected || before.state.desired.operationId!=request.targetOperationId))
        return failure(RuntimeStateError::Revoked,before.state);
    // Replay/mismatch/CAS refusals have no effects. A newly admitted revocation
    // fences live callbacks before the commit attempt, including storage failure.
    if(kind!=RuntimeOperationKind::Start) { failedRevocation_=true; liveStarts_.clear(); }
    auto committed=transaction_->update(ticket,request.expectedRevision,[&](auto& state) {
        if(state.cancelEpoch==std::numeric_limits<std::uint64_t>::max()) return RuntimeStateError::Unavailable;
        ++state.cancelEpoch;
        state.revokedThrough=std::max(state.revokedThrough,state.desired.revision);
        for(auto& old:state.operations) {
            // An internal transition belongs to one exact, live parent. Every
            // other queued workflow remains subject to ordinary revocation.
            if(request.workflowOrigin && old.token==*request.workflowOrigin) continue;
            if(!terminalRuntimeOperation(old.phase)) {
                old.phase=old.phase==RuntimeOperationPhase::NativePending?RuntimeOperationPhase::OutcomeUnknown:RuntimeOperationPhase::Revoked;
                old.completedRevision=state.revision; old.receipt.reset();
            }
        }
        RuntimeOperationToken token{request.operationId,kind,state.revision,state.cancelEpoch,
            request.binding,request.expectedReceipt};
        state.desired={kind==RuntimeOperationKind::Start,state.revision,request.operationId,request.binding,request.expectedReceipt};
        if(!rememberRuntimeOperation(state,request.operationId)) return RuntimeStateError::Unavailable;
        RuntimeOperationRecord record{token,digest,RuntimeOperationPhase::Queued,{},0U};
        record.admittedParameters=RuntimeOperationParameters{request.binding,request.expectedReceipt,request.targetOperationId};
        state.operations.push_back(std::move(record));
        retainRuntimeOperations(state);
        return state.operations.size()<=RuntimeOperationRetention?RuntimeStateError::None:RuntimeStateError::LedgerFull;
    });
    auto out=resultFrom(committed,request.operationId);
    if(out.accepted()) {
        liveStarts_.clear(); failedRevocation_=false;
        std::erase_if(liveWorkflows_,[&](const auto& token) {
            return !request.workflowOrigin || token!=*request.workflowOrigin;
        });
        if(kind==RuntimeOperationKind::Start) liveStarts_.push_back(out.operation->token);
    }
    return out;
}
bool OperationAdmission::authorized(const RuntimeStateSnapshot& state,const RuntimeOperationToken& token) const {
    if(token.kind==RuntimeOperationKind::Workflow) return false;
    if(failedRevocation_ || state.desired.operationId!=token.operationId || state.desired.revision!=token.desiredRevision ||
        state.cancelEpoch!=token.cancelEpoch || state.desired.connected!=(token.kind==RuntimeOperationKind::Start)) return false;
    const auto* record=findRuntimeOperation(state,token.operationId);
    if(!record || record->token!=token || record->phase==RuntimeOperationPhase::Revoked ||
        (token.kind==RuntimeOperationKind::Start && record->phase==RuntimeOperationPhase::OutcomeUnknown)) return false;
    if(token.kind==RuntimeOperationKind::Start)
        return !maintenanceFrozen_ && token.desiredRevision>state.revokedThrough &&
            std::find(unpublishedOutcomes_.begin(),unpublishedOutcomes_.end(),token)==unpublishedOutcomes_.end() &&
            std::find(liveStarts_.begin(),liveStarts_.end(),token)!=liveStarts_.end();
    return true;
}
bool OperationAdmission::workflowCurrent(const RuntimeMutationTicket& ticket,const RuntimeOperationToken& token) {
    return underOwner<bool>(ticket,admissionAttempt_,[&]() -> bool {
        const std::lock_guard lock(mutex_);
        if(token.kind!=RuntimeOperationKind::Workflow || maintenanceFrozen_ || failedRevocation_ ||
            std::find(liveWorkflows_.begin(),liveWorkflows_.end(),token)==liveWorkflows_.end())return false;
        const auto loaded=snapshot(ticket);
        const auto* record=loaded.loaded()?findRuntimeOperation(loaded.state,token.operationId):nullptr;
        return record && record->token==token && record->phase==RuntimeOperationPhase::Queued && ticket.run([]{});
    });
}
bool OperationAdmission::canContinue(const RuntimeMutationTicket& ticket,const RuntimeOperationToken& token) {
    return underOwner<bool>(ticket,admissionAttempt_,[&]() -> bool {
        const std::lock_guard lock(mutex_);
        const auto loaded=snapshot(ticket);
        const auto* record=loaded.loaded()?findRuntimeOperation(loaded.state,token.operationId):nullptr;
        return loaded.loaded() && authorized(loaded.state,token) && record && !unsettledPromotion(*record);
    });
}
bool OperationAdmission::runRevokedMutation(const RuntimeMutationTicket& ticket,const RuntimeOperationToken& token,
    const std::function<void()>& mutation) {
    return underOwner<bool>(ticket,admissionAttempt_,[&]() -> bool {
        const std::lock_guard lock(mutex_);
        if(token.kind==RuntimeOperationKind::Workflow) return false;
        if(!mutation || token.kind==RuntimeOperationKind::Start || failedRevocation_ ||
            (maintenanceFrozen_ && token.kind==RuntimeOperationKind::AccountSwitch)) return false;
        bool executed=false;
        const bool admitted=ticket.run([&] {
            const auto before=snapshot(ticket);
            if(!before.loaded() || before.state.desired.connected || before.state.cancelEpoch!=token.cancelEpoch ||
                before.state.desired.operationId!=token.operationId) return;
            const auto* record=findRuntimeOperation(before.state,token.operationId);
            if(!record || record->token!=token) return;
            mutation(); executed=true;
        });
        return admitted && executed;
    });
}
RuntimeOperationResult OperationAdmission::nativeBefore(const RuntimeMutationTicket& ticket,const RuntimeOperationToken& token,
    std::string_view boundary,std::string_view selectionId) {
    return underOwner<RuntimeOperationResult>(ticket,admissionAttempt_,[&]() -> RuntimeOperationResult {
        const std::lock_guard lock(mutex_);
        if(boundary.empty() || boundary.size()>64U || selectionId.size()>256U ||
            !std::all_of(boundary.begin(),boundary.end(),[](unsigned char c){return c>=0x20U && c!=0x7fU;}) ||
            !std::all_of(selectionId.begin(),selectionId.end(),[](unsigned char c){return c>=0x20U && c!=0x7fU;}))
            return failure(RuntimeStateError::InvalidRequest);
        const auto before=snapshot(ticket); if(!before.loaded()) return failure(before.error);
        const auto* record=findRuntimeOperation(before.state,token.operationId);
        if(!authorized(before.state,token) || !record) return failure(RuntimeStateError::Revoked,before.state);
        if(unsettledPromotion(*record)) return failure(RuntimeStateError::OutcomeUnknown,before.state);
        if(record->phase!=RuntimeOperationPhase::Queued && record->phase!=RuntimeOperationPhase::Succeeded &&
            !(token.kind!=RuntimeOperationKind::Start && (record->phase==RuntimeOperationPhase::Failed ||
                record->phase==RuntimeOperationPhase::OutcomeUnknown)))
            return failure(RuntimeStateError::InvalidTransition,before.state);
        auto committed=transaction_->update(ticket,before.state.revision,[&](auto& state) {
            if(!authorized(state,token)) return RuntimeStateError::Revoked;
            auto* current=mutableOperation(state,token.operationId);
            if(current->nativeSequence==std::numeric_limits<std::uint64_t>::max()) return RuntimeStateError::InvalidTransition;
            current->phase=RuntimeOperationPhase::NativePending; current->completedRevision=0U; current->receipt.reset();
            current->lastNativeBoundary=std::string(boundary); current->lastNativeOutcome=RuntimeNativeOutcome::OutcomeUnknown;
            current->lastNativeSelectionId=selectionId.empty() && token.expectedReceipt?
                token.expectedReceipt->selectionId:std::string(selectionId);
            ++current->nativeSequence;
            return RuntimeStateError::None;
        });
        auto out=resultFrom(committed,token.operationId);
        if(out.accepted()) {
            std::erase(unpublishedOutcomes_,token);
            bool reached=false;
            if(!ticket.run([&]{transaction_->boundary(RuntimeCrashBoundary::BeforeNative); reached=true;}) || !reached)
                return failure(RuntimeStateError::AdmissionDenied);
            const auto fresh=snapshot(ticket);
            if(!fresh.loaded()) return failure(fresh.error);
            const auto* pending=findRuntimeOperation(fresh.state,token.operationId);
            if(!authorized(fresh.state,token) || !pending || pending->phase!=RuntimeOperationPhase::NativePending ||
                pending->nativeSequence!=out.operation->nativeSequence)
                return failure(RuntimeStateError::Revoked,fresh.state);
            return resultFrom(fresh,token.operationId);
        }
        return out;
    });
}
RuntimeOperationResult OperationAdmission::nativeAfter(const RuntimeMutationTicket& ticket,const RuntimeOperationToken& token,
    const std::optional<RuntimeConnectionReceipt>& receipt,RuntimeOperationPhase outcome,
    std::uint64_t expectedNativeSequence,std::optional<RuntimeNativeOutcome> nativeOutcome) {
    return underOwner<RuntimeOperationResult>(ticket,admissionAttempt_,[&]() -> RuntimeOperationResult {
        const std::lock_guard lock(mutex_);
        const auto before=snapshot(ticket);
        if(!before.loaded()) {
            if(before.error!=RuntimeStateError::AdmissionDenied) latchUnknown(token);
            return failure(before.error);
        }
        if(expectedNativeSequence==0U || (outcome!=RuntimeOperationPhase::Succeeded && outcome!=RuntimeOperationPhase::Failed &&
            outcome!=RuntimeOperationPhase::OutcomeUnknown && outcome!=RuntimeOperationPhase::Queued))
            return failure(RuntimeStateError::InvalidRequest,before.state);
        const auto native=nativeOutcome.value_or(outcome==RuntimeOperationPhase::Succeeded || outcome==RuntimeOperationPhase::Queued?
            RuntimeNativeOutcome::Succeeded:outcome==RuntimeOperationPhase::Failed?RuntimeNativeOutcome::Failed:RuntimeNativeOutcome::OutcomeUnknown);
        if(native<RuntimeNativeOutcome::Succeeded || native>RuntimeNativeOutcome::OutcomeUnknown ||
            (native==RuntimeNativeOutcome::Failed && outcome==RuntimeOperationPhase::Succeeded))
            return failure(RuntimeStateError::InvalidRequest,before.state);
        bool reached=false;
        if(!ticket.run([&]{transaction_->boundary(RuntimeCrashBoundary::AfterNative); reached=true;}) || !reached) {
            return failure(RuntimeStateError::AdmissionDenied);
        }
        auto committed=transaction_->update(ticket,before.state.revision,[&](auto& state) {
            auto* record=mutableOperation(state,token.operationId);
            if(!record) return RuntimeStateError::InvalidRequest;
            const bool current=authorized(state,token) && record->phase==RuntimeOperationPhase::NativePending &&
                record->nativeSequence==expectedNativeSequence;
            // A4_INTENT_FENCE_BEGIN
        if (!current) return RuntimeStateError::Revoked;
        // A4_INTENT_FENCE_END
            (void)current;
            auto finalPhase=outcome;
            if(native==RuntimeNativeOutcome::OutcomeUnknown) finalPhase=RuntimeOperationPhase::OutcomeUnknown;
            if(outcome==RuntimeOperationPhase::Succeeded && token.kind==RuntimeOperationKind::Start &&
                (!receipt || !token.expectedReceipt || *receipt!=*token.expectedReceipt || !validRuntimeReceipt(*receipt)))
                finalPhase=RuntimeOperationPhase::OutcomeUnknown;
            record->phase=finalPhase;
            record->lastNativeOutcome=native;
            record->completedRevision=terminalRuntimeOperation(finalPhase)?state.revision:0U;
            record->receipt=finalPhase==RuntimeOperationPhase::Succeeded && token.kind==RuntimeOperationKind::Start?receipt:std::nullopt;
            return RuntimeStateError::None;
        });
        if(!committed.loaded() && committed.error!=RuntimeStateError::Revoked && committed.error!=RuntimeStateError::InvalidRequest &&
            committed.error!=RuntimeStateError::AdmissionDenied) {
            latchUnknown(token);
            auto observed=snapshot(ticket); observed.error=committed.error;
            return resultFrom(observed,token.operationId);
        }
        if(committed.loaded()) std::erase(unpublishedOutcomes_,token);
        return resultFrom(committed,token.operationId);
    });
}
RuntimeOperationResult OperationAdmission::replaceBinding(const RuntimeMutationTicket& ticket,const RuntimeOperationToken& token,
    const RuntimeConnectionBinding& binding,const RuntimeConnectionReceipt& receipt) {
    return underOwner<RuntimeOperationResult>(ticket,admissionAttempt_,[&]() -> RuntimeOperationResult {
        const std::lock_guard lock(mutex_);
        const auto before=snapshot(ticket); if(!before.loaded()) return failure(before.error);
        const auto* record=findRuntimeOperation(before.state,token.operationId);
        if(token.kind!=RuntimeOperationKind::Start || !authorized(before.state,token) || !record)
            return failure(RuntimeStateError::Revoked,before.state);
        if(record->phase==RuntimeOperationPhase::NativePending) return failure(RuntimeStateError::InvalidTransition,before.state);
        if(!validRuntimeBinding(binding) || !sameIdentity(token.binding,binding) || !validRuntimeReceipt(receipt) ||
            receipt.operationId!=token.operationId || receipt.binding!=binding || !token.expectedReceipt ||
            receipt.principalId!=token.expectedReceipt->principalId || receipt.machineId!=token.expectedReceipt->machineId ||
            receipt.sessionId!=token.expectedReceipt->sessionId || receipt.serviceGeneration!=token.expectedReceipt->serviceGeneration ||
            receipt.requestGeneration<token.expectedReceipt->requestGeneration || receipt.coreGeneration<token.expectedReceipt->coreGeneration)
            return failure(RuntimeStateError::ReceiptMismatch,before.state);
        auto committed=transaction_->update(ticket,before.state.revision,[&](auto& state) {
            if(!authorized(state,token)) return RuntimeStateError::Revoked;
            auto* current=mutableOperation(state,token.operationId);
            current->token.desiredRevision=state.revision; current->token.binding=binding; current->token.expectedReceipt=receipt;
            current->phase=RuntimeOperationPhase::Queued; current->completedRevision=0U; current->receipt.reset();
            state.desired={true,state.revision,token.operationId,binding,receipt};
            return RuntimeStateError::None;
        });
        auto out=resultFrom(committed,token.operationId);
        if(out.accepted()) { liveStarts_.clear(); liveStarts_.push_back(out.operation->token); }
        return out;
    });
}
RuntimeStateLoad OperationAdmission::recover(const RuntimeMutationTicket& ticket) {
    return underOwner<RuntimeStateLoad>(ticket,admissionAttempt_,[&]() -> RuntimeStateLoad {
        const std::lock_guard lock(mutex_);
        const auto before=transaction_?transaction_->load(ticket):RuntimeStateLoad{}; if(!before.loaded()) return before;
        liveStarts_.clear(); liveWorkflows_.clear();
        const auto unknown=[&](const auto& record) {
            return record.phase!=RuntimeOperationPhase::Revoked &&
                std::find(unpublishedOutcomes_.begin(),unpublishedOutcomes_.end(),record.token)!=unpublishedOutcomes_.end();
        };
        const bool pending=std::any_of(before.state.operations.begin(),before.state.operations.end(),[&](const auto& record){
            return !terminalRuntimeOperation(record.phase) || unknown(record);
        });
        if(!pending) return before;
        auto committed=transaction_->update(ticket,before.state.revision,[&](auto& state) {
            for(auto& record:state.operations) if(!terminalRuntimeOperation(record.phase) || unknown(record)) {
                record.phase=RuntimeOperationPhase::OutcomeUnknown; record.completedRevision=state.revision; record.receipt.reset();
            }
            return RuntimeStateError::None;
        });
        if(committed.loaded()) unpublishedOutcomes_.clear();
        return committed;
    });
}
RuntimeOperationResult OperationAdmission::settlePromotion(const RuntimeMutationTicket& ticket,const RuntimeOperationToken& token,
    const RuntimeConnectionReceipt& receipt,std::uint64_t expectedNativeSequence) {
    return underOwner<RuntimeOperationResult>(ticket,admissionAttempt_,[&]() -> RuntimeOperationResult {
        const std::lock_guard lock(mutex_);
        const auto before=snapshot(ticket);
        if(!before.loaded()) {
            if(before.error!=RuntimeStateError::AdmissionDenied) latchUnknown(token);
            return failure(before.error);
        }
        const auto* record=findRuntimeOperation(before.state,token.operationId);
        if(!record || token.kind!=RuntimeOperationKind::Start || !authorized(before.state,token))
            return failure(RuntimeStateError::Revoked,before.state);
        if(expectedNativeSequence==0U || record->nativeSequence!=expectedNativeSequence ||
            record->phase!=RuntimeOperationPhase::Queued || record->lastNativeOutcome!=RuntimeNativeOutcome::Succeeded ||
            !validRuntimeReceipt(receipt) || !exactPromotionReceipt(*record,receipt))
            return failure(RuntimeStateError::ReceiptMismatch,before.state);
        auto committed=transaction_->update(ticket,before.state.revision,[&](auto& state) {
            if(!authorized(state,token)) return RuntimeStateError::Revoked;
            auto* current=mutableOperation(state,token.operationId);
            if(current->nativeSequence!=expectedNativeSequence) return RuntimeStateError::Revoked;
            current->token.desiredRevision=state.revision; current->token.expectedReceipt=receipt;
            current->phase=RuntimeOperationPhase::Succeeded; current->receipt=receipt; current->completedRevision=state.revision;
            state.desired.revision=state.revision; state.desired.expectedReceipt=receipt;
            return RuntimeStateError::None;
        });
        auto out=resultFrom(committed,token.operationId);
        if(out.accepted()) {liveStarts_.clear(); liveStarts_.push_back(out.operation->token);}
        else if(committed.error!=RuntimeStateError::Revoked && committed.error!=RuntimeStateError::InvalidRequest &&
            committed.error!=RuntimeStateError::AdmissionDenied) {
            latchUnknown(token);
            if(before.state.revision!=std::numeric_limits<std::uint64_t>::max()) {
                auto successor=token; successor.desiredRevision=before.state.revision+1U; successor.expectedReceipt=receipt;
                latchUnknown(successor);
            }
            auto observed=snapshot(ticket); observed.error=committed.error;
            return resultFrom(observed,token.operationId);
        }
        return out;
    });
}
RuntimeOperationResult OperationAdmission::recoverExact(const RuntimeMutationTicket& ticket,const RuntimeConnectionReceipt& receipt) {
    return underOwner<RuntimeOperationResult>(ticket,admissionAttempt_,[&]() -> RuntimeOperationResult {
        const std::lock_guard lock(mutex_);
        const auto before=snapshot(ticket); if(!before.loaded()) return failure(before.error);
        const auto* record=findRuntimeOperation(before.state,receipt.operationId);
        const bool original=record && record->token.expectedReceipt && *record->token.expectedReceipt==receipt;
        const bool promoted=record && record->phase==RuntimeOperationPhase::OutcomeUnknown && exactPromotionReceipt(*record,receipt);
        if(failedRevocation_ || !validRuntimeReceipt(receipt) || !before.state.desired.connected || !record ||
            before.state.desired.operationId!=receipt.operationId || !before.state.desired.expectedReceipt ||
            before.state.desired.expectedReceipt!=record->token.expectedReceipt || (!original && !promoted) ||
            record->token.desiredRevision<=before.state.revokedThrough || record->token.cancelEpoch!=before.state.cancelEpoch)
            return failure(RuntimeStateError::ReceiptMismatch,before.state);
        if(record->phase==RuntimeOperationPhase::Succeeded && record->receipt==receipt) {
            std::erase_if(liveStarts_,[&](const auto& token){return token.operationId==receipt.operationId;});
            std::erase_if(unpublishedOutcomes_,[&](const auto& token){return token.operationId==receipt.operationId;});
            return resultFrom(before,receipt.operationId,true);
        }
        if(record->phase!=RuntimeOperationPhase::OutcomeUnknown) return failure(RuntimeStateError::InvalidTransition,before.state);
        auto committed=transaction_->update(ticket,before.state.revision,[&](auto& state) {
            auto* current=mutableOperation(state,receipt.operationId);
            current->phase=RuntimeOperationPhase::Succeeded; current->receipt=receipt; current->completedRevision=state.revision;
            if(promoted) {
                current->token.desiredRevision=state.revision; current->token.expectedReceipt=receipt;
                state.desired.revision=state.revision; state.desired.expectedReceipt=receipt;
            }
            return RuntimeStateError::None;
        });
        // Exact discovery can publish proof, never fresh native Start authority.
        if(committed.loaded()) {
            std::erase_if(liveStarts_,[&](const auto& token){return token.operationId==receipt.operationId;});
            std::erase_if(unpublishedOutcomes_,[&](const auto& token){return token.operationId==receipt.operationId;});
        }
        return resultFrom(committed,receipt.operationId);
    });
}
}
