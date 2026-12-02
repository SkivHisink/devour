#include "client_runtime/ClientOrchestrator.h"
#include "app/ResponsiveTunnelAgent.h"
#include "agent/ProtocolDescriptor.h"

#include <QUuid>
#include <algorithm>
#include <limits>
#include <stdexcept>

namespace devour::app {
using namespace client_runtime;

RuntimeOperationResult ClientOrchestrator::runtimeBeginWorkflow(const RuntimeMutationTicket& ticket,const std::string& id,std::uint64_t revision,const std::string& digest)
{
    if(QThread::currentThread()!=thread() || !runtimeIntent_ || !runtimeTickets_) return {.error=RuntimeStateError::AdmissionDenied};
    return runtimeIntent_->beginWorkflow(ticket,id,revision,digest);
}
RuntimeOperationResult ClientOrchestrator::runtimeFinishWorkflow(const RuntimeMutationTicket& ticket,const RuntimeOperationToken& token,RuntimeOperationPhase phase)
{
    if(QThread::currentThread()!=thread() || !runtimeIntent_ || !runtimeTickets_) return {.error=RuntimeStateError::AdmissionDenied};
    return runtimeIntent_->finishWorkflow(ticket,token,phase);
}
bool ClientOrchestrator::runtimeWorkflowEffectCurrent(const RuntimeMutationTicket& ticket) const
{
    if(QThread::currentThread()!=thread() || !runtimeIntent_ || !runtimeWorkflowOrigin_ ||
        runtimeWorkflowOrigin_->kind!=RuntimeOperationKind::Workflow || !runtimeWorkflowTicket_ ||
        !runtimeWorkflowTicket_->run([]{}) || !ticket.run([]{}))return false;
    return runtimeIntent_->workflowCurrent(ticket,*runtimeWorkflowOrigin_);
}
bool ClientOrchestrator::removeClientAccount(const QString& id)
{ return clientCanSwitchAccount() && clientLifecycle_->removeAccount(id); }

void ClientOrchestrator::configureRuntimeIntent(std::shared_ptr<OperationAdmission> admission,
    RuntimeTicketSource tickets, RuntimeReceiptSource receipts)
{
    if (QThread::currentThread()!=thread() || runtimeIntent_ || lifecycleBootstrapFinished_ || connectionRequested_ || !admission || !tickets ||
        !tickets().run([] {})) throw std::logic_error("runtime_intent_admission_required");
    runtimeIntent_=std::move(admission);
    runtimeTickets_=std::move(tickets);
    runtimeReceipts_=std::move(receipts);
    // Restore metadata/unknown outcomes, never a live native Start token.
    const auto recovered=runtimeIntent_->recover(runtimeTickets_());
    if (recovered.loaded()) rememberRuntimeOperationHistory(recovered.state);
    rebuildCore();
    clientLifecycle_->setAccountMutationAdmission([this] {
        if (!revokeRuntimeIntent(RuntimeOperationKind::AccountSwitch) || !runtimeIntentToken_)
            return ClientLifecycleController::AccountMutationAdmission{[](const auto&) { return false; }};
        const auto admission=runtimeIntent_;
        const auto ticket=runtimeIntentTicket_;
        const auto token=*runtimeIntentToken_;
        return ClientLifecycleController::AccountMutationAdmission{
            [admission,ticket,token](const std::function<void()>& mutation) {
                return admission->runRevokedMutation(ticket,token,mutation);
            }};
    });
}

std::optional<RuntimeConnectionBinding> ClientOrchestrator::runtimeConnectionBinding() const
{
    if(QThread::currentThread()!=thread())return {};
    if(poolSourceActive_) {
        if(!configuredProfile_ || selectedPoolServerId_.isEmpty() || candidates_.empty())return {};
        return RuntimeConnectionBinding{"pool:"+selectedPoolServerId_.toStdString(),configuredProfile_->profileId,
            configuredProfile_->deviceId,configuredProfile_->manifestVersion,candidates_.front().id,candidates_.front().protocol};
    }
    const auto& profile=clientLifecycle_->connectionProfile();
    if(!profile)return {};
    const auto account=clientLifecycle_->subscriptionAccountScope();
    return RuntimeConnectionBinding{account.empty()?"default":account,profile->profileId,profile->deviceId,profile->manifestVersion,"auto","auto"};
}
bool ClientOrchestrator::runtimeBindingMatches(const RuntimeConnectionBinding& binding) const
{
    if(poolSourceActive_) {
        const auto expected=runtimeConnectionBinding();
        return expected && binding.accountId==expected->accountId && binding.profileId==expected->profileId &&
            binding.deviceId==expected->deviceId && binding.manifestVersion==expected->manifestVersion &&
            std::ranges::any_of(candidates_,[&](const auto& candidate) {
                return (binding.route=="auto" || candidate.id==binding.route) && (binding.protocol=="auto" || candidate.protocol==binding.protocol);
            });
    }
    const auto& profile=clientLifecycle_->connectionProfile();
    const auto account=clientLifecycle_->subscriptionAccountScope();
    if (!profile || binding.accountId!=(account.empty()?"default":account) ||
        binding.profileId!=profile->profileId || binding.deviceId!=profile->deviceId ||
        binding.manifestVersion!=profile->manifestVersion) return false;
    return std::ranges::any_of(clientLifecycle_->connectionCandidates(),[&](const auto& candidate) {
        return (binding.route=="auto" || candidate.id==binding.route) &&
            (binding.protocol=="auto" || candidate.protocol==binding.protocol);
    });
}

RuntimeOperationResult ClientOrchestrator::runtimeQuery(const std::string& id)
{
    if (QThread::currentThread()!=thread()) return {.error=RuntimeStateError::AdmissionDenied};
    if (!runtimeIntent_ || !runtimeTickets_) return {};
    auto loaded=runtimeIntent_->snapshot(runtimeTickets_());
    if (!loaded.loaded()) return {.error=loaded.error};
    rememberRuntimeOperationHistory(loaded.state);
    loaded.state=runtimeKnownOperationHistory_;
    for (auto& operation:loaded.state.operations) {
        if (operation.token.kind!=RuntimeOperationKind::Stop ||
            std::ranges::find(runtimeUnknownOwnerStopIds_,operation.token.operationId)==runtimeUnknownOwnerStopIds_.end()) continue;
        operation.phase=RuntimeOperationPhase::OutcomeUnknown;
        operation.receipt.reset();
        operation.lastNativeOutcome=RuntimeNativeOutcome::OutcomeUnknown;
        operation.completedRevision=loaded.state.revision;
    }
    const auto* operation=findRuntimeOperation(loaded.state,id);
    RuntimeOperationResult result{.error=operation?RuntimeStateError::None:RuntimeStateError::NotFound,
        .state=std::move(loaded.state)};
    // Find again after moving the owning snapshot.
    if (const auto* record=findRuntimeOperation(result.state,id)) result.operation=*record;
    return result;
}

RuntimeOperationResult ClientOrchestrator::runtimeStart(const RuntimeOperationRequest& request, std::optional<RuntimeMutationTicket> capturedTicket)
{
    if (QThread::currentThread()!=thread()) return {.error=RuntimeStateError::AdmissionDenied};
    if (!runtimeIntent_ || !runtimeTickets_) return {};
    const auto ticket=capturedTicket ? *capturedTicket : runtimeWorkflowTicket_ ? *runtimeWorkflowTicket_ : runtimeTickets_();
    if (!ticket.run([] {})) return {.error=RuntimeStateError::AdmissionDenied};
    // Same-ID replay still returns the retained result after selection changes.
    const auto prior=runtimeQuery(request.operationId);
    if (prior.accepted()) return runtimeIntent_->explicitStart(ticket,request);
    if (runtimeOperationWasUsed(runtimeUnknownOwnerStopHistory_,request.operationId))
        return {.error=RuntimeStateError::OutcomeUnknown};
    if (!runtimeBindingMatches(request.binding) || !request.expectedReceipt ||
        request.expectedReceipt->requestGeneration!=runtimeNextRequestGeneration() ||
        request.expectedReceipt->coreGeneration!=diagnosticsCoreEpoch_ ||
        (request.binding.route!="auto" && request.expectedReceipt->selectionId!=request.binding.route) ||
        std::ranges::none_of(poolSourceActive_?candidates_:clientLifecycle_->connectionCandidates(),[&](const auto& candidate) {
            return candidate.id==request.expectedReceipt->selectionId &&
                (request.binding.protocol=="auto" || candidate.protocol==request.binding.protocol);
        }))
        return {.error=RuntimeStateError::InvalidRequest};
    auto result=runtimeIntent_->explicitStart(ticket,request);
    if (!result.accepted() || result.replayed) return result;
    rememberRuntimeOperationHistory(result.state);
    runtimeOwnerStopCleanupTicket_.reset();
    runtimeIntentTicket_=ticket;
    runtimeIntentToken_=result.operation->token;
    runtimeStartSelectionPending_=true;
    runtimeAdoptionReceipt_.reset();
    (void)runRuntimeConnectionWork([&] { startConnection(true); });
    (void)applyQueuedStop();
    return runtimeQuery(request.operationId);
}

std::uint64_t ClientOrchestrator::runtimeNextRequestGeneration() const noexcept
{
    const std::uint64_t increments=canDisconnect()?2U:1U;
    return requestGeneration_>std::numeric_limits<std::uint64_t>::max()-increments?0U:requestGeneration_+increments;
}

RuntimeOperationResult ClientOrchestrator::runtimeEmergencyStop(const std::string& operationId,std::optional<RuntimeMutationTicket> capturedTicket)
{
    if (QThread::currentThread()!=thread() || !runtimeIntent_ || !runtimeTickets_)
        return {.error=RuntimeStateError::AdmissionDenied};
    RuntimeOperationResult result{.error=RuntimeStateError::AdmissionDenied};
    // This is an explicit owner safety action, never an automatic cleanup or
    // a stale caller request. Capture authority once under the current lease.
    // Normal runtimeStop and targeted Cancel keep their original CAS checks.
    const auto ticket=capturedTicket ? *capturedTicket : runtimeTickets_();
    const bool admitted=ticket.run([&] {
        const auto observed=runtimeQuery(operationId);
        if (!runtimeOperationHistoryAvailable_) { result=observed;return; }
        // A read failure may use only this owner's already observed history.
        // runtimeStop still owns replay/mismatch/unknown-ID fencing and cannot
        // turn local release into a successful durable write.
        // Storage observation may synchronously revoke A3. Recheck this exact
        // captured ticket before Stop can consult its ticket source again.
        if (!ticket.run([&] {
            result=runtimeStop({.operationId=operationId,
                .expectedRevision=runtimeKnownOperationHistory_.revision},RuntimeOperationKind::Stop,ticket);
        })) result={.error=RuntimeStateError::AdmissionDenied};
    });
    return admitted?result:RuntimeOperationResult{.error=RuntimeStateError::AdmissionDenied};
}

RuntimeOperationResult ClientOrchestrator::runtimeStop(const RuntimeOperationRequest& request,
    const RuntimeOperationKind reason,std::optional<RuntimeMutationTicket> capturedTicket)
{
    if (QThread::currentThread()!=thread()) return {.error=RuntimeStateError::AdmissionDenied};
    if (!runtimeIntent_ || !runtimeTickets_) return {};
    const auto ticket=capturedTicket ? *capturedTicket : runtimeWorkflowTicket_ ? *runtimeWorkflowTicket_ : runtimeTickets_();
    if (!ticket.run([] {})) return {.error=RuntimeStateError::AdmissionDenied};
    const auto observed=runtimeQuery(request.operationId);
    if (std::ranges::find(runtimeUnknownOwnerStopIds_,request.operationId)!=runtimeUnknownOwnerStopIds_.end() ||
        ((observed.error==RuntimeStateError::NotFound ||
            (observed.error!=RuntimeStateError::None && !findRuntimeOperation(runtimeKnownOperationHistory_,request.operationId))) &&
            runtimeOperationWasUsed(runtimeUnknownOwnerStopHistory_,request.operationId))) {
        auto unknown=observed;
        unknown.error=RuntimeStateError::OutcomeUnknown;
        return unknown;
    }
    if (observed.error!=RuntimeStateError::None && observed.error!=RuntimeStateError::NotFound &&
        runtimeOperationHistoryAvailable_) {
        // A known replay or an already stale CAS cannot acquire fresh Stop
        // effects merely because the store now hides its retained operation.
        // Avoid even revoking the newer process-local Start authority here.
        if (runtimeOperationWasUsed(runtimeKnownOperationHistory_,request.operationId)) return observed;
        if (request.expectedRevision!=runtimeKnownOperationHistory_.revision)
            return {.error=RuntimeStateError::StaleRevision};
    }
    auto result=runtimeIntent_->revoke(ticket,request,reason);
    if (!result.accepted()) {
        if (!installRuntimeOwnerStopCleanup(ticket,request,reason,result.error)) return result;
        if(runtimeStopCallback_)runtimeStopCallback_();
        runtimeStopDispatch_=true;
        struct Reset { bool& flag; ~Reset() { flag=false; } } reset{runtimeStopDispatch_};
        (void)runRuntimeConnectionWork([&] { stop(); });
        // A proved local release cannot turn a failed durable revoke into a
        // committed operation, or claim that a later owner restored Stop.
        return result;
    }
    if (result.replayed) return result;
    if(runtimeStopCallback_)runtimeStopCallback_();
    rememberRuntimeOperationHistory(result.state);
    runtimeOwnerStopCleanupTicket_.reset();
    runtimeIntentTicket_=ticket;
    runtimeIntentToken_=result.operation->token;
    runtimeAdoptionReceipt_.reset();
    runtimeStopDispatch_=true;
    struct Reset { bool& flag; ~Reset() { flag=false; } } reset{runtimeStopDispatch_};
    (void)runRuntimeConnectionWork([&] { stop(); });
    checkpointRuntimeIntent();
    auto settled=runtimeQuery(request.operationId);
    if (runtimeOwnerStopCleanupTicket_ && runtimeOwnerStopCleanupOperationId_==request.operationId)
        settled.error=runtimeOwnerStopCleanupError_;
    return settled;
}

bool ClientOrchestrator::revokeRuntimeIntent(const RuntimeOperationKind reason)
{
    if (!runtimeIntent_ || !runtimeTickets_) return false;
    const auto ticket=runtimeWorkflowTicket_ ? *runtimeWorkflowTicket_ : runtimeTickets_();
    const auto current=runtimeIntent_->snapshot(ticket);
    if (current.loaded()) rememberRuntimeOperationHistory(current.state);
    if (current.loaded() && !current.state.desired.connected &&
        (reason==RuntimeOperationKind::ExternalOwnerStop || reason==RuntimeOperationKind::AdministratorStop))
        return true;
    RuntimeOperationRequest request{.operationId="runtime-revoke:"+
        QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString(),
        .expectedRevision=current.loaded()?current.state.revision:runtimeKnownOperationHistory_.revision};
    if(reason==RuntimeOperationKind::AccountSwitch || reason==RuntimeOperationKind::Stop || reason==RuntimeOperationKind::Cancel)
        request.workflowOrigin=runtimeWorkflowOrigin_;
    const auto result=runtimeIntent_->revoke(ticket,request,reason);
    runtimeAdoptionReceipt_.reset();
    runtimeIntentToken_.reset();
    if (!result.accepted()) {
        (void)installRuntimeOwnerStopCleanup(ticket,request,reason,result.error);
        return false;
    }
    if(!runtimeWorkflowOrigin_ && reason!=RuntimeOperationKind::AccountSwitch && runtimeStopCallback_)runtimeStopCallback_();
    rememberRuntimeOperationHistory(result.state);
    runtimeOwnerStopCleanupTicket_.reset();
    runtimeIntentTicket_=ticket;
    runtimeIntentToken_=result.operation->token;
    return true;
}

void ClientOrchestrator::rememberRuntimeOperationHistory(const RuntimeStateSnapshot& observed)
{
    auto combined=runtimeOperationHistoryAvailable_ && runtimeKnownOperationHistory_.revision>observed.revision?
        runtimeKnownOperationHistory_:observed;
    for (std::size_t index=0U;index<combined.usedOperationIds.size();++index)
        combined.usedOperationIds[index]|=runtimeKnownOperationHistory_.usedOperationIds[index]|observed.usedOperationIds[index];
    runtimeKnownOperationHistory_=std::move(combined);
    runtimeOperationHistoryAvailable_=true;
    // A successful owner observation proves which exact rows remain. Retired
    // or absent failed IDs keep their bounded Bloom fence, never an overlay on
    // another retained record that happens to collide with those bits.
    std::erase_if(runtimeUnknownOwnerStopIds_,[&](const auto& id) {
        return findRuntimeOperation(runtimeKnownOperationHistory_,id)==nullptr;
    });
}

bool ClientOrchestrator::installRuntimeOwnerStopCleanup(const RuntimeMutationTicket& ticket,
    const RuntimeOperationRequest& request,const RuntimeOperationKind reason,const RuntimeStateError error)
{
    const bool storageRefused=error==RuntimeStateError::Unavailable || error==RuntimeStateError::Corrupt ||
        error==RuntimeStateError::OutcomeUnknown;
    const bool validId=!request.operationId.empty() && request.operationId.size()<=256U &&
        std::ranges::all_of(request.operationId,[](const unsigned char value) { return value>=0x20U && value!=0x7fU; });
    if (reason!=RuntimeOperationKind::Stop || !storageRefused || !validId ||
        request.binding!=RuntimeConnectionBinding{} || request.expectedReceipt || !request.targetOperationId.empty() ||
        !runtimeOperationHistoryAvailable_ || request.expectedRevision!=runtimeKnownOperationHistory_.revision ||
        runtimeOperationWasUsed(runtimeKnownOperationHistory_,request.operationId) ||
        runtimeOwnerStopCleanupEpoch_==std::numeric_limits<std::uint64_t>::max()) return false;
    return activateRuntimeOwnerStopCleanup(ticket,request.operationId,error);
}

bool ClientOrchestrator::activateRuntimeOwnerStopCleanup(const RuntimeMutationTicket& ticket,
    const std::string& operationId,const RuntimeStateError error)
{
    const bool remembered=std::ranges::find(runtimeUnknownOwnerStopIds_,operationId)!=runtimeUnknownOwnerStopIds_.end();
    if ((!remembered && runtimeUnknownOwnerStopIds_.size()>=RuntimeOperationRetention+1U) ||
        runtimeOwnerStopCleanupEpoch_==std::numeric_limits<std::uint64_t>::max()) return false;
    bool installed=false;
    const bool owned=ticket.run([&] {
        if (!rememberRuntimeOperation(runtimeKnownOperationHistory_,operationId) ||
            !rememberRuntimeOperation(runtimeUnknownOwnerStopHistory_,operationId)) return;
        if (!remembered) runtimeUnknownOwnerStopIds_.push_back(operationId);
        runtimeOwnerStopCleanupTicket_=ticket;
        ++runtimeOwnerStopCleanupEpoch_;
        runtimeOwnerStopCleanupOperationId_=operationId;
        runtimeOwnerStopCleanupError_=error;
        runtimeIntentToken_.reset();
        runtimeAdoptionReceipt_.reset();
        runtimeStartSelectionPending_=false;
        installed=true;
    });
    return owned && installed;
}

bool ClientOrchestrator::installAdmittedRuntimeOwnerStopCleanup(const RuntimeStateError error)
{
    if ((error!=RuntimeStateError::Unavailable && error!=RuntimeStateError::Corrupt &&
            error!=RuntimeStateError::OutcomeUnknown) || !runtimeIntentToken_ ||
        runtimeIntentToken_->kind!=RuntimeOperationKind::Stop || !runtimeOperationHistoryAvailable_ ||
        runtimeKnownOperationHistory_.desired.connected ||
        runtimeKnownOperationHistory_.desired.operationId!=runtimeIntentToken_->operationId) return false;
    const auto* retained=findRuntimeOperation(runtimeKnownOperationHistory_,runtimeIntentToken_->operationId);
    if (!retained || retained->token!=*runtimeIntentToken_) return false;
    return activateRuntimeOwnerStopCleanup(runtimeIntentTicket_,runtimeIntentToken_->operationId,error);
}

bool ClientOrchestrator::runtimeOwnerStopCleanupCurrent(const std::uint64_t epoch) const
{
    return runtimeOwnerStopCleanupTicket_ && runtimeOwnerStopCleanupEpoch_==epoch &&
        runtimeOwnerStopCleanupTicket_->run([] {});
}

RuntimeOperationResult ClientOrchestrator::runtimeAdoptReceipt(const RuntimeConnectionReceipt& receipt)
{
    if (QThread::currentThread()!=thread()) return {.error=RuntimeStateError::AdmissionDenied};
    if (!runtimeIntent_ || !runtimeTickets_ || !runtimeBindingMatches(receipt.binding) ||
        !runtimeReceipts_ || runtimeReceipts_()!=std::optional(receipt))
        return {.error=RuntimeStateError::ReceiptMismatch};
    const auto result=runtimeIntent_->recoverExact(runtimeTickets_(),receipt);
    if (result.accepted()) {
        rememberRuntimeOperationHistory(result.state);
        runtimeAdoptionReceipt_=receipt;
        runtimeIntentToken_.reset();
        // Intentionally no runtimeIntentToken_: rediscovery cannot dispatch
        // Connect, retry, renewal or replacement on a reconstructed operation.
        if (sessionControlClientFactory_) startServiceSessionDiscovery();
    }
    return result;
}

bool ClientOrchestrator::runtimeIntentCurrent() const
{
    return runtimeIntent_ && runtimeIntentToken_ &&
        runtimeIntentToken_->kind==RuntimeOperationKind::Start &&
        runtimeIntent_->canContinue(runtimeIntentTicket_,*runtimeIntentToken_);
}

std::unique_ptr<failover::IMultiTunnelAgent> ClientOrchestrator::runtimeTunnelAdapter(failover::IVpnAgent& agent)
{
    auto responsive=std::make_unique<ResponsiveTunnelAgent>(agent);
    if (!runtimeIntent_) return responsive;
    return std::make_unique<RuntimeIntentTunnelAgent>(std::move(responsive),
        [this](const auto boundary,const auto* candidate,const bool cleanup) {
            return beginRuntimeNative(boundary,candidate,cleanup);
        }, [this](const std::function<void()>& native) {
            // Hold the principal lease across the entire native boundary.
            // Same-thread nested Stop remains possible under A3's recursive
            // admission; a concurrent owner revoke linearizes after this call.
            if (runtimeOwnerStopCleanupTicket_) {
                const auto ticket=*runtimeOwnerStopCleanupTicket_;
                const auto epoch=runtimeOwnerStopCleanupEpoch_;
                bool executed=false;
                const bool owned=ticket.run([&] {
                    if (!runtimeOwnerStopCleanupCurrent(epoch)) return;
                    native(); executed=true;
                });
                return owned && executed;
            }
            const auto ticket=runtimeIntentTicket_;
            const auto token=runtimeIntentToken_;
            bool executed=false;
            const bool owned=ticket.run([&] {
                // The boundary-specific permit rechecks every Stop cleanup
                // immediately below this owner fence. It can retain explicit
                // release authority if the store locks after nativeBefore.
                if (token && token->kind==RuntimeOperationKind::Stop) {
                    native(); executed=true;return;
                }
                if (!token || !runtimeIntent_->canContinue(ticket,*token)) return;
                const auto state=runtimeIntent_->snapshot(ticket);
                const auto* operation=state.loaded()?findRuntimeOperation(state.state,token->operationId):nullptr;
                if (!operation || operation->token!=*token || operation->phase!=RuntimeOperationPhase::NativePending) return;
                native(); executed=true;
            });
            return owned && executed;
        });
}

RuntimeIntentTunnelAgent::Permit ClientOrchestrator::beginRuntimeNative(
    const std::string_view boundary, const failover::Candidate* candidate, const bool cleanup)
{
    if (cleanup && runtimeOwnerStopCleanupTicket_) {
        if (boundary!="drain" && boundary!="destroy" && boundary!="drop_standby" &&
            boundary!="disable_kill_switch") return {};
        const auto epoch=runtimeOwnerStopCleanupEpoch_;
        const QPointer<ClientOrchestrator> self(this);
        auto current=[self,epoch] { return self && self->runtimeOwnerStopCleanupCurrent(epoch); };
        return {[current](const RuntimeNativeOutcome outcome) {
            return current() && outcome==RuntimeNativeOutcome::Succeeded;
        },std::move(current)};
    }
    if (!runtimeIntent_ || !runtimeIntentToken_) return {};
    if (!cleanup && !runtimeIntentCurrent()) return {};
    auto token=*runtimeIntentToken_;
    const auto ticket=runtimeIntentTicket_;
    const bool reserve=boundary=="prepare_standby";
    const bool promotion=boundary=="promote_standby";
    if (!cleanup && candidate) {
        // Promotion hints identify a held handle; resolve all other fields
        // from the current signed roster rather than caller metadata.
        const auto found=std::ranges::find(candidates_,candidate->id,&failover::Candidate::id);
        if (found==candidates_.end() || (!candidate->protocol.empty() && candidate->protocol!=found->protocol)) return {};
        candidate=&*found;
        if (!reserve && !promotion && ((token.binding.route!="auto" && candidate->id!=token.binding.route) ||
            (token.binding.protocol!="auto" && candidate->protocol!=token.binding.protocol))) return {};
        std::unordered_set<std::string> eligible;
        QString error;
        const bool scoped=reserve || promotion ? standbyCandidateIdsForConstraints(eligible,error)
            : eligibleCandidateIdsForConstraints(managedProtocolPin_,eligible,error);
        if (!scoped || !eligible.contains(candidate->id)) return {};
    }
    // Preparing a reserve does not replace the primary selection/receipt.
    // The reserve is a separately named native boundary until promotion.
    if (!cleanup && !reserve && !promotion && token.expectedReceipt && (token.expectedReceipt->requestGeneration!=requestGeneration_ ||
            token.expectedReceipt->coreGeneration!=diagnosticsCoreEpoch_ ||
            (candidate && token.expectedReceipt->selectionId!=candidate->id) ||
            (configuredProfile_ && token.binding.manifestVersion!=configuredProfile_->manifestVersion))) {
        auto expected=*token.expectedReceipt;
        expected.requestGeneration=requestGeneration_;
        expected.coreGeneration=diagnosticsCoreEpoch_;
        if (candidate) expected.selectionId=candidate->id;
        auto binding=token.binding;
        if (configuredProfile_ && binding.profileId==configuredProfile_->profileId &&
            binding.deviceId==configuredProfile_->deviceId) binding.manifestVersion=configuredProfile_->manifestVersion;
        expected.binding=binding;
        const auto replacement=runtimeIntent_->replaceBinding(ticket,token,binding,expected);
        if (!replacement.accepted()) return {};
        rememberRuntimeOperationHistory(replacement.state);
        token=replacement.operation->token;
        runtimeIntentToken_=token;
    }
    const auto admitted=runtimeIntent_->nativeBefore(ticket,token,std::string(boundary),candidate?candidate->id:std::string{});
    if (!admitted.accepted()) {
        if (cleanup && (boundary=="drain" || boundary=="destroy" || boundary=="drop_standby" ||
            boundary=="disable_kill_switch" || boundary=="owner_stop" || boundary=="cancel_connect") &&
            installAdmittedRuntimeOwnerStopCleanup(admitted.error)) {
            if (boundary=="owner_stop" || boundary=="cancel_connect") return {};
            return beginRuntimeNative(boundary,candidate,cleanup);
        }
        return {};
    }
    rememberRuntimeOperationHistory(admitted.state);
    const auto admission=runtimeIntent_;
    const auto observe=runtimeReceipts_;
    const auto sequence=admitted.operation->nativeSequence;
    const auto selection=admitted.operation->lastNativeSelectionId;
    const QPointer<ClientOrchestrator> self(this);
    RuntimeIntentTunnelAgent::Completion completion=[admission,ticket,token,sequence,selection,observe,self,boundary=std::string(boundary),cleanup](const RuntimeNativeOutcome native) {
        const bool ownerCleanup=cleanup && (boundary=="drain" || boundary=="destroy" || boundary=="drop_standby" ||
            boundary=="disable_kill_switch" || boundary=="owner_stop" || boundary=="cancel_connect");
        if (ownerCleanup && self && self->runtimeOwnerStopCleanupTicket_ &&
            self->runtimeOwnerStopCleanupOperationId_==token.operationId)
            return self->runtimeOwnerStopCleanupCurrent(self->runtimeOwnerStopCleanupEpoch_) &&
                native==RuntimeNativeOutcome::Succeeded;
        std::optional<RuntimeConnectionReceipt> receipt;
        RuntimeOperationPhase outcome=RuntimeOperationPhase::OutcomeUnknown;
        if (native==RuntimeNativeOutcome::Failed) {
            // A definitive no-effect refusal may advance to another signed
            // candidate under the same intent. Ambiguous replies never do.
            outcome=RuntimeOperationPhase::Queued;
        } else if (native==RuntimeNativeOutcome::Succeeded) {
            // Guard/teardown checkpoints prove only their own completed call.
            // Native readiness requires the independently observed exact receipt.
            const bool connectionProof=boundary=="prepare" || boundary=="activate";
            if (observe) receipt=observe();
            const bool exact=receipt && token.expectedReceipt && *receipt==*token.expectedReceipt;
            if (boundary=="promote_standby") {
                // The primary expectation survives until the actual promotion
                // and its independently observed reserve receipt are settled.
                auto expected=token.expectedReceipt;
                if (expected) expected->selectionId=selection;
                if (!receipt || !expected || *receipt!=*expected) {
                    outcome=RuntimeOperationPhase::OutcomeUnknown;
                    receipt.reset();
                } else {
                    const auto checkpoint=admission->nativeAfter(ticket,token,{},RuntimeOperationPhase::Queued,sequence,native);
                    if (!checkpoint.accepted()) return false;
                    if (self) self->rememberRuntimeOperationHistory(checkpoint.state);
                    const auto settled=admission->settlePromotion(ticket,token,*receipt,sequence);
                    if (settled.accepted() && self) {
                        self->rememberRuntimeOperationHistory(settled.state);
                        if (self->runtimeIntentToken_==std::optional(token))
                            self->runtimeIntentToken_=settled.operation->token;
                    }
                    return settled.accepted();
                }
            } else if (token.kind==RuntimeOperationKind::Start && exact) {
                outcome=RuntimeOperationPhase::Succeeded;
            } else {
                outcome=!cleanup && connectionProof?RuntimeOperationPhase::OutcomeUnknown:RuntimeOperationPhase::Queued;
                receipt.reset();
            }
        }
        const auto result=admission->nativeAfter(ticket,token,receipt,outcome,sequence,native);
        if (result.accepted() && self) self->rememberRuntimeOperationHistory(result.state);
        if (!result.accepted() && self && cleanup &&
            self->runtimeIntentToken_==std::optional(token) &&
            (boundary=="drain" || boundary=="destroy" || boundary=="drop_standby" ||
                boundary=="disable_kill_switch" || boundary=="owner_stop" || boundary=="cancel_connect") &&
            self->installAdmittedRuntimeOwnerStopCleanup(result.error))
            return native==RuntimeNativeOutcome::Succeeded;
        return result.accepted() && result.operation->phase!=RuntimeOperationPhase::OutcomeUnknown &&
            result.operation->phase!=RuntimeOperationPhase::Revoked;
    };
    return {std::move(completion),[admission,ticket,token,sequence,self,boundary=std::string(boundary),cleanup] {
        const bool ownerCleanup=cleanup && token.kind==RuntimeOperationKind::Stop &&
            (boundary=="drain" || boundary=="destroy" || boundary=="drop_standby" ||
                boundary=="disable_kill_switch" || boundary=="owner_stop" || boundary=="cancel_connect");
        if (ownerCleanup && self && self->runtimeOwnerStopCleanupTicket_ &&
            self->runtimeOwnerStopCleanupOperationId_==token.operationId)
            return self->runtimeOwnerStopCleanupCurrent(self->runtimeOwnerStopCleanupEpoch_);
        const auto fallback=[&](const RuntimeStateError error) {
            return ownerCleanup && self && self->runtimeIntentToken_==std::optional(token) &&
                self->installAdmittedRuntimeOwnerStopCleanup(error) &&
                self->runtimeOwnerStopCleanupCurrent(self->runtimeOwnerStopCleanupEpoch_);
        };
        if (!admission->canContinue(ticket,token)) {
            const auto state=admission->snapshot(ticket);
            return !state.loaded() && fallback(state.error);
        }
        const auto state=admission->snapshot(ticket);
        if (!state.loaded()) return fallback(state.error);
        const auto* operation=state.loaded()?findRuntimeOperation(state.state,token.operationId):nullptr;
        return operation && operation->token==token && operation->phase==RuntimeOperationPhase::NativePending &&
            operation->nativeSequence==sequence;
    }};
}

bool ClientOrchestrator::prepareRuntimeStart()
{
    if (!runtimeStartSelectionPending_) return runtimeIntentCurrent();
    runtimeStartSelectionPending_=false;
    if (!runtimeIntentCurrent()) return false;
    const auto token=*runtimeIntentToken_;
    if (canDisconnect() && !disconnectForReconnect()) return false;
    if(poolSourceActive_) {
        std::unordered_set<std::string> eligible;
        for(const auto& candidate:candidates_)if((token.binding.route=="auto" || candidate.id==token.binding.route) &&
            (token.binding.protocol=="auto" || candidate.protocol==token.binding.protocol))eligible.insert(candidate.id);
        if(eligible.empty() || !core_->setEligibleCandidateIds(std::move(eligible)))return false;
        return runtimeIntentCurrent() && runtimeIntentToken_->operationId==token.operationId;
    }
    if (!runtimeIntentCurrent() || runtimeIntentToken_->operationId!=token.operationId) return false;
    const auto* protocol=agent::findProtocolDescriptor(token.binding.protocol);
    const auto pin=token.binding.protocol=="auto"?QString{}:
        protocol?QString::fromUtf8(protocol->publicCatalogCode.data(),static_cast<qsizetype>(protocol->publicCatalogCode.size())):QString{};
    if (token.binding.protocol!="auto" && !protocol) return false;
    struct SelectionReset { bool& flag; ~SelectionReset() { flag=false; } } selectionReset{runtimeSelectionMutation_};
    // The previous entry pool may support only the previous protocol. Clear
    // that constraint while disconnected before applying the new pair; every
    // native boundary still checks the committed new route/protocol token.
    runtimeSelectionMutation_=true;
    if (!setEntryPool({})) return false;
    if (!runtimeIntentCurrent() || runtimeIntentToken_->operationId!=token.operationId) return false;
    runtimeSelectionMutation_=true;
    if (!setManagedProtocolPin(pin)) return false;
    if (!runtimeIntentCurrent() || runtimeIntentToken_->operationId!=token.operationId) return false;
    QStringList entries;
    if (token.binding.route!="auto") {
        const auto selected=std::ranges::find(candidates_,token.binding.route,&failover::Candidate::id);
        if (selected==candidates_.end()) return false;
        entries.append(QString::fromStdString(selected->entryCode));
    }
    runtimeSelectionMutation_=true;
    if (!setEntryPool(entries)) return false;
    return runtimeIntentCurrent() && runtimeIntentToken_->operationId==token.operationId;
}

bool ClientOrchestrator::runRuntimeConnectionWork(const std::function<void()>& work)
{
    const bool ownerCleanup=runtimeOwnerStopCleanupTicket_ &&
        runtimeOwnerStopCleanupCurrent(runtimeOwnerStopCleanupEpoch_);
    if (runtimeIntent_ && !ownerCleanup && ((!runtimeIntentToken_ && !runtimeAdoptionReceipt_) ||
        (runtimeIntentToken_ && runtimeIntentToken_->kind==RuntimeOperationKind::Start && !runtimeIntentCurrent()))) {
        setHomeActionError(QStringLiteral("outcome_unknown"));
        return false;
    }
    try { work(); return true; }
    catch (const std::runtime_error& error) {
        if (!runtimeIntent_ || !std::string_view(error.what()).starts_with("runtime_intent_")) throw;
        homeConnectionActionPending_=false;
        setHomeActionError(QStringLiteral("outcome_unknown"));
        if (runtimeIntentToken_ && runtimeIntentToken_->kind==RuntimeOperationKind::Start) {
            connectionRequested_=false;
            core_->retireAutomaticRecovery();
        }
        return false;
    }
}

bool ClientOrchestrator::runRuntimeControlNative(const std::string_view boundary,const bool cleanup,
    const std::function<bool()>& work)
{
    if (!runtimeIntent_) return work();
    if (cleanup && runtimeOwnerStopCleanupTicket_) {
        if (boundary!="owner_stop" && boundary!="cancel_connect") return false;
        const auto ticket=*runtimeOwnerStopCleanupTicket_;
        const auto epoch=runtimeOwnerStopCleanupEpoch_;
        bool confirmed=false;
        const bool owned=ticket.run([&] {
            if (runtimeOwnerStopCleanupCurrent(epoch)) confirmed=work();
        });
        return owned && confirmed && runtimeOwnerStopCleanupCurrent(epoch);
    }
    const auto permit=beginRuntimeNative(boundary,nullptr,cleanup);
    if (!permit) {
        if (cleanup && (boundary=="owner_stop" || boundary=="cancel_connect")) {
            if (runtimeOwnerStopCleanupTicket_) return runRuntimeControlNative(boundary,cleanup,work);
            const auto state=runtimeIntent_->snapshot(runtimeIntentTicket_);
            if (!state.loaded() && installAdmittedRuntimeOwnerStopCleanup(state.error))
                return runRuntimeControlNative(boundary,cleanup,work);
        }
        return false;
    }
    bool confirmed=false;
    const auto ticket=runtimeIntentTicket_;
    const auto token=runtimeIntentToken_;
    bool invoked=false;
    const bool owned=ticket.run([&] {
        if (!permit.current()) return;
        if (token && token->kind==RuntimeOperationKind::Stop && cleanup &&
            (boundary=="owner_stop" || boundary=="cancel_connect")) {
            confirmed=work();invoked=true;return;
        }
        if (!token || !runtimeIntent_->canContinue(ticket,*token)) return;
        const auto state=runtimeIntent_->snapshot(ticket);
        const auto* operation=state.loaded()?findRuntimeOperation(state.state,token->operationId):nullptr;
        if (!operation || operation->token!=*token || operation->phase!=RuntimeOperationPhase::NativePending) return;
        confirmed=work(); invoked=true;
    });
    const bool published=permit.completion(owned && confirmed?RuntimeNativeOutcome::Succeeded:RuntimeNativeOutcome::OutcomeUnknown);
    return owned && invoked && confirmed && published;
}

ClientOrchestrator::ServiceStopOutcome ClientOrchestrator::runRuntimeOwnerStop(
    std::function<ServiceStopOutcome()> work,
    const std::optional<std::chrono::steady_clock::time_point> deadline)
{
    ServiceStopOutcome result;
    const bool confirmed=runRuntimeControlNative("owner_stop",true,[&] {
        result = deadline ? runAgentCancellationUntil(std::move(work), *deadline)
                          : runAgentCancellation(work);
        return result.confirmed;
    });
    if (!confirmed) result.confirmed=false;
    return result;
}

void ClientOrchestrator::checkpointRuntimeIntent()
{
    if (!runtimeIntentToken_ || runtimeIntentToken_->kind==RuntimeOperationKind::Start ||
        stopping() || agentCallInFlight() || core_->canDisconnect() || connectionRequested_) return;
    const auto token=*runtimeIntentToken_;
    const auto before=runtimeIntent_->nativeBefore(runtimeIntentTicket_,token);
    if (before.accepted()) {
        rememberRuntimeOperationHistory(before.state);
        const auto after=runtimeIntent_->nativeAfter(runtimeIntentTicket_,token,{},RuntimeOperationPhase::Succeeded,
            before.operation->nativeSequence);
        if (after.accepted()) rememberRuntimeOperationHistory(after.state);
        else (void)installAdmittedRuntimeOwnerStopCleanup(after.error);
    } else (void)installAdmittedRuntimeOwnerStopCleanup(before.error);
}

} // namespace devour::app
