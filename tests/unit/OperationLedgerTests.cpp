#include "RuntimeStateTestFixture.h"
#include <condition_variable>
#include <chrono>
#include <thread>
using namespace runtime_state_test;

namespace {
void admittedParametersCodec() {
    StateFixture f; const auto token=f.start("admission-proof");
    const auto original=f.admission->snapshot(f.ticket());
    const RuntimeOperationParameters expected{token.binding,token.expectedReceipt,{}};
    expect(original.loaded() && original.state.operations.front().admittedParameters==expected,
        "new operation did not retain original admission parameters");
    const auto encoded=encodeRuntimeState(original.state);
    const auto decoded=decodeRuntimeState(encoded);
    expect(!encoded.empty() && decoded.loaded() && decoded.state==original.state,
        "runtime admission parameters did not roundtrip exactly");
    auto legacy=original.state; legacy.operations.front().admittedParameters.reset();
    const auto legacyBytes=encodeRuntimeState(legacy);
    const auto legacyRead=decodeRuntimeState(legacyBytes);
    expect(!legacyBytes.empty() && legacyRead.loaded() && legacyRead.state==legacy &&
        !legacyRead.state.operations.front().admittedParameters,
        "legacy A4 state was rejected or invented original admission parameters");
    for(unsigned field=0U;field!=5U;++field) {
        auto invalid=original.state;
        auto& parameters=*invalid.operations.front().admittedParameters;
        switch(field) {
        case 0: parameters.binding.route.clear(); break;
        case 1: parameters.expectedReceipt.reset(); break;
        case 2: parameters.expectedReceipt->operationId="foreign-operation"; break;
        case 3: parameters.expectedReceipt->binding.route="different-route"; break;
        case 4: parameters.targetOperationId="forbidden-start-target"; break;
        }
        expect(encodeRuntimeState(invalid).empty(),"invalid retained admission parameters entered the runtime codec");
    }
}
void targetBoundCancel() {
    StateFixture f; const auto first=f.start("cancel-target-first");
    const auto before=f.admission->snapshot(f.ticket());
    const auto initialBytes=f.storage->bytes; const auto initialWrites=f.storage->writes;
    auto cancel=stopRequest("target-bound-cancel",before.state.revision);
    cancel.targetOperationId="foreign-target";
    expect(f.admission->revoke(f.ticket(),cancel,RuntimeOperationKind::Cancel).error==RuntimeStateError::Revoked &&
        f.storage->bytes==initialBytes && f.storage->writes==initialWrites && f.admission->canContinue(f.ticket(),first),
        "target-bound Cancel revoked a different live operation");
    cancel.targetOperationId=first.operationId;
    for(const auto kind:{RuntimeOperationKind::Start,RuntimeOperationKind::Stop,RuntimeOperationKind::AccountSwitch,
        RuntimeOperationKind::ExternalOwnerStop,RuntimeOperationKind::AdministratorStop,RuntimeOperationKind::Uninstall}) {
        const auto denied=kind==RuntimeOperationKind::Start?f.admission->explicitStart(f.ticket(),cancel):
            f.admission->revoke(f.ticket(),cancel,kind);
        expect(denied.error==RuntimeStateError::InvalidRequest && f.storage->bytes==initialBytes &&
            f.storage->writes==initialWrites,"a non-Cancel operation admitted a Cancel target");
    }
    auto malformed=cancel; malformed.targetOperationId=std::string(257U,'x');
    expect(f.admission->revoke(f.ticket(),malformed,RuntimeOperationKind::Cancel).error==RuntimeStateError::InvalidRequest &&
        f.storage->writes==initialWrites,"oversized Cancel target entered admission");
    malformed.targetOperationId="invalid\noperation";
    expect(f.admission->revoke(f.ticket(),malformed,RuntimeOperationKind::Cancel).error==RuntimeStateError::InvalidRequest &&
        f.storage->writes==initialWrites,"control characters in Cancel target entered admission");
    const auto cancelled=f.admission->revoke(f.ticket(),cancel,RuntimeOperationKind::Cancel);
    expect(cancelled.accepted() && !cancelled.state.desired.connected &&
        cancelled.operation->admittedParameters && cancelled.operation->admittedParameters->targetOperationId==first.operationId &&
        !f.admission->canContinue(f.ticket(),first),"exact target-bound Cancel did not durably fence its live intent");
    const auto second=f.admission->explicitStart(f.ticket(),request("cancel-target-second",cancelled.state.revision));
    expect(second.accepted(),"fresh Start after targeted Cancel refused");
    const auto newerBytes=f.storage->bytes; const auto newerWrites=f.storage->writes;
    const auto replay=f.admission->revoke(f.ticket(),cancel,RuntimeOperationKind::Cancel);
    expect(replay.accepted() && replay.replayed && replay.state.desired.operationId==second.operation->token.operationId &&
        replay.state.desired.connected && f.storage->bytes==newerBytes && f.storage->writes==newerWrites &&
        f.admission->canContinue(f.ticket(),second.operation->token),
        "retained Cancel replay affected a newer Start or failed before replay proof");
    auto changed=cancel; changed.targetOperationId=second.operation->token.operationId;
    expect(f.admission->revoke(f.ticket(),changed,RuntimeOperationKind::Cancel).error==RuntimeStateError::ParameterMismatch &&
        f.storage->bytes==newerBytes && f.storage->writes==newerWrites,
        "same Cancel ID accepted a changed target or checked stale revision before parameter mismatch");
    f.reconstruct();
    const auto recovered=f.admission->recover(f.ticket());
    expect(recovered.loaded(),"targeted Cancel fixture reconstruction failed");
    const auto recoveredBytes=f.storage->bytes; const auto recoveredWrites=f.storage->writes;
    const auto replayAfterRestart=f.admission->revoke(f.ticket(),cancel,RuntimeOperationKind::Cancel);
    expect(replayAfterRestart.accepted() && replayAfterRestart.replayed && replayAfterRestart.state.desired.connected &&
        replayAfterRestart.state.desired.operationId==second.operation->token.operationId &&
        f.storage->bytes==recoveredBytes && f.storage->writes==recoveredWrites,
        "reconstruction lost targeted Cancel replay parameters or cancelled the newer intent");
    auto disconnectedTarget=stopRequest("cancel-obsolete-target",recovered.state.revision);
    disconnectedTarget.targetOperationId=first.operationId;
    expect(f.admission->revoke(f.ticket(),disconnectedTarget,RuntimeOperationKind::Cancel).error==RuntimeStateError::Revoked &&
        f.storage->bytes==recoveredBytes && f.storage->writes==recoveredWrites,
        "new Cancel of a retained obsolete target mutated the reconstructed current intent");

    StateFixture retired; const auto oldStart=retired.start("retired-cancel-target");
    auto oldCancel=stopRequest("retired-target-bound-cancel",1U);
    oldCancel.targetOperationId=oldStart.operationId;
    expect(retired.admission->revoke(retired.ticket(),oldCancel,RuntimeOperationKind::Cancel).accepted(),
        "retired targeted Cancel fixture admission failed");
    for(std::size_t i=0;i<RuntimeOperationRetention+5U;++i) {
        const auto state=retired.admission->snapshot(retired.ticket());
        expect(state.loaded() && retired.admission->revoke(retired.ticket(),
            stopRequest("retire-cancel-"+std::to_string(i),state.state.revision)).accepted(),
            "retired targeted Cancel fixture failed to advance terminal retention");
    }
    const auto evicted=retired.admission->snapshot(retired.ticket());
    expect(evicted.loaded() && !findRuntimeOperation(evicted.state,oldCancel.operationId) &&
        runtimeOperationWasUsed(evicted.state,oldCancel.operationId),
        "retired targeted Cancel fixture did not evict its exact record while preserving the ID fence");
    const auto newerStart=retired.admission->explicitStart(retired.ticket(),
        request("after-retired-cancel",evicted.state.revision));
    expect(newerStart.accepted(),"newer Start after targeted Cancel eviction failed");
    const auto beforeRetiredRetry=retired.admission->snapshot(retired.ticket());
    const auto beforeRetiredBytes=retired.storage->bytes; const auto beforeRetiredWrites=retired.storage->writes;
    oldCancel.expectedRevision=beforeRetiredRetry.state.revision;
    const auto retiredReplay=retired.admission->revoke(retired.ticket(),oldCancel,RuntimeOperationKind::Cancel);
    const auto afterRetiredRetry=retired.admission->snapshot(retired.ticket());
    expect(retiredReplay.error==RuntimeStateError::OutcomeUnknown && beforeRetiredRetry.loaded() &&
        afterRetiredRetry.loaded() && afterRetiredRetry.state==beforeRetiredRetry.state &&
        retired.storage->bytes==beforeRetiredBytes && retired.storage->writes==beforeRetiredWrites &&
        retired.admission->canContinue(retired.ticket(),newerStart.operation->token),
        "retired Cancel with an obsolete target fenced a newer Start or mutated retained intent/native proof");
    expect(retired.admission->nativeBefore(retired.ticket(),newerStart.operation->token,"prepare").accepted(),
        "retired Cancel with an obsolete target revoked the newer Start native authority");
}
void promotionSettlement() {
    for(const auto outcome:{RuntimeNativeOutcome::Failed,RuntimeNativeOutcome::OutcomeUnknown}) {
        StateFixture f; const auto token=f.start("promotion-refusal");
        const auto boundary=f.admission->nativeBefore(f.ticket(),token,"promote_standby","test-reserve");
        expect(boundary.accepted(),"promotion refusal fixture boundary refused");
        const auto phase=outcome==RuntimeNativeOutcome::Failed?RuntimeOperationPhase::Queued:RuntimeOperationPhase::OutcomeUnknown;
        const auto completed=f.admission->nativeAfter(f.ticket(),token,{},phase,boundary.operation->nativeSequence,outcome);
        expect(completed.accepted() && completed.state.desired.expectedReceipt==token.expectedReceipt &&
            completed.operation->token.expectedReceipt==token.expectedReceipt,"failed or unknown promotion changed primary identity");
        auto reserve=*token.expectedReceipt; reserve.selectionId="test-reserve";
        const auto writes=f.storage->writes;
        expect(!f.admission->settlePromotion(f.ticket(),token,reserve,boundary.operation->nativeSequence).accepted() &&
            f.storage->writes==writes,"failed or unknown promotion minted live continuation authority");
        f.reconstruct(); const auto recovered=f.admission->recover(f.ticket());
        expect(recovered.loaded(),"promotion refusal recovery failed");
        if(outcome==RuntimeNativeOutcome::Failed)
            expect(!f.admission->recoverExact(f.ticket(),reserve).accepted(),"known failed promotion adopted a reserve claim");
        const auto primary=f.admission->recoverExact(f.ticket(),*token.expectedReceipt);
        expect(primary.accepted() && primary.state.desired.expectedReceipt==token.expectedReceipt &&
            !f.admission->nativeBefore(f.ticket(),primary.operation->token).accepted(),
            "unknown promotion lost exact original primary adoption or granted fresh Start");
    }
    {
        StateFixture f; const auto token=f.start("promotion-success");
        const auto boundary=f.admission->nativeBefore(f.ticket(),token,"promote_standby","test-reserve");
        expect(boundary.accepted(),"successful promotion boundary refused");
        expect(f.admission->nativeAfter(f.ticket(),token,{},RuntimeOperationPhase::Queued,boundary.operation->nativeSequence,
            RuntimeNativeOutcome::Succeeded).accepted(),"successful promotion checkpoint refused");
        expect(!f.admission->canContinue(f.ticket(),token) && !f.admission->nativeBefore(f.ticket(),token).accepted(),
            "unsettled promotion granted another native boundary under stale primary identity");
        auto reserve=*token.expectedReceipt; reserve.selectionId="test-reserve";
        auto foreign=reserve; foreign.serviceGeneration++;
        const auto writes=f.storage->writes;
        expect(!f.admission->settlePromotion(f.ticket(),token,foreign,boundary.operation->nativeSequence).accepted() &&
            f.storage->writes==writes,"promotion settlement accepted changed service identity");
        const auto settled=f.admission->settlePromotion(f.ticket(),token,reserve,boundary.operation->nativeSequence);
        expect(settled.accepted() && settled.state.desired.expectedReceipt==reserve && settled.operation->receipt==reserve &&
            settled.operation->token.expectedReceipt==reserve && settled.operation->phase==RuntimeOperationPhase::Succeeded &&
            settled.operation->nativeSequence==boundary.operation->nativeSequence && settled.state.cancelEpoch==token.cancelEpoch &&
            !f.admission->canContinue(f.ticket(),token) && f.admission->canContinue(f.ticket(),settled.operation->token),
            "confirmed promotion did not atomically settle exact reserve identity under the same live intent");
        expect(settled.operation->admittedParameters==RuntimeOperationParameters{token.binding,token.expectedReceipt,{}},
            "promotion replaced original admission parameters with the reserve identity");
        const auto promotedBytes=f.storage->bytes; const auto promotedWrites=f.storage->writes;
        const auto replay=f.admission->explicitStart(f.ticket(),request(token.operationId));
        expect(replay.accepted() && replay.replayed && replay.operation==settled.operation &&
            f.storage->bytes==promotedBytes && f.storage->writes==promotedWrites,
            "original Start replay after promotion changed the operation or lost original parameter digest");
    }
    {
        StateFixture f; const auto token=f.start("promotion-storage-outage");
        const auto boundary=f.admission->nativeBefore(f.ticket(),token,"promote_standby","test-reserve");
        expect(boundary.accepted(),"promotion storage outage boundary refused");
        expect(f.admission->nativeAfter(f.ticket(),token,{},RuntimeOperationPhase::Queued,boundary.operation->nativeSequence,
            RuntimeNativeOutcome::Succeeded).accepted(),"promotion storage outage checkpoint refused");
        auto reserve=*token.expectedReceipt; reserve.selectionId="test-reserve";
        f.storage->failWrite=true;
        expect(!f.admission->settlePromotion(f.ticket(),token,reserve,boundary.operation->nativeSequence).accepted(),
            "failed promotion settlement commit claimed success");
        f.storage->failWrite=false;
        const auto unknown=f.admission->snapshot(f.ticket());
        expect(unknown.loaded() && unknown.state.operations.front().phase==RuntimeOperationPhase::OutcomeUnknown &&
            !f.admission->canContinue(f.ticket(),token) && !f.admission->nativeBefore(f.ticket(),token).accepted(),
            "promotion settlement storage outage restored stale-primary live authority");
        const auto adopted=f.admission->recoverExact(f.ticket(),reserve);
        const auto proof=f.admission->snapshot(f.ticket());
        expect(adopted.accepted() && proof.loaded() && proof.state.operations.front().phase==RuntimeOperationPhase::Succeeded &&
            proof.state.operations.front().receipt==reserve &&
            !f.admission->nativeBefore(f.ticket(),adopted.operation->token).accepted(),
            "promotion storage-outage discovery minted fresh Start");
    }
    {
        StateFixture f; const auto token=f.start("promotion-recovery");
        const auto boundary=f.admission->nativeBefore(f.ticket(),token,"promote_standby","test-reserve");
        expect(boundary.accepted(),"promotion recovery boundary refused");
        expect(f.admission->nativeAfter(f.ticket(),token,{},RuntimeOperationPhase::Queued,boundary.operation->nativeSequence,
            RuntimeNativeOutcome::Succeeded).accepted(),"promotion recovery checkpoint refused");
        auto reserve=*token.expectedReceipt; reserve.selectionId="test-reserve";
        f.reconstruct(); expect(f.admission->recover(f.ticket()).loaded(),"promotion gap reconstruction failed");
        const auto writes=f.storage->writes;
        for(unsigned field=0U;field!=14U;++field) {
            auto foreign=reserve;
            switch(field) {
            case 0: foreign.operationId+="-foreign"; break;
            case 1: foreign.binding.accountId+="-foreign"; break;
            case 2: foreign.binding.profileId+="-foreign"; break;
            case 3: foreign.binding.deviceId+="-foreign"; break;
            case 4: ++foreign.binding.manifestVersion; break;
            case 5: foreign.binding.route+="-foreign"; break;
            case 6: foreign.binding.protocol+="-foreign"; break;
            case 7: ++foreign.requestGeneration; break;
            case 8: ++foreign.coreGeneration; break;
            case 9: ++foreign.serviceGeneration; break;
            case 10: foreign.principalId+="-foreign"; break;
            case 11: foreign.machineId+="-foreign"; break;
            case 12: foreign.sessionId+="-foreign"; break;
            case 13: foreign.selectionId+="-foreign"; break;
            }
            expect(!f.admission->recoverExact(f.ticket(),foreign).accepted() && f.storage->writes==writes,
                "promotion gap recovery adopted a mismatched receipt field");
        }
        const auto adopted=f.admission->recoverExact(f.ticket(),reserve);
        expect(adopted.accepted() && adopted.state.desired.expectedReceipt==reserve && adopted.operation->receipt==reserve &&
            adopted.operation->nativeSequence==boundary.operation->nativeSequence &&
            !f.admission->canContinue(f.ticket(),adopted.operation->token) &&
            !f.admission->nativeBefore(f.ticket(),adopted.operation->token).accepted(),
            "promotion gap exact discovery lost reserve ownership or minted fresh Start authority");
    }
}
void ledger() {
    admittedParametersCodec();
    promotionSettlement();
    StateFixture f; auto token=f.start();
    const RuntimeOperationParameters originalParameters{token.binding,token.expectedReceipt,{}};
    const auto firstNative=f.admission->nativeBefore(f.ticket(),token,"prepare");
    expect(firstNative.accepted(),"queued operation did not enter native-pending phase");
    const auto declined=f.admission->nativeAfter(f.ticket(),token,{},RuntimeOperationPhase::Queued,
        firstNative.operation->nativeSequence,RuntimeNativeOutcome::Failed);
    expect(declined.accepted() && declined.operation->phase==RuntimeOperationPhase::Queued &&
        declined.operation->lastNativeBoundary=="prepare" && declined.operation->lastNativeOutcome==RuntimeNativeOutcome::Failed &&
        declined.operation->nativeSequence==1U && !declined.operation->receipt,
        "known native refusal lost its distinct retained boundary proof");
    const auto secondNative=f.admission->nativeBefore(f.ticket(),token,"prepare");
    expect(secondNative.accepted(),"confirmed failed boundary could not continue same live intent");
    const auto writesBeforeReplay=f.storage->writes;
    const auto obsolete=f.admission->nativeAfter(f.ticket(),token,receipt(token.operationId),RuntimeOperationPhase::Succeeded,
        firstNative.operation->nativeSequence);
    const auto stillPending=f.admission->snapshot(f.ticket());
    expect(!obsolete.accepted() && f.storage->writes==writesBeforeReplay && stillPending.loaded() &&
        stillPending.state.operations.front().phase==RuntimeOperationPhase::NativePending &&
        stillPending.state.operations.front().nativeSequence==secondNative.operation->nativeSequence,
        "old native callback completed a different pending boundary of same intent");
    auto complete=f.admission->nativeAfter(f.ticket(),token,receipt(token.operationId),RuntimeOperationPhase::Succeeded,
        secondNative.operation->nativeSequence);
    expect(complete.accepted() && complete.operation->receipt==receipt(token.operationId) &&
        complete.operation->phase==RuntimeOperationPhase::Succeeded,"ledger lost terminal exact receipt proof");
    const auto reserve=f.admission->nativeBefore(f.ticket(),token,"prepare_standby","test-reserve-selection");
    expect(reserve.accepted(),"reserve boundary admission refused");
    const auto reserveDone=f.admission->nativeAfter(f.ticket(),token,{},RuntimeOperationPhase::Queued,
        reserve.operation->nativeSequence,RuntimeNativeOutcome::Succeeded);
    expect(reserveDone.accepted() && reserveDone.state.desired.expectedReceipt==token.expectedReceipt &&
        reserveDone.operation->token.expectedReceipt==token.expectedReceipt &&
        reserveDone.operation->lastNativeBoundary=="prepare_standby" &&
        reserveDone.operation->lastNativeSelectionId=="test-reserve-selection" &&
        reserveDone.operation->lastNativeOutcome==RuntimeNativeOutcome::Succeeded,
        "reserve boundary replaced primary expected receipt or lost exact reserve selection");
    auto replacementBinding=token.binding; ++replacementBinding.manifestVersion;
    auto replacementReceipt=receipt(token.operationId); replacementReceipt.binding=replacementBinding;
    ++replacementReceipt.coreGeneration; ++replacementReceipt.requestGeneration;
    const auto beforeReplacementWrites=f.storage->writes;
    auto olderRequest=replacementReceipt; olderRequest.requestGeneration=token.expectedReceipt->requestGeneration-1U;
    auto olderCore=replacementReceipt; olderCore.coreGeneration=token.expectedReceipt->coreGeneration-1U;
    expect(!f.admission->replaceBinding(f.ticket(),token,replacementBinding,olderRequest).accepted() &&
        !f.admission->replaceBinding(f.ticket(),token,replacementBinding,olderCore).accepted() &&
        f.storage->writes==beforeReplacementWrites,"internal continuation lowered request or core receipt generation");
    auto replacement=f.admission->replaceBinding(f.ticket(),token,replacementBinding,replacementReceipt);
    expect(replacement.accepted() && replacement.state.cancelEpoch==token.cancelEpoch &&
        replacement.operation->token.operationId==token.operationId && replacement.state.desired.connected &&
        !f.admission->canContinue(f.ticket(),token),"internal replacement created Stop or retained old callback authority");
    expect(replacement.operation->admittedParameters==originalParameters,
        "renewal replaced immutable admission parameters with the renewed native token");
    const auto replacementRoundtrip=decodeRuntimeState(encodeRuntimeState(replacement.state));
    expect(replacementRoundtrip.loaded() && replacementRoundtrip.state==replacement.state &&
        replacementRoundtrip.state.operations.front().admittedParameters==originalParameters,
        "codec lost original Start admission parameters after native token renewal");
    const auto replacementBytes=f.storage->bytes; const auto replacementWrites=f.storage->writes;
    const auto originalReplay=f.admission->explicitStart(f.ticket(),request(token.operationId));
    expect(originalReplay.accepted() && originalReplay.replayed && originalReplay.operation==replacement.operation &&
        f.storage->bytes==replacementBytes && f.storage->writes==replacementWrites,
        "original Start replay after renewal changed native token or repeated admission");
    token=replacement.operation->token;
    const auto stop=f.admission->revoke(f.ticket(),stopRequest("stop-1",replacement.state.revision));
    expect(stop.accepted() && !stop.state.desired.connected && stop.state.cancelEpoch>token.cancelEpoch &&
        stop.state.revokedThrough>=token.desiredRevision,"Stop did not retain durable revocation");
    for(std::size_t i=0;i<RuntimeOperationRetention+5U;++i) {
        auto snapshot=f.admission->snapshot(f.ticket());
        auto revoke=f.admission->revoke(f.ticket(),stopRequest("retain-"+std::to_string(i),snapshot.state.revision),
            RuntimeOperationKind::Cancel);
        expect(revoke.accepted(),"bounded retention refused terminal revocations");
    }
    const auto last=f.admission->snapshot(f.ticket());
    expect(last.loaded() && last.state.operations.size()<=RuntimeOperationRetention &&
        last.state.revokedThrough>=token.desiredRevision && !last.state.desired.connected,
        "ledger eviction erased retained revocation or exceeded bound");
    expect(!findRuntimeOperation(last.state,token.operationId),"retention fixture did not evict original Start");
    const auto writesAfterEviction=f.storage->writes;
    expect(!f.admission->explicitStart(f.ticket(),request(token.operationId,last.state.revision)).accepted() &&
        f.storage->writes==writesAfterEviction,"evicted operation ID regained fresh Start with current revision");
    auto changedRetired=request(token.operationId,last.state.revision); changedRetired.binding.route="other-route";
    changedRetired.expectedReceipt->binding=changedRetired.binding;
    expect(!f.admission->explicitStart(f.ticket(),changedRetired).accepted() && f.storage->writes==writesAfterEviction,
        "evicted operation ID changed parameters and regained authority");
    f.reconstruct(); (void)f.admission->recover(f.ticket());
    expect(!f.admission->recoverExact(f.ticket(),receipt(token.operationId)).accepted(),
        "evicted ledger record allowed revoked receipt adoption");
    const auto restarted=f.admission->snapshot(f.ticket()); const auto restartWrites=f.storage->writes;
    expect(!f.admission->explicitStart(f.ticket(),request(token.operationId,restarted.state.revision)).accepted() &&
        f.storage->writes==restartWrites,"reconstruction lost retired operation-ID tombstones");
}
void cas() {
    targetBoundCancel();
    StateFixture f; const auto request1=request("idempotent");
    const auto first=f.admission->explicitStart(f.ticket(),request1);
    expect(first.accepted(),"initial idempotent Start refused");
    const auto bytes=f.storage->bytes; const auto writes=f.storage->writes;
    const auto replay=f.admission->explicitStart(f.ticket(),request1);
    expect(replay.accepted() && replay.replayed && replay.operation==first.operation &&
        f.storage->bytes==bytes && f.storage->writes==writes,"same ID replay advanced intent or repeated operation");
    auto mismatch=request1; mismatch.binding.route="different-route";
    expect(f.admission->explicitStart(f.ticket(),mismatch).error==RuntimeStateError::ParameterMismatch,
        "same ID parameter mismatch did not refuse before stale revision");
    expect(f.admission->explicitStart(f.ticket(),request("stale",0U)).error==RuntimeStateError::StaleRevision &&
        f.storage->bytes==bytes,"stale expected revision mutated state");
    auto forged=*first.operation; ++forged.token.cancelEpoch;
    expect(!f.admission->nativeBefore(f.ticket(),forged.token).accepted(),"forged operation token passed CAS binding");
    const auto terminal=f.admission->revoke(f.ticket(),stopRequest("stop",first.state.revision));
    expect(terminal.accepted(),"Stop CAS refused");
    const auto replayStopped=f.admission->explicitStart(f.ticket(),request1);
    expect(replayStopped.accepted() && replayStopped.replayed && !replayStopped.state.desired.connected &&
        !f.admission->canContinue(f.ticket(),first.operation->token),"same ID replay revived revoked desired intent");
    auto switched=f.admission->revoke(f.ticket(),stopRequest("switch",terminal.state.revision),RuntimeOperationKind::AccountSwitch);
    expect(switched.accepted(),"account switch revocation refused");
    int accountWrites=0; const auto switchTicket=f.ticket();
    expect(f.admission->runRevokedMutation(switchTicket,switched.operation->token,[&]{++accountWrites;}) && accountWrites==1,
        "current account-switch mutation refused");
    const auto stoppedAgain=f.admission->revoke(f.ticket(),stopRequest("stop-again",switched.state.revision));
    expect(stoppedAgain.accepted() &&
        !f.admission->runRevokedMutation(switchTicket,switched.operation->token,[&]{++accountWrites;}) && accountWrites==1,
        "Stop allowed delayed account rollback mutation");
    f.owner.host->revoke();
    expect(!f.admission->runRevokedMutation(switchTicket,stoppedAgain.operation->token,[&]{++accountWrites;}) && accountWrites==1,
        "lost lease allowed account mutation");

    StateFixture* racingFixture=nullptr; std::shared_ptr<OperationAdmission> competing; bool raced=false;
    StateFixture race([&](RuntimeCrashBoundary boundary) {
        if(boundary==RuntimeCrashBoundary::BeforeCommit && !raced) {
            raced=true;
            expect(competing->explicitStart(racingFixture->ticket(),request("cas-winner")).accepted(),"competing CAS did not commit");
        }
    });
    racingFixture=&race;
    competing=std::make_shared<OperationAdmission>(std::make_shared<RuntimeStateTransaction>(race.storage));
    const auto loser=race.admission->explicitStart(race.ticket(),request("cas-loser"));
    const auto winner=race.admission->snapshot(race.ticket());
    expect(raced && loser.error==RuntimeStateError::Conflict && winner.loaded() && winner.state.revision==1U &&
        winner.state.desired.operationId=="cas-winner" && race.storage->writes==1U,
        "atomic storage CAS overwrote a competing committed intent");

    StateFixture outage; const auto active=outage.start();
    const auto outageNative=outage.admission->nativeBefore(outage.ticket(),active);
    expect(outageNative.accepted(),"outage fixture native boundary refused");
    outage.storage->failWrite=true;
    expect(!outage.admission->revoke(outage.ticket(),stopRequest("failed-stop",2U)).accepted(),"failed Stop commit claimed success");
    outage.storage->failWrite=false; const auto retainedWrites=outage.storage->writes;
    expect(!outage.admission->canContinue(outage.ticket(),active) &&
        !outage.admission->nativeAfter(outage.ticket(),active,receipt(active.operationId),RuntimeOperationPhase::Succeeded,
            outageNative.operation->nativeSequence).accepted() &&
        outage.storage->writes==retainedWrites,"failed Stop commit left live callback authority");

    StateFixture terminalOutage; const auto pending=terminalOutage.start();
    const auto terminalNative=terminalOutage.admission->nativeBefore(terminalOutage.ticket(),pending);
    expect(terminalNative.accepted(),"terminal outage native boundary refused");
    terminalOutage.storage->failWrite=true;
    expect(!terminalOutage.admission->nativeAfter(terminalOutage.ticket(),pending,receipt(pending.operationId),
        RuntimeOperationPhase::Succeeded,terminalNative.operation->nativeSequence).accepted(),"failed terminal commit claimed success");
    terminalOutage.storage->failWrite=false;
    const auto beforeQueryWrites=terminalOutage.storage->writes;
    const auto queryUnknown=terminalOutage.admission->snapshot(terminalOutage.ticket());
    expect(queryUnknown.loaded() && queryUnknown.state.operations.front().phase==RuntimeOperationPhase::OutcomeUnknown &&
        !terminalOutage.admission->canContinue(terminalOutage.ticket(),pending) &&
        !terminalOutage.admission->nativeBefore(terminalOutage.ticket(),pending).accepted() &&
        terminalOutage.storage->writes==beforeQueryWrites,"unpublished native outcome retained live Start or query invented proof");
}
void ownerFence() {
    StateFixture f; (void)f.start(); auto old=f.ticket();
    const auto writes=f.storage->writes; const auto reads=f.storage->reads;
    f.owner.host->revoke();
    const auto result=f.admission->explicitStart(old,request("late-owner",1U));
    expect(!result.accepted() && f.storage->writes==writes && f.storage->reads==reads,
        "revoked principal allowed runtime store I/O");
}
void ownerLockOrder() {
    StateFixture f; std::mutex mutex; std::condition_variable condition;
    bool workerAtAdmission=false,releaseWorker=false; const auto mainThread=std::this_thread::get_id();
    f.admission=std::make_shared<OperationAdmission>(f.transaction,[&] {
        if(std::this_thread::get_id()==mainThread) return;
        std::unique_lock lock(mutex); workerAtAdmission=true; condition.notify_all();
        condition.wait(lock,[&]{return releaseWorker;});
    });
    (void)f.start(); const auto ticket=f.ticket();
    RuntimeStateLoad workerResult; std::jthread worker;
    const bool held=ticket.run([&] {
        worker=std::jthread([&] {workerResult=f.admission->snapshot(ticket);});
        {
            std::unique_lock lock(mutex);
            const bool reached=condition.wait_for(lock,std::chrono::seconds(2),[&]{return workerAtAdmission;});
            if(!reached) {releaseWorker=true; condition.notify_all();}
            expect(reached,"contending query did not reach deterministic admission barrier");
        }
        // This is the same-thread nested Stop while a native call holds A3.
        // The worker is paused at the admission attempt: it must hold no
        // operation mutex that this Stop needs. CTest bounds any deadlock.
        const auto stopped=f.admission->revoke(ticket,stopRequest("nested-stop",1U));
        {const std::lock_guard lock(mutex); releaseWorker=true;} condition.notify_all();
        expect(stopped.accepted(),"nested Stop lost A3-before-operation lock order");
    });
    worker.join();
    expect(held && workerResult.loaded() && !workerResult.state.desired.connected,
        "contending query bypassed nested Stop or principal admission");
}
void intentFence() {
    StateFixture f; const auto token=f.start();
    const auto pending=f.admission->nativeBefore(f.ticket(),token);
    expect(pending.accepted(),"in-flight mutation fixture boundary refused");
    const auto stop=f.admission->revoke(f.ticket(),stopRequest("stop",2U));
    expect(stop.accepted(),"fixture Stop refused");
    const auto writes=f.storage->writes;
    const auto late=f.admission->nativeAfter(f.ticket(),token,receipt(token.operationId),RuntimeOperationPhase::Succeeded,
        pending.operation->nativeSequence);
    expect(!late.accepted() && f.storage->writes==writes && !f.admission->snapshot(f.ticket()).state.desired.connected,
        "revoked intent allowed late native completion write");
}
void stopInsideBeforeNative() {
    StateFixture* fixture=nullptr; bool stopAtBoundary=true; int nativeCalls=0;
    StateFixture f([&](RuntimeCrashBoundary boundary) {
        if(boundary!=RuntimeCrashBoundary::BeforeNative || !stopAtBoundary) return;
        stopAtBoundary=false;
        const auto before=fixture->admission->snapshot(fixture->ticket());
        expect(fixture->admission->revoke(fixture->ticket(),stopRequest("boundary-stop",before.state.revision)).accepted(),
            "BeforeNative nested Stop refused");
    });
    fixture=&f; const auto token=f.start();
    const auto admitted=f.admission->nativeBefore(f.ticket(),token,"prepare");
    if(admitted.accepted()) ++nativeCalls;
    const auto stopped=f.admission->snapshot(f.ticket());
    expect(!stopAtBoundary && !admitted.accepted() && nativeCalls==0 && stopped.loaded() && !stopped.state.desired.connected,
        "BeforeNative hook Stop returned stale accepted Start authority");
}
void nextBoundaryInsideBeforeNative() {
    StateFixture* fixture=nullptr; bool replaceAtBoundary=true; int obsoleteNativeCalls=0;
    std::optional<RuntimeOperationResult> next;
    StateFixture f([&](RuntimeCrashBoundary boundary) {
        if(boundary!=RuntimeCrashBoundary::BeforeNative || !replaceAtBoundary) return;
        replaceAtBoundary=false;
        const auto pending=fixture->admission->snapshot(fixture->ticket());
        const auto operation=pending.state.operations.front();
        expect(fixture->admission->nativeAfter(fixture->ticket(),operation.token,{},RuntimeOperationPhase::Queued,
            operation.nativeSequence,RuntimeNativeOutcome::Succeeded).accepted(),"synthetic prior boundary completion refused");
        next=fixture->admission->nativeBefore(fixture->ticket(),operation.token,"replacement-boundary");
        expect(next->accepted(),"same-intent replacement boundary refused");
    });
    fixture=&f; const auto token=f.start();
    const auto obsolete=f.admission->nativeBefore(f.ticket(),token,"obsolete-boundary");
    if(obsolete.accepted()) ++obsoleteNativeCalls;
    const auto pending=f.admission->snapshot(f.ticket());
    expect(next && next->accepted() && !obsolete.accepted() && obsoleteNativeCalls==0 && pending.loaded() &&
        pending.state.operations.front().phase==RuntimeOperationPhase::NativePending &&
        pending.state.operations.front().nativeSequence==next->operation->nativeSequence &&
        pending.state.operations.front().lastNativeBoundary=="replacement-boundary",
        "post-BeforeNative recheck granted stale work the next boundary sequence");
}
void ownership() { ownerFence(); intentFence(); ownerLockOrder(); stopInsideBeforeNative(); nextBoundaryInsideBeforeNative(); }
}
int main(int argc,char** argv) {
    try { expect(argc==2,"exact mode required"); const std::string mode=argv[1];
#ifdef DEVOUR_A4_MUTATION_CONTROL
        expect(mode=="ownership","mutation mode required");
        int caught=0;
        for(const auto& entry: {std::pair{ownerFence,"revoked principal allowed runtime store I/O"},
            std::pair{intentFence,"revoked intent allowed late native completion write"}}) {
            try { entry.first(); } catch(const std::runtime_error& e) {
                expect(std::string(e.what())==entry.second,"mutation failed a different assertion");
                ++caught; std::cout<<"EXPECTED RED: "<<e.what()<<'\n';
            }
        }
        expect(caught==2,"removed runtime ownership/intent fences escaped observable assertions");
#else
        if(mode=="ledger") ledger(); else if(mode=="cas") cas(); else if(mode=="ownership") ownership();
        else throw std::runtime_error("unknown mode");
#endif
        std::cout<<"PASS "<<mode<<'\n'; return 0;
    } catch(const std::exception& e) { std::cerr<<"FAIL "<<e.what()<<'\n'; return 1; }
}
