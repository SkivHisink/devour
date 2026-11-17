#include "RuntimeStateTestFixture.h"

namespace {
using namespace runtime_state_test;
const std::string workflowDigest(64U,'a');
const std::string otherWorkflowDigest(64U,'b');
void workflowAdmissionAndCodec() {
    StateFixture f;
    const auto queued=f.admission->beginWorkflow(f.ticket(),"workflow-empty",0U,workflowDigest);
    expect(queued.accepted() && !queued.replayed && queued.state.revision==1U && queued.state.cancelEpoch==0U &&
        !queued.state.desired.connected && queued.state.desired.operationId=="workflow-empty" &&
        queued.operation->token.kind==RuntimeOperationKind::Workflow && queued.operation->phase==RuntimeOperationPhase::Queued &&
        validRuntimeState(queued.state),"empty workflow did not initialize a valid disconnected journal");
    expect(f.admission->workflowCurrent(f.ticket(),queued.operation->token),"fresh workflow dispatch scope not observable");
    auto reconstructed=std::make_shared<OperationAdmission>(f.transaction);
    expect(!reconstructed->workflowCurrent(f.ticket(),queued.operation->token),"restored bytes minted workflow dispatch scope");
    const auto decoded=decodeRuntimeState(f.storage->bytes);
    expect(decoded.loaded() && decoded.state==queued.state,"workflow durable codec lost exact queued state");
    const auto bytes=f.storage->bytes; const auto writes=f.storage->writes;
    const auto replay=f.admission->beginWorkflow(f.ticket(),"workflow-empty",0U,workflowDigest);
    expect(replay.accepted() && replay.replayed && replay.operation==queued.operation && f.storage->bytes==bytes &&
        f.storage->writes==writes,"workflow replay changed state or claimed fresh dispatch");
    expect(f.admission->beginWorkflow(f.ticket(),"workflow-empty",0U,otherWorkflowDigest).error==RuntimeStateError::ParameterMismatch &&
        f.admission->beginWorkflow(f.ticket(),"workflow-stale",0U,workflowDigest).error==RuntimeStateError::StaleRevision &&
        f.admission->beginWorkflow(f.ticket(),"workflow-invalid",1U,"short").error==RuntimeStateError::InvalidRequest &&
        f.storage->bytes==bytes && f.storage->writes==writes,"workflow mismatch/stale/invalid refusal mutated durable state");
    int forbiddenEffects=0;
    expect(!f.admission->canContinue(f.ticket(),queued.operation->token) &&
        f.admission->nativeBefore(f.ticket(),queued.operation->token).error==RuntimeStateError::Revoked &&
        !f.admission->runRevokedMutation(f.ticket(),queued.operation->token,[&]{++forbiddenEffects;}) && forbiddenEffects==0 &&
        f.storage->writes==writes,"workflow obtained native or revoked-account mutation authority");
    auto forged=queued.operation->token; ++forged.cancelEpoch;
    expect(f.admission->finishWorkflow(f.ticket(),forged,RuntimeOperationPhase::Succeeded).error==RuntimeStateError::Revoked &&
        f.admission->finishWorkflow(f.ticket(),queued.operation->token,RuntimeOperationPhase::Queued).error==RuntimeStateError::InvalidRequest &&
        f.storage->writes==writes,"workflow terminal publication accepted a changed token or nonterminal phase");
    const auto finished=f.admission->finishWorkflow(f.ticket(),queued.operation->token,RuntimeOperationPhase::Succeeded);
    expect(finished.accepted() && finished.operation->phase==RuntimeOperationPhase::Succeeded &&
        finished.state.desired==queued.state.desired && finished.state.cancelEpoch==0U &&
        finished.operation->completedRevision==finished.state.revision,"workflow completion changed desired intent or failed to publish result");
    expect(!f.admission->workflowCurrent(f.ticket(),queued.operation->token),"terminal workflow retained live effect scope");
    const auto finishedWrites=f.storage->writes;
    expect(f.admission->finishWorkflow(f.ticket(),queued.operation->token,RuntimeOperationPhase::Failed).error==RuntimeStateError::InvalidTransition &&
        f.storage->writes==finishedWrites,"workflow terminal result was overwritten by another callback");
    auto invalid=finished.state; invalid.operations.front().nativeSequence=1U;
    invalid.operations.front().lastNativeBoundary="native";
    expect(encodeRuntimeState(invalid).empty(),"workflow native boundary entered the durable codec");
    expect(f.admission->freezeForMaintenance(f.ticket()),"workflow maintenance freeze refused");
    const auto frozen=f.admission->beginWorkflow(f.ticket(),"workflow-frozen",finished.state.revision,workflowDigest);
    expect(frozen.error==RuntimeStateError::InvalidTransition && f.storage->writes==finishedWrites,
        "maintenance freeze allowed a fresh workflow effect");
}
void workflowPreservesStartAndStopWins() {
    StateFixture f; const auto start=f.start("workflow-live-start");
    const auto before=f.admission->snapshot(f.ticket());
    const auto queued=f.admission->beginWorkflow(f.ticket(),"workflow-with-start",before.state.revision,workflowDigest);
    expect(queued.accepted() && queued.state.desired==before.state.desired && queued.state.cancelEpoch==before.state.cancelEpoch &&
        f.admission->canContinue(f.ticket(),start),"workflow admission revoked or replaced live Start intent");
    const auto finished=f.admission->finishWorkflow(f.ticket(),queued.operation->token,RuntimeOperationPhase::Failed);
    expect(finished.accepted() && finished.state.desired==before.state.desired && f.admission->canContinue(f.ticket(),start),
        "failed workflow completion revoked live Start authority");
    const auto wrongKind=f.admission->beginWorkflow(f.ticket(),start.operationId,0U,
        findRuntimeOperation(finished.state,start.operationId)->parameterDigest);
    expect(wrongKind.error==RuntimeStateError::ParameterMismatch,"workflow replay accepted a Start row with matching digest");
    const auto pending=f.admission->beginWorkflow(f.ticket(),"workflow-stop-race",finished.state.revision,workflowDigest);
    expect(pending.accepted(),"Stop workflow fixture admission failed");
    const auto stop=f.admission->revoke(f.ticket(),stopRequest("workflow-stop",pending.state.revision));
    expect(stop.accepted() && !stop.state.desired.connected && !f.admission->canContinue(f.ticket(),start),
        "ordinary Stop failed to revoke desired Start intent alongside a workflow");
    const auto bytes=f.storage->bytes; const auto writes=f.storage->writes;
    expect(findRuntimeOperation(stop.state,"workflow-stop-race")->phase==RuntimeOperationPhase::Revoked &&
        f.admission->finishWorkflow(f.ticket(),pending.operation->token,RuntimeOperationPhase::Succeeded).error==RuntimeStateError::Revoked &&
        f.storage->bytes==bytes && f.storage->writes==writes,"late workflow completion replaced Stop's revoked row");
    const auto replay=f.admission->beginWorkflow(f.ticket(),"workflow-stop-race",0U,workflowDigest);
    expect(replay.accepted() && replay.replayed && replay.operation->phase==RuntimeOperationPhase::Revoked &&
        !replay.state.desired.connected && f.storage->writes==writes,"revoked workflow replay revived an effect or desired intent");
}
void workflowInternalOriginPreservation() {
    for(const auto childKind:{RuntimeOperationKind::AccountSwitch,RuntimeOperationKind::Stop,RuntimeOperationKind::Start}) {
        StateFixture f;
        const auto parent=f.admission->beginWorkflow(f.ticket(),"workflow-origin-parent",0U,workflowDigest);
        expect(parent.accepted(),"workflow origin parent admission failed");
        const auto unrelated=f.admission->beginWorkflow(f.ticket(),"workflow-origin-unrelated",parent.state.revision,otherWorkflowDigest);
        expect(unrelated.accepted(),"unrelated workflow origin fixture failed");
        auto child=childKind==RuntimeOperationKind::Start?request("workflow-origin-child",unrelated.state.revision):
            stopRequest("workflow-origin-child",unrelated.state.revision);
        child.workflowOrigin=parent.operation->token;
        const auto admitted=childKind==RuntimeOperationKind::Start?f.admission->explicitStart(f.ticket(),child):
            f.admission->revoke(f.ticket(),child,childKind);
        const auto* preserved=findRuntimeOperation(admitted.state,parent.operation->token.operationId);
        const auto* revoked=findRuntimeOperation(admitted.state,unrelated.operation->token.operationId);
        expect(admitted.accepted() && preserved && preserved->token==parent.operation->token &&
            preserved->phase==RuntimeOperationPhase::Queued && revoked && revoked->phase==RuntimeOperationPhase::Revoked &&
            admitted.state.cancelEpoch==parent.state.cancelEpoch+1U &&
            !f.admission->canContinue(f.ticket(),preserved->token),
            "internal transition failed to preserve only its exact queued parent without native authority");
        const auto childBytes=f.storage->bytes; const auto childWrites=f.storage->writes;
        const auto childReplay=childKind==RuntimeOperationKind::Start?f.admission->explicitStart(f.ticket(),child):
            f.admission->revoke(f.ticket(),child,childKind);
        expect(childReplay.accepted() && childReplay.replayed && f.storage->bytes==childBytes && f.storage->writes==childWrites,
            "child replay required current origin epoch or repeated the internal transition");
        const auto finished=f.admission->finishWorkflow(f.ticket(),parent.operation->token,RuntimeOperationPhase::Succeeded);
        expect(finished.accepted() && finished.operation->phase==RuntimeOperationPhase::Succeeded &&
            finished.state.desired==admitted.state.desired && finished.state.cancelEpoch==admitted.state.cancelEpoch &&
            (childKind!=RuntimeOperationKind::Start || f.admission->canContinue(f.ticket(),admitted.operation->token)),
            "parent completion rejected its preserved old epoch or changed the child intent");
    }
    StateFixture wrong;
    const auto parent=wrong.admission->beginWorkflow(wrong.ticket(),"workflow-origin-refusal",0U,workflowDigest);
    expect(parent.accepted(),"invalid-origin fixture parent admission failed");
    const auto bytes=wrong.storage->bytes; const auto writes=wrong.storage->writes;
    for(unsigned field=0U;field!=4U;++field) {
        auto child=stopRequest("workflow-origin-forged-"+std::to_string(field),parent.state.revision);
        child.workflowOrigin=parent.operation->token;
        switch(field) {
        case 0U: child.workflowOrigin->operationId="foreign-workflow"; break;
        case 1U: ++child.workflowOrigin->cancelEpoch; break;
        case 2U: ++child.workflowOrigin->desiredRevision; break;
        case 3U: child.workflowOrigin->kind=RuntimeOperationKind::Start; break;
        }
        expect(wrong.admission->revoke(wrong.ticket(),child).error==RuntimeStateError::Revoked &&
            wrong.storage->bytes==bytes && wrong.storage->writes==writes,
            "forged internal workflow origin mutated the journal");
    }
    auto external=stopRequest("workflow-origin-admin",parent.state.revision);
    external.workflowOrigin=parent.operation->token;
    expect(wrong.admission->revoke(wrong.ticket(),external,RuntimeOperationKind::AdministratorStop).error==RuntimeStateError::InvalidRequest &&
        wrong.storage->bytes==bytes && wrong.storage->writes==writes,"administrator Stop accepted an internal parent-preservation origin");
    auto internal=stopRequest("workflow-origin-own-stop",parent.state.revision);
    internal.workflowOrigin=parent.operation->token;
    const auto transitioned=wrong.admission->revoke(wrong.ticket(),internal);
    expect(transitioned.accepted(),"exact internal Stop origin refused");
    auto oldEpoch=request("workflow-origin-second-child",transitioned.state.revision);
    oldEpoch.workflowOrigin=parent.operation->token;
    expect(wrong.admission->explicitStart(wrong.ticket(),oldEpoch).error==RuntimeStateError::Revoked,
        "old workflow origin epoch authorized another fresh native Start");
    const auto stopped=wrong.admission->revoke(wrong.ticket(),stopRequest("workflow-origin-public-stop",transitioned.state.revision));
    expect(stopped.accepted() && findRuntimeOperation(stopped.state,parent.operation->token.operationId)->phase==RuntimeOperationPhase::Revoked &&
        wrong.admission->finishWorkflow(wrong.ticket(),parent.operation->token,RuntimeOperationPhase::Succeeded).error==RuntimeStateError::Revoked,
        "ordinary Stop failed to revoke the parent preserved across an earlier internal transition");

    StateFixture restored;
    const auto beforeRestart=restored.admission->beginWorkflow(restored.ticket(),"workflow-origin-reconstructed",0U,workflowDigest);
    expect(beforeRestart.accepted(),"reconstructed-origin fixture admission failed");
    restored.reconstruct();
    auto restoreStart=request("workflow-origin-implicit-start",beforeRestart.state.revision);
    restoreStart.workflowOrigin=beforeRestart.operation->token;
    const auto restoreBytes=restored.storage->bytes; const auto restoreWrites=restored.storage->writes;
    expect(restored.admission->explicitStart(restored.ticket(),restoreStart).error==RuntimeStateError::Revoked &&
        restored.storage->bytes==restoreBytes && restored.storage->writes==restoreWrites,
        "durable queued parent reconstructed implicit child Start authority");
}
void workflowCrashRecoveryAndRetiredIds() {
    bool crashed=false;
    StateFixture f([&](RuntimeCrashBoundary boundary) {
        if(boundary==RuntimeCrashBoundary::AfterCommit && !crashed) {
            crashed=true; throw std::runtime_error("workflow simulated crash after durable admission");
        }
    });
    try {
        (void)f.admission->beginWorkflow(f.ticket(),"workflow-crash",0U,workflowDigest);
        expect(false,"workflow simulated crash boundary was not reached");
    } catch(const std::runtime_error& e) {
        expect(std::string(e.what())=="workflow simulated crash after durable admission","workflow crash fixture failed before durable admission");
    }
    expect(crashed && f.storage->writes==1U,"workflow crash did not preserve exactly one admitted row");
    f.reconstruct();
    const auto recovered=f.admission->recover(f.ticket());
    expect(recovered.loaded() && findRuntimeOperation(recovered.state,"workflow-crash")->phase==RuntimeOperationPhase::OutcomeUnknown &&
        !recovered.state.desired.connected,"reconstruction did not classify incomplete workflow as outcome unknown");
    const auto recoveredWrites=f.storage->writes;
    const auto replay=f.admission->beginWorkflow(f.ticket(),"workflow-crash",0U,workflowDigest);
    expect(replay.accepted() && replay.replayed && replay.operation->phase==RuntimeOperationPhase::OutcomeUnknown &&
        f.storage->writes==recoveredWrites,"reconstruction re-admitted a crashed workflow effect");

    StateFixture retired;
    const auto anchor=retired.admission->beginWorkflow(retired.ticket(),"workflow-anchor",0U,workflowDigest);
    expect(anchor.accepted() && retired.admission->finishWorkflow(retired.ticket(),anchor.operation->token,
        RuntimeOperationPhase::Succeeded).accepted(),"retention anchor fixture failed");
    const auto old=retired.admission->beginWorkflow(retired.ticket(),"workflow-retired",2U,workflowDigest);
    expect(old.accepted() && retired.admission->finishWorkflow(retired.ticket(),old.operation->token,
        RuntimeOperationPhase::Succeeded).accepted(),"retired workflow fixture failed");
    for(unsigned i=0U;i<RuntimeOperationRetention+2U;++i) {
        const auto current=retired.admission->snapshot(retired.ticket());
        const auto queued=retired.admission->beginWorkflow(retired.ticket(),"workflow-retention-"+std::to_string(i),current.state.revision,workflowDigest);
        expect(queued.accepted() && retired.admission->finishWorkflow(retired.ticket(),queued.operation->token,
            RuntimeOperationPhase::Succeeded).accepted(),"workflow retention evicted live intent or blocked bounded completed work");
    }
    const auto current=retired.admission->snapshot(retired.ticket());
    const auto retiredWrites=retired.storage->writes;
    expect(current.loaded() && current.state.operations.size()<=RuntimeOperationRetention &&
        !findRuntimeOperation(current.state,"workflow-retired") &&
        retired.admission->beginWorkflow(retired.ticket(),"workflow-retired",0U,workflowDigest).error==RuntimeStateError::OutcomeUnknown &&
        retired.storage->writes==retiredWrites,"retired workflow ID escaped the durable no-repeat fence");
}
void workflowFailedPublicationAndOwnerFence() {
    StateFixture f;
    const auto queued=f.admission->beginWorkflow(f.ticket(),"workflow-write-failure",0U,workflowDigest);
    expect(queued.accepted(),"workflow publication failure fixture admission failed");
    f.storage->failWrite=true;
    const auto failed=f.admission->finishWorkflow(f.ticket(),queued.operation->token,RuntimeOperationPhase::Succeeded);
    expect(!failed.accepted() && failed.operation && failed.operation->phase==RuntimeOperationPhase::OutcomeUnknown,
        "failed workflow terminal commit invented successful effect proof");
    f.storage->failWrite=false;
    f.reconstruct();
    expect(f.admission->recover(f.ticket()).loaded(),"failed workflow publication recovery failed");
    const auto replay=f.admission->beginWorkflow(f.ticket(),"workflow-write-failure",0U,workflowDigest);
    expect(replay.accepted() && replay.replayed && replay.operation->phase==RuntimeOperationPhase::OutcomeUnknown,
        "failed workflow terminal publication allowed another effect after restart");
    const auto ticket=f.ticket(); const auto reads=f.storage->reads; const auto writes=f.storage->writes;
    f.owner.host->revoke();
    expect(f.admission->beginWorkflow(ticket,"workflow-old-owner",replay.state.revision,workflowDigest).error==RuntimeStateError::AdmissionDenied &&
        f.admission->finishWorkflow(ticket,queued.operation->token,RuntimeOperationPhase::Succeeded).error==RuntimeStateError::AdmissionDenied &&
        f.storage->reads==reads && f.storage->writes==writes,"revoked owner performed workflow journal I/O");
}
}
void runtimeWorkflowJournalTests() {
    workflowAdmissionAndCodec();
    workflowPreservesStartAndStopWins();
    workflowInternalOriginPreservation();
    workflowCrashRecoveryAndRetiredIds();
    workflowFailedPublicationAndOwnerFence();
}
