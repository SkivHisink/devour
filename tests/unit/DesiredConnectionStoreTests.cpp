#include "RuntimeStateTestFixture.h"
#include <array>
using namespace runtime_state_test;

namespace {
void desired() {
    StateFixture f;
    const auto token=f.start();
    auto s=f.admission->snapshot(f.ticket());
    expect(s.loaded() && s.state.revision==1U && s.state.desired.connected &&
        s.state.desired.operationId==token.operationId && s.state.operations.size()==1U && f.storage->writes==1U,
        "desired intent and operation were not one atomic commit");
    f.reconstruct();
    s=f.admission->recover(f.ticket());
    expect(s.loaded() && s.state.desired.connected &&
        s.state.operations.front().phase==RuntimeOperationPhase::OutcomeUnknown,
        "reconstruction lost intent or treated pending operation as fresh Start");
    expect(!f.admission->canContinue(f.ticket(),token) &&
        !f.admission->nativeBefore(f.ticket(),token).accepted(),"restart minted automatic fresh Start authority");

    for (const auto corruption: {0,1,2,3}) {
        StateFixture bad; (void)bad.start();
        if(corruption==0) bad.storage->bytes.resize(bad.storage->bytes.size()/2U);
        else if(corruption==1) bad.storage->bytes[bad.storage->bytes.size()/2U]^=0x80U;
        else if(corruption==2) bad.storage->unavailable=true;
        else bad.storage->bytes.clear();
        const auto oldBytes=bad.storage->bytes; const auto oldWrites=bad.storage->writes;
        bad.reconstruct();
        expect(!bad.admission->snapshot(bad.ticket()).loaded() &&
            !bad.admission->explicitStart(bad.ticket(),request("unsafe",corruption==3?0U:1U)).accepted() &&
            bad.storage->bytes==oldBytes && bad.storage->writes==oldWrites,
            "torn corrupt unavailable or removed committed store opened fresh authority");
    }
    StateFixture failed; failed.storage->failWrite=true;
    expect(!failed.admission->explicitStart(failed.ticket(),request("failed")).accepted() &&
        failed.storage->bytes.empty(),"failed first commit published an intent");
    auto invalid=request("invalid"); invalid.expectedReceipt->serviceGeneration=0U;
    expect(!failed.admission->explicitStart(failed.ticket(),invalid).accepted(),"incomplete expected receipt admitted");
    StateFixture lostCommit; lostCommit.storage->loseWriteReply=true;
    const auto unknownCommit=lostCommit.admission->explicitStart(lostCommit.ticket(),request("lost-commit"));
    expect(!unknownCommit.accepted() && lostCommit.storage->writes==1U,"lost commit reply granted native authority");
    lostCommit.storage->loseWriteReply=false; lostCommit.reconstruct();
    const auto unknownRecovered=lostCommit.admission->recover(lostCommit.ticket());
    expect(unknownRecovered.loaded() && unknownRecovered.state.operations.front().phase==RuntimeOperationPhase::OutcomeUnknown &&
        !lostCommit.admission->nativeBefore(lostCommit.ticket(),unknownRecovered.state.operations.front().token).accepted(),
        "lost commit reply reconstruction duplicated a native operation");
    StateFixture capacity;
    const std::string wide(256U,'"');
    for(unsigned i=0;i!=70U;++i) {
        const auto before=capacity.admission->snapshot(capacity.ticket());
        auto large=request("wide-"+std::to_string(i),before.state.revision);
        large.binding={wide,wide,wide,7U,wide,wide}; large.expectedReceipt->binding=large.binding;
        large.expectedReceipt->principalId=wide; large.expectedReceipt->machineId=wide;
        large.expectedReceipt->selectionId=wide; large.expectedReceipt->sessionId=wide;
        expect(capacity.admission->explicitStart(capacity.ticket(),large).accepted(),"valid bounded metadata exhausted atomic blob before pruning");
    }
    const auto full=capacity.admission->snapshot(capacity.ticket());
    const auto stopped=capacity.admission->revoke(capacity.ticket(),stopRequest("capacity-stop",full.state.revision));
    expect(stopped.accepted() && !stopped.state.desired.connected &&
        stopped.state.operations.size()<RuntimeOperationRetention && stopped.state.revokedThrough>=full.state.desired.revision &&
        runtimeOperationWasUsed(stopped.state,"wide-0"),"size retention blocked Stop or cleared revocation/retired IDs");
}
struct Crash final {};
void crash() {
    // Exact numbered commit cuts: Start commit, native-pending commit, terminal
    // commit. Native cuts are immediately before dispatch / immediately after
    // its return. Each reconstruction starts from the last atomic byte image.
    for(int point=0;point!=8;++point) {
        int commits=0; bool armed=true; int nativeCalls=0;
        StateFixture f([&](RuntimeCrashBoundary b) {
            if(b==RuntimeCrashBoundary::BeforeCommit) ++commits;
            const bool cut=(point==0 && commits==1 && b==RuntimeCrashBoundary::BeforeCommit) ||
                (point==1 && commits==1 && b==RuntimeCrashBoundary::AfterCommit) ||
                (point==2 && commits==2 && b==RuntimeCrashBoundary::BeforeCommit) ||
                (point==3 && commits==2 && b==RuntimeCrashBoundary::AfterCommit) ||
                (point==4 && b==RuntimeCrashBoundary::BeforeNative) ||
                (point==5 && b==RuntimeCrashBoundary::AfterNative) ||
                (point==6 && commits==3 && b==RuntimeCrashBoundary::BeforeCommit) ||
                (point==7 && commits==3 && b==RuntimeCrashBoundary::AfterCommit);
            if(armed && cut) { armed=false; throw Crash{}; }
        });
        std::optional<RuntimeOperationToken> token;
        try {
            token=f.start();
            const auto native=f.admission->nativeBefore(f.ticket(),*token);
            expect(native.accepted(),"native boundary refused admitted operation");
            ++nativeCalls;
            expect(f.admission->nativeAfter(f.ticket(),*token,receipt("start-1"),RuntimeOperationPhase::Succeeded,
                native.operation->nativeSequence).accepted(),
                "terminal proof did not commit");
        } catch(const Crash&) {}
        expect(!armed,"declared transaction/native crash point was not reached");
        f.reconstruct(); const auto recovered=f.admission->recover(f.ticket());
        expect(recovered.loaded(),"crash cut made atomic storage unreadable");
        if(!recovered.state.operations.empty()) {
            const auto& operation=recovered.state.operations.front();
            expect(terminalRuntimeOperation(operation.phase),"crash left replayable nonterminal operation");
            expect(operation.phase==RuntimeOperationPhase::Succeeded || operation.phase==RuntimeOperationPhase::OutcomeUnknown,
                "crash invented terminal failure or success proof");
            expect(!f.admission->nativeBefore(f.ticket(),operation.token).accepted(),"crash reconstruction dispatched another Connect");
        }
        expect(nativeCalls<=1,"crash recovery duplicated native Connect");
        std::cout<<"PASS crash-cut "<<point<<'\n';
    }
    for(const auto reason:{RuntimeOperationKind::Stop,RuntimeOperationKind::Cancel,RuntimeOperationKind::AccountSwitch,
        RuntimeOperationKind::ExternalOwnerStop,RuntimeOperationKind::AdministratorStop,RuntimeOperationKind::Uninstall}) {
        for(int point=0;point!=8;++point) {
            int commits=0; bool armed=false,cutReached=false; int nativeCalls=0;
            StateFixture f([&](RuntimeCrashBoundary b) {
                if(!armed) return;
                if(b==RuntimeCrashBoundary::BeforeCommit) ++commits;
                const bool cut=(point==0 && commits==1 && b==RuntimeCrashBoundary::BeforeCommit) ||
                    (point==1 && commits==1 && b==RuntimeCrashBoundary::AfterCommit) ||
                    (point==2 && commits==2 && b==RuntimeCrashBoundary::BeforeCommit) ||
                    (point==3 && commits==2 && b==RuntimeCrashBoundary::AfterCommit) ||
                    (point==4 && b==RuntimeCrashBoundary::BeforeNative) ||
                    (point==5 && b==RuntimeCrashBoundary::AfterNative) ||
                    (point==6 && commits==3 && b==RuntimeCrashBoundary::BeforeCommit) ||
                    (point==7 && commits==3 && b==RuntimeCrashBoundary::AfterCommit);
                if(cut) { armed=false; cutReached=true; throw Crash{}; }
            });
            const auto oldStart=f.start(); armed=true;
            try {
                const auto revoked=f.admission->revoke(f.ticket(),stopRequest("revoke",1U),reason);
                expect(revoked.accepted(),"revocation boundary did not commit");
                const auto native=f.admission->nativeBefore(f.ticket(),revoked.operation->token);
                expect(native.accepted(),"revocation native boundary refused");
                ++nativeCalls;
                expect(f.admission->nativeAfter(f.ticket(),revoked.operation->token,{},RuntimeOperationPhase::Succeeded,
                    native.operation->nativeSequence).accepted(),
                    "revocation terminal cleanup proof refused");
            } catch(const Crash&) {}
            expect(cutReached,"declared revocation crash cut was not reached");
            f.reconstruct(); const auto recovered=f.admission->recover(f.ticket());
            expect(recovered.loaded(),"revocation crash made atomic state unreadable");
            for(const auto& operation:recovered.state.operations)
                expect(terminalRuntimeOperation(operation.phase),"revocation crash left replayable operation");
            if(point!=0) {
                expect(!recovered.state.desired.connected && recovered.state.revokedThrough>=oldStart.desiredRevision &&
                    !f.admission->recoverExact(f.ticket(),receipt(oldStart.operationId)).accepted(),
                    "committed revocation was lost across crash reconstruction");
            }
            expect(!f.admission->nativeBefore(f.ticket(),oldStart).accepted() && nativeCalls<=1,
                "revocation crash restored old Start authority");
            std::cout<<"PASS revocation-crash-cut "<<static_cast<unsigned>(reason)<<':'<<point<<'\n';
        }
    }
    for(int point=0;point!=10;++point) {
        int commits=0,nativeCalls=0; bool armed=true;
        StateFixture f([&](RuntimeCrashBoundary boundary) {
            if(boundary==RuntimeCrashBoundary::BeforeCommit) ++commits;
            const bool cut=(point==0 && commits==1 && boundary==RuntimeCrashBoundary::BeforeCommit) ||
                (point==1 && commits==1 && boundary==RuntimeCrashBoundary::AfterCommit) ||
                (point==2 && commits==2 && boundary==RuntimeCrashBoundary::BeforeCommit) ||
                (point==3 && commits==2 && boundary==RuntimeCrashBoundary::AfterCommit) ||
                (point==4 && boundary==RuntimeCrashBoundary::BeforeNative) ||
                (point==5 && boundary==RuntimeCrashBoundary::AfterNative) ||
                (point==6 && commits==3 && boundary==RuntimeCrashBoundary::BeforeCommit) ||
                (point==7 && commits==3 && boundary==RuntimeCrashBoundary::AfterCommit) ||
                (point==8 && commits==4 && boundary==RuntimeCrashBoundary::BeforeCommit) ||
                (point==9 && commits==4 && boundary==RuntimeCrashBoundary::AfterCommit);
            if(armed && cut) {armed=false; throw Crash{};}
        });
        auto reserve=receipt("promotion-crash"); reserve.selectionId="test-reserve";
        try {
            const auto token=f.start("promotion-crash");
            const auto native=f.admission->nativeBefore(f.ticket(),token,"promote_standby",reserve.selectionId);
            expect(native.accepted(),"promotion crash native boundary refused"); ++nativeCalls;
            expect(f.admission->nativeAfter(f.ticket(),token,{},RuntimeOperationPhase::Queued,native.operation->nativeSequence,
                RuntimeNativeOutcome::Succeeded).accepted(),"promotion crash checkpoint refused");
            expect(f.admission->settlePromotion(f.ticket(),token,reserve,native.operation->nativeSequence).accepted(),
                "promotion crash settlement refused");
        } catch(const Crash&) {}
        expect(!armed,"declared promotion transaction/native crash point was not reached");
        f.reconstruct(); const auto recovered=f.admission->recover(f.ticket());
        expect(recovered.loaded(),"promotion crash made atomic state unreadable");
        for(const auto& operation:recovered.state.operations)
            expect(terminalRuntimeOperation(operation.phase),"promotion crash left nonterminal replay authority");
        const auto adopted=f.admission->recoverExact(f.ticket(),reserve);
        if(point>=3) {
            expect(adopted.accepted() && adopted.operation->receipt==reserve &&
                !f.admission->canContinue(f.ticket(),adopted.operation->token) &&
                !f.admission->nativeBefore(f.ticket(),adopted.operation->token).accepted(),
                "promotion crash exact discovery lost bound reserve or minted native Start");
        } else expect(!adopted.accepted(),"promotion crash adopted a reserve without committed boundary context");
        expect(nativeCalls<=1,"promotion crash recovery duplicated native promotion");
        std::cout<<"PASS promotion-crash-cut "<<point<<'\n';
    }
}
}
int main(int argc,char** argv) {
    try { expect(argc==2,"exact mode required"); const std::string mode=argv[1];
        if(mode=="desired") desired(); else if(mode=="crash") crash(); else throw std::runtime_error("unknown mode");
        std::cout<<"PASS "<<mode<<'\n'; return 0;
    } catch(const std::exception& e) { std::cerr<<"FAIL "<<e.what()<<'\n'; return 1; }
}
