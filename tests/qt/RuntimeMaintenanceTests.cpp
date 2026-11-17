#include "../helpers/RuntimeControlFixture.h"
#include "runtime/windows/WindowsRuntimeMaintenance.h"
#include <QSettings>
#include <QTemporaryDir>
#include <iostream>
#include <stdexcept>

namespace {
using namespace runtime_control_test;
using namespace devour::runtime;

struct DrainFixture {
    SessionFixture f;
    std::size_t outstanding{};
    unsigned freezes{},flushes{};
    bool flushOkay{true};
    std::vector<std::uint8_t> checkpoint;
    WindowsRuntimeMaintenance maintenance{
        {[this] {
            ++freezes;f.server.freezeMutations();
            expect(f.runtime.state.admission->freezeForMaintenance(f.runtime.state.ticket()),"A3 maintenance freeze refused");
        },[this] { return outstanding+f.server.pendingCommands(); },[this] {
            ++flushes;
            checkpoint=encodeRuntimeState(f.runtime.snapshot());
            return flushOkay && checkpoint==f.runtime.state.storage->bytes;
        }},100};
    QJsonObject call(const QString& command,const QString& id={},QJsonObject params={})
    {
        const auto before=f.runtime.snapshot().revision;
        const auto result=f.call(command,id,std::move(params));
        if(f.runtime.snapshot().revision!=before) maintenance.dirty();
        return result;
    }
};
void upgradeDrain()
{
    {
        DrainFixture d;
        expect(d.call("connect","upgrade-start").value("ok").toBool(),"drain fixture Start failed");
        const auto before=d.f.runtime.snapshot();
        expect(d.f.server.receive(d.f.peer,d.f.client.request(request("connect","queued-before-drain",before.revision)),1000)==ControlError::None,
            "pre-drain Start not queued");
        d.maintenance.beginDrain(0);
        expect(d.maintenance.frozen() && d.f.server.mutationsFrozen() && d.freezes==1U,
            "drain failed to freeze typed admission before waiting");
        expect(d.maintenance.phase()==DrainPhase::Draining && d.flushes==0U,"drain flushed while queued work outstanding");
        expect(d.f.server.dispatchOne(1000),"pre-drain queue not serviced");
        const auto rejectedFrame=d.f.server.takeOutput(d.f.peer);
        const auto rejected=decode(rejectedFrame);
        expect(!rejected.value("ok").toBool() && rejected.value("error_code")==QJsonValue("busy"),
            "queued pre-drain mutation escaped dispatch-time freeze");
        expect(d.f.client.receive(rejectedFrame)==ControlError::Busy,"typed refusal failed to retire exact request correlation");
        expect(d.f.runtime.snapshot()==before && d.f.runtime.native->connects==1U,
            "drain mutated durable restore intent or dispatched second Start");
        d.maintenance.pump(1);
        expect(d.maintenance.phase()==DrainPhase::Flushed && d.flushes==1U &&
            decodeRuntimeState(d.checkpoint).state==before,"drain did not flush exact desired state plus full ledger");
        expect(d.call("runtime.status").value("ok").toBool(),"read-only status unavailable during completed drain");
        expect(d.f.server.receive(d.f.peer,encodeControlFrame(request("connect","late-start",before.revision)),1000)==ControlError::None,
            "new mutation admitted after drain");
        const auto late=decode(d.f.server.takeOutput(d.f.peer));
        expect(!late.value("ok").toBool() && late.value("error_code")==QJsonValue("busy") &&
            d.f.server.pendingCommands()==0U && d.f.runtime.native->connects==1U,
            "drain refusal lost typed correlation or admitted a new native mutation");
        d.maintenance.beginDrain(9999);d.maintenance.pump(9999);
        expect(d.freezes==1U && d.flushes==1U && d.f.runtime.snapshot()==before,"repeated drain extended/repeated checkpoint");
    }
    {
        runtime_state_test::StateFixture state;
        const auto token=state.start("maintenance-native");
        const auto pending=state.admission->nativeBefore(state.ticket(),token);
        expect(pending.accepted(),"pending boundary fixture failed");
        const auto bytes=state.storage->bytes;
        expect(state.admission->freezeForMaintenance(state.ticket()) &&
            !state.admission->canContinue(state.ticket(),token),"native Start/retry authority survived maintenance freeze");
        expect(!state.admission->nativeBefore(state.ticket(),token).accepted() &&
            !state.admission->nativeAfter(state.ticket(),token,runtime_state_test::receipt(token.operationId),
                RuntimeOperationPhase::Succeeded,pending.operation->nativeSequence).accepted(),
            "stale native completion/retry bypassed maintenance fence");
        expect(state.storage->bytes==bytes && state.admission->snapshot(state.ticket()).state.desired.connected,
            "freeze overwrote ledger or revoked restore intent");
        const auto replay=state.admission->explicitStart(state.ticket(),runtime_state_test::request(token.operationId));
        expect(replay.accepted() && replay.replayed && !state.admission->canContinue(state.ticket(),token),
            "retained replay during drain created fresh Start authority");
        auto fresh=runtime_state_test::request("new-maintenance-start",pending.state.revision);
        expect(!state.admission->explicitStart(state.ticket(),fresh).accepted(),"new A4 Start admitted past maintenance fence");
    }
    {
        DrainFixture d;
        expect(d.call("connect","atomic-drain-start").value("ok").toBool(),"atomic drain setup failed");
        d.maintenance.beginDrain(0);
        const auto before=d.f.runtime.snapshot();const auto bytes=d.f.runtime.state.storage->bytes;
        const auto batch=encodeControlFrame(request("connect","refused-in-invalid-batch",before.revision,{},"refused-first"))+
            encodeControlFrame(request("disconnect","stop-in-invalid-batch",before.revision,{},"stop-second"))+
            encodeControlFrame(request("status",{},before.revision,{{"unexpected",true}},"invalid-tail"));
        expect(d.f.server.receive(d.f.peer,batch,1000)==ControlError::InvalidRequest &&
            d.f.server.pendingCommands()==0U && d.f.server.takeOutput(d.f.peer).isEmpty() &&
            d.f.runtime.snapshot()==before && d.f.runtime.state.storage->bytes==bytes && d.f.runtime.native->disconnects==0U,
            "typed-invalid tail published a frozen refusal or admitted earlier Stop from an invalid batch");
    }
    {
        bool frozen{};std::size_t pending=1U;unsigned flushes{};
        WindowsRuntimeMaintenance m({[&]{frozen=true;},[&]{return pending;},[&]{++flushes;return true;}},10);
        m.beginDrain(100);m.beginDrain(109);m.pump(110);
        expect(frozen && m.phase()==DrainPhase::TimedOut && m.timedOut() && !flushes,"drain wait/deadline not bounded");
        pending=0;m.dirty();m.pump(111);
        expect(m.frozen() && flushes==1U,"late Stop checkpoint unreachable after timeout");
        WindowsRuntimeMaintenance failed({[]{},[]{return 0U;},[]{return false;}},10);
        failed.beginDrain(0);expect(failed.phase()==DrainPhase::FlushFailed && failed.frozen(),"failed flush advertised completion");
        unsigned unsafeFlushes{};
        WindowsRuntimeMaintenance freezeFailed({[]{throw std::runtime_error("freeze refused");},[]{return 0U;},[&]{++unsafeFlushes;return true;}},10);
        freezeFailed.beginDrain(0);freezeFailed.pump(1);
        expect(freezeFailed.phase()==DrainPhase::FlushFailed && !unsafeFlushes,"failed admission freeze allowed a later false flush completion");
    }
    {
        unsigned flushes{};WindowsRuntimeMaintenance* self{};
        WindowsRuntimeMaintenance m({[]{},[]{return 0U;},[&]{++flushes;if(flushes==1U)self->dirty();return true;}},10);
        self=&m;m.beginDrain(0);
        expect(m.phase()==DrainPhase::Draining && flushes==1U,"nested Stop made stale flush look complete");
        m.pump(1);expect(m.phase()==DrainPhase::Flushed && flushes==2U,"dirty flush not bounded and rechecked");
    }
    std::cout<<"drain: typed enqueue+dispatch freeze; A4 native fence; exact ledger flush; deadline/failure/reentrant checkpoint\n";
}
void stopDuringDrain()
{
    for(unsigned when=0;when<3;++when) for(bool cancel:{false,true}) {
        DrainFixture d;
        expect(d.call("connect","stop-target").value("ok").toBool(),"Stop fixture Start failed");
        const auto original=d.f.runtime.snapshot();
        const auto token=findRuntimeOperation(original,"stop-target")->token;
        if(when!=0U) {d.outstanding=when==1U?1U:0U;d.maintenance.beginDrain(10);}
        const auto verb=cancel?QString("operation.cancel"):QString("disconnect");
        const auto params=cancel?QJsonObject{{"operation_id","stop-target"}}:QJsonObject{};
        const auto stopped=d.call(verb,"stop-during-upgrade",params);
        expect(stopped.value("ok").toBool() && !d.f.runtime.snapshot().desired.connected &&
            d.f.runtime.native->disconnects==1U && !d.f.runtime.native->protection,
            "authenticated Stop/targeted Cancel failed to open internet and revoke restore intent");
        if(when==0U)d.maintenance.beginDrain(10);
        d.outstanding=0;d.maintenance.pump(11);
        expect(d.maintenance.frozen() && d.maintenance.phase()==DrainPhase::Flushed &&
            !decodeRuntimeState(d.checkpoint).state.desired.connected,"drain flushed stale connected restore intent after Stop");
        const auto stoppedBytes=d.f.runtime.state.storage->bytes;
        const auto replay=d.f.transact(request(verb,"stop-during-upgrade",0U,params));
        expect(replay.value("ok").toBool() && d.f.runtime.native->disconnects==1U &&
            stoppedBytes==d.f.runtime.state.storage->bytes,"lost Stop reply replay repeated native effect or changed ledger");
        expect(!d.f.runtime.state.admission->nativeBefore(d.f.runtime.state.ticket(),token).accepted(),
            "stale Start callback won after drain Stop");
        d.f.server.detach(d.f.peer);d.f.client.detach();
        expect(!d.f.runtime.snapshot().desired.connected,"reply loss/detach restored revoked intent");
    }
    {
        DrainFixture d;expect(d.call("connect","lane-start").value("ok").toBool(),"priority fixture Start failed");
        for(unsigned i=0;i<64U;++i)
            expect(d.f.server.receive(d.f.peer,encodeControlFrame(request("status",{},d.f.runtime.snapshot().revision,{},QString("query-%1").arg(i))),1000)==ControlError::None,
                "normal lane saturation fixture failed");
        d.maintenance.beginDrain(0);
        const auto stop=request("disconnect","priority-stop",d.f.runtime.snapshot().revision);
        expect(d.f.server.receive(d.f.peer,encodeControlFrame(stop),1000)==ControlError::None && d.f.server.dispatchOne(1000),
            "full normal lane blocked independent Stop lane during drain");
        expect(!d.f.runtime.snapshot().desired.connected && !d.f.runtime.native->protection && d.f.runtime.native->disconnects==1U,
            "Stop did not precede drain/status backlog");
        d.f.server.detach(d.f.peer);d.maintenance.dirty();d.maintenance.pump(1);
        expect(d.maintenance.phase()==DrainPhase::Flushed && !decodeRuntimeState(d.checkpoint).state.desired.connected,
            "lost priority reply/detach blocked revoked-state flush");
    }
    std::cout<<"Stop/target Cancel: before+during+after drain; independent lane; stale callbacks; lost replies; restore=false\n";
}
}
int main(int argc,char** argv)
{
    QCoreApplication app(argc,argv);QTemporaryDir temp;
    if(!temp.isValid())return 2;
    QCoreApplication::setOrganizationName("DevourA6Inert");QCoreApplication::setApplicationName("Maintenance");
    QSettings::setDefaultFormat(QSettings::IniFormat);QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,temp.path());
    try {
        expect(argc==2,"exact selector required");const std::string selector=argv[1];
        if(selector=="upgrade-drain")upgradeDrain();else if(selector=="stop-during-drain")stopDuringDrain();else throw std::runtime_error("unknown selector");
        std::cout<<"PASS "<<selector<<" (inert actual A3/A4/A5; native A12 NOT_EXECUTED)\n";return 0;
    } catch(const std::exception& e) {std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}
}
