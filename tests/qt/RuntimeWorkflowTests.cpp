#include "../helpers/RuntimeControlFixture.h"
#include "client_runtime/RuntimeCommands.h"
#include <QCoreApplication>
#include <QDateTime>
#include <QSettings>
#include <QTemporaryDir>
#include <iostream>
#include <stdexcept>
using namespace runtime_control_test;
using namespace devour::client_runtime;
void runAccountWorkflows();
void runProtectionWorkflows();
void runSplitWorkflows();
void runLocalNetworkWorkflows();
void runPresentationWorkflows();
void runtimeWorkflowJournalTests();
void runRuntimeCommandSafetyTests();
namespace {
RuntimeCommandRequest command(RuntimeFixture& f,const QString& name,const QString& id,QJsonObject parameters={})
{ return {name,id,f.snapshot().revision,parameters,{}, {},false,"held-fixture-peer",QDateTime::currentMSecsSinceEpoch()+5000}; }
void ordinaryConnectProtocolAlias()
{
    RuntimeFixture f;
    ControlRequest start;start.command="connect";start.operationId="ordinary-public-protocol";
    start.expectedRevision=f.snapshot().revision;start.parameters={{"protocol","wireguard"}};
    const auto admitted=f.adapter->dispatch(start);
    expect(admitted.accepted(),"ordinary Connect refused the listed public protocol code");
    waitUntil([&]{return f.native->connects.load()==1;},"ordinary public-protocol Connect did not reach backend");
    waitUntil([&]{const auto observed=f.controller->runtimeQuery(start.operationId.toStdString());return observed.accepted() && observed.operation->phase!=RuntimeOperationPhase::Queued && observed.operation->phase!=RuntimeOperationPhase::NativePending;},"ordinary public-protocol receipt did not settle");
    const auto observed=f.controller->runtimeQuery(start.operationId.toStdString());
    expect(observed.accepted() && observed.operation->phase==RuntimeOperationPhase::Succeeded && observed.operation->receipt==observed.operation->token.expectedReceipt,
        "ordinary public protocol Connect did not retain its exact receipt");
}
void routeWorkflows()
{
    ordinaryConnectProtocolAlias();
    RuntimeFixture f;
    auto& commands=f.adapter->workflows();
    auto req=command(f,"protocol.select","protocol-exact",{{"protocol","wireguard"}});
    auto result=commands.execute(req);
    expect(result.accepted(),"actual protocol transaction was not admitted");
    waitUntil([&] { return f.native->connects.load()==1; },"protocol command never reached actual existing agent adapter");
    waitUntil([&] { return commands.query(req.operationId).status!=RuntimeCommandStatus::Pending; },"exact protocol intent never settled");
    expect(commands.query(req.operationId).status==RuntimeCommandStatus::Completed,"exact matching protocol receipt not completed");
    expect(f.snapshot().desired.connected && f.snapshot().desired.operationId==req.operationId.toStdString(),"protocol success did not preserve exact durable desired intent");
    const auto connects=f.native->connects.load();
    auto bad=command(f,"protocol.select","protocol-bad",{{"protocol","unsupported-protocol"}});
    auto rejected=commands.execute(bad);
    expect(rejected.status==RuntimeCommandStatus::Rejected || rejected.status==RuntimeCommandStatus::InvalidRequest,"invalid protocol reported success from old Online");
    expect(f.native->connects==connects && f.controller->online(),"rejected protocol switched or disconnected old route");
    auto stale=command(f,"entry.select","route-stale",{{"entry_id",QString::fromStdString(selectedBinding().route)}});
    stale.expectedRevision=0;
    expect(commands.execute(stale).status==RuntimeCommandStatus::StaleRevision,"stale route CAS reached backend");
    const auto replay=commands.execute(req);
    expect(replay.status==RuntimeCommandStatus::Completed && f.native->connects==connects,"same exact intent replay reconnected");
    std::cout<<"CHECK actual protected protocol transaction, exact receipt, rejected old Online, stale CAS and replay\n";
}
void intentCompletion()
{
    runtimeWorkflowJournalTests();
    runRuntimeCommandSafetyTests();
    {
        RuntimeFixture f;f.native->proof=NativeObservation::Proof::GenericOnline;
        auto req=command(f,"entry.select","generic-not-proof",{{"entry_id",QString::fromStdString(selectedBinding().route)}});
        auto result=f.adapter->workflows().execute(req);
        if(!result.accepted())std::cerr<<"intent initial status="<<int(result.status)<<" reason="<<result.reason.toStdString()<<"\n";
        expect(result.accepted() || result.status==RuntimeCommandStatus::OutcomeUnknown,"generic receipt intent not safely admitted");
        waitUntil([&] { return f.native->connects.load()>0; },"generic-online test did not execute real lower adapter");
        expect(f.adapter->workflows().query(req.operationId).status!=RuntimeCommandStatus::Completed,"generic Online completed exact route intent without receipt");
        const auto stopped=f.adapter->dispatch(ControlRequest{.operationId="stop-wins",.expectedRevision=f.snapshot().revision,.command="disconnect"});
        expect(stopped.accepted() && !f.snapshot().desired.connected,"ordinary Stop failed to revoke desired route intent");
        expect(f.adapter->workflows().query(req.operationId).status!=RuntimeCommandStatus::Completed,"stopped route intent completed from old Online");
    }
    {
        RuntimeFixture f;f.native->proof=NativeObservation::Proof::WrongOperation;
        auto req=command(f,"protocol.select","wrong-operation",{{"protocol","wireguard"}});
        (void)f.adapter->workflows().execute(req);
        waitUntil([&] { return f.native->connects.load()>0; },"wrong receipt test did not execute lower adapter");
        expect(f.adapter->workflows().query(req.operationId).status!=RuntimeCommandStatus::Completed,"another operation receipt completed failed switch");
    }
    std::cout<<"CHECK generic Online/wrong operation never completes intent; Stop revokes desired; durable workflow replay/crash fence\n";
}
}
int main(int argc,char** argv)
{
    QCoreApplication app(argc,argv);QTemporaryDir root;
    if(!root.isValid())return 2;
    QCoreApplication::setOrganizationName("DevourA10Tests");QCoreApplication::setApplicationName("RuntimeWorkflows");
    QSettings::setDefaultFormat(QSettings::IniFormat);QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,root.path());
    QSettings::setPath(QSettings::IniFormat,QSettings::SystemScope,root.path());
    try {
        if(argc!=2)throw std::runtime_error("one exact workflow selector required");
        const QString selector=QString::fromLocal8Bit(argv[1]);
        if(selector=="account-key-workflows")runAccountWorkflows();
        else if(selector=="route-protocol-workflows")routeWorkflows();
        else if(selector=="protection-workflows")runProtectionWorkflows();
        else if(selector=="split-workflows")runSplitWorkflows();
        else if(selector=="local-network-workflows")runLocalNetworkWorkflows();
        else if(selector=="presentation-workflows")runPresentationWorkflows();
        else if(selector=="intent-matched-completion")intentCompletion();
        else throw std::runtime_error("unknown selector");
        std::cout<<"PASS "<<selector.toStdString()<<" (actual services with inert lower transports; native A12 NOT_EXECUTED)\n";return 0;
    }catch(const std::exception& e){std::cerr<<"FAIL "<<e.what()<<'\n';return 1;}
}
