#include "app/RemoteRuntimeAdapter.h"
#include "app/ApplicationController.h"
#include "control/RuntimePresentationSnapshot.h"
#include "../helpers/RuntimeControlFixture.h"
#include <QCryptographicHash>
#include <QDirIterator>
#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLocale>
#include <QMetaMethod>
#include <QMetaProperty>
#include <QRegularExpression>
#include <QSettings>
#include <QTemporaryDir>
#include <QTimer>
#include <QTranslator>
#include <iostream>
#include <limits>
#include <QDateTime>

#if defined(QT_GUI_LIB) || defined(QT_QML_LIB) || defined(QT_QUICK_LIB) || defined(QT_WIDGETS_LIB)
#error "A7 presentation contracts require pure QtCore models"
#endif
namespace {
using namespace runtime_control_test;
using namespace devour::app;
struct PresentationRuntimeFixture {
    runtime_state_test::StateFixture state;
    std::shared_ptr<NativeObservation> native=std::make_shared<NativeObservation>();
    std::unique_ptr<ApplicationController> controller;
    std::unique_ptr<A4RuntimeControlAdapter> adapter;
    PresentationRuntimeFixture() {
        expect(state.ticket().run([&] {
            controller=std::make_unique<ApplicationController>(
                [value=native] {return std::make_unique<FixtureLifecycle>(value);},
                [value=native](agent::LocalAgentVpnProfileBinding) {return std::make_unique<FixtureNative>(value);},persistence());
            controller->setForeignVpnSourceForTesting([] {return QString{};});
            controller->configureRuntimeIntent(state.admission,[this] {return state.ticket();},[value=native] {return value->receipt();});
        }),"A3 refused presentation source composition");
        controller->startClientLifecycle(false);
        waitUntil([&] {return controller->clientProfileReady() && !controller->clientLifecycleBusy();},"inert source did not become ready");
        adapter=std::make_unique<A4RuntimeControlAdapter>(*controller,[this] {return state.ticket();},
            [this](const std::string& id,const QJsonObject&) -> std::optional<RuntimeConnectionReceipt> {
                ++native->receiptPreparations;
                RuntimeConnectionReceipt receipt{id,selectedBinding(),controller->runtimeNextRequestGeneration(),
                    controller->runtimeCoreGeneration(),13U,"fixture-principal","fixture-machine",selectedBinding().route,"fixture-session"};
                const std::lock_guard lock(native->mutex);native->expected=receipt;return receipt;
            });
    }
    RuntimeStateSnapshot snapshot() {
        const auto result=state.admission->snapshot(state.ticket());expect(result.loaded(),"A4 durable state unavailable");return result.state;
    }
};
struct RemoteSession {
    PresentationRuntimeFixture runtime;
    PeerFixture frontend,runtimePeer{RuntimePeerRole::Runtime};
    ClientControlServer server;
    ClientControlServer::PeerId peer{};
    std::unique_ptr<RemoteRuntimeAdapter> remote;
    explicit RemoteSession(ControlServerLimits limits={}) : server(*runtime.adapter,frontend.policy.principal,"boot-a7",limits) {
        const auto attached=server.attach(frontend.verify());expect(attached.has_value(),"authenticated A7 frontend did not attach");peer=*attached;
        remote=std::make_unique<RemoteRuntimeAdapter>(runtimePeer.verify(),frontend.policy.principal,
            [this](const QByteArray& bytes) {return server.receive(peer,bytes,1000)==ControlError::None;},[] {return 1000;});
    }
    void pump() {
        for(unsigned round=0;round<256U;++round) {
            bool progress=false;
            while(server.dispatchOne(1000))progress=true;
            for(auto bytes=server.takeOutput(peer);!bytes.isEmpty();bytes=server.takeOutput(peer)) {progress=true;(void)remote->receive(bytes);}
            if(!progress)return;
        }
        throw std::runtime_error("remote pump failed its finite in-process bound");
    }
    void open(bool watch=false) {
        expect(remote->begin(),"remote did not negotiate through actual A5 client/server");pump();
        expect(remote->requestStatus(watch),"remote did not request runtime status");pump();
    }
};
QString source(const QString& relative) {
    QFile file(QString::fromUtf8(DEVOUR_REMOTE_SOURCE_ROOT)+"/"+relative);expect(file.open(QIODevice::ReadOnly),"source-backed property contract unavailable");
    return QString::fromUtf8(file.readAll());
}
unsigned childParity(QObject* actual,const char* header) {
    const auto text=source(QStringLiteral("app/")+QString::fromLatin1(header));
    const QRegularExpression expression(QStringLiteral("Q_PROPERTY\\s*\\((.*?)\\)"),QRegularExpression::DotMatchesEverythingOption);
    auto properties=expression.globalMatch(text);unsigned count=0;
    while(properties.hasNext()) {
        const auto tokens=properties.next().captured(1).simplified().split(' ');expect(tokens.size()>=4,"source property grammar changed");
        const auto type=tokens.at(0).toLatin1(),name=tokens.at(1).toLatin1();const auto index=actual->metaObject()->indexOfProperty(name.constData());
        if(index<0)std::cerr<<"missing child "<<header<<":"<<name.constData()<<'\n';
        expect(index>=0,"remote child lacks current property");const auto property=actual->metaObject()->property(index);
        const auto notify=tokens.indexOf("NOTIFY");
        expect(property.metaType()==QMetaType::fromName(type) && property.isWritable()==tokens.contains("WRITE") &&
            property.isConstant()==tokens.contains("CONSTANT") && (notify<0?!property.hasNotifySignal():property.notifySignal().name()==tokens.at(notify+1).toLatin1()),
            "remote child type/writability/CONSTANT/NOTIFY differs");++count;
    }
    expect(actual->metaObject()->propertyCount()-QObject::staticMetaObject.propertyCount()==int(count),"remote child invented/dropped a current property");return count;
}
void compareValues(RemoteSession& f) {
    const auto& expected=ApplicationController::staticMetaObject;unsigned values=0,privateFields=0,localFields=0;
    for(int i=expected.propertyOffset();i<expected.propertyCount();++i) {
        const auto property=expected.property(i);if(property.metaType()==QMetaType::fromType<QObject*>())continue;
        if(QByteArray(property.name())=="clientProfileImportRequest") {
            expect(!f.remote->propertyAvailable(property.name()) && f.remote->metadataUnavailableReason(property.name())=="protected_output_required",
                "raw offline request document entered metadata");++privateFields;continue;
        }
        if (QByteArray(property.name()) == "openVpnLanProfileCaAndServerEkuOnly" ||
            QByteArray(property.name()) == "openVpnLanProfileInspecting") {
            expect(!f.remote->propertyAvailable(property.name()) && !f.remote->property(property.name()).toBool() &&
                f.remote->metadataUnavailableReason(property.name()) == QStringLiteral("local_file_inspection_required"),
                "local file inspection acquired a remote metadata value");
            ++localFields;
            continue;
        }
        if(!f.remote->propertyAvailable(property.name()))std::cerr<<"unavailable scalar "<<property.name()<<'\n';
        expect(f.remote->propertyAvailable(property.name()),"current scalar was silently omitted");
        const auto local=property.read(f.runtime.controller.get());const auto remote=f.remote->property(property.name());
        if(local!=remote)std::cerr<<"value mismatch "<<property.name()<<" local="<<local.toString().toStdString()<<" remote="<<remote.toString().toStdString()<<'\n';
        expect(local==remote,"current root scalar/list/map value parity failed");++values;
    }
    expect(values==111U && privateFields==1U && localFields==2U,"root value coverage changed without contract review");
    const auto compare=[&](QObject* local,QObject* remote) {
        expect(local && remote,"required current child source is absent");
        const auto* meta=local->metaObject();
        for(int i=meta->propertyOffset();i<meta->propertyCount();++i) {
            const auto property=meta->property(i);if(QByteArray(property.name())=="invite")continue;
            const auto expected=property.read(local),actual=remote->property(property.name());
            if(expected!=actual)std::cerr<<"child mismatch "<<meta->className()<<":"<<property.name()<<'\n';
            expect(expected==actual,"actual source child property value differs");
        }
    };
    compare(f.runtime.controller->metadataController(),f.remote->metadataController());
    compare(f.runtime.controller->devicesController(),f.remote->devicesController());
    compare(f.runtime.controller->localNetworkController(),f.remote->localNetworkController());
    compare(f.runtime.controller->subscriptionController(),f.remote->subscriptionController());
    compare(f.runtime.controller->diagnosticsController(),f.remote->diagnosticsController());
    compare(f.runtime.controller->protectionController(),f.remote->protectionController());
    compare(f.runtime.controller->updateController(),f.remote->updateController());
    compare(f.runtime.controller->updateDiscoveryController(),f.remote->updateDiscoveryController());
    compare(f.runtime.controller->windowsUsersController(),f.remote->windowsUsersController());
}
void propertyParity() {
    RemoteSession f;const auto& expected=ApplicationController::staticMetaObject;const auto* actual=f.remote->metaObject();unsigned count=0;
    for(int i=expected.propertyOffset();i<expected.propertyCount();++i) {
        const auto property=expected.property(i);const auto index=actual->indexOfProperty(property.name());
        expect(index>=0,"remote adapter lacks an actual current GUI property");const auto remote=actual->property(index);
        expect(remote.metaType()==property.metaType() && remote.isWritable()==property.isWritable() && remote.isConstant()==property.isConstant() &&
            remote.notifySignal().name()==property.notifySignal().name(),"remote root property type/writability/CONSTANT/NOTIFY differs");++count;
    }
    expect(count==124U && actual->propertyCount()==expected.propertyCount(),"root property contract count differs");
    unsigned children=0;
    const auto check=[&](QObject* model,const char* file){children+=childParity(model,file);};
    check(f.remote->keyPool(),"KeyPoolController.h");
    check(f.remote->keyPool()->property("installer").value<QObject*>(),"SelfHostedInstallerController.h");
    check(f.remote->metadataController(),"ClientMetadataController.h");check(f.remote->devicesController(),"ClientDevicesController.h");
    check(f.remote->localNetworkController(),"LocalNetworkController.h");check(f.remote->subscriptionController(),"ClientSubscriptionController.h");
    check(f.remote->diagnosticsController(),"DiagnosticsController.h");check(f.remote->protectionController(),"ProtectionController.h");
    check(f.remote->updateController(),"ClientUpdateController.h");check(f.remote->updateDiscoveryController(),"ClientUpdateDiscoveryController.h");
    check(f.remote->windowsUsersController(),"WindowsUsersController.h");expect(children==136U,"child property count differs");
    f.open();compareValues(f);
    expect(f.remote->submit("connect",{},"parity-start"),"property parity Start refused");f.pump();compareValues(f);
    f.remote->stop();f.pump();compareValues(f);
    QStringList localOrder,remoteOrder;
    QObject::connect(f.runtime.controller.get(),&ClientOrchestrator::presentationChanged,[&]{localOrder<<"presentation";});
    QObject::connect(f.runtime.controller.get(),&ClientOrchestrator::routeValidationContextChanged,[&]{localOrder<<"route";});
    QObject::connect(f.runtime.controller.get(),&ClientOrchestrator::connectionChanged,[&]{localOrder<<"connection";});
    QObject::connect(f.remote.get(),&RemoteRuntimeAdapter::presentationChanged,[&]{remoteOrder<<"presentation";});
    QObject::connect(f.remote.get(),&RemoteRuntimeAdapter::routeValidationContextChanged,[&]{remoteOrder<<"route";});
    QObject::connect(f.remote.get(),&RemoteRuntimeAdapter::connectionChanged,[&]{remoteOrder<<"connection";});
    expect(QMetaObject::invokeMethod(f.runtime.controller.get(),"connectionChanged") && QMetaObject::invokeMethod(f.remote.get(),"connectionChanged"),"signal comparator failed");
    expect(localOrder==remoteOrder && remoteOrder==QStringList{"presentation","route","connection"},"forwarded connection signal order differs");
    // Strict nested metadata and lossless optional types; injected private fields are never forwarded.
    auto raw=captureRuntimePresentation(*f.runtime.controller);auto models=raw.value("models").toObject();
    auto properties=raw.value("properties").toObject();
    properties.insert("standbyErrorCode",QStringLiteral("observation_failure"));
    properties.insert("standbyProofKind",QStringLiteral("bound_udp_dns"));
    properties.insert("standbyProofAgeMilliseconds",175.0);
    properties.insert("desktopRestorePending",true);
    properties.insert("protectionRecoveryBusy",true);
    properties.insert("nameRulesDnsState",static_cast<int>(ClientOrchestrator::NameRulesDnsState::PausedDnsUnavailable));
    const QJsonObject description{{"en", "Google via EU"}, {"ru", "Google via Moscow"}};
    properties.insert("entryServers", QJsonArray{QJsonObject{
        {"code", "fixture"}, {"countryCode", "de"}, {"pingHost", "entry.example.test"},
        {"descriptionTranslations", description}}});
    properties.insert("exits", QJsonObject{{"options", QJsonArray{QJsonObject{
        {"code", "fixture"}, {"pingHost", "2001:db8::1"},
        {"compatible", false},
        {"entryPings", QJsonArray{QJsonObject{{"entry", "fixture"}, {"rttMs", 42}}}},
        {"descriptionTranslations", description}}}}});
    raw.insert("properties",properties);
    models.insert("localNetworkController",QJsonObject{{"available",false},{"invite","synthetic-bearer"},{"private_key","synthetic-secret"}});
    models.insert("devicesController",QJsonObject{{"devices",QJsonArray{QJsonObject{{"id","public-id"},{"name","Public name"},{"private_key","synthetic-secret"}}}}});
    models.insert("protectionController",QJsonObject{{"generationValue",QJsonObject{{"$uint64","18446744073709551615"}}},
        {"recoveryRequired",true}});
    models.insert("diagnosticsController",QJsonObject{{"retentionUntil",QJsonObject{{"$date","2026-11-13T00:00:00.000Z"}}}});
    raw.insert("models",models);raw.insert("password","synthetic-secret");QJsonObject checked;
    expect(redactRuntimePresentation(raw,&checked),"valid metadata negative-control fixture rejected");
    const auto bytes=QJsonDocument(checked).toJson(QJsonDocument::Compact);
    expect(!bytes.contains("synthetic-bearer") && !bytes.contains("synthetic-secret") && !bytes.contains("private_key"),"private nested data escaped projection allowlist");
    expect(runtimePresentationModel(checked,"protectionController").value("generationValue").toULongLong()==std::numeric_limits<qulonglong>::max(),"uint64 metadata lost precision");
    expect(runtimePresentationModel(checked,"diagnosticsController").value("retentionUntil").metaType()==QMetaType::fromType<QDateTime>(),"date metadata lost QVariant type");
    expect(runtimePresentationProperties(localizeRuntimePresentation(checked)).value("standbyErrorCode").toString()==
        QStringLiteral("observation_failure"),"standby error code changed in the remote presentation");
    const auto projected = runtimePresentationProperties(checked);
    expect(projected.value("desktopRestorePending").toBool() && projected.value("protectionRecoveryBusy").toBool() &&
        runtimePresentationModel(checked,"protectionController").value("recoveryRequired").toBool(),
        "pending restore or protection recovery state was omitted from the wire projection");
    const auto entry = projected.value("entryServers").toList().value(0).toMap();
    const auto exit = projected.value("exits").toMap().value("options").toList().value(0).toMap();
    const auto sample = exit.value("entryPings").toList().value(0).toMap();
    expect(entry.value("countryCode").toString() == "de" &&
        entry.value("pingHost").toString() == "entry.example.test" &&
        exit.contains("compatible") && !exit.value("compatible").toBool() &&
        sample.value("entry").toString() == "fixture" &&
        sample.value("rttMs").toInt() == 42 && !exit.contains("pingHost"),
        "server directory metadata did not reach the detached frontend");
    expect(projected.value("standbyProofKind").toString()==QStringLiteral("bound_udp_dns") &&
        projected.value("standbyProofAgeMilliseconds").toDouble()==175.0,
        "reserve proof kind and age were lost across presentation projection");
    expect(runtimePresentationProperties(checked).value("nameRulesDnsState").toInt()==
        static_cast<int>(ClientOrchestrator::NameRulesDnsState::PausedDnsUnavailable),"DNS pause state lost across presentation projection");
    const auto descriptionTexts = [&](const QLocale& locale) {
        const QLocale previous;
        QLocale::setDefault(locale);
        const auto values = runtimePresentationProperties(localizeRuntimePresentation(checked));
        QLocale::setDefault(previous);
        return QStringList{
            values.value("entryServers").toList().value(0).toMap().value("description").toString(),
            values.value("exits").toMap().value("options").toList().value(0).toMap().value("description").toString()};
    };
    expect(descriptionTexts(QLocale("ru")) == QStringList{"Google via Moscow", "Google via Moscow"} &&
        descriptionTexts(QLocale("fr")) == QStringList{"Google via EU", "Google via EU"},
        "frontend locale or English fallback lost across the remote presentation");
    auto invalidDns = raw;
    auto invalidProperties = properties;
    invalidProperties.insert("nameRulesDnsState",4);
    invalidDns.insert("properties",invalidProperties);
    expect(!redactRuntimePresentation(invalidDns,&checked),"an unknown DNS state entered the presentation");
    auto invalidKind = raw;
    invalidProperties = properties;
    invalidProperties.insert("standbyProofKind",QStringLiteral("unknown"));
    invalidKind.insert("properties",invalidProperties);
    expect(!redactRuntimePresentation(invalidKind,&checked),"an unknown standby proof kind entered the presentation");
    auto invalidDirectory = raw;
    invalidProperties = properties;
    invalidProperties.insert("entryServers", QJsonArray{QJsonObject{{"pingHost", "bad.invalid:443"}}});
    invalidDirectory.insert("properties", invalidProperties);
    expect(!redactRuntimePresentation(invalidDirectory, &checked), "invalid ping target entered the presentation");
    models.insert("devicesController",QJsonObject{{"busy","not-a-bool"}});raw.insert("models",models);
    expect(!redactRuntimePresentation(raw,&checked),"wrong typed presentation was partially accepted");
    std::cout<<"CHECK "<<count<<" root / "<<children<<" child Q_PROPERTY; public values, protected request, nested rows/date/uint/privacy and signal order\n";
}
void remoteActions() {
    {
        RemoteSession f;f.open();expect(f.remote->submit("connect",{},"a7-exact-start"),"remote Start did not enter A5/A4");f.pump();
        expect(f.runtime.native->connects==1U && f.runtime.snapshot().desired.connected,"remote Start did not commit runtime intent");
        const auto first=f.runtime.snapshot();const auto* retained=findRuntimeOperation(first,"a7-exact-start");
        expect(retained && retained->admittedParameters && retained->admittedParameters->binding==selectedBinding(),"immutable admitted parameters lost");
        expect(f.remote->replayOperation("a7-exact-start"),"same-ID replay unavailable");f.pump();
        expect(f.runtime.native->connects==1U && f.runtime.snapshot().revision==first.revision,"replay duplicated native Connect or revision");
        expect(!f.remote->submit("connect",{{"protocol","different"}},"a7-exact-start") && f.remote->lastErrorCode()=="parameter_mismatch","changed replay accepted");
        expect(f.remote->queryOperation("a7-exact-start"),"exact query unavailable");f.pump();
        expect(f.remote->lastResponse().value("operation").toObject().value("operation_id")==QJsonValue("a7-exact-start") ||
            f.remote->lastResponse().contains("snapshot"),"query lost exact operation correlation");
        expect(f.remote->cancelOperation("a7-exact-start","a7-target-cancel"),"target Cancel unavailable");f.pump();
        const auto cancelled=f.runtime.snapshot();const auto* cancel=findRuntimeOperation(cancelled,"a7-target-cancel");
        expect(!cancelled.desired.connected && f.runtime.native->disconnects==1U && cancel && cancel->admittedParameters &&
            cancel->admittedParameters->targetOperationId=="a7-exact-start","Cancel lost captured target/current validated revision");
        expect(f.remote->submit("connect",{},"a7-newer"),"newer Start refused");f.pump();
        expect(f.remote->cancelOperation("a7-exact-start","a7-stale-cancel"),"stale target request did not reach typed path");f.pump();
        expect(f.remote->lastErrorCode()=="revoked" && f.runtime.snapshot().desired.operationId=="a7-newer" && f.runtime.snapshot().desired.connected,
            "old target cancelled newer desired intent");
        const auto disconnects=f.runtime.native->disconnects.load();f.remote->detach();f.server.detach(f.peer);
        expect(f.runtime.snapshot().desired.connected && f.runtime.native->disconnects==disconnects,"frontend detach performed Stop/revoke");
    }
    {
        RemoteSession f;f.runtime.native->proof=NativeObservation::Proof::GenericOnline;f.open();
        expect(f.remote->submit("connect",{},"a7-unknown"),"unknown-proof Start refused");f.pump();
        expect(f.remote->queryOperation("a7-unknown"),"unknown exact query refused");f.pump();
        expect(findRuntimeOperation(f.runtime.snapshot(),"a7-unknown")->phase==RuntimeOperationPhase::OutcomeUnknown && f.runtime.native->connects==1U,
            "generic Online became native operation proof");
        expect(f.remote->replayOperation("a7-unknown"),"unknown same-ID replay unavailable");f.pump();
        expect(f.runtime.native->connects==1U,"unknown replay started another native operation");
        expect(f.remote->queryOperation("never-used"),"missing-ID query refused locally");f.pump();
        expect(f.remote->lastErrorCode()=="not_found","missing-ID query synthesized completion");
    }
    {
        RemoteSession f;f.open();expect(f.remote->submit("connect",{},"a7-captured-ticket"),"captured ticket request not queued");
        f.runtime.state.owner.host->revoke();f.pump();
        expect(f.runtime.native->connects==0U && f.server.pendingCommands()==0U,"queued work borrowed a fresh owner ticket after revoke");
    }
    {
        RemoteSession f;f.open();expect(f.remote->submit("connect",{},"a7-drain-source"),"drain source Start refused");f.pump();
        f.server.freezeMutations();expect(f.remote->submit("connect",{},"a7-frozen-start"),"frozen Start did not reach actual typed refusal");f.pump();
        expect(f.remote->lastErrorCode()=="busy" && f.runtime.native->connects==1U,"maintenance freeze weakened");
        f.remote->stop();f.pump();expect(!f.runtime.snapshot().desired.connected && !f.runtime.native->protection,"frozen maintenance blocked owner Stop");
    }
    {
        RemoteSession f;f.open();f.runtime.native->waitForStop=true;QTimer timer;timer.setInterval(1);bool delivered=false;
        QObject::connect(&timer,&QTimer::timeout,[&] {
            if(!f.runtime.native->entered)return;timer.stop();delivered=true;f.remote->stop();f.pump();
        });timer.start();
        expect(f.remote->submit("connect",{},"a7-inflight"),"inflight Start queue refused");f.pump();timer.stop();
        expect(delivered && f.runtime.native->cancels>0U && !f.runtime.snapshot().desired.connected && !f.runtime.native->protection,
            "remote owner Stop could not refresh stale revision/cancel in-flight native work");
    }
    {
        ControlServerLimits limits;limits.outputFrames=1U;RemoteSession f(limits);f.open(true);
        expect(f.remote->submit("connect",{},"a7-gap-source"),"resync source Start refused");f.pump();
        f.server.publishSnapshot();f.server.publishSnapshot();const auto marker=f.server.takeOutput(f.peer);
        expect(decode(marker).value("kind")==QJsonValue("resync_required") && f.remote->receive(marker)==ControlError::ResyncRequired,
            "actual bounded server overflow did not enter resync barrier");
        expect(!f.remote->propertyAvailable("online") && !f.remote->submit("connect",{},"a7-gap-start") && f.remote->lastErrorCode()=="resync_required",
            "gap allowed stale metadata or new Start authority");
        QString acknowledged;QObject::connect(f.remote.get(),&RemoteRuntimeAdapter::actionFinished,[&](const QString& id,const QString& state,const QString& error){
            if(error.isEmpty() && state=="completed")acknowledged=id;
        });
        f.remote->stop();const auto stopId=f.remote->lastOperationId();f.pump();
        expect(!f.runtime.snapshot().desired.connected && !f.runtime.native->protection && acknowledged==stopId,
            "resync barrier blocked independent owner Stop or discarded its current correlated acknowledgement");
        expect(!f.remote->propertyAvailable("online") && !f.remote->submit("connect",{},"before-explicit-gap-barrier"),
            "post-gap Stop acknowledgement bypassed metadata snapshot barrier");
        expect(f.remote->requestStatus(true),"explicit snapshot barrier refused");f.pump();
        expect(f.remote->propertyAvailable("online") && !f.remote->online(),"fresh correlated snapshot did not restore known metadata");
    }
    {
        RemoteSession f;f.open();
        for(unsigned i=0;i<140U;++i) {
            expect(f.remote->submit("disconnect",{},QString("history-stop-%1").arg(i)),"terminal replay history blocked a later owner Stop");f.pump();
        }
        expect(f.remote->submit("connect",{},"history-final-start"),"terminal history blocked a fresh Start");f.pump();
        expect(f.runtime.snapshot().desired.connected,"history fixture did not connect");
        f.remote->stop();f.pump();
        expect(!f.runtime.snapshot().desired.connected && !f.runtime.native->protection,"history pressure blocked final active owner Stop");
    }
    {
        RemoteSession f;f.runtime.native->proof=NativeObservation::Proof::GenericOnline;f.open();
        for(unsigned batch=0;batch<2U;++batch) {
            for(unsigned i=0;i<64U;++i)expect(f.remote->submit("connect",{},QString("ambiguous-start-%1").arg(batch*64U+i)),
                "ordinary unknown history fixture could not retain128 immutable requests");
            while(f.server.dispatchOne(1000)) {}
            // Actual bounded overflow retires lost correlated responses. Only
            // the first CAS in each batch can take native effect; all64 IDs
            // remain ambiguous at this frontend until exact query/replay.
            for(auto bytes=f.server.takeOutput(f.peer);!bytes.isEmpty();bytes=f.server.takeOutput(f.peer))(void)f.remote->receive(bytes);
            expect(f.remote->requestStatus(),"unknown history resnapshot barrier unavailable");f.pump();
            expect(f.remote->busy()==f.runtime.controller->busy(),"fresh FIFO snapshot left stale frontend transport busy");
        }
        expect(f.remote->submit("disconnect",{},"priority-lost-stop"),"128 ordinary unknowns blocked priority Stop");
        expect(f.server.dispatchOne(1000),"lost priority Stop did not dispatch");
        const auto dropped=f.server.takeOutput(f.peer);expect(!dropped.isEmpty(),"lost priority response fixture missing");
        const auto disconnects=f.runtime.native->disconnects.load();
        expect(f.remote->replayOperation("priority-lost-stop"),"lost priority Stop lacked same-ID replay under unknown-history pressure");f.pump();
        expect(!f.runtime.snapshot().desired.connected && f.runtime.native->disconnects==disconnects,"same-ID priority replay duplicated native cleanup");
    }
    {
        RemoteSession f;f.open();expect(f.remote->submit("connect",{},"old-boot-start"),"old boot fixture Start refused");f.pump();
        expect(f.remote->requestStatus(),"new boot correlated request refused");expect(f.server.dispatchOne(1000),"new boot status did not dispatch");
        const auto original=decode(f.server.takeOutput(f.peer));
        PresentationRuntimeFixture fresh;
        auto snapshot=RuntimeSnapshotBuilder::build(fresh.snapshot(),{"boot-a7-restarted",0U,fresh.state.ticket().epoch(),ConnectionState::Disconnected});
        snapshot.presentation=captureRuntimePresentation(*fresh.controller);
        expect(f.remote->receive(encodeControlFrame(snapshotResponseEnvelope(original.value("request_id").toString(),snapshot)))==ControlError::None,
            "A5 rejected valid fresh-boot lower revision snapshot");
        expect(f.remote->submit("connect",{},"new-boot-command"),"new boot command was refused locally");
        // Existing server sees the fresh owner revision0, proving frontend CAS
        // reset; no command is executed against that old authority.
        const auto queued=f.server.pendingCommands();expect(queued==1U,"fresh boot command was not queued once");
        expect(f.server.dispatchOne(1000),"fresh boot captured command did not dispatch");
        const auto response=decode(f.server.takeOutput(f.peer));
        expect(response.value("error_code")==QJsonValue("revision_conflict"),"frontend retained old-boot CAS rather than accepted new snapshot revision0");
        f.remote->detach();f.server.detach(f.peer);
    }
    {
        RemoteSession f;f.open();
        expect(f.remote->submit("connect",{},"coalesced-old-start") && f.server.dispatchOne(1000),"coalesced old operation fixture failed");
        const auto oldReply=f.server.takeOutput(f.peer);
        expect(f.remote->requestStatus() && f.server.dispatchOne(1000),"coalesced new snapshot request failed");
        const auto original=decode(f.server.takeOutput(f.peer));PresentationRuntimeFixture fresh;
        auto snapshot=RuntimeSnapshotBuilder::build(fresh.snapshot(),{"boot-a7-coalesced-new",0U,fresh.state.ticket().epoch(),ConnectionState::Disconnected});
        snapshot.presentation=captureRuntimePresentation(*fresh.controller);
        expect(f.remote->receive(oldReply+encodeControlFrame(snapshotResponseEnvelope(original.value("request_id").toString(),snapshot)))==ControlError::None,
            "canonical coalesced old-operation/new-boot snapshot rejected");
        expect(f.remote->submit("connect",{},"coalesced-new-command") && f.server.dispatchOne(1000),"post-coalesced command refused");
        expect(decode(f.server.takeOutput(f.peer)).value("error_code")==QJsonValue("revision_conflict"),
            "earlier coalesced old-boot completion restored stale CAS after newboot snapshot0");
        f.remote->detach();f.server.detach(f.peer);
    }
    {
        RemoteSession f;f.open();expect(f.remote->submit("connect",{},"reattach-start"),"reattach source Start refused");f.pump();
        auto* stableModel=f.remote->protectionController();f.remote->detach();f.server.detach(f.peer);
        const auto attached=f.server.attach(f.frontend.verify());expect(attached.has_value(),"new peer attach refused");f.peer=*attached;
        expect(f.remote->attach(f.runtimePeer.verify(),f.frontend.policy.principal,
            [&](const QByteArray& bytes){return f.server.receive(f.peer,bytes,1000)==ControlError::None;}),"verified frontend channel reattach refused");f.pump();
        expect(f.remote->protectionController()==stableModel && !f.remote->propertyAvailable("online") &&
            !f.remote->submit("connect",{},"before-reattach-barrier"),"reattach replaced models or bypassed metadata barrier");
        expect(f.remote->requestStatus(),"reattach explicit snapshot unavailable");f.pump();
        expect(f.remote->queryOperation("reattach-start"),"reattached exact query refused");f.pump();
        expect(f.remote->replayOperation("reattach-start"),"reattached immutable same-ID replay unavailable");f.pump();
        expect(f.runtime.native->connects==1U && f.runtime.snapshot().desired.connected && f.runtime.native->disconnects==0U,
            "reattach/replay started duplicate Connect or implicit Stop");
        auto principal=f.frontend.policy.principal;++principal.logonId;
        expect(!f.remote->attach(f.runtimePeer.verify(),principal,[](const QByteArray&){return true;}) &&
            f.remote->lastErrorCode()=="authorization_required","reattach crossed authenticated principal");
    }
    {
        RemoteSession f;f.open();
        expect(f.remote->requestStatus() && f.server.dispatchOne(1000),"older snapshot fixture failed");
        const auto older=f.server.takeOutput(f.peer);
        expect(f.remote->submit("connect",{},"busy-after-older-snapshot"),"later mutation fixture refused");
        expect(f.remote->receive(older)==ControlError::None && f.remote->busy(),"older pipelined snapshot cleared newer mutation transport busy");
        f.pump();expect(f.remote->busy()==f.runtime.controller->busy(),"newer mutation acknowledgement did not settle transport busy");
    }
    {
        RemoteSession f;f.open();expect(f.remote->submit("connect",{},"busy-query-start"),"busy query source Start refused");f.pump();
        expect(f.remote->queryOperation("busy-query-start") && f.server.dispatchOne(1000),"earlier exact query fixture failed");
        const auto query=f.server.takeOutput(f.peer);
        expect(f.remote->replayOperation("busy-query-start"),"newer same-ID replay fixture refused");
        expect(f.remote->receive(query)==ControlError::None && f.remote->busy(),
            "older exact query of the same operation cleared newer replay transport busy");
        f.pump();expect(!f.remote->busy() && f.runtime.native->connects==1U,"latest replay did not settle busy without duplicate Connect");
    }
    {
        RemoteSession f;f.open();
        expect(f.remote->submit("connect",{},"lost-before-stop-barrier") && f.server.dispatchOne(1000),"lost Start source fixture failed");
        expect(!f.server.takeOutput(f.peer).isEmpty(),"lost Start response was absent");
        f.remote->stop();expect(f.server.dispatchOne(1000),"stale Stop did not dispatch");
        expect(f.remote->receive(f.server.takeOutput(f.peer))==ControlError::RevisionConflict && f.remote->stopping(),
            "stale Stop did not keep busy while its dedicated fresh status was pending");
        expect(f.server.dispatchOne(31001),"dedicated Stop status did not dispatch after its deadline");
        expect(f.remote->receive(f.server.takeOutput(f.peer))==ControlError::DeadlineExceeded &&
            f.remote->lastErrorCode()=="deadline_exceeded" && !f.remote->busy() && !f.remote->stopping(),
            "terminal dedicated Stop status failure left stale busy/stopping overlay");
        expect(f.runtime.snapshot().desired.connected,"failed Stop barrier synthesized a durable Stop");
    }
    std::cout<<"CHECK actual A5/A4 replay/query/unknown/target Cancel/current revision/captured ticket/freeze/Stop/resync/detach\n";
}
class TestTranslator final : public QTranslator {
public:
    QString translate(const char* context,const char* text,const char*,int) const override {
        const QByteArray c(context),t(text);
        if(c=="devour::app::ApplicationController" && t=="Preparing the connection...")return QStringLiteral("A7 translated preparation");
        if(c=="devour::app::ApplicationController" && t=="Connecting to %1...")return QStringLiteral("A7 translated connect %1");
        if(c=="devour::app::ClientDevicesController" && t=="Could not load the device list. Try again.")return QStringLiteral("A7 translated devices");
        if(c=="Diagnostics" && t=="Unavailable")return QStringLiteral("A7 translated unavailable");
        return {};
    }
};
void languageRevision() {
    RemoteSession f;f.open();QStringList observed;
    QObject::connect(f.remote.get(),&RemoteRuntimeAdapter::translationChanged,[&]{observed<<"translation";});
    QObject::connect(f.remote.get(),&RemoteRuntimeAdapter::presentationChanged,[&]{observed<<"presentation";});
    QObject::connect(f.remote.get(),&RemoteRuntimeAdapter::unavailableProtocolMessagesChanged,[&]{observed<<"protocols";});
    QObject::connect(f.remote.get(),&RemoteRuntimeAdapter::homeActionTextChanged,[&]{observed<<"home";});
    QObject::connect(f.remote.get(),&RemoteRuntimeAdapter::clientAccountsChanged,[&]{observed<<"accounts";});
    QObject::connect(qobject_cast<RemoteDevicesModel*>(f.remote->devicesController()),&RemoteDevicesModel::messageChanged,[&]{observed<<"devices";});
    QObject::connect(qobject_cast<RemoteLocalNetworkModel*>(f.remote->localNetworkController()),&RemoteLocalNetworkModel::changed,[&]{observed<<"local";});
    QObject::connect(qobject_cast<RemoteProtectionModel*>(f.remote->protectionController()),&RemoteProtectionModel::errorMessageChanged,[&]{observed<<"protection";});
    const auto before=f.remote->translationRevision();f.remote->retranslate();
    expect(observed==QStringList{"translation","presentation","protocols","home","accounts","devices","local","protection"} &&
        f.remote->translationRevision()==before+1U,"language revision/complete notification order differs");
    // A genuinely translated runtime value is captured before the frontend's translator is installed.
    f.runtime.native->waitForStop=true;QTimer sample;sample.setInterval(1);bool checked=false;
    QObject::connect(&sample,&QTimer::timeout,[&] {
        if(!f.runtime.native->entered)return;sample.stop();
        expect(f.remote->requestStatus(),"inflight language snapshot refused");f.pump();
        const auto original=f.remote->connectionProgress();
        TestTranslator translator;QCoreApplication::installTranslator(&translator);observed.clear();f.remote->retranslate();
        const auto translated=f.remote->connectionProgress();QCoreApplication::removeTranslator(&translator);
        expect(!original.isEmpty() && translated!=original,"retranslation only emitted signals and left cached display text stale");checked=true;
        f.remote->stop();f.pump();
    });sample.start();expect(f.remote->submit("connect",{},"a7-language-inflight"),"language source Start refused");f.pump();sample.stop();
    expect(checked,"language value test never observed live source");
    const auto revision=f.remote->translationRevision();expect(f.remote->requestStatus(),"post-language refresh refused");f.pump();
    expect(f.remote->translationRevision()==revision,"older owner presentation rolled frontend language revision backwards");
    {
        RemoteSession owner;owner.open();QStringList changes;
        QObject::connect(owner.remote.get(),&RemoteRuntimeAdapter::translationChanged,[&]{changes<<"translation";});
        QObject::connect(owner.remote.get(),&RemoteRuntimeAdapter::presentationChanged,[&]{changes<<"presentation";});
        QObject::connect(owner.remote.get(),&RemoteRuntimeAdapter::unavailableProtocolMessagesChanged,[&]{changes<<"protocols";});
        QObject::connect(owner.remote.get(),&RemoteRuntimeAdapter::homeActionTextChanged,[&]{changes<<"home";});
        QObject::connect(owner.remote.get(),&RemoteRuntimeAdapter::clientAccountsChanged,[&]{changes<<"accounts";});
        QObject::connect(qobject_cast<RemoteDevicesModel*>(owner.remote->devicesController()),&RemoteDevicesModel::messageChanged,[&]{changes<<"devices";});
        QObject::connect(qobject_cast<RemoteLocalNetworkModel*>(owner.remote->localNetworkController()),&RemoteLocalNetworkModel::changed,[&]{changes<<"local";});
        QObject::connect(qobject_cast<RemoteProtectionModel*>(owner.remote->protectionController()),&RemoteProtectionModel::errorMessageChanged,[&]{changes<<"protection";});
        owner.runtime.controller->retranslate();expect(owner.remote->requestStatus(),"owner revision snapshot refused");owner.pump();
        expect(owner.remote->translationRevision()==1U && changes==QStringList{"translation","presentation","protocols","home","accounts","devices","local","protection"},
            "higher owner language revision omitted/reordered legacy notifications");
    }
    {
        RemoteSession refusal;refusal.open();
        expect(!refusal.remote->submit("language",{{"language","en"}}),"unsupported language action falsely succeeded");
        const auto original=refusal.remote->homeActionError();
        TestTranslator translator;QCoreApplication::installTranslator(&translator);refusal.remote->retranslate();
        const auto translated=refusal.remote->homeActionError();QCoreApplication::removeTranslator(&translator);
        expect(translated=="A7 translated unavailable" && translated!=original && refusal.remote->lastErrorCode()=="capability_unavailable",
            "frontend refusal text lost shipped catalog context or typed error identity");
    }

}
QMap<QString,QByteArray> tree(const QString& root) {
    QMap<QString,QByteArray> files;QDirIterator entries(root,QDir::Files|QDir::Hidden|QDir::NoDotAndDotDot,QDirIterator::Subdirectories);
    while(entries.hasNext()){const auto path=entries.next();QFile file(path);expect(file.open(QIODevice::ReadOnly),"sentinel unreadable");files.insert(QDir(root).relativeFilePath(path),QCryptographicHash::hash(file.readAll(),QCryptographicHash::Sha256));}
    return files;
}
void frontendNoStoreWrites() {
    QTemporaryDir root;expect(root.isValid(),"task-owned roots unavailable");
    QSettings sentinel(root.filePath("preferences.ini"),QSettings::IniFormat);sentinel.setValue("language","ru");sentinel.setValue("sentinel","preserve-exact");sentinel.sync();
    QFile store(root.filePath("synthetic-protected-store.bin"));expect(store.open(QIODevice::WriteOnly),"sentinel store unavailable");store.write("synthetic opaque DPAPI fixture bytes");store.close();
    const auto before=tree(root.path());
    {
        RemoteSession f;f.open(true);expect(!f.remote->online(),"read-only status invented Online");
        expect(!f.remote->submit("language",{{"language","en"}}) && f.remote->lastErrorCode()=="capability_unavailable","A10-only mutation falsely succeeded");
        auto* pool=qobject_cast<RemoteKeyPoolModel*>(f.remote->keyPool());QVariantMap forwarded;
        QObject::connect(pool,&RemoteObjectModel::actionRequested,[&](const QString&,const QVariantMap& params){forwarded=params;});
        expect(!pool->importKey("synthetic-private-key") && forwarded.isEmpty(),"private UI input escaped into metadata action signal");
        f.remote->detach();f.server.detach(f.peer);
        expect(f.runtime.native->connects==0U && f.runtime.native->disconnects==0U,"read-only/detach crossed native mutation boundary");
    }
    {
        unsigned sends=0;RemoteRuntimeAdapter absent({},RuntimePrincipal{},[&](const QByteArray&){++sends;return false;},[]{return 1000;});
        expect(!absent.begin() && absent.lastErrorCode()=="runtime_unavailable" && sends==0U,"read-only absent status minted peer/started runtime");
        absent.detach();
    }
    expect(tree(root.path())==before,"frontend status/action refusal/detach modified a protected/settings sentinel");
    for(const auto* file:{"app/RemoteRuntimeAdapter.cpp","app/RemoteRuntimeAdapter.h","app/RemoteRuntimeModels.cpp","app/RemoteRuntimeModels.h"}) {
        const auto text=source(QString::fromLatin1(file));
        const QRegularExpression forbidden("make_(?:unique|shared)\\s*<\\s*(?:ApplicationController|ClientOrchestrator)|QSettings|QProcess|createPlatformClient|WindowsRuntimeLauncher|CryptProtectData|CryptUnprotectData|QFile\\s*\\(");
        expect(!text.contains(forbidden),"frontend source constructed store/runtime/process/native dependency");
    }
    std::cout<<"CHECK exact task-owned store/settings sentinel preservation; no factory/host/native; private action arguments omitted\n";
}
}
int main(int argc,char** argv) {
    QCoreApplication application(argc,argv);QTemporaryDir settingsRoot;if(!settingsRoot.isValid())return 2;
    QSettings::setDefaultFormat(QSettings::IniFormat);QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,settingsRoot.path());
    QSettings::setPath(QSettings::IniFormat,QSettings::SystemScope,settingsRoot.path());
    QCoreApplication::setOrganizationName("DevourA7Contract");QCoreApplication::setApplicationName("RemoteRuntimeAdapterTests");
    try {
        expect(argc==2,"one exact A7 selector required");const QString selector=QString::fromLocal8Bit(argv[1]);
        if(selector=="gui-property-parity")propertyParity();else if(selector=="gui-remote-actions")remoteActions();
        else if(selector=="language-revision")languageRevision();else if(selector=="frontend-no-store-writes")frontendNoStoreWrites();
        else throw std::runtime_error("unknown A7 adapter selector");
        std::cout<<"PASS "<<selector.toStdString()<<'\n';return 0;
    }catch(const std::exception& error){std::cerr<<"FAIL "<<error.what()<<'\n';return 1;}
}
