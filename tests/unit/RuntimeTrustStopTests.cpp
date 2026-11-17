#include "../helpers/RuntimeControlFixture.h"
#include "agent/windows/WindowsClientRuntimeTrust.h"
#include "client_runtime/RuntimeStorageOwnership.h"
#include "runtime/windows/WindowsRuntimeMaintenance.h"

#include <QDir>
#include <QSettings>
#include <QTemporaryDir>
#include <iostream>

#if defined(QT_GUI_LIB) || defined(QT_QML_LIB) || defined(QT_QUICK_LIB) || defined(QT_WIDGETS_LIB)
#error "A8 owner Stop contracts require headless QtCore/Network only"
#endif

// All caller facts, protected trust persistence and lower native effects below
// are process-local fixtures. Actual A3/A4/A5 and A6 maintenance run unchanged.
// This executable cannot prove native release latency or installed trust/upgrade.
namespace {
using namespace runtime_control_test;
using namespace devour::runtime;
using namespace devour::agent;

WindowsClientRuntimeTrust trust(std::uint64_t epoch=1U)
{
    WindowsClientRuntimeTrust value;
    value.epoch=epoch;
    value.guiPath="C:\\Program Files\\Devour\\bin\\Devour.exe";
    value.guiSha256=std::string(64U,'a');
    value.daemonPath="C:\\ProgramData\\DevourA8Lab\\runtime\\devour-clientd.exe";
    value.daemonSha256=std::string(64U,epoch==1U?'b':'c');
    value.servicePath="C:\\ProgramData\\DevourAgent\\DevourVpnAgent.exe";
    value.serviceSha256=std::string(64U,'d');
    return value;
}

WindowsAgentCallerFacts daemon(const WindowsClientRuntimeTrust& value)
{
    WindowsAgentCallerFacts facts;
    facts.imagePath=value.daemonPath;facts.imageSha256=value.daemonSha256;
    facts.servicePath=value.servicePath;facts.serviceSha256=value.serviceSha256;
    facts.userSid="S-1-5-21-100-200-300-1001";
    facts.processId=42U;facts.processStart=1234567U;facts.logonId=7654321U;
    facts.heldProcess=facts.protectedImage=facts.verifiedService=true;
    return facts;
}

void requireDualTrust(const WindowsClientRuntimeTrust& value)
{
    expect(windowsAgentCallerRole(value,daemon(value))==WindowsAgentCallerRole::Runtime,
        "A8 dual trust rejected the exact daemon before owner Stop proof could run");
}

void errorIs(const QJsonObject& response,const char* code,const char* message)
{
    expect(!response.value("ok").toBool() && response.value("error_code")==QJsonValue(code),message);
}

void start(SessionFixture& f,const QString& id)
{
    expect(f.call("connect",id).value("ok").toBool() && f.runtime.native->protection,
        "inert A5/A4 owner Start did not enable its fixture protection");
}

struct ReplacementFixture {
    SessionFixture f;
    QTemporaryDir root;
    std::shared_ptr<RuntimeStorageOwnership> ownership;
    WindowsClientRuntimeTrust original=trust();
    WindowsClientRuntimeTrust next=trust(2U);
    WindowsClientRuntimeTrustState trusted{original};
    std::string persisted=encodeWindowsClientRuntimeTrust(original);
    unsigned writerEffects{},flushes{};
    std::size_t outstanding{};
    std::vector<std::uint8_t> checkpoint;
    WindowsRuntimeMaintenance maintenance{
        {[this] {
            f.server.freezeMutations();
            ownership->freezeForMaintenance();
            expect(f.runtime.state.admission->freezeForMaintenance(f.runtime.state.ticket()),
                "A8 trust replacement failed its actual A6 admission freeze");
        },[this] { return outstanding+f.server.pendingCommands(); },[this] {
            ++flushes;checkpoint=encodeRuntimeState(f.runtime.snapshot());
            return checkpoint==f.runtime.state.storage->bytes;
        }},100};

    ReplacementFixture()
    {
        requireDualTrust(original);
        expect(root.isValid(),"A8 task-owned storage fixture root unavailable");
        RuntimeStorageIdentity identity;
        identity.sid=identity.processSid="S-1-5-21-100-200-300-1001";
        identity.logonId=17U;identity.sessionId=2U;
        identity.rootDirectory=std::filesystem::path(root.path().toStdWString()).make_preferred();
        identity.held=std::make_shared<int>(1);
        auto result=RuntimeStorageOwnership::create(f.runtime.state.ticket(),std::move(identity));
        expect(result.error==RuntimeStorageError::None && result.ownership,
            "A8 actual A7 single writer refused contract identity");
        ownership=std::move(result.ownership);
        expect(ownership->runMutation(RuntimeStorageFamily::Credential,[this] { ++writerEffects; }) && writerEffects==1U,
            "A8 owner storage fixture did not acquire its captured A3 writer ticket");
    }

    QJsonObject stop(const QString& id)
    {
        const auto before=f.runtime.snapshot().revision;
        auto response=f.call("disconnect",id);
        if(f.runtime.snapshot().revision!=before)maintenance.dirty();
        return response;
    }

    void frozenWritersStayFenced()
    {
        expect(ownership->frozen() && !ownership->runMutation(RuntimeStorageFamily::Credential,
            [this] { ++writerEffects; }) && ownership->lastError()==RuntimeStorageError::MaintenanceFrozen &&
            writerEffects==1U,"trust replacement reopened the A7 auxiliary writer during A6 freeze");
        expect(ownership->runMutation(RuntimeStorageFamily::RuntimeState,[this] { ++writerEffects; }),
            "trust replacement froze owner Stop/exact runtime-state flush authority");
    }

    void exactStoppedFlush()
    {
        outstanding=0;maintenance.pump(12);
        const auto decoded=decodeRuntimeState(checkpoint);
        expect(maintenance.phase()==DrainPhase::Flushed && flushes>0U && decoded.loaded() &&
            decoded.state==f.runtime.snapshot() && !decoded.state.desired.connected &&
            checkpoint==f.runtime.state.storage->bytes,
            "A8 replacement checkpoint restored pre-Stop connected intent or omitted ledger state");
    }
};

void stopBeforeDuringAfterReplacement()
{
    for(unsigned when=0U;when<3U;++when)for(const bool failWrite:{false,true}) {
        ReplacementFixture d;
        start(d.f,"replacement-start");
        const auto token=findRuntimeOperation(d.f.runtime.snapshot(),"replacement-start")->token;
        const auto owner=d.f.runtime.state.ticket();
        const auto capturedTrust=d.trusted.snapshot();
        bool stopped=false,enteredPersist=false;
        const auto stop=[&] {
            expect(d.trusted.permits(capturedTrust,WindowsAgentCallerRole::Runtime,LocalAgentCommand::ReleaseOwnedProtection),
                "trust replacement/rollback revoked captured owner cleanup command authority");
            expect(d.stop("replacement-owner-stop").value("ok").toBool(),
                "owner Stop failed before/during/after inert trust replacement");
            expect(!d.f.runtime.snapshot().desired.connected && d.f.runtime.native->disconnects==1U &&
                !d.f.runtime.native->protection,
                "owner Stop did not synchronously open its inert native guard before trust persistence returned");
            stopped=true;
        };
        if(when==0U)stop();
        d.outstanding=1U;d.maintenance.beginDrain(10);d.frozenWritersStayFenced();
        const auto replaced=d.trusted.replace(d.next,[&](std::string_view bytes) {
            enteredPersist=true;
            expect(*d.trusted.snapshot()==d.original && d.persisted==encodeWindowsClientRuntimeTrust(d.original),
                "replacement published a partial/new trust epoch before protected persistence");
            requireDualTrust(*d.trusted.snapshot());
            expect(!windowsAgentCallerRole(*d.trusted.snapshot(),daemon(d.next)),
                "replacement admitted the successor daemon from unpublished trust bytes");
            if(when==1U)stop();
            if(failWrite)return false;
            d.persisted=std::string(bytes);return true;
        });
        expect(enteredPersist && replaced!=failWrite,"trust persistence result did not determine atomic replacement");
        expect(*d.trusted.snapshot()==(failWrite?d.original:d.next) &&
            d.persisted==encodeWindowsClientRuntimeTrust(failWrite?d.original:d.next),
            "failed trust write changed old trust or successful write published mixed final-byte bindings");
        requireDualTrust(*d.trusted.snapshot());
        expect(d.trusted.permits(capturedTrust,WindowsAgentCallerRole::Runtime,LocalAgentCommand::ConnectSession)==failWrite,
            "atomic trust replacement retained stale privileged Start or revoked rolled-back original caller");
        if(when==2U)stop();
        expect(stopped && owner.run([] {}) && d.f.runtime.state.ticket().epoch()==owner.epoch(),
            "trust epoch replacement revoked/refreshed independent captured A3 owner authority");
        d.exactStoppedFlush();
        const auto disconnects=d.f.runtime.native->disconnects.load();
        expect(d.stop("replacement-owner-stop").value("ok").toBool() &&
            d.f.runtime.native->disconnects==disconnects,"retained Stop replay repeated teardown after trust replacement");
        expect(!d.f.runtime.state.admission->nativeBefore(d.f.runtime.state.ticket(),token).accepted(),
            "a pre-replacement native Start callback regained authority after owner Stop");
        d.f.runtime.controller->retry();d.f.runtime.controller->processNetworkChangeForTesting();
        d.f.runtime.controller->pollHealthForTesting();
        expect(!d.f.runtime.controller->connectionRequestedForTesting() && d.f.runtime.native->connects==1U &&
            !d.f.runtime.native->protection,"trust replacement/rollback let delayed renewal defeat owner Stop");
    }
    std::cout<<"CHECK trust replacement Stop before/during/after x successful/failed write: "
        "actual A3/A4/A5; A6 freeze+exact flush; A7 captured writer retained\n";
}

void targetCancelAndQueuedTicketStayBound()
{
    ReplacementFixture d;
    start(d.f,"obsolete-start");
    expect(d.stop("obsolete-stop").value("ok").toBool(),"target-binding fixture Stop failed");
    start(d.f,"current-start");
    const auto before=d.f.runtime.snapshot();
    const auto current=findRuntimeOperation(before,"current-start")->token;
    const auto disconnects=d.f.runtime.native->disconnects.load();
    expect(d.trusted.replace(d.next,[&](std::string_view bytes) {d.persisted=std::string(bytes);return true;}),
        "target-binding trust replacement failed");
    errorIs(d.f.call("operation.cancel","obsolete-target-cancel",{{"operation_id","obsolete-start"}}),
        "revoked","obsolete targeted Cancel gained fresh owner Stop authority across trust replacement");
    expect(d.f.runtime.snapshot()==before && d.f.runtime.native->disconnects==disconnects &&
        d.f.runtime.native->protection && d.f.runtime.state.admission->canContinue(d.f.runtime.state.ticket(),current),
        "old target Cancel revoked or tore down a newer live Start");
    const auto queued=d.f.client.request(request("disconnect","old-ticket-stop",before.revision,{},"old-ticket-request"));
    expect(d.f.server.receive(d.f.peer,queued,1000)==ControlError::None,"A8 Stop was not queued under captured A3 ticket");
    const auto captured=d.f.runtime.state.ticket();
    d.f.runtime.state.owner.host->revoke();
    expect(!captured.run([] {}) && d.f.runtime.state.ticket().epoch()>captured.epoch(),
        "A8 ticket fixture failed to invalidate its pre-revocation captured epoch");
    expect(d.f.server.dispatchOne(1000),"old queued Stop was not consumed");
    const auto deniedFrame=d.f.server.takeOutput(d.f.peer);
    errorIs(decode(deniedFrame),"admission_denied","trust change refreshed an old queued Stop ticket");
    expect(d.f.client.receive(deniedFrame)==ControlError::AdmissionDenied &&
        d.f.runtime.native->disconnects==disconnects && d.f.runtime.native->protection,
        "stale queued Stop acquired cleanup effects after A3 owner epoch replacement");
    expect(!d.ownership->runMutation(RuntimeStorageFamily::RuntimeState,[&] {++d.writerEffects;}) &&
        d.ownership->lastError()==RuntimeStorageError::OwnerLost,
        "old captured storage writer refreshed itself into new owner epoch");
    expect(d.stop("fresh-owner-stop").value("ok").toBool() &&
        d.f.runtime.native->disconnects==disconnects+1U && !d.f.runtime.native->protection &&
        !d.f.runtime.snapshot().desired.connected,
        "fresh explicit owner Stop lost independent authority while stale queued Stop was denied");
    expect(!d.f.runtime.state.admission->nativeBefore(d.f.runtime.state.ticket(),current).accepted(),
        "old current Start callback survived fresh explicit owner Stop");
    std::cout<<"CHECK target-bound Cancel and captured queued tickets remain distinct from fresh owner Stop\n";
}

void failedTrustAndRuntimeWriteStillRelease()
{
    ReplacementFixture d;
    start(d.f,"double-refusal-start");
    const auto originalState=d.f.runtime.state.storage->bytes;
    const auto token=findRuntimeOperation(d.f.runtime.snapshot(),"double-refusal-start")->token;
    bool releasedInsideWrite=false;
    expect(!d.trusted.replace(d.next,[&](std::string_view) {
        d.f.runtime.state.storage->failWrite=true;
        errorIs(d.stop("double-refusal-stop"),"store_locked",
            "runtime/trust write refusal fabricated a durable Stop success");
        releasedInsideWrite=d.f.runtime.native->disconnects>0U && !d.f.runtime.native->protection;
        expect(releasedInsideWrite,"failed trust write blocked independent owner native teardown");
        return false;
    }),"failed protected trust write reported successful replacement");
    expect(releasedInsideWrite && *d.trusted.snapshot()==d.original &&
        d.persisted==encodeWindowsClientRuntimeTrust(d.original) &&
        d.f.runtime.state.storage->bytes==originalState,
        "failed trust/runtime write rollback changed committed bytes or restored the closed guard");
    d.f.runtime.state.storage->failWrite=false;
    errorIs(d.f.call("operation.status",{},{{"operation_id","double-refusal-stop"}}),"outcome_unknown",
        "unpublished Stop claimed durable success after failed trust write rollback");
    expect(!d.f.runtime.state.admission->canContinue(d.f.runtime.state.ticket(),token),
        "trust rollback revived the Start authority retired by a storage-refused owner Stop");
    d.f.runtime.controller->retry();d.f.runtime.controller->pollHealthForTesting();
    expect(d.f.runtime.native->connects==1U && !d.f.runtime.native->protection,
        "failed trust write rollback let a late retry close the owner-released guard");
    std::cout<<"CHECK failed trust+runtime write: old trust bytes exact; native released; durable Stop remains unknown\n";
}
} // namespace

int main(int argc,char** argv)
{
    QCoreApplication app(argc,argv);QTemporaryDir settings;
    if(!settings.isValid())return 2;
    QCoreApplication::setOrganizationName("DevourA8Inert");
    QCoreApplication::setApplicationName("RuntimeTrustStop");
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,settings.path());
    try {
        expect(argc==2 && std::string(argv[1])=="owner-stop-authority","exact owner-stop-authority selector required");
        stopBeforeDuringAfterReplacement();
        targetCancelAndQueuedTicketStayBound();
        failedTrustAndRuntimeWriteStillRelease();
        std::cout<<"PASS owner-stop-authority (inert source contract; native lab release/upgrade NOT_EXECUTED)\n";
        return 0;
    }catch(const std::exception& error) {std::cerr<<"FAIL "<<error.what()<<'\n';return 1;}
}
