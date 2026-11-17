#include "runtime/windows/WindowsRuntimeLauncher.h"
#include <QFile>
#include <QXmlStreamReader>
#include <filesystem>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <utility>
#include <vector>

using namespace devour::runtime;
using namespace devour::control;
namespace {
void expect(bool value,const char* message) { if(!value) throw std::runtime_error(message); }
struct HeldPeer final : RuntimePeerLifetime {
    std::optional<RuntimeIdentity> identity;
    std::optional<RuntimeIdentity> observe() const noexcept override { return identity; }
};
struct PeerFacts final : ContractRuntimePeerFactsProvider {
    RuntimePeerEvidence evidence;
    std::optional<RuntimePeerEvidence> capture(std::uintptr_t pipe,RuntimePeerRole) const override {
        return pipe==7U ? std::optional(evidence) : std::nullopt;
    }
};
struct HeldImage final : RuntimeLaunchImageLifetime {
    bool live{true};
    bool current() const noexcept override { return live; }
};
struct Election final : RuntimeLaunchElectionLease {
    explicit Election(bool& live): live_(live) { live_=true; }
    ~Election() override { live_=false; }
    bool held() const noexcept override { return live_; }
    bool& live_;
};
struct Backend final : ContractRuntimeLaunchBackend {
    std::shared_ptr<const AuthenticatedRuntimePeer> peer;
    RuntimeLaunchImageEvidence image;
    RuntimeProbeStatus probeStatus{RuntimeProbeStatus::Absent};
    RuntimeOwnerPresence owner{RuntimeOwnerPresence::Absent};
    bool electionHeld{}, electionBusy{}, electionRefused{}, imageAvailable{true}, launchAccepted{true};
    unsigned probes{}, elections{}, owners{}, inspections{}, launches{}, waits{};
    std::uint64_t clock{};
    std::function<void()> onProbe,onLaunch,onWait;
    std::vector<std::chrono::milliseconds> backoffs;
    RuntimeLaunchProbe probe(const WindowsRuntimeLaunchConfiguration&) override {
        ++probes; if(onProbe) onProbe(); return {probeStatus,peer};
    }
    RuntimeLaunchElection acquireElection(const std::string&) override {
        ++elections;
        if(electionRefused) return {};
        if(electionHeld || electionBusy) return {RuntimeElectionStatus::Busy,{}};
        return {RuntimeElectionStatus::Acquired,std::make_unique<Election>(electionHeld)};
    }
    RuntimeOwnerPresence ownerPresence(const std::string&) override { ++owners; return owner; }
    std::optional<RuntimeLaunchImageEvidence> inspectImage(const WindowsRuntimeLaunchConfiguration&) override {
        ++inspections; return imageAvailable ? std::optional(image) : std::nullopt;
    }
    bool launch(const WindowsRuntimeLaunchConfiguration&,const VerifiedRuntimeLaunchImage& proof) override {
        expect(proof.contractOnly() && proof.current(),"launcher dropped held contract proof before process boundary");
        expect(electionHeld,"process launch escaped held principal election");
        ++launches; if(onLaunch) onLaunch(); return launchAccepted;
    }
    std::uint64_t monotonicMilliseconds() const noexcept override { return clock; }
    void wait(std::chrono::milliseconds duration) override {
        ++waits; backoffs.push_back(duration); clock+=static_cast<std::uint64_t>(duration.count()); if(onWait) onWait();
    }
};
struct Fixture {
    WindowsRuntimeLaunchConfiguration config;
    std::shared_ptr<Backend> backend=std::make_shared<Backend>();
    std::shared_ptr<HeldImage> heldImage=std::make_shared<HeldImage>();
    std::shared_ptr<HeldPeer> heldPeer=std::make_shared<HeldPeer>();
    std::shared_ptr<PeerFacts> facts=std::make_shared<PeerFacts>();
    Fixture() {
        config.peers.endpoint.principal={"S-1-5-21-100-200-300-1001",1234567U,2U};
        config.peers.endpoint.pipeName=runtimePipeName(config.peers.endpoint.principal);
        config.peers.installedRoot="C:\\Program Files\\Devour";
        config.runtimeImagePath=config.peers.installedRoot+"\\devour-clientd.exe";
        config.peers.runtimeReceiptPath=config.peers.installedRoot+"\\devour-clientd.receipt";
        config.peers.frontendReceiptPath=config.peers.installedRoot+"\\devour-frontend.receipt";
        config.policy={8U,std::chrono::milliseconds(1000),std::chrono::milliseconds(10),std::chrono::milliseconds(100)};
        auto& e=facts->evidence;
        e.identity={42U,999U,config.peers.endpoint.principal.sid,1234567U,2U,RuntimePeerRole::Runtime,
            config.runtimeImagePath,std::string(64U,'a'),"0.4.43.0"};
        e.protectedReceipt={RuntimePeerRole::Runtime,e.identity.imagePath,e.identity.imageSha256,e.identity.imageVersion};
        heldPeer->identity=e.identity; e.lifetime=heldPeer; e.endpointName=config.peers.endpoint.pipeName;
        e.localEndpoint=e.firstInstance=e.sidAndSystemAcl=e.protectedInstalledImage=e.protectedReceiptFile=true;
        backend->peer=WindowsRuntimePeerVerifier::forContractTests(config.peers.endpoint,facts).verify(7U,RuntimePeerRole::Runtime);
        backend->image={e.protectedReceipt,heldImage,true,true,true,false};
    }
    WindowsRuntimeLauncher launcher() const { return WindowsRuntimeLauncher::forContractTests(config,backend); }
    void ready() const { backend->probeStatus=RuntimeProbeStatus::Ready; backend->owner=RuntimeOwnerPresence::Present; }
};

void launcherElection() {
    Fixture absent; auto status=absent.launcher();
    auto result=status.ensureRunning(RuntimeLaunchRequest::ReadOnlyStatus);
    expect(result.status==RuntimeLaunchStatus::Unknown && result.error=="runtime_absent", "read-only absent status failed unknown contract");
    expect(absent.backend->probes==1U && absent.backend->elections==0U && absent.backend->owners==0U &&
        absent.backend->inspections==0U && absent.backend->launches==0U && absent.backend->waits==0U,
        "read-only status constructed election/image/process or waited for a host");
    absent.ready(); result=status.ensureRunning(RuntimeLaunchRequest::ReadOnlyStatus);
    expect(result.status==RuntimeLaunchStatus::ReadyAttached && result.peer && result.peer->current(),"existing exact runtime did not attach");
    expect(absent.backend->launches==0U && absent.backend->elections==0U,"read-only attached status launched or elected");
    for(unsigned mutation=0U;mutation<5U;++mutation) {
        Fixture stale; stale.ready(); auto launcher=stale.launcher();
        if(mutation==0U) stale.heldPeer->identity.reset();
        if(mutation==1U) ++stale.heldPeer->identity->creationTime;
        if(mutation==2U) ++stale.heldPeer->identity->sessionId;
        if(mutation==3U) stale.heldPeer->identity->sid="S-1-5-21-100-200-300-1002";
        if(mutation==4U) stale.backend->peer.reset();
        expect(launcher.ensureRunning(RuntimeLaunchRequest::AttachOrStart).status==RuntimeLaunchStatus::Refused && stale.backend->launches==0U,
            "dead/reused/foreign runtime caused new host launch or attachment");
    }
    Fixture start; auto launcher=start.launcher();
    start.backend->onWait=[&] { if(start.backend->waits==2U) start.ready(); };
    result=launcher.ensureRunning(RuntimeLaunchRequest::AttachOrStart);
    expect(result.status==RuntimeLaunchStatus::ReadyLaunched && result.launches==1U && start.backend->launches==1U,
        "verified absolute launch did not wait for actual readiness");
    expect(start.backend->inspections==1U && start.backend->elections==1U && !start.backend->electionHeld,
        "image proof/election lifetime did not surround one launch");
    expect(start.backend->waits==2U && start.backend->backoffs[0]==std::chrono::milliseconds(10) &&
        start.backend->backoffs[1]==std::chrono::milliseconds(20),"readiness backoff was not bounded exponential policy");
    expect(result.contractOnly && !result.lifetime.nativeLogonVerified && !result.lifetime.logonTaskRegistered,
        "inert launch claimed native task/logon proof");
    expect(launcher.ensureRunning(RuntimeLaunchRequest::AttachOrStart).status==RuntimeLaunchStatus::ReadyAttached && start.backend->launches==1U,
        "duplicate trigger launched second ready runtime");

    Fixture duplicate; duplicate.backend->electionBusy=true; auto duplicateLauncher=duplicate.launcher();
    duplicate.backend->onWait=[&] { duplicate.ready(); };
    result=duplicateLauncher.ensureRunning(RuntimeLaunchRequest::AttachOrStart);
    expect(result.status==RuntimeLaunchStatus::ReadyAttached && duplicate.backend->launches==0U && duplicate.backend->inspections==0U,
        "losing launcher failed attach-only duplicate contract");
    Fixture unresponsive; unresponsive.backend->owner=RuntimeOwnerPresence::Present; auto ownerLauncher=unresponsive.launcher();
    result=ownerLauncher.ensureRunning(RuntimeLaunchRequest::AttachOrStart);
    expect(result.status==RuntimeLaunchStatus::Refused && unresponsive.backend->launches==0U && unresponsive.backend->inspections==0U,
        "unresponsive principal owner was replaced or killed");
    expect(result.waited<=unresponsive.config.policy.readinessTimeout && result.probes<=unresponsive.config.policy.maximumProbeAttempts+2U,
        "owner readiness wait exceeded policy bound");
    Fixture noReady; auto timedLauncher=noReady.launcher();
    result=timedLauncher.ensureRunning(RuntimeLaunchRequest::AttachOrStart);
    expect(result.status==RuntimeLaunchStatus::TimedOut && noReady.backend->launches==1U && !noReady.backend->electionHeld,
        "readiness timeout retried/killed host or leaked election");
    expect(timedLauncher.ensureRunning(RuntimeLaunchRequest::AttachOrStart).status==RuntimeLaunchStatus::Refused && noReady.backend->launches==1U,
        "repeated call after unknown launch minted a second child");
    for(unsigned mutation=0U;mutation<10U;++mutation) {
        Fixture bad;
        if(mutation==0U) bad.backend->image.protectedInstalledRoot=false;
        if(mutation==1U) bad.backend->image.protectedImage=false;
        if(mutation==2U) bad.backend->image.protectedReceipt=false;
        if(mutation==3U) bad.backend->image.pathHasReparsePoint=true;
        if(mutation==4U) bad.backend->image.receipt.role=RuntimePeerRole::Frontend;
        if(mutation==5U) bad.backend->image.receipt.installedImagePath="C:\\Users\\fixture\\devour-clientd.exe";
        if(mutation==6U) bad.backend->image.receipt.imageSha256="bad";
        if(mutation==7U) bad.backend->image.receipt.imageVersion="0.4";
        if(mutation==8U) bad.heldImage->live=false;
        if(mutation==9U) bad.backend->image.lifetime.reset();
        auto badLauncher=bad.launcher();
        expect(badLauncher.ensureRunning(RuntimeLaunchRequest::AttachOrStart).status==RuntimeLaunchStatus::Refused && bad.backend->launches==0U,
            "unprotected/reparsed/wrong-role/stale image admitted native launch boundary");
    }
    const std::vector<std::function<void(WindowsRuntimeLaunchConfiguration&)>> badConfigurations={
        [](auto& c){c.runtimeImagePath="devour-clientd.exe";},
        [](auto& c){c.runtimeImagePath=c.peers.installedRoot+"\\devour-gui.exe";},
        [](auto& c){c.runtimeImagePath="\\\\remote\\share\\devour-clientd.exe";},
        [](auto& c){c.peers.runtimeReceiptPath="C:\\Users\\fixture\\runtime.receipt";},
        [](auto& c){c.peers.endpoint.pipeName+=".spoof";},
        [](auto& c){c.policy.maximumProbeAttempts=1000U;},
        [](auto& c){c.policy.readinessTimeout=std::chrono::hours(1);},
        [](auto& c){c.policy.initialBackoff=std::chrono::milliseconds(0);}
    };
    for(const auto& mutate:badConfigurations) {
        Fixture bad; mutate(bad.config); auto badLauncher=bad.launcher();
        expect(!validRuntimeLaunchConfiguration(bad.config) &&
            badLauncher.ensureRunning(RuntimeLaunchRequest::AttachOrStart).status==RuntimeLaunchStatus::Refused &&
            bad.backend->launches==0U && bad.backend->inspections==0U,"unsafe launch configuration crossed image/process boundary");
    }
    std::cout<<"CONTRACT launcher readiness/election/read-only/owner/backoff/image negatives native=NOT_EXECUTED\n";
}

void supervisorPolicy() {
    Fixture fixture;
    RuntimeInteractiveUser user{fixture.config.peers.endpoint.principal,true,true,false,false};
    const auto plan=WindowsRuntimeSupervisor::design(user,fixture.backend->image.receipt);
    expect(plan.has_value(),"valid actual-user supervisor design unavailable");
    expect(plan->taskName=="Devour.ClientDaemon."+user.principal.sid && plan->logonType=="InteractiveToken" &&
        plan->runLevel=="LeastPrivilege" && plan->multipleInstancesPolicy=="IgnoreNew", "supervisor principal/logon/elevation/duplicate policy drifted");
    auto second=user; ++second.principal.sessionId; ++second.principal.logonId;
    const auto secondPlan=WindowsRuntimeSupervisor::design(second,fixture.backend->image.receipt);
    expect(secondPlan && secondPlan->taskName==plan->taskName,"task namespace varied by logon/session instead of canonical SID");
    expect(plan->lifetime.survivesFrontendExit && plan->lifetime.logonTaskDesigned && !plan->lifetime.logonTaskRegistered &&
        !plan->lifetime.nativeLogonVerified && !plan->lifetime.supportsLastLogoffPersistence && !plan->lifetime.supportsBootBeforeLogon &&
        !plan->lifetime.effectiveLifetime.empty(),"designed/inert supervisor overstated effective OS lifetime");
    for(unsigned attempt=1U;attempt<=plan->policy.restartCount;++attempt)
        expect(WindowsRuntimeSupervisor::crashRestartDelay(*plan,attempt)==std::chrono::seconds(60),"bounded crash backoff missing");
    expect(!WindowsRuntimeSupervisor::crashRestartDelay(*plan,0U) &&
        !WindowsRuntimeSupervisor::crashRestartDelay(*plan,plan->policy.restartCount+1U),"crash restart budget was unbounded");
    for(unsigned mutation=0U;mutation<8U;++mutation) {
        auto bad=user;
        if(mutation==0U) bad.primaryToken=false;
        if(mutation==1U) bad.interactive=false;
        if(mutation==2U) bad.elevated=true;
        if(mutation==3U) bad.systemAccount=true;
        if(mutation==4U) bad.principal.sid="S-1-5-18";
        if(mutation==5U) bad.principal.sid="S-1-5-021-1";
        if(mutation==6U) bad.principal.sessionId=0U;
        if(mutation==7U) bad.principal.logonId=0U;
        expect(!WindowsRuntimeSupervisor::design(bad,fixture.backend->image.receipt),"noninteractive/elevated/foreign principal became task authority");
    }
    for(const auto policy:{WindowsRuntimeSupervisorPolicy{0U,std::chrono::seconds(60)},
        WindowsRuntimeSupervisorPolicy{6U,std::chrono::seconds(60)},
        WindowsRuntimeSupervisorPolicy{3U,std::chrono::seconds(59)},
        WindowsRuntimeSupervisorPolicy{3U,std::chrono::seconds(901)}})
        expect(!WindowsRuntimeSupervisor::design(user,fixture.backend->image.receipt,policy),"unbounded/invalid scheduler restart policy accepted");
    const auto xml=WindowsRuntimeSupervisor::renderLogonTask(*plan);
    expect(!xml.empty(),"logon task template was not rendered");
    QXmlStreamReader reader(QString::fromStdString(xml));
    unsigned logon=0U,principal=0U,exec=0U;
    while(!reader.atEnd()) {
        reader.readNext(); if(!reader.isStartElement()) continue;
        if(reader.name()==QLatin1String("LogonTrigger")) ++logon;
        if(reader.name()==QLatin1String("Principal")) ++principal;
        if(reader.name()==QLatin1String("Exec")) ++exec;
        expect(reader.name()!=QLatin1String("BootTrigger") && reader.name()!=QLatin1String("Password"),"task introduced boot/password authority");
    }
    expect(!reader.hasError() && logon==1U && principal==1U && exec==1U,"task XML is invalid or has duplicate trigger/principal/action");
    expect(xml.find("<Command>"+fixture.config.runtimeImagePath+"</Command>")!=std::string::npos &&
        xml.find("<Arguments>--supervised</Arguments>")!=std::string::npos &&
        xml.find("<Interval>PT60S</Interval><Count>3</Count>")!=std::string::npos &&
        xml.find("HighestAvailable")==std::string::npos && xml.find("S4U")==std::string::npos &&
        xml.find("InteractiveTokenOrPassword")==std::string::npos,"task command/restart/token contract drifted");
    const auto path=std::filesystem::path(DEVOUR_RUNTIME_SUPERVISOR_SOURCE_ROOT)/"packaging/windows/devour-clientd-logon-task.xml.in";
    QFile file(QString::fromStdWString(path.wstring()));
    expect(file.open(QIODevice::ReadOnly),"source logon template not readable");
    auto source=file.readAll(); source.replace("\r\n","\n");
    source.replace("@DEVOUR_RUNTIME_TASK_NAME@",QByteArray::fromStdString(plan->taskName));
    source.replace("@DEVOUR_RUNTIME_SID@",QByteArray::fromStdString(user.principal.sid));
    source.replace("@DEVOUR_RUNTIME_IMAGE_XML@",QByteArray::fromStdString(fixture.config.runtimeImagePath));
    source.replace("@DEVOUR_RUNTIME_DIRECTORY_XML@",QByteArray::fromStdString(fixture.config.peers.installedRoot));
    source.replace("@DEVOUR_RUNTIME_RESTART_SECONDS@","60"); source.replace("@DEVOUR_RUNTIME_RESTART_COUNT@","3");
    expect(source.toStdString()==xml,"runtime XML renderer and off-package XML template disagree");
    auto tampered=*plan; tampered.runLevel="HighestAvailable";
    expect(WindowsRuntimeSupervisor::renderLogonTask(tampered).empty(),"tampered elevated task plan rendered");
    tampered=*plan; tampered.taskName+=".foreign";
    expect(WindowsRuntimeSupervisor::renderLogonTask(tampered).empty(),"foreign task identity rendered");
    auto escapedReceipt=fixture.backend->image.receipt;
    escapedReceipt.installedImagePath="C:\\Program Files\\Devour & Lab\\devour-clientd.exe";
    auto escaped=WindowsRuntimeSupervisor::design(user,escapedReceipt);
    expect(escaped && WindowsRuntimeSupervisor::renderLogonTask(*escaped).find("Devour &amp; Lab")!=std::string::npos,
        "absolute command XML was not escaped");
    std::cout<<"CONTRACT supervisor SID/task/XML/interactive-user/crash-cap/lifetime native=NOT_EXECUTED\n";
}
}
int main(int argc,char** argv) {
    try {
        expect(argc==2,"exact selector required"); const std::string mode=argv[1];
        if(mode=="launcher-election") launcherElection(); else if(mode=="supervisor-policy") supervisorPolicy();
        else throw std::runtime_error("unknown selector");
        std::cout<<"PASS "<<mode<<" (pure contract; native launch/task/logon A12 NOT_EXECUTED)\n"; return 0;
    } catch(const std::exception& error) { std::cerr<<"FAIL "<<error.what()<<'\n'; return 1; }
}
