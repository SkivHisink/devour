#include "app/ClientSignedUpdateRuntime.h"
#include "profile/SigningTrustConfiguration.h"
#include <QCoreApplication>
#include <QEventLoop>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
namespace {
using namespace devour::app;
void expect(bool b,const char* m){if(!b)throw std::runtime_error(m);}
struct Clock final:devour::profile::IWallClock {
    std::chrono::system_clock::time_point now()const override{return std::chrono::sys_days(std::chrono::year{2026}/10/10);}
};
void settle(ClientUpdateController& controller){const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(5);
    while(controller.busy() && std::chrono::steady_clock::now()<end){QCoreApplication::processEvents(QEventLoop::AllEvents,10);std::this_thread::sleep_for(std::chrono::milliseconds(2));}
    expect(!controller.busy(),"fake effects completion");}
}
int main(int argc,char** argv){QCoreApplication app(argc,argv);try{
    std::ifstream file(std::string(DEVOUR_W1_FIXTURE_DIR)+"/update-release-golden.json");
    const std::string document{std::istreambuf_iterator<char>(file),{}};
    devour::client::UpdateReleaseTrustPolicy policy;policy.expectedChannel="stable";policy.installedVersion="0.3.46";
    policy.policyRolloutAllowed=true;policy.rolloutDeviceId="11111111-2222-3333-4444-555555555555";
    policy.trustedUpdateKeys=devour::profile::trustedSigningKeysFromConfiguration("fixture.update",
        "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664",{},{});
    auto clock=std::make_shared<Clock>();unsigned downloads=0,prepares=0,launches=0;
    ClientSignedUpdateEffects effects;
    effects.download=[&](const devour::client::UpdateReleaseManifest& release,std::stop_token stop,std::function<void(quint64)> progress){
        expect(!stop.stop_requested() && release.version=="0.3.47" && release.artifact.sha256==std::string(64,'b'),"verified download identity");
        ++downloads;progress(release.artifact.size);return QStringLiteral("C:\\synthetic-cache\\release.part");};
    effects.prepareAuthenticated=[&](const devour::agent::UpdatePrepareRequest& request){++prepares;
        expect(request.signedManifest==document && request.artifactSourcePath=="C:\\synthetic-cache\\release.part","prepare binds full immutable body");
        return devour::agent::UpdatePrepareResult{devour::agent::LocalAgentError::None,true,request.operationId};};
    effects.launchFixedVerifier=[&](std::string_view operation){++launches;
        expect(devour::client::isValidUpdateOperationId(operation),"operation-only elevated effect");
        return launches==1 ? devour::agent::WindowsUpdateLaunchResult::UacCancelled : devour::agent::WindowsUpdateLaunchResult::Completed;};
    auto runtime=std::make_shared<ClientSignedUpdateRuntime>(document,policy,clock,effects,true);
    ClientUpdateController controller(runtime);
    expect(controller.downloadAllowed() && !controller.installAllowed(),"verified availability");
    expect(controller.download(),"explicit verified download");settle(controller);
    expect(downloads==1 && prepares==0 && launches==0 && controller.phase()=="AwaitingConsent","download cannot prepare or elevate");
    const auto oldConsent=controller.consentToken();
    expect(!controller.confirmInstall(false,oldConsent) && prepares==0,"unchecked consent no effects");
    expect(controller.confirmInstall(true,oldConsent),"fresh install consent");settle(controller);
    expect(prepares==1 && launches==1 && controller.phase()=="AwaitingConsent" && !controller.confirmInstall(true,oldConsent),"UAC cancel needs fresh consent");
    expect(!controller.retry() && launches==1,"retry cannot repeat elevation");
    expect(controller.confirmInstall(true,controller.consentToken()),"new consent after UAC cancel");settle(controller);
    expect(prepares==2 && launches==2 && controller.phase()=="Completed","completed fake elevated effect");
    policy.policyRolloutAllowed=false;
    ClientSignedUpdateRuntime disabled(document,policy,clock,effects,true);
    expect(!disabled.snapshot().releaseVerified && disabled.snapshot().phase=="UnsupportedContract","signed rollout disables effects");
    policy.policyRolloutAllowed=true;policy.currentAuthorizedFloor=2;
    ClientSignedUpdateRuntime rollback(document,policy,clock,effects,true);
    expect(!rollback.snapshot().releaseVerified && downloads==1 && launches==2,"machine floor blocks cached release");
    std::cout<<"ClientSignedUpdateRuntime fake effects PASS\n";return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
