#include "app/ClientLifecycleController.h"
#include "app/ClientAccounts.h"
#include "app/ClientDevicesController.h"
#include <QCoreApplication>
#include <QEventLoop>
#include <QTemporaryDir>
#include <QTimer>
#include <atomic>
#include <condition_variable>
#include <iostream>
#include <mutex>
#include <stdexcept>
namespace {
using namespace devour::app;using namespace std::chrono_literals;
constexpr std::string_view A="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view B="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
void expect(bool value,const char* message){if(!value)throw std::runtime_error(message);}
void waitUntil(const std::function<bool()>& predicate){
    if(predicate())return;QEventLoop loop;QTimer poll,deadline;deadline.setSingleShot(true);poll.setInterval(1);
    QObject::connect(&poll,&QTimer::timeout,&loop,[&]{if(predicate())loop.quit();});
    QObject::connect(&deadline,&QTimer::timeout,&loop,&QEventLoop::quit);deadline.start(3000);poll.start();loop.exec();
    expect(predicate(),"bounded fixture wait");
}
struct Shared {
    std::mutex mutex;std::condition_variable changed;bool hold=false;std::atomic<bool> entered=false;
    std::atomic<int> posts=0;std::atomic<bool> wrongAudience=false;std::atomic<bool> outsideGui=true;
    ~Shared(){release();}
    void release(){const std::lock_guard lock(mutex);hold=false;changed.notify_all();}
};
class Runtime:public IClientLifecycleRuntime {
public:
    Runtime(std::string audience,std::shared_ptr<Shared> shared):audience_(std::move(audience)),shared_(std::move(shared)){}
    ClientLifecycleSnapshot bootstrap()override{return {.state=devour::client::EnrollmentState::EnrolledOffline,
        .credentialIdentityEvaluated=true,.enrolledDeviceId=audience_};}
    ClientDevicesResourceSnapshot executeDevices(const ClientDeviceCommand& command)override{
        shared_->outsideGui=QThread::currentThread()!=QCoreApplication::instance()->thread();
        shared_->entered=true;
        {std::unique_lock lock(shared_->mutex);shared_->changed.wait_for(lock,2s,[&]{return !shared_->hold;});}
        if(command.action!=ClientDeviceAction::Refresh && command.deadline && std::chrono::steady_clock::now()<*command.deadline)++shared_->posts;
        const auto wall=std::chrono::system_clock::now();
        return {.value=ClientDevicesSnapshot{.audience=shared_->wrongAudience ? std::string(B):audience_,.version=1U,
            .issuedAt=wall,.expiresAt=wall+60s,.asOf=wall,.deviceLimit=2U,
            .devices={{.id=std::string(B),.name="Other",.canRename=true,.canRevoke=true}}},
            .freshnessDeadline=std::chrono::steady_clock::now()+60s,.available=true,.fresh=true,.durable=true};
    }
private:std::string audience_;std::shared_ptr<Shared> shared_;
};
void oldAccountDropped(){
    QTemporaryDir directory;expect(directory.isValid(),"account fixture path");
#ifdef _WIN32
    auto path=std::filesystem::path(directory.path().toStdWString()).make_preferred();
#else
    auto path=std::filesystem::path(directory.path().toStdString());
#endif
    auto accounts=std::make_shared<ClientAccounts>(path);const auto second=accounts->create();expect(!second.empty(),"account fixture create");
    auto shared=std::make_shared<Shared>();
    ClientLifecycleController lifecycle([=]{return std::make_unique<Runtime>(accounts->activeId()==second ? std::string(B):std::string(A),shared);});
    struct Release{std::shared_ptr<Shared> shared;~Release(){shared->release();}} release{shared};
    lifecycle.setAccounts(accounts);lifecycle.start();waitUntil([&]{return !lifecycle.busy();});
    {const std::lock_guard lock(shared->mutex);shared->hold=true;}
    expect(lifecycle.requestDevices({.audience=std::string(A)}),"old account request");waitUntil([&]{return shared->entered.load();});
    bool oldPublished=false;
    QObject::connect(&lifecycle,&ClientLifecycleController::devicesChanged,&lifecycle,[&]{
        if(lifecycle.devicesSnapshot().value && lifecycle.devicesSnapshot().value->audience==A)oldPublished=true;});
    lifecycle.switchAccount(QString::fromStdString(second));
    expect(!lifecycle.devicesBusy() && !lifecycle.devicesSnapshot().value,"switch immediately withdraws devices");
    shared->release();waitUntil([&]{return !lifecycle.busy() && lifecycle.subscriptionAudience()==B;});
    expect(!oldPublished && !lifecycle.devicesSnapshot().value,"late response cannot publish into successor");
    expect(shared->outsideGui,"serial worker outside GUI");
    shared->wrongAudience=true;
    expect(lifecycle.requestDevices({.audience=std::string(B)}),"successor request");waitUntil([&]{return !lifecycle.devicesBusy();});
    // B is current; flip to A through a new response to exercise mismatch.
    lifecycle.switchAccount(QString{});waitUntil([&]{return !lifecycle.busy() && lifecycle.subscriptionAudience()==A;});
    expect(lifecycle.requestDevices({.audience=std::string(A)}),"mismatch request");waitUntil([&]{return !lifecycle.devicesBusy();});
    expect(!lifecycle.devicesSnapshot().value && lifecycle.devicesSnapshot().trustError==devour::client::SignedPolicyError::WrongAudience,
        "mismatched runtime audience rejected");
    expect(!lifecycle.requestDevices({.action=ClientDeviceAction::Revoke,.audience=std::string(A),.target=std::string(B),
        .deadline=std::chrono::steady_clock::now()-1s}) && shared->posts==0,"expired command not queued");
}
}
int main(int argc,char** argv){QCoreApplication app(argc,argv);try{oldAccountDropped();std::cout<<"PASS client-devices-bridge: serial worker, account generations, response audience and queued expiry\n";return 0;
}catch(const std::exception& error){std::cerr<<"FAIL client-devices-bridge: "<<error.what()<<'\n';return 1;}}
